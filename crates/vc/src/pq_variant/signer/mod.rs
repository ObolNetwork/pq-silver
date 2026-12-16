mod bls;
mod leaf_guard;
mod load;
mod remote_cache;
mod source;
mod tile;
mod times;

use std::{
    collections::VecDeque,
    fs,
    os::unix::fs::DirBuilderExt,
    panic::{self, AssertUnwindSafe},
    time::{Duration, Instant},
};

use lean_xmss::{PUB_KEY_SIZE, SIG_SIZE};
use silver_common::{
    Error,
    ssz_view::{
        VRFNode, VRFProof, XMSS_PUBKEY_SIZE, XMSS_SIGNATURE_SIZE, XMSSPubkey, padded_signing_root,
    },
    vc_spine::{KeyWork, SignAnswer, SignPurpose, SignRequest, SigningReport},
};

pub use self::tile::SignerTile;
use self::{
    leaf_guard::{LeafGuard, spent_leaves},
    load::LoadedKey,
    times::SigningTimes,
};
use crate::{config::SignerConfig, keys::ValidatorKey};

const _: () = assert!(size_of::<VRFProof>() == size_of::<lean_vrf::VrfProof>());
const _: () = assert!(PUB_KEY_SIZE == XMSS_PUBKEY_SIZE && SIG_SIZE == XMSS_SIGNATURE_SIZE);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Submitted {
    Queued,
    Refused,
    /// Another signer tile's key.
    NotOurs,
}

struct SigningKey {
    loaded: LoadedKey,
    guard: LeafGuard,
}

/// One signer tile holds the exclusive leaf lock throughout every duty
/// of a key. A job carries its durable leaf reservation into the queue.
pub struct Signer {
    /// Sorted by pubkey.
    keys: Box<[SigningKey]>,
    signs: VecDeque<(usize, SignRequest, Option<u32>, Instant)>,
    times: SigningTimes,
}

impl Signer {
    pub fn load(
        keys: &[ValidatorKey],
        config: &SignerConfig,
        registry: &[(XMSSPubkey, VRFNode)],
        builders: &[XMSSPubkey],
    ) -> Result<Self, Error> {
        let data_dir = &config.data_dir;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(data_dir)?;
        let spent = spent_leaves(config.pq_registrations.as_deref())?;
        let mut loaded = load::load(keys, config, registry)?;
        loaded.sort_unstable_by_key(|key| key.pubkey);
        if let Some(twice) = loaded.windows(2).find(|pair| pair[0].pubkey == pair[1].pubkey) {
            let pubkey = hex::encode(twice[0].pubkey);
            return Err(Error::ConfigError(format!("key 0x{pubkey} listed twice")));
        }
        // A builder keeps a separate counter and could sign at the same XMSS leaf.
        for pubkey in builders {
            if loaded.binary_search_by_key(pubkey, |key| key.pubkey).is_ok() {
                return Err(Error::ConfigError(format!(
                    "validator key 0x{} also belongs to a genesis builder",
                    hex::encode(pubkey)
                )));
            }
        }
        // A generator cache contains no record of the leaves used to sign proofs.
        // Check the whole shard before creating any durable counters.
        if config.pq_registrations.is_some() &&
            let Some(missing) = loaded.iter().find(|key| !spent.contains_key(&key.pubkey))
        {
            let pubkey = hex::encode(missing.pubkey);
            return Err(Error::ConfigError(format!(
                "--pq-registrations has no proof for signing key 0x{pubkey}"
            )));
        }
        let keys = loaded
            .into_iter()
            .map(|loaded| {
                let path = data_dir.join(format!("0x{}.leaves", hex::encode(loaded.pubkey)));
                let guard = LeafGuard::open(
                    &path,
                    loaded.pubkey,
                    loaded.xmss.leaf_indices(),
                    spent.get(&loaded.pubkey).map_or(&[], Vec::as_slice),
                    config.init_leaf_records,
                )
                .map_err(|error| {
                    Error::ConfigError(format!("leaf record {}: {error}", path.display()))
                })?;
                Ok::<_, Error>(SigningKey { loaded, guard })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { keys, signs: VecDeque::new(), times: SigningTimes::default() })
    }

    pub fn pubkeys(&self) -> impl ExactSizeIterator<Item = &XMSSPubkey> {
        self.keys.iter().map(|key| &key.loaded.pubkey)
    }

    pub fn submit(&mut self, request: &SignRequest) -> Submitted {
        let Ok(key) = self.keys.binary_search_by_key(&request.pubkey, |key| key.loaded.pubkey)
        else {
            return Submitted::NotOurs;
        };
        let leaf = match (request.purpose, request.work) {
            (SignPurpose::Randao { .. }, KeyWork::VrfProof) => None,
            (
                SignPurpose::SyncMessage { .. } |
                SignPurpose::SyncSelection { .. } |
                SignPurpose::Contribution { .. } |
                SignPurpose::Selection { .. } |
                SignPurpose::Aggregate { .. } |
                SignPurpose::Randao { .. },
                _,
            ) |
            (_, KeyWork::VrfProof | KeyWork::DvPartial { .. }) => return Submitted::Refused,
            (_, KeyWork::Sign { signing_root }) => {
                let Some(leaf) = self.keys[key].guard.reserve(request, signing_root) else {
                    self.times.answered(request, false, Duration::ZERO, Duration::ZERO);
                    return Submitted::Refused;
                };
                Some(leaf)
            }
        };
        self.signs.push_back((key, *request, leaf, Instant::now()));
        self.times.queued(self.signs.len());
        Submitted::Queued
    }

    pub fn slot_started(&mut self, slot: u64) -> Option<SigningReport> {
        let report = self.times.slot_started(slot)?;
        Some(SigningReport { keys: self.keys.len() as u32, ..report })
    }

    pub fn work(&mut self, answered: impl FnOnce(&SignRequest, SignAnswer)) -> bool {
        let Some((key, request, leaf, queued)) = self.signs.pop_front() else { return false };
        let started = Instant::now();
        let loaded = &self.keys[key].loaded;
        let answer = match request.work {
            KeyWork::Sign { signing_root } => {
                let leaf = leaf.expect("signing requests reserve a leaf");
                match panic::catch_unwind(AssertUnwindSafe(|| {
                    lean_xmss::sign(&loaded.xmss, &padded_signing_root(&signing_root), leaf)
                        .to_bytes()
                })) {
                    Ok(signature) => SignAnswer::Signature(signature),
                    Err(_) => {
                        silver_log::error!(leaf, "leanXMSS signing failed");
                        SignAnswer::Refused
                    }
                }
            }
            KeyWork::DvPartial { .. } => unreachable!("refused at submit"),
            KeyWork::VrfProof => match u32::try_from(request.slot)
                .ok()
                .and_then(|slot| loaded.vrf.proof(slot))
            {
                Some(proof) => SignAnswer::VrfProof(*proof.as_flattened().first_chunk().unwrap()),
                None => {
                    silver_log::warn!(slot = request.slot, "slot outside the generated VRF range");
                    SignAnswer::Refused
                }
            },
        };
        let ok = !matches!(answer, SignAnswer::Refused);
        self.times.answered(&request, ok, started - queued, started.elapsed());
        answered(&request, answer);
        true
    }
}

#[cfg(test)]
mod tests;
