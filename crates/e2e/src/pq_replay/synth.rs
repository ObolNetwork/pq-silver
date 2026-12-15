use std::{fs, ops::RangeInclusive, path::PathBuf, thread, time::Instant};

use silver_beacon_state::{ssz_hash::hash_tree_root_state, stf::EpochShuffling};
use silver_beacon_state_data::{
    B256, BeaconState, Checkpoint, SLOTS_PER_EPOCH, Slot, SpecConfig, bls::DOMAIN_BEACON_ATTESTER,
    hash_tree_root_block_header, pq_validator_keys, pq_variant::test_signing::SecretKey,
    xmss::SignatureCheck,
};
use silver_common::{
    ssz_hash::{
        compute_signing_root, domain_from_fork_data, hash_attestation_data,
        hash_tree_root_fork_data,
    },
    ssz_view::{ATTESTATION_DATA_SIZE, XMSSPubkey, XMSSSignature},
};
use silver_config::Network;

use super::fixture::{PqFixture, SignedVote, SlotVotes};

/// Make a synthetic anchor and signed votes without changing the source
/// genesis. Use only the attesting sets already present in the PQ genesis
/// state.
pub struct SynthPlan {
    pub metadata: PathBuf,
    pub out: PathBuf,
    pub slots: RangeInclusive<Slot>,
    pub threads: usize,
}

/// One vote to sign: the member, the slot's signing root and the leaf.
struct Signer {
    validator: u32,
    signing_root: B256,
    leaf: u32,
}

impl SynthPlan {
    pub fn run(&self) -> Result<(), String> {
        let epoch = self.slots.start() / SLOTS_PER_EPOCH;
        if self.slots.is_empty() || self.slots.end() / SLOTS_PER_EPOCH != epoch {
            return Err("replayed slots must share one epoch".into());
        }
        let spec = Network::Devnet(self.metadata.clone()).spec().map_err(|e| e.to_string())?;
        let config =
            fs::read_to_string(self.metadata.join("config.yaml")).map_err(|e| e.to_string())?;
        let mut state = fs::read(self.metadata.join("genesis.ssz")).map_err(|e| e.to_string())?;

        // The anchor block covers the state root, so keys go in before signing.
        let members: Vec<u32> =
            Anchor::of(&state, &spec, &self.slots)?.committees.into_iter().flatten().collect();
        if members.is_empty() {
            return Err("no attesters in the selected slots".into());
        }
        let started = Instant::now();
        let keys = parallel_map(&members, self.threads, |&validator| key(validator));
        let positions = pq_validator_keys(&state)
            .map_err(|e| e.to_string())?
            .map(|(key, _)| key.as_ptr() as usize - state.as_ptr() as usize)
            .collect::<Vec<_>>();
        for (&validator, secret) in members.iter().zip(&keys) {
            let pubkey = secret.public_key();
            let at = positions[validator as usize];
            state[at..at + pubkey.len()].copy_from_slice(&pubkey);
        }
        let anchor = Anchor::of(&state, &spec, &self.slots)?;
        let domain = domain_from_fork_data(
            DOMAIN_BEACON_ATTESTER,
            &hash_tree_root_fork_data(spec.fork_version_at(epoch), &anchor.genesis_validators_root),
        );
        let leaf = u32::try_from(epoch)
            .ok()
            .filter(|&index| index <= 511)
            .ok_or("epoch outside test key range")?;
        let datas: Vec<_> = self.slots.clone().map(|slot| anchor.attestation_data(slot)).collect();
        let signers: Vec<_> = (datas.iter().zip(&anchor.committees))
            .flat_map(|(data, committee)| {
                let signing_root = compute_signing_root(&hash_attestation_data(data), &domain);
                committee.iter().map(move |&validator| Signer { validator, signing_root, leaf })
            })
            .collect();
        let jobs: Vec<_> = keys.iter().zip(&signers).collect();
        let signed = parallel_map(&jobs, self.threads, |(secret, signer)| {
            secret.sign(&signer.signing_root, signer.leaf)
        });
        silver_log::info!(keys = signed.len(), secs = started.elapsed().as_secs(), "keys signed");
        anchor.check(&members, &signers, &signed)?;

        let mut signed = signed.into_iter();
        let slots: Vec<_> = (self.slots.clone().zip(datas).zip(&anchor.committees))
            .map(|((slot, data), committee)| SlotVotes {
                slot,
                data,
                votes: committee
                    .iter()
                    .map(|&validator| SignedVote { validator, signature: signed.next().unwrap() })
                    .collect(),
            })
            .collect();
        PqFixture::write(&self.out, &config, &state, &slots).map_err(|e| e.to_string())
    }
}

pub fn key(validator: u32) -> SecretKey {
    let mut seed = [0x5a; 32];
    seed[..4].copy_from_slice(&validator.to_le_bytes());
    SecretKey::new(&seed)
}

fn parallel_map<T: Sync, R: Send>(
    items: &[T],
    threads: usize,
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let mut out: Vec<Option<R>> = items.iter().map(|_| None).collect();
    let chunk = items.len().div_ceil(threads.max(1)).max(1);
    thread::scope(|scope| {
        for (items, out) in items.chunks(chunk).zip(out.chunks_mut(chunk)) {
            let f = &f;
            scope.spawn(move || items.iter().zip(out).for_each(|(item, out)| *out = Some(f(item))));
        }
    });
    out.into_iter().map(|done| done.expect("every item mapped")).collect()
}

/// What every vote of the replayed slots names, read off the anchor state as
/// the beacon tile reads it.
struct Anchor {
    genesis_validators_root: B256,
    block_root: B256,
    source: Checkpoint,
    epoch: u64,
    committees: Vec<Vec<u32>>,
    pubkeys: Vec<XMSSPubkey>,
}

impl Anchor {
    fn of(ssz: &[u8], spec: &SpecConfig, slots: &RangeInclusive<Slot>) -> Result<Self, String> {
        let mut state = BeaconState::from_checkpoint(ssz, spec, &[]).map_err(|e| e.to_string())?;
        let mut writer = state.fresh_fork_writer();
        let view = writer.read();
        let epoch = slots.start() / SLOTS_PER_EPOCH;
        if !view.is_pq() || view.slot.state().slot != 0 || !spec.is_pq_at(0) {
            return Err("expected a PQ genesis state".into());
        }
        if view.epoch.pq_tail().get(epoch).is_none() {
            return Err(format!("genesis has no attesting set for epoch {epoch}"));
        }
        let mut header = view.slot.state().latest_block_header;
        if header.state_root == [0; 32] {
            header.state_root = hash_tree_root_state(&view);
        }
        let mut shuffled = Vec::new();
        let shuffling = EpochShuffling::from_state(&view, epoch, &mut shuffled);
        // PQ signs the same AttestationData across all committees at a slot.
        // Keep the file in committee order so replay can restore the wire index.
        let committees: Vec<Vec<u32>> = slots
            .clone()
            .map(|slot| {
                (0..shuffling.committees_per_slot)
                    .flat_map(|i| shuffling.committee(slot, i).iter().copied())
                    .collect()
            })
            .collect();
        let pubkeys = committees
            .iter()
            .flatten()
            .map(|&validator| {
                view.validator_xmss_pubkey(validator as usize)
                    .copied()
                    .ok_or_else(|| format!("unknown XMSS validator {validator}"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            genesis_validators_root: view.imm.genesis_validators_root,
            block_root: hash_tree_root_block_header(&header),
            source: view.epoch.state().current_justified_checkpoint,
            epoch,
            committees,
            pubkeys,
        })
    }

    /// Head is the anchor block, target the epoch's checkpoint: the anchor
    /// block too, since no block follows it.
    fn attestation_data(&self, slot: Slot) -> [u8; ATTESTATION_DATA_SIZE] {
        let mut data = [0; ATTESTATION_DATA_SIZE];
        data[..8].copy_from_slice(&slot.to_le_bytes());
        data[16..48].copy_from_slice(&self.block_root);
        data[48..56].copy_from_slice(&self.source.epoch.to_le_bytes());
        data[56..88].copy_from_slice(&self.source.root);
        data[88..96].copy_from_slice(&self.epoch.to_le_bytes());
        data[96..128].copy_from_slice(&self.block_root);
        data
    }

    /// Every member holds a key of its own, which verifies its signature.
    fn check(
        &self,
        members: &[u32],
        signers: &[Signer],
        signatures: &[XMSSSignature],
    ) -> Result<(), String> {
        if !self.committees.iter().flatten().eq(members) {
            return Err("setting keys moved the committees".into());
        }
        let mut distinct = self.pubkeys.clone();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.len() != members.len() {
            return Err(format!("{} distinct keys for {} voters", distinct.len(), members.len()));
        }
        for ((signer, signature), pubkey) in signers.iter().zip(signatures).zip(&self.pubkeys) {
            if !(SignatureCheck {
                public_key: pubkey,
                signing_root: signer.signing_root,
                signature,
            })
            .verify()
            {
                return Err(format!("validator {} does not verify", signer.validator));
            }
        }
        Ok(())
    }
}
