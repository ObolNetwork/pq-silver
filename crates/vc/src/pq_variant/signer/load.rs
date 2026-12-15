use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    thread,
};

use lean_vrf::VrfKey;
use lean_xmss::{
    LeanXmssExpandedSecretKey, LeanXmssPublicKey,
    internals::{PublicParam, key_values},
};
use silver_common::{
    Error,
    ssz_view::{VRF_NODE_SIZE, VRFNode, XMSSPubkey},
};
use zeroize::Zeroize;

use super::{
    remote_cache::{Ranges, RemoteCache, header},
    source::Source,
};
use crate::{config::SignerConfig, keys::ValidatorKey};

pub struct LoadedKey {
    pub pubkey: XMSSPubkey,
    pub xmss: LeanXmssExpandedSecretKey,
    pub vrf: VrfKey,
}

/// Local caches store the same untrusted public nodes as the generator.
/// Replace each file atomically. Signer shards may write the same parameters.
fn persist(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let partial =
        path.with_extension(format!("partial-{}-{:?}", std::process::id(), thread::current().id()));
    fs::write(&partial, bytes)
        .and_then(|()| fs::rename(&partial, path))
        .map_err(|e| format!("caching {}: {e}", path.display()))
}

struct Cache<'a> {
    key: &'a ValidatorKey,
    pubkey: XMSSPubkey,
    root: VRFNode,
    path: PathBuf,
    xmss: Option<LeanXmssExpandedSecretKey>,
    vrf: Option<VrfKey>,
}

impl Cache<'_> {
    // Each .vrf record starts with the root, followed by the leanVRF cache.
    fn decode_vrf(&self, bytes: &[u8], ranges: &Ranges) -> Option<VrfKey> {
        let (root, cache) = bytes.split_first_chunk::<VRF_NODE_SIZE>()?;
        if root != &self.root || !cache.starts_with(&header(&ranges.slots)) {
            return None;
        }
        VrfKey::from_cache_bytes(*self.key.vrf_seed, root, cache)
    }

    fn decode_xmss(&self, bytes: &[u8], ranges: &Ranges) -> Option<LeanXmssExpandedSecretKey> {
        if !bytes.starts_with(&header(&ranges.leaves)) {
            return None;
        }
        LeanXmssExpandedSecretKey::from_cache_bytes(
            &self.key.privkey,
            &LeanXmssPublicKey::from_bytes(&self.pubkey),
            bytes,
        )
    }
}

/// Authenticate both keys against the genesis registry, including on a
/// restart from local caches. A cache-supplied public key would let a
/// different root for the same one-time keys start a second leaf record.
pub fn load(
    keys: &[ValidatorKey],
    config: &SignerConfig,
    registry: &[(XMSSPubkey, VRFNode)],
) -> Result<Vec<LoadedKey>, Error> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let dir = &config.data_dir;
    let params_path = dir.join("key-ranges.json");
    let (remote, json) = match (config.xmss_cache_url.as_deref(), config.vrf_state_url.as_deref()) {
        (None, None) => {
            let path = config.key_ranges.as_ref().unwrap_or(&params_path);
            let json = Source::File(path.clone()).read(None, 4096).map_err(|error| {
                Error::ConfigError(format!(
                    "supply --xmss-cache-url or --key-ranges on first load: {error}"
                ))
            })?;
            (None, json)
        }
        (xmss, vrf) => {
            let (remote, json) = RemoteCache::open(xmss, vrf).map_err(Error::ConfigError)?;
            (Some(remote), json)
        }
    };
    let ranges = Ranges::parse(&json).map_err(Error::ConfigError)?;
    let mut registered = HashMap::<PublicParam, _>::new();
    for &(pubkey, root) in registry {
        let parameter = *pubkey.last_chunk().unwrap();
        registered.entry(parameter).and_modify(|key| *key = None).or_insert(Some((pubkey, root)));
    }

    let mut caches = Vec::with_capacity(keys.len());
    let mut missing_xmss = Vec::new();
    let mut missing_vrf = Vec::new();
    for (position, key) in keys.iter().enumerate() {
        let (parameter, mut prf) = key_values(&key.privkey, &ranges.leaves);
        prf.zeroize();
        let Some(&Some((pubkey, root))) = registered.get(&parameter) else {
            return Err(Error::ConfigError(format!(
                "{}: seed and XMSS range do not identify a unique genesis key",
                key.source.display()
            )));
        };
        if key.pubkey.is_some_and(|stated| stated != pubkey) {
            return Err(Error::ConfigError(format!(
                "{}: pubkey differs from genesis",
                key.source.display()
            )));
        }
        let account = remote
            .as_ref()
            .map(|r| r.account(&pubkey, &root))
            .transpose()
            .map_err(Error::ConfigError)?;
        let path = dir.join(format!("0x{}.xmss", hex::encode(pubkey)));
        let mut cache = Cache { key, pubkey, root, path, xmss: None, vrf: None };
        if let Ok(bytes) = Source::File(cache.path.clone()).read(None, ranges.xmss_size()) {
            cache.xmss = cache.decode_xmss(&bytes, &ranges);
        }
        if cache.xmss.is_none() {
            match account {
                Some(account) => missing_xmss.push((account, position)),
                None if config.key_ranges.is_some() && ranges.leaves != (0..=u32::MAX) => {
                    let xmss =
                        LeanXmssExpandedSecretKey::pruned(&key.privkey, ranges.leaves.clone())
                            .expect("validated XMSS range");
                    if xmss.public_key().to_bytes() != pubkey {
                        return Err(Error::ConfigError(format!(
                            "{}: generated key differs from genesis",
                            key.source.display()
                        )));
                    }
                    persist(&cache.path, &xmss.cache_to_bytes()).map_err(Error::ConfigError)?;
                    cache.xmss = Some(xmss);
                }
                None => {
                    return Err(Error::ConfigError(format!(
                        "missing or invalid {}, supply --xmss-cache-url",
                        cache.path.display()
                    )));
                }
            }
        }
        // Fetch and authenticate both caches before the shard reports Ready.
        // During a duty the signer must never wait on a remote HTTP request.
        let vrf_path = cache.path.with_extension("vrf");
        if let Ok(bytes) = Source::File(vrf_path.clone()).read(None, ranges.vrf_size()) {
            cache.vrf = cache.decode_vrf(&bytes, &ranges);
        }
        if cache.vrf.is_none() {
            match account {
                Some(account) => missing_vrf.push((account, position)),
                None if ranges.slots != (0..=u32::MAX) => {
                    let tree = VrfKey::pruned(*key.vrf_seed, ranges.slots.clone())
                        .expect("validated VRF range");
                    if tree.root() != root {
                        return Err(Error::ConfigError(format!(
                            "{}: generated VRF root differs from genesis",
                            key.source.display()
                        )));
                    }
                    let mut record = root.to_vec();
                    record.extend(tree.cache_to_bytes());
                    persist(&vrf_path, &record).map_err(Error::ConfigError)?;
                    cache.vrf = Some(tree);
                }
                None => {
                    return Err(Error::ConfigError(format!(
                        "missing or invalid {}, supply --vrf-state-url",
                        vrf_path.display()
                    )))
                }
            }
        }
        caches.push(cache);
    }

    if let Some(remote) = &remote {
        remote
            .xmss
            .load_records(missing_xmss, ranges.xmss_size(), |position, bytes| {
                let cache = &mut caches[position];
                let xmss = cache.decode_xmss(bytes, &ranges).ok_or_else(|| {
                    format!("{}: invalid XMSS cache or range", cache.key.source.display())
                })?;
                persist(&cache.path, bytes)?;
                cache.xmss = Some(xmss);
                Ok(())
            })
            .map_err(Error::ConfigError)?;
        remote
            .vrf
            .load_records(missing_vrf, ranges.vrf_size(), |position, bytes| {
                let cache = &mut caches[position];
                let vrf = cache.decode_vrf(bytes, &ranges).ok_or_else(|| {
                    format!(
                        "{}: invalid VRF seed, cache, root or range",
                        cache.key.source.display()
                    )
                })?;
                persist(&cache.path.with_extension("vrf"), bytes)?;
                cache.vrf = Some(vrf);
                Ok(())
            })
            .map_err(Error::ConfigError)?;
    }
    if remote.is_some() || config.key_ranges.is_some() {
        persist(&params_path, &json).map_err(Error::ConfigError)?;
    }
    Ok(caches
        .into_iter()
        .map(|cache| LoadedKey {
            pubkey: cache.pubkey,
            xmss: cache.xmss.expect("all XMSS caches loaded"),
            vrf: cache.vrf.expect("all VRF caches loaded"),
        })
        .collect())
}
