use std::{fs, path::Path};

use serde::Deserialize;
use silver_common::Error;
use tlxmss::{
    keystore::SCHEME,
    layout::{Layout, ORBIT_V0, Role, check_key_ranges},
    ranges::Ranges,
    steps::Pin,
    wots::PublicKey,
};

/// The fields of one validator of charon's PQ `cluster-lock.json` that a
/// signer pins. The lock's node signatures are not checked here.
#[derive(Deserialize)]
struct LockValidator {
    scheme: String,
    t: usize,
    n: usize,
    xmss_pubkey: String,
    leaves: Vec<LeafRange>,
    #[serde(default)]
    layout: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    anchor_epoch: u64,
    #[serde(default)]
    origin: String,
    cache_sha256: String,
    cache_root: String,
}

#[derive(Deserialize)]
struct LeafRange {
    first: u32,
    last: u32,
}

#[derive(Deserialize)]
struct LockFile {
    distributed_validators: Vec<LockValidator>,
}

pub struct PinnedKey {
    pub pin: Pin,
    pub layout: Layout,
}

pub struct ClusterLock(Vec<PinnedKey>);

impl ClusterLock {
    pub fn read(path: &Path) -> Result<Self, Error> {
        let config_error = |why: String| Error::ConfigError(format!("{}: {why}", path.display()));
        let lock: LockFile = serde_json::from_slice(&fs::read(path)?)
            .map_err(|e| config_error(format!("not a PQ cluster lock: {e}")))?;
        let keys = lock
            .distributed_validators
            .iter()
            .map(LockValidator::pinned)
            .collect::<Result<_, _>>()
            .map_err(config_error)?;
        Ok(Self(keys))
    }

    pub fn key(&self, pubkey: &PublicKey) -> Option<&PinnedKey> {
        self.0.iter().find(|key| key.pin.public_key == *pubkey)
    }
}

impl LockValidator {
    fn pinned(&self) -> Result<PinnedKey, String> {
        if self.scheme != SCHEME {
            return Err(format!("scheme {} is not {SCHEME}", self.scheme));
        }
        // Only orbit-v0 has attestation leaves a selection can be checked
        // against; gasper-v0 and keys without a layout are refused.
        if self.layout != ORBIT_V0 {
            return Err(format!("layout {:?} is not {ORBIT_V0}", self.layout));
        }
        // This tlxmss pin carries no key origin, so it cannot refuse a dealer's
        // keystore where a ceremony's is expected.
        if !self.origin.is_empty() {
            return Err(format!("key origin {:?} is not supported", self.origin));
        }
        let role = match self.role.as_str() {
            "core" => Role::Core,
            "orbit" => Role::Orbit,
            role => return Err(format!("orbit-v0 role {role:?} is neither core nor orbit")),
        };
        let ranges =
            Ranges::new(self.leaves.iter().map(|range| (range.first, range.last)).collect())?;
        check_key_ranges(&ranges)?;
        let pin = Pin {
            public_key: hex_array(&self.xmss_pubkey, "xmss_pubkey")?,
            cache_checksum: hex_array(&self.cache_sha256, "cache_sha256")?,
            cache_root: hex_array(&self.cache_root, "cache_root")?,
            threshold: self.t,
            operators: self.n,
            ranges,
        };
        // A layout's lifetime sizes only its rare-duty classes, never the
        // attestation leaves this client signs.
        let layout = Layout::orbit_v0(self.anchor_epoch, role, 0);
        Ok(PinnedKey { pin, layout })
    }
}

pub fn hex_array<const N: usize>(text: &str, field: &str) -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    hex::decode_to_slice(text.strip_prefix("0x").unwrap_or(text), &mut bytes)
        .map_err(|_| format!("{field} is not {N} bytes of hex"))?;
    Ok(bytes)
}
