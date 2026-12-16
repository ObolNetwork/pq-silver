use std::{
    collections::HashSet,
    fs,
    net::SocketAddr,
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::Deserialize;
use silver_chain_spec::SpecConfig;
use silver_common::{
    Error,
    json_fields::{bytes, uint64},
    ssz_view::{VRFNode, XMSSPubkey},
};

#[derive(Debug, Deserialize)]
pub struct Identity {
    #[serde(deserialize_with = "uint64")]
    pub validator_index: u64,
    #[serde(deserialize_with = "bytes")]
    pub bls_pubkey: [u8; 48],
    #[serde(deserialize_with = "bytes")]
    pub xmss_pubkey: XMSSPubkey,
    #[serde(deserialize_with = "bytes")]
    pub vrf_root: VRFNode,
    pub keystore: PathBuf,
}

impl Identity {
    pub fn read(path: &Path) -> Result<Arc<[Self]>, Error> {
        let mut keys: Vec<Self> = serde_json::from_slice(&fs::read(path)?)?;
        let mut indices = HashSet::new();
        let mut bls = HashSet::new();
        let mut xmss = HashSet::new();
        if keys.is_empty() {
            return Err(Error::ConfigError("empty validator map".into()));
        }
        for key in &mut keys {
            if !indices.insert(key.validator_index) ||
                !bls.insert(key.bls_pubkey) ||
                !xmss.insert(key.xmss_pubkey)
            {
                return Err(Error::ConfigError("duplicate index or key in validator map".into()));
            }
            key.keystore = path.parent().unwrap_or(Path::new(".")).join(&key.keystore);
        }
        keys.sort_unstable_by_key(|key| key.xmss_pubkey);
        Ok(keys.into())
    }
}

use crate::pq_variant::distributed::DvConfig;

#[derive(Debug)]
pub struct DutyTelemetry {
    pub genesis: silver_config::Genesis,
    pub endpoint: String,
    pub deployment: String,
    pub metrics_bind: Option<SocketAddr>,
}

#[derive(Debug)]
pub struct Config {
    pub telemetry: Option<DutyTelemetry>,
    pub spec: SpecConfig,
    pub genesis_validators_root: [u8; 32],
    pub beacon_node: String,
    pub signer: SignerConfig,
    pub signer_tiles: usize,
    pub proposals: Option<ProposalConfig>,
    pub distributed: Option<DvConfig>,
}

/// Where the signer tile reads its keys and keeps their records.
#[derive(Clone, Debug, Default)]
pub struct SignerConfig {
    pub identities: Arc<[Identity]>,
    pub bls_secrets_dir: Option<PathBuf>,
    pub pq_fork_epoch: u64,
    pub keys_dir: Option<PathBuf>,
    pub keystores_dir: Option<PathBuf>,
    pub secrets_dir: Option<PathBuf>,
    pub mnemonic_file: Option<PathBuf>,
    /// The mnemonic's validator accounts this client signs for.
    pub accounts: Range<u32>,
    /// The ERC-8517 network of the keys.
    pub deposit_chain_id: u64,
    pub data_dir: PathBuf,
    pub init_leaf_records: bool,
    pub pq_registrations: Option<PathBuf>,
    pub key_ranges: Option<PathBuf>,
    /// A devnet's `genesis.ssz`, whose registry authenticates remote keys.
    pub genesis_state: Option<PathBuf>,
    pub xmss_cache_url: Option<String>,
    pub vrf_state_url: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProposalConfig {
    pub fee_recipient: [u8; 20],
    pub graffiti: [u8; 32],
    pub gas_limit: u64,
}
