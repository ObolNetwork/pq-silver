use std::{net::SocketAddr, ops::Range, path::PathBuf};

use silver_chain_spec::SpecConfig;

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
