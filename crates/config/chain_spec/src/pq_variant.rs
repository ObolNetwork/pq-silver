use serde::{Deserialize, Serialize};
use silver_preset::pq_variant::{
    ATTESTATION_SUBNETS_PQ, MAX_COMMITTEES_PER_SLOT_PQ, PQ_FORK_VERSION,
};

pub(crate) const fn fork_version() -> [u8; 4] {
    PQ_FORK_VERSION
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct PqConfig {
    #[serde(rename = "X_MAX_COMMITTEE_COUNT_PER_SLOT")]
    pub committee_limit: u64,
    #[serde(rename = "ATTESTATION_SUBNET_COUNT_PQ")]
    pub subnet_count: u64,
}

impl Default for PqConfig {
    fn default() -> Self {
        Self {
            committee_limit: MAX_COMMITTEES_PER_SLOT_PQ as u64,
            subnet_count: ATTESTATION_SUBNETS_PQ as u64,
        }
    }
}
