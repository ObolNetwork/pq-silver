use serde::{Deserialize, Serialize};
use silver_preset::pq_variant::{ATTESTATION_SUBNET_COUNT_IZAR, IZAR_FORK_VERSION};

pub(crate) const fn fork_version() -> [u8; 4] {
    IZAR_FORK_VERSION
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "SCREAMING_SNAKE_CASE")]
pub struct PqConfig {
    pub core_size: u64,
    pub orbit_size: u64,
    pub unregistered_validator_withdrawability_delay: u64,
    #[serde(rename = "ATTESTATION_SUBNET_COUNT_IZAR")]
    pub subnet_count: u64,
    #[serde(rename = "SUBNETS_PER_NODE_IZAR")]
    pub subnets_per_node: u64,
}

impl Default for PqConfig {
    fn default() -> Self {
        Self {
            core_size: 7168,
            orbit_size: 1024,
            unregistered_validator_withdrawability_delay: 16_384,
            subnet_count: ATTESTATION_SUBNET_COUNT_IZAR as u64,
            subnets_per_node: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::SpecConfig;

    #[test]
    fn orbit_defaults_and_network_overrides() {
        let main = SpecConfig::mainnet();
        assert_eq!(main.pq_fork_version, [0x09, 0, 0, 0]);
        assert_eq!((main.pq.core_size, main.pq.orbit_size), (7168, 1024));
        let custom: SpecConfig = toml::from_str(
            r#"CORE_SIZE = 52
               ORBIT_SIZE = 12
               ATTESTATION_SUBNET_COUNT_IZAR = 7
               SUBNETS_PER_NODE_IZAR = 3
               IZAR_FORK_VERSION = "0x90000069"
               IZAR_FORK_EPOCH = 0"#,
        )
        .unwrap();
        assert_eq!((custom.pq.core_size, custom.pq.orbit_size), (52, 12));
        assert_eq!(custom.pq_fork_version, [0x90, 0, 0, 0x69]);
        assert_eq!(custom.pq.subnet_count, 7);
        assert_eq!(custom.pq.subnets_per_node, 3);
        assert_eq!(custom.pq.unregistered_validator_withdrawability_delay, 16384);
    }
}
