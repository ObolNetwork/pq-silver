use silver_common::Error;
use silver_preset::pq_variant::{ATTESTATION_SUBNET_COUNT_IZAR, ATTESTING_SET_LIMIT};

use crate::ChainConfig;

impl ChainConfig {
    pub fn require_orbit_config(&self) -> Result<(), Error> {
        let pq = &self.spec.pq;
        if pq.core_size == 0 ||
            pq.core_size.saturating_add(pq.orbit_size) > ATTESTING_SET_LIMIT as u64
        {
            return Err(Error::ConfigError(format!(
                "{} requires a nonempty CORE_SIZE and CORE_SIZE + ORBIT_SIZE <= {ATTESTING_SET_LIMIT}",
                self.spec.network_name(),
            )));
        }
        if pq.subnet_count != ATTESTATION_SUBNET_COUNT_IZAR as u64 || pq.subnets_per_node != 1 {
            return Err(Error::ConfigError(format!(
                "{} requires ATTESTATION_SUBNET_COUNT_IZAR and SUBNETS_PER_NODE_IZAR to be 1",
                self.spec.network_name(),
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use silver_preset::PRESET_BASE;

    use crate::{BootSource, ChainConfig, ChainOverrides, Network};

    #[test]
    fn orbit_config_rejects_unsupported_networks() {
        let dir = tempfile::tempdir().unwrap();
        let network = Network::Devnet(dir.path().to_owned());
        let genesis = dir.path().join("genesis.ssz");
        std::fs::write(&genesis, [1; 40]).unwrap();
        std::fs::write(
            dir.path().join("config.yaml"),
            format!("PRESET_BASE: {PRESET_BASE}\nGENESIS_FORK_VERSION: 0x10000038\nIZAR_FORK_EPOCH: 5\nCORE_SIZE: 256\nORBIT_SIZE: 32\n"),
        )
        .unwrap();
        let mut chain = ChainConfig::new(&network, &ChainOverrides::default(), None).unwrap();
        assert_eq!(chain.boot, BootSource::Genesis(genesis));
        assert_eq!(chain.genesis_validators_root, [1; 32]);
        assert_eq!((chain.spec.pq.core_size, chain.spec.pq.orbit_size), (256, 32));
        assert_eq!(chain.spec.pq_fork_epoch, 5);
        assert!(chain.require_orbit_config().is_ok());
        for (core, orbit, valid) in
            [(0, 1, false), (16384, 0, true), (16384, 1, false), (1, u64::MAX, false)]
        {
            chain.spec.pq.core_size = core;
            chain.spec.pq.orbit_size = orbit;
            assert_eq!(chain.require_orbit_config().is_ok(), valid);
        }
        chain.spec.pq = Default::default();
        chain.spec.pq.subnet_count = 16;
        assert!(chain.require_orbit_config().is_err());
        chain.spec.pq.subnet_count = 1;
        chain.spec.pq.subnets_per_node = 2;
        assert!(chain.require_orbit_config().is_err());
    }
}
