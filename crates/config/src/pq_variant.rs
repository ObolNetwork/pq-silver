use silver_common::{ATTESTATION_SUBNETS_PQ, Error, ssz_view::MAX_COMMITTEES_PER_SLOT_PQ};

use crate::ChainConfig;

impl ChainConfig {
    /// `CommitteeBits` has `MAX_COMMITTEES_PER_SLOT_PQ` bits.
    pub fn require_committee_count_in_range(&self) -> Result<(), Error> {
        let configured = self.spec.pq.committee_limit;
        if !(1..=MAX_COMMITTEES_PER_SLOT_PQ as u64).contains(&configured) {
            return Err(Error::ConfigError(format!(
                "{} sets X_MAX_COMMITTEE_COUNT_PER_SLOT {configured}; it must be within \
                 1..={MAX_COMMITTEES_PER_SLOT_PQ}",
                self.spec.network_name(),
            )));
        }
        Ok(())
    }

    pub fn require_subnet_count_in_range(&self) -> Result<(), Error> {
        let configured = self.spec.pq.subnet_count;
        if !configured.is_power_of_two() || configured > ATTESTATION_SUBNETS_PQ as u64 {
            return Err(Error::ConfigError(format!(
                "{} sets ATTESTATION_SUBNET_COUNT_PQ {configured}; it must be a power of two, at \
                 most {ATTESTATION_SUBNETS_PQ}",
                self.spec.network_name(),
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::MAX_COMMITTEES_PER_SLOT_PQ;
    use crate::Config;
    #[test]
    fn committee_count_cap_must_fit_the_committee_bits() {
        let mut chain = Config::mainnet().unwrap().chain().unwrap();
        for (configured, accepted) in [
            (0, false),
            (1, true),
            (MAX_COMMITTEES_PER_SLOT_PQ as u64, true),
            (MAX_COMMITTEES_PER_SLOT_PQ as u64 + 1, false),
        ] {
            chain.spec.pq.committee_limit = configured;
            let checked = chain.require_committee_count_in_range();
            assert_eq!(checked.is_ok(), accepted, "{configured}");
            if let Err(err) = checked {
                assert!(format!("{err}").contains("X_MAX_COMMITTEE_COUNT_PER_SLOT"));
            }
        }
    }

    #[test]
    fn pq_subnet_count_must_be_a_power_of_two_within_the_attnets() {
        let mut chain = Config::mainnet().unwrap().chain().unwrap();
        for (configured, accepted) in [(0, false), (1, true), (2, true), (3, false), (32, false)] {
            chain.spec.pq.subnet_count = configured;
            let checked = chain.require_subnet_count_in_range();
            assert_eq!(checked.is_ok(), accepted, "{configured}");
            if let Err(err) = checked {
                assert!(format!("{err}").contains("ATTESTATION_SUBNET_COUNT_PQ"));
            }
        }
    }
}
