use silver_beacon_state_data::SpecConfig;
use silver_preset::pq_variant::{
    ATTESTING_SET_EPOCHS, ATTESTING_SET_LIMIT, MAX_ATTESTATION_SIGNATURES_PER_BLOCK,
    MAX_ATTESTATIONS_IZAR, MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK, MAX_ATTESTER_SLASHINGS_IZAR,
    MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK, PTC_SIZE_IZAR,
};

pub(crate) fn configured(spec: &SpecConfig) -> [(&'static str, u64); 13] {
    [
        ("MAX_ATTESTATIONS_IZAR", MAX_ATTESTATIONS_IZAR as u64),
        ("MAX_ATTESTER_SLASHINGS_IZAR", MAX_ATTESTER_SLASHINGS_IZAR as u64),
        ("MAX_ATTESTATION_SIGNATURES_PER_BLOCK", MAX_ATTESTATION_SIGNATURES_PER_BLOCK as u64),
        (
            "MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK",
            MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK as u64,
        ),
        (
            "MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK",
            MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK as u64,
        ),
        ("PTC_SIZE_IZAR", PTC_SIZE_IZAR as u64),
        ("ATTESTING_SET_EPOCHS", ATTESTING_SET_EPOCHS as u64),
        ("ATTESTING_SET_LIMIT", ATTESTING_SET_LIMIT as u64),
        ("CORE_SIZE", spec.pq.core_size),
        ("ORBIT_SIZE", spec.pq.orbit_size),
        (
            "UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY",
            spec.pq.unregistered_validator_withdrawability_delay,
        ),
        ("ATTESTATION_SUBNET_COUNT_IZAR", spec.pq.subnet_count),
        ("SUBNETS_PER_NODE_IZAR", spec.pq.subnets_per_node),
    ]
}
