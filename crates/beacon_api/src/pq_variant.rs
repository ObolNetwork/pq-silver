use silver_beacon_state_data::SpecConfig;
use silver_preset::{
    PREREGISTRATION_EXPIRY_EPOCHS, PREREGISTRATIONS_LIMIT,
    pq_variant::{
        ATTESTING_SET_EPOCHS, ATTESTING_SET_LIMIT, MAX_ATTESTATION_SIGNATURES_PER_BLOCK,
        MAX_ATTESTATIONS_PQ, MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK, MAX_ATTESTER_SLASHINGS_PQ,
        MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK, PTC_SIZE_PQ,
    },
};

pub(crate) fn configured(spec: &SpecConfig) -> [(&'static str, u64); 15] {
    [
        ("MAX_ATTESTATIONS_PQ", MAX_ATTESTATIONS_PQ as u64),
        ("MAX_ATTESTER_SLASHINGS_PQ", MAX_ATTESTER_SLASHINGS_PQ as u64),
        ("MAX_ATTESTATION_SIGNATURES_PER_BLOCK", MAX_ATTESTATION_SIGNATURES_PER_BLOCK as u64),
        (
            "MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK",
            MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK as u64,
        ),
        (
            "MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK",
            MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK as u64,
        ),
        ("PTC_SIZE_PQ", PTC_SIZE_PQ as u64),
        ("ATTESTING_SET_EPOCHS", ATTESTING_SET_EPOCHS as u64),
        ("ATTESTING_SET_LIMIT", ATTESTING_SET_LIMIT as u64),
        ("PREREGISTRATIONS_LIMIT", PREREGISTRATIONS_LIMIT as u64),
        ("PREREGISTRATION_EXPIRY_EPOCHS", PREREGISTRATION_EXPIRY_EPOCHS),
        ("CORE_SIZE", spec.pq.core_size),
        ("ORBIT_SIZE", spec.pq.orbit_size),
        (
            "UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY",
            spec.pq.unregistered_validator_withdrawability_delay,
        ),
        ("ATTESTATION_SUBNET_COUNT_PQ", spec.pq.subnet_count),
        ("SUBNETS_PER_NODE_PQ", spec.pq.subnets_per_node),
    ]
}
