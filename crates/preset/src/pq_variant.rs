use crate::MAX_COMMITTEES_PER_SLOT;

pub const MAX_COMMITTEES_PER_SLOT_PQ: usize = MAX_COMMITTEES_PER_SLOT;
pub const ATTESTATION_SUBNETS_PQ: usize = 16;
pub const PQ_FORK_VERSION: [u8; 4] = [0xe0, 0, 0, 0];
pub const MINIMAL_PQ_FORK_VERSION: [u8; 4] = [0xe0, 0, 0, 1];
