//! Izar parameters from consensus-specs v1.7.3.
use crate::MAX_COMMITTEES_PER_SLOT;

pub const MAX_COMMITTEES_PER_SLOT_PQ: usize = MAX_COMMITTEES_PER_SLOT;
pub const ATTESTATION_SUBNET_COUNT_IZAR: usize = 1;
pub const IZAR_FORK_VERSION: [u8; 4] = [0x09, 0, 0, 0];
pub const MINIMAL_IZAR_FORK_VERSION: [u8; 4] = [0x09, 0, 0, 1];
pub const ATTESTING_SET_EPOCHS: usize = 3;
pub const ATTESTING_SET_LIMIT: usize = 16_384;
pub const MAX_ATTESTATIONS_IZAR: usize = 16;
pub const PTC_SIZE_IZAR: usize = if cfg!(feature = "minimal") { 8 } else { 32 };
pub const MAX_ATTESTER_SLASHINGS_IZAR: usize = if cfg!(feature = "minimal") { 32 } else { 64 };
pub const MAX_ATTESTATION_SIGNATURES_PER_BLOCK: usize =
    if cfg!(feature = "minimal") { 128 } else { 1024 };
pub const MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK: usize =
    if cfg!(feature = "minimal") { 64 } else { 128 };
pub const MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK: usize =
    if cfg!(feature = "minimal") { 16 } else { 128 };
