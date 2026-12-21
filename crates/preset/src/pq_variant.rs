//! Orbit parameters from consensus-specs/pq-orbit, 9954c20c.
use crate::MAX_COMMITTEES_PER_SLOT;

pub const MAX_COMMITTEES_PER_SLOT_PQ: usize = MAX_COMMITTEES_PER_SLOT;
pub const ATTESTATION_SUBNETS_PQ: usize = 1;
// `IZAR_FORK_VERSION`. A spec-literal run of `upgrade_to_izar` then
// `upgrade_to_pq` ends on `PQ_FORK_VERSION = 0xef000000` instead.
pub const PQ_FORK_VERSION: [u8; 4] = [0x09, 0, 0, 0];
pub const MINIMAL_PQ_FORK_VERSION: [u8; 4] = [0x09, 0, 0, 1];
pub const ATTESTING_SET_EPOCHS: usize = 3;
pub const ATTESTING_SET_LIMIT: usize = 16_384;
pub const MAX_ATTESTATIONS_PQ: usize = 16;
pub const PTC_SIZE_PQ: usize = if cfg!(feature = "minimal") { 8 } else { 32 };
pub const MAX_ATTESTER_SLASHINGS_PQ: usize = if cfg!(feature = "minimal") { 32 } else { 64 };
pub const MAX_ATTESTATION_SIGNATURES_PER_BLOCK: usize =
    if cfg!(feature = "minimal") { 128 } else { 1024 };
pub const MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK: usize =
    if cfg!(feature = "minimal") { 64 } else { 128 };
pub const MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK: usize =
    if cfg!(feature = "minimal") { 16 } else { 128 };
