#[cfg(not(feature = "minimal"))]
mod mainnet;
#[cfg(feature = "minimal")]
mod minimal;

#[cfg(not(feature = "minimal"))]
pub use mainnet::*;
#[cfg(feature = "minimal")]
pub use minimal::*;

pub mod pq_variant;
pub use pq_variant::MAX_COMMITTEES_PER_SLOT_PQ;
