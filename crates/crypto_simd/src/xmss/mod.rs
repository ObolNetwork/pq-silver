//! Orbit's 160-bit leanXMSS. The signature carries its own leaf index.
//! leanVM supplies the scalar verifier, signing API and SIMD Keccak backends.

use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature, Message, PUB_KEY_SIZE};

mod batch;
pub use batch::{Item, LANES, verify_batch};
pub use lean_xmss::SIG_SIZE as SIGNATURE_LEN;

#[cfg(test)]
mod bench;
#[cfg(all(test, feature = "spec_vectors"))]
mod spec_vectors;
#[cfg(test)]
mod tests;

/// The four-byte little-endian index embedded in a consensus signature.
pub fn leaf_index(signature: &[u8; SIGNATURE_LEN]) -> u32 {
    u32::from_le_bytes(*signature.first_chunk().unwrap())
}

pub fn verify(
    public_key: &[u8; PUB_KEY_SIZE],
    leaf_index: u64,
    message: &Message,
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    let sig = LeanXmssSignature::from_bytes(signature);
    u64::from(sig.leaf_index()) == leaf_index &&
        lean_xmss::verify(&LeanXmssPublicKey::from_bytes(public_key), message, &sig)
}
