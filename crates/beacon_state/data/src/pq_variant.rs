pub use silver_crypto_simd::xmss::LANES;
use silver_crypto_simd::xmss::{Item, leaf_index, verify, verify_batch};
use silver_ssz::ssz_view::{
    VRF_NODE_SIZE, VRFNode, VRFProof, XMSS_PUBKEY_SIZE, XMSS_SIGNATURE_SIZE, padded_signing_root,
};

use crate::{MIN_ATTESTATION_INCLUSION_DELAY, types::Slot, xmss::SignatureCheck};

impl SignatureCheck<'_> {
    const NEVER_VALID: Self = Self {
        public_key: &[0; XMSS_PUBKEY_SIZE],
        signing_root: [0; 32],
        signature: &[0; XMSS_SIGNATURE_SIZE],
    };
    pub fn verify(&self) -> bool {
        verify(
            self.public_key,
            leaf_index(self.signature).into(),
            &padded_signing_root(&self.signing_root),
            self.signature,
        )
    }

    pub fn verify_batch(checks: impl IntoIterator<Item = Self>, valid: &mut [bool]) {
        let mut checks = checks.into_iter();
        for valid in valid.chunks_mut(LANES) {
            let group: [Self; LANES] = std::array::from_fn(|lane| {
                checks.next().filter(|_| lane < valid.len()).unwrap_or(Self::NEVER_VALID)
            });
            let roots = group.map(|check| padded_signing_root(&check.signing_root));
            let items: [Item; LANES] = std::array::from_fn(|lane| Item {
                public_key: group[lane].public_key,
                leaf_index: leaf_index(group[lane].signature).into(),
                message: &roots[lane],
                signature: group[lane].signature,
            });
            verify_batch(&items[..valid.len()], valid);
        }
        debug_assert!(checks.next().is_none());
    }

    /// The SSZ vector stores the secret followed by 32 siblings. The leaf
    /// commits to all 64 slot bits, even though only 32 select the path.
    pub fn is_valid_vrf_proof(proof: &VRFProof, slot: Slot, vrf_root: &VRFNode) -> bool {
        const _: () = assert!(size_of::<VRFProof>() == size_of::<lean_vrf::VrfProof>());
        let nodes = proof.as_chunks::<VRF_NODE_SIZE>().0;
        lean_vrf::verify_vrf_proof(vrf_root, slot, nodes.try_into().unwrap())
    }
}

pub use silver_preset::pq_variant::IZAR_FORK_VERSION;
pub const MIN_ATTESTATION_INCLUSION_DELAY_PQ: Slot = MIN_ATTESTATION_INCLUSION_DELAY;

mod attesting_sets;
pub use attesting_sets::{AttestingSet, StateTail};

#[cfg(any(test, feature = "test-util"))]
pub mod test_signing {
    use lean_xmss::LeanXmssExpandedSecretKey;
    use silver_ssz::ssz_view::{XMSSPubkey, XMSSSignature, padded_signing_root};

    /// Pruned keys for local test duties, including API fixtures around epoch
    /// 300.
    pub struct SecretKey(LeanXmssExpandedSecretKey);

    impl SecretKey {
        pub fn new(seed: &[u8; 32]) -> Self {
            Self(LeanXmssExpandedSecretKey::pruned(seed, 0..=511).unwrap())
        }

        pub fn public_key(&self) -> XMSSPubkey {
            self.0.public_key().to_bytes()
        }

        pub fn sign(&self, root: &[u8; 32], index: u32) -> XMSSSignature {
            lean_xmss::sign(&self.0, &padded_signing_root(root), index).to_bytes()
        }
    }
}
