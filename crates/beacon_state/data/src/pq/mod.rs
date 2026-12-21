use keccak256::{Hasher, OUT_LEN};
use silver_ssz::ssz_view::{
    VRF_NODE_SIZE, VRFNode, VRFProof, XMSS_DEPOSIT_PREFIX, XMSS_DEPOSIT_PREFIX_LEN, XMSSPubkey,
};

pub use crate::pq_variant::{MIN_ATTESTATION_INCLUSION_DELAY_PQ, PQ_FORK_VERSION};
use crate::{
    BeaconState, BuildersGroup, EpochState, EpochStateFinalized, FinalizedBuilders,
    FinalizedValidators, Fork, HashFormat, Slot, ValidatorsGroup,
    merkle::hash_fixed_bytes,
    types::{B256, BLSPubkey},
};

/// How a registry's pubkeys are interpreted. Every record keeps the 48-byte
/// form; an XMSS key is `XMSS_DEPOSIT_PREFIX ++ pubkey`, the form EL requests
/// carry, so lookups by request pubkey need no conversion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyScheme {
    Bls,
    Xmss,
}

impl KeyScheme {
    #[inline]
    pub fn pubkey_root(self, pubkey: &BLSPubkey) -> B256 {
        match self {
            Self::Bls => hash_fixed_bytes(pubkey),
            Self::Xmss => hash_fixed_bytes(xmss_pubkey(pubkey)),
        }
    }

    /// Whether a request names a BLS key under a registry of XMSS keys: one
    /// made before the PQ fork.
    #[inline]
    pub fn is_legacy(self, pubkey: &BLSPubkey) -> bool {
        self == Self::Xmss && pubkey[..XMSS_DEPOSIT_PREFIX_LEN] != XMSS_DEPOSIT_PREFIX
    }

    /// Spec `compute_deposit_pubkey` for builders, in the registry's 48-byte
    /// form.
    pub fn deposit_pubkey(self, pubkey: &BLSPubkey) -> BLSPubkey {
        if self.is_legacy(pubkey) {
            xmss_pubkey_padded(&legacy_xmss_pubkey(pubkey))
        } else {
            *pubkey
        }
    }

    /// Spec `compute_validator_deposit_pubkey`. Bind a pending legacy
    /// deposit to its credentials so a different withdrawal address cannot
    /// intercept it by depositing against the same BLS key first.
    pub fn validator_deposit_pubkey(
        self,
        pubkey: &BLSPubkey,
        withdrawal_credentials: &B256,
    ) -> BLSPubkey {
        if self.is_legacy(pubkey) {
            xmss_pubkey_padded(&legacy_hash(&[
                pubkey,
                withdrawal_credentials,
                LEGACY_DEPOSIT_PUBKEY_DOMAIN,
            ]))
        } else {
            *pubkey
        }
    }

    pub fn request_pubkey(self, pubkey: &BLSPubkey) -> BLSPubkey {
        match self {
            Self::Bls => *pubkey,
            Self::Xmss => xmss_pubkey_padded(pubkey[XMSS_DEPOSIT_PREFIX_LEN..].try_into().unwrap()),
        }
    }

    #[inline]
    pub fn public_key(self, pubkey: &BLSPubkey) -> &[u8] {
        match self {
            Self::Bls => pubkey,
            Self::Xmss => &pubkey[XMSS_DEPOSIT_PREFIX_LEN..],
        }
    }
}

const LEGACY_XMSS_PUBKEY_DOMAIN: &[u8] = &[0x00];
const LEGACY_VRF_ROOT_DOMAIN: &[u8] = &[0x01];
const LEGACY_DEPOSIT_PUBKEY_DOMAIN: &[u8] = &[0x02];

/// `keccak256(parts) ‖ Bytes8()`.
fn legacy_hash(parts: &[&[u8]]) -> XMSSPubkey {
    let mut hasher = Hasher::new();
    for part in parts {
        hasher.update(part);
    }
    let mut key = [0; VRF_NODE_SIZE];
    key[..OUT_LEN].copy_from_slice(&hasher.finalize());
    key
}

/// Spec `compute_legacy_xmss_pubkey`.
pub fn legacy_xmss_pubkey(pubkey: &BLSPubkey) -> XMSSPubkey {
    legacy_hash(&[pubkey, LEGACY_XMSS_PUBKEY_DOMAIN])
}

/// Spec `compute_legacy_vrf_root`.
pub fn legacy_vrf_root(pubkey: &BLSPubkey) -> VRFNode {
    legacy_hash(&[pubkey, LEGACY_VRF_ROOT_DOMAIN])
}

pub fn deposit_vrf_root(pubkey: &BLSPubkey, signature: &[u8; 96]) -> VRFNode {
    if KeyScheme::Xmss.is_legacy(pubkey) {
        legacy_vrf_root(pubkey)
    } else {
        signature[..VRF_NODE_SIZE].try_into().unwrap()
    }
}

/// The 48-byte form of an XMSS key.
pub fn xmss_pubkey_padded(pubkey: &XMSSPubkey) -> BLSPubkey {
    let mut padded = [0; 48];
    padded[..XMSS_DEPOSIT_PREFIX_LEN].copy_from_slice(&XMSS_DEPOSIT_PREFIX);
    padded[XMSS_DEPOSIT_PREFIX_LEN..].copy_from_slice(pubkey);
    padded
}

/// The XMSS key inside its 48-byte form.
pub fn xmss_pubkey(padded: &BLSPubkey) -> &XMSSPubkey {
    debug_assert!(padded[..XMSS_DEPOSIT_PREFIX_LEN].iter().all(|&b| b == 0));
    padded[XMSS_DEPOSIT_PREFIX_LEN..].try_into().unwrap()
}

/// The secret `proof` reveals, which the RANDAO mix takes in.
pub fn vrf_secret(proof: &VRFProof) -> &VRFNode {
    proof[..VRF_NODE_SIZE].try_into().unwrap()
}

impl BeaconState {
    #[doc(hidden)]
    pub fn empty_pq_test(slot: Slot) -> Self {
        let epoch = EpochStateFinalized::from_state(EpochState {
            fork: Fork { current_version: PQ_FORK_VERSION, ..Default::default() },
            ..Default::default()
        });
        let mut state = Self::for_test(epoch, &[], slot);
        state.immutable.pq_fork_epoch = 0;
        state.immutable.pq_fork_version = PQ_FORK_VERSION;
        state.validators = ValidatorsGroup::new(
            FinalizedValidators::try_new_xmss(&[]).unwrap(),
            HashFormat::Progressive,
        );
        state.builders =
            BuildersGroup::new(FinalizedBuilders::from_ssz(&[], KeyScheme::Xmss).unwrap());
        state
    }
}

#[cfg(test)]
mod tests;
