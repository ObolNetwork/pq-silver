use silver_ssz::ssz_view::{VRF_TREE_DEPTH, XMSS_PUBKEY_SIZE};

use super::*;
use crate::xmss::SignatureCheck;

/// A BLS key's first byte has its compression flag set.
fn legacy_key() -> BLSPubkey {
    let mut key = [0x11; 48];
    key[0] = 0xa5;
    key
}

fn node(hex: &str) -> VRFNode {
    hex::decode(hex).unwrap().try_into().unwrap()
}

#[test]
fn requests_name_xmss_keys_by_their_key_suffix() {
    let xmss = xmss_pubkey_padded(&[0x22; XMSS_PUBKEY_SIZE]);
    assert!(!KeyScheme::Xmss.is_legacy(&xmss));
    assert!(KeyScheme::Xmss.is_legacy(&legacy_key()));
    assert!(!KeyScheme::Bls.is_legacy(&legacy_key()), "a BLS registry has no legacy keys");

    assert_eq!(
        KeyScheme::Xmss.request_pubkey(&legacy_key()),
        xmss_pubkey_padded(&[0x11; XMSS_PUBKEY_SIZE])
    );
    assert_eq!(KeyScheme::Bls.request_pubkey(&legacy_key()), legacy_key());
}

/// Independent SHAKE256 results from Python hashlib.
#[test]
fn legacy_deposit_keys_are_domain_separated_and_validator_deposits_bind_credentials() {
    let pk = legacy_key();
    let xmss =
        node("65f9e654f6b6e3b1a1967257162bf95c019c2a82cdecda948280f60050905f6a37d81ef8d2f31191");
    let vrf_root =
        node("e202890c2cdbb75df495d40801814eeb32cfaea44f0116d86c6d814a5e6676705dfd1b01c9619617");
    let deposit =
        node("8dee46e0d94bbfd6f0d77739ff5c6844ef96747d060061edea27f0e9dfe6ce7c88e49fbd8e025fc8");
    let credentials = [0x44; 32];

    assert_eq!(KeyScheme::Xmss.deposit_pubkey(&pk), xmss_pubkey_padded(&xmss));
    assert_eq!(deposit_vrf_root(&pk, &[0x33; 96]), vrf_root);
    assert_eq!(
        KeyScheme::Xmss.validator_deposit_pubkey(&pk, &credentials),
        xmss_pubkey_padded(&deposit)
    );
    assert_ne!(
        KeyScheme::Xmss.validator_deposit_pubkey(&pk, &[0; 32]),
        xmss_pubkey_padded(&deposit)
    );
    assert_eq!(KeyScheme::Bls.validator_deposit_pubkey(&pk, &credentials), pk);

    let fresh = xmss_pubkey_padded(&[0x22; XMSS_PUBKEY_SIZE]);
    assert_eq!(KeyScheme::Xmss.deposit_pubkey(&fresh), fresh);
    assert_eq!(KeyScheme::Xmss.validator_deposit_pubkey(&fresh, &credentials), fresh);
    assert_eq!(deposit_vrf_root(&fresh, &[0x33; 96]), [0x33; VRF_NODE_SIZE]);
}

/// leanVM 0.24's known root for two slots spanning the secret-batch boundary.
#[test]
fn vrf_proofs_reveal_the_secret_their_slot_commits_to() {
    let seed = keccak256::hash(b"leanxmss vrf test");
    let key = lean_vrf::VrfKey::pruned(seed, 1023..=1024).unwrap();
    let root =
        node("2ee5c79df70d71f385d5d79a3736420c02d2dcb26b8f2724806d3837ddc4df028726d0db25c03f4b");
    assert_eq!(key.root(), root);
    for slot in [1023, 1024] {
        let nodes = key.proof(slot).unwrap();
        let proof: &VRFProof = nodes.as_flattened().try_into().unwrap();
        let slot = u64::from(slot);
        assert_eq!(vrf_secret(proof), &nodes[0]);
        assert!(SignatureCheck::is_valid_vrf_proof(proof, slot, &root));
        assert!(!SignatureCheck::is_valid_vrf_proof(proof, slot - 1, &root), "wrong slot");
        assert!(
            !SignatureCheck::is_valid_vrf_proof(proof, slot + (1 << VRF_TREE_DEPTH), &root),
            "high slot bits"
        );
        let mut wrong = *proof;
        wrong[0] ^= 1;
        assert!(!SignatureCheck::is_valid_vrf_proof(&wrong, slot, &root), "wrong secret");
    }
}
