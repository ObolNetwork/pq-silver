#[cfg(test)]
mod tests {
    #[test]
    fn lean_xmss_known_answer() {
        use silver_crypto_simd::xmss::{Item, leaf_index, verify, verify_batch};

        use crate::ssz_view::{SigningRoot, XMSS_PUBKEY_SIZE, XMSSPubkey, XMSSSignature};

        // ethereum/lean-xmss 627950c, python_key2_4 in leanVM 0.25 reference.hex
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/xmss_kat.json")).unwrap();
        let decode = |name: &str| hex::decode(vector[name].as_str().unwrap()).unwrap();
        let pk: XMSSPubkey = decode("pubkey").try_into().unwrap();
        let mut message: SigningRoot = decode("message").try_into().unwrap();
        let mut signature: XMSSSignature = decode("signature").try_into().unwrap();
        let leaf = vector["leaf_index"].as_u64().unwrap();
        assert_eq!(u64::from(leaf_index(&signature)), leaf);
        assert!(verify(&pk, leaf, &message, &signature));
        let good =
            Item { public_key: &pk, leaf_index: leaf, message: &message, signature: &signature };
        let mut wrong = signature;
        wrong[100] ^= 1;
        let mut valid = [false; 3];
        verify_batch(&[good, Item { signature: &wrong, ..good }, good], &mut valid);
        assert_eq!(valid, [true, false, true]);
        assert!(!verify(&pk, leaf + 1, &message, &signature));
        assert!(!verify(&[0; XMSS_PUBKEY_SIZE], leaf, &message, &signature));
        message[0] ^= 1;
        assert!(!verify(&pk, leaf, &message, &signature));
        message[0] ^= 1;
        *signature.last_mut().unwrap() ^= 1;
        assert!(!verify(&pk, leaf, &message, &signature));
    }
}
