#![cfg(feature = "ef_tests")]

use std::fs;

use serde::Deserialize;
use silver_common::ssz_view::{XMSSPubkey, XMSSSignature};
use silver_crypto_simd::xmss;

mod ef_common;

#[derive(Deserialize)]
struct Vector {
    input: Input,
    output: bool,
}

#[derive(Deserialize)]
struct Input {
    pubkey: String,
    message: String,
    signature: String,
}

fn decode(s: &str) -> Vec<u8> {
    hex::decode(s.strip_prefix("0x").unwrap()).unwrap()
}

#[test]
fn pq_xmss_verify() {
    let dir = ef_common::spec_tests_dir().join("tests/general/pq/xmss/verify");
    let cases = ef_common::iter_test_cases(&dir);
    assert_eq!(cases.len(), 8, "expected all pinned XMSS cases, run make pq");
    for (name, path) in cases {
        let yaml = fs::read_to_string(path.join("data.yaml")).unwrap();
        let Vector { input, output } = serde_yml::from_str(&yaml).unwrap();
        let key: XMSSPubkey = decode(&input.pubkey).try_into().unwrap();
        let message = decode(&input.message).try_into().unwrap();
        let bytes = decode(&input.signature);
        let verified = <&XMSSSignature>::try_from(bytes.as_slice())
            .is_ok_and(|sig| xmss::verify(&key, xmss::leaf_index(sig).into(), &message, sig));
        assert_eq!(verified, output, "{name}");
    }
}
