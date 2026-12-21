//! ethereum/lean-xmss reference vectors distributed with the pinned leanVM.
//! The reference stores the leaf index separately. Consensus prepends it in BE.

use std::{collections::HashMap, fs, path::Path};

use lean_xmss::{LeanXmssExpandedSecretKey, sign};

use super::{tests::Signed, verify, verify_batch};

fn vectors() -> Vec<(String, bool, Signed)> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("cryptography-specs-tests/xmss/reference.hex");
    let data = fs::read_to_string(path).expect("run make -C crates/crypto_simd");
    let mut bases: HashMap<&str, Signed> = HashMap::new();
    let mut cases = Vec::new();
    for line in data.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let index = fields[2].parse::<u32>().unwrap();
        let mut signed: Signed = if let Some(base) = fields[3].strip_prefix('@') {
            // Compressed rows patch an earlier case by offset in each field.
            let mut value = bases[base].clone();
            let parts = [&mut value.key[..], &mut value.message[..], &mut value.sig[4..]];
            for (part, patch) in parts.into_iter().zip(&fields[4..]) {
                for run in patch.split(',').filter(|s| *s != "-") {
                    let (offset, bytes) = run.split_once(':').unwrap();
                    let start = usize::from_str_radix(offset, 16).unwrap();
                    hex::decode_to_slice(bytes, &mut part[start..][..bytes.len() / 2]).unwrap();
                }
            }
            value
        } else {
            let mut sig = [0; super::SIGNATURE_LEN];
            hex::decode_to_slice(fields[5], &mut sig[4..]).unwrap();
            Signed {
                key: hex::decode(fields[3]).unwrap().try_into().unwrap(),
                message: hex::decode(fields[4]).unwrap().try_into().unwrap(),
                sig,
            }
        };
        signed.sig[..4].copy_from_slice(&index.to_be_bytes());
        bases.insert(fields[0], signed.clone());
        cases.push((fields[0].to_owned(), fields[1] == "accept", signed));
    }
    assert_eq!(cases.len(), 32);
    cases
}

#[test]
fn verify_vectors() {
    let cases = vectors();
    let good = cases[0].2.item();
    for (name, expected, signed) in &cases {
        let item = signed.item();
        assert_eq!(
            verify(item.public_key, item.leaf_index, item.message, item.signature),
            *expected,
            "{name}"
        );
        let mut valid = [false; 2];
        verify_batch(&[item, good], &mut valid);
        assert_eq!(valid, [*expected, true], "{name}");
    }
}

#[test]
fn sign_vectors() {
    let cases = vectors();
    for (seed, range, indices) in
        [([9; 32], 0..=1023, 0..2), ([7; 32], u32::MAX - 1023..=u32::MAX, 2..4)]
    {
        let sk = LeanXmssExpandedSecretKey::pruned(&seed, range).unwrap();
        for (name, _, signed) in &cases[indices] {
            let index = super::leaf_index(&signed.sig);
            assert_eq!(sk.public_key().to_bytes(), signed.key, "{name}");
            assert_eq!(sign(&sk, &signed.message, index).to_bytes(), signed.sig, "{name}");
        }
    }
}
