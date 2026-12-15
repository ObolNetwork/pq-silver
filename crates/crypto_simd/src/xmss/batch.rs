//! Verify eight independent XMSS signatures together. Each valid WOTS+C
//! codeword leaves the same number of chain steps, though the steps fall
//! on different chains. Keep every lane busy by scheduling its steps in order.

use lean_xmss::{
    LOG_LIFETIME, LeanXmssPublicKey, LeanXmssSignature, Message, PUB_KEY_SIZE, SIG_SIZE,
    internals::{
        Adrs, CHAIN_LEN, Digest, N, PREFIX_LEN, TARGET_SUM, V, chain_adrs, codeword, digest_input,
        node_adrs, pk_public_param, pk_root, sig_chain_values, sig_path, sig_randomizer,
        wots_pk_adrs,
    },
};

pub const LANES: usize = 8;
const STEPS: usize = V * (CHAIN_LEN - 1) - TARGET_SUM;

#[derive(Clone, Copy)]
pub struct Item<'a> {
    pub public_key: &'a [u8; PUB_KEY_SIZE],
    pub leaf_index: u64,
    pub message: &'a Message,
    pub signature: &'a [u8; SIG_SIZE],
}

/// Write one result per input, including when another lane fails verification.
pub fn verify_batch(items: &[Item], out: &mut [bool]) {
    assert_eq!(items.len(), out.len());
    for (items, out) in items.chunks(LANES).zip(out.chunks_mut(LANES)) {
        if let [item] = items {
            out[0] = super::verify(item.public_key, item.leaf_index, item.message, item.signature);
            continue;
        }
        let group = std::array::from_fn(|l| items[l.min(items.len() - 1)]);
        out.copy_from_slice(&verify_group(&group)[..items.len()]);
    }
}

fn hashes<const LEN: usize>(inputs: &[[u8; LEN]; LANES]) -> [keccak256::Hash; LANES] {
    let mut out = [[0; keccak256::OUT_LEN]; LANES];
    keccak256::hash_many(inputs.as_flattened(), LEN, out.as_flattened_mut());
    out
}

/// The tweakable hash, over each lane's public parameter, address and payload.
fn th<const LEN: usize>(
    keys: &[LeanXmssPublicKey; LANES],
    mut fill: impl FnMut(usize, &mut [u8]) -> Adrs,
) -> [Digest; LANES] {
    let mut inputs = [[0; LEN]; LANES];
    for (l, input) in inputs.iter_mut().enumerate() {
        let (prefix, value) = input.split_at_mut(PREFIX_LEN);
        prefix[..N].copy_from_slice(pk_public_param(&keys[l]));
        prefix[N..].copy_from_slice(&fill(l, value));
    }
    hashes(&inputs).map(keccak256::truncate)
}

fn verify_group(items: &[Item; LANES]) -> [bool; LANES] {
    let keys = items.map(|it| LeanXmssPublicKey::from_bytes(it.public_key));
    let sigs = items.map(|it| LeanXmssSignature::from_bytes(it.signature));
    let index = sigs.each_ref().map(LeanXmssSignature::leaf_index);
    let messages = std::array::from_fn(|l| {
        digest_input(
            sig_randomizer(&sigs[l]),
            pk_public_param(&keys[l]),
            pk_root(&keys[l]),
            index[l],
            items[l].message,
        )
    });
    let mut ok = std::array::from_fn(|l| u64::from(index[l]) == items[l].leaf_index);
    let mut steps = [[(0u8, 0u8); LANES]; STEPS];
    for (l, hash) in hashes(&messages).iter().enumerate() {
        let Some(digits) = codeword(hash) else {
            // Invalid lanes can walk arbitrary steps. They never contribute to another
            // lane.
            ok[l] = false;
            continue;
        };
        let mut k = 0;
        for (chain, start) in digits.into_iter().enumerate() {
            for position in start..(CHAIN_LEN - 1) as u8 {
                steps[k][l] = (chain as u8, position);
                k += 1;
            }
        }
        debug_assert_eq!(k, STEPS);
    }
    if !ok.iter().any(|&valid| valid) {
        return ok;
    }

    let mut ends = sigs.each_ref().map(|sig| *sig_chain_values(sig));
    for step in steps {
        let next = th::<{ PREFIX_LEN + N }>(&keys, |l, value| {
            let (chain, position) = step[l];
            value.copy_from_slice(&ends[l][chain as usize]);
            chain_adrs(index[l], chain as usize, position as usize)
        });
        for l in 0..LANES {
            ends[l][step[l].0 as usize] = next[l];
        }
    }
    let mut current = th::<{ PREFIX_LEN + V * N }>(&keys, |l, value| {
        value.copy_from_slice(ends[l].as_flattened());
        wots_pk_adrs(index[l])
    });

    for level in 0..LOG_LIFETIME {
        current = th::<{ PREFIX_LEN + 2 * N }>(&keys, |l, value| {
            let j = index[l] >> level;
            let (left, right) = value.split_at_mut(N);
            let (node, sibling) = if j & 1 == 0 { (left, right) } else { (right, left) };
            node.copy_from_slice(&current[l]);
            sibling.copy_from_slice(&sig_path(&sigs[l])[level]);
            node_adrs(level + 1, j >> 1)
        });
    }
    std::array::from_fn(|l| ok[l] && current[l] == *pk_root(&keys[l]))
}
