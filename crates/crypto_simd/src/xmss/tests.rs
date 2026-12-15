use lean_xmss::{LeanXmssExpandedSecretKey, Message, PUB_KEY_SIZE, SIG_SIZE, sign};

use super::{Item, LANES, leaf_index, verify, verify_batch};

#[derive(Clone)]
pub(super) struct Signed {
    pub key: [u8; PUB_KEY_SIZE],
    pub message: Message,
    pub sig: [u8; SIG_SIZE],
}

impl Signed {
    pub fn item(&self) -> Item<'_> {
        Item {
            public_key: &self.key,
            leaf_index: leaf_index(&self.sig).into(),
            message: &self.message,
            signature: &self.sig,
        }
    }

    pub fn at(index: u32) -> Self {
        let key = LeanXmssExpandedSecretKey::pruned(&[index as u8; 32], index..=index).unwrap();
        let message = [index as u8 ^ 0x5a; 40];
        let sig = sign(&key, &message, index).to_bytes();
        assert_eq!(sig[..4], index.to_le_bytes());
        Self { key: key.public_key().to_bytes(), message, sig }
    }
}

#[test]
fn scalar_and_batch_agree_for_mixed_groups() {
    let mut signed: [Signed; 2 * LANES + 1] = std::array::from_fn(|i| {
        Signed::at(if i % 2 == 0 { u32::MAX - i as u32 } else { i as u32 })
    });
    signed[0].sig[4] ^= 1; // randomizer
    signed[2].sig[24] ^= 1; // chain value
    signed[3].sig[0] ^= 1; // leaf index
    signed[4].sig[SIG_SIZE - 1] ^= 1; // authentication path
    signed[8].message[39] ^= 1;
    signed[10].key[0] ^= 1;
    let mut items = signed.each_ref().map(Signed::item);
    items[13].leaf_index += 1 << 32;
    let expected = items.map(|it| verify(it.public_key, it.leaf_index, it.message, it.signature));
    assert_eq!(expected, std::array::from_fn(|i| !matches!(i, 0 | 2 | 3 | 4 | 8 | 10 | 13)));
    for n in 0..=items.len() {
        let mut valid = [false; 2 * LANES + 1];
        verify_batch(&items[..n], &mut valid[..n]);
        assert_eq!(valid[..n], expected[..n], "group length {n}");
    }
}
