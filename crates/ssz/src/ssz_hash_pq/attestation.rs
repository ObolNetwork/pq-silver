use crate::{
    merkle::{
        B256, ZERO_HASH, bitlist_len, hash_bitlist, hash_concat, hash_fixed_bytes, hash_list,
        hash_uint64_list, hash_variable_list,
    },
    progressive::{ProgressiveContainer, ProgressiveHasher, packed_active_fields},
    ssz_hash::hash_attestation_data,
    ssz_view::{
        AttestationPqView, AttesterSlashingPqView, IndexedAttestationPqView, XMSSSignature,
    },
};

fn signature_list_root(signatures: &[XMSSSignature]) -> B256 {
    hash_list(ProgressiveHasher::new(), signatures.iter().map(|sig| hash_fixed_bytes(sig)))
}

impl ProgressiveContainer for AttestationPqView {
    const ACTIVE_FIELDS: B256 = packed_active_fields(4);
}

impl AttestationPqView {
    pub fn hash_tree_root(buf: &[u8]) -> B256 {
        if !Self::check_canonical(buf) {
            return ZERO_HASH;
        }
        let bits = Self::aggregation_bits(buf);
        Self::progressive_root(&[
            hash_bitlist(ProgressiveHasher::new(), bits, bitlist_len(bits)),
            hash_attestation_data(Self::data(buf).as_bytes()),
            signature_list_root(Self::signatures(buf)),
            hash_fixed_bytes(Self::committee_bits(buf)),
        ])
    }

    pub fn hash_list(buf: &[u8]) -> B256 {
        hash_variable_list(ProgressiveHasher::new(), buf, Self::hash_tree_root)
    }
}

impl ProgressiveContainer for IndexedAttestationPqView {
    const ACTIVE_FIELDS: B256 = packed_active_fields(3);
}

impl IndexedAttestationPqView {
    pub fn hash_tree_root(buf: &[u8]) -> B256 {
        if !Self::check_canonical(buf) {
            return ZERO_HASH;
        }
        let indices = Self::attesting_indices(buf);
        Self::progressive_root(&[
            hash_uint64_list(ProgressiveHasher::new(), indices, indices.len() / size_of::<u64>()),
            hash_attestation_data(Self::data(buf).as_bytes()),
            signature_list_root(Self::signatures(buf)),
        ])
    }
}

impl AttesterSlashingPqView {
    // The outer slashing remains a plain two-field container.
    pub fn hash_tree_root(buf: &[u8]) -> B256 {
        if !Self::check_canonical(buf) {
            return ZERO_HASH;
        }
        hash_concat(
            &IndexedAttestationPqView::hash_tree_root(Self::attestation_1(buf)),
            &IndexedAttestationPqView::hash_tree_root(Self::attestation_2(buf)),
        )
    }

    pub fn hash_list(buf: &[u8]) -> B256 {
        hash_variable_list(ProgressiveHasher::new(), buf, Self::hash_tree_root)
    }
}
