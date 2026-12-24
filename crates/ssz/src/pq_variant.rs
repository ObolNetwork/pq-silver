pub use silver_preset::{
    MAX_COMMITTEES_PER_SLOT_PQ,
    pq_variant::{
        MAX_ATTESTATION_SIGNATURES_PER_BLOCK, MAX_ATTESTATIONS_IZAR,
        MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK, MAX_ATTESTER_SLASHINGS_IZAR,
        MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK,
    },
};

use crate::{
    block_body::BeaconBlockBodyPq,
    body_offsets::{BlockBodyError, OperationKind, VariableField, field},
    merkle::B256,
    progressive::ProgressiveContainer,
    ssz_view::{
        ATTESTATION_DATA_SIZE, AttestationDataView, AttestationView, BeaconBlockBodyPqView,
        COMMITTEE_BITS_SIZE, MAX_VALIDATORS_PER_COMMITTEE, bitlist_ok, bitvector_ok, fixed_list_ok,
        offsets_ok, variable_field, variable_list_items, variable_list_ok,
    },
};

pub const XMSS_SIGNATURE_SIZE: usize = 2264;
pub const XMSS_PUBKEY_SIZE: usize = 40;
pub const VRF_TREE_DEPTH: usize = 32;
pub const VRF_NODE_SIZE: usize = XMSS_PUBKEY_SIZE;
pub const VRF_PROOF_SIZE: usize = (VRF_TREE_DEPTH + 1) * VRF_NODE_SIZE;
pub const SIGNING_ROOT_PADDING: usize = XMSS_PUBKEY_SIZE - size_of::<B256>();
pub const XMSS_DEPOSIT_PREFIX_LEN: usize = 48 - XMSS_PUBKEY_SIZE;
pub const XMSS_DEPOSIT_PREFIX: [u8; XMSS_DEPOSIT_PREFIX_LEN] = [0; XMSS_DEPOSIT_PREFIX_LEN];

const _: () = assert!(XMSS_DEPOSIT_PREFIX.len() + XMSS_PUBKEY_SIZE == 48);

pub const VALIDATOR_PQ_DATA_SIZE: usize = XMSS_PUBKEY_SIZE + VRF_NODE_SIZE;
pub const BUILDER_PQ_DATA_SIZE: usize = XMSS_PUBKEY_SIZE;

pub type XMSSSignature = [u8; XMSS_SIGNATURE_SIZE];
pub type XMSSPubkey = [u8; XMSS_PUBKEY_SIZE];
pub type VRFNode = [u8; VRF_NODE_SIZE];
pub type VRFProof = [u8; VRF_PROOF_SIZE];
pub type SigningRoot = [u8; size_of::<B256>() + SIGNING_ROOT_PADDING];

pub fn padded_signing_root(root: &B256) -> SigningRoot {
    let mut padded = [0; size_of::<SigningRoot>()];
    padded[..root.len()].copy_from_slice(root);
    padded
}

pub const MAX_ATTESTING_INDICES_PQ: usize =
    MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT_PQ;
pub const BODY_WIDTH: usize = 13;
pub(crate) const FIELD_SLOTS: usize = 9;
const FIRST_OFFSET: usize = VRF_PROOF_SIZE + size_of::<B256>();
const PQ_AT: [usize; 5] =
    [FIRST_OFFSET, FIRST_OFFSET + 4, FIRST_OFFSET + 8, FIRST_OFFSET + 12, FIRST_OFFSET + 16];
pub const BEACON_BLOCK_BODY_PQ_FIXED: usize = FIRST_OFFSET + PQ_AT.len() * 4;

pub(crate) const PQ_FIELDS: [VariableField; 5] = [
    field("proposer_slashings", 0, PQ_AT[0]),
    field("attester_slashings", 1, PQ_AT[1]),
    field("attestations", 2, PQ_AT[2]),
    field("signed_execution_payload_bid", 6, PQ_AT[3]),
    field("parent_execution_requests", 8, PQ_AT[4]),
];

impl BeaconBlockBodyPq<'_> {
    pub(crate) fn variable_fields(&self) -> [&[u8]; 5] {
        assert!(self.tail.is_empty());
        [
            self.proposer_slashings,
            self.attester_slashings,
            self.attestations,
            self.signed_execution_payload_bid,
            self.parent_execution_requests,
        ]
    }
}

impl BeaconBlockBodyPqView {
    pub const VARIABLE_OFFSETS: [usize; PQ_AT.len()] = PQ_AT;

    pub fn check_variant_fields(body: &[u8]) -> bool {
        AttesterSlashingPqView::check_list(Self::attester_slashings(body)) &&
            AttestationPqView::check_list(Self::attestations(body))
    }

    /// Stateless limits, shared by block gossip and processing. Call after
    /// checking canonical SSZ. Counting orbit members requires the target
    /// state.
    pub fn has_valid_signature_counts(body: &[u8]) -> bool {
        Self::check_signature_counts(body).is_ok()
    }

    pub(crate) fn check_signature_counts(body: &[u8]) -> Result<usize, BlockBodyError> {
        let mut slashings = 0;
        for evidence in variable_list_items(Self::attester_slashings(body)) {
            for indexed in [
                AttesterSlashingPqView::attestation_1(evidence),
                AttesterSlashingPqView::attestation_2(evidence),
            ] {
                let indices = IndexedAttestationPqView::indices(indexed).len();
                if indices != IndexedAttestationPqView::signatures(indexed).len() {
                    return Err(BlockBodyError::SignatureCountMismatch);
                }
                slashings += indices;
            }
        }
        OperationKind::AttesterSlashingSignatures
            .check_count(slashings, MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK)?;
        let mut votes = 0;
        for vote in variable_list_items(Self::attestations(body)) {
            let participants = AttestationPqView::signature_count(vote);
            if participants != AttestationPqView::signatures(vote).len() {
                return Err(BlockBodyError::SignatureCountMismatch);
            }
            votes += participants;
        }
        OperationKind::AttestationSignatures
            .check_count(slashings + votes, MAX_ATTESTATION_SIGNATURES_PER_BLOCK)?;
        Ok(votes)
    }

    pub(crate) fn hash_with_tail(_body: &[u8], common: [B256; 7]) -> B256 {
        Self::root_of_active_fields(&common)
    }
}

// Both attestation types start with an offset, the fixed AttestationData
// and an offset to a progressive list of fixed-size XMSS signatures.
const ATTESTATION_OFFSETS: [usize; 2] = [0, 4 + ATTESTATION_DATA_SIZE];
pub const INDEXED_ATTESTATION_PQ_FIXED: usize = 8 + ATTESTATION_DATA_SIZE;
pub const ATTESTATION_PQ_FIXED: usize = INDEXED_ATTESTATION_PQ_FIXED + COMMITTEE_BITS_SIZE;

fn attestation_fields_ok(buf: &[u8], fixed: usize) -> bool {
    buf.len() >= fixed &&
        offsets_ok(buf, &ATTESTATION_OFFSETS, fixed) &&
        fixed_list_ok(
            variable_field(buf, &ATTESTATION_OFFSETS, 1),
            XMSS_SIGNATURE_SIZE,
            MAX_ATTESTING_INDICES_PQ,
        )
}

pub struct AttestationPqView;

impl AttestationPqView {
    pub fn check_canonical(buf: &[u8]) -> bool {
        attestation_fields_ok(buf, ATTESTATION_PQ_FIXED) &&
            bitvector_ok(Self::committee_bits(buf), MAX_COMMITTEES_PER_SLOT_PQ) &&
            bitlist_ok(Self::aggregation_bits(buf), MAX_ATTESTING_INDICES_PQ)
    }

    pub fn check_list(buf: &[u8]) -> bool {
        variable_list_ok(buf, usize::MAX, Self::check_canonical)
    }

    pub fn data(buf: &[u8]) -> AttestationDataView<'_> {
        AttestationView::data(buf)
    }

    pub fn committee_bits(buf: &[u8]) -> &[u8; COMMITTEE_BITS_SIZE] {
        buf[INDEXED_ATTESTATION_PQ_FIXED..ATTESTATION_PQ_FIXED].try_into().unwrap()
    }

    pub fn aggregation_bits(buf: &[u8]) -> &[u8] {
        variable_field(buf, &ATTESTATION_OFFSETS, 0)
    }

    pub fn signatures(buf: &[u8]) -> &[XMSSSignature] {
        variable_field(buf, &ATTESTATION_OFFSETS, 1).as_chunks().0
    }

    /// Count the participating bits, excluding the bitlist length delimiter.
    pub fn signature_count(buf: &[u8]) -> usize {
        Self::aggregation_bits(buf).iter().map(|b| b.count_ones() as usize).sum::<usize>() - 1
    }
}

pub struct IndexedAttestationPqView;

impl IndexedAttestationPqView {
    pub fn check_canonical(buf: &[u8]) -> bool {
        attestation_fields_ok(buf, INDEXED_ATTESTATION_PQ_FIXED) &&
            fixed_list_ok(
                Self::attesting_indices(buf),
                size_of::<u64>(),
                MAX_ATTESTING_INDICES_PQ,
            )
    }

    pub fn data(buf: &[u8]) -> AttestationDataView<'_> {
        AttestationView::data(buf)
    }

    pub fn attesting_indices(buf: &[u8]) -> &[u8] {
        variable_field(buf, &ATTESTATION_OFFSETS, 0)
    }

    pub fn indices(buf: &[u8]) -> impl ExactSizeIterator<Item = u64> {
        Self::attesting_indices(buf).as_chunks().0.iter().copied().map(u64::from_le_bytes)
    }

    pub fn signatures(buf: &[u8]) -> &[XMSSSignature] {
        AttestationPqView::signatures(buf)
    }

    /// Non-cryptographic checks from `is_valid_indexed_attestation` on
    /// canonical SSZ. Index ordering and cardinality are consensus rules.
    pub fn has_valid_indices(buf: &[u8]) -> bool {
        let indices = Self::indices(buf);
        indices.len() != 0 &&
            indices.len() == Self::signatures(buf).len() &&
            indices.is_sorted_by(|a, b| a < b)
    }
}

const SLASHING_OFFSETS: [usize; 2] = [0, 4];
pub const ATTESTER_SLASHING_PQ_MIN: usize = 8 + 2 * INDEXED_ATTESTATION_PQ_FIXED;
/// Largest slashing admissible on gossip, counting both indexed attestations.
pub const ATTESTER_SLASHING_PQ_MAX: usize = ATTESTER_SLASHING_PQ_MIN +
    MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK * (size_of::<u64>() + XMSS_SIGNATURE_SIZE);

pub struct AttesterSlashingPqView;

impl AttesterSlashingPqView {
    pub fn check_canonical(buf: &[u8]) -> bool {
        buf.len() >= ATTESTER_SLASHING_PQ_MIN &&
            offsets_ok(buf, &SLASHING_OFFSETS, 8) &&
            IndexedAttestationPqView::check_canonical(Self::attestation_1(buf)) &&
            IndexedAttestationPqView::check_canonical(Self::attestation_2(buf))
    }

    pub fn check_list(buf: &[u8]) -> bool {
        variable_list_ok(buf, usize::MAX, Self::check_canonical)
    }

    pub fn attestation_1(buf: &[u8]) -> &[u8] {
        variable_field(buf, &SLASHING_OFFSETS, 0)
    }

    pub fn attestation_2(buf: &[u8]) -> &[u8] {
        variable_field(buf, &SLASHING_OFFSETS, 1)
    }

    pub fn signature_count(buf: &[u8]) -> usize {
        IndexedAttestationPqView::indices(Self::attestation_1(buf)).len() +
            IndexedAttestationPqView::indices(Self::attestation_2(buf)).len()
    }
}
