pub use silver_preset::MAX_COMMITTEES_PER_SLOT_PQ;

use super::{
    ATTESTATION_DATA_SIZE, AttestationDataView, BEACON_BLOCK_FIXED, BEACON_BLOCK_HEADER_SIZE,
    BYTES_PER_KZG_COMMITMENT, DEPOSIT_SIZE, ETH1_DATA_SIZE, EXECUTION_PAYLOAD_BID_MAX,
    EXECUTION_PAYLOAD_BID_MIN, EXECUTION_PAYLOAD_ENVELOPE_MIN, ExecutionPayloadBidView,
    ExecutionPayloadEnvelopeView, ExecutionPayloadView, MAX_ATTESTER_SLASHINGS_ELECTRA,
    MAX_BLOB_COMMITMENTS_PER_BLOCK, MAX_PAYLOAD_SIZE, MAX_PROPOSER_SLASHINGS,
    MAX_VALIDATORS_PER_COMMITTEE, PAYLOAD_ATTESTATION_DATA_SIZE, PROPOSER_PREFERENCES_SIZE, fixed,
    fixed_list_ok, offsets_ok, u32_le, u64_le, variable_field, variable_list_len,
};
use crate::{
    body_offsets::{BlockBodyError, OperationKind},
    ssz_hash_pq::ExecutionRequestsPqView,
};

pub const XMSS_SIGNATURE_SIZE: usize = 2404;
pub const XMSS_PUBKEY_SIZE: usize = 32;
pub const VRF_TREE_DEPTH: usize = 31;
pub const VRF_PROOF_SIZE: usize = (VRF_TREE_DEPTH + 1) * 32;

pub const MAX_ATTESTING_INDICES_PQ: usize =
    MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT_PQ;
pub const MAX_ATTESTATIONS_PQ: usize = 16;
pub const MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD: usize = 64;
pub const MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD: usize = 4;
pub const MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD: usize = 16;

pub type XMSSSignature = [u8; XMSS_SIGNATURE_SIZE];
pub type XMSSPubkey = [u8; XMSS_PUBKEY_SIZE];
/// The leaf for a slot followed by its Merkle branch to the VRF root.
pub type VRFProof = [u8; VRF_PROOF_SIZE];

/// Fixed part of `{ message: <variable>, signature: XMSSSignature }`.
pub const SIGNED_PQ_FIXED: usize = 4 + XMSS_SIGNATURE_SIZE;

// -- SingleAttestation (beacon_attestation_{subnet_id}) ---------------
//
// All fixed, 2548B.
//   [0..8)      committee_index
//   [8..16)     attester_index
//   [16..144)   data (AttestationData 128B)
//   [144..2548) signature

pub const SINGLE_ATT_PQ_SIZE: usize = 16 + ATTESTATION_DATA_SIZE + XMSS_SIGNATURE_SIZE;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SingleAttestationPqView;

impl SingleAttestationPqView {
    #[inline]
    pub fn committee_index(buf: &[u8; SINGLE_ATT_PQ_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn attester_index(buf: &[u8; SINGLE_ATT_PQ_SIZE]) -> u64 {
        u64_le(buf, 8)
    }
    #[inline]
    pub fn data(buf: &[u8; SINGLE_ATT_PQ_SIZE]) -> AttestationDataView<'_> {
        AttestationDataView(fixed(buf, 16))
    }
    #[inline]
    pub fn signature(buf: &[u8; SINGLE_ATT_PQ_SIZE]) -> &XMSSSignature {
        fixed(buf, 16 + ATTESTATION_DATA_SIZE)
    }
}

pub const SIGNED_BEACON_BLOCK_HEADER_PQ_SIZE: usize =
    BEACON_BLOCK_HEADER_SIZE + XMSS_SIGNATURE_SIZE;
pub const PROPOSER_SLASHING_PQ_SIZE: usize = 2 * SIGNED_BEACON_BLOCK_HEADER_PQ_SIZE;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct ProposerSlashingPqView;

impl ProposerSlashingPqView {
    #[inline]
    pub fn header_1(buf: &[u8; PROPOSER_SLASHING_PQ_SIZE]) -> &[u8; BEACON_BLOCK_HEADER_SIZE] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn signature_1(buf: &[u8; PROPOSER_SLASHING_PQ_SIZE]) -> &XMSSSignature {
        fixed(buf, BEACON_BLOCK_HEADER_SIZE)
    }
    #[inline]
    pub fn header_2(buf: &[u8; PROPOSER_SLASHING_PQ_SIZE]) -> &[u8; BEACON_BLOCK_HEADER_SIZE] {
        fixed(buf, SIGNED_BEACON_BLOCK_HEADER_PQ_SIZE)
    }
    #[inline]
    pub fn signature_2(buf: &[u8; PROPOSER_SLASHING_PQ_SIZE]) -> &XMSSSignature {
        fixed(buf, SIGNED_BEACON_BLOCK_HEADER_PQ_SIZE + BEACON_BLOCK_HEADER_SIZE)
    }
}

// -- SignedBeaconBlock (beacon_block) ---------------------------------
//
//   [0..4)       offset: message (== 2408)
//   [4..2408)    signature
//   [2408..2416) slot
//   [2416..2424) proposer_index
//   [2424..2456) parent_root
//   [2456..2488) state_root
//   [2488..2492) offset: body (relative to 2408, == 84)
//   [2492..)     body

pub const SIGNED_BEACON_BLOCK_PQ_MIN: usize = SIGNED_PQ_FIXED + BEACON_BLOCK_FIXED;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedBeaconBlockPqView;

impl SignedBeaconBlockPqView {
    #[inline]
    pub fn signature(buf: &[u8]) -> &XMSSSignature {
        fixed(buf, 4)
    }
    /// Serialized `BeaconBlock`.
    #[inline]
    pub fn message(buf: &[u8]) -> &[u8] {
        &buf[SIGNED_PQ_FIXED..]
    }
    #[inline]
    pub fn slot(buf: &[u8]) -> u64 {
        u64_le(buf, SIGNED_PQ_FIXED)
    }
    #[inline]
    pub fn proposer_index(buf: &[u8]) -> u64 {
        u64_le(buf, SIGNED_PQ_FIXED + 8)
    }
    #[inline]
    pub fn parent_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, SIGNED_PQ_FIXED + 16)
    }
    #[inline]
    pub fn state_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, SIGNED_PQ_FIXED + 48)
    }
    #[inline]
    pub fn body(buf: &[u8]) -> &[u8] {
        &buf[SIGNED_BEACON_BLOCK_PQ_MIN..]
    }

    /// Pins the two offsets the accessors hardcode. The body is checked on
    /// its own by [`BeaconBlockBodyPqView::check_canonical`].
    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() >= SIGNED_BEACON_BLOCK_PQ_MIN &&
            buf.len() <= MAX_PAYLOAD_SIZE &&
            u32_le(buf, 0) as usize == SIGNED_PQ_FIXED &&
            u32_le(buf, SIGNED_PQ_FIXED + 80) as usize == BEACON_BLOCK_FIXED
    }

    /// [`Self::check_size`], plus bounds for the bid accessors below.
    pub fn check_bid_size(buf: &[u8]) -> bool {
        if !Self::check_size(buf) {
            return false;
        }
        let body = Self::body(buf);
        if body.len() < BEACON_BLOCK_BODY_PQ_FIXED ||
            !offsets_ok(
                body,
                &BeaconBlockBodyPqView::VARIABLE_OFFSETS,
                BEACON_BLOCK_BODY_PQ_FIXED,
            )
        {
            return false;
        }
        let signed_bid = BeaconBlockBodyPqView::signed_execution_payload_bid(body);
        SignedExecutionPayloadBidPqView::check_size(signed_bid) &&
            ExecutionPayloadBidView::check_size(SignedExecutionPayloadBidPqView::message(
                signed_bid,
            ))
    }

    /// Serialized `ExecutionPayloadBid`.
    #[inline]
    pub fn bid(buf: &[u8]) -> &[u8] {
        let body = Self::body(buf);
        SignedExecutionPayloadBidPqView::message(
            BeaconBlockBodyPqView::signed_execution_payload_bid(body),
        )
    }
}

// -- BeaconBlockBody --------------------------------------------------
//
// ProgressiveContainer of width 14; the inactive `voluntary_exits`,
// `sync_aggregate`, `bls_to_execution_changes` and `payload_attestations`
// are not serialized. Fixed part 1156B.
//   [0..1024)    randao_reveal (VRFProof)
//   [1024..1096) eth1_data (72B)
//   [1096..1128) graffiti
//   [1128..1132) offset: proposer_slashings
//   [1132..1136) offset: attester_slashings
//   [1136..1140) offset: attestations
//   [1140..1144) offset: deposits
//   [1144..1148) offset: signed_execution_payload_bid
//   [1148..1152) offset: parent_execution_requests
//   [1152..1156) offset: proof
//   [1156..)     variable region

pub const BEACON_BLOCK_BODY_PQ_FIXED: usize = VRF_PROOF_SIZE + ETH1_DATA_SIZE + 32 + 7 * 4;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct BeaconBlockBodyPqView;

impl BeaconBlockBodyPqView {
    pub const VARIABLE_OFFSETS: [usize; 7] = [1128, 1132, 1136, 1140, 1144, 1148, 1152];

    #[inline]
    pub fn randao_reveal(buf: &[u8]) -> &VRFProof {
        fixed(buf, 0)
    }
    #[inline]
    pub fn eth1_data(buf: &[u8]) -> &[u8; ETH1_DATA_SIZE] {
        fixed(buf, VRF_PROOF_SIZE)
    }
    #[inline]
    pub fn graffiti(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, VRF_PROOF_SIZE + ETH1_DATA_SIZE)
    }
    #[inline]
    pub fn proposer_slashings(buf: &[u8]) -> &[u8] {
        Self::field(buf, 0)
    }
    #[inline]
    pub fn attester_slashings(buf: &[u8]) -> &[u8] {
        Self::field(buf, 1)
    }
    #[inline]
    pub fn attestations(buf: &[u8]) -> &[u8] {
        Self::field(buf, 2)
    }
    #[inline]
    pub fn deposits(buf: &[u8]) -> &[u8] {
        Self::field(buf, 3)
    }
    #[inline]
    pub fn signed_execution_payload_bid(buf: &[u8]) -> &[u8] {
        Self::field(buf, 4)
    }
    #[inline]
    pub fn parent_execution_requests(buf: &[u8]) -> &[u8] {
        Self::field(buf, 5)
    }
    #[inline]
    pub fn proof(buf: &[u8]) -> &[u8] {
        Self::field(buf, 6)
    }

    #[inline]
    fn field(buf: &[u8], i: usize) -> &[u8] {
        debug_assert!(offsets_ok(buf, &Self::VARIABLE_OFFSETS, BEACON_BLOCK_BODY_PQ_FIXED));
        variable_field(buf, &Self::VARIABLE_OFFSETS, i)
    }

    /// Progressive lists carry no type-level bound, so counts are left to
    /// [`Self::check_operation_limits`].
    pub fn check_canonical(body: &[u8]) -> bool {
        const UNCAPPED: usize = usize::MAX;
        body.len() >= BEACON_BLOCK_BODY_PQ_FIXED &&
            offsets_ok(body, &Self::VARIABLE_OFFSETS, BEACON_BLOCK_BODY_PQ_FIXED) &&
            fixed_list_ok(Self::proposer_slashings(body), PROPOSER_SLASHING_PQ_SIZE, UNCAPPED) &&
            Self::attestations(body).is_empty() &&
            Self::attester_slashings(body).is_empty() &&
            fixed_list_ok(Self::deposits(body), DEPOSIT_SIZE, UNCAPPED) &&
            SignedExecutionPayloadBidPqView::check_canonical(Self::signed_execution_payload_bid(
                body,
            )) &&
            ExecutionRequestsPqView::check_canonical(Self::parent_execution_requests(body)) &&
            Self::proof(body).is_empty()
    }

    /// Spec `verify_block_body_operation_limits`, plus
    /// `verify_execution_requests_limits` on the parent requests.
    pub fn check_operation_limits(body: &[u8]) -> Result<(), BlockBodyError> {
        debug_assert!(Self::check_canonical(body));
        OperationKind::ProposerSlashings.check_count(
            Self::proposer_slashings(body).len() / PROPOSER_SLASHING_PQ_SIZE,
            MAX_PROPOSER_SLASHINGS,
        )?;
        OperationKind::AttesterSlashings.check_count(
            variable_list_len(Self::attester_slashings(body)),
            MAX_ATTESTER_SLASHINGS_ELECTRA,
        )?;
        OperationKind::Attestations
            .check_count(variable_list_len(Self::attestations(body)), MAX_ATTESTATIONS_PQ)?;
        OperationKind::Deposits.check_count(Self::deposits(body).len() / DEPOSIT_SIZE, 0)?;
        ExecutionRequestsPqView::check_counts(Self::parent_execution_requests(body))?;
        Ok(())
    }
}

pub const SIGNED_EXECUTION_PAYLOAD_BID_PQ_MIN: usize = SIGNED_PQ_FIXED + EXECUTION_PAYLOAD_BID_MIN;
pub const SIGNED_EXECUTION_PAYLOAD_BID_PQ_MAX: usize = SIGNED_PQ_FIXED + EXECUTION_PAYLOAD_BID_MAX;
const _: () = assert!(
    SIGNED_EXECUTION_PAYLOAD_BID_PQ_MAX == 199_240,
    "MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE_PQ"
);

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedExecutionPayloadBidPqView;

impl SignedExecutionPayloadBidPqView {
    #[inline]
    pub fn signature(buf: &[u8]) -> &XMSSSignature {
        fixed(buf, 4)
    }
    /// Serialized `ExecutionPayloadBid`.
    #[inline]
    pub fn message(buf: &[u8]) -> &[u8] {
        &buf[SIGNED_PQ_FIXED..]
    }
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() >= SIGNED_EXECUTION_PAYLOAD_BID_PQ_MIN &&
            buf.len() <= SIGNED_EXECUTION_PAYLOAD_BID_PQ_MAX &&
            u32_le(buf, 0) as usize == SIGNED_PQ_FIXED
    }

    pub fn check_canonical(buf: &[u8]) -> bool {
        Self::check_size(buf) &&
            ExecutionPayloadBidView::check_size(Self::message(buf)) &&
            fixed_list_ok(
                ExecutionPayloadBidView::blob_kzg_commitments(Self::message(buf)),
                BYTES_PER_KZG_COMMITMENT,
                MAX_BLOB_COMMITMENTS_PER_BLOCK,
            )
    }
}

// -- SignedExecutionPayloadEnvelope (execution_payload) ---------------
//
//   [0..4)    offset: message (== 2408)
//   [4..2408) signature
//   [2408..)  message (ExecutionPayloadEnvelope, PQ ExecutionRequests)

pub const SIGNED_EXECUTION_PAYLOAD_ENVELOPE_PQ_MIN: usize =
    SIGNED_PQ_FIXED + EXECUTION_PAYLOAD_ENVELOPE_MIN;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedExecutionPayloadEnvelopePqView;

impl SignedExecutionPayloadEnvelopePqView {
    #[inline]
    pub fn signature(buf: &[u8]) -> &XMSSSignature {
        fixed(buf, 4)
    }
    /// Serialized `ExecutionPayloadEnvelope`.
    #[inline]
    pub fn message(buf: &[u8]) -> &[u8] {
        &buf[SIGNED_PQ_FIXED..]
    }
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() >= SIGNED_EXECUTION_PAYLOAD_ENVELOPE_PQ_MIN &&
            buf.len() <= MAX_PAYLOAD_SIZE &&
            u32_le(buf, 0) as usize == SIGNED_PQ_FIXED
    }

    pub fn check_canonical(buf: &[u8]) -> bool {
        if !Self::check_size(buf) {
            return false;
        }
        let message = Self::message(buf);
        ExecutionPayloadEnvelopeView::check_size(message) &&
            ExecutionPayloadView::check_canonical_gloas(ExecutionPayloadEnvelopeView::payload(
                message,
            )) &&
            ExecutionRequestsPqView::check_canonical(
                ExecutionPayloadEnvelopeView::execution_requests(message),
            )
    }
}

// -- PayloadAttestationMessage (payload_attestation_message) ----------
//
// All fixed, 2454B.
//   [0..8)     validator_index
//   [8..50)    data (PayloadAttestationData 42B)
//   [50..2454) signature

pub const PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE: usize =
    8 + PAYLOAD_ATTESTATION_DATA_SIZE + XMSS_SIGNATURE_SIZE;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct PayloadAttestationMessagePqView;

impl PayloadAttestationMessagePqView {
    #[inline]
    pub fn validator_index(buf: &[u8; PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn data(
        buf: &[u8; PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE],
    ) -> &[u8; PAYLOAD_ATTESTATION_DATA_SIZE] {
        fixed(buf, 8)
    }
    #[inline]
    pub fn signature(buf: &[u8; PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE]) -> &XMSSSignature {
        fixed(buf, 8 + PAYLOAD_ATTESTATION_DATA_SIZE)
    }
}

// -- SignedProposerPreferences (proposer_preferences) -----------------
//
// All fixed, 2480B: message(76) + signature(2404).

pub const SIGNED_PROPOSER_PREFERENCES_PQ_SIZE: usize =
    PROPOSER_PREFERENCES_SIZE + XMSS_SIGNATURE_SIZE;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedProposerPreferencesPqView;

impl SignedProposerPreferencesPqView {
    #[inline]
    pub fn message(
        buf: &[u8; SIGNED_PROPOSER_PREFERENCES_PQ_SIZE],
    ) -> &[u8; PROPOSER_PREFERENCES_SIZE] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn signature(buf: &[u8; SIGNED_PROPOSER_PREFERENCES_PQ_SIZE]) -> &XMSSSignature {
        fixed(buf, PROPOSER_PREFERENCES_SIZE)
    }
}

// -- ValidatorPreregistrationRequest (ExecutionRequests element) ------
//   [0..32)  pubkey
//   [32..64) withdrawal_credentials
//   [64..96) vrf_root

pub const VALIDATOR_PREREGISTRATION_REQUEST_SIZE: usize = XMSS_PUBKEY_SIZE + 32 + 32;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct ValidatorPreregistrationRequestView;

impl ValidatorPreregistrationRequestView {
    #[inline]
    pub fn pubkey(buf: &[u8; VALIDATOR_PREREGISTRATION_REQUEST_SIZE]) -> &XMSSPubkey {
        fixed(buf, 0)
    }
    #[inline]
    pub fn withdrawal_credentials(buf: &[u8; VALIDATOR_PREREGISTRATION_REQUEST_SIZE]) -> &[u8; 32] {
        fixed(buf, XMSS_PUBKEY_SIZE)
    }
    #[inline]
    pub fn vrf_root(buf: &[u8; VALIDATOR_PREREGISTRATION_REQUEST_SIZE]) -> &[u8; 32] {
        fixed(buf, XMSS_PUBKEY_SIZE + 32)
    }
}

// -- BuilderPreregistrationRequest (ExecutionRequests element) --------
//   [0..32)  pubkey
//   [32..64) withdrawal_credentials

pub const BUILDER_PREREGISTRATION_REQUEST_SIZE: usize = XMSS_PUBKEY_SIZE + 32;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct BuilderPreregistrationRequestView;

impl BuilderPreregistrationRequestView {
    #[inline]
    pub fn pubkey(buf: &[u8; BUILDER_PREREGISTRATION_REQUEST_SIZE]) -> &XMSSPubkey {
        fixed(buf, 0)
    }
    #[inline]
    pub fn withdrawal_credentials(buf: &[u8; BUILDER_PREREGISTRATION_REQUEST_SIZE]) -> &[u8; 32] {
        fixed(buf, XMSS_PUBKEY_SIZE)
    }
}

// -- VoluntaryExitRequest (ExecutionRequests element) -----------------
//   [0..32) pubkey

pub const VOLUNTARY_EXIT_REQUEST_SIZE: usize = XMSS_PUBKEY_SIZE;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct VoluntaryExitRequestView;

impl VoluntaryExitRequestView {
    #[inline]
    pub fn pubkey(buf: &[u8; VOLUNTARY_EXIT_REQUEST_SIZE]) -> &XMSSPubkey {
        buf
    }
}
