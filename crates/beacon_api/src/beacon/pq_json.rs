//! Decode PQ publications into the same SSZ the binary endpoints check and
//! forward. The signature lists retain their wire order, including both sides
//! of a slashing.

use std::borrow::Cow;

use serde::{Deserialize, Deserializer, de::Error};
use serde_json::value::RawValue;
use silver_beacon_state_data::ExecutionPayloadBid;
use silver_common::{
    ForkName,
    block_body::BeaconBlockBodyPq,
    json_fields::{BoundedHex, HexBytes, bytes, each_array_entry, uint64, uint256},
    ssz_view::{
        ATTESTATION_DATA_SIZE, ATTESTATION_PQ_FIXED, BEACON_BLOCK_FIXED, BYTES_PER_BLOB,
        BYTES_PER_KZG_COMMITMENT, BYTES_PER_KZG_PROOF, COMMITTEE_BITS_SIZE,
        EXECUTION_PAYLOAD_ENVELOPE_MIN, EXECUTION_PAYLOAD_FIXED_GLOAS,
        INDEXED_ATTESTATION_PQ_FIXED, MAX_ATTESTATION_SIGNATURES_PER_BLOCK, MAX_ATTESTATIONS_PQ,
        MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK, MAX_ATTESTER_SLASHINGS_PQ,
        MAX_ATTESTING_INDICES_PQ, MAX_BLOB_COMMITMENTS_PER_BLOCK, MAX_EXTRA_DATA_BYTES,
        MAX_PAYLOAD_SIZE, MAX_PROPOSER_SLASHINGS, MAX_TRANSACTIONS_PER_PAYLOAD, NUMBER_OF_COLUMNS,
        SIGNED_PQ_FIXED, VRF_NODE_SIZE, VRF_PROOF_SIZE, VRF_TREE_DEPTH, XMSS_PUBKEY_SIZE,
        XMSS_SIGNATURE_SIZE,
    },
};

use super::operations::SubmittedProposerSlashing;
use crate::{
    http::{response::Response, router::Request},
    submission::SubmittedEntry,
    validator::attestation_data::AttestationData,
};

pub(super) fn publication<'a>(
    req: &Request<'a>,
    resp: &mut Response<'_>,
    encode: impl FnOnce(&[u8]) -> serde_json::Result<Vec<u8>>,
) -> Option<Cow<'a, [u8]>> {
    if req.body_is_ssz() {
        return Some(Cow::Borrowed(req.body));
    }
    if !req.body_is_json() || req.eth_consensus_version != Some(ForkName::Pq) {
        resp.error(415, "expected application/octet-stream or PQ application/json");
        return None;
    }
    match encode(req.body) {
        Ok(bytes) => Some(Cow::Owned(bytes)),
        Err(_) => {
            resp.error(400, "invalid PQ request body");
            None
        }
    }
}

#[derive(Deserialize)]
struct Bytes<const N: usize>(#[serde(deserialize_with = "bytes")] [u8; N]);

#[derive(Deserialize)]
struct Number(#[serde(deserialize_with = "uint64")] u64);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed<T> {
    message: T,
    signature: Bytes<XMSS_SIGNATURE_SIZE>,
}

// Stop at the consensus limit before allocating a larger list.
fn list<'de, const MAX: usize, T: Deserialize<'de>, D: Deserializer<'de>>(
    de: D,
) -> Result<Vec<T>, D::Error> {
    let raw = <&RawValue>::deserialize(de)?;
    let mut entries = Vec::new();
    each_array_entry(raw.get().as_bytes(), MAX, |_, entry| entries.push(entry))
        .map_err(D::Error::custom)?;
    Ok(entries)
}

fn offset(len: usize) -> [u8; 4] {
    (len as u32).to_le_bytes()
}

// A container of variable fields, or a list of variable elements.
fn variable_list<T>(items: &[T], append: impl Fn(&T, &mut Vec<u8>)) -> Vec<u8> {
    let mut out = vec![0; 4 * items.len()];
    for (i, item) in items.iter().enumerate() {
        let at = offset(out.len());
        out[4 * i..][..4].copy_from_slice(&at);
        append(item, &mut out);
    }
    out
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttesterSlashing {
    attestation_1: IndexedAttestation,
    attestation_2: IndexedAttestation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexedAttestation {
    #[serde(deserialize_with = "list::<MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK, _, _>")]
    attesting_indices: Vec<Number>,
    data: AttestationData,
    #[serde(deserialize_with = "list::<MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK, _, _>")]
    signature: Vec<Bytes<XMSS_SIGNATURE_SIZE>>,
}

impl AttesterSlashing {
    fn append(&self, out: &mut Vec<u8>) {
        let first = &self.attestation_1;
        let second_at = 8 +
            INDEXED_ATTESTATION_PQ_FIXED +
            8 * first.attesting_indices.len() +
            XMSS_SIGNATURE_SIZE * first.signature.len();
        out.extend_from_slice(&offset(8));
        out.extend_from_slice(&offset(second_at));
        for vote in [first, &self.attestation_2] {
            let mut data = [0; ATTESTATION_DATA_SIZE];
            vote.data.encode(&mut data);
            out.extend_from_slice(&offset(INDEXED_ATTESTATION_PQ_FIXED));
            out.extend_from_slice(&data);
            out.extend_from_slice(&offset(
                INDEXED_ATTESTATION_PQ_FIXED + 8 * vote.attesting_indices.len(),
            ));
            for index in &vote.attesting_indices {
                out.extend_from_slice(&index.0.to_le_bytes());
            }
            for signature in &vote.signature {
                out.extend_from_slice(&signature.0);
            }
        }
    }
}

pub(super) fn attester_slashing(json: &[u8]) -> serde_json::Result<Vec<u8>> {
    let mut out = Vec::new();
    serde_json::from_slice::<AttesterSlashing>(json)?.append(&mut out);
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attestation {
    aggregation_bits: BoundedHex<{ MAX_ATTESTING_INDICES_PQ / 8 + 1 }>,
    data: AttestationData,
    #[serde(deserialize_with = "list::<MAX_ATTESTATION_SIGNATURES_PER_BLOCK, _, _>")]
    signature: Vec<Bytes<XMSS_SIGNATURE_SIZE>>,
    committee_bits: Bytes<COMMITTEE_BITS_SIZE>,
}

impl Attestation {
    fn append(&self, out: &mut Vec<u8>) {
        let mut data = [0; ATTESTATION_DATA_SIZE];
        self.data.encode(&mut data);
        let bits = self.aggregation_bits.as_bytes();
        out.extend_from_slice(&offset(ATTESTATION_PQ_FIXED));
        out.extend_from_slice(&data);
        out.extend_from_slice(&offset(ATTESTATION_PQ_FIXED + bits.len()));
        out.extend_from_slice(&self.committee_bits.0);
        out.extend_from_slice(bits);
        for signature in &self.signature {
            out.extend_from_slice(&signature.0);
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Block {
    slot: Number,
    proposer_index: Number,
    parent_root: Bytes<32>,
    state_root: Bytes<32>,
    body: Body,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    #[serde(deserialize_with = "list::<{ VRF_TREE_DEPTH + 1 }, _, _>")]
    randao_reveal: Vec<Bytes<VRF_NODE_SIZE>>,
    graffiti: Bytes<32>,
    #[serde(deserialize_with = "list::<MAX_PROPOSER_SLASHINGS, _, _>")]
    proposer_slashings: Vec<SubmittedProposerSlashing>,
    #[serde(deserialize_with = "list::<MAX_ATTESTER_SLASHINGS_PQ, _, _>")]
    attester_slashings: Vec<AttesterSlashing>,
    #[serde(deserialize_with = "list::<MAX_ATTESTATIONS_PQ, _, _>")]
    attestations: Vec<Attestation>,
    signed_execution_payload_bid: Signed<Bid>,
    parent_execution_requests: ExecutionRequests,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bid {
    parent_block_hash: Bytes<32>,
    parent_block_root: Bytes<32>,
    block_hash: Bytes<32>,
    prev_randao: Bytes<32>,
    fee_recipient: Bytes<20>,
    gas_limit: Number,
    builder_index: Number,
    slot: Number,
    value: Number,
    execution_payment: Number,
    #[serde(deserialize_with = "list::<MAX_BLOB_COMMITMENTS_PER_BLOCK, _, _>")]
    blob_kzg_commitments: Vec<Bytes<BYTES_PER_KZG_COMMITMENT>>,
    execution_requests_root: Bytes<32>,
}

impl Signed<Bid> {
    fn encode(self) -> Vec<u8> {
        let bid = self.message;
        let mut out = Vec::new();
        ExecutionPayloadBid {
            parent_block_hash: bid.parent_block_hash.0,
            parent_block_root: bid.parent_block_root.0,
            block_hash: bid.block_hash.0,
            prev_randao: bid.prev_randao.0,
            fee_recipient: bid.fee_recipient.0,
            gas_limit: bid.gas_limit.0,
            builder_index: bid.builder_index.0,
            slot: bid.slot.0,
            value: bid.value.0,
            execution_payment: bid.execution_payment.0,
            blob_kzg_commitments: bid.blob_kzg_commitments.into_iter().map(|c| c.0).collect(),
            execution_requests_root: bid.execution_requests_root.0,
        }
        .write_signed_ssz(&self.signature.0, &mut out);
        out
    }
}

pub(super) fn block(json: &[u8]) -> serde_json::Result<Vec<u8>> {
    let Signed { message, signature } = serde_json::from_slice::<Signed<Block>>(json)?;
    let body = message.body;
    if body.randao_reveal.len() != VRF_TREE_DEPTH + 1 {
        return Err(serde_json::Error::custom("wrong number of VRF nodes"));
    }
    let mut reveal = [0; VRF_PROOF_SIZE];
    for (node, value) in reveal.as_chunks_mut().0.iter_mut().zip(body.randao_reveal) {
        *node = value.0;
    }
    let mut proposers = Vec::new();
    for slashing in body.proposer_slashings {
        let start = proposers.len();
        proposers.resize(start + slashing.ssz_len(), 0);
        slashing.encode(&mut proposers[start..]);
    }
    let body = BeaconBlockBodyPq {
        randao_reveal: &reveal,
        graffiti: &body.graffiti.0,
        proposer_slashings: &proposers,
        attester_slashings: &variable_list(&body.attester_slashings, AttesterSlashing::append),
        attestations: &variable_list(&body.attestations, Attestation::append),
        signed_execution_payload_bid: &body.signed_execution_payload_bid.encode(),
        parent_execution_requests: &body.parent_execution_requests.encode(),
        tail: &[],
    };
    let mut out = Vec::with_capacity(SIGNED_PQ_FIXED + BEACON_BLOCK_FIXED + body.ssz_len());
    out.extend_from_slice(&offset(SIGNED_PQ_FIXED));
    out.extend_from_slice(&signature.0);
    out.extend_from_slice(&message.slot.0.to_le_bytes());
    out.extend_from_slice(&message.proposer_index.0.to_le_bytes());
    out.extend_from_slice(&message.parent_root.0);
    out.extend_from_slice(&message.state_root.0);
    out.extend_from_slice(&offset(BEACON_BLOCK_FIXED));
    let start = out.len();
    out.resize(start + body.ssz_len(), 0);
    body.encode(&mut out[start..]);
    Ok(out)
}

impl<const N: usize> Bytes<N> {
    fn append(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
}

struct SweepThreshold(u16);

impl<'de> Deserialize<'de> for SweepThreshold {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        u16::try_from(uint64(de)?).map(Self).map_err(D::Error::custom)
    }
}

impl SweepThreshold {
    fn append(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }
}

impl Number {
    fn append(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_le_bytes());
    }
}

// The ten request types and withdrawals have only fixed-size fields. Keep
// their field order in one place and write each decoded record immediately.
macro_rules! fixed_list {
    ($name:ident { $($field:ident: $ty:ty),+ $(,)? }) => {
        struct $name(Vec<u8>);

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Record {
                    $($field: $ty),+
                }
                let raw = <&RawValue>::deserialize(de)?;
                let mut out = Vec::new();
                each_array_entry(raw.get().as_bytes(), usize::MAX, |_, entry: Record| {
                    $(entry.$field.append(&mut out);)+
                }).map_err(D::Error::custom)?;
                Ok(Self(out))
            }
        }
    };
}

fixed_list!(Deposits {
    pubkey: Bytes<48>, withdrawal_credentials: Bytes<32>, amount: Number, signature: Bytes<96>,
    index: Number,
});
fixed_list!(Withdrawals { source_address: Bytes<20>, validator_pubkey: Bytes<48>, amount: Number });
fixed_list!(Consolidations {
    source_address: Bytes<20>, source_pubkey: Bytes<48>, target_pubkey: Bytes<48>,
});
fixed_list!(BuilderDeposits {
    pubkey: Bytes<48>, withdrawal_credentials: Bytes<32>, amount: Number, signature: Bytes<96>,
});
fixed_list!(BuilderExits { source_address: Bytes<20>, pubkey: Bytes<48> });
fixed_list!(ValidatorRegistrations {
    source_address: Bytes<20>, validator_pubkey: Bytes<48>, pq_data: Bytes<{ XMSS_PUBKEY_SIZE + VRF_NODE_SIZE }>, sweep_threshold: SweepThreshold,
});
fixed_list!(BuilderRegistrations {
    source_address: Bytes<20>, builder_pubkey: Bytes<48>, pq_data: Bytes<XMSS_PUBKEY_SIZE>,
});
fixed_list!(ValidatorPreregistrations {
    pubkey: Bytes<XMSS_PUBKEY_SIZE>, withdrawal_credentials: Bytes<32>, vrf_root: Bytes<VRF_NODE_SIZE>,
});
fixed_list!(BuilderPreregistrations {
    pubkey: Bytes<XMSS_PUBKEY_SIZE>, withdrawal_credentials: Bytes<32>,
});
fixed_list!(SweepThresholds {
    source_address: Bytes<20>, validator_pubkey: Bytes<XMSS_PUBKEY_SIZE>, threshold: Number,
});
fixed_list!(VoluntaryExits { pubkey: Bytes<XMSS_PUBKEY_SIZE> });

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionRequests {
    deposits: Deposits,
    withdrawals: Withdrawals,
    consolidations: Consolidations,
    builder_deposits: BuilderDeposits,
    builder_exits: BuilderExits,
    validator_pq_registrations: ValidatorRegistrations,
    builder_pq_registrations: BuilderRegistrations,
    validator_preregistrations: ValidatorPreregistrations,
    builder_preregistrations: BuilderPreregistrations,
    voluntary_exits: VoluntaryExits,
    sweep_thresholds: SweepThresholds,
}

impl ExecutionRequests {
    fn encode(&self) -> Vec<u8> {
        let lists = [
            &self.deposits.0,
            &self.withdrawals.0,
            &self.consolidations.0,
            &self.builder_deposits.0,
            &self.builder_exits.0,
            &self.validator_pq_registrations.0,
            &self.builder_pq_registrations.0,
            &self.validator_preregistrations.0,
            &self.builder_preregistrations.0,
            &self.voluntary_exits.0,
            &self.sweep_thresholds.0,
        ];
        variable_list(&lists, |list, out| out.extend_from_slice(list))
    }
}

fixed_list!(PayloadWithdrawals {
    index: Number, validator_index: Number, address: Bytes<20>, amount: Number,
});

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload<'a> {
    parent_hash: Bytes<32>,
    fee_recipient: Bytes<20>,
    state_root: Bytes<32>,
    receipts_root: Bytes<32>,
    logs_bloom: Bytes<256>,
    prev_randao: Bytes<32>,
    block_number: Number,
    gas_limit: Number,
    gas_used: Number,
    timestamp: Number,
    extra_data: BoundedHex<MAX_EXTRA_DATA_BYTES>,
    #[serde(deserialize_with = "uint256")]
    base_fee_per_gas: [u8; 32],
    block_hash: Bytes<32>,
    #[serde(borrow, deserialize_with = "list::<MAX_TRANSACTIONS_PER_PAYLOAD, _, _>")]
    transactions: Vec<HexBytes<'a, MAX_PAYLOAD_SIZE>>,
    withdrawals: PayloadWithdrawals,
    blob_gas_used: Number,
    excess_blob_gas: Number,
    #[serde(borrow)]
    block_access_list: HexBytes<'a, MAX_PAYLOAD_SIZE>,
    slot_number: Number,
}

fn append_hex<const N: usize>(bytes: &HexBytes<'_, N>, out: &mut Vec<u8>) {
    let start = out.len();
    out.resize(start + bytes.byte_len(), 0);
    bytes.decode_into(&mut out[start..]);
}

impl Payload<'_> {
    fn encode(&self) -> Vec<u8> {
        let extra = self.extra_data.as_bytes();
        let transactions = variable_list(&self.transactions, append_hex);
        let withdrawals = &self.withdrawals.0;
        let transactions_at = EXECUTION_PAYLOAD_FIXED_GLOAS + extra.len();
        let withdrawals_at = transactions_at + transactions.len();
        let mut out = Vec::with_capacity(
            withdrawals_at + withdrawals.len() + self.block_access_list.byte_len(),
        );
        self.parent_hash.append(&mut out);
        self.fee_recipient.append(&mut out);
        self.state_root.append(&mut out);
        self.receipts_root.append(&mut out);
        self.logs_bloom.append(&mut out);
        self.prev_randao.append(&mut out);
        self.block_number.append(&mut out);
        self.gas_limit.append(&mut out);
        self.gas_used.append(&mut out);
        self.timestamp.append(&mut out);
        out.extend_from_slice(&offset(EXECUTION_PAYLOAD_FIXED_GLOAS));
        out.extend_from_slice(&self.base_fee_per_gas);
        self.block_hash.append(&mut out);
        out.extend_from_slice(&offset(transactions_at));
        out.extend_from_slice(&offset(withdrawals_at));
        self.blob_gas_used.append(&mut out);
        self.excess_blob_gas.append(&mut out);
        out.extend_from_slice(&offset(withdrawals_at + withdrawals.len()));
        self.slot_number.append(&mut out);
        out.extend_from_slice(extra);
        out.extend_from_slice(&transactions);
        out.extend_from_slice(withdrawals);
        append_hex(&self.block_access_list, &mut out);
        out
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    #[serde(borrow)]
    payload: Payload<'a>,
    execution_requests: ExecutionRequests,
    builder_index: Number,
    beacon_block_root: Bytes<32>,
    parent_beacon_block_root: Bytes<32>,
}

impl Signed<Envelope<'_>> {
    fn encode(self) -> Vec<u8> {
        let envelope = self.message;
        let payload = envelope.payload.encode();
        let requests = envelope.execution_requests.encode();
        let mut out = Vec::with_capacity(
            SIGNED_PQ_FIXED + EXECUTION_PAYLOAD_ENVELOPE_MIN + payload.len() + requests.len(),
        );
        out.extend_from_slice(&offset(SIGNED_PQ_FIXED));
        self.signature.append(&mut out);
        out.extend_from_slice(&offset(EXECUTION_PAYLOAD_ENVELOPE_MIN));
        out.extend_from_slice(&offset(EXECUTION_PAYLOAD_ENVELOPE_MIN + payload.len()));
        envelope.builder_index.append(&mut out);
        envelope.beacon_block_root.append(&mut out);
        envelope.parent_beacon_block_root.append(&mut out);
        out.extend_from_slice(&payload);
        out.extend_from_slice(&requests);
        out
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeContents<'a> {
    #[serde(borrow)]
    signed_execution_payload_envelope: Signed<Envelope<'a>>,
    #[serde(
        deserialize_with = "list::<{ MAX_BLOB_COMMITMENTS_PER_BLOCK * NUMBER_OF_COLUMNS }, _, _>"
    )]
    kzg_proofs: Vec<Bytes<BYTES_PER_KZG_PROOF>>,
    #[serde(borrow, deserialize_with = "list::<MAX_BLOB_COMMITMENTS_PER_BLOCK, _, _>")]
    blobs: Vec<HexBytes<'a, BYTES_PER_BLOB>>,
}

pub(super) fn envelope(json: &[u8], with_blobs: bool) -> serde_json::Result<Vec<u8>> {
    if !with_blobs {
        return Ok(serde_json::from_slice::<Signed<Envelope<'_>>>(json)?.encode());
    }
    let contents: EnvelopeContents<'_> = serde_json::from_slice(json)?;
    let signed = contents.signed_execution_payload_envelope.encode();
    let mut proofs = Vec::new();
    for proof in contents.kzg_proofs {
        proof.append(&mut proofs);
    }
    let mut blobs = Vec::new();
    for blob in contents.blobs {
        if blob.byte_len() != BYTES_PER_BLOB {
            return Err(serde_json::Error::custom("wrong blob length"));
        }
        append_hex(&blob, &mut blobs);
    }
    Ok(variable_list(&[signed, proofs, blobs], |part, out| out.extend_from_slice(part)))
}
