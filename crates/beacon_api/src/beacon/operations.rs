use serde::Deserialize;
use silver_beacon_state_data::{SLOTS_PER_EPOCH, bls};
use silver_common::{
    ForkName, GossipTopic, compute_subnet_for_attestation,
    json_fields::{bytes, uint64},
    ssz_view::{
        ATTESTATION_DATA_SIZE, AttesterSlashingPqView, AttesterSlashingView,
        IndexedAttestationPqView, MAX_ATTESTING_INDICES, PROPOSER_SLASHING_SIZE,
        SINGLE_ATT_PQ_SIZE, SINGLE_ATT_SIZE, SingleAttestationPqView, SingleAttestationView,
        XMSS_SIGNATURE_SIZE,
    },
};

use crate::{
    ctx::ApiCtx,
    entry_signatures::{SignatureCheck, signing_key, xmss_signing_key},
    http::{ids::uint64_list, response::Response, router::Request},
    submission::{
        MAX_SUBMISSION_ENTRIES, SubmittedEntry, post_single_submission, post_submission, submit,
    },
    validator::attestation_data::AttestationData,
};

pub(crate) fn post_attestations(req: &Request<'_>, ctx: &ApiCtx, resp: &mut Response<'_>) {
    silver_log::info!("attestation: received signed attestations");
    if !req.matches_wall_scheme(ctx) {
        return resp.error(400, "Eth-Consensus-Version must match the active signature scheme");
    }
    if req.body_is_ssz() && req.names_active_bls_fork(ctx, ForkName::Fulu) {
        return post_ssz_attestations(req.body, ctx, resp, |ssz: &[u8; SINGLE_ATT_SIZE]| {
            SubmittedAttestation {
                committee_index: SingleAttestationView::committee_index(ssz),
                attester_index: SingleAttestationView::attester_index(ssz),
                data: SingleAttestationView::data(ssz).into(),
                signature: *SingleAttestationView::signature(ssz),
            }
        });
    }
    if req.body_is_ssz() && req.eth_consensus_version == Some(ForkName::Pq) {
        return post_ssz_attestations(req.body, ctx, resp, |ssz: &[u8; SINGLE_ATT_PQ_SIZE]| {
            SubmittedAttestation {
                committee_index: SingleAttestationPqView::committee_index(ssz),
                attester_index: SingleAttestationPqView::attester_index(ssz),
                data: SingleAttestationPqView::data(ssz).into(),
                signature: *SingleAttestationPqView::signature(ssz),
            }
        });
    }
    if ctx.wall_fork() == ForkName::Pq {
        post_submission::<SubmittedAttestation<XMSS_SIGNATURE_SIZE>>(req, ctx, resp);
    } else {
        post_submission::<SubmittedAttestation<96>>(req, ctx, resp);
    }
}

fn post_ssz_attestations<const SIZE: usize, const N: usize>(
    body: &[u8],
    ctx: &ApiCtx,
    resp: &mut Response<'_>,
    decode: impl Fn(&[u8; SIZE]) -> SubmittedAttestation<N>,
) {
    let (entries, rest) = body.as_chunks::<SIZE>();
    if entries.is_empty() || !rest.is_empty() || entries.len() > MAX_SUBMISSION_ENTRIES {
        return resp.error(400, "invalid SingleAttestation list");
    }
    for (index, ssz) in entries.iter().enumerate() {
        submit(ctx, resp, index, decode(ssz));
    }
    resp.fail_forged();
}

#[derive(Deserialize)]
struct SubmittedAttestation<const N: usize> {
    #[serde(deserialize_with = "uint64")]
    committee_index: u64,
    #[serde(deserialize_with = "uint64")]
    attester_index: u64,
    data: AttestationData,
    #[serde(deserialize_with = "bytes")]
    signature: [u8; N],
}

impl<const N: usize> SubmittedEntry for SubmittedAttestation<N> {
    fn accept(&self, ctx: &ApiCtx) -> Result<impl IntoIterator<Item = GossipTopic>, &'static str> {
        let slot = self.data.slot;
        if ctx.spec.is_pq_at_slot(slot) != (N == XMSS_SIGNATURE_SIZE) {
            return Err("attestation signature scheme does not match its slot");
        }
        let committees_per_slot = ctx
            .read_state(|view| ctx.shufflings.committees_per_slot(&view, slot / SLOTS_PER_EPOCH))
            .ok_or("no committee shuffling for the attestation's epoch")?;
        if self.committee_index >= committees_per_slot {
            return Err("committee_index is past the epoch's committee count");
        }
        let subnet = compute_subnet_for_attestation(
            ctx.spec.fork_at_slot(slot),
            committees_per_slot,
            slot,
            self.committee_index,
        );
        Ok([GossipTopic::BeaconAttestation(subnet)])
    }

    fn signature_check(&self, ctx: &ApiCtx) -> Result<Option<SignatureCheck>, &'static str> {
        let epoch = self.data.target.epoch;
        let domain = ctx.domain(bls::DOMAIN_BEACON_ATTESTER, epoch);
        let signing_root = bls::compute_signing_root(&self.data.hash_tree_root(), &domain);
        if let Ok(signature) = self.signature.as_slice().try_into() {
            let pubkey = ctx
                .read_state(|view| {
                    (!view.is_pq()).then(|| signing_key(&view, self.attester_index)).flatten()
                })
                .ok_or("attester_index names no BLS validator")?;
            if !bls::verify_one(&pubkey, signature, &signing_root) {
                return Err("invalid attestation signature");
            }
            return Ok(None);
        }
        let pubkey = ctx
            .read_state(|view| xmss_signing_key(&view, self.attester_index))
            .ok_or("attester_index names no XMSS validator")?;
        Ok(Some(SignatureCheck {
            validator: self.attester_index,
            epoch,
            pubkey,
            signing_root,
            signature: self.signature.as_slice().try_into().expect("XMSS signature"),
        }))
    }

    fn ssz_len(&self) -> usize {
        16 + ATTESTATION_DATA_SIZE + N
    }

    fn encode(&self, ssz: &mut [u8]) {
        debug_assert_eq!(ssz.len(), self.ssz_len());
        ssz[0..8].copy_from_slice(&self.committee_index.to_le_bytes());
        ssz[8..16].copy_from_slice(&self.attester_index.to_le_bytes());
        self.data.encode((&mut ssz[16..144]).try_into().expect("128 bytes"));
        ssz[144..].copy_from_slice(&self.signature);
    }
}

pub(crate) fn post_proposer_slashing(req: &Request<'_>, ctx: &ApiCtx, resp: &mut Response<'_>) {
    if !req.matches_wall_scheme(ctx) {
        return resp.error(400, "Eth-Consensus-Version must match the active signature scheme");
    }
    if req.body_is_ssz() {
        let topic = GossipTopic::ProposerSlashing;
        if ctx.wall_fork() == ForkName::Pq {
            if let Err(reason) = topic.check_pq_signed_message(req.body) {
                return resp.error(400, reason);
            }
        } else if req.body.len() != PROPOSER_SLASHING_SIZE {
            return resp.error(400, "invalid ProposerSlashing");
        }
        resp.await_verdicts(0, [topic], req.body.len(), |out| out.copy_from_slice(req.body));
        return;
    }
    if ctx.wall_fork() == ForkName::Pq {
        post_single_submission::<SubmittedProposerSlashing>(req, ctx, resp);
    } else {
        post_single_submission::<SubmittedProposerSlashing<96>>(req, ctx, resp);
    }
}

pub(crate) fn post_attester_slashing(req: &Request<'_>, ctx: &ApiCtx, resp: &mut Response<'_>) {
    if req.names_active_bls_fork(ctx, ForkName::Fulu) {
        if req.body_is_ssz() {
            if !AttesterSlashingView::check_size(req.body) {
                return resp.error(400, "invalid AttesterSlashing");
            }
            resp.await_verdicts(0, [GossipTopic::AttesterSlashing], req.body.len(), |out| {
                out.copy_from_slice(req.body)
            });
            return;
        }
        return post_single_submission::<BlsAttesterSlashing>(req, ctx, resp);
    }
    if req.eth_consensus_version != Some(ForkName::Pq) || ctx.wall_fork() != ForkName::Pq {
        resp.error(400, "Eth-Consensus-Version must name izar");
        return;
    }
    let Some(bytes) = super::pq_json::publication(req, resp, super::pq_json::attester_slashing)
    else {
        return;
    };
    let ssz = bytes.as_ref();
    let topic = GossipTopic::AttesterSlashing;
    if let Err(reason) = topic.check_pq_signed_message(ssz) {
        return resp.error(400, reason);
    }
    if !valid_slashing_indices(ssz) {
        return resp.error(400, "expected one signature per sorted, unique attesting index");
    }
    resp.await_verdicts(0, [topic], ssz.len(), |out| out.copy_from_slice(ssz));
}

/// Call after checking canonical SSZ, before submitting a slashing on its own
/// or in a block.
pub(super) fn valid_slashing_indices(ssz: &[u8]) -> bool {
    IndexedAttestationPqView::has_valid_indices(AttesterSlashingPqView::attestation_1(ssz)) &&
        IndexedAttestationPqView::has_valid_indices(AttesterSlashingPqView::attestation_2(ssz))
}

#[derive(Deserialize)]
pub(super) struct SubmittedProposerSlashing<const N: usize = XMSS_SIGNATURE_SIZE> {
    signed_header_1: SubmittedSignedHeader<N>,
    signed_header_2: SubmittedSignedHeader<N>,
}

#[derive(Deserialize)]
struct SubmittedSignedHeader<const N: usize> {
    message: SubmittedHeader,
    #[serde(deserialize_with = "bytes")]
    signature: [u8; N],
}

#[derive(Deserialize)]
struct SubmittedHeader {
    #[serde(deserialize_with = "uint64")]
    slot: u64,
    #[serde(deserialize_with = "uint64")]
    proposer_index: u64,
    #[serde(deserialize_with = "bytes")]
    parent_root: [u8; 32],
    #[serde(deserialize_with = "bytes")]
    state_root: [u8; 32],
    #[serde(deserialize_with = "bytes")]
    body_root: [u8; 32],
}

impl<const N: usize> SubmittedSignedHeader<N> {
    const SIZE: usize = 112 + N;

    fn encode(&self, ssz: &mut [u8]) {
        let header = &self.message;
        ssz[0..8].copy_from_slice(&header.slot.to_le_bytes());
        ssz[8..16].copy_from_slice(&header.proposer_index.to_le_bytes());
        ssz[16..48].copy_from_slice(&header.parent_root);
        ssz[48..80].copy_from_slice(&header.state_root);
        ssz[80..112].copy_from_slice(&header.body_root);
        ssz[112..Self::SIZE].copy_from_slice(&self.signature);
    }
}

impl<const N: usize> SubmittedEntry for SubmittedProposerSlashing<N> {
    fn accept(&self, _: &ApiCtx) -> Result<impl IntoIterator<Item = GossipTopic>, &'static str> {
        Ok([GossipTopic::ProposerSlashing])
    }

    fn ssz_len(&self) -> usize {
        2 * SubmittedSignedHeader::<N>::SIZE
    }

    fn encode(&self, ssz: &mut [u8]) {
        debug_assert_eq!(ssz.len(), self.ssz_len());
        let (first, second) = ssz.split_at_mut(SubmittedSignedHeader::<N>::SIZE);
        self.signed_header_1.encode(first);
        self.signed_header_2.encode(second);
    }
}

#[derive(Deserialize)]
struct BlsAttesterSlashing {
    attestation_1: BlsIndexedAttestation,
    attestation_2: BlsIndexedAttestation,
}

#[derive(Deserialize)]
struct BlsIndexedAttestation {
    #[serde(deserialize_with = "uint64_list")]
    attesting_indices: Vec<u64>,
    data: AttestationData,
    #[serde(deserialize_with = "bytes")]
    signature: [u8; 96],
}

impl BlsIndexedAttestation {
    const FIXED: usize = 4 + ATTESTATION_DATA_SIZE + 96;

    fn ssz_len(&self) -> usize {
        Self::FIXED + 8 * self.attesting_indices.len()
    }

    fn encode(&self, ssz: &mut [u8]) {
        ssz[0..4].copy_from_slice(&(Self::FIXED as u32).to_le_bytes());
        let data = &mut ssz[4..4 + ATTESTATION_DATA_SIZE];
        self.data.encode(data.try_into().expect("ATTESTATION_DATA_SIZE bytes"));
        ssz[4 + ATTESTATION_DATA_SIZE..Self::FIXED].copy_from_slice(&self.signature);
        let indices = ssz[Self::FIXED..].as_chunks_mut::<8>().0.iter_mut();
        for (chunk, index) in indices.zip(&self.attesting_indices) {
            chunk.copy_from_slice(&index.to_le_bytes());
        }
    }
}

impl SubmittedEntry for BlsAttesterSlashing {
    fn accept(&self, _: &ApiCtx) -> Result<impl IntoIterator<Item = GossipTopic>, &'static str> {
        let attestations = [&self.attestation_1, &self.attestation_2];
        if attestations.iter().any(|a| a.attesting_indices.len() > MAX_ATTESTING_INDICES) {
            return Err("attesting_indices exceeds MAX_ATTESTING_INDICES");
        }
        Ok([GossipTopic::AttesterSlashing])
    }

    fn ssz_len(&self) -> usize {
        8 + self.attestation_1.ssz_len() + self.attestation_2.ssz_len()
    }

    fn encode(&self, ssz: &mut [u8]) {
        debug_assert_eq!(ssz.len(), self.ssz_len());
        let second_at = 8 + self.attestation_1.ssz_len();
        ssz[0..4].copy_from_slice(&8u32.to_le_bytes());
        ssz[4..8].copy_from_slice(&(second_at as u32).to_le_bytes());
        self.attestation_1.encode(&mut ssz[8..second_at]);
        self.attestation_2.encode(&mut ssz[second_at..]);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::LazyLock;

    use silver_beacon_state_data::ShufflingId;
    use silver_common::{
        PoolChange, TCache, TCacheId, TCacheProducer,
        ssz_hash::hash_attestation_data,
        ssz_view::{
            BEACON_BLOCK_HEADER_SIZE, BeaconBlockHeaderView,
            MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK, PROPOSER_SLASHING_PQ_SIZE,
            ProposerSlashingPqView, SingleAttestationPqView, XMSSSignature, variable_list_items,
        },
    };
    use silver_httpcore::ParsedRequest;

    use super::*;
    use crate::{
        http::router::{Outcome, SSZ_MEDIA_TYPE},
        submission::{
            MAX_SUBMISSION_ENTRIES, SubmissionFailure,
            tests::{
                PQ_ACTIVE, SLOT, ctx, posted_committees, pq_ctx, signing_state,
                validator_signature, xmss_signature,
            },
        },
        testing::{
            answer, body, dispatch, dispatch_into, json, posting, request, status_code, submissions,
        },
    };

    const TARGET_EPOCH: u64 = 300;

    /// Every validator's, as they share one key and attest to the same data.
    static SIGNATURE: LazyLock<XMSSSignature> = LazyLock::new(|| signature_targeting(TARGET_EPOCH));

    /// One entry of the array a validator client posts, spelled as the
    /// schemas do.
    pub(crate) fn entry(attester_index: u64, committee_index: u64) -> String {
        entry_signed(TARGET_EPOCH, attester_index, committee_index, &SIGNATURE)
    }

    fn forged_entry(attester_index: u64, committee_index: u64) -> String {
        let mut signature = *SIGNATURE;
        signature[100] ^= 1;
        entry_signed(TARGET_EPOCH, attester_index, committee_index, &signature)
    }

    fn entry_signed(
        target_epoch: u64,
        attester_index: u64,
        committee_index: u64,
        signature: &XMSSSignature,
    ) -> String {
        format!(
            "{{\"committee_index\":\"{committee_index}\",\"attester_index\":\"{attester_index}\",\
             \"data\":{{\"slot\":\"{SLOT}\",\"index\":\"0\",\
             \"beacon_block_root\":\"0x{}\",\
             \"source\":{{\"epoch\":\"298\",\"root\":\"0x{}\"}},\
             \"target\":{{\"epoch\":\"{target_epoch}\",\"root\":\"0x{}\"}}}},\
             \"signature\":\"0x{}\"}}",
            "11".repeat(32),
            "22".repeat(32),
            "33".repeat(32),
            hex::encode(signature),
        )
    }

    pub(crate) fn signature() -> XMSSSignature {
        *SIGNATURE
    }

    fn signature_targeting(target_epoch: u64) -> XMSSSignature {
        let mut data = [0; ATTESTATION_DATA_SIZE];
        data[0..8].copy_from_slice(&SLOT.to_le_bytes());
        data[16..48].copy_from_slice(&[0x11; 32]);
        data[48..56].copy_from_slice(&298u64.to_le_bytes());
        data[56..88].copy_from_slice(&[0x22; 32]);
        data[88..96].copy_from_slice(&target_epoch.to_le_bytes());
        data[96..128].copy_from_slice(&[0x33; 32]);
        let leaf = target_epoch;
        xmss_signature(bls::DOMAIN_BEACON_ATTESTER, &hash_attestation_data(&data), leaf)
    }

    fn submit(ctx: &ApiCtx, body: &str) -> (Outcome, Vec<u8>) {
        dispatch(ctx, &posting("/eth/v2/beacon/pool/attestations", body))
    }

    fn json_failures(response: &[u8]) -> Vec<serde_json::Value> {
        assert_eq!(status_code(response), "400");
        let parsed: serde_json::Value = serde_json::from_slice(body(response)).unwrap();
        parsed["failures"].as_array().unwrap().clone()
    }

    #[test]
    fn heze_attestations_use_bls_until_izar() {
        let mut ctx = ctx();
        ctx.spec.gloas_fork_epoch = 0;
        ctx.spec.heze_fork_epoch = 1;
        ctx.spec.pq_fork_epoch = 5;
        let start = ctx.spec.pq_fork_epoch * SLOTS_PER_EPOCH;
        let slot = start - 1;
        let owner = signing_state(slot);
        ctx.state = owner.reader();
        let id = ctx.read_state(|view| ShufflingId::from_state(&view, 4).unwrap());
        ctx.shufflings.record(id, &[0; 16]);
        let mut bytes = [0; SINGLE_ATT_SIZE];
        bytes[16..24].copy_from_slice(&slot.to_le_bytes());
        bytes[104..112].copy_from_slice(&4u64.to_le_bytes());
        let root = hash_attestation_data(SingleAttestationView::data(&bytes).as_bytes());
        let signature = validator_signature(&ctx.spec, 0, bls::DOMAIN_BEACON_ATTESTER, 4, &root);
        bytes[144..].copy_from_slice(&signature);
        let req = ParsedRequest {
            eth_consensus_version: Some("heze"),
            content_type: Some(SSZ_MEDIA_TYPE),
            body: &bytes,
            ..posting("/eth/v2/beacon/pool/attestations", "")
        };
        ctx.node_status.wall_slot = start;
        assert_eq!(status_code(&dispatch(&ctx, &req).1), "400");
        ctx.node_status.wall_slot = slot;
        assert!(matches!(dispatch(&ctx, &req).0, Outcome::AwaitingVerdicts(_)));
    }

    #[test]
    fn accepted_attestation_carries_its_subnet_and_the_ssz() {
        let ctx = pq_ctx();
        let body = format!("[{}]", entry(2, 0));
        let mut submissions = submissions();
        let posted = posting("/eth/v2/beacon/pool/attestations", &body);
        let Outcome::AwaitingVerdicts(submission) =
            dispatch_into(&ctx, &posted, &mut submissions).0
        else {
            panic!("the attestation defers")
        };
        let [attestation] = submission.accepted.as_slice() else { panic!("one accepted") };

        assert_eq!(attestation.body_index, 0);
        let subnet = compute_subnet_for_attestation(
            ctx.spec.fork_at_slot(SLOT),
            posted_committees(&ctx),
            SLOT,
            0,
        );
        assert_eq!(attestation.topic, GossipTopic::BeaconAttestation(subnet));

        let ssz: &[u8; SINGLE_ATT_PQ_SIZE] =
            submissions.read_buffer(attestation.ssz).unwrap().try_into().unwrap();
        assert_eq!(SingleAttestationPqView::committee_index(ssz), 0);
        assert_eq!(SingleAttestationPqView::attester_index(ssz), 2);
        let data = SingleAttestationPqView::data(ssz);
        assert_eq!(data.slot(), SLOT);
        assert_eq!(data.beacon_block_root(), &[0x11; 32]);
        assert_eq!(data.source_epoch(), 298);
        assert_eq!(data.source_root(), &[0x22; 32]);
        assert_eq!(data.target_epoch(), 300);
        assert_eq!(data.target_root(), &[0x33; 32]);
        assert_eq!(SingleAttestationPqView::signature(ssz), &signature());

        let binary = ParsedRequest {
            body: ssz,
            content_type: Some(SSZ_MEDIA_TYPE),
            eth_consensus_version: Some("izar"),
            ..posted
        };
        assert!(matches!(dispatch(&ctx, &binary).0, Outcome::AwaitingVerdicts(_)));
        let mut forged = *ssz;
        forged[144] ^= 1;
        let response = dispatch(&ctx, &ParsedRequest { body: &forged, ..binary }).1;
        assert_eq!(json_failures(&response)[0]["message"], "invalid signature");
    }

    /// A forged signature fails its entry alone, before it can take the
    /// attester's lock.
    #[test]
    fn forged_signature_fails_its_entry_while_the_others_are_published() {
        let ctx = pq_ctx();
        let body = format!("[{},{},{}]", entry(1, 0), forged_entry(2, 0), entry(3, 0));
        let Outcome::AwaitingVerdicts(submission) = submit(&ctx, &body).0 else {
            panic!("the genuine entries defer")
        };
        let accepted: Vec<_> = submission.accepted.iter().map(|entry| entry.body_index).collect();
        assert_eq!(accepted, [0, 2]);
        assert_eq!(submission.failures, [SubmissionFailure {
            body_index: 1,
            message: "invalid signature"
        }]);
    }

    #[test]
    fn unknown_attester_fails_its_entry() {
        let response = submit(&pq_ctx(), &format!("[{}]", entry(PQ_ACTIVE as u64, 0))).1;
        let failures = json_failures(&response);
        assert_eq!(failures[0]["message"], "attester_index names no XMSS validator");
    }

    #[test]
    fn signature_for_another_target_fails_its_entry() {
        let body = format!("[{}]", entry_signed(TARGET_EPOCH, 1, 0, &signature_targeting(299)));
        let response = submit(&pq_ctx(), &body).1;
        assert_eq!(json_failures(&response)[0]["message"], "invalid signature");
    }

    #[test]
    fn body_past_the_submission_entry_cap_is_a_400() {
        let ctx = pq_ctx();
        let at_cap = format!("[{}]", vec![entry(1, 0); MAX_SUBMISSION_ENTRIES].join(","));
        assert!(matches!(submit(&ctx, &at_cap).0, Outcome::AwaitingVerdicts(_)));

        let past_cap = format!("[{}]", vec![entry(1, 0); MAX_SUBMISSION_ENTRIES + 1].join(","));
        let (outcome, response) = submit(&ctx, &past_cap);
        assert_eq!(outcome, Outcome::Response(None));
        assert_eq!(status_code(&response), "400");
        assert_eq!(
            body(&response),
            b"{\"code\":400,\"message\":\"too many entries in request body\"}"
        );
    }

    /// Entries the posted shuffling cannot place are reported by their place
    /// in the body, and the rest of the submission still goes out.
    #[test]
    fn unresolvable_entries_fail_by_index_while_the_others_are_published() {
        let ctx = pq_ctx();
        let past_the_count = posted_committees(&ctx);
        let body =
            format!("[{},{},{}]", entry(1, past_the_count), entry(1, 0), entry(2, past_the_count),);
        let Outcome::AwaitingVerdicts(submission) = submit(&ctx, &body).0 else {
            panic!("the resolvable entry defers")
        };
        assert_eq!(submission.accepted.len(), 1);
        assert_eq!(submission.accepted[0].body_index, 1);
        let message = "committee_index is past the epoch's committee count";
        assert_eq!(submission.failures, [
            SubmissionFailure { body_index: 0, message },
            SubmissionFailure { body_index: 2, message },
        ]);
    }

    /// With nothing left to publish the 400 is written straight away, naming
    /// every entry and why it failed.
    #[test]
    fn submission_that_resolves_nothing_is_an_indexed_400() {
        let ctx = pq_ctx();
        let body = format!("[{}]", entry(1, posted_committees(&ctx)));
        let (outcome, response) = submit(&ctx, &body);
        assert_eq!(outcome, Outcome::Response(None));
        assert_eq!(status_code(&response), "400");

        let failures = json_failures(&response);
        assert_eq!(failures[0]["index"], 0);
        assert_eq!(failures[0]["message"], "committee_index is past the epoch's committee count");
    }

    #[test]
    fn attestations_for_an_unposted_epoch_fail_by_index() {
        let mut ctx = pq_ctx();
        ctx.shufflings = Default::default();
        let response = submit(&ctx, &format!("[{}]", entry(1, 0))).1;
        let failures = json_failures(&response);
        assert_eq!(failures[0]["message"], "no committee shuffling for the attestation's epoch");
    }

    const PROPOSER_SLASHINGS: &str = "/eth/v1/beacon/pool/proposer_slashings";
    const ATTESTER_SLASHINGS: &str = "/eth/v2/beacon/pool/attester_slashings";

    fn signed_header(body_root: &str) -> String {
        format!(
            "{{\"message\":{{\"slot\":\"{SLOT}\",\"proposer_index\":\"3\",\
             \"parent_root\":\"0x{}\",\"state_root\":\"0x{}\",\"body_root\":\"0x{body_root}\"}},\
             \"signature\":\"0x{}\"}}",
            "11".repeat(32),
            "22".repeat(32),
            "44".repeat(size_of::<XMSSSignature>()),
        )
    }

    fn indexed_attestation(indices: &[u64], target_root: &str) -> serde_json::Value {
        let mut data =
            serde_json::from_str::<serde_json::Value>(&entry(1, 0)).unwrap()["data"].take();
        data["target"]["root"] = format!("0x{target_root}").into();
        let signatures: Vec<_> = indices
            .iter()
            .map(|i| format!("0x{}", format!("{i:02x}").repeat(size_of::<XMSSSignature>())))
            .collect();
        serde_json::json!({
            "attesting_indices": indices.iter().map(u64::to_string).collect::<Vec<_>>(),
            "data": data,
            "signature": signatures,
        })
    }

    pub(crate) fn attester_slashing() -> serde_json::Value {
        serde_json::json!({
            "attestation_1": indexed_attestation(&[1, 4, 9], &"33".repeat(32)),
            "attestation_2": indexed_attestation(&[4], &"55".repeat(32)),
        })
    }

    pub(crate) fn max_attester_slashing() -> serde_json::Value {
        let indices: Vec<u64> =
            (0..MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK as u64 / 2).collect();
        serde_json::json!({
            "attestation_1": indexed_attestation(&indices, &"33".repeat(32)),
            "attestation_2": indexed_attestation(&indices, &"55".repeat(32)),
        })
    }

    fn versioned<'a>(path: &'a str, body: &'a str, version: Option<&'a str>) -> ParsedRequest<'a> {
        ParsedRequest { eth_consensus_version: version, ..posting(path, body) }
    }

    #[test]
    fn accepted_proposer_slashing_carries_its_topic_and_the_ssz() {
        let ctx = pq_ctx();
        let mut submissions = submissions();
        let body = format!(
            "{{\"signed_header_1\":{},\"signed_header_2\":{}}}",
            signed_header(&"33".repeat(32)),
            signed_header(&"55".repeat(32)),
        );
        let posted = posting(PROPOSER_SLASHINGS, &body);
        let Outcome::AwaitingVerdicts(submission) =
            dispatch_into(&ctx, &posted, &mut submissions).0
        else {
            panic!("the slashing defers")
        };
        let [slashing] = submission.accepted.as_slice() else { panic!("one accepted") };
        assert_eq!((slashing.body_index, slashing.topic), (0, GossipTopic::ProposerSlashing));

        let ssz: &[u8; PROPOSER_SLASHING_PQ_SIZE] =
            submissions.read_buffer(slashing.ssz).unwrap().try_into().unwrap();
        let header: &[u8; BEACON_BLOCK_HEADER_SIZE] = ProposerSlashingPqView::header_1(ssz);
        assert_eq!(BeaconBlockHeaderView::slot(header), SLOT);
        assert_eq!(BeaconBlockHeaderView::proposer_index(header), 3);
        assert_eq!(BeaconBlockHeaderView::parent_root(header), &[0x11; 32]);
        assert_eq!(BeaconBlockHeaderView::state_root(header), &[0x22; 32]);
        assert_eq!(BeaconBlockHeaderView::body_root(header), &[0x33; 32]);
        assert_eq!(
            BeaconBlockHeaderView::body_root(ProposerSlashingPqView::header_2(ssz)),
            &[0x55; 32]
        );
        for signature in
            [ProposerSlashingPqView::signature_1(ssz), ProposerSlashingPqView::signature_2(ssz)]
        {
            assert_eq!(signature, &[0x44; size_of::<XMSSSignature>()]);
        }
    }

    #[test]
    fn attester_slashings_name_pq() {
        let ctx = ctx();
        let body = attester_slashing().to_string();
        for version in [None, Some("fulu"), Some("gloas")] {
            let posted = versioned(ATTESTER_SLASHINGS, &body, version);
            assert_eq!(status_code(&dispatch(&ctx, &posted).1), "400", "{version:?}");
        }
    }

    #[test]
    fn pq_orbit_slashing_round_trips_the_pool_in_json_and_ssz() {
        let mut ctx = pq_ctx();
        let value = attester_slashing();
        let posted = value.to_string();
        let mut handoff = submissions();
        let req = versioned(ATTESTER_SLASHINGS, &posted, Some("izar"));
        let Outcome::AwaitingVerdicts(submission) = dispatch_into(&ctx, &req, &mut handoff).0
        else {
            panic!("valid slashing should await validation")
        };
        let [item] = submission.accepted.as_slice() else { panic!("one slashing") };
        assert_eq!(item.topic, GossipTopic::AttesterSlashing);
        let bytes = handoff.read_buffer(item.ssz).unwrap();
        assert!(AttesterSlashingPqView::check_canonical(bytes));
        assert_eq!(AttesterSlashingPqView::signature_count(bytes), 4);
        let first = AttesterSlashingPqView::attestation_1(bytes);
        assert!(IndexedAttestationPqView::indices(first).eq([1, 4, 9]));
        assert_eq!(IndexedAttestationPqView::signatures(first)[1], [4; size_of::<XMSSSignature>()]);
        ctx.pools.apply(PoolChange::AttesterSlashingAdded { id: 1, ssz: item.ssz }, |_| {
            Some(bytes.into())
        });

        let get = request("GET", ATTESTER_SLASHINGS);
        let response = json(&answer(&ctx, &get));
        assert_eq!(response["version"], "izar");
        assert_eq!(response["data"][0], value);
        let response = answer(&ctx, &ParsedRequest { accept: Some(SSZ_MEDIA_TYPE), ..get });
        assert!(variable_list_items(body(&response)).eq([bytes]));
        let binary = ParsedRequest { content_type: Some(SSZ_MEDIA_TYPE), body: bytes, ..req };
        assert!(matches!(dispatch(&ctx, &binary).0, Outcome::AwaitingVerdicts(_)));
        let mut bad = bytes.to_vec();
        bad[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(status_code(&dispatch(&ctx, &ParsedRequest { body: &bad, ..binary }).1), "400");
    }

    #[test]
    fn pq_orbit_slashing_checks_both_index_lists_and_their_combined_limit() {
        let ctx = pq_ctx();
        let mut value = attester_slashing();
        let mut handoff = TCache::producer(TCacheId::BoundaryProcessing, 1 << 20);
        let mut post = |value: &serde_json::Value| {
            let body = value.to_string();
            dispatch_into(&ctx, &versioned(ATTESTER_SLASHINGS, &body, Some("izar")), &mut handoff)
        };
        for bad in [&[][..], &[4, 4], &[9, 1]] {
            value["attestation_2"] = indexed_attestation(bad, &"55".repeat(32));
            assert_eq!(status_code(&post(&value).1), "400");
        }
        let mut value = attester_slashing();
        for bad in [
            serde_json::json!([]),
            serde_json::json!(["0x00"]),
            value["attestation_1"]["signature"].clone(),
        ] {
            value["attestation_2"]["signature"] = bad;
            assert_eq!(status_code(&post(&value).1), "400");
        }
        let mut value = attester_slashing();
        let indices: Vec<u64> = (0..MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK as u64).collect();
        value["attestation_1"] = indexed_attestation(&indices, &"33".repeat(32));
        assert_eq!(status_code(&post(&value).1), "400");
        value["attestation_1"] = indexed_attestation(&indices[1..], &"33".repeat(32));
        assert!(matches!(post(&value).0, Outcome::AwaitingVerdicts(_)));
    }

    #[test]
    fn slashings_are_posted_one_object_at_a_time() {
        let ctx = ctx();
        let header = signed_header(&"33".repeat(32));
        let proposer = format!("[{{\"signed_header_1\":{header},\"signed_header_2\":{header}}}]");
        assert_eq!(status_code(&dispatch(&ctx, &posting(PROPOSER_SLASHINGS, &proposer)).1), "400");
        let attester = format!("[{}]", attester_slashing());
        let posted = versioned(ATTESTER_SLASHINGS, &attester, Some("izar"));
        assert_eq!(status_code(&dispatch(&ctx, &posted).1), "400");
    }

    #[test]
    fn malformed_empty_and_non_json_bodies_are_rejected() {
        let ctx = pq_ctx();
        for body in ["", "{}", "[]", "[0]", &entry(1, 0)] {
            assert_eq!(status_code(&submit(&ctx, body).1), "400", "{body:?}");
        }

        let ssz_body = ParsedRequest {
            content_type: Some("application/octet-stream"),
            ..posting("/eth/v2/beacon/pool/attestations", "")
        };
        assert_eq!(status_code(&dispatch(&ctx, &ssz_body).1), "415");
    }
}
