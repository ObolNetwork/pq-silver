use silver_common::{
    ForkName, GossipTopic,
    envelope_contents::SignedEnvelopeContents,
    ssz_hash_gloas::RequestsLayout,
    ssz_view::{
        ExecutionPayloadEnvelopeView, ExecutionPayloadView, SignedExecutionPayloadEnvelopePqView,
        SignedExecutionPayloadEnvelopeView,
    },
};

use crate::{
    ctx::ApiCtx,
    http::{response::Response, router::Request},
    submission::{EnvelopePublication, requested_validation},
};

pub(crate) fn post_payload_envelope(req: &Request<'_>, ctx: &ApiCtx, resp: &mut Response<'_>) {
    let blob_data_included = match req.eth_blob_data_included {
        Some("true") => true,
        Some("false") => false,
        _ => return resp.error(400, "Eth-Blob-Data-Included must be true or false"),
    };
    if !req.matches_wall_scheme(ctx) {
        return resp.error(400, "Eth-Consensus-Version must match the active signature scheme");
    }
    let Some(validation) = requested_validation(req) else {
        return resp.error(400, "invalid broadcast_validation");
    };
    let Some(body) = super::pq_json::publication(req, resp, |json| {
        super::pq_json::envelope(json, blob_data_included)
    }) else {
        return;
    };
    let signed = if blob_data_included {
        let Some(contents) = SignedEnvelopeContents::parse(&body) else {
            return resp.error(400, "invalid SignedExecutionPayloadEnvelopeContents");
        };
        contents.signed_envelope
    } else {
        body.as_ref()
    };
    let envelope = if req.eth_consensus_version == Some(ForkName::Pq) {
        if let Err(reason) = GossipTopic::ExecutionPayload.check_pq_signed_message(signed) {
            return resp.error(400, reason);
        }
        SignedExecutionPayloadEnvelopePqView::message(signed)
    } else {
        if !SignedExecutionPayloadEnvelopeView::check_canonical(signed) {
            return resp.error(400, "invalid SignedExecutionPayloadEnvelope");
        }
        SignedExecutionPayloadEnvelopeView::message(signed)
    };
    let slot = ExecutionPayloadView::slot_number(ExecutionPayloadEnvelopeView::payload(envelope));
    if !ctx.spec.gloas_active_at_slot(slot) && !ctx.spec.is_pq_at_slot(slot) {
        return resp.error(400, "execution payload envelopes require Gloas");
    }
    let fork = ctx.spec.fork_at_slot(slot);
    if fork != ForkName::Pq &&
        RequestsLayout::of(ExecutionPayloadEnvelopeView::execution_requests(envelope)) !=
            Some(RequestsLayout::for_fork(fork == ForkName::Heze))
    {
        return resp.error(400, "execution requests do not match the envelope's fork");
    }
    if req.eth_consensus_version != Some(fork) {
        return resp.error(400, "Eth-Consensus-Version must name the envelope's fork");
    }
    resp.await_payload_envelope(&body, EnvelopePublication { blob_data_included }, validation);
}

#[cfg(test)]
mod tests {
    use silver_beacon_state_data::SLOTS_PER_EPOCH;
    use silver_common::{
        BroadcastValidation, TCache, TCacheId, TCacheProducer,
        ssz_view::{BYTES_PER_BLOB, BYTES_PER_KZG_PROOF, NUMBER_OF_COLUMNS, SIGNED_PQ_FIXED},
        test_util::{empty_signed_envelope, empty_signed_envelope_pq},
    };
    use silver_httpcore::ParsedRequest;

    use super::*;
    use crate::{
        ctx::ApiCtx,
        http::{
            json::{Json, ReadFlags},
            router::{Outcome, SSZ_MEDIA_TYPE},
        },
        submission::tests::{SLOT, ctx},
        testing::{dispatch, dispatch_into, posting, status_code},
    };

    const PATH: &str = "/eth/v1/beacon/execution_payload_envelopes";

    fn request(body: &[u8], included: bool) -> ParsedRequest<'_> {
        ParsedRequest {
            body,
            content_type: Some(SSZ_MEDIA_TYPE),
            eth_consensus_version: Some("izar"),
            eth_blob_data_included: Some(if included { "true" } else { "false" }),
            from_web_page: false,
            ..posting(PATH, "")
        }
    }

    fn pq_ctx() -> ApiCtx {
        let mut ctx = ctx();
        ctx.spec.gloas_fork_epoch = 0;
        ctx.spec.pq_fork_epoch = 0;
        ctx
    }

    fn contents(signed: &[u8]) -> Vec<u8> {
        let proofs = 12 + signed.len();
        let blobs = proofs + NUMBER_OF_COLUMNS * BYTES_PER_KZG_PROOF;
        let mut body = [12, proofs, blobs].map(|n| (n as u32).to_le_bytes()).concat();
        body.extend_from_slice(signed);
        body.resize(blobs + BYTES_PER_BLOB, 0);
        body
    }

    fn signed_json(signed: &[u8]) -> serde_json::Value {
        let mut out = Vec::new();
        let flags = ReadFlags { execution_optimistic: false, finalized: false };
        Json::new(&mut out).signed_execution_payload_envelope_pq("izar", flags, signed);
        serde_json::from_slice::<serde_json::Value>(&out).unwrap()["data"].take()
    }

    #[test]
    fn pq_orbit_registration_requests_round_trip_at_the_new_widths() {
        use silver_common::ssz_hash_pq::ExecutionRequestsPqView;

        let mut signed = signed_json(&empty_signed_envelope_pq(SLOT, [3; 32]));
        let requests = &mut signed["message"]["execution_requests"];
        let hex = |byte: u8, len| format!("0x{}", hex::encode(vec![byte; len]));
        requests["validator_pq_registrations"] = serde_json::json!([{
            "source_address": hex(1, 20), "validator_pubkey": hex(2, 48), "pq_data": hex(3, 80), "sweep_threshold": "258",
        }, {
            "source_address": hex(4, 20), "validator_pubkey": hex(5, 48), "pq_data": hex(6, 80), "sweep_threshold": "0",
        }]);
        requests["builder_pq_registrations"] = serde_json::json!([{
            "source_address": hex(7, 20), "builder_pubkey": hex(8, 48), "pq_data": hex(9, 40),
        }]);
        requests["sweep_thresholds"] = serde_json::json!([{
            "source_address": hex(11, 20), "validator_pubkey": hex(12, 40), "threshold": "42000000000",
        }]);
        requests["voluntary_exits"] = serde_json::json!([{ "pubkey": hex(10, 40) }]);
        let bytes = crate::beacon::pq_json::envelope(signed.to_string().as_bytes(), false).unwrap();
        GossipTopic::ExecutionPayload.check_pq_signed_message(&bytes).unwrap();
        let message = SignedExecutionPayloadEnvelopePqView::message(&bytes);
        let sections = ExecutionRequestsPqView::sections(
            ExecutionPayloadEnvelopeView::execution_requests(message),
        );
        assert_eq!(sections[5].len(), 2 * 150);
        assert_eq!(sections[5][150..170], [4; 20]);
        assert_eq!(sections[6].len(), 108);
        assert_eq!(sections[9], [10; 40]);
        assert_eq!(sections[10][60..], 42_000_000_000u64.to_le_bytes());
        assert_eq!(signed_json(&bytes), signed);
        for (field, old_width) in
            [("validator_pq_registrations", 72), ("builder_pq_registrations", 36)]
        {
            let mut old = signed.clone();
            old["message"]["execution_requests"][field][0]["pq_data"] = hex(11, old_width).into();
            assert!(crate::beacon::pq_json::envelope(old.to_string().as_bytes(), false).is_err());
        }
    }

    #[test]
    fn pq_orbit_envelope_json_preserves_payload_offsets_with_and_without_blobs() {
        let ctx = pq_ctx();
        let empty = empty_signed_envelope_pq(SLOT, [3; 32]);
        let mut signed = signed_json(&empty);
        let encode = |json: &serde_json::Value| {
            crate::beacon::pq_json::envelope(json.to_string().as_bytes(), false).unwrap()
        };
        assert_eq!(encode(&signed), empty);
        let payload = &mut signed["message"]["payload"];
        payload["extra_data"] = "0xdeadbeef".into();
        payload["base_fee_per_gas"] = "18446744073709551617".into();
        payload["transactions"] = serde_json::json!(["0x0102", "0x030405"]);
        payload["withdrawals"] = serde_json::json!([{
            "index": "7", "validator_index": "42", "address": format!("0x{}", "ab".repeat(20)), "amount": "100",
        }]);
        payload["block_access_list"] = "0x123456".into();
        let bytes = encode(&signed);
        assert_eq!(signed_json(&bytes), signed);
        let bundled = serde_json::json!({
            "signed_execution_payload_envelope": signed,
            "kzg_proofs": vec![format!("0x{}", "00".repeat(BYTES_PER_KZG_PROOF)); NUMBER_OF_COLUMNS],
            "blobs": [format!("0x{}", "00".repeat(BYTES_PER_BLOB))],
        });
        for (included, json, expected) in
            [(false, signed, bytes.clone()), (true, bundled, contents(&bytes))]
        {
            let mut producer = TCache::producer(TCacheId::BoundaryProcessing, 1 << 20);
            let body = json.to_string();
            let req = ParsedRequest {
                content_type: Some("application/json"),
                ..request(body.as_bytes(), included)
            };
            let Outcome::AwaitingVerdicts(submission) = dispatch_into(&ctx, &req, &mut producer).0
            else {
                panic!("valid envelope waits for validation")
            };
            assert_eq!(producer.read_buffer(submission.accepted[0].ssz).unwrap(), expected);
        }
    }

    #[test]
    fn both_publication_forms_wait_for_validation() {
        let ctx = pq_ctx();
        let signed = empty_signed_envelope_pq(SLOT, [3; 32]);
        for (included, body) in [(false, signed.clone()), (true, contents(&signed))] {
            let mut producer = TCache::producer(TCacheId::BoundaryProcessing, 1 << 20);
            let (outcome, response) = dispatch_into(&ctx, &request(&body, included), &mut producer);
            assert!(response.is_empty());
            let Outcome::AwaitingVerdicts(submission) = outcome else {
                panic!("await publication")
            };
            assert_eq!(
                submission.envelope,
                Some(EnvelopePublication { blob_data_included: included })
            );
            assert_eq!(submission.validation, BroadcastValidation::Gossip);
            assert_eq!(producer.read_buffer(submission.accepted[0].ssz).unwrap(), body);
        }
    }

    /// `BeaconClient::publish_execution_payload_envelope` in helix.
    #[test]
    fn helix_reveal_publishes_contents_under_consensus_and_equivocation() {
        let ctx = pq_ctx();
        let body = contents(&empty_signed_envelope_pq(SLOT, [3; 32]));
        let req = ParsedRequest {
            query: "broadcast_validation=consensus_and_equivocation",
            ..request(&body, true)
        };
        let mut producer = TCache::producer(TCacheId::BoundaryProcessing, 1 << 20);
        let (outcome, response) = dispatch_into(&ctx, &req, &mut producer);
        assert!(response.is_empty(), "answered only once validation settles");
        let Outcome::AwaitingVerdicts(submission) = outcome else { panic!("await publication") };
        assert_eq!(submission.envelope, Some(EnvelopePublication { blob_data_included: true }));
        assert_eq!(submission.validation, BroadcastValidation::ConsensusAndEquivocation);
        assert_eq!(producer.read_buffer(submission.accepted[0].ssz).unwrap(), body);
    }

    #[test]
    fn envelope_publication_changes_scheme_at_izar() {
        let mut ctx = pq_ctx();
        ctx.spec.heze_fork_epoch = 1;
        ctx.spec.pq_fork_epoch = 5;
        let start = ctx.spec.pq_fork_epoch * SLOTS_PER_EPOCH;
        let mut heze = empty_signed_envelope(start - 1, [3; 32]);
        heze.truncate(heze.len() - RequestsLayout::Gloas.empty().len());
        heze.extend_from_slice(RequestsLayout::Heze.empty());
        for (slot, version, bytes) in
            [(start - 1, "heze", heze), (start, "izar", empty_signed_envelope_pq(start, [3; 32]))]
        {
            let req =
                ParsedRequest { eth_consensus_version: Some(version), ..request(&bytes, false) };
            ctx.node_status.wall_slot = slot;
            assert!(matches!(dispatch(&ctx, &req).0, Outcome::AwaitingVerdicts(_)));
            ctx.node_status.wall_slot = if slot == start { start - 1 } else { start };
            assert_eq!(status_code(&dispatch(&ctx, &req).1), "400");
        }
    }

    #[test]
    fn publication_checks_headers_fork_and_requested_validation() {
        let signed = empty_signed_envelope_pq(SLOT, [3; 32]);
        let gloas = empty_signed_envelope(SLOT, [3; 32]);
        let mut ctx = pq_ctx();
        ctx.spec.pq_fork_epoch = u64::MAX;
        assert_eq!(status_code(&dispatch(&ctx, &request(&signed, false)).1), "400");
        let ctx = pq_ctx();
        for req in [
            request(&gloas, false),
            ParsedRequest { eth_consensus_version: Some("gloas"), ..request(&signed, false) },
            ParsedRequest { eth_blob_data_included: None, ..request(&signed, false) },
            ParsedRequest { eth_blob_data_included: Some("yes"), ..request(&signed, false) },
            ParsedRequest { eth_consensus_version: None, ..request(&signed, false) },
            ParsedRequest { eth_consensus_version: Some("fulu"), ..request(&signed, false) },
            ParsedRequest { query: "broadcast_validation=invalid", ..request(&signed, false) },
        ] {
            assert_eq!(status_code(&dispatch(&ctx, &req).1), "400");
        }
        let req = ParsedRequest {
            query: "broadcast_validation=consensus_and_equivocation",
            ..request(&signed, false)
        };
        let Outcome::AwaitingVerdicts(submission) = dispatch(&ctx, &req).0 else {
            panic!("await publication")
        };
        assert_eq!(submission.validation, BroadcastValidation::ConsensusAndEquivocation);
        let req =
            ParsedRequest { content_type: Some("application/json"), ..request(&signed, false) };
        assert_eq!(status_code(&dispatch(&ctx, &req).1), "400");
    }

    #[test]
    fn malformed_payloads_and_bundles_are_rejected_before_submission() {
        let ctx = pq_ctx();
        let valid = empty_signed_envelope_pq(SLOT, [3; 32]);
        let message = SIGNED_PQ_FIXED;
        let payload = message + 80;
        for at in [
            0,
            message,
            message + 4,
            payload + 436,
            payload + 504,
            payload + 508,
            payload + 528,
            valid.len() - 32,
        ] {
            let mut signed = valid.clone();
            signed[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            assert_eq!(
                status_code(&dispatch(&ctx, &request(&signed, false)).1),
                "400",
                "offset {at}"
            );
        }
        let mut bytes = contents(&valid);
        bytes.pop();
        assert_eq!(status_code(&dispatch(&ctx, &request(&bytes, true)).1), "400");
        assert_eq!(status_code(&dispatch(&ctx, &request(&valid, true)).1), "400");
        assert_eq!(status_code(&dispatch(&ctx, &request(&contents(&valid), false)).1), "400");
    }
}
