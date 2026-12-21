use serde::Deserialize;
use serde_json::value::RawValue;
use silver_common::{
    TCacheRead, json_fields::uint64, routes, ssz_view::VALIDATOR_PQ_DATA_SIZE, typed,
};

use crate::{
    ctx::{ApiCtx, read_flags},
    http::{
        ids::each_body_entry,
        response::Response,
        router::{Outcome, Request},
    },
};

#[derive(Deserialize)]
struct Selection<'a> {
    #[serde(borrow, default)]
    ids: Option<&'a RawValue>,
}

pub(crate) fn post_validator_pq_registrations(
    req: &Request<'_>,
    ctx: &ApiCtx,
    resp: &mut Response<'_>,
) {
    if !req.body_is_json() {
        return resp.error(415, "expected a JSON request");
    }
    if !req.body.trim_ascii_start().starts_with(b"{") {
        return resp.error(400, "expected a JSON object");
    }
    let Ok(body) = serde_json::from_slice::<Selection>(req.body) else {
        return resp.error(400, "invalid request body");
    };
    #[derive(Deserialize)]
    struct Index(#[serde(deserialize_with = "uint64")] u64);
    let mut ids = Vec::new();
    if let Some(list) = body.ids &&
        let Err(message) =
            each_body_entry(list.get().as_bytes(), |_, Index(index)| ids.push(index))
    {
        return resp.error(400, message);
    }
    let Some(state) = ctx.state_read(req, resp, |view| view.since_heze() && !view.is_pq()) else {
        return;
    };
    if !state.data || ids.is_empty() {
        return resp.json_body(|json| {
            json.flagged_envelope(state.flags, |json| {
                json.begin_array();
                json.end_array();
            })
        });
    }
    ids.sort_unstable();
    ids.dedup();
    let encoded = ids.into_iter().flat_map(u64::to_le_bytes).collect::<Vec<_>>();
    if let Some(ids) = resp.hold(&encoded) {
        resp.defer(Outcome::AwaitingValidatorPqRegistrations(ids));
    }
}

pub(crate) fn respond(
    ctx: &ApiCtx,
    resp: &mut Response<'_>,
    records: Option<TCacheRead>,
    reader: &mut typed::Reader<routes::BeaconApi>,
) {
    let Some(records) = records else {
        return resp.error(503, "registrations unavailable");
    };
    let acquired = reader.acquire_in::<routes::BeaconStateHandoff>(records);
    let Ok((bytes, _)) = acquired.buffer() else {
        return resp.error(503, "registrations expired");
    };
    render(ctx, resp, bytes);
}

fn render(ctx: &ApiCtx, resp: &mut Response<'_>, bytes: &[u8]) {
    let Some((root, records)) = bytes.split_first_chunk::<32>() else {
        return resp.error(500, "missing registration head root");
    };
    let (records, rest) = records.as_chunks::<{ 8 + VALIDATOR_PQ_DATA_SIZE }>();
    if !rest.is_empty() {
        return resp.error(500, "invalid registration list");
    }
    let result = resp.try_json_body(|json| {
        ctx.read_state(|view| {
            json.restart();
            // A reorg or the upgrade can separate the owner's read from this one.
            if &view.slot.state().latest_block_root != root || !view.since_heze() || view.is_pq() {
                return Err((503, "the head is changing"));
            }
            json.begin_flagged_envelope(read_flags(ctx.node_status, &view));
            json.begin_array();
            for record in records {
                let index = u64::from_le_bytes(*record.first_chunk().unwrap());
                let ix = index as usize;
                if ix >= view.validators.count() {
                    return Err((500, "registration names an unknown validator"));
                }
                json.begin_object();
                json.key("validator_index");
                json.quoted_u64(index);
                json.key("validator_pubkey");
                json.hex(view.validators.pubkey(ix));
                json.key("source_address");
                json.hex(view.validators.withdrawals(ix).execution_address());
                json.key("pq_data");
                json.hex(&record[8..]);
                json.end_object();
            }
            json.end_array();
            json.end_object();
            Ok(())
        })
    });
    if let Err((code, message)) = result {
        resp.error(code, message);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use silver_beacon_state_data::{
        BeaconState, BeaconStateOwner, EpochState, EpochStateFinalized, Fork, SLOTS_PER_EPOCH,
        SpecConfig, ValSeed, Withdrawals,
    };
    use silver_common::TCacheProducer;

    use super::*;
    use crate::{
        ctx::test_ctx,
        testing::{answer, body, dispatch_into, json, posting, status_code, submissions},
    };

    const PATH: &str = "/eth/v1/beacon/states/head/validator_pq_registrations";

    pub(crate) fn at(epoch: u64) -> ApiCtx {
        let spec = SpecConfig {
            gloas_fork_epoch: 0,
            heze_fork_epoch: 1,
            pq_fork_epoch: 5,
            ..SpecConfig::reference()
        };
        let slot = epoch * SLOTS_PER_EPOCH;
        let epoch_state = EpochStateFinalized::from_state(EpochState {
            fork: Fork { current_version: spec.fork_version_at(epoch), ..Default::default() },
            ..Default::default()
        });
        let seeds = [ValSeed::default(), ValSeed {
            pubkey: [0xab; 48],
            withdrawal_credentials: Withdrawals::eth1(&[0xcd; 20]),
            ..Default::default()
        }];
        let mut state = BeaconState::for_test(epoch_state, &seeds, slot);
        state.immutable.heze_fork_version = spec.heze_fork_version;
        state.immutable.gloas_fork_version = spec.gloas_fork_version;
        state.immutable.pq_fork_version = spec.pq_fork_version;
        state.immutable.pq_fork_epoch = spec.pq_fork_epoch;
        let mut owner = BeaconStateOwner::new(state);
        let head = owner.roll_fresh();
        owner.publish_state_id(head);
        let mut ctx = test_ctx(&spec, owner.reader());
        ctx.node_status.wall_slot = slot;
        ctx
    }

    #[test]
    fn heze_registration_matches_prysm_json() {
        let ctx = at(3);
        let mut producer = submissions();
        let (outcome, _) =
            dispatch_into(&ctx, &posting(PATH, r#"{"ids":["9","1","1"]}"#), &mut producer);
        let Outcome::AwaitingValidatorPqRegistrations(ids) = outcome else { panic!("{outcome:?}") };
        assert_eq!(
            producer.read_buffer(ids).unwrap(),
            [1u64.to_le_bytes(), 9u64.to_le_bytes()].concat()
        );
        let mut records = ctx.read_state(|v| v.slot.state().latest_block_root.to_vec());
        records.extend_from_slice(&1u64.to_le_bytes());
        records.extend_from_slice(&[0xef; 80]);
        let mut out = Vec::new();
        render(&ctx, &mut Response::new(&mut out, &mut producer), &records);
        assert_eq!(body(&out), format!(
            r#"{{"execution_optimistic":false,"finalized":true,"data":[{{"validator_index":"1","validator_pubkey":"0x{}","source_address":"0x{}","pq_data":"0x{}"}}]}}"#,
            "ab".repeat(48), "cd".repeat(20), "ef".repeat(80)
        ).as_bytes());
        records[0] ^= 1;
        out.clear();
        render(&ctx, &mut Response::new(&mut out, &mut producer), &records);
        assert_eq!(status_code(&out), "503");
    }

    #[test]
    fn only_heze_serves_requested_indices() {
        for epoch in [0, 5] {
            assert_eq!(
                json(&answer(&at(epoch), &posting(PATH, r#"{"ids":["1"]}"#)))["data"],
                serde_json::json!([])
            );
        }
        let ctx = at(3);
        assert_eq!(
            json(&answer(&ctx, &posting(PATH, r#"{"ids":[]}"#)))["data"],
            serde_json::json!([])
        );
        for invalid in [r#"{"ids":["-1"]}"#, r#"{"ids":["0x01"]}"#, r#"{"ids":[1]}"#, "[]", ""] {
            assert_eq!(status_code(&answer(&ctx, &posting(PATH, invalid))), "400");
        }
        assert_eq!(
            status_code(&answer(&ctx, &posting(&PATH.replace("head", "finalized"), "{}"))),
            "404"
        );
    }
}
