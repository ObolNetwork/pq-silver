use silver_beacon_state_data::{Epoch, SLOTS_PER_EPOCH, StateReadView};
use silver_common::json_fields::parse_uint64;

use crate::{
    ctx::ApiCtx,
    http::{ids::body_entries, response::Response, router::Request},
};

pub(crate) fn epoch_param(req: &Request<'_>, resp: &mut Response<'_>) -> Option<Epoch> {
    let epoch = req.params.get("epoch").expect("{epoch} in the route pattern");
    let parsed = parse_uint64(epoch);
    if parsed.is_none() {
        resp.error(400, "invalid epoch");
    }
    parsed
}

pub(crate) fn duty_epoch(
    req: &Request<'_>,
    ctx: &ApiCtx,
    resp: &mut Response<'_>,
) -> Option<Epoch> {
    let epoch = epoch_param(req, resp)?;
    if epoch == ctx.spec.pq_fork_epoch {
        if ctx.node_status.wall_slot / SLOTS_PER_EPOCH < epoch {
            resp.error(400, "Izar duties are unavailable until the fork epoch");
            return None;
        }
        if !ctx.read_state(|view| view.is_pq()) {
            resp.error(503, "the upgraded state is not published yet");
            return None;
        }
    }
    Some(epoch)
}

/// A validator client on the wall clock can ask for the next epoch's duties
/// in the moment before the head state crosses into the current epoch.
pub(crate) fn head_state_lags_boundary(view: &StateReadView<'_>, epoch: Epoch) -> bool {
    epoch == view.slot.current_epoch() + 2 &&
        (view.slot.slot_number() + 1).is_multiple_of(SLOTS_PER_EPOCH)
}

pub(crate) fn requested_indices(req: &Request<'_>, resp: &mut Response<'_>) -> Option<Vec<u64>> {
    let entries: Vec<&str> = body_entries(req.body, resp)?;
    let Some(mut indices) = entries.into_iter().map(parse_uint64).collect::<Option<Vec<_>>>()
    else {
        resp.error(400, "invalid request body");
        return None;
    };
    if indices.is_empty() {
        resp.error(400, "the body must name at least one validator");
        return None;
    }
    indices.sort_unstable();
    indices.dedup();
    Some(indices)
}
