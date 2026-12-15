use silver_beacon_state_data::{
    Epoch, SpecConfig, StateReadView, pq::MIN_ATTESTATION_INCLUSION_DELAY_PQ,
};
use silver_common::{
    SubnetsBySlot,
    ssz_view::{BeaconBlockBodyPqView, MAX_ATTESTATIONS_PQ, MAX_COMMITTEES_PER_SLOT_PQ},
};

use crate::{
    ctx::ApiCtx,
    http::{json::Json, response::Response, router::Request},
    validator::attester_duties::AttesterDuty,
};

pub(crate) fn configured(spec: &SpecConfig) -> [(&'static str, u64); 5] {
    [
        ("MAX_COMMITTEES_PER_SLOT_PQ", MAX_COMMITTEES_PER_SLOT_PQ as u64),
        ("MIN_ATTESTATION_INCLUSION_DELAY_PQ", MIN_ATTESTATION_INCLUSION_DELAY_PQ),
        ("MAX_ATTESTATIONS_PQ", MAX_ATTESTATIONS_PQ as u64),
        ("X_MAX_COMMITTEE_COUNT_PER_SLOT", spec.pq.committee_limit),
        ("ATTESTATION_SUBNET_COUNT_PQ", spec.pq.subnet_count),
    ]
}

pub(crate) fn post_attester_slashing(_req: &Request, _ctx: &ApiCtx, resp: &mut Response) {
    resp.error(400, "PQ attester slashings unavailable");
}

#[derive(Default)]
pub(crate) struct DutyFields {}

impl DutyFields {
    pub(crate) fn read(_view: &StateReadView, _epoch: Epoch, _index: u64) -> Option<Self> {
        Some(Self::default())
    }
    pub(crate) fn subscribe(&self, _duty: &AttesterDuty, _by_slot: &mut SubnetsBySlot) {}
    pub(crate) fn write(&self, _json: &mut Json) {}
}

impl Json<'_> {
    pub(crate) fn pq_attestations(&mut self, body: &[u8]) {
        debug_assert!(BeaconBlockBodyPqView::check_variant_fields(body));
        self.key("attester_slashings");
        self.begin_array();
        self.end_array();
        self.key("attestations");
        self.begin_array();
        self.end_array();
    }

    pub(crate) fn pq_body_tail(&mut self, _body: &[u8]) {}
}
