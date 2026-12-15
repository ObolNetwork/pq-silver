use silver_beacon_state_data::{
    MAX_ATTESTATION_SIGNATURES_PER_BLOCK, MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK,
    MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK, SpecConfig,
};
use silver_common::{
    IngestionTime, PqMeasurement, SLOTS_PER_EPOCH,
    measurement::{Counts, Packing, ProposalAttempt, Verification, VerificationResult},
    ssz_view::XMSS_SIGNATURE_SIZE,
};

use super::{
    Event, Outbox,
    cl::ClContext,
    otlp::KeyValues,
    pq::{NOT_EXPOSED, NOT_REACHED, ProcessId, missing},
};

pub(super) struct OrbitEvents(pub(super) ProcessId);

impl OrbitEvents {
    pub(super) fn new(
        process: ProcessId,
        ctx: &ClContext,
        spec: &SpecConfig,
        vc: bool,
        out: &mut Outbox,
    ) -> Self {
        let at = IngestionTime::now();
        let epoch =
            at.real().0.saturating_sub(ctx.genesis.0) / ctx.slot_duration.0 / SLOTS_PER_EPOCH;
        let digest = spec.fork_digest_at(epoch, &ctx.genesis_validators_root);
        out.record(Event::OrbitContext, at.real(), None, |data| {
            ctx.identity(data, "eth.orbit", &process);
            data.hex("eth.orbit.fork_digest", &digest);
            data.map("eth.orbit.signature_limits", |limits| {
                limits.int("total", MAX_ATTESTATION_SIGNATURES_PER_BLOCK as u64);
                limits.int("attester_slashing", MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK as u64);
                limits.int("orbit", MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK as u64);
                limits.int("xmss_signature_bytes", XMSS_SIGNATURE_SIZE as u64);
            });
            data.map("eth.orbit.hooks", |hooks| {
                for (key, active, detail) in [
                    ("duty", vc, "Local proposer reservations after dependent-root checks. Closed at terminal failure, replacement or observation end. REST alone gives no network publication evidence."),
                    ("packing", !vc, "Each PQ construction after parent and proposer resolution. Synchronous pack_pq including budget and SSZ assembly. Immutable vote pool at entry. Eligibility after normal filtering, before caps. Selection uses target-epoch roles. Separate REST caller hides the duty ref."),
                    ("verification", !vc, "Decoded PQ block application including reprocessing, excluding gossip-only and disk replay. Inline ordinary attestation checks from signature preparation through the verdict. Count actual SIMD positions, no per-signature cache. Earlier gates including produced-state reuse skip verification."),
                ] {
                    hooks.map(key, |hook| {
                        hook.str("status", if active {"available"} else {"not_applicable"});
                        hook.str("description", if active {detail} else {"Owned by the other client process"});
                    });
                }
            });
        });
        Self(process)
    }

    pub(super) fn on_measurement(&self, m: PqMeasurement, out: &mut Outbox) {
        match m {
            PqMeasurement::OrbitProposal(p) => self.proposal(&p, out),
            PqMeasurement::OrbitVerification(v) => self.verification(&v, out),
            _ => {}
        }
    }

    fn proposal(&self, p: &ProposalAttempt, out: &mut Outbox) {
        let error = p.candidate.is_none().then_some("construction");
        out.record(Event::OrbitProposal, p.closed.real(), error, |data| {
            self.0.reference(data, "eth.orbit.attempt", &format!("build-{}", p.id));
            missing(data, "eth.orbit.duty", NOT_EXPOSED);
            data.int("eth.orbit.slot", p.slot);
            data.int("eth.orbit.proposer_index", p.proposer);
            data.hex("eth.orbit.parent_root", &p.parent);
            if let Some(root) = p.candidate {
                data.hex("eth.orbit.candidate_root", &root);
            } else {
                missing(data, "eth.orbit.candidate_root", NOT_REACHED);
            }
            self.0.closed(data, "eth.orbit.closed", p.closed, "resolved");
            data.str("eth.orbit.outcome", if error.is_some() { "failed" } else { "built" });
            data.str("eth.orbit.reason", error.unwrap_or("none"));
            data.map("eth.orbit.packing", |pack| self.packing(pack, p.packing.as_ref()));
        });
    }

    fn packing(&self, out: &mut KeyValues, p: Option<&Packing>) {
        self.0.point(out, "selection_cut", p.map(|p| p.cut), NOT_REACHED);
        self.0.point(out, "started", p.map(|p| p.started), NOT_REACHED);
        self.0.point(out, "finished", p.map(|p| p.finished), NOT_REACHED);
        out.str("outcome", if p.is_some() { "completed" } else { NOT_REACHED });
        out.map("eligible", |to| {
            let eligible = p.and_then(|p| p.eligible);
            to.str("scope", if eligible.is_some() { "snapshot" } else { NOT_REACHED });
            counts(to, eligible);
        });
        out.map("selected", |to| counts(to, p.map(|p| p.selected)));
        out.map("attester_slashing", |to| {
            for key in ["selected", "reserved"] {
                if let Some(p) = p {
                    to.int(key, p.slashing)
                } else {
                    missing(to, key, NOT_REACHED)
                }
            }
        });
        if let Some(p) = p {
            out.int("ordinary_limit", p.limit)
        } else {
            missing(out, "ordinary_limit", NOT_REACHED)
        }
    }

    fn verification(&self, v: &Verification, out: &mut Outbox) {
        let (outcome, reason) = match v.result {
            VerificationResult::Valid => ("valid", "none"),
            VerificationResult::Invalid => ("invalid", "invalid_signature"),
            VerificationResult::EarlyGate if v.started.is_some() => ("failed", "other"),
            VerificationResult::EarlyGate => (NOT_REACHED, "early_gate"),
            VerificationResult::Deferred => (NOT_REACHED, "deferred"),
        };
        let error = matches!(outcome, "invalid" | "failed").then_some(reason);
        out.record(Event::OrbitVerification, v.closed.real(), error, |data| {
            self.0.reference(data, "eth.orbit.attempt", &format!("verify-{}", v.id));
            if let Some(id) = v.cl_attempt {
                self.0.reference(data, "eth.orbit.cl_processing", &format!("attempt-{id}"));
            } else {
                missing(data, "eth.orbit.cl_processing", NOT_EXPOSED);
            }
            data.int("eth.orbit.slot", v.slot);
            if let Some(root) = v.root {
                data.hex("eth.orbit.block_root", &root);
            } else {
                missing(data, "eth.orbit.block_root", NOT_EXPOSED);
            }
            self.0.closed(data, "eth.orbit.closed", v.closed, "resolved");
            data.str("eth.orbit.outcome", outcome);
            data.str("eth.orbit.reason", reason);
            let gap = if outcome == NOT_REACHED { NOT_REACHED } else { "not_applicable" };
            self.0.point(data, "eth.orbit.started", v.started, gap);
            self.0.point(data, "eth.orbit.finished", v.finished, gap);
            if let Some(n) = v.input {
                data.int("eth.orbit.input_signatures", n);
            } else {
                missing(data, "eth.orbit.input_signatures", NOT_EXPOSED);
            }
            if outcome == NOT_REACHED {
                data.str("eth.orbit.counts_coverage", NOT_REACHED);
                missing(data, "eth.orbit.fresh_verifications", NOT_REACHED);
                missing(data, "eth.orbit.cache_hits", NOT_REACHED);
            } else {
                data.str("eth.orbit.counts_coverage", "complete");
                data.int("eth.orbit.fresh_verifications", v.fresh);
                data.int("eth.orbit.cache_hits", 0);
            }
        });
    }
}

fn counts(out: &mut KeyValues, counts: Option<Counts>) {
    if let Some(counts) = counts {
        out.int("core", counts.core);
        out.int("orbit", counts.orbit);
    } else {
        missing(out, "core", NOT_REACHED);
        missing(out, "orbit", NOT_REACHED);
    }
}
