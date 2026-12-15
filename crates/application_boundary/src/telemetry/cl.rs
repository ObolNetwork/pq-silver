//! CL observations for blocks and signed execution payload envelopes.
//! Source clocks and attempt references follow the work across tile boundaries.

use std::collections::VecDeque;

use silver_common::{
    ClAttempt, ClObject, ClObjectKind, ClOutcome, GossipTopic, IngestionTime, MessageId, Nanos,
    PqMeasurement, PqMeasurementCounters,
    measurement::{AttemptTrace, NativeStage, StageResult},
};

use super::{
    Event, Outbox,
    otlp::KeyValues,
    pq::{NOT_EXPOSED, NOT_REACHED, ProcessId, missing},
    receipts::{KEYS_MAX, Observed, Receipts, WINDOW_SLOTS},
};

const NOT_APPLICABLE: &str = "not_applicable";

const SUMMARY_TIMEOUT_SLOTS: u64 = 2;

pub(super) const PUBLICATIONS_MAX: usize = 16;

struct Hook {
    status: &'static str,
    description: &'static str,
}

const fn available(description: &'static str) -> Hook {
    Hook { status: "available", description }
}

const HANDOFF: Hook = available(
    "LocalGossipHandler accepts the signed API submission before framing. Early local refusals have a failed publication. Only a dedicated producer configured by the operator is attributed.",
);
const NETWORK_RESULT: Hook = available(
    "Controller::loop_body (crates/control/src/tile.rs): invoked is read before \
     PeerManager::handle_event_with_partial takes the PeerEvent::SendGossip of the local block, \
     and the result after it returns. The call fans out to mesh and topic peers synchronously \
     and returns nothing: it may send to no peer, and no recipient count is reported. Its return \
     is accepted at stage network with reason none. Validation refusal and suppression are local \
     results, with invoked not_reached. A publication with no result two slots after its handoff \
     closes expired, with result unknown and invoked not_exposed.",
);
const RECEIPT: Hook = available(
    "Controller::loop_body (crates/control/src/tile.rs), as the gossip handler's NewGossip \
     event is taken, before the block is queued for the beacon state tile. Source gossip only: \
     a beacon API block has no receipt, and its attempt's receipt is not_exposed. \
     handle_incoming (crates/gossip/src/message.rs) decompresses and deduplicates first. A \
     message with an invalid snappy frame has no receipt.",
);
const DECODE: Hook = Hook {
    status: NOT_APPLICABLE,
    description: "No decode step: validation reads the SSZ in place.",
};
const VALIDATION: Hook = available(
    "Controller::loop_body stamps submission to the NewGossipMsg queue. Worker delivery proves admission, with exact acceptance time unavailable. BeaconStateTile::handle_pinned_gossip starts after queue and vote flush, before block checks. Sync covers gossip checks only. Inline orphan retries use a fresh attempt. RPC and disk replay are excluded. Broadcast-on-gossip finishes at relay, with later transition failures reported as import errors. Unrelayed blocks finish at the transition disposition before fork choice import.",
);
const ENVELOPE_NETWORK_RESULT: Hook = available(
    "Controller::loop_body (crates/control/src/tile.rs): invoked is read before \
     PeerManager::handle_event_with_partial takes the PeerEvent::SendGossip of the local \
     envelope, and the result after it returns. The call fans out to mesh and topic peers \
     synchronously and returns nothing: it may send to no peer, and no recipient count is \
     reported. Its return is accepted at stage network with reason none. A local result has \
     invoked not_reached. A reject of BeaconStateTile::handle_execution_payload_envelope \
     (crates/beacon_state/tile/src/tile/gossip.rs) is failed with reason invalid. A copy of a \
     payload already verified, or awaiting its EL verdict, is duplicate_suppressed. An ignore is \
     failed with reason other, read where LocalGossipHandler::complete \
     (crates/control/src/tile/local_gossip.rs) takes the verdict. An ignore includes an envelope \
     parked for its unseen block: it is not sent, then or when the block arrives. A publication \
     with no result two slots after its handoff closes expired, with result unknown and invoked \
     not_exposed.",
);
const ENVELOPE_RECEIPT: Hook = available(
    "Controller::loop_body (crates/control/src/tile.rs), as the gossip handler's NewGossip \
     event is taken, before the envelope is queued for the beacon state tile. Source gossip \
     only: an envelope from the beacon API or from an RPC response has no receipt. \
     handle_incoming (crates/gossip/src/message.rs) decompresses and deduplicates first. A \
     message with an invalid snappy frame has no receipt.",
);
const ENVELOPE_VALIDATION: Hook = available(
    "BeaconStateTile::handle_pinned_gossip from PQ precheck through the envelope verdict, before relay. Parking is deferred. drain_pending_envelope starts a fresh attempt with the original message when its block arrives. RPC and replay processing are excluded. Controller::loop_body stamps NewGossipMsg submission. Delivery proves admission. Inline retries have no queue.",
);
const BLOCK_IMPORT: Hook = available(
    "Success: BeaconStateTile::import_block (crates/beacon_state/tile/src/tile/block.rs), after \
     fork choice takes the block and before the head recompute and its notifications. It covers \
     gossip, beacon API and RPC blocks, and blocks held for their data columns. Optimistic \
     import is included. Gossip and API imports carry the validating attempt. RPC has no such owner. Failure: relayed gossip \
     and beacon API blocks only. BeaconStateTile::apply_or_reject rejects a block whose \
     transition fails, observed at the transition disposition. Each is error with \
     reason other: the transition error does not separate invalid input from a missing parent \
     shuffling. An unrelayed block's transition failure is its validation reject. A held block \
     dropped before import has no cancelled result.",
);
const ENVELOPE_EXECUTION: Hook = available(
    "Engine tile newPayload result at RPC decode or request failure, before optimistic status conversion. Later forkchoiceUpdated and cached results are excluded.",
);
const ENVELOPE_IMPORT: Hook = available(
    "BeaconStateTile::settle_judged_payload after the fork choice verified flag is committed, including optimistic import, before dependent work resumes. Only successful imports are reported.",
);
const ENVELOPE_AVAILABLE: Hook = available(
    "Post-EL gate in release_el_verified_envelope, including no blobs and data-last completion. Bootstrap and finalized sync bypasses have no decision. Nonterminal column errors produce no result.",
);
const NO_SUCH_STAGE: Hook =
    Hook { status: NOT_APPLICABLE, description: "a block has no such stage" };

struct Coverage {
    kind: ClObjectKind,
    handoff: Hook,
    network_result: Hook,
    receipt: Hook,
    validation: Hook,
    import: Hook,
    payload_available: Hook,
    execution_validation: Hook,
    receive_sources: &'static [&'static str],
    publication_roles: &'static [&'static str],
}

const COVERAGE: [Coverage; 2] = [
    Coverage {
        kind: ClObjectKind::BeaconBlock,
        handoff: HANDOFF,
        network_result: NETWORK_RESULT,
        receipt: RECEIPT,
        validation: VALIDATION,
        import: BLOCK_IMPORT,
        payload_available: NO_SUCH_STAGE,
        execution_validation: NO_SUCH_STAGE,
        receive_sources: &["gossip", "api"],
        publication_roles: &["api_submission"],
    },
    Coverage {
        kind: ClObjectKind::ExecutionPayloadEnvelope,
        handoff: HANDOFF,
        network_result: ENVELOPE_NETWORK_RESULT,
        receipt: ENVELOPE_RECEIPT,
        validation: ENVELOPE_VALIDATION,
        import: ENVELOPE_IMPORT,
        payload_available: ENVELOPE_AVAILABLE,
        execution_validation: ENVELOPE_EXECUTION,
        receive_sources: &["gossip"],
        publication_roles: &["api_submission"],
    },
];

impl Coverage {
    fn write(&self, to: &mut KeyValues, originator: bool, execution: bool) {
        to.str("object_kind", kind_name(self.kind));
        to.map("hooks", |hooks| {
            for (name, hook) in [
                ("handoff", &self.handoff),
                ("network_result", &self.network_result),
                ("receipt", &self.receipt),
                ("decode", &DECODE),
                ("validation", &self.validation),
                ("import", &self.import),
                ("payload_available", &self.payload_available),
                ("execution_validation", &self.execution_validation),
            ] {
                hooks.map(name, |out| {
                    if !execution &&
                        self.kind == ClObjectKind::ExecutionPayloadEnvelope &&
                        name == "execution_validation"
                    {
                        out.str("status", NOT_APPLICABLE);
                        out.str("description", "No execution client is configured.");
                        return;
                    }
                    out.str("status", hook.status);
                    out.str("description", hook.description);
                });
            }
        });
        to.str("receipt_after_decompression", "yes");
        to.str("receipt_after_deduplication", "yes");
        to.str("receipt_after_validation_queue", "no");
        to.list("receive_sources", |sources| {
            for source in self.receive_sources {
                sources.str(source);
            }
        });
        to.list("publication_roles", |roles| {
            if originator {
                roles.str("originator");
                return;
            }
            for role in self.publication_roles {
                roles.str(role);
            }
        });
    }
}

fn kind_name(kind: ClObjectKind) -> &'static str {
    match kind {
        ClObjectKind::BeaconBlock => "beacon_block",
        ClObjectKind::ExecutionPayloadEnvelope => "execution_payload_envelope",
    }
}

fn topic(kind: ClObjectKind) -> GossipTopic {
    match kind {
        ClObjectKind::BeaconBlock => GossipTopic::BeaconBlock,
        ClObjectKind::ExecutionPayloadEnvelope => GossipTopic::ExecutionPayload,
    }
}

/// `gap` is why an undecoded object has no identity.
fn write_object(to: &mut KeyValues, object: Option<&ClObject>, gap: &str) {
    let Some(object) = object else { return missing(to, "eth.cl.object", gap) };
    let root = |to: &mut KeyValues, key: &str, root: Option<&[u8; 32]>| match root {
        Some(root) => to.hex(key, root),
        None => missing(to, key, NOT_EXPOSED),
    };
    to.map("eth.cl.object", |out| {
        out.str("kind", kind_name(object.kind));
        out.int("slot", object.slot);
        root(out, "beacon_block_root", object.beacon_block_root.as_ref());
        match object.kind {
            ClObjectKind::BeaconBlock => out.int("proposer_index", object.index),
            ClObjectKind::ExecutionPayloadEnvelope => {
                out.decimal("builder_index", object.index);
                root(out, "execution_block_hash", object.execution_block_hash.as_ref());
                // Hashing an envelope only for the export is not allowed.
                missing(out, "signed_envelope_root", NOT_EXPOSED);
            }
        }
    });
}

fn write_ref(process: &ProcessId, to: &mut KeyValues, key: &str, id: Option<&str>) {
    match id {
        Some(id) => process.reference(to, key, id),
        None => missing(to, key, NOT_EXPOSED),
    }
}

#[derive(Clone, Copy)]
struct Message {
    kind: ClObjectKind,
    id: MessageId,
    fork_digest: [u8; 4],
}

impl Message {
    fn write(&self, to: &mut KeyValues) {
        to.map("eth.cl.message", |message| {
            let digest = format!("{:08x}", u32::from_be_bytes(self.fork_digest));
            message.str("topic", &topic(self.kind).to_wire(&digest));
            message.hex("gossip_id", &self.id.id);
        });
    }
}

/// A local object from its handoff to its result or timeout. Its identity
/// comes with its validation, which may follow the fan-out.
struct Publication {
    kind: ClObjectKind,
    message: MessageId,
    handoff: IngestionTime,
    validated: Option<ClAttempt>,
    sent: Option<Sent>,
}

/// The fan-out of `PeerManager` returned.
#[derive(Clone, Copy)]
struct Sent {
    fork_digest: [u8; 4],
    requested: IngestionTime,
    returned: IngestionTime,
}

enum Published {
    Local { outcome: &'static str, reason: &'static str, at: IngestionTime },
    Sent(Sent),
    Expired(IngestionTime),
    Interrupted(IngestionTime),
}

impl Published {
    fn closed(&self) -> IngestionTime {
        match self {
            Self::Local { at, .. } | Self::Expired(at) | Self::Interrupted(at) => *at,
            Self::Sent(sent) => sent.returned,
        }
    }
}

pub(super) struct ClContext {
    pub(super) genesis_validators_root: [u8; 32],
    pub(super) genesis: Nanos,
    pub(super) slot_duration: Nanos,
    pub(super) client_commit: String,
    pub(super) deployment: String,
    pub(super) producer: Option<String>,
    pub(super) execution: bool,
}

impl ClContext {
    pub(super) fn identity(&self, data: &mut KeyValues, prefix: &str, process: &ProcessId) {
        data.map(&format!("{prefix}.chain"), |chain| {
            chain.hex("genesis_validators_root", &self.genesis_validators_root);
            chain.int("genesis_time_unix_seconds", self.genesis.0 / Nanos::from_secs(1).0);
            chain.decimal("slot_duration_ns", self.slot_duration.0);
        });
        data.str(&format!("{prefix}.client_revision"), &format!("silver/{}", self.client_commit));
        data.str(&format!("{prefix}.instrumentation_revision"), "silver-orbit-1");
        data.str(&format!("{prefix}.deployment_ref"), &self.deployment);
        data.map(&format!("{prefix}.clock"), |clock| {
            clock.str("source_process_id", &process.0);
            clock.decimal("wall_resolution_ns", 1);
            clock.decimal("monotonic_resolution_ns", 1);
            clock.str("monotonic_origin", "the TSC origin the process's tiles share");
        });
    }
}

pub(super) struct ClEvents {
    producer: Option<String>,
    process: ProcessId,
    slot_duration: Nanos,
    publications: VecDeque<Publication>,
    receipts: Receipts,
    received: u64,
    published: u64,
    stages: u64,
}

impl ClEvents {
    pub(super) fn new(process: ProcessId, context: &ClContext, out: &mut Outbox) -> Self {
        ClObjectKind::start_measuring();
        let events = Self {
            producer: context.producer.clone(),
            process,
            slot_duration: context.slot_duration,
            publications: VecDeque::new(),
            receipts: Receipts::new(context.genesis, context.slot_duration),
            received: 0,
            published: 0,
            stages: 0,
        };
        events.context(context, out);
        events
    }

    fn context(&self, context: &ClContext, out: &mut Outbox) {
        out.record(Event::ClContext, IngestionTime::now().real(), None, |data| {
            context.identity(data, "eth.cl", &self.process);
            data.str("eth.cl.protocol", "gossipsub");
            data.str("eth.cl.protocol_variant", "baseline");
            data.str(
                "eth.cl.gossip_id_rule",
                "sha256(MESSAGE_DOMAIN_VALID_SNAPPY ++ uint64_le(len(topic)) ++ topic ++ \
                 snappy_decompress(data))[:20]",
            );
            data.list("eth.cl.coverage", |coverage| {
                for entry in &COVERAGE {
                    coverage
                        .map(|out| entry.write(out, self.producer.is_some(), context.execution));
                }
            });
            data.map("eth.cl.limits", |limits| {
                limits.int("dedup_slots", WINDOW_SLOTS);
                limits.int("max_tracked_receipts", KEYS_MAX as u64);
                limits.int("summary_timeout_slots", SUMMARY_TIMEOUT_SLOTS);
            });
        });
    }

    pub(super) fn spin(&mut self, out: &mut Outbox) {
        if self.publications.is_empty() {
            return;
        }
        self.expire_publications(IngestionTime::now(), out);
    }

    pub(super) fn on_measurement(&mut self, measurement: PqMeasurement, out: &mut Outbox) {
        match measurement {
            PqMeasurement::LocalSubmitted { kind, message, handoff, .. } => {
                if self.publications.len() == PUBLICATIONS_MAX {
                    PqMeasurementCounters::SummaryEvictions.inc();
                    self.close_oldest_publication(
                        Published::Interrupted(IngestionTime::now()),
                        out,
                    );
                }
                let publication =
                    Publication { kind, message, handoff, validated: None, sent: None };
                self.publications.push_back(publication);
            }
            PqMeasurement::LocalRefused { message, at: refused } => {
                let Some(at) = self.publication_of(message) else { return };
                let refused = Published::Local { outcome: "failed", reason: "other", at: refused };
                self.close_publication(at, refused, out);
            }
            PqMeasurement::LocalSent { message, fork_digest, requested, returned, .. } => {
                let Some(at) = self.publication_of(message) else { return };
                let sent = Sent { fork_digest, requested, returned };
                if self.publications[at].validated.is_some() {
                    return self.close_publication(at, Published::Sent(sent), out);
                }
                self.publications[at].sent = Some(sent);
            }
            PqMeasurement::Received { topic, message, fork_digest, at } => {
                let Some(kind) = ClObjectKind::attempted(topic) else { return };
                self.on_received(Message { kind, id: message, fork_digest }, at, out);
            }
            PqMeasurement::NativeStage(stage) => self.on_stage(stage, out),
            PqMeasurement::HandoffFailed { kind, handoff, at } => self.emit_publication(
                Publication {
                    kind,
                    handoff,
                    message: MessageId::default(),
                    validated: None,
                    sent: None,
                },
                Published::Local { outcome: "failed", reason: "other", at },
                out,
            ),
            PqMeasurement::Object(attempt) => self.on_attempt(attempt, out),
            _ => {}
        }
    }

    fn publication_of(&self, message: MessageId) -> Option<usize> {
        self.publications.iter().position(|publication| publication.message == message)
    }

    fn on_received(&mut self, message: Message, at: IngestionTime, out: &mut Outbox) {
        match self.receipts.observe(message.id, at, self.received) {
            Observed::New => {}
            Observed::Known => return,
            Observed::Lost => return PqMeasurementCounters::CaptureLost.inc(),
            Observed::Withheld => return PqMeasurementCounters::ReceiptsWithheld.inc(),
        }
        let receipt = format!("receipt-{}", self.received);
        self.received += 1;
        let process = &self.process;
        out.record(Event::ObjectReceived, at.real(), None, |data| {
            process.reference(data, "eth.cl.receipt", &receipt);
            data.str("eth.cl.object_kind", kind_name(message.kind));
            message.write(data);
            data.str("eth.cl.source", "gossip");
            process.time(data, "eth.cl.received", at);
        });
    }

    fn on_attempt(&mut self, attempt: ClAttempt, out: &mut Outbox) {
        let ClAttempt { kind, message, fork_digest, started, finished, relayed, .. } = attempt;
        let message = Message { kind, id: message, fork_digest };
        // The relay accepts a block: a later reject is its import failing.
        let (verdict, validated) = match relayed {
            Some(at) => (ClOutcome::Accepted, at),
            None => (attempt.outcome, finished),
        };
        let failed_import = relayed.is_some() && attempt.outcome == ClOutcome::Rejected;
        let attempt_id = format!("attempt-{}", attempt.id);
        let receipt = (!attempt.local).then(|| self.receipts.bind(attempt.message)).flatten();
        if !attempt.local && receipt.is_none() {
            PqMeasurementCounters::CorrelationLost.inc();
        }
        let receipt = receipt.map(|(receipt, _)| format!("receipt-{receipt}"));
        let process = &self.process;
        let (outcome, reason) = match verdict {
            ClOutcome::Accepted => ("accepted", "none"),
            ClOutcome::Rejected => ("rejected", "invalid"),
            ClOutcome::Duplicate => ("ignored", "duplicate"),
            ClOutcome::Ignored => ("ignored", "other"),
            ClOutcome::UnknownParent => ("deferred", "unknown_parent"),
            ClOutcome::Deferred => ("deferred", "other"),
        };
        let error = (outcome == "rejected").then_some(reason);
        out.record(Event::ObjectProcessed, validated.real(), error, |data| {
            process.reference(data, "eth.cl.attempt", &attempt_id);
            write_ref(process, data, "eth.cl.receipt", receipt.as_deref());
            data.str("eth.cl.object_kind", kind_name(kind));
            write_object(data, attempt.object.as_ref(), "not_decoded");
            message.write(data);
            process.point(data, "eth.cl.submitted", attempt.submitted, NOT_APPLICABLE);
            data.map("eth.cl.admission", |admission| {
                if attempt.submitted.is_some() {
                    admission.str("outcome", "accepted");
                    missing(admission, "at", NOT_EXPOSED);
                } else {
                    admission.str("outcome", NOT_APPLICABLE);
                }
            });
            missing(data, "eth.cl.decode_started", NOT_APPLICABLE);
            missing(data, "eth.cl.decode_finished", NOT_APPLICABLE);
            process.time(data, "eth.cl.validation_started", started);
            process.time(data, "eth.cl.validation_finished", validated);
            data.str("eth.cl.outcome", outcome);
            data.str("eth.cl.reason", reason);
            process.closed(data, "eth.cl.closed", validated, "resolved");
            if kind == ClObjectKind::BeaconBlock {
                data.map("eth.cl.readiness_gaps", |gaps| {
                    gaps.str("data_availability", NOT_APPLICABLE);
                    gaps.str("execution", NOT_APPLICABLE);
                });
            }
        });
        if failed_import && let Some(object) = attempt.object {
            let owner = AttemptTrace {
                id: attempt.id,
                submitted: attempt.submitted,
                local: attempt.local,
                message: attempt.message,
                digest: fork_digest,
                decision: Some(finished),
            };
            self.on_stage(
                NativeStage {
                    object,
                    owner: Some(owner),
                    observed: finished,
                    result: StageResult::ImportError,
                },
                out,
            );
        }
        self.on_local_attempt(attempt, verdict, out);
    }

    fn on_local_attempt(&mut self, attempt: ClAttempt, verdict: ClOutcome, out: &mut Outbox) {
        if !attempt.local {
            return;
        }
        let Some(at) = self.publication_of(attempt.message) else { return };
        self.publications[at].validated = Some(attempt);
        let closed = match (self.publications[at].sent, verdict) {
            (Some(sent), _) => Published::Sent(sent),
            (None, ClOutcome::Duplicate) => Published::Local {
                outcome: "duplicate_suppressed",
                reason: "duplicate",
                at: attempt.finished,
            },
            (None, ClOutcome::Rejected) => {
                Published::Local { outcome: "failed", reason: "invalid", at: attempt.finished }
            }
            // The fan-out, a refusal or the timeout closes it.
            (None, _) => return,
        };
        self.close_publication(at, closed, out);
    }

    fn on_stage(
        &mut self,
        NativeStage { object, owner, result, observed }: NativeStage,
        out: &mut Outbox,
    ) {
        let stage_id = format!("stage-{}", self.stages);
        self.stages += 1;
        let (stage, outcome, reason) = match result {
            StageResult::Imported => ("import", "success", "none"),
            StageResult::ImportError => ("import", "error", "other"),
            StageResult::Available => ("data_availability", "success", "none"),
            StageResult::Valid => ("execution", "valid", "none"),
            StageResult::Invalid => ("execution", "invalid", "invalid_object"),
            StageResult::InvalidHash => ("execution", "invalid", "invalid_block_hash"),
            StageResult::Accepted => ("execution", "accepted", "none"),
            StageResult::Syncing => ("execution", "syncing", "none"),
            StageResult::RpcError => ("execution", "error", "rpc_error"),
            StageResult::Timeout => ("execution", "error", "timeout"),
        };
        let error = (reason != "none").then_some(reason);
        let process = &self.process;
        out.record(Event::ObjectStage, observed.real(), error, |data| {
            process.reference(data, "eth.cl.stage_id", &stage_id);
            data.str("eth.cl.object_kind", kind_name(object.kind));
            write_object(data, Some(&object), NOT_EXPOSED);
            if let Some(owner) = owner {
                Message { kind: object.kind, id: owner.message, fork_digest: owner.digest }
                    .write(data);
                process.reference(data, "eth.cl.related_attempt", &format!("attempt-{}", owner.id));
                if owner.local {
                    missing(data, "eth.cl.related_receipt", NOT_APPLICABLE);
                } else {
                    let receipt =
                        self.receipts.bind(owner.message).map(|(id, _)| format!("receipt-{id}"));
                    write_ref(process, data, "eth.cl.related_receipt", receipt.as_deref());
                }
            } else {
                for key in ["eth.cl.message", "eth.cl.related_receipt", "eth.cl.related_attempt"] {
                    missing(data, key, NOT_EXPOSED);
                }
            }
            data.str("eth.cl.stage", stage);
            process.time(data, "eth.cl.observed", observed);
            data.str("eth.cl.outcome", outcome);
            data.str("eth.cl.reason", reason);
        });
    }

    fn expire_publications(&mut self, now: IngestionTime, out: &mut Outbox) {
        let timeout = Nanos(SUMMARY_TIMEOUT_SLOTS * self.slot_duration.0);
        while let Some(oldest) = self.publications.front() {
            if now
                .internal()
                .as_delta_nanos()
                .0
                .saturating_sub(oldest.handoff.internal().as_delta_nanos().0) <
                timeout.0
            {
                return;
            }
            self.close_oldest_publication(Published::Expired(now), out);
        }
    }

    /// Without a result in time the observation expires.
    fn close_oldest_publication(&mut self, fallback: Published, out: &mut Outbox) {
        let Some(oldest) = self.publications.front() else { return };
        let published = oldest.sent.map_or(fallback, Published::Sent);
        self.close_publication(0, published, out);
    }

    fn close_publication(&mut self, at: usize, published: Published, out: &mut Outbox) {
        let Some(publication) = self.publications.remove(at) else { return };
        self.emit_publication(publication, published, out);
    }

    fn emit_publication(
        &mut self,
        publication: Publication,
        published: Published,
        out: &mut Outbox,
    ) {
        let Publication { kind, message, handoff, validated, sent } = publication;
        let identity = validated.and_then(|attempt| attempt.object);
        let fork_digest = validated.map(|attempt| attempt.fork_digest);
        let fork_digest = fork_digest.or(sent.map(|sent| sent.fork_digest));
        let id = format!("publication-{}", self.published);
        self.published += 1;

        let error = match published {
            Published::Local { outcome: "failed", reason, .. } => Some(reason),
            _ => None,
        };
        let closed = published.closed();
        let process = &self.process;
        out.record(Event::ObjectPublication, closed.real(), error, |data| {
            process.reference(data, "eth.cl.publication", &id);
            data.str("eth.cl.object_kind", kind_name(kind));
            write_object(data, identity.as_ref(), NOT_EXPOSED);
            match fork_digest {
                Some(fork_digest) => Message { kind, id: message, fork_digest }.write(data),
                None => missing(data, "eth.cl.message", NOT_EXPOSED),
            }
            write_origin(data, self.producer.as_deref());
            process.time(data, "eth.cl.handoff", handoff);
            match &published {
                Published::Local { .. } => missing(data, "eth.cl.invoked", NOT_REACHED),
                Published::Sent(sent) => process.time(data, "eth.cl.invoked", sent.requested),
                Published::Expired(_) | Published::Interrupted(_) => {
                    missing(data, "eth.cl.invoked", NOT_EXPOSED)
                }
            }
            data.map("eth.cl.result", |result| match published {
                Published::Local { outcome, reason, at } => {
                    result.str("outcome", outcome);
                    result.str("stage", "local");
                    process.time(result, "at", at);
                    result.str("reason", reason);
                }
                // The fan-out reports no recipient count.
                Published::Sent(sent) => {
                    result.str("outcome", "accepted");
                    result.str("stage", "network");
                    process.time(result, "at", sent.returned);
                    result.str("reason", "none");
                }
                Published::Expired(_) | Published::Interrupted(_) => {
                    result.str("outcome", "unknown")
                }
            });
            let cause = match published {
                Published::Expired(_) => "expired",
                Published::Interrupted(_) => "interrupted",
                _ => "resolved",
            };
            process.closed(data, "eth.cl.closed", closed, cause);
        });
    }
}

pub(super) fn write_origin(data: &mut KeyValues, producer: Option<&str>) {
    if let Some(reference) = producer {
        data.str("eth.cl.role", "originator");
        data.map("eth.cl.origin", |origin| {
            origin.str("basis", "configured_producer");
            origin.str("reference", reference);
        });
    } else {
        data.str("eth.cl.role", "api_submission");
        data.map("eth.cl.origin", |origin| origin.str("basis", "unknown"));
    }
}
