use std::collections::VecDeque;

use silver_common::{
    GossipTopic, IngestionTime, MessageId, PqMeasurement, PqMeasurementCounters, SLOTS_PER_EPOCH,
    measurement::{Membership, Subscription, Vote},
};

use super::{
    Event, Outbox,
    cl::{ClContext, write_origin},
    otlp::KeyValues,
    pq::{NOT_EXPOSED, NOT_REACHED, ProcessId, missing},
    receipts::{Observed, Receipts},
};

const CONTEXT: &str = "attestations-0";
const SLOTS: u64 = 4;
const KEYS: usize = 16_384;
const PENDING: usize = 4096 - super::cl::PUBLICATIONS_MAX;

type ReceiptKey = ([u8; 4], u64, MessageId);

pub(super) struct VoteEvents {
    process: ProcessId,
    producer: Option<String>,
    receipts: Receipts<ReceiptKey>,
    pending: VecDeque<Vote>,
    next: u64,
    timeout: u64,
}

impl VoteEvents {
    pub(super) fn new(process: ProcessId, ctx: &ClContext, mask: u64, out: &mut Outbox) -> Self {
        out.record_in(CONTEXT, Event::ClContext, IngestionTime::now().real(), None, |data| {
            ctx.identity(data, "eth.cl", &process);
            data.str("eth.cl.protocol","gossipsub");
            data.str("eth.cl.protocol_variant","baseline");
            data.str("eth.cl.gossip_id_rule","sha256(MESSAGE_DOMAIN_VALID_SNAPPY ++ uint64_le(len(topic)) ++ topic ++ snappy_decompress(data))[:20]");
            data.list("eth.cl.coverage", |coverage| coverage.map(|entry| {
                entry.str("object_kind", "single_attestation");
                entry.map("hooks", |hooks| {
                    for (key,status,description) in [
                        ("handoff","available","LocalGossipHandler::inject receives complete SSZ before compression and queueing. Earlier API filters are outside this path."),
                        ("network_result","available","Around the local SendGossip call into PeerManager. Synchronous return gives no peer count and can include zero recipients."),
                        ("receipt","available","Complete Snappy output before gossip ID calculation, second deduplication, relay copy and validation queue. Fast duplicates already filtered. Only delivered copies are retained."),
                        ("decode","not_applicable","Direct fixed-layout SingleAttestation view"),
                        ("validation","not_applicable","No processing events for this profile"),
                        ("import","not_applicable","Single vote"),
                        ("payload_available","not_applicable","Single vote"),
                        ("execution_validation","not_applicable","Single vote"),
                    ] {
                        hooks.map(key, |hook| {
                            hook.str("status",status);
                            hook.str("description",description);
                        });
                    }
                });
                entry.str("receipt_after_decompression","yes");
                entry.str("receipt_after_deduplication","yes");
                entry.str("receipt_after_validation_queue","no");
                entry.str("receipt_identity","gossip_id");
                entry.list("receive_sources", |v| v.str("gossip"));
                entry.list("publication_roles", |v| v.str(if ctx.producer.is_some() {"originator"} else {"api_submission"}));
            }));
            data.map("eth.cl.limits", |v| {
                v.int("dedup_slots", SLOTS);
                v.int("max_tracked_receipts", KEYS as u64);
                v.int("summary_timeout_slots", 2);
            });
            data.map("eth.cl.attestation_sampling", |v| {
                v.int("slots_per_epoch", SLOTS_PER_EPOCH);
                v.list("slot_positions", |list| write_mask(list,mask));
            });
            data.map("eth.cl.attestation_subscriptions",|v| {
                v.str("status","available");
                v.str("description","PeerManager effective local topic membership per active digest, captured on changes, at startup, each epoch and after gaps.");
            });
        });
        Self {
            process,
            producer: ctx.producer.clone(),
            receipts: Receipts::bounded(ctx.genesis, ctx.slot_duration, SLOTS, KEYS),
            pending: VecDeque::new(),
            next: 0,
            timeout: 2 * ctx.slot_duration.0,
        }
    }

    pub(super) fn on_measurement(&mut self, sample: PqMeasurement, out: &mut Outbox) {
        match sample {
            PqMeasurement::Vote(v) if !v.local => self.received(v, out),
            PqMeasurement::Vote(v) => {
                if let Some(at) = v.failed_at {
                    self.publish(v, None, at, out);
                } else if self.pending.len() == PENDING {
                    PqMeasurementCounters::SummaryEvictions.inc();
                } else {
                    self.pending.push_back(v);
                }
            }
            PqMeasurement::Subscription(s) => self.subscription(s, out),
            PqMeasurement::LocalSent {
                topic: GossipTopic::BeaconAttestation(subnet),
                message,
                fork_digest,
                requested,
                returned,
            } => {
                if let Some(index) = self.pending.iter().position(|v| {
                    v.message == Some(message) &&
                        v.digest == Some(fork_digest) &&
                        v.subnet == subnet
                }) {
                    let v = self.pending.remove(index).unwrap();
                    self.publish(v, Some(requested), returned, out);
                }
            }
            PqMeasurement::LocalRefused { message, at } => {
                if let Some(index) = self.pending.iter().position(|v| v.message == Some(message)) {
                    let v = self.pending.remove(index).unwrap();
                    self.publish(v, None, at, out);
                }
            }
            _ => {}
        }
    }

    pub(super) fn expire(&mut self, out: &mut Outbox) {
        if self.pending.is_empty() {
            return;
        }
        let now = IngestionTime::now();
        while self.pending.front().is_some_and(|v| {
            now.internal().as_delta_nanos().0.saturating_sub(v.at.internal().as_delta_nanos().0) >=
                self.timeout
        }) {
            let v = self.pending.pop_front().unwrap();
            self.publish_at(v, None, None, now, out);
        }
    }

    fn subscription(&self, s: Subscription, out: &mut Outbox) {
        out.record_in(CONTEXT, Event::Subscription, s.observed.real(), None, |data| {
            data.hex("eth.cl.fork_digest", &s.digest);
            data.int("eth.cl.subscription_seq", s.sequence);
            data.str("eth.cl.operation", match s.operation {
                Membership::Snapshot => "snapshot",
                Membership::Subscribe => "subscribe",
                Membership::Unsubscribe => "unsubscribe",
            });
            data.list("eth.cl.subnets", |l| write_mask(l, s.subnets));
            self.process.time(data, "eth.cl.observed", s.observed);
        });
    }

    fn received(&mut self, v: Vote, out: &mut Outbox) {
        let (Some(digest), Some(id)) = (v.digest, v.message) else { return };
        match self.receipts.observe((digest, v.subnet, id), v.at, self.next) {
            Observed::Known => return,
            Observed::Lost => return PqMeasurementCounters::CaptureLost.inc(),
            Observed::Withheld => return PqMeasurementCounters::ReceiptsWithheld.inc(),
            Observed::New => {}
        }
        let id = format!("vote-receipt-{}", self.next);
        self.next += 1;
        out.record_in(CONTEXT, Event::ObjectReceived, v.at.real(), None, |data| {
            self.process.reference(data, "eth.cl.receipt", &id);
            write_vote(data, &v);
            data.str("eth.cl.source", "gossip");
            self.process.time(data, "eth.cl.received", v.at);
        });
    }

    fn publish(
        &mut self,
        v: Vote,
        invoked: Option<IngestionTime>,
        result: IngestionTime,
        out: &mut Outbox,
    ) {
        self.publish_at(v, invoked, Some(result), result, out)
    }

    fn publish_at(
        &mut self,
        v: Vote,
        invoked: Option<IngestionTime>,
        result: Option<IngestionTime>,
        closed: IngestionTime,
        out: &mut Outbox,
    ) {
        let id = format!("vote-publication-{}", self.next);
        self.next += 1;
        let error = (invoked.is_none() && result.is_some()).then_some("other");
        out.record_in(CONTEXT, Event::ObjectPublication, closed.real(), error, |data| {
            self.process.reference(data, "eth.cl.publication", &id);
            write_vote(data, &v);
            write_origin(data, self.producer.as_deref());
            self.process.time(data, "eth.cl.handoff", v.at);
            self.process.point(
                data,
                "eth.cl.invoked",
                invoked,
                if result.is_some() { NOT_REACHED } else { NOT_EXPOSED },
            );
            data.map("eth.cl.result", |r| {
                if let Some(at) = result {
                    r.str("outcome", if invoked.is_some() { "accepted" } else { "failed" });
                    r.str("stage", if invoked.is_some() { "network" } else { "local" });
                    r.str("reason", error.unwrap_or("none"));
                    self.process.time(r, "at", at);
                } else {
                    r.str("outcome", "unknown");
                }
            });
            self.process.closed(
                data,
                "eth.cl.closed",
                closed,
                if result.is_some() { "resolved" } else { "expired" },
            );
        });
    }
}

fn write_mask(list: &mut super::otlp::Values, mut bits: u64) {
    while bits != 0 {
        list.int(bits.trailing_zeros() as u64);
        bits &= bits - 1;
    }
}

fn write_vote(data: &mut KeyValues, v: &Vote) {
    data.str("eth.cl.object_kind", "single_attestation");
    data.map("eth.cl.object", |obj| {
        obj.str("kind", "single_attestation");
        if let Some(digest) = v.digest {
            obj.hex("fork_digest", &digest);
        } else {
            missing(obj, "fork_digest", NOT_EXPOSED);
        }
        obj.int("slot", v.slot);
        obj.hex("beacon_block_root", &v.root);
        missing(obj, "signed_vote_root", NOT_EXPOSED);
        obj.decimal("attester_index", v.attester);
        obj.decimal("committee_index", v.committee);
    });
    if let (Some(digest), Some(id)) = (v.digest, v.message) {
        data.map("eth.cl.message", |msg| {
            msg.str(
                "topic",
                &GossipTopic::BeaconAttestation(v.subnet)
                    .to_wire(&format!("{:08x}", u32::from_be_bytes(digest))),
            );
            msg.hex("gossip_id", &id.id);
        });
    } else {
        missing(data, "eth.cl.message", NOT_EXPOSED);
    }
    if v.digest.is_some() {
        data.int("eth.cl.attestation_subnet", v.subnet);
    } else {
        missing(data, "eth.cl.attestation_subnet", NOT_EXPOSED);
    }
}
