use std::{
    net::SocketAddr,
    sync::mpsc::{self, SyncSender, TryRecvError},
    thread,
    time::{Duration, Instant},
};

#[cfg(feature = "metrics")]
use flux::utils::directories::shmem_dir_queues;
use silver_beacon_state_data::SpecConfig;
use silver_common::{IngestionTime, Nanos, PqMeasurementCounters};
use silver_config::Genesis;
use silver_httpcore::{Readiness, TokenRange};
#[cfg(feature = "metrics")]
use silver_stages::SlotClock;

use super::{
    Event, OtelEnvironment, Outbox, Telemetry,
    cl::ClContext,
    orbit::OrbitEvents,
    pq::{NOT_EXPOSED, NOT_REACHED, missing},
};
#[cfg(feature = "metrics")]
use crate::metrics::MetricsEndpoint;

#[derive(Clone, Copy, Debug)]
pub struct Duty {
    pub id: u64,
    pub revision: u64,
    pub slot: u64,
    pub proposer: u64,
}

#[derive(Clone, Copy, Debug)]
pub enum Disposition {
    ConstructionFailed,
    SigningFailed,
    Superseded,
    Cancelled,
    Deadline,
    Unknown,
    Interrupted,
}

#[derive(Clone, Copy, Debug)]
struct Observation {
    duty: Duty,
    at: IngestionTime,
    terminal: Option<Disposition>,
    attempted: bool,
    signed: Option<[u8; 32]>,
}

/// The validator only enqueues fixed-size observations. All network and
/// Prometheus work runs on the export thread.
pub struct DutySender {
    tx: Option<SyncSender<Observation>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Drop for DutySender {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl DutySender {
    pub fn start(
        endpoint: &str,
        spec: &SpecConfig,
        genesis: Genesis,
        commit: &str,
        deployment: &str,
        metrics_bind: Option<SocketAddr>,
    ) -> Result<Self, String> {
        let environment = OtelEnvironment::read()?;
        PqMeasurementCounters::init_with_app("silver-vc").map_err(|e| e.to_string())?;
        let (mut telemetry, process) =
            Telemetry::transport(endpoint, &environment, TokenRange::new(0, 1), "silver-vc")?;
        let ctx = ClContext {
            genesis: Nanos::from_secs(genesis.unix_secs),
            genesis_validators_root: genesis.validators_root,
            slot_duration: Nanos::from_millis(spec.slot_duration_ms()),
            client_commit: commit.into(),
            deployment: deployment.into(),
            producer: None,
            execution: false,
        };
        let orbit = OrbitEvents::new(process, &ctx, spec, true, &mut telemetry.outbox);
        telemetry.contexts.clone_from(&telemetry.outbox.queue);
        let (tx, rx) = mpsc::sync_channel(256);
        let mut readiness = Readiness::new(16);
        #[cfg(feature = "metrics")]
        let mut metrics = metrics_bind
            .map(|addr| {
                let mut endpoint = MetricsEndpoint::bind(
                    addr,
                    shmem_dir_queues("silver-vc"),
                    SlotClock::new(genesis.unix_secs, spec.slot_duration_ms()),
                    readiness.registry(),
                )?;
                endpoint.discover_counters();
                Ok::<_, std::io::Error>(endpoint)
            })
            .transpose()
            .map_err(|e| format!("VC metrics: {e}"))?;
        #[cfg(not(feature = "metrics"))]
        if metrics_bind.is_some() {
            return Err("VC Prometheus requires building silver-vc with --features metrics".into());
        }
        let worker = thread::Builder::new()
            .name("orbit-export".into())
            .spawn(move || {
                let mut shutdown = None;
                loop {
                    for _ in 0..256 {
                        match rx.try_recv() {
                            Ok(sample) => orbit.duty(sample, &ctx, &mut telemetry.outbox),
                            Err(TryRecvError::Empty) => break,
                            Err(TryRecvError::Disconnected) => {
                                let deadline = shutdown.get_or_insert_with(|| {
                                    Instant::now() + Duration::from_millis(500)
                                });
                                if telemetry.outbox.oldest.is_none() && telemetry.sent.is_none() {
                                    return;
                                }
                                if Instant::now() >= *deadline {
                                    telemetry.discard_unconfirmed();
                                    return;
                                }
                                if let Some(at) = &mut telemetry.outbox.oldest {
                                    *at = Instant::now() - super::FLUSH_INTERVAL;
                                }
                                break;
                            }
                        }
                    }
                    readiness.wait(Duration::from_millis(10));
                    telemetry.spin(readiness.events(), readiness.registry());
                    #[cfg(feature = "metrics")]
                    if let Some(metrics) = &mut metrics {
                        metrics.pump(&readiness);
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self { tx: Some(tx), worker: Some(worker) })
    }

    pub fn scheduled(&self, duty: Duty, at: IngestionTime) {
        self.submit(Observation { duty, at, terminal: None, attempted: false, signed: None });
    }

    pub fn completed(
        &self,
        duty: Duty,
        at: IngestionTime,
        disposition: Disposition,
        attempted: bool,
        signed: Option<[u8; 32]>,
    ) {
        self.submit(Observation { duty, at, terminal: Some(disposition), attempted, signed });
    }

    fn submit(&self, sample: Observation) {
        if self.tx.as_ref().expect("sender is live").try_send(sample).is_err() {
            PqMeasurementCounters::CaptureLost.inc();
        }
    }
}

impl OrbitEvents {
    fn duty(&self, sample: Observation, ctx: &ClContext, out: &mut Outbox) {
        let Observation { duty, at, terminal, attempted, signed } = sample;
        let target = ctx.genesis.0 + duty.slot * ctx.slot_duration.0;
        let event = if terminal.is_some() { Event::OrbitCompleted } else { Event::OrbitScheduled };
        let (outcome, reason, cause) = match terminal {
            Some(Disposition::ConstructionFailed) => ("failed", "construction", "resolved"),
            Some(Disposition::SigningFailed) => ("failed", "signing", "resolved"),
            Some(Disposition::Cancelled) => ("cancelled", "reorg", "resolved"),
            Some(Disposition::Superseded) => ("superseded", "schedule_changed", "resolved"),
            Some(Disposition::Deadline) => ("missed_deadline", "deadline", "resolved"),
            Some(Disposition::Interrupted) => ("unknown", "none", "interrupted"),
            Some(Disposition::Unknown) | None => ("unknown", "none", "expired"),
        };
        let error = matches!(outcome, "failed" | "missed_deadline").then_some(reason);
        out.record(event, at.real(), error, |data| {
            self.0.reference(data, "eth.orbit.duty", &format!("duty-{}", duty.id));
            data.int("eth.orbit.revision", duty.revision);
            data.int("eth.orbit.slot", duty.slot);
            data.int("eth.orbit.proposer_index", duty.proposer);
            if terminal.is_none() {
                self.0.time(data, "eth.orbit.known", at);
                data.decimal("eth.orbit.scheduled_publish_unix_ns", target);
                return;
            }
            self.0.closed(data, "eth.orbit.closed", at, cause);
            data.str("eth.orbit.outcome", outcome);
            data.str("eth.orbit.reason", reason);
            if matches!(terminal, Some(Disposition::Deadline)) {
                data.decimal("eth.orbit.deadline_unix_ns", target + ctx.slot_duration.0);
            }
            missing(
                data,
                "eth.orbit.proposal_attempt",
                if attempted { NOT_EXPOSED } else { NOT_REACHED },
            );
            if let Some(root) = signed {
                data.hex("eth.orbit.block_root", &root);
            } else {
                missing(data, "eth.orbit.block_root", NOT_REACHED);
            }
            let publication = if signed.is_some() { NOT_EXPOSED } else { NOT_REACHED };
            missing(data, "eth.orbit.cl_publication", publication);
            missing(data, "eth.orbit.published_at", publication);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::tests::{exporting, records};

    #[test]
    fn duty_targets_cutoffs_and_publication_evidence_are_distinct() {
        let mut telemetry = exporting(
            r#"[telemetry]
events=["orbit"]"#,
        );
        let ctx = ClContext {
            genesis: Nanos::from_secs(1000),
            slot_duration: Nanos::from_secs(3),
            genesis_validators_root: [0; 32],
            deployment: "devnet".into(),
            client_commit: "test".into(),
            producer: None,
            execution: false,
        };
        let orbit = telemetry.orbit.as_ref().unwrap();
        let mut send = |o| orbit.duty(o, &ctx, &mut telemetry.outbox);
        let duty = Duty { id: 1, revision: 0, slot: 8, proposer: 42 };
        let scheduled = Observation {
            duty,
            at: IngestionTime::now(),
            terminal: None,
            attempted: false,
            signed: None,
        };
        send(scheduled);
        send(Observation { terminal: Some(Disposition::Deadline), attempted: true, ..scheduled });
        let second = Observation { duty: Duty { id: 2, slot: 9, ..duty }, ..scheduled };
        send(second);
        send(Observation {
            attempted: true,
            signed: Some([0xaa; 32]),
            terminal: Some(Disposition::Unknown),
            ..second
        });
        let rows = records(&telemetry);
        let get = |i: usize, key: &str| &rows[i].attributes[&format!("eth.orbit.{key}")];
        assert_eq!(get(1, "scheduled_publish_unix_ns").str(), "1024000000000");
        assert_eq!(get(2, "deadline_unix_ns").str(), "1027000000000");
        assert_eq!(get(2, "outcome").str(), "missed_deadline");
        assert_eq!(get(2, "proposal_attempt").get("missing").str(), "not_exposed");
        assert_eq!(get(2, "block_root").get("missing").str(), "not_reached");
        assert_eq!(get(4, "outcome").str(), "unknown");
        assert_eq!(get(4, "block_root").str(), format!("0x{}", "aa".repeat(32)));
        assert_eq!(get(4, "published_at").get("missing").str(), "not_exposed");
        assert!(!rows[4].attributes.contains_key("eth.orbit.deadline_unix_ns"));
    }
}
