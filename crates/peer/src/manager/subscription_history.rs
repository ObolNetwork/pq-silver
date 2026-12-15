use silver_common::{
    GossipTopic, IngestionTime, PqMeasurementCounters,
    measurement::{self, Membership, Subscription},
};

use super::PeerManager;

#[derive(Default)]
pub(super) struct History {
    epoch: Option<u64>,
    streams: Vec<Stream>,
    pending: Vec<Subscription>,
}

struct Stream {
    digest: [u8; 4],
    sequence: u64,
    active: bool,
    recovery: bool,
}

impl History {
    fn record(
        &mut self,
        digest: [u8; 4],
        operation: Membership,
        subnets: u64,
        observed: IngestionTime,
    ) {
        let Some(stream) = self.streams.iter_mut().find(|s| s.digest == digest) else { return };
        let sequence = stream.sequence;
        stream.sequence += 1;
        if self.pending.len() >= 512 {
            stream.recovery = true;
            PqMeasurementCounters::SubscriptionGaps.inc();
            return;
        }
        if matches!(operation, Membership::Snapshot) {
            stream.recovery = false;
        }
        self.pending.push(Subscription { digest, sequence, operation, subnets, observed });
    }

    pub(super) fn changed(
        &mut self,
        topic: GossipTopic,
        digests: impl Iterator<Item = [u8; 4]>,
        operation: Membership,
    ) {
        if self.epoch.is_none() {
            return;
        }
        let GossipTopic::BeaconAttestation(subnet @ 0..64) = topic else { return };
        let at = IngestionTime::now();
        for digest in digests {
            self.record(digest, operation, 1 << subnet, at);
        }
    }
}

impl PeerManager {
    pub fn observe_subscriptions(&mut self, epoch: u64, mut emit: impl FnMut(Subscription)) {
        let due = self.history.epoch.replace(epoch) != Some(epoch);
        if due || self.history.streams.iter().any(|s| s.recovery) {
            self.capture_subnets(due);
        }
        self.history.pending.drain(..).for_each(&mut emit);
    }

    pub(super) fn domains_changed(&mut self) {
        if measurement::votes() && self.history.epoch.is_some() {
            self.capture_subnets(false);
        }
    }

    fn capture_subnets(&mut self, due: bool) {
        let at = IngestionTime::now();
        for stream in &mut self.history.streams {
            stream.active &= self.active_gossip_digests.contains(&Some(stream.digest));
        }
        for digest in self.active_gossip_digests.into_iter().flatten() {
            let record = match self.history.streams.iter_mut().find(|s| s.digest == digest) {
                Some(stream) => {
                    let resume = !stream.active;
                    if resume {
                        stream.sequence += 1;
                    }
                    stream.active = true;
                    due || resume || stream.recovery
                }
                None => {
                    self.history.streams.push(Stream {
                        digest,
                        active: true,
                        sequence: 0,
                        recovery: false,
                    });
                    true
                }
            };
            if record {
                let mask = self.our_subscriptions().fold(0, |mask, (topic, domain)| match topic {
                    GossipTopic::BeaconAttestation(subnet @ 0..64) if domain == digest => {
                        mask | (1u64 << subnet)
                    }
                    _ => mask,
                });
                self.history.record(digest, Membership::Snapshot, mask, at);
            }
        }
    }
}
