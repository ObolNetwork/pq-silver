use std::{
    ops::Range,
    time::{Duration, Instant},
};

use silver_common::{SLOTS_PER_EPOCH, ssz_view::VRFProof};
use silver_preset::{PTC_SIZE, pq_variant::PTC_SIZE_IZAR};

pub use crate::pq_variant::AttesterDuty;
use crate::{
    beacon_link::{AttesterDuties, BeaconRequests, Head, RequestId, SlotDuties},
    duties::{aggregations::Aggregations, validators::Validators},
};
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "inline in the reused duties Vec, so a proof costs no allocation"
)]
pub enum Reveal {
    Unasked,
    Asked,
    Proved(VRFProof),
    Bls([u8; 96]),
    Refused,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposerDuty {
    pub key: usize,
    pub validator_index: u64,
    pub slot: u64,
    pub randao: Reveal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtcDuty {
    pub key: usize,
    pub validator_index: u64,
    pub slot: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fetch {
    Due { from_slot: u64 },
    RetryAt(Instant),
    InFlight(RequestId),
    Done,
}

struct Fetched<T> {
    head_root: Option<[u8; 32]>,
    dependent_root: Option<[u8; 32]>,
    duties: Vec<T>,
    fetch: Fetch,
}

impl<T> Fetched<T> {
    fn new() -> Self {
        Self { head_root: None, dependent_root: None, duties: Vec::new(), fetch: Fetch::Done }
    }

    fn reset(&mut self) {
        self.head_root = None;
        self.refetch();
    }

    fn refetch(&mut self) {
        self.dependent_root = None;
        self.duties.clear();
        self.fetch = Fetch::Due { from_slot: 0 };
    }

    fn refetch_unless_rooted_at(&mut self, root: &[u8; 32]) -> bool {
        let previous = self.head_root.replace(*root);
        let changed = self.dependent_root.or(previous).is_some_and(|known| known != *root);
        if changed {
            self.refetch();
        }
        changed
    }

    fn is_due(&self, slot: u64) -> bool {
        match self.fetch {
            Fetch::Due { from_slot } => from_slot <= slot,
            Fetch::RetryAt(at) => Instant::now() >= at,
            _ => false,
        }
    }

    /// A failed answer retries from the next slot.
    fn answered(
        &mut self,
        slot: u64,
        epoch: Option<u64>,
        kind: &'static str,
        fill: impl FnOnce(&mut Vec<T>) -> Result<[u8; 32], &'static str>,
    ) -> bool {
        self.duties.clear();
        let answer = fill(&mut self.duties).and_then(|root| {
            if self.head_root.is_some_and(|expected| expected != root) {
                return Err("duties do not match the head's dependent root");
            }
            Ok(root)
        });
        match answer {
            Ok(dependent_root) => {
                self.dependent_root = Some(dependent_root);
                self.fetch = Fetch::Done;
                silver_log::info!(epoch, kind, duties = self.duties.len(), "duties");
                true
            }
            Err(error) => {
                self.duties.clear();
                self.fetch = Fetch::Due { from_slot: slot + 1 };
                silver_log::warn!(epoch, kind, error, "duties");
                false
            }
        }
    }

    fn fetched(&self) -> &[T] {
        if self.fetch == Fetch::Done { &self.duties } else { &[] }
    }
}

struct EpochDuties {
    epoch: Option<u64>,
    attesters: Fetched<AttesterDuty>,
    proposers: Fetched<ProposerDuty>,
    ptc: Fetched<PtcDuty>,
    subscription: Fetch,
}

impl EpochDuties {
    fn slot_range<T>(&self, duties: &[T], slot: u64, slot_of: impl Fn(&T) -> u64) -> Range<usize> {
        if self.epoch != Some(slot / SLOTS_PER_EPOCH) {
            return 0..0;
        }
        duties.partition_point(|duty| slot_of(duty) < slot)..
            duties.partition_point(|duty| slot_of(duty) <= slot)
    }
}

pub struct DutySchedule {
    proposes: bool,
    pub pq_epoch: u64,
    head_epoch: Option<u64>,
    epochs: [EpochDuties; 2],
}

impl DutySchedule {
    pub fn new(proposes: bool) -> Self {
        let empty = || EpochDuties {
            epoch: None,
            attesters: Fetched::new(),
            proposers: Fetched::new(),
            ptc: Fetched::new(),
            subscription: Fetch::Done,
        };
        Self { proposes, pq_epoch: 0, head_epoch: None, epochs: [empty(), empty()] }
    }

    pub fn roll(&mut self, current_epoch: u64) {
        for epoch in [current_epoch, current_epoch + 1] {
            let entry = self.entry_mut(epoch);
            if entry.epoch != Some(epoch) {
                entry.epoch = Some(epoch);
                entry.attesters.reset();
                entry.proposers.reset();
                entry.ptc.reset();
                entry.subscription = Fetch::Due { from_slot: 0 };
            }
        }
    }

    pub fn refetch_all(&mut self) {
        for entry in self.epochs.iter_mut().filter(|entry| entry.epoch.is_some()) {
            entry.attesters.refetch();
            entry.proposers.refetch();
            entry.ptc.refetch();
        }
    }

    pub fn request_due(
        &mut self,
        slot: u64,
        validators: &Validators,
        requests: &mut BeaconRequests,
    ) {
        if !validators.any_index_known() {
            return;
        }
        for entry in &mut self.epochs {
            let Some(epoch) = entry.epoch else { continue };
            // The previous head cannot serve next epoch's duties. Wait for the
            // boundary head, or try next slot if the head event never arrives.
            let current = slot / SLOTS_PER_EPOCH;
            if epoch > current && epoch == self.pq_epoch {
                continue;
            }
            if epoch > current &&
                slot.is_multiple_of(SLOTS_PER_EPOCH) &&
                self.head_epoch.is_some_and(|head| head < current)
            {
                continue;
            }
            if entry.attesters.is_due(slot) {
                let id = requests.attester_duties(epoch, validators.known_indices());
                entry.attesters.fetch = Fetch::InFlight(id);
            }
            if self.proposes && entry.proposers.is_due(slot) {
                entry.proposers.fetch = Fetch::InFlight(requests.proposer_duties(epoch));
            }
            if entry.ptc.is_due(slot) {
                let id = requests.ptc_duties(epoch, validators.known_indices());
                entry.ptc.fetch = Fetch::InFlight(id);
            }
        }
    }

    pub fn on_duties(
        &mut self,
        id: RequestId,
        duties: &AttesterDuties<'_>,
        validators: &Validators,
        slot: u64,
    ) {
        let in_flight = Fetch::InFlight(id);
        let Some(entry) = self.epochs.iter_mut().find(|entry| entry.attesters.fetch == in_flight)
        else {
            return;
        };
        let fetched = entry.attesters.answered(slot, entry.epoch, "attester", |attesters| {
            let dependent_root = duties.for_each(validators.len(), |duty| {
                if Some(duty.slot / SLOTS_PER_EPOCH) == entry.epoch &&
                    duty.committee_index < duty.committees_at_slot &&
                    let Some(key) = validators.key(
                        &duty.pubkey,
                        duty.validator_index,
                        duty.slot / SLOTS_PER_EPOCH >= self.pq_epoch,
                    )
                {
                    attesters.push(duty.for_key(key));
                }
            })?;
            attesters.sort_unstable_by_key(|duty| duty.key);
            if attesters.windows(2).any(|pair| pair[0].key == pair[1].key) {
                return Err("duplicate attester assignment");
            }
            attesters.sort_by_key(|duty| duty.slot);
            Ok(dependent_root)
        });
        if fetched {
            entry.subscription = Fetch::Due { from_slot: 0 };
        }
    }

    pub fn on_proposer_duties(
        &mut self,
        id: RequestId,
        duties: &SlotDuties<'_>,
        validators: &Validators,
        slot: u64,
    ) -> Option<(u64, [u8; 32], &[ProposerDuty])> {
        let in_flight = Fetch::InFlight(id);
        let entry = self.epochs.iter_mut().find(|entry| entry.proposers.fetch == in_flight)?;
        let accepted = entry.proposers.answered(slot, entry.epoch, "proposer", |proposers| {
            let dependent_root = duties.for_each(SLOTS_PER_EPOCH as usize, |duty| {
                // Proposers are drawn independently of the attesting set.
                if Some(duty.slot / SLOTS_PER_EPOCH) == entry.epoch &&
                    let Some(key) = validators.key(
                        &duty.pubkey,
                        duty.validator_index,
                        duty.slot / SLOTS_PER_EPOCH >= self.pq_epoch,
                    )
                {
                    proposers.push(ProposerDuty {
                        key,
                        validator_index: duty.validator_index,
                        slot: duty.slot,
                        randao: Reveal::Unasked,
                    });
                }
            })?;
            proposers.sort_unstable_by_key(|duty| duty.slot);
            Ok(dependent_root)
        });
        if !accepted {
            return None
        }
        Some((entry.epoch?, entry.proposers.dependent_root?, entry.proposers.fetched()))
    }

    pub fn on_ptc_duties(
        &mut self,
        id: RequestId,
        duties: &SlotDuties<'_>,
        validators: &Validators,
        slot: u64,
    ) {
        let in_flight = Fetch::InFlight(id);
        let Some(entry) = self.epochs.iter_mut().find(|entry| entry.ptc.fetch == in_flight) else {
            return;
        };
        entry.ptc.answered(slot, entry.epoch, "PTC", |members| {
            // A key can occupy multiple positions in a slot and many
            // slots per epoch. Only one signature per validator and slot.
            let width = if entry.epoch.is_some_and(|epoch| epoch < self.pq_epoch) {
                PTC_SIZE
            } else {
                PTC_SIZE_IZAR
            };
            let max = width * SLOTS_PER_EPOCH as usize;
            let dependent_root = duties.for_each(max, |duty| {
                if Some(duty.slot / SLOTS_PER_EPOCH) == entry.epoch &&
                    let Some(key) = validators.key(
                        &duty.pubkey,
                        duty.validator_index,
                        duty.slot / SLOTS_PER_EPOCH >= self.pq_epoch,
                    )
                {
                    members.push(PtcDuty {
                        key,
                        validator_index: duty.validator_index,
                        slot: duty.slot,
                    });
                }
            })?;
            members.sort_unstable_by_key(|duty| (duty.slot, duty.key));
            members.dedup();
            Ok(dependent_root)
        });
    }

    pub fn on_failed(&mut self, id: RequestId, slot: u64) {
        let in_flight = Fetch::InFlight(id);
        for entry in &mut self.epochs {
            for fetch in
                [&mut entry.attesters.fetch, &mut entry.proposers.fetch, &mut entry.ptc.fetch]
            {
                if *fetch == in_flight {
                    // Izar duties cannot be prefetched. The beacon node may still
                    // be publishing the upgrade when the first proposal is due.
                    *fetch = if self.pq_epoch != 0 &&
                        entry.epoch == Some(self.pq_epoch) &&
                        slot.is_multiple_of(SLOTS_PER_EPOCH) &&
                        slot / SLOTS_PER_EPOCH == self.pq_epoch
                    {
                        Fetch::RetryAt(Instant::now() + Duration::from_millis(100))
                    } else {
                        Fetch::Due { from_slot: slot + 1 }
                    };
                }
            }
        }
    }

    /// A head in epoch E names the dependent root of E's duties and of
    /// E + 1's.
    pub fn on_head(&mut self, head: &Head) {
        let head_epoch = head.slot / SLOTS_PER_EPOCH;
        self.head_epoch = Some(head_epoch);
        let expected = [
            (head_epoch, head.previous_duty_dependent_root),
            (head_epoch + 1, head.current_duty_dependent_root),
        ];
        for (epoch, root) in expected {
            let entry = self.entry_mut(epoch);
            if entry.epoch != Some(epoch) {
                continue;
            }
            if entry.attesters.refetch_unless_rooted_at(&root) {
                silver_log::info!(epoch, "attester duties dependent root changed");
            }
            if entry.proposers.refetch_unless_rooted_at(&root) {
                silver_log::info!(epoch, "proposer duties dependent root changed");
            }
            if entry.ptc.refetch_unless_rooted_at(&root) {
                silver_log::info!(epoch, "PTC duties dependent root changed");
            }
        }
    }

    pub fn subscriptions_due(
        &mut self,
        slot: u64,
        aggregations: &Aggregations,
        requests: &mut BeaconRequests,
    ) {
        for entry in &mut self.epochs {
            let Fetch::Due { from_slot } = entry.subscription else { continue };
            let attesters = entry.attesters.fetched();
            if attesters.is_empty() || from_slot > slot {
                continue;
            }
            if attesters.iter().any(|duty| aggregations.selected_for(duty).is_none()) {
                continue
            }
            let subscriptions = attesters.iter().map(|duty| {
                let mut subscription = duty.subscription();
                subscription.is_aggregator = aggregations.selected_for(duty) == Some(true);
                subscription
            });
            entry.subscription = Fetch::InFlight(requests.committee_subscriptions(subscriptions));
        }
    }

    pub fn on_subscribed(&mut self, id: RequestId) {
        if let Some(entry) = self.subscription_mut(id) {
            entry.subscription = Fetch::Done;
            silver_log::info!(epoch = entry.epoch, "committee subscriptions sent");
        }
    }

    /// It retries at the next slot.
    pub fn on_subscription_failed(&mut self, id: RequestId, slot: u64) {
        if let Some(entry) = self.subscription_mut(id) {
            entry.subscription = Fetch::Due { from_slot: slot + 1 };
        }
    }

    fn subscription_mut(&mut self, id: RequestId) -> Option<&mut EpochDuties> {
        self.epochs.iter_mut().find(|entry| entry.subscription == Fetch::InFlight(id))
    }

    pub fn attesters(&self) -> impl Iterator<Item = &AttesterDuty> {
        self.epochs.iter().flat_map(|epoch| epoch.attesters.fetched())
    }
    pub fn attesters_at(&self, slot: u64) -> &[AttesterDuty] {
        let entry = &self.epochs[(slot / SLOTS_PER_EPOCH % 2) as usize];
        let duties = entry.attesters.fetched();
        &duties[entry.slot_range(duties, slot, |duty| duty.slot)]
    }

    pub fn attesters_in_epoch(&self, epoch: u64) -> &[AttesterDuty] {
        let entry = &self.epochs[(epoch % 2) as usize];
        if entry.epoch == Some(epoch) { entry.attesters.fetched() } else { &[] }
    }

    pub fn ptc_at(&self, slot: u64) -> &[PtcDuty] {
        let entry = &self.epochs[(slot / SLOTS_PER_EPOCH % 2) as usize];
        let duties = entry.ptc.fetched();
        &duties[entry.slot_range(duties, slot, |duty| duty.slot)]
    }

    pub fn ask_randao(&mut self, mut ask: impl FnMut(&ProposerDuty)) {
        for entry in &mut self.epochs {
            if entry.proposers.fetch != Fetch::Done {
                continue;
            }
            for duty in &mut entry.proposers.duties {
                if duty.randao == Reveal::Unasked {
                    ask(duty);
                    duty.randao = Reveal::Asked;
                }
            }
        }
    }

    pub fn on_randao(&mut self, slot: u64, validator_index: u64, proof: Option<&[u8]>) {
        let entry = self.entry_mut(slot / SLOTS_PER_EPOCH);
        let asked = entry.proposers.duties.iter_mut().find(|duty| {
            (duty.slot, duty.validator_index) == (slot, validator_index) &&
                duty.randao == Reveal::Asked
        });
        if let Some(duty) = asked {
            duty.randao = match proof {
                Some(bytes) if bytes.len() == 96 => Reveal::Bls(bytes.try_into().unwrap()),
                Some(bytes) => Reveal::Proved(bytes.try_into().unwrap()),
                None => Reveal::Refused,
            };
        }
    }

    /// Proposals in slot order, with the dependent root they were fetched at.
    /// An epoch not yet fetched ends them, so none is skipped.
    pub fn proposals(&self) -> impl Iterator<Item = (&ProposerDuty, &[u8; 32])> {
        let [first, second] = &self.epochs;
        let in_order = if first.epoch <= second.epoch { [first, second] } else { [second, first] };
        in_order
            .into_iter()
            .map_while(|entry| match (entry.proposers.fetch, &entry.proposers.dependent_root) {
                (Fetch::Done, Some(root)) => {
                    Some(entry.proposers.duties.iter().map(move |duty| (duty, root)))
                }
                _ => None,
            })
            .flatten()
    }

    pub fn proposer_at(&self, slot: u64) -> Option<&ProposerDuty> {
        let entry = &self.epochs[(slot / SLOTS_PER_EPOCH % 2) as usize];
        let proposers = if entry.epoch == Some(slot / SLOTS_PER_EPOCH) {
            entry.proposers.fetched()
        } else {
            &[]
        };
        proposers.iter().find(|duty| duty.slot == slot)
    }

    fn entry_mut(&mut self, epoch: u64) -> &mut EpochDuties {
        &mut self.epochs[(epoch % 2) as usize]
    }
}

#[cfg(test)]
mod tests {
    use silver_common::ssz_view::{VRF_PROOF_SIZE, XMSSPubkey};

    use super::*;
    use crate::beacon_link::{AttesterDuties, SlotDuties, ValidatorIndices};

    // Slot 64 starts an epoch on both presets.
    const EPOCH: u64 = 64 / SLOTS_PER_EPOCH;
    const NEXT: u64 = EPOCH + 1;
    const NEXT_START: u64 = NEXT * SLOTS_PER_EPOCH;

    const A: XMSSPubkey = [0xaa; size_of::<XMSSPubkey>()];
    const B: XMSSPubkey = [0xbb; size_of::<XMSSPubkey>()];

    fn validators() -> Validators {
        let mut validators = Validators::new(vec![A, B]);
        let mut requests = BeaconRequests::default();
        validators.request_indices(0, &mut requests);
        let mut id = None;
        requests.drain(|sent, _, _, _| id = Some(sent));
        let json = format!(
            r#"{{"data":[{{"index":"7","validator":{{"pubkey":"0x{}"}}}},{{"index":"9","validator":{{"pubkey":"0x{}"}}}}]}}"#,
            hex::encode(A),
            hex::encode(B)
        );
        validators.on_indices(id.unwrap(), &ValidatorIndices(json.as_bytes()));
        validators
    }

    fn duties_json(root: u8, duties: &[(XMSSPubkey, u64, u64, u64)]) -> String {
        let data = duties
            .iter()
            .map(|(pubkey, index, committee, slot)| {
                format!(
                    r#"{{"pubkey":"0x{}","validator_index":"{index}","committee_index":"{committee}","committee_length":"1","committees_at_slot":"8","validator_committee_index":"0","slot":"{slot}"}}"#,
                    hex::encode(pubkey)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(r#"{{"dependent_root":"0x{}","data":[{data}]}}"#, hex::encode([root; 32]))
    }

    fn sent(requests: &mut BeaconRequests) -> Vec<(RequestId, String)> {
        let mut sent = Vec::new();
        requests.drain(|id, _, path, _| sent.push((id, path.to_owned())));
        sent
    }

    #[test]
    fn duties_for_both_epochs_are_fetched_once_and_sorted_by_slot() {
        let validators = validators();
        let mut schedule = DutySchedule::new(false);
        let mut requests = BeaconRequests::default();
        schedule.roll(EPOCH);
        schedule.request_due(64, &validators, &mut requests);
        schedule.request_due(64, &validators, &mut requests);
        let sent = sent(&mut requests);
        let paths = sent.iter().map(|(_, path)| path.as_str()).collect::<Vec<_>>();
        assert_eq!(paths, [
            format!("/eth/v1/validator/duties/attester/{EPOCH}"),
            format!("/eth/v1/validator/duties/ptc/{EPOCH}"),
            format!("/eth/v1/validator/duties/attester/{NEXT}"),
            format!("/eth/v1/validator/duties/ptc/{NEXT}")
        ]);

        let json = duties_json(1, &[(B, 9, 4, 70), (A, 7, 3, 65)]);
        schedule.on_duties(sent[0].0, &AttesterDuties(json.as_bytes()), &validators, 64);
        let duty = |key, validator_index, committee_index, slot| AttesterDuty {
            key,
            committee_length: 1,
            validator_index,
            committee_index,
            committees_at_slot: 8,
            slot,
        };
        assert_eq!(schedule.attesters_at(65), [duty(0, 7, 3, 65)]);
        assert_eq!(schedule.attesters_at(70), [duty(1, 9, 4, 70)]);
        assert!(schedule.attesters_at(66).is_empty());
        assert!(schedule.attesters_at(NEXT_START + 1).is_empty());
    }

    #[test]
    fn izar_genesis_fetches_epoch_zero_duties_before_the_first_head() {
        let validators = validators();
        let mut schedule = DutySchedule::new(true);
        let mut requests = BeaconRequests::default();
        schedule.roll(0);
        schedule.request_due(0, &validators, &mut requests);
        let fetches = sent(&mut requests);
        let attester = duties_json(1, &[(A, 7, 0, 0)]);
        let slot = proposers_json(1, &[(B, 9, 1)]);
        schedule.on_duties(fetches[0].0, &AttesterDuties(attester.as_bytes()), &validators, 0);
        schedule.on_proposer_duties(fetches[1].0, &SlotDuties(slot.as_bytes()), &validators, 0);
        schedule.on_ptc_duties(fetches[2].0, &SlotDuties(slot.as_bytes()), &validators, 0);
        assert_eq!(schedule.attesters_at(0)[0].validator_index, 7);
        assert_eq!(schedule.proposer_at(1).unwrap().validator_index, 9);
        assert_eq!(schedule.ptc_at(1)[0].validator_index, 9);
    }

    #[test]
    fn izar_duties_retry_within_the_first_slot() {
        let validators = validators();
        let mut schedule = DutySchedule::new(true);
        schedule.pq_epoch = EPOCH;
        let mut requests = BeaconRequests::default();
        schedule.roll(EPOCH);
        schedule.on_head(&head(63, 1, 2));
        schedule.request_due(64, &validators, &mut requests);
        let first = sent(&mut requests);
        assert_eq!(first.len(), 3);
        let now = Instant::now();
        for (id, _) in &first {
            schedule.on_failed(*id, 64);
        }

        let entry = schedule.entry_mut(EPOCH);
        for fetch in [&mut entry.attesters.fetch, &mut entry.proposers.fetch, &mut entry.ptc.fetch]
        {
            let Fetch::RetryAt(at) = fetch else { panic!("expected an in-slot retry") };
            assert!(*at > now);
            *at = now;
        }
        schedule.request_due(64, &validators, &mut requests);
        let retry = sent(&mut requests);
        assert_eq!(retry.len(), 3);
        for ((_, path), (_, retried)) in first.iter().zip(retry) {
            assert_eq!(*path, retried);
        }
    }

    #[test]
    fn failed_fetch_retries_from_the_next_slot() {
        let validators = validators();
        let mut schedule = DutySchedule::new(false);
        let mut requests = BeaconRequests::default();
        schedule.roll(EPOCH);
        schedule.request_due(64, &validators, &mut requests);
        let first = sent(&mut requests)[0].0;
        schedule.on_failed(first, 64);

        schedule.request_due(64, &validators, &mut requests);
        assert!(sent(&mut requests).is_empty());
        schedule.request_due(65, &validators, &mut requests);
        assert_eq!(sent(&mut requests).len(), 1);
    }

    fn head(slot: u64, previous: u8, current: u8) -> Head {
        Head {
            slot,
            previous_duty_dependent_root: [previous; 32],
            current_duty_dependent_root: [current; 32],
            ..Head::default()
        }
    }

    #[test]
    fn next_epoch_fetch_waits_for_the_boundary_head_or_one_slot() {
        let validators = validators();
        for head_arrives in [true, false] {
            let mut schedule = DutySchedule::new(true);
            let mut requests = BeaconRequests::default();
            schedule.on_head(&head(63, 1, 2));
            schedule.roll(2);
            schedule.request_due(64, &validators, &mut requests);
            let current = sent(&mut requests);
            assert_eq!(current.len(), 3);
            assert!(current.iter().all(|(_, path)| path.ends_with("/2")));

            if head_arrives {
                schedule.on_head(&head(64, 2, 3));
            }
            let slot = if head_arrives { 64 } else { 65 };
            schedule.request_due(slot, &validators, &mut requests);
            let next = sent(&mut requests);
            assert_eq!(next.len(), 3);
            assert!(next.iter().all(|(_, path)| path.ends_with("/3")));
        }
    }

    #[test]
    fn changed_dependent_root_refetches_only_its_epoch() {
        let validators = validators();
        let mut schedule = DutySchedule::new(false);
        let mut requests = BeaconRequests::default();
        schedule.roll(EPOCH);
        schedule.request_due(64, &validators, &mut requests);
        let sent_ids = sent(&mut requests);
        let current = duties_json(0xc0, &[(A, 7, 3, 65)]);
        let next = duties_json(0xc1, &[(A, 7, 3, NEXT_START + 4)]);
        schedule.on_duties(sent_ids[0].0, &AttesterDuties(current.as_bytes()), &validators, 64);
        schedule.on_duties(sent_ids[2].0, &AttesterDuties(next.as_bytes()), &validators, 64);

        schedule.on_head(&head(66, 0xc0, 0xc1));
        schedule.request_due(66, &validators, &mut requests);
        assert!(sent(&mut requests).is_empty());

        schedule.on_head(&head(67, 0xc0, 0xee));
        assert!(schedule.attesters_at(NEXT_START + 4).is_empty(), "old duties invalid immediately");
        assert_eq!(schedule.attesters_at(65).len(), 1);
        schedule.request_due(67, &validators, &mut requests);
        let paths = sent(&mut requests).into_iter().map(|(_, path)| path).collect::<Vec<_>>();
        assert_eq!(paths, [
            format!("/eth/v1/validator/duties/attester/{NEXT}"),
            format!("/eth/v1/validator/duties/ptc/{NEXT}")
        ]);
    }

    #[test]
    fn first_answer_must_match_the_head_even_when_the_head_arrived_in_flight() {
        let validators = validators();
        let mut schedule = DutySchedule::new(false);
        let mut requests = BeaconRequests::default();
        schedule.roll(EPOCH);
        schedule.request_due(64, &validators, &mut requests);
        let id = sent(&mut requests)[0].0;
        schedule.on_head(&head(64, 2, 3));
        let stale = duties_json(1, &[(A, 7, 0, 65)]);
        schedule.on_duties(id, &AttesterDuties(stale.as_bytes()), &validators, 64);
        assert!(schedule.attesters_at(65).is_empty());
        schedule.request_due(65, &validators, &mut requests);
        let id = sent(&mut requests)[0].0;
        let fresh = duties_json(2, &[(B, 9, 0, 65)]);
        schedule.on_duties(id, &AttesterDuties(fresh.as_bytes()), &validators, 65);
        assert_eq!(schedule.attesters_at(65)[0].validator_index, 9);
    }

    #[test]
    fn one_subscription_per_assigned_attester_and_no_aggregation() {
        let validators = validators();
        let mut schedule = DutySchedule::new(true);
        let mut requests = BeaconRequests::default();
        schedule.roll(EPOCH);
        schedule.request_due(64, &validators, &mut requests);
        let sent = sent(&mut requests);
        let votes = duties_json(1, &[(A, 7, 0, 65), (B, 7, 0, 65)]);
        schedule.on_duties(sent[0].0, &AttesterDuties(votes.as_bytes()), &validators, 64);
        assert_eq!(schedule.attesters_at(65).len(), 1);
        schedule.subscriptions_due(64, &Aggregations::default(), &mut requests);
        let mut subscribed = Vec::new();
        requests.drain(|_, _, _, body| {
            subscribed = serde_json::from_slice::<Vec<serde_json::Value>>(body).unwrap();
        });
        assert_eq!(subscribed.len(), 1);
        assert_eq!(subscribed[0]["validator_index"], "7");
        assert_eq!(subscribed[0]["is_aggregator"], false);

        let proposals = proposers_json(1, &[(B, 9, 65), (A, 7, NEXT_START + 4)]);
        schedule.on_proposer_duties(sent[1].0, &SlotDuties(proposals.as_bytes()), &validators, 64);
        assert_eq!(schedule.proposer_at(65).unwrap().validator_index, 9, "outside attesting set");
        let mut asked = Vec::new();
        schedule.ask_randao(|duty| asked.push(duty.slot));
        assert_eq!(asked, [65], "ignore assignments for the wrong epoch");
    }

    #[test]
    fn ptc_allows_multiple_slots_but_one_vote_per_key_and_slot() {
        let validators = validators();
        let mut schedule = DutySchedule::new(false);
        let mut requests = BeaconRequests::default();
        schedule.roll(EPOCH);
        schedule.request_due(64, &validators, &mut requests);
        let id = sent(&mut requests)[1].0;
        let ptc = proposers_json(1, &[(A, 7, 65), (A, 7, 66), (A, 7, 65), (A, 7, 67)]);
        schedule.on_ptc_duties(id, &SlotDuties(ptc.as_bytes()), &validators, 64);
        for slot in 65..=67 {
            assert_eq!(schedule.ptc_at(slot).len(), 1);
        }
        schedule.on_head(&head(64, 2, 3));
        assert!(schedule.ptc_at(65).is_empty());
    }

    #[test]
    fn rolling_an_epoch_drops_the_old_duties() {
        let validators = validators();
        let mut schedule = DutySchedule::new(false);
        let mut requests = BeaconRequests::default();
        schedule.roll(EPOCH);
        schedule.request_due(64, &validators, &mut requests);
        let id = sent(&mut requests)[0].0;
        let json = duties_json(1, &[(A, 7, 3, 65)]);
        schedule.on_duties(id, &AttesterDuties(json.as_bytes()), &validators, 64);

        schedule.roll(NEXT);
        assert!(schedule.attesters_at(65).is_empty());
        schedule.request_due(NEXT_START, &validators, &mut requests);
        let paths = sent(&mut requests).into_iter().map(|(_, path)| path).collect::<Vec<_>>();
        assert_eq!(paths, [
            format!("/eth/v1/validator/duties/attester/{}", NEXT + 1),
            format!("/eth/v1/validator/duties/ptc/{}", NEXT + 1)
        ]);
    }

    fn proposers_json(root: u8, duties: &[(XMSSPubkey, u64, u64)]) -> String {
        let data = duties
            .iter()
            .map(|(pubkey, index, slot)| {
                format!(
                    r#"{{"pubkey":"0x{}","validator_index":"{index}","slot":"{slot}"}}"#,
                    hex::encode(pubkey)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(r#"{{"dependent_root":"0x{}","data":[{data}]}}"#, hex::encode([root; 32]))
    }

    #[test]
    fn proposer_duties_are_fetched_only_when_proposing() {
        let validators = validators();
        let mut requests = BeaconRequests::default();
        let mut attest_only = DutySchedule::new(false);
        attest_only.roll(EPOCH);
        attest_only.request_due(64, &validators, &mut requests);
        assert!(sent(&mut requests).iter().all(|(_, path)| !path.contains("proposer")));

        let mut schedule = DutySchedule::new(true);
        schedule.roll(EPOCH);
        schedule.request_due(64, &validators, &mut requests);
        let fetches = sent(&mut requests);
        let paths = fetches.iter().map(|(_, path)| path.as_str()).collect::<Vec<_>>();
        assert_eq!(paths, [
            format!("/eth/v1/validator/duties/attester/{EPOCH}"),
            format!("/eth/v2/validator/duties/proposer/{EPOCH}"),
            format!("/eth/v1/validator/duties/ptc/{EPOCH}"),
            format!("/eth/v1/validator/duties/attester/{NEXT}"),
            format!("/eth/v2/validator/duties/proposer/{NEXT}"),
            format!("/eth/v1/validator/duties/ptc/{NEXT}")
        ]);
        let json = proposers_json(0xc0, &[(A, 7, 65), ([0xcc; size_of::<XMSSPubkey>()], 100, 66)]);
        schedule.on_proposer_duties(fetches[1].0, &SlotDuties(json.as_bytes()), &validators, 64);
        let duty = ProposerDuty { key: 0, validator_index: 7, slot: 65, randao: Reveal::Unasked };
        assert_eq!(schedule.proposer_at(65), Some(&duty));
        assert_eq!(schedule.proposer_at(66), None);

        let mut asked = Vec::new();
        schedule.ask_randao(|duty| asked.push((duty.slot, duty.validator_index)));
        schedule.ask_randao(|_| unreachable!("asked once"));
        assert_eq!(asked, [(65, 7)]);
        schedule.on_randao(65, 8, Some(&[0x7b; VRF_PROOF_SIZE]));
        schedule.on_randao(65, 7, Some(&[0x7a; VRF_PROOF_SIZE]));
        assert_eq!(
            schedule.proposer_at(65).unwrap().randao,
            Reveal::Proved([0x7a; VRF_PROOF_SIZE])
        );
    }
}
