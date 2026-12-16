mod aggregations;
mod observations;
mod proposer;
mod registrations;
mod round;
mod schedule;
mod sync;
mod validators;

use std::sync::Arc;

use silver_beacon_state_data::bls::{DOMAIN_BEACON_ATTESTER, DOMAIN_PTC_ATTESTER, DOMAIN_RANDAO};
use silver_common::{
    SLOTS_PER_EPOCH,
    merkle::uint64_chunk,
    ssz_hash::hash_attestation_data,
    ssz_view::{
        ATTESTATION_DATA_SIZE, AttestationDataView, PayloadAttestationDataView, XMSSPubkey,
    },
    vc_spine::{
        NextProposals, ProposalDuty, SignAnswer, SignPurpose, SignRequest, SlotDuties, SlotReport,
        Vote,
    },
};

use self::{
    proposer::Proposer,
    round::{DataRound, RoundSigned},
    schedule::DutySchedule,
    validators::Validators,
};
use crate::{
    beacon_link::{
        AttestationData, BeaconEvent, BeaconRequest, BeaconRequests, PayloadAttestationData,
        RequestId,
    },
    clock::{DutyClock, DutyPhase, Tick},
    config::Config,
    pq_variant::distributed::{DvAttestations, DvKeys, ServedData},
    signing::{SignRequests, SigningDomains},
};

pub struct Duties {
    sync: sync::SyncCommittee,
    aggregates: aggregations::Aggregations,
    domains: SigningDomains,
    slot_duration_ms: u64,
    clock: Option<DutyClock>,
    validators: Validators,
    schedule: DutySchedule,
    attestations: DataRound,
    payload_attestations: DataRound,
    proposer: Option<Proposer>,
    slot_report: Option<SlotReport>,
    distributed: Option<DvAttestations>,
}

impl Duties {
    /// `pubkeys` sorted.
    pub fn new(config: &Config, pubkeys: Vec<XMSSPubkey>) -> Self {
        let mut schedule = DutySchedule::new(config.proposals.is_some());
        schedule.pq_epoch = config.spec.pq_fork_epoch;
        Self {
            sync: Default::default(),
            aggregates: Default::default(),
            domains: SigningDomains::new(&config.spec, config.genesis_validators_root),
            slot_duration_ms: config.spec.slot_duration_ms(),
            clock: None,
            validators: if config.signer.identities.is_empty() {
                Validators::new(pubkeys)
            } else {
                Validators::mapped(config.signer.identities.clone())
            },
            schedule,
            attestations: DataRound::new("attestations"),
            payload_attestations: DataRound::new("payload attestations"),
            proposer: config.proposals.map(Proposer::new),
            slot_report: None,
            distributed: None,
        }
    }

    /// Attestations then sign through a DV middleware: round-1 shares ahead,
    /// partials over its selections. Proposals are off by configuration.
    pub fn distributed(&mut self, keys: Arc<DvKeys>) {
        debug_assert!(self.proposer.is_none(), "distributed mode does not propose");
        self.distributed = Some(DvAttestations::new(keys));
    }

    pub fn observe(&mut self, tx: silver_application_boundary::DutySender) {
        if let Some(proposer) = &mut self.proposer {
            proposer.observations = Some(observations::Observations::new(tx));
        }
    }

    pub fn key_loaded(&mut self, pubkey: XMSSPubkey) {
        self.validators.add(pubkey);
    }

    pub fn on_beacon_event(&mut self, event: BeaconEvent<'_>, signs: &mut SignRequests) {
        let slot = self.clock.as_ref().map_or(0, DutyClock::current_slot);
        match event {
            BeaconEvent::Sync { id, body } => {
                self.sync.answer(id, body, &self.validators, &self.domains, signs)
            }
            BeaconEvent::Registrations { body } => {
                registrations::check(&self.validators.identities, body)
            }
            BeaconEvent::Aggregate { id, body } => {
                self.aggregates.answer(id, body, &self.domains, &self.validators, signs)
            }
            BeaconEvent::ValidatorIndices { id, validators } => {
                if self.validators.on_indices(id, &validators) {
                    self.indices_learned();
                }
            }
            BeaconEvent::AttesterDuties { id, duties } => {
                self.schedule.on_duties(id, &duties, &self.validators, slot);
                self.aggregates.select(
                    slot,
                    &self.schedule,
                    &self.validators,
                    &self.domains,
                    signs,
                );
            }
            BeaconEvent::AttestationData { id, data, selections } => {
                self.sign_attestations(id, &data, selections, signs)
            }
            BeaconEvent::DvSelections { id, body } => {
                if let Some(distributed) = &mut self.distributed {
                    distributed.on_reply(id, body);
                }
            }
            BeaconEvent::ProposerDuties { id, duties } => {
                if let Some((epoch, root, local)) =
                    self.schedule.on_proposer_duties(id, &duties, &self.validators, slot) &&
                    let Some(obs) = self.proposer.as_mut().and_then(|p| p.observations.as_mut())
                {
                    obs.discovered(epoch, root, local, slot);
                }
            }
            BeaconEvent::ProducedBlock { id, block } => {
                let Self { domains, validators, schedule, proposer, .. } = self;
                if let Some(proposer) = proposer {
                    proposer.on_block(id, &block, schedule, validators, domains, signs);
                }
            }
            BeaconEvent::PtcDuties { id, duties } => {
                self.schedule.on_ptc_duties(id, &duties, &self.validators, slot)
            }
            BeaconEvent::PayloadAttestationData { id, data } => {
                self.sign_payload_attestations(id, &data, signs)
            }
            BeaconEvent::Accepted { id, request } => self.on_answered(id, request, true, signs),
            BeaconEvent::Failed { id, request, transient: _transient } => {
                self.on_failed(id, request, slot, signs)
            }
            BeaconEvent::NoContent { id, request } => match request {
                BeaconRequest::AttestationData => {
                    self.attestations.on_no_data(id);
                    if let Some(distributed) = &mut self.distributed {
                        distributed.on_retry_fetch_failed(id);
                    }
                }
                BeaconRequest::PayloadAttestationData => self.payload_attestations.on_no_data(id),
                _ => self.on_failed(id, request, slot, signs),
            },
            BeaconEvent::PayloadAvailable { slot: payload_slot } => {
                // The spec asks for the PTC vote as soon as the payload is
                // seen; the due time is only the deadline.
                if payload_slot == slot {
                    self.payload_attestations.due(slot);
                }
            }
            BeaconEvent::Head(head) => {
                silver_log::debug!(slot = head.slot, block = %hex::encode(head.block), "head");
                self.schedule.on_head(&head);
                self.discard_stale_fetches();
                if head.slot == slot {
                    self.attestations.due(slot);
                }
            }
        }
    }

    /// Publishes each signature as it is answered; `requests` joins those of
    /// one kind and slot into one request.
    pub fn on_signed(
        &mut self,
        request: &SignRequest,
        answer: &SignAnswer,
        requests: &mut BeaconRequests,
    ) {
        let slot = request.slot;
        if let Some(report) = self.slot_report.as_mut().filter(|report| report.slot == slot) {
            report.signed[request.purpose.kind() as usize].record(answer);
        }
        let signature = match answer {
            SignAnswer::Signature(signature) if self.domains.spec.is_pq_at_slot(slot) => {
                Some(signature.as_slice())
            }
            SignAnswer::Bls(signature) if !self.domains.spec.is_pq_at_slot(slot) => {
                Some(signature.as_slice())
            }
            SignAnswer::Signature(_) |
            SignAnswer::Bls(_) |
            SignAnswer::VrfProof(_) |
            SignAnswer::Refused => None,
        };
        match request.purpose {
            SignPurpose::SyncMessage { validator_index, block_root } => {
                if let Some(signature) = signature {
                    requests.sync_message(slot, validator_index, &block_root, signature)
                }
            }
            SignPurpose::SyncSelection { validator_index, subcommittee } => {
                self.sync.selected(slot, validator_index, subcommittee, signature)
            }
            SignPurpose::Contribution { served } => {
                self.sync.publish(slot, served, signature, requests)
            }
            SignPurpose::Attestation { validator_index, committee_index, .. } => {
                if let (Some(signature), Some(data)) =
                    (signature, self.attestations.signed_json(slot))
                {
                    requests.publish_attestation(
                        slot,
                        committee_index,
                        validator_index,
                        data,
                        signature,
                    );
                }
            }
            SignPurpose::Selection { validator_index } => {
                self.aggregates.selected(slot, validator_index, signature)
            }
            SignPurpose::Aggregate { served, .. } => {
                self.aggregates.publish(slot, served, signature, requests)
            }
            SignPurpose::PayloadAttestation { validator_index } => {
                if let (Some(signature), Some(data)) =
                    (signature, self.payload_attestations.signed_json(slot))
                {
                    requests.publish_payload_attestation(slot, validator_index, data, signature);
                }
            }
            SignPurpose::ProposerPreferences { validator_index, dependent_root } => {
                if let (Some(signature), Some(proposer)) = (signature, &self.proposer) &&
                    self.current_slot().is_none_or(|now| now < slot) &&
                    self.schedule.proposals().any(|(duty, root)| {
                        duty.slot == slot &&
                            duty.validator_index == validator_index &&
                            root == &dependent_root
                    })
                {
                    proposer.publish_preferences(
                        slot,
                        validator_index,
                        &dependent_root,
                        signature,
                        requests,
                    );
                }
            }
            SignPurpose::Randao { validator_index } => {
                let proof = match answer {
                    SignAnswer::VrfProof(proof) if self.domains.spec.is_pq_at_slot(slot) => {
                        Some(proof.as_slice())
                    }
                    _ => signature,
                };
                self.schedule.on_randao(slot, validator_index, proof);
            }
            SignPurpose::Block => {
                if let Some(proposer) = &mut self.proposer {
                    proposer.on_block_signed(slot, signature, requests);
                }
            }
            SignPurpose::Envelope => {
                if let Some(proposer) = &mut self.proposer {
                    proposer.on_envelope_signed(slot, signature, requests);
                }
            }
        }
    }

    /// Ends the reported slot once `slot` is past it, and reports `slot`
    /// from then. The ended slot's outcomes are read from the duties, so
    /// this runs before the next slot starts.
    pub fn end_slot(&mut self, slot: u64) -> Option<SlotReport> {
        let ended = self.slot_report.take_if(|report| report.slot < slot);
        self.slot_report.get_or_insert(SlotReport { slot, ..SlotReport::default() });
        ended.map(|report| self.completed(report))
    }

    fn completed(&self, report: SlotReport) -> SlotReport {
        let slot = report.slot;
        let attesters = self.schedule.attesters_at(slot);
        let mut proposers = 0;
        let mut next_proposals = NextProposals::default();
        for (duty, _) in self.schedule.proposals() {
            proposers += u32::from(duty.slot == slot);
            let next = ProposalDuty { slot: duty.slot, validator_index: duty.validator_index };
            if duty.slot > slot && !next_proposals.push(next) {
                break;
            }
        }
        let ptc = self.schedule.ptc_at(slot);
        let vote_if =
            |due: bool, round: &DataRound| if due { round.vote(slot) } else { Vote::default() };
        SlotReport {
            keys: self.validators.len() as u32,
            indices_known: self.validators.known() as u32,
            duties: SlotDuties {
                attesters: attesters.len() as u32,
                aggregators: self.aggregates.count(slot),
                ptc: ptc.len() as u32,
                proposers,
            },
            next_proposals,
            attestation: vote_if(!attesters.is_empty(), &self.attestations),
            payload_attestation: vote_if(!ptc.is_empty(), &self.payload_attestations),
            proposal: self
                .proposer
                .as_ref()
                .map(|proposer| proposer.outcome(slot))
                .unwrap_or_default(),
            ..report
        }
    }

    pub fn current_slot(&self) -> Option<u64> {
        self.clock.as_ref().map(DutyClock::current_slot)
    }

    pub fn on_tick(
        &mut self,
        genesis_time: u64,
        requests: &mut BeaconRequests,
        signs: &mut SignRequests,
    ) -> Option<SlotReport> {
        if self.clock.is_none() {
            self.clock = DutyClock::start(genesis_time, self.slot_duration_ms);
        }
        let clock = self.clock.as_mut()?;
        let (slot, ended) = match clock.tick() {
            Some(Tick { slot, phase }) => (slot, self.on_phase(slot, phase, requests, signs)),
            None => (clock.current_slot(), None),
        };

        self.sync.drive(slot, requests);
        self.schedule.request_due(slot, &self.validators, requests);
        self.schedule.subscriptions_due(slot, &self.aggregates, requests);
        self.aggregates.fetch(slot, self.attestations.signed_root(slot), requests);
        if let Some(distributed) = &mut self.distributed {
            let epoch = slot / SLOTS_PER_EPOCH;
            let epochs = [epoch, epoch + 1].map(|e| (e, self.schedule.attesters_in_epoch(e)));
            distributed.post_due(slot, epochs, |key| *self.validators.pubkey(key), requests);
        }
        self.fetch_due_data(slot, requests);

        let Self { domains, validators, schedule, proposer, .. } = self;
        schedule.ask_randao(|duty| {
            let key = validators.pubkey(duty.key);
            if domains.spec.is_pq_at_slot(duty.slot) {
                signs.vrf_proof(duty.slot, duty.validator_index, key)
            } else {
                let root = domains.signing_root(
                    DOMAIN_RANDAO,
                    duty.slot,
                    &uint64_chunk(duty.slot / SLOTS_PER_EPOCH),
                );
                signs.sign(
                    duty.slot,
                    SignPurpose::Randao { validator_index: duty.validator_index },
                    key,
                    root,
                );
            }
        });
        if let Some(proposer) = proposer {
            proposer.prepare(slot, validators, requests);
            proposer.send_preferences(slot, schedule, validators, domains, signs);
            proposer.propose(slot, schedule, requests);
        }
        ended
    }

    fn on_phase(
        &mut self,
        slot: u64,
        phase: DutyPhase,
        requests: &mut BeaconRequests,
        signs: &mut SignRequests,
    ) -> Option<SlotReport> {
        match phase {
            DutyPhase::SlotStart => {
                let ended = self.end_slot(slot);
                let epoch = slot / SLOTS_PER_EPOCH;
                self.validators.request_indices(epoch, requests);
                self.schedule.roll(epoch);
                self.sync.start(slot, &self.validators, &self.domains, requests, signs);
                if slot.is_multiple_of(SLOTS_PER_EPOCH) &&
                    epoch >= self.domains.spec.heze_fork_epoch &&
                    epoch < self.domains.spec.pq_fork_epoch &&
                    self.validators.any_index_known()
                {
                    requests.registrations(self.validators.known_indices());
                }
                if let Some(proposer) = &mut self.proposer {
                    if slot.is_multiple_of(SLOTS_PER_EPOCH) {
                        proposer.prepare_again();
                    }
                    proposer.slot_started(slot);
                }
                return ended;
            }
            DutyPhase::AggregateDue => {
                self.sync.contributions_due = true;
                self.aggregates.due(slot)
            }
            DutyPhase::AttestationDue => {
                self.sync.messages_due = true;
                self.attestations.due(slot)
            }
            DutyPhase::PayloadAttestationDue => self.payload_attestations.due(slot),
        }
        None
    }

    /// A round due with no duties yet waits within its slot for them.
    fn fetch_due_data(&mut self, slot: u64, requests: &mut BeaconRequests) {
        if self.attestations.is_due(slot) && !self.schedule.attesters_at(slot).is_empty() {
            self.attestations.fetching(requests.attestation_data(slot));
        }
        // A PTC vote needs a leaf class distributed mode does not run yet.
        if self.payload_attestations.is_due(slot) &&
            self.distributed.is_none() &&
            !self.schedule.ptc_at(slot).is_empty()
        {
            self.payload_attestations.fetching(requests.payload_attestation_data(slot));
        }
    }

    fn on_answered(
        &mut self,
        id: RequestId,
        request: BeaconRequest,
        accepted: bool,
        signs: &mut SignRequests,
    ) {
        let Self { domains, validators, schedule, proposer, .. } = self;
        match (request, proposer) {
            (BeaconRequest::Publish(batch), _) => match accepted {
                true => silver_log::info!(
                    slot = batch.slot,
                    count = batch.count,
                    kind = ?batch.kind,
                    "published"
                ),
                false => silver_log::warn!(
                    slot = batch.slot,
                    count = batch.count,
                    kind = ?batch.kind,
                    "not published"
                ),
            },
            (BeaconRequest::CommitteeSubscriptions, _) if accepted => schedule.on_subscribed(id),
            (BeaconRequest::PrepareProposers, Some(proposer)) if accepted => {
                proposer.on_prepared(id)
            }
            (BeaconRequest::PublishBlock(_), Some(proposer)) => {
                proposer.on_block_answered(id, accepted, validators, domains, signs)
            }
            (BeaconRequest::PublishEnvelope { .. }, Some(proposer)) => {
                proposer.on_envelope_answered(id, accepted)
            }
            _ => {}
        }
    }

    fn on_failed(
        &mut self,
        id: RequestId,
        request: BeaconRequest,
        slot: u64,
        signs: &mut SignRequests,
    ) {
        match request {
            BeaconRequest::SyncDuties |
            BeaconRequest::SyncHead |
            BeaconRequest::SyncContribution |
            BeaconRequest::SyncSubscriptions => self.sync.failed(id),
            BeaconRequest::Registrations => silver_log::warn!("PQ registration lookup failed"),
            BeaconRequest::Aggregate => {}
            BeaconRequest::ValidatorIndices => self.validators.on_failed(id),
            BeaconRequest::AttesterDuties |
            BeaconRequest::ProposerDuties |
            BeaconRequest::PtcDuties => self.schedule.on_failed(id, slot),
            BeaconRequest::CommitteeSubscriptions => self.schedule.on_subscription_failed(id, slot),
            BeaconRequest::AttestationData => {
                self.attestations.on_fetch_failed(id);
                if let Some(distributed) = &mut self.distributed {
                    distributed.on_retry_fetch_failed(id);
                }
            }
            BeaconRequest::PayloadAttestationData => self.payload_attestations.on_fetch_failed(id),
            BeaconRequest::DvSelections => {
                if let Some(distributed) = &mut self.distributed {
                    distributed.on_failed(id, slot);
                }
            }
            BeaconRequest::PrepareProposers => {
                if let Some(proposer) = &mut self.proposer {
                    proposer.on_prepare_failed(id, slot);
                }
            }
            BeaconRequest::ProduceBlock(_) => {
                if let Some(proposer) = &mut self.proposer {
                    proposer.on_produce_failed(id);
                }
            }
            BeaconRequest::Publish(_) |
            BeaconRequest::PublishBlock(_) |
            BeaconRequest::PublishEnvelope { .. } => self.on_answered(id, request, false, signs),
        }
    }

    /// Duties are kept only for keys with an index.
    fn indices_learned(&mut self) {
        self.schedule.refetch_all();
        self.discard_stale_fetches();
        if let Some(proposer) = &mut self.proposer {
            proposer.prepare_again();
        }
    }

    fn discard_stale_fetches(&mut self) {
        self.attestations.discard_stale_fetch(|slot| !self.schedule.attesters_at(slot).is_empty());
        self.payload_attestations
            .discard_stale_fetch(|slot| !self.schedule.ptc_at(slot).is_empty());
    }

    fn sign_attestations(
        &mut self,
        id: RequestId,
        data: &AttestationData<'_>,
        selections: Option<&[u8]>,
        signs: &mut SignRequests,
    ) {
        let Self { domains, validators, schedule, attestations, distributed, .. } = self;
        let pubkey_of = |key| *validators.pubkey(key);
        let served = |slot, data: &[u8; ATTESTATION_DATA_SIZE]| {
            let view = AttestationDataView::new(data);
            if view.slot() != slot || view.target_epoch() != slot / SLOTS_PER_EPOCH {
                return Err("attestation data for another slot");
            }
            let data_root = hash_attestation_data(data);
            let signing_root = domains.signing_root(DOMAIN_BEACON_ATTESTER, slot, &data_root);
            let served = ServedData {
                slot,
                source_epoch: view.source_epoch(),
                signing_root,
                header: selections,
            };
            Ok((served, data_root, *view.beacon_block_root()))
        };

        if let Some(distributed) = distributed.as_mut().filter(|d| d.is_retry_fetch(id)) {
            let signed = data.parse().and_then(|(data, _)| {
                let slot = AttestationDataView::new(&data).slot();
                let (data, ..) = served(slot, &data)?;
                distributed.sign_retry(&data, pubkey_of, signs)
            });
            if let Err(error) = signed {
                silver_log::warn!(error, "DV attestation refetch: attestation missed");
            }
            return;
        }

        attestations.on_data(id, data.parse(), |slot, data| {
            let (data, data_root, block_root) = served(slot, data)?;
            let attesters = schedule.attesters_at(slot);
            match distributed {
                Some(distributed) => distributed.sign(&data, attesters, pubkey_of, signs)?,
                None => {
                    for duty in attesters {
                        let purpose = SignPurpose::Attestation {
                            validator_index: duty.validator_index,
                            committee_index: duty.committee_index,
                            source_epoch: data.source_epoch,
                        };
                        signs.sign(slot, purpose, validators.pubkey(duty.key), data.signing_root);
                    }
                }
            }
            Ok(RoundSigned { data_root, block_root, payload_present: false })
        });
    }

    fn sign_payload_attestations(
        &mut self,
        id: RequestId,
        data: &PayloadAttestationData<'_>,
        signs: &mut SignRequests,
    ) {
        let Self { domains, validators, schedule, payload_attestations, .. } = self;
        payload_attestations.on_data(id, data.parse(), |slot, data| {
            if PayloadAttestationDataView::slot(data) != slot {
                return Err("payload attestation data for another slot");
            }
            let data_root = PayloadAttestationDataView::hash_tree_root(data);
            let signing_root = domains.signing_root(DOMAIN_PTC_ATTESTER, slot, &data_root);
            for duty in schedule.ptc_at(slot) {
                let purpose =
                    SignPurpose::PayloadAttestation { validator_index: duty.validator_index };
                signs.sign(slot, purpose, validators.pubkey(duty.key), signing_root);
            }
            Ok(RoundSigned {
                data_root,
                block_root: *PayloadAttestationDataView::beacon_block_root(data),
                payload_present: PayloadAttestationDataView::payload_present(data),
            })
        });
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use silver_beacon_state_data::{DOMAIN_BEACON_BUILDER, bls::DOMAIN_BEACON_PROPOSER};
    use silver_chain_spec::SpecConfig;
    use silver_common::{
        block_root_pq,
        ssz_hash::{compute_domain, compute_signing_root},
        ssz_view::{
            ATTESTATION_DATA_SIZE, ExecutionPayloadEnvelopeView, PAYLOAD_ATTESTATION_DATA_SIZE,
            VRF_PROOF_SIZE, XMSS_SIGNATURE_SIZE,
        },
        test_util::{SynthBid, SynthBlock, empty_signed_envelope_pq},
        vc_spine::{KeyWork, ProposalOutcome, ProposalStage, SignKind, VoteOutcome},
    };

    use super::*;
    use crate::{
        beacon_link::{AttesterDuties, Head, ProducedBlock, SlotDuties, ValidatorIndices},
        config::{ProposalConfig, SignerConfig},
    };

    const SLOT: u64 = 2 * SLOTS_PER_EPOCH + 1;
    const FEE_RECIPIENT: [u8; 20] = [0xfe; 20];
    const PUBKEY_A: XMSSPubkey = [0xaa; size_of::<XMSSPubkey>()];
    const PUBKEY_B: XMSSPubkey = [0xbb; size_of::<XMSSPubkey>()];
    const GVR: [u8; 32] = [0x9e; 32];

    struct Harness {
        duties: Duties,
        requests: BeaconRequests,
        signs: SignRequests,
    }

    fn hex32(byte: u8) -> String {
        format!("0x{}", hex::encode([byte; 32]))
    }

    fn pubkey_hex(pubkey: XMSSPubkey) -> String {
        format!("0x{}", hex::encode(pubkey))
    }

    fn signature_hex(byte: u8) -> String {
        format!("0x{}", hex::encode([byte; XMSS_SIGNATURE_SIZE]))
    }

    fn leaked(value: Value) -> &'static [u8] {
        value.to_string().leak().as_bytes()
    }

    fn signing_root(domain_type: u32, root: &[u8; 32]) -> [u8; 32] {
        let version = SpecConfig { pq_fork_epoch: 0, ..SpecConfig::mainnet() }
            .fork_version_at(SLOT / SLOTS_PER_EPOCH);
        compute_signing_root(root, &compute_domain(domain_type, version, &GVR))
    }

    impl Harness {
        /// Two keys, indices 7 and 9, attesting in committees 3 and 4 at
        /// `SLOT`.
        fn attesters() -> Self {
            let config = Config {
                telemetry: None,
                spec: SpecConfig { pq_fork_epoch: 0, ..SpecConfig::mainnet() },
                genesis_validators_root: GVR,
                beacon_node: "http://localhost:5052".into(),
                signer: SignerConfig::default(),
                signer_tiles: 1,
                proposals: Some(ProposalConfig {
                    fee_recipient: FEE_RECIPIENT,
                    graffiti: [0x67; 32],
                    gas_limit: 60_000_000,
                }),
                distributed: None,
            };
            let mut this = Self {
                duties: Duties::new(&config, vec![PUBKEY_A, PUBKEY_B]),
                requests: BeaconRequests::default(),
                signs: SignRequests::default(),
            };

            this.duties.validators.request_indices(0, &mut this.requests);
            let id = this.sent()[0].0;
            let indices = json!({"data": [
                {"index": "7", "validator": {"pubkey": pubkey_hex(PUBKEY_A)}},
                {"index": "9", "validator": {"pubkey": pubkey_hex(PUBKEY_B)}},
            ]});
            this.event(BeaconEvent::ValidatorIndices {
                id,
                validators: ValidatorIndices(leaked(indices)),
            });

            this.duties.schedule.roll(SLOT / SLOTS_PER_EPOCH);
            let duty = |pubkey, index: &str, committee: &str| {
                json!({
                    "pubkey": pubkey_hex(pubkey),
                    "validator_index": index,
                    "committee_index": committee,
                    "committee_length": "128",
                    "committees_at_slot": "8",
                    "slot": SLOT.to_string(),
                })
            };
            let answer = json!({
                "dependent_root": hex32(0xd0),
                "data": [duty(PUBKEY_A, "7", "3"), duty(PUBKEY_B, "9", "4")],
            });
            let id = this.fetched("/eth/v1/validator/duties/attester/2");
            this.event(BeaconEvent::AttesterDuties { id, duties: AttesterDuties(leaked(answer)) });
            this
        }

        fn event(&mut self, event: BeaconEvent<'_>) {
            self.duties.on_beacon_event(event, &mut self.signs);
        }

        /// Requests the schedule has due, and the id of the one at `path`.
        fn fetched(&mut self, path: &str) -> RequestId {
            let Self { duties, requests, .. } = self;
            duties.schedule.request_due(SLOT, &duties.validators, requests);
            let sent = self.sent();
            sent.iter().find(|(_, sent, _)| sent == path).expect("fetched").0
        }

        fn sent(&mut self) -> Vec<(RequestId, String, Vec<u8>)> {
            let mut sent = Vec::new();
            self.requests
                .drain(|id, _, path, body| sent.push((id, path.to_owned(), body.to_vec())));
            sent
        }

        fn sent_json(&mut self) -> Vec<(RequestId, String, Value)> {
            let parse = |body: Vec<u8>| {
                if body.is_empty() { Value::Null } else { serde_json::from_slice(&body).unwrap() }
            };
            self.sent().into_iter().map(|(id, path, body)| (id, path, parse(body))).collect()
        }

        fn signing(&mut self) -> Vec<SignRequest> {
            let mut queued = Vec::new();
            self.signs.drain(|request| queued.push(request));
            queued
        }

        fn sign(&mut self, request: &SignRequest, byte: u8) {
            let signature = [byte; XMSS_SIGNATURE_SIZE];
            let answer = SignAnswer::Signature(signature);
            self.duties.on_signed(request, &answer, &mut self.requests);
        }

        fn refuse(&mut self, request: &SignRequest) {
            self.duties.on_signed(request, &SignAnswer::Refused, &mut self.requests);
        }

        fn accept(&mut self, id: RequestId, request: BeaconRequest) {
            self.event(BeaconEvent::Accepted { id, request });
        }

        /// Marks `SLOT` due, answers its data request with `data`, and returns
        /// the sign requests that follow.
        fn attest(&mut self, data: Value) -> Vec<SignRequest> {
            self.duties.attestations.due(SLOT);
            self.duties.fetch_due_data(SLOT, &mut self.requests);
            let asked = self.sent();
            assert_eq!(asked.len(), 1);
            assert_eq!(
                asked[0].1,
                format!("/eth/v1/validator/attestation_data?slot={SLOT}&committee_index=0")
            );
            let data = AttestationData(leaked(json!({"data": data})));
            self.event(BeaconEvent::AttestationData { id: asked[0].0, data, selections: None });
            self.signing()
        }

        fn answer_slot_duties(&mut self, path: &str, answer: Value) {
            self.duties.schedule.refetch_all();
            let id = self.fetched(path);
            let duties = SlotDuties(leaked(answer));
            let event = if path.contains("ptc") {
                BeaconEvent::PtcDuties { id, duties }
            } else {
                BeaconEvent::ProposerDuties { id, duties }
            };
            self.event(event);
        }

        fn start(&mut self, slot: u64) -> Option<SlotReport> {
            self.duties.on_phase(slot, DutyPhase::SlotStart, &mut self.requests, &mut self.signs)
        }

        fn proposer(&mut self) -> &mut Proposer {
            self.duties.proposer.as_mut().unwrap()
        }

        fn propose(&mut self) {
            let Self { duties, requests, .. } = self;
            duties.proposer.as_mut().unwrap().propose(SLOT, &duties.schedule, requests);
        }

        /// Our proposal at `SLOT`, its RANDAO reveal proved, and the slot
        /// started.
        fn proposal(&mut self) {
            self.answer_slot_duties("/eth/v2/validator/duties/proposer/2", proposer_duties());
            let Self { duties, signs, .. } = self;
            let Duties { schedule, validators, .. } = duties;
            schedule.ask_randao(|duty| {
                signs.vrf_proof(duty.slot, duty.validator_index, validators.pubkey(duty.key))
            });
            let reveal = self.signing();
            assert_eq!(reveal.len(), 1, "only our proposal");
            assert_eq!((reveal[0].slot, reveal[0].work), (SLOT, KeyWork::VrfProof));
            let proof = [0x7a; VRF_PROOF_SIZE];
            let answer = SignAnswer::VrfProof(proof);
            self.duties.on_signed(&reveal[0], &answer, &mut self.requests);
            self.proposer().slot_started(SLOT);
        }
    }

    fn data_json(slot: u64, target_epoch: u64) -> Value {
        json!({
            "slot": slot.to_string(),
            "index": "0",
            "beacon_block_root": hex32(0x11),
            "source": {"epoch": "1", "root": hex32(0x22)},
            "target": {"epoch": target_epoch.to_string(), "root": hex32(0x33)},
        })
    }

    /// Index 7 proposes at `SLOT`; index 100 is not ours.
    fn proposer_duties() -> Value {
        json!({"dependent_root": hex32(0xd0), "data": [
            {"pubkey": pubkey_hex(PUBKEY_A), "validator_index": "7", "slot": SLOT.to_string()},
            {"pubkey": pubkey_hex([0xcc; size_of::<XMSSPubkey>()]), "validator_index": "100", "slot": (SLOT + 1).to_string()},
        ]})
    }

    const EPOCH: u64 = SLOT / SLOTS_PER_EPOCH;

    #[test]
    fn duties_are_signed_and_published_together() {
        let mut harness = Harness::attesters();
        let signing = harness.attest(data_json(SLOT, EPOCH));

        let mut ssz = [0; ATTESTATION_DATA_SIZE];
        ssz[0..8].copy_from_slice(&SLOT.to_le_bytes());
        ssz[16..48].fill(0x11);
        ssz[48..56].copy_from_slice(&1u64.to_le_bytes());
        ssz[56..88].fill(0x22);
        ssz[88..96].copy_from_slice(&EPOCH.to_le_bytes());
        ssz[96..128].fill(0x33);
        let work = KeyWork::Sign {
            signing_root: signing_root(DOMAIN_BEACON_ATTESTER, &hash_attestation_data(&ssz)),
        };
        let asked = signing.iter().map(|request| (request.pubkey, request.purpose));
        assert!(asked.eq([
            (PUBKEY_A, SignPurpose::Attestation {
                validator_index: 7,
                committee_index: 3,
                source_epoch: 1
            }),
            (PUBKEY_B, SignPurpose::Attestation {
                validator_index: 9,
                committee_index: 4,
                source_epoch: 1
            }),
        ]));
        assert!(signing.iter().all(|request| request.work == work && request.slot == SLOT));

        harness.sign(&signing[0], 0xc1);
        harness.sign(&signing[1], 0xc2);
        let publish = harness.sent_json();
        assert_eq!(publish.len(), 1, "answered together, published together");
        assert_eq!(publish[0].1, "/eth/v2/beacon/pool/attestations");
        let entry = |attester: &str, committee: &str, byte| {
            json!({
                "committee_index": committee,
                "attester_index": attester,
                "data": data_json(SLOT, EPOCH),
                "signature": signature_hex(byte),
            })
        };
        assert_eq!(publish[0].2, json!([entry("7", "3", 0xc1), entry("9", "4", 0xc2)]));

        harness.duties.attestations.due(SLOT);
        harness.duties.fetch_due_data(SLOT, &mut harness.requests);
        assert!(harness.sent().is_empty(), "fetched once per slot");
    }

    #[test]
    fn a_reorg_discards_in_flight_data_but_never_restarts_a_signed_round() {
        let mut harness = Harness::attesters();
        harness.duties.attestations.due(SLOT);
        harness.duties.fetch_due_data(SLOT, &mut harness.requests);
        let stale = harness.sent()[0].0;
        let head = |root| {
            BeaconEvent::Head(Head {
                slot: SLOT,
                previous_duty_dependent_root: [root; 32],
                ..Head::default()
            })
        };
        harness.event(head(0xd0));
        assert!(!harness.duties.attestations.is_due(SLOT));
        harness.event(head(0xe0));
        assert!(harness.duties.attestations.is_due(SLOT));
        let id = harness.fetched("/eth/v1/validator/duties/attester/2");
        let answer = json!({"dependent_root": hex32(0xe0), "data": [
            {"pubkey": pubkey_hex(PUBKEY_B), "validator_index": "9",
             "committee_index": "2", "committees_at_slot": "8", "slot": SLOT.to_string()},
        ]});
        harness.event(BeaconEvent::AttesterDuties { id, duties: AttesterDuties(leaked(answer)) });
        let data = AttestationData(leaked(json!({"data": data_json(SLOT, EPOCH)})));
        harness.event(BeaconEvent::AttestationData { id: stale, data, selections: None });
        assert!(harness.signing().is_empty());
        let signing = harness.attest(data_json(SLOT, EPOCH));
        assert_eq!(signing.len(), 1);
        assert_eq!(signing[0].pubkey, PUBKEY_B);
        harness.event(head(0xf0));
        assert!(!harness.duties.attestations.is_due(SLOT));
    }

    #[test]
    fn refused_signature_drops_only_its_attestation() {
        let mut harness = Harness::attesters();
        let signing = harness.attest(data_json(SLOT, EPOCH));
        harness.refuse(&signing[0]);
        harness.sign(&signing[1], 0xc2);
        let publish = harness.sent_json();
        let entries = publish[0].2.as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["attester_index"], "9");
    }

    #[test]
    fn the_next_slot_start_reports_how_the_slot_ended() {
        let mut harness = Harness::attesters();
        assert!(harness.start(SLOT).is_none(), "no slot ended yet");
        harness.sent();
        let signing = harness.attest(data_json(SLOT, EPOCH));
        harness.sign(&signing[0], 0xa1);
        harness.refuse(&signing[1]);

        let report = harness.start(SLOT + 1).expect("SLOT ended");
        assert_eq!(report.slot, SLOT);
        assert_eq!((report.keys, report.duties.attesters, report.duties.aggregators), (2, 2, 0));
        assert_eq!(report.attestation.outcome, VoteOutcome::Voted);
        assert_eq!(report.attestation.block_root, [0x11; 32]);
        assert_eq!(report.payload_attestation.outcome, VoteOutcome::NoDuty, "no PTC duty");
        let attestations = report.signed[SignKind::Attestation as usize];
        assert_eq!((attestations.signed, attestations.refused), (1, 1));
        assert!(harness.start(SLOT + 1).is_none(), "reported once");
    }

    #[test]
    fn a_slot_unvoted_at_its_end_reports_its_round_unfetched() {
        let mut harness = Harness::attesters();
        harness.start(SLOT);
        let report = harness.start(SLOT + 1).expect("SLOT ended");
        assert_eq!(report.attestation.outcome, VoteOutcome::NotFetched);
    }

    #[test]
    fn nothing_signed_publishes_nothing() {
        let mut harness = Harness::attesters();
        for request in &harness.attest(data_json(SLOT, EPOCH)) {
            harness.refuse(request);
        }
        assert!(harness.sent().is_empty());
    }

    #[test]
    fn signature_for_a_past_slot_is_not_published() {
        let mut harness = Harness::attesters();
        let signing = harness.attest(data_json(SLOT, EPOCH));
        harness.duties.attestations.due(SLOT + 1);
        harness.sign(&signing[0], 0xc1);
        assert!(harness.sent().is_empty());
    }

    #[test]
    fn data_for_another_slot_is_not_signed() {
        assert!(Harness::attesters().attest(data_json(SLOT + 1, EPOCH)).is_empty());
        assert!(Harness::attesters().attest(data_json(SLOT, EPOCH + 1)).is_empty());
    }

    #[test]
    fn a_slot_the_node_has_no_data_for_signs_nothing() {
        let mut harness = Harness::attesters();
        harness.duties.attestations.due(SLOT);
        harness.duties.fetch_due_data(SLOT, &mut harness.requests);
        let id = harness.sent()[0].0;
        harness.event(BeaconEvent::NoContent { id, request: BeaconRequest::AttestationData });
        assert!(harness.signing().is_empty());
        harness.duties.fetch_due_data(SLOT, &mut harness.requests);
        assert!(harness.sent().is_empty(), "the slot's round ended");
    }

    #[test]
    fn slot_without_duties_asks_for_no_data() {
        let mut harness = Harness::attesters();
        harness.duties.attestations.due(SLOT + 1);
        harness.duties.fetch_due_data(SLOT + 1, &mut harness.requests);
        assert!(harness.sent().is_empty());
    }

    #[test]
    fn known_indices_are_prepared_each_epoch() {
        let mut harness = Harness::attesters();
        let Harness { duties, requests, .. } = &mut harness;
        let Duties { validators, proposer, .. } = duties;
        let proposer = proposer.as_mut().unwrap();
        proposer.prepare(SLOT, validators, requests);
        let prepared = harness.sent_json();
        assert_eq!(prepared[0].1, "/eth/v1/validator/prepare_beacon_proposer");
        let fee_recipient = format!("0x{}", "fe".repeat(20));
        assert_eq!(
            prepared[0].2,
            json!([
                {"validator_index": "7", "fee_recipient": fee_recipient},
                {"validator_index": "9", "fee_recipient": fee_recipient},
            ])
        );

        let prepare = |harness: &mut Harness, slot| {
            let Harness { duties, requests, .. } = harness;
            duties.proposer.as_mut().unwrap().prepare(slot, &duties.validators, requests);
            harness.sent().len()
        };
        harness.accept(prepared[0].0, BeaconRequest::PrepareProposers);
        assert_eq!(prepare(&mut harness, SLOT), 0);
        harness.proposer().prepare_again();
        assert_eq!(prepare(&mut harness, SLOT + 1), 1);
    }

    #[test]
    fn a_payload_seen_in_the_slot_starts_the_ptc_vote_before_its_deadline() {
        let mut harness = Harness::attesters();
        harness.answer_slot_duties(
            "/eth/v1/validator/duties/ptc/2",
            json!({"dependent_root": hex32(0xd0), "data": [
                {"pubkey": pubkey_hex(PUBKEY_A), "validator_index": "7", "slot": SLOT.to_string()},
            ]}),
        );
        harness.duties.clock = DutyClock::start(0, 12_000);
        let now = harness.duties.clock.as_ref().unwrap().current_slot();
        harness.event(BeaconEvent::PayloadAvailable { slot: now - 1 });
        assert!(!harness.duties.payload_attestations.is_due(now - 1), "a past slot's payload");
        harness.event(BeaconEvent::PayloadAvailable { slot: now });
        assert!(harness.duties.payload_attestations.is_due(now));
    }

    #[test]
    fn ptc_members_sign_the_served_payload_attestation_data() {
        let mut harness = Harness::attesters();
        harness.answer_slot_duties(
            "/eth/v1/validator/duties/ptc/2",
            json!({"dependent_root": hex32(0xd0), "data": [
                {"pubkey": pubkey_hex(PUBKEY_A), "validator_index": "7", "slot": SLOT.to_string()},
            ]}),
        );

        harness.duties.payload_attestations.due(SLOT);
        harness.duties.fetch_due_data(SLOT, &mut harness.requests);
        let fetch = harness.sent();
        assert_eq!(fetch[0].1, format!("/eth/v1/validator/payload_attestation_data?slot={SLOT}"));
        let data = json!({
            "beacon_block_root": hex32(0x11),
            "slot": SLOT.to_string(),
            "payload_present": true,
            "blob_data_available": false,
        });
        let answer = PayloadAttestationData(leaked(json!({"version": "izar", "data": data})));
        harness.event(BeaconEvent::PayloadAttestationData { id: fetch[0].0, data: answer });

        let signing = harness.signing();
        let mut ssz = [0; PAYLOAD_ATTESTATION_DATA_SIZE];
        ssz[..32].fill(0x11);
        ssz[32..40].copy_from_slice(&SLOT.to_le_bytes());
        ssz[40] = 1;
        let root = PayloadAttestationDataView::hash_tree_root(&ssz);
        assert_eq!(signing[0].purpose, SignPurpose::PayloadAttestation { validator_index: 7 });
        assert_eq!(signing[0].work, KeyWork::Sign {
            signing_root: signing_root(DOMAIN_PTC_ATTESTER, &root)
        });

        harness.sign(&signing[0], 0xa1);
        let publish = harness.sent_json();
        assert_eq!(publish[0].1, "/eth/v1/beacon/pool/payload_attestations");
        assert_eq!(
            publish[0].2,
            json!([{"validator_index": "7", "data": data, "signature": signature_hex(0xa1)}])
        );
    }

    #[test]
    fn preferences_are_suppressed_only_for_a_non_genesis_upgrade_epoch() {
        for (upgrade, epoch, allowed) in [(0, 0, true), (2, 2, false), (2, 3, true)] {
            let mut harness = Harness::attesters();
            let spec = SpecConfig { pq_fork_epoch: upgrade, ..SpecConfig::mainnet() };
            harness.duties.domains = SigningDomains::new(&spec, GVR);
            harness.duties.schedule.roll(epoch);
            let slot = epoch * SLOTS_PER_EPOCH + 1;
            let answer = json!({"dependent_root": hex32(0xd0), "data": [
                {"pubkey": pubkey_hex(PUBKEY_A), "validator_index": "7", "slot": slot.to_string()},
            ]});
            harness
                .answer_slot_duties(&format!("/eth/v2/validator/duties/proposer/{epoch}"), answer);
            let Harness { duties, signs, .. } = &mut harness;
            let Duties { domains, validators, schedule, proposer, .. } = duties;
            assert!(schedule.proposer_at(slot).is_some());
            proposer.as_mut().unwrap().send_preferences(
                slot - 1,
                schedule,
                validators,
                domains,
                signs,
            );
            let queued = harness.signing();
            assert_eq!(queued.len(), usize::from(allowed));
            if allowed {
                harness.sign(&queued[0], 0x11);
                assert_eq!(harness.sent_json()[0].1, "/eth/v1/validator/proposer_preferences");
            }
        }
    }

    #[test]
    fn upcoming_proposals_publish_preferences_signed_once() {
        let mut harness = Harness::attesters();
        harness.answer_slot_duties("/eth/v2/validator/duties/proposer/2", proposer_duties());
        let send = |harness: &mut Harness| {
            let Harness { duties, signs, .. } = harness;
            let Duties { domains, validators, schedule, proposer, .. } = duties;
            let proposer = proposer.as_mut().unwrap();
            proposer.send_preferences(SLOT - 1, schedule, validators, domains, signs);
            harness.signing()
        };

        let signing = send(&mut harness);
        assert_eq!(signing.len(), 1, "only our proposal");
        assert_eq!(signing[0].purpose, SignPurpose::ProposerPreferences {
            validator_index: 7,
            dependent_root: [0xd0; 32]
        });

        harness.sign(&signing[0], 0xb2);
        let publish = harness.sent_json();
        assert_eq!(publish[0].1, "/eth/v1/validator/proposer_preferences");
        let message = json!({
            "dependent_root": hex32(0xd0),
            "proposal_slot": SLOT.to_string(),
            "validator_index": "7",
            "fee_recipient": format!("0x{}", "fe".repeat(20)),
            "target_gas_limit": "60000000",
        });
        assert_eq!(publish[0].2, json!([{"message": message, "signature": signature_hex(0xb2)}]));

        assert!(send(&mut harness).is_empty());
        harness.answer_slot_duties("/eth/v2/validator/duties/proposer/2", proposer_duties());
        assert!(send(&mut harness).is_empty(), "a refetch does not sign again");
        let mut changed = proposer_duties();
        changed["dependent_root"] = json!(hex32(0xe0));
        harness.answer_slot_duties("/eth/v2/validator/duties/proposer/2", changed);
        harness.sign(&signing[0], 0xb2);
        assert!(harness.sent().is_empty(), "drop an old answer after a reorg");
        let fresh = send(&mut harness);
        assert_eq!(fresh.len(), 1, "a new dependent root needs its own preferences");
        assert_ne!(fresh[0].work, signing[0].work);
    }

    /// A block produced with its payload, signed by `proposer_index`, and its
    /// envelope.
    fn produced(proposer_index: u64) -> (Vec<u8>, [u8; 32], Vec<u8>) {
        const SIGNED_PQ_FIXED: usize = 4 + XMSS_SIGNATURE_SIZE;
        let mut signed_block = SynthBlock::pq(SLOT, SynthBid::new(&[])).into_bytes();
        signed_block[SIGNED_PQ_FIXED + 8..][..8].copy_from_slice(&proposer_index.to_le_bytes());
        let block_root = block_root_pq(&signed_block);
        let mut envelope = empty_signed_envelope_pq(SLOT, block_root).split_off(SIGNED_PQ_FIXED);
        envelope[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        let block = &signed_block[SIGNED_PQ_FIXED..];
        let at = |offset: usize| (offset as u32).to_le_bytes();
        let end = 16 + block.len() + envelope.len();
        let contents =
            [&at(16)[..], &at(16 + block.len()), &at(end), &at(end), block, &envelope].concat();
        (contents, block_root, envelope)
    }

    #[test]
    fn proposal_for_another_proposer_is_not_signed() {
        let mut harness = Harness::attesters();
        harness.proposal();
        harness.propose();
        let produce = harness.sent()[0].0;

        let (contents, ..) = produced(8);
        let block = ProducedBlock { payload_included: true, ssz: contents.leak() };
        harness.event(BeaconEvent::ProducedBlock { id: produce, block });
        assert!(harness.signing().is_empty());
        harness.propose();
        assert!(harness.sent().is_empty(), "the slot's proposal ended");
        let outcome = harness.proposer().outcome(SLOT);
        assert_eq!(outcome.stage, ProposalStage::Producing, "missed while producing");
        assert_eq!((outcome.validator_index, outcome.block_root), (7, [0; 32]));
    }

    #[test]
    fn proposal_publishes_the_block_then_signs_and_publishes_its_envelope() {
        let mut harness = Harness::attesters();
        harness.proposal();
        harness.propose();
        let produce = harness.sent();
        assert!(
            produce[0]
                .1
                .starts_with(&format!("/eth/v4/validator/blocks/{SLOT}?randao_reveal=0x7a7a"))
        );
        assert!(produce[0].1.ends_with("&include_payload=true"));

        let (contents, block_root, envelope) = produced(7);
        let block = contents[16..contents.len() - envelope.len()].to_vec();
        let produced = ProducedBlock { payload_included: true, ssz: contents.leak() };
        harness.event(BeaconEvent::ProducedBlock { id: produce[0].0, block: produced });

        let signing = harness.signing();
        assert_eq!(signing.len(), 1, "the envelope waits for its block");
        assert_eq!(signing[0].work, KeyWork::Sign {
            signing_root: signing_root(DOMAIN_BEACON_PROPOSER, &block_root)
        });
        harness.sign(&signing[0], 0xb1);
        let publish = harness.sent();
        assert_eq!(publish[0].1, "/eth/v2/beacon/blocks");
        let signed_at = (4 + XMSS_SIGNATURE_SIZE) as u32;
        let expected =
            [&signed_at.to_le_bytes()[..], &[0xb1; XMSS_SIGNATURE_SIZE], &block].concat();
        assert_eq!(publish[0].2, expected);

        harness.accept(publish[0].0, BeaconRequest::PublishBlock(silver_common::ForkName::Pq));
        let signing = harness.signing();
        let envelope_root = ExecutionPayloadEnvelopeView::hash_tree_root(&envelope);
        assert_eq!(signing[0].work, KeyWork::Sign {
            signing_root: signing_root(DOMAIN_BEACON_BUILDER, &envelope_root)
        });
        harness.sign(&signing[0], 0xe1);
        let envelope_publish = harness.sent();
        assert_eq!(envelope_publish[0].1, "/eth/v1/beacon/execution_payload_envelopes");
        let signed_envelope = &envelope_publish[0].2;
        assert_eq!(&signed_envelope[..4], &signed_at.to_le_bytes());
        assert_eq!(&signed_envelope[4..4 + XMSS_SIGNATURE_SIZE], &[0xe1; XMSS_SIGNATURE_SIZE]);
        assert_eq!(&signed_envelope[4 + XMSS_SIGNATURE_SIZE..], &envelope[..]);
        let outcome = harness.proposer().outcome(SLOT);
        assert_eq!(outcome.stage, ProposalStage::PublishingEnvelope);
        assert_eq!(outcome.block_root, block_root);

        harness.accept(envelope_publish[0].0, BeaconRequest::PublishEnvelope {
            blobs: false,
            fork: silver_common::ForkName::Pq,
        });
        assert_eq!(harness.proposer().outcome(SLOT).stage, ProposalStage::Published);
        assert_eq!(harness.proposer().outcome(SLOT + 1), ProposalOutcome::default());
    }
    #[test]
    fn heze_to_izar_changes_duties_and_wire_signatures() {
        use crate::config::Identity;
        let spec = SpecConfig {
            gloas_fork_epoch: 0,
            heze_fork_epoch: 1,
            pq_fork_epoch: 2,
            ..SpecConfig::mainnet()
        };
        let config = Config {
            telemetry: None,
            spec,
            genesis_validators_root: GVR,
            beacon_node: String::new(),
            signer_tiles: 1,
            proposals: None,
            distributed: None,
            signer: SignerConfig {
                identities: vec![Identity {
                    validator_index: 7,
                    bls_pubkey: [1; 48],
                    xmss_pubkey: PUBKEY_A,
                    vrf_root: [3; 40],
                    keystore: Default::default(),
                }]
                .into(),
                ..Default::default()
            },
        };
        let mut h = Harness {
            duties: Duties::new(&config, vec![]),
            requests: BeaconRequests::new(&config.spec),
            signs: SignRequests::default(),
        };
        for epoch in [1, 2] {
            let slot = epoch * SLOTS_PER_EPOCH;
            h.duties.on_phase(slot, DutyPhase::SlotStart, &mut h.requests, &mut h.signs);
            h.duties.schedule.request_due(slot, &h.duties.validators, &mut h.requests);
            let sent = h.sent();
            if epoch == 1 {
                assert!(sent.iter().all(|(_, path, _)| !path.ends_with("/2")));
                let (_, _, body) = sent
                    .iter()
                    .find(|(_, path, _)| path.ends_with("/validator_pq_registrations"))
                    .unwrap();
                assert_eq!(serde_json::from_slice::<Value>(body).unwrap(), json!({"ids":["7"]}));
            }
            let id = sent
                .iter()
                .find(|(_, path, _)| path.ends_with(&format!("attester/{epoch}")))
                .unwrap()
                .0;
            let pubkey = if epoch == 1 {
                format!("0x{}", hex::encode([1; 48]))
            } else {
                format!("0x0000000000000000{}", hex::encode(PUBKEY_A))
            };
            let answer = json!({"dependent_root":hex32(1),"data":[{"pubkey":pubkey,"validator_index":"7","committee_index":"3","committees_at_slot":"4","committee_length":"1","slot":slot.to_string()}]});
            h.event(BeaconEvent::AttesterDuties { id, duties: AttesterDuties(leaked(answer)) });
            let selection = h.signing();
            if epoch == 1 {
                assert!(matches!(selection.as_slice(), [SignRequest {
                    purpose: SignPurpose::Selection { .. },
                    ..
                }]));
                h.duties.on_signed(&selection[0], &SignAnswer::Bls([2; 96]), &mut h.requests);
                h.duties.schedule.subscriptions_due(slot, &h.duties.aggregates, &mut h.requests);
                assert_eq!(h.sent_json()[0].2[0]["is_aggregator"], true);
            } else {
                assert!(selection.is_empty());
            }
            h.duties.attestations.due(slot);
            h.duties.fetch_due_data(slot, &mut h.requests);
            let id = h.sent()[0].0;
            let data = data_json(slot, epoch);
            h.event(BeaconEvent::AttestationData {
                id,
                data: AttestationData(leaked(json!({"data":data}))),
                selections: None,
            });
            let signing = h.signing();
            assert_eq!(signing.len(), 1);
            assert_eq!(signing[0].pubkey, PUBKEY_A);
            let answer = if epoch == 1 {
                SignAnswer::Bls([4; 96])
            } else {
                SignAnswer::Signature([4; XMSS_SIGNATURE_SIZE])
            };
            h.duties.on_signed(&signing[0], &answer, &mut h.requests);
            let mut count = 0;
            h.requests.drain(|_, request, _, body| {
                count += 1;
                assert_eq!(
                    request.consensus_version(),
                    Some(if epoch == 1 { "heze" } else { "izar" })
                );
                let body: Value = serde_json::from_slice(body).unwrap();
                assert_eq!(body[0]["committee_index"], "3");
                assert_eq!(
                    body[0]["signature"].as_str().unwrap().len(),
                    2 + 2 * if epoch == 1 { 96 } else { XMSS_SIGNATURE_SIZE }
                );
            });
            assert_eq!(count, 1);
            if epoch == 1 {
                h.duties.aggregates.due(slot);
                h.duties.aggregates.fetch(
                    slot,
                    h.duties.attestations.signed_root(slot),
                    &mut h.requests,
                );
                let id = h.sent()[0].0;
                let mut bits = [0; silver_common::ssz_view::COMMITTEE_BITS_SIZE];
                bits[0] = 8;
                let aggregate = json!({"aggregation_bits":"0x03","committee_bits":format!("0x{}",hex::encode(bits)),"data":data,"signature":format!("0x{}",hex::encode([4;96]))});
                h.event(BeaconEvent::Aggregate { id, body: leaked(json!({"data":aggregate})) });
                let signing = h.signing();
                assert!(matches!(signing.as_slice(), [SignRequest {
                    purpose: SignPurpose::Aggregate { .. },
                    ..
                }]));
                h.duties.on_signed(&signing[0], &SignAnswer::Bls([5; 96]), &mut h.requests);
                assert_eq!(h.sent_json()[0].2[0]["message"]["aggregate"], aggregate);
            }
        }
    }
}
