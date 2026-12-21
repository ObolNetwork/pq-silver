use silver_beacon_state_data::{
    BUILDER_INDEX_SELF_BUILD, DOMAIN_BEACON_BUILDER,
    bls::{DOMAIN_BEACON_PROPOSER, DOMAIN_PROPOSER_PREFERENCES},
};
use silver_common::{
    ForkName,
    body_offsets::BodyFork,
    ssz_hash::{hash_beacon_block_header_bytes, hash_tree_root_body},
    ssz_hash_gloas::{ExecutionRequestsView, RequestsLayout},
    ssz_hash_pq::ExecutionRequestsPqView,
    ssz_view::{
        BEACON_BLOCK_HEADER_SIZE, BeaconBlockHeaderView, ExecutionPayloadEnvelopeView,
        ExecutionPayloadView, PROPOSER_PREFERENCES_SIZE, ProposerPreferencesView,
    },
    vc_spine::{ProposalOutcome, ProposalStage, SignPurpose},
};

use crate::{
    beacon_link::{BeaconRequests, ProducedBlock, RequestId},
    block_contents::BlockContents,
    config::ProposalConfig,
    duties::{
        schedule::{DutySchedule, Fetch, Reveal},
        validators::Validators,
    },
    signing::{SignRequests, SigningDomains},
};

const BEACON_BLOCK_FIXED: usize = 8 + 8 + 32 + 32 + 4;
const HEADER_BEFORE_BODY_ROOT: usize = BEACON_BLOCK_HEADER_SIZE - 32;

/// The last block produced, with its envelope when the payload is included.
#[derive(Default)]
struct Produced {
    ssz: Vec<u8>,
    payload_included: bool,
}

impl Produced {
    fn replace(&mut self, block: &ProducedBlock<'_>) {
        self.ssz.clear();
        self.ssz.extend_from_slice(block.ssz);
        self.payload_included = block.payload_included;
    }

    fn contents(&self) -> Option<Result<BlockContents<'_>, &'static str>> {
        self.payload_included.then(|| BlockContents::parse(&self.ssz).ok_or("contents misframed"))
    }

    fn block(&self) -> &[u8] {
        match self.contents() {
            Some(contents) => contents.expect("checked when produced").block,
            None => &self.ssz,
        }
    }

    /// The block's header, once the block and any envelope are well-formed.
    fn header(&self, fork: BodyFork) -> Result<[u8; BEACON_BLOCK_HEADER_SIZE], &'static str> {
        if let Some(contents) = self.contents() {
            let envelope = contents?.envelope;
            if !ExecutionPayloadEnvelopeView::check_size(envelope) ||
                !ExecutionPayloadView::check_canonical_gloas(
                    ExecutionPayloadEnvelopeView::payload(envelope),
                )
            {
                return Err("envelope malformed");
            }
            let requests = ExecutionPayloadEnvelopeView::execution_requests(envelope);
            let valid = if fork == BodyFork::Pq {
                ExecutionRequestsPqView::check_canonical(requests)
            } else {
                RequestsLayout::of(requests) ==
                    Some(RequestsLayout::for_fork(fork == BodyFork::Heze)) &&
                    ExecutionRequestsView::check_canonical(requests)
            };
            if !valid {
                return Err("execution requests do not match the proposal fork");
            }
        }
        let block = self.block();
        let fixed = block.get(..BEACON_BLOCK_FIXED).ok_or("block too short")?;
        let body_at = fixed[HEADER_BEFORE_BODY_ROOT..].try_into().map(u32::from_le_bytes);
        if body_at.expect("4 bytes") as usize != BEACON_BLOCK_FIXED {
            return Err("block body offset is not canonical");
        }
        let body = &block[BEACON_BLOCK_FIXED..];
        if !fork.check_canonical(body) {
            return Err("block body malformed");
        }
        let mut header = [0; BEACON_BLOCK_HEADER_SIZE];
        header[..HEADER_BEFORE_BODY_ROOT].copy_from_slice(&fixed[..HEADER_BEFORE_BODY_ROOT]);
        header[HEADER_BEFORE_BODY_ROOT..].copy_from_slice(&hash_tree_root_body(body, fork));
        Ok(header)
    }
}

struct BlockSigning {
    key: usize,
    block_root: [u8; 32],
}

/// The slot's proposal. The envelope is signed once its block is accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proposal {
    /// No duty known at the slot.
    Idle,
    /// Produced once its RANDAO reveal is known.
    Due,
    Producing(RequestId),
    SigningBlock {
        key: usize,
    },
    PublishingBlock {
        id: RequestId,
        key: usize,
    },
    SigningEnvelope,
    PublishingEnvelope(RequestId),
    /// The block, and its envelope if it came with one.
    Published,
    Missed {
        at: ProposalStage,
    },
}

impl Proposal {
    fn stage(self) -> ProposalStage {
        match self {
            Self::Idle => ProposalStage::None,
            Self::Due => ProposalStage::Due,
            Self::Producing(_) => ProposalStage::Producing,
            Self::SigningBlock { .. } => ProposalStage::SigningBlock,
            Self::PublishingBlock { .. } => ProposalStage::PublishingBlock,
            Self::SigningEnvelope => ProposalStage::SigningEnvelope,
            Self::PublishingEnvelope(_) => ProposalStage::PublishingEnvelope,
            Self::Published => ProposalStage::Published,
            Self::Missed { at } => at,
        }
    }
}

pub struct Proposer {
    pub(super) observations: Option<super::observations::Observations>,
    config: ProposalConfig,
    slot: u64,
    proposal: Proposal,
    validator_index: u64,
    /// Zero until a block is produced.
    block_root: [u8; 32],
    produced: Produced,
    preparation: Fetch,
    /// The gossip identity of a preference is its slot and dependent root.
    sent_preferences: Vec<(u64, [u8; 32])>,
}

impl Proposer {
    pub fn new(config: ProposalConfig) -> Self {
        Self {
            config,
            observations: None,
            slot: 0,
            proposal: Proposal::Idle,
            validator_index: 0,
            block_root: [0; 32],
            produced: Produced::default(),
            preparation: Fetch::Due { from_slot: 0 },
            sent_preferences: Vec::new(),
        }
    }

    pub fn prepare_again(&mut self) {
        self.preparation = Fetch::Due { from_slot: 0 };
    }

    pub fn slot_started(&mut self, slot: u64) {
        if let Some(obs) = &mut self.observations {
            let unfinished = matches!(
                self.proposal,
                Proposal::Due | Proposal::Producing(_) | Proposal::SigningBlock { .. }
            );
            obs.advance(slot, unfinished.then_some(self.slot));
        }
        self.slot = slot;
        self.sent_preferences.retain(|&(at, _)| at > slot);
        self.proposal = Proposal::Idle;
        self.validator_index = 0;
        self.block_root = [0; 32];
    }

    pub fn outcome(&self, slot: u64) -> ProposalOutcome {
        if self.slot != slot {
            return ProposalOutcome::default();
        }
        ProposalOutcome {
            stage: self.proposal.stage(),
            validator_index: self.validator_index,
            block_root: self.block_root,
        }
    }

    pub fn on_prepared(&mut self, id: RequestId) {
        if self.preparation == Fetch::InFlight(id) {
            self.preparation = Fetch::Done;
        }
    }

    pub fn on_prepare_failed(&mut self, id: RequestId, slot: u64) {
        if self.preparation == Fetch::InFlight(id) {
            self.preparation = Fetch::Due { from_slot: slot + 1 };
        }
    }

    pub fn prepare(&mut self, slot: u64, validators: &Validators, requests: &mut BeaconRequests) {
        if let Fetch::Due { from_slot } = self.preparation &&
            from_slot <= slot &&
            validators.any_index_known()
        {
            let id =
                requests.prepare_proposers(&self.config.fee_recipient, validators.known_indices());
            self.preparation = Fetch::InFlight(id);
        }
    }

    pub fn send_preferences(
        &mut self,
        slot: u64,
        schedule: &DutySchedule,
        validators: &Validators,
        domains: &SigningDomains,
        signs: &mut SignRequests,
    ) {
        for (duty, dependent_root) in schedule.proposals() {
            let id = (duty.slot, *dependent_root);
            if duty.slot <= slot ||
                !domains.preferences_allowed(duty.slot) ||
                self.sent_preferences.contains(&id)
            {
                continue;
            }
            self.sent_preferences.push(id);
            let message = self.preferences(duty.slot, duty.validator_index, dependent_root);
            let root = ProposerPreferencesView::hash_tree_root(&message);
            let signing_root = domains.signing_root(DOMAIN_PROPOSER_PREFERENCES, duty.slot, &root);
            let purpose = SignPurpose::ProposerPreferences {
                validator_index: duty.validator_index,
                dependent_root: *dependent_root,
            };
            signs.sign(duty.slot, purpose, validators.pubkey(duty.key), signing_root);
        }
    }

    pub fn publish_preferences(
        &self,
        slot: u64,
        validator_index: u64,
        dependent_root: &[u8; 32],
        signature: &[u8],
        requests: &mut BeaconRequests,
    ) {
        let message = self.preferences(slot, validator_index, dependent_root);
        requests.publish_proposer_preferences(&message, signature);
    }

    fn preferences(
        &self,
        slot: u64,
        validator_index: u64,
        dependent_root: &[u8; 32],
    ) -> [u8; PROPOSER_PREFERENCES_SIZE] {
        let mut message = [0; PROPOSER_PREFERENCES_SIZE];
        message[0..32].copy_from_slice(dependent_root);
        message[32..40].copy_from_slice(&slot.to_le_bytes());
        message[40..48].copy_from_slice(&validator_index.to_le_bytes());
        message[48..68].copy_from_slice(&self.config.fee_recipient);
        message[68..76].copy_from_slice(&self.config.gas_limit.to_le_bytes());
        message
    }

    pub fn propose(&mut self, slot: u64, schedule: &DutySchedule, requests: &mut BeaconRequests) {
        if self.slot != slot || !matches!(self.proposal, Proposal::Idle | Proposal::Due) {
            return;
        }
        let Some(duty) = schedule.proposer_at(slot) else { return };
        self.validator_index = duty.validator_index;
        self.proposal = Proposal::Due;
        match &duty.randao {
            Reveal::Proved(_) | Reveal::Bls(_) => {
                let randao: &[u8] = match &duty.randao {
                    Reveal::Proved(proof) => proof,
                    Reveal::Bls(sig) => sig,
                    _ => unreachable!(),
                };
                if let Some(obs) = &mut self.observations {
                    obs.attempted(slot);
                }
                let id = requests.produce_block(slot, randao, &self.config.graffiti);
                self.proposal = Proposal::Producing(id);
            }
            Reveal::Refused => self.missed("RANDAO reveal refused"),
            Reveal::Unasked | Reveal::Asked => {}
        }
    }

    pub fn on_block(
        &mut self,
        id: RequestId,
        block: &ProducedBlock<'_>,
        schedule: &DutySchedule,
        validators: &Validators,
        domains: &SigningDomains,
        signs: &mut SignRequests,
    ) {
        if self.proposal != Proposal::Producing(id) {
            return;
        }
        self.produced.replace(block);
        match self.sign_block(schedule, validators, domains, signs) {
            Ok(BlockSigning { key, block_root }) => {
                self.block_root = block_root;
                self.proposal = Proposal::SigningBlock { key };
            }
            Err(reason) => self.missed(reason),
        }
    }

    fn sign_block(
        &self,
        schedule: &DutySchedule,
        validators: &Validators,
        domains: &SigningDomains,
        signs: &mut SignRequests,
    ) -> Result<BlockSigning, &'static str> {
        let slot = self.slot;
        let duty = schedule.proposer_at(slot).ok_or("duty gone before signing")?;
        let fork = match domains.spec.fork_at_slot(slot) {
            ForkName::Pq => BodyFork::Pq,
            ForkName::Heze => BodyFork::Heze,
            ForkName::Gloas => BodyFork::Gloas,
            _ => return Err("unsupported proposal fork"),
        };
        let header = self.produced.header(fork)?;
        if BeaconBlockHeaderView::slot(&header) != slot ||
            BeaconBlockHeaderView::proposer_index(&header) != duty.validator_index
        {
            return Err("block for another slot or proposer");
        }
        let block_root = hash_beacon_block_header_bytes(&header);
        if let Some(contents) = self.produced.contents() {
            let envelope = contents?.envelope;
            if ExecutionPayloadView::slot_number(ExecutionPayloadEnvelopeView::payload(envelope)) !=
                slot ||
                ExecutionPayloadEnvelopeView::beacon_block_root(envelope) != &block_root ||
                ExecutionPayloadEnvelopeView::builder_index(envelope) != BUILDER_INDEX_SELF_BUILD
            {
                return Err("envelope for another block");
            }
        }
        let signing_root = domains.signing_root(DOMAIN_BEACON_PROPOSER, slot, &block_root);
        signs.sign(slot, SignPurpose::Block, validators.pubkey(duty.key), signing_root);
        Ok(BlockSigning { key: duty.key, block_root })
    }

    pub fn on_produce_failed(&mut self, id: RequestId) {
        if self.proposal == Proposal::Producing(id) {
            self.missed("no block produced");
        }
    }

    pub fn on_block_signed(
        &mut self,
        slot: u64,
        signature: Option<&[u8]>,
        requests: &mut BeaconRequests,
    ) {
        let Proposal::SigningBlock { key } = self.proposal else { return };
        if self.slot != slot {
            return;
        }
        match signature {
            Some(signature) => {
                if let Some(obs) = &mut self.observations {
                    obs.signed(slot, self.block_root);
                }
                let id = requests.publish_block(slot, self.produced.block(), signature);
                self.proposal = Proposal::PublishingBlock { id, key };
            }
            None => self.missed("block not signed"),
        }
    }

    pub fn on_block_answered(
        &mut self,
        id: RequestId,
        accepted: bool,
        validators: &Validators,
        domains: &SigningDomains,
        signs: &mut SignRequests,
    ) {
        let Proposal::PublishingBlock { id: sent, key } = self.proposal else { return };
        if sent != id {
            return;
        }
        if !accepted {
            return self.missed("block not published");
        }
        silver_log::info!(slot = self.slot, "block published");
        let signing = self.sign_envelope(key, validators, domains, signs);
        self.proposal = if signing { Proposal::SigningEnvelope } else { Proposal::Published };
    }

    /// False when the block came without its envelope, or it cannot be signed.
    fn sign_envelope(
        &self,
        key: usize,
        validators: &Validators,
        domains: &SigningDomains,
        signs: &mut SignRequests,
    ) -> bool {
        let Some(contents) = self.produced.contents() else { return false };
        let envelope = contents.expect("checked when produced").envelope;
        let root = if domains.spec.is_pq_at_slot(self.slot) {
            ExecutionPayloadEnvelopeView::hash_tree_root_pq(envelope)
        } else {
            ExecutionPayloadEnvelopeView::hash_tree_root(envelope)
        };
        let signing_root = domains.signing_root(DOMAIN_BEACON_BUILDER, self.slot, &root);
        signs.sign(self.slot, SignPurpose::Envelope, validators.pubkey(key), signing_root);
        true
    }

    pub fn on_envelope_signed(
        &mut self,
        slot: u64,
        signature: Option<&[u8]>,
        requests: &mut BeaconRequests,
    ) {
        if self.slot != slot || self.proposal != Proposal::SigningEnvelope {
            return;
        }
        let Some(signature) = signature else {
            silver_log::warn!(slot, "envelope not signed");
            return self.envelope_missed();
        };
        let contents = self.produced.contents().expect("signed with its envelope");
        let id =
            requests.publish_envelope(slot, &contents.expect("checked when produced"), signature);
        self.proposal = Proposal::PublishingEnvelope(id);
    }

    pub fn on_envelope_answered(&mut self, id: RequestId, accepted: bool) {
        if self.proposal != Proposal::PublishingEnvelope(id) {
            return;
        }
        match accepted {
            true => {
                silver_log::info!(slot = self.slot, "envelope published");
                self.proposal = Proposal::Published;
            }
            false => {
                silver_log::warn!(slot = self.slot, "envelope not published");
                self.envelope_missed();
            }
        }
    }

    /// Its block stays published.
    fn envelope_missed(&mut self) {
        self.proposal = Proposal::Missed { at: self.proposal.stage() };
    }

    fn missed(&mut self, reason: &'static str) {
        if let Some(obs) = &mut self.observations {
            match self.proposal {
                Proposal::Due | Proposal::SigningBlock { .. } => {
                    obs.failed(self.slot, silver_application_boundary::Disposition::SigningFailed)
                }
                Proposal::Producing(_) => obs.failed(
                    self.slot,
                    silver_application_boundary::Disposition::ConstructionFailed,
                ),
                _ => {}
            }
        }
        silver_log::warn!(slot = self.slot, reason, "proposal missed");
        self.proposal = Proposal::Missed { at: self.proposal.stage() };
    }
}

#[cfg(test)]
mod tests {
    use silver_chain_spec::SpecConfig;
    use silver_common::{
        SLOTS_PER_EPOCH, block_root,
        ssz_hash_gloas::{EMPTY_EXECUTION_REQUESTS, EMPTY_EXECUTION_REQUESTS_HEZE},
        ssz_view::SIGNED_BLS_FIXED,
        test_util::{SynthBid, SynthBlock, empty_signed_envelope},
    };

    use super::*;

    #[test]
    fn bls_block_and_envelope_use_the_duty_fork_and_short_signature_offset() {
        let spec = SpecConfig {
            gloas_fork_epoch: 0,
            heze_fork_epoch: 1,
            pq_fork_epoch: 2,
            ..SpecConfig::mainnet()
        };
        let mut requests = BeaconRequests::new(&spec);
        for (slot, fork, block) in [
            (1, BodyFork::Gloas, SynthBlock::gloas(1, SynthBid::new(&[]))),
            (
                SLOTS_PER_EPOCH,
                BodyFork::Heze,
                SynthBlock::heze(SLOTS_PER_EPOCH, SynthBid::new(&[])),
            ),
        ] {
            let root = block_root(block.bytes(), fork);
            let block = &block.bytes()[SIGNED_BLS_FIXED..];
            let mut envelope = empty_signed_envelope(slot, root);
            if fork == BodyFork::Heze {
                envelope.truncate(envelope.len() - EMPTY_EXECUTION_REQUESTS.len());
                envelope.extend(EMPTY_EXECUTION_REQUESTS_HEZE);
            }
            let envelope = &envelope[SIGNED_BLS_FIXED..];
            let end = 16 + block.len() + envelope.len();
            let mut ssz = Vec::new();
            for offset in [16, 16 + block.len(), end, end] {
                ssz.extend((offset as u32).to_le_bytes());
            }
            ssz.extend(block);
            ssz.extend(envelope);
            let produced = Produced { ssz, payload_included: true };
            assert_eq!(hash_beacon_block_header_bytes(&produced.header(fork).unwrap()), root);
            requests.publish_block(slot, block, &[4; 96]);
            requests.publish_envelope(slot, &produced.contents().unwrap().unwrap(), &[5; 96]);
            let mut sent = 0;
            requests.drain(|_, request, _, bytes| {
                assert_eq!(request.consensus_version(), Some(spec.fork_at_slot(slot).name()));
                assert_eq!(bytes[..4], (SIGNED_BLS_FIXED as u32).to_le_bytes());
                assert_eq!(&bytes[SIGNED_BLS_FIXED..], if sent == 0 { block } else { envelope });
                sent += 1;
            });
            assert_eq!(sent, 2);
        }
    }
}
