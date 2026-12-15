use silver_beacon_state_data::{EpochView, Slot, SpecConfig, StateReadView, StateWriterView};
use silver_common::{
    ForkName, IngestionTime, NewGossipMsg, compute_subnet_for_attestation,
    measurement::{self, Packing},
    ssz_view::AttestationDataView,
};

use super::{BeaconStateTile, Feedback, Producers, attestation_pool::AttestationPool};
use crate::{
    Result,
    stf::{
        BlockAttestations, BlockInput, BlockVote, BlockVotes, EpochShuffling, StfScratch,
        VoteTarget, process_attester_slashings,
    },
};

pub(crate) fn validate_body(input: &BlockInput) -> Result<()> {
    // The same canonical SSZ and signature budgets as block gossip, including
    // when a locally built block skips the signature pass.
    input.body.validate().map_err(|e| input.invalid(e.into()))
}

pub(crate) fn process_attestations(
    cfg: &SpecConfig,
    view: &mut StateWriterView,
    epoch: &EpochView,
    input: &BlockInput,
    parent_slot: Slot,
    scratch: &mut StfScratch,
    out: &mut BlockVotes,
) -> Result<u64> {
    let slashings = input.body.attester_slashings().expect("validated PQ body");
    let attestations = input.body.attestations().expect("validated PQ body");
    let slashing_reward =
        process_attester_slashings(view, *epoch, cfg, slashings, &mut out.slashed)?;
    let votes = BlockAttestations::new(
        &view.slot,
        *epoch,
        input.header.slot,
        Some(parent_slot),
        input.shuffling,
    );
    let attestation_reward =
        votes.process_body(view, attestations, input.proposer_index(), &mut out.votes, scratch)?;
    Ok(slashing_reward + attestation_reward)
}

pub(crate) fn genesis_body_tail() -> &'static [u8] {
    &[]
}

impl AttestationPool {
    pub(super) fn pack_pq(
        &self,
        proposal: super::attestation_pool::PqProposal,
        slashing_signatures: usize,
        attestations: &mut Vec<u8>,
    ) -> Option<Packing> {
        use silver_beacon_state_data::MAX_ATTESTATION_SIGNATURES_PER_BLOCK;

        let started = measurement::orbit().then(IngestionTime::now);
        let budget = MAX_ATTESTATION_SIGNATURES_PER_BLOCK.saturating_sub(slashing_signatures);
        let mut measured = started.map(|started| Packing {
            started,
            cut: started,
            finished: started,
            eligible: None,
            selected: Default::default(),
            slashing: slashing_signatures as u64,
            limit: budget as u64,
        });
        self.pq.pack(proposal, budget, attestations, measured.as_mut());
        if let Some(p) = &mut measured {
            p.finished = IngestionTime::now();
        }
        measured
    }
}

pub(super) fn check_vote(
    _head: &StateReadView,
    shuffling: &EpochShuffling,
    data: AttestationDataView,
    committee_index: usize,
    attester_index: usize,
    subnet: u64,
) -> std::result::Result<(usize, usize), &'static str> {
    let att_slot = data.slot();
    if committee_index >= shuffling.committees_per_slot {
        return Err("attestation committee index out of range");
    }
    if subnet !=
        compute_subnet_for_attestation(
            ForkName::Pq,
            shuffling.committees_per_slot as u64,
            att_slot,
            committee_index as u64,
        )
    {
        return Err("attestation wrong subnet");
    }
    let committee = shuffling.committee(att_slot, committee_index);
    let Some(committee_position) = committee.iter().position(|&v| v == attester_index as u32)
    else {
        return Err("attester not in committee");
    };
    let committee_len = committee.len();

    Ok((committee_position, committee_len))
}

impl BeaconStateTile {
    pub(super) fn record_pq_votes(&mut self, target: VoteTarget, indices: &[u32]) {
        let count = self.head_validator_count();
        self.fork_choice.record_or_defer_votes(target, indices, count, self.ticker.current_slot());
    }

    pub(super) fn record_pq_block_vote(&mut self, vote: &BlockVote, indices: &[u32], count: usize) {
        self.fork_choice.record_pq_block_vote(vote, indices, count);
    }

    pub(super) fn handle_pq_operation(
        &mut self,
        message: &NewGossipMsg,
        data: &[u8],
        _producers: &mut Producers,
    ) -> Feedback {
        match message.topic {
            silver_common::GossipTopic::AttesterSlashing => self.handle_pq_attester_slashing(data),
            _ => Feedback::reject("unsupported PQ operation"),
        }
    }
}
