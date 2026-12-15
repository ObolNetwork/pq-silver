use silver_beacon_state_data::{
    B256, BeaconState, BodyOffsets, Epoch, EpochView, EpochWriteView, Slot, SpecConfig,
    StateReadView, StateWriterView, ValidatorsView, pq_variant::StateTail,
};
use silver_common::{
    ForkName, NewGossipMsg, compute_subnet_for_attestation,
    ssz_view::{AttestationDataView, AttestationPqView, AttesterSlashingPqView},
};

use super::{BeaconStateTile, Feedback, Producers, attestation_pool::AttestationPool};
use crate::{
    Error, Result,
    stf::{BlockInput, BlockVote, BlockVotes, EpochShuffling, StfScratch, VoteTarget},
};

pub(crate) fn validate_body(body: &BodyOffsets) -> Result<()> {
    if !body.attestations().is_some_and(AttestationPqView::check_list) ||
        !body.attester_slashings().is_some_and(AttesterSlashingPqView::check_list)
    {
        return Err(Error::UnsupportedPqAttestations);
    }
    Ok(())
}

pub(crate) fn process_attestations(
    _cfg: &SpecConfig,
    _view: &mut StateWriterView,
    _epoch: &EpochView,
    input: &BlockInput,
    _parent_slot: Slot,
    _scratch: &mut StfScratch,
    _out: &mut BlockVotes,
) -> Result<u64> {
    debug_assert!(validate_body(&input.body).is_ok());
    Ok(0)
}

pub(crate) fn attesting_indices(
    validators: &ValidatorsView,
    _tail: &StateTail,
    epoch: Epoch,
    out: &mut Vec<u32>,
) {
    validators.active_indices_into(epoch, out);
}

pub(crate) fn proposer_candidates(
    validators: &ValidatorsView,
    _tail: &StateTail,
    epoch: Epoch,
    out: &mut Vec<u32>,
) {
    validators.active_indices_into(epoch, out);
}

pub(crate) fn before_ptc_window(
    _view: &mut StateWriterView,
    _epoch: &mut EpochWriteView,
    _current: Epoch,
) {
}

pub(crate) fn after_ptc_window(
    _view: &mut StateWriterView,
    _epoch: &mut EpochWriteView,
    _current: Epoch,
    _lookahead: &EpochShuffling,
) {
}

pub(crate) fn initialize_tail(_view: &mut StateWriterView, _epoch: &mut EpochWriteView) {}

pub(crate) fn genesis_body_tail() -> &'static [u8] {
    &[]
}

impl AttestationPool {
    pub(super) fn pack_pq(
        &mut self,
        _view: &StateReadView,
        _slot: Slot,
        _parent: B256,
        _full: bool,
        attestations: &mut Vec<u8>,
        tail: &mut Vec<u8>,
    ) {
        attestations.clear();
        tail.clear();
    }
}

pub(crate) fn initialize_genesis(_state: &mut BeaconState, _spec: &SpecConfig) {}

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
        if self.fork_choice.is_consistent_vote(vote) {
            self.fork_choice.record_votes(&vote.target, indices, count);
        }
    }

    pub(super) fn defer_pq_aggregate(
        &mut self,
        aggregate: NewGossipMsg,
        producers: &mut Producers,
    ) {
        self.handle_gossip(aggregate.ssz, aggregate, false, producers);
    }

    pub(super) fn handle_pq_operation(
        &mut self,
        _message: &NewGossipMsg,
        _data: &[u8],
        _producers: &mut Producers,
    ) -> Feedback {
        Feedback::reject("unsupported PQ operation")
    }
}
