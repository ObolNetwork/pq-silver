use flux_profiler::timed;
use silver_beacon_state_data::{B256, SLOTS_PER_EPOCH, Slot, ValidatorsView, validator_capacity};

use super::{
    ForkChoice, ForkChoiceNode, PayloadStatus, REORG_HEAD_WEIGHT_THRESHOLD,
    vote_targets::VoteTargets,
};
use crate::stf::{BlockVote, EpochShuffling, VoteTarget};

/// Each vote stores two small ids into `targets`, not the targets themselves.
/// A vote is then 8 bytes, so a scan over all validators reads far less memory.
#[derive(Default)]
pub struct VoteTracker {
    pub(super) votes: Vec<Vote>,
    /// Validator indices whose vote moved since the last `recompute_head`.
    pub(super) dirty: Vec<u32>,
    equivocating: Vec<u64>,
    targets: VoteTargets,
}

impl VoteTracker {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            votes: vec![Vote::default(); capacity],
            dirty: Vec::with_capacity(capacity),
            equivocating: vec![0u64; capacity.div_ceil(64)],
            targets: VoteTargets::default(),
        }
    }

    /// Deposits grow the registry past the boot-time capacity.
    #[inline]
    pub(super) fn ensure_validators(&mut self, count: usize) {
        if count > self.votes.len() {
            self.grow(count);
        }
    }

    #[cold]
    fn grow(&mut self, count: usize) {
        let capacity = validator_capacity(count);
        self.votes.resize(capacity, Vote::default());
        self.equivocating.resize(capacity.div_ceil(64), 0);
        silver_log::info!(capacity, "fork-choice vote tracker grew");
    }

    fn record_votes(
        &mut self,
        target: &VoteTarget,
        validators: &[u32],
        validator_count: usize,
        by_slot: bool,
    ) {
        self.ensure_validators(validator_count);
        if self.targets.needs_compaction() {
            self.compact_targets();
        }
        let id = self.targets.get_or_insert(target);
        for &validator in validators {
            self.record_vote(id, target, validator, validator_count, by_slot);
        }
    }

    fn record_vote(
        &mut self,
        id: u32,
        target: &VoteTarget,
        validator: u32,
        validator_count: usize,
        by_slot: bool,
    ) {
        let validator_idx = validator as usize;
        if validator_idx >= validator_count || self.is_equivocating(validator_idx) {
            return;
        }
        let v = &mut self.votes[validator_idx];
        if v.latest != 0 {
            let latest = self.targets.get(v.latest);
            let newer = if by_slot {
                target.attestation_slot > latest.attestation_slot
            } else {
                target.target_epoch > latest.target_epoch
            };
            if !newer {
                return;
            }
        }
        v.latest = id;
        self.dirty.push(validator);
    }

    fn is_equivocating(&self, idx: usize) -> bool {
        let (w, b) = (idx / 64, idx % 64);
        self.equivocating.get(w).is_some_and(|word| word & (1u64 << b) != 0)
    }

    pub fn mark_equivocating(&mut self, idx: usize) {
        self.ensure_validators(idx + 1);
        let (w, b) = (idx / 64, idx % 64);
        let word = &mut self.equivocating[w];
        if *word & (1u64 << b) != 0 {
            return;
        }
        *word |= 1u64 << b;
        let v = &mut self.votes[idx];
        if v.applied != 0 || v.latest != 0 {
            v.latest = 0;
            self.dirty.push(idx as u32);
        }
    }

    /// Walks every validator's vote. So it runs only at finalization, or when
    /// the target table has doubled, never per block.
    pub(super) fn compact_targets(&mut self) {
        self.targets.compact(self.votes.iter_mut().flat_map(|v| [&mut v.latest, &mut v.applied]));
    }
}

#[derive(Clone, Copy, Default)]
pub struct Vote {
    latest: u32,
    applied: u32,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct WeightDelta {
    pub pending: i64,
    pub empty: i64,
    pub full: i64,
}

impl WeightDelta {
    #[inline]
    pub(super) fn total(&self) -> i64 {
        self.pending + self.empty + self.full
    }
}

#[inline]
pub(super) fn branch_voted_for(
    node: &ForkChoiceNode,
    vote_slot: Slot,
    present: bool,
) -> PayloadStatus {
    if node.payload.is_gloas && node.slot < vote_slot {
        if present { PayloadStatus::Full } else { PayloadStatus::Empty }
    } else {
        PayloadStatus::Pending
    }
}

#[inline]
fn add_vote_weight_changes(d: &mut WeightDelta, branch: PayloadStatus, v: i64) {
    match branch {
        PayloadStatus::Full => d.full += v,
        PayloadStatus::Empty => d.empty += v,
        PayloadStatus::Pending => d.pending += v,
    }
}

impl ForkChoice {
    /// Called only for a boosted child whose previous-slot parent has an
    /// early equivocation. Read the latest messages directly, since the
    /// pending fold can change both the votes and their justified weights.
    pub(crate) fn is_head_weak(
        &self,
        head: &ForkChoiceNode,
        shuffling: &EpochShuffling<'_>,
        core: &[u32],
        validators: ValidatorsView<'_>,
    ) -> bool {
        let threshold = self.justified.committee_fraction(REORG_HEAD_WEIGHT_THRESHOLD);
        let mut weight = 0;
        for &index in core {
            let i = index as usize;
            let supports = if self.vote_tracker.is_equivocating(i) {
                // The spec adds back even a slashed core equivocator, but
                // only if assigned to one of the head slot's committees.
                (0..shuffling.committees_per_slot)
                    .any(|ci| shuffling.committee(head.slot, ci).contains(&index))
            } else {
                !validators.is_slashed(i) &&
                    self.vote_tracker.votes.get(i).is_some_and(|v| {
                        if v.latest == 0 {
                            return false;
                        }
                        let target = self.vote_tracker.targets.get(v.latest);
                        self.get_checkpoint_block(&target.block_root, head.slot) ==
                            Some(head.block_root)
                    })
            };
            if supports {
                weight += validators.effective_balance(i);
                if weight >= threshold {
                    return false;
                }
            }
        }
        weight < threshold
    }

    /// Fold vote/balance movement into `self.weight_deltas` (staged for
    /// `apply_score_changes`). Unapplied balance moves fold first, so a dirty
    /// vote visited afterwards finds its weight already carried and returns.
    #[timed]
    pub(super) fn compute_weight_deltas(&mut self) {
        let Self { vote_tracker, lookup, nodes, justified, weight_deltas: deltas, .. } = self;
        let (applied_balances, balances, unapplied) = justified.pending_weight_update();
        let validator_count = balances.len().max(applied_balances.len());
        vote_tracker.ensure_validators(validator_count);
        let VoteTracker { votes, dirty, targets, .. } = vote_tracker;

        deltas.clear();
        deltas.resize(nodes.len(), WeightDelta::default());

        let resolved = targets.resolve(lookup, nodes);
        let mut apply = |vote: &mut Vote, old_balance: u64, new_balance: u64| {
            if vote.applied == vote.latest && old_balance == new_balance {
                return;
            }
            if let Some((node, branch)) = resolved[vote.applied as usize] {
                add_vote_weight_changes(&mut deltas[node], branch, -(old_balance as i64));
            }
            if let Some((node, branch)) = resolved[vote.latest as usize] {
                add_vote_weight_changes(&mut deltas[node], branch, new_balance as i64);
            }
            // Mark the vote applied even if its block is not in the tree. It then
            // carries no weight until the validator attests again. Lighthouse's
            // proto_array does the same.
            vote.applied = vote.latest;
        };

        // `applied_balances` may be shorter than the current validator set;
        // validators added since then carry no prior weight.
        for &vi in unapplied {
            let vi = vi as usize;
            let applied_balance = applied_balances.get(vi).copied().unwrap_or(0);
            let balance = balances.get(vi).copied().unwrap_or(0);
            apply(&mut votes[vi], applied_balance, balance);
        }
        for &vi in dirty.iter() {
            let vi = vi as usize;
            if let Some(&balance) = balances.get(vi) {
                apply(&mut votes[vi], balance, balance);
            }
        }
    }
}

enum BlockVoteStatus {
    Ready,
    AwaitingBlockOrPayload,
    Invalid,
}

impl ForkChoice {
    /// Spec `validate_on_attestation` for block votes. Preserve the earlier
    /// forks' treatment of a vote for an unknown block.
    fn block_vote_status(&self, vote: &BlockVote, pq: bool) -> BlockVoteStatus {
        let target = &vote.target;
        if pq &&
            (target.target_epoch < self.pq_fork_epoch ||
                target.target_epoch != target.attestation_slot / SLOTS_PER_EPOCH)
        {
            return BlockVoteStatus::Invalid;
        }
        let Some(idx) = self.find_node_idx(&target.block_root) else {
            return if pq {
                BlockVoteStatus::AwaitingBlockOrPayload
            } else {
                BlockVoteStatus::Ready
            };
        };
        let node = &self.nodes[idx];
        if node.slot > target.attestation_slot ||
            (pq && target.payload_present && node.slot == target.attestation_slot) ||
            self.checkpoint_block_of(idx, target.target_epoch * SLOTS_PER_EPOCH) !=
                Some(vote.target_root)
        {
            return BlockVoteStatus::Invalid;
        }
        if pq && target.payload_present && !node.payload.verified {
            return BlockVoteStatus::AwaitingBlockOrPayload;
        }
        BlockVoteStatus::Ready
    }

    pub fn is_consistent_vote(&self, vote: &BlockVote) -> bool {
        matches!(self.block_vote_status(vote, self.pq_active()), BlockVoteStatus::Ready)
    }

    /// A valid block may include votes for a side branch its recipient has
    /// yet to import. Leave the previous message in force until we can check
    /// that branch's ancestry and, for a FULL vote, its payload.
    pub(crate) fn record_pq_block_vote(
        &mut self,
        vote: &BlockVote,
        validators: &[u32],
        validator_count: usize,
    ) {
        let target = &vote.target;
        match self.block_vote_status(vote, true) {
            BlockVoteStatus::Ready => {
                self.vote_tracker.record_votes(target, validators, validator_count, true);
            }
            BlockVoteStatus::AwaitingBlockOrPayload => {
                if target.attestation_slot > self.finalized_checkpoint.epoch * SLOTS_PER_EPOCH {
                    self.awaiting_blocks
                        .entry(target.block_root)
                        .or_default()
                        .push((*vote, validator_count), validators);
                }
            }
            BlockVoteStatus::Invalid => {}
        }
    }

    pub(super) fn retry_block_votes(&mut self, root: &B256) {
        if let Some(batch) = self.awaiting_blocks.remove(root) {
            for ((vote, count), validators) in batch.iter() {
                self.record_pq_block_vote(vote, validators, *count);
            }
        }
    }

    pub fn record_votes(
        &mut self,
        target: &VoteTarget,
        validators: &[u32],
        validator_count: usize,
    ) {
        let pq = self.pq_active();
        if !pq || target.target_epoch >= self.pq_fork_epoch {
            self.vote_tracker.record_votes(target, validators, validator_count, pq);
        }
    }

    pub fn mark_equivocating(&mut self, idx: usize) {
        self.vote_tracker.mark_equivocating(idx);
    }

    /// Spec `on_attestation` folds a vote only once `current_slot >= slot + 1`;
    /// a vote for `current_slot` or later (clock disparity) stays deferred.
    pub fn record_or_defer_votes(
        &mut self,
        target: VoteTarget,
        validators: &[u32],
        validator_count: usize,
        current_slot: Slot,
    ) {
        let pq = current_slot / SLOTS_PER_EPOCH >= self.pq_fork_epoch;
        if pq && target.target_epoch < self.pq_fork_epoch {
            return;
        }
        if target.attestation_slot >= current_slot {
            self.pending_votes.push(target, validators);
        } else {
            self.vote_tracker.record_votes(&target, validators, validator_count, pq);
        }
    }

    pub fn drain_pending_votes(&mut self, validator_count: usize, current_slot: Slot) {
        // The tick drains before advancing store time. Check the incoming
        // slot so votes deferred in the last Heze slot cannot slip through.
        let pq = current_slot / SLOTS_PER_EPOCH >= self.pq_fork_epoch;
        let Self { vote_tracker, pending_votes, .. } = self;
        pending_votes.retain(|target, validators| {
            if pq && target.target_epoch < self.pq_fork_epoch {
                return false;
            }
            if target.attestation_slot >= current_slot {
                return true;
            }
            vote_tracker.record_votes(target, validators, validator_count, pq);
            false
        });
    }
}

#[cfg(test)]
mod tests {
    use super::VoteTracker;
    use crate::{fork_choice::vote_targets::MIN_COMPACT_AT, stf::VoteTarget};

    /// Without finality, `prune` never runs, yet every epoch adds new targets.
    /// The table must still shrink on its own and keep each validator's newest
    /// vote.
    #[test]
    fn targets_stay_bounded_without_finality() {
        const VALIDATORS: u32 = 64;
        let mut tracker = VoteTracker::with_capacity(VALIDATORS as usize);
        let target = |epoch: u64, slot: u64| VoteTarget {
            block_root: [(slot % 251) as u8; 32],
            target_epoch: epoch,
            attestation_slot: slot,
            payload_present: false,
        };
        for epoch in 1..=1000u64 {
            for slot in epoch * 32..epoch * 32 + 32 {
                let validator = (slot % 32) as u32;
                tracker.record_votes(
                    &target(epoch, slot),
                    &[validator, validator + 32],
                    VALIDATORS as usize,
                    false,
                );
            }
        }
        assert!(tracker.targets.len() <= 2 * MIN_COMPACT_AT, "{} targets", tracker.targets.len());
        for (validator, vote) in tracker.votes.iter().enumerate() {
            let epoch = tracker.targets.get(vote.latest).target_epoch;
            assert_eq!(epoch, 1000, "validator {validator} lost its newest vote");
        }
    }

    #[test]
    fn grows_past_boot_capacity() {
        let mut tracker = VoteTracker::with_capacity(4);
        let target = VoteTarget {
            block_root: [1; 32],
            target_epoch: 1,
            attestation_slot: 32,
            payload_present: false,
        };
        tracker.mark_equivocating(200);
        tracker.record_votes(&target, &[4, 199, 200], 201, false);
        assert!(tracker.votes.len() >= 201);
        assert!(tracker.is_equivocating(200), "equivocation past capacity was dropped");
        assert_eq!(tracker.dirty, [4, 199]);
    }
}
