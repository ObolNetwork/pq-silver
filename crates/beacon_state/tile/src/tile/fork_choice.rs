use std::mem;

use flux::spine::SpineProducers;
use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, BodyFork, BodyOffsets, Checkpoint, SLOTS_PER_EPOCH, Slot, StateId, StateReadView,
    bls::{self, CheckedSignature},
};
use silver_common::{
    BeaconStateEvent, PayloadValidationStatus, hex32,
    ssz_view::{
        AttesterSlashingPqView, AttesterSlashingView, IndexedAttestationPqView,
        PAYLOAD_ATTESTATION_DATA_SIZE, PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE,
        PAYLOAD_ATTESTATION_SIZE, PayloadAttestationDataView as PayloadAttestationData,
        PayloadAttestationMessagePqView,
        PayloadAttestationMessageView as PayloadAttestationMessage,
        PayloadAttestationView as PayloadAttestation, SignedBeaconBlockView,
    },
};
use silver_ssz::ssz_view::PAYLOAD_ATTESTATION_MESSAGE_SIZE;

use super::{
    BeaconStateTile, MAXIMUM_GOSSIP_CLOCK_DISPARITY, Producers, fork_data_roots::ForkDataRoots,
    shuffling_cache::ShufflingRequest,
};
use crate::{
    fork_choice::PTC_MASK_WORDS,
    stf,
    tile::{
        Feedback,
        gossip::{PreparedPqPtc, PreparedPtc, PtcVote},
    },
};

impl BeaconStateTile {
    /// The checkpoint root may predate its epoch if the boundary slot was
    /// empty. Reuse the epoch-start cache, leaving the block state intact.
    fn checkpoint_state_id(&mut self, cp: Checkpoint) -> StateId {
        // Justified is lifted only to resident roots. During bootstrap the
        // anchor may not yet be wired into fork choice.
        let Some(idx) = self.fork_choice.find_node_idx(&cp.root) else {
            return self.last_applied;
        };
        let sid = self.fork_choice.node(idx).state_id;
        if self.spec.is_pq_at(cp.epoch) {
            self.epoch_start_state(sid, cp.epoch * SLOTS_PER_EPOCH)
        } else {
            sid
        }
    }

    fn slashing_state(&mut self, pq: bool) -> StateId {
        let mut checkpoint = self.fork_choice.justified_checkpoint;
        if pq {
            checkpoint.epoch = checkpoint.epoch.max(self.spec.pq_fork_epoch);
        }
        self.checkpoint_state_id(checkpoint)
    }

    #[cfg(feature = "ef_tests")]
    pub fn apply_attester_slashing(&mut self, data: &[u8]) {
        self.on_attester_slashing(data, None);
        self.recompute_head(|_| {});
    }

    pub(super) fn on_attester_slashing(&mut self, data: &[u8], verified: Option<StateId>) {
        let pq = verified.map_or_else(
            || self.spec.is_pq_at(self.fork_choice.current_epoch()),
            |id| self.state.read_view(id).is_pq(),
        );
        let id = self.slashing_state(pq);
        let justified = self.state.read_view(id);
        let verified = verified.map(|id| self.state.read_view(id));
        let sides = if pq {
            if !AttesterSlashingPqView::check_canonical(data) {
                return;
            }
            let a = AttesterSlashingPqView::attestation_1(data);
            let b = AttesterSlashingPqView::attestation_2(data);
            if verified.is_none() &&
                (!stf::is_slashable_attestation_data(
                    IndexedAttestationPqView::data(a).as_bytes(),
                    IndexedAttestationPqView::data(b).as_bytes(),
                ) || [a, b].into_iter().any(|side| {
                    stf::verify_indexed_attestation_pq(
                        justified.imm,
                        &justified.epoch,
                        &justified.validators,
                        side,
                    )
                    .is_err()
                }))
            {
                return;
            }
            [a, b].map(|side| {
                (
                    IndexedAttestationPqView::data(side).target_epoch(),
                    IndexedAttestationPqView::attesting_indices(side),
                )
            })
        } else {
            if !AttesterSlashingView::check_size(data) ||
                (verified.is_none() &&
                    !stf::validate_attester_slashing(
                        &justified,
                        data,
                        None,
                        &mut self.sig_batch,
                    ))
            {
                return;
            }
            [
                (
                    AttesterSlashingView::att1_target_epoch(data),
                    AttesterSlashingView::att1_attesting_indices(data),
                ),
                (
                    AttesterSlashingView::att2_target_epoch(data),
                    AttesterSlashingView::att2_attesting_indices(data),
                ),
            ]
        };
        let indices =
            |side: usize| sides[side].1.as_chunks::<8>().0.iter().copied().map(u64::from_le_bytes);
        // Reuse a verified proof only if both domains and all signing keys match,
        // including signers outside the intersection.
        if let Some(view) = verified {
            for (side, (epoch, _)) in sides.into_iter().enumerate() {
                if view.epoch.fork_version_at(epoch) != justified.epoch.fork_version_at(epoch) ||
                    indices(side).any(|vi| {
                        let vi = vi as usize;
                        vi >= justified.validators.count() ||
                            view.validators.pubkey(vi) != justified.validators.pubkey(vi)
                    })
                {
                    return;
                }
            }
        }
        stf::for_each_sorted_intersection(indices(0), indices(1), |vi| {
            self.fork_choice.mark_equivocating(vi);
            false
        });
    }

    fn checkpoint_core<'a>(&self, cp: Checkpoint, view: &StateReadView<'a>) -> Option<&'a [u32]> {
        self.spec.is_pq_at(cp.epoch).then(|| {
            view.epoch
                .pq_tail()
                .get(cp.epoch)
                .expect("checkpoint state's attesting set")
                .core
                .as_slice()
        })
    }

    /// The fork-choice vectors supply an Attestation, while PQ gossip only
    /// carries SingleAttestation. Verify the signers at the target checkpoint.
    #[cfg(feature = "ef_tests")]
    pub(super) fn ef_apply_pq_attestation(&mut self, att: &[u8]) -> bool {
        use silver_common::ssz_view::AttestationPqView;

        if !AttestationPqView::check_canonical(att) {
            return false;
        }
        let data = AttestationPqView::data(att);
        let current = self.fork_choice.current_epoch();
        let cp = Checkpoint { epoch: data.target_epoch(), root: *data.target_root() };
        let vote = stf::BlockVote {
            target: stf::VoteTarget {
                block_root: *data.beacon_block_root(),
                target_epoch: cp.epoch,
                attestation_slot: data.slot(),
                payload_present: data.index() == 1,
            },
            target_root: cp.root,
        };
        if data.index() > 1 ||
            !(current.saturating_sub(1)..=current).contains(&cp.epoch) ||
            !self.fork_choice.is_consistent_vote(&vote)
        {
            return false;
        }
        let sid = self.checkpoint_state_id(cp);
        let view = self.state.read_view(sid);
        let Some(shuffling) = self.shuffling_cache.for_block(&view, cp.epoch) else {
            return false;
        };
        let indices = &mut self.stf_scratch.active;
        if stf::verify_attestation_pq(&view, &shuffling, att, indices).is_err() {
            return false;
        }
        self.fork_choice.record_or_defer_votes(
            vote.target,
            indices,
            view.validators.count(),
            self.ticker.current_slot(),
        );
        true
    }

    #[timed]
    pub(super) fn refresh_justified_balances(&mut self) {
        let jc = self.fork_choice.balance_checkpoint(self.fork_choice.justified_checkpoint);
        if !self.fork_choice.justified.stale(jc) {
            return;
        }

        let sid = self.checkpoint_state_id(jc);
        let view = self.state.read_view(sid);
        let core = self.checkpoint_core(jc, &view);
        self.fork_choice.justified.install(jc, view.validators, core);
    }

    /// `false` when none is pending.
    pub(super) fn justified_balances_step(&mut self) -> bool {
        if !mem::take(&mut self.justified_balances_pending) {
            return false;
        }
        self.precompute_justified_balances();
        true
    }

    /// The checkpoint the head's epoch would justify is fixed by the head's
    /// first block; build its balance snapshot now, off the block frame.
    #[timed]
    pub(super) fn precompute_justified_balances(&mut self) {
        let epoch = self.last_applied_block_slot() / SLOTS_PER_EPOCH;
        let Some(idx) = self.fork_choice.find_node_idx(&self.head_block_root()) else {
            return;
        };
        let Some(root) = self.fork_choice.checkpoint_block_of(idx, epoch * SLOTS_PER_EPOCH) else {
            return;
        };
        let cp = self.fork_choice.balance_checkpoint(Checkpoint { epoch, root });
        if !self.fork_choice.justified.wants_candidate(cp) {
            return;
        }
        self.precompute_checkpoint_balances(cp);
    }

    pub(super) fn precompute_checkpoint_balances(&mut self, cp: Checkpoint) {
        let sid = self.checkpoint_state_id(cp);
        let view = self.state.read_view(sid);
        let core = self.checkpoint_core(cp, &view);
        self.fork_choice.justified.precompute(cp, view.validators, core);
    }

    /// Spec `should_apply_proposer_boost`. Only a previous-slot parent
    /// with another PTC-timely proposal can require the weak-head test.
    fn refresh_pq_boost(&mut self) {
        let fc = &self.fork_choice;
        let root = fc.proposer_boost_root;
        if root == [0; 32] || !self.spec.is_pq_at(fc.current_epoch()) {
            return;
        }
        let Some(child) = fc.find_node_idx(&root) else {
            return;
        };
        // The same import may have lifted justification, changing the score.
        self.fork_choice.set_proposer_boost(root);
        let fc = &self.fork_choice;
        let Some(parent) = fc.parent(child) else {
            return;
        };
        if parent.slot + 1 != fc.node(child).slot {
            return;
        }
        let proposer = |id| self.slot_state_at(id).latest_block_header.proposer_index;
        if !fc.nodes.iter().any(|n| {
            n.slot == parent.slot &&
                n.ptc_timely &&
                n.block_root != parent.block_root &&
                proposer(n.state_id) == proposer(parent.state_id)
        }) {
            return;
        }

        let cp = fc.balance_checkpoint(fc.justified_checkpoint);
        let sid = self.checkpoint_state_id(cp);
        let view = self.state.read_view(sid);
        let core = self.checkpoint_core(cp, &view).expect("PQ checkpoint");
        let fc = &self.fork_choice;
        let parent = fc.parent(child).expect("boosted block's parent");
        let head = self.state.read_view(parent.state_id);
        let request = ShufflingRequest::new(&head, parent.slot / SLOTS_PER_EPOCH)
            .expect("parent slot shuffling is in its own state");
        let shuffling = self.shuffling_cache.get(request);
        if fc.is_head_weak(parent, &shuffling, core, view.validators) {
            // The proposer root still decides payload ties.
            self.fork_choice.proposer_boost_score = 0;
        }
    }

    #[timed]
    pub(super) fn recompute_head(&mut self, emit: impl FnMut(BeaconStateEvent)) {
        self.fork_choice.on_tick(self.ticker.current_slot());
        // Lift first: an epoch-boundary block's post-state may advance the
        // justified checkpoint, and `lift_checkpoints` reads the head post-state
        // (`last_applied`). Lifting before the refresh lets
        // `refresh_justified_balances` rebuild the snapshot for the *new*
        // checkpoint and fold weight against the new balances in this same pass.
        self.lift_checkpoints();
        self.refresh_justified_balances();
        self.refresh_pq_boost();
        self.fork_choice.recompute_head();
        self.follow_head(emit);
        self.shuffling_cache.protect_head(&self.state.read_view(self.last_applied));
    }

    /// A block that lost fork choice, or a reorg by weight alone, leaves
    /// `last_applied` off the head; move it to the head's state, advanced as
    /// far as `last_applied` was.
    fn follow_head(&mut self, emit: impl FnMut(BeaconStateEvent)) {
        let head = self.canonical_state_id();
        let head_slot = self.slot_state_at(head).slot;
        if self.slot_state_at(head).latest_block_root == self.head_block_root() {
            return;
        }
        self.last_applied = self.state_at(head, head_slot.max(self.head_state_slot()));
        self.publish_head_state(emit);
    }

    pub(super) fn try_detect_reorg(&mut self, producers: &mut Producers) {
        let head = self.fork_choice.find_head();
        if head == self.last_seen_head_root {
            return;
        }

        if let Some(lca_slot) = self.fork_choice.lca_slot(self.last_seen_head_root, head) {
            crate::BeaconStateCounters::Reorgs.inc();
            silver_log::info!(
                from = hex32(&self.last_seen_head_root),
                to = hex32(&head),
                lca_slot,
                "fork-choice reorg"
            );
            producers.produce(BeaconStateEvent::Reorg { lca_slot });
        }

        self.last_seen_head_root = head;
    }

    /// Monotonically lift fork-choice justified/finalized from the head post-
    /// state, but only to roots present in our node list — during sync the
    /// post-state often names checkpoints from blocks we never imported.
    pub(super) fn lift_checkpoints(&mut self) {
        let (j, f) = self.head_checkpoints();
        self.fork_choice.update_checkpoints(j, f);
    }

    /// Slot-start hook: fold the previous slot's deferred votes, then advance
    /// the store time and refold the head.
    #[timed]
    pub(super) fn fork_choice_tick(&mut self, emit: impl FnMut(BeaconStateEvent)) {
        let n = self.head_validator_count();
        self.fork_choice.drain_pending_votes(n, self.ticker.current_slot());
        self.recompute_head(emit);
    }

    /// Index bundle of fork-choice's canonical tip. For gossip-object
    /// validation per spec ("the head state").
    pub(super) fn canonical_state_id(&self) -> StateId {
        let head_root = self.fork_choice.find_head();
        let idx = self
            .fork_choice
            .find_node_idx(&head_root)
            .expect("find_head returns a node-resident root");
        self.fork_choice.node(idx).state_id
    }

    /// EL payload verdict, from either newPayload or an FCU response.
    pub(super) fn on_payload_verdict(
        &mut self,
        block_root: &B256,
        latest_valid_hash: Option<B256>,
        status: PayloadValidationStatus,
        emit: impl FnMut(BeaconStateEvent),
    ) {
        match status {
            PayloadValidationStatus::Valid => {
                self.fork_choice.on_payload_valid(block_root);
            }
            PayloadValidationStatus::Invalid => {
                self.fork_choice.on_payload_invalid(block_root, latest_valid_hash);
                self.recompute_head(emit);
            }
            // Optimistic: EL still syncing; verdict arrives on a later FCU.
            PayloadValidationStatus::Syncing | PayloadValidationStatus::Accepted => {}
        }
    }

    pub(super) fn prepare_ptc(&mut self, ssz: &[u8]) -> Result<PreparedPtc, Feedback> {
        let Ok(buf) = <&[u8; PAYLOAD_ATTESTATION_MESSAGE_SIZE]>::try_from(ssz) else {
            return Err(Feedback::reject("ptc message size"));
        };
        let data = PayloadAttestationMessage::data(buf);
        if !PayloadAttestationData::check_canonical(data) {
            return Err(Feedback::reject("ptc non-canonical bool"));
        }
        let slot = PayloadAttestationData::slot(data);
        if self.spec.is_pq_at_slot(slot) {
            return Err(Feedback::reject("BLS payload attestation for a PQ slot"));
        }
        let (vote, state_id) =
            self.check_ptc_vote(PayloadAttestationMessage::validator_index(buf), data)?;

        let rv = self.state.read_view(state_id);
        let signing_root = bls::compute_signing_root(
            &stf::hash_payload_attestation_data(data),
            &Self::ptc_domain(&mut self.fork_data_roots, &rv, slot),
        );
        Ok(PreparedPtc {
            pubkey: *rv.validators.pubkey_decompressed(vote.validator as usize),
            vote,
            signing_root,
            signature: *PayloadAttestationMessage::signature(buf),
        })
    }

    pub(super) fn prepare_pq_ptc(&mut self, ssz: &[u8]) -> Result<PreparedPqPtc, Feedback> {
        let message: &[u8; PAYLOAD_ATTESTATION_MESSAGE_PQ_SIZE] =
            ssz.try_into().expect("checked PQ payload attestation size");
        let data = PayloadAttestationMessagePqView::data(message);
        let slot = PayloadAttestationData::slot(data);
        if !self.spec.is_pq_at_slot(slot) {
            return Err(Feedback::reject("XMSS payload attestation before the PQ fork"));
        }
        let (vote, state_id) =
            self.check_ptc_vote(PayloadAttestationMessagePqView::validator_index(message), data)?;

        let rv = self.state.read_view(state_id);
        let Some(pubkey) = rv.validator_xmss_pubkey(vote.validator as usize) else {
            return Err(Feedback::Ignore);
        };
        Ok(PreparedPqPtc {
            message: *message,
            pubkey: *pubkey,
            domain: Self::ptc_domain(&mut self.fork_data_roots, &rv, slot),
            vote,
        })
    }

    pub(super) fn ptc_domain(
        fork_data_roots: &mut ForkDataRoots,
        rv: &StateReadView,
        slot: Slot,
    ) -> B256 {
        let fork_version = rv.epoch.fork_version_at(slot / SLOTS_PER_EPOCH);
        bls::domain_from_fork_data(
            bls::DOMAIN_PTC_ATTESTER,
            &fork_data_roots.root(fork_version, &rv.imm.genesis_validators_root),
        )
    }

    fn check_ptc_vote(
        &mut self,
        validator_index: u64,
        data: &[u8; PAYLOAD_ATTESTATION_DATA_SIZE],
    ) -> Result<(PtcVote, StateId), Feedback> {
        let slot = PayloadAttestationData::slot(data);
        if !self.ticker.is_current_slot_with_disparity(slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY) {
            return Err(self.slot_window_miss(slot));
        }
        self.seen_ptc
            .rotate_to(self.ticker.latest_slot_with_disparity(MAXIMUM_GOSSIP_CLOCK_DISPARITY));
        if self.seen_ptc.contains(slot, validator_index as usize) {
            return Err(Feedback::AlreadySeen);
        }
        self.resolve_ptc_vote(validator_index, data)
    }

    /// The checks spec `on_payload_attestation_message` makes on the vote's
    /// block and committee, without the gossip clock and dedup rules.
    pub(super) fn resolve_ptc_vote(
        &self,
        validator_index: u64,
        data: &[u8; PAYLOAD_ATTESTATION_DATA_SIZE],
    ) -> Result<(PtcVote, StateId), Feedback> {
        let block_root = *PayloadAttestationData::beacon_block_root(data);
        let slot = PayloadAttestationData::slot(data);

        let Some(idx) = self.fork_choice.find_node_idx(&block_root) else {
            if self.pending_blocks.failed_transition(&block_root) {
                return Err(Feedback::reject("ptc block failed validation"));
            }
            return Err(Feedback::Ignore);
        };
        let node = self.fork_choice.node(idx);
        if node.slot != slot {
            return Err(Feedback::Ignore);
        }
        let state_id = node.state_id;

        let rv = self.state.read_view(state_id);
        let state_epoch = rv.slot.slot_number() / SLOTS_PER_EPOCH;
        let Some(ptc) = stf::get_ptc(&rv.epoch, self.spec.gloas_fork_epoch, state_epoch, slot)
        else {
            return Err(Feedback::Ignore);
        };
        let mut ptc_positions = [0u64; PTC_MASK_WORDS];
        for (position, &member) in ptc.iter().enumerate() {
            if member == validator_index {
                ptc_positions[position / 64] |= 1 << (position % 64);
            }
        }
        if ptc_positions.iter().all(|&word| word == 0) {
            return Err(Feedback::reject("ptc validator not in committee"));
        };
        if validator_index as usize >= rv.validators.count() {
            return Err(Feedback::reject("ptc validator out of range"));
        }

        let vote = PtcVote {
            block_root,
            slot,
            validator: validator_index,
            ptc_positions,
            present: PayloadAttestationData::payload_present(data),
            da: PayloadAttestationData::blob_data_available(data),
        };
        Ok((vote, state_id))
    }

    pub(super) fn record_ptc_vote(&mut self, vote: &PtcVote) {
        self.fork_choice.record_ptc_votes(
            &vote.block_root,
            &vote.ptc_positions,
            vote.present,
            vote.da,
        );
        self.seen_ptc.mark(vote.slot, vote.validator as usize);
    }

    /// Spec `on_payload_attestation_message` under PQ counts a vote only in
    /// its own slot, while gossip admits one within the clock disparity. True
    /// when fork choice counted it.
    pub(super) fn record_pq_ptc_vote(&mut self, vote: &PtcVote) -> bool {
        if vote.slot != self.ticker.current_slot() {
            self.seen_ptc.mark(vote.slot, vote.validator as usize);
            return false;
        }
        self.record_ptc_vote(vote);
        true
    }

    pub(super) fn commit_ptc(&mut self, p: &PreparedPtc, signature: &CheckedSignature) {
        self.record_ptc_vote(&p.vote);
        self.payload_attestation_pool.insert(
            &p.vote.block_root,
            p.vote.slot,
            p.vote.present,
            p.vote.da,
            &p.vote.ptc_positions,
            &signature.into_sig(),
        );
    }

    pub(super) fn notify_ptc_from_block(&mut self, block_data: &[u8], body_fork: BodyFork) {
        let body = SignedBeaconBlockView::body(block_data);
        let Some(section) =
            BodyOffsets::new(body, body_fork).ok().and_then(|body| body.payload_attestations())
        else {
            return;
        };

        for pa in section.as_chunks::<PAYLOAD_ATTESTATION_SIZE>().0 {
            let data = PayloadAttestation::data(pa);
            let block_root = *PayloadAttestationData::beacon_block_root(data);
            let present = PayloadAttestationData::payload_present(data);
            let da = PayloadAttestationData::blob_data_available(data);

            let bits = PayloadAttestation::aggregation_bits(pa);
            for i in 0..bits.len() * 8 {
                if bits[i / 8] >> (i % 8) & 1 == 1 {
                    self.fork_choice.record_ptc_vote(&block_root, i, present, da);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use silver_beacon_state_data::{
        EFFECTIVE_BALANCE_INCREMENT as ETH,
        pq_variant::{AttestingSet, IZAR_FORK_VERSION},
    };

    use super::*;
    use crate::{
        fork_choice::BlockImport,
        stf::VoteTarget,
        tile::tests::{anchor_child, make_tile_at_wall_slot, seed_tile},
    };

    #[test]
    fn pq_restart_after_empty_slots_uses_the_anchor_states_epoch() {
        let slot = SLOTS_PER_EPOCH + 1;
        let mut tile = make_tile_at_wall_slot(slot);
        Arc::make_mut(&mut tile.spec).pq_fork_epoch = 0;
        seed_tile(&mut tile, 4, slot);
        let mut fork = tile.state.apply_block_view(tile.last_applied);
        let mut epoch = fork.epoch.roll_fresh();
        epoch.state_mut().fork.current_version = IZAR_FORK_VERSION;
        for i in 0..=2 {
            epoch.pq_tail_mut().set(AttestingSet {
                epoch: i,
                core: (0..=i as u32).collect(),
                ..Default::default()
            });
        }
        fork.epoch_idx = Some(epoch.commit());
        let mut header = fork.view.slot.state().latest_block_header;
        header.slot = SLOTS_PER_EPOCH - 1;
        fork.view.slot.state_mut().latest_block_header = header;
        tile.last_applied = fork.commit();
        tile.seed_anchor(tile.last_applied, header, 4);
        tile.refresh_justified_balances();
        assert_eq!(tile.fork_choice.current_epoch(), 1);
        assert_eq!(tile.fork_choice.justified_checkpoint.epoch, 1);
        assert_eq!(tile.fork_choice.justified.total_weight(), 2 * 32 * ETH);
        assert_eq!(tile.fork_choice.node(0).slot, header.slot);
    }

    #[test]
    fn pq_checkpoint_uses_the_upgraded_view_without_replacing_the_block_state() {
        let mut tile = make_tile_at_wall_slot(SLOTS_PER_EPOCH);
        let spec = Arc::make_mut(&mut tile.spec);
        spec.pq_fork_epoch = 1;
        spec.pq.core_size = 2;
        spec.pq.orbit_size = 1;
        seed_tile(&mut tile, 4, SLOTS_PER_EPOCH - 1);
        let mut fork = tile.state.apply_block_view(tile.last_applied);
        for i in 0..4 {
            fork.view.pq_registrations.validators.register(
                silver_beacon_state_data::ValidatorPqRegistration::own(i, [i as u8 + 1; 80], 32, 0),
            );
        }
        tile.last_applied = fork.commit();
        tile.fork_choice.nodes[0].state_id = tile.last_applied;
        let cp = tile.fork_choice.justified_checkpoint;
        let anchor = tile.fork_choice.node(0).state_id;
        tile.refresh_justified_balances();
        assert_eq!(tile.fork_choice.justified.total_weight(), 4 * 32 * ETH);
        tile.fork_choice.on_tick(SLOTS_PER_EPOCH);
        tile.refresh_justified_balances();
        assert_eq!(tile.fork_choice.justified_checkpoint, cp);
        assert_eq!(tile.fork_choice.node(0).state_id, anchor);
        assert_eq!(tile.slot_state_at(anchor).slot, SLOTS_PER_EPOCH - 1);
        let cached = tile.precomputed_epochs.find(cp.root, 1).unwrap();
        assert_eq!(tile.slot_state_at(cached).slot, SLOTS_PER_EPOCH);
        assert_eq!(tile.fork_choice.justified.total_weight(), 2 * 32 * ETH);
        assert_eq!(tile.checkpoint_state_id(Checkpoint { epoch: 1, ..cp }), cached);
        assert_eq!(tile.slashing_state(false), anchor);
        assert_eq!(tile.slashing_state(true), cached);
    }

    #[test]
    fn pq_early_equivocation_withholds_boost_until_core_votes_arrive() {
        let mut tile = make_tile_at_wall_slot(2);
        Arc::make_mut(&mut tile.spec).pq_fork_epoch = 0;
        seed_tile(&mut tile, 64, 0);
        let mut fork = tile.state.apply_block_view(tile.last_applied);
        let mut epoch = fork.epoch.roll_fresh();
        epoch.state_mut().fork.current_version = IZAR_FORK_VERSION;
        epoch.pq_tail_mut().set(AttestingSet {
            epoch: 0,
            core: vec![0, 1],
            orbit: (2..64).collect(),
            orbit_candidate_count: 62,
        });
        fork.epoch_idx = Some(epoch.commit());
        let id = fork.commit();
        tile.fork_choice.nodes[0].state_id = id;
        let (parent, sibling, child) = ([2; 32], [3; 32], [4; 32]);
        tile.fork_choice.on_block(BlockImport { slot: 1, ..anchor_child(parent, id) });
        tile.fork_choice.on_block(BlockImport {
            slot: 1,
            timely: false,
            ptc_timely: false,
            ..anchor_child(sibling, id)
        });
        tile.fork_choice.on_tick(2);
        tile.fork_choice.on_block(BlockImport {
            slot: 2,
            parent_root: parent,
            ..anchor_child(child, id)
        });
        tile.refresh_justified_balances();
        tile.fork_choice.set_proposer_boost(child);
        tile.refresh_pq_boost();
        tile.fork_choice.recompute_head();
        assert_eq!(tile.fork_choice.find_head(), child, "late sibling");
        let sibling_idx = tile.fork_choice.find_node_idx(&sibling).unwrap();
        tile.fork_choice.nodes[sibling_idx].ptc_timely = true;
        let target = VoteTarget {
            block_root: parent,
            attestation_slot: 1,
            target_epoch: 0,
            payload_present: false,
        };
        tile.fork_choice.record_votes(&target, &[2, 3], 64);
        tile.refresh_pq_boost();
        tile.fork_choice.recompute_head();
        assert_eq!(tile.fork_choice.proposer_boost_root, child);
        assert_eq!(tile.fork_choice.proposer_boost_score, 0);
        assert_eq!(tile.fork_choice.find_head(), sibling, "only orbit votes");
        tile.fork_choice.record_votes(&target, &[0], 64);
        tile.refresh_pq_boost();
        tile.fork_choice.recompute_head();
        assert_eq!(tile.fork_choice.proposer_boost_score, 64 * ETH / SLOTS_PER_EPOCH * 40 / 100);
        assert_eq!(tile.fork_choice.find_head(), child, "strong parent");
    }
}
