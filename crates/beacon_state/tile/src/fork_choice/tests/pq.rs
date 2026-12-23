use silver_beacon_state_data::{EFFECTIVE_BALANCE_INCREMENT as ETH, PTC_SIZE_IZAR};

use super::*;
use crate::stf::EpochShuffling;

#[test]
fn core_rotation_reweights_latest_messages_and_boost() {
    let mut fc = anchored(4).with_pq_fork_epoch(0);
    let genesis = fc.justified_checkpoint;
    let (mut group, id) = registry(&[32 * ETH, 64 * ETH, 128 * ETH, 256 * ETH]);
    let mut w = group.roll_from(id);
    w.set_slashed(2, true);
    let id = w.commit();
    let validators = group.view(id);
    fc.justified.install(genesis, validators, Some(&[2, 0]));
    for key in [2, 3] {
        fc.on_block(block(1, root(key), root(1), genesis, genesis));
    }
    let target = |key| VoteTarget {
        block_root: root(key),
        target_epoch: 0,
        attestation_slot: 1,
        payload_present: false,
    };
    fc.record_votes(&target(2), &[0], 4);
    fc.record_votes(&target(3), &[1, 2, 3], 4);
    fc.on_tick(2 * SLOTS_PER_EPOCH);
    fc.recompute_head();
    assert_eq!(fc.find_head(), root(2));
    assert_eq!(weight(&fc, root(2)), 32 * ETH);
    assert_eq!(weight(&fc, root(3)), 0);
    assert_eq!(fc.justified.total_weight(), 32 * ETH);
    fc.set_proposer_boost(root(2));
    assert_eq!(fc.proposer_boost_score, 32 * ETH / SLOTS_PER_EPOCH * 40 / 100);

    // A later checkpoint on the same root changes membership. The former
    // orbit vote now counts, even though we received no more attestations.
    let next = cp(1, 1);
    fc.justified.precompute(next, validators, Some(&[2, 1]));
    fc.lift_justified(next);
    fc.justified.install(next, validators, Some(&[2, 1]));
    fc.on_tick(2 * SLOTS_PER_EPOCH + 1);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(2)), 0);
    assert_eq!(weight(&fc, root(3)), 64 * ETH);
    assert_eq!(fc.find_head(), root(3));
    fc.set_proposer_boost(root(3));
    assert_eq!(fc.proposer_boost_score, 64 * ETH / SLOTS_PER_EPOCH * 40 / 100);
}

#[test]
fn weak_head_counts_only_justified_core_equivocators_in_the_head_committee() {
    let mut fc = anchored(4).with_pq_fork_epoch(0);
    let (mut group, id) = registry(&[32 * ETH; 4]);
    let mut w = group.roll_from(id);
    w.set_slashed(2, true);
    let id = w.commit();
    let validators = group.view(id);
    let core = [0, 1, 2];
    fc.justified.install(fc.justified_checkpoint, validators, Some(&core));
    let mut indices = vec![0; 2 * SLOTS_PER_EPOCH as usize];
    indices[..2].copy_from_slice(&[3, 2]);
    let shuffling = EpochShuffling::with_committees_per_slot(&indices, 2);
    let weak = |fc: &ForkChoice| fc.is_head_weak(fc.node(0), &shuffling, &core, validators);
    fc.mark_equivocating(3); // orbit
    fc.mark_equivocating(1); // core, different slot
    assert!(weak(&fc));
    fc.mark_equivocating(2); // slashed core, assigned to the head slot
    assert!(!weak(&fc));
    fc.recompute_head();
    assert_eq!(weight(&fc, root(1)), 0, "equivocators still carry no LMD weight");
    let mut fc = anchored(4).with_pq_fork_epoch(0);
    fc.justified.install(fc.justified_checkpoint, validators, Some(&core));
    vote(&mut fc, 0, root(1), 0);
    assert!(!weak(&fc), "pending core votes count before the weight fold");
}

#[test]
fn pre_fork_targets_expire_but_accepted_messages_survive() {
    let mut fc = anchored(4).with_pq_fork_epoch(1);
    let genesis = fc.justified_checkpoint;
    let (group, id) = registry(&[32 * ETH; 4]);
    install(&mut fc, &group, id);
    let old = VoteTarget {
        block_root: root(1),
        target_epoch: 0,
        attestation_slot: SLOTS_PER_EPOCH - 1,
        payload_present: false,
    };
    let block_vote = BlockVote { target: old, target_root: root(1) };
    fc.on_tick(old.attestation_slot);
    assert_eq!(fc.balance_checkpoint(genesis), genesis);
    assert!(fc.is_consistent_vote(&block_vote));
    fc.record_votes(&VoteTarget { attestation_slot: 0, ..old }, &[0], 4);
    fc.record_or_defer_votes(old, &[1], 4, old.attestation_slot);
    fc.drain_pending_votes(4, SLOTS_PER_EPOCH);
    fc.on_tick(SLOTS_PER_EPOCH);
    assert_eq!(fc.balance_checkpoint(genesis), cp(1, 1));
    assert_eq!(fc.justified_checkpoint, genesis);
    assert!(!fc.is_consistent_vote(&block_vote));
    fc.record_votes(&old, &[2], 4);
    fc.record_or_defer_votes(old, &[3], 4, SLOTS_PER_EPOCH);
    fc.justified.install(cp(1, 1), group.view(id), Some(&[0, 1, 2, 3]));
    fc.recompute_head();
    assert_eq!(weight(&fc, root(1)), 32 * ETH);

    let new = VoteTarget { target_epoch: 1, attestation_slot: SLOTS_PER_EPOCH, ..old };
    fc.record_or_defer_votes(new, &[1], 4, SLOTS_PER_EPOCH);
    fc.drain_pending_votes(4, SLOTS_PER_EPOCH + 1);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(1)), 64 * ETH);
}

#[test]
fn pq_latest_message_is_by_slot_and_requires_a_consistent_payload() {
    let mut fc = anchored(1).with_pq_fork_epoch(0);
    let j = fc.justified_checkpoint;
    let (group, id) = registry(&[32 * ETH]);
    fc.justified.install(j, group.view(id), Some(&[0]));
    fc.on_block(gloas_block(1, root(2), root(1), j, j, PayloadStatus::Full, false));
    fc.on_block(gloas_block(1, root(3), root(1), j, j, PayloadStatus::Full, true));
    fc.on_tick(3);
    let vote = |key, slot, full| BlockVote {
        target: VoteTarget {
            block_root: root(key),
            target_epoch: 0,
            attestation_slot: slot,
            payload_present: full,
        },
        target_root: root(1),
    };
    assert!(!fc.is_consistent_vote(&vote(4, 1, false)), "unknown block");
    assert!(!fc.is_consistent_vote(&vote(2, 2, true)), "unverified payload");
    assert!(!fc.is_consistent_vote(&vote(3, 1, true)), "same-slot payload");
    assert!(!fc.is_consistent_vote(&vote(3, SLOTS_PER_EPOCH, true)), "mismatched epoch");
    for message in [vote(2, 1, false), vote(3, 2, true), vote(2, 2, false), vote(2, 1, false)] {
        assert!(fc.is_consistent_vote(&message));
        fc.record_votes(&message.target, &[0], 1);
    }
    fc.recompute_head();
    assert_eq!(weight(&fc, root(2)), 0);
    assert_eq!(weight(&fc, root(3)), 32 * ETH);
}

#[test]
fn block_votes_wait_for_missing_references_before_replacing_a_latest_message() {
    let mut fc = anchored(3).with_pq_fork_epoch(0);
    let j = fc.justified_checkpoint;
    let (group, id) = registry(&[32 * ETH; 3]);
    fc.justified.install(j, group.view(id), Some(&[0, 1, 2]));
    fc.on_tick(4);
    let vote = |key, slot, full| BlockVote {
        target: VoteTarget {
            block_root: root(key),
            target_epoch: 0,
            attestation_slot: slot,
            payload_present: full,
        },
        target_root: root(1),
    };
    fc.on_block(gloas_block(1, root(2), root(1), j, j, PayloadStatus::Full, true));
    fc.record_pq_block_vote(&vote(2, 1, false), &[0, 1, 2], 3);
    fc.record_pq_block_vote(&vote(3, 2, false), &[0], 3);
    fc.record_pq_block_vote(&vote(3, 3, true), &[1], 3);
    let wrong_target = BlockVote { target_root: root(2), ..vote(3, 2, false) };
    fc.record_pq_block_vote(&wrong_target, &[2], 3);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(2)), 96 * ETH);
    fc.on_block(gloas_block(2, root(3), root(1), j, j, PayloadStatus::Full, false));
    fc.recompute_head();
    assert_eq!(weight(&fc, root(3)), 32 * ETH);
    fc.mark_payload_verified(&root(3));
    fc.recompute_head();
    assert_eq!(weight(&fc, root(2)), 32 * ETH, "the bad FFG target stays rejected");
    assert_eq!(weight(&fc, root(3)), 64 * ETH);
    assert!(fc.awaiting_blocks.is_empty());
    fc.record_pq_block_vote(&vote(4, 3, false), &[2], 3);
    fc.lift_finalized(cp(1, 3));
    assert!(fc.awaiting_blocks.is_empty());
}

fn boosted_child(
    fork_epoch: Epoch,
    slot: Slot,
    yes: usize,
    no: usize,
    negative: (bool, bool),
) -> ForkChoice {
    let mut fc = anchored(0).with_pq_fork_epoch(fork_epoch);
    let j = fc.justified_checkpoint;
    fc.on_tick(slot);
    fc.on_block(gloas_block(slot, root(2), root(1), j, j, PayloadStatus::Full, true));
    for i in 0..yes {
        fc.record_ptc_vote(&root(2), i, true, true);
    }
    for i in yes..yes + no {
        fc.record_ptc_vote(&root(2), i, negative.0, negative.1);
    }
    fc.on_tick(slot + 1);
    fc.on_block(gloas_block(slot + 1, root(3), root(2), j, j, PayloadStatus::Empty, false));
    fc.set_proposer_boost(root(3));
    fc.recompute_head();
    fc
}

#[test]
fn pq_verified_payload_only_needs_a_margin_against_an_empty_child() {
    let mut fc = boosted_child(0, 1, 0, 0, (false, false));
    let parent = fc.find_node_idx(&root(2)).unwrap();
    assert_eq!(fc.payload_resolution(parent), PayloadResolution::Empty);
    fc.proposer_boost_root = [0; 32];
    assert_eq!(fc.payload_resolution(parent), PayloadResolution::Full);
    let j = fc.justified_checkpoint;
    fc.on_block(gloas_block(2, root(4), root(1), j, j, PayloadStatus::Empty, false));
    fc.set_proposer_boost(root(4));
    assert_eq!(fc.payload_resolution(parent), PayloadResolution::Full);
    fc.on_block(gloas_block(2, root(5), root(2), j, j, PayloadStatus::Full, true));
    fc.set_proposer_boost(root(5));
    assert_eq!(fc.payload_resolution(parent), PayloadResolution::Full);
    fc.nodes[parent].payload.verified = false;
    assert_eq!(fc.payload_resolution(parent), PayloadResolution::Empty);
}

#[test]
fn payload_needs_majority_and_strict_margin_on_both_axes() {
    let half = PTC_SIZE_IZAR / 2;
    let boost = PTC_SIZE_IZAR * 40 / 100;
    for negative in [(true, false), (false, true)] {
        for (yes, no, extend) in [
            (half, 0, false),
            (half + 1, half - 1, false),
            (half + 1, half + 1 - boost, false),
            (half + 1, half - boost, true),
            (PTC_SIZE_IZAR, 0, true),
        ] {
            let fc = boosted_child(0, 1, yes, no, negative);
            assert_eq!(fc.ptc_timeliness_votes(&root(2)).len(), PTC_SIZE_IZAR);
            assert_eq!(fc.ptc_data_availability_votes(&root(2)).len(), PTC_SIZE_IZAR);
            assert_eq!(
                fc.find_head(),
                if extend { root(2) } else { root(3) },
                "{yes} for, {no} against, negative = {negative:?}"
            );
        }
    }
}

#[test]
fn payload_margin_uses_the_original_committee_at_upgrade() {
    let yes = PTC_SIZE / 2 + 1;
    let no = yes - PTC_SIZE_IZAR * 40 / 100 - 1;
    let pre = boosted_child(1, 1, yes, no, (false, false));
    assert_eq!(pre.find_head(), root(2), "before PQ a majority suffices");
    let at_fork = boosted_child(1, SLOTS_PER_EPOCH - 1, yes, no, (false, false));
    assert_eq!(at_fork.ptc_timeliness_votes(&root(2)).len(), PTC_SIZE);
    assert_eq!(at_fork.ptc_timeliness_votes(&root(3)).len(), PTC_SIZE_IZAR);
    assert_eq!(at_fork.find_head(), root(3));
}

#[test]
fn pq_ptc_masks_are_bounded_and_missing_votes_are_neutral() {
    let mut fc = anchored(0).with_pq_fork_epoch(0);
    let j = fc.justified_checkpoint;
    fc.on_block(gloas_block(1, root(2), root(1), j, j, PayloadStatus::Full, true));
    let idx = fc.find_node_idx(&root(2)).unwrap();
    fc.record_ptc_vote(&root(2), PTC_SIZE_IZAR, true, true);
    assert_eq!(fc.node(idx).ptc.present_count(), 0);
    let mut positions = [0; PTC_MASK_WORDS];
    positions[0] = (1 << (PTC_SIZE_IZAR / 2)) - 1;
    fc.record_ptc_votes(&root(2), &positions, false, true);
    assert!(fc.should_build_on_full(idx, 2));
    fc.record_ptc_vote(&root(2), PTC_SIZE_IZAR / 2, false, true);
    assert!(!fc.should_build_on_full(idx, 2));
    fc.record_ptc_votes(&root(2), &[u64::MAX; PTC_MASK_WORDS], true, false);
    assert_eq!(fc.node(idx).ptc.present_count(), PTC_SIZE_IZAR);
    assert_eq!(fc.node(idx).ptc.untimely_count(), 0);
    assert_eq!(fc.node(idx).ptc.unavailable_count(), PTC_SIZE_IZAR);
    assert!(!fc.should_build_on_full(idx, 2));
    assert!(fc.should_build_on_full(idx, 3));
}
