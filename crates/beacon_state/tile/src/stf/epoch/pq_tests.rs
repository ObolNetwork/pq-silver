use silver_beacon_state_data::{
    EpochState, EpochStateFinalized, Fork, ValSeed, Withdrawals,
    pq_variant::{AttestingSet, IZAR_FORK_VERSION},
};

use super::*;
use crate::{
    stf::{
        EpochTransition, StfScratch, compute_exit_epoch_and_update_churn,
        get_builder_payment_quorum_threshold, get_consolidation_churn_limit,
    },
    test_state::TestState,
};

const ETH: u64 = EFFECTIVE_BALANCE_INCREMENT;
const ALL_FLAGS: u8 = 0b111;

fn state(at: Epoch, balances: &[u64]) -> TestState {
    let seeds = balances
        .iter()
        .enumerate()
        .map(|(i, &eth)| ValSeed {
            pubkey: [i as u8; 48],
            withdrawal_credentials: Withdrawals([2; 32]),
            balance: eth * ETH,
            effective_balance: eth * ETH,
            activation_epoch: 0,
            ..Default::default()
        })
        .collect::<Vec<_>>();
    let epoch = EpochStateFinalized::from_state(EpochState {
        fork: Fork { current_version: IZAR_FORK_VERSION, ..Default::default() },
        finalized_checkpoint: Checkpoint { epoch: at, ..Default::default() },
        ..Default::default()
    });
    TestState::new(epoch, &seeds)
}

fn set(epoch: Epoch, core: &[u32], orbit: &[u32], orbit_candidate_count: u64) -> AttestingSet {
    AttestingSet { epoch, core: core.to_vec(), orbit: orbit.to_vec(), orbit_candidate_count }
}

#[test]
fn previous_duties_and_flag_rounding_match_across_sweep_pieces() {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    cfg.heze_fork_epoch = 0;
    cfg.pq_fork_epoch = 0;
    let stakes = [64, 35, 47, 36, 32, 38, 35, 41, 32, 49];
    for split in [false, true] {
        let mut st = state(4, &stakes);
        st.bs.immutable.pq_fork_epoch = 0;
        let (mut view, group, _) = st.view();
        let mut epoch = group.roll_fresh();
        view.slot.state_mut().slot = 5 * SLOTS_PER_EPOCH - 1;
        epoch.pq_tail_mut().set(set(3, &[0, 1], &[2, 3, 4], 8));
        epoch.pq_tail_mut().set(set(4, &[5, 2], &[0, 6, 9], 8));
        epoch.pq_tail_mut().set(set(5, &[5, 2], &[3, 4, 9], 8));
        refresh_attesting_balance(&mut view, &epoch.reader(), 4);
        assert_eq!(view.slot.total_active_stake(4), 409 * ETH);
        assert_eq!(view.slot.total_active_balance(4), 233 * ETH);

        // 1 is a slashed core member. Outside the set, only 7 is still
        // eligible after slashing. 5's flags must not enter any numerator.
        for i in [1, 7, 8] {
            view.validators.set_slashed(i, true);
        }
        view.validators.set_withdrawable_epoch(7, 5);
        view.validators.set_withdrawable_epoch(8, 4);
        for i in [0, 1, 2, 5, 7] {
            view.previous_participation.set(i, ALL_FLAGS);
        }
        view.previous_participation.set(4, TIMELY_TARGET_FLAG);
        for i in 0..stakes.len() {
            view.inactivity.set(i as u32, 20);
        }

        if !split {
            let flags = flag_attesting_increments(&view, &epoch.reader(), 4);
            assert_eq!(flags.total, 214);
            assert_eq!(flags.participating, [111, 143, 111]);
            process_inactivity_updates(&cfg, &mut view, &epoch.reader(), 4);
            process_rewards_and_penalties(&cfg, &mut view, &epoch.reader(), 4);
        }
        st.state_id = view.commit(Some(epoch.commit()), None);
        if split {
            let mut transition = EpochTransition::new(3);
            let mut scratch = StfScratch::new(stakes.len());
            loop {
                let mut fork = st.bs.fork_writer(st.state_id);
                let more = transition.run_piece(&cfg, &mut fork, &mut scratch);
                st.state_id = fork.commit();
                if !more {
                    break;
                }
            }
        }

        // 100073 Gwei per increment. Each orbit flag is floored before
        // multiplying by 8/3. Missing source and target both cost a penalty.
        let deltas =
            [3_295_861, -2_247_995, 6_454_394, -6_158_776, 316_742, 0, 0, -2_633_365, 0, 0];
        let (view, _, _) = st.view();
        if split {
            assert_eq!(view.slot.total_active_balance(5), 202 * ETH);
        }
        for (i, &delta) in deltas.iter().enumerate() {
            assert_eq!(view.balances.get(i), (stakes[i] * ETH).checked_add_signed(delta).unwrap());
        }
        assert_eq!(view.inactivity.iter().collect::<Vec<_>>(), [3, 8, 3, 8, 3, 20, 20, 8, 20, 20]);
    }
}

#[test]
fn empty_orbit_and_pre_pq_full_participation_use_their_own_weights() {
    let cfg = SpecConfig::reference();
    for (version, source_and_head) in [(IZAR_FORK_VERSION, 15), ([0; 4], 14)] {
        let mut st = state(2, &[32; 2]);
        let (mut view, group, _) = st.view();
        let mut epoch = group.roll_fresh();
        epoch.state_mut().fork.current_version = version;
        if version == IZAR_FORK_VERSION {
            epoch.pq_tail_mut().set(set(1, &[1, 0], &[], 0));
        }
        for i in 0..2 {
            view.previous_participation.set(i, ALL_FLAGS);
        }
        process_rewards_and_penalties(&cfg, &mut view, &epoch.reader(), 2);
        let base = 32 * (64 * ETH / (64 * ETH).isqrt());
        let expected = 2 * (base * source_and_head / 64) + base * 26 / 64;
        assert_eq!(view.balances.get(0), 32 * ETH + expected);
    }
}

#[test]
fn missed_source_floors_before_a_late_orbit_vote_earns_target() {
    let mut st = state(2, &[32; 3]);
    let (mut view, group, _) = st.view();
    let mut epoch = group.roll_fresh();
    epoch.pq_tail_mut().set(set(1, &[0], &[1], 2));
    view.balances.set(1, 1);
    view.previous_participation.set(0, ALL_FLAGS);
    view.previous_participation.set(1, TIMELY_TARGET_FLAG);
    process_rewards_and_penalties(&SpecConfig::reference(), &mut view, &epoch.reader(), 2);
    let base = 32 * (64 * ETH / (96 * ETH).isqrt());
    assert_eq!(view.balances.get(1), base * 26 / 64 * 2);
}

#[test]
fn slashed_orbit_member_pays_unscaled_flag_penalties() {
    let mut st = state(2, &[32; 5]);
    let (mut view, group, _) = st.view();
    let mut epoch = group.roll_fresh();
    epoch.pq_tail_mut().set(set(1, &[0], &[1, 2], 4));
    view.validators.set_slashed(1, true);
    view.previous_participation.set(1, ALL_FLAGS);
    process_rewards_and_penalties(&SpecConfig::reference(), &mut view, &epoch.reader(), 2);
    let base = 32 * (64 * ETH / (160 * ETH).isqrt());
    let penalty = base * 15 / 64 + base * 26 / 64;
    assert_eq!(view.balances.get(1), 32 * ETH - penalty);
    assert_eq!(view.balances.get(2), 32 * ETH - 2 * penalty);
}

#[test]
fn orbit_miss_in_a_leak_scales_only_flag_penalties() {
    let cfg = SpecConfig::mainnet();
    let mut st = state(6, &[32; 10]);
    let (mut view, group, _) = st.view();
    let mut epoch = group.roll_fresh();
    epoch.state_mut().finalized_checkpoint.epoch = 0;
    epoch.pq_tail_mut().set(set(5, &[0, 1], &[2, 3, 4], 8));
    view.previous_participation.set(3, ALL_FLAGS);
    view.inactivity.set(2, 4096);
    process_inactivity_updates(&cfg, &mut view, &epoch.reader(), 6);
    process_rewards_and_penalties(&cfg, &mut view, &epoch.reader(), 6);
    assert_eq!(view.inactivity.get(2), 4100);
    let inactivity = 32 * ETH * 4100 / (4 * (1 << 24));
    assert_eq!(view.balances.get(2), 32 * ETH - 2_262_738 - 3_922_082 - inactivity);
    assert_eq!(view.balances.get(3), 32 * ETH, "no rewards in a leak");
    assert_eq!(view.inactivity.get(5), 0, "no previous duty");
}

#[test]
fn both_justification_paths_weigh_each_targets_core_against_the_current_core() {
    let mut st = state(4, &[64, 32, 48, 32, 128]);
    let (mut view, group, _) = st.view();
    let mut epoch = group.roll_fresh();
    epoch.pq_tail_mut().set(set(3, &[4, 0, 1], &[2, 3], 2));
    epoch.pq_tail_mut().set(set(4, &[0, 2, 3], &[1, 4], 2));
    let previous = Checkpoint { epoch: 3, root: [3; 32] };
    let current = Checkpoint { epoch: 4, root: [4; 32] };
    epoch.state_mut().current_justified_checkpoint = previous;
    epoch.state_mut().finalized_checkpoint = Checkpoint::default();
    view.block_roots.set((3 * SLOTS_PER_EPOCH) as u32, previous.root);
    view.block_roots.set((4 * SLOTS_PER_EPOCH) as u32, current.root);
    view.validators.set_slashed(2, true);
    for i in [0, 1] {
        view.previous_participation.set(i, TIMELY_TARGET_FLAG);
    }
    for i in [0, 1, 2, 4] {
        view.current_participation.set(i, TIMELY_TARGET_FLAG);
    }

    // 96 of 144 ETH suffices for the previous target. The current target
    // has just 64 ETH despite both orbit votes and a slashed core vote.
    assert_eq!(justification_target_roots(&view, &epoch.reader(), 4), (Some(previous.root), None));
    assert_eq!(
        unrealized_checkpoints(&view, &epoch.reader(), 4),
        (previous, Checkpoint::default())
    );
    view.current_participation.set(3, TIMELY_TARGET_FLAG);
    assert_eq!(unrealized_checkpoints(&view, &epoch.reader(), 4), (current, previous));
    assert_eq!(epoch.reader().state().justification_bits, 0);
    process_justification_and_finalization(&mut view, &mut epoch, 4);
    assert_eq!(epoch.reader().state().justification_bits, 0b11);
    assert_eq!(epoch.reader().state().current_justified_checkpoint, current);
    assert_eq!(epoch.reader().state().finalized_checkpoint, previous);
}

#[test]
fn empty_attesting_balance_and_core_targets_floor_at_one_increment() {
    let mut st = state(4, &[0, 32]);
    let (mut view, group, _) = st.view();
    let mut epoch = group.roll_fresh();
    epoch.pq_tail_mut().set(set(3, &[0], &[], 0));
    epoch.pq_tail_mut().set(set(4, &[0], &[], 0));
    view.previous_participation.set(0, ALL_FLAGS);
    refresh_attesting_balance(&mut view, &epoch.reader(), 4);
    assert_eq!(view.slot.total_active_balance(4), ETH);
    assert_eq!(view.slot.total_active_stake(4), 32 * ETH);
    assert_eq!(core_balances(&epoch.reader(), &view.validators.reader(), 4, |_| 0), (1, 1));
    process_rewards_and_penalties(&SpecConfig::reference(), &mut view, &epoch.reader(), 4);
    assert_eq!(view.balances.get(0), 0);
    assert_eq!(view.balances.get(1), 32 * ETH);
}

#[test]
fn current_attesters_set_churn_builder_quorum_and_proportional_slashings() {
    let mut cfg = SpecConfig::mainnet();
    cfg.gloas_fork_epoch = 0;
    cfg.min_per_epoch_churn_limit_electra = 0;
    cfg.churn_limit_quotient_gloas = 4;
    cfg.consolidation_churn_limit_quotient = 8;
    let mut st = state(4, &[64, 32, 96, 128]);
    let (mut view, group, _) = st.view();
    let mut epoch = group.roll_fresh();
    epoch.pq_tail_mut().set(set(4, &[0], &[1], 3));
    epoch.pq_tail_mut().set(set(5, &[2], &[3], 3));
    refresh_attesting_balance(&mut view, &epoch.reader(), 4);
    assert_eq!(view.slot.total_active_stake(4), 320 * ETH);
    assert_eq!(get_balance_churn_limit(&cfg, &view.slot, 4), 24 * ETH);
    assert_eq!(get_consolidation_churn_limit(&cfg, &view.slot, 4), 12 * ETH);
    assert_eq!(get_builder_payment_quorum_threshold(&view, 4), 96 * ETH / SLOTS_PER_EPOCH * 6 / 10);
    let exit = compute_exit_epoch_and_update_churn(&cfg, &mut view.slot, 25 * ETH, 4);
    assert_eq!(exit, 4 + 2 + cfg.max_seed_lookahead);
    assert_eq!(view.slot.state().exit_balance_to_consume, 23 * ETH);

    view.validators.set_slashed(2, true);
    view.validators.set_withdrawable_epoch(2, 4 + EPOCHS_PER_SLASHINGS_VECTOR as u64 / 2);
    view.slashings.set(4, 8 * ETH);
    process_slashings(&cfg, &mut view, 4);
    assert_eq!(view.balances.get(2), 72 * ETH);

    // Entry churn uses updated balances before the next attesting set
    // takes over. The all-active stake is reseeded at rotation.
    view.current_participation.set(1, TIMELY_TARGET_FLAG);
    view.balances.set(1, 30 * ETH);
    process_effective_balance_updates(&mut view, &mut Vec::new());
    epoch.set_increments(view.validators.iter_effective_balances());
    refresh_attesting_balance(&mut view, &epoch.reader(), 4);
    assert_eq!(view.slot.total_active_balance(4), 94 * ETH);
    reseed_epoch_balances(&mut view, &epoch.reader(), 5);
    view.slot.state_mut().slot = 5 * SLOTS_PER_EPOCH;
    assert_eq!(view.slot.total_active_balance(5), 200 * ETH);
    assert_eq!(view.slot.total_active_stake(5), 294 * ETH);
}
