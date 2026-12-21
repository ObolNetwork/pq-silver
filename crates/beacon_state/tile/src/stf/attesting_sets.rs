use rustc_hash::FxHashSet;
use silver_beacon_state_data::{
    Epoch, EpochWriteView, FAR_FUTURE_EPOCH, MAX_EFFECTIVE_BALANCE_IZAR, MIN_SEED_LOOKAHEAD,
    RandaoMixesView, SpecConfig, StateWriterView, ValidatorsView,
    pq_variant::{AttestingSet, StateTail},
};

use super::{
    epoch::is_inactivity_leak,
    validator::{get_exit_churn_limit, is_active},
};
use crate::shuffling::Seed;

const DOMAIN_ORBIT: u32 = 0x12;

/// The same active, unslashed pool supplies both proposers and new attesters.
/// A proposer need not have an attestation duty.
pub(super) fn attesting_candidates(validators: &ValidatorsView, epoch: Epoch, out: &mut Vec<u32>) {
    validators.active_indices_into(epoch, out);
    out.retain(|&index| !validators.is_slashed(index as usize));
}

/// Rank the surviving incumbents together with all non-exiting candidates.
/// Compute the hash tie-break once per validator, independent of sort order.
fn ranked_eligible(
    validators: &ValidatorsView,
    seed: Seed,
    candidates: &[u32],
    core: &FxHashSet<u32>,
) -> Vec<u32> {
    let mut ranked = Vec::with_capacity(candidates.len());
    ranked.extend(core.iter().copied());
    ranked.extend(candidates.iter().copied().filter(|&index| {
        validators.exit_epoch(index as usize) == FAR_FUTURE_EPOCH && !core.contains(&index)
    }));
    ranked.sort_by_cached_key(|&index| {
        let tie = seed.mixed_with(&[u64::from(index)]).first_u64();
        (MAX_EFFECTIVE_BALANCE_IZAR - validators.effective_balance(index as usize), tie, index)
    });
    ranked
}

fn draw_set(
    cfg: &SpecConfig,
    epoch: Epoch,
    seed: Seed,
    core: Vec<u32>,
    mut candidates: Vec<u32>,
) -> AttestingSet {
    let members: FxHashSet<_> = core.iter().copied().collect();
    candidates.retain(|index| !members.contains(index));
    let orbit_candidate_count = candidates.len() as u64;
    if orbit_candidate_count > cfg.pq.orbit_size {
        // Seed::shuffle yields candidates[compute_shuffled_index(i)] at i.
        seed.shuffle(&mut candidates);
        candidates.truncate(cfg.pq.orbit_size as usize);
        candidates.sort_unstable();
    }
    AttestingSet { epoch, core, orbit: candidates, orbit_candidate_count }
}

/// Genesis and fork initialization fix one core for both epochs, without
/// consuming churn. The two orbit draws have different seeds and active pools.
pub fn initialize_attesting_sets(
    cfg: &SpecConfig,
    validators: &ValidatorsView,
    randao: &RandaoMixesView,
    epoch: Epoch,
    tail: &mut StateTail,
) {
    tail.core_entry_balance = 0;
    if epoch > 0 {
        tail.set(AttestingSet { epoch: epoch - 1, ..Default::default() });
    }
    let mut candidates = Vec::new();
    attesting_candidates(validators, epoch, &mut candidates);
    let seed = Seed::from_randao(randao, epoch, DOMAIN_ORBIT);
    let mut core = ranked_eligible(validators, seed, &candidates, &FxHashSet::default());
    core.truncate(cfg.pq.core_size as usize);
    tail.set(draw_set(cfg, epoch, seed, core.clone(), candidates));

    let mut next_candidates = Vec::new();
    attesting_candidates(validators, epoch + 1, &mut next_candidates);
    let next_seed = Seed::from_randao(randao, epoch + 1, DOMAIN_ORBIT);
    tail.set(draw_set(cfg, epoch + 1, next_seed, core, next_candidates));
}

fn admit_entrants(
    validators: &ValidatorsView,
    seed: Seed,
    candidates: &[u32],
    core_size: usize,
    mut core: FxHashSet<u32>,
    mut budget: u64,
) -> (Vec<u32>, u64) {
    let mut ranked = ranked_eligible(validators, seed, candidates, &core);
    let mut staying: Vec<_> = ranked.iter().copied().filter(|index| core.contains(index)).collect();
    let mut carry = 0;
    for &index in ranked.iter().take(core_size) {
        if core.contains(&index) {
            continue;
        }
        let mut cost = validators.effective_balance(index as usize);
        let displaces = core.len() >= core_size;
        if displaces {
            let displaced = *staying.last().expect("full core has a remaining incumbent");
            cost += 2 * validators.effective_balance(displaced as usize);
        }
        if cost > budget {
            // Only an entrant still waiting can carry unused churn forward.
            carry = budget;
            break;
        }
        if displaces {
            core.remove(&staying.pop().unwrap());
        }
        core.insert(index);
        budget -= cost;
    }
    ranked.retain(|index| core.contains(index));
    (ranked, carry)
}

/// Fix the epoch after next, after balance and randao updates and before the
/// PTC window is built from that epoch's committees.
pub fn process_attesting_set_update(
    cfg: &SpecConfig,
    view: &StateWriterView,
    epoch: &mut EpochWriteView,
    current_epoch: Epoch,
) {
    let target = current_epoch + MIN_SEED_LOOKAHEAD + 1;
    let seed = Seed::from_randao(&view.randao_mixes.reader(), target, DOMAIN_ORBIT);
    let validators = view.validators.reader();
    let mut candidates = Vec::new();
    attesting_candidates(&validators, target, &mut candidates);
    let leak = is_inactivity_leak(cfg, &epoch.reader(), current_epoch);
    let tail = epoch.pq_tail_mut();
    let previous = tail.get(target - 1).expect("previously fixed attesting set");
    // Slashing alone does not free a seat. During a leak a nonempty core
    // keeps its previous order, and the carried balance stays unchanged.
    let mut core: Vec<_> = previous
        .core
        .iter()
        .copied()
        .filter(|&index| is_active(&validators, index, target))
        .collect();
    if !leak || core.is_empty() {
        let limit = get_exit_churn_limit(cfg, &view.slot, current_epoch);
        (core, tail.core_entry_balance) = admit_entrants(
            &validators,
            seed,
            &candidates,
            cfg.pq.core_size as usize,
            core.into_iter().collect(),
            tail.core_entry_balance + limit,
        );
    }
    tail.set(draw_set(cfg, target, seed, core, candidates));
}

#[cfg(test)]
mod tests {
    use silver_beacon_state_data::{
        BeaconState, EFFECTIVE_BALANCE_INCREMENT as ETH, EpochState, EpochStateFinalized, Fork,
        SLOTS_PER_EPOCH, ShufflingId, ValSeed,
    };
    use silver_preset::SHUFFLE_ROUND_COUNT;

    use super::*;
    use crate::{
        genesis::validate_attesting_sets,
        stf::{EpochShuffling, process_proposer_lookahead},
    };

    fn config(core: u64, orbit: u64, churn_eth: u64) -> SpecConfig {
        let mut cfg = SpecConfig::reference();
        cfg.gloas_fork_epoch = 0;
        cfg.pq_fork_epoch = 0;
        cfg.pq.core_size = core;
        cfg.pq.orbit_size = orbit;
        cfg.min_per_epoch_churn_limit_electra = churn_eth * ETH;
        cfg
    }

    fn state(cfg: &SpecConfig, epoch: Epoch, balances: &[u64]) -> BeaconState {
        let base = EpochStateFinalized::from_state(EpochState {
            fork: Fork { current_version: cfg.pq_fork_version, ..Default::default() },
            ..Default::default()
        });
        let seeds: Vec<_> = balances
            .iter()
            .map(|balance| ValSeed {
                activation_epoch: 0,
                effective_balance: balance * ETH,
                balance: balance * ETH,
                ..Default::default()
            })
            .collect();
        let mut state = BeaconState::for_test(base, &seeds, epoch * SLOTS_PER_EPOCH);
        state.immutable.pq_fork_version = cfg.pq_fork_version;
        state.immutable.pq_fork_epoch = cfg.pq_fork_epoch;
        state
    }

    #[test]
    fn genesis_and_lookahead_match_reference_draws() {
        let cfg = config(4, 3, 192);
        let mut state =
            state(&cfg, 0, &[32, 32, 48, 48, 32, 64, 64, 64, 32, 32, 96, 96, 96, 32, 32]);
        let mut fork = state.fresh_fork_writer();
        fork.view.validators.set_exit_epoch(10, 1);
        fork.view.validators.set_slashed(11, true);
        fork.view.validators.set_activation_epoch(12, 1);
        let mut epoch = fork.epoch.roll_fresh();
        let tail = epoch.pq_tail_mut();
        initialize_attesting_sets(
            &cfg,
            &fork.view.validators.reader(),
            &fork.view.randao_mixes.reader(),
            0,
            tail,
        );
        // Proposers from pq-orbit 9954c20c, all mixes zero.
        let (orbits, shuffled, proposers) = match SHUFFLE_ROUND_COUNT {
            90 => ([[1, 8, 13], [1, 4, 14], [4, 9, 14]], [7, 14, 9, 6, 4, 12, 5], [
                7, 6, 8, 12, 14, 3, 4, 9,
            ]),
            10 => ([[1, 13, 14], [0, 13, 14], [3, 4, 9]], [12, 3, 6, 5, 9, 7, 4], [
                8, 7, 12, 12, 12, 7, 3, 14,
            ]),
            _ => unreachable!(),
        };
        for at in [0, 1] {
            let set = tail.get(at).unwrap();
            assert_eq!(set.core, [7, 6, 5, 2]);
            assert_eq!(set.orbit, orbits[at as usize]);
            assert_eq!(set.orbit_candidate_count, 9);
        }
        assert_eq!(tail.core_entry_balance, 0);

        let mut indices = Vec::new();
        process_proposer_lookahead(&mut fork.view, &mut epoch, 0, &mut indices, &mut Vec::new());
        // 8 has no attesting duty but remains eligible to propose.
        let start = SLOTS_PER_EPOCH as usize;
        assert_eq!(epoch.reader().state().proposer_lookahead[start..start + 8], proposers);
        process_attesting_set_update(&cfg, &fork.view, &mut epoch, 0);
        let set = epoch.reader().pq_tail().get(2).unwrap();
        assert_eq!(set.core, [12, 6, 7, 5]);
        assert_eq!(set.orbit, orbits[2]);
        assert_eq!(set.orbit_candidate_count, 9);
        EpochShuffling::lookahead(&fork.view, &epoch.reader(), 0, &mut indices);
        assert_eq!(indices, shuffled);
    }

    #[test]
    fn churn_counts_the_displaced_balance_twice_and_carries_only_while_waiting() {
        let cfg = config(2, 1, 103);
        let mut state = state(&cfg, 0, &[32, 32, 40]);
        let mut fork = state.fresh_fork_writer();
        let mut epoch = fork.epoch.roll_fresh();
        epoch.pq_tail_mut().set(AttestingSet { epoch: 1, core: vec![0, 1], ..Default::default() });

        // 40 + 2 * 32 costs one more ETH than this epoch can spend.
        process_attesting_set_update(&cfg, &fork.view, &mut epoch, 0);
        let tail = epoch.reader().pq_tail();
        assert_eq!(tail.core_entry_balance, 103 * ETH);
        assert_eq!(tail.get(2).unwrap().orbit, [2]);
        fork.view.slot.state_mut().slot = SLOTS_PER_EPOCH;
        process_attesting_set_update(&cfg, &fork.view, &mut epoch, 1);
        let tail = epoch.reader().pq_tail();
        assert_eq!(tail.get(3).unwrap().core[0], 2);
        assert_eq!(tail.core_entry_balance, 0);
        assert!(tail.get(0).is_none());
        assert_eq!(tail.get(1).unwrap().core, [0, 1]);
    }

    #[test]
    fn leak_preserves_active_incumbent_order_and_carry_until_the_core_empties() {
        let cfg = config(3, 4, 32);
        let mut state = state(&cfg, 10, &[36, 32, 32, 64, 40]);
        let mut fork = state.fresh_fork_writer();
        fork.view.validators.set_slashed(1, true);
        fork.view.validators.set_exit_epoch(2, 12);
        fork.view.validators.set_exit_epoch(3, 13);
        let mut epoch = fork.epoch.roll_fresh();
        epoch.pq_tail_mut().set(AttestingSet {
            epoch: 11,
            core: vec![2, 1, 0],
            ..Default::default()
        });
        epoch.pq_tail_mut().core_entry_balance = 8 * ETH;
        process_attesting_set_update(&cfg, &fork.view, &mut epoch, 10);
        let tail = epoch.reader().pq_tail();
        assert_eq!(tail.get(12).unwrap().core, [1, 0]);
        assert_eq!(tail.get(12).unwrap().orbit, [3, 4]);
        assert_eq!(tail.core_entry_balance, 8 * ETH);

        fork.view.slot.state_mut().slot = 11 * SLOTS_PER_EPOCH;
        fork.view.validators.set_exit_epoch(0, 13);
        fork.view.validators.set_exit_epoch(1, 13);
        process_attesting_set_update(&cfg, &fork.view, &mut epoch, 11);
        let tail = epoch.reader().pq_tail();
        assert_eq!(tail.get(13).unwrap().core, [4]);
        assert!(tail.get(13).unwrap().orbit.is_empty());
        assert_eq!(tail.core_entry_balance, 0);
    }

    #[test]
    fn checkpoint_validation_and_cache_identity_follow_the_selected_set() {
        let cfg = config(2, 1, 128);
        let mut state = state(&cfg, 0, &[32, 48, 64, 80]);
        let mut epoch = state.epoch.roll_fresh();
        initialize_attesting_sets(
            &cfg,
            &state.validators.roll_fresh().reader(),
            &state.randao_mixes.roll_fresh().reader(),
            0,
            epoch.pq_tail_mut(),
        );
        let winner = epoch.commit();
        state.epoch.finalize(winner, &[winner]);
        validate_attesting_sets(&state.fresh_fork_writer(), &cfg).unwrap();

        let anchor = state.roll_fresh();
        let original = ShufflingId::from_state(&state.read_view(anchor), 0).unwrap();
        assert!(original.is_pq);
        let mut sibling = state.fork_writer(anchor);
        let mut epoch = sibling.epoch.roll_fresh();
        epoch.pq_tail_mut().set(AttestingSet { core: vec![0, 1], ..Default::default() });
        let changed = epoch.commit();
        sibling.epoch_idx = Some(changed);
        let alternative = ShufflingId::from_state(&sibling.read(), 0).unwrap();
        assert_eq!(alternative.dependent_root, original.dependent_root);
        assert_ne!(alternative, original);
        assert_eq!(ShufflingId::from_state(&state.read_view(anchor), 0), Some(original));

        state.epoch.finalize(changed, &[changed]);
        assert!(validate_attesting_sets(&state.fresh_fork_writer(), &cfg).is_err());
        assert_eq!(state.epoch.finalized_view().pq_tail().get(0).unwrap().core, [0, 1]);
    }
}
