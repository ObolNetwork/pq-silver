use silver_beacon_state_data::{SLOTS_PER_EPOCH, SpecConfig, StateReadView};

use crate::stf::EFFECTIVE_BALANCE_INCREMENT;

const SAFETY_DECAY: u64 = 10;
const MIN_WITHDRAWABILITY_DELAY: u64 = 256;

// Pre-Gloas constants are deliberately the *pre-MaxEB* ones: the period's
// derivation assumes a 32-ETH per-validator cap and count-based churn, and has
// not been re-derived for EIP-7251. `MAX_EB_ETH` is therefore 32 — not the
// runtime 2048-ETH `MAX_EFFECTIVE_BALANCE` — matching the spec-as-written and
// other clients. A known approximation under MaxEB.
const MAX_EB_ETH: u64 = 32;
const ETH_TO_GWEI: u64 = 1_000_000_000;
const MAX_DEPOSITS: u64 = 16;

pub(crate) fn weak_subjectivity_period_fulu(
    cfg: &SpecConfig,
    view: &StateReadView,
    scratch: &mut Vec<u32>,
) -> u64 {
    let epoch = view.slot.state().slot / SLOTS_PER_EPOCH;
    scratch.clear();
    view.validators.active_indices_into(epoch, scratch);
    let n = scratch.len() as u64;
    if n == 0 {
        return MIN_WITHDRAWABILITY_DELAY;
    }

    // get_total_active_balance, floored at one increment, averaged to whole ETH.
    let total = scratch
        .iter()
        .map(|&i| view.validators.effective_balance(i as usize))
        .sum::<u64>()
        .max(ETH_TO_GWEI);
    let d = SAFETY_DECAY;
    let t = total / n / ETH_TO_GWEI;
    let cap = MAX_EB_ETH;
    let delta = (n / cfg.churn_limit_quotient).max(cfg.min_per_epoch_churn_limit);
    let big_delta = MAX_DEPOSITS * SLOTS_PER_EPOCH;

    let mut ws = MIN_WITHDRAWABILITY_DELAY;
    // On the else side the branch guarantees `t <= cap*(200+3d)/(200+12d) < cap`,
    // so `cap - t > 0` (no div-by-zero) and the subtraction above never wraps.
    if cap * (200 + 3 * d) < t * (200 + 12 * d) {
        let churn = n * (t * (200 + 12 * d) - cap * (200 + 3 * d)) / (600 * delta * (2 * t + cap));
        let top_ups = n * (200 + 3 * d) / (600 * big_delta);
        ws += churn.max(top_ups);
    } else {
        ws += 3 * n * d * t / (200 * big_delta * (cap - t));
    }
    ws
}

/// EIP-8061
pub(crate) fn weak_subjectivity_period_gloas(
    cfg: &SpecConfig,
    view: &StateReadView,
    scratch: &mut Vec<u32>,
) -> u64 {
    let epoch = view.slot.state().slot / SLOTS_PER_EPOCH;
    if view.is_pq() {
        // Unlike LMD weights, both totals include slashed members.
        let set = view.epoch.pq_tail().get(epoch).expect("current attesting set");
        let stake = |indices: &[u32]| {
            indices.iter().map(|&i| view.validators.effective_balance(i as usize)).sum::<u64>()
        };
        let core = stake(&set.core);
        let attesting = core + stake(&set.orbit);
        return ws_period_gloas_impl(
            cfg,
            attesting.max(EFFECTIVE_BALANCE_INCREMENT),
            Some(core.max(EFFECTIVE_BALANCE_INCREMENT)),
        );
    }
    scratch.clear();
    view.validators.active_indices_into(epoch, scratch);
    if scratch.is_empty() {
        return MIN_WITHDRAWABILITY_DELAY;
    }

    let total = scratch
        .iter()
        .map(|&i| view.validators.effective_balance(i as usize))
        .sum::<u64>()
        .max(EFFECTIVE_BALANCE_INCREMENT);

    ws_period_gloas_impl(cfg, total, None)
}

/// All churn limits use the total active balance (the attesting set at PQ).
/// At PQ the stake whose safety decays is just the core.
fn ws_period_gloas_impl(cfg: &SpecConfig, total_active_balance: u64, core: Option<u64>) -> u64 {
    let floor_to_increment = |gwei: u64| gwei - gwei % EFFECTIVE_BALANCE_INCREMENT;

    // Base balance churn (spec `get_balance_churn_limit`, Gloas quotient).
    let base = floor_to_increment(
        cfg.min_per_epoch_churn_limit_electra
            .max(total_active_balance / cfg.churn_limit_quotient_gloas),
    );
    // EIP-8061: exit churn is uncapped, activation shares the base but keeps its
    // cap, consolidation has its own quotient.
    let exit = base;
    let activation = base.min(cfg.max_per_epoch_activation_churn_limit_gloas);
    let consolidation =
        floor_to_increment(total_active_balance / cfg.consolidation_churn_limit_quotient);

    // PQ core entry churn equals the exit limit. Keep the two divisions
    // separate since the spec rounds each term down in Gwei.
    let mut delta = 2 * exit / 3 + activation / 3 + consolidation;
    let (stake, delay) = if let Some(core) = core {
        delta += exit / 3;
        (core, cfg.min_validator_withdrawability_delay)
    } else {
        (total_active_balance, MIN_WITHDRAWABILITY_DELAY)
    };
    // `base >= min_per_epoch_churn_limit_electra > 0`, so `delta > 0` (no
    // div-by-zero). u128 numerator is defensive; u64 doesn't overflow at
    // realistic stake.
    let churn_epochs = (SAFETY_DECAY as u128 * stake as u128) / (2 * delta as u128 * 100);
    delay + churn_epochs as u64
}

#[cfg(test)]
mod tests {
    use silver_beacon_state_data::{
        BeaconState, EpochStateFinalized, SpecConfig, ValSeed,
        pq_variant::{AttestingSet, IZAR_FORK_VERSION},
    };

    use super::*;

    /// EIP-8061: 1M validators × 32 ETH → ~1563 epochs (~7 days).
    #[test]
    fn gloas_ws_period_roughly_seven_days() {
        let total = 1_000_000u64 * 32 * EFFECTIVE_BALANCE_INCREMENT;
        assert_eq!(ws_period_gloas_impl(&SpecConfig::mainnet(), total, None), 1563);
    }

    /// A degenerate near-empty active set clamps to the withdrawability floor.
    #[test]
    fn gloas_ws_period_min_floor() {
        assert_eq!(
            ws_period_gloas_impl(&SpecConfig::mainnet(), EFFECTIVE_BALANCE_INCREMENT, None),
            MIN_WITHDRAWABILITY_DELAY
        );
    }

    #[test]
    fn pq_ws_counts_core_entry_as_a_separately_rounded_third_of_exit_churn() {
        // Pinned minimal-vector balances, with the mainnet churn quotients.
        // Exit, activation and core entry are each 64 ETH, consolidation 4.
        let cfg = SpecConfig {
            churn_limit_quotient_gloas: 32_768,
            consolidation_churn_limit_quotient: 65_536,
            ..SpecConfig::minimal()
        };
        let core = 262_144 * EFFECTIVE_BALANCE_INCREMENT;
        let total = core + 1024 * EFFECTIVE_BALANCE_INCREMENT;
        assert_eq!(ws_period_gloas_impl(&cfg, total, Some(core)), 402);
    }

    #[test]
    fn pq_ws_uses_core_for_stake_and_the_whole_attesting_set_for_churn() {
        let seeds: Vec<_> = (0..64)
            .map(|_| ValSeed {
                effective_balance: 1500 * EFFECTIVE_BALANCE_INCREMENT,
                activation_epoch: 0,
                ..Default::default()
            })
            .collect();
        let mut state =
            BeaconState::for_test(EpochStateFinalized::default(), &seeds, SLOTS_PER_EPOCH);
        let mut fork = state.fresh_fork_writer();
        let mut epoch = fork.epoch.roll_inheriting(None);
        epoch.state_mut().fork.current_version = IZAR_FORK_VERSION;
        epoch.pq_tail_mut().set(AttestingSet {
            epoch: 1,
            core: (0..32).collect(),
            orbit: (32..48).collect(),
            orbit_candidate_count: 32,
        });
        fork.epoch_idx = Some(epoch.commit());
        let cfg = SpecConfig {
            churn_limit_quotient_gloas: 128,
            consolidation_churn_limit_quotient: 256,
            ..SpecConfig::mainnet()
        };
        // 48,000 ETH of core and 72,000 ETH for the churn limits yield
        // two epochs. Counting only core for churn gives three, all active one.
        assert_eq!(weak_subjectivity_period_gloas(&cfg, &fork.read(), &mut vec![]), 258);
    }
}
