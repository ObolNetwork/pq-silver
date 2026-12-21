use rustc_hash::{FxHashMap, FxHashSet};
use silver_beacon_state_data::{
    BuilderPendingPayment, BuilderPendingWithdrawal, Epoch, EpochView, ExecutionAddress, Fork,
    MAX_EFFECTIVE_BALANCE_IZAR, PROPOSER_LOOKAHEAD_SIZE, PTC_SIZE_PQ, PendingConsolidation,
    PendingDeposit, PtcCommittee, SLOTS_PER_EPOCH, Slot, SpecConfig, StateWriterView,
    gloas::{BUILDER_PENDING_PAYMENTS_LEN, PTC_WINDOW_LEN},
    pq::{KeyScheme, legacy_vrf_root, legacy_xmss_pubkey, xmss_pubkey_padded},
    pq_variant::StateTail,
};
use silver_ssz::ssz_view::{VRF_NODE_SIZE, VRFNode, XMSS_PUBKEY_SIZE, XMSSPubkey};

use super::build_ptc_window;
use crate::stf::{
    EFFECTIVE_BALANCE_INCREMENT, MIN_ACTIVATION_BALANCE, get_beacon_proposer_indices,
    initialize_attesting_sets, validator::is_active,
};

#[cfg(test)]
mod tests;

const BUILDER_PAYMENT_THRESHOLD_NUMERATOR: u64 = 6;
const BUILDER_PAYMENT_THRESHOLD_DENOMINATOR: u64 = 10;

struct ValidatorUpgrade {
    pubkey: XMSSPubkey,
    vrf_root: VRFNode,
    execution_address: ExecutionAddress,
    max_effective_balance: u64,
    balance: u64,
    effective_balance: u64,
    exit_epoch: Epoch,
    withdrawable_epoch: Epoch,
    registered: bool,
}

struct BuilderUpgrade {
    pubkey: XMSSPubkey,
    withdrawable_epoch: Epoch,
    registered: bool,
}

struct IzarUpgrade {
    fork: Fork,
    validators: Vec<ValidatorUpgrade>,
    builders: Vec<BuilderUpgrade>,
    deposits: Vec<PendingDeposit>,
    consolidations: Vec<PendingConsolidation>,
    payments: [BuilderPendingPayment; BUILDER_PENDING_PAYMENTS_LEN],
    additional_withdrawals: Vec<BuilderPendingWithdrawal>,
}

impl IzarUpgrade {
    fn compute(cfg: &SpecConfig, view: &StateWriterView, epoch: &EpochView) -> Self {
        let current = view.slot.reader().current_epoch();
        let finalized_slot = epoch.state().finalized_checkpoint.epoch * SLOTS_PER_EPOCH;
        let mut validators = Self::validators(view, finalized_slot);
        let consolidations = Self::consolidate(view, &mut validators, current, finalized_slot);
        let pre = view.validators.reader();
        let mut active_balance = 0;
        for (i, validator) in validators.iter_mut().enumerate() {
            // Quorum uses Heze activity and post-consolidation effective balances, before
            // forced exits.
            if is_active(&pre, i as u32, current) {
                active_balance += validator.effective_balance;
            }
            if !validator.registered {
                validator.vrf_root = legacy_vrf_root(pre.pubkey(i));
                validator.exit_epoch = validator.exit_epoch.min(current);
                if !pre.is_slashed(i) {
                    validator.withdrawable_epoch = validator
                        .withdrawable_epoch
                        .min(current + cfg.pq.unregistered_validator_withdrawability_delay);
                }
            }
        }

        let builders = Self::builders(view, current, finalized_slot);
        let mut payments = view.slot.state().builder_pending_payments;
        let mut additional_withdrawals = Vec::new();
        let per_slot = active_balance.max(EFFECTIVE_BALANCE_INCREMENT) / SLOTS_PER_EPOCH;
        let quorum =
            per_slot * BUILDER_PAYMENT_THRESHOLD_NUMERATOR / BUILDER_PAYMENT_THRESHOLD_DENOMINATOR;
        for payment in &mut payments {
            let withdrawal = payment.withdrawal;
            if withdrawal.amount == 0 || builders[withdrawal.builder_index as usize].registered {
                continue;
            }
            if payment.weight >= quorum {
                additional_withdrawals.push(withdrawal);
            }
            *payment = BuilderPendingPayment::default();
        }

        let pending = view.pending.deposits.reader();
        let mut deposits = Vec::with_capacity(pending.len());
        for i in 0..pending.len() {
            let mut deposit = *pending.get(i);
            if let Some(index) = pre.find_by_pubkey(&deposit.pubkey) {
                deposit.pubkey = xmss_pubkey_padded(&validators[index as usize].pubkey);
            } else if !KeyScheme::Xmss.is_legacy(&deposit.pubkey) {
                continue;
            }
            deposits.push(deposit);
        }

        Self {
            fork: Self::fork(cfg, epoch, current),
            validators,
            builders,
            deposits,
            consolidations,
            payments,
            additional_withdrawals,
        }
    }

    fn fork(cfg: &SpecConfig, epoch: &EpochView, current: Epoch) -> Fork {
        Fork {
            previous_version: epoch.fork().current_version,
            current_version: cfg.pq_fork_version,
            epoch: current,
        }
    }

    fn validators(view: &StateWriterView, finalized_slot: Slot) -> Vec<ValidatorUpgrade> {
        let pre = view.validators.reader();
        let mut validators: Vec<_> = (0..pre.count())
            .map(|i| ValidatorUpgrade {
                pubkey: legacy_xmss_pubkey(pre.pubkey(i)),
                vrf_root: [0; VRF_NODE_SIZE],
                execution_address: pre.execution_address(i).copied().unwrap_or_default(),
                max_effective_balance: pre.max_effective_balance(i),
                balance: view.balances.get(i),
                effective_balance: pre.effective_balance(i),
                exit_epoch: pre.exit_epoch(i),
                withdrawable_epoch: pre.withdrawable_epoch(i),
                registered: false,
            })
            .collect();
        let legacy: FxHashSet<_> = validators.iter().map(|v| v.pubkey).collect();
        for registration in view.pq_registrations.validators.reader().iter() {
            if registration.slot > finalized_slot || !registration.is_for_itself() {
                continue;
            }
            let pubkey = *registration.pq_data.first_chunk::<XMSS_PUBKEY_SIZE>().unwrap();
            if legacy.contains(&pubkey) {
                continue;
            }
            let validator = &mut validators[registration.validator_index as usize];
            validator.registered = true;
            validator.pubkey = pubkey;
            validator.vrf_root = *registration.pq_data.last_chunk().unwrap();
            let threshold = u64::from(registration.sweep_threshold) * EFFECTIVE_BALANCE_INCREMENT;
            if (MIN_ACTIVATION_BALANCE..=MAX_EFFECTIVE_BALANCE_IZAR).contains(&threshold) {
                validator.max_effective_balance = threshold;
            }
            validator.max_effective_balance =
                validator.max_effective_balance.max(validator.effective_balance);
        }
        validators
    }

    fn consolidate(
        view: &StateWriterView,
        validators: &mut [ValidatorUpgrade],
        current: Epoch,
        finalized_slot: Slot,
    ) -> Vec<PendingConsolidation> {
        let mut registrations: Vec<_> = view
            .pq_registrations
            .validators
            .reader()
            .iter()
            .filter(|r| {
                r.slot <= finalized_slot &&
                    !r.is_for_itself() &&
                    view.validators.activation_epoch(r.validator_index as usize) <= current
            })
            .map(|r| (r.slot, r.validator_index, r.target_index))
            .collect();
        registrations.sort_unstable();
        let pending = view.pending.consolidations.reader();
        let queued = (0..pending.len()).map(|i| *pending.get(i));
        let pairs = registrations.into_iter().map(|(_, source, target)| (source, target)).chain(
            queued
                .clone()
                .filter(|p| !view.validators.is_slashed(p.source_index as usize))
                .map(|p| (p.source_index, p.target_index)),
        );
        let mut sources = FxHashSet::default();
        let mut targets = FxHashSet::default();
        let floor = |balance: u64| balance - balance % EFFECTIVE_BALANCE_INCREMENT;
        for (source, target) in pairs {
            let target = target as usize;
            if !validators[target].registered {
                continue;
            }
            sources.insert(source);
            let source = source as usize;
            let room =
                validators[target].max_effective_balance.saturating_sub(validators[target].balance);
            if room == 0 {
                continue;
            }
            let amount = validators[source].balance.min(room);
            validators[target].balance += amount;
            let source = &mut validators[source];
            source.balance -= amount;
            source.effective_balance = source.effective_balance.min(floor(source.balance));
            targets.insert(target);
        }
        for target in targets {
            validators[target].effective_balance = floor(validators[target].balance);
        }
        queued.filter(|p| !sources.contains(&p.source_index)).collect()
    }

    fn builders(
        view: &StateWriterView,
        current: Epoch,
        finalized_slot: Slot,
    ) -> Vec<BuilderUpgrade> {
        let pre = view.builders.reader();
        let legacy: Vec<_> = pre.iter().map(|b| legacy_xmss_pubkey(&b.pubkey)).collect();
        let keys: FxHashSet<_> = legacy.iter().copied().collect();
        let registrations: FxHashMap<_, _> = view
            .pq_registrations
            .builders
            .reader()
            .iter()
            .filter(|r| r.slot <= finalized_slot && !keys.contains(&r.pq_data))
            .map(|r| (r.builder_pubkey, r.pq_data))
            .collect();
        pre.iter()
            .zip(legacy)
            .map(|(builder, legacy_key)| {
                let key = registrations.get(&builder.pubkey);
                BuilderUpgrade {
                    pubkey: key.copied().unwrap_or(legacy_key),
                    withdrawable_epoch: if key.is_some() {
                        builder.withdrawable_epoch
                    } else {
                        builder.withdrawable_epoch.min(current)
                    },
                    registered: key.is_some(),
                }
            })
            .collect()
    }
}

struct UpgradeDuties {
    tail: StateTail,
    proposers: [u64; PROPOSER_LOOKAHEAD_SIZE],
    window: Box<[PtcCommittee; PTC_WINDOW_LEN]>,
}

impl UpgradeDuties {
    // Draw from the upgraded registry. The previous epoch still belongs to Heze.
    fn compute(cfg: &SpecConfig, view: &StateWriterView, epoch: &EpochView) -> Self {
        let current = view.slot.reader().current_epoch();
        let mut tail = StateTail::default();
        initialize_attesting_sets(
            cfg,
            &view.validators.reader(),
            &view.randao_mixes.reader(),
            current,
            &mut tail,
        );
        let balances: Vec<_> = view.validators.iter_effective_balances().collect();
        let mut candidates = Vec::new();
        let mut proposers = [0; PROPOSER_LOOKAHEAD_SIZE];
        for (offset, row) in proposers.chunks_exact_mut(SLOTS_PER_EPOCH as usize).enumerate() {
            row.copy_from_slice(&get_beacon_proposer_indices(
                view,
                epoch,
                current + offset as u64,
                &mut candidates,
                &balances,
            ));
        }
        let mut window = build_ptc_window(view, Some(&tail));
        for (row, previous) in
            window[..SLOTS_PER_EPOCH as usize].iter_mut().zip(epoch.ptc_window().committees())
        {
            row[..PTC_SIZE_PQ].copy_from_slice(&previous[..PTC_SIZE_PQ]);
        }
        Self { tail, proposers, window }
    }
}
