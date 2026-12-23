use rustc_hash::FxHashMap;
use silver_beacon_state_data::{
    BuilderPendingPayment, Epoch, EpochView, EpochWriteView, ExecutionAddress, FAR_FUTURE_EPOCH,
    Fork, IzarValidator, MAX_EFFECTIVE_BALANCE_IZAR, PROPOSER_LOOKAHEAD_SIZE, PTC_SIZE_IZAR,
    PendingDeposit, PendingPartialWithdrawal, PqRegistration, PtcCommittee, SLOTS_PER_EPOCH, Slot,
    SpecConfig, StateWriterView,
    gloas::PTC_WINDOW_LEN,
    pq::{KeyScheme, legacy_vrf_root, legacy_xmss_pubkey, xmss_pubkey_padded},
    pq_variant::StateTail,
};
use silver_ssz::ssz_view::{VRFNode, XMSSPubkey};

use super::build_ptc_window;
use crate::stf::{
    EFFECTIVE_BALANCE_INCREMENT, MIN_ACTIVATION_BALANCE,
    epoch::{process_effective_balance_updates, refresh_attesting_balance},
    get_beacon_proposer_indices, get_builder_payment_quorum_threshold, initialize_attesting_sets,
    validator::sweep_epoch_balances,
};

#[cfg(test)]
mod tests;

struct ValidatorUpgrade {
    pubkey: XMSSPubkey,
    vrf_root: VRFNode,
    execution_address: ExecutionAddress,
    max_effective_balance: u64,
    balance: u64,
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
    partial_withdrawals: Vec<PendingPartialWithdrawal>,
}

pub fn upgrade_to_izar(cfg: &SpecConfig, view: &mut StateWriterView, epoch: &mut EpochWriteView) {
    let plan = IzarUpgrade::compute(cfg, view, &epoch.reader());
    let current = plan.fork.epoch;
    epoch.state_mut().fork = plan.fork;
    plan.apply(view);

    let duties = UpgradeDuties::compute(cfg, view, &epoch.reader());
    *epoch.pq_tail_mut() = duties.tail;
    epoch.state_mut().proposer_lookahead = duties.proposers;
    epoch.upgrade_ptc_window(duties.window);
    epoch.set_increments(view.validators.iter_effective_balances());
    *view.slot.epoch_balances_mut() = sweep_epoch_balances(view, current);
    refresh_attesting_balance(view, &epoch.reader(), current);
}

impl IzarUpgrade {
    fn apply(mut self, view: &mut StateWriterView) {
        let quorum = get_builder_payment_quorum_threshold(view, self.fork.epoch);
        for (i, validator) in self.validators.iter().enumerate() {
            let index = i as u32;
            if view.balances.get(i) != validator.balance {
                view.balances.set(index, validator.balance);
            }
            if view.validators.exit_epoch(i) != validator.exit_epoch {
                view.validators.set_exit_epoch(index, validator.exit_epoch);
            }
            if view.validators.withdrawable_epoch(i) != validator.withdrawable_epoch {
                view.validators.set_withdrawable_epoch(index, validator.withdrawable_epoch);
            }
        }
        view.validators.upgrade_to_izar(self.validators.into_iter().map(|v| IzarValidator {
            pubkey: v.pubkey,
            vrf_root: v.vrf_root,
            execution_address: v.execution_address,
            max_effective_balance: v.max_effective_balance,
        }));
        for (i, builder) in self.builders.iter().enumerate() {
            if !builder.registered {
                view.builders.set_withdrawable_epoch(i, builder.withdrawable_epoch);
            }
        }
        view.builders.upgrade_to_xmss(self.builders.iter().map(|b| b.pubkey));
        let pending = &mut view.pending;
        pending.deposits.drain(pending.deposits.reader().len());
        pending.deposits.append(&mut self.deposits);
        pending.consolidations.drain(pending.consolidations.reader().len());
        pending.partial_withdrawals.drain(pending.partial_withdrawals.reader().len());
        pending.partial_withdrawals.append(&mut self.partial_withdrawals);

        process_effective_balance_updates(view, &mut Vec::new());
        for payment in &mut view.slot.state_mut().builder_pending_payments {
            let withdrawal = payment.withdrawal;
            if withdrawal.amount == 0 || self.builders[withdrawal.builder_index as usize].registered
            {
                continue;
            }
            if payment.weight >= quorum {
                view.pending.builder_withdrawals.push(withdrawal);
            }
            *payment = BuilderPendingPayment::default();
        }
    }

    fn compute(cfg: &SpecConfig, view: &StateWriterView, epoch: &EpochView) -> Self {
        let current = view.slot.reader().current_epoch();
        let finalized_slot = epoch.state().finalized_checkpoint.epoch * SLOTS_PER_EPOCH;
        let mut validators = Self::validators(view, finalized_slot);
        let builders = Self::builders(view, current);
        Self::consolidate(view, &mut validators, current, finalized_slot);
        let deposits = Self::legacy_deposits(view, &validators);
        let pending = view.pending.partial_withdrawals.reader();
        let partial_withdrawals = (0..pending.len())
            .map(|i| *pending.get(i))
            .filter(|w| validators[w.index as usize].registered)
            .collect();

        let withdrawable = current + cfg.pq.unregistered_validator_withdrawability_delay;
        for (i, validator) in validators.iter_mut().enumerate() {
            if validator.registered ||
                view.validators.is_slashed(i) ||
                validator.withdrawable_epoch < current
            {
                continue;
            }
            validator.withdrawable_epoch = if validator.exit_epoch == FAR_FUTURE_EPOCH {
                withdrawable
            } else {
                validator.withdrawable_epoch.max(withdrawable)
            };
            validator.exit_epoch = validator.exit_epoch.min(current);
        }
        Self {
            fork: Self::fork(cfg, epoch, current),
            validators,
            builders,
            deposits,
            partial_withdrawals,
        }
    }

    fn legacy_deposits(
        view: &StateWriterView,
        validators: &[ValidatorUpgrade],
    ) -> Vec<PendingDeposit> {
        let pre = view.validators.reader();
        let pending = view.pending.deposits.reader();
        if pending.is_empty() {
            return Vec::new();
        }
        let appended: FxHashMap<_, _> =
            (pre.base_count()..pre.count()).map(|i| (pre.pubkey(i), i as u32)).collect();
        let mut deposits = Vec::with_capacity(pending.len());
        for i in 0..pending.len() {
            let mut deposit = *pending.get(i);
            if let Some(index) = pre
                .find_by_finalized_pubkey(&deposit.pubkey)
                .or_else(|| appended.get(&deposit.pubkey).copied())
            {
                deposit.pubkey = xmss_pubkey_padded(&validators[index as usize].pubkey);
            } else if !KeyScheme::Xmss.is_legacy(&deposit.pubkey) {
                continue;
            }
            deposits.push(deposit);
        }

        deposits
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
                vrf_root: legacy_vrf_root(pre.pubkey(i)),
                execution_address: pre.execution_address(i).copied().unwrap_or_default(),
                max_effective_balance: pre.max_effective_balance(i),
                balance: view.balances.get(i),
                exit_epoch: pre.exit_epoch(i),
                withdrawable_epoch: pre.withdrawable_epoch(i),
                registered: false,
            })
            .collect();
        for registration in view.pq_registrations.validators.reader().iter() {
            if registration.slot > finalized_slot {
                continue;
            }
            let Some(&pubkey) = registration.xmss_pubkey() else { continue };
            let index = registration.validator_index as usize;
            let validator = &mut validators[index];
            validator.registered = pubkey != validator.pubkey;
            validator.pubkey = pubkey;
            validator.vrf_root = *registration.pq_data.last_chunk().unwrap();
            let threshold = u64::from(registration.sweep_threshold) * EFFECTIVE_BALANCE_INCREMENT;
            if (MIN_ACTIVATION_BALANCE..=MAX_EFFECTIVE_BALANCE_IZAR).contains(&threshold) {
                validator.max_effective_balance = threshold;
            }
            validator.max_effective_balance =
                validator.max_effective_balance.max(pre.effective_balance(index));
        }
        validators
    }

    fn consolidate(
        view: &StateWriterView,
        validators: &mut [ValidatorUpgrade],
        current: Epoch,
        finalized_slot: Slot,
    ) {
        let partials = view.pending.partial_withdrawals.reader();
        let mut locked = FxHashMap::default();
        for i in 0..partials.len() {
            let withdrawal = partials.get(i);
            *locked.entry(withdrawal.index as usize).or_insert(0) += withdrawal.amount;
        }

        let pending = view.pending.consolidations.reader();
        let queued = (0..pending.len()).map(|i| {
            let pair = pending.get(i);
            (pair.source_index, pair.target_index)
        });
        let pre = view.validators.reader();
        let registrations = view
            .pq_registrations
            .validators
            .reader()
            .iter()
            .filter(|r| {
                r.slot <= finalized_slot &&
                    !r.is_for_itself() &&
                    pre.exit_epoch(r.validator_index as usize) == FAR_FUTURE_EPOCH
            })
            .map(|r| (r.validator_index, r.target_index));
        for (source, target) in queued.chain(registrations) {
            let source = source as usize;
            let target = target as usize;
            if pre.activation_epoch(source) > current ||
                pre.is_slashed(source) ||
                validators[target].exit_epoch != FAR_FUTURE_EPOCH ||
                !validators[target].registered
            {
                continue;
            }
            let capacity =
                validators[target].max_effective_balance.saturating_sub(validators[target].balance);
            let reserved = locked.get(&source).copied().unwrap_or_default();
            let amount = capacity.min(validators[source].balance.saturating_sub(reserved));
            validators[source].balance -= amount;
            validators[target].balance += amount;
        }
    }

    fn builders(view: &StateWriterView, current: Epoch) -> Vec<BuilderUpgrade> {
        let pre = view.builders.reader();
        let mut registrations: FxHashMap<_, _> = pre
            .iter()
            .filter(|b| b.withdrawable_epoch == FAR_FUTURE_EPOCH)
            .map(|b| (b.pubkey, None))
            .collect();
        for registration in view.pq_registrations.builders.reader().iter() {
            if let Some(key) = registrations.get_mut(&registration.builder_pubkey) {
                *key = Some(registration.pq_data);
            }
        }
        pre.iter()
            .map(|builder| {
                let key = registrations.get(&builder.pubkey).copied().flatten();
                BuilderUpgrade {
                    pubkey: key.unwrap_or_else(|| legacy_xmss_pubkey(&builder.pubkey)),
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
        for (offset, row) in
            proposers.as_chunks_mut::<{ SLOTS_PER_EPOCH as usize }>().0.iter_mut().enumerate()
        {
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
            row[..PTC_SIZE_IZAR].copy_from_slice(&previous[..PTC_SIZE_IZAR]);
        }
        Self { tail, proposers, window }
    }
}
