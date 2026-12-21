use silver_beacon_state_data::{
    BeaconState, Builder, BuilderPqRegistration, Checkpoint, EpochState, EpochStateFinalized,
    FAR_FUTURE_EPOCH, FinalizedValidators, HashFormat, ValSeed, ValidatorPqRegistration,
    ValidatorsGroup, Withdrawals, gloas::zeroed_ptc_window,
};

use super::*;

const ETH: u64 = EFFECTIVE_BALANCE_INCREMENT;
const CURRENT: Epoch = 5;
const FINALIZED: Slot = (CURRENT - 2) * SLOTS_PER_EPOCH;

fn heze(count: usize) -> BeaconState {
    let seeds: Vec<_> = (1..=count)
        .map(|i| ValSeed {
            pubkey: [i as u8; 48],
            withdrawal_credentials: Withdrawals::eth1(&[i as u8; 20]),
            effective_balance: MIN_ACTIVATION_BALANCE,
            balance: MIN_ACTIVATION_BALANCE,
            activation_epoch: 0,
            ..Default::default()
        })
        .collect();
    BeaconState::for_test(
        EpochStateFinalized::from_state(EpochState {
            fork: Fork {
                current_version: SpecConfig::reference().heze_fork_version,
                ..Default::default()
            },
            finalized_checkpoint: Checkpoint {
                epoch: FINALIZED / SLOTS_PER_EPOCH,
                ..Default::default()
            },
            ..Default::default()
        }),
        &seeds,
        CURRENT * SLOTS_PER_EPOCH,
    )
}

fn plan(count: usize, setup: impl FnOnce(&mut StateWriterView)) -> IzarUpgrade {
    let mut state = heze(count);
    let mut fork = state.fresh_fork_writer();
    setup(&mut fork.view);
    IzarUpgrade::compute(&SpecConfig::reference(), &fork.view, &fork.epoch_view())
}

fn register(view: &mut StateWriterView, index: u64, threshold: u16) {
    let mut data = [0x99; 80];
    data[..40].fill(index as u8 + 10);
    view.pq_registrations
        .validators
        .register(ValidatorPqRegistration::own(index, data, threshold, FINALIZED));
}

#[test]
fn finalized_registration_sets_key_root_address_and_fork() {
    let upgrade = plan(1, |v| register(v, 0, 64));
    let cfg = SpecConfig::reference();
    assert_eq!(upgrade.fork.previous_version, cfg.heze_fork_version);
    assert_eq!(upgrade.fork.current_version, cfg.pq_fork_version);
    assert_eq!(upgrade.fork.epoch, CURRENT);
    let v = &upgrade.validators[0];
    assert_eq!(v.pubkey, [10; 40]);
    assert_eq!(v.vrf_root, [0x99; 40]);
    assert_eq!(v.execution_address, [1; 20]);
    assert_eq!(v.max_effective_balance, 64 * ETH);
    assert_eq!(v.exit_epoch, FAR_FUTURE_EPOCH);
    assert_eq!(v.withdrawable_epoch, FAR_FUTURE_EPOCH);
}

#[test]
fn unregistered_exits_with_legacy_keys_and_capped_withdrawal() {
    let upgrade = plan(2, |v| {
        v.validators.set_exit_epoch(1, CURRENT - 1);
        v.validators.set_withdrawable_epoch(1, CURRENT + 1);
    });
    let v = &upgrade.validators[0];
    assert_eq!(v.pubkey, legacy_xmss_pubkey(&[1; 48]));
    assert_eq!(v.vrf_root, legacy_vrf_root(&[1; 48]));
    assert_eq!(v.exit_epoch, CURRENT);
    assert_eq!(
        v.withdrawable_epoch,
        CURRENT + SpecConfig::reference().pq.unregistered_validator_withdrawability_delay
    );
    assert_eq!(upgrade.validators[1].exit_epoch, CURRENT - 1);
    assert_eq!(upgrade.validators[1].withdrawable_epoch, CURRENT + 1);
}

#[test]
fn slashed_validator_keeps_withdrawable_epoch() {
    let upgrade = plan(1, |v| v.validators.set_slashed(0, true));
    assert_eq!(upgrade.validators[0].withdrawable_epoch, FAR_FUTURE_EPOCH);
    assert_eq!(upgrade.validators[0].exit_epoch, CURRENT);
}

#[test]
fn bls_credentials_lock_the_balance() {
    let upgrade = plan(1, |v| {
        let mut credentials = Withdrawals([7; 32]);
        credentials.0[0] = Withdrawals::BLS_PREFIX;
        v.validators.set_credentials(0, credentials);
    });
    assert_eq!(upgrade.validators[0].execution_address, [0; 20]);
}

#[test]
fn out_of_range_thresholds_fall_back_to_heze_credentials() {
    let credentials = Withdrawals([Withdrawals::COMPOUNDING_PREFIX; 32]);
    let upgrade = plan(2, |v| {
        v.validators.set_credentials(1, credentials);
        register(v, 0, 1);
        register(v, 1, u16::MAX);
    });
    assert_eq!(upgrade.validators[0].max_effective_balance, MIN_ACTIVATION_BALANCE);
    assert_eq!(upgrade.validators[1].max_effective_balance, credentials.max_effective_balance());
}

#[test]
fn threshold_never_releases_effective_stake() {
    let upgrade = plan(1, |v| {
        v.validators.set_credentials(0, Withdrawals([Withdrawals::COMPOUNDING_PREFIX; 32]));
        v.validators.set_effective_balance(0, 64 * ETH);
        v.balances.set(0, 64 * ETH);
        register(v, 0, 48);
    });
    assert_eq!(upgrade.validators[0].max_effective_balance, 64 * ETH);
}

#[test]
fn unfinalized_overwrite_discards_even_the_old_key() {
    let upgrade = plan(1, |v| {
        register(v, 0, 64);
        v.pq_registrations.validators.register(ValidatorPqRegistration::own(
            0,
            [7; 80],
            64,
            FINALIZED + 1,
        ));
    });
    assert_eq!(upgrade.validators[0].exit_epoch, CURRENT);
}

#[test]
fn another_validators_legacy_key_cannot_be_registered() {
    let upgrade = plan(2, |v| {
        let mut data = [1; 80];
        data[..40].copy_from_slice(&legacy_xmss_pubkey(&[2; 48]));
        v.pq_registrations
            .validators
            .register(ValidatorPqRegistration::own(0, data, 64, FINALIZED));
    });
    assert_eq!(upgrade.validators[0].pubkey, legacy_xmss_pubkey(&[1; 48]));
}

#[test]
fn registration_consolidations_use_slot_then_index_before_the_queue() {
    let upgrade = plan(5, |v| {
        register(v, 0, 80);
        for (source, slot) in [(2, FINALIZED), (1, FINALIZED), (3, FINALIZED - 1)] {
            v.pq_registrations
                .validators
                .register(ValidatorPqRegistration::consolidation(source, 0, slot));
        }
        v.pending.consolidations.push(PendingConsolidation { source_index: 4, target_index: 0 });
        v.balances.set(1, 32 * ETH + 1);
    });
    let balances: Vec<_> = upgrade.validators.iter().map(|v| v.balance).collect();
    assert_eq!(balances, [80 * ETH, 16 * ETH + 1, 32 * ETH, 0, 32 * ETH]);
    assert_eq!(upgrade.validators[0].effective_balance, 80 * ETH);
    assert_eq!(upgrade.validators[1].effective_balance, 16 * ETH);
    assert!(upgrade.consolidations.is_empty());
}

#[test]
fn inactive_and_unfinalized_sources_do_not_consolidate() {
    let upgrade = plan(3, |v| {
        register(v, 0, 96);
        v.validators.set_activation_epoch(1, CURRENT + 1);
        for (source, slot) in [(1, FINALIZED), (2, FINALIZED + 1)] {
            v.pq_registrations
                .validators
                .register(ValidatorPqRegistration::consolidation(source, 0, slot));
        }
    });
    assert_eq!(upgrade.validators[0].balance, MIN_ACTIVATION_BALANCE);
    assert_eq!(upgrade.validators[1].exit_epoch, CURRENT);
}

#[test]
fn pending_consolidations_keep_queue_order_and_retain_ineligible_pairs() {
    let upgrade = plan(5, |v| {
        register(v, 0, 72);
        v.validators.set_slashed(3, true);
        for (source_index, target_index) in [(3, 0), (2, 0), (4, 3), (1, 0)] {
            v.pending.consolidations.push(PendingConsolidation { source_index, target_index });
        }
    });
    assert_eq!(upgrade.validators[2].balance, 0);
    assert_eq!(upgrade.validators[1].balance, 24 * ETH);
    assert_eq!(upgrade.consolidations.iter().map(|p| p.source_index).collect::<Vec<_>>(), [3, 4]);
}

#[test]
fn full_target_consumes_the_request_without_moving_stake() {
    let upgrade = plan(2, |v| {
        register(v, 0, 32);
        v.pending.consolidations.push(PendingConsolidation { source_index: 1, target_index: 0 });
    });
    assert!(upgrade.consolidations.is_empty());
    assert_eq!(upgrade.validators[1].balance, MIN_ACTIVATION_BALANCE);
}

fn builder(view: &mut StateWriterView, id: u8) {
    view.builders.push(Builder {
        pubkey: [id; 48],
        withdrawable_epoch: FAR_FUTURE_EPOCH,
        ..Default::default()
    });
}

#[test]
fn finalized_builder_keeps_its_withdrawal_epoch() {
    let upgrade = plan(1, |v| {
        builder(v, 1);
        v.pq_registrations.builders.register(BuilderPqRegistration {
            builder_pubkey: [1; 48],
            pq_data: [5; 40],
            slot: FINALIZED,
        });
    });
    assert_eq!(upgrade.builders[0].pubkey, [5; 40]);
    assert_eq!(upgrade.builders[0].withdrawable_epoch, FAR_FUTURE_EPOCH);
}

#[test]
fn missing_late_and_legacy_builder_keys_force_exit() {
    let upgrade = plan(1, |v| {
        for id in 1..=3 {
            builder(v, id);
        }
        v.pq_registrations.builders.register(BuilderPqRegistration {
            builder_pubkey: [2; 48],
            pq_data: [5; 40],
            slot: FINALIZED + 1,
        });
        v.pq_registrations.builders.register(BuilderPqRegistration {
            builder_pubkey: [3; 48],
            pq_data: legacy_xmss_pubkey(&[1; 48]),
            slot: FINALIZED,
        });
    });
    for (i, b) in upgrade.builders.iter().enumerate() {
        assert_eq!(b.pubkey, legacy_xmss_pubkey(&[i as u8 + 1; 48]));
        assert_eq!(b.withdrawable_epoch, CURRENT);
    }
}

#[test]
fn builder_quorum_uses_consolidated_balances_before_forced_exits() {
    let upgrade = plan(3, |v| {
        register(v, 0, 64);
        v.validators.set_exit_epoch(1, CURRENT);
        v.pending.consolidations.push(PendingConsolidation { source_index: 1, target_index: 0 });
        builder(v, 1);
        builder(v, 2);
        v.pq_registrations.builders.register(BuilderPqRegistration {
            builder_pubkey: [2; 48],
            pq_data: [5; 40],
            slot: FINALIZED,
        });
        let quorum = 96 * ETH / SLOTS_PER_EPOCH * 6 / 10;
        for (index, (weight, builder_index)) in
            [(quorum - 1, 0), (quorum, 0), (quorum, 1)].into_iter().enumerate()
        {
            v.slot.state_mut().builder_pending_payments[index] = BuilderPendingPayment {
                withdrawal: BuilderPendingWithdrawal {
                    amount: index as u64 + 1,
                    builder_index,
                    ..Default::default()
                },
                weight,
                ..Default::default()
            };
        }
    });
    assert_eq!(upgrade.additional_withdrawals.len(), 1);
    assert_eq!(upgrade.additional_withdrawals[0].amount, 2);
    assert_eq!(upgrade.payments[0].weight, 0);
    assert_eq!(upgrade.payments[1].withdrawal.amount, 0);
    assert_eq!(upgrade.payments[2].withdrawal.amount, 3);
}

fn deposit(pubkey: [u8; 48]) -> PendingDeposit {
    PendingDeposit {
        pubkey,
        withdrawal_credentials: Withdrawals::eth1(&[9; 20]),
        amount: ETH,
        signature: [3; 96],
        slot: FINALIZED,
    }
}

#[test]
fn existing_validator_deposit_follows_the_upgraded_key() {
    let upgrade = plan(2, |v| {
        register(v, 0, 64);
        for id in [1, 2] {
            v.pending.deposits.push(deposit([id; 48]));
        }
    });
    for (d, v) in upgrade.deposits.iter().zip(&upgrade.validators) {
        assert_eq!(d.pubkey, xmss_pubkey_padded(&v.pubkey));
        assert_eq!(d.signature, [3; 96]);
    }
    assert_eq!(upgrade.deposits.len(), 2);
}

#[test]
fn new_bls_deposit_stays_queued() {
    let upgrade = plan(1, |v| v.pending.deposits.push(deposit([9; 48])));
    assert_eq!(upgrade.deposits[0].pubkey, [9; 48]);
}

#[test]
fn unknown_xmss_deposit_is_dropped() {
    let upgrade = plan(1, |v| v.pending.deposits.push(deposit(xmss_pubkey_padded(&[9; 40]))));
    assert!(upgrade.deposits.is_empty());
}

#[test]
fn duties_preserve_only_the_heze_prefix_and_exclude_exited_validators() {
    let cfg = SpecConfig::reference();
    let mut state = heze(0);
    state.validators = ValidatorsGroup::new(
        FinalizedValidators::try_new_xmss(&[]).unwrap(),
        HashFormat::Progressive,
    );
    let mut fork = state.fresh_fork_writer();
    let mut epoch = fork.epoch.roll_fresh();
    let mut previous = zeroed_ptc_window();
    for row in previous.iter_mut() {
        row.fill(99);
    }
    epoch.set_ptc_window(previous);
    epoch.state_mut().fork = IzarUpgrade::fork(&cfg, &epoch.reader(), CURRENT);
    for i in 0..=SLOTS_PER_EPOCH {
        let index = fork.view.append_xmss_validator(
            xmss_pubkey_padded(&[i as u8 + 1; 40]),
            [1; 40],
            [1; 20],
            MIN_ACTIVATION_BALANCE,
        );
        fork.view.validators.set_activation_epoch(index, 0);
        fork.view.validators.set_effective_balance(index, MIN_ACTIVATION_BALANCE);
    }
    fork.view.validators.set_exit_epoch(0, CURRENT);
    let duties = UpgradeDuties::compute(&cfg, &fork.view, &epoch.reader());
    assert_eq!(duties.tail.core_entry_balance, 0);
    assert_eq!(duties.tail.get(CURRENT - 1).unwrap().indices().count(), 0);
    for e in CURRENT..=CURRENT + 1 {
        let set = duties.tail.get(e).unwrap();
        assert_eq!(set.indices().count(), SLOTS_PER_EPOCH as usize);
        assert!(set.indices().all(|i| i != 0));
    }
    assert!(duties.proposers.iter().all(|i| (1..=SLOTS_PER_EPOCH).contains(i)));
    for (offset, row) in duties.window.iter().enumerate() {
        if offset < SLOTS_PER_EPOCH as usize {
            assert_eq!(row[..PTC_SIZE_PQ], [99; PTC_SIZE_PQ]);
        } else {
            assert!(row[..PTC_SIZE_PQ].iter().all(|i| (1..=SLOTS_PER_EPOCH).contains(i)));
        }
        assert!(row[PTC_SIZE_PQ..].iter().all(|&i| i == 0));
    }
}

#[test]
fn target_losing_its_registration_leaves_the_source_untouched() {
    let upgrade = plan(2, |view| {
        register(view, 0, 64);
        view.pq_registrations
            .validators
            .register(ValidatorPqRegistration::consolidation(1, 0, FINALIZED));
        view.pq_registrations.validators.remove(&0);
    });
    assert_eq!(upgrade.validators[1].balance, MIN_ACTIVATION_BALANCE);
    assert_eq!(upgrade.validators[1].exit_epoch, CURRENT);
}

#[test]
fn partial_consolidation_does_not_increase_the_sources_effective_balance() {
    let upgrade = plan(2, |view| {
        register(view, 0, 48);
        view.balances.set(1, 64 * ETH);
        view.pq_registrations
            .validators
            .register(ValidatorPqRegistration::consolidation(1, 0, FINALIZED));
    });
    assert_eq!(upgrade.validators[1].balance, 48 * ETH);
    assert_eq!(upgrade.validators[1].effective_balance, MIN_ACTIVATION_BALANCE);
}
