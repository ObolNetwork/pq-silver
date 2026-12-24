use silver_beacon_state_data::{
    BeaconState, Builder, BuilderPendingWithdrawal, BuilderPqRegistration, Checkpoint, EpochState,
    EpochStateFinalized, FAR_FUTURE_EPOCH, FinalizedValidators, HashFormat, PendingConsolidation,
    ValSeed, ValidatorPqRegistration, ValidatorsGroup, Withdrawals, gloas::zeroed_ptc_window,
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
    let cfg = SpecConfig::reference();
    let mut state = BeaconState::for_test(
        EpochStateFinalized::from_state(EpochState {
            fork: Fork { current_version: cfg.heze_fork_version, ..Default::default() },
            finalized_checkpoint: Checkpoint {
                epoch: FINALIZED / SLOTS_PER_EPOCH,
                ..Default::default()
            },
            ..Default::default()
        }),
        &seeds,
        CURRENT * SLOTS_PER_EPOCH,
    );
    state.immutable.gloas_fork_version = cfg.gloas_fork_version;
    state.immutable.heze_fork_version = cfg.heze_fork_version;
    state.immutable.pq_fork_version = cfg.pq_fork_version;
    state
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
fn legacy_exits_enforce_the_withdrawal_delay() {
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
    assert_eq!(upgrade.validators[1].withdrawable_epoch, v.withdrawable_epoch);
}

#[test]
fn slashed_validator_keeps_both_epochs() {
    let upgrade = plan(1, |v| v.validators.set_slashed(0, true));
    assert_eq!(upgrade.validators[0].withdrawable_epoch, FAR_FUTURE_EPOCH);
    assert_eq!(upgrade.validators[0].exit_epoch, FAR_FUTURE_EPOCH);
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
fn exiting_registrant_keeps_its_key_but_cannot_receive_a_consolidation() {
    let upgrade = plan(2, |v| {
        register(v, 0, 64);
        v.validators.set_exit_epoch(0, CURRENT + 2);
        v.pending.consolidations.push(PendingConsolidation { source_index: 1, target_index: 0 });
    });
    assert_eq!(upgrade.validators[0].pubkey, [10; 40]);
    assert_eq!(upgrade.validators[0].exit_epoch, CURRENT + 2);
    assert_eq!(upgrade.validators[0].balance, 32 * ETH);
}

#[test]
fn pending_consolidations_precede_registrations_in_list_order() {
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
    assert_eq!(balances, [80 * ETH, 32 * ETH + 1, 16 * ETH, 32 * ETH, 0]);
}

#[test]
fn pending_withdrawals_lock_stake_before_legacy_withdrawals_are_dropped() {
    let upgrade = plan(3, |v| {
        register(v, 0, 128);
        v.validators.set_exit_epoch(1, CURRENT + 1);
        v.pending.consolidations.push(PendingConsolidation { source_index: 1, target_index: 0 });
        v.validators.set_exit_epoch(2, CURRENT + 1);
        v.pq_registrations
            .validators
            .register(ValidatorPqRegistration::consolidation(2, 0, FINALIZED));
        for (index, amount) in [(1, 5), (0, 3), (1, 2)] {
            v.pending.partial_withdrawals.push(PendingPartialWithdrawal {
                index,
                amount: amount * ETH,
                withdrawable_epoch: CURRENT + 2,
            });
        }
    });
    assert_eq!(upgrade.validators[0].balance, 57 * ETH);
    assert_eq!(upgrade.validators[1].balance, 7 * ETH);
    assert_eq!(upgrade.validators[2].balance, 32 * ETH);
    assert_eq!(upgrade.partial_withdrawals.len(), 1);
    assert_eq!(upgrade.partial_withdrawals[0].index, 0);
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
fn pending_consolidations_keep_queue_order_and_skip_ineligible_pairs() {
    let upgrade = plan(5, |v| {
        register(v, 0, 72);
        v.validators.set_slashed(3, true);
        for (source_index, target_index) in [(3, 0), (2, 0), (4, 3), (1, 0)] {
            v.pending.consolidations.push(PendingConsolidation { source_index, target_index });
        }
    });
    assert_eq!(upgrade.validators[2].balance, 0);
    assert_eq!(upgrade.validators[1].balance, 24 * ETH);
    assert_eq!(upgrade.validators[3].balance, 32 * ETH);
    assert_eq!(upgrade.validators[4].balance, 32 * ETH);
}

#[test]
fn full_target_consumes_the_request_without_moving_stake() {
    let upgrade = plan(2, |v| {
        register(v, 0, 32);
        v.pending.consolidations.push(PendingConsolidation { source_index: 1, target_index: 0 });
    });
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
fn unfinalized_builder_keys_count_unless_the_builder_is_exiting() {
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
            pq_data: [6; 40],
            slot: FINALIZED,
        });
        v.builders.set_withdrawable_epoch(2, CURRENT + 2);
    });
    assert_eq!(upgrade.builders[0].pubkey, legacy_xmss_pubkey(&[1; 48]));
    assert_eq!(upgrade.builders[0].withdrawable_epoch, CURRENT);
    assert_eq!(upgrade.builders[1].pubkey, [5; 40]);
    assert_eq!(upgrade.builders[1].withdrawable_epoch, FAR_FUTURE_EPOCH);
    assert_eq!(upgrade.builders[2].pubkey, legacy_xmss_pubkey(&[3; 48]));
    assert_eq!(upgrade.builders[2].withdrawable_epoch, CURRENT);
}

#[test]
fn builder_quorum_uses_heze_active_balance() {
    let mut state = heze(3);
    let mut fork = state.fresh_fork_writer();
    {
        let v = &mut fork.view;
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
        *v.slot.epoch_balances_mut() = sweep_epoch_balances(v, CURRENT);
        let quorum = 64 * ETH / SLOTS_PER_EPOCH * 6 / 10;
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
    }
    let upgrade = IzarUpgrade::compute(&SpecConfig::reference(), &fork.view, &fork.epoch_view());
    upgrade.apply(&mut fork.view);
    let withdrawals = fork.view.pending.builder_withdrawals.reader();
    assert_eq!(withdrawals.len(), 1);
    assert_eq!(withdrawals.get(0).amount, 2);
    let payments = &fork.view.slot.state().builder_pending_payments;
    assert_eq!(payments[0].weight, 0);
    assert_eq!(payments[1].withdrawal.amount, 0);
    assert_eq!(payments[2].withdrawal.amount, 3);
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
            assert_eq!(row[..PTC_SIZE_IZAR], [99; PTC_SIZE_IZAR]);
        } else {
            assert!(row[..PTC_SIZE_IZAR].iter().all(|i| (1..=SLOTS_PER_EPOCH).contains(i)));
        }
        assert!(row[PTC_SIZE_IZAR..].iter().all(|&i| i == 0));
    }
}

#[test]
fn target_overwriting_its_registration_after_finality_leaves_the_source_untouched() {
    let upgrade = plan(2, |view| {
        register(view, 0, 64);
        view.pq_registrations
            .validators
            .register(ValidatorPqRegistration::consolidation(1, 0, FINALIZED));
        view.pq_registrations.validators.register(ValidatorPqRegistration::own(
            0,
            [8; 80],
            64,
            FINALIZED + 1,
        ));
    });
    assert_eq!(upgrade.validators[1].balance, MIN_ACTIVATION_BALANCE);
    assert_eq!(upgrade.validators[1].exit_epoch, CURRENT);
}

#[test]
fn effective_balance_updates_apply_hysteresis_after_consolidation() {
    let mut state = heze(3);
    let mut fork = state.fresh_fork_writer();
    register(&mut fork.view, 0, 64);
    fork.view.balances.set(1, ETH);
    fork.view.balances.set(2, 20 * ETH);
    fork.view
        .pq_registrations
        .validators
        .register(ValidatorPqRegistration::consolidation(1, 0, FINALIZED));
    let upgrade = IzarUpgrade::compute(&SpecConfig::reference(), &fork.view, &fork.epoch_view());
    upgrade.apply(&mut fork.view);
    assert_eq!(fork.view.balances.get(0), 33 * ETH);
    assert_eq!(fork.view.validators.effective_balance(0), 32 * ETH);
    assert_eq!(fork.view.validators.effective_balance(1), 0);
    assert_eq!(fork.view.validators.effective_balance(2), 20 * ETH);
}

#[test]
fn izar_survives_finalization_and_checkpoint_reload() {
    use crate::ssz_hash::hash_tree_root_state;
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    cfg.heze_fork_epoch = 1;
    cfg.pq_fork_epoch = CURRENT;
    let mut state = heze(SLOTS_PER_EPOCH as usize + 1);
    state.immutable.pq_fork_epoch = CURRENT;
    let mut fork = state.fresh_fork_writer();
    // The synthetic base leaves the historical summaries root uninitialized.
    let mut longtail = fork.longtail.roll_fresh();
    longtail.push_historical_summary(Default::default());
    fork.longtail_idx = Some(longtail.commit());
    fork.view.adopt_gloas();
    for i in 1..=SLOTS_PER_EPOCH {
        register(&mut fork.view, i, 64);
    }
    fork.view
        .pending
        .consolidations
        .push(PendingConsolidation { source_index: 0, target_index: 1 });
    fork.view.pending.deposits.push(deposit([2; 48]));
    let mut epoch = fork.epoch.roll_fresh();
    upgrade_to_izar(&cfg, &mut fork.view, &mut epoch);
    fork.epoch_idx = Some(epoch.commit());
    assert_eq!(fork.epoch_view().ptc_window().committee_size(), PTC_SIZE_IZAR);
    assert_eq!(fork.view.validators.exit_epoch(0), CURRENT);
    assert_eq!(fork.view.validators.effective_balance(1), 64 * ETH);
    assert_eq!(fork.view.balances.get(0), 0);
    assert_eq!(fork.view.pending.consolidations.reader().len(), 0);
    assert_eq!(fork.view.pending.deposits.reader().get(0).pubkey, xmss_pubkey_padded(&[11; 40]));
    let root = hash_tree_root_state(&fork.read());
    let mut sid = fork.commit();
    state.finalize(sid, [&mut sid]);
    assert_eq!(hash_tree_root_state(&state.fresh_fork_writer().read()), root);
    let mut bytes = Vec::new();
    state.encode_ssz(&mut bytes).unwrap();
    let mut decoded = BeaconState::decompose(&bytes, &cfg, None).unwrap();
    assert_eq!(hash_tree_root_state(&decoded.fresh_fork_writer().read()), root);
}

#[test]
fn simultaneous_activations_apply_heze_before_izar() {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    cfg.heze_fork_epoch = CURRENT;
    cfg.pq_fork_epoch = CURRENT;
    let mut state = heze(1);
    state.immutable.pq_fork_epoch = CURRENT;
    let mut fork = state.fresh_fork_writer();
    fork.view.adopt_gloas();
    fork.view.slot.state_mut().eth1_deposit_index = 123;
    let mut epoch = fork.epoch.roll_fresh();
    epoch.state_mut().fork.current_version = cfg.gloas_fork_version;
    crate::stf::block::maybe_upgrade_fork(
        &cfg,
        &mut fork.view,
        &mut epoch,
        &mut Default::default(),
    );
    assert_eq!(fork.view.slot.state().eth1_deposit_index, 0);
    assert_eq!(epoch.reader().fork().previous_version, cfg.heze_fork_version);
    assert_eq!(epoch.reader().fork().current_version, cfg.pq_fork_version);
}

#[cfg(feature = "ef_tests")]
#[test]
fn first_signed_izar_block_on_a_heze_parent() {
    use silver_beacon_state_data::{
        BUILDER_INDEX_SELF_BUILD, BeaconBlockHeader, BodyFork, BodyOffsets, ExecutionPayloadBid,
        bls, hash_tree_root_block_header, pq_variant::test_signing::SecretKey,
    };
    use silver_common::ssz_hash::HashedBody;
    use silver_ssz::{
        block_body::BeaconBlockBodyPq,
        ssz_hash_gloas::EMPTY_EXECUTION_REQUESTS_HEZE,
        ssz_view::{BEACON_BLOCK_FIXED, SIGNED_PQ_FIXED, VRF_PROOF_SIZE, XMSS_SIGNATURE_SIZE},
    };

    use crate::stf;

    let cfg = SpecConfig {
        gloas_fork_epoch: 0,
        heze_fork_epoch: 1,
        pq_fork_epoch: CURRENT,
        ..SpecConfig::reference()
    };
    let slot = CURRENT * SLOTS_PER_EPOCH;
    // SHAKE256-40 root of the all-zero proof for the first slot of epoch five.
    let vrf = hex::decode(match slot {
        160 => "34b5e4b40025f6debf698d2e91e5535b17a3af8c7dcdca3e43f742a491b613d825e7cf2ca231b364",
        40 => "72f2e49823f0d6440d7ef90923e13fdc81ae0352175e7925b2e65dcc6bc6c18dc49da1bce90d7cc1",
        _ => unreachable!(),
    })
    .unwrap();
    let mut state = heze(SLOTS_PER_EPOCH as usize + 1);
    state.immutable.pq_fork_epoch = CURRENT;
    let mut parent = state.fresh_fork_writer();
    parent.view.adopt_gloas();
    let head = parent.view.slot.state_mut();
    head.slot = slot - 1;
    head.latest_block_header.slot = slot - 1;
    head.latest_block_header.state_root = [1; 32];
    head.latest_execution_payload_bid.slot = slot - 1;
    head.latest_execution_payload_bid.block_hash = [1; 32];
    let parent_root = hash_tree_root_block_header(&head.latest_block_header);
    let keys: Vec<_> = (1..=SLOTS_PER_EPOCH).map(|i| SecretKey::new(&[i as u8; 32])).collect();
    for (i, key) in keys.iter().enumerate() {
        let mut data = [0; 80];
        data[..40].copy_from_slice(&key.public_key());
        data[40..].copy_from_slice(&vrf);
        parent.view.pq_registrations.validators.register(ValidatorPqRegistration::own(
            i as u64 + 1,
            data,
            64,
            FINALIZED,
        ));
    }
    let parent_id = parent.commit();
    let mut next = state.fork_writer(parent_id);
    let mut scratch = stf::StfScratch::new(0);
    stf::process_slots(&cfg, &mut next, slot, &mut scratch);
    let proposer_index = next.epoch_view().proposer_at(0).unwrap();
    assert_ne!(proposer_index, 0, "the Heze lookahead must be replaced");
    let mut bid = Vec::new();
    ExecutionPayloadBid {
        slot,
        parent_block_root: parent_root,
        block_hash: [2; 32],
        prev_randao: next.view.randao_mixes.at_epoch(CURRENT),
        builder_index: BUILDER_INDEX_SELF_BUILD,
        ..Default::default()
    }
    .write_signed_ssz(&[0; XMSS_SIGNATURE_SIZE], &mut bid);
    let body = BeaconBlockBodyPq {
        randao_reveal: &[0; VRF_PROOF_SIZE],
        graffiti: &[0; 32],
        proposer_slashings: &[],
        attester_slashings: &[],
        attestations: &[],
        signed_execution_payload_bid: &bid,
        parent_execution_requests: &EMPTY_EXECUTION_REQUESTS_HEZE,
        tail: &[],
    };
    let mut bytes = vec![0; body.ssz_len()];
    body.encode(&mut bytes);
    let body = BodyOffsets::new(&bytes, BodyFork::Pq).unwrap();
    let HashedBody { root: body_root, fork } = HashedBody::of(&body);
    let mut header =
        BeaconBlockHeader { slot, proposer_index, parent_root, body_root, ..Default::default() };
    let (mut curr, mut prev) = (Vec::new(), Vec::new());
    let shuffling = stf::ShufflingRef::build(&next.read(), CURRENT, &mut curr, &mut prev);
    let input =
        stf::BlockInput { header: &header, block_root: [0; 32], body, fork, shuffling: &shuffling };
    header.state_root = stf::post_state_root_unchecked(
        &cfg,
        &mut next,
        &input,
        &mut scratch,
        &mut Default::default(),
    )
    .unwrap();
    let domain = bls::compute_domain(bls::DOMAIN_BEACON_PROPOSER, cfg.pq_fork_version, &[0; 32]);
    let signing_root = bls::compute_signing_root(&hash_tree_root_block_header(&header), &domain);
    let mut signed = (SIGNED_PQ_FIXED as u32).to_le_bytes().to_vec();
    signed.extend_from_slice(&keys[proposer_index as usize - 1].sign(&signing_root, 1));
    signed.extend_from_slice(&slot.to_le_bytes());
    signed.extend_from_slice(&proposer_index.to_le_bytes());
    signed.extend_from_slice(&parent_root);
    signed.extend_from_slice(&header.state_root);
    signed.extend_from_slice(&(BEACON_BLOCK_FIXED as u32).to_le_bytes());
    signed.extend_from_slice(&bytes);
    let mut imported = state.fork_writer(parent_id);
    stf::apply_signed_block_debug(&cfg, &mut imported, &signed).unwrap();
    assert_eq!(imported.epoch_view().fork().current_version, cfg.pq_fork_version);
}
