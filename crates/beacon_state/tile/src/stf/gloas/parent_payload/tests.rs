use hex::FromHex;
use silver_beacon_state_data::{
    BeaconState, BodyFork, BuilderPreregistration, EpochState, EpochStateFinalized,
    ExecutionPayloadBid, FinalizedValidators, Fork, ForkWriter, HashFormat,
    PREREGISTRATION_EXPIRY_EPOCHS, ValidatorPreregistration, ValidatorsGroup,
    pq::{PQ_FORK_VERSION, xmss_pubkey_padded},
};
use silver_ssz::{
    block_body::BeaconBlockBodyPq,
    ssz_view::{
        BUILDER_DEPOSIT_REQUEST_SIZE, BUILDER_EXIT_REQUEST_SIZE,
        BUILDER_PQ_REGISTRATION_REQUEST_SIZE, BUILDER_PREREGISTRATION_REQUEST_SIZE,
        CONSOLIDATION_REQUEST_SIZE, DEPOSIT_REQUEST_SIZE, SET_SWEEP_THRESHOLD_REQUEST_SIZE,
        VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE, VALIDATOR_PREREGISTRATION_REQUEST_SIZE,
        VOLUNTARY_EXIT_REQUEST_SIZE, VRF_PROOF_SIZE, WITHDRAWAL_REQUEST_SIZE, XMSS_SIGNATURE_SIZE,
    },
};

use super::*;

const PARENT_HASH: B256 = [0xab; 32];
const PARENT_SLOT: Slot = SLOTS_PER_EPOCH - 1;

fn state(pq_fork_epoch: u64) -> BeaconState {
    let epoch = EpochStateFinalized::from_state(EpochState {
        fork: Fork { current_version: PQ_FORK_VERSION, epoch: pq_fork_epoch, ..Default::default() },
        ..Default::default()
    });
    let mut state = BeaconState::for_test(epoch, &[], PARENT_SLOT + 1);
    state.validators = ValidatorsGroup::new(
        FinalizedValidators::try_new_xmss(&[]).unwrap(),
        HashFormat::Progressive,
    );
    state.immutable.pq_fork_epoch = pq_fork_epoch;
    state
}

fn process(
    fork: &mut ForkWriter,
    parent_block_hash: B256,
    execution_requests_root: B256,
    requests: &[u8],
) -> Result<(), E> {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    cfg.heze_fork_epoch = 0;
    cfg.pq_fork_epoch = fork.view.imm.pq_fork_epoch;
    cfg.shard_committee_period = 1;
    fork.view.slot.state_mut().latest_execution_payload_bid = ExecutionPayloadBid {
        block_hash: PARENT_HASH,
        slot: PARENT_SLOT,
        execution_requests_root,
        ..Default::default()
    };
    let mut bid = Vec::new();
    ExecutionPayloadBid { parent_block_hash, slot: PARENT_SLOT + 1, ..Default::default() }
        .write_signed_ssz(&[0; XMSS_SIGNATURE_SIZE], &mut bid);
    let body = BeaconBlockBodyPq {
        randao_reveal: &[0; VRF_PROOF_SIZE],
        graffiti: &[0; 32],
        proposer_slashings: &[],
        attester_slashings: &[],
        attestations: &[],
        signed_execution_payload_bid: &bid,
        parent_execution_requests: requests,
        tail: &[],
    };
    let mut bytes = vec![0; body.ssz_len()];
    body.encode(&mut bytes);
    let body = BodyOffsets::validated(&bytes, BodyFork::Pq).unwrap();
    let epoch = fork.epoch.view_opt(fork.epoch_idx);
    process_parent_execution_payload(&mut fork.view, &epoch, &cfg, &body, PARENT_SLOT)
}

fn orbit_requests() -> [Vec<u8>; 11] {
    let mut lists: [Vec<u8>; 11] = Default::default();
    lists[7] = [&[7; 40][..], &[0x17; 32], &[0x27; 40]].concat();
    lists[8] = [&[8; 40][..], &[0x18; 32]].concat();
    lists[9] = vec![9; 40];
    lists[10] = vec![10; SET_SWEEP_THRESHOLD_REQUEST_SIZE];
    lists
}

fn encode(lists: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut offset = (4 * lists.len()) as u32;
    for list in lists {
        bytes.extend_from_slice(&offset.to_le_bytes());
        offset += list.len() as u32;
    }
    bytes.extend(lists.iter().flatten());
    bytes
}

// Roots below come from the pq-orbit Python spec at 9954c20c.
#[test]
fn full_parent_commits_to_all_four_new_lists_before_applying_them() {
    let mut state = state(0);
    let mut fork = state.fresh_fork_writer();
    let index = fork.view.append_xmss_validator(xmss_pubkey_padded(&[9; 40]), [0; 40], [0; 20], 0);
    fork.view.validators.set_activation_epoch(index, 0);
    fork.view.validators.set_effective_balance(index, 32_000_000_000);
    fork.view.balances.set(index, 32_000_000_000);
    let root =
        B256::from_hex("9221a9c31677a0a39ed83843b15d28e28e6250fac384f6e4d64156ec332b7147").unwrap();
    for i in 7..=10 {
        let mut lists = orbit_requests();
        lists[i][0] ^= 1;
        assert!(matches!(
            process(&mut fork, PARENT_HASH, root, &encode(&lists)),
            Err(E::RequestsRootMismatch { expected, got }) if expected == root && got != root
        ));
    }
    assert!(!fork.view.slot.state().payload_available(PARENT_SLOT));
    assert!(fork.view.preregistrations.validators().reader().is_empty());
    assert!(fork.view.preregistrations.builders().reader().is_empty());
    assert_eq!(fork.view.validators.exit_epoch(index as usize), u64::MAX);

    process(&mut fork, PARENT_HASH, root, &encode(&orbit_requests())).unwrap();
    assert!(fork.view.slot.state().payload_available(PARENT_SLOT));
    assert_eq!(fork.view.slot.state().latest_block_hash, PARENT_HASH);
    let expiry_epoch = 1 + PREREGISTRATION_EXPIRY_EPOCHS;
    let registrations = fork.view.preregistrations.hashed_reader();
    assert_eq!(registrations.validators.iter().collect::<Vec<_>>(), [ValidatorPreregistration {
        pubkey: [7; 40],
        withdrawal_credentials: [0x17; 32],
        vrf_root: [0x27; 40],
        expiry_epoch,
    }]);
    assert_eq!(registrations.builders.iter().collect::<Vec<_>>(), [BuilderPreregistration {
        pubkey: [8; 40],
        withdrawal_credentials: [0x18; 32],
        expiry_epoch,
    }]);
    assert_ne!(fork.view.validators.exit_epoch(index as usize), u64::MAX);
}

#[test]
fn empty_parent_ignores_the_commitment_but_requires_all_eleven_lists_empty() {
    let mut state = state(0);
    let mut fork = state.fresh_fork_writer();
    let previous_hash = fork.view.slot.state().latest_block_hash;
    let empty_root =
        B256::from_hex("e66a5f7f5fe3d39e728d6fa244beb45fada1f16d1c4704220067381c03e6af6b").unwrap();
    let sizes = [
        DEPOSIT_REQUEST_SIZE,
        WITHDRAWAL_REQUEST_SIZE,
        CONSOLIDATION_REQUEST_SIZE,
        BUILDER_DEPOSIT_REQUEST_SIZE,
        BUILDER_EXIT_REQUEST_SIZE,
        VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE,
        BUILDER_PQ_REGISTRATION_REQUEST_SIZE,
        VALIDATOR_PREREGISTRATION_REQUEST_SIZE,
        BUILDER_PREREGISTRATION_REQUEST_SIZE,
        VOLUNTARY_EXIT_REQUEST_SIZE,
        SET_SWEEP_THRESHOLD_REQUEST_SIZE,
    ];
    for (i, size) in sizes.into_iter().enumerate() {
        let mut lists: [Vec<u8>; 11] = Default::default();
        lists[i] = vec![i as u8; size];
        let requests = encode(&lists);
        let Err(E::RequestsRootMismatch { got, .. }) =
            process(&mut fork, PARENT_HASH, empty_root, &requests)
        else {
            panic!("a full parent must commit to list {i}");
        };
        assert!(matches!(
            process(&mut fork, previous_hash, got, &requests),
            Err(E::EmptyParentHasRequests)
        ));
    }
    process(&mut fork, previous_hash, [0xff; 32], &EMPTY_EXECUTION_REQUESTS_PQ).unwrap();
    assert!(!fork.view.slot.state().payload_available(PARENT_SLOT));
    assert_eq!(fork.view.slot.state().latest_block_hash, previous_hash);
    process(&mut fork, PARENT_HASH, empty_root, &EMPTY_EXECUTION_REQUESTS_PQ).unwrap();
    assert!(fork.view.slot.state().payload_available(PARENT_SLOT));
}

#[test]
fn first_pq_block_checks_the_heze_root_and_forbids_each_new_list() {
    let mut state = state(1);
    let mut fork = state.fresh_fork_writer();
    let root =
        B256::from_hex("dc01b7dffa768ba6b08521604da3526439914e91415d8198d4a5c6f5e917cdd3").unwrap();
    let mut lists: [Vec<u8>; 11] = Default::default();
    lists[1] = vec![1; WITHDRAWAL_REQUEST_SIZE];
    let requests = encode(&lists);
    let pq_root = RequestsLayout::Pq.hash_tree_root(&requests);
    assert!(matches!(
        process(&mut fork, PARENT_HASH, pq_root, &requests),
        Err(E::RequestsRootMismatch { got, .. }) if got == root
    ));
    for i in 7..=10 {
        lists[i] = orbit_requests()[i].clone();
        assert!(matches!(
            process(&mut fork, PARENT_HASH, root, &encode(&lists)),
            Err(E::Malformed)
        ));
        lists[i].clear();
    }
    process(&mut fork, PARENT_HASH, root, &requests).unwrap();
    assert!(fork.view.slot.state().payload_available(PARENT_SLOT));
}

#[test]
fn heze_registrations_are_carried_without_replaying_them_at_izar() {
    let mut lists: [Vec<u8>; 11] = Default::default();
    lists[5] = vec![5; VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE];
    lists[6] = vec![6; BUILDER_PQ_REGISTRATION_REQUEST_SIZE];
    let pq = encode(&lists);
    let heze = encode(&lists[..7]);
    assert_eq!(&*RequestsLayout::Pq.to_layout(&heze), pq);
    for fork_epoch in [0, 1] {
        let mut state = state(fork_epoch);
        let mut fork = state.fresh_fork_writer();
        let root = if fork_epoch == 0 {
            ExecutionRequestsPqView::hash_tree_root(&pq)
        } else {
            ExecutionRequestsPqView::compute_pre_fork_execution_requests_root(&pq)
        };
        process(&mut fork, PARENT_HASH, root, &pq).unwrap();
        assert!(fork.view.pq_registrations.validators.reader().is_empty());
        assert!(fork.view.pq_registrations.builders.reader().is_empty());
    }
}

fn sweep(key: u8, address: u8, threshold: u64) -> Vec<u8> {
    [&[address; 20][..], &[key; 40], &threshold.to_le_bytes()].concat()
}

#[test]
fn only_authorized_whole_eth_thresholds_covering_the_balance_apply() {
    let mut state = state(0);
    let mut fork = state.fresh_fork_writer();
    let view = &mut fork.view;
    let eth = EFFECTIVE_BALANCE_INCREMENT;
    let initial = MIN_ACTIVATION_BALANCE + 8 * eth;
    let index = view.append_xmss_validator(xmss_pubkey_padded(&[1; 40]), [0; 40], [2; 20], initial);
    view.balances.set(index, MIN_ACTIVATION_BALANCE + 1);
    for request in [
        sweep(3, 2, MAX_EFFECTIVE_BALANCE_IZAR),
        sweep(1, 3, MAX_EFFECTIVE_BALANCE_IZAR),
        sweep(1, 2, initial),
        sweep(1, 2, MIN_ACTIVATION_BALANCE),
        sweep(1, 2, initial + 1),
        sweep(1, 2, MAX_EFFECTIVE_BALANCE_IZAR + eth),
    ] {
        process_set_sweep_threshold_request(view, request.as_slice().try_into().unwrap());
        assert_eq!(view.validators.reader().max_effective_balance(0), initial);
    }
    view.balances.set(index, 0);
    let too_low = sweep(1, 2, MIN_ACTIVATION_BALANCE - eth);
    process_set_sweep_threshold_request(view, too_low.as_slice().try_into().unwrap());
    assert_eq!(view.validators.reader().max_effective_balance(0), initial);
    view.balances.set(index, MIN_ACTIVATION_BALANCE);
    for threshold in [MAX_EFFECTIVE_BALANCE_IZAR, MIN_ACTIVATION_BALANCE] {
        let request = sweep(1, 2, threshold);
        process_set_sweep_threshold_request(view, request.as_slice().try_into().unwrap());
        assert_eq!(view.validators.reader().max_effective_balance(0), threshold);
    }
}

#[test]
fn sweep_thresholds_follow_voluntary_exits_and_apply_in_order() {
    let mut state = state(0);
    let mut fork = state.fresh_fork_writer();
    for key in [1, 2] {
        let index = fork.view.append_xmss_validator(
            xmss_pubkey_padded(&[key; 40]),
            [0; 40],
            [3; 20],
            MIN_ACTIVATION_BALANCE,
        );
        fork.view.validators.set_activation_epoch(index, 0);
        fork.view.validators.set_effective_balance(index, MIN_ACTIVATION_BALANCE);
        fork.view.balances.set(index, MIN_ACTIVATION_BALANCE);
    }
    let mut lists: [Vec<u8>; 11] = Default::default();
    lists[9] = vec![1; 40];
    let last = MIN_ACTIVATION_BALANCE + EFFECTIVE_BALANCE_INCREMENT;
    lists[10] = [
        sweep(1, 3, MAX_EFFECTIVE_BALANCE_IZAR),
        sweep(2, 3, MAX_EFFECTIVE_BALANCE_IZAR),
        sweep(2, 3, last),
    ]
    .concat();
    let requests = encode(&lists);
    process(&mut fork, PARENT_HASH, ExecutionRequestsPqView::hash_tree_root(&requests), &requests)
        .unwrap();
    let validators = fork.view.validators.reader();
    assert_ne!(validators.exit_epoch(0), FAR_FUTURE_EPOCH);
    assert_eq!(validators.max_effective_balance(0), MIN_ACTIVATION_BALANCE);
    assert_eq!(validators.max_effective_balance(1), last);
}
