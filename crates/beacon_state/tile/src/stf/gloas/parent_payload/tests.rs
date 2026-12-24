use silver_beacon_state_data::{
    B256, BeaconState, BodyFork, EpochState, EpochStateFinalized, ExecutionPayloadBid,
    FinalizedValidators, Fork, ForkWriter, HashFormat, ValidatorsGroup, pq::IZAR_FORK_VERSION,
};
use silver_ssz::{
    block_body::BeaconBlockBodyPq,
    ssz_view::{
        BUILDER_PQ_REGISTRATION_REQUEST_SIZE, VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE,
        VRF_PROOF_SIZE, XMSS_SIGNATURE_SIZE,
    },
};

use super::*;

const PARENT_HASH: B256 = [0xab; 32];
const PARENT_SLOT: Slot = SLOTS_PER_EPOCH - 1;

fn state(pq_fork_epoch: u64) -> BeaconState {
    let epoch = EpochStateFinalized::from_state(EpochState {
        fork: Fork {
            current_version: IZAR_FORK_VERSION,
            epoch: pq_fork_epoch,
            ..Default::default()
        },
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
    heze_fork_epoch: u64,
    execution_requests_root: B256,
    requests: &[u8],
) -> Result<(), E> {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    cfg.heze_fork_epoch = heze_fork_epoch;
    cfg.pq_fork_epoch = fork.view.imm.pq_fork_epoch;
    fork.view.slot.state_mut().latest_execution_payload_bid = ExecutionPayloadBid {
        block_hash: PARENT_HASH,
        slot: PARENT_SLOT,
        execution_requests_root,
        ..Default::default()
    };
    let mut bid = Vec::new();
    ExecutionPayloadBid {
        parent_block_hash: PARENT_HASH,
        slot: PARENT_SLOT + 1,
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
        parent_execution_requests: requests,
        tail: &[],
    };
    let mut bytes = vec![0; body.ssz_len()];
    body.encode(&mut bytes);
    let body = BodyOffsets::validated(&bytes, BodyFork::Pq).unwrap();
    let epoch = fork.epoch.view_opt(fork.epoch_idx);
    process_parent_execution_payload(&mut fork.view, &epoch, &cfg, &body, PARENT_SLOT)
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

#[test]
fn heze_registrations_are_carried_without_replaying_them_at_izar() {
    let mut lists: [Vec<u8>; 7] = Default::default();
    lists[5] = vec![5; VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE];
    lists[6] = vec![6; BUILDER_PQ_REGISTRATION_REQUEST_SIZE];
    let requests = encode(&lists);
    for fork_epoch in [0, 1] {
        let mut state = state(fork_epoch);
        let mut fork = state.fresh_fork_writer();
        let root = ExecutionRequestsView::hash_tree_root(&requests);
        process(&mut fork, 0, root, &requests).unwrap();
        assert!(fork.view.pq_registrations.validators.reader().is_empty());
        assert!(fork.view.pq_registrations.builders.reader().is_empty());
    }
}

#[test]
fn izar_genesis_without_a_heze_epoch_uses_the_seven_list_root() {
    let mut state = state(0);
    let mut fork = state.fresh_fork_writer();
    let requests = RequestsLayout::Heze;
    process(&mut fork, u64::MAX, requests.empty_root(), requests.empty()).unwrap();
}
