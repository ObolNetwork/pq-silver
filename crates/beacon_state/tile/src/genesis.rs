//! PQ genesis duty validation and the signed slot-zero block.
use std::io;

use silver_beacon_state_data::{
    B256, BeaconState, ForkWriter, PTC_SIZE_IZAR, SLOTS_PER_EPOCH, SlotState, SpecConfig,
    hash_tree_root_block_header, pq_variant::StateTail,
};
use silver_common::{
    block_root_pq,
    ssz_hash_gloas::EMPTY_EXECUTION_REQUESTS_HEZE,
    ssz_view::{BEACON_BLOCK_FIXED, SIGNED_PQ_FIXED, VRF_PROOF_SIZE, XMSS_SIGNATURE_SIZE},
};
use silver_ssz::block_body::BeaconBlockBodyPq;

use crate::{pq_variant, shuffling::MAX_EFFECTIVE_BALANCE, stf};

/// Check the supplied genesis without rewriting the checkpoint or its root.
pub fn validate_pq_genesis(state: &mut BeaconState, spec: &SpecConfig) -> io::Result<()> {
    if !state.is_finalized_pq() || state.slot_states.finalized_view().slot_number() != 0 {
        return Err(io::Error::other("expected a PQ genesis state"));
    }
    let fork = state.fresh_fork_writer();
    validate_attesting_sets(&fork, spec)?;
    let epoch = fork.epoch_view();
    let balances: Vec<_> = fork.view.validators.iter_effective_balances().collect();
    if balances.iter().any(|&balance| balance > MAX_EFFECTIVE_BALANCE) {
        return Err(io::Error::other("invalid effective balance at PQ genesis"));
    }
    let mut candidates = Vec::new();
    let (lookahead, _) =
        epoch.state().proposer_lookahead.as_chunks::<{ SLOTS_PER_EPOCH as usize }>();
    for (at, supplied) in lookahead.iter().enumerate() {
        let set = epoch.pq_tail().get(at as u64).expect("validated genesis attesting sets");
        if set.core.len() + set.orbit.len() < SLOTS_PER_EPOCH as usize {
            return Err(io::Error::other("PQ genesis lacks attesters for every slot's PTC"));
        }
        let expected = stf::get_beacon_proposer_indices(
            &fork.view,
            &epoch,
            at as u64,
            &mut candidates,
            &balances,
        );
        if *supplied != expected {
            return Err(io::Error::other(format!(
                "PQ genesis proposer lookahead mismatch at epoch {at}"
            )));
        }
    }

    // initialize_ptc_window starts with a full zero previous epoch.
    let expected = stf::build_ptc_window(&fork.view, Some(epoch.pq_tail()));
    let supplied = epoch.ptc_window();
    if supplied.committee_size() != PTC_SIZE_IZAR ||
        supplied
            .committees()
            .iter()
            .zip(expected.iter())
            .any(|(a, b)| a[..PTC_SIZE_IZAR] != b[..PTC_SIZE_IZAR])
    {
        return Err(io::Error::other("PQ genesis PTC window mismatch"));
    }
    Ok(())
}

pub(crate) fn validate_attesting_sets(fork: &ForkWriter, spec: &SpecConfig) -> io::Result<()> {
    let mut expected = StateTail::default();
    stf::initialize_attesting_sets(
        spec,
        &fork.view.validators.reader(),
        &fork.view.randao_mixes.reader(),
        0,
        &mut expected,
    );
    if fork.epoch_view().pq_tail() != &expected {
        return Err(io::Error::other("PQ genesis attesting sets or core entry balance mismatch"));
    }
    Ok(())
}

pub fn signed_genesis_block(state: &SlotState, state_root: B256) -> io::Result<Vec<u8>> {
    if state.slot != 0 {
        return Err(io::Error::other("genesis block requires a slot-zero state"));
    }
    let mut signed_bid = Vec::new();
    state.latest_execution_payload_bid.write_signed_ssz(&[0; XMSS_SIGNATURE_SIZE], &mut signed_bid);
    let body = BeaconBlockBodyPq {
        randao_reveal: &[0; VRF_PROOF_SIZE],
        graffiti: &[0; 32],
        proposer_slashings: &[],
        attester_slashings: &[],
        attestations: &[],
        signed_execution_payload_bid: &signed_bid,
        parent_execution_requests: &EMPTY_EXECUTION_REQUESTS_HEZE,
        tail: pq_variant::genesis_body_tail(),
    };
    let mut signed = vec![0; SIGNED_PQ_FIXED + BEACON_BLOCK_FIXED + body.ssz_len()];
    signed[..4].copy_from_slice(&(SIGNED_PQ_FIXED as u32).to_le_bytes());
    let message = &mut signed[SIGNED_PQ_FIXED..];
    message[48..80].copy_from_slice(&state_root);
    message[80..84].copy_from_slice(&(BEACON_BLOCK_FIXED as u32).to_le_bytes());
    body.encode(&mut message[BEACON_BLOCK_FIXED..]);

    let mut header = state.latest_block_header;
    header.state_root = state_root;
    if block_root_pq(&signed) != hash_tree_root_block_header(&header) {
        return Err(io::Error::other("PQ genesis block does not match the genesis state's header"));
    }
    Ok(signed)
}
