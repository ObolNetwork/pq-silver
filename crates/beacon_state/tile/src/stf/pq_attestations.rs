//! PQ block operations. The signed case enters through the same signature
//! and transition passes as an imported block.
use silver_beacon_state_data::{
    B256, BUILDER_INDEX_SELF_BUILD, BeaconBlockHeader, BeaconState, BlockBodyError, BodyFork,
    BodyOffsets, EpochState, EpochStateFinalized, ExecutionPayloadBid, FinalizedValidators, Fork,
    HashFormat, MAX_ATTESTATION_SIGNATURES_PER_BLOCK, MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK,
    MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK, OperationKind, SLOTS_PER_EPOCH, Slot, SpecConfig,
    TIMELY_HEAD_FLAG, TIMELY_SOURCE_FLAG, TIMELY_TARGET_FLAG, ValSeed, ValidatorsGroup,
    bls::{self, SigBatch},
    pq::IZAR_FORK_VERSION,
    pq_variant::{AttestingSet, LANES, test_signing::SecretKey},
};
use silver_ssz::{
    block_body::BeaconBlockBodyPq,
    ssz_hash::BlockFork,
    ssz_hash_gloas::EMPTY_EXECUTION_REQUESTS_HEZE,
    ssz_view::{
        ATTESTATION_DATA_SIZE, ATTESTATION_PQ_FIXED, INDEXED_ATTESTATION_PQ_FIXED, VRF_PROOF_SIZE,
        XMSS_PUBKEY_SIZE, XMSS_SIGNATURE_SIZE,
    },
};

use super::{
    BlockAttestations, BlockInput, BlockVotes, EpochShuffling, ShufflingRef, StfScratch, VoteBatch,
    process_attester_slashings, process_block_body,
};
use crate::{
    Error,
    error::{AttestationError, AttesterSlashingError, BlockError},
    ssz_hash,
};

const BALANCE: u64 = 32_000_000_000;
const SPE: usize = SLOTS_PER_EPOCH as usize;
const HEAD: B256 = [0xab; 32];

fn state(slot: Slot, n: usize) -> BeaconState {
    let epoch = EpochStateFinalized::from_state(EpochState {
        fork: Fork {
            current_version: IZAR_FORK_VERSION,
            previous_version: IZAR_FORK_VERSION,
            epoch: 0,
        },
        ..Default::default()
    });
    let seeds: Vec<_> = (0..n)
        .map(|_| ValSeed {
            activation_epoch: 0,
            balance: BALANCE,
            effective_balance: BALANCE,
            ..Default::default()
        })
        .collect();
    let mut state = BeaconState::for_test(epoch, &seeds, slot);
    state.immutable.pq_fork_epoch = 0;
    state
}

fn list(items: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offset = items.len() * 4;
    for item in items {
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += item.len();
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn data(slot: Slot, head: B256) -> [u8; ATTESTATION_DATA_SIZE] {
    let mut out = [0; ATTESTATION_DATA_SIZE];
    out[..8].copy_from_slice(&slot.to_le_bytes());
    out[16..48].copy_from_slice(&head);
    out[88..96].copy_from_slice(&(slot / SLOTS_PER_EPOCH).to_le_bytes());
    out
}

fn vote(slot: Slot, committees: u8, len: usize, participants: &[usize]) -> Vec<u8> {
    let sig_at = ATTESTATION_PQ_FIXED + len / 8 + 1;
    let mut out = vec![0; sig_at + participants.len() * XMSS_SIGNATURE_SIZE];
    out[..4].copy_from_slice(&(ATTESTATION_PQ_FIXED as u32).to_le_bytes());
    out[4..132].copy_from_slice(&data(slot, HEAD));
    out[132..136].copy_from_slice(&(sig_at as u32).to_le_bytes());
    out[136] = committees;
    for &i in participants.iter().chain([&len]) {
        out[ATTESTATION_PQ_FIXED + i / 8] |= 1 << (i % 8);
    }
    out
}

fn indexed(head: B256, indices: &[u64]) -> Vec<u8> {
    let sig_at = INDEXED_ATTESTATION_PQ_FIXED + indices.len() * 8;
    let mut out = vec![0; sig_at + indices.len() * XMSS_SIGNATURE_SIZE];
    out[..4].copy_from_slice(&(INDEXED_ATTESTATION_PQ_FIXED as u32).to_le_bytes());
    out[4..132].copy_from_slice(&data(0, head));
    out[132..136].copy_from_slice(&(sig_at as u32).to_le_bytes());
    let (values, _) = out[INDEXED_ATTESTATION_PQ_FIXED..sig_at].as_chunks_mut::<8>();
    for (chunk, vi) in values.iter_mut().zip(indices) {
        *chunk = vi.to_le_bytes();
    }
    out
}

fn sign(att: &mut [u8], keys: &[SecretKey], indices: &[usize], leaf: u32) {
    let domain = bls::compute_domain(bls::DOMAIN_BEACON_ATTESTER, IZAR_FORK_VERSION, &[0; 32]);
    let root = bls::compute_signing_root(&ssz_hash::hash_attestation_data(&att[4..132]), &domain);
    let offset = u32::from_le_bytes(att[132..136].try_into().unwrap()) as usize;
    let (signatures, _) = att[offset..].as_chunks_mut::<XMSS_SIGNATURE_SIZE>();
    assert_eq!(signatures.len(), indices.len());
    for (sig, &vi) in signatures.iter_mut().zip(indices) {
        *sig = keys[vi - 1].sign(&root, leaf);
    }
}

fn body(votes: &[&[u8]], evidence: &[&[u8]]) -> Vec<u8> {
    let mut signed = Vec::new();
    ExecutionPayloadBid {
        slot: 12,
        parent_block_root: HEAD,
        block_hash: [0xcd; 32],
        builder_index: BUILDER_INDEX_SELF_BUILD,
        ..Default::default()
    }
    .write_signed_ssz(&[0; XMSS_SIGNATURE_SIZE], &mut signed);
    let body = BeaconBlockBodyPq {
        randao_reveal: &[0; VRF_PROOF_SIZE],
        graffiti: &[0; 32],
        proposer_slashings: &[],
        attester_slashings: &list(evidence),
        attestations: &list(votes),
        signed_execution_payload_bid: &signed,
        parent_execution_requests: &EMPTY_EXECUTION_REQUESTS_HEZE,
        tail: &[],
    };
    let mut out = vec![0; body.ssz_len()];
    body.encode(&mut out);
    out
}

#[test]
fn pq_signed_block_after_skipped_slot() {
    // Each of the two committees has one signer, shuffled in reverse order.
    let mut shuffled: Vec<_> = (0..(2 * SPE) as u32).collect();
    shuffled.swap(2 * (10 % SPE), 3);
    shuffled.swap(2 * (10 % SPE) + 1, 2);
    let shuffling = ShufflingRef {
        curr: EpochShuffling::with_committees_per_slot(&shuffled, 2),
        prev: EpochShuffling::with_committees_per_slot(&[], 1),
    };
    // Side 1 of the slashing spans a full SIMD batch plus a partial batch.
    let keys: Vec<_> = (1..=LANES + 1).map(|seed| SecretKey::new(&[seed as u8; 32])).collect();
    // Three orbit seats and 26 active validators without a duty. This ratio
    // also detects scaling after instead of before applying flag weights.
    let n = shuffled.len() + 26;
    let mut state = state(12, n);
    // SHAKE256-40 root for slot 12 and an all-zero VRF proof.
    let vrf_root = hex::decode(
        "6e6f6e5e16926af8f63569951f16f63198669933fe5502dac52eb8ff5de8b43c81a08e79502e8091",
    )
    .unwrap();
    let mut records = Vec::new();
    for i in 0..n {
        let key = if (1..=keys.len()).contains(&i) {
            keys[i - 1].public_key()
        } else {
            [i as u8; XMSS_PUBKEY_SIZE]
        };
        records.push(0);
        records.extend_from_slice(&key);
        records.extend_from_slice(&vrf_root);
        records.extend_from_slice(&[0; 20]);
        records.extend_from_slice(&BALANCE.to_le_bytes());
        records.extend_from_slice(&BALANCE.to_le_bytes());
        records.push(u8::from(i == 1)); // already slashed
        for epoch in [0, 0, u64::MAX, u64::MAX] {
            records.extend_from_slice(&epoch.to_le_bytes());
        }
    }
    state.validators = ValidatorsGroup::new(
        FinalizedValidators::try_new_xmss(&records).unwrap(),
        HashFormat::Progressive,
    );
    let mut fork = state.fresh_fork_writer();
    let mut epoch = fork.epoch.roll_fresh();
    let orbit = vec![3, 5, 6];
    epoch.pq_tail_mut().set(AttestingSet {
        epoch: 12 / SLOTS_PER_EPOCH,
        core: shuffled.iter().copied().filter(|i| !orbit.contains(i)).collect(),
        orbit,
        orbit_candidate_count: 29,
    });
    fork.epoch_idx = Some(epoch.commit());
    fork.view.slot.epoch_balances_mut().set_pq_attesting_balance(shuffled.len() as u64 * BALANCE);
    fork.view.block_roots.set(10, HEAD);
    fork.view.block_roots.set(11, HEAD);
    fork.view.slot.state_mut().latest_execution_payload_bid.block_hash = [1; 32];
    let payment = SPE + 10 % SPE;
    fork.view.slot.state_mut().builder_pending_payments[payment].withdrawal.amount = 100;

    let mut att = vote(10, 3, 2, &[0, 1]);
    sign(&mut att, &keys, &[2, 3], 17);
    let mut a = indexed([1; 32], &(1..=keys.len() as u64).collect::<Vec<_>>());
    let mut b = indexed([2; 32], &[1, 2]);
    sign(&mut a, &keys, &(1..=keys.len()).collect::<Vec<_>>(), 41);
    sign(&mut b, &keys, &[1, 2], 92);
    let slashing = list(&[&a, &b]);
    let header = BeaconBlockHeader { slot: 12, ..Default::default() };
    let cfg = SpecConfig {
        gloas_fork_epoch: 0,
        heze_fork_epoch: 0,
        pq_fork_epoch: 0,
        ..SpecConfig::reference()
    };
    let mut process = |bytes: &[u8]| {
        let input = BlockInput {
            header: &header,
            block_root: [0; 32],
            body: BodyOffsets::new(bytes, BodyFork::Pq).unwrap(),
            fork: BlockFork::Pq,
            shuffling: &shuffling,
        };
        let mut out = BlockVotes::default();
        process_block_body(
            &cfg,
            &mut fork,
            &input,
            10,
            &mut StfScratch::new(0),
            Some(&mut SigBatch::new()),
            &mut out,
        )
        .map(|()| out)
    };

    let mut swapped = att.clone();
    let (first, second) = swapped[ATTESTATION_PQ_FIXED + 1..].split_at_mut(XMSS_SIGNATURE_SIZE);
    first.swap_with_slice(second);
    assert!(matches!(
        process(&body(&[&swapped], &[])),
        Err(Error::InvalidAttestation(AttestationError::BadSignature))
    ));
    // Corrupt the signer present only on side 1, then a signer on side 2.
    for offset in [8 + a.len() - 1, slashing.len() - 1] {
        let mut corrupted = slashing.clone();
        corrupted[offset] ^= 1;
        assert!(matches!(
            process(&body(&[], &[&corrupted])),
            Err(Error::InvalidAttesterSlashing(AttesterSlashingError::BadSignature))
        ));
    }

    let out = process(&body(&[&att, &att], &[&slashing])).unwrap();
    assert_eq!(out.slashed, [1, 2]);
    assert!(fork.view.validators.is_slashed(2));
    assert!(!fork.view.validators.is_slashed(3));
    assert_eq!(fork.view.slashings.get(12 / SPE), BALANCE);
    assert_eq!(fork.view.balances.get(2), BALANCE - BALANCE / cfg.min_slashing_penalty_quotient);
    let (group, indices) = out.votes.iter().next().unwrap();
    assert_eq!(indices, [2, 3, 2, 3]);
    assert_eq!(group.target.attestation_slot, 10);
    assert_eq!(group.target.block_root, HEAD);
    assert_eq!(group.target_root, [0; 32]);
    for vi in [2, 3] {
        assert_eq!(
            fork.view.current_participation.get(vi),
            TIMELY_SOURCE_FLAG | TIMELY_TARGET_FLAG
        );
    }
    assert_eq!(fork.view.slot.state().builder_pending_payments[payment].weight, 2 * BALANCE);
    let base = 32 * (64_000_000_000 / (n as u64 * BALANCE).isqrt());
    let expected = (base + base * 29 / 3) * (15 + 26) / 448 + BALANCE / 4096;
    assert_eq!(out.proposer_reward, expected);
    assert_eq!(fork.view.balances.get(0), BALANCE + expected);
}

#[test]
fn pq_block_signature_budgets_apply_before_verification_and_on_local_proposals() {
    let mut state = state(12, 1);
    let mut fork = state.fresh_fork_writer();
    let header = BeaconBlockHeader { slot: 12, ..Default::default() };
    let shuffling = ShufflingRef {
        curr: EpochShuffling::with_committees_per_slot(&[], 1),
        prev: EpochShuffling::with_committees_per_slot(&[], 1),
    };
    let mut reject = |bytes: &[u8], expected, limit| {
        let input = BlockInput {
            header: &header,
            block_root: [0; 32],
            body: BodyOffsets::new(bytes, BodyFork::Pq).unwrap(),
            fork: BlockFork::Pq,
            shuffling: &shuffling,
        };
        for batch in [None, Some(&mut SigBatch::new())] {
            let err = process_block_body(
                &SpecConfig::reference(),
                &mut fork,
                &input,
                10,
                &mut StfScratch::new(0),
                batch,
                &mut BlockVotes::default(),
            )
            .unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::InvalidBlock {
                        kind: BlockError::Body(BlockBodyError::OperationCountOutOfBounds { op, count, max }),
                        ..
                    } if op == expected && max == limit && count == limit + 1
                ),
                "{err:?}"
            );
        }
    };
    let cap = MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK;
    let first = indexed([1; 32], &(0..cap as u64).collect::<Vec<_>>());
    let second = indexed([2; 32], &[0]);
    reject(
        &body(&[], &[&list(&[&first, &second])]),
        OperationKind::AttesterSlashingSignatures,
        cap,
    );

    let cap = MAX_ATTESTATION_SIGNATURES_PER_BLOCK;
    let att = vote(10, 1, cap - 1, &(0..cap - 1).collect::<Vec<_>>());
    let slashing = list(&[&indexed([1; 32], &[0]), &second]);
    reject(&body(&[&att], &[&slashing]), OperationKind::AttestationSignatures, cap);
}

#[test]
fn pq_orbit_limit_counts_by_target_epoch_even_without_new_flags() {
    let cap = MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK;
    let len = cap + 1;
    let n = len * SPE;
    let mut state = state(SLOTS_PER_EPOCH + 1, n + cap);
    let mut fork = state.fresh_fork_writer();
    let mut epoch = fork.epoch.roll_fresh();
    // Validators 0..cap move from orbit to core. Validator cap moves the other way.
    let order: Vec<_> = (0..n as u32).collect();
    epoch.pq_tail_mut().set(AttestingSet {
        epoch: 0,
        core: order[cap..].to_vec(),
        orbit: order[..cap].to_vec(),
        orbit_candidate_count: 2 * cap as u64,
    });
    epoch.pq_tail_mut().set(AttestingSet {
        epoch: 1,
        core: order.iter().copied().filter(|&i| i != cap as u32).collect(),
        orbit: vec![cap as u32],
        orbit_candidate_count: 1 + cap as u64,
    });
    let shuffling = ShufflingRef {
        curr: EpochShuffling::with_committees_per_slot(&order, 1),
        prev: EpochShuffling::with_committees_per_slot(&order, 1),
    };
    let ops = BlockAttestations::new(
        &fork.view.slot,
        epoch.reader(),
        SLOTS_PER_EPOCH + 1,
        Some(SLOTS_PER_EPOCH),
        &shuffling,
    );
    let old = vote(0, 1, len, &(0..cap).collect::<Vec<_>>());
    let mut core = vote(SLOTS_PER_EPOCH, 1, len, &[0]);
    core[100..132].copy_from_slice(&HEAD);
    let orbit = vote(SLOTS_PER_EPOCH, 1, len, &[cap]);
    let mut scratch = StfScratch::new(0);
    let mut votes = VoteBatch::default();
    fork.view.block_roots.set(SPE as u32, HEAD);
    fork.view.slot.state_mut().builder_pending_payments[0].withdrawal.amount = 100;
    let accepted = list(&[&old, &core]);
    let reward = ops.process_body(&mut fork.view, &accepted, 0, &mut votes, &mut scratch).unwrap();
    let base = 32 * (64_000_000_000 / ((n + cap) as u64 * BALANCE).isqrt());
    assert_eq!(reward, base * cap as u64 * 2 * 26 / 448 + base * 56 / 448);
    assert_eq!(fork.view.previous_participation.get(0), TIMELY_TARGET_FLAG);
    assert_eq!(
        fork.view.current_participation.get(0),
        TIMELY_SOURCE_FLAG | TIMELY_TARGET_FLAG | TIMELY_HEAD_FLAG
    );
    assert_eq!(
        ops.process_body(&mut fork.view, &accepted, 0, &mut votes, &mut scratch).unwrap(),
        0
    );
    assert_eq!(fork.view.slot.state().builder_pending_payments[0].weight, cap as u64 * BALANCE);

    // The first two votes now have no new flags. The third adds exactly one
    // orbit signature, whether it is a new vote or repeats an old signer.
    let repeated = vote(0, 1, len, &[0]);
    let mut no_flags = repeated.clone();
    no_flags[100] = 1; // Late source and wrong target.
    for extra in [&orbit, &repeated, &no_flags] {
        let err = ops
            .process_body(&mut fork.view, &list(&[&old, &core, extra]), 0, &mut votes, &mut scratch)
            .unwrap_err();
        assert!(
            matches!(err, AttestationError::TooManyOrbitSignatures { count, max } if count == cap + 1 && max == cap)
        );
    }
}

#[test]
fn pq_attestation_validity_checks_apply_even_for_preverified_signatures() {
    let order: Vec<_> = (0..(2 * SPE) as u32).collect();
    let mut state = state(2, order.len());
    let mut fork = state.fresh_fork_writer();
    let mut epoch = fork.epoch.roll_fresh();
    epoch.pq_tail_mut().set(AttestingSet { core: order.clone(), ..Default::default() });
    let shuffling = ShufflingRef {
        curr: EpochShuffling::with_committees_per_slot(&order, 2),
        prev: EpochShuffling::with_committees_per_slot(&[], 1),
    };
    let ops = BlockAttestations::new(&fork.view.slot, epoch.reader(), 2, Some(1), &shuffling);
    let mut scratch = StfScratch::new(0);
    let mut reject = |att: &[u8]| {
        ops.process_body(&mut fork.view, &list(&[att]), 0, &mut VoteBatch::default(), &mut scratch)
            .unwrap_err()
    };

    assert!(matches!(
        reject(&vote(2, 1, 1, &[0])),
        AttestationError::InclusionDelayTooShort { .. }
    ));
    assert!(matches!(reject(&vote(1, 0, 1, &[0])), AttestationError::EmptyCommitteeBits));
    assert!(matches!(reject(&vote(1, 4, 1, &[0])), AttestationError::CommitteeBitsOverflow { .. }));
    assert!(matches!(reject(&vote(1, 3, 2, &[0])), AttestationError::EmptyCommittee));
    assert!(matches!(reject(&vote(1, 1, 2, &[0])), AttestationError::BitlistLenMismatch { .. }));
    let mut missing = vote(1, 1, 1, &[0]);
    missing.truncate(missing.len() - XMSS_SIGNATURE_SIZE);
    assert!(matches!(reject(&missing), AttestationError::Malformed { .. }));
    let mut mismatched = vote(1, 1, 1, &[0]);
    mismatched[92] = 1;
    assert!(matches!(reject(&mismatched), AttestationError::TargetEpochMismatch { .. }));
    let mut wrong_source = vote(1, 1, 1, &[0]);
    wrong_source[60] = 1;
    assert!(matches!(reject(&wrong_source), AttestationError::SourceMismatch { .. }));
    let mut wrong_payload = vote(0, 1, 1, &[0]);
    wrong_payload[12] = 1;
    assert!(matches!(reject(&wrong_payload), AttestationError::InvalidPayloadIndex { .. }));
}

#[test]
fn pq_slashing_requires_valid_indices_and_a_new_slashable_overlap() {
    let mut state = state(2, 4);
    let mut fork = state.fresh_fork_writer();
    let cfg = SpecConfig::reference();
    let mut apply = |a: &[u8], b: &[u8]| {
        let mut indices = Vec::new();
        process_attester_slashings(
            &mut fork.view,
            fork.epoch.view_opt(fork.epoch_idx),
            &cfg,
            &list(&[&list(&[a, b])]),
            &mut indices,
        )
        .map(|_| indices)
    };
    let a = indexed([1; 32], &[1, 2]);
    let b = indexed([2; 32], &[2, 3]);
    assert!(matches!(apply(&a, &a), Err(AttesterSlashingError::NotSlashableData)));
    assert!(matches!(
        apply(&a, &indexed(HEAD, &[])),
        Err(AttesterSlashingError::NoAttestingIndices)
    ));
    assert!(matches!(
        apply(&a, &indexed(HEAD, &[2, 1])),
        Err(AttesterSlashingError::IndicesNotSorted)
    ));
    assert!(matches!(
        apply(&a, &indexed(HEAD, &[2, 2])),
        Err(AttesterSlashingError::IndicesNotSorted)
    ));
    assert!(matches!(
        apply(&a, &indexed(HEAD, &[2, u64::MAX])),
        Err(AttesterSlashingError::ValidatorOutOfRange { .. })
    ));
    assert!(matches!(
        apply(&a, &indexed(HEAD, &[3])),
        Err(AttesterSlashingError::NoSlashedIntersection)
    ));
    assert!(matches!(
        apply(&a, &b[..b.len() - XMSS_SIGNATURE_SIZE]),
        Err(AttesterSlashingError::Malformed { .. })
    ));
    assert_eq!(apply(&a, &b).unwrap(), [2]);
    assert!(matches!(apply(&a, &b), Err(AttesterSlashingError::NoSlashedIntersection)));
}
