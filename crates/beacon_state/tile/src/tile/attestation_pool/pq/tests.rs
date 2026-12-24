use silver_beacon_state_data::{
    Checkpoint, EpochState, EpochStateFinalized, Fork, MAX_ATTESTATION_SIGNATURES_PER_BLOCK,
    MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK, ShufflingId, TIMELY_HEAD_FLAG, TIMELY_TARGET_FLAG,
    ValSeed,
    pq::{IZAR_FORK_VERSION, xmss_pubkey_padded},
    pq_variant::{AttestingSet, test_signing::SecretKey},
    xmss::SignatureCheck,
};
use silver_common::{
    IngestionTime,
    ssz_hash::hash_attestation_data,
    ssz_view::{
        AttestationPqView as Attestation, XMSS_PUBKEY_SIZE, bitvector_word, variable_list_items,
    },
};

use super::*;
use crate::{
    test_state::TestState,
    tile::attestation_pool::{AttestationPool, UnknownRootPqVotes},
};

const START: Slot = SLOTS_PER_EPOCH;
const KEY: XMSSPubkey = [7; XMSS_PUBKEY_SIZE];

/// The state is at the start of epoch 1. Both epochs have the supplied
/// shuffling. Only the previous epoch has any orbit members.
fn state(
    shuffled: &[u32],
    key: XMSSPubkey,
    previous_orbit: &[u32],
    participation: &[(u32, u8, u8)],
) -> TestState {
    let seeds: Vec<_> = shuffled
        .iter()
        .map(|_| ValSeed {
            activation_epoch: 0,
            pubkey: xmss_pubkey_padded(&key),
            ..Default::default()
        })
        .collect();
    let mut state = TestState::new(
        EpochStateFinalized::from_state(EpochState {
            fork: Fork { current_version: IZAR_FORK_VERSION, ..Fork::default() },
            finalized_checkpoint: Checkpoint { epoch: 1, root: [0; 32] },
            ..Default::default()
        }),
        &seeds,
    );
    state.bs.immutable.pq_fork_epoch = 0;
    let (mut view, epochs, _) = state.view();
    let mut epoch = epochs.roll_fresh();
    for (id, orbit) in [(0, previous_orbit), (1, &[][..])] {
        epoch.pq_tail_mut().set(AttestingSet {
            epoch: id,
            core: shuffled.iter().copied().filter(|v| !orbit.contains(v)).collect(),
            orbit: orbit.to_vec(),
            orbit_candidate_count: orbit.len() as u64,
        });
    }
    for &(i, prev, curr) in participation {
        view.previous_participation.set(i, prev);
        view.current_participation.set(i, curr);
    }
    state.state_id = view.commit(Some(epoch.commit()), None);
    state
}

fn data(slot: Slot, head: u8) -> [u8; ATTESTATION_DATA_SIZE] {
    let mut data = [0; ATTESTATION_DATA_SIZE];
    data[..8].copy_from_slice(&slot.to_le_bytes());
    data[16] = head;
    data[88..96].copy_from_slice(&(slot / SLOTS_PER_EPOCH).to_le_bytes());
    data
}

fn signing_root(root: &B256) -> B256 {
    let domain = bls::compute_domain(bls::DOMAIN_BEACON_ATTESTER, IZAR_FORK_VERSION, &[0; 32]);
    bls::compute_signing_root(root, &domain)
}

/// For selection tests the signature carries the attester index as a marker.
fn add(pool: &mut PqVotes, data: &[u8; ATTESTATION_DATA_SIZE], committee: usize, attester: u32) {
    let root = hash_attestation_data(data);
    let mut signature = Box::new([0; XMSS_SIGNATURE_SIZE]);
    signature[..4].copy_from_slice(&attester.to_le_bytes());
    let vote = VerifiedPqVote {
        attester,
        committee,
        pubkey: KEY,
        signing_root: signing_root(&root),
        signature,
    };
    assert_eq!(pool.insert(AttestationDataView::new(data), root, vote), InsertOutcome::Inserted);
}

fn pack(
    pool: &AttestationPool,
    state: &TestState,
    shuffled: &[u32],
    slot: Slot,
    slashings: usize,
) -> Vec<u8> {
    let view = state.bs.read_view(state.state_id);
    let shuffling = || EpochShuffling::with_committees_per_slot(shuffled, 2);
    let proposal = PqProposal {
        view: &view,
        shuffling: ShufflingRef { curr: shuffling(), prev: shuffling() },
        slot,
        parent_root: [0; 32],
        builds_on_full_parent: false,
    };
    let mut out = vec![0xab; 12];
    pool.pack_pq(proposal, slashings, &mut out);
    assert!(Attestation::check_list(&out));
    out
}

#[test]
fn mixed_committees_preserve_signed_votes_across_promotion_and_missed_slots() {
    let shuffled: Vec<_> = (0..8 * START as u32).rev().collect();
    let key = SecretKey::new(&[7; 32]);
    let pubkey = key.public_key();
    let state = state(&shuffled, pubkey, &[], &[]);
    let mut pool = AttestationPool::new();
    let mut pending = UnknownRootPqVotes::new();
    let slot = START + 1;
    pending.on_slot(slot);
    let bytes = data(slot, 1);
    let data = AttestationDataView::new(&bytes);
    let root = hash_attestation_data(&bytes);
    let signing_root = signing_root(&root);
    let signatures = [1, 2, 3, 4].map(|leaf| key.sign(&signing_root, leaf));
    let signed = |pos: usize, signature: &XMSSSignature| {
        let mut single = [0; SINGLE_ATT_PQ_SIZE];
        single[..8].copy_from_slice(&((pos / 4) as u64).to_le_bytes());
        single[8..16].copy_from_slice(&u64::from(shuffled[8 + pos]).to_le_bytes());
        single[16..144].copy_from_slice(&bytes);
        single[144..].copy_from_slice(signature);
        assert!(SignatureCheck::single_attestation(&single, &pubkey, signing_root).verify());
        VerifiedPqVote::new(&single, pubkey, signing_root)
    };
    assert!(pending.insert(data, root, ShufflingId::default(), signed(4, &signatures[0])));
    assert!(!pending.insert(data, root, ShufflingId::default(), signed(6, &signatures[1])));
    assert!(pack(&pool, &state, &shuffled, slot + 1, 0).is_empty());
    assert_eq!(pool.pq.insert(data, root, signed(1, &signatures[2])), InsertOutcome::Inserted);
    assert_eq!(pool.pq.insert(data, root, signed(1, &signatures[3])), InsertOutcome::Duplicate);
    let id = pending.next_with_known_block(0, |_| true).unwrap();
    pending.promote_into(id, &mut pool);
    let votes = pending.take(id);
    assert_eq!(votes.attesters, [shuffled[12], shuffled[14]]);
    pending.recycle(id, votes);
    pool.collapse_before(slot + 1);
    let out = pack(&pool, &state, &shuffled, slot + 2, 0);
    let groups: Vec<_> = variable_list_items(&out).collect();
    assert_eq!(groups.len(), 1);
    let att = groups[0];
    assert_eq!(Attestation::data(att).as_bytes(), &bytes);
    assert_eq!(bitvector_word(Attestation::committee_bits(att)), 0b11);
    assert_eq!(Attestation::aggregation_bits(att), [0b0101_0010, 1]);
    assert_eq!(Attestation::signature_count(att), 3);
    // The shuffling runs backwards. Validator-index order is positions 6, 4, 1.
    let packed = Attestation::signatures(att);
    assert_eq!(packed.len(), 3);
    for (signature, index) in packed.iter().zip([1, 0, 2]) {
        assert_eq!(signature, &signatures[index]);
    }
    pool.prune_before(2 * START);
    assert!(pack(&pool, &state, &shuffled, slot + 2, 0).is_empty());
}

#[test]
fn ranks_eligible_groups_and_filters_by_target_epoch_participation() {
    let shuffled: Vec<_> = (0..8 * START as u32).collect();
    let block = START + START.isqrt() + 2;
    let last = block - 1;
    let i = ((last % START) * 8) as u32;
    let prev = (START * 8 - 8) as u32;
    let all = TIMELY_SOURCE_FLAG | TIMELY_TARGET_FLAG | TIMELY_HEAD_FLAG;
    let state = state(&shuffled, KEY, &[], &[(i, 0, all), (prev, all, 0), (prev + 1, 0, all)]);
    let mut pool = AttestationPool::new();
    let votes = &mut pool.pq;
    add(votes, &data(START, 1), 0, 0);
    add(votes, &data(START - 1, 2), 0, prev);
    add(votes, &data(START - 1, 2), 0, prev + 1);
    let mut source_only = data(last - 1, 3);
    source_only[96] = 1;
    add(votes, &source_only, 0, i - 8);
    add(votes, &data(last, 4), 0, i);
    add(votes, &data(last, 4), 0, i + 1);
    add(votes, &data(last, 5), 0, i + 2);
    add(votes, &data(last, 5), 1, i + 4);
    let mut wrong_source = data(last, 6);
    wrong_source[56] = 1;
    add(votes, &wrong_source, 0, i + 3);
    add(votes, &data(block, 7), 0, i + 8);
    add(votes, &data(last, 8), 0, i + 5); // Wrong committee.
    for tag in [9, 10] {
        let bytes = data(last, tag);
        add(votes, &bytes, 1, i + u32::from(tag) - 3);
        let vote = &mut votes.groups.get_mut(&hash_attestation_data(&bytes)).unwrap().votes[0];
        if tag == 9 {
            vote.pubkey[0] ^= 1;
        } else {
            vote.signing_root[0] ^= 1;
        }
    }

    let out = pack(&pool, &state, &shuffled, block, 0);
    let ranked: Vec<_> = variable_list_items(&out)
        .map(|att| {
            (Attestation::data(att).beacon_block_root()[0], Attestation::signature_count(att))
        })
        .collect();
    assert_eq!(ranked, [(5, 2), (4, 1), (3, 1), (2, 1), (1, 1)]);
}

#[test]
fn a_head_only_vote_depends_on_the_proposed_parent_payload() {
    let shuffled: Vec<_> = (0..8 * START as u32).collect();
    let state = state(&shuffled, KEY, &[], &[(8, 0, TIMELY_SOURCE_FLAG | TIMELY_TARGET_FLAG)]);
    let mut pool = AttestationPool::new();
    let mut bytes = data(START + 1, 0);
    bytes[8] = 1;
    add(&mut pool.pq, &bytes, 0, 8);
    let slot = START + 2;
    assert!(pack(&pool, &state, &shuffled, slot, 0).is_empty());

    let view = state.bs.read_view(state.state_id);
    let shuffling = || EpochShuffling::with_committees_per_slot(&shuffled, 2);
    let full = PqProposal {
        view: &view,
        shuffling: ShufflingRef { curr: shuffling(), prev: shuffling() },
        slot,
        parent_root: [0; 32],
        builds_on_full_parent: true,
    };
    let mut out = Vec::new();
    pool.pack_pq(full, 0, &mut out);
    assert_eq!(variable_list_items(&out).count(), 1);
}

#[test]
fn slashings_reduce_the_combined_budget_and_late_orbit_uses_its_own_cap() {
    let cap = MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK;
    let per_slot = cap * 2;
    let shuffled: Vec<_> = (0..(per_slot * START as usize) as u32).collect();
    let start = shuffled.len() - 2 * per_slot;
    let orbit = &shuffled[start..start + cap + 1];
    let state = state(&shuffled, KEY, orbit, &[]);
    let mut pool = AttestationPool::new();
    // The last slot was missed. The previous epoch's orbit is all core now.
    for delay in 2..=7 {
        let slot = START - delay;
        let from = slot as usize * per_slot;
        for (i, &index) in shuffled[from..from + per_slot].iter().enumerate() {
            add(&mut pool.pq, &data(slot, 0), i / cap, index);
        }
    }
    for slashed in [0, MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK] {
        let out = pack(&pool, &state, &shuffled, START, slashed);
        // Exercise the measured pass without switching on the process-wide
        // exporter. Neither cap may shrink the pre-selection snapshot.
        let view = state.bs.read_view(state.state_id);
        let shuffle = || EpochShuffling::with_committees_per_slot(&shuffled, 2);
        let proposal = PqProposal {
            view: &view,
            shuffling: ShufflingRef { curr: shuffle(), prev: shuffle() },
            slot: START,
            parent_root: [0; 32],
            builds_on_full_parent: false,
        };
        let now = IngestionTime::now();
        let budget = MAX_ATTESTATION_SIGNATURES_PER_BLOCK - slashed;
        let mut stats = Packing {
            started: now,
            cut: now,
            finished: now,
            eligible: None,
            selected: Counts::default(),
            slashing: slashed as u64,
            limit: budget as u64,
        };
        let mut measured = Vec::new();
        pool.pq.pack(proposal, budget, &mut measured, Some(&mut stats));
        assert!(measured == out);
        let eligible = stats.eligible.unwrap();
        assert_eq!(eligible.orbit as usize, cap + 1);
        assert_eq!(eligible.core as usize, 6 * per_slot - cap - 1);
        assert_eq!(stats.selected.orbit as usize, cap);
        assert_eq!(stats.selected.core as usize, budget - cap);
        let groups: Vec<_> = variable_list_items(&out).collect();
        let count = groups.iter().map(|att| Attestation::signature_count(att)).sum::<usize>();
        assert_eq!(count + slashed, MAX_ATTESTATION_SIGNATURES_PER_BLOCK);
        let first = groups[0];
        assert_eq!(Attestation::data(first).slot(), START - 2);
        assert_eq!(Attestation::signature_count(first), per_slot - 1);
        let indices: Vec<_> = Attestation::signatures(first)
            .iter()
            .map(|sig| u32::from_le_bytes(sig[..4].try_into().unwrap()))
            .collect();
        assert_eq!(indices.iter().filter(|i| orbit.contains(i)).count(), cap);
        assert!(!indices.contains(&orbit[cap]));
        assert!(indices.contains(&shuffled[start + cap + 1]));
    }
}

#[test]
fn group_limit_does_not_limit_candidates_before_ranking() {
    let shuffled: Vec<_> = (0..32 * START as u32).collect();
    let state = state(&shuffled, KEY, &[], &[]);
    let mut pool = AttestationPool::new();
    for index in 0..=MAX_ATTESTATIONS_IZAR {
        add(&mut pool.pq, &data(START, index as u8), index / 16, index as u32);
    }
    add(&mut pool.pq, &data(START, MAX_ATTESTATIONS_IZAR as u8), 1, 17);
    let out = pack(&pool, &state, &shuffled, START + 1, 0);
    assert_eq!(variable_list_items(&out).count(), MAX_ATTESTATIONS_IZAR);
    let first = variable_list_items(&out).next().unwrap();
    assert_eq!(Attestation::signature_count(first), 2);
    assert_eq!(bitvector_word(Attestation::committee_bits(first)), 0b10);
    assert_eq!(Attestation::aggregation_bits(first), [3, 0, 1]);
}

#[test]
fn proposal_rechecks_target_source_delay_and_payload_index() {
    let shuffled: Vec<_> = (0..8 * START as u32).collect();
    let mut state = state(&shuffled, KEY, &[], &[]);
    let (view, epochs, _) = state.view();
    let mut epoch = epochs.roll_fresh();
    epoch.state_mut().current_justified_checkpoint.root[0] = 1;
    state.state_id = view.commit(Some(epoch.commit()), None);
    let view = state.bs.read_view(state.state_id);
    let shuffling = || EpochShuffling::with_committees_per_slot(&shuffled, 2);
    let mut proposal = PqProposal {
        view: &view,
        shuffling: ShufflingRef { curr: shuffling(), prev: shuffling() },
        slot: START + 1,
        parent_root: [1; 32],
        builds_on_full_parent: false,
    };
    let accepts = |proposal: &PqProposal, slot, head, index, target, source| {
        let mut bytes = data(slot, head);
        bytes[16..48].fill(head);
        bytes[8] = index;
        bytes[56] = source;
        bytes[88] = target;
        proposal.flags(AttestationDataView::new(&bytes)).is_some()
    };
    assert!(accepts(&proposal, START - 1, 0, 0, 0, 0));
    assert!(!accepts(&proposal, START - 1, 0, 0, 0, 1));
    assert!(!accepts(&proposal, START - 1, 0, 0, 1, 1));
    assert!(!accepts(&proposal, START + 1, 0, 0, 1, 1));
    assert!(accepts(&proposal, START, 1, 0, 1, 1));
    assert!(!accepts(&proposal, START, 1, 1, 1, 1));
    assert!(accepts(&proposal, START, 0, 1, 1, 1));
    assert!(!accepts(&proposal, START, 0, 2, 1, 1));
    proposal.slot = 2 * START;
    assert!(!accepts(&proposal, START - 1, 0, 0, 0, 0));
    proposal.slot = 1;
    assert!(accepts(&proposal, 0, 1, 0, 0, 1));
    assert!(!accepts(&proposal, 0, 1, 1, 0, 1));
}
