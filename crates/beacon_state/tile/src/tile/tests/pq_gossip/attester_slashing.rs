use silver_ssz::ssz_view::{
    AttesterSlashingPqView as Slashing, INDEXED_ATTESTATION_PQ_FIXED as FIXED,
    IndexedAttestationPqView as Indexed, MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK as CAP,
    XMSS_PUBKEY_SIZE, variable_list_items,
};

use super::*;

fn indexed(indices: &[u64], marker: u8, key: Option<&SecretKey>) -> Vec<u8> {
    let mut side = vec![0; FIXED];
    put_u32(&mut side, 0, FIXED);
    side[20] = marker;
    put_u32(&mut side, FIXED - 4, FIXED + 8 * indices.len());
    for vi in indices {
        side.extend_from_slice(&vi.to_le_bytes());
    }
    if let Some(key) = key {
        let root = bls::compute_signing_root(
            &hash_attestation_data(Indexed::data(&side).as_bytes()),
            &domain(bls::DOMAIN_BEACON_ATTESTER),
        );
        for &vi in indices {
            side.extend_from_slice(&key.sign(&root, 32 * u32::from(marker) + vi as u32));
        }
    } else {
        side.resize(side.len() + indices.len() * XMSS_SIGNATURE_SIZE, 0);
    }
    side
}

#[test]
fn both_sides_verify_before_the_intersection_loses_weight_and_enters_the_pool() {
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&key.public_key(), 0, 0);
    adapter.consume(|_: PeerEvent, _| {});
    let root = tile.head_block_root();
    vote_all_for(&mut tile, root);
    let before = voted_weight(&mut tile, root);
    assert!(before >= 2 * MAX_EFFECTIVE_BALANCE);

    let first = indexed(&[0, 1, 3], 1, Some(&key));
    let second = indexed(&[1, 2, 3], 2, Some(&key));
    let valid = wrap_attester_slashing(&first, &second);
    // Corrupt a non-shared signature on each side in turn.
    let signatures = FIXED + 3 * 8;
    let mut bad_first = valid.clone();
    bad_first[8 + signatures + 5] ^= 1;
    let mut bad_second = valid.clone();
    bad_second[8 + first.len() + signatures + XMSS_SIGNATURE_SIZE + 5] ^= 1;
    for (proof, verdict) in
        [(&bad_first, (0, 1)), (&bad_second, (0, 1)), (&valid, (1, 0)), (&valid, (0, 0))]
    {
        let msg = pq_gossip_msg(&tile, &mut gossip, proof, GossipTopic::AttesterSlashing);
        tile.on_gossip(msg, &mut adapter.producers);
        assert_eq!(gossip_verdicts(&mut adapter), (0, 0));
        assert!(tile.verify_parked_pq_slashing(&mut adapter.producers));
        assert_eq!(gossip_verdicts(&mut adapter), verdict);
        if verdict.1 != 0 {
            assert!(!tile.seen_attester_slashed.contains(1));
            assert_eq!(voted_weight(&mut tile, root), before);
        }
    }
    for vi in 0..4 {
        assert_eq!(tile.seen_attester_slashed.contains(vi), vi == 1 || vi == 3);
    }
    assert_eq!(voted_weight(&mut tile, root), before - 2 * MAX_EFFECTIVE_BALANCE);

    let view = tile.state.read_view(tile.canonical_state_id());
    let mut selection = Selection::default();
    tile.slashing_pool.select(&tile.spec, &view, &mut selection);
    assert_eq!(selection.attester_signature_count(), 4);
    let items: Vec<_> = variable_list_items(selection.attester_slashings()).collect();
    assert_eq!(items.len(), 1);
    for side in [Slashing::attestation_1(items[0]), Slashing::attestation_2(items[0])] {
        assert!(Indexed::indices(side).eq([1, 3]));
        stf::verify_indexed_attestation_pq(view.imm, &view.epoch, &view.validators, side).unwrap();
    }
}

#[test]
fn only_one_shared_signer_needs_to_be_slashable_to_mark_both() {
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, _gossip, _spine, _adapter) = pq_tile(&key.public_key(), 0, 0);
    slash_head(&mut tile, 1);
    let proof = |indices| {
        wrap_attester_slashing(&indexed(indices, 1, Some(&key)), &indexed(indices, 2, Some(&key)))
    };
    assert!(matches!(tile.handle_pq_attester_slashing(&proof(&[1])), Feedback::Reject { .. }));
    assert!(!tile.seen_attester_slashed.contains(1));
    assert_eq!(tile.handle_pq_attester_slashing(&proof(&[1, 2])), Feedback::Accept);
    assert!(tile.seen_attester_slashed.contains(1));
    assert!(tile.seen_attester_slashed.contains(2));
    let view = tile.state.read_view(tile.canonical_state_id());
    let mut selection = Selection::default();
    tile.slashing_pool.select(&tile.spec, &view, &mut selection);
    assert_eq!(selection.offenders(), [2]);
}

#[test]
fn cap_precedes_duplicate_filtering_and_indices_precede_signature_checks() {
    let (mut tile, mut gossip, _spine, mut adapter) = pq_tile(&[0; XMSS_PUBKEY_SIZE], 0, 0);
    adapter.consume(|_: PeerEvent, _| {});
    tile.seen_attester_slashed.mark(0);
    let proof =
        |a: &[u64], b: &[u64]| wrap_attester_slashing(&indexed(a, 1, None), &indexed(b, 2, None));
    let at_limit = proof(&[0; CAP - 1], &[0]);
    let over_limit = proof(&[0; CAP], &[0]);
    assert!(GossipTopic::AttesterSlashing.check_pq_signed_message(&at_limit).is_ok());
    let msg = pq_gossip_msg(&tile, &mut gossip, &over_limit, GossipTopic::AttesterSlashing);
    tile.on_gossip(msg, &mut adapter.producers);
    assert!(!tile.verify_parked_pq_slashing(&mut adapter.producers));
    assert_eq!(gossip_verdicts(&mut adapter), (0, 1));

    for duplicate in [at_limit, proof(&[3, 0], &[0, 2]), proof(&[1], &[2])] {
        assert_eq!(tile.handle_pq_attester_slashing(&duplicate), Feedback::Ignore);
    }
    let bad = [1, VALIDATORS as u64];
    let missing = indexed(&[1], 1, None);
    let missing = wrap_attester_slashing(&missing[..FIXED + 8], &indexed(&[1], 2, None));
    for invalid in
        [proof(&bad, &[1]), proof(&[1], &bad), proof(&[1, 1], &[1]), proof(&[2, 1], &[1]), missing]
    {
        assert!(matches!(tile.handle_pq_attester_slashing(&invalid), Feedback::Reject { .. }));
        assert!(!tile.seen_attester_slashed.contains(1));
    }
}

#[test]
fn two_public_singles_in_one_batch_publish_one_verifiable_proof() {
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, mut gossip, mut spine, mut adapter) =
        pq_tile(&key.public_key(), 0, SLOTS_PER_EPOCH - 1);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    let mut handoff = TestReader::single(
        tile.events_producer.cache_ref(),
        "pq_double_votes",
        silver_common::TReadMode::Sliding,
    )
    .unwrap();
    for (root, leaf) in [(ANCHOR_ROOT, 0), ([9; 32], 1)] {
        let (bytes, subnet) = signed_attestation(&tile, &key, 0, leaf, root);
        let topic = GossipTopic::BeaconAttestation(subnet);
        let msg = pq_gossip_msg(&tile, &mut gossip, &bytes, topic);
        tile.on_gossip(msg, &mut adapter.producers);
    }
    tile.flush_votes(&mut adapter.producers);
    tile.publish_slashings(&mut adapter.producers);
    let mut originated = Vec::new();
    sink.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::PublishSlashing { kind, ssz } = event {
            assert_eq!(kind.topic(), GossipTopic::AttesterSlashing);
            let proof = handoff.acquire(ssz);
            originated.push(proof.buffer().unwrap().0.to_vec());
        }
    });
    let [proof] = originated.as_slice() else { panic!("one proof expected") };
    let mut msg = pq_gossip_msg(&tile, &mut gossip, proof, GossipTopic::AttesterSlashing);
    msg.stream_id = LOCAL_GOSSIP_STREAM_ID;
    tile.on_gossip(msg, &mut adapter.producers);
    assert!(tile.seen_attester_slashed.contains(0));
    assert!(!tile.verify_parked_pq_slashing(&mut adapter.producers));
}

#[test]
fn a_later_duplicate_is_ignored_but_only_a_valid_conflict_supplies_evidence() {
    let key = SecretKey::new(&[7; 32]);
    let (mut tile, mut gossip, mut spine, mut adapter) =
        pq_tile(&key.public_key(), 0, SLOTS_PER_EPOCH - 1);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    adapter.consume(|_: PeerEvent, _| {});
    let (first, subnet) = signed_attestation(&tile, &key, 0, 0, ANCHOR_ROOT);
    let (second, _) = signed_attestation(&tile, &key, 0, 1, [9; 32]);
    let mut forged = second;
    forged[SINGLE_ATT_PQ_SIZE - 1] ^= 1;
    let topic = GossipTopic::BeaconAttestation(subnet);
    for (bytes, local, relayed, proof) in [
        (&first, false, 1, false),
        (&second, true, 0, false),
        (&forged, false, 0, false),
        (&second, false, 0, true),
    ] {
        let mut msg = pq_gossip_msg(&tile, &mut gossip, bytes, topic);
        if local {
            msg.stream_id = LOCAL_GOSSIP_STREAM_ID;
        }
        tile.on_gossip(msg, &mut adapter.producers);
        tile.flush_votes(&mut adapter.producers);
        assert_eq!(gossip_verdicts(&mut adapter), (relayed, 0));
        assert_eq!(tile.detection.has_proofs(tile.ticker.current_slot()), proof);
    }
    let mut verdicts = Vec::new();
    sink.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::LocalGossipVerdict { result, .. } = event {
            verdicts.push(result);
        }
    });
    assert_eq!(verdicts, [Err(LocalGossipFailure::ConflictingAttestation)]);
}
