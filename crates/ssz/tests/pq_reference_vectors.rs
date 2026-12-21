use silver_ssz::{
    block_body::BeaconBlockBodyPq,
    body_offsets::{BlockBodyError, BodyFork, BodyOffsets, OperationKind},
    merkle::FixedContainer,
    ssz_hash::{BlockFork, HashedBody},
    ssz_hash_pq::ExecutionRequestsPqView,
    ssz_view::{
        ATTESTATION_PQ_FIXED, AttestationPqView, AttesterSlashingPqView, BeaconBlockBodyPqView,
        INDEXED_ATTESTATION_PQ_FIXED, IndexedAttestationPqView,
        MAX_ATTESTATION_SIGNATURES_PER_BLOCK, MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK,
        PROPOSER_SLASHING_PQ_SIZE, ProposerSlashingPqView, SetSweepThresholdRequestView,
        SignedExecutionPayloadBidPqView, XMSS_SIGNATURE_SIZE, bitvector_word, variable_list_items,
    },
};

fn decode_hex(hex: &str) -> Vec<u8> {
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
}

/// `(serialized, root)` of every vector of `type_name`.
fn vectors(type_name: &str) -> Vec<(Vec<u8>, [u8; 32])> {
    let cases: Vec<_> = include_str!("fixtures/pq/reference_vectors.txt")
        .lines()
        .filter_map(|line| {
            let mut parts = line.split(' ');
            (parts.next()? == type_name).then(|| {
                let serialized = decode_hex(parts.next().unwrap());
                let root = decode_hex(parts.next().unwrap()).try_into().unwrap();
                (serialized, root)
            })
        })
        .collect();
    assert!(!cases.is_empty(), "no {type_name} vectors");
    cases
}

fn body_with_votes() -> (Vec<u8>, [u8; 32]) {
    vectors(&format!("BeaconBlockBody_{}", silver_preset::PRESET_BASE)).remove(0)
}

#[test]
fn proposer_slashing() {
    for (ssz, root) in vectors("ProposerSlashing") {
        assert_eq!(ssz.len(), PROPOSER_SLASHING_PQ_SIZE);
        assert_eq!(ProposerSlashingPqView::hash_tree_root(&ssz), root);
    }
}

#[test]
fn signed_execution_payload_bid() {
    for (ssz, root) in vectors("SignedExecutionPayloadBid") {
        assert!(SignedExecutionPayloadBidPqView::check_canonical(&ssz));
        assert_eq!(SignedExecutionPayloadBidPqView::hash_tree_root(&ssz), root);
    }
}

#[test]
fn execution_requests() {
    for (ssz, root) in vectors("SetSweepThresholdRequest") {
        assert_eq!(SetSweepThresholdRequestView::hash_tree_root(&ssz), root);
    }
    for (ssz, root) in vectors("ExecutionRequests") {
        assert!(ExecutionRequestsPqView::check_canonical(&ssz));
        assert_eq!(ExecutionRequestsPqView::check_counts(&ssz), Ok(()));
        assert_eq!(ExecutionRequestsPqView::hash_tree_root(&ssz), root);
    }
    for (ssz, root) in vectors("PreForkExecutionRequests") {
        assert_eq!(ExecutionRequestsPqView::compute_pre_fork_execution_requests_root(&ssz), root);
    }
}

#[test]
fn beacon_block_body() {
    for (ssz, root) in vectors("BeaconBlockBody").into_iter().chain([body_with_votes()]) {
        assert!(BeaconBlockBodyPqView::check_canonical(&ssz));
        assert!(BeaconBlockBodyPqView::check_operation_limits(&ssz).is_ok());
        assert_eq!(BeaconBlockBodyPqView::hash_tree_root(&ssz), root);

        let offsets = BodyOffsets::validated(&ssz, BodyFork::Pq).unwrap();
        assert_eq!(HashedBody::of(&offsets), HashedBody { root, fork: BlockFork::Pq });
        let fields = [
            (offsets.proposer_slashings(), BeaconBlockBodyPqView::proposer_slashings(&ssz)),
            (offsets.attester_slashings(), BeaconBlockBodyPqView::attester_slashings(&ssz)),
            (offsets.attestations(), BeaconBlockBodyPqView::attestations(&ssz)),
            (offsets.signed_bid(), BeaconBlockBodyPqView::signed_execution_payload_bid(&ssz)),
        ];
        for (got, expected) in fields {
            assert_eq!(got, Some(expected));
        }
        assert_eq!(
            offsets.parent_execution_requests(),
            BeaconBlockBodyPqView::parent_execution_requests(&ssz),
        );
        assert_eq!(offsets.deposits(), None);
        assert_eq!(offsets.eth1_data(), None);
        assert_eq!(offsets.voluntary_exits(), None);
        assert_eq!(offsets.bls_changes(), None);
        assert_eq!(offsets.payload_attestations(), None);
    }
}

#[test]
fn attestation_and_slashing_views_match_the_spec() {
    let (body, _) = body_with_votes();
    let mut votes = variable_list_items(BeaconBlockBodyPqView::attestations(&body));
    let vote = votes.next().unwrap();
    assert!(votes.next().is_none());
    assert_eq!(AttestationPqView::aggregation_bits(vote), [0x81, 0x01]);
    assert_eq!(bitvector_word(AttestationPqView::committee_bits(vote)), 0b101);
    assert_eq!(AttestationPqView::signature_count(vote), 2);
    assert_eq!(AttestationPqView::signatures(vote).len(), 2);

    let slashing =
        variable_list_items(BeaconBlockBodyPqView::attester_slashings(&body)).next().unwrap();
    assert_eq!(AttesterSlashingPqView::signature_count(slashing), 3);
    let first = AttesterSlashingPqView::attestation_1(slashing);
    let second = AttesterSlashingPqView::attestation_2(slashing);
    assert!(IndexedAttestationPqView::has_valid_indices(first));
    assert!(IndexedAttestationPqView::has_valid_indices(second));
    assert!(IndexedAttestationPqView::indices(first).eq([2, 513]));
    assert!(IndexedAttestationPqView::indices(second).eq([2]));
    assert_eq!(
        IndexedAttestationPqView::data(first).as_bytes(),
        AttestationPqView::data(vote).as_bytes()
    );
    assert_eq!(IndexedAttestationPqView::signatures(first), AttestationPqView::signatures(vote));

    for bad_index in [1u64, 2] {
        let mut invalid = first.to_vec();
        let at = INDEXED_ATTESTATION_PQ_FIXED + 8;
        invalid[at..at + 8].copy_from_slice(&bad_index.to_le_bytes());
        assert!(IndexedAttestationPqView::check_canonical(&invalid));
        assert!(!IndexedAttestationPqView::has_valid_indices(&invalid));
    }
    let missing_one = &first[..first.len() - XMSS_SIGNATURE_SIZE];
    assert!(IndexedAttestationPqView::check_canonical(missing_one));
    assert!(!IndexedAttestationPqView::has_valid_indices(missing_one));
}

#[test]
fn malformed_attestation_sections_are_rejected() {
    let (body, _) = vectors("BeaconBlockBody").remove(0);
    for field in [1, 2] {
        let mut invalid = body.clone();
        let offsets = BeaconBlockBodyPqView::VARIABLE_OFFSETS;
        let offset = |at: usize| u32::from_le_bytes(body[at..at + 4].try_into().unwrap());
        for &at in &offsets[field + 1..] {
            invalid[at..at + 4].copy_from_slice(&(offset(at) + 1).to_le_bytes());
        }
        invalid.insert(offset(offsets[field]) as usize, 1);
        assert!(!BeaconBlockBodyPqView::check_canonical(&invalid));
        assert!(BodyOffsets::validated(&invalid, BodyFork::Pq).is_err());
    }
    let (body, _) = body_with_votes();
    let valid = variable_list_items(BeaconBlockBodyPqView::attestations(&body)).next().unwrap();
    let mut vote = valid.to_vec();
    vote[ATTESTATION_PQ_FIXED + 1] = 0;
    assert!(!AttestationPqView::check_canonical(&vote));
    assert!(!AttestationPqView::check_canonical(&valid[..valid.len() - 1]));
    let mut vote = valid.to_vec();
    vote[132..136].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(!AttestationPqView::check_canonical(&vote));

    let mut slashing = variable_list_items(BeaconBlockBodyPqView::attester_slashings(&body))
        .next()
        .unwrap()
        .to_vec();
    slashing[8 + 132] -= 1;
    assert!(!AttesterSlashingPqView::check_canonical(&slashing));
    slashing[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(!AttesterSlashingPqView::check_canonical(&slashing));
}

#[test]
fn signature_budget_counts_both_sides_and_excludes_the_bitlist_delimiter() {
    let (empty_body, _) = vectors("BeaconBlockBody").remove(0);
    let body = |votes: usize, first: usize, second: usize| {
        let mut attestations = 4u32.to_le_bytes().to_vec();
        let sig_offset = ATTESTATION_PQ_FIXED + votes / 8 + 1;
        attestations.extend_from_slice(&(ATTESTATION_PQ_FIXED as u32).to_le_bytes());
        attestations.extend_from_slice(&[0; 128]);
        attestations.extend_from_slice(&(sig_offset as u32).to_le_bytes());
        attestations.resize(4 + ATTESTATION_PQ_FIXED, 0);
        attestations.resize(4 + sig_offset - 1, u8::MAX);
        attestations.push(u8::MAX >> (7 - votes % 8));
        // No signatures supplied. The stateless check must still count all
        // aggregation bits and both lists of indices before verification.
        let mut slashings = 4u32.to_le_bytes().to_vec();
        slashings.extend_from_slice(&8u32.to_le_bytes());
        let second_at = 8 + INDEXED_ATTESTATION_PQ_FIXED + 8 * first;
        slashings.extend_from_slice(&(second_at as u32).to_le_bytes());
        for n in [first, second] {
            slashings.extend_from_slice(&(INDEXED_ATTESTATION_PQ_FIXED as u32).to_le_bytes());
            slashings.extend_from_slice(&[0; 128]);
            let signatures_at = INDEXED_ATTESTATION_PQ_FIXED + n * 8;
            slashings.extend_from_slice(&(signatures_at as u32).to_le_bytes());
            slashings.resize(slashings.len() + n * 8, 0);
        }
        let body = BeaconBlockBodyPq {
            randao_reveal: BeaconBlockBodyPqView::randao_reveal(&empty_body),
            graffiti: &[0; 32],
            proposer_slashings: &[],
            attester_slashings: &slashings,
            attestations: &attestations,
            signed_execution_payload_bid: BeaconBlockBodyPqView::signed_execution_payload_bid(
                &empty_body,
            ),
            parent_execution_requests: BeaconBlockBodyPqView::parent_execution_requests(
                &empty_body,
            ),
            tail: &[],
        };
        let mut bytes = vec![0; body.ssz_len()];
        body.encode(&mut bytes);
        assert!(BeaconBlockBodyPqView::check_canonical(&bytes));
        bytes
    };
    let half = MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK / 2;
    let remaining = MAX_ATTESTATION_SIGNATURES_PER_BLOCK - 2 * half;
    let full = body(remaining, half, half);
    assert!(BeaconBlockBodyPqView::has_valid_signature_counts(&full));
    assert!(BodyOffsets::validated(&full, BodyFork::Pq).is_ok());
    for (over, expected) in [
        (body(remaining + 1, half, half), OperationKind::AttestationSignatures),
        (body(1, half, half + 1), OperationKind::AttesterSlashingSignatures),
    ] {
        assert!(!BeaconBlockBodyPqView::has_valid_signature_counts(&over));
        assert!(matches!(
            BodyOffsets::validated(&over, BodyFork::Pq),
            Err(BlockBodyError::OperationCountOutOfBounds { op, .. }) if op == expected
        ));
    }
}
