use silver_ssz::{
    body_offsets::{BodyFork, BodyOffsets},
    merkle::FixedContainer,
    ssz_hash::{BlockFork, HashedBody},
    ssz_hash_pq::ExecutionRequestsPqView,
    ssz_view::{
        BeaconBlockBodyPqView, PROPOSER_SLASHING_PQ_SIZE, ProposerSlashingPqView,
        SignedExecutionPayloadBidPqView,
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
    for (ssz, root) in vectors("ExecutionRequests") {
        assert!(ExecutionRequestsPqView::check_canonical(&ssz));
        assert_eq!(ExecutionRequestsPqView::check_counts(&ssz), Ok(()));
        assert_eq!(ExecutionRequestsPqView::hash_tree_root(&ssz), root);
    }
}

#[test]
fn beacon_block_body() {
    for (ssz, root) in vectors("BeaconBlockBody") {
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
fn nonempty_attestation_sections_are_rejected() {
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
}
