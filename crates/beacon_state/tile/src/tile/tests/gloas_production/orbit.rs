use silver_beacon_state_data::{bls, pq::xmss_pubkey};
use silver_common::{
    ssz_hash::hash_attestation_data,
    ssz_hash_gloas::EMPTY_EXECUTION_REQUESTS_ROOT_HEZE,
    ssz_view::{
        AttestationPqView, BEACON_BLOCK_FIXED, SIGNED_PQ_FIXED, SINGLE_ATT_PQ_SIZE,
        SignedBeaconBlockPqView, SignedExecutionPayloadBidPqView, XMSS_SIGNATURE_SIZE,
        variable_list_items,
    },
};

use super::*;
use crate::tile::attestation_pool::{InsertOutcome, VerifiedPqVote};

#[test]
fn local_payload_wins_and_commits_to_the_envelope() {
    let mut rig = ProductionRig::on(SignedBlockLayout::Pq, "attester_slashing");
    // A configured BLS builder must not delay an Orbit self-build.
    rig.proposal.builder_config_hash = Some([1; 32]);
    let attrs = rig.start(1);
    rig.sink.consume(|_: BuilderBidsRequest, _| panic!("asked a BLS builder for a PQ bid"));
    let frame = rig.payload(attrs, 123_456_789, false, 1);
    rig.respond(attrs.id, &frame);
    let block = rig.one_block(1);
    assert_eq!(block.execution_payload_value, wei_le(123_456_789));
    assert_eq!(block.builder_entry, None);
    assert!(block.payload.is_some() && !block.splices_payload());
    let bytes = rig.tile.events_producer.read_buffer(block.header).unwrap();
    assert_eq!(block.payload_at as usize, bytes.len());
    let body = &bytes[BEACON_BLOCK_FIXED..];
    let offsets = BodyOffsets::validated(body, BodyFork::Pq).unwrap();
    assert_eq!(HashedBody::of(&offsets).root, block.body_root);
    assert_eq!(
        BeaconBlockBodyPqView::parent_execution_requests(body),
        EMPTY_EXECUTION_REQUESTS_HEZE
    );
    let signed = offsets.signed_bid().unwrap();
    assert!(SignedExecutionPayloadBidPqView::check_canonical(signed));
    assert_eq!(SignedExecutionPayloadBidPqView::signature(signed), &[0; XMSS_SIGNATURE_SIZE]);
    let bid = signed_bid_message(signed);
    assert_eq!(
        (bid.builder_index, bid.value, bid.execution_payment),
        (BUILDER_INDEX_SELF_BUILD, 0, 0)
    );
    assert_eq!(bid.parent_block_root, rig.proposal.parent_root);
    assert_eq!(bid.parent_block_hash, attrs.head_block_hash);
    assert_eq!(bid.blob_kzg_commitments.as_slice(), &[[0x33; 48]]);
    assert_eq!(bid.execution_requests_root, *EMPTY_EXECUTION_REQUESTS_ROOT_HEZE);
    let root = hash_tree_root_block_header(&BeaconBlockHeader {
        slot: rig.proposal.slot,
        proposer_index: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        parent_root: rig.proposal.parent_root,
        state_root: bytes[48..80].try_into().unwrap(),
        body_root: block.body_root,
    });
    let cached = rig.tile.local_payload_envelope(rig.proposal.slot, &root).unwrap();
    assert_eq!(Some(cached.header), block.envelope_header);
    let cached_frame = rig.boundary.read_buffer(cached.payload).unwrap();
    assert!(cached_frame == frame, "cached payload differs from the selected EL response");
    let frame = PayloadFrame::parse(cached_frame).unwrap();
    assert_eq!(bid.block_hash, *ExecutionPayloadView::block_hash(frame.execution_payload));
    let envelope = [&cached.header[..], frame.execution_payload, frame.execution_requests].concat();
    assert!(ExecutionPayloadEnvelopeView::check_size(&envelope));
    assert_eq!(ExecutionPayloadEnvelopeView::beacon_block_root(&envelope), &root);
    assert_eq!(ExecutionPayloadEnvelopeView::builder_index(&envelope), BUILDER_INDEX_SELF_BUILD);
    assert_eq!(ExecutionPayloadEnvelopeView::payload(&envelope), frame.execution_payload);
    assert_eq!(
        ExecutionPayloadEnvelopeView::execution_requests(&envelope),
        EMPTY_EXECUTION_REQUESTS_HEZE
    );
}

/// Reconstruct the two individual votes from the executable spec's signed
/// block. Signatures are in validator order, regardless of committee order.
fn admit_fixture_votes(tile: &mut BeaconStateTile, block: &[u8]) {
    let body = SignedBeaconBlockPqView::body(block);
    let mut votes = variable_list_items(BeaconBlockBodyPqView::attestations(body));
    let vote = votes.next().unwrap();
    assert!(votes.next().is_none());
    let data = AttestationPqView::data(vote);
    let root = hash_attestation_data(data.as_bytes());
    let view = tile.state.read_view(tile.canonical_state_id());
    let shuffling = tile.shuffling_cache.for_block(&view, data.target_epoch()).unwrap();
    let mut indices = Vec::new();
    stf::verify_attestation_pq(&view, &shuffling, vote, &mut indices).unwrap();
    assert_eq!(indices.len(), 2);
    let domain = bls::compute_domain(
        bls::DOMAIN_BEACON_ATTESTER,
        view.epoch.fork_version_at(data.target_epoch()),
        &view.imm.genesis_validators_root,
    );
    let signing_root = bls::compute_signing_root(&root, &domain);
    for (index, signature) in indices.into_iter().zip(AttestationPqView::signatures(vote)) {
        let committee = (0..shuffling.curr.committees_per_slot)
            .find(|&c| shuffling.curr.committee(data.slot(), c).contains(&index))
            .unwrap();
        let pubkey = *xmss_pubkey(view.validators.pubkey(index as usize));
        let mut single = [0; SINGLE_ATT_PQ_SIZE];
        single[..8].copy_from_slice(&(committee as u64).to_le_bytes());
        single[8..16].copy_from_slice(&u64::from(index).to_le_bytes());
        single[16..144].copy_from_slice(data.as_bytes());
        single[144..].copy_from_slice(signature);
        let verified = VerifiedPqVote::new(&single, pubkey, signing_root);
        assert_eq!(tile.attestation_pool.pq.insert(data, root, verified), InsertOutcome::Inserted);
    }
}

#[test]
fn packs_mixed_votes_and_reproduces_the_signed_block() {
    let case = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("consensus-spec-tests/tests")
        .join(silver_preset::PRESET_BASE)
        .join("pq/sanity/blocks/orb_devnet_0/late_mixed_vote");
    let read = |name| {
        let bytes = fs::read(case.join(name)).expect("run make pq");
        snap::Decoder::new().decompress_vec(&bytes).unwrap()
    };
    let pre = read("pre.ssz_snappy");
    let expected = read("blocks_0.ssz_snappy");
    let mut rig = ProductionRig::from_fixture(SignedBlockLayout::Pq, &pre, &expected);
    admit_fixture_votes(&mut rig.tile, &expected);
    // The reference block uses the empty self-build after a missed slot.
    let attrs = rig.start(1);
    rig.tile
        .on_payload(EngineGetPayloadResp { id: attrs.id, data: None }, &mut rig.adapter.producers);
    let block = rig.one_block(1);
    assert!(block.payload.is_none() && block.envelope_header.is_none());
    let message = rig.tile.events_producer.read_buffer(block.header).unwrap();
    let body = &message[BEACON_BLOCK_FIXED..];
    assert!(
        BeaconBlockBodyPqView::attestations(body) ==
            BeaconBlockBodyPqView::attestations(SignedBeaconBlockPqView::body(&expected)),
        "the late core and orbit votes must both survive packing"
    );
    // Only the independent fixture's signature is reused. The message,
    // including the post-state root, comes entirely from production.
    let mut signed = (SIGNED_PQ_FIXED as u32).to_le_bytes().to_vec();
    signed.extend_from_slice(SignedBeaconBlockPqView::signature(&expected));
    signed.extend_from_slice(message);
    assert_eq!(SignedBlockLayout::of(&rig.tile.spec, &signed), Some(SignedBlockLayout::Pq));
    assert!(signed == expected, "produced signed block differs from the executable spec");
    let tile = &mut *rig.tile;
    let mut fork = tile.state.apply_block_view(tile.canonical_state_id());
    stf::apply_signed_block_debug(&tile.spec, &mut fork, &signed).unwrap();
}
