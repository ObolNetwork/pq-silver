use flux_profiler::timed;

use crate::{
    merkle::{B256, FixedContainer, MerkleStack, ZERO_HASH, hash_fixed_bytes, hash_vector},
    progressive::{ProgressiveContainer, ProgressiveHasher, active_fields},
    ssz_hash_gloas::ExecutionRequestsView,
    ssz_view::{
        AttestationPqView, AttesterSlashingPqView, BODY_WIDTH, BeaconBlockBodyPqView,
        ProposerSlashingPqView, SignedExecutionPayloadBidPqView, VRF_NODE_SIZE, VRF_TREE_DEPTH,
        VRFProof,
    },
};

/// `Vector[Bytes40, 33]`: each node has its own two-chunk root.
fn vrf_proof_root(proof: &VRFProof) -> B256 {
    let nodes = proof.as_chunks::<VRF_NODE_SIZE>().0;
    hash_vector(
        MerkleStack::new(VRF_TREE_DEPTH + 1),
        nodes.iter().map(|node| hash_fixed_bytes(node)),
    )
}

impl ProgressiveContainer for BeaconBlockBodyPqView {
    const ACTIVE_FIELDS: B256 = active_fields(BODY_WIDTH, &[1, 6, 7, 8, 9, 11]);
}

impl BeaconBlockBodyPqView {
    #[timed]
    pub fn hash_tree_root(body: &[u8]) -> B256 {
        if !Self::check_canonical(body) {
            return ZERO_HASH;
        }
        Self::hash_with_tail(body, [
            vrf_proof_root(Self::randao_reveal(body)),
            *Self::graffiti(body),
            ProposerSlashingPqView::hash_list(
                ProgressiveHasher::new(),
                Self::proposer_slashings(body),
            ),
            AttesterSlashingPqView::hash_list(Self::attester_slashings(body)),
            AttestationPqView::hash_list(Self::attestations(body)),
            SignedExecutionPayloadBidPqView::hash_tree_root(Self::signed_execution_payload_bid(
                body,
            )),
            ExecutionRequestsView::hash_tree_root(Self::parent_execution_requests(body)),
        ])
    }
}
