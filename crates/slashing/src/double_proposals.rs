use std::collections::hash_map::Entry;

use rustc_hash::FxHashMap;
use silver_beacon_state_data::{B256, Slot};
use silver_ssz::ssz_view::{
    BEACON_BLOCK_HEADER_SIZE, BeaconBlockHeaderView, SIGNED_BLS_FIXED, SIGNED_PQ_FIXED,
    SignedBeaconBlockPqView, SignedBeaconBlockView,
};

use crate::PROOFS_CAPACITY;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct ProposalKey {
    slot: Slot,
    proposer_index: u64,
}

/// SSZ signed header in its original signature scheme. Keep the variable
/// signature out of the map's buckets, especially for XMSS proposals.
pub struct SignedHeader(Box<[u8]>);

impl SignedHeader {
    pub fn of_block(block: &[u8], body_root: &B256) -> Self {
        Self::new(&block[SIGNED_BLS_FIXED..], body_root, SignedBeaconBlockView::signature(block))
    }

    pub fn of_pq_block(block: &[u8], body_root: &B256) -> Self {
        Self::new(&block[SIGNED_PQ_FIXED..], body_root, SignedBeaconBlockPqView::signature(block))
    }

    fn new(message: &[u8], body_root: &B256, signature: &[u8]) -> Self {
        // The first four fields of BeaconBlock and BeaconBlockHeader coincide.
        let mut ssz = Vec::with_capacity(BEACON_BLOCK_HEADER_SIZE + signature.len());
        ssz.extend_from_slice(&message[..BEACON_BLOCK_HEADER_SIZE - size_of::<B256>()]);
        ssz.extend_from_slice(body_root);
        ssz.extend_from_slice(signature);
        Self(ssz.into_boxed_slice())
    }

    fn message(&self) -> &[u8; BEACON_BLOCK_HEADER_SIZE] {
        self.0.first_chunk().expect("signed header")
    }

    fn key(&self) -> ProposalKey {
        ProposalKey {
            slot: BeaconBlockHeaderView::slot(self.message()),
            proposer_index: BeaconBlockHeaderView::proposer_index(self.message()),
        }
    }
}

struct Proposal {
    header: SignedHeader,
    /// Local proposals never enter a proof; a reported first enters one.
    provable: bool,
}

#[derive(Default)]
pub struct DoubleProposals {
    firsts: FxHashMap<ProposalKey, Proposal>,
    proofs: Vec<Box<[u8]>>,
}

impl DoubleProposals {
    pub fn has_seen(&self, slot: Slot, proposer_index: u64) -> bool {
        self.firsts.contains_key(&ProposalKey { slot, proposer_index })
    }

    pub fn is_closed(
        &self,
        slot: Slot,
        proposer_index: u64,
        slashable: impl FnOnce(u64) -> bool,
    ) -> bool {
        self.firsts
            .get(&ProposalKey { slot, proposer_index })
            .is_some_and(|first| !first.provable || !slashable(proposer_index))
    }

    /// Takes verified headers only and tells whether `header` conflicts
    /// with its key's first. A conflict queues one proof per key, pairing two
    /// headers that are not local.
    pub fn observe(&mut self, header: SignedHeader, local: bool) -> bool {
        let first = match self.firsts.entry(header.key()) {
            Entry::Vacant(vacant) => {
                vacant.insert(Proposal { header, provable: !local });
                return false;
            }
            Entry::Occupied(occupied) => occupied.into_mut(),
        };
        if first.header.message() == header.message() {
            return false;
        }
        if !local &&
            first.provable &&
            first.header.0.len() == header.0.len() &&
            self.proofs.len() < PROOFS_CAPACITY
        {
            first.provable = false;
            self.proofs.push([&*first.header.0, &*header.0].concat().into_boxed_slice());
        }
        true
    }

    pub fn has_proofs(&self) -> bool {
        !self.proofs.is_empty()
    }

    /// The newest queued proof whose proposer is slashable, left queued.
    /// Proofs ahead of it are dropped.
    pub fn next_proof(&mut self, slashable: impl Fn(u64) -> bool) -> Option<&[u8]> {
        while let Some(proof) = self.proofs.last() {
            let header = proof.first_chunk().expect("two signed headers");
            if slashable(BeaconBlockHeaderView::proposer_index(header)) {
                break;
            }
            self.proofs.pop();
        }
        self.proofs.last().map(AsRef::as_ref)
    }

    pub fn pop_proof(&mut self) {
        self.proofs.pop();
    }

    pub fn prune_finalized(&mut self, finalized_slot: Slot) {
        self.firsts.retain(|key, _| key.slot > finalized_slot);
    }
}
