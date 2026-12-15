use silver_beacon_state_data::Epoch;
use silver_ssz::ssz_view::{
    ATTESTATION_DATA_SIZE, AttestationDataView, INDEXED_ATTESTATION_FIXED, SINGLE_ATT_SIZE,
    SingleAttestationView,
};

use crate::Offence;

pub(crate) const SIGNED_VOTE_SIZE: usize = ATTESTATION_DATA_SIZE + 96;

/// `AttestationData` and its signature.
#[derive(Clone, Copy)]
pub(crate) struct SignedVote(pub(crate) [u8; SIGNED_VOTE_SIZE]);

impl SignedVote {
    pub(crate) fn new(data: AttestationDataView, signature: &[u8; 96]) -> Self {
        let mut vote = [0u8; SIGNED_VOTE_SIZE];
        vote[..ATTESTATION_DATA_SIZE].copy_from_slice(data.as_bytes());
        vote[ATTESTATION_DATA_SIZE..].copy_from_slice(signature);
        Self(vote)
    }

    pub(crate) fn of(single: &[u8; SINGLE_ATT_SIZE]) -> Self {
        Self::new(SingleAttestationView::data(single), SingleAttestationView::signature(single))
    }

    pub(crate) fn data(&self) -> AttestationDataView<'_> {
        AttestationDataView::new(self.0[..ATTESTATION_DATA_SIZE].try_into().unwrap())
    }
}

/// A verified vote and its signers, sorted: an `IndexedAttestation`.
pub(crate) struct IndexedVote {
    pub(crate) vote: SignedVote,
    pub(crate) signers: Vec<u32>,
}

impl IndexedVote {
    fn encoded_len(&self) -> usize {
        INDEXED_ATTESTATION_FIXED + 8 * self.signers.len()
    }

    fn encode_into(&self, ssz: &mut [u8]) {
        let (fixed, indices) = ssz.split_at_mut(INDEXED_ATTESTATION_FIXED);
        let (offset, signed) = fixed.split_at_mut(4);
        offset.copy_from_slice(&(INDEXED_ATTESTATION_FIXED as u32).to_le_bytes());
        signed.copy_from_slice(&self.vote.0);
        for (index, &signer) in indices.as_chunks_mut::<8>().0.iter_mut().zip(&self.signers) {
            index.copy_from_slice(&u64::from(signer).to_le_bytes());
        }
    }
}

/// Two verified votes; their common signers committed the offence. A
/// surround proof needs the surrounding vote first.
pub struct AttesterProof {
    pub offence: Offence,
    evidence: Evidence,
}

enum Evidence {
    Bls(Box<[IndexedVote; 2]>),
    Pq { validator: u32, targets: [Epoch; 2], ssz: Vec<u8> },
}

impl AttesterProof {
    pub(crate) fn new(offence: Offence, first: IndexedVote, second: IndexedVote) -> Self {
        debug_assert!([&first, &second].iter().all(|side| side.signers.is_sorted()));
        Self { offence, evidence: Evidence::Bls(Box::new([first, second])) }
    }

    pub(crate) fn pq(offence: Offence, validator: u32, targets: [Epoch; 2], ssz: Vec<u8>) -> Self {
        Self { offence, evidence: Evidence::Pq { validator, targets, ssz } }
    }

    pub fn offenders(&self) -> impl Iterator<Item = u64> + '_ {
        let (first, second) = match &self.evidence {
            Evidence::Bls(sides) => (sides[0].signers.as_slice(), Some(&sides[1].signers)),
            Evidence::Pq { validator, .. } => (std::slice::from_ref(validator), None),
        };
        first
            .iter()
            .filter(move |vi| second.is_none_or(|list| list.binary_search(vi).is_ok()))
            .map(|&vi| u64::from(vi))
    }

    pub fn slashing_len(&self) -> usize {
        match &self.evidence {
            Evidence::Bls(sides) => 8 + sides[0].encoded_len() + sides[1].encoded_len(),
            Evidence::Pq { ssz, .. } => ssz.len(),
        }
    }

    /// SSZ `AttesterSlashing`, filling `ssz` of `slashing_len()` bytes.
    pub fn write_slashing(&self, ssz: &mut [u8]) {
        debug_assert_eq!(ssz.len(), self.slashing_len());
        match &self.evidence {
            Evidence::Pq { ssz: bytes, .. } => ssz.copy_from_slice(bytes),
            Evidence::Bls(sides) => {
                let second_at = 8 + sides[0].encoded_len();
                ssz[..4].copy_from_slice(&8u32.to_le_bytes());
                ssz[4..8].copy_from_slice(&(second_at as u32).to_le_bytes());
                sides[0].encode_into(&mut ssz[8..second_at]);
                sides[1].encode_into(&mut ssz[second_at..]);
            }
        }
    }

    pub(crate) fn verifies_under(&self, verifiable: impl Fn(Epoch) -> bool) -> bool {
        match &self.evidence {
            Evidence::Bls(sides) => {
                sides.iter().all(|side| verifiable(side.vote.data().target_epoch()))
            }
            Evidence::Pq { targets, .. } => targets.iter().copied().all(verifiable),
        }
    }
}
