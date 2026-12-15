use rustc_hash::FxHashMap;
use silver_ssz::ssz_view::{
    AttestationDataView, AttesterSlashingPqView as Slashing, INDEXED_ATTESTATION_PQ_FIXED,
    IndexedAttestationPqView as Indexed, MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK,
    SINGLE_ATT_PQ_SIZE, SingleAttestationPqView as Single, XMSS_SIGNATURE_SIZE, XMSSSignature,
};

use crate::{AttesterProof, Offence, public_votes::is_double_vote};

pub(crate) const MAX_SHARED: usize = MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK / 2;

fn surrounds(outer: AttestationDataView, inner: AttestationDataView) -> bool {
    outer.source_epoch() < inner.source_epoch() && inner.target_epoch() < outer.target_epoch()
}

/// A verified vote. Each signer has one XMSS signature in the same order.
pub struct IndexedVote<'a> {
    pub data: AttestationDataView<'a>,
    pub signers: &'a [u32],
    pub evidence: &'a [u8],
}

impl IndexedVote<'_> {
    fn well_formed(&self) -> bool {
        self.signers.is_sorted_by(|a, b| a < b) &&
            self.signers.len().checked_mul(XMSS_SIGNATURE_SIZE) == Some(self.evidence.len())
    }

    /// One proof for a pair of votes. Use `attester_slashings` to keep all
    /// shared signers when they exceed a block's allowance.
    pub fn attester_slashing(&self, other: &Self, offence: Offence) -> Option<Vec<u8>> {
        self.attester_slashings(other, offence).next()
    }

    /// Each proof stands alone on gossip. The surrounding vote goes first.
    pub fn attester_slashings<'a>(
        &'a self,
        other: &'a Self,
        offence: Offence,
    ) -> impl Iterator<Item = Vec<u8>> + 'a {
        let sides = match offence {
            Offence::DoubleVote if is_double_vote(self.data, other.data) => Some([self, other]),
            Offence::SurroundVote if surrounds(self.data, other.data) => Some([self, other]),
            Offence::SurroundVote if surrounds(other.data, self.data) => Some([other, self]),
            _ => None,
        };
        let sides = sides.filter(|_| self.well_formed() && other.well_formed());
        sides.into_iter().flat_map(move |sides| {
            let mut shared =
                self.signers.iter().copied().filter(|vi| other.signers.binary_search(vi).is_ok());
            let mut signed = sides.map(|vote| {
                vote.signers.iter().copied().map(u64::from).zip(vote.evidence.as_chunks().0)
            });
            std::iter::from_fn(move || {
                let indices: Vec<_> = shared.by_ref().take(MAX_SHARED).collect();
                if indices.is_empty() {
                    return None;
                }
                let mut out = Vec::new();
                append_proof(
                    &mut out,
                    sides.map(|side| side.data),
                    indices.iter().copied(),
                    signed.each_mut(),
                );
                Some(out)
            })
        })
    }
}

type SingleVote = [u8; SINGLE_ATT_PQ_SIZE];

#[derive(Default)]
struct Lane {
    at: u64,
    votes: FxHashMap<u32, Box<SingleVote>>,
}

/// Keep the first verified public vote per validator in each retained
/// epoch. With surround detection off we need only the latest two slots.
/// Sparse storage follows the attesting set instead of the whole registry.
pub(crate) struct PublicVotes {
    lanes: Vec<Lane>,
    surround: bool,
}

impl PublicVotes {
    pub(crate) fn new(surround_epochs: u8) -> Self {
        let lane_count = (1 + usize::from(surround_epochs)).max(2);
        let lanes = (0..lane_count).map(|_| Lane::default()).collect();
        Self { lanes, surround: surround_epochs != 0 }
    }

    fn conflict(
        &self,
        validator: u32,
        data: AttestationDataView,
    ) -> Option<(Offence, &SingleVote)> {
        self.lanes.iter().find_map(|lane| {
            let vote = lane.votes.get(&validator)?.as_ref();
            let other = Single::data(vote);
            if is_double_vote(data, other) {
                Some((Offence::DoubleVote, vote))
            } else if self.surround && (surrounds(data, other) || surrounds(other, data)) {
                Some((Offence::SurroundVote, vote))
            } else {
                None
            }
        })
    }

    pub(crate) fn conflicts(&self, vote: &SingleVote) -> Option<Offence> {
        let validator = u32::try_from(Single::attester_index(vote)).ok()?;
        self.conflict(validator, Single::data(vote)).map(|(offence, _)| offence)
    }

    pub(crate) fn record(&mut self, vote: &SingleVote, room: bool) -> Option<AttesterProof> {
        let validator = u32::try_from(Single::attester_index(vote)).ok()?;
        let data = Single::data(vote);
        let mut proof = None;
        if room && let Some((offence, other)) = self.conflict(validator, data) {
            let [first, second] = [other, vote].map(|v| IndexedVote {
                data: Single::data(v),
                signers: std::slice::from_ref(&validator),
                evidence: Single::signature(v),
            });
            let targets = [first.data.target_epoch(), second.data.target_epoch()];
            let ssz = first.attester_slashing(&second, offence)?;
            proof = Some(AttesterProof::pq(offence, validator, targets, ssz));
        }
        let at = if self.surround { data.target_epoch() } else { data.slot() };
        let lane = at as usize % self.lanes.len();
        let lane = &mut self.lanes[lane];
        if at > lane.at {
            lane.at = at;
            lane.votes.clear();
        }
        if at == lane.at {
            lane.votes.entry(validator).or_insert_with(|| Box::new(*vote));
        }
        proof
    }
}

/// Select from a verified slashing. The caller supplies a sorted subset of
/// the intersection, so each side can be scanned once in signer order.
pub(crate) fn append_subset(
    out: &mut Vec<u8>,
    slashing: &[u8],
    indices: impl ExactSizeIterator<Item = u32> + Clone,
) {
    let sides = [Slashing::attestation_1(slashing), Slashing::attestation_2(slashing)];
    let signed = sides.map(|side| Indexed::indices(side).zip(Indexed::signatures(side)));
    append_proof(out, sides.map(Indexed::data), indices, signed);
}

fn append_proof<'a>(
    out: &mut Vec<u8>,
    data: [AttestationDataView<'_>; 2],
    indices: impl ExactSizeIterator<Item = u32> + Clone,
    signed: [impl Iterator<Item = (u64, &'a XMSSSignature)>; 2],
) {
    debug_assert!((1..=MAX_SHARED).contains(&indices.len()));
    let signature_at = INDEXED_ATTESTATION_PQ_FIXED + indices.len() * size_of::<u64>();
    let side_len = signature_at + indices.len() * XMSS_SIGNATURE_SIZE;
    out.reserve(8 + 2 * side_len);
    out.extend_from_slice(&8u32.to_le_bytes());
    out.extend_from_slice(&((8 + side_len) as u32).to_le_bytes());
    for (data, mut signed) in data.into_iter().zip(signed) {
        out.extend_from_slice(&(INDEXED_ATTESTATION_PQ_FIXED as u32).to_le_bytes());
        out.extend_from_slice(data.as_bytes());
        out.extend_from_slice(&(signature_at as u32).to_le_bytes());
        for vi in indices.clone() {
            out.extend_from_slice(&u64::from(vi).to_le_bytes());
        }
        for vi in indices.clone() {
            let (_, signature) = signed.find(|(i, _)| *i == u64::from(vi)).expect("shared signer");
            out.extend_from_slice(signature);
        }
    }
}

#[cfg(test)]
mod tests {
    use silver_ssz::ssz_view::ATTESTATION_DATA_SIZE;

    use super::*;

    fn data(source: u64, target: u64) -> [u8; ATTESTATION_DATA_SIZE] {
        let mut bytes = [0; ATTESTATION_DATA_SIZE];
        bytes[48..56].copy_from_slice(&source.to_le_bytes());
        bytes[88..96].copy_from_slice(&target.to_le_bytes());
        bytes
    }

    #[test]
    fn splits_shared_signers_and_keeps_matching_signatures_on_both_sides() {
        let outer = data(1, 6);
        let inner = data(2, 5);
        let shared = MAX_SHARED as u32 + 1;
        let one: Vec<_> = (0..=shared).collect();
        let two: Vec<_> = (1..=shared + 1).collect();
        let first: Vec<_> = one.iter().map(|&i| [i as u8; XMSS_SIGNATURE_SIZE]).collect();
        let second: Vec<_> = two.iter().map(|&i| [128 + i as u8; XMSS_SIGNATURE_SIZE]).collect();
        let a = IndexedVote {
            data: AttestationDataView::new(&outer),
            signers: &one,
            evidence: first.as_flattened(),
        };
        let b = IndexedVote {
            data: AttestationDataView::new(&inner),
            signers: &two,
            evidence: second.as_flattened(),
        };
        assert!(a.attester_slashing(&b, Offence::DoubleVote).is_none());
        let proofs: Vec<_> = b.attester_slashings(&a, Offence::SurroundVote).collect();
        assert_eq!(proofs.len(), 2);
        for (proof, expected) in proofs.iter().zip(one[1..].chunks(MAX_SHARED)) {
            assert!(Slashing::check_canonical(proof));
            assert_eq!(Slashing::signature_count(proof), 2 * expected.len());
            let sides = [Slashing::attestation_1(proof), Slashing::attestation_2(proof)];
            assert_eq!(sides.map(|s| *Indexed::data(s).as_bytes()), [outer, inner]);
            for (side, tag) in sides.into_iter().zip([0, 128]) {
                assert!(Indexed::has_valid_indices(side));
                assert!(Indexed::indices(side).eq(expected.iter().copied().map(u64::from)));
                for (sig, &vi) in Indexed::signatures(side).iter().zip(expected) {
                    assert_eq!(*sig, [tag + vi as u8; XMSS_SIGNATURE_SIZE]);
                }
            }
        }
    }

    #[test]
    fn no_proof_for_bad_evidence_or_no_shared_signers() {
        let left = data(1, 3);
        let right = data(2, 3);
        let evidence = [0; 2 * XMSS_SIGNATURE_SIZE];
        let a = IndexedVote {
            data: AttestationDataView::new(&left),
            signers: &[0, 2],
            evidence: &evidence,
        };
        let mut b = IndexedVote {
            data: AttestationDataView::new(&right),
            signers: &[1, 2],
            evidence: &evidence,
        };
        assert!(a.attester_slashing(&a, Offence::DoubleVote).is_none());
        assert!(a.attester_slashing(&b, Offence::DoubleVote).is_some());
        for indices in [&[1, 3], &[2, 2], &[2, 1]] {
            b.signers = indices;
            assert!(a.attester_slashing(&b, Offence::DoubleVote).is_none());
        }
        b.signers = &[1, 2];
        b.evidence = &evidence[1..];
        assert!(a.attester_slashing(&b, Offence::DoubleVote).is_none());
    }
}
