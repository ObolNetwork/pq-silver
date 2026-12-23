//! A PQ block carries the individual signatures, including votes from missed
//! slots. Keep them for the inclusion window, independent of BLS aggregation.

use std::cmp::Reverse;

use rustc_hash::FxHashMap;
use silver_beacon_state_data::{
    B256, MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK, SLOTS_PER_EPOCH, Slot, StateReadView,
    TIMELY_SOURCE_FLAG, bls, pq::MIN_ATTESTATION_INCLUSION_DELAY_PQ,
};
use silver_common::{
    measurement::{Counts, Packing},
    ssz_view::{
        ATTESTATION_DATA_SIZE, ATTESTATION_PQ_FIXED, AttestationDataView, COMMITTEE_BITS_SIZE,
        MAX_ATTESTATIONS_IZAR, MAX_COMMITTEES_PER_SLOT_PQ, SINGLE_ATT_PQ_SIZE,
        SingleAttestationPqView, XMSS_SIGNATURE_SIZE, XMSSPubkey, XMSSSignature,
    },
};
use silver_preset::pq_variant::ATTESTING_SET_LIMIT;

use super::InsertOutcome;
use crate::{
    stf::{EpochShuffling, ParsedAttestationData, ShufflingRef},
    validate::validate_attestation_data_view,
};

// Current and previous epoch plus headroom for clock disparity and reorgs.
const MAX_VOTES: usize = 3 * ATTESTING_SET_LIMIT;

/// The exact bytes that passed gossip verification, bound to the key and
/// signing root used for that check. A different XMSS signature for the same
/// message must pass its own verification.
pub(in crate::tile) struct VerifiedPqVote {
    pub(super) attester: u32,
    committee: usize,
    pubkey: XMSSPubkey,
    signing_root: B256,
    signature: Box<XMSSSignature>,
}

impl VerifiedPqVote {
    pub(in crate::tile) fn new(
        single: &[u8; SINGLE_ATT_PQ_SIZE],
        pubkey: XMSSPubkey,
        signing_root: B256,
    ) -> Self {
        Self {
            attester: SingleAttestationPqView::attester_index(single) as u32,
            committee: SingleAttestationPqView::committee_index(single) as usize,
            pubkey,
            signing_root,
            signature: Box::new(*SingleAttestationPqView::signature(single)),
        }
    }
}

struct Group {
    data: [u8; ATTESTATION_DATA_SIZE],
    order: u64,
    votes: Vec<VerifiedPqVote>,
}

#[derive(Default)]
pub(in crate::tile) struct PqVotes {
    groups: FxHashMap<B256, Group>,
    next_order: u64,
    count: usize,
    floor: Slot,
}

impl PqVotes {
    pub(in crate::tile) fn insert(
        &mut self,
        data: AttestationDataView,
        root: B256,
        vote: VerifiedPqVote,
    ) -> InsertOutcome {
        if data.slot() < self.floor {
            return InsertOutcome::Stale;
        }
        if self.count == MAX_VOTES {
            return InsertOutcome::Full;
        }
        let group = self.groups.entry(root).or_insert_with(|| {
            self.next_order += 1;
            Group { data: *data.as_bytes(), order: self.next_order, votes: Vec::new() }
        });
        if group.votes.iter().any(|v| v.attester == vote.attester) {
            return InsertOutcome::Duplicate;
        }
        group.votes.push(vote);
        self.count += 1;
        InsertOutcome::Inserted
    }

    pub(super) fn prune_before(&mut self, floor: Slot) {
        if self.floor == floor {
            return;
        }
        self.floor = floor;
        self.groups.retain(|_, group| {
            let keep = AttestationDataView::new(&group.data).slot() >= floor;
            if !keep {
                self.count -= group.votes.len();
            }
            keep
        });
    }

    pub(in crate::tile) fn pack(
        &self,
        proposal: PqProposal,
        mut signatures: usize,
        out: &mut Vec<u8>,
        mut measured: Option<&mut Packing>,
    ) {
        out.clear();
        if let Some(p) = &mut measured {
            p.cut = silver_common::IngestionTime::now();
            if signatures > 0 || self.groups.is_empty() {
                p.eligible = Some(Counts::default());
            }
        }
        if signatures == 0 || self.groups.is_empty() {
            return;
        }
        let mut groups: Vec<_> = self
            .groups
            .iter()
            .filter_map(|(root, group)| {
                proposal.eligible(
                    root,
                    group,
                    measured.as_deref_mut().and_then(|p| p.eligible.as_mut()),
                )
            })
            .collect();
        groups.sort_unstable_by_key(|g| {
            (g.priority, Reverse(g.data.slot()), Reverse(g.votes.len()), g.order)
        });

        let mut orbit = MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK;
        let mut selected = Vec::with_capacity(MAX_ATTESTATIONS_IZAR);
        for mut group in groups {
            if signatures == 0 || selected.len() == MAX_ATTESTATIONS_IZAR {
                break;
            }
            // Preserve arrival order when a budget cuts a group short. A
            // full orbit allocation still leaves room for core votes.
            group.votes.retain(|v| {
                if signatures == 0 || (v.orbit && orbit == 0) {
                    return false;
                }
                if let Some(p) = &mut measured {
                    p.selected.include(v.orbit);
                }
                signatures -= 1;
                orbit -= usize::from(v.orbit);
                true
            });
            if !group.votes.is_empty() {
                selected.push(group);
            }
        }
        let count = selected.iter().map(|g| g.votes.len()).sum::<usize>();
        let max_bits_len = ATTESTING_SET_LIMIT.div_ceil(SLOTS_PER_EPOCH as usize) / 8 + 1;
        out.reserve(
            count * XMSS_SIGNATURE_SIZE +
                selected.len() * (4 + ATTESTATION_PQ_FIXED + max_bits_len),
        );
        out.resize(4 * selected.len(), 0);
        for (i, group) in selected.into_iter().enumerate() {
            let start = out.len() as u32;
            out[i * 4..][..4].copy_from_slice(&start.to_le_bytes());
            group.write_ssz(out);
        }
    }
}

pub(in crate::tile) struct PqProposal<'a> {
    pub view: &'a StateReadView<'a>,
    pub shuffling: ShufflingRef<'a>,
    pub slot: Slot,
    pub parent_root: B256,
    pub builds_on_full_parent: bool,
}

impl PqProposal<'_> {
    fn flags(&self, data: AttestationDataView) -> Option<u8> {
        let current = self.slot / SLOTS_PER_EPOCH;
        validate_attestation_data_view(
            data,
            self.slot,
            current,
            current.saturating_sub(1),
            true,
            MIN_ATTESTATION_INCLUSION_DELAY_PQ,
        )
        .ok()?;
        let epoch = self.view.epoch.state();
        let vote = ParsedAttestationData::parse(data);
        vote.check_source(if data.target_epoch() == current {
            epoch.current_justified_checkpoint
        } else {
            epoch.previous_justified_checkpoint
        })
        .ok()?;

        let state = self.view.slot.state();
        let root_at = |slot| {
            if slot < state.slot { self.view.block_roots.at_slot(slot) } else { self.parent_root }
        };
        let full =
            self.builds_on_full_parent || state.payload_available(state.latest_block_header.slot);
        // Even a vote for a different target root can still earn source.
        vote.flags(root_at, self.slot, Some(u64::from(full))).ok().filter(|&flags| flags != 0)
    }

    fn eligible<'a>(
        &'a self,
        root: &B256,
        group: &'a Group,
        mut eligible: Option<&mut Counts>,
    ) -> Option<EligibleGroup<'a>> {
        let data = AttestationDataView::new(&group.data);
        let flags = self.flags(data)?;
        let target = data.target_epoch();
        if target < self.view.epoch.fork().epoch {
            return None;
        }
        let set = self.view.epoch.pq_tail().get(target)?;
        let current = target == self.slot / SLOTS_PER_EPOCH;
        let shuffling = self.shuffling.for_target(current);
        if !shuffling.indices_in_range(self.view.validators.count()) {
            return None;
        }
        let domain = bls::compute_domain(
            bls::DOMAIN_BEACON_ATTESTER,
            self.view.epoch.fork_version_at(target),
            &self.view.imm.genesis_validators_root,
        );
        let signing_root = bls::compute_signing_root(root, &domain);
        let mut votes = Vec::new();
        for vote in &group.votes {
            let index = vote.attester as usize;
            if index >= self.view.validators.count() ||
                vote.committee >= shuffling.committees_per_slot ||
                vote.signing_root != signing_root
            {
                continue;
            }
            let participation = if current {
                self.view.current_participation.get(index)
            } else {
                self.view.previous_participation.get(index)
            };
            if flags & !participation == 0 ||
                self.view.validator_xmss_pubkey(index) != Some(&vote.pubkey)
            {
                continue;
            }
            // The parent may have changed since gossip. Re-resolve committee
            // membership and position in the proposal's target shuffling.
            let committee = shuffling.committee(data.slot(), vote.committee);
            let Some(position) = committee.iter().position(|&index| index == vote.attester) else {
                continue;
            };
            let orbit = set.contains_orbit(vote.attester);
            if let Some(count) = &mut eligible {
                count.include(orbit);
            }
            votes.push(EligibleVote { vote, position, orbit });
        }

        let priority = if self.slot - data.slot() == 1 {
            0
        } else if flags & TIMELY_SOURCE_FLAG != 0 {
            1
        } else if !current {
            2
        } else {
            3
        };
        (!votes.is_empty()).then_some(EligibleGroup {
            order: group.order,
            data,
            shuffling,
            priority,
            votes,
        })
    }
}

struct EligibleVote<'a> {
    vote: &'a VerifiedPqVote,
    position: usize,
    orbit: bool,
}

struct EligibleGroup<'a> {
    order: u64,
    data: AttestationDataView<'a>,
    shuffling: &'a EpochShuffling<'a>,
    priority: u8,
    votes: Vec<EligibleVote<'a>>,
}

impl EligibleGroup<'_> {
    fn write_ssz(mut self, out: &mut Vec<u8>) {
        // Only committees with a surviving signer contribute to the bitlist.
        let mut committees = 0u64;
        for v in &self.votes {
            committees |= 1 << v.vote.committee;
        }
        let mut offsets = [0; MAX_COMMITTEES_PER_SLOT_PQ];
        let mut members = 0;
        for (index, offset) in offsets.iter_mut().enumerate() {
            if committees & (1 << index) != 0 {
                *offset = members;
                members += self.shuffling.committee(self.data.slot(), index).len();
            }
        }
        let bits_len = members / 8 + 1;
        let signatures_at = ATTESTATION_PQ_FIXED + bits_len;
        out.extend_from_slice(&(ATTESTATION_PQ_FIXED as u32).to_le_bytes());
        out.extend_from_slice(self.data.as_bytes());
        out.extend_from_slice(&(signatures_at as u32).to_le_bytes());
        out.extend_from_slice(&committees.to_le_bytes()[..COMMITTEE_BITS_SIZE]);
        let start = out.len();
        out.resize(start + bits_len, 0);
        for v in &self.votes {
            let bit = offsets[v.vote.committee] + v.position;
            out[start + bit / 8] |= 1 << (bit % 8);
        }
        out[start + members / 8] |= 1 << (members % 8);

        // Indexed attestations pair signatures with sorted validator indices,
        // independently of the committee order of the aggregation bits.
        self.votes.sort_unstable_by_key(|v| v.vote.attester);
        for v in self.votes {
            out.extend_from_slice(v.vote.signature.as_ref());
        }
    }
}

#[cfg(test)]
mod tests;
