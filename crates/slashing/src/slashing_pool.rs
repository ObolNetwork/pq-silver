use std::{cmp::Reverse, mem};

use flux::spine::SpineProducer;
use silver_beacon_state_data::{
    Epoch, EpochReadView, SLOTS_PER_EPOCH, SpecConfig, StateReadView, ValidatorsView, Version,
};
use silver_common::{BeaconStateEvent, PoolChange, TCacheProducer, TCacheRead, TProducer};
use silver_log::warn;
use silver_ssz::ssz_view::{
    AttesterSlashingPqView, AttesterSlashingView, BEACON_BLOCK_HEADER_SIZE, BeaconBlockHeaderView,
    IndexedAttestationPqView, MAX_ATTESTER_SLASHINGS_ELECTRA, MAX_ATTESTER_SLASHINGS_IZAR,
    MAX_PROPOSER_SLASHINGS, PROPOSER_SLASHING_PQ_SIZE, PROPOSER_SLASHING_SIZE,
};

use crate::pq_variant::{MAX_SHARED, append_subset};

const PROPOSER_SLASHINGS_CAPACITY: usize = 128;
// Attester proofs can occupy about 2.5 MiB each, including offender indices.
const ATTESTER_SLASHINGS_CAPACITY: usize = 16;
// Two blocks of singleton proofs, or at most 36 MiB of mainnet PQ proofs.
const PQ_ATTESTER_SLASHINGS_CAPACITY: usize = 2 * MAX_ATTESTER_SLASHINGS_IZAR;

const _: () = assert!(MAX_ATTESTER_SLASHINGS_ELECTRA == 1);
// Even one proof per selected signer fits both presets.
const _: () = assert!(MAX_SHARED <= MAX_ATTESTER_SLASHINGS_IZAR);

/// Accepts proofs already verified on `head`; does not verify signatures or
/// slashing conditions. Ranks proofs by the effective balance they can slash.
/// Holds BLS or PQ proofs, as the forks of the blocks it packs for carry.
pub struct SlashingPool {
    proposer: Bounded<ProposerSlashing, PROPOSER_SLASHINGS_CAPACITY>,
    attester: Bounded<AttesterSlashing, ATTESTER_SLASHINGS_CAPACITY>,
    pq_attester: Bounded<AttesterSlashing, PQ_ATTESTER_SLASHINGS_CAPACITY>,
    /// Shared by both kinds, so ids order proofs by admission.
    next_id: u64,
    events: Option<SpineProducer<BeaconStateEvent>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Stored,
    /// Stored in place of the least valuable proof of its kind.
    Replaced,
    /// Worth no more than any stored proof of its kind.
    Dropped,
    /// A signer's key may differ on the fork a block is built on.
    UnfinalizedSigner,
}

/// The SSZ lists a block body carries, reused across selections.
#[derive(Default)]
pub struct Selection {
    proposer_slashings: Vec<u8>,
    attester_slashings: Vec<u8>,
    attester_signature_count: usize,
    /// Every offender named by the selected proofs, slashable or not.
    offenders: Vec<usize>,
}

impl Selection {
    pub fn proposer_slashings(&self) -> &[u8] {
        &self.proposer_slashings
    }

    pub fn attester_slashings(&self) -> &[u8] {
        &self.attester_slashings
    }

    /// PQ signatures spent on both sides of the selected attester slashings.
    pub fn attester_signature_count(&self) -> usize {
        self.attester_signature_count
    }

    pub fn offenders(&self) -> &[usize] {
        &self.offenders
    }

    pub fn clear(&mut self) {
        self.proposer_slashings.clear();
        self.attester_slashings.clear();
        self.attester_signature_count = 0;
        self.offenders.clear();
    }
}

impl Default for SlashingPool {
    fn default() -> Self {
        Self {
            proposer: Bounded::new(),
            attester: Bounded::new(),
            pq_attester: Bounded::new(),
            next_id: 0,
            events: None,
        }
    }
}

impl SlashingPool {
    pub fn with_producer(&mut self, events: SpineProducer<BeaconStateEvent>) {
        self.events = Some(events);
    }

    /// `ssz` is a BLS or a PQ `ProposerSlashing`. `head` values the stored
    /// proofs when the pool is full; `handoff` carries an admitted proof's
    /// bytes to the pool's mirrors.
    pub fn insert_proposer_slashing(
        &mut self,
        ssz: &[u8],
        head: &StateReadView,
        handoff: &mut TProducer,
    ) -> Admission {
        debug_assert!(matches!(ssz.len(), PROPOSER_SLASHING_SIZE | PROPOSER_SLASHING_PQ_SIZE));
        let head = ForkFacts::of(head);
        let id = self.next_id;
        let (admission, evicted) =
            self.proposer.admit(ProposerSlashing::new(ssz, head, id), |p| p.value(head));
        if let Some(evicted) = evicted {
            publish(&mut self.events, PoolChange::ProposerSlashingRemoved { id: evicted.id });
        }
        if admission != Admission::Dropped {
            self.next_id += 1;
            self.publish_added(handoff, ssz, |ssz| PoolChange::ProposerSlashingAdded { id, ssz });
        }
        admission
    }

    /// `offenders` are the validators both attestations name; `head` values
    /// the stored proofs when the pool is full.
    pub fn insert_attester_slashing(
        &mut self,
        ssz: &[u8],
        offenders: &[u32],
        head: &StateReadView,
        handoff: &mut TProducer,
    ) -> Admission {
        let finalized = head.validators.finalized().validator_count() as u64;
        let head = ForkFacts::of(head);
        let (offenders, target_epochs) = if head.pq {
            debug_assert!(AttesterSlashingPqView::check_canonical(ssz));
            // Only shared signers with finalized keys may enter a proposal.
            // Keep the submitted proof intact for the API mirror.
            let n = offenders.partition_point(|&vi| u64::from(vi) < finalized);
            if n == 0 {
                return Admission::UnfinalizedSigner;
            }
            let sides = [
                AttesterSlashingPqView::attestation_1(ssz),
                AttesterSlashingPqView::attestation_2(ssz),
            ];
            (&offenders[..n], sides.map(|side| IndexedAttestationPqView::data(side).target_epoch()))
        } else {
            debug_assert!(AttesterSlashingView::check_size(ssz));
            // A BLS aggregate signature commits to every signer on its side.
            let signers = [
                AttesterSlashingView::att1_attesting_indices(ssz),
                AttesterSlashingView::att2_attesting_indices(ssz),
            ];
            if signers
                .iter()
                .filter_map(|list| list.last_chunk())
                .any(|&last| u64::from_le_bytes(last) >= finalized)
            {
                return Admission::UnfinalizedSigner;
            }
            let epochs = [
                AttesterSlashingView::att1_target_epoch(ssz),
                AttesterSlashingView::att2_target_epoch(ssz),
            ];
            (offenders, epochs)
        };
        let id = self.next_id;
        let incoming = AttesterSlashing::new(ssz, offenders, target_epochs, head, id);
        let value = |a: &AttesterSlashing| a.value(head, &[]);
        let (admission, evicted) = if head.pq {
            self.pq_attester.admit(incoming, value)
        } else {
            self.attester.admit(incoming, value)
        };
        if let Some(evicted) = evicted {
            publish(&mut self.events, PoolChange::AttesterSlashingRemoved { id: evicted.id });
        }
        if admission != Admission::Dropped {
            self.next_id += 1;
            self.publish_added(handoff, ssz, |ssz| PoolChange::AttesterSlashingAdded { id, ssz });
        }
        admission
    }

    /// Without room in `handoff` the mirrors miss this proof.
    fn publish_added(
        &mut self,
        handoff: &mut TProducer,
        ssz: &[u8],
        change: impl FnOnce(TCacheRead) -> PoolChange,
    ) {
        if self.events.is_none() {
            return;
        }
        let Some(read) = handoff.write_with(ssz.len(), |buf| buf.copy_from_slice(ssz)) else {
            warn!(len = ssz.len(), "beacon_state tcache full; pooled slashing not published");
            return;
        };
        publish(&mut self.events, change(read));
    }

    /// `pre_state` must be the proposal's parent state advanced into its epoch.
    ///
    /// Proposer slashings apply first. An attester slashing must still slash
    /// someone afterward, or the block is invalid.
    pub fn select(&self, spec: &SpecConfig, pre_state: &StateReadView, into: &mut Selection) {
        let pre_state = ForkFacts::of(pre_state);
        into.clear();

        let mut ranked = [(Reverse(0), 0); PROPOSER_SLASHINGS_CAPACITY];
        let mut ranked_len = 0;
        for (i, p) in self.proposer.0.iter().enumerate() {
            let balance = p.value(pre_state);
            if balance > 0 {
                ranked[ranked_len] = (Reverse(balance), i);
                ranked_len += 1;
            }
        }
        // Ties keep insertion order.
        ranked[..ranked_len].sort_unstable();

        let mut slashed = [0; MAX_PROPOSER_SLASHINGS];
        let mut slashed_len = 0;
        for &(_, i) in &ranked[..ranked_len] {
            if slashed_len == MAX_PROPOSER_SLASHINGS {
                break;
            }
            let p = &self.proposer.0[i];
            if slashed[..slashed_len].contains(&p.offender()) {
                continue;
            }
            slashed[slashed_len] = p.offender();
            slashed_len += 1;
            into.proposer_slashings.extend_from_slice(&p.ssz);
        }
        let slashed = &slashed[..slashed_len];
        into.offenders.extend_from_slice(slashed);

        if pre_state.pq {
            return self.select_pq_attesters(pre_state, into);
        }

        if spec.attester_slashings_disabled_at(pre_state.epoch) {
            return;
        }

        let attester_slashing = self
            .attester
            .0
            .iter()
            .map(|a| (a.value(pre_state, slashed), a))
            .filter(|&(balance, _)| balance > 0)
            .max_by_key(|&(balance, _)| balance);
        if let Some((_, a)) = attester_slashing {
            let only_offset = size_of::<u32>() as u32;
            into.attester_slashings.extend_from_slice(&only_offset.to_le_bytes());
            into.attester_slashings.extend_from_slice(&a.ssz);
            into.offenders.extend(a.offenders.iter().map(|&vi| vi as usize));
        }
    }

    fn select_pq_attesters(&self, fork: ForkFacts, into: &mut Selection) {
        // Every PQ offender costs exactly two signatures. Rank individual
        // offenders to use the remaining budget even for a partial proof.
        let mut ranked = Vec::new();
        for (proof, a) in self.pq_attester.0.iter().enumerate() {
            if !a.signatures_hold(fork) {
                continue;
            }
            for &vi in &a.offenders {
                let balance = fork.slashable_balance(vi as usize);
                if balance > 0 {
                    ranked.push((Reverse(balance), proof, vi));
                }
            }
        }
        ranked.sort_unstable();
        let mut chosen = Vec::new();
        for (_, proof, vi) in ranked {
            // Exclude both proposer slashings and overlapping proofs.
            if into.offenders.contains(&(vi as usize)) {
                continue;
            }
            into.offenders.push(vi as usize);
            chosen.push((proof, vi));
            if chosen.len() == MAX_SHARED {
                break;
            }
        }
        into.attester_signature_count = 2 * chosen.len();

        // Group by proof, then serialize the two sides in validator order.
        chosen.sort_unstable();
        let groups = chosen.chunk_by(|a, b| a.0 == b.0);
        let list = &mut into.attester_slashings;
        list.resize(groups.clone().count() * size_of::<u32>(), 0);
        for (i, group) in groups.enumerate() {
            let offset = list.len() as u32;
            list[i * 4..][..4].copy_from_slice(&offset.to_le_bytes());
            let proof = &self.pq_attester.0[group[0].0];
            append_subset(list, &proof.ssz, group.iter().map(|&(_, vi)| vi));
        }
    }

    /// Retains proofs until all offenders are slashed or withdrawable in
    /// `finalized`. Ignores signing versions: the head may have upgraded
    /// before finalization.
    pub fn prune(&mut self, finalized: &StateReadView) {
        let finalized = ForkFacts::of(finalized);
        let Self { proposer, attester, pq_attester, events, .. } = self;
        proposer.0.retain(|p| {
            let retired = p.is_retired(finalized);
            if retired {
                publish(events, PoolChange::ProposerSlashingRemoved { id: p.id });
            }
            !retired
        });
        for entries in [&mut attester.0, &mut pq_attester.0] {
            entries.retain(|a| {
                let retired = a.is_retired(finalized);
                if retired {
                    publish(events, PoolChange::AttesterSlashingRemoved { id: a.id });
                }
                !retired
            });
        }
    }
}

fn publish(events: &mut Option<SpineProducer<BeaconStateEvent>>, change: PoolChange) {
    if let Some(events) = events {
        events.produce(&BeaconStateEvent::PoolChange(change).into());
    }
}

struct ProposerSlashing {
    /// BLS and PQ proofs both open with the first header.
    ssz: Box<[u8]>,
    signing_version: Version,
    id: u64,
}

impl ProposerSlashing {
    fn new(ssz: &[u8], head: ForkFacts, id: u64) -> Self {
        let mut slashing = Self { ssz: ssz.into(), signing_version: Version::default(), id };
        slashing.signing_version = head.signing_version(slashing.signing_epoch());
        slashing
    }

    fn header(&self) -> &[u8; BEACON_BLOCK_HEADER_SIZE] {
        self.ssz[..BEACON_BLOCK_HEADER_SIZE].try_into().expect("a proof holds a header")
    }

    fn offender(&self) -> usize {
        BeaconBlockHeaderView::proposer_index(self.header()) as usize
    }

    fn signing_epoch(&self) -> Epoch {
        BeaconBlockHeaderView::slot(self.header()) / SLOTS_PER_EPOCH
    }

    fn signatures_hold(&self, fork: ForkFacts) -> bool {
        // The previous signing version can still match after the upgrade,
        // but the block has switched to fixed-size XMSS headers.
        (self.ssz.len() == PROPOSER_SLASHING_PQ_SIZE) == fork.pq &&
            fork.signing_version(self.signing_epoch()) == self.signing_version
    }

    fn value(&self, fork: ForkFacts) -> u64 {
        if self.signatures_hold(fork) { fork.slashable_balance(self.offender()) } else { 0 }
    }

    fn is_retired(&self, fork: ForkFacts) -> bool {
        fork.is_retired(self.offender())
    }
}

struct AttesterSlashing {
    ssz: Vec<u8>,
    offenders: Vec<u32>,
    signing_epochs: [Epoch; 2],
    signing_versions: [Version; 2],
    id: u64,
}

impl AttesterSlashing {
    fn new(
        ssz: &[u8],
        offenders: &[u32],
        signing_epochs: [Epoch; 2],
        head: ForkFacts,
        id: u64,
    ) -> Self {
        Self {
            ssz: ssz.to_vec(),
            offenders: offenders.to_vec(),
            signing_epochs,
            signing_versions: signing_epochs.map(|epoch| head.signing_version(epoch)),
            id,
        }
    }

    fn signatures_hold(&self, fork: ForkFacts) -> bool {
        self.signing_epochs.map(|epoch| fork.signing_version(epoch)) == self.signing_versions
    }

    fn value(&self, fork: ForkFacts, excluded: &[usize]) -> u64 {
        if !self.signatures_hold(fork) {
            return 0;
        }
        self.offenders
            .iter()
            .map(|&vi| vi as usize)
            .filter(|vi| !excluded.contains(vi))
            .map(|vi| fork.slashable_balance(vi))
            .sum()
    }

    fn is_retired(&self, fork: ForkFacts) -> bool {
        self.offenders.iter().all(|&vi| fork.is_retired(vi as usize))
    }
}

struct Bounded<T, const N: usize>(Vec<T>);

impl<T, const N: usize> Bounded<T, N> {
    fn new() -> Self {
        Self(Vec::with_capacity(N))
    }

    /// Also returns the proof a replacement evicted.
    fn admit(&mut self, incoming: T, value: impl Fn(&T) -> u64) -> (Admission, Option<T>) {
        if self.0.len() < N {
            self.0.push(incoming);
            return (Admission::Stored, None);
        }
        let least = self.0.iter().enumerate().map(|(i, e)| (i, value(e))).min_by_key(|&(_, v)| v);
        match least {
            Some((i, least_value)) if value(&incoming) > least_value => {
                (Admission::Replaced, Some(mem::replace(&mut self.0[i], incoming)))
            }
            _ => (Admission::Dropped, None),
        }
    }
}

#[derive(Clone, Copy)]
struct ForkFacts<'a> {
    validators: ValidatorsView<'a>,
    versions: EpochReadView<'a>,
    epoch: Epoch,
    pq: bool,
}

impl<'a> ForkFacts<'a> {
    fn of(state: &StateReadView<'a>) -> Self {
        Self {
            validators: state.validators,
            versions: state.epoch,
            epoch: state.slot.current_epoch(),
            pq: state.is_pq(),
        }
    }

    /// A later fork upgrade can change the version for the same message
    /// epoch, and with it the signing domain.
    fn signing_version(self, message_epoch: Epoch) -> Version {
        self.versions.fork_version_at(message_epoch)
    }

    fn slashable_balance(self, vi: usize) -> u64 {
        if vi < self.validators.count() && self.validators.is_slashable(vi, self.epoch) {
            self.validators.effective_balance(vi)
        } else {
            0
        }
    }

    fn is_retired(self, vi: usize) -> bool {
        vi < self.validators.count() &&
            (self.validators.is_slashed(vi) ||
                self.epoch >= self.validators.withdrawable_epoch(vi))
    }
}

#[cfg(test)]
mod tests;
