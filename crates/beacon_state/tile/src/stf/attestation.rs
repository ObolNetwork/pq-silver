use blst::min_pk::PublicKey;
use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, Checkpoint, Epoch, EpochView, Immutable, MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK,
    PARTICIPATION_WEIGHTS, PARTICIPATION_WEIGHTS_IZAR, ParticipationWriteView, SLOTS_PER_EPOCH,
    Slot, SlotStateWriteView, StateView, StateWriterView, TIMELY_HEAD_FLAG, TIMELY_SOURCE_FLAG,
    TIMELY_TARGET_FLAG, TreeSpec, ValidatorsView,
    bls::{self, SigBatch},
    pq::xmss_pubkey,
    pq_variant::{AttestingSet, LANES},
    xmss::SignatureCheck,
};
use silver_common::ssz_view::{
    AttestationDataView, AttestationPqView, AttestationView, XMSSSignature, bitvector_word,
};

use crate::{
    error::{AttestationError, Result},
    merkle, ssz_hash,
    stf::{
        BASE_REWARD_FACTOR, BlockVote, EFFECTIVE_BALANCE_INCREMENT, EpochShuffling,
        PROPOSER_WEIGHT, ShufflingRef, StfScratch, VoteBatch, VoteTarget, WEIGHT_DENOMINATOR,
        for_each_ssz_list_item, integer_sqrt,
    },
    validate,
};

const GLOAS_PAYLOAD_ABSENT: u64 = 0;
const GLOAS_PAYLOAD_PRESENT: u64 = 1;

pub fn collect_sigs_attestations(
    imm: &Immutable,
    epoch: &EpochView,
    validators: &ValidatorsView,
    attestation_data: &[u8],
    block_slot: Slot,
    shuffling: &ShufflingRef<'_>,
    sig_batch: &mut SigBatch,
) -> Result<(), AttestationError> {
    let current_epoch = block_slot / SLOTS_PER_EPOCH;
    for_each_ssz_list_item(
        attestation_data,
        |start, end| AttestationError::BadOffsets {
            start,
            end,
            parent_len: attestation_data.len(),
        },
        |att| {
            collect_sigs_single_attestation(
                imm,
                epoch,
                validators,
                att,
                current_epoch,
                shuffling,
                sig_batch,
            )
        },
    )
}

pub struct AttestedCommittees<'a> {
    shuffling: &'a EpochShuffling<'a>,
    slot: Slot,
    committee_bits: u64,
    agg_bits: &'a [u8],
}

impl<'a> AttestedCommittees<'a> {
    pub fn new(att: &'a [u8], shuffling: &'a EpochShuffling<'a>) -> Result<Self, AttestationError> {
        Self::from_fields(
            shuffling,
            AttestationView::data(att).slot(),
            bitvector_word(AttestationView::committee_bits(att)),
            AttestationView::aggregation_bits(att),
        )
    }

    fn from_fields(
        shuffling: &'a EpochShuffling<'a>,
        slot: Slot,
        committee_bits: u64,
        agg_bits: &'a [u8],
    ) -> Result<Self, AttestationError> {
        if committee_bits == 0 {
            return Err(AttestationError::EmptyCommitteeBits);
        }
        let committees_per_slot = shuffling.committees_per_slot;
        if committees_per_slot < u64::BITS as usize && (committee_bits >> committees_per_slot) != 0
        {
            return Err(AttestationError::CommitteeBitsOverflow {
                committees_per_slot,
                bits: committee_bits,
            });
        }
        Ok(Self { shuffling, slot, committee_bits, agg_bits })
    }

    pub fn resolve(
        att: &'a [u8],
        shuffling: &'a ShufflingRef<'a>,
        is_current: bool,
        validators_count: usize,
    ) -> Result<Self, AttestationError> {
        let epoch_shuffling = shuffling.for_target(is_current);
        if epoch_shuffling.is_empty() {
            return Err(AttestationError::EmptyShuffling);
        }
        let committees = Self::new(att, epoch_shuffling)?;
        committees.check_indices_addressable(validators_count)?;
        Ok(committees)
    }

    fn collect_pq(
        att: &'a [u8],
        shuffling: &'a EpochShuffling<'a>,
        validators_count: usize,
        out: &mut Vec<u32>,
    ) -> Result<(), AttestationError> {
        if shuffling.is_empty() {
            return Err(AttestationError::EmptyShuffling);
        }
        let committees = Self::from_fields(
            shuffling,
            AttestationPqView::data(att).slot(),
            bitvector_word(AttestationPqView::committee_bits(att)),
            AttestationPqView::aggregation_bits(att),
        )?;
        committees.check_indices_addressable(validators_count)?;
        committees.collect_participants(out)?;
        // The list is ordered by validator index, independently of committee order.
        if out.len() != AttestationPqView::signatures(att).len() ||
            out.windows(2).any(|pair| pair[0] == pair[1])
        {
            return Err(AttestationError::Malformed { len: att.len() });
        }
        Ok(())
    }

    /// Append the attesting validator indices to `out`, in ascending order:
    /// committee order is shuffled, and a monotonic sweep makes the
    /// per-attester column reads that follow sequential.
    fn collect_participants(&self, out: &mut Vec<u32>) -> Result<(), AttestationError> {
        out.clear();
        let mut agg_offset = 0usize;
        for (committee, base) in self.committees() {
            let before = out.len();
            for (j, &validator_idx) in committee.iter().enumerate() {
                if self.attested(base + j) {
                    out.push(validator_idx);
                }
            }
            if out.len() == before {
                return Err(AttestationError::EmptyCommittee);
            }
            agg_offset += committee.len();
        }

        let bitlist_len = merkle::bitlist_len(self.agg_bits);
        if bitlist_len != agg_offset {
            return Err(AttestationError::BitlistLenMismatch {
                expected: agg_offset,
                got: bitlist_len,
            });
        }
        out.sort_unstable();
        Ok(())
    }

    fn indices(&self) -> impl Iterator<Item = usize> + use<'_> {
        let bits = self.committee_bits;
        (0..self.shuffling.committees_per_slot).filter(move |ci| bits & (1u64 << ci) != 0)
    }

    fn attested(&self, bit_pos: usize) -> bool {
        self.agg_bits.get(bit_pos / 8).is_some_and(|b| b & (1 << (bit_pos % 8)) != 0)
    }

    /// Named committees paired with their base offset into `aggregation_bits`,
    /// ascending — member `j` of a committee based at `offset` is bit
    /// `offset + j`.
    fn committees(&self) -> impl Iterator<Item = (&'a [u32], usize)> + use<'_, 'a> {
        let mut agg_offset = 0usize;
        self.indices().map(move |ci| {
            let committee = self.shuffling.committee(self.slot, ci);
            let base = agg_offset;
            agg_offset += committee.len();
            (committee, base)
        })
    }

    fn members(&self, attested: bool) -> impl Iterator<Item = u32> + use<'_, 'a> {
        self.committees().flat_map(move |(committee, base)| {
            committee
                .iter()
                .enumerate()
                .filter_map(move |(j, &vi)| (self.attested(base + j) == attested).then_some(vi))
        })
    }

    fn attesters(&self) -> impl Iterator<Item = u32> + use<'_, 'a> {
        self.members(true)
    }

    fn missed(&self) -> impl Iterator<Item = u32> + use<'_, 'a> {
        self.members(false)
    }

    /// Errors if the shuffling outlived the registry it was taken against, so
    /// callers may index the validator columns with what lands in `out`.
    pub fn attesters_into(
        &self,
        validators_count: usize,
        out: &mut Vec<u32>,
    ) -> Result<(), AttestationError> {
        self.check_indices_addressable(validators_count)?;
        out.clear();
        out.extend(self.attesters());
        Ok(())
    }

    fn check_indices_addressable(&self, validators_count: usize) -> Result<(), AttestationError> {
        if self.shuffling.indices_in_range(validators_count) {
            return Ok(());
        }
        Err(AttestationError::ValidatorOutOfRange {
            vi: self.shuffling.required_validator_count - 1,
            count: validators_count,
        })
    }

    fn member_count(&self) -> usize {
        self.committees().map(|(committee, _)| committee.len()).sum()
    }

    /// Popcount over exactly `members` bits, so the bitlist's length sentinel
    /// and any trailing junk are excluded — the same set [`Self::attested`]
    /// reports over, without walking the committees.
    fn attested_count(&self, members: usize) -> usize {
        let whole = members / 8;
        let head: u32 = self.agg_bits.iter().take(whole).map(|b| b.count_ones()).sum();
        let tail = match (members % 8, self.agg_bits.get(whole)) {
            (0, _) | (_, None) => 0,
            (rem, Some(b)) => (b & ((1u8 << rem) - 1)).count_ones(),
        };
        (head + tail) as usize
    }

    fn aggregates<'b>(&self, epoch_aggs: &'b [PublicKey]) -> impl Iterator<Item = &'b PublicKey> {
        let offset = (self.slot % SLOTS_PER_EPOCH) as usize * self.shuffling.committees_per_slot;
        self.indices().map(move |ci| &epoch_aggs[offset + ci])
    }

    pub fn push_aggregate_sig(
        &self,
        validators: &ValidatorsView,
        sig: &[u8; 96],
        signing_root: B256,
        sig_batch: &mut SigBatch,
    ) {
        let members = self.member_count();
        let attested = self.attested_count(members);
        if attested == 0 {
            sig_batch.poison();
            return;
        }

        // Usually there are many more attested than missed, so we can subtract it from
        // sum
        let pubkey = |vi: u32| validators.pubkey_decompressed(vi as usize);
        let attesters_are_majority = attested * 2 > members;
        match self.shuffling.committee_aggs.filter(|_| attesters_are_majority) {
            Some(aggs) => sig_batch.push_aggregate_subtracted(
                self.aggregates(aggs),
                self.missed().map(pubkey),
                sig,
                signing_root,
            ),
            None => sig_batch.push_aggregate(self.attesters().map(pubkey), sig, signing_root),
        }
    }
}

#[timed]
pub fn collect_sigs_single_attestation(
    imm: &Immutable,
    epoch: &EpochView,
    validators: &ValidatorsView,
    att: &[u8],
    current_epoch: Epoch,
    shuffling: &ShufflingRef<'_>,
    sig_batch: &mut SigBatch,
) -> Result<(), AttestationError> {
    let (fork_epoch, prev_v, curr_v) = epoch.fork_descriptor();
    let data = AttestationView::data(att);
    let target_epoch = data.target_epoch();
    let is_current = target_epoch == current_epoch;
    let committees = AttestedCommittees::resolve(att, shuffling, is_current, validators.count())?;

    let fork_version = bls::fork_version_at_epoch(fork_epoch, prev_v, curr_v, target_epoch);
    let sig = AttestationView::signature(att);
    let object_root = ssz_hash::hash_attestation_data(data.as_bytes());
    let domain = bls::compute_domain(
        bls::DOMAIN_BEACON_ATTESTER,
        fork_version,
        &imm.genesis_validators_root,
    );
    let signing_root = bls::compute_signing_root(&object_root, &domain);

    committees.push_aggregate_sig(validators, sig, signing_root, sig_batch);
    Ok(())
}

/// Pass 1 for PQ. A shuffling orders the bits, but validator indices order
/// the individual signatures. Resolve and sort before pairing the two.
pub fn verify_attestation_pq(
    rv: &StateView,
    shuffling: &ShufflingRef<'_>,
    att: &[u8],
    indices: &mut Vec<u32>,
) -> Result<(), AttestationError> {
    verify_counted_attestation(rv, shuffling, att, indices, None)
}

pub(super) fn verify_counted_attestation(
    rv: &StateView,
    shuffling: &ShufflingRef<'_>,
    att: &[u8],
    indices: &mut Vec<u32>,
    fresh: Option<&mut u64>,
) -> Result<(), AttestationError> {
    if !AttestationPqView::check_canonical(att) {
        return Err(AttestationError::Malformed { len: att.len() });
    }
    let data = AttestationPqView::data(att);
    let shuffling = shuffling.for_target(data.target_epoch() == rv.slot.current_epoch());
    AttestedCommittees::collect_pq(att, shuffling, rv.validators.count(), indices)?;
    if !verify_attesters_pq(
        rv.imm,
        &rv.epoch,
        &rv.validators,
        data,
        indices.iter().copied().map(u64::from),
        AttestationPqView::signatures(att),
        fresh,
    ) {
        return Err(AttestationError::BadSignature);
    }
    Ok(())
}

/// Shared by ordinary votes and both sides of a slashing. Callers have
/// checked that the indices are strictly ascending and in range.
pub(super) fn verify_attesters_pq(
    imm: &Immutable,
    epoch: &EpochView,
    validators: &ValidatorsView,
    data: AttestationDataView,
    indices: impl ExactSizeIterator<Item = u64>,
    signatures: &[XMSSSignature],
    mut fresh: Option<&mut u64>,
) -> bool {
    if signatures.is_empty() || indices.len() != signatures.len() {
        return false;
    }
    let domain = bls::compute_domain(
        bls::DOMAIN_BEACON_ATTESTER,
        epoch.fork_version_at(data.target_epoch()),
        &imm.genesis_validators_root,
    );
    let signing_root =
        bls::compute_signing_root(&ssz_hash::hash_attestation_data(data.as_bytes()), &domain);
    let mut checks = indices.zip(signatures).map(|(vi, signature)| SignatureCheck {
        public_key: xmss_pubkey(validators.pubkey(vi as usize)),
        signing_root,
        signature,
    });
    // Check one SIMD batch at a time. Block budgets belong to the body,
    // independently of validating a single indexed attestation.
    let mut valid = [false; LANES];
    while checks.len() != 0 {
        let batch = &mut valid[..checks.len().min(LANES)];
        if let Some(count) = fresh.as_deref_mut() {
            *count += batch.len() as u64;
        }
        SignatureCheck::verify_batch(checks.by_ref().take(batch.len()), batch);
        if batch.contains(&false) {
            return false;
        }
    }
    true
}

/// Pass 2 — full data + state-dep validation, apply participation flags +
/// proposer rewards.
pub struct BlockAttestations<'a> {
    epoch: EpochView<'a>,
    current_epoch: Epoch,
    previous_epoch: Epoch,
    /// Gloas: the payload availability bit at the parent block's slot, which
    /// every vote's `index` is checked against. It is not at `data.slot`:
    /// the two differ across skipped slots.
    payload_index: Option<u64>,
    base_reward_per_increment: u64,
    shuffling: &'a ShufflingRef<'a>,
}

impl<'a> BlockAttestations<'a> {
    pub fn new(
        slot: &SlotStateWriteView,
        epoch: EpochView<'a>,
        block_slot: Slot,
        parent_slot: Option<Slot>,
        shuffling: &'a ShufflingRef<'a>,
    ) -> Self {
        let current_epoch = block_slot / SLOTS_PER_EPOCH;
        Self {
            epoch,
            current_epoch,
            previous_epoch: current_epoch.saturating_sub(1),
            payload_index: parent_slot.map(|parent| slot.state().payload_available(parent) as u64),
            base_reward_per_increment: EFFECTIVE_BALANCE_INCREMENT * BASE_REWARD_FACTOR /
                integer_sqrt(slot.total_active_stake(current_epoch)),
            shuffling,
        }
    }

    #[timed]
    pub fn process_body(
        &self,
        view: &mut StateWriterView,
        attestation_data: &[u8],
        proposer_index: u32,
        votes_sink: &mut VoteBatch<BlockVote>,
        scratch: &mut StfScratch,
    ) -> Result<u64, AttestationError> {
        if attestation_data.is_empty() {
            return Ok(0);
        }
        let proposer_reward_denominator =
            (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) * WEIGHT_DENOMINATOR / PROPOSER_WEIGHT;
        let mut proposer_reward = 0u64;
        let mut orbit_signatures = 0;
        for_each_ssz_list_item(
            attestation_data,
            |start, end| AttestationError::BadOffsets {
                start,
                end,
                parent_len: attestation_data.len(),
            },
            |att| {
                let applied = self.process(view, att, votes_sink, scratch)?;
                proposer_reward += applied.proposer_reward_numerator / proposer_reward_denominator;
                orbit_signatures += applied.orbit_signatures;
                Ok(())
            },
        )?;
        if orbit_signatures > MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK {
            return Err(AttestationError::TooManyOrbitSignatures {
                count: orbit_signatures,
                max: MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK,
            });
        }

        let balance = view.balances.get(proposer_index as usize);
        view.balances.set(proposer_index, balance.saturating_add(proposer_reward));
        Ok(proposer_reward)
    }

    fn process(
        &self,
        view: &mut StateWriterView,
        att: &[u8],
        votes_sink: &mut VoteBatch<BlockVote>,
        scratch: &mut StfScratch,
    ) -> Result<AppliedFlags, AttestationError> {
        let current_slot = view.slot.state().slot;
        let is_gloas = self.epoch.since_gloas(view.imm);
        let is_pq = self.epoch.is_pq(view.imm);
        let data = if is_pq { AttestationPqView::data(att) } else { AttestationView::data(att) };
        validate::validate_attestation_data_view(
            data,
            current_slot,
            self.current_epoch,
            self.previous_epoch,
            is_gloas,
            self.epoch.min_attestation_inclusion_delay(view.imm),
        )?;

        let parsed = ParsedAttestationData::parse(data);
        let is_current = self.target_is_current(parsed.target_epoch)?;
        parsed.check_source(self.justified(is_current))?;

        let payload_index = if is_gloas {
            Some(self.payload_index.ok_or(AttestationError::MissingParentSlot)?)
        } else {
            None
        };
        let flags =
            parsed.flags(|slot| view.block_roots.at_slot(slot), current_slot, payload_index)?;

        let target = VoteTarget {
            block_root: *parsed.beacon_block_root,
            target_epoch: parsed.target_epoch,
            attestation_slot: parsed.att_slot,
            payload_present: parsed.payload_present(),
        };
        let count = view.validators.count();
        let attesting_set = if is_pq {
            let shuffling = self.shuffling.for_target(is_current);
            AttestedCommittees::collect_pq(att, shuffling, count, &mut scratch.active)?;
            let epoch = parsed.target_epoch;
            Some(
                self.epoch
                    .pq_tail()
                    .get(epoch)
                    .ok_or(AttestationError::MissingAttestingSet { epoch })?,
            )
        } else {
            AttestedCommittees::resolve(att, self.shuffling, is_current, count)?
                .collect_participants(&mut scratch.active)?;
            None
        };
        votes_sink.push(BlockVote { target, target_root: *parsed.target_root }, &scratch.active);
        let attesters = &scratch.active;

        if flags == 0 && !is_pq {
            return Ok(AppliedFlags::default());
        }
        // Distinct `Previous`/`Current` types can't share one binding, so branch
        // and let each arm monomorphise the generic helper for its column.
        let validators = view.validators.reader();
        let applied = if is_current {
            self.apply_flags(
                &mut view.current_participation,
                &validators,
                attesters,
                flags,
                attesting_set,
            )
        } else {
            self.apply_flags(
                &mut view.previous_participation,
                &validators,
                attesters,
                flags,
                attesting_set,
            )
        };

        view.slot.epoch_balances_mut().add_target_attesters(is_current, applied.new_target_eb);

        if is_gloas &&
            applied.first_participation_eb > 0 &&
            parsed.is_same_slot(|slot| view.block_roots.at_slot(slot))
        {
            accrue_builder_payment_weight(
                &mut view.slot,
                parsed.att_slot,
                is_current,
                applied.first_participation_eb,
            );
        }

        Ok(applied)
    }

    fn target_is_current(&self, target: Epoch) -> Result<bool, AttestationError> {
        let (curr, prev) = (self.current_epoch, self.previous_epoch);
        if target == curr {
            Ok(true)
        } else if target == prev {
            Ok(false)
        } else {
            Err(AttestationError::TargetEpochOutOfWindow { target, prev, curr })
        }
    }

    fn justified(&self, is_current: bool) -> Checkpoint {
        let es = self.epoch.state();
        if is_current { es.current_justified_checkpoint } else { es.previous_justified_checkpoint }
    }

    fn apply_flags<M: TreeSpec<Val = u8>>(
        &self,
        participation: &mut ParticipationWriteView<M>,
        validators: &ValidatorsView,
        attesters: &[u32],
        flags: u8,
        attesting_set: Option<&AttestingSet>,
    ) -> AppliedFlags {
        let mut applied = AppliedFlags::default();
        let epoch_increments = self.epoch.increments();
        let weights = if attesting_set.is_some() {
            PARTICIPATION_WEIGHTS_IZAR
        } else {
            PARTICIPATION_WEIGHTS
        };
        for &vi in attesters {
            // Count every included orbit signature, even if an earlier vote
            // already earned all its flags or this vote is no longer timely.
            let orbit = attesting_set.filter(|set| set.contains_orbit(vi));
            applied.orbit_signatures += usize::from(orbit.is_some());
            let prev = participation.get(vi as usize);
            let gained = flags & !prev;
            if gained == 0 {
                continue;
            }
            let increments = epoch_increments.get(vi);
            let effective_balance = increments * EFFECTIVE_BALANCE_INCREMENT;
            debug_assert_eq!(
                effective_balance,
                validators.effective_balance(vi as usize),
                "stale effective-balance increment for validator {vi}",
            );
            let weight: u64 = (0..3).map(|fi| u64::from(gained >> fi & 1) * weights[fi]).sum();
            let mut base = increments * self.base_reward_per_increment;
            if let Some(set) = orbit {
                // Spec get_attester_base_reward rounds before applying flag weights.
                base = (u128::from(base) * u128::from(set.orbit_candidate_count) /
                    set.orbit.len() as u128) as u64;
            }
            applied.proposer_reward_numerator += base * weight;
            if gained & TIMELY_TARGET_FLAG != 0 && !validators.is_slashed(vi as usize) {
                applied.new_target_eb += effective_balance;
            }
            if prev == 0 {
                applied.first_participation_eb += effective_balance;
            }
            participation.set(vi, prev | gained);
        }
        applied
    }
}

fn accrue_builder_payment_weight(
    slot: &mut SlotStateWriteView,
    att_slot: Slot,
    is_current: bool,
    first_participation_eb: u64,
) {
    let spe = SLOTS_PER_EPOCH as usize;
    let slot_in_epoch = att_slot as usize % spe;
    let ring = if is_current { spe + slot_in_epoch } else { slot_in_epoch };
    if slot.state().builder_pending_payments[ring].withdrawal.amount > 0 {
        slot.state_mut().builder_pending_payments[ring].weight += first_participation_eb;
    }
}

pub(crate) struct ParsedAttestationData<'a> {
    pub(crate) att_slot: Slot,
    index: u64,
    beacon_block_root: &'a B256,
    source_epoch: Epoch,
    source_root: &'a B256,
    pub(crate) target_epoch: Epoch,
    target_root: &'a B256,
}

impl<'a> ParsedAttestationData<'a> {
    pub(crate) fn parse(data: AttestationDataView<'a>) -> Self {
        Self {
            att_slot: data.slot(),
            index: data.index(),
            beacon_block_root: data.beacon_block_root(),
            source_epoch: data.source_epoch(),
            source_root: data.source_root(),
            target_epoch: data.target_epoch(),
            target_root: data.target_root(),
        }
    }

    pub(crate) fn check_source(&self, justified: Checkpoint) -> Result<(), AttestationError> {
        if self.source_epoch != justified.epoch || *self.source_root != justified.root {
            return Err(AttestationError::SourceMismatch {
                expected_epoch: justified.epoch,
                expected_root: justified.root,
                got_epoch: self.source_epoch,
                got_root: *self.source_root,
            });
        }
        Ok(())
    }

    /// Gloas: whether it votes for the block proposed at its slot. `root_at`
    /// is the state's `get_block_root_at_slot`.
    pub(crate) fn is_same_slot(&self, root_at: impl Fn(Slot) -> B256) -> bool {
        self.att_slot == 0 ||
            (*self.beacon_block_root == root_at(self.att_slot) &&
                *self.beacon_block_root != root_at(self.att_slot - 1))
    }

    pub(crate) fn payload_present(&self) -> bool {
        self.index == GLOAS_PAYLOAD_PRESENT
    }

    /// Gloas: whether `index` names the attested block's payload status,
    /// `payload_index` unless the block is from the vote's own slot. The
    /// payload is revealed after the block, so a same-slot vote must claim
    /// "absent".
    fn payload_matches(
        &self,
        root_at: impl Fn(Slot) -> B256,
        payload_index: u64,
    ) -> Result<bool, AttestationError> {
        let same_slot = self.is_same_slot(root_at);
        if self.index > GLOAS_PAYLOAD_PRESENT || same_slot && self.index != GLOAS_PAYLOAD_ABSENT {
            return Err(AttestationError::InvalidPayloadIndex { index: self.index });
        }
        Ok(same_slot || self.index == payload_index)
    }

    /// The spec's `get_attestation_participation_flag_indices`, as flag bits.
    /// `root_at` is the state's `get_block_root_at_slot`; `payload_index` is
    /// `None` before Gloas.
    pub(crate) fn flags(
        &self,
        root_at: impl Fn(Slot) -> B256,
        current_slot: Slot,
        payload_index: Option<u64>,
    ) -> Result<u8, AttestationError> {
        let expected_target_root = root_at(self.target_epoch * SLOTS_PER_EPOCH);
        let is_matching_target = *self.target_root == expected_target_root;
        let expected_head_root = root_at(self.att_slot);
        let mut is_matching_head =
            is_matching_target && *self.beacon_block_root == expected_head_root;
        if let Some(payload_index) = payload_index {
            is_matching_head &= self.payload_matches(&root_at, payload_index)?;
        }
        let inclusion_delay = current_slot.saturating_sub(self.att_slot);

        Ok((u8::from(inclusion_delay <= SLOTS_PER_EPOCH.isqrt()) * TIMELY_SOURCE_FLAG) |
            (u8::from(is_matching_target) * TIMELY_TARGET_FLAG) |
            (u8::from(is_matching_head && inclusion_delay == 1) * TIMELY_HEAD_FLAG))
    }
}

#[derive(Default)]
struct AppliedFlags {
    proposer_reward_numerator: u64,
    orbit_signatures: usize,
    /// Gloas builder-payment weight: effective balance of the attesters this
    /// attestation brought from no participation to some.
    first_participation_eb: u64,
    /// Unslashed attesters that newly earned TIMELY_TARGET.
    new_target_eb: u64,
}

#[cfg(test)]
mod tests {
    use super::{AttestedCommittees, EpochShuffling, SLOTS_PER_EPOCH};

    /// `attested_count` short-circuits the committee walk, so it has to agree
    /// with the `members` walk on every bitlist shape — including ones too
    /// short to cover the members.
    #[test]
    fn attested_count_matches_walk() {
        let shuffled: Vec<u32> = (0..20 * SLOTS_PER_EPOCH as u32).collect();
        let shuffling = EpochShuffling::with_committees_per_slot(&shuffled, 2);

        for agg_bits in [
            vec![0xFF, 0xFF, 0xFF],
            vec![0b1010_1010, 0b0101_0101, 0b0000_0011],
            vec![0x00, 0x00, 0x00],
            vec![0xFF, 0x0F],
            vec![0xFF],
            vec![],
        ] {
            let committees = AttestedCommittees {
                shuffling: &shuffling,
                slot: 0,
                committee_bits: 0b11,
                agg_bits: &agg_bits,
            };
            let members = committees.member_count();
            assert_eq!(members, 20, "two 10-member committees");

            let walked = committees.attesters().count();
            assert_eq!(committees.attested_count(members), walked, "bits {agg_bits:?}");
        }
    }
}
