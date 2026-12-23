use std::io::{self, Write};

use rustc_hash::FxHashSet;
use silver_preset::pq_variant::{ATTESTING_SET_EPOCHS, ATTESTING_SET_LIMIT};

use crate::{
    B256, DecomposeError, Epoch, SpecConfig,
    decompose::common::{u32_le, u64_le, validate_offsets},
    merkle::{merkleize, mix_in_length, uint64_chunk},
    progressive::ProgressiveHasher,
    types::MAX_EFFECTIVE_BALANCE_IZAR,
};

const OFFSET: usize = size_of::<u32>();
const INDEX: usize = size_of::<u64>();
const VECTOR_FIXED: usize = ATTESTING_SET_EPOCHS * OFFSET;
const SET_FIXED: usize = 8 + 2 * OFFSET + 8;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttestingSet {
    pub epoch: Epoch,
    /// Rank order is consensus data, including when the core freezes in a leak.
    pub core: Vec<u32>,
    pub orbit: Vec<u32>,
    pub orbit_candidate_count: u64,
}

impl AttestingSet {
    pub fn indices(&self) -> impl Iterator<Item = u32> + '_ {
        self.core.iter().chain(&self.orbit).copied()
    }

    pub fn contains_core(&self, index: u32) -> bool {
        self.core.contains(&index)
    }

    pub fn contains_orbit(&self, index: u32) -> bool {
        self.orbit.binary_search(&index).is_ok()
    }

    fn copy_from(&mut self, source: &Self) {
        assert!(
            source.core.len() <= ATTESTING_SET_LIMIT && source.orbit.len() <= ATTESTING_SET_LIMIT
        );
        self.epoch = source.epoch;
        self.core.clone_from(&source.core);
        self.orbit.clone_from(&source.orbit);
        self.orbit_candidate_count = source.orbit_candidate_count;
    }

    fn ssz_len(&self) -> usize {
        SET_FIXED + INDEX * (self.core.len() + self.orbit.len())
    }

    fn write(&self, w: &mut impl Write) -> io::Result<()> {
        w.write_all(&self.epoch.to_le_bytes())?;
        w.write_all(&(SET_FIXED as u32).to_le_bytes())?;
        w.write_all(&((SET_FIXED + INDEX * self.core.len()) as u32).to_le_bytes())?;
        w.write_all(&self.orbit_candidate_count.to_le_bytes())?;
        for index in self.indices() {
            w.write_all(&u64::from(index).to_le_bytes())?;
        }
        Ok(())
    }

    fn read(&mut self, bytes: &[u8]) -> Result<(), DecomposeError> {
        check_first_offset(bytes, "attesting_set", 8, SET_FIXED)?;
        let orbit = u32_le(bytes, 12) as usize;
        validate_offsets([SET_FIXED, orbit], SET_FIXED, bytes.len())?;
        self.epoch = u64_le(bytes, 0);
        self.orbit_candidate_count = u64_le(bytes, 16);
        read_indices("core", &bytes[SET_FIXED..orbit], &mut self.core)?;
        read_indices("orbit", &bytes[orbit..], &mut self.orbit)
    }

    fn root(&self) -> B256 {
        merkleize(&[
            uint64_chunk(self.epoch),
            indices_root(&self.core),
            indices_root(&self.orbit),
            uint64_chunk(self.orbit_candidate_count),
        ])
    }
}

fn check_first_offset(
    bytes: &[u8],
    field: &'static str,
    at: usize,
    fixed: usize,
) -> Result<(), DecomposeError> {
    if bytes.len() < fixed {
        return Err(DecomposeError::TruncatedFixedPart { len: bytes.len(), need: fixed });
    }
    let off = u32_le(bytes, at) as usize;
    if off != fixed {
        return Err(DecomposeError::GloasOffset { field, off, fixed });
    }
    Ok(())
}

fn read_indices(
    field: &'static str,
    bytes: &[u8],
    indices: &mut Vec<u32>,
) -> Result<(), DecomposeError> {
    let (values, remaining) = bytes.as_chunks::<INDEX>();
    if !remaining.is_empty() {
        return Err(DecomposeError::GloasFieldLen { field, len: bytes.len(), size: INDEX });
    }
    if values.len() > ATTESTING_SET_LIMIT {
        return Err(DecomposeError::GloasTooMany {
            field,
            n: values.len(),
            max: ATTESTING_SET_LIMIT,
        });
    }
    for value in values {
        let index = u64::from_le_bytes(*value);
        indices.push(u32::try_from(index).map_err(|_| DecomposeError::IndexOutOfRange {
            field,
            index,
            count: u32::MAX as usize + 1,
        })?);
    }
    Ok(())
}

fn indices_root(indices: &[u32]) -> B256 {
    let mut hasher = ProgressiveHasher::new();
    for group in indices.chunks(4) {
        let mut chunk = [0; 32];
        for (bytes, &index) in chunk.as_chunks_mut::<INDEX>().0.iter_mut().zip(group) {
            *bytes = u64::from(index).to_le_bytes();
        }
        hasher.push_chunk(chunk);
    }
    mix_in_length(&hasher.finalize(), indices.len())
}

#[derive(Debug, PartialEq, Eq)]
pub struct StateTail {
    sets: [AttestingSet; ATTESTING_SET_EPOCHS],
    roots: [B256; ATTESTING_SET_EPOCHS],
    pub core_entry_balance: u64,
}

// Snapshot readers may race an epoch promotion. Reserve each list's full bound
// once and reuse those allocations, including when a ring slot is recycled.
impl Default for StateTail {
    fn default() -> Self {
        Self {
            sets: std::array::from_fn(|_| AttestingSet {
                core: Vec::with_capacity(ATTESTING_SET_LIMIT),
                orbit: Vec::with_capacity(ATTESTING_SET_LIMIT),
                ..Default::default()
            }),
            roots: [AttestingSet::default().root(); ATTESTING_SET_EPOCHS],
            core_entry_balance: 0,
        }
    }
}

impl Clone for StateTail {
    fn clone(&self) -> Self {
        let mut tail = Self::default();
        tail.clone_from(self);
        tail
    }

    fn clone_from(&mut self, source: &Self) {
        for (set, other) in self.sets.iter_mut().zip(&source.sets) {
            set.copy_from(other);
        }
        self.roots = source.roots;
        self.core_entry_balance = source.core_entry_balance;
    }
}

impl StateTail {
    pub const WIDTH: usize = 50;
    pub const GAPS: &'static [usize] = &[8, 9, 10, 22, 23, 28, 46, 47];
    pub const ROOT_COUNT: usize = Self::WIDTH - Self::GAPS.len() - 40;
    pub(crate) const FIXED_SIZE: usize = OFFSET + 8;

    pub fn get(&self, epoch: Epoch) -> Option<&AttestingSet> {
        let set = &self.sets[epoch as usize % ATTESTING_SET_EPOCHS];
        (set.epoch == epoch).then_some(set)
    }

    pub(crate) fn set_root(&self, epoch: Epoch) -> Option<B256> {
        self.get(epoch).map(|_| self.roots[epoch as usize % ATTESTING_SET_EPOCHS])
    }

    pub fn set(&mut self, set: AttestingSet) {
        let slot = set.epoch as usize % ATTESTING_SET_EPOCHS;
        self.sets[slot].copy_from(&set);
        self.roots[slot] = set.root();
    }

    /// Check the invariants used by committee lookups, reward weighting and
    /// the next rotation before publishing a checkpoint to optimistic readers.
    pub(crate) fn validate_checkpoint(
        &self,
        cfg: &SpecConfig,
        current: Epoch,
        validators: usize,
    ) -> Result<(), DecomposeError> {
        if self.core_entry_balance >= 3 * MAX_EFFECTIVE_BALANCE_IZAR {
            return Err(DecomposeError::InvalidAttestingSet {
                epoch: current,
                reason: "core entry balance exceeds the maximum pending cost",
            });
        }
        for epoch in current.saturating_sub(1)..=current + 1 {
            self.get(epoch).ok_or(DecomposeError::MissingAttestingSet { epoch })?;
        }
        let mut seen = FxHashSet::default();
        for set in &self.sets {
            let invalid = |reason| DecomposeError::InvalidAttestingSet { epoch: set.epoch, reason };
            if set.core.len() as u64 > cfg.pq.core_size ||
                set.orbit.len() as u64 != set.orbit_candidate_count.min(cfg.pq.orbit_size) ||
                set.orbit_candidate_count > validators.saturating_sub(set.core.len()) as u64
            {
                return Err(invalid("inconsistent core size, orbit size or candidate count"));
            }
            if !set.orbit.is_sorted() {
                return Err(invalid("orbit must be in validator-index order"));
            }
            seen.clear();
            for index in set.indices() {
                if index as usize >= validators {
                    return Err(DecomposeError::IndexOutOfRange {
                        field: "attesting_sets",
                        index: u64::from(index),
                        count: validators,
                    });
                }
                if !seen.insert(index) {
                    return Err(invalid("duplicate validator"));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn variable_start(ssz: &[u8], fixed_at: usize) -> usize {
        u32_le(ssz, fixed_at) as usize
    }

    pub(crate) fn decode(
        ssz: &[u8],
        fixed_at: usize,
        variable_at: usize,
    ) -> Result<Self, DecomposeError> {
        let bytes = &ssz[variable_at..];
        check_first_offset(bytes, "attesting_sets", 0, VECTOR_FIXED)?;
        let offsets: [usize; ATTESTING_SET_EPOCHS] =
            std::array::from_fn(|i| u32_le(bytes, i * OFFSET) as usize);
        validate_offsets(offsets, VECTOR_FIXED, bytes.len())?;
        let mut tail =
            Self { core_entry_balance: u64_le(ssz, fixed_at + OFFSET), ..Default::default() };
        for (i, &start) in offsets.iter().enumerate() {
            let end = offsets.get(i + 1).copied().unwrap_or(bytes.len());
            tail.sets[i].read(&bytes[start..end])?;
            tail.roots[i] = tail.sets[i].root();
        }
        Ok(tail)
    }

    pub(crate) fn variable_len(&self) -> usize {
        VECTOR_FIXED + self.sets.iter().map(AttestingSet::ssz_len).sum::<usize>()
    }

    pub(crate) fn write_fixed(&self, w: &mut impl Write, offset: u32) -> io::Result<()> {
        w.write_all(&offset.to_le_bytes())?;
        w.write_all(&self.core_entry_balance.to_le_bytes())
    }

    pub(crate) fn write_variable(&self, w: &mut impl Write) -> io::Result<()> {
        let mut offset = VECTOR_FIXED;
        for set in &self.sets {
            w.write_all(&(offset as u32).to_le_bytes())?;
            offset += set.ssz_len();
        }
        for set in &self.sets {
            set.write(w)?;
        }
        Ok(())
    }

    pub fn roots(&self) -> [B256; Self::ROOT_COUNT] {
        [merkleize(&self.roots), uint64_chunk(self.core_entry_balance)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(tail: &StateTail) -> Vec<u8> {
        let mut out = Vec::new();
        tail.write_fixed(&mut out, StateTail::FIXED_SIZE as u32).unwrap();
        tail.write_variable(&mut out).unwrap();
        assert_eq!(out.len(), StateTail::FIXED_SIZE + tail.variable_len());
        out
    }

    fn decode(bytes: &[u8]) -> Result<StateTail, DecomposeError> {
        StateTail::decode(bytes, 0, StateTail::variable_start(bytes, 0))
    }

    #[test]
    fn pq_attesting_set_root_and_checkpoint() {
        let mut tail = StateTail { core_entry_balance: 99, ..Default::default() };
        tail.set(AttestingSet {
            epoch: 0,
            core: vec![3, 2, 8, 1, 0],
            orbit: vec![4, 5],
            orbit_candidate_count: 7,
        });
        tail.set(AttestingSet { epoch: 1, core: vec![8, 3], ..Default::default() });
        let bytes = encode(&tail);
        // Outer offsets are relative to the vector, inner offsets to each set.
        assert_eq!(&bytes[12..24], &[12, 0, 0, 0, 92, 0, 0, 0, 132, 0, 0, 0]);
        assert_eq!(&bytes[32..40], &[24, 0, 0, 0, 64, 0, 0, 0]);
        assert_eq!(decode(&bytes).unwrap(), tail);
        assert_eq!(
            hex::encode(tail.roots()[0]),
            "1048e07b35f3aa233bce8ee9eace1c78944f924151d716a4409b838e01d1a912"
        );
        assert_eq!(tail.roots()[1], uint64_chunk(99));
    }

    #[test]
    fn pq_attesting_set_rejects_bad_offsets_lengths_and_indices() {
        let mut tail = StateTail::default();
        tail.set(AttestingSet { epoch: 0, core: vec![1], ..Default::default() });
        let bytes = encode(&tail);
        for (at, value) in [(12, 13), (16, 11), (20, 255), (32, 25), (36, 31), (36, 33), (52, 1)] {
            let mut invalid = bytes.clone();
            invalid[at] = value;
            assert!(decode(&invalid).is_err(), "byte {at}");
        }
        for end in StateTail::FIXED_SIZE..bytes.len() {
            assert!(decode(&bytes[..end]).is_err());
        }
        let mut oversized = bytes;
        oversized.resize(oversized.len() + INDEX * (ATTESTING_SET_LIMIT + 1), 0);
        assert!(matches!(decode(&oversized), Err(DecomposeError::GloasTooMany { .. })));
    }

    #[test]
    fn checkpoint_rejects_missing_epochs_and_invalid_membership() {
        let cfg = SpecConfig::mainnet();
        let mut tail = StateTail::default();
        assert!(matches!(
            tail.validate_checkpoint(&cfg, 0, 10),
            Err(DecomposeError::MissingAttestingSet { epoch: 1 })
        ));
        let mut set = AttestingSet {
            epoch: 1,
            core: vec![7, 5],
            orbit: vec![2, 9],
            orbit_candidate_count: 2,
        };
        tail.set(set.clone());
        tail.validate_checkpoint(&cfg, 0, 10).unwrap();
        assert!(tail.validate_checkpoint(&cfg, 0, 9).is_err());
        for orbit in [vec![2, 7], vec![9, 2], vec![2, 2], vec![2]] {
            set.orbit = orbit;
            tail.set(set.clone());
            assert!(tail.validate_checkpoint(&cfg, 0, 10).is_err());
        }
        set.orbit = vec![2, 9];
        tail.set(set);
        tail.core_entry_balance = 3 * MAX_EFFECTIVE_BALANCE_IZAR - 1;
        tail.validate_checkpoint(&cfg, 0, 10).unwrap();
        tail.core_entry_balance += 1;
        assert!(tail.validate_checkpoint(&cfg, 0, 10).is_err());
    }

    #[test]
    fn pq_attesting_set_promotion_keeps_storage_and_disjoint_forks() {
        let mut base = StateTail::default();
        let core = base.get(0).unwrap().core.as_ptr();
        let mut child = base.clone();
        child.set(AttestingSet { epoch: 3, core: vec![12], ..Default::default() });
        assert!(child.get(0).is_none());
        assert!(base.get(3).is_none());
        base.clone_from(&child);
        assert_eq!(base, child);
        assert_eq!(base.get(3).unwrap().core.as_ptr(), core);
    }
}
