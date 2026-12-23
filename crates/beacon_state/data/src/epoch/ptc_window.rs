use crate::{
    gloas::{PTC_WINDOW_LEN, PtcCommittee, zeroed_ptc_window},
    merkle::{B256, MerkleStack, hash_uint64_vector, merkleize},
    types::{Epoch, MIN_SEED_LOOKAHEAD, PTC_SIZE, SLOTS_PER_EPOCH},
};

const SPE: usize = SLOTS_PER_EPOCH as usize;

const EMPTY_COMMITTEE_ROOT: B256 = MerkleStack::empty_root(PTC_SIZE * size_of::<u64>() / 32);

/// `ptc_window: Vector[Vector[ValidatorIndex, PTC_SIZE], PTC_WINDOW_LEN]` with
/// its SSZ roots cached beside the committees. A committee root is 127
/// compressions and only the newest epoch's `SLOTS_PER_EPOCH` change per
/// epoch, so per-committee roots and their field-root fold are refreshed at
/// the writes and `hash_root` is a read.
pub struct PtcWindow {
    committees: Box<[PtcCommittee; PTC_WINDOW_LEN]>,
    roots: Box<[B256; PTC_WINDOW_LEN]>,
    root: B256,
    // Keep the existing allocation across forks. Only this prefix of each row
    // belongs to consensus, both in the SSZ root and in the PTC duties.
    committee_size: usize,
}

// Manual so `clone_from` copies into the existing boxes; the derived default
// would reallocate the 393 KB window on every roll/promote.
impl Clone for PtcWindow {
    fn clone(&self) -> Self {
        Self {
            committees: self.committees.clone(),
            roots: self.roots.clone(),
            root: self.root,
            committee_size: self.committee_size,
        }
    }

    fn clone_from(&mut self, source: &Self) {
        self.committees.clone_from(&source.committees);
        self.roots.clone_from(&source.roots);
        self.root = source.root;
        self.committee_size = source.committee_size;
    }
}

impl Default for PtcWindow {
    fn default() -> Self {
        let roots = Box::new([EMPTY_COMMITTEE_ROOT; PTC_WINDOW_LEN]);
        Self {
            root: merkleize(&roots[..]),
            committees: zeroed_ptc_window(),
            roots,
            committee_size: PTC_SIZE,
        }
    }
}

impl PtcWindow {
    pub(crate) fn new(
        committees: Box<[PtcCommittee; PTC_WINDOW_LEN]>,
        committee_size: usize,
    ) -> Self {
        let roots: Box<[B256; PTC_WINDOW_LEN]> =
            Box::new(std::array::from_fn(|i| hash_uint64_vector(&committees[i][..committee_size])));
        Self { root: merkleize(&roots[..]), committees, roots, committee_size }
    }

    pub(super) fn copy_committees(&mut self, committees: &[PtcCommittee; PTC_WINDOW_LEN]) {
        self.committees.copy_from_slice(committees);
        for (root, committee) in self.roots.iter_mut().zip(committees) {
            *root = hash_uint64_vector(&committee[..self.committee_size]);
        }
        self.root = merkleize(&self.roots[..]);
    }

    #[inline]
    pub fn committee_size(&self) -> usize {
        self.committee_size
    }

    #[inline]
    pub fn committees(&self) -> &[PtcCommittee; PTC_WINDOW_LEN] {
        &self.committees
    }

    /// Spec `get_ptc` for every slot of `epoch`: the window holds the epoch
    /// before `state_epoch` through `MIN_SEED_LOOKAHEAD` epochs after it.
    pub fn epoch_committees(&self, state_epoch: Epoch, epoch: Epoch) -> Option<&[PtcCommittee]> {
        let window_epoch = (epoch + 1).checked_sub(state_epoch)?;
        if window_epoch > 1 + MIN_SEED_LOOKAHEAD {
            return None;
        }
        let start = window_epoch as usize * SPE;
        Some(&self.committees[start..start + SPE])
    }

    #[inline]
    pub fn hash_root(&self) -> B256 {
        self.root
    }

    /// Shift the window one epoch forward, hashing only the committees that
    /// entered it.
    pub(super) fn rotate(&mut self, new_last_epoch: &[PtcCommittee]) {
        debug_assert_eq!(new_last_epoch.len(), SPE);
        self.committees.copy_within(SPE.., 0);
        self.committees[PTC_WINDOW_LEN - SPE..].copy_from_slice(new_last_epoch);
        self.roots.copy_within(SPE.., 0);
        for (root, committee) in self.roots[PTC_WINDOW_LEN - SPE..].iter_mut().zip(new_last_epoch) {
            *root = hash_uint64_vector(&committee[..self.committee_size]);
        }
        self.root = merkleize(&self.roots[..]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_hash_and_rotation_use_only_the_active_prefix() {
        use crate::PTC_SIZE_IZAR;
        let mut rows = zeroed_ptc_window();
        rows[SPE][PTC_SIZE_IZAR - 1] = 42;
        rows[SPE][PTC_SIZE_IZAR] = 99;
        let mut window = PtcWindow::new(rows, PTC_SIZE_IZAR);
        let mut expected = vec![hash_uint64_vector(&[0; PTC_SIZE_IZAR]); PTC_WINDOW_LEN];
        let mut committee = [0u64; PTC_SIZE_IZAR];
        committee[PTC_SIZE_IZAR - 1] = 42;
        expected[SPE] = hash_uint64_vector(&committee);
        assert_eq!(window.hash_root(), merkleize(&expected));
        let mut copy = PtcWindow::default();
        copy.clone_from(&window);
        assert_eq!(copy.committee_size(), PTC_SIZE_IZAR);
        let mut next = vec![[0; PTC_SIZE]; SPE];
        next[0][..PTC_SIZE_IZAR].copy_from_slice(&committee);
        next[0][PTC_SIZE_IZAR] = 11;
        window.rotate(&next);
        expected.rotate_left(SPE);
        expected[PTC_WINDOW_LEN - SPE] = hash_uint64_vector(&committee);
        assert_eq!(window.hash_root(), merkleize(&expected));
    }

    #[test]
    fn replacing_committees_preserves_both_allocations() {
        let mut window = PtcWindow::default();
        let committees = window.committees.as_ptr();
        let roots = window.roots.as_ptr();
        let mut replacement = zeroed_ptc_window();
        replacement[1][2] = 7;
        window.copy_committees(&replacement);
        assert_eq!(window.committees.as_ptr(), committees);
        assert_eq!(window.roots.as_ptr(), roots);
        assert_eq!(window.committees[1][2], 7);
        assert_eq!(window.hash_root(), PtcWindow::new(replacement, PTC_SIZE).hash_root());
    }
}
