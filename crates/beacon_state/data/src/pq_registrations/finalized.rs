use std::io::{self, Write};

use rustc_hash::FxHashMap;

use super::record::{PqRegistration, XmssPubkey};
use crate::{DecomposeError, types::B256};

pub(crate) struct Registry<R: PqRegistration> {
    slots: Vec<R>,
    leaves: Vec<B256>,
    slot_of_key: FxHashMap<R::Key, u32>,
    slot_of_xmss_pubkey: FxHashMap<XmssPubkey, u32>,
}

impl<R: PqRegistration> Default for Registry<R> {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            leaves: Vec::new(),
            slot_of_key: FxHashMap::default(),
            slot_of_xmss_pubkey: FxHashMap::default(),
        }
    }
}

impl<R: PqRegistration> Registry<R> {
    pub(crate) fn from_ssz(bytes: &[u8]) -> Result<Self, DecomposeError> {
        if !bytes.len().is_multiple_of(R::SSZ_SIZE) {
            return Err(DecomposeError::GloasFieldLen {
                field: R::FIELD,
                len: bytes.len(),
                size: R::SSZ_SIZE,
            });
        }
        let mut registry = Self::default();
        for registration in bytes.chunks_exact(R::SSZ_SIZE).map(R::read_ssz) {
            registry.push(registration);
        }
        registry.index_from(0);
        Ok(registry)
    }

    pub(crate) fn ssz_len(&self) -> usize {
        self.slots.len() * R::SSZ_SIZE
    }

    pub(crate) fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()> {
        self.slots.iter().try_for_each(|registration| registration.write_ssz(w))
    }

    /// Returns `true` on the last chunk.
    pub(crate) fn write_ssz_chunk<W: Write>(
        &self,
        chunk: usize,
        chunk_bytes: usize,
        w: &mut W,
    ) -> io::Result<bool> {
        let slots_per_chunk = (chunk_bytes / R::SSZ_SIZE).max(1);
        let start = (chunk * slots_per_chunk).min(self.slots.len());
        let end = (start + slots_per_chunk).min(self.slots.len());
        self.slots[start..end].iter().try_for_each(|r| r.write_ssz(w))?;
        Ok(end == self.slots.len())
    }

    #[inline]
    pub(super) fn slot_count(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    pub(super) fn slot(&self, slot: usize) -> R {
        self.slots[slot]
    }

    #[inline]
    pub(super) fn leaf(&self, slot: usize) -> B256 {
        self.leaves[slot]
    }

    #[inline]
    pub(super) fn slot_of_key(&self, key: &R::Key) -> Option<u32> {
        self.slot_of_key.get(key).copied()
    }

    #[inline]
    pub(super) fn slot_of_xmss_pubkey(&self, pubkey: &XmssPubkey) -> Option<u32> {
        self.slot_of_xmss_pubkey.get(pubkey).copied()
    }

    fn push(&mut self, registration: R) {
        self.slots.push(registration);
        self.leaves.push(registration.leaf());
    }

    pub(super) fn promote(&mut self, appended: &[R], edits: &[(u32, R)]) {
        let old_count = self.slots.len();
        for &registration in appended {
            self.push(registration);
        }
        for &(slot, registration) in edits {
            let old = self.slots[slot as usize];
            debug_assert!(old.key() == registration.key());
            if let Some(pubkey) = old.xmss_pubkey() &&
                self.slot_of_xmss_pubkey.get(pubkey) == Some(&slot)
            {
                self.slot_of_xmss_pubkey.remove(pubkey);
            }
            self.slots[slot as usize] = registration;
            self.leaves[slot as usize] = registration.leaf();
        }

        for &(slot, registration) in edits.iter().take_while(|(slot, _)| *slot < old_count as u32) {
            self.index(slot, &registration);
        }
        self.index_from(old_count);
    }

    fn index_from(&mut self, from: usize) {
        for slot in from..self.slots.len() {
            let registration = self.slots[slot];
            self.index(slot as u32, &registration);
        }
    }

    fn index(&mut self, slot: u32, registration: &R) {
        self.slot_of_key.insert(registration.key(), slot);
        if let Some(pubkey) = registration.xmss_pubkey() {
            self.slot_of_xmss_pubkey.insert(*pubkey, slot);
        }
    }
}
