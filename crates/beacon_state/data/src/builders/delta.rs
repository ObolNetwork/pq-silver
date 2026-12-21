use std::sync::Arc;

use silver_ssz::ssz_view::XMSSPubkey;
use silver_state_memory::RetainedVec;

use super::{BuildersGroup, builder_hash, finalized::FinalizedBuilders};
use crate::{
    B256,
    gloas::{BUILDER_REGISTRY_LIMIT, Builder},
    pq::{KeyScheme, xmss_pubkey_padded},
    ring::{Reset, Slot},
    sparse::Edits,
    tree::{BuildersHash, TreeView, TreeWriteView},
    validators::retire_upgrade,
};

/// Per-fork delta over [`FinalizedBuilders`]. `appended` holds the immutable
/// creation content of new tail indices (absolute index `base_count + p`);
/// `edits` overlays mutations/replacements at any absolute index (base or
/// appended). All mutation routes through `edits` so the winner-prefix drop in
/// `rebase_and_prune_from` stays safe.
#[derive(Default)]
pub(crate) struct BuildersDelta {
    base_count: usize,
    upgraded: Option<Arc<[Builder]>>,
    retired: Vec<Arc<[Builder]>>,
    appended: RetainedVec<Builder>,
    edits: Edits<Builder>,
}

impl Clone for BuildersDelta {
    fn clone(&self) -> Self {
        Self {
            base_count: self.base_count,
            upgraded: self.upgraded.clone(),
            retired: Vec::new(),
            appended: self.appended.clone(),
            edits: self.edits.clone(),
        }
    }

    fn clone_from(&mut self, source: &Self) {
        self.reset_from(source);
    }
}

impl BuildersDelta {
    pub(super) fn anchor_at(&mut self, base: &FinalizedBuilders) {
        self.base_count = base.len();
    }

    pub(super) fn promote_into_base(&self, base: &mut FinalizedBuilders) {
        debug_assert_eq!(
            base.len(),
            self.base_count,
            "promote_into_base: delta.base_count must match the current base count",
        );
        let end = self.base_count + self.appended.len();
        base.ensure_capacity(end);
        base.builders.extend(self.appended.iter().copied());
        if let Some(upgraded) = &self.upgraded {
            base.scheme = KeyScheme::Xmss;
            base.builders[..upgraded.len()].copy_from_slice(upgraded);
        }
        self.edits.scatter(&mut base.builders);
    }

    pub(super) fn rebase_and_prune_from(
        &mut self,
        old: &Self,
        base: &FinalizedBuilders,
        winner: &Self,
    ) {
        let new_count = winner.base_count + winner.appended.len();

        let promoted = (new_count - old.base_count).min(old.appended.len());
        self.appended.copy_from_slice(&old.appended[promoted..]);
        self.base_count = new_count;

        if winner.upgraded.is_none() && old.upgraded.is_some() {
            self.upgraded.clone_from(&old.upgraded);
            self.edits.clone_from(&old.edits);
            return;
        }
        if let Some(upgraded) = &winner.upgraded {
            assert!(old.upgraded.as_ref().is_some_and(|other| Arc::ptr_eq(other, upgraded)));
        }
        self.upgraded = None;
        self.edits.rebase_and_prune_from(&old.edits, &winner.edits, new_count as u32, |i| {
            winner.unedited(base, i)
        });
    }

    #[inline]
    fn unedited(&self, base: &FinalizedBuilders, i: u32) -> Builder {
        let i = i as usize;
        if let Some(builder) = self.upgraded.as_ref().and_then(|builders| builders.get(i)) {
            return *builder;
        }
        if i < self.base_count { base.builders[i] } else { self.appended[i - self.base_count] }
    }
}

impl Reset for BuildersDelta {
    fn reset(&mut self) {
        self.base_count = 0;
        retire_upgrade(&mut self.upgraded, &mut self.retired);
        self.appended.clear();
        self.edits.clear();
    }

    fn reset_from(&mut self, other: &Self) {
        self.base_count = other.base_count;
        retire_upgrade(&mut self.upgraded, &mut self.retired);
        self.upgraded.clone_from(&other.upgraded);
        self.appended.clone_from(&other.appended);
        self.edits.clone_from(&other.edits);
    }
}

#[derive(Clone, Copy)]
pub struct BuildersView<'a> {
    base: &'a FinalizedBuilders,
    delta: &'a BuildersDelta,
}

impl<'a> BuildersView<'a> {
    #[inline]
    pub(super) fn new(base: &'a FinalizedBuilders, delta: &'a BuildersDelta) -> Self {
        Self { base, delta }
    }

    #[inline]
    pub fn scheme(&self) -> KeyScheme {
        if self.delta.upgraded.is_some() { KeyScheme::Xmss } else { self.base.scheme() }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.delta.base_count + self.delta.appended.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn get(&self, i: usize) -> Option<&'a Builder> {
        if let Some(b) = self.delta.edits.get(i) {
            return Some(b);
        }
        if let Some(builder) = self.delta.upgraded.as_ref().and_then(|builders| builders.get(i)) {
            return Some(builder);
        }
        if i < self.delta.base_count {
            self.base.get(i)
        } else {
            self.delta.appended.get(i - self.delta.base_count)
        }
    }

    /// Single forward-cursor merge of the base/appended slots with the sparse
    /// `edits` overlay (no per-element lookup). `Builder` is `Copy`, so this
    /// yields by value.
    pub fn iter(self) -> impl Iterator<Item = Builder> + 'a {
        let base_count = self.delta.base_count;
        let base = self.delta.upgraded.as_deref().unwrap_or_else(|| self.base.as_slice());
        let appended = self.delta.appended.as_slice();
        self.delta.edits.sweep(
            base.len(),
            0..self.len(),
            move |i| base[i],
            move |i| appended[i - base_count],
        )
    }

    // TODO: replace the linear scan
    pub fn find_by_pubkey(&self, pubkey: &[u8; 48]) -> Option<usize> {
        (0..self.len()).find(|&i| self.get(i).unwrap().pubkey == *pubkey)
    }

    #[inline]
    fn recompute_leaf(&self, i: usize) -> B256 {
        builder_hash(self.get(i).unwrap(), self.scheme())
    }
}

pub struct BuildersWriteView<'a> {
    base: &'a FinalizedBuilders,
    fork: Slot<'a, BuildersGroup>,
    hash: TreeWriteView<'a, BuildersHash>,
}

impl<'a> BuildersWriteView<'a> {
    #[inline]
    pub(super) fn new(
        base: &'a FinalizedBuilders,
        fork: Slot<'a, BuildersGroup>,
        hash: TreeWriteView<'a, BuildersHash>,
    ) -> Self {
        Self { base, fork, hash }
    }

    #[inline]
    pub fn commit(self) -> super::BuildersId {
        super::BuildersId { data: self.fork.commit(), hash: self.hash.commit() }
    }

    #[inline]
    pub fn reader(&self) -> BuildersView<'_> {
        BuildersView { base: self.base, delta: &self.fork }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.reader().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.reader().is_empty()
    }

    #[inline]
    pub fn hash_root(&mut self) -> B256 {
        self.hash.hashed_reader().hash_root()
    }

    /// The values, and the registry's hash tree rehashed to match them.
    #[inline]
    pub fn hashed_readers(&mut self) -> (BuildersView<'_>, TreeView<'_, BuildersHash>) {
        let Self { base, fork, hash } = self;
        (BuildersView { base, delta: fork }, hash.hashed_reader())
    }

    pub fn upgrade_to_xmss(&mut self, pubkeys: impl ExactSizeIterator<Item = XMSSPubkey>) {
        assert_eq!(self.reader().scheme(), KeyScheme::Bls);
        assert_eq!(pubkeys.len(), self.len());
        let builders: Arc<[Builder]> = self
            .reader()
            .iter()
            .zip(pubkeys)
            .map(|(mut builder, key)| {
                builder.pubkey = xmss_pubkey_padded(&key);
                builder
            })
            .collect();
        for (i, builder) in builders.iter().enumerate() {
            self.hash.set(i as u32, builder_hash(builder, KeyScheme::Xmss));
        }
        self.fork.upgraded = Some(builders);
        self.fork.edits.clear();
    }

    fn refresh_leaf(&mut self, i: usize) {
        let leaf = self.reader().recompute_leaf(i);
        self.hash.set(i as u32, leaf);
    }

    #[inline]
    pub fn push(&mut self, builder: Builder) {
        assert!(self.len() < BUILDER_REGISTRY_LIMIT, "builders exceeded BUILDER_REGISTRY_LIMIT");
        let idx = self.fork.base_count + self.fork.appended.len();
        self.fork.appended.push(builder);
        let appended = self.hash.append_empty();
        debug_assert_eq!(appended as usize, idx, "hash column count out of step with registry");
        self.refresh_leaf(idx);
    }

    #[inline]
    pub fn set_builder(&mut self, i: usize, builder: Builder) {
        assert!(i < self.len(), "set_builder: index out of range");
        self.fork.edits.merge_in_place(&[(i as u32, builder)]);
        self.refresh_leaf(i);
    }

    #[inline]
    pub fn add_balance(&mut self, builder_index: usize, amount: u64) {
        let mut b = *self.reader().get(builder_index).expect("add_balance: index out of range");
        b.balance += amount;
        self.fork.edits.merge_in_place(&[(builder_index as u32, b)]);
        self.refresh_leaf(builder_index);
    }

    #[inline]
    pub fn sub_balance(&mut self, builder_index: usize, amount: u64) {
        let mut b = *self.reader().get(builder_index).expect("sub_balance: index out of range");
        b.balance -= amount.min(b.balance);
        self.set_builder(builder_index, b);
    }

    #[inline]
    pub fn set_withdrawable_epoch(&mut self, builder_index: usize, epoch: u64) {
        let mut b =
            *self.reader().get(builder_index).expect("set_withdrawable_epoch: index out of range");
        b.withdrawable_epoch = epoch;
        self.set_builder(builder_index, b);
    }
}
