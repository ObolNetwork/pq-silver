use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Read},
    ops::RangeInclusive,
    os::unix::fs::FileExt,
    path::Path,
};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use silver_common::{
    Error, SLOTS_PER_EPOCH,
    json_fields::bytes,
    ssz_view::XMSSPubkey,
    vc_spine::{SignKind, SignPurpose, SignRequest},
};
use tempfile::{NamedTempFile, TempPath};

/// eth2-val-tools pq-registration prints one object per proof. Its key
/// caches do not record the signatures it made. Check every used leaf,
/// including proofs that were never submitted on chain.
pub fn spent_leaves(path: Option<&Path>) -> Result<HashMap<XMSSPubkey, Vec<u32>>, Error> {
    #[derive(Deserialize)]
    struct Registration {
        #[serde(deserialize_with = "bytes")]
        xmss_pubkey: XMSSPubkey,
        leaf_index: u32,
    }

    let mut spent = HashMap::new();
    if let Some(path) = path {
        let input = BufReader::new(File::open(path)?);
        for record in input.lines() {
            let Registration { xmss_pubkey, leaf_index } = serde_json::from_str(&record?)?;
            spent.entry(xmss_pubkey).or_insert_with(Vec::new).push(leaf_index);
        }
        if spent.is_empty() {
            return Err(Error::ConfigError(format!("empty registrations file {}", path.display())));
        }
    }
    Ok(spent)
}

const ENTRY_LEN: usize = 8 + 8 + 32;
// Sync duties have no XMSS record. Keep the existing on-disk layout.
const RECORDED_KINDS: usize = SignKind::Envelope as usize + 1;
const HEADER_LEN: usize = 16 + RECORDED_KINDS * ENTRY_LEN;
const RECORD_LEN: usize = HEADER_LEN + 32;
const PREFERENCE_LEN: usize = ENTRY_LEN + 32;
const LOOKAHEAD: u64 = 2 * SLOTS_PER_EPOCH;

#[derive(Clone, Copy, Default)]
struct Signed {
    /// The leaf of this duty plus one, or zero for an unused kind.
    next: u64,
    duty: u64,
    root: [u8; 32],
}

impl Signed {
    fn decode(bytes: &[u8; ENTRY_LEN]) -> Self {
        Self {
            next: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            duty: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            root: bytes[16..].try_into().unwrap(),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend(self.next.to_le_bytes());
        out.extend(self.duty.to_le_bytes());
        out.extend(self.root);
    }
}

struct Preference {
    signed: Signed,
    dependent_root: [u8; 32],
}

/// Keep an incomplete first record out of the signing key's path. The
/// temporary file is on the same filesystem so publishing it keeps its lock.
fn open_record(path: &Path, create: bool) -> io::Result<(File, Option<TempPath>)> {
    match OpenOptions::new().read(true).write(true).open(path) {
        Ok(file) => Ok((file, None)),
        Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
            let parent =
                path.parent().ok_or_else(|| io::Error::other("missing record directory"))?;
            let (file, pending) = NamedTempFile::new_in(parent)?.into_parts();
            Ok((file, Some(pending)))
        }
        Err(e) => Err(e),
    }
}

/// One locked record per key. The counter also covers signatures made
/// outside the VC. The checksum binds the record to its key and makes
/// torn writes fail closed, including on restart with --init-leaf-records.
pub struct LeafGuard {
    file: File,
    pubkey: XMSSPubkey,
    leaves: RangeInclusive<u32>,
    next: u64,
    attestation_source: u64,
    last: [Signed; RECORDED_KINDS],
    /// All proposals for this and the following epoch may be retried
    /// together on startup. Keep one record per slot modulo the lookahead,
    /// allocating only those positions in which this key has proposed.
    preferences: Vec<Preference>,
    failed: bool,
}

impl LeafGuard {
    pub fn open(
        path: &Path,
        pubkey: XMSSPubkey,
        leaves: RangeInclusive<u32>,
        spent: &[u32],
        create: bool,
    ) -> io::Result<Self> {
        if leaves.is_empty() || spent.iter().any(|leaf| !leaves.contains(leaf)) {
            return Err(io::Error::other("invalid XMSS range or proof leaf outside range"));
        }
        let (file, pending) = open_record(path, create)?;
        file.try_lock()?;
        let first = u64::from(*leaves.start());
        let mut guard = Self {
            file,
            pubkey,
            leaves,
            next: first,
            attestation_source: 0,
            last: [Signed::default(); RECORDED_KINDS],
            preferences: Vec::new(),
            failed: false,
        };
        if pending.is_none() {
            guard.read()?;
        }
        let mut floor = first;
        for &leaf in spent {
            let next = u64::from(leaf) + 1;
            if guard.reservations().any(|last| last.next == next) {
                return Err(io::Error::other("proof leaf conflicts with a reserved signing duty"));
            }
            floor = floor.max(next);
        }
        if pending.is_some() || guard.next < floor {
            guard.next = floor;
            guard.persist()?;
            if let Some(pending) = pending {
                // A competing initializer may already have reserved a leaf.
                pending.persist_noclobber(path)?;
            }
        } else {
            // A previous process may have stopped between writing and
            // syncing this reservation. A retry can release it immediately.
            guard.file.sync_data()?;
        }
        if let Some(parent) = path.parent() {
            File::open(parent)?.sync_all()?;
        }
        if guard.next > u64::from(*guard.leaves.end()) &&
            guard.reservations().all(|last| last.next == 0)
        {
            return Err(io::Error::other("proofs have exhausted the XMSS range"));
        }
        Ok(guard)
    }

    fn reservations(&self) -> impl Iterator<Item = &Signed> {
        self.last.iter().chain(self.preferences.iter().map(|p| &p.signed))
    }

    fn checksum(&self, state: &[u8]) -> [u8; 32] {
        Sha256::new().chain_update(self.pubkey).chain_update(state).finalize().into()
    }

    fn read(&mut self) -> io::Result<()> {
        let len = self.file.metadata()?.len();
        let max = RECORD_LEN as u64 + LOOKAHEAD * PREFERENCE_LEN as u64;
        if !(RECORD_LEN as u64..=max).contains(&len) {
            return Err(io::Error::other("invalid XMSS leaf record length"));
        }
        let mut bytes = vec![0; len as usize];
        self.file.read_exact(&mut bytes)?;
        let (state, checksum) = bytes.split_last_chunk::<32>().unwrap();
        if self.checksum(state) != *checksum {
            return Err(io::Error::other("XMSS leaf record checksum mismatch"));
        }
        self.next = u64::from_le_bytes(state[..8].try_into().unwrap());
        self.attestation_source = u64::from_le_bytes(state[8..16].try_into().unwrap());
        let first = u64::from(*self.leaves.start());
        let end = u64::from(*self.leaves.end()) + 1;
        if !(first..=end).contains(&self.next) {
            return Err(io::Error::other("XMSS leaf counter outside range"));
        }
        for (last, entry) in
            self.last.iter_mut().zip(state[16..HEADER_LEN].as_chunks::<ENTRY_LEN>().0)
        {
            *last = Signed::decode(entry);
        }
        let (preferences, []) = state[HEADER_LEN..].as_chunks::<PREFERENCE_LEN>() else {
            return Err(io::Error::other("invalid XMSS preference record length"));
        };
        for record in preferences {
            let (entry, root) = record.split_first_chunk().unwrap();
            self.preferences.push(Preference {
                signed: Signed::decode(entry),
                dependent_root: root.try_into().unwrap(),
            });
        }
        for last in self.reservations() {
            if last.next != 0 && (last.next <= first || last.next > self.next) {
                return Err(io::Error::other("invalid XMSS duty record"));
            }
        }
        Ok(())
    }

    fn persist(&self) -> io::Result<()> {
        let mut bytes = Vec::with_capacity(RECORD_LEN + self.preferences.len() * PREFERENCE_LEN);
        bytes.extend(self.next.to_le_bytes());
        bytes.extend(self.attestation_source.to_le_bytes());
        for last in &self.last {
            last.encode(&mut bytes);
        }
        for pref in &self.preferences {
            pref.signed.encode(&mut bytes);
            bytes.extend(pref.dependent_root);
        }
        bytes.extend(self.checksum(&bytes));
        self.file.write_all_at(&bytes, 0)?;
        self.file.sync_data()
    }

    /// leanXMSS signing is deterministic. Replaying exactly the recorded
    /// signing root at its original leaf reproduces the same signed bytes,
    /// even after restart or after spending the final leaf.
    pub fn reserve(&mut self, request: &SignRequest, root: [u8; 32]) -> Option<u32> {
        if self.failed {
            return None;
        }
        let kind = request.purpose.kind();
        let duty = if let SignPurpose::Attestation { source_epoch, .. } = request.purpose {
            let target_epoch = request.slot / SLOTS_PER_EPOCH;
            // New targets must increase. A lower source would surround an earlier vote.
            if source_epoch < self.attestation_source || source_epoch > target_epoch {
                silver_log::error!(source_epoch, target_epoch, "refused unsafe attestation source");
                return None;
            }
            target_epoch
        } else {
            request.slot
        };
        let mut last = self.last[kind as usize];
        let mut preference = None;
        if let SignPurpose::ProposerPreferences { dependent_root, .. } = request.purpose {
            let index =
                self.preferences.iter().position(|p| p.signed.duty % LOOKAHEAD == duty % LOOKAHEAD);
            if let Some(i) = index {
                let previous = &self.preferences[i];
                // A reorg can redraw this proposal on a different branch.
                if previous.signed.duty != duty || previous.dependent_root == dependent_root {
                    last = previous.signed;
                }
            }
            preference = Some((index, dependent_root));
        }
        if last.next != 0 {
            if duty == last.duty && root == last.root {
                return Some((last.next - 1) as u32);
            }
            if duty <= last.duty {
                silver_log::error!(duty, ?kind, "refused conflicting or older signing duty");
                return None;
            }
        }
        if self.next > u64::from(*self.leaves.end()) {
            silver_log::error!(duty, ?kind, "XMSS leaf range exhausted");
            return None;
        }
        let leaf = self.next as u32;
        self.next += 1;
        if let SignPurpose::Attestation { source_epoch, .. } = request.purpose {
            self.attestation_source = source_epoch;
        }
        let signed = Signed { next: self.next, duty, root };
        if let Some((index, dependent_root)) = preference {
            let record = Preference { signed, dependent_root };
            match index {
                Some(i) => self.preferences[i] = record,
                None => self.preferences.push(record),
            }
        } else {
            self.last[kind as usize] = signed;
        }
        if let Err(error) = self.persist() {
            self.failed = true;
            silver_log::error!(%error, leaf, "leaf record not synced, disabling key");
            return None;
        }
        Some(leaf)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use silver_common::vc_spine::{KeyWork, SignPurpose};

    use super::*;

    const KEY: XMSSPubkey = [1; size_of::<XMSSPubkey>()];

    fn block(slot: u64) -> SignRequest {
        SignRequest {
            slot,
            purpose: SignPurpose::Block,
            pubkey: KEY,
            work: KeyWork::Sign { signing_root: [1; 32] },
        }
    }

    #[test]
    fn a_counter_covers_all_duties_and_retries_even_at_exhaustion() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.leaves");
        let open = |create| LeafGuard::open(&path, KEY, 0..=1, &[], create);
        assert!(open(false).is_err());
        let mut guard = open(true).unwrap();
        assert!(open(false).is_err());
        assert!(open(true).is_err());
        let envelope = SignRequest { purpose: SignPurpose::Envelope, ..block(20) };
        assert_eq!(guard.reserve(&block(20), [1; 32]), Some(0));
        assert_eq!(guard.reserve(&envelope, [1; 32]), Some(1));
        drop(guard);
        let mut guard = open(false).unwrap();
        assert_eq!(guard.reserve(&block(20), [2; 32]), None);
        assert_eq!(guard.reserve(&block(20), [1; 32]), Some(0));
        assert_eq!(guard.reserve(&envelope, [1; 32]), Some(1));
        assert_eq!(guard.reserve(&block(19), [1; 32]), None);
        assert_eq!(guard.reserve(&block(21), [1; 32]), None);
    }

    #[test]
    fn source_cannot_move_backwards_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.leaves");
        let open = |create| LeafGuard::open(&path, KEY, 0..=3, &[], create).unwrap();
        let vote = |source_epoch, target_epoch| SignRequest {
            purpose: SignPurpose::Attestation {
                validator_index: 7,
                committee_index: 1,
                source_epoch,
            },
            ..block(target_epoch * SLOTS_PER_EPOCH)
        };
        assert_eq!(open(true).reserve(&vote(2, 4), [1; 32]), Some(0));
        let mut guard = open(false);
        assert_eq!(guard.reserve(&vote(1, 5), [2; 32]), None);
        assert_eq!(guard.reserve(&vote(6, 5), [3; 32]), None);
        assert_eq!(guard.reserve(&vote(2, 4), [1; 32]), Some(0));
        assert_eq!(guard.reserve(&vote(2, 5), [4; 32]), Some(1));
        assert_eq!(guard.reserve(&vote(3, 4), [5; 32]), None);
        assert_eq!(guard.reserve(&vote(3, 6), [6; 32]), Some(2));
    }

    #[test]
    fn imports_the_highest_pop_leaf_and_persists_it_before_any_duty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.leaves");
        let proofs = dir.path().join("proofs");
        let proof = |leaf| {
            format!(r#"{{"xmss_pubkey":"0x{}","leaf_index":{leaf},"account":3}}"#, hex::encode(KEY))
        };
        fs::write(&proofs, [proof(15), proof(11)].join("\n")).unwrap();
        let spent = spent_leaves(Some(&proofs)).unwrap();
        let open = |spent| LeafGuard::open(&path, KEY, 11..=20, spent, true);
        assert!(open(&[21]).is_err());
        assert!(open(&[10, 11]).is_err());
        drop(open(&spent[&KEY]).unwrap());
        assert_eq!(open(&[]).unwrap().reserve(&block(1), [1; 32]), Some(16));
        assert_eq!(open(&[11]).unwrap().reserve(&block(2), [1; 32]), Some(17));
        assert!(open(&[17, 19]).is_err(), "a later proof cannot hide a conflict");
        assert_eq!(open(&[19]).unwrap().reserve(&block(3), [1; 32]), Some(20));
        assert!(open(&[20]).is_err(), "cannot reuse a proof's leaf on replay");
        fs::write(&proofs, "{}").unwrap();
        assert!(spent_leaves(Some(&proofs)).is_err());
    }

    #[test]
    fn preferences_can_change_only_after_the_dependent_root_changes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.leaves");
        let open = || LeafGuard::open(&path, KEY, 0..=10, &[], true).unwrap();
        let prefs = |root| SignRequest {
            purpose: SignPurpose::ProposerPreferences {
                validator_index: 7,
                dependent_root: [root; 32],
            },
            ..block(20)
        };
        assert_eq!(open().reserve(&prefs(1), [11; 32]), Some(0));
        assert_eq!(open().reserve(&prefs(1), [12; 32]), None);
        assert_eq!(open().reserve(&prefs(2), [12; 32]), Some(1));
        assert_eq!(open().reserve(&prefs(2), [12; 32]), Some(1));
    }

    #[test]
    fn preference_retries_share_no_leaf_across_the_two_epoch_lookahead() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.leaves");
        let open = || LeafGuard::open(&path, KEY, 0..=10, &[], true).unwrap();
        let prefs = |slot| SignRequest {
            purpose: SignPurpose::ProposerPreferences {
                validator_index: 7,
                dependent_root: [(slot / SLOTS_PER_EPOCH) as u8; 32],
            },
            ..block(slot)
        };
        for _ in 0..2 {
            let mut guard = open();
            assert_eq!(guard.reserve(&prefs(1), [1; 32]), Some(0));
            assert_eq!(guard.reserve(&prefs(2), [2; 32]), Some(1));
            assert_eq!(guard.reserve(&prefs(SLOTS_PER_EPOCH + 1), [3; 32]), Some(2));
        }
        let full_size = fs::metadata(&path).unwrap().len();
        assert!(LeafGuard::open(&path, KEY, 0..=10, &[0], true).is_err());
        assert_eq!(open().reserve(&prefs(LOOKAHEAD + 1), [4; 32]), Some(3));
        assert_eq!(fs::metadata(&path).unwrap().len(), full_size);
        assert_eq!(open().reserve(&prefs(1), [1; 32]), None);
        assert_eq!(open().reserve(&prefs(SLOTS_PER_EPOCH + 1), [3; 32]), Some(2));
    }

    #[test]
    fn exhausted_full_width_counter_never_wraps() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.leaves");
        let open = || LeafGuard::open(&path, KEY, u32::MAX..=u32::MAX, &[], true).unwrap();
        assert_eq!(open().reserve(&block(1), [1; 32]), Some(u32::MAX));
        assert_eq!(open().reserve(&block(2), [1; 32]), None);
    }

    #[test]
    fn corrupt_records_cannot_be_reinitialized() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.leaves");
        for len in [0, 7, RECORD_LEN] {
            fs::write(&path, vec![0; len]).unwrap();
            assert!(LeafGuard::open(&path, KEY, 0..=10, &[], true).is_err());
        }
    }

    #[test]
    fn interrupted_initialization_cannot_block_or_replace_the_first_reservation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.leaves");
        let (file, pending) = open_record(&path, true).unwrap();
        file.try_lock().unwrap();
        file.write_all_at(&[0; 7], 0).unwrap();
        assert!(!path.exists());
        let mut guard = LeafGuard::open(&path, KEY, 0..=10, &[0], true).unwrap();
        assert_eq!(guard.reserve(&block(1), [1; 32]), Some(1));
        assert!(pending.unwrap().persist_noclobber(&path).is_err());
        drop(guard);
        let mut guard = LeafGuard::open(&path, KEY, 0..=10, &[], false).unwrap();
        assert_eq!(guard.reserve(&block(2), [2; 32]), Some(2));
    }

    #[test]
    fn failed_writes_disable_even_an_immediate_retry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.leaves");
        let mut guard = LeafGuard::open(&path, KEY, 0..=10, &[], true).unwrap();
        guard.file = File::open(&path).unwrap(); // Read-only descriptor
        assert_eq!(guard.reserve(&block(1), [1; 32]), None);
        assert_eq!(guard.reserve(&block(1), [1; 32]), None);
        assert_eq!(guard.reserve(&block(2), [2; 32]), None);
    }
}
