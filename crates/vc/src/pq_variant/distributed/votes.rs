use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::unix::fs::FileExt,
    path::Path,
};

use sha2::{Digest, Sha256};
use silver_common::ssz_view::XMSSPubkey;
use tempfile::NamedTempFile;

const STATE_LEN: usize = 8 + 8 + 32;
const RECORD_LEN: usize = STATE_LEN + 32;

#[derive(Clone, Copy)]
struct Vote {
    source: u64,
    target: u64,
    root: [u8; 32],
}

/// A DV key's last signed attestation, under the rules of Silver's leaf guard:
/// sources never fall and targets only rise, so no vote surrounds, or is
/// surrounded by, an earlier one. The checksum binds the record to its key
/// and makes torn writes fail closed.
pub struct VoteRecord {
    file: File,
    pubkey: XMSSPubkey,
    last: Option<Vote>,
    failed: bool,
}

impl VoteRecord {
    /// Only a key whose leaf records are new may start an empty record: a
    /// lost one would forget the votes those records signed.
    pub fn open(path: &Path, pubkey: XMSSPubkey, create: bool) -> Result<Self, String> {
        let file = match OpenOptions::new().read(true).write(true).open(path) {
            Ok(file) => file,
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                Self::create(path, pubkey).map_err(|error| error.to_string())?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(format!(
                    "no vote record {}: it is made only with new leaf records",
                    path.display()
                ));
            }
            Err(error) => return Err(error.to_string()),
        };
        file.try_lock().map_err(|error| format!("vote record {}: {error}", path.display()))?;
        let mut record = Self { file, pubkey, last: None, failed: false };
        record.read().map_err(|error| format!("vote record {}: {error}", path.display()))?;
        Ok(record)
    }

    /// The first record is written in full before it takes the path.
    fn create(path: &Path, pubkey: XMSSPubkey) -> io::Result<File> {
        let parent = path.parent().ok_or_else(|| io::Error::other("no record directory"))?;
        let (file, pending) = NamedTempFile::new_in(parent)?.into_parts();
        let empty = Self { file, pubkey, last: None, failed: false };
        empty.persist()?;
        pending.persist_noclobber(path)?;
        File::open(parent)?.sync_all()?;
        Ok(empty.file)
    }

    fn checksum(&self, state: &[u8]) -> [u8; 32] {
        Sha256::new().chain_update(self.pubkey).chain_update(state).finalize().into()
    }

    fn read(&mut self) -> io::Result<()> {
        let mut bytes = Vec::with_capacity(RECORD_LEN);
        self.file.read_to_end(&mut bytes)?;
        let Ok(bytes) = <[u8; RECORD_LEN]>::try_from(bytes) else {
            return Err(io::Error::other("invalid length"));
        };
        let (state, checksum) = bytes.split_at(STATE_LEN);
        if self.checksum(state) != checksum {
            return Err(io::Error::other("checksum mismatch"));
        }
        let source = u64::from_le_bytes(state[..8].try_into().unwrap());
        let target_end = u64::from_le_bytes(state[8..16].try_into().unwrap());
        self.last = target_end.checked_sub(1).map(|target| Vote {
            source,
            target,
            root: state[16..].try_into().unwrap(),
        });
        Ok(())
    }

    /// The target is stored plus one, so zero means no vote yet.
    fn persist(&self) -> io::Result<()> {
        let mut bytes = Vec::with_capacity(RECORD_LEN);
        let vote = self.last.unwrap_or(Vote { source: 0, target: u64::MAX, root: [0; 32] });
        bytes.extend(vote.source.to_le_bytes());
        bytes.extend(vote.target.wrapping_add(1).to_le_bytes());
        bytes.extend(vote.root);
        bytes.extend(self.checksum(&bytes));
        self.file.write_all_at(&bytes, 0)?;
        self.file.sync_data()
    }

    /// Round-1 shares carry no data, so only the target is known. A share
    /// for an already signed target is harmless: its leaf takes one root.
    pub fn check_target(&self, target: u64) -> Result<(), String> {
        if self.failed {
            return Err("vote record disabled after a failed write".into());
        }
        match self.last {
            Some(last) if target < last.target => Err(format!(
                "target epoch {target} is below the last signed {}: surrounded or older vote",
                last.target
            )),
            _ => Ok(()),
        }
    }

    /// Records the vote, synced, unless it conflicts with the last one.
    /// The same target and root again is a replay and passes.
    pub fn record(&mut self, source: u64, target: u64, root: &[u8; 32]) -> Result<(), String> {
        if self.failed {
            return Err("vote record disabled after a failed write".into());
        }
        if source > target {
            return Err(format!("source epoch {source} is above target epoch {target}"));
        }
        if let Some(last) = self.last {
            if target == last.target && *root == last.root {
                return Ok(());
            }
            if target == last.target {
                return Err(format!("double vote at target epoch {target}"));
            }
            if target < last.target {
                return Err(format!(
                    "target epoch {target} is below the last signed {}: surrounded or older vote",
                    last.target
                ));
            }
            if source < last.source {
                return Err(format!(
                    "source epoch {source} is below the last signed {}: surrounding vote",
                    last.source
                ));
            }
        }
        let previous = self.last.replace(Vote { source, target, root: *root });
        if let Err(error) = self.persist() {
            self.last = previous;
            self.failed = true;
            silver_log::error!(%error, target, "DV vote record not synced, disabling key");
            return Err(format!("vote record not synced: {error}"));
        }
        Ok(())
    }
}
