//! `--distributed`: this client holds one operator's share of a threshold
//! leanXMSS key behind a DV middleware (charon) that decides the duty data and
//! combines the partials. Attestations only: every other duty is refused.

mod attestations;
mod lock;
mod round1;
mod signer;
mod votes;
pub mod wire;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

use silver_common::{
    Error, SLOTS_PER_EPOCH,
    ssz_view::{XMSSPubkey, XMSSSignature, padded_signing_root},
    vc_spine::{DvSelection, MAX_DV_QUORUMS},
};
use tlxmss::{
    keystore::Keystore,
    layout::{Layout, ORBIT_V0},
    steps::{Mode, Signer, StepError},
    wots::N,
};

pub use self::{
    attestations::{DvAttestations, ServedData},
    signer::DvSigner,
};
use self::{
    lock::{ClusterLock, hex_array},
    round1::Round1Posts,
    votes::VoteRecord,
    wire::{
        DUTY_ATTESTATION, PartialBlocks, Selection, SharesEntry, members, quorums, round1_context,
    },
};

const LOCK_FILE: &str = "cluster-lock.json";
const KEYSTORE_FILE: &str = "keystore.json";
const PASSWORD_FILE: &str = "keystore.txt";
const CACHE_FILE: &str = "cache.ssz";

#[derive(Clone, Debug)]
pub struct DvConfig {
    /// charon's PQ ceremony output: `cluster-lock.json` and one
    /// `validator_*/` directory per key.
    pub dir: PathBuf,
    /// Opens the shares without `cache.ssz`, taking each leaf's commitment
    /// by proof against the lock's `cache_root`.
    pub proof_only: bool,
    pub records_dir: PathBuf,
    pub init_leaf_records: bool,
    /// K: QBFT rounds 1..=K ride on COMMITs. charon refuses any other count.
    pub attester_rounds: u32,
}

/// The shares, sorted by pubkey. Shared by the duty tile, which posts round 1
/// and feeds the commitment proofs, and the signer tiles, which sign round 2:
/// the leaf guard of a share is one exclusive lock.
pub struct DvKeys {
    keys: Box<[DvKey]>,
    pub attester_rounds: u32,
}

impl DvKeys {
    pub fn load(config: &DvConfig) -> Result<Self, Error> {
        let lock = ClusterLock::read(&config.dir.join(LOCK_FILE))?;
        let mut dirs = fs::read_dir(&config.dir)?
            .map(|entry| entry.map(|entry| entry.path()))
            .filter(|path| path.as_ref().map_or(true, |path| path.join(KEYSTORE_FILE).exists()))
            .collect::<Result<Vec<_>, _>>()?;
        dirs.sort_unstable();
        let mut keys = dirs
            .iter()
            .map(|dir| {
                DvKey::open(dir, &lock, config).map_err(|error| {
                    Error::ConfigError(format!("DV key {}: {error}", dir.display()))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if keys.is_empty() {
            return Err(Error::ConfigError(format!(
                "{} holds no validator_*/{KEYSTORE_FILE}",
                config.dir.display()
            )));
        }
        keys.sort_unstable_by_key(|key| key.pubkey);
        if keys.windows(2).any(|pair| pair[0].pubkey == pair[1].pubkey) {
            return Err(Error::ConfigError("a DV key is listed twice".into()));
        }
        Ok(Self { keys: keys.into(), attester_rounds: config.attester_rounds })
    }

    pub fn get(&self, pubkey: &XMSSPubkey) -> Option<&DvKey> {
        let at = self.keys.binary_search_by_key(pubkey, |key| key.pubkey).ok()?;
        Some(&self.keys[at])
    }

    /// The keys of signer tile `index` of `count`.
    pub fn shard(&self, index: usize, count: usize) -> impl Iterator<Item = &DvKey> {
        self.keys.iter().skip(index).step_by(count)
    }
}

pub struct DvKey {
    pub pubkey: XMSSPubkey,
    signer: Signer,
    layout: Layout,
    operator: usize,
    /// Every quorum holding this operator, ascending.
    quorums: Vec<u16>,
    votes: Mutex<VoteRecord>,
}

impl DvKey {
    fn open(dir: &Path, lock: &ClusterLock, config: &DvConfig) -> Result<Self, String> {
        let keystore_path = dir.join(KEYSTORE_FILE);
        let keystore = Keystore::read(&keystore_path)?;
        let pubkey: XMSSPubkey = hex_array(&keystore.pubkey, "keystore pubkey")?;
        let pinned = lock.key(&pubkey).ok_or("its pubkey is not in the cluster lock")?;
        if keystore.layout.as_deref() != Some(ORBIT_V0) {
            return Err(format!("keystore layout {:?} is not {ORBIT_V0}", keystore.layout));
        }
        let password = fs::read_to_string(dir.join(PASSWORD_FILE)).map_err(|e| e.to_string())?;
        let password = password.trim_end_matches(['\n', '\r']);

        let records = config.records_dir.join(format!("0x{}", hex::encode(pubkey)));
        let has_records = fs::read_dir(&records).is_ok_and(|mut entries| entries.next().is_some());
        let mode = match (has_records, config.init_leaf_records) {
            (true, _) => Mode::Resume,
            (false, true) => Mode::Provision,
            (false, false) => {
                return Err(format!(
                    "no leaf records in {}: pass --init-leaf-records once after the ceremony",
                    records.display()
                ));
            }
        };
        let signer = if config.proof_only {
            Signer::open_proved(&keystore_path, password, &records, &pinned.pin, mode)?
        } else {
            let cache = dir.join(CACHE_FILE);
            Signer::open_pinned(
                &keystore_path,
                password,
                &cache,
                &records,
                Some(&pinned.pin),
                mode,
            )?
        };
        // Beside the leaf records, which tlxmss owns.
        let votes = config.records_dir.join(format!("0x{}.votes", hex::encode(pubkey)));
        let votes = VoteRecord::open(&votes, pubkey, mode == Mode::Provision)?;
        let share = signer.key();
        let operator = share.id();
        silver_log::info!(
            pubkey = %hex::encode(pubkey),
            operator,
            threshold = share.threshold(),
            operators = share.operators(),
            proof_only = signer.proved(),
            ?mode,
            "DV key share"
        );
        Ok(Self {
            pubkey,
            quorums: quorums(share.operators(), share.threshold(), operator),
            operator,
            layout: pinned.layout,
            signer,
            votes: Mutex::new(votes),
        })
    }

    fn votes(&self) -> MutexGuard<'_, VoteRecord> {
        self.votes.lock().expect("no panic while the vote record is held")
    }

    fn holds_quorum(&self, quorum: u16) -> bool {
        self.quorums.contains(&quorum)
    }

    /// The layout's leaf for an attestation of `epoch`, which this share
    /// must hold.
    pub fn attestation_leaf(&self, epoch: u64) -> Result<u32, String> {
        let leaf = self.layout.attestation_leaf(epoch)?;
        if !self.signer.key().covers(leaf) {
            return Err(format!("the key has no leaf {leaf} for epoch {epoch}"));
        }
        Ok(leaf)
    }

    /// The checked selection of an attestation of `epoch`: the layout's leaf,
    /// a ρ, and the listed quorums this operator is in, in the listed order.
    /// `None` when the middleware formed no ρ.
    pub fn attestation_selection(
        &self,
        epoch: u64,
        selection: Option<&Selection>,
    ) -> Result<Option<DvSelection>, String> {
        let selection = selection.ok_or("not selected")?;
        let leaf = self.attestation_leaf(epoch)?;
        if selection.leaf != leaf {
            return Err(format!("selected leaf {} is not the layout's {leaf}", selection.leaf));
        }
        let mut quorums = [0; MAX_DV_QUORUMS];
        let mut quorum_count = 0;
        for &quorum in selection.quorums.iter().filter(|&&quorum| self.holds_quorum(quorum)) {
            let Some(free) = quorums.get_mut(quorum_count) else { break };
            *free = quorum;
            quorum_count += 1;
        }
        if quorum_count == 0 {
            return Err("no listed quorum holds this operator".into());
        }
        let Some(rho) = selection.rho else { return Ok(None) };
        Ok(Some(DvSelection { leaf, rho, quorums, quorum_count: quorum_count as u8 }))
    }

    /// The round-1 shares of the attestation at `slot`, for QBFT rounds
    /// 0..=`rounds`: round 0 alone for `rounds` 0.
    pub fn attestation_shares(
        &self,
        validator_index: u64,
        slot: u64,
        rounds: u32,
    ) -> Result<SharesEntry, String> {
        let epoch = slot / SLOTS_PER_EPOCH;
        let leaf = self.attestation_leaf(epoch)?;
        self.votes().check_target(epoch)?;
        let rounds = (0..=rounds)
            .map(|round| {
                let context = round1_context(&self.pubkey, DUTY_ATTESTATION, slot, round);
                let mut shares = Vec::with_capacity(N * self.quorums.len());
                for &quorum in &self.quorums {
                    let share = self
                        .signer
                        .round1_share(leaf, &members(quorum), &context)
                        .map_err(|e| e.to_string())?;
                    shares.extend_from_slice(&share);
                }
                Ok(shares)
            })
            .collect::<Result<_, String>>()?;
        Ok(SharesEntry { validator_index, slot, leaf, rounds })
    }

    pub fn needs_proofs(&self) -> bool {
        self.signer.proved()
    }

    /// Takes a leaf's commitment proof from a selections reply. A share that
    /// reads the cache has the commitment already.
    pub fn add_proof(&self, leaf: u32, proof: &[u8]) -> Result<(), String> {
        if !self.signer.proved() {
            return Ok(());
        }
        self.signer.add_proof(leaf, proof).map_err(|e| e.to_string())
    }

    /// The partials of the attestation at `slot` over `signing_root`: every
    /// selected quorum's block, as many per partial as fit. The vote is
    /// recorded first. tlxmss then checks ρ against the leaf's commitment and
    /// records the root at the leaf before it releases the first block.
    pub fn attestation_partials(
        &self,
        slot: u64,
        source_epoch: u64,
        signing_root: &[u8; 32],
        selection: &DvSelection,
    ) -> Result<Vec<XMSSSignature>, String> {
        let epoch = slot / SLOTS_PER_EPOCH;
        let leaf = self.attestation_leaf(epoch)?;
        if selection.leaf != leaf {
            return Err(format!("selected leaf {} is not the layout's {leaf}", selection.leaf));
        }
        if let Some(quorum) = selection.quorums().iter().find(|&&q| !self.holds_quorum(q)) {
            return Err(format!("quorum {quorum} does not hold operator {}", self.operator));
        }
        self.votes().record(source_epoch, epoch, signing_root)?;

        let root = padded_signing_root(signing_root);
        let mut blocks = Vec::with_capacity(selection.quorums().len());
        for &quorum in selection.quorums() {
            let shares = self
                .signer
                .round2_shares(leaf, &root, &members(quorum), &selection.rho)
                .map_err(|error| match error {
                StepError::NoCommitment(_) => {
                    format!("no verified commitment for leaf {leaf} yet")
                }
                error => error.to_string(),
            })?;
            blocks.push((quorum, shares));
        }
        let Some((_, first)) = blocks.first() else { return Err("no quorum selected".into()) };
        let chains = first.len() / N;
        Ok(PartialBlocks { operator: self.operator as u8, leaf, chains, blocks: &blocks }.encode())
    }
}

#[cfg(test)]
mod tests;
