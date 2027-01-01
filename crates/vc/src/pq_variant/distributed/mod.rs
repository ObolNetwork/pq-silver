//! `--distributed`: this client signs as one operator of a threshold
//! leanXMSS key behind a DV middleware (charon) that decides the duty data and
//! combines the partials. The share is in a keystore here, or in a remote
//! signer (`remote`). Attestations only: every other duty is refused.

mod attestations;
pub mod remote;
mod round1;
mod signer;
mod votes;
pub mod wire;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

use silver_common::{
    Error, SLOTS_PER_EPOCH,
    ssz_view::{ATTESTATION_DATA_SIZE, XMSSPubkey, XMSSSignature, padded_signing_root},
    vc_spine::{DvSelection, MAX_DV_QUORUMS},
};
use tlxmss::{
    keystore::Keystore,
    layout::{Layout, ORBIT_V0, Role},
    steps::{Mode, Pin, Signer, StepError},
    wots::N,
};

pub use self::{
    attestations::{DvAttestations, ServedData},
    signer::DvSigner,
};
use self::{
    remote::{Client, Opened, RemoteError, RemoteKey, RemoteSigner, Reserved},
    round1::Round1Posts,
    votes::VoteRecord,
    wire::{
        DUTY_ATTESTATION, PartialBlocks, Selection, SharesEntry, members, quorums, round1_context,
    },
};

const KEYSTORE_FILE: &str = "keystore.json";
const PASSWORD_FILE: &str = "keystore.txt";

#[derive(Clone, Debug)]
pub struct DvConfig {
    /// The threshold keystores, as charon publishes them after the ceremony's
    /// lock is agreed: `*.json`, each with its password in the sibling
    /// `.txt`, or one `validator_*/` directory per key holding `keystore.json`
    /// and `keystore.txt`. The shares open without the public cache: each
    /// leaf's commitment comes by proof against the keystore's
    /// `cache.hash_tree_root`.
    pub dir: PathBuf,
    /// The anchor epoch of the orbit-v0 layout: the network's PQ fork epoch,
    /// which every cluster of the network uses.
    pub anchor_epoch: u64,
    pub records_dir: PathBuf,
    pub init_leaf_records: bool,
    /// K: QBFT rounds 1..=K ride on COMMITs. charon refuses any other count.
    pub attester_rounds: u32,
    /// The network's `DEPOSIT_CHAIN_ID`, which every keystore must name.
    pub chain_id: u64,
    /// Keyless: the shares are in this signer, and `dir` is unused.
    pub remote: Option<RemoteSigner>,
}

/// The shares, sorted by pubkey. Shared by the duty tile, which posts round 1
/// and feeds the commitment proofs, and the signer tiles, which sign round 2:
/// the leaf guard of a share is one exclusive lock.
pub struct DvKeys {
    keys: Box<[DvKey]>,
    pub attester_rounds: u32,
    remote: Option<Arc<Client>>,
}

impl DvKeys {
    pub fn load(config: &DvConfig) -> Result<Self, Error> {
        if let Some(remote) = &config.remote {
            return Self::discover(remote, config);
        }
        let mut files = fs::read_dir(&config.dir)?
            .map(|entry| entry.map(|entry| keystore_files(&entry.path())))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        files.sort_unstable();
        let mut keys = files
            .iter()
            .map(|(keystore, password)| {
                DvKey::open(keystore, password, config).map_err(|error| {
                    Error::ConfigError(format!("DV keystore {}: {error}", keystore.display()))
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        if keys.is_empty() {
            return Err(Error::ConfigError(format!(
                "{} holds no threshold keystore (*.json or validator_*/{KEYSTORE_FILE})",
                config.dir.display()
            )));
        }
        keys.sort_unstable_by_key(|key| key.pubkey);
        if keys.windows(2).any(|pair| pair[0].pubkey == pair[1].pubkey) {
            return Err(Error::ConfigError("a DV key is listed twice".into()));
        }
        Ok(Self { keys: keys.into(), attester_rounds: config.attester_rounds, remote: None })
    }

    fn discover(remote: &RemoteSigner, config: &DvConfig) -> Result<Self, Error> {
        let client = Arc::new(Client::new(remote.clone()));
        let mut pubkeys = client.public_keys().map_err(Error::ConfigError)?;
        if pubkeys.is_empty() {
            return Err(Error::ConfigError(format!(
                "the remote signer lists no {} key",
                remote::SCHEME
            )));
        }
        pubkeys.sort_unstable();
        pubkeys.dedup();
        let operator = client.share_index();
        let keys = pubkeys
            .into_iter()
            .map(|pubkey| {
                silver_log::info!(pubkey = %hex::encode(pubkey), operator, "DV key in the remote signer");
                DvKey {
                    pubkey,
                    share: Share::Remote(RemoteKey::new(), Arc::clone(&client)),
                    layout: Layout::orbit_v0(config.anchor_epoch, Role::Core, 0),
                    operator,
                    quorums: quorums(remote::OPERATORS, remote::THRESHOLD, operator),
                }
            })
            .collect::<Vec<_>>();
        Ok(Self {
            keys: keys.into(),
            attester_rounds: config.attester_rounds,
            remote: Some(client),
        })
    }

    /// Keeps the attestation data of `slot` for a remote signer's typed
    /// requests.
    pub fn serve(&self, slot: u64, data: &[u8; ATTESTATION_DATA_SIZE]) {
        if let Some(client) = &self.remote {
            client.serve(slot, data);
        }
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
    share: Share,
    layout: Layout,
    operator: usize,
    /// Every quorum holding this operator, ascending.
    quorums: Vec<u16>,
}

enum Share {
    Local {
        signer: Box<Signer>,
        votes: Mutex<VoteRecord>,
    },
    /// The remote signer keeps the leaf records and slashing protection.
    Remote(RemoteKey, Arc<Client>),
}

/// A keystore and its password file: `name.json` with `name.txt`, or a
/// `validator_*/` directory with `keystore.json` and `keystore.txt`.
fn keystore_files(path: &Path) -> Option<(PathBuf, PathBuf)> {
    if path.is_dir() {
        let keystore = path.join(KEYSTORE_FILE);
        keystore.is_file().then(|| (keystore, path.join(PASSWORD_FILE)))
    } else if path.extension().is_some_and(|extension| extension == "json") {
        Some((path.to_path_buf(), path.with_extension("txt")))
    } else {
        None
    }
}

impl DvKey {
    fn open(keystore_path: &Path, password_path: &Path, config: &DvConfig) -> Result<Self, String> {
        let keystore = Keystore::read(keystore_path).map_err(|error| {
            format!("{error}; --distributed loads only threshold leanXMSS keystores")
        })?;
        if keystore.layout.as_deref() != Some(ORBIT_V0) {
            return Err(format!("keystore layout {:?} is not {ORBIT_V0}", keystore.layout));
        }
        if u64::from(keystore.chain_id) != config.chain_id || keystore.role != 0 {
            return Err(format!(
                "keystore chain_id {} and role {} are not this network's {} and 0",
                keystore.chain_id, keystore.role, config.chain_id
            ));
        }
        // The keystore pins itself: charon checks the cluster lock, and this
        // client trusts what its own ceremony wrote. A keystore that differs
        // from charon's lock fails closed: charon's commitment proofs don't
        // verify against its cache.hash_tree_root.
        let pin = Pin::from_keystore(&keystore)?;
        let pubkey: XMSSPubkey = pin.public_key;
        let password = fs::read_to_string(password_path)
            .map_err(|e| format!("password {}: {e}", password_path.display()))?;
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
        let signer = Signer::open_proved(keystore_path, password, &records, &pin, mode)?;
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
            ?mode,
            "DV key share"
        );
        Ok(Self {
            pubkey,
            quorums: quorums(share.operators(), share.threshold(), operator),
            operator,
            // Attestation leaves are A + (epoch - anchor) for either role, and
            // the lifetime sizes only rare-duty classes, which this client
            // never signs. An anchor other than charon's fails closed: this
            // client refuses the selection of another leaf.
            layout: Layout::orbit_v0(config.anchor_epoch, Role::Core, 0),
            share: Share::Local { signer: Box::new(signer), votes: Mutex::new(votes) },
        })
    }

    fn local(&self) -> Option<(&Signer, MutexGuard<'_, VoteRecord>)> {
        let Share::Local { signer, votes } = &self.share else { return None };
        Some((signer, votes.lock().expect("no panic while the vote record is held")))
    }

    fn holds_quorum(&self, quorum: u16) -> bool {
        self.quorums.contains(&quorum)
    }

    /// The layout's leaf for an attestation of `epoch`, which this share
    /// must hold.
    pub fn attestation_leaf(&self, epoch: u64) -> Result<u32, String> {
        let leaf = self.layout.attestation_leaf(epoch)?;
        if let Share::Local { signer, .. } = &self.share &&
            !signer.key().covers(leaf)
        {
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
    /// 1..=`rounds`, round `r` at index `r - 1`. `None` when a remote signer
    /// asks to try again later.
    pub fn attestation_shares(
        &self,
        validator_index: u64,
        slot: u64,
        rounds: u32,
    ) -> Result<Option<SharesEntry>, String> {
        let epoch = slot / SLOTS_PER_EPOCH;
        let leaf = self.attestation_leaf(epoch)?;
        let rounds = match &self.share {
            Share::Local { .. } => self.local_shares(leaf, slot, rounds)?,
            Share::Remote(_, client) => match client.reserve(&self.pubkey, slot, rounds) {
                Ok(Reserved { leaf: reserved, shares }) => {
                    if reserved != leaf {
                        return Err(format!("the signer reserved leaf {reserved}, not {leaf}"));
                    }
                    let expected = N * self.quorums.len();
                    if shares.len() != rounds as usize ||
                        shares.iter().any(|share| share.len() != expected)
                    {
                        return Err("the signer's round-1 shares have the wrong shape".into());
                    }
                    shares
                }
                Err(RemoteError::NotYet) => return Ok(None),
                Err(RemoteError::Failed(error)) => return Err(error),
            },
        };
        Ok(Some(SharesEntry { validator_index, slot, leaf, rounds }))
    }

    fn local_shares(&self, leaf: u32, slot: u64, rounds: u32) -> Result<Vec<Vec<u8>>, String> {
        let (signer, votes) = self.local().expect("a local share");
        votes.check_target(slot / SLOTS_PER_EPOCH)?;
        drop(votes);
        (1..=rounds)
            .map(|round| {
                let context = round1_context(&self.pubkey, DUTY_ATTESTATION, slot, round);
                let mut shares = Vec::with_capacity(N * self.quorums.len());
                for &quorum in &self.quorums {
                    let share = signer
                        .round1_share(leaf, &members(quorum), &context)
                        .map_err(|e| e.to_string())?;
                    shares.extend_from_slice(&share);
                }
                Ok(shares)
            })
            .collect()
    }

    /// Takes a leaf's commitment proof from a selections reply.
    pub fn add_proof(&self, leaf: u32, proof: &[u8]) -> Result<(), String> {
        match &self.share {
            Share::Local { signer, .. } => signer.add_proof(leaf, proof).map_err(|e| e.to_string()),
            Share::Remote(key, _) => {
                key.add_proof(leaf, proof);
                Ok(())
            }
        }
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
        let blocks = match &self.share {
            Share::Local { .. } => {
                self.local_blocks(epoch, source_epoch, signing_root, selection)?
            }
            Share::Remote(key, client) => {
                let proof = key.proof(leaf);
                let Opened { leaf: opened, blocks } = client.sign(
                    &self.pubkey,
                    slot,
                    &selection.rho,
                    proof.as_deref(),
                    selection.quorums(),
                )?;
                if opened != leaf {
                    return Err(format!("the signer opened leaf {opened}, not {leaf}"));
                }
                blocks
            }
        };
        let Some((_, first)) = blocks.first() else { return Err("no quorum selected".into()) };
        let chains = first.len() / N;
        if blocks.iter().any(|(_, block)| block.len() != first.len() || block.len() % N != 0) {
            return Err("the quorum blocks differ in size".into());
        }
        Ok(PartialBlocks { operator: self.operator as u8, leaf, chains, blocks: &blocks }.encode())
    }

    fn local_blocks(
        &self,
        epoch: u64,
        source_epoch: u64,
        signing_root: &[u8; 32],
        selection: &DvSelection,
    ) -> Result<Vec<(u16, Vec<u8>)>, String> {
        let (signer, mut votes) = self.local().expect("a local share");
        votes.record(source_epoch, epoch, signing_root)?;
        drop(votes);

        let leaf = selection.leaf;
        let root = padded_signing_root(signing_root);
        let mut blocks = Vec::with_capacity(selection.quorums().len());
        for &quorum in selection.quorums() {
            let shares = signer
                .round2_shares(leaf, &root, &members(quorum), &selection.rho)
                .map_err(|error| match error {
                    StepError::NoCommitment(_) => {
                        format!("no verified commitment for leaf {leaf} yet")
                    }
                    error => error.to_string(),
                })?;
            blocks.push((quorum, shares));
        }
        Ok(blocks)
    }
}

#[cfg(test)]
mod tests;
