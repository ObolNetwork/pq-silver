use std::{collections::HashMap, sync::Arc};

use silver_common::{SLOTS_PER_EPOCH, ssz_view::XMSSPubkey};

use super::{DvKeys, wire::SharesReply};
use crate::{
    beacon_link::{BeaconRequests, RequestId},
    pq_variant::AttesterDuty,
};

/// The slot of epoch E at which the next epoch's shares are posted.
const ROUND1_POST_SLOT: u64 = 20;
/// Replays of a key's entry that ask again for a missing proof.
const PROOF_REFETCH_MAX: u32 = 2;

#[derive(Clone, Copy)]
struct Posted {
    pubkey: XMSSPubkey,
    validator_index: u64,
    epoch: u64,
    slot: u64,
    leaf: u32,
}

/// What became of a key's attestation of an epoch. Every state but a failed
/// post is final, so each duty costs shares and a log line once.
enum Round1 {
    Posted {
        slot: u64,
        validator_index: u64,
        proof: Proof,
    },
    Refused,
    /// A reorg moved the duty: the leaf stays bound to the first slot.
    Moved,
}

/// The share's commitment proof for the leaf.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Proof {
    Held,
    Wanted {
        refetches: u32,
        /// The slot of the last post; a refetch waits for the next one.
        posted_in: u64,
        answered: bool,
    },
}

struct InFlight {
    id: RequestId,
    batch: bool,
    posted: Vec<Posted>,
}

/// Each attestation's round-1 shares, posted to the middleware once per key
/// and epoch: an epoch ahead from slot 20, and at once for the rest of the
/// current epoch after a start. A missing proof is asked for again by
/// replaying the identical entry: the shares are deterministic, so the replay
/// releases nothing new.
pub struct Round1Posts {
    keys: Arc<DvKeys>,
    epochs: HashMap<(XMSSPubkey, u64), Round1>,
    in_flight: Vec<InFlight>,
    retry_from: u64,
    /// The middleware's event stream reopened: replay what it was sent.
    repost: bool,
}

impl Round1Posts {
    pub fn new(keys: Arc<DvKeys>) -> Self {
        Self { keys, epochs: HashMap::new(), in_flight: Vec::new(), retry_from: 0, repost: false }
    }

    pub fn keys(&self) -> &DvKeys {
        &self.keys
    }

    /// The middleware may be a new process holding none of the shares posted
    /// to its predecessor: the next `post_due` replays the identical entry of
    /// each duty still ahead, at the slot its leaf is bound to. The shares are
    /// deterministic, so this releases nothing new; a refused or moved leaf
    /// stays as it is.
    pub fn repost(&mut self) {
        self.repost = true;
        self.in_flight.retain(|post| !post.batch);
        self.retry_from = 0;
    }

    /// `epochs` are the current and next epoch with their fetched duties.
    pub fn post_due(
        &mut self,
        slot: u64,
        epochs: [(u64, &[AttesterDuty]); 2],
        pubkey_of: impl Fn(usize) -> XMSSPubkey,
        requests: &mut BeaconRequests,
    ) {
        let current = slot / SLOTS_PER_EPOCH;
        self.epochs.retain(|&(_, epoch), _| epoch >= current);
        if std::mem::take(&mut self.repost) {
            let due: Vec<_> = self.reposts(slot);
            silver_log::info!(
                slot,
                entries = due.len(),
                "middleware event stream reopened: posting DV round-1 shares again"
            );
            self.replay(slot, due.into_iter(), requests);
        }
        self.refetch_due(slot, requests);
        if self.in_flight.iter().any(|post| post.batch) || slot < self.retry_from {
            return;
        }

        let mut entries = Vec::new();
        let mut posting = Vec::new();
        for (epoch, duties) in epochs {
            if epoch > current && slot % SLOTS_PER_EPOCH < ROUND1_POST_SLOT {
                continue;
            }
            for duty in duties.iter().filter(|duty| duty.slot >= slot) {
                let pubkey = pubkey_of(duty.key);
                match self.epochs.get_mut(&(pubkey, epoch)) {
                    Some(Round1::Posted { slot: bound, .. }) if *bound != duty.slot => {
                        silver_log::warn!(
                            epoch,
                            bound = *bound,
                            moved_to = duty.slot,
                            "DV attestation leaf bound to another slot: missed"
                        );
                        self.epochs.insert((pubkey, epoch), Round1::Moved);
                        continue;
                    }
                    Some(_) => continue,
                    None => {}
                }
                let Some(key) = self.keys.get(&pubkey) else { continue };
                let rounds = self.keys.attester_rounds;
                match key.attestation_shares(duty.validator_index, duty.slot, rounds) {
                    Ok(None) => {}
                    Ok(Some(entry)) => {
                        posting.push(Posted {
                            pubkey,
                            validator_index: duty.validator_index,
                            epoch,
                            slot: duty.slot,
                            leaf: entry.leaf,
                        });
                        entries.push(entry);
                    }
                    Err(error) => {
                        silver_log::warn!(slot = duty.slot, error, "DV round-1 shares refused");
                        self.epochs.insert((pubkey, epoch), Round1::Refused);
                    }
                }
            }
        }
        if entries.is_empty() {
            return;
        }
        silver_log::info!(slot, entries = entries.len(), "posting DV round-1 shares");
        for posted in &posting {
            self.bind(posted, slot);
        }
        let id = requests.dv_selections(&entries);
        self.in_flight.push(InFlight { id, batch: true, posted: posting });
    }

    fn bind(&mut self, posted: &Posted, slot: u64) {
        let proof = Proof::Wanted { refetches: 0, posted_in: slot, answered: false };
        let validator_index = posted.validator_index;
        self.epochs
            .entry((posted.pubkey, posted.epoch))
            .and_modify(|round1| {
                if let Round1::Posted { proof: Proof::Wanted { posted_in, answered, .. }, .. } =
                    round1
                {
                    (*posted_in, *answered) = (slot, false);
                }
            })
            .or_insert(Round1::Posted { slot: posted.slot, validator_index, proof });
    }

    /// Posts the identical entry again for each duty whose leaf is still
    /// bound to it, to ask for its proof.
    fn replay(
        &mut self,
        slot: u64,
        duties: impl Iterator<Item = (XMSSPubkey, u64, u64)>,
        requests: &mut BeaconRequests,
    ) {
        let mut entries = Vec::new();
        let mut posting = Vec::new();
        for (pubkey, validator_index, duty_slot) in duties {
            let epoch = duty_slot / SLOTS_PER_EPOCH;
            let Some(key) = self.keys.get(&pubkey) else { continue };
            match key.attestation_shares(validator_index, duty_slot, self.keys.attester_rounds) {
                Ok(None) => {}
                Ok(Some(entry)) => {
                    let leaf = entry.leaf;
                    posting.push(Posted { pubkey, validator_index, epoch, slot: duty_slot, leaf });
                    entries.push(entry);
                }
                Err(error) => {
                    silver_log::warn!(slot = duty_slot, error, "DV round-1 replay refused")
                }
            }
        }
        if entries.is_empty() {
            return;
        }
        for posted in &posting {
            self.bind(posted, slot);
        }
        let id = requests.dv_selections(&entries);
        self.in_flight.push(InFlight { id, batch: false, posted: posting });
    }

    /// Each posted duty still ahead of `slot`, at the slot its leaf is bound
    /// to.
    fn reposts(&self, slot: u64) -> Vec<(XMSSPubkey, u64, u64)> {
        let mut due: Vec<_> = self
            .epochs
            .iter()
            .filter_map(|(&(pubkey, _), round1)| match round1 {
                Round1::Posted { slot: duty_slot, validator_index, .. } if *duty_slot >= slot => {
                    Some((pubkey, *validator_index, *duty_slot))
                }
                _ => None,
            })
            .collect();
        due.sort_by_key(|&(_, index, duty_slot)| (duty_slot, index));
        due
    }

    /// A share without its leaf's proof asks again from the slot after its
    /// last post, up to the duty's slot.
    fn refetch_due(&mut self, slot: u64, requests: &mut BeaconRequests) {
        let mut due = Vec::new();
        for (&(pubkey, _), round1) in &mut self.epochs {
            let Round1::Posted { slot: duty_slot, validator_index, proof } = round1 else {
                continue;
            };
            let Proof::Wanted { refetches, posted_in, answered: true } = proof else { continue };
            if *refetches < PROOF_REFETCH_MAX && *posted_in < slot && *duty_slot >= slot {
                *refetches += 1;
                due.push((pubkey, *validator_index, *duty_slot));
            }
        }
        if !due.is_empty() {
            silver_log::info!(slot, entries = due.len(), "refetching DV commitment proofs");
            self.replay(slot, due.into_iter(), requests);
        }
    }

    fn take_in_flight(&mut self, id: RequestId) -> Option<InFlight> {
        let at = self.in_flight.iter().position(|post| post.id == id)?;
        Some(self.in_flight.swap_remove(at))
    }

    /// Hands each requested leaf's commitment proof to its share. A result
    /// for any other validator or leaf grants nothing.
    pub fn on_reply(&mut self, id: RequestId, body: &[u8]) {
        let Some(InFlight { posted, .. }) = self.take_in_flight(id) else { return };
        let reply = match SharesReply::parse(body) {
            Ok(reply) => reply,
            Err(error) => {
                silver_log::warn!(error, "DV selections reply");
                SharesReply::default()
            }
        };
        for failure in &reply.failures {
            let entry = posted.get(failure.index);
            silver_log::warn!(
                validator_index = entry.map(|entry| entry.validator_index),
                slot = entry.map(|entry| entry.slot),
                message = failure.message,
                "DV round-1 entry refused"
            );
        }
        let mut proved = vec![false; posted.len()];
        for result in reply.results {
            let Some(proof) = result.proof else { continue };
            let Some(at) = posted.iter().position(|entry| {
                (entry.validator_index, entry.leaf) == (result.validator_index, result.leaf)
            }) else {
                continue;
            };
            let entry = &posted[at];
            let key = self.keys.get(&entry.pubkey).expect("posted for a loaded key");
            match key.add_proof(entry.leaf, &proof) {
                Ok(()) => proved[at] = true,
                Err(error) => {
                    silver_log::warn!(leaf = entry.leaf, error, "DV commitment proof refused")
                }
            }
        }
        for (entry, proved) in posted.iter().zip(proved) {
            let Some(Round1::Posted { proof, .. }) =
                self.epochs.get_mut(&(entry.pubkey, entry.epoch))
            else {
                continue;
            };
            let Proof::Wanted { refetches, answered, .. } = proof else { continue };
            if proved {
                *proof = Proof::Held;
            } else {
                *answered = true;
                if *refetches >= PROOF_REFETCH_MAX {
                    silver_log::warn!(
                        slot = entry.slot,
                        leaf = entry.leaf,
                        "no DV commitment proof after refetches: attestation will be missed"
                    );
                }
            }
        }
    }

    /// Unsent or unanswered batch entries are posted again from the next
    /// slot. A replay is not repeated, but a later refetch may follow.
    pub fn on_failed(&mut self, id: RequestId, slot: u64) {
        let Some(InFlight { batch, posted, .. }) = self.take_in_flight(id) else { return };
        for entry in posted {
            let key = (entry.pubkey, entry.epoch);
            if batch {
                self.epochs.remove(&key);
            } else if let Some(Round1::Posted { proof: Proof::Wanted { answered, .. }, .. }) =
                self.epochs.get_mut(&key)
            {
                *answered = true;
            }
        }
        if batch {
            self.retry_from = slot + 1;
        }
    }
}
