use std::{collections::HashMap, sync::Arc};

use silver_common::{SLOTS_PER_EPOCH, ssz_view::XMSSPubkey};

use super::{DvKeys, wire::SharesReply};
use crate::{
    beacon_link::{BeaconRequests, RequestId},
    pq_variant::AttesterDuty,
};

/// The slot of epoch E at which the next epoch's shares are posted.
const ROUND1_POST_SLOT: u64 = 20;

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
    },
    Refused,
    /// A reorg moved the duty: the leaf stays bound to the first slot.
    Moved,
}

/// Each attestation's round-1 shares, posted to the middleware once per key
/// and epoch: an epoch ahead from slot 20, and at once for the rest of the
/// current epoch after a start.
pub struct Round1Posts {
    keys: Arc<DvKeys>,
    epochs: HashMap<(XMSSPubkey, u64), Round1>,
    in_flight: Option<(RequestId, Vec<Posted>)>,
    retry_from: u64,
}

impl Round1Posts {
    pub fn new(keys: Arc<DvKeys>) -> Self {
        Self { keys, epochs: HashMap::new(), in_flight: None, retry_from: 0 }
    }

    pub fn keys(&self) -> &DvKeys {
        &self.keys
    }

    /// `epochs` are the current and next epoch with their fetched duties.
    pub fn post_due(
        &mut self,
        slot: u64,
        epochs: [(u64, &[AttesterDuty]); 2],
        pubkey_of: impl Fn(usize) -> XMSSPubkey,
        requests: &mut BeaconRequests,
    ) {
        if self.in_flight.is_some() || slot < self.retry_from {
            return;
        }
        let current = slot / SLOTS_PER_EPOCH;
        self.epochs.retain(|&(_, epoch), _| epoch >= current);

        let mut entries = Vec::new();
        let mut posting = Vec::new();
        for (epoch, duties) in epochs {
            if epoch > current && slot % SLOTS_PER_EPOCH < ROUND1_POST_SLOT {
                continue;
            }
            for duty in duties.iter().filter(|duty| duty.slot >= slot) {
                let pubkey = pubkey_of(duty.key);
                match self.epochs.get_mut(&(pubkey, epoch)) {
                    Some(Round1::Posted { slot: bound }) if *bound != duty.slot => {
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
                    Ok(entry) => {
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
            self.epochs.insert((posted.pubkey, posted.epoch), Round1::Posted { slot: posted.slot });
        }
        self.in_flight = Some((requests.dv_selections(&entries), posting));
    }

    /// Hands each requested leaf's commitment proof to its share. A result
    /// for any other validator or leaf grants nothing.
    pub fn on_reply(&mut self, id: RequestId, body: &[u8]) {
        let Some((_, posted)) = self.in_flight.take_if(|(sent, _)| *sent == id) else { return };
        let reply = match SharesReply::parse(body) {
            Ok(reply) => reply,
            Err(error) => {
                silver_log::warn!(error, "DV selections reply");
                return;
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
        for result in reply.results {
            let Some(proof) = result.proof else { continue };
            let Some(entry) = posted.iter().find(|entry| {
                (entry.validator_index, entry.leaf) == (result.validator_index, result.leaf)
            }) else {
                continue;
            };
            let key = self.keys.get(&entry.pubkey).expect("posted for a loaded key");
            if let Err(error) = key.add_proof(entry.leaf, &proof) {
                silver_log::warn!(leaf = entry.leaf, error, "DV commitment proof refused");
            }
        }
    }

    /// Unsent or unanswered entries are posted again from the next slot.
    pub fn on_failed(&mut self, id: RequestId, slot: u64) {
        let Some((_, failed)) = self.in_flight.take_if(|(sent, _)| *sent == id) else { return };
        for posted in failed {
            self.epochs.remove(&(posted.pubkey, posted.epoch));
        }
        self.retry_from = slot + 1;
    }
}
