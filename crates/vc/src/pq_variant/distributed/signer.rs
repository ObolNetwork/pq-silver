use std::{collections::VecDeque, sync::Arc};

use silver_common::{
    ssz_view::XMSSPubkey,
    vc_spine::{KeyWork, SignAnswer, SignPurpose, SignRequest},
};

use super::DvKeys;
use crate::pq_variant::signer::Submitted;

/// A signer tile's shard of the DV keys. It signs round 2 only: an
/// attestation's partials over the selection the duty tile checked.
pub struct DvSigner {
    keys: Arc<DvKeys>,
    pubkeys: Vec<XMSSPubkey>,
    signs: VecDeque<SignRequest>,
}

impl DvSigner {
    pub fn new(keys: Arc<DvKeys>, index: usize, count: usize) -> Self {
        let pubkeys = keys.shard(index, count).map(|key| key.pubkey).collect::<Vec<_>>();
        Self { keys, pubkeys, signs: VecDeque::new() }
    }

    pub fn pubkeys(&self) -> impl ExactSizeIterator<Item = &XMSSPubkey> {
        self.pubkeys.iter()
    }

    /// Distributed mode signs attestations only. Proposals, RANDAO reveals,
    /// PTC votes and preferences are refused until the middleware and this
    /// client run their leaf classes.
    pub fn submit(&mut self, request: &SignRequest) -> Submitted {
        if !self.pubkeys.contains(&request.pubkey) {
            return Submitted::NotOurs;
        }
        match (request.purpose, request.work) {
            (SignPurpose::Attestation { .. }, KeyWork::DvPartial { .. }) => {
                self.signs.push_back(*request);
                Submitted::Queued
            }
            (purpose, _) => {
                silver_log::warn!(kind = purpose.kind().name(), "refused in distributed mode");
                Submitted::Refused
            }
        }
    }

    /// One request per call. A request answers once per partial: the first
    /// carries the preferred quorums, the rest follow at once.
    pub fn work(&mut self, mut answered: impl FnMut(&SignRequest, SignAnswer)) -> bool {
        let Some(request) = self.signs.pop_front() else { return false };
        let (
            SignPurpose::Attestation { source_epoch, .. },
            KeyWork::DvPartial { signing_root, selection },
        ) = (request.purpose, request.work)
        else {
            unreachable!("only attestation partials are queued")
        };
        let key = self.keys.get(&request.pubkey).expect("a key of this shard");
        match key.attestation_partials(request.slot, source_epoch, &signing_root, &selection) {
            Ok(partials) => {
                for partial in partials {
                    answered(&request, SignAnswer::Signature(partial));
                }
            }
            Err(error) => {
                silver_log::warn!(
                    slot = request.slot,
                    leaf = selection.leaf,
                    error,
                    "DV partial refused"
                );
                answered(&request, SignAnswer::Refused);
            }
        }
        true
    }
}
