use std::sync::Arc;

use silver_common::{
    SLOTS_PER_EPOCH,
    ssz_view::{XMSSPubkey, padded_signing_root},
    vc_spine::SignPurpose,
};

use super::{DvKeys, Round1Posts, wire::Selections};
use crate::{
    beacon_link::{BeaconRequests, RequestId},
    pq_variant::AttesterDuty,
    signing::SignRequests,
};

/// A distributed client's attestations: round-1 shares ahead of each duty,
/// then partials over the middleware's selections.
pub struct DvAttestations {
    round1: Round1Posts,
    rho_retry: Option<RhoRetry>,
}

/// The attesters of a slot whose selection came without ρ. They get one
/// round-0 post, then the attestation data once more, and no further try.
struct RhoRetry {
    slot: u64,
    signing_root: [u8; 32],
    attesters: Vec<AttesterDuty>,
    stage: RetryStage,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RetryStage {
    Post,
    Posting(RequestId),
    Fetch,
    Fetching(RequestId),
}

/// One attestation data, as checked against the slot.
pub struct ServedData<'a> {
    pub slot: u64,
    pub source_epoch: u64,
    pub signing_root: [u8; 32],
    pub header: Option<&'a [u8]>,
}

impl ServedData<'_> {
    fn selections(&self) -> Result<Selections, &'static str> {
        let header = self.header.ok_or("no Eth-DV-Selections header")?;
        let selections = Selections::parse(header).map_err(|error| {
            silver_log::warn!(slot = self.slot, error, "DV selections header refused");
            "malformed Eth-DV-Selections header"
        })?;
        if selections.signing_root != padded_signing_root(&self.signing_root) {
            return Err("Eth-DV-Selections names another signing root");
        }
        Ok(selections)
    }
}

impl DvAttestations {
    pub fn new(keys: Arc<DvKeys>) -> Self {
        Self { round1: Round1Posts::new(keys), rho_retry: None }
    }

    /// The round-1 batch, then the next step of a ρ retry. `epochs` are the
    /// current and next epoch with their fetched duties.
    pub fn post_due(
        &mut self,
        slot: u64,
        epochs: [(u64, &[AttesterDuty]); 2],
        pubkey_of: impl Fn(usize) -> XMSSPubkey,
        requests: &mut BeaconRequests,
    ) {
        self.round1.post_due(slot, epochs, &pubkey_of, requests);
        let Some(retry) = &mut self.rho_retry else { return };
        if retry.slot != slot {
            silver_log::warn!(slot = retry.slot, "DV selection without rho: attestation missed");
            self.rho_retry = None;
            return;
        }
        match retry.stage {
            RetryStage::Post => {
                match self.round1.post_round0(slot, &retry.attesters, pubkey_of, requests) {
                    Some(id) => retry.stage = RetryStage::Posting(id),
                    None => self.rho_retry = None,
                }
            }
            RetryStage::Fetch => {
                retry.stage = RetryStage::Fetching(requests.attestation_data(slot))
            }
            RetryStage::Posting(_) | RetryStage::Fetching(_) => {}
        }
    }

    pub fn on_reply(&mut self, id: RequestId, body: &[u8]) {
        self.round1.on_reply(id, body);
        self.fetch_after_post(id);
    }

    /// The middleware may still form ρ from its peers' round 0 alone.
    pub fn on_failed(&mut self, id: RequestId, slot: u64) {
        self.round1.on_failed(id, slot);
        if self.rho_retry.as_ref().is_some_and(|retry| retry.stage == RetryStage::Posting(id)) {
            silver_log::warn!(slot, "DV round-0 post failed: fetching the data again anyway");
        }
        self.fetch_after_post(id);
    }

    fn fetch_after_post(&mut self, id: RequestId) {
        if let Some(retry) = &mut self.rho_retry &&
            retry.stage == RetryStage::Posting(id)
        {
            retry.stage = RetryStage::Fetch;
        }
    }

    pub fn is_retry_fetch(&self, id: RequestId) -> bool {
        self.rho_retry.as_ref().is_some_and(|retry| retry.stage == RetryStage::Fetching(id))
    }

    pub fn on_retry_fetch_failed(&mut self, id: RequestId) {
        if self.is_retry_fetch(id) {
            silver_log::warn!("DV attestation data refetch failed: attestation missed");
            self.rho_retry = None;
        }
    }

    /// Asks for each attester's partial over the served data. An attester
    /// selected without ρ waits for a round-0 post and a second fetch.
    pub fn sign(
        &mut self,
        data: &ServedData<'_>,
        attesters: &[AttesterDuty],
        pubkey_of: impl Fn(usize) -> XMSSPubkey,
        signs: &mut SignRequests,
    ) -> Result<(), &'static str> {
        let selections = data.selections()?;
        let without_rho = self.request_partials(data, &selections, attesters, pubkey_of, signs);
        if !without_rho.is_empty() {
            silver_log::info!(
                slot = data.slot,
                attesters = without_rho.len(),
                "DV selection without rho: posting round 0"
            );
            self.rho_retry = Some(RhoRetry {
                slot: data.slot,
                signing_root: data.signing_root,
                attesters: without_rho,
                stage: RetryStage::Post,
            });
        }
        Ok(())
    }

    /// The second fetch must serve the first one's data, which other
    /// attesters may already have signed.
    pub fn sign_retry(
        &mut self,
        data: &ServedData<'_>,
        pubkey_of: impl Fn(usize) -> XMSSPubkey,
        signs: &mut SignRequests,
    ) -> Result<(), &'static str> {
        let retry = self.rho_retry.take().expect("a retry fetch");
        if (data.slot, data.signing_root) != (retry.slot, retry.signing_root) {
            return Err("the refetched attestation data differs");
        }
        let selections = data.selections()?;
        let without_rho =
            self.request_partials(data, &selections, &retry.attesters, pubkey_of, signs);
        if !without_rho.is_empty() {
            silver_log::warn!(
                slot = data.slot,
                attesters = without_rho.len(),
                "DV selection without rho again: attestation missed"
            );
        }
        Ok(())
    }

    fn request_partials(
        &self,
        data: &ServedData<'_>,
        selections: &Selections,
        attesters: &[AttesterDuty],
        pubkey_of: impl Fn(usize) -> XMSSPubkey,
        signs: &mut SignRequests,
    ) -> Vec<AttesterDuty> {
        let epoch = data.slot / SLOTS_PER_EPOCH;
        let mut without_rho = Vec::new();
        for duty in attesters {
            let pubkey = pubkey_of(duty.key);
            let key = self.round1.keys().get(&pubkey).expect("distributed keys are DV keys");
            match key.attestation_selection(epoch, selections.of(duty.validator_index)) {
                Ok(Some(selection)) => {
                    let purpose = SignPurpose::Attestation {
                        validator_index: duty.validator_index,
                        committee_index: duty.committee_index,
                        source_epoch: data.source_epoch,
                    };
                    signs.dv_partial(data.slot, purpose, &pubkey, data.signing_root, selection);
                }
                Ok(None) => without_rho.push(*duty),
                Err(error) => silver_log::warn!(
                    slot = data.slot,
                    validator_index = duty.validator_index,
                    error,
                    "no DV selection: attestation missed"
                ),
            }
        }
        without_rho
    }
}
