use std::sync::Arc;

use silver_common::{
    SLOTS_PER_EPOCH,
    ssz_view::{ATTESTATION_DATA_SIZE, XMSSPubkey, padded_signing_root},
    vc_spine::SignPurpose,
};

use super::{DvKeys, Round1Posts, wire::Selections};
use crate::{
    beacon_link::{BeaconRequests, RequestId},
    pq_variant::AttesterDuty,
    signing::SignRequests,
};

/// A distributed client's attestations: round-1 shares ahead of each duty,
/// then partials over the middleware's selections. A selection without ρ is
/// a missed attestation: the middleware forms ρ from the decided COMMITs or
/// not at all, so there is nothing to post again.
pub struct DvAttestations {
    round1: Round1Posts,
}

/// One attestation data, as checked against the slot.
pub struct ServedData<'a> {
    pub slot: u64,
    pub data: [u8; ATTESTATION_DATA_SIZE],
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
        Self { round1: Round1Posts::new(keys) }
    }

    /// The round-1 batch. `epochs` are the current and next epoch with their
    /// fetched duties.
    pub fn post_due(
        &mut self,
        slot: u64,
        epochs: [(u64, &[AttesterDuty]); 2],
        pubkey_of: impl Fn(usize) -> XMSSPubkey,
        requests: &mut BeaconRequests,
    ) {
        self.round1.post_due(slot, epochs, &pubkey_of, requests);
    }

    pub fn on_reply(&mut self, id: RequestId, body: &[u8]) {
        self.round1.on_reply(id, body);
    }

    pub fn repost(&mut self) {
        self.round1.repost();
    }

    pub fn on_failed(&mut self, id: RequestId, slot: u64) {
        self.round1.on_failed(id, slot);
    }

    /// Asks for each attester's partial over the served data.
    pub fn sign(
        &mut self,
        data: &ServedData<'_>,
        attesters: &[AttesterDuty],
        pubkey_of: impl Fn(usize) -> XMSSPubkey,
        signs: &mut SignRequests,
    ) -> Result<(), &'static str> {
        let selections = data.selections()?;
        self.round1.keys().serve(data.slot, &data.data);
        let without_rho = self.request_partials(data, &selections, attesters, pubkey_of, signs);
        if without_rho > 0 {
            silver_log::warn!(
                slot = data.slot,
                attesters = without_rho,
                "DV selection without rho: attestation missed"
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
    ) -> usize {
        let epoch = data.slot / SLOTS_PER_EPOCH;
        let mut without_rho = 0;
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
                Ok(None) => without_rho += 1,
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
