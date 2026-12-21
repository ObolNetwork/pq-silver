use std::{collections::HashMap, fmt::Write};

use silver_beacon_state_data::bls::{DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_SELECTION_PROOF};
use silver_common::{
    merkle::{sha256, uint64_chunk},
    ssz_hash::{hash_attestation_data, hash_tree_root_aggregate_and_proof},
    ssz_view::{AttestationView, bitvector_word},
    vc_spine::{ServedAggregate, SignPurpose},
};

use super::{
    schedule::{AttesterDuty, DutySchedule},
    validators::Validators,
};
use crate::{
    beacon_link::{BeaconRequests, Published, RequestId, aggregate},
    signing::{SignRequests, SigningDomains},
};

struct Selection {
    duty: AttesterDuty,
    pending: bool,
    proof: Option<[u8; 96]>,
    fetch: Option<(RequestId, [u8; 32])>,
}

#[derive(Default)]
pub struct Aggregations {
    selections: HashMap<(u64, u64), Selection>,
    due: Option<u64>,
    messages: String,
}

impl Aggregations {
    pub fn select(
        &mut self,
        slot: u64,
        schedule: &DutySchedule,
        validators: &Validators,
        domains: &SigningDomains,
        signs: &mut SignRequests,
    ) {
        self.selections.retain(|(s, _), _| *s >= slot);
        for &duty in
            schedule.attesters().filter(|d| d.slot >= slot && !domains.spec.is_pq_at_slot(d.slot))
        {
            let id = (duty.slot, duty.validator_index);
            if self.selections.get(&id).is_some_and(|s| s.duty == duty) {
                continue
            }
            self.selections.insert(id, Selection { duty, pending: true, proof: None, fetch: None });
            let root =
                domains.signing_root(DOMAIN_SELECTION_PROOF, duty.slot, &uint64_chunk(duty.slot));
            signs.sign(
                duty.slot,
                SignPurpose::Selection { validator_index: duty.validator_index },
                validators.pubkey(duty.key),
                root,
            );
        }
    }
    pub fn selected(&mut self, slot: u64, index: u64, signature: Option<&[u8]>) {
        let Some(selection) = self.selections.get_mut(&(slot, index)) else { return };
        selection.pending = false;
        let Some(proof) = signature else { return };
        let modulo = (selection.duty.committee_length / 16).max(1);
        let hash = sha256(proof);
        if u64::from_le_bytes(hash[..8].try_into().unwrap()).is_multiple_of(modulo) {
            selection.proof = Some(proof.try_into().unwrap());
        }
    }
    pub fn selected_for(&self, duty: &AttesterDuty) -> Option<bool> {
        match self.selections.get(&(duty.slot, duty.validator_index)) {
            Some(s) if s.pending => None,
            Some(s) => Some(s.proof.is_some()),
            None => Some(false),
        }
    }

    pub fn count(&self, slot: u64) -> u32 {
        self.selections.values().filter(|s| s.duty.slot == slot && s.proof.is_some()).count() as u32
    }
    pub fn due(&mut self, slot: u64) {
        self.due = Some(slot);
        self.messages.clear();
    }
    pub fn fetch(&mut self, slot: u64, root: Option<&[u8; 32]>, requests: &mut BeaconRequests) {
        let Some(&root) = root.filter(|_| self.due == Some(slot)) else { return };
        for selection in self
            .selections
            .values_mut()
            .filter(|s| s.duty.slot == slot && s.proof.is_some() && s.fetch.is_none())
        {
            selection.fetch =
                Some((requests.aggregate(slot, selection.duty.committee_index, &root), root));
        }
    }
    pub fn answer(
        &mut self,
        id: RequestId,
        body: &[u8],
        domains: &SigningDomains,
        validators: &Validators,
        signs: &mut SignRequests,
    ) {
        let Some(selection) =
            self.selections.values().find(|s| s.fetch.is_some_and(|(request, _)| request == id))
        else {
            return
        };
        let duty = selection.duty;
        let Some((json, ssz)) = aggregate(body) else { return };
        let data = AttestationView::data(&ssz);
        let root = hash_attestation_data(data.as_bytes());
        if self.due != Some(duty.slot) ||
            data.slot() != duty.slot ||
            selection.fetch != Some((id, root)) ||
            Some(bitvector_word(AttestationView::committee_bits(&ssz))) !=
                u32::try_from(duty.committee_index).ok().and_then(|i| 1u64.checked_shl(i))
        {
            return
        }
        let proof = selection.proof.as_ref().unwrap();
        let validator_index = duty.validator_index;
        let message_root =
            hash_tree_root_aggregate_and_proof(validator_index, &ssz, root, proof, true);
        let signing_root =
            domains.signing_root(DOMAIN_AGGREGATE_AND_PROOF, duty.slot, &message_root);
        let start = self.messages.len() as u32;
        write!(self.messages,
            r#"{{"aggregator_index":"{validator_index}","aggregate":{json},"selection_proof":"0x{}"}}"#,
            hex::encode(proof)
        ).unwrap();
        let served = ServedAggregate { start, end: self.messages.len() as u32 };
        signs.sign(
            duty.slot,
            SignPurpose::Aggregate { validator_index, served },
            validators.pubkey(duty.key),
            signing_root,
        );
    }
    pub fn publish(
        &self,
        slot: u64,
        served: ServedAggregate,
        signature: Option<&[u8]>,
        requests: &mut BeaconRequests,
    ) {
        if self.due == Some(slot) &&
            let Some(signature) = signature
        {
            requests.publish_proof(
                Published::Aggregates,
                slot,
                &self.messages[served.start as usize..served.end as usize],
                signature,
            );
        }
    }
}
