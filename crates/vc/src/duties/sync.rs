use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use silver_beacon_state_data::bls::{
    DOMAIN_CONTRIBUTION_AND_PROOF, DOMAIN_SYNC_COMMITTEE, DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF,
};
use silver_common::{
    SLOTS_PER_EPOCH,
    json_fields::{bytes, uint64},
    merkle::{hash_fixed_bytes, merkleize, sha256, uint64_chunk},
    ssz_view::{SYNC_COMMITTEE_SUBNETS, SYNC_SUBCOMMITTEE_BITS_SIZE, SYNC_SUBCOMMITTEE_SIZE},
    vc_spine::{ServedAggregate, SignPurpose},
};

use super::validators::Validators;
use crate::{
    beacon_link::{BeaconRequests, Published, RequestId},
    pq_variant::DutyKey,
    signing::{SignRequests, SigningDomains},
};

#[derive(Deserialize)]
struct Response<T> {
    data: T,
}
#[derive(Deserialize)]
struct Assignment {
    pubkey: DutyKey,
    #[serde(deserialize_with = "uint64")]
    validator_index: u64,
    validator_sync_committee_indices: Vec<String>,
}
#[derive(Deserialize)]
struct Root {
    #[serde(deserialize_with = "bytes")]
    root: [u8; 32],
}
#[derive(Deserialize)]
struct Contribution {
    #[serde(deserialize_with = "uint64")]
    slot: u64,
    #[serde(deserialize_with = "uint64")]
    subcommittee_index: u64,
    #[serde(deserialize_with = "bytes")]
    beacon_block_root: [u8; 32],
    #[serde(deserialize_with = "bytes")]
    aggregation_bits: [u8; SYNC_SUBCOMMITTEE_BITS_SIZE],
    #[serde(deserialize_with = "bytes")]
    signature: [u8; 96],
}

struct Member {
    key: usize,
    index: u64,
    subnets: [bool; SYNC_COMMITTEE_SUBNETS],
}
struct Selected {
    index: u64,
    subnet: u64,
    proof: [u8; 96],
    fetch: Option<RequestId>,
}

#[derive(Default)]
pub(super) struct SyncCommittee {
    slot: u64,
    epoch: Option<u64>,
    duties: Option<RequestId>,
    members: Vec<Member>,
    subscriptions: Vec<Value>,
    pub messages_due: bool,
    pub contributions_due: bool,
    head: Option<RequestId>,
    root: Option<[u8; 32]>,
    selected: Vec<Selected>,
    messages: Vec<String>,
}

impl SyncCommittee {
    pub fn start(
        &mut self,
        slot: u64,
        validators: &Validators,
        domains: &SigningDomains,
        requests: &mut BeaconRequests,
        signs: &mut SignRequests,
    ) {
        self.slot = slot;
        self.messages_due = false;
        self.contributions_due = false;
        self.head = None;
        self.root = None;
        self.selected.clear();
        self.messages.clear();
        let epoch = slot / SLOTS_PER_EPOCH;
        if self.epoch != Some(epoch) {
            self.members.clear();
            self.subscriptions.clear();
            self.duties = None;
            self.epoch = Some(epoch);
            if !domains.spec.is_pq_at_slot(slot) && validators.any_index_known() {
                self.duties = Some(requests.sync_duties(epoch, validators.known_indices()));
            }
        }
        self.select(validators, domains, signs);
    }

    fn select(&self, validators: &Validators, domains: &SigningDomains, signs: &mut SignRequests) {
        for member in &self.members {
            for (i, assigned) in member.subnets.iter().enumerate() {
                if !assigned {
                    continue
                }
                let subcommittee = i as u64;
                let object = merkleize(&[uint64_chunk(self.slot), uint64_chunk(subcommittee)]);
                let root =
                    domains.signing_root(DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF, self.slot, &object);
                signs.sign(
                    self.slot,
                    SignPurpose::SyncSelection { validator_index: member.index, subcommittee },
                    validators.pubkey(member.key),
                    root,
                );
            }
        }
    }

    pub fn selected(&mut self, slot: u64, index: u64, subnet: u64, signature: Option<&[u8]>) {
        let Some(bytes) = signature.filter(|_| slot == self.slot) else { return };
        let modulo = (SYNC_SUBCOMMITTEE_SIZE as u64 / 16).max(1);
        if u64::from_le_bytes(sha256(bytes)[..8].try_into().unwrap()).is_multiple_of(modulo) {
            self.selected.push(Selected {
                index,
                subnet,
                proof: bytes.try_into().unwrap(),
                fetch: None,
            });
        }
    }

    pub fn drive(&mut self, slot: u64, requests: &mut BeaconRequests) {
        if self.slot != slot || self.members.is_empty() {
            return
        }
        if !self.subscriptions.is_empty() {
            requests.sync_subscriptions(&self.subscriptions);
            self.subscriptions.clear();
        }
        if self.messages_due && self.head.is_none() && self.root.is_none() {
            self.head = Some(requests.sync_head());
        }
        if self.contributions_due &&
            let Some(root) = &self.root
        {
            for selected in self.selected.iter_mut().filter(|s| s.fetch.is_none()) {
                selected.fetch = Some(requests.sync_contribution(slot, selected.subnet, root));
            }
        }
    }

    pub fn failed(&mut self, id: RequestId) {
        if self.duties == Some(id) {
            self.epoch = None;
        }
    }

    pub fn answer(
        &mut self,
        id: RequestId,
        body: &[u8],
        validators: &Validators,
        domains: &SigningDomains,
        signs: &mut SignRequests,
    ) {
        let slot = self.slot;
        if self.duties == Some(id) {
            self.duties = None;
            let Ok(Response { data }) = serde_json::from_slice::<Response<Vec<Assignment>>>(body)
            else {
                self.epoch = None;
                return
            };
            for duty in data {
                let index = duty.validator_index;
                let Some(key) = validators.key(&duty.pubkey, index, false) else { continue };
                let mut subnets = [false; SYNC_COMMITTEE_SUBNETS];
                for position in &duty.validator_sync_committee_indices {
                    if let Ok(i) = position.parse::<usize>() &&
                        let Some(subnet) = subnets.get_mut(i / SYNC_SUBCOMMITTEE_SIZE)
                    {
                        *subnet = true;
                    }
                }
                if !subnets.contains(&true) {
                    continue
                }
                self.members.push(Member { key, index, subnets });
                self.subscriptions.push(json!({"validator_index":index.to_string(),"sync_committee_indices":duty.validator_sync_committee_indices,"until_epoch":(slot/SLOTS_PER_EPOCH+1).to_string()}));
            }
            self.select(validators, domains, signs);
        } else if self.head == Some(id) {
            let Ok(Response { data }) = serde_json::from_slice::<Response<Root>>(body) else {
                return
            };
            self.root = Some(data.root);
            let root = domains.signing_root(DOMAIN_SYNC_COMMITTEE, slot, &data.root);
            for member in &self.members {
                signs.sign(
                    slot,
                    SignPurpose::SyncMessage {
                        validator_index: member.index,
                        block_root: data.root,
                    },
                    validators.pubkey(member.key),
                    root,
                );
            }
        } else if let Some(selected) = self.selected.iter().find(|s| s.fetch == Some(id)) {
            let Ok(Response { data }) = serde_json::from_slice::<Response<Box<RawValue>>>(body)
            else {
                return
            };
            let Ok(c) = serde_json::from_str::<Contribution>(data.get()) else { return };
            if c.slot != slot ||
                c.subcommittee_index != selected.subnet ||
                Some(c.beacon_block_root) != self.root ||
                c.aggregation_bits.iter().all(|b| *b == 0)
            {
                return
            }
            let Some(member) = self.members.iter().find(|m| m.index == selected.index) else {
                return
            };
            let contribution = merkleize(&[
                uint64_chunk(slot),
                c.beacon_block_root,
                uint64_chunk(selected.subnet),
                hash_fixed_bytes(&c.aggregation_bits),
                hash_fixed_bytes(&c.signature),
            ]);
            let object = merkleize(&[
                uint64_chunk(selected.index),
                contribution,
                hash_fixed_bytes(&selected.proof),
            ]);
            let root = domains.signing_root(DOMAIN_CONTRIBUTION_AND_PROOF, slot, &object);
            let start = self.messages.len() as u32;
            self.messages.push(format!(
                r#"{{"aggregator_index":"{}","contribution":{},"selection_proof":"0x{}"}}"#,
                selected.index,
                data.get(),
                hex::encode(selected.proof)
            ));
            let served = ServedAggregate { start, end: start + 1 };
            signs.sign(
                slot,
                SignPurpose::Contribution { served },
                validators.pubkey(member.key),
                root,
            );
        }
    }

    pub fn publish(
        &self,
        slot: u64,
        served: ServedAggregate,
        signature: Option<&[u8]>,
        requests: &mut BeaconRequests,
    ) {
        if slot == self.slot &&
            let Some(signature) = signature &&
            let Some(message) = self.messages.get(served.start as usize)
        {
            requests.publish_proof(Published::Contributions, slot, message, signature);
        }
    }
}

#[cfg(test)]
mod tests {
    use silver_chain_spec::SpecConfig;

    use super::*;
    use crate::config::Identity;

    #[test]
    fn heze_member_signs_once_per_subnet_and_stops_at_izar() {
        let validators = Validators::mapped(
            vec![Identity {
                validator_index: 7,
                bls_pubkey: [1; 48],
                xmss_pubkey: [2; 40],
                vrf_root: [3; 40],
                keystore: Default::default(),
            }]
            .into(),
        );
        let spec = SpecConfig { heze_fork_epoch: 1, pq_fork_epoch: 2, ..SpecConfig::mainnet() };
        let domains = SigningDomains::new(&spec, [0; 32]);
        let mut requests = BeaconRequests::new(&spec);
        let mut signs = SignRequests::default();
        let mut sync = SyncCommittee::default();
        let slot = SLOTS_PER_EPOCH;
        sync.start(slot, &validators, &domains, &mut requests, &mut signs);
        let duties = json!({"data":[{"validator_index":"7","pubkey":format!("0x{}",hex::encode([1;48])),"validator_sync_committee_indices":["0","1"]}]});
        sync.answer(
            sync.duties.unwrap(),
            duties.to_string().as_bytes(),
            &validators,
            &domains,
            &mut signs,
        );
        let mut purposes = Vec::new();
        signs.drain(|req| purposes.push(req.purpose));
        assert_eq!(purposes, [SignPurpose::SyncSelection { validator_index: 7, subcommittee: 0 }]);
        sync.messages_due = true;
        sync.drive(slot, &mut requests);
        let head = json!({"data":{"root":format!("0x{}",hex::encode([4;32]))}});
        sync.answer(
            sync.head.unwrap(),
            head.to_string().as_bytes(),
            &validators,
            &domains,
            &mut signs,
        );
        signs.drain(|req| purposes.push(req.purpose));
        assert_eq!(purposes[1], SignPurpose::SyncMessage {
            validator_index: 7,
            block_root: [4; 32]
        });
        let proof = (0u8..=255)
            .map(|n| [n; 96])
            .find(|proof| {
                u64::from_le_bytes(sha256(proof)[..8].try_into().unwrap())
                    .is_multiple_of((SYNC_SUBCOMMITTEE_SIZE as u64 / 16).max(1))
            })
            .unwrap();
        sync.selected(slot, 7, 0, Some(&proof));
        sync.contributions_due = true;
        sync.drive(slot, &mut requests);
        let contribution = json!({"data":{"slot":slot.to_string(),"beacon_block_root":head["data"]["root"],"subcommittee_index":"0","aggregation_bits":format!("0x{}",hex::encode([1;SYNC_SUBCOMMITTEE_BITS_SIZE])),"signature":format!("0x{}",hex::encode([1;96]))}});
        sync.answer(
            sync.selected[0].fetch.unwrap(),
            contribution.to_string().as_bytes(),
            &validators,
            &domains,
            &mut signs,
        );
        signs.drain(|req| purposes.push(req.purpose));
        assert!(matches!(purposes[2], SignPurpose::Contribution { .. }));
        requests.drain(|_, _, _, _| {});
        sync.start(2 * slot, &validators, &domains, &mut requests, &mut signs);
        requests.drain(|_, _, _, _| panic!("sync duty at Izar"));
        signs.drain(|_| panic!("sync signature at Izar"));
    }
}
