use serde::{Deserialize, Deserializer, de};
use serde_json::value::RawValue;
use silver_common::{
    json_fields::{bytes, each_array_entry, uint64},
    ssz_view::{ATTESTATION_DATA_SIZE, PAYLOAD_ATTESTATION_DATA_SIZE, XMSSPubkey},
};

use crate::{
    beacon_link::{
        event_stream::Head,
        requests::{BeaconRequest, RequestId},
    },
    pq_variant::DutyKey,
};

pub enum BeaconEvent<'a> {
    Sync {
        id: RequestId,
        body: &'a [u8],
    },
    Registrations {
        body: &'a [u8],
    },
    Aggregate {
        id: RequestId,
        body: &'a [u8],
    },
    ValidatorIndices {
        id: RequestId,
        validators: ValidatorIndices<'a>,
    },
    AttesterDuties {
        id: RequestId,
        duties: AttesterDuties<'a>,
    },
    AttestationData {
        id: RequestId,
        data: AttestationData<'a>,
        /// A DV middleware's `Eth-DV-Selections` header.
        selections: Option<&'a [u8]>,
    },
    ProposerDuties {
        id: RequestId,
        duties: SlotDuties<'a>,
    },
    PtcDuties {
        id: RequestId,
        duties: SlotDuties<'a>,
    },
    PayloadAttestationData {
        id: RequestId,
        data: PayloadAttestationData<'a>,
    },
    ProducedBlock {
        id: RequestId,
        block: ProducedBlock<'a>,
    },
    Accepted {
        id: RequestId,
        request: BeaconRequest,
    },
    Failed {
        id: RequestId,
        request: BeaconRequest,
        /// Not sent, not answered, or a 5xx: the same request may succeed.
        transient: bool,
    },
    /// A 204: the node has nothing to give, such as payload attestation data
    /// for a slot without a block.
    NoContent {
        id: RequestId,
        request: BeaconRequest,
    },
    /// A DV middleware's reply to round-1 shares, a 200 or a 400.
    DvSelections {
        id: RequestId,
        body: &'a [u8],
    },
    Head(Head),
    /// The slot's payload envelope arrived.
    PayloadAvailable {
        slot: u64,
    },
    /// The event stream reopened after a drop.
    Reopened,
}

pub struct ValidatorIndices<'a>(pub(crate) &'a [u8]);

pub struct AttesterDuties<'a>(pub(crate) &'a [u8]);

pub struct AttestationData<'a>(pub(crate) &'a [u8]);

pub struct SlotDuties<'a>(pub(crate) &'a [u8]);

pub struct PayloadAttestationData<'a>(pub(crate) &'a [u8]);

pub struct ProducedBlock<'a> {
    pub payload_included: bool,
    pub ssz: &'a [u8],
}

#[derive(Deserialize)]
struct DataBody<'a> {
    #[serde(borrow)]
    data: &'a RawValue,
}

#[derive(Deserialize)]
struct ValidatorEntry {
    #[serde(deserialize_with = "uint64")]
    index: u64,
    validator: Validator,
}

#[derive(Deserialize)]
struct Validator {
    #[serde(deserialize_with = "validator_xmss_key")]
    pubkey: XMSSPubkey,
}

fn validator_xmss_key<'de, D: Deserializer<'de>>(deserializer: D) -> Result<XMSSPubkey, D::Error> {
    match DutyKey::deserialize(deserializer)? {
        DutyKey::Xmss(key) => Ok(key),
        DutyKey::Bls(_) => Err(de::Error::custom("expected an XMSS validator public key")),
    }
}

impl ValidatorIndices<'_> {
    /// Entries before a malformed one have already been handed over when the
    /// error returns.
    pub fn for_each(
        &self,
        max: usize,
        mut each: impl FnMut(&XMSSPubkey, u64),
    ) -> Result<usize, &'static str> {
        let body = serde_json::from_slice::<DataBody>(self.0)
            .map_err(|_| "validators answer is not a data object")?;
        each_array_entry(body.data.get().as_bytes(), max, |_, entry: ValidatorEntry| {
            each(&entry.validator.pubkey, entry.index)
        })
        .map_err(|_| "validators answer has a malformed or surplus entry")
    }
}

#[derive(Deserialize)]
struct DutiesBody<'a> {
    #[serde(deserialize_with = "bytes")]
    dependent_root: [u8; 32],
    #[serde(borrow)]
    data: &'a RawValue,
}

use crate::pq_variant::AttesterAssignment as AttesterDuty;

impl AttesterDuties<'_> {
    /// Returns the dependent root. Duties before a malformed one have already
    /// been handed over when the error returns.
    pub fn for_each(
        &self,
        max: usize,
        each: impl FnMut(AttesterDuty),
    ) -> Result<[u8; 32], &'static str> {
        for_each_duty(self.0, max, each)
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct SlotDuty {
    pub pubkey: DutyKey,
    #[serde(deserialize_with = "uint64")]
    pub validator_index: u64,
    #[serde(deserialize_with = "uint64")]
    pub slot: u64,
}

impl SlotDuties<'_> {
    pub fn for_each(
        &self,
        max: usize,
        each: impl FnMut(SlotDuty),
    ) -> Result<[u8; 32], &'static str> {
        for_each_duty(self.0, max, each)
    }
}

#[derive(Deserialize)]
struct PayloadAttestationDataJson {
    #[serde(deserialize_with = "bytes")]
    beacon_block_root: [u8; 32],
    #[serde(deserialize_with = "uint64")]
    slot: u64,
    payload_present: bool,
    blob_data_available: bool,
}

impl<'a> PayloadAttestationData<'a> {
    /// The data as SSZ, and its served JSON.
    pub fn parse(&self) -> Result<([u8; PAYLOAD_ATTESTATION_DATA_SIZE], &'a str), &'static str> {
        let malformed = "payload attestation data answer is malformed";
        let DataBody { data: json } = serde_json::from_slice(self.0).map_err(|_| malformed)?;
        let data = serde_json::from_str::<PayloadAttestationDataJson>(json.get())
            .map_err(|_| malformed)?;
        let mut ssz = [0; PAYLOAD_ATTESTATION_DATA_SIZE];
        ssz[0..32].copy_from_slice(&data.beacon_block_root);
        ssz[32..40].copy_from_slice(&data.slot.to_le_bytes());
        ssz[40] = data.payload_present as u8;
        ssz[41] = data.blob_data_available as u8;
        Ok((ssz, json.get()))
    }
}

fn for_each_duty<'a, T: Deserialize<'a>>(
    body: &'a [u8],
    max: usize,
    mut each: impl FnMut(T),
) -> Result<[u8; 32], &'static str> {
    let body = serde_json::from_slice::<DutiesBody>(body)
        .map_err(|_| "duties answer lacks dependent_root or data")?;
    each_array_entry(body.data.get().as_bytes(), max, |_, duty| each(duty))
        .map_err(|_| "duties answer has a malformed or surplus entry")?;
    Ok(body.dependent_root)
}

#[derive(Deserialize)]
struct AttestationDataJson {
    #[serde(deserialize_with = "uint64")]
    slot: u64,
    #[serde(deserialize_with = "uint64")]
    index: u64,
    #[serde(deserialize_with = "bytes")]
    beacon_block_root: [u8; 32],
    source: CheckpointJson,
    target: CheckpointJson,
}

#[derive(Deserialize)]
struct CheckpointJson {
    #[serde(deserialize_with = "uint64")]
    epoch: u64,
    #[serde(deserialize_with = "bytes")]
    root: [u8; 32],
}

impl AttestationDataJson {
    fn write_ssz(&self, ssz: &mut [u8; ATTESTATION_DATA_SIZE]) {
        ssz[0..8].copy_from_slice(&self.slot.to_le_bytes());
        ssz[8..16].copy_from_slice(&self.index.to_le_bytes());
        ssz[16..48].copy_from_slice(&self.beacon_block_root);
        ssz[48..56].copy_from_slice(&self.source.epoch.to_le_bytes());
        ssz[56..88].copy_from_slice(&self.source.root);
        ssz[88..96].copy_from_slice(&self.target.epoch.to_le_bytes());
        ssz[96..128].copy_from_slice(&self.target.root);
    }
}

impl<'a> AttestationData<'a> {
    /// The data as SSZ, and its served JSON.
    pub fn parse(&self) -> Result<([u8; ATTESTATION_DATA_SIZE], &'a str), &'static str> {
        let malformed = "attestation data answer is malformed";
        let DataBody { data: json } = serde_json::from_slice(self.0).map_err(|_| malformed)?;
        let data =
            serde_json::from_str::<AttestationDataJson>(json.get()).map_err(|_| malformed)?;
        let mut ssz = [0; ATTESTATION_DATA_SIZE];
        data.write_ssz(&mut ssz);
        Ok((ssz, json.get()))
    }
}

#[cfg(test)]
pub mod tests {
    use serde_json::json;

    use super::*;
    use crate::beacon_link::requests::tests::{attestation_data_json, attestation_data_ssz};

    pub const PUBKEY_A: XMSSPubkey = [0xaa; size_of::<XMSSPubkey>()];
    pub const PUBKEY_B: XMSSPubkey = [0xbb; size_of::<XMSSPubkey>()];

    pub fn validators_json(entries: &[(XMSSPubkey, u64)]) -> String {
        let data = entries
            .iter()
            .map(|(pubkey, index)| {
                format!(
                    r#"{{"index":"{index}","balance":"32000000000","status":"active_ongoing","validator":{{"pubkey":"0x{}","slashed":false}}}}"#,
                    hex::encode(pubkey)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(r#"{{"execution_optimistic":false,"finalized":false,"data":[{data}]}}"#)
    }

    pub fn duties_json(dependent_root: u8, duties: &[(XMSSPubkey, u64, u64, u64)]) -> String {
        let data = duties
            .iter()
            .map(|(pubkey, validator_index, committee_index, slot)| {
                json!({
                    "pubkey": format!("0x{}", hex::encode(pubkey)),
                    "validator_index": validator_index.to_string(),
                    "committee_index": committee_index.to_string(),
                    "committee_length": "128",
                    "committees_at_slot": "64",
                    "validator_committee_index": "5",
                    "slot": slot.to_string(),
                })
            })
            .collect::<Vec<_>>();
        json!({
            "dependent_root": format!("0x{}", hex::encode([dependent_root; 32])),
            "execution_optimistic": false,
            "data": data,
        })
        .to_string()
    }

    #[test]
    fn validator_indices_answer_yields_pubkey_and_index() {
        let json = validators_json(&[(PUBKEY_A, 7), (PUBKEY_B, 9)]);
        let mut seen = Vec::new();
        let count = ValidatorIndices(json.as_bytes())
            .for_each(2, |pubkey, index| seen.push((*pubkey, index)))
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(seen, [(PUBKEY_A, 7), (PUBKEY_B, 9)]);
    }

    #[test]
    fn padded_validator_keys_match_lookups_and_all_duty_shapes() {
        let short = hex::encode(PUBKEY_A);
        let padded = format!("0000000000000000{short}");
        let json = validators_json(&[(PUBKEY_A, 7)]).replace(&short, &padded);
        let mut seen = Vec::new();
        ValidatorIndices(json.as_bytes())
            .for_each(1, |key, index| seen.push((*key, index)))
            .unwrap();
        assert_eq!(seen, [(PUBKEY_A, 7)]);

        let invalid = json.replace(&padded, &format!("0100000000000000{short}"));
        assert!(
            ValidatorIndices(invalid.as_bytes())
                .for_each(1, |_, _| panic!("accepted a BLS key as XMSS"))
                .is_err()
        );

        let duties = duties_json(1, &[(PUBKEY_A, 7, 3, 65)]).replace(&short, &padded);
        let mut keys = Vec::new();
        AttesterDuties(duties.as_bytes()).for_each(1, |duty| keys.push(duty.pubkey)).unwrap();
        SlotDuties(duties.as_bytes()).for_each(1, |duty| keys.push(duty.pubkey)).unwrap();
        assert_eq!(keys, [DutyKey::Xmss(PUBKEY_A), DutyKey::Xmss(PUBKEY_A)]);
    }

    #[test]
    fn malformed_or_surplus_validator_answers_are_errors() {
        let two = validators_json(&[(PUBKEY_A, 7), (PUBKEY_B, 9)]);
        assert!(ValidatorIndices(two.as_bytes()).for_each(1, |_, _| {}).is_err());
        for body in [r#"{"data":{}}"#, r#"{"data":[{"index":"x"}]}"#, "[]", ""] {
            assert!(ValidatorIndices(body.as_bytes()).for_each(2, |_, _| {}).is_err(), "{body}");
        }
    }

    #[test]
    fn attester_duties_answer_yields_duties_and_dependent_root() {
        let json = duties_json(0xd1, &[(PUBKEY_A, 7, 3, 65), (PUBKEY_B, 9, 0, 70)]);
        let mut seen = Vec::new();
        let root = AttesterDuties(json.as_bytes()).for_each(2, |duty| seen.push(duty)).unwrap();
        assert_eq!(root, [0xd1; 32]);
        let duty = |pubkey, validator_index, committee_index, slot| AttesterDuty {
            pubkey: DutyKey::Xmss(pubkey),
            committee_length: 128,
            validator_index,
            committee_index,
            committees_at_slot: 64,
            slot,
        };
        assert_eq!(seen, [duty(PUBKEY_A, 7, 3, 65), duty(PUBKEY_B, 9, 0, 70)]);

        assert!(AttesterDuties(json.as_bytes()).for_each(1, |_| {}).is_err());
        assert!(AttesterDuties(br#"{"data":[]}"#).for_each(1, |_| {}).is_err());
    }

    #[test]
    fn attestation_data_answer_becomes_ssz() {
        let json = json!({"data": attestation_data_json()}).to_string();
        let (ssz, served) = AttestationData(json.as_bytes()).parse().unwrap();
        assert_eq!(ssz, attestation_data_ssz());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(served).unwrap(),
            attestation_data_json()
        );
        assert!(AttestationData(br#"{"data":{"slot":"1"}}"#).parse().is_err());
    }
}

pub fn aggregate(body: &[u8]) -> Option<(&str, Vec<u8>)> {
    use silver_common::{
        json_fields::BoundedHex,
        ssz_view::{
            ATTESTATION_FIXED, AttestationView, COMMITTEE_BITS_SIZE, MAX_VALIDATORS_PER_COMMITTEE,
        },
    };
    #[derive(Deserialize)]
    struct Aggregate {
        aggregation_bits: BoundedHex<{ MAX_VALIDATORS_PER_COMMITTEE / 8 + 1 }>,
        data: AttestationDataJson,
        #[serde(deserialize_with = "bytes")]
        signature: [u8; 96],
        #[serde(deserialize_with = "bytes")]
        committee_bits: [u8; COMMITTEE_BITS_SIZE],
    }
    let DataBody { data } = serde_json::from_slice(body).ok()?;
    let aggregate: Aggregate = serde_json::from_str(data.get()).ok()?;
    let mut ssz = vec![0; ATTESTATION_FIXED];
    ssz[..4].copy_from_slice(&(ATTESTATION_FIXED as u32).to_le_bytes());
    aggregate.data.write_ssz((&mut ssz[4..132]).try_into().unwrap());
    ssz[132..228].copy_from_slice(&aggregate.signature);
    ssz[228..].copy_from_slice(&aggregate.committee_bits);
    ssz.extend_from_slice(aggregate.aggregation_bits.as_bytes());
    AttestationView::check_canonical(&ssz).then_some((data.get(), ssz))
}
