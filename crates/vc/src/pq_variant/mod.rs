use serde::{Deserialize, Deserializer, de};
use silver_beacon_state_data::{
    BLSPubkey,
    pq::{KeyScheme, xmss_pubkey},
};
use silver_common::{
    json_fields::{BoundedHex, uint64},
    ssz_view::XMSSPubkey,
};
pub(crate) mod distributed;
pub(crate) mod keys;
pub(crate) mod signer;

use crate::beacon_link::CommitteeSubscription;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttesterDuty {
    /// Position in `Validators`.
    pub key: usize,
    pub validator_index: u64,
    pub committee_index: u64,
    pub committee_length: u64,
    pub committees_at_slot: u64,
    pub slot: u64,
}

impl AttesterDuty {
    pub(crate) fn subscription(&self) -> CommitteeSubscription {
        CommitteeSubscription {
            validator_index: self.validator_index,
            committee_index: self.committee_index,
            committees_at_slot: self.committees_at_slot,
            slot: self.slot,
            is_aggregator: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum DutyKey {
    Bls(BLSPubkey),
    Xmss(XMSSPubkey),
}

impl<'de> Deserialize<'de> for DutyKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = BoundedHex::<{ size_of::<BLSPubkey>() }>::deserialize(deserializer)?;
        if let Ok(key) = XMSSPubkey::try_from(bytes.as_bytes()) {
            return Ok(Self::Xmss(key))
        }
        let key = BLSPubkey::try_from(bytes.as_bytes())
            .map_err(|_| de::Error::custom("invalid validator public key length"))?;
        if KeyScheme::Xmss.is_legacy(&key) {
            Ok(Self::Bls(key))
        } else {
            Ok(Self::Xmss(*xmss_pubkey(&key)))
        }
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct AttesterAssignment {
    pub pubkey: DutyKey,
    #[serde(default, deserialize_with = "uint64")]
    pub committee_length: u64,
    #[serde(deserialize_with = "uint64")]
    pub validator_index: u64,
    #[serde(deserialize_with = "uint64")]
    pub committee_index: u64,
    #[serde(deserialize_with = "uint64")]
    pub committees_at_slot: u64,
    #[serde(deserialize_with = "uint64")]
    pub slot: u64,
}

impl AttesterAssignment {
    pub(crate) fn for_key(self, key: usize) -> AttesterDuty {
        AttesterDuty {
            key,
            committee_length: self.committee_length,
            validator_index: self.validator_index,
            committee_index: self.committee_index,
            committees_at_slot: self.committees_at_slot,
            slot: self.slot,
        }
    }
}
