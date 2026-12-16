use serde::{Deserialize, Deserializer, de};
use silver_common::{
    json_fields::{parse_hex, uint64},
    ssz_view::{XMSS_PUBKEY_SIZE, XMSSPubkey},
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

/// The deposit form of a PQ key, as Lighthouse and Lodestar name it: 8 zero
/// bytes, then the key.
const DEPOSIT_FORM_PREFIX: [u8; 48 - XMSS_PUBKEY_SIZE] = [0; 48 - XMSS_PUBKEY_SIZE];

/// A beacon node's PQ validator key: the bare 40-byte key, or its 48-byte
/// deposit form.
pub fn xmss_pubkey<'de, D: Deserializer<'de>>(deserializer: D) -> Result<XMSSPubkey, D::Error> {
    let text = <&str>::deserialize(deserializer)?;
    if let Some(pubkey) = parse_hex(text) {
        return Ok(pubkey);
    }
    let wide = parse_hex::<48>(text)
        .ok_or_else(|| de::Error::custom("not a 40-byte key or its 48-byte deposit form"))?;
    let (prefix, pubkey) = wide.split_at(DEPOSIT_FORM_PREFIX.len());
    if prefix != DEPOSIT_FORM_PREFIX {
        return Err(de::Error::custom("a 48-byte key without the 8 zero bytes"));
    }
    Ok(pubkey.try_into().expect("40 bytes follow the prefix"))
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct AttesterAssignment {
    #[serde(deserialize_with = "xmss_pubkey")]
    pub pubkey: XMSSPubkey,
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
            validator_index: self.validator_index,
            committee_index: self.committee_index,
            committees_at_slot: self.committees_at_slot,
            slot: self.slot,
        }
    }
}
