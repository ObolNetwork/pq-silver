use std::collections::{HashMap, HashSet};

use serde::Deserialize;
use silver_common::json_fields::{bytes, uint64};

use crate::config::Identity;

#[derive(Deserialize)]
struct Response {
    data: Vec<Registration>,
}
#[derive(Deserialize)]
struct Registration {
    #[serde(deserialize_with = "uint64")]
    validator_index: u64,
    #[serde(deserialize_with = "bytes")]
    validator_pubkey: [u8; 48],
    #[serde(deserialize_with = "bytes")]
    pq_data: [u8; 80],
}

impl Response {
    fn issues(&self, identities: &[Identity], mut report: impl FnMut(u64, &'static str)) {
        let mut by_index = HashMap::new();
        let mut seen = HashSet::new();
        let mut duplicates = HashSet::new();
        for row in &self.data {
            by_index.insert(row.validator_index, row);
            let key = &row.pq_data[..40];
            if !seen.insert(key) {
                duplicates.insert(key);
            }
        }
        for identity in identities {
            let index = identity.validator_index;
            let Some(row) =
                by_index.get(&index).filter(|row| row.validator_pubkey == identity.bls_pubkey)
            else {
                report(index, "missing registration");
                continue
            };
            let (key, root) = row.pq_data.split_at(40);
            if key != identity.xmss_pubkey {
                report(index, "different XMSS key");
            }
            if root != identity.vrf_root {
                report(index, "different VRF root");
            }
            if duplicates.contains(key) {
                report(index, "duplicate XMSS key");
            }
        }
    }
}

pub fn check(identities: &[Identity], body: &[u8]) {
    match serde_json::from_slice::<Response>(body) {
        Ok(response) => response.issues(identities, |validator_index, reason| {
            silver_log::warn!(validator_index, reason, "validator at risk of exit at Izar")
        }),
        Err(error) => silver_log::warn!(%error,"invalid PQ registration response"),
    }
}
