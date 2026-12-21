use std::{collections::HashMap, fs};

use blst::min_pk::SecretKey;
use silver_beacon_state_data::bls::DST;
use silver_common::{
    Error,
    ssz_view::XMSSPubkey,
    vc_spine::{KeyWork, SignAnswer, SignPurpose, SignRequest},
};

use super::leaf_guard::LeafGuard;
use crate::{
    config::SignerConfig,
    keys::{Shard, keystore},
};

pub struct BlsKeys(HashMap<XMSSPubkey, (SecretKey, LeafGuard)>);

impl BlsKeys {
    pub fn load(config: &SignerConfig, shard: Shard) -> Result<Self, Error> {
        let mut keys = HashMap::new();
        let Some(secrets) = &config.bls_secrets_dir else { return Ok(Self(keys)) };
        fs::create_dir_all(&config.data_dir)?;
        for id in config.identities.iter().skip(shard.index).step_by(shard.count) {
            let key = keystore::bls(&id.keystore, secrets)?;
            if key.sk_to_pk().to_bytes() != id.bls_pubkey {
                return Err(Error::ConfigError(format!(
                    "BLS key mismatch for validator {}",
                    id.validator_index
                )));
            }
            let path = config.data_dir.join(format!("0x{}.bls", hex::encode(id.bls_pubkey)));
            let guard = LeafGuard::open(
                &path,
                id.xmss_pubkey,
                0..=u32::MAX,
                &[],
                config.init_leaf_records,
            )?;
            keys.insert(id.xmss_pubkey, (key, guard));
        }
        Ok(Self(keys))
    }
    pub fn sign(&mut self, request: &SignRequest) -> Option<SignAnswer> {
        let (key, guard) = self.0.get_mut(&request.pubkey)?;
        let KeyWork::Sign { signing_root } = request.work else { return Some(SignAnswer::Refused) };
        if !matches!(
            request.purpose,
            SignPurpose::Selection { .. } |
                SignPurpose::Aggregate { .. } |
                SignPurpose::Randao { .. }
        ) && guard.reserve(request, signing_root).is_none()
        {
            return Some(SignAnswer::Refused);
        }
        Some(SignAnswer::Bls(key.sign(&signing_root, DST, &[]).to_bytes()))
    }
}
