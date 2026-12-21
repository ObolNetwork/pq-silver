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
            SignPurpose::SyncMessage { .. } |
                SignPurpose::SyncSelection { .. } |
                SignPurpose::Contribution { .. } |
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

#[cfg(test)]
mod tests {
    use silver_beacon_state_data::{
        DOMAIN_BEACON_BUILDER,
        bls::{
            DOMAIN_AGGREGATE_AND_PROOF, DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_PROPOSER,
            DOMAIN_CONTRIBUTION_AND_PROOF, DOMAIN_PROPOSER_PREFERENCES, DOMAIN_PTC_ATTESTER,
            DOMAIN_RANDAO, DOMAIN_SELECTION_PROOF, DOMAIN_SYNC_COMMITTEE,
            DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF, verify_one_compressed,
        },
    };
    use silver_chain_spec::SpecConfig;
    use silver_common::{SLOTS_PER_EPOCH, vc_spine::ServedAggregate};

    use super::*;
    use crate::signing::SigningDomains;

    #[test]
    fn signs_each_bls_duty_and_refuses_a_conflicting_block() {
        let dir = tempfile::tempdir().unwrap();
        let pubkey = [8; 40];
        let guard =
            LeafGuard::open(&dir.path().join("guard"), pubkey, 0..=u32::MAX, &[], true).unwrap();
        let secret = SecretKey::key_gen(&[1; 32], &[]).unwrap();
        let public = secret.sk_to_pk().to_bytes();
        let mut keys = BlsKeys(HashMap::from([(pubkey, (secret, guard))]));
        let spec = SpecConfig { heze_fork_epoch: 1, pq_fork_epoch: 2, ..SpecConfig::mainnet() };
        let domains = SigningDomains::new(&spec, [9; 32]);
        let slot = SLOTS_PER_EPOCH;
        let validator_index = 7;
        for (purpose, domain) in [
            (
                SignPurpose::Attestation { validator_index, committee_index: 2, source_epoch: 0 },
                DOMAIN_BEACON_ATTESTER,
            ),
            (SignPurpose::Selection { validator_index }, DOMAIN_SELECTION_PROOF),
            (
                SignPurpose::Aggregate {
                    validator_index,
                    served: ServedAggregate { start: 0, end: 1 },
                },
                DOMAIN_AGGREGATE_AND_PROOF,
            ),
            (
                SignPurpose::SyncMessage { validator_index, block_root: [1; 32] },
                DOMAIN_SYNC_COMMITTEE,
            ),
            (
                SignPurpose::SyncSelection { validator_index, subcommittee: 1 },
                DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF,
            ),
            (
                SignPurpose::Contribution { served: ServedAggregate { start: 0, end: 1 } },
                DOMAIN_CONTRIBUTION_AND_PROOF,
            ),
            (SignPurpose::Block, DOMAIN_BEACON_PROPOSER),
            (SignPurpose::Randao { validator_index }, DOMAIN_RANDAO),
            (SignPurpose::PayloadAttestation { validator_index }, DOMAIN_PTC_ATTESTER),
            (
                SignPurpose::ProposerPreferences { validator_index, dependent_root: [4; 32] },
                DOMAIN_PROPOSER_PREFERENCES,
            ),
            (SignPurpose::Envelope, DOMAIN_BEACON_BUILDER),
        ] {
            let signing_root = domains.signing_root(domain, slot, &[5; 32]);
            let request =
                SignRequest { slot, purpose, pubkey, work: KeyWork::Sign { signing_root } };
            let Some(SignAnswer::Bls(signature)) = keys.sign(&request) else {
                panic!("{purpose:?}")
            };
            assert!(verify_one_compressed(&public, &signature, &signing_root));
        }
        let conflict = SignRequest {
            slot,
            purpose: SignPurpose::Block,
            pubkey,
            work: KeyWork::Sign { signing_root: [1; 32] },
        };
        assert!(matches!(keys.sign(&conflict), Some(SignAnswer::Refused)));
    }
}
