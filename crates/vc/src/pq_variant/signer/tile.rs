use std::{
    fs,
    os::fd::RawFd,
    sync::Arc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use flux::{
    spine::{SpineAdapter, SpineProducers},
    tile::{Tile, TileName},
};
use silver_beacon_state_data::{pq_builder_keys, pq_validator_keys};
use silver_common::{
    Error, SLOTS_PER_EPOCH, VcSpine,
    vc_spine::{SignAnswer, SignRequest, SignerEvent, SignerRequest, SigningReport, VcStat},
};

use super::{Signer, Submitted, bls::BlsKeys};
use crate::{
    config::SignerConfig,
    keys::{Shard, load_keys},
    pq_variant::distributed::{DvKeys, DvSigner},
};

/// Owns its shard of the keys: reads and expands them on its own thread, then
/// signs one of their requests per loop and answers on the spine. Every
/// signer tile sees every request and takes only its own keys'.
pub struct SignerTile {
    shard: Shard,
    /// Unique per shard: flux registers a tile by its name.
    name: TileName,
    config: SignerConfig,
    bls: Option<BlsKeys>,
    signer: Option<Signer>,
    waiting: Vec<SignRequest>,
    loading: Option<JoinHandle<Result<Signer, Error>>>,
    distributed: Option<DvSigner>,
}

impl SignerTile {
    pub fn new(config: SignerConfig, shard: Shard) -> Self {
        let name = format!("SignerTile{}", shard.index);
        let name = TileName::try_from(name.as_str()).expect("a short tile name");
        Self {
            shard,
            name,
            config,
            bls: None,
            signer: None,
            loading: None,
            waiting: Vec::new(),
            distributed: None,
        }
    }

    /// The DV keys are loaded before any tile starts, as the duty tile
    /// shares them.
    pub fn distributed(keys: Arc<DvKeys>, shard: Shard) -> Self {
        let signer = DvSigner::new(keys, shard.index, shard.count);
        Self { distributed: Some(signer), ..Self::new(SignerConfig::default(), shard) }
    }

    fn sign_distributed(signer: &mut DvSigner, adapter: &mut SpineAdapter<VcSpine>) {
        adapter.consume(|request: SignerRequest, producers| {
            if let SignerRequest::Sign(request) = request &&
                signer.submit(&request) == Submitted::Refused
            {
                let answer = SignAnswer::Refused;
                producers.produce(SignerEvent::Signed { request, answer });
            }
        });
        if signer.work(|request, answer| {
            adapter.produce(SignerEvent::Signed { request: *request, answer })
        }) {
            adapter.mark_work();
        }
    }

    fn start_load(&mut self) {
        let config = self.config.clone();
        let shard = self.shard;
        self.loading = Some(thread::spawn(move || load(&config, shard)));
    }

    fn submit(&mut self, request: SignRequest) -> Option<SignAnswer> {
        if request.slot / SLOTS_PER_EPOCH < self.config.pq_fork_epoch {
            return self.bls.as_mut().and_then(|keys| keys.sign(&request))
        }
        if let Some(signer) = &mut self.signer {
            return (signer.submit(&request) == Submitted::Refused).then_some(SignAnswer::Refused)
        }
        self.waiting.push(request);
        None
    }

    fn prepare(&mut self, slot: u64) {
        if self.signer.is_none() {
            self.waiting.retain(|request| request.slot >= slot);
            if self.loading.is_none() {
                self.start_load();
            }
        }
    }

    fn finish_load(&mut self, mut send: impl FnMut(SignerEvent)) {
        if !self.loading.as_ref().is_some_and(JoinHandle::is_finished) {
            return
        }
        match self.loading.take().unwrap().join() {
            Ok(Ok(mut signer)) => {
                silver_log::info!(keys = signer.pubkeys().len(), "validator keys");
                if self.config.identities.is_empty() {
                    for pubkey in signer.pubkeys() {
                        send(SignerEvent::KeyLoaded(*pubkey));
                    }
                    send(SignerEvent::Ready);
                }
                for request in self.waiting.drain(..) {
                    if signer.submit(&request) == Submitted::Refused {
                        send(SignerEvent::Signed { request, answer: SignAnswer::Refused });
                    }
                }
                self.signer = Some(signer);
            }
            Ok(Err(error)) => silver_log::error!(%error,"XMSS keys not loaded, retrying next slot"),
            Err(_) => silver_log::error!("XMSS loader panicked, retrying next slot"),
        }
    }
}

impl Tile<VcSpine> for SignerTile {
    /// Before any tile runs, so a request cannot precede the subscription.
    fn on_attach(&mut self, adapter: &mut SpineAdapter<VcSpine>) {
        adapter.subscribe_broadcast::<SignerRequest>();
    }

    fn try_init(&mut self, adapter: &mut SpineAdapter<VcSpine>) -> bool {
        if let Some(signer) = &self.distributed {
            for pubkey in signer.pubkeys() {
                adapter.produce(SignerEvent::KeyLoaded(*pubkey));
            }
            adapter.produce(SignerEvent::Ready);
            return true;
        }
        match BlsKeys::load(&self.config, self.shard) {
            Ok(keys) => self.bls = Some(keys),
            Err(error) => {
                silver_log::error!(%error,"BLS keys not loaded");
                adapter.request_stop_scope();
                return true;
            }
        }
        self.start_load();
        true
    }

    fn loop_body(&mut self, adapter: &mut SpineAdapter<VcSpine>) {
        if let Some(signer) = &mut self.distributed {
            return Self::sign_distributed(signer, adapter);
        }
        self.finish_load(|event| adapter.produce(event));
        adapter.consume(|request: SignerRequest, producers| match request {
            SignerRequest::Sign(request) => {
                if let Some(answer) = self.submit(request) {
                    producers.produce(SignerEvent::Signed { request, answer });
                }
            }
            SignerRequest::PrepareFor { slot } => {
                self.prepare(slot);
                if let Some(report) =
                    self.signer.as_mut().and_then(|signer| signer.slot_started(slot))
                {
                    let report = SigningReport { signer: self.shard.index as u32, ..report };
                    producers.produce(VcStat::Signing(report));
                }
            }
        });
        if let Some(signer) = &mut self.signer &&
            signer.work(|request, answer| {
                adapter.produce(SignerEvent::Signed { request: *request, answer })
            })
        {
            adapter.mark_work();
        }
    }

    fn wait_sources(&mut self, _fds: &mut Vec<RawFd>) -> Option<Instant> {
        self.loading.as_ref().map(|_| Instant::now() + Duration::from_millis(10))
    }

    fn name(&self) -> TileName {
        self.name
    }
}

fn load(config: &SignerConfig, shard: Shard) -> Result<Signer, Error> {
    let keys = load_keys(config, shard)?;
    if !config.identities.is_empty() {
        let registry =
            config.identities.iter().map(|id| (id.xmss_pubkey, id.vrf_root)).collect::<Vec<_>>();
        return Signer::load(&keys, config, &registry, &[]);
    }
    let path = config.genesis_state.as_ref().ok_or_else(|| {
        Error::ConfigError("the Orbit validator client needs the network's genesis.ssz".into())
    })?;
    let state = fs::read(path)?;
    let registry = pq_validator_keys(&state)
        .map_err(|e| Error::ConfigError(format!("genesis registry in {}: {e}", path.display())))?
        .map(|(pubkey, root)| (*pubkey, *root))
        .collect::<Vec<_>>();
    let builders = pq_builder_keys(&state)
        .map_err(|e| Error::ConfigError(format!("genesis builders in {}: {e}", path.display())))?
        .copied()
        .collect::<Vec<_>>();
    drop(state);
    Signer::load(&keys, config, &registry, &builders)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use lean_vrf::VrfKey;
    use lean_xmss::LeanXmssExpandedSecretKey;
    use silver_common::vc_spine::{KeyWork, SignPurpose};

    use super::*;
    use crate::config::Identity;

    #[test]
    fn failed_load_retries_and_signs_at_the_next_slot() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        let ranges = dir.path().join("ranges.json");
        let pubkey =
            LeanXmssExpandedSecretKey::pruned(&[7; 32], 0..=3).unwrap().public_key().to_bytes();
        let vrf_root = VrfKey::pruned([8; 32], 0..=127).unwrap().root();
        let config = SignerConfig {
            pq_fork_epoch: 2,
            keys_dir: Some(keys.clone()),
            key_ranges: Some(ranges.clone()),
            data_dir: dir.path().join("data"),
            init_leaf_records: true,
            identities: vec![Identity {
                validator_index: 7,
                bls_pubkey: [1; 48],
                xmss_pubkey: pubkey,
                vrf_root,
                keystore: Default::default(),
            }]
            .into(),
            ..Default::default()
        };
        let mut tile = SignerTile::new(config, Shard::WHOLE);
        let finish = |tile: &mut SignerTile| {
            while !tile.loading.as_ref().unwrap().is_finished() {
                thread::sleep(Duration::from_millis(1));
            }
            tile.finish_load(|_| panic!("mapped keys already known"));
        };
        let fork = 2 * SLOTS_PER_EPOCH;
        fs::create_dir(&keys).unwrap();
        tile.prepare(fork);
        finish(&mut tile);
        assert!(tile.signer.is_none());
        let file = keys.join("key.json");
        fs::write(
            &file,
            format!(
                r#"{{"pubkey":"0x{}","privkey":"0x{}","vrf_seed":"0x{}"}}"#,
                hex::encode(pubkey),
                hex::encode([7; 32]),
                hex::encode([8; 32])
            ),
        )
        .unwrap();
        fs::set_permissions(file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(ranges, r#"{"leanvm":"0.25","xmss_leaves":"0:3","vrf_slots":"0:127"}"#).unwrap();
        tile.prepare(fork + 1);
        let request = SignRequest {
            slot: fork + 1,
            purpose: SignPurpose::Block,
            pubkey,
            work: KeyWork::Sign { signing_root: [1; 32] },
        };
        tile.submit(request);
        finish(&mut tile);
        tile.submit(SignRequest { slot: fork - 1, ..request });
        let signer = tile.signer.as_mut().unwrap();
        assert!(signer.work(|signed, answer| {
            assert_eq!(signed, &request);
            let SignAnswer::Signature(sig) = answer else { panic!() };
            assert_eq!(sig[..4], 0u32.to_be_bytes());
        }));
        assert!(!signer.work(|_, _| panic!("pre-fork duty consumed an XMSS leaf")));
    }
}
