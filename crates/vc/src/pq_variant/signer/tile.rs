use std::{
    fs,
    thread::{self, JoinHandle},
};

use flux::{
    spine::{SpineAdapter, SpineProducers},
    tile::{Tile, TileName},
};
use silver_beacon_state_data::{pq_builder_keys, pq_validator_keys};
use silver_common::{
    Error, SLOTS_PER_EPOCH, VcSpine,
    vc_spine::{SignAnswer, SignerEvent, SignerRequest, SigningReport, VcStat},
};

use super::{Signer, Submitted, bls::BlsKeys};
use crate::{
    config::SignerConfig,
    keys::{Shard, load_keys},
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
    loading: Option<JoinHandle<Result<Signer, Error>>>,
}

impl SignerTile {
    pub fn new(config: SignerConfig, shard: Shard) -> Self {
        let name = format!("SignerTile{}", shard.index);
        let name = TileName::try_from(name.as_str()).expect("a short tile name");
        Self { shard, name, config, bls: None, signer: None, loading: None }
    }

    fn start_load(&mut self) {
        let config = self.config.clone();
        let shard = self.shard;
        self.loading = Some(thread::spawn(move || load(&config, shard)));
    }

    fn finish_load(&mut self, adapter: &mut SpineAdapter<VcSpine>) {
        if !self.loading.as_ref().is_some_and(JoinHandle::is_finished) {
            return
        }
        match self.loading.take().unwrap().join() {
            Ok(Ok(signer)) => {
                silver_log::info!(keys = signer.pubkeys().len(), "validator keys");
                if self.config.identities.is_empty() {
                    for pubkey in signer.pubkeys() {
                        adapter.produce(SignerEvent::KeyLoaded(*pubkey));
                    }
                    adapter.produce(SignerEvent::Ready);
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
        self.finish_load(adapter);
        adapter.consume(|request: SignerRequest, producers| match request {
            SignerRequest::Sign(request) => {
                let answer = if request.slot / SLOTS_PER_EPOCH < self.config.pq_fork_epoch {
                    self.bls.as_mut().and_then(|keys| keys.sign(&request))
                } else {
                    self.signer.as_mut().and_then(|signer| {
                        (signer.submit(&request) == Submitted::Refused)
                            .then_some(SignAnswer::Refused)
                    })
                };
                if let Some(answer) = answer {
                    producers.produce(SignerEvent::Signed { request, answer });
                }
            }
            SignerRequest::PrepareFor { slot } => {
                if self.signer.is_none() && self.loading.is_none() {
                    self.start_load();
                }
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
