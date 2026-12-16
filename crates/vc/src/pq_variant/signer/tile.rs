use std::{fs, sync::Arc};

use flux::{
    spine::{SpineAdapter, SpineProducers},
    tile::{Tile, TileName},
};
use silver_beacon_state_data::{pq_builder_keys, pq_validator_keys};
use silver_common::{
    Error, VcSpine,
    vc_spine::{SignAnswer, SignerEvent, SignerRequest, SigningReport, VcStat},
};

use super::{Signer, Submitted};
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
    state: State,
}

enum State {
    Loading(SignerConfig),
    Signing(Signer),
    Distributed(DvSigner),
    Failed,
}

impl SignerTile {
    pub fn new(config: SignerConfig, shard: Shard) -> Self {
        Self { shard, name: Self::name_of(shard), state: State::Loading(config) }
    }

    /// The DV keys are loaded before any tile starts, as the duty tile
    /// shares them.
    pub fn distributed(keys: Arc<DvKeys>, shard: Shard) -> Self {
        let signer = DvSigner::new(keys, shard.index, shard.count);
        Self { shard, name: Self::name_of(shard), state: State::Distributed(signer) }
    }

    fn name_of(shard: Shard) -> TileName {
        let name = format!("SignerTile{}", shard.index);
        TileName::try_from(name.as_str()).expect("a short tile name")
    }
}

impl Tile<VcSpine> for SignerTile {
    /// Before any tile runs, so a request cannot precede the subscription.
    fn on_attach(&mut self, adapter: &mut SpineAdapter<VcSpine>) {
        adapter.subscribe_broadcast::<SignerRequest>();
    }

    /// A key that cannot load stops the process, as no duty can be done
    /// with it.
    fn try_init(&mut self, adapter: &mut SpineAdapter<VcSpine>) -> bool {
        if let State::Distributed(signer) = &self.state {
            for pubkey in signer.pubkeys() {
                adapter.produce(SignerEvent::KeyLoaded(*pubkey));
            }
            adapter.produce(SignerEvent::Ready);
            return true;
        }
        let State::Loading(config) = &self.state else { return true };
        self.state = match load(config, self.shard) {
            Ok(signer) => {
                silver_log::info!(keys = signer.pubkeys().len(), "validator keys");
                for pubkey in signer.pubkeys() {
                    adapter.produce(SignerEvent::KeyLoaded(*pubkey));
                }
                adapter.produce(SignerEvent::Ready);
                State::Signing(signer)
            }
            Err(error) => {
                silver_log::error!(%error, "validator keys not loaded");
                adapter.request_stop_scope();
                State::Failed
            }
        };
        true
    }

    fn loop_body(&mut self, adapter: &mut SpineAdapter<VcSpine>) {
        let Self { shard, state, .. } = self;
        if let State::Distributed(signer) = state {
            return Self::sign_distributed(signer, adapter);
        }
        let State::Signing(signer) = state else { return };
        adapter.consume(|request: SignerRequest, producers| match request {
            SignerRequest::Sign(request) => {
                if signer.submit(&request) == Submitted::Refused {
                    let answer = SignAnswer::Refused;
                    producers.produce(SignerEvent::Signed { request, answer });
                }
            }
            SignerRequest::PrepareFor { slot } => {
                if let Some(report) = signer.slot_started(slot) {
                    let report = SigningReport { signer: shard.index as u32, ..report };
                    producers.produce(VcStat::Signing(report));
                }
            }
        });
        if signer.work(|request, answer| {
            adapter.produce(SignerEvent::Signed { request: *request, answer })
        }) {
            adapter.mark_work();
        }
    }

    fn name(&self) -> TileName {
        self.name
    }
}

impl SignerTile {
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
}

fn load(config: &SignerConfig, shard: Shard) -> Result<Signer, Error> {
    let keys = load_keys(config, shard)?;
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
