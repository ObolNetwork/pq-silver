use std::{error::Error, sync::Arc};

use clap::Parser;
use flux::tile::{TileConfig, attach_tile};
use silver_common::{VcSpine, tracing::initialise_tracing_log};

use crate::{
    args::Args, keys::Shard, pq_variant::distributed::DvKeys, signer::SignerTile,
    tile::ValidatorTile,
};

mod args;
mod beacon_link;
mod block_contents;
mod clock;
mod config;
mod duties;
mod pq_variant;
use pq_variant::{keys, signer};
mod signing;
mod tile;

fn main() -> Result<(), Box<dyn Error>> {
    let config = Args::parse().config()?;
    let _tracing = initialise_tracing_log("silver-vc", 10, None, false, None);
    silver_log::info!(
        network = %config.spec.network_name(),
        beacon_node = %config.beacon_node,
        data_dir = %config.signer.data_dir.display(),
        proposals = ?config.proposals,
        "loaded config"
    );

    let distributed = config.distributed.as_ref().map(DvKeys::load).transpose()?.map(Arc::new);
    let validator = ValidatorTile::new(&config, distributed.clone())?;
    let count = config.signer_tiles;
    let signers = (0..count)
        .map(|index| {
            let shard = Shard { index, count };
            match &distributed {
                Some(keys) => SignerTile::distributed(Arc::clone(keys), shard),
                None => SignerTile::new(config.signer.clone(), shard),
            }
        })
        .collect::<Vec<_>>();
    VcSpine::new(None).start(None, None, |scoped_spine| {
        attach_tile(validator, scoped_spine, unpinned());
        for signer in signers {
            attach_tile(signer, scoped_spine, unpinned());
        }
    });

    Ok(())
}

/// The VC shares its host with a beacon node and leanVM, so the scheduler
/// places its tiles. An idle tile parks rather than spins.
fn unpinned() -> TileConfig {
    TileConfig::background_on_cores(Vec::new(), None).with_park()
}
