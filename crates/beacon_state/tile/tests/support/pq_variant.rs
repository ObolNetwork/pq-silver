use std::path::Path;

use silver_beacon_state_data::SpecConfig;
use silver_config::Network;

pub fn pq_config() -> SpecConfig {
    // Use the fixture's single fork for pyspec's Izar then PQ.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("consensus-spec-tests/tests")
        .join(silver_preset::PRESET_BASE)
        .join("pq/sanity/blocks/orb_devnet_0/late_mixed_vote");
    Network::Devnet(dir).spec().expect("run make pq to generate the Orbit config")
}
