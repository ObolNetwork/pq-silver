#![cfg(feature = "ef_tests")]

mod ef_common;

use ef_common::{pq_config, run_block_cases};
use silver_beacon_state_data::SpecConfig;

#[test]
fn fulu_finality() {
    run_block_cases("fulu", "finality", SpecConfig::reference());
}

#[test]
fn gloas_finality() {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    run_block_cases("gloas", "finality", cfg);
}

#[test]
fn heze_finality() {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    cfg.heze_fork_epoch = 0;
    run_block_cases("heze", "finality", cfg);
}

#[test]
fn izar_finality() {
    run_block_cases("izar", "finality", pq_config());
}
