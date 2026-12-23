#![cfg(feature = "ef_tests")]

mod ef_common;

use ef_common::{pq_config, run_block_cases};
use silver_beacon_state_data::SpecConfig;

#[test]
fn fulu_random() {
    run_block_cases("fulu", "random", SpecConfig::reference());
}

#[test]
fn gloas_random() {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    run_block_cases("gloas", "random", cfg);
}

#[test]
fn heze_random() {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    cfg.heze_fork_epoch = 0;
    run_block_cases("heze", "random", cfg);
}

#[test]
fn izar_random() {
    run_block_cases("izar", "random", pq_config());
}
