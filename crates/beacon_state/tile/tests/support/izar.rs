//! Pyspec applies Izar and PQ at the same slot. Use the Orbit fixture's
//! mapped version for PQ and preserve the intermediate version in the
//! test state so the unmodified block signatures and state roots apply.
use std::path::Path;

use silver_beacon_state_data::{EpochWriteView, SpecConfig};

use crate::ef_common::{LoadedState, config_u64, loader_for, pq_config};

pub fn heze_pre(dir: &Path, epoch: u64) -> (SpecConfig, LoadedState) {
    let mut cfg = SpecConfig {
        fulu_fork_epoch: 0,
        gloas_fork_epoch: 0,
        heze_fork_epoch: 0,
        pq_fork_epoch: epoch,
        pq_fork_version: pq_config().pq_fork_version,
        ..SpecConfig::reference()
    };
    cfg.pq.core_size = config_u64(dir, "CORE_SIZE").unwrap_or(cfg.pq.core_size);
    cfg.pq.orbit_size = config_u64(dir, "ORBIT_SIZE").unwrap_or(cfg.pq.orbit_size);
    let mut pre = loader_for("heze")(&dir.join("pre.ssz_snappy"));
    pre.bs.immutable.pq_fork_version = cfg.pq_fork_version;
    pre.bs.immutable.pq_fork_epoch = epoch;
    (cfg, pre)
}

pub fn composed_fork(cfg: &SpecConfig, epoch: &mut EpochWriteView) {
    let fork = &mut epoch.state_mut().fork;
    assert_eq!(fork.previous_version, cfg.heze_fork_version);
    assert_eq!(fork.current_version, cfg.pq_fork_version);
    fork.previous_version = SpecConfig::reference().pq_fork_version;
}
