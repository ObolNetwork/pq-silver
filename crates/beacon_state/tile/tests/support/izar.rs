use std::path::Path;

use silver_beacon_state_data::SpecConfig;

use crate::ef_common::{LoadedState, config_u64, loader_for};

pub fn heze_pre(dir: &Path, epoch: u64) -> (SpecConfig, LoadedState) {
    let mut cfg = SpecConfig {
        fulu_fork_epoch: 0,
        gloas_fork_epoch: 0,
        heze_fork_epoch: 0,
        pq_fork_epoch: epoch,
        ..SpecConfig::reference()
    };
    cfg.pq.core_size = config_u64(dir, "CORE_SIZE").unwrap_or(cfg.pq.core_size);
    cfg.pq.orbit_size = config_u64(dir, "ORBIT_SIZE").unwrap_or(cfg.pq.orbit_size);
    let mut pre = loader_for("heze")(&dir.join("pre.ssz_snappy"));
    pre.bs.immutable.pq_fork_epoch = epoch;
    (cfg, pre)
}
