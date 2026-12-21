#![cfg(feature = "ef_tests")]

mod ef_common;
#[path = "support/izar.rs"]
mod izar;

use ef_common::{compare_states, iter_test_cases, loader_for, preset_tests_dir};
use silver_beacon_state::stf;
use silver_beacon_state_data::{EpochWriteView, StateWriterView};

/// EF `fork` vectors: decode the previous fork's `pre`, apply the upgrade, and
/// check the result hashes to `post`.
fn fork_upgrade(
    pre_fork: &str,
    fork: &str,
    upgrade: impl Fn(&mut StateWriterView, &mut EpochWriteView),
) {
    let base = preset_tests_dir().join(fork).join("fork").join("fork");
    let cases = iter_test_cases(&base);
    if cases.is_empty() {
        eprintln!("{fork}_fork: no test cases at {}, skipping", base.display());
        return;
    }

    let mut pass = 0;
    let mut fail = 0;
    for (name, dir) in &cases {
        let pre_path = dir.join("pre.ssz_snappy");
        let post_path = dir.join("post.ssz_snappy");
        if !post_path.exists() {
            continue;
        }

        let mut pre = loader_for(pre_fork)(&pre_path);
        // The upgrade writes the epoch tier, so roll its boundary writer — the
        // production `process_slots`-at-boundary shape.
        let sid = pre.state_id;
        pre.state_id = {
            let (mut view, epoch, _longtail) = pre.view();
            let mut epoch_w = epoch.roll_inheriting(sid.epoch_idx);
            upgrade(&mut view, &mut epoch_w);
            view.commit(Some(epoch_w.commit()), sid.longtail_idx)
        };

        let mut post = loader_for(fork)(&post_path);
        let diffs = compare_states(name, &mut pre, &mut post);
        if diffs.is_empty() {
            pass += 1;
        } else {
            fail += 1;
            for d in &diffs {
                eprintln!("{name}: {d}");
            }
        }
    }
    eprintln!("{fork}_fork: {pass} passed, {fail} failed, {} skipped", cases.len() - pass - fail);
    assert_eq!(fail, 0, "{fork}_fork: {fail} test(s) failed");
}

#[test]
fn gloas_fork() {
    fork_upgrade("fulu", "gloas", |view, epoch| {
        stf::upgrade_to_gloas(view, epoch, &mut stf::DepositSignatures::default())
    });
}

#[test]
fn heze_fork() {
    fork_upgrade("gloas", "heze", stf::upgrade_to_heze);
}

#[test]
fn izar_fork() {
    let base = preset_tests_dir().join("pq/fork/fork");
    let cases = iter_test_cases(&base);
    let mut failures = Vec::new();
    for (name, dir) in &cases {
        let (cfg, mut pre) = izar::heze_pre(dir, 0);
        let mut fork = pre.bs.fork_writer(pre.state_id);
        let mut epoch = fork.epoch.roll_fresh();
        stf::upgrade_to_izar(&cfg, &mut fork.view, &mut epoch);
        izar::composed_fork(&cfg, &mut epoch);
        fork.epoch_idx = Some(epoch.commit());
        pre.state_id = fork.commit();

        let mut post = loader_for("pq")(&dir.join("post.ssz_snappy"));
        let diffs = compare_states(name, &mut pre, &mut post);
        if !diffs.is_empty() {
            eprintln!("{name}: {}", diffs.join("\n"));
            failures.push(name);
        }
    }
    eprintln!("Izar fork: {} cases, {} failed", cases.len(), failures.len());
    assert!(failures.is_empty(), "failed Izar upgrades: {failures:?}");
}

/// Supply raw SSZ from /eth/v2/debug/beacon/states at the last Heze slot,
/// the devnet config directory, and Prysm's root after advancing one empty
/// slot.
#[test]
#[ignore = "requires a matching Prysm Heze checkpoint and Izar root"]
fn prysm_izar_root() {
    use silver_beacon_state_data::{BeaconState, SLOTS_PER_EPOCH};
    let dir = std::env::var_os("PRYSM_DEVNET").unwrap();
    let cfg = silver_config::Network::Devnet(dir.into()).spec().unwrap();
    let bytes = std::fs::read(std::env::var_os("PRYSM_HEZE_STATE").unwrap()).unwrap();
    let expected = ef_common::parse_root(&std::env::var("PRYSM_IZAR_ROOT").unwrap());
    let mut state = BeaconState::decompose_heze(&bytes, &cfg, None).unwrap();
    let mut fork = state.fresh_fork_writer();
    let slot = cfg.pq_fork_epoch * SLOTS_PER_EPOCH;
    assert_eq!(fork.view.slot.state().slot + 1, slot);
    assert_eq!(fork.epoch_view().fork().current_version, cfg.heze_fork_version);
    stf::process_slots(&cfg, &mut fork, slot, &mut stf::StfScratch::new(0));
    assert_eq!(silver_beacon_state::ssz_hash::hash_tree_root_state(&fork.read()), expected);
}
