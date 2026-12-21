#![cfg(feature = "ef_tests")]

use std::{fs, path::Path};

mod ef_common;
#[path = "support/izar.rs"]
mod izar;

use ef_common::{compare_states, iter_test_cases, loader_for, preset_tests_dir, snappy_decode};
use silver_beacon_state_data::SpecConfig;

#[derive(serde::Deserialize)]
struct TransitionMeta {
    fork_epoch: u64,
    blocks_count: usize,
    bls_setting: Option<u8>,
}

fn parse_meta(dir: &Path) -> TransitionMeta {
    serde_yml::from_slice(&fs::read(dir.join("meta.yaml")).expect("meta.yaml"))
        .expect("transition metadata")
}

/// `transition` vectors: a `pre` state of the previous fork, a run of blocks
/// that crosses `fork_epoch` (the live `process_slots` upgrade fires), and a
/// `post` of `fork`.
fn transition_fork(pre_fork: &str, fork: &str, schedule: impl Fn(&mut SpecConfig, u64)) {
    let base = preset_tests_dir().join(fork).join("transition/core");
    let cases = iter_test_cases(&base);
    if cases.is_empty() {
        eprintln!("{fork}_transition: no test cases, skipping");
        return;
    }

    let mut pass = 0;
    let mut fail = 0;
    for (name, dir) in &cases {
        let post_path = dir.join("post.ssz_snappy");
        if !post_path.exists() {
            continue;
        }
        let TransitionMeta { fork_epoch, blocks_count, .. } = parse_meta(dir);
        let mut cfg = SpecConfig::reference();
        schedule(&mut cfg, fork_epoch);

        let mut pre = loader_for(pre_fork)(&dir.join("pre.ssz_snappy"));
        let mut rejected = false;
        for i in 0..blocks_count {
            let block = snappy_decode(&dir.join(format!("blocks_{i}.ssz_snappy")));
            if let Err(reason) = pre.apply_block(&cfg, &block) {
                eprintln!("{name}: block {i}/{blocks_count}: {reason}");
                rejected = true;
                break;
            }
        }
        if rejected {
            fail += 1;
            continue;
        }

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
    eprintln!(
        "{fork}_transition: {pass} passed, {fail} failed, {} skipped",
        cases.len() - pass - fail
    );
    assert_eq!(fail, 0, "{fork}_transition: {fail} test(s) failed");
}

#[test]
fn gloas_transition() {
    transition_fork("fulu", "gloas", |cfg, epoch| cfg.gloas_fork_epoch = epoch);
}

#[test]
fn heze_transition() {
    transition_fork("gloas", "heze", |cfg, epoch| {
        cfg.gloas_fork_epoch = 0;
        cfg.heze_fork_epoch = epoch;
    });
}

#[test]
fn izar_transition() {
    use silver_beacon_state::{
        Error,
        error::{AttestationError, ParentExecutionPayloadError},
        stf,
    };
    use silver_beacon_state_data::{BodyOffsets, SLOTS_PER_EPOCH};
    use silver_common::SignedBlockLayout;

    let base = preset_tests_dir().join("pq/transition/core");
    let cases = iter_test_cases(&base);
    let mut failures = Vec::new();
    for (name, dir) in &cases {
        let TransitionMeta { fork_epoch, blocks_count: count, bls_setting } = parse_meta(dir);
        let start = fork_epoch * SLOTS_PER_EPOCH;
        let (cfg, mut pre) = izar::heze_pre(dir, fork_epoch);
        let unsigned = bls_setting == Some(2);
        let post = dir.join("post.ssz_snappy");
        let mut rejection = None;
        for i in 0..count {
            let block = snappy_decode(&dir.join(format!("blocks_{i}.ssz_snappy")));
            let layout = SignedBlockLayout::of(&cfg, &block).expect("transition block layout");
            if pre.slot() < start && layout.slot(&block) >= start {
                // Resolve the composed version before hashing even a skipped fork slot.
                let mut writer = pre.bs.fork_writer(pre.state_id);
                stf::process_slots(&cfg, &mut writer, start, &mut stf::StfScratch::new(0));
                let mut epoch = writer.epoch.roll_inheriting(writer.epoch_idx);
                izar::composed_fork(&cfg, &mut epoch);
                writer.epoch_idx = Some(epoch.commit());
                pre.state_id = writer.commit();
            }
            let result = if unsigned {
                let body = BodyOffsets::validated(layout.body(&block), layout.body_fork()).unwrap();
                ef_common::apply_preverified_block(&cfg, &mut pre, layout, &block, body)
            } else {
                pre.apply_block(&cfg, &block)
            };
            if let Err(reason) = result {
                rejection = Some((i, reason));
                break;
            }
        }
        if let Some((i, reason)) = rejection {
            eprintln!("{name}: block {i}/{count}: {reason}");
            let expected = match name.as_str() {
                "pyspec_tests/transition_full_last_pre_fork_payload_with_voluntary_exit" => {
                    matches!(
                        reason,
                        Error::InvalidParentExecutionPayload(
                            ParentExecutionPayloadError::Malformed
                        )
                    )
                }
                "pyspec_tests/transition_invalid_attestation_targeting_epoch_before_upgrade" => {
                    matches!(reason, Error::InvalidAttestation(AttestationError::EmptyShuffling))
                }
                _ => false,
            };
            if post.exists() || i + 1 != count || !expected {
                failures.push(name);
            }
        } else if !post.exists() {
            eprintln!("{name}: invalid final block accepted");
            failures.push(name);
        } else {
            let mut expected = loader_for("pq")(&post);
            let diffs = compare_states(name, &mut pre, &mut expected);
            if !diffs.is_empty() {
                eprintln!("{name}: {}", diffs.join("\n"));
                failures.push(name);
            }
        }
    }
    eprintln!("Izar transition: {} cases, {} failed", cases.len(), failures.len());
    assert!(failures.is_empty(), "failed Izar transitions: {failures:?}");
}
