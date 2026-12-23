#![cfg(feature = "ef_tests")]

mod ef_common;

use ef_common::{iter_test_cases, loader_for, pq_config, preset_tests_dir, snappy_decode};
use silver_beacon_state::stf;
use silver_beacon_state_data::SpecConfig;

/// SSZ Deltas holds two uint64 lists, each with one entry per validator.
fn decode_deltas(ssz: &[u8], n: usize) -> impl Iterator<Item = (u64, u64)> + '_ {
    assert_eq!(ssz.len(), 8 + 16 * n);
    assert_eq!(u32::from_le_bytes(ssz[..4].try_into().unwrap()), 8);
    assert_eq!(u32::from_le_bytes(ssz[4..8].try_into().unwrap()) as usize, 8 + 8 * n);
    let (rewards, penalties) = ssz[8..].as_chunks::<8>().0.split_at(n);
    rewards.iter().zip(penalties).map(|(&r, &p)| (u64::from_le_bytes(r), u64::from_le_bytes(p)))
}

fn run_rewards_handler(handler_name: &str) {
    run_rewards_handler_fork("fulu", handler_name);
}

fn run_rewards_handler_fork(fork: &str, handler_name: &str) {
    let base = preset_tests_dir().join(format!("{fork}/rewards")).join(handler_name);
    let loader = loader_for(fork);
    let cfg = if fork == "izar" { pq_config() } else { SpecConfig::reference() };
    let cases = iter_test_cases(&base);
    let mut failures = 0;
    for (name, dir) in &cases {
        let mut state = loader(&dir.join("pre.ssz_snappy"));
        let sid = state.state_id;
        let (mut view, epochs, _) = state.view();
        let epoch = epochs.view_opt(sid.epoch_idx);
        let deltas = stf::reward_deltas_debug(&cfg, &mut view, &epoch);
        let labels = ["source", "target", "head", "inactivity_penalty"];
        for (label, (rewards, penalties)) in labels.into_iter().zip(deltas) {
            let path = dir.join(format!("{label}_deltas.ssz_snappy"));
            let ssz = snappy_decode(&path);
            for (i, (reward, penalty)) in decode_deltas(&ssz, rewards.len()).enumerate() {
                if rewards[i] != reward || penalties[i] != penalty {
                    eprintln!(
                        "{name}/{label} mismatch at [{i}]: reward {} vs {reward}, penalty {} vs {penalty}",
                        rewards[i], penalties[i]
                    );
                    failures += 1;
                    break;
                }
            }
        }
    }
    eprintln!("{fork}/{handler_name}: {} cases, {failures} mismatched deltas", cases.len());
    assert_eq!(failures, 0, "{fork}/{handler_name}");
}

#[test]
fn fulu_rewards_basic() {
    run_rewards_handler("basic");
}

#[test]
fn fulu_rewards_leak() {
    run_rewards_handler("leak");
}

#[test]
fn fulu_rewards_random() {
    run_rewards_handler("random");
}

#[test]
fn fulu_rewards_inactivity_scores() {
    run_rewards_handler("inactivity_scores");
}

#[test]
fn gloas_rewards_basic() {
    run_rewards_handler_fork("gloas", "basic");
}

#[test]
fn gloas_rewards_leak() {
    run_rewards_handler_fork("gloas", "leak");
}

#[test]
fn gloas_rewards_random() {
    run_rewards_handler_fork("gloas", "random");
}

#[test]
fn gloas_rewards_inactivity_scores() {
    run_rewards_handler_fork("gloas", "inactivity_scores");
}

#[test]
fn heze_rewards_basic() {
    run_rewards_handler_fork("heze", "basic");
}

#[test]
fn heze_rewards_leak() {
    run_rewards_handler_fork("heze", "leak");
}

#[test]
fn heze_rewards_random() {
    run_rewards_handler_fork("heze", "random");
}

#[test]
fn heze_rewards_inactivity_scores() {
    run_rewards_handler_fork("heze", "inactivity_scores");
}

#[test]
fn izar_rewards() {
    for handler_name in ["basic", "leak", "random", "inactivity_scores"] {
        run_rewards_handler_fork("izar", handler_name);
    }
}
