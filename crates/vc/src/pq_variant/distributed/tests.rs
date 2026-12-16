use std::{fs, path::Path, sync::Arc};

use serde_json::{Value, json};
use silver_common::vc_spine::{DvSelection, MAX_DV_QUORUMS};
use tlxmss::steps::{Combiner, Mode, Signer};

use super::*;
use crate::{
    beacon_link::{BeaconRequests, RequestId},
    pq_variant::AttesterDuty,
};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dv");
const PASSWORD: &str = "silver-dv-test";
const OPERATOR: usize = 1;
/// Operators 0, 1 and 2.
const QUORUM: u16 = 0b0111;

/// charon's ceremony output for `OPERATOR`, as `--dv-keys` reads it.
fn ceremony_output(dir: &Path) -> PathBuf {
    let validator = dir.join("pq/validator_0");
    fs::create_dir_all(&validator).unwrap();
    let keystore = format!("{FIXTURES}/keystore-{OPERATOR}.json");
    fs::copy(&keystore, validator.join(KEYSTORE_FILE)).unwrap();
    fs::copy(format!("{FIXTURES}/cache.ssz"), validator.join(CACHE_FILE)).unwrap();
    fs::write(validator.join(PASSWORD_FILE), format!("{PASSWORD}\n")).unwrap();
    let ks: Value = serde_json::from_str(&fs::read_to_string(keystore).unwrap()).unwrap();
    let lock = json!({"distributed_validators": [{
        "scheme": ks["scheme"], "t": 3, "n": 4, "xmss_pubkey": ks["pubkey"],
        "leaves": ks["leaves"], "layout": "orbit-v0", "role": "orbit", "anchor_epoch": 0,
        "cache_sha256": ks["cache"]["sha256"], "cache_root": ks["cache"]["hash_tree_root"],
    }]});
    fs::write(dir.join("pq").join(LOCK_FILE), lock.to_string()).unwrap();
    dir.join("pq")
}

fn config(dir: &Path, init_leaf_records: bool) -> DvConfig {
    DvConfig {
        dir: ceremony_output(dir),
        proof_only: false,
        records_dir: dir.join("data/dv"),
        init_leaf_records,
        attester_rounds: 3,
    }
}

fn other(dir: &Path, operator: usize) -> Signer {
    let keystore = PathBuf::from(format!("{FIXTURES}/keystore-{operator}.json"));
    let records = dir.join(format!("other-{operator}"));
    let cache = PathBuf::from(format!("{FIXTURES}/cache.ssz"));
    Signer::open(&keystore, PASSWORD, &cache, &records, Mode::Provision).unwrap()
}

#[test]
fn records_are_provisioned_once_then_resumed() {
    let dir = tempfile::tempdir().unwrap();
    let refused = DvKeys::load(&config(dir.path(), false)).err().unwrap().to_string();
    assert!(refused.contains("--init-leaf-records"), "{refused}");
    drop(DvKeys::load(&config(dir.path(), true)).unwrap());
    assert!(DvKeys::load(&config(dir.path(), false)).is_ok(), "a restart resumes");
}

#[test]
fn a_lock_of_another_layout_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), true);
    let lock = config.dir.join(LOCK_FILE);
    let gasper = fs::read_to_string(&lock).unwrap().replace("orbit-v0", "gasper-v0");
    fs::write(&lock, gasper).unwrap();
    assert!(DvKeys::load(&config).err().unwrap().to_string().contains("orbit-v0"));
}

#[test]
fn a_lock_key_with_an_origin_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), true);
    let lock = config.dir.join(LOCK_FILE);
    let dealer = fs::read_to_string(&lock)
        .unwrap()
        .replace(r#""orbit-v0""#, r#""orbit-v0","origin":"dealer""#);
    fs::write(&lock, dealer).unwrap();
    assert!(DvKeys::load(&config).err().unwrap().to_string().contains("origin"));
}

fn duty(slot: u64) -> AttesterDuty {
    AttesterDuty {
        key: 0,
        validator_index: 7,
        committee_index: 0,
        committee_length: 1,
        committees_at_slot: 1,
        slot,
    }
}

/// One `post_due` at `slot` of epoch 1, with a duty at slot 36, and `next`
/// in epoch 2: the requests it queued.
fn post(round1: &mut Round1Posts, slot: u64, next: AttesterDuty) -> Vec<(RequestId, Vec<Value>)> {
    let pubkey = round1.keys().keys[0].pubkey;
    let mut requests = BeaconRequests::default();
    round1.post_due(slot, [(1, &[duty(36)]), (2, &[next])], |_| pubkey, &mut requests);
    let mut sent = Vec::new();
    requests.drain(|id, _, path, body| {
        assert_eq!(path, wire::SELECTIONS_PATH);
        sent.push((id, serde_json::from_slice(body).unwrap()));
    });
    sent
}

#[test]
fn shares_post_once_per_key_and_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let keys = Arc::new(DvKeys::load(&config(dir.path(), true)).unwrap());
    let mut round1 = Round1Posts::new(keys);
    let next = duty(70);

    // A start in slot 33 posts the rest of epoch 1, not yet epoch 2.
    let sent = post(&mut round1, 33, next);
    let [(id, entries)] = sent.as_slice() else { panic!("one request: {sent:?}") };
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["slot"], "36");
    assert_eq!(entries[0]["leaf_index"], ((1 << 24) + 1).to_string());
    assert_eq!(entries[0]["randomness_shares"].as_array().unwrap().len(), 4);
    round1.on_reply(*id, br#"{"data":[]}"#);
    assert!(post(&mut round1, 34, next).is_empty(), "posted once");
    assert!(post(&mut round1, 51, next).is_empty(), "epoch 2 waits for slot 52");

    let sent = post(&mut round1, 52, next);
    assert_eq!(sent[0].1[0]["slot"], "70");
    round1.on_failed(sent[0].0, 52);
    assert!(post(&mut round1, 52, next).is_empty(), "retried from the next slot");
    let sent = post(&mut round1, 53, next);
    assert_eq!(sent.len(), 1, "posted again after a failure");
    round1.on_reply(sent[0].0, br#"{"data":[]}"#);

    assert!(post(&mut round1, 54, duty(71)).is_empty(), "the leaf stays bound to slot 70");
}

#[test]
fn round_two_refuses_a_bad_selection_and_a_second_root() {
    let dir = tempfile::tempdir().unwrap();
    let keys = DvKeys::load(&config(dir.path(), true)).unwrap();
    let key = &keys.keys[0];
    let (slot, epoch) = (36, 1);
    let leaf = key.attestation_leaf(epoch).unwrap();
    let others = [other(dir.path(), 0), other(dir.path(), 2)];
    let combiner = Combiner::open(
        Path::new(&format!("{FIXTURES}/keystore-0.json")),
        Path::new(&format!("{FIXTURES}/cache.ssz")),
    )
    .unwrap();

    let entry = key.attestation_shares(7, slot, 3).unwrap();
    let context = round1_context(&key.pubkey, DUTY_ATTESTATION, slot, 0);
    let ours = entry.rounds[0][..N].try_into().unwrap();
    let theirs = others
        .each_ref()
        .map(|signer| signer.round1_share(leaf, &members(QUORUM), &context).unwrap());
    let rho =
        combiner.combine_round1(leaf, &members(QUORUM), &[theirs[0], ours, theirs[1]]).unwrap();

    let header = |leaf: u32, rho: Option<[u8; N]>| wire::Selection {
        validator_index: 7,
        leaf,
        rho,
        quorums: vec![13, QUORUM, 11, 14],
    };
    assert!(key.attestation_selection(epoch, Some(&header(leaf + 1, Some(rho)))).is_err());
    assert!(key.attestation_selection(epoch, Some(&header(leaf, None))).is_err());
    assert!(key.attestation_selection(epoch, None).is_err());
    let selection = key.attestation_selection(epoch, Some(&header(leaf, Some(rho)))).unwrap();
    assert_eq!(selection.quorums(), [QUORUM, 11, 14], "13 lacks operator 1");

    let mut wrong = selection;
    wrong.rho[0] ^= 1;
    assert!(key.attestation_partials(slot, &[0xa1; 32], &wrong).is_err(), "rho off the commitment");

    let partials = key.attestation_partials(slot, &[0xa1; 32], &selection).unwrap();
    assert_eq!(partials.len(), 2);
    assert_eq!(key.attestation_partials(slot, &[0xa1; 32], &selection).unwrap(), partials);
    let second = key.attestation_partials(slot, &[0xa2; 32], &selection).err().unwrap();
    assert!(second.contains("refused"), "{second}");

    let mut foreign = selection;
    foreign.quorums = [13; MAX_DV_QUORUMS];
    assert!(key.attestation_partials(slot, &[0xa1; 32], &foreign).is_err());
    let _: DvSelection = foreign;
}
