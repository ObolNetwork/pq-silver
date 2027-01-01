use std::{fs, path::Path, sync::Arc};

use serde_json::{Value, json};
use silver_common::vc_spine::{DvSelection, MAX_DV_QUORUMS};
use tlxmss::{
    keystore::Origin,
    steps::{Combiner, Mode, Signer},
};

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

/// The VC tree charon publishes for `OPERATOR`, as `--keystores-dir` reads
/// it with `--distributed`: `keystore-<i>.json` and its password in
/// `keystore-<i>.txt`, no public cache.
fn ceremony_output(dir: &Path) -> PathBuf {
    let keys = dir.join("validator_keys");
    fs::create_dir_all(&keys).unwrap();
    let keystore = format!("{FIXTURES}/keystore-{OPERATOR}.json");
    fs::copy(&keystore, keys.join("keystore-0.json")).unwrap();
    fs::write(keys.join("keystore-0.txt"), format!("{PASSWORD}\n")).unwrap();
    keys
}

/// Rewrites the keystore of the ceremony output with `edit`.
fn edit_keystore(config: &DvConfig, edit: impl FnOnce(&mut Value)) {
    let path = config.dir.join("keystore-0.json");
    let mut keystore: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    edit(&mut keystore);
    fs::write(&path, keystore.to_string()).unwrap();
}

fn config(dir: &Path, init_leaf_records: bool) -> DvConfig {
    DvConfig {
        dir: ceremony_output(dir),
        anchor_epoch: 0,
        records_dir: dir.join("data/dv"),
        init_leaf_records,
        attester_rounds: 3,
        chain_id: 1,
        remote: None,
    }
}

fn other(dir: &Path, operator: usize) -> Signer {
    let keystore = PathBuf::from(format!("{FIXTURES}/keystore-{operator}.json"));
    let records = dir.join(format!("other-{operator}"));
    let cache = PathBuf::from(format!("{FIXTURES}/cache.ssz"));
    Signer::open_expecting(&keystore, PASSWORD, &cache, &records, Origin::Dealer, Mode::Provision)
        .unwrap()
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
fn a_keystore_of_another_layout_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), true);
    edit_keystore(&config, |keystore| keystore["layout"] = json!("gasper-v0"));
    assert!(DvKeys::load(&config).err().unwrap().to_string().contains("orbit-v0"));
}

#[test]
fn a_keystore_of_another_chain_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(dir.path(), true);
    config.chain_id = 17000;
    let error = DvKeys::load(&config).err().unwrap().to_string();
    assert!(error.contains("chain_id 1"), "{error}");
}

#[test]
fn a_whole_key_keystore_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), true);
    edit_keystore(&config, |keystore| keystore["scheme"] = json!("leanxmss"));
    let error = DvKeys::load(&config).err().unwrap().to_string();
    assert!(error.contains("--distributed loads only threshold"), "{error}");
}

#[test]
fn validator_directories_load_too() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(dir.path(), true);
    let validator = dir.path().join("pq/validator_0");
    fs::create_dir_all(&validator).unwrap();
    fs::rename(config.dir.join("keystore-0.json"), validator.join(KEYSTORE_FILE)).unwrap();
    fs::rename(config.dir.join("keystore-0.txt"), validator.join(PASSWORD_FILE)).unwrap();
    config.dir = dir.path().join("pq");
    assert_eq!(DvKeys::load(&config).unwrap().shard(0, 1).count(), 1);
}

#[test]
fn a_keystore_with_an_origin_loads() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), true);
    edit_keystore(&config, |keystore| keystore["origin"] = json!("dealer"));
    assert!(DvKeys::load(&config).is_ok());
}

#[test]
fn a_keystore_without_its_cache_root_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), true);
    edit_keystore(&config, |keystore| {
        keystore["cache"].as_object_mut().unwrap().remove("hash_tree_root");
    });
    let refused = DvKeys::load(&config).err().unwrap().to_string();
    assert!(refused.contains("hash_tree_root"), "{refused}");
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

/// A selections reply carrying the commitment proof of `leaf`.
fn proof_reply(validator_index: u64, leaf: u32) -> Vec<u8> {
    let combiner = Combiner::open_expecting(
        Path::new(&format!("{FIXTURES}/keystore-0.json")),
        Path::new(&format!("{FIXTURES}/cache.ssz")),
        Origin::Dealer,
    )
    .unwrap();
    let proof = combiner.commitment_proof(leaf).unwrap();
    let hex0x = |bytes: &[u8]| format!("0x{}", hex::encode(bytes));
    json!({"data": [{
        "validator_index": validator_index.to_string(),
        "leaf_index": leaf.to_string(),
        "commitment": hex0x(&proof[..N]),
        "proof": {
            "rows_root": hex0x(&proof[N..N + 32]),
            "branch": proof[N + 32..].chunks(32).map(hex0x).collect::<Vec<_>>(),
        },
    }]})
    .to_string()
    .into_bytes()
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
    assert_eq!(entries[0]["randomness_shares"].as_array().unwrap().len(), 3, "rounds 1 to 3");
    round1.on_reply(*id, &proof_reply(7, (1 << 24) + 1));
    assert!(post(&mut round1, 34, next).is_empty(), "posted once");
    assert!(post(&mut round1, 51, next).is_empty(), "epoch 2 waits for slot 52");

    let sent = post(&mut round1, 52, next);
    assert_eq!(sent[0].1[0]["slot"], "70");
    round1.on_failed(sent[0].0, 52);
    assert!(post(&mut round1, 52, next).is_empty(), "retried from the next slot");
    let sent = post(&mut round1, 53, next);
    assert_eq!(sent.len(), 1, "posted again after a failure");
    round1.on_reply(sent[0].0, &proof_reply(7, (1 << 24) + 2));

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
    let combiner = Combiner::open_expecting(
        Path::new(&format!("{FIXTURES}/keystore-0.json")),
        Path::new(&format!("{FIXTURES}/cache.ssz")),
        Origin::Dealer,
    )
    .unwrap();

    let entry = key.attestation_shares(7, slot, 3).unwrap().unwrap();
    let context = round1_context(&key.pubkey, DUTY_ATTESTATION, slot, 1);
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
    assert_eq!(key.attestation_selection(epoch, Some(&header(leaf, None))), Ok(None));
    assert!(key.attestation_selection(epoch, None).is_err());
    let selection =
        key.attestation_selection(epoch, Some(&header(leaf, Some(rho)))).unwrap().unwrap();
    assert_eq!(selection.quorums(), [QUORUM, 11, 14], "13 lacks operator 1");
    let before = key.attestation_partials(slot, 0, &[0xa1; 32], &selection).unwrap_err();
    assert!(before.contains("no verified commitment"), "nothing before its proof: {before}");
    key.add_proof(leaf, &combiner.commitment_proof(leaf).unwrap()).unwrap();

    let mut wrong = selection;
    wrong.rho[0] ^= 1;
    assert!(
        key.attestation_partials(slot, 0, &[0xa1; 32], &wrong).is_err(),
        "rho off the commitment"
    );

    let partials = key.attestation_partials(slot, 0, &[0xa1; 32], &selection).unwrap();
    assert_eq!(partials.len(), 2);
    assert_eq!(key.attestation_partials(slot, 0, &[0xa1; 32], &selection).unwrap(), partials);
    let second = key.attestation_partials(slot, 0, &[0xa2; 32], &selection).err().unwrap();
    assert!(second.contains("double vote"), "{second}");

    let mut foreign = selection;
    foreign.quorums = [13; MAX_DV_QUORUMS];
    assert!(key.attestation_partials(slot, 0, &[0xa1; 32], &foreign).is_err());
    let _: DvSelection = foreign;
}

/// Operators 0 and 2, who form ρ in `QUORUM` with the key under test.
struct Peers {
    others: [Signer; 2],
    combiner: Combiner,
}

impl Peers {
    fn new(dir: &Path) -> Self {
        let combiner = Combiner::open_expecting(
            Path::new(&format!("{FIXTURES}/keystore-0.json")),
            Path::new(&format!("{FIXTURES}/cache.ssz")),
            Origin::Dealer,
        )
        .unwrap();
        Self { others: [other(dir, 0), other(dir, 2)], combiner }
    }

    /// Takes the key's round-1 share past its vote record, as a share
    /// posted before a later vote would have been, and gives it the leaf's
    /// proof.
    fn selection(&self, key: &DvKey, slot: u64) -> DvSelection {
        let leaf = key.attestation_leaf(slot / SLOTS_PER_EPOCH).unwrap();
        let context = round1_context(&key.pubkey, DUTY_ATTESTATION, slot, 1);
        let share =
            |signer: &Signer| signer.round1_share(leaf, &members(QUORUM), &context).unwrap();
        let Share::Local { signer, .. } = &key.share else { panic!("a local share") };
        let shares = [share(&self.others[0]), share(signer), share(&self.others[1])];
        key.add_proof(leaf, &self.combiner.commitment_proof(leaf).unwrap()).unwrap();
        let rho = self.combiner.combine_round1(leaf, &members(QUORUM), &shares).unwrap();
        let mut quorums = [0; MAX_DV_QUORUMS];
        quorums[0] = QUORUM;
        DvSelection { leaf, rho, quorums, quorum_count: 1 }
    }

    fn sign(&self, key: &DvKey, source: u64, target: u64, root: u8) -> Result<(), String> {
        let slot = target * SLOTS_PER_EPOCH + 4;
        let selection = self.selection(key, slot);
        key.attestation_partials(slot, source, &[root; 32], &selection).map(drop)
    }
}

#[test]
fn round_two_refuses_double_surrounding_and_surrounded_votes() {
    let dir = tempfile::tempdir().unwrap();
    let peers = Peers::new(dir.path());
    let keys = DvKeys::load(&config(dir.path(), true)).unwrap();
    let key = &keys.keys[0];

    peers.sign(key, 2, 3, 0xa1).unwrap();
    peers.sign(key, 2, 3, 0xa1).expect("the same vote again");
    let double = peers.sign(key, 2, 3, 0xa2).unwrap_err();
    assert!(double.contains("double vote"), "{double}");
    let surrounding = peers.sign(key, 1, 4, 0xa3).unwrap_err();
    assert!(surrounding.contains("surrounding vote"), "{surrounding}");

    peers.sign(key, 3, 6, 0xa4).unwrap();
    let surrounded = peers.sign(key, 4, 5, 0xa5).unwrap_err();
    assert!(surrounded.contains("surrounded"), "{surrounded}");
    let round1 = key.attestation_shares(7, 5 * SLOTS_PER_EPOCH + 4, 3).err().unwrap();
    assert!(round1.contains("surrounded"), "no round-1 share either: {round1}");
    key.attestation_shares(7, 6 * SLOTS_PER_EPOCH + 4, 3).expect("the signed target is harmless");

    drop(keys);
    let keys = DvKeys::load(&config(dir.path(), false)).unwrap();
    let key = &keys.keys[0];
    assert!(peers.sign(key, 4, 5, 0xa5).unwrap_err().contains("surrounded"), "after a restart");
    assert!(peers.sign(key, 2, 7, 0xa6).unwrap_err().contains("surrounding"), "after a restart");
    peers.sign(key, 6, 7, 0xa7).unwrap();
}

#[test]
fn a_start_without_a_vote_record_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path(), true);
    drop(DvKeys::load(&config).unwrap());
    let pubkey = fs::read_to_string(format!("{FIXTURES}/pubkey.hex")).unwrap();
    fs::remove_file(config.records_dir.join(format!("0x{}.votes", pubkey.trim()))).unwrap();
    let refused = DvKeys::load(&config).err().unwrap();
    assert!(refused.to_string().contains("no vote record"), "not re-made on resume: {refused}");
}

/// The entries `round1` replays at `slot`, for no new duties.
fn refetched(round1: &mut Round1Posts, slot: u64) -> Vec<(RequestId, Vec<Value>)> {
    let pubkey = round1.keys().keys[0].pubkey;
    let mut requests = BeaconRequests::default();
    round1.post_due(slot, [(1, &[]), (2, &[])], |_| pubkey, &mut requests);
    let mut sent = Vec::new();
    requests.drain(|id, _, _, body| sent.push((id, serde_json::from_slice(body).unwrap())));
    sent
}

#[test]
fn a_missing_proof_is_refetched_twice_until_the_duty() {
    let dir = tempfile::tempdir().unwrap();
    let keys = Arc::new(DvKeys::load(&config(dir.path(), true)).unwrap());
    let mut round1 = Round1Posts::new(Arc::clone(&keys));
    let no_proof = br#"{"data":[]}"#;

    let batch = post(&mut round1, 33, duty(70));
    assert!(refetched(&mut round1, 33).is_empty(), "the batch is unanswered");
    round1.on_reply(batch[0].0, no_proof);
    assert!(refetched(&mut round1, 33).is_empty(), "from the next slot");
    for slot in [34, 35] {
        let sent = refetched(&mut round1, slot);
        let [(id, entries)] = sent.as_slice() else { panic!("one refetch: {sent:?}") };
        assert_eq!(entries[0]["slot"], "36");
        assert_eq!(entries[0], batch[0].1[0], "a refetch replays the identical entry");
        round1.on_reply(*id, no_proof);
    }
    assert!(refetched(&mut round1, 36).is_empty(), "two refetches at most");

    let mut round1 = Round1Posts::new(keys);
    let batch = post(&mut round1, 33, duty(70));
    round1.on_reply(batch[0].0, &proof_reply(7, (1 << 24) + 1));
    assert!(refetched(&mut round1, 34).is_empty(), "the proof is held");
}

#[test]
fn no_proof_is_refetched_after_the_duty_slot() {
    let dir = tempfile::tempdir().unwrap();
    let keys = DvKeys::load(&config(dir.path(), true)).unwrap();
    let pubkey = keys.keys[0].pubkey;
    let mut round1 = Round1Posts::new(Arc::new(keys));
    let mut requests = BeaconRequests::default();
    round1.post_due(33, [(1, &[duty(34)]), (2, &[])], |_| pubkey, &mut requests);
    let mut ids = Vec::new();
    requests.drain(|id, _, _, _| ids.push(id));
    round1.on_reply(ids[0], br#"{"data":[]}"#);

    let sent = refetched(&mut round1, 34);
    assert_eq!(sent.len(), 1, "in the duty's slot");
    round1.on_reply(sent[0].0, br#"{"data":[]}"#);
    assert!(refetched(&mut round1, 35).is_empty(), "past the duty's slot");
}

#[test]
fn a_reopened_middleware_gets_the_identical_entries_again() {
    let dir = tempfile::tempdir().unwrap();
    let keys = Arc::new(DvKeys::load(&config(dir.path(), true)).unwrap());
    let mut round1 = Round1Posts::new(keys);

    // Slot 52 posts epoch 1's duty (slot 36 is past, so only epoch 2's at 70).
    let batch = post(&mut round1, 33, duty(70));
    round1.on_reply(batch[0].0, &proof_reply(7, (1 << 24) + 1));
    let next = post(&mut round1, 52, duty(70));
    round1.on_reply(next[0].0, &proof_reply(7, (1 << 24) + 2));
    assert!(refetched(&mut round1, 53).is_empty(), "nothing due");

    // The middleware restarts: its event stream reopens. The next slot replays
    // every duty still ahead, identical, at the slot its leaf is bound to.
    round1.repost();
    let sent = refetched(&mut round1, 53);
    let [(_, entries)] = sent.as_slice() else { panic!("one replay: {sent:?}") };
    assert_eq!(entries.len(), 1, "slot 36 is past: only the duty at 70");
    assert_eq!(entries[0], next[0].1[0], "the identical entry");
    assert!(refetched(&mut round1, 54).is_empty(), "once per reopen");

    // A reorg moving the duty after the reopen still finds the leaf bound.
    round1.repost();
    assert!(
        post(&mut round1, 55, duty(71)).iter().all(|(_, e)| e.iter().all(|e| e["slot"] == "70"))
    );
}
