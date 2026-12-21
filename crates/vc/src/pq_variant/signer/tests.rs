use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    os::unix::fs::{FileExt, PermissionsExt},
    path::Path,
    thread,
};

use lean_xmss::LeanXmssExpandedSecretKey;
use silver_beacon_state_data::xmss::SignatureCheck;
use silver_common::{
    ssz_view::{VRF_PROOF_SIZE, XMSSSignature},
    vc_spine::ServedAggregate,
};

use super::*;
use crate::keys::{Shard, load_keys};

const ACCOUNT: usize = 3;
const FIRST: u32 = 1022;
const LAST: u32 = 1025;
const SLOT: u64 = 1023;

fn key(seed: u8) -> ValidatorKey {
    ValidatorKey {
        privkey: Box::new([seed; 32]),
        vrf_seed: Box::new([seed + 1; 32]),
        pubkey: None,
        source: "validator.json".into(),
    }
}

type Registered = (XMSSPubkey, VRFNode);

/// Two generated accounts after a sparse prefix. The registry order is
/// deliberately different from the account order.
fn files(dir: &Path) -> (SignerConfig, [Registered; 2]) {
    files_at(dir, ACCOUNT)
}

fn files_at(dir: &Path, first_account: usize) -> (SignerConfig, [Registered; 2]) {
    let mut bin = Vec::new();
    let mut xmss = Vec::new();
    let mut vrf = Vec::new();
    let registry = [7, 9].map(|seed| {
        let validator = key(seed);
        let sk = LeanXmssExpandedSecretKey::pruned(&validator.privkey, FIRST..=LAST).unwrap();
        let pubkey = sk.public_key().to_bytes();
        let tree = lean_vrf::VrfKey::pruned(*validator.vrf_seed, 1023..=1037).unwrap();
        let root = tree.root();
        bin.extend([pubkey, root].concat());
        xmss.extend(sk.cache_to_bytes());
        vrf.extend(root);
        vrf.extend(tree.cache_to_bytes());
        (pubkey, root)
    });
    let params = r#"{"leanvm":"0.25","xmss_leaves":"1022:1025","vrf_slots":"1023:1037"}"#;
    fs::write(dir.join("keys.json"), params).unwrap();
    for (name, contents) in [("keys.bin", bin), ("keys.xmss", xmss), ("keys.vrf", vrf)] {
        let file = fs::File::create(dir.join(name)).unwrap();
        let size = contents.len() / 2;
        file.write_all_at(&contents, (size * first_account) as u64).unwrap();
    }
    let config = SignerConfig {
        data_dir: dir.join("signer"),
        xmss_cache_url: Some(dir.join("keys.xmss").display().to_string()),
        init_leaf_records: true,
        ..SignerConfig::default()
    };
    (config, [registry[1], registry[0]])
}

fn request(pubkey: XMSSPubkey, byte: u8) -> SignRequest {
    SignRequest {
        slot: SLOT,
        purpose: SignPurpose::Attestation {
            validator_index: 7,
            committee_index: 3,
            source_epoch: 0,
        },
        pubkey,
        work: KeyWork::Sign { signing_root: [byte; 32] },
    }
}

fn reveal(pubkey: XMSSPubkey, slot: u64) -> SignRequest {
    SignRequest {
        slot,
        purpose: SignPurpose::Randao { validator_index: 7 },
        pubkey,
        work: KeyWork::VrfProof,
    }
}

fn answer(signer: &mut Signer, request: SignRequest) -> SignAnswer {
    assert_eq!(signer.submit(&request), Submitted::Queued);
    let mut result = None;
    assert!(signer.work(|signed, answer| {
        assert_eq!(signed, &request);
        result = Some(answer);
    }));
    result.unwrap()
}

fn signature(signer: &mut Signer, request: SignRequest, leaf: u32) -> XMSSSignature {
    let KeyWork::Sign { signing_root } = request.work else { unreachable!() };
    let SignAnswer::Signature(sig) = answer(signer, request) else { panic!("signature refused") };
    assert_eq!(sig[..4], leaf.to_be_bytes());
    assert_eq!(sig.len(), 2264);
    let mut padded = [0u8; 40];
    padded[..32].copy_from_slice(&signing_root);
    assert!(silver_crypto_simd::xmss::verify(&request.pubkey, leaf.into(), &padded, &sig));
    let check = SignatureCheck { public_key: &request.pubkey, signing_root, signature: &sig };
    assert!(check.verify());
    let mut bad = sig;
    bad[100] ^= 1;
    assert!(!SignatureCheck { signature: &bad, ..check }.verify());
    sig
}

/// Three equal participants expect about 8192 / 32 / 3 votes per slot.
/// Use a complete 1024-leaf subtree for each key so signing does the same
/// path reconstruction as a full tree. Include counter syncs in the timing.
#[test]
#[ignore = "local Orbit signer throughput check"]
fn orbit_slot_signing_time() {
    let dir = tempfile::tempdir().unwrap();
    let mut shards: [Vec<SigningKey>; 4] = Default::default();
    for i in 0..86u8 {
        let seed = [i; 32];
        let xmss = LeanXmssExpandedSecretKey::pruned(&seed, 0..=1023).unwrap();
        let pubkey = xmss.public_key().to_bytes();
        let vrf = lean_vrf::VrfKey::pruned([i + 1; 32], 0..=1023).unwrap();
        let loaded = LoadedKey { pubkey, xmss, vrf };
        let path = dir.path().join(format!("{i}.leaves"));
        let guard = LeafGuard::open(&path, pubkey, 0..=1023, &[], true).unwrap();
        shards[usize::from(i) % 4].push(SigningKey { loaded, guard });
    }
    let mut signers = shards.map(|mut keys| {
        keys.sort_unstable_by_key(|key| key.loaded.pubkey);
        Signer { keys: keys.into(), signs: VecDeque::new(), times: SigningTimes::default() }
    });
    for round in 0..3u8 {
        let start = Instant::now();
        let results = thread::scope(|scope| {
            let workers = signers.each_mut().map(|signer| {
                scope.spawn(move || {
                    let mut signatures = Vec::new();
                    for i in 0..signer.keys.len() {
                        let mut vote = request(signer.keys[i].loaded.pubkey, round);
                        vote.slot = u64::from(round) * silver_common::SLOTS_PER_EPOCH;
                        assert_eq!(signer.submit(&vote), Submitted::Queued);
                    }
                    while signer.work(|req, answer| {
                        let SignAnswer::Signature(sig) = answer else {
                            panic!("signature refused")
                        };
                        signatures.push((req.pubkey, sig));
                    }) {}
                    signatures
                })
            });
            workers.map(|worker| worker.join().unwrap())
        });
        eprintln!("86 votes on four signing threads in {:?}", start.elapsed());
        assert_eq!(results.iter().map(Vec::len).sum::<usize>(), 86);
        for (public_key, signature) in results.into_iter().flatten() {
            assert_eq!(signature[..4], u32::from(round).to_be_bytes());
            assert!(
                SignatureCheck {
                    public_key: &public_key,
                    signing_root: [round; 32],
                    signature: &signature
                }
                .verify()
            );
        }
    }
}

#[test]
fn genesis_builder_collision_stops_our_signer_before_reserving_a_leaf() {
    let dir = tempfile::tempdir().unwrap();
    let (mut config, registry) = files(dir.path());
    let conflicting = registry[1].0;
    let builders = [[5; XMSS_PUBKEY_SIZE], conflicting];
    let result = Signer::load(&[key(9), key(7)], &config, &registry, &builders);
    assert!(
        matches!(result, Err(Error::ConfigError(reason)) if reason.contains("genesis builder"))
    );
    for (pubkey, _) in registry {
        assert!(!config.data_dir.join(format!("0x{}.leaves", hex::encode(pubkey))).exists());
    }
    // Only the local signer has to refuse. Other validators can still sign.
    let mut signer = Signer::load(&[key(9)], &config, &registry, &builders).unwrap();
    signature(&mut signer, request(registry[0].0, 1), FIRST);
    drop(signer);
    config.init_leaf_records = false;
    config.xmss_cache_url = None;
    let result = Signer::load(&[key(9)], &config, &registry, &[registry[0].0]);
    assert!(
        matches!(result, Err(Error::ConfigError(reason)) if reason.contains("genesis builder"))
    );
}

#[test]
fn pr4_validator_signs_across_an_offline_restart() {
    let dir = tempfile::tempdir().unwrap();
    // eth2-val-tools a75bec2 with its public testMnemonic and testPassphrase.
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pr4");
    let stem = fixture.join("7f975911eaca7091-1-validator");
    let metadata = fs::read(stem.with_extension("bin")).unwrap();
    let (pubkey, rest) = metadata.split_first_chunk::<XMSS_PUBKEY_SIZE>().unwrap();
    let registry = [(*pubkey, rest.try_into().unwrap())];
    let id = format!("0x{}", hex::encode(pubkey));
    let key_dir = dir.path().join("keys");
    fs::create_dir_all(key_dir.join(&id)).unwrap();
    fs::copy(fixture.join("voting-keystore.json"), key_dir.join(&id).join("voting-keystore.json"))
        .unwrap();
    let secret = dir.path().join(&id);
    fs::write(&secret, "JH0stH3ZOjkheU40QFi6DQXjy3C-JztMUMPHtUxf0y4=").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    let keys = load_keys(
        &SignerConfig {
            deposit_chain_id: 1,
            keystores_dir: Some(key_dir),
            secrets_dir: Some(dir.path().into()),
            ..Default::default()
        },
        Shard::WHOLE,
    )
    .unwrap();

    let mut config = SignerConfig {
        data_dir: dir.path().join("signer"),
        xmss_cache_url: Some(stem.with_extension("xmss").display().to_string()),
        init_leaf_records: true,
        ..SignerConfig::default()
    };
    let mut signer = Signer::load(&keys, &config, &registry, &[]).unwrap();
    let attestation = request(*pubkey, 1);
    let first = signature(&mut signer, attestation, 32256);
    let SignAnswer::VrfProof(proof) = answer(&mut signer, reveal(*pubkey, SLOT)) else {
        panic!("missing PR-4 proof")
    };
    assert!(SignatureCheck::is_valid_vrf_proof(&proof, SLOT, &registry[0].1));
    drop(signer);

    config.xmss_cache_url = None;
    config.init_leaf_records = false;
    let mut signer = Signer::load(&keys, &config, &registry, &[]).unwrap();
    assert_eq!(signature(&mut signer, attestation, 32256), first);
    let block = SignRequest { purpose: SignPurpose::Block, ..request(*pubkey, 2) };
    signature(&mut signer, block, 32257);
    assert!(
        matches!(answer(&mut signer, reveal(*pubkey, SLOT)), SignAnswer::VrfProof(p) if p == proof)
    );
}

#[test]
fn signed_retries_survive_a_restart_and_never_spend_a_second_leaf() {
    let dir = tempfile::tempdir().unwrap();
    let (mut config, registry) = files(dir.path());
    let (pk, _) = registry[1];
    let proofs = dir.path().join("proofs.jsonl");
    let proof = |pubkey: XMSSPubkey| {
        format!(r#"{{"xmss_pubkey":"0x{}","leaf_index":{FIRST}}}"#, hex::encode(pubkey))
    };
    fs::write(&proofs, proof(pk)).unwrap();
    config.pq_registrations = Some(proofs.clone());
    let missing = Signer::load(&[key(9), key(7)], &config, &registry, &[]);
    assert!(matches!(missing, Err(Error::ConfigError(reason)) if reason.contains("no proof")));
    for (pubkey, _) in registry {
        assert!(!config.data_dir.join(format!("0x{}.leaves", hex::encode(pubkey))).exists());
    }
    fs::write(&proofs, [proof(pk), proof(registry[0].0)].join("\n")).unwrap();
    let mut signer = Signer::load(&[key(9), key(7)], &config, &registry, &[]).unwrap();
    assert!(signer.pubkeys().is_sorted());
    assert_eq!(fs::metadata(&config.data_dir).unwrap().permissions().mode() & 0o777, 0o700);
    assert!(Signer::load(&[key(7)], &config, &registry, &[]).is_err(), "exclusive owner");
    let attestation = request(pk, 1);
    let block = SignRequest { purpose: SignPurpose::Block, ..request(pk, 2) };
    let envelope = SignRequest { purpose: SignPurpose::Envelope, ..request(pk, 3) };
    let aggregate =
        SignPurpose::Aggregate { validator_index: 7, served: ServedAggregate { start: 0, end: 0 } };
    assert_eq!(
        signer.submit(&SignRequest { purpose: aggregate, ..attestation }),
        Submitted::Refused
    );
    assert_eq!(signer.submit(&request([0; XMSS_PUBKEY_SIZE], 1)), Submitted::NotOurs);
    let first = signature(&mut signer, attestation, FIRST + 1);
    assert_eq!(signature(&mut signer, attestation, FIRST + 1), first);
    assert_eq!(signer.submit(&request(pk, 3)), Submitted::Refused);
    // A crash after reserving a leaf but before producing its signature.
    assert_eq!(signer.submit(&block), Submitted::Queued);
    drop(signer);

    config.init_leaf_records = false;
    config.pq_registrations = None;
    config.xmss_cache_url = None;
    let mut signer = Signer::load(&[key(7), key(9)], &config, &registry, &[]).unwrap();
    assert_eq!(signature(&mut signer, attestation, FIRST + 1), first);
    signature(&mut signer, block, FIRST + 2);
    let last = signature(&mut signer, envelope, LAST);
    assert_eq!(signer.submit(&SignRequest { slot: SLOT + 1, ..block }), Submitted::Refused);
    assert_eq!(signature(&mut signer, envelope, LAST), last);
    signature(&mut signer, request(registry[0].0, 4), FIRST + 1);
}

#[test]
fn vrf_opens_both_ends_crosses_batches_and_restarts_offline() {
    let dir = tempfile::tempdir().unwrap();
    let (mut config, registry) = files(dir.path());
    config.vrf_state_url = Some(format!("file://{}/keys.vrf", dir.path().display()));
    config.xmss_cache_url = None;
    let (pk, root) = registry[0];
    let mut signer = Signer::load(&[key(9)], &config, &registry, &[]).unwrap();
    let proof = |signer: &mut Signer, slot| {
        let SignAnswer::VrfProof(proof) = answer(signer, reveal(pk, slot)) else {
            panic!("no proof")
        };
        assert_eq!(VRF_PROOF_SIZE, 33 * 40);
        assert!(SignatureCheck::is_valid_vrf_proof(&proof, slot, &root));
        let mut bad = proof;
        bad[0] ^= 1;
        assert!(!SignatureCheck::is_valid_vrf_proof(&bad, slot, &root));
        proof
    };
    for slot in [1022, 1038, SLOT + (1 << 32)] {
        assert!(matches!(answer(&mut signer, reveal(pk, slot)), SignAnswer::Refused));
    }
    let first = proof(&mut signer, 1023);
    proof(&mut signer, 1024);
    proof(&mut signer, 1037);
    signature(&mut signer, request(pk, 1), FIRST);
    drop(signer);
    config.init_leaf_records = false;
    config.vrf_state_url = None;
    let mut signer = Signer::load(&[key(9)], &config, &registry, &[]).unwrap();
    assert_eq!(proof(&mut signer, SLOT), first);
}

#[test]
fn corrupt_caches_and_inconsistent_registry_or_ranges_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (config, registry) = files(dir.path());
    let load = |key, registry: &[Registered]| Signer::load(&[key], &config, registry, &[]);
    let mut wrong = key(7);
    wrong.pubkey = Some(registry[0].0);
    assert!(load(wrong, &registry).is_err());
    assert!(load(key(6), &registry).is_err());
    assert!(load(key(7), &registry[..1]).is_err());
    assert!(load(key(7), &[registry[1], registry[1]]).is_err());
    let mut wrong_root = registry;
    wrong_root[1].1[0] ^= 1;
    assert!(load(key(7), &wrong_root).is_err());
    assert!(Signer::load(&[key(7), key(7)], &config, &registry, &[]).is_err());

    let corrupt = |name: &str, header_offset| {
        let path = dir.path().join(name);
        let mut bytes = fs::read(&path).unwrap();
        let size = bytes.len() / (ACCOUNT + 2);
        bytes[ACCOUNT * size + header_offset] ^= 1;
        fs::write(&path, bytes).unwrap();
    };
    let mut wrong_seed = key(7);
    wrong_seed.vrf_seed[0] ^= 1;
    // The duplicate-key test populated the local caches. Force a remote read.
    let local = config.data_dir.join(format!("0x{}.xmss", hex::encode(registry[1].0)));
    fs::write(local.with_extension("vrf"), [0; 8]).unwrap();
    assert!(load(wrong_seed, &registry).is_err());
    corrupt("keys.vrf", 40);
    assert!(load(key(7), &registry).is_err());
    corrupt("keys.vrf", 40);
    corrupt("keys.vrf", 0);
    assert!(load(key(7), &registry).is_err());
    corrupt("keys.vrf", 0);
    fs::write(&local, [0; 8]).unwrap();
    corrupt("keys.xmss", 8);
    assert!(load(key(7), &registry).is_err());
    corrupt("keys.xmss", 8);
    corrupt("keys.xmss", 0);
    assert!(load(key(7), &registry).is_err());
    fs::write(dir.path().join("keys.bin"), [0; 79]).unwrap();
    assert!(load(key(7), &registry).is_err());
}

#[test]
fn vrf_account_above_twenty_thousand_can_be_the_only_genesis_key() {
    let dir = tempfile::tempdir().unwrap();
    let (config, registry) = files_at(dir.path(), 24_000);
    let (pk, root) = registry[1];
    let mut signer = Signer::load(&[key(7)], &config, &registry[1..], &[]).unwrap();
    let SignAnswer::VrfProof(proof) = answer(&mut signer, reveal(pk, SLOT)) else {
        panic!("missing VRF proof")
    };
    assert!(SignatureCheck::is_valid_vrf_proof(&proof, SLOT, &root));
}

#[test]
fn http_without_ranges_can_supply_vrf_but_not_xmss() {
    let dir = tempfile::tempdir().unwrap();
    let (mut config, registry) = files(dir.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/keys.vrf", listener.local_addr().unwrap());
    config.vrf_state_url = Some(url.clone());
    let base = dir.path().to_owned();
    let server = thread::spawn(move || {
        for name in ["vrf", "json", "bin", "xmss"] {
            let file = fs::read(base.join(format!("keys.{name}"))).unwrap();
            let size = file.len() / (ACCOUNT + 2);
            let (mut socket, _) = listener.accept().unwrap();
            let headers: Vec<_> = BufReader::new(&socket)
                .lines()
                .map(Result::unwrap)
                .take_while(|line| !line.is_empty())
                .collect();
            assert_eq!(headers[0], format!("GET /keys.{name} HTTP/1.1"));
            if name == "vrf" {
                assert!(headers.contains(&format!(
                    "Range: bytes={}-{}",
                    ACCOUNT * size,
                    (ACCOUNT + 1) * size - 1
                )));
            }
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                file.len()
            )
            .unwrap();
            socket.write_all(&file).unwrap();
        }
    });

    let (pk, root) = registry[1];
    let mut signer = Signer::load(&[key(7)], &config, &registry[1..], &[]).unwrap();
    let SignAnswer::VrfProof(proof) = answer(&mut signer, reveal(pk, SLOT)) else {
        panic!("missing VRF proof")
    };
    assert!(SignatureCheck::is_valid_vrf_proof(&proof, SLOT, &root));
    config.xmss_cache_url = Some(url.replace(".vrf", ".xmss"));
    let result = Signer::load(&[key(9)], &config, &registry, &[]);
    assert!(matches!(result, Err(Error::ConfigError(reason)) if reason.contains("HTTP Range")));
    server.join().unwrap();
}

#[test]
fn http_reads_only_the_requested_sparse_account_ranges() {
    let dir = tempfile::tempdir().unwrap();
    let (mut config, registry) = files(dir.path());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    config.xmss_cache_url = Some(format!("http://{}/keys.xmss", listener.local_addr().unwrap()));
    let path = dir.path().to_owned();
    let server = thread::spawn(move || {
        for (name, range) in [
            ("keys.json", None),
            ("keys.bin", None),
            ("keys.xmss", Some(ACCOUNT..ACCOUNT + 2)),
            ("keys.vrf", Some(ACCOUNT..ACCOUNT + 2)),
        ] {
            let (mut socket, _) = listener.accept().unwrap();
            let mut lines = BufReader::new(socket.try_clone().unwrap()).lines().map(Result::unwrap);
            assert_eq!(lines.next().unwrap(), format!("GET /{name} HTTP/1.1"));
            let headers: Vec<_> = lines.take_while(|line| !line.is_empty()).collect();
            let file = fs::read(path.join(name)).unwrap();
            let (status, body) = if let Some(range) = range {
                let size = file.len() / (ACCOUNT + 2);
                let start = size * range.start;
                let end = size * range.end;
                assert!(headers.contains(&format!("Range: bytes={start}-{}", end - 1)));
                ("206 Partial Content", &file[start..end])
            } else {
                ("200 OK", &file[..])
            };
            write!(
                socket,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            socket.write_all(body).unwrap();
        }
    });
    let mut signer = Signer::load(&[key(9), key(7)], &config, &registry, &[]).unwrap();
    server.join().unwrap();
    // Both validators can reveal after the server has gone offline.
    for (pk, _) in registry {
        assert!(matches!(answer(&mut signer, reveal(pk, SLOT)), SignAnswer::VrfProof(_)));
    }
}

#[test]
fn pruned_keys_can_be_built_from_parameters_and_checked_against_genesis() {
    let dir = tempfile::tempdir().unwrap();
    let (mut config, registry) = files(dir.path());
    config.key_ranges = Some(dir.path().join("keys.json"));
    config.xmss_cache_url = None;
    let (pk, root) = registry[1];
    let mut forged = registry;
    forged[1].0[XMSS_PUBKEY_SIZE - 1] ^= 1; // authentic parameter but a different root
    assert!(Signer::load(&[key(7)], &config, &forged, &[]).is_err());
    let mut signer = Signer::load(&[key(7)], &config, &registry, &[]).unwrap();
    signature(&mut signer, request(pk, 1), FIRST);
    drop(signer);

    // No previous proposer duty. Neither cache URL is configured.
    config.key_ranges = None;
    config.init_leaf_records = false;
    let mut signer = Signer::load(&[key(7)], &config, &registry, &[]).unwrap();
    let SignAnswer::VrfProof(proof) = answer(&mut signer, reveal(pk, SLOT)) else {
        panic!("proof")
    };
    assert!(SignatureCheck::is_valid_vrf_proof(&proof, SLOT, &root));
    for suffix in ["xmss", "vrf"] {
        let cached = config.data_dir.join(format!("0x{}.{suffix}", hex::encode(pk)));
        let bytes = fs::read(cached).unwrap();
        let source = fs::read(dir.path().join(format!("keys.{suffix}"))).unwrap();
        assert_eq!(bytes, source[ACCOUNT * bytes.len()..(ACCOUNT + 1) * bytes.len()]);
    }
}
