//! `silver-vc --distributed` against a fake DV middleware. The fake holds the
//! other three operators' shares of a 3-of-4 orbit-v0 key
//! (`fixtures/dv`, made with the tlxmss CLI): it combines ρ from the client's
//! posted round-1 shares, serves the selection header, and combines and
//! verifies the leanXMSS signature from the client's partial.
//!
//! The keyless test runs four DVTEE signers, one share each: the client
//! forwards its rounds to operator 1's, and the fake asks operators 0 and 2's.

use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    iter,
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use flux::communication::cleanup_shmem;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use silver_beacon_state_data::bls::DOMAIN_BEACON_ATTESTER;
use silver_common::{
    ssz_hash::{compute_domain, compute_signing_root, hash_attestation_data},
    ssz_view::ATTESTATION_DATA_SIZE,
};
use silver_config::Network;
use silver_crypto_simd::xmss;
use tlxmss::{
    keystore::Origin,
    signer::Signature,
    steps::{Combiner, Mode, Signer},
    wots::{Digest, N},
};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dv");
const PASSWORD: &str = "silver-dv-test";
const SLOT_MS: u64 = 2000;
const GVR: [u8; 32] = [0x9e; 32];
const VALIDATOR_INDEX: u64 = 7;
/// The client under test.
const OPERATOR: usize = 1;
/// The quorum the fake combines: operators 0, 1 and 2.
const QUORUM: u16 = 0b0111;
const ATTESTATION_BASE: u32 = 1 << 24;
const IZAR_FORK_VERSION: [u8; 4] = [0xa0, 0, 0, 0];
/// Every fork up to Heze at genesis, as DVTEE's `config.yaml` parser wants.
const FORKS: [(&str, u8); 8] = [
    ("ALTAIR", 0x20),
    ("BELLATRIX", 0x30),
    ("CAPELLA", 0x40),
    ("DENEB", 0x50),
    ("ELECTRA", 0x60),
    ("FULU", 0x70),
    ("GLOAS", 0x80),
    ("HEZE", 0x90),
];

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text.trim_start_matches("0x")).unwrap()
}

fn members(quorum: u16) -> Vec<usize> {
    (0..16).filter(|operator| quorum >> operator & 1 == 1).collect()
}

/// As charon's `pqdv.Round1Context`.
fn round1_context(pubkey: &[u8], slot: u64, round: u32) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"threshold-leanxmss/v1")
        .chain_update(pubkey)
        .chain_update([1u8])
        .chain_update(slot.to_le_bytes())
        .chain_update(round.to_le_bytes())
        .finalize()
        .into()
}

struct Duty {
    slot: u64,
    leaf: u32,
    root: [u8; 40],
    data_json: Value,
}

/// Another operator's share: in the fake, or in its own DVTEE.
enum Peer {
    Local(Box<Signer>),
    Remote(String),
}

impl Peer {
    fn post(url: &str, pubkey: &[u8], body: Value) -> Value {
        let url = format!("{url}/api/v1/eth2/sign/{}", hex0x(pubkey));
        let reply = ureq::post(&url)
            .set("Content-Type", "application/json")
            .send_string(&body.to_string())
            .unwrap_or_else(|error| panic!("{url}: {error}"))
            .into_string()
            .unwrap();
        serde_json::from_str(&reply).unwrap()
    }

    /// Its round-1 share in `QUORUM` for QBFT round 1, the first of operators
    /// 0 and 2's quorums.
    fn round1(&self, pubkey: &[u8], leaf: u32, slot: u64) -> Digest {
        match self {
            Self::Local(signer) => {
                let context = round1_context(pubkey, slot, 1);
                signer.round1_share(leaf, &members(QUORUM), &context).unwrap()
            }
            Self::Remote(url) => {
                let body = json!({"type": "PQ_THRESHOLD_RESERVE", "reserve": {
                    "instance_type": "ATTESTATION", "slot": slot.to_string(), "attempts": [1, 2, 3],
                }});
                let reply = Self::post(url, pubkey, body);
                assert_eq!(reply["leaf"], leaf.to_string());
                unhex(reply["shares"][0].as_str().unwrap())[..N].try_into().unwrap()
            }
        }
    }

    fn round2(&self, pubkey: &[u8], duty: &Duty, rho: &Digest, proof: &[u8]) -> Vec<u8> {
        match self {
            Self::Local(signer) => {
                signer.round2_shares(duty.leaf, &duty.root, &members(QUORUM), rho).unwrap()
            }
            Self::Remote(url) => {
                let body = json!({"type": "PQ_THRESHOLD_SIGN", "threshold_sign": {
                    "request": {
                        "type": "ATTESTATION",
                        "fork_info": {
                            "fork": {
                                "previous_version": hex0x(&IZAR_FORK_VERSION),
                                "current_version": hex0x(&IZAR_FORK_VERSION),
                                "epoch": "0",
                            },
                            "genesis_validators_root": hex0x(&GVR),
                        },
                        "attestation": duty.data_json,
                    },
                    "rho": hex0x(rho),
                    "commitment_proof": hex0x(proof),
                    "quorums": [QUORUM.to_string()],
                }});
                let reply = Self::post(url, pubkey, body);
                assert_eq!(reply["blocks"][0]["quorum"], QUORUM.to_string());
                unhex(reply["blocks"][0]["round2"].as_str().unwrap())
            }
        }
    }
}

struct Middleware {
    pubkey: Vec<u8>,
    combiner: Combiner,
    others: Vec<(usize, Peer)>,
    duty: Duty,
    /// The first post, counting from 1, whose reply carries proofs.
    proofs_from_post: Option<usize>,
    posts: usize,
    /// Never forms ρ, as charon does when the decided COMMITs carry no
    /// complete quorum's shares.
    withhold_rho: bool,
    /// The first post's round-1 shares, which every replay repeats.
    round1: Option<Vec<u8>>,
    rho: Option<Digest>,
    posted_entries: usize,
    data_calls: usize,
    partials: usize,
    signature: Option<Signature>,
}

impl Middleware {
    fn other(&self, operator: usize) -> &Peer {
        &self.others.iter().find(|(id, _)| *id == operator).unwrap().1
    }

    /// Stores the duty's round-1 shares of QBFT round 1 and forms ρ in
    /// `QUORUM` with operators 0 and 2, as charon does from the decided round.
    fn selections(&mut self, body: &[u8]) -> Value {
        let entries: Vec<Value> = serde_json::from_slice(body).unwrap();
        self.posted_entries += entries.len();
        self.posts += 1;
        let proofs = self.proofs_from_post.is_some_and(|first| self.posts >= first);
        let mut data = Vec::new();
        for entry in &entries {
            let slot: u64 = entry["slot"].as_str().unwrap().parse().unwrap();
            let leaf: u32 = entry["leaf_index"].as_str().unwrap().parse().unwrap();
            assert_eq!(entry["duty"], "ATTESTATION");
            assert_eq!((slot, leaf), (self.duty.slot, self.duty.leaf), "the layout's leaf");
            let rounds = entry["randomness_shares"].as_array().unwrap();
            assert_eq!(rounds.len(), 3, "QBFT rounds 1 to 3");
            let round1 = unhex(rounds[0].as_str().unwrap());
            assert_eq!(round1.len(), 3 * N, "one share per quorum of operator 1");
            match &self.round1 {
                None => self.round1 = Some(round1.clone()),
                Some(first) => assert_eq!(first, &round1, "a replay repeats the first post"),
            }

            // Operator 1's quorums ascend: 7, 11, 14.
            let shares = members(QUORUM)
                .into_iter()
                .map(|operator| match operator {
                    OPERATOR => round1[..N].try_into().unwrap(),
                    other => self.other(other).round1(&self.pubkey, leaf, slot),
                })
                .collect::<Vec<_>>();
            if !self.withhold_rho {
                let rho = self.combiner.combine_round1(leaf, &members(QUORUM), &shares).unwrap();
                self.rho = Some(rho);
            }

            let mut result = json!({
                "validator_index": entry["validator_index"],
                "leaf_index": entry["leaf_index"],
                "commitment": null,
                "proof": null,
            });
            if proofs {
                let proof = self.combiner.commitment_proof(leaf).unwrap();
                result["commitment"] = json!(hex0x(&proof[..N]));
                result["proof"] = json!({
                    "rows_root": hex0x(&proof[N..N + 32]),
                    "branch": proof[N + 32..].chunks(32).map(hex0x).collect::<Vec<_>>(),
                });
            }
            data.push(result);
        }
        json!({ "data": data })
    }

    /// Padded with other validators' entries to about 4 KiB, charon's
    /// default header budget.
    fn header(&self) -> String {
        let rho = self.rho.map(|rho| hex0x(&rho));
        let selection = |validator_index: u64| {
            json!({
                "validator_index": validator_index.to_string(),
                "leaf_index": self.duty.leaf.to_string(),
                "rho": rho,
                "quorums": ["7", "11", "14"],
            })
        };
        let selections = iter::once(VALIDATOR_INDEX)
            .chain(1_000_000..1_000_029)
            .map(selection)
            .collect::<Vec<_>>();
        let header =
            json!({ "signing_root": hex0x(&self.duty.root), "selections": selections }).to_string();
        let floor = if rho.is_some() { 3900 } else { 0 };
        assert!((floor..4096).contains(&header.len()), "{} bytes", header.len());
        header
    }

    /// Combines the signature once `QUORUM`'s block arrives in a partial.
    fn attestations(&mut self, body: &[u8]) {
        let attestations: Vec<Value> = serde_json::from_slice(body).unwrap();
        for attestation in attestations {
            assert_eq!(attestation["attester_index"], VALIDATOR_INDEX.to_string());
            assert_eq!(attestation["data"], self.duty.data_json);
            let partial = unhex(attestation["signature"].as_str().unwrap());
            assert_eq!(partial.len(), 2264);
            assert_eq!(&partial[..10], &[0xff, 0xff, 0xff, 0xff, b'P', b'Q', b'D', b'V', 1, 1]);
            let (q, m) = (partial[10] as usize, partial[11] as usize);
            assert_eq!(u32::from_le_bytes(partial[12..16].try_into().unwrap()), self.duty.leaf);
            self.partials += 1;

            let rho = self.rho.unwrap();
            for block in partial[16..16 + q * (2 + N * m)].chunks(2 + N * m) {
                if u16::from_le_bytes([block[0], block[1]]) != QUORUM {
                    continue;
                }
                let (leaf, root) = (self.duty.leaf, self.duty.root);
                let proof = self.combiner.commitment_proof(leaf).unwrap();
                let others = [0, 2].map(|operator| {
                    self.other(operator).round2(&self.pubkey, &self.duty, &rho, &proof)
                });
                let shares = [others[0].as_slice(), &block[2..], others[1].as_slice()];
                let signature = self
                    .combiner
                    .combine_round2(leaf, &root, &members(QUORUM), &rho, &shares)
                    .expect("the partial combines into a verified signature");
                let pubkey = self.pubkey.as_slice().try_into().unwrap();
                assert!(
                    xmss::verify(pubkey, leaf.into(), &root, &signature),
                    "Silver's own leanXMSS verifier refuses the combined signature"
                );
                self.signature = Some(signature);
            }
        }
    }
}

struct Chain {
    genesis_time: u64,
    dir: PathBuf,
}

/// One client run. The default starts at slot 33, an epoch in, so the
/// client posts the current epoch's shares at once; the duty is at slot 36.
#[derive(Clone, Copy)]
struct Scenario {
    slot_ms: u64,
    start_slot: u64,
    duty_slot: u64,
    source_epoch: u64,
    proofs_from_post: Option<usize>,
    withhold_rho: bool,
    /// Each share in a DVTEE; the client starts at `client_slot`.
    keyless: bool,
    client_slot: u64,
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            slot_ms: SLOT_MS,
            start_slot: 33,
            duty_slot: 36,
            source_epoch: 0,
            proofs_from_post: Some(1),
            withhold_rho: false,
            keyless: false,
            client_slot: 33,
        }
    }
}

impl Scenario {
    fn chain(&self, dir: &Path) -> (Chain, Duty) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let genesis_time = now - self.start_slot * self.slot_ms / 1000;
        let network = dir.join("network");
        fs::create_dir_all(&network).unwrap();
        let forks = FORKS
            .iter()
            .map(|(fork, version)| {
                format!("{fork}_FORK_VERSION: 0x{version:02x}000000\n{fork}_FORK_EPOCH: 0\n")
            })
            .collect::<String>();
        fs::write(
            network.join("config.yaml"),
            format!(
                "CONFIG_NAME: dv-test\nPRESET_BASE: {}\nGENESIS_FORK_VERSION: 0x10000000\n{forks}IZAR_FORK_VERSION: {}\nIZAR_FORK_EPOCH: 0\nDEPOSIT_CHAIN_ID: 1\nSLOT_DURATION_MS: {}\n",
                silver_preset::PRESET_BASE,
                hex0x(&IZAR_FORK_VERSION),
                self.slot_ms,
            ),
        )
        .unwrap();
        fs::write(network.join("genesis.ssz"), [&genesis_time.to_le_bytes()[..], &GVR].concat())
            .unwrap();

        let (slot, source) = (self.duty_slot, self.source_epoch);
        let epoch = slot / 32;
        let mut ssz = [0u8; ATTESTATION_DATA_SIZE];
        ssz[0..8].copy_from_slice(&slot.to_le_bytes());
        ssz[16..48].fill(0x11);
        ssz[48..56].copy_from_slice(&source.to_le_bytes());
        ssz[56..88].fill(0x22);
        ssz[88..96].copy_from_slice(&epoch.to_le_bytes());
        ssz[96..128].fill(0x33);
        let data_json = json!({
            "slot": slot.to_string(),
            "index": "0",
            "beacon_block_root": hex0x(&[0x11; 32]),
            "source": {"epoch": source.to_string(), "root": hex0x(&[0x22; 32])},
            "target": {"epoch": epoch.to_string(), "root": hex0x(&[0x33; 32])},
        });
        let spec = Network::Devnet(network.clone()).spec().unwrap();
        let domain = compute_domain(DOMAIN_BEACON_ATTESTER, spec.fork_version_at(epoch), &GVR);
        let mut root = [0u8; 40];
        root[..32].copy_from_slice(&compute_signing_root(&hash_attestation_data(&ssz), &domain));
        let leaf = ATTESTATION_BASE + epoch as u32;
        (Chain { genesis_time, dir: network }, Duty { slot, leaf, root, data_json })
    }
}

fn route(
    middleware: &Mutex<Middleware>,
    chain: &Chain,
    method: &str,
    path: &str,
    body: &[u8],
) -> Option<(String, Option<String>)> {
    let mut m = middleware.lock().unwrap();
    let pubkey = hex0x(&m.pubkey);
    let ok = |body: Value| Some((body.to_string(), None));
    match (method, path.split('?').next().unwrap()) {
        ("GET", "/eth/v1/beacon/genesis") => ok(json!({"data": {
            "genesis_time": chain.genesis_time.to_string(),
            "genesis_validators_root": hex0x(&GVR),
            "genesis_fork_version": "0x10000000",
        }})),
        ("GET", "/eth/v1/node/syncing") => ok(json!({"data": {
            "head_slot": "33", "sync_distance": "0", "is_syncing": false,
            "is_optimistic": false, "el_offline": false,
        }})),
        ("POST", "/eth/v1/beacon/states/head/validators") => ok(json!({"data": [
            {"index": VALIDATOR_INDEX.to_string(), "validator": {"pubkey": pubkey}},
        ]})),
        ("POST", p) if p == format!("/eth/v1/validator/duties/attester/{}", m.duty.slot / 32) => {
            ok(json!({
                "dependent_root": hex0x(&[0xd0; 32]),
                "execution_optimistic": false,
                "data": [{
                    "pubkey": pubkey,
                    "validator_index": VALIDATOR_INDEX.to_string(),
                    "committee_index": "0",
                    "committee_length": "128",
                    "committees_at_slot": "1",
                    "slot": m.duty.slot.to_string(),
                }],
            }))
        }
        ("POST", p) if p.starts_with("/eth/v1/validator/duties/") => ok(json!({
            "dependent_root": hex0x(&[0xd0; 32]), "execution_optimistic": false, "data": [],
        })),
        ("POST", "/eth/v1/validator/beacon_committee_subscriptions") => ok(json!({})),
        ("POST", "/eth/v1/validator/distributed_validator_selections") => ok(m.selections(body)),
        ("GET", "/eth/v1/validator/attestation_data") => {
            m.data_calls += 1;
            let header = m.header();
            Some((json!({"data": m.duty.data_json}).to_string(), Some(header)))
        }
        ("POST", "/eth/v2/beacon/pool/attestations") => {
            m.attestations(body);
            ok(json!({}))
        }
        _ => None,
    }
}

fn serve(stream: TcpStream, middleware: Arc<Mutex<Middleware>>, chain: Arc<Chain>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut stream = stream;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = line.split_whitespace();
        let (method, path) = (parts.next().unwrap().to_owned(), parts.next().unwrap().to_owned());
        let mut length = 0;
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).unwrap();
            if header.trim().is_empty() {
                break;
            }
            if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        if path.starts_with("/eth/v1/events") {
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
            );
            thread::sleep(Duration::from_secs(600));
            return;
        }
        let response = match route(&middleware, &chain, &method, &path, &body) {
            Some((body, header)) => {
                let extra = header.map_or(String::new(), |h| format!("Eth-DV-Selections: {h}\r\n"));
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            }
            None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".into(),
        };
        if stream.write_all(response.as_bytes()).is_err() {
            return;
        }
    }
}

/// The VC tree charon publishes for operator `OPERATOR`:
/// `keystore-<i>.json` with its password in `keystore-<i>.txt`.
fn dv_dir(dir: &Path) -> PathBuf {
    let keys = dir.join("validator_keys");
    fs::create_dir_all(&keys).unwrap();
    let keystore = format!("{FIXTURES}/keystore-{OPERATOR}.json");
    fs::copy(&keystore, keys.join("keystore-0.json")).unwrap();
    fs::write(keys.join("keystore-0.txt"), PASSWORD).unwrap();
    keys
}

/// A killed client leaves its spine, about 32 MiB, in `/dev/shm`. Its
/// shared-memory links sit under its own `XDG_DATA_HOME`, so they are
/// unlinked from there.
struct Killed {
    client: Child,
    data_home: PathBuf,
}

impl Drop for Killed {
    fn drop(&mut self) {
        let _ = self.client.kill();
        let _ = self.client.wait();
        cleanup_shmem(&self.data_home);
    }
}

/// The client's VC spine is a named shared-memory region: one client at a
/// time on a host, across test processes and target directories too.
fn one_client() -> fs::File {
    let lock = fs::File::create(env::temp_dir().join("silver-vc-tests.lock")).unwrap();
    lock.lock().unwrap();
    lock
}

/// Four DVTEE signers, operator `i`'s share in the `i`th, from `DVTEE_BIN`
/// (built with `--features insecure-dev`). Trusted time comes from the
/// public Roughtime and NTS servers. Each start closes targets up to
/// two epochs past its boot epoch.
struct Dvtees {
    processes: Vec<Child>,
    urls: Vec<String>,
}

impl Dvtees {
    fn start(dir: &Path, chain: &Chain) -> Self {
        let bin =
            env::var("DVTEE_BIN").expect("DVTEE_BIN: a dvtee built with --features insecure-dev");
        let mut processes = Vec::new();
        let mut urls = Vec::new();
        for operator in 0..4 {
            let home = dir.join(format!("dvtee-{operator}"));
            let keys = home.join("validator_keys");
            fs::create_dir_all(&keys).unwrap();
            fs::copy(format!("{FIXTURES}/keystore-{operator}.json"), keys.join("keystore-0.json"))
                .unwrap();
            fs::write(keys.join("keystore-0.txt"), PASSWORD).unwrap();
            let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let child = Command::new(&bin)
                .arg("serve")
                .args(["--platform", "insecure-dev", "--anti-rollback", "true", "--insecure-http"])
                .arg(format!("--insecure-dev-root-key={}", home.join("root.key").display()))
                .arg(format!("--network={}", chain.dir.join("config.yaml").display()))
                .arg(format!("--genesis-validators-root={}", hex0x(&GVR)))
                .arg(format!("--genesis-time={}", chain.genesis_time))
                .arg(format!("--data-dir={}", home.join("data").display()))
                .arg(format!("--keystores-dir={}", keys.display()))
                .arg(format!("--listen=127.0.0.1:{port}"))
                .stdout(Stdio::null())
                .stderr(fs::File::create(home.join("dvtee.log")).unwrap())
                .spawn()
                .unwrap();
            processes.push(child);
            urls.push(format!("http://127.0.0.1:{port}"));
        }
        for (operator, url) in urls.iter().enumerate() {
            let keys = format!("{url}/api/v1/eth2/publicKeys?scheme=leanxmss-threshold-prawns-v0");
            let up = (0..300).any(|_| {
                thread::sleep(Duration::from_millis(100));
                ureq::get(&keys).call().is_ok()
            });
            let log = dir.join(format!("dvtee-{operator}/dvtee.log"));
            assert!(
                up,
                "{url} never served its keys:\n{}",
                fs::read_to_string(log).unwrap_or_default()
            );
        }
        Self { processes, urls }
    }
}

impl Drop for Dvtees {
    fn drop(&mut self) {
        for process in &mut self.processes {
            let _ = process.kill();
            let _ = process.wait();
        }
    }
}

struct Outcome {
    posted_entries: usize,
    data_calls: usize,
    partials: usize,
    signed: bool,
    log: String,
}

/// Runs the client in `dir` until the middleware combines a signature, or
/// until two slots past the duty's.
fn run_in(dir: &Path, scenario: Scenario) -> Outcome {
    let _one = one_client();
    let (chain, duty) = scenario.chain(dir);
    let pubkey = fs::read_to_string(format!("{FIXTURES}/pubkey.hex")).unwrap().trim().to_owned();

    let cache = PathBuf::from(format!("{FIXTURES}/cache.ssz"));
    let dvtees = scenario.keyless.then(|| Dvtees::start(dir, &chain));
    let others = [0, 2, 3]
        .map(|operator| {
            if let Some(dvtees) = &dvtees {
                return (operator, Peer::Remote(dvtees.urls[operator].clone()));
            }
            let records = dir.join(format!("fake-{}/records-{operator}", scenario.start_slot));
            let keystore = PathBuf::from(format!("{FIXTURES}/keystore-{operator}.json"));
            let signer = Signer::open_expecting(
                &keystore,
                PASSWORD,
                &cache,
                &records,
                Origin::Dealer,
                Mode::Provision,
            );
            (operator, Peer::Local(Box::new(signer.unwrap())))
        })
        .into();
    let combiner = Combiner::open_expecting(
        Path::new(&format!("{FIXTURES}/keystore-0.json")),
        &cache,
        Origin::Dealer,
    )
    .unwrap();
    let middleware = Arc::new(Mutex::new(Middleware {
        pubkey: unhex(&pubkey),
        combiner,
        others,
        duty,
        proofs_from_post: scenario.proofs_from_post,
        posts: 0,
        withhold_rho: scenario.withhold_rho,
        round1: None,
        rho: None,
        posted_entries: 0,
        data_calls: 0,
        partials: 0,
        signature: None,
    }));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let chain = Arc::new(chain);
    {
        let (middleware, chain) = (Arc::clone(&middleware), Arc::clone(&chain));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (middleware, chain) = (Arc::clone(&middleware), Arc::clone(&chain));
                thread::spawn(move || serve(stream.unwrap(), middleware, chain));
            }
        });
    }

    let client_start = UNIX_EPOCH +
        Duration::from_secs(chain.genesis_time) +
        Duration::from_millis(scenario.client_slot * scenario.slot_ms);
    if let Ok(wait) = client_start.duration_since(SystemTime::now()) {
        thread::sleep(wait);
    }
    let data_home = dir.join("xdg");
    let mut command = Command::new(env!("CARGO_BIN_EXE_silver-vc"));
    command
        .arg(format!("--network={}", chain.dir.display()))
        .arg(format!("--beacon-node={url}"))
        .arg("--distributed")
        .arg(format!("--data-dir={}", dir.join("data").display()))
        .arg("--signer-tiles=1");
    match &dvtees {
        Some(dvtees) => command
            .arg(format!("--remote-signer-url={}", dvtees.urls[OPERATOR]))
            .arg(format!("--dv-share-index={OPERATOR}")),
        None => command
            .arg(format!("--keystores-dir={}", dv_dir(dir).display()))
            .arg("--init-leaf-records"),
    };
    command
        .env("LOG_PATH", dir.join("logs"))
        .env("XDG_DATA_HOME", &data_home)
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let vc = Killed { client: command.spawn().unwrap(), data_home };

    let past_the_duty = UNIX_EPOCH +
        Duration::from_secs(chain.genesis_time) +
        Duration::from_millis((scenario.duty_slot + 2) * scenario.slot_ms);
    loop {
        thread::sleep(Duration::from_millis(100));
        let m = middleware.lock().unwrap();
        // The supplementary partial follows the first at once.
        if (m.signature.is_some() && m.partials >= 2) || SystemTime::now() > past_the_duty {
            drop(vc);
            return Outcome {
                posted_entries: m.posted_entries,
                data_calls: m.data_calls,
                partials: m.partials,
                signed: m.signature.is_some(),
                log: client_log(&dir.join("logs")),
            };
        }
    }
}

fn client_log(dir: &Path) -> String {
    let Ok(files) = fs::read_dir(dir) else { return String::new() };
    files.map(|file| fs::read_to_string(file.unwrap().path()).unwrap_or_default()).collect()
}

fn run(scenario: Scenario) -> Outcome {
    run_in(tempfile::tempdir().unwrap().path(), scenario)
}

fn assert_signed(outcome: &Outcome) {
    assert!(outcome.signed, "no combined signature");
    assert_eq!(outcome.partials, 2, "the two preferred blocks, then the third");
}

fn assert_signed_once(outcome: Outcome) {
    assert_signed(&outcome);
    assert_eq!(outcome.posted_entries, 1, "one round-1 entry for the one duty");
    assert_eq!(outcome.data_calls, 1);
}

#[test]
fn a_share_signs_through_the_middleware() {
    assert_signed_once(run(Scenario::default()));
}

#[test]
fn a_share_refetches_a_missing_proof() {
    let outcome = run(Scenario { proofs_from_post: Some(2), ..Scenario::default() });
    assert_signed(&outcome);
    assert_eq!(outcome.posted_entries, 2, "the batch entry, then its identical replay");
    assert_eq!(outcome.data_calls, 1);
}

#[test]
fn a_share_releases_nothing_without_a_proof() {
    let outcome = run(Scenario { proofs_from_post: None, ..Scenario::default() });
    assert_eq!(outcome.posted_entries, 3, "the batch entry, then two replays");
    assert_eq!((outcome.partials, outcome.signed), (0, false));
}

/// The vote record outlives the client: a later vote whose source is below
/// the recorded one would surround it, and is refused at the signer.
#[test]
fn a_restarted_client_refuses_a_surrounding_vote() {
    let dir = tempfile::tempdir().unwrap();
    assert_signed_once(run_in(dir.path(), Scenario { source_epoch: 1, ..Scenario::default() }));

    let surrounding = Scenario { start_slot: 65, duty_slot: 68, ..Scenario::default() };
    let outcome = run_in(dir.path(), surrounding);
    assert_eq!(outcome.posted_entries, 1, "round 1 knows no source yet");
    assert_eq!(outcome.data_calls, 1, "selected, then refused at the signer");
    assert!(outcome.log.contains("surrounding vote"), "refused as a surrounding vote");
    assert_eq!((outcome.partials, outcome.signed), (0, false));
}

#[test]
fn a_selection_without_rho_is_a_missed_attestation() {
    let outcome = run(Scenario { withhold_rho: true, ..Scenario::default() });
    assert_eq!(outcome.posted_entries, 1, "nothing is posted again");
    assert_eq!(outcome.data_calls, 1, "nor fetched again");
    assert_eq!((outcome.partials, outcome.signed), (0, false));
    assert!(outcome.log.contains("attestation missed"), "logged as missed");
}

/// DVTEE opens targets from three epochs past its boot epoch: the signers
/// start at slot 56 (epoch 1, with margin for the time servers' radius), the
/// client at 129 and the duty is at 132, epoch 4. The source is 3, above
/// DVTEE's source fence of epoch 2.
#[test]
#[ignore = "needs DVTEE_BIN and the public trusted-time servers; about 3 minutes"]
fn a_keyless_client_signs_through_dvtee() {
    let outcome = run(Scenario {
        start_slot: 56,
        client_slot: 129,
        duty_slot: 132,
        source_epoch: 3,
        keyless: true,
        ..Scenario::default()
    });
    assert!(outcome.signed, "no combined signature:\n{}", outcome.log);
    assert_eq!(outcome.partials, 2, "the two preferred blocks, then the third");
    assert_eq!(outcome.data_calls, 1);
}
