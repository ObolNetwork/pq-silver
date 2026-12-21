#![cfg(feature = "ef_tests")]
#![allow(dead_code)]

use std::{
    fs,
    path::{Path, PathBuf},
};

pub use silver_beacon_state::tile::ef_tile_with_spec;
use silver_beacon_state::{BeaconStateTile, ssz_hash::hash_tree_root_state, stf};
use silver_beacon_state_data::{
    B256, EPOCHS_PER_HISTORICAL_VECTOR, EPOCHS_PER_SLASHINGS_VECTOR, EpochGroup, EpochView,
    LongtailGroup, SpecConfig, StateId, StateWriterView,
};
use silver_common::ForkName;

#[path = "support/loaded_state.rs"]
mod loaded_state;
#[allow(unused_imports)]
pub use loaded_state::{
    LoadedState, load_state, load_state_gloas, loader_for, pq_config, snappy_decode,
};

impl LoadedState {
    /// The loaded state's working slot number (resolved through the slot
    /// group, keyed by the bundle's `slot_idx`).
    pub fn slot(&self) -> u64 {
        self.bs.slot_states.view(self.state_id.slot_idx).slot_number()
    }

    /// hash_tree_root of the loaded state (single-leaf merkle-proof checks).
    pub fn state_root(&mut self) -> [u8; 32] {
        let sid = self.state_id;
        let (mut view, epoch, longtail) = self.view();
        let rv = view.read(epoch.view_opt(sid.epoch_idx), longtail.view_opt(sid.longtail_idx));
        hash_tree_root_state(&rv)
    }

    /// Roll a fork, run `f` over its writer view, then commit with the
    /// inherited epoch/longtail ids and write the bundle back.
    pub fn with_view<R>(&mut self, f: impl FnOnce(&mut StateWriterView<'_>) -> R) -> R {
        let sid = self.state_id;
        let (mut view, _, _) = self.view();
        let r = f(&mut view);
        self.state_id = view.commit(sid.epoch_idx, sid.longtail_idx);
        r
    }

    /// [`with_view`](Self::with_view) with the inherited epoch view resolved
    /// alongside.
    pub fn with_view_and_epoch<R>(
        &mut self,
        f: impl FnOnce(&mut StateWriterView<'_>, &EpochView<'_>) -> R,
    ) -> R {
        let sid = self.state_id;
        let (mut view, epoch, _) = self.view();
        let epoch_view = epoch.view_opt(sid.epoch_idx);
        let r = f(&mut view, &epoch_view);
        self.state_id = view.commit(sid.epoch_idx, sid.longtail_idx);
        r
    }

    /// Roll a fork, apply a signed block (slot advance + STF), then commit
    /// the (possibly epoch/longtail-rolled) bundle and write it back so the
    /// next block / the post-state comparison sees it.
    pub fn apply_block(
        &mut self,
        cfg: &SpecConfig,
        block_ssz: &[u8],
    ) -> Result<(), silver_beacon_state::Error> {
        let mut fork = self.bs.fork_writer(self.state_id);
        stf::apply_signed_block_debug(cfg, &mut fork, block_ssz)?;
        self.state_id = fork.commit();
        Ok(())
    }
}

const MAX_DIFFS: usize = 150;

/// Walk two iterators in lockstep, appending a formatted diff per mismatch.
/// Saturating: pushes a trailing `(truncated)` marker and returns once the
/// global cap is hit.
fn diff_iter<T, I, J>(
    diffs: &mut Vec<String>,
    n: usize,
    mut a: I,
    mut b: J,
    fmt: impl Fn(usize, T, T) -> String,
) where
    T: Eq,
    I: Iterator<Item = T>,
    J: Iterator<Item = T>,
{
    for i in 0..n {
        let (av, bv) = (a.next().unwrap(), b.next().unwrap());
        if av != bv {
            if diffs.len() >= MAX_DIFFS {
                diffs.push("  ... (truncated)".to_string());
                return;
            }
            diffs.push(fmt(i, av, bv));
        }
    }
}

pub fn compare_states(label: &str, a: &mut LoadedState, b: &mut LoadedState) -> Vec<String> {
    let mut diffs = Vec::new();

    let sid_a = a.state_id;
    let sid_b = b.state_id;
    let (mut va, epoch_a, longtail_a) = a.view();
    let (mut vb, epoch_b, longtail_b) = b.view();

    let root_of =
        |view: &mut StateWriterView, sid: StateId, epoch: &EpochGroup, longtail: &LongtailGroup| {
            let rv = view.read(epoch.view_opt(sid.epoch_idx), longtail.view_opt(sid.longtail_idx));
            hash_tree_root_state(&rv)
        };
    let root_a = root_of(&mut va, sid_a, epoch_a, longtail_a);
    let root_b = root_of(&mut vb, sid_b, epoch_b, longtail_b);
    if root_a == root_b {
        return diffs;
    }
    diffs.push(format!(
        "{label}: state root mismatch: got {}, expected {}",
        hex(&root_a),
        hex(&root_b)
    ));

    let ea = epoch_a.view_opt(sid_a.epoch_idx);
    let eb = epoch_b.view_opt(sid_b.epoch_idx);

    diff_scalars(&mut diffs, &va, &ea, &vb, &eb);

    let n = va.validators.count().min(vb.validators.count());
    diff_validator_columns(&mut diffs, &va, &vb, n);
    diff_rings(&mut diffs, &va, &vb);
    diff_latest_block_header(&mut diffs, &va, &vb);
    diff_latest_execution_payload_header(&mut diffs, &va, &vb);
    diff_proposer_lookahead(&mut diffs, &ea, &eb);
    diff_builders_and_pending(&mut diffs, &va, &vb);

    diffs
}

fn diff_builders_and_pending(diffs: &mut Vec<String>, va: &StateWriterView, vb: &StateWriterView) {
    let (ba, bb) = (va.builders.reader(), vb.builders.reader());
    if ba.len() != bb.len() {
        diffs.push(format!("  builders_len: {} vs {}", ba.len(), bb.len()));
    }
    for (i, (x, y)) in ba.iter().zip(bb.iter()).enumerate() {
        if x != y {
            diffs.push(format!(
                "  builders[{i}]: pk[0]={} bal={} dep_epoch={} vs pk[0]={} bal={} dep_epoch={}",
                x.pubkey[0], x.balance, x.deposit_epoch, y.pubkey[0], y.balance, y.deposit_epoch
            ));
        }
    }

    let (da, db) = (va.pending.deposits.reader(), vb.pending.deposits.reader());
    if da.len() != db.len() {
        diffs.push(format!("  pending_deposits_len: {} vs {}", da.len(), db.len()));
    }
    for i in 0..da.len().min(db.len()) {
        let (x, y) = (da.get(i), db.get(i));
        if (x.pubkey, x.amount, x.slot, x.withdrawal_credentials.0) !=
            (y.pubkey, y.amount, y.slot, y.withdrawal_credentials.0)
        {
            diffs.push(format!(
                "  pending_deposits[{i}]: pk[0]={} amt={} slot={} vs pk[0]={} amt={} slot={}",
                x.pubkey[0], x.amount, x.slot, y.pubkey[0], y.amount, y.slot
            ));
        }
    }
}

fn diff_scalars(
    diffs: &mut Vec<String>,
    va: &StateWriterView,
    ea: &EpochView,
    vb: &StateWriterView,
    eb: &EpochView,
) {
    if va.slot.state().slot != vb.slot.state().slot {
        diffs.push(format!("  slot: {} vs {}", va.slot.state().slot, vb.slot.state().slot));
    }
    let a_cnt = va.validators.count();
    let b_cnt = vb.validators.count();
    if a_cnt != b_cnt {
        diffs.push(format!("  validator_count: {a_cnt} vs {b_cnt}"));
    }
    let a_epoch = ea.state();
    let b_epoch = eb.state();
    if a_epoch.justification_bits != b_epoch.justification_bits {
        diffs.push(format!(
            "  justification_bits: {:#06b} vs {:#06b}",
            a_epoch.justification_bits, b_epoch.justification_bits
        ));
    }
    if a_epoch.finalized_checkpoint != b_epoch.finalized_checkpoint {
        diffs.push(format!(
            "  finalized_checkpoint: epoch {} vs {}",
            a_epoch.finalized_checkpoint.epoch, b_epoch.finalized_checkpoint.epoch
        ));
    }
    if a_epoch.current_justified_checkpoint != b_epoch.current_justified_checkpoint {
        diffs.push(format!(
            "  current_justified: epoch {} vs {}",
            a_epoch.current_justified_checkpoint.epoch, b_epoch.current_justified_checkpoint.epoch
        ));
    }
    if a_epoch.previous_justified_checkpoint != b_epoch.previous_justified_checkpoint {
        diffs.push(format!(
            "  previous_justified: epoch {} vs {}",
            a_epoch.previous_justified_checkpoint.epoch,
            b_epoch.previous_justified_checkpoint.epoch
        ));
    }
    let a_slot = va.slot.state();
    let b_slot = vb.slot.state();
    if a_slot.earliest_exit_epoch != b_slot.earliest_exit_epoch {
        diffs.push(format!(
            "  earliest_exit_epoch: {} vs {}",
            a_slot.earliest_exit_epoch, b_slot.earliest_exit_epoch
        ));
    }
    if a_slot.exit_balance_to_consume != b_slot.exit_balance_to_consume {
        diffs.push(format!(
            "  exit_balance_to_consume: {} vs {}",
            a_slot.exit_balance_to_consume, b_slot.exit_balance_to_consume
        ));
    }
}

fn diff_validator_columns(
    diffs: &mut Vec<String>,
    va: &StateWriterView,
    vb: &StateWriterView,
    n: usize,
) {
    diff_iter(diffs, n, va.balances.iter(), vb.balances.iter(), |i, av, bv| {
        format!("  balance[{i}]: {av} vs {bv}")
    });
    diff_iter(diffs, n, va.inactivity.iter(), vb.inactivity.iter(), |i, av, bv| {
        format!("  inactivity[{i}]: {av} vs {bv}")
    });
    diff_iter(
        diffs,
        n,
        va.current_participation.iter(),
        vb.current_participation.iter(),
        |i, av, bv| format!("  curr_participation[{i}]: {av:#04x} vs {bv:#04x}"),
    );
    diff_iter(
        diffs,
        n,
        va.previous_participation.iter(),
        vb.previous_participation.iter(),
        |i, av, bv| format!("  prev_participation[{i}]: {av:#04x} vs {bv:#04x}"),
    );
    diff_iter(
        diffs,
        n,
        va.validators.iter_effective_balances(),
        vb.validators.iter_effective_balances(),
        |i, av, bv| format!("  effective_balance[{i}]: {av} vs {bv}"),
    );
    diff_iter(
        diffs,
        n,
        va.validators.iter_exit_epochs(),
        vb.validators.iter_exit_epochs(),
        |i, av, bv| format!("  exit_epoch[{i}]: {av} vs {bv}"),
    );
    diff_iter(
        diffs,
        n,
        va.validators.iter_withdrawable_epochs(),
        vb.validators.iter_withdrawable_epochs(),
        |i, av, bv| format!("  withdrawable_epoch[{i}]: {av} vs {bv}"),
    );
    diff_iter(
        diffs,
        n,
        va.validators.iter_activation_epochs(),
        vb.validators.iter_activation_epochs(),
        |i, av, bv| format!("  activation_epoch[{i}]: {av} vs {bv}"),
    );
    diff_iter(diffs, n, va.validators.iter_slashed(), vb.validators.iter_slashed(), |i, av, bv| {
        format!("  slashed[{i}]: {av} vs {bv}")
    });
}

fn diff_rings(diffs: &mut Vec<String>, va: &StateWriterView, vb: &StateWriterView) {
    diff_iter(
        diffs,
        EPOCHS_PER_SLASHINGS_VECTOR,
        va.slashings.iter(),
        vb.slashings.iter(),
        |i, av, bv| format!("  slashings[{i}]: {av} vs {bv}"),
    );
    diff_iter(
        diffs,
        EPOCHS_PER_HISTORICAL_VECTOR,
        va.randao_mixes.iter(),
        vb.randao_mixes.iter(),
        |i, av, bv| format!("  randao[{i}]: {} vs {}", hex(&av), hex(&bv)),
    );
}

fn diff_latest_execution_payload_header(
    diffs: &mut Vec<String>,
    va: &StateWriterView,
    vb: &StateWriterView,
) {
    let (a, b) = (
        va.slot.state().latest_execution_payload_header,
        vb.slot.state().latest_execution_payload_header,
    );
    let fields: [(&str, &[u8], &[u8]); 7] = [
        ("parent_hash", &a.parent_hash, &b.parent_hash),
        ("state_root", &a.state_root, &b.state_root),
        ("prev_randao", &a.prev_randao, &b.prev_randao),
        ("block_hash", &a.block_hash, &b.block_hash),
        ("transactions_root", &a.transactions_root, &b.transactions_root),
        ("withdrawals_root", &a.withdrawals_root, &b.withdrawals_root),
        ("fee_recipient", &a.fee_recipient, &b.fee_recipient),
    ];
    for (name, x, y) in fields {
        if x != y {
            let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
            diffs.push(format!(
                "  latest_execution_payload_header.{name}: {} vs {}",
                hex(x),
                hex(y)
            ));
        }
    }
    let scalars = [
        ("block_number", a.block_number, b.block_number),
        ("timestamp", a.timestamp, b.timestamp),
        ("blob_gas_used", a.blob_gas_used, b.blob_gas_used),
        ("excess_blob_gas", a.excess_blob_gas, b.excess_blob_gas),
    ];
    for (name, x, y) in scalars {
        if x != y {
            diffs.push(format!("  latest_execution_payload_header.{name}: {x} vs {y}"));
        }
    }
}

fn diff_latest_block_header(diffs: &mut Vec<String>, va: &StateWriterView, vb: &StateWriterView) {
    let alh = va.slot.state().latest_block_header;
    let blh = vb.slot.state().latest_block_header;
    if alh.slot == blh.slot &&
        alh.proposer_index == blh.proposer_index &&
        alh.parent_root == blh.parent_root &&
        alh.state_root == blh.state_root &&
        alh.body_root == blh.body_root
    {
        return;
    }
    diffs.push(format!("  latest_block_header.slot: {} vs {}", alh.slot, blh.slot));
    if alh.body_root != blh.body_root {
        diffs.push(format!(
            "  latest_block_header.body_root: {} vs {}",
            hex(&alh.body_root),
            hex(&blh.body_root)
        ));
    }
    if alh.state_root != blh.state_root {
        diffs.push(format!(
            "  latest_block_header.state_root: {} vs {}",
            hex(&alh.state_root),
            hex(&blh.state_root)
        ));
    }
}

fn diff_proposer_lookahead(diffs: &mut Vec<String>, ea: &EpochView, eb: &EpochView) {
    let a = &ea.state().proposer_lookahead;
    let b = &eb.state().proposer_lookahead;
    if a == b {
        return;
    }
    diff_iter(diffs, a.len(), a.iter().copied(), b.iter().copied(), |i, av, bv| {
        format!("  proposer_lookahead[{i}]: {av} vs {bv}")
    });
}

/// Read a single override without converting unrelated wide YAML scalars.
pub fn config_u64(dir: &Path, key: &str) -> Option<u64> {
    let yaml = fs::read_to_string(dir.join("config.yaml")).ok()?;
    yaml.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))
        .and_then(|value| value.trim().parse().ok())
}

pub fn iter_test_cases(handler_path: &Path) -> Vec<(String, PathBuf)> {
    let cases = discover_test_cases(handler_path);
    // A missing vector must not turn a positive case into a skip or an expected
    // rejection. Each inherited handler has at least one case in pq_variant.mk.
    if let Ok(handler) = handler_path.strip_prefix(preset_tests_dir().join("pq")) {
        let minimal = silver_preset::PRESET_BASE == "minimal";
        let minimum = match handler.to_str().unwrap() {
            "fork/fork" if minimal => 37,
            "fork/fork" => 34,
            "transition/core" => 8,
            "networking/gossip_beacon_attestation" => 5,
            "epoch_processing/attesting_set_update" => {
                if minimal {
                    14
                } else {
                    13
                }
            }
            "epoch_processing/pending_deposits" => 10,
            "epoch_processing/preregistration_expiry" => 6,
            "operations/builder_deposit_request" => 6,
            "operations/builder_preregistration_request" => {
                if minimal {
                    12
                } else {
                    9
                }
            }
            "operations/deposit_request" => 5,
            "operations/parent_execution_payload" => 13,
            "operations/validator_preregistration_request" => {
                if minimal {
                    5
                } else {
                    4
                }
            }
            "operations/voluntary_exit_request" => 11,
            "operations/withdrawal_request" => 7,
            "sanity/blocks" if minimal => 11,
            "sanity/blocks" => 7,
            "sanity/slots" => 2,
            "epoch_processing/justification_and_finalization" => 2,
            "epoch_processing/rewards_and_penalties" => 3,
            "operations/randao" | "operations/proposer_slashing" => 2,
            "operations/attester_slashing" => 4,
            "operations/attestation" if minimal => 11,
            "operations/attestation" => 6,
            "rewards/basic" => 11,
            "rewards/leak" => 13,
            "rewards/random" => 10,
            "rewards/inactivity_scores" => 12,
            _ => 1,
        };
        assert!(
            cases.len() >= minimum,
            "missing Orbit vectors at {}, run make pq PRESETS='mainnet minimal'",
            handler_path.display()
        );
        if handler.starts_with("operations") ||
            handler.starts_with("epoch_processing") ||
            handler.starts_with("sanity") ||
            handler.starts_with("finality")
        {
            for (name, dir) in &cases {
                assert_eq!(
                    dir.join("post.ssz_snappy").is_file(),
                    !name.starts_with("pyspec_tests/invalid_"),
                    "{}: unexpected post-state presence",
                    dir.display()
                );
            }
        }
    }
    cases
}

fn discover_test_cases(handler_path: &Path) -> Vec<(String, PathBuf)> {
    let mut cases = Vec::new();
    let Ok(suites) = fs::read_dir(handler_path) else {
        return cases;
    };
    for suite in suites.flatten() {
        if !suite.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Ok(tests) = fs::read_dir(suite.path()) else {
            continue;
        };
        for test in tests.flatten() {
            if test.file_type().is_ok_and(|t| t.is_dir()) {
                let name = format!(
                    "{}/{}",
                    suite.file_name().to_string_lossy(),
                    test.file_name().to_string_lossy()
                );
                cases.push((name, test.path()));
            }
        }
    }
    cases.sort_by(|a, b| a.0.cmp(&b.0));
    cases
}

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `RUST_LOG`-filtered tracing for a harness run, so the tile's warn/error
/// lines explain a rejection. Idempotent across tests in one binary.
pub fn init_tracing() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
    });
}

pub fn spec_tests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("consensus-spec-tests")
}

pub fn preset_tests_dir() -> PathBuf {
    spec_tests_dir().join("tests").join(silver_preset::PRESET_BASE)
}

/// Parse a `0x`-prefixed 32-byte hex root (fork_choice / sync vectors).
pub fn parse_root(s: &str) -> B256 {
    let h = s.strip_prefix("0x").unwrap_or(s);
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).expect("hex root");
    }
    out
}

/// Snappy-decode a `<stem>.ssz_snappy` object referenced from a steps file.
pub fn case_file(dir: &Path, stem: &str) -> Vec<u8> {
    snappy_decode(&dir.join(format!("{}.ssz_snappy", stem.trim())))
}

/// Anchor a tile on a decomposed EF state with in-memory stub channels, for the
/// fork_choice / sync vector harnesses. Genesis-relative time is driven by the
/// harness via `ef_tick`; weak-subjectivity is skipped (the anchor is the test
/// genesis).
pub fn ef_tile(state: silver_beacon_state_data::BeaconState) -> BeaconStateTile {
    // Fixtures are generated with the fork under test active from genesis,
    // and they sit in the first epochs: a block signature is verified against
    // the fork version the config says is active at the block's epoch.
    let mut spec = SpecConfig { fulu_fork_epoch: 0, ..SpecConfig::reference() };
    if state.is_finalized_post_gloas() {
        spec.gloas_fork_epoch = 0;
    }
    match state.finalized_fork() {
        ForkName::Pq => spec = pq_config(),
        ForkName::Heze => spec.heze_fork_epoch = 0,
        _ => {}
    }
    ef_tile_with_spec(state, spec)
}

/// Replay blocks with placeholder signatures from a `bls_setting: 2` case.
/// The normal import path still checks RANDAO and the block's state root.
pub fn apply_preverified_block(
    cfg: &SpecConfig,
    pre: &mut LoadedState,
    layout: silver_common::SignedBlockLayout,
    block: &[u8],
    body: silver_beacon_state_data::BodyOffsets<'_>,
) -> Result<(), silver_beacon_state::Error> {
    use silver_beacon_state_data::{
        BeaconBlockHeader, SLOTS_PER_EPOCH, hash_tree_root_block_header,
    };
    use silver_common::ssz_hash::HashedBody;
    use stf::{BlockInput, BlockVotes, ShufflingRef, StfScratch};
    let HashedBody { root: body_root, fork } = HashedBody::of(&body);
    let header = BeaconBlockHeader {
        slot: layout.slot(block),
        proposer_index: layout.proposer_index(block),
        parent_root: layout.parent_root(block),
        state_root: layout.state_root(block),
        body_root,
    };
    let mut writer = pre.bs.fork_writer(pre.state_id);
    let mut scratch = StfScratch::new(0);
    stf::process_slots(cfg, &mut writer, header.slot, &mut scratch);
    let (mut current, mut previous) = (Vec::new(), Vec::new());
    let shuffling = ShufflingRef::build(
        &writer.read(),
        header.slot / SLOTS_PER_EPOCH,
        &mut current,
        &mut previous,
    );
    let input = BlockInput {
        header: &header,
        block_root: hash_tree_root_block_header(&header),
        body,
        fork,
        shuffling: &shuffling,
    };
    stf::apply_block(cfg, &mut writer, &input, &mut scratch, None, &mut BlockVotes::default())?;
    pre.state_id = writer.commit();
    Ok(())
}
