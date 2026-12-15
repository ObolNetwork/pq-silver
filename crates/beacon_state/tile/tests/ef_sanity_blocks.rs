#![cfg(feature = "ef_tests")]

use std::{fs, path::PathBuf};

mod ef_common;

use ef_common::{
    compare_states, iter_test_cases, load_state, loader_for, pq_config, preset_tests_dir,
    snappy_decode,
};
use silver_beacon_state::stf::{self, BlockInput, BlockVotes, ShufflingRef, StfScratch};
use silver_beacon_state_data::{
    B256, BeaconBlockHeader, BeaconState, BlockBodyError, BodyFork, BodyOffsets, OperationKind,
    SLOTS_PER_EPOCH, SpecConfig, hash_tree_root_block_header,
};
use silver_common::{
    ForkName, SignedBlockLayout,
    merkle::hash_uint64_vector,
    ssz_hash::HashedBody,
    ssz_view::{AttestationPqView, SignedBeaconBlockView, variable_list_items},
};
use silver_config::{BootSource, Network};

#[test]
fn fulu_sanity_blocks() {
    sanity_blocks_fork("fulu", SpecConfig::reference());
}

#[test]
fn gloas_sanity_blocks() {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    sanity_blocks_fork("gloas", cfg);
}

#[test]
fn heze_sanity_blocks() {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    cfg.heze_fork_epoch = 0;
    sanity_blocks_fork("heze", cfg);
}

#[test]
fn pq_sanity_blocks() {
    sanity_blocks_fork("pq", pq_config());
}

fn orbit_case() -> PathBuf {
    preset_tests_dir().join("pq/sanity/blocks/orb_devnet_0/late_mixed_vote")
}

#[test]
fn pq_genesis_round_trip() {
    let dir = orbit_case();
    let roots: std::collections::BTreeMap<String, String> =
        serde_yml::from_str(&fs::read_to_string(dir.join("roots.yaml")).expect("run make pq"))
            .unwrap();
    let root = |key: &str| ef_common::parse_root(&roots[key]);
    let network = Network::Devnet(dir.clone());
    let cfg = network.spec().expect("load the reference config.yaml");
    assert_eq!(cfg.terminal_total_difficulty, SpecConfig::reference().terminal_total_difficulty);
    assert_eq!(network.boot_source().unwrap(), BootSource::Genesis(dir.join("genesis.ssz")));
    let bytes = ef_common::case_file(&dir, "pre");
    let mut bs = BeaconState::from_checkpoint(&bytes, &cfg, &[])
        .expect("decode Orbit genesis by fork version");
    assert_eq!(bs.finalized_fork(), ForkName::Pq);
    let mut encoded = Vec::with_capacity(bs.ssz_len());
    bs.encode_ssz(&mut encoded).unwrap();
    assert!(encoded == bytes, "Orbit genesis SSZ round trip failed");
    silver_beacon_state::genesis::validate_pq_genesis(&mut bs, &cfg)
        .expect("initial core, orbit draws, proposer and PTC duties match the pinned spec");
    let sid = bs.roll_fresh();
    let rv = bs.read_view(sid);
    assert_eq!(rv.slot.state().slot, 0);
    assert_eq!(rv.validators.count(), 24_000);
    let tail = rv.epoch.pq_tail();
    assert_eq!(tail.core_entry_balance, 0);
    for epoch in 0..=1 {
        let set = tail.get(epoch).unwrap();
        assert_eq!(set.core.len(), 7168);
        assert!(set.core.iter().all(|index| index / 25 % 3 == 0));
        assert_eq!(set.orbit.len(), 1024);
        assert_eq!(set.orbit_candidate_count, 16_832);
        let mut buf = Vec::new();
        let shuffling = stf::EpochShuffling::from_state(&rv, epoch, &mut buf);
        if silver_preset::PRESET_BASE == "mainnet" {
            assert_eq!(shuffling.committees_per_slot, 2);
        }
        let mut duties: Vec<_> = set.indices().collect();
        duties.sort_unstable();
        buf.sort_unstable();
        assert!(duties == buf, "epoch {epoch} shuffling has incorrect membership");
    }
    assert_eq!(
        hash_tree_root_block_header(&rv.slot.state().latest_block_header),
        root("genesis_header")
    );
    assert_eq!(
        hash_uint64_vector(&rv.epoch.state().proposer_lookahead),
        root("proposer_lookahead")
    );
    assert_eq!(rv.epoch.ptc_window().hash_root(), root("ptc_window"));
    assert_eq!(silver_beacon_state::ssz_hash::hash_tree_root_state(&rv), root("genesis"));
    let block = ef_common::case_file(&dir, "blocks_0");
    let layout = SignedBlockLayout::of(&cfg, &block).unwrap();
    assert_eq!(layout, SignedBlockLayout::Pq);
    assert_eq!(layout.slot(&block), 3);
    let genesis =
        silver_beacon_state::genesis::signed_genesis_block(rv.slot.state(), root("genesis"))
            .unwrap();
    assert_eq!(layout.block_root(&genesis), layout.parent_root(&block));
    assert_eq!(layout.block_root(&block), root("block"));
    assert_eq!(layout.state_root(&block), root("post"));
    let body = BodyOffsets::validated(layout.body(&block), BodyFork::Pq).unwrap();
    let mut votes = variable_list_items(body.attestations().unwrap());
    let vote = votes.next().unwrap();
    assert!(votes.next().is_none());
    assert_eq!(AttestationPqView::data(vote).slot(), 1);
    assert_eq!(AttestationPqView::signatures(vote).len(), 2);

    // Every edited entry stays in validator range. A bounds check alone
    // would miss a wrong lookahead or a nonempty previous PTC epoch.
    let flip_ptc = |bs: &mut BeaconState, row: usize| {
        let mut window = silver_beacon_state_data::gloas::zeroed_ptc_window();
        window.copy_from_slice(bs.epoch.finalized_view().ptc_window().committees());
        window[row][0] ^= 1;
        let mut epoch = bs.epoch.roll_fresh();
        epoch.set_ptc_window(window);
        let changed = epoch.commit();
        bs.epoch.finalize(changed, &[changed]);
    };
    for row in [0, SLOTS_PER_EPOCH as usize, 2 * SLOTS_PER_EPOCH as usize] {
        flip_ptc(&mut bs, row);
        let error = silver_beacon_state::genesis::validate_pq_genesis(&mut bs, &cfg).unwrap_err();
        assert!(error.to_string().contains("PTC window"));
        flip_ptc(&mut bs, row);
    }
    let mut epoch = bs.epoch.roll_fresh();
    epoch.state_mut().proposer_lookahead[SLOTS_PER_EPOCH as usize] ^= 1;
    let changed = epoch.commit();
    bs.epoch.finalize(changed, &[changed]);
    let error = silver_beacon_state::genesis::validate_pq_genesis(&mut bs, &cfg).unwrap_err();
    assert!(error.to_string().contains("proposer lookahead mismatch at epoch 1"));
}

#[test]
fn pq_rejects_invalid_signatures() {
    use silver_beacon_state::{Error, error::AttestationError};

    let dir = orbit_case();
    let cfg = pq_config();
    let reject = |name| {
        let mut pre = loader_for("pq")(&dir.join("pre.ssz_snappy"));
        let block = ef_common::case_file(&dir, name);
        let mut fork = pre.bs.fork_writer(pre.state_id);
        stf::apply_signed_block_debug(&cfg, &mut fork, &block).expect_err(name)
    };
    assert!(matches!(reject("bad_proposer"), Error::InvalidBlockSig));
    assert!(matches!(
        reject("swapped_votes"),
        Error::InvalidAttestation(AttestationError::BadSignature)
    ));
}

/// A proposer fills `state_root` from `post_state_root_unchecked`; every
/// accepted block's root must come out of it unchanged. `random` and
/// `finality` blocks carry the operations a packed body will.
#[test]
fn fulu_state_roots_match_the_proposal_path() {
    let cfg = SpecConfig::reference();
    for suite in ["sanity/blocks", "random/random", "finality/finality"] {
        let base = preset_tests_dir().join("fulu").join(suite);
        let mut checked = 0;
        for (name, dir) in &iter_test_cases(&base) {
            if !dir.join("post.ssz_snappy").exists() {
                continue;
            }
            let mut pre = load_state(&dir.join("pre.ssz_snappy"));
            for i in 0.. {
                let path = dir.join(format!("blocks_{i}.ssz_snappy"));
                if !path.exists() {
                    break;
                }
                let block = snappy_decode(&path);
                let expected = *SignedBeaconBlockView::state_root(&block);
                let got = proposal_state_root(&cfg, &mut pre, &block);
                assert_eq!(got, Ok(expected), "{suite}/{name}: block {i}");
                pre.apply_block(&cfg, &block).unwrap();
                checked += 1;
            }
        }
        assert!(checked > 0, "{suite}: no blocks ran");
        eprintln!("{suite}: {checked} blocks match the proposal path");
    }
}

fn proposal_state_root(
    cfg: &SpecConfig,
    pre: &mut ef_common::LoadedState,
    block: &[u8],
) -> Result<B256, String> {
    let slot = SignedBeaconBlockView::slot(block);
    let body = SignedBeaconBlockView::body(block);
    let offsets = BodyOffsets::validated(body, BodyFork::Fulu).map_err(|e| e.to_string())?;
    let HashedBody { root: body_root, fork } = HashedBody::of(&offsets);
    let header = BeaconBlockHeader {
        slot,
        proposer_index: SignedBeaconBlockView::proposer_index(block),
        parent_root: *SignedBeaconBlockView::parent_root(block),
        state_root: [0; 32],
        body_root,
    };

    let mut scratch = StfScratch::new(0);
    let mut writer = pre.bs.fork_writer(pre.state_id);
    let epoch = slot / SLOTS_PER_EPOCH;
    if writer.view.slot.state().slot < epoch * SLOTS_PER_EPOCH {
        stf::process_slots(cfg, &mut writer, epoch * SLOTS_PER_EPOCH, &mut scratch);
    }
    let (mut current, mut previous) = (Vec::new(), Vec::new());
    let shuffling = ShufflingRef::build(&writer.read(), epoch, &mut current, &mut previous);
    let input = BlockInput {
        header: &header,
        block_root: [0; 32],
        body: offsets,
        fork,
        shuffling: &shuffling,
    };
    let mut votes = BlockVotes::default();
    stf::post_state_root_unchecked(cfg, &mut writer, &input, &mut scratch, &mut votes)
        .map_err(|e| e.to_string())
}

/// Upstream marks the budget and proposer eligibility cases with
/// `bls_setting: 2` and supplies placeholder XMSS signatures. Exercise the
/// preverified import path for those fixtures only, checking the exact
/// rejection for every over-budget block. RANDAO and state roots still apply.
fn apply_unsigned_pq_fixture(
    cfg: &SpecConfig,
    pre: &mut ef_common::LoadedState,
    block: &[u8],
) -> Result<(), String> {
    let layout = SignedBlockLayout::Pq;
    let body = match BodyOffsets::validated(layout.body(block), BodyFork::Pq) {
        Ok(body) => body,
        Err(
            error @ BlockBodyError::OperationCountOutOfBounds {
                op: OperationKind::AttestationSignatures | OperationKind::AttesterSlashingSignatures,
                ..
            },
        ) => return Err(error.to_string()),
        Err(error) => panic!("unexpected failure in unsigned PQ fixture: {error}"),
    };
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
    stf::apply_block(cfg, &mut writer, &input, &mut scratch, None, &mut BlockVotes::default())
        .expect("an unsigned PQ fixture within the stateless budgets must transition");
    pre.state_id = writer.commit();
    Ok(())
}

fn sanity_blocks_fork(fork: &str, cfg: SpecConfig) {
    let base = preset_tests_dir().join(format!("{fork}/sanity/blocks"));
    let cases = iter_test_cases(&base);
    if cases.is_empty() {
        eprintln!("sanity_blocks[{fork}]: no test cases, skipping");
        return;
    }
    let loader = loader_for(fork);

    let mut pass = 0;
    let mut fail = 0;
    let skip = 0;
    for (name, dir) in &cases {
        let cfg =
            if fork == "pq" { Network::Devnet(dir.clone()).spec().unwrap() } else { cfg.clone() };
        let unsigned = if fork == "pq" {
            let meta: serde_yml::Value =
                serde_yml::from_str(&fs::read_to_string(dir.join("meta.yaml")).unwrap()).unwrap();
            meta["bls_setting"].as_u64() == Some(2)
        } else {
            false
        };
        let pre_path = dir.join("pre.ssz_snappy");
        let post_path = dir.join("post.ssz_snappy");
        let expect_failure = !post_path.exists();

        // Count block files.
        let mut block_count = 0;
        while dir.join(format!("blocks_{block_count}.ssz_snappy")).exists() {
            block_count += 1;
        }
        if block_count == 0 {
            // Try meta.yaml for block count.
            if let Ok(meta) = fs::read_to_string(dir.join("meta.yaml")) {
                for line in meta.lines() {
                    if let Some(n) = line.strip_prefix("blocks_count:") {
                        block_count = n.trim().parse().unwrap_or(0);
                    }
                }
            }
        }

        let mut pre = loader(&pre_path);

        let mut block_rejected = false;
        for i in 0..block_count {
            let block_ssz = snappy_decode(&dir.join(format!("blocks_{i}.ssz_snappy")));
            let result = if unsigned {
                apply_unsigned_pq_fixture(&cfg, &mut pre, &block_ssz)
            } else {
                pre.apply_block(&cfg, &block_ssz)
            };
            if let Err(reason) = result {
                if !expect_failure {
                    eprintln!("{name}: block {i}: {reason}");
                }
                block_rejected = true;
                break;
            }
        }

        if expect_failure {
            if block_rejected {
                pass += 1;
            } else {
                fail += 1;
                eprintln!("{name}: expected rejection but all blocks accepted");
            }
            continue;
        }

        if block_rejected {
            fail += 1;
            continue;
        }

        let mut post = loader(&post_path);
        let diffs = compare_states(name, &mut pre, &mut post);
        if diffs.is_empty() {
            pass += 1;
        } else {
            fail += 1;
            for d in &diffs {
                eprintln!("{d}");
            }
        }
    }
    eprintln!("sanity_blocks[{fork}]: {pass} passed, {fail} failed, {skip} skipped");
    assert_eq!(fail, 0, "sanity_blocks[{fork}]: {fail} test(s) failed");
}
