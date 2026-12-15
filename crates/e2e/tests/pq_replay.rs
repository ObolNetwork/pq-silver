//! See the Orbit replay instructions in `kurtosis/README.md`.

use std::{env, fs, path::PathBuf, thread};

use silver_beacon_state::{Feedback, stf::EpochShuffling, tile::ef_tile_with_spec};
use silver_beacon_state_data::BeaconState;
use silver_common::test_util::ShmemDir;
use silver_e2e::pq_replay::{fixture::PqFixture, synth::SynthPlan};
use silver_preset::PRESET_BASE;
use snap::raw::Decoder;

#[test]
#[ignore = "requires Orbit genesis metadata or generated PQ EF vectors"]
fn signed_votes_replay_through_gossip() {
    let dir = ShmemDir::new().unwrap();
    let metadata = env::var_os("SILVER_PQ_METADATA").map(PathBuf::from).unwrap_or_else(|| {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../beacon_state/tile/consensus-spec-tests/tests")
            .join(PRESET_BASE)
            .join("pq/sanity/blocks/orb_devnet_0/late_mixed_vote");
        let compressed =
            fs::read(fixture.join("pre.ssz_snappy")).expect("generate the PQ vectors first");
        let genesis = Decoder::new().decompress_vec(&compressed).unwrap();
        fs::write(dir.path().join("genesis.ssz"), genesis).unwrap();
        fs::copy(fixture.join("config.yaml"), dir.path().join("config.yaml")).unwrap();
        dir.path().to_path_buf()
    });
    let plan = SynthPlan {
        metadata,
        out: dir.path().join("votes"),
        slots: 1..=2,
        threads: thread::available_parallelism().map_or(1, |n| n.get().min(12)),
    };
    plan.run().unwrap();
    let PqFixture { spec, state, slots } = PqFixture::load(&plan.out).unwrap();
    assert!(slots.iter().map(|slot| slot.slot).eq(plan.slots));
    assert_eq!(
        fs::read(plan.metadata.join("config.yaml")).unwrap(),
        fs::read(plan.out.join("config.yaml")).unwrap()
    );
    let mut state = BeaconState::from_checkpoint(&state, &spec, &[]).unwrap();
    let mut shuffled = Vec::new();
    let shuffling = EpochShuffling::from_state(&state.fresh_fork_writer().read(), 0, &mut shuffled);
    let slot_ms = spec.slot_duration_ms();
    let mut tile = ef_tile_with_spec(state, spec);
    let mut accepted = 0;
    for mut slot in slots {
        tile.ef_tick(slot.slot * slot_ms);
        let singles = slot.singles(&shuffling).unwrap();
        if slot.votes.len() > 1 {
            slot.votes.swap(0, 1);
            assert!(slot.singles(&shuffling).is_err());
        }
        let Some(mut corrupt) = singles.first().copied() else {
            continue;
        };
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(matches!(tile.ef_gossip_attestation(&corrupt, 0), Feedback::Reject {
            reason: "attestation bad signature",
            ..
        }));
        for single in singles {
            assert_eq!(tile.ef_gossip_attestation(&single, 0), Feedback::Accept);
            accepted += 1;
        }
    }
    assert!(accepted > 0);
    println!(
        "Replayed {accepted} signed votes. Committees per slot = {}",
        shuffling.committees_per_slot
    );
}
