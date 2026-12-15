use rustc_hash::FxHashSet;
use silver_beacon_state_data::{
    Epoch, SLOTS_PER_EPOCH, ShufflingId, Slot, StateReadView, committee_at_position,
};

use crate::{
    ctx::ApiCtx,
    http::{response::Response, router::Request},
    validator::{
        duties::{duty_epoch, head_state_lags_boundary, requested_indices},
        shufflings::Shuffling,
    },
};

pub(crate) fn post_attester_duties(req: &Request<'_>, ctx: &ApiCtx, resp: &mut Response<'_>) {
    let Some(epoch) = duty_epoch(req, ctx, resp) else {
        return;
    };
    let Some(indices) = requested_indices(req, resp) else {
        return;
    };
    let is_pq = ctx.spec.is_pq_at(epoch);
    let result = resp.try_json_body(|json| {
        ctx.read_state(|view| {
            json.restart();
            if head_state_lags_boundary(&view, epoch) {
                return Err((503, "the head state has not crossed the epoch boundary yet"));
            }
            let state_epoch = view.slot.current_epoch();
            if epoch < state_epoch || epoch > state_epoch + 1 {
                return Err((
                    400,
                    "attester duties cover the head state's epoch and the one after it",
                ));
            }
            if view.slot.state().latest_block_root != ctx.node_status.head_root {
                return Err((503, "the head is changing"));
            }
            let Some(id) = ShufflingId::from_state(&view, epoch) else {
                return Err((503, "the shuffling's dependent root is unavailable"));
            };
            let Some(shuffling) = ctx.shufflings.get(id) else {
                return Err((503, "the head state's shuffling for this epoch has not been posted"));
            };
            let attesting_set = if is_pq {
                let Some(set) = view.epoch.pq_tail().get(epoch) else {
                    return Err((503, "the epoch's attesting set is unavailable"));
                };
                // The core is in rank order. Index it once for a whole registry request.
                Some(set.indices().collect::<FxHashSet<_>>())
            } else {
                None
            };
            let duties = indices.iter().filter_map(|&validator_index| {
                if let Some(set) = &attesting_set {
                    let index = u32::try_from(validator_index).ok()?;
                    if !set.contains(&index) {
                        return None;
                    }
                }
                AttesterDuty::read(&view, shuffling, epoch, validator_index)
            });
            json.attester_duties(id.dependent_root, ctx.node_status.execution_optimistic(), duties);
            Ok(())
        })
    });
    if let Err((code, message)) = result {
        resp.error(code, message);
    }
}

pub(crate) struct AttesterDuty<'a> {
    pub(crate) pubkey: &'a [u8],
    pub(crate) validator_index: u64,
    pub(crate) committee_index: u64,
    pub(crate) committee_length: u64,
    pub(crate) committees_at_slot: u64,
    pub(crate) validator_committee_index: u64,
    pub(crate) slot: Slot,
}

impl<'a> AttesterDuty<'a> {
    /// `None` for an index the epoch's shuffling does not place.
    fn read(
        view: &'a StateReadView<'_>,
        shuffling: &Shuffling,
        epoch: Epoch,
        validator_index: u64,
    ) -> Option<Self> {
        let committees_at_slot = shuffling.committees_per_slot();
        let position = shuffling.position(validator_index)? as usize;
        let index =
            usize::try_from(validator_index).ok().filter(|&ix| ix < view.validators.count())?;
        let committee =
            committee_at_position(shuffling.shuffled_len(), committees_at_slot, position);
        let slot = epoch * SLOTS_PER_EPOCH + committee.slot_in_epoch;
        Some(Self {
            pubkey: view.validators.scheme().public_key(view.validators.pubkey(index)),
            validator_index,
            committee_index: committee.committee_index as u64,
            committee_length: committee.members.len() as u64,
            committees_at_slot: committees_at_slot as u64,
            validator_committee_index: (position - committee.members.start) as u64,
            slot,
        })
    }
}

#[cfg(test)]
mod tests {
    use silver_beacon_state_data::{
        BeaconBlockHeader, BeaconState, BeaconStateOwner, EpochState, EpochStateFinalized,
        FinalizedValidators, Fork, HashFormat, PROPOSER_LOOKAHEAD_SIZE, SlotState,
        SlotStateFinalized, SlotStateGroup, SpecConfig, StateId, ValSeed, ValidatorsGroup,
        committee_range, committees_per_slot, pq::IZAR_FORK_VERSION, pq_variant::AttestingSet,
    };
    use silver_common::{
        SyncUpdate,
        ssz_view::{MAX_COMMITTEES_PER_SLOT, VRF_NODE_SIZE, XMSS_PUBKEY_SIZE},
    };

    use super::*;
    use crate::{
        ctx::test_ctx,
        testing::{
            answer, block_roots_ring, field, indices_body, json, posting, pubkey, request,
            ring_root, status_code,
        },
        validator::shufflings::PostedShufflings,
    };

    const ACTIVE: u64 = 8192;
    const STATE_EPOCH: u64 = 300;
    const STATE_SLOT: u64 = STATE_EPOCH * SLOTS_PER_EPOCH + 5;

    /// The posted order for `epoch`: the active set reversed, rotated by the
    /// epoch so the two epochs differ.
    fn posted_order(epoch: u64) -> Vec<u32> {
        (0..ACTIVE as u32).rev().map(|i| (i + epoch as u32) % ACTIVE as u32).collect()
    }

    fn posted_bytes(epoch: u64) -> Vec<u8> {
        posted_order(epoch).iter().flat_map(|i| i.to_le_bytes()).collect()
    }

    /// `ACTIVE` validators plus one the request may name that no committee
    /// holds, with the shufflings of the state's epoch and the next posted.
    fn ctx() -> ApiCtx {
        ctx_with_owner(&SpecConfig::mainnet()).0
    }

    fn ctx_with_owner(spec: &SpecConfig) -> (ApiCtx, BeaconStateOwner, StateId) {
        ctx_at(spec, STATE_SLOT)
    }

    fn ctx_at(spec: &SpecConfig, state_slot: Slot) -> (ApiCtx, BeaconStateOwner, StateId) {
        let state_epoch = state_slot / SLOTS_PER_EPOCH;
        let seeds: Vec<_> =
            (0..=ACTIVE).map(|i| ValSeed { pubkey: pubkey(i), ..ValSeed::default() }).collect();
        let mut state = BeaconState::for_test(EpochStateFinalized::default(), &seeds, state_slot);
        state.immutable.pq_fork_epoch = spec.pq_fork_epoch;
        state.slot_states = SlotStateGroup::new(SlotStateFinalized::new(SlotState {
            slot: state_slot,
            latest_block_header: BeaconBlockHeader { slot: state_slot - 2, ..Default::default() },
            ..Default::default()
        }));
        state.block_roots = block_roots_ring(state_slot);

        let mut owner = BeaconStateOwner::new(state);
        let anchor = owner.roll_fresh();
        owner.publish_state_id(anchor);
        let mut ctx = test_ctx(spec, owner.reader());
        ctx.node_status.target = Some(SyncUpdate::Following);
        for epoch in [state_epoch, state_epoch + 1] {
            let id = ctx.read_state(|view| ShufflingId::from_state(&view, epoch).unwrap());
            ctx.shufflings.record(id, &posted_bytes(epoch));
        }
        (ctx, owner, anchor)
    }

    fn post(ctx: &ApiCtx, epoch: &str, body: &str) -> Vec<u8> {
        answer(ctx, &posting(&format!("/eth/v1/validator/duties/attester/{epoch}"), body))
    }

    fn orbit_at(fork_epoch: Epoch) -> (ApiCtx, BeaconStateOwner, StateId) {
        let spec = SpecConfig {
            pq_fork_epoch: fork_epoch,
            heze_fork_epoch: 1,
            gloas_fork_epoch: 0,
            ..SpecConfig::mainnet()
        };
        let epoch = EpochStateFinalized::from_state(EpochState {
            fork: Fork {
                previous_version: IZAR_FORK_VERSION,
                current_version: IZAR_FORK_VERSION,
                epoch: fork_epoch,
            },
            proposer_lookahead: [3; PROPOSER_LOOKAHEAD_SIZE],
            ..Default::default()
        });
        let seeds: Vec<_> =
            (0..4).map(|_| ValSeed { activation_epoch: 0, ..Default::default() }).collect();
        let slot = fork_epoch * SLOTS_PER_EPOCH;
        let mut state = BeaconState::for_test(epoch, &seeds, slot);
        state.block_roots = block_roots_ring(slot);
        let mut records = Vec::new();
        for index in 0..4 {
            records.push(0);
            records.extend_from_slice(&[index + 1; XMSS_PUBKEY_SIZE]);
            records.extend_from_slice(&[index + 5; VRF_NODE_SIZE]);
            records.extend_from_slice(&[0; 20]);
            records.extend_from_slice(&32_000_000_000u64.to_le_bytes());
            records.extend_from_slice(&32_000_000_000u64.to_le_bytes());
            records.push(0);
            for epoch in [0, 0, u64::MAX, u64::MAX] {
                records.extend_from_slice(&epoch.to_le_bytes());
            }
        }
        state.validators = ValidatorsGroup::new(
            FinalizedValidators::try_new_xmss(&records).unwrap(),
            HashFormat::Progressive,
        );
        state.immutable.pq_fork_epoch = fork_epoch;
        let mut owner = BeaconStateOwner::new(state);
        let anchor = owner.roll_fresh();
        let mut fork = owner.apply_block_view(anchor);
        let mut epoch = fork.epoch.roll_fresh();
        for (number, core, orbit) in [(0, 1, 2), (1, 2, 0)] {
            epoch.pq_tail_mut().set(AttestingSet {
                epoch: fork_epoch + number,
                core: vec![core],
                orbit: vec![orbit],
                orbit_candidate_count: 3,
            });
        }
        fork.epoch_idx = Some(epoch.commit());
        let head = fork.commit();
        owner.publish_state_id(head);
        let mut ctx = test_ctx(&spec, owner.reader());
        for number in [fork_epoch, fork_epoch + 1] {
            let id = ctx.read_state(|view| ShufflingId::from_state(&view, number).unwrap());
            // Include every validator to exercise the independent eligibility check.
            ctx.shufflings.record(id, &(0..4u32).flat_map(u32::to_le_bytes).collect::<Vec<_>>());
        }
        (ctx, owner, head)
    }

    #[test]
    fn head_validator_waits_for_the_advanced_registry() {
        let (mut ctx, _owner, _) = orbit_at(5);
        let start = ctx.spec.pq_fork_epoch * SLOTS_PER_EPOCH;
        let (mut heze, _owner, _) = ctx_at(&ctx.spec, start - 1);
        let req = request("GET", "/eth/v1/beacon/states/head/validators/1");
        heze.node_status.wall_slot = start - 1;
        assert_eq!(status_code(&answer(&heze, &req)), "200");
        heze.node_status.wall_slot = start;
        assert_eq!(status_code(&answer(&heze, &req)), "503");
        ctx.node_status.wall_slot = start;
        assert_eq!(status_code(&answer(&ctx, &req)), "200");
    }

    #[test]
    fn izar_duties_open_at_the_wall_epoch() {
        let (mut ctx, _owner, _) = orbit_at(5);
        let start = ctx.spec.pq_fork_epoch * SLOTS_PER_EPOCH;
        for (slot, expected) in [(start - 1, "400"), (start, "200")] {
            ctx.node_status.wall_slot = slot;
            for req in [
                request("GET", "/eth/v1/validator/duties/proposer/5"),
                request("GET", "/eth/v2/validator/duties/proposer/5"),
                posting("/eth/v1/validator/duties/attester/5", r#"["1"]"#),
                posting("/eth/v1/validator/duties/ptc/5", r#"["1"]"#),
            ] {
                let response = answer(&ctx, &req);
                assert_eq!(
                    status_code(&response),
                    expected,
                    "{}",
                    String::from_utf8_lossy(&response)
                );
            }
        }
    }

    #[test]
    fn pq_orbit_duties_follow_the_epoch_and_branch_but_proposers_use_lookahead() {
        let (mut ctx, mut owner, head) = orbit_at(0);
        let requested = indices_body([0, 1, 2, 3, 4_294_967_297].into_iter());
        for (epoch, expected) in [("0", [1, 2]), ("1", [0, 2])] {
            let response = json(&post(&ctx, epoch, &requested));
            let duties = response["data"].as_array().unwrap();
            assert!(duties.iter().map(|d| field(d, "validator_index")).eq(expected));
            for (index, duty) in expected.into_iter().zip(duties) {
                assert_eq!(duty["pubkey"], format!("0x{}", hex::encode([index as u8 + 1; 40])));
            }
        }
        let proposers = json(&answer(&ctx, &request("GET", "/eth/v1/validator/duties/proposer/0")));
        let duties = proposers["data"].as_array().unwrap();
        assert_eq!(duties.len(), SLOTS_PER_EPOCH as usize - 1);
        assert!(duties.iter().all(|d| d["validator_index"] == "3"));
        assert_eq!(duties[0]["pubkey"], format!("0x{}", "04".repeat(40)));

        let mut fork = owner.apply_block_view(head);
        let mut epoch = fork.epoch.roll_fresh();
        epoch.pq_tail_mut().set(AttestingSet {
            epoch: 0,
            core: vec![3],
            orbit: vec![0],
            orbit_candidate_count: 3,
        });
        fork.epoch_idx = Some(epoch.commit());
        let branch = fork.commit();
        owner.publish_state_id(branch);
        assert_eq!(status_code(&post(&ctx, "0", &requested)), "503");
        let id = ctx.read_state(|view| ShufflingId::from_state(&view, 0).unwrap());
        ctx.shufflings.record(id, &[3u32.to_le_bytes(), 0u32.to_le_bytes()].concat());
        let response = json(&post(&ctx, "0", &requested));
        let duties = response["data"].as_array().unwrap();
        assert!(duties.iter().map(|d| field(d, "validator_index")).eq([0, 3]));
    }

    #[test]
    fn pq_orbit_genesis_looks_up_the_unpadded_key_and_reports_its_vrf_root() {
        let (ctx, ..) = orbit_at(0);
        let key = format!("0x{}", "02".repeat(40));
        let path = format!("/eth/v1/beacon/states/head/validators/{key}");
        let response = json(&answer(&ctx, &request("GET", &path)));
        assert_eq!(response["data"]["index"], "1");
        let validator = &response["data"]["validator"];
        assert_eq!(validator["pubkey"], format!("0x{}{}", "00".repeat(8), "02".repeat(40)));
        assert_eq!(validator["vrf_root"], format!("0x{}", "06".repeat(40)));
        assert_eq!(validator["version"], "0");
        assert_eq!(validator["execution_address"], format!("0x{}", "00".repeat(20)));
        assert_eq!(validator["max_effective_balance"], "32000000000");
        assert!(validator.get("withdrawal_credentials").is_none());
        let identity = json(&answer(&ctx, &request("GET", "/eth/v1/node/identity")));
        let metadata = &identity["data"]["metadata"];
        assert_eq!(metadata["attnets"], "0x0000000000000000");
        assert!(metadata.get("syncnets").is_none());
    }

    /// Every posted validator sits in exactly one committee of the epoch, at
    /// the position the posted order gives it, and the unposted one in none.
    #[test]
    fn duties_follow_the_posted_shuffling_for_both_epochs() {
        let ctx = ctx();
        for epoch in [STATE_EPOCH, STATE_EPOCH + 1] {
            let body = json(&post(&ctx, &epoch.to_string(), &indices_body(0..=ACTIVE)));
            let duties = body["data"].as_array().unwrap();
            assert_eq!(duties.len(), ACTIVE as usize);

            let order = posted_order(epoch);
            let per_slot = committees_per_slot(order.len(), MAX_COMMITTEES_PER_SLOT);
            let mut seen = vec![false; ACTIVE as usize];
            for duty in duties {
                let index = field(duty, "validator_index");
                let slot = field(duty, "slot");
                assert_eq!(slot / SLOTS_PER_EPOCH, epoch);
                let committee = &order[committee_range(
                    order.len(),
                    per_slot,
                    slot,
                    field(duty, "committee_index") as usize,
                )];
                assert_eq!(
                    committee[field(duty, "validator_committee_index") as usize],
                    index as u32
                );
                assert_eq!(field(duty, "committee_length") as usize, committee.len());
                assert_eq!(field(duty, "committees_at_slot") as usize, per_slot);
                assert_eq!(
                    duty["pubkey"].as_str().unwrap(),
                    format!("0x{}", hex::encode(pubkey(index)))
                );
                assert!(!std::mem::replace(&mut seen[index as usize], true), "{index} twice");
            }
            assert!(seen.iter().all(|&once| once));

            let expected = ring_root((epoch - 1) * SLOTS_PER_EPOCH - 1);
            assert_eq!(body["dependent_root"], format!("0x{}", hex::encode(expected)));
            assert_eq!(body["execution_optimistic"], false);
        }
    }

    #[test]
    fn only_the_requested_validators_answer_and_unknown_indices_are_dropped() {
        let ctx = ctx();
        let body = json(&post(&ctx, &STATE_EPOCH.to_string(), "[\"7\",\"7\",\"42\",\"9999\"]"));
        let mut indices: Vec<_> =
            body["data"].as_array().unwrap().iter().map(|d| field(d, "validator_index")).collect();
        indices.sort_unstable();
        assert_eq!(indices, [7, 42]);
    }

    /// An epoch the head state will never cover is a 400; one it covers but
    /// has not posted yet is the 503 that asks the client back.
    #[test]
    fn epochs_off_the_window_are_400_and_unposted_ones_503() {
        let ctx = ctx();
        for epoch in [STATE_EPOCH - 1, STATE_EPOCH + 2] {
            assert_eq!(status_code(&post(&ctx, &epoch.to_string(), "[\"0\"]")), "400", "{epoch}");
        }

        let mut unposted = ctx;
        unposted.shufflings = PostedShufflings::default();
        for epoch in [STATE_EPOCH, STATE_EPOCH + 1] {
            let response = post(&unposted, &epoch.to_string(), "[\"0\"]");
            assert_eq!(status_code(&response), "503", "{epoch}");
        }
    }

    #[test]
    fn epoch_after_next_is_503_while_the_head_state_ends_its_epoch() {
        let (ctx, ..) = ctx_at(&SpecConfig::mainnet(), (STATE_EPOCH + 1) * SLOTS_PER_EPOCH - 1);
        let after_next = (STATE_EPOCH + 2).to_string();
        assert_eq!(status_code(&post(&ctx, &after_next, "[\"0\"]")), "503");
        assert_eq!(status_code(&post(&ctx, &(STATE_EPOCH + 3).to_string(), "[\"0\"]")), "400");
    }

    #[test]
    fn duties_are_503_until_the_node_follows_the_chain() {
        let mut ctx = ctx();
        ctx.node_status.target = None;
        assert_eq!(status_code(&post(&ctx, &STATE_EPOCH.to_string(), "[\"0\"]")), "503");
    }

    #[test]
    fn duties_wait_for_the_selected_branch_shuffling() {
        let (mut ctx, mut owner, anchor) = ctx_with_owner(&SpecConfig::mainnet());
        let epoch = STATE_EPOCH.to_string();
        assert_eq!(status_code(&post(&ctx, &epoch, "[\"0\"]")), "200");

        let mut fork = owner.apply_block_view(anchor);
        let decision_slot = (STATE_EPOCH - 1) * SLOTS_PER_EPOCH - 1;
        fork.view.block_roots.set((decision_slot % 8192) as u32, [0xBB; 32]);
        fork.view.randao_mixes.mix_in_reveal(STATE_EPOCH - 2, &[0xBB; 32]);
        fork.view.slot.state_mut().latest_block_root = [0xB0; 32];
        let branch = fork.commit();
        owner.publish_state_id(branch);
        ctx.node_status.head_root = [0xB0; 32];

        assert_eq!(status_code(&post(&ctx, &epoch, "[\"0\"]")), "503");
        let branch_id = ctx.read_state(|view| ShufflingId::from_state(&view, STATE_EPOCH).unwrap());
        ctx.shufflings.record(branch_id, &posted_bytes(STATE_EPOCH + 1));
        let response = post(&ctx, &epoch, "[\"0\"]");
        assert_eq!(status_code(&response), "200");
        assert_eq!(
            json(&response)["dependent_root"],
            format!("0x{}", hex::encode(branch_id.dependent_root))
        );

        owner.publish_state_id(anchor);
        ctx.node_status.head_root = [0; 32];
        assert_eq!(status_code(&post(&ctx, &epoch, "[\"0\"]")), "503");
        let original_id =
            ctx.read_state(|view| ShufflingId::from_state(&view, STATE_EPOCH).unwrap());
        ctx.shufflings.record(original_id, &posted_bytes(STATE_EPOCH));
        assert_eq!(status_code(&post(&ctx, &epoch, "[\"0\"]")), "200");

        ctx.node_status.head_root = [0xB0; 32];
        assert_eq!(
            status_code(&post(&ctx, &epoch, "[\"0\"]")),
            "503",
            "metadata from another head must not accompany duties"
        );
    }

    /// `attester.yaml` asks for `minItems: 1`, so an empty array is no more a
    /// request than a malformed one.
    #[test]
    fn malformed_and_empty_bodies_are_400() {
        let ctx = ctx();
        assert_eq!(status_code(&post(&ctx, "x", "[\"0\"]")), "400");
        for body in ["", "{}", "[]", "[0]", "[\"-1\"]", "[\"a\"]"] {
            assert_eq!(status_code(&post(&ctx, &STATE_EPOCH.to_string(), body)), "400", "{body:?}");
        }
    }
}
