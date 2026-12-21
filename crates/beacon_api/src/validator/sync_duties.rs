use silver_beacon_state_data::{
    BLSPubkey, EPOCHS_PER_SYNC_COMMITTEE_PERIOD, Epoch, SYNC_COMMITTEE_SIZE,
    SYNC_SUBCOMMITTEE_SIZE, StateReadView,
};
use silver_common::{BeaconApiRequest, SYNC_COMMITTEE_SUBNETS};

use crate::{
    ctx::ApiCtx,
    http::{response::Response, router::Request},
    validator::duties::{epoch_param, requested_indices},
};

pub(crate) fn post_sync_duties(req: &Request<'_>, ctx: &ApiCtx, resp: &mut Response<'_>) {
    let Some(epoch) = epoch_param(req, resp) else {
        return;
    };
    if epoch >= ctx.spec.pq_fork_epoch || ctx.wall_fork() == silver_common::ForkName::Pq {
        return resp.error(400, "sync committees are unavailable at Izar");
    }
    let Some(indices) = requested_indices(req, resp) else {
        return;
    };
    let mut subscriptions = None;
    let result = resp.try_json_body(|json| {
        ctx.read_state(|view| {
            json.restart();
            if view.is_pq() {
                return Err("sync committees are unavailable at Izar");
            }
            let period = CommitteePeriod::serving(epoch, view.slot.current_epoch())
                .ok_or("the head state holds no sync committee for this epoch")?;
            let seats = Seats::read(&view, period);
            json.sync_duties(
                ctx.node_status.execution_optimistic(),
                indices.iter().filter_map(|&index| seats.duty(&view, index)),
            );
            subscriptions = seats.subscriptions(&indices, epoch);
            Ok(())
        })
    });
    if let Err(message) = result {
        return resp.error(400, message);
    }
    if let Some(mut until_epochs) = subscriptions {
        for end in &mut until_epochs {
            *end = (*end).min(ctx.spec.pq_fork_epoch);
        }
        resp.notify(BeaconApiRequest::SyncCommitteeSubscriptions { until_epochs });
    }
}

/// Which of the two committees the head state holds answers for an epoch.
#[derive(Clone, Copy)]
enum CommitteePeriod {
    Current,
    Next,
}

impl CommitteePeriod {
    /// `None` for a period the state holds no committee for, which is every
    /// period behind the head's and every one past the next.
    fn serving(epoch: Epoch, state_epoch: Epoch) -> Option<Self> {
        let period = |epoch: Epoch| epoch / EPOCHS_PER_SYNC_COMMITTEE_PERIOD;
        match period(epoch).checked_sub(period(state_epoch))? {
            0 => Some(Self::Current),
            1 => Some(Self::Next),
            _ => None,
        }
    }

    fn validator_index(self, view: &StateReadView<'_>, position: usize) -> Option<u32> {
        let committees = view.longtail.sync_committees();
        match self {
            // The promoted committee travels with its registry indices; the
            // one still ahead is pubkeys alone.
            Self::Current => committees.index_at(position),
            Self::Next => view.validators.find_by_pubkey(&committees.next().pubkeys[position]),
        }
    }
}

/// The period's committee inverted for lookup by validator index: a request
/// names its own validators, never the committee, and a validator may sit in
/// more than one seat.
struct Seats {
    /// Sorted, so one validator's seats are a run.
    seats: [Seat; SYNC_COMMITTEE_SIZE],
    len: usize,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Seat {
    validator_index: u32,
    position: u32,
}

impl Seats {
    fn read(view: &StateReadView<'_>, period: CommitteePeriod) -> Self {
        let mut seats = [Seat::default(); SYNC_COMMITTEE_SIZE];
        let mut len = 0;
        for position in 0..SYNC_COMMITTEE_SIZE {
            if let Some(validator_index) = period.validator_index(view, position) {
                seats[len] = Seat { validator_index, position: position as u32 };
                len += 1;
            }
        }

        if len != SYNC_COMMITTEE_SIZE {
            silver_log::warn!(
                unresolved = SYNC_COMMITTEE_SIZE - len,
                "sync committee seats with no registry index"
            );
        }
        seats[..len].sort_unstable();
        Self { seats, len }
    }

    fn duty<'a>(&'a self, view: &StateReadView<'a>, validator_index: u64) -> Option<SyncDuty<'a>> {
        let held = self.held_by(u32::try_from(validator_index).ok()?);
        let index =
            usize::try_from(validator_index).ok().filter(|&ix| ix < view.validators.count())?;
        (!held.is_empty()).then(|| SyncDuty {
            pubkey: *view.validators.pubkey(index),
            validator_index,
            seats: held,
        })
    }

    /// Prysm's VC never posts `sync_committee_subscriptions` and relies on this
    /// request subscribing its members.
    fn subscriptions(
        &self,
        indices: &[u64],
        epoch: Epoch,
    ) -> Option<[u64; SYNC_COMMITTEE_SUBNETS]> {
        let until_epoch =
            epoch - epoch % EPOCHS_PER_SYNC_COMMITTEE_PERIOD + EPOCHS_PER_SYNC_COMMITTEE_PERIOD;
        let mut until_epochs = [0; SYNC_COMMITTEE_SUBNETS];
        for &index in indices {
            let Ok(index) = u32::try_from(index) else { continue };
            for seat in self.held_by(index) {
                until_epochs[seat.position as usize / SYNC_SUBCOMMITTEE_SIZE] = until_epoch;
            }
        }
        (until_epochs != [0; SYNC_COMMITTEE_SUBNETS]).then_some(until_epochs)
    }

    fn held_by(&self, validator_index: u32) -> &[Seat] {
        let seats = &self.seats[..self.len];
        let from = seats.partition_point(|seat| seat.validator_index < validator_index);
        let held = &seats[from..];
        &held[..held.partition_point(|seat| seat.validator_index == validator_index)]
    }
}

/// `SyncCommitteeDuty` (`types/duty.yaml`).
pub(crate) struct SyncDuty<'a> {
    pub(crate) pubkey: BLSPubkey,
    pub(crate) validator_index: u64,
    seats: &'a [Seat],
}

impl SyncDuty<'_> {
    pub(crate) fn positions(&self) -> impl Iterator<Item = u64> + '_ {
        self.seats.iter().map(|seat| u64::from(seat.position))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use silver_beacon_state_data::{
        BeaconState, BeaconStateOwner, EpochStateFinalized, SLOTS_PER_EPOCH, SpecConfig,
        SyncCommittee, SyncCommittees, ValSeed,
    };
    use silver_common::SyncUpdate;

    use super::*;
    use crate::{
        ctx::test_ctx,
        http::router::Outcome,
        testing::{dispatch, field, indices_body, json, posting, pubkey, status_code},
    };

    const VALIDATORS: u64 = 6;
    /// Validators `0..IN_COMMITTEE` hold seats; the rest hold none.
    const IN_COMMITTEE: u64 = 5;
    const STATE_EPOCH: u64 = 3 * EPOCHS_PER_SYNC_COMMITTEE_PERIOD + 17;

    /// Seat `p` holds validator `(p + offset) % IN_COMMITTEE`, so every holder
    /// sits in a fifth of the seats and the two committees differ.
    fn committee(offset: u64) -> SyncCommittee {
        SyncCommittee {
            pubkeys: std::array::from_fn(|seat| pubkey((seat as u64 + offset) % IN_COMMITTEE)),
            aggregate_pubkey: [0u8; 48],
        }
    }

    pub(crate) fn seat_holders(offset: u64) -> [u32; SYNC_COMMITTEE_SIZE] {
        std::array::from_fn(|seat| ((seat as u64 + offset) % IN_COMMITTEE) as u32)
    }

    fn seats_of(validator_index: u64, offset: u64) -> Vec<u64> {
        (0..SYNC_COMMITTEE_SIZE as u64)
            .filter(|seat| (seat + offset) % IN_COMMITTEE == validator_index)
            .collect()
    }

    /// The period's own committee rotates from validator 0, the next one from
    /// validator 1.
    pub(crate) fn ctx() -> ApiCtx {
        ctx_at(STATE_EPOCH)
    }

    fn ctx_at(epoch: u64) -> ApiCtx {
        let seeds: Vec<_> =
            (0..VALIDATORS).map(|i| ValSeed { pubkey: pubkey(i), ..ValSeed::default() }).collect();
        let mut state =
            BeaconState::for_test(EpochStateFinalized::default(), &seeds, epoch * SLOTS_PER_EPOCH);
        let mut anchor = state.roll_fresh();
        let mut longtail = state.longtail.roll_fresh();
        let unresolved = [SyncCommittees::unresolved(); SYNC_COMMITTEE_SIZE];
        longtail.rotate_sync_committees(&committee(0), unresolved);
        longtail.rotate_sync_committees(&committee(1), seat_holders(0));
        anchor.longtail_idx = Some(longtail.commit());

        let mut owner = BeaconStateOwner::new(state);
        owner.publish_state_id(anchor);
        let mut ctx = test_ctx(&SpecConfig::mainnet(), owner.reader());
        ctx.node_status.target = Some(SyncUpdate::Following);
        ctx
    }

    /// The response alone; [`subscription`] covers the request it carries.
    fn post(ctx: &ApiCtx, epoch: u64, body: &str) -> Vec<u8> {
        dispatch(ctx, &posting(&format!("/eth/v1/validator/duties/sync/{epoch}"), body)).1
    }

    pub(crate) fn next_period_epoch() -> u64 {
        (STATE_EPOCH / EPOCHS_PER_SYNC_COMMITTEE_PERIOD + 1) * EPOCHS_PER_SYNC_COMMITTEE_PERIOD
    }

    fn duty_seats(body: &serde_json::Value, at: usize) -> Vec<u64> {
        body["data"][at]["validator_sync_committee_indices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|seat| seat.as_str().unwrap().parse().unwrap())
            .collect()
    }

    /// Body shape: `apis/validator/duties/sync.yaml`. A member answers with
    /// every seat it holds, and a validator holding none is dropped.
    #[test]
    fn current_period_lists_every_seat_a_member_holds() {
        let ctx = ctx();
        let body = json(&post(&ctx, STATE_EPOCH, &indices_body([5, 2, 2].into_iter())));
        assert_eq!(body["execution_optimistic"], false);
        assert!(body.get("dependent_root").is_none(), "{body}");

        let duties = body["data"].as_array().unwrap();
        assert_eq!(duties.len(), 1);
        assert_eq!(field(&duties[0], "validator_index"), 2);
        assert_eq!(duties[0]["pubkey"], format!("0x{}", hex::encode(pubkey(2))));
        assert_eq!(duty_seats(&body, 0), seats_of(2, 0));
    }

    /// The committee still ahead is pubkeys alone, so this path resolves them
    /// against the registry rather than reading the carried indices.
    #[test]
    fn next_period_reads_the_committee_still_ahead() {
        let ctx = ctx();
        let body = json(&post(&ctx, next_period_epoch(), &indices_body([0, 1].into_iter())));
        let duties = body["data"].as_array().unwrap();
        assert_eq!(duties.len(), 2);
        assert_eq!(field(&duties[0], "validator_index"), 0);
        assert_eq!(duty_seats(&body, 0), seats_of(0, 1));
        assert_eq!(duty_seats(&body, 1), seats_of(1, 1));
    }

    #[test]
    fn every_seat_is_answered_once_across_the_committee() {
        let ctx = ctx();
        let body = json(&post(&ctx, STATE_EPOCH, &indices_body(0..VALIDATORS)));
        let answered: usize =
            (0..body["data"].as_array().unwrap().len()).map(|at| duty_seats(&body, at).len()).sum();
        assert_eq!(answered, SYNC_COMMITTEE_SIZE);
    }

    #[test]
    fn periods_the_state_does_not_hold_and_malformed_bodies_are_400() {
        let ctx = ctx();
        let one_period = EPOCHS_PER_SYNC_COMMITTEE_PERIOD;
        for epoch in [STATE_EPOCH - one_period, next_period_epoch() + one_period] {
            assert_eq!(status_code(&post(&ctx, epoch, "[\"0\"]")), "400", "{epoch}");
        }
        for body in ["", "{}", "[]", "[0]", "[\"-1\"]", "[\"a\"]"] {
            assert_eq!(status_code(&post(&ctx, STATE_EPOCH, body)), "400", "{body:?}");
        }
    }

    fn subscription(ctx: &ApiCtx, epoch: u64, indices: &[u64]) -> Outcome {
        let path = format!("/eth/v1/validator/duties/sync/{epoch}");
        let (outcome, response) =
            dispatch(ctx, &posting(&path, &indices_body(indices.iter().copied())));
        assert_eq!(status_code(&response), "200");
        outcome
    }

    fn subscribed_until(until_epoch: u64) -> Outcome {
        Outcome::Response(Some(BeaconApiRequest::SyncCommitteeSubscriptions {
            until_epochs: [until_epoch; SYNC_COMMITTEE_SUBNETS],
        }))
    }

    /// Every member holds a seat in each subcommittee, so it joins all four.
    #[test]
    fn members_are_subscribed_until_the_end_of_their_period() {
        let ctx = ctx();
        assert_eq!(subscription(&ctx, STATE_EPOCH, &[2]), subscribed_until(next_period_epoch()));
        assert_eq!(subscription(&ctx, STATE_EPOCH, &[5]), Outcome::Response(None));

        let next = next_period_epoch();
        let end = next + EPOCHS_PER_SYNC_COMMITTEE_PERIOD;
        assert_eq!(subscription(&ctx, next, &[0, 1]), subscribed_until(end));
    }

    #[test]
    fn duties_are_503_until_the_node_follows_the_chain() {
        let mut ctx = ctx();
        ctx.node_status.target = None;
        assert_eq!(status_code(&post(&ctx, STATE_EPOCH, "[\"0\"]")), "503");
    }

    /// An unrotated bundle names no holder, rather than naming validator zero
    /// for all 512 seats.
    #[test]
    fn seats_of_an_unrotated_committee_name_nobody() {
        let committees = SyncCommittees::default();
        assert!((0..SYNC_COMMITTEE_SIZE).all(|seat| committees.index_at(seat).is_none()));
    }

    #[test]
    fn vc_sync_routes_close_at_izar_even_if_the_head_lags() {
        use serde_json::json;
        use silver_common::ssz_view::SYNC_SUBCOMMITTEE_BITS_SIZE;

        use crate::testing::request;

        let root = format!("0x{}", "11".repeat(32));
        let sig = format!("0x{}", "22".repeat(96));
        for epoch in 0..=10 {
            let mut ctx = ctx_at(epoch.min(9));
            ctx.spec.gloas_fork_epoch = 0;
            ctx.spec.heze_fork_epoch = 1;
            ctx.spec.pq_fork_epoch = 10;
            let slot = epoch * SLOTS_PER_EPOCH;
            ctx.node_status.wall_slot = slot;
            let duty = post(&ctx, epoch, r#"["1"]"#);
            let sub = json!([{"validator_index":"1","sync_committee_indices":["0"],"until_epoch":(epoch+1).to_string()}]).to_string();
            let (subscription_outcome, response) =
                dispatch(&ctx, &posting("/eth/v1/validator/sync_committee_subscriptions", &sub));
            let mut get = request("GET", "/eth/v1/validator/sync_committee_contribution");
            let query = format!("slot={slot}&subcommittee_index=0&beacon_block_root={root}");
            get.query = &query;
            let (contribution, reply) = dispatch(&ctx, &get);
            if epoch < ctx.spec.pq_fork_epoch {
                assert_eq!(duty_seats(&json(&duty), 0), seats_of(1, 0));
                assert_eq!(status_code(&post(&ctx, 10, r#"["1"]"#)), "400");
                let end = (epoch / EPOCHS_PER_SYNC_COMMITTEE_PERIOD + 1) *
                    EPOCHS_PER_SYNC_COMMITTEE_PERIOD;
                assert_eq!(subscription(&ctx, epoch, &[1]), subscribed_until(end.min(10)));
                assert_eq!(status_code(&response), "200");
                assert_eq!(
                    subscription_outcome,
                    Outcome::Response(Some(BeaconApiRequest::SyncCommitteeSubscriptions {
                        until_epochs: [epoch + 1, 0, 0, 0]
                    }))
                );
                assert!(matches!(contribution, Outcome::AwaitingContribution(_)));
            } else {
                for bytes in [&duty, &response, &reply] {
                    assert_eq!(status_code(bytes), "400");
                }
            }
            let message = json!([{"slot":slot.to_string(),"validator_index":"1","beacon_block_root":root,"signature":sig}]);
            let proof = json!([{"message":{"aggregator_index":"1","contribution":{
                "slot":slot.to_string(),"beacon_block_root":root,"subcommittee_index":"0",
                "aggregation_bits":format!("0x{}","0f".repeat(SYNC_SUBCOMMITTEE_BITS_SIZE)), "signature":sig
            },"selection_proof":sig},"signature":sig}]);
            for (path, body) in [
                ("/eth/v1/beacon/pool/sync_committees", message),
                ("/eth/v1/validator/contribution_and_proofs", proof),
            ] {
                let (outcome, response) = dispatch(&ctx, &posting(path, &body.to_string()));
                if epoch < ctx.spec.pq_fork_epoch {
                    assert!(matches!(outcome, Outcome::AwaitingVerdicts(_)), "{path} at {epoch}");
                } else {
                    assert_eq!(status_code(&response), "400");
                }
            }
        }
    }
}
