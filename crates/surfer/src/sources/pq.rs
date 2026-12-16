//! The beacon state's accepted single votes. The queue stamp is when the
//! node published its validation result, independent of network ingress.
use std::{collections::BTreeMap, path::Path};

use flux::{
    spine::SpineAdapter,
    tile::Tile,
    timing::{InternalMessage, Nanos},
};
use silver_common::{PqEvent, SilverSpine};
use silver_stages::SlotClock;

const KEPT_SLOTS: u64 = 64;

pub struct Vote {
    pub committee: u16,
    pub position: u16,
    pub committee_len: u16,
    pub validator: u32,
    pub data: u32,
    pub offset_ms: i64,
}

struct PqTile {
    clock: SlotClock,
    slots: BTreeMap<u64, Vec<Vote>>,
}

impl PqTile {
    fn record(&mut self, at: Nanos, event: PqEvent) {
        let PqEvent::Vote { slot, committee, position, committee_len, validator, data } = event
        else {
            return;
        };
        let start = self.clock.slot_start(slot);
        let offset_ms = (at.0 as i128 - start.0 as i128) / 1_000_000;
        self.slots.entry(slot).or_default().push(Vote {
            committee,
            position,
            committee_len,
            validator,
            data,
            offset_ms: offset_ms as i64,
        });
    }
}

impl Tile<SilverSpine> for PqTile {
    fn loop_body(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        adapter.consume_internal_message(|message: &mut InternalMessage<PqEvent>, _| {
            self.record(message.tracking_timestamp().publish_t(), *message.data());
        });
    }
}

pub struct PqSource {
    tile: PqTile,
    adapter: SpineAdapter<SilverSpine>,
    pub current: u64,
}

impl PqSource {
    pub fn open(base_dir: &Path, clock: SlotClock) -> Self {
        let tile = PqTile { clock, slots: BTreeMap::new() };
        let mut spine = SilverSpine::new_with_base_dir(base_dir, None);
        let adapter = SpineAdapter::connect_tile(&tile, &mut spine);
        Self { tile, adapter, current: clock.slot_at(Nanos::now()) }
    }

    pub fn sample(&mut self, now: Nanos) {
        self.tile.loop_body(&mut self.adapter);
        self.current = self.tile.clock.slot_at(now);
        let floor = self.oldest();
        self.tile.slots.retain(|&slot, _| slot >= floor);
    }

    pub fn oldest(&self) -> u64 {
        self.current.saturating_sub(KEPT_SLOTS - 1)
    }

    pub fn votes(&self, slot: u64) -> &[Vote] {
        self.tile.slots.get(&slot).map_or(&[], Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn votes_are_grouped_by_duty_slot_even_across_a_boundary() {
        let clock = SlotClock::new(10, 3000);
        let mut tile = PqTile { clock, slots: BTreeMap::new() };
        let event = PqEvent::Vote {
            slot: 3,
            committee: 0,
            position: 1,
            committee_len: 4,
            validator: 87,
            data: 123,
        };
        tile.record(clock.slot_start(3) - Nanos::from_millis(10), event);
        tile.record(clock.slot_start(4) + Nanos::from_millis(25), event);
        assert_eq!(tile.slots[&3][0].offset_ms, -10);
        assert_eq!(tile.slots[&3][1].offset_ms, 3025);
    }
}
