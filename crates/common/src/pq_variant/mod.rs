pub(crate) mod pq_events;
pub(crate) mod pq_measurement;
#[cfg(test)]
mod xmss;

use crate::{
    GossipTopic,
    ssz_view::{AttesterSlashingPqView, MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK},
};

impl GossipTopic {
    pub(crate) const fn removed_by_variant(self) -> bool {
        matches!(self, Self::BeaconAggregateAndProof)
    }

    pub(crate) fn check_variant_message(self, bytes: &[u8]) -> bool {
        match self {
            Self::AttesterSlashing => {
                AttesterSlashingPqView::check_canonical(bytes) &&
                    AttesterSlashingPqView::signature_count(bytes) <=
                        MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotSubnets {
    pub slot: u64,
    pub attesting: u64,
    pub aggregating: u64,
}

impl SlotSubnets {
    pub const SIZE: usize = 3 * size_of::<u64>();

    pub fn encode(&self, out: &mut [u8]) {
        out[..8].copy_from_slice(&self.slot.to_le_bytes());
        out[8..16].copy_from_slice(&self.attesting.to_le_bytes());
        out[16..Self::SIZE].copy_from_slice(&self.aggregating.to_le_bytes());
    }

    pub fn decode_all(bytes: &[u8]) -> impl Iterator<Item = Self> {
        let word = |record: &[u8], at: usize| {
            u64::from_le_bytes(record[at..at + 8].try_into().expect("8 bytes"))
        };
        bytes.as_chunks::<{ Self::SIZE }>().0.iter().map(move |record| Self {
            slot: word(record, 0),
            attesting: word(record, 8),
            aggregating: word(record, 16),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::SlotSubnets;

    #[test]
    fn slot_subnets_round_trip_across_slots() {
        let duties = [SlotSubnets { slot: 10, attesting: 1, aggregating: 0 }, SlotSubnets {
            slot: 11,
            attesting: 1 << 63,
            aggregating: 4,
        }];
        let mut bytes = [0; 2 * SlotSubnets::SIZE];
        for (record, duty) in bytes.chunks_exact_mut(SlotSubnets::SIZE).zip(duties) {
            duty.encode(record);
        }
        assert!(SlotSubnets::decode_all(&bytes).eq(duties));
    }
}
