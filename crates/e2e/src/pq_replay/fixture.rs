use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use silver_beacon_state::stf::EpochShuffling;
use silver_beacon_state_data::{Slot, SpecConfig};
use silver_common::ssz_view::{
    ATTESTATION_DATA_SIZE, SINGLE_ATT_PQ_SIZE, XMSS_SIGNATURE_SIZE, XMSSSignature,
};
use silver_config::Network;

const CONFIG: &str = "config.yaml";
const STATE: &str = "state.ssz";
const VOTES: &str = "votes.bin";

/// Every committee at a slot, in committee and member order.
pub struct SlotVotes {
    pub slot: Slot,
    pub data: [u8; ATTESTATION_DATA_SIZE],
    pub votes: Vec<SignedVote>,
}

pub struct SignedVote {
    pub validator: u32,
    pub signature: XMSSSignature,
}

/// A devnet-shaped directory: the spec, an anchor state, and every replayed
/// slot's signed committee.
pub struct PqFixture {
    pub spec: SpecConfig,
    pub state: Vec<u8>,
    pub slots: Vec<SlotVotes>,
}

impl PqFixture {
    pub fn load(dir: &Path) -> Result<Self, String> {
        let read = |name: &str| {
            let path = dir.join(name);
            fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
        };
        let spec = Network::Devnet(PathBuf::from(dir)).spec().map_err(|e| e.to_string())?;
        Ok(Self { spec, state: read(STATE)?, slots: SlotVotes::decode_all(&read(VOTES)?)? })
    }

    pub fn write(dir: &Path, config: &str, state: &[u8], slots: &[SlotVotes]) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        fs::write(dir.join(CONFIG), config)?;
        fs::write(dir.join(STATE), state)?;
        let mut votes = io::BufWriter::new(fs::File::create(dir.join(VOTES))?);
        for slot in slots {
            slot.encode(&mut votes)?;
        }
        votes.flush()
    }
}

const VOTE_SIZE: usize = 4 + XMSS_SIGNATURE_SIZE;
const HEADER_SIZE: usize = 8 + ATTESTATION_DATA_SIZE + 4;

impl SlotVotes {
    /// Restore the committee index from the anchor while retaining pq-common's
    /// compact on-disk format. A truncated or reordered committee is an error.
    pub fn singles(
        &self,
        shuffling: &EpochShuffling<'_>,
    ) -> Result<Vec<[u8; SINGLE_ATT_PQ_SIZE]>, String> {
        let mut votes = self.votes.iter();
        let mut singles = Vec::with_capacity(self.votes.len());
        for i in 0..shuffling.committees_per_slot {
            for &validator in shuffling.committee(self.slot, i) {
                let vote = votes.next().ok_or("missing committee member")?;
                if validator != vote.validator {
                    return Err(format!("expected validator {validator}, found {}", vote.validator));
                }
                let mut single = [0; SINGLE_ATT_PQ_SIZE];
                single[..8].copy_from_slice(&(i as u64).to_le_bytes());
                single[8..16].copy_from_slice(&u64::from(validator).to_le_bytes());
                single[16..16 + ATTESTATION_DATA_SIZE].copy_from_slice(&self.data);
                single[16 + ATTESTATION_DATA_SIZE..].copy_from_slice(&vote.signature);
                singles.push(single);
            }
        }
        if votes.next().is_some() {
            return Err("more votes than committee members".into());
        }
        Ok(singles)
    }

    fn encode(&self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(&self.slot.to_le_bytes())?;
        out.write_all(&self.data)?;
        out.write_all(&(self.votes.len() as u32).to_le_bytes())?;
        for vote in &self.votes {
            out.write_all(&vote.validator.to_le_bytes())?;
            out.write_all(&vote.signature)?;
        }
        Ok(())
    }

    fn decode_all(mut bytes: &[u8]) -> Result<Vec<Self>, String> {
        if bytes.is_empty() {
            return Err("votes.bin: empty fixture".into());
        }
        let mut slots = Vec::new();
        while !bytes.is_empty() {
            let (header, rest) =
                bytes.split_at_checked(HEADER_SIZE).ok_or("votes.bin: truncated slot header")?;
            let slot = u64::from_le_bytes(header[..8].try_into().unwrap());
            if header[..8] != header[8..16] {
                return Err("votes.bin: slot differs from attestation data".into());
            }
            let count = u32::from_le_bytes(header[HEADER_SIZE - 4..].try_into().unwrap()) as usize;
            let (records, rest) =
                rest.split_at_checked(count * VOTE_SIZE).ok_or("votes.bin: truncated votes")?;
            let votes = records
                .as_chunks::<VOTE_SIZE>()
                .0
                .iter()
                .map(|record| SignedVote {
                    validator: u32::from_le_bytes(record[..4].try_into().unwrap()),
                    signature: record[4..].try_into().unwrap(),
                })
                .collect();
            slots.push(Self {
                slot,
                data: header[8..8 + ATTESTATION_DATA_SIZE].try_into().unwrap(),
                votes,
            });
            bytes = rest;
        }
        Ok(slots)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn votes_round_trip_and_reject_incomplete_or_inconsistent_records() {
        let mut bytes = Vec::new();
        for slot in [1_u64, 2] {
            let mut data = [0; ATTESTATION_DATA_SIZE];
            data[..8].copy_from_slice(&slot.to_le_bytes());
            let votes =
                vec![SignedVote { validator: 42, signature: [slot as u8; XMSS_SIGNATURE_SIZE] }];
            SlotVotes { slot, data, votes }.encode(&mut bytes).unwrap();
        }
        let slots = SlotVotes::decode_all(&bytes).unwrap();
        assert_eq!(slots.len(), 2);
        assert_eq!(slots[1].slot, 2);
        assert_eq!(slots[1].votes[0].validator, 42);
        assert_eq!(slots[1].votes[0].signature, [2; XMSS_SIGNATURE_SIZE]);
        for len in [0, HEADER_SIZE - 1, bytes.len() - 1] {
            assert!(SlotVotes::decode_all(&bytes[..len]).is_err());
        }
        bytes[8] ^= 1;
        assert!(SlotVotes::decode_all(&bytes).is_err());
    }
}
