//! Fixed-size observations. Source clocks travel with the work across tiles.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use flux::type_hash_derive::TypeHash;

use crate::{
    ClObject, GossipDomain, GossipTopic, IngestionTime, MessageId, SLOTS_PER_EPOCH,
    ssz_view::{
        SINGLE_ATT_PQ_SIZE, SINGLE_ATT_SIZE, SingleAttestationPqView, SingleAttestationView,
    },
};

static ORBIT: AtomicBool = AtomicBool::new(false);
static VOTE_SLOTS: AtomicU64 = AtomicU64::new(0);
static ATTEMPTS: AtomicU64 = AtomicU64::new(0);

pub fn enable(orbit: bool, slots: u64) {
    if orbit {
        ORBIT.store(true, Ordering::Relaxed);
    }
    if slots != 0 {
        VOTE_SLOTS.store(slots, Ordering::Relaxed);
    }
}

pub fn orbit() -> bool {
    ORBIT.load(Ordering::Relaxed)
}

pub fn votes() -> bool {
    VOTE_SLOTS.load(Ordering::Relaxed) != 0
}

pub fn attempt_id() -> u64 {
    ATTEMPTS.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone, Copy, Debug, Default, TypeHash)]
#[repr(C)]
pub struct Counts {
    pub core: u64,
    pub orbit: u64,
}

impl Counts {
    pub fn include(&mut self, orbit: bool) {
        self.core += u64::from(!orbit);
        self.orbit += u64::from(orbit);
    }
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct Packing {
    pub started: IngestionTime,
    pub cut: IngestionTime,
    pub finished: IngestionTime,
    pub eligible: Option<Counts>,
    pub selected: Counts,
    pub slashing: u64,
    pub limit: u64,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct ProposalAttempt {
    pub id: u64,
    pub slot: u64,
    pub proposer: u64,
    pub parent: [u8; 32],
    pub candidate: Option<[u8; 32]>,
    pub packing: Option<Packing>,
    pub closed: IngestionTime,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(u8)]
pub enum VerificationResult {
    Valid,
    Invalid,
    Deferred,
    EarlyGate,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct Verification {
    pub id: u64,
    pub cl_attempt: Option<u64>,
    pub slot: u64,
    pub root: Option<[u8; 32]>,
    pub input: Option<u64>,
    pub fresh: u64,
    pub started: Option<IngestionTime>,
    pub finished: Option<IngestionTime>,
    pub result: VerificationResult,
    pub closed: IngestionTime,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct Vote {
    pub slot: u64,
    pub committee: u64,
    pub attester: u64,
    pub root: [u8; 32],
    pub subnet: u64,
    pub digest: Option<[u8; 4]>,
    pub message: Option<MessageId>,
    pub at: IngestionTime,
    pub local: bool,
    pub failed_at: Option<IngestionTime>,
}

impl Vote {
    pub fn capture(
        topic: GossipTopic,
        domain: Option<GossipDomain>,
        bytes: &[u8],
        local: bool,
    ) -> Option<Self> {
        let GossipTopic::BeaconAttestation(subnet) = topic else { return None };
        let mask = VOTE_SLOTS.load(Ordering::Relaxed);
        if mask == 0 {
            return None
        }
        let at = IngestionTime::now();
        Self::sample(mask, subnet, domain, bytes, local, at)
    }

    fn sample(
        mask: u64,
        subnet: u64,
        domain: Option<GossipDomain>,
        bytes: &[u8],
        local: bool,
        at: IngestionTime,
    ) -> Option<Self> {
        // Both SingleAttestation layouts start with the two uint64 indices,
        // then AttestationData.slot. Sample before extracting vote identity.
        let slot = u64::from_le_bytes(bytes.get(16..24)?.try_into().ok()?);
        if mask & (1 << (slot % SLOTS_PER_EPOCH)) == 0 {
            return None
        }
        let (committee, attester, root) = match bytes.len() {
            SINGLE_ATT_PQ_SIZE => {
                let vote = bytes.try_into().ok()?;
                let data = SingleAttestationPqView::data(vote);
                (
                    SingleAttestationPqView::committee_index(vote),
                    SingleAttestationPqView::attester_index(vote),
                    *data.beacon_block_root(),
                )
            }
            SINGLE_ATT_SIZE => {
                let vote = bytes.try_into().ok()?;
                (
                    SingleAttestationView::committee_index(vote),
                    SingleAttestationView::attester_index(vote),
                    *SingleAttestationView::beacon_block_root(vote),
                )
            }
            _ => return None,
        };
        Some(Self {
            slot,
            committee,
            attester,
            root,
            subnet,
            digest: domain.map(|d| d.digest()),
            message: None,
            at,
            local,
            failed_at: None,
        })
    }
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(u8)]
pub enum Membership {
    Snapshot,
    Subscribe,
    Unsubscribe,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct Subscription {
    pub digest: [u8; 4],
    pub sequence: u64,
    pub operation: Membership,
    pub subnets: u64,
    pub observed: IngestionTime,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(u8)]
pub enum StageResult {
    Imported,
    ImportError,
    Available,
    Valid,
    Invalid,
    InvalidHash,
    Syncing,
    Accepted,
    RpcError,
    Timeout,
}

/// References carried through validation, parking, import and engine work.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct AttemptTrace {
    pub id: u64,
    pub message: MessageId,
    pub digest: [u8; 4],
    pub local: bool,
    pub submitted: Option<IngestionTime>,
    pub decision: Option<IngestionTime>,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct StageOwner {
    pub object: ClObject,
    pub attempt: Option<AttemptTrace>,
}

impl StageOwner {
    pub fn at(self, result: StageResult, observed: IngestionTime) -> crate::PqMeasurement {
        crate::PqMeasurement::NativeStage(NativeStage {
            object: self.object,
            owner: self.attempt,
            result,
            observed,
        })
    }
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct NativeStage {
    pub object: ClObject,
    pub owner: Option<AttemptTrace>,
    pub result: StageResult,
    pub observed: IngestionTime,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_the_signed_slot_and_outer_indices_on_both_forks() {
        let at = IngestionTime::now();
        for size in [SINGLE_ATT_SIZE, SINGLE_ATT_PQ_SIZE] {
            let mut bytes = vec![0; size];
            bytes[..8].copy_from_slice(&7u64.to_le_bytes());
            bytes[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
            bytes[16..24].copy_from_slice(&(SLOTS_PER_EPOCH + 2).to_le_bytes());
            bytes[24..32].copy_from_slice(&1u64.to_le_bytes());
            bytes[32..64].fill(3);
            let sample = |mask| Vote::sample(mask, 9, None, &bytes, false, at);
            assert!(sample(1 << 1).is_none());
            let vote = sample(1 << 2).unwrap();
            assert_eq!(vote.committee, 7);
            assert_eq!(vote.attester, u64::MAX);
            assert_eq!(vote.subnet, 9);
            assert_eq!(vote.slot, SLOTS_PER_EPOCH + 2);
            assert_eq!(vote.root, [3; 32]);
        }
    }
}
