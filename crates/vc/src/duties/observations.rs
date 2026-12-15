use std::collections::BTreeMap;

use silver_application_boundary::{Disposition, Duty, DutySender};
use silver_common::{IngestionTime, SLOTS_PER_EPOCH};

use super::schedule::ProposerDuty;

struct Reservation {
    duty: Duty,
    root: [u8; 32],
    attempted: bool,
    signed: Option<[u8; 32]>,
    closed: bool,
}

impl Reservation {
    fn close(&mut self, tx: &DutySender, at: IngestionTime, outcome: Disposition) {
        if !self.closed {
            self.closed = true;
            tx.completed(self.duty, at, outcome, self.attempted, self.signed);
        }
    }
}

pub(super) struct Observations {
    tx: DutySender,
    next: u64,
    duties: BTreeMap<u64, Reservation>,
}

impl Observations {
    pub(super) fn new(tx: DutySender) -> Self {
        Self { tx, next: 0, duties: BTreeMap::new() }
    }

    pub(super) fn discovered(
        &mut self,
        epoch: u64,
        root: [u8; 32],
        duties: &[ProposerDuty],
        current: u64,
    ) {
        let known = IngestionTime::now();
        let start = (epoch * SLOTS_PER_EPOCH).max(current);
        let end = (epoch + 1) * SLOTS_PER_EPOCH;
        if start >= end {
            return
        }
        for (_, prior) in self.duties.range_mut(start..end) {
            if !prior.attempted &&
                !duties.iter().any(|d| {
                    d.slot == prior.duty.slot && d.validator_index == prior.duty.proposer
                })
            {
                prior.close(&self.tx, known, Disposition::Cancelled);
            }
        }
        for d in duties.iter().filter(|d| d.slot >= start && d.slot != 0) {
            let duty = match self.duties.get_mut(&d.slot) {
                Some(old)
                    if old.attempted ||
                        (!old.closed &&
                            old.duty.proposer == d.validator_index &&
                            old.root == root) =>
                {
                    continue
                }
                Some(old) if !old.closed && old.duty.proposer == d.validator_index => {
                    old.close(&self.tx, known, Disposition::Superseded);
                    Duty { revision: old.duty.revision + 1, ..old.duty }
                }
                _ => {
                    self.next += 1;
                    Duty { id: self.next, revision: 0, slot: d.slot, proposer: d.validator_index }
                }
            };
            self.tx.scheduled(duty, known);
            self.duties.insert(d.slot, Reservation {
                duty,
                root,
                attempted: false,
                signed: None,
                closed: false,
            });
        }
    }

    pub(super) fn attempted(&mut self, slot: u64) {
        if let Some(r) = self.duties.get_mut(&slot) {
            r.attempted = true;
        }
    }

    pub(super) fn signed(&mut self, slot: u64, root: [u8; 32]) {
        if let Some(r) = self.duties.get_mut(&slot) {
            r.signed = Some(root);
        }
    }

    pub(super) fn failed(&mut self, slot: u64, result: Disposition) {
        if let Some(r) = self.duties.get_mut(&slot) {
            r.close(&self.tx, IngestionTime::now(), result);
        }
    }

    pub(super) fn advance(&mut self, slot: u64, abandoned: Option<u64>) {
        while self.duties.first_key_value().is_some_and(|(&s, _)| s < slot) {
            let (s, mut prior) = self.duties.pop_first().unwrap();
            // The next slot discards unfinished work. Once a signed block went to the
            // BN neither a REST acknowledgement nor a lost response proves fan-out.
            let outcome = if abandoned == Some(s) && prior.signed.is_none() {
                Disposition::Deadline
            } else {
                Disposition::Unknown
            };
            prior.close(&self.tx, IngestionTime::now(), outcome);
        }
    }
}

impl Drop for Observations {
    fn drop(&mut self) {
        let at = IngestionTime::now();
        for r in self.duties.values_mut() {
            r.close(&self.tx, at, Disposition::Interrupted);
        }
    }
}
