use silver_ssz::ssz_view::{VRFNode, XMSSPubkey};

use super::{ValidatorsView, finalized::PubkeyIndex, validator_hash_xmss};
use crate::{
    BLSPubkey, ExecutionAddress, Withdrawals,
    pq::xmss_pubkey_padded,
    tree::{TreeWriteView, ValidatorsHash},
};

pub struct IzarValidator {
    pub pubkey: XMSSPubkey,
    pub vrf_root: VRFNode,
    pub execution_address: ExecutionAddress,
    pub max_effective_balance: u64,
}

pub(super) struct IzarColumns {
    pub pubkeys: Vec<BLSPubkey>,
    pub vrf_roots: Vec<VRFNode>,
    pub withdrawals: Vec<Withdrawals>,
    pub index: PubkeyIndex,
}

impl IzarColumns {
    pub fn build(
        records: impl ExactSizeIterator<Item = IzarValidator>,
        view: ValidatorsView<'_>,
        hash: &mut TreeWriteView<'_, ValidatorsHash>,
    ) -> Self {
        let mut balances = view.iter_effective_balances();
        let mut slashed = view.iter_slashed();
        let mut eligibility = view.iter_activation_eligibility_epochs();
        let mut activation = view.iter_activation_epochs();
        let mut exit = view.iter_exit_epochs();
        let mut withdrawable = view.iter_withdrawable_epochs();
        let count = records.len();
        let mut columns = Self {
            pubkeys: Vec::with_capacity(count),
            vrf_roots: Vec::with_capacity(count),
            withdrawals: Vec::with_capacity(count),
            index: PubkeyIndex::with_capacity_and_hasher(count, Default::default()),
        };
        for (i, record) in records.enumerate() {
            let pubkey = xmss_pubkey_padded(&record.pubkey);
            columns.pubkeys.push(pubkey);
            columns.vrf_roots.push(record.vrf_root);
            let withdrawals =
                Withdrawals::izar(0, &record.execution_address, record.max_effective_balance);
            columns.withdrawals.push(withdrawals);
            columns.index.insert(pubkey, i as u32);
            // Tree writes only mark dirty chunks. Commit rehashes the column once.
            hash.set(
                i as u32,
                validator_hash_xmss(
                    &record.pubkey,
                    &record.vrf_root,
                    &withdrawals,
                    balances.next().unwrap(),
                    slashed.next().unwrap(),
                    eligibility.next().unwrap(),
                    activation.next().unwrap(),
                    exit.next().unwrap(),
                    withdrawable.next().unwrap(),
                ),
            );
        }
        columns
    }
}
