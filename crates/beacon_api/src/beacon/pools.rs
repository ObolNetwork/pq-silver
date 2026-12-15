use std::collections::BTreeMap;

use silver_common::{
    ForkName, PoolChange, TCacheRead,
    ssz_view::{AttesterSlashingPqView, AttesterSlashingView, PROPOSER_SLASHING_PQ_SIZE},
};

use crate::{
    ctx::ApiCtx,
    http::{
        response::Response,
        router::{Request, SSZ_MEDIA_TYPE},
    },
};

/// Beacon State's operation pools, rebuilt from its `PoolChange` events.
/// Slashings are in admission order.
#[derive(Default)]
pub(crate) struct OperationPools {
    proposer_slashings: BTreeMap<u64, [u8; PROPOSER_SLASHING_PQ_SIZE]>,
    attester_slashings: BTreeMap<u64, Box<[u8]>>,
}

impl OperationPools {
    /// `handed_off` copies a slashing's bytes out of the handoff tcache, or
    /// `None` once they are overwritten; the mirror then misses that proof.
    pub(crate) fn apply(
        &mut self,
        change: PoolChange,
        handed_off: impl FnOnce(TCacheRead) -> Option<Box<[u8]>>,
    ) {
        match change {
            PoolChange::ProposerSlashingAdded { id, ssz } => {
                if let Some(ssz) = handed_off(ssz).and_then(|bytes| (*bytes).try_into().ok()) {
                    self.proposer_slashings.insert(id, ssz);
                }
            }
            PoolChange::ProposerSlashingRemoved { id } => {
                self.proposer_slashings.remove(&id);
            }
            PoolChange::AttesterSlashingAdded { id, ssz } => {
                if let Some(ssz) = handed_off(ssz) {
                    self.attester_slashings.insert(id, ssz);
                }
            }
            PoolChange::AttesterSlashingRemoved { id } => {
                self.attester_slashings.remove(&id);
            }
        }
    }
}

pub(crate) fn get_proposer_slashings(req: &Request<'_>, ctx: &ApiCtx, resp: &mut Response<'_>) {
    if req.accepts_ssz() {
        let parts: Vec<_> =
            ctx.pools.proposer_slashings.values().map(|ssz| ssz.as_slice()).collect();
        return resp.send(200, Some(SSZ_MEDIA_TYPE), &[], &parts);
    }
    resp.json_body(|json| {
        json.data_envelope(|json| {
            json.begin_array();
            for ssz in ctx.pools.proposer_slashings.values() {
                json.proposer_slashing(ssz);
            }
            json.end_array();
        })
    });
}

pub(crate) fn get_attester_slashings(req: &Request<'_>, ctx: &ApiCtx, resp: &mut Response<'_>) {
    let fork = ctx.wall_fork();
    let version = fork.name();
    let slashings = ctx.pools.attester_slashings.values().filter(|ssz| {
        if fork == ForkName::Pq {
            AttesterSlashingPqView::check_canonical(ssz)
        } else {
            AttesterSlashingView::check_size(ssz)
        }
    });
    if req.accepts_ssz() {
        let mut parts = vec![&[][..]];
        parts.extend(slashings.map(Box::as_ref));
        let mut offsets = Vec::with_capacity(4 * (parts.len() - 1));
        let mut at = 4 * (parts.len() - 1);
        for item in &parts[1..] {
            offsets.extend_from_slice(&(at as u32).to_le_bytes());
            at += item.len();
        }
        parts[0] = &offsets;
        return resp.send(200, Some(SSZ_MEDIA_TYPE), &[("Eth-Consensus-Version", version)], &parts);
    }
    resp.versioned_json(version, |json| {
        json.begin_array();
        for ssz in slashings {
            if fork == ForkName::Pq {
                json.attester_slashing_pq(ssz);
            } else {
                json.attester_slashing(ssz);
            }
        }
        json.end_array();
    });
}

#[cfg(test)]
mod tests {
    use silver_common::{TCacheProducer, ssz_view::XMSS_SIGNATURE_SIZE};

    use super::*;
    use crate::{
        ctx::anchor_ctx,
        testing::{answer, json, request, submissions},
    };

    fn pool(ctx: &ApiCtx, path: &str) -> Vec<serde_json::Value> {
        json(&answer(ctx, &request("GET", path)))["data"].as_array().unwrap().clone()
    }

    fn proposer_slashing(proposer_index: u64) -> [u8; PROPOSER_SLASHING_PQ_SIZE] {
        let mut ssz = [0x44; PROPOSER_SLASHING_PQ_SIZE];
        for header in [0, PROPOSER_SLASHING_PQ_SIZE / 2] {
            ssz[header..header + 8].copy_from_slice(&9u64.to_le_bytes());
            ssz[header + 8..header + 16].copy_from_slice(&proposer_index.to_le_bytes());
            ssz[header + 16..header + 112].fill(0x11);
        }
        ssz
    }

    fn indexed_attestation(indices: &[u64]) -> Vec<u8> {
        let mut ssz = 228u32.to_le_bytes().to_vec();
        ssz.extend_from_slice(&[0u8; 128]);
        ssz.extend_from_slice(&[0x44; 96]);
        ssz.extend(indices.iter().flat_map(|index| index.to_le_bytes()));
        ssz
    }

    fn attester_slashing(first: &[u64], second: &[u64]) -> Vec<u8> {
        let (first, second) = (indexed_attestation(first), indexed_attestation(second));
        let mut ssz = 8u32.to_le_bytes().to_vec();
        ssz.extend_from_slice(&(8 + first.len() as u32).to_le_bytes());
        ssz.extend(first);
        ssz.extend(second);
        ssz
    }

    #[test]
    fn slashings_list_in_admission_order_until_removed() {
        let mut ctx = anchor_ctx();
        let mut handoff = submissions();
        let mut hand_off = |bytes: &[u8]| {
            handoff.write_with(bytes.len(), |out| out.copy_from_slice(bytes)).unwrap()
        };
        let changes = [
            PoolChange::AttesterSlashingAdded {
                id: 4,
                ssz: hand_off(&attester_slashing(&[2], &[2, 7])),
            },
            PoolChange::ProposerSlashingAdded { id: 3, ssz: hand_off(&proposer_slashing(6)) },
            PoolChange::AttesterSlashingAdded {
                id: 1,
                ssz: hand_off(&attester_slashing(&[5], &[5])),
            },
        ];
        for change in changes {
            ctx.pools.apply(change, |ssz| Some(handoff.read_buffer(ssz).unwrap().into()));
        }

        let proposers = pool(&ctx, "/eth/v1/beacon/pool/proposer_slashings");
        let [slashing] = &proposers[..] else { panic!("one proposer slashing: {proposers:?}") };
        let header = &slashing["signed_header_2"];
        assert_eq!(header["message"]["proposer_index"], "6");
        assert_eq!(header["message"]["slot"], "9");
        assert_eq!(header["message"]["body_root"], format!("0x{}", "11".repeat(32)));
        assert_eq!(header["signature"], format!("0x{}", "44".repeat(XMSS_SIGNATURE_SIZE)));

        let path = "/eth/v2/beacon/pool/attester_slashings";
        let response = answer(&ctx, &request("GET", path));
        let version = ctx.spec.fork_at_slot(ctx.node_status.wall_slot).name();
        let header = format!("Eth-Consensus-Version: {version}\r\n");
        assert!(std::str::from_utf8(&response).unwrap().contains(&header));
        let body = json(&response);
        assert_eq!(body["version"], version);
        let first_indices: Vec<_> = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|slashing| slashing["attestation_1"]["attesting_indices"][0].clone())
            .collect();
        assert_eq!(first_indices, ["5", "2"], "admission order");
        assert_eq!(
            body["data"][1]["attestation_2"]["attesting_indices"],
            serde_json::json!(["2", "7"])
        );
        assert_eq!(body["data"][1]["attestation_2"]["signature"], format!("0x{}", "44".repeat(96)));

        ctx.pools.apply(PoolChange::AttesterSlashingRemoved { id: 1 }, |_| None);
        ctx.pools.apply(PoolChange::ProposerSlashingRemoved { id: 3 }, |_| None);
        assert_eq!(pool(&ctx, path).len(), 1);
        assert!(pool(&ctx, "/eth/v1/beacon/pool/proposer_slashings").is_empty());
    }

    #[test]
    fn a_slashing_overwritten_before_mirroring_is_missed() {
        let mut ctx = anchor_ctx();
        let mut handoff = submissions();
        let ssz = handoff.write_with(4, |out| out.fill(0)).unwrap();
        ctx.pools.apply(PoolChange::ProposerSlashingAdded { id: 0, ssz }, |_| None);
        assert!(pool(&ctx, "/eth/v1/beacon/pool/proposer_slashings").is_empty());
    }
}
