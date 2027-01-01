//! `--remote-signer-url`: a keyless client. The share lives in a remote
//! signer that implements the threshold extension of the remote signing API
//! (DVTEE, for one). This client sends its two typed calls and packs the
//! returned blocks into partials; the signer keeps the leaf records and
//! slashing protection and checks every proof. Requests block the calling
//! tile, which is fine for a devnet's few keys.

use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

use serde::Deserialize;
use serde_json::{Value, json};
use silver_common::ssz_view::{ATTESTATION_DATA_SIZE, XMSSPubkey};
use tlxmss::wots::N;

/// The keystore scheme a remote signer lists threshold shares under.
pub const SCHEME: &str = "leanxmss-threshold-prawns-v0";
/// The devnet profile fixes keyless clusters at 3-of-4.
pub const THRESHOLD: usize = 3;
pub const OPERATORS: usize = 4;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a round-2 request keeps retrying a 503, inside the duty.
const SIGN_RETRY_FOR: Duration = Duration::from_secs(2);
const RETRY_AFTER_MAX: Duration = Duration::from_millis(500);
/// Served attestation data kept for the signer tiles, one per slot.
const SERVED_KEPT: usize = 4;
/// Commitment proofs kept per key, one per leaf.
const PROOFS_KEPT: usize = 4;

/// The operator's signer, as provisioned: its URL, this operator's zero-based
/// share index (which no group key reveals), and the Izar fork the typed
/// requests name.
#[derive(Clone, Debug)]
pub struct RemoteSigner {
    pub url: String,
    pub share_index: usize,
    pub fork_previous_version: [u8; 4],
    pub fork_current_version: [u8; 4],
    pub fork_epoch: u64,
    pub genesis_validators_root: [u8; 32],
}

pub enum RemoteError {
    /// 503: the signer is waiting for trusted time, or the target is past its
    /// horizon for now.
    NotYet,
    Failed(String),
}

pub struct Reserved {
    pub leaf: u32,
    /// One per QBFT round, each the 20-byte shares of this operator's quorums
    /// in ascending order.
    pub shares: Vec<Vec<u8>>,
}

pub struct Opened {
    pub leaf: u32,
    pub blocks: Vec<(u16, Vec<u8>)>,
}

pub struct Client {
    agent: ureq::Agent,
    signer: RemoteSigner,
    /// The typed attestation of each recent slot, set by the duty tile
    /// before it asks the signer tiles for partials.
    served: Mutex<VecDeque<(u64, Value)>>,
}

#[derive(Deserialize)]
struct ReserveReply {
    leaf: String,
    shares: Vec<String>,
}

#[derive(Deserialize)]
struct Block {
    quorum: String,
    round2: String,
}

#[derive(Deserialize)]
struct SignReply {
    leaf: String,
    blocks: Vec<Block>,
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    hex::decode(text.trim_start_matches("0x")).map_err(|e| format!("{text:?}: {e}"))
}

/// An SSZ `AttestationData` as beacon-API JSON.
fn attestation_json(data: &[u8; ATTESTATION_DATA_SIZE]) -> Value {
    let u64_at = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap()).to_string();
    json!({
        "slot": u64_at(0),
        "index": u64_at(8),
        "beacon_block_root": hex0x(&data[16..48]),
        "source": {"epoch": u64_at(48), "root": hex0x(&data[56..88])},
        "target": {"epoch": u64_at(88), "root": hex0x(&data[96..128])},
    })
}

impl Client {
    pub fn new(signer: RemoteSigner) -> Self {
        let agent = ureq::AgentBuilder::new().timeout(REQUEST_TIMEOUT).build();
        Self { agent, signer, served: Mutex::new(VecDeque::new()) }
    }

    pub fn share_index(&self) -> usize {
        self.signer.share_index
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.signer.url.trim_end_matches('/'))
    }

    /// The group keys the signer holds shares of.
    pub fn public_keys(&self) -> Result<Vec<XMSSPubkey>, String> {
        let url = self.url(&format!("/api/v1/eth2/publicKeys?scheme={SCHEME}"));
        let response = self.agent.get(&url).call().map_err(|e| format!("{url}: {e}"))?;
        let body = response.into_string().map_err(|e| format!("{url}: {e}"))?;
        let keys: Vec<String> = serde_json::from_str(&body).map_err(|e| format!("{url}: {e}"))?;
        keys.iter()
            .map(|key| {
                XMSSPubkey::try_from(unhex(key)?.as_slice())
                    .map_err(|_| format!("{key}: not a 40-byte group key"))
            })
            .collect()
    }

    fn post(&self, pubkey: &XMSSPubkey, body: &Value) -> Result<Value, RemoteError> {
        let url = self.url(&format!("/api/v1/eth2/sign/{}", hex0x(pubkey)));
        let request = self.agent.post(&url).set("Content-Type", "application/json");
        match request.send_string(&body.to_string()) {
            Ok(response) => response
                .into_string()
                .map_err(|e| e.to_string())
                .and_then(|body| serde_json::from_str(&body).map_err(|e| e.to_string()))
                .map_err(|e| RemoteError::Failed(format!("{url}: {e}"))),
            Err(ureq::Error::Status(503, _)) => Err(RemoteError::NotYet),
            Err(ureq::Error::Status(status, response)) => {
                let message = response.into_string().unwrap_or_default();
                Err(RemoteError::Failed(format!("remote signer {status}: {message}")))
            }
            Err(error) => Err(RemoteError::Failed(format!("{url}: {error}"))),
        }
    }

    /// Round 1 of the attestation at `slot` for QBFT rounds 1..=`rounds`.
    /// The signer binds the leaf to the slot before it answers.
    pub fn reserve(
        &self,
        pubkey: &XMSSPubkey,
        slot: u64,
        rounds: u32,
    ) -> Result<Reserved, RemoteError> {
        let body = json!({"type": "PQ_THRESHOLD_RESERVE", "reserve": {
            "instance_type": "ATTESTATION",
            "slot": slot.to_string(),
            "attempts": (1..=rounds).collect::<Vec<_>>(),
        }});
        let failed = RemoteError::Failed;
        let reply: ReserveReply = serde_json::from_value(self.post(pubkey, &body)?)
            .map_err(|e| failed(format!("reserve reply: {e}")))?;
        let leaf = reply.leaf.parse().map_err(|_| failed(format!("leaf {:?}", reply.leaf)))?;
        let shares = reply.shares.iter().map(|share| unhex(share)).collect::<Result<_, _>>();
        Ok(Reserved { leaf, shares: shares.map_err(failed)? })
    }

    /// Keeps the typed attestation of `slot` for the signer tiles.
    pub fn serve(&self, slot: u64, data: &[u8; ATTESTATION_DATA_SIZE]) {
        let mut served = self.served.lock().expect("no panic while served data is held");
        served.retain(|(at, _)| *at != slot);
        let fork = &self.signer;
        served.push_back((
            slot,
            json!({
                "type": "ATTESTATION",
                "fork_info": {
                    "fork": {
                        "previous_version": hex0x(&fork.fork_previous_version),
                        "current_version": hex0x(&fork.fork_current_version),
                        "epoch": fork.fork_epoch.to_string(),
                    },
                    "genesis_validators_root": hex0x(&fork.genesis_validators_root),
                },
                "attestation": attestation_json(data),
            }),
        ));
        while served.len() > SERVED_KEPT {
            served.pop_front();
        }
    }

    /// Round 2: one block per quorum, in the given order, retrying a 503
    /// briefly. The signer checks the proof, ρ and slashing protection and
    /// records the leaf before it answers.
    pub fn sign(
        &self,
        pubkey: &XMSSPubkey,
        slot: u64,
        rho: &[u8; N],
        proof: Option<&[u8]>,
        quorums: &[u16],
    ) -> Result<Opened, String> {
        let request = self
            .served
            .lock()
            .expect("no panic while served data is held")
            .iter()
            .find(|(at, _)| *at == slot)
            .map(|(_, request)| request.clone())
            .ok_or("no attestation data served for the slot")?;
        let mut body = json!({"type": "PQ_THRESHOLD_SIGN", "threshold_sign": {
            "request": request,
            "rho": hex0x(rho),
            "quorums": quorums.iter().map(u16::to_string).collect::<Vec<_>>(),
        }});
        if let Some(proof) = proof {
            body["threshold_sign"]["commitment_proof"] = json!(hex0x(proof));
        }
        let until = Instant::now() + SIGN_RETRY_FOR;
        let reply = loop {
            match self.post(pubkey, &body) {
                Ok(reply) => break reply,
                Err(RemoteError::NotYet) if Instant::now() + RETRY_AFTER_MAX < until => {
                    thread::sleep(RETRY_AFTER_MAX)
                }
                Err(RemoteError::NotYet) => return Err("remote signer not ready (503)".into()),
                Err(RemoteError::Failed(error)) => return Err(error),
            }
        };
        let reply: SignReply =
            serde_json::from_value(reply).map_err(|e| format!("sign reply: {e}"))?;
        let leaf = reply.leaf.parse().map_err(|_| format!("leaf {:?}", reply.leaf))?;
        if reply.blocks.len() != quorums.len() {
            return Err(format!("{} blocks for {} quorums", reply.blocks.len(), quorums.len()));
        }
        let blocks = reply
            .blocks
            .iter()
            .zip(quorums)
            .map(|(block, &quorum)| {
                if block.quorum != quorum.to_string() {
                    return Err(format!("block of quorum {} for quorum {quorum}", block.quorum));
                }
                Ok((quorum, unhex(&block.round2)?))
            })
            .collect::<Result<_, _>>()?;
        Ok(Opened { leaf, blocks })
    }
}

/// A share held by the remote signer. Commitment proofs from the middleware
/// pass through to it.
pub struct RemoteKey {
    proofs: Mutex<HashMap<u32, Vec<u8>>>,
}

impl RemoteKey {
    pub fn new() -> Self {
        Self { proofs: Mutex::new(HashMap::new()) }
    }

    pub fn add_proof(&self, leaf: u32, proof: &[u8]) {
        let mut proofs = self.proofs.lock().expect("no panic while proofs are held");
        proofs.insert(leaf, proof.to_vec());
        if proofs.len() > PROOFS_KEPT {
            let oldest = *proofs.keys().min().expect("not empty");
            proofs.remove(&oldest);
        }
    }

    pub fn proof(&self, leaf: u32) -> Option<Vec<u8>> {
        self.proofs.lock().expect("no panic while proofs are held").get(&leaf).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attestation_json_follows_the_ssz_layout() {
        let mut ssz = [0u8; ATTESTATION_DATA_SIZE];
        ssz[0..8].copy_from_slice(&36u64.to_le_bytes());
        ssz[16..48].fill(0x11);
        ssz[48..56].copy_from_slice(&0u64.to_le_bytes());
        ssz[56..88].fill(0x22);
        ssz[88..96].copy_from_slice(&1u64.to_le_bytes());
        ssz[96..128].fill(0x33);
        assert_eq!(
            attestation_json(&ssz),
            json!({
                "slot": "36",
                "index": "0",
                "beacon_block_root": hex0x(&[0x11; 32]),
                "source": {"epoch": "0", "root": hex0x(&[0x22; 32])},
                "target": {"epoch": "1", "root": hex0x(&[0x33; 32])},
            })
        );
    }
}
