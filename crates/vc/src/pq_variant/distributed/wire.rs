//! The DV middleware's wire format, as charon's `core/pqdv` encodes it.

use std::iter;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use silver_common::ssz_view::{XMSS_PUBKEY_SIZE, XMSS_SIGNATURE_SIZE, XMSSSignature};
use tlxmss::wots::N;

pub const HEADER_SELECTIONS: &str = "Eth-DV-Selections";
pub const SELECTIONS_PATH: &str = "/eth/v1/validator/distributed_validator_selections";
pub const DUTY_ATTESTATION: u8 = 1;
const ROUND1_DOMAIN: &[u8] = b"threshold-leanxmss/v1";

/// 0xFFFFFFFF, a leaf no key of the profile holds, then ASCII `PQDV`.
const PARTIAL_MARKER: [u8; 8] = [0xff, 0xff, 0xff, 0xff, b'P', b'Q', b'D', b'V'];
const PARTIAL_VERSION: u8 = 1;
const PARTIAL_HEADER: usize = 16;

/// The mask context of a round-1 share of a duty in QBFT round `round`; round
/// 0 is the post-decision round.
pub fn round1_context(
    pubkey: &[u8; XMSS_PUBKEY_SIZE],
    duty: u8,
    duty_key: u64,
    round: u32,
) -> [u8; 32] {
    Sha256::new()
        .chain_update(ROUND1_DOMAIN)
        .chain_update(pubkey)
        .chain_update([duty])
        .chain_update(duty_key.to_le_bytes())
        .chain_update(round.to_le_bytes())
        .finalize()
        .into()
}

/// The bitmasks of the `t`-subsets of `n` operators that hold `operator`,
/// ascending: the order of an operator's round-1 shares.
pub fn quorums(n: usize, t: usize, operator: usize) -> Vec<u16> {
    (0u32..1 << n)
        .filter(|set| set.count_ones() as usize == t && set >> operator & 1 == 1)
        .map(|set| set as u16)
        .collect()
}

pub fn members(quorum: u16) -> Vec<usize> {
    (0..16).filter(|operator| quorum >> operator & 1 == 1).collect()
}

/// Quorum blocks of one operator at one leaf, packed into as few
/// `PQ_PARTIAL_V1` partials as fit, in the order given.
pub struct PartialBlocks<'a> {
    pub operator: u8,
    pub leaf: u32,
    /// m: the chains below digit 3 that round 2 opens.
    pub chains: usize,
    pub blocks: &'a [(u16, Vec<u8>)],
}

impl PartialBlocks<'_> {
    fn capacity(&self) -> usize {
        (XMSS_SIGNATURE_SIZE - PARTIAL_HEADER) / (2 + N * self.chains)
    }

    pub fn encode(&self) -> Vec<XMSSSignature> {
        debug_assert!(self.blocks.iter().all(|(_, shares)| shares.len() == N * self.chains));
        self.blocks
            .chunks(self.capacity().max(1))
            .map(|blocks| {
                let mut partial = [0; XMSS_SIGNATURE_SIZE];
                partial[..8].copy_from_slice(&PARTIAL_MARKER);
                partial[8..12].copy_from_slice(&[
                    PARTIAL_VERSION,
                    self.operator,
                    blocks.len() as u8,
                    self.chains as u8,
                ]);
                partial[12..16].copy_from_slice(&self.leaf.to_le_bytes());
                let mut at = PARTIAL_HEADER;
                for (quorum, shares) in blocks {
                    partial[at..at + 2].copy_from_slice(&quorum.to_le_bytes());
                    partial[at + 2..at + 2 + shares.len()].copy_from_slice(shares);
                    at += 2 + shares.len();
                }
                partial
            })
            .collect()
    }
}

#[derive(Deserialize)]
struct SelectionsJson {
    signing_root: String,
    selections: Vec<SelectionJson>,
}

#[derive(Deserialize)]
struct SelectionJson {
    validator_index: String,
    leaf_index: String,
    rho: Option<String>,
    quorums: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Selection {
    pub validator_index: u64,
    pub leaf: u32,
    /// Unset when the middleware formed no ρ in time.
    pub rho: Option<[u8; N]>,
    pub quorums: Vec<u16>,
}

/// The `Eth-DV-Selections` header of a duty-data response.
#[derive(Debug, PartialEq, Eq)]
pub struct Selections {
    /// The 32-byte signing root and 8 zero bytes, as leanXMSS signs it.
    pub signing_root: [u8; 40],
    pub selections: Vec<Selection>,
}

impl Selections {
    pub fn parse(header: &[u8]) -> Result<Self, String> {
        let json: SelectionsJson =
            serde_json::from_slice(header).map_err(|e| format!("not a selections header: {e}"))?;
        let number = |text: &str| text.parse::<u64>().map_err(|_| format!("{text} is no number"));
        let selections = json
            .selections
            .iter()
            .map(|entry| {
                Ok(Selection {
                    validator_index: number(&entry.validator_index)?,
                    leaf: u32::try_from(number(&entry.leaf_index)?)
                        .map_err(|_| "leaf past 2^32".to_owned())?,
                    rho: entry.rho.as_deref().map(|rho| hex_array(rho, "rho")).transpose()?,
                    quorums: entry
                        .quorums
                        .iter()
                        .map(|quorum| {
                            u16::try_from(number(quorum)?).map_err(|_| "quorum past u16".into())
                        })
                        .collect::<Result<_, String>>()?,
                })
            })
            .collect::<Result<_, String>>()?;
        Ok(Self { signing_root: hex_array(&json.signing_root, "signing_root")?, selections })
    }

    pub fn of(&self, validator_index: u64) -> Option<&Selection> {
        self.selections.iter().find(|selection| selection.validator_index == validator_index)
    }
}

/// One entry of a selections POST: the round-1 shares of one duty for QBFT
/// rounds 1..=K, round `r` at index `r - 1`, each the shares of every quorum
/// of the operator in order.
pub struct SharesEntry {
    pub validator_index: u64,
    pub slot: u64,
    pub leaf: u32,
    pub rounds: Vec<Vec<u8>>,
}

#[derive(Deserialize)]
struct SharesReplyJson {
    #[serde(default)]
    data: Vec<SharesResultJson>,
    #[serde(default)]
    failures: Vec<FailureJson>,
}

#[derive(Deserialize)]
struct SharesResultJson {
    validator_index: String,
    leaf_index: String,
    commitment: Option<String>,
    proof: Option<ProofJson>,
}

#[derive(Deserialize)]
struct ProofJson {
    rows_root: String,
    branch: Vec<String>,
}

#[derive(Deserialize)]
pub struct FailureJson {
    pub index: usize,
    pub message: String,
}

pub struct SharesResult {
    pub validator_index: u64,
    pub leaf: u32,
    /// tlxmss's encoding: commitment, rows root, then the branch bottom-up.
    pub proof: Option<Vec<u8>>,
}

/// The reply to a selections POST, a 200 or a 400 that lists failed entries.
#[derive(Default)]
pub struct SharesReply {
    pub results: Vec<SharesResult>,
    pub failures: Vec<FailureJson>,
}

impl SharesReply {
    pub fn parse(body: &[u8]) -> Result<Self, String> {
        let json: SharesReplyJson =
            serde_json::from_slice(body).map_err(|e| format!("not a selections reply: {e}"))?;
        let results = json
            .data
            .iter()
            .map(|result| {
                let proof = match (&result.commitment, &result.proof) {
                    (Some(commitment), Some(proof)) => {
                        let mut bytes = hex_array::<N>(commitment, "commitment")?.to_vec();
                        for node in iter::once(&proof.rows_root).chain(&proof.branch) {
                            bytes.extend_from_slice(&hex_array::<32>(node, "proof node")?);
                        }
                        Some(bytes)
                    }
                    _ => None,
                };
                Ok(SharesResult {
                    validator_index: result
                        .validator_index
                        .parse()
                        .map_err(|_| "validator_index is no number")?,
                    leaf: result.leaf_index.parse().map_err(|_| "leaf_index is no u32")?,
                    proof,
                })
            })
            .collect::<Result<_, String>>()?;
        Ok(Self { results, failures: json.failures })
    }
}

/// `N` bytes of `0x`-prefixed (or bare) hex.
pub fn hex_array<const N: usize>(text: &str, field: &str) -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    hex::decode_to_slice(text.strip_prefix("0x").unwrap_or(text), &mut bytes)
        .map_err(|_| format!("{field} is not {N} bytes of hex"))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Printed by charon's `pqdv.Quorums` and `pqdv.EncodePartial` at charon
    /// commit 1b667d413, and `pqdv.Round1Context` at 58da16ab8 (the
    /// `threshold-leanxmss/v1` tag).
    #[test]
    fn encodings_match_charon() {
        let pubkey = core::array::from_fn(|i| i as u8);
        let context =
            |round| hex::encode(round1_context(&pubkey, DUTY_ATTESTATION, 1205763, round));
        assert_eq!(context(0), "3195c62166fe6f8a7160bfcb3f571bde8b6fe237f96d9c51d7c88e0d4efa3b01");
        assert_eq!(context(1), "58f5810dcb38ae4260fa6cf3b2c101d8b26fa121bba7b9230a924c0adddf88be");
        assert_eq!(context(3), "38f2e153021df9cece1495383d39295cae43386f67458d185a4e5804b2c10317");
        assert_eq!(quorums(5, 3, 2), [7, 13, 14, 21, 22, 28]);

        let chains = 46;
        let blocks = [(7, vec![0xaa; N * chains]), (14, vec![0xbb; N * chains])];
        let partials =
            PartialBlocks { operator: 1, leaf: (1 << 24) + 7, chains, blocks: &blocks }.encode();
        assert_eq!(partials.len(), 1);
        assert_eq!(
            hex::encode(Sha256::digest(partials[0])),
            "2bdb8f3b446d9108273758db727bdf8924f0aa2e4daa04b808512550b2b15695"
        );
    }

    #[test]
    fn quorums_follow_charon() {
        assert_eq!(quorums(4, 3, 0), [7, 11, 13]);
        assert_eq!(quorums(4, 3, 1), [7, 11, 14]);
        assert_eq!(quorums(4, 3, 3), [11, 13, 14]);
        assert_eq!(quorums(10, 5, 0).len(), 126);
        assert_eq!(members(13), [0, 2, 3]);
    }

    #[test]
    fn a_header_parses_as_charon_writes_it() {
        let root = format!("0x{}{}", "ab".repeat(32), "00".repeat(8));
        let rho = format!("0x{}", "cd".repeat(N));
        let header = format!(
            r#"{{"signing_root":"{root}","selections":[{{"validator_index":"1234","leaf_index":"16777313","rho":"{rho}","quorums":["13","7","11"]}},{{"validator_index":"1250","leaf_index":"16777313","rho":null,"quorums":["13","7","11"]}}]}}"#
        );
        let parsed = Selections::parse(header.as_bytes()).unwrap();
        assert_eq!(parsed.signing_root[..32], [0xab; 32]);
        assert_eq!(parsed.of(1234).unwrap().rho, Some([0xcd; N]));
        assert_eq!(parsed.of(1250).unwrap(), &Selection {
            validator_index: 1250,
            leaf: 16777313,
            rho: None,
            quorums: vec![13, 7, 11],
        });
        assert!(parsed.of(1).is_none());
        assert!(Selections::parse(b"{}").is_err());
    }

    /// charon's `errorResponse` for a partly failed batch: the results stay
    /// in `data`, so a proof survives a `LATE` entry.
    #[test]
    fn a_refused_batch_still_carries_its_proofs() {
        let commitment = format!("0x{}", "c1".repeat(N));
        let node = |byte: &str| format!("0x{}", byte.repeat(32));
        let body = format!(
            r#"{{"code":400,"message":"some entries failed","failures":[{{"index":1,"message":"LATE: past the duty's cutoff"}}],"data":[{{"validator_index":"7","leaf_index":"16777217","commitment":"{commitment}","proof":{{"rows_root":"{}","branch":["{}","{}"]}}}},{{"validator_index":"9","leaf_index":"16777217","commitment":null,"proof":null}}]}}"#,
            node("aa"),
            node("bb"),
            node("cc")
        );
        let reply = SharesReply::parse(body.as_bytes()).unwrap();
        assert_eq!(reply.failures.len(), 1);
        assert_eq!(
            (reply.failures[0].index, reply.failures[0].message.as_str()),
            (1, "LATE: past the duty's cutoff")
        );
        let proof = reply.results[0].proof.as_ref().unwrap();
        assert_eq!(proof.len(), N + 3 * 32);
        assert_eq!((&proof[..N], &proof[N..N + 32]), (&[0xc1; N][..], &[0xaa; 32][..]));
        assert!(reply.results[1].proof.is_none());
        assert_eq!((reply.results[0].validator_index, reply.results[0].leaf), (7, 16777217));
    }

    #[test]
    fn partials_hold_as_many_blocks_as_fit() {
        let chains = 46;
        let blocks = [7u16, 11, 13].map(|quorum| (quorum, vec![quorum as u8; N * chains]));
        let partials =
            PartialBlocks { operator: 0, leaf: (1 << 24) + 7, chains, blocks: &blocks }.encode();
        assert_eq!(partials.len(), 2, "two blocks of 922 bytes fill the first");
        assert_eq!(partials[0][..12], [
            0xff, 0xff, 0xff, 0xff, b'P', b'Q', b'D', b'V', 1, 0, 2, 46
        ]);
        assert_eq!(partials[0][12..16], ((1u32 << 24) + 7).to_le_bytes());
        assert_eq!(partials[0][16..18], 7u16.to_le_bytes());
        assert_eq!(partials[1][10], 1);
        assert_eq!(partials[1][16..18], 13u16.to_le_bytes());
        assert!(partials[1][18 + N * chains..].iter().all(|&byte| byte == 0));
    }
}
