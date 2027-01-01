use std::{net::SocketAddr, num::NonZeroUsize, ops::Range, path::PathBuf, thread};

use clap::{ArgGroup, Parser};
use silver_common::Error;
use silver_config::{BootSource, Network};

use crate::{
    config::{Config, DutyTelemetry, Identity, ProposalConfig, SignerConfig},
    keys::HARDENED_OFFSET,
    pq_variant::distributed::{DvConfig, remote::RemoteSigner},
};

/// Silver validator client.
#[derive(Debug, Parser)]
#[command(version, group(ArgGroup::new("keys").required(true).multiple(true)))]
pub struct Args {
    /// `mainnet`, `hoodi`, `sepolia`, or a devnet's metadata directory
    /// holding its `config.yaml`.
    #[arg(long, default_value = "mainnet")]
    network: Network,
    #[arg(long)]
    beacon_node: String,
    /// Export proposer duties over OTLP gRPC. The VC owns only the orbit group.
    #[arg(long, value_delimiter=',', action=clap::ArgAction::Set, value_parser=["orbit"])]
    telemetry_events: Option<Vec<String>>,
    #[arg(long, default_value = "http://localhost:4317")]
    telemetry_endpoint: String,
    #[arg(long, default_value = "unknown")]
    telemetry_deployment_ref: String,
    /// Private Prometheus bind address for exporter health. Requires the
    /// metrics feature.
    #[arg(long, requires = "telemetry_events")]
    telemetry_metrics_bind: Option<SocketAddr>,
    /// One owner-only JSON file per validator with a 40-byte `pubkey` and
    /// 32-byte `privkey` and `vrf_seed`, all 0x-prefixed hex.
    #[arg(long, group = "keys")]
    keys_dir: Option<PathBuf>,
    /// ERC-8519 leanXMSS keystores, `*.json` or
    /// `<0xpubkey>/voting-keystore.json`, each holding an ERC-8517 account
    /// seed. With --distributed, threshold keystores instead: `*.json`, each
    /// with its password in the sibling `.txt`, as charon publishes them after
    /// its ceremony's lock is agreed.
    #[arg(long, group = "keys")]
    keystores_dir: Option<PathBuf>,
    /// The keystores' passwords, one file per `0x`-prefixed leanXMSS pubkey.
    /// Not used with --distributed.
    #[arg(long, requires = "keystores_dir", conflicts_with = "distributed")]
    secrets_dir: Option<PathBuf>,
    /// A BIP-39 mnemonic, with no passphrase, whose ERC-8517 validator
    /// accounts on the network's `DEPOSIT_CHAIN_ID` are the keys. Readable by
    /// its owner only.
    #[arg(long, group = "keys", requires = "accounts")]
    mnemonic_file: Option<PathBuf>,
    /// The mnemonic's accounts to sign for, `START..END`, END excluded.
    #[arg(long, requires = "mnemonic_file", value_parser = parse_accounts)]
    accounts: Option<Range<u32>>,
    /// Trusted JSON array of validator_index, bls_pubkey, xmss_pubkey, vrf_root
    /// and keystore path.
    #[arg(long, requires = "bls_secrets_dir")]
    validator_map: Option<PathBuf>,
    /// EIP-2335 passwords named by BLS public key.
    #[arg(long, requires = "validator_map")]
    bls_secrets_dir: Option<PathBuf>,
    /// Holds each key's leaf record and expanded-key cache.
    #[arg(long)]
    data_dir: PathBuf,
    /// Create missing counters for new keys only. Supply --pq-registrations
    /// for any proofs already signed. Never recreate a lost counter or use
    /// the same key on another signer or builder.
    #[arg(long)]
    init_leaf_records: bool,
    /// JSON lines from eth2-val-tools pq-registration. Include every proof
    /// for every loaded key, even if never submitted on chain. Skip through
    /// the highest leaf_index for each xmss_pubkey.
    #[arg(long)]
    pq_registrations: Option<PathBuf>,
    /// Build missing pruned keys locally from this eth2-val-tools 0.25
    /// parameters .json file. Full trees require precomputed caches.
    #[arg(long, conflicts_with_all = ["xmss_cache_url", "vrf_state_url"])]
    key_ranges: Option<PathBuf>,
    /// eth2-val-tools 0.25 .xmss file (URL or path). The matching .json,
    /// .bin and .vrf files share its stem. The validator map or PQ genesis.ssz
    /// authenticates both keys. Omit for a restart from local caches.
    #[arg(long)]
    xmss_cache_url: Option<String>,
    /// Override the .vrf file location. Without --xmss-cache-url its
    /// siblings supply the other generator files. An HTTP server without
    /// Range support must stream through the last requested VRF account.
    /// Remote XMSS caches always require Range support.
    #[arg(long)]
    vrf_state_url: Option<String>,
    /// Signer tiles, each signing for its share of the keys on its own
    /// thread. Half the cores, up to 4, when absent.
    #[arg(long)]
    signer_tiles: Option<NonZeroUsize>,
    /// Sign as one operator of threshold leanXMSS distributed validators
    /// behind a DV middleware (charon), with the shares in --keystores-dir.
    /// Shares open without the public cache: each leaf's commitment comes by
    /// proof against the keystore's `cache.hash_tree_root`. Leaf records go
    /// under `<data_dir>/dv/`. Attestations only: proposals, PTC votes and
    /// preferences are refused.
    #[arg(
        long,
        conflicts_with_all = [
            "keys_dir",
            "mnemonic_file",
            "suggested_fee_recipient",
            "pq_registrations",
            "key_ranges",
            "xmss_cache_url",
            "vrf_state_url",
            "validator_map",
            "bls_secrets_dir",
        ]
    )]
    distributed: bool,
    /// With --distributed, hold no share: forward round 1 and round 2 to
    /// this remote signer (the threshold extension of the remote signing
    /// API), in place of --keystores-dir.
    #[arg(
        long,
        group = "keys",
        requires_all = ["distributed", "dv_share_index"],
        conflicts_with = "keystores_dir"
    )]
    remote_signer_url: Option<String>,
    /// This operator's zero-based share index, which a group key does not
    /// reveal. Keyless clusters are 3-of-4.
    #[arg(long, requires = "remote_signer_url", value_parser = clap::value_parser!(u8).range(0..4))]
    dv_share_index: Option<u8>,
    /// The QBFT rounds whose round-1 shares ride on COMMITs; the middleware
    /// refuses any other count.
    #[arg(long, requires = "distributed", default_value_t = 3)]
    dv_attester_rounds: u32,
    /// Proposes only when set.
    #[arg(long, value_parser = parse_fee_recipient)]
    suggested_fee_recipient: Option<[u8; 20]>,
    /// At most 32 bytes of UTF-8, carried in every proposed block.
    #[arg(long, value_parser = parse_graffiti)]
    graffiti: Option<[u8; 32]>,
    /// Proposer preferences' target.
    #[arg(long, default_value_t = DEFAULT_GAS_LIMIT)]
    gas_limit: u64,
}

const DEFAULT_GAS_LIMIT: u64 = 60_000_000;
const MAX_DEFAULT_SIGNER_TILES: usize = 4;

impl Args {
    pub fn config(self) -> Result<Config, Error> {
        let proposals = self.suggested_fee_recipient.map(|fee_recipient| ProposalConfig {
            fee_recipient,
            graffiti: self.graffiti.unwrap_or_default(),
            gas_limit: self.gas_limit,
        });
        let spec = self.network.spec()?;
        if self.distributed && spec.pq_fork_epoch != 0 {
            return Err(Error::ConfigError("--distributed needs an Izar genesis".into()));
        }
        if self.distributed && self.keystores_dir.is_none() && self.remote_signer_url.is_none() {
            return Err(Error::ConfigError(
                "--distributed needs --keystores-dir or --remote-signer-url".into(),
            ));
        }
        if self.keystores_dir.is_some() && !self.distributed && self.secrets_dir.is_none() {
            return Err(Error::ConfigError("--keystores-dir needs --secrets-dir".into()));
        }
        let identities = match (&self.validator_map, spec.pq_fork_epoch) {
            (None, 0) => Default::default(),
            (Some(_), 0) => {
                return Err(Error::ConfigError("PQ genesis uses the genesis registry".into()))
            }
            (Some(path), _) => Identity::read(path)?,
            _ => {
                return Err(Error::ConfigError(
                    "a live fork needs --validator-map and --bls-secrets-dir".into(),
                ))
            }
        };
        let telemetry = if self.telemetry_events.is_some() {
            let genesis = self.network.devnet_genesis()?.ok_or_else(|| {
                Error::ConfigError("Orbit duties require a PQ devnet genesis".into())
            })?;
            Some(DutyTelemetry {
                genesis,
                endpoint: self.telemetry_endpoint,
                deployment: self.telemetry_deployment_ref,
                metrics_bind: self.telemetry_metrics_bind,
            })
        } else {
            None
        };
        let (keystores_dir, distributed) =
            if self.distributed { (None, self.keystores_dir) } else { (self.keystores_dir, None) };
        let genesis_validators_root = self.network.genesis_validators_root()?;
        let remote = self.remote_signer_url.map(|url| RemoteSigner {
            url,
            share_index: self.dv_share_index.map_or(0, usize::from),
            fork_previous_version: spec.fork_version_at(spec.pq_fork_epoch.saturating_sub(1)),
            fork_current_version: spec.pq_fork_version,
            fork_epoch: spec.pq_fork_epoch,
            genesis_validators_root,
        });
        let distributed = (self.distributed).then(|| DvConfig {
            dir: distributed.unwrap_or_default(),
            anchor_epoch: spec.pq_fork_epoch,
            records_dir: self.data_dir.join("dv"),
            init_leaf_records: self.init_leaf_records,
            attester_rounds: self.dv_attester_rounds,
            chain_id: spec.deposit_chain_id,
            remote,
        });
        Ok(Config {
            distributed,
            telemetry,
            genesis_validators_root,
            beacon_node: self.beacon_node,
            signer: SignerConfig {
                identities,
                bls_secrets_dir: self.bls_secrets_dir,
                pq_fork_epoch: spec.pq_fork_epoch,
                keys_dir: self.keys_dir,
                keystores_dir,
                secrets_dir: self.secrets_dir,
                mnemonic_file: self.mnemonic_file,
                accounts: self.accounts.unwrap_or_default(),
                deposit_chain_id: spec.deposit_chain_id,
                data_dir: self.data_dir,
                init_leaf_records: self.init_leaf_records,
                pq_registrations: self.pq_registrations,
                key_ranges: self.key_ranges,
                genesis_state: match self.network.boot_source()? {
                    BootSource::Genesis(path) => Some(path),
                    _ => None,
                },
                xmss_cache_url: self.xmss_cache_url,
                vrf_state_url: self.vrf_state_url,
            },
            signer_tiles: self.signer_tiles.map_or_else(default_signer_tiles, NonZeroUsize::get),
            proposals,
            spec,
        })
    }
}

/// The other half is left to the beacon node and leanVM beside it.
fn default_signer_tiles() -> usize {
    let cores = thread::available_parallelism().map_or(1, NonZeroUsize::get);
    (cores / 2).clamp(1, MAX_DEFAULT_SIGNER_TILES)
}

fn parse_fee_recipient(text: &str) -> Result<[u8; 20], String> {
    let mut address = [0; 20];
    let hex = text.strip_prefix("0x").ok_or("not 0x-prefixed")?;
    hex::decode_to_slice(hex, &mut address).map_err(|_| "not a 20-byte hex address")?;
    Ok(address)
}

fn parse_accounts(text: &str) -> Result<Range<u32>, String> {
    let (start, end) = text.split_once("..").ok_or("not START..END")?;
    let bound = |text: &str| text.parse::<u32>().map_err(|_| format!("{text} is not an account"));
    let accounts = bound(start)?..bound(end)?;
    if accounts.is_empty() || accounts.end > HARDENED_OFFSET {
        return Err(format!("{text} is empty or reaches past account 2^31 - 1"));
    }
    Ok(accounts)
}

fn parse_graffiti(text: &str) -> Result<[u8; 32], String> {
    let mut graffiti = [0; 32];
    graffiti.get_mut(..text.len()).ok_or("longer than 32 bytes")?.copy_from_slice(text.as_bytes());
    Ok(graffiti)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use silver_preset::PRESET_BASE;

    use super::*;

    const REQUIRED: [&str; 4] =
        ["silver-vc", "--beacon-node=http://bn:5052", "--keys-dir=/keys", "--data-dir=/data"];

    fn configured(args: Args) -> Config {
        try_configured(args).unwrap()
    }

    fn try_configured(mut args: Args) -> Result<Config, Error> {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("config.yaml"),
            format!("CONFIG_NAME: {PRESET_BASE}\nPRESET_BASE: {PRESET_BASE}\nIZAR_FORK_EPOCH: 0\nDEPOSIT_CHAIN_ID: 1\n"),
        )
        .unwrap();
        fs::write(dir.path().join("genesis.ssz"), [0u8; 40]).unwrap();
        args.network = Network::Devnet(dir.path().into());
        args.config()
    }

    fn config(extra: &[&str]) -> Config {
        configured(Args::try_parse_from([&REQUIRED[..], extra].concat()).unwrap())
    }

    #[test]
    fn signer_tiles_default_to_spare_cores() {
        assert!((1..=MAX_DEFAULT_SIGNER_TILES).contains(&config(&[]).signer_tiles));
        assert_eq!(config(&["--signer-tiles=12"]).signer_tiles, 12);
        assert!(Args::try_parse_from([&REQUIRED[..], &["--signer-tiles=0"]].concat()).is_err());
    }

    #[test]
    fn proposes_only_with_a_fee_recipient() {
        let config = config(&[]);
        assert_eq!(config.spec.network_name(), PRESET_BASE);
        assert_eq!(config.proposals, None);

        let proposals =
            self::config(&["--suggested-fee-recipient=0x1111111111111111111111111111111111111111"])
                .proposals;
        assert_eq!(
            proposals,
            Some(ProposalConfig {
                fee_recipient: [0x11; 20],
                graffiti: [0; 32],
                gas_limit: DEFAULT_GAS_LIMIT,
            })
        );
    }

    #[test]
    fn graffiti_pads_and_rejects_overflow() {
        let args = [
            "--suggested-fee-recipient=0x1111111111111111111111111111111111111111",
            "--graffiti=silver",
        ];
        assert_eq!(&config(&args).proposals.unwrap().graffiti[..7], b"silver\0");
        let long = format!("--graffiti={}", "x".repeat(33));
        assert!(Args::try_parse_from([&REQUIRED[..], &[&long]].concat()).is_err());
    }

    #[test]
    fn node_keys_and_data_dir_are_required() {
        assert!(Args::try_parse_from(&REQUIRED[..3]).is_err());
        assert!(Args::try_parse_from([REQUIRED[0], REQUIRED[2], REQUIRED[3]]).is_err());
        assert!(Args::try_parse_from([REQUIRED[0], REQUIRED[1], REQUIRED[3]]).is_err());
    }

    #[test]
    fn keystores_need_their_secrets() {
        let keystores = [REQUIRED[0], REQUIRED[1], REQUIRED[3], "--keystores-dir=/k"];
        assert!(try_configured(Args::try_parse_from(keystores).unwrap()).is_err());
        let config = configured(
            Args::try_parse_from([&keystores[..], &["--secrets-dir=/s"]].concat()).unwrap(),
        );
        assert_eq!(config.signer.keys_dir, None);
        assert_eq!(config.signer.secrets_dir.as_deref(), Some(std::path::Path::new("/s")));
    }

    #[test]
    fn distributed_mode_takes_keystores_and_never_proposes() {
        let base = [REQUIRED[0], REQUIRED[1], REQUIRED[3]];
        let parse = |extra: &[&str]| Args::try_parse_from([&base[..], extra].concat());
        assert!(parse(&["--distributed"]).is_err(), "no --keystores-dir");
        assert!(parse(&["--distributed", "--keystores-dir=/pq", "--keys-dir=/k"]).is_err());
        assert!(parse(&["--distributed", "--keystores-dir=/pq", "--secrets-dir=/s"]).is_err());
        let fee = "--suggested-fee-recipient=0x1111111111111111111111111111111111111111";
        assert!(parse(&["--distributed", "--keystores-dir=/pq", fee]).is_err());

        let dv = configured(parse(&["--distributed", "--keystores-dir=/pq"]).unwrap());
        assert_eq!(dv.signer.keystores_dir, None, "shares never reach the solo loader");
        let distributed = dv.distributed.unwrap();
        assert_eq!(distributed.dir, std::path::Path::new("/pq"));
        assert!(!distributed.init_leaf_records);
        assert_eq!(distributed.records_dir, std::path::Path::new("/data/dv"));
        assert_eq!(distributed.attester_rounds, 3);
        assert_eq!(distributed.chain_id, 1);
        assert!(distributed.remote.is_none());
        assert!(config(&[]).distributed.is_none());
    }

    #[test]
    fn a_keyless_client_names_its_signer_and_share_index() {
        let base = [REQUIRED[0], REQUIRED[1], REQUIRED[3]];
        let parse = |extra: &[&str]| Args::try_parse_from([&base[..], extra].concat());
        let (url, index) = ("--remote-signer-url=http://signer:9000", "--dv-share-index=1");
        assert!(parse(&["--distributed", url]).is_err(), "no share index");
        assert!(parse(&[url, index]).is_err(), "not --distributed");
        assert!(parse(&["--distributed", url, index, "--keystores-dir=/pq"]).is_err());
        assert!(parse(&["--distributed", url, "--dv-share-index=4"]).is_err(), "3-of-4");

        let dv = configured(parse(&["--distributed", url, index]).unwrap());
        let remote = dv.distributed.unwrap().remote.unwrap();
        assert_eq!((remote.url.as_str(), remote.share_index), ("http://signer:9000", 1));
        assert_eq!(remote.fork_epoch, 0);
    }

    #[test]
    fn mnemonic_needs_its_accounts_on_the_networks_chain() {
        let mnemonic = [REQUIRED[0], REQUIRED[1], REQUIRED[3], "--mnemonic-file=/m"];
        assert!(Args::try_parse_from(mnemonic).is_err(), "no accounts");
        let parse = |accounts: &str| {
            Args::try_parse_from([&mnemonic[..], &[&format!("--accounts={accounts}")]].concat())
        };
        let signer = configured(parse("4..8").unwrap()).signer;
        assert_eq!((signer.accounts, signer.deposit_chain_id), (4..8, 1));
        for refused in ["8..4", "4..4", "4", "0..2147483649", "a..b"] {
            assert!(parse(refused).is_err(), "{refused}");
        }
        assert!(parse("0..2147483648").is_ok());
    }
}
