# Local kurtosis devnet

A multi-client devnet for testing silver against real CL clients with readable logs.
Use it for protocol behaviour: handshakes, RPC framing, gossip scoring, engine-API verdicts.
Do not use it for timeout or peer-supply bugs: everything is same-host, with no loss and no NAT.

There are two ways to run silver against it:

- **Host process**: `setup.sh` starts a Fulu enclave, and silver runs on the host with its own reth.
- **Participant**: silver runs inside the enclave from a Docker image, driven by a validator client.

## Prerequisites

- `kurtosis` (CLI and engine 1.22.2 or later), `docker`, `curl`, `jq`.
- Host process: `reth` on `PATH`, and a silver build.
- Participant: `tar` and `sha256sum`.
  `build-image.sh` downloads a verified Docker Buildx if the plugin is missing.

Linux only. The host process joins the enclave over the Docker bridge.

## Files

| File | Purpose |
|------|---------|
| `net.yaml` | Host-process devnet: 4 CLs, Fulu from genesis, blob spammer. |
| `setup.sh` | Starts the `net.yaml` enclave and writes silver's config. |
| `run-reth.sh` | Runs silver's own reth from the files in `el/`. |
| `net-vc.yaml` | Fulu, two silver nodes, with a Lighthouse VC and a Prysm VC. |
| `net-vc-gloas.yaml` | Silver with a Lighthouse VC, crossing Fulu to Gloas at epoch 4. |
| `net-pq.yaml` | Template for the orb-devnet-1 transition. |
| `check-orbit.py` | Verify the supplied Orbit genesis and compare beacon REST endpoints. |
| `gloas-proposals.yaml` | Assertoor test for `net-vc-gloas.yaml`. |
| `prepare-package.sh` | Downloads the pinned ethereum-package and adds the Assertoor test. Prints its path. |
| `build-image.sh` | Builds the Dockerfile's `kurtosis` target, `silver:proposing` by default. It adds the busybox shell that the launcher's `sh -c` needs. |

`setup.sh` generates `silver-devnet.toml`, `silver-devnet-network/` and `el/`.
`prepare-package.sh` and `build-image.sh` write to `.cache/`.
All of these are gitignored.

## Orbit

### PQ genesis replay

Generate the pinned PQ fixtures and replay them in Silver from the repository root.
This uses Git, Python 3 with venv support, and uv 0.13.4 or newer. If uv is
absent, Make installs a private copy under the spec checkout. The first run
fetches the spec and its locked Python dependencies.

```bash
make -C crates/beacon_state/tile -j2 pq-test PRESETS="mainnet minimal"
```

Use `pq` in place of `pq-test` to generate only. Add
`PQ_SPEC_REPO=/absolute/path/to/consensus-specs` to fetch the pinned commit
from a local Git repository. The default Make target also prepares the
ordinary EF release for `just test`. The Orbit cases go under
`crates/beacon_state/tile/consensus-spec-tests/tests/<preset>/pq/`.
Use `make -B` with the same arguments to rebuild a damaged fixture cache.
The Python generator skips tests marked for other forks in shared directories.
The Rust runners require the selected PQ cases to be present.
Upstream block fixtures marked `bls_setting: 2` carry placeholder signatures.
Only those fixtures use the preverified import path. They still check RANDAO
and state roots, and an over-budget block must fail a signature-count check.

The signed block in `sanity/blocks/orb_devnet_0/late_mixed_vote` includes
slot 1 votes from a core and an orbit validator at slot 3. Silver checks
the genesis SSZ round trip, state and duty roots, block import and rejection
of corrupted signatures. These deterministic test keys and VRF secrets are
public and unsafe for a live network.

To replay individual votes through Silver's gossip checks, run the commands
below after generating the fixtures. The test signs for every committee in
slots 1 and 2, reloads the saved votes and checks that a corrupted signature
is rejected before submitting the valid votes.

```bash
RUST_MIN_STACK=33554432 cargo test --locked -p silver_e2e --test pq_replay -- --ignored --nocapture
RUST_MIN_STACK=33554432 cargo test --locked -p silver_e2e --features silver_preset/minimal --test pq_replay -- --ignored --nocapture
```

To use a local genesis instead, set `SILVER_PQ_METADATA` to a directory with
`config.yaml` and `genesis.ssz` for the selected preset. The replay uses
synthetic keys in a temporary copy and sends no messages to the network.

### orb-devnet-1

This local smoke test starts 256 BLS validators on Gloas. Heze starts at epoch 1 and Izar activates Orbit at epoch 10.
Prysm, Lodestar and two Silver nodes each have a Prysm VC with 64 accounts.
Each wallet has four consecutive tiers.

| Local accounts | ETH per validator | Heze requests |
|---|---|---|
| 0–15 | 2,048 | Each quartet consolidates into its first account with an 8,192 ETH threshold. |
| 16–31 | 2,048 | Register individually with a 2,048 ETH threshold. |
| 32–47 | 32–100 | Register individually with a 2,048 ETH threshold. |
| 48–63 | 32 | Skip registration so all 64 exit at Izar. |

This small network exercises the transition. It cannot fill the 7,168-validator core or test a full orbit.

Use Kurtosis CLI and engine 1.22.2, Docker, Git, Go 1.26 with cgo, GNU sed and uv.
Build Silver after the fork streams merge. Supply these local images before launching.

- `ethpandaops/nethermind:hegota-devnet-1` and `ethpandaops/reth:hegota-devnet-1` support Bogota.
  They dequeue EIP-8483 requests from the validator contract at `0x8874C93c00294137fc7f76089058d1cdf40A8483`
  and the builder contract at `0xB02e5E352e1aBbD14eBB6968110CAc90270b8483`.
- `ethpandaops/prysm-beacon-chain:orb-devnet-1` and `ethpandaops/prysm-validator:orb-devnet-1` should match Prysm `073dc4b`.
  Keep the package's BLS wallets and give each VC the same account range for XMSS.
  Prysm reserves leaf zero for registration.
- `ethpandaops/lodestar:orb-devnet-1` was checked at `cfebb02a` against the generated Gloas genesis and fork schedule.

From the repository root, prepare a new directory for every chain.
The generator deploys the three contracts from `ethereum/sys-asm@38c6ece0`, including the standalone leanXMSS verifier.
The pinned eth2-val-tools uses leanVM 0.25, matching `bindings-v0.25.0` at `9e2be15f`.
The package generates BLS wallets because its PQ mode requires PQ at genesis.
The generator writes the Izar keys directly into the CL config.

```bash
kurtosis/build-image.sh silver:orb-devnet-1
work=$(kurtosis/orb-devnet-1/prepare.sh)
enclave=orb-devnet-1
kurtosis run --enclave "$enclave" "$work/ethereum-package" --args-file "$work/net.yaml" --image-download missing
```

Use only isolated test networks. The args file contains a fresh mnemonic and the withdrawal account is public.
Never reuse the directory for another genesis. Preserve signing records on restart.
Keep `registrations.jsonl` even for proofs that were never submitted. Silver needs it with `--pq-registrations` when initializing leaf records.
Regenerate the 0.25 keys and metadata for a new network. Never delete leaf records to migrate a signer.

Start registration as soon as the first Prysm and Nethermind APIs are ready.
Use a second terminal if the package is still starting. Set `work` and `enclave` there too.

```bash
endpoint() {
  local url
  url=$(kurtosis port print "$enclave" "$1" "$2") || return
  [[ "$url" == http* ]] || url="http://$url"
  printf '%s\n' "$url"
}
prysm=$(endpoint cl-1-prysm-nethermind http)
el=$(endpoint el-1-nethermind-prysm rpc)
uv run --no-project --with eth-account==0.13.7 python kurtosis/orb-devnet-1/register.py \
  "$work/registrations.jsonl" "$el" "$prysm"
```

The script checks the chain, deployed code and BLS keys before sending.
It waits for genesis, then submits 144 self-registrations and 48 consolidations at 0.0005 ETH per request.
Each consolidation follows its target in nonce order. The proof file also includes unused proofs for consolidation sources.
Heze dequeues requests from epoch 1. The script checks receipts and the self-registrations through slot 256.
The API excludes consolidations, so check the full Heze state too.
The upgrade drops records newer than the finalized checkpoint. Requests must be processed by slot 256, the first slot of epoch 8, and finalized by the upgrade.

After slot 256 and before epoch 10, capture the Heze state. Use the spec environment built by `make pq`.
The downloaded directory must contain `config.yaml` and `genesis.ssz`.

```bash
kurtosis files download "$enclave" el_cl_genesis_data "$work/genesis"
network=$(dirname "$(find "$work/genesis" -name genesis.ssz -print -quit)")
curl -fsS -H 'Accept: application/octet-stream' "$prysm/eth/v2/debug/beacon/states/head" -o "$work/heze.ssz"
spec=crates/beacon_state/tile/target/consensus-specs-b0ed6f5e2ab2394043b97d2c45f70fc1d4f79dc5
"$spec/.venv/bin/python" kurtosis/check-orbit.py "$network" --heze-state "$work/heze.ssz"
```

To check the deployed bytecode offline, run one registration and one consolidation against the EL genesis in Py-EVM.
Both calls must emit the expected Heze record.

```bash
uv run --no-project --with eth-tester==0.14.0b1 --with py-evm==0.12.1b1 \
  python kurtosis/orb-devnet-1/check-contracts.py "$network/genesis.json" "$work/registrations.jsonl"
```

Once epoch 12 finalizes, compare genesis, head, finalized checkpoint and state roots at epochs 8, 10 and 11.
Repeat if a new head arrived during the snapshot. Check that telemetry changes from `cl-attestation` to `orbit` at epoch 10.

```bash
"$spec/.venv/bin/python" kurtosis/check-orbit.py "$network" "$prysm" \
  "$(endpoint cl-2-lodestar-reth http)" "$(endpoint cl-3-silver-nethermind http)" \
  "$(endpoint cl-4-silver-reth http)" --minimum-epoch 12
```

Known problems in the other clients at these images:

- Lodestar rejects XMSS keys in its `validators` endpoint, so its Prysm VC stops signing at Izar.
- Prysm can compute wrong payload committees at the upgrade and fork itself off.
  `BeaconCommittee` looks up the committee cache by the bare seed and finds the Heze committees.

To test `silver-vc`, stop one Prysm VC and run `silver-vc` on its accounts.
Give each `silver-vc` its own `/dev/shm`, for example its own container.
Two processes on one `/dev/shm` read each other's messages.

## Host process

```bash
kurtosis/setup.sh               # enclave silver-dev; --recreate for a fresh chain
kurtosis/run-reth.sh            # separate terminal, keeps running
LOG_STDOUT=1 RUST_LOG=info,silver_network=info,silver_peer=info \
  cargo run --release --bin silver -- --config kurtosis/silver-devnet.toml
```

Without `LOG_STDOUT`, logs go to files under `LOG_PATH` (default `/tmp/logs`).
`cargo run -p silver_surfer` shows live counters.

`setup.sh` writes these into `silver-devnet.toml` and `silver-devnet-network/`:

| Field | Source |
|-------|--------|
| `network` | `silver-devnet-network/`, holding the enclave's `config.yaml`, `genesis.ssz` and `bootstrap_nodes.yaml`. |
| `external_ip_v4` | The `kt-<enclave>` bridge gateway, so peers can dial silver back. |
| `discovery_port`, `quic_port`, `data_column_custody_group_count` | Env vars, defaults 31133, 31123 and 8. |
| `engine_config.*` | `http://127.0.0.1:$ENGINE_PORT` (default 8551) and `el/jwt.hex`. |
| `chain_config.checkpoint_sync_urls` | Only with `--finalized-anchor`: the enclave's CL beacon APIs. |

Silver boots from `genesis.ssz` by default.
`--finalized-anchor` makes it checkpoint-sync from the enclave's CLs instead, once the chain has finalized.
Silver derives the fork digest and genesis time from `config.yaml` and the anchor state.

The data dir is `~/.local/silver/devnet-<first 4 bytes of genesis_validators_root>`.
Silver keeps its peer id in `node.key` there; delete it for a new identity.
Re-run `setup.sh` after an enclave restart; it wipes `el/datadir` when the EL genesis changes.

Silver gets its own reth because two CLs driving one EL fight over its fork choice.
To run without an EL, pass `--unsafe-no-el` or set `UNSAFE_NO_EL=1` for `setup.sh`.
Every payload then counts as valid, and block proposal does not work.

`net.yaml` runs `spamoor`, so blocks carry blobs and data columns.
For backfill testing, let the spammer run before launching silver.

## Participant

The silver launcher is upstream in [`ethpandaops/ethereum-package`](https://github.com/ethpandaops/ethereum-package/tree/main/src/cl/silver).
`prepare-package.sh` pins a `main` commit and checks the archive SHA-256.
It also copies `gloas-proposals.yaml` into the package as an Assertoor test.
Run it again after changing that file.

The launcher points silver at the enclave's metadata with `network`.
It sets `disable_weak_subjectivity_check = true`, since the devnet starts from genesis.
It allows each silver's service name as a beacon API host, so validator clients can reach it.
It gives each silver container 2 GiB of `/dev/shm`; Docker's 64 MiB default causes `SIGBUS`.

### Fulu validator clients

```bash
kurtosis/build-image.sh
SILVER_PACKAGE="$(kurtosis/prepare-package.sh)"
kurtosis run "$SILVER_PACKAGE" --args-file kurtosis/net-vc.yaml \
  --enclave silver-vc --image-download missing
```

### Block production across Gloas

`net-vc-gloas.yaml` runs three Lighthouse/Reth pairs and one silver/Reth pair, each with a Lighthouse VC.
Silver's VC talks only to silver, so its proposals exercise silver's local production path.
Gloas activates at epoch 4 (slot 128), about 26 minutes after genesis.
Images are pinned by digest.

The Assertoor test needs two silver Fulu proposals and three silver Gloas proposals with blobs.
It then waits for finalized epoch 5 and checks CL and EL sync.
Allow about 50 minutes; the test times out at 65.
Use a fresh enclave per run, since a rerun does not repeat the fork.
If you change `gloas_fork_epoch`, update the epoch bounds in `gloas-proposals.yaml`.

```bash
SILVER_ENCLAVE="silver-vc-gloas-$(date +%Y%m%d-%H%M%S)"
kurtosis/build-image.sh
SILVER_PACKAGE="$(kurtosis/prepare-package.sh)"
kurtosis run "$SILVER_PACKAGE" --args-file kurtosis/net-vc-gloas.yaml \
  --enclave "$SILVER_ENCLAVE" --image-download missing
```

Check the Assertoor result:

```bash
ASSERTOOR_API="$(kurtosis port print "$SILVER_ENCLAVE" assertoor http)"
SILVER_RUN_ID="$(curl -fsS "$ASSERTOOR_API/api/v1/test_runs" | jq -er '
  [.data[] | select(.test_id == "silver-gloas-proposals")] | max_by(.run_id) | .run_id')"
curl -fsS "$ASSERTOOR_API/api/v1/test_run/$SILVER_RUN_ID" \
  | jq '.data | {status, tasks: [.tasks[] | {title, status, result}]}'
```

Success needs run status `success`, and result `success` on all eight tasks.

Check one silver Gloas proposal on a reference node:

```bash
REFERENCE_API="$(kurtosis port print "$SILVER_ENCLAVE" cl-1-lighthouse-reth http)"
SILVER_BLOCK_ROOT="$(kurtosis service logs --all "$SILVER_ENCLAVE" vc-4-reth-silver-lighthouse \
  | sed -E 's/\x1b\[[0-9;]*m//g' \
  | awk '/Successfully published signed execution payload envelope/ { root = $NF } END { print root }')"
curl -fsS "$REFERENCE_API/eth/v1/beacon/headers/$SILVER_BLOCK_ROOT" | jq '.data.canonical'
curl -fsS "$REFERENCE_API/eth/v1/beacon/execution_payload_envelopes/$SILVER_BLOCK_ROOT" \
  | jq '{version, execution_optimistic, block_hash: .data.message.payload.block_hash}'
```

Expect `canonical: true`, `version: "gloas"` and `execution_optimistic: false`.
Silver's validator indices are 384–511.

For stateless Gloas production, add `--stateless-block-production` to the silver participant's `vc_extra_params`.
Silver does not emit the `finalized_checkpoint` SSE event yet.
The dashboard can therefore show silver offline while its API checks pass.

## Logs and teardown

```bash
kurtosis enclave inspect <enclave>             # service names
kurtosis service logs -f <enclave> <service>
kurtosis service logs --all <enclave> <service> # full history, not the last 200 lines
kurtosis enclave stop <enclave>                 # keeps data and logs
kurtosis enclave rm -f <enclave>
```

Services are named `cl-<n>-<cl>-<el>`, `el-<n>-<el>-<cl>` and `vc-<n>-<el>-<cl>-<vc>`.

## Notes

- **QUIC only.** Silver dials a peer only if its ENR advertises `quic`, hence the Lighthouse-heavy sets.
- **`preset: mainnet`** only; the minimal preset breaks silver's slot and epoch maths.
- **Upstream churn.** `setup.sh` pins `ethereum-package@6.1.0`.
  Its fork-epoch keys, port ids and the `el_cl_genesis_data` artifact name track that version.
