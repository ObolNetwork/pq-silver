# Silver

[![Release](https://img.shields.io/github/v/release/gattaca-com/silver?include_prereleases)](https://github.com/gattaca-com/silver/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A high-performance Ethereum consensus client.

## orb-devnet-1

This branch follows the [orb-devnet-1 spec](https://notes.ethereum.org/@ethpandaops/orb-devnet-1).
Gloas, Heze and Izar are all active from genesis, and orbit is part of Izar.
It is pinned to [consensus-specs `v1.7.3`](https://github.com/ethereum/consensus-specs/releases/tag/v1.7.3)
and [leanVM `bindings-v0.25.0`](https://github.com/leanEthereum/leanVM/releases/tag/bindings-v0.25.0).
Clients on `v1.7.2` do not interoperate, because the execution requests root changed.

Use a devnet network directory with `config.yaml` and `genesis.ssz`. Proposals
use the connected execution client. Live upgrades from Heze, external bid
selection and clustered signing are outside this devnet.

```bash
cargo build --release --locked -p silver -p silver_vc
make -C crates/beacon_state/tile -j2 pq-test PRESETS="mainnet minimal"
```

Read the [genesis checks and signer setup](kurtosis/README.md#orb-devnet-1)
before starting a node. The public-network examples below apply to the
released Fulu and Gloas client. Prebuilt releases are linux-x86_64 only.

Storage uses io_uring on Linux 5.15 or newer. Where io_uring is unavailable or
blocked, it falls back to a thread pool.

## Quick start (mainnet)

Silver works with any execution client (EL) that supports the engine API. This
example runs [ethrex](https://github.com/lambdaclass/ethrex) next to it:

```bash
curl -L https://github.com/gattaca-com/silver/releases/latest/download/silver-linux-x86_64 -o silver
curl -L https://github.com/lambdaclass/ethrex/releases/latest/download/ethrex-linux-x86_64 -o ethrex
chmod +x silver ethrex

openssl rand -hex 32 > jwt.hex

nohup ./ethrex --network mainnet --authrpc.jwtsecret jwt.hex > ethrex.log 2>&1 &
nohup ./silver --execution-endpoint http://localhost:8551 --jwt-secret jwt.hex > silver.out 2>&1 &
```

Open UDP ports 31133 (discovery) and 31123 (QUIC peers) to the internet. The
first start takes a few minutes to download a recent state.

An EL on another machine works too: point `--execution-endpoint` at its engine
API URL and give both the same JWT secret file.

To run it under systemd, with telemetry, see [running as a service](docs/running.md).

## Check it works

[Silver Surfer](crates/surfer/README.md) is a live dashboard for the node,
shipped in each release. Run it on the same machine:

```bash
curl -L https://github.com/gattaca-com/silver/releases/latest/download/silver_surfer-linux-x86_64 -o silver_surfer
chmod +x silver_surfer && ./silver_surfer
```

Or ask the beacon API on port 5051:

```bash
curl -s localhost:5051/eth/v1/node/syncing     # synced: "sync_distance":"0", "is_syncing":false
curl -s localhost:5051/eth/v1/node/peer_count  # "connected" well above zero
```

Logs go to `/tmp/logs/silver.<date>`.

### Verify the download

Each release file has a `.sha256` and a build attestation:

```bash
curl -sL https://github.com/gattaca-com/silver/releases/latest/download/silver-linux-x86_64.sha256 \
  | sed 's/silver-linux-x86_64/silver/' | sha256sum -c
gh attestation verify silver --repo gattaca-com/silver   # proves Silver's CI built it
```

## Networks

### hoodi or sepolia

```bash
./silver --network hoodi --execution-endpoint http://localhost:8551 --jwt-secret jwt.hex
```

The name brings the network's spec, bootnodes and checkpoint providers. Its
data lives in `~/.local/silver/<network>`.

### Devnet

Point `--network` at the devnet's published metadata directory:

```bash
./silver --network /path/to/<devnet>/metadata --execution-endpoint http://localhost:8551 --jwt-secret jwt.hex
```

Silver reads only these files from it:

| File | Use |
|---|---|
| `config.yaml` | The spec. Missing keys default to mainnet values. |
| `genesis.ssz` | The boot state until a checkpoint is persisted, then the chain's identity. Required. |
| `bootstrap_nodes.yaml` | The bootnodes, as a list of ENRs. Optional. |

Its data lives in a `~/.local/silver/devnet-<root>-<genesis time>` subdirectory.
Silver logs the path at startup.

## Flags

`silver --help` lists every flag, and `silver --version` prints the version.
Flags override the config file. The common ones are:

- `--network <name or dir>`
- `--config <path>`
- `--execution-endpoint <url>`
- `--jwt-secret <path>`

## Config file

Pass it with `--config <path>`. Every key is optional. Missing keys default to
mainnet values. An `[engine_config]` table, if present, needs both of its keys below. Unknown keys are ignored, so check spelling. A malformed config
stops Silver at startup.

```toml
network = "mainnet"
data_storage_dir = "/var/lib/silver"

[engine_config]
execution_endpoint = "http://127.0.0.1:8551"
jwt_secret = "/etc/silver/jwt.hex"
```

A supernode custodies every data column and joins every attestation subnet.
On mainnet it averages about 100 Mbit/s each way, but bursts reach about
500 Mbit/s. Its data directory holds about 400 GB:

```toml
data_column_custody_group_count = 128  # default 8
attestation_subnet_count = 64          # default 2
```

`data_column_custody_group_count` is a lower bound.
Validators attached through `prepare_beacon_proposer` raise custody to one group per 32 ETH of effective balance.
The count never falls, and is kept across restarts in `custody_group_count` in the data directory.
Data directory size grows with the count: 4096 ETH or more attached means custodying all 128 groups.

Incoming gossip is limited per connection. Set the sustained rate in bytes per second:

```toml
gossip_max_bytes_per_second = 50_000_000  # default 50 MB/s; must be positive
```

The allowance covers encoded gossip frames, including their length prefixes, before decompression.
Its burst capacity is the larger of one second's allowance and the maximum frame size plus its prefix.
Exceeding the allowance closes the connection, logs a warning, and increments `network.GossipRateLimitDisconnect`.
Each breach reports a `Fatal` misbehaviour to the peer manager, which bans the peer.

Inbound stream opens are limited per connection, with a burst of one second's allowance:

```toml
max_inbound_streams_per_second = 50  # default 50; must be positive
```

A stream over the limit is reset at accept with application error code 3.
Each reset increments `network.InboundStreamRateLimited` and reports a `LowTolerance` misbehaviour to the peer manager.

Silver's six tiles run on the cores in `tile_cores`. The number of cores picks how they share threads:

```toml
tile_cores = [0]     # optional; each core listed once, within the process's CPU set
background_core = 1  # optional; default is the core that runs Storage
```

Unset, `tile_cores` is the first core of the process's CPU set, as `taskset` or a container's cpuset gives it.
In a pod pinned to CPUs 1, 2, 5 and 6 it is `[1]`.

| Cores | Threads, one per core |
|---|---|
| 6 or more | one per tile; extra cores stay unused |
| 5 | BeaconState; Network; DataColumns; Controller; Storage + ApplicationBoundary |
| 4 | BeaconState; Network; DataColumns; Controller + Storage + ApplicationBoundary |
| 3 | BeaconState + Storage; DataColumns; Network + Controller + ApplicationBoundary |
| 2 | BeaconState + Storage; Network + Controller + DataColumns + ApplicationBoundary |
| 1 | all six |

By default all six tiles share one thread on one core.

Tiles on one thread take turns, so one long turn delays the rest.
On one core, a request can wait out an epoch transition, about 250 ms on mainnet.
[Tile layout](docs/tile-layout.md) gives the reason for each split.

Threads that are not tiles (logging, DNS lookups, disk I/O workers) run on `background_core`.
Unset, they share Storage's core, so they use no core outside `tile_cores`; `tile_cores = [3]` runs everything on core 3.
On a core that runs tiles they run only while those tiles sleep, except disk I/O workers.

### Orbit attestations

All nodes subscribe to attestation subnet 0. Validators publish individual
XMSS signatures. Proposers group votes by attestation data and order the
signatures by validator index. The mainnet preset allows 1,024 signatures
across attestations and attester slashings, including up to 128 slashing
signatures and up to 128 orbit vote signatures. Orbit membership comes from
each vote's target epoch. A missed slot can delay inclusion without changing
these limits.

### Overriding a network's defaults

These `[chain_config]` keys replace the network's own values:

| Key | Replaces |
|---|---|
| `bootstrap_enrs` | the bootnodes |
| `checkpoint_sync_urls` | the checkpoint providers, or a devnet's `genesis.ssz` |
| `checkpoint_file` | the boot state, read on every start |
| `allow_attester_slashings` | the epoch that disables attester slashings ([EIP-8560](https://eips.ethereum.org/EIPS/eip-8560)); `true` keeps them enabled |

## Prometheus metrics

Official builds include the `metrics` Cargo feature. For a local build, use `cargo build --release -p silver --features metrics`.
Enable collection in the node configuration:

```toml
[metrics]
enabled = true
bind = "127.0.0.1:5054"
```

Scrape the dedicated listener with `curl http://127.0.0.1:5054/metrics`. Collection is disabled by default.
The application boundary tile publishes snapshots every second.
It looks for new metric sources once per epoch, so a source created by a tile appears within an epoch. Flux timer histograms count samples observed since the collector attached.
For example, `histogram_quantile(0.99, sum by (le, source) (rate(silver_timer_duration_seconds_bucket{channel="processing"}[5m])))` gives processing p99 by source.

| Metric | Type | Value |
|---|---|---|
| `beacon_head_slot` | Gauge | Canonical head slot from local Status. Can decrease after a reorg. |
| `beacon_clock_time_slot`, `slotclock_present_slot` | Gauge | Wall-clock slot computed from genesis and the network's slot duration. |
| `beacon_finalized_epoch` | Gauge | Finalized checkpoint epoch in the canonical head state. |
| `beacon_current_justified_epoch` | Gauge | Current justified checkpoint epoch in the canonical head state. |
| `beacon_peer_count`, `libp2p_peers` | Gauge | Number of distinct connected peers. |
| `beacon_reorgs_total` | Counter | Number of chain reorganizations detected by fork choice. |
| `beacon_current_active_validators` | Gauge | Number of validators active in the canonical head state's epoch, including slashed validators until their exit epoch. |

Use `beacon_clock_time_slot - beacon_head_slot` for the head's distance from the clock in slots. Skipped slots also contribute to that distance.

## PQ measurement events

Orbit has no aggregate gossip or prover duties. The aggregate and prover
events described below apply only to the older aggregation experiment.

Silver emits OTLP gRPC logs using [PQ measurement spec 0.19.0](https://github.com/ethDreamer/pq-measurement-spec/tree/fbd01887e8869c4a4c8415082b25b15324648a5e)
and the `eth.telemetry/0.6` schema. Capture is opt-in per process.

| Selector | Process | Observations |
| --- | --- | --- |
| `cl` | Beacon node | Publication, receipt, processing and stages for blocks and execution payload envelopes |
| `cl-attestation` | Beacon node | Single vote publication, receipt and effective attestation subnet subscriptions |
| `orbit` | Beacon node | Proposal attempts, packing and ordinary signature verification |
| `orbit` | Validator client | Local proposer duty scheduling and completion |
| `pq` | Beacon node | Legacy aggregation and prover events |
| `bandwidth` | Beacon node | Traffic context only |

On the beacon node, pass `--telemetry-events=cl,orbit,cl-attestation` or use the
following configuration. Each selector works independently.

```toml
[telemetry]
events = ["cl", "orbit", "cl-attestation"]
endpoint = "http://localhost:4317"
deployment_ref = "devnet"
# attestation_slots = "0,3"  # Omit to measure all slots.
# producer_ref = "vc-1"      # Only for a dedicated, known producer.
```

The equivalent slot filter is `--telemetry-attestation-slots=0,3`. Use the
same zero-based positions across all compared senders and receivers. The
filter applies to individual votes only and leaves subscription history continuous.

On the validator client, pass `--telemetry-events=orbit --telemetry-deployment-ref=devnet`.
For a minimal build with exporter counters, build both binaries together with
`cargo build --release --bin silver --bin silver-vc --features silver/minimal,silver_vc/minimal,silver/metrics,silver_vc/metrics`.
Omit both minimal features for mainnet.

Set `OTEL_RESOURCE_ATTRIBUTES=eth.node.id=node-1` on each process using the
appropriate node identity. `OTEL_SERVICE_NAME` overrides the `service.name`
resource attribute. Defaults are `silver-bn` and `silver-vc`. Each process start
gets a fresh ID and sequence. Resolve references within that process and context.

`OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` takes precedence over
`OTEL_EXPORTER_OTLP_ENDPOINT`, then `--telemetry-endpoint`, then the configured
endpoint. The logs-specific and general variables also support headers and a
positive timeout in milliseconds. Use a local collector for TLS or compression.
Silver sends uncompressed gRPC over plain HTTP/2.

The `pq` family:

| Event | Exported |
| --- | --- |
| `pq.aggregate_received` | The first delivery of a gossiped aggregate to validation, once per gossip ID in a 64-slot window. |
| `pq.aggregate_processed` | The first validation of a gossiped aggregate: its verdict, validation finish, proof verification time, decoded vote and closure. `submitted`, `started` and `usable` are `not_exposed`; `admission` is `unknown`. |
| `pq.aggregate_publication` | The fan-out of an aggregate the beacon API submitted, `accepted` at stage `network`. Invocation only: no handoff, and no local failure. `origin_dispatch` is `not_exposed`. |
| `pq.operation_admitted`, `pq.operation_completed` | Each prover call, with its backend start and finish. A refused call has neither. |
| `pq.duty_scheduled`, `pq.duty_completed` | Not emitted: no hook reads the proposal schedule, the collection close or the selection. |

`pq.context` gives the reasons in `hooks`, and in `aggregate_transports.gossipsub` for `receipt`, `incomplete_receive` and `publish`:

| Hook | Declared | Reason |
| --- | --- | --- |
| `receipt` | available | As the control tile passes the message to the beacon state tile. Decompression and deduplication come before. Network deliveries only. |
| `incomplete_receive` | not applicable | A gossiped aggregate is delivered whole or not at all. |
| `validation_start` | unavailable | The one clock read precedes the fork, slot-window and duplicate gates, and follows the acceptance rules of `precheck_pq_gossip`. |
| `validation_finish` | available | After proof verification for an accepted aggregate, else after the handler returns. |
| `usable` | unavailable | No clock is read where a proof enters the pool block production reads. `pool_outcome` reports the store of a merge input; a block packs the proof only after a later merge. |
| `publish` | available | Invocation only. The fan-out returns nothing, may reach no peer and reports no recipient count. Its acceptance is `origin_admission`. |
| `publish.origin_dispatch` | unavailable | A peer's outbound queue accepts the frame on the network tile, which is not passed the gossip ID. |
| `backend_start`, `backend_finish` | available | Around one prover call. The interval includes proof serialization. |
| `caller_scope` | unavailable | The aggregator reads no clock around the prover request. |

`pq.duty` on an operation names the duty its proof target serves. No duty record resolves it.

The `bandwidth` family declares every descriptor direction `not_exposed` in `eth.cl.traffic_context`:

| Direction | Reason |
| --- | --- |
| Receive | The count skips a publish entry without a data field. A frame over the peer's byte rate is dropped undecoded. |
| Transmit | The count parses each queued frame again for its payload length. A frame whose buffer slot is reused under that read is queued uncounted. |

The execution payload envelope descriptor is `not_applicable` when the fork schedule has no Gloas fork.

### Measurement boundaries

- **Publication** starts when the control tile receives the complete local SSZ
  for gossip. Invocation and result bracket the synchronous peer manager call.
  An accepted call can reach zero peers. Earlier API filters have no handoff.
  API submissions have role `api_submission` unless the operator identifies a
  dedicated producer with `producer_ref`. Never set it on a shared ingress.
- **Block and envelope receipts** cover gossip after decompression and
  deduplication, before queueing. The first observation per gossip ID is kept
  for 64 receiver slots, up to 4,096 keys. Delivery proves admission but the
  exact admission timestamp is unavailable. Each inline retry of a parked
  object gets its own attempt. RPC and disk replay are outside this path.
- **Validation** ends at relay for blocks accepted on gossip checks.
  A later failure belongs to import. Unrelayed blocks finish at the transition
  decision before fork choice insertion. Syncing covers gossip checks only.
  Envelopes parked for an unseen block have a deferred verdict.
- **Envelope stages** record the raw `newPayload` reply or call failure before
  optimistic conversion, the post-execution availability decision, and successful
  fork choice import including optimistic import. Bootstrap and finalized sync
  can bypass availability. An abandoned wait has no inferred terminal outcome.
- **Single attestations** sample by the signed vote slot modulo slots per epoch.
  Receipt time is taken after fast duplicate filtering and decompression, before
  computing the gossip ID and queueing. Only delivered copies count. The
  observed digest, subnet and gossip ID identify a receipt for four receiver
  slots, up to 16,384 keys. Subscription snapshots track effective local
  membership per digest at startup, epoch boundaries and recovery from gaps.
  Changes are captured as they happen. A gap leaves receiver eligibility unknown.
- **Packing** measures the synchronous vote selection and encoding pass.
  Eligible counts use the filtered pool before caps. Selected counts use each
  vote's target epoch to distinguish core from orbit. Attester slashing
  signatures reduce the ordinary budget separately.
- **Verification** covers ordinary vote signatures in decoded PQ block
  applications. Fresh counts cover actual verification work. A produced-state
  shortcut reports `not_reached` even when the input count is known.
- **Duties** begin when the VC accepts an assignment after checking its
  dependent root. A successful REST response alone cannot establish network
  publication. In that case the VC closes with `unknown` and preserves any
  known candidate root. The beacon node records its own publication separately.

### Exporter health

With the metrics features enabled, scrape
`silver_events_total{source="pq_measurement"}` on each process. Use the
beacon node's Prometheus listener and enable the VC listener with
`--telemetry-metrics-bind=127.0.0.1:8080`. Keep these listeners private.
The `name` label distinguishes generated and dropped records per event type,
capture loss, subscription gaps, lost correlations, withheld receipts, summary
evictions, export errors and receiver rejections. Retries preserve record IDs
and count as export attempts. The exporter retries eligible failures up to
three attempts total. Partial rejections may have unknown event attribution.
Interpret missing observations alongside these counters and the contexts.

| Event or condition | Counter names |
| --- | --- |
| CL context and objects | `GeneratedClContext`, `GeneratedObjectPublished`, `GeneratedObjectReceived`, `GeneratedObjectProcessed`, `GeneratedObjectStage` |
| Effective subnet membership | `GeneratedSubscription` |
| Orbit context and duties | `GeneratedOrbitContext`, `GeneratedOrbitScheduled`, `GeneratedOrbitCompleted` |
| Orbit construction and verification | `GeneratedOrbitProposal`, `GeneratedOrbitVerification` |
| Terminal record loss | Replace `Generated` with `Dropped` for each name above. Unattributable losses use `DroppedUnknown`. |
| Loss before export | `CaptureLost`, `SummaryEvictions`, `ReceiptsWithheld`, `SubscriptionGaps`, `CorrelationLost` |
| Calls and acknowledgements | `ExportErrors`, `RejectedSubmissions`, `RejectionAttributionUnknown` |

Block and attestation contexts share the CL object counters. When joining
the two kinds, retain each record's context ID. The queue limits allow 16
pending block or envelope publications and 4,080 pending single votes.
Unresolved publication observations expire after two slot durations.

## Docker and Kubernetes

Release images are available as GitHub packages:

```bash
docker pull ghcr.io/gattaca-com/silver:latest
```

`latest` follows the newest release. Pin a release tag, such as `v0.1.0-alpha.17`, to stay on one version.

Images contain the same Linux amd64 `silver` and `silver_surfer` binaries attached to the corresponding release.
Recent Docker releases block io_uring in their default seccomp profile. Silver then falls back to a thread pool for
disk I/O. To keep io_uring, use a profile that allows `io_uring_setup`, `io_uring_enter` and `io_uring_register`.
Each release links to its image tag and digest. Set `LOG_STDOUT=1` and `RUST_LOG` to configure container logs.

The image runs as UID 65532. Bind-mounted data directories must be writable by that UID, or by the user selected with `--user`.

Open Surfer inside a running Silver container:

```bash
docker exec -it <container> silver_surfer
```

For Kubernetes, install the [Helm chart](charts/silver/README.md):

```bash
helm upgrade --install silver oci://ghcr.io/gattaca-com/charts/silver \
  --devel --values silver-values.yaml
```

Releases are pre-releases, so Helm needs `--devel` to pick the newest one. Use `--version` to pin one instead.

The chart guide explains the required execution endpoint, JWT Secret, storage, and UDP networking.
Maintainers can find package setup and release instructions in [publishing](docs/publishing.md).

## Build from source

Requires Rust (pinned in `rust-toolchain.toml`) and `clang`.

```bash
cargo build --profile release-prod --locked --bin silver
```

Development commands live in the `justfile`.

## License

Silver is licensed under the [MIT licence](LICENSE), with one exception.
[`crates/crypto_simd/proof/lean/`](crates/crypto_simd/proof/lean/) and everything
under it are dedicated to the public domain under
[CC0 1.0](crates/crypto_simd/proof/lean/LICENSE).
