use clap::Parser;
use silver_config::{Config, Network, Overrides, TelemetryEvents};

use crate::{BUILD_INFO, cluster_admin::ClusterCommand};

/// High-performance Ethereum consensus client. Flags override the config file.
#[derive(Parser)]
#[command(version, long_version = BUILD_INFO)]
pub struct Args {
    /// TOML config file. Every key is optional; without one, silver runs a
    /// mainnet node.
    #[arg(long)]
    config: Option<String>,
    /// `mainnet` (default), `hoodi`, `sepolia`, or a devnet's metadata
    /// directory holding its `config.yaml` and, optionally,
    /// `bootstrap_nodes.yaml`.
    #[arg(long)]
    network: Option<Network>,
    /// Engine API URL of the execution client, e.g. `http://localhost:8551`.
    #[arg(long)]
    execution_endpoint: Option<String>,
    /// The execution client's hex JWT secret file.
    #[arg(long)]
    jwt_secret: Option<String>,
    /// Run without an execution client: every payload counts as valid. For
    /// testing only.
    #[arg(long)]
    unsafe_no_el: bool,
    /// Builder API URL of the PBS sidecar, e.g. `http://localhost:18550`.
    #[arg(long)]
    pbs_endpoint: Option<String>,
    /// Comma-separated OTLP families (cl, orbit, cl-attestation, pq,
    /// bandwidth). OTEL_RESOURCE_ATTRIBUTES must set eth.node.id.
    #[arg(long, value_delimiter = ',', action = clap::ArgAction::Set)]
    telemetry_events: Option<Vec<TelemetryEvents>>,
    /// Capture votes at these comma-separated zero-based epoch positions.
    /// Defaults to all.
    #[arg(long)]
    telemetry_attestation_slots: Option<String>,
    /// OTLP gRPC receiver of the events, e.g. `http://xatu-sentry:4317`.
    /// Default: `http://localhost:4317`.
    #[arg(long)]
    telemetry_endpoint: Option<String>,
    /// Beacon API listen addresses, comma-separated, e.g. `0.0.0.0:5051`.
    #[arg(long, env = "SILVER_BEACON_API_BIND", value_delimiter = ',')]
    beacon_api_bind: Option<Vec<String>>,
    #[command(subcommand)]
    pub command: Option<ClusterCommand>,
}

impl Args {
    pub fn config(self) -> Result<Config, silver_common::Error> {
        let overrides = Overrides {
            network: self.network,
            execution_endpoint: self.execution_endpoint,
            jwt_secret: self.jwt_secret,
            unsafe_no_el: self.unsafe_no_el,
            pbs_endpoint: self.pbs_endpoint,
            telemetry_events: self.telemetry_events,
            telemetry_attestation_slots: self.telemetry_attestation_slots,
            telemetry_endpoint: self.telemetry_endpoint,
            beacon_api_bind: self.beacon_api_bind,
        };
        Config::load(self.config.as_deref(), overrides)
    }
}
