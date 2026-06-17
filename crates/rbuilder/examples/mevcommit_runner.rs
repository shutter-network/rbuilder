//! Standalone runner for the mev-commit integration's runtime, with no
//! reth/CL/relay/proposer dependencies. Drives the gRPC bid stream + slot
//! rotation + (optionally) a synthetic slot so the evaluator's ACCEPT path
//! can fire without the full block-building pipeline.
//!
//! See `mevcommit-testing.md` at the repo root for the tier walkthrough.
//!
//! Tier 1 — connectivity (sidecar reachable):
//!   cargo run --example mevcommit_runner -- \
//!     --grpc-addr http://127.0.0.1:13524
//!
//! Tier 2 — same command + a bidder sending bids in another terminal.
//! Every bid will reject with `slot_not_primev` because no slot is injected.
//!
//! Tier 3 — inject a synthetic primev-flagged slot so bids whose block
//! number matches `--target-block` can ACCEPT:
//!   cargo run --example mevcommit_runner -- \
//!     --grpc-addr http://127.0.0.1:13524 \
//!     --inject-slot --target-block 100
//!
//! `--target-block` accepts either a single block (`100`) or an inclusive
//! range (`100-110`). In range mode, any bid whose `block_number` falls
//! inside [low, high] passes the block-match check. Useful when you don't
//! know exactly which block the bidder is targeting and want to sweep
//! several at once.
//!
//! Press Ctrl-C to shut down cleanly.

use std::time::Duration;

use clap::Parser;
use rbuilder::{
    live_builder::payload_events::MevBoostSlotData,
    mevcommit::{
        slot_state::{self, SlotMeta},
        MevCommitConfig, MevCommitService,
    },
};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tracing::info;
use tracing_subscriber::EnvFilter;

/// Either a single block (`Single(N)`) or an inclusive range
/// (`Range(low, high)`). Used by `--target-block` so the runner accepts
/// both forms.
#[derive(Clone, Debug)]
enum BlockSpec {
    Single(u64),
    Range(u64, u64),
}

impl BlockSpec {
    fn as_range(&self) -> (u64, u64) {
        match self {
            Self::Single(n) => (*n, *n),
            Self::Range(low, high) => (*low, *high),
        }
    }

    fn describe(&self) -> String {
        match self {
            Self::Single(n) => format!("{n}"),
            Self::Range(low, high) => format!("{low}..={high}"),
        }
    }
}

fn parse_block_spec(s: &str) -> Result<BlockSpec, String> {
    if let Some((low_s, high_s)) = s.split_once('-') {
        let low: u64 = low_s
            .trim()
            .parse()
            .map_err(|e| format!("invalid range low '{low_s}': {e}"))?;
        let high: u64 = high_s
            .trim()
            .parse()
            .map_err(|e| format!("invalid range high '{high_s}': {e}"))?;
        if low > high {
            return Err(format!("range low ({low}) must be <= high ({high})"));
        }
        Ok(BlockSpec::Range(low, high))
    } else {
        let n: u64 = s
            .trim()
            .parse()
            .map_err(|e| format!("invalid block number '{s}': {e}"))?;
        Ok(BlockSpec::Single(n))
    }
}

#[derive(Parser, Debug)]
#[command(about = "Drive the rbuilder mev-commit integration in isolation (no reth/CL/relay).")]
struct Args {
    /// gRPC address of the co-located mev-commit provider sidecar.
    #[arg(long, default_value = "http://127.0.0.1:13524")]
    grpc_addr: String,

    /// `shutter_fetch_timeout_ms` to use for the background prefetch task.
    #[arg(long, default_value_t = 2000)]
    shutter_fetch_timeout_ms: u64,

    /// Inject a synthetic slot so the evaluator can ACCEPT bids. Without
    /// this, `SlotPreconfState` stays at the empty placeholder (is_primev
    /// = false) and every bid rejects as `slot_not_primev` (Tier 2).
    #[arg(long)]
    inject_slot: bool,

    /// Target block — either a single block number (`100`) or an inclusive
    /// range (`100-110`). Bids whose `block_number` falls inside the
    /// (range or single-element) interval pass the block-match check.
    #[arg(long, default_value = "100", value_parser = parse_block_spec)]
    target_block: BlockSpec,

    /// Block gas limit for the injected slot.
    #[arg(long, default_value_t = 30_000_000)]
    block_gas_limit: u64,

    /// Periodic status print interval in seconds.
    #[arg(long, default_value_t = 5)]
    status_interval_secs: u64,
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            // Default to info,rbuilder=debug so the bid stream / prefetch
            // logs are visible.
            EnvFilter::new("info,rbuilder=debug")
        }))
        .init();

    let args = Args::parse();
    info!(?args, "starting mev-commit runner");

    let config = MevCommitConfig {
        enabled: true,
        provider_grpc_addr: args.grpc_addr.clone(),
        shutter_fetch_timeout_ms: args.shutter_fetch_timeout_ms,
        ..MevCommitConfig::default()
    };

    let cancel = CancellationToken::new();
    let slot_state = slot_state::shared_empty();

    // The rotation loop consumes this receiver. We never broadcast on the
    // sender in this runner — slot state is mutated manually via
    // `slot_state::rotate` below (Tier 3 path).
    let (_slot_tx, slot_rx) = broadcast::channel::<MevBoostSlotData>(8);

    let runtime =
        MevCommitService::new(config).start(slot_state.clone(), cancel.clone(), slot_rx)?;

    if args.inject_slot {
        let block_range = args.target_block.as_range();
        slot_state::rotate(
            &slot_state,
            SlotMeta::block_range(1, block_range, args.block_gas_limit, true),
        );
        info!(
            target_block = %args.target_block.describe(),
            block_gas_limit = args.block_gas_limit,
            "injected synthetic primev slot — evaluator ACCEPT path is reachable"
        );
    } else {
        info!(
            "no slot injected — every bid will reject as `slot_not_primev` (Tier 1/2 mode). \
             Pass --inject-slot to enable ACCEPT path."
        );
    }

    // Periodic status snapshot for human-readable progress without
    // hitting the Prometheus endpoint.
    let status_state = slot_state.clone();
    let status_cancel = cancel.clone();
    let status_interval = Duration::from_secs(args.status_interval_secs);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(status_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = status_cancel.cancelled() => return,
                _ = tick.tick() => {
                    let snap = status_state.read();
                    info!(
                        slot = snap.slot(),
                        target_block = snap.target_block(),
                        is_primev = snap.is_primev(),
                        commitments = snap.commitment_count(),
                        reserved_gas = snap.reserved_gas(),
                        "slot state snapshot"
                    );
                }
            }
        }
    });

    tokio::signal::ctrl_c().await?;
    info!("received Ctrl-C; cancelling tasks");
    cancel.cancel();

    for handle in runtime.tasks {
        let _ = handle.await;
    }
    info!("shutdown complete");
    Ok(())
}
