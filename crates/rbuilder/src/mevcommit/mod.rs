//! mev-commit (primev) provider integration.
//!
//! This module makes rbuilder act as a provider on the mev-commit network.
//! In the production target flow it:
//!   1. Receives bids from a co-located mev-commit Go sidecar via gRPC.
//!   2. Evaluates each bid (most checks are structural for the Shutterised
//!      path, since the tx body is still Shutter-encrypted at bid time).
//!   3. Sends ACCEPT/REJECT decisions back; sidecar handles preconf signing
//!      and on-chain commitment storage.
//!   4. At block-building time, fetches the Shutter-decrypted transaction
//!      from the sidecar and force-includes it at the committed position.
//!
//! See `mevcommit-integration-plan.md` at the repo root for the full plan.
//!
//! Phase 2 scope: real gRPC streaming + slot rotation. Decisions are
//! REJECT-everything; Phase 3 brings the evaluator and ACCEPT path.

pub mod bid_evaluator;
pub mod bid_stream;
pub mod commitment_enforcer;
pub mod config;
pub mod metrics;
pub mod proto_conv;
pub mod shutter_fetcher;
pub mod slot_state;
pub mod verify_gate;

pub use commitment_enforcer::PreconfEnforcingAlgorithm;
pub use config::MevCommitConfig;
pub use shutter_fetcher::ShutterFetcher;
pub use slot_state::SharedSlotState;
pub use verify_gate::{CommitmentGate, SlotStateGate};

use std::{sync::Arc, time::Duration};

use mevcommit_proto::provider::provider_client::ProviderClient;
use tokio::{sync::broadcast, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::live_builder::payload_events::MevBoostSlotData;

/// Top-level service handle for the mev-commit integration.
pub struct MevCommitService {
    config: MevCommitConfig,
}

/// Runtime artefacts produced by `MevCommitService::start`. Threaded through
/// `LiveBuilder` so the algorithm wrappers can read commitments and call the
/// sidecar's `GetDecryptedTransaction` at build time.
pub struct MevCommitRuntime {
    pub slot_state: SharedSlotState,
    pub shutter: Arc<ShutterFetcher>,
    pub tasks: Vec<JoinHandle<()>>,
}

impl MevCommitService {
    pub fn new(config: MevCommitConfig) -> Self {
        Self { config }
    }

    /// Spawn the gRPC + slot-rotation tasks. Caller pre-builds the
    /// `slot_state` so it can be shared with the relay-submit verify gate.
    ///
    /// Errors only if the gRPC endpoint URL is malformed; the underlying
    /// `Channel` connects lazily so the sidecar can be down at startup
    /// without preventing rbuilder from booting.
    pub fn start(
        self,
        slot_state: SharedSlotState,
        cancel: CancellationToken,
        slot_data_rx: broadcast::Receiver<MevBoostSlotData>,
    ) -> eyre::Result<MevCommitRuntime> {
        let cfg = self.config;
        info!(
            grpc_addr = %cfg.provider_grpc_addr,
            shutter_fetch_timeout_ms = cfg.shutter_fetch_timeout_ms,
            "Starting mev-commit provider integration"
        );
        cfg.warn_on_footguns();

        // Build a lazily-connecting Channel for the ShutterFetcher. Reuses
        // one TCP connection across all build-time fetches via tonic's
        // internal Channel pool.
        let endpoint = match tonic::transport::Endpoint::try_from(cfg.provider_grpc_addr.clone()) {
            Ok(ep) => ep,
            Err(e) => {
                error!(grpc_addr = %cfg.provider_grpc_addr, error = %e, "invalid sidecar URL");
                return Err(eyre::eyre!("invalid mev-commit provider_grpc_addr: {e}"));
            }
        };
        let channel = endpoint.connect_lazy();
        let shutter = Arc::new(ShutterFetcher::new(
            ProviderClient::new(channel),
            Duration::from_millis(cfg.shutter_fetch_timeout_ms),
        ));

        let bid_stream = bid_stream::BidStream::new(
            cfg.clone(),
            slot_state.clone(),
            shutter.clone(),
            cancel.clone(),
        );
        let bid_handle = tokio::spawn(bid_stream.run());

        let rotation_handle = tokio::spawn(slot_rotation_loop(
            slot_state.clone(),
            slot_data_rx,
            cancel.clone(),
        ));

        Ok(MevCommitRuntime {
            slot_state,
            shutter,
            tasks: vec![bid_handle, rotation_handle],
        })
    }
}

/// Listen on the broadcast tap and replace `SlotPreconfState` on every slot.
async fn slot_rotation_loop(
    slot_state: slot_state::SharedSlotState,
    mut slot_data_rx: broadcast::Receiver<MevBoostSlotData>,
    cancel: CancellationToken,
) {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                info!("mev-commit slot rotation loop shutting down");
                return;
            }
            recv = slot_data_rx.recv() => match recv {
                Ok(data) => {
                    let meta = derive_slot_meta(&data);
                    slot_state::rotate(&slot_state, meta);
                    metrics::record_slot_rotation();
                    debug!(
                        slot = meta.slot,
                        target_block = meta.target_block,
                        block_gas_limit = meta.block_gas_limit,
                        is_primev = meta.is_primev,
                        "mev-commit slot state rotated"
                    );
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    warn!(
                        skipped = n,
                        "mev-commit slot rotation lagged behind broadcast"
                    );
                }
                Err(broadcast::error::RecvError::Closed) => {
                    info!("mev-commit slot data channel closed; exiting rotation loop");
                    return;
                }
            }
        }
    }
}

/// A slot is primev-eligible if any relay registration for it carries
/// `is_primev = true`. The bid evaluator gates on this — if no registered
/// relay opted into mev-commit, we cannot honor any commitment.
fn derive_slot_meta(data: &MevBoostSlotData) -> slot_state::SlotMeta {
    let is_primev = data
        .relay_registrations
        .values()
        .filter_map(|r| r.registration.preferences.as_ref())
        .any(|prefs| prefs.is_primev());
    slot_state::SlotMeta::single_block(
        data.slot(),
        data.block(),
        data.suggested_gas_limit,
        is_primev,
    )
}
