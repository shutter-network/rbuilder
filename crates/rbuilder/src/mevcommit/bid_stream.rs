//! Bidirectional gRPC bridge between rbuilder and the co-located mev-commit
//! Go sidecar.
//!
//! Drives two streams concurrently:
//!   - `ReceiveBids`        — server stream, sidecar → rbuilder
//!   - `SendProcessedBids`  — client stream, rbuilder → sidecar
//!
//! Phase 2 scope: connect, parse incoming bids structurally, and respond with
//! `STATUS_REJECTED` to every bid. The real evaluator lands in Phase 3.

use std::{sync::Arc, time::Duration};

use exponential_backoff::Backoff;
use mevcommit_proto::provider::{
    bid_response::Status as BidStatus, provider_client::ProviderClient, BidResponse, EmptyMessage,
};
use tokio::sync::mpsc;
use tokio_stream::{wrappers::ReceiverStream, StreamExt};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::{
    bid_evaluator::{BidDecision, BidEvaluator},
    config::MevCommitConfig,
    metrics,
    proto_conv::{parse_incoming_bid, IncomingBid, Malformed},
    shutter_fetcher::ShutterFetcher,
    slot_state::{DecryptedCacheState, SharedDecryptedCache, SharedSlotState},
};
use alloy_primitives::TxHash;

/// In-flight channel capacity for outbound `BidResponse`s. Bounded so that a
/// slow upstream `SendProcessedBids` naturally backpressures `ReceiveBids`.
const DECISION_CHANNEL_CAPACITY: usize = 64;

/// Reconnect backoff bounds.
const RECONNECT_BACKOFF_MIN: Duration = Duration::from_millis(100);
const RECONNECT_BACKOFF_MAX: Duration = Duration::from_secs(10);

pub struct BidStream {
    config: MevCommitConfig,
    slot_state: SharedSlotState,
    evaluator: Arc<BidEvaluator>,
    /// Used to background-prefetch the decrypted tx for each accepted bid
    /// so the build-time enforcer hits a cache instead of a gRPC round-trip.
    shutter: Arc<ShutterFetcher>,
    cancel: CancellationToken,
}

impl BidStream {
    pub fn new(
        config: MevCommitConfig,
        slot_state: SharedSlotState,
        shutter: Arc<ShutterFetcher>,
        cancel: CancellationToken,
    ) -> Self {
        let evaluator = Arc::new(BidEvaluator::new(config.clone()));
        Self {
            config,
            slot_state,
            evaluator,
            shutter,
            cancel,
        }
    }

    /// Run forever (until cancelled). Reconnects on any transport / stream
    /// error with exponential backoff.
    pub async fn run(self) {
        let backoff = Backoff::new(u32::MAX, RECONNECT_BACKOFF_MIN, RECONNECT_BACKOFF_MAX);
        let mut backoff = backoff.into_iter();
        loop {
            if self.cancel.is_cancelled() {
                info!("mev-commit bid stream shutting down");
                return;
            }
            match self.run_session().await {
                Ok(()) => {
                    info!("mev-commit bid stream session ended cleanly; reconnecting");
                }
                Err(e) => {
                    warn!(error = %e, "mev-commit bid stream session error; reconnecting");
                }
            }
            metrics::record_grpc_reconnect();
            let Some(delay) = backoff.next() else {
                return;
            };
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }

    /// One connection lifecycle. Returns on stream end, transport error, or
    /// cancellation.
    async fn run_session(&self) -> eyre::Result<()> {
        let addr = self.config.provider_grpc_addr.clone();
        debug!(grpc_addr = %addr, "connecting to mev-commit sidecar");
        let mut bid_client = ProviderClient::connect(addr.clone()).await?;
        let mut decision_client = bid_client.clone();
        info!(grpc_addr = %addr, "mev-commit sidecar connected");

        let inbound = bid_client.receive_bids(EmptyMessage {}).await?.into_inner();

        let (decision_tx, decision_rx) = mpsc::channel::<BidResponse>(DECISION_CHANNEL_CAPACITY);
        let cancel = self.cancel.clone();
        let outbound_handle = tokio::spawn(async move {
            let stream = ReceiverStream::new(decision_rx);
            tokio::select! {
                _ = cancel.cancelled() => Ok(()),
                result = decision_client.send_processed_bids(stream) => {
                    result.map(|_| ()).map_err(eyre::Report::from)
                }
            }
        });

        let inbound_result = run_inbound_loop(inbound, decision_tx, self.cancel.clone(), |bid| {
            self.process_bid(bid)
        })
        .await;

        // Don't let an outbound error mask an inbound error.
        let outbound_result = outbound_handle.await?;
        inbound_result?;
        outbound_result
    }
}

/// Drive one inbound stream of bids through `process` and forward the
/// resulting `BidResponse`s to `decision_tx`. Exits on:
///   - cancellation
///   - inbound stream returns `Some(Err(_))` → bubbles as session error
///   - inbound stream returns `None` (clean server close)
///   - `decision_tx.send()` errors (outbound stream closed by peer)
///
/// Split out from `run_session` so tests can drive it with hand-built
/// streams + closures without standing up a tonic server.
pub(super) async fn run_inbound_loop<S, F>(
    mut inbound: S,
    decision_tx: mpsc::Sender<BidResponse>,
    cancel: CancellationToken,
    process: F,
) -> eyre::Result<()>
where
    S: futures::Stream<Item = Result<mevcommit_proto::provider::Bid, tonic::Status>> + Unpin,
    F: Fn(&mevcommit_proto::provider::Bid) -> BidResponse,
{
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            next = inbound.next() => match next {
                Some(Ok(bid)) => {
                    metrics::record_bid_received();
                    let eval_start = std::time::Instant::now();
                    let response = process(&bid);
                    metrics::observe_bid_eval_duration(eval_start.elapsed());
                    if decision_tx.send(response).await.is_err() {
                        // outbound stream closed; exit so the outer
                        // loop can reconnect.
                        return Ok(());
                    }
                }
                Some(Err(status)) => {
                    return Err(eyre::eyre!("ReceiveBids stream error: {status}"));
                }
                None => {
                    // Server closed the stream.
                    return Ok(());
                }
            }
        }
    }
}

impl BidStream {
    /// Convert one proto `Bid` into a `BidResponse`: structural parse +
    /// evaluator + metrics + structured logging. Pure on inputs, mutates
    /// `slot_state` (via the evaluator) and the metrics registry.
    fn process_bid(&self, bid: &mevcommit_proto::provider::Bid) -> BidResponse {
        let bid_digest = format_bid_digest(&bid.bid_digest);
        let parsed = match parse_incoming_bid(bid) {
            Ok(parsed) => parsed,
            Err(err) => {
                let reason = malformed_reason(&err);
                metrics::record_bid_rejected(reason);
                debug!(
                    bid_digest = %bid_digest,
                    block_number = bid.block_number,
                    error = %err,
                    reason,
                    "rejecting bid (malformed/unsupported)"
                );
                return reject_response(bid);
            }
        };

        match self.evaluator.evaluate(&parsed, &self.slot_state) {
            BidDecision::Accept(cache) => {
                let snapshot = self.slot_state.read();
                let count = snapshot.commitment_count();
                let gas = snapshot.reserved_gas();
                drop(snapshot);
                metrics::record_bid_accepted(count, gas);
                log_accept(&parsed, &bid_digest, count, gas);
                spawn_prefetch(
                    self.shutter.clone(),
                    parsed.committed_tx_hash,
                    cache,
                    self.cancel.clone(),
                );
                accept_response(bid)
            }
            BidDecision::Reject(reason) => {
                metrics::record_bid_rejected(reason.label());
                log_reject(&parsed, &bid_digest, reason.label());
                reject_response(bid)
            }
        }
    }
}

/// Background-prefetch a decrypted tx for an accepted commitment.
///
/// Spawns a one-shot tokio task. Retries the gRPC fetch a few times with
/// linear backoff so transient "Shutter keypers haven't revealed yet"
/// errors don't immediately mark the cache `Failed`. On success the cache
/// becomes `Cached(tx)`; on retry exhaustion it becomes `Failed`. The
/// build-time enforcer treats both `Pending` and `Failed` as cache misses
/// and falls back to a live fetch.
const PREFETCH_MAX_ATTEMPTS: u32 = 3;
const PREFETCH_RETRY_DELAY: Duration = Duration::from_millis(500);

fn spawn_prefetch(
    shutter: Arc<ShutterFetcher>,
    tx_hash: TxHash,
    cache: SharedDecryptedCache,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let started_at = std::time::Instant::now();
        for attempt in 0..PREFETCH_MAX_ATTEMPTS {
            if cancel.is_cancelled() {
                return;
            }
            match shutter.fetch_and_decode(tx_hash).await {
                Ok(tx) => {
                    metrics::record_prefetch_success();
                    info!(
                        ?tx_hash,
                        attempt,
                        elapsed_ms = started_at.elapsed().as_millis() as u64,
                        "Shutter prefetch succeeded — decrypted tx cached for build time"
                    );
                    *cache.lock() = DecryptedCacheState::Cached(tx);
                    return;
                }
                Err(e) => {
                    debug!(
                        ?tx_hash,
                        attempt,
                        error = %e,
                        "Shutter prefetch attempt failed (will retry if attempts remain)"
                    );
                    if attempt + 1 < PREFETCH_MAX_ATTEMPTS {
                        tokio::select! {
                            _ = cancel.cancelled() => return,
                            _ = tokio::time::sleep(PREFETCH_RETRY_DELAY) => {}
                        }
                    }
                }
            }
        }
        metrics::record_prefetch_failure();
        warn!(
            ?tx_hash,
            attempts = PREFETCH_MAX_ATTEMPTS,
            elapsed_ms = started_at.elapsed().as_millis() as u64,
            "Shutter prefetch gave up after retries; cache marked Failed (build-time live fetch will retry)"
        );
        *cache.lock() = DecryptedCacheState::Failed;
    });
}

fn malformed_reason(err: &Malformed) -> &'static str {
    match err {
        Malformed::ShutterisedTxHashCount(_) => "malformed_tx_hashes_arity",
        Malformed::InvalidTxHash(_) => "malformed_tx_hash",
        Malformed::InvalidBidderAddress(_) => "malformed_bidder_address",
        Malformed::InvalidBidAmount(_) => "malformed_bid_amount",
        Malformed::InvalidBlockNumber(_) => "malformed_block_number",
        Malformed::PlaintextNotSupported => "plaintext_not_supported",
        Malformed::EmptyShutterField(_) => "malformed_shutter_field",
    }
}

fn accept_response(bid: &mevcommit_proto::provider::Bid) -> BidResponse {
    BidResponse {
        bid_digest: bid.bid_digest.clone(),
        status: BidStatus::Accepted as i32,
        dispatch_timestamp: now_unix_nanos(),
    }
}

fn reject_response(bid: &mevcommit_proto::provider::Bid) -> BidResponse {
    BidResponse {
        bid_digest: bid.bid_digest.clone(),
        status: BidStatus::Rejected as i32,
        dispatch_timestamp: now_unix_nanos(),
    }
}

fn log_accept(parsed: &IncomingBid, bid_digest: &str, count: usize, gas_reserved: u64) {
    info!(
        bid_digest,
        bidder_address = %parsed.bidder_address,
        block_number = parsed.block_number,
        bid_amount = %parsed.bid_amount,
        eon_id = parsed.shutter.eon_id,
        commitments_in_slot = count,
        slot_gas_reserved = gas_reserved,
        "bid accepted"
    );
}

fn log_reject(parsed: &IncomingBid, bid_digest: &str, reason: &str) {
    debug!(
        bid_digest,
        bidder_address = %parsed.bidder_address,
        block_number = parsed.block_number,
        bid_amount = %parsed.bid_amount,
        reason,
        "bid rejected"
    );
}

fn format_bid_digest(digest: &[u8]) -> String {
    use alloy_primitives::hex;
    let preview_len = digest.len().min(16);
    hex::encode(&digest[..preview_len])
}

fn now_unix_nanos() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mevcommit_proto::provider::Bid as ProtoBid;
    use std::time::Duration;
    use tokio_stream::wrappers::ReceiverStream;

    fn dummy_bid(digest_byte: u8) -> ProtoBid {
        ProtoBid {
            tx_hashes: vec![],
            bid_amount: "0".into(),
            block_number: 0,
            bid_digest: vec![digest_byte; 32],
            decay_start_timestamp: 0,
            decay_end_timestamp: 0,
            reverting_tx_hashes: vec![],
            raw_transactions: vec![],
            slash_amount: "0".into(),
            bid_options: None,
            bidder_address: "".into(),
        }
    }

    fn rejected_for(bid: &ProtoBid) -> BidResponse {
        BidResponse {
            bid_digest: bid.bid_digest.clone(),
            status: BidStatus::Rejected as i32,
            dispatch_timestamp: 0,
        }
    }

    /// Build an inbound stream from a Vec of inbound items.
    fn inbound_from(
        items: Vec<Result<ProtoBid, tonic::Status>>,
    ) -> ReceiverStream<Result<ProtoBid, tonic::Status>> {
        let (tx, rx) = mpsc::channel(items.len().max(1));
        for item in items {
            tx.try_send(item).expect("test channel filled");
        }
        drop(tx); // close so the stream ends with None after items drain
        ReceiverStream::new(rx)
    }

    #[tokio::test]
    async fn happy_path_processes_all_bids_then_exits_on_stream_close() {
        let inbound = inbound_from(vec![Ok(dummy_bid(0x01)), Ok(dummy_bid(0x02))]);
        let (decision_tx, mut decision_rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();

        let result = run_inbound_loop(inbound, decision_tx, cancel, |bid| rejected_for(bid)).await;
        assert!(result.is_ok(), "expected clean exit, got {result:?}");

        let r1 = decision_rx.recv().await.expect("first response");
        assert_eq!(r1.bid_digest, vec![0x01; 32]);
        let r2 = decision_rx.recv().await.expect("second response");
        assert_eq!(r2.bid_digest, vec![0x02; 32]);
        assert!(decision_rx.recv().await.is_none(), "channel should close");
    }

    #[tokio::test]
    async fn cancellation_exits_cleanly() {
        let (inbound_tx, inbound_rx) = mpsc::channel::<Result<ProtoBid, tonic::Status>>(1);
        let inbound = ReceiverStream::new(inbound_rx);
        let (decision_tx, _decision_rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();

        let handle = tokio::spawn(async move {
            run_inbound_loop(inbound, decision_tx, cancel_clone, |bid| rejected_for(bid)).await
        });

        // Give the loop a moment to enter the select, then cancel.
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel.cancel();
        drop(inbound_tx);

        let result = tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("loop should exit promptly on cancel")
            .expect("task panicked");
        assert!(
            result.is_ok(),
            "cancellation should be a clean Ok exit, got {result:?}"
        );
    }

    #[tokio::test]
    async fn inbound_error_propagates_as_session_error() {
        let inbound = inbound_from(vec![
            Ok(dummy_bid(0x01)),
            Err(tonic::Status::unavailable("peer gone")),
        ]);
        let (decision_tx, mut decision_rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();

        let result = run_inbound_loop(inbound, decision_tx, cancel, |bid| rejected_for(bid)).await;
        assert!(result.is_err(), "expected stream-error to bubble");

        // The pre-error bid still produced a response.
        let r1 = decision_rx.recv().await.expect("first response");
        assert_eq!(r1.bid_digest, vec![0x01; 32]);
    }

    #[tokio::test]
    async fn empty_inbound_closes_immediately() {
        let inbound = inbound_from(vec![]);
        let (decision_tx, mut decision_rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();

        let result = run_inbound_loop(inbound, decision_tx, cancel, |bid| rejected_for(bid)).await;
        assert!(result.is_ok(), "empty inbound should be a clean Ok exit");
        assert!(decision_rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn decision_sink_closed_exits_cleanly() {
        // Outbound sink is dropped before processing — first send errors,
        // session should exit Ok so the outer reconnect loop runs.
        let inbound = inbound_from(vec![Ok(dummy_bid(0x01)), Ok(dummy_bid(0x02))]);
        let (decision_tx, decision_rx) = mpsc::channel(8);
        drop(decision_rx); // pretend the upstream `send_processed_bids` task died

        let cancel = CancellationToken::new();
        let result = run_inbound_loop(inbound, decision_tx, cancel, |bid| rejected_for(bid)).await;
        assert!(result.is_ok(), "should be a clean Ok exit, got {result:?}");
    }
}
