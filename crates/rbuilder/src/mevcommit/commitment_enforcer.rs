//! Preconfirmation enforcement wrapper around any `BlockBuildingAlgorithm`.
//!
//! Phase 4 scope: on the first `build_blocks` call for a given target block,
//! spawn a one-shot task that (a) fetches the Shutter-decrypted plaintext for
//! every accepted commitment via the sidecar and (b) submits each decoded tx
//! into the orderpool. The inner algorithm then picks them up via the normal
//! simulated-order broadcast.
//!
//! The wrapper delegates `build_blocks` to the inner algorithm immediately,
//! synchronously. The fetch+inject task is deliberately fire-and-forget: if a
//! tx arrives in the orderpool after the inner algorithm has already started
//! building, the next build iteration in the same slot will pick it up.
//!
//! **Not yet implemented (Phase 5):**
//!   - Force-include bypass in `ordering_builder::result_filter` (today the
//!     tx must be profitable enough that the inner algorithm includes it).
//!   - Pre-relay verify gate (today a missing commitment lets the block go
//!     out unmodified — slash risk). Operators running Phase 4 should set
//!     bid amounts high enough to make natural inclusion the common case
//!     and monitor `mevcommit_bids_accepted_total` against actual inclusion.

use std::{
    fmt::Debug,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use rbuilder_primitives::{MempoolTx, Order, TransactionSignedEcRecoveredWithBlobs};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::{
    building::builders::{BlockBuildingAlgorithm, BlockBuildingAlgorithmInput},
    live_builder::order_input::ReplaceableOrderPoolCommand,
    provider::StateProviderFactory,
};

use super::{
    config::MevCommitConfig,
    metrics,
    shutter_fetcher::{FetchError, ShutterFetcher},
    slot_state::{CommitmentKind, DecryptedCacheState, PreconfCommitment, SharedSlotState},
};

pub struct PreconfEnforcingAlgorithm<P>
where
    P: StateProviderFactory,
{
    inner: Arc<dyn BlockBuildingAlgorithm<P>>,
    config: MevCommitConfig,
    slot_state: SharedSlotState,
    shutter: Arc<ShutterFetcher>,
    orderpool_sender: mpsc::Sender<ReplaceableOrderPoolCommand>,
    /// Last target block we've kicked a fetch task for. Block numbers are
    /// monotonic so a simple swap-and-compare deduplicates per slot.
    last_fetched_block: Arc<AtomicU64>,
}

impl<P> PreconfEnforcingAlgorithm<P>
where
    P: StateProviderFactory,
{
    pub fn new(
        inner: Arc<dyn BlockBuildingAlgorithm<P>>,
        config: MevCommitConfig,
        slot_state: SharedSlotState,
        shutter: Arc<ShutterFetcher>,
        orderpool_sender: mpsc::Sender<ReplaceableOrderPoolCommand>,
    ) -> Self {
        Self {
            inner,
            config,
            slot_state,
            shutter,
            orderpool_sender,
            last_fetched_block: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl<P> Debug for PreconfEnforcingAlgorithm<P>
where
    P: StateProviderFactory,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreconfEnforcingAlgorithm")
            .field("inner_name", &self.inner.name())
            .finish()
    }
}

impl<P> BlockBuildingAlgorithm<P> for PreconfEnforcingAlgorithm<P>
where
    P: StateProviderFactory + Clone + 'static,
{
    fn name(&self) -> String {
        format!("preconf-{}", self.inner.name())
    }

    fn build_blocks(&self, input: BlockBuildingAlgorithmInput<P>) {
        let block = input.ctx.block();
        // Atomically claim "I am the one to trigger fetch for this block".
        // `swap` returns the previous value; if it equals `block` we've
        // already triggered, so skip.
        let prev = self.last_fetched_block.swap(block, Ordering::AcqRel);
        if prev != block {
            self.spawn_fetch_and_inject(block);
        }
        self.inner.build_blocks(input);
    }
}

impl<P> PreconfEnforcingAlgorithm<P>
where
    P: StateProviderFactory,
{
    fn spawn_fetch_and_inject(&self, target_block: u64) {
        let snapshot = pending_commitments_for(&self.slot_state, target_block);
        if snapshot.is_empty() {
            return;
        }
        info!(
            target_block,
            commitments = snapshot.len(),
            "kicking off Shutter fetch + orderpool inject"
        );

        let shutter = Arc::clone(&self.shutter);
        let orderpool = self.orderpool_sender.clone();
        let _cfg = self.config.clone();

        tokio::spawn(async move {
            let mut tasks = Vec::with_capacity(snapshot.len());
            for commitment in snapshot {
                let shutter = Arc::clone(&shutter);
                let orderpool = orderpool.clone();
                tasks.push(tokio::spawn(async move {
                    fetch_one_and_inject(commitment, shutter, orderpool).await;
                }));
            }
            for t in tasks {
                // Tasks log their own errors; we just await completion.
                let _ = t.await;
            }
        });
    }
}

/// Snapshot the slot state, filter to the requested block, and clone out a
/// minimal `Vec<PreconfCommitment>` so we can release the read lock before
/// doing any I/O.
fn pending_commitments_for(
    slot_state: &SharedSlotState,
    target_block: u64,
) -> Vec<PreconfCommitment> {
    let state = slot_state.read();
    if state.target_block() != target_block {
        // The slot has already rotated past the block we were asked to build.
        return Vec::new();
    }
    state
        .commitments()
        .iter()
        .filter(|c| matches!(c.kind, CommitmentKind::Shutterised { .. }))
        .cloned()
        .collect()
}

async fn fetch_one_and_inject(
    commitment: PreconfCommitment,
    shutter: Arc<ShutterFetcher>,
    orderpool: mpsc::Sender<ReplaceableOrderPoolCommand>,
) {
    let tx_hash = commitment.committed_tx_hash;
    let bidder = commitment.bidder;

    // Cache hit path: prefetch task already populated the decrypted tx.
    // Clone-out under the lock so we don't hold it across the inject await.
    let cached_tx = {
        match &*commitment.decrypted.lock() {
            DecryptedCacheState::Cached(tx) => Some(tx.clone()),
            DecryptedCacheState::Pending | DecryptedCacheState::Failed => None,
        }
    };
    if let Some(tx) = cached_tx {
        metrics::record_prefetch_cache_hit();
        inject_into_orderpool(tx, &orderpool).await;
        debug!(?tx_hash, ?bidder, "Shutter tx injected from prefetch cache");
        return;
    }

    // Cache miss path: prefetch hasn't completed (or failed). Live fetch.
    metrics::record_prefetch_cache_miss();
    match shutter.fetch_and_decode(tx_hash).await {
        Ok(tx) => {
            metrics::record_shutter_fetch_success();
            inject_into_orderpool(tx, &orderpool).await;
            debug!(
                ?tx_hash,
                ?bidder,
                "Shutter tx injected via live fetch (cache miss)"
            );
        }
        Err(e) => {
            let label = fetch_error_label(&e);
            metrics::record_shutter_fetch_failure(label);
            warn!(
                ?tx_hash,
                ?bidder,
                error = %e,
                "Shutter fetch failed; commitment will not be injected"
            );
        }
    }
}

async fn inject_into_orderpool(
    tx: TransactionSignedEcRecoveredWithBlobs,
    orderpool: &mpsc::Sender<ReplaceableOrderPoolCommand>,
) {
    let order = Arc::new(Order::Tx(MempoolTx::new(tx)));
    if let Err(e) = orderpool
        .send(ReplaceableOrderPoolCommand::Order(order))
        .await
    {
        warn!(error = %e, "orderpool sender closed; cannot inject Shutter tx");
    }
}

pub(super) fn fetch_error_label(e: &FetchError) -> &'static str {
    match e {
        FetchError::Grpc(_) => "grpc",
        FetchError::Timeout(_) => "timeout",
        FetchError::InvalidHex => "invalid_hex",
        FetchError::RlpDecode(_) => "rlp_decode",
        FetchError::SignerRecovery(_) => "signer_recovery",
        FetchError::HashMismatch { .. } => "hash_mismatch",
        FetchError::BlobTxUnsupported => "blob_tx_unsupported",
        FetchError::Wrap(_) => "wrap_failure",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mevcommit::slot_state::{
        self, pending_cache, CommitmentKind, DecryptedCacheState, SlotMeta,
    };
    use alloy_primitives::{Address, Bytes, TxHash, U256};
    use mevcommit_proto::provider::provider_client::ProviderClient;
    use rbuilder_primitives::{Order, TestDataGenerator};
    use std::time::{Duration, Instant};

    /// Build a ShutterFetcher pointed at an unreachable lazy channel. Tests
    /// that don't hit the live-fetch path never trigger a connect; tests
    /// that DO will see a `Grpc` error within the configured timeout.
    fn dummy_shutter_fetcher() -> Arc<ShutterFetcher> {
        let channel = tonic::transport::Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        Arc::new(ShutterFetcher::new(
            ProviderClient::new(channel),
            Duration::from_millis(50),
        ))
    }

    fn fixture_commitment(block: u64, tx_hash: TxHash) -> PreconfCommitment {
        PreconfCommitment {
            kind: CommitmentKind::Shutterised {
                eon_id: 1,
                identity_prefix: Bytes::from(vec![0u8; 32]),
            },
            bid_digest: Bytes::from(vec![0xab; 32]),
            committed_tx_hash: tx_hash,
            bid_amount: U256::from(1u64),
            block_number: block,
            position_constraint: None,
            bidder: Address::ZERO,
            dispatch_timestamp: 0,
            accepted_at: Instant::now(),
            reserved_gas: 200_000,
            decrypted: pending_cache(),
        }
    }

    fn fixture_slot_state(target_block: u64) -> super::SharedSlotState {
        let st = slot_state::shared_empty();
        slot_state::rotate(
            &st,
            SlotMeta::single_block(1, target_block, 30_000_000, true),
        );
        st
    }

    #[test]
    fn fetch_error_label_maps_every_variant() {
        // One assertion per variant to keep this future-proof if a new
        // FetchError lands without a label.
        assert_eq!(fetch_error_label(&FetchError::Grpc("x".into())), "grpc");
        assert_eq!(
            fetch_error_label(&FetchError::Timeout(Duration::from_millis(1))),
            "timeout"
        );
        assert_eq!(fetch_error_label(&FetchError::InvalidHex), "invalid_hex");
        assert_eq!(
            fetch_error_label(&FetchError::RlpDecode("x".into())),
            "rlp_decode"
        );
        assert_eq!(
            fetch_error_label(&FetchError::SignerRecovery("x".into())),
            "signer_recovery"
        );
        assert_eq!(
            fetch_error_label(&FetchError::HashMismatch {
                got: TxHash::ZERO,
                expected: TxHash::ZERO,
            }),
            "hash_mismatch"
        );
        assert_eq!(
            fetch_error_label(&FetchError::BlobTxUnsupported),
            "blob_tx_unsupported"
        );
        assert_eq!(
            fetch_error_label(&FetchError::Wrap("x".into())),
            "wrap_failure"
        );
    }

    #[test]
    fn pending_commitments_for_returns_empty_when_block_mismatched() {
        let state = fixture_slot_state(100);
        // Slot is for block 100 but we ask for block 101.
        let result = pending_commitments_for(&state, 101);
        assert!(result.is_empty());
    }

    #[test]
    fn pending_commitments_for_returns_shutterised() {
        let state = fixture_slot_state(100);
        {
            let mut s = state.write();
            let c1 = fixture_commitment(100, TxHash::from([0x01; 32]));
            let c2 = fixture_commitment(100, TxHash::from([0x02; 32]));
            s.try_reserve(c1, 10, 10_000_000).unwrap();
            s.try_reserve(c2, 10, 10_000_000).unwrap();
        }
        let result = pending_commitments_for(&state, 100);
        assert_eq!(result.len(), 2);
        let mut hashes: Vec<_> = result.iter().map(|c| c.committed_tx_hash).collect();
        hashes.sort();
        assert_eq!(
            hashes,
            vec![TxHash::from([0x01; 32]), TxHash::from([0x02; 32])]
        );
    }

    #[tokio::test]
    async fn inject_into_orderpool_emits_order_tx_command() {
        let mut data_gen = TestDataGenerator::default();
        let tx_with_blobs = data_gen
            .create_mempool_tx(rbuilder_primitives::AccountNonce {
                nonce: 0,
                account: Address::ZERO,
            })
            .tx_with_blobs;
        let expected_hash = tx_with_blobs.hash();

        let (tx, mut rx) = mpsc::channel::<ReplaceableOrderPoolCommand>(4);
        inject_into_orderpool(tx_with_blobs, &tx).await;

        let cmd = rx.recv().await.expect("orderpool should receive a command");
        match cmd {
            ReplaceableOrderPoolCommand::Order(order) => match &*order {
                Order::Tx(mempool_tx) => {
                    assert_eq!(mempool_tx.tx_with_blobs.hash(), expected_hash);
                }
                Order::Bundle(_) => panic!("expected Order::Tx"),
            },
            ReplaceableOrderPoolCommand::CancelBundle(_) => panic!("expected Order"),
        }
    }

    #[tokio::test]
    async fn fetch_one_and_inject_uses_cache_when_populated() {
        // Build a tx + commitment with the matching tx_hash, then pre-fill
        // the cache. fetch_one_and_inject must NOT hit the lazy channel
        // (it's not connected) — if it did, the test would hang or time
        // out instead of receiving a command on the orderpool channel.
        let mut data_gen = TestDataGenerator::default();
        let cached_tx = data_gen
            .create_mempool_tx(rbuilder_primitives::AccountNonce {
                nonce: 0,
                account: Address::ZERO,
            })
            .tx_with_blobs;
        let tx_hash = cached_tx.hash();

        let commitment = fixture_commitment(100, tx_hash);
        *commitment.decrypted.lock() = DecryptedCacheState::Cached(cached_tx.clone());

        let (orderpool_tx, mut orderpool_rx) = mpsc::channel::<ReplaceableOrderPoolCommand>(4);

        fetch_one_and_inject(commitment, dummy_shutter_fetcher(), orderpool_tx).await;

        let cmd = tokio::time::timeout(Duration::from_secs(1), orderpool_rx.recv())
            .await
            .expect("inject should reach orderpool quickly via cache hit")
            .expect("channel should produce a command");
        match cmd {
            ReplaceableOrderPoolCommand::Order(order) => match &*order {
                Order::Tx(mempool_tx) => {
                    assert_eq!(mempool_tx.tx_with_blobs.hash(), tx_hash);
                }
                Order::Bundle(_) => panic!("expected Order::Tx"),
            },
            ReplaceableOrderPoolCommand::CancelBundle(_) => panic!("expected Order"),
        }
    }

    #[tokio::test]
    async fn fetch_one_and_inject_silently_drops_on_live_fetch_failure() {
        // Cache is Pending (default), so we fall through to the live
        // fetch. The lazy channel is unreachable, so the fetch should
        // either time out or error, and nothing should reach the
        // orderpool.
        let commitment = fixture_commitment(100, TxHash::from([0x11; 32]));
        let (orderpool_tx, mut orderpool_rx) = mpsc::channel::<ReplaceableOrderPoolCommand>(4);

        fetch_one_and_inject(commitment, dummy_shutter_fetcher(), orderpool_tx).await;

        // Give the channel a beat to confirm nothing arrives.
        let recv = tokio::time::timeout(Duration::from_millis(50), orderpool_rx.recv()).await;
        match recv {
            Err(_) => { /* nothing arrived within timeout — correct */ }
            Ok(None) => { /* channel closed because we dropped the sender — also correct */ }
            Ok(Some(_)) => panic!("orderpool received a command on a failed live fetch"),
        }
    }
}
