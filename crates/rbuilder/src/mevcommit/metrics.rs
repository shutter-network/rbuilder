//! Prometheus metrics for the mev-commit integration. Registered into the
//! shared `crate::telemetry::metrics::REGISTRY` via the existing
//! `register_metrics!` macro, so they're picked up by the standard
//! `/metrics` endpoint without extra wiring.

use std::time::Duration;

use ctor::ctor;
use lazy_static::lazy_static;
use metrics_macros::register_metrics;
use prometheus::{Histogram, HistogramOpts, IntCounter, IntCounterVec, IntGauge, Opts};

use crate::telemetry::REGISTRY;

register_metrics! {
    /// Every Bid that arrives from the sidecar increments this once. A gap
    /// vs. `accepted + rejected` indicates parsing errors.
    pub static MEVCOMMIT_BIDS_RECEIVED: IntCounter =
        IntCounter::new(
            "mevcommit_bids_received_total",
            "Bids streamed in from the mev-commit sidecar",
        )
        .unwrap();

    pub static MEVCOMMIT_BIDS_ACCEPTED: IntCounter =
        IntCounter::new(
            "mevcommit_bids_accepted_total",
            "Bids accepted (Shutterised-only in v1)",
        )
        .unwrap();

    pub static MEVCOMMIT_BIDS_REJECTED: IntCounterVec =
        IntCounterVec::new(
            Opts::new(
                "mevcommit_bids_rejected_total",
                "Bids rejected, labeled by reason",
            ),
            &["reason"],
        )
        .unwrap();

    /// Reset to the new slot's count on every rotation; updated on each ACCEPT.
    pub static MEVCOMMIT_SLOT_PRECONF_COUNT: IntGauge =
        IntGauge::new(
            "mevcommit_slot_preconf_count",
            "Accepted commitments in the current slot",
        )
        .unwrap();

    /// Reset to 0 on every rotation; updated on each ACCEPT.
    pub static MEVCOMMIT_SLOT_PRECONF_GAS_RESERVED: IntGauge =
        IntGauge::new(
            "mevcommit_slot_preconf_gas_reserved",
            "Cumulative gas reserved by accepted commitments in the current slot",
        )
        .unwrap();

    pub static MEVCOMMIT_SHUTTER_FETCH_SUCCESS: IntCounter =
        IntCounter::new(
            "mevcommit_shutter_fetch_success_total",
            "Successful GetDecryptedTransaction fetches at slot build time",
        )
        .unwrap();

    pub static MEVCOMMIT_SHUTTER_FETCH_FAILURES: IntCounterVec =
        IntCounterVec::new(
            Opts::new(
                "mevcommit_shutter_fetch_failures_total",
                "Failed GetDecryptedTransaction fetches, labeled by reason",
            ),
            &["reason"],
        )
        .unwrap();

    /// Every increment is a slot we deliberately lost to avoid an on-chain
    /// slash. Treat as a paging-level alert.
    pub static MEVCOMMIT_BLOCKS_SUPPRESSED: IntCounterVec =
        IntCounterVec::new(
            Opts::new(
                "mevcommit_blocks_suppressed_total",
                "Built blocks suppressed at the verify gate (would have been a slash)",
            ),
            &["reason"],
        )
        .unwrap();

    /// Per-bid evaluator wall-clock time. The evaluator is sync CPU under a
    /// write lock — expect microseconds-to-low-milliseconds. Outliers
    /// signal lock contention with the slot-rotation task or with another
    /// bid being evaluated.
    pub static MEVCOMMIT_BID_EVAL_DURATION_SECONDS: Histogram =
        Histogram::with_opts(
            HistogramOpts::new(
                "mevcommit_bid_eval_duration_seconds",
                "Wall-clock time spent evaluating one bid",
            )
            .buckets(vec![
                0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0,
            ]),
        )
        .unwrap();

    /// `GetDecryptedTransaction` round-trip latency. Bounded by
    /// `shutter_fetch_timeout_ms` (2s default); buckets target that ceiling.
    /// The p99 here is the primary signal for whether the deployed Shutter
    /// sequencer is healthy.
    pub static MEVCOMMIT_SHUTTER_FETCH_DURATION_SECONDS: Histogram =
        Histogram::with_opts(
            HistogramOpts::new(
                "mevcommit_shutter_fetch_duration_seconds",
                "Round-trip time of GetDecryptedTransaction",
            )
            .buckets(vec![0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0]),
        )
        .unwrap();

    /// Sidecar gRPC reconnect attempts. A non-zero rate means the sidecar
    /// is flapping or unreachable; if it climbs while there are in-flight
    /// commitments, expect `blocks_suppressed{reason=missing_committed_txs}`
    /// to spike.
    pub static MEVCOMMIT_GRPC_RECONNECTS: IntCounter =
        IntCounter::new(
            "mevcommit_grpc_reconnects_total",
            "Reconnect attempts against the mev-commit sidecar gRPC endpoint",
        )
        .unwrap();

    /// Background-prefetch outcomes. `success` increments when the prefetch
    /// task populated the cache before the build-time enforcer needed it;
    /// `failure` increments when it gave up.
    pub static MEVCOMMIT_PREFETCH_SUCCESS: IntCounter =
        IntCounter::new(
            "mevcommit_prefetch_success_total",
            "Background prefetch tasks that populated the decrypted-tx cache",
        )
        .unwrap();

    pub static MEVCOMMIT_PREFETCH_FAILURE: IntCounter =
        IntCounter::new(
            "mevcommit_prefetch_failure_total",
            "Background prefetch tasks that gave up (retries exhausted)",
        )
        .unwrap();

    /// Build-time cache lookup outcomes. `hit` means the prefetch already
    /// populated the cache; `miss` means we had to fall back to a live
    /// `GetDecryptedTransaction` call.
    pub static MEVCOMMIT_PREFETCH_CACHE_HITS: IntCounter =
        IntCounter::new(
            "mevcommit_prefetch_cache_hits_total",
            "Build-time cache lookups served from the prefetch cache",
        )
        .unwrap();

    pub static MEVCOMMIT_PREFETCH_CACHE_MISSES: IntCounter =
        IntCounter::new(
            "mevcommit_prefetch_cache_misses_total",
            "Build-time cache lookups that fell back to a live gRPC fetch",
        )
        .unwrap();
}

pub fn record_bid_received() {
    MEVCOMMIT_BIDS_RECEIVED.inc();
}

pub fn record_bid_accepted(commitment_count: usize, gas_reserved: u64) {
    MEVCOMMIT_BIDS_ACCEPTED.inc();
    MEVCOMMIT_SLOT_PRECONF_COUNT.set(commitment_count as i64);
    MEVCOMMIT_SLOT_PRECONF_GAS_RESERVED.set(gas_reserved as i64);
}

pub fn record_bid_rejected(reason: &str) {
    MEVCOMMIT_BIDS_REJECTED.with_label_values(&[reason]).inc();
}

pub fn record_slot_rotation() {
    MEVCOMMIT_SLOT_PRECONF_COUNT.set(0);
    MEVCOMMIT_SLOT_PRECONF_GAS_RESERVED.set(0);
}

pub fn record_shutter_fetch_success() {
    MEVCOMMIT_SHUTTER_FETCH_SUCCESS.inc();
}

pub fn record_shutter_fetch_failure(reason: &str) {
    MEVCOMMIT_SHUTTER_FETCH_FAILURES
        .with_label_values(&[reason])
        .inc();
}

pub fn record_block_suppressed(reason: &str) {
    MEVCOMMIT_BLOCKS_SUPPRESSED
        .with_label_values(&[reason])
        .inc();
}

pub fn observe_bid_eval_duration(d: Duration) {
    MEVCOMMIT_BID_EVAL_DURATION_SECONDS.observe(d.as_secs_f64());
}

pub fn observe_shutter_fetch_duration(d: Duration) {
    MEVCOMMIT_SHUTTER_FETCH_DURATION_SECONDS.observe(d.as_secs_f64());
}

pub fn record_grpc_reconnect() {
    MEVCOMMIT_GRPC_RECONNECTS.inc();
}

pub fn record_prefetch_success() {
    MEVCOMMIT_PREFETCH_SUCCESS.inc();
}

pub fn record_prefetch_failure() {
    MEVCOMMIT_PREFETCH_FAILURE.inc();
}

pub fn record_prefetch_cache_hit() {
    MEVCOMMIT_PREFETCH_CACHE_HITS.inc();
}

pub fn record_prefetch_cache_miss() {
    MEVCOMMIT_PREFETCH_CACHE_MISSES.inc();
}
