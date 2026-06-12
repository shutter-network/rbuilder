//! Pre-relay verify gate (slash protection).
//!
//! Plan reference: `mevcommit-integration-plan.md` §7 and §10 (V-S1, V-S2,
//! V-S3, V-S5). At slot time we own a `SlotPreconfState` with the set of
//! Shutterised tx hashes the sidecar has issued commitments for. Before
//! shipping a built block to any relay, every committed tx hash must be
//! present in the block's transaction list. If any are missing the block
//! is **suppressed** (not submitted) — losing the slot is strictly
//! preferable to facing an on-chain slash.
//!
//! The check runs as a `MultiRelayBlockBuildingSink` wrapper installed by
//! `RelaySubmitSinkFactory` when the mev-commit integration is enabled.

use std::{collections::HashMap, sync::Arc};

use alloy_primitives::{hex, Address, TxHash};
use mevcommit_proto::provider::{
    position_constraint::{Anchor as ProtoAnchor, Basis as ProtoBasis},
    PositionConstraint,
};
use tracing::{error, warn};

use crate::{
    building::builders::Block,
    live_builder::block_output::{
        bidding_service_interface::RelaySet, relay_submit::MultiRelayBlockBuildingSink,
    },
};

use super::{
    metrics,
    slot_state::{CommitmentKind, SharedSlotState},
};

/// Reason a block was blocked from going to the relays. Used as a metric
/// label (`mevcommit_blocks_suppressed_total{reason}`) so each variant maps
/// to a stable string.
#[derive(Debug, Clone, Copy)]
pub enum GateViolationReason {
    /// One or more committed tx hashes are not in the built block.
    MissingCommittedTxs,
    /// At least one Shutterised tx is in the block but not in the top-of-
    /// block region. Protocol invariant: Shutter-decrypted txs must occupy
    /// positions 0..K where K = total Shutterised commitments for the slot
    /// — otherwise the builder could front-run the decrypted contents.
    ShutterNotAtTopOfBlock,
    /// At least one committed tx is in the block but at a position that
    /// violates its explicitly-attached `PositionConstraint`.
    WrongPosition,
}

impl GateViolationReason {
    fn label(self) -> &'static str {
        match self {
            Self::MissingCommittedTxs => "missing_committed_txs",
            Self::ShutterNotAtTopOfBlock => "shutter_not_at_top_of_block",
            Self::WrongPosition => "wrong_position",
        }
    }
}

#[derive(Debug)]
pub struct GateViolation {
    pub reason: GateViolationReason,
    pub target_block: u64,
    /// Missing commitments (only populated when reason == MissingCommittedTxs).
    pub missing: Vec<MissingCommitment>,
    /// Shutter txs that ended up outside the top-of-block region (only
    /// populated when reason == ShutterNotAtTopOfBlock).
    pub shutter_misplaced: Vec<ShutterMisplacement>,
    /// Position violations (only populated when reason == WrongPosition).
    pub position_violations: Vec<PositionViolation>,
}

#[derive(Debug)]
pub struct ShutterMisplacement {
    pub tx_hash: TxHash,
    pub bidder: Address,
    pub bid_digest_preview: String,
    /// 0-indexed position in the block where the tx landed.
    pub actual_index: usize,
    /// The largest valid index for a Shutter tx given the active commitment
    /// count K — txs must satisfy `actual_index < K`.
    pub max_allowed_index: usize,
}

#[derive(Debug)]
pub struct MissingCommitment {
    pub tx_hash: TxHash,
    pub bidder: Address,
    pub bid_digest_preview: String,
}

#[derive(Debug)]
pub struct PositionViolation {
    pub tx_hash: TxHash,
    pub bidder: Address,
    pub bid_digest_preview: String,
    pub actual_index: usize,
    pub block_tx_count: usize,
    pub constraint: PositionConstraint,
}

/// Predicate trait so the relay-submit factory has no direct dependency on
/// the mev-commit module. The mevcommit module provides the concrete impl.
pub trait CommitmentGate: Send + Sync + std::fmt::Debug {
    fn verify(&self, block: &Block) -> Result<(), GateViolation>;
}

/// Wraps an inner [`MultiRelayBlockBuildingSink`]. Every block must pass the
/// `gate` before it's forwarded to the inner sink.
#[derive(Debug)]
pub struct GatedRelaySink {
    inner: Box<dyn MultiRelayBlockBuildingSink>,
    gate: Arc<dyn CommitmentGate>,
}

impl GatedRelaySink {
    pub fn new(inner: Box<dyn MultiRelayBlockBuildingSink>, gate: Arc<dyn CommitmentGate>) -> Self {
        Self { inner, gate }
    }
}

impl MultiRelayBlockBuildingSink for GatedRelaySink {
    fn new_block(&self, relay_set: RelaySet, block: Block) {
        match self.gate.verify(&block) {
            Ok(()) => self.inner.new_block(relay_set, block),
            Err(violation) => {
                let reason_label = violation.reason.label();
                metrics::record_block_suppressed(reason_label);
                error!(
                    block_number = violation.target_block,
                    reason = reason_label,
                    missing_count = violation.missing.len(),
                    shutter_misplaced_count = violation.shutter_misplaced.len(),
                    position_violations_count = violation.position_violations.len(),
                    missing = ?violation.missing,
                    shutter_misplaced = ?violation.shutter_misplaced,
                    position_violations = ?violation.position_violations,
                    ?relay_set,
                    "mev-commit verify gate suppressed block — would have been a slash"
                );
            }
        }
    }
}

/// Concrete `CommitmentGate` backed by the per-slot `SlotPreconfState`.
#[derive(Debug)]
pub struct SlotStateGate {
    slot_state: SharedSlotState,
}

impl SlotStateGate {
    pub fn new(slot_state: SharedSlotState) -> Self {
        Self { slot_state }
    }
}

/// Data the verify gate needs about one accepted commitment. Pub because
/// `verify_passes` (the testable pure helper) takes a map of these and
/// callers without a `SlotPreconfState` (e.g. unit tests) need to build
/// them directly.
#[derive(Debug, Clone)]
pub struct RequiredCommitment {
    pub bidder: Address,
    pub bid_digest_preview: String,
    pub position_constraint: Option<PositionConstraint>,
    pub is_shutterised: bool,
}

impl CommitmentGate for SlotStateGate {
    fn verify(&self, block: &Block) -> Result<(), GateViolation> {
        let target_block = block.sealed_block.number;

        // Snapshot required commitments under a short read lock — never
        // hold the lock during the block scan.
        let required: HashMap<TxHash, RequiredCommitment> = {
            let state = self.slot_state.read();
            if state.target_block() != target_block {
                // The state has rotated past this block (or hasn't reached
                // it). No active commitments to verify against.
                return Ok(());
            }
            state
                .commitments()
                .iter()
                .map(|c| {
                    let preview_len = c.bid_digest.len().min(16);
                    let preview = hex::encode(&c.bid_digest[..preview_len]);
                    let is_shutterised = matches!(c.kind, CommitmentKind::Shutterised { .. });
                    (
                        c.committed_tx_hash,
                        RequiredCommitment {
                            bidder: c.bidder,
                            bid_digest_preview: preview,
                            position_constraint: c.position_constraint.clone(),
                            is_shutterised,
                        },
                    )
                })
                .collect()
        };

        if required.is_empty() {
            return Ok(());
        }

        // Materialize the block-side inputs that `verify_passes` needs.
        let block_tx_hashes: Vec<TxHash> = block
            .sealed_block
            .body()
            .transactions
            .iter()
            .map(|tx| *tx.hash())
            .collect();

        // Build a per-tx gas-used map from `block.trace.included_orders`,
        // then project into block order so the helper can index by position.
        let (per_tx_gas, _trace_total_gas) = build_per_tx_gas_map(block);
        let per_tx_gas_used: Vec<u64> = block_tx_hashes
            .iter()
            .map(|h| per_tx_gas.get(h).copied().unwrap_or(0))
            .collect();

        verify_passes(target_block, &block_tx_hashes, &per_tx_gas_used, &required)
    }
}

/// Pure three-pass verifier. No `Block`, no `SlotPreconfState` — just the
/// arrays/maps the gate logic actually consumes. Public so unit tests can
/// exercise the pass interplay without standing up a real `Block` fixture.
///
/// `block_tx_hashes[i]` is the tx hash at block index `i`.
/// `per_tx_gas_used[i]` is its `gas_used` (parallel to `block_tx_hashes`).
/// `required` is the set of accepted commitments keyed by their committed
/// tx hash.
pub fn verify_passes(
    target_block: u64,
    block_tx_hashes: &[TxHash],
    per_tx_gas_used: &[u64],
    required: &HashMap<TxHash, RequiredCommitment>,
) -> Result<(), GateViolation> {
    debug_assert_eq!(
        block_tx_hashes.len(),
        per_tx_gas_used.len(),
        "verify_passes: per_tx_gas_used must be parallel to block_tx_hashes",
    );

    let tx_indices: HashMap<TxHash, usize> = block_tx_hashes
        .iter()
        .enumerate()
        .map(|(i, h)| (*h, i))
        .collect();
    let block_tx_count = tx_indices.len();

    // Pass 1: missing-tx check. Slash protection for V-S1.
    let missing: Vec<MissingCommitment> = required
        .iter()
        .filter(|(h, _)| !tx_indices.contains_key(*h))
        .map(|(tx_hash, r)| MissingCommitment {
            tx_hash: *tx_hash,
            bidder: r.bidder,
            bid_digest_preview: r.bid_digest_preview.clone(),
        })
        .collect();
    if !missing.is_empty() {
        return Err(GateViolation {
            reason: GateViolationReason::MissingCommittedTxs,
            target_block,
            missing,
            shutter_misplaced: Vec::new(),
            position_violations: Vec::new(),
        });
    }

    // Pass 2: Shutter top-of-block invariant.
    let shutter_count = required.values().filter(|r| r.is_shutterised).count();
    if shutter_count > 0 {
        let max_allowed_index = shutter_top_max_index(shutter_count);
        let shutter_misplaced: Vec<ShutterMisplacement> = required
            .iter()
            .filter(|(_, r)| r.is_shutterised)
            .filter_map(|(tx_hash, r)| {
                let idx = tx_indices[tx_hash];
                if shutter_position_ok(idx, shutter_count) {
                    None
                } else {
                    Some(ShutterMisplacement {
                        tx_hash: *tx_hash,
                        bidder: r.bidder,
                        bid_digest_preview: r.bid_digest_preview.clone(),
                        actual_index: idx,
                        max_allowed_index,
                    })
                }
            })
            .collect();
        if !shutter_misplaced.is_empty() {
            return Err(GateViolation {
                reason: GateViolationReason::ShutterNotAtTopOfBlock,
                target_block,
                missing: Vec::new(),
                shutter_misplaced,
                position_violations: Vec::new(),
            });
        }
    }

    // Pass 3: explicit position-constraint check.
    let total_gas: u64 = per_tx_gas_used.iter().sum();
    let mut position_violations = Vec::new();
    for (tx_hash, r) in required {
        let Some(constraint) = r.position_constraint.as_ref() else {
            continue;
        };
        let index = tx_indices[tx_hash];
        let cumulative_gas_before: u64 = per_tx_gas_used.iter().take(index).sum();
        let tx_gas_used = per_tx_gas_used[index];
        let gas_info = Some(GasPositionInfo {
            cumulative_gas_before,
            tx_gas_used,
            total_gas,
        });
        match check_position(constraint, index, block_tx_count, gas_info) {
            PositionCheck::Ok => {}
            PositionCheck::Violated => {
                position_violations.push(PositionViolation {
                    tx_hash: *tx_hash,
                    bidder: r.bidder,
                    bid_digest_preview: r.bid_digest_preview.clone(),
                    actual_index: index,
                    block_tx_count,
                    constraint: constraint.clone(),
                });
            }
            PositionCheck::Unenforceable => {
                warn!(
                    ?tx_hash,
                    bidder = ?r.bidder,
                    constraint = ?constraint,
                    "mev-commit verify gate cannot enforce this position constraint; skipping (may be slash exposure)"
                );
            }
        }
    }
    if !position_violations.is_empty() {
        return Err(GateViolation {
            reason: GateViolationReason::WrongPosition,
            target_block,
            missing: Vec::new(),
            shutter_misplaced: Vec::new(),
            position_violations,
        });
    }

    Ok(())
}

/// Walk `Block.trace.included_orders` and flatten to per-tx gas-used. Each
/// `ExecutionResult` carries a `tx_infos: Vec<TransactionExecutionInfo>`
/// where every entry holds both the tx (via `.tx.hash()`) and the actual
/// gas it consumed in `space_used.gas`. Bundle orders contribute one entry
/// per bundle tx — granularity is per-tx, not per-order.
///
/// Returns `(tx_hash → gas_used, total_gas_used)`. `total_gas_used` is the
/// sum across the map — should equal `block.sealed_block.gas_used` modulo
/// payout tx accounting (the gate doesn't care which: the percentile is
/// self-consistent as long as we use the same denominator we're summing
/// from).
fn build_per_tx_gas_map(block: &Block) -> (HashMap<TxHash, u64>, u64) {
    let mut per_tx_gas = HashMap::new();
    let mut total_gas: u64 = 0;
    for execution_result in &block.trace.included_orders {
        for tx_info in &execution_result.tx_infos {
            let gas = tx_info.space_used.gas;
            per_tx_gas.insert(tx_info.tx.hash(), gas);
            total_gas = total_gas.saturating_add(gas);
        }
    }
    (per_tx_gas, total_gas)
}

/// Largest 0-indexed block position a Shutter tx may occupy given there
/// are `shutter_count` Shutterised commitments active for the slot.
/// Caller must guarantee `shutter_count >= 1`.
pub fn shutter_top_max_index(shutter_count: usize) -> usize {
    debug_assert!(shutter_count >= 1);
    shutter_count - 1
}

/// True iff a Shutter tx at `actual_index` satisfies the top-of-block
/// invariant given `shutter_count` Shutterised commitments active.
/// `shutter_count == 0` is treated as "no constraint" and returns true.
pub fn shutter_position_ok(actual_index: usize, shutter_count: usize) -> bool {
    if shutter_count == 0 {
        return true;
    }
    actual_index <= shutter_top_max_index(shutter_count)
}

/// Outcome of checking one tx's actual position against its commitment.
#[derive(Debug, PartialEq, Eq)]
pub enum PositionCheck {
    /// Constraint is satisfied (or no constraint applies).
    Ok,
    /// Position is provably wrong → suppress the block.
    Violated,
    /// We cannot verify this constraint at the gate (callers without
    /// `GasPositionInfo` cannot verify `BASIS_GAS_PERCENTILE`). Logged as
    /// a WARN; block is NOT suppressed on this alone. The production
    /// `SlotStateGate` always supplies gas info, so this only fires for
    /// callers that lack it (e.g. unit tests that opt out).
    Unenforceable,
}

/// Per-tx gas accounting needed to verify `BASIS_GAS_PERCENTILE`.
/// Mirrors what the Oracle uses (`updater.go:215-227`).
#[derive(Debug, Clone, Copy)]
pub struct GasPositionInfo {
    /// Sum of `gas_used` for every tx at a position strictly less than the
    /// tx under inspection. Matches `gasUsedUntil(PosInBlock, ...)`.
    pub cumulative_gas_before: u64,
    /// `gas_used` of the tx under inspection.
    pub tx_gas_used: u64,
    /// Sum of `gas_used` across the whole block. Matches Oracle's
    /// `TotalGas`.
    pub total_gas: u64,
}

/// Pure verification of a single position constraint against a tx's actual
/// position in the block. Public so it can be unit-tested without building a
/// full `Block` fixture.
///
/// Mirrors the upstream Oracle's arithmetic exactly
/// (`vendor/mev-commit/oracle/pkg/updater/updater.go:187-231`). Anything we
/// accept here, the Oracle accepts; anything we suppress, the Oracle would
/// have slashed. The Top and Bottom anchor semantics are deliberately
/// asymmetric to match the Oracle:
///
///   - `Absolute Top, value=N`  ⇒  any position in `0..=N` (inclusive band)
///   - `Absolute Bottom, value=N` ⇒  any of the last `N` positions, i.e.
///     `actual_index >= block_tx_count - N`. `N = 0` admits no positions.
///   - `Percentile Top, value=V` ⇒  `actual_index <= floor(len * V / 100)`
///   - `Percentile Bottom, value=V` ⇒
///     `actual_index >= floor(len * (100 - V) / 100)`
pub fn check_position(
    constraint: &PositionConstraint,
    actual_index: usize,
    block_tx_count: usize,
    gas_info: Option<GasPositionInfo>,
) -> PositionCheck {
    if block_tx_count == 0 {
        return PositionCheck::Violated;
    }

    let anchor = ProtoAnchor::try_from(constraint.anchor).unwrap_or(ProtoAnchor::Unspecified);
    let basis = ProtoBasis::try_from(constraint.basis).unwrap_or(ProtoBasis::Unspecified);

    // Unspecified anchor or basis = no enforceable constraint.
    if matches!(anchor, ProtoAnchor::Unspecified) || matches!(basis, ProtoBasis::Unspecified) {
        return PositionCheck::Ok;
    }
    if constraint.value < 0 {
        return PositionCheck::Violated;
    }
    let value = constraint.value as usize;

    match (basis, anchor) {
        (ProtoBasis::Absolute, ProtoAnchor::Top) => {
            // Oracle: PosInBlock <= value
            if actual_index <= value {
                PositionCheck::Ok
            } else {
                PositionCheck::Violated
            }
        }
        (ProtoBasis::Absolute, ProtoAnchor::Bottom) => {
            // Oracle: PosInBlock >= len - value
            // `value > block_tx_count` would underflow and would also be a
            // logically impossible constraint ("last N positions" where N
            // exceeds block size).
            if value > block_tx_count {
                return PositionCheck::Violated;
            }
            if actual_index >= block_tx_count - value {
                PositionCheck::Ok
            } else {
                PositionCheck::Violated
            }
        }
        (ProtoBasis::Percentile, _) => {
            if value > 100 {
                return PositionCheck::Violated;
            }
            match anchor {
                ProtoAnchor::Top => {
                    // Oracle: PosInBlock <= floor(len * value / 100)
                    let threshold = (block_tx_count * value) / 100;
                    if actual_index <= threshold {
                        PositionCheck::Ok
                    } else {
                        PositionCheck::Violated
                    }
                }
                ProtoAnchor::Bottom => {
                    // Oracle: PosInBlock >= floor(len * (100 - value) / 100)
                    let threshold = (block_tx_count * (100 - value)) / 100;
                    if actual_index >= threshold {
                        PositionCheck::Ok
                    } else {
                        PositionCheck::Violated
                    }
                }
                ProtoAnchor::Unspecified => unreachable!(),
            }
        }
        (ProtoBasis::GasPercentile, _) => {
            if value > 100 {
                return PositionCheck::Violated;
            }
            let Some(gas) = gas_info else {
                return PositionCheck::Unenforceable;
            };
            if gas.total_gas == 0 {
                return PositionCheck::Violated;
            }
            // Integer arithmetic mirrors the Oracle exactly
            // (`updater.go:215-227`).
            let cumulative_pct = (gas.cumulative_gas_before * 100) / gas.total_gas;
            match anchor {
                ProtoAnchor::Top => {
                    // Oracle: gasPercentile <= value
                    if cumulative_pct <= value as u64 {
                        PositionCheck::Ok
                    } else {
                        PositionCheck::Violated
                    }
                }
                ProtoAnchor::Bottom => {
                    // Oracle: gasPercentile + txnGasPercentile >= 100 - value
                    let tx_pct = (gas.tx_gas_used * 100) / gas.total_gas;
                    if cumulative_pct + tx_pct >= (100 - value as u64) {
                        PositionCheck::Ok
                    } else {
                        PositionCheck::Violated
                    }
                }
                ProtoAnchor::Unspecified => unreachable!(),
            }
        }
        (ProtoBasis::Unspecified, _) | (_, ProtoAnchor::Unspecified) => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pc(anchor: ProtoAnchor, basis: ProtoBasis, value: i32) -> PositionConstraint {
        PositionConstraint {
            anchor: anchor as i32,
            basis: basis as i32,
            value,
        }
    }

    /// Shorthand for `check_position` with no `GasPositionInfo`. Used by
    /// the Absolute / Percentile tests where gas isn't relevant.
    fn chk(c: &PositionConstraint, idx: usize, count: usize) -> PositionCheck {
        check_position(c, idx, count, None)
    }

    #[test]
    fn absolute_top_value_zero_only_accepts_position_zero() {
        let c = pc(ProtoAnchor::Top, ProtoBasis::Absolute, 0);
        assert_eq!(chk(&c, 0, 10), PositionCheck::Ok);
        assert_eq!(chk(&c, 1, 10), PositionCheck::Violated);
    }

    /// Oracle uses an inclusive band: `value=N` ⇒ any of positions 0..=N.
    #[test]
    fn absolute_top_value_three_accepts_top_four_positions() {
        let c = pc(ProtoAnchor::Top, ProtoBasis::Absolute, 3);
        for idx in 0..=3 {
            assert_eq!(
                chk(&c, idx, 10),
                PositionCheck::Ok,
                "position {idx} should be within top-4 band",
            );
        }
        assert_eq!(chk(&c, 4, 10), PositionCheck::Violated);
    }

    /// Oracle's Bottom anchor uses "count of last N positions" semantics,
    /// asymmetric with Top. `value=2` ⇒ the last two positions only.
    #[test]
    fn absolute_bottom_value_two_accepts_last_two_positions() {
        let c = pc(ProtoAnchor::Bottom, ProtoBasis::Absolute, 2);
        assert_eq!(chk(&c, 9, 10), PositionCheck::Ok);
        assert_eq!(chk(&c, 8, 10), PositionCheck::Ok);
        assert_eq!(chk(&c, 7, 10), PositionCheck::Violated);
        assert_eq!(chk(&c, 0, 10), PositionCheck::Violated);
    }

    /// Quirk: Oracle's Bottom anchor with `value=0` admits zero positions
    /// (the inequality `PosInBlock >= len` is unsatisfiable). Useless
    /// constraint but documented so a bidder can't accidentally rely on it
    /// meaning "last position".
    #[test]
    fn absolute_bottom_value_zero_is_degenerate() {
        let c = pc(ProtoAnchor::Bottom, ProtoBasis::Absolute, 0);
        for idx in 0..10 {
            assert_eq!(chk(&c, idx, 10), PositionCheck::Violated);
        }
    }

    /// Value larger than block length is impossible to satisfy.
    #[test]
    fn absolute_bottom_value_exceeding_block_size_violated() {
        let c = pc(ProtoAnchor::Bottom, ProtoBasis::Absolute, 100);
        assert_eq!(chk(&c, 9, 10), PositionCheck::Violated);
    }

    /// 10 txs * 50% = 500, floor(500/100) = 5. Inclusive: positions 0..=5.
    /// Position 5 used to be the disputed boundary (over-strict ceil + `<`
    /// rejected it); the Oracle accepts it, and so do we now.
    #[test]
    fn percentile_top_inclusive_boundary() {
        let c = pc(ProtoAnchor::Top, ProtoBasis::Percentile, 50);
        for idx in 0..=5 {
            assert_eq!(
                chk(&c, idx, 10),
                PositionCheck::Ok,
                "position {idx} should be within top-50% band",
            );
        }
        assert_eq!(chk(&c, 6, 10), PositionCheck::Violated);
    }

    #[test]
    fn percentile_bottom_within_band() {
        // bottom 30% of 10 txs: threshold = floor(10*70/100) = 7.
        // actual_index >= 7 ⇒ positions 7, 8, 9.
        let c = pc(ProtoAnchor::Bottom, ProtoBasis::Percentile, 30);
        assert_eq!(chk(&c, 9, 10), PositionCheck::Ok);
        assert_eq!(chk(&c, 7, 10), PositionCheck::Ok);
        assert_eq!(chk(&c, 6, 10), PositionCheck::Violated);
    }

    #[test]
    fn percentile_over_100_violated() {
        let c = pc(ProtoAnchor::Top, ProtoBasis::Percentile, 150);
        assert_eq!(chk(&c, 0, 10), PositionCheck::Violated);
    }

    #[test]
    fn unspecified_anchor_is_ok() {
        let c = pc(ProtoAnchor::Unspecified, ProtoBasis::Absolute, 0);
        assert_eq!(chk(&c, 5, 10), PositionCheck::Ok);
    }

    #[test]
    fn unspecified_basis_is_ok() {
        let c = pc(ProtoAnchor::Top, ProtoBasis::Unspecified, 0);
        assert_eq!(chk(&c, 5, 10), PositionCheck::Ok);
    }

    /// Without `GasPositionInfo` we cannot evaluate `BASIS_GAS_PERCENTILE`.
    /// Production callers always supply it; this guards the fallback.
    #[test]
    fn gas_percentile_without_info_returns_unenforceable() {
        let c = pc(ProtoAnchor::Top, ProtoBasis::GasPercentile, 50);
        assert_eq!(chk(&c, 0, 10), PositionCheck::Unenforceable);
    }

    fn gas(cumulative_before: u64, tx: u64, total: u64) -> GasPositionInfo {
        GasPositionInfo {
            cumulative_gas_before: cumulative_before,
            tx_gas_used: tx,
            total_gas: total,
        }
    }

    /// Top 25%: tx must start within the first 25% of the block's total
    /// gas. cumulative_pct = (cumulative_before * 100) / total.
    #[test]
    fn gas_percentile_top_ok_when_starts_in_band() {
        let c = pc(ProtoAnchor::Top, ProtoBasis::GasPercentile, 25);
        // cumulative_before = 200, total = 1000 → 20% ≤ 25% ⇒ Ok
        let g = gas(200, 50, 1000);
        assert_eq!(check_position(&c, 5, 100, Some(g)), PositionCheck::Ok);
    }

    #[test]
    fn gas_percentile_top_violated_when_starts_past_band() {
        let c = pc(ProtoAnchor::Top, ProtoBasis::GasPercentile, 25);
        // cumulative_before = 300, total = 1000 → 30% > 25% ⇒ Violated
        let g = gas(300, 50, 1000);
        assert_eq!(check_position(&c, 5, 100, Some(g)), PositionCheck::Violated);
    }

    /// Boundary: cumulative_pct == value is inclusive (Oracle uses `<=`).
    #[test]
    fn gas_percentile_top_inclusive_at_boundary() {
        let c = pc(ProtoAnchor::Top, ProtoBasis::GasPercentile, 25);
        // cumulative_before = 250, total = 1000 → exactly 25% ⇒ Ok
        let g = gas(250, 50, 1000);
        assert_eq!(check_position(&c, 5, 100, Some(g)), PositionCheck::Ok);
    }

    /// Bottom 25%: cumulative-including-this-tx percentile must be ≥ 75%.
    /// Oracle: gasPercentile + txnGasPercentile >= 100 - value.
    #[test]
    fn gas_percentile_bottom_ok_when_ends_in_band() {
        let c = pc(ProtoAnchor::Bottom, ProtoBasis::GasPercentile, 25);
        // cumulative_before = 800, tx = 50, total = 1000
        // → cumulative_pct = 80%, tx_pct = 5%
        // → 80 + 5 = 85 ≥ 75 ⇒ Ok
        let g = gas(800, 50, 1000);
        assert_eq!(check_position(&c, 95, 100, Some(g)), PositionCheck::Ok);
    }

    #[test]
    fn gas_percentile_bottom_violated_when_too_early() {
        let c = pc(ProtoAnchor::Bottom, ProtoBasis::GasPercentile, 25);
        // cumulative_before = 600, tx = 50, total = 1000
        // → cumulative_pct = 60%, tx_pct = 5%
        // → 60 + 5 = 65 < 75 ⇒ Violated
        let g = gas(600, 50, 1000);
        assert_eq!(
            check_position(&c, 50, 100, Some(g)),
            PositionCheck::Violated
        );
    }

    #[test]
    fn gas_percentile_value_over_100_violated() {
        let c = pc(ProtoAnchor::Top, ProtoBasis::GasPercentile, 150);
        let g = gas(0, 50, 1000);
        assert_eq!(check_position(&c, 0, 100, Some(g)), PositionCheck::Violated);
    }

    /// Zero total gas (impossible in practice but worth guarding).
    #[test]
    fn gas_percentile_zero_total_gas_violated() {
        let c = pc(ProtoAnchor::Top, ProtoBasis::GasPercentile, 50);
        let g = gas(0, 0, 0);
        assert_eq!(check_position(&c, 0, 100, Some(g)), PositionCheck::Violated);
    }

    #[test]
    fn negative_value_is_violation() {
        let c = pc(ProtoAnchor::Top, ProtoBasis::Absolute, -1);
        assert_eq!(chk(&c, 0, 10), PositionCheck::Violated);
    }

    #[test]
    fn empty_block_is_violation() {
        let c = pc(ProtoAnchor::Top, ProtoBasis::Absolute, 0);
        assert_eq!(chk(&c, 0, 0), PositionCheck::Violated);
    }

    #[test]
    fn shutter_position_ok_within_top_band() {
        // 3 shutter commitments → positions 0, 1, 2 are valid.
        assert!(shutter_position_ok(0, 3));
        assert!(shutter_position_ok(1, 3));
        assert!(shutter_position_ok(2, 3));
    }

    #[test]
    fn shutter_position_ok_rejects_outside_top_band() {
        // 3 shutter commitments → position 3 onwards violates.
        assert!(!shutter_position_ok(3, 3));
        assert!(!shutter_position_ok(99, 3));
    }

    #[test]
    fn shutter_position_ok_single_commitment_must_be_at_zero() {
        assert!(shutter_position_ok(0, 1));
        assert!(!shutter_position_ok(1, 1));
    }

    #[test]
    fn shutter_position_ok_zero_count_is_unconstrained() {
        // No shutter commitments → no constraint to enforce.
        assert!(shutter_position_ok(0, 0));
        assert!(shutter_position_ok(42, 0));
    }

    // ----- verify_passes (integrated three-pass flow) -----

    fn hash(b: u8) -> TxHash {
        TxHash::from([b; 32])
    }

    fn shutter_required() -> RequiredCommitment {
        RequiredCommitment {
            bidder: alloy_primitives::Address::ZERO,
            bid_digest_preview: "abcd".into(),
            position_constraint: None,
            is_shutterised: true,
        }
    }

    fn plaintext_required() -> RequiredCommitment {
        RequiredCommitment {
            bidder: alloy_primitives::Address::ZERO,
            bid_digest_preview: "abcd".into(),
            position_constraint: None,
            // For now there's only Shutterised, but the gate's flow allows
            // non-shutter commitments — we synthesise one here just to
            // confirm the gate logic doesn't special-case shutter for
            // missing-check.
            is_shutterised: false,
        }
    }

    #[test]
    fn verify_passes_ok_with_no_required() {
        let required: HashMap<TxHash, RequiredCommitment> = HashMap::new();
        let result = verify_passes(100, &[hash(0x01), hash(0x02)], &[21_000, 21_000], &required);
        assert!(result.is_ok());
    }

    #[test]
    fn verify_passes_ok_when_shutter_at_top() {
        // 3 shutter commitments occupying positions 0,1,2 of a 5-tx block.
        let mut required = HashMap::new();
        required.insert(hash(0x01), shutter_required());
        required.insert(hash(0x02), shutter_required());
        required.insert(hash(0x03), shutter_required());
        let block_tx = vec![hash(0x01), hash(0x02), hash(0x03), hash(0x04), hash(0x05)];
        let gas = vec![21_000, 21_000, 21_000, 50_000, 50_000];

        let result = verify_passes(100, &block_tx, &gas, &required);
        assert!(result.is_ok(), "got {result:?}");
    }

    #[test]
    fn verify_passes_missing_when_commitment_absent_from_block() {
        let mut required = HashMap::new();
        required.insert(hash(0xff), shutter_required());
        let block_tx = vec![hash(0x01), hash(0x02)];
        let gas = vec![21_000, 21_000];

        let err = verify_passes(100, &block_tx, &gas, &required).expect_err("should fail");
        assert!(matches!(
            err.reason,
            GateViolationReason::MissingCommittedTxs
        ));
        assert_eq!(err.missing.len(), 1);
        assert_eq!(err.missing[0].tx_hash, hash(0xff));
        assert!(err.shutter_misplaced.is_empty());
        assert!(err.position_violations.is_empty());
    }

    #[test]
    fn verify_passes_shutter_at_wrong_index() {
        // 1 shutter commitment but it lands at index 2 instead of 0.
        let mut required = HashMap::new();
        required.insert(hash(0xaa), shutter_required());
        let block_tx = vec![hash(0x01), hash(0x02), hash(0xaa)];
        let gas = vec![21_000, 21_000, 21_000];

        let err = verify_passes(100, &block_tx, &gas, &required).expect_err("should fail");
        assert!(matches!(
            err.reason,
            GateViolationReason::ShutterNotAtTopOfBlock
        ));
        assert_eq!(err.shutter_misplaced.len(), 1);
        assert_eq!(err.shutter_misplaced[0].tx_hash, hash(0xaa));
        assert_eq!(err.shutter_misplaced[0].actual_index, 2);
        assert_eq!(err.shutter_misplaced[0].max_allowed_index, 0);
    }

    #[test]
    fn verify_passes_explicit_position_violation_for_non_shutter_commitment() {
        // A non-shutter commitment carrying `Absolute Top, value=0` — must
        // be at position 0. Build a block where it lands at position 1.
        let mut req = plaintext_required();
        req.position_constraint = Some(pc(ProtoAnchor::Top, ProtoBasis::Absolute, 0));
        let mut required = HashMap::new();
        required.insert(hash(0xaa), req);
        let block_tx = vec![hash(0x01), hash(0xaa)];
        let gas = vec![21_000, 21_000];

        let err = verify_passes(100, &block_tx, &gas, &required).expect_err("should fail");
        assert!(matches!(err.reason, GateViolationReason::WrongPosition));
        assert_eq!(err.position_violations.len(), 1);
        assert_eq!(err.position_violations[0].tx_hash, hash(0xaa));
        assert_eq!(err.position_violations[0].actual_index, 1);
    }

    /// Pass 1 (missing) wins over Pass 3 (position): a commitment that
    /// is BOTH missing AND has a position constraint reports as missing,
    /// not wrong-position. The gate short-circuits.
    #[test]
    fn verify_passes_missing_takes_priority_over_wrong_position() {
        let mut req = shutter_required();
        req.position_constraint = Some(pc(ProtoAnchor::Top, ProtoBasis::Absolute, 0));
        let mut required = HashMap::new();
        required.insert(hash(0xaa), req);
        // Block has no 0xaa.
        let block_tx = vec![hash(0x01), hash(0x02)];
        let gas = vec![21_000, 21_000];

        let err = verify_passes(100, &block_tx, &gas, &required).expect_err("should fail");
        assert!(matches!(
            err.reason,
            GateViolationReason::MissingCommittedTxs
        ));
        assert_eq!(err.missing.len(), 1);
        // Position violations are NOT reported alongside missing.
        assert!(err.position_violations.is_empty());
    }

    /// Pass 2 (shutter-at-top) wins over Pass 3 (position).
    #[test]
    fn verify_passes_shutter_misplacement_takes_priority_over_wrong_position() {
        let mut shutter_with_pc = shutter_required();
        // This constraint would FAIL position check at index 2.
        shutter_with_pc.position_constraint = Some(pc(ProtoAnchor::Top, ProtoBasis::Absolute, 0));
        let mut required = HashMap::new();
        required.insert(hash(0xaa), shutter_with_pc);
        // Block has 0xaa at index 2 (violates BOTH shutter-top and absolute-0).
        let block_tx = vec![hash(0x01), hash(0x02), hash(0xaa)];
        let gas = vec![21_000, 21_000, 21_000];

        let err = verify_passes(100, &block_tx, &gas, &required).expect_err("should fail");
        // ShutterNotAtTopOfBlock comes first (Pass 2 runs before Pass 3).
        assert!(matches!(
            err.reason,
            GateViolationReason::ShutterNotAtTopOfBlock
        ));
        assert_eq!(err.shutter_misplaced.len(), 1);
        assert!(err.position_violations.is_empty());
    }

    /// GasPercentile check propagates through verify_passes. A commitment
    /// at position 0 with all the gas used by later txs: it's in the top
    /// 25% by gas, so it passes.
    #[test]
    fn verify_passes_gas_percentile_ok() {
        let mut req = plaintext_required();
        req.position_constraint = Some(pc(ProtoAnchor::Top, ProtoBasis::GasPercentile, 25));
        let mut required = HashMap::new();
        required.insert(hash(0xaa), req);
        // 4 txs, total gas = 1000. tx 0xaa uses 100, others use 300 each.
        // cumulative_before(0xaa@idx0) = 0 → 0% ≤ 25% → Ok.
        let block_tx = vec![hash(0xaa), hash(0x01), hash(0x02), hash(0x03)];
        let gas = vec![100, 300, 300, 300];

        assert!(verify_passes(100, &block_tx, &gas, &required).is_ok());
    }

    /// Same setup, but with the commitment at index 3 (after most of the
    /// gas) — should violate.
    #[test]
    fn verify_passes_gas_percentile_violated() {
        let mut req = plaintext_required();
        req.position_constraint = Some(pc(ProtoAnchor::Top, ProtoBasis::GasPercentile, 25));
        let mut required = HashMap::new();
        required.insert(hash(0xaa), req);
        let block_tx = vec![hash(0x01), hash(0x02), hash(0x03), hash(0xaa)];
        let gas = vec![300, 300, 300, 100];
        // cumulative_before(0xaa@idx3) = 900, total = 1000 → 90% > 25% → Violated.

        let err = verify_passes(100, &block_tx, &gas, &required).expect_err("should fail");
        assert!(matches!(err.reason, GateViolationReason::WrongPosition));
        assert_eq!(err.position_violations[0].actual_index, 3);
    }
}
