//! Shutterised bid evaluator.
//!
//! Five structural checks (the only checks possible while the tx body is
//! still Shutter-encrypted). Decision and reservation happen under the
//! `SlotPreconfState` write lock so V5 (double-commitment) and V6
//! (slot-boundary race) cannot interleave.
//!
//! Plan reference: `mevcommit-integration-plan.md` §5.2 / §10.
//!
//! Eon-id validation is intentionally skipped in v1 — we trust the sidecar
//! to filter eons it doesn't know about.

use std::time::Instant;

use mevcommit_proto::provider::{position_constraint::Basis as ProtoBasis, PositionConstraint};

use super::{
    config::MevCommitConfig,
    proto_conv::IncomingBid,
    slot_state::{
        pending_cache, CommitmentKind, PreconfCommitment, ReservationError, SharedDecryptedCache,
        SharedSlotState, SlotPreconfState,
    },
};

/// Outcome of evaluating one bid.
#[derive(Debug, Clone)]
pub enum BidDecision {
    /// Bid accepted; the returned handle is the cache slot the background
    /// prefetch task should write into, and the build-time enforcer reads
    /// from. Shared with the just-stored `PreconfCommitment.decrypted`.
    Accept(SharedDecryptedCache),
    Reject(RejectReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// The slot's validator preferences don't include primev. We can't honor
    /// a commitment in a slot we won't be allowed to deliver.
    SlotNotPrimev,
    /// Bid targets a different block than the current slot.
    InvalidTargetBlock,
    /// Bid count cap for the slot reached.
    BidCountCap,
    /// Cumulative reserved gas would exceed the slot's preconf budget.
    GasBudgetExceeded,
    /// An absolute position constraint conflicts with an already-accepted
    /// commitment.
    PositionInfeasible,
    /// A commitment with the same `committed_tx_hash` was already accepted
    /// this slot. Likely a sidecar retry; bid is dropped at this level so we
    /// don't double-reserve gas or stamp a slot twice.
    DuplicateCommitment,
}

impl RejectReason {
    /// Stable label used by metrics / structured logs.
    pub fn label(&self) -> &'static str {
        match self {
            Self::SlotNotPrimev => "slot_not_primev",
            Self::InvalidTargetBlock => "invalid_target_block",
            Self::BidCountCap => "bid_count_cap",
            Self::GasBudgetExceeded => "gas_budget_exceeded",
            Self::PositionInfeasible => "position_infeasible",
            Self::DuplicateCommitment => "duplicate_commitment",
        }
    }
}

impl From<ReservationError> for RejectReason {
    fn from(value: ReservationError) -> Self {
        match value {
            ReservationError::SlotBoundaryCrossed { .. } => Self::InvalidTargetBlock,
            ReservationError::BidCountCap { .. } => Self::BidCountCap,
            ReservationError::GasBudgetExceeded { .. } => Self::GasBudgetExceeded,
            ReservationError::DuplicateCommitment { .. } => Self::DuplicateCommitment,
        }
    }
}

pub struct BidEvaluator {
    cfg: MevCommitConfig,
}

impl BidEvaluator {
    pub fn new(cfg: MevCommitConfig) -> Self {
        Self { cfg }
    }

    /// Atomic check-and-reserve. Takes the `SlotPreconfState` write lock for
    /// the full sequence — this is intentional, see V5/V6 in the plan.
    ///
    /// The window is short: 5 structural checks, no I/O. The lock is also
    /// held by the slot-rotation task during atomic replacement, so a bid
    /// that observed the old state cannot leak into the new slot.
    pub fn evaluate(&self, bid: &IncomingBid, slot_state: &SharedSlotState) -> BidDecision {
        let mut state = slot_state.write();

        // Check 1 — slot eligibility
        if !state.is_primev() {
            return BidDecision::Reject(RejectReason::SlotNotPrimev);
        }

        // Check 2 — block number is within the slot's accepted range. In
        // production the range collapses to `(target_block, target_block)`
        // so this is strict equality; the runner widens it for multi-block
        // sweeps.
        if !state.is_valid_block(bid.block_number) {
            return BidDecision::Reject(RejectReason::InvalidTargetBlock);
        }

        // Check 3 — bid count cap (also re-checked by try_reserve, but giving
        // a clean reason here improves metric quality)
        if state.commitment_count() >= self.cfg.max_preconf_bids_per_slot {
            return BidDecision::Reject(RejectReason::BidCountCap);
        }

        // Check 4 — gas budget
        let gas_cap = preconf_gas_cap(&state, &self.cfg);
        if state
            .reserved_gas()
            .saturating_add(self.cfg.shutter_assumed_gas_per_bid)
            > gas_cap
        {
            return BidDecision::Reject(RejectReason::GasBudgetExceeded);
        }

        // Check 5 — position feasibility
        if let Some(new_pc) = bid.position_constraint.as_ref() {
            if !can_satisfy_position(new_pc, state.commitments()) {
                return BidDecision::Reject(RejectReason::PositionInfeasible);
            }
        }

        // All checks passed — reserve the commitment under the same lock.
        let cache = pending_cache();
        let commitment = PreconfCommitment {
            kind: CommitmentKind::Shutterised {
                eon_id: bid.shutter.eon_id,
                identity_prefix: bid.shutter.identity_prefix.clone(),
            },
            bid_digest: bid.bid_digest.clone(),
            committed_tx_hash: bid.committed_tx_hash,
            bid_amount: bid.bid_amount,
            block_number: bid.block_number,
            position_constraint: bid.position_constraint.clone(),
            bidder: bid.bidder_address,
            dispatch_timestamp: now_unix_nanos(),
            accepted_at: Instant::now(),
            reserved_gas: self.cfg.shutter_assumed_gas_per_bid,
            decrypted: cache.clone(),
        };

        match state.try_reserve(commitment, self.cfg.max_preconf_bids_per_slot, gas_cap) {
            Ok(()) => BidDecision::Accept(cache),
            Err(err) => BidDecision::Reject(err.into()),
        }
    }
}

fn preconf_gas_cap(state: &SlotPreconfState, cfg: &MevCommitConfig) -> u64 {
    let block_gas_limit = state.block_gas_limit() as f64;
    let cap = block_gas_limit * cfg.max_preconf_gas_fraction;
    cap.max(0.0) as u64
}

/// Position-feasibility check for ABSOLUTE positions only.
///
/// Two `Basis::Absolute` commitments with the same `(anchor, value)` cannot
/// both be honored (they'd occupy the same slot). Percentile / gas-percentile
/// constraints can in principle accommodate multiple bids at the same value
/// (rounding semantics differ); their real feasibility is decided at block
/// build time by the enforcement gate, so we accept them optimistically here.
fn can_satisfy_position(new_pc: &PositionConstraint, existing: &[PreconfCommitment]) -> bool {
    if !is_absolute(new_pc) {
        return true;
    }
    !existing
        .iter()
        .any(|c| match c.position_constraint.as_ref() {
            Some(epc) => {
                is_absolute(epc) && epc.anchor == new_pc.anchor && epc.value == new_pc.value
            }
            None => false,
        })
}

fn is_absolute(pc: &PositionConstraint) -> bool {
    pc.basis == ProtoBasis::Absolute as i32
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
    use crate::mevcommit::{
        proto_conv::{IncomingBid, ShutterPayload},
        slot_state::{self, SharedSlotState, SlotMeta},
    };
    use alloy_primitives::{Address, Bytes, TxHash, U256};
    use mevcommit_proto::provider::{
        position_constraint::{Anchor, Basis},
        PositionConstraint,
    };

    /// Block gas limit chosen so that with the default 50% fraction the
    /// preconf gas cap is exactly 10M — easy to reason about in tests.
    const TEST_BLOCK_GAS_LIMIT: u64 = 20_000_000;
    const TARGET_BLOCK: u64 = 12_345_678;

    fn primev_state() -> SharedSlotState {
        let state = slot_state::shared_empty();
        slot_state::rotate(
            &state,
            SlotMeta::single_block(1, TARGET_BLOCK, TEST_BLOCK_GAS_LIMIT, true),
        );
        state
    }

    fn non_primev_state() -> SharedSlotState {
        let state = slot_state::shared_empty();
        slot_state::rotate(
            &state,
            SlotMeta::single_block(1, TARGET_BLOCK, TEST_BLOCK_GAS_LIMIT, false),
        );
        state
    }

    fn primev_range_state(low: u64, high: u64) -> SharedSlotState {
        let state = slot_state::shared_empty();
        slot_state::rotate(
            &state,
            SlotMeta::block_range(1, (low, high), TEST_BLOCK_GAS_LIMIT, true),
        );
        state
    }

    fn fixture_bid(block_number: u64, hash_byte: u8) -> IncomingBid {
        IncomingBid {
            bid_digest: Bytes::from(vec![0xab; 32]),
            committed_tx_hash: TxHash::from([hash_byte; 32]),
            bid_amount: U256::from(1u64),
            block_number,
            bidder_address: Address::from([hash_byte; 20]),
            decay_start_timestamp: 1,
            decay_end_timestamp: 2,
            reverting_tx_hashes: vec![],
            shutter: ShutterPayload {
                eon_id: 7,
                identity_prefix: Bytes::from(vec![0u8; 32]),
                encrypted_tx: Bytes::from(vec![0xff]),
            },
            position_constraint: None,
        }
    }

    fn default_cfg() -> MevCommitConfig {
        MevCommitConfig {
            enabled: true,
            ..MevCommitConfig::default()
        }
    }

    fn pc(anchor: Anchor, basis: Basis, value: i32) -> PositionConstraint {
        PositionConstraint {
            anchor: anchor as i32,
            basis: basis as i32,
            value,
        }
    }

    #[test]
    fn accept_populates_slot_state() {
        let evaluator = BidEvaluator::new(default_cfg());
        let state = primev_state();
        let bid = fixture_bid(TARGET_BLOCK, 0x01);

        let decision = evaluator.evaluate(&bid, &state);
        assert!(matches!(decision, BidDecision::Accept(_)));

        let snap = state.read();
        assert_eq!(snap.commitment_count(), 1);
        assert_eq!(
            snap.reserved_gas(),
            default_cfg().shutter_assumed_gas_per_bid
        );
    }

    #[test]
    fn rejects_non_primev_slot() {
        let evaluator = BidEvaluator::new(default_cfg());
        let state = non_primev_state();
        let bid = fixture_bid(TARGET_BLOCK, 0x01);

        let decision = evaluator.evaluate(&bid, &state);
        assert!(matches!(
            decision,
            BidDecision::Reject(RejectReason::SlotNotPrimev)
        ));
        assert_eq!(state.read().commitment_count(), 0);
    }

    #[test]
    fn rejects_wrong_target_block() {
        let evaluator = BidEvaluator::new(default_cfg());
        let state = primev_state();
        let bid = fixture_bid(TARGET_BLOCK + 1, 0x01);

        let decision = evaluator.evaluate(&bid, &state);
        assert!(matches!(
            decision,
            BidDecision::Reject(RejectReason::InvalidTargetBlock)
        ));
        assert_eq!(state.read().commitment_count(), 0);
    }

    #[test]
    fn rejects_when_bid_count_cap_reached() {
        let mut cfg = default_cfg();
        cfg.max_preconf_bids_per_slot = 1;
        let evaluator = BidEvaluator::new(cfg);
        let state = primev_state();

        // First bid lands fine.
        assert!(matches!(
            evaluator.evaluate(&fixture_bid(TARGET_BLOCK, 0x01), &state),
            BidDecision::Accept(_)
        ));
        // Second bid hits the cap.
        let decision = evaluator.evaluate(&fixture_bid(TARGET_BLOCK, 0x02), &state);
        assert!(matches!(
            decision,
            BidDecision::Reject(RejectReason::BidCountCap)
        ));
        assert_eq!(state.read().commitment_count(), 1);
    }

    #[test]
    fn rejects_when_gas_budget_exceeded() {
        let mut cfg = default_cfg();
        // Cap = 20_000_000 * 0.5 = 10_000_000. Each bid reserves 200_000.
        // 50 bids fit exactly; the 51st blows the cap.
        cfg.max_preconf_bids_per_slot = 100; // ensure the count cap isn't the limit
        let evaluator = BidEvaluator::new(cfg.clone());
        let state = primev_state();

        for i in 0..50_u8 {
            let bid = fixture_bid(TARGET_BLOCK, i);
            assert!(matches!(
                evaluator.evaluate(&bid, &state),
                BidDecision::Accept(_)
            ));
        }
        let overflow_bid = fixture_bid(TARGET_BLOCK, 200);
        let decision = evaluator.evaluate(&overflow_bid, &state);
        assert!(matches!(
            decision,
            BidDecision::Reject(RejectReason::GasBudgetExceeded)
        ));
        assert_eq!(state.read().commitment_count(), 50);
        assert_eq!(
            state.read().reserved_gas(),
            50 * cfg.shutter_assumed_gas_per_bid,
        );
    }

    #[test]
    fn rejects_position_infeasible_for_duplicate_absolute_top_zero() {
        let evaluator = BidEvaluator::new(default_cfg());
        let state = primev_state();

        let mut bid_a = fixture_bid(TARGET_BLOCK, 0x01);
        bid_a.position_constraint = Some(pc(Anchor::Top, Basis::Absolute, 0));
        assert!(matches!(
            evaluator.evaluate(&bid_a, &state),
            BidDecision::Accept(_)
        ));

        let mut bid_b = fixture_bid(TARGET_BLOCK, 0x02);
        bid_b.position_constraint = Some(pc(Anchor::Top, Basis::Absolute, 0));
        let decision = evaluator.evaluate(&bid_b, &state);
        assert!(matches!(
            decision,
            BidDecision::Reject(RejectReason::PositionInfeasible)
        ));
        assert_eq!(state.read().commitment_count(), 1);
    }

    /// Two Absolute commitments at the same anchor but different values are
    /// both honorable (different positions). Evaluator must accept.
    #[test]
    fn allows_distinct_absolute_positions() {
        let evaluator = BidEvaluator::new(default_cfg());
        let state = primev_state();

        let mut bid_a = fixture_bid(TARGET_BLOCK, 0x01);
        bid_a.position_constraint = Some(pc(Anchor::Top, Basis::Absolute, 0));
        let mut bid_b = fixture_bid(TARGET_BLOCK, 0x02);
        bid_b.position_constraint = Some(pc(Anchor::Top, Basis::Absolute, 1));

        assert!(matches!(
            evaluator.evaluate(&bid_a, &state),
            BidDecision::Accept(_)
        ));
        assert!(matches!(
            evaluator.evaluate(&bid_b, &state),
            BidDecision::Accept(_)
        ));
        assert_eq!(state.read().commitment_count(), 2);
    }

    /// In range mode the evaluator accepts any bid whose block_number is
    /// in [low, high]. Exercises the runner's --target-block "N-M" path.
    #[test]
    fn accepts_bid_anywhere_in_block_range() {
        let evaluator = BidEvaluator::new(default_cfg());
        let state = primev_range_state(TARGET_BLOCK, TARGET_BLOCK + 5);

        // Low end of range.
        let mut bid_lo = fixture_bid(TARGET_BLOCK, 0x01);
        bid_lo.committed_tx_hash = TxHash::from([0x01; 32]);
        assert!(matches!(
            evaluator.evaluate(&bid_lo, &state),
            BidDecision::Accept(_)
        ));

        // Middle of range.
        let mut bid_mid = fixture_bid(TARGET_BLOCK + 2, 0x02);
        bid_mid.committed_tx_hash = TxHash::from([0x02; 32]);
        assert!(matches!(
            evaluator.evaluate(&bid_mid, &state),
            BidDecision::Accept(_)
        ));

        // High end (inclusive).
        let mut bid_hi = fixture_bid(TARGET_BLOCK + 5, 0x03);
        bid_hi.committed_tx_hash = TxHash::from([0x03; 32]);
        assert!(matches!(
            evaluator.evaluate(&bid_hi, &state),
            BidDecision::Accept(_)
        ));

        assert_eq!(state.read().commitment_count(), 3);
    }

    #[test]
    fn rejects_bid_outside_block_range() {
        let evaluator = BidEvaluator::new(default_cfg());
        let state = primev_range_state(TARGET_BLOCK, TARGET_BLOCK + 5);

        // One below the low end.
        let bid_below = fixture_bid(TARGET_BLOCK - 1, 0x01);
        assert!(matches!(
            evaluator.evaluate(&bid_below, &state),
            BidDecision::Reject(RejectReason::InvalidTargetBlock)
        ));

        // One above the high end.
        let bid_above = fixture_bid(TARGET_BLOCK + 6, 0x02);
        assert!(matches!(
            evaluator.evaluate(&bid_above, &state),
            BidDecision::Reject(RejectReason::InvalidTargetBlock)
        ));

        assert_eq!(state.read().commitment_count(), 0);
    }

    /// Sidecar replays / retries land twice on the wire. The evaluator's
    /// downstream `try_reserve` catches this via `DuplicateCommitment`,
    /// which surfaces as `RejectReason::DuplicateCommitment`. The second
    /// accept must NOT reserve additional gas.
    #[test]
    fn rejects_duplicate_tx_hash_on_replay() {
        let evaluator = BidEvaluator::new(default_cfg());
        let state = primev_state();

        let bid = fixture_bid(TARGET_BLOCK, 0x77);
        assert!(matches!(
            evaluator.evaluate(&bid, &state),
            BidDecision::Accept(_)
        ));
        let gas_after_first = state.read().reserved_gas();

        // Same tx hash again.
        let decision = evaluator.evaluate(&bid, &state);
        assert!(matches!(
            decision,
            BidDecision::Reject(RejectReason::DuplicateCommitment)
        ));
        assert_eq!(state.read().commitment_count(), 1);
        assert_eq!(state.read().reserved_gas(), gas_after_first);
    }

    /// Non-absolute (percentile) constraints don't conflict on duplicates —
    /// build-time enforcement handles the actual feasibility.
    #[test]
    fn allows_duplicate_percentile_constraints() {
        let evaluator = BidEvaluator::new(default_cfg());
        let state = primev_state();

        let mut bid_a = fixture_bid(TARGET_BLOCK, 0x01);
        bid_a.position_constraint = Some(pc(Anchor::Top, Basis::Percentile, 25));
        let mut bid_b = fixture_bid(TARGET_BLOCK, 0x02);
        bid_b.position_constraint = Some(pc(Anchor::Top, Basis::Percentile, 25));

        assert!(matches!(
            evaluator.evaluate(&bid_a, &state),
            BidDecision::Accept(_)
        ));
        assert!(matches!(
            evaluator.evaluate(&bid_b, &state),
            BidDecision::Accept(_)
        ));
        assert_eq!(state.read().commitment_count(), 2);
    }
}
