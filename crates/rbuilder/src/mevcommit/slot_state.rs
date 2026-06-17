//! Per-slot accepted-commitment store.
//!
//! Owned by `MevCommitService`, shared with `BidStream` (writes acceptances)
//! and — in later phases — the `PreconfEnforcingAlgorithm` (reads to inject
//! pinned txs at build time). Phase 2 only exercises the read/rotate paths
//! plus the V6 slot-boundary race protection in `try_reserve`.

use alloy_primitives::{Address, Bytes, TxHash, U256};
use mevcommit_proto::provider::PositionConstraint;
use parking_lot::{Mutex, RwLock};
use rbuilder_primitives::TransactionSignedEcRecoveredWithBlobs;
use std::{sync::Arc, time::Instant};

/// What kind of bid we accepted. Phase 1/2 scope is Shutterised-only; the
/// enum is open so plaintext bids can be added without rewiring callers.
#[derive(Debug, Clone)]
pub enum CommitmentKind {
    Shutterised { eon_id: i64, identity_prefix: Bytes },
}

/// Background-prefetch cache for a single commitment's decrypted tx.
///
/// Set by a one-shot task spawned at ACCEPT time so that, by the time the
/// `PreconfEnforcingAlgorithm` fires at build-time, the decrypted tx is
/// already in-process and inject is a hash lookup instead of a 2s gRPC
/// round-trip.
#[derive(Debug, Clone)]
pub enum DecryptedCacheState {
    /// Prefetch hasn't reached a terminal state yet (still in-flight or
    /// just hasn't been scheduled). Enforcer falls back to a live fetch.
    Pending,
    /// Prefetch succeeded; enforcer uses this tx directly.
    Cached(TransactionSignedEcRecoveredWithBlobs),
    /// Prefetch terminated unsuccessfully (e.g. retries exhausted before
    /// keypers revealed). Enforcer falls back to a live fetch.
    Failed,
}

/// Cheap-clone handle so the prefetch task and the enforcer share one
/// cache slot per commitment.
pub type SharedDecryptedCache = Arc<Mutex<DecryptedCacheState>>;

pub fn pending_cache() -> SharedDecryptedCache {
    Arc::new(Mutex::new(DecryptedCacheState::Pending))
}

/// One accepted preconfirmation. Stored in `SlotPreconfState.commitments` in
/// acceptance order. `committed_tx_hash` is the plaintext hash the sidecar
/// will return via `GetDecryptedTransaction` at slot time.
#[derive(Debug, Clone)]
pub struct PreconfCommitment {
    pub kind: CommitmentKind,
    pub bid_digest: Bytes,
    pub committed_tx_hash: TxHash,
    pub bid_amount: U256,
    pub block_number: u64,
    pub position_constraint: Option<PositionConstraint>,
    pub bidder: Address,
    pub dispatch_timestamp: i64,
    pub accepted_at: Instant,
    /// Gas reserved against the slot budget. For Shutterised bids this is the
    /// conservative `shutter_assumed_gas_per_bid` until build-time simulation
    /// replaces it with the real value.
    pub reserved_gas: u64,
    /// Cache slot for the background-prefetch task. See `DecryptedCacheState`.
    pub decrypted: SharedDecryptedCache,
}

/// Reasons `try_reserve` may decline an accepted bid even after the evaluator
/// said ACCEPT.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ReservationError {
    #[error("slot boundary crossed: bid block_number {bid_block} != state target_block {target}")]
    SlotBoundaryCrossed { bid_block: u64, target: u64 },
    #[error("bid count cap reached ({cap})")]
    BidCountCap { cap: usize },
    #[error("gas budget exceeded (reserved {reserved} + {requested} > cap {cap})")]
    GasBudgetExceeded {
        reserved: u64,
        requested: u64,
        cap: u64,
    },
    /// A commitment with the same `committed_tx_hash` is already accepted
    /// for this slot. Closes the V-S5 (double-commitment) window: if the
    /// sidecar ever re-streams the same `Bid` (transient retry, reconnect,
    /// upstream bug) we don't reserve double gas or stamp a second slot.
    #[error("duplicate commitment for tx hash {tx_hash:?}")]
    DuplicateCommitment { tx_hash: TxHash },
}

/// Per-slot data flowed in from `MevBoostSlotData` at slot boundary. Owned by
/// the rotation loop and copied into each `SlotPreconfState`.
#[derive(Debug, Clone, Copy)]
pub struct SlotMeta {
    pub slot: u64,
    /// The canonical block we're building for. Verify-gate and structured
    /// logs reference this.
    pub target_block: u64,
    pub block_gas_limit: u64,
    pub is_primev: bool,
    /// Inclusive `[low, high]` of block numbers accepted by the evaluator.
    /// In production this is always `(target_block, target_block)` — single
    /// block; the `mevcommit_runner` example widens it for multi-block
    /// sweeps in Tier 3 testing without a real CL/relay driving rotation.
    pub valid_block_range: (u64, u64),
}

impl SlotMeta {
    /// Production constructor: bids must target `target_block` exactly.
    pub fn single_block(
        slot: u64,
        target_block: u64,
        block_gas_limit: u64,
        is_primev: bool,
    ) -> Self {
        Self {
            slot,
            target_block,
            block_gas_limit,
            is_primev,
            valid_block_range: (target_block, target_block),
        }
    }

    /// Test-harness constructor: bids whose `block_number` falls anywhere
    /// inside the inclusive `[low, high]` range are accepted. `target_block`
    /// is set to `low` so downstream consumers that still need a single
    /// "primary" block get a sane value.
    pub fn block_range(
        slot: u64,
        range: (u64, u64),
        block_gas_limit: u64,
        is_primev: bool,
    ) -> Self {
        let (low, high) = range;
        debug_assert!(
            low <= high,
            "block_range: low ({low}) must be <= high ({high})"
        );
        Self {
            slot,
            target_block: low,
            block_gas_limit,
            is_primev,
            valid_block_range: range,
        }
    }
}

/// Per-slot state. A fresh instance is installed on every slot boundary.
#[derive(Debug)]
pub struct SlotPreconfState {
    meta: SlotMeta,
    commitments: Vec<PreconfCommitment>,
    reserved_gas: u64,
}

impl SlotPreconfState {
    /// Empty placeholder used before the first slot arrives. `is_primev` is
    /// false, so the evaluator will reject any bids that land before slot
    /// rotation has happened.
    pub fn empty() -> Self {
        Self {
            meta: SlotMeta {
                slot: 0,
                target_block: 0,
                block_gas_limit: 0,
                is_primev: false,
                valid_block_range: (0, 0),
            },
            commitments: Vec::new(),
            reserved_gas: 0,
        }
    }

    pub fn new(meta: SlotMeta) -> Self {
        Self {
            meta,
            commitments: Vec::new(),
            reserved_gas: 0,
        }
    }

    pub fn slot(&self) -> u64 {
        self.meta.slot
    }

    pub fn target_block(&self) -> u64 {
        self.meta.target_block
    }

    /// True iff `block_number` is accepted by the current slot's
    /// `valid_block_range`. In production the range is always
    /// `(target_block, target_block)` so this collapses to strict
    /// equality. In runner-test mode it's a real range check.
    pub fn is_valid_block(&self, block_number: u64) -> bool {
        let (lo, hi) = self.meta.valid_block_range;
        block_number >= lo && block_number <= hi
    }

    pub fn block_gas_limit(&self) -> u64 {
        self.meta.block_gas_limit
    }

    pub fn is_primev(&self) -> bool {
        self.meta.is_primev
    }

    pub fn commitments(&self) -> &[PreconfCommitment] {
        &self.commitments
    }

    pub fn commitment_count(&self) -> usize {
        self.commitments.len()
    }

    pub fn reserved_gas(&self) -> u64 {
        self.reserved_gas
    }

    /// Atomic check-and-reserve. Caller must hold the write lock for the
    /// duration; the lock is what blocks the slot-rotation racer (V6).
    ///
    /// Phase 2 unused (we REJECT everything); Phase 3 will call this.
    pub fn try_reserve(
        &mut self,
        commitment: PreconfCommitment,
        bid_count_cap: usize,
        gas_cap: u64,
    ) -> Result<(), ReservationError> {
        if !self.is_valid_block(commitment.block_number) {
            return Err(ReservationError::SlotBoundaryCrossed {
                bid_block: commitment.block_number,
                target: self.target_block(),
            });
        }
        // Dedup by tx hash. Closes V-S5 — if the sidecar re-streams the
        // same Bid we'd otherwise double-reserve gas and double-stamp a
        // block slot. Linear scan is fine: bounded by
        // `max_preconf_bids_per_slot` (default 20).
        if self
            .commitments
            .iter()
            .any(|c| c.committed_tx_hash == commitment.committed_tx_hash)
        {
            return Err(ReservationError::DuplicateCommitment {
                tx_hash: commitment.committed_tx_hash,
            });
        }
        if self.commitments.len() >= bid_count_cap {
            return Err(ReservationError::BidCountCap { cap: bid_count_cap });
        }
        let requested = commitment.reserved_gas;
        if self.reserved_gas.saturating_add(requested) > gas_cap {
            return Err(ReservationError::GasBudgetExceeded {
                reserved: self.reserved_gas,
                requested,
                cap: gas_cap,
            });
        }
        self.reserved_gas = self.reserved_gas.saturating_add(requested);
        self.commitments.push(commitment);
        Ok(())
    }
}

/// Convenience handle bundling the lock and helpers used by callers.
pub type SharedSlotState = Arc<RwLock<SlotPreconfState>>;

pub fn shared_empty() -> SharedSlotState {
    Arc::new(RwLock::new(SlotPreconfState::empty()))
}

/// Atomically replace the slot state. Called from the slot-rotation task on
/// every `MevBoostSlotData` arrival.
pub fn rotate(state: &SharedSlotState, meta: SlotMeta) {
    *state.write() = SlotPreconfState::new(meta);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn fixture_meta(block: u64) -> SlotMeta {
        SlotMeta::single_block(1, block, 30_000_000, true)
    }

    fn fixture_commitment(block: u64, gas: u64, tx_hash_byte: u8) -> PreconfCommitment {
        PreconfCommitment {
            kind: CommitmentKind::Shutterised {
                eon_id: 1,
                identity_prefix: Bytes::from(vec![0u8; 32]),
            },
            bid_digest: Bytes::from(vec![0u8; 32]),
            committed_tx_hash: TxHash::from([tx_hash_byte; 32]),
            bid_amount: U256::from(1u64),
            block_number: block,
            position_constraint: None,
            bidder: Address::ZERO,
            dispatch_timestamp: 0,
            accepted_at: Instant::now(),
            reserved_gas: gas,
            decrypted: pending_cache(),
        }
    }

    #[test]
    fn try_reserve_happy_path() {
        let mut state = SlotPreconfState::new(fixture_meta(100));
        assert!(state
            .try_reserve(fixture_commitment(100, 200_000, 0xaa), 5, 1_000_000)
            .is_ok());
        assert_eq!(state.commitment_count(), 1);
        assert_eq!(state.reserved_gas(), 200_000);
    }

    #[test]
    fn try_reserve_rejects_slot_boundary_mismatch() {
        let mut state = SlotPreconfState::new(fixture_meta(100));
        let result = state.try_reserve(fixture_commitment(101, 200_000, 0xaa), 5, 1_000_000);
        match result {
            Err(ReservationError::SlotBoundaryCrossed {
                bid_block: 101,
                target: 100,
            }) => {}
            other => panic!("expected SlotBoundaryCrossed, got {other:?}"),
        }
        assert_eq!(state.commitment_count(), 0);
    }

    #[test]
    fn try_reserve_rejects_when_bid_count_cap_reached() {
        let mut state = SlotPreconfState::new(fixture_meta(100));
        assert!(state
            .try_reserve(fixture_commitment(100, 200_000, 0x01), 1, 10_000_000)
            .is_ok());
        let result = state.try_reserve(fixture_commitment(100, 200_000, 0x02), 1, 10_000_000);
        assert!(matches!(
            result,
            Err(ReservationError::BidCountCap { cap: 1 })
        ));
        assert_eq!(state.commitment_count(), 1);
    }

    #[test]
    fn is_valid_block_single_block_state() {
        // single_block constructor sets the range to (N, N).
        let state = SlotPreconfState::new(SlotMeta::single_block(1, 100, 30_000_000, true));
        assert!(state.is_valid_block(100));
        assert!(!state.is_valid_block(99));
        assert!(!state.is_valid_block(101));
    }

    #[test]
    fn is_valid_block_range_state() {
        let state = SlotPreconfState::new(SlotMeta::block_range(1, (100, 105), 30_000_000, true));
        for b in 100..=105 {
            assert!(state.is_valid_block(b), "{b} should be inside [100, 105]");
        }
        assert!(!state.is_valid_block(99));
        assert!(!state.is_valid_block(106));
        // `target_block` is the low end of the range.
        assert_eq!(state.target_block(), 100);
    }

    #[test]
    fn try_reserve_accepts_any_block_in_range() {
        let mut state =
            SlotPreconfState::new(SlotMeta::block_range(1, (100, 105), 30_000_000, true));
        // Two distinct tx_hashes targeting different blocks both within the
        // range.
        state
            .try_reserve(fixture_commitment(100, 200_000, 0x01), 10, 10_000_000)
            .expect("low end of range");
        state
            .try_reserve(fixture_commitment(105, 200_000, 0x02), 10, 10_000_000)
            .expect("high end of range");
        assert_eq!(state.commitment_count(), 2);

        // Out-of-range bid still rejects as SlotBoundaryCrossed.
        let result = state.try_reserve(fixture_commitment(106, 200_000, 0x03), 10, 10_000_000);
        assert!(matches!(
            result,
            Err(ReservationError::SlotBoundaryCrossed { bid_block: 106, .. })
        ));
    }

    #[test]
    fn try_reserve_rejects_duplicate_tx_hash() {
        let mut state = SlotPreconfState::new(fixture_meta(100));
        // First reservation lands fine.
        state
            .try_reserve(fixture_commitment(100, 200_000, 0x42), 10, 10_000_000)
            .expect("first reserve should succeed");
        // Same tx hash, different gas — still a duplicate.
        let result = state.try_reserve(fixture_commitment(100, 300_000, 0x42), 10, 10_000_000);
        match result {
            Err(ReservationError::DuplicateCommitment { tx_hash }) => {
                assert_eq!(tx_hash, TxHash::from([0x42; 32]));
            }
            other => panic!("expected DuplicateCommitment, got {other:?}"),
        }
        // Gas budget was NOT touched by the rejected dup.
        assert_eq!(state.commitment_count(), 1);
        assert_eq!(state.reserved_gas(), 200_000);
    }

    #[test]
    fn try_reserve_rejects_when_gas_budget_exceeded() {
        let mut state = SlotPreconfState::new(fixture_meta(100));
        assert!(state
            .try_reserve(fixture_commitment(100, 600_000, 0x01), 5, 1_000_000)
            .is_ok());
        let result = state.try_reserve(fixture_commitment(100, 500_000, 0x02), 5, 1_000_000);
        assert!(matches!(
            result,
            Err(ReservationError::GasBudgetExceeded { .. })
        ));
        assert_eq!(state.commitment_count(), 1);
        assert_eq!(state.reserved_gas(), 600_000);
    }

    /// Newly-reserved commitments start with a Pending prefetch cache. The
    /// cache is shared via Arc/Mutex so the prefetch task and the build-
    /// time enforcer see the same slot.
    #[test]
    fn fresh_commitment_has_pending_cache() {
        let c = fixture_commitment(100, 200_000, 0xaa);
        assert!(matches!(*c.decrypted.lock(), DecryptedCacheState::Pending,));
    }

    /// Clones of a `PreconfCommitment` share the same cache slot via
    /// Arc — writing through one handle is visible to all others.
    #[test]
    fn commitment_cache_is_shared_across_clones() {
        let c = fixture_commitment(100, 200_000, 0xaa);
        let c2 = c.clone();
        *c.decrypted.lock() = DecryptedCacheState::Failed;
        assert!(matches!(*c2.decrypted.lock(), DecryptedCacheState::Failed,));
    }

    #[test]
    fn rotate_resets_state() {
        let state = shared_empty();
        rotate(&state, fixture_meta(100));
        {
            let mut guard = state.write();
            guard
                .try_reserve(fixture_commitment(100, 200_000, 0x01), 5, 10_000_000)
                .unwrap();
        }
        rotate(&state, fixture_meta(101));
        let guard = state.read();
        assert_eq!(guard.commitment_count(), 0);
        assert_eq!(guard.reserved_gas(), 0);
        assert_eq!(guard.target_block(), 101);
    }
}
