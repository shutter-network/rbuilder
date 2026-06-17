use serde::Deserialize;

/// Default gRPC address of the co-located mev-commit provider sidecar.
pub const DEFAULT_PROVIDER_GRPC_ADDR: &str = "http://127.0.0.1:13524";

/// Default per-bid evaluation budget in milliseconds.
pub const DEFAULT_BID_EVAL_TIMEOUT_MS: u64 = 150;

/// Default per-fetch budget for `GetDecryptedTransaction` calls at build time.
/// Fetches run concurrently across commitments, so this is also roughly the
/// total wall-clock cost of the Shutter-fetch pass.
pub const DEFAULT_SHUTTER_FETCH_TIMEOUT_MS: u64 = 2000;

/// Default cap on the fraction of the block gas limit reservable by preconfs.
pub const DEFAULT_MAX_PRECONF_GAS_FRACTION: f64 = 0.5;

/// Default hard cap on accepted bids per slot.
pub const DEFAULT_MAX_PRECONF_BIDS_PER_SLOT: usize = 20;

/// Default conservative gas assumption per Shutterised bid at accept time
/// (the real tx is still encrypted, so we cannot simulate to derive gas usage).
pub const DEFAULT_SHUTTER_ASSUMED_GAS_PER_BID: u64 = 200_000;

/// Default for `enable_verify_gate`. The gate is on by default — operators
/// running with explicit `PositionConstraint` bids or with non-Shutter bid
/// shapes in the future need the slash protection it provides.
pub const DEFAULT_ENABLE_VERIFY_GATE: bool = true;

/// TOML-deserialisable mev-commit integration config.
///
/// Lives under `[mevcommit]` in the rbuilder config file. Optional — when
/// `enabled = false` (or the section is absent), the integration is fully
/// dormant and rbuilder runs identically to a non-primev build.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct MevCommitConfig {
    /// Master switch for the integration. When false, no gRPC connection is
    /// established and no preconf state is tracked.
    pub enabled: bool,

    /// gRPC address of the co-located mev-commit provider sidecar.
    pub provider_grpc_addr: String,

    /// Per-bid evaluation budget. Currently **unused** — the evaluator is a
    /// fully synchronous CPU pass under a write lock (microseconds-to-low-
    /// milliseconds) and doesn't need a timeout. Kept in the config for
    /// forward compatibility in case the evaluator ever grows async I/O.
    pub bid_eval_timeout_ms: u64,

    /// Per-fetch timeout for `GetDecryptedTransaction` calls during block
    /// building. Tunable per slot-budget; the sidecar relays the request to a
    /// deployed Shutter sequencer whose endpoint is configured on the sidecar.
    pub shutter_fetch_timeout_ms: u64,

    /// Cap on the fraction of the block gas limit reservable by preconfs.
    pub max_preconf_gas_fraction: f64,

    /// Hard cap on accepted bids per slot.
    pub max_preconf_bids_per_slot: usize,

    /// Conservative gas budget per Shutterised bid when the tx is still
    /// encrypted (no simulation possible at accept time).
    pub shutter_assumed_gas_per_bid: u64,

    /// Whether to install the pre-relay verify gate that suppresses blocks
    /// violating an outstanding preconfirmation. Defaults to `true` and
    /// should stay that way for any deployment that accepts bids with an
    /// explicit `PositionConstraint` (those slash) or any future
    /// non-Shutterised bid shape. Setting this to `false` is only safe for
    /// Shutter-only deployments with no position constraints — the upstream
    /// Oracle skips slash for that combination, so the gate's
    /// `MissingCommittedTxs` arm would only cost unnecessary slot losses.
    pub enable_verify_gate: bool,
}

impl MevCommitConfig {
    /// Log non-fatal warnings for footgun configurations. Called once when
    /// the service starts. Operators can leave the config as-is; these are
    /// hints, not errors.
    pub fn warn_on_footguns(&self) {
        use tracing::warn;
        if self.max_preconf_gas_fraction > 0.8 {
            warn!(
                value = self.max_preconf_gas_fraction,
                "max_preconf_gas_fraction > 0.8 — preconfs may dominate the block, \
                 starving free orders. Consider 0.5 or lower for a comfortable margin."
            );
        }
        if !(0.0..=1.0).contains(&self.max_preconf_gas_fraction) {
            warn!(
                value = self.max_preconf_gas_fraction,
                "max_preconf_gas_fraction outside [0.0, 1.0] — values will be clamped \
                 implicitly via the gas-cap arithmetic; this is almost certainly a typo."
            );
        }
        if self.max_preconf_bids_per_slot == 0 {
            warn!(
                "max_preconf_bids_per_slot == 0 — the evaluator will reject every bid \
                 with BidCountCap. mev-commit will appear connected but accept nothing."
            );
        }
        if self.shutter_assumed_gas_per_bid == 0 {
            warn!(
                "shutter_assumed_gas_per_bid == 0 — gas-budget reservations are no-ops, \
                 so the slot can over-commit. Set to a realistic per-tx estimate (default 200_000)."
            );
        }
        if self.shutter_fetch_timeout_ms < 100 {
            warn!(
                value_ms = self.shutter_fetch_timeout_ms,
                "shutter_fetch_timeout_ms is very low — Shutter sequencer round-trips \
                 typically take 100ms+. Expect frequent timeout-driven block suppressions."
            );
        }
    }
}

impl Default for MevCommitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider_grpc_addr: DEFAULT_PROVIDER_GRPC_ADDR.to_string(),
            bid_eval_timeout_ms: DEFAULT_BID_EVAL_TIMEOUT_MS,
            shutter_fetch_timeout_ms: DEFAULT_SHUTTER_FETCH_TIMEOUT_MS,
            max_preconf_gas_fraction: DEFAULT_MAX_PRECONF_GAS_FRACTION,
            max_preconf_bids_per_slot: DEFAULT_MAX_PRECONF_BIDS_PER_SLOT,
            shutter_assumed_gas_per_bid: DEFAULT_SHUTTER_ASSUMED_GAS_PER_BID,
            enable_verify_gate: DEFAULT_ENABLE_VERIFY_GATE,
        }
    }
}
