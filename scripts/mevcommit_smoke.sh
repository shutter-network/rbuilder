#!/usr/bin/env bash
#
# Manual smoke harness for the mev-commit (primev) integration.
#
# Brings up the upstream `provideremulator` from the vendored mev-commit
# submodule and runs rbuilder against it with `[mevcommit] enabled = true`.
# Used to confirm bid streaming, ACCEPT/REJECT decisions, prefetch, and the
# verify gate end-to-end. NOT a CI test — CI doesn't carry a mev-commit
# sidecar (see plan §13).
#
# Prerequisites on this host:
#   - Go ≥ 1.21, cargo, cmake
#   - `git submodule update --init --recursive` has been run
#   - rbuilder config TOML with a [mevcommit] section
#
# Layout:
#   - Terminal A: `./scripts/mevcommit_smoke.sh emulator`
#       — runs vendor/mev-commit/p2p/examples/provideremulator on :13524
#   - Terminal B: `./scripts/mevcommit_smoke.sh rbuilder <config.toml>`
#       — runs rbuilder pointing at the emulator
#
# Expected log lines (search rbuilder stdout):
#   - "Starting mev-commit provider integration"
#   - "mev-commit sidecar connected"
#   - For each emitted emulator bid:
#       - "bid received" (when receiving)
#       - "bid accepted" or "bid rejected" (with reason)
#
# Expected metric values after a successful run (curl :<metrics_port>/metrics):
#   - mevcommit_bids_received_total > 0
#   - mevcommit_bids_accepted_total > 0  (Shutterised bids only)
#   - mevcommit_bids_rejected_total{reason="plaintext_not_supported"} > 0
#       (emulator may emit plaintext bids too)
#   - mevcommit_grpc_reconnects_total == 0  (no disconnects during smoke)
#   - mevcommit_prefetch_success_total or _failure_total bumps as txs are
#     accepted (depends on whether the emulator wires a Shutter sequencer)
#
# Slash-protection sanity check (optional):
#   - Suspend the emulator mid-slot (Ctrl-Z), wait for slot building to
#     occur, then resume. Expect:
#       - mevcommit_blocks_suppressed_total{reason="missing_committed_txs"}
#         to increment if any accepted bid was missing the inject path.
#
set -euo pipefail

cmd="${1:-help}"

case "$cmd" in
  emulator)
    EMULATOR_DIR="$(dirname "$0")/../vendor/mev-commit/p2p/examples/provideremulator"
    if [[ ! -d "$EMULATOR_DIR" ]]; then
      echo "error: emulator not found at $EMULATOR_DIR" >&2
      echo "did you run \`git submodule update --init --recursive\`?" >&2
      exit 1
    fi
    cd "$EMULATOR_DIR"
    echo "Building provideremulator..."
    go build -o /tmp/provideremulator .
    echo "Starting provideremulator on :13524 (the rbuilder sidecar gRPC default)"
    exec /tmp/provideremulator -server-addr 127.0.0.1:13524
    ;;

  rbuilder)
    config="${2:-}"
    if [[ -z "$config" ]]; then
      echo "usage: $0 rbuilder <config.toml>" >&2
      exit 1
    fi
    if ! grep -q "^\[mevcommit\]" "$config"; then
      echo "warning: $config has no [mevcommit] section — integration will be dormant" >&2
    fi
    export CMAKE_POLICY_VERSION_MINIMUM=3.5
    exec cargo run --release --bin rbuilder -- run --config "$config"
    ;;

  help|*)
    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
esac
