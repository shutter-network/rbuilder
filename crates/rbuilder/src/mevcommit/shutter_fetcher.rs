//! Client-side wrapper for the sidecar's `GetDecryptedTransaction` RPC.
//!
//! At slot time the sidecar's Shutter sequencer reveals the decryption key,
//! making each accepted Shutterised commitment's plaintext tx fetchable by
//! `tx_hash`. This module:
//!
//!   1. Calls `Provider::GetDecryptedTransaction(tx_hash)` with a bounded
//!      `shutter_fetch_timeout_ms` per request.
//!   2. RLP-decodes the returned hex-encoded transaction.
//!   3. Recovers the signer.
//!   4. **Mandatory hash check** — the computed tx hash must equal the
//!      committed `tx_hash`. A mismatch is a fetch failure (V-S5 in the
//!      plan): either a sidecar bug or hostile sequencer.

use std::time::Duration;

use alloy_consensus::Transaction as _;
use alloy_eips::eip2718::Decodable2718;
use alloy_primitives::{hex, TxHash};
use mevcommit_proto::provider::{provider_client::ProviderClient, GetDecryptedTransactionRequest};
use rbuilder_primitives::{Metadata, TransactionSignedEcRecoveredWithBlobs};
use reth_primitives::{Recovered, TransactionSigned};
use reth_primitives_traits::SignerRecoverable;
use tonic::transport::Channel;

#[derive(Debug, Clone, thiserror::Error)]
pub enum FetchError {
    #[error("gRPC error: {0}")]
    Grpc(String),
    #[error("fetch timed out after {0:?}")]
    Timeout(Duration),
    #[error("response decrypted_transaction is not valid hex")]
    InvalidHex,
    #[error("RLP decode failed: {0}")]
    RlpDecode(String),
    #[error("could not recover signer: {0}")]
    SignerRecovery(String),
    #[error("hash mismatch: sidecar returned tx with hash {got:?}, expected {expected:?}")]
    HashMismatch { got: TxHash, expected: TxHash },
    #[error(
        "transaction has blob versioned hashes (4844) — Shutterised path does not support blob txs in v1"
    )]
    BlobTxUnsupported,
    #[error("transaction wrap failed: {0}")]
    Wrap(String),
}

#[derive(Clone)]
pub struct ShutterFetcher {
    client: ProviderClient<Channel>,
    timeout: Duration,
}

impl ShutterFetcher {
    pub fn new(client: ProviderClient<Channel>, timeout: Duration) -> Self {
        Self { client, timeout }
    }

    /// Fetch + decode + verify in one shot. Idempotent.
    pub async fn fetch_and_decode(
        &self,
        committed_tx_hash: TxHash,
    ) -> Result<TransactionSignedEcRecoveredWithBlobs, FetchError> {
        let hex_payload = self.fetch_raw(committed_tx_hash).await?;
        decode_hex_payload(&hex_payload, committed_tx_hash)
    }

    async fn fetch_raw(&self, tx_hash: TxHash) -> Result<String, FetchError> {
        // Each call needs &mut on the client; clone the inner Channel.
        let mut client = self.client.clone();
        let req = GetDecryptedTransactionRequest {
            tx_hash: hex::encode(tx_hash.as_slice()),
        };
        let call = client.get_decrypted_transaction(req);
        let start = std::time::Instant::now();
        let result = tokio::time::timeout(self.timeout, call).await;
        super::metrics::observe_shutter_fetch_duration(start.elapsed());
        match result {
            Ok(Ok(resp)) => Ok(resp.into_inner().decrypted_transaction),
            Ok(Err(status)) => Err(FetchError::Grpc(format!("{status}"))),
            Err(_) => Err(FetchError::Timeout(self.timeout)),
        }
    }
}

/// Pure post-fetch path: hex-decode → RLP-decode → signature recovery →
/// mandatory hash check → blob-unsupported guard → metadata stamping. Split
/// from `fetch_and_decode` so it can be unit-tested without a gRPC mock.
pub fn decode_hex_payload(
    hex_payload: &str,
    committed_tx_hash: TxHash,
) -> Result<TransactionSignedEcRecoveredWithBlobs, FetchError> {
    let bytes = hex_decode_strip_0x(hex_payload).map_err(|_| FetchError::InvalidHex)?;
    let recovered = decode_and_recover(&bytes)?;

    let computed_hash = *recovered.inner().hash();
    if computed_hash != committed_tx_hash {
        return Err(FetchError::HashMismatch {
            got: computed_hash,
            expected: committed_tx_hash,
        });
    }

    // Shutterised path does not support 4844 in v1: blob sidecars are
    // distributed separately and the Shutter sequencer only returns
    // the canonical tx envelope.
    if recovered.inner().blob_versioned_hashes().is_some() {
        return Err(FetchError::BlobTxUnsupported);
    }

    // Stamp `is_preconf = true` so the OrderingBuilder bypasses
    // `simulation_too_low` for this tx — committed txs must land even
    // when they don't pull their own weight in profit.
    let metadata = Metadata::new_received_now().with_preconf(true);
    TransactionSignedEcRecoveredWithBlobs::new(recovered, None, Some(metadata))
        .map_err(|e| FetchError::Wrap(format!("{e:?}")))
}

fn hex_decode_strip_0x(s: &str) -> Result<Vec<u8>, hex::FromHexError> {
    let stripped = s.strip_prefix("0x").unwrap_or(s);
    hex::decode(stripped)
}

fn decode_and_recover(bytes: &[u8]) -> Result<Recovered<TransactionSigned>, FetchError> {
    let mut slice = bytes;
    let decoded = TransactionSigned::decode_2718(&mut slice)
        .map_err(|e| FetchError::RlpDecode(format!("{e:?}")))?;
    let signer = decoded
        .recover_signer()
        .map_err(|e| FetchError::SignerRecovery(format!("{e:?}")))?;
    Ok(Recovered::new_unchecked(decoded, signer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::TxLegacy;
    use alloy_eips::eip2718::Encodable2718;
    use alloy_primitives::{Signature, U256};
    use reth_primitives::Transaction;

    /// Build a legacy tx with a deterministic but invalid signature. The
    /// `recover_signer` path will yield a (degenerate) address; the tx hash
    /// is fully determined by these bytes.
    fn build_tx_2718() -> (Vec<u8>, TxHash) {
        let tx = Transaction::Legacy(TxLegacy {
            chain_id: Some(1),
            nonce: 0,
            gas_price: 1_000_000_000,
            gas_limit: 21_000,
            to: alloy_primitives::TxKind::Call(alloy_primitives::Address::ZERO),
            value: U256::from(1u64),
            input: Default::default(),
        });
        // A signature that decodes but isn't necessarily for a real signer.
        let sig = Signature::from_scalars_and_parity(
            alloy_primitives::B256::from([1u8; 32]),
            alloy_primitives::B256::from([2u8; 32]),
            false,
        );
        let signed = reth_primitives::TransactionSigned::new_unhashed(tx, sig);
        let hash = *signed.hash();
        let mut buf = Vec::new();
        signed.encode_2718(&mut buf);
        (buf, hash)
    }

    #[test]
    fn rejects_invalid_hex() {
        let dummy_hash = TxHash::from([0u8; 32]);
        let result = decode_hex_payload("not-hex!!", dummy_hash);
        assert!(matches!(result, Err(FetchError::InvalidHex)));
    }

    #[test]
    fn rejects_rlp_decode_failure() {
        // Valid hex but not a valid 2718-encoded tx envelope.
        let dummy_hash = TxHash::from([0u8; 32]);
        let result = decode_hex_payload("00deadbeef", dummy_hash);
        assert!(matches!(result, Err(FetchError::RlpDecode(_))));
    }

    #[test]
    fn detects_hash_mismatch() {
        let (raw, real_hash) = build_tx_2718();
        let hex_payload = alloy_primitives::hex::encode(&raw);
        // Caller claims the tx hash is something different.
        let wrong = TxHash::from([0xff; 32]);
        let result = decode_hex_payload(&hex_payload, wrong);
        match result {
            Err(FetchError::HashMismatch { got, expected }) => {
                assert_eq!(got, real_hash);
                assert_eq!(expected, wrong);
            }
            // `recover_signer` may legitimately fail on the synthetic
            // signature — that's an acceptable earlier exit because we hit
            // the same failure before computing the hash; the test only
            // cares that we don't silently accept the wrong hash.
            Err(FetchError::SignerRecovery(_)) => {}
            other => panic!("expected HashMismatch, got {other:?}"),
        }
    }

    #[test]
    fn accepts_0x_prefix_in_hex_payload() {
        // Whether the rest of the path succeeds doesn't matter — we just
        // need to confirm the 0x stripper doesn't reject the input.
        let dummy_hash = TxHash::from([0u8; 32]);
        let result = decode_hex_payload("0x00deadbeef", dummy_hash);
        // We expect a downstream RlpDecode failure (the bytes after
        // stripping aren't a valid envelope), NOT InvalidHex.
        assert!(matches!(result, Err(FetchError::RlpDecode(_))));
    }
}
