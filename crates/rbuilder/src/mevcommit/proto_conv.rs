//! Conversion from proto `Bid` to an internal, type-safe `IncomingBid`.
//!
//! Phase 2 scope: cover the Shutterised path (the test target). Plaintext
//! bids — those that carry RLP txs in `raw_transactions` — are deferred to a
//! later phase and rejected here as `Malformed::PlaintextNotSupported`.

use alloy_primitives::{hex, Address, Bytes, TxHash, U256};
use mevcommit_proto::provider::{
    bid_option::Opt as ProtoBidOpt, Bid as ProtoBid, PositionConstraint, ShutterisedBidOption,
};

/// Reasons a proto `Bid` is structurally invalid and should be REJECTed
/// before the evaluator even sees it.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Malformed {
    #[error("tx_hashes must have exactly 1 entry for Shutterised bids, got {0}")]
    ShutterisedTxHashCount(usize),
    #[error("tx_hash {0:?} is not a valid 32-byte hex string")]
    InvalidTxHash(String),
    #[error("bidder_address {0:?} is not a valid 20-byte hex string")]
    InvalidBidderAddress(String),
    #[error("bid_amount {0:?} is not a valid decimal integer")]
    InvalidBidAmount(String),
    #[error("block_number must be positive, got {0}")]
    InvalidBlockNumber(i64),
    #[error(
        "missing ShutterisedBidOption; plaintext (raw_transactions) bids are not yet supported"
    )]
    PlaintextNotSupported,
    #[error("ShutterisedBidOption has empty {0}")]
    EmptyShutterField(&'static str),
}

/// Internal representation of one accepted-from-the-wire bid, after structural
/// validation and field-shape parsing. The evaluator operates on this type.
#[derive(Debug, Clone)]
pub struct IncomingBid {
    pub bid_digest: Bytes,
    pub committed_tx_hash: TxHash,
    pub bid_amount: U256,
    pub block_number: u64,
    pub bidder_address: Address,
    pub decay_start_timestamp: i64,
    pub decay_end_timestamp: i64,
    pub reverting_tx_hashes: Vec<TxHash>,
    pub shutter: ShutterPayload,
    pub position_constraint: Option<PositionConstraint>,
}

#[derive(Debug, Clone)]
pub struct ShutterPayload {
    pub eon_id: i64,
    pub identity_prefix: Bytes,
    pub encrypted_tx: Bytes,
}

/// Structural conversion. Pure function; no I/O.
pub fn parse_incoming_bid(bid: &ProtoBid) -> Result<IncomingBid, Malformed> {
    // Phase 2 target is Shutterised bids only.
    let (shutter, position_constraint) = split_bid_options(&bid.bid_options)?;
    let shutter = shutter.ok_or(Malformed::PlaintextNotSupported)?;

    if bid.tx_hashes.len() != 1 {
        return Err(Malformed::ShutterisedTxHashCount(bid.tx_hashes.len()));
    }
    let committed_tx_hash = parse_tx_hash(&bid.tx_hashes[0])?;
    let bidder_address = parse_address(&bid.bidder_address)?;
    let bid_amount = parse_decimal_u256(&bid.bid_amount)?;
    if bid.block_number <= 0 {
        return Err(Malformed::InvalidBlockNumber(bid.block_number));
    }
    let block_number = bid.block_number as u64;

    let mut reverting_tx_hashes = Vec::with_capacity(bid.reverting_tx_hashes.len());
    for h in &bid.reverting_tx_hashes {
        reverting_tx_hashes.push(parse_tx_hash(h)?);
    }

    let shutter = parse_shutter(shutter)?;

    Ok(IncomingBid {
        bid_digest: Bytes::from(bid.bid_digest.clone()),
        committed_tx_hash,
        bid_amount,
        block_number,
        bidder_address,
        decay_start_timestamp: bid.decay_start_timestamp,
        decay_end_timestamp: bid.decay_end_timestamp,
        reverting_tx_hashes,
        shutter,
        position_constraint,
    })
}

/// Walk `bid_options.options[]` once, extracting at most one Shutterised
/// option and at most one position constraint. Extra options of either kind
/// silently lose to the first occurrence — the mev-commit node is the
/// authority on what BidOptions are well-formed.
fn split_bid_options(
    bid_options: &Option<mevcommit_proto::provider::BidOptions>,
) -> Result<(Option<ShutterisedBidOption>, Option<PositionConstraint>), Malformed> {
    let Some(opts) = bid_options else {
        return Ok((None, None));
    };
    let mut shutter: Option<ShutterisedBidOption> = None;
    let mut pos: Option<PositionConstraint> = None;
    for o in &opts.options {
        match &o.opt {
            Some(ProtoBidOpt::ShutterisedBidOption(s)) if shutter.is_none() => {
                shutter = Some(s.clone());
            }
            Some(ProtoBidOpt::PositionConstraint(p)) if pos.is_none() => {
                pos = Some(p.clone());
            }
            _ => {}
        }
    }
    Ok((shutter, pos))
}

fn parse_shutter(s: ShutterisedBidOption) -> Result<ShutterPayload, Malformed> {
    if s.identity_prefix.is_empty() {
        return Err(Malformed::EmptyShutterField("identity_prefix"));
    }
    if s.encrypted_tx.is_empty() {
        return Err(Malformed::EmptyShutterField("encrypted_tx"));
    }
    Ok(ShutterPayload {
        eon_id: s.eon_id,
        identity_prefix: hex_to_bytes(&s.identity_prefix)
            .ok_or(Malformed::EmptyShutterField("identity_prefix"))?,
        encrypted_tx: hex_to_bytes(&s.encrypted_tx)
            .ok_or(Malformed::EmptyShutterField("encrypted_tx"))?,
    })
}

fn parse_tx_hash(s: &str) -> Result<TxHash, Malformed> {
    let stripped = s.strip_prefix("0x").unwrap_or(s);
    let raw = hex::decode(stripped).map_err(|_| Malformed::InvalidTxHash(s.to_string()))?;
    if raw.len() != 32 {
        return Err(Malformed::InvalidTxHash(s.to_string()));
    }
    Ok(TxHash::from_slice(&raw))
}

fn parse_address(s: &str) -> Result<Address, Malformed> {
    let stripped = s.strip_prefix("0x").unwrap_or(s);
    let raw = hex::decode(stripped).map_err(|_| Malformed::InvalidBidderAddress(s.to_string()))?;
    if raw.len() != 20 {
        return Err(Malformed::InvalidBidderAddress(s.to_string()));
    }
    Ok(Address::from_slice(&raw))
}

fn parse_decimal_u256(s: &str) -> Result<U256, Malformed> {
    U256::from_str_radix(s, 10).map_err(|_| Malformed::InvalidBidAmount(s.to_string()))
}

fn hex_to_bytes(s: &str) -> Option<Bytes> {
    let stripped = s.strip_prefix("0x").unwrap_or(s);
    hex::decode(stripped).ok().map(Bytes::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mevcommit_proto::provider::{BidOption, BidOptions, ShutterisedBidOption};

    fn well_formed_shutterised_bid() -> ProtoBid {
        ProtoBid {
            tx_hashes: vec![
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            ],
            bid_amount: "1000000000000000000".into(),
            block_number: 12_345_678,
            bid_digest: vec![0x42; 32],
            decay_start_timestamp: 1,
            decay_end_timestamp: 2,
            reverting_tx_hashes: vec![],
            raw_transactions: vec![],
            slash_amount: "0".into(),
            bid_options: Some(BidOptions {
                options: vec![BidOption {
                    opt: Some(ProtoBidOpt::ShutterisedBidOption(ShutterisedBidOption {
                        identity_prefix:
                            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
                                .into(),
                        eon_id: 7,
                        encrypted_tx: "ff".into(),
                    })),
                }],
            }),
            bidder_address: "1111111111111111111111111111111111111111".into(),
        }
    }

    #[test]
    fn parses_well_formed_shutterised_bid() {
        let parsed = parse_incoming_bid(&well_formed_shutterised_bid()).expect("should parse");
        assert_eq!(parsed.block_number, 12_345_678);
        assert_eq!(parsed.shutter.eon_id, 7);
        assert_eq!(parsed.bid_digest.len(), 32);
    }

    #[test]
    fn rejects_zero_tx_hashes() {
        let mut bid = well_formed_shutterised_bid();
        bid.tx_hashes.clear();
        assert!(matches!(
            parse_incoming_bid(&bid),
            Err(Malformed::ShutterisedTxHashCount(0))
        ));
    }

    #[test]
    fn rejects_multiple_tx_hashes() {
        let mut bid = well_formed_shutterised_bid();
        bid.tx_hashes.push(bid.tx_hashes[0].clone());
        assert!(matches!(
            parse_incoming_bid(&bid),
            Err(Malformed::ShutterisedTxHashCount(2))
        ));
    }

    #[test]
    fn rejects_plaintext_only_bid() {
        let mut bid = well_formed_shutterised_bid();
        bid.bid_options = None;
        assert!(matches!(
            parse_incoming_bid(&bid),
            Err(Malformed::PlaintextNotSupported)
        ));
    }

    #[test]
    fn rejects_invalid_tx_hash_hex() {
        let mut bid = well_formed_shutterised_bid();
        bid.tx_hashes = vec!["not-hex".into()];
        assert!(matches!(
            parse_incoming_bid(&bid),
            Err(Malformed::InvalidTxHash(_))
        ));
    }

    #[test]
    fn rejects_invalid_bidder_address() {
        let mut bid = well_formed_shutterised_bid();
        bid.bidder_address = "deadbeef".into();
        assert!(matches!(
            parse_incoming_bid(&bid),
            Err(Malformed::InvalidBidderAddress(_))
        ));
    }

    #[test]
    fn rejects_nonpositive_block_number() {
        let mut bid = well_formed_shutterised_bid();
        bid.block_number = 0;
        assert!(matches!(
            parse_incoming_bid(&bid),
            Err(Malformed::InvalidBlockNumber(0))
        ));
    }

    #[test]
    fn rejects_invalid_bid_amount() {
        let mut bid = well_formed_shutterised_bid();
        bid.bid_amount = "abc".into();
        assert!(matches!(
            parse_incoming_bid(&bid),
            Err(Malformed::InvalidBidAmount(_))
        ));
    }
}
