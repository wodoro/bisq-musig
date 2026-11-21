//! The Bitcoin Core RPC backend of the trade watcher and broadcaster (ADR-0005 D3 (d), D6): for
//! regtest and for users with their own node. Its mempool answers only shape broadcast outcomes,
//! never trade state.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::error::Error as JsonRpcError;
use bdk_bitcoind_rpc::bitcoincore_rpc::{Client, Error as CoreError, RpcApi};
use bdk_wallet::bitcoin::{Amount, FeeRate, Network, ScriptBuf, Transaction, Wtxid, consensus};
use bdk_wallet::serde_json::Value;
use chain::ChainApiError;
use chain::observe::{
    BlockRef, BoxFuture, BroadcastOutcome, Broadcaster, ChainSource, HeaderRef, Submission,
};
use tokio::task;
use tracing::debug;

use crate::fee_estimate::FeeSource;

/// Bitcoin Core's `RPC_INVALID_PARAMETER`, answered for a height above the tip.
const RPC_INVALID_PARAMETER: i32 = -8;
/// Bitcoin Core's `RPC_METHOD_NOT_FOUND`, answered by a node without `submitpackage`.
const RPC_METHOD_NOT_FOUND: i32 = -32601;
const RPC_VERIFY_ERROR: i32 = -25;
const RPC_VERIFY_REJECTED: i32 = -26;
const RPC_VERIFY_ALREADY_IN_UTXO_SET: i32 = -27;

/// What `getblockchaininfo` tells of the node's chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeChain {
    pub network: Network,
    /// Whether the node deletes old blocks (`-prune`), which it then cannot serve.
    pub pruned: bool,
}

/// Reads the chain from, and submits txs to, a Bitcoin Core node. The blocking RPC calls run on
/// the blocking thread pool, so they never hold up the async runtime.
pub struct CoreRpcChain {
    client: Arc<Client>,
    /// Cleared once the node answers that it has no `submitpackage` (before Bitcoin Core 26).
    has_submit_package: AtomicBool,
}

impl CoreRpcChain {
    pub const fn new(client: Arc<Client>) -> Self {
        Self {
            client,
            has_submit_package: AtomicBool::new(true),
        }
    }

    /// The node's network and whether it prunes blocks, to check before the chain engine
    /// watches trades on it.
    pub async fn node_chain(&self) -> Result<NodeChain, ChainApiError> {
        let info = self
            .blocking(RpcApi::get_blockchain_info)
            .await
            .map_err(backend_error)?;
        Ok(NodeChain {
            network: info.chain,
            pruned: info.pruned,
        })
    }

    /// Runs `call` on the blocking pool. The engine's call timeout drops this future but cannot
    /// stop the RPC, which ends at the client's own socket timeout (15 s, the `jsonrpc` default
    /// that musigd keeps), shorter than the engine's.
    async fn blocking<T, F>(&self, call: F) -> Result<T, CoreError>
    where
        T: Send + 'static,
        F: FnOnce(&Client) -> Result<T, CoreError> + Send + 'static,
    {
        let client = Arc::clone(&self.client);
        task::spawn_blocking(move || call(&client))
            .await
            .map_err(|e| CoreError::ReturnedError(format!("RPC task failed: {e}")))?
    }

    async fn send_raw(&self, tx: &Transaction) -> BroadcastOutcome {
        let tx = tx.clone();
        match self.blocking(move |c| c.send_raw_transaction(&tx)).await {
            Ok(_) => BroadcastOutcome::Accepted,
            Err(e) => outcome_of_error(&e),
        }
    }

    async fn submit_package(&self, parent: &Transaction, child: &Transaction) -> BroadcastOutcome {
        let txs = Value::Array(
            [parent, child]
                .iter()
                .map(|tx| Value::String(consensus::encode::serialize_hex(*tx)))
                .collect(),
        );
        match self
            .blocking(move |c| c.call::<Value>("submitpackage", &[txs]))
            .await
        {
            Ok(result) => {
                outcome_of_package_result(&result, [parent, child].map(Transaction::compute_wtxid))
            }
            Err(e) if rpc_error(&e).is_some_and(|(code, _)| code == RPC_METHOD_NOT_FOUND) => {
                self.has_submit_package.store(false, Ordering::Release);
                BroadcastOutcome::PackagesUnsupported
            }
            Err(e) => outcome_of_error(&e),
        }
    }
}

fn backend_error(error: CoreError) -> ChainApiError {
    ChainApiError::backend(error)
}

const fn rpc_error(error: &CoreError) -> Option<(i32, &str)> {
    match error {
        CoreError::JsonRpc(JsonRpcError::Rpc(rpc)) => Some((rpc.code, rpc.message.as_str())),
        _ => None,
    }
}

/// Maps a node's refusal to an outcome. A transport error leaves the outcome unknown, as the
/// node may have received the tx.
fn outcome_of_error(error: &CoreError) -> BroadcastOutcome {
    match rpc_error(error) {
        Some((code, message)) => outcome_of_reject(code, message),
        None => BroadcastOutcome::Unknown(error.to_string()),
    }
}

/// The reject reasons that no change of mempool, policy or tip can cure: consensus failures of
/// the tx itself. Only these are [`BroadcastOutcome::Invalid`], the one outcome that ends a
/// resubmission by itself (ADR-0005 D6); any other reason is a hint for a retry.
const INVALID_REASONS: [&str; 11] = [
    "mandatory-script-verify-flag-failed",
    "bad-txns-vin-empty",
    "bad-txns-vout-empty",
    "bad-txns-oversize",
    "bad-txns-vout-negative",
    "bad-txns-vout-toolarge",
    "bad-txns-txouttotal-toolarge",
    "bad-txns-inputs-duplicate",
    "bad-txns-prevout-null",
    "bad-txns-in-belowout",
    "bad-txns-inputvalues-outofrange",
];

/// Maps a reject code and reason of `sendrawtransaction` or a per-tx error of `submitpackage`.
fn outcome_of_reject(code: i32, message: &str) -> BroadcastOutcome {
    let has = |reason: &str| message.contains(reason);
    if code == RPC_VERIFY_ALREADY_IN_UTXO_SET {
        BroadcastOutcome::AlreadyConfirmed
    } else if has("txn-already-in-mempool") || has("txn-already-known") {
        BroadcastOutcome::AlreadyInMempool
    } else if has("non-BIP68-final") || has("non-final") || has("nonfinal") || has("premature") {
        BroadcastOutcome::NotYetValid { retry_at_tip: None }
    } else if has("txn-mempool-conflict") || has("rejecting replacement") || has("conflict") {
        // Before the fee reasons: a replacement that pays too little is a conflict, not a fee
        // a child could fix.
        BroadcastOutcome::Conflict
    } else if has("min relay fee not met")
        || has("mempool min fee not met")
        || has("insufficient fee")
        || has("min-fee-not-met")
    {
        BroadcastOutcome::FeeTooLow
    } else if has("missing-inputs") || has("missingorspent") || has("Missing inputs") {
        BroadcastOutcome::MissingInputs
    } else if matches!(code, RPC_VERIFY_ERROR | RPC_VERIFY_REJECTED)
        && INVALID_REASONS.iter().any(|reason| has(reason))
    {
        BroadcastOutcome::Invalid(format!("{code}: {message}"))
    } else {
        // Policy (mempool full, chain or package limits, TRUC rules, dust, nonstandard inputs)
        // and anything unknown: worth submitting again.
        BroadcastOutcome::Unknown(format!("{code}: {message}"))
    }
}

/// Maps a `submitpackage` result. The per-tx errors are read in package order, parent first,
/// as `tx-results` is keyed by wtxid, whose order says nothing: a parent the node refuses fails
/// its child for missing inputs, and the parent's reason is the one a retry can act on.
fn outcome_of_package_result(result: &Value, package: [Wtxid; 2]) -> BroadcastOutcome {
    if result.get("package_msg").and_then(Value::as_str) == Some("success") {
        return BroadcastOutcome::Accepted;
    }
    let mut tx_results = vec![];
    if let Some(results) = result.get("tx-results").and_then(Value::as_object) {
        let package = package.map(|wtxid| wtxid.to_string());
        tx_results.extend(package.iter().filter_map(|wtxid| results.get(wtxid)));
        tx_results.extend(
            results
                .iter()
                .filter(|(wtxid, _)| !package.contains(wtxid))
                .map(|(_, r)| r),
        );
    }
    let tx_errors = tx_results
        .into_iter()
        .filter_map(|r| r.get("error").and_then(Value::as_str));
    for error in tx_errors {
        let outcome = outcome_of_reject(RPC_VERIFY_REJECTED, error);
        if outcome != BroadcastOutcome::AlreadyInMempool {
            return outcome;
        }
    }
    match result.get("package_msg").and_then(Value::as_str) {
        // Every tx was already in the mempool.
        Some(_) if result.get("tx-results").is_some() => BroadcastOutcome::AlreadyInMempool,
        Some(message) => outcome_of_reject(RPC_VERIFY_REJECTED, message),
        None => BroadcastOutcome::Unknown(format!("unexpected submitpackage result: {result}")),
    }
}

impl ChainSource for CoreRpcChain {
    fn tip(&self) -> BoxFuture<'_, Result<BlockRef, ChainApiError>> {
        Box::pin(async move {
            let info = self
                .blocking(RpcApi::get_blockchain_info)
                .await
                .map_err(backend_error)?;
            let height = u32::try_from(info.blocks).map_err(ChainApiError::backend)?;
            Ok(BlockRef {
                height,
                hash: info.best_block_hash,
            })
        })
    }

    fn header(&self, height: u32) -> BoxFuture<'_, Result<Option<HeaderRef>, ChainApiError>> {
        Box::pin(async move {
            let result = self
                .blocking(move |c| {
                    let hash = c.get_block_hash(u64::from(height))?;
                    Ok((hash, c.get_block_header(&hash)?))
                })
                .await;
            match result {
                Ok((hash, header)) => Ok(Some(HeaderRef {
                    block: BlockRef { height, hash },
                    prev_hash: header.prev_blockhash,
                })),
                Err(e) if rpc_error(&e).is_some_and(|(code, _)| code == RPC_INVALID_PARAMETER) => {
                    Ok(None)
                }
                Err(e) => Err(backend_error(e)),
            }
        })
    }

    fn block_txs<'a>(
        &'a self,
        block: BlockRef,
        scripts: &'a [ScriptBuf],
    ) -> BoxFuture<'a, Result<Vec<Transaction>, ChainApiError>> {
        Box::pin(async move {
            if scripts.is_empty() {
                return Ok(vec![]);
            }
            let block = self
                .blocking(move |c| c.get_block(&block.hash))
                .await
                .map_err(backend_error)?;
            Ok(block.txdata)
        })
    }
}

impl Broadcaster for CoreRpcChain {
    fn submit<'a>(&'a self, submission: &'a Submission) -> BoxFuture<'a, BroadcastOutcome> {
        Box::pin(async move {
            let outcome = match submission {
                Submission::Package { parent, child } if self.supports_packages() => {
                    self.submit_package(parent, child).await
                }
                Submission::Package { .. } => BroadcastOutcome::PackagesUnsupported,
                Submission::Single(tx) => self.send_raw(tx).await,
                _ => BroadcastOutcome::Invalid("unsupported submission".to_owned()),
            };
            debug!(txid = %submission.main_tx().compute_txid(), ?outcome, "Submitted to Bitcoin Core.");
            outcome
        })
    }

    fn supports_packages(&self) -> bool {
        self.has_submit_package.load(Ordering::Acquire)
    }

    fn relay_floor(&self) -> BoxFuture<'_, Option<FeeRate>> {
        Box::pin(async move {
            let info = self.blocking(RpcApi::get_mempool_info).await.ok()?;
            Some(rate_of_per_kvb(
                info.mempool_min_fee.max(info.min_relay_tx_fee),
            ))
        })
    }
}

/// The node's own estimate (`estimatesmartfee`, conservative by default), `None` while it has
/// too little data, as on a fresh chain, or when the call fails.
impl FeeSource for CoreRpcChain {
    fn fetch(&self, target_blocks: u16) -> BoxFuture<'_, Option<FeeRate>> {
        Box::pin(async move {
            let estimate = self
                .blocking(move |c| c.estimate_smart_fee(target_blocks, None))
                .await
                .map_err(|e| debug!(error = %e, "The node gave no fee estimate."))
                .ok()?;
            estimate.fee_rate.map(rate_of_per_kvb)
        })
    }
}

/// A rate the node gives as an amount per kvB, rounded up: a kvB is 4000 weight units.
pub(crate) fn rate_of_per_kvb(per_kvb: Amount) -> FeeRate {
    FeeRate::from_sat_per_kwu(per_kvb.to_sat().div_ceil(4))
}

#[cfg(test)]
mod tests {
    use bdk_wallet::serde_json;

    use super::*;

    #[test]
    fn a_rate_per_kvb_is_rounded_up_to_whole_sat_per_kwu() {
        for (sat_per_kvb, sat_per_kwu) in
            [(0, 0), (1, 1), (1_000, 250), (1_001, 251), (4_003, 1_001)]
        {
            assert_eq!(
                rate_of_per_kvb(Amount::from_sat(sat_per_kvb)),
                FeeRate::from_sat_per_kwu(sat_per_kwu)
            );
        }
    }

    #[test]
    fn node_rejections_map_to_outcomes() {
        use BroadcastOutcome as O;
        let cases = [
            (
                -27,
                "Transaction outputs already in utxo set",
                O::AlreadyConfirmed,
            ),
            (-26, "txn-already-in-mempool", O::AlreadyInMempool),
            (
                -26,
                "non-BIP68-final",
                O::NotYetValid { retry_at_tip: None },
            ),
            (-26, "non-final", O::NotYetValid { retry_at_tip: None }),
            (-26, "min relay fee not met, 100 < 200", O::FeeTooLow),
            (-26, "mempool min fee not met, 100 < 300", O::FeeTooLow),
            (-26, "txn-mempool-conflict", O::Conflict),
            (
                -26,
                "insufficient fee, rejecting replacement ab; new feerate 1 <= old feerate 2",
                O::Conflict,
            ),
            (-25, "bad-txns-inputs-missingorspent", O::MissingInputs),
            (-25, "Missing inputs", O::MissingInputs),
            (
                -26,
                "mandatory-script-verify-flag-failed",
                O::Invalid("-26: mandatory-script-verify-flag-failed".to_owned()),
            ),
            (
                -26,
                "bad-txns-in-belowout, value in (1) < value out (2)",
                O::Invalid("-26: bad-txns-in-belowout, value in (1) < value out (2)".to_owned()),
            ),
            (
                -26,
                "bad-txns-nonfinal",
                O::NotYetValid { retry_at_tip: None },
            ),
            (
                -26,
                "bad-txns-premature-spend-of-coinbase",
                O::NotYetValid { retry_at_tip: None },
            ),
            (
                -28,
                "Loading block index...",
                O::Unknown("-28: Loading block index...".to_owned()),
            ),
        ];
        // Policy refusals pass with time or a lower mempool load, so they never end the
        // resubmission of a presigned tx; neither does a reason not seen before.
        for reason in [
            "mempool full",
            "too-long-mempool-chain, too many unconfirmed ancestors",
            "TRUC-violation, tx would have too many ancestors",
            "package-not-child-with-unconfirmed-parents",
            "bad-txns-nonstandard-inputs",
            "dust",
            "too many potential replacements",
            "",
        ] {
            assert_eq!(
                outcome_of_reject(-26, reason),
                O::Unknown(format!("-26: {reason}")),
                "{reason}"
            );
        }
        for (code, message, expected) in cases {
            assert_eq!(
                outcome_of_reject(code, message),
                expected,
                "{code} {message}"
            );
        }
    }

    #[test]
    fn a_package_is_accepted_only_if_the_node_took_it() {
        use bdk_wallet::bitcoin::hashes::Hash as _;
        // The child's wtxid sorts before the parent's, as a JSON map would order them.
        let (parent, child) = (
            Wtxid::from_byte_array([0xee; 32]),
            Wtxid::from_byte_array([0x11; 32]),
        );
        let outcome = |result: Value| outcome_of_package_result(&result, [parent, child]);
        let ok = serde_json::json!({"package_msg": "success", "tx-results": {}});
        assert_eq!(outcome(ok), BroadcastOutcome::Accepted);
        let child_refused = serde_json::json!({
            "package_msg": "transaction failed",
            "tx-results": {
                parent.to_string(): {"txid": "aa"},
                child.to_string(): {"txid": "bb", "error": "min relay fee not met"},
            },
        });
        assert_eq!(outcome(child_refused), BroadcastOutcome::FeeTooLow);
        // As Bitcoin Core answers for a version 2 parent below the static floor.
        let parent_refused = serde_json::json!({
            "package_msg": "transaction failed",
            "tx-results": {
                child.to_string(): {"txid": "bb", "error": "bad-txns-inputs-missingorspent"},
                parent.to_string(): {"txid": "aa", "error": "min relay fee not met, 20 < 141"},
            },
        });
        assert_eq!(
            outcome(parent_refused),
            BroadcastOutcome::FeeTooLow,
            "the parent's reason, not its child's"
        );
        assert!(matches!(
            outcome(serde_json::json!({})),
            BroadcastOutcome::Unknown(_)
        ));
    }
}
