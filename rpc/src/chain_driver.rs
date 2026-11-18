//! Drives the trades from the chain engine (ADR-0005 D7): syncs the engine, and acts on the
//! status of every tracked trade. Actions follow the status, not the one-off events, so one that
//! fails (the wallet busy, say) is tried again at the next sync; each is idempotent.

use std::sync::Arc;
use std::time::Duration;

use bdk_wallet::bitcoin::Transaction;
use chain::ChainApiError;
use protocol::chain_watch::{
    ANSWERS_PEER_WARNINGS, Party, SpendClass, TRIGGER_DEPTH, WatchedOutput,
};
use tokio::task;
use tokio::time::{self, MissedTickBehavior};
use tonic::Status;
use tracing::{debug, info, warn};

use crate::chain_engine::{ChainEngine, SpendStatus, TradeChainStatus, TradeOracle};
use crate::durable_trades::DurableTrades;
use crate::protocol::{PeerWarningTxResponse, TradeModelMemoryStore, TradeModelStore as _};
use crate::trade_wallet::TradeWallet;

// The answer to a peer's Warning Tx is computed and logged below, never sent. The constant may
// only become true once the known gaps of INV-0001-21 are closed (a test in `protocol::state`
// pins that), and then this assertion fails the build until `on_warning` sends the answer
// (WP-06), so the switch cannot silently make the daemon do nothing.
const _: () = assert!(
    !ANSWERS_PEER_WARNINGS,
    "the chain driver does not send the answer to a peer's Warning Tx yet (WP-06)"
);

/// The shortest time between two syncs; a zero period would make the tick panic.
pub const MIN_INTERVAL: Duration = Duration::from_millis(10);

/// The failed syncs in a row after which the statuses say they may be out of date.
pub const STALE_AFTER_FAILED_SYNCS: u32 = 3;

pub struct ChainDriver {
    pub(crate) engine: Arc<ChainEngine>,
    pub(crate) trade_models: Arc<TradeModelMemoryStore>,
    pub(crate) trade_wallet: Option<Arc<dyn TradeWallet>>,
    pub(crate) durable: Arc<DurableTrades>,
}

/// Reads the keys of the trades for the engine. It locks a trade model only briefly, under the
/// engine's scan lock, so no code may await a sync while it holds a trade model. The engine
/// never locks a trade model while it holds its registry or its outbox, so a handler may track,
/// enqueue and the like with a trade model locked.
struct ModelOracle<'a>(&'a TradeModelMemoryStore);

impl ModelOracle<'_> {
    /// `ask` of the trade's model; false, with a warning, if its state is unusable, so a spend
    /// it would have recognised shows as unknown and is alerted on, never silently.
    fn ask(&self, trade_id: &str, ask: impl FnOnce(&crate::protocol::TradeModel) -> bool) -> bool {
        let Some(model) = self.0.get_trade_model(trade_id) else {
            return false;
        };
        let Ok(model) = model.lock() else {
            warn!(
                trade_id,
                "The trade state is unusable: its spends cannot be classified."
            );
            return false;
        };
        ask(&model)
    }
}

impl TradeOracle for ModelOracle<'_> {
    fn holds_seller_payout_key(&self, trade_id: &str) -> bool {
        self.ask(
            trade_id,
            crate::protocol::TradeModel::has_sellers_share_for_my_output,
        )
    }

    fn reveals_sellers_share(&self, trade_id: &str, tx: &Transaction) -> bool {
        self.ask(trade_id, |model| model.reveals_sellers_share(tx))
    }
}

impl ChainDriver {
    /// Syncs every `interval` (at least [`MIN_INTERVAL`]) until the runtime shuts down. A failed
    /// sync is retried at the next tick: the watcher keeps what it had.
    pub async fn run(self, interval: Duration) {
        let mut ticker = time::interval(interval.max(MIN_INTERVAL));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut failed_syncs = 0;
        loop {
            ticker.tick().await;
            self.tick(&mut failed_syncs).await;
        }
    }

    /// One sync. From [`STALE_AFTER_FAILED_SYNCS`] failed ones in a row on, the statuses carry
    /// the engine's stale alert until a sync succeeds.
    pub(crate) async fn tick(&self, failed_syncs: &mut u32) {
        // The stored trades are watched from the first tick after the wallet opens, also with
        // no `Musig` call (RP-03).
        if let Some(trade_wallet) = &self.trade_wallet {
            if let Err(e) = self.durable.open(&self.trade_models, &**trade_wallet).await {
                debug!(error = %e, "The trade store is not open yet.");
            }
        }
        match self.sync_once().await {
            Ok(()) => *failed_syncs = 0,
            Err(e) => {
                *failed_syncs = failed_syncs.saturating_add(1);
                warn!(error = %e, failed_syncs, "Chain sync failed; retrying at the next tick.");
                if *failed_syncs >= STALE_AFTER_FAILED_SYNCS {
                    self.engine.mark_stale();
                }
            }
        }
    }

    pub async fn sync_once(&self) -> Result<(), ChainApiError> {
        let events = self.engine.sync(&ModelOracle(&self.trade_models)).await?;
        for event in &events {
            info!(
                trade_id = event.trade_id,
                class = ?event.spend.class,
                txid = %event.spend.txid,
                confirmations = event.spend.confirmations,
                "Trade output spent."
            );
            // Reported once per tx and block: nothing is sent yet that a retry would need.
            if let SpendClass::Warning(poster) = event.spend.class {
                self.on_warning(&event.trade_id, poster, event.spend.confirmations);
            }
        }
        for trade_id in self.engine.tracked_ids() {
            let status = self.engine.subscribe(&trade_id).borrow().clone();
            if let Some(status) = status {
                self.act(&trade_id, &status).await;
            }
        }
        Ok(())
    }

    async fn act(&self, trade_id: &str, status: &TradeChainStatus) {
        if let Some(swap) = swap_to_close_on(status) {
            self.close_on_swap(trade_id, &swap.tx).await;
        }
    }

    /// The buyer's side of a Swap Tx on chain (ADR-0001 D3 (c)): the adaptor signature reveals the
    /// seller's key share for the buyer's payout, so the buyer closes `Forced` with the full key
    /// of its payout imported into the wallet.
    async fn close_on_swap(&self, trade_id: &str, swap_tx: &Transaction) {
        let (Some(trade_wallet), Some(model)) = (
            &self.trade_wallet,
            self.trade_models.get_trade_model(trade_id),
        ) else {
            return;
        };
        // Checked before waiting for the wallet, which a sync may hold for long, so a closed
        // trade or a seller's own sweep costs nothing at every sync.
        match model.lock() {
            Ok(model) if model.am_buyer() && !model.is_closed() => {}
            Ok(_) => return,
            Err(_) => {
                warn!(trade_id, "Swap Tx seen, but the trade state is unusable.");
                return;
            }
        }
        let mut wallet = match trade_wallet.lock().await {
            Ok(wallet) => wallet,
            Err(e) => {
                warn!(trade_id, error = %e, "Swap Tx seen, but the wallet is unavailable.");
                return;
            }
        };
        let Ok(mut model) = model.lock() else {
            warn!(trade_id, "Swap Tx seen, but the trade state is unusable.");
            return;
        };
        // Read-only, and true for the Swap Tx whether or not its share was taken already.
        if model.is_closed() || !model.reveals_sellers_share(swap_tx) {
            return;
        }
        // The key import writes the wallet's database, which blocks (Q-18), as publishing does.
        let closed = task::block_in_place(|| model.close_on_swap_tx(swap_tx, &mut *wallet))
            .map_err(Status::from);
        match self.durable.finish(&mut model, closed) {
            Ok(()) => info!(trade_id, "Swap Tx seen: trade closed, payout key imported."),
            Err(e) => warn!(trade_id, error = %e, "Swap Tx seen, but the close failed; retrying."),
        }
    }

    /// A confirmed Warning Tx. The peer's is answered by the Redirect or Penalty Tx, but only once
    /// the known gaps of INV-0001-21 are closed (WP-06): until then the answer is computed and
    /// reported, never sent.
    fn on_warning(&self, trade_id: &str, poster: Party, confirmations: u32) {
        let Some(model) = self.trade_models.get_trade_model(trade_id) else {
            return;
        };
        let Ok(model) = model.lock() else {
            warn!(
                trade_id,
                "A Warning Tx is on chain, but the trade state is unusable."
            );
            return;
        };
        let me = if model.am_buyer() {
            Party::Buyer
        } else {
            Party::Seller
        };
        if poster == me {
            return;
        }
        let answer = match model.prepared_response_to_peers_warning_tx() {
            Ok(PeerWarningTxResponse::Penalty(tx)) => format!("Penalty Tx {}", tx.compute_txid()),
            Ok(PeerWarningTxResponse::Redirect(tx)) => {
                format!("Redirect Tx {}", tx.compute_txid())
            }
            Err(e) => format!("none ({e})"),
        };
        warn!(
            trade_id,
            confirmations, answer, "The peer's Warning Tx is on chain; the answer is NOT sent."
        );
    }
}

/// The spend of SP for an open buyer's trade to close on: the Swap Tx, once it has
/// [`TRIGGER_DEPTH`] confirmations. A Swap Tx whose share the buyer already took, in a close
/// that then failed, is classified as the seller's sweep (ADR-0005 D2: the buyer holds `p_s`), so
/// that class is a candidate as well; `close_on_swap` acts only on a tx that reveals the share.
fn swap_to_close_on(status: &TradeChainStatus) -> Option<&SpendStatus> {
    status.spends.iter().find(|spend| {
        spend.confirmations >= TRIGGER_DEPTH
            && (spend.class == SpendClass::Swap
                || (spend.class == SpendClass::PayoutSweep(Party::Seller)
                    && spend.watched == WatchedOutput::SellerPayout))
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::bitcoin::transaction::Version;
    use bdk_wallet::bitcoin::{Transaction, Txid};

    use super::*;
    use crate::chain_engine::TxChainStatus;

    fn spend(watched: WatchedOutput, class: SpendClass, confirmations: u32) -> SpendStatus {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        SpendStatus {
            watched,
            class,
            txid: tx.compute_txid(),
            tx: Arc::new(tx),
            confirmations,
        }
    }

    fn status(spends: Vec<SpendStatus>) -> TradeChainStatus {
        TradeChainStatus {
            revision: 0,
            tip_height: 0,
            deposit: TxChainStatus {
                txid: Txid::all_zeros(),
                confirmations: 0,
                block_height: None,
            },
            spends,
            alerts: vec![],
        }
    }

    #[test]
    fn a_swap_is_closed_on_again_after_its_share_was_taken() {
        use WatchedOutput::{BuyerPayout, SellerPayout};
        let candidate = |s| swap_to_close_on(&status(vec![s])).is_some();
        assert!(candidate(spend(SellerPayout, SpendClass::Swap, 1)));
        // A close that failed after extracting the share: the same tx is now the seller's
        // sweep, and the retry must still find it.
        assert!(candidate(spend(
            SellerPayout,
            SpendClass::PayoutSweep(Party::Seller),
            1
        )));
        assert!(
            !candidate(spend(SellerPayout, SpendClass::Swap, 0)),
            "in no block yet"
        );
        assert!(!candidate(spend(SellerPayout, SpendClass::UnknownSpend, 3)));
        assert!(!candidate(spend(
            BuyerPayout,
            SpendClass::PayoutSweep(Party::Buyer),
            3
        )));
        assert!(!candidate(spend(
            BuyerPayout,
            SpendClass::Warning(Party::Seller),
            3
        )));
    }
}
