//! What the `Musig` trade service needs from the daemon's wallet.

use std::time::{Duration, Instant};

use bdk_wallet::bitcoin::{Network, Transaction, Txid};
use futures_util::stream::BoxStream;
use tokio::runtime::Handle;
use tokio::sync::MappedMutexGuard;
use tokio::time::timeout_at;
use tracing::warn;
use wallet::protocol_wallet_api::ProtocolWalletApi;
use zeroize::Zeroizing;

use crate::bmp_wallet_service::status_from;
use crate::error::{self, Reason};
use crate::wallet::TxConfidence;

/// Exclusive access to the open wallet, released on drop.
pub type TradeWalletGuard<'a> = MappedMutexGuard<'a, dyn ProtocolWalletApi + Send>;

/// The daemon wallet as the trade protocol uses it: the same wallet the user funds and spends
/// from, so trades and wallet payments never see different coins.
///
/// Lock order: the wallet (via [`Self::lock`]) before any trade model.
#[expect(
    clippy::double_must_use,
    reason = "tonic::async_trait marks generated futures as must-use"
)]
#[tonic::async_trait]
pub trait TradeWallet: Send + Sync {
    /// Waits for exclusive access to the open wallet. Fails with
    /// [`WalletNotOpen`](crate::bmp_wallet_service::WalletNotOpen) while the wallet is not open:
    /// before it is opened, and after a password change of unknown outcome closed it, until it
    /// is opened again. The chain driver's reactions then retry at a later tick, as for a busy
    /// wallet, and a trade call fails, not applied and retryable.
    ///
    /// The wait has no bound here: a sync holds the same lock, and the wallet's database writes
    /// block the worker thread they run on (Q-18). A broadcast does not hold it (RW-13).
    /// A client's call waits through [`lock_by`], which bounds the wait. A sync of the chain
    /// driver waits at most `DRIVER_WALLET_WAIT`, once, after it sent every tx that needs no
    /// wallet. The trade store loads without it.
    async fn lock(&self) -> anyhow::Result<TradeWalletGuard<'_>>;

    fn network(&self) -> Network;

    /// Height of the best block as of the last chain sync, or `None` until the wallet has synced
    /// with the chain (so always `None` for a wallet that has no chain to sync with).
    fn tip_height(&self) -> Option<u32>;

    /// Broadcasts `tx`, then records it in the wallet as unconfirmed. The wallet's own inputs of
    /// `tx` must be locked, as a trade's funding coins are. Takes the wallet lock itself to
    /// record, not to broadcast, so the caller must not hold [`Self::lock`]. Needs a
    /// multi-threaded tokio runtime, as the broadcast blocks.
    ///
    /// The order is the reverse of a payment's: the peer supplies half the signatures, so the
    /// node may refuse the tx, and the locked inputs keep any other spend off its coins until
    /// then. The record is a display aid only: with a chain engine, the outbox entry written
    /// before this call is what gets the tx mined (ADR-0005 D8).
    ///
    /// A tx the node rejects is not recorded
    /// ([`BroadcastRejected`](crate::bmp_wallet_service::BroadcastRejected)); one whose
    /// broadcast outcome is unknown is recorded all the same
    /// ([`BroadcastFailed`](crate::bmp_wallet_service::BroadcastFailed)). If recording fails
    /// after the node took the tx, or may have, the error is
    /// [`RecordFailed`](crate::bmp_wallet_service::RecordFailed).
    async fn publish(&self, tx: &Transaction) -> anyhow::Result<Txid>;

    /// The wallet's view of `txid`, updated on every sync. `None` while the wallet doesn't know
    /// the transaction.
    fn tx_confidence_stream(&self, txid: Txid) -> BoxStream<'static, Option<TxConfidence>>;

    /// The key of the daemon's trade store, derived from the wallet's seed words (ADR-0004 D2).
    /// Fails until the wallet is open; a wallet without seed words never gives one. Kept while
    /// the wallet is open, so it never waits for [`Self::lock`].
    async fn trade_store_key(&self) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        anyhow::bail!("this trade wallet has no trade store key")
    }
}

/// Until when a call may wait: `limit` after it arrived.
#[derive(Clone, Copy)]
pub(crate) struct WaitDeadline {
    at: Instant,
    limit: Duration,
}

impl WaitDeadline {
    pub(crate) fn new(arrived: Instant, limit: Duration) -> Self {
        Self {
            at: arrived + limit,
            limit,
        }
    }

    pub(crate) fn at(self) -> tokio::time::Instant {
        self.at.into()
    }
}

/// Waits for the open wallet (see [`TradeWallet::lock`]) until `deadline` at most, and is then
/// refused as not applied and retryable. Only the wait is bound, so a caller that got the wallet
/// runs to its end. Past the deadline a wallet that is free, with nobody queued for it, is still
/// taken: a call that came to its thread late is refused only if it would wait.
///
/// Blocks its thread, which must be one of the blocking pool. A wait that a shutdown of the
/// runtime ends panics, so the caller holds no mutex: the panic would poison it.
pub(crate) fn lock_by<'a>(
    wallet: &'a dyn TradeWallet,
    deadline: WaitDeadline,
    trade_id: Option<&str>,
) -> tonic::Result<TradeWalletGuard<'a>> {
    let start = Instant::now();
    Handle::current()
        .block_on(timeout_at(deadline.at(), wallet.lock()))
        .map_err(|_| {
            // Nothing else logs the end of a call whose client gave up.
            let waited = start.elapsed();
            warn!(
                trade_id,
                ?waited,
                "The wallet is busy: a call whose time to wait for it is over is refused."
            );
            error::status(
                Reason::DaemonNotReady,
                format!(
                    "the wallet is busy with another operation and the call arrived at least {} s \
                     ago; nothing was done",
                    deadline.limit.as_secs_f64()
                ),
            )
        })?
        .map_err(|e| status_from(&e))
}
