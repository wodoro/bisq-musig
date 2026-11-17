//! What the `Musig` trade service needs from the daemon's wallet.

use bdk_wallet::bitcoin::{Network, Transaction, Txid};
use futures_util::stream::BoxStream;
use tokio::sync::MappedMutexGuard;
use wallet::protocol_wallet_api::ProtocolWalletApi;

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
    /// [`WalletNotOpen`](crate::bmp_wallet_service::WalletNotOpen) until the wallet is opened.
    ///
    /// The wait has no bound: a sync and a [`Self::publish`] hold the same lock, and the
    /// broadcast and the wallet's database writes block the worker thread they run on (Q-18).
    async fn lock(&self) -> anyhow::Result<TradeWalletGuard<'_>>;

    fn network(&self) -> Network;

    /// Height of the best block as of the last chain sync, or `None` until the wallet has synced
    /// with the chain (so always `None` for a wallet that has no chain to sync with).
    fn tip_height(&self) -> Option<u32>;

    /// Broadcasts `tx`, then records it in the wallet as unconfirmed. The wallet's own inputs of
    /// `tx` must be locked, as a trade's funding coins are. Takes the wallet lock itself, so the
    /// caller must not hold [`Self::lock`]. Needs a multi-threaded tokio runtime, as the
    /// broadcast blocks.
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
}
