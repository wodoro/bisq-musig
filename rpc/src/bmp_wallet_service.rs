//! The user-facing wallet service, backed by [`BMPWallet`].
//!
//! Layering mirrors [`crate::wallet`]/[`crate::server`]:
//!
//! * [`BMPWalletServiceImpl`] owns the wallet — once the `OpenOrCreateWallet` RPC has opened or
//!   created it — and forwards every operation to [`BMPWallet`]. It implements
//!   [`BmpWalletService`], the GUI-oriented operations bisq2 needs, which deliberately does not
//!   depend on the bitcoind-oriented [`crate::wallet::WalletService`] trait.
//! * [`BmpWalletImpl`] is the thin gRPC adapter over `BmpWalletService`, serving the
//!   `wallet.Wallet` service defined in `bmp_wallet.proto` — the contract derived from bisq2's own
//!   `wallet.proto`, with the divergences from it listed at the top of that file.
//!
//! Unlike `WalletServiceImpl`, which drives a `bdk_bitcoind_rpc` emitter, this service syncs by
//! periodically copying the wallet, scanning the copy through a [`ScanSource`] (compact block
//! filters by default) and applying the result, and falls back to [`WalletApi::sync_all`] against
//! the same source after stale results (see `sync_once`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Instant;

// Leading `::` disambiguates the `wallet` *crate* from this crate's own `wallet` module.
use ::wallet::bmp_wallet::{BMPWallet, StaleSync, SyncApplied, WalletApi as _};
use ::wallet::chain_data_source::{ChainDataSource, ScanSource};
use ::wallet::error::WalletErrorKind;
use ::wallet::password::{InvalidPassword, Password, WeakPassword};
use ::wallet::protocol_wallet_api::ProtocolWalletApi;
use ::wallet::wallet_info::{PubAddressInfo, TxInfo, TxOutputInfo, UtxoInfo};
use bdk_bitcoind_rpc::bitcoincore_rpc::{Client, RpcApi as _};
use bdk_wallet::Balance;
use bdk_wallet::bitcoin::address::{NetworkUnchecked, ParseError};
use bdk_wallet::bitcoin::{Address, Amount, FeeRate, Network, OutPoint, Transaction, Txid};
use bdk_wallet::keys::bip39::{Error as Bip39Error, Mnemonic};
use chain::{ChainApi, ChainApiError};
use futures_util::future::{self, BoxFuture};
use futures_util::never::Never;
use futures_util::stream::{self, BoxStream, StreamExt as _};
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard, OwnedMutexGuard, watch};
use tokio::task::{self, JoinHandle};
use tokio::time::{self, Duration, MissedTickBehavior};
use tonic::{Request, Response, Result, Status};
use tracing::{debug, error, info, instrument, warn};
use zeroize::Zeroizing;

use crate::error::{self, DaemonError, Outcome, Reason, class, wallet_reason};
use crate::observable::ObservableHashMap;
pub use crate::pb::bmp_wallet::wallet_server::WalletServer as BmpWalletServer;
use crate::pb::bmp_wallet::{
    self, AbandonTransactionRequest, AbandonTransactionResponse, ChangePasswordRequest,
    ChangePasswordResponse, GetBalanceRequest, GetBalanceResponse, GetSeedWordsRequest,
    GetSeedWordsResponse, GetUnusedAddressRequest, GetUnusedAddressResponse,
    GetWalletAddressesRequest, GetWalletAddressesResponse, IsWalletReadyRequest,
    IsWalletReadyResponse, ListTransactionsRequest, ListTransactionsResponse, ListUtxosRequest,
    ListUtxosResponse, OpenOrCreateWalletRequest, OpenOrCreateWalletResponse,
    RebroadcastTransactionRequest, RebroadcastTransactionResponse, RestoreWalletRequest,
    RestoreWalletResponse, SendToAddressRequest, SendToAddressResponse,
    SubscribeWalletEventsRequest, wallet_server,
};
use crate::runtime::blocking;
use crate::server::{TracedResultStream, TracedResultStreamExt as _, handle_request_async};
use crate::trade_wallet::{TradeWallet, TradeWalletGuard};
use crate::wallet::{Result as WalletResult, TxConfidence, tx_confidence_entries};

/// How often the wallet is re-synced against the chain data source.
const DEFAULT_POLL_PERIOD: Duration = Duration::from_secs(30);

/// How often the sync loop re-checks whether the wallet has been opened yet (the wallet is
/// opened over RPC, so the loop may start before there is anything to sync).
const WALLET_OPEN_POLL_PERIOD: Duration = Duration::from_millis(500);

/// The smallest allowed configured polling period, ensuring retries never become a busy loop.
const MIN_POLL_PERIOD: Duration = Duration::from_millis(1);

/// Fee rate used when the client doesn't specify one. 2 sat/vB == 500 sat/kwu.
const DEFAULT_FEE_RATE: FeeRate = FeeRate::from_sat_per_kwu(500);

/// How long a `SendToAddress` may take from its arrival to the record of its payment: its waits
/// for the operation lock and the wallet lock, its password check and the trades' coin steps
/// (see [`PaymentGate`]). A send that has not reached its record within this time of its arrival
/// never records it: it fails as not applied ([`SendWaitExpired`]). So a client that gave up on a
/// send can tell, after this time and a margin for transit, that a payment missing from
/// `ListTransactions` will not come. The margin assumes the request reached the daemon within it.
/// Above the longest regular hold: a password change, with its waits on a file another
/// connection locks, takes about 20 to 30 s, a CBF publish its relay wait plus 5 s.
const SEND_WAIT_LIMIT: Duration = Duration::from_secs(60);

/// A wallet operation was attempted before `OpenOrCreateWallet` opened the wallet. Reported to
/// gRPC clients as `FAILED_PRECONDITION`.
#[derive(Debug, Error)]
#[error("wallet is not open; call OpenOrCreateWallet first")]
pub struct WalletNotOpen;

/// A send that did not reach its record within its wait limit ([`SEND_WAIT_LIMIT`]), named by
/// where the limit ran out. Nothing was built or recorded, so it is reported to gRPC clients as
/// `DAEMON_NOT_READY`, not applied and retryable.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SendWaitExpired {
    /// Before the send had the wallet: another operation held a lock it needs, or the trades'
    /// coin steps were not ready for a payment.
    #[error(
        "the payment was not made: the send's wait limit of {0:?} ran out while it waited for the \
         wallet, which another operation held, or for the trades' coin steps"
    )]
    Waiting(Duration),
    /// With the wallet held, by the end of the password check and the trades' coin steps.
    #[error(
        "the payment was not made: the send's wait limit of {0:?} ran out by the end of its \
         password check and the trades' coin steps"
    )]
    Checking(Duration),
}

/// A wallet that is recovering ([`WalletErrorKind::Recovering`]: a restore, or a wallet reloaded
/// before its first sync) in a service with no chain data source, which no sync will ever
/// recover. Reported to gRPC clients as `ILLEGAL_STATE`, not applied and permanent, unlike the
/// retryable `DAEMON_NOT_READY` of a wallet whose sync is still to come.
#[derive(Debug, Error)]
#[error(
    "this wallet has not synced since it was restored or reloaded, and this daemon has no chain \
     source to sync it from; start musigd with --wallet-peer"
)]
pub struct NoChainSource;

/// The seed words of a restore are not a valid BIP39 mnemonic. The message names the problem
/// (an unknown word by position, the word count, the checksum), never a word. Reported to gRPC
/// clients as `INVALID_ARGUMENT`.
#[derive(Debug, Error)]
#[error("invalid seed words")]
pub struct InvalidSeedWords(#[source] Bip39Error);

/// Why a payment was refused before any coin was selected: the coins that trades hold are not
/// known yet after a start ([`PaymentGate`]).
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PaymentHeld {
    /// The trade store is not loaded yet, or the coin steps of the start have not run. Reported
    /// to gRPC clients as `DAEMON_NOT_READY`, not applied and retryable.
    #[error(
        "the coins that trades hold are not known yet after the start; the payment was not made, \
         try again shortly"
    )]
    NotReady,
    /// The trade store did not open. Reported to gRPC clients as `DAEMON_NOT_READY`, not applied
    /// and retryable: the next payment and the next sync try the load again, and a payment goes
    /// through once one succeeds. A store that never opens holds back every payment until the
    /// operator repairs it or moves it aside (see the daemon's log for why it failed).
    #[error(
        "the trade store did not open, so the coins that trades hold are not known; the payment \
         was not made, the daemon tries to open the store again, see its log"
    )]
    StoreFailure,
}

/// What a payment from the wallet waits for besides the wallet: the coin steps that the trades
/// run at their first use of the wallet after a start, which lock again the coins whose locks a
/// crash or a restore from seed words lost. Without it a payment could select such a coin and
/// fail a trade.
pub trait PaymentGate: Send + Sync {
    /// Loads what tells the trades' coins, if it is not loaded yet, without the wallet. A failure
    /// is logged by the load and answered by [`Self::settle`].
    fn prepare<'a>(&'a self, wallet: &'a dyn TradeWallet) -> BoxFuture<'a, ()>;

    /// With the wallet held, before any coin is selected: runs the coin steps if they are
    /// pending, or refuses if they cannot run yet.
    ///
    /// # Errors
    /// The [`PaymentHeld`] that the payment is refused with.
    fn settle(&self, wallet: &mut (dyn ProtocolWalletApi + Send)) -> Result<(), PaymentHeld>;
}

/// One message of the wallet event stream: the wallet's balances and tip now, and what changed
/// since the previous message the same subscriber got. The first message of a stream is the
/// current state, with every flag set. A message with no flag set means only the tip moved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletChange {
    /// Increases with every change of the wallet's state. Changes are coalesced, so a gap
    /// means the subscriber got only the latest of several states.
    pub sequence: u64,
    pub balance_changed: bool,
    /// A transaction was added or removed, or its confirmation height changed.
    pub transactions_changed: bool,
    /// An unspent output was added or spent, or locked or unlocked.
    pub utxos_changed: bool,
    pub available: Balance,
    pub locked: Balance,
    pub tip_height: u32,
}

/// What the wallet event stream compares to tell what changed.
#[derive(Debug, PartialEq, Eq)]
struct WalletState {
    available: Balance,
    locked: Balance,
    tip_height: u32,
    /// Every listed transaction with its confirmation height, if any.
    transactions: BTreeMap<Txid, Option<u32>>,
    /// Every unspent output, and whether it is locked.
    utxos: BTreeMap<OutPoint, bool>,
}

impl WalletState {
    fn of(wallet: &BMPWallet) -> Self {
        Self {
            available: wallet.available_balance(),
            locked: wallet.locked_balance(),
            tip_height: wallet.latest_checkpoint().height(),
            transactions: wallet
                .list_transactions()
                .into_iter()
                .map(|tx| (tx.tx_id, tx.block_height))
                .collect(),
            utxos: wallet
                .list_utxos()
                .into_iter()
                .map(|utxo| (OutPoint::new(utxo.tx_id, utxo.vout), utxo.is_locked))
                .collect(),
        }
    }

    /// `self` as a message to a subscriber whose previous message showed `last`.
    fn change(&self, sequence: u64, last: Option<&Self>) -> WalletChange {
        WalletChange {
            sequence,
            balance_changed: last
                .is_none_or(|last| last.available != self.available || last.locked != self.locked),
            transactions_changed: last.is_none_or(|last| last.transactions != self.transactions),
            utxos_changed: last.is_none_or(|last| last.utxos != self.utxos),
            available: self.available.clone(),
            locked: self.locked.clone(),
            tip_height: self.tip_height,
        }
    }
}

/// The sequence number of the latest wallet state, and that state, `None` while no wallet is
/// open. The number goes on across a close, so it increases over the whole session.
type WalletStateCell = (u64, Option<Arc<WalletState>>);

/// The GUI-facing wallet operations.
///
/// Every method maps one-to-one onto an RPC of the `wallet.Wallet` service and, in turn, onto a
/// method of [`BMPWallet`]. Kept as a trait (rather than inherent methods) so the gRPC adapter
/// can hold `Arc<dyn BmpWalletService>` and be exercised against a stub in tests. Deliberately
/// *not* a subtrait of [`crate::wallet::WalletService`]: that trait models the bitcoind-backed
/// trade wallet, which this user-facing wallet no longer depends on.
#[expect(
    clippy::double_must_use,
    reason = "tonic::async_trait marks generated futures as must-use"
)]
#[tonic::async_trait]
pub trait BmpWalletService {
    /// Whether the wallet is open and, if a chain data source is configured, has completed at
    /// least one sync. A wallet that a password change closed is not ready until it is opened
    /// again. With no chain data source a wallet is ready once open, even one that refuses
    /// addresses and payments for good, as a restore that never recovers, with the permanent
    /// [`NoChainSource`] (see [`BMPWalletServiceImpl::new`]).
    fn is_ready(&self) -> bool;

    /// Whether a wallet database exists in the wallet directory, open or not, so a client can
    /// tell, without a password, whether [`Self::open_or_create_wallet`] would open a wallet or
    /// create one. Checks the directory afresh on every call.
    ///
    /// # Errors
    /// Will return `Err` if the directory can't be checked (e.g. for lack of permission).
    fn wallet_exists(&self) -> std::io::Result<bool>;

    /// Whether [`Self::open_or_create_wallet`] has opened the wallet. Unlike [`Self::is_ready`],
    /// this doesn't wait for the first sync.
    fn is_open(&self) -> bool;

    /// Opens the wallet database, creating a fresh wallet only if none exists yet.
    ///
    /// `password` protects the database. When a wallet is created it becomes the wallet's
    /// password and so must follow the password rules (see [`Password`]), failing with
    /// [`WeakPassword`] otherwise. When an existing wallet is opened, or an already-open one is
    /// re-opened, a wrong password fails with [`InvalidPassword`]. Every other wallet operation
    /// requires this to have been called first.
    async fn open_or_create_wallet(&self, password: &str) -> anyhow::Result<()>;

    /// Creates the wallet of `seed_words` (a BIP39 mnemonic, English word list) in the wallet
    /// directory, protected by `password`, and opens it, in place of
    /// [`Self::open_or_create_wallet`].
    ///
    /// Fails with [`WalletErrorKind::WalletAlreadyExists`] if a wallet is open or exists in the
    /// directory, so a restore never overwrites a wallet; with [`InvalidSeedWords`] or
    /// [`WeakPassword`] for bad input. All of these are checked before anything is written, and
    /// a restore that fails while writing removes the files it wrote.
    /// The restored wallet holds the HD keys only: keys imported for trade payouts are not part
    /// of the seed words. Its first sync scans the chain from genesis.
    async fn restore_wallet(&self, seed_words: &[String], password: &str) -> anyhow::Result<()>;

    /// The wallet's changes: first its current state, then one message per change of its
    /// balances, transactions, unspent outputs or tip, as seen after opening, each sync, each
    /// payment, publish or abandonment, so a change made through a trade's wallet lock shows
    /// with the next sync. A slow subscriber gets only the latest state. Fails with
    /// [`WalletNotOpen`] while the wallet is not open. A password change of unknown outcome,
    /// which closes the wallet, ends the open streams.
    fn wallet_events(&self) -> anyhow::Result<BoxStream<'static, WalletChange>>;

    /// Re-keys the wallet from `old_password` to `new_password`.
    ///
    /// `old_password` must be the password currently in force ([`InvalidPassword`] otherwise),
    /// and `new_password` must follow the password rules ([`WeakPassword`] otherwise). The
    /// wallet is always password-protected, so a password can only be replaced, never removed.
    ///
    /// A re-key that did not take keeps the old password in force and the wallet open
    /// ([`WalletErrorKind::PasswordNotChanged`]). One after which neither key could be proven on
    /// the file closes the wallet ([`WalletErrorKind::PasswordChangeUnresolved`]): calls fail
    /// with [`WalletNotOpen`] until [`Self::open_or_create_wallet`] opens it with the password
    /// the file is on, the old or the new one. Both are `STORE_FAILURE`, outcome unknown, so the
    /// client keeps both passwords until the next unlock. While the wallet is closed, trades wait
    /// for that unlock wherever they need the wallet: the chain driver retries at a later tick,
    /// and a trade call fails, not applied and retryable.
    ///
    /// Waits for a payment or a trade tx being sent, and holds the wallet lock for the whole
    /// change, which takes seconds and up to tens of seconds while another connection locks the
    /// wallet file.
    async fn change_password(&self, old_password: &str, new_password: &str) -> anyhow::Result<()>;

    /// Hands out an unused receive address.
    ///
    /// This routes through the gap-capped [`BMPWallet::next_address`], so a click-happy client
    /// cycles through the existing unused addresses once the gap limit is reached instead of
    /// growing it without bound. Either way a different address is returned on every call.
    /// Refused while a restore recovers ([`WalletErrorKind::Recovering`], `DAEMON_NOT_READY`),
    /// as a restore that has not seen its history would hand out index 0, which the original
    /// wallet may have used; with no chain data source, which would recover it, for good
    /// ([`NoChainSource`]).
    async fn unused_address(&self) -> anyhow::Result<PubAddressInfo>;

    async fn wallet_addresses(&self) -> anyhow::Result<Vec<PubAddressInfo>>;

    async fn transactions(&self) -> anyhow::Result<Vec<TxInfo>>;

    async fn utxos(&self) -> anyhow::Result<Vec<UtxoInfo>>;

    /// Builds, signs, persists and broadcasts a payment.
    ///
    /// `password` must be the wallet password; a wrong one fails with [`InvalidPassword`].
    /// `address` is tied to the wallet's network here, which is why it arrives unchecked.
    /// The payment is recorded before it is broadcast. If the node definitely refused it, the
    /// record is taken back and the error is [`BroadcastRejected`]. If the outcome is unknown,
    /// or the take-back could not be saved, the payment stays recorded and the error is
    /// [`BroadcastFailed`]. A send that has not reached its record within 60 s of its arrival (its
    /// lock waits, password check and the trades' coin steps) fails with [`SendWaitExpired`] and
    /// never records.
    async fn send_to_address(
        &self,
        password: &str,
        address: Address<NetworkUnchecked>,
        amount: Amount,
        fee_rate: Option<FeeRate>,
    ) -> anyhow::Result<Txid>;

    /// Re-sends an already-recorded, unconfirmed transaction, preceded by its unconfirmed
    /// ancestors (parent first). Returns the transactions the node accepted, in order.
    ///
    /// Never creates a new transaction, never changes wallet state, and never abandons anything,
    /// even on failure. An ancestor the node reports as already confirmed is skipped; the same
    /// report for `txid` itself is an error ([`RebroadcastError::AlreadyInUtxoSet`]).
    async fn rebroadcast_transaction(&self, txid: Txid) -> anyhow::Result<Vec<Txid>>;

    /// Stops tracking `txid` and its unconfirmed descendants as pending and releases their
    /// inputs. **Local only: this does not cancel the transaction on the network**; see
    /// [`BMPWallet::abandon_transaction`]. Requires the wallet password.
    async fn abandon_transaction(&self, password: &str, txid: Txid) -> anyhow::Result<Vec<Txid>>;

    async fn full_balance(&self) -> anyhow::Result<Balance>;

    /// Returns `(available, locked)` from one wallet snapshot.
    ///
    /// `available` is the breakdown of outputs eligible for coin selection; `locked` is the
    /// aggregate breakdown of currently unspent locked outputs. The complete balance is their
    /// field sum, and the RPC's scalar `balance` is derived from `available`'s
    /// trusted-spendable portion.
    async fn balance_snapshot(&self) -> anyhow::Result<(Balance, Balance)>;

    /// The wallet's seed phrase, one word per element.
    ///
    /// `password` must be the wallet password; a wrong one fails with [`InvalidPassword`] rather
    /// than revealing anything. A stored seed that is not a valid BIP39 mnemonic also fails.
    async fn seed_words(&self, password: &str) -> anyhow::Result<Vec<String>>;
}

/// A [`BmpWalletService`] whose every operation is forwarded to [`BMPWallet`].
///
/// The wallet itself starts out absent: it is opened (or created) in the configured directory by
/// [`BmpWalletService::open_or_create_wallet`], driven by the `OpenOrCreateWallet` RPC, so the
/// database password never has to reach the server's command line.
///
/// `S` is the chain backend used for syncing. It is a type parameter rather than a trait object
/// because [`ChainDataSource::sync`] is generic over the persister and so isn't object safe;
/// callers that don't want syncing at all can leave it unset (see [`Self::new`]).
pub struct BMPWalletServiceImpl<S> {
    /// Async mutex, because a held [`WalletApi::sync_all`] is an `async fn` taking `&mut self`
    /// and so must be awaited while the lock is held; shared, so that a sync's copy and apply run
    /// on a blocking thread with the wallet held (see [`Self::sync_once`]). `None` until
    /// `OpenOrCreateWallet` has been called.
    ///
    /// NOTE: to avoid deadlocks, acquire this before `tx_confidence_map`, never the other way
    /// round — the same ordering `WalletServiceImpl` uses.
    wallet: Arc<AsyncMutex<Option<BMPWallet>>>,
    /// Directory holding (or to hold) the wallet database.
    wallet_dir: PathBuf,
    network: Network,
    tx_confidence_map: Mutex<ObservableHashMap<Txid, TxConfidence>>,
    chain_data_source: Option<S>,
    broadcaster: Option<Arc<dyn ChainApi>>,
    /// Serializes the operations that build or send txs (`send_to_address`, a trade tx's
    /// `publish`, `rebroadcast_transaction`, `abandon_transaction`), whose broadcasts run with
    /// the wallet lock released: an abandonment cannot release inputs while a
    /// broadcast is still sending, and a payment is out before the next one is built. A
    /// password change takes it too, as it may close the wallet that a broadcast records into.
    /// A sync that runs while the lock is released does not undo a payment:
    /// `record_unconfirmed_tx` put it into the wallet's tx graph first, and a sync merges into
    /// the graph rather than replacing it, so its coins count as spent unless a sync reports the
    /// tx evicted. Acquire before `wallet`. A sync holds the wallet only to copy what its scan
    /// reads and to apply what it found, not during the scan, except for the held sync that
    /// follows stale results (see [`Self::sync_once`]).
    tx_operation: AsyncMutex<()>,
    /// How many `send_to_address` calls started to wait for `tx_operation`, for tests that need
    /// a handler parked there.
    #[cfg(test)]
    operation_waits: AtomicU32,
    /// How many callers asked for `store_key`, for tests that need one parked there.
    #[cfg(test)]
    key_waits: AtomicU32,
    /// Set while `wallet` holds an open wallet, so that the status can be read without waiting
    /// on the wallet lock, which a sync may hold for a long time. Only a password change of
    /// unknown outcome closes the wallet again.
    open: AtomicBool,
    /// Set once the first sync of this session finished (or at opening, with no chain data
    /// source). A close leaves it set, as the tip is still known; [`BmpWalletService::is_ready`]
    /// also asks `open`.
    ready: AtomicBool,
    /// The wallet's chain tip height as of its last sync (or of opening it), readable without
    /// the wallet lock.
    tip_height: AtomicU32,
    poll_period: Duration,
    /// [`SEND_WAIT_LIMIT`], shorter in tests.
    send_wait_limit: Duration,
    /// How many sync results in a row were stale, thrown away as the open wallet changed during
    /// their scan. A scan of another wallet (`OtherWallet`, one closed since) does not count, as
    /// it says nothing about the open one and comes only from a local reopen. Reset by every
    /// outcome of a sync other than a stale result, when the held sync starts, and when a wallet
    /// is opened.
    stale_in_a_row: AtomicU32,
    /// Why the last counted stale result was stale, for the info line of the held sync, such as
    /// `RevealedPastScan`, which a counterparty can induce. Never held across an await.
    last_stale: Mutex<Option<StaleSync>>,
    /// Feeds [`BmpWalletService::wallet_events`]. Acquire after `wallet`.
    events: watch::Sender<WalletStateCell>,
    /// What a payment waits for besides the wallet, set once by the daemon that keeps trades on
    /// this wallet; none in a service without trades.
    payment_gate: OnceLock<Arc<dyn PaymentGate>>,
    /// The trade store key of the open wallet, or why it could not be derived; `None` while no
    /// wallet is open. Derived when the wallet opens and kept until it closes, so that the trade
    /// store opens without waiting for the wallet, which a sync may hold for long. Never held
    /// across an await.
    store_key: Mutex<Option<Result<Zeroizing<[u8; 32]>, String>>>,
}

/// The open wallet behind `guard`, or [`WalletNotOpen`] if `OpenOrCreateWallet` hasn't
/// succeeded yet, or a password change of unknown outcome closed the wallet since.
fn require_open(guard: &mut Option<BMPWallet>) -> anyhow::Result<&mut BMPWallet> {
    guard
        .as_mut()
        .ok_or_else(|| anyhow::Error::new(WalletNotOpen))
}

impl<S> BMPWalletServiceImpl<S> {
    /// Creates the service with no wallet open yet; `OpenOrCreateWallet` supplies the password
    /// and opens (or creates) the wallet in `wallet_dir`. Without a chain data source the
    /// wallet never syncs: it still serves seed words and password changes, but will not see any
    /// funds, and it hands out addresses only in the session that created it. Reloaded, a wallet
    /// that never synced is taken for a restore whose recovery has not run
    /// ([`BMPWallet::is_recovering`]), and refuses addresses and payments, as does a restore,
    /// while the service reports it ready. No sync will ever recover it, so the refusal is the
    /// permanent [`NoChainSource`], which names `--wallet-peer`, not the retryable
    /// `DAEMON_NOT_READY` of a wallet whose sync is still to come. musigd runs so on regtest only.
    pub fn new(wallet_dir: impl Into<PathBuf>, network: Network) -> Self {
        Self {
            wallet: Arc::new(AsyncMutex::new(None)),
            wallet_dir: wallet_dir.into(),
            network,
            tx_confidence_map: Mutex::new(ObservableHashMap::new()),
            chain_data_source: None,
            broadcaster: None,
            tx_operation: AsyncMutex::new(()),
            #[cfg(test)]
            operation_waits: AtomicU32::new(0),
            #[cfg(test)]
            key_waits: AtomicU32::new(0),
            open: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            tip_height: AtomicU32::new(0),
            poll_period: DEFAULT_POLL_PERIOD,
            send_wait_limit: SEND_WAIT_LIMIT,
            stale_in_a_row: AtomicU32::new(0),
            last_stale: Mutex::new(None),
            events: watch::Sender::new((0, None)),
            payment_gate: OnceLock::new(),
            store_key: Mutex::new(None),
        }
    }

    /// Has every payment wait for `gate` (see [`PaymentGate`]); set once, before the service
    /// serves payments. A second gate is a wiring error: a debug build panics, a release build
    /// keeps the first and warns.
    pub fn set_payment_gate(&self, gate: Arc<dyn PaymentGate>) {
        let first = self.payment_gate.set(gate).is_ok();
        debug_assert!(first, "the wallet service already has a payment gate");
        if !first {
            warn!("The wallet service already has a payment gate.");
        }
    }

    #[must_use]
    pub fn with_chain_data_source(self, chain_data_source: S) -> Self {
        Self {
            chain_data_source: Some(chain_data_source),
            ..self
        }
    }

    /// Supplies the backend used to publish transactions built by
    /// [`BmpWalletService::send_to_address`]. Without one, `SendToAddress` fails rather than
    /// silently returning an unbroadcast txid.
    #[must_use]
    pub fn with_broadcaster(self, broadcaster: Arc<dyn ChainApi>) -> Self {
        Self {
            broadcaster: Some(broadcaster),
            ..self
        }
    }

    #[must_use]
    pub fn with_poll_period(self, poll_period: Duration) -> Self {
        Self {
            poll_period: poll_period.max(MIN_POLL_PERIOD),
            ..self
        }
    }

    #[cfg(test)]
    #[must_use]
    fn with_send_wait_limit(self, send_wait_limit: Duration) -> Self {
        Self {
            send_wait_limit,
            ..self
        }
    }

    /// Where the wallet database lives (or will live, once created).
    fn db_path(&self) -> PathBuf {
        self.wallet_dir.join(BMPWallet::DB_NAME)
    }

    pub fn get_tx_confidence_stream(&self, txid: Txid) -> BoxStream<'static, Option<TxConfidence>> {
        self.tx_confidence_map().observe(txid).boxed()
    }

    /// A panic while the map was locked leaves it usable: every sync rebuilds it from the wallet,
    /// so the worst a half-done update leaves is a stale entry until the next sync.
    fn tx_confidence_map(&self) -> MutexGuard<'_, ObservableHashMap<Txid, TxConfidence>> {
        self.tx_confidence_map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl<S> BMPWalletServiceImpl<S> {
    /// Makes `wallet` the open wallet.
    fn install(&self, guard: &mut Option<BMPWallet>, wallet: BMPWallet) {
        self.refresh(&wallet);
        self.tip_height
            .store(wallet.latest_checkpoint().height(), Ordering::Release);
        // Before the flag, so that whoever sees the wallet open finds the key. A key that cannot
        // be derived stays a failure of the trade store, not a wallet that is not open.
        *self.store_key() = Some(wallet.trade_store_key().map_err(|e| format!("{e:#}")));
        *guard = Some(wallet);
        // Stale results counted before this wallet was opened do not count against it; a scan
        // of the wallet before that ends after this is stale for another wallet, which no count
        // takes.
        self.stale_in_a_row.store(0, Ordering::Release);
        self.open.store(true, Ordering::Release);

        // With no chain data source there is nothing to sync, so the wallet is ready as soon as
        // it is open; otherwise the sync loop flips the flag after the first successful sync.
        if self.chain_data_source.is_none() {
            self.ready.store(true, Ordering::Release);
        }
    }
}

impl<S> BMPWalletServiceImpl<S> {
    fn store_key(&self) -> MutexGuard<'_, Option<Result<Zeroizing<[u8; 32]>, String>>> {
        #[cfg(test)]
        self.key_waits.fetch_add(1, Ordering::SeqCst);
        self.store_key
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// `error`, or [`NoChainSource`] for a recovering wallet that only a sync could recover.
    fn unrecoverable(&self, error: WalletErrorKind) -> anyhow::Error {
        if matches!(error, WalletErrorKind::Recovering) && self.chain_data_source.is_none() {
            NoChainSource.into()
        } else {
            error.into()
        }
    }

    /// Brings the confidence map and the event stream up to date with `wallet`, after anything
    /// that may have changed it.
    fn refresh(&self, wallet: &BMPWallet) {
        self.tx_confidence_map
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sync(tx_confidence_entries(wallet));
        let state = WalletState::of(wallet);
        self.events.send_if_modified(|(sequence, last)| {
            if last.as_ref().is_some_and(|last| **last == state) {
                return false;
            }
            *sequence += 1;
            *last = Some(Arc::new(state));
            true
        });
    }

    /// Ends the open event streams, after the wallet was closed.
    fn end_events(&self) {
        self.events.send_modify(|(_, last)| *last = None);
    }

    fn wallet_change_stream(&self) -> anyhow::Result<BoxStream<'static, WalletChange>> {
        let mut receiver = self.events.subscribe();
        let (sequence, current) = receiver.borrow_and_update().clone();
        let state = current.ok_or(WalletNotOpen)?;
        let first = state.change(sequence, None);
        let changes = stream::unfold((receiver, state), |(mut receiver, last)| async move {
            loop {
                receiver.changed().await.ok()?;
                let (sequence, current) = receiver.borrow_and_update().clone();
                // No state: the wallet was closed, which ends the stream.
                let state = current?;
                if *state != *last {
                    let change = state.change(sequence, Some(&last));
                    return Some((change, (receiver, state)));
                }
            }
        });
        Ok(stream::once(future::ready(first)).chain(changes).boxed())
    }
}

/// How many stale sync results in a row make the next sync hold the wallet for its whole run.
const STALE_SYNCS_BEFORE_HELD: u32 = 2;

/// How a sync in three steps ended, short of an error.
enum SplitSync {
    NoWallet,
    Applied,
    /// The wallet changed during the scan in a way the scan did not see, so nothing was applied.
    /// `error` is a failed scan's, read before the apply, which returns it only when it applies.
    Stale {
        reason: StaleSync,
        error: Option<anyhow::Error>,
    },
}

impl<S> BMPWalletServiceImpl<S> {
    /// Runs `work` on the open wallet on a blocking thread, with the wallet held, and returns the
    /// still held wallet, when it was taken, and the result; `None` if no wallet is open. The copy
    /// of a restored wallet takes about a second in a debug build, too long for a runtime worker.
    /// The thread comes first and the wallet second, as for a trade step (`lock_by`), so the
    /// wallet is never held while waiting for a thread of a pool that calls waiting for the wallet
    /// may fill. If the caller is dropped once the thread runs, `work` still runs when the wallet
    /// is free and finishes, and the wallet is released after it; an apply then still saves, but
    /// the caller does not bring the tip and the observers up to date, which lag until the next
    /// applied sync (musigd drops a sync only at shutdown). A panic in `work` goes on in the
    /// caller, as one in a held sync does: it is a bug, not a failed sync to log and retry on a
    /// wallet it may have left half applied, and it ends the sync task, on which musigd stops. The
    /// wallet is released while the panic unwinds, so a call that waits for it still gets it, as
    /// the panic left it in memory, until musigd stops; stopping the sync only keeps it from going
    /// on with that wallet. Such a call that saves the wallet also saves what a panic in an apply
    /// left staged: the whole updates of some of the scan's wallets, possibly without the outputs
    /// of imported coins copied to the main wallet. That is safe, as each wallet resumes from its
    /// own checkpoint and the next applied sync copies those outputs again.
    async fn on_blocking_thread<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut BMPWallet) -> T + Send + 'static,
    ) -> anyhow::Result<Option<(OwnedMutexGuard<Option<BMPWallet>>, Instant, T)>> {
        let wallet = Arc::clone(&self.wallet);
        let joined = task::spawn_blocking(move || {
            let mut guard = wallet.blocking_lock_owned();
            let taken = Instant::now();
            let output = guard.as_mut().map(work);
            (guard, taken, output)
        })
        .await;
        let (guard, taken, output) = match joined {
            Ok(done) => done,
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Err(e) => return Err(e.into()),
        };
        Ok(output.map(|output| (guard, taken, output)))
    }

    /// Brings the tip and the observers up to date with `wallet` after a sync applied to it.
    fn synced(&self, wallet: &BMPWallet) {
        // Before the confidence map, so that no observer sees a confirmation above the tip.
        self.tip_height
            .store(wallet.latest_checkpoint().height(), Ordering::Release);
        self.refresh(wallet);
    }
}

impl<S: ChainDataSource + ScanSource + Sync> BMPWalletServiceImpl<S> {
    /// Syncs the wallet once, returning whether there was an open wallet to sync at all.
    ///
    /// The scan runs without the wallet: it is held only to copy what the scan reads
    /// ([`BMPWallet::prepare_sync`]) and to apply what it found ([`BMPWallet::apply_sync`]). A
    /// result that the wallet outgrew during its scan (another wallet opened, an address
    /// revealed past what the scan watched) is stale and thrown away, and the sync scans again at
    /// once. After [`STALE_SYNCS_BEFORE_HELD`] stale results of the open wallet in a row (a scan
    /// of a wallet closed since does not count), the sync is one [`WalletApi::sync_all`] that
    /// holds the wallet for its whole run: nothing can make it stale, so the tip advances however
    /// often stale results are induced, at the cost of today's long hold. Any other outcome, that
    /// held sync's included, ends the run of stale results. A failed scan whose result is stale
    /// too counts as any stale result and ends the sync with the scan's error, for the sync loop
    /// to log and count.
    ///
    /// Must not run concurrently with itself, as it reads and resets the count of stale results
    /// in separate steps; only the one sync loop of [`Self::connect`] calls it.
    async fn sync_once(&self, source: &S) -> anyhow::Result<bool> {
        loop {
            let stale = self.stale_in_a_row.load(Ordering::Acquire);
            if stale >= STALE_SYNCS_BEFORE_HELD {
                // Once, whatever its outcome: a held sync that fails must not hold every sync
                // after it until one succeeds.
                self.stale_in_a_row.store(0, Ordering::Release);
                let last = *self
                    .last_stale
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                return self.held_sync(source, stale, last).await;
            }
            match self.split_sync(source).await {
                Ok(SplitSync::Stale { reason, error }) => {
                    let stale_in_a_row = if reason == StaleSync::OtherWallet {
                        self.stale_in_a_row.load(Ordering::Acquire)
                    } else {
                        *self
                            .last_stale
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner) = Some(reason);
                        self.stale_in_a_row.fetch_add(1, Ordering::AcqRel) + 1
                    };
                    debug!(?reason, stale_in_a_row, "A sync result was stale.");
                    if let Some(error) = error {
                        return Err(error);
                    }
                }
                ended => {
                    self.stale_in_a_row.store(0, Ordering::Release);
                    return ended.map(|ended| matches!(ended, SplitSync::Applied));
                }
            }
        }
    }

    /// A sync in three steps: copy with the wallet held, scan without it, apply with it held.
    /// The held times count from when the wallet was taken, not from the wait for it.
    async fn split_sync(&self, source: &S) -> anyhow::Result<SplitSync> {
        let Some((guard, taken, scan)) = self.on_blocking_thread(BMPWallet::prepare_sync).await?
        else {
            return Ok(SplitSync::NoWallet);
        };
        drop(guard);
        let prepare_ms = taken.elapsed().as_millis();
        let scan = scan?;

        let start = Instant::now();
        let scanned = scan.scan(source).await;
        let scan_ms = start.elapsed().as_millis();
        let scan_error = scanned
            .error()
            .map(|e| anyhow::anyhow!("the sync scan failed: {e}"));

        let Some((guard, taken, applied)) =
            self.on_blocking_thread(|w| w.apply_sync(scanned)).await?
        else {
            return Ok(SplitSync::NoWallet);
        };
        let ended = match applied {
            Ok(SyncApplied::Stale(reason)) => Ok(SplitSync::Stale {
                reason,
                error: scan_error,
            }),
            // Applied, or a variant added later, which `apply_sync` returns only after applying.
            Ok(_) => {
                if let Some(wallet) = guard.as_ref() {
                    self.synced(wallet);
                }
                Ok(SplitSync::Applied)
            }
            Err(e) => Err(e.into()),
        };
        drop(guard);
        let apply_ms = taken.elapsed().as_millis();
        let stale = match &ended {
            Ok(SplitSync::Stale { reason, .. }) => Some(*reason),
            _ => None,
        };
        debug!(
            held_ms = prepare_ms + apply_ms,
            prepare_ms,
            apply_ms,
            scan_ms,
            ok = ended.is_ok(),
            ?stale,
            "A sync held the wallet."
        );
        ended
    }

    /// One [`WalletApi::sync_all`] with the wallet held for the whole run, after `stale` stale
    /// results in a row, the last of them stale for `last`. Logged at info, so that a pattern of
    /// induced stale results shows in a default run. Its apply runs on the runtime worker, as every
    /// sync did before the split, as the scan and the apply of `sync_all` are not separate steps.
    async fn held_sync(
        &self,
        source: &S,
        stale: u32,
        last: Option<StaleSync>,
    ) -> anyhow::Result<bool> {
        let mut guard = self.wallet.lock().await;
        let Some(wallet) = guard.as_mut() else {
            return Ok(false);
        };
        info!(
            stale_in_a_row = stale,
            last_reason = ?last,
            "Sync results were stale {stale} times in a row; syncing with the wallet held."
        );
        let start = Instant::now();
        let synced = wallet.sync_all(source).await;
        let held_ms = start.elapsed().as_millis();
        debug!(held_ms, ok = synced.is_ok(), "A held sync held the wallet.");
        synced?;
        self.synced(wallet);
        Ok(true)
    }
}

impl<S: ChainDataSource + ScanSource + Send + Sync + 'static> BMPWalletServiceImpl<S> {
    /// Periodically re-syncs the wallet through its [`ChainDataSource`], mirroring what
    /// [`crate::wallet::WalletService::connect`] does for the bitcoind-backed wallet without
    /// this type having to implement that trait.
    ///
    /// Unlike that method it takes no Bitcoin Core client: `BMPWallet` reaches the chain only
    /// through the chain data source (compact block filters by default), and the node used to
    /// publish transactions is the broadcaster's business (see [`Self::with_broadcaster`]).
    ///
    /// The wallet itself is opened by the `OpenOrCreateWallet` RPC, so syncing (and with it the
    /// ready flag) waits until that has happened.
    ///
    /// A failed sync is logged and retried, never returned: the chain source failing for a while
    /// (e.g. a peer dropping out mid-scan) must not freeze the wallet, and with it every trade's
    /// confirmation stream, until musigd restarts. Until the first sync succeeds, the wait before
    /// a retry doubles up to the poll period. A panic in a sync is not a failed sync: it ends this
    /// task.
    ///
    /// # Errors
    /// Never returns.
    pub async fn connect(&self) -> WalletResult<Never> {
        let Some(chain_data_source) = self.chain_data_source.as_ref() else {
            info!("No chain data source configured; wallet will not sync.");
            // `open_or_create_wallet` flips the ready flag as soon as the wallet is open, since
            // everything that doesn't depend on chain state is available immediately.
            return Ok(std::future::pending().await);
        };

        info!("Waiting for the wallet to be opened, to perform the initial sync...");
        let mut failures = SyncFailures::default();
        let mut failed_in_a_row = 0;
        loop {
            match self.sync_once(chain_data_source).await {
                Ok(true) => break,
                Ok(false) => failed_in_a_row = 0,
                Err(e) => {
                    failures.log(&e);
                    failed_in_a_row = u32::saturating_add(failed_in_a_row, 1);
                }
            }
            time::sleep(initial_sync_retry(failed_in_a_row, self.poll_period)).await;
        }
        failures.record_success();
        self.ready.store(true, Ordering::Release);
        let total = self
            .wallet
            .lock()
            .await
            .as_ref()
            .map(|wallet| wallet.full_balance().total())
            .unwrap_or_default();
        info!(wallet_balance_total = %total, "Finished initial sync.");

        let mut interval = time::interval(self.poll_period);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            interval.tick().await;
            // The next sync picks up from wherever this one got to.
            match self.sync_once(chain_data_source).await {
                Ok(_) => failures.record_success(),
                Err(e) => failures.log(&e),
            }
        }
    }

    /// Spawns [`Self::connect`] onto the Tokio runtime, mirroring
    /// [`crate::wallet::WalletService::spawn_connection`].
    ///
    /// # Panics
    /// Will panic if called outside the context of a Tokio runtime.
    pub fn spawn_connection(self: Arc<Self>) -> JoinHandle<WalletResult<Never>> {
        task::spawn(async move {
            self.connect()
                .await
                .inspect_err(|e| error!("Wallet connection error: {e}"))
        })
    }
}

#[tonic::async_trait]
impl<S: ChainDataSource + Send + Sync + 'static> BmpWalletService for BMPWalletServiceImpl<S> {
    fn is_ready(&self) -> bool {
        self.is_open() && self.ready.load(Ordering::Acquire)
    }

    fn wallet_exists(&self) -> std::io::Result<bool> {
        self.db_path().try_exists()
    }

    fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    fn wallet_events(&self) -> anyhow::Result<BoxStream<'static, WalletChange>> {
        // A close clears `open` before the state, so from then on no stream starts.
        if !self.is_open() {
            return Err(WalletNotOpen.into());
        }
        self.wallet_change_stream()
    }

    async fn open_or_create_wallet(&self, password: &str) -> anyhow::Result<()> {
        let mut guard = self.wallet.lock().await;

        if let Some(wallet) = guard.as_ref() {
            // Idempotent for a client that reconnects: re-opening an open wallet succeeds, but
            // only for a caller who can present the password currently in force.
            let password = Password::check(password)?;
            if blocking(|| wallet.check_password(&password))? {
                return Ok(());
            }
            return Err(InvalidPassword.into());
        }

        // Creating is chosen on the *absence* of the database file, never on a failed load. A
        // load failure most likely means a wrong password was given, and creating a wallet
        // rewrites the Argon2 salt the existing database's key was derived from — which would
        // render that wallet, and any funds in it, permanently unrecoverable.
        create_wallet_dir(&self.wallet_dir)?;
        let db_path = self.db_path();
        // Each branch derives an Argon2 key: off the async worker, so other tasks go on.
        let wallet = if db_path.exists() {
            let password = Password::check(password)?;
            let wallet = match blocking(|| {
                BMPWallet::load_wallet(self.wallet_dir.as_path().into(), self.network, &password)
            }) {
                Ok(wallet) => wallet,
                Err(err) => match err {
                    WalletErrorKind::InvalidPassword => {
                        return Err(anyhow::Error::new(InvalidPassword).context(format!(
                            "failed to open the existing wallet at {} (wrong password)",
                            db_path.display()
                        )));
                    }
                    other => {
                        return Err(anyhow::Error::new(other).context(format!(
                            "failed to open the existing wallet at {}",
                            db_path.display()
                        )));
                    }
                },
            };
            info!(dir = %self.wallet_dir.display(), "Loaded the existing BMP wallet.");
            wallet
        } else {
            // Only now does the password become *the* wallet password, so only now does breaking
            // the password rules make it a bad argument rather than a wrong password (compare
            // `Password::check`).
            let password = Password::new(password)?;
            info!(dir = %self.wallet_dir.display(), "No BMP wallet found; creating a new one.");
            blocking(|| BMPWallet::new(self.wallet_dir.as_path().into(), &password, self.network))?
        };

        self.install(&mut guard, wallet);
        Ok(())
    }

    async fn restore_wallet(&self, seed_words: &[String], password: &str) -> anyhow::Result<()> {
        let mut guard = self.wallet.lock().await;
        if guard.is_some() {
            return Err(WalletErrorKind::WalletAlreadyExists.into());
        }
        // Everything the client sent is checked before anything is written. The phrase is built
        // in a buffer of its final size, so that no unwiped copy of the words is left behind.
        let size = seed_words.iter().map(|word| word.trim().len() + 1).sum();
        let mut phrase = Zeroizing::new(String::with_capacity(size));
        for word in seed_words {
            if !phrase.is_empty() {
                phrase.push(' ');
            }
            phrase.push_str(word.trim());
        }
        // The English word list is ASCII.
        phrase.make_ascii_lowercase();
        let mnemonic = Mnemonic::parse_normalized(&phrase).map_err(InvalidSeedWords)?;
        let password = Password::new(password)?;

        create_wallet_dir(&self.wallet_dir)?;
        // Refuses a directory that holds a wallet before writing to it. An Argon2 derivation,
        // off the async worker.
        let wallet = blocking(|| {
            BMPWallet::restore(
                self.wallet_dir.as_path().into(),
                &mnemonic,
                &password,
                self.network,
            )
        })?;
        info!(dir = %self.wallet_dir.display(), "Restored a BMP wallet from seed words.");
        self.install(&mut guard, wallet);
        Ok(())
    }

    async fn change_password(&self, old_password: &str, new_password: &str) -> anyhow::Result<()> {
        // A change of unknown outcome closes the wallet, so it must not run inside the broadcast
        // of a send or a trade's publish, which release the wallet lock and expect the wallet
        // to be there to record the tx afterwards.
        let _operation = self.tx_operation.lock().await;
        let mut guard = self.wallet.lock().await;
        let wallet = require_open(&mut guard)?;
        // The wallet verifies the old password itself, one Argon2 derivation under the lock, so
        // checking it here too would only double that cost.
        let old_password = Password::check(old_password)?;
        let new_password = Password::new(new_password)?;

        // Argon2, the page rewrite, the proofs and their busy waits block the thread, for many
        // seconds when another connection locks the file.
        let start = Instant::now();
        let changed = blocking(|| wallet.change_password(&old_password, &new_password));
        let held_ms = start.elapsed().as_millis();
        debug!(
            held_ms,
            ok = changed.is_ok(),
            "A password change held the wallet."
        );
        match changed {
            Ok(()) => Ok(()),
            Err(WalletErrorKind::InvalidPassword) => Err(InvalidPassword.into()),
            Err(err @ WalletErrorKind::PasswordChangeUnresolved) => {
                // The wallet closed its database and wrote nothing more. Dropping it lets the next
                // `OpenOrCreateWallet` load the file with whichever salt its key is on.
                // Assigned, not taken: a move would wipe only the moved copy of the key.
                *self.store_key() = None;
                *guard = None;
                self.open.store(false, Ordering::Release);
                self.end_events();
                error!("A password change of unknown outcome closed the wallet.");
                Err(anyhow::Error::new(err))
            }
            Err(other) => Err(anyhow::Error::new(other)),
        }
    }

    async fn unused_address(&self) -> anyhow::Result<PubAddressInfo> {
        let mut guard = self.wallet.lock().await;
        let address = require_open(&mut guard)?
            .get_new_address()
            .map_err(|e| self.unrecoverable(e))?
            .address;
        Ok(PubAddressInfo { address })
    }

    async fn wallet_addresses(&self) -> anyhow::Result<Vec<PubAddressInfo>> {
        let mut guard = self.wallet.lock().await;
        Ok(require_open(&mut guard)?.list_wallet_addresses())
    }

    async fn transactions(&self) -> anyhow::Result<Vec<TxInfo>> {
        let mut guard = self.wallet.lock().await;
        Ok(require_open(&mut guard)?.list_transactions())
    }

    async fn utxos(&self) -> anyhow::Result<Vec<UtxoInfo>> {
        let mut guard = self.wallet.lock().await;
        Ok(require_open(&mut guard)?.list_utxos())
    }

    async fn send_to_address(
        &self,
        password: &str,
        address: Address<NetworkUnchecked>,
        amount: Amount,
        fee_rate: Option<FeeRate>,
    ) -> anyhow::Result<Txid> {
        let arrival = time::Instant::now();
        let broadcaster = self.broadcaster.as_ref().ok_or_else(|| {
            anyhow::anyhow!("no chain backend configured for broadcasting transactions")
        })?;

        // Held until the payment is out, so a concurrent send cannot build a conflicting
        // transaction from the same UTXO set before this one is out.
        #[cfg(test)]
        self.operation_waits.fetch_add(1, Ordering::SeqCst);
        let gate = self.payment_gate.get();
        // A closed wallet has no store key, so its gate cannot load. A payment that then waits
        // for an open still settles below, where the gate refuses it until the load.
        let loads = self.is_open();
        // Bounded, so that a send not recorded within the limit of its arrival never records.
        // Once the wallet lock is taken, the record follows with no await in between.
        let (_operation, mut guard) = time::timeout(self.send_wait_limit, async {
            if let Some(gate) = gate.filter(|_| loads) {
                gate.prepare(self).await;
            }
            let operation = self.tx_operation.lock().await;
            (operation, self.wallet.lock().await)
        })
        .await
        .map_err(|_| SendWaitExpired::Waiting(self.send_wait_limit))?;
        let tx: Transaction = {
            let wallet = require_open(&mut guard)?;

            // An Argon2 derivation: off the async worker, so other tasks go on meanwhile.
            let password = Password::check(password)?;
            if !blocking(|| wallet.check_password(&password))? {
                return Err(InvalidPassword.into());
            }

            // Only now is the wallet's network known, so this is where the address gets tied to
            // it.
            let address = address.require_network(wallet.network())?;

            if let Some(gate) = gate {
                gate.settle(wallet)?;
            }
            // The password check and the coin steps run after the lock waits, so the limit is
            // checked again right before the record.
            if arrival.elapsed() >= self.send_wait_limit {
                return Err(SendWaitExpired::Checking(self.send_wait_limit).into());
            }

            let tx = wallet
                .send_to_address(&address, amount, fee_rate.unwrap_or(DEFAULT_FEE_RATE))
                .map_err(|e| self.unrecoverable(e))?;
            self.refresh(wallet);
            tx
        };
        drop(guard);

        // With the wallet lock released, so syncs and trade calls go on while the node
        // answers. `transaction_broadcast` is a blocking network call, so it must not run
        // directly on an async worker thread.
        let txid = tx.compute_txid();
        match task::block_in_place(|| broadcaster.transaction_broadcast(&tx)) {
            Ok(_) => info!(%txid, "Broadcast wallet payment."),
            Err(e) if is_already_in_utxo_set(&e) => {
                info!(%txid, "Wallet payment is already in the node's UTXO set.");
            }
            Err(source) if is_rejected_by_node(&source) => {
                return Err(self.take_back_refused_payment(&tx, source).await);
            }
            // It may have reached the network, so it stays recorded.
            Err(source) => return Err(BroadcastFailed { txid, source }.into()),
        }
        Ok(txid)
    }

    async fn rebroadcast_transaction(&self, txid: Txid) -> anyhow::Result<Vec<Txid>> {
        let broadcaster = self.broadcaster.as_ref().ok_or_else(|| {
            anyhow::anyhow!("no chain backend configured for broadcasting transactions")
        })?;

        let _operation = self.tx_operation.lock().await;

        let txs = {
            let mut guard = self.wallet.lock().await;
            require_open(&mut guard)?.transactions_to_broadcast(txid)?
        };

        let mut broadcast = Vec::new();
        for tx in &txs {
            let id = tx.compute_txid();
            match task::block_in_place(|| broadcaster.transaction_broadcast(tx)) {
                Ok(_) => broadcast.push(id),
                Err(e) if is_already_in_utxo_set(&e) => {
                    if id == txid {
                        return Err(RebroadcastError::AlreadyInUtxoSet(id).into());
                    }
                    info!(%id, "Ancestor is already in the node's UTXO set; skipping it.");
                }
                Err(source) => {
                    return Err(RebroadcastError::Failed {
                        failed: id,
                        broadcast,
                        source,
                    }
                    .into());
                }
            }
        }
        info!(%txid, ?broadcast, "Rebroadcast wallet transaction.");
        Ok(broadcast)
    }

    async fn abandon_transaction(&self, password: &str, txid: Txid) -> anyhow::Result<Vec<Txid>> {
        let _operation = self.tx_operation.lock().await;
        let mut guard = self.wallet.lock().await;
        let wallet = require_open(&mut guard)?;
        // An Argon2 derivation: off the async worker.
        let password = Password::check(password)?;
        if !blocking(|| wallet.check_password(&password))? {
            return Err(InvalidPassword.into());
        }
        let result = wallet.abandon_transaction(txid);
        // Resync even on error: the graphs may have changed before saving failed.
        self.refresh(wallet);
        let abandoned = result?;
        warn!(%txid, ?abandoned, "Abandoned wallet transaction locally.");
        Ok(abandoned)
    }

    async fn full_balance(&self) -> anyhow::Result<Balance> {
        let mut guard = self.wallet.lock().await;
        Ok(require_open(&mut guard)?.full_balance())
    }

    async fn balance_snapshot(&self) -> anyhow::Result<(Balance, Balance)> {
        let mut guard = self.wallet.lock().await;
        let wallet = require_open(&mut guard)?;
        Ok((
            wallet.available_balance(),
            wallet.locked_balance(),
        ))
    }

    async fn seed_words(&self, password: &str) -> anyhow::Result<Vec<String>> {
        let mut guard = self.wallet.lock().await;
        let wallet = require_open(&mut guard)?;
        let password = Password::check(password)?;
        // Checks the password, an Argon2 derivation: off the async worker.
        let mnemonic = blocking(|| wallet.get_seed_phrase(&password))?;
        Ok(mnemonic.words().map(ToOwned::to_owned).collect())
    }
}

impl<S: ChainDataSource + Send + Sync + 'static> BMPWalletServiceImpl<S> {
    /// Takes back the record that `send_to_address` made of `tx` before the node refused it, so
    /// that its coins count as unspent again. The caller still holds `tx_operation`, so
    /// no other payment spent the outputs of `tx` since; the wallet lock is taken afresh, and the
    /// wallet's own eviction is used, not [`BmpWalletService::abandon_transaction`], which would
    /// take `tx_operation` again. Fails closed: if the eviction is refused or not saved, `tx` is
    /// recorded again, in memory too, so that the session shows what the disk holds, and the
    /// error is the unknown outcome of [`BroadcastFailed`], never a claim that it is not recorded.
    async fn take_back_refused_payment(
        &self,
        tx: &Transaction,
        source: ChainApiError,
    ) -> anyhow::Error {
        let txid = tx.compute_txid();
        let mut guard = self.wallet.lock().await;
        let Some(wallet) = guard.as_mut() else {
            return BroadcastFailed { txid, source }.into();
        };
        let evicted = wallet.abandon_transaction(txid);
        let taken_back = evicted.is_ok()
            && !wallet
                .list_transactions()
                .iter()
                .any(|recorded| recorded.tx_id == txid);
        if !taken_back {
            if let Err(e) = wallet.record_unconfirmed_tx(tx) {
                error!(%txid, "Saving the refused payment again failed: {e}");
            }
        }
        self.refresh(wallet);
        if taken_back {
            warn!(%txid, "The node refused the wallet payment, so its record was taken back.");
            BroadcastRejected { txid, source }.into()
        } else {
            error!(%txid, ?evicted, "The node refused the wallet payment, which stays recorded.");
            BroadcastFailed { txid, source }.into()
        }
    }
}

/// The open wallet, if any, as the trade protocol sees it.
fn trade_wallet_of(
    wallet: &mut Option<BMPWallet>,
) -> Option<&mut (dyn ::wallet::protocol_wallet_api::ProtocolWalletApi + Send + 'static)> {
    wallet.as_mut().map(|wallet| wallet as _)
}

#[tonic::async_trait]
impl<S: ChainDataSource + Send + Sync + 'static> TradeWallet for BMPWalletServiceImpl<S> {
    async fn lock(&self) -> anyhow::Result<TradeWalletGuard<'_>> {
        AsyncMutexGuard::try_map(self.wallet.lock().await, trade_wallet_of)
            .map_err(|_| WalletNotOpen.into())
    }

    /// The copy kept from the open of the wallet: it never waits for the wallet.
    async fn trade_store_key(&self) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        match &*self.store_key() {
            None => Err(WalletNotOpen.into()),
            Some(Ok(key)) => Ok(Zeroizing::new(**key)),
            Some(Err(reason)) => Err(anyhow::anyhow!("{reason}")),
        }
    }

    fn network(&self) -> Network {
        self.network
    }

    /// Never known without a chain data source: such a wallet is ready as soon as it is open,
    /// but never syncs, so its stored checkpoint height says nothing about the chain.
    fn tip_height(&self) -> Option<u32> {
        (self.chain_data_source.is_some() && self.ready.load(Ordering::Acquire))
            .then(|| self.tip_height.load(Ordering::Acquire))
    }

    async fn publish(&self, tx: &Transaction) -> anyhow::Result<Txid> {
        let broadcaster = self.broadcaster.as_ref().ok_or_else(|| {
            anyhow::anyhow!("no chain backend configured for broadcasting transactions")
        })?;
        let _operation = self.tx_operation.lock().await;
        // Checked first, so that nothing goes out of a closed wallet. Only a password change
        // closes it, and that waits for `tx_operation`, so it is still open after the broadcast.
        require_open(&mut *self.wallet.lock().await)?;

        // Broadcast before recording, unlike `send_to_address`: the peer supplies half the
        // signatures, so the node may reject the tx outright, and a rejected tx must not leave
        // our coins counted as spent. Nothing else can select them meanwhile, as the trade has
        // them locked. The wallet lock is released meanwhile.
        let txid = tx.compute_txid();
        let broadcast = task::block_in_place(|| broadcaster.transaction_broadcast(tx));
        let unknown_outcome = match broadcast {
            Ok(_) => {
                info!(%txid, "Broadcast trade transaction.");
                None
            }
            Err(e) if is_already_in_utxo_set(&e) => {
                info!(%txid, "Trade transaction is already in the node's UTXO set.");
                None
            }
            Err(source) if is_rejected_by_node(&source) => {
                return Err(BroadcastRejected { txid, source }.into());
            }
            // It may have reached the node, so record it like an accepted tx.
            Err(source) => Some(BroadcastFailed { txid, source }),
        };

        let mut guard = self.wallet.lock().await;
        let wallet = require_open(&mut guard)?;
        let recorded = wallet.record_unconfirmed_tx(tx);
        self.refresh(wallet);
        // The node has the tx, or may have, so a failure to record it must still name it.
        recorded.map_err(|source| RecordFailed { txid, source })?;
        unknown_outcome.map_or(Ok(txid), |e| Err(e.into()))
    }

    fn tx_confidence_stream(&self, txid: Txid) -> BoxStream<'static, Option<TxConfidence>> {
        self.get_tx_confidence_stream(txid)
    }
}

/// A sync that keeps failing is logged at warn again once this long has passed since the last
/// warning. Counting failures instead would warn every few seconds before the first sync, which
/// is retried far more often than the periodic one.
const SYNC_FAILURE_WARN_INTERVAL: Duration = Duration::from_secs(600);

/// Logs a run of failed syncs: the first, and then one every [`SYNC_FAILURE_WARN_INTERVAL`], at
/// warn with the time since the last good sync, the others at debug. A chain source that stays
/// down neither floods the log at every poll nor goes quiet after one line.
#[derive(Default)]
struct SyncFailures {
    count: u32,
    last_success: Option<Instant>,
    last_warning: Option<Instant>,
}

impl SyncFailures {
    fn log(&mut self, error: &impl std::fmt::Display) {
        self.count = self.count.saturating_add(1);
        let now = Instant::now();
        if is_sync_failure_warn_due(self.last_warning.map(|t| now.duration_since(t))) {
            self.last_warning = Some(now);
            let secs_since_last_sync = self.last_success.map(|t| now.duration_since(t).as_secs());
            warn!(
                failures = self.count,
                ?secs_since_last_sync,
                "Wallet sync failed; retrying: {error:#}"
            );
        } else {
            debug!(failures = self.count, "Wallet sync failed again: {error:#}");
        }
    }

    fn record_success(&mut self) {
        if self.count > 0 {
            info!(failures = self.count, "Wallet sync recovered.");
            self.count = 0;
            self.last_warning = None;
        }
        self.last_success = Some(Instant::now());
    }
}

/// How long the initial sync waits before it tries again after `failed` failures in a row:
/// [`WALLET_OPEN_POLL_PERIOD`], doubled from the second failure on, up to the poll period. A
/// peer that stays down then costs a sync, with its thread and dial, once per poll period, not
/// twice a second.
fn initial_sync_retry(failed: u32, poll_period: Duration) -> Duration {
    let factor = 1u32
        .checked_shl(failed.saturating_sub(1))
        .unwrap_or(u32::MAX);
    WALLET_OPEN_POLL_PERIOD
        .saturating_mul(factor)
        .min(poll_period.max(WALLET_OPEN_POLL_PERIOD))
}

/// Whether a failed sync is logged at warn, given how long ago this run of failures was last
/// warned about (`None` if not yet).
fn is_sync_failure_warn_due(since_last_warning: Option<Duration>) -> bool {
    since_last_warning.is_none_or(|elapsed| elapsed >= SYNC_FAILURE_WARN_INTERVAL)
}

/// Publishes transactions through a Bitcoin Core node.
pub struct BitcoinCoreChainApi(Arc<Client>);

impl BitcoinCoreChainApi {
    pub const fn new(client: Arc<Client>) -> Self {
        Self(client)
    }
}

impl ChainApi for BitcoinCoreChainApi {
    fn transaction_broadcast(&self, tx: &Transaction) -> std::result::Result<Txid, ChainApiError> {
        self.0
            .send_raw_transaction(tx)
            .map_err(ChainApiError::backend)
    }
}

/// Publishes through the Bitcoin Core node and, when that node did not judge the tx, to the
/// compact block filter peers, so that a daemon whose node is down, still starting up or refusing
/// its credentials gets its txs out. A refusal by the node stands: a peer that fetches a tx says
/// nothing about whether it takes it. A node that took the tx is not followed by the peers, also
/// when it has no peers itself; the chain engine resubmits a trade tx through the peers at the
/// next block. Plain payments take the same path, and a peer's fetch makes them `Ok` as well,
/// but no outbox holds them, so no engine alert follows one that never confirms. It lives here,
/// not in the chain crate, because what counts as the node's verdict is Bitcoin Core's RPC
/// errors.
pub struct CoreThenPeersChainApi {
    core: Arc<dyn ChainApi>,
    peers: Arc<dyn ChainApi>,
}

impl CoreThenPeersChainApi {
    pub fn new(core: Arc<dyn ChainApi>, peers: Arc<dyn ChainApi>) -> Self {
        Self { core, peers }
    }
}

impl ChainApi for CoreThenPeersChainApi {
    fn transaction_broadcast(&self, tx: &Transaction) -> std::result::Result<Txid, ChainApiError> {
        match self.core.transaction_broadcast(tx) {
            Err(error) if !is_verdict_of_node(&error) => {
                warn!(
                    txid = %tx.compute_txid(),
                    "The Bitcoin Core node did not judge the tx ({error}); sending to the peers."
                );
                self.peers.transaction_broadcast(tx)
            }
            answered => answered,
        }
    }
}

/// gRPC adapter serving `wallet.Wallet`, the contract bisq2's `WalletGrpcClient` speaks.
///
/// A password arrives as a plain `String` in the decoded request. Each adapter moves it into a
/// [`Zeroizing`] buffer before lending it to the service, so that copy is wiped on drop just
/// like the [`Password`] the service builds from it, instead of lingering in freed heap memory.
pub struct BmpWalletImpl {
    pub wallet_service: Arc<dyn BmpWalletService + Send + Sync>,
}

#[tonic::async_trait]
impl wallet_server::Wallet for BmpWalletImpl {
    #[instrument(skip_all)]
    async fn open_or_create_wallet(
        &self,
        request: Request<OpenOrCreateWalletRequest>,
    ) -> Result<Response<OpenOrCreateWalletResponse>> {
        handle_request_async(request, |request| async move {
            let password = Zeroizing::new(request.password);
            self.wallet_service
                .open_or_create_wallet(&password)
                .await
                .map_err(|e| status_from(&e))?;

            Ok(OpenOrCreateWalletResponse { success: true })
        })
        .await
    }

    #[instrument(skip_all)]
    async fn is_wallet_ready(
        &self,
        request: Request<IsWalletReadyRequest>,
    ) -> Result<Response<IsWalletReadyResponse>> {
        handle_request_async(request, |_request| async {
            let exists = self
                .wallet_service
                .wallet_exists()
                .inspect_err(|e| warn!("Could not check whether the wallet exists: {e}"))
                .ok();

            Ok(IsWalletReadyResponse {
                ready: self.wallet_service.is_ready(),
                exists,
                open: Some(self.wallet_service.is_open()),
            })
        })
        .await
    }

    #[instrument(skip_all)]
    async fn get_unused_address(
        &self,
        request: Request<GetUnusedAddressRequest>,
    ) -> Result<Response<GetUnusedAddressResponse>> {
        handle_request_async(request, |_request| async {
            let address = self
                .wallet_service
                .unused_address()
                .await
                .map_err(|e| status_from(&e))?;

            Ok(GetUnusedAddressResponse {
                address: Some(address.into()),
            })
        })
        .await
    }

    #[instrument(skip_all)]
    async fn get_wallet_addresses(
        &self,
        request: Request<GetWalletAddressesRequest>,
    ) -> Result<Response<GetWalletAddressesResponse>> {
        handle_request_async(request, |_request| async {
            let addresses = self
                .wallet_service
                .wallet_addresses()
                .await
                .map_err(|e| status_from(&e))?
                .into_iter()
                .map(Into::into)
                .collect();

            Ok(GetWalletAddressesResponse { addresses })
        })
        .await
    }

    #[instrument(skip_all)]
    async fn list_transactions(
        &self,
        request: Request<ListTransactionsRequest>,
    ) -> Result<Response<ListTransactionsResponse>> {
        handle_request_async(request, |_request| async {
            let transactions = self
                .wallet_service
                .transactions()
                .await
                .map_err(|e| status_from(&e))?
                .into_iter()
                .map(Into::into)
                .collect();

            Ok(ListTransactionsResponse { transactions })
        })
        .await
    }

    #[instrument(skip_all)]
    async fn list_utxos(
        &self,
        request: Request<ListUtxosRequest>,
    ) -> Result<Response<ListUtxosResponse>> {
        handle_request_async(request, |_request| async {
            let utxos = self
                .wallet_service
                .utxos()
                .await
                .map_err(|e| status_from(&e))?
                .into_iter()
                .map(Into::into)
                .collect();

            Ok(ListUtxosResponse { utxos })
        })
        .await
    }

    #[instrument(skip_all)]
    async fn send_to_address(
        &self,
        request: Request<SendToAddressRequest>,
    ) -> Result<Response<SendToAddressResponse>> {
        handle_request_async(request, |request| async move {
            let address = request
                .address
                .ok_or_else(|| {
                    error::status(Reason::InvalidRequest, "address is required")
                })?;
            let address = Address::<NetworkUnchecked>::try_from(address)
                .map_err(|e| status_from(&e.into()))?;

            let passphrase = Zeroizing::new(request.passphrase);
            let tx_id = self
                .wallet_service
                .send_to_address(
                    &passphrase,
                    address,
                    Amount::from_sat(request.amount),
                    request.fee_rate_per_kwu.map(FeeRate::from_sat_per_kwu),
                )
                .await
                .map_err(|e| status_from(&e))?;

            Ok(SendToAddressResponse {
                tx_id: tx_id.to_string(),
            })
        })
        .await
    }

    #[instrument(skip_all)]
    async fn rebroadcast_transaction(
        &self,
        request: Request<RebroadcastTransactionRequest>,
    ) -> Result<Response<RebroadcastTransactionResponse>> {
        handle_request_async(request, |request| async move {
            let txid = request
                .tx_id
                .parse::<Txid>()
                .map_err(|e| error::status(Reason::InvalidRequest, format!("invalid txId: {e}")))?;
            let broadcast = self
                .wallet_service
                .rebroadcast_transaction(txid)
                .await
                .map_err(|e| status_from(&e))?;
            Ok(RebroadcastTransactionResponse {
                broadcast_tx_ids: broadcast.iter().map(ToString::to_string).collect(),
            })
        })
        .await
    }

    #[instrument(skip_all)]
    async fn abandon_transaction(
        &self,
        request: Request<AbandonTransactionRequest>,
    ) -> Result<Response<AbandonTransactionResponse>> {
        handle_request_async(request, |request| async move {
            let txid = request
                .tx_id
                .parse::<Txid>()
                .map_err(|e| error::status(Reason::InvalidRequest, format!("invalid txId: {e}")))?;
            let passphrase = Zeroizing::new(request.passphrase);
            let abandoned = self
                .wallet_service
                .abandon_transaction(&passphrase, txid)
                .await
                .map_err(|e| status_from(&e))?;
            Ok(AbandonTransactionResponse {
                abandoned_tx_ids: abandoned.iter().map(ToString::to_string).collect(),
                warning: ABANDON_WARNING.to_owned(),
            })
        })
        .await
    }

    #[instrument(skip_all)]
    async fn get_balance(
        &self,
        request: Request<GetBalanceRequest>,
    ) -> Result<Response<GetBalanceResponse>> {
        handle_request_async(request, |_request| async {
            let (available, locked) = self
                .wallet_service
                .balance_snapshot()
                .await
                .map_err(|e| status_from(&e))?;

            Ok(GetBalanceResponse::from_balances(&available, &locked))
        })
        .await
    }

    #[instrument(skip_all)]
    async fn get_seed_words(
        &self,
        request: Request<GetSeedWordsRequest>,
    ) -> Result<Response<GetSeedWordsResponse>> {
        handle_request_async(request, |request| async move {
            let password = Zeroizing::new(request.password);
            let seed_words = self
                .wallet_service
                .seed_words(&password)
                .await
                .map_err(|e| status_from(&e))?;

            Ok(GetSeedWordsResponse { seed_words })
        })
        .await
    }

    type SubscribeWalletEventsStream = TracedResultStream<bmp_wallet::WalletEvent>;

    #[instrument(skip_all)]
    async fn subscribe_wallet_events(
        &self,
        request: Request<SubscribeWalletEventsRequest>,
    ) -> Result<Response<Self::SubscribeWalletEventsStream>> {
        handle_request_async(request, |_request| async {
            let changes = self
                .wallet_service
                .wallet_events()
                .map_err(|e| status_from(&e))?;
            Ok(changes.map(|change| Ok(change.into())).box_traced())
        })
        .await
    }

    #[instrument(skip_all)]
    async fn restore_wallet(
        &self,
        request: Request<RestoreWalletRequest>,
    ) -> Result<Response<RestoreWalletResponse>> {
        handle_request_async(request, |request| async move {
            let seed_words = Zeroizing::new(request.seed_words);
            let password = Zeroizing::new(request.password);
            self.wallet_service
                .restore_wallet(&seed_words, &password)
                .await
                .map_err(|e| status_from(&e))?;

            Ok(RestoreWalletResponse {
                success: true,
                imported_keys_restored: false,
            })
        })
        .await
    }

    #[instrument(skip_all)]
    async fn change_password(
        &self,
        request: Request<ChangePasswordRequest>,
    ) -> Result<Response<ChangePasswordResponse>> {
        handle_request_async(request, |request| async move {
            let old_password = Zeroizing::new(request.old_password);
            let new_password = Zeroizing::new(request.new_password);
            self.wallet_service
                .change_password(&old_password, &new_password)
                .await
                .map_err(|e| status_from(&e))?;

            Ok(ChangePasswordResponse { success: true })
        })
        .await
    }
}

impl From<WalletChange> for bmp_wallet::WalletEvent {
    fn from(change: WalletChange) -> Self {
        Self {
            sequence: change.sequence,
            balance_changed: change.balance_changed,
            transactions_changed: change.transactions_changed,
            utxos_changed: change.utxos_changed,
            balance: Some(GetBalanceResponse::from_balances(
                &change.available,
                &change.locked,
            )),
            tip_height: change.tip_height,
        }
    }
}

/// Maps a wallet-layer error onto its reason (ADR-0009 D3), which fixes the gRPC code: using the
/// wallet before opening it is `WALLET_NOT_OPEN`, a wrong password `WRONG_PASSWORD`, a new
/// password breaking the password rules `WEAK_PASSWORD` (its description tells the user how to
/// fix it), seed words that are no BIP39 mnemonic `INVALID_REQUEST`, and an error of no known
/// type the daemon's own `INTERNAL_ERROR`.
///
/// The description is the typed error's own text, never the `anyhow` context around it, which
/// can name the wallet's directory. An error that is the daemon's own is logged in full
/// here and described by its reason only.
pub(crate) fn status_from(error: &anyhow::Error) -> Status {
    let (failure, txid) = wallet_failure(error);
    let status = Status::from(failure);
    match txid {
        Some(txid) => with_failed_txid(status, txid),
        None => status,
    }
}

fn wallet_failure(error: &anyhow::Error) -> (DaemonError, Option<Txid>) {
    let failure = if let Some(e) = error.downcast_ref::<WalletNotOpen>() {
        DaemonError::new(Reason::WalletNotOpen, e.to_string())
    } else if is_invalid_password(error) {
        DaemonError::new(Reason::WrongPassword, InvalidPassword.to_string())
    } else if let Some(e) = error.downcast_ref::<WeakPassword>() {
        // The rules in plain English, meant for the user's eyes.
        DaemonError::new(Reason::WeakPassword, e.to_string())
    } else if let Some(e) = error.downcast_ref::<SendWaitExpired>() {
        DaemonError::new(Reason::DaemonNotReady, e.to_string())
    } else if let Some(e) = error.downcast_ref::<PaymentHeld>() {
        // The daemon retries the store load and the coin steps; the client sends the payment
        // again. The text tells the cases apart.
        DaemonError::new(Reason::DaemonNotReady, e.to_string())
    } else if let Some(e) = error.downcast_ref::<NoChainSource>() {
        DaemonError::new(Reason::IllegalState, e.to_string())
    } else if let Some(e) = error.downcast_ref::<InvalidSeedWords>() {
        // What is wrong with the words (a position, the count, the checksum), never a word.
        DaemonError::new(Reason::InvalidRequest, format!("{e}: {}", e.0)).with_field("seedWords")
    } else if let Some(e) = error.downcast_ref::<ParseError>() {
        // A malformed address, or one for another network: the client's fault, not ours.
        DaemonError::new(Reason::InvalidRequest, format!("invalid address: {e}"))
            .with_field("address")
    } else if let Some(failed) = error.downcast_ref::<BroadcastFailed>() {
        warn!(txid = %failed.txid, "{failed}");
        let failure = DaemonError::new(Reason::BroadcastFailed, failed.description());
        return (failure.with_txid(&failed.txid), Some(failed.txid));
    } else if let Some(failed) = error.downcast_ref::<RecordFailed>() {
        error!(txid = %failed.txid, "{failed}");
        let failure = DaemonError::new(Reason::RecordFailed, failed.description());
        return (failure.with_txid(&failed.txid), Some(failed.txid));
    } else if let Some(rejected) = error.downcast_ref::<BroadcastRejected>() {
        warn!(txid = %rejected.txid, "{rejected}");
        let reason = if rejected.is_node_warming_up() {
            Reason::ChainBackendUnavailable
        } else {
            Reason::BroadcastRejected
        };
        let failure = DaemonError::new(reason, rejected.description());
        return (failure.with_txid(&rejected.txid), Some(rejected.txid));
    } else if let Some(e) = error.downcast_ref::<RebroadcastError>() {
        match e {
            RebroadcastError::AlreadyInUtxoSet(_) => {
                DaemonError::new(Reason::TxAlreadyConfirmed, e.to_string())
            }
            // The node may have taken any of them.
            RebroadcastError::Failed {
                failed, broadcast, ..
            } => {
                warn!(txid = %failed, "{e}");
                let failure = DaemonError::new(
                    Reason::BroadcastFailed,
                    format!("broadcasting {failed} failed after broadcasting {broadcast:?}"),
                );
                return (failure.with_txid(failed), Some(*failed));
            }
        }
    } else if let Some(e) = error.downcast_ref::<WalletErrorKind>() {
        let reason = wallet_reason(e);
        if class(reason).1 == Outcome::MaybeApplied {
            error!("Wallet operation failed: {error:#}");
            DaemonError::new(reason, "the wallet operation failed")
        } else {
            DaemonError::new(reason, e.to_string())
        }
    } else {
        error!("Wallet operation failed: {error:#}");
        DaemonError::new(Reason::InternalError, "the wallet operation failed")
    };
    (failure, None)
}

fn with_failed_txid(mut status: Status, txid: Txid) -> Status {
    if let Ok(value) = txid
        .to_string()
        .parse::<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>()
    {
        status
            .metadata_mut()
            .insert("x-broadcast-failed-txid", value);
    }
    status
}

/// Whether `error` is a wrong wallet password, whichever layer caught it: the service, checking
/// a password itself ([`InvalidPassword`]), or the wallet, when a load or re-key was refused
/// ([`WalletErrorKind::InvalidPassword`], which wraps the same error).
fn is_invalid_password(error: &anyhow::Error) -> bool {
    error.downcast_ref::<InvalidPassword>().is_some()
        || matches!(
            error.downcast_ref::<WalletErrorKind>(),
            Some(WalletErrorKind::InvalidPassword)
        )
}

/// The wallet recorded the payment but broadcasting it failed. The outcome is unknown: the node
/// may have accepted it. The transaction stays tracked and its inputs stay unavailable until it
/// is rebroadcast and confirms, or the user abandons it. A payment the node refused whose record
/// could not be taken back is reported so too, as it is still recorded.
#[derive(Debug, Error)]
#[error("{}: {source}", self.description())]
pub struct BroadcastFailed {
    pub txid: Txid,
    #[source]
    pub source: ChainApiError,
}

impl BroadcastFailed {
    /// Without the backend's error, whose text can name the node's URL or a local path.
    pub fn description(&self) -> String {
        format!(
            "transaction {} was recorded by the wallet but broadcasting it failed (it may still \
             have reached the network; use RebroadcastTransaction or AbandonTransaction)",
            self.txid
        )
    }
}

/// The node did not take the transaction, so the wallet does not hold it: a trade tx is not
/// recorded, and the record of a payment is taken back. Its inputs are as before it. A retry can
/// succeed once the cause is gone (a node still starting up, a fee floor, a parent the node does
/// not know yet), but never for an invalid signature.
#[derive(Debug, Error)]
#[error("transaction {txid} was refused by the node and not recorded: {source}")]
pub struct BroadcastRejected {
    pub txid: Txid,
    #[source]
    pub source: ChainApiError,
}

impl BroadcastRejected {
    /// With the node's own reject reason, which tells the user what to fix, but nothing of a
    /// transport error, whose text can name the node's URL.
    pub fn description(&self) -> String {
        let refused = format!(
            "transaction {} was refused by the node and not recorded",
            self.txid
        );
        match rpc_error_message(&self.source) {
            Some(why) => format!("{refused}: {why}"),
            None => refused,
        }
    }

    /// Whether the node refused only because it is still starting up, so the same transaction
    /// is worth retrying shortly.
    pub fn is_node_warming_up(&self) -> bool {
        rpc_error_code(&self.source) == Some(RPC_IN_WARMUP)
    }
}

/// The node took a trade transaction, or may have, but the wallet failed to record it. It may
/// be on the network. Publishing the same transaction again is safe and records it.
#[derive(Debug, Error)]
#[error("{}: {source}", self.description())]
pub struct RecordFailed {
    pub txid: Txid,
    #[source]
    pub source: WalletErrorKind,
}

impl RecordFailed {
    /// Without the wallet's error, whose text can name the wallet's directory.
    pub fn description(&self) -> String {
        format!(
            "transaction {} was sent to the node, but the wallet failed to record it (it may be \
             on the network; publishing it again is safe)",
            self.txid
        )
    }
}

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum RebroadcastError {
    #[error("broadcasting {failed} failed after broadcasting {broadcast:?}: {source}")]
    Failed {
        failed: Txid,
        broadcast: Vec<Txid>,
        #[source]
        source: ChainApiError,
    },
    /// Bitcoin Core reports the transaction's outputs are already in the UTXO set, which means
    /// it is almost certainly confirmed. The wallet just hasn't synced that yet.
    #[error(
        "transaction {0} is already in the node's UTXO set; it is probably confirmed, so wait for the wallet to sync"
    )]
    AlreadyInUtxoSet(Txid),
}

/// Bitcoin Core's `RPC_VERIFY_ALREADY_IN_UTXO_SET`.
const RPC_VERIFY_ALREADY_IN_UTXO_SET: i32 = -27;
/// Bitcoin Core's `RPC_IN_WARMUP`: the node is still loading and answers every call with it.
const RPC_IN_WARMUP: i32 = -28;

/// The JSON-RPC error code the node answered with, if it answered with one.
fn rpc_error_code(error: &ChainApiError) -> Option<i32> {
    rpc_error(error).map(|rpc| rpc.code)
}

/// The message of the node's RPC error answer, if the node answered with one.
fn rpc_error_message(error: &ChainApiError) -> Option<&str> {
    rpc_error(error).map(|rpc| rpc.message.as_str())
}

fn rpc_error(
    error: &ChainApiError,
) -> Option<&bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::error::RpcError> {
    use bdk_bitcoind_rpc::bitcoincore_rpc::Error as CoreError;
    use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::error::Error as JsonRpcError;

    let ChainApiError::Backend(inner) = error else {
        return None;
    };
    match inner.downcast_ref::<CoreError>() {
        Some(CoreError::JsonRpc(JsonRpcError::Rpc(rpc))) => Some(rpc),
        _ => None,
    }
}

fn is_already_in_utxo_set(error: &ChainApiError) -> bool {
    rpc_error_code(error) == Some(RPC_VERIFY_ALREADY_IN_UTXO_SET)
}

/// Whether the node definitely did not take the transaction: it answered with an RPC error, or
/// refused the call for its credentials before reading it. After any other transport error the
/// outcome is unknown. That includes a refused connection, as the RPC client resends a request
/// on a fresh connection when reading the reply fails, so the node may have had the first one.
///
/// This is broader than the chain engine's `Invalid`, which is consensus failures only: a policy
/// refusal (a fee below the mempool minimum, a too long chain) counts here, so `PublishDepositTx`
/// forgets such a deposit and `SendToAddress` takes back such a payment, and the client retries,
/// while the engine keeps resubmitting a tx it queued itself.
fn is_rejected_by_node(error: &ChainApiError) -> bool {
    use bdk_bitcoind_rpc::bitcoincore_rpc::Error as CoreError;
    use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::error::Error as JsonRpcError;
    use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::simple_http::Error as HttpError;

    if rpc_error_code(error).is_some() {
        return true;
    }
    let ChainApiError::Backend(inner) = error else {
        return false;
    };
    match inner.downcast_ref::<CoreError>() {
        Some(CoreError::JsonRpc(JsonRpcError::Transport(transport))) => matches!(
            transport.downcast_ref::<HttpError>(),
            // Unauthorized or Forbidden: Bitcoin Core checks these before running the call.
            Some(HttpError::HttpErrorCode(401 | 403))
        ),
        _ => false,
    }
}

/// Whether the node judged the tx, for [`CoreThenPeersChainApi`]: it answered the call with an
/// RPC error. Of the refusals of [`is_rejected_by_node`], a node still starting up (-28) and one
/// that refused the credentials (HTTP 401 or 403) read nothing of the tx.
fn is_verdict_of_node(error: &ChainApiError) -> bool {
    rpc_error_code(error).is_some_and(|code| code != RPC_IN_WARMUP)
}

/// Creates the wallet directory and any missing parent owner-only (0700 on Unix), so that
/// it is not listable by others until the wallet tightens it at its first open. An existing
/// directory keeps its mode here.
fn create_wallet_dir(dir: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::DirBuilderExt as _;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(dir)
}

const ABANDON_WARNING: &str = "The transaction was abandoned in this wallet only. It was not \
cancelled on the network and may still confirm. If you make another payment with different \
funds, you could end up paying the same recipient twice.";

// Conversions from the `wallet` crate's transport-agnostic views to the generated protobuf types.

impl From<Balance> for GetBalanceResponse {
    fn from(value: Balance) -> Self {
        let locked = Balance::default();
        Self::from_balances(&value, &locked)
    }
}

impl GetBalanceResponse {
    fn from_balances(available: &Balance, locked: &Balance) -> Self {
        let total = available.clone() + locked.clone();
        Self {
            // bisq2 reads only `balance`; keep it the trusted-spendable amount that is actually
            // available for a new transaction, excluding locked outputs.
            balance: available.trusted_spendable().to_sat(),
            // These four fields come from `total`, so they include locked outputs and describe
            // the complete holdings rather than the filtered available balance.
            confirmed: total.confirmed.to_sat(),
            trusted_pending: total.trusted_pending.to_sat(),
            untrusted_pending: total.untrusted_pending.to_sat(),
            immature: total.immature.to_sat(),
            // `total()` intentionally includes every balance category, including immature and
            // untrusted-pending locked outputs.
            locked: locked.total().to_sat(),
        }
    }
}

impl From<PubAddressInfo> for bmp_wallet::PubAddressInfo {
    fn from(value: PubAddressInfo) -> Self {
        Self {
            address: value.address.to_string(),
        }
    }
}

impl TryFrom<bmp_wallet::PubAddressInfo> for Address<NetworkUnchecked> {
    type Error = ParseError;

    /// Parses the address without checking its network: the transport layer doesn't know which
    /// one the wallet is on, so the result stays unchecked until
    /// [`BmpWalletService::send_to_address`] ties it to the open wallet.
    fn try_from(value: bmp_wallet::PubAddressInfo) -> std::result::Result<Self, Self::Error> {
        value.address.parse()
    }
}

impl From<UtxoInfo> for bmp_wallet::Utxo {
    fn from(value: UtxoInfo) -> Self {
        Self {
            tx_id: value.tx_id.to_string(),
            vout: value.vout,
            amount: value.amount.to_sat(),
            address: value.address.map(Into::into),
            num_confirmations: value.num_confirmations,
            is_locked: value.is_locked,
        }
    }
}

impl From<TxOutputInfo> for bmp_wallet::TransactionOutput {
    fn from(value: TxOutputInfo) -> Self {
        Self {
            value: value.value.to_sat(),
            address: value.address.map(Into::into),
            script_pub_key: value.script_pubkey.into_bytes(),
        }
    }
}

impl From<TxInfo> for bmp_wallet::Transaction {
    fn from(value: TxInfo) -> Self {
        Self {
            tx_id: value.tx_id.to_string(),
            inputs: value
                .inputs
                .into_iter()
                .map(|input| bmp_wallet::TransactionInput {
                    prev_out_tx_id: input.prev_out_tx_id.to_string(),
                    // Proto uses int32/int64 here (bisq2's choice, to match Java's signed
                    // types), so widen rather than truncate.
                    prev_out_index: i32::try_from(input.prev_out_index).unwrap_or(-1),
                    sequence_number: i64::from(input.sequence),
                    script_sig: input.script_sig.into_bytes(),
                    witness: input.witness,
                })
                .collect(),
            outputs: value.outputs.into_iter().map(Into::into).collect(),
            lock_time: u64::from(value.lock_time),
            block_height: value.block_height.unwrap_or_default(),
            // Seconds since the epoch, which is how bisq2's `Transaction.fromProto` decodes it.
            date: value.timestamp.unwrap_or_default(),
            num_confirmations: value.num_confirmations,
            amount: value.amount.to_sat(),
            incoming: value.incoming,
        }
    }
}

#[cfg(test)]
mod tests {
    mod split_sync;

    use std::collections::VecDeque;
    use std::sync::mpsc;
    use std::time::Duration;

    use ::wallet::error::ChainDataSourceError;
    use ::wallet::persisted::{BMPWalletPersister as _, DBStorage};
    use ::wallet::utils::derive_key_from_password;
    use bdk_wallet::PersistedWallet;
    use bdk_wallet::bitcoin::Network;
    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::error::CreateTxError;
    use bdk_wallet::rusqlite::Connection;
    use futures_util::FutureExt as _;
    use tempfile::tempdir;

    use super::*;

    /// A `ChainDataSource` that does nothing, so tests can exercise the service without a chain.
    struct NoopChainDataSource;

    impl ChainDataSource for NoopChainDataSource {
        #[expect(
            clippy::unused_async_trait_impl,
            reason = "the ChainDataSource trait requires an async method"
        )]
        async fn sync(
            &self,
            _persister: Vec<&mut PersistedWallet<impl wallet::persisted::BMPWalletPersister>>,
        ) -> Result<(), ChainDataSourceError> {
            Ok(())
        }
    }

    impl ScanSource for NoopChainDataSource {
        #[expect(
            clippy::unused_async_trait_impl,
            reason = "the ScanSource trait requires an async method"
        )]
        async fn scan(
            &self,
            wallets: Vec<&mut bdk_wallet::Wallet>,
        ) -> (
            Vec<Vec<bdk_wallet::Update>>,
            Result<(), ChainDataSourceError>,
        ) {
            (wallets.iter().map(|_| Vec::new()).collect(), Ok(()))
        }
    }

    /// A broadcaster for tests that must fail before anything is broadcast.
    struct UnreachableBroadcaster;

    impl ChainApi for UnreachableBroadcaster {
        fn transaction_broadcast(&self, _tx: &Transaction) -> Result<Txid, ChainApiError> {
            Err(ChainApiError::backend(std::io::Error::other(
                "nothing should have been broadcast",
            )))
        }
    }

    const REGTEST_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    const MAINNET_ADDRESS: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    /// Passwords following the wallet's password rules.
    const PASSWORD: &str = "S3cret!!";
    const NEW_PASSWORD: &str = "Hunter#2";

    /// A regtest address as the wallet itself would hand it out.
    fn address_info(address: &str) -> PubAddressInfo {
        let address = address
            .parse::<Address<NetworkUnchecked>>()
            .unwrap()
            .require_network(Network::Regtest)
            .unwrap();
        PubAddressInfo { address }
    }

    fn service() -> (tempfile::TempDir, BMPWalletServiceImpl<NoopChainDataSource>) {
        let dir = tempdir().unwrap();
        let service = BMPWalletServiceImpl::new(dir.path(), Network::Regtest);
        (dir, service)
    }

    async fn open_service() -> (tempfile::TempDir, BMPWalletServiceImpl<NoopChainDataSource>) {
        let (dir, service) = service();
        service.open_or_create_wallet(PASSWORD).await.unwrap();
        (dir, service)
    }

    /// Trades take addresses and multisig keys through the service's wallet lock, concurrently
    /// with each other and with the GUI, and never get an index another trade or the GUI got.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_trades_and_the_gui_never_share_an_index() {
        let (_dir, service) = open_service().await;
        let service = Arc::new(service);
        let secp = bdk_wallet::bitcoin::secp256k1::Secp256k1::verification_only();
        let trades = (0..8)
            .map(|_| {
                let service = Arc::clone(&service);
                let secp = secp.clone();
                tokio::spawn(async move {
                    let mut taken = Vec::new();
                    for _ in 0..10 {
                        let mut wallet = TradeWallet::lock(&*service).await.unwrap();
                        taken.push(wallet.new_address().unwrap());
                        // A multisig key is the internal key of an external index, whose
                        // address is the key's tweak without a script tree.
                        let key = wallet.new_internal_key().unwrap();
                        taken.push(Address::p2tr(&secp, key, None, Network::Regtest));
                    }
                    taken
                })
            })
            .collect::<Vec<_>>();
        let gui = {
            let service = Arc::clone(&service);
            tokio::spawn(async move {
                let mut shown = Vec::new();
                for _ in 0..80 {
                    shown.push(service.unused_address().await.unwrap().address);
                }
                shown
            })
        };

        let mut held = std::collections::BTreeSet::new();
        for trade in trades {
            for address in trade.await.unwrap() {
                assert!(
                    held.insert(address.to_string()),
                    "{address} handed out twice"
                );
            }
        }
        assert_eq!(held.len(), 160);
        for address in gui.await.unwrap() {
            assert!(
                !held.contains(&address.to_string()),
                "the GUI showed {address}, which a trade holds"
            );
        }
    }

    #[test]
    fn poll_period_has_a_positive_minimum() {
        let (dir, service) = service();
        let service = service.with_poll_period(Duration::ZERO);
        let _dir = dir;

        assert_eq!(service.poll_period, MIN_POLL_PERIOD);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn operations_before_open_are_refused() {
        let (_dir, service) = service();

        assert!(!service.is_ready(), "no wallet open, so not ready");

        let err = service.unused_address().await.unwrap_err();
        assert!(
            err.downcast_ref::<WalletNotOpen>().is_some(),
            "expected WalletNotOpen, got: {err}"
        );
        assert!(service.full_balance().await.is_err());
        assert!(service.seed_words(PASSWORD).await.is_err());
        assert!(service.transactions().await.is_err());
        assert!(service.utxos().await.is_err());
        assert!(service.wallet_addresses().await.is_err());
        assert!(
            service
                .change_password(PASSWORD, NEW_PASSWORD)
                .await
                .is_err()
        );    
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn reports_whether_the_wallet_exists_and_is_open() {
        // A wallet directory that hasn't been created yet: no wallet, nothing open.
        let dir = tempdir().unwrap();
        let wallet_dir = dir.path().join("wallet");
        let service =
            BMPWalletServiceImpl::<NoopChainDataSource>::new(&wallet_dir, Network::Regtest);
        assert!(
            !service.wallet_exists().unwrap(),
            "no wallet directory, so no wallet"
        );
        assert!(!service.is_open());
        assert!(!service.is_ready());

        // Creating the wallet makes it exist and leaves it open.
        service.open_or_create_wallet(PASSWORD).await.unwrap();
        assert!(service.wallet_exists().unwrap());
        assert!(service.is_open());
        assert!(service.is_ready());

        // A fresh service on the same directory sees the wallet, closed, before any password
        // has been sent.
        let reloaded =
            BMPWalletServiceImpl::<NoopChainDataSource>::new(&wallet_dir, Network::Regtest);
        assert!(
            reloaded.wallet_exists().unwrap(),
            "the closed wallet must still be seen"
        );
        assert!(!reloaded.is_open());
        assert!(!reloaded.is_ready());

        // A refused open leaves the wallet closed.
        assert!(reloaded.open_or_create_wallet(NEW_PASSWORD).await.is_err());
        assert!(!reloaded.is_open());

        reloaded.open_or_create_wallet(PASSWORD).await.unwrap();
        assert!(reloaded.wallet_exists().unwrap());
        assert!(reloaded.is_open());
        assert!(reloaded.is_ready());

        // With a chain data source, an open wallet isn't ready until its first sync, which is
        // what `is_open` tells apart from a wallet that hasn't been opened.
        let syncing = BMPWalletServiceImpl::new(&wallet_dir, Network::Regtest)
            .with_chain_data_source(NoopChainDataSource);
        syncing.open_or_create_wallet(PASSWORD).await.unwrap();
        assert!(syncing.is_open());
        assert!(!syncing.is_ready(), "no sync has run yet");
    }

    /// The wallet directory, and a parent it creates with it, are owner-only from their
    /// creation, before the wallet's first open tightens them.
    #[cfg(unix)]
    #[test]
    fn the_wallet_dir_is_created_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempdir().unwrap();
        let wallet_dir = dir.path().join("data").join("wallet");
        create_wallet_dir(&wallet_dir).unwrap();
        for created in [wallet_dir.parent().unwrap(), wallet_dir.as_path()] {
            let mode = fs::metadata(created).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", created.display());
        }
    }

    /// The owner-only rule through the daemon's own path: the `--wallet-dir` it creates, and one an
    /// earlier version left readable, end up owner-only with every file in them. Each mode change
    /// is logged once, with the path and both modes, and an open that changes nothing logs nothing.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn the_wallet_dir_and_its_files_are_owner_only() {
        use std::collections::BTreeSet;
        use std::os::unix::fs::PermissionsExt as _;
        use std::path::Path;
        let modes = |dir: &Path| -> Vec<(String, u32)> {
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            let mut modes = vec![(".".to_owned(), mode(dir))];
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().to_string_lossy().into_owned();
                modes.push((name, mode(&entry.path())));
            }
            modes
        };
        let assert_owner_only = |dir: &Path| {
            let modes = modes(dir);
            assert!(modes.len() > 2, "the database and its salt: {modes:?}");
            for (name, mode) in &modes {
                let expected = if name == "." { 0o700 } else { 0o600 };
                assert_eq!(*mode, expected, "{name} in {modes:?}");
            }
        };
        let log = crate::protocol::trade_tests::CapturedLog::global();
        // The mode change warnings about `dir` and its files, by name ("." for `dir`), from the
        // log of the whole process. An event's fields are logged together, the message first.
        let warnings = |dir: &Path| -> BTreeSet<(String, String)> {
            let log = log.contents();
            let lines: Vec<&str> = log.lines().collect();
            let mut warnings = BTreeSet::new();
            for pair in lines.windows(2) {
                let Some(path) = pair[1].strip_prefix("path=").map(Path::new) else {
                    continue;
                };
                let Ok(name) = path.strip_prefix(dir) else {
                    continue;
                };
                let name = name.to_string_lossy();
                let name = if name.is_empty() { "." } else { &name };
                let Some(message) = pair[0]
                    .strip_prefix("message=")
                    .filter(|m| m.starts_with("Made a wallet path owner-only"))
                else {
                    continue;
                };
                assert!(
                    warnings.insert((name.to_owned(), message.to_owned())),
                    "one warning per change: {name} {message}"
                );
            }
            warnings
        };
        let open = |wallet_dir: &Path| {
            BMPWalletServiceImpl::<NoopChainDataSource>::new(wallet_dir, Network::Regtest)
        };
        let dir = tempdir().unwrap();
        let wallet_dir = dir.path().join("wallet");
        let service = open(&wallet_dir);
        service.open_or_create_wallet(PASSWORD).await.unwrap();
        drop(service);
        assert_owner_only(&wallet_dir);
        assert_eq!(warnings(&wallet_dir), BTreeSet::new(), "nothing changed");

        let mut expected = BTreeSet::from([(
            ".".to_owned(),
            "Made a wallet path owner-only: mode 755 is now 700.".to_owned(),
        )]);
        for entry in fs::read_dir(&wallet_dir).unwrap() {
            let entry = entry.unwrap();
            fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o644)).unwrap();
            expected.insert((
                entry.file_name().to_string_lossy().into_owned(),
                "Made a wallet path owner-only: mode 644 is now 600.".to_owned(),
            ));
        }
        fs::set_permissions(&wallet_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let reopened = open(&wallet_dir);
        reopened.open_or_create_wallet(PASSWORD).await.unwrap();
        drop(reopened);
        assert_owner_only(&wallet_dir);
        assert_eq!(warnings(&wallet_dir), expected, "a warning for each change");

        let again = open(&wallet_dir);
        again.open_or_create_wallet(PASSWORD).await.unwrap();
        assert_eq!(
            warnings(&wallet_dir),
            expected,
            "no warning without a change"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn forwards_queries_to_the_wallet() {
        let (_dir, service) = open_service().await;

        assert!(
            service.is_ready(),
            "no chain data source, so the wallet is ready as soon as it is open"
        );
        assert_eq!(service.full_balance().await.unwrap().total().to_sat(), 0);
        assert_eq!(service.seed_words(PASSWORD).await.unwrap().len(), 24);
        assert_eq!(service.transactions().await.unwrap().len(), 0);
        assert_eq!(service.utxos().await.unwrap().len(), 0);

        // Revealing an address must show up in the address list.
        assert_eq!(service.wallet_addresses().await.unwrap().len(), 0);
        let address = service.unused_address().await.unwrap();
        assert!(service.wallet_addresses().await.unwrap().contains(&address));

        // Asking again hands out a fresh address, distinct from the one just handed out.
        let next_address = service.unused_address().await.unwrap();
        assert_ne!(next_address, address);
        assert!(
            service
                .wallet_addresses()
                .await
                .unwrap()
                .contains(&next_address)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn open_is_idempotent_but_checks_the_password() {
        let (dir, service) = service();

        service.open_or_create_wallet(PASSWORD).await.unwrap();
        let seed = service.seed_words(PASSWORD).await.unwrap();

        // The seed is only revealed to the holder of the password.
        let err = service.seed_words("wrong").await.unwrap_err();
        assert!(
            is_invalid_password(&err),
            "expected InvalidPassword, got: {err}"
        );

        // Re-opening with the right password is a no-op; a wrong one is rejected.
        service.open_or_create_wallet(PASSWORD).await.unwrap();
        let err = service.open_or_create_wallet("wrong").await.unwrap_err();
        assert!(
            is_invalid_password(&err),
            "expected InvalidPassword, got: {err}"
        );

        // A fresh service on the same directory must load the persisted wallet, not create a
        // new one — and only for the holder of the password. A wrong password that follows the
        // rules gets as far as the wallet, whose own refusal must come out the same way.
        let reloaded =
            BMPWalletServiceImpl::<NoopChainDataSource>::new(dir.path(), Network::Regtest);
        let err = reloaded
            .open_or_create_wallet(NEW_PASSWORD)
            .await
            .unwrap_err();
        assert!(
            is_invalid_password(&err),
            "a wrong password must not open (or overwrite!) the existing wallet, got: {err}"
        );
        assert_eq!(status_from(&err).code(), tonic::Code::PermissionDenied);
        reloaded.open_or_create_wallet(PASSWORD).await.unwrap();
        assert_eq!(reloaded.seed_words(PASSWORD).await.unwrap(), seed);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn open_recreates_a_wallet_when_only_its_seed_was_persisted() {
        let dir = tempdir().unwrap();
        let storage = DBStorage::File(dir.path().to_path_buf());
        let salt = storage.persist_salt(BMPWallet::DB_NAME).unwrap();
        let mut db = storage.open(BMPWallet::DB_NAME).unwrap();
        let key = derive_key_from_password(&PASSWORD.parse().unwrap(), &salt).unwrap();
        db.pragma_update(None, "key", key.as_str()).unwrap();

        Connection::init(
            &mut db,
            BMPWallet::IMPORTED_KEYS_TABLE_NAME,
            BMPWallet::SEEDS_TABLE_NAME,
        )
        .unwrap();
        let seed_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        Connection::persist_seed_phrase(&mut db, BMPWallet::SEEDS_TABLE_NAME, seed_phrase).unwrap();
        drop(db);

        // The seed is durable, but wallet creation is simulated as having failed before BDK
        // could persist its wallet record. Reopening must recreate that wallet from the seed.
        let reopened =
            BMPWalletServiceImpl::<NoopChainDataSource>::new(dir.path(), Network::Regtest);
        reopened.open_or_create_wallet(PASSWORD).await.unwrap();
        assert!(reopened.is_ready());
        assert_eq!(
            reopened.seed_words(PASSWORD).await.unwrap().join(" "),
            seed_phrase
        );
        // Recreated from the seed, it is a restore whose recovery has not run, which hands out
        // no address, and with no chain data source never will.
        let refused = reopened.unused_address().await.unwrap_err();
        assert_eq!(
            reason_and_outcome(&refused),
            (Reason::IllegalState, error::Outcome::NotAppliedPermanent)
        );
    }

    /// Without a chain data source no sync recovers a wallet that has not synced, reloaded or
    /// restored, so `GetUnusedAddress` and `SendToAddress` refuse it as not applied and permanent,
    /// with a text that names `--wallet-peer`. With a source the refusal stays retryable
    /// (`a_restore_whose_first_sync_failed_hands_out_no_address_until_a_sync_recovers_it`).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_wallet_that_no_sync_can_recover_refuses_addresses_and_payments_for_good() {
        let (dir, created) = open_service().await;
        let words = created.seed_words(PASSWORD).await.unwrap();
        drop(created);
        let reloaded =
            BMPWalletServiceImpl::<NoopChainDataSource>::new(dir.path(), Network::Regtest)
                .with_broadcaster(Arc::new(UnreachableBroadcaster));
        reloaded.open_or_create_wallet(PASSWORD).await.unwrap();
        let (_restored_dir, restored) = service();
        let restored = restored.with_broadcaster(Arc::new(UnreachableBroadcaster));
        restored.restore_wallet(&words, PASSWORD).await.unwrap();

        for (what, service) in [("reloaded", &reloaded), ("restored", &restored)] {
            assert!(service.is_ready(), "{what}");
            let address = service.unused_address().await.unwrap_err();
            let payment = service
                .send_to_address(
                    PASSWORD,
                    REGTEST_ADDRESS.parse().unwrap(),
                    Amount::from_sat(1_000),
                    None,
                )
                .await
                .unwrap_err();
            for refused in [address, payment] {
                assert_eq!(
                    reason_and_outcome(&refused),
                    (Reason::IllegalState, error::Outcome::NotAppliedPermanent),
                    "{what}: {refused:#}"
                );
                let status = status_from(&refused);
                assert!(
                    status.message().contains("--wallet-peer"),
                    "{what}: {status}"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn seed_words_fails_for_a_corrupt_persisted_seed() {
        let dir = tempdir().unwrap();
        let created =
            BMPWalletServiceImpl::<NoopChainDataSource>::new(dir.path(), Network::Regtest);
        created.open_or_create_wallet(PASSWORD).await.unwrap();
        drop(created);

        let storage = DBStorage::File(dir.path().to_path_buf());
        let salt = storage.load_salt(BMPWallet::DB_NAME).unwrap();
        let mut db = storage.open(BMPWallet::DB_NAME).unwrap();
        let key = derive_key_from_password(&PASSWORD.parse().unwrap(), &salt).unwrap();
        db.pragma_update(None, "key", key.as_str()).unwrap();
        db.execute(&format!("DELETE FROM {}", BMPWallet::SEEDS_TABLE_NAME), [])
            .unwrap();
        Connection::persist_seed_phrase(
            &mut db,
            BMPWallet::SEEDS_TABLE_NAME,
            "abandon abandon abandon",
        )
        .unwrap();
        drop(db);

        let reopened =
            BMPWalletServiceImpl::<NoopChainDataSource>::new(dir.path(), Network::Regtest);
        reopened.open_or_create_wallet(PASSWORD).await.unwrap();

        let error = reopened.seed_words(PASSWORD).await.unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<WalletErrorKind>(),
                Some(WalletErrorKind::Mnemonic(_))
            ),
            "unexpected error: {error:#}"
        );
        assert!(!format!("{error:#}").contains("abandon"));
    }
    
    #[tokio::test(flavor = "multi_thread")]
    async fn creating_a_wallet_requires_an_acceptable_password() {
        let (dir, service) = service();

        for weak in ["", "short", "no digits or symbols"] {
            let err = service.open_or_create_wallet(weak).await.unwrap_err();
            assert!(
                err.downcast_ref::<WeakPassword>().is_some(),
                "{weak:?} must be rejected as a weak password, got: {err}"
            );
            assert_eq!(
                err.to_string(),
                Password::REQUIREMENTS,
                "the user must be told how to make an acceptable password"
            );
        }
        assert!(
            !dir.path().join(BMPWallet::DB_NAME).exists(),
            "a rejected password must not leave a wallet behind"
        );
        assert!(service.unused_address().await.is_err(), "still not open");

        service.open_or_create_wallet(PASSWORD).await.unwrap();
        assert_eq!(service.seed_words(PASSWORD).await.unwrap().len(), 24);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn change_password_round_trips() {
        let (_dir, service) = open_service().await;

        service
            .change_password(PASSWORD, NEW_PASSWORD)
            .await
            .unwrap();
        // Re-opening the open wallet checks the password in force, which shows which one it is.
        service.open_or_create_wallet(NEW_PASSWORD).await.unwrap();
        assert!(service.open_or_create_wallet(PASSWORD).await.is_err());
        // The seed must still be readable through the rotated key, and only with the new password.
        assert_eq!(service.seed_words(NEW_PASSWORD).await.unwrap().len(), 24);
        assert!(service.seed_words(PASSWORD).await.is_err());

        // The old password follows the rules but is no longer in force, so it gets as far as the
        // wallet, whose own refusal must come out as a wrong password too.
        let err = service
            .change_password(PASSWORD, "Other#Pw1")
            .await
            .unwrap_err();
        assert!(
            is_invalid_password(&err),
            "wrong password must be rejected, got: {err}"
        );
        assert_eq!(status_from(&err).code(), tonic::Code::PermissionDenied);
        service
            .open_or_create_wallet(NEW_PASSWORD)
            .await
            .expect("a failed change must leave the password as it was");

        // The wallet is always password-protected: a new password breaking the rules, the empty
        // one included, is refused and the current one stays in force.
        for weak in ["", "short", "all lowercase 1!"] {
            let err = service
                .change_password(NEW_PASSWORD, weak)
                .await
                .unwrap_err();
            assert!(
                err.downcast_ref::<WeakPassword>().is_some(),
                "{weak:?} must be rejected as a weak password, got: {err}"
            );
        }
        service.open_or_create_wallet(NEW_PASSWORD).await.unwrap();

        // Changing back is a change like any other.
        service
            .change_password(NEW_PASSWORD, PASSWORD)
            .await
            .unwrap();
        service.open_or_create_wallet(PASSWORD).await.unwrap();
    }

    /// A connection to the wallet file in `dir` keyed by `password`, as another process would
    /// hold it, to make a re-key fail.
    fn wallet_file_connection(dir: &std::path::Path, password: &str) -> Connection {
        let salt = DBStorage::from(dir).load_salt(BMPWallet::DB_NAME).unwrap();
        let key = derive_key_from_password(&password.parse().unwrap(), &salt).unwrap();
        let conn = Connection::open(dir.join(BMPWallet::DB_NAME)).unwrap();
        conn.pragma_update(None, "key", key.as_str()).unwrap();
        conn
    }

    fn reason_and_outcome(failure: &anyhow::Error) -> (Reason, error::Outcome) {
        let detail = error::detail(&status_from(failure)).expect("a detail");
        (detail.reason(), detail.outcome())
    }

    /// Another connection holds an exclusive lock through the change, so neither key can be
    /// proven on the file: the wallet closes and is not ready, calls, the event stream and the
    /// trade side get `WALLET_NOT_OPEN`, and opening it again with the password the file is on
    /// brings it all back.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_password_change_of_unknown_outcome_closes_the_wallet_until_it_is_opened() {
        let (dir, service) = open_service().await;
        let blocker = wallet_file_connection(dir.path(), PASSWORD);
        blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();

        let err = service
            .change_password(PASSWORD, NEW_PASSWORD)
            .await
            .unwrap_err();
        drop(blocker);

        assert!(!service.is_open());
        assert!(!service.is_ready(), "a closed wallet is not ready");
        let not_open = |refused: anyhow::Error| {
            assert!(
                refused.downcast_ref::<WalletNotOpen>().is_some(),
                "{refused}"
            );
        };
        not_open(service.unused_address().await.unwrap_err());
        not_open(service.wallet_events().err().expect("no event stream"));
        not_open(
            TradeWallet::lock(&service)
                .await
                .err()
                .expect("no trade wallet"),
        );
        not_open(TradeWallet::trade_store_key(&service).await.unwrap_err());
        assert!(
            service.store_key().is_none(),
            "the kept trade store key is wiped with the wallet"
        );
        assert_eq!(
            reason_and_outcome(&err),
            (Reason::StoreFailure, error::Outcome::MaybeApplied),
            "{err}"
        );
        let wrong = service
            .open_or_create_wallet(NEW_PASSWORD)
            .await
            .unwrap_err();
        assert!(is_invalid_password(&wrong), "{wrong}");
        service.open_or_create_wallet(PASSWORD).await.unwrap();
        assert!(service.is_open());
        assert!(service.is_ready());
        assert_eq!(service.seed_words(PASSWORD).await.unwrap().len(), 24);
        drop(service.wallet_events().unwrap());
        drop(TradeWallet::lock(&service).await.unwrap());
        key_while_held(&service).await.unwrap();
        let staged = DBStorage::from(dir.path())
            .staged_salt_path(BMPWallet::DB_NAME)
            .unwrap();
        assert!(!staged.exists(), "the reopen removed the staged salt");
        service
            .change_password(PASSWORD, NEW_PASSWORD)
            .await
            .unwrap();
        service.open_or_create_wallet(NEW_PASSWORD).await.unwrap();
    }

    /// The trade store key of `service`, read while the trade side holds the wallet.
    async fn key_while_held(
        service: &BMPWalletServiceImpl<NoopChainDataSource>,
    ) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        let _held = TradeWallet::lock(service).await?;
        time::timeout(
            Duration::from_secs(5),
            TradeWallet::trade_store_key(service),
        )
        .await
        .map_err(|_| anyhow::anyhow!("the trade store key waits for the wallet"))?
    }

    /// The trade store key is kept from the open of the wallet on, so a sync that holds the
    /// wallet keeps no restart from opening the trade store. It is the key of the seed words
    /// after a create, a reopen and a restore alike.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_trade_store_key_is_read_without_waiting_for_the_wallet() {
        let (dir, service) = open_service().await;
        let created = key_while_held(&service).await.unwrap();
        let words = service.seed_words(PASSWORD).await.unwrap();
        drop(service);
        let reopened =
            BMPWalletServiceImpl::<NoopChainDataSource>::new(dir.path(), Network::Regtest);
        not_open_key(&reopened).await;
        reopened.open_or_create_wallet(PASSWORD).await.unwrap();
        assert_eq!(*key_while_held(&reopened).await.unwrap(), *created);
        let other_dir = tempdir().unwrap();
        let restored =
            BMPWalletServiceImpl::<NoopChainDataSource>::new(other_dir.path(), Network::Regtest);
        restored.restore_wallet(&words, PASSWORD).await.unwrap();
        assert_eq!(*key_while_held(&restored).await.unwrap(), *created);
    }

    /// The key is kept before the wallet counts as open, so a trade store load that follows the
    /// open, by a client that saw the wallet open, never finds it locked. The open is stopped
    /// at the key while the test holds the key's mutex: by then the wallet's state is out, and
    /// the wallet must not count as open yet.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_wallet_counts_as_open_only_once_its_trade_store_key_is_kept() {
        let (dir, service) = open_service().await;
        drop(service);
        let service = Arc::new(BMPWalletServiceImpl::<NoopChainDataSource>::new(
            dir.path(),
            Network::Regtest,
        ));
        let held = service.store_key();
        let asked = service.key_waits.load(Ordering::SeqCst);
        let opening = tokio::spawn({
            let service = Arc::clone(&service);
            async move { service.open_or_create_wallet(PASSWORD).await }
        });
        // The open waits for the key held here: whatever it set before is set now. Nothing else
        // in this test reads the key, so the count moves only for the open.
        let until = Instant::now() + Duration::from_secs(30);
        while service.key_waits.load(Ordering::SeqCst) == asked {
            assert!(Instant::now() < until, "the open never asked for the key");
            std::thread::sleep(Duration::from_millis(5));
        }
        let open_early = service.is_open();
        drop(held);
        assert!(
            !open_early,
            "the wallet counts as open before its key is kept"
        );
        time::timeout(Duration::from_secs(30), opening)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(service.is_open());
        TradeWallet::trade_store_key(&*service).await.unwrap();
    }

    async fn not_open_key(service: &BMPWalletServiceImpl<NoopChainDataSource>) {
        let refused = TradeWallet::trade_store_key(service).await.unwrap_err();
        assert!(
            refused.downcast_ref::<WalletNotOpen>().is_some(),
            "{refused}"
        );
    }

    /// Seed words that no longer parse give no trade store key: the trade store fails as at any
    /// other read of the key, and is not taken for one whose wallet is not open.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_trade_store_key_that_cannot_be_derived_is_a_store_failure() {
        let (dir, service) = open_service().await;
        drop(service);
        wallet_file_connection(dir.path(), PASSWORD)
            .execute_batch("UPDATE bmp_seeds SET seed = 'not seed words'")
            .unwrap();
        let service =
            BMPWalletServiceImpl::<NoopChainDataSource>::new(dir.path(), Network::Regtest);
        service.open_or_create_wallet(PASSWORD).await.unwrap();
        let failed = key_while_held(&service).await.unwrap_err();
        assert!(failed.downcast_ref::<WalletNotOpen>().is_none(), "{failed}");
        let durable =
            crate::durable_trades::DurableTrades::in_dir(dir.path().join("trades"), Arc::default());
        let models = crate::protocol::TradeModelMemoryStore::default();
        let refused = durable.open(&models, &service).await.unwrap_err();
        let reason = error::detail(&refused).map(|detail| detail.reason());
        assert_eq!(reason, Some(Reason::StoreFailure), "{refused}");
    }

    /// A change of unknown outcome ends an open event stream, so its subscriber learns of the
    /// close at once rather than at its next poll. After the reopen a new stream starts with a
    /// higher sequence than the closed one ended with.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_password_change_of_unknown_outcome_ends_an_open_event_stream() {
        let (dir, service) = open_service().await;
        let mut events = service.wallet_events().unwrap();
        let first = next_now(&mut events).expect("the current state comes first");
        let blocker = wallet_file_connection(dir.path(), PASSWORD);
        blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();

        service
            .change_password(PASSWORD, NEW_PASSWORD)
            .await
            .unwrap_err();
        drop(blocker);

        assert!(!service.is_open());
        let ended = time::timeout(Duration::from_secs(5), events.next()).await;
        assert_eq!(ended, Ok(None), "the stream ended");
        service.open_or_create_wallet(PASSWORD).await.unwrap();
        let mut reopened = service.wallet_events().unwrap();
        let now = next_now(&mut reopened).expect("the current state comes first");
        assert!(now.sequence > first.sequence, "{now:?} after {first:?}");
    }

    /// A change of unknown outcome closes the wallet, so it waits for a send or a trade's
    /// publish, which records its tx after the broadcast, and does not take the wallet lock
    /// meanwhile.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_password_change_waits_for_a_send_or_publish_in_flight() {
        let (_dir, service) = open_service().await;
        let in_flight = service.tx_operation.lock().await;

        let change = service.change_password(PASSWORD, NEW_PASSWORD);
        tokio::pin!(change);
        let early = time::timeout(Duration::from_millis(300), &mut change).await;
        assert!(
            early.is_err(),
            "the change ran inside the broadcast: {early:?}"
        );
        assert!(
            service.wallet.try_lock().is_ok(),
            "the waiting change holds no wallet lock"
        );

        drop(in_flight);
        change.await.unwrap();
        service.open_or_create_wallet(NEW_PASSWORD).await.unwrap();
    }

    /// Another connection holds the write lock, so the re-key does not take: the old password
    /// stays in force and the wallet open, and the outcome is reported as unknown all the same.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_password_change_that_does_not_take_keeps_the_wallet_open() {
        let (dir, service) = open_service().await;
        let blocker = wallet_file_connection(dir.path(), PASSWORD);
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();

        let err = service
            .change_password(PASSWORD, NEW_PASSWORD)
            .await
            .unwrap_err();
        drop(blocker);

        assert_eq!(
            reason_and_outcome(&err),
            (Reason::StoreFailure, error::Outcome::MaybeApplied),
            "{err}"
        );
        assert!(service.is_open());
        service.unused_address().await.unwrap();
        service.open_or_create_wallet(PASSWORD).await.unwrap();
        assert!(service.open_or_create_wallet(NEW_PASSWORD).await.is_err());
    }

    /// A staged salt on disk may be the only salt of the file's key, so a change is refused,
    /// as one that changed nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_password_change_is_refused_while_a_staged_salt_is_on_disk() {
        let (dir, service) = open_service().await;
        let staged = DBStorage::from(dir.path())
            .staged_salt_path(BMPWallet::DB_NAME)
            .unwrap();
        fs::write(&staged, "bm90LXRoZS1yZWFsLXNhbHQ=").unwrap();

        let err = service
            .change_password(PASSWORD, NEW_PASSWORD)
            .await
            .unwrap_err();

        assert_eq!(
            reason_and_outcome(&err),
            (Reason::IllegalState, error::Outcome::NotAppliedPermanent),
            "{err}"
        );
        assert!(service.is_open());
        assert!(staged.exists());
        service.open_or_create_wallet(PASSWORD).await.unwrap();
    }

    /// The trade store is keyed from the seed words and the coin reservations are rows of the
    /// wallet file, so a password change and a daemon restart leave both as they were: only the
    /// new password opens the wallet, the store opens with the key it had and holds the same
    /// row, and the coin is still reserved. The key itself is pinned by the known-answer test
    /// `the_trade_store_key_is_a_known_answer_of_the_seed_words` of the wallet crate.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_password_change_and_a_restart_keep_the_trade_store_and_the_reservations() {
        use crate::trade_store::{RowStatus, TradeRow, TradeStore};
        let (dir, service) = funded_service().await;
        let utxo = &service.utxos().await.unwrap()[0];
        let coin = OutPoint::new(utxo.tx_id, utxo.vout);
        TradeWallet::lock(&service)
            .await
            .unwrap()
            .reserve_utxos("trade-1", &[coin])
            .unwrap();
        let key = TradeWallet::trade_store_key(&service).await.unwrap();
        let store_dir = tempdir().unwrap();
        let record = [7u8; 64];
        let row = TradeRow {
            trade_id: "trade-1",
            role: "SellerAsMaker",
            network: "regtest",
            state: "Deposit",
            error_state: None,
            state_seq: 1,
            status: RowStatus::Live,
            record: &record,
        };
        TradeStore::open(store_dir.path(), &key)
            .unwrap()
            .commit(&row, None)
            .unwrap();

        service
            .change_password(PASSWORD, NEW_PASSWORD)
            .await
            .unwrap();
        drop(service);
        let restarted =
            BMPWalletServiceImpl::<FundingChainDataSource>::new(dir.path(), Network::Regtest);

        let refused = restarted.open_or_create_wallet(PASSWORD).await.unwrap_err();
        assert!(is_invalid_password(&refused), "{refused}");
        restarted.open_or_create_wallet(NEW_PASSWORD).await.unwrap();
        let reopened_key = TradeWallet::trade_store_key(&restarted).await.unwrap();
        assert_eq!(*reopened_key, *key);
        let stored = TradeStore::open(store_dir.path(), &reopened_key)
            .unwrap()
            .trade("trade-1")
            .unwrap()
            .expect("the row is there");
        assert_eq!(stored.status, RowStatus::Live);
        assert_eq!(stored.state_seq, 1);
        assert_eq!(stored.record.as_slice(), record.as_slice());
        let reserved = TradeWallet::lock(&restarted)
            .await
            .unwrap()
            .reserved_utxos();
        assert_eq!(reserved, vec![(coin, "trade-1".to_owned())]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn restore_wallet_recreates_the_wallet_of_the_seed_words() {
        let (_original_dir, original) = open_service().await;
        let words = original.seed_words(PASSWORD).await.unwrap();
        let first_address = original.unused_address().await.unwrap();

        let chain = split_sync::TestChain::new();
        chain.mine();
        let (_dir, service) = split_sync::chain_service(&chain);
        service.restore_wallet(&words, NEW_PASSWORD).await.unwrap();

        assert!(service.is_open());
        assert!(service.wallet_exists().unwrap());
        assert_eq!(service.seed_words(NEW_PASSWORD).await.unwrap(), words);
        // An address only once the recovery scan is applied.
        service.sync_once(&chain).await.unwrap();
        assert_eq!(service.unused_address().await.unwrap(), first_address);
        // The restored wallet is the wallet of the directory now: it opens with its password.
        service.open_or_create_wallet(NEW_PASSWORD).await.unwrap();
    }

    /// Any BIP39 length restores, not only the 24 words of a new wallet.
    #[tokio::test(flavor = "multi_thread")]
    async fn restore_wallet_accepts_a_twelve_word_mnemonic() {
        let mnemonic = Mnemonic::from_entropy(&[3u8; 16]).unwrap();
        let words = mnemonic.words().map(str::to_owned).collect::<Vec<_>>();
        assert_eq!(words.len(), 12);

        let (_dir, service) = service();
        service.restore_wallet(&words, NEW_PASSWORD).await.unwrap();

        assert_eq!(service.seed_words(NEW_PASSWORD).await.unwrap(), words);
    }

    /// Words typed with capitals or surrounding spaces are the same words.
    #[tokio::test(flavor = "multi_thread")]
    async fn restore_wallet_normalises_case_and_padding() {
        let (_original_dir, original) = open_service().await;
        let words = original.seed_words(PASSWORD).await.unwrap();
        let typed = words
            .iter()
            .enumerate()
            .map(|(i, word)| match i % 3 {
                0 => word.to_uppercase(),
                1 => format!("  {word}\t"),
                _ => word.clone(),
            })
            .collect::<Vec<_>>();

        let chain = split_sync::TestChain::new();
        chain.mine();
        let (_dir, service) = split_sync::chain_service(&chain);
        service.restore_wallet(&typed, NEW_PASSWORD).await.unwrap();

        assert_eq!(service.seed_words(NEW_PASSWORD).await.unwrap(), words);
        service.sync_once(&chain).await.unwrap();
        assert_eq!(
            service.unused_address().await.unwrap(),
            original.unused_address().await.unwrap()
        );
    }

    #[test]
    fn restore_wallet_request_is_redacted_in_the_request_log() {
        let request = RestoreWalletRequest {
            seed_words: vec!["zebra".to_owned(), "yellow".to_owned()],
            password: PASSWORD.to_owned(),
        };
        let json = bdk_wallet::serde_json::to_string(&request).unwrap();
        for secret in ["zebra", "yellow", PASSWORD] {
            assert!(!json.contains(secret), "{secret} leaked: {json}");
        }
        assert!(json.contains("<redacted>"), "{json}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn restore_wallet_never_overwrites_a_wallet() {
        let (dir, service) = open_service().await;
        let words = service.seed_words(PASSWORD).await.unwrap();
        let other_words = Mnemonic::from_entropy(&[9u8; 32])
            .unwrap()
            .words()
            .map(str::to_owned)
            .collect::<Vec<_>>();

        // Open, and existing but not open.
        let err = service
            .restore_wallet(&other_words, PASSWORD)
            .await
            .unwrap_err();
        assert_eq!(status_from(&err).code(), tonic::Code::AlreadyExists);
        drop(service);
        let service =
            BMPWalletServiceImpl::<NoopChainDataSource>::new(dir.path(), Network::Regtest);
        let err = service
            .restore_wallet(&other_words, PASSWORD)
            .await
            .unwrap_err();
        assert_eq!(status_from(&err).code(), tonic::Code::AlreadyExists);

        service.open_or_create_wallet(PASSWORD).await.unwrap();
        assert_eq!(service.seed_words(PASSWORD).await.unwrap(), words);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn restore_wallet_rejects_bad_input_before_writing_anything() {
        let (_dir, service) = service();
        let mut words = Mnemonic::from_entropy(&[3u8; 32])
            .unwrap()
            .words()
            .map(str::to_owned)
            .collect::<Vec<_>>();

        let weak = service.restore_wallet(&words, "weak").await.unwrap_err();
        assert!(weak.downcast_ref::<WeakPassword>().is_some(), "{weak:#}");
        assert_eq!(status_from(&weak).code(), tonic::Code::InvalidArgument);

        let last = words.len() - 1;
        let bad_lists = [
            vec![],
            words[..last].to_vec(),
            {
                words[last] = "zzzz".to_owned();
                words.clone()
            },
            {
                // A known word with a wrong checksum.
                words[last] = if words[last] == "abandon" {
                    "ability"
                } else {
                    "abandon"
                }
                .to_owned();
                words.clone()
            },
        ];
        for bad in bad_lists {
            let err = service.restore_wallet(&bad, PASSWORD).await.unwrap_err();
            let status = status_from(&err);
            assert_eq!(status.code(), tonic::Code::InvalidArgument, "{err:#}");
            for word in &bad {
                assert!(
                    !status.message().contains(word.as_str()),
                    "{}",
                    status.message()
                );
            }
        }
        assert!(!service.wallet_exists().unwrap(), "nothing may be written");
        assert!(!service.is_open());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn send_to_address_requires_the_wallet_password() {
        let (_dir, service) = open_service().await;
        let service = service.with_broadcaster(Arc::new(UnreachableBroadcaster));

        let err = service
            .send_to_address(
                "wrong",
                REGTEST_ADDRESS.parse().unwrap(),
                Amount::from_sat(1_000),
                None,
            )
            .await
            .unwrap_err();
        assert!(
            is_invalid_password(&err),
            "expected InvalidPassword, got: {err}"
        );
    }

    /// A password that follows the rules but is not the wallet's, so a call gets as far as the key
    /// derivation.
    const OTHER_PASSWORD: &str = "0therS3cret!!";

    /// Runs `call` beside a task that tries `wallet`'s lock on a timer, and returns what `call`
    /// returned and whether that task found the wallet held. On a runtime with one worker the
    /// task runs while `call` holds the wallet only if `call` leaves the worker meanwhile; on the
    /// worker `call` would hold the wallet only between two polls of that task.
    async fn wallet_probed_during<T: Send + 'static>(
        wallet: &Arc<AsyncMutex<Option<BMPWallet>>>,
        call: impl std::future::Future<Output = T> + Send + 'static,
    ) -> (T, bool) {
        let done = Arc::new(AtomicBool::new(false));
        let probe = tokio::spawn({
            let (wallet, done) = (Arc::clone(wallet), Arc::clone(&done));
            async move {
                while !done.load(Ordering::SeqCst) {
                    if wallet.try_lock().is_err() {
                        return true;
                    }
                    // A timer, not a yield: a yielded task waits for its worker's next turn.
                    time::sleep(Duration::from_millis(1)).await;
                }
                false
            }
        });
        let output = tokio::spawn(async move {
            let output = call.await;
            done.store(true, Ordering::SeqCst);
            output
        })
        .await
        .unwrap();
        (output, probe.await.unwrap())
    }

    /// The password check of a send derives an Argon2 key with the wallet held. It runs off the
    /// async worker, so the other tasks of a runtime with one worker go on meanwhile: one of them
    /// finds the wallet held.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn the_password_check_of_a_send_leaves_the_async_worker_free() {
        let (_dir, service) = open_service().await;
        let service = Arc::new(service.with_broadcaster(Arc::new(UnreachableBroadcaster)));
        let sending = Arc::clone(&service);
        let (sent, probed) = wallet_probed_during(&service.wallet, async move {
            sending
                .send_to_address(
                    OTHER_PASSWORD,
                    REGTEST_ADDRESS.parse().unwrap(),
                    Amount::from_sat(1_000),
                    None,
                )
                .await
        })
        .await;
        let err = sent.unwrap_err();
        assert!(is_invalid_password(&err), "{err:#}");
        assert!(probed, "no task ran while the send held the wallet");
    }

    /// Every other call that derives an Argon2 key with the wallet held leaves the async worker
    /// for it too: the open of an open wallet, of an existing one and of a new one, a restore,
    /// an abandon, the seed words and a password change.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn every_key_derivation_with_the_wallet_held_leaves_the_async_worker_free() {
        let (_open_dir, open) = open_service().await;
        let words = open.seed_words(PASSWORD).await.unwrap();
        let (existing_dir, first) = open_service().await;
        drop(first);
        let (_new_dir, new) = service();
        let (_restored_dir, restored) = service();
        let existing = BMPWalletServiceImpl::new(existing_dir.path(), Network::Regtest);
        let [open, existing, new, restored] = [open, existing, new, restored].map(Arc::new);
        let wrong = |result: anyhow::Result<()>| is_invalid_password(&result.unwrap_err());

        let mut on_the_worker = vec![];
        for (call, (as_expected, probed)) in [
            ("open of an open wallet", {
                let s = Arc::clone(&open);
                wallet_probed_during(&open.wallet, async move {
                    wrong(s.open_or_create_wallet(OTHER_PASSWORD).await)
                })
                .await
            }),
            ("open of an existing wallet", {
                let s = Arc::clone(&existing);
                wallet_probed_during(&existing.wallet, async move {
                    s.open_or_create_wallet(PASSWORD).await.is_ok()
                })
                .await
            }),
            ("open of a new wallet", {
                let s = Arc::clone(&new);
                wallet_probed_during(&new.wallet, async move {
                    s.open_or_create_wallet(PASSWORD).await.is_ok()
                })
                .await
            }),
            ("restore", {
                let s = Arc::clone(&restored);
                wallet_probed_during(&restored.wallet, async move {
                    s.restore_wallet(&words, PASSWORD).await.is_ok()
                })
                .await
            }),
            ("abandon", {
                let s = Arc::clone(&open);
                wallet_probed_during(&open.wallet, async move {
                    wrong(
                        s.abandon_transaction(OTHER_PASSWORD, unknown_txid())
                            .await
                            .map(drop),
                    )
                })
                .await
            }),
            ("seed words", {
                let s = Arc::clone(&open);
                wallet_probed_during(&open.wallet, async move {
                    wrong(s.seed_words(OTHER_PASSWORD).await.map(drop))
                })
                .await
            }),
            ("password change", {
                let s = Arc::clone(&open);
                wallet_probed_during(&open.wallet, async move {
                    wrong(s.change_password(OTHER_PASSWORD, NEW_PASSWORD).await)
                })
                .await
            }),
        ] {
            assert!(as_expected, "{call}");
            if !probed {
                on_the_worker.push(call);
            }
        }
        assert!(
            on_the_worker.is_empty(),
            "derived on the async worker: {on_the_worker:?}"
        );
    }

    /// A password change runs on a runtime with one thread too, as the other wallet calls do.
    #[tokio::test]
    async fn a_password_change_works_on_a_current_thread_runtime() {
        let (_dir, service) = open_service().await;
        service
            .change_password(PASSWORD, NEW_PASSWORD)
            .await
            .unwrap();
        assert!(service.seed_words(NEW_PASSWORD).await.is_ok());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn send_to_address_without_a_broadcaster_is_an_error() {
        let (_dir, service) = open_service().await;

        let err = service
            .send_to_address(
                PASSWORD,
                REGTEST_ADDRESS.parse().unwrap(),
                Amount::from_sat(1_000),
                None,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no chain backend"), "got: {err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn send_to_address_refuses_an_address_on_another_network() {
        let (_dir, service) = open_service().await;
        let service = service.with_broadcaster(Arc::new(UnreachableBroadcaster));

        let err = service
            .send_to_address(
                PASSWORD,
                MAINNET_ADDRESS.parse().unwrap(),
                Amount::from_sat(1_000),
                None,
            )
            .await
            .unwrap_err();
        assert!(
            err.downcast_ref::<ParseError>().is_some(),
            "expected a network mismatch, got: {err}"
        );
    }

    /// A sync step takes a blocking thread before the wallet, as a trade step does (`lock_by`),
    /// so a blocking pool full of calls that wait for the wallet never waits on a step that
    /// holds the wallet and waits for a thread.
    #[test]
    fn a_sync_step_takes_the_wallet_only_once_it_has_a_blocking_thread() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (_dir, service) = service();
        let service = Arc::new(service);
        runtime.block_on(async {
            // Takes the one blocking thread, and waits for the wallet once the step is pending.
            let (go, wait) = mpsc::channel::<()>();
            let wallet = Arc::clone(&service.wallet);
            let call = task::spawn_blocking(move || {
                wait.recv().unwrap();
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    if wallet.try_lock().is_ok() {
                        return true;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                false
            });
            let step = tokio::spawn({
                let service = Arc::clone(&service);
                async move { service.on_blocking_thread(|_| ()).await.map(|_| ()) }
            });
            for _ in 0..10 {
                task::yield_now().await;
            }
            go.send(()).unwrap();
            assert!(call.await.unwrap(), "the waiting call got the wallet");
            step.await.unwrap().unwrap();
        });
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn syncing_keeps_the_confidence_map_in_step() {
        let (_dir, service) = service();
        let service = service.with_chain_data_source(NoopChainDataSource);

        assert!(
            !service.sync_once(&NoopChainDataSource).await.unwrap(),
            "nothing to sync before the wallet is opened"
        );

        service.open_or_create_wallet(PASSWORD).await.unwrap();
        assert!(
            !service.is_ready(),
            "with a chain data source, only a completed sync makes the wallet ready"
        );

        // Nothing on chain, so the map stays empty, but the call must not deadlock — it takes
        // the wallet lock and then the confidence-map lock in that order.
        assert!(service.sync_once(&NoopChainDataSource).await.unwrap());
        assert_eq!(service.utxos().await.unwrap().len(), 0);
    }

    /// A panic while the confidence map was locked must not make every later sync and
    /// confirmation stream panic, which would end the sync task and with it the daemon.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_confidence_map_still_serves_after_a_panic_while_it_was_locked() {
        let (_dir, service) = service();
        let service = service.with_chain_data_source(NoopChainDataSource);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = service.tx_confidence_map.lock().unwrap();
            panic!("a panic while the map is locked");
        }));
        assert!(panicked.is_err() && service.tx_confidence_map.is_poisoned());

        service.open_or_create_wallet(PASSWORD).await.unwrap();
        assert!(service.sync_once(&NoopChainDataSource).await.unwrap());
        let mut stream = service.get_tx_confidence_stream(unknown_txid());
        assert_eq!(
            stream.next().await,
            Some(None),
            "an unknown tx is observed as absent"
        );
    }

    // --- protobuf mapping ---------------------------------------------------------------------
    //
    // These are the seams where a units or signedness mistake would reach bisq2 silently, so
    // they get direct coverage rather than relying on the wallet-level tests.

    use std::str::FromStr as _;

    use ::wallet::wallet_info::{TxInputInfo, TxOutputInfo};
    use bdk_wallet::bitcoin::ScriptBuf;

    fn a_txid() -> Txid {
        Txid::from_str("69111c8de670d7a12b8c4db85c67485889b30335cdd3fd7f18924104e88e9fc3").unwrap()
    }

    #[test]
    fn balance_maps_to_proto_without_losing_the_breakdown() {
        let balance = Balance {
            immature: Amount::from_sat(1),
            trusted_pending: Amount::from_sat(20),
            untrusted_pending: Amount::from_sat(300),
            confirmed: Amount::from_sat(4_000),
        };

        let proto: GetBalanceResponse = balance.clone().into();

        // bisq2 reads only `balance`, and expects the spendable total.
        assert_eq!(proto.balance, balance.trusted_spendable().to_sat());
        assert_eq!(
            proto.balance, 4_020,
            "spendable = confirmed + trusted pending"
        );
        assert_eq!(proto.confirmed, 4_000);
        assert_eq!(proto.trusted_pending, 20);
        assert_eq!(proto.untrusted_pending, 300);
        assert_eq!(proto.immature, 1);
        assert_eq!(proto.locked, 0);
        // Untrusted/immature funds must never be presented as spendable.
        assert!(proto.balance < balance.total().to_sat());
    }

    #[test]
    fn balance_maps_available_and_locked_amounts_for_get_balance() {
        let available = Balance {
            confirmed: Amount::from_sat(750),
            ..Balance::default()
        };
        let locked = Balance {
            immature: Amount::from_sat(10),
            trusted_pending: Amount::from_sat(20),
            untrusted_pending: Amount::from_sat(30),
            confirmed: Amount::from_sat(1_250),
        };

        let proto = GetBalanceResponse::from_balances(&available, &locked);

        assert_eq!(proto.balance, 750);
        assert_eq!(proto.confirmed, 2_000);
        assert_eq!(proto.trusted_pending, 20);
        assert_eq!(proto.untrusted_pending, 30);
        assert_eq!(proto.immature, 10);
        assert_eq!(proto.locked, 1_310);
    }

    #[test]
    fn address_maps_to_proto_and_back() {
        let info = address_info(REGTEST_ADDRESS);

        let proto: bmp_wallet::PubAddressInfo = info.clone().into();
        assert_eq!(proto.address, REGTEST_ADDRESS);
        let parsed = Address::<NetworkUnchecked>::try_from(proto).unwrap();
        assert_eq!(&parsed, info.address.as_unchecked());

        // The empty default must not parse either.
        let empty = bmp_wallet::PubAddressInfo::default();
        assert!(Address::<NetworkUnchecked>::try_from(empty).is_err());
        let garbage = bmp_wallet::PubAddressInfo {
            address: "not-an-address".to_owned(),
        };
        assert!(Address::<NetworkUnchecked>::try_from(garbage).is_err());
    }

    #[test]
    fn utxo_maps_to_proto_and_tolerates_an_undecodable_script() {
        let utxo = UtxoInfo {
            tx_id: a_txid(),
            vout: 2,
            amount: Amount::from_sat(50_000),
            address: Some(address_info(REGTEST_ADDRESS)),
            num_confirmations: 6,
            imported: true,
            is_locked: true,
        };
        let proto: bmp_wallet::Utxo = utxo.into();

        assert_eq!(proto.tx_id, a_txid().to_string());
        assert_eq!(proto.vout, 2);
        assert_eq!(proto.amount, 50_000);
        assert_eq!(proto.address.unwrap().address, REGTEST_ADDRESS);
        assert_eq!(proto.num_confirmations, 6);
        assert!(proto.is_locked);

        // A non-standard script must come through as an absent address, not panic.
        let nameless = UtxoInfo {
            address: None,
            ..UtxoInfo {
                tx_id: a_txid(),
                vout: 0,
                amount: Amount::ZERO,
                address: None,
                num_confirmations: 0,
                imported: false,
                is_locked: false,
            }
        };
        assert_eq!(bmp_wallet::Utxo::from(nameless).address, None);
    }

    #[test]
    fn transaction_maps_to_proto_with_a_seconds_timestamp() {
        let tx = TxInfo {
            tx_id: a_txid(),
            inputs: vec![TxInputInfo {
                prev_out_tx_id: a_txid(),
                prev_out_index: 1,
                // Max sequence: must survive the widening to a signed proto field.
                sequence: u32::MAX,
                script_sig: ScriptBuf::from_bytes(vec![0x51]),
                witness: "0201ab".to_owned(),
            }],
            outputs: vec![TxOutputInfo {
                value: Amount::from_sat(100_000),
                address: Some(address_info(REGTEST_ADDRESS)),
                script_pubkey: ScriptBuf::from_bytes(vec![0x76, 0xa9]),
            }],
            lock_time: 800_000,
            block_height: Some(800_001),
            timestamp: Some(1_700_000_000),
            num_confirmations: 3,
            amount: Amount::from_sat(100_000),
            incoming: true,
        };

        let proto: bmp_wallet::Transaction = tx.into();

        assert_eq!(proto.tx_id, a_txid().to_string());
        assert_eq!(proto.block_height, 800_001);
        assert_eq!(proto.num_confirmations, 3);
        assert_eq!(proto.amount, 100_000);
        assert!(proto.incoming);
        assert_eq!(proto.lock_time, 800_000);

        // The field bisq2 feeds to Instant.ofEpochSecond. Milliseconds here would put the tx
        // ~50,000 years in the future in the UI.
        assert_eq!(proto.date, 1_700_000_000);
        assert!(
            proto.date < 4_000_000_000,
            "date must be seconds, not millis"
        );

        assert_eq!(proto.inputs.len(), 1);
        assert_eq!(proto.inputs[0].prev_out_index, 1);
        assert_eq!(
            proto.inputs[0].sequence_number,
            i64::from(u32::MAX),
            "sequence must widen, not wrap negative"
        );
        assert_eq!(proto.inputs[0].witness, "0201ab");
        assert_eq!(proto.inputs[0].script_sig, vec![0x51]);

        assert_eq!(proto.outputs.len(), 1);
        assert_eq!(proto.outputs[0].value, 100_000);
        assert_eq!(
            proto.outputs[0].address.as_ref().unwrap().address,
            REGTEST_ADDRESS
        );
        assert_eq!(proto.outputs[0].script_pub_key, vec![0x76, 0xa9]);
    }

    #[test]
    fn an_unconfirmed_transaction_maps_to_zeroed_confirmation_fields() {
        let tx = TxInfo {
            tx_id: a_txid(),
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
            block_height: None,
            timestamp: None,
            num_confirmations: 0,
            amount: Amount::from_sat(42),
            incoming: false,
        };

        let proto: bmp_wallet::Transaction = tx.into();

        // proto3 can't express "absent" for scalars; bisq2 renders 0 as "pending".
        assert_eq!(proto.block_height, 0);
        assert_eq!(proto.date, 0);
        assert_eq!(proto.num_confirmations, 0);
        assert!(!proto.incoming);
    }

    fn unknown_txid() -> Txid {
        Txid::from_byte_array([7; 32])
    }

    #[test]
    fn a_failed_broadcast_reports_the_txid_to_the_caller() {
        let txid = unknown_txid();
        let error = anyhow::Error::new(BroadcastFailed {
            txid,
            source: ChainApiError::backend(std::io::Error::other("node unreachable")),
        });

        let status = status_from(&error);

        assert_eq!(status.code(), tonic::Code::Internal);
        assert_eq!(
            status
                .metadata()
                .get("x-broadcast-failed-txid")
                .unwrap()
                .to_str()
                .unwrap(),
            txid.to_string()
        );
        assert!(status.message().contains(&txid.to_string()));
    }

    /// INV-0009-09: every branch of `status_from` gets its reason, and no description
    /// carries the `anyhow` context around the error, a local path, or the text of a backend
    /// error, which can name the node's URL with its credentials.
    #[test]
    #[expect(clippy::too_many_lines, reason = "one row per branch")]
    fn wallet_failures_map_to_their_reason_and_scrub_context() {
        use bdk_bitcoind_rpc::bitcoincore_rpc::Error as CoreError;
        use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::error::Error as JsonRpcError;
        use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::simple_http::Error as HttpError;
        use bdk_wallet::bitcoin::address::NetworkUnchecked;

        use crate::error::{self, Outcome as O};

        const SECRET: &str = "/home/user/.bisq2/wallet.sqlite http://alice:s3cret@127.0.0.1:18443";
        let txid = unknown_txid();
        let backend = || ChainApiError::backend(std::io::Error::other(SECRET));
        let auth_refused = || {
            ChainApiError::backend(CoreError::JsonRpc(JsonRpcError::Transport(Box::new(
                HttpError::HttpErrorCode(401),
            ))))
        };
        let persistence = || WalletErrorKind::Persistence(std::io::Error::other(SECRET).into());
        let address_error = "no address"
            .parse::<Address<NetworkUnchecked>>()
            .unwrap_err();
        let cases: Vec<(anyhow::Error, Reason, O, Option<Txid>)> = vec![
            (
                WalletNotOpen.into(),
                Reason::WalletNotOpen,
                O::NotAppliedRetryable,
                None,
            ),
            (
                InvalidPassword.into(),
                Reason::WrongPassword,
                O::NotAppliedPermanent,
                None,
            ),
            (
                WeakPassword.into(),
                Reason::WeakPassword,
                O::NotAppliedPermanent,
                None,
            ),
            (
                SendWaitExpired::Waiting(SEND_WAIT_LIMIT).into(),
                Reason::DaemonNotReady,
                O::NotAppliedRetryable,
                None,
            ),
            (
                NoChainSource.into(),
                Reason::IllegalState,
                O::NotAppliedPermanent,
                None,
            ),
            (
                address_error.into(),
                Reason::InvalidRequest,
                O::NotAppliedPermanent,
                None,
            ),
            (
                BroadcastFailed {
                    txid,
                    source: backend(),
                }
                .into(),
                Reason::BroadcastFailed,
                O::MaybeApplied,
                Some(txid),
            ),
            (
                RecordFailed {
                    txid,
                    source: persistence(),
                }
                .into(),
                Reason::RecordFailed,
                O::MaybeApplied,
                Some(txid),
            ),
            (
                BroadcastRejected {
                    txid,
                    source: auth_refused(),
                }
                .into(),
                Reason::BroadcastRejected,
                O::NotAppliedPermanent,
                Some(txid),
            ),
            (
                RebroadcastError::Failed {
                    failed: txid,
                    broadcast: vec![],
                    source: backend(),
                }
                .into(),
                Reason::BroadcastFailed,
                O::MaybeApplied,
                Some(txid),
            ),
            (
                RebroadcastError::AlreadyInUtxoSet(txid).into(),
                Reason::TxAlreadyConfirmed,
                O::NotAppliedPermanent,
                None,
            ),
            (
                persistence().into(),
                Reason::StoreFailure,
                O::MaybeApplied,
                None,
            ),
            (
                WalletErrorKind::InvalidUTXO.into(),
                Reason::InputsSpent,
                O::NotAppliedPermanent,
                None,
            ),
            (
                anyhow::anyhow!("{SECRET}"),
                Reason::InternalError,
                O::MaybeApplied,
                None,
            ),
        ];
        for (error, reason, outcome, failed_txid) in cases {
            let error = error.context(format!("while opening {SECRET}"));
            let status = status_from(&error);
            let detail = error::detail(&status).expect("a detail");
            assert_eq!(
                (detail.reason(), detail.outcome()),
                (reason, outcome),
                "{error:#}"
            );
            for text in [
                status.message().to_owned(),
                format!("{:?}", status.details()),
            ] {
                assert!(
                    !text.contains("/home") && !text.contains("s3cret"),
                    "{text}"
                );
            }
            assert_eq!(detail.txid, failed_txid.map(|t| t.to_string()), "{error:#}");
        }

        // The node's own reject reason stays: it tells the user what to fix.
        let rejected = anyhow::Error::new(BroadcastRejected {
            txid,
            source: rpc_error(-26),
        });
        assert!(status_from(&rejected).message().ends_with(": test"));
    }

    #[test]
    fn transaction_state_errors_map_to_grpc_codes() {
        let txid = unknown_txid();
        let code = |e: anyhow::Error| status_from(&e).code();

        assert_eq!(
            code(WalletErrorKind::TransactionNotFound(txid).into()),
            tonic::Code::NotFound
        );
        assert_eq!(
            code(WalletErrorKind::TransactionConfirmed(txid).into()),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(
            code(RebroadcastError::AlreadyInUtxoSet(txid).into()),
            tonic::Code::FailedPrecondition
        );
        assert_eq!(
            code(WalletErrorKind::TransactionNotPending(txid).into()),
            tonic::Code::FailedPrecondition
        );
    }

    #[test]
    fn insufficient_funds_is_a_failed_precondition_not_internal() {
        let short = bdk_wallet::coin_selection::InsufficientFunds {
            needed: Amount::from_sat(2),
            available: Amount::from_sat(1),
        };
        let error = WalletErrorKind::CreateTx(CreateTxError::CoinSelection(short));
        let status = status_from(&error.into());
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            error::detail(&status).map(|d| d.reason()),
            Some(Reason::InsufficientFunds)
        );
    }

    #[test]
    fn only_rpc_code_minus_27_is_treated_as_already_in_utxo_set() {
        use bdk_bitcoind_rpc::bitcoincore_rpc::Error as CoreError;
        use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::error::{Error as JsonRpcError, RpcError};

        let rpc_error = |code| {
            ChainApiError::backend(CoreError::JsonRpc(JsonRpcError::Rpc(RpcError {
                code,
                message: "test".into(),
                data: None,
            })))
        };
        assert!(is_already_in_utxo_set(&rpc_error(-27)));
        assert!(!is_already_in_utxo_set(&rpc_error(-25)));
        assert!(!is_already_in_utxo_set(&ChainApiError::backend(
            std::io::Error::other("x")
        )));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rebroadcast_without_a_broadcaster_is_an_error() {
        let (_dir, service) = open_service().await;
        assert!(
            service
                .rebroadcast_transaction(unknown_txid())
                .await
                .is_err()
        );
    }

    struct FundingChainDataSource;

    impl FundingChainDataSource {
        /// An unconfirmed payment to the first address of `hd_wallet`, with its chain brought to
        /// block 1 as a sync brings a wallet to the tip: reloaded at genesis, it would be taken
        /// for a restore whose recovery has not run.
        fn update(hd_wallet: &bdk_wallet::Wallet) -> bdk_wallet::Update {
            use bdk_wallet::KeychainKind;
            use bdk_wallet::bitcoin::absolute::LockTime;
            use bdk_wallet::bitcoin::transaction::Version;
            use bdk_wallet::bitcoin::{OutPoint, TxIn, TxOut};

            let script_pubkey = hd_wallet
                .peek_address(KeychainKind::External, 0)
                .script_pubkey();
            let funding = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), 0),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(100_000),
                    script_pubkey,
                }],
            };
            let mut update = bdk_wallet::Update::default();
            update
                .tx_update
                .seen_ats
                .insert((funding.compute_txid(), 1_000));
            update.tx_update.txs.push(Arc::new(funding));
            let tip = bdk_wallet::chain::BlockId {
                height: 1,
                hash: bdk_wallet::bitcoin::BlockHash::from_byte_array([1; 32]),
            };
            update.chain = Some(hd_wallet.latest_checkpoint().insert(tip));
            update
        }
    }

    impl ChainDataSource for FundingChainDataSource {
        #[expect(
            clippy::unused_async_trait_impl,
            reason = "the ChainDataSource trait requires an async method"
        )]
        async fn sync(
            &self,
            persister: Vec<&mut PersistedWallet<impl wallet::persisted::BMPWalletPersister>>,
        ) -> Result<(), ChainDataSourceError> {
            if let Some(hd_wallet) = persister.into_iter().next() {
                let update = Self::update(hd_wallet);
                hd_wallet.apply_update(update)?;
            }
            Ok(())
        }
    }

    impl ScanSource for FundingChainDataSource {
        #[expect(
            clippy::unused_async_trait_impl,
            reason = "the ScanSource trait requires an async method"
        )]
        async fn scan(
            &self,
            wallets: Vec<&mut bdk_wallet::Wallet>,
        ) -> (
            Vec<Vec<bdk_wallet::Update>>,
            Result<(), ChainDataSourceError>,
        ) {
            let mut applied: Vec<_> = wallets.iter().map(|_| Vec::new()).collect();
            if let (Some(hd_wallet), Some(updates)) =
                (wallets.into_iter().next(), applied.first_mut())
            {
                let update = Self::update(hd_wallet);
                if let Err(e) = hd_wallet.apply_update(update.clone()) {
                    return (applied, Err(e.into()));
                }
                updates.push(update);
            }
            (applied, Ok(()))
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn wallet_events_need_an_open_wallet() {
        let (_dir, service) = service();
        let err = service.wallet_events().err().expect("no wallet is open");
        assert_eq!(status_from(&err).code(), tonic::Code::FailedPrecondition);
    }

    /// The next event of `events`, or `None` if none is ready.
    fn next_now(events: &mut BoxStream<'static, WalletChange>) -> Option<WalletChange> {
        events.next().now_or_never().flatten()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn wallet_events_start_with_the_current_state_then_report_each_change() {
        let dir = tempdir().unwrap();
        let service =
            BMPWalletServiceImpl::<FundingChainDataSource>::new(dir.path(), Network::Regtest);
        service.open_or_create_wallet(PASSWORD).await.unwrap();
        let mut events = service.wallet_events().unwrap();

        let first = next_now(&mut events).expect("the current state comes first");
        assert!(first.balance_changed && first.transactions_changed && first.utxos_changed);
        assert_eq!(first.available.total(), Amount::ZERO);
        assert_eq!(next_now(&mut events), None, "nothing changed yet");

        service.sync_once(&FundingChainDataSource).await.unwrap();
        let funded = next_now(&mut events).expect("the payment is an event");
        assert!(funded.balance_changed && funded.transactions_changed && funded.utxos_changed);
        assert_eq!(
            funded.available.untrusted_pending,
            Amount::from_sat(100_000)
        );
        assert!(funded.sequence > first.sequence);

        // The same payment again changes nothing, so it is no event.
        service.sync_once(&FundingChainDataSource).await.unwrap();
        assert_eq!(next_now(&mut events), None);

        // A late subscriber starts with the state as it is now.
        let mut late = service.wallet_events().unwrap();
        let now = next_now(&mut late).unwrap();
        assert_eq!(now.available, funded.available);
        assert_eq!(now.sequence, funded.sequence);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn wallet_events_report_a_locked_coin_as_a_utxo_and_balance_change() {
        let (_dir, service) = funded_service().await;
        let mut events = service.wallet_events().unwrap();
        next_now(&mut events).unwrap();

        let utxo = &service.utxos().await.unwrap()[0];
        let outpoint = OutPoint::new(utxo.tx_id, utxo.vout);
        service.lock().await.unwrap().lock_utxo(outpoint).unwrap();
        // Trade operations become visible with the next refresh, at the latest the next sync.
        service.sync_once(&FundingChainDataSource).await.unwrap();
        let locked = next_now(&mut events).expect("the lock is an event");
        assert!(locked.balance_changed && locked.utxos_changed && !locked.transactions_changed);
        assert_eq!(
            locked.locked.total(),
            Amount::from_sat(100_000),
            "{outpoint}"
        );
    }

    async fn funded_service() -> (
        tempfile::TempDir,
        BMPWalletServiceImpl<FundingChainDataSource>,
    ) {
        let dir = tempdir().unwrap();
        let service =
            BMPWalletServiceImpl::<FundingChainDataSource>::new(dir.path(), Network::Regtest)
                .with_broadcaster(Arc::new(UnreachableBroadcaster));
        service.open_or_create_wallet(PASSWORD).await.unwrap();
        service.sync_once(&FundingChainDataSource).await.unwrap();
        (dir, service)
    }

    async fn send_with_failing_broadcast(
        service: &BMPWalletServiceImpl<FundingChainDataSource>,
    ) -> Txid {
        let err = service
            .send_to_address(
                PASSWORD,
                REGTEST_ADDRESS.parse().unwrap(),
                Amount::from_sat(10_000),
                None,
            )
            .await
            .unwrap_err();
        err.downcast_ref::<BroadcastFailed>()
            .unwrap_or_else(|| panic!("expected BroadcastFailed, got: {err}"))
            .txid
    }

    /// A payment of 10,000 sat from the funded wallet of `service`.
    async fn pay<S: ChainDataSource + Send + Sync + 'static>(
        service: &BMPWalletServiceImpl<S>,
    ) -> anyhow::Result<Txid> {
        service
            .send_to_address(
                PASSWORD,
                REGTEST_ADDRESS.parse().unwrap(),
                Amount::from_sat(10_000),
                None,
            )
            .await
    }

    async fn is_recorded<S: ChainDataSource + Send + Sync + 'static>(
        service: &BMPWalletServiceImpl<S>,
        txid: Txid,
    ) -> bool {
        service
            .transactions()
            .await
            .unwrap()
            .iter()
            .any(|t| t.tx_id == txid)
    }

    async fn holds_coin<S: ChainDataSource + Send + Sync + 'static>(
        service: &BMPWalletServiceImpl<S>,
        coin: OutPoint,
    ) -> bool {
        service
            .utxos()
            .await
            .unwrap()
            .iter()
            .any(|u| OutPoint::new(u.tx_id, u.vout) == coin)
    }

    /// What a payment the wallet took back leaves: as before it, with no coin locked.
    async fn assert_as_before<S: ChainDataSource + Send + Sync + 'static>(
        service: &BMPWalletServiceImpl<S>,
        txid: Txid,
        utxos: &[UtxoInfo],
        balance: &Balance,
    ) {
        assert!(!is_recorded(service, txid).await, "{txid} is not recorded");
        let now = service.utxos().await.unwrap();
        assert_eq!(&now, utxos, "the inputs are back");
        assert!(now.iter().all(|u| !u.is_locked), "no coin is locked");
        assert_eq!(&service.full_balance().await.unwrap(), balance);
    }

    /// A payment the node definitely refused (-26, such as a fee below the mempool
    /// minimum, or -25, missing inputs) is taken back, so its coins count as unspent again, in
    /// this session and after a reopen, and the next payment spends them.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_payment_the_node_refuses_is_taken_back_and_its_coins_pay_again() {
        for code in [-26, -25] {
            let broadcaster = ScriptedBroadcaster::new([Outcome::Rpc(code), Outcome::Accept]);
            let (dir, service) = funded_service().await;
            let service = service.with_broadcaster(Arc::clone(&broadcaster) as _);
            let utxos = service.utxos().await.unwrap();
            let balance = service.full_balance().await.unwrap();

            let err = pay(&service).await.unwrap_err();
            let txid = err
                .downcast_ref::<BroadcastRejected>()
                .unwrap_or_else(|| panic!("{code}: expected BroadcastRejected, got: {err}"))
                .txid;
            let status = status_from(&err);
            assert_eq!(status.code(), tonic::Code::FailedPrecondition, "{code}");
            let detail = error::detail(&status).expect("a detail");
            assert_eq!(detail.reason(), Reason::BroadcastRejected, "{code}");
            assert_eq!(detail.outcome(), error::Outcome::NotAppliedPermanent);
            assert!(status.message().contains("not recorded"), "{status:?}");
            assert_as_before(&service, txid, &utxos, &balance).await;
            drop(service);

            let reopened =
                BMPWalletServiceImpl::<FundingChainDataSource>::new(dir.path(), Network::Regtest)
                    .with_broadcaster(Arc::clone(&broadcaster) as _);
            reopened.open_or_create_wallet(PASSWORD).await.unwrap();
            assert_as_before(&reopened, txid, &utxos, &balance).await;

            let next = pay(&reopened).await.unwrap();
            assert!(
                is_recorded(&reopened, next).await,
                "the next payment is pending"
            );
            let [refused, sent] = &broadcaster.seen_txs()[..] else {
                panic!("two broadcasts");
            };
            let inputs = |tx: &Transaction| -> Vec<OutPoint> {
                tx.input.iter().map(|i| i.previous_output).collect()
            };
            assert_eq!(inputs(sent), inputs(refused), "from the same coins");
            assert!(
                reopened
                    .utxos()
                    .await
                    .unwrap()
                    .iter()
                    .all(|u| !inputs(sent).contains(&OutPoint::new(u.tx_id, u.vout))),
                "its inputs are spent"
            );
        }
    }

    /// The refused payment sent again unchanged, with the same txid, is pending and its coins
    /// spent, though its record was taken back a moment before.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_payment_sent_again_unchanged_is_recorded_again() {
        let broadcaster = ScriptedBroadcaster::new([Outcome::Rpc(-26), Outcome::Accept]);
        let (dir, service) = funded_service().await;
        let service = service.with_broadcaster(Arc::clone(&broadcaster) as _);
        let err = pay(&service).await.unwrap_err();
        assert!(err.downcast_ref::<BroadcastRejected>().is_some(), "{err}");
        let [refused] = &broadcaster.seen_txs()[..] else {
            panic!("one broadcast");
        };
        let txid = refused.compute_txid();

        assert_eq!(TradeWallet::publish(&service, refused).await.unwrap(), txid);
        let spent = refused.input[0].previous_output;
        assert!(is_recorded(&service, txid).await);
        assert!(!holds_coin(&service, spent).await, "its input is spent");
        drop(service);
        let reopened =
            BMPWalletServiceImpl::<FundingChainDataSource>::new(dir.path(), Network::Regtest);
        reopened.open_or_create_wallet(PASSWORD).await.unwrap();
        assert!(is_recorded(&reopened, txid).await, "after a reopen");
        assert!(!holds_coin(&reopened, spent).await, "after a reopen");
    }

    /// Only a definite refusal takes a payment back. A tx already confirmed (-27) was
    /// sent; every unknown outcome keeps it recorded with its txid for a rebroadcast; a node
    /// that refused the credentials (401, 403) or is still starting up (-28) read no tx, and
    /// with no peers to try the payment went nowhere. The trailer comes with both errors: the
    /// reason, not the trailer, tells whether the tx is recorded.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_payment_stays_recorded_unless_the_node_definitely_refused_it() {
        enum Expect {
            Sent,
            Unknown,
            TakenBack(tonic::Code, Reason),
        }
        let cases = [
            (Outcome::Rpc(-27), None, Expect::Sent),
            (Outcome::Fail, None, Expect::Unknown),
            (Outcome::Http(500), None, Expect::Unknown),
            (
                Outcome::Rpc(RPC_IN_WARMUP),
                Some(Outcome::Fail),
                Expect::Unknown,
            ),
            (
                Outcome::Http(401),
                None,
                Expect::TakenBack(tonic::Code::FailedPrecondition, Reason::BroadcastRejected),
            ),
            (
                Outcome::Http(403),
                None,
                Expect::TakenBack(tonic::Code::FailedPrecondition, Reason::BroadcastRejected),
            ),
            (
                Outcome::Rpc(RPC_IN_WARMUP),
                None,
                Expect::TakenBack(tonic::Code::Unavailable, Reason::ChainBackendUnavailable),
            ),
        ];
        for (case, (node, peers, expect)) in cases.into_iter().enumerate() {
            let node: Arc<dyn ChainApi> = ScriptedBroadcaster::new([node]);
            let broadcaster: Arc<dyn ChainApi> = match peers {
                Some(peers) => Arc::new(CoreThenPeersChainApi::new(
                    node,
                    ScriptedBroadcaster::new([peers]),
                )),
                None => node,
            };
            let (_dir, service) = funded_service().await;
            let service = service.with_broadcaster(broadcaster);
            let utxos = service.utxos().await.unwrap();
            let balance = service.full_balance().await.unwrap();
            match (pay(&service).await, expect) {
                (Ok(txid), Expect::Sent) => assert!(is_recorded(&service, txid).await, "{case}"),
                (Err(err), Expect::Unknown) => {
                    let txid = err
                        .downcast_ref::<BroadcastFailed>()
                        .unwrap_or_else(|| panic!("{case}: expected BroadcastFailed, got: {err}"))
                        .txid;
                    assert!(is_recorded(&service, txid).await, "{case}");
                    let status = status_from(&err);
                    assert_eq!(status.code(), tonic::Code::Internal, "{case}");
                    let trailer = status.metadata().get("x-broadcast-failed-txid").unwrap();
                    assert_eq!(trailer.to_str().unwrap(), txid.to_string(), "{case}");
                }
                (Err(err), Expect::TakenBack(code, reason)) => {
                    let txid = err
                        .downcast_ref::<BroadcastRejected>()
                        .unwrap_or_else(|| panic!("{case}: expected BroadcastRejected, got: {err}"))
                        .txid;
                    assert_as_before(&service, txid, &utxos, &balance).await;
                    let status = status_from(&err);
                    assert_eq!(status.code(), code, "{case}");
                    assert_eq!(error::detail(&status).unwrap().reason(), reason, "{case}");
                    // The txid comes with a taken-back payment too; the reason tells it apart.
                    let trailer = status.metadata().get("x-broadcast-failed-txid").unwrap();
                    assert_eq!(trailer.to_str().unwrap(), txid.to_string(), "{case}");
                }
                (result, _) => panic!("{case}: {result:?}"),
            }
        }
    }

    /// Refuses every broadcast after making the wallet's database fail any eviction, so that
    /// the record of the payment, made before the broadcast, succeeds and its take-back fails.
    struct RefusingAndBreakingEvictions {
        dir: PathBuf,
    }

    impl ChainApi for RefusingAndBreakingEvictions {
        fn transaction_broadcast(&self, _tx: &Transaction) -> Result<Txid, ChainApiError> {
            let storage = DBStorage::File(self.dir.clone());
            let salt = storage.load_salt(BMPWallet::DB_NAME).unwrap();
            let db = storage.open(BMPWallet::DB_NAME).unwrap();
            let key = derive_key_from_password(&PASSWORD.parse().unwrap(), &salt).unwrap();
            db.pragma_update(None, "key", key.as_str()).unwrap();
            db.execute_batch(
                "CREATE TRIGGER fail_eviction BEFORE UPDATE OF last_evicted ON bdk_txs \
                 BEGIN SELECT RAISE(ABORT, 'eviction write failed'); END",
            )
            .unwrap();
            Err(rpc_error(-26))
        }
    }

    /// Fail closed: a refused payment whose take-back cannot be saved stays recorded, in
    /// this session as on disk, and is reported as of unknown outcome, never as not recorded.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_payment_whose_take_back_fails_stays_recorded_everywhere() {
        let (dir, service) = funded_service().await;
        let service = service.with_broadcaster(Arc::new(RefusingAndBreakingEvictions {
            dir: dir.path().to_path_buf(),
        }));
        let utxos = service.utxos().await.unwrap();

        let err = pay(&service).await.unwrap_err();
        let txid = err
            .downcast_ref::<BroadcastFailed>()
            .unwrap_or_else(|| panic!("expected BroadcastFailed, got: {err}"))
            .txid;
        let status = status_from(&err);
        assert_eq!(status.code(), tonic::Code::Internal);
        assert_eq!(
            error::detail(&status).unwrap().reason(),
            Reason::BroadcastFailed
        );
        let [coin] = &utxos[..] else {
            panic!("one funded coin");
        };
        let coin = OutPoint::new(coin.tx_id, coin.vout);
        assert!(is_recorded(&service, txid).await, "in this session");
        assert!(!holds_coin(&service, coin).await, "in this session");
        drop(service);
        let reopened =
            BMPWalletServiceImpl::<FundingChainDataSource>::new(dir.path(), Network::Regtest);
        reopened.open_or_create_wallet(PASSWORD).await.unwrap();
        assert!(is_recorded(&reopened, txid).await, "on disk");
        assert!(!holds_coin(&reopened, coin).await, "on disk");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failed_send_returns_the_txid_and_keeps_the_transaction_recorded() {
        let (_dir, service) = funded_service().await;

        let txid = send_with_failing_broadcast(&service).await;

        let txs = service.transactions().await.unwrap();
        assert!(
            txs.iter().any(|t| t.tx_id == txid),
            "tx must stay recorded, not abandoned"
        );
    }

    /// A payment gate that refuses with `held`, or else locks `coins` when it settles.
    struct TestGate {
        held: Option<PaymentHeld>,
        coins: Vec<OutPoint>,
        prepared: AtomicU32,
        settled: AtomicU32,
    }

    impl PaymentGate for TestGate {
        fn prepare<'a>(&'a self, _: &'a dyn TradeWallet) -> BoxFuture<'a, ()> {
            self.prepared.fetch_add(1, Ordering::SeqCst);
            Box::pin(future::ready(()))
        }

        fn settle(&self, wallet: &mut (dyn ProtocolWalletApi + Send)) -> Result<(), PaymentHeld> {
            self.settled.fetch_add(1, Ordering::SeqCst);
            if let Some(held) = self.held {
                return Err(held);
            }
            for coin in &self.coins {
                wallet.lock_utxo(*coin).expect("a coin of the wallet");
            }
            Ok(())
        }
    }

    /// A payment gate whose coin steps take the given time, as a slow disk makes them.
    struct SlowGate(Duration);

    impl PaymentGate for SlowGate {
        fn prepare<'a>(&'a self, _: &'a dyn TradeWallet) -> BoxFuture<'a, ()> {
            Box::pin(future::ready(()))
        }

        fn settle(&self, _: &mut (dyn ProtocolWalletApi + Send)) -> Result<(), PaymentHeld> {
            std::thread::sleep(self.0);
            Ok(())
        }
    }

    /// The wait limit counts from the arrival to the record: a send whose coin steps end past it
    /// records nothing, as one that waited past it for a lock.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_send_whose_coin_steps_end_past_its_wait_limit_records_nothing() {
        const LIMIT: Duration = Duration::from_millis(300);
        let (_dir, service) = funded_service().await;
        let service = service
            .with_broadcaster(ScriptedBroadcaster::new([Outcome::Accept]))
            .with_send_wait_limit(LIMIT);
        service.set_payment_gate(Arc::new(SlowGate(LIMIT * 2)));
        let before = service.transactions().await.unwrap().len();

        let err = service
            .send_to_address(
                PASSWORD,
                REGTEST_ADDRESS.parse().unwrap(),
                Amount::from_sat(10_000),
                None,
            )
            .await
            .expect_err("past its wait limit");

        assert_eq!(
            reason_and_outcome(&err),
            (Reason::DaemonNotReady, error::Outcome::NotAppliedRetryable),
            "{err:#}"
        );
        assert!(err.downcast_ref::<SendWaitExpired>().is_some(), "{err:#}");
        // The coin steps, not another operation, used up the limit, which is under a second.
        assert_eq!(
            err.to_string(),
            "the payment was not made: the send's wait limit of 300ms ran out by the end of its \
             password check and the trades' coin steps"
        );
        assert_eq!(service.transactions().await.unwrap().len(), before);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_payment_waits_for_the_coin_steps_of_the_trades() {
        for (held, expected) in [
            (
                PaymentHeld::NotReady,
                (Reason::DaemonNotReady, error::Outcome::NotAppliedRetryable),
            ),
            (
                PaymentHeld::StoreFailure,
                (Reason::DaemonNotReady, error::Outcome::NotAppliedRetryable),
            ),
        ] {
            let (_dir, service) = funded_service().await;
            let gate = Arc::new(TestGate {
                held: Some(held),
                coins: vec![],
                prepared: AtomicU32::new(0),
                settled: AtomicU32::new(0),
            });
            service.set_payment_gate(Arc::clone(&gate) as _);
            let before = service.transactions().await.unwrap().len();

            let refused = pay(&service).await.expect_err("held back");

            assert_eq!(reason_and_outcome(&refused), expected, "{refused:#}");
            let message = status_from(&refused).message().to_owned();
            assert!(message.contains(&held.to_string()), "{message}");
            assert_eq!(gate.prepared.load(Ordering::SeqCst), 1);
            assert_eq!(service.transactions().await.unwrap().len(), before);
            assert!(service.utxos().await.unwrap().iter().all(|u| !u.is_locked));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_coin_steps_run_before_a_payment_selects_its_coins() {
        // The gate locks every coin, as the coin steps lock those of trades: a payment that
        // selected first would be made.
        let (_dir, service) = funded_service().await;
        let coins = service
            .utxos()
            .await
            .unwrap()
            .iter()
            .map(|u| OutPoint::new(u.tx_id, u.vout))
            .collect();
        service.set_payment_gate(Arc::new(TestGate {
            held: None,
            coins,
            prepared: AtomicU32::new(0),
            settled: AtomicU32::new(0),
        }));

        let refused = pay(&service).await.expect_err("no free coin");

        assert_eq!(
            reason_and_outcome(&refused).0,
            Reason::InsufficientFunds,
            "{refused:#}"
        );
    }

    /// A second gate is a wiring error of the daemon: a debug build stops at it, a release build
    /// warns and keeps the first gate.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_second_payment_gate_is_a_wiring_error() {
        let (_dir, service) = funded_service().await;
        let gate = |held: Option<PaymentHeld>| {
            Arc::new(TestGate {
                held,
                coins: vec![],
                prepared: AtomicU32::new(0),
                settled: AtomicU32::new(0),
            })
        };
        service.set_payment_gate(gate(Some(PaymentHeld::NotReady)));

        let second = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            service.set_payment_gate(gate(None));
        }));

        if cfg!(debug_assertions) {
            let panic = second.expect_err("a debug build stops at it");
            let message = panic
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| panic.downcast_ref::<String>().map(String::as_str))
                .unwrap_or_default();
            assert!(message.contains("already has a payment gate"), "{message}");
        } else {
            assert!(second.is_ok(), "a release build goes on");
        }
        let refused = pay(&service).await.expect_err("the first gate holds it");
        assert_eq!(
            reason_and_outcome(&refused).0,
            Reason::DaemonNotReady,
            "{refused:#}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_closed_wallet_is_reported_before_the_payment_gate() {
        let (_dir, service) = open_service().await;
        let closed = BMPWalletServiceImpl::<NoopChainDataSource>::new(
            service.wallet_dir.clone(),
            Network::Regtest,
        )
        .with_broadcaster(Arc::new(UnreachableBroadcaster));
        let gate = Arc::new(TestGate {
            held: Some(PaymentHeld::NotReady),
            coins: vec![],
            prepared: AtomicU32::new(0),
            settled: AtomicU32::new(0),
        });
        closed.set_payment_gate(Arc::clone(&gate) as _);

        let refused = pay(&closed).await.expect_err("not open");

        assert_eq!(reason_and_outcome(&refused).0, Reason::WalletNotOpen);
        assert_eq!(
            gate.prepared.load(Ordering::SeqCst),
            0,
            "no load without the key"
        );
    }

    /// A payment that arrives while the wallet opens waits for the open, and must then pass the
    /// gate as one that found the wallet open: the coin steps of the start have not run yet.
    /// The open is stopped at the store key, which the test holds, until the payment waits for
    /// the wallet.
    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn a_payment_that_waited_for_the_open_passes_the_gate() {
        let (dir, service) = funded_service().await;
        let before = service.transactions().await.unwrap().len();
        drop(service);
        let service = Arc::new(
            BMPWalletServiceImpl::<FundingChainDataSource>::new(dir.path(), Network::Regtest)
                .with_broadcaster(Arc::new(UnreachableBroadcaster)),
        );
        let gate = Arc::new(TestGate {
            held: Some(PaymentHeld::NotReady),
            coins: vec![],
            prepared: AtomicU32::new(0),
            settled: AtomicU32::new(0),
        });
        service.set_payment_gate(Arc::clone(&gate) as _);
        let held = service.store_key();
        let asked = service.key_waits.load(Ordering::SeqCst);
        let opening = tokio::spawn({
            let service = Arc::clone(&service);
            async move { service.open_or_create_wallet(PASSWORD).await }
        });
        let until = Instant::now() + Duration::from_secs(30);
        while service.key_waits.load(Ordering::SeqCst) == asked {
            assert!(Instant::now() < until, "the open never asked for the key");
            std::thread::sleep(Duration::from_millis(5));
        }
        let paying = tokio::spawn({
            let service = Arc::clone(&service);
            async move { pay(&*service).await }
        });
        // Polled without an await, as the key's guard is held: once the payment holds the
        // operation lock it has chosen its gate and waits for the wallet.
        while service.tx_operation.try_lock().is_ok() {
            assert!(
                Instant::now() < until,
                "the payment never waited for the wallet"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(held);

        time::timeout(Duration::from_secs(30), opening)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let refused = time::timeout(Duration::from_secs(30), paying)
            .await
            .unwrap()
            .unwrap()
            .expect_err("held back");

        assert_eq!(
            reason_and_outcome(&refused),
            (Reason::DaemonNotReady, error::Outcome::NotAppliedRetryable),
            "{refused:#}"
        );
        assert_eq!(gate.settled.load(Ordering::SeqCst), 1);
        assert_eq!(
            gate.prepared.load(Ordering::SeqCst),
            0,
            "no load without the key"
        );
        assert!(service.utxos().await.unwrap().iter().all(|u| !u.is_locked));
        assert_eq!(service.transactions().await.unwrap().len(), before);
    }

    fn rpc_error(code: i32) -> ChainApiError {
        use bdk_bitcoind_rpc::bitcoincore_rpc::Error as CoreError;
        use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::error::{Error as JsonRpcError, RpcError};

        ChainApiError::backend(CoreError::JsonRpc(JsonRpcError::Rpc(RpcError {
            code,
            message: "test".into(),
            data: None,
        })))
    }

    enum Outcome {
        Accept,
        Fail,
        Rpc(i32),
        /// An HTTP status from the node before it ran the call.
        Http(u16),
    }

    /// Answers successive broadcasts with the scripted outcomes and records what it was asked.
    struct ScriptedBroadcaster {
        outcomes: Mutex<VecDeque<Outcome>>,
        seen: Mutex<Vec<Transaction>>,
    }

    impl ScriptedBroadcaster {
        fn new(outcomes: impl IntoIterator<Item = Outcome>) -> Arc<Self> {
            Arc::new(Self {
                outcomes: Mutex::new(outcomes.into_iter().collect()),
                seen: Mutex::new(Vec::new()),
            })
        }

        fn seen(&self) -> Vec<Txid> {
            self.seen_txs()
                .iter()
                .map(Transaction::compute_txid)
                .collect()
        }

        fn seen_txs(&self) -> Vec<Transaction> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl ChainApi for ScriptedBroadcaster {
        fn transaction_broadcast(&self, tx: &Transaction) -> Result<Txid, ChainApiError> {
            use bdk_bitcoind_rpc::bitcoincore_rpc::Error as CoreError;
            use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::error::Error as JsonRpcError;
            use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::simple_http::Error as HttpError;

            let txid = tx.compute_txid();
            self.seen.lock().unwrap().push(tx.clone());
            match self
                .outcomes
                .lock()
                .unwrap()
                .pop_front()
                .expect("unscripted broadcast")
            {
                Outcome::Accept => Ok(txid),
                Outcome::Fail => Err(ChainApiError::backend(std::io::Error::other(
                    "node unreachable",
                ))),
                Outcome::Rpc(code) => Err(rpc_error(code)),
                Outcome::Http(code) => Err(ChainApiError::backend(CoreError::JsonRpc(
                    JsonRpcError::Transport(Box::new(HttpError::HttpErrorCode(code))),
                ))),
            }
        }
    }

    /// A funded wallet whose only coin is locked, as a trade's funding coin is, and a tx
    /// spending that coin, published through a broadcaster answering with `outcome`.
    async fn publish_trade_tx_with(
        outcome: Outcome,
    ) -> (
        tempfile::TempDir,
        BMPWalletServiceImpl<FundingChainDataSource>,
        UtxoInfo,
        anyhow::Result<Txid>,
    ) {
        let (dir, service, coin, tx) = trade_tx_with([outcome]).await;
        let result = TradeWallet::publish(&service, &tx).await;
        (dir, service, coin, result)
    }

    /// As [`publish_trade_tx_with`], but leaves publishing the tx to the caller, with a
    /// broadcaster answering with `outcomes` in turn.
    async fn trade_tx_with(
        outcomes: impl IntoIterator<Item = Outcome>,
    ) -> (
        tempfile::TempDir,
        BMPWalletServiceImpl<FundingChainDataSource>,
        UtxoInfo,
        Transaction,
    ) {
        trade_tx_through(ScriptedBroadcaster::new(outcomes)).await
    }

    /// As [`trade_tx_with`], through `broadcaster`.
    async fn trade_tx_through(
        broadcaster: Arc<dyn ChainApi>,
    ) -> (
        tempfile::TempDir,
        BMPWalletServiceImpl<FundingChainDataSource>,
        UtxoInfo,
        Transaction,
    ) {
        use bdk_wallet::bitcoin::absolute::LockTime;
        use bdk_wallet::bitcoin::transaction::Version;
        use bdk_wallet::bitcoin::{OutPoint, TxIn, TxOut};

        let (dir, service) = funded_service().await;
        let service = service.with_broadcaster(broadcaster);
        let coin = service.utxos().await.unwrap().remove(0);
        let outpoint = OutPoint::new(coin.tx_id, coin.vout);
        TradeWallet::lock(&service)
            .await
            .unwrap()
            .lock_utxo(outpoint)
            .unwrap();
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: address_info(REGTEST_ADDRESS).address.script_pubkey(),
            }],
        };
        (dir, service, coin, tx)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_trade_tx_only_the_peers_got_is_recorded_whatever_they_answered() {
        // With the node down or starting up, a peer's fetch is all the wallet learns: it says
        // nothing of whether the peers took the tx, which may be on the network either way. So
        // it is recorded, its coin counted as spent until the tx confirms or is abandoned, and
        // whether it is mined is the chain engine's to tell (its alert after FINAL_DEPTH blocks).
        // (the node's answer, the peers' answer, published)
        for (node, peers, published) in [
            (Outcome::Fail, Outcome::Accept, true),
            (Outcome::Rpc(RPC_IN_WARMUP), Outcome::Accept, true),
            (Outcome::Fail, Outcome::Fail, false),
        ] {
            let to_peers = ScriptedBroadcaster::new([peers]);
            let broadcaster = CoreThenPeersChainApi::new(
                ScriptedBroadcaster::new([node]),
                Arc::clone(&to_peers) as _,
            );
            let (_dir, service, _coin, tx) = trade_tx_through(Arc::new(broadcaster)).await;
            let txid = tx.compute_txid();
            let result = TradeWallet::publish(&service, &tx).await;
            match result {
                Ok(published_txid) => assert!(published && published_txid == txid),
                Err(err) => assert!(
                    !published && err.downcast_ref::<BroadcastFailed>().is_some(),
                    "{err}"
                ),
            }
            assert_eq!(to_peers.seen(), vec![txid]);
            assert!(
                service
                    .transactions()
                    .await
                    .unwrap()
                    .iter()
                    .any(|t| t.tx_id == txid),
                "recorded"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_payment_only_the_peers_got_is_recorded_and_answered_as_sent() {
        // As for a trade tx: with the node down, a peer's fetch is all the wallet learns. The
        // payment is in no outbox, so its confirmation is the user's to watch.
        let (_dir, service) = funded_service().await;
        let to_peers = ScriptedBroadcaster::new([Outcome::Accept]);
        let service = service.with_broadcaster(Arc::new(CoreThenPeersChainApi::new(
            ScriptedBroadcaster::new([Outcome::Fail]),
            Arc::clone(&to_peers) as _,
        )));
        let txid = service
            .send_to_address(
                PASSWORD,
                REGTEST_ADDRESS.parse().unwrap(),
                Amount::from_sat(10_000),
                None,
            )
            .await
            .unwrap();
        assert_eq!(to_peers.seen(), vec![txid]);
        assert!(
            service
                .transactions()
                .await
                .unwrap()
                .iter()
                .any(|t| t.tx_id == txid),
            "recorded"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_trade_tx_the_node_rejects_is_not_recorded() {
        // -26: e.g. a peer's invalid signature.
        let (_dir, service, coin, result) = publish_trade_tx_with(Outcome::Rpc(-26)).await;

        let err = result.unwrap_err();
        let rejected = err
            .downcast_ref::<BroadcastRejected>()
            .unwrap_or_else(|| panic!("expected BroadcastRejected, got: {err}"));
        let status = status_from(&err);
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            status
                .metadata()
                .get("x-broadcast-failed-txid")
                .unwrap()
                .to_str()
                .unwrap(),
            rejected.txid.to_string()
        );
        assert!(
            !service
                .transactions()
                .await
                .unwrap()
                .iter()
                .any(|t| t.tx_id == rejected.txid),
            "a rejected tx must not be recorded"
        );
        let utxos = service.utxos().await.unwrap();
        assert!(
            utxos
                .iter()
                .any(|u| u.tx_id == coin.tx_id && u.vout == coin.vout && u.is_locked),
            "the coin must stay unspent and reserved, got: {utxos:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_trade_tx_with_an_unknown_broadcast_outcome_is_recorded() {
        let (_dir, service, _coin, result) = publish_trade_tx_with(Outcome::Fail).await;

        let err = result.unwrap_err();
        let failed = err
            .downcast_ref::<BroadcastFailed>()
            .unwrap_or_else(|| panic!("expected BroadcastFailed, got: {err}"));
        assert_eq!(status_from(&err).code(), tonic::Code::Internal);
        assert!(
            service
                .transactions()
                .await
                .unwrap()
                .iter()
                .any(|t| t.tx_id == failed.txid),
            "it may have reached the network, so it must stay recorded"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_accepted_trade_tx_is_recorded() {
        for outcome in [Outcome::Accept, Outcome::Rpc(-27)] {
            let (_dir, service, coin, result) = publish_trade_tx_with(outcome).await;

            let txid = result.unwrap();
            assert!(
                service
                    .transactions()
                    .await
                    .unwrap()
                    .iter()
                    .any(|t| t.tx_id == txid)
            );
            assert!(
                !service
                    .utxos()
                    .await
                    .unwrap()
                    .iter()
                    .any(|u| u.tx_id == coin.tx_id && u.vout == coin.vout),
                "the spent coin must be gone"
            );
        }
    }

    #[test]
    fn a_failing_initial_sync_is_retried_less_often_up_to_the_poll_period() {
        let poll = Duration::from_secs(30);
        let waits = (0..=8)
            .map(|failed| initial_sync_retry(failed, poll).as_millis())
            .collect::<Vec<_>>();
        assert_eq!(
            waits,
            [500, 500, 1000, 2000, 4000, 8000, 16_000, 30_000, 30_000]
        );
        assert_eq!(initial_sync_retry(u32::MAX, poll), poll);
        // A poll period below the wait for an open wallet does not shorten it.
        let fast = Duration::from_millis(200);
        assert_eq!(initial_sync_retry(9, fast), WALLET_OPEN_POLL_PERIOD);
    }

    #[test]
    fn a_sync_failure_that_lasts_is_warned_about_again() {
        assert!(is_sync_failure_warn_due(None), "the first failure");
        assert!(!is_sync_failure_warn_due(Some(Duration::from_secs(10))));
        assert!(!is_sync_failure_warn_due(Some(Duration::from_secs(599))));
        assert!(is_sync_failure_warn_due(Some(SYNC_FAILURE_WARN_INTERVAL)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_trade_tx_the_wallet_fails_to_record_is_reported_with_its_txid() {
        // The node takes the tx both times; the second time it is already in its mempool.
        let (dir, service, _coin, tx) = trade_tx_with([Outcome::Accept, Outcome::Accept]).await;
        let txid = tx.compute_txid();
        let storage = DBStorage::File(dir.path().to_path_buf());
        let salt = storage.load_salt(BMPWallet::DB_NAME).unwrap();
        let db = storage.open(BMPWallet::DB_NAME).unwrap();
        let key = derive_key_from_password(&PASSWORD.parse().unwrap(), &salt).unwrap();
        db.pragma_update(None, "key", key.as_str()).unwrap();
        db.execute_batch(
            "CREATE TRIGGER fail_record BEFORE INSERT ON bdk_txs \
             BEGIN SELECT RAISE(ABORT, 'tx write failed'); END",
        )
        .unwrap();

        let err = TradeWallet::publish(&service, &tx).await.unwrap_err();
        let failed = err
            .downcast_ref::<RecordFailed>()
            .unwrap_or_else(|| panic!("expected RecordFailed, got: {err}"));
        assert_eq!(failed.txid, txid);
        let status = status_from(&err);
        assert_eq!(status.code(), tonic::Code::Internal);
        assert_eq!(
            status
                .metadata()
                .get("x-broadcast-failed-txid")
                .unwrap()
                .to_str()
                .unwrap(),
            txid.to_string()
        );

        // Publishing again once the database works records the tx for good.
        db.execute_batch("DROP TRIGGER fail_record").unwrap();
        drop(db);
        assert_eq!(TradeWallet::publish(&service, &tx).await.unwrap(), txid);
        drop(service);
        let reloaded =
            BMPWalletServiceImpl::<NoopChainDataSource>::new(dir.path(), Network::Regtest);
        reloaded.open_or_create_wallet(PASSWORD).await.unwrap();
        assert!(
            reloaded
                .transactions()
                .await
                .unwrap()
                .iter()
                .any(|t| t.tx_id == txid)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_trade_tx_refused_by_a_node_still_starting_up_is_retryable() {
        let (_dir, service, _coin, result) = publish_trade_tx_with(Outcome::Rpc(-28)).await;

        let err = result.unwrap_err();
        let rejected = err
            .downcast_ref::<BroadcastRejected>()
            .unwrap_or_else(|| panic!("expected BroadcastRejected, got: {err}"));
        let status = status_from(&err);
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert!(status.metadata().get("x-broadcast-failed-txid").is_some());
        assert!(
            !service
                .transactions()
                .await
                .unwrap()
                .iter()
                .any(|t| t.tx_id == rejected.txid),
            "the node did not take it, so it must not be recorded"
        );
    }

    #[test]
    fn broadcast_errors_are_classified_by_what_the_node_answered() {
        use bdk_bitcoind_rpc::bitcoincore_rpc::Error as CoreError;
        use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::error::Error as JsonRpcError;
        use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::simple_http::Error as HttpError;

        let transport = |error: HttpError| {
            ChainApiError::backend(CoreError::JsonRpc(JsonRpcError::Transport(Box::new(error))))
        };
        let refused = |error: ChainApiError| BroadcastRejected {
            txid: Txid::all_zeros(),
            source: error,
        };
        // (error, rejected by the node, already in its UTXO set, worth retrying shortly)
        let cases = [
            // Invalid or non-standard, e.g. a bad peer signature, or a fee below the floor.
            (rpc_error(-26), true, false, false),
            // Inputs missing or spent.
            (rpc_error(-25), true, false, false),
            // `publish` checks this one first: the tx is already confirmed.
            (rpc_error(-27), true, true, false),
            (rpc_error(-28), true, false, true),
            // Any other RPC error answer is the node's too, so a refusal: a misc error, a bad
            // parameter, a tx that does not decode, and an internal error.
            (rpc_error(-1), true, false, false),
            (rpc_error(-8), true, false, false),
            (rpc_error(-22), true, false, false),
            (rpc_error(-32603), true, false, false),
            (transport(HttpError::HttpErrorCode(401)), true, false, false),
            (transport(HttpError::HttpErrorCode(403)), true, false, false),
            // The node may have run the call: the client may have resent it before failing.
            (
                transport(HttpError::HttpErrorCode(500)),
                false,
                false,
                false,
            ),
            (
                transport(HttpError::SocketError(
                    std::io::ErrorKind::ConnectionRefused.into(),
                )),
                false,
                false,
                false,
            ),
            (
                ChainApiError::backend(std::io::Error::other("connection reset")),
                false,
                false,
                false,
            ),
        ];
        for (error, rejected, in_utxo_set, warming_up) in cases {
            let what = error.to_string();
            assert_eq!(is_rejected_by_node(&error), rejected, "{what}");
            assert_eq!(is_already_in_utxo_set(&error), in_utxo_set, "{what}");
            assert_eq!(refused(error).is_node_warming_up(), warming_up, "{what}");
        }
    }

    #[test]
    fn a_tx_goes_to_the_peers_only_when_the_node_did_not_answer() {
        use bdk_bitcoind_rpc::bitcoincore_rpc::Error as CoreError;
        use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::error::Error as JsonRpcError;
        use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::simple_http::Error as HttpError;

        /// The node refused the call for its credentials, with HTTP status `code`.
        fn refused(code: u16) -> std::result::Result<Txid, ChainApiError> {
            Err(ChainApiError::backend(CoreError::JsonRpc(
                JsonRpcError::Transport(Box::new(HttpError::HttpErrorCode(code))),
            )))
        }

        type Answering = fn() -> std::result::Result<Txid, ChainApiError>;
        struct Answer(Answering, AtomicU32);
        impl ChainApi for Answer {
            fn transaction_broadcast(
                &self,
                _: &Transaction,
            ) -> std::result::Result<Txid, ChainApiError> {
                self.1.fetch_add(1, Ordering::SeqCst);
                self.0()
            }
        }
        let tx = Transaction {
            version: bdk_wallet::bitcoin::transaction::Version::TWO,
            lock_time: bdk_wallet::bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        let relayed = || Ok(Txid::all_zeros());
        // (the node's answer, the peers asked, broadcast)
        let cases: [(Answering, u32, bool); 6] = [
            (|| Ok(Txid::all_zeros()), 0, true),
            // Refused as invalid: the node's word stands, and the peers are not asked.
            (|| Err(rpc_error(-26)), 0, false),
            // Still starting up: the node read nothing.
            (|| Err(rpc_error(RPC_IN_WARMUP)), 1, true),
            // Credentials refused before the call ran: the node read nothing either.
            (|| refused(401), 1, true),
            (|| refused(403), 1, true),
            (
                || {
                    Err(ChainApiError::backend(std::io::Error::from(
                        std::io::ErrorKind::ConnectionRefused,
                    )))
                },
                1,
                true,
            ),
        ];
        for (core_answer, peers_asked, ok) in cases {
            let peers = Arc::new(Answer(relayed, AtomicU32::new(0)));
            let api = CoreThenPeersChainApi::new(
                Arc::new(Answer(core_answer, AtomicU32::new(0))),
                Arc::clone(&peers) as _,
            );
            assert_eq!(api.transaction_broadcast(&tx).is_ok(), ok);
            assert_eq!(peers.1.load(Ordering::SeqCst), peers_asked);
        }
    }

    /// A payment that was recorded but not broadcast, with `broadcaster` installed afterwards.
    /// Its unconfirmed funding transaction is the payment's only ancestor, so rebroadcast sends
    /// the funding transaction first and the payment second.
    async fn pending_payment_with(
        broadcaster: Arc<dyn ChainApi>,
    ) -> (
        tempfile::TempDir,
        BMPWalletServiceImpl<FundingChainDataSource>,
        Txid,
    ) {
        let (dir, service) = funded_service().await;
        let txid = send_with_failing_broadcast(&service).await;
        (dir, service.with_broadcaster(broadcaster), txid)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failed_rebroadcast_reports_the_failure_and_changes_nothing() {
        let (_dir, service) = funded_service().await;
        let txid = send_with_failing_broadcast(&service).await;
        let before = service.transactions().await.unwrap().len();

        let err = service.rebroadcast_transaction(txid).await.unwrap_err();

        match err.downcast_ref::<RebroadcastError>() {
            Some(RebroadcastError::Failed {
                failed, broadcast, ..
            }) => {
                assert_ne!(
                    *failed, txid,
                    "the unconfirmed funding ancestor is sent first, so it fails first"
                );
                assert_eq!(broadcast.as_slice(), []);
            }
            other => panic!("expected RebroadcastError::Failed, got: {other:?}"),
        }
        let txs = service.transactions().await.unwrap();
        assert_eq!(txs.len(), before);
        assert!(txs.iter().any(|t| t.tx_id == txid));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rebroadcast_failure_of_the_requested_tx_reports_the_ancestors_already_sent() {
        let broadcaster = ScriptedBroadcaster::new([Outcome::Accept, Outcome::Fail]);
        let (_dir, service, txid) = pending_payment_with(broadcaster.clone()).await;

        let err = service.rebroadcast_transaction(txid).await.unwrap_err();

        let seen = broadcaster.seen();
        match err.downcast_ref::<RebroadcastError>() {
            Some(RebroadcastError::Failed {
                failed, broadcast, ..
            }) => {
                assert_eq!(*failed, txid);
                assert_eq!(broadcast, &vec![seen[0]]);
            }
            other => panic!("expected RebroadcastError::Failed, got: {other:?}"),
        }
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1], txid);
        let txs = service.transactions().await.unwrap();
        assert!(txs.iter().any(|t| t.tx_id == txid), "must stay recorded");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rebroadcast_treats_already_in_utxo_set_for_the_requested_tx_as_such() {
        let broadcaster = ScriptedBroadcaster::new([Outcome::Accept, Outcome::Rpc(-27)]);
        let (_dir, service, txid) = pending_payment_with(broadcaster).await;

        let err = service.rebroadcast_transaction(txid).await.unwrap_err();

        assert!(
            matches!(
                err.downcast_ref::<RebroadcastError>(),
                Some(RebroadcastError::AlreadyInUtxoSet(id)) if *id == txid
            ),
            "got: {err}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rebroadcast_skips_an_ancestor_that_is_already_in_the_utxo_set() {
        let broadcaster = ScriptedBroadcaster::new([Outcome::Rpc(-27), Outcome::Accept]);
        let (_dir, service, txid) = pending_payment_with(broadcaster.clone()).await;

        let broadcast = service.rebroadcast_transaction(txid).await.unwrap();

        assert_eq!(broadcast, vec![txid]);
        assert_eq!(
            broadcaster.seen().len(),
            2,
            "the ancestor was attempted first"
        );
    }

    /// Blocks inside `transaction_broadcast` until released, accepting every transaction.
    struct BlockingBroadcaster {
        entered: Mutex<mpsc::Sender<()>>,
        release: Mutex<mpsc::Receiver<()>>,
    }

    impl ChainApi for BlockingBroadcaster {
        fn transaction_broadcast(&self, tx: &Transaction) -> Result<Txid, ChainApiError> {
            let _ = self.entered.lock().unwrap().send(());
            self.release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .expect("test did not release the broadcaster");
            Ok(tx.compute_txid())
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_broadcast_leaves_the_wallet_to_others_but_not_the_next_payment() {
        // While the node answers, the wallet serves syncs and other calls; a second
        // payment waits until the first is out.
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let broadcaster = Arc::new(BlockingBroadcaster {
            entered: Mutex::new(entered_tx),
            release: Mutex::new(release_rx),
        });
        let (_dir, service) = funded_service().await;
        let service = Arc::new(service.with_broadcaster(broadcaster));
        let entered = Arc::new(Mutex::new(entered_rx));
        let wait_entered = || {
            let entered = Arc::clone(&entered);
            task::spawn_blocking(move || {
                entered
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            })
        };
        let send = |service: Arc<BMPWalletServiceImpl<FundingChainDataSource>>| async move {
            service
                .send_to_address(
                    PASSWORD,
                    REGTEST_ADDRESS.parse().unwrap(),
                    Amount::from_sat(10_000),
                    None,
                )
                .await
        };

        let first = tokio::spawn(send(Arc::clone(&service)));
        wait_entered().await.unwrap();
        let utxos = time::timeout(Duration::from_secs(5), service.utxos()).await;
        assert!(
            utxos.is_ok(),
            "the wallet lock is free during the broadcast"
        );
        time::timeout(
            Duration::from_secs(5),
            service.sync_once(&FundingChainDataSource),
        )
        .await
        .expect("a sync runs during the broadcast")
        .unwrap();
        let mut second = Box::pin(send(Arc::clone(&service)));
        assert!(
            (&mut second).now_or_never().is_none(),
            "the next payment waits for the first broadcast"
        );

        release_tx.send(()).unwrap();
        let first = time::timeout(Duration::from_secs(10), first)
            .await
            .expect("the first payment finishes")
            .unwrap()
            .unwrap();
        let second = tokio::spawn(second);
        wait_entered().await.unwrap();
        release_tx.send(()).unwrap();
        let second = time::timeout(Duration::from_secs(10), second)
            .await
            .expect("the second payment finishes")
            .unwrap()
            .unwrap();
        assert_ne!(first, second);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_trade_tx_broadcast_leaves_the_wallet_lock_free() {
        // The same on the trade path.
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (_dir, service, _coin, tx) = trade_tx_with([]).await;
        let service = Arc::new(service.with_broadcaster(Arc::new(BlockingBroadcaster {
            entered: Mutex::new(entered_tx),
            release: Mutex::new(release_rx),
        })));
        let publish = tokio::spawn({
            let service = Arc::clone(&service);
            let tx = tx.clone();
            async move { TradeWallet::publish(&*service, &tx).await }
        });
        task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(10)).unwrap())
            .await
            .unwrap();
        let locked = time::timeout(Duration::from_secs(5), TradeWallet::lock(&*service)).await;
        assert!(
            locked.is_ok(),
            "the wallet lock is free during the broadcast"
        );
        drop(locked);
        release_tx.send(()).unwrap();
        let txid = time::timeout(Duration::from_secs(10), publish)
            .await
            .expect("the publish finishes")
            .unwrap()
            .unwrap();
        assert_eq!(txid, tx.compute_txid());
        let recorded = service.transactions().await.unwrap();
        assert!(
            recorded.iter().any(|t| t.tx_id == txid),
            "recorded after the broadcast"
        );
    }

    #[test]
    fn a_send_waits_for_its_locks_for_60_s() {
        let dir = tempdir().unwrap();
        let service =
            BMPWalletServiceImpl::<FundingChainDataSource>::new(dir.path(), Network::Regtest);
        assert_eq!(service.send_wait_limit, Duration::from_secs(60));
    }

    /// A send parked behind a lock that another operation holds for longer than the send's wait
    /// limit fails as not applied, behind the operation lock and behind the wallet lock, and
    /// records nothing, also once the lock is free. A later send pays.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_send_parked_behind_a_lock_past_its_wait_limit_fails_as_not_applied() {
        const LIMIT: Duration = Duration::from_millis(300);
        for behind_the_wallet_lock in [false, true] {
            let (_dir, service) = funded_service().await;
            let service = service
                .with_broadcaster(ScriptedBroadcaster::new([Outcome::Accept, Outcome::Accept]))
                .with_send_wait_limit(LIMIT);
            let before = service.transactions().await.unwrap().len();
            let send = || {
                service.send_to_address(
                    PASSWORD,
                    REGTEST_ADDRESS.parse().unwrap(),
                    Amount::from_sat(10_000),
                    None,
                )
            };

            let started = Instant::now();
            let (failed, held_for) = if behind_the_wallet_lock {
                let held = service.wallet.lock().await;
                let failed = time::timeout(Duration::from_secs(10), send()).await;
                let held_for = started.elapsed();
                drop(held);
                (failed, held_for)
            } else {
                let held = service.tx_operation.lock().await;
                let failed = time::timeout(Duration::from_secs(10), send()).await;
                let held_for = started.elapsed();
                drop(held);
                (failed, held_for)
            };
            let err = failed
                .expect("the send gives up at its wait limit")
                .expect_err("no payment while the lock is held");

            assert!(held_for >= LIMIT, "{held_for:?}");
            assert_eq!(
                err.to_string(),
                "the payment was not made: the send's wait limit of 300ms ran out while it waited \
                 for the wallet, which another operation held, or for the trades' coin steps"
            );
            let status = status_from(&err);
            let detail = error::detail(&status).expect("a detail");
            assert_eq!(
                (detail.reason(), detail.outcome()),
                (Reason::DaemonNotReady, error::Outcome::NotAppliedRetryable),
                "behind the wallet lock: {behind_the_wallet_lock}, {err:#}"
            );
            assert!(service.tx_operation.try_lock().is_ok());
            time::sleep(SETTLE).await;
            assert_eq!(
                service.transactions().await.unwrap().len(),
                before,
                "nothing was recorded"
            );
            // With the daemon's limit: the short one also bounds the password check, whose
            // Argon2 can take longer than it in a debug build under load.
            let service = service.with_send_wait_limit(SEND_WAIT_LIMIT);
            service
                .send_to_address(
                    PASSWORD,
                    REGTEST_ADDRESS.parse().unwrap(),
                    Amount::from_sat(10_000),
                    None,
                )
                .await
                .expect("a later send pays");
            assert_eq!(service.transactions().await.unwrap().len(), before + 1);
        }
    }

    /// `service` served as `wallet.Wallet` on a local TCP port, as musigd serves it (with its
    /// keepalive) but without the token check, and the number of calls that reached the service
    /// so far.
    async fn serve(
        service: Arc<BMPWalletServiceImpl<FundingChainDataSource>>,
    ) -> (std::net::SocketAddr, Arc<AtomicU32>) {
        let builder = crate::daemon::server_builder(
            crate::daemon::KEEPALIVE_INTERVAL,
            crate::daemon::KEEPALIVE_TIMEOUT,
        );
        serve_with(service, builder).await
    }

    /// `service` served on a local TCP port by `builder`.
    async fn serve_with(
        service: Arc<BMPWalletServiceImpl<FundingChainDataSource>>,
        mut builder: tonic::transport::Server,
    ) -> (std::net::SocketAddr, Arc<AtomicU32>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let arrived = Arc::new(AtomicU32::new(0));
        let counted = Arc::clone(&arrived);
        let wallet = BmpWalletServer::with_interceptor(
            BmpWalletImpl {
                wallet_service: service,
            },
            move |request: Request<()>| {
                counted.fetch_add(1, Ordering::SeqCst);
                Ok(request)
            },
        );
        tokio::spawn(
            builder
                .add_service(wallet)
                .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
        );
        (addr, arrived)
    }

    async fn wallet_client(
        addr: std::net::SocketAddr,
    ) -> bmp_wallet::wallet_client::WalletClient<tonic::transport::Channel> {
        let channel = tonic::transport::Channel::from_shared(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        bmp_wallet::wallet_client::WalletClient::new(channel)
    }

    /// Forwards one connection from a local port to `server` until the returned task is
    /// aborted, which closes both sides at the TCP level, with no reset of any stream.
    async fn tcp_proxy(server: std::net::SocketAddr) -> (std::net::SocketAddr, JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut inbound, _) = listener.accept().await.unwrap();
            let mut outbound = tokio::net::TcpStream::connect(server).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
        });
        (addr, task)
    }

    /// Forwards one connection from a local port to `server` until the returned sender fires;
    /// from then on it forwards nothing and keeps both sockets open, as a tunnel whose far end
    /// died leaves the server's socket: no FIN, no reset.
    async fn freezing_tcp_proxy(
        server: std::net::SocketAddr,
    ) -> (
        std::net::SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (freeze, frozen) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let (mut inbound, _) = listener.accept().await.unwrap();
            let mut outbound = tokio::net::TcpStream::connect(server).await.unwrap();
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                _ = frozen => future::pending::<()>().await,
            }
        });
        (addr, freeze, task)
    }

    fn payment_request() -> SendToAddressRequest {
        SendToAddressRequest {
            passphrase: PASSWORD.to_owned(),
            address: Some(bmp_wallet::PubAddressInfo {
                address: REGTEST_ADDRESS.to_owned(),
            }),
            amount: 10_000,
            fee_rate_per_kwu: None,
        }
    }

    /// A funded service whose node takes every payment, served on a local port.
    async fn served_funded_service() -> (
        tempfile::TempDir,
        Arc<BMPWalletServiceImpl<FundingChainDataSource>>,
        std::net::SocketAddr,
        Arc<AtomicU32>,
    ) {
        let (dir, service) = funded_service().await;
        let service =
            Arc::new(service.with_broadcaster(ScriptedBroadcaster::new([Outcome::Accept])));
        let (addr, arrived) = serve(Arc::clone(&service)).await;
        (dir, service, addr, arrived)
    }

    /// Waits until `n` calls reached the service.
    async fn reached(arrived: &AtomicU32, n: u32) {
        time::timeout(Duration::from_secs(10), async {
            while arrived.load(Ordering::SeqCst) < n {
                time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the call reached the service");
    }

    /// Waits until a `SendToAddress` handler waits for the operation lock. The count goes up in
    /// the same poll of the handler that then parks it on the lock, so once the test sees it,
    /// nothing can drop the handler before it waits there.
    async fn operation_lock_awaited(service: &BMPWalletServiceImpl<FundingChainDataSource>) {
        time::timeout(Duration::from_secs(10), async {
            while service.operation_waits.load(Ordering::SeqCst) == 0 {
                time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the handler waits for the operation lock");
    }

    /// Waits until a handler holds the operation lock, as one that waits for the wallet lock does.
    async fn operation_lock_taken(service: &BMPWalletServiceImpl<FundingChainDataSource>) {
        time::timeout(Duration::from_secs(10), async {
            while service.tx_operation.try_lock().is_ok() {
                time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the handler holds the operation lock while it waits");
    }

    /// Long enough for the server to act on a reset or a closed connection, and for a payment
    /// whose handler went on to be recorded.
    const SETTLE: Duration = Duration::from_secs(1);

    /// The premise of a client that checks the transaction list after a send of unknown outcome:
    /// a `SendToAddress` handler that waits behind another operation is dropped, with nothing
    /// recorded, once its client cancels the call (an HTTP/2 stream reset), and the client then
    /// closes the connection. Shown on a real tonic server: the handler is gone before the lock
    /// is free, so the release finds no waiter, and no payment follows.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_send_waiting_for_the_operation_lock_is_dropped_when_its_client_cancels() {
        let (_dir, service, addr, _arrived) = served_funded_service().await;
        let before = service.transactions().await.unwrap().len();
        let mut client = wallet_client(addr).await;
        let held = service.tx_operation.lock().await;
        let call = tokio::spawn({
            let mut client = client.clone();
            async move { client.send_to_address(payment_request()).await }
        });
        operation_lock_awaited(&service).await;

        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        // On the same connection, so the server has read the reset before this answer.
        client
            .is_wallet_ready(IsWalletReadyRequest {})
            .await
            .unwrap();
        time::sleep(SETTLE).await;
        drop(held);
        let free = service.tx_operation.try_lock().is_ok();
        drop(client);
        time::sleep(SETTLE).await;

        assert!(free, "the cancelled handler no longer waits for the lock");
        assert_eq!(
            service.transactions().await.unwrap().len(),
            before,
            "nothing was recorded"
        );
    }

    /// As above, with the connection closed under the call (both sides of a TCP proxy shut,
    /// no stream reset sent).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_send_waiting_for_the_operation_lock_is_dropped_when_its_connection_closes() {
        let (_dir, service, addr, _arrived) = served_funded_service().await;
        let before = service.transactions().await.unwrap().len();
        let (proxied, proxy) = tcp_proxy(addr).await;
        let mut client = wallet_client(proxied).await;
        let held = service.tx_operation.lock().await;
        let call = tokio::spawn(async move { client.send_to_address(payment_request()).await });
        operation_lock_awaited(&service).await;

        proxy.abort();
        let failed = time::timeout(Duration::from_secs(10), call)
            .await
            .expect("the client sees the closed connection")
            .unwrap();
        assert!(failed.is_err(), "{failed:?}");
        time::sleep(SETTLE).await;
        drop(held);
        let free = service.tx_operation.try_lock().is_ok();
        time::sleep(SETTLE).await;

        assert!(
            free,
            "the handler of the closed connection no longer waits for the lock"
        );
        assert_eq!(
            service.transactions().await.unwrap().len(),
            before,
            "nothing was recorded"
        );
    }

    /// A connection that goes silent, with no FIN and no reset, is closed by the server's HTTP/2
    /// keepalive (here with short times, through the builder musigd uses), which drops a send
    /// waiting there for the operation lock: once the lock is free, nothing is recorded.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_send_behind_a_silent_connection_is_dropped_by_the_keepalive() {
        const KEEPALIVE: Duration = Duration::from_millis(200);
        let (_dir, service) = funded_service().await;
        let service =
            Arc::new(service.with_broadcaster(ScriptedBroadcaster::new([Outcome::Accept])));
        let builder = crate::daemon::server_builder(KEEPALIVE, KEEPALIVE);
        let (addr, _arrived) = serve_with(Arc::clone(&service), builder).await;
        let before = service.transactions().await.unwrap().len();
        let (proxied, freeze, proxy) = freezing_tcp_proxy(addr).await;
        let mut client = wallet_client(proxied).await;
        let held = service.tx_operation.lock().await;
        let call = tokio::spawn(async move { client.send_to_address(payment_request()).await });
        operation_lock_awaited(&service).await;

        freeze.send(()).unwrap();
        // Well past the ping interval plus its timeout.
        time::sleep(KEEPALIVE * 10).await;
        drop(held);
        let free = service.tx_operation.try_lock().is_ok();
        time::sleep(SETTLE).await;
        call.abort();
        proxy.abort();

        assert!(
            free,
            "the handler of the silent connection no longer waits for the lock"
        );
        assert_eq!(
            service.transactions().await.unwrap().len(),
            before,
            "nothing was recorded"
        );
    }

    /// A handler past the operation lock waits for the wallet lock with the operation lock held;
    /// a cancel drops it there too, which frees the operation lock while the wallet lock is
    /// still taken.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_send_waiting_for_the_wallet_lock_is_dropped_when_its_client_cancels() {
        let (_dir, service, addr, arrived) = served_funded_service().await;
        let before = service.transactions().await.unwrap().len();
        let mut client = wallet_client(addr).await;
        let wallet = service.wallet.lock().await;
        let call = tokio::spawn({
            let mut client = client.clone();
            async move { client.send_to_address(payment_request()).await }
        });
        reached(&arrived, 1).await;
        operation_lock_taken(&service).await;

        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        client
            .is_wallet_ready(IsWalletReadyRequest {})
            .await
            .unwrap();
        time::sleep(SETTLE).await;
        let free = service.tx_operation.try_lock().is_ok();
        drop(wallet);
        drop(client);
        time::sleep(SETTLE).await;

        assert!(free, "the cancelled handler let the operation lock go");
        assert_eq!(
            service.transactions().await.unwrap().len(),
            before,
            "nothing was recorded"
        );
    }

    /// As above, with the connection closed under the call.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_send_waiting_for_the_wallet_lock_is_dropped_when_its_connection_closes() {
        let (_dir, service, addr, arrived) = served_funded_service().await;
        let before = service.transactions().await.unwrap().len();
        let (proxied, proxy) = tcp_proxy(addr).await;
        let mut client = wallet_client(proxied).await;
        let wallet = service.wallet.lock().await;
        let call = tokio::spawn(async move { client.send_to_address(payment_request()).await });
        reached(&arrived, 1).await;
        operation_lock_taken(&service).await;

        proxy.abort();
        let failed = time::timeout(Duration::from_secs(10), call)
            .await
            .expect("the client sees the closed connection")
            .unwrap();
        assert!(failed.is_err(), "{failed:?}");
        time::sleep(SETTLE).await;
        let free = service.tx_operation.try_lock().is_ok();
        drop(wallet);
        time::sleep(SETTLE).await;

        assert!(
            free,
            "the handler of the closed connection let the operation lock go"
        );
        assert_eq!(
            service.transactions().await.unwrap().len(),
            before,
            "nothing was recorded"
        );
    }

    /// The control of the tests above: a handler whose client stays waits behind the lock and
    /// pays once it is free.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_send_waiting_for_the_operation_lock_pays_once_the_lock_is_free() {
        let (_dir, service, addr, _arrived) = served_funded_service().await;
        let before = service.transactions().await.unwrap().len();
        let mut client = wallet_client(addr).await;
        let held = service.tx_operation.lock().await;
        let call = tokio::spawn(async move { client.send_to_address(payment_request()).await });
        operation_lock_awaited(&service).await;
        time::sleep(SETTLE).await;
        assert!(!call.is_finished(), "the send waits for the lock");

        drop(held);
        let sent = time::timeout(Duration::from_secs(10), call)
            .await
            .expect("the send finishes")
            .unwrap()
            .unwrap()
            .into_inner();

        let recorded = service.transactions().await.unwrap();
        assert_eq!(recorded.len(), before + 1);
        assert!(recorded.iter().any(|tx| tx.tx_id.to_string() == sent.tx_id));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn abandon_transaction_checks_the_password_before_anything_else() {
        let (_dir, service) = open_service().await;
        let err = service
            .abandon_transaction("wrong-Pass1!", unknown_txid())
            .await
            .unwrap_err();
        assert!(is_invalid_password(&err), "got: {err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn abandon_transaction_of_an_unknown_txid_is_not_found() {
        let (_dir, service) = open_service().await;
        let err = service
            .abandon_transaction(PASSWORD, unknown_txid())
            .await
            .unwrap_err();
        assert_eq!(status_from(&err).code(), tonic::Code::NotFound);
    }

    /// INV-0005-16 at the RPC: a trade tx, whose coin the trade holds, is not abandoned, and
    /// the refusal is a permanent `FAILED_PRECONDITION` that names no table or path.
    #[tokio::test(flavor = "multi_thread")]
    async fn abandon_transaction_of_a_trade_tx_is_an_illegal_state() {
        let (_dir, service, _coin, tx) = trade_tx_with([Outcome::Accept]).await;
        let txid = TradeWallet::publish(&service, &tx).await.unwrap();

        let err = service
            .abandon_transaction(PASSWORD, txid)
            .await
            .unwrap_err();
        let status = status_from(&err);
        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        let detail = error::detail(&status).expect("a detail");
        assert_eq!(detail.reason(), Reason::IllegalState);
        assert_eq!(detail.outcome(), error::Outcome::NotAppliedPermanent);
        assert!(status.message().contains(&txid.to_string()), "{status:?}");
        assert!(
            service
                .transactions()
                .await
                .unwrap()
                .iter()
                .any(|t| t.tx_id == txid),
            "still recorded"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn abandon_waits_for_a_rebroadcast_in_progress() {
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let broadcaster = Arc::new(BlockingBroadcaster {
            entered: Mutex::new(entered_tx),
            release: Mutex::new(release_rx),
        });
        let (_dir, service, txid) = pending_payment_with(broadcaster).await;
        service.sync_once(&FundingChainDataSource).await.unwrap();
        let service = Arc::new(service);
        let mut confidence = service.get_tx_confidence_stream(txid);
        assert!(
            confidence.next().await.unwrap().is_some(),
            "pending before abandon"
        );

        let rebroadcast = tokio::spawn({
            let service = service.clone();
            async move { service.rebroadcast_transaction(txid).await }
        });
        // Blocked inside its first broadcast, holding the operation lock.
        task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(10)).unwrap())
            .await
            .unwrap();

        // One poll runs abandon up to its first await, the operation lock.
        let mut abandon = Box::pin(service.abandon_transaction(PASSWORD, txid));
        assert!(
            (&mut abandon).now_or_never().is_none(),
            "abandon must wait for the rebroadcast"
        );
        let txs = service.transactions().await.unwrap();
        assert!(
            txs.iter().any(|t| t.tx_id == txid),
            "still tracked while rebroadcasting"
        );

        // Release the funding ancestor's broadcast, then the payment's.
        release_tx.send(()).unwrap();
        release_tx.send(()).unwrap();
        let (rebroadcast, abandoned) = time::timeout(Duration::from_secs(10), async {
            tokio::join!(rebroadcast, abandon)
        })
        .await
        .expect("rebroadcast and abandon did not finish");
        assert_eq!(rebroadcast.unwrap().unwrap().last(), Some(&txid));
        assert_eq!(abandoned.unwrap(), vec![txid]);

        let txs = service.transactions().await.unwrap();
        assert!(txs.iter().all(|t| t.tx_id != txid));
        let after = time::timeout(Duration::from_secs(10), confidence.next())
            .await
            .expect("no confidence update after abandon");
        assert!(
            after.unwrap().is_none(),
            "abandoned tx leaves the confidence map"
        );
    }
}
