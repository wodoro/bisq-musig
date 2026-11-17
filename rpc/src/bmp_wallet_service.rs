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
//! periodically calling [`WalletApi::sync_all`] against a [`ChainDataSource`] (compact block
//! filters by default), which is how `BMPWallet` is designed to see the chain.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

// Leading `::` disambiguates the `wallet` *crate* from this crate's own `wallet` module.
use ::wallet::bmp_wallet::{BMPWallet, WalletApi as _};
use ::wallet::chain_data_source::ChainDataSource;
use ::wallet::error::WalletErrorKind;
use ::wallet::password::{InvalidPassword, Password, WeakPassword};
use ::wallet::wallet_info::{PubAddressInfo, TxInfo, TxOutputInfo, UtxoInfo};
use bdk_bitcoind_rpc::bitcoincore_rpc::{Client, RpcApi as _};
use bdk_wallet::Balance;
use bdk_wallet::bitcoin::address::{NetworkUnchecked, ParseError};
use bdk_wallet::bitcoin::{Address, Amount, FeeRate, Network, Transaction, Txid};
use chain::{ChainApi, ChainApiError};
use futures_util::never::Never;
use futures_util::stream::{BoxStream, StreamExt as _};
use thiserror::Error;
use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard};
use tokio::task::{self, JoinHandle};
use tokio::time::{self, Duration, MissedTickBehavior};
use tonic::{Request, Response, Result, Status};
use tracing::{debug, error, info, instrument, warn};
use zeroize::Zeroizing;

use crate::observable::ObservableHashMap;
pub use crate::pb::bmp_wallet::wallet_server::WalletServer as BmpWalletServer;
use crate::pb::bmp_wallet::{
    self, AbandonTransactionRequest, AbandonTransactionResponse, ChangePasswordRequest,
    ChangePasswordResponse, GetBalanceRequest, GetBalanceResponse, GetSeedWordsRequest,
    GetSeedWordsResponse, GetUnusedAddressRequest, GetUnusedAddressResponse,
    GetWalletAddressesRequest, GetWalletAddressesResponse, IsWalletReadyRequest,
    IsWalletReadyResponse, ListTransactionsRequest, ListTransactionsResponse, ListUtxosRequest,
    ListUtxosResponse, OpenOrCreateWalletRequest, OpenOrCreateWalletResponse,
    RebroadcastTransactionRequest, RebroadcastTransactionResponse, SendToAddressRequest,
    SendToAddressResponse, wallet_server,
};
use crate::server::handle_request_async;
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

/// A wallet operation was attempted before `OpenOrCreateWallet` opened the wallet. Reported to
/// gRPC clients as `FAILED_PRECONDITION`.
#[derive(Debug, Error)]
#[error("wallet is not open; call OpenOrCreateWallet first")]
pub struct WalletNotOpen;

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
    /// least one sync.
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

    /// Re-keys the wallet from `old_password` to `new_password`.
    ///
    /// `old_password` must be the password currently in force ([`InvalidPassword`] otherwise),
    /// and `new_password` must follow the password rules ([`WeakPassword`] otherwise). The
    /// wallet is always password-protected, so a password can only be replaced, never removed.
    async fn change_password(&self, old_password: &str, new_password: &str) -> anyhow::Result<()>;

    /// Hands out an unused receive address.
    ///
    /// This routes through the gap-capped [`BMPWallet::next_address`], so a click-happy client
    /// cycles through the existing unused addresses once the gap limit is reached instead of
    /// growing it without bound. Either way a different address is returned on every call.
    async fn unused_address(&self) -> anyhow::Result<PubAddressInfo>;

    async fn wallet_addresses(&self) -> anyhow::Result<Vec<PubAddressInfo>>;

    async fn transactions(&self) -> anyhow::Result<Vec<TxInfo>>;

    async fn utxos(&self) -> anyhow::Result<Vec<UtxoInfo>>;

    /// Builds, signs, persists and broadcasts a payment.
    ///
    /// `password` must be the wallet password; a wrong one fails with [`InvalidPassword`].
    /// `address` is tied to the wallet's network here, which is why it arrives unchecked.
    /// If broadcasting fails, the payment stays recorded and the error is [`BroadcastFailed`].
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
    /// Async mutex, because [`WalletApi::sync_all`] is an `async fn` taking `&mut self` and so
    /// must be awaited while the lock is held. `None` until `OpenOrCreateWallet` has been
    /// called.
    ///
    /// NOTE: to avoid deadlocks, acquire this before `tx_confidence_map`, never the other way
    /// round — the same ordering `WalletServiceImpl` uses.
    wallet: AsyncMutex<Option<BMPWallet>>,
    /// Directory holding (or to hold) the wallet database.
    wallet_dir: PathBuf,
    network: Network,
    tx_confidence_map: Mutex<ObservableHashMap<Txid, TxConfidence>>,
    chain_data_source: Option<S>,
    broadcaster: Option<Arc<dyn ChainApi>>,
    /// Serializes `rebroadcast_transaction` and `abandon_transaction`, so an abandonment cannot
    /// release inputs while a rebroadcast is still sending. Acquire before `wallet`.
    tx_operation: AsyncMutex<()>,
    /// Set once `wallet` holds an open wallet (it is never closed again), so that the status
    /// can be read without waiting on the wallet lock, which a sync may hold for a long time.
    open: AtomicBool,
    ready: AtomicBool,
    /// The wallet's chain tip height as of its last sync (or of opening it), readable without
    /// the wallet lock.
    tip_height: AtomicU32,
    poll_period: Duration,
}

/// The open wallet behind `guard`, or [`WalletNotOpen`] if `OpenOrCreateWallet` hasn't
/// succeeded yet.
fn require_open(guard: &mut Option<BMPWallet>) -> anyhow::Result<&mut BMPWallet> {
    guard
        .as_mut()
        .ok_or_else(|| anyhow::Error::new(WalletNotOpen))
}

impl<S> BMPWalletServiceImpl<S> {
    /// Creates the service with no wallet open yet; `OpenOrCreateWallet` supplies the password
    /// and opens (or creates) the wallet in `wallet_dir`. Without a chain data source the
    /// wallet never syncs: it still serves addresses, seed words and password changes, but will
    /// not see any funds.
    pub fn new(wallet_dir: impl Into<PathBuf>, network: Network) -> Self {
        Self {
            wallet: AsyncMutex::new(None),
            wallet_dir: wallet_dir.into(),
            network,
            tx_confidence_map: Mutex::new(ObservableHashMap::new()),
            chain_data_source: None,
            broadcaster: None,
            tx_operation: AsyncMutex::new(()),
            open: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            tip_height: AtomicU32::new(0),
            poll_period: DEFAULT_POLL_PERIOD,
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

    /// Where the wallet database lives (or will live, once created).
    fn db_path(&self) -> PathBuf {
        self.wallet_dir.join(BMPWallet::DB_NAME)
    }

    pub fn get_tx_confidence_stream(&self, txid: Txid) -> BoxStream<'static, Option<TxConfidence>> {
        self.tx_confidence_map.lock().unwrap().observe(txid).boxed()
    }
}

impl<S: ChainDataSource + Sync> BMPWalletServiceImpl<S> {
    /// Syncs the wallet once, returning whether there was an open wallet to sync at all.
    async fn sync_once(&self, chain_data_source: &S) -> anyhow::Result<bool> {
        let mut guard = self.wallet.lock().await;
        let Some(wallet) = guard.as_mut() else {
            return Ok(false);
        };
        wallet.sync_all(chain_data_source).await?;
        // Before the confidence map, so that no observer sees a confirmation above the tip.
        self.tip_height
            .store(wallet.latest_checkpoint().height(), Ordering::Release);

        // TODO: Skip needless map updates if the wallet hasn't actually changed.
        self.tx_confidence_map
            .lock()
            .unwrap()
            .sync(tx_confidence_entries(wallet));
        Ok(true)
    }
}

impl<S: ChainDataSource + Send + Sync + 'static> BMPWalletServiceImpl<S> {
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
    /// confirmation stream, until musigd restarts.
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
        loop {
            match self.sync_once(chain_data_source).await {
                Ok(true) => break,
                Ok(false) => {}
                Err(e) => failures.log(&e),
            }
            time::sleep(WALLET_OPEN_POLL_PERIOD).await;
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
        self.ready.load(Ordering::Acquire)
    }

    fn wallet_exists(&self) -> std::io::Result<bool> {
        self.db_path().try_exists()
    }

    fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    async fn open_or_create_wallet(&self, password: &str) -> anyhow::Result<()> {
        let mut guard = self.wallet.lock().await;

        if let Some(wallet) = guard.as_ref() {
            // Idempotent for a client that reconnects: re-opening an open wallet succeeds, but
            // only for a caller who can present the password currently in force.
            if wallet.check_password(&Password::check(password)?)? {
                return Ok(());
            }
            return Err(InvalidPassword.into());
        }

        // Creating is chosen on the *absence* of the database file, never on a failed load. A
        // load failure most likely means a wrong password was given, and creating a wallet
        // rewrites the Argon2 salt the existing database's key was derived from — which would
        // render that wallet, and any funds in it, permanently unrecoverable.
        fs::create_dir_all(&self.wallet_dir)?;
        let db_path = self.db_path();
        let wallet = if db_path.exists() {
            let wallet = match BMPWallet::load_wallet(
                self.wallet_dir.as_path().into(),
                self.network,
                &Password::check(password)?,
            ) {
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
            BMPWallet::new(self.wallet_dir.as_path().into(), &password, self.network)?
        };

        self.tx_confidence_map
            .lock()
            .unwrap()
            .sync(tx_confidence_entries(&wallet));
        self.tip_height
            .store(wallet.latest_checkpoint().height(), Ordering::Release);
        *guard = Some(wallet);
        self.open.store(true, Ordering::Release);

        // With no chain data source there is nothing to sync, so the wallet is ready as soon as
        // it is open; otherwise the sync loop flips the flag after the first successful sync.
        if self.chain_data_source.is_none() {
            self.ready.store(true, Ordering::Release);
        }
        Ok(())
    }

    async fn change_password(&self, old_password: &str, new_password: &str) -> anyhow::Result<()> {
        let mut guard = self.wallet.lock().await;
        let wallet = require_open(&mut guard)?;
        // The wallet verifies the old password itself, one Argon2 derivation under the lock, so
        // checking it here too would only double that cost.
        let old_password = Password::check(old_password)?;
        let new_password = Password::new(new_password)?;

        wallet
        
            .change_password(&old_password, &new_password)
            .map_err(|err| match err {
                WalletErrorKind::InvalidPassword => InvalidPassword.into(),
                other => anyhow::Error::new(other),
            })
    }

    async fn unused_address(&self) -> anyhow::Result<PubAddressInfo> {
        let mut guard = self.wallet.lock().await;
        let address = require_open(&mut guard)?.get_new_address()?.address;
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
        let broadcaster = self.broadcaster.as_ref().ok_or_else(|| {
            anyhow::anyhow!("no chain backend configured for broadcasting transactions")
        })?;

        let mut guard = self.wallet.lock().await;
        let wallet = require_open(&mut guard)?;

        if !wallet.check_password(&Password::check(password)?)? {
            return Err(InvalidPassword.into());
        }

        // Only now is the wallet's network known, so this is where the address gets tied to it.
        let address = address.require_network(wallet.network())?;

        let tx: Transaction =
            wallet.send_to_address(&address, amount, fee_rate.unwrap_or(DEFAULT_FEE_RATE))?;

        // Broadcast while still holding the lock, so a concurrent send can't build a conflicting
        // transaction from the same UTXO set before this one is out. `transaction_broadcast` is
        // a blocking network call, so it must not run directly on an async worker thread.
        let txid =
            task::block_in_place(|| broadcaster.transaction_broadcast(&tx)).map_err(|source| {
                BroadcastFailed {
                    txid: tx.compute_txid(),
                    source,
                }
            })?;
        info!(%txid, "Broadcast wallet payment.");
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
        if !wallet.check_password(&Password::check(password)?)? {
            return Err(InvalidPassword.into());
        }
        let result = wallet.abandon_transaction(txid);
        // Resync even on error: the graphs may have changed before saving failed.
        self.tx_confidence_map
            .lock()
            .unwrap()
            .sync(tx_confidence_entries(wallet));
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
        let mnemonic = wallet.get_seed_phrase(&password)?;
        Ok(mnemonic.words().map(ToOwned::to_owned).collect())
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

    fn network(&self) -> Network {
        self.network
    }

    /// Never known without a chain data source: such a wallet is ready as soon as it is open,
    /// but never syncs, so its stored checkpoint height says nothing about the chain.
    fn tip_height(&self) -> Option<u32> {
        (self.chain_data_source.is_some() && self.is_ready())
            .then(|| self.tip_height.load(Ordering::Acquire))
    }

    async fn publish(&self, tx: &Transaction) -> anyhow::Result<Txid> {
        let broadcaster = self.broadcaster.as_ref().ok_or_else(|| {
            anyhow::anyhow!("no chain backend configured for broadcasting transactions")
        })?;
        let mut guard = self.wallet.lock().await;
        let wallet = require_open(&mut guard)?;

        // Broadcast before recording, unlike `send_to_address`: the peer supplies half the
        // signatures, so the node may reject the tx outright, and a rejected tx must not leave
        // our coins counted as spent. Nothing else can select them meanwhile, as the trade has
        // them locked.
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

        let recorded = wallet.record_unconfirmed_tx(tx);
        self.tx_confidence_map
            .lock()
            .unwrap()
            .sync(tx_confidence_entries(wallet));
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
                .ok_or_else(|| Status::invalid_argument("address is required"))?;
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
                .map_err(|e| Status::invalid_argument(format!("invalid txId: {e}")))?;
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
                .map_err(|e| Status::invalid_argument(format!("invalid txId: {e}")))?;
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

/// Maps a wallet-layer error onto the gRPC status codes a client can distinguish: using the
/// wallet before opening it is a state error the caller can fix (`FAILED_PRECONDITION`), a
/// wrong password is the caller's mistake (`PERMISSION_DENIED`), a new password breaking the
/// password rules is a bad argument whose message tells the user how to fix it
/// (`INVALID_ARGUMENT`), and everything else is a server fault (`INTERNAL`).
pub(crate) fn status_from(error: &anyhow::Error) -> Status {
    // The alternate form includes the causes, e.g. "failed to open the existing wallet at …:
    // invalid wallet password", where `to_string()` would stop at the context.
    let message = format!("{error:#}");
    if error.downcast_ref::<WalletNotOpen>().is_some() {
        Status::failed_precondition(message)
    } else if is_invalid_password(error) {
        Status::permission_denied(message)
    } else if error.downcast_ref::<WeakPassword>().is_some() {
        // The message is the password rules in plain English, meant for the user's eyes.
        Status::invalid_argument(message)
    } else if error.downcast_ref::<ParseError>().is_some() {
        // A malformed address, or one for another network: the client's fault, not ours.
        Status::invalid_argument(format!("invalid address: {message}"))
    } else if matches!(
        error.downcast_ref::<WalletErrorKind>(),
        Some(WalletErrorKind::WalletAlreadyExists)
    ) {
        Status::already_exists(message)
    } else if let Some(failed) = error.downcast_ref::<BroadcastFailed>() {
        warn!(txid = %failed.txid, "{message}");
        with_failed_txid(Status::internal(message), failed.txid)
    } else if let Some(failed) = error.downcast_ref::<RecordFailed>() {
        error!(txid = %failed.txid, "{message}");
        with_failed_txid(Status::internal(message), failed.txid)
    } else if let Some(rejected) = error.downcast_ref::<BroadcastRejected>() {
        warn!(txid = %rejected.txid, "{message}");
        let status = if rejected.is_node_warming_up() {
            Status::unavailable(message)
        } else {
            Status::failed_precondition(message)
        };
        with_failed_txid(status, rejected.txid)
    } else if matches!(
        error.downcast_ref::<WalletErrorKind>(),
        Some(WalletErrorKind::TransactionNotFound(_))
    ) {
        Status::not_found(message)
    } else if matches!(
        error.downcast_ref::<WalletErrorKind>(),
        Some(WalletErrorKind::TransactionConfirmed(_))
    ) || matches!(
        error.downcast_ref::<WalletErrorKind>(),
        Some(WalletErrorKind::TransactionNotPending(_))
    ) || matches!(
        error.downcast_ref::<RebroadcastError>(),
        Some(RebroadcastError::AlreadyInUtxoSet(_))
    ) {
        Status::failed_precondition(message)
    } else {
        error!("Wallet operation failed: {message}");
        Status::internal(message)
    }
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
/// is rebroadcast and confirms, or the user abandons it.
#[derive(Debug, Error)]
#[error(
    "transaction {txid} was recorded by the wallet but broadcasting it failed (it may still \
         have reached the network; use RebroadcastTransaction or AbandonTransaction): {source}"
)]
pub struct BroadcastFailed {
    pub txid: Txid,
    #[source]
    pub source: ChainApiError,
}

/// The node did not take the transaction, so it was not recorded by the wallet and its inputs
/// stay as they were. A retry can succeed once the cause is gone (a node still starting up, a
/// fee floor, a parent the node does not know yet), but never for an invalid signature.
#[derive(Debug, Error)]
#[error("transaction {txid} was refused by the node and not recorded: {source}")]
pub struct BroadcastRejected {
    pub txid: Txid,
    #[source]
    pub source: ChainApiError,
}

impl BroadcastRejected {
    /// Whether the node refused only because it is still starting up, so the same transaction
    /// is worth retrying shortly.
    pub fn is_node_warming_up(&self) -> bool {
        rpc_error_code(&self.source) == Some(RPC_IN_WARMUP)
    }
}

/// The node took a trade transaction, or may have, but the wallet failed to record it. It may
/// be on the network. Publishing the same transaction again is safe and records it.
#[derive(Debug, Error)]
#[error(
    "transaction {txid} was sent to the node, but the wallet failed to record it (it may be on \
         the network; publishing it again is safe): {source}"
)]
pub struct RecordFailed {
    pub txid: Txid,
    #[source]
    pub source: WalletErrorKind,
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
    use bdk_bitcoind_rpc::bitcoincore_rpc::Error as CoreError;
    use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::error::Error as JsonRpcError;

    let ChainApiError::Backend(inner) = error else {
        return None;
    };
    match inner.downcast_ref::<CoreError>() {
        Some(CoreError::JsonRpc(JsonRpcError::Rpc(rpc))) => Some(rpc.code),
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
    use std::collections::VecDeque;
    use std::sync::mpsc;
    use std::time::Duration;

    use ::wallet::error::ChainDataSourceError;
    use ::wallet::persisted::{BMPWalletPersister as _, DBStorage};
    use ::wallet::utils::derive_key_from_password;
    use bdk_wallet::PersistedWallet;
    use bdk_wallet::bitcoin::Network;
    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::rusqlite::Connection;
    use futures_util::FutureExt as _;
    use tempfile::tempdir;

    use super::*;

    /// A `ChainDataSource` that does nothing, so tests can exercise the service without a chain.
    struct NoopChainDataSource;

    impl ChainDataSource for NoopChainDataSource {
        const RECOVERY_HEIGHT: usize = 0;
        const BATCH_SIZE: usize = 1;
        const STOP_GAP: usize = 1;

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
            Some(BMPWallet::IMPORTED_KEYS_TABLE_NAME),
            Some(BMPWallet::SEEDS_TABLE_NAME),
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
        assert!(reopened.unused_address().await.is_ok());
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

    impl ChainDataSource for FundingChainDataSource {
        const RECOVERY_HEIGHT: usize = 0;
        const BATCH_SIZE: usize = 1;
        const STOP_GAP: usize = 1;

        #[expect(
            clippy::unused_async_trait_impl,
            reason = "the ChainDataSource trait requires an async method"
        )]
        async fn sync(
            &self,
            persister: Vec<&mut PersistedWallet<impl wallet::persisted::BMPWalletPersister>>,
        ) -> Result<(), ChainDataSourceError> {
            use bdk_wallet::KeychainKind;
            use bdk_wallet::bitcoin::absolute::LockTime;
            use bdk_wallet::bitcoin::transaction::Version;
            use bdk_wallet::bitcoin::{OutPoint, TxIn, TxOut};

            if let Some(hd_wallet) = persister.into_iter().next() {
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
                hd_wallet.apply_unconfirmed_txs([(funding, 1_000)]);
            }
            Ok(())
        }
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
    }

    /// Answers successive broadcasts with the scripted outcomes and records what it was asked.
    struct ScriptedBroadcaster {
        outcomes: Mutex<VecDeque<Outcome>>,
        seen: Mutex<Vec<Txid>>,
    }

    impl ScriptedBroadcaster {
        fn new(outcomes: impl IntoIterator<Item = Outcome>) -> Arc<Self> {
            Arc::new(Self {
                outcomes: Mutex::new(outcomes.into_iter().collect()),
                seen: Mutex::new(Vec::new()),
            })
        }

        fn seen(&self) -> Vec<Txid> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl ChainApi for ScriptedBroadcaster {
        fn transaction_broadcast(&self, tx: &Transaction) -> Result<Txid, ChainApiError> {
            let txid = tx.compute_txid();
            self.seen.lock().unwrap().push(txid);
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
        use bdk_wallet::bitcoin::absolute::LockTime;
        use bdk_wallet::bitcoin::transaction::Version;
        use bdk_wallet::bitcoin::{OutPoint, TxIn, TxOut};

        let (dir, service) = funded_service().await;
        let service = service.with_broadcaster(ScriptedBroadcaster::new(outcomes));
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
