//! The end of a trade setup that its own `SignDepositTx` did not commit (ADR-0004 D5, RP-04):
//! the abort and the release of the coins the setup reserved, on the client's `AbortTradeSetup`
//! and at `SETUP_TTL` (ADR-0002 D2).
//!
//! A setup is uncommitted while its model is in `Init`: `SignDepositTx` moves it to `Deposit` and
//! commits it in the same step, under the wallet lock and the trade's lock, which the abort takes
//! in the same order. So an abort either finds the trade committed and refuses, changing nothing,
//! or aborts it first, and a step that looked the trade up before then is refused once it holds
//! the trade's lock (`SETUP_ABORTED`), before it signs or locks anything. The abort marks the
//! trade before it writes the row, so this holds also when that write fails; the setup then keeps
//! its model and coins until a repeat writes the abort (or a restart aborts the row).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use bdk_wallet::bitcoin::OutPoint;
use protocol::state::TradeState;
use tokio::runtime::Handle;
use tokio::time::MissedTickBehavior;
use tonic::Status;
use tracing::{debug, error, info, warn};

use crate::bmp_wallet_service::status_from;
use crate::durable_trades::{DurableTrades, Released, Unavailable};
use crate::error::{self, Reason};
use crate::pb::musigrpc::AbortTradeSetupResponse;
use crate::protocol::{TradeModelMemoryStore, TradeModelStore as _};
use crate::replay::StepStore;
use crate::server::{lock_trade_model, trade_not_found};
use crate::trade_wallet::TradeWallet;

/// ADR-0002 D2: a setup that its own `SignDepositTx` has not committed this long after its
/// `InitTrade` is aborted, and its coins released.
pub const SETUP_TTL: Duration = Duration::from_hours(24);

/// How often musigd aborts the setups past `SETUP_TTL` and retries the pending releases.
pub const SETUP_SWEEP_PERIOD: Duration = Duration::from_secs(60);

/// The wall clock that `SETUP_TTL` runs on (ADR-0002 D2); tests set their own.
#[derive(Clone)]
pub struct WallClock(Arc<dyn Fn() -> SystemTime + Send + Sync>);

impl WallClock {
    pub fn new(now: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        Self(Arc::new(now))
    }

    pub fn now(&self) -> SystemTime {
        (self.0)()
    }
}

impl Default for WallClock {
    fn default() -> Self {
        Self::new(SystemTime::now)
    }
}

/// When each setup of this run started, on the [`WallClock`]. A restart aborts every setup, so
/// the start times need not survive one. A clock set forward ends setups early, which costs an
/// honest setup a retake only; one set back delays the end by as much.
#[derive(Default)]
pub(crate) struct SetupStarts {
    clock: Mutex<WallClock>,
    started: Mutex<BTreeMap<String, SystemTime>>,
}

impl SetupStarts {
    /// Set in place, so that the sweep task, which shares these start times, uses it too.
    pub(crate) fn set_clock(&self, clock: WallClock) {
        *lock(&self.clock) = clock;
    }

    pub(crate) fn now(&self) -> SystemTime {
        let clock = lock(&self.clock).clone();
        clock.now()
    }

    /// Starts the `SETUP_TTL` of a new setup.
    pub(crate) fn start(&self, trade_id: &str) {
        let now = self.now();
        lock(&self.started).insert(trade_id.to_owned(), now);
    }

    fn forget(&self, trade_id: &str) {
        lock(&self.started).remove(trade_id);
    }

    fn is_started(&self, trade_id: &str) -> bool {
        lock(&self.started).contains_key(trade_id)
    }

    /// The setups whose `SETUP_TTL` has ended at `now`.
    fn expired(&self, now: SystemTime) -> Vec<String> {
        lock(&self.started)
            .iter()
            .filter(|(_, start)| {
                now.duration_since(**start)
                    .is_ok_and(|age| age >= SETUP_TTL)
            })
            .map(|(trade_id, _)| trade_id.clone())
            .collect()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What an abort did.
#[derive(Debug, Default, Eq, PartialEq)]
pub(crate) struct Aborted {
    /// Whether the setup was aborted before.
    pub(crate) already: bool,
    pub(crate) coins: Released,
}

impl From<Aborted> for AbortTradeSetupResponse {
    fn from(aborted: Aborted) -> Self {
        let names = |coins: Vec<OutPoint>| coins.iter().map(ToString::to_string).collect();
        Self {
            already_aborted: aborted.already,
            released_coins: names(aborted.coins.released),
            pending_coins: names(aborted.coins.pending),
        }
    }
}

/// What the abort of a setup works on: the daemon's trades and the trade wallet.
#[derive(Clone)]
pub(crate) struct SetupAbort {
    pub(crate) models: Arc<TradeModelMemoryStore>,
    pub(crate) durable: Arc<DurableTrades>,
    pub(crate) steps: Arc<StepStore>,
    pub(crate) starts: Arc<SetupStarts>,
    pub(crate) wallet: Arc<dyn TradeWallet>,
}

impl SetupAbort {
    /// Aborts the setup `trade_id` unless its `SignDepositTx` committed (`TRADE_COMMITTED`), and
    /// releases its coins; for one aborted before, takes up what is still pending. Blocks on the
    /// wallet lock, so it runs on the blocking pool.
    pub(crate) fn abort(&self, trade_id: &str) -> Result<Aborted, Status> {
        let outcome = self.abort_setup(trade_id);
        // SETUP_TTL no longer applies to a setup that ended, one committed, or one never known.
        let ended = match &outcome {
            Ok(_) => true,
            Err(e) => error::detail(e).is_some_and(|d| {
                matches!(
                    d.reason(),
                    Reason::TradeCommitted | Reason::TradeNotFound | Reason::TradeQuarantined
                )
            }),
        };
        if ended {
            self.starts.forget(trade_id);
        }
        outcome
    }

    fn abort_setup(&self, trade_id: &str) -> Result<Aborted, Status> {
        // Looked up first, so that an unknown trade fails without waiting for the wallet.
        let kind = self.durable.unavailable_kind(trade_id);
        if kind == Some(Unavailable::Unloadable)
            || (kind.is_none() && self.models.get_trade_model(trade_id).is_none())
        {
            return Err(self
                .durable
                .unavailable(trade_id)
                .unwrap_or_else(|| trade_not_found(trade_id)));
        }
        let mut wallet = Handle::current()
            .block_on(self.wallet.lock())
            .map_err(|e| status_from(&e))?;
        // Looked up under the wallet lock, which every abort takes. Only a completed abort drops
        // the model: one still here with the abort mark is a setup whose abort write failed.
        let model = match self.models.get_trade_model(trade_id) {
            Some(model) => model,
            None if self.durable.unavailable_kind(trade_id).is_none() => {
                return Err(trade_not_found(trade_id));
            }
            None => {
                let coins = match self.durable.release_pending(trade_id) {
                    Some(coins) => self.durable.release_setup_coins(
                        &mut *wallet,
                        &self.models,
                        trade_id,
                        coins,
                    )?,
                    None => Released {
                        released: vec![],
                        pending: self.durable.held_back(trade_id),
                    },
                };
                return Ok(Aborted {
                    already: true,
                    coins,
                });
            }
        };
        let coins = {
            let model = lock_trade_model(&model).inspect_err(|_| {
                error!(
                    trade_id,
                    "A trade setup's lock is poisoned: it is not aborted, and its coins stay \
                     locked until a restart aborts it."
                );
            })?;
            if model.state() != TradeState::Init {
                return Err(error::status(
                    Reason::TradeCommitted,
                    "the trade's SignDepositTx committed: its setup is not aborted and its coins \
                     stay reserved",
                ));
            }
            // A setup before GetNonceShares has locked nothing.
            let coins = model.my_deposit_inputs().unwrap_or_default();
            self.durable.abort_setup(trade_id)?;
            self.models.remove_trade_model(trade_id);
            self.steps.forget(trade_id);
            info!(trade_id, "Trade setup aborted.");
            coins
        };
        let coins =
            self.durable
                .release_setup_coins(&mut *wallet, &self.models, trade_id, coins)?;
        Ok(Aborted {
            already: false,
            coins,
        })
    }

    /// Aborts every setup of this run whose `SETUP_TTL` ended at `now`, and retries the releases
    /// that are not complete. Blocks on the wallet lock, so it runs on the blocking pool.
    pub(crate) fn sweep(&self, now: SystemTime) {
        for trade_id in self.starts.expired(now) {
            match self.abort(&trade_id) {
                Ok(aborted) if !aborted.already => {
                    info!(trade_id, "Trade setup aborted at SETUP_TTL.");
                }
                Err(e) if self.starts.is_started(&trade_id) => {
                    warn!(trade_id, error = %e.message(), "An expired trade setup is not aborted yet; the next sweep tries again.");
                }
                // Aborted before, committed or gone: SETUP_TTL no longer applies.
                _ => {}
            }
        }
        // A wallet sync may hold the lock for long: an idle sweep does not wait for it.
        if !self.durable.has_pending_releases() {
            return;
        }
        match Handle::current().block_on(self.wallet.lock()) {
            Ok(mut wallet) => self.durable.retry_releases(&mut *wallet, &self.models),
            Err(e) => debug!(error = %e, "No release retried while the wallet is not open."),
        }
    }

    /// One sweep as musigd runs it: opens the trade store first if it is not open, which aborts
    /// the setups of an earlier run and releases their coins, with no client call needed.
    pub(crate) async fn sweep_once(&self) {
        if let Err(e) = self.durable.open(&self.models, &*self.wallet).await {
            debug!(error = %e.message(), "No setup sweep while the trade store is closed.");
            return;
        }
        let (abort, now) = (self.clone(), self.starts.now());
        if let Err(e) = tokio::task::spawn_blocking(move || abort.sweep(now)).await {
            error!("A setup sweep ended abnormally: {e}");
        }
    }

    /// Sweeps every `period`, until the runtime ends.
    pub(crate) async fn run_sweeps(self, period: Duration) {
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            self.sweep_once().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use bdk_wallet::bitcoin::Amount;
    use tonic::Request;

    use super::*;
    use crate::durable_trades::setup_record;
    use crate::durable_trades::tests::StoreWallet;
    use crate::error::detail;
    use crate::pb::musigrpc::musig_server::Musig as _;
    use crate::pb::musigrpc::{
        AbortTradeSetupRequest, CloseTradeRequest, CustomCloseTradeRequest,
        CustomPayoutPsbtRequest, DepositTxSignatureRequest, GetTradeStatusRequest,
        NonceSharesMessage, NonceSharesRequest, PartialSignaturesRequest, PubKeySharesRequest,
        PubKeySharesResponse, PublishDepositTxRequest, ReceiverAddressAndAmount, Role as RoleProto,
        SwapTxSignatureRequest,
    };
    use crate::protocol::trade_tests::{FEE_RATE, TestWallet, receivers};
    use crate::server::{MAX_TRADE_ID_LEN, MusigImpl, SETUP_SWEEP_PERIOD};
    use crate::trade_store::{RowStatus, TradeRow, TradeStore};

    type Result<T, E = anyhow::Error> = std::result::Result<T, E>;

    /// The trade store key that [`StoreWallet`] gives.
    const STORE_KEY: [u8; 32] = [7; 32];

    /// A maker and a taker daemon, each on a wallet with one coin, the maker's with its trades
    /// in the store in `dir`, if any.
    struct Traders {
        maker: Arc<MusigImpl>,
        maker_wallet: Arc<StoreWallet>,
        taker: Arc<MusigImpl>,
    }

    fn daemon(wallet: &Arc<StoreWallet>, dir: Option<&Path>) -> MusigImpl {
        let musig = MusigImpl::with_trade_wallet(Arc::clone(wallet) as _);
        match dir {
            Some(dir) => musig.with_trade_store(dir.to_path_buf(), Arc::default()),
            None => musig,
        }
    }

    impl Traders {
        fn new(dir: Option<&Path>) -> Self {
            Self::with_clock(dir, WallClock::default())
        }

        /// As [`Traders::new`], with the maker's `SETUP_TTL` on `clock`.
        fn with_clock(dir: Option<&Path>, clock: WallClock) -> Self {
            let maker_wallet = Arc::new(StoreWallet::new(TestWallet::funded(1)));
            let taker_wallet = Arc::new(StoreWallet::new(TestWallet::funded(0)));
            Self {
                maker: Arc::new(daemon(&maker_wallet, dir).with_wall_clock(clock)),
                taker: Arc::new(daemon(&taker_wallet, None)),
                maker_wallet,
            }
        }

        /// Both `InitTrade`s and the maker's `GetNonceShares`, which locks the maker's coin.
        async fn reserve(&self, trade_id: &str) -> Result<Reserved> {
            let taker_keys = init(&self.taker, trade_id, RoleProto::BuyerAsTaker).await?;
            let maker_keys = init(&self.maker, trade_id, RoleProto::SellerAsMaker).await?;
            let maker_nonces = self
                .maker
                .get_nonce_shares(nonce_request(trade_id, &taker_keys))
                .await?
                .into_inner();
            Ok(Reserved {
                maker_keys,
                maker_nonces,
            })
        }

        /// The setup up to the maker's `SignDepositTx`, whose request it returns.
        async fn to_signing(&self, trade_id: &str) -> Result<DepositTxSignatureRequest> {
            let reserved = self.reserve(trade_id).await?;
            let taker_nonces = self
                .taker
                .get_nonce_shares(nonce_request(trade_id, &reserved.maker_keys))
                .await?
                .into_inner();
            let receivers: Vec<_> = receivers(reserved.maker_nonces.redirection_amount_msat)
                .iter()
                .map(|r| ReceiverAddressAndAmount {
                    address: r.address.to_string(),
                    amount: r.amount.to_sat(),
                })
                .collect();
            let partial = |peer: &NonceSharesMessage| {
                Request::new(PartialSignaturesRequest {
                    trade_id: trade_id.to_owned(),
                    peers_nonce_shares: Some(peer.clone()),
                    redirection_receivers: receivers.clone(),
                    buyer_ready_to_release: false,
                })
            };
            self.maker
                .get_partial_signatures(partial(&taker_nonces))
                .await?;
            let taker_sigs = self
                .taker
                .get_partial_signatures(partial(&reserved.maker_nonces))
                .await?
                .into_inner();
            Ok(DepositTxSignatureRequest {
                trade_id: trade_id.to_owned(),
                peers_partial_signatures: Some(taker_sigs),
            })
        }

        async fn locked(&self) -> BTreeSet<String> {
            locked(&self.maker_wallet).await
        }
    }

    struct Reserved {
        maker_keys: PubKeySharesResponse,
        maker_nonces: NonceSharesMessage,
    }

    async fn init(
        musig: &MusigImpl,
        trade_id: &str,
        role: RoleProto,
    ) -> Result<PubKeySharesResponse> {
        Ok(musig
            .init_trade(Request::new(PubKeySharesRequest {
                trade_id: trade_id.to_owned(),
                my_role: role.into(),
                fee_rate_negotiation: None,
            }))
            .await?
            .into_inner())
    }

    fn nonce_request(trade_id: &str, peer: &PubKeySharesResponse) -> Request<NonceSharesRequest> {
        Request::new(NonceSharesRequest {
            trade_id: trade_id.to_owned(),
            buyer_output_peers_pub_key_share: peer.buyer_output_pub_key_share.clone(),
            seller_output_peers_pub_key_share: peer.seller_output_pub_key_share.clone(),
            peers_multisig_script_key: peer.multisig_script_key.clone(),
            deposit_tx_fee_rate: FEE_RATE.to_sat_per_kwu(),
            prepared_tx_fee_rate: FEE_RATE.to_sat_per_kwu(),
            trade_amount: 200_000,
            buyers_security_deposit: 30_000,
            sellers_security_deposit: 30_000,
            trade_fee_receiver: None,
            redirect_receiver_bound: 1,
        })
    }

    /// The wallet's locked coins, as `AbortTradeSetupResponse` names them.
    async fn locked(wallet: &StoreWallet) -> BTreeSet<String> {
        let wallet = wallet.lock().await.expect("an open wallet");
        wallet
            .list_locked_utxos()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    async fn abort(musig: &MusigImpl, trade_id: &str) -> Result<AbortTradeSetupResponse, Status> {
        Ok(musig
            .abort_trade_setup(Request::new(AbortTradeSetupRequest {
                trade_id: trade_id.to_owned(),
            }))
            .await?
            .into_inner())
    }

    async fn status(musig: &MusigImpl, trade_id: &str) -> Result<(String, String)> {
        let status = musig
            .get_trade_status(Request::new(GetTradeStatusRequest {
                trade_id: trade_id.to_owned(),
            }))
            .await?
            .into_inner();
        Ok((status.status, status.state))
    }

    /// The wallet's locked coins.
    async fn locked_coins(wallet: &StoreWallet) -> Vec<OutPoint> {
        wallet
            .lock()
            .await
            .expect("an open wallet")
            .list_locked_utxos()
    }

    /// Poisons the lock of the trade `trade_id` of `musig`, as a step that panicked does.
    fn poison(musig: &MusigImpl, trade_id: &str) -> Result<()> {
        let model = musig
            .setup_abort()?
            .models
            .get_trade_model(trade_id)
            .ok_or_else(|| anyhow::anyhow!("no trade {trade_id}"))?;
        let panicked = std::thread::spawn(move || {
            let _held = model.lock();
            panic!("a step panicked");
        })
        .join();
        anyhow::ensure!(panicked.is_err());
        Ok(())
    }

    /// The release of `coins` as the aborted setup `trade_id` of `musig` would make it.
    async fn release(musig: &MusigImpl, trade_id: &str, coins: Vec<OutPoint>) -> Result<Released> {
        let abort = musig.setup_abort()?;
        let mut wallet = abort.wallet.lock().await?;
        Ok(abort
            .durable
            .release_setup_coins(&mut *wallet, &abort.models, trade_id, coins)?)
    }

    fn reason(status: &Status) -> Reason {
        detail(status).map_or(Reason::Unspecified, |d| d.reason())
    }

    fn coins(names: &[String]) -> BTreeSet<String> {
        names.iter().cloned().collect()
    }

    /// Waits until `wallet` counted `calls` lock calls, each of which waits for the lock.
    async fn lock_calls_reach(wallet: &StoreWallet, calls: usize) -> Result<()> {
        tokio::time::timeout(Duration::from_secs(10), async {
            while wallet.lock_calls.load(Ordering::SeqCst) < calls {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("no call waited for the wallet lock"))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn abort_trade_setup_releases_an_uncommitted_setup_and_is_idempotent() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        assert!(t.locked().await.is_empty());
        t.reserve("t1").await?;
        let reserved = t.locked().await;
        assert!(
            !reserved.is_empty(),
            "GetNonceShares locks the maker's coin"
        );

        let first = abort(&t.maker, "t1").await?;
        assert!(!first.already_aborted);
        assert_eq!(coins(&first.released_coins), reserved);
        assert_eq!(first.pending_coins, Vec::<String>::new());
        assert!(t.locked().await.is_empty(), "the coin is free again");

        let again = abort(&t.maker, "t1").await?;
        assert!(again.already_aborted);
        assert!(again.released_coins.is_empty() && again.pending_coins.is_empty());
        let refused = t
            .maker
            .get_nonce_shares(nonce_request(
                "t1",
                &init(&t.taker, "t2", RoleProto::BuyerAsTaker).await?,
            ))
            .await
            .expect_err("aborted");
        assert_eq!(reason(&refused), Reason::SetupAborted);
        let set_up_again = init(&t.maker, "t1", RoleProto::SellerAsMaker)
            .await
            .expect_err("an aborted id is never set up again");
        assert_eq!(
            set_up_again.downcast_ref::<Status>().map(reason),
            Some(Reason::SetupAborted)
        );
        assert_eq!(
            status(&t.maker, "t1").await?,
            ("aborted".into(), String::new())
        );

        // The abort is stored: a restart still answers it as aborted, and frees nothing more.
        let maker = daemon(&t.maker_wallet, Some(dir.path()));
        assert_eq!(
            status(&maker, "t1").await?,
            ("aborted".into(), String::new())
        );
        let after_restart = abort(&maker, "t1").await?;
        assert!(after_restart.already_aborted && after_restart.released_coins.is_empty());

        let unknown = abort(&maker, "unknown").await.expect_err("unknown");
        assert_eq!(reason(&unknown), Reason::TradeNotFound);
        let empty = abort(&maker, "").await.expect_err("no id");
        assert_eq!(reason(&empty), Reason::InvalidRequest);
        let too_long = abort(&maker, &"t".repeat(MAX_TRADE_ID_LEN + 1))
            .await
            .expect_err("bounded as in InitTrade");
        assert_eq!(reason(&too_long), Reason::InvalidRequest);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_retry_after_an_abort_write_that_failed_but_applied_completes_the_abort() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        t.reserve("t1").await?;
        let reserved = t.locked().await;
        let store = t.maker.setup_abort()?.durable.store().expect("open");
        // The row change is kept (RAISE(FAIL)), but the call fails, as a failed commit would.
        store.execute_for_test(
            "CREATE TEMP TRIGGER fail_after_abort AFTER UPDATE OF status ON main.trades \
             WHEN NEW.status = 'aborted' BEGIN SELECT RAISE(FAIL, 'injected failure'); END;",
        )?;
        let failed = abort(&t.maker, "t1").await.expect_err("maybe applied");
        assert_eq!(reason(&failed), Reason::StoreFailure);
        store.execute_for_test("DROP TRIGGER temp.fail_after_abort;")?;
        let row = store.trade("t1")?.expect("the setup's row");
        assert_eq!(row.status, RowStatus::Aborted, "the write was applied");
        assert_eq!(t.locked().await, reserved);

        let retried = abort(&t.maker, "t1").await?;
        assert!(!retried.already_aborted);
        assert_eq!(coins(&retried.released_coins), reserved);
        assert!(t.locked().await.is_empty());
        assert!(store.trade("t1")?.expect("the row").record.is_empty());
        let again = abort(&t.maker, "t1").await?;
        assert!(again.already_aborted && again.pending_coins.is_empty());

        // A setup whose row is gone is still refused: another writer took the store.
        t.reserve("t2").await?;
        let held = t.locked().await;
        store.execute_for_test("DELETE FROM trades WHERE trade_id = 't2';")?;
        let stale = abort(&t.maker, "t2").await.expect_err("no setup row");
        assert_eq!(reason(&stale), Reason::StoreFailure);
        assert_eq!(t.locked().await, held);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_sign_deposit_tx_after_a_failed_abort_write_is_refused_and_the_retry_aborts()
    -> Result<()> {
        // AFTER UPDATE keeps the row change, BEFORE UPDATE drops it; the call fails either way.
        for (trade_id, when, row_after) in [
            ("t1", "AFTER", RowStatus::Aborted),
            ("t2", "BEFORE", RowStatus::Setup),
        ] {
            let dir = tempfile::tempdir()?;
            let t = Traders::new(Some(dir.path()));
            let sign = t.to_signing(trade_id).await?;
            let store = t.maker.setup_abort()?.durable.store().expect("open");
            let reserved = t.locked().await;
            assert!(!reserved.is_empty());
            store.execute_for_test(&format!(
                "CREATE TEMP TRIGGER fail_abort {when} UPDATE OF status ON main.trades \
                 WHEN NEW.status = 'aborted' BEGIN SELECT RAISE(FAIL, 'injected failure'); END;"
            ))?;
            let failed = abort(&t.maker, trade_id).await.expect_err("write failed");
            assert_eq!(reason(&failed), Reason::StoreFailure, "{trade_id}");
            store.execute_for_test("DROP TRIGGER temp.fail_abort;")?;
            let row = store.trade(trade_id)?.expect("the setup's row");
            assert_eq!(row.status, row_after, "{trade_id}");

            // The step that waited for the abort signs nothing.
            let refused = t
                .maker
                .sign_deposit_tx(Request::new(sign))
                .await
                .expect_err("the abort was asked for");
            assert_eq!(reason(&refused), Reason::SetupAborted, "{trade_id}");
            assert_eq!(t.locked().await, reserved, "{trade_id}");

            let retried = abort(&t.maker, trade_id).await?;
            assert!(!retried.already_aborted, "{trade_id}");
            assert_eq!(coins(&retried.released_coins), reserved, "{trade_id}");
            assert!(t.locked().await.is_empty(), "{trade_id}");
            let row = store.trade(trade_id)?.expect("the row");
            assert_eq!(row.status, RowStatus::Aborted, "{trade_id}");
            assert!(row.record.is_empty(), "{trade_id}");
            let again = abort(&t.maker, trade_id).await?;
            assert!(again.already_aborted && again.pending_coins.is_empty());
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn abort_trade_setup_refuses_a_committed_trade_and_keeps_its_locks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        let sign = t.to_signing("t1").await?;
        t.maker.sign_deposit_tx(Request::new(sign)).await?;
        let reserved = t.locked().await;
        assert!(!reserved.is_empty());

        let refused = abort(&t.maker, "t1").await.expect_err("committed");
        assert_eq!(reason(&refused), Reason::TradeCommitted);
        assert_eq!(
            t.locked().await,
            reserved,
            "a committed trade keeps its coins"
        );
        assert_eq!(
            status(&t.maker, "t1").await?,
            ("live".into(), "Deposit".into())
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hostile_cycle_of_aborted_setups_leaves_no_reservation_behind() -> Result<()> {
        // H1 review R2F-1: a taker that starts setups and ends each at once must not hold the
        // maker's coins. The maker has one coin, which each setup needs whole.
        let t = Traders::new(None);
        for round in 0..6 {
            let trade_id = format!("cycle-{round}");
            t.reserve(&trade_id).await?;
            assert!(!t.locked().await.is_empty());
            let aborted = abort(&t.maker, &trade_id).await?;
            assert!(!aborted.released_coins.is_empty(), "round {round}");
        }
        assert!(t.locked().await.is_empty());
        t.to_signing("honest").await?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_setup_lock_held_across_a_restart_is_released_although_another_record_does_not_load()
    -> Result<()> {
        // The stray sweep at open releases nothing while a record does not load; the coins
        // that the setup row lists are released all the same, as no other trade can hold them.
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        t.reserve("t1").await?;
        let reserved = t.locked().await;
        assert!(!reserved.is_empty());
        drop(t.maker);
        let store = TradeStore::open(dir.path(), &STORE_KEY)?;
        store.commit(
            &TradeRow {
                trade_id: "broken",
                role: "SellerAsMaker",
                network: "regtest",
                state: "Deposit",
                error_state: None,
                state_seq: 1,
                status: RowStatus::Live,
                record: b"not a record",
            },
            None,
        )?;
        drop(store);

        let maker = daemon(&t.maker_wallet, Some(dir.path()));
        assert_eq!(
            status(&maker, "t1").await?,
            ("aborted".into(), String::new())
        );
        assert_eq!(
            status(&maker, "broken").await?,
            ("unloadable".into(), String::new())
        );
        assert!(
            locked(&t.maker_wallet).await.is_empty(),
            "the setup's coin is free"
        );
        let again = abort(&maker, "t1").await?;
        assert!(again.already_aborted && again.pending_coins.is_empty());
        Ok(())
    }

    /// Adds a live trade whose record does not load to the store in `dir`.
    fn store_a_broken_record(dir: &Path) -> Result<()> {
        TradeStore::open(dir, &STORE_KEY)?.commit(
            &TradeRow {
                trade_id: "broken",
                role: "SellerAsMaker",
                network: "regtest",
                state: "Deposit",
                error_state: None,
                state_seq: 1,
                status: RowStatus::Live,
                record: b"not a record",
            },
            None,
        )?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_setup_that_a_failed_open_aborted_is_released_by_the_next_open_although_a_record_does_not_load()
    -> Result<()> {
        // The first open aborts the setup row and then fails on the outbox, before any release.
        // The retry reads the row as aborted, but its coins stayed locked since the setup took
        // them, so the gate for coins that may be another trade's does not hold them back.
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        t.reserve("t1").await?;
        let reserved = t.locked().await;
        assert!(!reserved.is_empty());
        drop(t.maker);
        store_a_broken_record(dir.path())?;
        TradeStore::open(dir.path(), &STORE_KEY)?.rename_table_for_test("outbox", "away")?;

        let maker = daemon(&t.maker_wallet, Some(dir.path()));
        status(&maker, "t1")
            .await
            .expect_err("the outbox does not load, so the store does not open");
        assert_eq!(locked(&t.maker_wallet).await, reserved);
        TradeStore::open(dir.path(), &STORE_KEY)?.rename_table_for_test("away", "outbox")?;
        assert_eq!(
            status(&maker, "t1").await?,
            ("aborted".into(), String::new())
        );
        assert!(
            locked(&t.maker_wallet).await.is_empty(),
            "the setup's coin is free"
        );
        let again = abort(&maker, "t1").await?;
        assert!(again.already_aborted && again.pending_coins.is_empty());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_setup_whose_abort_at_open_failed_but_applied_is_released_by_the_next_open()
    -> Result<()> {
        // The open's abort write is stored, but its call fails, so the open fails. The retry
        // reads the row as aborted; its coins stayed locked since the setup took them, so the
        // gate for coins that may be another trade's does not hold them back.
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        t.reserve("t1").await?;
        let reserved = t.locked().await;
        drop(t.maker);
        store_a_broken_record(dir.path())?;
        TradeStore::open(dir.path(), &STORE_KEY)?.execute_for_test(
            "CREATE TRIGGER fail_after_abort AFTER UPDATE OF status ON trades \
             WHEN NEW.status = 'aborted' BEGIN SELECT RAISE(FAIL, 'injected failure'); END;",
        )?;

        let maker = daemon(&t.maker_wallet, Some(dir.path()));
        status(&maker, "t1")
            .await
            .expect_err("the abort's call fails, so the store does not open");
        let stored = TradeStore::open(dir.path(), &STORE_KEY)?;
        stored.execute_for_test("DROP TRIGGER fail_after_abort;")?;
        let row = stored.trade("t1")?.expect("the setup's row");
        assert_eq!(row.status, RowStatus::Aborted, "the write was applied");
        drop(stored);
        assert_eq!(locked(&t.maker_wallet).await, reserved);

        assert_eq!(
            status(&maker, "t1").await?,
            ("aborted".into(), String::new())
        );
        assert!(
            locked(&t.maker_wallet).await.is_empty(),
            "the setup's coin is free"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_unlock_stays_listed_and_is_released_after_a_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        t.reserve("t1").await?;
        let reserved = t.locked().await;
        t.maker_wallet.test_wallet().await.refuses_unlocks = true;
        let aborted = abort(&t.maker, "t1").await?;
        assert!(!aborted.already_aborted && aborted.released_coins.is_empty());
        assert_eq!(coins(&aborted.pending_coins), reserved);
        let refused_again = abort(&t.maker, "t1").await?;
        assert_eq!(coins(&refused_again.pending_coins), reserved);
        assert_eq!(t.locked().await, reserved);

        t.maker_wallet.test_wallet().await.refuses_unlocks = false;
        drop(t.maker);
        let maker = daemon(&t.maker_wallet, Some(dir.path()));
        assert_eq!(
            status(&maker, "t1").await?,
            ("aborted".into(), String::new())
        );
        assert!(locked(&t.maker_wallet).await.is_empty());
        let done = abort(&maker, "t1").await?;
        assert!(
            done.already_aborted && done.released_coins.is_empty() && done.pending_coins.is_empty()
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_abort_queued_behind_sign_deposit_tx_is_refused_and_the_locks_stay() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        let sign = t.to_signing("t1").await?;
        let reserved = t.locked().await;
        let calls = t.maker_wallet.lock_calls.load(Ordering::SeqCst);
        let held = t.maker_wallet.lock().await?;
        let signing = tokio::spawn({
            let maker = Arc::clone(&t.maker);
            async move { maker.sign_deposit_tx(Request::new(sign)).await }
        });
        lock_calls_reach(&t.maker_wallet, calls + 2).await?;
        let aborting = tokio::spawn({
            let maker = Arc::clone(&t.maker);
            async move { abort(&maker, "t1").await }
        });
        lock_calls_reach(&t.maker_wallet, calls + 3).await?;
        drop(held);

        signing.await??;
        let refused = aborting.await?.expect_err("committed first");
        assert_eq!(reason(&refused), Reason::TradeCommitted);
        assert_eq!(t.locked().await, reserved);
        assert_eq!(
            status(&t.maker, "t1").await?,
            ("live".into(), "Deposit".into())
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_sign_deposit_tx_queued_behind_an_abort_is_refused_and_signs_nothing() -> Result<()> {
        // In memory, where only the trade's lock and the abort mark stop the late step.
        let t = Traders::new(None);
        let sign = t.to_signing("t1").await?;
        let reserved = t.locked().await;
        let calls = t.maker_wallet.lock_calls.load(Ordering::SeqCst);
        let held = t.maker_wallet.lock().await?;
        let aborting = tokio::spawn({
            let maker = Arc::clone(&t.maker);
            async move { abort(&maker, "t1").await }
        });
        lock_calls_reach(&t.maker_wallet, calls + 2).await?;
        let signing = tokio::spawn({
            let maker = Arc::clone(&t.maker);
            async move { maker.sign_deposit_tx(Request::new(sign)).await }
        });
        lock_calls_reach(&t.maker_wallet, calls + 3).await?;
        drop(held);

        let aborted = aborting.await??;
        assert_eq!(coins(&aborted.released_coins), reserved);
        let refused = signing.await?.expect_err("aborted first");
        assert_eq!(reason(&refused), Reason::SetupAborted);
        assert!(t.locked().await.is_empty());
        assert_eq!(
            status(&t.maker, "t1").await?,
            ("aborted".into(), String::new())
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_sign_deposit_tx_queued_behind_a_stored_abort_is_refused_and_stays_aborted()
    -> Result<()> {
        // The wallet lock that this test holds is fair: the abort, which waits for it first, is
        // first on disk too.
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        let sign = t.to_signing("t1").await?;
        let reserved = t.locked().await;
        assert!(!reserved.is_empty());
        let calls = t.maker_wallet.lock_calls.load(Ordering::SeqCst);
        let held = t.maker_wallet.lock().await?;
        let aborting = tokio::spawn({
            let maker = Arc::clone(&t.maker);
            async move { abort(&maker, "t1").await }
        });
        lock_calls_reach(&t.maker_wallet, calls + 2).await?;
        let signing = tokio::spawn({
            let maker = Arc::clone(&t.maker);
            async move { maker.sign_deposit_tx(Request::new(sign)).await }
        });
        lock_calls_reach(&t.maker_wallet, calls + 3).await?;
        drop(held);

        let aborted = aborting.await??;
        assert!(!aborted.already_aborted && aborted.pending_coins.is_empty());
        assert_eq!(coins(&aborted.released_coins), reserved);
        let refused = signing.await?.expect_err("aborted first");
        assert_eq!(reason(&refused), Reason::SetupAborted);
        assert!(t.locked().await.is_empty());
        let on_disk = TradeStore::open(dir.path(), &STORE_KEY)?;
        let row = on_disk.trade("t1")?.expect("a row");
        assert_eq!((row.status, row.state_seq), (RowStatus::Aborted, 0));
        assert!(row.record.is_empty(), "no coin is listed any more");
        drop((on_disk, t.maker));

        let maker = daemon(&t.maker_wallet, Some(dir.path()));
        assert_eq!(
            status(&maker, "t1").await?,
            ("aborted".into(), String::new())
        );
        assert!(locked(&t.maker_wallet).await.is_empty());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_trade_is_unknown_or_set_up_anew_while_a_row_has_no_readable_trade_id() -> Result<()>
    {
        // The id that cannot be read may be any that the daemon does not know: a second trade
        // under it would take the holds of the first, and "not found" tells a client that nothing
        // is reserved.
        for id in ["CAST(trade_id AS BLOB)", "CAST(x'ff' AS TEXT)"] {
            let dir = tempfile::tempdir()?;
            let t = Traders::new(Some(dir.path()));
            let sign = t.to_signing("t1").await?;
            t.maker.sign_deposit_tx(Request::new(sign)).await?;
            let reserved = t.locked().await;
            assert!(!reserved.is_empty());
            drop(t.maker);
            let store = TradeStore::open(dir.path(), &STORE_KEY)?;
            for trade_id in ["known", "named"] {
                store.commit(
                    &TradeRow {
                        trade_id,
                        role: "BuyerAsMaker",
                        network: "regtest",
                        state: "Init",
                        error_state: None,
                        state_seq: 0,
                        status: RowStatus::Aborted,
                        record: &[],
                    },
                    None,
                )?;
            }
            // Another unreadable row, which has an id, after the one that has none.
            store.execute_for_test(&format!(
                "UPDATE trades SET trade_id = {id} WHERE trade_id = 't1';
                 UPDATE trades SET status = 'x' WHERE trade_id = 'named'"
            ))?;

            let maker = daemon(&t.maker_wallet, Some(dir.path()));
            for unknown in ["t1", "t2", "named"] {
                let refused = init(&maker, unknown, RoleProto::SellerAsMaker).await;
                let refused = refused.expect_err("no new trade");
                assert_eq!(
                    refused.downcast_ref::<Status>().map(reason),
                    Some(Reason::TradeQuarantined),
                    "{unknown}"
                );
                assert_eq!(
                    status(&maker, unknown).await?,
                    ("unloadable".into(), String::new())
                );
                let refused = abort(&maker, unknown).await.expect_err("not a setup");
                assert_eq!(reason(&refused), Reason::TradeQuarantined, "{unknown}");
                let of_its_row = refused.message() == "the trade's stored record cannot be loaded";
                assert_eq!(of_its_row, unknown == "named", "{}", refused.message());
            }
            assert_eq!(
                status(&maker, "known").await?,
                ("aborted".into(), String::new())
            );
            assert_eq!(locked(&t.maker_wallet).await, reserved);
            drop(maker);

            // Once the row can be read, its trade is served again and new ones are set up.
            store.execute_for_test("UPDATE trades SET trade_id = 't1' WHERE status = 'live'")?;
            let maker = daemon(&t.maker_wallet, Some(dir.path()));
            assert_eq!(
                status(&maker, "t1").await?,
                ("live".into(), "Deposit".into())
            );
            init(&maker, "t2", RoleProto::SellerAsMaker).await?;
            assert_eq!(locked(&t.maker_wallet).await, reserved);
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_calls_on_a_trade_whose_row_cannot_be_read_are_refused_and_its_row_stays()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        let sign = t.to_signing("t1").await?;
        t.maker.sign_deposit_tx(Request::new(sign.clone())).await?;
        let reserved = t.locked().await;
        drop(t.maker);
        let store = TradeStore::open(dir.path(), &STORE_KEY)?;
        store.execute_for_test("UPDATE trades SET status = 'alive'")?;
        let row = || {
            store.text_for_test(
                "SELECT trade_id || role || network || state || state_seq || status || \
                 hex(record) FROM trades WHERE trade_id = 't1'",
            )
        };
        let before = row()?;

        let maker = daemon(&t.maker_wallet, Some(dir.path()));
        let refused = [
            init(&maker, "t1", RoleProto::SellerAsMaker)
                .await
                .expect_err("not set up anew")
                .downcast::<Status>()?,
            abort(&maker, "t1").await.expect_err("not a setup"),
            maker
                .sign_deposit_tx(Request::new(sign))
                .await
                .expect_err("not served"),
        ];
        assert_eq!(refused.map(|s| reason(&s)), [Reason::TradeQuarantined; 3]);
        // Those that release, sign or send something of a committed trade.
        let trade_id = || "t1".to_owned();
        let refused = [
            maker
                .sign_swap_tx(Request::new(SwapTxSignatureRequest {
                    trade_id: trade_id(),
                    ..Default::default()
                }))
                .await
                .map(drop),
            maker
                .sign_custom_payout_tx(Request::new(CustomPayoutPsbtRequest {
                    trade_id: trade_id(),
                    ..Default::default()
                }))
                .await
                .map(drop),
            maker
                .close_trade(Request::new(CloseTradeRequest {
                    trade_id: trade_id(),
                    ..Default::default()
                }))
                .await
                .map(drop),
            maker
                .custom_close_trade(Request::new(CustomCloseTradeRequest {
                    trade_id: trade_id(),
                    ..Default::default()
                }))
                .await
                .map(drop),
            maker
                .publish_deposit_tx(Request::new(PublishDepositTxRequest {
                    trade_id: trade_id(),
                    ..Default::default()
                }))
                .await
                .map(drop),
        ];
        for (call, refused) in refused.into_iter().enumerate() {
            let refused = refused.expect_err("not served");
            assert_eq!(reason(&refused), Reason::TradeQuarantined, "call {call}");
        }
        assert_eq!(
            status(&maker, "t1").await?,
            ("unloadable".into(), String::new())
        );
        init(&maker, "t2", RoleProto::SellerAsMaker).await?;
        assert_eq!(locked(&t.maker_wallet).await, reserved);
        assert_eq!(row()?, before);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_abort_racing_sign_deposit_tx_either_keeps_a_committed_trade_or_frees_an_aborted_one()
    -> Result<()> {
        // Which call wins is up to the scheduler and not asserted: each round checks only that
        // the outcome is one of the two consistent ones. The two queued tests above pin each
        // order deterministically.
        for round in 0..8 {
            let dir = tempfile::tempdir()?;
            let t = Traders::new(Some(dir.path()));
            let sign = t.to_signing("t1").await?;
            let reserved = t.locked().await;
            let (signed, aborted) = tokio::join!(
                t.maker.sign_deposit_tx(Request::new(sign)),
                abort(&t.maker, "t1")
            );
            match (signed, aborted) {
                (Ok(_), Err(refused)) => {
                    assert_eq!(reason(&refused), Reason::TradeCommitted, "round {round}");
                    assert_eq!(t.locked().await, reserved, "round {round}");
                }
                (Err(refused), Ok(aborted)) => {
                    assert_eq!(reason(&refused), Reason::SetupAborted, "round {round}");
                    assert_eq!(coins(&aborted.released_coins), reserved, "round {round}");
                    assert!(t.locked().await.is_empty(), "round {round}");
                }
                (signed, aborted) => {
                    panic!("round {round}: signed {signed:?}, aborted {aborted:?}")
                }
            }
        }
        Ok(())
    }

    /// A wall clock that a test moves, starting at `start`.
    #[derive(Clone)]
    struct TestClock(Arc<Mutex<SystemTime>>);

    impl TestClock {
        fn new() -> Self {
            Self(Arc::new(Mutex::new(
                SystemTime::UNIX_EPOCH + SETUP_TTL * 1000,
            )))
        }

        fn wall_clock(&self) -> WallClock {
            let now = Arc::clone(&self.0);
            WallClock::new(move || *lock(&now))
        }

        fn advance(&self, by: Duration) {
            *lock(&self.0) += by;
        }
    }

    impl Traders {
        /// One sweep of the maker's setups, as musigd's task runs it.
        async fn sweep(&self) -> Result<()> {
            self.maker.setup_abort()?.sweep_once().await;
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_setup_is_aborted_and_its_coins_released_at_setup_ttl_and_not_a_moment_before()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let clock = TestClock::new();
        let t = Traders::with_clock(Some(dir.path()), clock.wall_clock());
        t.reserve("t1").await?;
        let reserved = t.locked().await;
        assert!(!reserved.is_empty());

        clock.advance(SETUP_TTL.saturating_sub(Duration::from_secs(1)));
        t.sweep().await?;
        assert_eq!(t.locked().await, reserved, "one second before SETUP_TTL");
        assert_eq!(
            status(&t.maker, "t1").await?,
            ("setup".into(), "Init".into())
        );

        clock.advance(Duration::from_secs(1));
        t.sweep().await?;
        assert!(t.locked().await.is_empty(), "free at SETUP_TTL");
        assert_eq!(
            status(&t.maker, "t1").await?,
            ("aborted".into(), String::new())
        );
        let again = abort(&t.maker, "t1").await?;
        assert!(again.already_aborted && again.pending_coins.is_empty());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn setup_ttl_never_ends_a_committed_trade_nor_frees_another_setups_coins() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let clock = TestClock::new();
        let t = Traders::with_clock(Some(dir.path()), clock.wall_clock());
        t.maker_wallet
            .test_wallet()
            .await
            .add_confirmed_coin(Amount::from_sat(1_000_000))?;
        let sign = t.to_signing("committed").await?;
        t.maker.sign_deposit_tx(Request::new(sign)).await?;
        let committed = t.locked().await;
        assert!(!committed.is_empty());

        clock.advance(SETUP_TTL / 2);
        t.reserve("later").await?;
        let both = t.locked().await;
        assert!(
            both.len() > committed.len(),
            "the later setup locked a coin"
        );

        clock.advance(SETUP_TTL / 2);
        t.sweep().await?;
        assert_eq!(t.locked().await, both, "the later setup is not expired yet");

        clock.advance(SETUP_TTL * 10);
        t.sweep().await?;
        assert_eq!(
            t.locked().await,
            committed,
            "the expired setup's coin is free, the committed trade keeps its coins"
        );
        assert_eq!(
            status(&t.maker, "committed").await?,
            ("live".into(), "Deposit".into())
        );
        assert_eq!(
            status(&t.maker, "later").await?,
            ("aborted".into(), String::new())
        );
        t.sweep().await?;
        assert_eq!(t.locked().await, committed);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hostile_cycle_ended_by_setup_ttl_alone_leaves_no_reservation_behind() -> Result<()> {
        // A taker that never calls back: each setup holds the maker's one coin until SETUP_TTL.
        let clock = TestClock::new();
        let t = Traders::with_clock(None, clock.wall_clock());
        for round in 0..4 {
            let trade_id = format!("cycle-{round}");
            t.reserve(&trade_id).await?;
            assert!(!t.locked().await.is_empty(), "round {round}");
            clock.advance(SETUP_TTL);
            t.sweep().await?;
            assert!(t.locked().await.is_empty(), "round {round}");
        }
        t.to_signing("honest").await?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_sweep_retries_a_release_that_the_wallet_refused() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        t.reserve("t1").await?;
        let reserved = t.locked().await;
        t.maker_wallet.test_wallet().await.refuses_unlocks = true;
        let aborted = abort(&t.maker, "t1").await?;
        assert_eq!(coins(&aborted.pending_coins), reserved);
        t.sweep().await?;
        assert_eq!(t.locked().await, reserved, "still refused");

        t.maker_wallet.test_wallet().await.refuses_unlocks = false;
        t.sweep().await?;
        assert!(t.locked().await.is_empty());
        let done = abort(&t.maker, "t1").await?;
        assert!(done.already_aborted && done.pending_coins.is_empty());
        drop(t.maker);
        // Emptied in the store too: a restart has nothing left to release.
        let row = TradeStore::open(dir.path(), &STORE_KEY)?
            .trade("t1")?
            .expect("the aborted row");
        assert_eq!(row.status, RowStatus::Aborted);
        assert!(row.record.is_empty());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_setup_whose_lock_is_poisoned_keeps_its_coins_until_a_restart() -> Result<()> {
        // A step that panicked may have left the model half updated, so nothing reads it: the
        // abort refuses the trade as quarantined and SETUP_TTL no longer tries. The row is still
        // a setup, so the restart aborts it and frees its coins.
        let dir = tempfile::tempdir()?;
        let clock = TestClock::new();
        let t = Traders::with_clock(Some(dir.path()), clock.wall_clock());
        t.reserve("t1").await?;
        let reserved = t.locked().await;
        let model = t
            .maker
            .setup_abort()?
            .models
            .get_trade_model("t1")
            .expect("the setup");
        let poisoned = std::thread::spawn(move || {
            let _held = model.lock();
            panic!("a step panicked");
        })
        .join();
        assert!(poisoned.is_err());

        let refused = abort(&t.maker, "t1").await.expect_err("poisoned");
        assert_eq!(reason(&refused), Reason::TradeQuarantined);
        clock.advance(SETUP_TTL);
        t.sweep().await?;
        assert_eq!(t.locked().await, reserved);

        drop(t.maker);
        let maker = daemon(&t.maker_wallet, Some(dir.path()));
        assert_eq!(
            status(&maker, "t1").await?,
            ("aborted".into(), String::new())
        );
        assert!(locked(&t.maker_wallet).await.is_empty());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_sweep_with_nothing_to_do_does_not_wait_for_the_wallet() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let clock = TestClock::new();
        let t = Traders::with_clock(Some(dir.path()), clock.wall_clock());
        t.reserve("t1").await?;
        let reserved = t.locked().await;
        clock.advance(SETUP_TTL / 2);
        let held = t.maker_wallet.lock().await?;
        let calls = t.maker_wallet.lock_calls.load(Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(10), t.sweep())
            .await
            .map_err(|_| anyhow::anyhow!("an idle sweep waited for the wallet"))??;
        assert_eq!(t.maker_wallet.lock_calls.load(Ordering::SeqCst), calls);
        drop(held);
        assert_eq!(t.locked().await, reserved, "the setup is not expired yet");
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_coin_an_aborted_row_still_lists_stays_locked_while_another_record_does_not_load()
    -> Result<()> {
        // Released before the restart or not, the coin may since be another trade's, whose
        // record is the one that does not load: neither the open, the sweep nor a call frees it.
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        t.reserve("t1").await?;
        let reserved = t.locked().await;
        t.maker_wallet.test_wallet().await.refuses_unlocks = true;
        let aborted = abort(&t.maker, "t1").await?;
        assert_eq!(coins(&aborted.pending_coins), reserved);
        t.maker_wallet.test_wallet().await.refuses_unlocks = false;
        drop(t.maker);
        TradeStore::open(dir.path(), &STORE_KEY)?.commit(
            &TradeRow {
                trade_id: "broken",
                role: "SellerAsMaker",
                network: "regtest",
                state: "Deposit",
                error_state: None,
                state_seq: 1,
                status: RowStatus::Live,
                record: b"not a record",
            },
            None,
        )?;

        let maker = daemon(&t.maker_wallet, Some(dir.path()));
        assert_eq!(
            status(&maker, "broken").await?,
            ("unloadable".into(), String::new())
        );
        maker.setup_abort()?.sweep_once().await;
        let again = abort(&maker, "t1").await?;
        assert!(again.already_aborted && again.released_coins.is_empty());
        assert_eq!(
            coins(&again.pending_coins),
            reserved,
            "reported as still locked"
        );
        assert_eq!(locked(&t.maker_wallet).await, reserved);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn setups_open_side_by_side_each_keep_their_coins_when_another_ends() -> Result<()> {
        // Many setups at once against a maker with two coins: ending one, by the call or by
        // SETUP_TTL, frees its coin only, and the next setup takes that coin and no other.
        let clock = TestClock::new();
        let t = Traders::with_clock(None, clock.wall_clock());
        t.maker_wallet
            .test_wallet()
            .await
            .add_confirmed_coin(Amount::from_sat(1_000_000))?;
        t.reserve("a").await?;
        let a = t.locked().await;
        t.reserve("b").await?;
        let b: BTreeSet<_> = t.locked().await.difference(&a).cloned().collect();
        assert!(!a.is_empty() && !b.is_empty(), "one coin each");

        let aborted = abort(&t.maker, "a").await?;
        assert_eq!(coins(&aborted.released_coins), a);
        assert_eq!(t.locked().await, b, "b keeps its coin");
        clock.advance(SETUP_TTL / 2);
        t.reserve("c").await?;
        let c: BTreeSet<_> = t.locked().await.difference(&b).cloned().collect();
        assert_eq!(c, a, "c takes the freed coin, not b's");

        clock.advance(SETUP_TTL / 2);
        t.sweep().await?;
        assert_eq!(t.locked().await, c, "b expired, c is younger");
        let aborted = abort(&t.maker, "c").await?;
        assert_eq!(coins(&aborted.released_coins), c);
        assert!(t.locked().await.is_empty());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_release_never_unlocks_a_coin_that_a_setup_in_progress_holds() -> Result<()> {
        let t = Traders::new(None);
        t.reserve("setup").await?;
        let held = locked_coins(&t.maker_wallet).await;
        assert_ne!(held, Vec::<OutPoint>::new());
        let released = release(&t.maker, "ghost", held.clone()).await?;
        assert_eq!(released, Released::default(), "skipped, not pending");
        assert_eq!(locked_coins(&t.maker_wallet).await, held);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_release_while_a_trade_cannot_be_read_unlocks_nothing_and_stays_pending() -> Result<()>
    {
        let t = Traders::new(None);
        let sign = t.to_signing("committed").await?;
        t.maker.sign_deposit_tx(Request::new(sign)).await?;
        let held = locked_coins(&t.maker_wallet).await;
        poison(&t.maker, "committed")?;
        let released = release(&t.maker, "ghost", held.clone()).await?;
        assert_eq!(released.released, Vec::<OutPoint>::new());
        assert_eq!(released.pending, held, "left to a later try");
        assert_eq!(
            t.maker.setup_abort()?.durable.release_pending("ghost"),
            Some(held.clone())
        );
        assert_eq!(locked_coins(&t.maker_wallet).await, held);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restart_never_unlocks_a_coin_that_an_aborted_row_lists_and_a_live_trade_spends()
    -> Result<()> {
        // A coin released before a restart whose row was not emptied may since be a committed
        // trade's: the row's list does not free it.
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        let sign = t.to_signing("committed").await?;
        t.maker.sign_deposit_tx(Request::new(sign)).await?;
        let held = locked_coins(&t.maker_wallet).await;
        assert_ne!(held, Vec::<OutPoint>::new());
        drop(t.maker);
        TradeStore::open(dir.path(), &STORE_KEY)?.commit(
            &TradeRow {
                trade_id: "ghost",
                role: "SellerAsMaker",
                network: "regtest",
                state: "Init",
                error_state: None,
                state_seq: 0,
                status: RowStatus::Aborted,
                record: &setup_record(&held),
            },
            None,
        )?;

        let maker = daemon(&t.maker_wallet, Some(dir.path()));
        assert_eq!(
            status(&maker, "committed").await?,
            ("live".into(), "Deposit".into())
        );
        assert_eq!(locked_coins(&t.maker_wallet).await, held);
        let ghost = abort(&maker, "ghost").await?;
        assert!(ghost.already_aborted);
        assert!(ghost.released_coins.is_empty() && ghost.pending_coins.is_empty());
        assert_eq!(locked_coins(&t.maker_wallet).await, held);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_abort_after_a_refused_sign_deposit_tx_releases_the_setup() -> Result<()> {
        // A SignDepositTx refused for bad peer data leaves the trade in Init, so the client's
        // abort after its write-ahead marker still frees the coins (ADR-0004 D7).
        let t = Traders::new(None);
        let mut sign = t.to_signing("t1").await?;
        let reserved = t.locked().await;
        if let Some(sigs) = sign.peers_partial_signatures.as_mut() {
            sigs.peers_claim_tx_input_partial_signature.truncate(3);
        }
        t.maker
            .sign_deposit_tx(Request::new(sign))
            .await
            .expect_err("bad peer data");
        assert_eq!(
            status(&t.maker, "t1").await?,
            ("setup".into(), "Init".into())
        );
        let aborted = abort(&t.maker, "t1").await?;
        assert_eq!(coins(&aborted.released_coins), reserved);
        assert!(t.locked().await.is_empty());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_wall_clock_set_after_the_sweep_task_started_still_ends_setups() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let clock = TestClock::new();
        let t = Traders::new(Some(dir.path()));
        let (maker, task) =
            daemon(&t.maker_wallet, Some(dir.path())).with_setup_expiry(Duration::from_millis(10));
        let task = task.expect("a trade wallet, so a sweep task");
        let t = Traders {
            maker: Arc::new(maker.with_wall_clock(clock.wall_clock())),
            ..t
        };
        t.reserve("t1").await?;
        assert!(!t.locked().await.is_empty());
        clock.advance(SETUP_TTL);
        let released = tokio::time::timeout(Duration::from_secs(10), async {
            while !t.locked().await.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        task.abort();
        released.map_err(|_| anyhow::anyhow!("the sweep task did not see the setup expire"))?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn musigd_s_sweep_task_releases_a_restarted_setup_with_no_client_call() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let t = Traders::new(Some(dir.path()));
        t.reserve("t1").await?;
        assert!(!t.locked().await.is_empty());
        drop(t.maker);

        let (maker, task) =
            daemon(&t.maker_wallet, Some(dir.path())).with_setup_expiry(Duration::from_millis(10));
        let task = task.expect("a trade wallet, so a sweep task");
        tokio::time::timeout(Duration::from_secs(10), async {
            while !locked(&t.maker_wallet).await.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("the sweep task released nothing"))?;
        assert!(!task.is_finished());
        task.abort();
        assert_eq!(
            status(&maker, "t1").await?,
            ("aborted".into(), String::new())
        );
        assert!(
            MusigImpl::default()
                .with_setup_expiry(SETUP_SWEEP_PERIOD)
                .1
                .is_none()
        );
        Ok(())
    }
}
