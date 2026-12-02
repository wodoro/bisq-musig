//! The service's syncs against a chain the tests drive, which can hold a sync or a scan open,
//! fail it, or confirm transactions of the wallet.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ::wallet::chain_data_source::{ChainDataSource, ScanSource};
use ::wallet::cpfp::{CpfpError, CpfpFunding, CpfpRequest};
use ::wallet::error::{ChainDataSourceError, WalletErrorKind};
use ::wallet::persisted::BMPWalletPersister;
use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::{
    Address, Amount, BlockHash, FeeRate, KnownHrp, Network, OutPoint, ScriptBuf, Transaction, TxIn,
    TxOut, Txid, XOnlyPublicKey, absolute, transaction,
};
use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, Indexer as _, TxUpdate};
use bdk_wallet::{KeychainKind, PersistedWallet, Update, Wallet};
use chain::{ChainApi, ChainApiError};
use musig2::secp::Scalar;
use tempfile::{TempDir, tempdir};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time;
use tonic::Request;

use super::{
    NEW_PASSWORD, PASSWORD, open_service, payment_request, reason_and_outcome,
    wallet_file_connection,
};
use crate::bmp_wallet_service::{BMPWalletServiceImpl, BmpWalletImpl, BmpWalletService as _};
use crate::error::{self, Outcome, Reason};
use crate::pb::bmp_wallet::wallet_server::Wallet as _;
use crate::pb::bmp_wallet::{
    GetBalanceRequest, GetUnusedAddressRequest, GetWalletAddressesRequest, ListTransactionsRequest,
    ListUtxosRequest, SendToAddressRequest,
};
use crate::pb::musigrpc::musig_server::Musig as _;
use crate::pb::musigrpc::{PubKeySharesRequest, Role};
use crate::protocol::trade_tests::CapturedLog;
use crate::server::MusigImpl;
use crate::trade_wallet::TradeWallet as _;

/// A chain the tests drive. Each sync or scan brings every wallet it is given to the chain's tip,
/// with the transactions confirmed in the blocks it passes that are relevant to the wallet then.
/// While held, a sync or scan first waits for a permit; a queued failure makes it fail instead.
#[derive(Clone)]
pub(super) struct TestChain(Arc<State>);

struct State {
    tip: AtomicU32,
    failures: AtomicU32,
    held: AtomicBool,
    permits: Semaphore,
    waiting: AtomicU32,
    /// How many syncs and scans started to wait for a permit, and how many of those
    /// [`TestChain::until_held`] has returned for.
    arrived: AtomicU32,
    seen: AtomicU32,
    running: AtomicU32,
    most_running: AtomicU32,
    scans: AtomicU32,
    held_syncs: AtomicU32,
    /// A scan result that lacks the updates of the last wallet, as a faulty source returns it.
    short: AtomicBool,
    /// Makes the next scan panic, as a bug in the source or the scan would.
    panic_next: AtomicBool,
    confirmed: Mutex<Vec<(u32, Transaction)>>,
}

/// Counts down `counter` when dropped, also when the future holding it is.
struct Counted<'a>(&'a AtomicU32);

impl<'a> Counted<'a> {
    fn up(counter: &'a AtomicU32) -> (Self, u32) {
        (Self(counter), counter.fetch_add(1, Ordering::SeqCst) + 1)
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn block(height: u32) -> BlockId {
    let mut hash = [0xb1; 32];
    hash[..4].copy_from_slice(&height.to_le_bytes());
    BlockId {
        height,
        hash: BlockHash::from_byte_array(hash),
    }
}

/// A transaction from `input` with `outputs`.
fn spending(input: OutPoint, outputs: &[(ScriptBuf, Amount)]) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: input,
            ..TxIn::default()
        }],
        output: outputs
            .iter()
            .map(|(script_pubkey, value)| TxOut {
                value: *value,
                script_pubkey: script_pubkey.clone(),
            })
            .collect(),
    }
}

fn foreign() -> ScriptBuf {
    ScriptBuf::from_bytes(vec![0x51])
}

impl TestChain {
    pub(super) fn new() -> Self {
        Self(Arc::new(State {
            tip: AtomicU32::new(0),
            failures: AtomicU32::new(0),
            held: AtomicBool::new(false),
            permits: Semaphore::new(0),
            waiting: AtomicU32::new(0),
            arrived: AtomicU32::new(0),
            seen: AtomicU32::new(0),
            running: AtomicU32::new(0),
            most_running: AtomicU32::new(0),
            scans: AtomicU32::new(0),
            held_syncs: AtomicU32::new(0),
            short: AtomicBool::new(false),
            panic_next: AtomicBool::new(false),
            confirmed: Mutex::new(Vec::new()),
        }))
    }

    /// Adds a block and returns its height.
    pub(super) fn mine(&self) -> u32 {
        self.0.tip.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Confirms `tx` in a new block.
    fn confirm(&self, tx: &Transaction) {
        let height = self.mine();
        self.0.confirmed.lock().unwrap().push((height, tx.clone()));
    }

    /// Confirms a payment of `value` to `script` in a new block, and returns its coin.
    fn pay(&self, script: ScriptBuf, value: Amount) -> OutPoint {
        let mut funding = [0xf0; 32];
        let count = self.0.confirmed.lock().unwrap().len();
        funding[..8].copy_from_slice(&count.to_le_bytes());
        let tx = spending(
            OutPoint::new(Txid::from_byte_array(funding), 0),
            &[(script, value)],
        );
        self.confirm(&tx);
        OutPoint::new(tx.compute_txid(), 0)
    }

    pub(super) fn tip(&self) -> u32 {
        self.0.tip.load(Ordering::SeqCst)
    }

    pub(super) fn fail_next(&self, count: u32) {
        self.0.failures.store(count, Ordering::SeqCst);
    }

    /// From now on, each sync and scan waits for a permit of [`Self::release`].
    fn hold(&self) {
        self.0.held.store(true, Ordering::SeqCst);
    }

    /// Lets one waiting (or the next) sync or scan go on.
    fn release(&self) {
        self.0.permits.add_permits(1);
    }

    /// Ends the hold, and lets every waiting sync or scan go on.
    fn unhold(&self) {
        self.0.held.store(false, Ordering::SeqCst);
        self.0.permits.add_permits(Semaphore::MAX_PERMITS / 2);
    }

    /// Waits until a sync or scan that this has not returned for yet waits for a permit.
    async fn until_held(&self) {
        let next = self.0.seen.fetch_add(1, Ordering::SeqCst) + 1;
        time::timeout(Duration::from_secs(10), async {
            while self.0.arrived.load(Ordering::SeqCst) < next
                || self.0.waiting.load(Ordering::SeqCst) == 0
            {
                time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("a sync waits on the held chain");
    }

    /// Makes the next scan panic.
    fn panic_next(&self) {
        self.0.panic_next.store(true, Ordering::SeqCst);
    }

    fn scans(&self) -> u32 {
        self.0.scans.load(Ordering::SeqCst)
    }

    fn held_syncs(&self) -> u32 {
        self.0.held_syncs.load(Ordering::SeqCst)
    }

    /// The most syncs and scans that ran at once.
    fn most_running(&self) -> u32 {
        self.0.most_running.load(Ordering::SeqCst)
    }

    async fn step(
        &self,
        wallets: Vec<&mut Wallet>,
    ) -> (Vec<Vec<Update>>, Result<(), ChainDataSourceError>) {
        let (_running, running) = Counted::up(&self.0.running);
        self.0.most_running.fetch_max(running, Ordering::SeqCst);
        if self.0.held.load(Ordering::SeqCst) {
            let (_waiting, _) = Counted::up(&self.0.waiting);
            self.0.arrived.fetch_add(1, Ordering::SeqCst);
            self.0
                .permits
                .acquire()
                .await
                .expect("never closed")
                .forget();
        }
        let failed = self
            .0
            .failures
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if failed {
            let nothing = wallets.iter().map(|_| Vec::new()).collect();
            return (
                nothing,
                Err(ChainDataSourceError::MissingWallet { index: 0 }),
            );
        }
        let tip = self.tip();
        let confirmed = self.0.confirmed.lock().unwrap().clone();
        let mut applied = Vec::new();
        for wallet in wallets {
            let from = wallet.latest_checkpoint().height();
            let mut updates = Vec::new();
            if tip > from {
                let chain = (from + 1..=tip).fold(wallet.latest_checkpoint(), |chain, height| {
                    chain.insert(block(height))
                });
                let mut update = Update {
                    chain: Some(chain),
                    tx_update: TxUpdate::default(),
                    ..Update::default()
                };
                for (height, tx) in &confirmed {
                    if *height <= from || *height > tip || !wallet.spk_index().is_tx_relevant(tx) {
                        continue;
                    }
                    let anchor = ConfirmationBlockTime {
                        block_id: block(*height),
                        confirmation_time: u64::from(*height),
                    };
                    update.tx_update.anchors.insert((anchor, tx.compute_txid()));
                    update.tx_update.txs.push(Arc::new(tx.clone()));
                    for output in &tx.output {
                        if let Some((keychain, index)) =
                            wallet.derivation_of_spk(output.script_pubkey.clone())
                        {
                            let used = update.last_active_indices.entry(keychain).or_insert(index);
                            *used = (*used).max(index);
                        }
                    }
                }
                if let Err(e) = wallet.apply_update(update.clone()) {
                    return (applied, Err(e.into()));
                }
                updates.push(update);
            }
            applied.push(updates);
        }
        (applied, Ok(()))
    }
}

impl ChainDataSource for TestChain {
    async fn sync(
        &self,
        wallets: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError> {
        self.0.held_syncs.fetch_add(1, Ordering::SeqCst);
        let wallets = wallets.into_iter().map(|wallet| &mut **wallet).collect();
        self.step(wallets).await.1
    }
}

impl ScanSource for TestChain {
    async fn scan(
        &self,
        wallets: Vec<&mut Wallet>,
    ) -> (Vec<Vec<Update>>, Result<(), ChainDataSourceError>) {
        self.0.scans.fetch_add(1, Ordering::SeqCst);
        assert!(
            !self.0.panic_next.swap(false, Ordering::SeqCst),
            "a broken scan"
        );
        let (mut applied, result) = self.step(wallets).await;
        if self.0.short.load(Ordering::SeqCst) {
            applied.pop();
        }
        (applied, result)
    }
}

/// A node that takes every transaction.
struct AcceptingBroadcaster;

impl ChainApi for AcceptingBroadcaster {
    fn transaction_broadcast(&self, tx: &Transaction) -> Result<Txid, ChainApiError> {
        Ok(tx.compute_txid())
    }
}

/// A service on `chain`. Its sends keep the wait limit of a daemon: the limit also bounds the
/// password check, whose Argon2 takes about 0.3 s in a debug build and up to a second under load,
/// so a short one fails payments that waited for nothing. [`soon`] catches a send that waits for
/// a scan.
pub(super) fn chain_service(chain: &TestChain) -> (TempDir, BMPWalletServiceImpl<TestChain>) {
    let dir = tempdir().unwrap();
    let service = BMPWalletServiceImpl::new(dir.path(), Network::Regtest)
        .with_chain_data_source(chain.clone())
        .with_broadcaster(Arc::new(AcceptingBroadcaster));
    (dir, service)
}

type Service = Arc<BMPWalletServiceImpl<TestChain>>;

const AMOUNT: Amount = Amount::from_sat(100_000);

/// The scripts past the last revealed index that a scan of a wallet above genesis watches (the
/// wallet crate's private `SCAN_LOOKAHEAD`): one reservation more than that within a scan makes
/// its result stale. The stale tests count scans, so they fail if the margin grows; the wallet
/// crate's test of the copy's edge pins it from both sides.
const PAST_THE_SCAN_EDGE: u32 = 251;

/// A service on `chain` with a new wallet synced to the chain's tip, which is above genesis.
async fn synced_service(chain: &TestChain) -> (TempDir, Service) {
    chain.mine();
    let (dir, service) = chain_service(chain);
    service.open_or_create_wallet(PASSWORD).await.unwrap();
    assert!(service.sync_once(chain).await.unwrap());
    (dir, Arc::new(service))
}

/// Holds `chain`, starts a sync of `service` and waits until its scan waits for the chain.
async fn held_sync(service: &Service, chain: &TestChain) -> JoinHandle<anyhow::Result<bool>> {
    chain.hold();
    let task = tokio::spawn({
        let (service, chain) = (Arc::clone(service), chain.clone());
        async move { service.sync_once(&chain).await }
    });
    chain.until_held().await;
    task
}

/// The result of a sync started by [`held_sync`], which must end once its scan is released and
/// not scan again behind a hold that no one releases.
async fn ended(sync: JoinHandle<anyhow::Result<bool>>) -> anyhow::Result<bool> {
    time::timeout(Duration::from_secs(10), sync)
        .await
        .expect("the sync did not end")
        .unwrap()
}

/// The output of `call`, which must not wait for the wallet while a scan runs.
async fn soon<T>(what: &str, call: impl Future<Output = T>) -> T {
    time::timeout(Duration::from_secs(5), call)
        .await
        .unwrap_or_else(|_| panic!("{what} waited for the scan"))
}

/// The height of the open wallet's chain.
async fn wallet_tip(service: &Service) -> u32 {
    let guard = service.wallet.lock().await;
    guard.as_ref().unwrap().latest_checkpoint().height()
}

/// Reserves `count` addresses for trades, as setups a counterparty starts and aborts do, and
/// returns the last one.
async fn reserve(service: &Service, count: u32) -> Address {
    let mut guard = soon("a trade step", service.lock()).await.unwrap();
    let mut last = None;
    for _ in 0..count {
        last = Some(guard.new_address().unwrap());
    }
    last.unwrap()
}

/// A scan holds no wallet: while one waits on the chain, a call that hands out an address and a
/// trade step that takes the wallet complete, and the scan then applies.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_scan_lets_wallet_calls_and_trade_steps_through() {
    let chain = TestChain::new();
    let (_dir, service) = synced_service(&chain).await;
    chain.mine();
    let sync = held_sync(&service, &chain).await;

    soon("GetUnusedAddress", service.unused_address())
        .await
        .unwrap();
    soon("GetBalance", service.full_balance()).await.unwrap();
    reserve(&service, 1).await;

    chain.release();
    assert!(ended(sync).await.unwrap());
    assert_eq!(wallet_tip(&service).await, chain.tip());
}

/// An address reserved during a scan past the scripts it watched may be paid in a block the scan
/// passed without seeing it, so that result is stale: the sync scans again at once and finds the
/// payment.
#[tokio::test(flavor = "multi_thread")]
async fn an_address_reserved_past_the_watch_during_a_held_scan_is_paid_in_the_rescan() {
    let chain = TestChain::new();
    let (_dir, service) = synced_service(&chain).await;
    let scans = chain.scans();
    let sync = held_sync(&service, &chain).await;

    let past_the_edge = reserve(&service, PAST_THE_SCAN_EDGE).await;
    chain.pay(past_the_edge.script_pubkey(), AMOUNT);
    chain.unhold();

    assert!(ended(sync).await.unwrap());
    assert_eq!(
        chain.scans() - scans,
        2,
        "a stale scan, then the one applied"
    );
    assert_eq!(chain.held_syncs(), 0);
    assert_eq!(service.full_balance().await.unwrap().total(), AMOUNT);
    assert_eq!(wallet_tip(&service).await, chain.tip());
}

/// A wallet closed during a scan (a password change of unknown outcome) and opened again is
/// another wallet to the scan, whose result applies nothing to it; the sync scans again.
#[tokio::test(flavor = "multi_thread")]
async fn a_scan_of_a_wallet_closed_and_reopened_during_it_applies_nothing() {
    let chain = TestChain::new();
    let (dir, service) = synced_service(&chain).await;
    let scans = chain.scans();
    chain.mine();
    let sync = held_sync(&service, &chain).await;

    let blocker = wallet_file_connection(dir.path(), PASSWORD);
    blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let change = soon(
        "ChangePassword",
        service.change_password(PASSWORD, NEW_PASSWORD),
    )
    .await;
    drop(blocker);
    assert!(change.is_err());
    assert!(!service.is_open());
    soon(
        "OpenOrCreateWallet",
        service.open_or_create_wallet(PASSWORD),
    )
    .await
    .unwrap();
    chain.unhold();

    assert!(ended(sync).await.unwrap());
    assert_eq!(chain.scans() - scans, 2, "the old scan, then a new one");
    assert_eq!(wallet_tip(&service).await, chain.tip());
}

/// However often a scan is made stale (here by a reservation past its watch during every scan),
/// the tip advances: after two stale results in a row the sync holds the wallet for one
/// `sync_all`, which nothing can make stale. That sync is logged at info with the count and the
/// last reason, so that the pattern shows in a default run.
#[tokio::test(flavor = "multi_thread")]
async fn a_scan_made_stale_every_time_still_advances_the_tip_through_a_held_sync() {
    let log = CapturedLog::global();
    let chain = TestChain::new();
    let (_dir, service) = synced_service(&chain).await;
    let scans = chain.scans();
    chain.mine();
    let sync = held_sync(&service, &chain).await;
    for _ in 0..2 {
        reserve(&service, PAST_THE_SCAN_EDGE).await;
        chain.release();
        chain.until_held().await;
    }
    assert_eq!(chain.scans() - scans, 2);
    assert_eq!(chain.held_syncs(), 1, "the third sync holds the wallet");
    chain.release();

    assert!(ended(sync).await.unwrap());
    assert_eq!(wallet_tip(&service).await, chain.tip());
    // From the log of the whole process; an event's fields are logged together, the message
    // first, then its level.
    assert!(
        log.contents().contains(
            "message=Sync results were stale 2 times in a row; syncing with the wallet held.\n\
             stale_in_a_row=2\nlast_reason=Some(RevealedPastScan)\nlevel=INFO\n"
        ),
        "the held sync's info line"
    );
    // The count starts over: the next sync scans without the wallet again.
    chain.mine();
    chain.unhold();
    assert!(service.sync_once(&chain).await.unwrap());
    assert_eq!((chain.scans() - scans, chain.held_syncs()), (3, 1));
}

/// The held sync after stale results is one sync, whatever its outcome: one that fails (its peer
/// dropped) ends the run of stale results too, so that the next sync scans without the wallet
/// again instead of every sync holding it until one succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_held_sync_still_ends_the_run_of_stale_results() {
    let chain = TestChain::new();
    let (_dir, service) = synced_service(&chain).await;
    let scans = chain.scans();
    chain.mine();
    let sync = held_sync(&service, &chain).await;
    for _ in 0..2 {
        reserve(&service, PAST_THE_SCAN_EDGE).await;
        chain.release();
        chain.until_held().await;
    }
    assert_eq!(chain.held_syncs(), 1, "the third sync holds the wallet");
    chain.fail_next(1);
    chain.release();
    ended(sync).await.unwrap_err();

    chain.unhold();
    assert!(service.sync_once(&chain).await.unwrap());
    assert_eq!((chain.scans() - scans, chain.held_syncs()), (3, 1));
    assert_eq!(wallet_tip(&service).await, chain.tip());
}

/// A failed scan whose result is stale too counts as stale and ends its sync with the scan's
/// error, so that the sync loop logs and counts it as a failed sync. The third poll holds the
/// wallet and advances the tip.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_scan_made_stale_every_time_still_advances_the_tip_by_the_third_poll() {
    let chain = TestChain::new();
    let (_dir, service) = synced_service(&chain).await;
    let tip = wallet_tip(&service).await;
    chain.mine();
    chain.fail_next(2);
    for poll in 1..=2 {
        let sync = held_sync(&service, &chain).await;
        reserve(&service, PAST_THE_SCAN_EDGE).await;
        chain.release();
        let failed = ended(sync).await.unwrap_err();
        assert!(
            failed.to_string().starts_with("the sync scan failed: "),
            "poll {poll}: the scan's error, got {failed:#}"
        );
        assert_eq!(wallet_tip(&service).await, tip, "poll {poll}");
    }
    let sync = held_sync(&service, &chain).await;
    assert_eq!(chain.held_syncs(), 1);
    chain.release();
    assert!(ended(sync).await.unwrap());
    assert_eq!(wallet_tip(&service).await, chain.tip());
}

/// Makes the scan that waits on the held `chain` stale by a reservation past its watch, lets it
/// end and waits until the next sync or scan waits on the chain.
async fn stale_scan(service: &Service, chain: &TestChain) {
    reserve(service, PAST_THE_SCAN_EDGE).await;
    chain.release();
    chain.until_held().await;
}

/// Two stale results in a row, not two since the last held sync: a sync that applies after one
/// stale result starts the count over, so one stale result in a later sync holds no wallet.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_result_then_an_applied_one_starts_the_count_over() {
    let chain = TestChain::new();
    let (_dir, service) = synced_service(&chain).await;
    let scans = chain.scans();
    chain.mine();
    let sync = held_sync(&service, &chain).await;
    stale_scan(&service, &chain).await;
    chain.release();
    assert!(ended(sync).await.unwrap());

    chain.mine();
    let sync = held_sync(&service, &chain).await;
    stale_scan(&service, &chain).await;
    chain.release();
    assert!(ended(sync).await.unwrap());
    assert_eq!(
        (chain.scans() - scans, chain.held_syncs()),
        (4, 0),
        "two syncs of a stale scan and an applied one each"
    );
    assert_eq!(wallet_tip(&service).await, chain.tip());
}

/// A sync that fails after one stale result, with a result that is not stale, starts the count
/// over too.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_result_then_a_failed_one_starts_the_count_over() {
    let chain = TestChain::new();
    let (_dir, service) = synced_service(&chain).await;
    let scans = chain.scans();
    chain.mine();
    let sync = held_sync(&service, &chain).await;
    stale_scan(&service, &chain).await;
    chain.fail_next(1);
    chain.release();
    ended(sync).await.unwrap_err();

    let sync = held_sync(&service, &chain).await;
    stale_scan(&service, &chain).await;
    chain.release();
    assert!(ended(sync).await.unwrap());
    assert_eq!((chain.scans() - scans, chain.held_syncs()), (4, 0));
    assert_eq!(wallet_tip(&service).await, chain.tip());
}

/// A sync whose wallet was closed during its scan after one stale result (a password change of
/// unknown outcome) starts the count over too.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_result_then_a_closed_wallet_starts_the_count_over() {
    let chain = TestChain::new();
    let (dir, service) = synced_service(&chain).await;
    let scans = chain.scans();
    chain.mine();
    let sync = held_sync(&service, &chain).await;
    stale_scan(&service, &chain).await;
    let blocker = wallet_file_connection(dir.path(), PASSWORD);
    blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let change = soon(
        "ChangePassword",
        service.change_password(PASSWORD, NEW_PASSWORD),
    )
    .await;
    drop(blocker);
    assert!(change.is_err());
    assert!(!service.is_open());
    chain.release();
    assert!(!ended(sync).await.unwrap(), "no wallet to apply to");

    service.open_or_create_wallet(PASSWORD).await.unwrap();
    let sync = held_sync(&service, &chain).await;
    stale_scan(&service, &chain).await;
    chain.release();
    assert!(ended(sync).await.unwrap());
    assert_eq!((chain.scans() - scans, chain.held_syncs()), (4, 0));
    assert_eq!(wallet_tip(&service).await, chain.tip());
}

/// The count of stale results belongs to the open wallet: a wallet opened after two stale results
/// in a row (here after a password change of unknown outcome closed it) starts with none, so its
/// next sync scans without holding it.
#[tokio::test(flavor = "multi_thread")]
async fn opening_a_wallet_starts_the_count_of_stale_results_over() {
    let chain = TestChain::new();
    let (dir, service) = synced_service(&chain).await;
    let scans = chain.scans();
    chain.mine();
    chain.fail_next(2);
    for _ in 0..2 {
        let sync = held_sync(&service, &chain).await;
        reserve(&service, PAST_THE_SCAN_EDGE).await;
        chain.release();
        ended(sync).await.unwrap_err();
    }
    let blocker = wallet_file_connection(dir.path(), PASSWORD);
    blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let change = soon(
        "ChangePassword",
        service.change_password(PASSWORD, NEW_PASSWORD),
    )
    .await;
    drop(blocker);
    assert!(change.is_err());
    assert!(!service.is_open());
    service.open_or_create_wallet(PASSWORD).await.unwrap();

    chain.unhold();
    assert!(service.sync_once(&chain).await.unwrap());
    assert_eq!((chain.scans() - scans, chain.held_syncs()), (3, 0));
    assert_eq!(wallet_tip(&service).await, chain.tip());
}

/// A scan of a wallet closed and reopened during it is stale, but says nothing about the wallet
/// open now and no counterparty can induce it, so it does not count: one stale result of the
/// reopened wallet after it holds no wallet.
#[tokio::test(flavor = "multi_thread")]
async fn a_scan_of_a_wallet_closed_during_it_does_not_count_against_the_wallet_opened_since() {
    let chain = TestChain::new();
    let (dir, service) = synced_service(&chain).await;
    let scans = chain.scans();
    chain.mine();
    let sync = held_sync(&service, &chain).await;
    let blocker = wallet_file_connection(dir.path(), PASSWORD);
    blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let change = soon(
        "ChangePassword",
        service.change_password(PASSWORD, NEW_PASSWORD),
    )
    .await;
    drop(blocker);
    assert!(change.is_err());
    service.open_or_create_wallet(PASSWORD).await.unwrap();
    chain.release();
    chain.until_held().await;

    stale_scan(&service, &chain).await;
    chain.release();
    assert!(ended(sync).await.unwrap());
    assert_eq!(
        (chain.scans() - scans, chain.held_syncs()),
        (3, 0),
        "the old wallet's scan, a stale scan and an applied one"
    );
    assert_eq!(wallet_tip(&service).await, chain.tip());
}

/// A panic in work on the held wallet, its copy or the apply of a scan, which runs on a blocking
/// thread, goes on in the caller, as one in a held sync does, and leaves the wallet free.
#[tokio::test(flavor = "multi_thread")]
async fn a_panic_while_the_wallet_is_held_goes_on_in_the_caller() {
    let chain = TestChain::new();
    let (_dir, service) = synced_service(&chain).await;
    let task = tokio::spawn({
        let service = Arc::clone(&service);
        async move {
            service
                .on_blocking_thread::<()>(|_| panic!("a broken copy"))
                .await
                .map(|held| held.is_some())
        }
    });
    let outcome = time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the sync did not end");
    assert!(
        outcome
            .as_ref()
            .is_err_and(tokio::task::JoinError::is_panic),
        "the panic must end the sync, got {outcome:?}"
    );
    soon("the wallet after the panic", service.full_balance())
        .await
        .unwrap();
}

/// A panic in a sync is a bug, not a failed sync to log and retry on a wallet it may have left
/// half applied: in the first sync and in a poll alike it ends the sync task, on which musigd
/// stops.
#[tokio::test(flavor = "multi_thread")]
async fn a_panic_in_a_sync_ends_the_sync_task() {
    for after_the_first_sync in [false, true] {
        let chain = TestChain::new();
        chain.mine();
        let (_dir, service) = chain_service(&chain);
        let service = Arc::new(service.with_poll_period(Duration::from_millis(10)));
        service.open_or_create_wallet(PASSWORD).await.unwrap();
        if !after_the_first_sync {
            chain.panic_next();
        }
        let connection = Arc::clone(&service).spawn_connection();
        if after_the_first_sync {
            soon("the first sync", async {
                while !service.is_ready() {
                    time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await;
            chain.panic_next();
        }
        let ended = time::timeout(Duration::from_secs(10), connection)
            .await
            .unwrap_or_else(|_| panic!("after the first sync {after_the_first_sync}: still runs"));
        let Err(ended) = ended else {
            panic!("after the first sync {after_the_first_sync}: ended without a panic");
        };
        assert!(
            ended.is_panic(),
            "after the first sync {after_the_first_sync}: {ended}"
        );
    }
}

/// A source that returns the updates of fewer wallets than it scanned is faulty: its result
/// applies nothing, and the sync fails.
#[tokio::test(flavor = "multi_thread")]
async fn a_scan_result_short_of_a_wallet_applies_nothing() {
    let chain = TestChain::new();
    let (_dir, service) = synced_service(&chain).await;
    let tip = wallet_tip(&service).await;
    chain.mine();
    chain.0.short.store(true, Ordering::SeqCst);

    let failed = service.sync_once(&chain).await.unwrap_err();
    assert!(
        matches!(
            failed.downcast_ref::<WalletErrorKind>(),
            Some(WalletErrorKind::ChainDataSource(
                ChainDataSourceError::WalletCount { .. }
            ))
        ),
        "{failed:#}"
    );
    assert_eq!(wallet_tip(&service).await, tip);
}

/// A payment built during a scan from a coin the scan finds spent on chain (a catch-up after a
/// peer outage) drops out once the scan applies: its coin stays spent by the confirmed tx, and
/// the payment is no longer among the wallet's transactions, so nothing is stuck on it.
#[tokio::test(flavor = "multi_thread")]
async fn a_payment_from_a_coin_the_scan_finds_spent_drops_out() {
    let chain = TestChain::new();
    let (_dir, service) = synced_service(&chain).await;
    let address = soon("GetUnusedAddress", service.unused_address())
        .await
        .unwrap();
    let coin = chain.pay(address.address.script_pubkey(), AMOUNT);
    assert!(service.sync_once(&chain).await.unwrap());
    chain.confirm(&spending(
        coin,
        &[(foreign(), AMOUNT - Amount::from_sat(500))],
    ));
    let sync = held_sync(&service, &chain).await;

    let sent = soon(
        "SendToAddress",
        service.send_to_address(
            PASSWORD,
            super::REGTEST_ADDRESS.parse().unwrap(),
            Amount::from_sat(10_000),
            None,
        ),
    )
    .await
    .unwrap();
    chain.release();

    assert!(ended(sync).await.unwrap());
    let txs = service.transactions().await.unwrap();
    assert!(txs.iter().all(|tx| tx.tx_id != sent), "{txs:?}");
    assert_eq!(service.full_balance().await.unwrap().total(), Amount::ZERO);
    assert_eq!(service.utxos().await.unwrap(), []);
}

/// A payment sent during a scan that does not see it keeps its coin spent once the scan
/// applies: the apply merges into the wallet's graph, which recorded the payment before its
/// broadcast, so the coin is not offered again.
#[tokio::test(flavor = "multi_thread")]
async fn a_payment_sent_during_a_held_scan_keeps_its_coin_spent_after_the_apply() {
    let chain = TestChain::new();
    let (_dir, service) = synced_service(&chain).await;
    let address = soon("GetUnusedAddress", service.unused_address())
        .await
        .unwrap();
    let coin = chain.pay(address.address.script_pubkey(), AMOUNT);
    assert!(service.sync_once(&chain).await.unwrap());
    chain.mine();
    let sync = held_sync(&service, &chain).await;

    let sent = soon(
        "SendToAddress",
        service.send_to_address(
            PASSWORD,
            super::REGTEST_ADDRESS.parse().unwrap(),
            Amount::from_sat(10_000),
            None,
        ),
    )
    .await
    .unwrap();
    chain.release();

    assert!(ended(sync).await.unwrap());
    assert_eq!(wallet_tip(&service).await, chain.tip());
    let txs = service.transactions().await.unwrap();
    assert!(txs.iter().any(|tx| tx.tx_id == sent), "{txs:?}");
    let utxos = service.utxos().await.unwrap();
    assert!(
        utxos
            .iter()
            .all(|utxo| (utxo.tx_id, utxo.vout) != (coin.txid, coin.vout)),
        "{utxos:?}"
    );
    assert!(service.full_balance().await.unwrap().total() < AMOUNT - Amount::from_sat(10_000));
}

/// The sync loop runs one sync at a time, the first syncs and the polls after them alike: while
/// a scan waits on the chain for many poll periods, no other sync or scan starts, also not
/// across a failed first sync, its retry and the move to the polls.
#[tokio::test(flavor = "multi_thread")]
async fn the_sync_loop_never_runs_two_scans_at_once() {
    let chain = TestChain::new();
    chain.mine();
    let (_dir, service) = chain_service(&chain);
    let service = Arc::new(service.with_poll_period(Duration::from_millis(10)));
    chain.hold();
    chain.fail_next(1);
    let connection = Arc::clone(&service).spawn_connection();
    service.open_or_create_wallet(PASSWORD).await.unwrap();
    for (arrived, what) in [
        (1, "the failed first sync"),
        (2, "its retry"),
        (3, "a poll"),
    ] {
        chain.until_held().await;
        // A hundred poll periods, in which a loop that did not wait for its sync would start
        // another, which copies the wallet (about 0.3 s in a debug build) and reaches the chain.
        // Such a second sync is seen only if its copy ends within the window, so on a host where
        // a copy takes longer than a second this check misses it, but never fails falsely.
        time::sleep(Duration::from_secs(1)).await;
        assert_eq!(chain.0.arrived.load(Ordering::SeqCst), arrived, "{what}");
        chain.mine();
        chain.release();
    }
    connection.abort();
    assert!(service.is_ready());
    assert_eq!(chain.most_running(), 1);
}

/// A sync dropped while its scan runs, as at shutdown, applies nothing, and leaves the wallet
/// free for the next sync.
#[tokio::test(flavor = "multi_thread")]
async fn a_scan_dropped_while_it_runs_applies_nothing() {
    let chain = TestChain::new();
    let (_dir, service) = synced_service(&chain).await;
    let tip = wallet_tip(&service).await;
    chain.mine();
    let sync = held_sync(&service, &chain).await;

    sync.abort();
    assert!(sync.await.unwrap_err().is_cancelled());
    assert_eq!(wallet_tip(&service).await, tip);
    chain.unhold();
    assert!(service.sync_once(&chain).await.unwrap());
    assert_eq!(wallet_tip(&service).await, chain.tip());
}

/// A restore whose first sync failed hands out no address: until its recovery scan is applied
/// it has revealed nothing, and index 0 may be one the original wallet used. `GetUnusedAddress`
/// refuses, not applied and retryable, and hands out index 0 once a sync recovered the wallet
/// and found it unused.
#[tokio::test(flavor = "multi_thread")]
async fn a_restore_whose_first_sync_failed_hands_out_no_address_until_a_sync_recovers_it() {
    let (_original_dir, original) = open_service().await;
    let words = original.seed_words(PASSWORD).await.unwrap();
    let first = original.unused_address().await.unwrap();
    let chain = TestChain::new();
    chain.mine();
    let (_dir, service) = chain_service(&chain);
    service.restore_wallet(&words, PASSWORD).await.unwrap();

    chain.fail_next(1);
    service.sync_once(&chain).await.unwrap_err();
    let refused = service.unused_address().await.unwrap_err();
    assert_eq!(
        reason_and_outcome(&refused),
        (Reason::DaemonNotReady, Outcome::NotAppliedRetryable),
        "{refused:#}"
    );

    service.sync_once(&chain).await.unwrap();
    assert_eq!(service.unused_address().await.unwrap(), first);
}

/// A restore of a wallet whose first address was paid, with its first scan held on the chain.
async fn held_restore(chain: &TestChain) -> (TempDir, Service, JoinHandle<anyhow::Result<bool>>) {
    let (_original_dir, original) = open_service().await;
    let words = original.seed_words(PASSWORD).await.unwrap();
    let first = original.unused_address().await.unwrap();
    chain.pay(first.address.script_pubkey(), AMOUNT);
    let (dir, service) = chain_service(chain);
    service.restore_wallet(&words, PASSWORD).await.unwrap();
    let service = Arc::new(service);
    let sync = held_sync(&service, chain).await;
    (dir, service, sync)
}

/// What the open wallet of `service` revealed and reserved, and the height of its chain.
async fn reveals(service: &Service) -> (Option<u32>, Option<u32>, Vec<u32>, u32) {
    let guard = soon("the wallet", service.wallet.lock()).await;
    let wallet = guard.as_ref().unwrap();
    (
        wallet.derivation_index(KeychainKind::External),
        wallet.derivation_index(KeychainKind::Internal),
        wallet
            .reserved_addresses()
            .iter()
            .map(|a| a.index)
            .collect(),
        wallet.latest_checkpoint().height(),
    )
}

fn assert_not_ready(what: &str, refused: &anyhow::Error) {
    assert_eq!(
        reason_and_outcome(refused),
        (Reason::DaemonNotReady, Outcome::NotAppliedRetryable),
        "{what}: {refused:#}"
    );
}

/// While a restore's first scan runs without the wallet, a call that hands out an address or
/// spends refuses as not ready, and so does the trade key of a setup; once the scan is applied,
/// they work, past the index the original used.
#[tokio::test(flavor = "multi_thread")]
async fn a_restore_refuses_addresses_and_payments_until_its_held_scan_is_applied() {
    let chain = TestChain::new();
    let (_dir, service, sync) = held_restore(&chain).await;
    let pay = || {
        service.send_to_address(
            PASSWORD,
            super::REGTEST_ADDRESS.parse().unwrap(),
            Amount::from_sat(10_000),
            None,
        )
    };

    let refused = soon("GetUnusedAddress", service.unused_address()).await;
    assert_not_ready("GetUnusedAddress", &refused.unwrap_err());
    assert_not_ready(
        "SendToAddress",
        &soon("SendToAddress", pay()).await.unwrap_err(),
    );
    let key = soon("a trade step", service.lock())
        .await
        .unwrap()
        .new_internal_key();
    assert!(matches!(key, Err(WalletErrorKind::Recovering)), "{key:?}");

    chain.release();
    assert!(ended(sync).await.unwrap());
    assert_ne!(service.unused_address().await.unwrap().address, {
        let guard = service.wallet.lock().await;
        guard
            .as_ref()
            .unwrap()
            .peek_address(KeychainKind::External, 0)
            .address
    });
    pay().await.unwrap();
}

/// What a gRPC method does with the wallet's addresses and coins while a restore recovers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WhileRecovering {
    /// Hands out an address or selects coins: refused as not ready.
    Refused,
    /// Reveals or selects only inside a trade setup, which `InitTrade` starts and refuses.
    InSetup,
    /// A defensive step, which is never refused (a CPFP child).
    Defensive,
    /// Neither reveals an address nor selects coins.
    Neither,
}

/// Every gRPC method of the daemon by proto file. A method added without a row here fails the
/// walk below.
const METHODS: &[(&str, &str, WhileRecovering)] = {
    use WhileRecovering::{Defensive, InSetup, Neither, Refused};
    &[
        ("bmp_wallet.proto", "OpenOrCreateWallet", Neither),
        ("bmp_wallet.proto", "IsWalletReady", Neither),
        ("bmp_wallet.proto", "GetUnusedAddress", Refused),
        ("bmp_wallet.proto", "GetWalletAddresses", Neither),
        ("bmp_wallet.proto", "ListTransactions", Neither),
        ("bmp_wallet.proto", "ListUtxos", Neither),
        ("bmp_wallet.proto", "SendToAddress", Refused),
        ("bmp_wallet.proto", "RebroadcastTransaction", Neither),
        ("bmp_wallet.proto", "AbandonTransaction", Neither),
        ("bmp_wallet.proto", "GetBalance", Neither),
        ("bmp_wallet.proto", "GetSeedWords", Neither),
        ("bmp_wallet.proto", "ChangePassword", Neither),
        ("bmp_wallet.proto", "RestoreWallet", Neither),
        ("bmp_wallet.proto", "SubscribeWalletEvents", Neither),
        ("rpc.proto", "InitTrade", Refused),
        ("rpc.proto", "GetNonceShares", InSetup),
        ("rpc.proto", "GetPartialSignatures", Neither),
        ("rpc.proto", "SignDepositTx", Neither),
        ("rpc.proto", "PublishDepositTx", Neither),
        ("rpc.proto", "SubscribeTxConfirmationStatus", Neither),
        ("rpc.proto", "SignSwapTx", Neither),
        ("rpc.proto", "CloseTrade", Neither),
        ("rpc.proto", "PreviewCustomPayoutTx", Neither),
        ("rpc.proto", "SignCustomPayoutTx", Neither),
        ("rpc.proto", "CustomCloseTrade", Neither),
        ("rpc.proto", "PublishWarningTx", Defensive),
        ("rpc.proto", "BumpFee", Defensive),
        ("rpc.proto", "SubscribeTradeChainStatus", Neither),
        ("rpc.proto", "GetTradeStatus", Neither),
        ("rpc.proto", "SetFeeRateEstimate", Neither),
        ("rpc.proto", "AbortTradeSetup", Neither),
        // The bitcoind-backed wallet, which has no restore.
        ("wallet.proto", "WalletBalance", Neither),
        ("wallet.proto", "NewAddress", Neither),
        ("wallet.proto", "ListUnspent", Neither),
        ("wallet.proto", "RegisterConfidenceNtfn", Neither),
        ("daemon.proto", "GetInfo", Neither),
        // Not served.
        ("bmp_protocol.proto", "Initialize", Neither),
        ("bmp_protocol.proto", "ExecuteRound1", Neither),
        ("bmp_protocol.proto", "ExecuteRound2", Neither),
        ("bmp_protocol.proto", "ExecuteRound3", Neither),
        ("bmp_protocol.proto", "ExecuteRound4", Neither),
        ("bmp_protocol.proto", "ExecuteRound5", Neither),
    ]
};

const PROTOS: [(&str, &str); 5] = [
    (
        "bmp_wallet.proto",
        include_str!("../../main/proto/bmp_wallet.proto"),
    ),
    ("rpc.proto", include_str!("../../main/proto/rpc.proto")),
    (
        "wallet.proto",
        include_str!("../../main/proto/wallet.proto"),
    ),
    (
        "daemon.proto",
        include_str!("../../main/proto/daemon.proto"),
    ),
    (
        "bmp_protocol.proto",
        include_str!("../../main/proto/bmp_protocol.proto"),
    ),
];

/// The `rpc` methods of each proto file.
fn proto_methods() -> BTreeSet<(&'static str, &'static str)> {
    PROTOS
        .iter()
        .flat_map(|&(file, text)| {
            text.lines().filter_map(move |line| {
                let rest = line.trim_start().strip_prefix("rpc ")?;
                let name = rest.split(|c: char| !c.is_alphanumeric()).next()?;
                Some((file, name))
            })
        })
        .collect()
}

/// The gRPC methods that only read the wallet answer, while a scan runs.
async fn reads_answer(wallet: &BmpWalletImpl) {
    soon(
        "GetWalletAddresses",
        wallet.get_wallet_addresses(Request::new(GetWalletAddressesRequest {})),
    )
    .await
    .unwrap();
    soon(
        "ListTransactions",
        wallet.list_transactions(Request::new(ListTransactionsRequest {})),
    )
    .await
    .unwrap();
    soon(
        "ListUtxos",
        wallet.list_utxos(Request::new(ListUtxosRequest {})),
    )
    .await
    .unwrap();
    soon(
        "GetBalance",
        wallet.get_balance(Request::new(GetBalanceRequest {})),
    )
    .await
    .unwrap();
}

/// During a held restore scan, every gRPC method that hands out an address or selects coins
/// refuses as not ready, called through its handler, with the text of `Recovering`; the methods
/// that only read the wallet answer; the wallet steps of a trade setup that reveal or select
/// refuse with `Recovering` inside the wallet; and nothing is revealed or reserved. A retry of the
/// refused `InitTrade`, with the same trade id, then works once the scan is applied, as its
/// refusal is retryable and must leave nothing behind. The table of methods must name every
/// method of the proto files, so that a method added later is classified here.
#[tokio::test(flavor = "multi_thread")]
async fn during_a_held_restore_scan_every_method_that_reveals_or_selects_refuses() {
    let listed: BTreeSet<_> = METHODS
        .iter()
        .map(|&(file, name, _)| (file, name))
        .collect();
    assert_eq!(listed, proto_methods(), "every gRPC method, classified");
    let chain = TestChain::new();
    let (_dir, service, sync) = held_restore(&chain).await;
    let wallet = BmpWalletImpl {
        wallet_service: Arc::clone(&service) as _,
    };
    let musig = MusigImpl::with_trade_wallet(Arc::clone(&service) as _);
    let init_trade = |trade_id: &str| {
        musig.init_trade(Request::new(PubKeySharesRequest {
            trade_id: trade_id.to_owned(),
            my_role: Role::BuyerAsTaker.into(),
            fee_rate_negotiation: None,
        }))
    };
    // A restore is never ready before its first applied sync, so `InitTrade` would refuse at its
    // own readiness check. Set ready here, so that it reaches the wallet's gate.
    service.ready.store(true, Ordering::Release);
    let before = reveals(&service).await;

    for &(file, name, gate) in METHODS {
        if gate != WhileRecovering::Refused {
            continue;
        }
        let refused = match name {
            "GetUnusedAddress" => soon(
                name,
                wallet.get_unused_address(Request::new(GetUnusedAddressRequest {})),
            )
            .await
            .map(drop),
            "SendToAddress" => soon(
                name,
                wallet.send_to_address(Request::new(SendToAddressRequest {
                    ..payment_request()
                })),
            )
            .await
            .map(drop),
            "InitTrade" => soon(name, init_trade("t")).await.map(drop),
            other => {
                panic!("{file} {other} refuses while a restore recovers, but is not called here")
            }
        }
        .expect_err(name);
        let detail = error::detail(&refused).expect("a detail");
        assert_eq!(
            detail.reason(),
            Reason::DaemonNotReady,
            "{name}: {refused:?}"
        );
        assert!(
            refused
                .message()
                .contains(&WalletErrorKind::Recovering.to_string()),
            "{name}, refused by the wallet's gate: {refused:?}"
        );
    }
    reads_answer(&wallet).await;

    let mut guard = soon("a trade step", service.lock()).await.unwrap();
    let somewhere = Address::p2tr(
        &bdk_wallet::bitcoin::key::Secp256k1::new(),
        XOnlyPublicKey::from_slice(&[2; 32]).unwrap(),
        None,
        KnownHrp::Regtest,
    );
    let steps: [(&str, Result<(), WalletErrorKind>); 3] = [
        ("trade address", guard.new_address().map(drop)),
        ("trade key", guard.new_internal_key().map(drop)),
        (
            "trade funding",
            guard
                .create_psbt(
                    vec![(somewhere.script_pubkey(), Amount::from_sat(10_000))],
                    FeeRate::from_sat_per_vb_u32(2),
                )
                .map(drop),
        ),
    ];
    for (step, refused) in steps {
        assert!(
            matches!(refused, Err(WalletErrorKind::Recovering)),
            "{step}: {refused:?}"
        );
    }
    drop(guard);
    assert_eq!(
        reveals(&service).await,
        before,
        "nothing revealed or reserved"
    );
    chain.release();
    assert!(ended(sync).await.unwrap());
    init_trade("t")
        .await
        .expect("the refused InitTrade, retried once the scan is applied");
}

fn cpfp_request(parent: &Transaction) -> CpfpRequest<'_> {
    CpfpRequest {
        parent,
        own_vout: 1,
        parent_fee: Amount::from_sat(250),
        target: FeeRate::from_sat_per_kwu(2_500),
        funding: CpfpFunding::WalletCoins,
        max_package_fee: Amount::MAX_MONEY,
        replaces: None,
    }
}

/// During a held recovery scan the trade wallet is not gated: the chain driver's import of a
/// Swap Tx payout key and a CPFP child take the wallet and are not refused (a Swap Tx child
/// funded by its own output is built, with internal index 0 as its change; an anchor child
/// fails at coin selection and reveals nothing), while a setup's key and `GetUnusedAddress` are
/// refused.
#[tokio::test(flavor = "multi_thread")]
async fn during_a_held_restore_scan_defensive_trade_steps_take_the_wallet() {
    let chain = TestChain::new();
    let (_dir, service, sync) = held_restore(&chain).await;
    let refused = soon("GetUnusedAddress", service.unused_address()).await;
    assert_not_ready("GetUnusedAddress", &refused.unwrap_err());
    // Scripts of the restore's lookahead, which a trade's outputs pay, and its first change.
    let (anchor_script, payout_script, change) = {
        let guard = soon("the wallet", service.wallet.lock()).await;
        let wallet = guard.as_ref().unwrap();
        (
            wallet
                .peek_address(KeychainKind::External, 3)
                .script_pubkey(),
            wallet
                .peek_address(KeychainKind::External, 2)
                .script_pubkey(),
            wallet
                .peek_address(KeychainKind::Internal, 0)
                .script_pubkey(),
        )
    };
    let parent_paying = |script: ScriptBuf, value: u64| {
        spending(
            OutPoint::new(Txid::from_byte_array([7; 32]), 0),
            &[
                (foreign(), Amount::from_sat(50_000)),
                (script, Amount::from_sat(value)),
            ],
        )
    };

    let mut guard = soon("the chain driver's wallet phase", service.lock())
        .await
        .unwrap();
    let key = guard.new_internal_key();
    assert!(matches!(key, Err(WalletErrorKind::Recovering)), "{key:?}");
    guard
        .import_private_key(Scalar::from_slice(&[7; 32]).unwrap(), None)
        .unwrap();
    let anchor = parent_paying(anchor_script, 330);
    let unfunded = guard.build_cpfp_child(&cpfp_request(&anchor));
    assert!(
        matches!(
            unfunded,
            Err(WalletErrorKind::Cpfp(CpfpError::Unfunded { .. }))
        ),
        "{unfunded:?}"
    );
    let swap = parent_paying(payout_script, 100_000);
    let child = guard.build_cpfp_child(&cpfp_request(&swap)).unwrap();
    let outputs: Vec<_> = child.output.iter().map(|o| &o.script_pubkey).collect();
    assert_eq!(outputs, [&change]);
    drop(guard);

    chain.release();
    assert!(ended(sync).await.unwrap());
}
