//! End-to-end test of the `Musig` trade-protocol gRPC service with real wallets on regtest.
//!
//! Each trader runs its own in-process daemon: the `Musig` service backed by the same
//! [`BMPWalletServiceImpl`] that serves the bisq2-facing `wallet.Wallet` service, syncing through
//! electrs or (as musigd does) compact block filters, and broadcasting through bitcoind. The test
//! drives both roles through the generated gRPC clients only, from `InitTrade` to the cooperative
//! `CloseTrade` key exchange, and then spends each trader's payout output with the wallet's own
//! `SendToAddress`.

use std::collections::BTreeSet;
use std::future::Future;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, bail, ensure};
use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
use bdk_wallet::bitcoin::address::NetworkUnchecked;
use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::hex::DisplayHex as _;
use bdk_wallet::bitcoin::{
    Address, Amount, FeeRate, Network, OutPoint, Psbt, Script, Transaction, Txid, Weight, Witness,
    consensus,
};
use bdk_wallet::rusqlite::Connection;
use chain::CBFScanner;
use protocol::receiver::Receiver;
use rpc::auth::{AuthToken, BearerAuth, COOKIE_FILE, Cookie, InstanceId};
use rpc::bmp_wallet_service::{BMPWalletServiceImpl, BitcoinCoreChainApi, BmpWalletImpl};
use rpc::chain_backend::CoreRpcChain;
use rpc::chain_engine::{ChainEngine, MemoryOutbox};
use rpc::daemon::{self, DaemonImpl, DaemonWallet, Services};
use rpc::error::{Outcome, Reason};
use rpc::pb::bmp_wallet::wallet_client::WalletClient;
use rpc::pb::bmp_wallet::{
    GetBalanceRequest, GetBalanceResponse, GetUnusedAddressRequest, ListTransactionsRequest,
    ListUtxosRequest, OpenOrCreateWalletRequest, PubAddressInfo, SendToAddressRequest, Utxo,
};
use rpc::pb::musigd::daemon_client::DaemonClient;
use rpc::pb::musigd::{GetInfoRequest, Readiness};
use rpc::pb::musigrpc::musig_client::MusigClient;
use rpc::pb::musigrpc::{
    CloseTradeRequest, CustomCloseTradeRequest, CustomPayoutPsbt, CustomPayoutPsbtRequest,
    DepositPsbt, DepositTxSignatureRequest, FeeRateNegotiation, GetTradeStatusRequest,
    NonceSharesMessage, NonceSharesRequest, PartialSignaturesMessage, PartialSignaturesRequest,
    PubKeySharesRequest, PubKeySharesResponse, PublishDepositTxRequest, ReceiverAddressAndAmount,
    Role, SetFeeRateEstimateRequest, SubscribeTradeChainStatusRequest,
    SubscribeTxConfirmationStatusRequest, SwapTxSignatureRequest, TradeChainStatus,
    TradeOutputSpend, TradeStatus, TxConfirmationStatus,
};
use rpc::server::MusigImpl;
use rpc::trade_store::{RowStatus, STORE_FILE, TradeRow, TradeStore};
use rpc::trade_wallet::TradeWallet as _;
use testenv::{TestEnv, procs};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tonic::codegen::InterceptedService;
use tonic::transport::Channel;
use tonic::{Code, Streaming};
use wallet::bmp_wallet::{BMPWallet, WalletApi as _};
use wallet::chain_data_source::{ChainDataSource, ScanSource};
use wallet::password::Password;
use wallet::persisted::DBStorage;
use wallet::protocol_wallet_api::ProtocolWalletApi as _;

const PASSWORD: &str = "Trade-Passw0rd";
const TRADE_ID: &str = "e2e-trade-1";
/// A trade whose setup a kill aborts.
const SETUP_ID: &str = "e2e-setup-killed";

const FUNDING: Amount = Amount::from_sat(10_000_000);
const TRADE_AMOUNT: Amount = Amount::from_sat(1_000_000);
const BUYERS_SECURITY_DEPOSIT: Amount = Amount::from_sat(150_000);
const SELLERS_SECURITY_DEPOSIT: Amount = Amount::from_sat(160_000);
const TRADE_FEE: Amount = Amount::from_sat(5_000);
/// The receivers each trader's Redirect reserve is sized for (ADR-0003 D4 (e)).
const REDIRECT_RECEIVER_BOUND: u32 = 5;
/// Unlike the prepared rate, so that a deposit at the prepared rate, or the reverse, shows.
const DEPOSIT_TX_FEE_RATE: FeeRate = FeeRate::from_sat_per_kwu(1_200);
const PREPARED_TX_FEE_RATE: FeeRate = FeeRate::from_sat_per_kwu(1_000);
const CLAIM_FEE_RATE: FeeRate = FeeRate::from_sat_per_kwu(500);
/// Kept back from each payout when spending it, so the claim needs no other input.
const CLAIM_RESERVE: Amount = Amount::from_sat(2_000);

const WALLET_POLL_PERIOD: Duration = Duration::from_millis(200);

/// The port of the Bitcoin Core RPC URL of a daemon that is to reach no node: a privileged port,
/// which no test's node binds, so that nothing answers there.
const CLOSED_PORT: u16 = 1;

/// How many of the last lines of each musigd log a failed run prints.
const LOG_TAIL_LINES: usize = 60;

/// How long to wait for a chain event: 60 s, or `MUSIG_E2E_WAIT_SECS` on a slow machine.
///
/// # Panics
/// If `MUSIG_E2E_WAIT_SECS` is set but not a whole number of seconds, so that a typo is not
/// silently replaced by the default.
fn wait_timeout() -> Duration {
    static TIMEOUT: OnceLock<Duration> = OnceLock::new();
    *TIMEOUT.get_or_init(|| match std::env::var("MUSIG_E2E_WAIT_SECS") {
        Ok(secs) => Duration::from_secs(secs.trim().parse().unwrap_or_else(|_| {
            panic!("MUSIG_E2E_WAIT_SECS must be a whole number of seconds, got {secs:?}")
        })),
        Err(_) => Duration::from_secs(60),
    })
}

/// How many [`wait_timeout`]s a whole test may take before [`watchdog`] stops the binary.
const TEST_BOUND_WAITS: u32 = 10;

/// Bounds the running test, its drops included, by [`TEST_BOUND_WAITS`] times [`wait_timeout`]
/// ([`procs::Watchdog::for_test`]), counted from its turn: the tests of this binary run one at a
/// time, as each holds a `TestEnv` for its life, so the time a test queues behind the others is
/// not its own. Hold the returned guard first in the test, so it is dropped last.
#[must_use]
fn watchdog() -> procs::Watchdog {
    procs::Watchdog::for_test(wait_timeout() * TEST_BOUND_WAITS)
}

/// The pids of this process's children (the nodes, electrs and musigd of every running test).
#[cfg(target_os = "linux")]
fn child_pids() -> Vec<u32> {
    procs::child_pids(std::process::id())
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_panicking_test_leaves_no_musigd_or_node() -> anyhow::Result<()> {
    let _watchdog = watchdog();
    if std::env::var_os(procs::PROBE_ENV).is_some() {
        let env = TestEnv::node_only()?;
        let mut t = Traders::new(EngineOn::CoreRpc)?;
        t.start(&env, Side::Seller).await?;
        procs::report_probe_pids(&child_pids());
        panic!("the probe panics with its daemon and node running");
    }
    let pids = procs::probe_pids(&procs::this_test()?, Duration::from_secs(10))?;
    assert_eq!(pids.len(), 2, "musigd and bitcoind: {pids:?}");
    Ok(())
}

#[test]
fn every_e2e_test_runs_under_the_watchdog() {
    // Split on a needle that this test's own source does not hold.
    let needle = concat!("#[tokio", "::test");
    let unbounded: Vec<&str> = include_str!("test_trade_e2e.rs")
        .split(needle)
        .skip(1)
        .filter_map(|test| {
            let (_, rest) = test.split_once("async fn ")?;
            let name = rest.split('(').next()?;
            let body = rest.split("\n}\n").next()?;
            (!body.contains("let _watchdog = watchdog();")).then_some(name)
        })
        .collect();
    assert!(
        unbounded.is_empty(),
        "tests with no watchdog, which a hang holds until the gate's timeout: {unbounded:?}"
    );
}

/// `procs` reads `/proc`, so elsewhere (macOS) it finds no child and the watchdog kills none.
#[cfg(target_os = "linux")]
#[test]
fn the_watchdog_finds_this_binarys_children_by_their_parent_pid() -> anyhow::Result<()> {
    // Only the discovery: killing every child here would stop the nodes of the tests running
    // beside this one.
    assert_eq!(procs::parent_pid("42 (a (b) c) S 7 42 42 0"), Some(7));
    assert_eq!(procs::parent_pid("42 (musigd) R"), None);
    let mut child = std::process::Command::new("sleep").arg("30").spawn()?;
    let found = child_pids().contains(&child.id());
    child.kill()?;
    child.wait()?;
    assert!(found, "a spawned child is found");
    assert!(
        procs::thread_waits().contains("waits in"),
        "{}",
        procs::thread_waits()
    );
    Ok(())
}

/// A chain engine on the regtest node's RPC (ADR-0005 D3 (d)), scanning from the current tip.
fn chain_engine(env: &TestEnv) -> anyhow::Result<Arc<ChainEngine>> {
    let core = Arc::new(CoreRpcChain::new(Arc::new(env.bitcoin_core_rpc_client()?)));
    let base_height = u32::try_from(env.block_count()?)?;
    Ok(Arc::new(ChainEngine::new(
        Arc::clone(&core) as _,
        core,
        Arc::new(MemoryOutbox::default()),
        base_height,
    )))
}

/// Waits for a chain status that passes `check`.
async fn next_chain_status_with(
    stream: &mut Streaming<TradeChainStatus>,
    what: &str,
    check: impl Fn(&TradeChainStatus) -> bool,
) -> anyhow::Result<TradeChainStatus> {
    let next = async {
        while let Some(status) = stream.message().await? {
            if check(&status) {
                return Ok(status);
            }
        }
        bail!("the chain status stream ended before {what}")
    };
    tokio::time::timeout(wait_timeout(), next)
        .await
        .with_context(|| format!("timed out waiting for {what}"))?
}

/// How the trade ends, and whether the daemons run the chain engine for it.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Ending {
    /// Messages E, F and G; no chain engine.
    Cooperative,
    /// The seller force-closes and its daemon broadcasts the Swap Tx; the buyer's chain engine
    /// sees it, extracts the seller's key share and closes the buyer's trade.
    SwapOnChain,
    /// Both traders sign a Custom Payout Tx instead, which the seller's daemon broadcasts when it
    /// closes; the buyer's chain engine classifies it.
    CustomPayout,
}

/// What a musigd process runs its chain engine on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EngineOn {
    /// `--chain-watch`: the node's RPC, which also takes the daemon's txs.
    CoreRpc,
    /// The default, compact block filters from the node's P2P port. The RPC URL names a closed
    /// port, so that the daemon sees the chain and sends its txs through its peers only.
    CompactFilters,
    /// The default with the node's RPC reachable, as bisq2 runs regtest: the wallet's sends go
    /// to the node first, and the engine resubmits them to a peer (the node) that has them.
    CompactFiltersBesideCore,
}

/// Where the daemons' wallets sync from.
#[derive(Clone, Copy)]
enum ChainSource {
    Electrum,
    /// Compact block filters from bitcoind's P2P port, as in production. Never sees the mempool.
    Cbf,
}

type AuthChannel = InterceptedService<Channel, BearerAuth>;

/// Serves `services` as musigd does, behind the token check, and connects with the token.
async fn serve_authenticated(
    services: Services,
) -> anyhow::Result<(AuthChannel, JoinHandle<Result<(), tonic::transport::Error>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let token = AuthToken::generate();
    let auth = BearerAuth::new(&token);
    let server = tokio::spawn(daemon::serve(
        listener,
        token,
        services,
        std::future::pending(),
    ));
    let channel = Channel::from_shared(format!("http://{addr}"))?
        .connect()
        .await?;
    Ok((InterceptedService::new(channel, auth), server))
}

/// An `InitTrade` request of a trade without fee rate negotiation.
fn init_request(trade_id: &str, role: Role) -> PubKeySharesRequest {
    PubKeySharesRequest {
        trade_id: trade_id.to_owned(),
        my_role: role.into(),
        fee_rate_negotiation: None,
    }
}

/// Pushes the estimate a negotiated trade starts from: 1,000 sat/kwu, observed now. The taker's
/// ranges are [960, 1,800] around the deposit estimate ceil(1.2 x 1,000) = 1,200 and [800, 1,500],
/// in which the maker, on the same estimate, accepts `DEPOSIT_TX_FEE_RATE` and
/// `PREPARED_TX_FEE_RATE` (ADR-0003 D1, D2).
async fn push_estimate(daemon: &mut Daemon) -> anyhow::Result<()> {
    let observed_at_unix_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    daemon
        .musig
        .set_fee_rate_estimate(SetFeeRateEstimateRequest {
            sat_per_kwu: 1_000,
            observed_at_unix_secs,
        })
        .await?;
    Ok(())
}

/// The buyer's negotiating `InitTrade` as the taker, with no user maximum.
fn taker_init(trade_id: &str) -> PubKeySharesRequest {
    PubKeySharesRequest {
        fee_rate_negotiation: Some(FeeRateNegotiation::default()),
        ..init_request(trade_id, Role::BuyerAsTaker)
    }
}

/// The seller's negotiating `InitTrade` as the maker, with the ranges of the taker's answer.
fn maker_init(trade_id: &str, taker_keys: &PubKeySharesResponse) -> PubKeySharesRequest {
    PubKeySharesRequest {
        fee_rate_negotiation: Some(FeeRateNegotiation {
            peers_deposit_tx_fee_rate_range: taker_keys.deposit_tx_fee_rate_range,
            peers_prepared_tx_fee_rate_range: taker_keys.prepared_tx_fee_rate_range,
            max_fee_rate: None,
        }),
        ..init_request(trade_id, Role::SellerAsMaker)
    }
}

/// The maker accepted the rates that both `GetNonceShares` of the e2e trades carry.
fn assert_agreed_rates(maker_keys: &PubKeySharesResponse) {
    assert_eq!(
        (
            maker_keys.deposit_tx_fee_rate,
            maker_keys.prepared_tx_fee_rate
        ),
        (
            Some(DEPOSIT_TX_FEE_RATE.to_sat_per_kwu()),
            Some(PREPARED_TX_FEE_RATE.to_sat_per_kwu())
        ),
    );
}

/// Asserts the reason of `err`, and that its code and outcome are the ones of the reason's class.
#[track_caller]
fn assert_reason(err: &tonic::Status, reason: Reason) {
    let detail = rpc::error::detail(err).unwrap_or_else(|| panic!("no detail in {err}"));
    assert_eq!(detail.reason(), reason, "got: {err}");
    let (code, outcome) = rpc::error::class(reason);
    assert_eq!(err.code(), code, "got: {err}");
    assert_eq!(detail.outcome(), outcome, "got: {err}");
}

/// One trader's daemon: the `Musig` and `wallet.Wallet` services sharing one `BMPWallet`.
struct Daemon {
    musig: MusigClient<AuthChannel>,
    wallet: WalletClient<AuthChannel>,
    info: DaemonClient<AuthChannel>,
    runner: Runner,
    /// The log of a musigd process, none for the services in this test's runtime.
    log: Option<std::path::PathBuf>,
    /// How far [`Self::ended_syncs`] has read the log.
    log_read: std::sync::Mutex<LogRead>,
}

/// The part of a musigd log read so far, which ends at a line's end, and the syncs it ended.
#[derive(Default)]
struct LogRead {
    offset: u64,
    ended_syncs: usize,
}

/// What serves a daemon's services.
enum Runner {
    /// Tasks of this test's runtime.
    Tasks {
        server: JoinHandle<Result<(), tonic::transport::Error>>,
        sync: JoinHandle<rpc::wallet::Result<futures_util::never::Never>>,
    },
    /// A musigd process, killed when dropped.
    Musigd(#[expect(dead_code, reason = "held to be killed on drop")] Musigd),
}

/// A musigd process. Dropping it kills the process (SIGKILL), so that none outlives the test.
struct Musigd(std::process::Child);

impl Drop for Musigd {
    fn drop(&mut self) {
        // Both fail only for a process that is gone already.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Daemon {
    async fn start<S>(wallet_service: Arc<BMPWalletServiceImpl<S>>) -> anyhow::Result<Self>
    where
        S: ChainDataSource + ScanSource + Send + Sync + 'static,
    {
        Self::start_with(wallet_service, None).await
    }

    /// As [`Self::start`], with the daemon's chain engine if `engine` is given.
    async fn start_with<S>(
        wallet_service: Arc<BMPWalletServiceImpl<S>>,
        engine: Option<Arc<ChainEngine>>,
    ) -> anyhow::Result<Self>
    where
        S: ChainDataSource + ScanSource + Send + Sync + 'static,
    {
        let sync = Arc::clone(&wallet_service).spawn_connection();
        let network = wallet_service.network();
        let mut musig = MusigImpl::with_trade_wallet(Arc::clone(&wallet_service) as _);
        if let Some(engine) = engine {
            // The driver runs until the test's runtime ends.
            musig = musig.with_chain_engine(engine, WALLET_POLL_PERIOD).0;
        }
        let (channel, server) = serve_authenticated(Services {
            musig,
            daemon: DaemonImpl::new(
                network,
                InstanceId::generate(),
                Some(DaemonWallet {
                    service: Arc::clone(&wallet_service) as _,
                    trade_wallet: Arc::clone(&wallet_service) as _,
                }),
            ),
            wallet: Some(BmpWalletImpl { wallet_service }),
            legacy_wallet: None,
        })
        .await?;
        Ok(Self {
            musig: MusigClient::new(channel.clone()),
            info: DaemonClient::new(channel.clone()),
            wallet: WalletClient::new(channel),
            runner: Runner::Tasks { server, sync },
            log: None,
            log_read: std::sync::Mutex::default(),
        })
    }

    /// The musigd binary on `dir`, as bisq2 runs it: the data directory (lock, cookie, trade
    /// store) in `dir/data`, the wallet in `dir/wallet`, the bitcoind credentials in a file, a
    /// port the daemon picks and names in its cookie, and every call with the cookie's token.
    /// Compact block filters from the node's P2P port and the chain engine on `engine_on`. Its
    /// output goes to a `musigd-<n>.log` in `dir`.
    async fn musigd(env: &TestEnv, dir: &Path, engine_on: EngineOn) -> anyhow::Result<Self> {
        static STARTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let peer = env.p2p_socket_addr().context("bitcoind has no P2P port")?;
        let data_dir = dir.join("data");
        let credentials = dir.join("bitcoind.credentials");
        std::fs::write(
            &credentials,
            format!("bitcoin:{}", env.bitcoin_rpc_password()),
        )?;
        let start = STARTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let log_path = dir.join(format!("musigd-{start}.log"));
        let log = std::fs::File::create(&log_path)?;
        let (rpc_port, chain_watch) = match engine_on {
            EngineOn::CoreRpc => (env.bitcoin_rpc_port(), &["--chain-watch"][..]),
            EngineOn::CompactFilters => (CLOSED_PORT, &[][..]),
            EngineOn::CompactFiltersBesideCore => (env.bitcoin_rpc_port(), &[][..]),
        };
        let child = std::process::Command::new(env!("CARGO_BIN_EXE_musigd"))
            .args(["--port", "0", "--data-dir"])
            .arg(&data_dir)
            .args(["--bitcoin-rpc-url", &format!("http://127.0.0.1:{rpc_port}")])
            .arg("--bitcoin-rpc-credentials-file")
            .arg(&credentials)
            .arg("--wallet-dir")
            .arg(dir.join("wallet"))
            .args(["--wallet-network", "regtest"])
            .args(["--wallet-peer", &peer.to_string()])
            .args(["--wallet-poll-secs", "1"])
            .args(chain_watch)
            // Every request and response body, which is logged below `info`, so that the log
            // scan of INV-0004-18 sees them, whatever the shell or CI sets.
            .env("RUST_LOG", "info,rpc=trace,musigd=trace")
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()?;
        let mut musigd = Musigd(child);
        let pid = musigd.0.id();
        // A killed daemon leaves its cookie behind: only the one this process wrote counts.
        let cookie = wait_for("musigd to write its cookie", || {
            let exited = musigd.0.try_wait();
            let (cookie_path, log_path) = (data_dir.join(COOKIE_FILE), log_path.clone());
            async move {
                if let Some(status) = exited? {
                    bail!("musigd exited with {status}; see {}", log_path.display());
                }
                Ok(Cookie::read(&cookie_path)
                    .ok()
                    .filter(|cookie| cookie.pid == pid))
            }
        })
        .await?;
        let channel = Channel::from_shared(format!("http://127.0.0.1:{}", cookie.port))?
            .connect()
            .await?;
        let channel = InterceptedService::new(channel, BearerAuth::new(&cookie.token));
        Ok(Self {
            musig: MusigClient::new(channel.clone()),
            info: DaemonClient::new(channel.clone()),
            wallet: WalletClient::new(channel),
            runner: Runner::Musigd(musigd),
            log: Some(log_path),
            log_read: std::sync::Mutex::default(),
        })
    }

    async fn start_on_chain(
        env: &TestEnv,
        source: ChainSource,
        wallet_dir: &Path,
        with_engine: bool,
    ) -> anyhow::Result<Self> {
        let engine = with_engine.then(|| chain_engine(env)).transpose()?;
        match source {
            ChainSource::Electrum => {
                Self::start_on(env, env.new_testchain()?, wallet_dir, engine).await
            }
            ChainSource::Cbf => {
                let peer = env.p2p_socket_addr().context("bitcoind has no P2P port")?;
                let cbf = CBFScanner::from_hostnames(&[peer.to_string()])?;
                Self::start_on(env, cbf, wallet_dir, engine).await
            }
        }
    }

    async fn start_on<S>(
        env: &TestEnv,
        chain: S,
        wallet_dir: &Path,
        engine: Option<Arc<ChainEngine>>,
    ) -> anyhow::Result<Self>
    where
        S: ChainDataSource + ScanSource + Send + Sync + 'static,
    {
        let broadcaster = BitcoinCoreChainApi::new(Arc::new(env.bitcoin_core_rpc_client()?));
        let service = BMPWalletServiceImpl::new(wallet_dir, Network::Regtest)
            .with_chain_data_source(chain)
            .with_broadcaster(Arc::new(broadcaster))
            .with_poll_period(WALLET_POLL_PERIOD);
        Self::start_with(Arc::new(service), engine).await
    }

    async fn readiness(&mut self) -> anyhow::Result<Readiness> {
        self.info
            .get_info(GetInfoRequest {})
            .await?
            .into_inner()
            .readiness
            .context("GetInfo without readiness")
    }

    async fn open_wallet(&mut self) -> anyhow::Result<()> {
        let response = self
            .wallet
            .open_or_create_wallet(OpenOrCreateWalletRequest {
                password: PASSWORD.to_owned(),
            })
            .await?
            .into_inner();
        ensure!(response.success, "wallet did not open");
        Ok(())
    }

    async fn new_address(&mut self) -> anyhow::Result<Address> {
        let address = self
            .wallet
            .get_unused_address(GetUnusedAddressRequest {})
            .await?
            .into_inner()
            .address
            .context("missing address")?
            .address;
        Ok(address
            .parse::<Address<NetworkUnchecked>>()?
            .require_network(Network::Regtest)?)
    }

    async fn balance(&mut self) -> anyhow::Result<GetBalanceResponse> {
        Ok(self
            .wallet
            .get_balance(GetBalanceRequest {})
            .await?
            .into_inner())
    }

    async fn utxos(&mut self) -> anyhow::Result<Vec<Utxo>> {
        Ok(self
            .wallet
            .list_utxos(ListUtxosRequest {})
            .await?
            .into_inner()
            .utxos)
    }

    fn stop(self) {
        if let Runner::Tasks { server, sync } = self.runner {
            server.abort();
            sync.abort();
        }
    }

    /// How many syncs of this musigd process's chain driver have ended, from its log. Each call
    /// reads only what was added since the last, as the trace-level log grows through a test.
    fn ended_syncs(&self) -> anyhow::Result<usize> {
        use std::io::{Read as _, Seek as _};
        let log = self
            .log
            .as_ref()
            .context("an in-process daemon writes no musigd log")?;
        let mut read = self
            .log_read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut file = std::fs::File::open(log)?;
        file.seek(std::io::SeekFrom::Start(read.offset))?;
        let mut added = Vec::new();
        file.read_to_end(&mut added)?;
        // A line still being written is read whole at a later call.
        let lines = added
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |end| end + 1);
        read.offset += u64::try_from(lines)?;
        read.ended_syncs += String::from_utf8_lossy(&added[..lines])
            .matches(rpc::SYNC_END_LOG)
            .count();
        Ok(read.ended_syncs)
    }

    /// Waits for the end of a chain driver sync that runs now or starts later. Syncs run one at
    /// a time and each acts on the chain status it publishes, so every status read before this
    /// call has then been acted on, and what it moved is committed.
    async fn wait_for_sync_end(&self) -> anyhow::Result<()> {
        let ended = self.ended_syncs()?;
        wait_for("the end of a chain driver sync", || {
            let now = self.ended_syncs();
            async move { Ok((now? > ended).then_some(())) }
        })
        .await
    }
}

/// Polls `check` until it yields `Some`, failing after [`wait_timeout`].
async fn wait_for<T, F, Fut>(what: &str, mut check: F) -> anyhow::Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = anyhow::Result<Option<T>>>,
{
    let start = Instant::now();
    loop {
        if let Some(value) = check().await? {
            return Ok(value);
        }
        if start.elapsed() > wait_timeout() {
            bail!("timed out waiting for {what}");
        }
        tokio::time::sleep(WALLET_POLL_PERIOD).await;
    }
}

/// Reads stream events until one has at least `min_confirmations`, failing after
/// [`wait_timeout`].
async fn next_status_with(
    stream: &mut Streaming<TxConfirmationStatus>,
    min_confirmations: u32,
) -> anyhow::Result<TxConfirmationStatus> {
    tokio::time::timeout(wait_timeout(), async {
        loop {
            let status = stream
                .message()
                .await?
                .context("confirmation stream ended")?;
            if status.num_confirmations >= min_confirmations {
                return anyhow::Ok(status);
            }
        }
    })
    .await
    .context("timed out waiting for a confirmation status")?
}

fn outpoint(utxo: &Utxo) -> anyhow::Result<OutPoint> {
    Ok(OutPoint::new(utxo.tx_id.parse()?, utxo.vout))
}

/// The funding coins of a half-deposit PSBT, with their values.
fn half_psbt_inputs(message: &NonceSharesMessage) -> anyhow::Result<Vec<(OutPoint, Amount)>> {
    let psbt = Psbt::deserialize(&message.half_deposit_psbt)?;
    psbt.unsigned_tx
        .input
        .iter()
        .zip(&psbt.inputs)
        .map(|(txin, input)| {
            Ok((
                txin.previous_output,
                input
                    .witness_utxo
                    .as_ref()
                    .context("missing witness utxo")?
                    .value,
            ))
        })
        .collect()
}

fn nonce_shares_request(
    peers_keys: &PubKeySharesResponse,
    trade_fee_receiver: &ReceiverAddressAndAmount,
) -> NonceSharesRequest {
    NonceSharesRequest {
        trade_id: TRADE_ID.to_owned(),
        buyer_output_peers_pub_key_share: peers_keys.buyer_output_pub_key_share.clone(),
        seller_output_peers_pub_key_share: peers_keys.seller_output_pub_key_share.clone(),
        peers_multisig_script_key: peers_keys.multisig_script_key.clone(),
        deposit_tx_fee_rate: DEPOSIT_TX_FEE_RATE.to_sat_per_kwu(),
        prepared_tx_fee_rate: PREPARED_TX_FEE_RATE.to_sat_per_kwu(),
        trade_amount: TRADE_AMOUNT.to_sat(),
        buyers_security_deposit: BUYERS_SECURITY_DEPOSIT.to_sat(),
        sellers_security_deposit: SELLERS_SECURITY_DEPOSIT.to_sat(),
        trade_fee_receiver: Some(trade_fee_receiver.clone()),
        redirect_receiver_bound: REDIRECT_RECEIVER_BOUND,
    }
}

/// The fee of the deposit, which pays `DEPOSIT_TX_FEE_RATE`, not the prepared txs' rate.
fn assert_deposit_rate(env: &TestEnv, deposit_tx: &Transaction) -> anyhow::Result<Amount> {
    let deposit_fee = tx_fee(env, deposit_tx)?;
    // Each half rounds its share up by at most a few weight units.
    assert!(
        deposit_fee >= DEPOSIT_TX_FEE_RATE * deposit_tx.weight()
            && deposit_fee <= DEPOSIT_TX_FEE_RATE * (deposit_tx.weight() + Weight::from_wu(8)),
        "deposit fee {deposit_fee} does not match its weight {}",
        deposit_tx.weight()
    );
    Ok(deposit_fee)
}

/// The fee of a presigned tx, such as the Swap Tx, which pays `PREPARED_TX_FEE_RATE`, not the
/// deposit's rate.
fn assert_prepared_rate(env: &TestEnv, tx: &Transaction) -> anyhow::Result<()> {
    let fee = tx_fee(env, tx)?;
    assert!(
        fee >= PREPARED_TX_FEE_RATE * tx.weight()
            && fee <= PREPARED_TX_FEE_RATE * (tx.weight() + Weight::from_wu(8)),
        "fee {fee} does not match the prepared rate on weight {}",
        tx.weight()
    );
    Ok(())
}

fn sum(amounts: impl IntoIterator<Item = Amount>) -> Amount {
    amounts.into_iter().fold(Amount::ZERO, |a, b| a + b)
}

/// The fee paid by `tx`, from its confirmed prevouts as bitcoind sees them.
fn tx_fee(env: &TestEnv, tx: &Transaction) -> anyhow::Result<Amount> {
    let rpc = env.bitcoin_core_rpc_client()?;
    let mut input_value = Amount::ZERO;
    for txin in &tx.input {
        let prev = rpc.get_raw_transaction(&txin.previous_output.txid, None)?;
        let vout = usize::try_from(txin.previous_output.vout)?;
        input_value += prev.output.get(vout).context("missing prevout")?.value;
    }
    let output_value = sum(tx.output.iter().map(|o| o.value));
    input_value
        .checked_sub(output_value)
        .context("outputs exceed inputs")
}

/// Checks that exactly the funding coins `inputs` are locked, with their full value.
async fn assert_reserved(
    daemon: &mut Daemon,
    inputs: &[(OutPoint, Amount)],
    role: &str,
) -> anyhow::Result<()> {
    let locked: BTreeSet<OutPoint> = daemon
        .utxos()
        .await?
        .iter()
        .filter(|u| u.is_locked)
        .map(outpoint)
        .collect::<anyhow::Result<_>>()?;
    let reserved: BTreeSet<OutPoint> = inputs.iter().map(|(o, _)| *o).collect();
    assert_eq!(
        locked, reserved,
        "{role}: exactly the funding coins must be locked"
    );
    assert_eq!(
        daemon.balance().await?.locked,
        sum(inputs.iter().map(|(_, v)| *v)).to_sat(),
        "{role} locked balance"
    );
    Ok(())
}

/// The value of the unspent outputs of `txid` that `daemon`'s wallet holds.
async fn owned_outputs_of(daemon: &mut Daemon, txid: Txid) -> anyhow::Result<Amount> {
    let txid = txid.to_string();
    Ok(sum(daemon
        .utxos()
        .await?
        .iter()
        .filter(|u| u.tx_id == txid)
        .map(|u| Amount::from_sat(u.amount))))
}

/// Checks who paid for the deposit, from each trader's change and the constants alone: the
/// seller pays the trade fee, and each trader pays the mining fee of their own half of the
/// deposit. The halves differ only by the trade fee output, so the seller's share of the mining
/// fee is larger by that output's weight. Returns the buyer's and the seller's change.
async fn assert_deposit_fee_shares(
    buyer: &mut Daemon,
    seller: &mut Daemon,
    deposit_tx: &Transaction,
    deposit_fee: Amount,
    trade_fee_script: &Script,
) -> anyhow::Result<(Amount, Amount)> {
    let txid = deposit_tx.compute_txid();
    let buyer_change = owned_outputs_of(buyer, txid).await?;
    let seller_change = owned_outputs_of(seller, txid).await?;
    let buyer_fee = FUNDING
        .checked_sub(BUYERS_SECURITY_DEPOSIT + buyer_change)
        .context("the buyer got back more than they put in")?;
    let seller_fee = FUNDING
        .checked_sub(TRADE_AMOUNT + SELLERS_SECURITY_DEPOSIT + TRADE_FEE + seller_change)
        .context("the seller got back more than they put in")?;

    let trade_fee_output_weight = deposit_tx
        .output
        .iter()
        .find(|o| o.script_pubkey == *trade_fee_script)
        .context("no trade fee output")?
        .weight();
    let weight = deposit_tx.weight();
    // Each half rounds its share up by at most a few weight units, as in the total fee check.
    let slack = DEPOSIT_TX_FEE_RATE * Weight::from_wu(8);
    for (role, fee, half_weight) in [
        ("buyer", buyer_fee, (weight - trade_fee_output_weight) / 2),
        ("seller", seller_fee, (weight + trade_fee_output_weight) / 2),
    ] {
        let expected = DEPOSIT_TX_FEE_RATE * half_weight;
        assert!(
            fee + slack >= expected && fee <= expected + slack,
            "{role} paid {fee} of the deposit's mining fee, expected {expected} within {slack}"
        );
    }
    assert_eq!(
        buyer_fee + seller_fee,
        deposit_fee,
        "the two shares make up the deposit's mining fee"
    );
    Ok((buyer_change, seller_change))
}

/// Waits until the wallet lists `outpoint` as an unspent output, returning it.
async fn wait_for_utxo(daemon: &mut Daemon, outpoint: OutPoint) -> anyhow::Result<Utxo> {
    wait_for("payout output to appear in the wallet", || {
        let mut wallet = daemon.wallet.clone();
        async move {
            let utxos = wallet
                .list_utxos(ListUtxosRequest {})
                .await?
                .into_inner()
                .utxos;
            Ok(utxos
                .into_iter()
                .find(|u| self::outpoint(u).is_ok_and(|o| o == outpoint)))
        }
    })
    .await
}

/// Spends `payout` (minus [`CLAIM_RESERVE`]) to a bitcoind address through the wallet's own
/// `SendToAddress`, mines it, and checks that the payout output funded it.
async fn claim_payout(
    env: &mut TestEnv,
    daemon: &mut Daemon,
    payout: OutPoint,
    payout_value: Amount,
) -> anyhow::Result<()> {
    let recipient = env.new_address()?;
    let amount = payout_value - CLAIM_RESERVE;
    let txid: Txid = daemon
        .wallet
        .send_to_address(SendToAddressRequest {
            passphrase: PASSWORD.to_owned(),
            address: Some(PubAddressInfo {
                address: recipient.to_string(),
            }),
            amount: amount.to_sat(),
            fee_rate_per_kwu: Some(CLAIM_FEE_RATE.to_sat_per_kwu()),
        })
        .await?
        .into_inner()
        .tx_id
        .parse()?;

    env.mine_block()?;
    let rpc = env.bitcoin_core_rpc_client()?;
    let info = rpc.get_raw_transaction_info(&txid, None)?;
    ensure!(
        info.confirmations.unwrap_or(0) >= 1,
        "claim tx {txid} is not confirmed"
    );
    let tx: Transaction = consensus::deserialize(&info.hex)?;

    ensure!(
        tx.input.iter().any(|i| i.previous_output == payout),
        "claim tx {txid} does not spend the payout output {payout}"
    );
    // Relies on the wallet spending imported coins first (`AlwaysSpendImportedFirst`), which
    // Coin selection may change for trade funding; the deposit change would also cover the claim.
    ensure!(
        tx.input.len() == 1,
        "the payout alone covers the claim, got {} inputs",
        tx.input.len()
    );
    let to_recipient = sum(tx
        .output
        .iter()
        .filter(|o| o.script_pubkey == recipient.script_pubkey())
        .map(|o| o.value));
    assert_eq!(
        to_recipient, amount,
        "recipient must get exactly the requested amount"
    );
    let fee = tx_fee(env, &tx)?;
    let change = sum(tx.output.iter().map(|o| o.value)) - to_recipient;
    assert_eq!(
        amount + change + fee,
        payout_value,
        "payout = amount + change + fee"
    );
    // A key-path spend of the imported payout key: an estimate assuming a script-path spend
    // would overpay.
    assert!(
        fee >= CLAIM_FEE_RATE * tx.weight()
            && fee <= CLAIM_FEE_RATE * (tx.weight() + Weight::from_wu(4)),
        "claim fee {fee} does not match its weight {}",
        tx.weight()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cooperative_trade_over_grpc_with_real_wallets() -> anyhow::Result<()> {
    let _watchdog = watchdog();
    trade(ChainSource::Electrum, Ending::Cooperative).await
}

/// The chain engine on regtest: the deposit's chain status stream, a reorg of the confirmed
/// deposit, the seller's forced close broadcasting the Swap Tx, and the buyer's daemon closing
/// the trade from the Swap Tx it sees on chain (adaptor extraction, payout key imported).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swap_tx_on_chain_closes_the_buyers_trade_through_the_chain_engine() -> anyhow::Result<()>
{
    let _watchdog = watchdog();
    trade(ChainSource::Cbf, Ending::SwapOnChain).await
}

/// As above, on the production chain source. In particular, the payout keys are imported long
/// after the deposit confirmed, so this checks that the wallet still finds the payouts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cooperative_trade_over_grpc_with_real_wallets_on_cbf() -> anyhow::Result<()> {
    let _watchdog = watchdog();
    trade(ChainSource::Cbf, Ending::Cooperative).await
}

/// The Custom Payout Tx broadcast by `CustomCloseTrade`, a retried close on the closed trade, and
/// the buyer's chain engine classifying the tx on both payouts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custom_payout_is_broadcast_on_close_and_recognised_by_the_chain_engine()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    trade(ChainSource::Electrum, Ending::CustomPayout).await
}

#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, best read top to bottom"
)]
async fn trade(source: ChainSource, ending: Ending) -> anyhow::Result<()> {
    let mut env = match source {
        ChainSource::Electrum => TestEnv::new()?,
        // Its Swap Tx reorg moves the tip back, which electrs does not survive.
        ChainSource::Cbf => TestEnv::node_only()?,
    };
    let (seller_dir, buyer_dir) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let with_engine = ending != Ending::Cooperative;
    let mut seller = Daemon::start_on_chain(&env, source, seller_dir.path(), with_engine).await?;
    let mut buyer = Daemon::start_on_chain(&env, source, buyer_dir.path(), with_engine).await?;

    // --- Fund both wallets ---
    seller.open_wallet().await?;
    buyer.open_wallet().await?;
    let seller_funding_address = seller.new_address().await?;
    let buyer_funding_address = buyer.new_address().await?;
    env.fund_address(&seller_funding_address, FUNDING)?;
    env.fund_address(&buyer_funding_address, FUNDING)?;
    env.mine_block()?;
    for daemon in [&mut seller, &mut buyer] {
        wait_for("funds to confirm", || {
            let mut wallet = daemon.wallet.clone();
            async move {
                let b = wallet.get_balance(GetBalanceRequest {}).await?.into_inner();
                Ok((b.confirmed == FUNDING.to_sat()).then_some(()))
            }
        })
        .await?;
    }

    // --- GetInfo: both daemons are ready to trade ---
    for daemon in [&mut seller, &mut buyer] {
        assert_eq!(
            daemon.readiness().await?,
            Readiness {
                trade_wallet_configured: true,
                wallet_open: true,
                chain_synced: true,
                trades_allowed: true,
            }
        );
    }

    // --- SetFeeRateEstimate and InitTrade: fee rates, key shares and the real chain height ---
    for daemon in [&mut seller, &mut buyer] {
        push_estimate(daemon).await?;
    }
    let taker_init = taker_init(TRADE_ID);
    // INV-0009-08: equal InitTrade calls at the same time take one set of keys, which all of
    // them get.
    let concurrent = (0..3).map(|_| {
        let (mut musig, init) = (buyer.musig.clone(), taker_init.clone());
        async move { musig.init_trade(init).await }
    });
    let mut answers = futures_util::future::try_join_all(concurrent)
        .await?
        .into_iter()
        .map(tonic::Response::into_inner);
    let buyer_keys = answers.next().expect("three answers");
    assert!(
        answers.all(|answer| answer == buyer_keys),
        "concurrent equal InitTrade calls must answer the same"
    );
    let maker_init = maker_init(TRADE_ID, &buyer_keys);
    let seller_keys = seller
        .musig
        .init_trade(maker_init.clone())
        .await?
        .into_inner();
    assert_agreed_rates(&seller_keys);
    let tip = u32::try_from(env.block_count()?)?;
    assert_eq!(
        seller_keys.current_block_height, tip,
        "height must come from the chain"
    );
    assert_eq!(
        buyer_keys.current_block_height, tip,
        "height must come from the chain"
    );
    // ADR-0009 D4: a retry of the identical request is answered from the stored response, and
    // so takes no new key; the same id in another role is refused.
    let retried = seller
        .musig
        .init_trade(maker_init.clone())
        .await?
        .into_inner();
    assert_eq!(
        retried, seller_keys,
        "a retried InitTrade replays its response"
    );
    let err = seller
        .musig
        .init_trade(PubKeySharesRequest {
            my_role: Role::BuyerAsMaker.into(),
            ..maker_init
        })
        .await
        .expect_err("a trade id must not be reused");
    assert_reason(&err, Reason::TradeAlreadyExists);

    // --- GetNonceShares: half-deposit PSBTs from the real wallets, funding coins locked ---
    let trade_fee_receiver = ReceiverAddressAndAmount {
        address: env.new_address()?.to_string(),
        amount: TRADE_FEE.to_sat(),
    };
    // A fee rate the daemon refuses is the client's fault, and the trade goes on after it.
    let mut out_of_bounds = nonce_shares_request(&buyer_keys, &trade_fee_receiver);
    out_of_bounds.prepared_tx_fee_rate = 1;
    let err = seller
        .musig
        .get_nonce_shares(out_of_bounds)
        .await
        .expect_err("a fee rate below the floor");
    assert_reason(&err, Reason::InvalidRequest);
    assert_eq!(err.message(), "fee rate out of bounds", "got: {err}");
    let seller_nonces = seller
        .musig
        .get_nonce_shares(nonce_shares_request(&buyer_keys, &trade_fee_receiver))
        .await?
        .into_inner();
    let buyer_nonces = buyer
        .musig
        .get_nonce_shares(nonce_shares_request(&seller_keys, &trade_fee_receiver))
        .await?
        .into_inner();
    // A retried call (say, after a lost response) answers the same, and selects and locks no
    // other coins (`assert_reserved` below checks the locks).
    for (daemon, peers_keys, nonces) in [
        (&mut seller, &buyer_keys, &seller_nonces),
        (&mut buyer, &seller_keys, &buyer_nonces),
    ] {
        let again = daemon
            .musig
            .get_nonce_shares(nonce_shares_request(peers_keys, &trade_fee_receiver))
            .await?
            .into_inner();
        assert_eq!(
            &again, nonces,
            "a retried GetNonceShares must answer the same"
        );
        let mut conflicting = nonce_shares_request(peers_keys, &trade_fee_receiver);
        conflicting.trade_amount += 1;
        let err = daemon
            .musig
            .get_nonce_shares(conflicting)
            .await
            .expect_err("a retry with another trade amount");
        assert_reason(&err, Reason::ConflictingReplay);
    }

    let lock_probe_address = env.new_address()?;
    let seller_inputs = half_psbt_inputs(&seller_nonces)?;
    let buyer_inputs = half_psbt_inputs(&buyer_nonces)?;
    for (daemon, inputs, role) in [
        (&mut seller, &seller_inputs, "seller"),
        (&mut buyer, &buyer_inputs, "buyer"),
    ] {
        ensure!(!inputs.is_empty(), "{role} half-deposit PSBT has no inputs");
        assert_reserved(daemon, inputs, role).await?;
        let balance = daemon.balance().await?;
        assert_eq!(
            balance.balance, 0,
            "{role}: the only coin is reserved, nothing is left to spend"
        );
        let spend = daemon
            .wallet
            .send_to_address(SendToAddressRequest {
                passphrase: PASSWORD.to_owned(),
                address: Some(PubAddressInfo {
                    address: lock_probe_address.to_string(),
                }),
                amount: 10_000,
                fee_rate_per_kwu: Some(CLAIM_FEE_RATE.to_sat_per_kwu()),
            })
            .await;
        let err = spend.expect_err("a wallet payment must not spend reserved coins");
        // The wallet's own error text, with a reason the user can act on.
        assert_eq!(
            rpc::error::detail(&err).map(|d| d.reason()),
            Some(Reason::InsufficientFunds),
            "{role}: got {err}"
        );
        assert!(
            err.message().contains("Insufficient funds"),
            "{role}: only the reservation may stop the payment, got: {err}"
        );
    }

    // Trade addresses come from the wallets, are distinct, and are not handed out again.
    let trade_addresses: Vec<&str> = [&seller_nonces, &buyer_nonces]
        .iter()
        .flat_map(|m| {
            [
                m.warning_tx_fee_bump_address.as_str(),
                m.redirect_tx_fee_bump_address.as_str(),
                m.claim_tx_payout_address.as_str(),
            ]
        })
        .collect();
    assert_eq!(
        trade_addresses.iter().collect::<BTreeSet<_>>().len(),
        trade_addresses.len(),
        "trade addresses must be distinct"
    );
    for daemon in [&mut seller, &mut buyer] {
        let fresh = daemon.new_address().await?.to_string();
        assert!(
            !trade_addresses.contains(&fresh.as_str()),
            "{fresh} was already given to the trade"
        );
    }

    // Before SignDepositTx there is no deposit to publish or to follow: a call out of order,
    // which nothing applied and a retry does not fix (ADR-0009 D3).
    let refused = |err: tonic::Status, what: &str| {
        assert_eq!(err.code(), Code::FailedPrecondition, "{what}, got: {err}");
        let detail = rpc::error::detail(&err).expect("every handler status has a detail");
        assert_eq!(detail.reason(), Reason::IllegalState, "{what}");
        assert_eq!(detail.outcome(), Outcome::NotAppliedPermanent, "{what}");
        assert!(
            err.message().contains("access denied"),
            "{what}, got: {err}"
        );
    };
    let err = buyer
        .musig
        .publish_deposit_tx(PublishDepositTxRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_deposit_psbt: Some(DepositPsbt {
                deposit_psbt: seller_nonces.half_deposit_psbt.clone(),
            }),
        })
        .await
        .expect_err("no deposit to publish before it is signed");
    refused(err, "publish before signing");
    let err = seller
        .musig
        .subscribe_tx_confirmation_status(SubscribeTxConfirmationStatusRequest {
            trade_id: TRADE_ID.to_owned(),
        })
        .await
        .expect_err("no deposit to follow before it is signed");
    refused(err, "subscribe before signing");
    let err = seller
        .musig
        .subscribe_tx_confirmation_status(SubscribeTxConfirmationStatusRequest {
            trade_id: "no-such-trade".to_owned(),
        })
        .await
        .expect_err("no such trade");
    assert_reason(&err, Reason::TradeNotFound);

    // --- GetPartialSignatures ---
    assert_eq!(
        seller_nonces.redirection_amount_msat,
        buyer_nonces.redirection_amount_msat
    );
    let redirection_receivers: Vec<ReceiverAddressAndAmount> =
        Receiver::compute_receivers_from_shares(
            vec![(env.new_address()?, 1.0)],
            seller_nonces.redirection_amount_msat,
            PREPARED_TX_FEE_RATE,
        )
        .context("no redirection receivers")?
        .iter()
        .map(|r| ReceiverAddressAndAmount {
            address: r.address.to_string(),
            amount: r.amount.to_sat(),
        })
        .collect();
    let partial_sigs_request = |peers_nonce_shares: &NonceSharesMessage| PartialSignaturesRequest {
        trade_id: TRADE_ID.to_owned(),
        peers_nonce_shares: Some(peers_nonce_shares.clone()),
        redirection_receivers: redirection_receivers.clone(),
        buyer_ready_to_release: false,
    };
    // A peer payout address that is not P2TR is the peer's fault, and is refused before it is
    // stored, so the real message is still taken afterwards.
    //noinspection SpellCheckingInspection
    let non_taproot = NonceSharesMessage {
        claim_tx_payout_address: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_owned(),
        ..buyer_nonces.clone()
    };
    let err = seller
        .musig
        .get_partial_signatures(partial_sigs_request(&non_taproot))
        .await
        .expect_err("a P2WPKH peer payout address");
    assert_reason(&err, Reason::InvalidPeerData);
    assert_eq!(err.message(), "peer address is not P2TR", "got: {err}");
    let seller_sigs: PartialSignaturesMessage = seller
        .musig
        .get_partial_signatures(partial_sigs_request(&buyer_nonces))
        .await?
        .into_inner();
    let buyer_sigs: PartialSignaturesMessage = buyer
        .musig
        .get_partial_signatures(partial_sigs_request(&seller_nonces))
        .await?
        .into_inner();
    for (daemon, peers_nonces, sigs) in [
        (&mut seller, &buyer_nonces, &seller_sigs),
        (&mut buyer, &seller_nonces, &buyer_sigs),
    ] {
        let again = daemon
            .musig
            .get_partial_signatures(partial_sigs_request(peers_nonces))
            .await?
            .into_inner();
        assert_eq!(
            &again, sigs,
            "a retried GetPartialSignatures must answer the same"
        );
    }
    let deposit_txid: Txid = seller_sigs
        .contractual_tx_ids
        .as_ref()
        .context("missing contractual txids")?
        .deposit_tx_id
        .parse()?;
    assert_eq!(
        buyer_sigs
            .contractual_tx_ids
            .as_ref()
            .map(|t| t.deposit_tx_id.as_str()),
        Some(deposit_txid.to_string().as_str()),
        "both peers must agree on the deposit txid"
    );

    // --- SignDepositTx ---
    let sign_request = |peers: &PartialSignaturesMessage| DepositTxSignatureRequest {
        trade_id: TRADE_ID.to_owned(),
        peers_partial_signatures: Some(peers.clone()),
    };
    let seller_deposit_psbt = sign_deposit(&mut seller, sign_request(&buyer_sigs)).await?;
    let buyer_deposit_psbt = sign_deposit(&mut buyer, sign_request(&seller_sigs)).await?;
    for (daemon, peers_sigs, psbt) in [
        (&mut seller, &buyer_sigs, &seller_deposit_psbt),
        (&mut buyer, &seller_sigs, &buyer_deposit_psbt),
    ] {
        let again = sign_deposit(daemon, sign_request(peers_sigs)).await?;
        assert_eq!(&again, psbt, "a retried SignDepositTx must answer the same");
    }
    // Still reserved while the deposit waits to be published.
    assert_reserved(&mut seller, &seller_inputs, "seller").await?;
    assert_reserved(&mut buyer, &buyer_inputs, "buyer").await?;

    // --- PublishDepositTx (taker) and SubscribeTxConfirmationStatus (maker) ---
    // An invalid peer signature is refused by the node, leaves the taker's coins unspent and
    // reserved, and does not stand in the way of the valid one.
    let mut bogus_psbt = Psbt::deserialize(&seller_deposit_psbt.deposit_psbt)?;
    let seller_coins: BTreeSet<OutPoint> = seller_inputs.iter().map(|(o, _)| *o).collect();
    for (txin, input) in bogus_psbt
        .unsigned_tx
        .input
        .iter()
        .zip(&mut bogus_psbt.inputs)
    {
        if seller_coins.contains(&txin.previous_output) {
            input.final_script_witness = Some(Witness::from_slice(&[[0_u8; 64]]));
        }
    }
    let err = buyer
        .musig
        .publish_deposit_tx(PublishDepositTxRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_deposit_psbt: Some(DepositPsbt {
                deposit_psbt: bogus_psbt.serialize(),
            }),
        })
        .await
        .expect_err("the node must reject an invalid signature");
    assert_reason(&err, Reason::BroadcastRejected);
    let buyer_utxos = buyer.utxos().await?;
    for (coin, _) in &buyer_inputs {
        assert!(
            buyer_utxos
                .iter()
                .any(|u| u.is_locked && outpoint(u).is_ok_and(|o| o == *coin)),
            "{coin} must stay unspent and reserved after a rejected deposit"
        );
    }

    let mut buyer_stream = buyer
        .musig
        .publish_deposit_tx(PublishDepositTxRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_deposit_psbt: Some(seller_deposit_psbt.clone()),
        })
        .await?
        .into_inner();
    let mut seller_stream = seller
        .musig
        .subscribe_tx_confirmation_status(SubscribeTxConfirmationStatusRequest {
            trade_id: TRADE_ID.to_owned(),
        })
        .await?
        .into_inner();

    let rpc = env.bitcoin_core_rpc_client()?;
    wait_for("deposit tx in the mempool", || {
        let found = rpc.get_mempool_entry(&deposit_txid).is_ok();
        async move { Ok(found.then_some(())) }
    })
    .await?;
    let unconfirmed = next_status_with(&mut buyer_stream, 0).await?;
    assert_eq!(
        unconfirmed.num_confirmations, 0,
        "deposit must first be reported unconfirmed"
    );
    assert_eq!(
        consensus::deserialize::<Transaction>(&unconfirmed.tx)?.compute_txid(),
        deposit_txid
    );

    env.mine_block()?;
    let tip = u32::try_from(env.block_count()?)?;
    let mut deposit_height = tip;
    for stream in [&mut buyer_stream, &mut seller_stream] {
        let confirmed = next_status_with(stream, 1).await?;
        assert_eq!(confirmed.num_confirmations, 1);
        assert_eq!(
            confirmed.current_block_height, tip,
            "height must come from the chain"
        );
        assert_eq!(
            consensus::deserialize::<Transaction>(&confirmed.tx)?.compute_txid(),
            deposit_txid
        );
    }
    // Each status is as of the block its confirmations were counted at.
    env.mine_block()?;
    env.mine_block()?;
    let tip = u32::try_from(env.block_count()?)?;
    for stream in [&mut buyer_stream, &mut seller_stream] {
        let confirmed = next_status_with(stream, 3).await?;
        assert_eq!(confirmed.num_confirmations, 3);
        assert_eq!(confirmed.current_block_height, tip);
    }
    drop((buyer_stream, seller_stream));
    if with_engine {
        deposit_height =
            deposit_status_follows_a_reorg(&mut env, &mut seller, deposit_txid).await?;
    }

    // A retried publish, e.g. after a lost response, succeeds: the node reports the deposit as
    // already in its UTXO set.
    buyer
        .musig
        .publish_deposit_tx(PublishDepositTxRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_deposit_psbt: Some(seller_deposit_psbt),
        })
        .await?;

    // The deposit tx is in a block with the expected outputs.
    let info = rpc.get_raw_transaction_info(&deposit_txid, None)?;
    ensure!(info.blockhash.is_some(), "deposit tx must be in a block");
    let deposit_tx: Transaction = consensus::deserialize(&info.hex)?;
    let inputs: BTreeSet<OutPoint> = deposit_tx.input.iter().map(|i| i.previous_output).collect();
    let expected_inputs: BTreeSet<OutPoint> = seller_inputs
        .iter()
        .chain(&buyer_inputs)
        .map(|(o, _)| *o)
        .collect();
    assert_eq!(
        inputs, expected_inputs,
        "deposit tx must spend exactly the reserved coins"
    );
    // A daemon without a chain engine pays no Redirect reserve (ADR-0003 D4 (e)).
    assert_eq!(
        deposit_tx.output.len(),
        if with_engine { 7 } else { 5 },
        "two payouts, the trade fee, and one change output and, with an engine, one Redirect \
         reserve per trader"
    );
    let vout_with = |value: Amount| {
        let mut vouts = deposit_tx
            .output
            .iter()
            .enumerate()
            .filter(|(_, o)| o.value == value);
        match (vouts.next(), vouts.next()) {
            (Some((i, _)), None) => u32::try_from(i).ok(),
            _ => None,
        }
    };
    let buyer_payout_vout =
        vout_with(TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT).context("no unique buyer payout")?;
    let seller_payout_vout =
        vout_with(SELLERS_SECURITY_DEPOSIT).context("no unique seller payout")?;
    let trade_fee_script = trade_fee_receiver
        .address
        .parse::<Address<NetworkUnchecked>>()?
        .assume_checked()
        .script_pubkey();
    assert!(
        deposit_tx
            .output
            .iter()
            .any(|o| o.script_pubkey == trade_fee_script && o.value == TRADE_FEE),
        "deposit tx must pay the trade fee receiver"
    );
    for vout in [buyer_payout_vout, seller_payout_vout] {
        assert!(
            deposit_tx.output[vout as usize].script_pubkey.is_p2tr(),
            "payouts are taproot outputs"
        );
    }
    let deposit_fee = assert_deposit_rate(&env, &deposit_tx)?;

    // Once spent, the reserved coins are no longer locked: only each trader's Redirect reserve,
    // an output of the deposit, is (ADR-0003 D4 (e)), if its daemon runs a chain engine.
    let reserve = protocol::fees::reserve_amount(PREPARED_TX_FEE_RATE, REDIRECT_RECEIVER_BOUND)?;
    for daemon in [&mut seller, &mut buyer] {
        wait_for("reserved coins to be spent", || {
            let mut wallet = daemon.wallet.clone();
            async move {
                let utxos = wallet
                    .list_utxos(ListUtxosRequest {})
                    .await?
                    .into_inner()
                    .utxos;
                let locked: Vec<&Utxo> = utxos.iter().filter(|u| u.is_locked).collect();
                Ok(match locked.as_slice() {
                    [held] if with_engine => (held.tx_id == deposit_txid.to_string()
                        && Amount::from_sat(held.amount) >= reserve)
                        .then_some(()),
                    [] if !with_engine => Some(()),
                    _ => None,
                })
            }
        })
        .await?;
    }
    let (buyer_change, seller_change) = assert_deposit_fee_shares(
        &mut buyer,
        &mut seller,
        &deposit_tx,
        deposit_fee,
        &trade_fee_script,
    )
    .await?;

    if ending == Ending::CustomPayout {
        return custom_payout(&mut env, &mut seller, &mut buyer).await;
    }

    // --- Cooperative close: messages E, F and G ---
    let buyer_release = buyer
        .musig
        .get_partial_signatures(PartialSignaturesRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_nonce_shares: None,
            redirection_receivers: vec![],
            buyer_ready_to_release: true,
        })
        .await?
        .into_inner();
    let swap_sig = buyer_release
        .swap_tx_input_partial_signature
        .context("buyer must release swap sig")?;
    seller
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: swap_sig,
            seller_ready_to_release: false,
        })
        .await?;
    let seller_release = seller
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: vec![],
            seller_ready_to_release: true,
        })
        .await?
        .into_inner();
    // Zone A of ADR-0002 D4: F before the cutoff, so a daemon with a chain engine would send the
    // Swap Tx only g_wait blocks later. Zone A has one block of slack on regtest, so no block may
    // be mined before the closes below: one would make the Swap Tx due.
    let released_at = u32::try_from(env.block_count()?)?;
    let regtest = protocol::timelocks::profile(Network::Regtest);
    assert!(
        released_at
            < regtest
                .timing
                .swap_cutoff(&regtest.timelocks, deposit_height)
    );
    let status = trade_status(&mut seller, TRADE_ID).await?;
    if with_engine {
        assert_eq!(
            status.swap_due_tip,
            released_at + 1,
            "g_wait blocks after F"
        );
    } else {
        assert_eq!(
            status.swap_due_tip, 0,
            "no chain engine: the daemon sends no Swap Tx itself"
        );
        assert_eq!(status.deposit_deadline, 0, "nor reclaims a deposit");
    }
    let close_request = |peers_prv_key_share: Option<Vec<u8>>| CloseTradeRequest {
        trade_id: TRADE_ID.to_owned(),
        my_output_peers_prv_key_share: peers_prv_key_share,
        swap_tx: None,
        penalty_tx_fee_rate: None,
    };
    // A malformed share is refused before the Penalty Tx fee rate is set, so the real close
    // with the default fee rate is no conflict afterwards (test-engineer-r1).
    let err = buyer
        .musig
        .close_trade(CloseTradeRequest {
            penalty_tx_fee_rate: Some(2000),
            ..close_request(Some(vec![1; 31]))
        })
        .await
        .expect_err("a 31-byte key share");
    assert_reason(&err, Reason::InvalidPeerData);
    if ending == Ending::SwapOnChain {
        let buyer_payout = OutPoint::new(deposit_txid, buyer_payout_vout);
        return swap_on_chain(
            &mut env,
            &mut seller,
            &mut buyer,
            close_request(None),
            buyer_payout,
        )
        .await;
    }
    // A key share that does not match the peer's public one is refused, and the trade stays
    // open for the real one.
    let err = buyer
        .musig
        .close_trade(close_request(Some(vec![1; 32])))
        .await
        .expect_err("a wrong peer key share must be refused");
    // The peer handed over a share that does not fit: its data, refused for good.
    assert_reason(&err, Reason::InvalidPeerData);
    assert!(err.message().contains("key mismatch"), "got: {err}");
    let buyer_close = buyer
        .musig
        .close_trade(close_request(
            seller_release.peer_output_prv_key_share.clone(),
        ))
        .await?
        .into_inner();
    // A retried close (say, after a lost response) finds the payout key already imported and
    // answers the same.
    let buyer_close_again = buyer
        .musig
        .close_trade(close_request(seller_release.peer_output_prv_key_share))
        .await?
        .into_inner();
    assert_eq!(
        buyer_close_again, buyer_close,
        "a retried close must answer the same"
    );
    assert!(
        buyer_close.swap_tx.is_none(),
        "cooperative close must not hand out the swap tx"
    );
    let seller_close = seller
        .musig
        .close_trade(close_request(buyer_close.peer_output_prv_key_share))
        .await?
        .into_inner();
    assert!(
        seller_close.swap_tx.is_none(),
        "cooperative close must not hand out the swap tx"
    );

    // --- Each trader's wallet now owns its payout and can spend it ---
    let buyer_payout = OutPoint::new(deposit_txid, buyer_payout_vout);
    let seller_payout = OutPoint::new(deposit_txid, seller_payout_vout);
    let buyer_utxo = wait_for_utxo(&mut buyer, buyer_payout).await?;
    let seller_utxo = wait_for_utxo(&mut seller, seller_payout).await?;
    assert_eq!(
        buyer_utxo.amount,
        (TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT).to_sat()
    );
    assert_eq!(seller_utxo.amount, SELLERS_SECURITY_DEPOSIT.to_sat());
    // The payout counts in the other wallet views too, not just in the coin list.
    for (daemon, holding, role) in [
        (
            &mut buyer,
            buyer_change + TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT,
            "buyer",
        ),
        (
            &mut seller,
            seller_change + SELLERS_SECURITY_DEPOSIT,
            "seller",
        ),
    ] {
        assert_eq!(
            daemon.balance().await?.confirmed,
            holding.to_sat(),
            "{role}: the confirmed balance is the change plus the payout"
        );
        let listed = daemon
            .wallet
            .list_transactions(ListTransactionsRequest {})
            .await?
            .into_inner()
            .transactions;
        assert!(
            listed.iter().any(|t| t.tx_id == deposit_txid.to_string()),
            "{role}: the deposit must be in the transaction list"
        );
    }
    assert!(
        buyer
            .utxos()
            .await?
            .iter()
            .all(|u| outpoint(u).is_ok_and(|o| o != seller_payout)),
        "the buyer must not own the seller's payout"
    );
    assert!(
        seller
            .utxos()
            .await?
            .iter()
            .all(|u| outpoint(u).is_ok_and(|o| o != buyer_payout)),
        "the seller must not own the buyer's payout"
    );

    claim_payout(
        &mut env,
        &mut buyer,
        buyer_payout,
        TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT,
    )
    .await?;
    claim_payout(
        &mut env,
        &mut seller,
        seller_payout,
        SELLERS_SECURITY_DEPOSIT,
    )
    .await?;

    seller.stop();
    buyer.stop();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trade_rpcs_without_an_open_wallet_fail_precondition() -> anyhow::Result<()> {
    let _watchdog = watchdog();
    let init = PubKeySharesRequest {
        trade_id: TRADE_ID.to_owned(),
        my_role: Role::BuyerAsTaker.into(),
        fee_rate_negotiation: None,
    };

    // No trade wallet configured at all (musigd without --wallet-dir).
    let (channel, server) = serve_authenticated(Services {
        musig: MusigImpl::default(),
        daemon: DaemonImpl::new(Network::Regtest, InstanceId::generate(), None),
        wallet: None,
        legacy_wallet: None,
    })
    .await?;
    let mut client = MusigClient::new(channel);
    let err = client
        .init_trade(init.clone())
        .await
        .expect_err("no wallet, no trade");
    assert_reason(&err, Reason::TradeWalletNotConfigured);
    server.abort();

    // A wallet service whose wallet has not been opened yet.
    let dir = tempfile::tempdir()?;
    let service = Arc::new(BMPWalletServiceImpl::<CBFScanner>::new(
        dir.path(),
        Network::Regtest,
    ));
    let mut daemon = Daemon::start(service).await?;
    let err = daemon
        .musig
        .init_trade(init.clone())
        .await
        .expect_err("wallet not open, no trade");
    assert_reason(&err, Reason::WalletNotOpen);

    // Open, but with no chain to sync with, the wallet never learns the block height, so no
    // trade can start on it. An empty trade id is refused before that.
    daemon.open_wallet().await?;
    let err = daemon
        .musig
        .init_trade(PubKeySharesRequest {
            trade_id: String::new(),
            ..init.clone()
        })
        .await
        .expect_err("a trade needs an id");
    assert_reason(&err, Reason::InvalidRequest);
    let err = daemon
        .musig
        .init_trade(init)
        .await
        .expect_err("no chain, no block height, no trade");
    assert_reason(&err, Reason::DaemonNotReady);
    daemon.stop();
    Ok(())
}

/// The daemon is not ready for real funds yet (see `trades_allowed_on`), so no real coins may
/// enter a trade.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trades_are_refused_on_mainnet_even_with_an_open_wallet() -> anyhow::Result<()> {
    let _watchdog = watchdog();
    let dir = tempfile::tempdir()?;
    let service = Arc::new(BMPWalletServiceImpl::<CBFScanner>::new(
        dir.path(),
        Network::Bitcoin,
    ));
    let mut daemon = Daemon::start(service).await?;
    daemon.open_wallet().await?;
    let readiness = daemon.readiness().await?;
    assert!(readiness.wallet_open, "{readiness:?}");
    assert!(!readiness.trades_allowed, "{readiness:?}");

    let err = daemon
        .musig
        .init_trade(PubKeySharesRequest {
            trade_id: TRADE_ID.to_owned(),
            my_role: Role::BuyerAsTaker.into(),
            fee_rate_negotiation: None,
        })
        .await
        .expect_err("no trades on mainnet");
    assert_reason(&err, Reason::TradesDisabledOnNetwork);
    assert!(
        err.message().contains("disabled on bitcoin"),
        "must not be mistaken for a closed wallet, got: {err}"
    );
    daemon.stop();
    Ok(())
}

/// The deposit's chain status (ADR-0005 D5) counts the confirmations of the scanned chain, drops
/// to 0 when a reorg takes the deposit's block out, and comes back when the deposit is mined
/// again, three confirmations deep as before, at the height it returns. The reorg goes onto a
/// longer branch in one step, not through `invalidateblock`, as the wallets of the Electrum
/// variant read electrs, which does not survive the tip moving back.
async fn deposit_status_follows_a_reorg(
    env: &mut TestEnv,
    daemon: &mut Daemon,
    deposit_txid: Txid,
) -> anyhow::Result<u32> {
    let request = SubscribeTradeChainStatusRequest {
        trade_id: TRADE_ID.to_owned(),
    };
    let mut stream = daemon
        .musig
        .subscribe_trade_chain_status(request)
        .await?
        .into_inner();
    let status = next_chain_status_with(&mut stream, "3 confirmations", |s| {
        s.deposit_confirmations == 3
    })
    .await?;
    assert_eq!(status.deposit_tx_id, deposit_txid.to_byte_array());
    assert_eq!(u64::from(status.tip_height), env.block_count()?);
    assert!(status.alerts.is_empty(), "{:?}", status.alerts);

    let rpc = env.bitcoin_core_rpc_client()?;
    let block = rpc
        .get_raw_transaction_info(&deposit_txid, None)?
        .blockhash
        .context("the deposit is confirmed")?;
    let fork_point = rpc.get_block_header(&block)?.prev_blockhash;
    let replaced =
        env.block_count()? + 1 - u64::try_from(rpc.get_block_header_info(&block)?.height)?;
    env.reorg_onto_empty_blocks(fork_point, usize::try_from(replaced + 1)?)?;
    next_chain_status_with(&mut stream, "the deposit unconfirmed by the reorg", |s| {
        s.deposit_confirmations == 0
    })
    .await?;
    let mined = env.mine_blocks(3)?;
    next_chain_status_with(&mut stream, "the deposit confirmed again", |s| {
        s.deposit_confirmations == 3
    })
    .await?;
    let block = rpc
        .get_raw_transaction_info(&deposit_txid, None)?
        .blockhash
        .context("the deposit is confirmed again")?;
    ensure!(
        block == mined[0],
        "the deposit is in the first block after the reorg"
    );
    Ok(u32::try_from(rpc.get_block_header_info(&block)?.height)?)
}

/// Both traders sign a Custom Payout Tx and close on it; the seller's daemon broadcasts it, and
/// the buyer's chain engine classifies it.
async fn custom_payout(
    env: &mut TestEnv,
    seller: &mut Daemon,
    buyer: &mut Daemon,
) -> anyhow::Result<()> {
    let mut buyer_status = buyer
        .musig
        .subscribe_trade_chain_status(SubscribeTradeChainStatusRequest {
            trade_id: TRADE_ID.to_owned(),
        })
        .await?
        .into_inner();
    let request = CustomPayoutPsbtRequest {
        trade_id: TRADE_ID.to_owned(),
        sellers_payout_amount_excluding_fee: (SELLERS_SECURITY_DEPOSIT + TRADE_AMOUNT).to_sat(),
        fee_rate: PREPARED_TX_FEE_RATE.to_sat_per_kwu(),
    };
    let sellers = sign_custom_payout(seller, request.clone()).await?;
    let buyers = sign_custom_payout(buyer, request).await?;
    assert_eq!(
        sellers.tx_id, buyers.tx_id,
        "both traders built the same tx"
    );
    let close = |peers: &CustomPayoutPsbt| CustomCloseTradeRequest {
        trade_id: TRADE_ID.to_owned(),
        peers_custom_payout_psbt: peers.psbt.clone(),
    };
    let closed = seller
        .musig
        .custom_close_trade(close(&buyers))
        .await?
        .into_inner();
    // A retried close (say, after a lost response or a failed broadcast) on the closed trade
    // answers the same tx and broadcasts it again.
    let retried = seller
        .musig
        .custom_close_trade(close(&buyers))
        .await?
        .into_inner();
    assert_eq!(retried, closed);
    let custom_payout_tx: Transaction = consensus::deserialize(&closed.custom_payout_tx)?;
    let txid = custom_payout_tx.compute_txid();
    assert_eq!(txid.to_string(), sellers.tx_id);
    env.bitcoin_core_rpc_client()?
        .get_mempool_entry(&txid)
        .context("the seller's daemon broadcasts the Custom Payout Tx")?;
    // The buyer closes as well; that the tx is in the mempool already is no error.
    let buyer_closed = buyer
        .musig
        .custom_close_trade(close(&sellers))
        .await?
        .into_inner();
    assert_eq!(buyer_closed, closed);
    env.mine_block()?;

    let is_custom_payout = |spend: &&TradeOutputSpend| spend.spend_class == "CustomPayout";
    let status = next_chain_status_with(&mut buyer_status, "the Custom Payout Tx", |s| {
        s.spends.iter().filter(is_custom_payout).count() == 2
    })
    .await?;
    let watched: BTreeSet<&str> = status
        .spends
        .iter()
        .filter(is_custom_payout)
        .inspect(|spend| assert_eq!(spend.tx_id, txid.to_byte_array()))
        .map(|spend| spend.watched_output.as_str())
        .collect();
    assert_eq!(watched, BTreeSet::from(["BuyerPayout", "SellerPayout"]));
    assert!(status.alerts.is_empty(), "{:?}", status.alerts);
    Ok(())
}

/// `SignCustomPayoutTx` on `daemon`, once its chain engine saw the Deposit Tx in a block
/// (ADR-0006 D1): until its first sync of that block the step is `TX_NOT_YET_VALID`.
async fn sign_custom_payout(
    daemon: &mut Daemon,
    request: CustomPayoutPsbtRequest,
) -> anyhow::Result<CustomPayoutPsbt> {
    for _ in 0..50 {
        match daemon.musig.sign_custom_payout_tx(request.clone()).await {
            Ok(response) => return Ok(response.into_inner()),
            Err(e)
                if rpc::error::detail(&e).is_some_and(|d| d.reason() == Reason::TxNotYetValid) =>
            {
                tokio::time::sleep(WALLET_POLL_PERIOD).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
    bail!("the chain engine never saw the Deposit Tx confirmed")
}

/// The seller force-closes: its daemon broadcasts the Swap Tx. The buyer's chain engine
/// sees it in a block, classifies it as the Swap Tx, and closes the buyer's trade with the
/// seller's key share revealed by the adaptor signature, so the buyer's wallet owns its payout.
async fn swap_on_chain(
    env: &mut TestEnv,
    seller: &mut Daemon,
    buyer: &mut Daemon,
    forced_close: CloseTradeRequest,
    buyer_payout: OutPoint,
) -> anyhow::Result<()> {
    let mut buyer_status = buyer
        .musig
        .subscribe_trade_chain_status(SubscribeTradeChainStatusRequest {
            trade_id: TRADE_ID.to_owned(),
        })
        .await?
        .into_inner();
    let forced = seller
        .musig
        .close_trade(forced_close.clone())
        .await?
        .into_inner();
    // A retried close (say, after a lost response or a failed broadcast) answers the same and
    // broadcasts again.
    let retried = seller.musig.close_trade(forced_close).await?.into_inner();
    assert_eq!(retried.swap_tx, forced.swap_tx);
    let swap_tx: Transaction = consensus::deserialize(
        &forced
            .swap_tx
            .context("a forced close returns the Swap Tx")?,
    )?;
    let swap_txid = swap_tx.compute_txid();
    env.bitcoin_core_rpc_client()?
        .get_mempool_entry(&swap_txid)
        .context("the seller's daemon broadcasts the Swap Tx")?;
    assert_prepared_rate(env, &swap_tx)?;
    let swap_block = env.mine_block()?;

    let status = next_chain_status_with(&mut buyer_status, "the Swap Tx", |s| {
        s.spends.iter().any(|spend| spend.spend_class == "Swap")
    })
    .await?;
    let swap = status
        .spends
        .iter()
        .find(|spend| spend.spend_class == "Swap")
        .context("found above")?;
    assert_eq!(swap.watched_output, "SellerPayout");
    assert_eq!(swap.tx_id, swap_txid.to_byte_array(), "the exact Swap Tx");

    let utxo = wait_for_utxo(buyer, buyer_payout).await?;
    assert_eq!(
        utxo.amount,
        (TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT).to_sat(),
        "the payout key was imported from the extracted share"
    );

    // A reorg of the Swap Tx after the buyer closed on it: the spend leaves the status, the
    // closed trade stays closed, and the Swap Tx back in a block is handled again without harm.
    let confirmed = |mut wallet: WalletClient<AuthChannel>| async move {
        anyhow::Ok(
            wallet
                .get_balance(GetBalanceRequest {})
                .await?
                .into_inner()
                .confirmed,
        )
    };
    let balance = confirmed(buyer.wallet.clone()).await?;
    let client = env.bitcoin_core_rpc_client()?;
    let has_swap = |s: &TradeChainStatus| s.spends.iter().any(|x| x.tx_id == swap.tx_id);
    client.invalidate_block(&swap_block)?;
    next_chain_status_with(&mut buyer_status, "the Swap Tx reorged out", |s| {
        !has_swap(s)
    })
    .await?;
    client.reconsider_block(&swap_block)?;
    next_chain_status_with(&mut buyer_status, "the Swap Tx back", has_swap).await?;
    // The driver ran on the restored Swap Tx and is still syncing: it reports a later tip, and
    // the buyer's balance is what it was, the payout counted once.
    env.mine_block()?;
    let tip = u32::try_from(env.block_count()?)?;
    next_chain_status_with(&mut buyer_status, "a tip after the reorg", |s| {
        s.tip_height == tip
    })
    .await?;
    wait_for("the buyer's balance as before the reorg", || {
        let wallet = buyer.wallet.clone();
        async move { Ok((confirmed(wallet).await? == balance).then_some(())) }
    })
    .await?;
    let utxo = wait_for_utxo(buyer, buyer_payout).await?;
    assert_eq!(
        utxo.amount,
        (TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT).to_sat()
    );
    Ok(())
}

/// The compact-filter wallet must follow a batch of 101 blocks mined at once, with a
/// payment to it in the first, after it synced. This shape never reproduced the reported halt,
/// and a halt that heals within the wait passes; the restart shape is the test after this one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cbf_wallet_follows_a_batch_of_101_blocks() -> anyhow::Result<()> {
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let dir = tempfile::tempdir()?;
    let mut daemon = Daemon::start_on_chain(&env, ChainSource::Cbf, dir.path(), false).await?;
    daemon.open_wallet().await?;
    let address = daemon.new_address().await?;
    env.fund_address(&address, FUNDING)?;
    env.mine_block()?;
    wait_for("the first payment to confirm", || {
        let mut wallet = daemon.wallet.clone();
        async move {
            let b = wallet.get_balance(GetBalanceRequest {}).await?.into_inner();
            Ok((b.confirmed == FUNDING.to_sat()).then_some(()))
        }
    })
    .await?;

    let address = daemon.new_address().await?;
    env.fund_address(&address, FUNDING)?;
    env.mine_blocks(101)?;
    wait_for("the payment in the batch to confirm", || {
        let mut wallet = daemon.wallet.clone();
        async move {
            let b = wallet.get_balance(GetBalanceRequest {}).await?.into_inner();
            Ok((b.confirmed == 2 * FUNDING.to_sat()).then_some(()))
        }
    })
    .await?;
    Ok(())
}

/// A compact block filter scanner whose scans wait to start while the test holds them, as behind
/// a slow peer. The sync that holds the wallet for its whole run is not held.
#[derive(Clone)]
struct HeldScanner {
    scanner: Arc<CBFScanner>,
    held: Arc<tokio::sync::watch::Sender<bool>>,
}

impl HeldScanner {
    fn new(scanner: CBFScanner) -> Self {
        Self {
            scanner: Arc::new(scanner),
            held: Arc::new(tokio::sync::watch::Sender::new(false)),
        }
    }

    fn hold(&self) {
        self.held.send_replace(true);
    }

    fn release(&self) {
        self.held.send_replace(false);
    }

    /// Whether a scan waits for the hold to end.
    fn waited_on(&self) -> bool {
        *self.held.borrow() && self.held.receiver_count() > 0
    }
}

impl ChainDataSource for HeldScanner {
    async fn sync(
        &self,
        wallets: Vec<&mut bdk_wallet::PersistedWallet<impl wallet::persisted::BMPWalletPersister>>,
    ) -> Result<(), wallet::error::ChainDataSourceError> {
        self.scanner.sync(wallets).await
    }
}

impl ScanSource for HeldScanner {
    async fn scan(
        &self,
        wallets: Vec<&mut bdk_wallet::Wallet>,
    ) -> (
        Vec<Vec<bdk_wallet::Update>>,
        Result<(), wallet::error::ChainDataSourceError>,
    ) {
        let mut held = self.held.subscribe();
        // The sender lives as long as `self`, so the wait cannot fail.
        let _ = held.wait_for(|held| !held).await;
        drop(held);
        self.scanner.scan(wallets).await
    }
}

/// While the wallet's scan waits, as behind a slow peer, wallet calls and a trade step go
/// through: the scan holds no wallet. Once the scan goes on, it finds a payment mined meanwhile.
/// Before the scan ran without the wallet, each call waited for the whole sync.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wallet_calls_and_a_trade_step_go_through_while_a_cbf_wallet_scan_waits()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let dir = tempfile::tempdir()?;
    let peer = env.p2p_socket_addr().context("bitcoind has no P2P port")?;
    let source = HeldScanner::new(CBFScanner::from_hostnames(&[peer.to_string()])?);
    let mut daemon = Daemon::start_on(&env, source.clone(), dir.path(), None).await?;
    daemon.open_wallet().await?;
    let address = daemon.new_address().await?;
    env.fund_address(&address, FUNDING)?;
    env.mine_block()?;
    wait_for_free_balance(&mut daemon, FUNDING).await?;

    source.hold();
    wait_for("a scan to wait for the hold", || {
        let waited_on = source.waited_on();
        async move { Ok(waited_on.then_some(())) }
    })
    .await?;
    let calls = async {
        let address = daemon.new_address().await?;
        daemon.balance().await?;
        daemon
            .musig
            .init_trade(init_request(SETUP_ID, Role::SellerAsMaker))
            .await?;
        anyhow::Ok(address)
    };
    let address = tokio::time::timeout(Duration::from_secs(5), calls)
        .await
        .context("a call waited for the scan")??;
    env.fund_address(&address, FUNDING)?;
    env.mine_block()?;
    source.release();
    wait_for("the payment mined during the scan to confirm", || {
        let mut wallet = daemon.wallet.clone();
        async move {
            let b = wallet.get_balance(GetBalanceRequest {}).await?.into_inner();
            Ok((b.confirmed == 2 * FUNDING.to_sat()).then_some(()))
        }
    })
    .await?;
    Ok(())
}

/// The shape of the reported halt: the wallet's daemon is down while a batch of 101 blocks
/// with a payment to it is mined, and the restarted daemon on the same wallet syncs them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cbf_wallet_down_while_101_blocks_are_mined_syncs_them_after_a_restart()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CompactFilters)?;
    let address = t.start(&env, Side::Seller).await?.new_address().await?;
    env.fund_address(&address, FUNDING)?;
    env.mine_block()?;
    wait_for_free_balance(t.daemon(Side::Seller)?, FUNDING).await?;

    let address = t.daemon(Side::Seller)?.new_address().await?;
    t.kill(Side::Seller);
    env.fund_address(&address, FUNDING)?;
    env.mine_blocks(101)?;
    let daemon = t.start(&env, Side::Seller).await?;
    wait_for_free_balance(daemon, FUNDING * 2).await?;
    // The halt the report names would heal at the next poll and still pass the wait above: no
    // sync of the restarted daemon may have ended in it. A node that halts after its last filter
    // fails the sync as one that did not end on the shutdown instead, so that text fails the
    // test too. The first daemon's log is left out: while the test mines 101 blocks live, the
    // node's filter index lags its tip, the node drops the peer and one sync halts, which the
    // next poll heals. The restarted daemon starts after the filter index caught up.
    let mut logs: Vec<(u32, std::path::PathBuf)> = Vec::new();
    for file in std::fs::read_dir(t.dirs[Side::Seller as usize].path())? {
        let path = file?.path();
        let start = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| {
                name.strip_prefix("musigd-")?
                    .strip_suffix(".log")?
                    .parse()
                    .ok()
            });
        if let Some(start) = start {
            logs.push((start, path));
        }
    }
    // Starts are numbered in order, so the restarted daemon has the highest number.
    let (_, restarted) = logs
        .iter()
        .max()
        .context("the restarted daemon has no log")?;
    ensure!(
        logs.len() == 2,
        "expected the two logs of the seller, got {logs:?}"
    );
    let log = std::fs::read_to_string(restarted)?;
    for halt in [
        "stopped before producing updates",
        "did not end on the shutdown",
    ] {
        ensure!(
            !log.contains(halt),
            "{} has a halted sync: {halt}",
            restarted.display()
        );
    }
    Ok(())
}

/// A trade on two musigd processes, each killed (SIGKILL) and started again at every stored phase
/// of the trade (ADR-0004): a setup is aborted, a signed trade goes on from its store, and
/// the chain engine watches it again, also for blocks mined while the daemon was down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trade_goes_on_across_kills_of_both_daemons() -> anyhow::Result<()> {
    let _watchdog = watchdog();
    trade_across_kills(Ending::Cooperative, EngineOn::CoreRpc).await
}

/// As above, with no Bitcoin Core RPC to reach: musigd's default chain engine, on compact block
/// filters, sees the trade and sends its txs through the P2P port only (ADR-0005 D3 (a)).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trade_goes_on_across_kills_of_both_daemons_on_compact_block_filters_only()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    trade_across_kills(Ending::Cooperative, EngineOn::CompactFilters).await
}

/// As above, but the seller force-closes while the buyer's daemon is down, and the Swap Tx is
/// mined before either daemon is back: the buyer's restarted daemon closes on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swap_tx_mined_while_the_buyers_daemon_is_down_closes_its_trade_after_a_restart()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    trade_across_kills(Ending::SwapOnChain, EngineOn::CoreRpc).await
}

/// As above, on compact block filters only: the seller's forced close goes out over P2P, and the
/// buyer's restarted daemon finds the Swap Tx by filter and extracts the adaptor from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swap_tx_mined_while_the_buyers_daemon_is_down_closes_its_trade_on_compact_block_filters()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    trade_across_kills(Ending::SwapOnChain, EngineOn::CompactFilters).await
}

/// As above, with the node's RPC reachable but no `--chain-watch`, the regtest default: the
/// node takes the sends, and the engine on compact block filters still finds the Swap Tx.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swap_tx_mined_while_the_buyers_daemon_is_down_closes_its_trade_on_filters_beside_core()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    trade_across_kills(Ending::SwapOnChain, EngineOn::CompactFiltersBesideCore).await
}

/// `GetPartialSignatures` in setup mode and `SignDepositTx`, repeated on daemons that were killed
/// with the Deposit Tx in the mempool and again with it confirmed: a restart forgets the stored
/// answers, so each call runs again on the restored trade. `SignDepositTx` answers the maker its
/// first PSBT. The taker's is its first one with the maker's signatures added, which its daemon
/// stored before `PublishDepositTx` answered. [`assert_signatures_kept_since_setup`] has the
/// differences in `GetPartialSignatures`. The trade commits nothing, and the node takes no tx but
/// the Deposit Tx.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn setup_calls_repeated_after_a_kill_past_the_publish_sign_the_same_and_send_no_new_tx()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    repeat_setup_calls_past_the_publish(Side::Seller).await
}

/// The same with the buyer as the maker and the seller as the taker, which publishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn setup_calls_of_a_seller_taker_repeated_after_a_kill_past_the_publish_sign_the_same()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    repeat_setup_calls_past_the_publish(Side::Buyer).await
}

async fn repeat_setup_calls_past_the_publish(maker: Side) -> anyhow::Result<()> {
    use Side::{Buyer, Seller};
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    let signed = trade_to_published_deposit(&mut env, &mut t, maker).await?;
    let deposit_txid: Txid = signed.txids.deposit_tx_id.parse()?;
    let rpc = env.bitcoin_core_rpc_client()?;
    let sellers_first = &signed.setup_calls[Seller as usize].partial_sigs;
    let makers_psbt = Psbt::deserialize(&signed.makers_deposit_psbt().deposit_psbt)?;
    for deposit in ["published", "confirmed"] {
        let mempool = if deposit == "confirmed" {
            env.mine_block()?;
            vec![]
        } else {
            vec![deposit_txid]
        };
        t.kill_and_restart_both(&env, TRADE_ID).await?;
        for side in [Buyer, Seller] {
            let what = format!("{side:?}, {maker:?} as maker, the deposit {deposit}");
            let calls = &signed.setup_calls[side as usize];
            let daemon = t.daemon(side)?;
            let before = settled_status(daemon, &env, TRADE_ID).await?;
            assert_eq!(before.state, "Deposit", "{what}");
            assert_signatures_kept_since_setup(
                daemon,
                side,
                calls.partial_sigs_request.clone(),
                &calls.partial_sigs,
                sellers_first,
                &what,
            )
            .await?;
            let mut expected = calls.deposit_psbt.clone();
            if side != maker {
                let mut psbt = Psbt::deserialize(&expected.deposit_psbt)?;
                psbt.combine(makers_psbt.clone())?;
                expected.deposit_psbt = psbt.serialize();
            }
            let again = sign_deposit(daemon, calls.sign_request.clone()).await?;
            assert_eq!(again, expected, "{what}: a repeated SignDepositTx");
            // Read once the daemon acted on the tip. An equal status means no new commit of the
            // trade, and the mempool shows what the node took. A tx that is only queued goes out
            // at the next block or start, so the second round shows one of the first round.
            let after = settled_status(daemon, &env, TRADE_ID).await?;
            assert_eq!(after, before, "{what}");
            assert_eq!(rpc.get_raw_mempool()?, mempool, "{what}: the mempool");
        }
    }
    // Each wallet still holds the trade's Redirect reserve, once, after the repeats.
    for side in [Buyer, Seller] {
        kill_holding(&mut t, side, Some(deposit_txid))?;
    }
    Ok(())
}

/// The two traders' daemons, each with a temporary directory holding its data and wallet
/// directories and its logs.
struct Traders {
    dirs: [tempfile::TempDir; 2],
    engine_on: EngineOn,
    seller: Option<Daemon>,
    buyer: Option<Daemon>,
    /// What no musigd log may hold: the wallet password and the node's RPC password, which
    /// each daemon reads from its credentials file.
    secrets: Vec<String>,
}

/// Prints the end of every musigd log before the directories go. The test harness shows the
/// output of a failed test only, so a failure keeps its evidence and a pass prints nothing.
/// A test then fails if a log holds one of [`Traders::secrets`] (INV-0004-18), so that every
/// e2e test is scanned. A log that answered no request or cannot be read is a warning only: a
/// test that returned an error, as on a start that timed out, keeps that error.
/// `trade_across_kills` also scans for the key shares it holds, and fails on either.
impl Drop for Traders {
    fn drop(&mut self) {
        // Killed first, so that each log is complete.
        self.kill(Side::Seller);
        self.kill(Side::Buyer);
        self.print_log_tails();
        if std::thread::panicking() {
            return;
        }
        if let Err(e) = scan_logs_for_secrets(&self.dirs, &self.secrets) {
            match e.downcast_ref::<LogScanFailure>() {
                Some(failure @ LogScanFailure::Secret(_)) => panic!("{failure}"),
                _ => eprintln!("warning: the musigd logs were not all scanned: {e:#}"),
            }
        }
    }
}

impl Traders {
    fn print_log_tails(&self) {
        for dir in &self.dirs {
            let Ok(files) = std::fs::read_dir(dir.path()) else {
                continue;
            };
            let mut logs: Vec<_> = files
                .filter_map(|file| Some(file.ok()?.path()))
                .filter(|path| path.extension().is_some_and(|e| e == "log"))
                .collect();
            logs.sort();
            for path in logs {
                let Ok(log) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let lines: Vec<&str> = log.lines().collect();
                let tail = &lines[lines.len().saturating_sub(LOG_TAIL_LINES)..];
                eprintln!(
                    "--- last lines of {} ---\n{}",
                    path.display(),
                    tail.join("\n")
                );
            }
        }
    }
}

/// One of [`Traders`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Seller,
    Buyer,
}

impl Side {
    const fn peer(self) -> Self {
        match self {
            Self::Seller => Self::Buyer,
            Self::Buyer => Self::Seller,
        }
    }
}

impl Traders {
    fn new(engine_on: EngineOn) -> anyhow::Result<Self> {
        let dirs = [tempfile::tempdir()?, tempfile::tempdir()?];
        for dir in &dirs {
            std::fs::create_dir(dir.path().join("wallet"))?;
        }
        Ok(Self {
            dirs,
            engine_on,
            seller: None,
            buyer: None,
            secrets: vec![PASSWORD.to_owned()],
        })
    }

    fn daemon(&mut self, side: Side) -> anyhow::Result<&mut Daemon> {
        match side {
            Side::Seller => self.seller.as_mut(),
            Side::Buyer => self.buyer.as_mut(),
        }
        .with_context(|| format!("the {side:?} daemon is down"))
    }

    fn kill(&mut self, side: Side) {
        let daemon = match side {
            Side::Seller => self.seller.take(),
            Side::Buyer => self.buyer.take(),
        };
        drop(daemon);
    }

    /// Starts the daemon of `side` and opens its wallet. Its trade calls are `UNAVAILABLE`
    /// until then, as the trade store opens with the wallet (INV-0004-19).
    async fn start(&mut self, env: &TestEnv, side: Side) -> anyhow::Result<&mut Daemon> {
        let dir = self.dirs[side as usize].path().to_owned();
        let rpc_password = env.bitcoin_rpc_password().to_owned();
        if !self.secrets.contains(&rpc_password) {
            self.secrets.push(rpc_password);
        }
        let mut daemon = Daemon::musigd(env, &dir, self.engine_on).await?;
        let locked = trade_status(&mut daemon, TRADE_ID)
            .await
            .expect_err("the trade store is locked until the wallet is open");
        assert_reason(&locked, Reason::StoreLocked);
        daemon.open_wallet().await?;
        match side {
            Side::Seller => self.seller = Some(daemon),
            Side::Buyer => self.buyer = Some(daemon),
        }
        self.daemon(side)
    }

    /// Kills both daemons and starts them again: the status of `trade_id` on each is as before,
    /// once the daemon's chain view is back, from which `depositTimeout` and `swapDueTip` follow.
    /// "Before" is the status once the daemon acted on the node's tip ([`settled_status`]): a
    /// status read earlier may predate a commit the daemon makes before the kill.
    async fn kill_and_restart_both(&mut self, env: &TestEnv, trade_id: &str) -> anyhow::Result<()> {
        self.kill_and_restart_both_but(env, trade_id, None).await
    }

    /// As [`Self::kill_and_restart_both`], except for `warningObligationsEnded` of
    /// `memory_alert_of`, whose chain status has an alert the daemon keeps in memory only (an
    /// outbox drop), which the restart ends. The caller asserts that field itself.
    async fn kill_and_restart_both_but(
        &mut self,
        env: &TestEnv,
        trade_id: &str,
        memory_alert_of: Option<Side>,
    ) -> anyhow::Result<()> {
        for side in [Side::Seller, Side::Buyer] {
            let compared = |mut s: TradeStatus| {
                if memory_alert_of == Some(side) {
                    s.warning_obligations_ended = false;
                }
                s
            };
            let before = compared(settled_status(self.daemon(side)?, env, trade_id).await?);
            self.kill(side);
            let daemon = self.start(env, side).await?;
            let start = Instant::now();
            let mut after = compared(trade_status(daemon, trade_id).await?);
            // What the store holds is back at once.
            let stored = |s: &TradeStatus| {
                (
                    s.status.clone(),
                    s.state.clone(),
                    s.error_state.clone(),
                    s.state_seq,
                    s.deposit_deadline,
                )
            };
            assert_eq!(
                stored(&after),
                stored(&before),
                "{side:?}: {trade_id} as stored"
            );
            while after != before && start.elapsed() < wait_timeout() {
                tokio::time::sleep(WALLET_POLL_PERIOD).await;
                after = compared(trade_status(daemon, trade_id).await?);
            }
            assert_eq!(after, before, "{side:?}: {trade_id} as before the kill");
        }
        Ok(())
    }
}

/// The status of `trade_id` once `daemon` acted on the node's tip. Its driver publishes a chain
/// status and then acts on it, committing what the trade records, in the same sync. So: a chain
/// status at the node's tip, the end of the sync that acted on it, and the same status after the
/// end of one more sync, which shows that nothing was left to commit.
async fn settled_status(
    daemon: &mut Daemon,
    env: &TestEnv,
    trade_id: &str,
) -> anyhow::Result<TradeStatus> {
    let tip = u32::try_from(env.block_count()?)?;
    let request = SubscribeTradeChainStatusRequest {
        trade_id: trade_id.to_owned(),
    };
    match daemon.musig.subscribe_trade_chain_status(request).await {
        Ok(stream) => {
            next_chain_status_with(
                &mut stream.into_inner(),
                &format!("{trade_id} synced to {tip}"),
                |s| s.tip_height >= tip,
            )
            .await?;
        }
        // No deposit to watch yet, so no chain view either.
        Err(e) if e.message().contains("no deposit to watch yet") => {}
        Err(e) => return Err(e.into()),
    }
    let start = Instant::now();
    daemon.wait_for_sync_end().await?;
    let mut status = trade_status(daemon, trade_id).await?;
    loop {
        daemon.wait_for_sync_end().await?;
        let next = trade_status(daemon, trade_id).await?;
        if next == status {
            return Ok(status);
        }
        ensure!(
            start.elapsed() < wait_timeout(),
            "{trade_id} never settled: {next:?}"
        );
        status = next;
    }
}

async fn trade_status(daemon: &mut Daemon, trade_id: &str) -> Result<TradeStatus, tonic::Status> {
    Ok(daemon
        .musig
        .get_trade_status(GetTradeStatusRequest {
            trade_id: trade_id.to_owned(),
        })
        .await?
        .into_inner())
}

/// Waits for the wallet of `daemon` to hold `confirmed` and lock nothing.
async fn wait_for_free_balance(daemon: &mut Daemon, confirmed: Amount) -> anyhow::Result<()> {
    wait_for("the wallet's coins to be confirmed and free", || {
        let mut wallet = daemon.wallet.clone();
        async move {
            let b = wallet.get_balance(GetBalanceRequest {}).await?.into_inner();
            Ok((b.confirmed == confirmed.to_sat() && b.locked == 0).then_some(()))
        }
    })
    .await
}

#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, best read top to bottom"
)]
async fn trade_across_kills(ending: Ending, engine_on: EngineOn) -> anyhow::Result<()> {
    use Side::{Buyer, Seller};
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(engine_on)?;
    for side in [Seller, Buyer] {
        let address = t.start(&env, side).await?.new_address().await?;
        env.fund_address(&address, FUNDING)?;
    }
    env.mine_block()?;
    for side in [Seller, Buyer] {
        wait_for_free_balance(t.daemon(side)?, FUNDING).await?;
    }
    let trade_fee_receiver = ReceiverAddressAndAmount {
        address: env.new_address()?.to_string(),
        amount: TRADE_FEE.to_sat(),
    };

    // --- A setup killed after GetNonceShares is aborted, and its coins are released ---
    let seller_keys = t
        .daemon(Seller)?
        .musig
        .init_trade(init_request(SETUP_ID, Role::SellerAsMaker));
    let seller_keys = seller_keys.await?.into_inner();
    let buyer_keys = t
        .daemon(Buyer)?
        .musig
        .init_trade(init_request(SETUP_ID, Role::BuyerAsTaker));
    let buyer_keys = buyer_keys.await?.into_inner();
    for (side, peers_keys) in [(Seller, &buyer_keys), (Buyer, &seller_keys)] {
        let request = NonceSharesRequest {
            trade_id: SETUP_ID.to_owned(),
            ..nonce_shares_request(peers_keys, &trade_fee_receiver)
        };
        let daemon = t.daemon(side)?;
        daemon.musig.get_nonce_shares(request).await?;
        assert_eq!(daemon.balance().await?.locked, FUNDING.to_sat(), "{side:?}");
        assert_eq!(trade_status(daemon, SETUP_ID).await?.status, "setup");
        t.kill(side);
        let daemon = t.start(&env, side).await?;
        let status = trade_status(daemon, SETUP_ID).await?;
        assert_eq!((status.status.as_str(), status.state_seq), ("aborted", 0));
        let err = daemon
            .musig
            .init_trade(init_request(SETUP_ID, Role::SellerAsMaker))
            .await
            .expect_err("an aborted trade id is not reused");
        assert_reason(&err, Reason::SetupAborted);
        let err = daemon
            .musig
            .get_nonce_shares(NonceSharesRequest {
                trade_id: SETUP_ID.to_owned(),
                ..nonce_shares_request(peers_keys, &trade_fee_receiver)
            })
            .await
            .expect_err("an aborted trade goes no further");
        assert_reason(&err, Reason::SetupAborted);
        wait_for_free_balance(daemon, FUNDING).await?;
    }

    // --- The trade up to SignDepositTx, killed: it goes on from its store ---
    // With negotiated rates: the records keep the agreement, so every restart below
    // loads it with the trade.
    for side in [Seller, Buyer] {
        push_estimate(t.daemon(side)?).await?;
    }
    let buyer_keys = t.daemon(Buyer)?.musig.init_trade(taker_init(TRADE_ID));
    let buyer_keys = buyer_keys.await?.into_inner();
    let seller_keys = t
        .daemon(Seller)?
        .musig
        .init_trade(maker_init(TRADE_ID, &buyer_keys));
    let seller_keys = seller_keys.await?.into_inner();
    assert_agreed_rates(&seller_keys);
    let seller_nonces = t
        .daemon(Seller)?
        .musig
        .get_nonce_shares(nonce_shares_request(&buyer_keys, &trade_fee_receiver))
        .await?
        .into_inner();
    let buyer_nonces = t
        .daemon(Buyer)?
        .musig
        .get_nonce_shares(nonce_shares_request(&seller_keys, &trade_fee_receiver))
        .await?
        .into_inner();
    let redirection_receivers: Vec<ReceiverAddressAndAmount> =
        Receiver::compute_receivers_from_shares(
            vec![(env.new_address()?, 1.0)],
            seller_nonces.redirection_amount_msat,
            PREPARED_TX_FEE_RATE,
        )
        .context("no redirection receivers")?
        .iter()
        .map(|r| ReceiverAddressAndAmount {
            address: r.address.to_string(),
            amount: r.amount.to_sat(),
        })
        .collect();
    let partial_sigs_request = |peers_nonce_shares: &NonceSharesMessage| PartialSignaturesRequest {
        trade_id: TRADE_ID.to_owned(),
        peers_nonce_shares: Some(peers_nonce_shares.clone()),
        redirection_receivers: redirection_receivers.clone(),
        buyer_ready_to_release: false,
    };
    let seller_sigs = t
        .daemon(Seller)?
        .musig
        .get_partial_signatures(partial_sigs_request(&buyer_nonces))
        .await?
        .into_inner();
    let buyer_sigs = t
        .daemon(Buyer)?
        .musig
        .get_partial_signatures(partial_sigs_request(&seller_nonces))
        .await?
        .into_inner();
    let sign_request = |peers: &PartialSignaturesMessage| DepositTxSignatureRequest {
        trade_id: TRADE_ID.to_owned(),
        peers_partial_signatures: Some(peers.clone()),
    };
    let seller_deposit_psbt = sign_deposit(t.daemon(Seller)?, sign_request(&buyer_sigs)).await?;
    let buyer_deposit_psbt = sign_deposit(t.daemon(Buyer)?, sign_request(&seller_sigs)).await?;
    let seller_status = trade_status(t.daemon(Seller)?, TRADE_ID).await?;
    assert_eq!(seller_status.status, "live");
    assert_eq!(seller_status.state, "Deposit");
    assert!(seller_status.state_seq >= 1);
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    // The funding coins are still reserved, and both retried calls answer the same signatures.
    // SignDepositTx is the first one, as GetPartialSignatures builds and stores again what a
    // restore may have lost.
    for (side, inputs, peers_nonces, first_sigs, peers_sigs, psbt) in [
        (
            Seller,
            half_psbt_inputs(&seller_nonces)?,
            &buyer_nonces,
            &seller_sigs,
            &buyer_sigs,
            &seller_deposit_psbt,
        ),
        (
            Buyer,
            half_psbt_inputs(&buyer_nonces)?,
            &seller_nonces,
            &buyer_sigs,
            &seller_sigs,
            &buyer_deposit_psbt,
        ),
    ] {
        let daemon = t.daemon(side)?;
        wait_for("the wallet to sync after the restart", || {
            let mut wallet = daemon.wallet.clone();
            async move {
                let b = wallet.get_balance(GetBalanceRequest {}).await?.into_inner();
                Ok((b.locked > 0).then_some(()))
            }
        })
        .await?;
        assert_reserved(daemon, &inputs, &format!("{side:?}")).await?;
        let again = sign_deposit(daemon, sign_request(peers_sigs)).await?;
        assert_eq!(
            &again, psbt,
            "{side:?}: a retried SignDepositTx after a kill"
        );
        assert_signatures_kept_since_setup(
            daemon,
            side,
            partial_sigs_request(peers_nonces),
            first_sigs,
            &seller_sigs,
            &format!("{side:?} after a kill in Deposit"),
        )
        .await?;
    }

    // --- PublishDepositTx on the restarted taker; the deposit is mined while both are down ---
    let deposit_txid: Txid = seller_sigs
        .contractual_tx_ids
        .as_ref()
        .context("missing contractual txids")?
        .deposit_tx_id
        .parse()?;
    t.daemon(Buyer)?
        .musig
        .publish_deposit_tx(PublishDepositTxRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_deposit_psbt: Some(seller_deposit_psbt),
        })
        .await?;
    let rpc = env.bitcoin_core_rpc_client()?;
    wait_for("deposit tx in the mempool", || {
        let found = rpc.get_mempool_entry(&deposit_txid).is_ok();
        async move { Ok(found.then_some(())) }
    })
    .await?;
    t.kill(Seller);
    t.kill(Buyer);
    // Two blocks, so that the deposit is below the tip a restarted engine starts from.
    env.mine_blocks(2)?;
    for side in [Seller, Buyer] {
        // The restarted engine watches the trade from below its own base height, so it
        // finds the deposit in the block mined while the daemon was down.
        let daemon = t.start(&env, side).await?;
        let mut statuses = daemon
            .musig
            .subscribe_trade_chain_status(SubscribeTradeChainStatusRequest {
                trade_id: TRADE_ID.to_owned(),
            })
            .await?
            .into_inner();
        let status = next_chain_status_with(&mut statuses, "the deposit, confirmed", |s| {
            s.deposit_confirmations >= 1
        })
        .await?;
        assert_eq!(status.deposit_tx_id, deposit_txid.to_byte_array());
        assert!(status.alerts.is_empty(), "{side:?}: {:?}", status.alerts);
    }
    let deposit_tx: Transaction =
        consensus::deserialize(&rpc.get_raw_transaction_info(&deposit_txid, None)?.hex)?;
    // The negotiated deposit rate, which the records kept across the kills.
    assert_deposit_rate(&env, &deposit_tx)?;
    let payout = |value: Amount| {
        let vout = deposit_tx.output.iter().position(|o| o.value == value)?;
        Some(OutPoint::new(deposit_txid, u32::try_from(vout).ok()?))
    };
    let buyer_payout = payout(TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT).context("no buyer payout")?;
    let seller_payout = payout(SELLERS_SECURITY_DEPOSIT).context("no seller payout")?;

    // --- Message E: the buyer releases its Swap Tx partial signature, then both are killed ---
    let buyer_release = t
        .daemon(Buyer)?
        .musig
        .get_partial_signatures(PartialSignaturesRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_nonce_shares: None,
            redirection_receivers: vec![],
            buyer_ready_to_release: true,
        })
        .await?
        .into_inner();
    t.daemon(Seller)?
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: buyer_release
                .swap_tx_input_partial_signature
                .clone()
                .context("buyer must release swap sig")?,
            seller_ready_to_release: false,
        })
        .await?;
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    for side in [Seller, Buyer] {
        let status = trade_status(t.daemon(side)?, TRADE_ID).await?;
        assert_eq!(status.state, "BuyerReadyToRelease", "{side:?}");
    }
    // The call that hands over the buyer's Swap Tx partial signature gives the same answer
    // after a kill: the restored context signs its stored message only (INV-0004-03).
    let again = t
        .daemon(Buyer)?
        .musig
        .get_partial_signatures(PartialSignaturesRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_nonce_shares: None,
            redirection_receivers: vec![],
            buyer_ready_to_release: true,
        })
        .await?
        .into_inner();
    assert_eq!(
        again, buyer_release,
        "a retried release of message E after a kill"
    );
    // A setup-mode call gets the setup answer, by the request and not by the trade's state: the
    // released signature goes out with a release-mode call only.
    assert_signatures_kept_since_setup(
        t.daemon(Buyer)?,
        Buyer,
        partial_sigs_request(&seller_nonces),
        &buyer_sigs,
        &seller_sigs,
        "Buyer after a kill in BuyerReadyToRelease",
    )
    .await?;
    let close_request = |peers_prv_key_share: Option<Vec<u8>>| CloseTradeRequest {
        trade_id: TRADE_ID.to_owned(),
        my_output_peers_prv_key_share: peers_prv_key_share,
        swap_tx: None,
        penalty_tx_fee_rate: None,
    };

    // --- Message F: the seller's key share, answered the same after a kill ---
    let release_request = SwapTxSignatureRequest {
        trade_id: TRADE_ID.to_owned(),
        swap_tx_input_peers_partial_signature: vec![],
        seller_ready_to_release: true,
    };
    let seller_release = t
        .daemon(Seller)?
        .musig
        .sign_swap_tx(release_request.clone())
        .await?
        .into_inner();
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    assert_eq!(
        trade_status(t.daemon(Seller)?, TRADE_ID).await?.state,
        "SellerReadyToRelease"
    );
    let again = t
        .daemon(Seller)?
        .musig
        .sign_swap_tx(release_request)
        .await?
        .into_inner();
    assert_eq!(again, seller_release, "a retried release after a kill");
    // Zone A of ADR-0002 D4: F at h_D + 1, before the cutoff h_D + 3, so the Swap Tx is due at
    // h_D + 2 only, and no block may come before G. The retried release kept t_F.
    let released_at = u32::try_from(env.block_count()?)?;
    let regtest = protocol::timelocks::profile(Network::Regtest);
    let deposit_height = released_at - 1;
    assert!(
        released_at
            < regtest
                .timing
                .swap_cutoff(&regtest.timelocks, deposit_height)
    );
    assert_eq!(
        trade_status(t.daemon(Seller)?, TRADE_ID)
            .await?
            .swap_due_tip,
        released_at + 1
    );

    if ending == Ending::SwapOnChain {
        t.kill(Buyer);
        // The seller force-closes after message F, as when message G never comes.
        let forced = t
            .daemon(Seller)?
            .musig
            .close_trade(close_request(None))
            .await?
            .into_inner();
        let swap_tx: Transaction = consensus::deserialize(
            &forced
                .swap_tx
                .context("a forced close returns the Swap Tx")?,
        )?;
        let swap_txid = swap_tx.compute_txid();
        wait_for("the Swap Tx in the mempool", || {
            let found = rpc.get_mempool_entry(&swap_txid).is_ok();
            async move { Ok(found.then_some(())) }
        })
        .await?;
        // The prepared rate the restarted daemons agreed, as the deposit rate above.
        assert_prepared_rate(&env, &swap_tx)?;
        t.kill(Seller);
        env.mine_blocks(2)?;
        let buyer = t.start(&env, Buyer).await?;
        let utxo = wait_for_utxo(buyer, buyer_payout).await?;
        assert_eq!(
            utxo.amount,
            (TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT).to_sat(),
            "the restarted buyer's daemon closed on the Swap Tx and imported its payout key"
        );
        let status = wait_for("the buyer's trade closed", || {
            let mut buyer = buyer.musig.clone();
            async move {
                let status = buyer
                    .get_trade_status(GetTradeStatusRequest {
                        trade_id: TRADE_ID.to_owned(),
                    })
                    .await?
                    .into_inner();
                Ok((status.state == "TradeClosed:Forced").then_some(status))
            }
        })
        .await?;
        t.kill(Buyer);
        let after = trade_status(t.start(&env, Buyer).await?, TRADE_ID).await?;
        assert_eq!(after, status, "the close survives a kill");
        let seller = trade_status(t.start(&env, Seller).await?, TRADE_ID).await?;
        assert_eq!(seller.state, "TradeClosed:Forced");
        return Ok(());
    }

    // --- Message G and both closes, then both are killed ---
    let buyer_close = t
        .daemon(Buyer)?
        .musig
        .close_trade(close_request(
            seller_release.peer_output_prv_key_share.clone(),
        ))
        .await?
        .into_inner();
    let seller_close = t
        .daemon(Seller)?
        .musig
        .close_trade(close_request(buyer_close.peer_output_prv_key_share.clone()))
        .await?
        .into_inner();
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    for (side, payout, value) in [
        (Seller, seller_payout, SELLERS_SECURITY_DEPOSIT),
        (Buyer, buyer_payout, TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT),
    ] {
        let daemon = t.daemon(side)?;
        let status = trade_status(daemon, TRADE_ID).await?;
        assert_eq!(status.state, "TradeClosed:Cooperative", "{side:?}");
        let utxo = wait_for_utxo(daemon, payout).await?;
        assert_eq!(utxo.amount, value.to_sat(), "{side:?} payout after a kill");
    }
    // The cooperative close met the seller's obligation: its daemon sent no Swap Tx.
    acted_on_tip(t.daemon(Seller)?, &env).await?;
    assert!(
        mempool_spend_of(&env, seller_payout)?.is_none(),
        "no Swap Tx after a cooperative close"
    );
    assert_eq!(
        trade_status(t.daemon(Seller)?, TRADE_ID)
            .await?
            .swap_due_tip,
        0
    );
    // INV-0003-11 (1): with the peer's key share, each chain driver releases its trader's
    // Redirect reserve at its next sync, and no coin of either wallet stays locked.
    for side in [Seller, Buyer] {
        let daemon = t.daemon(side)?;
        wait_for(&format!("{side:?}: no coin locked after the close"), || {
            let mut wallet = daemon.wallet.clone();
            async move {
                let b = wallet.get_balance(GetBalanceRequest {}).await?.into_inner();
                Ok((b.locked == 0).then_some(()))
            }
        })
        .await?;
    }
    // Both closes, retried with the same input after the kill, answer as before.
    let buyer_again = t
        .daemon(Buyer)?
        .musig
        .close_trade(close_request(
            seller_release.peer_output_prv_key_share.clone(),
        ))
        .await?
        .into_inner();
    assert_eq!(
        buyer_again, buyer_close,
        "a retried buyer close after a kill"
    );
    let seller_again = t
        .daemon(Seller)?
        .musig
        .close_trade(close_request(buyer_close.peer_output_prv_key_share.clone()))
        .await?
        .into_inner();
    assert_eq!(
        seller_again, seller_close,
        "a retried seller close after a kill"
    );

    // The cooperative close put nothing on chain, so the reloaded closed trades
    // read false while both payouts are unspent, also more than FINAL_DEPTH blocks on.
    let both = [Seller, Buyer];
    assert_obligations_ended(&mut t, &env, &both, false, "both payouts unspent").await?;
    for _ in 0..=protocol::chain_watch::FINAL_DEPTH {
        mine_exactly(&env, &[])?;
    }
    let when = "both payouts unspent FINAL_DEPTH + 1 blocks on";
    assert_obligations_ended(&mut t, &env, &both, false, when).await?;
    // The reloaded seller's wallet spends SP on the key path, the seller's payout
    // sweep. Each reloaded trade, the buyer's one that reads it with the seller's share of BP
    // it holds included, reads the end of the Warning obligations once the sweep is final.
    claim_payout(
        &mut env,
        t.daemon(Seller)?,
        seller_payout,
        SELLERS_SECURITY_DEPOSIT,
    )
    .await?;
    let sweep_height = env.block_count()?;
    assert_obligations_end_once_final(&mut t, &env, &both).await?;
    deep_reorg_of_a_final_sweep(&mut t, &env, sweep_height).await?;

    // INV-0004-18: no daemon log of the whole run holds the wallet password or a key share, in
    // hex or as the JSON array of numbers that an unredacted bytes field is logged as. Messages
    // are logged as pretty JSON, so the scan runs on the log without its whitespace.
    let shares: Vec<Vec<u8>> = [
        &seller_release.peer_output_prv_key_share,
        &buyer_close.peer_output_prv_key_share,
    ]
    .into_iter()
    .flatten()
    .cloned()
    .collect();
    assert_eq!(shares.len(), 2, "both shares were released");
    let needles: Vec<String> = shares
        .iter()
        .flat_map(|share| {
            let numbers: Vec<String> = share.iter().map(u8::to_string).collect();
            [
                share.to_lower_hex_string(),
                format!("[{}]", numbers.join(",")),
            ]
        })
        .chain([PASSWORD.to_owned()])
        .collect();
    let (logs, all_logs) = scan_logs_for_secrets(&t.dirs, &needles)?;
    // The positive control: the shares went through the logged requests and responses, as
    // redacted fields.
    for field in ["myOutputPeersPrvKeyShare", "peerOutputPrvKeyShare"] {
        assert!(
            all_logs.contains(&format!("\"{field}\":\"<redacted>\"")),
            "no logged message carries {field}"
        );
    }
    assert!(logs >= 2, "the logs of both daemons were read");
    Ok(())
}

/// INV-0004-18 over the musigd logs in `dirs`: fails if one holds a needle (a password,
/// a key share in each of its logged forms), or none answered a request, which would make the
/// scan vacuous. Returns how many logs it read and their text without whitespace, as messages
/// are logged as pretty JSON and the scan runs on the log without it.
fn scan_logs_for_secrets(
    dirs: &[tempfile::TempDir],
    needles: &[String],
) -> anyhow::Result<(usize, String)> {
    let mut logs = 0;
    let mut all_logs = String::new();
    for dir in dirs {
        for file in std::fs::read_dir(dir.path())? {
            let path = file?.path();
            if !path.to_string_lossy().ends_with(".log") {
                continue;
            }
            logs += 1;
            let log: String = std::fs::read_to_string(&path)?
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            if !log.contains("Sendingresponse") {
                return Err(LogScanFailure::NoResponse(path).into());
            }
            if needles.iter().any(|needle| log.contains(needle.as_str())) {
                return Err(LogScanFailure::Secret(path).into());
            }
            all_logs.push_str(&log);
        }
    }
    Ok((logs, all_logs))
}

/// A musigd log that fails [`scan_logs_for_secrets`], as distinct from one it cannot read.
#[derive(Debug)]
enum LogScanFailure {
    /// It holds a password or a key share.
    Secret(std::path::PathBuf),
    /// It answered no request, so the scan would show nothing.
    NoResponse(std::path::PathBuf),
}

impl std::fmt::Display for LogScanFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Secret(path) => write!(
                f,
                "INV-0004-18: {} holds a password or a key share",
                path.display()
            ),
            Self::NoResponse(path) => write!(
                f,
                "{} has no response line, so its scan for secrets shows nothing",
                path.display()
            ),
        }
    }
}

impl std::error::Error for LogScanFailure {}

/// What [`trade_to_confirmed_deposit`] leaves behind.
struct ConfirmedDeposit {
    txids: rpc::pb::musigrpc::ContractualTxIds,
    redirection_receivers: Vec<ReceiverAddressAndAmount>,
}

/// Starts both daemons, funds them and runs a trade up to its Deposit Tx in a block.
async fn trade_to_confirmed_deposit(
    env: &mut TestEnv,
    t: &mut Traders,
) -> anyhow::Result<ConfirmedDeposit> {
    let signed = trade_to_published_deposit(env, t, Side::Seller).await?;
    env.mine_block()?;
    Ok(ConfirmedDeposit {
        txids: signed.txids,
        redirection_receivers: signed.redirection_receivers,
    })
}

/// Starts both daemons, funds them and runs a trade of `maker` up to its Deposit Tx in the
/// mempool.
async fn trade_to_published_deposit(
    env: &mut TestEnv,
    t: &mut Traders,
    maker: Side,
) -> anyhow::Result<SignedDeposit> {
    let signed = trade_to_signed_deposit_of(env, t, maker).await?;
    t.daemon(maker.peer())?
        .musig
        .publish_deposit_tx(PublishDepositTxRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_deposit_psbt: Some(signed.makers_deposit_psbt().clone()),
        })
        .await?;
    let deposit_txid: Txid = signed.txids.deposit_tx_id.parse()?;
    wait_for_mempool(env, deposit_txid, "the Deposit Tx").await?;
    Ok(signed)
}

/// `GetPartialSignatures` in setup mode and `SignDepositTx` as one trader made them, each with its
/// first answer.
struct SetupCalls {
    partial_sigs_request: PartialSignaturesRequest,
    partial_sigs: PartialSignaturesMessage,
    sign_request: DepositTxSignatureRequest,
    deposit_psbt: DepositPsbt,
}

/// `GetPartialSignatures` in setup mode, repeated on a restarted daemon in `Deposit`, answers as
/// it first did in `Init`, with two differences. Stored answers live for one daemon run, so the
/// call runs again on the trade as it is now: the contractual txids come in `Init` only, and the
/// buyer, which has signed the Swap Tx since, answers with its sighash too. The buyer's partial
/// signature on the Swap Tx, with which the seller could close, is in neither answer.
async fn assert_signatures_kept_since_setup(
    daemon: &mut Daemon,
    side: Side,
    request: PartialSignaturesRequest,
    first: &PartialSignaturesMessage,
    sellers_first: &PartialSignaturesMessage,
    what: &str,
) -> anyhow::Result<()> {
    assert!(first.contractual_tx_ids.is_some(), "{what}: txids in Init");
    let sellers_sighash = &sellers_first.swap_tx_input_sighash;
    assert!(sellers_sighash.is_some(), "{what}: the seller's sighash");
    let again = daemon.musig.get_partial_signatures(request).await?;
    let again = again.into_inner();
    for answer in [first, &again] {
        assert_eq!(
            answer.swap_tx_input_partial_signature.is_some(),
            side == Side::Seller,
            "{what}: only the seller's Swap Tx partial signature goes out in the setup"
        );
    }
    assert_eq!(
        again,
        PartialSignaturesMessage {
            contractual_tx_ids: None,
            swap_tx_input_sighash: sellers_sighash.clone(),
            ..first.clone()
        },
        "{what}: a repeated GetPartialSignatures"
    );
    Ok(())
}

/// What [`trade_to_signed_deposit`] leaves behind.
struct SignedDeposit {
    txids: rpc::pb::musigrpc::ContractualTxIds,
    redirection_receivers: Vec<ReceiverAddressAndAmount>,
    maker: Side,
    /// The setup calls and their first answers, indexed by [`Side`].
    setup_calls: [SetupCalls; 2],
    /// The seller's deposit inputs.
    seller_inputs: Vec<(OutPoint, Amount)>,
    /// The tip at which both signed it, the start of the deposit timeout.
    signed_at: u32,
}

impl SignedDeposit {
    /// The maker's signed PSBT, with which the taker publishes the Deposit Tx.
    const fn makers_deposit_psbt(&self) -> &DepositPsbt {
        &self.setup_calls[self.maker as usize].deposit_psbt
    }
}

/// `InitTrade` of both traders with negotiated rates: the seller's answer and the buyer's.
async fn init_both(t: &mut Traders, maker: Side) -> anyhow::Result<[PubKeySharesResponse; 2]> {
    let (maker_role, taker_role) = match maker {
        Side::Seller => (Role::SellerAsMaker, Role::BuyerAsTaker),
        Side::Buyer => (Role::BuyerAsMaker, Role::SellerAsTaker),
    };
    let taker_init = PubKeySharesRequest {
        my_role: taker_role.into(),
        ..taker_init(TRADE_ID)
    };
    let taker_keys = t.daemon(maker.peer())?.musig.init_trade(taker_init);
    let taker_keys = taker_keys.await?.into_inner();
    let maker_init = PubKeySharesRequest {
        my_role: maker_role.into(),
        ..maker_init(TRADE_ID, &taker_keys)
    };
    let maker_keys = t.daemon(maker)?.musig.init_trade(maker_init);
    let maker_keys = maker_keys.await?.into_inner();
    assert_agreed_rates(&maker_keys);
    Ok(match maker {
        Side::Seller => [maker_keys, taker_keys],
        Side::Buyer => [taker_keys, maker_keys],
    })
}

/// [`trade_to_signed_deposit_of`] the seller as the maker.
async fn trade_to_signed_deposit(
    env: &mut TestEnv,
    t: &mut Traders,
) -> anyhow::Result<SignedDeposit> {
    trade_to_signed_deposit_of(env, t, Side::Seller).await
}

/// Starts both daemons, funds them and runs a trade of `maker` up to both signatures on its
/// Deposit Tx, which nobody publishes.
async fn trade_to_signed_deposit_of(
    env: &mut TestEnv,
    t: &mut Traders,
    maker: Side,
) -> anyhow::Result<SignedDeposit> {
    use Side::{Buyer, Seller};
    for side in [Seller, Buyer] {
        let address = t.start(env, side).await?.new_address().await?;
        env.fund_address(&address, FUNDING)?;
    }
    env.mine_block()?;
    for side in [Seller, Buyer] {
        wait_for_free_balance(t.daemon(side)?, FUNDING).await?;
    }
    let trade_fee_receiver = ReceiverAddressAndAmount {
        address: env.new_address()?.to_string(),
        amount: TRADE_FEE.to_sat(),
    };
    // With negotiated rates, which the trade's presigned txs then pay.
    for side in [Seller, Buyer] {
        push_estimate(t.daemon(side)?).await?;
    }
    let [seller_keys, buyer_keys] = init_both(t, maker).await?;
    let seller_nonces = t
        .daemon(Seller)?
        .musig
        .get_nonce_shares(nonce_shares_request(&buyer_keys, &trade_fee_receiver))
        .await?
        .into_inner();
    let buyer_nonces = t
        .daemon(Buyer)?
        .musig
        .get_nonce_shares(nonce_shares_request(&seller_keys, &trade_fee_receiver))
        .await?
        .into_inner();
    let redirection_receivers: Vec<ReceiverAddressAndAmount> =
        Receiver::compute_receivers_from_shares(
            vec![(env.new_address()?, 1.0)],
            seller_nonces.redirection_amount_msat,
            PREPARED_TX_FEE_RATE,
        )
        .context("no redirection receivers")?
        .iter()
        .map(|r| ReceiverAddressAndAmount {
            address: r.address.to_string(),
            amount: r.amount.to_sat(),
        })
        .collect();
    let partial_sigs_request = |peers_nonce_shares: &NonceSharesMessage| PartialSignaturesRequest {
        trade_id: TRADE_ID.to_owned(),
        peers_nonce_shares: Some(peers_nonce_shares.clone()),
        redirection_receivers: redirection_receivers.clone(),
        buyer_ready_to_release: false,
    };
    let seller_sigs = t
        .daemon(Seller)?
        .musig
        .get_partial_signatures(partial_sigs_request(&buyer_nonces))
        .await?
        .into_inner();
    let buyer_sigs = t
        .daemon(Buyer)?
        .musig
        .get_partial_signatures(partial_sigs_request(&seller_nonces))
        .await?
        .into_inner();
    let sign_request = |peers: &PartialSignaturesMessage| DepositTxSignatureRequest {
        trade_id: TRADE_ID.to_owned(),
        peers_partial_signatures: Some(peers.clone()),
    };
    let signed_at = u32::try_from(env.block_count()?)?;
    let seller_deposit_psbt = sign_deposit(t.daemon(Seller)?, sign_request(&buyer_sigs)).await?;
    let buyer_deposit_psbt = sign_deposit(t.daemon(Buyer)?, sign_request(&seller_sigs)).await?;
    let txids = seller_sigs.contractual_tx_ids.clone();
    let txids = txids.context("missing contractual txids")?;
    let setup_calls = [
        SetupCalls {
            partial_sigs_request: partial_sigs_request(&buyer_nonces),
            sign_request: sign_request(&buyer_sigs),
            partial_sigs: seller_sigs.clone(),
            deposit_psbt: seller_deposit_psbt,
        },
        SetupCalls {
            partial_sigs_request: partial_sigs_request(&seller_nonces),
            sign_request: sign_request(&seller_sigs),
            partial_sigs: buyer_sigs,
            deposit_psbt: buyer_deposit_psbt,
        },
    ];
    Ok(SignedDeposit {
        txids,
        redirection_receivers,
        maker,
        setup_calls,
        seller_inputs: half_psbt_inputs(&seller_nonces)?,
        signed_at,
    })
}

/// `SignDepositTx`, again while the daemon's chain engine has no tip yet: the deposit clock
/// starts at a tip, so the daemon applies nothing and answers `Unavailable` until it has one,
/// which a filter node that is still syncing gives none of.
async fn sign_deposit(
    daemon: &mut Daemon,
    request: DepositTxSignatureRequest,
) -> anyhow::Result<DepositPsbt> {
    wait_for("SignDepositTx with a chain tip", || {
        let (mut musig, request) = (daemon.musig.clone(), request.clone());
        async move {
            match musig.sign_deposit_tx(request).await {
                Ok(response) => Ok(Some(response.into_inner())),
                Err(e) if e.code() == Code::Unavailable => Ok(None),
                Err(e) => Err(e.into()),
            }
        }
    })
    .await
}

async fn wait_for_mempool(env: &TestEnv, txid: Txid, what: &str) -> anyhow::Result<()> {
    let rpc = env.bitcoin_core_rpc_client()?;
    wait_for(&format!("{what} in the mempool"), || {
        let found = rpc.get_mempool_entry(&txid).is_ok();
        async move { Ok(found.then_some(())) }
    })
    .await
}

/// `PublishWarningTx` on `side`, at the first block from which its Warning Tx is valid.
async fn publish_warning_when_valid(
    env: &mut TestEnv,
    t: &mut Traders,
    side: Side,
) -> anyhow::Result<Transaction> {
    publish_warning_when_valid_mining(env, t, side, |env| {
        env.mine_block()?;
        Ok(())
    })
    .await
}

/// As [`publish_warning_when_valid`], each block mined by `mine`. Each call waits for the
/// daemon's chain view at the node's tip, which it decides on. A Warning Tx spends deposit
/// outputs under a relative lock of W blocks (BIP68), so a node accepts it from the tip
/// `h_D + W - 1` on: the daemon must refuse it below that tip and send it there, the boundary
/// that this checks when the first call came before it.
///
/// A call whose submission has no known outcome (`BROADCAST_FAILED` with an `Unknown` outcome,
/// maybe applied) moved the trade to its own Warning state and queued the tx; the helper calls
/// again until the outcome is known, for up to [`wait_timeout`]. A refusal that the backend gave
/// (`BROADCAST_FAILED` with any other outcome) fails at once. That is stricter than a client can
/// be today: the outcome is read from the message text, which is no contract, while a client
/// retries every maybe-applied answer (ADR-0005 Open point 17). On compact block
/// filters under load the filter node can lose its one peer as the tx goes out, and it starts again
/// only after its restart pause.
async fn publish_warning_when_valid_mining(
    env: &mut TestEnv,
    t: &mut Traders,
    side: Side,
    mine: impl Fn(&mut TestEnv) -> anyhow::Result<()>,
) -> anyhow::Result<Transaction> {
    let mut stream = chain_status_stream(t.daemon(side)?).await?;
    let mut refused = false;
    // When and at which view the call that sent the Warning Tx left its outcome unknown.
    let mut unknown_since = None;
    let mut refusals = 0;
    while refusals < 20 {
        // A call again after an unknown outcome waits for no new view, as none may come.
        let view = if let Some((_, sent_at)) = &unknown_since {
            TradeChainStatus::clone(sent_at)
        } else {
            let tip = u32::try_from(env.block_count()?)?;
            next_chain_status_with(&mut stream, &format!("{side:?}'s sync of {tip}"), |s| {
                s.tip_height >= tip
            })
            .await?
        };
        let request = rpc::pb::musigrpc::PublishWarningTxRequest {
            trade_id: TRADE_ID.to_owned(),
        };
        match t.daemon(side)?.musig.publish_warning_tx(request).await {
            Ok(response) => {
                ensure!(
                    view.deposit_confirmations > 0,
                    "a Warning Tx of an unconfirmed deposit"
                );
                let deposit_height = view.tip_height + 1 - view.deposit_confirmations;
                let first_tip =
                    deposit_height + u32::from(protocol::timelocks::REGTEST_TIMELOCKS.warning) - 1;
                ensure!(
                    view.tip_height == first_tip || (!refused && view.tip_height > first_tip),
                    "{side:?}'s Warning Tx sent at tip {}, valid from tip {first_tip} (h_D {deposit_height})",
                    view.tip_height
                );
                return Ok(consensus::deserialize(&response.into_inner().warning_tx)?);
            }
            // After an unknown outcome a backend that is not ready is waited for, not mined past.
            Err(e)
                if (rpc::error::detail(&e)
                    .is_some_and(|d| d.reason() == Reason::BroadcastFailed)
                    && e.message().contains("(Unknown("))
                    || (unknown_since.is_some() && e.code() == Code::Unavailable) =>
            {
                // Shown by a run with --show-output, which tells whether a run took this path.
                eprintln!("{side:?}'s Warning Tx has no known outcome yet, calling again: {e}");
                let since = unknown_since.get_or_insert((Instant::now(), view)).0;
                ensure!(
                    since.elapsed() < wait_timeout(),
                    "{side:?}'s Warning Tx had no known outcome for {:?}: {e}",
                    wait_timeout()
                );
                tokio::time::sleep(WALLET_POLL_PERIOD).await;
            }
            Err(e) if e.code() == Code::FailedPrecondition || e.code() == Code::Unavailable => {
                ensure!(
                    unknown_since.is_none(),
                    "{side:?}'s sent Warning Tx refused: {e}"
                );
                refused = true;
                refusals += 1;
                mine(env)?;
                // Paces a call that no block follows; the wait above is for readiness.
                tokio::time::sleep(WALLET_POLL_PERIOD).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
    bail!("the Warning Tx never became valid")
}

/// Waits for the trade's state on `side` to contain `state`.
async fn wait_for_state(t: &mut Traders, side: Side, state: &str) -> anyhow::Result<()> {
    let daemon = t.daemon(side)?;
    wait_for(&format!("{side:?} in {state}"), || {
        let mut musig = daemon.musig.clone();
        let state = state.to_owned();
        async move {
            let status = musig
                .get_trade_status(GetTradeStatusRequest {
                    trade_id: TRADE_ID.to_owned(),
                })
                .await?
                .into_inner();
            Ok(status.state.contains(&state).then_some(()))
        }
    })
    .await
}

/// Waits until the chain driver of `daemon` acted on the node's tip for the test trade: a chain
/// status at that tip, then the end of the sync that published it. A tx the driver had to send
/// at that tip is then at the node, so its absence shows that the driver did not send it.
async fn acted_on_tip(daemon: &mut Daemon, env: &TestEnv) -> anyhow::Result<()> {
    let tip = u32::try_from(env.block_count()?)?;
    let mut stream = chain_status_stream(daemon).await?;
    next_chain_status_with(&mut stream, &format!("a sync of tip {tip}"), |s| {
        s.tip_height >= tip
    })
    .await?;
    daemon.wait_for_sync_end().await
}

/// `warningObligationsEnded` of the test trade reads `ended` on each of `sides`, once
/// its daemon acted on the node's tip ([`settled_status`]).
async fn assert_obligations_ended(
    t: &mut Traders,
    env: &TestEnv,
    sides: &[Side],
    ended: bool,
    when: &str,
) -> anyhow::Result<()> {
    for &side in sides {
        let status = settled_status(t.daemon(side)?, env, TRADE_ID).await?;
        assert_eq!(
            status.warning_obligations_ended, ended,
            "{side:?} {when}: {status:?}"
        );
    }
    Ok(())
}

/// A spend of BP or SP in the tip's block that ends the Warning obligations
/// reads false on each of `sides` until it is `FINAL_DEPTH` deep, and true from then on.
async fn assert_obligations_end_once_final(
    t: &mut Traders,
    env: &TestEnv,
    sides: &[Side],
) -> anyhow::Result<()> {
    use protocol::chain_watch::FINAL_DEPTH;
    for confirmations in 1..=FINAL_DEPTH + 1 {
        if confirmations > 1 {
            mine_exactly(env, &[])?;
        }
        let ended = confirmations >= FINAL_DEPTH;
        let when = format!("at {confirmations} confirmations");
        assert_obligations_ended(t, env, sides, ended, &when).await?;
    }
    Ok(())
}

/// The deep reorg end to end, on either chain engine: the final sweep of a payout in the block at
/// `sweep_height`, which both traders read as the end of the Warning obligations, leaves the
/// best chain in a reorg deeper than `FINAL_DEPTH`, and a longer chain without it follows, so
/// the sweep is back in the mempool only. Each trader's status carries the deep-reorg alert, and
/// while it stands the field reads false, also a block later.
async fn deep_reorg_of_a_final_sweep(
    t: &mut Traders,
    env: &TestEnv,
    sweep_height: u64,
) -> anyhow::Result<()> {
    use Side::{Buyer, Seller};
    use protocol::chain_watch::FINAL_DEPTH;
    let both = [Seller, Buyer];
    assert_obligations_ended(t, env, &both, true, "the sweep before the reorg").await?;
    let rpc = env.bitcoin_core_rpc_client()?;
    let old_tip = env.block_count()?;
    ensure!(
        old_tip - sweep_height >= u64::from(FINAL_DEPTH),
        "a reorg of the sweep is deeper than FINAL_DEPTH"
    );
    rpc.invalidate_block(&rpc.get_block_hash(sweep_height)?)?;
    while env.block_count()? <= old_tip {
        mine_empty(env)?;
    }
    let tip = u32::try_from(env.block_count()?)?;
    for side in both {
        let mut stream = chain_status_stream(t.daemon(side)?).await?;
        next_chain_status_with(&mut stream, &format!("{side:?}'s deep-reorg alert"), |s| {
            s.tip_height >= tip && s.alerts.iter().any(|a| a.contains("reorg deeper"))
        })
        .await?;
    }
    assert_obligations_ended(t, env, &both, false, "the deep-reorg alert").await?;
    mine_empty(env)?;
    assert_obligations_ended(t, env, &both, false, "the deep-reorg alert a block on").await
}

/// The chain status stream of the test trade on `daemon`.
async fn chain_status_stream(daemon: &mut Daemon) -> anyhow::Result<Streaming<TradeChainStatus>> {
    Ok(daemon
        .musig
        .subscribe_trade_chain_status(SubscribeTradeChainStatusRequest {
            trade_id: TRADE_ID.to_owned(),
        })
        .await?
        .into_inner())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_warning_is_answered_by_the_redirect_tx_across_a_restart() -> anyhow::Result<()> {
    // ADR-0001 D6 (c), INV-0001-21 end to end on regtest: the seller posts its Warning Tx; the
    // buyer's daemon, killed and restarted after it confirmed, answers with its presigned
    // Redirect Tx within the response deadline, and both trades close on it. The receivers get
    // exactly their amounts and the seller's escrow pays exactly the presigned fee. Then the
    // Redirect Tx's block leaves the best chain after a restart of both (`reorg_after_a_restart`).
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    let deposit = trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let warning_tx = publish_warning_when_valid(&mut env, &mut t, Seller).await?;
    assert_eq!(
        warning_tx.compute_txid().to_string(),
        deposit.txids.sellers_warning_tx_id
    );
    wait_for_mempool(&env, warning_tx.compute_txid(), "the Warning Tx").await?;
    t.kill(Buyer);
    env.mine_block()?;
    let h_w = u32::try_from(env.block_count()?)?;
    t.start(&env, Buyer).await?;

    let redirect_txid: Txid = deposit.txids.buyers_redirect_tx_id.parse()?;
    let rpc = env.bitcoin_core_rpc_client()?;
    // Regtest: the grace for pending messages ends one block after the restart at h_W, before
    // the response deadline at h_W + 2; the seller's Claim Tx is valid from h_W + 5. While the
    // grace runs the Redirect Tx would be valid, so its absence shows the driver waits.
    let mut stream = chain_status_stream(t.daemon(Buyer)?).await?;
    next_chain_status_with(&mut stream, "the buyer's sync of h_W", |s| {
        s.tip_height == h_w
    })
    .await?;
    t.daemon(Buyer)?.wait_for_sync_end().await?;
    ensure!(
        rpc.get_mempool_entry(&redirect_txid).is_err(),
        "the Redirect Tx was sent before the grace ended"
    );
    env.mine_block()?;
    wait_for_mempool(&env, redirect_txid, "the Redirect Tx").await?;
    ensure!(
        u32::try_from(env.block_count()?)? == h_w + 1,
        "the Redirect Tx was sent at the end of the grace"
    );
    env.mine_block()?;
    wait_for_state(&mut t, Buyer, "BuyersRedirect").await?;
    wait_for_state(&mut t, Seller, "BuyersRedirect").await?;

    let redirect_tx: Transaction =
        consensus::deserialize(&rpc.get_raw_transaction_info(&redirect_txid, None)?.hex)?;
    let escrow = OutPoint::new(warning_tx.compute_txid(), 0);
    assert_eq!(redirect_tx.input[0].previous_output, escrow);
    for receiver in &deposit.redirection_receivers {
        let script = receiver
            .address
            .parse::<Address<NetworkUnchecked>>()?
            .assume_checked()
            .script_pubkey();
        let paid: Amount = redirect_tx
            .output
            .iter()
            .filter(|o| o.script_pubkey == script)
            .map(|o| o.value)
            .sum();
        assert_eq!(
            paid.to_sat(),
            receiver.amount,
            "exactly the receiver's amount"
        );
    }
    let anchors: Vec<_> = redirect_tx
        .output
        .iter()
        .filter(|o| o.value == protocol::transaction::ANCHOR_AMOUNT)
        .collect();
    assert_eq!(anchors.len(), 1, "one anchor");
    assert_eq!(
        redirect_tx.output.len(),
        deposit.redirection_receivers.len() + 1
    );
    let paid_out: Amount = redirect_tx.output.iter().map(|o| o.value).sum();
    let fee = warning_tx.output[0].value - paid_out;
    assert_eq!(
        fee,
        PREPARED_TX_FEE_RATE * redirect_tx.weight(),
        "the presigned rate on the signed weight, rounded up"
    );
    reorg_after_a_restart(&mut env, &mut t, redirect_txid).await
}

/// Leaves the test trade's row in the store of the musigd in `dir` with the next number, as a
/// commit does that fails once it is written, by a connection of its own with the store's `key`.
/// Returns the number.
fn move_stored_row(dir: &Path, key: &[u8; 32], role: &str) -> anyhow::Result<u64> {
    let store = TradeStore::open(&dir.join("data"), key)?;
    let row = store.trade(TRADE_ID)?.context("the trade has a row")?;
    let moved = TradeRow {
        trade_id: TRADE_ID,
        role,
        network: "regtest",
        state: "Deposit",
        error_state: None,
        state_seq: row.state_seq + 1,
        status: RowStatus::Live,
        record: &row.record,
    };
    store.commit(&moved, Some(row.state_seq))?;
    Ok(moved.state_seq)
}

/// Stores `set` in the one trade row of the musigd in `dir`, which the store's own writer cannot.
fn damage_stored_row(dir: &Path, key: &[u8; 32], set: &str) -> anyhow::Result<()> {
    let conn = Connection::open(dir.join("data").join(STORE_FILE))?;
    conn.pragma_update(None, "key", format!("x'{}'", key.to_lower_hex_string()))?;
    let damaged = conn.execute(&format!("UPDATE trades SET {set}"), [])?;
    ensure!(damaged == 1, "{damaged} rows");
    Ok(())
}

/// The key of the trade store of the musigd in `dir`. It comes from the wallet, which is read
/// while no daemon has it open.
fn trade_store_key(dir: &Path) -> anyhow::Result<[u8; 32]> {
    let wallet = BMPWallet::load_wallet(
        DBStorage::File(dir.join("wallet")),
        Network::Regtest,
        &Password::check(PASSWORD)?,
    )?;
    Ok(*wallet.trade_store_key()?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_trade_whose_row_cannot_be_read_keeps_its_coin_lock_and_its_hold_across_restarts()
-> anyhow::Result<()> {
    // INV-0004-16 over the real wallet: what ends a lock or a hold that no loaded trade has at the
    // open of the store waits while a row does not load. A row with no readable trade id is any
    // trade's that the daemon does not know.
    use Side::Seller;
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    let signed = trade_to_signed_deposit(&mut env, &mut t).await?;
    let deposit: Txid = signed.txids.deposit_tx_id.parse()?;
    let dir = t.dirs[Seller as usize].path().to_owned();
    kill_holding(&mut t, Seller, Some(deposit))?;
    let key = trade_store_key(&dir)?;
    for damage in ["status = 'x'", "trade_id = x'ff'"] {
        damage_stored_row(&dir, &key, damage)?;
        let seller = t.start(&env, Seller).await?;
        let status = trade_status(seller, TRADE_ID).await?;
        assert_eq!(status.status, "unloadable", "{damage}");
        assert_eq!(seller.balance().await?.locked, FUNDING.to_sat(), "{damage}");
        kill_holding(&mut t, Seller, Some(deposit))?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_warning_is_answered_over_a_row_the_daemon_does_not_know_and_closes_after_a_restart()
-> anyhow::Result<()> {
    // INV-0004-28 end to end on regtest: the buyer's row has a newer number than its daemon knows,
    // so every commit of the trade is refused. The running daemon still answers the seller's
    // Warning Tx with its Redirect Tx, which confirms, and the trade stays as it was, `unsettled`.
    // A restart loads the row and closes the trade on the Redirect Tx.
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    let deposit = trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let redirect_txid: Txid = deposit.txids.buyers_redirect_tx_id.parse()?;
    t.kill(Buyer);
    let dir = t.dirs[Buyer as usize].path().to_owned();
    let key = trade_store_key(&dir)?;
    let buyer = t.start(&env, Buyer).await?;
    let live = settled_status(buyer, &env, TRADE_ID).await?;
    assert_eq!((&*live.status, &*live.state), ("live", "Deposit"));
    let moved = move_stored_row(&dir, &key, "BuyerAsTaker")?;
    assert_eq!(moved, live.state_seq + 1);
    let unsettled = TradeStatus {
        status: "unsettled".to_owned(),
        ..live
    };
    assert_eq!(trade_status(buyer, TRADE_ID).await?, unsettled);

    let warning_tx = publish_warning_when_valid(&mut env, &mut t, Seller).await?;
    wait_for_mempool(&env, warning_tx.compute_txid(), "the Warning Tx").await?;
    let rpc = env.bitcoin_core_rpc_client()?;
    env.mine_block()?;
    acted_on_tip(t.daemon(Buyer)?, &env).await?;
    ensure!(
        rpc.get_mempool_entry(&redirect_txid).is_err(),
        "the Redirect Tx was sent before the grace ended"
    );
    // The grace ends at tip h_W + 1; the seller's Claim Tx is valid from h_W + 5.
    env.mine_block()?;
    wait_for_mempool(&env, redirect_txid, "the Redirect Tx").await?;
    env.mine_block()?;
    wait_for_state(&mut t, Seller, "BuyersRedirect").await?;
    let confirmed = rpc.get_raw_transaction_info(&redirect_txid, None)?;
    assert_eq!(confirmed.confirmations, Some(1));
    let status = settled_status(t.daemon(Buyer)?, &env, TRADE_ID).await?;
    assert_eq!(status, unsettled, "nothing is committed");

    t.kill(Buyer);
    t.start(&env, Buyer).await?;
    wait_for_state(&mut t, Buyer, "BuyersRedirect").await?;
    let status = settled_status(t.daemon(Buyer)?, &env, TRADE_ID).await?;
    assert_eq!(status.status, "live");
    assert!(status.state_seq > moved, "{status:?}");
    Ok(())
}

/// The node's minimum for a new tx, as the daemon's backend reads it.
fn node_relay_floor(rpc: &bdk_bitcoind_rpc::bitcoincore_rpc::Client) -> anyhow::Result<FeeRate> {
    let info = rpc.get_mempool_info()?;
    let per_kvb = info.mempool_min_fee.max(info.min_relay_tx_fee);
    Ok(FeeRate::from_sat_per_kwu(per_kvb.to_sat().div_ceil(4)))
}

/// Sends large `OP_RETURN` fillers from confirmed coins of the node, at 5 sat/vB and up, until the
/// node's minimum for a new tx passes `rate` (its mempool is to be small), and returns that
/// minimum.
fn fill_mempool_above(
    rpc: &bdk_bitcoind_rpc::bitcoincore_rpc::Client,
    rate: FeeRate,
) -> anyhow::Result<FeeRate> {
    // Coinbase-sized coins only: the node also holds small ones, such as the trade fee output,
    // which cannot pay a filler.
    let mut coins = rpc
        .list_unspent(Some(1), None, None, None, None)?
        .into_iter()
        .filter(|coin| coin.amount.to_sat() >= 100_000_000);
    let data_output = bdk_wallet::serde_json::json!([{ "data": "00".repeat(99_000) }]);
    let first = node_relay_floor(rpc)?.to_sat_per_vb_ceil().max(4) + 1;
    for sat_per_vb in first..first + 195 {
        let floor = node_relay_floor(rpc)?;
        if floor > rate {
            return Ok(floor);
        }
        let coin = coins
            .next()
            .context("out of coins to fill the mempool with")?;
        let inputs =
            bdk_wallet::serde_json::json!([{ "txid": coin.txid.to_string(), "vout": coin.vout }]);
        let raw: String = rpc.call("createrawtransaction", &[inputs, data_output.clone()])?;
        let funded: bdk_wallet::serde_json::Value = rpc.call(
            "fundrawtransaction",
            &[
                bdk_wallet::serde_json::json!(raw),
                bdk_wallet::serde_json::json!({ "add_inputs": false, "fee_rate": sat_per_vb }),
            ],
        )?;
        let signed: bdk_wallet::serde_json::Value =
            rpc.call("signrawtransactionwithwallet", &[funded["hex"].clone()])?;
        let _: bdk_wallet::serde_json::Value =
            rpc.call("sendrawtransaction", &[signed["hex"].clone()])?;
    }
    bail!("the mempool minimum never passed {rate}")
}

/// Bitcoin Core's answer to a lookup of a tx it does not know ("No such mempool or blockchain
/// transaction").
const RPC_INVALID_ADDRESS_OR_KEY: i32 = -5;

/// Mines a block of exactly `txs` from the mempool, so the fillers stay, and returns its height.
fn mine_exactly(env: &TestEnv, txs: &[&Transaction]) -> anyhow::Result<u32> {
    let rpc = env.bitcoin_core_rpc_client()?;
    let address = rpc.get_new_address(None, None)?.assume_checked();
    let txids: Vec<String> = txs.iter().map(|tx| tx.compute_txid().to_string()).collect();
    let _: bdk_wallet::serde_json::Value = rpc.call(
        "generateblock",
        &[
            bdk_wallet::serde_json::json!(address.to_string()),
            bdk_wallet::serde_json::json!(txids),
        ],
    )?;
    env.wait_for_filter_index()?;
    Ok(u32::try_from(env.block_count()?)?)
}

/// Mines a block without any tx, so that the mempool stays as it is.
fn mine_empty(env: &TestEnv) -> anyhow::Result<()> {
    mine_exactly(env, &[])?;
    Ok(())
}

/// Mines a block of `tx` alone, which need not be in the mempool or may conflict with it, as a
/// miner that saw it first would.
fn mine_raw(env: &TestEnv, tx: &Transaction) -> anyhow::Result<u32> {
    let rpc = env.bitcoin_core_rpc_client()?;
    let address = rpc.get_new_address(None, None)?.assume_checked();
    let raw = consensus::serialize(tx).to_lower_hex_string();
    let _: bdk_wallet::serde_json::Value = rpc.call(
        "generateblock",
        &[
            bdk_wallet::serde_json::json!(address.to_string()),
            bdk_wallet::serde_json::json!([raw]),
        ],
    )?;
    env.wait_for_filter_index()?;
    Ok(u32::try_from(env.block_count()?)?)
}

/// The signed Custom Payout Tx of the seller's and the buyer's signed PSBT, as either daemon
/// finalizes it.
fn finalize_from(sellers_psbt: &Psbt, buyers_psbt: &Psbt) -> anyhow::Result<Transaction> {
    let key = |psbt: &Psbt| {
        psbt.inputs[0]
            .tap_script_sigs
            .keys()
            .next()
            .map(|(key, _)| *key)
            .context("a signature")
    };
    Ok(protocol::custom_payout::finalize(
        sellers_psbt,
        buyers_psbt,
        &key(sellers_psbt)?,
        &key(buyers_psbt)?,
    )?)
}

fn custom_payout_request(seller_amount: Amount, fee_rate: FeeRate) -> CustomPayoutPsbtRequest {
    CustomPayoutPsbtRequest {
        trade_id: TRADE_ID.to_owned(),
        sellers_payout_amount_excluding_fee: seller_amount.to_sat(),
        fee_rate: fee_rate.to_sat_per_kwu(),
    }
}

fn custom_close(peers_psbt: Vec<u8>) -> CustomCloseTradeRequest {
    CustomCloseTradeRequest {
        trade_id: TRADE_ID.to_owned(),
        peers_custom_payout_psbt: peers_psbt,
    }
}

/// The deposit payouts BP and SP together, which a custom payout splits.
fn bp_plus_sp() -> Amount {
    TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT + SELLERS_SECURITY_DEPOSIT
}

#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, best read top to bottom"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_readjusted_custom_payout_is_sent_by_the_daemon_and_confirmed_across_a_restart()
-> anyhow::Result<()> {
    // ADR-0006 D3 to D5 end to end on regtest. A first proposal would leave the
    // buyer dust, so neither daemon signs it and nothing is stored; a readjusted split at another
    // rate than the prepared one is previewed, then signed by both under the previewed txid. A
    // peer PSBT with a final witness is refused on the seller's BMP wallet and changes nothing.
    // The seller's daemon sends the payout; both daemons are killed and restarted before it
    // confirms, and each wallet gets exactly its output, with the fee split as the preview said.
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    trade_to_confirmed_deposit(&mut env, &mut t).await?;

    let dust = custom_payout_request(bp_plus_sp() - Amount::from_sat(200), PREPARED_TX_FEE_RATE);
    for side in [Seller, Buyer] {
        let daemon = t.daemon(side)?;
        let refused = daemon
            .musig
            .preview_custom_payout_tx(dust.clone())
            .await
            .expect_err("the buyer's output would be dust");
        assert_reason(&refused, Reason::PayoutNotBuildable);
        let refused = sign_custom_payout(daemon, dust.clone())
            .await
            .expect_err("the buyer's output would be dust");
        let refused = refused.downcast::<tonic::Status>()?;
        assert_reason(&refused, Reason::PayoutNotBuildable);
        let status = trade_status(daemon, TRADE_ID).await?;
        assert_eq!(
            (status.state.as_str(), status.custom_payout),
            ("Deposit", None)
        );
    }

    let rate = FeeRate::from_sat_per_kwu(2_500);
    assert_ne!(rate, PREPARED_TX_FEE_RATE);
    let seller_amount = SELLERS_SECURITY_DEPOSIT + TRADE_AMOUNT / 2;
    let readjusted = custom_payout_request(seller_amount, rate);
    let preview = t
        .daemon(Buyer)?
        .musig
        .preview_custom_payout_tx(readjusted.clone())
        .await?
        .into_inner();
    let fee = rate * Weight::from_wu(1_182);
    assert_eq!(preview.fee, fee.to_sat());
    let sellers_output = seller_amount - fee / 2;
    let buyers_output = bp_plus_sp() - sellers_output - fee;
    assert_eq!(
        (
            preview.buyers_payout_amount_including_fee,
            preview.sellers_payout_amount_including_fee
        ),
        (buyers_output.to_sat(), sellers_output.to_sat())
    );
    let sellers = sign_custom_payout(t.daemon(Seller)?, readjusted.clone()).await?;
    let buyers = sign_custom_payout(t.daemon(Buyer)?, readjusted).await?;
    assert_eq!(
        (&sellers.tx_id, &buyers.tx_id),
        (&preview.tx_id, &preview.tx_id)
    );

    let mut tampered = Psbt::deserialize(&buyers.psbt)?;
    tampered.inputs[0].final_script_witness = Some(Witness::from_slice(&[[1u8; 64]]));
    let seller = t.daemon(Seller)?;
    let refused = seller
        .musig
        .custom_close_trade(custom_close(tampered.serialize()))
        .await
        .expect_err("a peer PSBT with finalization data");
    assert_reason(&refused, Reason::PeerPsbtInvalid);
    let status = trade_status(seller, TRADE_ID).await?;
    assert_eq!(status.state, "CustomPayoutSigned");
    assert!(
        !status.custom_payout.context("signed")?.finalized,
        "nothing of the refused PSBT is kept"
    );

    // INV-0006-02 on the node: the payout both PSBTs give passes its checks, and a copy with
    // one altered witness signature does not; the daemon then sends exactly those bytes.
    let [sellers_psbt, buyers_psbt] = [&sellers, &buyers].map(|p| Psbt::deserialize(&p.psbt));
    let expected = finalize_from(&sellers_psbt?, &buyers_psbt?)?;
    let mut altered = expected.clone();
    let mut items = altered.input[1].witness.to_vec();
    items[0][10] ^= 1;
    altered.input[1].witness = Witness::from_slice(&items);
    let rpc = env.bitcoin_core_rpc_client()?;
    for (tx, allowed) in [(&expected, true), (&altered, false)] {
        let raw = consensus::serialize(tx).to_lower_hex_string();
        let result: bdk_wallet::serde_json::Value =
            rpc.call("testmempoolaccept", &[bdk_wallet::serde_json::json!([raw])])?;
        assert_eq!(result[0]["allowed"], allowed, "{result}");
    }
    let closed = seller
        .musig
        .custom_close_trade(custom_close(buyers.psbt.clone()))
        .await?
        .into_inner();
    let payout: Transaction = consensus::deserialize(&closed.custom_payout_tx)?;
    assert_eq!(payout, expected, "the daemon sends the tx both PSBTs give");
    let txid = payout.compute_txid();
    assert_eq!(txid.to_string(), preview.tx_id);
    wait_for_mempool(&env, txid, "the Custom Payout Tx").await?;
    assert_eq!(
        trade_status(seller, TRADE_ID).await?.state,
        "TradeClosed:Custom"
    );
    assert_eq!(
        trade_status(t.daemon(Buyer)?, TRADE_ID).await?.state,
        "CustomPayoutSigned",
        "the buyer has not called CustomCloseTrade"
    );

    // The node took the payout, and the restarted daemon says so too (`kill_and_restart_both`
    // compares the whole status). The seller's trade is closed Custom, for which sendState is
    // SENT also with no stored outcome, so this pins the answer through the server, not the
    // store. Neither this nor the REFUSED across a restart in
    // `a_restored_sellers_due_swap_tx_beats_the_buyers_refused_payout_and_a_reorg_onto_it` fails
    // without the driver's commit of the outcome, which then reaches the status another way;
    // the persistence proof is the driver test
    // `the_chain_driver_stores_a_custom_payouts_refusal_for_a_restart`.
    let send_state = |s: &TradeStatus| s.custom_payout.as_ref().map(|c| c.send_state.clone());
    let sent = Some("SENT".to_owned());
    wait_for_trade_status(t.daemon(Seller)?, "the seller's payout sent", |s| {
        send_state(s) == sent
    })
    .await?;
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    assert_eq!(
        send_state(&trade_status(t.daemon(Seller)?, TRADE_ID).await?),
        sent
    );
    env.mine_block()?;
    for side in [Seller, Buyer] {
        wait_for_state(&mut t, side, "TradeClosed:Custom").await?;
    }
    let info = env
        .bitcoin_core_rpc_client()?
        .get_raw_transaction_info(&txid, None)?;
    ensure!(
        info.blockhash.is_some(),
        "the Custom Payout Tx is in a block"
    );
    let values: Vec<Amount> = payout.output.iter().map(|o| o.value).collect();
    assert_eq!(values, vec![buyers_output, sellers_output]);
    for (side, vout, amount) in [(Buyer, 0, buyers_output), (Seller, 1, sellers_output)] {
        let utxo = wait_for_utxo(t.daemon(side)?, OutPoint::new(txid, vout)).await?;
        assert_eq!(
            utxo.amount,
            amount.to_sat(),
            "{side:?} gets exactly its output"
        );
    }
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    let status = trade_status(t.daemon(Buyer)?, TRADE_ID).await?;
    let custom = status.custom_payout.context("the buyer's custom payout")?;
    assert_eq!(
        (custom.tx_id.as_str(), custom.fee_rate, custom.finalized),
        (preview.tx_id.as_str(), rate.to_sat_per_kwu(), false)
    );
    // INV-0003-11 (2): each Redirect reserve is held until the payout is final, then released.
    // Custom: the Custom Payout Tx ends the Warning obligations of both once final.
    assert_reserves_held_until_final(&env, &mut t, true).await?;
    Ok(())
}

/// Checks that each trader's wallet holds its Redirect reserve locked now, and that both release
/// it once [`protocol::chain_watch::FINAL_DEPTH`] blocks more are mined. The spend in the tip's
/// block, which ends the trades, reads as the end of the Warning obligations once it is
/// final if `ends_obligations`, as a Custom Payout Tx does, and never, as a Redirect Tx.
async fn assert_reserves_held_until_final(
    env: &TestEnv,
    t: &mut Traders,
    ends_obligations: bool,
) -> anyhow::Result<()> {
    use Side::{Buyer, Seller};
    let reserve = protocol::fees::reserve_amount(PREPARED_TX_FEE_RATE, REDIRECT_RECEIVER_BOUND)?;
    for side in [Seller, Buyer] {
        let locked = Amount::from_sat(t.daemon(side)?.balance().await?.locked);
        ensure!(locked >= reserve, "{side:?} holds its reserve: {locked}");
    }
    if ends_obligations {
        assert_obligations_end_once_final(t, env, &[Seller, Buyer]).await?;
    } else {
        for _ in 0..protocol::chain_watch::FINAL_DEPTH {
            mine_exactly(env, &[])?;
        }
        let when = "after the escrow spend is final";
        assert_obligations_ended(t, env, &[Seller, Buyer], false, when).await?;
    }
    for side in [Seller, Buyer] {
        let daemon = t.daemon(side)?;
        wait_for(&format!("{side:?}: the reserve released"), || {
            let mut wallet = daemon.wallet.clone();
            async move {
                let b = wallet.get_balance(GetBalanceRequest {}).await?.into_inner();
                Ok((b.locked == 0).then_some(()))
            }
        })
        .await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custom_payout_mined_instead_of_a_warning_closes_both_trades_on_it() -> anyhow::Result<()>
{
    // ADR-0006 D5 and D7, ADR-0004 D6 end to end on regtest: both traders signed a custom
    // payout, but the buyer, tired of waiting, posts its Warning Tx. The seller's close then
    // finds the node holding the conflicting Warning Tx, so the trade stays open with the
    // payout stored and queued. A miner takes the payout instead of the Warning Tx: the
    // seller's trade closes on it, and the buyer's leaves BuyersWarning once, with the evidence
    // in its ConflictingCustomPayout error state. Both survive a restart.
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    trade_to_confirmed_deposit(&mut env, &mut t).await?;
    // Below the Warning Tx's fee, so that the node's replacement rules keep the Warning Tx.
    let request = custom_payout_request(
        SELLERS_SECURITY_DEPOSIT + TRADE_AMOUNT / 2,
        FeeRate::from_sat_per_kwu(300),
    );
    let sellers = sign_custom_payout(t.daemon(Seller)?, request.clone()).await?;
    let buyers = sign_custom_payout(t.daemon(Buyer)?, request).await?;

    let warning_tx = publish_warning_when_valid(&mut env, &mut t, Buyer).await?;
    wait_for_mempool(&env, warning_tx.compute_txid(), "the Warning Tx").await?;
    let warning_fee = bp_plus_sp() - warning_tx.output.iter().map(|o| o.value).sum::<Amount>();
    ensure!(
        warning_fee > FeeRate::from_sat_per_kwu(300) * Weight::from_wu(1_182),
        "the payout could replace the Warning Tx"
    );
    assert_eq!(
        trade_status(t.daemon(Buyer)?, TRADE_ID).await?.state,
        "BuyersWarning"
    );
    let seller = t.daemon(Seller)?;
    let refused = seller
        .musig
        .custom_close_trade(custom_close(buyers.psbt.clone()))
        .await
        .expect_err("the node holds the conflicting Warning Tx");
    assert_reason(&refused, Reason::BroadcastRejected);
    let status = trade_status(seller, TRADE_ID).await?;
    assert_eq!(
        status.state, "CustomPayoutSigned",
        "not closed on a refused send"
    );
    assert!(status.custom_payout.context("signed")?.finalized);

    // The tx a miner that saw the payout first would take, from the two signed PSBTs: the one
    // the seller's daemon stored, which its refused send does not return.
    let [sellers_psbt, buyers_psbt] = [&sellers, &buyers].map(|p| Psbt::deserialize(&p.psbt));
    let payout = finalize_from(&sellers_psbt?, &buyers_psbt?)?;
    assert_eq!(payout.compute_txid().to_string(), sellers.tx_id);
    mine_raw(&env, &payout)?;
    for side in [Seller, Buyer] {
        wait_for_state(&mut t, side, "TradeClosed:Custom").await?;
    }
    wait_for_error_state(&mut t, Buyer, "ConflictingCustomPayout").await?;
    wait_for_error_state(&mut t, Seller, "").await?;
    let rpc = env.bitcoin_core_rpc_client()?;
    ensure!(
        rpc.get_mempool_entry(&warning_tx.compute_txid()).is_err(),
        "the Warning Tx left the mempool"
    );
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    let status = trade_status(t.daemon(Buyer)?, TRADE_ID).await?;
    assert_eq!(
        (status.state.as_str(), status.error_state.as_str()),
        ("TradeClosed:Custom", "ConflictingCustomPayout")
    );
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, best read top to bottom"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swap_tx_that_beats_a_sent_custom_payout_frees_the_buyers_payout_across_a_restart()
-> anyhow::Result<()> {
    // ADR-0006 D5 and D7 end to end on regtest: after message E both traders sign a
    // custom payout, the buyer from BuyerReadyToRelease. The seller then runs a backup taken
    // before it signed, releases and force-closes, so its Swap Tx is in the mempool. The buyer's
    // close sends the payout, which replaces the Swap Tx at its higher rate, and closes on it.
    // A miner takes the Swap Tx instead: the buyer's daemon takes the seller's key share from
    // it, imports its payout key and moves once to TradeClosed:Forced with the evidence in its
    // ConflictingSwap error state, its wallet owning BP with exactly its amount, across a
    // restart. Its wallet, which recorded the payout at its broadcast and syncs from compact
    // block filters, which never report a tx evicted, forgets the payout, or BP would stay spent
    // by it.
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let buyer_release = t
        .daemon(Buyer)?
        .musig
        .get_partial_signatures(PartialSignaturesRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_nonce_shares: None,
            redirection_receivers: vec![],
            buyer_ready_to_release: true,
        })
        .await?
        .into_inner();
    t.daemon(Seller)?
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: buyer_release
                .swap_tx_input_partial_signature
                .context("buyer must release swap sig")?,
            seller_ready_to_release: false,
        })
        .await?;
    // The seller's backup, taken before it signs the payout.
    let backup = tempfile::tempdir()?;
    let seller_dir = t.dirs[Seller as usize].path().to_owned();
    t.kill(Seller);
    copy_dir(&seller_dir, backup.path())?;
    t.start(&env, Seller).await?;

    let rate = FeeRate::from_sat_per_kwu(5_000);
    let request = custom_payout_request(SELLERS_SECURITY_DEPOSIT + TRADE_AMOUNT / 2, rate);
    assert_eq!(
        trade_status(t.daemon(Buyer)?, TRADE_ID).await?.state,
        "BuyerReadyToRelease"
    );
    let sellers = sign_custom_payout(t.daemon(Seller)?, request.clone()).await?;
    let buyers = sign_custom_payout(t.daemon(Buyer)?, request).await?;
    assert_eq!(sellers.tx_id, buyers.tx_id);

    // --- The seller from its backup: it releases and force-closes ---
    t.kill(Seller);
    std::fs::remove_dir_all(&seller_dir)?;
    copy_dir(backup.path(), &seller_dir)?;
    t.start(&env, Seller).await?;
    let seller = t.daemon(Seller)?;
    seller
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: vec![],
            seller_ready_to_release: true,
        })
        .await?;
    let forced = seller
        .musig
        .close_trade(CloseTradeRequest {
            trade_id: TRADE_ID.to_owned(),
            my_output_peers_prv_key_share: None,
            swap_tx: None,
            penalty_tx_fee_rate: None,
        })
        .await?
        .into_inner();
    let swap_tx: Transaction = consensus::deserialize(
        &forced
            .swap_tx
            .context("a forced close returns the Swap Tx")?,
    )?;
    let swap_txid = swap_tx.compute_txid();
    wait_for_mempool(&env, swap_txid, "the Swap Tx").await?;

    // --- The buyer sends the payout, which replaces the Swap Tx in the mempool ---
    let closed = t
        .daemon(Buyer)?
        .musig
        .custom_close_trade(custom_close(sellers.psbt.clone()))
        .await?
        .into_inner();
    let payout: Transaction = consensus::deserialize(&closed.custom_payout_tx)?;
    let payout_txid = payout.compute_txid();
    assert_eq!(payout_txid.to_string(), buyers.tx_id);
    wait_for_mempool(&env, payout_txid, "the Custom Payout Tx").await?;
    let rpc = env.bitcoin_core_rpc_client()?;
    ensure!(
        rpc.get_mempool_entry(&swap_txid).is_err(),
        "the payout replaced the Swap Tx"
    );
    assert_eq!(
        trade_status(t.daemon(Buyer)?, TRADE_ID).await?.state,
        "TradeClosed:Custom"
    );

    // --- A miner takes the Swap Tx ---
    mine_raw(&env, &swap_tx)?;
    wait_for_state(&mut t, Buyer, "TradeClosed:Forced").await?;
    wait_for_error_state(&mut t, Buyer, "ConflictingSwap").await?;
    ensure!(
        rpc.get_mempool_entry(&payout_txid).is_err(),
        "the payout left the mempool"
    );
    let buyer_payout = payout.input[0].previous_output;
    let utxo = wait_for_utxo(t.daemon(Buyer)?, buyer_payout).await?;
    assert_eq!(
        utxo.amount,
        (TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT).to_sat(),
        "the buyer's wallet owns BP with the key from the Swap Tx"
    );
    wait_for_state(&mut t, Seller, "TradeClosed:Forced").await?;
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    let status = trade_status(t.daemon(Buyer)?, TRADE_ID).await?;
    assert_eq!(
        (status.state.as_str(), status.error_state.as_str()),
        ("TradeClosed:Forced", "ConflictingSwap")
    );
    let utxo = wait_for_utxo(t.daemon(Buyer)?, buyer_payout).await?;
    assert_eq!(
        utxo.amount,
        (TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT).to_sat()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_warning_that_replaces_a_sent_custom_payout_is_answered_by_the_redirect()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    peer_warning_replaces_a_sent_custom_payout(Side::Seller).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sellers_warning_that_replaces_the_buyers_sent_custom_payout_is_answered_by_the_redirect()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    peer_warning_replaces_a_sent_custom_payout(Side::Buyer).await
}

/// INV-0006-09 on regtest: the `closer` sends a payout at a rate below the Warning Tx's and
/// closes on it. Before it confirms, the peer posts its Warning Tx, which replaces the payout
/// in the mempool. The closer's closed trade still watches BP and SP, answers the confirmed
/// Warning Tx with its Redirect Tx before the peer's claim, and both trades close on the
/// Redirect Tx. The closer's wallet, which recorded the payout at its broadcast and syncs from
/// compact block filters, which never report a tx evicted, forgets the payout once the Warning
/// Tx confirmed, or it would count the payout's output as its own for good. No
/// trade reads `warningObligationsEnded` true from the Warning Tx's block on.
async fn peer_warning_replaces_a_sent_custom_payout(closer: Side) -> anyhow::Result<()> {
    use Side::{Buyer, Seller};
    let (poster, own_output, redirected) = match closer {
        Seller => (Buyer, 1, "SellersRedirect"),
        Buyer => (Seller, 0, "BuyersRedirect"),
    };
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    let deposit = trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let request = custom_payout_request(
        SELLERS_SECURITY_DEPOSIT + TRADE_AMOUNT / 2,
        FeeRate::from_sat_per_kwu(300),
    );
    // The closer signs first and closes on the poster's PSBT, which carries both signatures.
    sign_custom_payout(t.daemon(closer)?, request.clone()).await?;
    let posters = sign_custom_payout(t.daemon(poster)?, request).await?;
    let response = t
        .daemon(closer)?
        .musig
        .custom_close_trade(custom_close(posters.psbt.clone()))
        .await?
        .into_inner();
    let payout_txid =
        consensus::deserialize::<Transaction>(&response.custom_payout_tx)?.compute_txid();
    wait_for_mempool(&env, payout_txid, "the Custom Payout Tx").await?;
    assert_eq!(
        trade_status(t.daemon(closer)?, TRADE_ID).await?.state,
        "TradeClosed:Custom"
    );
    // The closer's wallet counts its output as pending from the broadcast on.
    wait_for_utxo(t.daemon(closer)?, OutPoint::new(payout_txid, own_output)).await?;

    // Empty blocks until the poster's Warning Tx is valid, so that the payout stays unconfirmed.
    let warning_tx =
        publish_warning_when_valid_mining(&mut env, &mut t, poster, |env| mine_empty(env)).await?;
    wait_for_mempool(&env, warning_tx.compute_txid(), "the Warning Tx").await?;
    let rpc = env.bitcoin_core_rpc_client()?;
    ensure!(
        rpc.get_mempool_entry(&payout_txid).is_err(),
        "the Warning Tx replaced the payout"
    );
    env.mine_block()?;
    let both = [closer, poster];
    assert_obligations_ended(&mut t, &env, &both, false, "the Warning Tx confirmed").await?;
    // The closer's driver waits one block past the Warning Tx's for pending messages
    // (`REGTEST_TIMING.message_grace`, ADR-0002 D5) before it sends its Redirect Tx.
    mine_empty(&env)?;
    let redirect_txid: Txid = match closer {
        Seller => deposit.txids.sellers_redirect_tx_id.parse()?,
        Buyer => deposit.txids.buyers_redirect_tx_id.parse()?,
    };
    wait_for_mempool(&env, redirect_txid, "the closer's Redirect Tx").await?;
    assert_obligations_ended(&mut t, &env, &both, false, "the Redirect Tx sent").await?;
    env.mine_block()?;
    for side in both {
        wait_for_state(&mut t, side, redirected).await?;
    }
    let seller_wallet = t.daemon(closer)?.wallet.clone();
    wait_for("the closer's wallet to forget the replaced payout", || {
        let mut wallet = seller_wallet.clone();
        async move {
            let utxos = wallet
                .list_utxos(ListUtxosRequest {})
                .await?
                .into_inner()
                .utxos;
            let payout = payout_txid.to_string();
            Ok(utxos.iter().all(|u| u.tx_id != payout).then_some(()))
        }
    })
    .await?;
    // INV-0003-11 (2): no reserve goes before the Redirect Tx is final.
    assert_reserves_held_until_final(&env, &mut t, false).await?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, best read top to bottom"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redirect_below_the_relay_floor_confirms_with_its_reserve_child_across_a_restart()
-> anyhow::Result<()> {
    // ADR-0003 D4 (e), INV-0003-11 end to end on regtest. Each trader's deposit half pays its
    // own Redirect reserve, which its wallet holds: the buyer's wallet cannot spend it. The
    // seller posts its Warning Tx; then the node's mempool minimum rises above the presigned
    // rate, so the buyer's Redirect Tx is refused alone. The buyer's daemon, killed while the
    // Warning Tx confirms and started again, sends the Redirect Tx with a child of its anchor and
    // of the reserve alone, and the package confirms before the seller's Claim Tx is valid. The
    // receivers get exactly their amounts, the escrow pays exactly the presigned fee, the child
    // pays the buyer what is left of the reserve and the anchor, and both reserves are released
    // once the closure is final. Before it confirms, the urgent window of the regtest locks has
    // the driver replace the child while its parent stays in the mempool, and the node takes
    // the replacement (ADR-0003 D4 (d)).
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut config = testenv::Config {
        electrs: false,
        ..testenv::Config::default()
    };
    config.bitcoind.args.extend([
        "-maxmempool=5",
        "-datacarriersize=100000",
        "-minrelaytxfee=0.00001",
    ]);
    let mut env = TestEnv::new_with_conf(config)?;
    // Mature coins for the fillers.
    env.mine_blocks(300)?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    let deposit = trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let deposit_txid: Txid = deposit.txids.deposit_tx_id.parse()?;
    let reserve_value =
        protocol::fees::reserve_amount(PREPARED_TX_FEE_RATE, REDIRECT_RECEIVER_BOUND)?;
    assert_eq!(
        reserve_value,
        Amount::from_sat(24_725),
        "12,500 sat/kwu on 444 + 5 x 172 + 674 wu"
    );

    // The buyer's reserve: its one locked coin of the deposit, at least R, and not spendable.
    let reserve = wait_for("the buyer's reserve among its coins", || {
        let wallet = t.daemon(Buyer).map(|d| d.wallet.clone());
        async move {
            let utxos = wallet?
                .list_utxos(ListUtxosRequest {})
                .await?
                .into_inner()
                .utxos;
            Ok(utxos
                .into_iter()
                .find(|u| u.tx_id == deposit_txid.to_string() && u.is_locked))
        }
    })
    .await?;
    let reserve_outpoint = OutPoint::new(deposit_txid, reserve.vout);
    let reserve_amount = Amount::from_sat(reserve.amount);
    ensure!(
        reserve_amount >= reserve_value && reserve_amount - reserve_value < Amount::from_sat(100),
        "R plus the half's fee correction: {reserve_amount}"
    );
    let free = t.daemon(Buyer)?.balance().await?.balance;
    let refused = t
        .daemon(Buyer)?
        .wallet
        .send_to_address(SendToAddressRequest {
            passphrase: PASSWORD.to_owned(),
            address: Some(PubAddressInfo {
                address: env.new_address()?.to_string(),
            }),
            amount: free + 1_000,
            fee_rate_per_kwu: Some(CLAIM_FEE_RATE.to_sat_per_kwu()),
        })
        .await
        .expect_err("the reserve is not spendable");
    assert_eq!(
        rpc::error::detail(&refused).map(|d| d.reason()),
        Some(Reason::InsufficientFunds),
        "{refused}"
    );

    let warning_tx = publish_warning_when_valid(&mut env, &mut t, Seller).await?;
    wait_for_mempool(&env, warning_tx.compute_txid(), "the Warning Tx").await?;
    t.kill(Buyer);
    env.mine_block()?;
    let h_w = u32::try_from(env.block_count()?)?;
    let rpc = env.bitcoin_core_rpc_client()?;
    let floor = fill_mempool_above(&rpc, PREPARED_TX_FEE_RATE)?;
    t.start(&env, Buyer).await?;

    // The grace for pending messages ends one block after the restart at h_W (regtest).
    let mut stream = chain_status_stream(t.daemon(Buyer)?).await?;
    next_chain_status_with(&mut stream, "the buyer's sync of h_W", |s| {
        s.tip_height == h_w
    })
    .await?;
    mine_exactly(&env, &[])?;
    let redirect_txid: Txid = deposit.txids.buyers_redirect_tx_id.parse()?;
    wait_for_mempool(&env, redirect_txid, "the Redirect Tx").await?;
    let redirect_tx = rpc.get_raw_transaction(&redirect_txid, None)?;
    let anchor_vout = redirect_tx
        .output
        .iter()
        .position(|o| o.value == protocol::transaction::ANCHOR_AMOUNT)
        .context("the anchor")?;
    let anchor = OutPoint::new(redirect_txid, u32::try_from(anchor_vout)?);
    let child = wait_for("the Redirect Tx's child in the mempool", || {
        let spend = mempool_spend_of(&env, anchor);
        async move { spend }
    })
    .await?;
    let inputs: BTreeSet<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(
        inputs,
        BTreeSet::from([anchor, reserve_outpoint]),
        "the anchor and the reserve, no other coin"
    );
    let parent_fee =
        warning_tx.output[0].value - redirect_tx.output.iter().map(|o| o.value).sum::<Amount>();
    ensure!(
        parent_fee / redirect_tx.weight() < floor,
        "the Redirect Tx alone is below the floor {floor}, so only its child can carry it"
    );
    let child_fee = reserve_amount + protocol::transaction::ANCHOR_AMOUNT
        - child.output.iter().map(|o| o.value).sum::<Amount>();
    let package_fee_rate = (parent_fee + child_fee) / (redirect_tx.weight() + child.weight());
    // At the floor, which is the target here (no estimate above it, no deadline yet), give or
    // take 1 sat/vB of rounding: a child that paid more of the reserve to fees fails this.
    let at_most = FeeRate::from_sat_per_kwu(floor.to_sat_per_kwu() + 250);
    ensure!(
        (floor..=at_most).contains(&package_fee_rate),
        "the package pays {package_fee_rate}, the floor is {floor}"
    );

    // At h_W + 2 the response deadline is reached, so the target grows past the queued package
    // by the bump factor. The first child is still in the mempool, so the new one replaces it
    // there (BIP 125 on the child), not as a fresh package after an eviction.
    let first_child = child;
    let first_txid = first_child.compute_txid();
    ensure!(
        rpc.get_mempool_entry(&first_txid).is_ok(),
        "the first child is in the mempool before the next block"
    );
    mine_exactly(&env, &[])?;
    let child = wait_for("the replacement child in the mempool", || {
        let spend = mempool_spend_of(&env, anchor)
            .map(|spend| spend.filter(|tx| tx.compute_txid() != first_txid));
        async move { spend }
    })
    .await?;
    ensure!(
        rpc.get_mempool_entry(&first_txid).is_err(),
        "the node replaced the first child"
    );
    ensure!(
        rpc.get_mempool_entry(&redirect_txid).is_ok(),
        "the Redirect Tx stays in the mempool"
    );
    let inputs: BTreeSet<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(
        inputs,
        BTreeSet::from([anchor, reserve_outpoint]),
        "the replacement spends the anchor and the reserve again"
    );
    let first_child_fee = child_fee;
    let child_fee = reserve_amount + protocol::transaction::ANCHOR_AMOUNT
        - child.output.iter().map(|o| o.value).sum::<Amount>();
    ensure!(
        child_fee > first_child_fee,
        "a higher absolute fee: {child_fee} after {first_child_fee}"
    );
    let replaced_rate = (parent_fee + child_fee) / (redirect_tx.weight() + child.weight());
    ensure!(
        replaced_rate > package_fee_rate,
        "a higher package rate: {replaced_rate} after {package_fee_rate}"
    );

    let height = mine_exactly(&env, &[&redirect_tx, &child])?;
    ensure!(
        height < h_w + 5,
        "confirmed before the seller's Claim Tx is valid"
    );
    wait_for_state(&mut t, Buyer, "BuyersRedirect").await?;
    wait_for_state(&mut t, Seller, "BuyersRedirect").await?;

    // Exact amounts: each receiver its amount, the escrow the presigned fee, the buyer the child.
    for receiver in &deposit.redirection_receivers {
        let script = receiver
            .address
            .parse::<Address<NetworkUnchecked>>()?
            .assume_checked()
            .script_pubkey();
        let paid: Amount = redirect_tx
            .output
            .iter()
            .filter(|o| o.script_pubkey == script)
            .map(|o| o.value)
            .sum();
        assert_eq!(
            paid.to_sat(),
            receiver.amount,
            "exactly the receiver's amount"
        );
    }
    let paid_out: Amount = redirect_tx.output.iter().map(|o| o.value).sum();
    assert_eq!(
        warning_tx.output[0].value - paid_out,
        PREPARED_TX_FEE_RATE * redirect_tx.weight(),
        "the presigned rate on the signed weight, rounded up"
    );
    assert_eq!(child.output.len(), 1, "the buyer's change of the reserve");
    let change = OutPoint::new(child.compute_txid(), 0);
    wait_for("the child's output in the buyer's wallet", || {
        let wallet = t.daemon(Buyer).map(|d| d.wallet.clone());
        let value = child.output[0].value.to_sat();
        async move {
            let utxos = wallet?
                .list_utxos(ListUtxosRequest {})
                .await?
                .into_inner()
                .utxos;
            Ok(utxos
                .iter()
                .any(|u| u.tx_id == change.txid.to_string() && u.vout == 0 && u.amount == value)
                .then_some(()))
        }
    })
    .await?;

    // INV-0003-11: the seller's reserve, unspent, stays held until the seller's Warning Tx is
    // final, which no peer Warning Tx can then replace; the buyer's is spent by the child. Then
    // neither wallet holds a coin.
    wait_for("the seller's reserve, untouched, held until final", || {
        let wallet = t.daemon(Seller).map(|d| d.wallet.clone());
        async move {
            let locked = Amount::from_sat(
                wallet?
                    .get_balance(GetBalanceRequest {})
                    .await?
                    .into_inner()
                    .locked,
            );
            Ok(
                (locked >= reserve_value && locked - reserve_value < Amount::from_sat(100))
                    .then_some(()),
            )
        }
    })
    .await?;
    for _ in 0..protocol::chain_watch::FINAL_DEPTH {
        mine_exactly(&env, &[])?;
    }
    for side in [Buyer, Seller] {
        let daemon = t.daemon(side)?;
        wait_for(&format!("{side:?}: no coin locked"), || {
            let mut wallet = daemon.wallet.clone();
            async move {
                let b = wallet.get_balance(GetBalanceRequest {}).await?.into_inner();
                Ok((b.locked == 0).then_some(()))
            }
        })
        .await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warning_below_the_relay_floor_confirms_with_its_anchor_child() -> anyhow::Result<()> {
    // End to end on regtest, the Warning Tx's side of the test above: the node's
    // mempool minimum is above the presigned rate when the seller posts its Warning Tx, so the
    // node refuses it alone. The daemon sends it with a child of its anchor and a coin of the
    // seller's wallet, the node takes the package, and a block takes both.
    use Side::Seller;
    let _watchdog = watchdog();
    let mut config = testenv::Config {
        electrs: false,
        ..testenv::Config::default()
    };
    config.bitcoind.args.extend([
        "-maxmempool=5",
        "-datacarriersize=100000",
        "-minrelaytxfee=0.00001",
    ]);
    let mut env = TestEnv::new_with_conf(config)?;
    // Mature coins for the fillers.
    env.mine_blocks(300)?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    let deposit = trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let deposit_txid: Txid = deposit.txids.deposit_tx_id.parse()?;
    let rpc = env.bitcoin_core_rpc_client()?;
    let deposit_tx = rpc.get_raw_transaction(&deposit_txid, None)?;
    let floor = fill_mempool_above(&rpc, PREPARED_TX_FEE_RATE)?;
    // Empty blocks keep the fillers, so the floor stays up while the Warning Tx's lock runs.
    let warning_tx =
        publish_warning_when_valid_mining(&mut env, &mut t, Seller, |env| mine_empty(env)).await?;
    let warning_txid = warning_tx.compute_txid();
    assert_eq!(
        warning_txid.to_string(),
        deposit.txids.sellers_warning_tx_id
    );
    wait_for_mempool(&env, warning_txid, "the Warning Tx").await?;
    let anchor_vout = warning_tx
        .output
        .iter()
        .position(|o| o.value == protocol::transaction::ANCHOR_AMOUNT)
        .context("the anchor")?;
    let anchor = OutPoint::new(warning_txid, u32::try_from(anchor_vout)?);
    let child = wait_for("the Warning Tx's child in the mempool", || {
        let spend = mempool_spend_of(&env, anchor);
        async move { spend }
    })
    .await?;
    let coins: Vec<OutPoint> = child
        .input
        .iter()
        .map(|i| i.previous_output)
        .filter(|outpoint| *outpoint != anchor)
        .collect();
    assert_eq!(coins.len(), child.input.len() - 1, "the anchor, spent once");
    ensure!(!coins.is_empty(), "a coin of the wallet pays the child");
    let spent: Amount = warning_tx
        .input
        .iter()
        .map(|i| {
            ensure!(
                i.previous_output.txid == deposit_txid,
                "the Warning Tx spends deposit outputs"
            );
            let vout = usize::try_from(i.previous_output.vout)?;
            Ok(deposit_tx.output.get(vout).context("an output")?.value)
        })
        .sum::<anyhow::Result<Amount>>()?;
    let parent_fee = spent - warning_tx.output.iter().map(|o| o.value).sum::<Amount>();
    ensure!(
        parent_fee / warning_tx.weight() < floor,
        "the Warning Tx alone is below the floor {floor}, so only its child can carry it"
    );
    let mut child_spent = protocol::transaction::ANCHOR_AMOUNT;
    for coin in &coins {
        child_spent +=
            rpc.get_raw_transaction(&coin.txid, None)?.output[usize::try_from(coin.vout)?].value;
    }
    let child_fee = child_spent - child.output.iter().map(|o| o.value).sum::<Amount>();
    let package_fee_rate = (parent_fee + child_fee) / (warning_tx.weight() + child.weight());
    ensure!(
        package_fee_rate >= floor,
        "the package pays {package_fee_rate}, the floor is {floor}"
    );

    let height = mine_exactly(&env, &[&warning_tx, &child])?;
    for txid in [warning_txid, child.compute_txid()] {
        let info = rpc.get_raw_transaction_info(&txid, None)?;
        let block = info.blockhash.context("in a block")?;
        assert_eq!(
            u32::try_from(rpc.get_block_header_info(&block)?.height)?,
            height
        );
    }
    let mut stream = chain_status_stream(t.daemon(Seller)?).await?;
    next_chain_status_with(&mut stream, "the seller's view of the Warning Tx", |s| {
        s.spends
            .iter()
            .any(|x| x.tx_id == warning_txid.to_byte_array() && x.num_confirmations >= 1)
    })
    .await?;
    assert_eq!(
        trade_status(t.daemon(Seller)?, TRADE_ID).await?.state,
        "SellersWarning"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswered_warning_is_claimed_by_its_poster_across_a_restart() -> anyhow::Result<()> {
    let _watchdog = watchdog();
    warning_claimed_by_its_poster(Side::Seller).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswered_buyers_warning_is_claimed_by_the_buyer_across_a_restart()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    warning_claimed_by_its_poster(Side::Buyer).await
}

/// ADR-0001 D6 (d), INV-0005-02 end to end on regtest: the peer of `poster` is down, so the
/// poster's Warning Tx goes unanswered. The poster's daemon, killed and restarted while the
/// claim lock runs, sends its presigned key-path Claim Tx at the first tip it is valid from,
/// and the poster's wallet gets exactly the escrow less the presigned fee. A reorg of the Claim
/// Tx's block after a restart of both is still seen by both.
async fn warning_claimed_by_its_poster(poster: Side) -> anyhow::Result<()> {
    let (peer, closed) = match poster {
        Side::Seller => (Side::Buyer, "SellersClaim"),
        Side::Buyer => (Side::Seller, "BuyersClaim"),
    };
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    trade_to_confirmed_deposit(&mut env, &mut t).await?;
    t.kill(peer);
    let warning_tx = publish_warning_when_valid(&mut env, &mut t, poster).await?;
    wait_for_mempool(&env, warning_tx.compute_txid(), "the Warning Tx").await?;
    env.mine_block()?;
    let h_w = u32::try_from(env.block_count()?)?;
    t.kill(poster);
    env.mine_blocks(2)?;
    t.start(&env, poster).await?;
    let escrow = OutPoint::new(warning_tx.compute_txid(), 0);
    // The Claim Tx is valid in block h_W + 5, so it is sent at tip h_W + 4. A node refuses it
    // before that tip, so "not before" is the driver's (MockChain test); here each block is
    // mined only once the poster's daemon synced the one before, and the wait is bounded.
    let mut stream = chain_status_stream(t.daemon(poster)?).await?;
    loop {
        let tip = u32::try_from(env.block_count()?)?;
        next_chain_status_with(
            &mut stream,
            &format!("the {poster:?}'s sync of {tip}"),
            |s| s.tip_height >= tip,
        )
        .await?;
        if tip >= h_w + 4 {
            break;
        }
        env.mine_block()?;
    }
    let claim_tx = wait_for("the Claim Tx in the mempool", || {
        let spend = mempool_spend_of(&env, escrow);
        async move { spend }
    })
    .await?;
    ensure!(
        u32::try_from(env.block_count()?)? == h_w + 4,
        "the Claim Tx was sent at the first tip it is valid from"
    );
    assert_eq!(
        claim_tx.input[0].witness.len(),
        1,
        "the presigned key-path Claim Tx"
    );
    let claimed = claim_tx.output[0].value;
    assert_eq!(
        warning_tx.output[0].value - claimed,
        PREPARED_TX_FEE_RATE * protocol::transaction::SIGNED_FORWARDING_TX_WEIGHT,
        "exactly the presigned fee"
    );
    env.mine_block()?;
    wait_for_state(&mut t, poster, closed).await?;
    let claim_txid = claim_tx.compute_txid();
    let daemon = t.daemon(poster)?;
    let utxo = wait_for_utxo(daemon, OutPoint::new(claim_txid, 0)).await?;
    assert_eq!(
        utxo.amount,
        claimed.to_sat(),
        "the poster's wallet holds the claim"
    );

    // --- The peer, down since before the Warning Tx, comes back after the Claim Tx ---
    // Its Redirect Tx, valid since h_W + 1, spends the escrow that the Claim Tx spent: the peer
    // closes on the Claim Tx and sends nothing.
    t.start(&env, peer).await?;
    wait_for_state(&mut t, peer, closed).await?;
    acted_on_tip(t.daemon(peer)?, &env).await?;
    env.mine_block()?;
    acted_on_tip(t.daemon(peer)?, &env).await?;
    ensure!(
        mempool_spend_of(&env, escrow)?.is_none(),
        "no tx of the peer's against the claimed escrow"
    );
    reorg_after_a_restart(&mut env, &mut t, claim_txid).await
}

/// Kills and restarts both daemons, then takes the block of `txid`, the confirmed tx a trade
/// closed on, out of the best chain and back (ADR-0004 D6). Both restarted daemons see the tx
/// confirmed but not final on their first sync, so both set Reorged when its block goes, keep
/// their closed states, and clear it once the tx is final. The node puts the tx back in its
/// mempool, so this shows the restarted daemons' reorg evidence, not a resubmission.
async fn reorg_after_a_restart(
    env: &mut TestEnv,
    t: &mut Traders,
    txid: Txid,
) -> anyhow::Result<()> {
    t.kill_and_restart_both(env, TRADE_ID).await?;
    let sides = [Side::Seller, Side::Buyer];
    let mut closed_states = Vec::new();
    for side in sides {
        acted_on_tip(t.daemon(side)?, env).await?;
        closed_states.push(trade_status(t.daemon(side)?, TRADE_ID).await?.state);
    }
    let rpc = env.bitcoin_core_rpc_client()?;
    let block = rpc
        .get_raw_transaction_info(&txid, None)?
        .blockhash
        .context("the tx is confirmed")?;
    let height = u64::try_from(rpc.get_block_header_info(&block)?.height)?;
    ensure!(
        height + u64::from(protocol::chain_watch::FINAL_DEPTH) > env.block_count()? + 1,
        "the tx is not final yet"
    );
    rpc.invalidate_block(&block)?;
    for (side, closed) in sides.into_iter().zip(&closed_states) {
        wait_for_error_state(t, side, "Reorged").await?;
        assert_eq!(
            &trade_status(t.daemon(side)?, TRADE_ID).await?.state,
            closed,
            "the {side:?}'s state does not move back"
        );
    }
    rpc.reconsider_block(&block)?;
    while env.block_count()? < height + u64::from(protocol::chain_watch::FINAL_DEPTH - 1) {
        env.mine_block()?;
    }
    for side in sides {
        wait_for_error_state(t, side, "").await?;
    }
    Ok(())
}

/// Waits for the trade's error state on `side` to be `error_state` ("" for none).
async fn wait_for_error_state(
    t: &mut Traders,
    side: Side,
    error_state: &str,
) -> anyhow::Result<()> {
    let daemon = t.daemon(side)?;
    wait_for(
        &format!("{side:?} with error state {error_state:?}"),
        || {
            let mut daemon_musig = daemon.musig.clone();
            let error_state = error_state.to_owned();
            async move {
                let status = daemon_musig
                    .get_trade_status(GetTradeStatusRequest {
                        trade_id: TRADE_ID.to_owned(),
                    })
                    .await?
                    .into_inner();
                Ok((status.error_state == error_state).then_some(()))
            }
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reorged_warning_sets_the_reorged_error_state_until_it_is_final_again()
-> anyhow::Result<()> {
    // ADR-0004 D6 on regtest: the seller's confirmed Warning Tx leaves the best chain when its
    // block is invalidated, so the seller's trade is Reorged; the node puts the tx back in its
    // mempool, and once the block is back and the Warning Tx is final, the error state clears.
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    trade_to_confirmed_deposit(&mut env, &mut t).await?;
    t.kill(Buyer);
    let warning_tx = publish_warning_when_valid(&mut env, &mut t, Seller).await?;
    let warning_txid = warning_tx.compute_txid();
    wait_for_mempool(&env, warning_txid, "the Warning Tx").await?;
    env.mine_block()?;
    let h_w = u32::try_from(env.block_count()?)?;
    let mut stream = chain_status_stream(t.daemon(Seller)?).await?;
    next_chain_status_with(&mut stream, "the seller's sync of h_W", |s| {
        s.tip_height == h_w
    })
    .await?;
    // The driver sets Reorged only for a confirmed spend it acted on.
    t.daemon(Seller)?.wait_for_sync_end().await?;
    wait_for_error_state(&mut t, Seller, "").await?;

    let rpc = env.bitcoin_core_rpc_client()?;
    let block = rpc
        .get_raw_transaction_info(&warning_txid, None)?
        .blockhash
        .context("the Warning Tx is confirmed")?;
    rpc.invalidate_block(&block)?;
    wait_for_error_state(&mut t, Seller, "Reorged").await?;
    assert_eq!(
        trade_status(t.daemon(Seller)?, TRADE_ID).await?.state,
        "SellersWarning",
        "the state does not move back"
    );
    rpc.reconsider_block(&block)?;
    // Final at FINAL_DEPTH confirmations; the Claim Tx confirms on the way, in the next block
    // after h_W + 4, and closes the trade.
    while env.block_count()? < u64::from(h_w + protocol::chain_watch::FINAL_DEPTH - 1) {
        env.mine_block()?;
    }
    wait_for_error_state(&mut t, Seller, "").await?;
    Ok(())
}

/// Copies the files of `from` into `to`, which must be empty or absent.
fn copy_dir(from: &Path, to: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

/// The mempool tx that spends `outpoint`, if any.
fn mempool_spend_of(env: &TestEnv, outpoint: OutPoint) -> anyhow::Result<Option<Transaction>> {
    let rpc = env.bitcoin_core_rpc_client()?;
    Ok(rpc
        .get_raw_mempool()?
        .into_iter()
        .filter_map(|txid| rpc.get_raw_transaction(&txid, None).ok())
        .find(|tx| tx.input.iter().any(|i| i.previous_output == outpoint)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_warning_is_penalised_and_the_penalty_bumped_by_replacement() -> anyhow::Result<()>
{
    let _watchdog = watchdog();
    stale_warning_penalised(Side::Seller).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stale_buyers_warning_is_penalised_by_the_seller_and_the_penalty_bumped()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    stale_warning_penalised(Side::Buyer).await
}

/// INV-0001-20 and INV-0003-09 end to end on regtest, for a stale poster of either side: it
/// restores a backup taken before it released its key share (the seller's message F, the
/// buyer's close) and posts its Warning Tx after the trade closed cooperatively. The peer's
/// daemon, restarted since the close, holds the escrow key and answers at once with the Penalty
/// Tx; a block later, in the urgent window, it signs it anew at 1.5 times the rate, the node
/// replaces the first, and the peer's wallet gets exactly the escrow less the bumped fee. Then
/// the Penalty Tx's block leaves the best chain after a restart of both
/// ([`reorg_after_a_restart`]).
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, best read top to bottom"
)]
async fn stale_warning_penalised(stale: Side) -> anyhow::Result<()> {
    use Side::{Buyer, Seller};
    let penaliser = match stale {
        Seller => Buyer,
        Buyer => Seller,
    };
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let buyer_release = t
        .daemon(Buyer)?
        .musig
        .get_partial_signatures(PartialSignaturesRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_nonce_shares: None,
            redirection_receivers: vec![],
            buyer_ready_to_release: true,
        })
        .await?
        .into_inner();
    t.daemon(Seller)?
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: buyer_release
                .swap_tx_input_partial_signature
                .context("buyer must release swap sig")?,
            seller_ready_to_release: false,
        })
        .await?;
    // The stale side's backup, taken while it has not released its key share.
    let backup = tempfile::tempdir()?;
    let stale_dir = t.dirs[stale as usize].path().to_owned();
    let take_backup = |t: &mut Traders| -> anyhow::Result<()> {
        t.kill(stale);
        copy_dir(&stale_dir, backup.path())
    };
    if matches!(stale, Seller) {
        take_backup(&mut t)?;
        t.start(&env, Seller).await?;
    }
    let seller_release = t
        .daemon(Seller)?
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: vec![],
            seller_ready_to_release: true,
        })
        .await?
        .into_inner();
    let close_request = |share: Option<Vec<u8>>| CloseTradeRequest {
        trade_id: TRADE_ID.to_owned(),
        my_output_peers_prv_key_share: share,
        swap_tx: None,
        penalty_tx_fee_rate: None,
    };
    if matches!(stale, Buyer) {
        take_backup(&mut t)?;
        t.start(&env, Buyer).await?;
    }
    let buyer_close = t
        .daemon(Buyer)?
        .musig
        .close_trade(close_request(seller_release.peer_output_prv_key_share))
        .await?
        .into_inner();
    t.daemon(Seller)?
        .musig
        .close_trade(close_request(buyer_close.peer_output_prv_key_share))
        .await?;
    // The peer's daemon restarts: its closed trade is watched again, with the escrow key.
    t.kill(penaliser);
    assert_eq!(
        trade_status(t.start(&env, penaliser).await?, TRADE_ID)
            .await?
            .state,
        "TradeClosed:Cooperative"
    );

    // --- The stale side runs from its backup and posts its Warning Tx ---
    t.kill(stale);
    std::fs::remove_dir_all(&stale_dir)?;
    copy_dir(backup.path(), &stale_dir)?;
    t.start(&env, stale).await?;
    let restored = trade_status(t.daemon(stale)?, TRADE_ID).await?.state;
    ensure!(
        !restored.starts_with("TradeClosed"),
        "{stale:?} is stale: {restored}"
    );
    let warning_tx = publish_warning_when_valid(&mut env, &mut t, stale).await?;
    wait_for_mempool(&env, warning_tx.compute_txid(), "the Warning Tx").await?;
    env.mine_block()?;
    let escrow = OutPoint::new(warning_tx.compute_txid(), 0);
    let escrow_value = warning_tx.output[0].value;
    let first = wait_for("the Penalty Tx in the mempool", || {
        let spend = mempool_spend_of(&env, escrow);
        async move { spend }
    })
    .await?;
    let rate = |tx: &Transaction| (escrow_value - tx.output[0].value) / tx.weight();
    assert_eq!(rate(&first), PREPARED_TX_FEE_RATE, "not urgent yet");
    // A Cooperative close with the peer key held, and the stale side's own
    // Warning Tx: false while the Penalty Tx is due.
    let both = [penaliser, stale];
    assert_obligations_ended(&mut t, &env, &both, false, "the Warning Tx confirmed").await?;

    // --- An empty block: the urgent window, where the Penalty Tx is signed anew ---
    let rpc = env.bitcoin_core_rpc_client()?;
    let miner = env.new_address()?.to_string();
    rpc.call::<bdk_wallet::serde_json::Value>(
        "generateblock",
        &[miner.into(), bdk_wallet::serde_json::json!([])],
    )?;
    env.wait_for_filter_index()?;
    let first_txid = first.compute_txid();
    let bumped = wait_for("the bumped Penalty Tx in the mempool", || {
        let spend = mempool_spend_of(&env, escrow);
        async move { Ok(spend?.filter(|tx| tx.compute_txid() != first_txid)) }
    })
    .await?;
    assert_eq!(
        rate(&bumped),
        FeeRate::from_sat_per_kwu(PREPARED_TX_FEE_RATE.to_sat_per_kwu() * 3 / 2),
        "1.5 times the rate"
    );
    assert!(rpc.get_mempool_entry(&first_txid).is_err(), "replaced");
    env.mine_block()?;
    wait_for_state(&mut t, penaliser, "Penalty").await?;
    assert_obligations_ended(&mut t, &env, &both, false, "the Penalty Tx confirmed").await?;
    let daemon = t.daemon(penaliser)?;
    let utxo = wait_for_utxo(daemon, OutPoint::new(bumped.compute_txid(), 0)).await?;
    assert_eq!(
        utxo.amount,
        (escrow_value
            - FeeRate::from_sat_per_kwu(PREPARED_TX_FEE_RATE.to_sat_per_kwu() * 3 / 2)
                * protocol::transaction::SIGNED_FORWARDING_TX_WEIGHT)
            .to_sat(),
        "exactly the escrow less the bumped fee"
    );
    reorg_after_a_restart(&mut env, &mut t, bumped.compute_txid()).await
}

/// Polls `GetTradeStatus` of [`TRADE_ID`] on `daemon` until `check` holds: the chain-derived
/// fields follow the daemon's sync, which runs every second.
async fn wait_for_trade_status(
    daemon: &mut Daemon,
    what: &str,
    check: impl Fn(&TradeStatus) -> bool,
) -> anyhow::Result<TradeStatus> {
    wait_for(what, || {
        let mut musig = daemon.musig.clone();
        let check = &check;
        async move {
            let status = musig
                .get_trade_status(GetTradeStatusRequest {
                    trade_id: TRADE_ID.to_owned(),
                })
                .await?
                .into_inner();
            Ok(check(&status).then_some(status))
        }
    })
    .await
}

#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, best read top to bottom"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_due_swap_tx_is_sent_and_confirmed_with_exact_amounts_across_a_restart()
-> anyhow::Result<()> {
    // ADR-0002 D4, ADR-0005 D7 end to end on regtest (t_cut = h_D + 3, g_wait 1, message_grace
    // 1): the seller releases F at h_D and no G ever comes. Its daemon, killed and restarted a
    // block later, waits out the grace after its start and sends the Swap Tx at h_D + 2, before
    // the cutoff, closing Forced; the buyer's daemon closes on it. Each gets exactly its payout.
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    let deposit = trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let h_d = u32::try_from(env.block_count()?)?;
    let deposit_txid: Txid = deposit.txids.deposit_tx_id.parse()?;
    let rpc = env.bitcoin_core_rpc_client()?;
    let deposit_tx = rpc.get_raw_transaction(&deposit_txid, None)?;
    let payout = |value: Amount| {
        let vout = deposit_tx.output.iter().position(|o| o.value == value)?;
        Some(OutPoint::new(deposit_txid, u32::try_from(vout).ok()?))
    };
    let buyer_payout = payout(TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT).context("no buyer payout")?;
    let seller_payout = payout(SELLERS_SECURITY_DEPOSIT).context("no seller payout")?;

    // --- Messages E and F; G never comes ---
    let buyer_release = t
        .daemon(Buyer)?
        .musig
        .get_partial_signatures(PartialSignaturesRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_nonce_shares: None,
            redirection_receivers: vec![],
            buyer_ready_to_release: true,
        })
        .await?
        .into_inner();
    let seller = t.daemon(Seller)?;
    seller
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: buyer_release
                .swap_tx_input_partial_signature
                .context("buyer must release swap sig")?,
            seller_ready_to_release: false,
        })
        .await?;
    seller
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: vec![],
            seller_ready_to_release: true,
        })
        .await?;
    let status = wait_for_trade_status(seller, "the due tip, g_wait blocks after F", |s| {
        s.swap_due_tip != 0
    })
    .await?;
    assert_eq!(status.state, "SellerReadyToRelease");
    assert_eq!(status.swap_due_tip, h_d + 1);
    assert!(
        mempool_spend_of(&env, seller_payout)?.is_none(),
        "not due at h_D"
    );

    // --- Killed, restarted a block later: the grace after the start holds the Swap Tx ---
    t.kill(Seller);
    env.mine_block()?;
    let seller = t.start(&env, Seller).await?;
    wait_for_trade_status(seller, "the restarted seller's chain view", |s| {
        s.swap_due_tip == h_d + 1
    })
    .await?;
    acted_on_tip(t.daemon(Seller)?, &env).await?;
    assert!(
        mempool_spend_of(&env, seller_payout)?.is_none(),
        "the grace after a start"
    );
    assert_eq!(
        trade_status(t.daemon(Seller)?, TRADE_ID).await?.state,
        "SellerReadyToRelease"
    );
    env.mine_block()?;
    let swap_tx = wait_for("the due Swap Tx in the mempool", || {
        let found = mempool_spend_of(&env, seller_payout);
        async move { found }
    })
    .await?;
    wait_for_state(&mut t, Seller, "TradeClosed:Forced").await?;
    assert_prepared_rate(&env, &swap_tx)?;
    let swap_value = SELLERS_SECURITY_DEPOSIT
        - PREPARED_TX_FEE_RATE * protocol::transaction::SIGNED_FORWARDING_TX_WEIGHT;
    assert_eq!(swap_tx.output.len(), 1);
    assert_eq!(swap_tx.output[0].value, swap_value);

    // --- Confirmed: each gets exactly its payout, and a restart changes nothing ---
    env.mine_block()?;
    let swap_out = OutPoint::new(swap_tx.compute_txid(), 0);
    let utxo = wait_for_utxo(t.daemon(Seller)?, swap_out).await?;
    assert_eq!(
        utxo.amount,
        swap_value.to_sat(),
        "the seller's deposit, less the fee"
    );
    let utxo = wait_for_utxo(t.daemon(Buyer)?, buyer_payout).await?;
    assert_eq!(
        utxo.amount,
        (TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT).to_sat(),
        "the buyer's daemon closed on the Swap Tx and imported its payout key"
    );
    wait_for_state(&mut t, Buyer, "TradeClosed:Forced").await?;
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    let status = trade_status(t.daemon(Seller)?, TRADE_ID).await?;
    assert_eq!(status.state, "TradeClosed:Forced");
    assert_eq!(status.swap_due_tip, 0, "no obligation is left");
    // Forced: the Swap Tx, in the tip's block, ends the Warning obligations of
    // both once final; the seller classes its own Swap Tx as its payout sweep, so this asserts
    // the field, not the class.
    assert_obligations_end_once_final(&mut t, &env, &[Seller, Buyer]).await?;
    Ok(())
}

/// Whether a musigd log in `dir` says that the wallet ended its hold of a Redirect reserve of
/// the Deposit Tx `deposit` (`Redirect reserve released.`, with the coin as `txid:vout`).
fn reserve_hold_ended(dir: &Path, deposit: Txid) -> anyhow::Result<bool> {
    let txid = deposit.to_string();
    for file in std::fs::read_dir(dir)? {
        let path = file?.path();
        if path.extension().is_some_and(|e| e == "log") {
            let log = std::fs::read_to_string(&path)?;
            if log
                .lines()
                .any(|line| line.contains(rpc::RESERVE_RELEASED_LOG) && line.contains(&txid))
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The coin holds stored in the wallet of the musigd in `dir`, read while no daemon has it open.
fn stored_reserve_holds(dir: &Path) -> anyhow::Result<Vec<(OutPoint, String)>> {
    let wallet = BMPWallet::load_wallet(
        DBStorage::File(dir.join("wallet")),
        Network::Regtest,
        &Password::check(PASSWORD)?,
    )?;
    Ok(wallet.reserved_utxos())
}

/// Stops the daemon of `side` and checks the holds stored in its wallet: the trade's one hold of
/// its reserve in the Deposit Tx `deposit`, or none. Read before a restart, whose store open
/// would end a hold that the chain driver left.
fn kill_holding(t: &mut Traders, side: Side, deposit: Option<Txid>) -> anyhow::Result<()> {
    t.kill(side);
    let holds = stored_reserve_holds(t.dirs[side as usize].path())?;
    let expected = match deposit {
        Some(deposit) => matches!(
            &holds[..],
            [(held, owner)] if held.txid == deposit && owner == TRADE_ID
        ),
        None => holds.is_empty(),
    };
    ensure!(expected, "{side:?} holds {holds:?}");
    Ok(())
}

/// Waits until both traders' logs say that the hold of their Redirect reserve of the Deposit Tx
/// `deposit` ended, and checks that no deposit input of either wallet stays locked then (the
/// reserve, a coin that never exists, is in no balance; the restarts check the stored holds).
async fn wait_for_reserve_holds_to_end(t: &mut Traders, deposit: Txid) -> anyhow::Result<()> {
    for side in [Side::Seller, Side::Buyer] {
        let dir = t.dirs[side as usize].path().to_owned();
        wait_for(&format!("{side:?}: the reserve's hold ended"), || {
            let ended = reserve_hold_ended(&dir, deposit);
            async move { Ok(ended?.then_some(())) }
        })
        .await?;
        assert_eq!(t.daemon(side)?.balance().await?.locked, 0, "{side:?}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_the_taker_withholds_is_reclaimed_by_the_maker_after_the_timeout_across_a_restart()
-> anyhow::Result<()> {
    // ADR-0005 D7 end to end on regtest (timeout 3 blocks): both sign the Deposit Tx, and the
    // taker never publishes it. The maker's daemon, down while the deadline passes, reclaims its
    // locked input by a double spend once restarted, at the Deposit Tx's fee plus the increment,
    // and reports it until the reclaim is final, also after another restart; the taker can no
    // longer publish. Each trader's Redirect reserve, an output of the Deposit Tx that never
    // exists, stays held until its reclaim is final, and then the wallet holds it no longer
    // (ADR-0003 D4 (e)).
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    let signed = trade_to_signed_deposit(&mut env, &mut t).await?;
    let deadline = signed.signed_at + 3;
    let deposit_txid: Txid = signed.txids.deposit_tx_id.parse()?;
    let maker_dir = t.dirs[Seller as usize].path().to_owned();
    for side in [Seller, Buyer] {
        let status = trade_status(t.daemon(side)?, TRADE_ID).await?;
        assert_eq!(status.state, "Deposit", "{side:?}");
        assert_eq!(status.deposit_deadline, deadline, "{side:?}");
        assert_eq!(status.deposit_timeout, "", "{side:?}");
    }
    let [(coin, value)] = signed.seller_inputs[..] else {
        bail!(
            "the maker funds the deposit with one coin: {:?}",
            signed.seller_inputs
        );
    };
    assert_eq!(value, FUNDING);
    assert_eq!(t.daemon(Seller)?.balance().await?.locked, FUNDING.to_sat());

    // --- The deadline passes while the maker is down; the taker can no longer publish ---
    t.kill(Seller);
    env.mine_blocks(3)?;
    wait_for_trade_status(t.daemon(Buyer)?, "the taker past its deadline", |s| {
        s.deposit_timeout == "RECLAIMING"
    })
    .await?;
    let err = t
        .daemon(Buyer)?
        .musig
        .publish_deposit_tx(PublishDepositTxRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_deposit_psbt: Some(signed.makers_deposit_psbt().clone()),
        })
        .await
        .expect_err("the deposit timed out");
    assert_reason(&err, Reason::DepositTimedOut);
    t.start(&env, Seller).await?;
    let reclaim = wait_for("the maker's reclaim in the mempool", || {
        let found = mempool_spend_of(&env, coin);
        async move { found }
    })
    .await?;
    let spent: Vec<OutPoint> = reclaim.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(spent, vec![coin], "exactly the maker's deposit input");
    wait_for_trade_status(t.daemon(Seller)?, "the maker reclaiming", |s| {
        s.deposit_timeout == "RECLAIMING"
    })
    .await?;
    // The fee replaces the Deposit Tx in a mempool (BIP 125 rules 3 and 4): its fee plus 1
    // sat/vB on the reclaim's size, as a rate rounded up to whole sat/kwu. One P2TR key-path
    // input and one P2TR output weigh 444 wu, 111 vB, as signed.
    assert_eq!(reclaim.weight(), Weight::from_wu(444));
    let deposit_fee = Psbt::deserialize(&signed.makers_deposit_psbt().deposit_psbt)?.fee()?;
    let vsize = 111;
    let needed = deposit_fee.to_sat() + vsize;
    let rate = FeeRate::from_sat_per_kwu((needed * 1000).div_ceil(vsize * 4));
    let fee = wallet::reclaim::reclaim_fee(1, rate).context("a fee")?;
    assert_eq!(reclaim.output.len(), 1);
    assert_eq!(
        reclaim.output[0].value,
        value - fee,
        "the maker's coin, less the fee"
    );

    // --- Confirmed across another restart, then final, and reported so after a restart ---
    kill_holding(&mut t, Seller, Some(deposit_txid))?;
    env.mine_block()?;
    let seller = t.start(&env, Seller).await?;
    let reclaim_out = OutPoint::new(reclaim.compute_txid(), 0);
    let utxo = wait_for_utxo(seller, reclaim_out).await?;
    assert_eq!(utxo.amount, (FUNDING - fee).to_sat());
    wait_for_trade_status(seller, "a reclaim in a block, not final", |s| {
        s.deposit_timeout == "RECLAIMING"
    })
    .await?;
    ensure!(
        !reserve_hold_ended(&maker_dir, deposit_txid)?,
        "the maker's reserve is held while its reclaim is not final"
    );
    env.mine_blocks(5)?;
    wait_for_trade_status(seller, "the reclaim final", |s| {
        s.deposit_timeout == "RECLAIMED"
    })
    .await?;
    wait_for_free_balance(seller, FUNDING - fee).await?;
    // The taker, up past its own deadline, reclaimed its own deposit input as well.
    wait_for_trade_status(t.daemon(Buyer)?, "the taker's reclaim final", |s| {
        s.deposit_timeout == "RECLAIMED"
    })
    .await?;
    wait_for_reserve_holds_to_end(&mut t, deposit_txid).await?;
    for side in [Seller, Buyer] {
        kill_holding(&mut t, side, None)?;
        let daemon = t.start(&env, side).await?;
        let status = wait_for_trade_status(daemon, "the reclaim final after a restart", |s| {
            s.deposit_timeout == "RECLAIMED"
        })
        .await?;
        assert_eq!(status.state, "Deposit", "{side:?}");
        assert_eq!(status.deposit_deadline, deadline, "{side:?}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_tx_in_the_mempool_past_the_deadline_is_replaced_by_the_makers_reclaim()
-> anyhow::Result<()> {
    // ADR-0005 D7, INV-0005-26 (b) on Bitcoin Core: the taker publishes the Deposit Tx, and
    // blocks that leave it out (generateblock with no tx) take the maker past its deadline. The
    // maker's reclaim, at the Deposit Tx's fee plus the increment on its own size, replaces the
    // Deposit Tx in the node's mempool (BIP 125) and confirms; the Deposit Tx never does. The
    // taker is down from its publish on, so the replacement is the maker's alone.
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    let signed = trade_to_signed_deposit(&mut env, &mut t).await?;
    let [(coin, value)] = signed.seller_inputs[..] else {
        bail!(
            "the maker funds the deposit with one coin: {:?}",
            signed.seller_inputs
        );
    };
    let deposit_fee = Psbt::deserialize(&signed.makers_deposit_psbt().deposit_psbt)?.fee()?;
    t.daemon(Buyer)?
        .musig
        .publish_deposit_tx(PublishDepositTxRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_deposit_psbt: Some(signed.makers_deposit_psbt().clone()),
        })
        .await?;
    let deposit_txid: Txid = signed.txids.deposit_tx_id.parse()?;
    wait_for_mempool(&env, deposit_txid, "the Deposit Tx").await?;
    t.kill(Buyer);

    let rpc = env.bitcoin_core_rpc_client()?;
    let miner = env.new_address()?.to_string();
    for _ in 0..3 {
        rpc.call::<bdk_wallet::serde_json::Value>(
            "generateblock",
            &[miner.clone().into(), bdk_wallet::serde_json::json!([])],
        )?;
    }
    env.wait_for_filter_index()?;
    assert_eq!(
        u32::try_from(env.block_count()?)?,
        signed.signed_at + 3,
        "the maker's deadline"
    );
    let reclaim = wait_for("the maker's reclaim in the mempool", || {
        let spend = mempool_spend_of(&env, coin);
        async move { Ok(spend?.filter(|tx| tx.compute_txid() != deposit_txid)) }
    })
    .await?;
    assert!(
        rpc.get_mempool_entry(&deposit_txid).is_err(),
        "the Deposit Tx was replaced"
    );
    let spent: Vec<OutPoint> = reclaim.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(spent, vec![coin], "exactly the maker's deposit input");
    // One P2TR key-path input and one P2TR output: 111 vB.
    let needed = deposit_fee.to_sat() + 111;
    let rate = FeeRate::from_sat_per_kwu((needed * 1000).div_ceil(111 * 4));
    let fee = wallet::reclaim::reclaim_fee(1, rate).context("a fee")?;
    assert!(fee > deposit_fee, "{fee} against {deposit_fee}");

    env.mine_block()?;
    let seller = t.daemon(Seller)?;
    let utxo = wait_for_utxo(seller, OutPoint::new(reclaim.compute_txid(), 0)).await?;
    assert_eq!(
        utxo.amount,
        (value - fee).to_sat(),
        "the maker's coin, less the fee"
    );
    assert!(
        rpc.get_raw_transaction(&deposit_txid, None).is_err(),
        "the Deposit Tx is in no block and no mempool"
    );
    wait_for_trade_status(seller, "the maker reclaiming", |s| {
        s.deposit_timeout == "RECLAIMING"
    })
    .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_warning_mined_instead_of_our_own_sets_the_conflict_and_is_redirected()
-> anyhow::Result<()> {
    // INV-0001-21 (b), ADR-0004 D6 end to end on regtest: both traders post their Warning Tx.
    // The engines read compact block filters only, which never show the mempool, so the
    // seller's daemon sends its Warning Tx to its peer although the node holds the buyer's and
    // keeps it. A miner takes the seller's instead. The buyer's daemon sets ConflictingWarning
    // with the evidence and takes the one jump to SellersWarning, both of which a restart of
    // both daemons keeps, then answers with its Redirect Tx, and both trades close on it.
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CompactFilters)?;
    let deposit = trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let buyers_warning = publish_warning_when_valid(&mut env, &mut t, Buyer).await?;
    let buyers_txid = buyers_warning.compute_txid();
    wait_for_mempool(&env, buyers_txid, "the buyer's Warning Tx").await?;
    // Both Warning Txs have the same lock time, so the seller's is valid now too, with no
    // block mined; its daemon may still say that its filter node has no synced tip.
    let sellers_warning =
        publish_warning_when_valid_mining(&mut env, &mut t, Seller, |_| Ok(())).await?;
    let sellers_txid = sellers_warning.compute_txid();
    assert_eq!(
        sellers_txid.to_string(),
        deposit.txids.sellers_warning_tx_id
    );
    let rpc = env.bitcoin_core_rpc_client()?;
    ensure!(
        rpc.get_mempool_entry(&sellers_txid).is_err(),
        "the node kept the buyer's Warning Tx"
    );

    let h_w = mine_raw(&env, &sellers_warning)?;
    wait_for_error_state(&mut t, Buyer, "ConflictingWarning").await?;
    wait_for_state(&mut t, Buyer, "SellersWarning").await?;
    ensure!(
        rpc.get_mempool_entry(&buyers_txid).is_err(),
        "the buyer's Warning Tx left the mempool"
    );
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    let status = trade_status(t.daemon(Buyer)?, TRADE_ID).await?;
    assert_eq!(
        (status.state.as_str(), status.error_state.as_str()),
        ("SellersWarning", "ConflictingWarning")
    );

    // Restarted at h_W: the grace for pending messages ends a block later, before the response
    // deadline at h_W + 2, so the Redirect Tx goes out at h_W + 1 at the latest.
    let redirect_txid: Txid = deposit.txids.buyers_redirect_tx_id.parse()?;
    let mut stream = chain_status_stream(t.daemon(Buyer)?).await?;
    next_chain_status_with(&mut stream, "the restarted buyer's sync of h_W", |s| {
        s.tip_height >= h_w
    })
    .await?;
    env.mine_block()?;
    wait_for("the buyer's Redirect Tx at the node", || {
        let known = rpc.get_raw_transaction(&redirect_txid, None).is_ok();
        async move { Ok(known.then_some(())) }
    })
    .await?;
    let redirect_tx = rpc.get_raw_transaction(&redirect_txid, None)?;
    assert_eq!(
        redirect_tx.input[0].previous_output,
        OutPoint::new(sellers_txid, 0),
        "it spends the escrow of the seller's Warning Tx"
    );
    env.mine_block()?;
    for side in [Buyer, Seller] {
        wait_for_state(&mut t, side, "TradeClosed:BuyersRedirect").await?;
    }
    Ok(())
}

/// Checks that the daemon's chain view, at the node's tip, has the Deposit Tx in block `height`,
/// from which the trade's relative locks count (ADR-0002 D4).
async fn assert_deposit_mined_at(
    daemon: &mut Daemon,
    env: &TestEnv,
    height: u32,
) -> anyhow::Result<()> {
    let tip = u32::try_from(env.block_count()?)?;
    let mut stream = chain_status_stream(daemon).await?;
    let view = next_chain_status_with(&mut stream, &format!("a sync of tip {tip}"), |s| {
        s.tip_height >= tip
    })
    .await?;
    ensure!(
        view.deposit_confirmations == view.tip_height + 1 - height,
        "{} confirmations at tip {}: the Deposit Tx is not counted from block {height}",
        view.deposit_confirmations,
        view.tip_height
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deposit_tx_mined_after_its_deadline_withdraws_the_reclaim_and_allows_a_custom_payout()
-> anyhow::Result<()> {
    // ADR-0005 D7 end to end on regtest: as in the test above, the maker's reclaim replaces the
    // taker's Deposit Tx in the node's mempool once the maker is past its deadline, but a miner
    // that kept the Deposit Tx takes it. The maker's daemon then reads no deposit timeout and
    // never sends the reclaim again, whose input the Deposit Tx spent; across a restart of
    // both, a custom payout signs on both sides, which the timeout refused, and closes both.
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    let signed = trade_to_signed_deposit(&mut env, &mut t).await?;
    let [(coin, _)] = signed.seller_inputs[..] else {
        bail!(
            "the maker funds the deposit with one coin: {:?}",
            signed.seller_inputs
        );
    };
    t.daemon(Buyer)?
        .musig
        .publish_deposit_tx(PublishDepositTxRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_deposit_psbt: Some(signed.makers_deposit_psbt().clone()),
        })
        .await?;
    let deposit_txid: Txid = signed.txids.deposit_tx_id.parse()?;
    wait_for_mempool(&env, deposit_txid, "the Deposit Tx").await?;
    let rpc = env.bitcoin_core_rpc_client()?;
    let deposit_tx = rpc.get_raw_transaction(&deposit_txid, None)?;
    t.kill(Buyer);
    let miner = env.new_address()?.to_string();
    for _ in 0..3 {
        rpc.call::<bdk_wallet::serde_json::Value>(
            "generateblock",
            &[miner.clone().into(), bdk_wallet::serde_json::json!([])],
        )?;
    }
    env.wait_for_filter_index()?;
    let reclaim = wait_for("the maker's reclaim in the mempool", || {
        let spend = mempool_spend_of(&env, coin);
        async move { Ok(spend?.filter(|tx| tx.compute_txid() != deposit_txid)) }
    })
    .await?;
    let reclaim_txid = reclaim.compute_txid();
    wait_for_trade_status(t.daemon(Seller)?, "the maker reclaiming", |s| {
        s.deposit_timeout == "RECLAIMING"
    })
    .await?;

    // --- A miner takes the Deposit Tx after all ---
    let h_d = mine_raw(&env, &deposit_tx)?;
    wait_for_trade_status(t.daemon(Seller)?, "no deposit timeout", |s| {
        s.deposit_timeout.is_empty() && s.state == "Deposit"
    })
    .await?;
    assert_deposit_mined_at(t.daemon(Seller)?, &env, h_d).await?;
    ensure!(
        rpc.get_mempool_entry(&reclaim_txid).is_err(),
        "the reclaim left the mempool"
    );
    t.start(&env, Buyer).await?;
    wait_for_trade_status(t.daemon(Buyer)?, "the taker's view of the deposit", |s| {
        s.deposit_timeout.is_empty() && s.state == "Deposit"
    })
    .await?;
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    env.mine_block()?;
    let seller = t.daemon(Seller)?;
    wait_for_trade_status(seller, "the maker's sync of the next block", |s| {
        s.deposit_timeout.is_empty()
    })
    .await?;
    for side in [Seller, Buyer] {
        assert_deposit_mined_at(t.daemon(side)?, &env, h_d).await?;
    }
    ensure!(
        mempool_spend_of(&env, coin)?.is_none() && rpc.get_mempool_entry(&reclaim_txid).is_err(),
        "the reclaim is not sent again"
    );

    // --- The custom payout that the timeout refused signs and closes both trades ---
    let request = custom_payout_request(
        SELLERS_SECURITY_DEPOSIT + TRADE_AMOUNT / 2,
        FeeRate::from_sat_per_kwu(1_000),
    );
    let sellers = sign_custom_payout(t.daemon(Seller)?, request.clone()).await?;
    let buyers = sign_custom_payout(t.daemon(Buyer)?, request).await?;
    assert_eq!(sellers.tx_id, buyers.tx_id);
    let closed = t
        .daemon(Buyer)?
        .musig
        .custom_close_trade(custom_close(sellers.psbt))
        .await?
        .into_inner();
    let payout: Transaction = consensus::deserialize(&closed.custom_payout_tx)?;
    wait_for_mempool(&env, payout.compute_txid(), "the Custom Payout Tx").await?;
    assert_eq!(
        payout
            .input
            .iter()
            .map(|i| i.previous_output.txid)
            .collect::<Vec<_>>(),
        vec![deposit_txid; 2],
        "it spends the late Deposit Tx"
    );
    env.mine_block()?;
    for side in [Seller, Buyer] {
        wait_for_state(&mut t, side, "TradeClosed:Custom").await?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, best read top to bottom"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_sellers_due_swap_tx_loses_to_the_buyers_custom_payout_and_a_reorg_of_it()
-> anyhow::Result<()> {
    // ADR-0006 A4 and ADR-0002 D4 end to end on regtest, the race of the test above with
    // the other winner and with no client force close: the seller runs a backup taken before it
    // signed the custom payout and releases F, and its own daemon sends the Swap Tx once it is
    // due and closes Forced. The buyer's close sends the payout, which replaces the Swap Tx at
    // its higher rate, and a miner takes the payout. The buyer's trade stays closed on it with
    // no error state, the restored seller's stays Forced with none either, as it knows no
    // payout, and each wallet owns its payout output. Then the payout's block leaves the chain
    // and comes back (ADR-0004 D6): the buyer's trade reads Reorged until the payout is final
    // again, and the Swap Tx never confirms. Both survive a restart.
    use Side::{Buyer, Seller};
    use protocol::chain_watch::FINAL_DEPTH;
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    let deposit = trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let deposit_txid: Txid = deposit.txids.deposit_tx_id.parse()?;
    let rpc = env.bitcoin_core_rpc_client()?;
    let deposit_tx = rpc.get_raw_transaction(&deposit_txid, None)?;
    let vout = deposit_tx
        .output
        .iter()
        .position(|o| o.value == SELLERS_SECURITY_DEPOSIT)
        .context("no seller payout")?;
    let seller_payout = OutPoint::new(deposit_txid, u32::try_from(vout)?);

    // --- Message E; the seller's backup, taken before it signs the payout ---
    let buyer_release = t
        .daemon(Buyer)?
        .musig
        .get_partial_signatures(PartialSignaturesRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_nonce_shares: None,
            redirection_receivers: vec![],
            buyer_ready_to_release: true,
        })
        .await?
        .into_inner();
    t.daemon(Seller)?
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: buyer_release
                .swap_tx_input_partial_signature
                .context("buyer must release swap sig")?,
            seller_ready_to_release: false,
        })
        .await?;
    let backup = tempfile::tempdir()?;
    let seller_dir = t.dirs[Seller as usize].path().to_owned();
    t.kill(Seller);
    copy_dir(&seller_dir, backup.path())?;
    t.start(&env, Seller).await?;
    let request = custom_payout_request(
        SELLERS_SECURITY_DEPOSIT + TRADE_AMOUNT / 2,
        FeeRate::from_sat_per_kwu(5_000),
    );
    let sellers = sign_custom_payout(t.daemon(Seller)?, request.clone()).await?;
    let buyers = sign_custom_payout(t.daemon(Buyer)?, request).await?;
    assert_eq!(sellers.tx_id, buyers.tx_id);

    // --- The seller from its backup releases F; its daemon sends the due Swap Tx ---
    t.kill(Seller);
    std::fs::remove_dir_all(&seller_dir)?;
    copy_dir(backup.path(), &seller_dir)?;
    let seller = t.start(&env, Seller).await?;
    seller
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: vec![],
            seller_ready_to_release: true,
        })
        .await?;
    let released_at = u32::try_from(env.block_count()?)?;
    wait_for_trade_status(seller, "the due tip, g_wait blocks after F", |s| {
        s.swap_due_tip == released_at + 1
    })
    .await?;
    // Due a block after F, which is also where the grace after the restart ends.
    env.mine_block()?;
    let swap_tx = wait_for("the due Swap Tx in the mempool", || {
        let found = mempool_spend_of(&env, seller_payout);
        async move { found }
    })
    .await?;
    let swap_txid = swap_tx.compute_txid();
    wait_for_state(&mut t, Seller, "TradeClosed:Forced").await?;
    ensure!(
        mempool_spend_of(&env, OutPoint::new(swap_txid, 0))?.is_none(),
        "no child of the Swap Tx whose fee the payout would also have to beat"
    );

    // --- The buyer's payout replaces the Swap Tx, and a miner takes it ---
    let closed = t
        .daemon(Buyer)?
        .musig
        .custom_close_trade(custom_close(sellers.psbt.clone()))
        .await?
        .into_inner();
    let payout: Transaction = consensus::deserialize(&closed.custom_payout_tx)?;
    let payout_txid = payout.compute_txid();
    assert_eq!(payout_txid.to_string(), buyers.tx_id);
    wait_for_mempool(&env, payout_txid, "the Custom Payout Tx").await?;
    ensure!(
        rpc.get_mempool_entry(&swap_txid).is_err(),
        "the payout replaced the Swap Tx"
    );
    // BIP125 rules 3 and 4, which the replacement rests on: the payout pays the Swap Tx's fee
    // and its own size at the incremental relay rate.
    let fee = |tx: &Transaction, spent: Amount| spent - tx.output.iter().map(|o| o.value).sum();
    let incremental: bdk_wallet::serde_json::Value = rpc.call("getnetworkinfo", &[])?;
    let incremental = Amount::from_btc(
        incremental["incrementalfee"]
            .as_f64()
            .context("no incremental relay fee")?,
    )?;
    let own_size =
        Amount::from_sat((incremental.to_sat() * u64::try_from(payout.vsize())?).div_ceil(1_000));
    ensure!(
        fee(&payout, bp_plus_sp()) >= fee(&swap_tx, SELLERS_SECURITY_DEPOSIT) + own_size,
        "the payout's fee does not cover the Swap Tx's and its own size"
    );
    let block = env.mine_block()?;
    let h_p = u32::try_from(env.block_count()?)?;
    wait_for_state(&mut t, Buyer, "TradeClosed:Custom").await?;
    wait_for_error_state(&mut t, Buyer, "").await?;
    wait_for_error_state(&mut t, Seller, "").await?;
    assert_eq!(
        trade_status(t.daemon(Seller)?, TRADE_ID).await?.state,
        "TradeClosed:Forced",
        "the restored seller knows no payout"
    );
    for (side, vout) in [(Buyer, 0), (Seller, 1)] {
        let utxo = wait_for_utxo(t.daemon(side)?, OutPoint::new(payout_txid, vout)).await?;
        assert_eq!(
            utxo.amount,
            payout.output[vout as usize].value.to_sat(),
            "{side:?} owns its payout output"
        );
    }

    // --- The payout's block leaves the chain and comes back ---
    // The state closed on the send already (CustomCloseTrade): the driver must also have acted on
    // the payout in its block, the confirmed spend it then sees leave.
    let mut stream = chain_status_stream(t.daemon(Buyer)?).await?;
    next_chain_status_with(&mut stream, "the buyer's view of the payout in h_P", |s| {
        s.tip_height >= h_p
            && s.spends
                .iter()
                .any(|x| x.tx_id == payout_txid.to_byte_array() && x.num_confirmations >= 1)
    })
    .await?;
    t.daemon(Buyer)?.wait_for_sync_end().await?;
    rpc.invalidate_block(&block)?;
    ensure!(
        rpc.get_mempool_entry(&payout_txid).is_ok() && rpc.get_mempool_entry(&swap_txid).is_err(),
        "the payout, back in the mempool, and not the Swap Tx"
    );
    wait_for_error_state(&mut t, Buyer, "Reorged").await?;
    assert_eq!(
        trade_status(t.daemon(Buyer)?, TRADE_ID).await?.state,
        "TradeClosed:Custom",
        "the state does not move back"
    );
    rpc.reconsider_block(&block)?;
    while env.block_count()? < u64::from(h_p + FINAL_DEPTH - 1) {
        env.mine_block()?;
    }
    wait_for_error_state(&mut t, Buyer, "").await?;
    // The payout is final in the best chain, so SP is spent by it, and the node knows no Swap Tx.
    let confirmations = rpc
        .get_raw_transaction_info(&payout_txid, None)?
        .confirmations;
    ensure!(
        confirmations >= Some(FINAL_DEPTH),
        "the payout is final: {confirmations:?}"
    );
    match rpc.get_raw_transaction_info(&swap_txid, None) {
        Err(bdk_bitcoind_rpc::bitcoincore_rpc::Error::JsonRpc(
            bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::error::Error::Rpc(e),
        )) if e.code == RPC_INVALID_ADDRESS_OR_KEY => {}
        Ok(info) => bail!("the node holds the Swap Tx, in block {:?}", info.blockhash),
        Err(e) => return Err(e.into()),
    }
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    for (side, state) in [
        (Buyer, "TradeClosed:Custom"),
        (Seller, "TradeClosed:Forced"),
    ] {
        let status = trade_status(t.daemon(side)?, TRADE_ID).await?;
        assert_eq!(
            (status.state.as_str(), status.error_state.as_str()),
            (state, ""),
            "{side:?}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_sellers_due_swap_tx_beats_the_buyers_refused_payout_and_a_reorg_onto_it()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    swap_tx_beats_the_refused_payout_and_a_reorg_onto_it(false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_buyer_down_across_the_reorg_of_its_payout_onto_the_swap_tx_still_takes_bp()
-> anyhow::Result<()> {
    let _watchdog = watchdog();
    swap_tx_beats_the_refused_payout_and_a_reorg_onto_it(true).await
}

#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario, best read top to bottom"
)]
async fn swap_tx_beats_the_refused_payout_and_a_reorg_onto_it(
    buyer_down_across_the_reorg: bool,
) -> anyhow::Result<()> {
    // ADR-0006 A4 and D5, ADR-0002 D4 and ADR-0004 D6 end to end on regtest, the other
    // winner of the test above. The restored seller's daemon sends its due Swap Tx and closes
    // Forced. The buyer's payout pays less than the Swap Tx, so the node refuses it: the buyer's
    // trade keeps it queued, with sendState REFUSED across a restart. A miner that saw
    // the payout first takes it, and the buyer closes Custom; then a reorg replaces that block
    // by one with the Swap Tx. The buyer's trade reads Reorged, then takes the seller's key share
    // from the Swap Tx, imports its payout key and moves once to TradeClosed:Forced with
    // ConflictingSwap; its wallet forgets the payout and owns BP with exactly its amount. The
    // restored seller, which knows no payout, stays Forced and keeps Reorged for the payout it
    // saw confirmed on SP, which a conflicting tx replaced for good: the driver clears Reorged
    // only once the reorged tx is final again. ADR-0004 D6 says Reorged clears when the confirmed
    // chain matches the state at FINAL_DEPTH, which the seller's own final Swap Tx and its Forced
    // state do; this pins the daemon as it is until that is settled. Both survive a restart.
    //
    // With `buyer_down_across_the_reorg`, the buyer's daemon is down from after it closed Custom
    // until the Swap Tx's block replaced the payout's: it starts with no memory of the payout's
    // block, so it sets no Reorged, and must still find the Swap Tx, close Forced on it and take
    // BP.
    use Side::{Buyer, Seller};
    use protocol::chain_watch::FINAL_DEPTH;
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    let deposit = trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let deposit_txid: Txid = deposit.txids.deposit_tx_id.parse()?;
    let rpc = env.bitcoin_core_rpc_client()?;
    let deposit_tx = rpc.get_raw_transaction(&deposit_txid, None)?;
    let payout_of = |value: Amount| -> anyhow::Result<OutPoint> {
        let vout = deposit_tx
            .output
            .iter()
            .position(|o| o.value == value)
            .context("no such deposit payout")?;
        Ok(OutPoint::new(deposit_txid, u32::try_from(vout)?))
    };
    let seller_payout = payout_of(SELLERS_SECURITY_DEPOSIT)?;
    let buyer_payout = payout_of(TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT)?;

    // --- Message E; the seller's backup, taken before it signs the payout ---
    let buyer_release = t
        .daemon(Buyer)?
        .musig
        .get_partial_signatures(PartialSignaturesRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_nonce_shares: None,
            redirection_receivers: vec![],
            buyer_ready_to_release: true,
        })
        .await?
        .into_inner();
    t.daemon(Seller)?
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: buyer_release
                .swap_tx_input_partial_signature
                .context("buyer must release swap sig")?,
            seller_ready_to_release: false,
        })
        .await?;
    let backup = tempfile::tempdir()?;
    let seller_dir = t.dirs[Seller as usize].path().to_owned();
    t.kill(Seller);
    copy_dir(&seller_dir, backup.path())?;
    t.start(&env, Seller).await?;
    // Below the Swap Tx's fee, so that the node's replacement rules keep the Swap Tx.
    let request = custom_payout_request(
        SELLERS_SECURITY_DEPOSIT + TRADE_AMOUNT / 2,
        FeeRate::from_sat_per_kwu(300),
    );
    let sellers = sign_custom_payout(t.daemon(Seller)?, request.clone()).await?;
    let buyers = sign_custom_payout(t.daemon(Buyer)?, request).await?;
    assert_eq!(sellers.tx_id, buyers.tx_id);

    // --- The seller from its backup releases F; its daemon sends the due Swap Tx ---
    t.kill(Seller);
    std::fs::remove_dir_all(&seller_dir)?;
    copy_dir(backup.path(), &seller_dir)?;
    let seller = t.start(&env, Seller).await?;
    seller
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: vec![],
            seller_ready_to_release: true,
        })
        .await?;
    let released_at = u32::try_from(env.block_count()?)?;
    wait_for_trade_status(seller, "the due tip, g_wait blocks after F", |s| {
        s.swap_due_tip == released_at + 1
    })
    .await?;
    env.mine_block()?;
    let swap_tx = wait_for("the due Swap Tx in the mempool", || {
        let found = mempool_spend_of(&env, seller_payout);
        async move { found }
    })
    .await?;
    let swap_txid = swap_tx.compute_txid();
    wait_for_state(&mut t, Seller, "TradeClosed:Forced").await?;

    // --- The node refuses the buyer's payout, which stays queued, across a restart ---
    let refused = t
        .daemon(Buyer)?
        .musig
        .custom_close_trade(custom_close(sellers.psbt.clone()))
        .await
        .expect_err("the node holds the Swap Tx, which pays more");
    assert_reason(&refused, Reason::BroadcastRejected);
    ensure!(
        rpc.get_mempool_entry(&swap_txid).is_ok(),
        "the node kept the Swap Tx"
    );
    let send_state = |s: &TradeStatus| s.custom_payout.as_ref().map(|c| c.send_state.clone());
    let refused_state = Some("REFUSED".to_owned());
    let status = wait_for_trade_status(t.daemon(Buyer)?, "the buyer's payout refused", |s| {
        send_state(s) == refused_state
    })
    .await?;
    assert_eq!(
        status.state, "CustomPayoutSigned",
        "not closed on a refused send"
    );
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    assert_eq!(
        send_state(&trade_status(t.daemon(Buyer)?, TRADE_ID).await?),
        refused_state
    );

    // --- A miner that saw the payout first takes it ---
    let [sellers_psbt, buyers_psbt] = [&sellers, &buyers].map(|p| Psbt::deserialize(&p.psbt));
    let payout = finalize_from(&sellers_psbt?, &buyers_psbt?)?;
    let payout_txid = payout.compute_txid();
    assert_eq!(payout_txid.to_string(), buyers.tx_id);
    let h_p = mine_raw(&env, &payout)?;
    let payout_block = rpc.get_block_hash(u64::from(h_p))?;
    wait_for_state(&mut t, Buyer, "TradeClosed:Custom").await?;
    ensure!(
        rpc.get_mempool_entry(&swap_txid).is_err(),
        "the payout's block took the Swap Tx out of the mempool"
    );
    let mut stream = chain_status_stream(t.daemon(Buyer)?).await?;
    next_chain_status_with(&mut stream, "the buyer's view of the payout in h_P", |s| {
        s.tip_height >= h_p
            && s.spends
                .iter()
                .any(|x| x.tx_id == payout_txid.to_byte_array() && x.num_confirmations >= 1)
    })
    .await?;
    t.daemon(Buyer)?.wait_for_sync_end().await?;
    // The seller's Reorged below is for the payout it saw confirmed, so it must have seen it
    // before the reorg; under load its sync can trail the buyer's.
    let mut sellers_stream = chain_status_stream(t.daemon(Seller)?).await?;
    next_chain_status_with(
        &mut sellers_stream,
        "the seller's view of the payout in h_P",
        |s| {
            s.tip_height >= h_p
                && s.spends
                    .iter()
                    .any(|x| x.tx_id == payout_txid.to_byte_array() && x.num_confirmations >= 1)
        },
    )
    .await?;

    // --- A reorg replaces the payout's block by one with the Swap Tx ---
    if buyer_down_across_the_reorg {
        // Killed once its wallet holds the payout in a block, else the check below that the
        // wallet forgets the payout passes for a wallet that never held it.
        let buyer_wallet = t.daemon(Buyer)?.wallet.clone();
        wait_for("the buyer's wallet to hold the payout in a block", || {
            let mut wallet = buyer_wallet.clone();
            async move {
                let utxos = wallet
                    .list_utxos(ListUtxosRequest {})
                    .await?
                    .into_inner()
                    .utxos;
                let payout = payout_txid.to_string();
                Ok(utxos
                    .iter()
                    .any(|u| u.tx_id == payout && u.num_confirmations >= 1)
                    .then_some(()))
            }
        })
        .await?;
        t.kill(Buyer);
    }
    rpc.invalidate_block(&payout_block)?;
    if !buyer_down_across_the_reorg {
        wait_for_error_state(&mut t, Buyer, "Reorged").await?;
    }
    ensure!(
        mine_raw(&env, &swap_tx)? == h_p,
        "the Swap Tx's block takes the payout's height"
    );
    if buyer_down_across_the_reorg {
        t.start(&env, Buyer).await?;
    }
    wait_for_state(&mut t, Buyer, "TradeClosed:Forced").await?;
    wait_for_error_state(&mut t, Buyer, "ConflictingSwap").await?;
    let utxo = wait_for_utxo(t.daemon(Buyer)?, buyer_payout).await?;
    assert_eq!(
        utxo.amount,
        (TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT).to_sat(),
        "the buyer's wallet owns BP with the key from the Swap Tx"
    );
    let buyer_wallet = t.daemon(Buyer)?.wallet.clone();
    wait_for("the buyer's wallet to forget the payout", || {
        let mut wallet = buyer_wallet.clone();
        async move {
            let utxos = wallet
                .list_utxos(ListUtxosRequest {})
                .await?
                .into_inner()
                .utxos;
            let payout = payout_txid.to_string();
            Ok(utxos.iter().all(|u| u.tx_id != payout).then_some(()))
        }
    })
    .await?;
    wait_for_error_state(&mut t, Seller, "Reorged").await?;
    assert_eq!(
        trade_status(t.daemon(Seller)?, TRADE_ID).await?.state,
        "TradeClosed:Forced",
        "the restored seller knows no payout"
    );

    // --- Final, and the same after a restart of both ---
    while env.block_count()? < u64::from(h_p + FINAL_DEPTH - 1) {
        env.mine_block()?;
    }
    ensure!(
        rpc.get_mempool_entry(&payout_txid).is_err(),
        "the payout, whose input the Swap Tx spent, is not sent again"
    );
    // The Swap Tx is final, but the buyer's outbox dropped its payout with an alert that lasts
    // until a block holds the payout, which never happens, so the field reads false. The alert
    // is kept in memory only: after the restart the final Swap Tx alone decides, and it reads
    // true. Both readings rest on the same final spend of BP.
    let dropped = payout_txid.to_string();
    let mut stream = chain_status_stream(t.daemon(Buyer)?).await?;
    next_chain_status_with(&mut stream, "the buyer's alert on the beaten payout", |s| {
        s.alerts.iter().any(|a| a.contains(&dropped))
    })
    .await?;
    assert!(
        !settled_status(t.daemon(Buyer)?, &env, TRADE_ID)
            .await?
            .warning_obligations_ended,
        "the buyer before the restart"
    );
    t.kill_and_restart_both_but(&env, TRADE_ID, Some(Buyer))
        .await?;
    let tip = u32::try_from(env.block_count()?)?;
    let mut stream = chain_status_stream(t.daemon(Buyer)?).await?;
    next_chain_status_with(&mut stream, "the buyer's restarted view", |s| {
        s.tip_height >= tip && s.alerts.is_empty()
    })
    .await?;
    assert!(
        settled_status(t.daemon(Buyer)?, &env, TRADE_ID)
            .await?
            .warning_obligations_ended,
        "the buyer after the restart"
    );
    for (side, state, error_state) in [
        (Buyer, "TradeClosed:Forced", "ConflictingSwap"),
        (Seller, "TradeClosed:Forced", "Reorged"),
    ] {
        let status = trade_status(t.daemon(side)?, TRADE_ID).await?;
        assert_eq!(
            (status.state.as_str(), status.error_state.as_str()),
            (state, error_state),
            "{side:?}"
        );
    }
    let utxo = wait_for_utxo(t.daemon(Buyer)?, buyer_payout).await?;
    assert_eq!(
        utxo.amount,
        (TRADE_AMOUNT + BUYERS_SECURITY_DEPOSIT).to_sat()
    );
    let utxos = t
        .daemon(Buyer)?
        .wallet
        .list_utxos(ListUtxosRequest {})
        .await?
        .into_inner()
        .utxos;
    let payout = payout_txid.to_string();
    ensure!(
        utxos.iter().all(|u| u.tx_id != payout),
        "the forgotten payout stays forgotten across a restart"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_warning_that_replaces_a_forced_swap_tx_is_answered_across_a_restart()
-> anyhow::Result<()> {
    // INV-0002-08 zone C and ADR-0001 D3 (e) end to end on regtest, the mock test
    // `a_due_swap_tx_that_loses_to_the_buyers_warning_is_answered_with_the_redirect_tx`
    // with a real node. The seller releases F and its daemon sends the due Swap Tx and closes
    // Forced, but no block takes the Swap Tx. The buyer, which syncs from compact block filters
    // and so never sees the Swap Tx in the mempool, posts its Warning Tx once valid, and a miner
    // takes the Warning Tx instead, which evicts the Swap Tx. The seller, restarted meanwhile and
    // without the buyer's escrow key, answers with its Redirect Tx after the grace, and both
    // trades close on it, across a restart of both.
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CompactFilters)?;
    let deposit = trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let deposit_txid: Txid = deposit.txids.deposit_tx_id.parse()?;
    let rpc = env.bitcoin_core_rpc_client()?;
    let deposit_tx = rpc.get_raw_transaction(&deposit_txid, None)?;
    let vout = deposit_tx
        .output
        .iter()
        .position(|o| o.value == SELLERS_SECURITY_DEPOSIT)
        .context("no seller payout")?;
    let seller_payout = OutPoint::new(deposit_txid, u32::try_from(vout)?);

    // --- Messages E and F; the seller's daemon sends the due Swap Tx ---
    let buyer_release = t
        .daemon(Buyer)?
        .musig
        .get_partial_signatures(PartialSignaturesRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_nonce_shares: None,
            redirection_receivers: vec![],
            buyer_ready_to_release: true,
        })
        .await?
        .into_inner();
    let seller = t.daemon(Seller)?;
    seller
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: buyer_release
                .swap_tx_input_partial_signature
                .context("buyer must release swap sig")?,
            seller_ready_to_release: false,
        })
        .await?;
    seller
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: vec![],
            seller_ready_to_release: true,
        })
        .await?;
    let released_at = u32::try_from(env.block_count()?)?;
    wait_for_trade_status(seller, "the due tip, g_wait blocks after F", |s| {
        s.swap_due_tip == released_at + 1
    })
    .await?;
    mine_empty(&env)?;
    let swap_tx = wait_for("the due Swap Tx in the mempool", || {
        let found = mempool_spend_of(&env, seller_payout);
        async move { found }
    })
    .await?;
    wait_for_state(&mut t, Seller, "TradeClosed:Forced").await?;
    t.kill(Seller);

    // --- Empty blocks until the buyer's Warning Tx is valid; a miner takes it ---
    let warning_tx =
        publish_warning_when_valid_mining(&mut env, &mut t, Buyer, |env| mine_empty(env)).await?;
    ensure!(
        rpc.get_mempool_entry(&swap_tx.compute_txid()).is_ok(),
        "the Swap Tx was still unconfirmed when the Warning Tx was sent"
    );
    mine_raw(&env, &warning_tx)?;
    ensure!(
        rpc.get_mempool_entry(&swap_tx.compute_txid()).is_err(),
        "the Warning Tx's block evicted the Swap Tx"
    );

    // --- The restarted seller answers with its Redirect Tx after the grace ---
    t.start(&env, Seller).await?;
    // `REGTEST_TIMING.message_grace`: one block past the Warning Tx's and past the tip the
    // daemon started at (ADR-0002 D5), so the start is at the Warning Tx's tip.
    acted_on_tip(t.daemon(Seller)?, &env).await?;
    // Forced as seller, and the buyer's own Warning Tx: false from the
    // Warning Tx's block on, through the grace, the Redirect Tx and a restart.
    let both = [Seller, Buyer];
    assert_obligations_ended(&mut t, &env, &both, false, "the Warning Tx confirmed").await?;
    mine_empty(&env)?;
    let redirect_txid: Txid = deposit.txids.sellers_redirect_tx_id.parse()?;
    wait_for_mempool(&env, redirect_txid, "the seller's Redirect Tx").await?;
    assert_obligations_ended(&mut t, &env, &both, false, "the Redirect Tx sent").await?;
    env.mine_block()?;
    for side in [Seller, Buyer] {
        wait_for_state(&mut t, side, "SellersRedirect").await?;
    }
    t.kill_and_restart_both(&env, TRADE_ID).await?;
    for side in [Seller, Buyer] {
        assert_eq!(
            trade_status(t.daemon(side)?, TRADE_ID).await?.state,
            "TradeClosed:SellersRedirect",
            "{side:?}"
        );
    }
    for _ in 0..protocol::chain_watch::FINAL_DEPTH {
        mine_empty(&env)?;
    }
    assert_obligations_ended(&mut t, &env, &both, false, "the Redirect Tx final").await?;
    Ok(())
}

/// Messages E and the seller's receipt of it, then a backup of the seller's daemon taken before
/// it releases F (a stale store, INV-0001-20). Returns the backup.
async fn seller_backup_before_f(
    env: &TestEnv,
    t: &mut Traders,
) -> anyhow::Result<tempfile::TempDir> {
    use Side::{Buyer, Seller};
    let buyer_release = t
        .daemon(Buyer)?
        .musig
        .get_partial_signatures(PartialSignaturesRequest {
            trade_id: TRADE_ID.to_owned(),
            peers_nonce_shares: None,
            redirection_receivers: vec![],
            buyer_ready_to_release: true,
        })
        .await?
        .into_inner();
    t.daemon(Seller)?
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: buyer_release
                .swap_tx_input_partial_signature
                .context("buyer must release swap sig")?,
            seller_ready_to_release: false,
        })
        .await?;
    let backup = tempfile::tempdir()?;
    t.kill(Seller);
    copy_dir(t.dirs[Seller as usize].path(), backup.path())?;
    t.start(env, Seller).await?;
    Ok(backup)
}

/// The seller's daemon runs from `backup` (see [`seller_backup_before_f`]): it never released F.
async fn restore_seller(
    env: &TestEnv,
    t: &mut Traders,
    backup: &tempfile::TempDir,
) -> anyhow::Result<()> {
    use Side::Seller;
    t.kill(Seller);
    let dir = t.dirs[Seller as usize].path().to_owned();
    std::fs::remove_dir_all(&dir)?;
    copy_dir(backup.path(), &dir)?;
    assert_eq!(
        trade_status(t.start(env, Seller).await?, TRADE_ID)
            .await?
            .state,
        "BuyerReadyToRelease",
        "the restored seller never released F"
    );
    Ok(())
}

/// The confirmed Warning Tx `warning_tx` of the seller is answered by the buyer's Penalty Tx, as
/// the buyer holds the full key of the seller's escrow, and the buyer's closed trade closes
/// Penalty on it. Neither trader reads `warningObligationsEnded` true from
/// the Warning Tx's block on, also once the Penalty Tx is final, since a Penalty Tx spends an
/// escrow and not a payout.
async fn sellers_warning_penalised_by_the_buyer(
    env: &TestEnv,
    t: &mut Traders,
    warning_tx: &Transaction,
) -> anyhow::Result<()> {
    use Side::{Buyer, Seller};
    let escrow = OutPoint::new(warning_tx.compute_txid(), 0);
    let penalty = wait_for("the buyer's Penalty Tx in the mempool", || {
        let spend = mempool_spend_of(env, escrow);
        async move { spend }
    })
    .await?;
    let both = [Buyer, Seller];
    assert_obligations_ended(t, env, &both, false, "the Warning Tx confirmed").await?;
    mine_exactly(env, &[&penalty])?;
    wait_for_state(t, Buyer, "TradeClosed:Penalty").await?;
    assert_obligations_ended(t, env, &both, false, "the Penalty Tx confirmed").await?;
    for _ in 1..protocol::chain_watch::FINAL_DEPTH {
        mine_empty(env)?;
    }
    let status = settled_status(t.daemon(Buyer)?, env, TRADE_ID).await?;
    assert_eq!(status.state, "TradeClosed:Penalty");
    assert_obligations_ended(t, env, &both, false, "the Penalty Tx final").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sellers_warning_that_beats_a_reorged_swap_tx_is_penalised_by_the_forced_buyer()
-> anyhow::Result<()> {
    // Forced as buyer with the peer key held, and the ADR-0004 D6 row of a buyer in
    // TradeClosed(Forced) whose Swap Tx is reorged out: the seller releases F and its daemon
    // sends the due Swap Tx. The seller then runs from a backup taken before F and posts its
    // Warning Tx once valid, which the node refuses, as the Swap Tx holds SP. A block takes the
    // Swap Tx and the buyer's daemon closes Forced on it with the share it reveals, so the buyer
    // holds the full key of the seller's escrow. That block leaves the chain and a miner takes
    // the Warning Tx instead; the buyer's closed trade answers with its Penalty Tx. Both daemons
    // sync from compact block filters and send through the node's P2P port, so the node's
    // refusal of the Warning Tx is no answer to PublishWarningTx.
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CompactFilters)?;
    let deposit = trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let deposit_txid: Txid = deposit.txids.deposit_tx_id.parse()?;
    let rpc = env.bitcoin_core_rpc_client()?;
    let deposit_tx = rpc.get_raw_transaction(&deposit_txid, None)?;
    let vout = deposit_tx
        .output
        .iter()
        .position(|o| o.value == SELLERS_SECURITY_DEPOSIT)
        .context("no seller payout")?;
    let seller_payout = OutPoint::new(deposit_txid, u32::try_from(vout)?);
    let backup = seller_backup_before_f(&env, &mut t).await?;

    // --- Message F; the seller's daemon sends the due Swap Tx ---
    let seller = t.daemon(Seller)?;
    seller
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: vec![],
            seller_ready_to_release: true,
        })
        .await?;
    let released_at = u32::try_from(env.block_count()?)?;
    wait_for_trade_status(seller, "the due tip, g_wait blocks after F", |s| {
        s.swap_due_tip == released_at + 1
    })
    .await?;
    mine_empty(&env)?;
    let swap_tx = wait_for("the due Swap Tx in the mempool", || {
        let found = mempool_spend_of(&env, seller_payout);
        async move { found }
    })
    .await?;
    wait_for_state(&mut t, Seller, "TradeClosed:Forced").await?;

    // --- The stale seller posts its Warning Tx while the Swap Tx is unconfirmed ---
    restore_seller(&env, &mut t, &backup).await?;
    let warning_tx =
        publish_warning_when_valid_mining(&mut env, &mut t, Seller, |env| mine_empty(env)).await?;
    let swap_txid = swap_tx.compute_txid();
    ensure!(
        rpc.get_mempool_entry(&swap_txid).is_ok(),
        "the Swap Tx is still unconfirmed"
    );

    // --- A block takes the Swap Tx, and the buyer closes Forced on it ---
    let swap_height = mine_exactly(&env, &[&swap_tx])?;
    wait_for_state(&mut t, Buyer, "TradeClosed:Forced").await?;
    // Over the wire: a CloseTrade with the Swap Tx is refused and changes nothing.
    let supplied = t
        .daemon(Buyer)?
        .musig
        .close_trade(CloseTradeRequest {
            trade_id: TRADE_ID.to_owned(),
            my_output_peers_prv_key_share: None,
            swap_tx: Some(consensus::serialize(&swap_tx)),
            penalty_tx_fee_rate: None,
        })
        .await
        .expect_err("a supplied Swap Tx is refused");
    assert_eq!(supplied.code(), Code::InvalidArgument);
    assert_reason(&supplied, Reason::InvalidRequest);
    assert_eq!(
        trade_status(t.daemon(Buyer)?, TRADE_ID).await?.state,
        "TradeClosed:Forced"
    );

    // --- That block leaves the chain; a miner takes the Warning Tx instead ---
    rpc.invalidate_block(&rpc.get_block_hash(u64::from(swap_height))?)?;
    ensure!(
        mine_raw(&env, &warning_tx)? == swap_height,
        "the Warning Tx is in the block that replaced the Swap Tx's"
    );
    ensure!(
        rpc.get_mempool_entry(&swap_txid).is_err(),
        "the Warning Tx's block evicted the Swap Tx"
    );
    // The new chain has only as much work as the old one, so a filter client stays on the old
    // one until a block more.
    mine_empty(&env)?;
    sellers_warning_penalised_by_the_buyer(&env, &mut t, &warning_tx).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sellers_warning_that_replaces_a_custom_payout_is_penalised_by_the_buyer_with_the_key()
-> anyhow::Result<()> {
    // Custom with the peer key held, and the ADR-0004 D6 row of a trader in
    // TradeClosed(Custom) whose payout is not final when the peer's Warning Tx confirms: the
    // seller releases F to the buyer, then runs from a backup taken before F. Both sign a custom
    // payout and the buyer closes on it. The buyer's late CloseTrade with the seller's share is
    // refused, as a Custom closure has no edge to a Cooperative one, but the share is kept
    // (ADR-0004 D4), so the buyer holds the full key of the seller's escrow, also after a
    // restart. The seller's Warning Tx replaces the payout in the mempool and confirms; the
    // buyer's closed trade answers with its Penalty Tx.
    use Side::{Buyer, Seller};
    let _watchdog = watchdog();
    let mut env = TestEnv::node_only()?;
    let mut t = Traders::new(EngineOn::CoreRpc)?;
    trade_to_confirmed_deposit(&mut env, &mut t).await?;
    let backup = seller_backup_before_f(&env, &mut t).await?;
    let sellers_share = t
        .daemon(Seller)?
        .musig
        .sign_swap_tx(SwapTxSignatureRequest {
            trade_id: TRADE_ID.to_owned(),
            swap_tx_input_peers_partial_signature: vec![],
            seller_ready_to_release: true,
        })
        .await?
        .into_inner()
        .peer_output_prv_key_share
        .context("F carries the seller's share")?;
    restore_seller(&env, &mut t, &backup).await?;

    // --- The custom payout: the buyer signs first and closes on the seller's PSBT ---
    let request = custom_payout_request(
        SELLERS_SECURITY_DEPOSIT + TRADE_AMOUNT / 2,
        FeeRate::from_sat_per_kwu(300),
    );
    sign_custom_payout(t.daemon(Buyer)?, request.clone()).await?;
    let sellers = sign_custom_payout(t.daemon(Seller)?, request).await?;
    let response = t
        .daemon(Buyer)?
        .musig
        .custom_close_trade(custom_close(sellers.psbt))
        .await?
        .into_inner();
    let payout_txid =
        consensus::deserialize::<Transaction>(&response.custom_payout_tx)?.compute_txid();
    wait_for_mempool(&env, payout_txid, "the Custom Payout Tx").await?;

    // --- The seller's share comes late ---
    let late = t
        .daemon(Buyer)?
        .musig
        .close_trade(CloseTradeRequest {
            trade_id: TRADE_ID.to_owned(),
            my_output_peers_prv_key_share: Some(sellers_share),
            swap_tx: None,
            penalty_tx_fee_rate: None,
        })
        .await
        .expect_err("a Custom closure has no edge to a Cooperative one");
    assert_reason(&late, Reason::IllegalState);
    t.kill(Buyer);
    assert_eq!(
        trade_status(t.start(&env, Buyer).await?, TRADE_ID)
            .await?
            .state,
        "TradeClosed:Custom"
    );

    // --- Empty blocks until the seller's Warning Tx is valid; it replaces the payout ---
    let warning_tx =
        publish_warning_when_valid_mining(&mut env, &mut t, Seller, |env| mine_empty(env)).await?;
    wait_for_mempool(&env, warning_tx.compute_txid(), "the Warning Tx").await?;
    let rpc = env.bitcoin_core_rpc_client()?;
    ensure!(
        rpc.get_mempool_entry(&payout_txid).is_err(),
        "the Warning Tx replaced the payout"
    );
    mine_exactly(&env, &[&warning_tx])?;
    sellers_warning_penalised_by_the_buyer(&env, &mut t, &warning_tx).await
}
