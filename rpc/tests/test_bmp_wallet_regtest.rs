//! Regtest tests of the bisq2-facing `wallet.Wallet` service against a real chain: the daemon's
//! `BMPWalletServiceImpl` syncs over compact block filters from bitcoind's P2P port, as in
//! production, and publishes through bitcoind's RPC.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, ensure};
use bdk_wallet::bitcoin::Network;
use chain::CBFScanner;
use rpc::auth::{AuthToken, BearerAuth, InstanceId};
use rpc::bmp_wallet_service::{BMPWalletServiceImpl, BitcoinCoreChainApi, BmpWalletImpl};
use rpc::daemon::{self, DaemonImpl, Services};
use rpc::pb::bmp_wallet::wallet_client::WalletClient;
use rpc::pb::bmp_wallet::{
    GetBalanceRequest, GetSeedWordsRequest, GetUnusedAddressRequest, IsWalletReadyRequest,
    OpenOrCreateWalletRequest, PubAddressInfo, RestoreWalletRequest, SendToAddressRequest,
    SubscribeWalletEventsRequest, WalletEvent,
};
use rpc::server::MusigImpl;
use testenv::{TestEnv, procs};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tonic::Streaming;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Channel;

/// The bound of each test ([`procs::Watchdog::for_test`]).
const TEST_BOUND: Duration = Duration::from_secs(600);

const PASSWORD: &str = "Regtest-Passw0rd";
const POLL_PERIOD: Duration = Duration::from_millis(200);
/// How long a wallet may take to see a change on the chain.
const TIMEOUT: Duration = Duration::from_secs(60);

/// A daemon serving `wallet.Wallet` over a CBF-synced wallet in `wallet_dir`, behind the token
/// check as musigd serves it.
struct Daemon {
    wallet: WalletClient<InterceptedService<Channel, BearerAuth>>,
    server: JoinHandle<Result<(), tonic::transport::Error>>,
    sync: JoinHandle<rpc::wallet::Result<futures_util::never::Never>>,
}

impl Daemon {
    async fn start(env: &TestEnv, wallet_dir: &Path) -> anyhow::Result<Self> {
        let peer = env.p2p_socket_addr().context("bitcoind has no P2P port")?;
        let broadcaster = BitcoinCoreChainApi::new(Arc::new(env.bitcoin_core_rpc_client()?));
        let service = Arc::new(
            BMPWalletServiceImpl::new(wallet_dir, Network::Regtest)
                .with_chain_data_source(CBFScanner::from_hostnames(&[peer.to_string()])?)
                .with_broadcaster(Arc::new(broadcaster))
                .with_poll_period(POLL_PERIOD),
        );
        let sync = Arc::clone(&service).spawn_connection();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let token = AuthToken::generate();
        let auth = BearerAuth::new(&token);
        let services = Services {
            musig: MusigImpl::default(),
            daemon: DaemonImpl::new(Network::Regtest, InstanceId::generate(), None),
            wallet: Some(BmpWalletImpl {
                wallet_service: service,
            }),
            legacy_wallet: None,
        };
        let server = tokio::spawn(daemon::serve(
            listener,
            token,
            services,
            std::future::pending(),
        ));
        let channel = Channel::from_shared(format!("http://{addr}"))?
            .connect()
            .await?;
        Ok(Self {
            wallet: WalletClient::with_interceptor(channel, auth),
            server,
            sync,
        })
    }

    async fn new_address(&mut self) -> anyhow::Result<String> {
        Ok(self
            .wallet
            .get_unused_address(GetUnusedAddressRequest {})
            .await?
            .into_inner()
            .address
            .context("missing address")?
            .address)
    }

    async fn confirmed_balance(&mut self) -> anyhow::Result<u64> {
        Ok(self
            .wallet
            .get_balance(GetBalanceRequest {})
            .await?
            .into_inner()
            .confirmed)
    }

    fn stop(self) {
        self.server.abort();
        self.sync.abort();
    }
}

/// The next event of `events` that satisfies `wanted`, failing after [`TIMEOUT`].
async fn next_event_where(
    events: &mut Streaming<WalletEvent>,
    wanted: impl Fn(&WalletEvent) -> bool,
) -> anyhow::Result<WalletEvent> {
    let wait = async {
        loop {
            let event = events.message().await?.context("the event stream ended")?;
            if wanted(&event) {
                return anyhow::Ok(event);
            }
        }
    };
    tokio::time::timeout(TIMEOUT, wait)
        .await
        .context("no such wallet event in time")?
}

fn confirmed(event: &WalletEvent) -> u64 {
    event.balance.as_ref().map_or(0, |b| b.confirmed)
}

fn trusted_pending(event: &WalletEvent) -> u64 {
    event.balance.as_ref().map_or(0, |b| b.trusted_pending)
}

#[tokio::test(flavor = "multi_thread")]
async fn wallet_event_stream_reports_payments_and_their_confirmation() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    let dir = tempfile::tempdir()?;
    let mut daemon = Daemon::start(&env, dir.path()).await?;
    daemon
        .wallet
        .open_or_create_wallet(OpenOrCreateWalletRequest {
            password: PASSWORD.to_owned(),
        })
        .await?;
    let mut events = daemon
        .wallet
        .subscribe_wallet_events(SubscribeWalletEventsRequest {})
        .await?
        .into_inner();
    let first = next_event_where(&mut events, |_| true).await?;
    ensure!(
        first.balance_changed && first.transactions_changed && first.utxos_changed,
        "the first event is the current state: {first:?}"
    );

    // Incoming: compact block filters never show the mempool, so the payment shows once mined.
    let received = 1_000_000;
    let address = daemon.new_address().await?;
    env.fund_address(
        &address
            .parse::<bdk_wallet::bitcoin::Address<_>>()?
            .require_network(Network::Regtest)?,
        bdk_wallet::bitcoin::Amount::from_sat(received),
    )?;
    env.mine_block()?;
    let funded = next_event_where(&mut events, |e| confirmed(e) == received).await?;
    ensure!(
        funded.balance_changed && funded.transactions_changed && funded.utxos_changed,
        "{funded:?}"
    );
    ensure!(funded.sequence > first.sequence, "{funded:?}");

    // Outgoing: the wallet records its own payment at once, and its confirmation with the block.
    let sent = 300_000;
    daemon
        .wallet
        .send_to_address(SendToAddressRequest {
            passphrase: PASSWORD.to_owned(),
            address: Some(PubAddressInfo {
                address: env.new_address()?.to_string(),
            }),
            amount: sent,
            fee_rate_per_kwu: None,
        })
        .await?;
    let pending = next_event_where(&mut events, |e| confirmed(e) == 0).await?;
    ensure!(
        pending.balance_changed && pending.transactions_changed && pending.utxos_changed,
        "{pending:?}"
    );
    let change = trusted_pending(&pending);
    ensure!(change > 0 && change < received - sent, "{pending:?}");

    env.mine_block()?;
    let mined = next_event_where(&mut events, |e| confirmed(e) == change).await?;
    ensure!(
        mined.balance_changed && mined.transactions_changed,
        "{mined:?}"
    );
    ensure!(trusted_pending(&mined) == 0, "{mined:?}");
    ensure!(mined.tip_height > funded.tip_height, "{mined:?}");

    daemon.stop();
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn restored_wallet_sees_its_funds_over_grpc() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    let original_dir = tempfile::tempdir()?;
    let mut original = Daemon::start(&env, original_dir.path()).await?;
    original
        .wallet
        .open_or_create_wallet(OpenOrCreateWalletRequest {
            password: PASSWORD.to_owned(),
        })
        .await?;
    let amount = 250_000;
    let address = original.new_address().await?;
    env.fund_address(
        &address
            .parse::<bdk_wallet::bitcoin::Address<_>>()?
            .require_network(Network::Regtest)?,
        bdk_wallet::bitcoin::Amount::from_sat(amount),
    )?;
    env.mine_block()?;
    let words = original
        .wallet
        .get_seed_words(GetSeedWordsRequest {
            password: PASSWORD.to_owned(),
        })
        .await?
        .into_inner()
        .seed_words;
    original.stop();

    let dir = tempfile::tempdir()?;
    let mut restored = Daemon::start(&env, dir.path()).await?;
    restored
        .wallet
        .restore_wallet(RestoreWalletRequest {
            seed_words: words,
            password: PASSWORD.to_owned(),
        })
        .await?;
    tokio::time::timeout(TIMEOUT, async {
        loop {
            let ready = restored
                .wallet
                .is_wallet_ready(IsWalletReadyRequest {})
                .await?
                .into_inner()
                .ready;
            if ready && restored.confirmed_balance().await? == amount {
                return anyhow::Ok(());
            }
            tokio::time::sleep(POLL_PERIOD).await;
        }
    })
    .await
    .context("the restored wallet did not see its funds in time")??;

    restored.stop();
    Ok(())
}
