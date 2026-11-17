use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bdk_bitcoind_rpc::bitcoincore_rpc::{Auth, Client as BitcoinCoreClient};
use bdk_wallet::bitcoin::Network;
use bmp_tracing::tracing::{error, info, warn};
use chain::CBFScanner;
use chain::observe::ChainSource as _;
use clap::Parser;
use rpc::bmp_wallet_service::{
    BMPWalletServiceImpl, BitcoinCoreChainApi, BmpWalletImpl, BmpWalletServer,
};
use rpc::chain_backend::CoreRpcChain;
use rpc::chain_engine::{ChainEngine, MemoryOutbox};
use rpc::server::{MusigImpl, MusigServer, WalletImpl, WalletServer, trades_allowed_on};
use rpc::wallet::WalletServiceImpl;
use tokio::task::JoinHandle;
use tonic::transport::Server;

#[derive(Debug, Parser)]
#[command(version, about, long_about = None)]
#[expect(
    clippy::doc_markdown,
    reason = "doc comments are used verbatim by Clap and not intended to be markdown"
)]
struct Cli {
    /// The port of the MuSig daemon
    #[arg(short, long, default_value_t = 50051)]
    port: u16,

    /// Bitcoin Core RPC URL.
    #[arg(long, default_value = "http://localhost:18443")]
    bitcoin_rpc_url: String,

    /// Bitcoin Core RPC username
    #[arg(long)]
    bitcoin_rpc_user: Option<String>,

    /// Bitcoin Core RPC password
    #[arg(long)]
    bitcoin_rpc_pass: Option<String>,

    /// Directory holding the BMP wallet database. When set, the bisq2-facing wallet.Wallet
    /// service is served from a BMPWallet in this directory. The wallet itself is opened (or
    /// created) by the client through the OpenOrCreateWallet RPC, which carries the wallet
    /// password, so no password is taken on the command line.
    #[arg(long)]
    wallet_dir: Option<PathBuf>,

    /// Bitcoin network the BMP wallet operates on.
    #[arg(long, default_value = "regtest")]
    wallet_network: Network,

    /// Peer (host:port) for compact-block-filter syncing of the BMP wallet. Repeatable. With no
    /// peer given the wallet does not sync, but every non-chain operation still works.
    #[arg(long = "wallet-peer")]
    wallet_peers: Vec<String>,

    /// Seconds between BMP wallet re-syncs. Integration tests lower this so they don't have to
    /// wait out the default.
    #[arg(long)]
    wallet_poll_secs: Option<u64>,

    /// Run the daemon's chain engine on the Bitcoin Core RPC node (ADR-0005 D3 (d)): it watches
    /// every trade's deposit and outputs, resubmits the trade txs it broadcast until they are
    /// final, closes the buyer's trade from a Swap Tx on chain, and serves
    /// SubscribeTradeChainStatus. Needs --wallet-dir. The node is trusted with every watched
    /// output, so it should be the user's own and local; this mode has none of the privacy of
    /// compact block filters, whose backend is not written yet. Without this flag nothing watches
    /// the chain for open trades. musigd exits at start if the node gives no tip or is on another
    /// network than the wallet. Syncs every --wallet-poll-secs (default 10, at least 1).
    #[arg(long)]
    chain_watch: bool,
}

const DEFAULT_CHAIN_WATCH_SECS: u64 = 10;

/// The chain engine on the Bitcoin Core RPC node, scanning from its tip. Fails rather than
/// scanning the whole chain from genesis when the node gives no tip, and rather than watching
/// another chain than the wallet's.
async fn core_rpc_chain_engine(
    rpc_client: &Arc<BitcoinCoreClient>,
    network: Network,
) -> Result<Arc<ChainEngine>, Box<dyn Error>> {
    let core = Arc::new(CoreRpcChain::new(Arc::clone(rpc_client)));
    let node_network = core.network().await?;
    if node_network != network {
        return Err(format!(
            "--chain-watch: the Bitcoin Core node is on {node_network}, the wallet on {network}"
        )
        .into());
    }
    let base_height = core.tip().await?.height;
    info!(
        base_height,
        "Chain engine on Bitcoin Core RPC; its outbox is not persisted."
    );
    Ok(Arc::new(ChainEngine::new(
        Arc::clone(&core) as _,
        core,
        Arc::new(MemoryOutbox::default()),
        base_height,
    )))
}

/// `musig` with the chain engine and its task if `--chain-watch` is given, else as it is, with a
/// warning when trades run unwatched.
async fn with_chain_watch(
    musig: MusigImpl,
    cli: &Cli,
    rpc_client: &Arc<BitcoinCoreClient>,
) -> Result<(MusigImpl, Option<JoinHandle<()>>), Box<dyn Error>> {
    if !cli.chain_watch {
        if trades_allowed_on(cli.wallet_network) {
            warn!(
                "No --chain-watch: nothing watches the chain for open trades. A peer's Warning \
                 Tx, a Swap Tx and a conflicting spend of a deposit input go unseen."
            );
        }
        return Ok((musig, None));
    }
    let secs = cli.wallet_poll_secs.unwrap_or(DEFAULT_CHAIN_WATCH_SECS);
    if secs == 0 {
        return Err("--chain-watch needs a --wallet-poll-secs of at least 1".into());
    }
    let engine = core_rpc_chain_engine(rpc_client, cli.wallet_network).await?;
    let (musig, driver) = musig.with_chain_engine(engine, Duration::from_secs(secs));
    Ok((musig, Some(driver)))
}

/// Waits for `task`, if there is one, to end, and says why; without a task it never returns.
async fn ended<T>(task: Option<JoinHandle<T>>, why: impl FnOnce(T) -> String) -> String {
    match task {
        Some(task) => task.await.map_or_else(|e| e.to_string(), why),
        None => std::future::pending().await,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let cli: Cli = Cli::parse();
    bmp_tracing::init("info");
    // Create RPC client. (No connection is made at this point.)
    let rpc_client = {
        let auth = if let (Some(user), Some(pass)) = (&cli.bitcoin_rpc_user, &cli.bitcoin_rpc_pass)
        {
            Auth::UserPass(user.clone(), pass.clone())
        } else {
            Auth::None
        };
        Arc::new(BitcoinCoreClient::new(&cli.bitcoin_rpc_url, auth)?)
    };

    let addr = format!("127.0.0.1:{}", cli.port).parse()?;
    let wallet = WalletImpl {
        wallet_service: Arc::new(WalletServiceImpl::new()),
    };
    wallet
        .wallet_service
        .clone()
        .spawn_connection(Arc::clone(&rpc_client));

    // The bisq2-facing wallet service is optional: without --wallet-dir there is no BMPWallet to
    // serve, and so no wallet to fund trades from either.
    let (bmp_wallet, wallet_sync) = if let Some(dir) = &cli.wallet_dir {
        let mut service = BMPWalletServiceImpl::new(dir.clone(), cli.wallet_network)
            .with_broadcaster(Arc::new(BitcoinCoreChainApi::new(Arc::clone(&rpc_client))));

        if let Some(secs) = cli.wallet_poll_secs {
            service = service.with_poll_period(Duration::from_secs(secs));
        }

        let peers = &cli.wallet_peers;
        if peers.is_empty() {
            warn!("No --wallet-peer given: the BMP wallet will not sync with the chain.");
        } else {
            info!(
                peer_count = peers.len(),
                "Syncing the BMP wallet over compact block filters once it has been opened."
            );
            service = service.with_chain_data_source(CBFScanner::from_hostnames(&peers.clone()));
        }

        let service = Arc::new(service);
        let wallet_sync = Arc::clone(&service).spawn_connection();
        (Some(service), Some(wallet_sync))
    } else {
        (None, None)
    };

    // Trades are funded from, signed by and paid out to the same BMPWallet the user sees.
    let (musig, chain_driver) = if let Some(service) = &bmp_wallet {
        if !trades_allowed_on(cli.wallet_network) {
            warn!(
                network = %cli.wallet_network,
                "MuSig trades are disabled on this network until open trades survive a restart."
            );
        }
        // SR-23: loopback only, but no authentication yet.
        warn!("Any local process that can reach the gRPC port can trade with the wallet's funds.");
        let musig = MusigImpl::with_trade_wallet(Arc::clone(service) as _);
        with_chain_watch(musig, &cli, &rpc_client).await?
    } else {
        warn!("No --wallet-dir given: the MuSig trade service will refuse every trade.");
        if cli.chain_watch {
            warn!("--chain-watch needs --wallet-dir; no chain engine runs.");
        }
        (MusigImpl::default(), None)
    };

    let mut server = Server::builder()
        .add_service(MusigServer::new(musig))
        .add_service(WalletServer::new(wallet));

    if let Some(service) = bmp_wallet {
        server = server.add_service(BmpWalletServer::new(BmpWalletImpl {
            wallet_service: service,
        }));
    }

    info!(port = cli.port, "Starting gRPC server.");
    let serve = server.serve(addr);
    // Trades and their confirmation streams rely on the wallet seeing the chain, and open trades
    // on the chain engine watching it, so the daemon stops rather than serve on with either task
    // silently gone.
    let wallet_sync = ended(wallet_sync, |result| match result {
        Ok(never) => match never {},
        Err(e) => e.to_string(),
    });
    let chain_driver = ended(chain_driver, |()| "it returned".to_owned());
    tokio::select! {
        result = serve => result?,
        reason = wallet_sync => {
            error!("The BMP wallet sync task ended ({reason}); stopping.");
            return Err(format!("the BMP wallet sync task ended: {reason}").into());
        }
        reason = chain_driver => {
            error!("The chain engine task ended ({reason}); stopping.");
            return Err(format!("the chain engine task ended: {reason}").into());
        }
    }

    Ok(())
}
