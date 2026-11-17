use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bdk_bitcoind_rpc::bitcoincore_rpc::{Auth, Client as BitcoinCoreClient};
use bdk_wallet::bitcoin::Network;
use bmp_tracing::tracing::{error, info, warn};
use chain::CBFScanner;
use clap::Parser;
use rpc::bmp_wallet_service::{
    BMPWalletServiceImpl, BitcoinCoreChainApi, BmpWalletImpl, BmpWalletServer,
};
use rpc::server::{MusigImpl, MusigServer, WalletImpl, WalletServer, trades_allowed_on};
use rpc::wallet::WalletServiceImpl;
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
    let musig = if let Some(service) = &bmp_wallet {
        if !trades_allowed_on(cli.wallet_network) {
            warn!(
                network = %cli.wallet_network,
                "MuSig trades are disabled on this network until open trades survive a restart."
            );
        }
        // SR-23: loopback only, but no authentication yet.
        warn!("Any local process that can reach the gRPC port can trade with the wallet's funds.");
        MusigImpl::with_trade_wallet(Arc::clone(service) as _)
    } else {
        warn!("No --wallet-dir given: the MuSig trade service will refuse every trade.");
        MusigImpl::default()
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
    if let Some(wallet_sync) = wallet_sync {
        // Trades and their confirmation streams rely on the wallet seeing the chain, so the
        // daemon stops rather than serve on with a wallet that has silently stopped syncing.
        tokio::select! {
            result = serve => result?,
            ended = wallet_sync => {
                let reason = match ended {
                    Ok(Ok(never)) => match never {},
                    Ok(Err(e)) => e.to_string(),
                    Err(e) => e.to_string(),
                };
                error!("The BMP wallet sync task ended ({reason}); stopping.");
                return Err(format!("the BMP wallet sync task ended: {reason}").into());
            }
        }
    } else {
        serve.await?;
    }

    Ok(())
}
