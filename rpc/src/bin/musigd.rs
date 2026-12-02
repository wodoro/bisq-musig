use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use std::{fmt, fs};

use bdk_bitcoind_rpc::bitcoincore_rpc::{Auth, Client as BitcoinCoreClient};
use bdk_wallet::bitcoin::Network;
use bmp_tracing::LogConfig;
use bmp_tracing::tracing::{error, info, warn};
use chain::CBFScanner;
use chain::cbf::{CbfChain, CbfConfig};
use chain::observe::ChainSource as _;
use clap::Parser;
use futures_util::never::Never;
use rpc::auth::{self, AuthToken, BindPolicy, Cookie, InstanceId};
use rpc::bmp_wallet_service::{
    BMPWalletServiceImpl, BitcoinCoreChainApi, BmpWalletImpl, CoreThenPeersChainApi,
};
use rpc::chain_backend::{CoreRpcChain, NodeChain};
use rpc::chain_engine::ChainEngine;
use rpc::daemon::{self, DaemonImpl, DaemonWallet, Services};
use rpc::fee_estimate::FeeEstimator;
use rpc::lifecycle::{self, DataDir, DataDirError, OwnerWatch, exit_code};
use rpc::server::{MusigImpl, SETUP_SWEEP_PERIOD, WalletImpl, trades_allowed_on};
use rpc::trade_store::{STORE_FILE, StoreOutbox};
use rpc::wallet::WalletServiceImpl;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(version, about, long_about = None)]
#[expect(
    clippy::doc_markdown,
    reason = "doc comments are used verbatim by Clap and not intended to be markdown"
)]
struct Cli {
    /// The port of the MuSig daemon on 127.0.0.1. With 0 the system picks a free port; the cookie
    /// names the port bound.
    #[arg(short, long, default_value_t = 50051)]
    port: u16,

    /// Directory of the daemon's lock and cookie files and of its trade store, created
    /// owner-only. One daemon per directory: a second one exits with code 75. After binding the
    /// port, musigd writes musigd.cookie here with the port, its pid, a random instance id and the
    /// token that every call must send as `authorization: Bearer <token>`. With --wallet-dir the
    /// trades and the chain engine's outbox are kept here in musig_trades.db3, encrypted with a
    /// key from the wallet's seed words, which opens once the wallet is open; until then every
    /// MuSig call is UNAVAILABLE. Keep one data directory per wallet: a store belongs to the
    /// wallet whose seed words opened it.
    #[arg(long)]
    data_dir: PathBuf,

    /// Append the log to this file, created owner-only, instead of writing it to stdout.
    #[arg(long)]
    log_file: Option<PathBuf>,

    /// Exit when the process with this pid ends, so that the daemon does not outlive the
    /// application that started it. Normally the pid of the parent.
    #[arg(long)]
    owner_pid: Option<u32>,

    /// Bitcoin Core RPC URL, without credentials (see --bitcoin-rpc-credentials-file).
    #[arg(long, default_value = "http://localhost:18443")]
    bitcoin_rpc_url: String,

    /// File with the Bitcoin Core RPC credentials as `user:password`, such as the node's .cookie
    /// file. Without it no credentials are sent. (No password on the command line, where every
    /// local user can read it.)
    #[arg(long)]
    bitcoin_rpc_credentials_file: Option<PathBuf>,

    /// Directory holding the BMP wallet database. When set, the bisq2-facing wallet.Wallet
    /// service is served from a BMPWallet in this directory. The wallet itself is opened (or
    /// created) by the client through the OpenOrCreateWallet RPC, which carries the wallet
    /// password, so no password is taken on the command line. Trades are kept in --data-dir.
    #[arg(long)]
    wallet_dir: Option<PathBuf>,

    /// Bitcoin network the BMP wallet operates on.
    #[arg(long, default_value = "regtest")]
    wallet_network: Network,

    /// Peer (host:port) for compact-block-filter syncing of the BMP wallet. Repeatable; a peer
    /// named twice counts once. An IPv4 address goes as four decimal numbers, an IPv6 one in
    /// brackets. Needed with --wallet-dir on every network but regtest, and on mainnet two peers
    /// on distinct IP addresses at least: a mainnet sync asks two peers to agree on every filter
    /// header, so that one alone cannot hide a payment. On mainnet each peer must be an IP
    /// address, as a host name can resolve to several addresses of one node, each dialed as a
    /// peer of its own, and two peers on one IP address count once. With no peer the wallet does
    /// not sync: it sees no funds, and a wallet that has not synced hands out no address and makes
    /// no payment after a restart, nor a restored one at all. A sync dials these peers only and
    /// fails once it has fewer live peers than it needs and no named peer left to dial, and the
    /// next poll starts it over. On the test networks a second peer is a failover only, not a
    /// cross-check: the sync trusts whichever peer serves it. On mainnet a sync outlasts the loss
    /// of a peer only with a third named one, and musigd warns at start without one. The quorum
    /// checks only as far as the peers are independent: name nodes run apart, reached over paths
    /// no one party controls; two addresses of one machine (its IPv4 and its IPv6 one) still count
    /// as two peers. Name more than the network needs for a wallet restore, whose scan may take
    /// hours.
    #[arg(long = "wallet-peer")]
    wallet_peers: Vec<String>,

    /// Seconds between BMP wallet re-syncs. Integration tests lower this so they don't have to
    /// wait out the default.
    #[arg(long)]
    wallet_poll_secs: Option<u64>,

    /// Developer only: also serve the legacy walletrpc.Wallet service for musig-cli, backed by
    /// the Bitcoin Core node's wallet.
    #[arg(long)]
    dev_legacy_wallet_rpc: bool,

    /// Run the daemon's chain engine on the Bitcoin Core RPC node (ADR-0005 D3 (d)) instead of on
    /// compact block filters from the --wallet-peer peers. The chain engine watches every trade's
    /// deposit and outputs, resubmits the trade txs it broadcast until they are final, closes the
    /// buyer's trade from a Swap Tx on chain, and serves SubscribeTradeChainStatus; it needs
    /// --wallet-dir. Without this flag, on regtest, it runs on compact block filters if a
    /// --wallet-peer is given (ADR-0005 D3 (a)), and trade txs go out through the peers when the
    /// node does not answer. The peers then see which blocks the daemon fetches and which txs it
    /// sends, so they should be the user's own. On the other networks that filter node would
    /// download every header and filter from genesis at each start, so there nothing watches the
    /// chain for open trades without this flag. With this flag the node is trusted with every
    /// watched output, so it should be the user's own and local, every tx goes to it only, and
    /// musigd exits at start if the node gives no tip or is on another network than the wallet.
    /// The engine fetches every block from the oldest open trade's start height, so musigd also
    /// exits at start (code 78) if the node prunes blocks. Syncs every --wallet-poll-secs
    /// (default 10, at least 1).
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
    outbox: Arc<StoreOutbox>,
) -> Result<(Arc<ChainEngine>, Arc<FeeEstimator>), Failure> {
    let core = Arc::new(CoreRpcChain::new(Arc::clone(rpc_client)));
    let node = core
        .node_chain()
        .await
        .map_err(|e| Failure::other(format!("--chain-watch: {e}")))?;
    check_node(network, node)?;
    let base_height = core
        .tip()
        .await
        .map_err(|e| Failure::other(format!("--chain-watch: {e}")))?
        .height;
    info!(base_height, "Chain engine on Bitcoin Core RPC.");
    // The node also gives the fee estimate while the client pushed no fresh one (ADR-0003 D1).
    let estimator = Arc::new(FeeEstimator::for_network(network, Arc::clone(&core) as _));
    let engine = Arc::new(ChainEngine::new(
        Arc::clone(&core) as _,
        core,
        outbox,
        base_height,
    ));
    Ok((engine, estimator))
}

/// Whether the chain engine may watch the trades of a wallet on `wallet` on `node`. It must be on
/// the wallet's chain, and it must keep every block: the engine rescans from the start height of
/// the oldest open trade (ADR-0005 D4) and fetches each block it scans, so a block a pruned node
/// deleted would fail every sync and leave every trade unwatched. Any pruning node is
/// refused, not only one whose prune height is above an open trade's start, since its pruning
/// can overtake a running daemon.
fn check_node(wallet: Network, node: NodeChain) -> Result<(), Failure> {
    if node.network != wallet {
        return Err(Failure::config(format!(
            "--chain-watch: the Bitcoin Core node is on {}, the wallet on {wallet}",
            node.network
        )));
    }
    if node.pruned {
        return Err(Failure::config(
            "--chain-watch: the Bitcoin Core node prunes its blocks, but the chain engine fetches \
             every block from the oldest open trade's start height, so it needs an unpruned node \
             (prune=0)",
        ));
    }
    Ok(())
}

/// Without a `--wallet-peer` the BMP wallet has no chain data source, so it never syncs: it sees
/// no funds, and a wallet that has not synced yet, reloaded at a restart or restored, hands out no
/// address and makes no payment for good. Only regtest, a developer's network, runs so, with a
/// warning. Off regtest the wallet also needs as many peers as the quorum of its network
/// ([`chain::required_peers`]), as its sync asks that many to agree on every filter header and
/// could never start with fewer: `peers` as [`distinct_peers`] counts them, by IP address on
/// mainnet.
fn check_wallet_source(
    has_wallet: bool,
    peers: &[String],
    network: Network,
) -> Result<(), Failure> {
    if !has_wallet || matches!(network, Network::Regtest) {
        return Ok(());
    }
    if peers.is_empty() {
        return Err(Failure::config(format!(
            "--wallet-dir on {network} needs a --wallet-peer: without one the wallet never syncs, \
             sees no funds, and after a restart or a restore hands out no address and makes no \
             payment (--chain-watch watches the trades only)"
        )));
    }
    let quorum = chain::required_peers(network);
    if peers.len() < usize::from(quorum) {
        return Err(Failure::config(format!(
            "--wallet-dir on {network} needs {quorum} --wallet-peer peers on distinct IP \
             addresses, not {}: its sync asks that many to agree on every compact block filter \
             header, so that one peer cannot hide a payment from the wallet, and it stops once it \
             lacks one; name more than {quorum} for a sync to outlast the loss of a peer",
            peers.len()
        )));
    }
    Ok(())
}

/// The warning for a wallet that names exactly the quorum of `peers` its network asks, where
/// that is more than one, as on mainnet: quorum peers are no spares, so its sync stops at the
/// first peer it loses.
fn spare_peer_warning(has_wallet: bool, peers: usize, network: Network) -> Option<String> {
    let quorum = usize::from(chain::required_peers(network));
    (has_wallet && quorum > 1 && peers == quorum).then(|| {
        format!(
            "--wallet-dir on {network} names {peers} --wallet-peer peers, exactly the quorum that \
             must agree on every filter header, and no spare: a sync stops at the first peer it \
             loses (a drop, an answer later than the response timeout, a restart of the peer), so \
             a long scan, as a restore's, may take many syncs or not finish. Name at least one \
             more peer."
        )
    })
}

/// `peers` in their order, each address once ([`chain::PeerAddress`]: spellings of one IP
/// address, `localhost` and the IPv4 loopback, a host name in any case). On `network`'s quorum
/// of more than one, as on mainnet, each must be an IP address, and peers on one IP address count
/// once, whatever their ports: `bip157` resolves a host name to every address it has and dials
/// each as a peer of its own, so one name of a dual-stack node, or of one party's nodes, would
/// make up the whole quorum, and two ports of one address are one host. Two addresses of one
/// machine (its IPv4 and its IPv6 one) still count twice: no check can tell them apart. Off
/// mainnet two names of one node count twice too. A peer that is no `host:port` is kept by its
/// spelling, for the parse to refuse.
///
/// # Errors
/// A host name where the quorum is more than one.
fn distinct_peers(peers: &[String], network: Network) -> Result<Vec<String>, Failure> {
    /// What makes two peers one.
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    enum Key {
        Ip(IpAddr),
        Address(chain::PeerAddress),
        Unparsed(String),
    }
    let by_ip = chain::required_peers(network) > 1;
    let mut seen = std::collections::BTreeSet::new();
    let mut kept = Vec::new();
    for peer in peers {
        let trimmed = peer.trim();
        let key = match chain::peer_address(trimmed) {
            Err(_) => Key::Unparsed(trimmed.to_ascii_lowercase()),
            Ok(address) if by_ip => Key::Ip(address.ip().ok_or_else(|| {
                Failure::config(format!(
                    "--wallet-peer {trimmed:?} on {network} must be an IP address with its port, \
                     as 203.0.113.5:8333 or [2001:db8::5]:8333, not a host name: a host name \
                     can resolve to several addresses of one node, which would then make up the \
                     whole quorum that must agree on every filter header"
                ))
            })?),
            Ok(address) => Key::Address(address),
        };
        if seen.insert(key) {
            kept.push(peer.clone());
        }
    }
    Ok(kept)
}

/// What the chain engine runs on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChainBackend {
    CoreRpc,
    CompactFilters,
    /// No engine: nothing watches the chain for open trades.
    None,
}

/// Whether a compact block filter node can download every header and filter from genesis at
/// each start. `bip157` keeps no headers on disk, so on any other network than regtest
/// trade calls would wait for that download (a later change: a recent checkpoint or persisted
/// headers, after which this goes).
const fn genesis_sync_is_cheap(network: Network) -> bool {
    matches!(network, Network::Regtest)
}

/// `--chain-watch` picks the Bitcoin Core RPC node; else the wallet's peers serve compact block
/// filters where [`genesis_sync_is_cheap`].
const fn chain_backend(chain_watch: bool, has_peers: bool, network: Network) -> ChainBackend {
    if chain_watch {
        ChainBackend::CoreRpc
    } else if has_peers && genesis_sync_is_cheap(network) {
        ChainBackend::CompactFilters
    } else {
        ChainBackend::None
    }
}

/// What to warn of when no chain engine runs: nothing, where trades are refused anyway.
const fn unwatched_warning(has_peers: bool, network: Network) -> Option<&'static str> {
    if !trades_allowed_on(network) {
        return None;
    }
    Some(if has_peers {
        "No --chain-watch: the chain engine runs on compact block filters by default on regtest \
         only, as on other networks their node would download the chain from genesis at each \
         start. Nothing watches the chain for open trades: a peer's Warning Tx, a Swap Tx and a \
         conflicting spend of a deposit input go unseen, and a closing tx is sent once per \
         CloseTrade or CustomCloseTrade call, to be repeated after an unknown outcome."
    } else {
        "Neither --chain-watch nor --wallet-peer: nothing watches the chain for open trades. A \
         peer's Warning Tx, a Swap Tx and a conflicting spend of a deposit input go unseen, and \
         a closing tx is sent once per CloseTrade or CustomCloseTrade call, to be repeated after \
         an unknown outcome."
    })
}

/// How often a running chain engine syncs.
fn engine_sync_period(wallet_poll_secs: Option<u64>) -> Result<Duration, Failure> {
    match wallet_poll_secs.unwrap_or(DEFAULT_CHAIN_WATCH_SECS) {
        0 => Err(Failure::config(
            "the chain engine (--chain-watch, or compact block filters with a --wallet-peer on \
             regtest) needs a --wallet-poll-secs of at least 1",
        )),
        secs => Ok(Duration::from_secs(secs)),
    }
}

/// The chain engine on a compact block filter node of the wallet's peers, which also sends the
/// trade txs. It scans from above the node's checkpoint, the lowest height it has a header for.
fn cbf_chain_engine(cbf: &CbfChain, outbox: Arc<StoreOutbox>) -> Arc<ChainEngine> {
    let base_height = cbf.base_height();
    info!(
        base_height,
        "Chain engine on compact block filters of the --wallet-peer peers."
    );
    Arc::new(ChainEngine::new(
        Arc::new(cbf.clone()) as _,
        Arc::new(cbf.clone()),
        outbox,
        base_height,
    ))
}

/// `musig` with the chain engine and its task on `backend`, else as it is, with a warning when
/// trades run unwatched.
async fn with_chain_watch(
    musig: MusigImpl,
    cli: &Cli,
    backend: ChainBackend,
    rpc_client: &Arc<BitcoinCoreClient>,
    cbf: Option<&CbfChain>,
    outbox: Arc<StoreOutbox>,
) -> Result<(MusigImpl, Option<JoinHandle<()>>), Failure> {
    let (engine, estimator) = match (backend, cbf) {
        (ChainBackend::None, _) => {
            let has_peers = !cli.wallet_peers.is_empty();
            if let Some(warning) = unwatched_warning(has_peers, cli.wallet_network) {
                warn!("{warning}");
            }
            return Ok((musig, None));
        }
        (ChainBackend::CoreRpc, _) => {
            let (engine, estimator) =
                core_rpc_chain_engine(rpc_client, cli.wallet_network, outbox).await?;
            (engine, Some(estimator))
        }
        // No fee estimate source on compact block filters: the daemon has what the client
        // pushes (`SetFeeRateEstimate`), and on regtest a fixed one.
        (ChainBackend::CompactFilters, Some(cbf)) => (cbf_chain_engine(cbf, outbox), None),
        (ChainBackend::CompactFilters, None) => {
            return Err(Failure::other(
                "no compact block filter node was built for the chain engine",
            ));
        }
    };
    let period = engine_sync_period(cli.wallet_poll_secs)?;
    let musig = match estimator {
        Some(estimator) => musig.with_fee_estimator(estimator),
        None => musig,
    };
    let (musig, driver) = musig.with_chain_engine(engine, period);
    Ok((musig, Some(driver)))
}

/// Waits for `task`, if there is one, to end, and says why; without a task it never returns.
async fn ended<T>(task: Option<JoinHandle<T>>, why: impl FnOnce(T) -> String) -> String {
    match task {
        Some(task) => task.await.map_or_else(|e| e.to_string(), why),
        None => std::future::pending().await,
    }
}

/// Resolves once SIGTERM or SIGINT (Ctrl-C) arrives. The handlers are in place on return, so a
/// signal sent from then on can no longer kill the daemon before it removes its cookie.
#[cfg(unix)]
fn stop_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        let signal = tokio::select! {
            _ = terminate.recv() => "SIGTERM",
            _ = interrupt.recv() => "SIGINT",
        };
        info!("Got {signal}; stopping.");
    })
}

/// Resolves once Ctrl-C arrives. The handler is in place on return, as on unix.
#[cfg(windows)]
fn stop_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
    Ok(async move {
        if ctrl_c.recv().await.is_some() {
            info!("Got Ctrl-C; stopping.");
        } else {
            error!("The Ctrl-C handler ended: Ctrl-C no longer stops the daemon cleanly.");
            std::future::pending().await
        }
    })
}

/// Why musigd stopped, with the exit code bisq2 acts on.
enum Failure {
    Config(String),
    DataDirInUse(String),
    Other(String),
}

impl Failure {
    fn other(error: impl fmt::Display) -> Self {
        Self::Other(error.to_string())
    }

    fn config(error: impl fmt::Display) -> Self {
        Self::Config(error.to_string())
    }

    const fn exit_code(&self) -> u8 {
        match self {
            Self::Config(_) => exit_code::CONFIG,
            Self::DataDirInUse(_) => exit_code::DATA_DIR_IN_USE,
            Self::Other(_) => exit_code::FAILURE,
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(why) | Self::DataDirInUse(why) | Self::Other(why) => f.write_str(why),
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // Help and version go to stdout and are no failure; a usage error is exit 78.
            let _printed = e.print();
            return ExitCode::from(if e.use_stderr() {
                exit_code::CONFIG
            } else {
                exit_code::OK
            });
        }
    };
    match run(cli) {
        Ok(()) => ExitCode::from(exit_code::OK),
        Err(failure) => {
            error!("musigd stops: {failure}");
            eprintln!("musigd: {failure}");
            ExitCode::from(failure.exit_code())
        }
    }
}

fn run(cli: Cli) -> Result<(), Failure> {
    // Before anything else, so that a second daemon on the same directory touches nothing.
    let data_dir = DataDir::lock(&cli.data_dir).map_err(|e| match e {
        DataDirError::InUse(_) => Failure::DataDirInUse(e.to_string()),
        DataDirError::Io { .. } => Failure::other(e),
        _ => Failure::config(e),
    })?;
    // From here on a cookie in the directory is one this run wrote.
    Cookie::remove_stale(data_dir.path())
        .map_err(|e| Failure::other(format!("cannot remove the stale cookie file: {e}")))?;
    let log = cli
        .log_file
        .clone()
        .map_or(LogConfig::Stdout, LogConfig::File);
    let logging = bmp_tracing::init_with_config("info", log)
        .map_err(|e| Failure::config(format!("log file: {e}")))?;
    if !logging && cli.log_file.is_some() {
        eprintln!("musigd: RUST_LOG turns logging off, so --log-file is not written");
    }
    let owner = cli
        .owner_pid
        .map(OwnerWatch::new)
        .transpose()
        .map_err(Failure::config)?;
    if has_userinfo(&cli.bitcoin_rpc_url) {
        return Err(Failure::config(
            "--bitcoin-rpc-url must not carry credentials, which every local user can read on \
             the command line: use --bitcoin-rpc-credentials-file",
        ));
    }
    let auth = bitcoin_rpc_auth(cli.bitcoin_rpc_credentials_file.as_deref())?;
    if !matches!(auth, Auth::None) && !is_loopback_url(&cli.bitcoin_rpc_url) {
        warn!(
            "The Bitcoin Core RPC credentials go unencrypted to a host that is not this machine: \
             reach the node through a tunnel or a loopback address."
        );
    }
    // A peer named twice would be dialed twice, and with a quorum it could stand in for a second
    // node.
    let peer_names = distinct_peers(&cli.wallet_peers, cli.wallet_network)?;
    let peers = CBFScanner::from_hostnames(&peer_names).map_err(Failure::config)?;
    check_wallet_source(cli.wallet_dir.is_some(), &peer_names, cli.wallet_network)?;
    if let Some(warning) = spare_peer_warning(
        cli.wallet_dir.is_some(),
        peer_names.len(),
        cli.wallet_network,
    ) {
        warn!("{warning}");
    }

    lifecycle::block_on_bounded(
        serve(cli, &data_dir, owner, auth, peers),
        lifecycle::SHUTDOWN_GRACE,
    )
    .map_err(Failure::other)?
}

/// The `[userinfo@]host[:port]` part of `url`.
fn authority(url: &str) -> &str {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
}

/// Whether `url` has a `user:password@` part before its host.
fn has_userinfo(url: &str) -> bool {
    authority(url).contains('@')
}

/// Whether the host of `url` is this machine. Plain HTTP basic authentication sends the
/// password readable, so it is safe only over loopback.
fn is_loopback_url(url: &str) -> bool {
    let host_port = authority(url).rsplit('@').next().unwrap_or_default();
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or_default()
    } else {
        host_port.split(':').next().unwrap_or_default()
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The Bitcoin Core RPC credentials of `file`, or none without a file. A file without both a
/// user and a password is refused rather than silently ignored.
fn bitcoin_rpc_auth(file: Option<&Path>) -> Result<Auth, Failure> {
    let Some(file) = file else {
        return Ok(Auth::None);
    };
    let text = Zeroizing::new(fs::read_to_string(file).map_err(|e| {
        Failure::config(format!(
            "cannot read the Bitcoin Core RPC credentials file: {e}"
        ))
    })?);
    warn_if_readable_by_others(file);
    let (user, pass) = parse_credentials(&text).ok_or_else(|| {
        Failure::config(
            "the Bitcoin Core RPC credentials file must hold one line user:password, both non-empty",
        )
    })?;
    // These copies live as long as the RPC client, which takes plain strings.
    Ok(Auth::UserPass(user.to_owned(), pass.to_owned()))
}

/// Moving the password off the command line only helps if other users cannot read the file
/// instead. A warning, not a refusal: the node's own .cookie may be group-readable on purpose.
fn warn_if_readable_by_others(file: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if fs::metadata(file).is_ok_and(|meta| meta.permissions().mode() & 0o077 != 0) {
            warn!(
                file = %file.display(),
                "The Bitcoin Core RPC credentials file can be read by other users; make it \
                 owner-only (chmod 600)."
            );
        }
    }
    #[cfg(not(unix))]
    let _ = file;
}

fn parse_credentials(text: &str) -> Option<(&str, &str)> {
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let (user, pass) = line.trim_end_matches('\r').split_once(':')?;
    (!user.is_empty() && !pass.is_empty()).then_some((user, pass))
}

/// The compact block filter node of the chain engine, if the engine runs on one: only with a
/// wallet, whose trades it watches.
fn cbf_chain(
    cli: &Cli,
    backend: ChainBackend,
    peers: &CBFScanner,
) -> Result<Option<CbfChain>, Failure> {
    if backend != ChainBackend::CompactFilters || cli.wallet_dir.is_none() {
        return Ok(None);
    }
    CbfChain::new(CbfConfig::new(cli.wallet_network, peers.peers.clone()))
        .map(Some)
        .map_err(|e| Failure::config(format!("--wallet-peer: {e}")))
}

type BmpWallet = Arc<BMPWalletServiceImpl<CBFScanner>>;
type WalletSync = JoinHandle<rpc::wallet::Result<Never>>;

/// The `Musig` service on the trade wallet `service`, with its trade store, its chain watch and
/// its setup sweep, and the tasks of the latter two.
async fn trade_service(
    service: &BmpWallet,
    data_dir: &DataDir,
    cli: &Cli,
    backend: ChainBackend,
    rpc_client: &Arc<BitcoinCoreClient>,
    cbf: Option<&CbfChain>,
) -> Result<(MusigImpl, Option<JoinHandle<()>>, Option<JoinHandle<()>>), Failure> {
    // In the locked data directory, so that one daemon per directory is also one writer of the
    // store (ADR-0004 D2, INV-0004-15): the store opens only after `DataDir::lock`.
    let outbox = Arc::new(StoreOutbox::default());
    let dir = data_dir.path().to_owned();
    info!(store = %dir.join(STORE_FILE).display(), "Trades are kept in the trade store.");
    let musig = MusigImpl::with_trade_wallet(Arc::clone(service) as _)
        .with_trade_store(dir, Arc::clone(&outbox));
    // A payment must not select a coin whose lock a crash or a restore lost before the trades'
    // coin steps of this start ran.
    if let Some(gate) = musig.payment_gate() {
        service.set_payment_gate(gate);
    }
    let (musig, chain_driver) =
        with_chain_watch(musig, cli, backend, rpc_client, cbf, outbox).await?;
    let (musig, setup_sweep) = musig.with_setup_expiry(SETUP_SWEEP_PERIOD);
    Ok((musig, chain_driver, setup_sweep))
}

/// The bisq2-facing wallet service is optional: without `--wallet-dir` there is no `BMPWallet` to
/// serve, and so no wallet to fund trades from either.
///
/// With `cbf`, a tx the node does not take for want of an answer goes to the filter node's peers.
fn bmp_wallet(
    cli: &Cli,
    rpc_client: &Arc<BitcoinCoreClient>,
    peers: CBFScanner,
    cbf: Option<&CbfChain>,
) -> Option<(BmpWallet, WalletSync)> {
    cli.wallet_dir.as_ref().map(|dir| {
        let core = Arc::new(BitcoinCoreChainApi::new(Arc::clone(rpc_client)));
        let broadcaster: Arc<dyn chain::ChainApi> = match cbf {
            Some(cbf) => Arc::new(CoreThenPeersChainApi::new(core, Arc::new(cbf.clone()))),
            None => core,
        };
        let mut service = BMPWalletServiceImpl::new(dir.clone(), cli.wallet_network)
            .with_broadcaster(broadcaster);

        if let Some(secs) = cli.wallet_poll_secs {
            service = service.with_poll_period(Duration::from_secs(secs));
        }

        if peers.peers.is_empty() {
            warn!(
                "No --wallet-peer given: the BMP wallet will not sync with the chain, so a wallet \
                 that has not synced hands out no address and makes no payment after a restart, \
                 nor a restored one at all. Start musigd with --wallet-peer to sync it."
            );
        } else {
            info!(
                peer_count = peers.peers.len(),
                "Syncing the BMP wallet over compact block filters once it has been opened."
            );
            service = service.with_chain_data_source(peers);
        }

        let service = Arc::new(service);
        let wallet_sync = Arc::clone(&service).spawn_connection();
        (service, wallet_sync)
    })
}

async fn serve(
    cli: Cli,
    data_dir: &DataDir,
    owner: Option<OwnerWatch>,
    auth: Auth,
    peers: CBFScanner,
) -> Result<(), Failure> {
    // No connection is made at this point.
    let rpc_client =
        Arc::new(BitcoinCoreClient::new(&cli.bitcoin_rpc_url, auth).map_err(Failure::config)?);

    let legacy_wallet = cli.dev_legacy_wallet_rpc.then(|| {
        warn!("Serving the legacy walletrpc.Wallet service: for development only.");
        let wallet = WalletImpl {
            wallet_service: Arc::new(WalletServiceImpl::new()),
        };
        Arc::clone(&wallet.wallet_service).spawn_connection(Arc::clone(&rpc_client));
        wallet
    });

    let backend = chain_backend(cli.chain_watch, !peers.peers.is_empty(), cli.wallet_network);
    let cbf = cbf_chain(&cli, backend, &peers)?;
    let (bmp_wallet, wallet_sync) = bmp_wallet(&cli, &rpc_client, peers, cbf.as_ref()).unzip();

    // Trades are funded from, signed by and paid out to the same BMPWallet the user sees.
    let (musig, chain_driver, setup_sweep) = if let Some(service) = &bmp_wallet {
        if !trades_allowed_on(cli.wallet_network) {
            warn!(
                network = %cli.wallet_network,
                "MuSig trades are disabled on this network: the daemon is not ready for real funds."
            );
        }
        trade_service(service, data_dir, &cli, backend, &rpc_client, cbf.as_ref()).await?
    } else {
        warn!("No --wallet-dir given: the MuSig trade service will refuse every trade.");
        if cli.chain_watch {
            warn!("--chain-watch needs --wallet-dir; no chain engine runs.");
        }
        (MusigImpl::default(), None, None)
    };

    let instance_id = InstanceId::generate();
    let services = Services {
        musig,
        daemon: DaemonImpl::new(
            cli.wallet_network,
            instance_id,
            bmp_wallet.as_ref().map(|service| DaemonWallet {
                service: Arc::clone(service) as _,
                trade_wallet: Arc::clone(service) as _,
            }),
        ),
        wallet: bmp_wallet.map(|wallet_service| BmpWalletImpl { wallet_service }),
        legacy_wallet,
    };

    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, cli.port));
    auth::check_listen_addr(addr, BindPolicy::LoopbackOnly).map_err(Failure::config)?;
    // Exit 1, not 78: a port in use or a full disk is no configuration error, and a restart
    // can succeed (ADR-0009 D8).
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| Failure::other(format!("cannot listen on {addr}: {e}")))?;
    let port = listener.local_addr().map_err(Failure::other)?.port();
    let token = AuthToken::generate();
    // Before the cookie, so that a stop signal never leaves it behind.
    let stop_signal = stop_signal()
        .map_err(|e| Failure::other(format!("cannot handle the stop signals: {e}")))?;
    // Written only now, so that the cookie never names a port that is not ours.
    let cookie = Cookie {
        pid: std::process::id(),
        port,
        instance_id,
        token: token.clone(),
    }
    .write_into(data_dir.path())
    .map_err(|e| Failure::other(format!("cannot write the cookie file: {e}")))?;
    info!(port, cookie = %cookie.path().display(), "Serving gRPC.");

    let owner_ended = async move {
        match owner {
            Some(owner) => owner.ended().await,
            None => std::future::pending().await,
        }
    };
    let wallet_sync_ended = async move {
        match wallet_sync {
            Some(task) => match task.await {
                Ok(Ok(never)) => match never {},
                Ok(Err(e)) => e.to_string(),
                Err(e) => e.to_string(),
            },
            None => std::future::pending().await,
        }
    };
    let chain_driver_ended = ended(chain_driver, |()| "it returned".to_owned());
    let setup_sweep_ended = ended(setup_sweep, |()| "it returned".to_owned());
    // Steps already started run on to their end, within the grace of `block_on_bounded`.
    let server = daemon::serve(listener, token, services, std::future::pending());

    // Trades and their confirmation streams rely on the wallet seeing the chain, open trades on
    // the chain engine watching it, and the coins of abandoned setups on the sweep, so the daemon
    // stops rather than serve on with any of these tasks silently gone.
    let outcome = tokio::select! {
        result = server => result.map_err(Failure::other),
        () = owner_ended => {
            info!("The owner process ended; stopping.");
            Ok(())
        }
        () = stop_signal => Ok(()),
        reason = wallet_sync_ended => {
            Err(Failure::Other(format!("the BMP wallet sync task ended: {reason}")))
        }
        reason = chain_driver_ended => {
            Err(Failure::Other(format!("the chain engine task ended: {reason}")))
        }
        reason = setup_sweep_ended => {
            Err(Failure::Other(format!("the setup sweep task ended: {reason}")))
        }
    };
    drop(cookie);
    outcome
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

    #[test]
    fn the_chain_engine_runs_on_core_if_asked_else_on_the_wallet_peers_on_regtest() {
        use ChainBackend::{CompactFilters, CoreRpc, None};
        // (--chain-watch, a --wallet-peer given, network, backend)
        let cases = [
            (true, true, Network::Regtest, CoreRpc),
            (true, false, Network::Bitcoin, CoreRpc),
            (false, true, Network::Regtest, CompactFilters),
            // A download from genesis at each start: not by default yet.
            (false, true, Network::Signet, None),
            (false, true, Network::Testnet4, None),
            (false, false, Network::Regtest, None),
            (false, false, Network::Signet, None),
            (false, true, Network::Bitcoin, None),
        ];
        for (chain_watch, has_peers, network, backend) in cases {
            assert_eq!(
                chain_backend(chain_watch, has_peers, network),
                backend,
                "{chain_watch} {has_peers} {network}"
            );
        }
    }

    /// A node on the wallet's network that keeps every block is watched; a pruned one
    /// and one on another network are configuration errors (exit 78).
    #[test]
    fn the_chain_engine_refuses_a_pruned_node_and_one_on_another_network() {
        let node = |network, pruned| NodeChain { network, pruned };
        assert!(check_node(Network::Regtest, node(Network::Regtest, false)).is_ok());
        assert!(check_node(Network::Bitcoin, node(Network::Bitcoin, false)).is_ok());

        let pruned = check_node(Network::Signet, node(Network::Signet, true)).expect_err("pruned");
        assert_eq!(pruned.exit_code(), exit_code::CONFIG);
        assert!(pruned.to_string().contains("prunes"), "{pruned}");

        let other = check_node(Network::Regtest, node(Network::Signet, false)).expect_err("other");
        assert_eq!(other.exit_code(), exit_code::CONFIG);
        assert!(
            other
                .to_string()
                .contains("on signet, the wallet on regtest"),
            "{other}"
        );
    }

    #[test]
    fn a_wallet_without_a_peer_is_a_config_error_off_regtest() {
        use Network::{Bitcoin, Regtest, Signet, Testnet, Testnet4};
        const PEER: &str = "127.0.0.1:18444";
        let none: &[String] = &[];
        let two = [PEER.to_owned(), "127.0.0.2:18444".to_owned()];
        for network in [Signet, Testnet, Testnet4, Bitcoin] {
            let failure = check_wallet_source(true, none, network).expect_err("no peer");
            assert_eq!(failure.exit_code(), exit_code::CONFIG);
            assert!(failure.to_string().contains("--wallet-peer"), "{failure}");
            assert!(check_wallet_source(true, &two, network).is_ok());
            assert!(check_wallet_source(false, none, network).is_ok());
        }
        assert!(check_wallet_source(true, none, Regtest).is_ok());
    }

    #[test]
    fn a_mainnet_wallet_needs_as_many_distinct_peers_as_the_quorum() {
        use Network::{Bitcoin, Regtest, Signet, Testnet, Testnet4};
        const PEER: &str = "127.0.0.1:18444";
        let one = [PEER.to_owned()];
        let failure = check_wallet_source(true, &one, Bitcoin).expect_err("one peer");
        assert_eq!(failure.exit_code(), exit_code::CONFIG);
        assert!(
            failure
                .to_string()
                .contains("needs 2 --wallet-peer peers on distinct IP addresses, not 1"),
            "{failure}"
        );
        assert!(check_wallet_source(false, &one, Bitcoin).is_ok());
        for network in [Signet, Testnet, Testnet4, Regtest] {
            assert!(
                check_wallet_source(true, &one, network).is_ok(),
                "{network}"
            );
        }
        // Off mainnet a host name is a peer, one per name in any case.
        let named = [
            PEER.to_owned(),
            format!(" {PEER} "),
            "Node.Example:8333".to_owned(),
            "node.example:8333".to_owned(),
        ];
        let distinct = distinct_peers(&named, Signet).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(distinct, [PEER.to_owned(), "Node.Example:8333".to_owned()]);
        assert!(check_wallet_source(true, &distinct, Signet).is_ok());
        let twice = distinct_peers(&[PEER.to_owned(), PEER.to_owned()], Bitcoin)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(check_wallet_source(true, &twice, Bitcoin).is_err());
        // Spellings that the peer parser reads as one address count once.
        for network in [Bitcoin, Signet] {
            for one_node in [
                ["localhost:18444", PEER],
                ["[::1]:8333", "[0:0:0:0:0:0:0:1]:8333"],
                ["[::ffff:127.0.0.1]:18444", PEER],
            ] {
                let named = one_node.map(str::to_owned);
                assert_eq!(
                    distinct_peers(&named, network).unwrap_or_else(|e| panic!("{e}")),
                    named[..1],
                    "{network} {one_node:?}"
                );
            }
        }
    }

    #[test]
    fn a_wallet_with_exactly_the_quorum_of_peers_is_warned_of_on_mainnet_only() {
        use Network::{Bitcoin, Regtest, Signet};
        let warning = spare_peer_warning(true, 2, Bitcoin).expect("no spare");
        assert!(
            warning.contains("no spare") && warning.contains("Name at least one more peer"),
            "{warning}"
        );
        assert_eq!(spare_peer_warning(true, 3, Bitcoin), None);
        assert_eq!(spare_peer_warning(false, 2, Bitcoin), None);
        for network in [Signet, Regtest] {
            assert_eq!(spare_peer_warning(true, 1, network), None, "{network}");
        }
    }

    /// On mainnet a host name can resolve to several addresses, each dialed as a peer, so one
    /// name could make up the quorum: each peer must be an IP address, and two ports of one IP
    /// address count once. `localhost` is the IPv4 loopback, with no lookup.
    #[test]
    fn a_mainnet_wallet_counts_its_peers_by_ip_address_and_refuses_a_host_name() {
        use Network::{Bitcoin, Signet};
        let peers = |named: &[&str], network| {
            distinct_peers(
                &named.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>(),
                network,
            )
        };
        let failure = peers(&["203.0.113.5:8333", "node.example:8333"], Bitcoin)
            .expect_err("a host name on mainnet");
        assert_eq!(failure.exit_code(), exit_code::CONFIG);
        assert!(
            failure
                .to_string()
                .contains("--wallet-peer \"node.example:8333\" on bitcoin must be an IP address"),
            "{failure}"
        );
        assert_eq!(
            peers(&["node.example:8333", "other.example:8333"], Signet)
                .unwrap_or_else(|e| panic!("{e}"))
                .len(),
            2
        );
        let one_ip = peers(
            &["127.0.0.1:8333", "127.0.0.1:8334", "localhost:8335"],
            Bitcoin,
        );
        assert_eq!(one_ip.unwrap_or_else(|e| panic!("{e}")), ["127.0.0.1:8333"]);
        assert!(
            check_wallet_source(
                true,
                &peers(&["127.0.0.1:8333", "127.0.0.1:8334"], Bitcoin)
                    .unwrap_or_else(|e| panic!("{e}")),
                Bitcoin
            )
            .is_err()
        );
        // Two addresses of one machine still count twice: no check can tell.
        let two =
            peers(&["127.0.0.1:8333", "[::1]:8333"], Bitcoin).unwrap_or_else(|e| panic!("{e}"));
        assert!(check_wallet_source(true, &two, Bitcoin).is_ok());
        // Off mainnet two ports of one address are two peers, as before.
        assert_eq!(
            peers(&["127.0.0.1:8333", "127.0.0.1:8334"], Signet)
                .unwrap_or_else(|e| panic!("{e}"))
                .len(),
            2
        );
    }

    #[test]
    fn a_filter_node_is_built_only_for_an_engine_on_compact_filters_with_a_wallet() {
        // `--chain-watch` keeps every tx and watch on the node, as its help promises: no filter
        // node and no peers fallback for the wallet's sends.
        const PEER: &str = "127.0.0.1:18444";
        let peers = CBFScanner::from_hostnames(&[PEER.to_owned()]).unwrap();
        // (with --wallet-dir, further options, a filter node built)
        let cases: [(bool, &[&str], bool); 4] = [
            (true, &[], true),
            (true, &["--chain-watch"], false),
            (false, &[], false),
            (true, &["--wallet-network", "signet"], false),
        ];
        for (wallet_dir, options, built) in cases {
            let wallet_dir: &[&str] = if wallet_dir {
                &["--wallet-dir", "w"]
            } else {
                &[]
            };
            let args = ["musigd", "--data-dir", "d", "--wallet-peer", PEER];
            let cli = Cli::try_parse_from(args.iter().chain(wallet_dir).chain(options)).unwrap();
            let has_peers = !cli.wallet_peers.is_empty();
            let backend = chain_backend(cli.chain_watch, has_peers, cli.wallet_network);
            let node = cbf_chain(&cli, backend, &peers).ok().flatten();
            assert_eq!(node.is_some(), built, "{options:?}");
        }
    }

    #[test]
    fn unwatched_trades_are_warned_of_with_the_reason_and_not_where_trades_are_refused() {
        let peers_off_regtest = unwatched_warning(true, Network::Signet).unwrap();
        assert!(
            peers_off_regtest.contains("regtest only"),
            "{peers_off_regtest}"
        );
        let no_peer = unwatched_warning(false, Network::Regtest).unwrap();
        assert!(
            no_peer.starts_with("Neither --chain-watch nor --wallet-peer"),
            "{no_peer}"
        );
        for warning in [peers_off_regtest, no_peer] {
            assert!(warning.contains("sent once per CloseTrade"), "{warning}");
        }
        assert_eq!(unwatched_warning(true, Network::Bitcoin), None);
        assert_eq!(unwatched_warning(false, Network::Bitcoin), None);
    }

    #[test]
    fn a_running_chain_engine_needs_a_poll_period_of_at_least_one_second() {
        assert!(matches!(
            engine_sync_period(Some(0)),
            Err(Failure::Config(message)) if message.contains("--wallet-poll-secs")
        ));
        assert!(matches!(engine_sync_period(Some(1)), Ok(d) if d == Duration::from_secs(1)));
        assert!(matches!(
            engine_sync_period(None),
            Ok(d) if d == Duration::from_secs(DEFAULT_CHAIN_WATCH_SECS)
        ));
    }

    /// INV-0009-07: every option is reviewed, and none carries a secret.
    #[test]
    fn the_options_are_the_reviewed_ones_and_carry_no_secret() {
        let mut options: Vec<String> = Cli::command()
            .get_arguments()
            .filter_map(|arg| arg.get_long().map(str::to_owned))
            .filter(|option| option != "help" && option != "version")
            .collect();
        options.sort_unstable();
        assert_eq!(
            options,
            [
                "bitcoin-rpc-credentials-file",
                "bitcoin-rpc-url",
                "chain-watch",
                "data-dir",
                "dev-legacy-wallet-rpc",
                "log-file",
                "owner-pid",
                "port",
                "wallet-dir",
                "wallet-network",
                "wallet-peer",
                "wallet-poll-secs",
            ]
        );
        for option in &options {
            for secret in ["pass", "token", "key", "seed", "secret"] {
                assert!(!option.contains(secret), "{option}");
            }
        }
    }

    #[test]
    fn a_url_with_credentials_is_recognised() {
        for with in [
            "http://alice:s3cret@127.0.0.1:18443",
            "http://alice@localhost",
            "alice:s3cret@localhost:8332/wallet",
        ] {
            assert!(has_userinfo(with), "{with}");
        }
        for without in [
            "http://localhost:18443",
            "http://127.0.0.1:18443/wallet/a@b",
            "http://[::1]:8332?x=@",
            "localhost:8332",
        ] {
            assert!(!has_userinfo(without), "{without}");
        }
    }

    #[test]
    fn only_a_loopback_host_is_this_machine() {
        for loopback in [
            "http://localhost:18443",
            "http://127.0.0.1:18443/wallet/a",
            "http://127.1.2.3",
            "http://[::1]:8332",
            "LOCALHOST:8332",
        ] {
            assert!(is_loopback_url(loopback), "{loopback}");
        }
        for remote in [
            "http://10.0.0.5:8332",
            "http://node.example:8332",
            "http://localhost.example:8332",
            "http://[2001:db8::1]:8332",
        ] {
            assert!(!is_loopback_url(remote), "{remote}");
        }
    }

    #[test]
    fn credentials_need_a_user_and_a_password() {
        assert_eq!(
            parse_credentials("alice:s3cret\n"),
            Some(("alice", "s3cret"))
        );
        assert_eq!(
            parse_credentials("__cookie__:ab:cd\r\n"),
            Some(("__cookie__", "ab:cd")),
            "a Bitcoin Core cookie file, whose password may hold a colon"
        );
        for partial in ["", "alice", "alice:", ":s3cret", "alice:s3cret\nbob:x\n"] {
            assert_eq!(parse_credentials(partial), None, "{partial:?}");
        }
    }

    #[test]
    fn a_missing_or_partial_credentials_file_is_a_config_error() {
        let dir = tempfile::tempdir().unwrap();
        let partial = dir.path().join("partial");
        fs::write(&partial, "alice\n").unwrap();
        for file in [partial, dir.path().join("missing")] {
            let failure = bitcoin_rpc_auth(Some(&file)).expect_err("refused");
            assert_eq!(failure.exit_code(), exit_code::CONFIG);
            assert!(!failure.to_string().contains("alice"));
        }
        assert!(matches!(bitcoin_rpc_auth(None), Ok(Auth::None)));
        let full = dir.path().join("full");
        fs::write(&full, "alice:s3cret\n").unwrap();
        assert!(matches!(
            bitcoin_rpc_auth(Some(&full)),
            Ok(Auth::UserPass(user, pass)) if user == "alice" && pass == "s3cret"
        ));
    }
}
