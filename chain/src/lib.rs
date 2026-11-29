use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bdk_kyoto::bip157::error::{ClientError, NodeError};
// Through bip157's re-export, as the runtime and `time` features are bip157's: this crate's
// own `tokio` declares none, and declaring them would change `Cargo.toml`.
use bdk_kyoto::bip157::tokio::runtime::{self, Handle, Runtime};
use bdk_kyoto::bip157::tokio::sync::Notify;
use bdk_kyoto::bip157::tokio::task::{JoinError, JoinHandle};
use bdk_kyoto::bip157::tokio::time;
use bdk_kyoto::bip157::{Builder, Network};
use bdk_kyoto::{
    BuilderExt as _, HashCheckpoint, Info, Receiver, SyncConfig, TrustedPeer, Update, Warning,
};
use bdk_wallet::Wallet;
use bdk_wallet::bitcoin::{Transaction, Txid};
use bdk_wallet::chain::DescriptorId;
use bdk_wallet::chain::spk_client::{FullScanRequest, FullScanResponse};
use thiserror::Error;
use tokio::select;

pub mod cbf;
/// An in-memory chain for tests of this workspace's crates, not for production use. It ships in
/// this crate only because gating it needs a Cargo feature.
#[doc(hidden)]
pub mod mock;
pub mod observe;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SyncError {
    #[error("failed to build compact-filter client: {0}")]
    Build(#[from] bdk_kyoto::builder::BuilderError),
    #[error("compact-filter client stopped before producing updates: {0}")]
    Updates(#[from] bdk_kyoto::UpdateError),
    #[error("failed to start a runtime for the compact-filter client: {0}")]
    Runtime(std::io::Error),
    #[error("compact-filter client made no progress for {} s", .0.as_secs())]
    Stalled(Duration),
    #[error("compact-filter node did not end on the shutdown after the sync: {0}")]
    NotShutDown(#[from] NotShutDown),
}

/// Why the node of a sync did not end on the shutdown sent after its updates.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum NotShutDown {
    #[error("node gone: {0}")]
    Gone(#[source] ClientError),
    #[error("node stopped: {0}")]
    Stopped(#[source] NodeError),
    #[error("node task failed: {0}")]
    Task(#[source] JoinError),
    #[error("node still running after {} s", .0.as_secs())]
    StillRunning(Duration),
}

/// How long a peer has to answer a request of a `bip157` node, the wallet's and the chain
/// engine's: twice `bip157`'s default of 5 s, so that a peer slowed down by validating a block or
/// by a slow link is not dropped. A request that the peer leaves unanswered is never repeated by
/// `bip157`, so a longer timeout only delays the drop: with the wallet lock held during a sync,
/// it stays short. Bitcoin Core v29 reads as leaving a filter request unanswered while its index
/// lacks the block (H2, from a summary of `ProcessGetCFHeaders`, not seen in a run).
pub const PEER_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// The maximum connection time of a `bip157` node, the wallet's or the chain engine's: none.
/// Both nodes dial the named peers only, and `bip157` pops a named peer when it dials it and
/// never dials it again in the same node (`network/peer_map.rs` `next_peer`), so its default
/// of two hours would end a wallet sync after two hours per named peer, a restore's scan among
/// them, and stop the engine's node every two hours, which then syncs again from its checkpoint.
///
/// This does not keep a connection for as long as the peer answers. A node in `FiltersSynced`
/// whose tip has not changed for 30 minutes, counted from its start or its last new block,
/// disconnects every peer (`advance_state` in `node.rs`, `THIRTY_MINS` in `network/mod.rs`, not
/// configurable in 0.9.0) and, with no named peer left, stops with `NoReachablePeers`: the
/// engine's node after a block gap of over 30 minutes, or after 30 idle minutes on regtest, and
/// a long wallet scan whose filters are synced over 30 minutes after its last new block, which
/// then fails fetching its blocks unless a named peer is left. A known limit, read from the
/// source, not reproduced.
///
/// Without a limit, a peer task that outlives its node keeps its connection until the peer closes
/// it, so only the shutdown of the node's [`NodeRuntime`] ends it.
pub const MAX_PEER_CONNECTION_TIME: Duration = Duration::MAX;

/// How long a wallet sync may go without progress from its node, a handshake, a batch of
/// headers or filters, or a block, before it fails. `bip157` drops a peer that leaves a request
/// unanswered past its response timeout or takes over 20 s for a batch of filters, so a sync
/// that makes progress never waits this long. The bound is for a stall `bip157` does not see,
/// during which the wallet lock is held; a sync that keeps making progress has no total bound,
/// as a recovery scan on mainnet may take hours.
pub const SYNC_STALL_TIMEOUT: Duration = Duration::from_secs(60);

/// A Tokio runtime of its own for one `bip157` node, which is shut down when this is dropped.
///
/// `bip157` detaches the task of each peer and sends its peers no `Disconnect` when it shuts
/// down: a peer task ends only once it sees its node's channel closed (since 0.8.0; before, it
/// spun on the closed channel with its connection open). Shutting the runtime down drops every
/// task the node spawned at once, and so closes their connections whatever `bip157` does.
pub(crate) struct NodeRuntime {
    handle: Handle,
    runtime: Option<Runtime>,
}

impl NodeRuntime {
    /// One worker thread named `name`, with the timer and IO drivers that `bip157` uses.
    pub(crate) fn new(name: &str) -> std::io::Result<Self> {
        let runtime = runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name(name)
            .enable_all()
            .build()?;
        Ok(Self {
            handle: runtime.handle().clone(),
            runtime: Some(runtime),
        })
    }

    pub(crate) fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.handle.spawn(future)
    }
}

impl Drop for NodeRuntime {
    fn drop(&mut self) {
        // Not a plain drop of the runtime, which blocks and so panics on an async thread.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// A `--wallet-peer` that is not `host:port`.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerAddressError {
    #[error("peer {0:?} is not host:port")]
    MissingPort(String),
    #[error("peer {0:?} has no host")]
    MissingHost(String),
    #[error("peer {peer:?} has an invalid port: {source}")]
    InvalidPort {
        peer: String,
        source: std::num::ParseIntError,
    },
}

fn parse_peer(peer: &str) -> Result<TrustedPeer, PeerAddressError> {
    // IP literal with port (v4 or bracketed v6): no hostname handling needed
    if let Ok(addr) = peer.parse::<SocketAddr>() {
        return Ok(TrustedPeer::from_socket_addr(addr));
    }
    let (host, port) = peer
        .rsplit_once(':')
        .ok_or_else(|| PeerAddressError::MissingPort(peer.to_owned()))?;
    if host.is_empty() {
        return Err(PeerAddressError::MissingHost(peer.to_owned()));
    }
    let port: u16 = port
        .parse()
        .map_err(|source| PeerAddressError::InvalidPort {
            peer: peer.to_owned(),
            source,
        })?;
    Ok(if host.eq_ignore_ascii_case("localhost") {
        TrustedPeer::from_socket_addr(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port))
    } else {
        TrustedPeer::from_hostname(host, port)
    })
}

#[derive(Debug, Error)]
#[error(transparent)]
#[non_exhaustive]
pub enum ChainApiError {
    Backend(Box<dyn std::error::Error + Send + Sync + 'static>),
}

impl ChainApiError {
    pub fn backend<E>(error: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::Backend(Box::new(error))
    }
}

#[derive(Debug, Error)]
#[error(transparent)]
#[non_exhaustive]
pub enum FullScanError {
    Backend(Box<dyn std::error::Error + Send + Sync + 'static>),
}

impl FullScanError {
    pub fn backend<E>(error: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::Backend(Box::new(error))
    }
}

/// Minimal abstraction over blockchain interaction for broadcasting transactions.
pub trait ChainApi: Send + Sync {
    fn transaction_broadcast(&self, tx: &Transaction) -> Result<Txid, ChainApiError>;
}

/// Abstraction over the read-side of a chain backend: pre-populating a transaction cache and
/// performing a full keychain scan. Wallet-level sync routines compose these primitives instead
/// of taking a hard dependency on a specific chain client (e.g. `BdkElectrumClient`).
pub trait ChainScanner {
    /// Insert transactions into the backend's transaction cache so it will not re-fetch them.
    /// Typically used to pre-populate the cache from an existing `TxGraph` before a scan.
    fn populate_tx_cache(&self, txs: impl IntoIterator<Item = impl Into<Arc<Transaction>>>);

    /// Full scan the keychain scripts described by `request` against the chain backend and return
    /// updates suitable for applying to a `bdk_wallet` data structure.
    fn full_scan<K: Ord + Clone>(
        &self,
        request: impl Into<FullScanRequest<K>>,
        stop_gap: usize,
        batch_size: usize,
        fetch_prev_txouts: bool,
    ) -> Result<FullScanResponse<K>, FullScanError>;
}

/// How often a warning that `bip157` repeats on every pass of its 10 ms loop is logged: one
/// that it is looking for a peer, or that a dial failed.
const REPEATED_WARNING_INTERVAL: Duration = Duration::from_secs(30);

/// Lets one warning of a kind through per interval and counts the others.
#[derive(Debug, Default)]
struct Throttle {
    last_logged: Option<Instant>,
    held_back: u64,
}

impl Throttle {
    /// Whether a warning seen at `now` is logged, with the number held back since the last one
    /// that was.
    fn admit(&mut self, now: Instant, interval: Duration) -> Option<u64> {
        if self
            .last_logged
            .is_some_and(|logged| now.saturating_duration_since(logged) < interval)
        {
            self.held_back = self.held_back.saturating_add(1);
            return None;
        }
        self.last_logged = Some(now);
        Some(std::mem::take(&mut self.held_back))
    }
}

/// The throttles of the warnings that `bip157` repeats, shared by the nodes one after another
/// of a scanner or of the chain engine, so that a daemon whose syncs keep losing their peer logs
/// one line per interval, not one per sync. The count held back is logged with the next warning
/// of its kind that is let through, so the count after the last one is never logged.
#[derive(Debug, Default)]
pub(crate) struct WarningThrottles {
    need_connections: Throttle,
    could_not_connect: Throttle,
}

impl WarningThrottles {
    /// Whether `warning`, seen at `now`, is logged, with the number of its kind held back since
    /// the last one logged. A warning that is not repeated on every loop is always logged.
    fn admit(&mut self, warning: &Warning, now: Instant) -> Option<u64> {
        let throttle = match warning {
            Warning::NeedConnections { .. } => &mut self.need_connections,
            Warning::CouldNotConnect => &mut self.could_not_connect,
            _ => return Some(0),
        };
        throttle.admit(now, REPEATED_WARNING_INTERVAL)
    }
}

/// Tells the "Looking for connections" warnings with which a node dials its first peers, one per
/// required peer at every start, from those of a node that lost a peer or could not reach one.
#[derive(Debug, Default)]
struct InitialDials {
    seen: usize,
}

impl InitialDials {
    /// Whether `warning` is one of the node's first `NeedConnections`, up to its required peers.
    const fn is_initial(&mut self, warning: &Warning) -> bool {
        match warning {
            Warning::NeedConnections { required, .. } if self.seen < *required => {
                self.seen += 1;
                true
            }
            _ => false,
        }
    }
}

/// Where the scan of one wallet in [`CBFScanner::sync_cbf`] starts. Either way it watches the
/// wallet's revealed scripts plus its lookahead, and the scripts that each matched block reveals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WalletScan {
    /// From the wallet's own chain, 7 checkpoints below its tip in case of a reorganization.
    FromCheckpoint,
    /// From `checkpoint`, for a wallet with no history to start from: a restore, or a wallet that
    /// starts at a scan floor.
    Recovery { checkpoint: HashCheckpoint },
}

pub struct CBFScanner {
    pub peers: Vec<TrustedPeer>,
    stall_timeout: Duration,
    max_connection_time: Duration,
    warnings: Arc<Mutex<WarningThrottles>>,
}

impl CBFScanner {
    pub fn new(peers: Vec<TrustedPeer>) -> Self {
        Self {
            peers,
            stall_timeout: SYNC_STALL_TIMEOUT,
            max_connection_time: MAX_PEER_CONNECTION_TIME,
            warnings: Arc::default(),
        }
    }

    /// With `stall_timeout` instead of [`SYNC_STALL_TIMEOUT`], for a test.
    #[doc(hidden)]
    #[must_use]
    pub const fn with_stall_timeout(mut self, stall_timeout: Duration) -> Self {
        self.stall_timeout = stall_timeout;
        self
    }

    /// With `max_connection_time` instead of [`MAX_PEER_CONNECTION_TIME`], for a test.
    #[doc(hidden)]
    #[must_use]
    pub const fn with_max_connection_time(mut self, max_connection_time: Duration) -> Self {
        self.max_connection_time = max_connection_time;
        self
    }

    /// Builds a scanner from plain `host:port` peer addresses, so callers don't need to depend
    /// on `bdk_kyoto` just to name a peer.
    ///
    /// # Errors
    /// If a peer has no host or no valid port. The peers come from the command line, so a typo
    /// must stop the start with a message, not a panic.
    pub fn from_hostnames(hostnames: &[String]) -> Result<Self, PeerAddressError> {
        hostnames
            .iter()
            .map(|peer| parse_peer(peer.trim()))
            .collect::<Result<_, _>>()
            .map(Self::new)
    }

    /// Logs the node's info and its warnings as `warnings` admits them, and notifies
    /// `progress`, if any, of each info. The node's initial dials are logged at debug, so that
    /// a healthy daemon, which starts a node at every wallet sync, logs no warning for them.
    pub(crate) async fn traces(
        mut info_subscriber: Receiver<Info>,
        mut warning_subscriber: Receiver<Warning>,
        progress: Option<Arc<Notify>>,
        warnings: Arc<Mutex<WarningThrottles>>,
    ) {
        // Until both channels are drained: the node closes them together when it stops, and the
        // warnings that tell why come last.
        let (mut infos_open, mut warnings_open) = (true, true);
        let mut initial_dials = InitialDials::default();
        while infos_open || warnings_open {
            select! {
                info = info_subscriber.recv(), if infos_open => {
                    let Some(info) = info else {
                        infos_open = false;
                        continue;
                    };
                    if let Some(progress) = &progress {
                        progress.notify_one();
                    }
                    // Each filter is reported too, so of the progress only the new heights of
                    // the chain are logged, besides the blocks.
                    match info {
                        Info::NewChainHeight(height) => {
                            tracing::info!("chain height: {height}");
                        },
                        Info::BlockReceived(b) => {
                            tracing::info!("downloaded block: {b}");
                        },
                        _ => (),
                    }
                }
                warn = warning_subscriber.recv(), if warnings_open => {
                    let Some(warn) = warn else {
                        warnings_open = false;
                        continue;
                    };
                    if initial_dials.is_initial(&warn) {
                        tracing::debug!("{warn}");
                        continue;
                    }
                    let admitted = warnings
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .admit(&warn, Instant::now());
                    match admitted {
                        Some(0) => tracing::warn!("{warn}"),
                        Some(held_back) => {
                            tracing::warn!("{warn} ({held_back} more like it held back)");
                        }
                        None => {}
                    }
                }
            }
        }
    }

    pub async fn sync_cbf(
        &self,
        network: Network,
        wallets: Vec<(&Wallet, WalletScan)>,
    ) -> Result<BTreeMap<DescriptorId, Update>, SyncError> {
        // Only the peers the user named, as for the chain engine's node: no DNS seeds and no
        // peers they gossip, which would learn the wallet's filter and block requests. A peer
        // that drops then ends the sync at once, instead of a redial every 10 ms from the
        // address book; the next poll tries again.
        let mut builder = Builder::new(network)
            .add_peers(self.peers.iter().cloned())
            .whitelist_only()
            .response_timeout(PEER_RESPONSE_TIMEOUT)
            .maximum_connection_time(self.max_connection_time)
            .wallets();
        // Never the headers-only sync of a new wallet that `bdk_kyoto` offers: it checks no
        // filter up to the tip, so a wallet paid before its first sync, or a restore, would
        // miss funds.
        for (wallet, scan) in wallets {
            builder = match scan {
                WalletScan::FromCheckpoint => {
                    builder.add(wallet, SyncConfig::sync_from_last_checkpoint().build())
                }
                WalletScan::Recovery { checkpoint } => {
                    builder.add(wallet, SyncConfig::wallet_recovery_sync(checkpoint).build())
                }
            };
        }
        let client = builder.build()?;

        let (client, logging, mut update_subscriber) = client.subscribe();
        let (client, node) = client.managed_start();
        let requester = client.requester();
        // A thread of its own per sync (see `NodeRuntime`). TODO: a new connection per sync
        //  until a long-lived node feeds the wallet.
        let runtime = NodeRuntime::new("cbf-wallet-sync").map_err(SyncError::Runtime)?;
        let progress = Arc::new(Notify::new());
        let node = runtime.spawn(async {
            let end = node.run().await;
            // At debug: the sync then fails, and the caller logs it, throttled, while a peer
            // stays down.
            if let Err(e) = &end {
                tracing::debug!("The node of a wallet sync stopped: {e}");
            }
            end
        });
        // Not on the node's runtime, which is dropped as soon as the sync ends: the forwarder
        // still logs the warnings queued before the node stopped, and ends once it has.
        tokio::spawn(Self::traces(
            logging.info_subscriber,
            logging.warning_subscriber,
            Some(Arc::clone(&progress)),
            Arc::clone(&self.warnings),
        ));
        // Updates are grouped with the `DescriptorId` of the public, external descriptor.
        let updates =
            unless_stalled(update_subscriber.updates(), &progress, self.stall_timeout).await;
        // Shut the client down on every path, so that a failed sync leaves no node running. On
        // every return, and on a path that drops this future, the runtime goes, and with it the
        // node's peer tasks and connections.
        let shutdown = requester.shutdown();
        let updates = keep_if_shut_down(updates??, shutdown, node, NODE_SHUTDOWN_WAIT).await?;
        Ok(updates.collect())
    }
}

/// How long a sync waits for its node to end on the shutdown. A running node takes it at the
/// next turn of its loop, which awaits no peer while the node has its one peer.
const NODE_SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

/// `updates` once `node` has ended on the `shutdown` sent after them, within `wait`.
///
/// `bdk_kyoto` skips a matched block as reorganized out when the node drops its request while it
/// still takes messages, and a node that stops on its own, as when its only peer drops, drops its
/// block requests just before it stops taking messages. Only a node that ended on this shutdown
/// cannot have stopped before the updates were complete. This rests on `bip157` 0.9.0 internals,
/// to check again at every upgrade of it: `Node::run` returns `Ok` only on the shutdown; `Node`
/// drops its `block_queue` before its `client_recv`; `Requester::is_running` is a send on the
/// channel of `client_recv`.
async fn keep_if_shut_down<T>(
    updates: T,
    shutdown: Result<(), ClientError>,
    node: JoinHandle<Result<(), NodeError>>,
    wait: Duration,
) -> Result<T, NotShutDown> {
    shutdown.map_err(NotShutDown::Gone)?;
    match time::timeout(wait, node).await {
        Ok(Ok(Ok(()))) => Ok(updates),
        Ok(Ok(Err(e))) => Err(NotShutDown::Stopped(e)),
        Ok(Err(e)) => Err(NotShutDown::Task(e)),
        Err(_) => Err(NotShutDown::StillRunning(wait)),
    }
}

/// The output of `work`, or [`SyncError::Stalled`] once `progress` was not notified for `stall`.
async fn unless_stalled<T>(
    work: impl Future<Output = T>,
    progress: &Notify,
    stall: Duration,
) -> Result<T, SyncError> {
    // Pinned once and polled by reference, so that a notification never restarts the work.
    let mut work = std::pin::pin!(work);
    loop {
        select! {
            output = &mut work => return Ok(output),
            () = progress.notified() => {}
            () = time::sleep(stall) => return Err(SyncError::Stalled(stall)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peers(list: &[&str]) -> Result<usize, PeerAddressError> {
        let list: Vec<String> = list.iter().map(|&p| p.to_owned()).collect();
        CBFScanner::from_hostnames(&list).map(|scanner| scanner.peers.len())
    }

    const STALL: Duration = Duration::from_millis(300);

    /// T6: a warning repeated on every pass of the node's loop is logged once per interval, with
    /// the count of those held back.
    #[test]
    fn a_repeated_warning_is_logged_once_per_interval_with_a_count() {
        let interval = REPEATED_WARNING_INTERVAL;
        let start = Instant::now();
        let mut throttle = Throttle::default();
        let logged = (0..1000u32)
            .map(|ms| start + Duration::from_millis(u64::from(ms) * 10))
            .filter_map(|at| throttle.admit(at, interval))
            .collect::<Vec<_>>();
        assert_eq!(logged, [0], "10 s of a warning every 10 ms");
        let just_before = start + interval.saturating_sub(Duration::from_millis(1));
        assert_eq!(throttle.admit(just_before, interval), None);
        assert_eq!(throttle.admit(start + interval, interval), Some(1000));
        assert_eq!(throttle.admit(start + interval, interval), None);
        assert_eq!(throttle.admit(start + interval * 3, interval), Some(1));
    }

    /// The nodes of one scanner, one per sync, share the throttles: a sync every second that
    /// loses its peer logs "Looking for connections" once per interval, not once per sync. The
    /// initial dial of each node is not throttled but logged at debug. Other warnings are all
    /// logged.
    #[tokio::test]
    async fn the_nodes_of_one_scanner_share_their_warning_throttles() {
        use bdk_kyoto::bip157::tokio::sync::mpsc;

        let scanner = CBFScanner::new(vec![]);
        for _ in 0..3 {
            let (info, info_subscriber) = mpsc::channel(1);
            let (warn, warning_subscriber) = mpsc::channel(2);
            for _initial_then_lost in 0..2 {
                warn.try_send(Warning::NeedConnections {
                    connected: 0,
                    required: 1,
                })
                .unwrap();
            }
            drop((info, warn));
            // Ends once both channels are drained and closed.
            CBFScanner::traces(
                info_subscriber,
                warning_subscriber,
                None,
                Arc::clone(&scanner.warnings),
            )
            .await;
        }
        let mut warnings = scanner.warnings.lock().unwrap();
        assert_eq!(warnings.need_connections.held_back, 2);
        assert_eq!(
            warnings.admit(&Warning::PeerTimedOut, Instant::now()),
            Some(0)
        );
        assert_eq!(
            warnings.admit(&Warning::PeerTimedOut, Instant::now()),
            Some(0)
        );
    }

    /// A node dials its first peers with one "Looking for connections" per required peer; only
    /// the ones after those tell of a lost or unreachable peer.
    #[test]
    fn only_the_first_dials_of_a_node_up_to_its_required_peers_are_initial() {
        let need = |connected| Warning::NeedConnections {
            connected,
            required: 2,
        };
        let mut dials = InitialDials::default();
        assert!(!dials.is_initial(&Warning::CouldNotConnect));
        assert!(dials.is_initial(&need(0)));
        assert!(dials.is_initial(&need(1)));
        assert!(!dials.is_initial(&need(1)));
        assert!(!dials.is_initial(&need(0)));
    }

    /// The node closes both channels when it stops, and the warnings that tell why may still be
    /// queued when the info channel is seen closed: the forwarder logs them all.
    #[tokio::test]
    async fn the_warnings_of_a_stopped_node_are_all_forwarded() {
        use bdk_kyoto::bip157::tokio::sync::mpsc;

        const WARNINGS: u64 = 8;
        let (info, info_subscriber) = mpsc::channel(1);
        let (warn, warning_subscriber) = mpsc::channel(8);
        drop(info);
        for _ in 0..WARNINGS {
            warn.try_send(Warning::CouldNotConnect).unwrap();
        }
        drop(warn);
        let throttles = Arc::<Mutex<WarningThrottles>>::default();
        CBFScanner::traces(
            info_subscriber,
            warning_subscriber,
            None,
            Arc::clone(&throttles),
        )
        .await;
        let throttles = throttles.lock().unwrap();
        assert_eq!(throttles.could_not_connect.held_back, WARNINGS - 1);
    }

    /// Updates are kept only from a node that ended on the shutdown sent after them: one that
    /// stopped on its own may have dropped a block request that `bdk_kyoto` then skipped.
    #[tokio::test]
    async fn a_sync_counts_only_if_its_node_ended_on_the_shutdown() {
        const WAIT: Duration = Duration::from_millis(200);
        let ended = |end: Result<(), NodeError>| tokio::spawn(async move { end });

        let aborted = tokio::spawn(std::future::pending());
        aborted.abort();

        assert_eq!(
            keep_if_shut_down(7, Ok(()), ended(Ok(())), WAIT).await.ok(),
            Some(7)
        );
        let stopped = keep_if_shut_down(7, Ok(()), ended(Err(NodeError::NoReachablePeers)), WAIT);
        assert!(
            matches!(stopped.await, Err(NotShutDown::Stopped(_))),
            "stopped"
        );
        let gone = keep_if_shut_down(7, Err(ClientError::SendError), ended(Ok(())), WAIT);
        assert!(matches!(gone.await, Err(NotShutDown::Gone(_))), "gone");
        let running = keep_if_shut_down(7, Ok(()), tokio::spawn(std::future::pending()), WAIT);
        assert!(
            matches!(running.await, Err(NotShutDown::StillRunning(w)) if w == WAIT),
            "still running"
        );
        let failed = keep_if_shut_down(7, Ok(()), aborted, WAIT);
        assert!(matches!(failed.await, Err(NotShutDown::Task(_))), "aborted");
    }

    #[test]
    fn a_node_not_shut_down_reports_the_text_the_restart_test_scans_for() {
        // rpc/tests/test_trade_e2e.rs also fails on this text in a daemon log: with a local
        // peer that never drops, every node ends on the shutdown.
        let causes = [
            NotShutDown::Gone(ClientError::SendError),
            NotShutDown::Stopped(NodeError::NoReachablePeers),
            NotShutDown::StillRunning(NODE_SHUTDOWN_WAIT),
        ];
        for cause in causes {
            let error = SyncError::from(cause).to_string();
            assert!(error.contains("did not end on the shutdown"), "{error}");
        }
    }

    #[tokio::test]
    async fn work_without_progress_fails_once_the_stall_timeout_has_passed() {
        let progress = Notify::new();
        let start = Instant::now();
        let result = unless_stalled(std::future::pending::<()>(), &progress, STALL).await;
        assert!(
            matches!(result, Err(SyncError::Stalled(stall)) if stall == STALL),
            "{result:?}"
        );
        assert!(start.elapsed() >= STALL);
    }

    #[tokio::test]
    async fn work_that_makes_progress_may_take_longer_than_the_stall_timeout() {
        let progress = Arc::new(Notify::new());
        let notifier = Arc::clone(&progress);
        let work = async move {
            for _ in 0..10 {
                time::sleep(STALL / 3).await;
                notifier.notify_one();
            }
            7
        };
        let start = Instant::now();
        assert_eq!(unless_stalled(work, &progress, STALL).await.ok(), Some(7));
        assert!(start.elapsed() > STALL * 3);
    }

    /// The node sends its infos with `try_send` into a channel of 32, so an info is dropped
    /// while the channel is full. A sync whose node keeps reporting progress still never stalls:
    /// the forwarder drains the channel and notifies on each info it gets.
    #[tokio::test]
    async fn infos_dropped_by_a_full_channel_never_stall_a_sync_that_makes_progress() {
        use bdk_kyoto::bip157::tokio::sync::mpsc;

        let (info, info_subscriber) = mpsc::channel(1);
        let (warn, warning_subscriber) = mpsc::channel::<Warning>(1);
        info.try_send(Info::FilterAdded(0)).unwrap();
        assert!(info.try_send(Info::FilterAdded(1)).is_err(), "full");
        let progress = Arc::new(Notify::new());
        tokio::spawn(CBFScanner::traces(
            info_subscriber,
            warning_subscriber,
            Some(Arc::clone(&progress)),
            Arc::default(),
        ));
        let node = async move {
            for height in 2..12 {
                time::sleep(STALL / 3).await;
                // Two at once into a channel of one, drained during the sleep: the second is
                // dropped, as nothing runs between the sends on this test's single thread.
                assert!(info.try_send(Info::FilterAdded(height)).is_ok(), "drained");
                assert!(info.try_send(Info::FilterAdded(height)).is_err(), "dropped");
            }
            drop(warn);
            7
        };
        let start = Instant::now();
        assert_eq!(unless_stalled(node, &progress, STALL).await.ok(), Some(7));
        assert!(start.elapsed() > STALL * 3);
    }

    /// A headers-only sync of a new wallet, which `bdk_kyoto` offers, checks no filter up to
    /// the tip, so a wallet paid before its first sync, or a restore, would miss funds for
    /// good. No source, test or example of the crates that sync wallets may call it.
    #[test]
    fn no_wallet_sync_skips_the_filters_of_the_blocks_before_its_tip() {
        fn sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    sources(&path, found);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    found.push(path);
                }
            }
        }
        // Split, so that this file does not match. A call or a path, not a name that starts
        // with the same words.
        let banned = [
            concat!("new_wallet", "_sync("),
            concat!("::new_wallet", "_sync"),
        ];
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = Vec::new();
        for krate in ["chain", "wallet", "rpc"] {
            for dir in ["src", "tests", "examples"] {
                let dir = root.join(krate).join(dir);
                if dir.is_dir() {
                    sources(&dir, &mut files);
                }
            }
        }
        assert!(files.len() > 40, "{} sources found", files.len());
        let users: Vec<_> = files
            .iter()
            .filter(|f| {
                let source = std::fs::read_to_string(f).unwrap();
                banned.iter().any(|b| source.contains(b))
            })
            .collect();
        assert!(users.is_empty(), "{banned:?} used in {users:?}");
    }

    #[test]
    fn a_client_that_stopped_reports_the_text_the_rw17_test_scans_for() {
        // rpc/tests/test_trade_e2e.rs fails on this text in a daemon log: the wallet logs every
        // sync failure, the first at warn and later ones at debug, which that test keeps.
        let halt = SyncError::Updates(bdk_kyoto::UpdateError::NodeStopped).to_string();
        assert!(halt.contains("stopped before producing updates"), "{halt}");
    }

    #[test]
    fn peers_are_parsed_from_host_and_port() {
        assert_eq!(
            peers(&[
                "127.0.0.1:18444",
                " [::1]:8333 ",
                "localhost:18444",
                "node.example:8333"
            ]),
            Ok(4)
        );
        assert_eq!(peers(&[]), Ok(0));
    }

    #[test]
    fn a_malformed_peer_is_an_error_not_a_panic() {
        assert_eq!(
            peers(&["127.0.0.1:18444", "node.example"]),
            Err(PeerAddressError::MissingPort("node.example".to_owned()))
        );
        assert_eq!(
            peers(&[":8333"]),
            Err(PeerAddressError::MissingHost(":8333".to_owned()))
        );
        for bad in ["node.example:", "node.example:port", "node.example:70000"] {
            assert!(
                matches!(peers(&[bad]), Err(PeerAddressError::InvalidPort { .. })),
                "{bad}"
            );
        }
    }
}
