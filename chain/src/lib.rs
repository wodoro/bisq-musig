use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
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
    BuilderExt as _, HashCheckpoint, Info, Receiver, Requester, SyncConfig, TrustedPeer, Update,
    Warning,
};
use bdk_wallet::Wallet;
use bdk_wallet::bitcoin::{Transaction, Txid};
use bdk_wallet::chain::spk_client::{FullScanRequest, FullScanResponse};
use bdk_wallet::chain::{BlockId, DescriptorId};
use thiserror::Error;
use tokio::select;

use crate::observe::BoxFuture;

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
    /// The node refused its peers' headers and stopped, as when the sync starts at a checkpoint
    /// that a reorganization deeper than the walk-back left on a stale branch.
    #[error("compact-filter node refused the headers of its peers and stopped: {0}")]
    HeadersRefused(bdk_kyoto::UpdateError),
    #[error("failed to start a runtime for the compact-filter client: {0}")]
    Runtime(std::io::Error),
    #[error("compact-filter client made no progress for {} s", .0.as_secs())]
    Stalled(Duration),
    #[error("compact-filter node did not end on the shutdown after the sync: {0}")]
    NotShutDown(#[from] NotShutDown),
}

/// The updates of a sync, grouped with the [`DescriptorId`] of each wallet's public, external
/// descriptor.
pub type Updates = BTreeMap<DescriptorId, Update>;

/// What a [`CBFScanner::sync_cbf`] found.
#[derive(Debug)]
#[non_exhaustive]
pub struct CbfScan {
    pub updates: Updates,
    /// `None` for updates up to the tip. Else the node stopped on its own after the updates,
    /// and they end at the block of the cut.
    pub cut: Option<Cut>,
}

/// Where the updates of a sync whose node stopped on its own end ([`cut_at_last_tx`]).
#[derive(Debug)]
pub struct Cut {
    /// The highest block that holds a tx of the updates, up to which they are complete.
    pub at: BlockId,
    /// Why the updates above it are not kept.
    pub why: NotShutDown,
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
/// lacks the block (from a summary of `ProcessGetCFHeaders`, not seen in a run).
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
/// engine's node after a block gap of over 30 minutes, or after 30 idle minutes on regtest, which
/// it takes as a planned restart (`cbf::PlannedRestart`), and a long wallet scan whose filters are
/// synced over 30 minutes after its last new block, which then fails fetching its blocks unless
/// enough named peers are left. A known limit.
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

/// The peers that must agree on every filter header before a `bip157` node uses a filter, the
/// wallet's and the chain engine's: a quorum of [`cbf::MAINNET_QUORUM`] on mainnet, so that one
/// lying peer cannot hide a block from the filters, and one on the test networks, where a user
/// often has one node only.
///
/// The quorum peers are not spares. Past its header sync a node needs this many live peers, and a
/// node that dials only the named peers stops once it lacks one and has no named peer left to
/// dial: with exactly the quorum named, the loss of any one ends the node.
#[must_use]
pub fn required_peers(network: Network) -> u8 {
    if network == Network::Bitcoin {
        cbf::MAINNET_QUORUM
    } else {
        1
    }
}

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
    #[error("peer {0:?} has a ':' in its host: an IPv6 address goes in brackets, as [::1]:8333")]
    ColonInHost(String),
    #[error(
        "peer {0:?} has a host that ends in a number, which a lookup reads as an IPv4 address in \
         a short or non-decimal form: give an IPv4 address as four decimal numbers, as \
         127.0.0.1:8333"
    )]
    NumericHost(String),
    #[error("peer {peer:?} has an invalid port: {source}")]
    InvalidPort {
        peer: String,
        source: std::num::ParseIntError,
    },
}

/// A peer as the scanner dials it: an IP address (an IPv4-mapped IPv6 one as its IPv4 address),
/// `localhost` as the IPv4 loopback, or a host name in lower case, with a port. Two spellings of
/// one address are equal; two names of one node are not, as only a lookup could tell.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum PeerAddress {
    Ip(SocketAddr),
    Host(String, u16),
}

impl PeerAddress {
    /// Its IP address, none for a host name.
    #[must_use]
    pub const fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(addr) => Some(addr.ip()),
            Self::Host(..) => None,
        }
    }
}

/// The address of `peer`, given as `host:port`.
///
/// # Errors
/// If `peer` has no host or no valid port, a host with a colon that is no IPv6 address in
/// brackets, or a host that ends in a number but is no IPv4 address in dotted decimal form.
pub fn peer_address(peer: &str) -> Result<PeerAddress, PeerAddressError> {
    // IP literal with port (v4 or bracketed v6): no hostname handling needed
    if let Ok(addr) = peer.parse::<SocketAddr>() {
        return Ok(PeerAddress::Ip(SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        )));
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
    if host.contains(':') {
        return Err(PeerAddressError::ColonInHost(peer.to_owned()));
    }
    if ends_in_number(host) {
        return Err(PeerAddressError::NumericHost(peer.to_owned()));
    }
    Ok(if host.eq_ignore_ascii_case("localhost") {
        PeerAddress::Ip(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port))
    } else {
        PeerAddress::Host(host.to_ascii_lowercase(), port)
    })
}

/// Whether the last label of `host` is a number, decimal or `0x` hex, as in `127.1`,
/// `2130706433` or `0x7f000001`. No host name ends so, as a top-level label is never numeric,
/// while the system's lookup reads such a host as an IPv4 address that `SocketAddr` does not
/// parse, so it would count apart from the address it is.
fn ends_in_number(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    let last = host.rsplit('.').next().unwrap_or(host);
    match last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")) {
        Some(hex) => hex.chars().all(|c| c.is_ascii_hexdigit()),
        None => !last.is_empty() && last.chars().all(|c| c.is_ascii_digit()),
    }
}

fn parse_peer(peer: &str) -> Result<TrustedPeer, PeerAddressError> {
    Ok(match peer_address(peer)? {
        PeerAddress::Ip(addr) => TrustedPeer::from_socket_addr(addr),
        PeerAddress::Host(host, port) => TrustedPeer::from_hostname(host, port),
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

/// What the forwarder of a node's warnings and infos saw, so that the node's stop can be told
/// apart.
#[derive(Debug, Default)]
pub(crate) struct NodeSigns {
    headers_refused: AtomicBool,
    headers_added: AtomicBool,
    stale_tip: AtomicBool,
}

/// How `bip157` 0.9.0 words the warning of headers that connect to no header the node holds
/// (`HeaderSyncError::FloatingHeaders`, warned in `handle_headers` in `node.rs` before the node
/// bans their peer), as when the node starts at a checkpoint that a reorganization deeper than
/// that left on a stale branch. Its other header errors (a batch that is no chain, bad work,
/// times, bits, difficulty or checkpoint) are a peer's fault from any start, so they do not
/// count. To check again at every upgrade of it.
const HEADERS_REFUSED: &str = "Unexpected header syncing error: the peer sent us a chain that \
                               does not connect to any header of ours.";

impl NodeSigns {
    fn note(&self, warning: &Warning) {
        match warning {
            Warning::UnexpectedSyncError { warning } if warning == HEADERS_REFUSED => {
                self.headers_refused.store(true, Ordering::SeqCst);
            }
            Warning::PotentialStaleTip => self.stale_tip.store(true, Ordering::SeqCst),
            _ => {}
        }
    }

    fn note_info(&self, info: &Info) {
        if let Info::NewChainHeight(_) = info {
            self.headers_added.store(true, Ordering::SeqCst);
            // A new tip after a stale-tip warning: the node rode the disconnect out through
            // peers it dialed again, so a later stop is not the one the warning announced. No new
            // tip from before the warning can still be in flight, as the warning comes 30 minutes
            // after the last one.
            self.stale_tip.store(false, Ordering::SeqCst);
        }
    }

    /// Whether the node dropped every peer for want of a new tip in 30 minutes, and has seen no
    /// new tip since. A node that dialed its peers again and runs on with the same tip still
    /// reads so until its next warning, at most 30 minutes later, so a stop for another reason
    /// in that time still gets the restart grace.
    pub(crate) fn stale_tip(&self) -> bool {
        self.stale_tip.load(Ordering::SeqCst)
    }

    /// Whether the node refused a peer's headers as connecting to none of its own, and added
    /// none to its chain (`Info::NewChainHeight`, which `bip157` 0.9.0 sends in `handle_headers`
    /// only for headers that connect to its own, on its best chain or on a fork). A node that
    /// added some started where the peers' chain runs, so a refusal before or after that is a
    /// peer's fault, not a stale start, and a later stop for another reason is no refusal
    /// either. Order-free, as infos and warnings come on two channels; a lost info only leaves
    /// the refusal counted, as before.
    pub(crate) fn headers_refused(&self) -> bool {
        self.headers_refused.load(Ordering::SeqCst) && !self.headers_added.load(Ordering::SeqCst)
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
    /// Instead of the [`required_peers`] of the network, if more, for a test.
    required_peers: Option<u8>,
    /// Awaited between the updates and the shutdown of each sync, for a test.
    pause_before_shutdown: Option<Pause>,
    warnings: Arc<Mutex<WarningThrottles>>,
    base_scans: BaseScans,
}

/// How long after a sync started a scan from its wallets' base, because their node refused the
/// peers' headers from every higher start, no other sync of the same scanner may.
pub const BASE_SCAN_INTERVAL: Duration = Duration::from_hours(24);

/// When a scanner last let a sync scan its wallets from their base after refused headers. A
/// peer can send headers that connect to no header of the node at every start, so without this
/// bound it could make every poll read every block from the base. Kept in memory only: a
/// restart of the daemon allows one such scan again.
#[derive(Debug, Default)]
pub struct BaseScans {
    last: Mutex<Option<Instant>>,
    refusals: Mutex<Throttle>,
}

/// How often a sync that may not scan from the base logs that at warn; the others log it at
/// info, so that a peer that keeps sending headers that do not connect gets one line per hour,
/// not two per poll.
const REFUSED_BASE_SCAN_WARN_INTERVAL: Duration = Duration::from_hours(1);

impl BaseScans {
    /// Whether a scan from the base may start at `now`, as none started within
    /// [`BASE_SCAN_INTERVAL`] before. One that may counts as started, whatever its outcome, so
    /// that a peer that fails it near its end gains no second one.
    pub fn admit(&self, now: Instant) -> bool {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|at| now.saturating_duration_since(at) < BASE_SCAN_INTERVAL) {
            return false;
        }
        *last = Some(now);
        true
    }

    /// How long after `now` a scan from the base may start again: zero if one may now.
    #[must_use]
    pub fn wait(&self, now: Instant) -> Duration {
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        last.map_or(Duration::ZERO, |at| {
            BASE_SCAN_INTERVAL.saturating_sub(now.saturating_duration_since(at))
        })
    }

    /// Whether a sync that may not scan from the base, at `now`, logs that at warn, with the
    /// number of such syncs held back since the last one that did.
    pub fn warn_refused(&self, now: Instant) -> Option<u64> {
        self.refusals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit(now, REFUSED_BASE_SCAN_WARN_INTERVAL)
    }
}

/// A pause of [`CBFScanner::with_pause_before_shutdown`], given the node of its sync. Tests only.
#[doc(hidden)]
pub type Pause = Arc<dyn Fn(NodeProbe) -> BoxFuture<'static, ()> + Send + Sync>;

/// What a [`Pause`] may ask of the node of its sync. Tests only.
#[doc(hidden)]
pub struct NodeProbe(Requester);

impl NodeProbe {
    /// Whether the node still takes messages, so that a pause can wait for it to stop.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.0.is_running()
    }
}

impl CBFScanner {
    pub fn new(peers: Vec<TrustedPeer>) -> Self {
        Self {
            peers,
            stall_timeout: SYNC_STALL_TIMEOUT,
            max_connection_time: MAX_PEER_CONNECTION_TIME,
            required_peers: None,
            pause_before_shutdown: None,
            warnings: Arc::default(),
            base_scans: BaseScans::default(),
        }
    }

    /// When this scanner last let a sync scan from its wallets' base, across its syncs.
    pub const fn base_scans(&self) -> &BaseScans {
        &self.base_scans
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

    /// With `required_peers` instead of the [`required_peers`] of the network, if more, for a
    /// test.
    #[doc(hidden)]
    #[must_use]
    pub const fn with_required_peers(mut self, required_peers: u8) -> Self {
        self.required_peers = Some(required_peers);
        self
    }

    /// With `pause` awaited between the updates and the shutdown of each sync, for a test that
    /// stops the node there.
    #[doc(hidden)]
    #[must_use]
    pub fn with_pause_before_shutdown(mut self, pause: Pause) -> Self {
        self.pause_before_shutdown = Some(pause);
        self
    }

    /// The peers that must agree on every filter header in a sync on `network`: never fewer
    /// than the [`required_peers`] of the network, so that no caller can lower the quorum.
    fn required_peers(&self, network: Network) -> u8 {
        let quorum = required_peers(network);
        self.required_peers
            .map_or(quorum, |asked| asked.max(quorum))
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

    /// Logs the node's info and its warnings as `warnings` admits them, notes the warnings
    /// that tell why a node stops in `signs`, and notifies `progress`, if any, of each info. The
    /// node's initial dials are logged at debug, so that a healthy daemon, which starts a node at
    /// every wallet sync, logs no warning for them. Ends once the node stopped and its warnings
    /// are all seen.
    pub(crate) async fn traces(
        mut info_subscriber: Receiver<Info>,
        mut warning_subscriber: Receiver<Warning>,
        progress: Option<Arc<Notify>>,
        warnings: Arc<Mutex<WarningThrottles>>,
        signs: Arc<NodeSigns>,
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
                    signs.note_info(&info);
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
                    signs.note(&warn);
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

    /// Scans `wallets`, each from its start. A node that stops on its own after the updates, as
    /// when its last named peer drops, leaves them cut ([`CbfScan::cut`]), or, with no tx in
    /// them, fails the sync.
    pub async fn sync_cbf(
        &self,
        network: Network,
        wallets: Vec<(&Wallet, WalletScan)>,
    ) -> Result<CbfScan, SyncError> {
        // Only the peers the user named, as for the chain engine's node: no DNS seeds and no
        // peers they gossip, which would learn the wallet's filter and block requests. A peer
        // that drops then ends the sync at once, instead of a redial every 10 ms from the
        // address book; the next poll tries again. The quorum of named peers must agree on every
        // filter header.
        let mut builder = Builder::new(network)
            .add_peers(self.peers.iter().cloned())
            .whitelist_only()
            .required_peers(self.required_peers(network))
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
        let signs = Arc::new(NodeSigns::default());
        let forwarder = tokio::spawn(Self::traces(
            logging.info_subscriber,
            logging.warning_subscriber,
            Some(Arc::clone(&progress)),
            Arc::clone(&self.warnings),
            Arc::clone(&signs),
        ));
        // Updates are grouped with the `DescriptorId` of the public, external descriptor.
        let updates =
            unless_stalled(update_subscriber.updates(), &progress, self.stall_timeout).await;
        if let Some(pause) = &self.pause_before_shutdown {
            pause(NodeProbe(requester.clone())).await;
        }
        // Shut the client down on every path, so that a failed sync leaves no node running. On
        // every return, and on a path that drops this future, the runtime goes, and with it the
        // node's peer tasks and connections.
        let shutdown = requester.shutdown();
        let updates = match updates? {
            Ok(updates) => updates,
            Err(stopped) => {
                // The node stopped, so the forwarder ends once it has seen its last warnings.
                let all_seen = time::timeout(NODE_SHUTDOWN_WAIT, forwarder).await.is_ok();
                return Err(if all_seen && signs.headers_refused() {
                    SyncError::HeadersRefused(stopped)
                } else {
                    SyncError::Updates(stopped)
                });
            }
        };
        let updates: Updates = updates.collect();
        match keep_if_shut_down((), shutdown, node, NODE_SHUTDOWN_WAIT).await {
            Ok(()) => Ok(CbfScan { updates, cut: None }),
            Err(why @ (NotShutDown::Stopped(_) | NotShutDown::Gone(_))) => {
                match cut_at_last_tx(updates) {
                    Some((at, updates)) => Ok(CbfScan {
                        updates,
                        cut: Some(Cut { at, why }),
                    }),
                    None => Err(why.into()),
                }
            }
            Err(why) => Err(why.into()),
        }
    }
}

/// How long a sync waits for its node to end on the shutdown. A running node takes it at the
/// next turn of its loop, which awaits no peer while the node has its peers.
pub(crate) const NODE_SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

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

/// `updates` cut at the highest block that holds a tx of theirs and that their chains hold, with
/// that block; `None` if they hold no tx.
///
/// For the updates of a sync whose node stopped on its own after them, which [`keep_if_shut_down`]
/// does not vouch for. `bdk_kyoto` checks the filters in the order of the chain and fetches one
/// matched block at a time. The node may have dropped the request it was fetching when it
/// stopped, and `bdk_kyoto` then skips that block, but it fetches no block after it, as every
/// later request fails with the node stopped. So the blocks it fetched lie below the one it may
/// have skipped, each tx of the updates is in one of them, and up to the highest such block the
/// updates are complete; the next scan, from there or below, reads the blocks above it again.
/// This rests on the same `bip157` 0.9.0 internals as [`keep_if_shut_down`] and on `bdk_kyoto`
/// 0.19.0's `fetch_and_apply`, to check again at every upgrade of either.
fn cut_at_last_tx(updates: Updates) -> Option<(BlockId, Updates)> {
    let at = updates
        .values()
        .filter_map(last_tx_block)
        .max_by_key(|block| block.height)?;
    let updates = updates
        .into_iter()
        .map(|(id, mut update)| {
            update.chain = update.chain.and_then(|chain| chain.floor_at(at.height));
            (id, update)
        })
        .collect();
    Some((at, updates))
}

/// The highest block that holds a tx of `update` and that its chain holds. A tx in a block that
/// a reorganization reaching the update's chain took out of it does not count; one that reached
/// the node only after it queued `FiltersSynced` does not reach the update's chain, so a stale
/// block fetched then can still count.
fn last_tx_block(update: &Update) -> Option<BlockId> {
    let chain = update.chain.as_ref()?;
    let mut blocks: Vec<BlockId> = update
        .tx_update
        .anchors
        .iter()
        .map(|(anchor, _)| anchor.block_id)
        .collect();
    blocks.sort_unstable_by_key(|block| std::cmp::Reverse(block.height));
    blocks.into_iter().find(|block| {
        chain
            .get(block.height)
            .is_some_and(|cp| cp.hash() == block.hash)
    })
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
                Arc::default(),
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
            Arc::default(),
        )
        .await;
        let throttles = throttles.lock().unwrap();
        assert_eq!(throttles.could_not_connect.held_back, WARNINGS - 1);
    }

    /// A node that added a peer's headers to its chain started where the peers' chain runs, so a
    /// refusal of other headers, before or after, is a peer's fault and no stale start; the info
    /// and the warning reach the forwarder on two channels, in either order.
    #[tokio::test]
    async fn refused_headers_count_only_from_a_node_that_added_none() {
        use bdk_kyoto::bip157::tokio::sync::mpsc;

        let refusal = || Warning::UnexpectedSyncError {
            warning: HEADERS_REFUSED.to_owned(),
        };
        for (infos, refused) in [
            (vec![], true),
            (vec![Info::ConnectionsMet, Info::SuccessfulHandshake], true),
            (vec![Info::NewChainHeight(9)], false),
        ] {
            let (info, info_subscriber) = mpsc::channel(4);
            let (warn, warning_subscriber) = mpsc::channel(1);
            for each in &infos {
                info.try_send(each.clone()).unwrap();
            }
            warn.try_send(refusal()).unwrap();
            drop((info, warn));
            let signs = Arc::new(NodeSigns::default());
            CBFScanner::traces(
                info_subscriber,
                warning_subscriber,
                None,
                Arc::default(),
                Arc::clone(&signs),
            )
            .await;
            assert_eq!(signs.headers_refused(), refused, "{infos:?}");
        }
        let signs = NodeSigns::default();
        signs.note_info(&Info::NewChainHeight(9));
        signs.note(&refusal());
        assert!(!signs.headers_refused(), "added before the refusal");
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
    fn a_client_that_stopped_reports_the_text_the_batch_sync_test_scans_for() {
        // rpc/tests/test_trade_e2e.rs fails on this text in a daemon log: the wallet logs every
        // sync failure, the first at warn and later ones at debug, which that test keeps.
        let halt = SyncError::Updates(bdk_kyoto::UpdateError::NodeStopped).to_string();
        assert!(halt.contains("stopped before producing updates"), "{halt}");
    }

    #[test]
    fn a_wallet_sync_asks_the_quorum_on_mainnet_and_one_peer_elsewhere() {
        let scanner = CBFScanner::new(vec![]);
        assert_eq!(scanner.required_peers(Network::Bitcoin), 2);
        for network in [
            Network::Testnet,
            Network::Testnet4,
            Network::Signet,
            Network::Regtest,
        ] {
            assert_eq!(scanner.required_peers(network), 1, "{network}");
        }
        let scanner = scanner.with_required_peers(3);
        assert_eq!(scanner.required_peers(Network::Regtest), 3);
        let lowered = CBFScanner::new(vec![]).with_required_peers(1);
        assert_eq!(
            lowered.required_peers(Network::Bitcoin),
            2,
            "a test knob only raises the quorum"
        );
        assert_eq!(
            cbf::CbfConfig::new(Network::Bitcoin, vec![]).required_peers,
            required_peers(Network::Bitcoin)
        );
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

    /// Only headers that connect to no header of the node count as refused, in the words of
    /// `bip157` 0.9.0 (`HeaderSyncError` in `chain/error.rs`, prefixed in `node.rs`): the other
    /// header errors are a peer's fault from any start.
    #[test]
    fn the_signs_of_a_node_tell_refused_headers_and_a_stale_tip_from_other_warnings() {
        let signs = NodeSigns::default();
        let header_error = |text: &str| Warning::UnexpectedSyncError {
            warning: format!("Unexpected header syncing error: {text}"),
        };
        for other in [
            header_error("the headers received do not connect."),
            header_error("one or more headers does not match its own PoW target."),
            header_error("one or more headers does not have a valid block time."),
            header_error("a checkpoint in the chain did not match."),
            header_error("a computed difficulty adjustment did not match."),
            header_error("the target work does not adhere to basic transition requirements."),
            Warning::UnexpectedSyncError {
                warning: "Found a conflict while peers are sending filter headers".to_owned(),
            },
            Warning::UnexpectedSyncError {
                warning: "Compact filter header syncing encountered an error: x".to_owned(),
            },
            Warning::UnexpectedSyncError {
                warning: "Compact filter syncing error: unexpected stop hash".to_owned(),
            },
            Warning::CouldNotConnect,
            Warning::PeerTimedOut,
        ] {
            signs.note(&other);
        }
        assert!(!signs.headers_refused() && !signs.stale_tip());
        signs.note(&header_error(
            "the peer sent us a chain that does not connect to any header of ours.",
        ));
        assert!(signs.headers_refused() && !signs.stale_tip());
        signs.note(&Warning::PotentialStaleTip);
        assert!(signs.stale_tip());
    }

    /// A node that rode a stale-tip disconnect out, through peers it dialed again, and then saw
    /// a new tip no longer reads as stopped for a stale tip: a later stop has another reason. A
    /// later warning counts again.
    #[test]
    fn a_new_tip_after_a_stale_tip_warning_takes_the_warning_back() {
        let signs = NodeSigns::default();
        signs.note(&Warning::PotentialStaleTip);
        assert!(signs.stale_tip());
        signs.note_info(&Info::CFHeadersAdded(10));
        assert!(signs.stale_tip(), "no new tip");
        signs.note_info(&Info::NewChainHeight(10));
        assert!(!signs.stale_tip());
        signs.note(&Warning::PotentialStaleTip);
        assert!(signs.stale_tip(), "a later warning");
    }

    /// A scan from the base is admitted once per interval, counted from the last one admitted.
    #[test]
    fn a_scan_from_the_base_is_admitted_once_per_interval() {
        let scans = BaseScans::default();
        let start = Instant::now();
        let hour = Duration::from_secs(3600);
        assert!(scans.admit(start));
        assert!(!scans.admit(start));
        assert!(!scans.admit(start + hour));
        assert!(!scans.admit(start + BASE_SCAN_INTERVAL.saturating_sub(Duration::from_secs(1))));
        assert!(scans.admit(start + BASE_SCAN_INTERVAL));
        assert!(!scans.admit(start + BASE_SCAN_INTERVAL + hour));
        assert!(scans.admit(start + BASE_SCAN_INTERVAL * 2));
    }

    #[test]
    fn a_refused_scan_from_the_base_says_when_the_next_may_start_and_warns_once_an_hour() {
        let scans = BaseScans::default();
        let start = Instant::now();
        let hour = Duration::from_hours(1);
        assert_eq!(scans.wait(start), Duration::ZERO);
        assert!(scans.admit(start));
        assert_eq!(scans.wait(start + hour), Duration::from_hours(23));
        assert_eq!(scans.wait(start + BASE_SCAN_INTERVAL), Duration::ZERO);
        assert_eq!(scans.warn_refused(start), Some(0));
        assert_eq!(scans.warn_refused(start + hour / 2), None);
        assert_eq!(scans.warn_refused(start + hour / 2), None);
        assert_eq!(scans.warn_refused(start + hour), Some(2));
    }

    /// The updates of a node that stopped on its own are cut at the highest block that holds a
    /// tx of any of them and that their chain holds; without a tx there is nothing to keep.
    #[test]
    fn updates_of_a_node_that_stopped_are_cut_at_their_last_tx_in_their_chain() {
        use bdk_wallet::bitcoin::BlockHash;
        use bdk_wallet::bitcoin::hashes::Hash as _;
        use bdk_wallet::chain::{CheckPoint, ConfirmationBlockTime, TxUpdate};

        let block = |height: u32, byte: u8| BlockId {
            height,
            hash: BlockHash::from_byte_array([byte; 32]),
        };
        let chain = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
            .into_iter()
            .fold(CheckPoint::new(block(0, 0)), |chain, height: u8| {
                chain.insert(block(height.into(), height))
            });
        let with_txs = |blocks: &[BlockId]| {
            let mut tx_update = TxUpdate::default();
            for (block, byte) in blocks.iter().zip(1u8..) {
                let anchor = ConfirmationBlockTime {
                    block_id: *block,
                    confirmation_time: 0,
                };
                tx_update
                    .anchors
                    .insert((anchor, Txid::from_byte_array([byte; 32])));
            }
            Update {
                tx_update,
                chain: Some(chain.clone()),
                ..Update::default()
            }
        };
        let (one, two) = (
            DescriptorId::from_byte_array([1; 32]),
            DescriptorId::from_byte_array([2; 32]),
        );
        // Block 8 of another branch, which a reorganization took out of the chain, does not count.
        let updates = Updates::from([
            (one, with_txs(&[block(4, 4), block(6, 6)])),
            (two, with_txs(&[block(5, 5), block(8, 0xff)])),
        ]);
        let (at, cut) = cut_at_last_tx(updates).expect("txs to cut at");
        assert_eq!(at, block(6, 6));
        for update in cut.values() {
            assert_eq!(update.chain.as_ref().map(CheckPoint::block_id), Some(at));
        }
        assert!(cut_at_last_tx(Updates::from([(one, with_txs(&[]))])).is_none());
    }

    #[test]
    fn spellings_of_one_peer_address_are_one_address() {
        let address = |peer| peer_address(peer).unwrap();
        assert_eq!(address("localhost:8333"), address("127.0.0.1:8333"));
        assert_eq!(address("LocalHost:8333"), address("127.0.0.1:8333"));
        assert_eq!(address("[::1]:8333"), address("[0:0:0:0:0:0:0:1]:8333"));
        assert_eq!(address("Node.Example:8333"), address("node.example:8333"));
        assert_eq!(
            address("[::ffff:127.0.0.1]:8333"),
            address("127.0.0.1:8333")
        );
        assert_ne!(address("127.0.0.1:8333"), address("127.0.0.1:8334"));
        assert_ne!(address("127.0.0.1:8333"), address("[::1]:8333"));
        assert_ne!(address("node.example:8333"), address("127.0.0.1:8333"));
        assert_eq!(
            address("[::ffff:127.0.0.1]:8334").ip(),
            address("127.0.0.1:8333").ip()
        );
        assert_eq!(address("node.example:8333").ip(), None);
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
        // Without brackets, which colon ends the address is a guess.
        for bad in ["::1:8333", "fe80::1:8333"] {
            assert_eq!(
                peers(&[bad]),
                Err(PeerAddressError::ColonInHost(bad.to_owned())),
                "{bad}"
            );
        }
        // A lookup would read each as an IPv4 address.
        for bad in [
            "127.1:8333",
            "2130706433:8333",
            "0x7f000001:8333",
            "0x7f.0.0.1:8333",
            "0177.0.0.1:8333",
            "127.0.0.01:8333",
            "127.1.:8333",
        ] {
            assert_eq!(
                peers(&[bad]),
                Err(PeerAddressError::NumericHost(bad.to_owned())),
                "{bad}"
            );
        }
        for good in [
            "node1.example:8333",
            "1node.example:8333",
            "node.example.:8333",
        ] {
            assert!(peers(&[good]).is_ok(), "{good}");
        }
        for bad in ["node.example:", "node.example:port", "node.example:70000"] {
            assert!(
                matches!(peers(&[bad]), Err(PeerAddressError::InvalidPort { .. })),
                "{bad}"
            );
        }
    }
}
