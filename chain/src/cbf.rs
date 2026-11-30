//! The compact block filter backend of the trade watcher and broadcaster (ADR-0005 D3 (a), D6):
//! one long-running `bip157` node per daemon, apart from the wallet's syncs (Q3 (ii)), so that
//! any script can be watched and no wallet code changes.
//!
//! The node emits a BIP158 filter per block, which [`CbfChain`] keeps for a while. A block is
//! fetched, with witness data, only if its filter matches a watched script; the filter also lists
//! the scripts a block spends, so a spend of a watched outpoint matches without paying it. Facts
//! are complete up to the filter-synced tip, which is the tip this source reports.
//!
//! What compact block filters cannot do, and what stands in for it:
//! - No mempool: a tx is seen once it is in a block, as the watcher wants anyway (D3 (d)).
//! - No answer to a submission: a peer that fetches a tx says nothing about accepting it, and one
//!   that already has it never fetches it again. A tx a peer fetched (for a package, its parent) is
//!   [`BroadcastOutcome::Relayed`]; one no peer fetched within [`RELAY_WAIT`] is
//!   [`BroadcastOutcome::Unknown`]. Either is announced again on every block without waiting, and
//!   the chain decides whether it made it: the engine alerts on a tx no block holds after
//!   `FINAL_DEPTH` blocks of either.
//! - No package relay request: a package goes out as the child's announcement, and a peer asks for
//!   the parent as an orphan's missing input (Bitcoin Core 28+ takes the pair as a 1p1c package).
//!   The relay floor is the peers' highest `feefilter`.
//! - No persisted headers in `bip157` (none since 0.7.0): every start downloads the headers and
//!   filters from the checkpoint again, which is why musigd runs this backend by default on regtest
//!   only.
//! - One peer may withhold a block or hide a spend from its filters: a quorum is asked on mainnet
//!   only, and the DEGRADED status of disagreeing peers is not built (mainnet gate, INV-0005-20,
//!   INV-0005-25). `bip157` asks for one block at a time, so a withheld block also holds up the
//!   fetch of every later one until a peer sends it.
//!
//! Privacy: the peers see which blocks the node fetches, the ones that match a watched script,
//! and which txs the daemon sends, from the same address as the wallet's own node. The peers
//! should therefore be the user's own. The wallet keeps its own node and sync (Q3 (ii)), so the
//! two download the filters apart; one node for both (Q3 (iii)) is gated on INV-0005-31.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use bdk_kyoto::bip157::chain::{BlockHeaderChanges, ChainState};
// `bip157` depends on Tokio with its timer and re-exports that Tokio, so the bounded waits
// below need no Tokio feature of this crate's own.
use bdk_kyoto::bip157::tokio::{sync::watch, task::JoinHandle, time};
use bdk_kyoto::bip157::{
    self, Builder, Event, EventReceiver, HashCheckpoint, Package, Requester, TrustedPeer,
};
use bdk_wallet::bitcoin::bip158::BlockFilter;
use bdk_wallet::bitcoin::block::Header;
use bdk_wallet::bitcoin::{
    Block, BlockHash, FeeRate, Network, ScriptBuf, Transaction, Txid, Wtxid,
};
use tracing::{debug, info, warn};

use crate::observe::{
    BlockRef, BoxFuture, BroadcastOutcome, Broadcaster, ChainSource, HeaderRef, Submission,
};
use crate::{
    CBFScanner, ChainApi, ChainApiError, MAX_PEER_CONNECTION_TIME, NODE_SHUTDOWN_WAIT, NodeRuntime,
    NodeSigns, PEER_RESPONSE_TIMEOUT, WarningThrottles,
};

/// How many filters below the synced tip are kept, besides those a scan still waits for. Older
/// ones are downloaded again on demand.
pub const FILTER_KEEP: u32 = 2016;

/// How long a submission waits for a peer to fetch the tx. Bitcoin Core delays its requests to
/// inbound peers by a few seconds, and asks for a package's parent only after the child.
pub const RELAY_WAIT: Duration = Duration::from_secs(15);

/// How long a stopped node waits before it is started again, so that a peer that refuses every
/// connection does not have one started on every call. Public for the tests that count restarts.
pub const RESTART_PAUSE: Duration = Duration::from_secs(10);

/// How long after a planned stop of the node ([`PlannedRestart`]) its reads fail with that error
/// until the node started again has synced, before they fail as for any other stop. Long enough
/// for a regtest node to sync again; short, as a peer can cause the stop by announcing no block
/// for 30 minutes, and a read that fails so is no failed sync of the chain engine.
pub const PLANNED_RESTART_GRACE: Duration = Duration::from_secs(60);

/// A read while the node starts again after `bip157` dropped every peer, as their chain had no
/// new tip for 30 minutes (`advance_state` in its `node.rs`), and so stopped with no named peer
/// left: a planned restart, not a failure of the chain source, for [`PLANNED_RESTART_GRACE`].
#[derive(Debug, thiserror::Error)]
#[error(
    "the compact block filter node starts again, as its peers announced no new block for 30 \
     minutes"
)]
pub struct PlannedRestart;

/// Whether `error` is a [`PlannedRestart`], or was caused by one.
#[must_use]
pub fn is_planned_restart(error: &ChainApiError) -> bool {
    let ChainApiError::Backend(error) = error;
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(&**error);
    while let Some(error) = cause {
        if error.is::<PlannedRestart>() {
            return true;
        }
        cause = error.source();
    }
    false
}

/// How long a read of the node is waited for: a header, a block or the relay floor.
pub const READ_WAIT: Duration = Duration::from_secs(30);

/// How long a fetch of an announced tx is waited for in the background, past the caller's
/// [`RELAY_WAIT`].
const LATE_FETCH_WAIT: Duration = Duration::from_secs(600);

/// How many fetched blocks that no read took yet are kept, besides those in flight. A read
/// takes its block; one that is never read again (a reorg moved its watch) waits for a prune.
const MAX_UNREAD_BLOCKS: usize = 8;

/// The fewest peers a mainnet node asks for each filter header (ADR-0005 D3 (b), INV-0005-20).
pub const MAINNET_QUORUM: u8 = 2;

/// How many announced txs are remembered, so that a resubmission does not wait for a fetch that
/// never comes.
const MAX_ANNOUNCED: usize = 10_000;

fn backend_error(message: impl Into<String>) -> ChainApiError {
    ChainApiError::backend(std::io::Error::other(message.into()))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How to run the node.
#[derive(Clone, Debug)]
pub struct CbfConfig {
    pub network: Network,
    pub peers: Vec<TrustedPeer>,
    /// Peers that must agree on every filter header before a filter is used (ADR-0005 D3 (b)).
    pub required_peers: u8,
    /// The node knows the chain strictly above this block only.
    pub checkpoint: HashCheckpoint,
    pub filter_keep: u32,
    pub relay_wait: Duration,
    /// How long a header, a block or the relay floor is waited for. A peer that withholds a
    /// matched block thus stops the scan below it with an error (INV-0005-25).
    pub read_wait: Duration,
}

impl CbfConfig {
    /// From genesis, with a quorum of two peers on mainnet (ADR-0005 D3 (b)) and one on the test
    /// networks, where a user often has one node only. `bip157` keeps no headers on disk, so
    /// every start downloads the headers and filters from the checkpoint again.
    pub fn new(network: Network, peers: Vec<TrustedPeer>) -> Self {
        Self {
            network,
            peers,
            required_peers: crate::required_peers(network),
            checkpoint: HashCheckpoint::from_genesis(network),
            filter_keep: FILTER_KEEP,
            relay_wait: RELAY_WAIT,
            read_wait: READ_WAIT,
        }
    }
}

/// What [`CbfChain`] asks of its node: the `bip157` node, or a recorded chain in tests.
trait Node: Send + Sync {
    /// Starts the node again if it stopped. Its filters, synced tip and events start over.
    fn ensure_running(&self);
    fn header(&self, height: u32) -> BoxFuture<'_, Result<Option<Header>, ChainApiError>>;
    fn block(&self, hash: BlockHash) -> BoxFuture<'static, Result<Block, ChainApiError>>;
    /// Hands `parent`, with `child` as a 1p1c package, to a peer; resolves once a peer fetched
    /// the payload.
    fn submit(
        &self,
        parent: Transaction,
        child: Option<Transaction>,
    ) -> BoxFuture<'static, Result<(), ChainApiError>>;
    fn relay_floor(&self) -> BoxFuture<'_, Result<FeeRate, ChainApiError>>;
    /// Has the node emit its filters again from above `height`.
    fn rescan_from(&self, height: u32);
}

/// A rescan asked of the node for the filters from `from` up.
#[derive(Clone, Copy, Debug)]
struct Rescan {
    from: u32,
    /// The filter at `from` arrived since the request.
    arrived: bool,
    /// The node said it was synced since the request.
    synced_since: bool,
}

/// What a filter says about a block.
#[derive(Debug, Eq, PartialEq)]
enum Lookup {
    Matches(bool),
    /// No filter for the block: ask the node to emit it again from above this height, if set.
    Missing(Option<u32>),
}

/// The filters the node emitted, by height, and the tip up to which it has emitted them all.
/// Events of a node that was started again are ignored, by their generation.
#[derive(Default)]
struct FilterCache {
    filters: BTreeMap<u32, (BlockHash, BlockFilter)>,
    synced: Option<BlockRef>,
    keep: u32,
    /// The lowest height a scan asked for and did not get yet: kept from there on.
    wanted_from: Option<u32>,
    rescan: Option<Rescan>,
    generation: u64,
    /// When the node stopped after its stale-tip rule dropped its peers, until one started again
    /// has synced.
    planned_stop: Option<Instant>,
    /// Whether the node of `generation` has stopped.
    current_stopped: bool,
    /// The height of the highest tip any node synced to. A restarted node syncs from its
    /// checkpoint again, so peers could serve it a lower tip than before.
    last_tip: Option<u32>,
    /// [`Self::last_tip`] at the last stop that counted as planned.
    planned_tip: Option<u32>,
}

impl FilterCache {
    fn new(keep: u32) -> Self {
        Self {
            keep,
            ..Self::default()
        }
    }

    /// A new node runs: nothing is synced until it says so. Returns the generation of its
    /// events.
    const fn restart(&mut self) -> u64 {
        self.generation += 1;
        self.synced = None;
        self.rescan = None;
        self.current_stopped = false;
        self.generation
    }

    fn on_filter(&mut self, generation: u64, height: u32, hash: BlockHash, filter: BlockFilter) {
        if generation != self.generation {
            return;
        }
        self.filters.insert(height, (hash, filter));
        if let Some(rescan) = &mut self.rescan
            && rescan.from == height
        {
            rescan.arrived = true;
        }
        self.evict();
    }

    fn on_synced(&mut self, generation: u64, tip: BlockRef) {
        if generation != self.generation {
            return;
        }
        debug!(height = tip.height, hash = %tip.hash, "Compact block filters synced.");
        self.synced = Some(tip);
        self.last_tip = self.last_tip.max(Some(tip.height));
        self.planned_stop = None;
        if let Some(rescan) = &mut self.rescan {
            if rescan.arrived {
                self.rescan = None;
            } else {
                rescan.synced_since = true;
            }
        }
        self.evict();
    }

    /// The node of `generation` stopped: its tip no longer moves, so nothing is synced until a
    /// node started again says so.
    const fn stopped(&mut self, generation: u64) {
        if generation == self.generation {
            self.synced = None;
            self.planned_stop = None;
            self.current_stopped = true;
        }
    }

    /// The stop of the node of `generation`, at `at`, was planned. A read may have started the
    /// node again since, so this also counts for the next node until it has synced, unless that
    /// one stopped too: its stop was not planned. Nor does it count with no new tip since the
    /// last stop that did: peers that withhold blocks would make every such stop planned, and a
    /// gap of over an hour without a block, which two such stops at one tip take, comes about
    /// once in 400 mainnet blocks. Returns whether and why not it counts.
    fn planned_stop(&mut self, generation: u64, at: Instant) -> StaleStop {
        let current = generation == self.generation;
        let restarted = generation.saturating_add(1) == self.generation && !self.current_stopped;
        let same_tip = self.planned_tip.is_some() && self.planned_tip == self.last_tip;
        if self.synced.is_some() {
            StaleStop::Synced
        } else if !(current || restarted) {
            StaleStop::Superseded
        } else if same_tip {
            StaleStop::SameTip
        } else {
            self.planned_stop = Some(at);
            self.planned_tip = self.last_tip;
            StaleStop::Planned
        }
    }

    /// Whether at `now` nothing is synced as the node starts again after a planned stop, within
    /// [`PLANNED_RESTART_GRACE`] of it.
    fn restarting(&self, now: Instant) -> bool {
        self.synced.is_none()
            && self
                .planned_stop
                .is_some_and(|at| now.saturating_duration_since(at) < PLANNED_RESTART_GRACE)
    }

    /// Blocks left the best chain: their filters go, and nothing is synced until the node has
    /// the filters of the new branch.
    fn on_reorg(&mut self, generation: u64, heights: impl IntoIterator<Item = u32>) {
        if generation != self.generation {
            return;
        }
        for height in heights {
            info!(height, "A reorg removed a block's filter.");
            self.filters.remove(&height);
        }
        self.synced = None;
    }

    /// Whether the filter of `block` matches any of `scripts`. An empty script is in no filter,
    /// so it matches every block rather than none. The filter stays kept until [`Self::read`].
    fn lookup(&mut self, block: BlockRef, scripts: &[ScriptBuf]) -> Result<Lookup, ChainApiError> {
        let Some((_, filter)) = self
            .filters
            .get(&block.height)
            .filter(|(hash, _)| *hash == block.hash)
        else {
            return Ok(Lookup::Missing(self.missing(block.height)));
        };
        let matches = scripts.iter().any(|s| s.is_empty())
            || filter
                .match_any(&block.hash, scripts.iter().map(|s| s.as_bytes()))
                .map_err(|e| backend_error(format!("bad filter of block {}: {e}", block.hash)))?;
        Ok(Lookup::Matches(matches))
    }

    /// A scan has read the block at `height`, a matched one only once it was fetched and checked:
    /// a scan waiting for older filters no longer needs this one kept. A failed fetch thus
    /// keeps the filter, and a retry needs no rescan of the node.
    fn read(&mut self, height: u32) {
        if let Some(wanted) = self.wanted_from
            && height >= wanted
        {
            let next = height + 1;
            let kept = self
                .synced
                .is_some_and(|tip| next >= tip.height.saturating_sub(self.keep));
            self.wanted_from = (!kept).then_some(next);
            self.evict();
        }
    }

    /// Records a scan waiting for the filter at `height`, and returns the height to rescan from
    /// if the node has to be asked: no rescan covers it yet, or the last one was dropped (the
    /// node ignores one while it syncs headers) or covered it before it was read.
    fn missing(&mut self, height: u32) -> Option<u32> {
        self.wanted_from = Some(self.wanted_from.map_or(height, |w| w.min(height)));
        let ask = match self.rescan {
            None => true,
            Some(rescan) => rescan.from > height || (rescan.synced_since && !rescan.arrived),
        };
        if !ask {
            return None;
        }
        self.rescan = Some(Rescan {
            from: height,
            arrived: false,
            synced_since: false,
        });
        // The node emits the filters strictly above the height it is given.
        Some(height.saturating_sub(1))
    }

    /// Keeps the filters from `keep` below the synced tip, or before the first sync the highest
    /// filter, and those a scan still waits for.
    fn evict(&mut self) {
        let top = self.synced.map(|tip| tip.height).or_else(|| {
            let (height, _) = self.filters.last_key_value()?;
            Some(*height)
        });
        let Some(top) = top else {
            return;
        };
        let mut floor = top.saturating_sub(self.keep);
        if let Some(wanted) = self.wanted_from {
            floor = floor.min(wanted);
        }
        self.filters = self.filters.split_off(&floor);
    }
}

/// A fetch of a block, which every read of the block shares while it lasts.
type BlockFetch = watch::Receiver<Option<Result<Arc<Block>, String>>>;

/// A tx announced to the peers.
enum Announcement {
    /// Waiting for a peer to fetch it; the sender tells whether one did.
    InFlight(watch::Sender<Option<bool>>),
    /// Whether a peer fetched it. It is announced again without a wait, as a peer that has it
    /// never fetches it again.
    Done(bool),
}

/// What came of an announcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Settled {
    Fetched,
    Unfetched,
    /// The node failed, or a later announcement of the tx took over the wait.
    Failed,
}

/// What a submission finds of an earlier announcement of its tx.
enum Earlier {
    /// None: this submission announces it, and waits on the receiver as any other.
    None(watch::Receiver<Option<bool>>),
    InFlight(watch::Receiver<Option<bool>>),
    Done(bool),
}

struct Inner {
    node: Box<dyn Node>,
    cache: Arc<Mutex<FilterCache>>,
    checkpoint_height: u32,
    relay_wait: Duration,
    read_wait: Duration,
    /// The txs announced in this run, by the wtxid of the single tx or of a package's parent.
    /// `bip157` keys its fetch callback by that wtxid, and calls it once the parent was
    /// fetched, so a second announcement with the same parent would replace the first one's
    /// callback.
    announced: Mutex<HashMap<Wtxid, Announcement>>,
    /// The blocks asked of the node and not received yet.
    fetching: Arc<Mutex<HashMap<BlockHash, BlockFetch>>>,
}

/// The chain as one long-running compact block filter node sees it, and its peers as the place
/// to send txs. Needs a Tokio runtime, in which the node starts at the first call.
#[derive(Clone)]
pub struct CbfChain(Arc<Inner>);

impl CbfChain {
    /// The node with `config`, which starts at the first call and again whenever it stopped (no
    /// peer left to connect to, say). A mainnet node needs [`MAINNET_QUORUM`] peers at least.
    pub fn new(config: CbfConfig) -> Result<Self, ChainApiError> {
        if config.network == Network::Bitcoin && config.required_peers < MAINNET_QUORUM {
            return Err(backend_error(format!(
                "a mainnet compact block filter node needs {MAINNET_QUORUM} peers at least, not {}",
                config.required_peers
            )));
        }
        let cache = Arc::new(Mutex::new(FilterCache::new(config.filter_keep)));
        let checkpoint_height = config.checkpoint.height;
        let waits = (config.relay_wait, config.read_wait);
        let node = Bip157Node {
            config,
            cache: Arc::clone(&cache),
            requester: Mutex::new(None),
            warnings: Arc::default(),
            new_runtime: NodeRuntime::new,
        };
        Ok(Self::with_node(
            Box::new(node),
            cache,
            checkpoint_height,
            waits,
        ))
    }

    /// With `(relay_wait, read_wait)`.
    fn with_node(
        node: Box<dyn Node>,
        cache: Arc<Mutex<FilterCache>>,
        checkpoint_height: u32,
        (relay_wait, read_wait): (Duration, Duration),
    ) -> Self {
        Self(Arc::new(Inner {
            node,
            cache,
            checkpoint_height,
            relay_wait,
            read_wait,
            announced: Mutex::new(HashMap::new()),
            fetching: Arc::new(Mutex::new(HashMap::new())),
        }))
    }

    /// The lowest height this source has a header for: the one above the checkpoint. A watcher
    /// on it scans from there.
    pub fn base_height(&self) -> u32 {
        self.0.checkpoint_height + 1
    }
}

impl Inner {
    fn synced(&self) -> Option<BlockRef> {
        lock(&self.cache).synced
    }

    /// `read`, or an error once the read wait ran out.
    async fn bounded<T>(
        &self,
        what: impl FnOnce() -> String,
        read: BoxFuture<'_, Result<T, ChainApiError>>,
    ) -> Result<T, ChainApiError> {
        time::timeout(self.read_wait, read).await.map_err(|_| {
            backend_error(format!(
                "the node gave no {} within {} s",
                what(),
                self.read_wait.as_secs()
            ))
        })?
    }

    async fn header_ref(&self, height: u32) -> Result<Option<HeaderRef>, ChainApiError> {
        if height <= self.checkpoint_height {
            return Err(backend_error(format!(
                "height {height} is not above the node's checkpoint at {}",
                self.checkpoint_height
            )));
        }
        let synced = self
            .synced()
            .ok_or_else(|| backend_error("the compact block filter node has not synced yet"))?;
        if height > synced.height {
            return Ok(None);
        }
        // At or below the synced tip the node has every header: a gap is an error, so that the
        // watcher never takes it for the end of the chain.
        let header = self
            .bounded(|| format!("header at {height}"), self.node.header(height))
            .await?
            .ok_or_else(|| backend_error(format!("the node has no header at {height}")))?;
        Ok(Some(HeaderRef {
            block: BlockRef {
                height,
                hash: header.block_hash(),
            },
            prev_hash: header.prev_blockhash,
        }))
    }

    /// The fetch of the block `hash`: the one in flight or fetched and not read yet, or a new
    /// one. `bip157` asks its peers for a block until one sends it, also after the read gave up,
    /// and downloads it once per request: a second request while one is pending would only
    /// download the block again. A block that came after its read gave up is kept for the next
    /// read, so that a peer slower than the read wait does not have it downloaded at every sync.
    fn fetch(&self, hash: BlockHash) -> BlockFetch {
        let mut fetching = lock(&self.fetching);
        if let Some(fetch) = fetching.get(&hash) {
            return fetch.clone();
        }
        let (sender, fetch) = watch::channel(None);
        fetching.insert(hash, fetch.clone());
        let (fetching, block) = (Arc::clone(&self.fetching), self.node.block(hash));
        tokio::spawn(async move {
            let block = block.await.map(Arc::new).map_err(|e| e.to_string());
            let mut fetching = lock(&fetching);
            if block.is_ok() {
                let unread = fetching.values().filter(|f| f.borrow().is_some()).count();
                if unread >= MAX_UNREAD_BLOCKS {
                    fetching.retain(|_, f| f.borrow().is_none());
                }
            } else {
                fetching.remove(&hash);
            }
            sender.send_replace(Some(block));
        });
        fetch
    }

    /// Forgets the fetched block `hash` once a read took it, but not a fetch in flight that a
    /// later read started.
    fn taken(&self, hash: BlockHash) {
        let mut fetching = lock(&self.fetching);
        if fetching.get(&hash).is_some_and(|f| f.borrow().is_some()) {
            fetching.remove(&hash);
        }
    }

    async fn block_txs(
        &self,
        block: BlockRef,
        scripts: &[ScriptBuf],
    ) -> Result<Vec<Transaction>, ChainApiError> {
        if scripts.is_empty() {
            return Ok(vec![]);
        }
        let lookup = lock(&self.cache).lookup(block, scripts)?;
        match lookup {
            Lookup::Matches(false) => {
                lock(&self.cache).read(block.height);
                Ok(vec![])
            }
            Lookup::Matches(true) => {
                let fetched = self
                    .bounded(
                        || format!("block {}", block.hash),
                        Box::pin(fetched_block(self.fetch(block.hash))),
                    )
                    .await?;
                // A block that fails its check is fetched again at the next read.
                self.taken(block.hash);
                check_block(&fetched, block)?;
                debug!(height = block.height, hash = %block.hash, "Matched block fetched.");
                lock(&self.cache).read(block.height);
                Ok(fetched.txdata.clone())
            }
            Lookup::Missing(rescan_from) => {
                if let Some(height) = rescan_from {
                    info!(
                        from = height + 1,
                        "Asking the node for older block filters again."
                    );
                    self.node.rescan_from(height);
                }
                Err(backend_error(format!(
                    "no filter of block {} at {} yet",
                    block.hash, block.height
                )))
            }
        }
    }
}

impl CbfChain {
    /// The earlier announcement of `wtxid`. With none, this call is to announce it, and it is
    /// recorded as in flight.
    fn announce(&self, wtxid: Wtxid) -> Earlier {
        let mut announced = lock(&self.0.announced);
        match announced.get(&wtxid) {
            Some(Announcement::InFlight(sender)) => return Earlier::InFlight(sender.subscribe()),
            Some(Announcement::Done(fetched)) => return Earlier::Done(*fetched),
            None => {}
        }
        if announced.len() >= MAX_ANNOUNCED {
            announced.retain(|_, a| matches!(a, Announcement::InFlight(_)));
        }
        let sender = watch::Sender::new(None);
        let receiver = sender.subscribe();
        announced.insert(wtxid, Announcement::InFlight(sender));
        Earlier::None(receiver)
    }

    /// Records what came of an announcement of `wtxid`. A fetch always counts, also one after
    /// the wait; a wait that ran out or a node that failed only ends an announcement in flight,
    /// and a failed one is forgotten, so that the next submission waits again.
    fn settle(&self, wtxid: Wtxid, settled: Settled) {
        let mut announced = lock(&self.0.announced);
        let in_flight = matches!(announced.get(&wtxid), Some(Announcement::InFlight(_)));
        let earlier = match settled {
            Settled::Fetched => announced.insert(wtxid, Announcement::Done(true)),
            Settled::Unfetched if in_flight => announced.insert(wtxid, Announcement::Done(false)),
            Settled::Failed if in_flight => announced.remove(&wtxid),
            Settled::Unfetched | Settled::Failed => None,
        };
        if let Some(Announcement::InFlight(sender)) = earlier {
            sender.send_replace(Some(settled == Settled::Fetched));
        }
    }

    /// Hands the tx to the node and records a fetch whenever it comes, within
    /// [`LATE_FETCH_WAIT`].
    fn relay(&self, wtxid: Wtxid, parent: Transaction, child: Option<Transaction>) {
        let (chain, relay) = (self.clone(), self.0.node.submit(parent, child));
        tokio::spawn(async move {
            let settled = match time::timeout(LATE_FETCH_WAIT, relay).await {
                Ok(Ok(())) => Settled::Fetched,
                Ok(Err(e)) => {
                    debug!(%wtxid, "No fetch of an announced tx: {e}");
                    Settled::Failed
                }
                Err(_) => Settled::Unfetched,
            };
            chain.settle(wtxid, settled);
        });
    }

    async fn submit_tx(&self, submission: &Submission) -> BroadcastOutcome {
        let (parent, child) = match submission {
            Submission::Single(tx) => (tx.clone(), None),
            Submission::Package { parent, child } => {
                let txid = parent.compute_txid();
                if !child.input.iter().any(|i| i.previous_output.txid == txid) {
                    // The engine's own mistake, not the network's: nothing is sent.
                    return BroadcastOutcome::Unknown(
                        "the child does not spend the parent".to_owned(),
                    );
                }
                (parent.clone(), Some(child.clone()))
            }
        };
        // As `bip157` keys the fetch: a package shares the record of its parent, also with
        // another child, and its fetch is the parent's.
        let wtxid = parent.compute_wtxid();
        let wait = self.0.relay_wait;
        let mut receiver = match self.announce(wtxid) {
            Earlier::Done(fetched) => {
                // A peer that has the tx never fetches it again, so this only announces it once
                // more, and does not hold up the caller.
                self.relay(wtxid, parent, child);
                return relayed(fetched, wait);
            }
            // Announced by another call, whose fetch this one waits for: a second announcement
            // would end the first one's wait for the fetch. A package with another child than
            // the one in flight goes out at the next submission.
            Earlier::InFlight(receiver) => receiver,
            Earlier::None(receiver) => {
                self.relay(wtxid, parent, child);
                receiver
            }
        };
        let fetched = time::timeout(wait, receiver.wait_for(Option::is_some))
            .await
            .is_ok_and(|fetched| fetched.is_ok_and(|fetched| *fetched == Some(true)));
        if !fetched {
            // The relay goes on in the background, and a late fetch still counts.
            self.settle(wtxid, Settled::Unfetched);
        }
        relayed(fetched, wait)
    }
}

/// The block of `fetch`, once it is in.
async fn fetched_block(mut fetch: BlockFetch) -> Result<Arc<Block>, ChainApiError> {
    let fetched = fetch
        .wait_for(Option::is_some)
        .await
        .map_err(|_| backend_error("the block fetch ended without an answer"))?;
    match &*fetched {
        Some(Ok(block)) => Ok(Arc::clone(block)),
        Some(Err(e)) => Err(backend_error(e.clone())),
        None => Err(backend_error("the block fetch ended without an answer")),
    }
}

fn relayed(fetched: bool, wait: Duration) -> BroadcastOutcome {
    if fetched {
        BroadcastOutcome::Relayed
    } else {
        BroadcastOutcome::Unknown(format!(
            "no peer fetched the tx within {} s; one may have it already",
            wait.as_secs()
        ))
    }
}

/// Checks a block a peer sent against the header the node agreed on: its hash, its txids and its
/// witnesses, which a peer could otherwise strip or swap (the Swap Tx's signature is in one).
fn check_block(block: &Block, expected: BlockRef) -> Result<(), ChainApiError> {
    if block.block_hash() != expected.hash {
        return Err(backend_error(format!(
            "a peer sent block {} for {}",
            block.block_hash(),
            expected.hash
        )));
    }
    if !block.check_merkle_root()
        || !has_witness_reserved_value_if_committed(block)
        || !block.check_witness_commitment()
    {
        return Err(backend_error(format!(
            "block {} does not match its commitments",
            expected.hash
        )));
    }
    Ok(())
}

/// Whether a coinbase that commits to witnesses (BIP141) also carries the reserved value, one
/// 32-byte witness item, as consensus requires. `Block::check_witness_commitment` accepts any
/// block without a single witness, so a peer that strips them all, the reserved value included,
/// would pass it; the commitment output stays, as it is part of the coinbase's txid. A block
/// that commits to nothing has no witness at all, which that check enforces. Every block a trade
/// can be in is past segwit's activation.
fn has_witness_reserved_value_if_committed(block: &Block) -> bool {
    const COMMITMENT_MAGIC: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    let Some(coinbase) = block.txdata.first() else {
        return true;
    };
    let commits = coinbase.output.iter().any(|output| {
        let script = output.script_pubkey.as_bytes();
        script.len() >= 38 && script.starts_with(&COMMITMENT_MAGIC)
    });
    let reserved = coinbase.input.first().is_some_and(|input| {
        input.witness.len() == 1 && input.witness.nth(0).is_some_and(|item| item.len() == 32)
    });
    !commits || reserved
}

impl ChainSource for CbfChain {
    fn tip(&self) -> BoxFuture<'_, Result<BlockRef, ChainApiError>> {
        Box::pin(async move {
            self.0.node.ensure_running();
            let cache = lock(&self.0.cache);
            cache.synced.ok_or_else(|| {
                if cache.restarting(Instant::now()) {
                    ChainApiError::backend(PlannedRestart)
                } else {
                    backend_error("the compact block filter node has not synced yet")
                }
            })
        })
    }

    fn header(&self, height: u32) -> BoxFuture<'_, Result<Option<HeaderRef>, ChainApiError>> {
        Box::pin(self.0.header_ref(height))
    }

    fn block_txs<'a>(
        &'a self,
        block: BlockRef,
        scripts: &'a [ScriptBuf],
    ) -> BoxFuture<'a, Result<Vec<Transaction>, ChainApiError>> {
        Box::pin(self.0.block_txs(block, scripts))
    }
}

impl Broadcaster for CbfChain {
    fn submit<'a>(&'a self, submission: &'a Submission) -> BoxFuture<'a, BroadcastOutcome> {
        Box::pin(self.submit_tx(submission))
    }

    /// A package goes out as one, through the peers' orphan handling (ADR-0005 D6 path (2)).
    fn supports_packages(&self) -> bool {
        true
    }

    fn relay_floor(&self) -> BoxFuture<'_, Option<FeeRate>> {
        Box::pin(async move {
            self.0
                .bounded(|| "relay floor".to_owned(), self.0.node.relay_floor())
                .await
                .ok()
        })
    }
}

impl ChainApi for CbfChain {
    /// Sends `tx` to the peers and waits, blocking, until one fetched it: at most the relay wait
    /// and a margin, 20 s by default, which a caller holding a lock holds it for. Needs a
    /// multi-thread Tokio runtime and, on one of its workers, `block_in_place`, as every blocking
    /// broadcast of the wallet does. On a current-thread runtime the submission could not run
    /// while this thread waits, so that is an error at once.
    fn transaction_broadcast(&self, tx: &Transaction) -> Result<Txid, ChainApiError> {
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|e| backend_error(format!("no runtime to broadcast in: {e}")))?;
        if runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread {
            return Err(backend_error(
                "a blocking broadcast needs a multi-thread runtime",
            ));
        }
        let (sender, receiver) = mpsc::channel();
        let (chain, submission) = (self.clone(), Submission::Single(tx.clone()));
        runtime.spawn(async move {
            let _gone = sender.send(chain.submit_tx(&submission).await);
        });
        // The submission ends within the relay wait; the margin is for the task to be scheduled.
        let outcome = receiver
            .recv_timeout(self.0.relay_wait + Duration::from_secs(5))
            .map_err(|e| backend_error(format!("the broadcast did not end: {e}")))?;
        match outcome {
            BroadcastOutcome::Relayed => Ok(tx.compute_txid()),
            other => Err(backend_error(format!("not relayed: {other:?}"))),
        }
    }
}

/// The `bip157` node, started at the first call and again once it stopped.
struct Bip157Node {
    config: CbfConfig,
    cache: Arc<Mutex<FilterCache>>,
    requester: Mutex<Option<(Requester, Instant)>>,
    /// Shared by the node and the ones started after it stopped.
    warnings: Arc<Mutex<WarningThrottles>>,
    /// [`NodeRuntime::new`], or one that fails in a test.
    new_runtime: fn(&str) -> std::io::Result<NodeRuntime>,
}

impl Bip157Node {
    /// The running node's requester; a stopped node is started again, at most once per
    /// [`RESTART_PAUSE`], and until then its calls fail.
    fn requester(&self) -> Requester {
        let mut current = lock(&self.requester);
        if let Some((requester, started)) = current.as_ref()
            && !is_start_due(requester.is_running(), started.elapsed())
        {
            return requester.clone();
        }
        let requester = self.start();
        *current = Some((requester.clone(), Instant::now()));
        requester
    }

    fn start(&self) -> Requester {
        let generation = lock(&self.cache).restart();
        let config = &self.config;
        info!(
            peer_count = config.peers.len(),
            required_peers = config.required_peers,
            checkpoint = config.checkpoint.height,
            "Starting the compact block filter node of the chain engine."
        );
        // Only the peers the user named: no DNS seeds, no peers they gossip. So the node stops
        // once it has used them all, also when `bip157` drops every peer after 30 minutes
        // without a new header (`MAX_PEER_CONNECTION_TIME`); the next start, after
        // `RESTART_PAUSE`, syncs the headers and filters from the checkpoint again.
        let (node, client) = Builder::new(config.network)
            .add_peers(config.peers.iter().cloned())
            .whitelist_only()
            .response_timeout(PEER_RESPONSE_TIMEOUT)
            .maximum_connection_time(MAX_PEER_CONNECTION_TIME)
            .required_peers(config.required_peers)
            .chain_state(ChainState::Checkpoint(config.checkpoint))
            .fetch_witness_data()
            .build();
        let bip157::Client {
            requester,
            info_rx,
            warn_rx,
            event_rx,
        } = client;
        // A node that stops for want of peers leaves its other peers' tasks connected and
        // spinning, one more set at each restart, unless their runtime goes with it (H2). So
        // without a runtime of its own the node does not run: its requester is returned
        // stopped, its calls fail, and the next start is due after `RESTART_PAUSE`.
        let runtime = match (self.new_runtime)("cbf-engine") {
            Ok(runtime) => runtime,
            Err(e) => {
                warn!("The compact block filter node did not start, for want of a runtime: {e}");
                return requester;
            }
        };
        let signs = Arc::new(NodeSigns::default());
        let forwarder = tokio::spawn(CBFScanner::traces(
            info_rx,
            warn_rx,
            None,
            Arc::clone(&self.warnings),
            Arc::clone(&signs),
        ));
        let cache = Arc::clone(&self.cache);
        tokio::spawn(async move {
            let stopped = match runtime.spawn(node.run()).await {
                Ok(stopped) => stopped.map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            drop(runtime);
            let stopped_at = Instant::now();
            lock(&cache).stopped(generation);
            // The node's channels are closed, so the forwarder ends once it has seen its last
            // warnings.
            let stale = is_planned_stop(&stopped, forwarder, &signs, NODE_SHUTDOWN_WAIT).await;
            let stale_stop = note_stop(&cache, generation, stopped_at, stale);
            match (stopped, stale_stop) {
                (Ok(()), _) => info!("The compact block filter node stopped."),
                (Err(e), Some(StaleStop::Planned)) => info!(
                    "The compact block filter node stopped, as its peers announced no new block \
                     for 30 minutes ({e}); it starts again at the next read."
                ),
                (Err(e), Some(StaleStop::Synced)) => info!(
                    "The compact block filter node stopped, as its peers announced no new block \
                     for 30 minutes ({e}); a node started again since has synced."
                ),
                (Err(e), Some(StaleStop::Superseded)) => warn!(
                    "The compact block filter node stopped, as its peers announced no new block \
                     for 30 minutes ({e}), after a newer node stopped: its reads fail as for any \
                     stop."
                ),
                (Err(e), Some(StaleStop::SameTip)) => warn!(
                    "The compact block filter node stopped, as its peers announced no new block \
                     for 30 minutes ({e}), with no new block since the last such stop: its reads \
                     fail as for any stop, as its peers may withhold blocks."
                ),
                (Err(e), None) => warn!("The compact block filter node stopped: {e}"),
            }
        });
        tokio::spawn(follow(event_rx, Arc::clone(&self.cache), generation));
        requester
    }
}

/// What [`FilterCache::planned_stop`] made of a stop after a stale-tip warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaleStop {
    /// It counts: within the grace, reads are no failed syncs.
    Planned,
    /// A newer node has synced since, so its reads succeed.
    Synced,
    /// A newer node stopped since, or the note is from two or more starts back.
    Superseded,
    /// No new tip since the last stop that counted.
    SameTip,
}

/// How the cache takes the stop of the node of `generation` at `at`: as a stale-tip stop only
/// if `stale` ([`is_planned_stop`]), and then as [`FilterCache::planned_stop`] decides.
fn note_stop(
    cache: &Mutex<FilterCache>,
    generation: u64,
    at: Instant,
    stale: bool,
) -> Option<StaleStop> {
    stale.then(|| lock(cache).planned_stop(generation, at))
}

/// Whether the stop of a node that ended with `stopped` was planned: it failed after the node
/// warned that its peers announced no new block for 30 minutes, as `signs` tell once
/// `forwarder` has seen the node's last warnings within `wait`. A clean stop waits for nothing.
async fn is_planned_stop<T, E>(
    stopped: &Result<T, E>,
    forwarder: JoinHandle<()>,
    signs: &NodeSigns,
    wait: Duration,
) -> bool {
    stopped.is_err() && time::timeout(wait, forwarder).await.is_ok() && signs.stale_tip()
}

/// Whether a node that was started `since_start` ago is to be started again: it stopped, and
/// not within [`RESTART_PAUSE`] of its start, so that a peer that refuses every connection does
/// not have a node started on every call.
fn is_start_due(running: bool, since_start: Duration) -> bool {
    !running && since_start >= RESTART_PAUSE
}

/// Feeds the cache from the node's events until the node stops.
async fn follow(mut events: EventReceiver, cache: Arc<Mutex<FilterCache>>, generation: u64) {
    while let Some(event) = events.recv().await {
        let mut cache = lock(&cache);
        match event {
            Event::IndexedFilter(filter) => {
                let (height, hash) = (filter.height(), filter.block_hash());
                cache.on_filter(generation, height, hash, filter.block_filter());
            }
            Event::FiltersSynced(update) => {
                let tip = update.tip();
                cache.on_synced(
                    generation,
                    BlockRef {
                        height: tip.height,
                        hash: tip.hash,
                    },
                );
            }
            Event::ChainUpdate(BlockHeaderChanges::Reorganized { reorganized, .. }) => {
                cache.on_reorg(generation, reorganized.iter().map(|header| header.height));
            }
            Event::ChainUpdate(
                BlockHeaderChanges::Connected(_) | BlockHeaderChanges::ForkAdded(_),
            ) => {}
        }
    }
}

fn client_error(error: impl std::error::Error + Send + Sync + 'static) -> ChainApiError {
    ChainApiError::backend(error)
}

impl Node for Bip157Node {
    fn ensure_running(&self) {
        self.requester();
    }

    fn header(&self, height: u32) -> BoxFuture<'_, Result<Option<Header>, ChainApiError>> {
        let requester = self.requester();
        Box::pin(async move {
            let header = requester.get_header(height).await.map_err(client_error)?;
            Ok(header.map(|h| h.header))
        })
    }

    fn block(&self, hash: BlockHash) -> BoxFuture<'static, Result<Block, ChainApiError>> {
        let requester = self.requester();
        Box::pin(async move {
            let block = requester.get_block(hash).await.map_err(client_error)?;
            Ok(block.block)
        })
    }

    fn submit(
        &self,
        parent: Transaction,
        child: Option<Transaction>,
    ) -> BoxFuture<'static, Result<(), ChainApiError>> {
        let requester = self.requester();
        Box::pin(async move {
            let package = match child {
                Some(child) => Package::new_one_parent_one_child(parent, child)
                    .map_err(|e| backend_error(e.to_string()))?,
                None => Package::new_single(parent),
            };
            requester
                .submit_package(package)
                .await
                .map_err(client_error)?;
            Ok(())
        })
    }

    fn relay_floor(&self) -> BoxFuture<'_, Result<FeeRate, ChainApiError>> {
        let requester = self.requester();
        Box::pin(async move {
            requester
                .broadcast_min_feerate()
                .await
                .map_err(client_error)
        })
    }

    fn rescan_from(&self, height: u32) {
        if let Err(e) = self.requester().rescan_from(height) {
            warn!("The compact block filter node took no rescan: {e}");
        }
    }
}

#[cfg(test)]
mod tests;
