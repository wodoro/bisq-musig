//! The daemon's chain engine (ADR-0005 D2, D4, D6, D8): one watcher over every tracked trade,
//! the per-trade chain status, and a write-ahead outbox of the txs the daemon broadcasts.
//!
//! The engine owns no trade state. It reports spends as [`TradeEvent`]s, and its caller acts on
//! them through the trade model; every action it asks for is idempotent, so a repeated or
//! re-derived event (after a reorg) is harmless.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bdk_wallet::bitcoin::{Amount, FeeRate, OutPoint, ScriptBuf, Transaction, Txid};
use chain::ChainApiError;
use chain::observe::{
    BlockRef, BoxFuture, BroadcastOutcome, Broadcaster, ChainSource, ChainWatcher, HeaderRef,
    Submission, SyncReport, Watch, WatchFact, WatchKey,
};
use futures_util::future;
use protocol::chain_watch::{
    FINAL_DEPTH, Party, SpendClass, SpendContext, TradeTxids, WatchedOutput, classify_spend,
    confirmations,
};
use tokio::sync::watch;
use tokio::time;
use tracing::{info, warn};

/// What the engine watches for one trade.
#[derive(Clone, Debug)]
pub struct TrackedTrade {
    pub me: Party,
    pub txids: TradeTxids,
    /// The outpoints the Deposit Tx spends: a spend of one by another tx conflicts the deposit.
    pub deposit_inputs: Vec<OutPoint>,
    pub buyer_payout: OutPoint,
    pub seller_payout: OutPoint,
    /// The height from which spends belong to the trade, [`ChainEngine::watch_start`] of the tip
    /// when the trade was tracked.
    pub start_height: u32,
    /// The script of every watched outpoint, which a filter-based backend matches blocks on.
    /// The deposit's own watch uses the script of BP.
    pub scripts: BTreeMap<OutPoint, ScriptBuf>,
}

impl TrackedTrade {
    fn watched_outputs(&self) -> Vec<(WatchedOutput, OutPoint)> {
        let mut outputs: Vec<_> = self
            .deposit_inputs
            .iter()
            .map(|&o| (WatchedOutput::DepositInput, o))
            .collect();
        outputs.extend([
            (WatchedOutput::BuyerPayout, self.buyer_payout),
            (WatchedOutput::SellerPayout, self.seller_payout),
            (
                WatchedOutput::Escrow(Party::Buyer),
                self.txids.escrow_of(Party::Buyer),
            ),
            (
                WatchedOutput::Escrow(Party::Seller),
                self.txids.escrow_of(Party::Seller),
            ),
        ]);
        outputs
    }

    fn watch_of(&self, outpoint: OutPoint) -> Watch {
        Watch {
            script_pubkey: self.scripts.get(&outpoint).cloned().unwrap_or_default(),
            start_height: self.start_height,
        }
    }
}

/// What the engine needs to know of a trade's keys when it classifies a spend.
pub trait TradeOracle: Send + Sync {
    fn holds_seller_payout_key(&self, trade_id: &str) -> bool;
    /// Whether `tx` reveals the seller's key share for the buyer's output: it is the Swap Tx.
    fn reveals_sellers_share(&self, trade_id: &str, tx: &Transaction) -> bool;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxChainStatus {
    pub txid: Txid,
    /// 0 while unconfirmed on the scanned chain, whatever any mempool holds.
    pub confirmations: u32,
    pub block_height: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendStatus {
    pub watched: WatchedOutput,
    pub class: SpendClass,
    pub tx: Arc<Transaction>,
    pub txid: Txid,
    pub confirmations: u32,
    /// The block of the best chain that holds the spend: the evidence of an error state.
    pub block: BlockRef,
}

/// The chain view of one trade at one tip: a snapshot, re-derived from the chain at every sync
/// (ADR-0005 D5), so a reorg shows as lower confirmations or a spend gone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TradeChainStatus {
    /// Goes up by one with every changed snapshot of the trade, within a daemon run.
    pub revision: u64,
    pub tip_height: u32,
    pub deposit: TxChainStatus,
    pub spends: Vec<SpendStatus>,
    pub alerts: Vec<String>,
}

impl TradeChainStatus {
    pub fn spend(&self, class: SpendClass) -> Option<&SpendStatus> {
        self.spends.iter().find(|s| s.class == class)
    }

    /// Whether no Warning Tx of the trade can confirm any more: a spend of BP or SP that ends
    /// every Warning obligation is final (ADR-0005 D2, retirement; ADR-0001 D4, terminal spends),
    /// and nothing puts that in doubt, as any alert does. It is the payout arm of the chain
    /// driver's `reserve_release_due` without the own Warning Tx, whose escrow still needs an
    /// answer. A conflicted deposit spends a deposit input, never BP or SP, so it does not count.
    /// Only a reorg deeper than [`FINAL_DEPTH`] undoes the spend, with an alert. The outbox and
    /// reorg alerts live in memory only, so a restart can turn it from false to true, and a sync
    /// publishes the status before its resubmission adds an outbox alert.
    pub fn warning_obligations_ended(&self) -> bool {
        self.alerts.is_empty()
            && self.spends.iter().any(|s| {
                matches!(
                    s.watched,
                    WatchedOutput::BuyerPayout | WatchedOutput::SellerPayout
                ) && s.confirmations >= FINAL_DEPTH
                    && s.class != SpendClass::DepositConflicted
                    && s.class.ends_warning_obligations()
            })
    }
}

/// A spend of a trade's output, reported once per spending tx and block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TradeEvent {
    pub trade_id: String,
    pub spend: SpendStatus,
}

/// A tx the daemon has to get mined, kept until it is final (ADR-0005 D8).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboxEntry {
    pub trade_id: String,
    pub submission: Submission,
    /// The parent's own fee rate, for the parent-then-child fallback of a package.
    pub parent_fee_rate: Option<FeeRate>,
    /// What the parent and child of a package pay in fees together, which a tx that replaces
    /// the package has to outbid (BIP 125 rule 3). `None` for a single tx, and for a package
    /// queued before this was kept.
    pub package_fee: Option<Amount>,
}

impl OutboxEntry {
    pub fn txid(&self) -> Txid {
        self.submission.main_tx().compute_txid()
    }
}

/// The write-ahead store of [`OutboxEntry`]s. Keyed by txid: putting an entry again replaces
/// it, as a package with a new child replaces the old one. In a durable store, `put` is durable
/// before it returns, so that a tx is never on the network unless a restart would find it here;
/// [`MemoryOutbox`] is not durable, which is one reason trades stay off mainnet (WP-03). The
/// engine calls it from async code, so an implementation must not block for long.
pub trait Outbox: Send + Sync {
    fn put(&self, entry: OutboxEntry) -> Result<(), ChainApiError>;
    fn entries(&self) -> Vec<OutboxEntry>;
    fn remove(&self, txid: Txid);
}

/// An [`Outbox`] that does not survive a restart, so it keeps the write-ahead order only within
/// one run; the durable one is WP-03's trade store.
#[derive(Default)]
pub struct MemoryOutbox(Mutex<BTreeMap<Txid, OutboxEntry>>);

impl Outbox for MemoryOutbox {
    fn put(&self, entry: OutboxEntry) -> Result<(), ChainApiError> {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        entries.insert(entry.txid(), entry);
        Ok(())
    }

    fn entries(&self) -> Vec<OutboxEntry> {
        let entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        entries.values().cloned().collect()
    }

    fn remove(&self, txid: Txid) {
        let mut entries = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        entries.remove(&txid);
    }
}

/// Submits along the ADR-0005 D6 fallback chain: a package as a package; where the backend has
/// no package relay, the parent alone if it pays the relay floor, then the child. A parent below
/// the floor is answered [`BroadcastOutcome::FeeTooLow`]: only a rebuilt tx can help (D6 (4)).
/// A package refused for an input or as invalid may fail by its child alone (a coin of the child
/// spent elsewhere or reorged out), so a parent that pays the floor is then tried alone, and the
/// package's outcome stands only if that fails too. Any other answer short of
/// [`BroadcastOutcome::PackagesUnsupported`] stands for the package: a P2P backend only says
/// `Relayed` or `Unknown`, and the refusal count of the resubmissions tells whether the package
/// got into a block.
pub async fn submit_with_fallback(
    broadcaster: &dyn Broadcaster,
    submission: &Submission,
    parent_fee_rate: Option<FeeRate>,
) -> BroadcastOutcome {
    submit_detailed(broadcaster, submission, parent_fee_rate)
        .await
        .outcome
}

/// What a submission along the fallback chain got.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Submitted {
    /// The outcome that stands for the submission, as [`submit_with_fallback`] answers it.
    pub outcome: BroadcastOutcome,
    /// The refusal of a package's child while its parent went out: the package refused and the
    /// parent then sent alone, or, on a backend without package relay, the child refused after
    /// its parent. Its child is not in, which matters to a fee bump, whose node may hold the
    /// parent with an earlier child.
    pub child_refused: Option<BroadcastOutcome>,
}

impl Submitted {
    const fn of(outcome: BroadcastOutcome) -> Self {
        Self {
            outcome,
            child_refused: None,
        }
    }
}

/// [`submit_with_fallback`], telling also when a package's child was refused.
pub async fn submit_detailed(
    broadcaster: &dyn Broadcaster,
    submission: &Submission,
    parent_fee_rate: Option<FeeRate>,
) -> Submitted {
    let Submission::Package { parent, child } = submission else {
        return Submitted::of(broadcaster.submit(submission).await);
    };
    if broadcaster.supports_packages() {
        let outcome = broadcaster.submit(submission).await;
        match outcome {
            BroadcastOutcome::PackagesUnsupported => {}
            BroadcastOutcome::MissingInputs
            | BroadcastOutcome::Conflict
            | BroadcastOutcome::Invalid(_) => {
                if below_floor(broadcaster, parent_fee_rate).await {
                    return Submitted::of(outcome);
                }
                let alone = broadcaster
                    .submit(&Submission::Single(parent.clone()))
                    .await;
                return if alone.reached_network() {
                    Submitted {
                        outcome: alone,
                        child_refused: Some(outcome),
                    }
                } else {
                    Submitted::of(outcome)
                };
            }
            _ => return Submitted::of(outcome),
        }
    }
    if below_floor(broadcaster, parent_fee_rate).await {
        return Submitted::of(BroadcastOutcome::FeeTooLow);
    }
    let parent_outcome = broadcaster
        .submit(&Submission::Single(parent.clone()))
        .await;
    if !parent_outcome.reached_network() {
        return Submitted::of(parent_outcome);
    }
    let child_outcome = broadcaster.submit(&Submission::Single(child.clone())).await;
    if child_outcome.reached_network() {
        Submitted::of(parent_outcome)
    } else {
        Submitted {
            outcome: child_outcome.clone(),
            child_refused: Some(child_outcome),
        }
    }
}

/// Whether a parent at `parent_fee_rate` is known to pay less than the backend's relay floor.
async fn below_floor(broadcaster: &dyn Broadcaster, parent_fee_rate: Option<FeeRate>) -> bool {
    match (parent_fee_rate, broadcaster.relay_floor().await) {
        (Some(rate), Some(floor)) => rate < floor,
        _ => false,
    }
}

/// How long the engine waits for one call to its chain source or broadcaster (ADR-0005 D6).
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// How many resubmissions run together. A P2P broadcaster waits for a peer's fetch, which never
/// comes for a tx the peers have already, so resubmitting one by one after a restart would take
/// that wait once per queued tx.
const RESUBMIT_CONCURRENCY: usize = 8;

/// The alert of a status that syncs failed to bring up to date.
pub const STALE_ALERT: &str = "the chain source is not answering: this status may be out of date";

/// A [`ChainSource`] whose every call gives up after a timeout, as an error.
struct TimedSource<'a> {
    source: &'a dyn ChainSource,
    timeout: Duration,
}

impl TimedSource<'_> {
    async fn call<T>(
        &self,
        what: &str,
        call: impl Future<Output = Result<T, ChainApiError>>,
    ) -> Result<T, ChainApiError> {
        time::timeout(self.timeout, call).await.unwrap_or_else(|_| {
            Err(ChainApiError::backend(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("the chain source did not answer {what} in time"),
            )))
        })
    }
}

impl ChainSource for TimedSource<'_> {
    fn tip(&self) -> BoxFuture<'_, Result<BlockRef, ChainApiError>> {
        Box::pin(self.call("tip", self.source.tip()))
    }

    fn header(&self, height: u32) -> BoxFuture<'_, Result<Option<HeaderRef>, ChainApiError>> {
        Box::pin(self.call("header", self.source.header(height)))
    }

    fn block_txs<'a>(
        &'a self,
        block: BlockRef,
        scripts: &'a [ScriptBuf],
    ) -> BoxFuture<'a, Result<Vec<Transaction>, ChainApiError>> {
        Box::pin(self.call("block_txs", self.source.block_txs(block, scripts)))
    }
}

/// A [`Broadcaster`] whose submissions end as [`BroadcastOutcome::Unknown`] after a timeout:
/// the tx may have reached the network, so it stays queued.
struct TimedBroadcaster<'a> {
    broadcaster: &'a dyn Broadcaster,
    timeout: Duration,
}

impl Broadcaster for TimedBroadcaster<'_> {
    fn submit<'a>(&'a self, submission: &'a Submission) -> BoxFuture<'a, BroadcastOutcome> {
        Box::pin(async move {
            time::timeout(self.timeout, self.broadcaster.submit(submission))
                .await
                .unwrap_or_else(|_| BroadcastOutcome::Unknown("timeout".to_owned()))
        })
    }

    fn supports_packages(&self) -> bool {
        self.broadcaster.supports_packages()
    }

    fn relay_floor(&self) -> BoxFuture<'_, Option<FeeRate>> {
        Box::pin(async move {
            time::timeout(self.timeout, self.broadcaster.relay_floor())
                .await
                .ok()
                .flatten()
        })
    }
}

/// What the handlers read and register, under a short lock that no network call is made under.
#[derive(Default)]
struct Registry {
    trades: BTreeMap<String, TrackedTrade>,
    /// Watches registered since the last sync, which arms them first. The flag arms one only if
    /// nothing watches its key yet.
    pending: Vec<(WatchKey, Watch, bool)>,
    /// The scanned tip of the last sync: a tx queued now is not in a block below it.
    scanned_height: Option<u32>,
    /// Per trade, one alert per tx the outbox dropped as never to be mined: the network called it
    /// invalid, or a competing spend of an input is final. Each stays in every snapshot until a
    /// block holds the tx after all (another version of it, say).
    dropped_txs: BTreeMap<String, BTreeMap<Txid, String>>,
    /// The queued txs that no node took at their resubmissions, block after block.
    refusals: BTreeMap<Txid, Refusal>,
    /// Restored entries to submit at the next sync, without waiting for a new block.
    resubmit_due: bool,
    /// The outcome of each tx's last submission in this run, until its spend is final, the tx
    /// is forgotten, or it has been out of the outbox at two resubmissions in a row (dropped as
    /// invalid or beaten), which leaves the chain driver a sync to store a custom payout's.
    last_sends: BTreeMap<Txid, SendOutcome>,
    /// The txs of `last_sends` that the outbox did not hold at the last resubmission.
    unqueued_sends: BTreeSet<Txid>,
}

/// What the last submission of a tx tells of it, for a status (RD-20).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SendOutcome {
    /// A node took it, knew it already, or a peer was handed it.
    Sent,
    /// A node refused it: a conflict, spent or unknown inputs, a fee too low, or invalid.
    Refused,
    /// Not known: a lock not met yet, a transport error or a timeout.
    Unknown,
}

#[expect(
    clippy::match_same_arms,
    reason = "every variant is named, so that only one added later reaches the wildcard"
)]
impl SendOutcome {
    pub(crate) const fn of(outcome: &BroadcastOutcome) -> Self {
        match outcome {
            BroadcastOutcome::Accepted
            | BroadcastOutcome::AlreadyInMempool
            | BroadcastOutcome::AlreadyConfirmed
            | BroadcastOutcome::Relayed => Self::Sent,
            BroadcastOutcome::FeeTooLow
            | BroadcastOutcome::Conflict
            | BroadcastOutcome::MissingInputs
            | BroadcastOutcome::PackagesUnsupported
            | BroadcastOutcome::Invalid(_) => Self::Refused,
            BroadcastOutcome::NotYetValid { .. } | BroadcastOutcome::Unknown(_) => Self::Unknown,
            // `BroadcastOutcome` is `#[non_exhaustive]`: a later variant claims nothing.
            _ => Self::Unknown,
        }
    }
}

/// A queued tx that no node took at the last `blocks` resubmissions in a row: it was refused, or
/// only handed to peers ([`BroadcastOutcome::Relayed`]), and it is still in no block.
struct Refusal {
    trade_id: String,
    blocks: u32,
    last: BroadcastOutcome,
}

impl Refusal {
    /// After [`FINAL_DEPTH`] blocks of this the tx is unlikely to be waiting for a block only,
    /// and the client should know (ADR-0005 D5, at-risk flag).
    fn alert(&self, txid: Txid) -> Option<String> {
        (self.blocks >= FINAL_DEPTH).then(|| {
            if self.last == BroadcastOutcome::Relayed {
                format!(
                    "tx {txid} was handed to peers at the last {} blocks and is still in no \
                     block: a peer may have refused it",
                    self.blocks
                )
            } else {
                format!(
                    "tx {txid} was refused at the last {} blocks, last as {:?}",
                    self.blocks, self.last
                )
            }
        })
    }
}

/// The scan state, which only [`ChainEngine::sync`] takes, across its calls to the chain.
struct Scan {
    watcher: ChainWatcher,
    /// The spends already reported, by trade, spent outpoint, spending tx and block.
    reported: HashSet<(String, OutPoint, Txid, u32)>,
    /// Per trade, the outpoints whose final spend a reorg undid, alerted on until their spend is
    /// final again.
    reorged_final: BTreeMap<String, BTreeSet<OutPoint>>,
    /// The scanned tip at the last resubmission: entries are submitted once per block.
    resubmitted_at: Option<BlockRef>,
}

pub struct ChainEngine {
    source: Arc<dyn ChainSource>,
    broadcaster: Arc<dyn Broadcaster>,
    outbox: Arc<dyn Outbox>,
    base_height: u32,
    call_timeout: Duration,
    registry: Mutex<Registry>,
    scan: tokio::sync::Mutex<Scan>,
    statuses: Mutex<HashMap<String, watch::Sender<Option<TradeChainStatus>>>>,
}

impl ChainEngine {
    /// An engine that scans from `base_height` up. Entries left in `outbox` by an earlier run
    /// are submitted again at the first sync.
    pub fn new(
        source: Arc<dyn ChainSource>,
        broadcaster: Arc<dyn Broadcaster>,
        outbox: Arc<dyn Outbox>,
        base_height: u32,
    ) -> Self {
        Self {
            source,
            broadcaster,
            outbox,
            base_height,
            call_timeout: CALL_TIMEOUT,
            registry: Mutex::new(Registry::default()),
            scan: tokio::sync::Mutex::new(Scan {
                watcher: ChainWatcher::new(base_height, FINAL_DEPTH),
                reported: HashSet::new(),
                reorged_final: BTreeMap::new(),
                resubmitted_at: None,
            }),
            statuses: Mutex::new(HashMap::new()),
        }
    }

    /// The engine with another timeout than [`CALL_TIMEOUT`] for each call to the chain.
    #[must_use]
    pub const fn with_call_timeout(mut self, timeout: Duration) -> Self {
        self.call_timeout = timeout;
        self
    }

    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn timed_source(&self) -> TimedSource<'_> {
        TimedSource {
            source: &*self.source,
            timeout: self.call_timeout,
        }
    }

    fn timed_broadcaster(&self) -> TimedBroadcaster<'_> {
        TimedBroadcaster {
            broadcaster: &*self.broadcaster,
            timeout: self.call_timeout,
        }
    }

    pub async fn tip_height(&self) -> Result<u32, ChainApiError> {
        Ok(self.timed_source().tip().await?.height)
    }

    /// The height the engine scans from: no trade of this run has a tx below it.
    pub const fn base_height(&self) -> u32 {
        self.base_height
    }

    /// Where watches armed at `tip` start: [`FINAL_DEPTH`] blocks deep, so that a tx mined in a
    /// block that a reorg then put below `tip` is still seen, but never below the base height.
    pub const fn watch_start(&self, tip: u32) -> u32 {
        let start = tip.saturating_sub(FINAL_DEPTH - 1);
        if start > self.base_height {
            start
        } else {
            self.base_height
        }
    }

    /// Starts watching a trade's deposit and outputs from the next sync. Tracking it again
    /// changes nothing. Never waits for a sync.
    pub fn track(&self, trade_id: &str, trade: TrackedTrade) {
        {
            let mut registry = self.registry();
            if registry.trades.contains_key(trade_id) {
                return;
            }
            let deposit_watch = trade.watch_of(trade.buyer_payout);
            registry
                .pending
                .push((WatchKey::Txid(trade.txids.deposit), deposit_watch, false));
            for (_, outpoint) in trade.watched_outputs() {
                registry.pending.push((
                    WatchKey::Outpoint(outpoint),
                    trade.watch_of(outpoint),
                    false,
                ));
            }
            registry.trades.insert(trade_id.to_owned(), trade);
        }
        self.status_sender(trade_id);
    }

    pub fn tracked_ids(&self) -> Vec<String> {
        self.registry().trades.keys().cloned().collect()
    }

    pub fn is_tracking(&self, trade_id: &str) -> bool {
        self.registry().trades.contains_key(trade_id)
    }

    /// Records the txid of a trade's signed Custom Payout Tx, so its spends of the payouts are
    /// classified as the custom payout whatever their witness shape.
    pub fn set_custom_payout(&self, trade_id: &str, txid: Txid) {
        if let Some(trade) = self.registry().trades.get_mut(trade_id) {
            trade.txids.custom_payout = Some(txid);
        }
    }

    /// The Custom Payout txid registered for `trade_id`.
    #[cfg(test)]
    pub(crate) fn custom_payout_of(&self, trade_id: &str) -> Option<Txid> {
        self.registry()
            .trades
            .get(trade_id)
            .and_then(|trade| trade.txids.custom_payout)
    }

    fn status_sender(&self, trade_id: &str) -> watch::Sender<Option<TradeChainStatus>> {
        let mut statuses = self.statuses.lock().unwrap_or_else(PoisonError::into_inner);
        statuses
            .entry(trade_id.to_owned())
            .or_insert_with(|| watch::Sender::new(None))
            .clone()
    }

    /// Adds [`STALE_ALERT`] to every published status, for a caller whose syncs keep failing:
    /// a status that stays as it was must not read as a quiet chain. The next sync that succeeds
    /// publishes a status without it.
    pub fn mark_stale(&self) {
        let statuses = self.statuses.lock().unwrap_or_else(PoisonError::into_inner);
        for sender in statuses.values() {
            sender.send_if_modified(|current| {
                let Some(status) = current else {
                    return false;
                };
                if status.alerts.iter().any(|alert| alert == STALE_ALERT) {
                    return false;
                }
                status.alerts.push(STALE_ALERT.to_owned());
                status.revision += 1;
                true
            });
        }
    }

    /// The snapshots of a trade's chain status, the latest first; `None` until the first sync
    /// after the trade was tracked.
    pub fn subscribe(&self, trade_id: &str) -> watch::Receiver<Option<TradeChainStatus>> {
        self.status_sender(trade_id).subscribe()
    }

    /// Puts `entry` into the outbox and has its tx watched from the next sync, without
    /// submitting it: for a caller that submits through another path right after, as the
    /// deposit goes through the wallet. The entry stays until its tx, or a competing spend of
    /// one of its inputs, is final, and is resubmitted once per block before. Never waits for a
    /// sync.
    pub fn enqueue(&self, entry: &OutboxEntry) -> Result<(), ChainApiError> {
        // The put waits for the disk, so it runs before the registry is locked, which every
        // sync and status read needs. A resubmission in between sends the tx before its watch
        // is armed, which is what the caller is about to do anyway.
        self.outbox.put(entry.clone())?;
        self.arm(&mut self.registry(), entry);
        Ok(())
    }

    /// Has the entries an earlier run left in the outbox watched as [`Self::enqueue`] does, and
    /// submitted at the next sync. Call it once their trades are tracked, so that each competing
    /// spend is matched on the script of the output it spends.
    pub fn restore(&self, entries: &[OutboxEntry]) {
        let mut registry = self.registry();
        for entry in entries {
            self.arm(&mut registry, entry);
        }
        registry.resubmit_due |= !entries.is_empty();
    }

    /// Watches the tx of `entry` and each of its inputs from the next sync.
    fn arm(&self, registry: &mut Registry, entry: &OutboxEntry) {
        let tx = entry.submission.main_tx();
        // Never below the engine's base: a watch at 0 would make the next sync scan from
        // genesis.
        let start_height = registry
            .scanned_height
            .map_or(self.base_height, |tip| self.watch_start(tip));
        let scripts = registry
            .trades
            .get(&entry.trade_id)
            .map(|trade| trade.scripts.clone())
            .unwrap_or_default();
        let own_script = tx
            .output
            .first()
            .map(|o| o.script_pubkey.clone())
            .unwrap_or_default();
        registry.pending.push((
            WatchKey::Txid(entry.txid()),
            Watch {
                script_pubkey: own_script.clone(),
                start_height,
            },
            false,
        ));
        for input in &tx.input {
            // The spent output's script where the trade knows it, which a filter-based backend
            // matches a competing spend on; else the tx's own, which matches only the tx itself.
            let script_pubkey = scripts
                .get(&input.previous_output)
                .cloned()
                .unwrap_or_else(|| own_script.clone());
            registry.pending.push((
                WatchKey::Outpoint(input.previous_output),
                Watch {
                    script_pubkey,
                    start_height,
                },
                true,
            ));
        }
    }

    /// The queued entry of `txid`, if any.
    pub fn queued(&self, txid: Txid) -> Option<OutboxEntry> {
        self.outbox
            .entries()
            .into_iter()
            .find(|entry| entry.txid() == txid)
    }

    /// The backend's floor for a tx on its own, if it gives one in time.
    pub async fn relay_floor(&self) -> Option<FeeRate> {
        self.timed_broadcaster().relay_floor().await
    }

    /// Every queued entry.
    pub fn queued_entries(&self) -> Vec<OutboxEntry> {
        self.outbox.entries()
    }

    /// Every queued entry of `trade_id`.
    pub fn queued_for(&self, trade_id: &str) -> Vec<OutboxEntry> {
        self.outbox
            .entries()
            .into_iter()
            .filter(|entry| entry.trade_id == trade_id)
            .collect()
    }

    pub fn is_queued(&self, txid: Txid) -> bool {
        self.outbox
            .entries()
            .iter()
            .any(|entry| entry.txid() == txid)
    }

    /// Puts `entry` in place of the queued entry of its txid, as the version of the tx that the
    /// network took: a queued one with other witnesses may be invalid. Does nothing for a tx no
    /// longer queued.
    pub fn requeue(&self, entry: &OutboxEntry) -> Result<(), ChainApiError> {
        if self.is_queued(entry.txid()) {
            self.outbox.put(entry.clone())?;
        }
        Ok(())
    }

    /// Records the outcome of a submission of `txid` made outside the engine, such as a closing
    /// tx that the trade wallet sent. An unknown outcome keeps a known one: a timeout says
    /// nothing about what a node did with the tx before.
    pub(crate) fn note_send(&self, txid: Txid, outcome: SendOutcome) {
        let mut registry = self.registry();
        let known = registry.last_sends.get(&txid).copied();
        if outcome != SendOutcome::Unknown || known.is_none() {
            registry.last_sends.insert(txid, outcome);
        }
    }

    /// The outcome of the last submission of `txid` in this run, by the engine or one noted with
    /// [`Self::note_send`]; `None` before any, after a restart, and once its spend is final.
    pub(crate) fn last_send(&self, txid: Txid) -> Option<SendOutcome> {
        self.registry().last_sends.get(&txid).copied()
    }

    /// Takes a tx out of the outbox, as one the network refused for good.
    pub fn forget(&self, txid: Txid) {
        self.outbox.remove(txid);
        self.registry().last_sends.remove(&txid);
    }

    /// Puts `entry` into the outbox, then submits it (write-ahead, D8): a crash between the
    /// two leaves a tx that is resubmitted, never one that is on the network unrecorded. The
    /// Warning Tx with its CPFP child goes this way, through the D6 fallback; closing txs go
    /// through `enqueue` and the trade wallet.
    pub async fn broadcast(&self, entry: OutboxEntry) -> Result<BroadcastOutcome, ChainApiError> {
        Ok(self.broadcast_detailed(entry).await?.outcome)
    }

    /// [`Self::broadcast`], telling also when a package's child was refused (see
    /// [`submit_detailed`]).
    pub async fn broadcast_detailed(&self, entry: OutboxEntry) -> Result<Submitted, ChainApiError> {
        let txid = entry.txid();
        self.enqueue(&entry)?;
        let submitted = submit_detailed(
            &self.timed_broadcaster(),
            &entry.submission,
            entry.parent_fee_rate,
        )
        .await;
        info!(trade_id = entry.trade_id, %txid, ?submitted, "Broadcast.");
        self.note_send(txid, SendOutcome::of(&submitted.outcome));
        self.drop_if_invalid(&entry, &submitted.outcome);
        Ok(submitted)
    }

    /// Drops an entry the network calls invalid: it can never be mined, so resubmitting it is
    /// pointless, and the trade's status carries an alert until a block holds the tx after all.
    /// A package keeps its parent, the obligation, queued alone, as only the child may be what
    /// is invalid; the parent leaves in turn if the network calls it invalid too.
    fn drop_if_invalid(&self, entry: &OutboxEntry, outcome: &BroadcastOutcome) {
        let BroadcastOutcome::Invalid(reason) = outcome else {
            return;
        };
        let txid = entry.txid();
        if let Submission::Package { parent, child } = &entry.submission {
            let alone = OutboxEntry {
                submission: Submission::Single(parent.clone()),
                package_fee: None,
                ..entry.clone()
            };
            let child_txid = child.compute_txid();
            match self.outbox.put(alone) {
                Ok(()) => {
                    warn!(trade_id = entry.trade_id, %txid, %child_txid, reason, "Invalid package: its parent stays queued alone.");
                    self.registry()
                        .dropped_txs
                        .entry(entry.trade_id.clone())
                        .or_default()
                        .insert(
                            txid,
                            format!(
                                "the child {child_txid} of tx {txid} was refused as invalid and \
                                 dropped: {reason}; tx {txid} stays queued alone"
                            ),
                        );
                }
                // The package stays as it was: never lose the parent for a failed write.
                Err(e) => {
                    warn!(trade_id = entry.trade_id, %txid, error = %e, "Invalid package kept: its parent could not be queued alone.");
                }
            }
            return;
        }
        warn!(trade_id = entry.trade_id, %txid, reason, "Invalid tx dropped from the outbox.");
        self.drop_with_alert(
            entry,
            format!("tx {txid} is invalid and will not be mined: {reason}"),
        );
    }

    fn drop_with_alert(&self, entry: &OutboxEntry, alert: String) {
        let txid = entry.txid();
        self.outbox.remove(txid);
        self.registry()
            .dropped_txs
            .entry(entry.trade_id.clone())
            .or_default()
            .insert(txid, alert);
    }

    /// Catches the watcher up with the chain, publishes every tracked trade's status, resubmits
    /// what the outbox holds and is not yet confirmed (once per block), and returns the spends
    /// not reported before. Only one sync runs at a time; the handlers never wait for it.
    pub async fn sync(&self, oracle: &dyn TradeOracle) -> Result<Vec<TradeEvent>, ChainApiError> {
        let mut scan = self.scan.lock().await;
        let scan = &mut *scan;
        let pending = std::mem::take(&mut self.registry().pending);
        for (key, watch, only_if_new) in pending {
            if !(only_if_new && scan.watcher.is_watching(&key)) {
                scan.watcher.watch(key, &watch);
            }
        }
        let report = scan.watcher.sync(&self.timed_source()).await?;
        let tip = scan.watcher.scanned_tip();
        {
            let mut registry = self.registry();
            registry.scanned_height = tip.map(|t| t.height);
            for alerts in registry.dropped_txs.values_mut() {
                alerts.retain(|txid, _| {
                    !matches!(
                        scan.watcher.fact(&WatchKey::Txid(*txid)),
                        Some(WatchFact::Seen(_) | WatchFact::Final(_))
                    )
                });
            }
        }
        // Reported spends that a reorg undid are reported again once re-mined.
        let watcher = &scan.watcher;
        scan.reported.retain(|(_, outpoint, txid, height)| {
            matches!(watcher.fact(&WatchKey::Outpoint(*outpoint)),
                Some(WatchFact::Seen(f) | WatchFact::Final(f)) if f.txid == *txid && f.block.height == *height)
        });
        // Published before the resubmission, whose calls may take long: observing the chain
        // never waits for a broadcast.
        let events = self.publish_statuses(scan, &report, oracle);
        let due = std::mem::take(&mut self.registry().resubmit_due);
        if tip != scan.resubmitted_at || due {
            self.resubmit(&scan.watcher).await;
            scan.resubmitted_at = tip;
            // What the resubmission dropped, or saw refused again, shows at once.
            self.publish_statuses(scan, &report, oracle);
        }
        Ok(events)
    }

    /// Publishes the status of every tracked trade that changed, and returns the spends not
    /// reported before.
    fn publish_statuses(
        &self,
        scan: &mut Scan,
        report: &SyncReport,
        oracle: &dyn TradeOracle,
    ) -> Vec<TradeEvent> {
        let tip = scan.watcher.scanned_tip().map_or(0, |t| t.height);
        let (trades, mut tx_alerts) = {
            let registry = self.registry();
            let mut tx_alerts = registry.dropped_txs.clone();
            for (txid, refusal) in &registry.refusals {
                if let Some(alert) = refusal.alert(*txid) {
                    tx_alerts
                        .entry(refusal.trade_id.clone())
                        .or_default()
                        .insert(*txid, alert);
                }
            }
            (registry.trades.clone(), tx_alerts)
        };
        let mut events = vec![];
        for (trade_id, trade) in &trades {
            let (mut status, new_events) = trade_status(scan, report, oracle, trade_id, trade, tip);
            events.extend(new_events);
            status.alerts.extend(
                tx_alerts
                    .remove(trade_id)
                    .into_iter()
                    .flat_map(BTreeMap::into_values),
            );
            let alerts = status.alerts.clone();
            if publish(&self.status_sender(trade_id), status) {
                for alert in &alerts {
                    warn!(trade_id, alert, "Chain alert.");
                }
            }
        }
        events
    }

    /// Resubmits every outbox entry the scanned chain has not confirmed, in batches of
    /// [`RESUBMIT_CONCURRENCY`] submitted together, and drops those that are final, whose input
    /// a competing tx spent for good, or that the network calls invalid. The entries of a batch
    /// reach the node in no set order: a queued child of a queued parent may be refused for its
    /// missing input and goes out again at the next block, after its parent.
    async fn resubmit(&self, watcher: &ChainWatcher) {
        self.prune_sends();
        let mut due = vec![];
        for entry in self.outbox.entries() {
            let txid = entry.txid();
            let input_facts: Vec<_> = entry
                .submission
                .main_tx()
                .input
                .iter()
                .filter_map(|input| watcher.fact(&WatchKey::Outpoint(input.previous_output)))
                .collect();
            let competing = input_facts.iter().find_map(|fact| match fact {
                WatchFact::Final(f) if f.txid != txid => Some(f.txid),
                _ => None,
            });
            if let Some(competing) = competing {
                warn!(trade_id = entry.trade_id, %txid, %competing, "A competing spend is final: tx dropped.");
                self.drop_with_alert(
                    &entry,
                    format!("tx {txid} will not be mined: {competing} spent its input for good"),
                );
                continue;
            }
            // The tx itself spends its inputs: its own watch may start above its block, as when
            // the peer got a shared tx (the Custom Payout Tx) mined before this side queued it.
            let own_spend = input_facts.into_iter().find(
                |fact| matches!(fact, WatchFact::Seen(f) | WatchFact::Final(f) if f.txid == txid),
            );
            match own_spend.or_else(|| watcher.fact(&WatchKey::Txid(txid))) {
                Some(WatchFact::Final(_)) => {
                    self.outbox.remove(txid);
                    self.registry().last_sends.remove(&txid);
                }
                Some(WatchFact::Seen(_)) => {
                    self.registry().refusals.remove(&txid);
                }
                Some(WatchFact::Unseen) | None => due.push(entry),
            }
        }
        let broadcaster = self.timed_broadcaster();
        for batch in due.chunks(RESUBMIT_CONCURRENCY) {
            let submissions: Vec<_> = batch
                .iter()
                .map(|entry| {
                    submit_with_fallback(&broadcaster, &entry.submission, entry.parent_fee_rate)
                })
                .collect();
            let outcomes = future::join_all(submissions).await;
            for (entry, outcome) in batch.iter().zip(outcomes) {
                if !outcome.reached_network() {
                    let txid = entry.txid();
                    warn!(trade_id = entry.trade_id, %txid, ?outcome, "Resubmission refused.");
                }
                self.count_refusal(entry, &outcome);
                self.note_send(entry.txid(), SendOutcome::of(&outcome));
                self.drop_if_invalid(entry, &outcome);
            }
        }
        let queued: BTreeSet<_> = self
            .outbox
            .entries()
            .iter()
            .map(OutboxEntry::txid)
            .collect();
        self.registry()
            .refusals
            .retain(|txid, _| queued.contains(txid));
    }

    /// Drops the send outcomes of txs that were out of the outbox at the last resubmission too,
    /// so that dropped txs keep no entry for the life of the process.
    fn prune_sends(&self) {
        let queued: BTreeSet<_> = self
            .outbox
            .entries()
            .iter()
            .map(OutboxEntry::txid)
            .collect();
        let mut registry = self.registry();
        let Registry {
            last_sends,
            unqueued_sends,
            ..
        } = &mut *registry;
        last_sends.retain(|txid, _| queued.contains(txid) || !unqueued_sends.contains(txid));
        *unqueued_sends = last_sends
            .keys()
            .filter(|txid| !queued.contains(*txid))
            .copied()
            .collect();
    }

    /// Counts the blocks in a row at which no node took a queued tx. A fetch by a peer is not
    /// taking it: over P2P a refusal has no answer, so a tx a peer fetched and dropped looks the
    /// same as one on its way into a block, and only the chain tells them apart. A peer that has
    /// the tx already, such as the wallet's Bitcoin Core node that took it first, does not fetch
    /// it, so the alert after [`FINAL_DEPTH`] blocks is also raised for a tx waiting in its
    /// mempool, say for a low fee. A P2P backend also cannot tell a timelocked tx from a refused
    /// one; the chain driver queues the Claim and the Redirect Tx only from their first valid tip,
    /// so none waits for its lock. A timelocked tx the node refuses until its lock ends is no
    /// news, and an invalid one is dropped.
    fn count_refusal(&self, entry: &OutboxEntry, outcome: &BroadcastOutcome) {
        let txid = entry.txid();
        let mut registry = self.registry();
        let taken = outcome.reached_network() && *outcome != BroadcastOutcome::Relayed;
        if taken
            || matches!(
                outcome,
                BroadcastOutcome::NotYetValid { .. } | BroadcastOutcome::Invalid(_)
            )
        {
            registry.refusals.remove(&txid);
            return;
        }
        let refusal = registry.refusals.entry(txid).or_insert(Refusal {
            trade_id: entry.trade_id.clone(),
            blocks: 0,
            last: outcome.clone(),
        });
        refusal.blocks += 1;
        refusal.last = outcome.clone();
    }
}

/// Publishes `status` if it differs from the last snapshot but for its revision, which then
/// goes up by one, so an unchanged sync wakes no subscriber. Returns whether it did.
fn publish(sender: &watch::Sender<Option<TradeChainStatus>>, mut status: TradeChainStatus) -> bool {
    sender.send_if_modified(|current| {
        let revision = current.as_ref().map_or(0, |c| c.revision);
        status.revision = revision;
        if current.as_ref() == Some(&status) {
            return false;
        }
        status.revision = revision + 1;
        *current = Some(status);
        true
    })
}

/// One trade's status at `tip`, and the spends of it not reported before, which it marks as
/// reported in `scan`.
fn trade_status(
    scan: &mut Scan,
    report: &SyncReport,
    oracle: &dyn TradeOracle,
    trade_id: &str,
    trade: &TrackedTrade,
    tip: u32,
) -> (TradeChainStatus, Vec<TradeEvent>) {
    let Scan {
        watcher,
        reported,
        reorged_final,
        ..
    } = scan;
    let reorged_final = reorged_final.entry(trade_id.to_owned()).or_default();
    let reveals = |tx: &Transaction| oracle.reveals_sellers_share(trade_id, tx);
    let ctx = SpendContext {
        me: trade.me,
        txids: &trade.txids,
        buyer_payout: trade.buyer_payout,
        seller_payout: trade.seller_payout,
        holds_seller_payout_key: oracle.holds_seller_payout_key(trade_id),
        reveals_sellers_share: &reveals,
    };
    let mut status = TradeChainStatus {
        revision: 0,
        tip_height: tip,
        deposit: tx_status(watcher, trade.txids.deposit, tip),
        spends: vec![],
        alerts: vec![],
    };
    let mut events = vec![];
    let mut unanswered_warning = None;
    for (watched, outpoint) in trade.watched_outputs() {
        let key = WatchKey::Outpoint(outpoint);
        let fact = match watcher.fact(&key) {
            Some(WatchFact::Seen(fact)) => Some(fact),
            Some(WatchFact::Final(fact)) => {
                // Final again: the reorg alert has ended.
                reorged_final.remove(&outpoint);
                Some(fact)
            }
            Some(WatchFact::Unseen) | None => None,
        };
        if report.final_reorged.contains(&key) {
            reorged_final.insert(outpoint);
        }
        if reorged_final.contains(&outpoint) {
            status.alerts.push(format!(
                "a reorg deeper than {FINAL_DEPTH} blocks undid the final spend of {outpoint}"
            ));
        }
        let Some(fact) = fact else {
            continue;
        };
        let class = classify_spend(&ctx, watched, &fact.tx);
        match class {
            SpendClass::UnknownSpend => status
                .alerts
                .push(format!("unknown spend {} of {outpoint}", fact.txid)),
            SpendClass::DepositConflicted => status
                .alerts
                .push(format!("the deposit is conflicted by {}", fact.txid)),
            SpendClass::Warning(poster) if poster != trade.me => {
                unanswered_warning = Some((poster, fact.txid));
            }
            // The two ways an escrow is lost: an unanswered peer Warning Tx matured, or the
            // peer holds the key of the own Warning Tx's escrow.
            SpendClass::Claim(poster) if poster != trade.me => status.alerts.push(format!(
                "the peer's Claim Tx {} took the escrow of its Warning Tx, which was not answered \
                 in time",
                fact.txid
            )),
            SpendClass::Penalty(taker) if taker != trade.me => status.alerts.push(format!(
                "the peer took the escrow of this trader's Warning Tx with the Penalty Tx {}",
                fact.txid
            )),
            _ => {}
        }
        let spend = SpendStatus {
            watched,
            class,
            tx: Arc::clone(&fact.tx),
            txid: fact.txid,
            confirmations: confirmations(fact.block.height, tip),
            block: fact.block,
        };
        if reported.insert((trade_id.to_owned(), outpoint, fact.txid, fact.block.height)) {
            events.push(TradeEvent {
                trade_id: trade_id.to_owned(),
                spend: spend.clone(),
            });
        }
        status.spends.push(spend);
    }
    if let Some((poster, txid)) = unanswered_warning {
        // While its escrow is unspent, the answer (Redirect or Penalty Tx) is still due: the chain
        // driver sends it, and the alert lasts until a spend of the escrow is in a block. Any
        // spend of the escrow but the answer has an alert of its own above.
        let escrow = WatchKey::Outpoint(trade.txids.escrow_of(poster));
        if !matches!(
            watcher.fact(&escrow),
            Some(WatchFact::Seen(_) | WatchFact::Final(_))
        ) {
            status.alerts.push(format!(
                "the peer's Warning Tx {txid} is on chain and not answered yet: the Redirect or \
                 Penalty Tx must confirm before the peer's Claim Tx is valid"
            ));
        }
    }
    (status, events)
}

fn tx_status(watcher: &ChainWatcher, txid: Txid, tip: u32) -> TxChainStatus {
    let block_height = match watcher.fact(&WatchKey::Txid(txid)) {
        Some(WatchFact::Seen(fact) | WatchFact::Final(fact)) => Some(fact.block.height),
        Some(WatchFact::Unseen) | None => None,
    };
    TxChainStatus {
        txid,
        confirmations: block_height.map_or(0, |h| confirmations(h, tip)),
        block_height,
    }
}

#[cfg(test)]
mod tests;
