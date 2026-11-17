//! Chain observation and broadcast for the daemon's trade watcher (ADR-0005 D2, D3, D6): the
//! two traits every backend and the mock chain implement, and the [`ChainWatcher`] that turns a
//! backend's blocks into facts about watched outpoints and txids.
//!
//! Facts are derived from the source's current best chain on every [`ChainWatcher::sync`] and
//! may move backwards on a reorg. The watcher keeps no mempool view: a tx is either in a block of
//! the scanned chain or not seen.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bdk_wallet::bitcoin::{BlockHash, FeeRate, OutPoint, ScriptBuf, Transaction, Txid};
use tracing::{debug, info, warn};

use crate::ChainApiError;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A block of the best chain, by height and hash.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BlockRef {
    pub height: u32,
    pub hash: BlockHash,
}

/// A header of the best chain, with the hash of its parent.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct HeaderRef {
    pub block: BlockRef,
    pub prev_hash: BlockHash,
}

/// Where the watcher reads the chain: Bitcoin Core RPC, a compact block filter node, or the mock
/// chain. Every call reflects the source's current best chain.
pub trait ChainSource: Send + Sync {
    /// The best header.
    fn tip(&self) -> BoxFuture<'_, Result<BlockRef, ChainApiError>>;

    /// The header at `height` on the best chain, `None` above the tip.
    fn header(&self, height: u32) -> BoxFuture<'_, Result<Option<HeaderRef>, ChainApiError>>;

    /// The txs of `block` if it may spend or pay one of `scripts`, else none. A source without
    /// filters may return every tx of the block. A matched block that cannot be fetched is an
    /// error, never an empty list, so no fact is derived past it.
    fn block_txs<'a>(
        &'a self,
        block: BlockRef,
        scripts: &'a [ScriptBuf],
    ) -> BoxFuture<'a, Result<Vec<Transaction>, ChainApiError>>;
}

/// What to broadcast: one tx, or a parent with the child that pays for it (1p1c).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Submission {
    Single(Transaction),
    Package {
        parent: Transaction,
        child: Transaction,
    },
}

impl Submission {
    /// The tx this submission is for: the single tx, or the parent of a package.
    pub const fn main_tx(&self) -> &Transaction {
        match self {
            Self::Single(tx) | Self::Package { parent: tx, .. } => tx,
        }
    }

    pub fn txs(&self) -> Vec<&Transaction> {
        match self {
            Self::Single(tx) => vec![tx],
            Self::Package { parent, child } => vec![parent, child],
        }
    }
}

/// What a backend answered to a submission (ADR-0005 D6). Chain facts decide whether a tx made
/// it; an outcome is a hint, and only [`Self::Invalid`] ends the resubmission by itself.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum BroadcastOutcome {
    Accepted,
    AlreadyInMempool,
    AlreadyConfirmed,
    /// A relative or absolute lock is not met yet. `retry_at_tip` is filled in by the engine,
    /// which knows the parent's confirmation; a backend leaves it `None`.
    NotYetValid {
        retry_at_tip: Option<u32>,
    },
    FeeTooLow,
    /// An input is spent by another tx in the mempool.
    Conflict,
    /// An input is unknown or already spent on chain.
    MissingInputs,
    /// The backend cannot take a package as one.
    PackagesUnsupported,
    Invalid(String),
    /// Handed to a peer, whose acceptance is unknown (P2P broadcast).
    Relayed,
    /// A transport error or a timeout: the tx may or may not have reached the network.
    Unknown(String),
}

impl BroadcastOutcome {
    /// Whether the tx is known to have reached the network.
    pub const fn reached_network(&self) -> bool {
        matches!(
            self,
            Self::Accepted | Self::AlreadyInMempool | Self::AlreadyConfirmed | Self::Relayed
        )
    }
}

/// Where the engine submits txs: Bitcoin Core RPC, P2P through a compact block filter node, or
/// the mock chain. Implementations bound nothing; the engine puts a timeout on every call.
pub trait Broadcaster: Send + Sync {
    fn submit<'a>(&'a self, submission: &'a Submission) -> BoxFuture<'a, BroadcastOutcome>;

    /// Whether [`Submission::Package`] goes out as one package rather than being refused with
    /// [`BroadcastOutcome::PackagesUnsupported`].
    fn supports_packages(&self) -> bool;

    /// The lowest fee rate a tx needs on its own to be relayed, if the backend knows it.
    fn relay_floor(&self) -> BoxFuture<'_, Option<FeeRate>>;
}

/// The first spend of a watched outpoint seen on the scanned chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendFact {
    pub tx: Arc<Transaction>,
    pub txid: Txid,
    pub block: BlockRef,
}

/// What to watch and from where.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Watch {
    /// The script the BIP158 filter of a relevant block contains: the watched outpoint's
    /// scriptPubKey, which a spending block also lists, or an output script of a watched tx.
    pub script_pubkey: ScriptBuf,
    /// The lowest height a relevant block can have. Blocks below it are never scanned for it.
    pub start_height: u32,
}

#[expect(
    clippy::exhaustive_enums,
    reason = "a watch is of an outpoint or of a txid"
)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum WatchKey {
    Outpoint(OutPoint),
    Txid(Txid),
}

struct WatchEntry {
    watch: Watch,
    /// A spending tx for an outpoint, the tx itself for a txid.
    fact: Option<SpendFact>,
}

/// The watcher's view of the facts of one watch.
#[expect(
    clippy::exhaustive_enums,
    reason = "matches must handle every stage of a watch"
)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WatchFact {
    /// Armed, nothing seen on the scanned chain.
    Unseen,
    /// Armed, seen in a block of the scanned chain.
    Seen(SpendFact),
    /// Retired: the fact reached the final depth. Kept so that a deeper reorg is noticed.
    Final(SpendFact),
}

/// What one [`ChainWatcher::sync`] changed.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SyncReport {
    pub disconnected: Vec<BlockRef>,
    pub connected: Vec<BlockRef>,
    /// Watches whose fact reached the final depth in this sync; they are retired.
    pub finalised: Vec<WatchKey>,
    /// Retired watches whose final fact a reorg removed; they are armed again.
    pub final_reorged: Vec<WatchKey>,
}

impl SyncReport {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// How many attempts one sync makes when the chain changes under it.
const MAX_SYNC_ROUNDS: usize = 4;

fn chain_changed() -> ChainApiError {
    ChainApiError::backend(std::io::Error::other(
        "the best chain changed during the scan",
    ))
}

/// Turns a [`ChainSource`]'s blocks into facts about watched outpoints and txids: which tx spends
/// an outpoint, which block confirms a tx. Re-derives them on every sync, so a reorg moves facts
/// back; retires a watch once its fact has `final_depth` confirmations (ADR-0005 D4).
pub struct ChainWatcher {
    final_depth: u32,
    /// The lowest height scanned for a newly armed watch that has no lower start height.
    base_height: u32,
    /// The scanned chain: every header from the lowest start height to the scanned tip.
    blocks: BTreeMap<u32, HeaderRef>,
    watches: BTreeMap<WatchKey, WatchEntry>,
    retired: BTreeMap<WatchKey, (Watch, SpendFact)>,
    /// Armed after their start height was scanned, so their range is scanned again for them.
    pending_rescan: BTreeSet<WatchKey>,
    header_tip: Option<BlockRef>,
}

impl ChainWatcher {
    /// A watcher that scans from `base_height` and retires a watch at `final_depth`.
    pub fn new(base_height: u32, final_depth: u32) -> Self {
        Self {
            final_depth: final_depth.max(1),
            base_height,
            blocks: BTreeMap::new(),
            watches: BTreeMap::new(),
            retired: BTreeMap::new(),
            pending_rescan: BTreeSet::new(),
            header_tip: None,
        }
    }

    /// Arms `key`. Re-arming an armed or retired watch keeps its facts and the lower start
    /// height. A start height at or below the scanned tip is scanned again at the next sync.
    pub fn watch(&mut self, key: WatchKey, watch: &Watch) {
        if self.retired.contains_key(&key) {
            return;
        }
        let start_height = watch.start_height;
        let entry = self.watches.entry(key).or_insert_with(|| WatchEntry {
            watch: watch.clone(),
            fact: None,
        });
        entry.watch.start_height = entry.watch.start_height.min(start_height);
        if self
            .scanned_tip()
            .is_some_and(|tip| start_height <= tip.height)
        {
            self.pending_rescan.insert(key);
        }
    }

    /// Stops watching `key` and forgets its facts.
    pub fn unwatch(&mut self, key: &WatchKey) {
        self.watches.remove(key);
        self.retired.remove(key);
        self.pending_rescan.remove(key);
    }

    pub fn fact(&self, key: &WatchKey) -> Option<WatchFact> {
        if let Some((_, fact)) = self.retired.get(key) {
            return Some(WatchFact::Final(fact.clone()));
        }
        let entry = self.watches.get(key)?;
        Some(
            entry
                .fact
                .clone()
                .map_or(WatchFact::Unseen, WatchFact::Seen),
        )
    }

    pub fn is_watching(&self, key: &WatchKey) -> bool {
        self.watches.contains_key(key) || self.retired.contains_key(key)
    }

    pub fn scanned_tip(&self) -> Option<BlockRef> {
        self.blocks.last_key_value().map(|(_, header)| header.block)
    }

    pub const fn header_tip(&self) -> Option<BlockRef> {
        self.header_tip
    }

    /// Brings the facts up to the source's best chain: disconnects blocks the source no longer
    /// has, rescans for newly armed watches, scans new blocks and retires final facts. On an
    /// error the facts stay valid up to the scanned tip.
    pub async fn sync(&mut self, source: &dyn ChainSource) -> Result<SyncReport, ChainApiError> {
        let mut report = SyncReport::default();
        for _ in 0..MAX_SYNC_ROUNDS {
            let tip = source.tip().await?;
            self.header_tip = Some(tip);
            self.disconnect_stale(source, tip, &mut report).await?;
            self.rescan_pending(source).await?;
            if self.connect_new(source, tip, &mut report).await? {
                break;
            }
            debug!("The chain changed during the scan; scanning again.");
        }
        self.retire_final(&mut report);
        Ok(report)
    }

    /// Disconnects scanned blocks above the fork point with the source's best chain.
    async fn disconnect_stale(
        &mut self,
        source: &dyn ChainSource,
        tip: BlockRef,
        report: &mut SyncReport,
    ) -> Result<(), ChainApiError> {
        while let Some(scanned) = self.scanned_tip() {
            let same = if scanned.height > tip.height {
                false
            } else {
                source
                    .header(scanned.height)
                    .await?
                    .is_some_and(|h| h.block.hash == scanned.hash)
            };
            if same {
                break;
            }
            self.disconnect(scanned, report);
        }
        Ok(())
    }

    fn disconnect(&mut self, block: BlockRef, report: &mut SyncReport) {
        info!(height = block.height, hash = %block.hash, "Block disconnected.");
        self.blocks.remove(&block.height);
        for entry in self.watches.values_mut() {
            if entry.fact.as_ref().is_some_and(|f| f.block == block) {
                entry.fact = None;
            }
        }
        let reorged: Vec<_> = self
            .retired
            .iter()
            .filter(|(_, (_, fact))| fact.block == block)
            .map(|(key, _)| *key)
            .collect();
        for key in reorged {
            if let Some((watch, _)) = self.retired.remove(&key) {
                warn!(
                    ?key,
                    "A reorg removed a final fact; the watch is armed again."
                );
                self.watches.insert(key, WatchEntry { watch, fact: None });
                report.final_reorged.push(key);
            }
        }
        report.disconnected.push(block);
    }

    /// Scans the already scanned range again for watches armed after it was scanned, extending
    /// the scanned chain down to their start height if needed.
    async fn rescan_pending(&mut self, source: &dyn ChainSource) -> Result<(), ChainApiError> {
        // Taken off the list only once scanned, so that an error or a cancelled sync leaves them
        // for the next one.
        self.pending_rescan
            .retain(|key| self.watches.contains_key(key));
        let keys: Vec<_> = self.pending_rescan.iter().copied().collect();
        let start = keys
            .iter()
            .filter_map(|key| self.watches.get(key))
            .map(|entry| entry.watch.start_height)
            .min();
        let (Some(start), Some(scanned_tip)) = (start, self.scanned_tip()) else {
            if self.scanned_tip().is_none() {
                // Nothing scanned yet: the next scan covers them from their start heights.
                self.pending_rescan.clear();
            }
            return Ok(());
        };
        self.rescan(source, &keys, start, scanned_tip.height)
            .await?;
        for key in &keys {
            self.pending_rescan.remove(key);
        }
        Ok(())
    }

    async fn rescan(
        &mut self,
        source: &dyn ChainSource,
        keys: &[WatchKey],
        start: u32,
        end: u32,
    ) -> Result<(), ChainApiError> {
        let scripts = self.scripts_of(keys);
        for height in start..=end {
            let header = if let Some(header) = self.blocks.get(&height) {
                *header
            } else {
                // Below the scanned chain: extend it, checking that it joins on.
                let Some(header) = source.header(height).await? else {
                    return Err(chain_changed());
                };
                let joins = self
                    .blocks
                    .get(&(height + 1))
                    .is_none_or(|above| above.prev_hash == header.block.hash);
                if !joins {
                    return Err(chain_changed());
                }
                header
            };
            let txs = source.block_txs(header.block, &scripts).await?;
            self.apply_block(header.block, &txs, Some(keys));
            self.blocks.insert(height, header);
        }
        Ok(())
    }

    /// Scans blocks above the scanned tip up to `tip`. Returns `false` if the chain changed
    /// during the scan, so that the caller starts over.
    async fn connect_new(
        &mut self,
        source: &dyn ChainSource,
        tip: BlockRef,
        report: &mut SyncReport,
    ) -> Result<bool, ChainApiError> {
        let next = match self.scanned_tip() {
            Some(scanned) => scanned.height + 1,
            None => self.lowest_start_height(),
        };
        let keys: Vec<_> = self.watches.keys().copied().collect();
        let scripts = self.scripts_of(&keys);
        for height in next..=tip.height {
            let Some(header) = source.header(height).await? else {
                return Ok(false);
            };
            if let Some(prev) = height.checked_sub(1).and_then(|h| self.blocks.get(&h))
                && prev.block.hash != header.prev_hash
            {
                return Ok(false);
            }
            if !scripts.is_empty() {
                let txs = source.block_txs(header.block, &scripts).await?;
                self.apply_block(header.block, &txs, None);
            }
            self.blocks.insert(height, header);
            report.connected.push(header.block);
        }
        Ok(true)
    }

    fn lowest_start_height(&self) -> u32 {
        self.watches
            .values()
            .map(|entry| entry.watch.start_height)
            .chain([self.base_height])
            .min()
            .unwrap_or(self.base_height)
    }

    fn scripts_of(&self, keys: &[WatchKey]) -> Vec<ScriptBuf> {
        let scripts: BTreeSet<_> = keys
            .iter()
            .filter_map(|key| self.watches.get(key))
            .map(|entry| entry.watch.script_pubkey.clone())
            .collect();
        scripts.into_iter().collect()
    }

    /// Records the facts `txs` of `block` give, for `only` the given watches or for all.
    fn apply_block(&mut self, block: BlockRef, txs: &[Transaction], only: Option<&[WatchKey]>) {
        for tx in txs {
            let txid = tx.compute_txid();
            // Copied only for a watched tx: most txs of a full block match no watch.
            let mut shared = None;
            let keys = std::iter::once(WatchKey::Txid(txid)).chain(
                tx.input
                    .iter()
                    .map(|input| WatchKey::Outpoint(input.previous_output)),
            );
            for key in keys {
                if only.is_some_and(|only| !only.contains(&key)) {
                    continue;
                }
                if let Some(entry) = self.watches.get_mut(&key)
                    && block.height >= entry.watch.start_height
                {
                    debug!(?key, %txid, height = block.height, "Watched tx or spend seen.");
                    entry.fact = Some(SpendFact {
                        tx: Arc::clone(shared.get_or_insert_with(|| Arc::new(tx.clone()))),
                        txid,
                        block,
                    });
                }
            }
        }
    }

    fn retire_final(&mut self, report: &mut SyncReport) {
        let Some(tip) = self.scanned_tip() else {
            return;
        };
        let final_keys: Vec<_> = self
            .watches
            .iter()
            .filter(|(_, entry)| {
                entry.fact.as_ref().is_some_and(|fact| {
                    tip.height.saturating_sub(fact.block.height) + 1 >= self.final_depth
                })
            })
            .map(|(key, _)| *key)
            .collect();
        for key in final_keys {
            if let Some(WatchEntry {
                watch,
                fact: Some(fact),
            }) = self.watches.remove(&key)
            {
                self.retired.insert(key, (watch, fact));
                report.finalised.push(key);
            }
        }
    }
}

#[cfg(test)]
mod tests;
