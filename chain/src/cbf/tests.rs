//! The compact block filter source against a recorded chain: blocks with real BIP158 filters, fed
//! to the cache as the node's events would be (ADR-0005 D3 (a), (c), D4, D6; INV-0005-08, -19).

use std::collections::BTreeMap;

use bdk_wallet::bitcoin::absolute::LockTime;
use bdk_wallet::bitcoin::block::Version as BlockVersion;
use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    Amount, CompactTarget, OutPoint, Sequence, TxIn, TxMerkleNode, TxOut, Witness,
};

use super::*;
use crate::observe::{ChainWatcher, Watch, WatchFact, WatchKey};

const FINAL_DEPTH: u32 = 6;
/// A wait that a test lets run out.
const SHORT_WAIT: Duration = Duration::from_millis(50);
/// A wait that never runs out in a test, however loaded the machine: the test orders the events
/// it waits for, and this only bounds a failure.
const LONG_WAIT: Duration = Duration::from_secs(10);

fn script(marker: u8) -> ScriptBuf {
    // A P2TR-like output script, unique per marker.
    let mut bytes = vec![0x51, 0x20];
    bytes.extend([marker; 32]);
    ScriptBuf::from_bytes(bytes)
}

fn tx(spends: &[OutPoint], pays: &[ScriptBuf], witness: &[u8]) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: spends
            .iter()
            .map(|&previous_output| TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&[witness]),
            })
            .collect(),
        output: pays
            .iter()
            .map(|script_pubkey| TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: script_pubkey.clone(),
            })
            .collect(),
    }
}

/// A block on `prev` at `height` with a coinbase that commits to the witnesses of `txs`.
fn block(prev: BlockHash, height: u32, branch: u8, txs: Vec<Transaction>) -> Block {
    let coinbase = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(
                [height.to_le_bytes().as_slice(), &[branch]].concat(),
            ),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[[0u8; 32]]),
        }],
        output: vec![],
    };
    let mut block = Block {
        header: Header {
            version: BlockVersion::TWO,
            prev_blockhash: prev,
            merkle_root: TxMerkleNode::all_zeros(),
            time: height,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: u32::from(branch),
        },
        txdata: [vec![coinbase], txs].concat(),
    };
    let witness_root = block.witness_root().expect("a coinbase");
    let commitment = Block::compute_witness_commitment(&witness_root, &[0u8; 32]);
    let mut commitment_script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    commitment_script.extend(commitment.to_byte_array());
    block.txdata[0].output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(commitment_script),
    });
    block.header.merkle_root = block.compute_merkle_root().expect("txs");
    block
}

#[derive(Default)]
struct Recorded {
    /// The best chain above the checkpoint at height 0, by height.
    blocks: BTreeMap<u32, Block>,
    /// The script of every output a filter may need, made by a block or given as funding.
    coins: BTreeMap<OutPoint, ScriptBuf>,
    fetched: Vec<BlockHash>,
    rescans: Vec<u32>,
    submissions: Vec<(Transaction, Option<Transaction>)>,
    /// Whether a peer fetches what is submitted, and, if set, not before it is let through.
    peers_fetch: bool,
    /// The node fails every submission.
    submits_fail: bool,
    fetches_held: Option<watch::Receiver<bool>>,
    /// A block sent in place of the one asked for.
    tampered: Option<Block>,
    /// No peer sends the blocks asked for.
    withheld: bool,
    /// If set, a block asked for comes only once it is let through.
    blocks_held: Option<watch::Receiver<bool>>,
    starts: u32,
}

/// A recorded chain behind the [`Node`] trait. The test hands its filters to the cache.
#[derive(Clone, Default)]
struct RecordedNode(Arc<Mutex<Recorded>>);

impl RecordedNode {
    fn state(&self) -> MutexGuard<'_, Recorded> {
        lock(&self.0)
    }
}

impl Node for RecordedNode {
    fn ensure_running(&self) {
        self.state().starts += 1;
    }

    fn header(&self, height: u32) -> BoxFuture<'_, Result<Option<Header>, ChainApiError>> {
        let header = self.state().blocks.get(&height).map(|b| b.header);
        Box::pin(async move { Ok(header) })
    }

    fn block(&self, hash: BlockHash) -> BoxFuture<'static, Result<Block, ChainApiError>> {
        let mut state = self.state();
        state.fetched.push(hash);
        if state.withheld {
            return Box::pin(std::future::pending());
        }
        let block = state.tampered.clone().or_else(|| {
            state
                .blocks
                .values()
                .find(|b| b.block_hash() == hash)
                .cloned()
        });
        let held = state.blocks_held.clone();
        Box::pin(async move {
            if let Some(mut held) = held {
                held.wait_for(|released| *released)
                    .await
                    .map_err(|_| backend_error("the test ended"))?;
            }
            block.ok_or_else(|| backend_error("unknown block"))
        })
    }

    fn submit(
        &self,
        parent: Transaction,
        child: Option<Transaction>,
    ) -> BoxFuture<'static, Result<(), ChainApiError>> {
        let mut state = self.state();
        state.submissions.push((parent, child));
        let (fetch, held, fails) = (
            state.peers_fetch,
            state.fetches_held.clone(),
            state.submits_fail,
        );
        Box::pin(async move {
            if fails {
                return Err(backend_error("the node failed"));
            }
            if !fetch {
                return std::future::pending().await;
            }
            if let Some(mut held) = held {
                held.wait_for(|released| *released)
                    .await
                    .map_err(|_| backend_error("the test ended"))?;
            }
            Ok(())
        })
    }

    fn relay_floor(&self) -> BoxFuture<'_, Result<FeeRate, ChainApiError>> {
        Box::pin(async { Ok(FeeRate::from_sat_per_vb_u32(3)) })
    }

    fn rescan_from(&self, height: u32) {
        self.state().rescans.push(height);
    }
}

struct Harness {
    node: RecordedNode,
    chain: CbfChain,
    generation: u64,
}

impl Harness {
    /// With relay and read waits that never run out.
    fn new(keep: u32) -> Self {
        Self::with_waits(keep, LONG_WAIT, LONG_WAIT)
    }

    fn with_waits(keep: u32, relay_wait: Duration, read_wait: Duration) -> Self {
        let node = RecordedNode::default();
        let cache = Arc::new(Mutex::new(FilterCache::new(keep)));
        let generation = lock(&cache).restart();
        let waits = (relay_wait, read_wait);
        let chain = CbfChain::with_node(Box::new(node.clone()), cache, 0, waits);
        Self {
            node,
            chain,
            generation,
        }
    }

    fn cache(&self) -> MutexGuard<'_, FilterCache> {
        lock(&self.chain.0.cache)
    }

    /// Peers fetch what is submitted only once the returned sender says `true`.
    fn hold_fetches(&self) -> watch::Sender<bool> {
        let (release, held) = watch::channel(false);
        let mut state = self.node.state();
        state.peers_fetch = true;
        state.fetches_held = Some(held);
        release
    }

    fn tip_hash(&self) -> BlockHash {
        self.node
            .state()
            .blocks
            .last_key_value()
            .map_or_else(BlockHash::all_zeros, |(_, b)| b.block_hash())
    }

    /// Mines `txs` on the best chain and records the outputs they create.
    fn mine(&self, txs: Vec<Transaction>) -> BlockRef {
        self.mine_on(self.tip_hash(), 0, txs)
    }

    fn mine_on(&self, prev: BlockHash, branch: u8, txs: Vec<Transaction>) -> BlockRef {
        let mut state = self.node.state();
        let height = state
            .blocks
            .iter()
            .find(|(_, b)| b.block_hash() == prev)
            .map_or(1, |(h, _)| h + 1);
        let block = block(prev, height, branch, txs);
        for tx in &block.txdata {
            let txid = tx.compute_txid();
            for (vout, output) in (0..).zip(&tx.output) {
                state
                    .coins
                    .insert(OutPoint::new(txid, vout), output.script_pubkey.clone());
            }
        }
        state.blocks.split_off(&height);
        let hash = block.block_hash();
        state.blocks.insert(height, block);
        BlockRef { height, hash }
    }

    /// The node's filter of the block at `height`, as BIP158 builds it.
    fn filter(&self, height: u32) -> (BlockHash, BlockFilter) {
        let state = self.node.state();
        let block = &state.blocks[&height];
        let filter = BlockFilter::new_script_filter(block, |outpoint| {
            state
                .coins
                .get(outpoint)
                .cloned()
                .ok_or(bdk_wallet::bitcoin::bip158::Error::UtxoMissing(*outpoint))
        })
        .expect("every spent coin is known");
        (block.block_hash(), filter)
    }

    /// Emits the filters of `heights` and then the synced tip, as the node does.
    fn emit(&self, heights: impl IntoIterator<Item = u32>) {
        for height in heights {
            let (hash, filter) = self.filter(height);
            self.cache()
                .on_filter(self.generation, height, hash, filter);
        }
        let tip = {
            let state = self.node.state();
            let (height, block) = state.blocks.last_key_value().expect("a block");
            BlockRef {
                height: *height,
                hash: block.block_hash(),
            }
        };
        self.cache().on_synced(self.generation, tip);
    }

    fn emit_all(&self) {
        let heights: Vec<_> = self.node.state().blocks.keys().copied().collect();
        self.emit(heights);
    }

    fn fund(&self, marker: u8, script_pubkey: &ScriptBuf) -> OutPoint {
        let coin = OutPoint::new(Txid::from_byte_array([marker; 32]), 0);
        self.node.state().coins.insert(coin, script_pubkey.clone());
        coin
    }
}

fn watch(script_pubkey: &ScriptBuf, start_height: u32) -> Watch {
    Watch {
        script_pubkey: script_pubkey.clone(),
        start_height,
    }
}

fn seen(watcher: &ChainWatcher, key: WatchKey) -> Option<(Arc<Transaction>, BlockRef)> {
    match watcher.fact(&key)? {
        WatchFact::Seen(fact) => Some((fact.tx, fact.block)),
        WatchFact::Unseen | WatchFact::Final(_) => None,
    }
}

#[tokio::test]
async fn a_spend_of_a_watched_script_is_found_by_its_filter_and_only_that_block_is_fetched() {
    // INV-0005-19: the spending block pays no watched script; its filter lists the script it
    // spends, and only matching blocks are fetched, with the spend's witness intact.
    let h = Harness::new(FILTER_KEEP);
    let sp = script(1);
    let coin = h.fund(1, &sp);
    let funding = h.fund(2, &script(2));
    h.mine(vec![tx(&[funding], &[script(3)], &[7; 64])]);
    h.emit_all();
    let mut watcher = ChainWatcher::new(h.chain.base_height(), FINAL_DEPTH);
    let key = WatchKey::Outpoint(coin);
    watcher.watch(key, &watch(&sp, 1));
    watcher.sync(&h.chain).await.unwrap();
    assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen));

    let spend = tx(&[coin], &[script(4)], &[9; 64]);
    let block = h.mine(vec![spend.clone()]);
    h.mine(vec![]);
    h.emit([2, 3]);
    watcher.sync(&h.chain).await.unwrap();
    let (found, at) = seen(&watcher, key).expect("the spend is seen");
    assert_eq!(*found, spend, "the spending tx with its witness");
    assert_eq!(at, block);
    assert_eq!(
        h.node.state().fetched,
        vec![block.hash],
        "no other block fetched"
    );
}

#[tokio::test]
async fn a_fact_moves_with_a_reorg_and_is_final_at_six_blocks() {
    // INV-0005-08 on this source: a reorg drops the filters of the old branch and the synced tip,
    // the new branch decides, and the watch retires at the final depth.
    let h = Harness::new(FILTER_KEEP);
    let sp = script(1);
    let coin = h.fund(1, &sp);
    let fork = h.mine(vec![]);
    let spend = tx(&[coin], &[script(4)], &[9; 64]);
    let old = h.mine(vec![spend.clone()]);
    h.emit_all();
    let mut watcher = ChainWatcher::new(h.chain.base_height(), FINAL_DEPTH);
    let key = WatchKey::Outpoint(coin);
    watcher.watch(key, &watch(&sp, 1));
    watcher.sync(&h.chain).await.unwrap();
    assert_eq!(seen(&watcher, key).map(|(_, b)| b), Some(old));

    // The other branch is longer and has the spend one block higher.
    h.cache().on_reorg(h.generation, [old.height]);
    assert!(
        watcher.sync(&h.chain).await.is_err(),
        "nothing synced until the new branch's filters are in"
    );
    assert_eq!(seen(&watcher, key).map(|(_, b)| b), Some(old));
    let other = h.mine_on(fork.hash, 1, vec![]);
    let new = h.mine_on(other.hash, 1, vec![spend]);
    h.emit([other.height, new.height]);
    let report = watcher.sync(&h.chain).await.unwrap();
    assert_eq!(report.disconnected, vec![old]);
    assert_eq!(seen(&watcher, key).map(|(_, b)| b), Some(new));

    for _ in 0..FINAL_DEPTH - 2 {
        h.mine(vec![]);
    }
    h.emit(new.height + 1..=new.height + FINAL_DEPTH - 2);
    assert_eq!(watcher.sync(&h.chain).await.unwrap().finalised, vec![]);
    let tip = h.mine(vec![]);
    h.emit([tip.height]);
    assert_eq!(watcher.sync(&h.chain).await.unwrap().finalised, vec![key]);
}

#[tokio::test]
async fn a_reorg_that_drops_the_spend_arms_the_watch_again() {
    // INV-0005-08 on this source: the branch that wins holds no spend, so the fact goes, and the
    // watch finds the spend once a block holds it again.
    let h = Harness::new(FILTER_KEEP);
    let sp = script(1);
    let coin = h.fund(1, &sp);
    let fork = h.mine(vec![]);
    let spend = tx(&[coin], &[script(4)], &[9; 64]);
    let old = h.mine(vec![spend.clone()]);
    h.emit_all();
    let mut watcher = ChainWatcher::new(h.chain.base_height(), FINAL_DEPTH);
    let key = WatchKey::Outpoint(coin);
    watcher.watch(key, &watch(&sp, 1));
    watcher.sync(&h.chain).await.unwrap();
    assert_eq!(seen(&watcher, key).map(|(_, b)| b), Some(old));

    h.cache().on_reorg(h.generation, [old.height]);
    let other = h.mine_on(fork.hash, 1, vec![]);
    let above = h.mine_on(other.hash, 1, vec![]);
    h.emit([other.height, above.height]);
    let report = watcher.sync(&h.chain).await.unwrap();
    assert_eq!(report.disconnected, vec![old]);
    assert_eq!(
        watcher.fact(&key),
        Some(WatchFact::Unseen),
        "the spend is gone"
    );

    let again = h.mine(vec![spend]);
    h.emit([again.height]);
    watcher.sync(&h.chain).await.unwrap();
    assert_eq!(seen(&watcher, key).map(|(_, b)| b), Some(again));
}

#[tokio::test]
async fn a_filter_gone_from_the_cache_is_asked_for_once_and_no_fact_is_derived_past_it() {
    // D3 (c): a watch armed below the kept filters gets them emitted again; until then the scan
    // stops below them.
    let h = Harness::new(2);
    let sp = script(1);
    let coin = h.fund(1, &sp);
    let spend = tx(&[coin], &[script(4)], &[9; 64]);
    h.mine(vec![]);
    let at = h.mine(vec![spend]);
    for _ in 0..6 {
        h.mine(vec![]);
    }
    h.emit_all();
    assert_eq!(h.cache().filters.len(), 3, "the tip and two below it");

    let mut watcher = ChainWatcher::new(h.chain.base_height(), FINAL_DEPTH);
    let key = WatchKey::Outpoint(coin);
    watcher.watch(key, &watch(&sp, 1));
    assert!(watcher.sync(&h.chain).await.is_err());
    assert!(watcher.sync(&h.chain).await.is_err());
    assert_eq!(watcher.scanned_tip(), None, "nothing scanned past the gap");
    assert_eq!(
        h.node.state().rescans,
        vec![0],
        "asked once, from above the checkpoint"
    );

    // The node emits them again, and the scan goes on, keeping what it has not read yet.
    h.emit(1..=8);
    watcher.sync(&h.chain).await.unwrap();
    let Some(WatchFact::Final(fact)) = watcher.fact(&key) else {
        panic!("the spend is found, and final at the tip");
    };
    assert_eq!(fact.block, at);
    assert_eq!(h.cache().wanted_from, None);
    assert_eq!(h.cache().filters.len(), 3, "evicted again once read");
}

#[tokio::test]
async fn a_matched_block_below_the_kept_filters_that_a_peer_withholds_needs_no_new_rescan() {
    // A failed fetch keeps the block's filter: each retry would otherwise have the node emit
    // every filter from that block to the tip again.
    let h = Harness::with_waits(2, LONG_WAIT, SHORT_WAIT);
    let sp = script(1);
    let coin = h.fund(1, &sp);
    h.mine(vec![]);
    h.mine(vec![tx(&[coin], &[script(4)], &[9; 64])]);
    for _ in 0..6 {
        h.mine(vec![]);
    }
    h.emit_all();
    let mut watcher = ChainWatcher::new(h.chain.base_height(), FINAL_DEPTH);
    watcher.watch(WatchKey::Outpoint(coin), &watch(&sp, 1));
    assert!(
        watcher.sync(&h.chain).await.is_err(),
        "below the kept filters"
    );
    h.emit(1..=8);
    h.node.state().withheld = true;
    for _ in 0..3 {
        assert!(
            watcher.sync(&h.chain).await.is_err(),
            "the block is withheld"
        );
    }
    assert_eq!(
        watcher.scanned_tip().map(|tip| tip.height),
        Some(1),
        "scanned up to the withheld block"
    );
    assert_eq!(h.node.state().rescans, vec![0], "asked once");
}

#[tokio::test]
async fn a_block_that_comes_after_its_read_gave_up_is_not_downloaded_again() {
    // A peer slower than the read wait: were the block dropped for want of a reader, each sync
    // would download it again and give up again.
    let h = Harness::with_waits(FILTER_KEEP, LONG_WAIT, SHORT_WAIT);
    let sp = script(1);
    let coin = h.fund(1, &sp);
    let spend = tx(&[coin], &[script(4)], &[9; 64]);
    h.mine(vec![spend.clone()]);
    h.emit_all();
    let (release, held) = watch::channel(false);
    h.node.state().blocks_held = Some(held);
    let mut watcher = ChainWatcher::new(h.chain.base_height(), FINAL_DEPTH);
    let key = WatchKey::Outpoint(coin);
    watcher.watch(key, &watch(&sp, 1));
    assert!(watcher.sync(&h.chain).await.is_err(), "the read gave up");

    release.send_replace(true);
    let fetched = async {
        while lock(&h.chain.0.fetching)
            .values()
            .any(|fetch| fetch.borrow().is_none())
        {
            tokio::task::yield_now().await;
        }
    };
    time::timeout(LONG_WAIT, fetched)
        .await
        .expect("the fetch ends without a reader");
    watcher.sync(&h.chain).await.unwrap();
    assert_eq!(
        seen(&watcher, key).map(|(tx, _)| tx.compute_txid()),
        Some(spend.compute_txid())
    );
    assert_eq!(h.node.state().fetched.len(), 1, "downloaded once");
    assert!(lock(&h.chain.0.fetching).is_empty(), "taken by the read");
}

#[tokio::test]
async fn a_rescan_the_node_dropped_is_asked_for_again_after_it_synced() {
    let h = Harness::new(1);
    let sp = script(1);
    for _ in 0..4 {
        h.mine(vec![]);
    }
    h.emit_all();
    let mut watcher = ChainWatcher::new(h.chain.base_height(), FINAL_DEPTH);
    watcher.watch(WatchKey::Outpoint(h.fund(1, &sp)), &watch(&sp, 1));
    assert!(watcher.sync(&h.chain).await.is_err());
    // The node was syncing headers and ignored it: it says it is synced, without filter 1.
    h.emit([]);
    assert!(watcher.sync(&h.chain).await.is_err());
    assert_eq!(h.node.state().rescans, vec![0, 0]);
}

#[tokio::test]
async fn the_tip_is_the_filter_synced_one_and_heights_outside_the_node_are_errors() {
    let h = Harness::new(FILTER_KEEP);
    assert!(h.chain.tip().await.is_err(), "not synced yet");
    let first = h.mine(vec![]);
    h.mine(vec![]);
    h.emit([1]);
    // The node's synced tip is the chain's tip once it emitted every filter.
    let tip = h.chain.tip().await.unwrap();
    assert_eq!(tip.height, 2);
    assert_eq!(
        h.chain.header(1).await.unwrap().map(|header| header.block),
        Some(first)
    );
    assert_eq!(h.chain.header(3).await.unwrap(), None, "above the tip");
    assert!(
        h.chain.header(0).await.is_err(),
        "the checkpoint has no header: an error, never the end of the chain"
    );
    // A gap below the synced tip is no end of the chain either.
    h.node.state().blocks.remove(&1);
    assert!(h.chain.header(1).await.is_err());
    assert_eq!(h.chain.base_height(), 1);
}

#[tokio::test]
async fn a_block_whose_witnesses_or_txs_a_peer_changed_is_refused() {
    let h = Harness::new(FILTER_KEEP);
    let sp = script(1);
    let coin = h.fund(1, &sp);
    let block = h.mine(vec![tx(&[coin], &[script(4)], &[9; 64])]);
    h.emit_all();
    let mut swapped = h.node.state().blocks[&1].clone();
    swapped.txdata[1].input[0].witness = Witness::from_slice(&[[8; 64]]);
    h.node.state().tampered = Some(swapped);
    let scripts = [sp];
    assert!(
        h.chain.block_txs(block, &scripts).await.is_err(),
        "a witness swapped"
    );
    // With the coinbase's reserved value gone too, the block looks like one without segwit txs,
    // which needs no commitment, but its coinbase still has one: the Swap Tx's adaptor
    // signature would be lost.
    let mut stripped = h.node.state().blocks[&1].clone();
    for input in stripped.txdata.iter_mut().flat_map(|tx| &mut tx.input) {
        input.witness = Witness::new();
    }
    h.node.state().tampered = Some(stripped);
    assert!(
        h.chain.block_txs(block, &scripts).await.is_err(),
        "every witness stripped"
    );
    let mut other = h.node.state().blocks[&1].clone();
    other.txdata.truncate(1);
    h.node.state().tampered = Some(other);
    assert!(
        h.chain.block_txs(block, &scripts).await.is_err(),
        "a tx left out"
    );
    h.node.state().tampered = None;
    assert_eq!(h.chain.block_txs(block, &scripts).await.unwrap().len(), 2);
}

#[tokio::test]
async fn an_unknown_script_fetches_every_block_and_none_fetches_nothing() {
    let h = Harness::new(FILTER_KEEP);
    let block = h.mine(vec![]);
    h.emit_all();
    assert_eq!(h.chain.block_txs(block, &[]).await.unwrap(), vec![]);
    assert_eq!(
        h.chain.block_txs(block, &[script(9)]).await.unwrap(),
        vec![],
        "no match"
    );
    assert_eq!(h.node.state().fetched, vec![]);
    let all = h
        .chain
        .block_txs(block, &[script(9), ScriptBuf::new()])
        .await
        .unwrap();
    assert_eq!(all.len(), 1, "the coinbase");
    assert_eq!(h.node.state().fetched, vec![block.hash]);
}

#[tokio::test]
async fn events_of_a_node_that_was_started_again_are_ignored() {
    let h = Harness::new(FILTER_KEEP);
    let block = h.mine(vec![]);
    let (hash, filter) = h.filter(1);
    let newer = h.cache().restart();
    assert_ne!(newer, h.generation);
    h.cache().on_filter(h.generation, 1, hash, filter);
    h.cache().on_synced(h.generation, block);
    assert!(h.cache().filters.is_empty());
    assert!(h.chain.tip().await.is_err());
}

#[tokio::test]
async fn a_node_that_stopped_has_no_tip_until_one_started_again_has_synced() {
    // The node's run ends when no peer is left: its tip no longer moves, and a watcher must not
    // take it for the chain's.
    let h = Harness::new(FILTER_KEEP);
    let block = h.mine(vec![]);
    h.emit_all();
    assert_eq!(h.chain.tip().await.unwrap(), block);
    let stale = h.generation;
    let newer = h.cache().restart();
    h.cache().on_synced(newer, block);
    h.cache().stopped(stale);
    assert_eq!(
        h.chain.tip().await.unwrap(),
        block,
        "an older node's stop is ignored"
    );
    h.cache().stopped(newer);
    assert!(h.chain.tip().await.is_err());
}

/// A read can start the node again before the task that saw the old one stop has told whether
/// it was planned; the planned stop then still counts for the new node until it has synced.
#[test]
fn a_planned_stop_seen_after_the_node_was_started_again_still_reads_as_a_restart() {
    let h = Harness::new(FILTER_KEEP);
    let old = h.generation;
    let newer = h.cache().restart();
    h.cache().stopped(old);
    let stopped_at = Instant::now();
    h.cache().planned_stop(old, stopped_at);
    assert!(h.cache().restarting(stopped_at));
    h.cache().on_synced(newer, h.mine(vec![]));
    assert!(!h.cache().restarting(stopped_at));
}

/// A stop gets the grace only if it came after a stale-tip warning, and the cache says why one
/// that did does not count.
#[test]
fn only_a_stale_tip_stop_gets_the_grace_and_says_why_it_does_not() {
    let h = Harness::new(FILTER_KEEP);
    let tip = h.mine(vec![]);
    h.emit_all();
    let at = Instant::now();
    let generation = h.generation;
    h.cache().stopped(generation);
    assert_eq!(note_stop(&h.chain.0.cache, generation, at, false), None);
    assert!(!h.cache().restarting(at), "no stale-tip warning");
    assert_eq!(
        note_stop(&h.chain.0.cache, generation, at, true),
        Some(StaleStop::Planned)
    );
    assert!(h.cache().restarting(at));

    let again = h.cache().restart();
    h.cache().on_synced(again, tip);
    assert_eq!(
        note_stop(&h.chain.0.cache, generation, at, true),
        Some(StaleStop::Synced)
    );
    h.cache().stopped(again);
    assert_eq!(
        note_stop(&h.chain.0.cache, again, at, true),
        Some(StaleStop::SameTip)
    );
    let newer = h.cache().restart();
    h.cache().stopped(newer);
    assert_eq!(
        note_stop(&h.chain.0.cache, again, at, true),
        Some(StaleStop::Superseded)
    );
}

/// The tip that a stop counts against is the highest any node synced to, so peers that serve a
/// restarted node one block less than they served before, and the next one the block again,
/// gain no grace at either stop.
#[test]
fn a_planned_stop_after_a_restart_onto_a_lower_tip_is_no_restart() {
    let h = Harness::new(FILTER_KEEP);
    let lower = h.mine(vec![]);
    let tip = h.mine(vec![]);
    h.emit_all();
    let stopped_at = Instant::now();
    h.cache().stopped(h.generation);
    h.cache().planned_stop(h.generation, stopped_at);
    assert!(h.cache().restarting(stopped_at), "the first");

    for (synced, what) in [(lower, "one block less"), (tip, "the block again")] {
        let again = h.cache().restart();
        h.cache().on_synced(again, synced);
        h.cache().stopped(again);
        h.cache().planned_stop(again, stopped_at);
        assert!(!h.cache().restarting(stopped_at), "{what}");
    }

    let next = h.cache().restart();
    h.cache().on_synced(next, h.mine(vec![]));
    h.cache().stopped(next);
    h.cache().planned_stop(next, stopped_at);
    assert!(h.cache().restarting(stopped_at), "after a new block");
}

/// A planned note that comes late does not count for a node that stopped on its own since, nor
/// for one two starts later: their stops were not planned.
#[test]
fn a_late_planned_stop_does_not_count_for_a_newer_node_that_stopped_since() {
    let h = Harness::new(FILTER_KEEP);
    let old = h.generation;
    let newer = h.cache().restart();
    h.cache().stopped(old);
    h.cache().stopped(newer);
    let stopped_at = Instant::now();
    h.cache().planned_stop(old, stopped_at);
    assert!(!h.cache().restarting(stopped_at), "the newer node stopped");

    let old = h.cache().generation;
    h.cache().restart();
    h.cache().restart();
    h.cache().stopped(old);
    h.cache().planned_stop(old, stopped_at);
    assert!(!h.cache().restarting(stopped_at), "two starts later");
}

/// A second stale-tip stop with no new block since the first is no planned restart: peers that
/// withhold blocks would make every such stop one, so its reads count as failures again and
/// the stale alert can follow. A new block in between makes the next stop planned again.
#[test]
fn a_planned_stop_at_the_tip_of_the_last_one_is_no_restart() {
    let h = Harness::new(FILTER_KEEP);
    let tip = h.mine(vec![]);
    h.emit_all();
    let stopped_at = Instant::now();
    h.cache().stopped(h.generation);
    h.cache().planned_stop(h.generation, stopped_at);
    assert!(h.cache().restarting(stopped_at), "the first");

    let again = h.cache().restart();
    h.cache().on_synced(again, tip);
    h.cache().stopped(again);
    h.cache().planned_stop(again, stopped_at);
    assert!(!h.cache().restarting(stopped_at), "no new block since");

    let next = h.cache().restart();
    h.cache().on_synced(next, h.mine(vec![]));
    h.cache().stopped(next);
    h.cache().planned_stop(next, stopped_at);
    assert!(h.cache().restarting(stopped_at), "after a new block");
}

#[tokio::test]
async fn a_planned_stop_reads_as_a_restart_until_synced_again_or_past_its_grace() {
    let h = Harness::new(FILTER_KEEP);
    let block = h.mine(vec![]);
    h.emit_all();
    h.cache().stopped(h.generation);
    let stopped_at = Instant::now();
    h.cache().planned_stop(h.generation, stopped_at);
    let read = h.chain.tip().await.expect_err("nothing synced");
    assert!(is_planned_restart(&read), "{read}");
    assert!(h.cache().restarting(stopped_at + PLANNED_RESTART_GRACE / 2));
    assert!(!h.cache().restarting(stopped_at + PLANNED_RESTART_GRACE));

    let newer = h.cache().restart();
    assert!(
        is_planned_restart(&h.chain.tip().await.unwrap_err()),
        "while it syncs"
    );
    h.cache().on_synced(newer, block);
    assert_eq!(h.chain.tip().await.unwrap(), block);
    h.cache().stopped(newer);
    let read = h.chain.tip().await.expect_err("stopped");
    assert!(!is_planned_restart(&read), "{read}");
    assert!(!is_planned_restart(&backend_error("other")));
}

/// A stop counts as planned only if the node failed after warning of a stale tip, and only once
/// the forwarder has seen its last warnings within the wait.
#[tokio::test]
async fn a_stop_is_planned_only_if_it_failed_after_a_stale_tip_warning_seen_in_time() {
    use bdk_kyoto::bip157::tokio::sync::mpsc;
    use bdk_kyoto::bip157::{Info, Warning};

    const WAIT: Duration = Duration::from_millis(200);
    // A forwarder of `warnings` and the signs it notes, with the node's channels held open, as
    // by a node still stopping, if `open`.
    let forwarder = |warnings: Vec<Warning>, open: bool| {
        let (info, info_subscriber) = mpsc::channel(1);
        let (warn, warning_subscriber) = mpsc::channel(8);
        for warning in warnings {
            warn.try_send(warning).unwrap();
        }
        let signs = Arc::new(NodeSigns::default());
        let handle = tokio::spawn(CBFScanner::traces(
            info_subscriber,
            warning_subscriber,
            None,
            Arc::default(),
            Arc::clone(&signs),
        ));
        (handle, signs, open.then_some((info, warn)))
    };
    let failed: Result<(), String> = Err("no reachable peers".to_owned());

    let (handle, signs, _open) = forwarder(vec![Warning::PotentialStaleTip], false);
    assert!(is_planned_stop(&failed, handle, &signs, WAIT).await);

    let (handle, signs, _open) = forwarder(vec![Warning::CouldNotConnect], false);
    assert!(
        !is_planned_stop(&failed, handle, &signs, WAIT).await,
        "no stale tip"
    );

    let (handle, signs, _open) = forwarder(vec![Warning::PotentialStaleTip], false);
    tokio::task::yield_now().await;
    assert!(
        !is_planned_stop(&Ok::<(), String>(()), handle, &signs, WAIT).await,
        "a clean stop"
    );

    let (handle, signs, open) = forwarder(vec![Warning::PotentialStaleTip], true);
    assert!(
        !is_planned_stop(&failed, handle, &signs, WAIT).await,
        "the warnings not all seen"
    );
    drop(open);

    // A node that saw a new tip after the warning rode it out, so its stop is no planned one.
    let signs = NodeSigns::default();
    signs.note(&Warning::PotentialStaleTip);
    signs.note_info(&Info::NewChainHeight(10));
    assert!(
        !is_planned_stop(&failed, tokio::spawn(async {}), &signs, WAIT).await,
        "a new tip after the warning"
    );
}

#[test]
fn a_stopped_node_is_started_again_but_not_within_the_pause_after_its_start() {
    let pause = RESTART_PAUSE;
    let millisecond = Duration::from_millis(1);
    // (running, since its start, started again)
    for (running, since_start, due) in [
        (true, Duration::ZERO, false),
        (true, pause * 100, false),
        (false, Duration::ZERO, false),
        (false, pause.saturating_sub(millisecond), false),
        (false, pause, true),
        (false, pause * 100, true),
    ] {
        assert_eq!(
            is_start_due(running, since_start),
            due,
            "{running} {since_start:?}"
        );
    }
}

#[tokio::test]
async fn the_engine_node_does_not_run_without_a_runtime_of_its_own() {
    // H2: on the ambient runtime the node's peer tasks would outlive it, so without a runtime of
    // its own the node fails closed: its requester is stopped and it is not started again before
    // the restart pause. On this test's runtime a node run as before would still be running at
    // the check, as the test does not yield. Only `is_running` and the build count tell the two
    // apart; the cleared tip is the restart's, which every start does.
    use std::sync::atomic::{AtomicUsize, Ordering};
    static BUILDS: AtomicUsize = AtomicUsize::new(0);
    fn no_runtime(_name: &str) -> std::io::Result<NodeRuntime> {
        BUILDS.fetch_add(1, Ordering::SeqCst);
        Err(std::io::Error::other("no thread left"))
    }
    let cache = Arc::new(Mutex::new(FilterCache::new(FILTER_KEEP)));
    lock(&cache).synced = Some(BlockRef {
        height: 1,
        hash: BlockHash::all_zeros(),
    });
    let node = Bip157Node {
        config: CbfConfig::new(Network::Regtest, vec![]),
        cache: Arc::clone(&cache),
        requester: Mutex::new(None),
        warnings: Arc::default(),
        new_runtime: no_runtime,
    };
    assert!(!node.requester().is_running());
    assert_eq!(lock(&cache).synced, None, "cleared by the restart");
    assert!(!node.requester().is_running());
    assert_eq!(BUILDS.load(Ordering::SeqCst), 1, "started once per pause");
}

#[tokio::test]
async fn a_tx_a_peer_fetched_is_relayed_and_sent_again_without_waiting() {
    // D6 on P2P: the only feedback is a peer's fetch. A tx announced before is announced again
    // at once, whether or not a peer fetched it then.
    let h = Harness::new(FILTER_KEEP);
    h.node.state().peers_fetch = true;
    let single = Submission::Single(tx(&[h.fund(1, &script(1))], &[script(2)], &[1; 64]));
    assert_eq!(h.chain.submit(&single).await, BroadcastOutcome::Relayed);
    h.node.state().peers_fetch = false;
    assert_eq!(h.chain.submit(&single).await, BroadcastOutcome::Relayed);
    assert_eq!(h.node.state().submissions.len(), 2, "announced again");

    let h = Harness::with_waits(FILTER_KEEP, SHORT_WAIT, LONG_WAIT);
    let unwanted = Submission::Single(tx(&[h.fund(2, &script(1))], &[script(2)], &[1; 64]));
    assert!(matches!(
        h.chain.submit(&unwanted).await,
        BroadcastOutcome::Unknown(_)
    ));
    let again = time::timeout(SHORT_WAIT / 2, h.chain.submit(&unwanted)).await;
    assert!(
        matches!(again, Ok(BroadcastOutcome::Unknown(_))),
        "no second wait: {again:?}"
    );
}

#[tokio::test]
async fn a_submission_the_node_failed_is_forgotten_and_waited_for_again() {
    // A node that failed sent nothing, so the next submission is no re-announcement that answers
    // at once: it is announced afresh and waits for its fetch.
    let h = Harness::new(FILTER_KEEP);
    h.node.state().submits_fail = true;
    let single = Submission::Single(tx(&[h.fund(1, &script(1))], &[script(2)], &[1; 64]));
    assert!(matches!(
        h.chain.submit(&single).await,
        BroadcastOutcome::Unknown(_)
    ));
    {
        let mut state = h.node.state();
        state.submits_fail = false;
        state.peers_fetch = true;
    }
    assert_eq!(h.chain.submit(&single).await, BroadcastOutcome::Relayed);
    assert_eq!(h.node.state().submissions.len(), 2);
}

#[tokio::test]
async fn the_broadcaster_takes_packages_and_its_floor_is_the_peers_feefilter() {
    let h = Harness::new(FILTER_KEEP);
    assert!(h.chain.supports_packages());
    assert_eq!(
        h.chain.relay_floor().await,
        Some(FeeRate::from_sat_per_vb_u32(3))
    );
}

#[tokio::test]
async fn a_package_goes_out_whole_and_one_whose_child_does_not_spend_the_parent_not_at_all() {
    let h = Harness::new(FILTER_KEEP);
    h.node.state().peers_fetch = true;
    let parent = tx(&[h.fund(1, &script(1))], &[script(2)], &[1; 64]);
    let child = tx(
        &[OutPoint::new(parent.compute_txid(), 0)],
        &[script(3)],
        &[2; 64],
    );
    let package = Submission::Package {
        parent: parent.clone(),
        child: child.clone(),
    };
    assert_eq!(h.chain.submit(&package).await, BroadcastOutcome::Relayed);
    assert_eq!(
        h.node.state().submissions,
        vec![(parent.clone(), Some(child))]
    );

    let unrelated = Submission::Package {
        parent,
        child: tx(&[h.fund(3, &script(1))], &[script(3)], &[2; 64]),
    };
    assert!(matches!(
        h.chain.submit(&unrelated).await,
        BroadcastOutcome::Unknown(_)
    ));
    assert_eq!(h.node.state().submissions.len(), 1, "nothing sent");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blocking_broadcast_waits_for_the_fetch_within_a_bound() {
    let h = Harness::with_waits(FILTER_KEEP, SHORT_WAIT, LONG_WAIT);
    let tx = tx_with_marker(&h, 1);
    let chain = h.chain.clone();
    let unfetched = tokio::task::block_in_place(|| chain.transaction_broadcast(&tx));
    assert!(unfetched.is_err(), "no peer fetched it");

    let h = Harness::new(FILTER_KEEP);
    h.node.state().peers_fetch = true;
    let other = tx_with_marker(&h, 2);
    let chain = h.chain.clone();
    let fetched = tokio::task::block_in_place(|| chain.transaction_broadcast(&other));
    assert_eq!(fetched.unwrap(), other.compute_txid());
}

#[tokio::test]
async fn a_blocking_broadcast_on_a_current_thread_runtime_fails_at_once() {
    // The submission would wait for this very thread: every call would fail after the wait.
    let h = Harness::new(FILTER_KEEP);
    h.node.state().peers_fetch = true;
    assert!(
        h.chain
            .transaction_broadcast(&tx_with_marker(&h, 1))
            .is_err()
    );
    assert_eq!(h.node.state().submissions.len(), 0, "nothing sent");
}

fn tx_with_marker(h: &Harness, marker: u8) -> Transaction {
    tx(&[h.fund(marker, &script(1))], &[script(2)], &[marker; 64])
}

#[tokio::test]
async fn submissions_of_a_tx_in_flight_wait_for_the_one_fetch() {
    // The engine's outbox and the wallet send a closing tx at the same time; a second
    // announcement would end the wait of the first, and a peer fetches it only once.
    let h = Harness::new(FILTER_KEEP);
    let release = h.hold_fetches();
    let single = Submission::Single(tx_with_marker(&h, 1));
    // `join!` polls both submissions before the release, so both wait when the fetch comes.
    let (first, second, ()) =
        tokio::join!(h.chain.submit(&single), h.chain.submit(&single), async {
            release.send_replace(true);
        });
    assert_eq!(
        (first, second),
        (BroadcastOutcome::Relayed, BroadcastOutcome::Relayed)
    );
    assert_eq!(h.node.state().submissions.len(), 1, "announced once");
}

#[tokio::test]
async fn a_package_and_its_parent_alone_in_flight_wait_for_the_one_fetch() {
    // `bip157` keys a fetch by the parent's wtxid: a second announcement with the same parent
    // would replace the first one's callback and end its wait as a failure.
    let h = Harness::new(FILTER_KEEP);
    let release = h.hold_fetches();
    let parent = tx_with_marker(&h, 1);
    let child = tx(
        &[OutPoint::new(parent.compute_txid(), 0)],
        &[script(3)],
        &[2; 64],
    );
    let single = Submission::Single(parent.clone());
    let package = Submission::Package { parent, child };
    let (alone, with_child, ()) =
        tokio::join!(h.chain.submit(&single), h.chain.submit(&package), async {
            release.send_replace(true);
        });
    assert_eq!(
        (alone, with_child),
        (BroadcastOutcome::Relayed, BroadcastOutcome::Relayed)
    );
    assert_eq!(h.node.state().submissions.len(), 1, "announced once");
    // The package goes out at its next submission, answered by its parent's fetch.
    assert_eq!(h.chain.submit(&package).await, BroadcastOutcome::Relayed);
    assert_eq!(h.node.state().submissions.len(), 2);
}

#[tokio::test]
async fn a_fetch_after_the_wait_still_counts() {
    let h = Harness::with_waits(FILTER_KEEP, SHORT_WAIT, LONG_WAIT);
    let release = h.hold_fetches();
    let single = Submission::Single(tx_with_marker(&h, 1));
    assert!(matches!(
        h.chain.submit(&single).await,
        BroadcastOutcome::Unknown(_)
    ));
    release.send_replace(true);
    let wtxid = single.main_tx().compute_wtxid();
    let fetched = || {
        matches!(
            lock(&h.chain.0.announced).get(&wtxid),
            Some(Announcement::Done(true))
        )
    };
    time::timeout(LONG_WAIT, async {
        while !fetched() {
            time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the fetch is recorded in the background");
    assert_eq!(h.chain.submit(&single).await, BroadcastOutcome::Relayed);
}

#[test]
fn filters_are_kept_bounded_before_the_first_sync() {
    // The node emits every filter from the checkpoint up before it says it is synced.
    let h = Harness::new(3);
    for _ in 0..10 {
        h.mine(vec![]);
    }
    for height in 1..=10 {
        let (hash, filter) = h.filter(height);
        h.cache().on_filter(h.generation, height, hash, filter);
    }
    let kept: Vec<u32> = h.cache().filters.keys().copied().collect();
    assert_eq!(kept, vec![7, 8, 9, 10]);
}

#[test]
fn a_quorum_of_two_peers_is_asked_on_mainnet_only() {
    for (network, required) in [
        (Network::Bitcoin, 2),
        (Network::Testnet4, 1),
        (Network::Signet, 1),
        (Network::Regtest, 1),
    ] {
        let config = CbfConfig::new(network, vec![]);
        assert_eq!(config.required_peers, required, "{network}");
        assert_eq!(config.checkpoint, HashCheckpoint::from_genesis(network));
        assert!(CbfChain::new(config).is_ok(), "{network}");
    }
    // INV-0005-20: a mainnet node does not start below the quorum, whoever built its config.
    let below = CbfConfig {
        required_peers: MAINNET_QUORUM - 1,
        ..CbfConfig::new(Network::Bitcoin, vec![])
    };
    assert!(CbfChain::new(below).is_err());
}

#[tokio::test]
async fn a_withheld_block_is_an_error_after_the_read_wait_and_no_fact_is_derived() {
    // INV-0005-25 with one peer: the scan stops below the block it cannot get.
    let h = Harness::with_waits(FILTER_KEEP, LONG_WAIT, SHORT_WAIT);
    let sp = script(1);
    let coin = h.fund(1, &sp);
    h.mine(vec![tx(&[coin], &[script(4)], &[9; 64])]);
    h.emit_all();
    h.node.state().withheld = true;
    let mut watcher = ChainWatcher::new(h.chain.base_height(), FINAL_DEPTH);
    let key = WatchKey::Outpoint(coin);
    watcher.watch(key, &watch(&sp, 1));
    // Bounded only so that a hang fails the test: the read wait ends the sync.
    let synced = time::timeout(LONG_WAIT, watcher.sync(&h.chain)).await;
    assert!(matches!(synced, Ok(Err(_))), "an error, not a hang");
    assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen));
    assert_eq!(watcher.scanned_tip(), None);
    // `bip157` keeps asking for it: a retry waits for that request rather than adding one.
    assert!(watcher.sync(&h.chain).await.is_err());
    assert_eq!(h.node.state().fetched.len(), 1, "asked of the node once");
}
