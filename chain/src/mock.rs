//! An in-memory chain with a mempool, for tests of the watcher and the daemon's engine (TC-01).
//! It implements [`ChainSource`] and [`Broadcaster`], so it stands in for a real backend; tests
//! drive it by mining, evicting, replacing and reorganising.
//!
//! Validation is limited to what the watcher's sad paths need: a tx conflicts with a tx that
//! spends the same input, and a tx whose inputs a confirmed tx already spent is refused. Scripts,
//! amounts and locks are not checked.

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard};

use bdk_wallet::bitcoin::hashes::{Hash as _, sha256d};
use bdk_wallet::bitcoin::{BlockHash, FeeRate, OutPoint, ScriptBuf, Transaction, Txid};

use crate::ChainApiError;
use crate::observe::{
    BlockRef, BoxFuture, BroadcastOutcome, Broadcaster, ChainSource, HeaderRef, Submission,
};

struct MockBlock {
    header: HeaderRef,
    txs: Vec<Transaction>,
}

#[derive(Default)]
struct State {
    blocks: Vec<MockBlock>,
    mempool: Vec<Transaction>,
    /// Makes blocks at the same height on different branches differ.
    nonce: u64,
    submissions: Vec<Submission>,
    refuse_packages: bool,
    relay_floor: Option<FeeRate>,
    /// While set, every submission answers this and changes nothing.
    scripted_outcome: Option<BroadcastOutcome>,
    /// Txs that pay too little to be accepted on their own, only in a package with their child.
    below_floor: BTreeSet<Txid>,
}

pub struct MockChain {
    state: Mutex<State>,
}

impl Default for MockChain {
    fn default() -> Self {
        Self::new()
    }
}

impl MockChain {
    /// A chain of one (genesis) block and an empty mempool.
    pub fn new() -> Self {
        let chain = Self {
            state: Mutex::new(State::default()),
        };
        chain.state().push_block(vec![]);
        chain
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // A test that panicked while holding the lock has already failed.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn tip(&self) -> BlockRef {
        self.state().tip()
    }

    /// Mines a block with every mempool tx.
    pub fn mine(&self) -> BlockRef {
        let mut state = self.state();
        let txs = std::mem::take(&mut state.mempool);
        state.push_block(txs)
    }

    pub fn mine_blocks(&self, count: u32) -> BlockRef {
        let mut tip = self.tip();
        for _ in 0..count {
            tip = self.mine();
        }
        tip
    }

    /// Mines a block with exactly `txs`, as a miner that never saw the mempool would. Mempool
    /// txs that conflict with them are dropped.
    pub fn mine_with(&self, txs: Vec<Transaction>) -> BlockRef {
        let mut state = self.state();
        let spent: BTreeSet<OutPoint> = txs.iter().flat_map(inputs).collect();
        let mined: BTreeSet<Txid> = txs.iter().map(Transaction::compute_txid).collect();
        state.mempool.retain(|tx| {
            !mined.contains(&tx.compute_txid()) && inputs(tx).all(|o| !spent.contains(&o))
        });
        state.push_block(txs)
    }

    /// Disconnects the top `depth` blocks. Their txs go back to the mempool, as in Bitcoin Core.
    pub fn disconnect(&self, depth: u32) {
        let mut state = self.state();
        for _ in 0..depth {
            if state.blocks.len() <= 1 {
                break;
            }
            if let Some(block) = state.blocks.pop() {
                let mut txs = block.txs;
                txs.append(&mut state.mempool);
                state.mempool = txs;
            }
        }
    }

    /// Removes `txid` from the mempool, as an eviction or a node restart would.
    pub fn evict(&self, txid: Txid) -> bool {
        let mut state = self.state();
        let before = state.mempool.len();
        state.mempool.retain(|tx| tx.compute_txid() != txid);
        state.mempool.len() < before
    }

    pub fn in_mempool(&self, txid: Txid) -> bool {
        self.state()
            .mempool
            .iter()
            .any(|tx| tx.compute_txid() == txid)
    }

    /// The height of the block that confirms `txid` on the best chain.
    pub fn confirmation_height(&self, txid: Txid) -> Option<u32> {
        self.state().confirmation_height(txid)
    }

    /// Every submission so far, in order.
    pub fn submissions(&self) -> Vec<Submission> {
        self.state().submissions.clone()
    }

    pub fn set_refuse_packages(&self, refuse: bool) {
        self.state().refuse_packages = refuse;
    }

    pub fn set_relay_floor(&self, floor: Option<FeeRate>) {
        self.state().relay_floor = floor;
    }

    /// Makes `txid` pay too little to enter the mempool on its own: alone it answers
    /// [`BroadcastOutcome::FeeTooLow`], in a package with a child it is accepted.
    pub fn set_below_floor(&self, txid: Txid) {
        self.state().below_floor.insert(txid);
    }

    /// Makes every submission answer `outcome` without changing the mempool, or clears that.
    pub fn script_outcome(&self, outcome: Option<BroadcastOutcome>) {
        self.state().scripted_outcome = outcome;
    }
}

fn inputs(tx: &Transaction) -> impl Iterator<Item = OutPoint> + '_ {
    tx.input.iter().map(|input| input.previous_output)
}

impl State {
    fn tip(&self) -> BlockRef {
        self.blocks
            .last()
            .map(|block| block.header.block)
            .expect("the mock chain always has its genesis block")
    }

    fn push_block(&mut self, txs: Vec<Transaction>) -> BlockRef {
        self.nonce += 1;
        let height = u32::try_from(self.blocks.len()).expect("a test chain stays short");
        let prev_hash = self
            .blocks
            .last()
            .map_or_else(BlockHash::all_zeros, |b| b.header.block.hash);
        let mut preimage = prev_hash.to_byte_array().to_vec();
        preimage.extend(self.nonce.to_le_bytes());
        let hash = BlockHash::from_byte_array(sha256d::Hash::hash(&preimage).to_byte_array());
        let block = BlockRef { height, hash };
        self.blocks.push(MockBlock {
            header: HeaderRef { block, prev_hash },
            txs,
        });
        block
    }

    fn confirmation_height(&self, txid: Txid) -> Option<u32> {
        self.blocks
            .iter()
            .find(|block| block.txs.iter().any(|tx| tx.compute_txid() == txid))
            .map(|block| block.header.block.height)
    }

    fn spent_on_chain(&self, outpoint: OutPoint) -> bool {
        self.blocks
            .iter()
            .flat_map(|block| &block.txs)
            .any(|tx| inputs(tx).any(|o| o == outpoint))
    }

    /// What [`Self::submit_one`] would answer, without taking the tx.
    fn submit_one_checked(&mut self, tx: &Transaction) -> BroadcastOutcome {
        let before = self.mempool.len();
        let outcome = self.submit_one(tx);
        self.mempool.truncate(before);
        outcome
    }

    fn submit_one(&mut self, tx: &Transaction) -> BroadcastOutcome {
        let txid = tx.compute_txid();
        if self.confirmation_height(txid).is_some() {
            return BroadcastOutcome::AlreadyConfirmed;
        }
        if self.mempool.iter().any(|t| t.compute_txid() == txid) {
            return BroadcastOutcome::AlreadyInMempool;
        }
        if inputs(tx).any(|o| self.spent_on_chain(o)) {
            return BroadcastOutcome::MissingInputs;
        }
        if self
            .mempool
            .iter()
            .any(|t| inputs(t).any(|o| inputs(tx).any(|p| p == o)))
        {
            return BroadcastOutcome::Conflict;
        }
        self.mempool.push(tx.clone());
        BroadcastOutcome::Accepted
    }
}

impl ChainSource for MockChain {
    fn tip(&self) -> BoxFuture<'_, Result<BlockRef, ChainApiError>> {
        let tip = Self::tip(self);
        Box::pin(async move { Ok(tip) })
    }

    fn header(&self, height: u32) -> BoxFuture<'_, Result<Option<HeaderRef>, ChainApiError>> {
        let header = usize::try_from(height)
            .ok()
            .and_then(|h| self.state().blocks.get(h).map(|b| b.header));
        Box::pin(async move { Ok(header) })
    }

    fn block_txs<'a>(
        &'a self,
        block: BlockRef,
        _scripts: &'a [ScriptBuf],
    ) -> BoxFuture<'a, Result<Vec<Transaction>, ChainApiError>> {
        let txs = usize::try_from(block.height).ok().and_then(|h| {
            self.state()
                .blocks
                .get(h)
                .filter(|b| b.header.block == block)
                .map(|b| b.txs.clone())
        });
        Box::pin(async move {
            txs.ok_or_else(|| {
                ChainApiError::backend(std::io::Error::other("block not on the best chain"))
            })
        })
    }
}

impl Broadcaster for MockChain {
    fn submit<'a>(&'a self, submission: &'a Submission) -> BoxFuture<'a, BroadcastOutcome> {
        let outcome = {
            let mut state = self.state();
            state.submissions.push(submission.clone());
            if let Some(outcome) = state.scripted_outcome.clone() {
                outcome
            } else {
                match submission {
                    Submission::Single(tx) if state.below_floor.contains(&tx.compute_txid()) => {
                        match state.submit_one_checked(tx) {
                            BroadcastOutcome::Accepted => BroadcastOutcome::FeeTooLow,
                            other => other,
                        }
                    }
                    Submission::Single(tx) => state.submit_one(tx),
                    Submission::Package { .. } if state.refuse_packages => {
                        BroadcastOutcome::PackagesUnsupported
                    }
                    Submission::Package { parent, child } => match state.submit_one(parent) {
                        outcome @ (BroadcastOutcome::Accepted
                        | BroadcastOutcome::AlreadyInMempool) => match state.submit_one(child) {
                            BroadcastOutcome::Accepted | BroadcastOutcome::AlreadyInMempool => {
                                outcome
                            }
                            other => other,
                        },
                        other => other,
                    },
                }
            }
        };
        Box::pin(async move { outcome })
    }

    fn supports_packages(&self) -> bool {
        !self.state().refuse_packages
    }

    fn relay_floor(&self) -> BoxFuture<'_, Option<FeeRate>> {
        let floor = self.state().relay_floor;
        Box::pin(async move { floor })
    }
}
