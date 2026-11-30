//! The engine on the mock chain (TC-01): the deposit status across reorgs, a conflicted deposit,
//! peer Warning and Swap spends reported with their tx, and the outbox with its fallbacks.

use bdk_wallet::bitcoin::absolute::LockTime;
use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{Amount, Sequence, TxIn, TxOut, Witness};
use chain::mock::MockChain;
use chain::observe::{BlockRef, BoxFuture, HeaderRef};

use super::*;

const TRADE: &str = "trade";

fn tx(spends: &[OutPoint], marker: u64, key_path: bool) -> Transaction {
    let witness = if key_path {
        Witness::from_slice(&[[7u8; 64]])
    } else {
        Witness::new()
    };
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: spends
            .iter()
            .map(|&previous_output| TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: witness.clone(),
            })
            .collect(),
        output: vec![
            TxOut {
                value: Amount::from_sat(marker),
                script_pubkey: ScriptBuf::new(),
            },
            TxOut {
                value: Amount::from_sat(marker + 1),
                script_pubkey: ScriptBuf::new(),
            },
        ],
    }
}

struct Fixture {
    chain: Arc<MockChain>,
    engine: ChainEngine,
    outbox: Arc<MemoryOutbox>,
    deposit: Transaction,
    deposit_input: OutPoint,
    trade: TrackedTrade,
}

fn fixture(me: Party) -> Fixture {
    let chain = Arc::new(MockChain::new());
    let funding = tx(
        &[OutPoint::new(Txid::from_byte_array([1; 32]), 0)],
        1,
        false,
    );
    chain.mine_with(vec![funding.clone()]);
    let deposit_input = OutPoint::new(funding.compute_txid(), 0);
    let deposit = tx(&[deposit_input], 100, false);
    let deposit_txid = deposit.compute_txid();
    let id = |n: u8| Txid::from_byte_array([n; 32]);
    let trade = TrackedTrade {
        me,
        txids: TradeTxids {
            deposit: deposit_txid,
            warning: [id(10), id(11)],
            redirect: [id(20), id(21)],
            claim: [id(30), id(31)],
            custom_payout: None,
        },
        deposit_inputs: vec![deposit_input],
        buyer_payout: OutPoint::new(deposit_txid, 0),
        seller_payout: OutPoint::new(deposit_txid, 1),
        start_height: chain.tip().height,
        scripts: BTreeMap::new(),
    };
    let outbox = Arc::new(MemoryOutbox::default());
    let engine = ChainEngine::new(
        Arc::clone(&chain) as Arc<dyn ChainSource>,
        Arc::clone(&chain) as Arc<dyn Broadcaster>,
        Arc::clone(&outbox) as Arc<dyn Outbox>,
        0,
    );
    Fixture {
        chain,
        engine,
        outbox,
        deposit,
        deposit_input,
        trade,
    }
}

struct Oracle {
    holds_key: bool,
    reveals: bool,
}

impl TradeOracle for Oracle {
    fn holds_seller_payout_key(&self, _: &str) -> bool {
        self.holds_key
    }

    fn reveals_sellers_share(&self, _: &str, _: &Transaction) -> bool {
        self.reveals
    }
}

const NO_KEYS: Oracle = Oracle {
    holds_key: false,
    reveals: false,
};

/// The events of a sync, but for the deposit's own spends of its inputs.
async fn trade_events(f: &Fixture, oracle: &Oracle) -> Vec<TradeEvent> {
    let mut events = f.engine.sync(oracle).await.expect("the mock never fails");
    events.retain(|e| e.spend.class != SpendClass::Deposit);
    events
}

async fn status(f: &Fixture) -> TradeChainStatus {
    f.engine.sync(&NO_KEYS).await.expect("the mock never fails");
    f.engine
        .subscribe(TRADE)
        .borrow()
        .clone()
        .expect("published at the sync")
}

#[tokio::test]
async fn the_deposit_status_counts_confirmations_and_falls_back_on_a_reorg() {
    let f = fixture(Party::Buyer);
    f.engine.track(TRADE, f.trade.clone());
    assert_eq!(*f.engine.subscribe(TRADE).borrow(), None);
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    assert_eq!(
        f.engine.broadcast(entry).await.unwrap(),
        BroadcastOutcome::Accepted
    );
    let s = status(&f).await;
    assert_eq!(
        (s.deposit.confirmations, s.deposit.block_height),
        (0, None),
        "in the mempool is not confirmed"
    );

    let block = f.chain.mine();
    assert_eq!(status(&f).await.deposit.block_height, Some(block.height));
    f.chain.mine_blocks(2);
    assert_eq!(status(&f).await.deposit.confirmations, 3);
    // A reorg of two blocks: the deposit stays, with fewer confirmations.
    f.chain.disconnect(2);
    let s = status(&f).await;
    assert_eq!((s.deposit.confirmations, s.tip_height), (1, block.height));
    // A reorg of the deposit's block: unconfirmed again, and the outbox resubmits it.
    f.chain.disconnect(1);
    f.chain.evict(f.deposit.compute_txid());
    assert_eq!(status(&f).await.deposit.confirmations, 0);
    assert!(f.chain.in_mempool(f.deposit.compute_txid()), "resubmitted");
    f.chain.mine_blocks(FINAL_DEPTH);
    assert_eq!(status(&f).await.deposit.confirmations, FINAL_DEPTH);
    assert_eq!(
        f.outbox.entries(),
        vec![],
        "final: nothing left to resubmit"
    );
}

#[tokio::test]
async fn a_conflicting_spend_of_a_deposit_input_is_an_alert() {
    let f = fixture(Party::Seller);
    f.engine.track(TRADE, f.trade.clone());
    let conflicting = tx(&[f.deposit_input], 5, false);
    f.chain.mine_with(vec![conflicting.clone()]);
    let s = status(&f).await;
    let spend = s.spend(SpendClass::DepositConflicted).expect("classified");
    assert_eq!(spend.txid, conflicting.compute_txid());
    assert_eq!(s.alerts.len(), 1, "{:?}", s.alerts);
    assert_eq!(s.deposit.confirmations, 0);
}

#[tokio::test]
async fn a_peer_warning_is_reported_once_with_its_tx_and_again_after_a_reorg() {
    let mut f = fixture(Party::Buyer);
    let warning = tx(&[f.trade.buyer_payout, f.trade.seller_payout], 50, false);
    f.trade.txids.warning[1] = warning.compute_txid();
    f.engine.track(TRADE, f.trade.clone());
    f.chain.mine_with(vec![f.deposit.clone()]);
    f.chain.mine_with(vec![warning.clone()]);

    let events = trade_events(&f, &NO_KEYS).await;
    let classes: Vec<_> = events.iter().map(|e| e.spend.class).collect();
    // Both payouts are spent by the one Warning Tx.
    assert_eq!(classes, vec![SpendClass::Warning(Party::Seller); 2]);
    assert_eq!(*events[0].spend.tx, warning, "the spending tx is delivered");
    assert_eq!(trade_events(&f, &NO_KEYS).await, vec![]);

    f.chain.disconnect(1);
    assert_eq!(trade_events(&f, &NO_KEYS).await, vec![]);
    let spends = status(&f).await.spends;
    assert_eq!(
        spends.iter().map(|s| s.class).collect::<Vec<_>>(),
        vec![SpendClass::Deposit]
    );
    f.chain.mine();
    assert_eq!(trade_events(&f, &NO_KEYS).await.len(), 2);
}

#[tokio::test]
async fn a_key_path_spend_of_the_sellers_payout_is_the_swap_for_the_buyer_it_reveals_to() {
    let f = fixture(Party::Buyer);
    f.engine.track(TRADE, f.trade.clone());
    let swap = tx(&[f.trade.seller_payout], 60, true);
    f.chain.mine_with(vec![f.deposit.clone()]);
    f.chain.mine_with(vec![swap.clone()]);
    let swap_oracle = Oracle {
        holds_key: false,
        reveals: true,
    };
    let events = trade_events(&f, &swap_oracle).await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].spend.class, SpendClass::Swap);
    assert_eq!(events[0].spend.watched, WatchedOutput::SellerPayout);
    assert_eq!(*events[0].spend.tx, swap);
}

#[tokio::test]
async fn a_tx_is_in_the_outbox_before_it_is_submitted() {
    let f = fixture(Party::Seller);
    f.chain
        .script_outcome(Some(BroadcastOutcome::Unknown("timeout".to_owned())));
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    let outcome = f.engine.broadcast(entry.clone()).await.unwrap();
    assert_eq!(outcome, BroadcastOutcome::Unknown("timeout".to_owned()));
    assert_eq!(
        f.outbox.entries(),
        vec![entry.clone()],
        "kept for resubmission"
    );
    f.chain.script_outcome(None);
    f.engine.sync(&NO_KEYS).await.unwrap();
    assert!(f.chain.in_mempool(f.deposit.compute_txid()));
    // Broadcasting it again is idempotent.
    assert!(f.engine.broadcast(entry).await.unwrap().reached_network());
    assert_eq!(f.outbox.entries().len(), 1);
}

#[tokio::test]
async fn an_invalid_tx_leaves_the_outbox() {
    let f = fixture(Party::Seller);
    f.chain
        .script_outcome(Some(BroadcastOutcome::Invalid("bad sig".to_owned())));
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    f.engine.broadcast(entry).await.unwrap();
    assert_eq!(f.outbox.entries(), vec![]);
}

#[tokio::test]
async fn a_low_fee_parent_goes_out_in_a_package() {
    let f = fixture(Party::Seller);
    f.chain.mine_with(vec![f.deposit.clone()]);
    let parent = tx(&[f.trade.seller_payout], 70, false);
    let child = tx(&[OutPoint::new(parent.compute_txid(), 1)], 71, false);
    f.chain.set_below_floor(parent.compute_txid());
    let package = Submission::Package {
        parent: parent.clone(),
        child: child.clone(),
    };
    let low = Some(FeeRate::from_sat_per_vb_u32(1));
    let outcome = submit_with_fallback(&*f.chain, &package, low).await;
    assert_eq!(outcome, BroadcastOutcome::Accepted);
    assert!(f.chain.in_mempool(parent.compute_txid()));
    assert!(f.chain.in_mempool(child.compute_txid()));
}

#[tokio::test]
async fn a_package_whose_child_lost_its_coin_sends_its_parent_alone() {
    // A coin of the child is spent elsewhere (another daemon on the seed, or a reorg): the
    // parent that pays the floor goes alone instead of waiting on a child that cannot be mined.
    let f = fixture(Party::Seller);
    f.chain.mine_with(vec![f.deposit.clone()]);
    let coin = OutPoint::new(Txid::from_byte_array([9; 32]), 0);
    f.chain.mine_with(vec![tx(&[coin], 72, false)]);
    let parent = tx(&[f.trade.seller_payout], 70, false);
    let child = tx(&[OutPoint::new(parent.compute_txid(), 1), coin], 71, false);
    let package = Submission::Package {
        parent: parent.clone(),
        child: child.clone(),
    };
    f.chain
        .set_relay_floor(Some(FeeRate::from_sat_per_vb_u32(2)));
    let below = Some(FeeRate::from_sat_per_vb_u32(1));
    assert_eq!(
        submit_with_fallback(&*f.chain, &package, below).await,
        BroadcastOutcome::MissingInputs,
        "below the floor only a rebuilt child helps"
    );
    let at_floor = Some(FeeRate::from_sat_per_vb_u32(2));
    let Submitted {
        outcome,
        child_refused,
    } = submit_detailed(&*f.chain, &package, at_floor).await;
    assert!(outcome.reached_network(), "{outcome:?}");
    assert_eq!(child_refused, Some(BroadcastOutcome::MissingInputs));
    assert!(f.chain.in_mempool(parent.compute_txid()));
    assert!(!f.chain.in_mempool(child.compute_txid()));
    assert_eq!(
        f.chain.submissions().last(),
        Some(&Submission::Single(parent))
    );
}

#[tokio::test]
async fn an_invalid_package_keeps_its_parent_queued_alone_until_it_is_invalid_too() {
    let f = fixture(Party::Seller);
    f.engine.track(TRADE, f.trade.clone());
    let parent = tx(&[f.trade.seller_payout], 70, false);
    let child = tx(&[OutPoint::new(parent.compute_txid(), 1)], 71, false);
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Package {
            parent: parent.clone(),
            child: child.clone(),
        },
        parent_fee_rate: None,
        package_fee: None,
    };
    f.chain
        .script_outcome(Some(BroadcastOutcome::Invalid("bad child".to_owned())));
    f.engine.broadcast(entry.clone()).await.unwrap();
    let alone = OutboxEntry {
        submission: Submission::Single(parent.clone()),
        package_fee: None,
        ..entry
    };
    assert_eq!(f.outbox.entries(), vec![alone]);
    // The parent alone is taken at the next sync, and the alert names the dropped child.
    f.chain.script_outcome(None);
    let alerts = status(&f).await.alerts;
    assert!(f.chain.in_mempool(parent.compute_txid()));
    let child_txid = child.compute_txid().to_string();
    assert!(
        alerts
            .iter()
            .any(|a| a.contains(&child_txid) && a.contains("queued alone")),
        "{alerts:?}"
    );

    // A parent the network calls invalid as well leaves.
    f.chain.evict(parent.compute_txid());
    f.chain
        .script_outcome(Some(BroadcastOutcome::Invalid("bad parent".to_owned())));
    f.chain.mine();
    status(&f).await;
    assert_eq!(f.outbox.entries(), vec![]);
}

#[tokio::test]
async fn without_package_relay_a_parent_below_the_floor_is_not_sent_alone() {
    let f = fixture(Party::Seller);
    f.chain.mine_with(vec![f.deposit.clone()]);
    f.chain.set_refuse_packages(true);
    f.chain
        .set_relay_floor(Some(FeeRate::from_sat_per_vb_u32(2)));
    let parent = tx(&[f.trade.seller_payout], 70, false);
    let child = tx(&[OutPoint::new(parent.compute_txid(), 1)], 71, false);
    let package = Submission::Package {
        parent: parent.clone(),
        child: child.clone(),
    };
    let low = Some(FeeRate::from_sat_per_vb_u32(1));
    assert_eq!(
        submit_with_fallback(&*f.chain, &package, low).await,
        BroadcastOutcome::FeeTooLow
    );
    assert_eq!(
        f.chain.submissions(),
        vec![],
        "nothing sent: only a rebuild helps"
    );

    // At the floor, the parent goes first and the child after it.
    let at_floor = Some(FeeRate::from_sat_per_vb_u32(2));
    assert_eq!(
        submit_with_fallback(&*f.chain, &package, at_floor).await,
        BroadcastOutcome::Accepted
    );
    assert_eq!(
        f.chain.submissions(),
        vec![
            Submission::Single(parent.clone()),
            Submission::Single(child)
        ]
    );

    // A replacement child the node refuses while it holds the parent: the parent is taken, the
    // child is not, and that refusal is told apart, as for a refused package.
    let replacement = tx(&[OutPoint::new(parent.compute_txid(), 1)], 72, false);
    let Submitted {
        outcome,
        child_refused,
    } = submit_detailed(
        &*f.chain,
        &Submission::Package {
            parent,
            child: replacement,
        },
        at_floor,
    )
    .await;
    assert_eq!(
        outcome,
        BroadcastOutcome::Conflict,
        "as submit_with_fallback"
    );
    assert_eq!(child_refused, Some(BroadcastOutcome::Conflict));
}

#[tokio::test]
async fn an_outbox_entry_whose_input_another_tx_spent_for_good_is_dropped() {
    let f = fixture(Party::Seller);
    f.engine.track(TRADE, f.trade.clone());
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    f.engine.enqueue(&entry).unwrap();
    assert_eq!(f.chain.submissions(), vec![], "enqueued, not submitted");
    let conflicting = tx(&[f.deposit_input], 5, false);
    f.chain.mine_with(vec![conflicting]);
    f.engine.sync(&NO_KEYS).await.unwrap();
    assert_eq!(
        f.outbox.entries().len(),
        1,
        "resubmitted while the conflict is not final"
    );
    f.chain.mine_blocks(FINAL_DEPTH);
    let alerts = status(&f).await.alerts;
    assert_eq!(f.outbox.entries(), vec![]);
    let lost = format!("tx {} will not be mined", f.deposit.compute_txid());
    assert!(alerts.iter().any(|a| a.starts_with(&lost)), "{alerts:?}");
}

#[tokio::test]
async fn a_dropped_tx_is_alerted_once_and_no_more_once_a_block_holds_it() {
    let f = fixture(Party::Seller);
    f.engine.track(TRADE, f.trade.clone());
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    f.chain
        .script_outcome(Some(BroadcastOutcome::Invalid("bad sig".to_owned())));
    // The client retries the refused tx.
    for _ in 0..2 {
        f.engine.broadcast(entry.clone()).await.unwrap();
    }
    let invalid = |s: &TradeChainStatus| s.alerts.iter().filter(|a| a.contains("invalid")).count();
    assert_eq!(invalid(&status(&f).await), 1);
    // A version with good witnesses, which has the same txid, is mined.
    f.chain.script_outcome(None);
    f.chain.mine_with(vec![f.deposit.clone()]);
    assert_eq!(invalid(&status(&f).await), 0);
}

#[tokio::test]
async fn a_queued_tx_the_peer_got_mined_before_leaves_the_outbox_unsubmitted() {
    // The peer broadcast the shared Custom Payout Tx and it is final; this side queues the same
    // tx later, so the tx's own watch starts above its block.
    let f = fixture(Party::Seller);
    f.engine.track(TRADE, f.trade.clone());
    let custom_payout = tx(&[f.trade.buyer_payout, f.trade.seller_payout], 40, false);
    f.chain.mine_with(vec![f.deposit.clone()]);
    f.chain.mine_with(vec![custom_payout.clone()]);
    f.chain.mine_blocks(FINAL_DEPTH + 1);
    f.engine.sync(&NO_KEYS).await.unwrap();
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(custom_payout),
        parent_fee_rate: None,
        package_fee: None,
    };
    f.engine.enqueue(&entry).unwrap();
    f.chain.mine();
    f.engine.sync(&NO_KEYS).await.unwrap();
    assert_eq!(f.chain.submissions(), vec![], "never submitted again");
    assert_eq!(f.outbox.entries(), vec![], "final: done");
}

#[tokio::test]
async fn a_tx_queued_at_a_tip_that_a_reorg_replaced_is_seen_in_the_block_below_it() {
    // A 2 block reorg puts the queued deposit at the old tip minus one.
    let f = fixture(Party::Seller);
    f.chain.mine_blocks(10);
    f.engine.sync(&NO_KEYS).await.unwrap();
    let queued_at = f.chain.tip().height;
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    f.engine.enqueue(&entry).unwrap();
    f.chain.disconnect(2);
    f.chain.mine_with(vec![f.deposit.clone()]);
    f.chain.mine();
    f.engine.sync(&NO_KEYS).await.unwrap();
    assert_eq!(
        f.chain.confirmation_height(f.deposit.compute_txid()),
        Some(queued_at - 1)
    );
    let fact = f
        .engine
        .scan
        .lock()
        .await
        .watcher
        .fact(&WatchKey::Txid(f.deposit.compute_txid()));
    assert!(matches!(fact, Some(WatchFact::Seen(_))), "{fact:?}");
    assert_eq!(
        f.chain.submissions(),
        vec![],
        "seen in its block: not resubmitted"
    );
}

#[test]
fn watches_start_final_depth_blocks_deep_but_never_below_the_base() {
    let chain = Arc::new(MockChain::new());
    let engine = ChainEngine::new(
        Arc::clone(&chain) as Arc<dyn ChainSource>,
        chain,
        Arc::new(MemoryOutbox::default()),
        100,
    );
    assert_eq!(engine.watch_start(200), 200 - (FINAL_DEPTH - 1));
    assert_eq!(engine.watch_start(102), 100);
    assert_eq!(engine.watch_start(0), 100);
}

/// A chain source that records the lowest height it was asked a header for.
struct Recording {
    chain: Arc<MockChain>,
    lowest_header: Mutex<Option<u32>>,
}

impl ChainSource for Recording {
    fn tip(&self) -> BoxFuture<'_, Result<BlockRef, ChainApiError>> {
        ChainSource::tip(&*self.chain)
    }

    fn header(&self, height: u32) -> BoxFuture<'_, Result<Option<HeaderRef>, ChainApiError>> {
        let mut lowest = self.lowest_header.lock().unwrap();
        *lowest = Some(lowest.map_or(height, |h| h.min(height)));
        self.chain.header(height)
    }

    fn block_txs<'a>(
        &'a self,
        block: BlockRef,
        scripts: &'a [ScriptBuf],
    ) -> BoxFuture<'a, Result<Vec<Transaction>, ChainApiError>> {
        self.chain.block_txs(block, scripts)
    }
}

#[tokio::test]
async fn a_tx_queued_before_the_first_sync_is_not_scanned_for_below_the_base_height() {
    let f = fixture(Party::Seller);
    f.chain.mine_blocks(20);
    let base_height = f.chain.tip().height;
    let source = Arc::new(Recording {
        chain: Arc::clone(&f.chain),
        lowest_header: Mutex::new(None),
    });
    let engine = ChainEngine::new(
        Arc::clone(&source) as Arc<dyn ChainSource>,
        Arc::clone(&f.chain) as Arc<dyn Broadcaster>,
        Arc::new(MemoryOutbox::default()),
        base_height,
    );
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    engine.enqueue(&entry).unwrap();
    engine.sync(&NO_KEYS).await.unwrap();
    assert_eq!(
        *source.lowest_header.lock().unwrap(),
        Some(base_height),
        "no scan from genesis"
    );
}

/// A broadcaster that checks, at every submission, that the tx is in the outbox already.
struct WriteAheadCheck {
    chain: Arc<MockChain>,
    outbox: Arc<MemoryOutbox>,
    submissions: Mutex<u32>,
}

impl Broadcaster for WriteAheadCheck {
    fn submit<'a>(&'a self, submission: &'a Submission) -> BoxFuture<'a, BroadcastOutcome> {
        let txid = submission.main_tx().compute_txid();
        assert!(
            self.outbox.entries().iter().any(|e| e.txid() == txid),
            "{txid} submitted before it was in the outbox"
        );
        *self.submissions.lock().unwrap() += 1;
        self.chain.submit(submission)
    }

    fn supports_packages(&self) -> bool {
        self.chain.supports_packages()
    }

    fn relay_floor(&self) -> BoxFuture<'_, Option<FeeRate>> {
        self.chain.relay_floor()
    }
}

#[tokio::test]
async fn every_submission_finds_its_tx_in_the_outbox_and_each_block_gets_one() {
    // INV-0005-11, and INV-0005-15's once per block.
    let f = fixture(Party::Seller);
    let broadcaster = Arc::new(WriteAheadCheck {
        chain: Arc::clone(&f.chain),
        outbox: Arc::clone(&f.outbox),
        submissions: Mutex::new(0),
    });
    let engine = ChainEngine::new(
        Arc::clone(&f.chain) as Arc<dyn ChainSource>,
        Arc::clone(&broadcaster) as Arc<dyn Broadcaster>,
        Arc::clone(&f.outbox) as Arc<dyn Outbox>,
        0,
    );
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    engine.broadcast(entry).await.unwrap();
    let submissions = || *broadcaster.submissions.lock().unwrap();
    assert_eq!(submissions(), 1);
    engine.sync(&NO_KEYS).await.unwrap();
    engine.sync(&NO_KEYS).await.unwrap();
    assert_eq!(submissions(), 2, "one resubmission at this tip");
    f.chain.evict(f.deposit.compute_txid());
    f.chain.mine();
    engine.sync(&NO_KEYS).await.unwrap();
    engine.sync(&NO_KEYS).await.unwrap();
    assert_eq!(submissions(), 3, "one more for the new block");
    assert!(f.chain.in_mempool(f.deposit.compute_txid()));
}

/// A broadcaster whose submissions never end.
struct Hanging;

impl Broadcaster for Hanging {
    fn submit<'a>(&'a self, _: &'a Submission) -> BoxFuture<'a, BroadcastOutcome> {
        Box::pin(std::future::pending())
    }

    fn supports_packages(&self) -> bool {
        true
    }

    fn relay_floor(&self) -> BoxFuture<'_, Option<FeeRate>> {
        Box::pin(std::future::pending())
    }
}

#[tokio::test]
async fn a_broadcaster_that_never_answers_ends_as_unknown_and_the_next_block_is_processed() {
    // INV-0005-30, the broadcaster part.
    let f = fixture(Party::Seller);
    let engine = ChainEngine::new(
        Arc::clone(&f.chain) as Arc<dyn ChainSource>,
        Arc::new(Hanging),
        Arc::clone(&f.outbox) as Arc<dyn Outbox>,
        0,
    )
    .with_call_timeout(Duration::from_millis(50));
    engine.track(TRADE, f.trade.clone());
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    assert_eq!(
        engine.broadcast(entry.clone()).await.unwrap(),
        BroadcastOutcome::Unknown("timeout".to_owned())
    );
    assert_eq!(
        f.outbox.entries(),
        vec![entry],
        "may be on the network: kept"
    );
    f.chain.mine_with(vec![f.deposit.clone()]);
    engine.sync(&NO_KEYS).await.unwrap();
    let status = engine.subscribe(TRADE).borrow().clone().unwrap();
    assert_eq!(status.deposit.confirmations, 1);
}

/// A broadcaster that answers a submission only once `together` of them wait at the same time.
struct Gathering {
    together: u32,
    waiting: watch::Sender<u32>,
    answered: Mutex<u32>,
}

impl Broadcaster for Gathering {
    fn submit<'a>(&'a self, _: &'a Submission) -> BoxFuture<'a, BroadcastOutcome> {
        Box::pin(async move {
            self.waiting.send_modify(|n| *n += 1);
            let mut waiting = self.waiting.subscribe();
            if waiting.wait_for(|n| *n >= self.together).await.is_err() {
                return BroadcastOutcome::Unknown("gone".to_owned());
            }
            *self.answered.lock().unwrap() += 1;
            BroadcastOutcome::Accepted
        })
    }

    fn supports_packages(&self) -> bool {
        false
    }

    fn relay_floor(&self) -> BoxFuture<'_, Option<FeeRate>> {
        Box::pin(async { None })
    }
}

#[tokio::test]
async fn queued_txs_are_resubmitted_together_not_one_wait_after_another() {
    // A P2P broadcaster waits for each fetch, which never comes for a tx the peers have already:
    // one by one, the queued txs of a restarted daemon would hold the scan for a wait each.
    // (queued, answered once this many wait at once): three in one batch, and nine, of which
    // the last goes out in a second batch.
    let full_batch = u32::try_from(RESUBMIT_CONCURRENCY).unwrap();
    for (queued, together) in [(3, 3), (full_batch + 1, full_batch)] {
        let f = fixture(Party::Seller);
        let broadcaster = Arc::new(Gathering {
            together,
            waiting: watch::Sender::new(0),
            answered: Mutex::new(0),
        });
        let engine = ChainEngine::new(
            Arc::clone(&f.chain) as Arc<dyn ChainSource>,
            Arc::clone(&broadcaster) as Arc<dyn Broadcaster>,
            Arc::clone(&f.outbox) as Arc<dyn Outbox>,
            0,
        )
        .with_call_timeout(Duration::from_secs(1));
        for marker in 0..u8::try_from(queued).unwrap() {
            let spent = OutPoint::new(Txid::from_byte_array([40 + marker; 32]), 0);
            let entry = OutboxEntry {
                trade_id: TRADE.to_owned(),
                submission: Submission::Single(tx(&[spent], 200 + u64::from(marker), false)),
                parent_fee_rate: None,
                package_fee: None,
            };
            engine.enqueue(&entry).unwrap();
        }
        engine.sync(&NO_KEYS).await.unwrap();
        assert_eq!(
            *broadcaster.answered.lock().unwrap(),
            queued,
            "each waited for the others of its batch"
        );
    }
}

/// A broadcaster whose submissions wait until they are let through.
struct Stalled {
    chain: Arc<MockChain>,
    release: tokio::sync::Notify,
}

impl Broadcaster for Stalled {
    fn submit<'a>(&'a self, submission: &'a Submission) -> BoxFuture<'a, BroadcastOutcome> {
        Box::pin(async move {
            self.release.notified().await;
            self.chain.submit(submission).await
        })
    }

    fn supports_packages(&self) -> bool {
        self.chain.supports_packages()
    }

    fn relay_floor(&self) -> BoxFuture<'_, Option<FeeRate>> {
        self.chain.relay_floor()
    }
}

#[tokio::test]
async fn the_status_is_published_before_a_slow_resubmission() {
    let f = fixture(Party::Seller);
    let broadcaster = Arc::new(Stalled {
        chain: Arc::clone(&f.chain),
        release: tokio::sync::Notify::new(),
    });
    let engine = Arc::new(ChainEngine::new(
        Arc::clone(&f.chain) as Arc<dyn ChainSource>,
        Arc::clone(&broadcaster) as Arc<dyn Broadcaster>,
        Arc::clone(&f.outbox) as Arc<dyn Outbox>,
        0,
    ));
    engine.track(TRADE, f.trade.clone());
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    engine.enqueue(&entry).unwrap();
    let mut statuses = engine.subscribe(TRADE);
    let sync = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move { engine.sync(&NO_KEYS).await.map(drop) }
    });
    time::timeout(Duration::from_secs(10), statuses.changed())
        .await
        .expect("published while the resubmission waits")
        .unwrap();
    assert!(!sync.is_finished(), "the resubmission still waits");
    broadcaster.release.notify_one();
    sync.await.unwrap().unwrap();
    assert!(f.chain.in_mempool(f.deposit.compute_txid()));
}

/// A chain source that, while `hang` is set, never answers, and while `restarting` is set
/// reads its tip as a filter node that starts again after a planned stop.
struct Hangable {
    chain: Arc<MockChain>,
    hang: std::sync::atomic::AtomicBool,
    restarting: std::sync::atomic::AtomicBool,
}

impl Hangable {
    fn new(chain: &Arc<MockChain>) -> Self {
        Self {
            chain: Arc::clone(chain),
            hang: std::sync::atomic::AtomicBool::new(false),
            restarting: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn call<'a, T: Send + 'a>(&self, call: BoxFuture<'a, T>) -> BoxFuture<'a, T> {
        if self.hang.load(std::sync::atomic::Ordering::SeqCst) {
            Box::pin(std::future::pending())
        } else {
            call
        }
    }
}

impl ChainSource for Hangable {
    fn tip(&self) -> BoxFuture<'_, Result<BlockRef, ChainApiError>> {
        if self.restarting.load(std::sync::atomic::Ordering::SeqCst) {
            return Box::pin(async { Err(ChainApiError::backend(chain::cbf::PlannedRestart)) });
        }
        self.call(ChainSource::tip(&*self.chain))
    }

    fn header(&self, height: u32) -> BoxFuture<'_, Result<Option<HeaderRef>, ChainApiError>> {
        self.call(self.chain.header(height))
    }

    fn block_txs<'a>(
        &'a self,
        block: BlockRef,
        scripts: &'a [ScriptBuf],
    ) -> BoxFuture<'a, Result<Vec<Transaction>, ChainApiError>> {
        self.call(self.chain.block_txs(block, scripts))
    }
}

#[tokio::test]
async fn a_chain_source_that_never_answers_fails_the_sync_and_the_status_says_it_is_stale() {
    // INV-0005-30, the chain source part, and the driver's stale alert.
    use crate::chain_driver::{ChainDriver, STALE_AFTER_FAILED_SYNCS};
    let f = fixture(Party::Seller);
    let source = Arc::new(Hangable::new(&f.chain));
    let engine = Arc::new(
        ChainEngine::new(
            Arc::clone(&source) as Arc<dyn ChainSource>,
            Arc::clone(&f.chain) as Arc<dyn Broadcaster>,
            Arc::clone(&f.outbox) as Arc<dyn Outbox>,
            0,
        )
        .with_call_timeout(Duration::from_millis(50)),
    );
    engine.track(TRADE, f.trade.clone());
    let driver = ChainDriver {
        engine: Arc::clone(&engine),
        trade_models: Arc::default(),
        trade_wallet: None,
        durable: Arc::default(),
        fee_estimator: Arc::default(),
        memory: crate::chain_driver::DriverMemory::default(),
    };
    let status = || engine.subscribe(TRADE).borrow().clone().unwrap();
    let stale = |s: &TradeChainStatus| s.alerts.iter().any(|a| a == STALE_ALERT);
    let mut failed_syncs = 0;
    driver.tick(&mut failed_syncs).await;
    assert_eq!(failed_syncs, 0);

    source.hang.store(true, std::sync::atomic::Ordering::SeqCst);
    f.chain.mine_with(vec![f.deposit.clone()]);
    assert!(engine.sync(&NO_KEYS).await.is_err(), "timed out");
    for _ in 1..STALE_AFTER_FAILED_SYNCS {
        driver.tick(&mut failed_syncs).await;
        assert!(!stale(&status()));
    }
    driver.tick(&mut failed_syncs).await;
    assert!(stale(&status()), "{:?}", status().alerts);

    source
        .hang
        .store(false, std::sync::atomic::Ordering::SeqCst);
    driver.tick(&mut failed_syncs).await;
    let s = status();
    assert!(!stale(&s), "{:?}", s.alerts);
    assert_eq!(s.deposit.confirmations, 1, "up to date again");
}

#[tokio::test]
async fn a_planned_restart_of_the_filter_node_is_no_failed_sync_and_no_stale_alert() {
    use std::sync::atomic::Ordering::SeqCst;

    use crate::chain_driver::{ChainDriver, STALE_AFTER_FAILED_SYNCS};
    let f = fixture(Party::Seller);
    let source = Arc::new(Hangable::new(&f.chain));
    let engine = Arc::new(
        ChainEngine::new(
            Arc::clone(&source) as Arc<dyn ChainSource>,
            Arc::clone(&f.chain) as Arc<dyn Broadcaster>,
            Arc::clone(&f.outbox) as Arc<dyn Outbox>,
            0,
        )
        .with_call_timeout(Duration::from_millis(50)),
    );
    engine.track(TRADE, f.trade.clone());
    let driver = ChainDriver {
        engine: Arc::clone(&engine),
        trade_models: Arc::default(),
        trade_wallet: None,
        durable: Arc::default(),
        fee_estimator: Arc::default(),
        memory: crate::chain_driver::DriverMemory::default(),
    };
    let stale = || {
        let status = engine.subscribe(TRADE).borrow().clone().unwrap();
        status.alerts.iter().any(|a| a == STALE_ALERT)
    };
    let mut failed_syncs = 0;
    driver.tick(&mut failed_syncs).await;

    source.restarting.store(true, SeqCst);
    for _ in 0..STALE_AFTER_FAILED_SYNCS * 2 {
        driver.tick(&mut failed_syncs).await;
    }
    assert_eq!(failed_syncs, 0);
    assert!(!stale());

    // Once the restart reads as a plain stop, past its grace, the syncs fail and count again.
    source.restarting.store(false, SeqCst);
    source.hang.store(true, SeqCst);
    for _ in 0..STALE_AFTER_FAILED_SYNCS {
        driver.tick(&mut failed_syncs).await;
    }
    assert_eq!(failed_syncs, STALE_AFTER_FAILED_SYNCS);
    assert!(stale());
}

#[tokio::test]
async fn a_resubmission_the_network_calls_invalid_is_dropped_with_a_lasting_alert() {
    let f = fixture(Party::Seller);
    f.engine.track(TRADE, f.trade.clone());
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    f.engine.enqueue(&entry).unwrap();
    f.chain
        .script_outcome(Some(BroadcastOutcome::Invalid("bad sig".to_owned())));
    let alerts = status(&f).await.alerts;
    assert_eq!(f.outbox.entries(), vec![]);
    assert!(
        alerts
            .iter()
            .any(|a| a.contains("invalid") && a.contains("bad sig")),
        "{alerts:?}"
    );
    f.chain.mine();
    assert_eq!(status(&f).await.alerts, alerts, "still there a block later");
}

#[tokio::test]
async fn a_tx_refused_block_after_block_is_alerted_until_the_node_takes_it() {
    // ADR-0005 D5, at-risk: a refusal that no block cures (a policy the tx breaks, say).
    let f = fixture(Party::Seller);
    f.engine.track(TRADE, f.trade.clone());
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    f.engine.enqueue(&entry).unwrap();
    let refused = |s: &TradeChainStatus| s.alerts.iter().any(|a| a.contains("was refused"));
    f.chain
        .script_outcome(Some(BroadcastOutcome::Unknown("-26: tx-size".to_owned())));
    for _ in 1..FINAL_DEPTH {
        assert!(!refused(&status(&f).await));
        f.chain.mine();
    }
    let s = status(&f).await;
    assert!(refused(&s), "{:?}", s.alerts);
    assert_eq!(f.outbox.entries(), vec![entry.clone()], "still queued");
    f.chain.script_outcome(None);
    f.chain.mine();
    assert!(!refused(&status(&f).await), "taken at the next block");

    // A timelocked tx waits for its lock without an alert.
    let f = fixture(Party::Seller);
    f.engine.track(TRADE, f.trade.clone());
    f.engine.enqueue(&entry).unwrap();
    f.chain
        .script_outcome(Some(BroadcastOutcome::NotYetValid { retry_at_tip: None }));
    for _ in 0..=FINAL_DEPTH {
        f.chain.mine();
        assert!(!refused(&status(&f).await));
    }
}

#[tokio::test]
async fn a_tx_only_handed_to_peers_and_in_no_block_is_alerted_after_the_final_depth() {
    // ADR-0005 D6 on P2P (INV-0005-24's broadcaster): a peer's fetch is the only answer, so a tx
    // that peers fetched and dropped looks like one on its way into a block. Only the chain tells
    // them apart, and the alert must not wait for an answer that never comes.
    let f = fixture(Party::Seller);
    f.engine.track(TRADE, f.trade.clone());
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    f.engine.enqueue(&entry).unwrap();
    let alerted = |s: &TradeChainStatus| s.alerts.iter().any(|a| a.contains("handed to peers"));
    f.chain.script_outcome(Some(BroadcastOutcome::Relayed));
    for _ in 1..FINAL_DEPTH {
        assert!(!alerted(&status(&f).await));
        f.chain.mine();
    }
    let s = status(&f).await;
    assert!(alerted(&s), "{:?}", s.alerts);
    assert_eq!(f.outbox.entries(), vec![entry], "still queued");
    f.chain.mine();
    assert!(alerted(&status(&f).await), "and at every block after");

    f.chain.script_outcome(None);
    f.chain.mine_with(vec![f.deposit.clone()]);
    assert!(!alerted(&status(&f).await), "gone once a block holds it");
}

#[tokio::test]
async fn a_timelocked_tx_on_a_p2p_backend_is_alerted_like_a_refused_one() {
    // A P2P backend gives no `NotYetValid`: a tx whose lock has not ended is fetched or not like
    // any other, so it is alerted on after FINAL_DEPTH blocks. The chain driver queues its
    // timelocked txs, the Claim and the Redirect Tx, only from their first valid tip, so the
    // alert means a tx queued too early.
    let mut timelocked = tx(
        &[OutPoint::new(Txid::from_byte_array([60; 32]), 0)],
        300,
        true,
    );
    timelocked.lock_time = LockTime::from_height(10_000).unwrap();
    timelocked.input[0].sequence = Sequence::ENABLE_LOCKTIME_NO_RBF;
    let txid = timelocked.compute_txid().to_string();
    let alerted = |s: &TradeChainStatus| s.alerts.iter().any(|a| a.contains(&txid));
    for outcome in [
        BroadcastOutcome::Relayed,
        BroadcastOutcome::Unknown("no peer fetched it".to_owned()),
    ] {
        let f = fixture(Party::Seller);
        f.engine.track(TRADE, f.trade.clone());
        let entry = OutboxEntry {
            trade_id: TRADE.to_owned(),
            submission: Submission::Single(timelocked.clone()),
            parent_fee_rate: None,
            package_fee: None,
        };
        f.engine.enqueue(&entry).unwrap();
        f.chain.script_outcome(Some(outcome));
        for _ in 1..FINAL_DEPTH {
            assert!(!alerted(&status(&f).await));
            f.chain.mine();
        }
        let s = status(&f).await;
        assert!(alerted(&s), "{:?}", s.alerts);
    }
}

#[tokio::test]
async fn a_package_backend_answers_for_the_package_and_is_not_asked_for_the_parent_alone() {
    // ADR-0005 D6 on P2P: a package that no peer fetched, or that peers fetched and may not have
    // taken, is neither `PackagesUnsupported` nor `FeeTooLow`, so path (3) does not run, also
    // with the parent below the relay floor (only the package can carry it then). The package
    // goes out again at the next block, and the refusal count alerts on it (above).
    let chain = MockChain::new();
    chain.set_relay_floor(Some(FeeRate::from_sat_per_vb_u32(10)));
    let parent = tx(&[OutPoint::new(Txid::from_byte_array([1; 32]), 0)], 1, true);
    let child = tx(&[OutPoint::new(parent.compute_txid(), 0)], 2, true);
    let package = Submission::Package { parent, child };
    let below_floor = Some(FeeRate::from_sat_per_vb_u32(1));
    for outcome in [
        BroadcastOutcome::Unknown("no peer fetched it".to_owned()),
        BroadcastOutcome::Relayed,
    ] {
        chain.script_outcome(Some(outcome.clone()));
        assert_eq!(
            submit_with_fallback(&chain, &package, below_floor).await,
            outcome
        );
    }
    assert_eq!(
        chain.submissions(),
        vec![package.clone(), package],
        "the package only"
    );
}

#[tokio::test]
async fn an_unknown_spend_is_an_alert_with_its_txid() {
    // INV-0005-27, first part.
    let f = fixture(Party::Buyer);
    f.engine.track(TRADE, f.trade.clone());
    f.chain.mine_with(vec![f.deposit.clone()]);
    let stranger = tx(&[f.trade.buyer_payout], 80, false);
    f.chain.mine_with(vec![stranger.clone()]);
    let s = status(&f).await;
    assert_eq!(
        s.spend(SpendClass::UnknownSpend).map(|s| s.txid),
        Some(stranger.compute_txid())
    );
    let txid = stranger.compute_txid().to_string();
    assert!(s.alerts.iter().any(|a| a.contains(&txid)), "{:?}", s.alerts);
}

#[tokio::test]
async fn a_reorg_that_undoes_a_final_spend_is_alerted_until_the_spend_is_final_again() {
    // INV-0005-27, second part: the alert is in every snapshot while its cause lasts.
    let f = fixture(Party::Seller);
    f.engine.track(TRADE, f.trade.clone());
    f.chain.mine_with(vec![f.deposit.clone()]);
    f.chain.mine_blocks(FINAL_DEPTH);
    assert_eq!(status(&f).await.alerts, Vec::<String>::new());
    f.chain.disconnect(FINAL_DEPTH + 1);
    let reorged = |s: &TradeChainStatus| s.alerts.iter().any(|a| a.contains("reorg deeper"));
    assert!(reorged(&status(&f).await));
    f.chain.mine();
    assert!(reorged(&status(&f).await), "the next snapshot keeps it");
    f.chain.mine_with(vec![f.deposit.clone()]);
    f.chain.mine_blocks(FINAL_DEPTH);
    assert!(!reorged(&status(&f).await), "final again");
}

#[tokio::test]
async fn a_peer_warning_is_alerted_as_unanswered_while_its_escrow_is_unspent() {
    let mut f = fixture(Party::Buyer);
    let warning = tx(&[f.trade.buyer_payout, f.trade.seller_payout], 50, false);
    f.trade.txids.warning[1] = warning.compute_txid();
    f.engine.track(TRADE, f.trade.clone());
    f.chain.mine_with(vec![f.deposit.clone()]);
    f.chain.mine_with(vec![warning.clone()]);
    let unanswered = |s: &TradeChainStatus| s.alerts.iter().any(|a| a.contains("not answered yet"));
    assert!(unanswered(&status(&f).await));
    // The peer's Claim (or an answer) spends the escrow: nothing is due any more.
    let claim = tx(&[OutPoint::new(warning.compute_txid(), 0)], 90, false);
    f.chain.mine_with(vec![claim]);
    assert!(!unanswered(&status(&f).await));

    // The own Warning Tx raises no such alert.
    let mut f = fixture(Party::Seller);
    f.trade.txids.warning[1] = warning.compute_txid();
    f.engine.track(TRADE, f.trade.clone());
    f.chain.mine_with(vec![f.deposit.clone()]);
    f.chain.mine_with(vec![warning]);
    assert!(!unanswered(&status(&f).await));
}

/// The alerts after the deposit and then each of `txs` are mined, in a block each.
async fn alerts_after(f: &Fixture, txs: Vec<Transaction>) -> Vec<String> {
    f.engine.track(TRADE, f.trade.clone());
    f.chain.mine_with(vec![f.deposit.clone()]);
    for tx in txs {
        f.chain.mine_with(vec![tx]);
    }
    status(f).await.alerts
}

#[tokio::test]
async fn an_escrow_the_peer_takes_is_an_alert_and_the_answer_is_none() {
    // The buyer's view. Its own Warning Tx is the first of the trade's, the peer's the second.
    let mut f = fixture(Party::Buyer);
    let warning = tx(&[f.trade.buyer_payout, f.trade.seller_payout], 50, false);
    let escrow = OutPoint::new(warning.compute_txid(), 0);

    // The peer's Warning Tx is not answered, and its Claim Tx takes the escrow.
    f.trade.txids.warning[1] = warning.compute_txid();
    let claim = tx(&[escrow], 90, false);
    f.trade.txids.claim[1] = claim.compute_txid();
    let alerts = alerts_after(&f, vec![warning.clone(), claim.clone()]).await;
    let claimed = format!("Claim Tx {}", claim.compute_txid());
    assert!(alerts.iter().any(|a| a.contains(&claimed)), "{alerts:?}");
    assert!(
        !alerts.iter().any(|a| a.contains("not answered yet")),
        "no answer is due any more: {alerts:?}"
    );

    // The Redirect Tx answers it: nothing to alert on.
    let mut f = fixture(Party::Buyer);
    f.trade.txids.warning[1] = warning.compute_txid();
    let redirect = tx(&[escrow], 92, false);
    f.trade.txids.redirect[0] = redirect.compute_txid();
    let alerts = alerts_after(&f, vec![warning.clone(), redirect]).await;
    assert_eq!(alerts, Vec::<String>::new());

    // The own Warning Tx, whose escrow the peer takes on the key path.
    let mut f = fixture(Party::Buyer);
    f.trade.txids.warning[0] = warning.compute_txid();
    let penalty = tx(&[escrow], 91, true);
    let alerts = alerts_after(&f, vec![warning, penalty.clone()]).await;
    let taken = format!("Penalty Tx {}", penalty.compute_txid());
    assert!(alerts.iter().any(|a| a.contains(&taken)), "{alerts:?}");
}

#[tokio::test]
async fn a_sync_that_changes_nothing_sends_no_snapshot() {
    let f = fixture(Party::Seller);
    f.engine.track(TRADE, f.trade.clone());
    let mut statuses = f.engine.subscribe(TRADE);
    f.engine.sync(&NO_KEYS).await.unwrap();
    let first = statuses.borrow_and_update().clone().unwrap();
    assert_eq!(first.revision, 1);
    f.engine.sync(&NO_KEYS).await.unwrap();
    assert!(!statuses.has_changed().unwrap(), "same chain, no message");
    f.chain.mine();
    f.engine.sync(&NO_KEYS).await.unwrap();
    assert!(statuses.has_changed().unwrap());
    assert_eq!(statuses.borrow().as_ref().unwrap().revision, 2);
}

#[tokio::test]
async fn only_an_invalid_outcome_takes_an_entry_out_of_the_outbox() {
    // ADR-0005 D6: every other outcome may change with the mempool, the policy or the tip.
    use BroadcastOutcome as O;
    for outcome in [
        O::NotYetValid { retry_at_tip: None },
        O::FeeTooLow,
        O::Conflict,
        O::MissingInputs,
        O::PackagesUnsupported,
        O::Unknown("timeout".to_owned()),
    ] {
        let f = fixture(Party::Seller);
        f.chain.script_outcome(Some(outcome.clone()));
        let entry = OutboxEntry {
            trade_id: TRADE.to_owned(),
            submission: Submission::Single(f.deposit.clone()),
            parent_fee_rate: None,
            package_fee: None,
        };
        f.engine.broadcast(entry.clone()).await.unwrap();
        f.chain.mine();
        f.engine.sync(&NO_KEYS).await.unwrap();
        assert_eq!(f.outbox.entries(), vec![entry], "{outcome:?}");
    }
}

#[tokio::test]
async fn a_subscriber_that_never_reads_holds_nothing_up_and_a_new_one_gets_the_latest() {
    // INV-0005-09: snapshots, not a queue.
    let f = fixture(Party::Seller);
    f.engine.track(TRADE, f.trade.clone());
    let _never_read = f.engine.subscribe(TRADE);
    for _ in 0..3 {
        f.chain.mine();
        f.engine.sync(&NO_KEYS).await.unwrap();
    }
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    assert!(f.engine.broadcast(entry).await.unwrap().reached_network());
    let late = f.engine.subscribe(TRADE);
    let latest = late.borrow().clone().unwrap();
    assert_eq!(
        (latest.revision, latest.tip_height),
        (3, f.chain.tip().height)
    );
}

#[tokio::test]
async fn a_queued_tx_that_a_reorg_takes_out_is_resubmitted_until_it_is_final() {
    // The outbox keeps an entry until its tx is final, whatever the tx: a closing tx (a Claim,
    // Redirect or Penalty Tx) seen in a block that a reorg takes out, and that the node then no
    // longer holds, goes out again at the next block, and leaves the outbox once final.
    let f = fixture(Party::Seller);
    let txid = f.deposit.compute_txid();
    let entry = OutboxEntry {
        trade_id: TRADE.to_owned(),
        submission: Submission::Single(f.deposit.clone()),
        parent_fee_rate: None,
        package_fee: None,
    };
    f.engine.enqueue(&entry).unwrap();
    f.engine.sync(&NO_KEYS).await.unwrap();
    assert_eq!(f.chain.submissions().len(), 1);
    f.chain.mine();
    f.engine.sync(&NO_KEYS).await.unwrap();
    assert_eq!(f.chain.submissions().len(), 1, "seen in its block");

    f.chain.disconnect(1);
    assert!(
        f.chain.evict(txid),
        "back in the mempool, then gone from it"
    );
    f.chain.mine_with(vec![]);
    f.engine.sync(&NO_KEYS).await.unwrap();
    assert_eq!(
        f.chain.submissions(),
        vec![entry.submission.clone(); 2],
        "sent again"
    );
    assert!(f.chain.in_mempool(txid));
    assert!(f.engine.is_queued(txid));

    f.chain.mine();
    f.chain.mine_blocks(FINAL_DEPTH - 1);
    f.engine.sync(&NO_KEYS).await.unwrap();
    assert!(!f.engine.is_queued(txid), "final: out of the outbox");
    assert_eq!(f.chain.submissions().len(), 2);
}

#[tokio::test]
async fn a_queued_version_whose_twin_the_node_took_goes_on_as_sent_until_it_is_invalid() {
    // INV-0005-11, the witness window of ADR-0005 D8, for a deposit entry and a closing-tx
    // entry: the outbox holds version A, the node took version B with the same txid and other
    // witnesses, and the daemon stopped before the requeue. While B is in the mempool, A's
    // resubmission is answered as already there: a send, with no alert. Once B left the mempool
    // and A is refused as invalid, the entry is dropped, with an alert that lasts until a block
    // holds the txid. That drop is accepted for both (ADR-0005 D8): a deposit is published
    // again by the client with B, which queues B; a closing tx has one stored version that the
    // daemon signed, so its twins do not arise, and an invalid one could never be mined.
    let twins = |base: Transaction| {
        let mut a = base;
        let mut b = a.clone();
        a.input[0].witness = Witness::from_slice(&[[1u8; 64]]);
        b.input[0].witness = Witness::from_slice(&[[2u8; 64]]);
        assert_eq!(a.compute_txid(), b.compute_txid());
        (a, b)
    };
    for closing in [false, true] {
        let f = fixture(Party::Seller);
        f.engine.track(TRADE, f.trade.clone());
        let (a, b) = if closing {
            f.chain.mine_with(vec![f.deposit.clone()]);
            twins(tx(&[f.trade.seller_payout], 70, false))
        } else {
            twins(f.deposit.clone())
        };
        let txid = a.compute_txid();
        let entry = OutboxEntry {
            trade_id: TRADE.to_owned(),
            submission: Submission::Single(a),
            parent_fee_rate: None,
            package_fee: None,
        };
        f.engine.enqueue(&entry).unwrap();
        assert_eq!(
            f.chain.submit(&Submission::Single(b)).await,
            BroadcastOutcome::Accepted
        );

        let s = status(&f).await;
        assert!(f.engine.is_queued(txid), "closing {closing}: as sent");
        assert_eq!(f.engine.last_send(txid), Some(SendOutcome::Sent));
        assert_eq!(s.alerts, Vec::<String>::new(), "closing {closing}");

        assert!(f.chain.evict(txid));
        f.chain
            .script_outcome(Some(BroadcastOutcome::Invalid("bad witness".to_owned())));
        f.chain.mine();
        let s = status(&f).await;
        f.chain.script_outcome(None);
        assert!(!f.engine.is_queued(txid), "closing {closing}: dropped");
        let dropped = txid.to_string();
        assert!(
            s.alerts.iter().any(|a| a.contains(&dropped)),
            "closing {closing}: {:?}",
            s.alerts
        );
    }
}

/// A status at `confirmations` of one spend of `watched` classed `class`, with `alerts`.
fn status_with(
    watched: WatchedOutput,
    class: SpendClass,
    confirmations: u32,
    alerts: &[&str],
) -> TradeChainStatus {
    let spend = tx(
        &[OutPoint::new(Txid::from_byte_array([2; 32]), 0)],
        70,
        true,
    );
    TradeChainStatus {
        revision: 1,
        tip_height: 200,
        deposit: TxChainStatus {
            txid: Txid::from_byte_array([1; 32]),
            confirmations: 20,
            block_height: Some(181),
        },
        spends: vec![SpendStatus {
            watched,
            class,
            txid: spend.compute_txid(),
            tx: Arc::new(spend),
            confirmations,
            block: BlockRef {
                height: 201 - confirmations,
                hash: bdk_wallet::bitcoin::BlockHash::all_zeros(),
            },
        }],
        alerts: alerts.iter().map(|&alert| alert.to_owned()).collect(),
    }
}

#[test]
fn warning_obligations_end_with_a_final_terminal_spend_of_a_payout_only() {
    // BT-40 (i): the payout arm of `reserve_release_due` without the own Warning Tx.
    use Party::{Buyer, Seller};
    use WatchedOutput::{BuyerPayout, DepositInput, Escrow, SellerPayout};
    let terminal = [
        SpendClass::Swap,
        SpendClass::PayoutSweep(Buyer),
        SpendClass::PayoutSweep(Seller),
        SpendClass::CustomPayout,
    ];
    for class in terminal {
        for watched in [BuyerPayout, SellerPayout] {
            let ended = |depth| status_with(watched, class, depth, &[]).warning_obligations_ended();
            assert!(!ended(0), "{class:?} on {watched:?} in no block");
            assert!(
                !ended(FINAL_DEPTH - 1),
                "{class:?} on {watched:?} not final"
            );
            assert!(ended(FINAL_DEPTH), "{class:?} on {watched:?} final");
            assert!(ended(FINAL_DEPTH + 10), "{class:?} on {watched:?} deep");
        }
    }
    let never = [
        (BuyerPayout, SpendClass::Warning(Buyer)),
        (SellerPayout, SpendClass::Warning(Seller)),
        (BuyerPayout, SpendClass::Warning(Seller)),
        (Escrow(Buyer), SpendClass::Redirect(Seller)),
        (Escrow(Seller), SpendClass::Claim(Seller)),
        (Escrow(Buyer), SpendClass::Penalty(Seller)),
        (DepositInput, SpendClass::DepositConflicted),
        // The classifier never puts it on a payout, so this pins the guard against a change.
        (BuyerPayout, SpendClass::DepositConflicted),
        (SellerPayout, SpendClass::DepositConflicted),
        (DepositInput, SpendClass::Deposit),
        (BuyerPayout, SpendClass::UnknownSpend),
        (SellerPayout, SpendClass::UnknownSpend),
    ];
    for (watched, class) in never {
        for depth in [0, FINAL_DEPTH - 1, FINAL_DEPTH, FINAL_DEPTH + 100] {
            let status = status_with(watched, class, depth, &[]);
            assert!(
                !status.warning_obligations_ended(),
                "{class:?} on {watched:?} at {depth}"
            );
        }
    }
    let mut none = status_with(BuyerPayout, SpendClass::Swap, FINAL_DEPTH, &[]);
    none.spends.clear();
    assert!(!none.warning_obligations_ended(), "no spends");
}

#[test]
fn any_alert_keeps_the_warning_obligations_open() {
    // BT-40 (ii) and, as a unit test, (xvii): the predicate takes no alert at all, so each kind
    // the engine raises vetoes a final terminal spend. The deep reorg of (xvii) is a unit case
    // here, as the reorged spend and its alert stand together only on a status the engine
    // publishes between the reorg and the spend's next final block; the engine test below shows
    // the reorg on the mock chain, and `deep_reorg_of_a_final_sweep` in `test_trade_e2e.rs` on
    // regtest.
    let outpoint = OutPoint::new(Txid::from_byte_array([3; 32]), 1);
    let alerts = [
        STALE_ALERT.to_owned(),
        format!("a reorg deeper than {FINAL_DEPTH} blocks undid the final spend of {outpoint}"),
        format!(
            "unknown spend {} of {outpoint}",
            Txid::from_byte_array([4; 32])
        ),
        "the peer's Warning Tx is on chain and not answered yet".to_owned(),
        format!(
            "tx {} is invalid and will not be mined",
            Txid::from_byte_array([5; 32])
        ),
        format!(
            "tx {} was handed to peers at the last {FINAL_DEPTH} blocks and is still in no block",
            Txid::from_byte_array([6; 32])
        ),
    ];
    for watched in [WatchedOutput::BuyerPayout, WatchedOutput::SellerPayout] {
        assert!(
            status_with(watched, SpendClass::Swap, FINAL_DEPTH, &[]).warning_obligations_ended()
        );
        for alert in &alerts {
            let status = status_with(watched, SpendClass::Swap, FINAL_DEPTH, &[alert]);
            assert!(!status.warning_obligations_ended(), "{alert}");
        }
    }
}

#[tokio::test]
async fn a_final_payout_sweep_ends_the_warning_obligations_until_an_alert_or_a_deep_reorg() {
    // BT-40 (xvii) and the stale alert on the engine: the seller's key-path spend of SP is its
    // payout sweep. It reads true once final, false while syncs fail (the stale alert), false
    // after a reorg deeper than FINAL_DEPTH takes it out (the spend is gone and the reorg alert
    // stands), and true again once a block holds it FINAL_DEPTH deep.
    let f = fixture(Party::Seller);
    f.engine.track(TRADE, f.trade.clone());
    f.chain.mine_with(vec![f.deposit.clone()]);
    let sweep = tx(&[f.trade.seller_payout], 60, true);
    f.chain.mine_with(vec![sweep.clone()]);
    f.chain.mine_blocks(FINAL_DEPTH - 2);
    let ended = |s: TradeChainStatus| s.warning_obligations_ended();
    assert!(!ended(status(&f).await), "FINAL_DEPTH - 1 deep");
    f.chain.mine();
    let s = status(&f).await;
    assert_eq!(
        s.spend(SpendClass::PayoutSweep(Party::Seller))
            .map(|s| s.confirmations),
        Some(FINAL_DEPTH)
    );
    assert!(ended(s), "final");
    f.engine.mark_stale();
    let stale = f.engine.subscribe(TRADE).borrow().clone().unwrap();
    assert!(!ended(stale), "while the syncs fail");
    assert!(ended(status(&f).await), "the next sync");

    f.chain.disconnect(FINAL_DEPTH + 1);
    let s = status(&f).await;
    assert!(
        s.alerts.iter().any(|a| a.contains("reorg deeper")),
        "{:?}",
        s.alerts
    );
    assert!(!ended(s), "the reorg alert");
    f.chain.mine_with(vec![f.deposit.clone(), sweep]);
    f.chain.mine_blocks(FINAL_DEPTH - 2);
    assert!(!ended(status(&f).await), "not final again yet");
    f.chain.mine();
    assert!(ended(status(&f).await), "final again");
}
