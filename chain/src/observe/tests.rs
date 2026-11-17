//! The watcher on the mock chain: spends, conflicts, evictions and reorgs below and at the final
//! depth (ADR-0005 D4, INV-0005-08, -27).

use bdk_wallet::bitcoin::absolute::LockTime;
use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{Amount, Sequence, TxIn, TxOut, Witness};

use super::*;
use crate::mock::MockChain;

const FINAL_DEPTH: u32 = 6;

fn tx(spends: &[OutPoint], marker: u64) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: spends
            .iter()
            .map(|&previous_output| TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(marker),
            script_pubkey: ScriptBuf::new(),
        }],
    }
}

fn funding(marker: u8) -> (Transaction, OutPoint) {
    let outpoint = OutPoint::new(Txid::from_byte_array([marker; 32]), 0);
    let tx = tx(&[outpoint], u64::from(marker));
    let output = OutPoint::new(tx.compute_txid(), 0);
    (tx, output)
}

fn watch_from(start_height: u32) -> Watch {
    Watch {
        script_pubkey: ScriptBuf::new(),
        start_height,
    }
}

async fn synced(watcher: &mut ChainWatcher, chain: &MockChain) -> SyncReport {
    watcher
        .sync(chain)
        .await
        .expect("the mock chain never fails")
}

fn seen(watcher: &ChainWatcher, key: WatchKey) -> Option<(Txid, u32)> {
    match watcher.fact(&key)? {
        WatchFact::Seen(fact) => Some((fact.txid, fact.block.height)),
        WatchFact::Unseen | WatchFact::Final(_) => None,
    }
}

fn is_final(watcher: &ChainWatcher, key: WatchKey) -> bool {
    matches!(watcher.fact(&key), Some(WatchFact::Final(_)))
}

#[tokio::test]
async fn a_spend_of_a_watched_outpoint_is_seen_with_its_tx_and_block() {
    let chain = MockChain::new();
    let (parent, output) = funding(1);
    chain.mine_with(vec![parent]);
    let mut watcher = ChainWatcher::new(0, FINAL_DEPTH);
    let key = WatchKey::Outpoint(output);
    watcher.watch(key, &watch_from(1));
    synced(&mut watcher, &chain).await;
    assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen));

    let spend = tx(&[output], 2);
    chain.submit(&Submission::Single(spend.clone())).await;
    // No mempool view: a tx is seen only once it is in a block.
    synced(&mut watcher, &chain).await;
    assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen));
    let block = chain.mine();
    let report = synced(&mut watcher, &chain).await;
    assert_eq!(report.connected, vec![block]);
    let Some(WatchFact::Seen(fact)) = watcher.fact(&key) else {
        panic!("the spend must be seen");
    };
    assert_eq!((fact.txid, fact.block), (spend.compute_txid(), block));
    assert_eq!(*fact.tx, spend, "the spending tx itself is delivered");
    assert_eq!(watcher.scanned_tip(), Some(block));
    assert_eq!(watcher.header_tip(), Some(block));
}

#[tokio::test]
async fn a_conflicting_spend_is_the_fact_and_the_own_tx_cannot_follow_it() {
    let chain = MockChain::new();
    let (parent, input) = funding(1);
    chain.mine_with(vec![parent]);
    let own = tx(&[input], 2);
    let conflicting = tx(&[input], 3);
    let mut watcher = ChainWatcher::new(0, FINAL_DEPTH);
    watcher.watch(WatchKey::Outpoint(input), &watch_from(1));
    watcher.watch(WatchKey::Txid(own.compute_txid()), &watch_from(1));

    assert_eq!(
        chain.submit(&Submission::Single(own.clone())).await,
        BroadcastOutcome::Accepted
    );
    // A miner takes the other spend of the same input.
    let block = chain.mine_with(vec![conflicting.clone()]);
    synced(&mut watcher, &chain).await;
    assert_eq!(
        seen(&watcher, WatchKey::Outpoint(input)),
        Some((conflicting.compute_txid(), block.height))
    );
    assert_eq!(
        watcher.fact(&WatchKey::Txid(own.compute_txid())),
        Some(WatchFact::Unseen)
    );
    assert!(
        !chain.in_mempool(own.compute_txid()),
        "dropped as a conflict"
    );
    assert_eq!(
        chain.submit(&Submission::Single(own)).await,
        BroadcastOutcome::MissingInputs
    );
}

#[tokio::test]
async fn an_evicted_tx_stays_unseen_until_it_is_submitted_again() {
    let chain = MockChain::new();
    let (parent, input) = funding(1);
    chain.mine_with(vec![parent]);
    let own = tx(&[input], 2);
    let key = WatchKey::Txid(own.compute_txid());
    let mut watcher = ChainWatcher::new(0, FINAL_DEPTH);
    watcher.watch(key, &watch_from(1));

    chain.submit(&Submission::Single(own.clone())).await;
    assert!(chain.evict(own.compute_txid()));
    chain.mine();
    synced(&mut watcher, &chain).await;
    assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen));

    // Resubmitting is harmless whatever the mempool holds.
    let submission = Submission::Single(own.clone());
    assert_eq!(chain.submit(&submission).await, BroadcastOutcome::Accepted);
    assert_eq!(
        chain.submit(&submission).await,
        BroadcastOutcome::AlreadyInMempool
    );
    let block = chain.mine();
    synced(&mut watcher, &chain).await;
    assert_eq!(
        seen(&watcher, key),
        Some((own.compute_txid(), block.height))
    );
    assert_eq!(
        chain.submit(&submission).await,
        BroadcastOutcome::AlreadyConfirmed
    );
}

#[tokio::test]
async fn a_reorg_below_the_final_depth_moves_the_fact_back_and_the_new_chain_decides() {
    for depth in 1..FINAL_DEPTH {
        let chain = MockChain::new();
        let (parent, input) = funding(1);
        chain.mine_with(vec![parent]);
        let first = tx(&[input], 2);
        let second = tx(&[input], 3);
        let key = WatchKey::Outpoint(input);
        let mut watcher = ChainWatcher::new(0, FINAL_DEPTH);
        watcher.watch(key, &watch_from(1));

        let spent_at = chain.mine_with(vec![first.clone()]);
        chain.mine_blocks(depth - 1);
        synced(&mut watcher, &chain).await;
        assert_eq!(
            seen(&watcher, key),
            Some((first.compute_txid(), spent_at.height))
        );

        // The blocks from the spend up go, and the spend with them.
        chain.disconnect(depth);
        chain.evict(first.compute_txid());
        let report = synced(&mut watcher, &chain).await;
        assert_eq!(
            report.disconnected.len(),
            usize::try_from(depth).unwrap(),
            "depth {depth}"
        );
        assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen), "depth {depth}");
        assert_eq!(report.final_reorged, vec![]);

        // The longer chain confirms the other spend, one block higher.
        chain.mine();
        let respent_at = chain.mine_with(vec![second.clone()]);
        synced(&mut watcher, &chain).await;
        assert_eq!(
            seen(&watcher, key),
            Some((second.compute_txid(), respent_at.height)),
            "depth {depth}"
        );
        assert_eq!(respent_at.height, spent_at.height + 1);
    }
}

#[tokio::test]
async fn a_reorg_that_swaps_blocks_at_the_same_heights_is_noticed_by_hash() {
    let chain = MockChain::new();
    let (parent, input) = funding(1);
    chain.mine_with(vec![parent]);
    let spend = tx(&[input], 2);
    let key = WatchKey::Outpoint(input);
    let mut watcher = ChainWatcher::new(0, FINAL_DEPTH);
    watcher.watch(key, &watch_from(1));
    let old = chain.mine_with(vec![spend.clone()]);
    synced(&mut watcher, &chain).await;

    // Same height, another block that confirms the same tx again.
    chain.disconnect(1);
    let new = chain.mine();
    assert_eq!(
        (old.height, chain.in_mempool(spend.compute_txid())),
        (new.height, false)
    );
    assert_ne!(old.hash, new.hash);
    let report = synced(&mut watcher, &chain).await;
    assert_eq!(
        (report.disconnected, report.connected),
        (vec![old], vec![new])
    );
    let Some(WatchFact::Seen(fact)) = watcher.fact(&key) else {
        panic!("still spent");
    };
    assert_eq!(
        fact.block, new,
        "every height carries the hash of its current block"
    );
}

#[tokio::test]
async fn a_fact_is_retired_at_the_final_depth_and_a_deeper_reorg_arms_the_watch_again() {
    let chain = MockChain::new();
    let (parent, input) = funding(1);
    chain.mine_with(vec![parent]);
    let spend = tx(&[input], 2);
    let key = WatchKey::Outpoint(input);
    let mut watcher = ChainWatcher::new(0, FINAL_DEPTH);
    watcher.watch(key, &watch_from(1));

    chain.mine_with(vec![spend.clone()]);
    chain.mine_blocks(FINAL_DEPTH - 2);
    let report = synced(&mut watcher, &chain).await;
    assert!(report.finalised.is_empty(), "5 confirmations are not final");
    assert!(!is_final(&watcher, key));
    chain.mine();
    let report = synced(&mut watcher, &chain).await;
    assert_eq!(report.finalised, vec![key], "retired at 6 confirmations");
    assert!(is_final(&watcher, key));
    // A retired watch needs no further block of its own.
    chain.mine();
    assert_eq!(synced(&mut watcher, &chain).await.finalised, vec![]);

    // A reorg of 7 blocks undoes the final spend: alert material, and the watch is armed.
    chain.disconnect(FINAL_DEPTH + 1);
    chain.evict(spend.compute_txid());
    let report = synced(&mut watcher, &chain).await;
    assert_eq!(report.final_reorged, vec![key]);
    assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen));
    let block = chain.mine_with(vec![spend.clone()]);
    synced(&mut watcher, &chain).await;
    assert_eq!(
        seen(&watcher, key),
        Some((spend.compute_txid(), block.height))
    );
}

#[tokio::test]
async fn a_final_spend_is_undone_exactly_by_a_reorg_that_reaches_its_block() {
    // INV-0005-08 at the boundary: a final spend at 6 and 7 confirmations, replaced by a longer
    // chain that forks 5, 6 and 7 blocks below the tip.
    for confirmations in [FINAL_DEPTH, FINAL_DEPTH + 1] {
        for depth in [FINAL_DEPTH - 1, FINAL_DEPTH, FINAL_DEPTH + 1] {
            let case = format!("spend at {confirmations} confirmations, reorg of {depth}");
            let chain = MockChain::new();
            let (parent, input) = funding(1);
            chain.mine_with(vec![parent]);
            let spend = tx(&[input], 2);
            let key = WatchKey::Outpoint(input);
            let mut watcher = ChainWatcher::new(0, FINAL_DEPTH);
            watcher.watch(key, &watch_from(1));
            chain.mine_with(vec![spend.clone()]);
            chain.mine_blocks(confirmations - 1);
            synced(&mut watcher, &chain).await;
            assert!(is_final(&watcher, key), "{case}");

            chain.disconnect(depth);
            chain.evict(spend.compute_txid());
            chain.mine_blocks(depth + 1);
            let report = synced(&mut watcher, &chain).await;
            if depth >= confirmations {
                assert_eq!(report.final_reorged, vec![key], "{case}");
                assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen), "{case}");
            } else {
                assert_eq!(report.final_reorged, vec![], "{case}");
                assert!(is_final(&watcher, key), "{case}");
            }
        }
    }
}

#[tokio::test]
async fn a_watch_armed_late_finds_a_spend_below_the_scanned_tip() {
    let chain = MockChain::new();
    let (parent, input) = funding(1);
    let funded_at = chain.mine_with(vec![parent]);
    let mut watcher = ChainWatcher::new(funded_at.height, FINAL_DEPTH);
    synced(&mut watcher, &chain).await;
    let spend = tx(&[input], 2);
    let spent_at = chain.mine_with(vec![spend.clone()]);
    chain.mine();
    synced(&mut watcher, &chain).await;

    // Armed after the watcher scanned the spending block, from a start height below it.
    let key = WatchKey::Outpoint(input);
    watcher.watch(key, &watch_from(funded_at.height));
    assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen));
    synced(&mut watcher, &chain).await;
    assert_eq!(
        seen(&watcher, key),
        Some((spend.compute_txid(), spent_at.height))
    );
}

#[tokio::test]
async fn a_watch_that_starts_below_the_scanned_chain_extends_it_downwards() {
    let chain = MockChain::new();
    let (parent, input) = funding(1);
    chain.mine_with(vec![parent]);
    let spend = tx(&[input], 2);
    let spent_at = chain.mine_with(vec![spend.clone()]);
    let tip = chain.mine_blocks(2);
    // A daemon that starts above the spend, as after a restart.
    let mut watcher = ChainWatcher::new(tip.height, FINAL_DEPTH);
    synced(&mut watcher, &chain).await;
    let key = WatchKey::Outpoint(input);
    watcher.watch(key, &watch_from(1));
    synced(&mut watcher, &chain).await;
    assert_eq!(
        seen(&watcher, key),
        Some((spend.compute_txid(), spent_at.height))
    );
}

#[tokio::test]
async fn a_spend_below_the_start_height_is_not_a_fact_of_the_watch() {
    let chain = MockChain::new();
    let (parent, input) = funding(1);
    chain.mine_with(vec![parent]);
    let spend = tx(&[input], 2);
    let spent_at = chain.mine_with(vec![spend]);
    let mut watcher = ChainWatcher::new(0, FINAL_DEPTH);
    let key = WatchKey::Outpoint(input);
    watcher.watch(key, &watch_from(spent_at.height + 1));
    synced(&mut watcher, &chain).await;
    assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen));
}
