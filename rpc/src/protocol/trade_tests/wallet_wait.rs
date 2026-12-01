//! The chain driver while the trade wallet is busy: a sync sends every tx that needs no wallet
//! first, waits for the wallet at most once for the wallet work of all its trades, and builds
//! nothing from facts that went stale while it waited. A busy wallet is held by the test, and
//! the driver's wait is set short, so no test waits the daemon's full time.

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use bdk_wallet::KeychainKind;
use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{Amount, OutPoint, Transaction, TxIn, TxOut, Txid, absolute};
use chain::observe::Submission;
use futures_util::FutureExt as _;
use futures_util::future::{BoxFuture, Fuse, FusedFuture as _};
use wallet::protocol_wallet_api::ProtocolWalletApi as _;

use super::stale_rows::committed;
use super::{
    Driven, DriverWallet, Result, Trade, Trader, deposit_of, driven, driven_in, driven_on,
    driver_on, is_closed, last_package, last_sent_spend_of, lock_all_coins_but, lock_model,
    released_seller, reserve_holds, sellers_warning_and_buyers_redirect, sent_packages, sent_txids,
    sign_custom_payout_on_both_sides, times_fee_rate, trade_with_signed_swap_tx,
    unpublished_deposit_maker,
};
use crate::chain_driver::ChainDriver;
use crate::chain_engine::OutboxEntry;
use crate::protocol::{TradeModel, TradeModelStore as _};
use crate::server::WaitLimit;
use crate::setups::SetupAbort;
use crate::trade_store::{RowStatus, TradeRow};

/// How long a test lets a sync run before it fails: a sync that waits for a held wallet with no
/// bound never ends.
const LIMIT: Duration = Duration::from_secs(5);

type Sync<'a> = Fuse<BoxFuture<'a, ()>>;

/// One sync of `d`'s driver, to poll beside what the test does.
fn sync_of(d: &Driven) -> Sync<'_> {
    tick_of(&d.driver)
}

/// One sync of `driver`, to poll beside what the test does.
fn tick_of(driver: &ChainDriver) -> Sync<'_> {
    async move {
        let mut failed_syncs = 0;
        driver.tick(&mut failed_syncs).await;
    }
    .boxed()
    .fuse()
}

/// Polls `sync` until `ready` holds, and says whether the sync was still pending then. Fails if
/// the sync ends first, or after [`LIMIT`].
async fn ready_while(sync: &mut Sync<'_>, ready: impl Fn() -> bool) -> Result<bool> {
    let deadline = Instant::now() + LIMIT;
    loop {
        if ready() {
            return Ok(!sync.is_terminated());
        }
        anyhow::ensure!(!sync.is_terminated(), "the sync ended first");
        anyhow::ensure!(
            Instant::now() < deadline,
            "not within {LIMIT:?}: the sync waits for the wallet"
        );
        tokio::select! {
            () = &mut *sync => {}
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
    }
}

/// Polls `sync` to its end, for at most `limit`.
async fn ended_within(sync: &mut Sync<'_>, limit: Duration) -> Result<()> {
    if !sync.is_terminated() {
        tokio::time::timeout(limit, &mut *sync)
            .await
            .map_err(|_| anyhow::anyhow!("the sync did not end within {limit:?}"))?;
    }
    Ok(())
}

/// Whether `sync` is still pending after `time`, polled all along.
async fn pending_after(sync: &mut Sync<'_>, time: Duration) -> bool {
    tokio::time::timeout(time, &mut *sync).await.is_err()
}

/// One sync with the wallet held by someone else throughout.
async fn held_sync(d: &Driven) -> Result<()> {
    let _held = d.wallet.wallet.lock().await;
    ended_within(&mut sync_of(d), LIMIT).await
}

/// Adds `trader`'s trade to `d`'s daemon, its Deposit Tx in the next block of `d`'s chain.
fn add_trade(d: &Driven, trader: Trader, deposit: &Transaction) -> Result<Arc<Mutex<TradeModel>>> {
    let start_height = d.chain.tip().height;
    d.chain.mine_with(vec![deposit.clone()]);
    let trade_id = trader.model.trade_id.clone();
    let tracked = trader.model.tracked_trade(start_height)?;
    d.driver.engine.track(&trade_id, tracked);
    assert!(d.driver.trade_models.add_trade_model(trader.model));
    d.driver
        .trade_models
        .get_trade_model(&trade_id)
        .context("just added")
}

/// How often the driver asked for `d`'s wallet, also by a wait that ran out.
fn wallet_locks(d: &Driven) -> u32 {
    d.wallet.locks.load(Ordering::SeqCst)
}

/// How often `chain` was sent `txid` alone.
fn sent_alone(chain: &chain::mock::MockChain, txid: Txid) -> usize {
    chain
        .submissions()
        .iter()
        .filter(|s| matches!(s, Submission::Single(tx) if tx.compute_txid() == txid))
        .count()
}

/// Whether `d`'s outbox holds the package whose child is `child`.
fn package_queued(d: &Driven, child: &Transaction) -> bool {
    d.driver.engine.queued_for(&d.trade_id).iter().any(
        |e| matches!(&e.submission, Submission::Package { child: queued, .. } if queued == child),
    )
}

/// Where in `chain`'s submissions the first spend of `outpoint` is.
fn first_spend_at(chain: &chain::mock::MockChain, outpoint: OutPoint) -> Option<usize> {
    chain.submissions().iter().position(|s| {
        s.main_tx()
            .input
            .iter()
            .any(|i| i.previous_output == outpoint)
    })
}

/// Three trades of one daemon, all due at the next sync: trade A (`BuyerAsMaker`, acted on
/// first) answers the seller's Warning Tx with its Redirect Tx, which the relay floor makes want
/// a child of a wallet coin; trade B's buyer, closed cooperatively, answers the seller's Warning
/// Tx with the Penalty Tx; trade C's seller claims the escrow of its own confirmed Warning Tx.
struct ThreeTrades {
    d: Driven,
    redirect: Transaction,
    /// The escrow that B's Penalty Tx spends.
    penalty_of: OutPoint,
    /// The escrow that C's claim spends.
    claim_of: OutPoint,
}

async fn three_trades_due() -> Result<ThreeTrades> {
    let mut a = Trade::set_up(true)?;
    a.buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    let (a_warning, redirect, _) = sellers_warning_and_buyers_redirect(&a)?;
    let a_deposit = deposit_of(&a)?;
    let mut b = Trade::set_up_with_coins(false, 2)?;
    b.release_swap_partial_signature()?;
    b.close_cooperatively()?;
    let b_warning = &b.seller.model.seller_txs.warning.builder;
    let (b_warning, penalty_of) = (b_warning.signed_tx()?.clone(), b_warning.escrow()?.outpoint);
    let b_deposit = deposit_of(&b)?;
    let mut c = Trade::set_up_with_coins(true, 4)?;
    c.seller.model.decide_to_post_my_warning_tx()?;
    let c_warning = c.seller.model.my_warning_tx()?.tx;
    let claim_of = c.seller.model.seller_txs.warning.builder.escrow()?.outpoint;
    let c_deposit = deposit_of(&c)?;
    let d = driven(a.buyer, &a_deposit, 0)?;
    add_trade(&d, b.buyer, &b_deposit)?;
    let c_model = add_trade(&d, c.seller, &c_deposit)?;
    assert_eq!(
        d.driver.engine.tracked_ids().first(),
        Some(&d.trade_id),
        "A is acted on first"
    );
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    let h_w = d.chain.mine_with(vec![c_warning]).height;
    let claim_from = c_model
        .lock()
        .expect("not poisoned")
        .timelocks()
        .first_claim_tip(h_w);
    // A's Redirect Tx is due one block after A's Warning Tx, C's claim at `claim_from`.
    while d.chain.tip().height + 2 < claim_from {
        d.driver.tick(&mut 0).await;
        d.chain.mine_with(vec![]);
    }
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![a_warning]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![b_warning]);
    assert_eq!(d.chain.tip().height, claim_from);
    assert_eq!(first_spend_at(&d.chain, penalty_of), None);
    assert_eq!(first_spend_at(&d.chain, claim_of), None);
    assert_eq!(sent_txids(&d.chain), vec![], "nothing due before");
    Ok(ThreeTrades {
        d,
        redirect,
        penalty_of,
        claim_of,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_wallet_holds_up_no_penalty_or_claim_of_another_trade_and_its_redirect_goes_alone_when_the_wait_runs_out()
-> Result<()> {
    // Trade A, acted on first, needs the wallet for its Redirect Tx's child. The Penalty Tx of B
    // and the claim of C need none and go out while the sync waits; A's Redirect Tx goes alone
    // once the wait ran out, and the next sync of the block builds its child.
    let t = Box::pin(three_trades_due()).await?;
    let d = &t.d;
    d.driver.memory.set_wallet_wait(Duration::from_secs(3));
    let held = d.wallet.wallet.lock().await;
    let mut sync = sync_of(d);
    let sent = |outpoint| last_sent_spend_of(&d.chain, outpoint).is_some();
    let pending = ready_while(&mut sync, || sent(t.penalty_of) && sent(t.claim_of)).await?;
    assert!(pending, "sent while the sync waits for the wallet");
    let redirect_txid = t.redirect.compute_txid();
    assert!(
        !sent_txids(&d.chain).contains(&redirect_txid),
        "it waits for its child"
    );
    ended_within(&mut sync, LIMIT).await?;
    assert_eq!(
        d.chain.submissions().last(),
        Some(&Submission::Single(t.redirect.clone())),
        "alone once the wait ran out"
    );
    drop(held);
    ended_within(&mut sync_of(d), LIMIT).await?;
    assert_eq!(last_package(&d.chain)?.0, t.redirect, "with its child");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn with_a_free_wallet_every_tx_of_the_three_trades_goes_out_in_the_same_sync() -> Result<()> {
    // The txs that need no wallet go first, also those of trades acted on later; the package
    // whose child needs the wallet follows in the same sync.
    let t = Box::pin(three_trades_due()).await?;
    let d = &t.d;
    ended_within(&mut sync_of(d), LIMIT).await?;
    let (parent, _) = last_package(&d.chain)?;
    assert_eq!(parent, t.redirect);
    let package_at = d.chain.submissions().len() - 1;
    let penalty_at = first_spend_at(&d.chain, t.penalty_of).context("the Penalty Tx")?;
    let claim_at = first_spend_at(&d.chain, t.claim_of).context("the claim")?;
    assert!(penalty_at < package_at, "{:?}", d.chain.submissions());
    assert!(claim_at < package_at, "{:?}", d.chain.submissions());
    assert_eq!(sent_alone(&d.chain, t.redirect.compute_txid()), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_wallet_holds_up_no_presigned_redirect_or_swap_tx_of_another_trade() -> Result<()> {
    // Trade A's buyer, acted on first, is to import its payout key from the seller's Swap Tx in
    // a block, which needs the wallet. Trade B's buyer answers the seller's Warning Tx with its
    // presigned Redirect Tx, and trade C's released seller sends its due Swap Tx, each alone as
    // no relay floor asks for a child: both go out while the sync waits for the wallet, and A
    // closes once the wallet is free.
    let a = trade_with_signed_swap_tx()?;
    let swap_tx = a.seller.model.swap_tx.builder.signed_tx()?.clone();
    let a_deposit = deposit_of(&a)?;
    let b = Trade::set_up_with_coins(false, 2)?;
    let (b_warning, redirect, _) = sellers_warning_and_buyers_redirect(&b)?;
    let b_deposit = deposit_of(&b)?;
    let mut c = Trade::set_up_with_coins(true, 4)?;
    c.release_swap_partial_signature()?;
    c.seller.model.compute_signed_swap_tx()?;
    c.seller.model.set_seller_ready_to_release()?;
    let c_swap_txid = c.seller.model.swap_tx.builder.signed_tx()?.compute_txid();
    let c_deposit = deposit_of(&c)?;
    let d = driven(a.buyer, &a_deposit, 0)?;
    add_trade(&d, b.buyer, &b_deposit)?;
    let c_model = add_trade(&d, c.seller, &c_deposit)?;
    assert_eq!(
        d.driver.engine.tracked_ids().first(),
        Some(&d.trade_id),
        "A is acted on first"
    );
    // C's Swap Tx is due one block after its release tip, at the sync under test.
    let released_at = d.chain.tip().height + 1;
    c_model
        .lock()
        .expect("not poisoned")
        .record_release_tip(released_at);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![b_warning]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![swap_tx]);
    assert_eq!(sent_txids(&d.chain), vec![], "nothing due before");
    d.driver.memory.set_wallet_wait(LIMIT * 2);
    let held = d.wallet.wallet.lock().await;
    let mut sync = sync_of(&d);
    let redirect_txid = redirect.compute_txid();
    let sent = |txid| sent_txids(&d.chain).contains(&txid);
    let pending = ready_while(&mut sync, || sent(redirect_txid) && sent(c_swap_txid)).await?;
    assert!(pending, "sent while the sync waits for the wallet");
    assert!(!is_closed(&d.model), "the key import waits");
    drop(held);
    ended_within(&mut sync, LIMIT).await?;
    assert!(is_closed(&d.model), "closed once the wallet is free");
    let mut all_sent = sent_txids(&d.chain);
    all_sent.sort();
    let mut due = vec![redirect_txid, c_swap_txid];
    due.sort();
    assert_eq!(all_sent, due);
    assert_eq!(sent_alone(&d.chain, redirect_txid), 1, "alone");
    assert_eq!(sent_alone(&d.chain, c_swap_txid), 1, "alone");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_wallet_holds_up_no_penalty_of_a_trade_whose_reserve_hold_is_to_end() -> Result<()> {
    // The cooperative close released the buyer's Redirect reserve, whose hold the wallet ends.
    // The seller's Warning Tx confirms: the Penalty Tx goes out while the wallet is held, and
    // the hold ends at a sync with the wallet free.
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    let warning = &trade.seller.model.seller_txs.warning.builder;
    let (warning_tx, escrow) = (warning.signed_tx()?.clone(), warning.escrow()?.outpoint);
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.mine_with(vec![warning_tx]);
    // The Penalty Tx is shown sent while the sync waits for the held wallet, and the hold ends
    // in the same sync once the wallet is free.
    d.driver.memory.set_wallet_wait(LIMIT * 2);
    let held = d.wallet.wallet.lock().await;
    let mut sync = sync_of(&d);
    let sent = || last_sent_spend_of(&d.chain, escrow).is_some();
    let pending = ready_while(&mut sync, sent).await?;
    assert!(pending, "sent while the sync waits for the wallet");
    assert!(lock_model(&d).redirect_reserve_released(), "stored");
    assert_eq!(held.reserved_utxos().len(), 1, "the wallet was held");
    drop(held);
    ended_within(&mut sync, LIMIT).await?;
    assert_eq!(reserve_holds(&d), vec![], "in the same sync");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_wallet_holds_up_no_redirect_of_a_trade_whose_dead_custom_payout_is_to_go()
-> Result<()> {
    // The buyer's Warning Tx beat the seller's sent custom payout, which the wallet is to forget.
    // The seller's Redirect Tx, with no child as no relay floor asks for one, goes out while the
    // wallet is held, and the payout is forgotten at a sync with the wallet free.
    let mut trade = Trade::set_up(true)?;
    let payout = sign_custom_payout_on_both_sides(&mut trade)?;
    assert!(trade.seller.model.close_with_custom_payout()?);
    let warning_tx = trade.buyer.model.my_warning_tx()?.tx;
    let redirect_txid = trade
        .seller
        .model
        .seller_txs
        .redirect
        .builder
        .signed_tx()?
        .compute_txid();
    let deposit = deposit_of(&trade)?;
    trade.seller.wallet.forget_fails = true;
    let d = driven(trade.seller, &deposit, 0)?;
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.wallet.wallet.lock().await.forget_fails = false;
    d.chain.mine_with(vec![]);
    // The Redirect Tx is shown sent while the sync waits for the held wallet, and the payout is
    // forgotten in the same sync once the wallet is free.
    d.driver.memory.set_wallet_wait(LIMIT * 2);
    let held = d.wallet.wallet.lock().await;
    let mut sync = sync_of(&d);
    let pending = ready_while(&mut sync, || sent_txids(&d.chain).contains(&redirect_txid)).await?;
    assert!(pending, "sent while the sync waits for the wallet");
    assert_eq!(held.forgotten, [], "the wallet was held");
    drop(held);
    ended_within(&mut sync, LIMIT).await?;
    assert_eq!(
        d.wallet.wallet.lock().await.forgotten,
        [payout.compute_txid()]
    );
    Ok(())
}

/// The buyer of a trade whose seller's Warning Tx confirmed a block ago, with the relay floor
/// above its Redirect Tx's presigned rate and a wallet coin for a child: its Redirect Tx is due.
async fn redirect_due() -> Result<(Driven, Transaction)> {
    let mut trade = Trade::set_up(true)?;
    trade
        .buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    let (warning_tx, redirect_tx, _) = sellers_warning_and_buyers_redirect(&trade)?;
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    Ok((d, redirect_tx))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_busy_for_two_syncs_leaves_each_child_to_the_third_sync_of_the_same_block()
-> Result<()> {
    // A child the wallet could not be had for is looked at again at the next sync, also within
    // the block, and a parent queued before is not sent again by the driver.
    // A fresh Redirect Tx goes alone once, then gets its child.
    let (d, redirect) = Box::pin(redirect_due()).await?;
    d.driver.memory.set_wallet_wait(Duration::from_millis(200));
    held_sync(&d).await?;
    held_sync(&d).await?;
    assert_eq!(
        sent_alone(&d.chain, redirect.compute_txid()),
        1,
        "a fresh Redirect Tx"
    );
    assert_eq!(d.driver.memory.missed_wallet_syncs(), 2, "counted");
    d.driver.tick(&mut 0).await;
    assert_eq!(last_package(&d.chain)?.0, redirect, "a fresh Redirect Tx");
    assert_eq!(d.driver.memory.missed_wallet_syncs(), 0, "reset");

    // A Redirect Tx queued alone, as the wallet had no spare coin, which then gets one.
    let trade = Trade::set_up(true)?;
    let (warning_tx, redirect, _) = sellers_warning_and_buyers_redirect(&trade)?;
    let redirect_txid = redirect.compute_txid();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.driver.memory.set_wallet_wait(Duration::from_millis(200));
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    assert!(d.driver.engine.is_queued(redirect_txid), "queued alone");
    d.wallet
        .wallet
        .lock()
        .await
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    d.chain.mine_with(vec![]);
    held_sync(&d).await?;
    let sent = sent_alone(&d.chain, redirect_txid);
    held_sync(&d).await?;
    assert_eq!(
        sent_alone(&d.chain, redirect_txid),
        sent,
        "a Redirect Tx queued alone"
    );
    d.driver.tick(&mut 0).await;
    assert_eq!(
        last_package(&d.chain)?.0,
        redirect,
        "a Redirect Tx queued alone"
    );

    // A queued package that a risen relay floor calls to bump, from the reserve.
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    let deposit = deposit_of(&trade)?;
    trade.buyer.wallet.learn_confirmed(&deposit)?;
    let reserve = trade.buyer.model.redirect_reserve()?.context("a reserve")?;
    lock_all_coins_but(&mut trade.buyer.wallet, reserve.outpoint)?;
    let (warning_tx, redirect, _) = sellers_warning_and_buyers_redirect(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.driver.memory.set_wallet_wait(Duration::from_millis(200));
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let (_, first_child) = last_package(&d.chain)?;
    d.chain.set_relay_floor(Some(times_fee_rate(5)));
    d.chain.mine_with(vec![]);
    held_sync(&d).await?;
    held_sync(&d).await?;
    assert_eq!(last_package(&d.chain)?.1, first_child, "a queued package");
    assert!(
        package_queued(&d, &first_child),
        "a queued package stays queued"
    );
    assert_eq!(
        sent_alone(&d.chain, redirect.compute_txid()),
        0,
        "nor goes alone"
    );
    d.driver.tick(&mut 0).await;
    let (parent, child) = last_package(&d.chain)?;
    assert_eq!(parent, redirect, "a queued package");
    assert_ne!(child, first_child, "a queued package gets a new child");

    // A due Swap Tx goes alone once, then gets its child.
    let (d, _, swap_tx) = released_seller(Some(0))?;
    d.driver.memory.set_wallet_wait(Duration::from_millis(200));
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    d.chain.mine();
    held_sync(&d).await?;
    held_sync(&d).await?;
    assert_eq!(
        sent_alone(&d.chain, swap_tx.compute_txid()),
        1,
        "a due Swap Tx"
    );
    assert!(is_closed(&d.model), "a due Swap Tx");
    d.driver.tick(&mut 0).await;
    let packages = sent_packages(&d.chain);
    let [(parent, _)] = packages.as_slice() else {
        anyhow::bail!("one package: {:?}", d.chain.submissions());
    };
    assert_eq!(*parent, swap_tx, "a due Swap Tx");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_wallet_work_of_several_trades_waits_for_the_wallet_once_and_is_done_once_it_is_free()
-> Result<()> {
    // A reclaim (the daemon's own seller, whose Deposit Tx it never published), a key import
    // (trade D's buyer, whose seller's Swap Tx confirmed) and the end of a reserve hold (trade
    // B, its hold in this wallet) in one sync: one wait for all three, and all three are done at
    // a sync in which the wallet comes free within the wait. A child, which needs the coins of
    // its own trader's wallet, has its own tests above and below.
    let d = driven_on(Trade::set_up_with_coins(false, 4)?.seller, None, 0)?;
    let mut b = Trade::set_up_with_reserves(false, 1)?;
    b.release_swap_partial_signature()?;
    b.close_cooperatively()?;
    let b_id = b.buyer.model.trade_id.clone();
    let b_coin = d
        .wallet
        .wallet
        .lock()
        .await
        .add_confirmed_coin(Amount::from_sat(20_000))?;
    d.wallet
        .wallet
        .lock()
        .await
        .reserve_utxos(&b_id, &[b_coin])?;
    let b_deposit = deposit_of(&b)?;
    add_trade(&d, b.buyer, &b_deposit)?;
    let mut d_trade = Trade::set_up_with_coins(true, 2)?;
    d_trade.release_swap_partial_signature()?;
    d_trade.seller.model.compute_signed_swap_tx()?;
    let swap_tx = d_trade.seller.model.swap_tx.builder.signed_tx()?.clone();
    let d_deposit = deposit_of(&d_trade)?;
    let d_model = add_trade(&d, d_trade.buyer, &d_deposit)?;
    d.chain.mine_with(vec![swap_tx]);
    let tip = d.chain.tip().height;
    lock_model(&d).set_deposit_clock_for_test(Some(tip - 3));
    let coins = lock_model(&d).my_deposit_inputs()?;
    let reclaimed = || coins.iter().any(|c| first_spend_at(&d.chain, *c).is_some());

    let wait = Duration::from_secs(2);
    d.driver.memory.set_wallet_wait(wait);
    let held = d.wallet.wallet.lock().await;
    let (started, locks) = (Instant::now(), wallet_locks(&d));
    ended_within(&mut sync_of(&d), LIMIT).await?;
    let took = started.elapsed();
    assert!(took >= wait, "it waited: {took:?}");
    assert_eq!(wallet_locks(&d), locks + 1, "once");
    assert!(!reclaimed(), "the wallet was held");
    assert!(!is_closed(&d_model), "the wallet was held");
    assert_eq!(held.reserved_utxos(), vec![(b_coin, b_id.clone())]);
    drop(held);

    d.driver.memory.set_wallet_wait(LIMIT * 2);
    let held = d.wallet.wallet.lock().await;
    let locks = wallet_locks(&d);
    let mut sync = sync_of(&d);
    assert!(
        pending_after(&mut sync, Duration::from_millis(200)).await,
        "it waits"
    );
    drop(held);
    ended_within(&mut sync, LIMIT).await?;
    assert_eq!(wallet_locks(&d), locks + 1, "once");
    assert!(reclaimed(), "{:?}", d.chain.submissions());
    assert!(is_closed(&d_model), "closed on the Swap Tx");
    let wallet = d.wallet.wallet.lock().await;
    assert_eq!(wallet.imported_keys.len(), 1, "its payout key");
    assert_eq!(wallet.reserved_utxos(), vec![], "B's hold ended");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_child_and_a_key_import_of_two_trades_are_done_in_one_wait() -> Result<()> {
    // Trade A's buyer, acted on first, imports its payout key from the seller's Swap Tx in a
    // block. Trade B's buyer, whose wallet is the daemon's, as a child spends its own trader's
    // anchor output, answers the seller's Warning Tx with its Redirect Tx, which the relay floor
    // makes want a child. Both are done in the same single wait, in the sync in which the wallet
    // comes free.
    let a = trade_with_signed_swap_tx()?;
    let a_id = a.buyer.model.trade_id.clone();
    let swap_tx = a.seller.model.swap_tx.builder.signed_tx()?.clone();
    let a_deposit = deposit_of(&a)?;
    let mut b = Trade::set_up_with_coins(false, 2)?;
    b.buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    let (b_warning, redirect, _) = sellers_warning_and_buyers_redirect(&b)?;
    let redirect_txid = redirect.compute_txid();
    let b_deposit = deposit_of(&b)?;
    let d = driven(b.buyer, &b_deposit, 0)?;
    let a_model = add_trade(&d, a.buyer, &a_deposit)?;
    assert_eq!(
        d.driver.engine.tracked_ids().first(),
        Some(&a_id),
        "A is acted on first"
    );
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![b_warning]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![swap_tx]);
    assert!(!d.driver.engine.is_queued(redirect_txid));
    assert_eq!(sent_txids(&d.chain), vec![], "nothing due before");
    d.driver.memory.set_wallet_wait(LIMIT * 2);
    let held = d.wallet.wallet.lock().await;
    let locks = wallet_locks(&d);
    let mut sync = sync_of(&d);
    let pending = ready_while(&mut sync, || d.driver.engine.is_queued(redirect_txid)).await?;
    assert!(pending, "B's Redirect Tx is queued before the wait");
    assert!(
        pending_after(&mut sync, Duration::from_millis(200)).await,
        "it waits"
    );
    assert!(!is_closed(&a_model), "the wallet was held");
    drop(held);
    ended_within(&mut sync, LIMIT).await?;
    assert_eq!(wallet_locks(&d), locks + 1, "one wait");
    assert!(is_closed(&a_model), "A closed on the Swap Tx");
    assert_eq!(
        last_package(&d.chain)?.0,
        redirect,
        "B's Redirect Tx with its child"
    );
    assert_eq!(sent_alone(&d.chain, redirect_txid), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_coin_of_a_dropped_child_is_unlocked_before_a_new_child_is_built_in_the_same_sync()
-> Result<()> {
    // The only free coin of the wallet is locked by a child whose entry left the outbox at this
    // sync, which also builds the Redirect Tx's child: the unlock comes first, so the child gets
    // the coin.
    let mut trade = Trade::set_up(true)?;
    let coin = trade
        .buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    trade.buyer.wallet.lock_utxo(coin)?;
    let (warning_tx, redirect, _) = sellers_warning_and_buyers_redirect(&trade)?;
    let parent = Transaction {
        version: Version(3),
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::all_zeros(), 7),
            ..TxIn::default()
        }],
        output: vec![TxOut::NULL],
    };
    let child = Transaction {
        version: Version(3),
        lock_time: absolute::LockTime::ZERO,
        input: [OutPoint::new(parent.compute_txid(), 0), coin]
            .into_iter()
            .map(|previous_output| TxIn {
                previous_output,
                ..TxIn::default()
            })
            .collect(),
        output: vec![],
    };
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.driver.engine.enqueue(&OutboxEntry {
        trade_id: d.trade_id.clone(),
        submission: Submission::Package {
            parent: parent.clone(),
            child,
        },
        parent_fee_rate: None,
        package_fee: None,
    })?;
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.engine.forget(parent.compute_txid());
    assert!(
        d.wallet.wallet.lock().await.is_utxo_locked(coin),
        "still locked"
    );
    d.driver.memory.set_wallet_wait(LIMIT * 2);
    let held = d.wallet.wallet.lock().await;
    let mut sync = sync_of(&d);
    assert!(
        pending_after(&mut sync, Duration::from_millis(200)).await,
        "it waits"
    );
    drop(held);
    ended_within(&mut sync, LIMIT).await?;
    let (parent, child) = last_package(&d.chain)?;
    assert_eq!(parent, redirect);
    assert!(child.input.iter().any(|i| i.previous_output == coin));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_wallet_lock_resends_no_queued_redirect_and_leaves_its_child_to_the_next_sync()
-> Result<()> {
    // A Redirect Tx queued alone wants a child; the wallet's lock fails at the first sync of a
    // block. The outbox resubmits the parent at the block, the driver sends nothing more and
    // reveals no address, and the next sync of the same block builds the child.
    let trade = Trade::set_up(true)?;
    let (warning_tx, redirect, _) = sellers_warning_and_buyers_redirect(&trade)?;
    let redirect_txid = redirect.compute_txid();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    assert!(d.driver.engine.is_queued(redirect_txid), "queued alone");
    d.wallet
        .wallet
        .lock()
        .await
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    d.chain.mine_with(vec![]);
    // The test wallet has one keychain, which bdk reveals a child's change address from although
    // the builder asks for `Internal`; `derivation_index` reads the keychain as given.
    let index = || async {
        d.wallet
            .wallet
            .lock()
            .await
            .wallet
            .derivation_index(KeychainKind::External)
    };
    let (sent, packages, revealed) = (
        sent_alone(&d.chain, redirect_txid),
        sent_packages(&d.chain),
        index().await,
    );
    d.wallet.lock_failures.store(1, Ordering::SeqCst);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        sent_alone(&d.chain, redirect_txid),
        sent + 1,
        "the outbox's one resubmission at the block: {:?}",
        d.chain.submissions()
    );
    assert_eq!(sent_packages(&d.chain), packages, "no child built");
    assert_eq!(index().await, revealed, "no address revealed");
    assert_eq!(
        d.driver.memory.missed_wallet_syncs(),
        1,
        "a failed lock is counted"
    );
    d.driver.tick(&mut 0).await;
    assert_eq!(last_package(&d.chain)?.0, redirect, "at the next sync");
    assert!(index().await > revealed, "the child's change address");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reclaim_that_the_deposit_clock_stopped_while_the_sync_waited_is_not_built() -> Result<()>
{
    let (d, _, _) = unpublished_deposit_maker(0)?;
    d.driver.tick(&mut 0).await;
    d.chain.mine_blocks(2);
    d.driver.tick(&mut 0).await;
    d.chain.mine();
    d.driver.memory.set_wallet_wait(LIMIT * 2);
    let held = d.wallet.wallet.lock().await;
    let locks = wallet_locks(&d);
    let mut sync = sync_of(&d);
    // A pending sync that asked for the wallet holds a reclaim step: its only wallet work.
    let pending = ready_while(&mut sync, || wallet_locks(&d) > locks).await?;
    assert!(pending, "it waits for the wallet");
    assert!(lock_model(&d).stop_deposit_clock());
    drop(held);
    ended_within(&mut sync, LIMIT).await?;
    assert_eq!(sent_txids(&d.chain), vec![], "no reclaim");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_child_whose_parent_left_the_outbox_while_the_sync_waited_queues_nothing() -> Result<()> {
    let (d, redirect) = Box::pin(redirect_due()).await?;
    let redirect_txid = redirect.compute_txid();
    d.driver.memory.set_wallet_wait(LIMIT * 2);
    let held = d.wallet.wallet.lock().await;
    let mut sync = sync_of(&d);
    let pending = ready_while(&mut sync, || d.driver.engine.is_queued(redirect_txid)).await?;
    assert!(pending, "the parent is queued before the wait");
    d.driver.engine.forget(redirect_txid);
    drop(held);
    ended_within(&mut sync, LIMIT).await?;
    assert!(!d.driver.engine.is_queued(redirect_txid), "not put back");
    assert_eq!(sent_packages(&d.chain), vec![]);
    Ok(())
}

/// The buyer of a cooperatively closed trade, whose Redirect reserve's hold ends at its next sync.
fn reserve_hold_to_end() -> Result<Driven> {
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    let deposit = deposit_of(&trade)?;
    driven(trade.buyer, &deposit, 0)
}

#[tokio::test(flavor = "multi_thread")]
async fn housekeeping_alone_waits_for_a_held_wallet_up_to_the_wait() -> Result<()> {
    // The end of a reserve hold waits for the wallet as any wallet work does: a wallet freed
    // within the wait ends the hold in that sync.
    let d = reserve_hold_to_end()?;
    d.driver.memory.set_wallet_wait(LIMIT * 2);
    let held = d.wallet.wallet.lock().await;
    let locks = wallet_locks(&d);
    let mut sync = sync_of(&d);
    let pending = ready_while(&mut sync, || wallet_locks(&d) > locks).await?;
    assert!(pending, "it waits for the wallet");
    // Held a while longer: a wait that gives up at once would end the sync now.
    assert!(
        pending_after(&mut sync, Duration::from_millis(50)).await,
        "it keeps waiting while the wallet is held"
    );
    drop(held);
    ended_within(&mut sync, LIMIT).await?;
    assert_eq!(reserve_holds(&d), vec![], "in that sync");
    assert_eq!(d.driver.memory.missed_wallet_syncs(), 0);

    // A wallet held past the wait leaves the hold to the first sync that gets the wallet.
    let d = reserve_hold_to_end()?;
    d.driver.memory.set_wallet_wait(Duration::from_millis(200));
    held_sync(&d).await?;
    assert_eq!(reserve_holds(&d).len(), 1, "the wait ran out");
    assert_eq!(d.driver.memory.missed_wallet_syncs(), 1, "counted");
    held_sync(&d).await?;
    assert_eq!(reserve_holds(&d).len(), 1, "the wait ran out again");
    assert_eq!(d.driver.memory.missed_wallet_syncs(), 2, "counted");
    d.driver.tick(&mut 0).await;
    assert_eq!(
        reserve_holds(&d),
        vec![],
        "at the first sync with the wallet"
    );
    assert_eq!(d.driver.memory.missed_wallet_syncs(), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn housekeeping_alone_runs_in_the_first_sync_of_a_wallet_held_at_each_sync_start()
-> Result<()> {
    // The wallet's own sync, on the same period, holds the wallet briefly at the start of each
    // chain sync: the end of a reserve hold waits for it and runs in the first sync.
    let d = reserve_hold_to_end()?;
    d.driver.memory.set_wallet_wait(LIMIT * 2);
    let mut ended_at = None;
    for sync_number in 1..=3 {
        let held = d.wallet.wallet.lock().await;
        let locks = wallet_locks(&d);
        let mut sync = sync_of(&d);
        if sync_number == 1 {
            let pending = ready_while(&mut sync, || wallet_locks(&d) > locks).await?;
            assert!(pending, "it asks for the wallet while it is held");
            // Held a while longer: a wait that gives up at once would end the sync now, and only
            // a drop of the hold right after the ask would let it end the hold.
            assert!(
                pending_after(&mut sync, Duration::from_millis(50)).await,
                "it keeps its place while the wallet is held"
            );
        } else {
            pending_after(&mut sync, Duration::from_millis(50)).await;
        }
        drop(held);
        ended_within(&mut sync, LIMIT).await?;
        if ended_at.is_none() && reserve_holds(&d).is_empty() {
            ended_at = Some(sync_number);
        }
    }
    assert_eq!(ended_at, Some(1), "the hold ends at the first sync");
    assert_eq!(d.driver.memory.missed_wallet_syncs(), 0, "no sync missed");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trade_closed_on_a_swap_tx_in_a_block_does_not_wait_for_a_held_wallet() -> Result<()> {
    // The key import is done once: a buyer's trade closed on the Swap Tx makes the later syncs
    // wait for nothing.
    let trade = trade_with_signed_swap_tx()?;
    let swap_tx = trade.seller.model.swap_tx.builder.signed_tx()?.clone();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.mine_with(vec![swap_tx]);
    d.driver.tick(&mut 0).await;
    assert!(is_closed(&d.model));
    d.chain.mine();
    d.driver.memory.set_wallet_wait(LIMIT * 2);
    let _held = d.wallet.wallet.lock().await;
    ended_within(&mut sync_of(&d), LIMIT / 2).await?;
    Ok(())
}

/// `d`'s daemon restarted over the same chain, wallet and store in `dir`, before its first sync.
fn restarted(
    d: Driven,
    dir: &std::path::Path,
) -> (ChainDriver, Arc<chain::mock::MockChain>, Arc<DriverWallet>) {
    let Driven {
        driver,
        chain,
        wallet,
        ..
    } = d;
    drop(driver);
    (driver_on(&chain, &wallet, Some(dir)), chain, wallet)
}

/// Whether `coin` is locked in `wallet`, read without the trade side.
fn coin_locked(wallet: &DriverWallet, coin: OutPoint) -> bool {
    let wallet = wallet.wallet.try_lock().expect("the wallet is free");
    wallet.is_utxo_locked(coin)
}

/// Locks a new coin of `wallet` that no trade or queued tx spends, as an aborted setup leaves
/// its coins.
fn stray_lock(wallet: &DriverWallet) -> Result<OutPoint> {
    let mut wallet = wallet.wallet.try_lock().context("the wallet is free")?;
    let coin = wallet.add_confirmed_coin(Amount::from_sat(20_000))?;
    wallet.lock_utxo(coin)?;
    Ok(coin)
}

/// A queued package of another trade whose CPFP child spends `coin`, unlocked, as a stop
/// between the enqueue and the lock leaves it.
fn package_spending(coin: OutPoint) -> OutboxEntry {
    let tx = |input: Vec<OutPoint>| Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: input
            .into_iter()
            .map(|previous_output| TxIn {
                previous_output,
                ..TxIn::default()
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: bdk_wallet::bitcoin::ScriptBuf::new(),
        }],
    };
    let parent = tx(vec![OutPoint::new(Txid::from_byte_array([3; 32]), 7)]);
    let child = tx(vec![OutPoint::new(parent.compute_txid(), 0), coin]);
    OutboxEntry {
        trade_id: "another".to_owned(),
        submission: Submission::Package { parent, child },
        parent_fee_rate: None,
        package_fee: None,
    }
}

/// The setup sweep of the daemon of `driver`, over the same trades, store and wallet.
fn sweep_of(driver: &ChainDriver, wallet: &Arc<DriverWallet>) -> SetupAbort {
    SetupAbort {
        models: Arc::clone(&driver.trade_models),
        durable: Arc::clone(&driver.durable),
        steps: Arc::default(),
        starts: Arc::default(),
        wallet: Arc::clone(wallet) as _,
        wait_limit: WaitLimit::default(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_restart_with_the_wallet_held_a_due_penalty_and_the_outbox_go_out_in_the_first_sync()
-> Result<()> {
    // The first sync after a restart loads the store without the wallet, resubmits the stored
    // outbox entries and sends the Penalty Tx due on the peer's Warning Tx while the wallet is
    // held, then waits for the wallet once. The coins are reconciled at the first sync that gets
    // the wallet.
    let dir = tempfile::tempdir()?;
    let a = Trade::set_up(true)?;
    let (a_warning, redirect, _) = sellers_warning_and_buyers_redirect(&a)?;
    let a_deposit = deposit_of(&a)?;
    let mut b = Trade::set_up_with_coins(false, 2)?;
    b.release_swap_partial_signature()?;
    b.close_cooperatively()?;
    let b_warning = &b.seller.model.seller_txs.warning.builder;
    let (b_warning, penalty_of) = (b_warning.signed_tx()?.clone(), b_warning.escrow()?.outpoint);
    let b_deposit = deposit_of(&b)?;
    let b_redirect = b.buyer.model.my_redirect_tx()?.compute_txid();
    let d = committed(driven_in(a.buyer, &a_deposit, dir.path())?).await?;
    let b_model = add_trade(&d, b.buyer, &b_deposit)?;
    d.driver
        .durable
        .commit(&b_model.lock().expect("not poisoned"))?;
    d.chain.mine_with(vec![a_warning]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let redirect_txid = redirect.compute_txid();
    assert!(
        d.driver.engine.is_queued(redirect_txid),
        "queued in the first run"
    );
    assert!(
        d.chain.evict(redirect_txid),
        "lost from the mempool meanwhile"
    );
    d.chain.mine_with(vec![b_warning]);
    let stray = stray_lock(&d.wallet)?;

    let (driver, chain, wallet) = restarted(d, dir.path());
    let wait = Duration::from_secs(2);
    driver.memory.set_wallet_wait(wait);
    let held = wallet.wallet.lock().await;
    let (started, locks) = (Instant::now(), wallet.locks.load(Ordering::SeqCst));
    let mut sync = tick_of(&driver);
    let sent =
        || last_sent_spend_of(&chain, penalty_of).is_some() && chain.in_mempool(redirect_txid);
    let pending = ready_while(&mut sync, sent).await?;
    // A wait that ran out counts a missed sync before what it leaves is sent.
    let missed_when_sent = driver.memory.missed_wallet_syncs();
    assert!(pending, "sent while the sync waits for the wallet");
    assert_eq!(missed_when_sent, 0, "sent before the wait ran out");
    let penalty = last_sent_spend_of(&chain, penalty_of).expect("sent");
    assert_ne!(
        penalty.compute_txid(),
        b_redirect,
        "the Penalty Tx, not the Redirect Tx"
    );
    ended_within(&mut sync, LIMIT).await?;
    assert!(started.elapsed() >= wait, "it waited for the wallet");
    assert_eq!(wallet.locks.load(Ordering::SeqCst), locks + 1, "once");
    assert_eq!(driver.memory.missed_wallet_syncs(), 1);
    assert!(driver.durable.reconcile_pending());
    assert!(held.is_utxo_locked(stray), "no coin step ran");
    drop(held);
    driver.tick(&mut 0).await;
    assert!(!driver.durable.reconcile_pending());
    assert!(!coin_locked(&wallet, stray), "reconciled at the next sync");
    assert_eq!(driver.memory.missed_wallet_syncs(), 0);
    Ok(())
}

/// A committed trade of a buyer's daemon in `dir`, restarted, with a stray lock in its wallet.
async fn restarted_with_a_stray_lock(
    dir: &std::path::Path,
) -> Result<(ChainDriver, Arc<DriverWallet>, OutPoint)> {
    let trade = Trade::set_up(true)?;
    let deposit = deposit_of(&trade)?;
    let d = committed(driven_in(trade.buyer, &deposit, dir)?).await?;
    let stray = stray_lock(&d.wallet)?;
    let (driver, _, wallet) = restarted(d, dir);
    Ok((driver, wallet, stray))
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_restart_a_sync_with_no_other_wallet_work_waits_once_for_a_held_wallet_and_the_next_reconciles()
-> Result<()> {
    // The reconciliation is the wallet work of the first sync: it waits as any wallet work does,
    // and a driver alone, with no client call and no sweep, runs it.
    let dir = tempfile::tempdir()?;
    let (driver, wallet, stray) = Box::pin(restarted_with_a_stray_lock(dir.path())).await?;
    let wait = Duration::from_millis(500);
    driver.memory.set_wallet_wait(wait);
    {
        let _held = wallet.wallet.lock().await;
        let (started, locks) = (Instant::now(), wallet.locks.load(Ordering::SeqCst));
        ended_within(&mut tick_of(&driver), LIMIT).await?;
        assert!(started.elapsed() >= wait, "it waited for the wallet");
        assert_eq!(wallet.locks.load(Ordering::SeqCst), locks + 1, "once");
    }
    assert_eq!(driver.memory.missed_wallet_syncs(), 1);
    assert!(driver.durable.reconcile_pending());
    assert!(coin_locked(&wallet, stray));
    driver.tick(&mut 0).await;
    assert!(!driver.durable.reconcile_pending());
    assert!(
        !coin_locked(&wallet, stray),
        "reconciled by the driver alone"
    );
    assert_eq!(driver.memory.missed_wallet_syncs(), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_restart_the_reconciliation_runs_in_the_first_sync_of_a_wallet_held_at_each_sync_start()
-> Result<()> {
    // The wallet's own sync, on the same period, holds the wallet briefly at the start of each
    // chain sync: a reconciliation that is the only wallet work keeps its place in the queue and
    // runs in the first sync.
    let dir = tempfile::tempdir()?;
    let (driver, wallet, stray) = Box::pin(restarted_with_a_stray_lock(dir.path())).await?;
    driver.memory.set_wallet_wait(LIMIT * 2);
    let locks = || wallet.locks.load(Ordering::SeqCst);
    let mut reconciled_at = None;
    for sync_number in 1..=3 {
        let held = wallet.wallet.lock().await;
        let before = locks();
        let mut sync = tick_of(&driver);
        if sync_number == 1 {
            let pending = ready_while(&mut sync, || locks() > before).await?;
            assert!(pending, "it asks for the wallet while it is held");
            // Held a while longer: a wait that gives up at once would end the sync now, and only
            // a drop of the hold right after the ask would let it reconcile.
            assert!(
                pending_after(&mut sync, Duration::from_millis(50)).await,
                "it keeps its place while the wallet is held"
            );
        } else {
            pending_after(&mut sync, Duration::from_millis(50)).await;
        }
        drop(held);
        ended_within(&mut sync, LIMIT).await?;
        if reconciled_at.is_none() && !driver.durable.reconcile_pending() {
            reconciled_at = Some(sync_number);
        }
    }
    assert_eq!(reconciled_at, Some(1), "in the first sync");
    assert!(!coin_locked(&wallet, stray));
    assert_eq!(driver.memory.missed_wallet_syncs(), 0, "no sync missed");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_restart_a_failed_wallet_lock_leaves_the_reconciliation_to_the_next_sync()
-> Result<()> {
    // A wallet that fails at the first try keeps the whole reconciliation for a later use of
    // the wallet in the same run, the lost lock of a queued child included, rather than for the
    // next restart.
    let dir = tempfile::tempdir()?;
    let mut trade = Trade::set_up(true)?;
    let child_coin = trade
        .buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(30_000))?;
    let deposit = deposit_of(&trade)?;
    let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
    d.driver.engine.enqueue(&package_spending(child_coin))?;
    let stray = stray_lock(&d.wallet)?;
    let (driver, _, wallet) = restarted(d, dir.path());
    wallet.lock_failures.store(1, Ordering::SeqCst);
    driver.tick(&mut 0).await;
    let after_first = (
        driver.durable.reconcile_pending(),
        driver.memory.missed_wallet_syncs(),
        coin_locked(&wallet, stray),
    );
    driver.tick(&mut 0).await;
    assert!(coin_locked(&wallet, child_coin), "locked again in this run");
    assert!(!coin_locked(&wallet, stray), "released in this run");
    assert_eq!(after_first, (true, 1, true), "the first sync left it all");
    assert!(!driver.durable.reconcile_pending());
    Ok(())
}

/// A buyer's daemon in `dir`, restarted with its trade's Redirect Tx due with a CPFP child from
/// a wallet coin at the second sync, a block after the first, with the trade's id, the coin and
/// the Redirect Tx.
struct ChildDue {
    driver: ChainDriver,
    chain: Arc<chain::mock::MockChain>,
    wallet: Arc<DriverWallet>,
    trade_id: String,
    coin: OutPoint,
    redirect: Txid,
}

async fn restarted_with_a_child_due(
    dir: &std::path::Path,
    queued: impl FnOnce(OutPoint) -> Option<OutboxEntry>,
) -> Result<ChildDue> {
    let mut trade = Trade::set_up(true)?;
    let coin = trade
        .buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    let (warning, redirect, _) = sellers_warning_and_buyers_redirect(&trade)?;
    let deposit = deposit_of(&trade)?;
    let d = committed(driven_in(trade.buyer, &deposit, dir)?).await?;
    if let Some(entry) = queued(coin) {
        d.driver.engine.enqueue(&entry)?;
    }
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.chain.mine_with(vec![warning]);
    d.chain.mine_with(vec![]);
    let trade_id = d.trade_id.clone();
    let (driver, chain, wallet) = restarted(d, dir);
    Ok(ChildDue {
        driver,
        chain,
        wallet,
        trade_id,
        coin,
        redirect: redirect.compute_txid(),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_restart_the_driver_and_the_sweep_in_either_order_keep_a_new_childs_coins_and_drop_a_stray_lock()
-> Result<()> {
    // Whichever of the two takes the wallet first, the coins of the child that the first sync
    // builds stay locked and the stray lock goes.
    for driver_first in [true, false] {
        let dir = tempfile::tempdir()?;
        let ChildDue {
            driver,
            chain,
            wallet,
            trade_id,
            ..
        } = Box::pin(restarted_with_a_child_due(dir.path(), |_| None)).await?;
        let stray = stray_lock(&wallet)?;
        let sweep = sweep_of(&driver, &wallet);
        if driver_first {
            driver.tick(&mut 0).await;
            chain.mine_with(vec![]);
            driver.tick(&mut 0).await;
            sweep.sweep_once().await;
        } else {
            sweep.sweep_once().await;
            driver.tick(&mut 0).await;
            chain.mine_with(vec![]);
            driver.tick(&mut 0).await;
        }
        let (parent, child) = last_package(&chain).context(driver_first)?;
        let parent_txid = parent.compute_txid();
        let child_coins: BTreeSet<OutPoint> = child
            .input
            .iter()
            .map(|input| input.previous_output)
            .filter(|coin| coin.txid != parent_txid)
            .collect();
        let model = driver
            .trade_models
            .get_trade_model(&trade_id)
            .context("loaded")?;
        let mut expected: BTreeSet<OutPoint> = lock_model_of(&model)
            .my_deposit_inputs()?
            .into_iter()
            .collect();
        expected.extend(child_coins.iter().copied());
        let locked: BTreeSet<OutPoint> = wallet
            .wallet
            .try_lock()
            .context("the wallet is free")?
            .list_locked_utxos()
            .into_iter()
            .collect();
        assert!(!child_coins.is_empty(), "driver first: {driver_first}");
        assert_eq!(
            locked, expected,
            "driver first: {driver_first}, stray {stray}"
        );
        assert!(!driver.durable.reconcile_pending());
    }
    Ok(())
}

fn lock_model_of(model: &Mutex<TradeModel>) -> std::sync::MutexGuard<'_, TradeModel> {
    model.lock().expect("not poisoned")
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_restart_a_new_child_never_takes_a_coin_whose_lock_a_queued_child_lost()
-> Result<()> {
    // The only coin for a child is one that a queued CPFP child spends but whose lock was lost:
    // the sync that first gets the wallet locks it again before it builds anything, so the
    // Redirect Tx goes without a child rather than with one that double-spends the queued
    // child's coin.
    let dir = tempfile::tempdir()?;
    let ChildDue {
        driver,
        chain,
        wallet,
        trade_id,
        coin,
        redirect,
    } = Box::pin(restarted_with_a_child_due(dir.path(), |coin| {
        Some(package_spending(coin))
    }))
    .await?;
    assert!(!coin_locked(&wallet, coin), "the lock was lost");
    driver.memory.set_wallet_wait(Duration::from_millis(200));
    {
        let _held = wallet.wallet.lock().await;
        driver.tick(&mut 0).await;
    }
    assert!(
        driver.durable.reconcile_pending(),
        "left to the sync with the child"
    );
    chain.mine_with(vec![]);
    driver.tick(&mut 0).await;
    assert!(!driver.durable.reconcile_pending());
    assert!(coin_locked(&wallet, coin), "locked again");
    let spends_coin = |tx: &Transaction| tx.input.iter().any(|i| i.previous_output == coin);
    let queued = driver.engine.queued_for(&trade_id);
    assert!(
        !queued
            .iter()
            .any(|e| e.submission.txs().into_iter().any(spends_coin)),
        "{queued:?}"
    );
    let planted = package_spending(coin).submission;
    let others = chain.submissions().into_iter().filter(|s| *s != planted);
    assert!(
        !others
            .into_iter()
            .any(|s| s.txs().into_iter().any(spends_coin))
    );
    assert_eq!(
        sent_alone(&chain, redirect),
        1,
        "the Redirect Tx went out alone"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_restart_a_reserve_released_before_the_reconciliation_is_not_held_again()
-> Result<()> {
    // The restart finds the hold of a cooperatively closed trade's reserve whose release is due:
    // the first sync stores the release and ends the hold, and no later use of the wallet in
    // the run, the setup sweep's included, takes it again. With a row that does not load, no
    // sweep of stray locks follows the restored holds to end a hold taken again.
    for another_row_unreadable in [false, true] {
        let dir = tempfile::tempdir()?;
        let mut trade = Trade::set_up_with_reserves(true, 1)?;
        trade.release_swap_partial_signature()?;
        trade.close_cooperatively()?;
        let deposit = deposit_of(&trade)?;
        let d = driven_in(trade.buyer, &deposit, dir.path())?;
        d.driver
            .durable
            .open(&d.driver.trade_models, &*d.wallet)
            .await?;
        d.driver.durable.commit(&lock_model(&d))?;
        if another_row_unreadable {
            let store = d.driver.durable.store().context("open")?;
            store.commit(
                &TradeRow {
                    trade_id: "damaged",
                    role: "SellerAsMaker",
                    network: "regtest",
                    state: "Deposit",
                    error_state: None,
                    state_seq: 1,
                    status: RowStatus::Live,
                    record: b"not a record",
                },
                None,
            )?;
        }
        assert_eq!(reserve_holds(&d).len(), 1, "stored with its hold");
        let (driver, _, wallet) = restarted(d, dir.path());
        let holds = || {
            let wallet = wallet.wallet.try_lock().expect("the wallet is free");
            wallet.reserved_utxos()
        };
        let case = format!("another row unreadable: {another_row_unreadable}");
        driver.tick(&mut 0).await;
        assert_eq!(
            driver.durable.unavailable_kind("damaged").is_some(),
            another_row_unreadable,
            "{case}"
        );
        assert_eq!(holds(), vec![], "ended at the first sync, {case}");
        sweep_of(&driver, &wallet).sweep_once().await;
        assert_eq!(holds(), vec![], "not held again by the sweep, {case}");
        driver.tick(&mut 0).await;
        assert_eq!(holds(), vec![], "nor later, {case}");
    }
    Ok(())
}
