//! The chain driver while the store refuses every commit of a trade, as after a commit that failed
//! and was written all the same, or under a store that was replaced (INV-0004-28).

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context as _;
use bdk_wallet::KeychainKind;
use bdk_wallet::bitcoin::{Amount, FeeRate, OutPoint, Transaction, Txid};
use chain::observe::Submission;
use protocol::state::{ClosureType, TradeErrorState, TradeState};

use super::{
    Driven, Result, Trade, Trader, deposit_of, driven_in, driven_with, driver_on,
    last_sent_spend_of, lock_model, mine_to_claim_tip, queued_reclaim, reserve_holds, sent_txids,
    sign_custom_payout_on_both_sides, state_of, submissions_of, times_fee_rate,
    trade_with_signed_swap_tx,
};
use crate::chain_engine::OutboxEntry;
use crate::protocol::TradeModelStore as _;
use crate::trade_store::{StoreOutbox, TradeStore};

/// Leaves the row as a commit does that the daemon does not know of.
const NEWER: &str = "UPDATE trades SET state_seq = state_seq + 1";
/// Undoes [`NEWER`].
const NEWER_UNDONE: &str = "UPDATE trades SET state_seq = state_seq - 1";
/// As a copy of the store that was put back leaves the row of a trade committed once.
const OLDER: &str = NEWER_UNDONE;
const ABORTED: &str = "UPDATE trades SET status = 'aborted'";
const DELETED: &str = "DELETE FROM trades";
const MALFORMED: &str = "UPDATE trades SET state_seq = -1";

/// `d`, whose trades are in a store, after its first sync and the first commit of its trade.
pub(crate) async fn committed(d: Driven) -> Result<Driven> {
    d.driver.tick(&mut 0).await;
    d.driver.durable.commit(&lock_model(&d))?;
    assert_eq!(d.driver.durable.state_seq(&d.trade_id), 1);
    Ok(d)
}

/// The driver of `trader`, with the Deposit Tx in no block and the deposit clock running, as
/// `SignDepositTx` leaves it.
pub(crate) fn awaiting_deposit(trader: Trader, dir: &Path) -> Result<Driven> {
    let d = driven_with(trader, None, 0, Some(dir))?;
    let start = d.chain.tip().height;
    lock_model(&d).set_deposit_clock_for_test(Some(start));
    Ok(d)
}

/// The Deposit Tx of a new trade and the drivers' traders who may still reclaim their inputs: the
/// buyer, the seller, and the seller to whom the buyer's partial Swap Tx signature came early.
fn reclaiming_traders() -> Result<Vec<(&'static str, Transaction, Trader)>> {
    let (bought, sold, mut early) = (
        Trade::set_up(false)?,
        Trade::set_up(false)?,
        Trade::set_up(false)?,
    );
    early.release_swap_partial_signature()?;
    Ok(vec![
        ("buyer", deposit_of(&bought)?, bought.buyer),
        ("seller", deposit_of(&sold)?, sold.seller),
        ("seller after E", deposit_of(&early)?, early.seller),
    ])
}

fn in_store(d: &Driven, sql: &str) -> Result<()> {
    Ok(d.driver
        .durable
        .store()
        .context("open")?
        .execute_for_test(sql)?)
}

/// The trade's row: its status, number and record, or why it cannot be read.
fn stored_row(d: &Driven) -> Result<String> {
    let row = d.driver.durable.store().context("open")?.trade(&d.trade_id);
    Ok(match row {
        Ok(Some(row)) => format!("{:?} {} {:?}", row.status, row.state_seq, &row.record[..]),
        Ok(None) => "no row".to_owned(),
        Err(e) => e.to_string(),
    })
}

/// The outbox entries in the store in `dir`, as a restart loads them.
fn outbox_on_disk(dir: &Path) -> Result<Vec<OutboxEntry>> {
    let store = Arc::new(TradeStore::open(dir, &[7; 32])?);
    Ok(StoreOutbox::default().attach(store)?.entries)
}

/// The main txs of the outbox entries of `d`'s trade.
fn queued_txids(d: &Driven) -> Vec<Txid> {
    let queued = d.driver.engine.queued_for(&d.trade_id);
    queued.iter().map(OutboxEntry::txid).collect()
}

async fn ticks(d: &Driven, count: u32) {
    for _ in 0..count {
        d.driver.tick(&mut 0).await;
    }
}

/// Mines `warning` and then an empty block, with which the grace for pending messages ends, with
/// a sync of each.
pub(crate) async fn mine_warning(d: &Driven, warning: &Transaction) {
    d.chain.mine_with(vec![warning.clone()]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
}

/// The escrow of `warning`, which a Redirect or Penalty Tx spends.
pub(crate) fn escrow_of(warning: &Transaction) -> OutPoint {
    OutPoint::new(warning.compute_txid(), 0)
}

/// The driver of a buyer in `BuyerReadyToRelease`, the seller's Warning Tx, and the
/// seller's key share, which was not sent yet.
fn buyer_and_sellers_share(
    mut trade: Trade,
    dir: &Path,
) -> Result<(Driven, Transaction, musig2::secp::Scalar)> {
    trade.seller.model.set_seller_ready_to_release()?;
    let share = *trade.seller.model.my_private_key_share_for_peer_output()?;
    let warning = trade.seller.model.my_warning_tx()?.tx;
    let deposit = deposit_of(&trade)?;
    Ok((driven_in(trade.buyer, &deposit, dir)?, warning, share))
}

/// The peer's key share arrives in a step whose commit is refused: the running daemon keeps it.
fn receive_share(d: &Driven, share: musig2::secp::Scalar) -> Result<()> {
    let mut model = lock_model(d);
    model.set_peer_private_key_share_for_my_output(share)?;
    model.aggregate_private_keys_for_my_output()?;
    assert!(d.driver.durable.finish(&mut model, Ok(())).is_err());
    assert!(model.holds_peers_escrow_key());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_warning_is_answered_whatever_the_row_of_the_trade_is() -> Result<()> {
    // INV-0004-28: the answer is the presigned Redirect Tx with its presigned witness, written to
    // the outbox first. It is the only tx that leaves, and nothing is committed. A trade past
    // `Init` has no secret nonce left, so no signature by one can be made on the way either.
    let mut unanswered = vec![];
    let states = [
        TradeState::Deposit,
        TradeState::BuyerReadyToRelease,
        TradeState::SellerReadyToRelease,
    ];
    for (state, buyer_answers) in states.into_iter().flat_map(|s| [(s, false), (s, true)]) {
        if state == TradeState::SellerReadyToRelease && buyer_answers {
            continue;
        }
        for row in [
            None,
            Some(NEWER),
            Some(OLDER),
            Some(ABORTED),
            Some(DELETED),
            Some(MALFORMED),
        ] {
            let case = format!("{state}, buyer answers {buyer_answers}, row {row:?}");
            let mut trade = Trade::set_up(true)?;
            if state != TradeState::Deposit {
                trade.release_swap_partial_signature()?;
            }
            if state == TradeState::SellerReadyToRelease {
                trade.seller.model.compute_signed_swap_tx()?;
                trade.seller.model.set_seller_ready_to_release()?;
            }
            let deposit = deposit_of(&trade)?;
            let (poster, victim) = if buyer_answers {
                (trade.seller, trade.buyer)
            } else {
                (trade.buyer, trade.seller)
            };
            let warning = poster.model.my_warning_tx()?.tx;
            let redirect = victim.model.my_redirect_tx()?;
            let dir = tempfile::tempdir()?;
            let d = committed(driven_in(victim, &deposit, dir.path())?).await?;
            assert_eq!(state_of(&d.model), state);
            let record = lock_model(&d).encode_record();
            if let Some(sql) = row {
                in_store(&d, sql)?;
            }
            let stored = stored_row(&d)?;

            mine_warning(&d, &warning).await;
            ticks(&d, 3).await;
            if last_sent_spend_of(&d.chain, escrow_of(&warning)).as_ref() != Some(&redirect) {
                unanswered.push(case);
                continue;
            }
            assert_eq!(
                d.chain.submissions(),
                [Submission::Single(redirect.clone())],
                "once and alone: {case}"
            );
            let entries = outbox_on_disk(dir.path())?;
            let [entry] = entries.as_slice() else {
                anyhow::bail!("one entry on disk, {entries:?}: {case}");
            };
            assert_eq!(
                entry.submission,
                Submission::Single(redirect.clone()),
                "{case}"
            );

            d.chain.mine();
            ticks(&d, 3).await;
            if row.is_none() {
                assert!(
                    super::is_closed(&d.model),
                    "closed by the Redirect Tx: {case}"
                );
                continue;
            }
            assert_eq!(sent_txids(&d.chain), [redirect.compute_txid()], "{case}");
            let model = lock_model(&d);
            assert_eq!(model.state(), state, "{case}");
            assert_eq!(*model.encode_record(), *record, "{case}");
            assert_eq!(d.driver.durable.state_seq(&d.trade_id), 1, "{case}");
            assert_eq!(stored_row(&d)?, stored, "{case}");
            assert!(!d.driver.durable.is_settled(&d.trade_id), "{case}");
        }
    }
    assert_eq!(unanswered, Vec::<String>::new());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_warning_that_beat_our_queued_one_is_answered_over_a_newer_row() -> Result<()> {
    // The move from our Warning state to the peer's is refused, so the trade stays in ours, and
    // the Redirect Tx answers the Warning Tx that the chain took. No answer spends our own escrow.
    for buyer_answers in [false, true] {
        let dir = tempfile::tempdir()?;
        let trade = Trade::set_up(true)?;
        let deposit = deposit_of(&trade)?;
        let (poster, mut victim) = if buyer_answers {
            (trade.seller, trade.buyer)
        } else {
            (trade.buyer, trade.seller)
        };
        victim.model.decide_to_post_my_warning_tx()?;
        let state = victim.model.state();
        let own_warning = victim.model.my_warning_tx()?.tx;
        let warning = poster.model.my_warning_tx()?.tx;
        let redirect = victim.model.my_redirect_tx()?;
        let d = committed(driven_in(victim, &deposit, dir.path())?).await?;
        d.driver.engine.enqueue(&OutboxEntry {
            trade_id: d.trade_id.clone(),
            submission: Submission::Single(own_warning.clone()),
            parent_fee_rate: None,
            package_fee: None,
        })?;
        in_store(&d, NEWER)?;
        mine_warning(&d, &warning).await;
        ticks(&d, 2).await;
        assert_eq!(
            last_sent_spend_of(&d.chain, escrow_of(&warning)),
            Some(redirect.clone())
        );
        assert_eq!(
            last_sent_spend_of(&d.chain, escrow_of(&own_warning)),
            None,
            "our Warning Tx is in no block"
        );
        let answers = outbox_on_disk(dir.path())?;
        let answers: Vec<_> = answers
            .iter()
            .filter(|e| e.submission.main_tx() != &own_warning)
            .collect();
        assert_eq!(answers.len(), 1, "{answers:?}");
        assert_eq!(answers[0].submission, Submission::Single(redirect));
        assert_eq!(state_of(&d.model), state, "refused");
        assert_eq!(lock_model(&d).error_state(), None, "refused");
        assert!(stored_row(&d)?.starts_with("Live 2 "));
        in_store(&d, NEWER_UNDONE)?;
        d.driver.tick(&mut 0).await;
        assert!(matches!(
            lock_model(&d).error_state(),
            Some(TradeErrorState::ConflictingWarning { .. })
        ));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_warning_that_beat_a_queued_custom_payout_is_answered_over_a_newer_row() -> Result<()>
{
    // The Redirect Tx goes out from `CustomPayoutSigned`, and the wallet forgets the payout that
    // can no longer confirm, which waits for no commit either (INV-0004-28).
    let dir = tempfile::tempdir()?;
    let mut trade = Trade::set_up(true)?;
    let payout = sign_custom_payout_on_both_sides(&mut trade)?.compute_txid();
    let warning = trade.buyer.model.my_warning_tx()?.tx;
    let redirect = trade.seller.model.my_redirect_tx()?;
    let deposit = deposit_of(&trade)?;
    let d = committed(driven_in(trade.seller, &deposit, dir.path())?).await?;
    assert_eq!(state_of(&d.model), TradeState::CustomPayoutSigned);
    assert_eq!(queued_txids(&d), [payout]);
    in_store(&d, NEWER)?;
    mine_warning(&d, &warning).await;
    ticks(&d, 2).await;
    assert_eq!(
        last_sent_spend_of(&d.chain, escrow_of(&warning)),
        Some(redirect.clone())
    );
    let answers = outbox_on_disk(dir.path())?;
    let answers: Vec<_> = answers.iter().filter(|e| e.txid() != payout).collect();
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert_eq!(answers[0].submission, Submission::Single(redirect));
    assert_eq!(d.wallet.wallet.lock().await.forgotten, [payout], "once");
    assert_eq!(state_of(&d.model), TradeState::CustomPayoutSigned);
    assert!(stored_row(&d)?.starts_with("Live 2 "));
    in_store(&d, NEWER_UNDONE)?;
    d.chain.mine();
    ticks(&d, 2).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::SellersRedirect)
    );
    assert_eq!(d.wallet.wallet.lock().await.forgotten, [payout], "once");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_warning_is_answered_while_the_store_fails_every_commit_and_closes_after()
-> Result<()> {
    // A commit that fails and writes nothing, as of a trigger, with an outbox that works.
    for buyer_answers in [false, true] {
        let dir = tempfile::tempdir()?;
        let trade = Trade::set_up(true)?;
        let deposit = deposit_of(&trade)?;
        let (poster, victim) = if buyer_answers {
            (trade.seller, trade.buyer)
        } else {
            (trade.buyer, trade.seller)
        };
        let warning = poster.model.my_warning_tx()?.tx;
        let redirect = victim.model.my_redirect_tx()?;
        let d = committed(driven_in(victim, &deposit, dir.path())?).await?;
        let store = d.driver.durable.store().context("open")?;
        store.fail_commits()?;
        mine_warning(&d, &warning).await;
        assert_eq!(sent_txids(&d.chain), [redirect.compute_txid()]);
        assert_eq!(state_of(&d.model), TradeState::Deposit);
        store.heal_commits()?;
        d.driver.tick(&mut 0).await;
        let (recorded, closure) = if buyer_answers {
            (TradeState::SellersWarning, ClosureType::BuyersRedirect)
        } else {
            (TradeState::BuyersWarning, ClosureType::SellersRedirect)
        };
        assert_eq!(state_of(&d.model), recorded);
        d.chain.mine();
        d.driver.tick(&mut 0).await;
        assert_eq!(state_of(&d.model), TradeState::TradeClosed(closure));
    }
    Ok(())
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_warning_is_answered_after_a_commit_that_failed_once_it_was_written() -> Result<()> {
    // The realistic cause: SQLite's sync of the directory fails, the last part of a commit. While
    // that lasts the outbox write answers an error as well, so nothing is sent, and the Redirect
    // Tx goes out once it ends. The entry is on disk all the same, for a restart to find.
    use crate::trade_store::FailingDirSync;
    for lasting in [false, true] {
        let dir = tempfile::tempdir()?;
        let trade = Trade::set_up(true)?;
        let deposit = deposit_of(&trade)?;
        let warning = trade.seller.model.my_warning_tx()?.tx;
        let redirect = trade.buyer.model.my_redirect_tx()?.compute_txid();
        let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
        let mut fault = Some(FailingDirSync::new(dir.path())?);
        {
            let mut model = lock_model(&d);
            model.set_start_height(1);
            assert!(d.driver.durable.finish(&mut model, Ok(())).is_err());
        }
        if !lasting {
            fault = None;
        }
        assert!(stored_row(&d)?.starts_with("Live 2 "), "written");
        assert!(!d.driver.durable.is_settled(&d.trade_id));
        mine_warning(&d, &warning).await;
        ticks(&d, 2).await;
        if lasting {
            assert_eq!(sent_txids(&d.chain), [], "no send without its entry");
            assert_eq!(queued_txids(&d), []);
            // As a restart would load it.
            let store = d.driver.durable.store().context("open")?;
            let entries = store.outbox_entries()?.entries;
            assert_eq!(entries.len(), 1);
            assert_eq!(
                entries[0].txid(),
                redirect,
                "loaded by a restart once a sync works"
            );
            drop(fault);
            d.driver.tick(&mut 0).await;
        }
        assert_eq!(sent_txids(&d.chain), [redirect], "lasting {lasting}");
        assert_eq!(state_of(&d.model), TradeState::Deposit);
    }
    Ok(())
}

/// A restart while the directory sync fails loads the trade as it is on disk, watches it and
/// sends its queued Redirect Tx again: its defence does not wait for the disk. A stored row may
/// not be durable yet, so no client call is served until a sync succeeds.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_while_the_sync_fails_defends_the_trade_and_serves_no_call() -> Result<()> {
    use crate::trade_store::FailingDirSync;
    let dir = tempfile::tempdir()?;
    let trade = Trade::set_up(true)?;
    let deposit = deposit_of(&trade)?;
    let warning = trade.seller.model.my_warning_tx()?.tx;
    let redirect = trade.buyer.model.my_redirect_tx()?.compute_txid();
    let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
    let fault = FailingDirSync::new(dir.path())?;
    mine_warning(&d, &warning).await;
    ticks(&d, 2).await;
    assert_eq!(sent_txids(&d.chain), [], "no send without its entry");
    let entries = d
        .driver
        .durable
        .store()
        .context("open")?
        .outbox_entries()?
        .entries;
    assert_eq!(entries.len(), 1, "the entry is on disk");

    let Driven {
        driver,
        chain,
        wallet,
        model,
        trade_id,
    } = d;
    drop((driver, model));
    let driver = driver_on(&chain, &wallet, Some(dir.path()));
    for _ in 0..2 {
        driver.tick(&mut 0).await;
    }
    assert!(driver.trade_models.get_trade_model(&trade_id).is_some());
    assert!(driver.engine.tracked_ids().contains(&trade_id), "watched");
    assert_eq!(sent_txids(&chain), [redirect]);
    let trade_wallet = driver.trade_wallet.clone().context("a trade wallet")?;
    let call = driver
        .durable
        .load(&driver.trade_models, &*trade_wallet)
        .await;
    let refused = call.err().and_then(|e| crate::error::detail(&e));
    assert_eq!(
        refused.map(|detail| detail.reason()),
        Some(crate::error::Reason::StoreFailure),
        "no call served"
    );

    drop(fault);
    // The driver retries the sync, once per interval.
    driver.durable.pass_store_retry_interval();
    driver.tick(&mut 0).await;
    driver
        .durable
        .load(&driver.trade_models, &*trade_wallet)
        .await?;
    Ok(())
}

/// A restart whose abort of a setup row writes nothing, as on a full disk (the rollback journal
/// needs room), loads, watches and defends the other trades all the same: the setup is not served
/// and its coins stay locked, as its row is still a setup, until a retry writes the abort.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_whose_setup_abort_writes_nothing_defends_the_trades_and_holds_the_coins()
-> Result<()> {
    use bdk_wallet::bitcoin::Network;
    use wallet::protocol_wallet_api::ProtocolWalletApi as _;

    use crate::durable_trades::setup_record;
    use crate::protocol::{Role, TradeModel};
    use crate::trade_store::{FailingDirSync, RowStatus};

    let dir = tempfile::tempdir()?;
    let trade = Trade::set_up(true)?;
    let deposit = deposit_of(&trade)?;
    let warning = trade.seller.model.my_warning_tx()?.tx;
    let redirect = trade.buyer.model.my_redirect_tx()?.compute_txid();
    let d = driven_in(trade.buyer, &deposit, dir.path())?;
    d.driver.tick(&mut 0).await;
    // The setup's row comes first, so a load that stops at it loads no trade.
    let setup = TradeModel::new("setup".into(), Role::BuyerAsTaker, Network::Regtest);
    d.driver.durable.add_setup(&setup)?;
    let coin = {
        let mut wallet = d.wallet.wallet.lock().await;
        let coin = wallet.add_confirmed_coin(Amount::from_sat(30_000))?;
        wallet.lock_utxo(coin)?;
        coin
    };
    let store = d.driver.durable.store().context("open")?;
    assert!(store.write_setup_record("setup", &setup_record(&[coin]))?);
    d.driver.durable.commit(&lock_model(&d))?;
    // The Redirect Tx is queued on disk and not sent.
    let fault = FailingDirSync::new(dir.path())?;
    mine_warning(&d, &warning).await;
    ticks(&d, 2).await;
    assert_eq!(sent_txids(&d.chain), [], "no send without its entry");
    drop(fault);
    store.execute_for_test(
        "CREATE TRIGGER fail_abort BEFORE UPDATE OF status ON trades \
         WHEN NEW.status = 'aborted' BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
    )?;
    drop(store);

    let Driven {
        driver,
        chain,
        wallet,
        model,
        trade_id,
    } = d;
    drop((driver, model));
    let driver = driver_on(&chain, &wallet, Some(dir.path()));
    ticks_of(&driver, 2).await;
    let store = driver.durable.store().context("loaded")?;
    assert!(driver.trade_models.get_trade_model(&trade_id).is_some());
    assert!(driver.engine.tracked_ids().contains(&trade_id), "watched");
    assert_eq!(sent_txids(&chain), [redirect], "sent again");
    let refused = driver.durable.unavailable("setup").context("not served")?;
    assert_eq!(
        crate::error::detail(&refused).map(|d| d.reason()),
        Some(crate::error::Reason::SetupAborted)
    );
    assert_eq!(
        store.trade("setup")?.context("row")?.status,
        RowStatus::Setup
    );
    assert!(!driver.durable.reconcile_pending(), "the coin steps ran");
    assert!(
        wallet.wallet.lock().await.is_utxo_locked(coin),
        "kept locked"
    );
    assert_eq!(driver.durable.held_back("setup"), [coin]);
    assert_eq!(driver.durable.release_pending("setup"), None);
    let trade_wallet = driver.trade_wallet.clone().context("a trade wallet")?;
    driver
        .durable
        .load(&driver.trade_models, &*trade_wallet)
        .await?;

    // Once the store takes the write, the next retry aborts the row and releases the coin.
    store.execute_for_test("DROP TRIGGER fail_abort;")?;
    driver.tick(&mut 0).await;
    assert_eq!(
        store.trade("setup")?.context("row")?.status,
        RowStatus::Setup,
        "paced"
    );
    driver.durable.pass_store_retry_interval();
    driver.tick(&mut 0).await;
    assert_eq!(
        store.trade("setup")?.context("row")?.status,
        RowStatus::Aborted
    );
    assert_eq!(driver.durable.release_pending("setup"), Some(vec![coin]));
    let mut test_wallet = wallet.wallet.lock().await;
    driver
        .durable
        .retry_releases(&mut *test_wallet, &driver.trade_models);
    assert!(!test_wallet.is_utxo_locked(coin), "released");
    assert_eq!(driver.durable.release_pending("setup"), None);
    Ok(())
}

async fn ticks_of(driver: &crate::chain_driver::ChainDriver, count: u32) {
    for _ in 0..count {
        driver.tick(&mut 0).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_share_that_only_the_running_daemon_holds_gives_the_penalty_over_a_newer_row()
-> Result<()> {
    // The Redirect Tx is queued over the newer row when the seller's key share comes in. The share
    // survives every refused commit, so the Penalty Tx replaces it, and one entry is left.
    let dir = tempfile::tempdir()?;
    let (d, warning, share) = buyer_and_sellers_share(trade_with_signed_swap_tx()?, dir.path())?;
    let d = committed(d).await?;
    let redirect = lock_model(&d).my_redirect_tx()?.compute_txid();
    in_store(&d, NEWER)?;
    mine_warning(&d, &warning).await;
    assert_eq!(queued_txids(&d), [redirect]);
    receive_share(&d, share)?;
    // The mock chain has no replacement by fee: the Redirect Tx leaves its mempool and is refused
    // from now on.
    d.chain.set_below_floor(redirect);
    assert!(d.chain.evict(redirect));
    d.chain.mine_with(vec![]);
    ticks(&d, 2).await;
    let penalty = last_sent_spend_of(&d.chain, escrow_of(&warning)).context("sent")?;
    assert_ne!(penalty.compute_txid(), redirect);
    assert_eq!(queued_txids(&d), [penalty.compute_txid()]);
    let entries = outbox_on_disk(dir.path())?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].submission.main_tx(), &penalty);
    let mined = d.chain.mine();
    ticks(&d, 2).await;
    assert_eq!(
        d.chain.confirmation_height(penalty.compute_txid()),
        Some(mined.height)
    );
    assert_eq!(state_of(&d.model), TradeState::BuyerReadyToRelease);
    assert!(lock_model(&d).holds_peers_escrow_key());
    assert!(stored_row(&d)?.starts_with("Live 2 "));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sellers_unstored_key_share_gives_the_penalty_and_no_swap_tx_over_a_newer_row()
-> Result<()> {
    // The buyer's key share ends the obligation to send the Swap Tx although the step that took
    // it was not stored, and the buyer's Warning Tx is answered with the Penalty Tx alone.
    let dir = tempfile::tempdir()?;
    let mut trade = trade_with_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    let sellers_share = *trade.seller.model.my_private_key_share_for_peer_output()?;
    Trade::close_with(&mut trade.buyer, sellers_share)?;
    let buyers_share = *trade.buyer.model.my_private_key_share_for_peer_output()?;
    let warning = trade.buyer.model.my_warning_tx()?.tx;
    let redirect = trade.seller.model.my_redirect_tx()?.compute_txid();
    let deposit = deposit_of(&trade)?;
    let d = committed(driven_in(trade.seller, &deposit, dir.path())?).await?;
    in_store(&d, NEWER)?;
    receive_share(&d, buyers_share)?;
    d.chain.mine_blocks(4);
    ticks(&d, 2).await;
    assert_eq!(sent_txids(&d.chain), [], "no Swap Tx past its due tip");
    // The Penalty Tx waits for no grace, and a later block would raise its rate.
    d.chain.mine_with(vec![warning.clone()]);
    ticks(&d, 2).await;
    let penalty = last_sent_spend_of(&d.chain, escrow_of(&warning)).context("sent")?;
    assert_ne!(penalty.compute_txid(), redirect);
    assert_eq!(sent_txids(&d.chain), [penalty.compute_txid()]);
    let entries = outbox_on_disk(dir.path())?;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].submission.main_tx(), &penalty);
    assert_eq!(state_of(&d.model), TradeState::SellerReadyToRelease);
    assert!(stored_row(&d)?.starts_with("Live 2 "));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn no_reclaim_follows_a_deposit_in_a_block_though_the_stop_of_its_clock_is_refused()
-> Result<()> {
    // INV-0005-28: the traders may act on a Deposit Tx in a block, so a reorg of it past the
    // deadline brings no reclaim, neither the queued one, which is withdrawn at that block, nor a
    // new or a first one. Nothing of it is in the record or the row.
    let mut reclaimed = vec![];
    for queued in [true, false] {
        for (case, deposit, trader) in reclaiming_traders()? {
            let case = format!("{case}, reclaim queued {queued}");
            let dir = tempfile::tempdir()?;
            let deposit_txid = deposit.compute_txid();
            let d = committed(awaiting_deposit(trader, dir.path())?).await?;
            let sent = if queued {
                vec![queued_reclaim(&d).await?.compute_txid()]
            } else {
                vec![]
            };
            in_store(&d, NEWER)?;
            let record = lock_model(&d).encode_record();
            let row = stored_row(&d)?;
            d.chain.mine_with(vec![deposit.clone()]);
            d.driver.tick(&mut 0).await;
            assert!(
                lock_model(&d).deposit_deadline().is_some(),
                "the stop is refused: {case}"
            );
            assert_eq!(queued_txids(&d), [], "withdrawn: {case}");
            assert_eq!(outbox_on_disk(dir.path())?, [], "on disk too: {case}");
            d.chain.mine_blocks(3);
            d.driver.tick(&mut 0).await;
            assert_eq!(super::deposit_timeout_of(&d), "", "in a block: {case}");

            d.chain.disconnect(4);
            assert_eq!(sent_txids(&d.chain), sent, "before the reorg is seen");
            let submissions = d.chain.submissions().len();
            let revealed = last_address(&d).await;
            for block in 0..6 {
                d.chain.mine_with(vec![]);
                ticks(&d, 2).await;
                if block == 4 {
                    assert!(d.chain.evict(deposit_txid), "not replaced: {case}");
                }
            }
            if sent_txids(&d.chain) != sent {
                reclaimed.push(case);
                continue;
            }
            assert_eq!(
                d.chain.submissions().len(),
                submissions,
                "none sent: {case}"
            );
            assert_eq!(super::deposit_timeout_of(&d), "", "{case}");
            assert_eq!(queued_txids(&d), [], "{case}");
            assert_eq!(last_address(&d).await, revealed, "{case}");
            assert_eq!(lock_model(&d).reclaim_deadline(), None, "{case}");
            assert_eq!(*lock_model(&d).encode_record(), *record, "{case}");
            assert_eq!(stored_row(&d)?, row, "{case}");

            // The stop is still tried at each sync with the Deposit Tx in a block.
            in_store(&d, NEWER_UNDONE)?;
            d.chain.mine_with(vec![deposit]);
            d.driver.tick(&mut 0).await;
            assert_eq!(lock_model(&d).deposit_deadline(), None, "stored: {case}");
            assert_eq!(d.driver.durable.state_seq(&d.trade_id), 2, "{case}");
            assert!(d.driver.durable.is_settled(&d.trade_id), "{case}");
        }
    }
    assert_eq!(reclaimed, Vec::<String>::new());
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deposit_in_no_block_is_reclaimed_over_a_newer_row_also_after_a_reload_or_a_restart()
-> Result<()> {
    // Only a Deposit Tx that was in a block holds the reclaim back: not a refused commit, with the
    // reload that follows it, and not a restart.
    for restart in [false, true] {
        for (case, _, trader) in reclaiming_traders()? {
            let case = format!("{case}, restart {restart}");
            let dir = tempfile::tempdir()?;
            let coins = trader.model.my_deposit_inputs()?;
            let d = committed(awaiting_deposit(trader, dir.path())?).await?;
            in_store(&d, NEWER)?;
            {
                let mut model = lock_model(&d);
                model.set_start_height(1);
                assert!(d.driver.durable.finish(&mut model, Ok(())).is_err());
            }
            let Driven {
                mut driver,
                chain,
                wallet,
                trade_id,
                ..
            } = d;
            if restart {
                drop(driver);
                driver = driver_on(&chain, &wallet, Some(dir.path()));
            }
            driver.tick(&mut 0).await;
            chain.mine_blocks(2);
            driver.tick(&mut 0).await;
            assert_eq!(sent_txids(&chain), [], "before the deadline: {case}");
            chain.mine_with(vec![]);
            driver.tick(&mut 0).await;
            let submissions = chain.submissions();
            let [reclaim] = submissions.as_slice() else {
                anyhow::bail!("one reclaim, {submissions:?}: {case}");
            };
            let inputs = &reclaim.main_tx().input;
            let spent: Vec<_> = inputs.iter().map(|i| i.previous_output).collect();
            assert_eq!(spent, coins, "{case}");
            let status = driver.engine.subscribe(&trade_id).borrow().clone();
            let queued = driver.engine.queued_for(&trade_id);
            let model = driver.trade_models.get_trade_model(&trade_id);
            let model = model.context("loaded")?;
            let model = model.lock().expect("not poisoned");
            assert_eq!(
                crate::chain_driver::deposit_timeout(&model, status.as_ref(), &queued),
                "RECLAIMING",
                "{case}"
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_outbox_reveals_no_address_for_the_child_of_a_tx_that_is_not_queued() -> Result<()>
{
    // Each sync builds the Redirect Tx again, with a child from a wallet coin. The child's change
    // takes a fresh address, so it is not built before the Redirect Tx is queued: a store that
    // fails for hours would pass the gap limit of a restore.
    for newer in [false, true] {
        let dir = tempfile::tempdir()?;
        let mut trade = Trade::set_up(true)?;
        trade
            .buyer
            .wallet
            .add_confirmed_coin(Amount::from_sat(50_000))?;
        let deposit = deposit_of(&trade)?;
        let warning = trade.seller.model.my_warning_tx()?.tx;
        let redirect = trade.buyer.model.my_redirect_tx()?;
        let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
        d.chain.set_relay_floor(Some(times_fee_rate(3)));
        if newer {
            in_store(&d, NEWER)?;
        }
        d.chain.mine_with(vec![warning]);
        d.driver.tick(&mut 0).await;
        let store = d.driver.durable.store().context("open")?;
        store.rename_table_for_test("outbox", "away")?;
        let revealed = last_address(&d).await;
        d.chain.mine_with(vec![]);
        ticks(&d, 5).await;
        assert_eq!(d.chain.submissions(), [], "no send without its entry");
        assert_eq!(
            last_address(&d).await,
            revealed,
            "newer {newer}, five syncs"
        );
        store.rename_table_for_test("away", "outbox")?;
        d.driver.tick(&mut 0).await;
        let submissions = d.chain.submissions();
        assert!(
            matches!(
                submissions.as_slice(),
                [Submission::Package { parent, .. }] if *parent == redirect
            ),
            "{submissions:?}"
        );
        assert_ne!(last_address(&d).await, revealed, "for the child");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_outbox_reveals_one_address_per_block_for_a_child_that_replaces_a_queued_one()
-> Result<()> {
    // The parent cannot be queued first here, as alone it would take the place of its package. So
    // a child is built before the outbox refuses it, at most once per block however many syncs
    // a block has.
    let dir = tempfile::tempdir()?;
    let mut trade = Trade::set_up(true)?;
    trade
        .buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    let deposit = deposit_of(&trade)?;
    let warning = trade.seller.model.my_warning_tx()?.tx;
    let redirect = trade.buyer.model.my_redirect_tx()?.compute_txid();
    let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    in_store(&d, NEWER)?;
    mine_warning(&d, &warning).await;
    let package = d
        .driver
        .engine
        .queued(redirect)
        .context("queued")?
        .submission;
    assert!(matches!(package, Submission::Package { .. }));
    d.chain.set_relay_floor(Some(times_fee_rate(5)));
    let store = d.driver.durable.store().context("open")?;
    store.rename_table_for_test("outbox", "away")?;
    for block in 1..=3 {
        let revealed = last_address(&d).await;
        d.chain.mine_with(vec![]);
        ticks(&d, 3).await;
        assert_eq!(
            last_address(&d).await,
            revealed.map(|i| i + 1),
            "block {block}, three syncs"
        );
    }
    let queued = d.driver.engine.queued(redirect).context("queued")?;
    assert_eq!(queued.submission, package, "the queued package stays");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_outbox_reveals_no_address_for_the_child_of_a_queued_swap_tx() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut trade = trade_with_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    let swap_tx = trade.seller.model.my_swap_tx()?.0.compute_txid();
    let deposit = deposit_of(&trade)?;
    let d = committed(driven_in(trade.seller, &deposit, dir.path())?).await?;
    d.chain.mine_blocks(3);
    d.driver.tick(&mut 0).await;
    assert_eq!(queued_txids(&d), [swap_tx], "due and sent alone");
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    let store = d.driver.durable.store().context("open")?;
    store.rename_table_for_test("outbox", "away")?;
    let revealed = last_address(&d).await;
    for _ in 0..3 {
        d.chain.mine_with(vec![]);
        ticks(&d, 2).await;
    }
    assert_eq!(last_address(&d).await, revealed);
    assert_eq!(queued_txids(&d), [swap_tx]);
    Ok(())
}

/// The one tx that `d` sends once the outbox takes entries again, where `due` makes it due while
/// the outbox takes none. Until then nothing is sent and no address is revealed.
async fn sent_once_the_outbox_takes_it(
    d: &Driven,
    dir: &Path,
    due: impl FnOnce(),
) -> Result<Transaction> {
    in_store(d, NEWER)?;
    let store = d.driver.durable.store().context("open")?;
    store.rename_table_for_test("outbox", "away")?;
    let sent = d.chain.submissions().len();
    let queued = queued_txids(d);
    let revealed = last_address(d).await;
    due();
    ticks(d, 5).await;
    assert_eq!(d.chain.submissions().len(), sent, "no send without entry");
    assert_eq!(queued_txids(d), queued);
    assert_eq!(last_address(d).await, revealed);
    store.rename_table_for_test("away", "outbox")?;
    d.driver.tick(&mut 0).await;
    let submissions = d.chain.submissions();
    let [submission] = &submissions[sent..] else {
        anyhow::bail!("one tx, {:?}", &submissions[sent..]);
    };
    let tx = submission.main_tx().clone();
    let on_disk = outbox_on_disk(dir)?;
    assert!(on_disk.iter().any(|e| &e.submission == submission));
    assert!(stored_row(d)?.starts_with("Live 2 "));
    Ok(tx)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_outbox_sends_no_penalty_claim_or_resumed_tx_until_it_takes_its_entry()
-> Result<()> {
    // The Penalty Tx, which each sync signs anew.
    let dir = tempfile::tempdir()?;
    let (d, warning, share) = buyer_and_sellers_share(trade_with_signed_swap_tx()?, dir.path())?;
    let d = committed(d).await?;
    let redirect = lock_model(&d).my_redirect_tx()?.compute_txid();
    let penalty = sent_once_the_outbox_takes_it(&d, dir.path(), || {
        receive_share(&d, share).expect("kept");
        d.chain.mine_with(vec![warning.clone()]);
    })
    .await?;
    assert_eq!(penalty.input[0].previous_output, escrow_of(&warning));
    assert_ne!(penalty.compute_txid(), redirect);

    // The Claim Tx.
    let dir = tempfile::tempdir()?;
    let mut trade = Trade::set_up(true)?;
    trade.buyer.model.decide_to_post_my_warning_tx()?;
    let warning = trade.buyer.model.my_warning_tx()?.tx;
    let (claim, _) = trade.buyer.model.my_claim_tx()?;
    let deposit = deposit_of(&trade)?;
    let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
    let h_w = d.chain.mine_with(vec![warning]).height;
    d.driver.tick(&mut 0).await;
    let sent = sent_once_the_outbox_takes_it(&d, dir.path(), || mine_to_claim_tip(&d, h_w)).await?;
    assert_eq!(sent, claim);

    // The own Warning Tx, resumed.
    let dir = tempfile::tempdir()?;
    let mut trade = Trade::set_up(true)?;
    trade.buyer.model.decide_to_post_my_warning_tx()?;
    let warning = trade.buyer.model.my_warning_tx()?.tx;
    let deposit = deposit_of(&trade)?;
    let d = driven_in(trade.buyer, &deposit, dir.path())?;
    let first_tip = {
        let h_d = d.chain.tip().height;
        lock_model(&d).timelocks().first_warning_tip(h_d)
    };
    let d = committed(d).await?;
    d.chain
        .set_relay_floor(Some(FeeRate::from_sat_per_kwu(250)));
    let sent = sent_once_the_outbox_takes_it(&d, dir.path(), || {
        d.chain.mine_blocks(first_tip - d.chain.tip().height);
    })
    .await?;
    assert_eq!(sent, warning);

    // The Custom Payout Tx, resumed.
    let dir = tempfile::tempdir()?;
    let mut trade = Trade::set_up(true)?;
    let payout = sign_custom_payout_on_both_sides(&mut trade)?;
    let deposit = deposit_of(&trade)?;
    let d = committed(awaiting_deposit(trade.seller, dir.path())?).await?;
    d.driver.engine.forget(payout.compute_txid());
    d.chain.evict(payout.compute_txid());
    let sent = sent_once_the_outbox_takes_it(&d, dir.path(), || {
        d.chain.mine_with(vec![deposit]);
    })
    .await?;
    assert_eq!(sent, payout);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_queued_by_a_run_that_stopped_before_its_child_gets_one_in_the_next()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut trade = Trade::set_up(true)?;
    trade
        .buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    let deposit = deposit_of(&trade)?;
    let warning = trade.seller.model.my_warning_tx()?.tx;
    let redirect = trade.buyer.model.my_redirect_tx()?;
    let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    in_store(&d, NEWER)?;
    d.chain.mine_with(vec![warning]);
    d.driver.tick(&mut 0).await;
    let parent = OutboxEntry {
        trade_id: d.trade_id.clone(),
        submission: Submission::Single(redirect.clone()),
        parent_fee_rate: Some(super::FEE_RATE),
        package_fee: None,
    };
    d.driver.engine.enqueue(&parent)?;
    let revealed = last_address(&d).await;
    let Driven {
        driver,
        chain,
        wallet,
        trade_id,
        ..
    } = d;
    drop(driver);
    assert_eq!(outbox_on_disk(dir.path())?, [parent]);

    let driver = driver_on(&chain, &wallet, Some(dir.path()));
    for _ in 0..2 {
        chain.mine_with(vec![]);
        driver.tick(&mut 0).await;
        driver.tick(&mut 0).await;
    }
    let queued = driver.engine.queued_for(&trade_id);
    let [entry] = queued.as_slice() else {
        anyhow::bail!("one entry, {queued:?}");
    };
    assert!(
        matches!(&entry.submission, Submission::Package { parent, .. } if *parent == redirect),
        "{entry:?}"
    );
    assert!(chain.submissions().contains(&entry.submission), "sent");
    let wallet = wallet.wallet.lock().await;
    assert_eq!(
        wallet.wallet.derivation_index(KeychainKind::External),
        revealed.map(|i| i + 1),
        "one child"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trade_whose_commits_are_refused_holds_up_no_other_trade() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let stuck = Trade::set_up(true)?;
    let mut other = Trade::with_wallets(false, |role| {
        Ok(super::TestWallet::funded(2 + Trader::keychain(role)))
    })?;
    let nonce_shares = other.exchange_nonce_shares()?;
    let partial_signatures = other.exchange_partial_signatures(nonce_shares)?;
    other.sign_deposit_txs(partial_signatures)?;
    let deposits = [deposit_of(&stuck)?, deposit_of(&other)?];
    let warnings = [
        stuck.seller.model.my_warning_tx()?.tx,
        other.seller.model.my_warning_tx()?.tx,
    ];
    let redirects = [
        stuck.buyer.model.my_redirect_tx()?.compute_txid(),
        other.buyer.model.my_redirect_tx()?.compute_txid(),
    ];
    let d = driven_with(stuck.buyer, None, 0, Some(dir.path()))?;
    let other_id = other.buyer.model.trade_id().to_owned();
    assert_ne!(other_id, d.trade_id);
    let tracked = other.buyer.model.tracked_trade(d.chain.tip().height)?;
    d.driver.engine.track(&other_id, tracked);
    d.chain.mine_with(deposits.to_vec());
    let d = committed(d).await?;
    d.driver.durable.commit(&other.buyer.model)?;
    let models = &d.driver.trade_models;
    assert!(models.add_trade_model(other.buyer.model));
    let other_model = models.get_trade_model(&other_id).context("added")?;
    in_store(&d, &format!("{NEWER} WHERE trade_id = '{}'", d.trade_id))?;
    d.chain.mine_with(warnings.to_vec());
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let sent: BTreeSet<_> = sent_txids(&d.chain).into_iter().collect();
    assert_eq!(sent, BTreeSet::from(redirects));
    assert_eq!(state_of(&d.model), TradeState::Deposit);
    assert_eq!(state_of(&other_model), TradeState::SellersWarning);
    d.chain.mine();
    ticks(&d, 2).await;
    assert_eq!(state_of(&d.model), TradeState::Deposit);
    assert_eq!(
        state_of(&other_model),
        TradeState::TradeClosed(ClosureType::BuyersRedirect)
    );
    assert!(!d.driver.durable.is_settled(&d.trade_id));
    assert!(d.driver.durable.is_settled(&other_id));
    Ok(())
}

/// The index of the last address that the wallet of `d` gave out. Its one descriptor gives the
/// change addresses too.
async fn last_address(d: &Driven) -> Option<u32> {
    let wallet = d.wallet.wallet.lock().await;
    wallet.wallet.derivation_index(KeychainKind::External)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_due_swap_tx_is_sent_though_the_stop_of_the_deposit_clock_is_refused() -> Result<()> {
    // The stop waits for a commit from the first block of the Deposit Tx on. The Swap Tx is queued
    // and sent at its due tip all the same; the trade does not close, as that is a commit, and the
    // tx stays the trade's one entry.
    let dir = tempfile::tempdir()?;
    let mut trade = trade_with_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    let swap_tx = trade.seller.model.my_swap_tx()?.0.compute_txid();
    let deposit = deposit_of(&trade)?;
    let d = committed(awaiting_deposit(trade.seller, dir.path())?).await?;
    in_store(&d, NEWER)?;
    d.chain.mine_with(vec![deposit]);
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), [], "before the due tip");
    d.chain.mine_blocks(3);
    ticks(&d, 3).await;
    assert_eq!(sent_txids(&d.chain), [swap_tx]);
    assert_eq!(queued_txids(&d), [swap_tx]);
    assert_eq!(state_of(&d.model), TradeState::SellerReadyToRelease);
    d.chain.mine();
    ticks(&d, 3).await;
    assert_eq!(sent_txids(&d.chain), [swap_tx]);
    assert_eq!(state_of(&d.model), TradeState::SellerReadyToRelease);
    in_store(&d, NEWER_UNDONE)?;
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::Forced),
        "closed by the first commit that is taken"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_queued_swap_tx_closes_its_trade_though_the_warning_that_beat_it_is_refused() -> Result<()>
{
    // The close on a queued Swap Tx is a commit of its own, so it is taken where it succeeds after
    // the commit of the buyer's Warning Tx failed. The Redirect Tx goes out all the same and closes
    // the trade.
    let dir = tempfile::tempdir()?;
    let mut trade = trade_with_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    let swap_tx = trade.seller.model.my_swap_tx()?.0.compute_txid();
    let warning = trade.buyer.model.my_warning_tx()?.tx;
    let redirect = trade.seller.model.my_redirect_tx()?.compute_txid();
    let deposit = deposit_of(&trade)?;
    let d = committed(driven_in(trade.seller, &deposit, dir.path())?).await?;
    let store = d.driver.durable.store().context("open")?;
    store.fail_commits_to("TradeClosed")?;
    d.chain.mine_blocks(3);
    d.driver.tick(&mut 0).await;
    assert_eq!(queued_txids(&d), [swap_tx], "due");
    assert_eq!(state_of(&d.model), TradeState::SellerReadyToRelease);
    store.heal_commits()?;
    store.fail_commits_to("BuyersWarning")?;
    mine_warning(&d, &warning).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::Forced)
    );
    assert_eq!(sent_txids(&d.chain), [swap_tx, redirect]);
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::SellersRedirect)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_claim_is_sent_though_the_error_state_of_a_reorg_is_refused() -> Result<()> {
    // Our Warning Tx is in another block after a reorg, and its error state waits for a commit.
    let dir = tempfile::tempdir()?;
    let mut trade = Trade::set_up(true)?;
    trade.buyer.model.decide_to_post_my_warning_tx()?;
    let warning = trade.buyer.model.my_warning_tx()?.tx;
    let (claim, _) = trade.buyer.model.my_claim_tx()?;
    let deposit = deposit_of(&trade)?;
    let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
    d.chain.mine_with(vec![warning.clone()]);
    d.driver.tick(&mut 0).await;
    in_store(&d, NEWER)?;
    d.chain.disconnect(1);
    let h_w = d.chain.mine().height;
    assert_eq!(
        d.chain.confirmation_height(warning.compute_txid()),
        Some(h_w)
    );
    mine_to_claim_tip(&d, h_w);
    ticks(&d, 3).await;
    assert_eq!(
        last_sent_spend_of(&d.chain, escrow_of(&warning)),
        Some(claim.clone())
    );
    assert_eq!(queued_txids(&d), [claim.compute_txid()]);
    assert_eq!(lock_model(&d).error_state(), None, "refused");
    assert_eq!(state_of(&d.model), TradeState::BuyersWarning);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reorg_whose_error_state_is_refused_sets_it_once_the_row_is_the_known_one() -> Result<()>
{
    // The evidence of the reorg is kept until its commit succeeds.
    let dir = tempfile::tempdir()?;
    let trade = Trade::set_up(true)?;
    let deposit = deposit_of(&trade)?;
    let warning = trade.seller.model.my_warning_tx()?.tx;
    let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
    let block = d.chain.mine_with(vec![warning.clone()]);
    d.driver.tick(&mut 0).await;
    assert_eq!(state_of(&d.model), TradeState::SellersWarning);
    in_store(&d, NEWER)?;
    d.chain.disconnect(1);
    d.chain.evict(warning.compute_txid());
    d.chain.mine_with(vec![]);
    ticks(&d, 2).await;
    assert_eq!(lock_model(&d).error_state(), None, "refused");
    in_store(&d, NEWER_UNDONE)?;
    d.driver.tick(&mut 0).await;
    assert_eq!(
        lock_model(&d).error_state(),
        Some(&TradeErrorState::Reorged {
            txid: warning.compute_txid(),
            block: block.hash,
        })
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reorg_of_a_spend_first_seen_over_a_refused_commit_sets_no_error_state() -> Result<()> {
    // A spend is the evidence of a reorg only once its commit succeeded: one that was first seen,
    // and answered, while its commit was refused leaves none behind.
    let dir = tempfile::tempdir()?;
    let trade = Trade::set_up(true)?;
    let deposit = deposit_of(&trade)?;
    let warning = trade.seller.model.my_warning_tx()?.tx;
    let redirect = trade.buyer.model.my_redirect_tx()?.compute_txid();
    let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
    in_store(&d, NEWER)?;
    mine_warning(&d, &warning).await;
    assert_eq!(sent_txids(&d.chain), [redirect]);
    d.chain.disconnect(2);
    d.chain.evict(warning.compute_txid());
    d.chain.mine_blocks(3);
    ticks(&d, 2).await;
    in_store(&d, NEWER_UNDONE)?;
    ticks(&d, 2).await;
    assert_eq!(state_of(&d.model), TradeState::Deposit);
    assert_eq!(lock_model(&d).error_state(), None);
    assert_eq!(queued_txids(&d), [redirect], "resubmitted at each block");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_warning_that_a_reorg_took_out_is_resumed_though_the_error_state_is_refused() -> Result<()>
{
    // The trade decided on its Warning Tx before, and nothing else spends a payout.
    let dir = tempfile::tempdir()?;
    let mut trade = Trade::set_up(true)?;
    trade.buyer.model.decide_to_post_my_warning_tx()?;
    let warning = trade.buyer.model.my_warning_tx()?.tx;
    let deposit = deposit_of(&trade)?;
    let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
    d.chain
        .set_relay_floor(Some(FeeRate::from_sat_per_kwu(250)));
    d.chain.mine_with(vec![warning.clone()]);
    d.driver.tick(&mut 0).await;
    in_store(&d, NEWER)?;
    d.chain.disconnect(1);
    d.chain.evict(warning.compute_txid());
    let valid_from = {
        let height = d.chain.tip().height;
        lock_model(&d).timelocks().first_warning_tip(height)
    };
    d.chain.mine_blocks(valid_from - d.chain.tip().height);
    ticks(&d, 2).await;
    assert_eq!(sent_txids(&d.chain), [warning.compute_txid()]);
    assert_eq!(queued_txids(&d), [warning.compute_txid()]);
    assert_eq!(lock_model(&d).error_state(), None, "refused");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_payout_is_resumed_though_the_stop_of_the_deposit_clock_is_refused() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let mut trade = Trade::set_up(true)?;
    let payout = sign_custom_payout_on_both_sides(&mut trade)?.compute_txid();
    let deposit = deposit_of(&trade)?;
    let d = committed(awaiting_deposit(trade.seller, dir.path())?).await?;
    // As of a step that was stored but stopped before its outbox entry.
    d.driver.engine.forget(payout);
    d.chain.evict(payout);
    let sent = submissions_of(&d.chain, payout);
    in_store(&d, NEWER)?;
    d.chain.mine_with(vec![deposit]);
    d.driver.tick(&mut 0).await;
    assert!(
        lock_model(&d).deposit_clock.is_some(),
        "the stop is refused"
    );
    assert_eq!(submissions_of(&d.chain, payout), sent + 1);
    assert_eq!(queued_txids(&d), [payout]);
    assert_eq!(state_of(&d.model), TradeState::CustomPayoutSigned);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_release_of_the_reserve_leaves_its_hold_while_a_chain_fact_waits() -> Result<()> {
    // The key share ends the need of the Redirect reserve, but the mark is not stored, so the
    // wallet keeps its hold until it is.
    let dir = tempfile::tempdir()?;
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    trade.release_swap_partial_signature()?;
    trade.seller.model.compute_signed_swap_tx()?;
    let reserve = trade.buyer.model.redirect_reserve()?.context("a reserve")?;
    let (d, warning, share) = buyer_and_sellers_share(trade, dir.path())?;
    let d = committed(d).await?;
    in_store(&d, NEWER)?;
    receive_share(&d, share)?;
    mine_warning(&d, &warning).await;
    ticks(&d, 2).await;
    assert!(last_sent_spend_of(&d.chain, escrow_of(&warning)).is_some());
    assert!(!lock_model(&d).redirect_reserve_released());
    let held = [(reserve.outpoint, d.trade_id.clone())];
    assert_eq!(reserve_holds(&d), held);
    in_store(&d, NEWER_UNDONE)?;
    ticks(&d, 2).await;
    assert!(lock_model(&d).redirect_reserve_released());
    assert_eq!(reserve_holds(&d), []);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_that_cannot_record_a_fact_is_put_back_to_its_committed_record() -> Result<()> {
    // Our Warning Tx lost to the peer's, and the model in memory lacks ours, which the move needs.
    // It is loaded again from the committed record, so that the next sync can record the fact,
    // and an answer that is due does not wait for that sync: the row is the known one all along.
    let dir = tempfile::tempdir()?;
    let mut trade = Trade::set_up(true)?;
    trade.buyer.model.decide_to_post_my_warning_tx()?;
    let warning = trade.seller.model.my_warning_tx()?.tx;
    let redirect = trade.buyer.model.my_redirect_tx()?.compute_txid();
    let deposit = deposit_of(&trade)?;
    let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
    for (txs, sent) in [(vec![warning], vec![]), (vec![], vec![redirect])] {
        {
            let mut model = lock_model(&d);
            model.buyer_txs.warning.builder = super::WarningTxBuilder::default();
            assert!(model.my_warning_tx().is_err());
        }
        d.chain.mine_with(txs);
        d.driver.tick(&mut 0).await;
        assert!(lock_model(&d).my_warning_tx().is_ok(), "put back");
        assert_eq!(state_of(&d.model), TradeState::BuyersWarning);
        assert!(d.driver.durable.is_settled(&d.trade_id));
        assert_eq!(sent_txids(&d.chain), sent);
    }
    d.driver.tick(&mut 0).await;
    assert_eq!(state_of(&d.model), TradeState::SellersWarning);
    assert_eq!(sent_txids(&d.chain), [redirect]);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_queued_over_a_foreign_row_is_sent_again_after_a_restart() -> Result<()> {
    // Over a newer row the restart loads the trade, which closes on its queued answer. Over an
    // aborted row, a malformed one or none the trade is not watched, and its answer goes out all
    // the same.
    for row in [NEWER, ABORTED, MALFORMED, DELETED] {
        let dir = tempfile::tempdir()?;
        let trade = Trade::set_up(true)?;
        let deposit = deposit_of(&trade)?;
        let warning = trade.seller.model.my_warning_tx()?.tx;
        let redirect = trade.buyer.model.my_redirect_tx()?.compute_txid();
        let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
        in_store(&d, row)?;
        mine_warning(&d, &warning).await;
        assert_eq!(sent_txids(&d.chain), [redirect], "{row}");
        assert!(d.chain.evict(redirect));
        let Driven {
            driver,
            chain,
            wallet,
            model,
            trade_id,
        } = d;
        drop((driver, model));

        let driver = driver_on(&chain, &wallet, Some(dir.path()));
        driver.tick(&mut 0).await;
        assert!(chain.in_mempool(redirect), "sent again: {row}");
        let watched = row == NEWER;
        assert_eq!(driver.engine.is_tracking(&trade_id), watched, "{row}");
        let model = driver.trade_models.get_trade_model(&trade_id);
        assert_eq!(model.is_some(), watched, "{row}");
        chain.mine();
        driver.tick(&mut 0).await;
        assert!(chain.confirmation_height(redirect).is_some(), "{row}");
        if let Some(model) = model {
            assert_eq!(
                state_of(&model),
                TradeState::TradeClosed(ClosureType::BuyersRedirect)
            );
        }
    }
    Ok(())
}
