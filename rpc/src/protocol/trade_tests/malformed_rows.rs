//! The chain driver over a store in which one trade row cannot be read: its trade is quarantined
//! as it lies, and every other trade is loaded, sent and answered as before.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, ensure};
use bdk_wallet::bitcoin::{Amount, OutPoint, Transaction, Txid};
use chain::mock::MockChain;
use chain::observe::Submission;
use protocol::chain_watch::FINAL_DEPTH;
use protocol::state::{ClosureType, TradeState};
use wallet::protocol_wallet_api::ProtocolWalletApi as _;

use super::stale_rows::{awaiting_deposit, committed, escrow_of, mine_warning};
use super::{
    Driven, DriverWallet, Result, TestWallet, Trade, deposit_of, driven_in, driver_on,
    last_package, last_sent_spend_of, lock_model, queued_reclaim, reserve_holds, sent_txids,
    state_of, submissions_of, times_fee_rate,
};
use crate::chain_driver::ChainDriver;
use crate::chain_engine::OutboxEntry;
use crate::durable_trades::Unavailable;
use crate::protocol::TradeModelStore as _;
use crate::trade_store::{STORE_FILE, StoreOutbox, TradeStore};

/// The row of the trade to damage, which is committed first.
const BROKEN: &str = "WHERE rowid = 1";
/// What is stored of it, every column with its type.
const ROW: &str = "SELECT rowid || typeof(trade_id) || hex(trade_id) || '/' || hex(role) || '/' || \
                   hex(protocol_version) || '/' || hex(network) || '/' || hex(state) || '/' || \
                   typeof(status) || hex(status) || '/' || typeof(state_seq) || hex(state_seq) || \
                   '/' || typeof(record) || hex(record) FROM trades WHERE rowid = 1";

/// A column of a trade row, a value that the daemon never writes there, and its stored type.
const MALFORMED: [(&str, &str, &str); 14] = [
    ("trade_id", "CAST(trade_id AS BLOB)", "blob"),
    ("trade_id", "CAST(x'ff' AS TEXT)", "text"),
    ("status", "'alive'", "text"),
    ("status", "''", "text"),
    ("status", "CAST(x'ff' AS TEXT)", "text"),
    ("status", "CAST(status AS BLOB)", "blob"),
    ("state_seq", "-1", "integer"),
    ("state_seq", "1.5", "real"),
    ("state_seq", "'one'", "text"),
    ("state_seq", "x'01'", "blob"),
    ("record", "'a text'", "text"),
    ("record", "7", "integer"),
    ("record", "1.5", "real"),
    ("record", "x'ff'", "blob"),
];

fn driver_wallet(wallet: TestWallet) -> Arc<DriverWallet> {
    Arc::new(DriverWallet {
        wallet: tokio::sync::Mutex::new(wallet),
        lock_failures: 0.into(),
        published: 0.into(),
        locks: 0.into(),
    })
}

/// The directory of a daemon that stopped with three trades, and what a restart owes them.
struct Stopped {
    dir: tempfile::TempDir,
    wallet: Arc<DriverWallet>,
    /// The trade whose row is damaged, with its locked coins and the one that it holds.
    broken: String,
    locked: Vec<OutPoint>,
    held: Vec<(OutPoint, String)>,
    /// A trade with a queued Deposit Tx.
    queued: String,
    queued_deposit: Transaction,
    /// A trade whose peer posts its Warning Tx after the restart.
    warned: String,
    warned_deposit: Transaction,
    warning: Transaction,
    redirect: Txid,
}

impl Stopped {
    async fn new() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        // Of three trades with their own coins, so that no other one owns those of the broken one.
        let mut broken = Trade::set_up_with_coins(true, 4)?.buyer;
        let first = Trade::set_up(true)?;
        let second = Trade::set_up_with_coins(false, 2)?;
        let chain = Arc::new(MockChain::new());
        // Another wallet, as the open of a new store takes the coins of no trade for owned.
        let driver = driver_on(
            &chain,
            &driver_wallet(TestWallet::funded(9)),
            Some(dir.path()),
        );
        driver.tick(&mut 0).await;
        let models = [&broken.model, &first.seller.model, &second.buyer.model];
        for model in models {
            driver.durable.commit(model)?;
        }
        let queued_deposit = deposit_of(&first)?;
        driver.engine.enqueue(&OutboxEntry {
            trade_id: first.seller.model.trade_id().to_owned(),
            submission: Submission::Single(queued_deposit.clone()),
            parent_fee_rate: None,
            package_fee: None,
        })?;
        drop(driver);

        // As its Redirect reserve is held from its commit on.
        let reserve = broken.wallet.add_confirmed_coin(Amount::from_sat(30_000))?;
        let broken_id = broken.model.trade_id();
        broken.wallet.reserve_utxos(broken_id, &[reserve])?;
        let locked = broken.wallet.list_locked_utxos();
        ensure!(locked.len() == 2, "the deposit coin and the reserve");
        Ok(Self {
            held: broken.wallet.reserved_utxos(),
            dir,
            broken: broken.model.trade_id().to_owned(),
            locked,
            queued: first.seller.model.trade_id().to_owned(),
            queued_deposit,
            warned: second.buyer.model.trade_id().to_owned(),
            warned_deposit: deposit_of(&second)?,
            warning: second.seller.model.my_warning_tx()?.tx,
            redirect: second.buyer.model.my_redirect_tx()?.compute_txid(),
            wallet: driver_wallet(broken.wallet),
        })
    }

    /// A copy of the store whose first row has `value` in `column`.
    fn damaged(&self, dir: &Path, column: &str, value: &str, stored_as: &str) -> Result<()> {
        std::fs::copy(self.dir.path().join(STORE_FILE), dir.join(STORE_FILE))?;
        let store = TradeStore::open(dir, &[7; 32])?;
        store.execute_for_test(&format!("UPDATE trades SET {column} = {value} {BROKEN}"))?;
        let stored = store.text_for_test(&format!("SELECT typeof({column}) FROM trades {BROKEN}"));
        ensure!(stored? == stored_as, "the value is not converted");
        Ok(())
    }

    /// Restarts the daemon over the store in `dir`, which loads the healthy trades only.
    async fn restarted(&self, dir: &Path, chain: &Arc<MockChain>) -> Result<ChainDriver> {
        let driver = driver_on(chain, &self.wallet, Some(dir));
        driver.tick(&mut 0).await;
        ensure!(
            driver.durable.store().is_some(),
            "the store is closed for every trade"
        );
        ensure!(
            driver.durable.unavailable_kind(&self.broken) == Some(Unavailable::Unloadable),
            "not quarantined"
        );
        ensure!(driver.trade_models.get_trade_model(&self.broken).is_none());
        ensure!(!driver.engine.is_tracking(&self.broken));
        ensure!(driver.durable.state_seq(&self.broken) == 0);
        for healthy in [&self.queued, &self.warned] {
            ensure!(driver.durable.unavailable_kind(healthy).is_none());
            ensure!(!driver.durable.is_degraded(healthy));
            ensure!(driver.durable.is_settled(healthy));
            ensure!(driver.trade_models.get_trade_model(healthy).is_some());
        }
        let queued = self.queued_deposit.compute_txid();
        ensure!(driver.engine.is_queued(queued), "not attached");
        Ok(driver)
    }

    /// One run over the store in `dir` in which the peer of a healthy trade posts its Warning Tx.
    async fn run(&self, dir: &Path) -> Result<()> {
        let before = TradeStore::open(dir, &[7; 32])?.text_for_test(ROW)?;
        let chain = Arc::new(MockChain::new());
        chain.mine_with(vec![self.warned_deposit.clone()]);
        let driver = self.restarted(dir, &chain).await?;
        for healthy in [&self.queued, &self.warned] {
            ensure!(driver.engine.is_tracking(healthy), "not watched");
        }

        chain.mine_with(vec![self.warning.clone()]);
        driver.tick(&mut 0).await;
        chain.mine_with(vec![]);
        driver.tick(&mut 0).await;
        // Nothing of the broken trade.
        let sent: BTreeSet<_> = sent_txids(&chain).into_iter().collect();
        let due = [self.queued_deposit.compute_txid(), self.redirect];
        ensure!(sent == BTreeSet::from(due), "sent {sent:?}");
        chain.mine();
        driver.tick(&mut 0).await;
        driver.tick(&mut 0).await;
        let warned = driver.trade_models.get_trade_model(&self.warned);
        ensure!(
            warned
                .is_some_and(|model| state_of(&model)
                    == TradeState::TradeClosed(ClosureType::BuyersRedirect)),
            "the answer closes its trade"
        );
        drop(driver);

        // The row is still there, and quarantined again, at the next start.
        let driver = self.restarted(dir, &chain).await?;
        let store = driver.durable.store().context("open")?;
        ensure!(store.text_for_test(ROW)? == before, "the row changed");
        ensure!(store.text_for_test("SELECT CAST(count(*) AS TEXT) FROM trades")? == "3");
        let wallet = self.wallet.wallet.lock().await;
        ensure!(wallet.list_locked_utxos() == self.locked, "a lock ended");
        ensure!(wallet.reserved_utxos() == self.held, "a hold ended");
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_trade_row_quarantines_its_trade_and_every_other_trade_goes_on() -> Result<()> {
    let stopped = Box::pin(Stopped::new()).await?;
    let mut failures = vec![];
    for (column, value, stored_as) in MALFORMED {
        let dir = tempfile::tempdir()?;
        stopped.damaged(dir.path(), column, value, stored_as)?;
        if let Err(e) = stopped.run(dir.path()).await {
            failures.push(format!("{column} = {value}: {e}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_whose_queue_row_cannot_be_read_is_queued_anew_from_its_trade() -> Result<()> {
    // A row whose txid is right and whose entry cannot be read is kept beside the new entry, so
    // that the next start does not release the coins that its tx may spend, and both leave when
    // the tx is final. A row under another txid is not touched.
    let damaged = "SELECT CAST(count(*) AS TEXT) FROM outbox WHERE typeof(txid) <> 'blob' OR \
                   substr(txid, 1, 6) = x'000000000000' OR typeof(trade_id) <> 'text' OR \
                   trade_id = 'another' OR entry = x'ff'";
    let all = "SELECT CAST(count(*) AS TEXT) FROM outbox";
    for damage in [
        "txid = 7",
        "txid = CAST(x'000000000000' || substr(txid, 7) AS BLOB)",
        "trade_id = x'ff'",
        "trade_id = 'another'",
        "entry = x'ff'",
    ] {
        let dir = tempfile::tempdir()?;
        let trade = Trade::set_up(true)?;
        let deposit = deposit_of(&trade)?;
        let warning = trade.seller.model.my_warning_tx()?.tx;
        let redirect = trade.buyer.model.my_redirect_tx()?.compute_txid();
        let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
        mine_warning(&d, &warning).await;
        assert_eq!(sent_txids(&d.chain), [redirect], "{damage}");
        // A wallet coin that a child in the row may spend.
        let coin = {
            let mut wallet = d.wallet.wallet.lock().await;
            let coin = wallet.add_confirmed_coin(Amount::from_sat(30_000))?;
            wallet.lock_utxo(coin)?;
            coin
        };
        assert!(d.chain.evict(redirect), "{damage}");
        let Driven {
            driver,
            chain,
            wallet,
            model,
            trade_id,
        } = d;
        let store = driver.durable.store().context("open")?;
        drop((driver, model));
        store.execute_for_test(&format!("UPDATE outbox SET {damage}"))?;
        // The trade id is in the entry as well, so a row with another one is sent again itself.
        let loads = damage.starts_with("trade_id");
        let entries = StoreOutbox::default().attach(store)?.entries;
        assert_eq!(entries.len(), usize::from(loads), "{damage}");

        let driver = driver_on(&chain, &wallet, Some(dir.path()));
        driver.tick(&mut 0).await;
        assert_eq!(driver.durable.is_degraded(&trade_id), !loads, "{damage}");
        chain.mine_with(vec![]);
        driver.tick(&mut 0).await;
        assert!(driver.engine.is_queued(redirect), "{damage}");
        assert!(chain.in_mempool(redirect), "{damage}");
        let store = driver.durable.store().context("open")?;
        let other_txid = usize::from(damage.starts_with("txid"));
        let count = |sql| store.text_for_test(sql);
        let rows = if loads { "1" } else { "2" };
        assert_eq!(count(all)?, rows, "{damage}");
        assert_eq!(count(damaged)?, "1", "{damage}");
        drop(driver);

        let locked = async || wallet.wallet.lock().await.is_utxo_locked(coin);
        let driver = driver_on(&chain, &wallet, Some(dir.path()));
        driver.tick(&mut 0).await;
        assert!(driver.engine.is_queued(redirect), "{damage}");
        assert!(locked().await, "a lock ended: {damage}");
        // What is queued anew is not missing any more.
        let degraded = driver.durable.is_degraded(&trade_id);
        assert_eq!(degraded, other_txid == 1, "{damage}");
        assert_eq!(count(all)?, rows, "{damage}");
        chain.mine();
        driver.tick(&mut 0).await;
        let model = driver.trade_models.get_trade_model(&trade_id);
        assert_eq!(
            model.map(|model| state_of(&model)),
            Some(TradeState::TradeClosed(ClosureType::BuyersRedirect)),
            "{damage}"
        );
        chain.mine_blocks(FINAL_DEPTH);
        driver.tick(&mut 0).await;
        assert!(!driver.engine.is_queued(redirect), "final: {damage}");
        assert_eq!(count(all)?, other_txid.to_string(), "{damage}");
        assert_eq!(count(damaged)?, other_txid.to_string(), "{damage}");
        drop(driver);

        driver_on(&chain, &wallet, Some(dir.path()))
            .tick(&mut 0)
            .await;
        assert_eq!(locked().await, other_txid == 1, "final: {damage}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bumped_penalty_outlives_a_wrong_trade_id_of_its_queue_row_and_no_other_fault()
-> Result<()> {
    // The bumped Penalty Tx is in no record, only in its queue entry. A row that has it under its
    // txid is sent again. Any other fault withholds it and degrades the trade, whose driver then
    // signs none: it sends the one that the close stored, at the lower rate.
    for (damage, sent_again) in [
        ("trade_id = 'another'", true),
        ("trade_id = x'ff'", true),
        ("txid = 7", false),
        ("entry = x'ff'", false),
    ] {
        let dir = tempfile::tempdir()?;
        let mut trade = Trade::set_up(true)?;
        trade.release_swap_partial_signature()?;
        trade.close_cooperatively()?;
        let deposit = deposit_of(&trade)?;
        let warning = trade.seller.model.my_warning_tx()?.tx;
        let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
        mine_warning(&d, &warning).await;
        let [stored, bumped] = sent_txids(&d.chain)[..] else {
            anyhow::bail!("the stored and the bumped one: {:?}", sent_txids(&d.chain));
        };
        assert!(d.chain.evict(stored), "{damage}");
        let Driven {
            driver,
            chain,
            wallet,
            model,
            trade_id,
        } = d;
        let store = driver.durable.store().context("open")?;
        drop((driver, model));
        store.execute_for_test(&format!("UPDATE outbox SET {damage}"))?;
        drop(store);

        let driver = driver_on(&chain, &wallet, Some(dir.path()));
        driver.tick(&mut 0).await;
        assert_eq!(
            driver.durable.is_degraded(&trade_id),
            !sent_again,
            "{damage}"
        );
        assert_eq!(driver.engine.is_queued(bumped), sent_again, "{damage}");
        assert_eq!(driver.engine.is_queued(stored), !sent_again, "{damage}");
        let last = last_sent_spend_of(&chain, escrow_of(&warning)).context("sent")?;
        let due = if sent_again { bumped } else { stored };
        assert_eq!(last.compute_txid(), due, "{damage}");
        assert!(chain.in_mempool(due), "{damage}");
    }
    Ok(())
}

/// How the row of a queued Redirect package is stored before a restart.
#[derive(Clone, Copy, Debug)]
enum PackageRow {
    Damaged(&'static str),
    /// Under its trade's id, with another one in the entry, which no trade or an aborted one has.
    OfAnotherTrade {
        stored: bool,
    },
    /// Under its trade's id and its txid, with the entry of another trade's tx.
    OthersEntry,
    /// In a store that does not open, after its trades were loaded.
    Closed,
}

/// Puts another trade's id into the stored entry of the queued `txid`, under the trade's own row.
fn name_another_trade(d: &Driven, txid: Txid) -> Result<()> {
    let mut entry = d.driver.engine.queued(txid).context("queued")?;
    entry.trade_id = "another".to_owned();
    d.driver.engine.enqueue(&entry)?;
    let store = d.driver.durable.store().context("open")?;
    store.execute_for_test(&format!("UPDATE outbox SET trade_id = '{}'", d.trade_id))?;
    Ok(())
}

impl PackageRow {
    /// Stores the row of the queued `redirect` this way.
    fn store(self, d: &Driven, redirect: Txid, deposit: &Transaction) -> Result<()> {
        let other = "another".to_owned();
        let damage = match self {
            Self::Damaged(damage) => format!("UPDATE outbox SET {damage}"),
            Self::OfAnotherTrade { stored } => {
                name_another_trade(d, redirect)?;
                let row = "INSERT INTO trades VALUES ('another', '', 1, '', '', NULL, 0, 'aborted', \
                           x'')";
                if stored { row } else { "" }.to_owned()
            }
            Self::OthersEntry => {
                d.driver.engine.enqueue(&OutboxEntry {
                    trade_id: other,
                    submission: Submission::Single(deposit.clone()),
                    parent_fee_rate: None,
                    package_fee: None,
                })?;
                "UPDATE outbox SET entry = (SELECT entry FROM outbox WHERE trade_id = 'another'); \
                 DELETE FROM outbox WHERE trade_id = 'another'"
                    .to_owned()
            }
            Self::Closed => "ALTER TABLE outbox RENAME TO gone".to_owned(),
        };
        let store = d.driver.durable.store().context("open")?;
        store.execute_for_test(&damage)?;
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reserve_stays_held_while_a_queue_entry_that_may_spend_it_is_not_its_trades() -> Result<()>
{
    // INV-0003-11: the key share ends the need of the Redirect reserve, but the package that
    // spends it is still out. Only its queue row says so, and that is not read at the restart, or
    // is read as another trade's. It stays so too if the release was stored and the stop came
    // before the hold ended.
    let rows = [
        PackageRow::Damaged("txid = 7"),
        PackageRow::Damaged("entry = x'ff'"),
        PackageRow::Damaged("entry = 7, trade_id = x'ff'"),
        PackageRow::Damaged("txid = 7, trade_id = 'another'"),
        PackageRow::OfAnotherTrade { stored: false },
        PackageRow::OfAnotherTrade { stored: true },
        PackageRow::OthersEntry,
        PackageRow::Closed,
    ];
    for (row, released) in rows.into_iter().flat_map(|row| [(row, false), (row, true)]) {
        let case = format!("{row:?}, released {released}");
        let dir = tempfile::tempdir()?;
        let mut trade = Trade::set_up_with_reserves(true, 1)?;
        trade.release_swap_partial_signature()?;
        trade.seller.model.compute_signed_swap_tx()?;
        trade.seller.model.set_seller_ready_to_release()?;
        let share = *trade.seller.model.my_private_key_share_for_peer_output()?;
        let deposit = deposit_of(&trade)?;
        trade.buyer.wallet.learn_confirmed(&deposit)?;
        let reserve = trade.buyer.model.redirect_reserve()?.context("a reserve")?;
        let warning = trade.seller.model.my_warning_tx()?.tx;
        let d = committed(driven_in(trade.buyer, &deposit, dir.path())?).await?;
        let held = [(reserve.outpoint, d.trade_id.clone())];
        d.chain.set_relay_floor(Some(times_fee_rate(3)));
        mine_warning(&d, &warning).await;
        let (parent, child) = last_package(&d.chain)?;
        let takes_reserve = |tx: &Transaction| {
            let mut spent = tx.input.iter().map(|i| i.previous_output);
            spent.any(|coin| coin == reserve.outpoint)
        };
        assert!(takes_reserve(&child), "{case}");
        let redirect = parent.compute_txid();
        {
            let mut model = lock_model(&d);
            model.set_peer_private_key_share_for_my_output(share)?;
            model.aggregate_private_keys_for_my_output()?;
            if released {
                model.release_redirect_reserve();
            }
            d.driver.durable.finish(&mut model, Ok(()))?;
        }
        row.store(&d, redirect, &deposit)?;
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
        driver.tick(&mut 0).await;
        let open = driver.durable.store().is_some();
        assert_eq!(open, !matches!(row, PackageRow::Closed), "{case}");
        let model = driver.trade_models.get_trade_model(&trade_id);
        let d = Driven {
            driver,
            chain,
            wallet,
            model: model.context("loaded")?,
            trade_id,
        };
        assert!(lock_model(&d).holds_peers_escrow_key(), "{case}");
        assert_eq!(reserve_holds(&d), held, "{case}");
        assert!(
            d.wallet
                .wallet
                .lock()
                .await
                .is_utxo_locked(reserve.outpoint)
        );
        assert_eq!(
            lock_model(&d).redirect_reserve_released(),
            released,
            "{case}"
        );
        if let PackageRow::OfAnotherTrade { stored } = row {
            // If both are stored trades, which of the two ids is the damaged one is not told.
            let owner = if stored { "another" } else { &*d.trade_id };
            let queued = d.driver.engine.queued(redirect).context("queued")?;
            assert_eq!(queued.trade_id, owner, "{case}");
            // An entry that is read ends its hold when it leaves, as any other.
            d.driver.engine.forget(redirect);
            d.driver.tick(&mut 0).await;
            assert_eq!(reserve_holds(&d), [], "{case}");
        }
        if !matches!(row, PackageRow::Closed | PackageRow::OfAnotherTrade { .. }) {
            let package = (!released).then_some((redirect, reserve.outpoint));
            let d = restarted_once_answered(d, dir.path(), &warning, package).await;
            let d = d.context(case.clone())?;
            assert_eq!(reserve_holds(&d), held, "next start: {case}");
        }
    }
    Ok(())
}

/// The driver after one more restart, which follows its answer to `warning`. The Redirect Tx that
/// a degraded trade queues anew is the `package` again, the tx and the coin of its child, and the
/// Penalty Tx of the next start is priced to replace it.
async fn restarted_once_answered(
    d: Driven,
    dir: &Path,
    warning: &Transaction,
    package: Option<(Txid, OutPoint)>,
) -> Result<Driven> {
    for _ in 0..2 {
        d.chain.mine_with(vec![]);
        d.driver.tick(&mut 0).await;
    }
    ensure!(!d.driver.engine.queued_for(&d.trade_id).is_empty());
    let mut package_fee = None;
    if let Some((redirect, coin)) = package.filter(|_| d.driver.durable.is_degraded(&d.trade_id)) {
        let queued = d.driver.engine.queued(redirect).context("queued")?;
        let [_, child] = queued.submission.txs()[..] else {
            anyhow::bail!("no child of {queued:?}");
        };
        ensure!(child.input.iter().any(|i| i.previous_output == coin));
        package_fee = Some(queued.package_fee.context("a fee")?);
    }
    let d = restarted(d, dir).await?;
    if let Some(fee) = package_fee.filter(|_| !d.driver.durable.is_degraded(&d.trade_id)) {
        let answer = last_sent_spend_of(&d.chain, escrow_of(warning)).context("sent")?;
        let paid = answer.output.iter().map(|o| o.value).sum();
        ensure!(warning.output[0].value - paid > fee, "{answer:?}");
    }
    Ok(d)
}

/// The driver after one more restart.
async fn restarted(d: Driven, dir: &Path) -> Result<Driven> {
    let Driven {
        driver,
        chain,
        wallet,
        model,
        trade_id,
    } = d;
    drop((driver, model));
    let driver = driver_on(&chain, &wallet, Some(dir));
    driver.tick(&mut 0).await;
    driver.tick(&mut 0).await;
    let model = driver.trade_models.get_trade_model(&trade_id);
    Ok(Driven {
        driver,
        chain,
        wallet,
        model: model.context("loaded")?,
        trade_id,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_queued_reclaim_of_a_quarantined_trade_is_sent_until_the_deposit_tx_is_final()
-> Result<()> {
    // A known limit, pinned (ADR-0004 D3): no model withdraws the reclaim at the Deposit Tx's
    // first block, as INV-0005-28 has it, so it is sent again after a reorg of that block. It is
    // not withheld, as it keeps the peer from putting the Deposit Tx into a block that nobody
    // watches. It is the one tx that is sent, and its coins stay locked.
    for value in ["status = 'alive'", "record = x'ff'"] {
        let dir = tempfile::tempdir()?;
        let trade = Trade::set_up(false)?;
        let deposit = deposit_of(&trade)?;
        let d = committed(awaiting_deposit(trade.seller, dir.path())?).await?;
        let coins = lock_model(&d).my_deposit_inputs()?;
        let reclaim = queued_reclaim(&d).await?.compute_txid();
        assert!(d.chain.evict(reclaim), "{value}");
        let store = d.driver.durable.store().context("open")?;
        let Driven {
            driver,
            chain,
            wallet,
            model,
            trade_id,
        } = d;
        drop((driver, model));
        store.execute_for_test(&format!("UPDATE trades SET {value}"))?;
        drop(store);

        let driver = driver_on(&chain, &wallet, Some(dir.path()));
        driver.tick(&mut 0).await;
        let unavailable = driver.durable.unavailable_kind(&trade_id);
        assert_eq!(unavailable, Some(Unavailable::Unloadable), "{value}");
        assert!(!driver.engine.is_tracking(&trade_id), "{value}");
        assert!(chain.in_mempool(reclaim), "before the Deposit Tx: {value}");

        // A node that has the Deposit Tx takes no reclaim, and the reclaim stays queued.
        assert!(chain.evict(reclaim), "{value}");
        chain.mine_with(vec![deposit.clone()]);
        driver.tick(&mut 0).await;
        assert!(!chain.in_mempool(reclaim), "{value}");
        assert!(driver.engine.is_queued(reclaim), "{value}");

        let sent = submissions_of(&chain, reclaim);
        chain.disconnect(1);
        chain.mine_with(vec![]);
        driver.tick(&mut 0).await;
        assert_eq!(submissions_of(&chain, reclaim), sent + 1, "reorg: {value}");
        assert!(driver.engine.is_queued(reclaim), "{value}");

        chain.mine_with(vec![deposit.clone()]);
        chain.mine_blocks(FINAL_DEPTH - 2);
        driver.tick(&mut 0).await;
        assert!(driver.engine.is_queued(reclaim), "not final: {value}");
        chain.mine_with(vec![]);
        driver.tick(&mut 0).await;
        assert!(!driver.engine.is_queued(reclaim), "final: {value}");
        assert_eq!(sent_txids(&chain), [reclaim], "{value}");
        let wallet = wallet.wallet.lock().await;
        assert!(
            coins.iter().all(|coin| wallet.is_utxo_locked(*coin)),
            "{value}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_queued_reclaim_whose_entry_names_another_trade_is_its_trades() -> Result<()> {
    // INV-0005-28 for a trade that is served: its reclaim is seen as queued, and leaves the outbox
    // at the Deposit Tx's first block. The id in the entry is the damaged one, as no stored trade
    // has it and the row's is one.
    let dir = tempfile::tempdir()?;
    let trade = Trade::set_up(false)?;
    let deposit = deposit_of(&trade)?;
    let d = committed(awaiting_deposit(trade.seller, dir.path())?).await?;
    let reclaim = queued_reclaim(&d).await?.compute_txid();
    name_another_trade(&d, reclaim)?;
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
        chain.mine_with(vec![]);
        driver.tick(&mut 0).await;
    }
    assert!(driver.engine.is_tracking(&trade_id) && !driver.durable.is_degraded(&trade_id));
    let queued = driver.engine.queued_for(&trade_id);
    let queued: Vec<_> = queued.iter().map(OutboxEntry::txid).collect();
    assert_eq!(queued, [reclaim]);
    assert_eq!(sent_txids(&chain), [reclaim]);

    assert!(chain.evict(reclaim));
    chain.mine_with(vec![deposit]);
    driver.tick(&mut 0).await;
    assert!(!driver.engine.is_queued(reclaim), "withdrawn");
    Ok(())
}
