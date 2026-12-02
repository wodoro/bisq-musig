//! How a wallet synced over compact block filters from a regtest node sees its payments: restored
//! from its seed words, and reorganized out of the chain. The node is the oracle: its UTXO set
//! says which outputs to the wallet are confirmed, and at what height.

use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
use bdk_wallet::KeychainKind;
use bdk_wallet::bitcoin::{Address, Amount, Network, Transaction, Txid, consensus};
use bdk_wallet::serde_json::{Value, json};
use chain::CBFScanner;
use testenv::{TestEnv, procs};
use wallet::bmp_wallet::{
    BMPWallet, RECENT_CHECKPOINTS, RESTORE_LOOKAHEAD, SyncApplied, WalletApi as _,
};
use wallet::password::Password;

/// The bound of each test ([`procs::Watchdog::for_test`]).
const TEST_BOUND: Duration = Duration::from_secs(600);

fn password() -> Password {
    "Test-Passw0rd".parse().expect("follows the password rules")
}

fn cbf(env: &TestEnv) -> Result<CBFScanner> {
    let peer = env.p2p_socket_addr().context("bitcoind has no P2P port")?;
    Ok(CBFScanner::from_hostnames(&[peer.to_string()])?)
}

/// A node with mature coins to pay from, so that no payment mines blocks of its own.
fn funded_node() -> Result<TestEnv> {
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    Ok(env)
}

/// The confirmed outputs paying `address` in the node's UTXO set, as (amount, height).
fn confirmed_at(env: &TestEnv, address: &Address) -> Result<Vec<(Amount, u32)>> {
    let rpc = env.bitcoin_core_rpc_client()?;
    let descriptor = format!("addr({address})");
    let scan: Value = rpc.call("scantxoutset", &["start".into(), json!([descriptor])])?;
    ensure!(scan["success"] == true, "scantxoutset failed: {scan}");
    let unspents = scan["unspents"].as_array().context("no unspents")?;
    unspents
        .iter()
        .map(|utxo| {
            let amount = Amount::from_btc(utxo["amount"].as_f64().context("no amount")?)?;
            let height = utxo["height"].as_u64().context("no height")?;
            Ok((amount, u32::try_from(height)?))
        })
        .collect()
}

/// The height at which `wallet` shows `txid` confirmed, `None` while it shows it unconfirmed,
/// and `Err` if it does not show it at all.
fn shown_height(wallet: &BMPWallet, txid: Txid) -> Result<Option<u32>> {
    wallet
        .list_transactions()
        .into_iter()
        .find(|tx| tx.tx_id == txid)
        .map(|tx| tx.block_height)
        .with_context(|| format!("the wallet does not show {txid}"))
}

/// Pays `outputs` in one transaction whose outputs keep the given order, change last, and
/// returns it once the node has it in its mempool.
fn pay_in_order(env: &TestEnv, outputs: &[(&Address, Amount)]) -> Result<Transaction> {
    let rpc = env.bitcoin_core_rpc_client()?;
    let outputs: Vec<Value> = outputs
        .iter()
        .map(|(address, amount)| json!({ address.to_string(): amount.to_btc() }))
        .collect();
    let raw: Value = rpc.call("createrawtransaction", &[json!([]), json!(outputs)])?;
    let options = json!({ "changePosition": outputs.len() });
    let funded: Value = rpc.call("fundrawtransaction", &[raw, options])?;
    let signed: Value = rpc.call("signrawtransactionwithwallet", &[funded["hex"].clone()])?;
    ensure!(signed["complete"] == true, "not signed: {signed}");
    let hex = signed["hex"].as_str().context("no hex")?;
    let tx: Transaction = consensus::encode::deserialize_hex(hex)?;
    let _txid: Value = rpc.call("sendrawtransaction", &[hex.into()])?;
    Ok(tx)
}

/// A restore finds a payment beyond the gap, and, in one transaction, a payment to an index only
/// in range once another output of the same transaction has revealed an index, with that output
/// after it, so that the order of the outputs cannot reveal the first index in time.
#[tokio::test]
async fn a_restore_finds_a_payment_that_is_in_range_only_once_its_tx_revealed_an_index()
-> Result<()> {
    const BEYOND_THE_GAP: u32 = 75;
    // Above the reach of the other payment, so that only NEAR brings FAR into range.
    const NEAR: u32 = 100;
    const FAR: u32 = NEAR + RESTORE_LOOKAHEAD - 10;
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = funded_node()?;
    let original = BMPWallet::new(env.new_temp_path().into(), &password(), Network::Regtest)?;
    let words = original.get_seed_phrase(&password())?;
    let address = |index| original.peek_address(KeychainKind::External, index).address;
    let amount = Amount::from_sat(100_000);
    env.fund_address(&address(BEYOND_THE_GAP), amount)?;
    let (far, near) = (address(FAR), address(NEAR));
    let tx = pay_in_order(&env, &[(&far, amount), (&near, amount)])?;
    ensure!(
        tx.output[0].script_pubkey == far.script_pubkey()
            && tx.output[1].script_pubkey == near.script_pubkey(),
        "the far output must come first"
    );
    env.mine_blocks(1)?;
    drop(original);

    let mut restored = BMPWallet::restore(
        env.new_temp_path().into(),
        &words,
        &password(),
        Network::Regtest,
    )?;
    restored.sync_all(&cbf(&env)?).await?;

    assert_eq!(restored.full_balance().confirmed, amount * 3);
    assert_eq!(
        restored.derivation_index(KeychainKind::External),
        Some(FAR),
        "the restore must reveal up to the far index"
    );
    Ok(())
}

/// A synced wallet with one payment, confirmed at `height` in the block after `fork`.
struct Paid {
    env: TestEnv,
    wallet: BMPWallet,
    address: Address,
    txid: Txid,
    fork: bdk_wallet::bitcoin::BlockHash,
    height: u32,
}

/// `bdk_kyoto` starts the next sync 7 checkpoints below the wallet's tip, and the wallet holds a
/// checkpoint per block near its tip: when a payment at most this deep is reorganized, the next
/// sync starts at or below the fork, and the payment's block lies above that start.
const WALK_BACK_DEPTH: usize = 7;

/// A wallet synced once its payment is `depth` blocks deep, the payment's block counted.
async fn paid_and_synced(depth: usize) -> Result<Paid> {
    let mut env = funded_node()?;
    let mut wallet = BMPWallet::new(env.new_temp_path().into(), &password(), Network::Regtest)?;
    let address = wallet.peek_address(KeychainKind::External, 0).address;
    let txid = env.fund_address(&address, Amount::from_sat(100_000))?;
    let fork = env.best_block_hash()?;
    env.mine_blocks(depth)?;
    wallet.sync_all(&cbf(&env)?).await?;
    let [(amount, height)] = confirmed_at(&env, &address)?[..] else {
        anyhow::bail!("one confirmed payment expected");
    };
    assert_eq!(wallet.full_balance().confirmed, amount);
    assert_eq!(shown_height(&wallet, txid)?, Some(height));
    Ok(Paid {
        env,
        wallet,
        address,
        txid,
        fork,
        height,
    })
}

/// A payment reorganized out of the chain and mined again in a block of the new branch is shown
/// at its new height after the next sync, with the confirmed balance the node has.
#[tokio::test]
async fn a_payment_reorganized_into_another_block_is_shown_at_its_new_height() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    reorganized_into_another_block(1).await
}

/// As above, with the payment as deep as the next sync walks back.
#[tokio::test]
async fn a_payment_reorganized_seven_blocks_deep_into_another_block_is_shown_at_its_new_height()
-> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    reorganized_into_another_block(WALK_BACK_DEPTH).await
}

/// A wallet paid `depth` blocks deep, on a chain then reorganized from just below the payment
/// onto a longer branch that mines the payment again.
async fn reorganized_into_another_block(depth: usize) -> Result<()> {
    let Paid {
        mut env,
        mut wallet,
        address,
        txid,
        fork,
        height: old,
    } = paid_and_synced(depth).await?;
    env.reorg_onto_empty_blocks(fork, depth + 1)?;
    env.mine_blocks(1)?;
    let [(amount, new)] = confirmed_at(&env, &address)?[..] else {
        anyhow::bail!("the new branch must hold the payment");
    };
    ensure!(new != old, "the payment must move to another height");

    wallet.sync_all(&cbf(&env)?).await?;

    assert_eq!(shown_height(&wallet, txid)?, Some(new));
    assert_eq!(wallet.full_balance().confirmed, amount);
    assert_eq!(
        wallet.latest_checkpoint().hash(),
        env.best_block_hash()?,
        "the wallet follows the new branch"
    );
    Ok(())
}

/// A payment reorganized out of the chain and not mined again is no longer shown confirmed at
/// its old height after the next sync, and the confirmed balance is the node's, none.
#[tokio::test]
async fn a_payment_reorganized_out_is_no_longer_shown_confirmed() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    reorganized_out(1).await
}

/// As above, with the payment as deep as the next sync walks back.
#[tokio::test]
async fn a_payment_reorganized_out_seven_blocks_deep_is_no_longer_shown_confirmed() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    reorganized_out(WALK_BACK_DEPTH).await
}

/// A wallet paid `depth` blocks deep, on a chain then reorganized from just below the payment
/// onto a longer branch of empty blocks.
async fn reorganized_out(depth: usize) -> Result<()> {
    let Paid {
        mut env,
        mut wallet,
        address,
        txid,
        fork,
        height: old,
    } = paid_and_synced(depth).await?;
    env.reorg_onto_empty_blocks(fork, depth + 1)?;
    ensure!(
        confirmed_at(&env, &address)?.is_empty(),
        "back in the mempool"
    );

    wallet.sync_all(&cbf(&env)?).await?;

    let shown = shown_height(&wallet, txid);
    eprintln!("after the reorg the wallet shows the payment as {shown:?}");
    assert!(
        !matches!(shown, Ok(Some(height)) if height == old),
        "still shown confirmed at {old}"
    );
    assert_eq!(wallet.full_balance().confirmed, Amount::ZERO);
    assert_eq!(wallet.latest_checkpoint().hash(), env.best_block_hash()?);
    Ok(())
}

/// A reorganization one block deeper than the walk-back starts the sync from a checkpoint of the
/// stale branch. The peer's headers do not link to it, so the node bans its only peer and halts;
/// the sync then scans again from the oldest of its recent checkpoints, below the fork, and the
/// wallet shows the payment unconfirmed, as the node has it, on the node's chain.
#[tokio::test]
async fn a_reorganization_deeper_than_the_walk_back_is_repaired_by_a_deeper_scan() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let Paid {
        mut env,
        mut wallet,
        address,
        txid,
        fork,
        ..
    } = paid_and_synced(WALK_BACK_DEPTH + 1).await?;
    env.reorg_onto_empty_blocks(fork, WALK_BACK_DEPTH + 2)?;
    ensure!(
        confirmed_at(&env, &address)?.is_empty(),
        "back in the mempool"
    );

    wallet.sync_all(&cbf(&env)?).await?;

    assert_eq!(shown_height(&wallet, txid)?, None);
    assert_eq!(wallet.full_balance().confirmed, Amount::ZERO);
    assert_eq!(wallet.latest_checkpoint().hash(), env.best_block_hash()?);
    Ok(())
}

/// A reorganization deeper than every checkpoint the split sync copies: the scan of the copy
/// is refused at the walk-back and at the oldest recent checkpoint, scans again from genesis,
/// and the result applies, with the payment shown at its height in the new branch, into which
/// it was mined again.
#[tokio::test]
async fn a_reorganization_deeper_than_the_copied_checkpoints_is_repaired_from_genesis() -> Result<()>
{
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    repaired_from_genesis(true).await
}

/// As above, with the payment back in the mempool and not mined again: the replay of the
/// copy's updates onto the wallet drops the block of its old anchor, so it is shown
/// unconfirmed, with no confirmed balance.
#[tokio::test]
async fn a_payment_reorganized_out_deeper_than_the_copied_checkpoints_is_no_longer_confirmed()
-> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    repaired_from_genesis(false).await
}

/// A wallet paid more than [`RECENT_CHECKPOINTS`] blocks deep, on a chain then reorganized from
/// just below the payment, synced through the split sync; the payment is `mined_again` in the
/// new branch or left in the mempool.
async fn repaired_from_genesis(mined_again: bool) -> Result<()> {
    let Paid {
        mut env,
        mut wallet,
        address,
        txid,
        fork,
        ..
    } = paid_and_synced(RECENT_CHECKPOINTS + 1).await?;
    env.reorg_onto_empty_blocks(fork, RECENT_CHECKPOINTS + 2)?;
    ensure!(
        confirmed_at(&env, &address)?.is_empty(),
        "back in the mempool"
    );
    let height = if mined_again {
        env.mine_blocks(1)?;
        let [(_, height)] = confirmed_at(&env, &address)?[..] else {
            anyhow::bail!("one confirmed payment expected in the new branch");
        };
        Some(height)
    } else {
        None
    };

    let scanned = wallet.prepare_sync()?.scan(&cbf(&env)?).await;
    let applied = wallet.apply_sync(scanned)?;

    assert_eq!(applied, SyncApplied::Applied);
    assert_eq!(shown_height(&wallet, txid)?, height);
    let confirmed = if mined_again {
        Amount::from_sat(100_000)
    } else {
        Amount::ZERO
    };
    assert_eq!(wallet.full_balance().confirmed, confirmed);
    assert_eq!(wallet.latest_checkpoint().hash(), env.best_block_hash()?);
    Ok(())
}
