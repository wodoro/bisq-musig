//! The chain watcher and broadcaster on a regtest Bitcoin Core node, through its P2P port only:
//! the compact block filter backend (ADR-0005 D3 (a), D4, D6). Spends are found by filter with
//! their witnesses, a reorg moves them, finality is at `FINAL_DEPTH`, and a package whose parent
//! is below the node's mempool minimum goes out over P2P and confirms (INV-0005-14).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use bdk_bitcoind_rpc::bitcoincore_rpc::json::{CreateRawTransactionInput, SignRawTransactionInput};
use bdk_bitcoind_rpc::bitcoincore_rpc::{Client, RpcApi as _};
use bdk_wallet::bitcoin::{Amount, BlockHash, FeeRate, Network, OutPoint, ScriptBuf, Transaction};
use bdk_wallet::serde_json::{Value, json};
use chain::CBFScanner;
use chain::cbf::{CbfChain, CbfConfig};
use chain::observe::{
    BroadcastOutcome, Broadcaster as _, ChainSource as _, ChainWatcher, Submission, Watch,
    WatchFact, WatchKey,
};
use protocol::chain_watch::FINAL_DEPTH;
use testenv::{TestEnv, procs};

/// The bound of each test ([`procs::Watchdog::for_test`]).
const TEST_BOUND: Duration = Duration::from_secs(600);

const SYNC_WAIT: Duration = Duration::from_secs(60);

fn cbf_chain(env: &TestEnv) -> Result<CbfChain> {
    let peer = env
        .p2p_socket_addr()
        .context("the node listens for peers")?;
    let peers = CBFScanner::from_hostnames(&[peer.to_string()])?.peers;
    Ok(CbfChain::new(CbfConfig::new(Network::Regtest, peers))?)
}

/// Waits until the filter node has synced to `hash`, the node's tip.
async fn synced_to(chain: &CbfChain, hash: BlockHash) -> Result<()> {
    let deadline = Instant::now() + SYNC_WAIT;
    loop {
        if chain.tip().await.is_ok_and(|tip| tip.hash == hash) {
            return Ok(());
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "the filter node never synced to {hash}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Syncs `watcher` once the filter node has the node's tip.
async fn sync(watcher: &mut ChainWatcher, chain: &CbfChain, client: &Client) -> Result<()> {
    synced_to(chain, client.get_best_block_hash()?).await?;
    watcher.sync(chain).await?;
    Ok(())
}

/// The largest mature coin of the node's wallet, with its script.
fn mature_coin(client: &Client) -> Result<(OutPoint, Amount, ScriptBuf)> {
    let coin = client
        .list_unspent(Some(1), None, None, None, None)?
        .into_iter()
        .max_by_key(|coin| coin.amount)
        .context("no mature coin")?;
    Ok((
        OutPoint::new(coin.txid, coin.vout),
        coin.amount,
        coin.script_pub_key,
    ))
}

/// A tx signed by the node's wallet that spends `inputs`, which may be outputs of `parent`, to
/// fresh addresses of that wallet.
fn signed(
    client: &Client,
    parent: Option<&Transaction>,
    inputs: &[OutPoint],
    outputs: &[Amount],
) -> Result<Transaction> {
    let prevouts: Vec<_> = parent
        .into_iter()
        .flat_map(|parent| {
            let txid = parent.compute_txid();
            (0..)
                .zip(&parent.output)
                .map(move |(vout, output)| SignRawTransactionInput {
                    txid,
                    vout,
                    script_pub_key: output.script_pubkey.clone(),
                    redeem_script: None,
                    amount: Some(output.value),
                })
        })
        .collect();
    let inputs: Vec<_> = inputs
        .iter()
        .map(|o| CreateRawTransactionInput {
            txid: o.txid,
            vout: o.vout,
            sequence: None,
        })
        .collect();
    let mut outs = HashMap::new();
    for amount in outputs {
        let address = client.get_new_address(None, None)?.assume_checked();
        outs.insert(address.to_string(), *amount);
    }
    let unsigned = client.create_raw_transaction(&inputs, &outs, None, None)?;
    let signed = client.sign_raw_transaction_with_wallet(&unsigned, Some(&prevouts), None)?;
    anyhow::ensure!(signed.complete, "the node's wallet could not sign");
    Ok(signed.transaction()?)
}

fn seen_at(watcher: &ChainWatcher, key: WatchKey) -> Option<(Transaction, BlockHash)> {
    match watcher.fact(&key)? {
        WatchFact::Seen(fact) => Some(((*fact.tx).clone(), fact.block.hash)),
        WatchFact::Unseen | WatchFact::Final(_) => None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_spend_is_found_by_filter_with_its_witness_moved_by_a_reorg_and_final_at_six_blocks()
-> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let client = Arc::new(env.bitcoin_core_rpc_client()?);
    let chain = cbf_chain(&env)?;
    let (coin, value, script_pubkey) = mature_coin(&client)?;
    let start_height = u32::try_from(client.get_block_count()?)?;
    let mut watcher = ChainWatcher::new(chain.base_height(), FINAL_DEPTH);
    let key = WatchKey::Outpoint(coin);
    watcher.watch(
        key,
        &Watch {
            script_pubkey,
            start_height,
        },
    );
    sync(&mut watcher, &chain, &client).await?;
    assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen));

    // Spent through the node's RPC, so that only the filter can tell the watcher.
    let spend = signed(&client, None, &[coin], &[value - Amount::from_sat(1_000)])?;
    client.send_raw_transaction(&spend)?;
    let first = env.mine_block()?;
    sync(&mut watcher, &chain, &client).await?;
    assert_eq!(
        seen_at(&watcher, key),
        Some((spend.clone(), first)),
        "the spending tx with its witness, in its block"
    );

    // The block goes and a longer branch takes the spend from the mempool one block later.
    client.invalidate_block(&first)?;
    let branch = env.mine_blocks(2)?;
    let second = branch.first().copied().context("a block")?;
    sync(&mut watcher, &chain, &client).await?;
    assert_eq!(seen_at(&watcher, key), Some((spend, second)));

    env.mine_blocks(usize::try_from(FINAL_DEPTH - 3)?)?;
    sync(&mut watcher, &chain, &client).await?;
    assert!(seen_at(&watcher, key).is_some(), "not final at five blocks");
    env.mine_block()?;
    synced_to(&chain, client.get_best_block_hash()?).await?;
    assert_eq!(watcher.sync(&chain).await?.finalised, vec![key]);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_two_block_reorg_that_drops_the_spend_arms_the_watch_again() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // INV-0005-08 through bip157's own reorg events, two blocks deep: the branch that wins holds
    // no spend, so no filter or fact of the old branch may stay.
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let client = Arc::new(env.bitcoin_core_rpc_client()?);
    let chain = cbf_chain(&env)?;
    let (coin, value, script_pubkey) = mature_coin(&client)?;
    let start_height = u32::try_from(client.get_block_count()?)?;
    let mut watcher = ChainWatcher::new(chain.base_height(), FINAL_DEPTH);
    let key = WatchKey::Outpoint(coin);
    watcher.watch(
        key,
        &Watch {
            script_pubkey,
            start_height,
        },
    );
    let spend = signed(&client, None, &[coin], &[value - Amount::from_sat(1_000)])?;
    client.send_raw_transaction(&spend)?;
    let first = env.mine_block()?;
    env.mine_block()?;
    sync(&mut watcher, &chain, &client).await?;
    assert_eq!(seen_at(&watcher, key), Some((spend.clone(), first)));

    // Both blocks go, and three without the spend win; it waits in the mempool meanwhile.
    client.invalidate_block(&first)?;
    let address = client
        .get_new_address(None, None)?
        .assume_checked()
        .to_string();
    for _ in 0..3 {
        let _: Value = client.call("generateblock", &[json!(address), json!([])])?;
    }
    env.wait_for_filter_index()?;
    sync(&mut watcher, &chain, &client).await?;
    assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen));

    let again = env.mine_block()?;
    sync(&mut watcher, &chain, &client).await?;
    assert_eq!(seen_at(&watcher, key), Some((spend, again)));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_package_below_the_mempool_minimum_goes_out_over_p2p_and_confirms() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // INV-0005-14: no RPC carries the package. The node fetches the child, misses its parent,
    // fetches the parent as an orphan's input and takes the two as a 1p1c package (Bitcoin Core
    // 28+), although the parent alone pays less than the node's mempool minimum.
    let mut config = testenv::Config {
        electrs: false,
        ..testenv::Config::default()
    };
    config.bitcoind.args.extend([
        "-maxmempool=5",
        "-datacarriersize=100000",
        "-minrelaytxfee=0.00001",
    ]);
    let mut env = TestEnv::new_with_conf(config)?;
    env.mine_blocks(300)?;
    let client = Arc::new(env.bitcoin_core_rpc_client()?);
    let chain = cbf_chain(&env)?;
    let parent_fee_rate = FeeRate::from_sat_per_vb_u32(2);
    let mut coins = client
        .list_unspent(Some(1), None, None, None, None)?
        .into_iter();
    let data_output = json!([{ "data": "00".repeat(99_000) }]);
    let mut minimum = FeeRate::ZERO;
    for sat_per_vb in 5..200 {
        let info: Value = client.call("getmempoolinfo", &[])?;
        let per_kvb = Amount::from_btc(info["mempoolminfee"].as_f64().context("a minimum")?)?;
        minimum = FeeRate::from_sat_per_kwu(per_kvb.to_sat() / 4);
        if minimum > parent_fee_rate {
            break;
        }
        let coin = coins.next().context("out of coins to fill the mempool")?;
        let inputs = json!([{ "txid": coin.txid.to_string(), "vout": coin.vout }]);
        let raw: String = client.call("createrawtransaction", &[inputs, data_output.clone()])?;
        let funded: Value = client.call(
            "fundrawtransaction",
            &[
                json!(raw),
                json!({ "add_inputs": false, "fee_rate": sat_per_vb }),
            ],
        )?;
        let signed: Value =
            client.call("signrawtransactionwithwallet", &[funded["hex"].clone()])?;
        let _: Value = client.call("sendrawtransaction", &[signed["hex"].clone()])?;
    }
    assert!(
        minimum > parent_fee_rate,
        "the mempool minimum is {minimum}"
    );

    let (coin, value, script_pubkey) = mature_coin(&client)?;
    let to_child = Amount::from_sat(10_000_000);
    let parent = signed(
        &client,
        None,
        &[coin],
        &[to_child, value - to_child - Amount::from_sat(250)],
    )?;
    assert!(Amount::from_sat(250) / parent.weight() <= parent_fee_rate);
    let to_child_outpoint = (0..)
        .zip(&parent.output)
        .find(|(_, o)| o.value == to_child)
        .map(|(vout, _)| OutPoint::new(parent.compute_txid(), vout))
        .context("the child's input")?;
    let child = signed(
        &client,
        Some(&parent),
        &[to_child_outpoint],
        &[to_child - Amount::from_sat(50_000)],
    )?;

    let start_height = u32::try_from(client.get_block_count()?)?;
    let mut watcher = ChainWatcher::new(chain.base_height(), FINAL_DEPTH);
    let key = WatchKey::Outpoint(coin);
    watcher.watch(
        key,
        &Watch {
            script_pubkey,
            start_height,
        },
    );
    sync(&mut watcher, &chain, &client).await?;
    assert!(chain.relay_floor().await.is_some(), "the peer's feefilter");
    let package = Submission::Package {
        parent: parent.clone(),
        child: child.clone(),
    };
    assert_eq!(chain.submit(&package).await, BroadcastOutcome::Relayed);
    let deadline = Instant::now() + SYNC_WAIT;
    while !client.get_raw_mempool()?.contains(&child.compute_txid()) {
        anyhow::ensure!(
            Instant::now() < deadline,
            "the package never reached the mempool"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(client.get_raw_mempool()?.contains(&parent.compute_txid()));
    // Sent again, it is announced without a wait for a fetch that never comes.
    let again = tokio::time::timeout(Duration::from_secs(1), chain.submit(&package)).await;
    assert_eq!(again.ok(), Some(BroadcastOutcome::Relayed));

    let block = env.mine_block()?;
    sync(&mut watcher, &chain, &client).await?;
    assert_eq!(seen_at(&watcher, key), Some((parent, block)));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_filter_node_whose_peer_dropped_it_has_no_tip_until_one_started_again_has_synced()
-> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(3)?;
    let client = env.bitcoin_core_rpc_client()?;
    let chain = cbf_chain(&env)?;
    synced_to(&chain, client.get_best_block_hash()?).await?;

    // The node's only peer drops it, and `whitelist_only` leaves it no other: it stops.
    let peers: Vec<Value> = client.call("getpeerinfo", &[])?;
    let filter_node = peers
        .iter()
        .find(|peer| {
            peer["subver"]
                .as_str()
                .is_some_and(|s| s.contains("BIP-157"))
        })
        .and_then(|peer| peer["id"].as_u64())
        .context("the filter node is a peer of the node")?;
    let _: Value = client.call("disconnectnode", &[json!(""), json!(filter_node)])?;
    // The node stops seconds after its start, so most likely within `RESTART_PAUSE`: its tip is
    // gone at once, and the next start comes once the pause is over, which `SYNC_WAIT` covers.
    // This sees the stop, the restart after the pause and the resync.
    let deadline = Instant::now() + SYNC_WAIT;
    while chain.tip().await.is_ok() {
        anyhow::ensure!(
            Instant::now() < deadline,
            "the stopped filter node still has a tip"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // A call after the restart pause starts a node again, which syncs the block mined meanwhile.
    let hash = env.mine_block()?;
    synced_to(&chain, hash).await
}
