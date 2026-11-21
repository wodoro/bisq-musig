//! The chain watcher and broadcaster on a regtest Bitcoin Core node, through the Core RPC backend
//! (ADR-0005 D3 (d), D4, D6): spends seen with their tx, a reorg undone and redone, finality at
//! `FINAL_DEPTH`, and single and package submissions with the node's answers mapped.

use std::collections::HashMap;
use std::fs;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use bdk_bitcoind_rpc::bitcoincore_rpc::json::{CreateRawTransactionInput, SignRawTransactionInput};
use bdk_bitcoind_rpc::bitcoincore_rpc::{Client, RpcApi as _};
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{Amount, FeeRate, Network, OutPoint, ScriptBuf, Transaction, Witness};
use bdk_wallet::serde_json::{Value, json};
use chain::observe::{
    BroadcastOutcome, Broadcaster as _, ChainSource as _, ChainWatcher, Submission, Watch,
    WatchFact, WatchKey,
};
use protocol::chain_watch::FINAL_DEPTH;
use rpc::auth::COOKIE_FILE;
use rpc::chain_backend::CoreRpcChain;
use rpc::fee_estimate::{ESTIMATE_TARGET_BLOCKS, FeeSource as _};
use rpc::lifecycle::exit_code;
use testenv::{TestEnv, procs};

/// The bound of each test ([`procs::Watchdog::for_test`]).
const TEST_BOUND: Duration = Duration::from_secs(600);

fn mature_coin(client: &Client) -> Result<(OutPoint, Amount)> {
    let coin = client
        .list_unspent(Some(1), None, None, None, None)?
        .into_iter()
        .max_by_key(|coin| coin.amount)
        .context("no mature coin")?;
    Ok((OutPoint::new(coin.txid, coin.vout), coin.amount))
}

/// A tx signed by the node's wallet that spends `inputs` to fresh addresses of that wallet.
fn signed_tx(client: &Client, inputs: &[OutPoint], outputs: &[Amount]) -> Result<Transaction> {
    signed_child(client, None, inputs, outputs)
}

/// As [`signed_tx`], for inputs that may spend outputs of `parent`, which the node need not know.
fn signed_child(
    client: &Client,
    parent: Option<&Transaction>,
    inputs: &[OutPoint],
    outputs: &[Amount],
) -> Result<Transaction> {
    signed_with_version(client, Version::TWO, parent, inputs, outputs)
}

fn signed_with_version(
    client: &Client,
    version: Version,
    parent: Option<&Transaction>,
    inputs: &[OutPoint],
    outputs: &[Amount],
) -> Result<Transaction> {
    let prevouts: Vec<_> = parent
        .into_iter()
        .flat_map(|parent| {
            let txid = parent.compute_txid();
            inputs
                .iter()
                .filter(move |o| o.txid == txid)
                .filter_map(move |o| {
                    let output = parent.output.get(usize::try_from(o.vout).ok()?)?;
                    Some(SignRawTransactionInput {
                        txid,
                        vout: o.vout,
                        script_pub_key: output.script_pubkey.clone(),
                        redeem_script: None,
                        amount: Some(output.value),
                    })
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
    let mut unsigned = client.create_raw_transaction(&inputs, &outs, None, None)?;
    unsigned.version = version;
    let signed = client.sign_raw_transaction_with_wallet(&unsigned, Some(&prevouts), None)?;
    anyhow::ensure!(signed.complete, "the node's wallet could not sign");
    Ok(signed.transaction()?)
}

fn output_of(tx: &Transaction, amount: Amount) -> Result<OutPoint> {
    let vout = tx
        .output
        .iter()
        .position(|o| o.value == amount)
        .context("no output of that amount")?;
    Ok(OutPoint::new(tx.compute_txid(), u32::try_from(vout)?))
}

/// A static relay floor of 1 sat/vB, set rather than left to the default of the node's version.
const MIN_RELAY_FEE_ARG: &str = "-minrelaytxfee=0.00001";

fn setup() -> Result<(TestEnv, Arc<Client>, CoreRpcChain)> {
    let mut config = testenv::Config {
        electrs: false,
        ..testenv::Config::default()
    };
    config.bitcoind.args.push(MIN_RELAY_FEE_ARG);
    let mut env = TestEnv::new_with_conf(config)?;
    env.mine_blocks(101)?;
    let client = Arc::new(env.bitcoin_core_rpc_client()?);
    let chain = CoreRpcChain::new(Arc::clone(&client));
    Ok((env, client, chain))
}

const fn watch_from(start_height: u32) -> Watch {
    Watch {
        script_pubkey: ScriptBuf::new(),
        start_height,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_spend_is_seen_with_its_tx_undone_by_a_reorg_and_final_at_six_blocks() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let (mut env, client, chain) = setup()?;
    let (coin, value) = mature_coin(&client)?;
    let tip = chain.tip().await?;
    let mut watcher = ChainWatcher::new(tip.height, FINAL_DEPTH);
    let key = WatchKey::Outpoint(coin);
    watcher.watch(key, &watch_from(tip.height));
    watcher.sync(&chain).await?;
    assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen));

    let spend = signed_tx(&client, &[coin], &[value - Amount::from_sat(1_000)])?;
    let submission = Submission::Single(spend.clone());
    assert_eq!(chain.submit(&submission).await, BroadcastOutcome::Accepted);
    // Bitcoin Core answers a resubmission of a mempool tx with success.
    assert!(chain.submit(&submission).await.reached_network());
    let block = env.mine_block()?;
    watcher.sync(&chain).await?;
    let Some(WatchFact::Seen(fact)) = watcher.fact(&key) else {
        panic!("the spend must be seen");
    };
    assert_eq!((*fact.tx).clone(), spend, "the spending tx is delivered");
    assert_eq!(fact.block.hash, block);

    // The block goes, the spend is unconfirmed again; the trade state follows the block only.
    client.invalidate_block(&block)?;
    let report = watcher.sync(&chain).await?;
    assert_eq!(report.disconnected.len(), 1);
    assert_eq!(watcher.fact(&key), Some(WatchFact::Unseen));
    client.reconsider_block(&block)?;
    watcher.sync(&chain).await?;
    assert!(matches!(watcher.fact(&key), Some(WatchFact::Seen(_))));
    assert_eq!(
        chain.submit(&submission).await,
        BroadcastOutcome::AlreadyConfirmed
    );

    env.mine_blocks(usize::try_from(FINAL_DEPTH - 2)?)?;
    assert_eq!(watcher.sync(&chain).await?.finalised, vec![]);
    env.mine_block()?;
    assert_eq!(watcher.sync(&chain).await?.finalised, vec![key]);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_regtest_node_has_no_fee_estimate_and_says_so_without_failing() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // Why regtest takes a fixed estimate (`fee_estimate::REGTEST_FEE_ESTIMATE`).
    let (_env, _client, chain) = setup()?;
    assert_eq!(chain.fetch(ESTIMATE_TARGET_BLOCKS).await, None);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_package_is_submitted_whole_and_refusals_are_mapped() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let (_env, client, chain) = setup()?;
    assert!(
        chain.supports_packages(),
        "Bitcoin Core 26+ has submitpackage"
    );
    let floor = chain
        .relay_floor()
        .await
        .context("the node reports its floor")?;
    assert_eq!(floor, FeeRate::from_sat_per_vb_u32(1));

    let (coin, value) = mature_coin(&client)?;
    let to_child = Amount::from_sat(10_000_000);
    // About 1.4 sat/vB, above the floor: this checks the plumbing of `submitpackage` and the
    // mapping of refusals. A parent below a floor is in the two tests after this one.
    let parent = signed_tx(
        &client,
        &[coin],
        &[to_child, value - to_child - Amount::from_sat(200)],
    )?;
    let child = signed_child(
        &client,
        Some(&parent),
        &[output_of(&parent, to_child)?],
        &[to_child - Amount::from_sat(50_000)],
    )?;
    let package = Submission::Package {
        parent: parent.clone(),
        child: child.clone(),
    };
    assert_eq!(chain.submit(&package).await, BroadcastOutcome::Accepted);
    // Resubmitting the same package is harmless.
    assert!(chain.submit(&package).await.reached_network());

    // Another spend of the parent's input, paying less than the package, conflicts with it.
    let conflicting = signed_tx(&client, &[coin], &[value - Amount::from_sat(1_000)])?;
    assert_eq!(
        chain.submit(&Submission::Single(conflicting)).await,
        BroadcastOutcome::Conflict
    );
    // A tx with no such input is refused as missing inputs.
    let mut orphan = child.clone();
    orphan.input[0].previous_output.vout = 7;
    assert!(matches!(
        chain.submit(&Submission::Single(orphan)).await,
        BroadcastOutcome::MissingInputs | BroadcastOutcome::Invalid(_)
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_parent_below_the_static_relay_floor_goes_out_only_in_a_truc_package() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // INV-0005-13 against the node: a parent below the floor is refused alone. A child pays for
    // it only if both are version 3 (TRUC); Bitcoin Core refuses a version 2 parent below the
    // static floor even in a package, which bounds what a CPFP child can do for the version 2
    // Warning Tx (RW-31).
    let (_env, client, chain) = setup()?;
    let floor = chain
        .relay_floor()
        .await
        .context("the node reports its floor")?;
    for (version, package_outcome) in [
        (Version::TWO, BroadcastOutcome::FeeTooLow),
        (Version(3), BroadcastOutcome::Accepted),
    ] {
        let (coin, value) = mature_coin(&client)?;
        let to_child = Amount::from_sat(10_000_000);
        let parent = signed_with_version(
            &client,
            version,
            None,
            &[coin],
            &[to_child, value - to_child - Amount::from_sat(20)],
        )?;
        let parent_fee_rate = Amount::from_sat(20) / parent.weight();
        assert!(parent_fee_rate < floor, "{parent_fee_rate} {floor}");
        let child = signed_with_version(
            &client,
            version,
            Some(&parent),
            &[output_of(&parent, to_child)?],
            &[to_child - Amount::from_sat(50_000)],
        )?;
        assert_eq!(
            chain.submit(&Submission::Single(parent.clone())).await,
            BroadcastOutcome::FeeTooLow,
            "{version:?} alone"
        );
        let package = Submission::Package { parent, child };
        assert_eq!(
            chain.submit(&package).await,
            package_outcome,
            "{version:?} in a package"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_parent_below_the_dynamic_mempool_minimum_goes_out_with_a_child() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // INV-0005-13 for the case a CPFP child is for (RW-31): a full mempool lifts the node's
    // minimum above the static floor, and a version 2 parent between the two is refused alone
    // but taken in a package whose child pays for both (Bitcoin Core 28+ package relay).
    let mut config = testenv::Config {
        electrs: false,
        ..testenv::Config::default()
    };
    config.bitcoind.args.extend([
        "-maxmempool=5",
        "-datacarriersize=100000",
        MIN_RELAY_FEE_ARG,
    ]);
    let mut env = TestEnv::new_with_conf(config)?;
    env.mine_blocks(300)?;
    let client = Arc::new(env.bitcoin_core_rpc_client()?);
    let chain = CoreRpcChain::new(Arc::clone(&client));
    let parent_fee_rate = FeeRate::from_sat_per_vb_u32(2);

    // Large OP_RETURN fillers from confirmed coins, at 5 sat/vB and up, until the node evicts
    // some and its minimum passes the parent's rate.
    let mut coins = client
        .list_unspent(Some(1), None, None, None, None)?
        .into_iter();
    let data_output = json!([{ "data": "00".repeat(99_000) }]);
    let mut filled = false;
    for sat_per_vb in 5..200 {
        if chain
            .relay_floor()
            .await
            .context("the node reports its floor")?
            > parent_fee_rate
        {
            filled = true;
            break;
        }
        let coin = coins
            .next()
            .context("out of coins to fill the mempool with")?;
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
    assert!(filled, "the mempool minimum never passed {parent_fee_rate}");

    let (coin, value) = mature_coin(&client)?;
    let to_child = Amount::from_sat(10_000_000);
    let parent = signed_with_version(
        &client,
        Version::TWO,
        None,
        &[coin],
        &[to_child, value - to_child - Amount::from_sat(250)],
    )?;
    let actual_rate = Amount::from_sat(250) / parent.weight();
    assert!(
        actual_rate >= FeeRate::from_sat_per_vb_u32(1) && actual_rate <= parent_fee_rate,
        "{actual_rate}: above the static floor, below the dynamic one"
    );
    let child = signed_child(
        &client,
        Some(&parent),
        &[output_of(&parent, to_child)?],
        &[to_child - Amount::from_sat(50_000)],
    )?;
    assert_eq!(
        chain.submit(&Submission::Single(parent.clone())).await,
        BroadcastOutcome::FeeTooLow,
        "alone"
    );
    let package = Submission::Package { parent, child };
    assert_eq!(
        chain.submit(&package).await,
        BroadcastOutcome::Accepted,
        "with a child"
    );
    Ok(())
}

/// RW-29: the backend reports an unpruned node as such, with its network.
#[tokio::test(flavor = "multi_thread")]
async fn an_unpruned_node_is_reported_with_its_network() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let (_env, _client, chain) = setup()?;
    let node = chain.node_chain().await?;
    assert_eq!(node.network, Network::Regtest);
    assert!(!node.pruned);
    Ok(())
}

/// Kills the process on drop, so that a failed assertion leaves no daemon behind.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        // Both fail only for a process that is gone already.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// RW-29: a node started with `-prune` is reported as pruned, and musigd refuses to start its
/// chain engine on it with exit code 78, naming the pruning, before it serves anything: the
/// engine would fail to fetch a deleted block and stop watching every trade.
#[tokio::test(flavor = "multi_thread")]
async fn musigd_refuses_to_watch_trades_on_a_pruned_node_with_exit_78() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut config = testenv::Config {
        electrs: false,
        ..testenv::Config::default()
    };
    // Bitcoin Core refuses -txindex beside -prune; 550 MiB is its smallest prune target.
    config.bitcoind.args.retain(|arg| *arg != "-txindex=1");
    config.bitcoind.args.push("-prune=550");
    let env = TestEnv::new_with_conf(config)?;
    let chain = CoreRpcChain::new(Arc::new(env.bitcoin_core_rpc_client()?));
    assert!(chain.node_chain().await?.pruned);

    let dir = tempfile::tempdir()?;
    let credentials = dir.path().join("bitcoind.credentials");
    fs::write(
        &credentials,
        format!("bitcoin:{}", env.bitcoin_rpc_password()),
    )?;
    let stderr = dir.path().join("musigd.stderr");
    let data_dir = dir.path().join("data");
    let mut musigd = Running(
        Command::new(env!("CARGO_BIN_EXE_musigd"))
            .args(["--port", "0", "--data-dir"])
            .arg(&data_dir)
            .arg("--bitcoin-rpc-url")
            .arg(format!("http://127.0.0.1:{}", env.bitcoin_rpc_port()))
            .arg("--bitcoin-rpc-credentials-file")
            .arg(&credentials)
            .arg("--wallet-dir")
            .arg(dir.path().join("wallet"))
            .arg("--chain-watch")
            .env("RUST_LOG", "off")
            .stdout(Stdio::null())
            .stderr(fs::File::create(&stderr)?)
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = musigd.0.try_wait()? {
            break status;
        }
        if Instant::now() > deadline {
            anyhow::bail!("musigd did not exit on a pruned node");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let message = fs::read_to_string(&stderr)?;
    assert_eq!(status.code(), Some(exit_code::CONFIG.into()), "{message}");
    assert!(message.contains("prunes"), "{message}");
    assert!(!data_dir.join(COOKIE_FILE).exists(), "it served nothing");
    Ok(())
}

/// The node's answer to `sendrawtransaction`, the call of the wallet's payment broadcast: `None`
/// when it answered the txid as sent, else its RPC error code.
fn send_raw(client: &Client, tx: &Transaction) -> Result<Option<i32>> {
    use bdk_bitcoind_rpc::bitcoincore_rpc::Error as CoreError;
    use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::error::Error as JsonRpcError;
    match client.send_raw_transaction(tx) {
        Ok(txid) => {
            anyhow::ensure!(txid == tx.compute_txid(), "the node answered another txid");
            Ok(None)
        }
        Err(CoreError::JsonRpc(JsonRpcError::Rpc(error))) => Ok(Some(error.code)),
        Err(error) => Err(error.into()),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_known_txid_is_answered_from_the_utxo_set_and_the_mempool_before_the_tx_is_checked()
-> Result<()> {
    // The limits of the payment refusal rule of ADR-0005 D8, against the node: a tx whose txid is
    // in the mempool is answered as sent, whatever its witness; one in a block with an unspent
    // output is -27; one in a block with every output spent is -25, as for missing inputs.
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let (mut env, client, _chain) = setup()?;
    let (coin, value) = mature_coin(&client)?;
    let payment = signed_tx(&client, &[coin], &[value - Amount::from_sat(1_000)])?;
    // The same txid with a signature that does not verify, as the witness is not in the txid.
    let mut other_witness = payment.clone();
    let mut items = other_witness.input[0].witness.to_vec();
    let signature = items
        .first_mut()
        .and_then(|item| item.last_mut())
        .context("no signature")?;
    *signature ^= 0x80;
    other_witness.input[0].witness = Witness::from_slice(&items);
    assert_eq!(other_witness.compute_txid(), payment.compute_txid());
    assert_ne!(other_witness, payment);

    assert_eq!(
        send_raw(&client, &other_witness)?,
        Some(-26),
        "refused alone"
    );
    assert_eq!(send_raw(&client, &payment)?, None, "accepted");
    assert_eq!(send_raw(&client, &payment)?, None, "in the mempool");
    assert_eq!(
        send_raw(&client, &other_witness)?,
        None,
        "in the mempool, with another witness"
    );

    env.mine_block()?;
    assert_eq!(send_raw(&client, &payment)?, Some(-27), "an unspent output");

    let spend = signed_tx(
        &client,
        &[output_of(&payment, value - Amount::from_sat(1_000))?],
        &[value - Amount::from_sat(2_000)],
    )?;
    assert_eq!(send_raw(&client, &spend)?, None);
    env.mine_block()?;
    assert_eq!(
        send_raw(&client, &payment)?,
        Some(-25),
        "every output spent"
    );
    Ok(())
}
