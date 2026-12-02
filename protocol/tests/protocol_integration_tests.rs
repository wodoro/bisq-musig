use std::time::{Duration, Instant};

use anyhow::Context as _;
use bdk_electrum::BdkElectrumClient;
use bdk_electrum::electrum_client::Client as ElectrumClient;
use bdk_wallet::bitcoin;
use bitcoin::key::{Keypair, Secp256k1, TapTweak as _, TweakedKeypair, TweakedPublicKey};
use bitcoin::secp256k1::Message;
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::transaction::Version;
use bitcoin::{
    Address, Amount, FeeRate, Network, OutPoint, ScriptBuf, Sequence, TapSighashType, Transaction,
    TxIn, TxOut, Txid, Witness, XOnlyPublicKey, absolute,
};
use bmp_tracing::tracing;
use musig2::KeyAggContext;
use musig2::secp::{Point, Scalar};
use protocol::protocol_musig_adaptor::{
    BMPContext, BMPProtocol, BoxedTradeWallet, ProtocolRole, Round1Parameter, Round3Parameter,
    regtest_redirect_receivers,
};
use protocol::script_paths::{deposit_payout_descriptor, deposit_payout_tap_tree};
use protocol::transaction::{
    ANCHOR_AMOUNT, CustomPayoutTxBuilder, DepositTxBuilder, SIGNED_CUSTOM_PAYOUT_TX_WEIGHT,
    SIGNED_FORWARDING_TX_WEIGHT, SIGNED_WARNING_TX_WEIGHT, TransactionExt as _,
};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng as _;
use testenv::{TestEnv, procs};
use tokio::runtime::Runtime;
use wallet::bmp_wallet::{BMPWallet, WalletApi as _};
use wallet::password::Password;
use wallet::protocol_wallet_api::{MemWallet, ProtocolWalletApi};
use wallet::reclaim::reclaim_fee;

/// The bound of each test ([`procs::Watchdog::for_test`]).
const TEST_BOUND: Duration = Duration::from_secs(600);

/// The amounts of [`initial_tx_creation`]: BP pays the trade amount and the buyer's deposit,
/// SP the seller's deposit.
const BUYER_PAYOUT: Amount = Amount::from_sat(140_000_000);
const SELLER_PAYOUT: Amount = Amount::from_sat(20_000_000);
/// The rate the adaptor presigns the Warning, Swap, Claim, Redirect and Penalty Txs at.
const PRESIGNED_RATE: FeeRate = FeeRate::from_sat_per_vb_u32(10);

/// The fee of a presigned tx of `weight` at [`PRESIGNED_RATE`].
fn presigned_fee(weight: bitcoin::Weight) -> Amount {
    PRESIGNED_RATE
        .checked_mul_by_weight(weight)
        .expect("no overflow")
}

/// The escrow of either Warning Tx: both payouts less the anchor and its fee.
fn escrow_amount() -> Amount {
    BUYER_PAYOUT + SELLER_PAYOUT - ANCHOR_AMOUNT - presigned_fee(SIGNED_WARNING_TX_WEIGHT)
}

/// `txid` as the chain has it, through the electrum server, once it is seen there.
fn on_chain(env: &TestEnv, txid: Txid) -> anyhow::Result<Transaction> {
    let client = BdkElectrumClient::new(ElectrumClient::new(&env.electrum_url())?);
    let start = Instant::now();
    loop {
        match client.fetch_tx(txid) {
            Ok(tx) => return Ok((*tx).clone()),
            Err(e) if start.elapsed() > Duration::from_secs(30) => {
                anyhow::bail!("{txid} is not on chain: {e}")
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

/// A password that follows the wallet's password rules; the test wallets are throwaway.
fn test_password() -> Password {
    "Test-Passw0rd"
        .parse()
        .expect("the test password follows the password rules")
}

#[test]
fn test_initial_tx_creation() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    // env.start_explorer_in_container()?;
    let (_, _) = initial_tx_creation(&mut env)?;
    Ok(())
}

/// Single entry point used by every test below to obtain a funded trade wallet. The concrete
/// backend (`MemWallet` vs `BMPWallet`) is selected by the `WALLET_BACKEND`
/// environment variable (`mem` or `bmp`); it defaults to `bmp` when unset. Both implement
/// [`wallet::protocol_wallet_api::ProtocolWalletApi`] and are interchangeable from the protocol's
/// point of view.
pub fn funded_wallet(env: &mut TestEnv) -> BoxedTradeWallet {
    // TODO need to abstract sync(), so we can simplify this.
    match std::env::var("WALLET_BACKEND")
        .unwrap_or_else(|_| "bmp".to_owned())
        .to_ascii_lowercase()
        .as_str()
    {
        "mem" => Box::new(funded_mem_wallet(env)),
        "bmp" => Box::new(funded_bmp_wallet(env)),
        other => panic!("unknown WALLET_BACKEND={other:?}, expected `mem` or `bmp`"),
    }
}

fn funded_bmp_wallet(env: &mut TestEnv) -> BMPWallet {
    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )
    .unwrap();

    let address = wallet.get_new_address().unwrap();
    let txid = env
        .fund_address(&address.address, Amount::from_btc(10f64).unwrap())
        .unwrap();
    env.mine_block().unwrap();
    env.wait_for_tx(txid).unwrap();

    let chain = env.new_testchain().unwrap();
    let rt = Runtime::new().expect("create runtime");
    rt.block_on(async { wallet.sync_all(&chain).await })
        .unwrap();
    wallet
}

fn funded_mem_wallet(env: &mut TestEnv) -> MemWallet {
    let client = BdkElectrumClient::new(ElectrumClient::new(&env.electrum_url()).unwrap());
    let mut wallet = MemWallet::new(client).unwrap();
    let address = wallet.next_unused_address();
    let txid = env
        .fund_address(&address.address, Amount::from_btc(10f64).unwrap())
        .unwrap();
    env.mine_block().unwrap();
    env.wait_for_tx(txid).unwrap();
    wallet.sync().unwrap();
    wallet
}

fn initial_tx_creation(env: &mut TestEnv) -> anyhow::Result<(BMPProtocol, BMPProtocol)> {
    initial_tx_creation_with(env, &regtest_redirect_receivers())
}

/// [`initial_tx_creation`] with `receivers` as both traders' Redirect Tx receivers.
fn initial_tx_creation_with(
    env: &mut TestEnv,
    receivers: &[(Address, f64)],
) -> anyhow::Result<(BMPProtocol, BMPProtocol)> {
    let (mut alice, mut bob, alice_r3, bob_r3) = rounds_1_to_3_with(env, receivers)?;

    // Round 4 ---------------------------
    let alice_r4 = alice.round4(bob_r3)?;
    let bob_r4 = bob.round4(alice_r3)?;

    // Round 5 all is ok, broadcasting deposit-tx ---------------------------
    alice.round5(bob_r4)?;
    bob.round5(alice_r4)?;

    // done -----------------------------
    env.mine_block()?;
    Ok((alice, bob))
}

/// Both parties up to and including round 3, with what each sends in it.
fn rounds_1_to_3(
    env: &mut TestEnv,
) -> anyhow::Result<(BMPProtocol, BMPProtocol, Round3Parameter, Round3Parameter)> {
    rounds_1_to_3_with(env, &regtest_redirect_receivers())
}

/// [`rounds_1_to_3`] with `receivers` as both traders' Redirect Tx receivers.
fn rounds_1_to_3_with(
    env: &mut TestEnv,
    receivers: &[(Address, f64)],
) -> anyhow::Result<(BMPProtocol, BMPProtocol, Round3Parameter, Round3Parameter)> {
    tracing::debug!(
        "running with wallet backend: {}",
        std::env::var("WALLET_BACKEND").unwrap_or_else(|_| "bmp (default)".to_owned())
    );

    let alice_funds = funded_wallet(env);
    let bob_funds = funded_wallet(env);

    let alice_client = Box::new(env.new_testchain()?);
    let bob_client = Box::new(env.new_testchain()?);

    let seller_amount = Amount::from_btc(1.4)?;
    let buyer_amount = Amount::from_btc(0.2)?;


    // up to here this was the preparation for the protocol, the code from now on needs to be called from outside API
    let alice_context = BMPContext::new(
        alice_client,
        alice_funds,
        ProtocolRole::Seller,
        seller_amount,
        buyer_amount,
        receivers.to_vec(),
    )?;

    let mut alice = BMPProtocol::new(alice_context)?;
    let bob_context = BMPContext::new(
        bob_client,
        bob_funds,
        ProtocolRole::Buyer,
        seller_amount,
        buyer_amount,
        receivers.to_vec(),
    )?;
    let mut bob = BMPProtocol::new(bob_context)?;
    env.mine_block()?;

    // Round 1--------
    let alice_response = alice.round1()?;
    let bob_response = bob.round1()?;

    // Round2 -------
    let alice_r2 = alice.round2(bob_response)?;
    let bob_r2 = bob.round2(alice_response)?;

    // Round 3 ----------
    let alice_r3 = alice.round3(bob_r2)?;
    let bob_r3 = bob.round3(alice_r2)?;

    assert_eq!(alice_r3.deposit_txid, bob_r3.deposit_txid);
    Ok((alice, bob, alice_r3, bob_r3))
}

/// A round called twice or out of order was an `assert!` panic, and so was a peer that
/// sends the same point for P' and Q'. A refused peer message does not use up the round.
#[test]
fn a_round_out_of_order_is_an_error_not_a_panic() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    let mut party = |role| -> anyhow::Result<BMPProtocol> {
        let context = BMPContext::new(
            Box::new(env.new_testchain()?),
            funded_wallet(&mut env),
            role,
            Amount::from_btc(1.4)?,
            Amount::from_btc(0.2)?,
            regtest_redirect_receivers(),
        )?;
        BMPProtocol::new(context)
    };
    let mut alice = party(ProtocolRole::Seller)?;
    let mut bob = party(ProtocolRole::Buyer)?;
    let mut other_bob = party(ProtocolRole::Buyer)?;

    assert!(
        alice.round2(bob.round1()?).is_err(),
        "round 2 before round 1"
    );
    alice.round1()?;
    assert!(alice.round1().is_err(), "round 1 again");

    let same_point = other_bob.round1()?;
    let same_point = Round1Parameter {
        q_a: same_point.p_a,
        ..same_point
    };
    assert!(
        alice.round2(same_point).is_err(),
        "the same point for P' and Q'"
    );
    let mut good_bob = party(ProtocolRole::Buyer)?;
    alice.round2(good_bob.round1()?)?;
    assert!(alice.round1().is_err(), "round 1 after round 2");
    Ok(())
}

#[test]
fn test_swap() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    // env.start_explorer_in_container()?;

    // create all transaction and Broadcast DepositTx already
    let (mut alice, mut bob) = initial_tx_creation(&mut env)?;
    assert_eq!(
        alice.swap_tx.unsigned_tx()?,
        bob.swap_tx.unsigned_tx()?,
        "both build the same Swap Tx"
    );

    // alice broadcasts SwapTx
    alice.swap_tx.sign(&alice.p_tik)?;
    alice.swap_tx.broadcast(&alice.ctx)?;
    env.mine_block()?;
    // Bob finds the Swap Tx on chain by the txid he computed himself, and takes Alice's key share
    // for P' from its adaptor signature.
    let swap_txid = bob.swap_tx.unsigned_tx()?.compute_txid();
    let swap_tx = on_chain(&env, swap_txid)?;
    bob.swap_tx.reveal(&swap_tx, &mut bob.p_tik)?;
    assert!(
        bob.p_tik.aggregated_key()?.prv_key().is_ok(),
        "We should have the aggregated secret key now"
    );
    assert_eq!(
        bob.p_tik.peers_key_share()?.prv_key()?,
        alice.p_tik.my_key_share()?.prv_key()?,
        "Bob should have Alice secret key for p_tik"
    );
    // Alice gets SP less the presigned fee, to her own address.
    assert_eq!(swap_tx.output.len(), 1);
    assert_eq!(
        swap_tx.output[0].value,
        SELLER_PAYOUT - presigned_fee(SIGNED_FORWARDING_TX_WEIGHT)
    );
    assert_eq!(
        Some(&swap_tx.output[0].script_pubkey),
        alice.swap_tx.swap_spend.as_ref()
    );

    // Bob sweeps BP into his wallet with the full key, a key-path spend of the payout output.
    let buyer_payout = alice.deposit_tx.builder.buyer_payout()?.clone();
    assert_eq!(buyer_payout.prevout.value, BUYER_PAYOUT);
    let sweep_fee = Amount::from_sat(1_000);
    let to = bob.ctx.funds.new_address()?;
    let sweep = sweep_key_path(
        &bob,
        buyer_payout.outpoint,
        &buyer_payout.prevout,
        &to,
        sweep_fee,
    )?;
    bob.ctx.chain.transaction_broadcast(&sweep)?;
    env.mine_block()?;
    let swept = on_chain(&env, sweep.compute_txid())?;
    assert_eq!(
        swept.output,
        vec![TxOut {
            value: BUYER_PAYOUT - sweep_fee,
            script_pubkey: to.script_pubkey()
        }]
    );
    Ok(())
}

/// A tx that spends `prevout` at `outpoint` by the key path of P' with Bob's full key, as the
/// Deposit Tx tweaks it, to `to`, paying `fee`.
fn sweep_key_path(
    bob: &BMPProtocol,
    outpoint: OutPoint,
    prevout: &TxOut,
    to: &Address,
    fee: Amount,
) -> anyhow::Result<Transaction> {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: prevout.value - fee,
            script_pubkey: to.script_pubkey(),
        }],
    };
    let sighash = SighashCache::new(&tx).taproot_key_spend_signature_hash(
        0,
        &Prevouts::All(&[prevout]),
        TapSighashType::Default,
    )?;
    let secp = Secp256k1::new();
    let secret = *bob.p_tik.aggregated_key()?.prv_key()?;
    let keypair = Keypair::from_seckey_slice(&secp, &secret.serialize())?;
    let tweaked: TweakedKeypair = keypair.tap_tweak(&secp, bob.deposit_tx.merkle_root);
    let signature = bitcoin::taproot::Signature {
        signature: secp.sign_schnorr(&Message::from(sighash), &tweaked.to_keypair()),
        sighash_type: TapSighashType::Default,
    };
    Ok(tx.with_key_spend_witness(0, &signature))
}

/// Bob never signs the Deposit Tx although Alice already gave him her signature, so he can
/// complete and publish it whenever he likes: the funds must leave its inputs. As ADR-0005 D7 has
/// it, Alice, whose signature is out, double-spends her own inputs back to her wallet, and Bob's
/// late Deposit Tx then fails.
#[test]
fn a_seller_whose_deposit_the_buyer_never_signs_reclaims_its_inputs() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    let (mut alice, mut bob, alice_r3, bob_r3) = rounds_1_to_3(&mut env)?;
    let alice_r4 = alice.round4(bob_r3)?;
    // Bob holds Alice's signature, and stops answering.
    let half = alice.deposit_tx.builder.sellers_half_psbt()?.clone();
    let coins: Vec<OutPoint> = half
        .unsigned_tx
        .input
        .iter()
        .map(|i| i.previous_output)
        .collect();
    let value: Amount = half
        .inputs
        .iter()
        .map(|i| i.witness_utxo.as_ref().map(|o| o.value))
        .sum::<Option<Amount>>()
        .ok_or_else(|| anyhow::anyhow!("a half-deposit input without its output"))?;
    let rate = FeeRate::from_sat_per_vb_u32(5);
    let reclaim = alice.ctx.funds.build_reclaim_tx(&coins, rate)?;
    alice.ctx.chain.transaction_broadcast(&reclaim)?;
    env.mine_block()?;
    let reclaimed = on_chain(&env, reclaim.compute_txid())?;
    let spent: Vec<OutPoint> = reclaimed.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(spent, coins, "exactly Alice's deposit inputs");
    let fee = reclaim_fee(coins.len() as u64, rate).ok_or_else(|| anyhow::anyhow!("a fee"))?;
    assert_eq!(reclaimed.output.len(), 1);
    assert_eq!(
        reclaimed.output[0].value,
        value - fee,
        "her coins back, less the fee alone"
    );
    // Bob signs late and publishes: Alice's inputs are gone.
    bob.round4(alice_r3)?;
    let late = bob
        .round5(alice_r4)
        .expect_err("the Deposit Tx spends a reclaimed input");
    assert!(format!("{late:#}").contains("missingorspent"), "{late:#}");
    Ok(())
}

#[test]
fn test_warning() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    // env.start_explorer_in_container()?;

    // create all transaction and Broadcast DepositTx already
    let (alice, _bob) = initial_tx_creation(&mut env)?;
    alice.warning_tx_me.signed_tx()?;
    // alice broadcasts WarningTx
    let txid = alice.warning_tx_me.broadcast(&alice.ctx)?;
    env.mine_block()?;
    // Both payouts into the escrow, less the anchor and the presigned fee.
    let warning = on_chain(&env, txid)?;
    let values: Vec<Amount> = warning.output.iter().map(|o| o.value).collect();
    assert_eq!(values, vec![escrow_amount(), ANCHOR_AMOUNT]);
    assert_eq!(warning.output[0], alice.warning_tx_me.funds_as_output());
    Ok(())
}

#[test]
fn test_penalty() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    let (mut alice, bob) = initial_tx_creation(&mut env)?;
    // Trade is cooperatively closed. Alice learns Bob's key on her payout and uses it to
    // preemptively sign her PenaltyTx.
    alice.penalty_tx.sign(&bob.q_tik)?;
    // Now suppose that Bob broadcasts his WarningTx, hoping to fraudulently claim after some delay.
    bob.warning_tx_me.broadcast(&bob.ctx)?;
    env.mine_block()?;
    // Alice notices and broadcasts her PenaltyTx, sending all funds to her.
    let txid = alice.penalty_tx.broadcast(&alice.ctx)?;
    env.mine_block()?;
    // The whole escrow of Bob's Warning Tx goes to Alice, less the presigned fee.
    let penalty = on_chain(&env, txid)?;
    assert_eq!(penalty.output.len(), 1);
    assert_eq!(
        penalty.output[0].value,
        escrow_amount() - presigned_fee(SIGNED_FORWARDING_TX_WEIGHT)
    );
    assert_eq!(
        penalty.output[0].script_pubkey,
        alice.claim_tx_me.builder.payout_address()?.script_pubkey()
    );
    Ok(())
}

#[test]
fn test_claim() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    // env.start_explorer_in_container()?;

    // create all transaction and Broadcast DepositTx already
    let (alice, _bob) = initial_tx_creation(&mut env)?;
    // alice broadcasts WarningTx
    alice.warning_tx_me.broadcast(&alice.ctx)?;
    env.mine_block()?;
    env.mine_block()?; // we have set time-delay t2 to 2 Blocks
    alice.claim_tx_me.signed_tx()?;

    // according to BIP-68 min time to wait is 512sec
    // let mut remaining_time = 532;
    // while remaining_time > 0 {
    //     println!("Remaining time: {} seconds", remaining_time);
    //     thread::sleep(Duration::from_secs(10));
    //     remaining_time -= 10;
    // }
    // thread::sleep(Duration::from_secs(512)); //otherwise non-BIP68-final error

    let tx = alice.claim_tx_me.broadcast(&alice.ctx)?;

    tracing::info!("http://localhost:5000/tx/{tx}");
    env.mine_block()?;
    // Alice's own escrow back to her, less the presigned fee.
    let claim = on_chain(&env, tx)?;
    assert_eq!(claim.output.len(), 1);
    assert_eq!(
        claim.output[0].value,
        escrow_amount() - presigned_fee(SIGNED_FORWARDING_TX_WEIGHT)
    );
    assert_eq!(
        claim.output[0].script_pubkey,
        alice.claim_tx_me.builder.payout_address()?.script_pubkey()
    );
    Ok(())
}

#[test]
fn test_claim_too_early() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    // env.start_explorer_in_container()?;

    // create all transaction and Broadcast DepositTx already
    let (alice, _bob) = initial_tx_creation(&mut env)?;
    alice.warning_tx_me.broadcast(&alice.ctx)?;
    // env.mine_block()?;
    env.mine_block()?; // we have set time-delay t2 to 2 Blocks

    let rtx = alice.claim_tx_me.broadcast(&alice.ctx);
    match rtx {
        Ok(_) => panic!("ClaimTx should not go through, because it's been broadcast too early.
            HINT: Do not run this test in parallel with other tests, use --test-threads=1"),
        Err(e) => {
            let error_message = format!("{e:?}");
            // println!("{}", error_message);
            assert!(error_message.contains("non-BIP68-final"),
                "Wrong error message: {error_message}");
        }
    }
    env.mine_block()?;
    Ok(())
}

#[test]
fn test_redirect() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    // env.start_explorer_in_container()?;

    // create all transaction and Broadcast DepositTx already
    let (alice, bob) = initial_tx_creation(&mut env)?;
    // alice broadcasts WarningTx
    bob.warning_tx_me.broadcast(&bob.ctx)?;
    // INV-0001-08: the RedirectTx has nSequence 1, so it cannot join its unconfirmed parent.
    let error = alice
        .redirect_tx_me
        .broadcast(&alice.ctx)
        .expect_err("RedirectTx before one confirmation");
    assert!(
        format!("{error:#}").contains("non-BIP68-final"),
        "{error:#}"
    );
    env.mine_block()?;

    let txid = alice.redirect_tx_me.broadcast(&alice.ctx)?;
    env.mine_block()?;
    // Bob's escrow to the receivers and Alice's anchor, at the presigned rate on its weight.
    let redirect = on_chain(&env, txid)?;
    let anchor = alice
        .redirect_tx_me
        .builder
        .anchor_address()?
        .script_pubkey();
    let anchors: Vec<&TxOut> = redirect
        .output
        .iter()
        .filter(|o| o.script_pubkey == anchor)
        .collect();
    assert_eq!(anchors.len(), 1);
    assert_eq!(anchors[0].value, ANCHOR_AMOUNT);
    assert_eq!(redirect.output.len(), 3, "two receivers and the anchor");
    // Each receiver by script and amount, in the order of the list the Redirect Tx was built
    // from, and the two DAO receivers of the test driver split 60 to 40: a swapped, doubled or
    // missing amount fails.
    let receivers = alice.redirect_tx_me.builder.receivers()?;
    assert_eq!(receivers.len(), 2);
    for (output, receiver) in redirect.output.iter().zip(receivers.iter()) {
        assert_eq!(output.script_pubkey, receiver.address.script_pubkey());
        assert_eq!(output.value, receiver.amount);
    }
    let dao = [
        "bcrt1p88h9s6lq8jw3ehdlljp7sa85kwpp9lvyrl077twvjnackk4lxt0sffnlrk",
        "bcrt1phhl8d90r9haqwtvw2cv4ryjl8tlnqrv48nhpy7yyks5du6mr66xq5nlwhz",
    ];
    for (receiver, address) in receivers.iter().zip(dao) {
        assert_eq!(receiver.address.to_string(), address);
    }
    // By hand, at 10 sat/vB (2,500 sat/kwu): the escrow is 160,000,000 sat less the 330 sat
    // anchor less 2,115 sat for the Warning Tx's 846 wu, so 159,997,555 sat. Less the Redirect
    // Tx's own anchor and its base fee (444 wu, 1,110 sat) and each receiver's P2TR output
    // (172 wu, 430 sat), 159,995,255 sat remain, which split 60 to 40 is exactly 95,997,153 and
    // 63,998,102 sat, with nothing left to round.
    assert_eq!(escrow_amount(), Amount::from_sat(159_997_555));
    assert_eq!(redirect.weight(), bitcoin::Weight::from_wu(444 + 2 * 172));
    assert_eq!(receivers[0].amount, Amount::from_sat(95_997_153));
    assert_eq!(receivers[1].amount, Amount::from_sat(63_998_102));
    let paid_out: Amount = redirect.output.iter().map(|o| o.value).sum();
    assert_eq!(
        escrow_amount() - paid_out,
        Amount::from_sat(1_970),
        "2,500 sat/kwu on 788 wu"
    );
    Ok(())
}

#[test]
fn the_redirect_txs_pay_the_receivers_the_caller_supplies() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // The receivers (the DAO's payout addresses) come from the caller, as the daemon takes
    // them from the client; both traders' Redirect Txs pay exactly those, in their shares.
    let mut env = TestEnv::new()?;
    let receivers = vec![(env.new_address()?, 0.75), (env.new_address()?, 0.25)];
    let (alice, bob) = initial_tx_creation_with(&mut env, &receivers)?;
    for redirect in [&alice.redirect_tx_me, &bob.redirect_tx_me] {
        let paid = redirect.builder.receivers()?;
        let amount_of = |address: &Address| {
            paid.iter()
                .find(|r| r.address == *address)
                .map(|r| r.amount)
        };
        assert_eq!(paid.len(), 2, "{paid:?}");
        let [first, second] = [0, 1].map(|i| amount_of(&receivers[i].0));
        let (first, second) = (first.expect("paid"), second.expect("paid"));
        assert!(first > second * 2, "{paid:?}");
    }
    bob.warning_tx_me.broadcast(&bob.ctx)?;
    env.mine_block()?;
    alice.redirect_tx_me.broadcast(&alice.ctx)?;
    env.mine_block()?;
    Ok(())
}

#[test]
fn test_custom_payout() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    let (mut alice, mut bob) = initial_tx_creation(&mut env)?;
    let mut builder = CustomPayoutTxBuilder::default();
    builder
        .set_buyer_input(alice.deposit_tx.builder.buyer_payout()?.clone())
        .set_seller_input(alice.deposit_tx.builder.seller_payout()?.clone())
        .set_buyer_input_descriptor(alice.deposit_tx.p_descriptor.clone().unwrap())
        .set_seller_input_descriptor(alice.deposit_tx.q_descriptor.clone().unwrap())
        .set_buyer_payout_address(bob.claim_tx_me.builder.payout_address()?.clone())
        .set_seller_payout_address(alice.claim_tx_me.builder.payout_address()?.clone())
        .set_seller_payout_amount_excluding_fee(Amount::from_sat(30_000_000))
        .set_fee_rate(FeeRate::from_sat_per_vb_u32(15))
        .compute_unsigned_tx()?
        .sign_partial(&mut *alice.ctx.funds)?
        .sign_partial(&mut *bob.ctx.funds)?;
    let tx = builder.signed_tx()?;

    let txid = alice.ctx.chain.transaction_broadcast(&tx)?;
    env.mine_block()?;
    // Each pays half the fee: Alice her agreed amount, Bob the rest of both payouts.
    let fee = FeeRate::from_sat_per_vb_u32(15)
        .checked_mul_by_weight(SIGNED_CUSTOM_PAYOUT_TX_WEIGHT)
        .ok_or_else(|| anyhow::anyhow!("no overflow"))?;
    let seller = Amount::from_sat(30_000_000) - fee / 2;
    let buyer = BUYER_PAYOUT + SELLER_PAYOUT - seller - fee;
    let payout = on_chain(&env, txid)?;
    assert_eq!(
        payout.output,
        vec![
            TxOut {
                value: buyer,
                script_pubkey: bob.claim_tx_me.builder.payout_address()?.script_pubkey()
            },
            TxOut {
                value: seller,
                script_pubkey: alice.claim_tx_me.builder.payout_address()?.script_pubkey()
            },
        ]
    );
    Ok(())
}

#[test]
fn test_q_tik() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    // env.start_explorer_in_container()?;

    // create all transaction and Broadcast DepositTx already
    let (mut alice, bob) = initial_tx_creation(&mut env)?;

    // message
    let sighash = bob.swap_tx.builder.input_sighash()?;
    let msg = Message::from(sighash);

    // path 1: secp sig  -----------------------------

    // let grab the keys and produce new sig
    let q_tik = &mut alice.q_tik;
    q_tik.set_peers_prv_key(*bob.q_tik.my_key_share()?.prv_key()?)?;
    let agg_sec = *q_tik.aggregate_prv_key_shares()?;
    let secp = Secp256k1::new();
    let keypair = Keypair::from_seckey_slice(&secp, &agg_sec.serialize())?;
    let merkle_root = alice.deposit_tx.merkle_root;
    let tweaked: TweakedKeypair = keypair.tap_tweak(&secp, merkle_root);
    // let sig1 = secp.sign_schnorr(&msg, &keypair); // will end up in Bad Signature
    let sig1 = secp.sign_schnorr(&msg, &tweaked.to_keypair());
    // Update the witness stack.
    let sighash_type = TapSighashType::Default;
    let signature_secp = bitcoin::taproot::Signature { signature: sig1, sighash_type };
    let path1_pub_point = Point::from_slice(&keypair.public_key().serialize())?;

    // KeyAgg with merkle root copied from `alice.deposit_tx` -------
    let d: TweakedPublicKey = q_tik.with_taproot_tweak(merkle_root.as_ref())?.tweaked_public_key();
    // How to do the signature with Point d and secure key?

    // AggKey ----------------------------------------------
    let agg_key = *q_tik.aggregated_key()?.pub_key();
    assert_eq!(
        agg_key, path1_pub_point,
        "the aggregated secret signs for the aggregated key"
    );

    // recalculate ---------------------------
    let ac = [q_tik.my_key_share()?, q_tik.peers_key_share()?].map(|p| *p.pub_key());
    let pks = if ac[0] < ac[1] { [ac[0], ac[1]] } else { [ac[1], ac[0]] };
    let new_ctx = KeyAggContext::new(pks)?;
    let new_agg_key: Point = new_ctx.aggregated_pubkey();
    let new_ctx2 = new_ctx.with_unspendable_taproot_tweak()?;

    assert_eq!(new_agg_key, new_ctx2.aggregated_pubkey_untweaked(), "new_agg_key not equal");

    // verify ------------------------------------------

    assert_eq!(d.serialize(), tweaked.to_keypair().x_only_public_key().0.serialize(), "pubkey not equal");

    // use signature and broadcast ------------------------------------------

    // Get the signed transaction.
    let tx = bob.swap_tx.unsigned_tx()?.clone()
        .with_key_spend_witness(0, &signature_secp);

    alice.ctx.chain.transaction_broadcast(&tx)?;
    env.mine_block()?;
    Ok(())
}

/// Anyone who knows a payout script can pay many coins to it, and the wallet forces imported coins
/// into a half-deposit. It forces at most [`wallet::MAX_FORCED_IMPORTED_INPUTS`] of them, the
/// largest, so a wallet that holds more than the [`protocol::MAX_ALLOWED_HALF_PSBT_INPUT_NUM`]
/// inputs a half may have still builds one.
#[test]
fn a_half_deposit_from_more_imported_coins_than_a_half_may_spend_forces_only_its_bound()
-> anyhow::Result<()> {
    const IMPORTED_COINS: usize = 130;
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    let mut wallet = funded_bmp_wallet(&mut env);
    let secret = Scalar::from_slice(&[0x42; 32])?;
    ProtocolWalletApi::import_private_key(&mut wallet, secret, None)?;
    let imported = wallet.imported_keys()[0].script_pubkey();
    let address = Address::from_script(&imported, Network::Regtest)?;
    let mut last = None;
    for coin in 0..IMPORTED_COINS {
        last = Some(env.fund_address(&address, Amount::from_sat(100_000))?);
        // Within the node's limit on chains of unconfirmed txs.
        if coin % 20 == 19 {
            env.mine_block()?;
        }
    }
    env.mine_block()?;
    env.wait_for_tx(last.context("funded")?)?;
    let chain = env.new_testchain()?;
    Runtime::new()?.block_on(async { wallet.sync_all(&chain).await })?;

    let mut rng = ChaCha20Rng::from_seed([0x67; 32]);
    let mut builder = DepositTxBuilder::default();
    builder
        .set_buyers_security_deposit(Amount::from_btc(1.0)?)
        .set_fee_rate(FeeRate::from_sat_per_vb(2).context("rate")?)
        .init_buyers_half_psbt(&mut wallet, None, &mut rng)?;
    let half = builder.buyers_half_psbt()?;
    let forced = half
        .inputs
        .iter()
        .filter(|input| {
            input
                .witness_utxo
                .as_ref()
                .is_some_and(|o| o.script_pubkey == imported)
        })
        .count();
    assert_eq!(forced, wallet::MAX_FORCED_IMPORTED_INPUTS);
    assert!(
        half.inputs.len() > forced,
        "the wallet's own coin pays the rest"
    );
    assert!(half.inputs.len() <= protocol::MAX_ALLOWED_HALF_PSBT_INPUT_NUM);
    Ok(())
}

/// The bridge the protocol needs at trade closure: import the aggregated payout secret
/// together with `deposit_payout_tap_tree(..)` and the wallet ends up watching/signing exactly
/// the deposit payout output's script pubkey.
#[test]
fn imported_payout_key_matches_deposit_payout_descriptor() {
    let agg_secret = Scalar::from_slice(&[0x42; 32]).unwrap();
    let internal_key: XOnlyPublicKey =
        XOnlyPublicKey::from_slice(&agg_secret.base_point_mul().serialize_xonly()).unwrap();
    let buyer_pub_key = &"0000000000000000000000000000000000000000000000000000000000000002"
        .parse()
        .unwrap();
    let seller_pub_key = &"0000000000000000000000000000000000000000000000000000000000000003"
        .parse()
        .unwrap();

    let dir = std::env::temp_dir().join(format!("bmp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let mut w = BMPWallet::new(dir.as_path().into(), &test_password(), Network::Regtest).unwrap();
    let trade_wallet: &mut dyn ProtocolWalletApi = &mut w;
    trade_wallet
        .import_private_key(
            agg_secret,
            Some(deposit_payout_tap_tree(buyer_pub_key, seller_pub_key).unwrap()),
        )
        .unwrap();

    let desc = deposit_payout_descriptor(&internal_key, buyer_pub_key, seller_pub_key).unwrap();
    assert_eq!(w.imported_keys()[0].script_pubkey(), desc.script_pubkey());
    std::fs::remove_dir_all(&dir).unwrap();
}
