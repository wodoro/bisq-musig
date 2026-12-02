use std::fs;
use std::str::FromStr as _;
use std::time::{Duration, Instant};

use base64::Engine as _;
use bdk_kyoto::bip157::tokio;
use bdk_kyoto::{FeeRate, HashCheckpoint, TrustedPeer};
use bdk_wallet::bitcoin::{Address, Amount, Network, XOnlyPublicKey};
use bdk_wallet::error::CreateTxError::OutputBelowDustLimit;
use bdk_wallet::miniscript::Descriptor;
use bdk_wallet::miniscript::descriptor::TapTree;
use bdk_wallet::psbt::PsbtUtils as _;
use bdk_wallet::{KeychainKind, SignOptions};
use chain::CBFScanner;
use rand::RngCore as _;
use rusqlite::Connection;
use secp::Scalar;
use tempfile::{TempDir, tempdir};
use testenv::{TestEnv, procs};
use wallet::bmp_wallet::*;
use wallet::chain_data_source::{ChainDataSource, FlooredScanner, ScanSource};
use wallet::error::WalletErrorKind;
use wallet::password::Password;
use wallet::persisted::DBStorage;
use wallet::utils::derive_key_from_password;

/// The bound of each test ([`procs::Watchdog::for_test`]).
const TEST_BOUND: Duration = Duration::from_secs(600);

/// A password that follows the wallet's password rules, for tests that need some password.
const TEST_PASSWORD: &str = "Test-Passw0rd";

/// [`TEST_PASSWORD`] as a [`Password`], for creating wallets and setting passwords.
fn test_password() -> Password {
    TEST_PASSWORD
        .parse()
        .expect("TEST_PASSWORD follows the password rules")
}

fn new_private_key() -> Scalar {
    let mut seed: [u8; 32] = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    Scalar::from_slice(&seed).unwrap()
}

#[tokio::test]
async fn init_test() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    let chain = env.new_testchain()?;

    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let receive_amount = Amount::from_sat(100_000);

    let receiving_addr = wallet.next_unused_address(KeychainKind::External);

    env.fund_address(&receiving_addr, receive_amount)?;
    env.mine_block()?;

    wallet.sync_all(&chain).await?;

    assert_eq!(wallet.balance(), receive_amount);
    Ok(())
}

#[tokio::test]
async fn test_sync_with_imported_keys() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    let chain = env.new_testchain()?;

    let prv_key = new_private_key();

    let receive_amount = Amount::from_sat(100_000);

    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    wallet.import_private_key(prv_key, None)?;

    let receiving_addr = wallet.next_unused_address(KeychainKind::External);

    env.fund_address(&receiving_addr, receive_amount)?;
    env.fund_from_prv_key(&prv_key, receive_amount)?;
    env.mine_block()?;

    wallet.sync_all(&chain).await?;
    assert_eq!(wallet.balance(), receive_amount + receive_amount);

    Ok(())
}

#[tokio::test]
async fn test_broadcast_transaction() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // This test broadcast a transaction created from main wallet balance only
    let mut env = TestEnv::new()?;
    let chain = env.new_testchain()?;

    let prv_key = new_private_key();

    // Bind the dir once: `env.get_tmp_path()` allocates a fresh `TempDir` on every call,
    // so calling it twice (here and at `load_wallet` below) would point to two different
    // directories. `.to_path_buf()` ends the `&mut env` borrow immediately so the rest of
    // the test can keep mutating `env`.
    let dir = env.new_temp_path().to_path_buf();
    let dir = dir.as_path();
    let mut wallet = BMPWallet::new(dir.into(), &test_password(), Network::Regtest)?;
    wallet.import_private_key(prv_key, None)?;

    let receive_amount = Amount::from_sat(100_000);
    let to_address =
        Address::from_str("tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz")?;

    let receiving_addr = wallet.next_unused_address(KeychainKind::External);

    env.fund_address(&receiving_addr, receive_amount)?;
    env.mine_block()?;

    wallet.sync_all(&chain).await?;

    let mut tx_builder = wallet.build_tx();
    let send_amount = Amount::from_sat(1_000);
    tx_builder.add_recipient(to_address.assume_checked(), send_amount);

    let mut psbt = tx_builder.finish()?;

    wallet.sign(&mut psbt, SignOptions::default())?;

    let fee = psbt.fee_amount().unwrap();
    // Broadcast the transaction
    env.broadcast(&psbt.extract_tx()?)?;
    env.mine_block()?;

    // Rescan the wallet to apply balance changes
    wallet.sync_all(&chain).await?;

    let new_balance = receive_amount - send_amount - fee;
    assert_eq!(wallet.balance(), new_balance);

    // Reload the wallet to make sure the state changes are persisted
    let enc_wallet = BMPWallet::load_wallet(dir.into(), Network::Regtest, &test_password())?;
    assert_eq!(enc_wallet.balance(), new_balance);

    Ok(())
}

#[tokio::test]
async fn test_broadcast_transaction_two() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // This test broadcast a transaction created from imported wallets only
    let mut env = TestEnv::new()?;
    let chain = env.new_testchain()?;

    let prv_key = new_private_key();

    // See note in `test_broadcast_transaction` re: binding the temp dir once.
    let dir = env.new_temp_path().to_path_buf();
    let dir = dir.as_path();
    let mut wallet = BMPWallet::new(dir.into(), &test_password(), Network::Regtest)?;
    wallet.import_private_key(prv_key, None)?;

    let receive_amount = Amount::from_sat(100_000);
    let to_address =
        Address::from_str("tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz")?;

    env.fund_from_prv_key(&prv_key, receive_amount)?;
    env.mine_block()?;

    wallet.sync_all(&chain).await?;

    let mut tx_builder = wallet.build_tx();
    let send_amount = Amount::from_sat(1_000);
    tx_builder.add_recipient(to_address.assume_checked(), send_amount);

    let mut psbt = tx_builder.finish()?;

    wallet.sign(&mut psbt, SignOptions::default())?;

    let fee = psbt.fee_amount().unwrap();
    // Broadcast the transaction
    env.broadcast(&psbt.extract_tx()?)?;
    env.mine_block()?;

    // Rescan the wallet to apply balance changes
    wallet.sync_all(&chain).await?;

    let new_balance = receive_amount - send_amount - fee;
    assert_eq!(wallet.balance(), new_balance);

    // Reload the wallet to make sure the state changes are persisted
    let enc_wallet = BMPWallet::load_wallet(dir.into(), Network::Regtest, &test_password())?;
    assert_eq!(enc_wallet.balance(), new_balance);

    Ok(())
}

#[tokio::test]
async fn test_broadcast_transaction_three() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // This test will attempt send a transaction created from both main wallet and imported keys
    // balance
    let mut env = TestEnv::new()?;
    let chain = env.new_testchain()?;

    let prv_key = new_private_key();

    // See note in `test_broadcast_transaction` re: binding the temp dir once.
    let dir = env.new_temp_path().to_path_buf();
    let dir = dir.as_path();
    let mut wallet = BMPWallet::new(dir.into(), &test_password(), Network::Regtest)?;
    wallet.import_private_key(prv_key, None)?;

    let main_wallet_addr = wallet.next_unused_address(KeychainKind::External);

    let receive_amount = Amount::from_sat(100_000);
    let to_address =
        Address::from_str("tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz")?;

    env.fund_from_prv_key(&prv_key, receive_amount)?;
    env.fund_address(&main_wallet_addr, receive_amount)?;

    env.mine_block()?;

    wallet.sync_all(&chain).await?;

    let mut tx_builder = wallet.build_tx();
    let send_amount = Amount::from_sat(100_000);
    tx_builder.add_recipient(to_address.assume_checked(), send_amount);

    let mut psbt = tx_builder.finish()?;

    wallet.sign(&mut psbt, SignOptions::default())?;

    let fee = psbt.fee_amount().unwrap();

    // Broadcast the transaction
    env.broadcast(&psbt.extract_tx()?)?;
    env.mine_block()?;

    // Rescan the wallet to apply balance changes
    wallet.sync_all(&chain).await?;

    let new_balance = (receive_amount + receive_amount) - send_amount - fee;
    assert_eq!(wallet.balance(), new_balance);

    // Reload the wallet to make sure the state changes are persisted
    let mut enc_wallet = BMPWallet::load_wallet(dir.into(), Network::Regtest, &test_password())?;

    env.fund_address(&main_wallet_addr, Amount::from_sat(10_000))?;
    env.mine_block()?;
    enc_wallet.sync_all(&chain).await?;
    assert_eq!(enc_wallet.balance(), new_balance + Amount::from_sat(10_000));

    Ok(())
}

#[tokio::test]
async fn test_cbf_main_wallet() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    env.mine_blocks(2)?;
    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let addr = wallet.next_unused_address(KeychainKind::External);
    env.fund_address(&addr, Amount::from_sat(100_000))?;

    assert_eq!(wallet.balance(), Amount::from_sat(0));

    env.mine_blocks(4)?;

    let peers = [TrustedPeer::from_socket_addr(
        env.p2p_socket_addr().unwrap(),
    )];
    wallet.sync_all(&CBFScanner::new(peers.to_vec())).await?;
    assert_eq!(wallet.balance(), Amount::from_sat(100_000));
    Ok(())
}

/// A wallet paid in blocks mined before its first sync finds every payment: its first scan
/// starts at genesis, not at the tip it first sees.
#[tokio::test]
async fn a_wallet_paid_in_blocks_mined_before_its_first_sync_finds_the_funds() -> anyhow::Result<()>
{
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let first = wallet.peek_address(KeychainKind::External, 0).address;
    let second = wallet.peek_address(KeychainKind::External, 1).address;
    env.fund_address(&first, Amount::from_sat(100_000))?;
    env.mine_blocks(10)?;
    env.fund_address(&second, Amount::from_sat(50_000))?;
    env.mine_blocks(1)?;
    assert_eq!(wallet.latest_checkpoint().height(), 0, "never synced");

    wallet.sync_all(&cbf(&env)).await?;

    assert_eq!(wallet.balance(), Amount::from_sat(150_000));
    assert!(at_node_tip(&wallet, &env)?);
    Ok(())
}

/// A wallet restored from its seed words finds the funds of the original over compact block
/// filters: on addresses past the normal lookahead, and on one past the restore lookahead, which
/// the repeated scan reaches because a used address sits near the edge of the first one.
#[tokio::test]
async fn restored_wallet_sees_the_funds_of_the_original() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    restore_and_find_the_funds_of_the_original(false).await
}

/// The same when the restored wallet is reopened before its first sync, as after a restart
/// during a long scan: the restore lookahead is not persisted, but still applies.
#[tokio::test]
async fn restored_wallet_reopened_before_its_first_sync_still_finds_all_funds() -> anyhow::Result<()>
{
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    restore_and_find_the_funds_of_the_original(true).await
}

async fn restore_and_find_the_funds_of_the_original(reopen: bool) -> anyhow::Result<()> {
    let mut env = TestEnv::new()?;
    env.mine_blocks(2)?;
    let original = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let words = original.get_seed_phrase(&test_password())?;

    let used = [3, 75, RESTORE_LOOKAHEAD - 10, RESTORE_LOOKAHEAD + 30];
    let amount = Amount::from_sat(100_000);
    for index in used {
        let address = original.peek_address(KeychainKind::External, index).address;
        env.fund_address(&address, amount)?;
    }
    env.mine_blocks(2)?;
    drop(original);

    let path = env.new_temp_path();
    let mut restored = BMPWallet::restore(path.into(), &words, &test_password(), Network::Regtest)?;
    assert_eq!(restored.balance(), Amount::ZERO);
    if reopen {
        drop(restored);
        restored = BMPWallet::load_wallet(path.into(), Network::Regtest, &test_password())?;
    }
    let peers = vec![TrustedPeer::from_socket_addr(
        env.p2p_socket_addr().unwrap(),
    )];
    restored.sync_all(&CBFScanner::new(peers)).await?;

    assert_eq!(restored.balance(), amount * 4);
    assert_eq!(
        restored.derivation_index(KeychainKind::External),
        Some(RESTORE_LOOKAHEAD + 30),
        "the restored wallet must reveal up to its highest used address"
    );
    Ok(())
}

/// A node with mature coins to pay from, so that no funding mines blocks, and a scan floor at its
/// tip: the scans of wallets at genesis start with the next block, as on mainnet they
/// start after `taproot_floor`.
fn node_with_a_floor_at_its_tip() -> anyhow::Result<(TestEnv, HashCheckpoint)> {
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let floor = floor_at_tip(&env)?;
    Ok((env, floor))
}

fn floor_at_tip(env: &TestEnv) -> anyhow::Result<HashCheckpoint> {
    Ok(HashCheckpoint::new(
        u32::try_from(env.block_count()?)?,
        env.best_block_hash()?,
    ))
}

fn floored(env: &TestEnv, floor: HashCheckpoint) -> FlooredScanner {
    let peer = TrustedPeer::from_socket_addr(env.p2p_socket_addr().unwrap());
    FlooredScanner::new(CBFScanner::new(vec![peer]), floor)
}

/// Whether the wallet's chain reached the node's tip, which it does only if the update, whose
/// headers start above the floor, connected to the wallet's genesis checkpoint.
fn at_node_tip(wallet: &BMPWallet, env: &TestEnv) -> anyhow::Result<bool> {
    let tip = wallet.latest_checkpoint();
    Ok(u64::from(tip.height()) == env.block_count()? && tip.hash() == env.best_block_hash()?)
}

/// A restore that scans from a floor finds the funds of the original mined after it, also
/// past both lookaheads (the repeated pass starts at the floor too), and its chain connects.
#[tokio::test]
async fn a_restore_from_a_scan_floor_finds_the_funds_mined_after_it() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let (mut env, floor) = node_with_a_floor_at_its_tip()?;
    let original = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let words = original.get_seed_phrase(&test_password())?;
    let used = [3, 75, RESTORE_LOOKAHEAD - 10, RESTORE_LOOKAHEAD + 30];
    let amount = Amount::from_sat(100_000);
    for index in used {
        let address = original.peek_address(KeychainKind::External, index).address;
        env.fund_address(&address, amount)?;
    }
    env.mine_blocks(2)?;
    drop(original);

    let path = env.new_temp_path();
    let mut restored = BMPWallet::restore(path.into(), &words, &test_password(), Network::Regtest)?;
    restored.sync_all(&floored(&env, floor)).await?;

    assert_eq!(restored.balance(), amount * 4);
    assert_eq!(
        restored.derivation_index(KeychainKind::External),
        Some(RESTORE_LOOKAHEAD + 30)
    );
    assert!(at_node_tip(&restored, &env)?, "the update connected");
    Ok(())
}

/// A new wallet's first sync from a floor finds its funds and connects. Reopened, it
/// syncs from its own checkpoint and not from a floor: given a floor at the block of the next
/// payment, it still finds that payment, which a scan from the floor would skip.
#[tokio::test]
async fn a_new_wallet_syncs_from_a_scan_floor_and_then_from_its_checkpoint() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let (mut env, floor) = node_with_a_floor_at_its_tip()?;
    let dir = env.new_temp_path().to_path_buf();
    let dir = dir.as_path();
    let mut wallet = BMPWallet::new(dir.into(), &test_password(), Network::Regtest)?;
    let address = wallet.next_unused_address(KeychainKind::External);
    env.fund_address(&address, Amount::from_sat(100_000))?;
    env.mine_block()?;
    let source = floored(&env, floor);
    wallet.sync_all(&source).await?;
    assert_eq!(wallet.balance(), Amount::from_sat(100_000));
    assert!(at_node_tip(&wallet, &env)?, "the update connected");
    drop(wallet);

    let mut reopened = BMPWallet::load_wallet(dir.into(), Network::Regtest, &test_password())?;
    env.fund_address(&address, Amount::from_sat(50_000))?;
    env.mine_block()?;
    reopened
        .sync_all(&floored(&env, floor_at_tip(&env)?))
        .await?;
    assert_eq!(reopened.balance(), Amount::from_sat(150_000));
    assert!(at_node_tip(&reopened, &env)?);
    Ok(())
}

/// A new wallet whose revealed addresses run past the gap is scanned from the floor with
/// its revealed scripts plus the lookahead, as a sync from genesis would be, so it finds funds on
/// the last revealed address and on one in the lookahead past it.
#[tokio::test]
async fn a_new_wallet_finds_funds_beyond_the_gap_through_the_scan_floor() -> anyhow::Result<()> {
    const REVEALED: u32 = 120;
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let (mut env, floor) = node_with_a_floor_at_its_tip()?;
    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let revealed = wallet
        .reveal_addresses_to(KeychainKind::External, REVEALED)
        .count();
    assert_eq!(revealed, usize::try_from(REVEALED)? + 1);
    let amount = Amount::from_sat(100_000);
    for index in [REVEALED, REVEALED + 40] {
        let address = wallet.peek_address(KeychainKind::External, index).address;
        env.fund_address(&address, amount)?;
    }
    env.mine_block()?;
    wallet.sync_all(&floored(&env, floor)).await?;
    assert_eq!(wallet.balance(), amount * 2);
    Ok(())
}

/// Funds mined at or below the floor are not found, by a restore or a new wallet: the scan
/// starts with the block after it. On mainnet that block is the first with Taproot active.
#[tokio::test]
async fn funds_at_or_below_the_scan_floor_are_not_found() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let original = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let words = original.get_seed_phrase(&test_password())?;
    let below = original.peek_address(KeychainKind::External, 0).address;
    let after = original.peek_address(KeychainKind::External, 1).address;
    env.fund_address(&below, Amount::from_sat(100_000))?;
    env.mine_block()?;
    let floor = floor_at_tip(&env)?;
    env.fund_address(&after, Amount::from_sat(50_000))?;
    env.mine_block()?;

    let mut restored = BMPWallet::restore(
        env.new_temp_path().into(),
        &words,
        &test_password(),
        Network::Regtest,
    )?;
    restored.sync_all(&floored(&env, floor)).await?;
    assert_eq!(restored.balance(), Amount::from_sat(50_000), "restore");

    let mut same_keys = original;
    same_keys.sync_all(&floored(&env, floor)).await?;
    assert_eq!(same_keys.balance(), Amount::from_sat(50_000), "new wallet");
    Ok(())
}

#[tokio::test]
async fn test_cbf_imported() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    env.mine_block()?;

    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;

    let prv_keys = [new_private_key(), new_private_key(), new_private_key()];
    for e in &prv_keys {
        wallet.import_private_key(*e, None)?;
    }
    for e in &prv_keys {
        env.fund_from_prv_key(e, Amount::from_sat(10_000)).unwrap();
    }

    assert_eq!(wallet.balance(), Amount::from_sat(0));

    env.mine_blocks(4)?;
    let peers = vec![TrustedPeer::from_socket_addr(
        env.p2p_socket_addr().unwrap(),
    )];

    wallet.sync_all(&CBFScanner::new(peers)).await?;
    assert_eq!(wallet.balance(), Amount::from_sat(30_000));
    Ok(())
}

#[tokio::test]
async fn test_cbf_imported_and_main() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;

    env.mine_block()?;

    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let addr = wallet.next_unused_address(KeychainKind::External);
    env.fund_address(&addr, Amount::from_sat(100_000))?;

    let prv_keys = [new_private_key(), new_private_key(), new_private_key()];
    for e in &prv_keys {
        wallet.import_private_key(*e, None)?;
    }
    for e in &prv_keys {
        env.fund_from_prv_key(e, Amount::from_sat(10_000)).unwrap();
    }

    assert_eq!(wallet.balance(), Amount::from_sat(0));

    env.mine_blocks(4)?;
    let peers = vec![TrustedPeer::from_socket_addr(
        env.p2p_socket_addr().unwrap(),
    )];

    wallet.sync_all(&CBFScanner::new(peers)).await?;

    assert_eq!(wallet.balance(), Amount::from_sat(130_000));

    Ok(())
}

#[tokio::test]
async fn test_cbf_persistence() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;

    env.mine_block()?;

    // See note in `test_broadcast_transaction` re: binding the temp dir once.
    let dir = env.new_temp_path().to_path_buf();
    let dir = dir.as_path();
    let mut wallet = BMPWallet::new(dir.into(), &test_password(), Network::Regtest)?;
    let addr = wallet.next_unused_address(KeychainKind::External);
    env.fund_address(&addr, Amount::from_sat(230_000))?;

    let peers = [TrustedPeer::from_socket_addr(
        env.p2p_socket_addr().unwrap(),
    )];
    env.mine_block()?;

    let cbf = CBFScanner::new(peers.to_vec());
    wallet.sync_all(&cbf).await?;
    assert_eq!(wallet.balance(), Amount::from_sat(230_000));

    // Reload the wallet from persisted state
    let mut loaded_wallet = BMPWallet::load_wallet(dir.into(), Network::Regtest, &test_password())?;
    assert_eq!(loaded_wallet.balance(), Amount::from_sat(230_000));

    env.fund_address(&addr, Amount::from_sat(70_000))?;
    env.mine_block()?;
    loaded_wallet.sync_all(&cbf).await?;
    assert_eq!(loaded_wallet.balance(), Amount::from_sat(300_000));

    // Create a transaction and broadcast it to the connected peer
    let receiving_addr =
        Address::from_str("tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz")?;
    let mut tx_builder = loaded_wallet.build_tx();
    tx_builder.add_recipient(receiving_addr.assume_checked(), Amount::from_sat(70_000));

    let mut psbt = tx_builder.finish()?;

    loaded_wallet.sign(&mut psbt, SignOptions::default())?;

    let fee = psbt.fee_amount().unwrap();

    env.broadcast(&psbt.extract_tx()?)?;
    env.mine_block()?;

    loaded_wallet.sync_all(&cbf).await?;
    assert_eq!(loaded_wallet.balance(), Amount::from_sat(230_000) - fee);

    Ok(())
}

#[tokio::test]
async fn test_drain_wallet_with_main_balance() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // This test will attempt to drain the imported wallets UTXOs
    // With the main wallet having some balance it won't be touched.
    let mut env = TestEnv::new()?;
    let chain = env.new_testchain()?;

    env.mine_block()?;

    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let addr = wallet.next_unused_address(KeychainKind::External);

    let amount_to_send_main_wallet = Amount::from_sat(100_000);
    let amount_to_send_imported = Amount::from_sat(10_000);
    env.fund_address(&addr, amount_to_send_main_wallet)?;

    let prv_keys = [new_private_key(), new_private_key()];
    for e in &prv_keys {
        wallet.import_private_key(*e, None)?;
    }
    for e in &prv_keys {
        env.fund_from_prv_key(e, amount_to_send_imported).unwrap();
    }

    env.mine_block()?;
    wallet.sync_all(&chain).await?;

    // Doing *2 because we have two imported keys with the same amount received 10_000
    let current_balance = amount_to_send_main_wallet + amount_to_send_imported * 2;
    assert_eq!(wallet.balance(), current_balance);

    let mut psbt = wallet.drain_imported_balance(FeeRate::from_sat_per_vb(10).unwrap())?;

    wallet.sign(&mut psbt, SignOptions::default())?;

    let drained_amount = amount_to_send_imported * 2 - psbt.fee()?;

    let tx = psbt.extract_tx()?;

    env.broadcast(&tx)?;
    env.mine_block()?;

    wallet.sync_all(&chain).await?;

    let main_wallet_balance = drained_amount + amount_to_send_main_wallet;

    assert_eq!(wallet.balance(), main_wallet_balance);

    Ok(())
}

#[tokio::test]
async fn test_drain_wallet_no_balance() {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    // In this test drain is called but the wallet doesn't have any imported key
    // insuffucient balance should be thrown
    let mut env = TestEnv::new().unwrap();

    env.mine_block().unwrap();

    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )
    .unwrap();
    let addr = wallet.next_unused_address(KeychainKind::External);

    let amount_to_send_main_wallet = Amount::from_sat(100_000);

    env.fund_address(&addr, amount_to_send_main_wallet).unwrap();
    env.mine_block().unwrap();

    let res = wallet.drain_imported_balance(FeeRate::from_sat_per_vb(10).unwrap());

    assert!(
        matches!(res, Err(WalletErrorKind::CreateTx(OutputBelowDustLimit(_)))),
        "unexpected error: {res:?}"
    );
}

fn get_dir() -> TempDir {
    tempdir().unwrap()
}

/// Simulates a crash *between* the `SQLCipher` re-key and the rename that commits the rotated
/// salt (see `BMPWallet::rekey`): the primary salt no longer matches the database key, only
/// the staged one does. `load_wallet` must complete the interrupted rotation.
#[test]
fn load_recovers_an_interrupted_salt_rotation() -> anyhow::Result<()> {
    let dir = get_dir();
    let db_name = BMPWallet::DB_NAME;
    let storage: DBStorage = dir.path().into();
    let seed = {
        let wallet = BMPWallet::new(storage.clone(), &test_password(), Network::Regtest)?;
        wallet.get_seed_phrase(&test_password())?
    };

    let db_path = dir.path().join(db_name);
    let staged_salt_path = storage.staged_salt_path(db_name).unwrap();

    // Re-key the database to a fresh salt that is staged but not yet committed — exactly
    // the state a crash at rekey's commit point leaves behind.
    let old_salt = storage.load_salt(db_name)?;
    let mut new_salt = [0u8; 16];
    rand::rng().fill_bytes(&mut new_salt);
    fs::write(
        &staged_salt_path,
        base64::engine::general_purpose::STANDARD.encode(new_salt),
    )?;
    {
        let db = Connection::open(&db_path)?;
        let old_key = derive_key_from_password(&test_password(), &old_salt)?;
        db.pragma_update(None, "key", old_key.as_str())?;
        let new_key = derive_key_from_password(&test_password(), &new_salt)?;
        db.pragma_update(None, "rekey", new_key.as_str())?;
    }

    let wallet = BMPWallet::load_wallet(dir.path().into(), Network::Regtest, &test_password())?;
    assert_eq!(
        wallet.get_seed_phrase(&test_password())?,
        seed,
        "recovery must yield the same wallet"
    );
    assert!(
        !std::path::Path::new(&staged_salt_path).exists(),
        "the staged salt must have been committed"
    );

    let salt = storage.load_salt(db_name)?;
    assert_eq!(
        salt,
        new_salt.to_vec(),
        "the committed salt must be the rotated one"
    );
    assert!(
        wallet.check_password(&test_password())?,
        "password still verifies"
    );
    drop(wallet);

    // And a subsequent plain load works off the committed salt.
    let reloaded = BMPWallet::load_wallet(dir.path().into(), Network::Regtest, &test_password())?;
    assert_eq!(reloaded.get_seed_phrase(&test_password())?, seed);

    Ok(())
}

/// A leftover staged salt — from a password change that failed before the re-key — must
/// neither stop nor confuse a normal load, and must be cleaned up.
#[test]
fn load_ignores_and_cleans_a_stale_staged_salt() -> anyhow::Result<()> {
    let dir = get_dir();
    let seed = {
        let wallet = BMPWallet::new(dir.path().into(), &test_password(), Network::Regtest)?;
        wallet.get_seed_phrase(&test_password())?
    };

    let staged_salt_path = dir.path().join(format!("{}.salt.new", BMPWallet::DB_NAME));
    fs::write(&staged_salt_path, "bm90LXRoZS1yZWFsLXNhbHQ=")?; // valid base64, wrong salt

    let wallet = BMPWallet::load_wallet(dir.path().into(), Network::Regtest, &test_password())?;
    assert_eq!(wallet.get_seed_phrase(&test_password())?, seed);
    assert!(
        !staged_salt_path.exists(),
        "the stale staged salt must be cleaned up"
    );

    Ok(())
}

#[test]
fn change_password_rotates_the_key_and_survives_a_reload() -> anyhow::Result<()> {
    let dir = get_dir();
    let new_password: Password = "S3cret!!".parse()?;
    let seed = {
        let mut wallet = BMPWallet::new(dir.path().into(), &test_password(), Network::Regtest)?;
        assert!(
            wallet.check_password(&test_password())?,
            "the password the wallet was created with is the current one"
        );

        let seed = wallet.get_seed_phrase(&test_password())?;
        wallet.change_password(&test_password(), &new_password)?;

        assert!(
            wallet.check_password(&new_password)?,
            "new password must verify"
        );
        assert!(
            !wallet.check_password(&test_password())?,
            "old password must stop verifying"
        );
        assert_eq!(
            wallet.get_seed_phrase(&new_password)?,
            seed,
            "seed must survive the re-key"
        );
        seed
    };

    // The rotated salt and key must both have reached disk.
    {
        let reloaded = BMPWallet::load_wallet(dir.path().into(), Network::Regtest, &new_password)?;
        assert_eq!(reloaded.get_seed_phrase(&new_password)?, seed);
    }

    let stale = BMPWallet::load_wallet(dir.path().into(), Network::Regtest, &test_password());
    assert!(
        stale.is_err() || stale.unwrap().get_seed_phrase(&test_password()).is_err(),
        "the replaced password must no longer open the wallet"
    );

    Ok(())
}

/// Creating over an existing wallet must fail *before* the salt is touched. A caller that
/// treats a failed `load_wallet` (e.g. a wrong password) as "no wallet here" would otherwise
/// rewrite the salt and leave the existing database impossible to decrypt.
#[test]
fn new_refuses_to_overwrite_an_existing_wallet() -> anyhow::Result<()> {
    let dir = get_dir();
    let salt_path = dir.path().join(format!("{}.salt", BMPWallet::DB_NAME));

    let seed = {
        let wallet = BMPWallet::new(dir.path().into(), &test_password(), Network::Regtest)?;
        wallet.get_seed_phrase(&test_password())?
    };
    let salt_before = fs::read(&salt_path)?;

    let Err(err) = BMPWallet::new(
        dir.path().into(),
        &"Different#Pw1".parse()?,
        Network::Regtest,
    ) else {
        panic!("creating over an existing wallet must fail");
    };
    assert!(
        err.to_string().contains("refusing to overwrite"),
        "unexpected error: {err}"
    );

    assert_eq!(
        fs::read(&salt_path)?,
        salt_before,
        "the salt must survive a refused creation, or the wallet becomes unopenable"
    );

    // The original password still opens the original wallet.
    let reloaded = BMPWallet::load_wallet(dir.path().into(), Network::Regtest, &test_password())?;
    assert_eq!(reloaded.get_seed_phrase(&test_password())?, seed);

    Ok(())
}

#[test]
fn load_wallet_rejects_a_wrong_password() {
    let dir = get_dir();
    let dir = dir.path();

    let bmp_wallet = BMPWallet::new(dir.into(), &test_password(), Network::Regtest).unwrap();
    let seed = bmp_wallet.get_seed_phrase(&test_password()).unwrap();

    assert_eq!(seed.word_count(), 24);

    // Try loading the wallet with wrong decryption key should panic
    let wrong: Password = "Wrong#Pw123".parse().unwrap();
    let lw = BMPWallet::load_wallet(dir.into(), Network::Regtest, &wrong);
    let Err(err) = lw else {
        panic!("opening with a wrong password must fail");
    };
    assert!(
        matches!(err, WalletErrorKind::InvalidPassword),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn a_reclaim_spends_locked_hd_and_imported_coins_back_to_the_wallet() -> anyhow::Result<()> {
    // ADR-0005 D7: the reclaim of a deposit's inputs, which stay locked, signs a coin of the HD
    // keychains and one of an imported payout key, and returns both less exactly its fee.
    use bdk_wallet::bitcoin::OutPoint;
    use wallet::protocol_wallet_api::ProtocolWalletApi as _;
    use wallet::reclaim::reclaim_fee;
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);

    let mut env = TestEnv::new()?;
    let chain = env.new_testchain()?;
    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let prv_key = new_private_key();
    wallet.import_private_key(prv_key, None)?;
    let receiving_addr = wallet.next_unused_address(KeychainKind::External);
    let (hd_amount, imported_amount) = (Amount::from_sat(100_000), Amount::from_sat(40_000));
    env.fund_address(&receiving_addr, hd_amount)?;
    env.fund_from_prv_key(&prv_key, imported_amount)?;
    env.mine_block()?;
    wallet.sync_all(&chain).await?;
    let coins: Vec<OutPoint> = wallet
        .list_utxos()
        .iter()
        .map(|utxo| OutPoint::new(utxo.tx_id, utxo.vout))
        .collect();
    assert_eq!(coins.len(), 2, "one HD and one imported coin");
    for coin in &coins {
        wallet.lock_utxo(*coin)?;
    }

    let rate = FeeRate::from_sat_per_vb_u32(5);
    let tx = wallet.build_reclaim_tx(&coins, rate)?;
    let spent: Vec<OutPoint> = tx.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(spent, coins, "exactly the locked coins");
    let fee = reclaim_fee(2, rate).expect("a fee");
    assert_eq!(tx.output.len(), 1);
    assert_eq!(tx.output[0].value, hd_amount + imported_amount - fee);
    env.broadcast(&tx)?;
    env.mine_block()?;
    wallet.sync_all(&chain).await?;
    assert_eq!(wallet.balance(), hd_amount + imported_amount - fee);
    let left = wallet.list_utxos();
    assert_eq!(left.len(), 1);
    assert_eq!(
        left[0].tx_id,
        tx.compute_txid(),
        "the reclaim's change is the wallet's"
    );
    Ok(())
}

/// Syncs `wallet` in three steps, as a caller that holds the wallet only to prepare the scan and
/// to apply it would, and prints how long each step took: the wallet is needed for the first and
/// the last only.
async fn split_sync(
    wallet: &mut BMPWallet,
    source: &(impl ScanSource + Sync),
    label: &str,
) -> anyhow::Result<()> {
    let start = Instant::now();
    let scan = wallet.prepare_sync()?;
    let prepare = start.elapsed();
    let start = Instant::now();
    let scanned = scan.scan(source).await;
    let scan = start.elapsed();
    let start = Instant::now();
    let applied = wallet.apply_sync(scanned)?;
    let apply = start.elapsed();
    eprintln!(
        "split sync {label}: prepare_ms={} scan_ms={} apply_ms={} held_ms={}",
        prepare.as_millis(),
        scan.as_millis(),
        apply.as_millis(),
        (prepare + apply).as_millis()
    );
    anyhow::ensure!(applied == SyncApplied::Applied, "{applied:?}");
    Ok(())
}

/// [`WalletApi::sync_all`], which holds the wallet throughout, timed like [`split_sync`].
async fn timed_sync_all(
    wallet: &mut BMPWallet,
    source: &(impl ChainDataSource + Sync),
    label: &str,
) -> anyhow::Result<()> {
    let start = Instant::now();
    wallet.sync_all(source).await?;
    eprintln!("sync_all {label}: held_ms={}", start.elapsed().as_millis());
    Ok(())
}

fn cbf(env: &TestEnv) -> CBFScanner {
    CBFScanner::new(vec![TrustedPeer::from_socket_addr(
        env.p2p_socket_addr().unwrap(),
    )])
}

/// Over compact block filters, a sync in three steps finds what a sync in one finds: a wallet
/// of each, paid the same in the same blocks, ends with the same balance, tip and revealed
/// index, after a first sync from genesis and after a second one with news.
#[tokio::test]
async fn a_split_sync_finds_what_a_sync_finds() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    env.mine_blocks(2)?;
    let mut whole = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let mut split = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let amount = Amount::from_sat(100_000);
    for round in 0..2_u32 {
        for index in 0..3 {
            for wallet in [&whole, &split] {
                let address = wallet
                    .peek_address(KeychainKind::External, index + 3 * round)
                    .address;
                env.fund_address(&address, amount)?;
            }
            env.mine_blocks(1)?;
        }
        let source = cbf(&env);
        timed_sync_all(&mut whole, &source, &format!("round {round}")).await?;
        split_sync(&mut split, &source, &format!("round {round}")).await?;
        assert_eq!(split.balance(), whole.balance(), "round {round}");
        assert_eq!(split.balance(), amount * u64::from(3 * (round + 1)));
        assert_eq!(
            split.latest_checkpoint().block_id(),
            whole.latest_checkpoint().block_id()
        );
        assert_eq!(
            split.derivation_index(KeychainKind::External),
            whole.derivation_index(KeychainKind::External)
        );
    }
    Ok(())
}

/// A restore synced in three steps finds the funds of the original as a restore synced in one
/// does, through the repeated recovery pass, and is recovering until the scan is applied.
#[tokio::test]
async fn a_split_restore_finds_the_funds_of_the_original() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    env.mine_blocks(2)?;
    let original = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let words = original.get_seed_phrase(&test_password())?;
    let used = [3, 75, RESTORE_LOOKAHEAD - 10, RESTORE_LOOKAHEAD + 30];
    let amount = Amount::from_sat(100_000);
    for index in used {
        let address = original.peek_address(KeychainKind::External, index).address;
        env.fund_address(&address, amount)?;
    }
    env.mine_blocks(2)?;
    drop(original);

    let restore = |env: &mut TestEnv| {
        BMPWallet::restore(
            env.new_temp_path().into(),
            &words,
            &test_password(),
            Network::Regtest,
        )
    };
    let mut whole = restore(&mut env)?;
    let mut split = restore(&mut env)?;
    let source = cbf(&env);
    timed_sync_all(&mut whole, &source, "restore").await?;
    assert!(split.is_recovering());
    split_sync(&mut split, &source, "restore").await?;
    assert!(!split.is_recovering());

    assert_eq!(split.balance(), amount * 4);
    assert_eq!(split.balance(), whole.balance());
    assert_eq!(
        split.derivation_index(KeychainKind::External),
        Some(RESTORE_LOOKAHEAD + 30)
    );
    Ok(())
}

/// A spend that pays nothing back to the wallet is found by a scan of the watch-only copy,
/// which knows the wallet's coins. The coin is funded more blocks before the copy's tip than a
/// sync walks back for a reorg, so the scan does not see the funding again.
#[tokio::test]
async fn a_split_sync_finds_a_spend_with_no_change() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    env.mine_blocks(2)?;
    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let address = wallet.next_unused_address(KeychainKind::External);
    env.fund_address(&address, Amount::from_sat(100_000))?;
    env.mine_blocks(20)?;
    split_sync(&mut wallet, &cbf(&env), "funded").await?;
    assert_eq!(wallet.balance(), Amount::from_sat(100_000));

    let other = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let foreign = other.peek_address(KeychainKind::External, 0).address;
    let mut builder = wallet.build_tx();
    builder
        .drain_wallet()
        .drain_to(foreign.script_pubkey())
        .fee_rate(FeeRate::from_sat_per_vb_u32(2));
    let mut psbt = builder.finish()?;
    wallet.sign(&mut psbt, SignOptions::default())?;
    env.broadcast(&psbt.extract_tx()?)?;
    env.mine_blocks(1)?;

    split_sync(&mut wallet, &cbf(&env), "spent").await?;
    assert_eq!(wallet.balance(), Amount::ZERO);
    assert_eq!(wallet.list_unspent().count(), 0);
    Ok(())
}

/// A sync scan of a wallet at genesis watches the revealed scripts plus the wallet's lookahead,
/// and reaches further only with the blocks it applies: of two payments, to the index just past its
/// reach in one block and to the last index it watches in the next block, it finds the second only,
/// as the block that brings the first index into reach comes after the block that paid it.
#[tokio::test]
async fn a_split_sync_watches_the_lookahead_past_the_revealed_index() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    env.mine_blocks(2)?;
    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let revealed = 5;
    let _ = wallet
        .reveal_addresses_to(KeychainKind::External, revealed)
        .count();
    let last_watched = revealed + wallet.spk_index().lookahead();
    let amount = Amount::from_sat(100_000);
    for index in [last_watched + 1, last_watched] {
        let address = wallet.peek_address(KeychainKind::External, index).address;
        env.fund_address(&address, amount)?;
        env.mine_blocks(1)?;
    }

    split_sync(&mut wallet, &cbf(&env), "edge").await?;
    assert_eq!(wallet.balance(), amount);
    assert_eq!(
        wallet.derivation_index(KeychainKind::External),
        Some(last_watched)
    );
    Ok(())
}

/// Above genesis a sync scan watches more than the wallet's own lookahead past the revealed
/// index, so that addresses revealed during a long scan rarely make it stale: a payment just past
/// what a held sync watches is found by the split sync, and reveals its index.
#[tokio::test]
async fn a_split_sync_above_genesis_finds_a_payment_past_the_wallets_lookahead()
-> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    env.mine_blocks(2)?;
    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    split_sync(&mut wallet, &cbf(&env), "to the tip").await?;
    anyhow::ensure!(wallet.latest_checkpoint().height() > 0, "above genesis");
    let revealed = 5;
    let _ = wallet
        .reveal_addresses_to(KeychainKind::External, revealed)
        .count();
    let past_own = revealed + wallet.spk_index().lookahead() + 10;
    let amount = Amount::from_sat(100_000);
    let address = wallet
        .peek_address(KeychainKind::External, past_own)
        .address;
    env.fund_address(&address, amount)?;
    env.mine_blocks(1)?;

    split_sync(&mut wallet, &cbf(&env), "past the lookahead").await?;
    assert_eq!(wallet.balance(), amount);
    assert_eq!(
        wallet.derivation_index(KeychainKind::External),
        Some(past_own)
    );
    Ok(())
}

/// The same payments in the other order: the block paying the last watched index comes first,
/// and applying it brings the next index into reach before the block that pays that index, so
/// the scan finds both.
#[tokio::test]
async fn a_split_sync_reaches_further_with_each_block_it_applies() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    env.mine_blocks(2)?;
    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let revealed = 5;
    let _ = wallet
        .reveal_addresses_to(KeychainKind::External, revealed)
        .count();
    let last_watched = revealed + wallet.spk_index().lookahead();
    let amount = Amount::from_sat(100_000);
    for index in [last_watched, last_watched + 1] {
        let address = wallet.peek_address(KeychainKind::External, index).address;
        env.fund_address(&address, amount)?;
        env.mine_blocks(1)?;
    }

    split_sync(&mut wallet, &cbf(&env), "edge").await?;
    assert_eq!(wallet.balance(), amount * 2);
    assert_eq!(
        wallet.derivation_index(KeychainKind::External),
        Some(last_watched + 1)
    );
    Ok(())
}

/// The single-leaf tap tree of a trade payout, `and_v(v:pk(a),pk(b))`.
fn payout_tap_tree() -> TapTree<XOnlyPublicKey> {
    let xonly = |secret: Scalar| {
        XOnlyPublicKey::from_slice(&secret.base_point_mul().serialize_xonly()).unwrap()
    };
    let (a, b) = (xonly(new_private_key()), xonly(new_private_key()));
    let Descriptor::Tr(tr) = format!("tr({a},and_v(v:pk({a}),pk({b})))")
        .parse::<Descriptor<XOnlyPublicKey>>()
        .unwrap()
    else {
        unreachable!("a tr descriptor")
    };
    tr.tap_tree().clone().unwrap()
}

/// Trade payouts land on imported keys, with and without a tap tree, which a scan reads from
/// copies built apart from the wallet's. A sync in three steps finds their payments as a sync
/// in one does.
#[tokio::test]
async fn a_split_sync_finds_payments_to_imported_keys() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    env.mine_blocks(2)?;
    let keys = [
        ImportedKey::new(new_private_key(), None)?,
        ImportedKey::new(new_private_key(), Some(payout_tap_tree()))?,
    ];
    let mut whole = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let mut split = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    for wallet in [&mut whole, &mut split] {
        for key in &keys {
            wallet.import_private_key(key.secret(), key.tap_tree().cloned())?;
        }
    }
    let amounts = [Amount::from_sat(40_000), Amount::from_sat(70_000)];
    for (key, amount) in keys.iter().zip(amounts) {
        let address = Address::from_script(&key.script_pubkey(), Network::Regtest)?;
        env.fund_address(&address, amount)?;
    }
    env.mine_blocks(1)?;

    let source = cbf(&env);
    timed_sync_all(&mut whole, &source, "imported").await?;
    split_sync(&mut split, &source, "imported").await?;
    assert_eq!(split.imported_balance().total(), amounts[0] + amounts[1]);
    assert_eq!(split.imported_balance(), whole.imported_balance());
    assert_eq!(
        split.latest_checkpoint().block_id(),
        whole.latest_checkpoint().block_id()
    );
    Ok(())
}

/// A spend of an imported key's coin that pays nothing back to the wallet (another wallet that
/// holds the key sweeps it) is found by a scan of the key's copy, which knows the coin. The
/// coin is funded more blocks before the copy's tip than a sync walks back for a reorg, so the
/// scan does not see the funding again.
#[tokio::test]
async fn a_split_sync_finds_a_spend_of_an_imported_coin_with_no_change() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    env.mine_blocks(2)?;
    let secret = new_private_key();
    let mut wallet = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let mut other = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    for holder in [&mut wallet, &mut other] {
        holder.import_private_key(secret, None)?;
    }
    let amount = Amount::from_sat(100_000);
    env.fund_from_prv_key(&secret, amount)?;
    env.mine_blocks(20)?;
    split_sync(&mut wallet, &cbf(&env), "imported funded").await?;
    assert_eq!(wallet.imported_balance().total(), amount);

    other.sync_all(&cbf(&env)).await?;
    let mut psbt = other.drain_imported_balance(FeeRate::from_sat_per_vb_u32(2))?;
    other.sign(&mut psbt, SignOptions::default())?;
    let sweep = psbt.extract_tx()?;
    assert_eq!(sweep.output.len(), 1);
    assert!(!wallet.is_mine(sweep.output[0].script_pubkey.clone()));
    env.broadcast(&sweep)?;
    env.mine_blocks(1)?;

    split_sync(&mut wallet, &cbf(&env), "imported spent").await?;
    assert_eq!(wallet.imported_balance().total(), Amount::ZERO);
    assert_eq!(wallet.balance(), Amount::ZERO);
    Ok(())
}

/// Syncs `whole` in one step and `split` in three from the same peer, checks that they agree on
/// the tip and the balance, and returns the confirmed balance.
async fn sync_alike(
    env: &TestEnv,
    whole: &mut BMPWallet,
    split: &mut BMPWallet,
    label: &str,
) -> anyhow::Result<Amount> {
    let source = cbf(env);
    timed_sync_all(whole, &source, label).await?;
    split_sync(split, &source, label).await?;
    assert_eq!(
        split.latest_checkpoint().block_id(),
        whole.latest_checkpoint().block_id(),
        "{label}"
    );
    assert_eq!(split.full_balance(), whole.full_balance(), "{label}");
    Ok(split.full_balance().confirmed)
}

/// A reorg that replaces the block of a payment and the two above it, scanned from the copy's
/// recent checkpoints, moves the wallet as a sync of the whole wallet does: the same tip and
/// balance, with the payment no longer confirmed, and confirmed again once a block of the new
/// branch holds it.
#[tokio::test]
async fn a_split_sync_follows_a_reorg_as_a_sync_does() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    env.mine_blocks(30)?;
    let mut whole = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let mut split = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let amount = Amount::from_sat(100_000);
    for wallet in [&whole, &split] {
        let address = wallet.peek_address(KeychainKind::External, 0).address;
        env.fund_address(&address, amount)?;
    }
    let fork = env.best_block_hash()?;
    env.mine_blocks(3)?;
    let paid = sync_alike(&env, &mut whole, &mut split, "paid").await?;
    assert_eq!(paid, amount);

    env.reorg_onto_empty_blocks(fork, 4)?;
    let reorged = sync_alike(&env, &mut whole, &mut split, "reorg").await?;
    assert_eq!(reorged, Amount::ZERO, "the payment's block is gone");

    env.mine_blocks(1)?;
    let mined = sync_alike(&env, &mut whole, &mut split, "mined").await?;
    assert_eq!(mined, amount, "the new branch holds the payment");
    Ok(())
}

/// A trade's payout key is imported into a wallet that has synced for long: the key's wallet is
/// at genesis, while the copy of the main wallet keeps its recent checkpoints only. The one scan
/// of both starts at the lower of the two and so reads far below the main copy's checkpoints,
/// and a sync in three steps still finds the payout and the wallet's own payment as a sync in
/// one does.
#[tokio::test]
async fn a_split_sync_finds_a_payout_to_a_key_imported_after_many_syncs() -> anyhow::Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::new()?;
    env.mine_blocks(32)?;
    let mut whole = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    let mut split = BMPWallet::new(
        env.new_temp_path().into(),
        &test_password(),
        Network::Regtest,
    )?;
    sync_alike(&env, &mut whole, &mut split, "long").await?;
    // More checkpoints than the copy keeps, so that the copy leaves the older ones out.
    assert!(split.latest_checkpoint().iter().count() > 30);

    let secret = new_private_key();
    for wallet in [&mut whole, &mut split] {
        wallet.import_private_key(secret, None)?;
    }
    let payout = Amount::from_sat(60_000);
    let own = Amount::from_sat(30_000);
    env.fund_from_prv_key(&secret, payout)?;
    for wallet in [&whole, &split] {
        let address = wallet.peek_address(KeychainKind::External, 0).address;
        env.fund_address(&address, own)?;
    }
    env.mine_blocks(1)?;

    sync_alike(&env, &mut whole, &mut split, "imported late").await?;
    assert_eq!(split.imported_balance().total(), payout);
    assert_eq!(split.imported_balance(), whole.imported_balance());
    assert_eq!(split.full_balance().confirmed, payout + own);
    Ok(())
}
