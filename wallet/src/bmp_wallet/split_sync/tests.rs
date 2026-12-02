use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bdk_kyoto::TrustedPeer;
use bdk_kyoto::bip157::tokio;
use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::{
    Amount, BlockHash, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, absolute,
    transaction,
};
use bdk_wallet::chain::{
    BlockId, CheckPoint, ConfirmationBlockTime, DescriptorExt as _, Indexer as _, TxUpdate,
};
use bdk_wallet::{KeychainKind, Update, Wallet};
use chain::{BaseScans, CBFScanner, WalletScan};
use secp::Scalar;
use testenv::TestEnv;

use super::{
    Prepared, RECENT_CHECKPOINTS, SCAN_LOOKAHEAD, StaleSync, SyncApplied, watch_only_copy,
};
use crate::bmp_wallet::{BMPWallet, ImportedKey, LOOKAHEAD, RESTORE_LOOKAHEAD, WalletApi as _};
use crate::chain_data_source::{ScanPass, ScanSource, is_recovering, scan_recorded};
use crate::cpfp::{CpfpError, CpfpFunding, CpfpRequest};
use crate::error::{ChainDataSourceError, Result, WalletErrorKind};
use crate::protocol_wallet_api::ProtocolWalletApi;
use crate::test_utils::{MemDbHandle, capture_log, test_password};

/// The bound of each test that starts a node ([`testenv::procs::Watchdog::for_test`]).
const NODE_TEST_BOUND: Duration = Duration::from_secs(600);

const EXTERNAL: KeychainKind = KeychainKind::External;

/// The updates of one pass by wallet index, or `None` for a pass that fails.
type Pass = Option<Vec<(usize, Update)>>;

/// A scan source whose passes return the given updates, one per pass in order, through the
/// recovery logic of a real sync.
struct Passes(Mutex<VecDeque<Pass>>, BaseScans);

impl Passes {
    fn new(passes: impl IntoIterator<Item = Pass>) -> Self {
        Self(
            Mutex::new(passes.into_iter().collect()),
            BaseScans::default(),
        )
    }

    fn one(updates: Vec<(usize, Update)>) -> Self {
        Self::new([Some(updates)])
    }
}

impl ScanPass for Passes {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the ScanPass trait requires an async method"
    )]
    async fn scan_once(
        &self,
        _wallets: &[&mut Wallet],
        _scans: Vec<WalletScan>,
    ) -> Result<crate::chain_data_source::Pass, ChainDataSourceError> {
        let pass = self.0.lock().unwrap().pop_front().expect("a pass per scan");
        pass.map(crate::chain_data_source::Pass::complete)
            .ok_or(ChainDataSourceError::Scanner(chain::SyncError::Stalled(
                Duration::from_secs(60),
            )))
    }

    fn base_scans(&self) -> &BaseScans {
        &self.1
    }
}

impl ScanSource for Passes {
    async fn scan(
        &self,
        wallets: Vec<&mut Wallet>,
    ) -> (Vec<Vec<Update>>, Result<(), ChainDataSourceError>) {
        scan_recorded(self, wallets, |_| None).await
    }
}

/// A faulty scan source that loses the updates of the last wallet it was given.
struct Truncated(Passes);

impl ScanSource for Truncated {
    async fn scan(
        &self,
        wallets: Vec<&mut Wallet>,
    ) -> (Vec<Vec<Update>>, Result<(), ChainDataSourceError>) {
        let (mut applied, result) = self.0.scan(wallets).await;
        applied.pop();
        (applied, result)
    }
}

fn new_wallet() -> anyhow::Result<(MemDbHandle, BMPWallet)> {
    let mem = MemDbHandle::new()?;
    let wallet = BMPWallet::new(mem.store.clone(), &test_password(), Network::Regtest)?;
    Ok((mem, wallet))
}

/// A new wallet and the restore of its seed words.
fn restored_wallet() -> anyhow::Result<(MemDbHandle, BMPWallet)> {
    let (_, original) = new_wallet()?;
    let words = original.get_seed_phrase(&test_password())?;
    let mem = MemDbHandle::new()?;
    let restored = BMPWallet::restore(
        mem.store.clone(),
        &words,
        &test_password(),
        Network::Regtest,
    )?;
    Ok((mem, restored))
}

fn key(byte: u8) -> Scalar {
    Scalar::from_slice(&[byte; 32]).expect("below the curve order")
}

fn block(height: u32, tag: u8) -> BlockId {
    BlockId {
        height,
        hash: BlockHash::from_byte_array([tag; 32]),
    }
}

fn address(wallet: &Wallet, index: u32) -> ScriptBuf {
    wallet.peek_address(EXTERNAL, index).script_pubkey()
}

fn foreign() -> ScriptBuf {
    ScriptBuf::from_bytes(vec![0x51])
}

/// A made-up outpoint to fund a test transaction from.
fn funding(byte: u8) -> OutPoint {
    OutPoint::new(Txid::from_byte_array([byte; 32]), 0)
}

fn spending(input: OutPoint, outputs: &[(ScriptBuf, Amount)]) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: input,
            ..TxIn::default()
        }],
        output: outputs
            .iter()
            .map(|(script_pubkey, value)| TxOut {
                value: *value,
                script_pubkey: script_pubkey.clone(),
            })
            .collect(),
    }
}

/// A transaction from `input` paying 1 BTC to each of `scripts`.
fn paying(input: OutPoint, scripts: &[ScriptBuf]) -> Transaction {
    let outputs: Vec<_> = scripts
        .iter()
        .map(|s| (s.clone(), Amount::ONE_BTC))
        .collect();
    spending(input, &outputs)
}

/// What a scan of `wallet` reports when it finds `txs` confirmed in `block`, the chain extended
/// to it, and the used indices `used`.
fn confirming(
    wallet: &Wallet,
    block: BlockId,
    txs: &[&Transaction],
    used: &[(KeychainKind, u32)],
) -> Update {
    let mut tx_update = TxUpdate::default();
    for tx in txs {
        let anchor = ConfirmationBlockTime {
            block_id: block,
            confirmation_time: u64::from(block.height),
        };
        tx_update.anchors.insert((anchor, tx.compute_txid()));
        tx_update.txs.push(Arc::new((*tx).clone()));
    }
    Update {
        last_active_indices: used.iter().copied().collect(),
        tx_update,
        chain: Some(wallet.latest_checkpoint().insert(block)),
    }
}

async fn sync_with(wallet: &mut BMPWallet, passes: Passes) -> Result<SyncApplied> {
    let scan = wallet.prepare_sync()?;
    let scanned = scan.scan(&passes).await;
    wallet.apply_sync(scanned)
}

/// A wallet with one confirmed coin of 1 BTC on its first address, in block 1.
async fn funded_wallet() -> anyhow::Result<(MemDbHandle, BMPWallet, OutPoint)> {
    let (mem, mut wallet) = new_wallet()?;
    let coin = paying(funding(1), &[address(&wallet, 0)]);
    let update = confirming(&wallet, block(1, 1), &[&coin], &[(EXTERNAL, 0)]);
    let applied = sync_with(&mut wallet, Passes::one(vec![(0, update)])).await?;
    assert_eq!(applied, SyncApplied::Applied);
    Ok((mem, wallet, OutPoint::new(coin.compute_txid(), 0)))
}

fn canonical_txids(wallet: &Wallet) -> Vec<Txid> {
    wallet.transactions().map(|tx| tx.tx_node.txid).collect()
}

/// The copy a scan runs on holds what `bdk_kyoto` copies of a wallet, and the outputs the
/// wallet's index holds: without them a spend that pays nothing back to the wallet is not
/// relevant to the scan, which would then miss it.
#[tokio::test]
async fn a_watch_only_copy_holds_what_a_scan_reads_of_the_wallet() -> anyhow::Result<()> {
    let (_mem, mut wallet, coin) = funded_wallet().await?;
    let _ = wallet.wallet.reveal_addresses_to(EXTERNAL, 5).count();
    let (copy, floor) = watch_only_copy(&wallet)?;
    assert_eq!(floor, None, "a copy of the whole chain");

    let id = |w: &Wallet| w.public_descriptor(EXTERNAL).descriptor_id();
    assert_eq!(id(&copy), id(&wallet));
    assert_eq!(copy.network(), wallet.network());
    let index = (copy.spk_index(), wallet.spk_index());
    // Wider than the wallet's own, above genesis: see
    // `a_copy_above_genesis_watches_a_margin_past_the_wallets_lookahead`.
    assert_eq!(index.0.lookahead(), SCAN_LOOKAHEAD);
    assert_eq!(
        index.0.last_revealed_indices(),
        index.1.last_revealed_indices()
    );
    assert_eq!(blocks(&copy), blocks(&wallet));
    let txouts = |w: &Wallet| {
        w.spk_index()
            .txouts()
            .map(|(_, (outpoint, txout))| (outpoint, txout.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(txouts(&copy), txouts(&wallet));
    let spend = paying(coin, &[foreign()]);
    assert!(
        copy.spk_index().is_tx_relevant(&spend),
        "a spend with no change"
    );
    Ok(())
}

fn blocks(wallet: &Wallet) -> Vec<BlockId> {
    wallet
        .latest_checkpoint()
        .iter()
        .map(|cp| cp.block_id())
        .collect()
}

/// A wallet that synced from genesis holds a checkpoint per block. Its copy keeps the recent
/// ones only, so that preparing a scan does not grow with the chain, and an update scanned from
/// the copy's chain still connects to the wallet's whole chain.
#[tokio::test]
async fn a_watch_only_copy_keeps_the_recent_checkpoints_only() -> anyhow::Result<()> {
    let (_mem, mut wallet) = new_wallet()?;
    let mut chain = wallet.latest_checkpoint();
    for height in 1..=40 {
        chain = chain.insert(block(height, 1));
    }
    wallet.wallet.apply_update(Update {
        chain: Some(chain),
        ..Update::default()
    })?;
    let (copy, floor) = watch_only_copy(&wallet)?;

    let all = blocks(&wallet);
    let mut kept = all[..RECENT_CHECKPOINTS].to_vec();
    kept.extend(all.last());
    assert_eq!(blocks(&copy), kept, "the recent ones and genesis");
    assert_eq!(
        floor,
        Some(all[RECENT_CHECKPOINTS - 1].height),
        "the lowest kept"
    );

    let scanned = copy.latest_checkpoint().insert(block(41, 1));
    wallet.wallet.apply_update(Update {
        chain: Some(scanned),
        ..Update::default()
    })?;
    assert_eq!(wallet.latest_checkpoint().block_id(), block(41, 1));
    assert_eq!(blocks(&wallet).len(), all.len() + 1);
    Ok(())
}

/// A wallet that synced the blocks 1 to 40 from genesis, one checkpoint each, with a coin of
/// 1 BTC confirmed in block 38.
fn wallet_on_a_long_chain() -> anyhow::Result<(MemDbHandle, BMPWallet)> {
    let (mem, mut wallet) = new_wallet()?;
    let chain = (1..=40).fold(wallet.latest_checkpoint(), |chain, height| {
        chain.insert(block(height, 1))
    });
    let coin = paying(funding(1), &[address(&wallet, 0)]);
    let mut update = confirming(&wallet, block(38, 1), &[&coin], &[(EXTERNAL, 0)]);
    update.chain = Some(chain);
    wallet.wallet.apply_update(update)?;
    Ok((mem, wallet))
}

/// A scan starts at the 8th checkpoint from the tip (`walk_back_max_reorg` in `bdk_kyoto`), and
/// its header chain rejects a header whose parent it does not hold, so a scan replaces at most
/// the 7 blocks above its start, and its update is the copy's chain with the new branch
/// inserted. Applied, such an update moves the wallet as one scanned from the wallet's whole
/// chain does: the replaced blocks go, those below the fork stay, and a coin confirmed in a
/// replaced block is unconfirmed again. The copy must keep the checkpoints down to the scan's
/// start for that.
#[tokio::test]
async fn a_reorg_scanned_from_the_copy_applies_as_one_scanned_from_the_wallet() -> anyhow::Result<()>
{
    for replaced in [1, 3, 7] {
        let fork = 40 - replaced;
        let branch = |chain: CheckPoint| {
            (fork + 1..=41).fold(chain, |chain, height| chain.insert(block(height, 2)))
        };

        let (_mem, mut split) = wallet_on_a_long_chain()?;
        let scan = split.prepare_sync()?;
        let update = Update {
            chain: Some(branch(scan.copies[0].latest_checkpoint())),
            ..Update::default()
        };
        let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
        assert_eq!(
            split.apply_sync(scanned)?,
            SyncApplied::Applied,
            "{replaced}"
        );

        let (_mem, mut whole) = wallet_on_a_long_chain()?;
        let chain = branch(whole.latest_checkpoint());
        whole.wallet.apply_update(Update {
            chain: Some(chain),
            ..Update::default()
        })?;

        assert_eq!(blocks(&split), blocks(&whole), "{replaced}");
        assert_eq!(split.full_balance(), whole.full_balance(), "{replaced}");
        assert_eq!(split.latest_checkpoint().block_id(), block(41, 2));
        assert!(blocks(&split).contains(&block(fork, 1)), "{replaced}");
        assert_eq!(blocks(&split).len(), 42, "{replaced}");
        let confirmed = if fork < 38 {
            Amount::ZERO
        } else {
            Amount::ONE_BTC
        };
        assert_eq!(split.full_balance().confirmed, confirmed, "{replaced}");
    }
    Ok(())
}

/// What `apply_sync` logs when a scan read below the checkpoints of every copy.
const SCANNED_BELOW_COPIES: &str = "read below the checkpoints of every copy";

/// A scan of a copy starts inside the checkpoints it kept. One whose update holds a block below
/// them started further down, as it would on every poll after a `bdk_kyoto` upgrade that walks
/// back further, so it is warned about. A wallet whose copy kept its whole chain, such as a key
/// still at genesis, starts the scan of all wallets lower by right, and then nothing is warned.
#[tokio::test]
async fn a_scan_that_read_below_the_copied_checkpoints_is_warned_about() -> anyhow::Result<()> {
    for (case, from_genesis, key_at_genesis, warned) in [
        ("inside", false, false, false),
        ("below", true, false, true),
        ("below with a key at genesis", true, true, false),
    ] {
        let (mut mem, mut wallet) = wallet_on_a_long_chain()?;
        if key_at_genesis {
            wallet.import_private_key(key(7), None)?;
            mem.anchor_imported_key(&ImportedKey::new(key(7), None)?)?;
        }
        let scan = wallet.prepare_sync()?;
        let start = if from_genesis { 1 } else { 41 };
        let chain = (start..=41).fold(scan.copies[0].latest_checkpoint(), |chain, height| {
            chain.insert(block(height, 1))
        });
        let update = Update {
            chain: Some(chain),
            ..Update::default()
        };
        let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;

        let (applied, log) = capture_log(|| wallet.apply_sync(scanned));
        assert_eq!(applied?, SyncApplied::Applied, "{case}");
        assert_eq!(
            wallet.latest_checkpoint().block_id(),
            block(41, 1),
            "{case}"
        );
        let logged = log.iter().any(|line| line.contains(SCANNED_BELOW_COPIES));
        assert_eq!(logged, warned, "{case}: {log:?}");
    }

    // A stale result is warned about too: the scan read below all the same, and the next one
    // will as well.
    let (_mem, mut wallet) = wallet_on_a_long_chain()?;
    let scan = wallet.prepare_sync()?;
    let chain = (1..=41).fold(scan.copies[0].latest_checkpoint(), |chain, height| {
        chain.insert(block(height, 1))
    });
    let update = Update {
        chain: Some(chain),
        ..Update::default()
    };
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    let (_mem, mut other) = wallet_on_a_long_chain()?;
    let (applied, log) = capture_log(|| other.apply_sync(scanned));
    assert_eq!(applied?, SyncApplied::Stale(StaleSync::OtherWallet));
    assert!(
        log.iter().any(|line| line.contains(SCANNED_BELOW_COPIES)),
        "stale: {log:?}"
    );
    Ok(())
}

fn reopen(mem: &MemDbHandle) -> Result<BMPWallet> {
    BMPWallet::load_wallet(mem.store.clone(), Network::Regtest, &test_password())
}

/// A wallet with two imported keys, in the order of its imported wallets.
fn wallet_with_two_keys() -> anyhow::Result<(MemDbHandle, BMPWallet, Vec<ImportedKey>)> {
    let (mut mem, mut wallet) = new_wallet()?;
    let mut keys = Vec::new();
    for byte in [7, 8] {
        wallet.import_private_key(key(byte), None)?;
        let imported = ImportedKey::new(key(byte), None)?;
        mem.anchor_imported_key(&imported)?;
        keys.push(imported);
    }
    Ok((mem, wallet, keys))
}

/// Updates go to the wallets by descriptor id, not by their position in the scan: in another
/// order each key still gets its own payment, and the updates of a wallet that is gone are
/// skipped while the others apply.
#[tokio::test]
async fn a_scan_applies_to_each_wallet_by_its_descriptor_id() -> anyhow::Result<()> {
    for gone in [false, true] {
        let (_mem, mut wallet, keys) = wallet_with_two_keys()?;
        let to_first = paying(funding(1), &[keys[0].script_pubkey()]);
        let to_second = spending(
            funding(2),
            &[(keys[1].script_pubkey(), Amount::ONE_BTC * 2)],
        );
        let imported = |i: usize| &wallet.imported_wallets[i].wallet;
        let updates = vec![
            (1, confirming(imported(0), block(1, 1), &[&to_first], &[])),
            (2, confirming(imported(1), block(1, 1), &[&to_second], &[])),
        ];
        let scan = wallet.prepare_sync()?;
        let mut scanned = scan.scan(&Passes::one(updates)).await;
        scanned.prepared.reverse();
        scanned.applied.reverse();
        if gone {
            let (_mem, other) = new_wallet()?;
            scanned.prepared[1].id = other.public_descriptor(EXTERNAL).descriptor_id();
        }

        assert_eq!(wallet.apply_sync(scanned)?, SyncApplied::Applied, "{gone}");
        let balance = |i: usize| wallet.imported_wallets[i].wallet.balance().total();
        let first = if gone { Amount::ZERO } else { Amount::ONE_BTC };
        assert_eq!(balance(0), first, "{gone}");
        assert_eq!(balance(1), Amount::ONE_BTC * 2, "{gone}");
    }
    Ok(())
}

/// Each wallet's state is checked against the wallet of its descriptor id, not the one at its
/// position in the scan: in another order, the main wallet revealed past its watch still makes
/// the scan stale.
#[tokio::test]
async fn a_scan_checks_each_wallet_by_its_descriptor_id() -> anyhow::Result<()> {
    let (_mem, mut wallet, _) = wallet_with_two_keys()?;
    let scan = wallet.prepare_sync()?;
    let _ = wallet
        .wallet
        .reveal_addresses_to(EXTERNAL, LOOKAHEAD)
        .count();

    let update = confirming(&wallet, block(1, 1), &[], &[]);
    let mut scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    scanned.prepared.reverse();
    scanned.applied.reverse();
    assert_eq!(
        wallet.apply_sync(scanned)?,
        SyncApplied::Stale(StaleSync::RevealedPastScan)
    );
    assert_eq!(wallet.latest_checkpoint().height(), 0);
    Ok(())
}

/// A scan is stale when the chain of any wallet it copied moved, an imported key's too, and then
/// applies nothing, to the main wallet neither.
#[tokio::test]
async fn a_scan_is_stale_when_the_chain_of_an_imported_key_moved() -> anyhow::Result<()> {
    let (_mem, mut wallet, _) = wallet_with_two_keys()?;
    let scan = wallet.prepare_sync()?;
    let imported = &mut wallet.imported_wallets[1].wallet;
    let chain = imported.latest_checkpoint().insert(block(1, 1));
    imported.apply_update(Update {
        chain: Some(chain),
        ..Update::default()
    })?;

    let update = confirming(&wallet, block(1, 1), &[], &[]);
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    assert_eq!(
        wallet.apply_sync(scanned)?,
        SyncApplied::Stale(StaleSync::ChainMoved)
    );
    assert_eq!(wallet.latest_checkpoint().height(), 0);
    Ok(())
}

/// A scan source that returns the updates of fewer wallets than it scanned fails the apply,
/// which then writes nothing, instead of leaving a wallet without its updates.
#[tokio::test]
async fn a_scan_that_lost_the_updates_of_a_wallet_applies_nothing() -> anyhow::Result<()> {
    let (_mem, mut wallet, _) = wallet_with_two_keys()?;
    let scan = wallet.prepare_sync()?;
    let update = confirming(&wallet, block(1, 1), &[], &[]);
    let scanned = scan.scan(&Truncated(Passes::one(vec![(0, update)]))).await;

    let applied = wallet.apply_sync(scanned);
    assert!(
        matches!(
            applied,
            Err(WalletErrorKind::ChainDataSource(
                ChainDataSourceError::WalletCount {
                    prepared: 3,
                    scanned: 2
                }
            ))
        ),
        "{applied:?}"
    );
    assert_eq!(wallet.latest_checkpoint().height(), 0);
    Ok(())
}

/// A failed scan whose result is stale too applies nothing and reports the stale reason, and
/// its error is logged at info, which a default run keeps, so that the cause of the retry is
/// not lost.
#[tokio::test]
async fn a_failed_scan_with_a_stale_result_logs_its_error() -> anyhow::Result<()> {
    let (_mem, mut closed) = new_wallet()?;
    let scan = closed.prepare_sync()?;
    let scanned = scan.scan(&Passes::new([None])).await;
    let (_mem, mut other) = new_wallet()?;

    let (applied, log) = capture_log(|| other.apply_sync(scanned));
    assert_eq!(applied?, SyncApplied::Stale(StaleSync::OtherWallet));
    assert!(
        log.iter()
            .any(|line| line.starts_with("INFO") && line.contains("chain scanner error")),
        "{log:?}"
    );
    Ok(())
}

/// A caller sees how a scan ended before it applies the result, so that it can log and count a
/// failed scan also when the result is stale.
#[tokio::test]
async fn a_scanned_sync_tells_its_error_before_it_is_applied() -> anyhow::Result<()> {
    let (_mem, mut wallet) = new_wallet()?;
    let failed = wallet.prepare_sync()?.scan(&Passes::new([None])).await;
    assert!(
        matches!(failed.error(), Some(ChainDataSourceError::Scanner(_))),
        "{:?}",
        failed.error()
    );
    assert!(wallet.apply_sync(failed).is_err());

    let update = confirming(&wallet, block(1, 1), &[], &[]);
    let finished = wallet
        .prepare_sync()?
        .scan(&Passes::one(vec![(0, update)]))
        .await;
    assert!(finished.error().is_none());
    assert_eq!(wallet.apply_sync(finished)?, SyncApplied::Applied);
    Ok(())
}

/// A key imported while the scan runs (a trade's payout key) adds a wallet the scan did not
/// copy. The scan still applies to the others, the new one keeps the state its import gave it,
/// and the next scan copies it.
#[tokio::test]
async fn a_key_imported_during_the_scan_keeps_its_state_and_is_scanned_next_time()
-> anyhow::Result<()> {
    let (mut mem, mut wallet) = new_wallet()?;
    let scan = wallet.prepare_sync()?;
    wallet.import_private_key(key(7), None)?;
    mem.anchor_imported_key(&wallet.imported_keys()[0])?;

    let payment = paying(funding(1), &[address(&wallet, 0)]);
    let update = confirming(&wallet, block(1, 1), &[&payment], &[(EXTERNAL, 0)]);
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    assert_eq!(wallet.apply_sync(scanned)?, SyncApplied::Applied);

    assert_eq!(wallet.full_balance().total(), Amount::ONE_BTC);
    assert_eq!(wallet.imported_tip_heights(), [0]);
    assert_eq!(wallet.prepare_sync()?.prepared.len(), 2, "the next scan");
    Ok(())
}

/// An address revealed while the scan runs, within the scripts the scan watched, gets its
/// payment from the scan.
#[tokio::test]
async fn an_address_revealed_during_the_scan_within_its_watch_gets_its_payment()
-> anyhow::Result<()> {
    let (_mem, mut wallet) = new_wallet()?;
    let scan = wallet.prepare_sync()?;
    let revealed = wallet.wallet.reveal_next_address(EXTERNAL);
    assert_eq!(revealed.index, 0);

    let payment = paying(funding(1), &[revealed.script_pubkey()]);
    let update = confirming(&wallet, block(1, 1), &[&payment], &[(EXTERNAL, 0)]);
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    assert_eq!(wallet.apply_sync(scanned)?, SyncApplied::Applied);
    assert_eq!(wallet.full_balance().total(), Amount::ONE_BTC);
    Ok(())
}

/// An address revealed while the scan runs, past the scripts it watched (a trade reserves
/// beyond the lookahead), may be paid in a block the scan passed without seeing it. Applied,
/// the scan would move the chain past that block for good, so it is stale. One index short of
/// that edge it applies. The scan watches the lookahead past the last revealed index of each
/// keychain, so the edge moves with what was revealed before the scan, and a change address
/// (internal) counts as a receiving one does.
#[tokio::test]
async fn an_address_revealed_during_the_scan_past_its_watch_makes_the_scan_stale()
-> anyhow::Result<()> {
    const INTERNAL: KeychainKind = KeychainKind::Internal;
    const STALE: SyncApplied = SyncApplied::Stale(StaleSync::RevealedPastScan);
    for (before, keychain, revealed, expected) in [
        (None, EXTERNAL, LOOKAHEAD - 1, SyncApplied::Applied),
        (None, EXTERNAL, LOOKAHEAD, STALE),
        (None, INTERNAL, LOOKAHEAD - 1, SyncApplied::Applied),
        (None, INTERNAL, LOOKAHEAD, STALE),
        (Some(5), EXTERNAL, 5 + LOOKAHEAD - 1, SyncApplied::Applied),
        (Some(5), EXTERNAL, 5 + LOOKAHEAD, STALE),
        (Some(5), INTERNAL, 5 + LOOKAHEAD - 1, SyncApplied::Applied),
        (Some(5), INTERNAL, 5 + LOOKAHEAD, STALE),
    ] {
        let case = format!("revealed {before:?} before, {keychain:?} {revealed} during");
        let (_mem, mut wallet) = new_wallet()?;
        if let Some(before) = before {
            for kind in [EXTERNAL, INTERNAL] {
                let _ = wallet.wallet.reveal_addresses_to(kind, before).count();
            }
        }
        let scan = wallet.prepare_sync()?;
        let _ = wallet
            .wallet
            .reveal_addresses_to(keychain, revealed)
            .count();

        let update = confirming(&wallet, block(1, 1), &[], &[]);
        let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
        assert_eq!(wallet.apply_sync(scanned)?, expected, "{case}");
        let height = u32::from(expected == SyncApplied::Applied);
        assert_eq!(wallet.latest_checkpoint().height(), height, "{case}");
    }
    Ok(())
}

/// Above genesis the copy watches `SCAN_LOOKAHEAD` scripts past the last revealed index, more
/// than the wallet's own lookahead, so that it takes that many reveals during one scan (a
/// counterparty that starts and aborts trade setups reserves addresses) to make the scan stale.
/// A payment it finds past the wallet's own lookahead applies, and reveals its index.
#[tokio::test]
async fn a_copy_above_genesis_watches_a_margin_past_the_wallets_lookahead() -> anyhow::Result<()> {
    const INTERNAL: KeychainKind = KeychainKind::Internal;
    const STALE: SyncApplied = SyncApplied::Stale(StaleSync::RevealedPastScan);
    const BEFORE: u32 = 5;
    const { assert!(SCAN_LOOKAHEAD > LOOKAHEAD) };
    for (keychain, revealed, expected) in [
        (EXTERNAL, BEFORE + SCAN_LOOKAHEAD - 1, SyncApplied::Applied),
        (EXTERNAL, BEFORE + SCAN_LOOKAHEAD, STALE),
        (INTERNAL, BEFORE + SCAN_LOOKAHEAD - 1, SyncApplied::Applied),
        (INTERNAL, BEFORE + SCAN_LOOKAHEAD, STALE),
    ] {
        let case = format!("{keychain:?} {revealed} during");
        let (_mem, mut wallet, _) = funded_wallet().await?;
        for kind in [EXTERNAL, INTERNAL] {
            let _ = wallet.wallet.reveal_addresses_to(kind, BEFORE).count();
        }
        let scan = wallet.prepare_sync()?;
        let _ = wallet
            .wallet
            .reveal_addresses_to(keychain, revealed)
            .count();

        let update = confirming(&wallet, block(2, 2), &[], &[]);
        let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
        assert_eq!(wallet.apply_sync(scanned)?, expected, "{case}");
    }

    let (_mem, mut wallet, _) = funded_wallet().await?;
    let _ = wallet.wallet.reveal_addresses_to(EXTERNAL, BEFORE).count();
    let past_own = BEFORE + LOOKAHEAD + 10;
    let payment = paying(funding(2), &[address(&wallet, past_own)]);
    let update = confirming(&wallet, block(2, 2), &[&payment], &[(EXTERNAL, past_own)]);
    let applied = sync_with(&mut wallet, Passes::one(vec![(0, update)])).await?;
    assert_eq!(applied, SyncApplied::Applied);
    assert_eq!(wallet.derivation_index(EXTERNAL), Some(past_own));
    assert_eq!(wallet.balance(), Amount::ONE_BTC * 2);
    Ok(())
}

/// The recovery loop decides by `is_recovering`, which reads the lookahead, so the margin of a
/// copy must not make a copy recovering whose wallet is not: at genesis a copy keeps its
/// wallet's lookahead.
#[tokio::test]
async fn a_copy_is_recovering_exactly_when_its_wallet_is() -> anyhow::Result<()> {
    let (mem, new) = new_wallet()?;
    let (_restored_mem, restored) = restored_wallet()?;
    let reopened = reopen(&mem)?;
    let (_funded_mem, funded, _) = funded_wallet().await?;
    let (_recovered_mem, mut recovered) = restored_wallet()?;
    let update = confirming(&recovered, block(1, 1), &[], &[]);
    let applied = sync_with(&mut recovered, Passes::one(vec![(0, update)])).await?;
    assert_eq!(applied, SyncApplied::Applied);
    for (case, wallet, expected) in [
        ("new", &new, false),
        ("restored", &restored, true),
        ("new, reopened before its first sync", &reopened, true),
        ("synced", &funded, false),
        ("restored, recovered", &recovered, false),
    ] {
        let (copy, _) = watch_only_copy(wallet)?;
        assert_eq!(wallet.is_recovering(), expected, "{case}");
        assert_eq!(is_recovering(&copy), expected, "{case}: the copy");
    }
    Ok(())
}

/// A scan prepared on a wallet that was closed meanwhile (as after a password change of unknown
/// outcome) never applies to the wallet opened next, even one of the same seed words: there it
/// would move a restore's chain off genesis and end its recovery before it ran.
#[tokio::test]
async fn a_scan_of_a_closed_wallet_does_not_apply_to_a_restore_of_its_seed() -> anyhow::Result<()> {
    let (_mem, mut original) = new_wallet()?;
    let words = original.get_seed_phrase(&test_password())?;
    let scan = original.prepare_sync()?;
    let update = confirming(&original, block(1, 1), &[], &[]);
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    drop(original);

    let mem = MemDbHandle::new()?;
    let mut restored = BMPWallet::restore(
        mem.store.clone(),
        &words,
        &test_password(),
        Network::Regtest,
    )?;
    assert_eq!(
        restored.apply_sync(scanned)?,
        SyncApplied::Stale(StaleSync::OtherWallet)
    );
    assert!(restored.is_recovering());
    assert_eq!(restored.latest_checkpoint().height(), 0);
    Ok(())
}

/// The same holds for the wallet opened again from its own store: a scan prepared before it was
/// closed does not apply to it.
#[tokio::test]
async fn a_scan_of_a_closed_wallet_does_not_apply_to_it_opened_again() -> anyhow::Result<()> {
    let (mem, new) = new_wallet()?;
    drop(new);
    let mut closed = reopen(&mem)?;
    let scan = closed.prepare_sync()?;
    let update = confirming(&closed, block(1, 1), &[], &[]);
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    drop(closed);

    let mut reopened = reopen(&mem)?;
    assert_eq!(
        reopened.apply_sync(scanned)?,
        SyncApplied::Stale(StaleSync::OtherWallet)
    );
    assert_eq!(reopened.latest_checkpoint().height(), 0);
    Ok(())
}

/// A payment built while the scan runs, from a coin the scan finds spent by another
/// transaction (the same seed words on another device), leaves the canonical history once the
/// scan is applied, and the coin counts as spent by the confirmed transaction.
#[tokio::test]
async fn a_payment_built_during_the_scan_from_a_coin_it_finds_spent_is_dropped()
-> anyhow::Result<()> {
    let (_mem, mut wallet, coin) = funded_wallet().await?;
    let scan = wallet.prepare_sync()?;
    let ours = spending(coin, &[(foreign(), Amount::from_sat(90_000_000))]);
    wallet.record_unconfirmed_tx(&ours)?;

    let theirs = spending(coin, &[(foreign(), Amount::from_sat(80_000_000))]);
    let update = confirming(&wallet, block(2, 2), &[&theirs], &[]);
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    assert_eq!(wallet.apply_sync(scanned)?, SyncApplied::Applied);

    assert_eq!(wallet.wallet.list_unspent().count(), 0);
    let canonical = canonical_txids(&wallet);
    assert!(canonical.contains(&theirs.compute_txid()));
    assert!(!canonical.contains(&ours.compute_txid()));
    Ok(())
}

/// A payment recorded while the scan runs, which a filter scan never reports, stays pending
/// after the scan is applied, and its coin stays spent.
#[tokio::test]
async fn a_payment_recorded_during_the_scan_keeps_its_coin_spent() -> anyhow::Result<()> {
    let (_mem, mut wallet, coin) = funded_wallet().await?;
    let scan = wallet.prepare_sync()?;
    let ours = spending(coin, &[(foreign(), Amount::from_sat(90_000_000))]);
    wallet.record_unconfirmed_tx(&ours)?;

    let other = paying(funding(2), &[address(&wallet, 1)]);
    let update = confirming(&wallet, block(2, 2), &[&other], &[(EXTERNAL, 1)]);
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    assert_eq!(wallet.apply_sync(scanned)?, SyncApplied::Applied);

    let unspent: Vec<_> = wallet.wallet.list_unspent().map(|u| u.outpoint).collect();
    assert_eq!(unspent, [OutPoint::new(other.compute_txid(), 0)]);
    assert!(canonical_txids(&wallet).contains(&ours.compute_txid()));
    Ok(())
}

/// A scan prepared before another sync moved the chain is stale: its chain, from an older
/// view, would otherwise replace the block that sync applied.
#[tokio::test]
async fn a_scan_prepared_before_another_sync_moved_the_chain_is_stale() -> anyhow::Result<()> {
    let (_mem, mut wallet) = new_wallet()?;
    let first = confirming(&wallet, block(1, 1), &[], &[]);
    let applied = sync_with(&mut wallet, Passes::one(vec![(0, first)])).await?;
    assert_eq!(applied, SyncApplied::Applied);

    let older = wallet.prepare_sync()?;
    let newer = wallet.prepare_sync()?;
    let stale_branch = confirming(&wallet, block(2, 2), &[], &[]);
    let best_branch = confirming(&wallet, block(2, 3), &[], &[]);
    let older = older.scan(&Passes::one(vec![(0, stale_branch)])).await;
    let newer = newer.scan(&Passes::one(vec![(0, best_branch)])).await;

    assert_eq!(wallet.apply_sync(newer)?, SyncApplied::Applied);
    assert_eq!(
        wallet.apply_sync(older)?,
        SyncApplied::Stale(StaleSync::ChainMoved)
    );
    assert_eq!(wallet.latest_checkpoint().block_id(), block(2, 3));
    Ok(())
}

/// The two passes of a restore's recovery: the first finds a used index near the edge of what
/// it watched, so the second watches further and finds one more.
fn recovery_passes(wallet: &Wallet) -> (Update, Update) {
    let near_edge = RESTORE_LOOKAHEAD - 10;
    let far = RESTORE_LOOKAHEAD + 30;
    let early = paying(
        funding(1),
        &[address(wallet, 3), address(wallet, near_edge)],
    );
    let late = paying(funding(2), &[address(wallet, far)]);
    let first = confirming(wallet, block(1, 1), &[&early], &[(EXTERNAL, near_edge)]);
    let second = confirming(wallet, block(1, 1), &[&early, &late], &[(EXTERNAL, far)]);
    (first, second)
}

/// The trades read a restore's state through the protocol API, so it must give the wallet's
/// answer there, not one of its own.
#[tokio::test]
async fn a_restore_counts_as_recovering_through_the_protocol_api() -> anyhow::Result<()> {
    let (_mem, mut restored) = restored_wallet()?;
    let recovering = |wallet: &BMPWallet| ProtocolWalletApi::is_recovering(wallet);
    assert!(recovering(&restored));

    let (first, second) = recovery_passes(&restored);
    let scan = restored.prepare_sync()?;
    let passes = Passes::new([Some(vec![(0, first)]), Some(vec![(0, second)])]);
    let scanned = scan.scan(&passes).await;
    assert_eq!(restored.apply_sync(scanned)?, SyncApplied::Applied);

    assert!(!recovering(&restored));
    let (_mem, new) = new_wallet()?;
    assert!(!recovering(&new));
    Ok(())
}

/// The trades tell a restore that lost the reservations of their keys by this answer: a restore
/// holds no trade key until it takes one, and a wallet that took one holds it after a reopen.
#[tokio::test]
async fn a_restore_holds_no_trade_key_until_it_takes_one() -> anyhow::Result<()> {
    let holds_none = |wallet: &BMPWallet| ProtocolWalletApi::holds_no_trade_key(wallet);
    let (_mem, mut restored) = restored_wallet()?;
    assert!(holds_none(&restored));
    let (first, second) = recovery_passes(&restored);
    let scan = restored.prepare_sync()?;
    let passes = Passes::new([Some(vec![(0, first)]), Some(vec![(0, second)])]);
    let scanned = scan.scan(&passes).await;
    assert_eq!(restored.apply_sync(scanned)?, SyncApplied::Applied);
    assert!(holds_none(&restored), "recovered, with no trade key yet");
    restored.new_internal_key()?;
    assert!(!holds_none(&restored));

    let (mem, mut new) = new_wallet()?;
    assert!(holds_none(&new));
    new.new_internal_key()?;
    drop(new);
    assert!(!holds_none(&reopen(&mem)?));
    Ok(())
}

/// A restore is recovering, and refuses to hand out an address, until its recovery scan is
/// applied: before, it has revealed nothing and would hand out index 0, which the original
/// wallet may have used. A new wallet is not recovering.
#[tokio::test]
async fn a_restore_is_recovering_until_its_recovery_scan_is_applied() -> anyhow::Result<()> {
    let (mem, mut restored) = restored_wallet()?;
    assert!(restored.is_recovering());
    assert!(matches!(
        restored.ensure_not_recovering(),
        Err(WalletErrorKind::Recovering)
    ));

    let (first, second) = recovery_passes(&restored);
    let scan = restored.prepare_sync()?;
    let passes = Passes::new([Some(vec![(0, first)]), Some(vec![(0, second)])]);
    let scanned = scan.scan(&passes).await;
    assert!(
        restored.is_recovering(),
        "while the scan has not been applied"
    );
    assert_eq!(restored.derivation_index(EXTERNAL), None);

    assert_eq!(restored.apply_sync(scanned)?, SyncApplied::Applied);
    assert!(!restored.is_recovering());
    restored.ensure_not_recovering()?;
    assert_eq!(
        restored.derivation_index(EXTERNAL),
        Some(RESTORE_LOOKAHEAD + 30)
    );
    assert_eq!(restored.full_balance().total(), Amount::ONE_BTC * 3);

    drop(restored);
    let reopened = reopen(&mem)?;
    assert_eq!(
        reopened.latest_checkpoint().block_id(),
        block(1, 1),
        "saved"
    );
    assert_eq!(
        reopened.derivation_index(EXTERNAL),
        Some(RESTORE_LOOKAHEAD + 30)
    );
    assert!(!reopened.is_recovering());

    let (_mem, new) = new_wallet()?;
    assert!(!new.is_recovering());
    Ok(())
}

/// While a restore recovers, every use that hands out an address or selects coins refuses with
/// `Recovering`, inside the wallet, so that a caller that forgets to check fails closed: the
/// receive and change addresses, a trade's reserved address and key, a trade's funding, a payment
/// and the drain of imported coins. None of them reveals an index or reserves one. Once the
/// recovery scan is applied, they work.
#[tokio::test]
async fn a_recovering_wallet_hands_out_no_address_and_selects_no_coin() -> anyhow::Result<()> {
    let (_mem, mut restored) = restored_wallet()?;
    let somewhere = restored.peek_address(EXTERNAL, 900).address;
    let refusals: [(&str, Result<()>); 7] = [
        ("receive address", restored.get_new_address().map(drop)),
        ("change address", restored.get_change_address().map(drop)),
        ("trade address", restored.new_address().map(drop)),
        ("trade key", restored.new_internal_key().map(drop)),
        (
            "trade funding",
            restored
                .create_psbt(
                    vec![(somewhere.script_pubkey(), Amount::from_sat(10_000))],
                    bdk_wallet::bitcoin::FeeRate::from_sat_per_vb_u32(2),
                )
                .map(drop),
        ),
        (
            "payment",
            restored
                .send_to_address(
                    &somewhere,
                    Amount::from_sat(10_000),
                    bdk_wallet::bitcoin::FeeRate::from_sat_per_vb_u32(2),
                )
                .map(drop),
        ),
        (
            "drain of imported coins",
            restored
                .drain_imported_balance(bdk_wallet::bitcoin::FeeRate::from_sat_per_vb_u32(2))
                .map(drop),
        ),
    ];
    for (case, refused) in refusals {
        assert!(
            matches!(refused, Err(WalletErrorKind::Recovering)),
            "{case}: {refused:?}"
        );
    }
    assert_eq!(restored.derivation_index(EXTERNAL), None);
    assert_eq!(restored.derivation_index(KeychainKind::Internal), None);
    assert_eq!(restored.reserved_addresses(), []);

    let update = confirming(&restored, block(1, 1), &[], &[]);
    let applied = sync_with(&mut restored, Passes::one(vec![(0, update)])).await?;
    assert_eq!(applied, SyncApplied::Applied);
    assert_eq!(restored.get_new_address()?.index, 0);
    restored.new_address()?;
    Ok(())
}

/// A defensive step is never refused, also while a restore recovers. A Swap Tx child funded by
/// the parent's own output alone is built, with internal index 0 as its change: the accepted cost
/// is reuse of that one change address, as a later restore must still find the change. An anchor
/// child, which needs a confirmed coin besides the anchor, fails at coin selection before it
/// reveals anything.
#[tokio::test]
async fn a_recovering_wallet_builds_a_swap_tx_child_and_reveals_nothing_for_an_anchor_child()
-> anyhow::Result<()> {
    const INTERNAL: KeychainKind = KeychainKind::Internal;
    let (_mem, mut restored) = restored_wallet()?;
    assert!(restored.is_recovering());
    let parent_paying = |script: ScriptBuf, value: u64| {
        spending(
            funding(7),
            &[
                (foreign(), Amount::from_sat(50_000)),
                (script, Amount::from_sat(value)),
            ],
        )
    };
    let request = |parent| CpfpRequest {
        parent,
        own_vout: 1,
        parent_fee: Amount::from_sat(250),
        target: bdk_wallet::bitcoin::FeeRate::from_sat_per_kwu(2_500),
        funding: CpfpFunding::WalletCoins,
        max_package_fee: Amount::MAX_MONEY,
        replaces: None,
    };

    let anchor = parent_paying(address(&restored, 3), 330);
    let refused = restored.build_cpfp_child(&request(&anchor));
    assert!(
        matches!(
            refused,
            Err(WalletErrorKind::Cpfp(CpfpError::Unfunded { .. }))
        ),
        "{refused:?}"
    );
    assert_eq!(
        restored.derivation_index(INTERNAL),
        None,
        "nothing revealed"
    );

    let swap = parent_paying(address(&restored, 2), 100_000);
    let child = restored.build_cpfp_child(&request(&swap))?;
    let change = restored.peek_address(INTERNAL, 0).script_pubkey();
    assert_eq!(
        child
            .output
            .iter()
            .map(|o| &o.script_pubkey)
            .collect::<Vec<_>>(),
        [&change]
    );
    assert_eq!(restored.derivation_index(INTERNAL), Some(0));
    Ok(())
}

/// A new wallet reopened before its first sync is loaded with the restore lookahead, so it
/// counts as recovering, as the recovery loop of a sync treats it, until a scan is applied.
#[tokio::test]
async fn a_new_wallet_reopened_before_its_first_sync_is_recovering() -> anyhow::Result<()> {
    let (mem, new) = new_wallet()?;
    assert!(!new.is_recovering());
    drop(new);

    let mut reopened = reopen(&mem)?;
    assert!(reopened.is_recovering());
    let update = confirming(&reopened, block(1, 1), &[], &[]);
    let applied = sync_with(&mut reopened, Passes::one(vec![(0, update)])).await?;
    assert_eq!(applied, SyncApplied::Applied);
    assert!(!reopened.is_recovering());
    Ok(())
}

/// A restore whose recovery scan failed after a pass that found used indices keeps those
/// indices, as a sync keeps them, and stays recovering with no coin to select until a later
/// scan finishes.
#[tokio::test]
async fn a_restore_selects_no_coin_until_its_recovery_scan_finishes() -> anyhow::Result<()> {
    let (mem, mut restored) = restored_wallet()?;
    let (first, _) = recovery_passes(&restored);
    let scan = restored.prepare_sync()?;
    let scanned = scan
        .scan(&Passes::new([Some(vec![(0, first)]), None]))
        .await;

    let applied = restored.apply_sync(scanned);
    assert!(
        matches!(
            applied,
            Err(WalletErrorKind::ChainDataSource(
                ChainDataSourceError::Scanner(_)
            ))
        ),
        "{applied:?}"
    );
    assert_eq!(
        restored.derivation_index(EXTERNAL),
        Some(RESTORE_LOOKAHEAD - 10)
    );
    assert!(restored.is_recovering());
    assert!(restored.ensure_not_recovering().is_err());
    assert_eq!(restored.wallet.list_unspent().count(), 0);
    assert_eq!(
        restored.latest_checkpoint().height(),
        0,
        "until the last pass"
    );

    drop(restored);
    let reopened = reopen(&mem)?;
    assert_eq!(
        reopened.derivation_index(EXTERNAL),
        Some(RESTORE_LOOKAHEAD - 10),
        "saved"
    );
    assert!(reopened.is_recovering());
    Ok(())
}

/// After a scan is applied, the main graph holds the outputs of every imported key's coins, so
/// that fees of transactions spending them can be computed: those the scan found, and those of
/// a key imported while it ran, whose wallet the scan did not copy.
#[tokio::test]
async fn an_applied_scan_copies_the_outputs_of_every_imported_key() -> anyhow::Result<()> {
    let (mut mem, mut wallet) = new_wallet()?;
    wallet.import_private_key(key(7), None)?;
    let first_key = wallet.imported_keys()[0].clone();
    mem.anchor_imported_key(&first_key)?;
    let later_key = ImportedKey::new(key(8), None)?;

    let shared = paying(
        funding(1),
        &[first_key.script_pubkey(), later_key.script_pubkey()],
    );
    let found = confirming(
        &wallet.imported_wallets[0].wallet,
        block(1, 1),
        &[&shared],
        &[],
    );
    let applied = sync_with(&mut wallet, Passes::one(vec![(1, found)])).await?;
    assert_eq!(applied, SyncApplied::Applied);

    let scan = wallet.prepare_sync()?;
    wallet.import_private_key(key(8), None)?;
    mem.anchor_imported_key(&later_key)?;
    assert_eq!(wallet.imported_wallets[1].wallet.list_unspent().count(), 1);

    let later = paying(funding(2), &[first_key.script_pubkey()]);
    let found = confirming(
        &wallet.imported_wallets[0].wallet,
        block(2, 2),
        &[&later],
        &[],
    );
    let scanned = scan.scan(&Passes::one(vec![(1, found)])).await;
    assert_eq!(wallet.apply_sync(scanned)?, SyncApplied::Applied);

    let main = wallet.wallet.tx_graph();
    let imported_meanwhile = OutPoint::new(shared.compute_txid(), 1);
    assert!(main.get_txout(imported_meanwhile).is_some());
    let found_by_the_scan = OutPoint::new(later.compute_txid(), 0);
    assert!(main.get_txout(found_by_the_scan).is_some());
    Ok(())
}

fn derived_scripts(wallet: &BMPWallet) -> Vec<ScriptBuf> {
    wallet
        .wallet
        .spk_index()
        .inner()
        .all_spks()
        .values()
        .cloned()
        .collect()
}

/// Once its recovery is applied, a restore watches the normal lookahead, as a restart loads it,
/// rather than the restore's for the rest of the run, which every scan would derive and match.
/// It still signs with the keys of its seed words.
#[tokio::test]
async fn a_restore_watches_the_normal_lookahead_once_its_recovery_is_applied() -> anyhow::Result<()>
{
    let (mem, mut restored) = restored_wallet()?;
    let coin = paying(funding(1), &[address(&restored, 0)]);
    let update = confirming(&restored, block(1, 1), &[&coin], &[(EXTERNAL, 0)]);
    let applied = sync_with(&mut restored, Passes::one(vec![(0, update)])).await?;
    assert_eq!(applied, SyncApplied::Applied);
    assert!(!restored.is_recovering());
    assert_eq!(restored.wallet.spk_index().lookahead(), LOOKAHEAD);
    let reopened = reopen(&mem)?;
    assert_eq!(derived_scripts(&restored), derived_scripts(&reopened));
    assert_eq!(restored.balance(), Amount::ONE_BTC);

    let coin = OutPoint::new(coin.compute_txid(), 0);
    restored.lock_utxo(coin)?;
    let reclaim = restored.build_reclaim_tx(
        &[coin],
        bdk_wallet::bitcoin::FeeRate::from_sat_per_vb_u32(2),
    )?;
    assert!(!reclaim.input[0].witness.is_empty(), "signed");
    assert!(restored.is_utxo_locked(coin));
    Ok(())
}

/// A reload that keeps failing is tried again at every applied sync, and warned of at the first
/// only, so that a lasting fault does not fill the log at every poll.
#[tokio::test]
async fn a_failed_reload_after_a_recovery_is_warned_of_once() -> anyhow::Result<()> {
    let (mem, mut restored) = restored_wallet()?;
    // The reload checks the network; the syncs write no network.
    mem.store
        .open(BMPWallet::DB_NAME)?
        .execute_batch("UPDATE bdk_wallet SET network = 'bitcoin'")?;
    let (first, second) = recovery_passes(&restored);
    let mut levels = vec![];
    for passes in [
        Passes::new([Some(vec![(0, first)]), Some(vec![(0, second)])]),
        Passes::one(vec![]),
    ] {
        let scan = restored.prepare_sync()?;
        let scanned = scan.scan(&passes).await;
        let (applied, log) = capture_log(|| restored.apply_sync(scanned));
        assert_eq!(applied?, SyncApplied::Applied);
        assert!(!restored.is_recovering());
        assert_eq!(restored.wallet.spk_index().lookahead(), RESTORE_LOOKAHEAD);
        let failed: Vec<_> = log
            .iter()
            .filter(|line| line.contains("could not be loaded again"))
            .map(|line| line.split(' ').next().unwrap_or_default().to_owned())
            .collect();
        levels.push(failed);
    }
    assert_eq!(levels, [["WARN"], ["DEBUG"]]);
    Ok(())
}

/// The same for a sync that holds the wallet throughout.
#[tokio::test]
async fn a_restore_synced_in_one_hold_watches_the_normal_lookahead_after() -> anyhow::Result<()> {
    let (mem, mut restored) = restored_wallet()?;
    restored
        .sync_all(&crate::test_utils::MockedBDKElectrum)
        .await?;
    assert!(!restored.is_recovering());
    assert_eq!(restored.wallet.spk_index().lookahead(), LOOKAHEAD);
    assert_eq!(derived_scripts(&restored), derived_scripts(&reopen(&mem)?));
    Ok(())
}

/// What a scan reads of a copy: the scripts it watches, its revealed indices, the outputs its
/// index holds and its recent checkpoints.
type Watched = (
    Vec<ScriptBuf>,
    std::collections::BTreeMap<KeychainKind, u32>,
    Vec<(OutPoint, TxOut)>,
    Vec<BlockId>,
);

fn watched(copy: &Wallet) -> Watched {
    let index = copy.spk_index();
    let mut recent = blocks(copy);
    recent.truncate(RECENT_CHECKPOINTS);
    (
        index.inner().all_spks().values().cloned().collect(),
        index.last_revealed_indices(),
        index
            .txouts()
            .map(|(_, (outpoint, txout))| (outpoint, txout.clone()))
            .collect(),
        recent,
    )
}

/// A prepare after a scan that applied takes that scan's copy again, which the scan kept in step
/// with the wallet, and derives only what the wallet revealed since rather than every script it
/// watches. The copy shows it: it holds the full txs its scan found, a new copy only outputs. The
/// copy of the first scan, at genesis, watches the wallet's own lookahead, so the next is new.
#[tokio::test]
async fn a_prepare_after_an_applied_scan_takes_its_copy_again() -> anyhow::Result<()> {
    let (_mem, mut wallet, coin) = funded_wallet().await?;
    let payment = paying(funding(2), &[address(&wallet, 1)]);
    let scan = wallet.prepare_sync()?;
    assert!(scan.copies[0].tx_graph().get_tx(coin.txid).is_none(), "new");
    let update = confirming(&wallet, block(2, 2), &[&payment], &[(EXTERNAL, 1)]);
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    assert_eq!(wallet.apply_sync(scanned)?, SyncApplied::Applied);

    let scan = wallet.prepare_sync()?;
    assert!(
        scan.copies[0]
            .tx_graph()
            .get_tx(payment.compute_txid())
            .is_some(),
        "the copy of the scan that found the payment"
    );
    Ok(())
}

/// A copy taken again watches what a new copy of the wallet watches, also after the wallet
/// revealed addresses, received, recorded a payment of its own and spent, and its stale checks
/// compare the same edges.
#[tokio::test]
async fn a_copy_taken_again_watches_what_a_new_copy_watches() -> anyhow::Result<()> {
    const INTERNAL: KeychainKind = KeychainKind::Internal;
    let (_mem, mut wallet, coin) = funded_wallet().await?;
    for height in 2..7_u8 {
        let _ = wallet
            .wallet
            .reveal_addresses_to(EXTERNAL, u32::from(height) * 3)
            .count();
        let _ = wallet
            .wallet
            .reveal_addresses_to(INTERNAL, u32::from(height))
            .count();
        if height == 3 {
            let sent = paying(funding(9), &[address(&wallet, 5)]);
            wallet.wallet.apply_unconfirmed_txs([(sent, 1)]);
        }
        let txs = match height {
            4 => vec![paying(funding(height), &[address(&wallet, 4)])],
            5 => vec![paying(coin, &[foreign()])],
            _ => vec![],
        };
        let scan = wallet.prepare_sync()?;
        let (fresh, floor) = watch_only_copy(&wallet)?;
        let case = format!("before the sync of block {height}");
        assert_eq!(watched(&scan.copies[0]), watched(&fresh), "{case}");
        let new = Prepared::of(&wallet, &fresh, floor);
        assert_eq!(scan.prepared[0].edges, new.edges, "{case}");
        assert_eq!(scan.prepared[0].tip, new.tip, "{case}");
        assert_eq!(scan.prepared[0].floor, new.floor, "{case}");

        let txs: Vec<&Transaction> = txs.iter().collect();
        let update = confirming(&wallet, block(u32::from(height), 2), &txs, &[]);
        let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
        assert_eq!(wallet.apply_sync(scanned)?, SyncApplied::Applied, "{case}");
    }
    Ok(())
}

/// A copy is built anew once the wallet moved without it: its chain moved, as by a sync that
/// held the wallet, or its scan was stale. A kept copy would hold the full tx its scan found.
#[tokio::test]
async fn a_copy_is_built_anew_once_the_wallet_moved_without_it() -> anyhow::Result<()> {
    let (_mem, mut wallet, _) = funded_wallet().await?;
    let found = |wallet: &mut BMPWallet, height: u8| {
        let payment = paying(funding(height), &[address(wallet, 1)]);
        let update = confirming(wallet, block(u32::from(height), height), &[&payment], &[]);
        (payment.compute_txid(), update)
    };
    let (payment, update) = found(&mut wallet, 2);
    assert_eq!(
        sync_with(&mut wallet, Passes::one(vec![(0, update)])).await?,
        SyncApplied::Applied
    );
    let chain = wallet.latest_checkpoint().insert(block(3, 3));
    wallet.wallet.apply_update(Update {
        chain: Some(chain),
        ..Update::default()
    })?;
    let scan = wallet.prepare_sync()?;
    assert!(
        scan.copies[0].tx_graph().get_tx(payment).is_none(),
        "chain moved"
    );
    assert_eq!(
        watched(&scan.copies[0]),
        watched(&watch_only_copy(&wallet)?.0)
    );
    let (payment, update) = found(&mut wallet, 4);
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    assert_eq!(wallet.apply_sync(scanned)?, SyncApplied::Applied);

    let scan = wallet.prepare_sync()?;
    assert!(scan.copies[0].tx_graph().get_tx(payment).is_some(), "kept");
    let _ = wallet
        .wallet
        .reveal_addresses_to(EXTERNAL, SCAN_LOOKAHEAD + 1)
        .count();
    let update = confirming(&wallet, block(5, 5), &[], &[]);
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    assert_eq!(
        wallet.apply_sync(scanned)?,
        SyncApplied::Stale(StaleSync::RevealedPastScan)
    );
    let scan = wallet.prepare_sync()?;
    assert!(scan.copies[0].tx_graph().get_tx(payment).is_none(), "stale");
    assert_eq!(
        watched(&scan.copies[0]),
        watched(&watch_only_copy(&wallet)?.0)
    );
    Ok(())
}

/// The same on a wallet with more checkpoints than a copy keeps, after a scan that found a
/// payment and no new block, as most polls do: the scan's update grows from the copy's sparser
/// chain, and the copy, which agrees with the wallet on the recent checkpoints, is taken again.
#[tokio::test]
async fn a_copy_of_a_long_chain_is_taken_again_after_a_scan_with_no_new_block() -> anyhow::Result<()>
{
    let (_mem, mut wallet) = wallet_on_a_long_chain()?;
    let tip = wallet.latest_checkpoint().block_id();
    let payment = paying(funding(2), &[address(&wallet, 1)]);
    let scan = wallet.prepare_sync()?;
    let update = confirming(&scan.copies[0], tip, &[&payment], &[(EXTERNAL, 1)]);
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    assert_eq!(wallet.apply_sync(scanned)?, SyncApplied::Applied);
    assert_eq!(wallet.latest_checkpoint().block_id(), tip, "no new block");
    assert!(blocks(&wallet).len() > RECENT_CHECKPOINTS + 1);

    let scan = wallet.prepare_sync()?;
    assert!(
        scan.copies[0]
            .tx_graph()
            .get_tx(payment.compute_txid())
            .is_some(),
        "taken again"
    );
    assert_eq!(
        watched(&scan.copies[0]),
        watched(&watch_only_copy(&wallet)?.0)
    );
    Ok(())
}

/// A copy taken again after a scan that replaced the top blocks of a long chain watches what a
/// new copy of the wallet watches, its stale checks compare the same edges and tip, and its
/// floor is a new copy's, so a scan that reads below the checkpoints a new copy keeps is warned
/// about however long the copy was kept.
#[tokio::test]
async fn a_copy_taken_again_after_a_reorg_watches_what_a_new_copy_watches() -> anyhow::Result<()> {
    let (_mem, mut wallet) = wallet_on_a_long_chain()?;
    let tip = wallet.latest_checkpoint().block_id();
    let payment = paying(funding(2), &[address(&wallet, 1)]);
    let scan = wallet.prepare_sync()?;
    let update = confirming(&scan.copies[0], tip, &[&payment], &[(EXTERNAL, 1)]);
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    assert_eq!(wallet.apply_sync(scanned)?, SyncApplied::Applied);

    let scan = wallet.prepare_sync()?;
    let branch = (38..=41).fold(scan.copies[0].latest_checkpoint(), |chain, height| {
        chain.insert(block(height, 2))
    });
    let update = Update {
        chain: Some(branch),
        ..Update::default()
    };
    let scanned = scan.scan(&Passes::one(vec![(0, update)])).await;
    assert_eq!(wallet.apply_sync(scanned)?, SyncApplied::Applied);
    assert_eq!(wallet.latest_checkpoint().block_id(), block(41, 2));

    let scan = wallet.prepare_sync()?;
    assert!(
        scan.copies[0]
            .tx_graph()
            .get_tx(payment.compute_txid())
            .is_some(),
        "taken again"
    );
    let (fresh, floor) = watch_only_copy(&wallet)?;
    assert_eq!(watched(&scan.copies[0]), watched(&fresh));
    let new = Prepared::of(&wallet, &fresh, floor);
    assert_eq!(scan.prepared[0].edges, new.edges);
    assert_eq!(scan.prepared[0].tip, new.tip);
    assert_eq!(scan.prepared[0].floor, new.floor);
    assert!(new.floor.is_some());
    Ok(())
}

/// The copy of an imported key is taken again as the wallet's own is, and then watches what a
/// new copy of that key's wallet watches.
#[tokio::test]
async fn a_copy_of_an_imported_key_taken_again_watches_what_a_new_copy_watches()
-> anyhow::Result<()> {
    let (mut mem, mut wallet) = new_wallet()?;
    wallet.import_private_key(key(7), None)?;
    let imported = wallet.imported_keys()[0].clone();
    mem.anchor_imported_key(&imported)?;
    let mut found = None;
    for height in 1..=2_u8 {
        let payment = paying(funding(height), &[imported.script_pubkey()]);
        let update = confirming(
            &wallet.imported_wallets[0].wallet,
            block(u32::from(height), height),
            &[&payment],
            &[],
        );
        let applied = sync_with(&mut wallet, Passes::one(vec![(1, update)])).await?;
        assert_eq!(applied, SyncApplied::Applied);
        found = Some(payment.compute_txid());
    }

    let scan = wallet.prepare_sync()?;
    let found = found.expect("two syncs");
    assert!(
        scan.copies[1].tx_graph().get_tx(found).is_some(),
        "taken again"
    );
    let (fresh, _) = watch_only_copy(&wallet.imported_wallets[0].wallet)?;
    assert_eq!(watched(&scan.copies[1]), watched(&fresh));
    Ok(())
}

/// Scans with `scan` over `source` and applies the result, which must apply.
async fn cbf_synced(wallet: &mut BMPWallet, scan: super::SyncScan, source: &CBFScanner) {
    let scanned = scan.scan(source).await;
    assert_eq!(
        wallet.apply_sync(scanned).expect("applies"),
        SyncApplied::Applied
    );
}

/// Over compact block filters, a scan whose result applied leaves a copy that the next prepare
/// takes again, and a scan from such a copy finds a payment to an address revealed since, in a
/// new block. The first two copies are new: at genesis a copy watches the wallet's own lookahead.
#[tokio::test]
async fn a_copy_kept_from_a_cbf_scan_is_taken_again_and_finds_a_new_payment() -> anyhow::Result<()>
{
    let _watchdog = testenv::procs::Watchdog::for_test(NODE_TEST_BOUND);
    let mut env = TestEnv::new()?;
    env.mine_blocks(2)?;
    let (_mem, mut wallet) = new_wallet()?;
    let peer = env.p2p_socket_addr().expect("the node listens for peers");
    let source = CBFScanner::new(vec![TrustedPeer::from_socket_addr(peer)]);
    let amount = Amount::from_sat(100_000);
    let mut paid = vec![];
    for index in [0, 1] {
        let to = wallet.peek_address(EXTERNAL, index).address;
        paid.push(env.fund_address(&to, amount)?);
        env.mine_blocks(1)?;
        let scan = wallet.prepare_sync()?;
        cbf_synced(&mut wallet, scan, &source).await;
    }

    let _ = wallet.wallet.reveal_addresses_to(EXTERNAL, 5).count();
    let to = wallet.peek_address(EXTERNAL, 5).address;
    paid.push(env.fund_address(&to, amount)?);
    env.mine_blocks(1)?;
    let scan = wallet.prepare_sync()?;
    assert!(
        scan.copies[0].tx_graph().get_tx(paid[1]).is_some(),
        "the copy of the second scan, taken again"
    );
    assert_eq!(
        watched(&scan.copies[0]),
        watched(&watch_only_copy(&wallet)?.0)
    );
    cbf_synced(&mut wallet, scan, &source).await;
    assert_eq!(wallet.wallet.balance().total(), amount * 3);

    let scan = wallet.prepare_sync()?;
    assert!(
        scan.copies[0].tx_graph().get_tx(paid[2]).is_some(),
        "the copy of the scan that found the payment, taken again"
    );
    Ok(())
}
