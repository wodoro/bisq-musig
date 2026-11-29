use std::collections::BTreeMap;

use bdk_kyoto::{HashCheckpoint, ScanType};
use bdk_wallet::bitcoin::Network;
use bdk_wallet::chain::DescriptorExt as _;
use bdk_wallet::miniscript::Descriptor;
use bdk_wallet::{KeychainKind, PersistedWallet, Update, Wallet};
use chain::CBFScanner;

use crate::bmp_wallet::STOP_GAP;
use crate::error::ChainDataSourceError;
use crate::persisted::BMPWalletPersister;

#[trait_variant::make(Send)]
pub trait ChainDataSource {
    async fn sync(
        &self,
        _persister: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError>;
}

/// A chain source that scans watch-only copies of the wallets, so that the scan runs without
/// access to the wallets themselves (see [`BMPWallet::prepare_sync`]).
///
/// [`BMPWallet::prepare_sync`]: crate::bmp_wallet::BMPWallet::prepare_sync
#[trait_variant::make(Send)]
pub trait ScanSource {
    /// Scans `wallets` as [`ChainDataSource::sync`] syncs them. Returns, per wallet in order, the
    /// updates the scan applied to it, those of the passes finished before a failure included,
    /// and how the scan ended.
    async fn scan(
        &self,
        wallets: Vec<&mut Wallet>,
    ) -> (Vec<Vec<Update>>, Result<(), ChainDataSourceError>);
}

/// One compact block filter pass over all wallets of a sync.
#[trait_variant::make(Send)]
pub(crate) trait ScanPass {
    /// Scans `wallets`, each with its scan type, and returns the updates by wallet index.
    async fn scan_once(
        &self,
        wallets: &[&mut Wallet],
        scans: Vec<ScanType>,
    ) -> Result<Vec<(usize, Update)>, ChainDataSourceError>;
}

#[expect(clippy::cast_possible_truncation, reason = "STOP_GAP is 50")]
const GAP: u32 = STOP_GAP as u32;

/// The block after which the scan of a wallet at genesis starts on `network`, if the wallet has
/// taproot descriptors only: on mainnet the block before Taproot activated. None on the other
/// networks.
///
/// A payment to a taproot script before then was anyone-can-spend, so a wallet whose keys were
/// made after activation holds nothing from earlier blocks. A wallet restored or imported from
/// keys paid before activation would miss such an output, even one still unspent at activation
/// and so protected since.
///
/// The scan trusts this hardcoded checkpoint as a later sync trusts the wallet's own: `bip157`
/// checks each header after a checkpoint against its own difficulty bits, and the bits against
/// the retarget rule only from the first retarget whose period starts above the checkpoint: from
/// the floor 709631, headers 709632 to 711647 are checked against their own bits only, and the
/// retarget rule applies from 711648 (`compute_next_work_required` in bip157 0.6.3
/// `chain/graph.rs`).
pub fn taproot_floor(network: Network) -> Option<HashCheckpoint> {
    (network == Network::Bitcoin).then(HashCheckpoint::taproot_activation)
}

impl ChainDataSource for CBFScanner {
    /// Syncs `wallets` over compact block filters.
    ///
    /// A wallet restored from seed words (its lookahead exceeds `STOP_GAP`, see
    /// [`BMPWallet::restore`]) whose chain is still at genesis gets a recovery scan from genesis,
    /// or from the [`taproot_floor`] if it has one. A scan watches the revealed scripts plus the
    /// lookahead and never revisits blocks it passed, so a used address beyond them would be
    /// missed for good. The scan is therefore repeated from the same start, past the highest used
    /// index, while it finds a used index fewer than `STOP_GAP` scripts before its edge. Between
    /// passes only the found indices are revealed and the chain stays at genesis, so a pass that
    /// fails leaves the recovery to the next sync, also after a restart. Any other wallet is
    /// synced from its own checkpoint, which for a wallet at genesis is the same scan as a
    /// recovery: a new wallet only hands out revealed addresses, and an imported key has a single
    /// script, so neither needs a repeat. One at genesis with a floor is scanned from the floor
    /// once, with the scripts a sync watches.
    ///
    /// [`BMPWallet::restore`]: crate::bmp_wallet::BMPWallet::restore
    async fn sync(
        &self,
        wallets: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError> {
        sync_from(self, unpersisted(wallets), taproot_floor).await
    }
}

impl ScanSource for CBFScanner {
    async fn scan(
        &self,
        wallets: Vec<&mut Wallet>,
    ) -> (Vec<Vec<Update>>, Result<(), ChainDataSourceError>) {
        scan_recorded(self, wallets, taproot_floor).await
    }
}

/// A [`CBFScanner`] whose wallets at genesis start after `floor` instead of the network's
/// [`taproot_floor`], so that a test can place the floor on regtest.
///
/// Tests only: a floor above a wallet's first funding hides those funds, and no later sync looks
/// below it once the wallet's chain has left genesis.
#[doc(hidden)]
pub struct FlooredScanner {
    scanner: CBFScanner,
    floor: HashCheckpoint,
}

impl FlooredScanner {
    pub const fn new(scanner: CBFScanner, floor: HashCheckpoint) -> Self {
        Self { scanner, floor }
    }
}

impl ChainDataSource for FlooredScanner {
    async fn sync(
        &self,
        wallets: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError> {
        let floor = self.floor;
        sync_from(&self.scanner, unpersisted(wallets), |_| Some(floor)).await
    }
}

impl ScanSource for FlooredScanner {
    async fn scan(
        &self,
        wallets: Vec<&mut Wallet>,
    ) -> (Vec<Vec<Update>>, Result<(), ChainDataSourceError>) {
        let floor = self.floor;
        scan_recorded(&self.scanner, wallets, |_| Some(floor)).await
    }
}

fn unpersisted<P: BMPWalletPersister>(wallets: Vec<&mut PersistedWallet<P>>) -> Vec<&mut Wallet> {
    wallets.into_iter().map(|w| &mut **w).collect()
}

/// The sync of [`CBFScanner`], with all-taproot wallets at genesis starting after the `floor` of
/// their network.
async fn sync_from(
    scanner: &impl ScanPass,
    mut wallets: Vec<&mut Wallet>,
    floor: impl Fn(Network) -> Option<HashCheckpoint>,
) -> Result<(), ChainDataSourceError> {
    let mut recovery = Recovery::start(&wallets, floor);
    run_passes(scanner, &mut wallets, &mut recovery).await
}

/// [`sync_from`], which also returns the updates it applied to each wallet, in order.
pub(crate) async fn scan_recorded(
    scanner: &impl ScanPass,
    mut wallets: Vec<&mut Wallet>,
    floor: impl Fn(Network) -> Option<HashCheckpoint>,
) -> (Vec<Vec<Update>>, Result<(), ChainDataSourceError>) {
    let mut recovery = Recovery::start(&wallets, floor);
    recovery.applied = Some(vec![Vec::new(); wallets.len()]);
    let result = run_passes(scanner, &mut wallets, &mut recovery).await;
    (recovery.applied.unwrap_or_default(), result)
}

async fn run_passes(
    scanner: &impl ScanPass,
    wallets: &mut [&mut Wallet],
    recovery: &mut Recovery,
) -> Result<(), ChainDataSourceError> {
    loop {
        let updates = scanner.scan_once(wallets, recovery.scans(wallets)).await?;
        if recovery.apply(wallets, updates)? {
            return Ok(());
        }
    }
}

const KEYCHAINS: [KeychainKind; 2] = [KeychainKind::External, KeychainKind::Internal];

/// The recovery scans of one sync.
struct Recovery {
    /// The floor of each wallet's network: where it starts instead of genesis if it is an
    /// all-taproot wallet at genesis.
    floors: Vec<Option<HashCheckpoint>>,
    /// The start of each restored wallet that still needs a pass: its floor, else genesis.
    recovering: Vec<Option<HashCheckpoint>>,
    /// If recorded, the updates applied to each wallet, in order.
    applied: Option<Vec<Vec<Update>>>,
}

impl Recovery {
    fn start(wallets: &[&mut Wallet], floor: impl Fn(Network) -> Option<HashCheckpoint>) -> Self {
        let floors: Vec<_> = wallets.iter().map(|w| floor(w.network())).collect();
        let recovering = wallets
            .iter()
            .zip(&floors)
            .map(|(w, &floor)| {
                is_recovering(w).then(|| {
                    let genesis = w.latest_checkpoint().hash();
                    floor_of(w, floor).unwrap_or_else(|| HashCheckpoint::new(0, genesis))
                })
            })
            .collect();
        Self {
            floors,
            recovering,
            applied: None,
        }
    }

    /// A recovery scan watches the first `used_script_index` scripts past the revealed ones, as
    /// a sync does for its lookahead (`peek_scripts` in `bdk_kyoto`), so a wallet that only
    /// starts at its floor is scanned like a sync, from the floor.
    fn scans(&self, wallets: &[&mut Wallet]) -> Vec<ScanType> {
        wallets
            .iter()
            .zip(self.recovering.iter().zip(&self.floors))
            .map(|(w, (recovering, &floor))| {
                let start = recovering.or_else(|| floor_of(w, floor));
                start.map_or(ScanType::Sync, |checkpoint| ScanType::Recovery {
                    used_script_index: w.spk_index().lookahead(),
                    checkpoint,
                })
            })
            .collect()
    }

    /// Applies the updates of one pass, by wallet index, and returns whether the sync is done.
    fn apply(
        &mut self,
        wallets: &mut [&mut Wallet],
        updates: Vec<(usize, Update)>,
    ) -> Result<bool, ChainDataSourceError> {
        let mut has_update = vec![false; wallets.len()];
        for (index, update) in updates {
            let wallet = wallets
                .get_mut(index)
                .ok_or(ChainDataSourceError::MissingWallet { index })?;
            has_update[index] = true;
            let update = if self.recovering[index].is_some() && needs_another_pass(wallet, &update)
            {
                // The next pass watches past what this one found. Until the last pass, the
                // chain stays at genesis, so that the recovery resumes if a pass fails, and the
                // wallet counts as recovering (`is_recovering`, the restore gate).
                Update {
                    last_active_indices: update.last_active_indices,
                    ..Update::default()
                }
            } else {
                self.recovering[index] = None;
                update
            };
            // Recorded only once applied, so that an update the scan failed on is never replayed.
            let recorded = self.applied.is_some().then(|| update.clone());
            wallet.apply_update(update)?;
            if let Some((update, applied)) = recorded.zip(self.applied.as_mut()) {
                applied[index].push(update);
            }
        }
        for (genesis, has_update) in self.recovering.iter_mut().zip(has_update) {
            if !has_update {
                *genesis = None;
            }
        }
        Ok(self.recovering.iter().all(Option::is_none))
    }
}

/// Whether `wallet` is a restore whose recovery has not finished: only a restore has a lookahead
/// beyond `STOP_GAP` (`RESTORE_LOOKAHEAD`, which a new wallet reopened before its first sync gets
/// too), and its chain stays at genesis until the last pass of its recovery. The recovery loop
/// and the restore gate (`BMPWallet::is_recovering`) both decide by it.
pub(crate) fn is_recovering(wallet: &Wallet) -> bool {
    wallet.latest_checkpoint().height() == 0 && wallet.spk_index().lookahead() > GAP
}

/// `floor` for a wallet still at genesis whose descriptors are all taproot. A wallet with
/// another descriptor may hold funds from before Taproot activated, so it starts at genesis.
fn floor_of(wallet: &Wallet, floor: Option<HashCheckpoint>) -> Option<HashCheckpoint> {
    floor.filter(|_| {
        wallet.latest_checkpoint().height() == 0
            && wallet
                .keychains()
                .all(|(_, descriptor)| matches!(descriptor, Descriptor::Tr(_)))
    })
}

/// Whether `update`, a recovery pass of `wallet`, found a used index fewer than `STOP_GAP`
/// scripts before the edge the pass watched, so that a further used index may lie beyond it.
/// The edge grows by more than `STOP_GAP` with each repeat, since the lookahead exceeds it.
fn needs_another_pass(wallet: &Wallet, update: &Update) -> bool {
    let index = wallet.spk_index();
    KEYCHAINS.iter().any(|kind| {
        update.last_active_indices.get(kind).is_some_and(|&used| {
            let edge = index
                .last_revealed_index(*kind)
                .unwrap_or(0)
                .saturating_add(index.lookahead());
            used.saturating_add(GAP) >= edge
        })
    })
}

impl ScanPass for CBFScanner {
    async fn scan_once(
        &self,
        wallets: &[&mut Wallet],
        scans: Vec<ScanType>,
    ) -> Result<Vec<(usize, Update)>, ChainDataSourceError> {
        scan_once(self, wallets, scans).await
    }
}

/// One compact block filter scan of all `wallets`, each with its scan type. Returns the
/// updates by wallet index.
async fn scan_once(
    scanner: &CBFScanner,
    wallets: &[&mut Wallet],
    scans: Vec<ScanType>,
) -> Result<Vec<(usize, Update)>, ChainDataSourceError> {
    let network = wallets[0].network();
    let wallet_iter = wallets
        .iter()
        .zip(scans)
        .map(|(w, scan)| (&**w, scan))
        .collect::<Vec<_>>();

    let descriptors_map = wallets
        .iter()
        .enumerate()
        .map(|(idx, w)| {
            let key = w.public_descriptor(KeychainKind::External).descriptor_id();
            (key, idx)
        })
        .collect::<BTreeMap<_, _>>();

    scanner
        .sync_cbf(network, wallet_iter)
        .await?
        .into_iter()
        .map(|(descriptor, update)| {
            descriptors_map
                .get(&descriptor)
                .map(|&idx| (idx, update))
                .ok_or(ChainDataSourceError::UnknownDescriptor { descriptor })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bdk_kyoto::{HashCheckpoint, ScanType};
    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::bitcoin::{
        Amount, BlockHash, Network, OutPoint, Transaction, TxIn, TxOut, Txid, absolute, transaction,
    };
    use bdk_wallet::chain::{BlockId, CheckPoint, ConfirmationBlockTime, TxUpdate};
    use bdk_wallet::test_utils::{
        get_test_tr_single_sig, get_test_tr_single_sig_xprv_and_change_desc,
        get_test_wpkh_and_change_desc,
    };
    use bdk_wallet::{KeychainKind, Update, Wallet};

    use super::{GAP, Recovery, taproot_floor};
    use crate::bmp_wallet::RESTORE_LOOKAHEAD;

    fn wallet_with_lookahead(lookahead: u32) -> Wallet {
        let (descriptor, change) = get_test_tr_single_sig_xprv_and_change_desc();
        Wallet::create(descriptor.to_owned(), change.to_owned())
            .network(Network::Regtest)
            .lookahead(lookahead)
            .create_wallet_no_persist()
            .unwrap()
    }

    fn restored_wallet() -> Wallet {
        wallet_with_lookahead(RESTORE_LOOKAHEAD)
    }

    /// What a scan of `wallet` reports when it finds a payment of 1 BTC to each of `used` on
    /// `kind`, confirmed in block 1, with the chain up to block 1.
    fn pass_finding(wallet: &Wallet, kind: KeychainKind, used: &[u32]) -> Update {
        let block = BlockId {
            height: 1,
            hash: BlockHash::from_byte_array([1; 32]),
        };
        let mut tx_update = TxUpdate::default();
        for (&index, vout) in used.iter().zip(0..) {
            let tx = Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::all_zeros(), vout),
                    ..TxIn::default()
                }],
                output: vec![TxOut {
                    value: Amount::ONE_BTC,
                    script_pubkey: wallet.peek_address(kind, index).script_pubkey(),
                }],
            };
            let anchor = ConfirmationBlockTime {
                block_id: block,
                confirmation_time: 1,
            };
            tx_update.anchors.insert((anchor, tx.compute_txid()));
            tx_update.txs.push(Arc::new(tx));
        }
        Update {
            last_active_indices: used.iter().max().map(|&i| (kind, i)).into_iter().collect(),
            tx_update,
            chain: Some(wallet.latest_checkpoint().insert(block)),
        }
    }

    fn is_recovery(recovery: &Recovery, wallets: &[&mut Wallet], index: usize) -> bool {
        matches!(recovery.scans(wallets)[index], ScanType::Recovery { .. })
    }

    /// A pass that finds a used index near its edge is repeated, and until then only reveals
    /// what it found: the chain stays at genesis. So when the repeat fails (a peer drops), the
    /// next sync, which starts a new recovery, still scans from genesis and finds the funds
    /// past the first edge.
    #[test]
    fn a_failed_repeat_leaves_the_recovery_to_the_next_sync() {
        let mut wallet = restored_wallet();
        let near_edge = RESTORE_LOOKAHEAD - 10;
        let far = RESTORE_LOOKAHEAD + 30;
        let mut wallets = vec![&mut wallet];

        let mut recovery = Recovery::start(&wallets, |_| None);
        assert!(is_recovery(&recovery, &wallets, 0));
        let first = pass_finding(wallets[0], KeychainKind::External, &[3, near_edge]);
        assert!(!recovery.apply(&mut wallets, vec![(0, first)]).unwrap());
        assert_eq!(wallets[0].latest_checkpoint().height(), 0);
        assert_eq!(
            wallets[0].derivation_index(KeychainKind::External),
            Some(near_edge)
        );
        assert!(is_recovery(&recovery, &wallets, 0), "the repeat");

        // The repeat fails, so `sync` returns its error and drops `recovery`.
        drop(recovery);

        let mut recovery = Recovery::start(&wallets, |_| None);
        assert!(is_recovery(&recovery, &wallets, 0), "the next sync");
        let again = pass_finding(wallets[0], KeychainKind::External, &[3, near_edge, far]);
        assert!(recovery.apply(&mut wallets, vec![(0, again)]).unwrap());
        assert_eq!(wallets[0].latest_checkpoint().height(), 1);
        assert_eq!(wallets[0].balance().total(), Amount::ONE_BTC * 3);
        assert_eq!(
            wallets[0].derivation_index(KeychainKind::External),
            Some(far)
        );
    }

    /// The repeat rule at its boundary, on either keychain: a used index `STOP_GAP` scripts
    /// before the edge repeats the pass, one further inside does not.
    #[test]
    fn a_pass_is_repeated_from_stop_gap_before_its_edge() {
        for kind in [KeychainKind::External, KeychainKind::Internal] {
            for (used, repeat) in [
                (RESTORE_LOOKAHEAD - GAP - 1, false),
                (RESTORE_LOOKAHEAD - GAP, true),
            ] {
                let mut wallet = restored_wallet();
                let mut wallets = vec![&mut wallet];
                let mut recovery = Recovery::start(&wallets, |_| None);
                let pass = pass_finding(wallets[0], kind, &[used]);
                let done = recovery.apply(&mut wallets, vec![(0, pass)]).unwrap();
                assert_eq!(done, !repeat, "{kind:?} used {used}");
                assert_eq!(
                    wallets[0].latest_checkpoint().height(),
                    u32::from(!repeat),
                    "{kind:?} used {used}"
                );
            }
        }
    }

    /// A wallet that was not restored is synced, never recovered: it only handed out revealed
    /// addresses, so a used one near the edge of its lookahead needs no second pass.
    #[test]
    fn a_new_wallet_at_genesis_gets_one_pass() {
        let mut wallet = wallet_with_lookahead(GAP);
        let mut wallets = vec![&mut wallet];
        let mut recovery = Recovery::start(&wallets, |_| None);
        assert!(!is_recovery(&recovery, &wallets, 0));
        let pass = pass_finding(wallets[0], KeychainKind::External, &[GAP - 1]);
        assert!(recovery.apply(&mut wallets, vec![(0, pass)]).unwrap());
        assert_eq!(wallets[0].balance().total(), Amount::ONE_BTC);
    }

    /// In one sync, a wallet that needs no repeat takes its update at once, while a restored
    /// wallet next to it is scanned again.
    #[test]
    fn each_wallet_of_a_sync_recovers_on_its_own() {
        let mut restored = restored_wallet();
        let mut other = wallet_with_lookahead(GAP);
        let mut wallets = vec![&mut restored, &mut other];
        let mut recovery = Recovery::start(&wallets, |_| None);
        let near_edge = pass_finding(wallets[0], KeychainKind::External, &[RESTORE_LOOKAHEAD - 1]);
        let other_pass = pass_finding(wallets[1], KeychainKind::External, &[0]);
        let done = recovery
            .apply(&mut wallets, vec![(0, near_edge), (1, other_pass)])
            .unwrap();
        assert!(!done);
        assert!(is_recovery(&recovery, &wallets, 0));
        assert!(!is_recovery(&recovery, &wallets, 1));
        assert_eq!(wallets[1].balance().total(), Amount::ONE_BTC);
        assert_eq!(wallets[0].balance().total(), Amount::ZERO);
    }

    /// A recorded recovery keeps only the updates that applied: one whose chain does not connect
    /// fails the pass and is not recorded, so it is never replayed on the wallet.
    #[test]
    fn a_recorded_recovery_keeps_only_the_updates_that_applied() {
        let mut wallet = wallet_with_lookahead(GAP);
        let block = |height, byte| BlockId {
            height,
            hash: BlockHash::from_byte_array([byte; 32]),
        };
        let synced = wallet
            .latest_checkpoint()
            .insert(block(1, 1))
            .insert(block(2, 2));
        wallet
            .apply_update(Update {
                chain: Some(synced),
                ..Update::default()
            })
            .unwrap();
        let mut wallets = vec![&mut wallet];
        let mut recovery = Recovery::start(&wallets, |_| None);
        recovery.applied = Some(vec![Vec::new()]);
        // Another block 2, with nothing below it to agree on.
        let unconnected = Update {
            chain: Some(CheckPoint::new(block(2, 8))),
            ..Update::default()
        };
        assert!(
            recovery
                .apply(&mut wallets, vec![(0, unconnected)])
                .is_err()
        );
        assert_eq!(recovery.applied.map(|a| a[0].len()), Some(0));
    }

    fn floor() -> HashCheckpoint {
        HashCheckpoint::new(100, BlockHash::from_byte_array([7; 32]))
    }

    /// The used script index and the start of a recovery scan, none for a sync.
    fn scan_start(
        recovery: &Recovery,
        wallets: &[&mut Wallet],
        index: usize,
    ) -> Option<(u32, HashCheckpoint)> {
        match recovery.scans(wallets)[index] {
            ScanType::Recovery {
                used_script_index,
                checkpoint,
            } => Some((used_script_index, checkpoint)),
            ScanType::Sync => None,
        }
    }

    /// RW-33: the block before Taproot activated on mainnet, as `bip157` ships it, and no floor
    /// on any other network.
    #[test]
    fn the_scan_floor_is_the_block_before_taproot_activated_on_mainnet_only() {
        let floor = taproot_floor(Network::Bitcoin).expect("a floor on mainnet");
        assert_eq!(floor.height, 709_631);
        assert_eq!(
            floor.hash.to_string(),
            "000000000000000000013712fc242ee6dd28476d0e9c931c75f83e6974c6bccc"
        );
        for network in [
            Network::Signet,
            Network::Testnet,
            Network::Testnet4,
            Network::Regtest,
        ] {
            assert_eq!(taproot_floor(network), None, "{network}");
        }
    }

    /// A restore starts at the floor instead of genesis, with its restore lookahead, and so does
    /// its repeat.
    #[test]
    fn a_restore_scans_from_the_floor_also_when_repeated() {
        let mut wallet = restored_wallet();
        let mut wallets = vec![&mut wallet];
        let mut recovery = Recovery::start(&wallets, |_| Some(floor()));
        assert_eq!(
            scan_start(&recovery, &wallets, 0),
            Some((RESTORE_LOOKAHEAD, floor()))
        );
        let pass = pass_finding(wallets[0], KeychainKind::External, &[RESTORE_LOOKAHEAD - 1]);
        assert!(!recovery.apply(&mut wallets, vec![(0, pass)]).unwrap());
        assert_eq!(
            scan_start(&recovery, &wallets, 0),
            Some((RESTORE_LOOKAHEAD, floor())),
            "the repeat"
        );
    }

    /// A new wallet at genesis is scanned once from the floor, with its lookahead as a sync
    /// watches it, and is no recovery. Once its chain left genesis it syncs from its own
    /// checkpoint, in the same sync and in the next one, as after a reopen.
    #[test]
    fn a_new_wallet_at_genesis_scans_once_from_the_floor_then_from_its_checkpoint() {
        let mut wallet = wallet_with_lookahead(GAP);
        let mut wallets = vec![&mut wallet];
        let mut recovery = Recovery::start(&wallets, |_| Some(floor()));
        assert_eq!(recovery.recovering, [None]);
        assert_eq!(scan_start(&recovery, &wallets, 0), Some((GAP, floor())));
        let pass = pass_finding(wallets[0], KeychainKind::External, &[GAP - 1]);
        assert!(recovery.apply(&mut wallets, vec![(0, pass)]).unwrap());
        assert_eq!(scan_start(&recovery, &wallets, 0), None);
        let next = Recovery::start(&wallets, |_| Some(floor()));
        assert_eq!(scan_start(&next, &wallets, 0), None, "the next sync");
    }

    /// A wallet with a descriptor that is not taproot may hold funds from before Taproot
    /// activated, so it starts at genesis, whether new or restored.
    #[test]
    fn a_wallet_with_a_non_taproot_descriptor_gets_no_floor() {
        let (descriptor, change) = get_test_wpkh_and_change_desc();
        for lookahead in [GAP, RESTORE_LOOKAHEAD] {
            let mut wallet = Wallet::create(descriptor.to_owned(), change.to_owned())
                .network(Network::Regtest)
                .lookahead(lookahead)
                .create_wallet_no_persist()
                .unwrap();
            let wallets = vec![&mut wallet];
            let recovery = Recovery::start(&wallets, |_| Some(floor()));
            let start = scan_start(&recovery, &wallets, 0).map(|(_, start)| start.height);
            assert_eq!(
                start,
                (lookahead > GAP).then_some(0),
                "lookahead {lookahead}"
            );
        }
    }

    /// Each wallet of a sync starts at the floor of its own network, not of the first wallet's.
    #[test]
    fn each_wallet_of_a_sync_starts_at_the_floor_of_its_network() {
        let (descriptor, change) = get_test_tr_single_sig_xprv_and_change_desc();
        let mut on_signet = Wallet::create(descriptor.to_owned(), change.to_owned())
            .network(Network::Signet)
            .lookahead(GAP)
            .create_wallet_no_persist()
            .unwrap();
        let mut on_regtest = wallet_with_lookahead(GAP);
        let wallets = vec![&mut on_regtest, &mut on_signet];
        let recovery =
            Recovery::start(&wallets, |network| (network == Network::Signet).then(floor));
        assert_eq!(scan_start(&recovery, &wallets, 0), None, "regtest");
        assert_eq!(
            scan_start(&recovery, &wallets, 1),
            Some((GAP, floor())),
            "signet"
        );
    }

    /// An imported key, a wallet with a single taproot descriptor, starts at the floor while at
    /// genesis, beside a main wallet that has left genesis and syncs from its own checkpoint.
    #[test]
    fn an_imported_key_at_genesis_starts_at_the_floor_beside_a_synced_main_wallet() {
        let mut main = wallet_with_lookahead(GAP);
        let synced = pass_finding(&main, KeychainKind::External, &[0]);
        main.apply_update(synced).unwrap();
        let mut imported = Wallet::create_single(get_test_tr_single_sig())
            .network(Network::Regtest)
            .create_wallet_no_persist()
            .unwrap();
        let lookahead = imported.spk_index().lookahead();
        let wallets = vec![&mut main, &mut imported];
        let recovery = Recovery::start(&wallets, |_| Some(floor()));
        assert_eq!(recovery.recovering, [None, None]);
        assert_eq!(scan_start(&recovery, &wallets, 0), None, "main");
        assert_eq!(
            scan_start(&recovery, &wallets, 1),
            Some((lookahead, floor())),
            "imported"
        );
    }
}
