use std::collections::BTreeMap;

use bdk_kyoto::{HashCheckpoint, ScanType};
use bdk_wallet::chain::DescriptorExt as _;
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

#[expect(clippy::cast_possible_truncation, reason = "STOP_GAP is 50")]
const GAP: u32 = STOP_GAP as u32;

impl ChainDataSource for CBFScanner {
    /// Syncs `wallets` over compact block filters.
    ///
    /// A wallet restored from seed words (its lookahead exceeds `STOP_GAP`, see
    /// [`BMPWallet::restore`]) whose chain is still at genesis gets a recovery scan from genesis.
    /// A scan watches the revealed scripts plus the lookahead and never revisits blocks it
    /// passed, so a used address beyond them would be missed for good. The scan is therefore
    /// repeated from genesis, past the highest used index, while it finds a used index fewer
    /// than `STOP_GAP` scripts before its edge. Between passes only the found indices are
    /// revealed and the chain stays at genesis, so a pass that fails leaves the recovery to the
    /// next sync, also after a restart. Any other wallet is synced from its own checkpoint,
    /// which for a wallet at genesis is the same scan as a recovery: a new wallet only hands out
    /// revealed addresses, and an imported key has a single script, so neither needs a repeat.
    ///
    /// [`BMPWallet::restore`]: crate::bmp_wallet::BMPWallet::restore
    async fn sync(
        &self,
        wallets: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError> {
        let mut wallets = wallets
            .into_iter()
            .map(|w| &mut **w)
            .collect::<Vec<&mut Wallet>>();
        let mut recovery = Recovery::start(&wallets);
        loop {
            let updates = scan_once(self, &wallets, recovery.scans(&wallets)).await?;
            if recovery.apply(&mut wallets, updates)? {
                return Ok(());
            }
        }
    }
}

const KEYCHAINS: [KeychainKind; 2] = [KeychainKind::External, KeychainKind::Internal];

/// The recovery scans of one sync.
struct Recovery {
    /// The genesis checkpoint of each wallet that still needs a pass from genesis.
    recovering: Vec<Option<HashCheckpoint>>,
}

impl Recovery {
    fn start(wallets: &[&mut Wallet]) -> Self {
        let recovering = wallets
            .iter()
            .map(|w| {
                let tip = w.latest_checkpoint();
                // Only a restore has a lookahead beyond `STOP_GAP` (`RESTORE_LOOKAHEAD`).
                (tip.height() == 0 && w.spk_index().lookahead() > GAP)
                    .then(|| HashCheckpoint::new(0, tip.hash()))
            })
            .collect();
        Self { recovering }
    }

    fn scans(&self, wallets: &[&mut Wallet]) -> Vec<ScanType> {
        wallets
            .iter()
            .zip(&self.recovering)
            .map(|(w, genesis)| {
                genesis.map_or(ScanType::Sync, |checkpoint| ScanType::Recovery {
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
            if self.recovering[index].is_some() && needs_another_pass(wallet, &update) {
                // The next pass watches past what this one found. Until the last pass, the
                // chain stays at genesis, so that the recovery resumes if a pass fails.
                wallet.apply_update(Update {
                    last_active_indices: update.last_active_indices,
                    ..Update::default()
                })?;
            } else {
                wallet.apply_update(update)?;
                self.recovering[index] = None;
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

    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::bitcoin::{
        Amount, BlockHash, Network, OutPoint, Transaction, TxIn, TxOut, Txid, absolute, transaction,
    };
    use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxUpdate};
    use bdk_wallet::test_utils::get_test_tr_single_sig_xprv_and_change_desc;
    use bdk_wallet::{KeychainKind, Update, Wallet};

    use super::{GAP, Recovery};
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
        matches!(
            recovery.scans(wallets)[index],
            bdk_kyoto::ScanType::Recovery { .. }
        )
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

        let mut recovery = Recovery::start(&wallets);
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

        let mut recovery = Recovery::start(&wallets);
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
                let mut recovery = Recovery::start(&wallets);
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
        let mut recovery = Recovery::start(&wallets);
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
        let mut recovery = Recovery::start(&wallets);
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
}
