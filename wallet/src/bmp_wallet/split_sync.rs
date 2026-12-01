//! A sync in three steps, so that the wallet is held only while the scan's input is copied and
//! while its result is applied, never during the scan: [`BMPWallet::prepare_sync`] under the
//! wallet, [`SyncScan::scan`] without it, [`BMPWallet::apply_sync`] under it again.
//! [`WalletApi::sync_all`] does the same in one call that holds the wallet throughout.

use std::collections::BTreeMap;
use std::mem;

use bdk_wallet::chain::{BlockId, CheckPoint, DescriptorExt as _, DescriptorId};
use bdk_wallet::{KeychainKind, Update, Wallet};

use super::{BMPWallet, WalletApi as _};
use crate::chain_data_source::{self, ScanSource};
use crate::error::{ChainDataSourceError, Result, WalletErrorKind};

/// What a scan needs of the wallet and its imported keys, owned, so that it runs without them.
#[must_use = "a prepared scan does nothing until it is scanned and applied"]
pub struct SyncScan {
    instance: u64,
    prepared: Vec<Prepared>,
    copies: Vec<Wallet>,
}

/// A finished or failed [`SyncScan`], for [`BMPWallet::apply_sync`].
#[must_use = "what a scan found reaches the wallet only through `BMPWallet::apply_sync`"]
pub struct ScannedSync {
    instance: u64,
    prepared: Vec<Prepared>,
    applied: Vec<Vec<Update>>,
    error: Option<ChainDataSourceError>,
    /// The copies, which the scan brought as far as `applied` brings their wallets.
    copies: Vec<Wallet>,
}

/// The copies of the last scan that applied in full, by descriptor id, for the next prepare: a
/// copy kept in step with its wallet needs only what the wallet revealed or recorded since,
/// where a new copy derives every script it watches again. A kept copy holds its wallet's
/// history twice in memory, as a scan's copy did while it ran.
#[derive(Default)]
pub(super) struct KeptCopies(BTreeMap<DescriptorId, KeptCopy>);

struct KeptCopy {
    copy: Wallet,
}

impl KeptCopy {
    /// Whether the copy still agrees with `wallet` on what a scan of it cannot bring up to date:
    /// its lookahead, its recent checkpoints, which a scan starts from (another sync, such as a
    /// held one, may have moved the wallet), and no index revealed past the wallet's. At genesis
    /// both hold no checkpoint above it.
    fn fits(&self, wallet: &Wallet) -> bool {
        let (copy, own) = (self.copy.spk_index(), wallet.spk_index());
        copy.lookahead() == scan_lookahead(wallet)
            && recent_checkpoints(&self.copy).0 == recent_checkpoints(wallet).0
            && copy
                .last_revealed_indices()
                .iter()
                .all(|(kind, index)| own.last_revealed_index(*kind) >= Some(*index))
    }

    /// The copy with the indices `wallet` revealed and the outputs it recorded since, which
    /// derives the scripts of the newly revealed indices only. Its floor is a new copy's: the
    /// copy holds every block its scans brought, but a scan that reads below what a new copy
    /// keeps would read below it on the next new copy, which is what the floor's warning is for.
    fn brought_up_to(mut self, wallet: &Wallet) -> Result<(Wallet, Option<u32>)> {
        // A copy is never persisted: what it staged is dropped, or it would grow with every scan.
        let _ = self.copy.take_staged();
        self.copy.apply_update(Update {
            last_active_indices: wallet.spk_index().last_revealed_indices(),
            ..Update::default()
        })?;
        copy_txouts(&mut self.copy, wallet);
        let _ = self.copy.take_staged();
        Ok((self.copy, recent_checkpoints(wallet).1))
    }
}

/// The state of one wallet when its copy was taken. The scan's updates fit the wallet as long
/// as this still holds.
struct Prepared {
    id: DescriptorId,
    tip: BlockId,
    /// Per derived keychain, the last revealed index plus the copy's lookahead. The scan watches
    /// every index below it, and once an index is revealed this one too, so treating it as the
    /// first index the scan does not watch only makes the check stricter.
    edges: BTreeMap<KeychainKind, u32>,
    /// The lowest height above genesis that the copy kept, when it left older checkpoints of
    /// the wallet out.
    floor: Option<u32>,
}

/// What [`BMPWallet::apply_sync`] did with a scan.
#[must_use]
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncApplied {
    Applied,
    /// Nothing was applied: the wallet changed in a way the scan did not see, so a scan
    /// prepared now is needed.
    Stale(StaleSync),
}

/// Why a scan was not applied.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleSync {
    /// The scan was prepared on another open wallet, such as one closed since.
    OtherWallet,
    /// A wallet's chain moved since the scan was prepared, by another sync, so the scan's chain
    /// could undo what that sync applied.
    ChainMoved,
    /// An address was revealed past the scripts the scan watched. A payment to it in a block the
    /// scan passed would be missed for good, as the next scan starts above that block.
    RevealedPastScan,
}

impl Prepared {
    /// `copy` is the copy of `wallet` that the scan watches with, whose lookahead sets the edge.
    fn of(wallet: &Wallet, copy: &Wallet, floor: Option<u32>) -> Self {
        let index = wallet.spk_index();
        let lookahead = copy.spk_index().lookahead();
        let edges = wallet
            .keychains()
            .filter(|(_, descriptor)| descriptor.has_wildcard())
            .map(|(kind, _)| {
                let revealed = index.last_revealed_index(kind).unwrap_or(0);
                (kind, revealed.saturating_add(lookahead))
            })
            .collect();
        Self {
            id: descriptor_id(wallet),
            tip: wallet.latest_checkpoint().block_id(),
            edges,
            floor,
        }
    }

    fn check(&self, wallet: &Wallet) -> std::result::Result<(), StaleSync> {
        if wallet.latest_checkpoint().block_id() != self.tip {
            return Err(StaleSync::ChainMoved);
        }
        let index = wallet.spk_index();
        let revealed_past = self.edges.iter().any(|(&kind, &edge)| {
            index
                .last_revealed_index(kind)
                .is_some_and(|revealed| revealed >= edge)
        });
        if revealed_past {
            return Err(StaleSync::RevealedPastScan);
        }
        Ok(())
    }
}

fn descriptor_id(wallet: &Wallet) -> DescriptorId {
    wallet
        .public_descriptor(KeychainKind::External)
        .descriptor_id()
}

/// The most recent checkpoints above genesis that a copy keeps. A wallet that synced from
/// genesis holds a checkpoint per block, so copying them all would make the copy grow with the
/// chain. `bdk_kyoto` starts the one scan of all wallets at the lowest of their starts, and
/// a wallet's start is its 8th checkpoint from the tip, 7 below it, for a reorg
/// (`walk_back_max_reorg`, its private `IMPOSSIBLE_REORG_DEPTH` of 7). A scan thus stays inside
/// these checkpoints only while every wallet in it is near its tip: a wallet that is behind,
/// such as a key imported at genesis, makes it start lower and read every block from there,
/// which is correct, as the update still connects. A `bdk_kyoto` that walks back further than
/// this also stays correct, but then every scan of a copy starts at its genesis, and a mainnet
/// poll fetches and matches the filters of every block from block 0, hours instead of seconds.
/// `apply_sync` warns about a scan that read below the copies, so check this depth when
/// `bdk_kyoto` is upgraded and when that warning shows.
#[doc(hidden)]
pub const RECENT_CHECKPOINTS: usize = 16;

/// The scripts past the last revealed index that a copy above genesis watches at least, more than
/// the wallet's own lookahead. A scan is stale once an index at or past its edge is revealed
/// during it, and each trade setup a counterparty starts and aborts reserves up to six external
/// addresses (a seller with a Redirect reserve: the trade key, four addresses and the reserve's),
/// so the margin makes a stale scan take about 40 aborted setups instead of about 8.
/// A copy built anew derives every script it watches, so the margin costs held time whenever one
/// is built: in one measurement of the prepare alone, about 190 ms in a debug build (51 ms at a
/// lookahead of 50, 243 ms at 250) and 23 ms in a release build (5 ms and 28 ms). A copy kept
/// from the last scan that applied derives only the scripts of the indices revealed since (about
/// 1.2 ms per prepare in a debug build, 0.15 ms in a release build), so the margin costs that
/// only after a start, a stale or failed scan, a held sync or a key import. It applies to every
/// copy, not only after a stale result: a copy that widened only then would let about 8 aborted
/// setups make the first scan of each sync stale.
const SCAN_LOOKAHEAD: u32 = 250;

/// The lookahead of the copy of `wallet`. At genesis it stays the wallet's own, as the recovery
/// loop tells a restore by its lookahead (`chain_data_source::is_recovering`), and a copy must be
/// recovering exactly when its wallet is. A first scan from genesis needs no margin: trades wait
/// for the first sync, and the receive address cycles through `STOP_GAP` unused ones.
fn scan_lookahead(wallet: &Wallet) -> u32 {
    let own = wallet.spk_index().lookahead();
    if wallet.latest_checkpoint().height() == 0 {
        own
    } else {
        own.max(SCAN_LOOKAHEAD)
    }
}

/// The `RECENT_CHECKPOINTS` blocks above genesis that a copy of `wallet` keeps, from the tip
/// down, and the lowest of them when the wallet holds more ([`Prepared::floor`]).
fn recent_checkpoints(wallet: &Wallet) -> (Vec<BlockId>, Option<u32>) {
    let mut recent: Vec<BlockId> = wallet
        .latest_checkpoint()
        .iter()
        .map(|checkpoint| checkpoint.block_id())
        .filter(|block| block.height > 0)
        .take(RECENT_CHECKPOINTS + 1)
        .collect();
    // One more than the copy keeps tells whether it leaves any out.
    let floor = if recent.len() > RECENT_CHECKPOINTS {
        recent.pop();
        recent.last().map(|block| block.height)
    } else {
        None
    };
    (recent, floor)
}

/// A watch-only wallet with what a scan reads of `wallet`: its descriptors, network, revealed
/// indices and recent checkpoints, as `bdk_kyoto` copies them, a lookahead of at least
/// [`SCAN_LOOKAHEAD`] above genesis, and the outputs its index holds, without which a spend that
/// pays nothing back to the wallet would not be relevant to the scan. An update scanned from the
/// copy's sparser chain still connects to the wallet's, as both agree on the recent checkpoints.
/// Also returns the lowest height above genesis the copy kept, when it left older checkpoints of
/// the wallet out.
fn watch_only_copy(wallet: &Wallet) -> Result<(Wallet, Option<u32>)> {
    let external = wallet.public_descriptor(KeychainKind::External).clone();
    let internal = wallet
        .keychains()
        .find(|(kind, _)| *kind == KeychainKind::Internal)
        .map(|(_, descriptor)| descriptor.clone());
    let params = match internal {
        Some(internal) => Wallet::create(external, internal),
        None => Wallet::create_single(external),
    };
    let index = wallet.spk_index();
    let mut copy = params
        .network(wallet.network())
        .lookahead(scan_lookahead(wallet))
        .create_wallet_no_persist()?;
    let (mut recent, floor) = recent_checkpoints(wallet);
    recent.reverse();
    // From the copy's own genesis, which is the network's, as the wallet's is.
    let chain = recent
        .into_iter()
        .try_fold(copy.latest_checkpoint(), CheckPoint::push)
        .unwrap_or_else(|_| wallet.latest_checkpoint());
    copy.apply_update(Update {
        last_active_indices: index.last_revealed_indices(),
        chain: Some(chain),
        ..Update::default()
    })?;
    copy_txouts(&mut copy, wallet);
    Ok((copy, floor))
}

/// Gives `copy` the outputs the index of `wallet` holds. `insert_txout` is meant for outputs a
/// wallet does not own, as its graph then counts them as floating. Here they only feed the index
/// the scan clones, to make a spend of them relevant: the copy's own balance and coins are not
/// meaningful, and nothing reads them. An output the copy's index holds already is skipped: a
/// kept copy holds nearly all of them, so its prepare clones only the new ones, though it still
/// walks every output of the wallet once.
fn copy_txouts(copy: &mut Wallet, wallet: &Wallet) {
    for (_, (outpoint, txout)) in wallet.spk_index().txouts() {
        if copy.spk_index().txout(outpoint).is_none() {
            copy.insert_txout(outpoint, txout.clone());
        }
    }
}

impl ScannedSync {
    /// The scan's error, if it failed, for the caller's own log and count of failed scans:
    /// [`BMPWallet::apply_sync`] returns it only when the result applies, not when it is stale.
    pub const fn error(&self) -> Option<&ChainDataSourceError> {
        self.error.as_ref()
    }

    /// Whether an update holds a block below the checkpoints that every copy kept, which a scan
    /// reads only when it walks back further than they reach. A copy that kept its wallet's
    /// whole chain lets the scan start lower by right, and then this is false.
    fn read_below_copies(&self) -> bool {
        // `None` orders first, so one copy that kept its whole chain gives no floor.
        let Some(floor) = self
            .prepared
            .iter()
            .map(|prepared| prepared.floor)
            .min()
            .flatten()
        else {
            return false;
        };
        self.applied
            .iter()
            .flatten()
            .filter_map(|update| update.chain.as_ref())
            .any(|chain| chain.range(1..floor).next().is_some())
    }
}

impl SyncScan {
    /// Scans the copies, without the wallet. A failed scan keeps what its finished passes
    /// applied, as [`WalletApi::sync_all`](super::WalletApi::sync_all) keeps it.
    pub async fn scan(self, source: &(impl ScanSource + Sync)) -> ScannedSync {
        let Self {
            instance,
            prepared,
            mut copies,
        } = self;
        let (applied, result) = source.scan(copies.iter_mut().collect()).await;
        ScannedSync {
            instance,
            prepared,
            applied,
            error: result.err(),
            copies,
        }
    }
}

impl BMPWallet {
    /// Copies what a sync scan reads of the wallet and of each imported key's wallet. The copy
    /// is scanned by [`SyncScan::scan`] without the wallet and applied by [`Self::apply_sync`].
    /// The copy of the last scan that applied in full is taken again while it fits the wallet,
    /// else a new one is built.
    ///
    /// # Errors
    /// If a copy cannot be built from the wallet's own descriptors and chain.
    pub fn prepare_sync(&mut self) -> Result<SyncScan> {
        let mut kept = mem::take(&mut self.kept_copies.0);
        let wallets = self.graph_wallets();
        let mut prepared = Vec::with_capacity(wallets.len());
        let mut copies = Vec::with_capacity(wallets.len());
        for wallet in wallets {
            let (copy, floor) = match kept.remove(&descriptor_id(wallet)) {
                Some(kept) if kept.fits(wallet) => kept.brought_up_to(wallet)?,
                _ => watch_only_copy(wallet)?,
            };
            prepared.push(Prepared::of(wallet, &copy, floor));
            copies.push(copy);
        }
        Ok(SyncScan {
            instance: self.instance,
            prepared,
            copies,
        })
    }

    /// Applies a scan prepared by [`Self::prepare_sync`] on this wallet, or applies nothing and
    /// returns [`SyncApplied::Stale`] when the wallet changed in a way the scan did not see.
    ///
    /// Updates go to the wallets by descriptor id. A key imported since the scan was prepared
    /// keeps its own state and is scanned from its own checkpoint by the next sync. When a failed
    /// scan is stale too, its error is logged at info, as the result carries only the stale
    /// reason; [`ScannedSync::error`] gives it to a caller that counts failed scans.
    ///
    /// # Errors
    /// The scan's own error, after what its finished passes found was applied and saved; a
    /// failure to apply or save; or, with nothing applied, a scan result that does not hold the
    /// updates of every wallet it scanned (a faulty [`ScanSource`]).
    pub fn apply_sync(&mut self, scanned: ScannedSync) -> Result<SyncApplied> {
        if scanned.applied.len() != scanned.prepared.len() {
            return Err(ChainDataSourceError::WalletCount {
                prepared: scanned.prepared.len(),
                scanned: scanned.applied.len(),
            }
            .into());
        }
        // Stale or not, the next scan will read as far down, unless it was the repair of a
        // reorganization deeper than the copies, which the scan logged.
        if scanned.read_below_copies() {
            tracing::warn!(
                "A sync scan read below the checkpoints of every copy; unless it repaired a deep \
                 reorganization, check RECENT_CHECKPOINTS against how far bdk_kyoto walks back."
            );
        }
        let wallets = self.graph_wallets();
        let positions: BTreeMap<DescriptorId, usize> = wallets
            .iter()
            .enumerate()
            .map(|(position, wallet)| (descriptor_id(wallet), position))
            .collect();
        let stale = (scanned.instance != self.instance)
            .then_some(StaleSync::OtherWallet)
            .or_else(|| {
                scanned.prepared.iter().find_map(|prepared| {
                    let &position = positions.get(&prepared.id)?;
                    prepared.check(wallets[position]).err()
                })
            });
        if let Some(stale) = stale {
            if let Some(error) = &scanned.error {
                tracing::info!(?stale, "A failed sync scan is stale too: {error}");
            }
            return Ok(SyncApplied::Stale(stale));
        }
        let ScannedSync {
            prepared,
            applied,
            error,
            copies,
            ..
        } = scanned;
        for (prepared, updates) in prepared.iter().zip(applied) {
            let Some(&position) = positions.get(&prepared.id) else {
                continue;
            };
            let wallet = match position.checked_sub(1) {
                None => &mut *self.wallet,
                Some(imported) => &mut *self.imported_wallets[imported].wallet,
            };
            for update in updates {
                wallet.apply_update(update)?;
            }
        }
        self.copy_imported_txouts();
        self.persist()?;
        // Before the error, unlike `sync_all`, which returns at its error. It never ends a
        // recovery early: a restore's chain stays at genesis until the last pass of its recovery
        // is applied, and the reset does nothing at genesis. Once that pass is applied and saved
        // the reset is due, whatever error came with it.
        self.end_restore_lookahead();
        if let Some(error) = error {
            return Err(error.into());
        }
        // Only now does each copy hold what its wallet holds: the scan applied to it exactly
        // what was applied here.
        self.kept_copies.0 = prepared
            .into_iter()
            .zip(copies)
            .filter(|(prepared, _)| positions.contains_key(&prepared.id))
            .map(|(prepared, copy)| (prepared.id, KeptCopy { copy }))
            .collect();
        Ok(SyncApplied::Applied)
    }

    /// Whether the wallet was restored from seed words and its recovery scan was not applied
    /// yet. Until then it hands out addresses from index 0, which the original wallet may have
    /// used, and it has seen neither its coins nor their spends. A new wallet reopened before
    /// its first sync counts too, as it is loaded with the restore lookahead.
    ///
    /// It is derived from the main wallet, not recorded: it holds while the recovery keeps the
    /// chain at genesis, which it does until its last pass, and the recovery loop decides by the
    /// same predicate. Imported keys are not covered. A wallet that never syncs, as without a
    /// chain data source, counts as recovering from its first reload on, as it is then loaded with
    /// the restore lookahead.
    ///
    /// It protects the uses that call [`Self::ensure_not_recovering`]: [`Self::next_address`]
    /// and the reservation of a trade's address or key refuse inside the wallet, and the callers
    /// of `build_tx` that select coins for a payment or a trade's funding refuse before they
    /// build. A defensive step is never refused: a CPFP child and a reclaim select their own
    /// coins and reveal their change through `bdk_wallet` directly, and access to the
    /// `PersistedWallet` through `DerefMut` bypasses the gate.
    pub fn is_recovering(&self) -> bool {
        chain_data_source::is_recovering(&self.wallet)
    }

    /// Refuses while [`Self::is_recovering`], for every use that hands out an address or
    /// selects coins, defensive steps excepted (see [`Self::is_recovering`]).
    ///
    /// # Errors
    /// [`WalletErrorKind::Recovering`] while the wallet is recovering.
    pub fn ensure_not_recovering(&self) -> Result<()> {
        if self.is_recovering() {
            return Err(WalletErrorKind::Recovering);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
