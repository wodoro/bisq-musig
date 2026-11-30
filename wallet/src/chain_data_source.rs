use std::collections::BTreeMap;
use std::time::Instant;

use bdk_kyoto::HashCheckpoint;
use bdk_wallet::bitcoin::{Network, OutPoint, TxOut};
use bdk_wallet::chain::local_chain::CannotConnectError;
use bdk_wallet::chain::{BlockId, CheckPoint, DescriptorExt as _};
use bdk_wallet::miniscript::Descriptor;
use bdk_wallet::{KeychainKind, PersistedWallet, Update, Wallet};
use chain::{BASE_SCAN_INTERVAL, BaseScans, CBFScanner, Cut, SyncError, WalletScan};

use crate::bmp_wallet::{RECENT_CHECKPOINTS, STOP_GAP};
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
    /// Scans `wallets`, each from its start, and returns the updates by wallet index.
    async fn scan_once(
        &self,
        wallets: &[&mut Wallet],
        scans: Vec<WalletScan>,
    ) -> Result<Pass, ChainDataSourceError>;

    /// When a sync through this source last scanned from its wallets' base after refused
    /// headers, kept across its syncs ([`Recovery::deepen`]).
    fn base_scans(&self) -> &BaseScans;
}

/// What one pass found, by wallet index, and where it was cut, if its node stopped on its own
/// after the updates ([`chain::CbfScan::cut`]).
#[derive(Debug)]
pub(crate) struct Pass {
    pub(crate) updates: Vec<(usize, Update)>,
    pub(crate) cut: Option<Cut>,
}

#[cfg(test)]
impl Pass {
    /// A pass up to the tip.
    pub(crate) const fn complete(updates: Vec<(usize, Update)>) -> Self {
        Self { updates, cut: None }
    }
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
/// retarget rule applies from 711648, whose epoch starts at 709632, the first header the scan
/// holds (`compute_next_work_required` in bip157 0.9.0 `chain/graph.rs`, which finds the epoch's
/// start among the parent's ancestors).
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
    /// This sync holds the wallets for its whole run, so after refused headers it scans no lower
    /// than the oldest recent checkpoint ([`Recovery::deepen`]): a scan from the base can take
    /// hours, and only the scan of [`ScanSource`], which runs without the wallets, takes it.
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
    recovery.deepest = Depth::Recent;
    run_passes(scanner, &mut wallets, &mut recovery).await
}

/// [`sync_from`], which also returns the updates it applied to each wallet, in order, and which
/// may scan from the wallets' base after refused headers, as it runs on copies of them.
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

/// The passes of one sync. A pass whose node refused its peers' headers, as when a
/// reorganization deeper than `bdk_kyoto`'s walk-back left a wallet's checkpoints on a stale
/// branch, is tried again from deeper starts ([`Recovery::deepen`]) before the sync fails.
async fn run_passes(
    scanner: &impl ScanPass,
    wallets: &mut [&mut Wallet],
    recovery: &mut Recovery,
) -> Result<(), ChainDataSourceError> {
    loop {
        let updates = match scanner.scan_once(wallets, recovery.scans(wallets)).await {
            Err(ChainDataSourceError::Scanner(SyncError::HeadersRefused(e))) => {
                let (base_scans, now, was) = (scanner.base_scans(), Instant::now(), recovery.depth);
                let hours = BASE_SCAN_INTERVAL.as_secs() / 3600;
                let refused = match recovery.deepen(wallets, base_scans, now) {
                    Ok(()) => {
                        let scans = recovery.scans(wallets);
                        if was < Depth::Base && recovery.depth == Depth::Base {
                            tracing::warn!(
                                "The peers' headers do not connect to the wallet's chain even at \
                                 its oldest recent checkpoint ({e}), as after a reorganization \
                                 deeper than that: scanning again from the base, {scans:?}, at \
                                 most once per {hours} h."
                            );
                        } else {
                            tracing::info!(
                                "The peers' headers do not connect to the wallet's chain where \
                                 the sync started ({e}), as after a reorganization deeper than \
                                 that: scanning again from deeper, {scans:?}."
                            );
                        }
                        continue;
                    }
                    Err(NoDeeper::Held) => Some(format!(
                        "The peers' headers do not connect to the wallet's chain at the deepest \
                         start of a sync that holds the wallet ({e}). Such a sync does not scan \
                         from the base; the next sync without it may."
                    )),
                    Err(NoDeeper::TooSoon) => {
                        let wait = base_scans.wait(now).as_secs();
                        Some(format!(
                            "The peers' headers do not connect to the wallet's chain even at its \
                             oldest recent checkpoint ({e}), and a scan from the base started \
                             less than {hours} h ago: the next may start in {} h {} min. Until \
                             then every sync fails so, whether a named peer keeps sending such \
                             headers or a reorganization that deep left the wallet on a stale \
                             branch and its scan from the base failed or was thrown away as \
                             stale. A restart of the daemon allows one at once.",
                            wait / 3600,
                            wait / 60 % 60
                        ))
                    }
                    Err(NoDeeper::Base) => None,
                };
                // Repeated at every poll while the step stays refused.
                if let Some(refused) = refused {
                    match base_scans.warn_refused(now) {
                        Some(0) => tracing::warn!("{refused}"),
                        Some(held_back) => tracing::warn!(
                            "{refused} {held_back} such syncs since the last warning."
                        ),
                        None => tracing::info!("{refused}"),
                    }
                }
                return Err(SyncError::HeadersRefused(e).into());
            }
            updates => updates?,
        };
        if recovery.apply(wallets, updates)? {
            return Ok(());
        }
        // A wallet that a pass from deeper applied to in full has its checkpoints on the peers'
        // chain again, so the next pass starts from them; after a cut it goes on from the cut
        // (`Recovery::cut_start`). A peer cannot loop the sync so: each cut has to lie above the
        // last one.
        recovery.depth = Depth::WalkBack;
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
    /// How far down a wallet synced from its checkpoint starts after its node refused the
    /// peers' headers ([`Self::deepen`]), until a pass applies.
    depth: Depth,
    /// The lowest [`Depth`] this sync may take.
    deepest: Depth,
    /// Each restore whose last pass was cut, which goes on from the cut.
    resume: Vec<Option<Resume>>,
    /// The height of the last cut of this sync, below which no later cut may lie until a
    /// restore starts over from its base.
    last_cut: Option<u32>,
    /// Where each wallet synced from its checkpoint goes on after a cut of a pass from below the
    /// walk-back: the cut's block, which the peers' chain holds. The cut part holds no block
    /// above the cut, so the wallet's checkpoints there may still lie on the stale branch that
    /// made the pass start deeper. Kept while the passes from it are cut.
    cut_start: Option<BlockId>,
}

/// A restore whose pass was cut ([`chain::Cut`]): the next pass starts at the cut and watches
/// what the cut part revealed, as the whole pass would have from there on. The two parts then
/// count as one pass.
struct Resume {
    /// The edges of the pass that was cut, against which the parts decide on another pass.
    edges: Edges,
    /// The cut parts, applied in full once the recovery ends.
    parts: Vec<Update>,
    /// Where the next pass starts.
    from: BlockId,
}

/// Per keychain, the first index past the scripts a pass watches at its start.
type Edges = BTreeMap<KeychainKind, u32>;

/// Why a sync whose node refused the peers' headers scans no deeper ([`Recovery::deepen`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoDeeper {
    /// Every start is at its base already.
    Base,
    /// The next step is the base, which a sync that holds the wallets does not take: a scan from
    /// the base of a synced wallet, or a restore that starts over from its base after a cut.
    Held,
    /// The next step is the base, and a scan from it started within [`BASE_SCAN_INTERVAL`].
    TooSoon,
}

/// Where a wallet that is not recovering starts its scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Depth {
    /// `bdk_kyoto`'s walk-back, 7 checkpoints below the tip.
    WalkBack,
    /// The oldest of the [`RECENT_CHECKPOINTS`] above genesis, the lowest a copy of the split
    /// sync keeps.
    Recent,
    /// The wallet's base: its floor if it is all-taproot and its network has one, else genesis.
    Base,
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
            depth: Depth::WalkBack,
            deepest: Depth::Base,
            resume: wallets.iter().map(|_| None).collect(),
            last_cut: None,
            cut_start: None,
        }
    }

    /// Moves each restore that goes on from a cut back to its base, else drops the
    /// [`Self::cut_start`], else moves the start of each wallet synced from its checkpoint one
    /// [`Depth`] further down, as far as it takes to move any start, and fails if none can move.
    /// A peer can make a sync take these steps by sending headers that connect to none of the
    /// node's, so each sync starts over at the walk-back. The last step reads every block from the
    /// base, hours on mainnet, so it is taken at most once per [`BASE_SCAN_INTERVAL`] across the
    /// syncs of `base_scans`' source, at `now`, and never by a sync that holds the wallets.
    fn deepen(
        &mut self,
        wallets: &[&mut Wallet],
        base_scans: &BaseScans,
        now: Instant,
    ) -> Result<(), NoDeeper> {
        // No depth moves a restore that goes on from a cut, so if the cut's block left the
        // peers' chain, it would be refused at every one. It starts over from its base instead,
        // which costs what the sync without the cut would have, but not in a sync that holds the
        // wallets: the next sync without them does. This keeps the last cut, so a peer cannot
        // loop the sync with it.
        if self.resume.iter().any(Option::is_some) {
            if self.deepest < Depth::Base {
                return Err(NoDeeper::Held);
            }
            self.resume.fill_with(|| None);
            return Ok(());
        }
        let before = self.scans(wallets);
        // The cut's block left the peers' chain: the starts go down from the walk-back again.
        if self.cut_start.take().is_some() && self.scans(wallets) != before {
            return Ok(());
        }
        while self.depth < Depth::Base {
            let next = match self.depth {
                Depth::WalkBack => Depth::Recent,
                Depth::Recent | Depth::Base => Depth::Base,
            };
            let depth = std::mem::replace(&mut self.depth, next);
            if self.scans(wallets) == before {
                continue;
            }
            if next == Depth::Base {
                let refused = if self.deepest < Depth::Base {
                    Some(NoDeeper::Held)
                } else if base_scans.admit(now) {
                    None
                } else {
                    Some(NoDeeper::TooSoon)
                };
                if let Some(why) = refused {
                    self.depth = depth;
                    return Err(why);
                }
            }
            return Ok(());
        }
        Err(NoDeeper::Base)
    }

    /// The start of `wallet`, which is not recovering: [`Self::cut_start`], else at
    /// [`Self::depth`].
    fn deeper_start(&self, wallet: &Wallet, floor: Option<HashCheckpoint>) -> WalletScan {
        if let Some(cut) = self.cut_start {
            return WalletScan::Recovery {
                checkpoint: HashCheckpoint::new(cut.height, cut.hash),
            };
        }
        let start = match self.depth {
            Depth::WalkBack => return WalletScan::FromCheckpoint,
            Depth::Recent => wallet
                .latest_checkpoint()
                .iter()
                .filter(|checkpoint| checkpoint.height() > 0)
                .take(RECENT_CHECKPOINTS)
                .last()
                .map(|checkpoint| HashCheckpoint::new(checkpoint.height(), checkpoint.hash())),
            Depth::Base => None,
        };
        let checkpoint = start.unwrap_or_else(|| base_of(wallet, floor));
        WalletScan::Recovery { checkpoint }
    }

    /// A recovery scan watches the revealed scripts plus the lookahead, as a sync does, so a
    /// wallet that only starts at its floor is scanned like a sync, from the floor.
    fn scans(&self, wallets: &[&mut Wallet]) -> Vec<WalletScan> {
        wallets
            .iter()
            .zip(&self.resume)
            .zip(self.recovering.iter().zip(&self.floors))
            .map(|((w, resume), (recovering, &floor))| {
                let resumed = resume
                    .as_ref()
                    .map(|resume| HashCheckpoint::new(resume.from.height, resume.from.hash));
                match resumed.or(*recovering).or_else(|| floor_of(w, floor)) {
                    Some(checkpoint) => WalletScan::Recovery { checkpoint },
                    None => self.deeper_start(w, floor),
                }
            })
            .collect()
    }

    /// Applies the updates of one pass, by wallet index, and returns whether the sync is done.
    /// A cut pass never ends it: the next pass reads on from the cut.
    ///
    /// # Errors
    /// Also when a cut lies no higher than the last one, as the passes would then make no
    /// progress.
    fn apply(
        &mut self,
        wallets: &mut [&mut Wallet],
        pass: Pass,
    ) -> Result<bool, ChainDataSourceError> {
        let Pass { updates, cut } = pass;
        let cut = match cut {
            Some(Cut { at, why }) => {
                if self.last_cut.is_some_and(|last| at.height <= last) {
                    return Err(SyncError::NotShutDown(why).into());
                }
                self.last_cut = Some(at.height);
                Some(at)
            }
            None => None,
        };
        // A pass from the walk-back started on the wallet's own chain, and so does the next one.
        self.cut_start = cut.filter(|_| self.depth > Depth::WalkBack || self.cut_start.is_some());
        let mut has_update = vec![false; wallets.len()];
        for (index, update) in updates {
            let wallet = wallets
                .get_mut(index)
                .ok_or(ChainDataSourceError::MissingWallet { index })?;
            has_update[index] = true;
            let (steps, found) = if self.recovering[index].is_some() {
                let found = cut.map(|_| outputs_to(wallet, &update));
                (self.recovery_step(index, wallet, update, cut)?, found)
            } else {
                (vec![update], None)
            };
            for update in steps {
                // Recorded only once applied, so that an update the scan failed on is never
                // replayed.
                let recorded = self.applied.is_some().then(|| update.clone());
                wallet.apply_update(update)?;
                if let Some((update, applied)) = recorded.zip(self.applied.as_mut()) {
                    applied[index].push(update);
                }
            }
            // The pass that goes on from a restore's cut scans with a copy of the wallet's index,
            // which learns an output only from the wallet, while the cut part's txs wait for the
            // last part. Without the outputs the cut part found, a later spend of one that pays
            // nothing back to the wallet would be fetched and dropped as not relevant, and the
            // restore would end with the coin unspent. As floating outputs they make no coin and
            // leave the chain at genesis; a split sync's copy holds them for its scan only.
            for (outpoint, txout) in found.into_iter().flatten() {
                wallet.insert_txout(outpoint, txout);
            }
        }
        for (genesis, has_update) in self.recovering.iter_mut().zip(has_update) {
            if !has_update {
                *genesis = None;
            }
        }
        Ok(cut.is_none() && self.recovering.iter().all(Option::is_none))
    }

    /// The updates that a pass of the restore at `index`, which found `update` in `wallet`, applies
    /// to it, given the `cut` of the pass.
    ///
    /// A pass that found a used index near its edge is repeated from the restore's start, and
    /// until the last pass the chain stays at genesis, so that the recovery resumes if a pass
    /// fails, and the wallet counts as recovering (`is_recovering`, the restore gate): it only
    /// reveals what it found. A cut pass reveals what it found too and is resumed from the cut,
    /// with the outputs it found in the wallet's index ([`Self::apply`]); the last part decides
    /// for all parts, against the edges of the first.
    fn recovery_step(
        &mut self,
        index: usize,
        wallet: &Wallet,
        update: Update,
        cut: Option<BlockId>,
    ) -> Result<Vec<Update>, CannotConnectError> {
        let (edges, mut parts) = match self.resume[index].take() {
            Some(resume) => (resume.edges, resume.parts),
            None => (edges_of(wallet), Vec::new()),
        };
        parts.push(update);
        let found = last_used(&parts);
        let reveal = Update {
            last_active_indices: found.clone(),
            ..Update::default()
        };
        if reaches_edge(&found, &edges) {
            // The repeat reads the blocks below the cuts of this sync again, so its own cut may
            // lie lower. The loop stays bounded: each repeat widens the edges.
            self.last_cut = None;
            return Ok(vec![reveal]);
        }
        if let Some(from) = cut {
            self.resume[index] = Some(Resume { edges, parts, from });
            Ok(vec![reveal])
        } else {
            self.recovering[index] = None;
            joined(parts)
        }
    }
}

/// The parts of a cut pass as the one pass they make up: the txs of each part in turn, and on
/// the last part one chain, of the later parts on top of the earlier ones. `bdk_kyoto` builds the
/// chain of a part on the wallet's own, still genesis, plus the headers above the part's start,
/// so a later part holds no block of the parts below and does not connect to them on its own.
///
/// # Errors
/// If the blocks of a later part above the earlier ones do not rise in height, which this chain
/// shape rules out: the restore then fails rather than end with a chain that lacks the blocks
/// of the earlier parts.
fn joined(mut parts: Vec<Update>) -> Result<Vec<Update>, CannotConnectError> {
    let mut joined: Option<CheckPoint> = None;
    for part in &mut parts {
        let Some(chain) = part.chain.take() else {
            continue;
        };
        joined = Some(match joined {
            Some(below) => {
                let top = below.height();
                let mut above: Vec<BlockId> = chain
                    .iter()
                    .take_while(|checkpoint| checkpoint.height() > top)
                    .map(|checkpoint| checkpoint.block_id())
                    .collect();
                above.reverse();
                below.extend(above).map_err(|_| CannotConnectError {
                    try_include_height: top,
                })?
            }
            None => chain,
        });
    }
    if let Some(last) = parts.last_mut() {
        last.chain = joined;
    }
    Ok(parts)
}

/// The outputs of the txs of `update` that pay `wallet`.
fn outputs_to(wallet: &Wallet, update: &Update) -> Vec<(OutPoint, TxOut)> {
    update
        .tx_update
        .txs
        .iter()
        .flat_map(|tx| {
            let txid = tx.compute_txid();
            tx.output
                .iter()
                .zip(0..)
                .filter(|(txout, _)| wallet.is_mine(txout.script_pubkey.clone()))
                .map(move |(txout, vout)| (OutPoint::new(txid, vout), txout.clone()))
        })
        .collect()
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

/// The lowest start of `wallet`: `floor` if its descriptors are all taproot, else genesis.
fn base_of(wallet: &Wallet, floor: Option<HashCheckpoint>) -> HashCheckpoint {
    floor
        .filter(|_| {
            wallet
                .keychains()
                .all(|(_, descriptor)| matches!(descriptor, Descriptor::Tr(_)))
        })
        .unwrap_or_else(|| HashCheckpoint::new(0, wallet.local_chain().genesis_hash()))
}

/// The edges of a pass of `wallet` that starts now: per keychain, its last revealed index plus
/// its lookahead.
fn edges_of(wallet: &Wallet) -> Edges {
    let index = wallet.spk_index();
    KEYCHAINS
        .iter()
        .map(|&kind| {
            let revealed = index.last_revealed_index(kind).unwrap_or(0);
            (kind, revealed.saturating_add(index.lookahead()))
        })
        .collect()
}

/// Per keychain, the highest index that `updates` found used.
fn last_used(updates: &[Update]) -> BTreeMap<KeychainKind, u32> {
    let mut found = BTreeMap::new();
    for (&kind, &used) in updates
        .iter()
        .flat_map(|update| &update.last_active_indices)
    {
        found
            .entry(kind)
            .and_modify(|highest: &mut u32| *highest = (*highest).max(used))
            .or_insert(used);
    }
    found
}

/// Whether a recovery pass with `edges` found a used index fewer than `STOP_GAP` scripts before
/// its edge, so that a further used index may lie beyond it. The edge grows by more than
/// `STOP_GAP` with each repeat, since the lookahead exceeds it.
fn reaches_edge(found: &BTreeMap<KeychainKind, u32>, edges: &Edges) -> bool {
    found.iter().any(|(kind, &used)| {
        edges
            .get(kind)
            .is_some_and(|&edge| used.saturating_add(GAP) >= edge)
    })
}

impl ScanPass for CBFScanner {
    async fn scan_once(
        &self,
        wallets: &[&mut Wallet],
        scans: Vec<WalletScan>,
    ) -> Result<Pass, ChainDataSourceError> {
        scan_once(self, wallets, scans).await
    }

    fn base_scans(&self) -> &BaseScans {
        Self::base_scans(self)
    }
}

/// One compact block filter scan of all `wallets`, each from its start. Returns the updates by
/// wallet index.
async fn scan_once(
    scanner: &CBFScanner,
    wallets: &[&mut Wallet],
    scans: Vec<WalletScan>,
) -> Result<Pass, ChainDataSourceError> {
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

    let scan = scanner.sync_cbf(network, wallet_iter).await?;
    let updates = scan
        .updates
        .into_iter()
        .map(|(descriptor, update)| {
            descriptors_map
                .get(&descriptor)
                .map(|&idx| (idx, update))
                .ok_or(ChainDataSourceError::UnknownDescriptor { descriptor })
        })
        .collect::<Result<_, _>>()?;
    Ok(Pass {
        updates,
        cut: scan.cut,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bdk_kyoto::HashCheckpoint;
    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::bitcoin::{
        Amount, BlockHash, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, absolute,
        transaction,
    };
    use bdk_wallet::chain::{BlockId, CheckPoint, ConfirmationBlockTime, TxUpdate};
    use bdk_wallet::test_utils::{
        get_test_tr_single_sig, get_test_tr_single_sig_xprv_and_change_desc,
        get_test_wpkh_and_change_desc,
    };
    use bdk_wallet::{KeychainKind, Update, Wallet};
    use chain::{BaseScans, Cut, NotShutDown, SyncError, WalletScan};

    use super::{
        GAP, Pass, Recovery, ScanPass, is_recovering, scan_recorded, sync_from, taproot_floor,
    };
    use crate::bmp_wallet::{RECENT_CHECKPOINTS, RESTORE_LOOKAHEAD};
    use crate::error::ChainDataSourceError;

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
        matches!(recovery.scans(wallets)[index], WalletScan::Recovery { .. })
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
        assert!(
            !recovery
                .apply(&mut wallets, Pass::complete(vec![(0, first)]))
                .unwrap()
        );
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
        assert!(
            recovery
                .apply(&mut wallets, Pass::complete(vec![(0, again)]))
                .unwrap()
        );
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
                let done = recovery
                    .apply(&mut wallets, Pass::complete(vec![(0, pass)]))
                    .unwrap();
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
        assert!(
            recovery
                .apply(&mut wallets, Pass::complete(vec![(0, pass)]))
                .unwrap()
        );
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
            .apply(
                &mut wallets,
                Pass::complete(vec![(0, near_edge), (1, other_pass)]),
            )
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
                .apply(&mut wallets, Pass::complete(vec![(0, unconnected)]))
                .is_err()
        );
        assert_eq!(recovery.applied.map(|a| a[0].len()), Some(0));
    }

    fn floor() -> HashCheckpoint {
        HashCheckpoint::new(100, BlockHash::from_byte_array([7; 32]))
    }

    /// The start of a recovery scan, none for a scan from the wallet's own checkpoint.
    fn scan_start(
        recovery: &Recovery,
        wallets: &[&mut Wallet],
        index: usize,
    ) -> Option<HashCheckpoint> {
        match recovery.scans(wallets)[index] {
            WalletScan::Recovery { checkpoint } => Some(checkpoint),
            _ => None,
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

    /// A restore starts at the floor instead of genesis, and so does its repeat.
    #[test]
    fn a_restore_scans_from_the_floor_also_when_repeated() {
        let mut wallet = restored_wallet();
        let mut wallets = vec![&mut wallet];
        let mut recovery = Recovery::start(&wallets, |_| Some(floor()));
        assert_eq!(scan_start(&recovery, &wallets, 0), Some(floor()));
        let pass = pass_finding(wallets[0], KeychainKind::External, &[RESTORE_LOOKAHEAD - 1]);
        assert!(
            !recovery
                .apply(&mut wallets, Pass::complete(vec![(0, pass)]))
                .unwrap()
        );
        assert_eq!(
            scan_start(&recovery, &wallets, 0),
            Some(floor()),
            "the repeat"
        );
    }

    /// A new wallet at genesis is scanned once from the floor, and is no recovery. Once its chain
    /// left genesis it syncs from its own checkpoint, in the same sync and in the next one, as
    /// after a reopen.
    #[test]
    fn a_new_wallet_at_genesis_scans_once_from_the_floor_then_from_its_checkpoint() {
        let mut wallet = wallet_with_lookahead(GAP);
        let mut wallets = vec![&mut wallet];
        let mut recovery = Recovery::start(&wallets, |_| Some(floor()));
        assert_eq!(recovery.recovering, [None]);
        assert_eq!(scan_start(&recovery, &wallets, 0), Some(floor()));
        let pass = pass_finding(wallets[0], KeychainKind::External, &[GAP - 1]);
        assert!(
            recovery
                .apply(&mut wallets, Pass::complete(vec![(0, pass)]))
                .unwrap()
        );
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
            let start = scan_start(&recovery, &wallets, 0).map(|start| start.height);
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
        assert_eq!(scan_start(&recovery, &wallets, 1), Some(floor()), "signet");
    }

    /// A pass that answers with refused headers while its start is above `fork`, and with an
    /// empty update for each wallet from there on, recording the starts it was given.
    struct ForkedPeers {
        fork: Option<u32>,
        scans: std::sync::Mutex<Vec<Vec<WalletScan>>>,
        base_scans: BaseScans,
    }

    impl ForkedPeers {
        fn new(fork: Option<u32>) -> Self {
            Self {
                fork,
                scans: std::sync::Mutex::default(),
                base_scans: BaseScans::default(),
            }
        }
    }

    impl ScanPass for ForkedPeers {
        #[expect(
            clippy::unused_async_trait_impl,
            reason = "the ScanPass trait requires an async method"
        )]
        async fn scan_once(
            &self,
            wallets: &[&mut Wallet],
            scans: Vec<WalletScan>,
        ) -> Result<Pass, ChainDataSourceError> {
            let connects = scans.iter().all(|scan| match scan {
                WalletScan::Recovery { checkpoint } => {
                    self.fork.is_some_and(|fork| checkpoint.height <= fork)
                }
                _ => false,
            });
            self.scans.lock().unwrap().push(scans);
            if connects {
                Ok(Pass::complete(
                    (0..wallets.len()).map(|i| (i, Update::default())).collect(),
                ))
            } else {
                Err(SyncError::HeadersRefused(bdk_kyoto::UpdateError::NodeStopped).into())
            }
        }

        fn base_scans(&self) -> &BaseScans {
            &self.base_scans
        }
    }

    /// On the Tokio that `bip157` re-exports, as this crate has no runtime of its own.
    fn block_on<F: Future>(future: F) -> F::Output {
        bdk_kyoto::bip157::tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    /// A wallet synced up to block `tip`, with a checkpoint per block, as a sync leaves it.
    fn synced_to(tip: u32) -> Wallet {
        let mut wallet = wallet_with_lookahead(GAP);
        let chain = (1..=tip).fold(wallet.latest_checkpoint(), |chain, height| {
            chain.insert(block(height))
        });
        wallet
            .apply_update(Update {
                chain: Some(chain),
                ..Update::default()
            })
            .unwrap();
        wallet
    }

    fn block(height: u32) -> BlockId {
        let mut hash = [0; 32];
        hash[..4].copy_from_slice(&height.to_le_bytes());
        BlockId {
            height,
            hash: BlockHash::from_byte_array(hash),
        }
    }

    fn starts(peers: &ForkedPeers) -> Vec<Option<u32>> {
        starts_of(&peers.scans)
    }

    /// The start of the first wallet in each of the passes `scans` recorded: the height of a
    /// recovery start, `None` for a start from the wallet's checkpoint.
    fn starts_of(scans: &std::sync::Mutex<Vec<Vec<WalletScan>>>) -> Vec<Option<u32>> {
        scans
            .lock()
            .unwrap()
            .iter()
            .map(|scans| match scans[0] {
                WalletScan::Recovery { checkpoint } => Some(checkpoint.height),
                _ => None,
            })
            .collect()
    }

    /// Headers refused at the walk-back, as after a reorganization deeper than it, make the sync
    /// try again from the oldest recent checkpoint and then from the wallet's base; a pass that
    /// connects ends the sync, and one refused from the base too fails it.
    #[test]
    fn refused_headers_move_the_start_to_the_oldest_recent_checkpoint_then_to_the_base() {
        let tip = 30;
        let oldest_recent = tip + 1 - u32::try_from(RECENT_CHECKPOINTS).unwrap();
        for (fork, expected, ok) in [
            (Some(20), vec![None, Some(oldest_recent)], true),
            (Some(10), vec![None, Some(oldest_recent), Some(0)], true),
            (None, vec![None, Some(oldest_recent), Some(0)], false),
        ] {
            let mut wallet = synced_to(tip);
            let peers = ForkedPeers::new(fork);
            let (_, result) = block_on(scan_recorded(&peers, vec![&mut wallet], |_| None));
            assert_eq!(starts(&peers), expected, "fork {fork:?}");
            assert_eq!(result.is_ok(), ok, "fork {fork:?}: {result:?}");
            if let Err(e) = result {
                assert!(is_refused(&e), "{e}");
            }
        }
    }

    fn is_refused(e: &ChainDataSourceError) -> bool {
        matches!(
            e,
            ChainDataSourceError::Scanner(SyncError::HeadersRefused(_))
        )
    }

    /// A sync that holds the wallets scans no lower than the oldest recent checkpoint after
    /// refused headers: a scan from the base would hold them for hours.
    #[test]
    fn a_held_sync_scans_no_lower_than_the_oldest_recent_checkpoint() {
        let tip = 30;
        let oldest_recent = tip + 1 - u32::try_from(RECENT_CHECKPOINTS).unwrap();
        let mut wallet = synced_to(tip);
        let peers = ForkedPeers::new(Some(10));
        let result = block_on(sync_from(&peers, vec![&mut wallet], |_| None));
        assert_eq!(starts(&peers), [None, Some(oldest_recent)]);
        assert!(result.as_ref().is_err_and(is_refused), "{result:?}");
    }

    /// A peer that refuses the headers of every start above the base gets one scan from the
    /// base per interval across the syncs of a source, not one per sync.
    #[test]
    fn refused_headers_lead_to_one_scan_from_the_base_per_interval() {
        let tip = 30;
        let oldest_recent = tip + 1 - u32::try_from(RECENT_CHECKPOINTS).unwrap();
        let mut wallet = synced_to(tip);
        let peers = ForkedPeers::new(Some(10));
        let (_, first) = block_on(scan_recorded(&peers, vec![&mut wallet], |_| None));
        assert!(first.is_ok(), "{first:?}");
        let (_, second) = block_on(scan_recorded(&peers, vec![&mut wallet], |_| None));
        assert!(second.as_ref().is_err_and(is_refused), "{second:?}");
        assert_eq!(
            starts(&peers),
            [
                None,
                Some(oldest_recent),
                Some(0),
                None,
                Some(oldest_recent)
            ]
        );
    }

    /// The base of an all-taproot wallet on a network with a floor is the floor; a restore,
    /// which already scans from its base, gets no deeper start.
    #[test]
    fn refused_headers_move_the_start_no_lower_than_the_floor_or_a_restore() {
        let mut wallet = synced_to(130);
        let peers = ForkedPeers::new(None);
        let _refused = block_on(scan_recorded(&peers, vec![&mut wallet], |_| Some(floor())));
        assert_eq!(starts(&peers).last(), Some(&Some(floor().height)));

        let mut restored = restored_wallet();
        let peers = ForkedPeers::new(None);
        let refused = block_on(sync_from(&peers, vec![&mut restored], |_| None));
        assert!(refused.is_err());
        assert_eq!(starts(&peers), [Some(0)], "one pass, from genesis");
    }

    /// What a pass of `wallet` reports when it finds a payment of 1 BTC to external `index` in
    /// block `height`, with the chain up to `tip`.
    fn found_at(wallet: &Wallet, index: u32, height: u32, tip: u32) -> Update {
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::all_zeros(), height),
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::ONE_BTC,
                script_pubkey: wallet
                    .peek_address(KeychainKind::External, index)
                    .script_pubkey(),
            }],
        };
        let mut tx_update = TxUpdate::default();
        let anchor = ConfirmationBlockTime {
            block_id: block(height),
            confirmation_time: 1,
        };
        tx_update.anchors.insert((anchor, tx.compute_txid()));
        tx_update.txs.push(Arc::new(tx));
        let chain = (1..=tip).fold(wallet.latest_checkpoint(), |chain, height| {
            chain.insert(block(height))
        });
        Update {
            last_active_indices: [(KeychainKind::External, index)].into(),
            tx_update,
            chain: Some(chain),
        }
    }

    /// A pass cut at block `height`, as when its node was gone at the shutdown.
    fn cut(updates: Vec<(usize, Update)>, height: u32) -> Pass {
        Pass {
            updates,
            cut: Some(Cut {
                at: block(height),
                why: NotShutDown::Gone(bdk_kyoto::bip157::ClientError::SendError),
            }),
        }
    }

    /// A restore's pass cut at its last payment reveals what it found, keeps the chain at
    /// genesis, and goes on from the cut; the next pass ends the recovery with both parts.
    #[test]
    fn a_restore_whose_pass_was_cut_goes_on_from_the_cut_and_applies_both_parts() {
        let mut wallet = restored_wallet();
        let mut wallets = vec![&mut wallet];
        let mut recovery = Recovery::start(&wallets, |_| None);
        let first = found_at(wallets[0], 3, 5, 5);
        assert!(
            !recovery
                .apply(&mut wallets, cut(vec![(0, first)], 5))
                .unwrap()
        );
        assert_eq!(
            wallets[0].latest_checkpoint().height(),
            0,
            "still recovering"
        );
        assert_eq!(wallets[0].derivation_index(KeychainKind::External), Some(3));
        assert_eq!(
            scan_start(&recovery, &wallets, 0),
            Some(HashCheckpoint::new(5, block(5).hash)),
            "from the cut"
        );

        let mut rest = found_at(wallets[0], 7, 9, 12);
        // As `bdk_kyoto` builds it: the wallet's genesis and the headers above the cut.
        rest.chain = Some(
            (6..=12).fold(wallets[0].latest_checkpoint(), |chain, height| {
                chain.insert(block(height))
            }),
        );
        assert!(
            recovery
                .apply(&mut wallets, Pass::complete(vec![(0, rest)]))
                .unwrap()
        );
        assert_eq!(wallets[0].latest_checkpoint().height(), 12);
        assert_eq!(
            wallets[0].latest_checkpoint().iter().count(),
            13,
            "one checkpoint per block, below the cut too"
        );
        assert_eq!(wallets[0].balance().total(), Amount::ONE_BTC * 2);
        assert_eq!(wallets[0].derivation_index(KeychainKind::External), Some(7));
    }

    /// The pass that goes on from a restore's cut builds its scan's index from the wallet's, so
    /// once the cut part applied, the wallet's index knows the outputs it found: a later spend of
    /// one that pays nothing back to the wallet is relevant to that pass. Nothing counts as a
    /// coin yet, and the wallet still recovers.
    #[test]
    fn a_restore_whose_pass_was_cut_knows_the_outputs_of_the_cut_part_in_its_next_pass() {
        let mut wallet = restored_wallet();
        let mut wallets = vec![&mut wallet];
        let mut recovery = Recovery::start(&wallets, |_| None);
        let first = found_at(wallets[0], 3, 5, 5);
        let paid = OutPoint::new(first.tx_update.txs[0].compute_txid(), 0);
        assert!(
            !recovery
                .apply(&mut wallets, cut(vec![(0, first)], 5))
                .unwrap()
        );
        let spend = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: paid,
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::ONE_BTC,
                script_pubkey: ScriptBuf::new_op_return([]),
            }],
        };
        assert!(wallets[0].spk_index().inner().is_relevant(&spend));
        assert_eq!(wallets[0].balance().total(), Amount::ZERO);
        assert_eq!(wallets[0].list_unspent().count(), 0);
        assert!(is_recovering(wallets[0]));
    }

    /// The parts of a cut pass count as one pass: an index the second part finds near the edge
    /// of the first repeats the recovery from its start, although what the first part revealed
    /// moved the wallet's own edge out.
    #[test]
    fn the_parts_of_a_cut_pass_decide_on_another_pass_against_the_edges_of_the_first() {
        let mut wallet = restored_wallet();
        let mut wallets = vec![&mut wallet];
        let mut recovery = Recovery::start(&wallets, |_| None);
        let first = found_at(wallets[0], 3, 5, 5);
        assert!(
            !recovery
                .apply(&mut wallets, cut(vec![(0, first)], 5))
                .unwrap()
        );
        let near_first_edge = RESTORE_LOOKAHEAD - GAP;
        let rest = found_at(wallets[0], near_first_edge, 9, 12);
        assert!(
            !recovery
                .apply(&mut wallets, Pass::complete(vec![(0, rest)]))
                .unwrap()
        );
        assert_eq!(wallets[0].latest_checkpoint().height(), 0);
        assert_eq!(
            scan_start(&recovery, &wallets, 0).map(|start| start.height),
            Some(0),
            "again from genesis"
        );
        assert_eq!(
            wallets[0].derivation_index(KeychainKind::External),
            Some(near_first_edge)
        );
    }

    /// A restore that starts over from its base, as its parts found an index near the edge of
    /// the first, reads the blocks below its earlier cut again, so a cut of that new pass may lie
    /// as low as or lower than the earlier one. That is progress, not a pass that repeats.
    #[test]
    fn a_restore_that_starts_over_from_its_base_may_be_cut_below_its_earlier_cut() {
        let mut wallet = restored_wallet();
        let mut wallets = vec![&mut wallet];
        let mut recovery = Recovery::start(&wallets, |_| None);
        let first = found_at(wallets[0], 3, 5, 5);
        assert!(
            !recovery
                .apply(&mut wallets, cut(vec![(0, first)], 5))
                .unwrap()
        );
        let near_first_edge = RESTORE_LOOKAHEAD - GAP;
        let rest = found_at(wallets[0], near_first_edge, 9, 12);
        assert!(
            !recovery
                .apply(&mut wallets, Pass::complete(vec![(0, rest)]))
                .unwrap()
        );
        assert_eq!(
            scan_start(&recovery, &wallets, 0).map(|start| start.height),
            Some(0),
            "again from genesis"
        );
        let lower = found_at(wallets[0], 3, 4, 4);
        let kept = recovery.apply(&mut wallets, cut(vec![(0, lower)], 4));
        assert!(matches!(kept, Ok(false)), "{kept:?}");
        assert_eq!(
            scan_start(&recovery, &wallets, 0),
            Some(HashCheckpoint::new(4, block(4).hash)),
            "from the new cut"
        );
    }

    /// A synced wallet keeps a cut pass up to the cut and syncs on from its checkpoint; a cut no
    /// higher than the last one fails the sync, as the passes would make no progress.
    #[test]
    fn a_cut_pass_is_kept_up_to_the_cut_and_one_no_higher_than_the_last_fails() {
        let mut wallet = synced_to(3);
        let mut wallets = vec![&mut wallet];
        let mut recovery = Recovery::start(&wallets, |_| None);
        let first = found_at(wallets[0], 0, 5, 5);
        assert!(
            !recovery
                .apply(&mut wallets, cut(vec![(0, first)], 5))
                .unwrap()
        );
        assert_eq!(wallets[0].latest_checkpoint().height(), 5);
        assert_eq!(
            scan_start(&recovery, &wallets, 0),
            None,
            "from its checkpoint"
        );

        let again = found_at(wallets[0], 0, 5, 9);
        let refused = recovery.apply(&mut wallets, cut(vec![(0, again)], 5));
        assert!(
            matches!(
                refused,
                Err(ChainDataSourceError::Scanner(SyncError::NotShutDown(_)))
            ),
            "{refused:?}"
        );
        assert_eq!(
            wallets[0].latest_checkpoint().height(),
            5,
            "nothing applied"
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
        let wallets = vec![&mut main, &mut imported];
        let recovery = Recovery::start(&wallets, |_| Some(floor()));
        assert_eq!(recovery.recovering, [None, None]);
        assert_eq!(scan_start(&recovery, &wallets, 0), None, "main");
        assert_eq!(
            scan_start(&recovery, &wallets, 1),
            Some(floor()),
            "imported"
        );
    }

    /// A pass that answers by `answer` given its wallets and their starts, recording the starts.
    struct Scripted<F> {
        answer: F,
        scans: std::sync::Mutex<Vec<Vec<WalletScan>>>,
        base_scans: BaseScans,
    }

    impl<F> Scripted<F>
    where
        F: Fn(&[&mut Wallet], &[WalletScan]) -> Result<Pass, ChainDataSourceError> + Send + Sync,
    {
        fn new(answer: F) -> Self {
            Self {
                answer,
                scans: std::sync::Mutex::default(),
                base_scans: BaseScans::default(),
            }
        }
    }

    impl<F> ScanPass for Scripted<F>
    where
        F: Fn(&[&mut Wallet], &[WalletScan]) -> Result<Pass, ChainDataSourceError> + Send + Sync,
    {
        #[expect(
            clippy::unused_async_trait_impl,
            reason = "the ScanPass trait requires an async method"
        )]
        async fn scan_once(
            &self,
            wallets: &[&mut Wallet],
            scans: Vec<WalletScan>,
        ) -> Result<Pass, ChainDataSourceError> {
            let answer = (self.answer)(wallets, &scans);
            self.scans.lock().unwrap().push(scans);
            answer
        }

        fn base_scans(&self) -> &BaseScans {
            &self.base_scans
        }
    }

    fn refused() -> Result<Pass, ChainDataSourceError> {
        Err(SyncError::HeadersRefused(bdk_kyoto::UpdateError::NodeStopped).into())
    }

    /// Once a cut pass from a deeper start has applied, the next pass of the same sync goes on
    /// from the cut, not from that start again.
    #[test]
    fn a_pass_after_a_cut_one_from_a_deeper_start_goes_on_from_the_cut() {
        let tip = 30;
        let oldest_recent = tip + 1 - u32::try_from(RECENT_CHECKPOINTS).unwrap();
        let mut wallet = synced_to(tip);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let peers = Scripted::new(|wallets: &[&mut Wallet], _: &[WalletScan]| {
            match calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 => refused(),
                1 => Ok(cut(vec![(0, found_at(wallets[0], 0, 32, 32))], 32)),
                _ => Ok(Pass::complete(vec![(0, Update::default())])),
            }
        });
        let (_, result) = block_on(scan_recorded(&peers, vec![&mut wallet], |_| None));
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            starts_of(&peers.scans),
            [None, Some(oldest_recent), Some(32)]
        );
        assert_eq!(wallet.latest_checkpoint().height(), 32);
    }

    /// A peer that refuses the headers of every start from the checkpoint and drops its
    /// connection right after each deeper pass makes the sync fail in a bounded number of
    /// passes: each cut has to lie above the last one.
    #[test]
    fn a_peer_that_refuses_the_checkpoint_and_cuts_every_deeper_pass_fails_the_sync() {
        let tip = 30;
        let mut wallet = synced_to(tip);
        let peers = Scripted::new(|wallets: &[&mut Wallet], scans: &[WalletScan]| {
            if scans[0] == WalletScan::FromCheckpoint {
                refused()
            } else {
                Ok(cut(vec![(0, found_at(wallets[0], 0, 32, 32))], 32))
            }
        });
        let (_, result) = block_on(scan_recorded(&peers, vec![&mut wallet], |_| None));
        assert!(
            matches!(
                result,
                Err(ChainDataSourceError::Scanner(SyncError::NotShutDown(_)))
            ),
            "{result:?}"
        );
        let first_recent = tip + 1 - u32::try_from(RECENT_CHECKPOINTS).unwrap();
        assert_eq!(
            starts_of(&peers.scans),
            [None, Some(first_recent), Some(32)]
        );
    }

    /// Block `height` of a branch that left the chain of [`block`] above `fork`.
    fn forked_block(height: u32, fork: u32) -> BlockId {
        let mut hash = [0; 32];
        hash[..4].copy_from_slice(&height.to_le_bytes());
        hash[31] = u8::from(height > fork);
        BlockId {
            height,
            hash: BlockHash::from_byte_array(hash),
        }
    }

    /// The answer of a [`Scripted`] pass that a helper builds.
    type Answer = Box<
        dyn Fn(&[&mut Wallet], &[WalletScan]) -> Result<Pass, ChainDataSourceError> + Send + Sync,
    >;

    /// Peers whose chain left the wallet's below its oldest recent checkpoint and above block 5:
    /// they refuse every start but genesis and 5, cut the pass from genesis at the wallet's
    /// payment in block 5, as a node that stopped on its own after the pass, and answer a pass
    /// from 5 by `from_the_cut`.
    fn peers_that_cut_the_base_pass_at_5(
        from_the_cut: impl Fn(&Wallet) -> Result<Pass, ChainDataSourceError> + Send + Sync + 'static,
    ) -> Scripted<Answer> {
        Scripted::new(Box::new(
            move |wallets: &[&mut Wallet], scans: &[WalletScan]| match scans[0] {
                WalletScan::Recovery { checkpoint } if checkpoint.height == 0 => {
                    let mut update = found_at(wallets[0], 0, 5, 5);
                    update.chain = update.chain.and_then(|chain| chain.floor_at(5));
                    Ok(cut(vec![(0, update)], 5))
                }
                WalletScan::Recovery { checkpoint } if checkpoint.height == 5 => {
                    from_the_cut(wallets[0])
                }
                _ => refused(),
            },
        ))
    }

    /// A pass from the base cut below the fork of a reorganization holds no block of the new
    /// branch, so the wallet's checkpoints above the cut still lie on the stale one, where a
    /// start from them would be refused again. The next pass goes on from the cut, which the
    /// peers' chain holds, takes the wallet onto the new branch, and needs no second scan from
    /// the base.
    #[test]
    fn a_pass_from_the_base_cut_below_the_fork_goes_on_from_the_cut() {
        let (tip, fork) = (30, 10);
        let new_tip = tip + 2;
        let oldest_recent = tip + 1 - u32::try_from(RECENT_CHECKPOINTS).unwrap();
        let mut wallet = synced_to(tip);
        let peers = peers_that_cut_the_base_pass_at_5(move |wallet| {
            let genesis = BlockId {
                height: 0,
                hash: wallet.local_chain().genesis_hash(),
            };
            let chain = (1..=new_tip).fold(CheckPoint::new(genesis), |chain, height| {
                chain.insert(forked_block(height, fork))
            });
            Ok(Pass::complete(vec![(
                0,
                Update {
                    chain: Some(chain),
                    ..Update::default()
                },
            )]))
        });
        let (_, result) = block_on(scan_recorded(&peers, vec![&mut wallet], |_| None));
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(
            starts_of(&peers.scans),
            [None, Some(oldest_recent), Some(0), Some(5)]
        );
        assert_eq!(
            wallet.latest_checkpoint().block_id(),
            forked_block(new_tip, fork)
        );
        assert_eq!(
            wallet.local_chain().get(fork + 1).map(|cp| cp.block_id()),
            Some(forked_block(fork + 1, fork)),
            "the stale blocks are gone"
        );
    }

    /// If the peers refuse the cut's block too, as when it left their chain since, the starts go
    /// down from the walk-back again, and the step to the base still needs the interval's
    /// admission, which this sync spent.
    #[test]
    fn a_refused_start_at_the_cut_needs_the_admission_for_another_scan_from_the_base() {
        let tip = 30;
        let oldest_recent = tip + 1 - u32::try_from(RECENT_CHECKPOINTS).unwrap();
        let mut wallet = synced_to(tip);
        let peers = peers_that_cut_the_base_pass_at_5(|_| refused());
        let (_, result) = block_on(scan_recorded(&peers, vec![&mut wallet], |_| None));
        assert!(result.as_ref().is_err_and(is_refused), "{result:?}");
        assert_eq!(
            starts_of(&peers.scans),
            [
                None,
                Some(oldest_recent),
                Some(0),
                Some(5),
                None,
                Some(oldest_recent)
            ]
        );
    }

    /// Peers that cut a restore's first pass at its payment in block 5 and then refuse every start
    /// but genesis, where they answer with a complete pass.
    fn peers_that_cut_a_restore_at_5_then_move() -> Scripted<Answer> {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        Scripted::new(Box::new(
            move |wallets: &[&mut Wallet], scans: &[WalletScan]| {
                if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    return Ok(cut(vec![(0, found_at(wallets[0], 3, 5, 5))], 5));
                }
                match scans[0] {
                    WalletScan::Recovery { checkpoint } if checkpoint.height == 0 => {
                        Ok(Pass::complete(vec![(0, found_at(wallets[0], 3, 4, 6))]))
                    }
                    _ => refused(),
                }
            },
        ))
    }

    /// A peer that refuses every pass that goes on from a restore's cut and cuts every pass from
    /// its base at the same block fails the sync: the restore starts over from its base once,
    /// and that pass's cut lies no higher than the last. More passes than that answer with a
    /// stall, so that a broken bound fails this test instead of hanging it.
    #[test]
    fn a_peer_that_refuses_every_resume_and_cuts_every_pass_from_the_base_fails_the_sync() {
        let mut restored = restored_wallet();
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let peers = Scripted::new(|wallets: &[&mut Wallet], scans: &[WalletScan]| {
            if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 8 {
                return Err(SyncError::Stalled(std::time::Duration::ZERO).into());
            }
            match scans[0] {
                WalletScan::Recovery { checkpoint } if checkpoint.height == 0 => {
                    Ok(cut(vec![(0, found_at(wallets[0], 3, 5, 5))], 5))
                }
                _ => refused(),
            }
        });
        let (_, result) = block_on(scan_recorded(&peers, vec![&mut restored], |_| None));
        assert!(
            matches!(
                result,
                Err(ChainDataSourceError::Scanner(SyncError::NotShutDown(_)))
            ),
            "{result:?}"
        );
        assert_eq!(starts_of(&peers.scans), [Some(0), Some(5), Some(0)]);
    }

    /// A scan from the base that fails for any reason spends the interval's admission, as a
    /// peer could fail it on purpose near its end. So after a reorganization that deep, the
    /// next sync is refused at every start above the base and fails, until the interval ends or
    /// the daemon restarts.
    #[test]
    fn a_failed_scan_from_the_base_leaves_the_next_sync_refused_until_the_interval_ends() {
        let tip = 30;
        let oldest_recent = tip + 1 - u32::try_from(RECENT_CHECKPOINTS).unwrap();
        let mut wallet = synced_to(tip);
        let stall = std::time::Duration::from_secs(60);
        let peers = Scripted::new(|_: &[&mut Wallet], scans: &[WalletScan]| match scans[0] {
            WalletScan::Recovery { checkpoint } if checkpoint.height == 0 => {
                Err(SyncError::Stalled(stall).into())
            }
            _ => refused(),
        });
        let (_, first) = block_on(scan_recorded(&peers, vec![&mut wallet], |_| None));
        assert!(
            matches!(
                first,
                Err(ChainDataSourceError::Scanner(SyncError::Stalled(_)))
            ),
            "{first:?}"
        );
        let (_, second) = block_on(scan_recorded(&peers, vec![&mut wallet], |_| None));
        assert!(second.as_ref().is_err_and(is_refused), "{second:?}");
        assert_eq!(
            starts_of(&peers.scans),
            [
                None,
                Some(oldest_recent),
                Some(0),
                None,
                Some(oldest_recent)
            ]
        );
        assert_eq!(wallet.latest_checkpoint().height(), tip);
    }

    /// A sync that holds the wallets does not start a restore over from its base when it is
    /// refused where it goes on from a cut, as that pass may take hours; it fails, and the
    /// restore still counts as recovering, for the next sync without the wallets.
    #[test]
    fn a_held_sync_refused_where_a_restore_goes_on_from_a_cut_fails() {
        let mut restored = restored_wallet();
        let peers = peers_that_cut_a_restore_at_5_then_move();
        let result = block_on(sync_from(&peers, vec![&mut restored], |_| None));
        assert!(result.as_ref().is_err_and(is_refused), "{result:?}");
        assert_eq!(starts_of(&peers.scans), [Some(0), Some(5)]);
        assert!(is_recovering(&restored));
    }

    /// A restore that goes on from a cut whose block the peers' chain no longer holds is refused
    /// at every depth, as the depth moves only the wallets synced from their checkpoint. It
    /// starts over from its base in the same sync instead.
    #[test]
    fn a_restore_refused_where_it_goes_on_from_a_cut_starts_over_from_its_base() {
        let mut restored = restored_wallet();
        let peers = peers_that_cut_a_restore_at_5_then_move();
        let (_, result) = block_on(scan_recorded(&peers, vec![&mut restored], |_| None));
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(starts_of(&peers.scans), [Some(0), Some(5), Some(0)]);
        assert_eq!(restored.latest_checkpoint().height(), 6);
    }
}
