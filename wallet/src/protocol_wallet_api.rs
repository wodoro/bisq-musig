use std::io::Write as _;
use std::mem;
use std::sync::{Arc, LazyLock};
use std::time::UNIX_EPOCH;

use bdk_electrum::BdkElectrumClient;
use bdk_electrum::bdk_core::bitcoin::bip32::Xpriv;
use bdk_electrum::electrum_client::Client;
use bdk_wallet::bitcoin::{
    Address, Amount, FeeRate, Network, OutPoint, Psbt, ScriptBuf, Transaction, Txid,
    XOnlyPublicKey, absolute, secp256k1,
};
use bdk_wallet::chain::{ChainPosition, TxUpdate};
use bdk_wallet::coin_selection::CoinSelectionAlgorithm;
use bdk_wallet::descriptor::{Descriptor, ExtendedDescriptor};
use bdk_wallet::miniscript::ToPublicKey as _;
use bdk_wallet::miniscript::descriptor::TapTree;
use bdk_wallet::miniscript::psbt::PsbtExt as _;
use bdk_wallet::template::{Bip86, DescriptorTemplate as _};
use bdk_wallet::{AddressInfo, KeychainKind, SignOptions, TxBuilder, TxOrdering, Update, Wallet};
use rand::RngCore as _;
use secp::Scalar;

use crate::bmp_wallet::STOP_GAP;
use crate::cpfp::{self, CpfpRequest};
use crate::error::WalletErrorKind::MalformedPsbt;
use crate::error::{Result, WalletErrorKind};
use crate::{chain_data_source, reclaim};

/// The Protocol Wallet API is used by the protocol to create and sign transactions.
/// It's the part of functionality being exposed only to the protocol.
/// The protocol will see `protocol_wallet_api` and the GUI will see `WalletApi`, both are
/// implemented in the `BMPWallet`.
pub trait ProtocolWalletApi {
    fn network(&self) -> Network;

    fn new_address(&mut self) -> Result<Address>;

    /// Reveal a fresh external-keychain Taproot internal key. The returned X-only key shall
    /// correspond to a P2TR address that this wallet would otherwise have produced via
    /// [`Self::new_address`] — the two methods are intentionally tied together so that
    /// callers can use either flavour interchangeably and rely on the wallet to keep its
    /// keychain cursor / gap-fill state consistent.
    fn new_internal_key(&mut self) -> Result<XOnlyPublicKey>;

    /// This creates a PSBT for use with the depositTx (but not limited to). You specify the
    /// recipients, consisting of the deposit- (and trade-)amount and spk, and the
    /// `trade_fee_outputs`. This method returns a PSBT with added inputs sufficient to pay the
    /// outputs and an optional change output. NOTE: There might be no change output, if not
    /// needed. The method guarantees that it won't reorder the outputs.
    fn create_psbt(
        &mut self,
        recipients: Vec<(ScriptBuf, Amount)>,
        fee_rate: FeeRate,
    ) -> Result<Psbt>;

    fn sign_selected_inputs(
        &mut self,
        psbt: &mut Psbt,
        is_selected: &dyn Fn(&OutPoint) -> bool,
    ) -> Result<()>;

    /// Import an external private key (i.e. one not derived from the HD wallet) controlling a
    /// `tr(P, tap_tree)` output, where `P` is the untweaked internal key of `pk`. `None` means a
    /// key-path-only `tr(P)` output. After importing, a rescan should be triggered.
    fn import_private_key(
        &mut self,
        pk: Scalar,
        tap_tree: Option<TapTree<XOnlyPublicKey>>,
    ) -> Result<()>;

    /// Lock one UTXO and exclude it from coin selection. Whether the lock outlives a restart
    /// depends on the implementor: `BMPWallet` persists it at once, a bare `bdk_wallet::Wallet`
    /// only stages it for its owner's next persist, and `MemWallet` has no storage.
    fn lock_utxo(&mut self, utxo: OutPoint) -> Result<()>;
    /// List currently unspent UTXOs that are locked.
    fn list_locked_utxos(&self) -> Vec<OutPoint>;
    /// Unlocks `utxo` so it can be selected again; a coin held by [`Self::reserve_utxos`] is not
    /// unlocked and the error is [`WalletErrorKind::AlreadyReserved`].
    fn unlock_utxo(&mut self, utxo: OutPoint) -> Result<()>;
    /// Whether an outpoint is currently locked.
    fn is_utxo_locked(&self, utxo: OutPoint) -> bool;
    /// Whether a restore has not found its coins yet. Such a wallet refuses to lock a coin it
    /// does not know, so a lock taken again for a trade must wait until it has recovered. No
    /// default: a wrapper that left it out would answer `false` for a restore, and the trades
    /// would take their steps as done while every lock fails.
    fn is_recovering(&self) -> bool;
    /// Whether this wallet keeps reservations of trade keys ([`Self::new_internal_key`]) and holds
    /// none. The seed words do not carry them, so a restore holds none until its next trade key:
    /// over live trades, their key and address indices can then be handed out again (ADR-0004
    /// D5). A wallet that keeps no reservations answers `false`.
    fn holds_no_trade_key(&self) -> bool;
    /// Holds `outpoints` for `owner` until [`Self::release_utxos`] of that owner (ADR-0003 D4
    /// (e)). An owner names one purpose, as a release ends all its holds: the daemon's owner is
    /// the trade id, for the trade's Redirect reserve only, and a hold of another kind needs an
    /// owner of its own. Coin selection skips them as locked coins, but a CPFP child funded by
    /// [`cpfp::CpfpFunding::Reserve`] may spend one. A coin need not exist yet, such as an output
    /// of a tx not signed yet. Compare-and-set: what the owner holds already changes nothing, and
    /// if another owner holds one, nothing changes and the error is
    /// [`WalletErrorKind::AlreadyReserved`]. Durable before it returns where the implementor has
    /// storage; one without a way to tell owners apart answers
    /// [`WalletErrorKind::ReservationUnsupported`].
    fn reserve_utxos(&mut self, owner: &str, outpoints: &[OutPoint]) -> Result<()>;
    /// Ends every hold of `owner` and unlocks its coins, which it returns. Releasing nothing
    /// succeeds.
    fn release_utxos(&mut self, owner: &str) -> Result<Vec<OutPoint>>;
    /// Every held outpoint with its owner.
    fn reserved_utxos(&self) -> Vec<(OutPoint, String)>;
    /// Builds and signs a child of an unconfirmed tx that pays this wallet, such as the anchor of
    /// a Warning Tx, so that the two confirm together at the request's target (ADR-0003 D4 (b)).
    /// The child is not broadcast nor recorded: it goes out with its parent as a package.
    fn build_cpfp_child(&mut self, request: &CpfpRequest<'_>) -> Result<Transaction>;
    /// Stops counting the unconfirmed `txid`, and what spends it, as pending, as `winner`, a
    /// competing spend of one of its inputs, confirmed: no compact block filter sync reports a
    /// tx evicted, so the coins it spends would stay spent for good. A tx last seen in a block
    /// that a reorg took out stays pending whatever its eviction, until a tx that conflicts with
    /// it is canonical, so `winner` is then recorded as seen, and a wallet that persists stores
    /// it with its own txs (each imported key's wallet too), although it may pay none of the
    /// wallet's scripts and is in none of the wallet's tx listings. Local bookkeeping only: a tx
    /// that confirms after all is canonical again from its block. A txid the wallet does not
    /// hold, or no longer holds as pending, changes nothing.
    ///
    /// # Errors
    /// [`WalletErrorKind::TransactionConfirmed`] while the wallet still sees it, or a tx that
    /// spends it, confirmed, as before it synced a reorg; nothing is changed then.
    /// [`WalletErrorKind::NoConflict`] if it stays pending, as `winner` spends none of its
    /// inputs.
    fn forget_conflicted_tx(&mut self, txid: Txid, winner: &Transaction) -> Result<()>;
    /// Builds and signs the reclaim of `coins`: one tx that spends exactly these unspent coins
    /// of this wallet, locked ones included, to a fresh change address at `fee_rate` (ADR-0005
    /// D7, see [`crate::reclaim`]). It double-spends the Deposit Tx whose inputs they are. The tx
    /// is not broadcast nor recorded; a coin this wallet cannot sign fails the whole call.
    fn build_reclaim_tx(&mut self, coins: &[OutPoint], fee_rate: FeeRate) -> Result<Transaction>;
}

pub struct MemWallet {
    wallet: Wallet,
    client: BdkElectrumClient<Client>,
}

const BATCH_SIZE: usize = 5;

pub(crate) static LIBSECP256K1_CTX: LazyLock<secp256k1::Secp256k1<secp256k1::All>> =
    LazyLock::new(secp256k1::Secp256k1::new);

impl MemWallet {
    pub fn public_descriptor(&self, chain: KeychainKind) -> &ExtendedDescriptor {
        self.wallet.public_descriptor(chain)
    }

    pub fn new(client: BdkElectrumClient<Client>) -> Result<Self> {
        let mut seed: [u8; 32] = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);

        let network: Network = Network::Regtest;
        let xprv: Xpriv = Xpriv::new_master(network, &seed)?;

        let (descriptor, external_map, _) =
            Bip86(xprv, KeychainKind::External).build(network.into())?;
        let (change_descriptor, internal_map, _) =
            Bip86(xprv, KeychainKind::Internal).build(network.into())?;

        let wallet = Wallet::create(descriptor, change_descriptor)
            .network(network)
            .keymap(KeychainKind::External, external_map)
            .keymap(KeychainKind::Internal, internal_map)
            .create_wallet_no_persist()?;

        Ok(Self { wallet, client })
    }

    pub fn sync(&mut self) -> Result<()> {
        // Populate the electrum client's transaction cache so it doesn't re-download transaction we
        // already have.
        self.client
            .populate_tx_cache(self.wallet.tx_graph().full_txs().map(|tx_node| tx_node.tx));

        let request = self.wallet.start_full_scan().inspect({
            let mut stdout = std::io::stdout();
            // let mut once = HashSet::<KeychainKind>::new();
            move |_k, _spk_i, _| {
                stdout.flush().expect("must flush");
            }
        });
        tracing::info!("requesting update...");
        let update = self
            .client
            .full_scan(request, STOP_GAP, BATCH_SIZE, false)?;
        self.wallet.apply_update(update)?;
        Ok(())
    }

    pub fn balance(&self) -> Amount {
        self.wallet.balance().trusted_spendable()
    }

    pub fn reveal_next_address(&mut self) -> AddressInfo {
        self.wallet.reveal_next_address(KeychainKind::External)
    }

    pub fn next_unused_address(&mut self) -> AddressInfo {
        self.wallet.next_unused_address(KeychainKind::External)
    }
}

pub(crate) trait WalletExt {
    fn update_psbt_with_derivation_paths(&self, psbt: &mut Psbt);
}

impl WalletExt for Wallet {
    fn update_psbt_with_derivation_paths(&self, psbt: &mut Psbt) {
        for input in &mut psbt.inputs {
            for key in input.tap_key_origins.keys() {
                let spk = ScriptBuf::new_p2tr(&*LIBSECP256K1_CTX, *key, None);
                if let Some((keychain, index)) = self.derivation_of_spk(spk) {
                    let desc = self
                        .public_descriptor(keychain)
                        .at_derivation_index(index)
                        .expect("child can't be hardened");
                    if let Descriptor::Tr(tr) = desc {
                        let ik = tr.internal_key();
                        let pub_key = ik.to_public_key().inner;
                        let key_source = (
                            ik.master_fingerprint(),
                            ik.full_derivation_path().expect("descriptor is definite"),
                        );
                        input.bip32_derivation.insert(pub_key, key_source);
                    }
                }
            }
        }
    }
}

impl WalletExt for MemWallet {
    fn update_psbt_with_derivation_paths(&self, psbt: &mut Psbt) {
        self.wallet.update_psbt_with_derivation_paths(psbt);
    }
}

impl ProtocolWalletApi for MemWallet {
    fn network(&self) -> Network {
        self.wallet.network()
    }

    fn new_address(&mut self) -> Result<Address> {
        self.wallet.new_address()
    }

    fn new_internal_key(&mut self) -> Result<XOnlyPublicKey> {
        self.wallet.new_internal_key()
    }

    fn create_psbt(
        &mut self,
        recipients: Vec<(ScriptBuf, Amount)>,
        fee_rate: FeeRate,
    ) -> Result<Psbt> {
        self.wallet.create_psbt(recipients, fee_rate)
    }

    fn sign_selected_inputs(
        &mut self,
        psbt: &mut Psbt,
        is_selected: &dyn Fn(&OutPoint) -> bool,
    ) -> Result<()> {
        self.wallet.sign_selected_inputs(psbt, is_selected)
    }

    fn import_private_key(
        &mut self,
        _pk: Scalar,
        _tap_tree: Option<TapTree<XOnlyPublicKey>>,
    ) -> Result<()> {
        // `MemWallet` is an in-memory wallet that doesn't currently support imported keys.
        // If/when this is needed, mirror the `BMPWallet` implementation.
        Err(WalletErrorKind::ImportUnsupported)
    }

    fn lock_utxo(&mut self, utxo: OutPoint) -> Result<()> {
        self.wallet.lock_outpoint(utxo);
        Ok(())
    }

    fn list_locked_utxos(&self) -> Vec<OutPoint> {
        self.wallet.list_locked_unspent().collect()
    }

    fn unlock_utxo(&mut self, utxo: OutPoint) -> Result<()> {
        self.wallet.unlock_outpoint(utxo);
        Ok(())
    }

    fn is_utxo_locked(&self, utxo: OutPoint) -> bool {
        self.wallet.is_outpoint_locked(utxo)
    }

    fn is_recovering(&self) -> bool {
        chain_data_source::is_recovering(&self.wallet)
    }

    fn holds_no_trade_key(&self) -> bool {
        false
    }

    /// `MemWallet` keeps no owners; `BMPWallet` does.
    fn reserve_utxos(&mut self, _owner: &str, _outpoints: &[OutPoint]) -> Result<()> {
        Err(WalletErrorKind::ReservationUnsupported)
    }

    fn release_utxos(&mut self, _owner: &str) -> Result<Vec<OutPoint>> {
        Ok(vec![])
    }

    fn reserved_utxos(&self) -> Vec<(OutPoint, String)> {
        vec![]
    }

    fn build_cpfp_child(&mut self, request: &CpfpRequest<'_>) -> Result<Transaction> {
        self.wallet.build_cpfp_child(request)
    }

    fn forget_conflicted_tx(&mut self, txid: Txid, winner: &Transaction) -> Result<()> {
        self.wallet.forget_conflicted_tx(txid, winner)
    }

    fn build_reclaim_tx(&mut self, coins: &[OutPoint], fee_rate: FeeRate) -> Result<Transaction> {
        self.wallet.build_reclaim_tx(coins, fee_rate)
    }
}

impl ProtocolWalletApi for Wallet {
    fn network(&self) -> Network {
        self.network()
    }

    fn new_address(&mut self) -> Result<Address> {
        // For privacy, always get fresh addresses for the trade protocol.
        // FIXME: Need to find a way to prevent gaps of unused addresses from growing too large.
        Ok(self.reveal_next_address(KeychainKind::External).address)
    }

    fn new_internal_key(&mut self) -> Result<XOnlyPublicKey> {
        let index = self.reveal_next_address(KeychainKind::External).index;
        internal_key_at_index(self, index)
    }

    fn create_psbt(
        &mut self,
        recipients: Vec<(ScriptBuf, Amount)>,
        fee_rate: FeeRate,
    ) -> Result<Psbt> {
        finish_standard_psbt(self.build_tx(), recipients, fee_rate)
    }

    fn sign_selected_inputs(
        &mut self,
        psbt: &mut Psbt,
        is_selected: &dyn Fn(&OutPoint) -> bool,
    ) -> Result<()> {
        sign_selected_inputs_with(self, psbt, is_selected, |w, p, opts| {
            Self::sign(w, p, opts)?;
            Ok(())
        })
    }

    fn import_private_key(
        &mut self,
        _pk: Scalar,
        _tap_tree: Option<TapTree<XOnlyPublicKey>>,
    ) -> Result<()> {
        // `bdk_wallet::Wallet` has no place for external keys; `BMPWallet` has.
        Err(WalletErrorKind::ImportUnsupported)
    }

    fn lock_utxo(&mut self, utxo: OutPoint) -> Result<()> {
        self.lock_outpoint(utxo);
        Ok(())
    }

    fn list_locked_utxos(&self) -> Vec<OutPoint> {
        self.list_locked_unspent().collect()
    }

    fn unlock_utxo(&mut self, utxo: OutPoint) -> Result<()> {
        self.unlock_outpoint(utxo);
        Ok(())
    }

    fn is_utxo_locked(&self, utxo: OutPoint) -> bool {
        self.is_outpoint_locked(utxo)
    }

    fn is_recovering(&self) -> bool {
        chain_data_source::is_recovering(self)
    }

    fn holds_no_trade_key(&self) -> bool {
        false
    }

    /// A bare `bdk_wallet::Wallet` has no place for owners; `BMPWallet` has.
    fn reserve_utxos(&mut self, _owner: &str, _outpoints: &[OutPoint]) -> Result<()> {
        Err(WalletErrorKind::ReservationUnsupported)
    }

    fn release_utxos(&mut self, _owner: &str) -> Result<Vec<OutPoint>> {
        Ok(vec![])
    }

    fn reserved_utxos(&self) -> Vec<(OutPoint, String)> {
        vec![]
    }

    fn build_cpfp_child(&mut self, request: &CpfpRequest<'_>) -> Result<Transaction> {
        let locked: Vec<OutPoint> = self.list_locked_unspent().collect();
        cpfp::build_cpfp_child(self, request, &|outpoint| locked.contains(&outpoint))
    }

    /// Marks `txid` alone evicted. That covers the trait's promise: `bdk_chain` keeps no tx
    /// canonical that spends a non-canonical one, so what spends it stops being pending too, and
    /// a tx with a confirmed descendant is itself confirmed (transitively), so it is refused.
    /// `winner` is recorded only where the eviction is not enough ([`displace_with`]).
    fn forget_conflicted_tx(&mut self, txid: Txid, winner: &Transaction) -> Result<()> {
        let last_seen = match self.get_tx(txid).map(|tx| tx.chain_position) {
            None => return Ok(()),
            Some(ChainPosition::Confirmed { .. }) => {
                return Err(WalletErrorKind::TransactionConfirmed(txid));
            }
            Some(ChainPosition::Unconfirmed { last_seen, .. }) => last_seen.unwrap_or(0),
        };
        // A tx stays canonical while its eviction is older than its last sighting.
        let now = UNIX_EPOCH
            .elapsed()
            .map_err(WalletErrorKind::generic)?
            .as_secs();
        self.apply_evicted_txs([(txid, now.max(last_seen))]);
        if displace_with(self, txid, winner, now)? {
            return Err(WalletErrorKind::NoConflict(txid));
        }
        Ok(())
    }

    fn build_reclaim_tx(&mut self, coins: &[OutPoint], fee_rate: FeeRate) -> Result<Transaction> {
        reclaim::build_reclaim_tx(self, coins, fee_rate)
    }
}

/// Records `winner` as seen at `seen_at` when the evicted `txid` is still canonical in `wallet`,
/// and returns whether `txid` still is after that. `bdk_chain` keeps a tx whose only block left
/// the best chain canonical, as unconfirmed, whatever its eviction, until a tx that conflicts
/// with it is canonical; a seen tx is, while it was seen after its own last eviction.
pub(crate) fn displace_with(
    wallet: &mut Wallet,
    txid: Txid,
    winner: &Transaction,
    seen_at: u64,
) -> Result<bool> {
    if wallet.get_tx(txid).is_none() {
        return Ok(false);
    }
    let winner_txid = winner.compute_txid();
    let seen_at = match wallet.tx_graph().get_last_evicted(winner_txid) {
        Some(evicted) => seen_at.max(evicted.saturating_add(1)),
        None => seen_at,
    };
    let mut tx_update = TxUpdate::default();
    tx_update.txs = vec![Arc::new(winner.clone())];
    tx_update.seen_ats = [(winner_txid, seen_at)].into();
    wallet.apply_update(Update {
        tx_update,
        ..Update::default()
    })?;
    Ok(wallet.get_tx(txid).is_some())
}

/// Sign the wallet-owned inputs of `psbt` using the supplied `sign` closure, then transfer the
/// resulting signatures and witness data for any input matched by `is_selected` back into the
/// caller's PSBT — finalizing any selected input that BDK left only partially signed (e.g. a
/// multi-sig Taproot script-path spend) via the `miniscript` library.
///
/// The signing step is delegated to a closure so each `ProtocolWalletApi` flavour can plug in
/// its own primitive (`Wallet::sign`, `BMPWallet::sign`, etc.) while the surrounding
/// PSBT-clone / derivation-path-update / signature-transfer / finalize boilerplate stays in
/// one place. Mirrors how `internal_key_at_index` is shared.
pub(crate) fn sign_selected_inputs_with<W, F>(
    wallet: &mut W,
    psbt: &mut Psbt,
    is_selected: &dyn Fn(&OutPoint) -> bool,
    sign: F,
) -> Result<()>
where
    W: WalletExt + ?Sized,
    F: FnOnce(&mut W, &mut Psbt, SignOptions) -> Result<()>,
{
    if !is_well_formed_psbt(psbt) {
        return Err(MalformedPsbt);
    }
    let mut psbt_copy = psbt.clone();
    // Populate the BIP32 derivation paths before BDK can finalize the inputs we own. Also
    // tell BDK to trust the witness UTXO since the full previous transactions are not
    // carried in the PSBT.
    wallet.update_psbt_with_derivation_paths(&mut psbt_copy);
    sign(
        wallet,
        &mut psbt_copy,
        SignOptions {
            trust_witness_utxo: true,
            ..SignOptions::default()
        },
    )?;
    for i in 0..psbt.inputs.len() {
        if is_selected(&psbt.unsigned_tx.input[i].previous_output) {
            psbt.inputs[i].final_script_sig = psbt_copy.inputs[i].final_script_sig.take();
            psbt.inputs[i].final_script_witness = psbt_copy.inputs[i].final_script_witness.take();
            psbt.inputs[i].tap_script_sigs = mem::take(&mut psbt_copy.inputs[i].tap_script_sigs);

            if !psbt.inputs[i].tap_script_sigs.is_empty() {
                // BDK couldn't finalize the selected input (e.g. a multi-sig Taproot script
                // path). Try to finalize it ourselves using the `miniscript` lib, ignoring
                // any errors that might occur.
                let _ = psbt.finalize_inp_mut(&*LIBSECP256K1_CTX, i);
            }
        }
    }
    Ok(())
}

/// Apply the standard PSBT-builder configuration used by the trade protocol — untouched output
/// ordering, zero locktime, given fee rate, given recipients — and finish the builder. Generic
/// over the coin-selection algorithm so the same helper serves `Wallet`, `MemWallet`, and
/// `BMPWallet`.
pub(crate) fn finish_standard_psbt<Cs: CoinSelectionAlgorithm>(
    mut builder: TxBuilder<'_, Cs>,
    recipients: Vec<(ScriptBuf, Amount)>,
    fee_rate: FeeRate,
) -> Result<Psbt> {
    builder
        .ordering(TxOrdering::Untouched)
        .nlocktime(absolute::LockTime::ZERO)
        .fee_rate(fee_rate)
        .set_recipients(recipients);
    Ok(builder.finish()?)
}

/// Derive the X-only Taproot internal public key at the given external-keychain derivation
/// index, from the wallet's external descriptor. Shared by every `ProtocolWalletApi`
/// implementation so that the descriptor-walking logic isn't repeated per wallet flavour;
/// each implementor only needs to decide *which* index to feed in (e.g. via
/// `reveal_next_address` or a gap-filling `next_address`).
pub(crate) fn internal_key_at_index(wallet: &Wallet, index: u32) -> Result<XOnlyPublicKey> {
    if let Descriptor::Tr(tr) = wallet.public_descriptor(KeychainKind::External) {
        let ik = tr.internal_key().clone();
        return Ok(ik
            .at_derivation_index(index)?
            .derive_public_key(&*LIBSECP256K1_CTX)?
            .to_x_only_pubkey());
    }
    Err(WalletErrorKind::NotTaprootAddress)
}

/// PSBT well-formedness predicate used as a precondition for signing. Mirrors the check
/// previously performed by the protocol crate's adapter implementations.
fn is_well_formed_psbt(psbt: &Psbt) -> bool {
    psbt.inputs.len() == psbt.unsigned_tx.input.len()
        && psbt.outputs.len() == psbt.unsigned_tx.output.len()
        && psbt
            .unsigned_tx
            .input
            .iter()
            .all(|i| i.script_sig.is_empty() && i.witness.is_empty())
}
