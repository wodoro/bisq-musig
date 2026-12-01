use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;
use std::vec;

use bdk_electrum::bdk_core::bitcoin::{Address, FeeRate, OutPoint};
use bdk_wallet::bitcoin::bip32::{ChildNumber, Xpriv};
use bdk_wallet::bitcoin::hashes::{Hash as _, HashEngine as _, sha256};
use bdk_wallet::bitcoin::hex::DisplayHex as _;
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::{
    Amount, Network, PrivateKey, Psbt, ScriptBuf, Sequence, TapNodeHash, Transaction, Txid, Weight,
    XOnlyPublicKey, consensus, psbt,
};
use bdk_wallet::chain::{
    BlockId, CanonicalizationParams, ChainPosition, ConfirmationBlockTime, FullTxOut, Merge as _,
    TxUpdate,
};
use bdk_wallet::descriptor::ExtendedDescriptor;
use bdk_wallet::keys::bip39::Mnemonic;
use bdk_wallet::miniscript::descriptor::{KeyMap, TapTree, Tr};
use bdk_wallet::miniscript::psbt::PsbtExt as _;
use bdk_wallet::rusqlite::Connection;
use bdk_wallet::signer::{InputSigner as _, SignerContext, SignerError, SignerWrapper};
use bdk_wallet::template::{Bip86, DescriptorTemplate as _};
use bdk_wallet::{
    AddressInfo, Balance, KeychainKind, LocalOutput, PersistedWallet, SignOptions, TxBuilder, Utxo,
    Wallet, WeightedUtxo,
};
use rand::RngCore as _;
use secp::Scalar;
use zeroize::Zeroizing;

use crate::chain_data_source::ChainDataSource;
use crate::coin_selection::{AlwaysSpendImportedFirst, SpendImportedOnly};
use crate::cpfp::{self, CpfpRequest};
use crate::error::WalletErrorKind::InvalidUTXO;
use crate::error::{Result, WalletErrorKind};
use crate::password::Password;
use crate::persisted::{BMPDatabase, BMPWalletPersister as _, DBStorage, PersistenceError};
use crate::protocol_wallet_api::{
    ProtocolWalletApi, WalletExt, displace_with, finish_standard_psbt, internal_key_at_index,
    sign_selected_inputs_with,
};
use crate::reclaim;
use crate::reservation::CoinReservations;
use crate::utils::{derive_key_from_password, key_verifier};
use crate::wallet_info::{PubAddressInfo, TxInfo, TxInputInfo, TxOutputInfo, UtxoInfo};
/// An external (non-HD) private key imported into the wallet, together with the Taproot output
/// template it controls: `tr(P, tap_tree)` where `P` is the (untweaked) internal key derived from
/// `secret`. A missing tap tree means a key-path-only output (`tr(P)`, as in BIP86).
///
/// The full descriptor is kept (rather than just the merkle root) because BDK wallets are
/// descriptor-driven: it is what lets the per-key sub-wallet in [`load_imported_wallets`] watch
/// the right script pubkey, and what [`BMPWallet::imported_utxos`] and [`WalletApi::sign`] use
/// to recognise and tweak-sign the output.
///
/// Its `Debug` output never shows the secret (RW-20).
#[derive(Clone, PartialEq, Eq)]
pub struct ImportedKey {
    secret: Scalar,
    descriptor: Tr<XOnlyPublicKey>,
}

impl std::fmt::Debug for ImportedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedKey")
            .field("secret", &"<redacted>")
            .field("descriptor", &self.descriptor)
            .finish()
    }
}

impl ImportedKey {
    pub fn new(secret: Scalar, tap_tree: Option<TapTree<XOnlyPublicKey>>) -> Result<Self> {
        let descriptor = Tr::new(Self::internal_key_of(&secret), tap_tree)?;
        Ok(Self { secret, descriptor })
    }

    /// Rebuild from the persisted `tr(..)` descriptor string; checks that it belongs to `secret`.
    pub(crate) fn from_descriptor_str(secret: Scalar, descriptor: &str) -> Result<Self> {
        let descriptor: Tr<XOnlyPublicKey> = descriptor.parse()?;
        if *descriptor.internal_key() != Self::internal_key_of(&secret) {
            return Err(WalletErrorKind::MismatchedDescriptor);
        }
        Ok(Self { secret, descriptor })
    }

    fn internal_key_of(secret: &Scalar) -> XOnlyPublicKey {
        XOnlyPublicKey::from_slice(&secret.base_point_mul().serialize_xonly())
            .expect("Should be valid xonly pubkey")
    }

    pub const fn secret(&self) -> Scalar {
        self.secret
    }

    pub fn internal_key(&self) -> XOnlyPublicKey {
        *self.descriptor.internal_key()
    }

    pub fn tap_tree(&self) -> Option<&TapTree<XOnlyPublicKey>> {
        self.descriptor.tap_tree().as_ref()
    }

    pub const fn descriptor(&self) -> &Tr<XOnlyPublicKey> {
        &self.descriptor
    }

    pub fn merkle_root(&self) -> Option<TapNodeHash> {
        self.descriptor.spend_info().merkle_root()
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        self.descriptor.script_pubkey()
    }
}

pub(crate) const STOP_GAP: usize = 50;

/// Unrevealed scripts a chain source watches past the last revealed index of each keychain.
/// It covers every address the GUI may hand out unused (see [`BMPWallet::next_address`]), so
/// that a restored wallet, which has revealed nothing, sees its first payments. BDK's default
/// is 25.
#[expect(clippy::cast_possible_truncation, reason = "STOP_GAP is 50")]
const LOOKAHEAD: u32 = STOP_GAP as u32;

/// The lookahead of a wallet restored from seed words, until its first sync completes, also
/// across a restart (a wallet whose chain is still at genesis is loaded with it). Its first sync
/// scans from genesis for this many scripts per keychain, and scans again past the highest
/// used index while one is found near the edge (see [`ChainDataSource`]), so the original
/// wallet's history is found even where its gaps exceed [`STOP_GAP`]. A new wallet reopened
/// before its first sync completes gets it too; it then watches more scripts, without a repeat.
pub const RESTORE_LOOKAHEAD: u32 = 1_000;

/// The gap of unused external indices that a restore through [`BMPWallet::restore`] crosses at
/// most, within its first recovery pass, and four fifths of it, beyond which each new trade
/// reservation logs a warning. A gap that spans the edge of a pass is crossed only up to
/// [`STOP_GAP`] (see [`BMPWallet::release_address`]).
const RESTORE_GAP: u32 = RESTORE_LOOKAHEAD - LOOKAHEAD;
const RESTORE_GAP_WARNING: u32 = RESTORE_GAP / 5 * 4;

/// Witness weight of a key-path spend of an imported key: a 64-byte BIP340 signature with
/// `SIGHASH_DEFAULT` (what [`WalletApi::sign`] makes) and its length byte. Miniscript's 66 adds an
/// explicit sighash byte this wallet never uses.
const IMPORTED_KEY_SPEND_WEIGHT: Weight = Weight::from_wu(65);

pub(crate) struct ImportedWallet {
    pub(crate) wallet: PersistedWallet<Connection>,
    db_name: String,
    #[cfg(any(test, feature = "test-utils"))]
    db: Option<Connection>,
}

impl ImportedWallet {
    fn persist(&mut self, storage: &DBStorage, db_key: &[u8; 32]) -> Result<bool> {
        if self.wallet.staged().is_none() {
            return Ok(false);
        }

        #[cfg(any(test, feature = "test-utils"))]
        if let Some(db) = self.db.as_mut() {
            return Ok(self.wallet.persist(db)?);
        }

        let mut db = storage
            .sibling(&self.db_name)
            .open_keyed(&self.db_name, db_key)?;
        Ok(self.wallet.persist(&mut db)?)
    }
}

/// Confirmation count at chain tip `tip_height` for a chain position: `0` while unconfirmed.
const fn confirmations(tip_height: u32, block_height: Option<u32>) -> u32 {
    match block_height {
        Some(height) => tip_height.saturating_add(1).saturating_sub(height),
        None => 0,
    }
}

/// A transaction of [`BMPWallet::list_transactions`], merged over all graphs.
struct TxEntry {
    tx: Arc<Transaction>,
    position: ChainPosition<ConfirmationBlockTime>,
    sent: Amount,
    received: Amount,
    /// The tip of the graph that supplied `position`, which its confirmations count up to.
    tip_height: u32,
}

pub struct BMPWallet {
    wallet: PersistedWallet<Connection>,
    imported_keys: HashMap<ScriptBuf, ImportedKey>,
    imported_wallets: Vec<ImportedWallet>,
    signers_loaded: bool,
    db: BMPDatabase<Connection>,
    /// Per keychain, the index of the unused address [`Self::next_address`] handed out last
    /// once the gap was full, mirrored in [`Self::ADDRESS_CURSORS_TABLE`] (RW-04).
    address_cursors: BTreeMap<KeychainKind, u32>,
    /// External indices handed out to trades, mirrored in [`Self::RESERVED_ADDRESSES_TABLE`]:
    /// `false` while a trade holds the index, `true` once released.
    address_reservations: BTreeMap<u32, bool>,
    /// The reserved indices whose internal key went into a multisig key, mirrored in
    /// [`Self::RESERVED_KEYS_TABLE`]. They are never released.
    key_reservations: BTreeSet<u32>,
    /// Coins held for trades by trade id (ADR-0003 D4 (e)), mirrored in
    /// [`Self::COIN_RESERVATIONS_TABLE`]; each is also locked, so coin selection skips it.
    coin_reservations: CoinReservations,
    /// Argon2 salt backing the current database key, mirrored on disk as `<db_path>.salt`.
    salt: Vec<u8>,
    /// SHA-256 fingerprint of the `SQLCipher` key currently in force. Retained so a caller-
    /// supplied password can be *verified* (re-derive, fingerprint, compare) without keeping the
    /// plaintext password — or the key itself — in memory: the derived key only exists
    /// transiently, for `PRAGMA key`/`rekey`, and is zeroized right after use.
    key_verifier: [u8; 32],
    /// Unique to this open wallet in the process, so that a sync prepared on it is never
    /// applied to another one, such as the restore of the same seed words after a close.
    instance: u64,
    /// The scan copies of the last sync that applied, for the next prepare.
    kept_copies: split_sync::KeptCopies,
    /// Whether a reload of [`Self::end_restore_lookahead`] failed in this run, so that the
    /// failures after it are logged at debug.
    reload_failed: bool,
}

/// A new [`BMPWallet::instance`].
fn next_instance() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The hardened path `m/1299534695'/c'/0'` (`MuSg`, c = 0 on mainnet and 1 elsewhere) of the
/// trade store key; the middle entry is replaced by the network's coin index.
const TRADE_STORE_KEY_PATH: [u32; 3] = [0x4d75_5367, 0, 0];
const TRADE_STORE_KEY_TAG: &str = "bisq-musig/trade-store/v1";
/// The tag of the `SQLCipher` key of the imported keys' wallet databases (RW-19), on the same
/// path: seed-derived, so a password change needs no rekey of them.
const IMPORTED_WALLETS_KEY_TAG: &str = "bisq-musig/imported-wallets/v1";

struct Bip86Keys {
    external: (ExtendedDescriptor, KeyMap),
    internal: (ExtendedDescriptor, KeyMap),
}

impl BMPWallet {
    pub(crate) const RESERVED_ADDRESSES_TABLE: &'static str = "bmp_reserved_addresses";
    /// Same rows as [`Self::RESERVED_ADDRESSES_TABLE`], never released.
    pub(crate) const RESERVED_KEYS_TABLE: &'static str = "bmp_reserved_keys";
    pub(crate) const ADDRESS_CURSORS_TABLE: &'static str = "bmp_address_cursors";
    pub(crate) const COIN_RESERVATIONS_TABLE: &'static str = "bmp_coin_reservations";

    const fn keychain_code(key_chain: KeychainKind) -> u8 {
        match key_chain {
            KeychainKind::External => 0,
            KeychainKind::Internal => 1,
        }
    }

    /// Creates the table of [`Self::address_cursors`] if needed and reads it. A row of an
    /// unknown keychain is skipped.
    fn load_address_cursors(db: &mut Connection) -> Result<BTreeMap<KeychainKind, u32>> {
        Connection::init_address_cursors(db, Self::ADDRESS_CURSORS_TABLE)?;
        Ok(
            Connection::load_address_cursors(db, Self::ADDRESS_CURSORS_TABLE)?
                .into_iter()
                .filter_map(|(code, index)| {
                    [KeychainKind::External, KeychainKind::Internal]
                        .into_iter()
                        .find(|k| Self::keychain_code(*k) == code)
                        .map(|k| (k, index))
                })
                .collect(),
        )
    }

    /// Creates the reservation tables if needed and reads them: the address reservations, and
    /// the indices held by multisig keys.
    fn load_reservations(db: &mut Connection) -> Result<(BTreeMap<u32, bool>, BTreeSet<u32>)> {
        Connection::init_reserved_addresses(db, Self::RESERVED_ADDRESSES_TABLE)?;
        Connection::init_reserved_addresses(db, Self::RESERVED_KEYS_TABLE)?;
        let addresses = Connection::load_reserved_addresses(db, Self::RESERVED_ADDRESSES_TABLE)?
            .into_iter()
            .collect();
        let keys = Connection::load_reserved_addresses(db, Self::RESERVED_KEYS_TABLE)?
            .into_iter()
            .map(|(index, _)| index)
            .collect();
        Ok((addresses, keys))
    }

    /// Creates the coin reservation table if needed and reads it.
    fn load_coin_reservations(db: &mut Connection) -> Result<CoinReservations> {
        Connection::init_coin_reservations(db, Self::COIN_RESERVATIONS_TABLE)?;
        Ok(
            Connection::load_coin_reservations(db, Self::COIN_RESERVATIONS_TABLE)?
                .into_iter()
                .collect(),
        )
    }

    /// Locks every held coin again, as a stop between a hold's row and its lock leaves the coin
    /// selectable.
    fn lock_reserved_coins(mut self) -> Result<Self> {
        self.relock_reserved_coins()?;
        Ok(self)
    }

    /// [`Self::lock_reserved_coins`] in place.
    fn relock_reserved_coins(&mut self) -> Result<()> {
        let unlocked: Vec<OutPoint> = self
            .coin_reservations
            .to_vec()
            .into_iter()
            .map(|(outpoint, _)| outpoint)
            .filter(|outpoint| !self.is_outpoint_locked(*outpoint))
            .collect();
        if !unlocked.is_empty() {
            for outpoint in unlocked {
                self.lock_outpoint(outpoint);
            }
            self.persist()?;
        }
        Ok(())
    }

    /// Loads the HD wallet again with [`LOOKAHEAD`] once a restore's recovery is applied and
    /// saved, as a restart loads it, so that the scans of the rest of the run derive and match
    /// that many scripts per keychain past the revealed ones, not [`RESTORE_LOOKAHEAD`]. Called
    /// right after a sync is saved. The reload drops the signing keys, which
    /// [`Self::load_signers`] gives back at the next signature. A reload that fails leaves the
    /// wallet as it is, correct and only slower to sync, and is tried again at the next applied
    /// sync; only the first failure of a run is warned of.
    fn end_restore_lookahead(&mut self) {
        if self.wallet.latest_checkpoint().height() == 0
            || self.wallet.spk_index().lookahead() <= LOOKAHEAD
            || self.db.is_closed()
        {
            return;
        }
        let network = self.wallet.network();
        match Self::load_hd_wallet(&mut self.db, network, LOOKAHEAD) {
            Ok(Some(wallet)) => {
                self.wallet = wallet;
                self.signers_loaded = false;
                tracing::info!("The recovery is applied: the wallet watches its normal lookahead.");
                if let Err(e) = self.relock_reserved_coins() {
                    tracing::warn!("The held coins could not be locked again: {e}");
                }
            }
            Ok(None) => self.note_reload_failure("no wallet in the database"),
            Err(e) => self.note_reload_failure(&e.to_string()),
        }
    }

    fn note_reload_failure(&mut self, reason: &str) {
        if std::mem::replace(&mut self.reload_failed, true) {
            tracing::debug!(
                reason,
                "The wallet could not be loaded again after its recovery."
            );
        } else {
            tracing::warn!(
                reason,
                "The wallet could not be loaded again after its recovery."
            );
        }
    }

    fn bip86_keys_from_seed_phrase(network: Network, mnemonic: &Mnemonic) -> Result<Bip86Keys> {
        let seed = Zeroizing::new(mnemonic.to_seed(""));
        let xprv = Xpriv::new_master(network, &seed[..])?;

        let (external, external_map, _) =
            Bip86(xprv, KeychainKind::External).build(network.into())?;
        let (internal, internal_map, _) =
            Bip86(xprv, KeychainKind::Internal).build(network.into())?;

        Ok(Bip86Keys {
            external: (external, external_map),
            internal: (internal, internal_map),
        })
    }

    fn create_wallet_from_seed(
        db: &mut Connection,
        network: Network,
        mnemonic: &Mnemonic,
        lookahead: u32,
    ) -> Result<PersistedWallet<Connection>> {
        let Bip86Keys {
            external: (descriptor, external_map),
            internal: (change_descriptor, internal_map),
        } = Self::bip86_keys_from_seed_phrase(network, mnemonic)?;

        Ok(Wallet::create(descriptor, change_descriptor)
            .network(network)
            .lookahead(lookahead)
            .keymap(KeychainKind::External, external_map)
            .keymap(KeychainKind::Internal, internal_map)
            .create_wallet(db)?)
    }

    /// The raw `SQLCipher` key of the daemon's trade store (ADR-0004 D2): the private key at
    /// [`TRADE_STORE_KEY_PATH`] under the BIP32 master of the seed words, hashed with a tagged
    /// SHA-256. It is not part of `ProtocolWalletApi` and is never written; the caller zeroizes it
    /// on drop. A wallet restored from the seed words gives the same key.
    pub fn trade_store_key(&self) -> Result<Zeroizing<[u8; 32]>> {
        Self::seed_derived_key(
            self.network(),
            &Self::load_mnemonic(&self.db)?,
            TRADE_STORE_KEY_TAG,
        )
    }

    /// [`Self::imported_wallets_key`] of this wallet, for tests to open those databases.
    #[cfg(test)]
    pub(crate) fn imported_wallets_db_key(&self) -> Result<Zeroizing<[u8; 32]>> {
        Self::imported_wallets_key(self.network(), &self.db)
    }

    /// The `SQLCipher` key of the imported keys' wallet databases; see
    /// [`IMPORTED_WALLETS_KEY_TAG`].
    fn imported_wallets_key(network: Network, db: &Connection) -> Result<Zeroizing<[u8; 32]>> {
        Self::seed_derived_key(network, &Self::load_mnemonic(db)?, IMPORTED_WALLETS_KEY_TAG)
    }

    fn seed_derived_key(
        network: Network,
        mnemonic: &Mnemonic,
        tag: &str,
    ) -> Result<Zeroizing<[u8; 32]>> {
        let seed = Zeroizing::new(mnemonic.to_seed(""));
        let master = Xpriv::new_master(network, &seed[..])?;
        let coin = u32::from(network != Network::Bitcoin);
        let path = [TRADE_STORE_KEY_PATH[0], coin, TRADE_STORE_KEY_PATH[2]]
            .into_iter()
            .map(ChildNumber::from_hardened_idx)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let child = master.derive_priv(&Secp256k1::signing_only(), &path)?;
        let secret = Zeroizing::new(child.private_key.secret_bytes());

        let tag = sha256::Hash::hash(tag.as_bytes());
        let mut engine = sha256::Hash::engine();
        engine.input(tag.as_ref());
        engine.input(tag.as_ref());
        engine.input(&secret[..]);
        Ok(Zeroizing::new(
            sha256::Hash::from_engine(engine).to_byte_array(),
        ))
    }

    /// Reads the persisted seed phrase and parses it as BIP39.
    fn load_mnemonic(db: &Connection) -> Result<Mnemonic> {
        let text = Zeroizing::new(Connection::get_seed_phrase(db, Self::SEEDS_TABLE_NAME)?);
        Ok(Mnemonic::parse_normalized(&text)?)
    }

    pub fn list_unused_addresses_since_last_used(
        &self,
        key_chain: KeychainKind,
    ) -> impl Iterator<Item = AddressInfo> + '_ {
        let last_used = self.spk_index().last_used_index(key_chain);
        self.list_unused_addresses(key_chain)
            .filter(move |info| last_used.is_none_or(|idx| info.index > idx))
    }

    /// The address to show for receiving: a new one until `STOP_GAP` addresses are unused since
    /// the last used one, then the unused ones in turn, so that the gap stays within what a
    /// restore scans. Addresses reserved for trades are never shown.
    ///
    /// Once the gap is full an unused address is shown again, to someone else perhaps: that is
    /// the price of a gap a restore still crosses, and as no address in turn is used, none is
    /// tied to a payment. The position in the turn survives a restart (RW-04), so a restarted
    /// wallet does not show the first unused address to every new payer, and it is kept, not
    /// reset, when a new address is revealed in between.
    ///
    /// # Errors
    /// [`WalletErrorKind::Recovering`] while a restore recovers, as it would hand out index 0;
    /// a failure to save the revealed index or the position in the turn.
    pub fn next_address(&mut self, key_chain: KeychainKind) -> Result<AddressInfo> {
        self.ensure_not_recovering()?;
        let unused = self
            .list_unused_addresses_since_last_used(key_chain)
            .collect::<Vec<_>>();
        let gap_full = unused.len() >= STOP_GAP;
        let candidates = unused
            .into_iter()
            .filter(|info| {
                key_chain != KeychainKind::External
                    || !self.address_reservations.contains_key(&info.index)
            })
            .collect::<Vec<_>>();

        let addr = if gap_full && !candidates.is_empty() {
            // The first candidate after the address given out last, or the first one.
            let last = self.address_cursors.get(&key_chain).copied();
            let selected = last
                .and_then(|last| candidates.iter().find(|info| info.index > last))
                .unwrap_or(&candidates[0])
                .clone();
            Connection::store_address_cursor(
                &mut self.db,
                Self::ADDRESS_CURSORS_TABLE,
                Self::keychain_code(key_chain),
                selected.index,
            )?;
            self.address_cursors.insert(key_chain, selected.index);
            selected
        } else {
            let addr = self.reveal_next_address(key_chain);
            self.persist()?;
            addr
        };

        Ok(addr)
    }

    /// Reserves an external address for a trade (ADR-0003 D4 (a)): an unused one a trade
    /// released, or else a new index. The revealed index is persisted first, then the
    /// reservation, so the address leaves the wallet only once both are saved. A crash in
    /// between leaves an unreserved unused address, which is harmless. Refused while a restore
    /// recovers ([`WalletErrorKind::Recovering`]).
    fn reserve_address(&mut self) -> Result<AddressInfo> {
        self.ensure_not_recovering()?;
        let released = self
            .address_reservations
            .iter()
            .find(|&(&index, &released)| {
                released && !self.spk_index().is_used(KeychainKind::External, index)
            })
            .map(|(&index, _)| index);
        let info = if let Some(index) = released {
            self.peek_address(KeychainKind::External, index)
        } else {
            let info = self.reveal_next_address(KeychainKind::External);
            self.persist()?;
            let gap = self.unused_external_gap();
            if gap > RESTORE_GAP_WARNING {
                tracing::warn!(
                    "Trades hold {gap} unused addresses after the last used one; a restore from \
                     the seed words finds funds across a gap of at most {RESTORE_GAP}, and \
                     nothing releases trade addresses yet (ADR-0003 D4 (e))."
                );
            }
            info
        };
        Connection::store_reserved_address(
            &mut self.db,
            Self::RESERVED_ADDRESSES_TABLE,
            info.index,
            false,
        )?;
        self.address_reservations.insert(info.index, false);
        Ok(info)
    }

    /// The revealed external indices after the last used one, or all of them if none is used.
    pub(crate) fn unused_external_gap(&self) -> u32 {
        let revealed = self.derivation_index(KeychainKind::External);
        let used = self.spk_index().last_used_index(KeychainKind::External);
        match (revealed, used) {
            (Some(revealed), Some(used)) => revealed.saturating_sub(used),
            (Some(revealed), None) => revealed.saturating_add(1),
            (None, _) => 0,
        }
    }

    /// The addresses (and so the multisig keys) trades hold now.
    pub fn reserved_addresses(&self) -> Vec<AddressInfo> {
        self.address_reservations
            .iter()
            .filter(|&(_, &released)| !released)
            .map(|(&index, _)| self.peek_address(KeychainKind::External, index))
            .collect()
    }

    /// Ends the trade's hold on the address with `script_pubkey`. While unused, it goes back to
    /// the trades' pool and the next trade takes it, which bounds the gap of unused addresses
    /// once the trade lifecycle calls this.
    ///
    /// TODO(ADR-0003 D4 (e)): no caller yet. Until the trade lifecycle releases addresses at
    /// conditions (2) to (4), with a trade id on each row, every trade keeps its addresses for
    /// good and the gap of unused external indices grows by up to six per trade (a seller with a
    /// Redirect reserve: the trade key, four addresses and the reserve's). A restore through
    /// `BMPWallet::restore` finds funds past such a gap only within one recovery pass: the first
    /// watches `RESTORE_LOOKAHEAD` indices, and a further pass runs only from a used index
    /// within `STOP_GAP` of the last pass's edge, so only a gap of up to `STOP_GAP` is crossed
    /// for sure. Another BIP86 wallet stops at its own gap limit.
    /// Call it only once no transaction paying to the address can still confirm. Returns
    /// whether the address was reserved.
    pub fn release_address(&mut self, script_pubkey: &ScriptBuf) -> Result<bool> {
        let index = self
            .derivation_of_spk(script_pubkey.clone())
            .and_then(|(kind, index)| (kind == KeychainKind::External).then_some(index));
        self.release_index(index)
    }

    fn release_index(&mut self, index: Option<u32>) -> Result<bool> {
        let Some(index) = index.filter(|i| {
            self.address_reservations.get(i) == Some(&false) && !self.key_reservations.contains(i)
        }) else {
            return Ok(false);
        };
        Connection::store_reserved_address(
            &mut self.db,
            Self::RESERVED_ADDRESSES_TABLE,
            index,
            true,
        )?;
        self.address_reservations.insert(index, true);
        Ok(true)
    }

    /// Import an external private key (i.e. one not derived from the HD wallet) controlling a
    /// `tr(P, tap_tree)` output, `P` being the untweaked internal key of `pk`. `None` means a
    /// key-path-only `tr(P)` output. After importing, a rescan should be triggered.
    ///
    /// The key is persisted before this returns, since it may be the only way to spend its
    /// output (e.g. a trade payout). If saving fails, the key stays imported in memory and the
    /// next successful [`WalletApi::persist`] saves it. So does a retried import, which fails
    /// with [`WalletErrorKind::DuplicateKey`] only once the wallet is saved, so a caller can take
    /// that error to mean the key is on disk.
    pub fn import_private_key(
        &mut self,
        pk: Scalar,
        tap_tree: Option<TapTree<XOnlyPublicKey>>,
    ) -> Result<()> {
        let key_to_import = ImportedKey::new(pk, tap_tree)?;
        if Self::is_duplicate_imported_key(&self.imported_keys, &key_to_import) {
            <Self as WalletApi>::persist(self)?;
            return Err(WalletErrorKind::DuplicateKey);
        }

        let db_key = Self::imported_wallets_key(self.network(), &self.db)?;
        let mut imported_wallet =
            Self::load_imported_wallet(&key_to_import, self.db.storage(), self.network(), &db_key)?;
        self.seed_from_known_history(&key_to_import, &mut imported_wallet.wallet)?;
        self.imported_keys
            .insert(key_to_import.script_pubkey(), key_to_import);
        self.imported_wallets.push(imported_wallet);
        <Self as WalletApi>::persist(self)?;
        Ok(())
    }

    /// Test-only introspection of the imported keys; enable the `test-utils` feature to use it
    /// from tests in downstream crates.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn imported_keys(&self) -> Vec<ImportedKey> {
        let mut keys = self.imported_keys.values().cloned().collect::<Vec<_>>();
        keys.sort_by(|left, right| {
            left.script_pubkey()
                .as_bytes()
                .cmp(right.script_pubkey().as_bytes())
        });
        keys
    }

    /// Gives a never-synced sub-wallet the transactions the wallet's graphs already hold that
    /// fund `key` or spend those funds, so that a key imported after its funding was seen (a
    /// trade payout, whose deposit spent HD coins) shows its coins at once.
    ///
    /// When every such funding is confirmed, the sub-wallet's chain starts at the block of the
    /// lowest one (taken from the graph that confirmed it), so the next sync scans from there on
    /// and finds a later funding or spend the graphs missed, instead of rescanning from genesis.
    /// A seeded transaction confirmed higher up shows as pending until then. A funding below the
    /// lowest known one is not found: this assumes a payout key is fresh for its trade, so the
    /// trade's own funding is its first. Otherwise, including when no funding is known, the
    /// chain stays at genesis.
    fn seed_from_known_history(&self, key: &ImportedKey, sub: &mut Wallet) -> Result<()> {
        if sub.latest_checkpoint().height() != 0 {
            return Ok(());
        }
        let spk = key.script_pubkey();
        let graphs = self.graph_wallets();
        let known = || {
            graphs
                .iter()
                .flat_map(|g| g.transactions().map(move |tx| (*g, tx)))
        };
        let funded: BTreeSet<OutPoint> = known()
            .flat_map(|(_, tx)| {
                let txid = tx.tx_node.txid;
                tx.tx_node
                    .output
                    .iter()
                    .zip(0u32..)
                    .filter(|(out, _)| out.script_pubkey == spk)
                    .map(move |(_, vout)| OutPoint::new(txid, vout))
                    .collect::<Vec<_>>()
            })
            .collect();
        if funded.is_empty() {
            return Ok(());
        }

        let now = UNIX_EPOCH
            .elapsed()
            .map_err(WalletErrorKind::generic)?
            .as_secs();
        let mut update = TxUpdate::default();
        let mut seeded = BTreeSet::new();
        let mut funding_confirmed = true;
        // The lowest confirmed funding block, with the chain of the graph that confirmed it.
        let mut lowest_funding: Option<(&Wallet, BlockId)> = None;
        for (graph, tx) in known() {
            let txid = tx.tx_node.txid;
            let funds = funded.iter().any(|op| op.txid == txid);
            let spends = tx
                .tx_node
                .input
                .iter()
                .any(|i| funded.contains(&i.previous_output));
            if !(funds || spends) || !seeded.insert(txid) {
                continue;
            }
            update.txs.push(Arc::clone(&tx.tx_node.tx));
            // Keeps the tx canonical even if its block does not make it into the chain below.
            update.seen_ats.insert((txid, now));
            match tx.chain_position {
                ChainPosition::Confirmed { anchor, .. } => {
                    update.anchors.insert((anchor, txid));
                    if funds
                        && lowest_funding.is_none_or(|(_, b)| anchor.block_id.height < b.height)
                    {
                        lowest_funding = Some((graph, anchor.block_id));
                    }
                }
                ChainPosition::Unconfirmed { .. } => funding_confirmed &= !funds,
            }
        }
        let chain = lowest_funding
            .filter(|_| funding_confirmed)
            .and_then(|(graph, block)| {
                graph
                    .latest_checkpoint()
                    .get(block.height)
                    .filter(|cp| cp.block_id() == block)
            });
        let mut update = bdk_wallet::Update {
            tx_update: update,
            chain,
            ..Default::default()
        };
        if sub.apply_update(update.clone()).is_err() {
            // The chain did not connect to the sub-wallet's genesis: seed the transactions alone
            // and leave the chain to the next sync.
            update.chain = None;
            sub.apply_update(update).map_err(WalletErrorKind::generic)?;
        }
        Ok(())
    }

    /// Creates the wallet of `mnemonic` in `storage`, protected by `password`. It fails with
    /// [`WalletErrorKind::WalletAlreadyExists`] before touching anything if `storage` holds a
    /// wallet.
    ///
    /// A restored wallet has the HD keys only. Keys imported for trade payouts are not part of
    /// the seed words; they come back from the trade store (ADR-0004). Nor are the reservations
    /// of trades still open: an index such a trade holds can be handed to a new trade, so a
    /// restore with open trades is unsupported until the trade store re-reserves their indices
    /// on reload (ADR-0004 D5). It has revealed no
    /// address and has no chain history, so its first sync scans the chain from genesis, with a
    /// lookahead of [`RESTORE_LOOKAHEAD`] until that sync completes.
    pub fn restore(
        storage: DBStorage,
        mnemonic: &Mnemonic,
        password: &Password,
        network: Network,
    ) -> Result<Self> {
        Self::create(storage, mnemonic, password, network, RESTORE_LOOKAHEAD)
    }

    fn create(
        storage: DBStorage,
        mnemonic: &Mnemonic,
        password: &Password,
        network: Network,
        lookahead: u32,
    ) -> Result<Self> {
        // Never create over an existing wallet.
        if storage.db_exists(Self::DB_NAME) {
            return Err(WalletErrorKind::WalletAlreadyExists);
        }
        // A failed creation leaves no files, or every retry, a restore included, would find a
        // wallet that cannot be opened. A crash part way still does.
        let cleanup = storage.clone();
        Self::create_files(storage, mnemonic, password, network, lookahead)
            .inspect_err(|_| cleanup.remove_unfinished(Self::DB_NAME))
    }

    fn create_files(
        storage: DBStorage,
        mnemonic: &Mnemonic,
        password: &Password,
        network: Network,
        lookahead: u32,
    ) -> Result<Self> {
        let mut db = storage.open(Self::DB_NAME)?;
        let salt = storage.persist_salt(Self::DB_NAME)?;

        let key = derive_key_from_password(password, &salt)?;
        crate::persisted::apply_key(&db, key.as_str())?;

        Connection::init(
            &mut db,
            Self::IMPORTED_KEYS_TABLE_NAME,
            Self::SEEDS_TABLE_NAME,
        )?;

        let capacity =
            mnemonic.words().map(str::len).sum::<usize>() + mnemonic.word_count().saturating_sub(1);

        let mut phrase = Zeroizing::new(String::with_capacity(capacity));

        for (i, word) in mnemonic.words().enumerate() {
            if i > 0 {
                phrase.push(' ');
            }
            phrase.push_str(word);
        }

        Connection::persist_seed_phrase(&mut db, Self::SEEDS_TABLE_NAME, &phrase)?;

        let wallet = Self::create_wallet_from_seed(&mut db, network, mnemonic, lookahead)?;
        let (address_reservations, key_reservations) = Self::load_reservations(&mut db)?;
        let coin_reservations = Self::load_coin_reservations(&mut db)?;
        let address_cursors = Self::load_address_cursors(&mut db)?;

        Self {
            wallet,
            imported_keys: HashMap::new(),
            imported_wallets: Vec::new(),
            signers_loaded: true,
            db: BMPDatabase::new(storage, db),
            address_cursors,
            address_reservations,
            key_reservations,
            coin_reservations,
            salt,
            key_verifier: key_verifier(&key),
            instance: next_instance(),
            kept_copies: split_sync::KeptCopies::default(),
            reload_failed: false,
        }
        .lock_reserved_coins()
    }

    /// The tip height of each imported key's sub-wallet.
    #[cfg(test)]
    pub(crate) fn imported_tip_heights(&self) -> Vec<u32> {
        self.imported_wallets
            .iter()
            .map(|w| w.wallet.latest_checkpoint().height())
            .collect()
    }

    pub fn imported_balance(&self) -> Balance {
        self.imported_wallets
            .iter()
            .fold(Balance::default(), |balance, imported| {
                balance + imported.wallet.balance()
            })
    }

    /// The aggregate balance of currently unspent locked outputs.
    pub fn locked_balance(&self) -> Balance {
        self.balance_for_lock_state(true) + self.imported_balance_for_lock_state(true)
    }

    /// The balance available to a newly-built transaction.
    ///
    /// `full_balance` remains the complete balance breakdown, including the reserved balance of
    /// locked outputs.
    pub fn available_balance(&self) -> Balance {
        self.balance_for_lock_state(false) + self.imported_balance_for_lock_state(false)
    }

    fn wallet_balance_for_lock_state(
        wallet: &PersistedWallet<Connection>,
        locked: bool,
        is_locked: impl Fn(OutPoint) -> bool,
    ) -> Balance {
        let outpoints = wallet
            .spk_index()
            .outpoints()
            .iter()
            .copied()
            .filter(|(_, outpoint)| is_locked(*outpoint) == locked);
        wallet.tx_graph().balance(
            wallet.local_chain(),
            wallet.latest_checkpoint().block_id(),
            CanonicalizationParams::default(),
            outpoints,
            |(keychain, _), _| *keychain == KeychainKind::Internal,
        )
    }

    fn balance_for_lock_state(&self, locked: bool) -> Balance {
        Self::wallet_balance_for_lock_state(&self.wallet, locked, |outpoint| {
            self.is_outpoint_locked(outpoint)
        })
    }

    fn imported_balance_for_lock_state(&self, locked: bool) -> Balance {
        self.imported_wallets
            .iter()
            .fold(Balance::default(), |balance, imported| {
                balance
                    + Self::wallet_balance_for_lock_state(&imported.wallet, locked, |outpoint| {
                        self.is_outpoint_locked(outpoint)
                    })
            })
    }

    fn imported_unspent(
        &self,
    ) -> impl Iterator<Item = (&PersistedWallet<Connection>, LocalOutput)> + '_ {
        self.imported_wallets.iter().flat_map(|imported_wallet| {
            imported_wallet
                .wallet
                .list_unspent()
                .map(move |local| (&imported_wallet.wallet, local))
            })
    }

    fn imported_utxo_is_immature(
        wallet: &PersistedWallet<Connection>,
        local: &LocalOutput,
    ) -> bool {
        let full_txo = FullTxOut {
            chain_position: local.chain_position,
            outpoint: local.outpoint,
            txout: local.txout.clone(),
            spent_by: None,
            is_on_coinbase: wallet
                .tx_graph()
                .get_tx(local.outpoint.txid)
                .is_some_and(|tx| tx.is_coinbase()),
        };
        !full_txo.is_mature(wallet.latest_checkpoint().height())
    }

    /// The unlocked, mature and confirmed imported coins, which every transaction spends (see
    /// [`AlwaysSpendImportedFirst`]). One spending an unconfirmed coin, such as a half-deposit
    /// whose txid the trade fixes, fails with its parent if that is replaced (ADR-0003 D4 (b)).
    fn confirmed_imported_utxos(&self) -> Vec<WeightedUtxo> {
        self.imported_utxos(false)
    }

    /// The unlocked, mature imported coins, unconfirmed ones included, which a drain to the
    /// wallet itself may take.
    fn drainable_imported_utxos(&self) -> Vec<WeightedUtxo> {
        self.imported_utxos(true)
    }

    fn imported_utxos(&self, include_unconfirmed: bool) -> Vec<WeightedUtxo> {
        self.imported_unspent()
            .filter_map(|(wallet, local)| {
                if self.is_utxo_locked(local.outpoint)
                    || !(include_unconfirmed || local.chain_position.is_confirmed())
                    || Self::imported_utxo_is_immature(wallet, &local)
                {
                    return None;
                }

                let output_script_pubkey = &local.txout.script_pubkey;
                let (tap_internal_key, tap_merkle_root) = self
                    .imported_keys
                    .get(output_script_pubkey)
                    .map_or((None, None), |key| {
                        (Some(key.internal_key()), key.merkle_root())
                    });

                Some(WeightedUtxo {
                    utxo: Utxo::Foreign {
                        outpoint: local.outpoint,
                        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                        psbt_input: Box::new(psbt::Input {
                            witness_utxo: Some(local.txout),
                            tap_internal_key,
                            tap_merkle_root,
                            ..Default::default()
                        }),
                    },
                    satisfaction_weight: IMPORTED_KEY_SPEND_WEIGHT,
                })
            })
            .collect()
    }

    fn build_tx(&mut self) -> TxBuilder<'_, AlwaysSpendImportedFirst> {
        let imported_weighted_utxos = self.confirmed_imported_utxos();
        let held = self.unconfirmed_on_held_addresses();
        let coin_selection = AlwaysSpendImportedFirst(imported_weighted_utxos);
        let mut builder = self.wallet.build_tx().coin_selection(coin_selection);
        builder.unspendable(held);
        builder
    }

    /// Unconfirmed outputs on addresses a trade holds, such as the anchor or payout of a trade
    /// transaction just published: the trade may need one to bump its parent by a child
    /// (ADR-0003 D4 (b), (c)), so no other transaction may take it. Once the parent confirms
    /// the output is spendable. Confirmed ones stay selectable, unlike ADR-0003 D4 (a) asks:
    /// nothing releases a reservation yet, so excluding them would freeze every trade payout.
    fn unconfirmed_on_held_addresses(&self) -> Vec<OutPoint> {
        self.wallet
            .list_unspent()
            .filter(|utxo| {
                utxo.keychain == KeychainKind::External
                    && !utxo.chain_position.is_confirmed()
                    && self.address_reservations.get(&utxo.derivation_index) == Some(&false)
            })
            .map(|utxo| utxo.outpoint)
            .collect()
    }

    /// The full balance breakdown, combining the HD wallet with any imported keys.
    ///
    /// [`WalletApi::balance`] flattens this to a single spendable [`Amount`]; callers that need
    /// to distinguish confirmed from pending funds should use this instead.
    pub fn full_balance(&self) -> Balance {
        self.imported_balance() + self.wallet.balance()
    }

    /// Every address revealed so far on either keychain, external first.
    pub fn list_wallet_addresses(&self) -> Vec<PubAddressInfo> {
        [KeychainKind::External, KeychainKind::Internal]
            .into_iter()
            .flat_map(|kind| {
                // `derivation_index` is `None` until the keychain has revealed anything, in
                // which case the inner range is skipped entirely.
                self.wallet
                    .derivation_index(kind)
                    .into_iter()
                    .flat_map(move |last_revealed| {
                        (0..=last_revealed).map(move |index| PubAddressInfo {
                            address: self.wallet.peek_address(kind, index).address,
                        })
                    })
            })
            .collect()
    }

    /// The imported key controlling `script_pubkey`, if any.
    fn imported_key_for_script(&self, script_pubkey: &ScriptBuf) -> Option<&ImportedKey> {
        self.imported_keys.get(script_pubkey)
    }

    fn is_duplicate_imported_key(
        imported_keys: &HashMap<ScriptBuf, ImportedKey>,
        key: &ImportedKey,
    ) -> bool {
        imported_keys.contains_key(&key.script_pubkey())
            || imported_keys
                .values()
                .any(|existing| existing.internal_key() == key.internal_key())
    }

    fn insert_imported_key(
        imported_keys: &mut HashMap<ScriptBuf, ImportedKey>,
        key: ImportedKey,
    ) -> Result<()> {
        if Self::is_duplicate_imported_key(imported_keys, &key) {
            return Err(WalletErrorKind::DuplicateKey);
        }

        imported_keys.insert(key.script_pubkey(), key);
        Ok(())
    }

    /// Renders `script_pubkey` as an address, or `None` if it isn't a standard one.
    fn address_for_script(&self, script_pubkey: &ScriptBuf) -> Option<PubAddressInfo> {
        Address::from_script(script_pubkey, self.wallet.network())
            .ok()
            .map(|address| PubAddressInfo { address })
    }

    /// Confirmation count for a chain position: `0` while unconfirmed.
    fn num_confirmations_for(
        wallet: &PersistedWallet<Connection>,
        block_height: Option<u32>,
    ) -> u32 {
        confirmations(wallet.latest_checkpoint().height(), block_height)
    }

    fn num_confirmations(&self, block_height: Option<u32>) -> u32 {
        Self::num_confirmations_for(&self.wallet, block_height)
    }

    /// All unspent outputs, both the HD wallet's own and those held by imported keys.
    ///
    /// Imported outputs come directly from the corresponding imported wallets. Their `TxOut`s are
    /// also kept in the main graph so fee calculation can inspect transactions spending them.
    pub fn list_utxos(&self) -> Vec<UtxoInfo> {
        let own = self.list_unspent().map(|utxo| {
            let block_height = match utxo.chain_position {
                ChainPosition::Confirmed { anchor, .. } => Some(anchor.block_id.height),
                ChainPosition::Unconfirmed { .. } => None,
            };
            UtxoInfo {
                tx_id: utxo.outpoint.txid,
                vout: utxo.outpoint.vout,
                amount: utxo.txout.value,
                address: self.address_for_script(&utxo.txout.script_pubkey),
                num_confirmations: self.num_confirmations(block_height),
                imported: false,
                is_locked: self.is_outpoint_locked(utxo.outpoint),
            }
        });

        let imported = self
            .imported_unspent()
            .filter_map(|(wallet, local)| {
                let outpoint = local.outpoint;
                let block_height = match local.chain_position {
                    ChainPosition::Confirmed { anchor, .. } => Some(anchor.block_id.height),
                    ChainPosition::Unconfirmed { .. } => None,
                };
                self.imported_key_for_script(&local.txout.script_pubkey)
                    .map(|_| UtxoInfo {
                        tx_id: outpoint.txid,
                        vout: outpoint.vout,
                        amount: local.txout.value,
                        address: self.address_for_script(&local.txout.script_pubkey),
                        num_confirmations: Self::num_confirmations_for(wallet, block_height),
                        imported: true,
                        is_locked: self.is_outpoint_locked(outpoint),
                    })
            });

        own.chain(imported).collect()
    }

    /// Every transaction relevant to the HD wallet or an imported key, once each.
    ///
    /// Each graph records only what is relevant to itself, so a transaction touching imported
    /// coins may be missing from the HD graph or be only partly visible there. Sent and received
    /// are summed over all graphs (each counts only its own scripts), and a confirmed position
    /// in any graph wins over an unconfirmed one.
    pub fn list_transactions(&self) -> Vec<TxInfo> {
        let mut order = Vec::new();
        let mut entries: HashMap<Txid, TxEntry> = HashMap::new();
        for wallet in self.graph_wallets() {
            for wallet_tx in wallet.transactions() {
                let txid = wallet_tx.tx_node.txid;
                let (sent, received) = wallet.sent_and_received(&wallet_tx.tx_node.tx);
                if let Some(entry) = entries.get_mut(&txid) {
                    entry.sent += sent;
                    entry.received += received;
                    if !entry.position.is_confirmed() && wallet_tx.chain_position.is_confirmed() {
                        entry.position = wallet_tx.chain_position;
                        entry.tip_height = wallet.latest_checkpoint().height();
                    }
                } else {
                    order.push(txid);
                    entries.insert(
                        txid,
                        TxEntry {
                            tx: Arc::clone(&wallet_tx.tx_node.tx),
                            position: wallet_tx.chain_position,
                            sent,
                            received,
                            tip_height: wallet.latest_checkpoint().height(),
                        },
                    );
                }
            }
        }
        order
            .into_iter()
            .filter_map(|txid| {
                entries
                    .remove(&txid)
                    .map(|entry| self.tx_info(txid, &entry))
            })
            .collect()
    }

    fn tx_info(&self, txid: Txid, entry: &TxEntry) -> TxInfo {
        let tx = entry.tx.as_ref();
        // `sent` counts every input we own and `received` every output we own (change
        // included), so the difference is the true net effect on the wallet.
        let incoming = entry.received >= entry.sent;
        let amount = if incoming {
            entry.received - entry.sent
        } else {
            entry.sent - entry.received
        };

        let (block_height, timestamp) = match &entry.position {
            ChainPosition::Confirmed { anchor, .. } => {
                (Some(anchor.block_id.height), Some(anchor.confirmation_time))
            }
            // When the wallet first saw it, not 0 (shown as 1970, RW-17).
            ChainPosition::Unconfirmed {
                first_seen,
                last_seen,
            } => (None, first_seen.or(*last_seen)),
        };

        TxInfo {
            tx_id: txid,
            inputs: tx
                .input
                .iter()
                .map(|txin| TxInputInfo {
                    prev_out_tx_id: txin.previous_output.txid,
                    prev_out_index: txin.previous_output.vout,
                    sequence: txin.sequence.to_consensus_u32(),
                    script_sig: txin.script_sig.clone(),
                    witness: consensus::serialize(&txin.witness).to_lower_hex_string(),
                })
                .collect(),
            outputs: tx
                .output
                .iter()
                .map(|txout| TxOutputInfo {
                    value: txout.value,
                    address: self.address_for_script(&txout.script_pubkey),
                    script_pubkey: txout.script_pubkey.clone(),
                })
                .collect(),
            lock_time: tx.lock_time.to_consensus_u32(),
            block_height,
            timestamp,
            num_confirmations: confirmations(entry.tip_height, block_height),
            amount,
            incoming,
        }
    }

    /// Checks `password` against the key currently protecting the database, without needing the
    /// plaintext password (or the key itself) to have been retained: the freshly derived key is
    /// compared by its one-way fingerprint and dropped again.
    pub fn check_password(&self, password: &Password) -> Result<bool> {
        let key = derive_key_from_password(password, &self.salt)?;
        Ok(key_verifier(&key) == self.key_verifier)
    }

    /// Re-keys the database to `new_password`, rotating the Argon2 salt at the same time.
    ///
    /// The new salt is staged in `<db_path>.salt.new` *before* the re-key and renamed over
    /// `<db_path>.salt` after it, so the database is at no point keyed by a salt that exists
    /// nowhere on disk. A crash in between is healed on the next [`WalletApi::load_wallet`],
    /// which falls back to the staged salt and completes the rename.
    ///
    /// The result of `PRAGMA rekey` decides nothing: `SQLCipher` 4.5.3 returns success when its
    /// rewrite or commit failed (`sqlite3_rekey_v2` ends in `return SQLITE_OK`), and can leave the
    /// connection with the new write key or a lock. So the connection is closed after it, which
    /// rolls back what it left, and fresh connections prove which key every page that holds data
    /// is on (see [`DBStorage::proven_connection`]); the connection of the proof that holds
    /// becomes the wallet's:
    /// - the new key: the salt is committed and the wallet reopened with the new key. A failed
    ///   directory sync before the rename, or a failed rename, is decided by the committed salt
    ///   read back: still the old one, the change is undone by a re-key back to `old_key`, proven
    ///   as below; the new one, with no staged salt left, the rename took effect and the change
    ///   stands; unreadable or neither, nothing is undone and the wallet stays closed with its salt
    ///   files ([`WalletErrorKind::PasswordChangeUnresolved`]);
    /// - else the old key: the staged salt is removed after a directory sync, the wallet reopened
    ///   with `old_key`, and the change fails with [`WalletErrorKind::PasswordNotChanged`];
    /// - neither, as when another connection locks the file: both salt files stay for the next
    ///   load, which tries both, and the wallet stays closed, writing nothing more
    ///   ([`WalletErrorKind::PasswordChangeUnresolved`]).
    ///
    /// Refuses with [`WalletErrorKind::PasswordChangeUnfinished`] while a staged salt is on disk,
    /// as it may be the only salt of the database's key, or while the wallet is closed.
    ///
    /// This is the raw primitive and authenticates nobody: `old_key` must be the verified key in
    /// force, see [`Self::change_password`].
    fn rekey(&mut self, old_key: &str, new_password: &Password) -> Result<()> {
        let storage = self.db.storage().clone();
        if self.db.is_closed() || storage.has_staged_salt(Self::DB_NAME) {
            return Err(WalletErrorKind::PasswordChangeUnfinished);
        }
        // Made before anything is written, so that the close after the re-key cannot fail.
        let stand_in = BMPDatabase::stand_in()?;
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        let new_key = derive_key_from_password(new_password, &salt)?;

        if let Err(e) = storage.write_staged_salt(Self::DB_NAME, &salt) {
            // No key of the database is derived from it yet.
            storage.remove_staged_salt(Self::DB_NAME);
            return Err(e.into());
        }
        #[cfg(test)]
        rekey_faults::stop_after(rekey_faults::Step::StagedSalt)?;

        #[cfg(test)]
        if let Some(hook) = rekey_faults::get().before_rekey {
            hook(&self.db);
        }
        if let Err(e) = self.db.pragma_update(None, "rekey", new_key.as_str()) {
            let e = crate::persisted::without_sql(&e);
            tracing::warn!("The re-key of the wallet database failed: {e}");
        }
        #[cfg(test)]
        rekey_faults::stop_after(rekey_faults::Step::Rekey)?;
        self.db.close(stand_in);

        let Some(proven) = storage.proven_connection(Self::DB_NAME, &new_key) else {
            return self.reopen_with_old_key(old_key, WalletErrorKind::PasswordNotChanged);
        };
        if let Err(e) = Self::commit_rotated_salt(&storage) {
            // A rename can report an error after it took effect, as on a network filesystem, so
            // what is on disk decides, not the error.
            match Self::committed_salt_after_failed_rename(&storage) {
                Some(committed) if committed == salt && !storage.has_staged_salt(Self::DB_NAME) => {
                    tracing::warn!("The rename of the staged salt took effect despite: {e}");
                    if let Err(e) = storage.sync_entries() {
                        tracing::warn!(
                            "Cannot sync the wallet directory after the salt rename: {e}"
                        );
                    }
                }
                Some(committed) if committed == self.salt => {
                    // Its key is the new one, which the undo takes off the file.
                    drop(proven);
                    Self::undo_rekey(&storage, &new_key, old_key);
                    return self.reopen_with_old_key(old_key, e.into());
                }
                _ => {
                    // An undo could take the file off the only salt left of its key.
                    tracing::error!(
                        "Cannot tell whether the salt rename took effect after: {e}; the wallet \
                         is closed with its salt files kept."
                    );
                    return Err(WalletErrorKind::PasswordChangeUnresolved);
                }
            }
        }
        #[cfg(test)]
        rekey_faults::stop_after(rekey_faults::Step::Rename)?;
        self.db.reopen(proven);
        self.salt = salt.to_vec();
        self.key_verifier = key_verifier(&new_key);
        Ok(())
    }

    fn commit_rotated_salt(storage: &DBStorage) -> Result<(), PersistenceError> {
        #[cfg(test)]
        match rekey_faults::get().rename {
            Some(rekey_faults::RenameFault::Fails) => {
                return Err(std::io::Error::other("the test failed the rename").into());
            }
            Some(rekey_faults::RenameFault::FailsAfterIt) => {
                storage.commit_staged_salt(Self::DB_NAME)?;
                return Err(std::io::Error::other("the test failed the rename after it").into());
            }
            None => {}
        }
        storage.commit_staged_salt(Self::DB_NAME)
    }

    /// The committed salt as read back after its rename reported an error, or `None` if it
    /// cannot be read.
    fn committed_salt_after_failed_rename(storage: &DBStorage) -> Option<Vec<u8>> {
        #[cfg(test)]
        if rekey_faults::get().fail_salt_read {
            return None;
        }
        storage.load_salt(Self::DB_NAME).ok()
    }

    /// Re-keys the file back to `old_key` on a fresh connection, after the rename that would
    /// have committed `new_key`'s salt failed. Whether it took is for the caller to prove.
    fn undo_rekey(storage: &DBStorage, new_key: &str, old_key: &str) {
        #[cfg(test)]
        if rekey_faults::get().skip_undo {
            return;
        }
        let undone = storage
            .open_with_passphrase(Self::DB_NAME, new_key)
            .and_then(|conn| Ok(conn.pragma_update(None, "rekey", old_key)?));
        if let Err(e) = undone {
            let e = e.without_sql();
            tracing::warn!("Cannot undo the re-key of the wallet database: {e}");
        }
    }

    /// Ends a change that did not take. If the file proves to be on `old_key`, the staged salt is
    /// removed once the directory is synced, the wallet reopened with `old_key`, and the
    /// change fails with `error`. A failed sync leaves the staged salt, so a further change is
    /// refused until a reload removes it. Otherwise the wallet stays closed with both salt files
    /// on disk.
    fn reopen_with_old_key(&mut self, old_key: &str, error: WalletErrorKind) -> Result<()> {
        tracing::warn!("The wallet password was not changed: {error}");
        let storage = self.db.storage().clone();
        let Some(proven) = storage.proven_connection(Self::DB_NAME, old_key) else {
            tracing::error!(
                "Neither the old nor the new key proves to open the wallet database after a \
                 password change; the wallet is closed with both salts kept."
            );
            return Err(WalletErrorKind::PasswordChangeUnresolved);
        };
        if let Err(e) = storage.remove_staged_salt_after_sync(Self::DB_NAME) {
            tracing::warn!(
                "Cannot sync the wallet directory; the staged salt stays until the next load: {e}"
            );
        }
        self.db.reopen(proven);
        Err(error)
    }

    /// Changes the wallet password from `old_password` to `new_password`, re-keying the
    /// database and rotating the Argon2 salt (see [`Self::rekey`] for the outcomes of a failure).
    ///
    /// `old_password` must be the password currently in force, so nobody who cannot present it
    /// can rotate the key and lock the owner out. The wallet is always password-protected: a
    /// password can only be replaced, never removed, and `new_password` follows the password rules
    /// by construction (see [`Password`]).
    ///
    /// Blocks for two Argon2 derivations, the rewrite of every page and up to two reads of the
    /// file. While another connection locks the file, the re-key and each proof also wait
    /// out rusqlite's busy timeout of 5 s.
    pub fn change_password(
        &mut self,
        old_password: &Password,
        new_password: &Password,
    ) -> Result<()> {
        // One derivation checks the old password and keys the way back to it.
        let old_key = derive_key_from_password(old_password, &self.salt)?;
        if key_verifier(&old_key) != self.key_verifier {
            return Err(WalletErrorKind::InvalidPassword);
        }
        self.rekey(&old_key, new_password)
    }

    /// Builds, signs and persists a payment to `address`. The caller is responsible for
    /// broadcasting the returned transaction.
    ///
    /// The signed transaction is recorded in the wallet as unconfirmed before it is returned,
    /// so its inputs count as spent from here on. The wallet cannot rely on the chain to tell
    /// it: compact block filter sync only ever reports confirmed transactions, so until the
    /// payment was mined the spent coins would still look unspent, and a second payment would
    /// happily pick the same inputs — and, since BDK opts into RBF, could replace the first one
    /// in the mempool. Treating a signed-and-handed-out transaction as spent is the safe
    /// direction: a payment that never made it to the network leaves coins looking locked
    /// (recoverable) rather than double-spent (not). Only a definite refusal by the node makes
    /// the caller take the record back ([`Self::abandon_transaction`]); an unknown outcome keeps
    /// it.
    pub fn send_to_address(
        &mut self,
        address: &Address,
        amount: Amount,
        fee_rate: FeeRate,
    ) -> Result<Transaction> {
        // `build_tx` cannot refuse, so its selecting callers do.
        self.ensure_not_recovering()?;
        let mut builder = self.build_tx();
        builder
            .fee_rate(fee_rate)
            .add_recipient(address.script_pubkey(), amount);
        let mut psbt = builder.finish()?;

        <Self as WalletApi>::sign(self, &mut psbt, SignOptions::default())?;
        let tx = psbt.extract_tx()?;
        self.record_unconfirmed_tx(&tx)?;
        Ok(tx)
    }

    /// Records `tx` as unconfirmed in every graph (the HD wallet's and each imported key's) and
    /// persists, so its inputs count as spent and its outputs as pending from now on.
    ///
    /// Call this for a transaction this wallet signed before handing it out for broadcast:
    /// compact block filter sync never reports the mempool, so without it the spent coins would
    /// look unspent until the transaction confirms (see [`Self::send_to_address`]). Graphs that
    /// the transaction is irrelevant to ignore it.
    ///
    /// A transaction abandoned before is pending again: it is stamped as seen after its eviction,
    /// which may be later than now, as a transaction stays evicted while its eviction is not
    /// older than its `last_seen`.
    pub fn record_unconfirmed_tx(&mut self, tx: &Transaction) -> Result<()> {
        let now = UNIX_EPOCH
            .elapsed()
            .map_err(WalletErrorKind::generic)?
            .as_secs();
        let txid = tx.compute_txid();
        let tx_ref = Arc::new(tx.clone());
        let wallets = std::iter::once(&mut self.wallet).chain(
            self.imported_wallets
                .iter_mut()
                .map(|imported| &mut imported.wallet),
        );
        for wallet in wallets {
            let last_seen = wallet
                .tx_graph()
                .get_last_evicted(txid)
                .map_or(now, |evicted| now.max(evicted.saturating_add(1)));
            wallet.apply_unconfirmed_txs([(Arc::clone(&tx_ref), last_seen)]);
        }
        <Self as WalletApi>::persist(self)?;
        Ok(())
    }

    /// Keeps the imported coins' `TxOut`s in the main graph, so that fee calculation can inspect
    /// transactions spending them. Their ownership, chain position and balance category remain
    /// in the imported wallets.
    fn copy_imported_txouts(&mut self) {
        for imported in &self.imported_wallets {
            for utxo in imported.wallet.list_unspent() {
                self.wallet.insert_txout(utxo.outpoint, utxo.txout);
            }
        }
    }

    /// The HD wallet's graph, then each imported wallet's. They can hold different histories,
    /// since each records only transactions relevant to itself.
    fn graph_wallets(&self) -> Vec<&Wallet> {
        std::iter::once(&*self.wallet)
            .chain(self.imported_wallets.iter().map(|w| &*w.wallet))
            .collect()
    }

    /// `root` plus all its descendants in any graph. Repeats until stable, since a descendant
    /// may be known only to a different graph than its parent.
    fn descendant_closure(&self, root: Txid) -> BTreeSet<Txid> {
        let wallets = self.graph_wallets();
        let mut closure = BTreeSet::from([root]);
        loop {
            let snapshot: Vec<Txid> = closure.iter().copied().collect();
            for wallet in &wallets {
                for txid in &snapshot {
                    closure.extend(wallet.tx_graph().walk_descendants(*txid, |_, d| Some(d)));
                }
            }
            if closure.len() == snapshot.len() {
                return closure;
            }
        }
    }

    /// The signed transactions to (re)broadcast so that `txid` can be accepted: its unconfirmed
    /// ancestors, parent first, then `txid` itself. Read-only.
    ///
    /// Descendants are not included; they do not affect whether `txid` is valid.
    ///
    /// # Errors
    /// [`WalletErrorKind::TransactionNotFound`] if no graph holds `txid` at all,
    /// [`WalletErrorKind::TransactionNotPending`] if a graph holds it but it is no longer
    /// pending (abandoned or replaced), [`WalletErrorKind::TransactionConfirmed`] if the wallet
    /// knows it is confirmed.
    pub fn transactions_to_broadcast(&self, txid: Txid) -> Result<Vec<Transaction>> {
        let mut ordered = Vec::new();
        let mut visited = BTreeSet::new();
        self.collect_unconfirmed_ancestry(txid, true, &mut visited, &mut ordered)?;
        Ok(ordered)
    }

    fn collect_unconfirmed_ancestry(
        &self,
        txid: Txid,
        is_root: bool,
        visited: &mut BTreeSet<Txid>,
        ordered: &mut Vec<Transaction>,
    ) -> Result<()> {
        if !visited.insert(txid) {
            return Ok(());
        }
        let mut found: Option<Arc<Transaction>> = None;
        let mut confirmed = false;
        for wallet in self.graph_wallets() {
            if let Some(wallet_tx) = wallet.get_tx(txid) {
                confirmed |= matches!(wallet_tx.chain_position, ChainPosition::Confirmed { .. });
                found.get_or_insert_with(|| wallet_tx.tx_node.tx.clone());
            }
        }
        let Some(tx) = found else {
            // An unknown ancestor is simply not ours to send (e.g. an old confirmed parent).
            if !is_root {
                return Ok(());
            }
            let known = self
                .graph_wallets()
                .iter()
                .any(|wallet| wallet.tx_graph().get_tx(txid).is_some());
            return Err(if known {
                WalletErrorKind::TransactionNotPending(txid)
            } else {
                WalletErrorKind::TransactionNotFound(txid)
            });
        };
        if confirmed {
            return if is_root {
                Err(WalletErrorKind::TransactionConfirmed(txid))
            } else {
                Ok(())
            };
        }
        for input in &tx.input {
            self.collect_unconfirmed_ancestry(input.previous_output.txid, false, visited, ordered)?;
        }
        ordered.push((*tx).clone());
        Ok(())
    }

    /// Stops tracking `txid`, and every unconfirmed descendant of it in any graph, as pending,
    /// releasing their inputs for coin selection. Returns the transactions that were abandoned.
    ///
    /// **Local bookkeeping only.** Nothing is cancelled on the network, and the transaction
    /// may still confirm.
    ///
    /// If saving fails, the eviction is already applied in memory; retrying saves it but
    /// returns an empty list. Abandoning an already-abandoned transaction also returns an
    /// empty list.
    ///
    /// # Errors
    /// [`WalletErrorKind::TransactionNotFound`] if no graph holds `txid`;
    /// [`WalletErrorKind::TransactionConfirmed`] if any transaction affected is confirmed;
    /// [`WalletErrorKind::TransactionHeldByTrade`] if any of them spends a coin that is locked or
    /// reserved, as only a trade's txs do. Nothing is changed in either case. This guard is
    /// narrower than one on the outbox: a tx that spends no coin of this wallet, such as a closing
    /// tx that spends only the escrow output, can be abandoned. That changes only what the wallet
    /// shows: the outbox keeps submitting the tx, which is canonical again once it is mined.
    pub fn abandon_transaction(&mut self, txid: Txid) -> Result<Vec<Txid>> {
        self.evict_with_descendants(txid, true)
    }

    /// [`Self::abandon_transaction`], refusing a tx that spends a held coin only if `refuse_held`.
    fn evict_with_descendants(&mut self, txid: Txid, refuse_held: bool) -> Result<Vec<Txid>> {
        let closure = self.descendant_closure(txid);

        let (known, live, max_last_seen) = {
            let wallets = self.graph_wallets();
            let known = wallets
                .iter()
                .any(|wallet| wallet.tx_graph().get_tx(txid).is_some());
            let mut live = BTreeSet::new();
            let mut max_last_seen = 0_u64;
            for wallet in &wallets {
                for t in &closure {
                    let Some(wallet_tx) = wallet.get_tx(*t) else {
                        continue; // absent or already non-canonical in this graph
                    };
                    match wallet_tx.chain_position {
                        ChainPosition::Confirmed { .. } => {
                            return Err(WalletErrorKind::TransactionConfirmed(*t));
                        }
                        ChainPosition::Unconfirmed { last_seen, .. } => {
                            live.insert(*t);
                            max_last_seen = max_last_seen.max(last_seen.unwrap_or(0));
                        }
                    }
                }
            }
            (known, live, max_last_seen)
        };

        if !known {
            return Err(WalletErrorKind::TransactionNotFound(txid));
        }
        if let Some(held) = live
            .iter()
            .copied()
            .find(|t| refuse_held && self.spends_held_coin(*t))
        {
            return Err(WalletErrorKind::TransactionHeldByTrade(held));
        }
        if live.is_empty() {
            // Already abandoned, but a previous attempt may not have been saved.
            <Self as WalletApi>::persist(self)?;
            return Ok(Vec::new());
        }

        // A tx stays canonical while last_evicted < last_seen, so this must be >= every
        // affected `last_seen`.
        let now = UNIX_EPOCH
            .elapsed()
            .map_err(WalletErrorKind::generic)?
            .as_secs();
        let evicted_at = now.max(max_last_seen);
        let evictions: Vec<(Txid, u64)> = closure.iter().map(|t| (*t, evicted_at)).collect();

        // Each graph ignores txs that aren't canonical in it, so the full set is safe.
        self.wallet.apply_evicted_txs(evictions.clone());
        for imported in &mut self.imported_wallets {
            imported.wallet.apply_evicted_txs(evictions.clone());
        }
        <Self as WalletApi>::persist(self)?;
        Ok(live.into_iter().collect())
    }

    /// Whether `txid` spends a coin that is locked (a deposit input, the coin of a CPFP child) or
    /// reserved (the Redirect reserve). Only trades lock or reserve coins: the daemon's sweep of
    /// stray locks keeps exactly those of reloaded deposits and queued outbox entries. So this
    /// stands for "a wallet input of a live trade tx" without the wallet knowing the outbox.
    fn spends_held_coin(&self, txid: Txid) -> bool {
        self.graph_wallets()
            .iter()
            .filter_map(|wallet| wallet.get_tx(txid))
            .any(|wallet_tx| {
                wallet_tx.tx_node.tx.input.iter().any(|input| {
                    let coin = input.previous_output;
                    self.is_outpoint_locked(coin) || self.coin_reservations.owner_of(coin).is_some()
                })
            })
    }

    /// The wallet of `key`, in its own database encrypted with `db_key` (RW-19).
    fn load_imported_wallet(
        key: &ImportedKey,
        storage: &DBStorage,
        network: Network,
        db_key: &[u8; 32],
    ) -> Result<ImportedWallet> {
        let db_name = format!("bmp_{}.db3", key.internal_key());
        let imported_storage = storage.sibling(&db_name);
        let mut db = imported_storage.open_keyed(&db_name, db_key)?;
        let descriptor = key.descriptor().to_string();

        let imported_wallet = if let Some(wallet) = Wallet::load()
            .descriptor(KeychainKind::External, Some(descriptor.clone()))
            .check_network(network)
            .extract_keys()
            .load_wallet(&mut db)?
        {
            wallet
        } else {
            Wallet::create_single(descriptor)
                .network(network)
                .create_wallet(&mut db)?
        };

        // BDK's PersistedWallet owns the Wallet state, not the persister connection. Keep the
        // connection only for shared in-memory test databases; file-backed databases reopen it
        // for persist() and therefore do not retain one connection per imported wallet.
        #[cfg(any(test, feature = "test-utils"))]
        let db = storage.base_path().is_none().then_some(db);
        Ok(ImportedWallet {
            wallet: imported_wallet,
            db_name,
            #[cfg(any(test, feature = "test-utils"))]
            db,
        })
    }

    pub(crate) fn load_imported_wallets<'a>(
        imported_keys: impl IntoIterator<Item = &'a ImportedKey>,
        storage: &DBStorage,
        network: Network,
        db_key: &[u8; 32],
    ) -> Result<Vec<ImportedWallet>> {
        imported_keys
            .into_iter()
            .map(|key| Self::load_imported_wallet(key, storage, network, db_key))
            .collect()
    }

    /// Gives the HD wallet its signing keys from the stored seed words, once: a loaded wallet
    /// has only its public descriptors until then.
    fn load_signers(&mut self) -> Result<()> {
        if self.signers_loaded {
            return Ok(());
        }
        tracing::info!("Loading the signers into the wallet");
        let recovery_phrase = Self::load_mnemonic(&self.db)
            .map_err(|_| SignerError::External("Unable to load keys.".to_owned()))?;
        let keys = Self::bip86_keys_from_seed_phrase(self.network(), &recovery_phrase)
            .map_err(|_| SignerError::External("Unable to load keys".to_owned()))?;
        if !Self::descriptors_match(&self.wallet, &keys) {
            return Err(WalletErrorKind::SeedDescriptorMismatch);
        }
        let Bip86Keys {
            external: (_, external_map),
            internal: (_, internal_map),
        } = keys;

        self.wallet.set_keymap(KeychainKind::External, external_map);
        self.wallet.set_keymap(KeychainKind::Internal, internal_map);
        self.signers_loaded = true;
        Ok(())
    }

    /// Whether `keys`, derived from the stored seed words, give the descriptors that `wallet` was
    /// created with.
    fn descriptors_match(wallet: &Wallet, keys: &Bip86Keys) -> bool {
        &keys.external.0 == wallet.public_descriptor(KeychainKind::External)
            && &keys.internal.0 == wallet.public_descriptor(KeychainKind::Internal)
    }

    /// Says once per load that the stored seed words do not give `wallet`'s descriptors, as in a
    /// wallet created before the standard BIP39 seed (13c2921, RW-30): such a wallet loads, so
    /// that its balance and its words stay available, but [`Self::load_signers`] refuses every
    /// signing, which would otherwise surface first deep in a trade. Best effort: words that do
    /// not parse are left to `load_signers`, and a seed row that cannot be read gets a warning.
    /// The keys derived here are dropped and no keymap is set, but they are derived at every
    /// load, not only at the first signing: the hardened account path needs the master private
    /// key, so no public-only comparison exists.
    fn check_seed_descriptors(wallet: &Wallet, db: &Connection) {
        let mnemonic = match Self::load_mnemonic(db) {
            Ok(mnemonic) => mnemonic,
            Err(WalletErrorKind::Mnemonic(_)) => return,
            Err(_) => {
                tracing::warn!(
                    "The stored seed words could not be read, so this wallet's descriptors were \
                     not checked at load. It cannot sign until they can be read."
                );
                return;
            }
        };
        let Ok(keys) = Self::bip86_keys_from_seed_phrase(wallet.network(), &mnemonic) else {
            return;
        };
        if !Self::descriptors_match(wallet, &keys) {
            tracing::error!(
                "The stored seed words do not give this wallet's descriptors, so it cannot sign. A \
                 wallet created before the standard BIP39 seed (bisq-musig#218) is such a case; \
                 see the note pre-fix-seeds.md in the bisq-musig repository."
            );
        }
    }

    fn load_hd_wallet(
        db: &mut Connection,
        network: Network,
        lookahead: u32,
    ) -> Result<Option<PersistedWallet<Connection>>> {
        Wallet::load()
            .check_network(network)
            .lookahead(lookahead)
            .load_wallet(db)
            .map_err(|e| match e {
                bdk_wallet::LoadWithPersistError::Persist(rusqlite::Error::SqliteFailure(
                    sqlite_err,
                    _,
                )) if sqlite_err.code == rusqlite::ErrorCode::NotADatabase => {
                    WalletErrorKind::InvalidPassword
                }
                // SQLCipher uses `NotADatabase` for a wrong key; permission failures remain
                // persistence errors so clients do not mistake filesystem access for a password.
                other => other.into(),
            })
    }

    /// Opens the wallet database at `db_path` with the key derived from `password` and `salt`.
    ///
    /// Factored out of [`WalletApi::load_wallet`] so that it can be retried with the *staged* salt
    /// when recovering from an interrupted password change (see [`BMPWallet::rekey`]).
    fn load_with_salt(
        storage: DBStorage,
        salt: Vec<u8>,
        network: Network,
        password: &Password,
    ) -> Result<Self> {
        let mut db = storage.open(Self::DB_NAME)?;
        let key = derive_key_from_password(password, &salt)?;
        crate::persisted::apply_key(&db, key.as_str())?;

        let mut wallet_opt = Self::load_hd_wallet(&mut db, network, LOOKAHEAD)?;
        // A chain still at genesis means no sync has completed, so this may be a restore whose
        // recovery scan has not finished (see `ChainDataSource`): it needs its lookahead again.
        if wallet_opt
            .as_ref()
            .is_some_and(|wallet| wallet.latest_checkpoint().height() == 0)
        {
            wallet_opt = Self::load_hd_wallet(&mut db, network, RESTORE_LOOKAHEAD)?;
        }

        let wallet = if let Some(wallet) = wallet_opt {
            wallet
        } else if Connection::has_seed_phrase(&db, Self::SEEDS_TABLE_NAME)? {
            tracing::warn!("No wallet found, but seed phrase exists; creating wallet from seed");
            let mnemonic = Self::load_mnemonic(&db)?;
            Self::create_wallet_from_seed(&mut db, network, &mnemonic, RESTORE_LOOKAHEAD)?
        } else {
            return Err(WalletErrorKind::NoWallet);
        };
        // Before the steps that can still fail, so that a load that fails names the cause too. A
        // retry with the staged salt cannot get here again: only one salt opens the database.
        Self::check_seed_descriptors(&wallet, &db);

        let mut imported_keys = HashMap::new();
        for (key_hex, descriptor) in
            Connection::load_imported_key_rows(&mut db, Self::IMPORTED_KEYS_TABLE_NAME)?
        {
            let key_hex = Zeroizing::new(key_hex);
            let secret = Scalar::from_hex(&key_hex).map_err(WalletErrorKind::generic)?;
            let key = ImportedKey::from_descriptor_str(secret, &descriptor)?;
            Self::insert_imported_key(&mut imported_keys, key)?;
        }

        // Derived only with keys to load, so a wallet without any loads even if its stored seed
        // words do not parse.
        let imported_wallets = if imported_keys.is_empty() {
            Vec::new()
        } else {
            let db_key = Self::imported_wallets_key(network, &db)?;
            Self::load_imported_wallets(imported_keys.values(), &storage, network, &db_key)?
        };
        let (address_reservations, key_reservations) = Self::load_reservations(&mut db)?;
        let coin_reservations = Self::load_coin_reservations(&mut db)?;
        let address_cursors = Self::load_address_cursors(&mut db)?;

        Self {
            wallet,
            imported_keys,
            imported_wallets,
            signers_loaded: false,
            db: BMPDatabase::new(storage, db),
            address_cursors,
            address_reservations,
            key_reservations,
            coin_reservations,
            salt,
            key_verifier: key_verifier(&key),
            instance: next_instance(),
            kept_copies: split_sync::KeptCopies::default(),
            reload_failed: false,
        }
        .lock_reserved_coins()
    }
}

impl WalletExt for BMPWallet {
    fn update_psbt_with_derivation_paths(&self, psbt: &mut Psbt) {
        self.wallet.update_psbt_with_derivation_paths(psbt);
    }
}

impl ProtocolWalletApi for BMPWallet {
    fn network(&self) -> Network {
        self.wallet.network()
    }

    /// A reserved address, never handed out again while a trade holds it.
    fn new_address(&mut self) -> Result<Address> {
        Ok(self.reserve_address()?.address)
    }

    /// The internal key of a reserved external index. The index is never handed out again,
    /// and has no release, not even through [`BMPWallet::release_address`] of its key-path
    /// address: the key sits in a key aggregated with a peer's, which a chain scan cannot see
    /// as a use of the index, so reusing it could tie a later trade to a deposit the peer can
    /// still broadcast. The key leaves the wallet only once both rows are saved.
    fn new_internal_key(&mut self) -> Result<XOnlyPublicKey> {
        let index = self.reserve_address()?.index;
        Connection::store_reserved_address(&mut self.db, Self::RESERVED_KEYS_TABLE, index, false)?;
        self.key_reservations.insert(index);
        internal_key_at_index(self, index)
    }

    /// Funds a trade from confirmed coins only: a half-deposit spending an unconfirmed coin,
    /// such as the change of another trade's deposit, fails with its parent if that is replaced,
    /// and the trade has fixed its txid (ADR-0003 D4 (b)). Imported coins are filtered the same
    /// way, see [`Self::confirmed_imported_utxos`].
    fn create_psbt(
        &mut self,
        recipients: Vec<(ScriptBuf, Amount)>,
        fee_rate: FeeRate,
    ) -> Result<Psbt> {
        self.ensure_not_recovering()?;
        let mut builder = self.build_tx();
        builder.exclude_unconfirmed();
        finish_standard_psbt(builder, recipients, fee_rate)
    }

    fn sign_selected_inputs(
        &mut self,
        psbt: &mut Psbt,
        is_selected: &dyn Fn(&OutPoint) -> bool,
    ) -> Result<()> {
        // The shared selection logic, with the signer that also covers imported keys.
        sign_selected_inputs_with(self, psbt, is_selected, |w, p, opts| {
            <Self as WalletApi>::sign(w, p, opts)
        })
    }

    fn import_private_key(
        &mut self,
        pk: Scalar,
        tap_tree: Option<TapTree<XOnlyPublicKey>>,
    ) -> Result<()> {
        self.import_private_key(pk, tap_tree)
    }

    fn list_locked_utxos(&self) -> Vec<OutPoint> {
        let mut locked = self.wallet.list_locked_unspent().collect::<Vec<_>>();
        locked.extend(
            self.imported_unspent()
                .filter(|(_, local)| self.is_outpoint_locked(local.outpoint))
                .map(|(_, local)| local.outpoint),
        );
        locked
    }

    fn lock_utxo(&mut self, utxo: OutPoint) -> Result<()> {
        let is_wallet_utxo = self
            .list_utxos()
            .iter()
            .any(|u| u.tx_id == utxo.txid && u.vout == utxo.vout);

        if !is_wallet_utxo {
            return Err(InvalidUTXO);
        }

        if self.is_outpoint_locked(utxo) {
            return Ok(());
        }

        self.lock_outpoint(utxo);
        self.persist()?;
        Ok(())
    }

    /// A coin held for a trade stays locked: only [`Self::release_utxos`] of its owner ends that
    /// lock, so "held implies locked" does not rest on every caller.
    fn unlock_utxo(&mut self, utxo: OutPoint) -> Result<()> {
        if self.coin_reservations.owner_of(utxo).is_some() {
            return Err(WalletErrorKind::AlreadyReserved(utxo));
        }
        self.unlock_outpoint(utxo);
        self.persist()?;
        Ok(())
    }

    fn is_utxo_locked(&self, utxo: OutPoint) -> bool {
        self.is_outpoint_locked(utxo)
    }

    fn is_recovering(&self) -> bool {
        Self::is_recovering(self)
    }

    fn holds_no_trade_key(&self) -> bool {
        self.key_reservations.is_empty()
    }

    /// The rows first, then the locks: a stop in between leaves held coins that the next load
    /// locks again. A coin already locked by another hold of the owner stays as it is.
    fn reserve_utxos(&mut self, owner: &str, outpoints: &[OutPoint]) -> Result<()> {
        let new = self.coin_reservations.new_holds(owner, outpoints)?;
        if new.is_empty() {
            return Ok(());
        }
        Connection::store_coin_reservations(
            &mut self.db,
            Self::COIN_RESERVATIONS_TABLE,
            owner,
            &new,
        )?;
        self.coin_reservations.insert(owner, &new);
        for outpoint in new {
            self.lock_outpoint(outpoint);
        }
        self.persist()?;
        Ok(())
    }

    /// The rows first, then the locks: a stop in between leaves locks that no hold owns, which
    /// the daemon's sweep of stray locks releases at its next start.
    fn release_utxos(&mut self, owner: &str) -> Result<Vec<OutPoint>> {
        let held = self.coin_reservations.held_by(owner);
        if held.is_empty() {
            return Ok(held);
        }
        Connection::delete_coin_reservations(&mut self.db, Self::COIN_RESERVATIONS_TABLE, owner)?;
        self.coin_reservations.release(owner);
        for outpoint in &held {
            self.unlock_outpoint(*outpoint);
        }
        self.persist()?;
        Ok(held)
    }

    fn reserved_utxos(&self) -> Vec<(OutPoint, String)> {
        self.coin_reservations.to_vec()
    }

    /// From the HD wallet's coins only; the change address it reveals is persisted.
    fn build_cpfp_child(&mut self, request: &CpfpRequest<'_>) -> Result<Transaction> {
        // The child is signed by the HD wallet itself, past `WalletApi::sign`, which is where a
        // loaded wallet gets its keys otherwise.
        self.load_signers()?;
        let locked: Vec<OutPoint> = self.wallet.list_locked_unspent().collect();
        let child = cpfp::build_cpfp_child(&mut self.wallet, request, &|outpoint| {
            locked.contains(&outpoint)
        })?;
        self.persist()?;
        Ok(child)
    }

    /// Abandons `txid` in every graph, as [`Self::abandon_transaction`] does, records `winner`
    /// as seen in each graph that still counts `txid` pending, and saves that. A tx that spends a
    /// held coin goes too: a confirmed competing spend means it can never confirm.
    fn forget_conflicted_tx(&mut self, txid: Txid, winner: &Transaction) -> Result<()> {
        let forgotten = match self.evict_with_descendants(txid, false) {
            Ok(forgotten) => forgotten,
            Err(WalletErrorKind::TransactionNotFound(_)) => return Ok(()),
            Err(e) => return Err(e),
        };
        let now = UNIX_EPOCH
            .elapsed()
            .map_err(WalletErrorKind::generic)?
            .as_secs();
        let mut pending = displace_with(&mut self.wallet, txid, winner, now)?;
        for imported in &mut self.imported_wallets {
            pending |= displace_with(&mut imported.wallet, txid, winner, now)?;
        }
        self.persist()?;
        if pending {
            return Err(WalletErrorKind::NoConflict(txid));
        }
        if !forgotten.is_empty() {
            tracing::warn!(%txid, ?forgotten, "A competing spend confirmed: tx no longer pending.");
        }
        Ok(())
    }

    /// From the HD wallet's coins and those of imported keys, such as an earlier trade's payout
    /// that funded the deposit; the change address it reveals is persisted.
    fn build_reclaim_tx(&mut self, coins: &[OutPoint], fee_rate: FeeRate) -> Result<Transaction> {
        reclaim::check_coins(coins)?;
        let mut inputs = Vec::with_capacity(coins.len());
        for &coin in coins {
            let input = match reclaim::hd_input(&self.wallet, coin)? {
                Some(input) => input,
                None => self
                    .imported_unspent()
                    .find(|(_, local)| local.outpoint == coin)
                    .map(|(_, local)| psbt::Input {
                        witness_utxo: Some(local.txout),
                        ..psbt::Input::default()
                    })
                    .ok_or(reclaim::ReclaimError::NotOwned(coin))?,
            };
            inputs.push((coin, input));
        }
        let mut psbt = reclaim::reclaim_psbt(inputs, fee_rate, || {
            self.wallet
                .reveal_next_address(KeychainKind::Internal)
                .script_pubkey()
        })?;
        // The signer of imported keys sets their internal key and merkle root itself.
        <Self as WalletApi>::sign(self, &mut psbt, reclaim::sign_options())?;
        self.persist()?;
        reclaim::extract(psbt)
    }
}

#[trait_variant::make(Send)]
pub trait WalletApi {
    const DB_NAME: &str;
    const SEEDS_TABLE_NAME: &'static str;
    const IMPORTED_KEYS_TABLE_NAME: &'static str;

    /// Creates a fresh wallet in `storage`, protected by `password`.
    fn new(storage: DBStorage, password: &Password, network: Network) -> Result<Self>
    where
        Self: Sized;

    /// Opens the wallet in `storage`; a wrong `password` fails with
    /// [`WalletErrorKind::InvalidPassword`].
    fn load_wallet(storage: DBStorage, network: Network, password: &Password) -> Result<Self>
    where
        Self: Sized;

    fn get_new_address(&mut self) -> Result<AddressInfo>;
    fn get_change_address(&mut self) -> Result<AddressInfo>;

    /// The persisted seed phrase, validated as BIP39; a corrupt stored value is an error.
    ///
    /// The returned [`Mnemonic`] is wiped when dropped. Copies the caller makes from it, such as a
    /// `String` of its words, are not.
    fn get_seed_phrase(&self, password: &Password) -> Result<Mnemonic>;

    fn balance(&self) -> Amount;

    fn persist(&mut self) -> Result<bool>;

    fn build_tx(&mut self) -> TxBuilder<'_, AlwaysSpendImportedFirst>;

    fn sign(&mut self, psbt: &mut Psbt, sign_options: SignOptions) -> Result<()>;

    async fn sync_all(&mut self, s: &(impl ChainDataSource + Sync)) -> Result<()>;

    /// A transaction sending the imported coins to the wallet's own change address, unconfirmed
    /// ones included. Coins worth less than their input at `fee_rate` stay behind, and so do the
    /// smallest ones beyond the weight one transaction forces in; a later drain takes those.
    fn drain_imported_balance(&mut self, fee_rate: FeeRate) -> Result<Psbt>;
}

impl WalletApi for BMPWallet {
    const SEEDS_TABLE_NAME: &'static str = "bmp_seeds";
    const IMPORTED_KEYS_TABLE_NAME: &'static str = "bmp_imported_keys";
    const DB_NAME: &str = "bmp_bdk_wallet.db3";

    async fn sync_all(&mut self, s: &(impl ChainDataSource + Sync)) -> Result<()> {
        {
            let mut wallets = vec![&mut self.wallet];
            wallets.extend(
                self.imported_wallets
                    .iter_mut()
                    .map(|imported| &mut imported.wallet),
            );
            s.sync(wallets).await?;
        }
        self.copy_imported_txouts();
        self.persist()?;
        self.end_restore_lookahead();
        Ok(())
    }

    fn new(storage: DBStorage, password: &Password, network: Network) -> Result<Self>
    where
        Self: Sized,
    {
        // 32 bytes of entropy: 24 seed words. Restore accepts every BIP39 length.
        let mut entropy = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut entropy[..]);
        let mnemonic = Mnemonic::from_entropy(&entropy[..])?;
        // No history to recover, so the normal lookahead.
        Self::create(storage, &mnemonic, password, network, LOOKAHEAD)
    }

    fn persist(&mut self) -> Result<bool> {
        // Persist imported keys and then persist staged changes from ChangeSet
        let imported_keys = self.imported_keys.values().collect::<Vec<_>>();
        Connection::persist_imported_keys(
            &mut self.db,
            Self::IMPORTED_KEYS_TABLE_NAME,
            &imported_keys,
        )?;

        let mut persisted = match self.wallet.staged_mut() {
            Some(stage) => {
                Connection::persist_staged_changes(&mut self.db, &*stage)?;
                let _ = stage.take();
                true
            }
            None => false,
        };

        let storage = self.db.storage().clone();
        // Derived only when needed, as it hashes the seed.
        if self
            .imported_wallets
            .iter()
            .any(|w| w.wallet.staged().is_some())
        {
            let db_key = Self::imported_wallets_key(self.wallet.network(), &self.db)?;
            for imported in &mut self.imported_wallets {
                persisted |= imported.persist(&storage, &db_key)?;
            }
        }

        Ok(persisted)
    }

    fn sign(&mut self, psbt: &mut Psbt, sign_options: SignOptions) -> Result<()> {
        // First, so that a wallet whose seed words do not give its descriptors (RW-30) refuses
        // before it signs any input, an imported one included, and leaves `psbt` as it was.
        self.load_signers()?;
        let secp = self.secp_ctx();
        for (input_index, input_details) in psbt.inputs.clone().iter().enumerate() {
            // Callers pass PSBTs that carry a peer's inputs, so this must not panic.
            let txout = input_details
                .witness_utxo
                .as_ref()
                .ok_or(SignerError::MissingWitnessUtxo)?;

            if let Some(signing_key) = self.imported_keys.get(&txout.script_pubkey) {
                // The signer tweaks with these fields, and a PSBT that crossed the wire may lack
                // them (the protocol redacts them before sending a half-deposit PSBT to the
                // peer), so take them from the key that controls the output.
                let input = &mut psbt.inputs[input_index];
                input.tap_internal_key = Some(signing_key.internal_key());
                input.tap_merkle_root = signing_key.merkle_root();
                // The signer's own copy is not wiped: `PrivateKey` does not zeroize on drop.
                let secret = Zeroizing::new(signing_key.secret().serialize());
                let signer = PrivateKey::from_slice(&*secret, self.network())
                    .map_err(|_e| SignerError::External("Invalid signing key".to_owned()))?;

                let sw = SignerWrapper::new(
                    signer,
                    SignerContext::Tap {
                        is_internal_key: true,
                    },
                );

                sw.sign_input(psbt, input_index, &sign_options, secp)?;
                psbt.finalize_inp_mut(secp, input_index)
                    .map_err(|_e| SignerError::External("Unable to finalized input".to_owned()))?;
            }
        }

        // BDK returns `true` only when every input of the PSBT got finalized. Partial-sign use
        // cases (e.g. the trade protocol's half-deposit PSBTs that also carry the peer's still-
        // unsigned inputs) legitimately leave inputs un-finalized, so we don't assert here.
        let _finalized = self.wallet.sign(psbt, sign_options)?;

        Ok(())
    }

    // For already created wallets this will load stored data
    // This will also load the imported keys
    fn load_wallet(storage: DBStorage, network: Network, password: &Password) -> Result<Self> {
        if let Some(p) = storage.base_path() {
            tracing::debug!(path = %p.display(), "Loading wallet database.");
        } else {
            tracing::debug!("Loading in-memory wallet database.");
        }

        let salt = storage.load_salt(Self::DB_NAME)?;
        match Self::load_with_salt(storage.clone(), salt, network, password) {
            Ok(wallet) => {
                let removed = if storage.has_staged_salt(Self::DB_NAME) {
                    storage.remove_staged_salt_after_sync(Self::DB_NAME)
                } else {
                    Ok(())
                };
                if let Err(e) = removed {
                    tracing::warn!(
                        "Cannot sync the wallet directory; the staged salt of an unfinished \
                         password change stays until the next load: {e}"
                    );
                }
                Ok(wallet)
            }
            Err(primary_error) => {
                let staged_salt = storage.read_staged_salt(Self::DB_NAME);
                let Some(staged_salt) = staged_salt else {
                    return Err(primary_error);
                };

                let wallet = Self::load_with_salt(storage.clone(), staged_salt, network, password)
                    .map_err(|_| primary_error)?;

                storage.commit_staged_salt(Self::DB_NAME)?;
                tracing::warn!(
                    "Completed a password change that was interrupted before its rotated salt was committed."
                );
                Ok(wallet)
            }
        }
    }

    fn build_tx(&mut self) -> TxBuilder<'_, AlwaysSpendImportedFirst> {
        self.build_tx()
    }

    fn get_new_address(&mut self) -> Result<AddressInfo> {
        self.next_address(KeychainKind::External)
    }

    fn get_change_address(&mut self) -> Result<AddressInfo> {
        self.next_address(KeychainKind::Internal)
    }

    fn balance(&self) -> Amount {
        self.available_balance().trusted_spendable()
    }

    fn get_seed_phrase(&self, password: &Password) -> Result<Mnemonic> {
        if !self.check_password(password)? {
            return Err(WalletErrorKind::InvalidPassword);
        }

        Self::load_mnemonic(&self.db)
    }

    fn drain_imported_balance(&mut self, fee_rate: FeeRate) -> Result<Psbt> {
        let drain_to_address = self.next_address(KeychainKind::Internal)?;
        let imported_utxos = self.drainable_imported_utxos();
        let imported_amount: Amount = imported_utxos
            .iter()
            .map(|utxo| utxo.utxo.txout().value)
            .sum();
        let cs = SpendImportedOnly(imported_utxos.clone());

        let mut tx_builder = self.build_tx().coin_selection(cs);

        tx_builder
            .fee_rate(fee_rate)
            .add_recipient(drain_to_address.script_pubkey(), imported_amount);

        let psbt = match tx_builder.finish() {
            Err(bdk_wallet::error::CreateTxError::CoinSelection(insufficient_funds)) => {
                let cs = SpendImportedOnly(imported_utxos);
                let Some(fees) = insufficient_funds
                    .needed
                    .checked_sub(insufficient_funds.available)
                else {
                    return Err(
                        bdk_wallet::error::CreateTxError::CoinSelection(insufficient_funds)
                            .into(),
                    );
                };
                let Some(amount_to_send) = imported_amount.checked_sub(fees) else {
                    return Err(
                        bdk_wallet::error::CreateTxError::CoinSelection(insufficient_funds)
                            .into(),
                    );
                };
                let mut new_builder = self.build_tx().coin_selection(cs);
                new_builder
                    .fee_rate(fee_rate)
                    .add_recipient(drain_to_address.script_pubkey(), amount_to_send);
                new_builder.finish()?
            }
            Err(e) => return Err(e.into()),
            Ok(psbt) => psbt,
        };
        Ok(psbt)
    }
}

impl Deref for BMPWallet {
    type Target = PersistedWallet<Connection>;
    fn deref(&self) -> &Self::Target {
        &self.wallet
    }
}

impl DerefMut for BMPWallet {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.wallet
    }
}

/// Faults that tests put into [`BMPWallet::rekey`], per thread. They exist in test builds only.
#[cfg(test)]
pub(crate) mod rekey_faults {
    use std::cell::Cell;

    use bdk_wallet::rusqlite::Connection;

    use crate::error::{Result, WalletErrorKind};

    /// A step of a password change after which a test stops it, as a crash there would.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Step {
        StagedSalt,
        Rekey,
        Rename,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum RenameFault {
        /// The rename fails, and does not happen.
        Fails,
        /// The rename happens, and then reports an error, as a network filesystem can after a
        /// lost reply.
        FailsAfterIt,
    }

    #[derive(Clone, Copy, Default)]
    pub(crate) struct Faults {
        pub(crate) stop_after: Option<Step>,
        /// How the rename of the staged salt fails, if it does.
        pub(crate) rename: Option<RenameFault>,
        /// The committed salt cannot be read back after a rename that reported an error.
        pub(crate) fail_salt_read: bool,
        /// The re-key back after a failed rename does not happen, as a failed one would leave
        /// the file.
        pub(crate) skip_undo: bool,
        /// Runs on the wallet's own connection just before the re-key.
        pub(crate) before_rekey: Option<fn(&Connection)>,
        /// The syncs of the wallet directory that fail, one bit each in the order they run
        /// after [`set`]: bit 0 fails the first. [`ALL_DIR_SYNCS`] fails every one.
        pub(crate) failing_dir_syncs: u32,
    }

    pub(crate) const ALL_DIR_SYNCS: u32 = u32::MAX;

    thread_local! {
        static FAULTS: Cell<Faults> = Cell::new(Faults::default());
        static DIR_SYNCS: Cell<u32> = const { Cell::new(0) };
    }

    pub(crate) fn set(faults: Faults) {
        FAULTS.set(faults);
        DIR_SYNCS.set(0);
    }

    /// Counts a sync of the wallet directory and tells whether it fails.
    pub(crate) fn dir_sync_fails() -> bool {
        let n = DIR_SYNCS.get();
        DIR_SYNCS.set(n.saturating_add(1));
        let failing = get().failing_dir_syncs;
        failing == ALL_DIR_SYNCS || failing.checked_shr(n).is_some_and(|bits| bits & 1 == 1)
    }

    pub(crate) fn get() -> Faults {
        FAULTS.get()
    }

    pub(crate) fn stop_after(step: Step) -> Result<()> {
        if get().stop_after == Some(step) {
            let stopped = std::io::Error::other(format!("the test stopped after {step:?}"));
            return Err(WalletErrorKind::generic(stopped));
        }
        Ok(())
    }
}

#[cfg(test)]
mod rekey_tests;

mod split_sync;

#[doc(hidden)]
pub use split_sync::RECENT_CHECKPOINTS;
pub use split_sync::{ScannedSync, StaleSync, SyncApplied, SyncScan};
