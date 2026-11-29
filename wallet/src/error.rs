use bdk_wallet::bitcoin::psbt::ExtractTxError;
use bdk_wallet::bitcoin::{OutPoint, Txid};
use thiserror::Error;

use crate::persisted::PersistenceError;

pub type Result<T, E = WalletErrorKind> = std::result::Result<T, E>;

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum ChainDataSourceError {
    #[error("chain scanner error: {0}")]
    Scanner(#[from] chain::SyncError),
    #[error("chain scanner returned an update for unknown descriptor {descriptor:?}")]
    UnknownDescriptor {
        descriptor: bdk_wallet::chain::DescriptorId,
    },
    #[error("chain scanner returned an update for missing wallet index {index}")]
    MissingWallet { index: usize },
    #[error("chain scanner returned the updates of {scanned} wallets for {prepared}")]
    WalletCount { prepared: usize, scanned: usize },
    #[error("failed to apply chain update: {0}")]
    ApplyUpdate(#[from] bdk_wallet::chain::local_chain::CannotConnectError),
    #[error("full scan failed: {0}")]
    FullScan(#[from] chain::FullScanError),
}

#[derive(Error, Debug)]
#[error(transparent)]
#[non_exhaustive]
pub enum WalletErrorKind {
    Miniscript(#[from] bdk_wallet::miniscript::Error),
    Persistence(#[from] PersistenceError),
    #[error("failed to derive database key: {0}")]
    KeyDerivation(#[from] argon2::Error),
    #[error("an imported key with this internal key already exists")]
    DuplicateKey,
    #[error("this wallet cannot import private keys")]
    ImportUnsupported,
    #[error("Invalid Password provided")]
    InvalidPassword,
    Signer(#[from] bdk_wallet::signer::SignerError),
    #[error("not a Taproot address")]
    NotTaprootAddress,
    #[error("malformed PSBT")]
    MalformedPsbt,
    Conversion(#[from] bdk_wallet::miniscript::descriptor::ConversionError),
    CreateTx(#[from] bdk_wallet::error::CreateTxError),
    #[error("imported key descriptor does not match its secret key")]
    MismatchedDescriptor,
    #[error("no wallet loaded")]
    NoWallet,
    #[error("wallet database already exists; refusing to overwrite it")]
    WalletAlreadyExists,
    /// Reaches the client as it is (`IllegalState` in `rpc`), so it names the cause and the
    /// remedy, and never a path.
    #[error(
        "this wallet cannot sign, as its stored seed words do not give its descriptors (as in a \
         wallet created before the standard BIP39 seed); keep its wallet and data directories, \
         start the daemon with an empty wallet directory and an empty data directory for a new \
         wallet, and move the coins by the manual recovery of the bisq-musig note \
         pre-fix-seeds.md, since restoring the words gives a different wallet"
    )]
    SeedDescriptorMismatch,
    /// The re-key of a password change did not take, and the file proved to be on the old key:
    /// the old password is still the one in force, and the wallet stays open.
    #[error("the password was not changed, as the wallet database could not be re-keyed")]
    PasswordNotChanged,
    /// After a password change neither key could be proven on the wallet file, so the wallet was
    /// closed with both salt files kept: the next load tries both, and opens with whichever
    /// password the file is on.
    #[error(
        "the wallet was closed, as it is not known whether the password was changed; open it \
         with the old or the new password"
    )]
    PasswordChangeUnresolved,
    /// A staged salt of an earlier password change is still on disk, where it may be the only
    /// salt of the database's key, or that change closed the wallet: nothing was changed.
    #[error(
        "an earlier password change has not finished; open the wallet again (after a restart \
         of the daemon if it is still open) before changing the password"
    )]
    PasswordChangeUnfinished,
    /// A restored wallet whose recovery scan has not been applied yet: it would hand out
    /// addresses the original wallet may have used, and has seen neither its coins nor their
    /// spends.
    #[error(
        "the wallet is still scanning the chain for the history of its seed words; try again \
         once the scan has finished"
    )]
    Recovering,
    #[error("UTXO is spent or invalid")]
    InvalidUTXO,
    ExtractTx(#[from] Box<ExtractTxError>),
    LoadWallet(#[from] bdk_wallet::LoadWithPersistError<rusqlite::Error>),
    CreateWallet(#[from] bdk_wallet::CreateWithPersistError<rusqlite::Error>),
    Bip32(#[from] bdk_wallet::bitcoin::bip32::Error),
    Descriptor(#[from] bdk_wallet::descriptor::DescriptorError),
    Mnemonic(#[from] bdk_wallet::keys::bip39::Error),
    Electrum(#[from] bdk_electrum::electrum_client::Error),
    ApplyUpdate(#[from] bdk_wallet::chain::local_chain::CannotConnectError),
    ChainDataSource(#[from] ChainDataSourceError),
    Generic(Box<dyn std::error::Error + Sync + Send + 'static>),
    Cpfp(#[from] crate::cpfp::CpfpError),
    Reclaim(#[from] crate::reclaim::ReclaimError),
    #[error("coin {0} is held by another trade")]
    AlreadyReserved(OutPoint),
    #[error("this wallet cannot hold coins for a trade")]
    ReservationUnsupported,
    #[error("transaction {0} is not known to the wallet")]
    TransactionNotFound(Txid),
    #[error("transaction {0} is confirmed, so it cannot be rebroadcast or abandoned")]
    TransactionConfirmed(Txid),
    #[error(
        "transaction {0} is known to the wallet but is no longer pending (it was abandoned or replaced)"
    )]
    TransactionNotPending(Txid),
    #[error("transaction {0} stays pending: the given spend does not conflict with it")]
    NoConflict(Txid),
    /// The tx spends a coin that is locked or reserved, which only a trade's txs do: the outbox
    /// may still resubmit it, so it is not abandoned (ADR-0005 D8, INV-0005-16).
    #[error("transaction {0} spends a coin a trade holds, so it is not abandoned")]
    TransactionHeldByTrade(Txid),
}

impl WalletErrorKind {
    pub fn generic<E>(err: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::Generic(Box::new(err))
    }
}

impl From<ExtractTxError> for WalletErrorKind {
    fn from(value: ExtractTxError) -> Self {
        Self::ExtractTx(Box::new(value))
    }
}

impl From<rusqlite::Error> for WalletErrorKind {
    fn from(value: rusqlite::Error) -> Self {
        PersistenceError::Database(value).into()
    }
}
