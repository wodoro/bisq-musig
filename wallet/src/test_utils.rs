use std::cell::RefCell;
use std::fmt::Write as _;
use std::str::FromStr as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use bdk_wallet::bitcoin::bip32::Xpriv;
use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::hex::DisplayHex as _;
use bdk_wallet::bitcoin::key::{Keypair, Secp256k1, TapTweak as _};
use bdk_wallet::bitcoin::secp256k1::{Message, schnorr};
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache};
use bdk_wallet::bitcoin::{
    Amount, BlockHash, Network, OutPoint, PrivateKey, ScriptBuf, Sequence, TapSighashType,
    Transaction, TxOut, Weight, Witness, XOnlyPublicKey, psbt,
};
use bdk_wallet::chain::{BlockId, ChainPosition, ConfirmationBlockTime};
use bdk_wallet::descriptor::ExtendedDescriptor;
use bdk_wallet::keys::bip39::Mnemonic;
use bdk_wallet::rusqlite::Connection;
use bdk_wallet::template::{Bip86, DescriptorTemplate as _};
use bdk_wallet::test_utils::{
    ReceiveTo, insert_checkpoint, insert_tx, receive_output, receive_output_in_latest_block,
};
use bdk_wallet::{KeychainKind, LocalOutput, PersistedWallet, Utxo, Wallet, WeightedUtxo};
use rand::RngCore as _;
use secp::Scalar;

use crate::bmp_wallet::{BMPWallet, ImportedKey, WalletApi as _};
use crate::chain_data_source::ChainDataSource;
use crate::error::ChainDataSourceError;
use crate::password::Password;
use crate::persisted::{BMPWalletPersister, DBStorage};
use crate::utils::derive_key_from_password;

/// A password that follows the wallet's password rules, for tests that need some password.
pub const TEST_PASSWORD: &str = "Test-Passw0rd";

/// [`TEST_PASSWORD`] as a [`Password`], for creating wallets and setting passwords.
pub fn test_password() -> Password {
    TEST_PASSWORD
        .parse()
        .expect("TEST_PASSWORD follows the password rules")
}

pub struct MockedBDKElectrum;

impl ChainDataSource for MockedBDKElectrum {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the ChainDataSource trait requires an async method"
    )]
    async fn sync(
        &self,
        persister: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError> {
        for w in persister {
            insert_checkpoint(
                w,
                BlockId {
                    height: 42,
                    hash: BlockHash::all_zeros(),
                },
            );
            insert_checkpoint(
                w,
                BlockId {
                    height: 1_000,
                    hash: BlockHash::all_zeros(),
                },
            );
            insert_checkpoint(
                w,
                BlockId {
                    height: 2_000,
                    hash: BlockHash::all_zeros(),
                },
            );
            receive_output_in_latest_block(w, Amount::ONE_BTC);
        }
        Ok(())
    }
}

pub struct MockedBDKElectrumWithPending;

impl ChainDataSource for MockedBDKElectrumWithPending {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the ChainDataSource trait requires an async method"
    )]
    async fn sync(
        &self,
        persister: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError> {
        for (wallet_index, wallet) in persister.into_iter().enumerate() {
            insert_checkpoint(
                wallet,
                BlockId {
                    height: 42,
                    hash: BlockHash::all_zeros(),
                },
            );
            insert_checkpoint(
                wallet,
                BlockId {
                    height: 1_000,
                    hash: BlockHash::all_zeros(),
                },
            );
            insert_checkpoint(
                wallet,
                BlockId {
                    height: 2_000,
                    hash: BlockHash::all_zeros(),
                },
            );

            match wallet_index {
                1 => {
                    let block_id = wallet.latest_checkpoint().block_id();
                    receive_output(
                        wallet,
                        Amount::from_sat(10_000),
                        ReceiveTo::Block(ConfirmationBlockTime {
                            block_id,
                            confirmation_time: 2_000,
                        }),
                    );
                }
                2 => {
                    receive_output(wallet, Amount::from_sat(20_000), ReceiveTo::Mempool(2_000));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

pub struct MockedBDKElectrumWithSpend;

impl ChainDataSource for MockedBDKElectrumWithSpend {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the ChainDataSource trait requires an async method"
    )]
    async fn sync(
        &self,
        persister: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError> {
        for wallet in persister {
            let previous_output = wallet
                .list_unspent()
                .next()
                .expect("wallet should have an output to spend")
                .outpoint;
            insert_tx(
                wallet,
                Transaction {
                    version: bdk_wallet::bitcoin::transaction::Version::ONE,
                    lock_time: bdk_wallet::bitcoin::absolute::LockTime::ZERO,
                    input: vec![bdk_wallet::bitcoin::TxIn {
                        previous_output,
                        ..Default::default()
                    }],
                    output: vec![TxOut {
                        value: Amount::from_sat(1),
                        script_pubkey: ScriptBuf::new(),
                    }],
                },
            );
        }
        Ok(())
    }
}

pub struct MockedBDKElectrumWithSpendOf {
    pub outpoint: OutPoint,
}

impl ChainDataSource for MockedBDKElectrumWithSpendOf {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the ChainDataSource trait requires an async method"
    )]
    async fn sync(
        &self,
        persister: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError> {
        for wallet in persister {
            if !wallet
                .list_unspent()
                .any(|utxo| utxo.outpoint == self.outpoint)
            {
                continue;
            }

            insert_tx(
                wallet,
                Transaction {
                    version: bdk_wallet::bitcoin::transaction::Version::ONE,
                    lock_time: bdk_wallet::bitcoin::absolute::LockTime::ZERO,
                    input: vec![bdk_wallet::bitcoin::TxIn {
                        previous_output: self.outpoint,
                        ..Default::default()
                    }],
                    output: vec![TxOut {
                        value: Amount::from_sat(1),
                        script_pubkey: ScriptBuf::new(),
                    }],
                },
            );
        }
        Ok(())
    }
}

pub struct MockedBDKElectrumWithEvictedSpend {
    pub outpoint: OutPoint,
}

impl ChainDataSource for MockedBDKElectrumWithEvictedSpend {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the ChainDataSource trait requires an async method"
    )]
    async fn sync(
        &self,
        persister: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError> {
        for (wallet_index, wallet) in persister.into_iter().enumerate() {
            if wallet_index != 0 {
                continue;
            }

            let tx = Transaction {
                version: bdk_wallet::bitcoin::transaction::Version::ONE,
                lock_time: bdk_wallet::bitcoin::absolute::LockTime::ZERO,
                input: vec![bdk_wallet::bitcoin::TxIn {
                    previous_output: self.outpoint,
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(1),
                    script_pubkey: ScriptBuf::new(),
                }],
            };
            let txid = tx.compute_txid();
            wallet.apply_unconfirmed_txs([(tx, 100)]);
            wallet.apply_evicted_txs([(txid, 200)]);
        }
        Ok(())
    }
}

pub struct MockedBDKElectrumWithCoinbase {
    pub tip_height: u32,
}

impl ChainDataSource for MockedBDKElectrumWithCoinbase {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the ChainDataSource trait requires an async method"
    )]
    async fn sync(
        &self,
        persister: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError> {
        let confirmation = BlockId {
            height: 1,
            hash: BlockHash::all_zeros(),
        };
        for wallet in persister {
            insert_checkpoint(wallet, confirmation);
            insert_checkpoint(
                wallet,
                BlockId {
                    height: self.tip_height,
                    hash: BlockHash::all_zeros(),
                },
            );

            let tx = Transaction {
                version: bdk_wallet::bitcoin::transaction::Version::ONE,
                lock_time: bdk_wallet::bitcoin::absolute::LockTime::ZERO,
                input: vec![bdk_wallet::bitcoin::TxIn {
                    previous_output: OutPoint::null(),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    script_pubkey: wallet
                        .peek_address(KeychainKind::External, 0)
                        .address
                        .script_pubkey(),
                    value: Amount::ONE_BTC,
                }],
            };
            let txid = tx.compute_txid();
            let mut tx_update = bdk_wallet::chain::TxUpdate::default();
            tx_update.txs = vec![std::sync::Arc::new(tx)];
            tx_update.anchors = [(
                ConfirmationBlockTime {
                    block_id: confirmation,
                    confirmation_time: 1,
                },
                txid,
            )]
            .into();
            wallet
                .apply_update(bdk_wallet::Update {
                    tx_update,
                    ..Default::default()
                })
                .expect("failed to apply coinbase update");
        }
        Ok(())
    }
}

pub struct MockedBDKElectrumWithConfirmedTx {
    pub tx: Transaction,
}

impl ChainDataSource for MockedBDKElectrumWithConfirmedTx {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the ChainDataSource trait requires an async method"
    )]
    async fn sync(
        &self,
        persister: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError> {
        let block_id = BlockId {
            height: 2_001,
            hash: BlockHash::all_zeros(),
        };

        for wallet in persister {
            insert_checkpoint(wallet, block_id);

            let txid = self.tx.compute_txid();
            let mut tx_update = bdk_wallet::chain::TxUpdate::default();
            tx_update.txs = vec![std::sync::Arc::new(self.tx.clone())];
            tx_update.anchors = [(
                ConfirmationBlockTime {
                    block_id,
                    confirmation_time: 2_001,
                },
                txid,
            )]
            .into();

            wallet.apply_update(bdk_wallet::Update {
                tx_update,
                ..Default::default()
            })?;
        }

        Ok(())
    }
}

/// Reports `tx` as unconfirmed, last seen at `last_seen`.
pub struct MockedBDKElectrumWithSeenTx {
    pub tx: Transaction,
    pub last_seen: u64,
}

impl ChainDataSource for MockedBDKElectrumWithSeenTx {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the ChainDataSource trait requires an async method"
    )]
    async fn sync(
        &self,
        persister: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError> {
        for wallet in persister {
            wallet.apply_unconfirmed_txs([(self.tx.clone(), self.last_seen)]);
        }
        Ok(())
    }
}

pub fn verify_signature(
    signing_key: &PrivateKey,
    witness: &Witness,
    unsigned_tx: &Transaction,
    prev_outputs: &[TxOut],
) -> anyhow::Result<()> {
    // To verify, we need the signature, message, and pubkey
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, &signing_key.inner);
    let signature = schnorr::Signature::from_slice(witness.iter().next().unwrap())?;

    let prevouts = Prevouts::All(prev_outputs);
    let input_index = 0;
    let mut sighash_cache = SighashCache::new(unsigned_tx);
    let sighash = sighash_cache
        .taproot_key_spend_signature_hash(input_index, &prevouts, TapSighashType::Default)
        .unwrap();

    let message = Message::from(sighash);

    // add tweak. this was taken from `signer::sign_psbt_schnorr`
    let keypair = keypair.tap_tweak(&secp, None).to_keypair();
    let xonly_pubkey = XOnlyPublicKey::from_keypair(&keypair).0; // ignoring the parity

    // Must verify if we used the correct key to sign
    let verify_res = secp.verify_schnorr(&signature, &message, &xonly_pubkey);
    assert!(verify_res.is_ok(), "The wrong internal key was used");
    Ok(())
}

pub fn derive_public_key(key: &Scalar) -> XOnlyPublicKey {
    let xonly_pubkey = key.base_point_mul().serialize_xonly();
    XOnlyPublicKey::from_slice(&xonly_pubkey).expect("Should be valid xonly pubkey")
}

pub fn foreign_utxo(value: Amount, index: u32) -> WeightedUtxo {
    assert!(index < 10);
    let outpoint = OutPoint::from_str(&format!(
        "000000000000000000000000000000000000000000000000000000000000000{index}:0"
    ))
    .unwrap();
    WeightedUtxo {
        utxo: Utxo::Foreign {
            outpoint,
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            psbt_input: Box::new(psbt::Input {
                witness_utxo: Some(TxOut {
                    value,
                    script_pubkey: ScriptBuf::from_bytes(vec![0, 0, 1]),
                }),
                non_witness_utxo: None,
                ..Default::default()
            }),
        },
        satisfaction_weight: Weight::from_wu_usize(107),
    }
}

pub fn confirmed_utxo(
    value: Amount,
    index: u32,
    confirmation_height: u32,
    confirmation_time: u64,
) -> WeightedUtxo {
    local_utxo(
        value,
        index,
        ChainPosition::Confirmed {
            anchor: ConfirmationBlockTime {
                block_id: BlockId {
                    height: confirmation_height,
                    hash: BlockHash::all_zeros(),
                },
                confirmation_time,
            },
            transitively: None,
        },
    )
}

pub fn local_utxo(
    value: Amount,
    index: u32,
    chain_position: ChainPosition<ConfirmationBlockTime>,
) -> WeightedUtxo {
    assert!(index < 10);
    let outpoint = OutPoint::from_str(&format!(
        "000000000000000000000000000000000000000000000000000000000000000{index}:0"
    ))
    .unwrap();
    WeightedUtxo {
        satisfaction_weight: Weight::from_wu_usize(107),
        utxo: Utxo::Local(LocalOutput {
            outpoint,
            txout: TxOut {
                value,
                script_pubkey: ScriptBuf::from_bytes(vec![0, 0, 2]),
            },
            keychain: KeychainKind::External,
            is_spent: false,
            derivation_index: 42,
            chain_position,
        }),
    }
}

pub struct MemDbHandle {
    pub store: DBStorage,
    anchors: Vec<Connection>, // keeps every shared-cache DB (main + imported-key siblings) alive
}

impl MemDbHandle {
    pub fn new() -> anyhow::Result<Self> {
        let mut seed = [0u8; 10];
        rand::rng().fill_bytes(&mut seed);
        let name = format!("bmp_test_{}", seed.to_lower_hex_string());
        let store = DBStorage::Memory(name.clone());
        let anchor = store.open(&name)?;
        Ok(Self {
            store,
            anchors: vec![anchor],
        })
    }

    /// Pin the shared-cache DB for an imported key's sub-wallet so it
    /// survives connections opening/closing around it.
    pub fn anchor_imported_key(&mut self, key: &ImportedKey) -> anyhow::Result<()> {
        let db_file = format!("bmp_{}.db3", key.internal_key());
        let sibling_location = self.store.sibling(&db_file);
        self.anchors.push(sibling_location.open(&db_file)?);
        Ok(())
    }

    /// Holds a write transaction on an imported key's database, so saving to it fails until
    /// the returned connection is dropped.
    pub fn block_imported_db(&self, key: &ImportedKey) -> anyhow::Result<Connection> {
        let db_file = format!("bmp_{}.db3", key.internal_key());
        let conn = self.store.sibling(&db_file).open(&db_file)?;
        conn.execute_batch("BEGIN IMMEDIATE")?;
        Ok(conn)
    }
}

/// The BIP86 descriptors (external, internal) that the code before 13c2921 (bisq-musig#218)
/// derived from `mnemonic`: a master key from the mnemonic's raw entropy, not from its BIP39
/// seed (RW-30). Test code only: no production path reads seed words by this rule.
pub fn pre_fix_descriptors(
    network: Network,
    mnemonic: &Mnemonic,
) -> anyhow::Result<(ExtendedDescriptor, ExtendedDescriptor)> {
    let xprv = Xpriv::new_master(network, &mnemonic.to_entropy())?;
    let (external, _, _) = Bip86(xprv, KeychainKind::External).build(network.into())?;
    let (internal, _, _) = Bip86(xprv, KeychainKind::Internal).build(network.into())?;
    Ok((external, internal))
}

/// Writes the wallet database that `BMPWallet::new` wrote for `mnemonic` before 13c2921: the
/// same salt, key, tables and seed row, with the descriptors of [`pre_fix_descriptors`]. A
/// database keeps only public descriptors, so none of the old keys is stored.
pub fn create_pre_fix_wallet(
    storage: &DBStorage,
    mnemonic: &Mnemonic,
    password: &Password,
    network: Network,
) -> anyhow::Result<()> {
    let mut db = storage.open(BMPWallet::DB_NAME)?;
    let salt = storage.persist_salt(BMPWallet::DB_NAME)?;
    let key = derive_key_from_password(password, &salt)?;
    db.pragma_update(None, "key", key.as_str())?;
    Connection::init(
        &mut db,
        BMPWallet::IMPORTED_KEYS_TABLE_NAME,
        BMPWallet::SEEDS_TABLE_NAME,
    )?;
    Connection::persist_seed_phrase(&mut db, BMPWallet::SEEDS_TABLE_NAME, &mnemonic.to_string())?;
    let (external, internal) = pre_fix_descriptors(network, mnemonic)?;
    Wallet::create(external, internal)
        .network(network)
        .create_wallet(&mut db)?;
    Ok(())
}

thread_local! {
    /// The lines [`ThreadLog`] keeps for this thread while [`capture_log`] runs, else `None`.
    static CAPTURED: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
}

/// The global subscriber of [`capture_log`]: it listens at every level and keeps only what the
/// threads inside [`capture_log`] log.
struct ThreadLog;

impl ThreadLog {
    /// Builds the line only on a capturing thread, as every test of the binary reaches it.
    fn append(label: impl FnOnce() -> String, record: impl FnOnce(&mut dyn tracing::field::Visit)) {
        struct Fields<'a>(&'a mut String);
        impl tracing::field::Visit for Fields<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                let _ = write!(self.0, " {}={value:?}", field.name());
            }
        }
        CAPTURED.with(|captured| {
            if let Some(lines) = captured.borrow_mut().as_mut() {
                let mut line = label();
                record(&mut Fields(&mut line));
                lines.push(line);
            }
        });
    }
}

impl tracing::Subscriber for ThreadLog {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        // Distinct, as tracing expects of span ids, though nothing here looks spans up.
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let meta = span.metadata();
        Self::append(
            || format!("{} {}", meta.level(), meta.target()),
            |v| span.record(v),
        );
        tracing::span::Id::from_u64(NEXT_ID.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        Self::append(|| "SPAN".to_owned(), |v| values.record(v));
    }

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let meta = event.metadata();
        Self::append(
            || format!("{} {}", meta.level(), meta.target()),
            |v| event.record(v),
        );
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Runs `f` and returns what it logged on this thread: one line per event or span, at every
/// level, as its level, its target and every field.
///
/// The subscriber is global, as a scoped one can miss events: tracing caches per call site
/// whether anyone listens, and tests on other threads fill that cache without it. It keeps only
/// the lines of threads inside `capture_log`, so other tests add nothing to a count. No other
/// test of this crate may set a global subscriber.
///
/// Only this thread is captured: what `f` hands to other threads or to tasks of a runtime on
/// other threads is not seen. Calls do not nest: an inner call drops the lines of the outer one.
pub fn capture_log<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        tracing::subscriber::set_global_default(ThreadLog)
            .expect("no other test sets a global subscriber");
    });
    CAPTURED.with(|captured| *captured.borrow_mut() = Some(Vec::new()));
    let result = f();
    let lines = CAPTURED
        .with(|captured| captured.borrow_mut().take())
        .unwrap_or_default();
    (result, lines)
}
