mod coin_selection;
pub mod utils;

pub mod bmp_wallet;
pub mod chain_data_source;
pub mod cpfp;
pub mod error;
pub mod password;
pub mod persisted;
pub mod protocol_wallet_api;
pub mod reclaim;
pub mod reservation;
#[cfg(test)]
pub mod test_utils;
pub mod wallet_info;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::str::FromStr as _;

    use bdk_kyoto::FeeRate;
    use bdk_kyoto::bip157::{ScriptBuf, tokio};
    use bdk_wallet::bitcoin::bip32::Xpriv;
    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::bitcoin::hex::DisplayHex as _;
    use bdk_wallet::bitcoin::key::{Secp256k1, TapTweak as _};
    use bdk_wallet::bitcoin::secp256k1::Message;
    use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache};
    use bdk_wallet::bitcoin::{
        Address, AddressType, Amount, BlockHash, Network, OutPoint, TapSighashType, Transaction,
        Txid, Weight, XOnlyPublicKey, absolute, psbt, taproot, transaction,
    };
    use bdk_wallet::chain::{self, BlockId};
    use bdk_wallet::keys::bip39::{Error as Bip39Error, Mnemonic};
    use bdk_wallet::miniscript::Descriptor;
    use bdk_wallet::miniscript::descriptor::TapTree;
    use bdk_wallet::rusqlite::Connection;
    use bdk_wallet::signer::SignerError;
    use bdk_wallet::template::{Bip86, DescriptorTemplate as _};
    use bdk_wallet::test_utils::{ReceiveTo, insert_checkpoint, receive_output_to_address};
    use bdk_wallet::{AddressInfo, KeychainKind, SignOptions};
    use bmp_tracing::tracing;
    use rand::RngCore as _;
    use secp::Scalar;
    use zeroize::{Zeroize as _, ZeroizeOnDrop};

    use crate::bmp_wallet::{BMPWallet, ImportedKey, RESTORE_LOOKAHEAD, STOP_GAP, WalletApi as _};
    use crate::cpfp::{CpfpFunding, CpfpRequest};
    use crate::error::WalletErrorKind;
    use crate::error::WalletErrorKind::InvalidUTXO;
    use crate::password::Password;
    use crate::persisted::{BMPWalletPersister as _, DBStorage, PersistenceError};
    use crate::protocol_wallet_api::ProtocolWalletApi as _;
    use crate::test_utils::{
        MemDbHandle, MockedBDKElectrum, MockedBDKElectrumWithCoinbase,
        MockedBDKElectrumWithConfirmedTx, MockedBDKElectrumWithEvictedSpend,
        MockedBDKElectrumWithPending, MockedBDKElectrumWithSeenTx, MockedBDKElectrumWithSpend,
        MockedBDKElectrumWithSpendOf, capture_log, create_pre_fix_wallet, derive_public_key,
        pre_fix_descriptors, test_password,
    };
    use crate::utils::derive_key_from_password;

    fn new_private_key() -> Scalar {
        let mut seed: [u8; 32] = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        Scalar::from_slice(&seed).unwrap()
    }

    /// Single-leaf tap tree `and_v(v:pk(a),pk(b))`, the shape of the protocol's deposit payouts.
    fn sample_tap_tree(a: &XOnlyPublicKey, b: &XOnlyPublicKey) -> TapTree<XOnlyPublicKey> {
        let Descriptor::Tr(tr) = format!("tr({a},and_v(v:pk({a}),pk({b})))")
            .parse::<Descriptor<XOnlyPublicKey>>()
            .unwrap()
        else {
            unreachable!()
        };
        tr.tap_tree().clone().unwrap()
    }

    #[test]
    fn test_create_wallet() -> anyhow::Result<()> {
        let mem_storage = DBStorage::Memory("bmp_wallet".to_owned());

        let mut bmp_wallet = BMPWallet::new(mem_storage, &test_password(), Network::Regtest)?;
        assert_eq!(bmp_wallet.imported_keys().len(), 0);
        assert_eq!(bmp_wallet.balance(), Amount::from_sat(0));

        let seed = bmp_wallet.get_seed_phrase(&test_password())?;

        tracing::info!("Generated mnemonic {} ", seed);
        assert_eq!(seed.word_count(), 24);

        let receiving_addr = bmp_wallet.get_new_address()?;

        assert_eq!(receiving_addr.address_type(), Some(AddressType::P2tr));

        tracing::info!("Generated address {:?}", receiving_addr);

        // Mark address as used and make sure next address will be different.
        assert!(bmp_wallet.mark_used(KeychainKind::External, receiving_addr.index));

        let new_receiving_addr = bmp_wallet.get_new_address()?;

        assert_ne!(
            bmp_wallet.next_derivation_index(KeychainKind::External),
            new_receiving_addr.index
        );

        assert_ne!(new_receiving_addr, receiving_addr);
        Ok(())
    }

    #[test]
    fn new_wallet_matches_standard_bip39_restore() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        let mnemonic = wallet.get_seed_phrase(&test_password())?;
        let wallet_address = wallet.get_new_address()?.address;

        let bip39_seed = mnemonic.to_seed("");
        let xprv = Xpriv::new_master(Network::Regtest, &bip39_seed)?;
        let (descriptor, _, _) =
            Bip86(xprv, KeychainKind::External).build(Network::Regtest.into())?;
        let expected_address = descriptor
            .at_derivation_index(0)?
            .address(Network::Regtest)?;

        assert_eq!(wallet_address, expected_address);
        Ok(())
    }

    #[test]
    fn stored_seed_text_is_canonical_bip39() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let storage = mem_storage.store.clone();
        let wallet = BMPWallet::new(storage.clone(), &test_password(), Network::Regtest)?;
        drop(wallet);

        let salt = storage.load_salt(BMPWallet::DB_NAME)?;
        let db = storage.open(BMPWallet::DB_NAME)?;
        let key = derive_key_from_password(&test_password(), &salt)?;
        db.pragma_update(None, "key", key.as_str())?;
        let text = Connection::get_seed_phrase(&db, BMPWallet::SEEDS_TABLE_NAME)?;

        // Re-rendering the parsed phrase must reproduce the stored text exactly.
        let parsed = Mnemonic::parse_normalized(&text)?;
        assert_eq!(parsed.word_count(), 24);
        assert_eq!(parsed.to_string(), text);
        Ok(())
    }

    /// `Mnemonic` is imported through `bdk_wallet`, as in production code, so this fails to compile
    /// if `bip39`'s `zeroize` feature is not active on that exact type.
    #[test]
    fn mnemonic_zeroizes_on_drop() {
        const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Mnemonic>();
    }

    #[test]
    fn explicit_zeroize_clears_a_mnemonic() -> anyhow::Result<()> {
        let mut mnemonic = Mnemonic::parse_normalized(ABANDON)?;
        assert_eq!(mnemonic.word_count(), 12);

        mnemonic.zeroize();

        // Zeroization replaces all word indices with zero, so word_count() returns 24.
        assert_eq!(mnemonic.word_count(), 24);
        assert!(mnemonic.word_indices().all(|index| index == 0));
        Ok(())
    }

    #[test]
    fn signing_rejects_seed_descriptor_mismatch() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let storage = mem_storage.store.clone();

        let wallet = BMPWallet::new(storage.clone(), &test_password(), Network::Regtest)?;
        drop(wallet);

        let salt = storage.load_salt(BMPWallet::DB_NAME)?;
        let mut db = storage.open(BMPWallet::DB_NAME)?;
        let key = derive_key_from_password(&test_password(), &salt)?;
        db.pragma_update(None, "key", key.as_str())?;
        db.execute(&format!("DELETE FROM {}", BMPWallet::SEEDS_TABLE_NAME), [])?;
        Connection::persist_seed_phrase(
            &mut db,
            BMPWallet::SEEDS_TABLE_NAME,
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )?;
        drop(db);

        let mut wallet = BMPWallet::load_wallet(storage, Network::Regtest, &test_password())?;
        let mut psbt = psbt::Psbt::from_unsigned_tx(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        })?;
        let error = wallet.sign(&mut psbt, SignOptions::default()).unwrap_err();

        assert!(matches!(error, WalletErrorKind::SeedDescriptorMismatch));
        Ok(())
    }

    /// 24 valid BIP39 words, none of them a word that a wallet log line uses, so that a test can
    /// look for each of them in the log.
    const PRE_FIX_WORDS: &str = concat!(
        "zebra walnut tornado oyster kiwi jaguar giraffe dolphin ",
        "antique vapor turtle squirrel rhythm lobster hamster gorilla ",
        "puzzle mango lizard cactus volcano pelican banana average",
    );

    /// A wallet that the code before 13c2921 (bisq-musig#218) created from [`PRE_FIX_WORDS`],
    /// loaded by the current code.
    fn pre_fix_wallet() -> anyhow::Result<(MemDbHandle, BMPWallet)> {
        let mem_storage = MemDbHandle::new()?;
        let mnemonic = Mnemonic::parse_normalized(PRE_FIX_WORDS)?;
        create_pre_fix_wallet(
            &mem_storage.store,
            &mnemonic,
            &test_password(),
            Network::Regtest,
        )?;
        let wallet = BMPWallet::load_wallet(
            mem_storage.store.clone(),
            Network::Regtest,
            &test_password(),
        )?;
        Ok((mem_storage, wallet))
    }

    /// RW-30: the stored words of a wallet created before the standard BIP39 seed (13c2921,
    /// bisq-musig#218) still give its keys by the old rule, so its funds are not lost, while the
    /// standard rule, and so a BIP39 restore of the words, gives another wallet (#199). The manual
    /// recovery in `concept/wallet-notes/pre-fix-seeds.md` checks itself against this test.
    #[test]
    fn the_pre_fix_rule_gives_a_pre_fix_wallet_and_a_bip39_restore_does_not() -> anyhow::Result<()>
    {
        let (_mem_storage, wallet) = pre_fix_wallet()?;
        let mnemonic = wallet.get_seed_phrase(&test_password())?;
        assert_eq!(mnemonic.to_string(), PRE_FIX_WORDS);

        let (external, internal) = pre_fix_descriptors(Network::Regtest, &mnemonic)?;
        assert_eq!(wallet.public_descriptor(KeychainKind::External), &external);
        assert_eq!(wallet.public_descriptor(KeychainKind::Internal), &internal);
        // Loaded before any sync, so taken for a restore that hands out no address yet.
        let first = wallet.peek_address(KeychainKind::External, 0);
        let old_rule_address = external.at_derivation_index(0)?.address(Network::Regtest)?;
        assert_eq!(first.address, old_rule_address);

        let xprv = Xpriv::new_master(Network::Regtest, &mnemonic.to_seed(""))?;
        let (standard, _, _) =
            Bip86(xprv, KeychainKind::External).build(Network::Regtest.into())?;
        let new_rule_address = standard.at_derivation_index(0)?.address(Network::Regtest)?;
        assert_ne!(new_rule_address, old_rule_address);
        // Regression pins of the first external address (m/86'/1'/0'/0/0) by each rule, computed
        // outside this crate: BIP32 from the raw entropy (old) or the BIP39 seed (new), the BIP86
        // tweak and bech32m, with the same code giving the BIP86 test vector.
        assert_eq!(
            old_rule_address.to_string(),
            "bcrt1pw6ccuceysvjw5faw6z9tlvgn6cspu9hn4s6zys2pue2yzwq8rg6szhugsg"
        );
        assert_eq!(
            new_rule_address.to_string(),
            "bcrt1pveraj2m5ykc9t3h4x0ldzj2yyz4n6m2l2zk5ul3y8fmf0jg9tzmq9typd4"
        );

        let restore_storage = MemDbHandle::new()?;
        let restored = BMPWallet::restore(
            restore_storage.store.clone(),
            &mnemonic,
            &test_password(),
            Network::Regtest,
        )?;
        assert_eq!(
            restored.peek_address(KeychainKind::External, 0).address,
            new_rule_address
        );
        Ok(())
    }

    fn empty_psbt() -> anyhow::Result<psbt::Psbt> {
        Ok(psbt::Psbt::from_unsigned_tx(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        })?)
    }

    /// A line every load of an in-memory wallet logs, which shows that the capture works.
    const LOAD_LINE: &str = "Loading in-memory wallet database.";

    fn errors(log: &[String]) -> Vec<&String> {
        log.iter()
            .filter(|line| line.starts_with("ERROR"))
            .collect()
    }

    /// The warnings that the stored seed words could not be read for the check at load.
    fn seed_row_warnings(log: &[String]) -> usize {
        log.iter()
            .filter(|line| line.starts_with("WARN") && line.contains("could not be read"))
            .count()
    }

    /// RW-30: a wallet whose stored words do not give its descriptors loads with its balance,
    /// its addresses and its words, and every signing refuses with the typed error before
    /// anything is recorded.
    #[tokio::test]
    async fn a_pre_fix_wallet_loads_but_refuses_to_sign() -> anyhow::Result<()> {
        let (_mem_storage, mut wallet) = pre_fix_wallet()?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        assert_eq!(wallet.balance(), Amount::ONE_BTC);
        let mnemonic = Mnemonic::parse_normalized(PRE_FIX_WORDS)?;
        let (external, _) = pre_fix_descriptors(Network::Regtest, &mnemonic)?;
        let address = wallet.get_new_address()?;
        assert_eq!(
            address.address,
            external
                .at_derivation_index(address.index)?
                .address(Network::Regtest)?
        );
        assert_eq!(
            wallet.get_seed_phrase(&test_password())?.to_string(),
            PRE_FIX_WORDS
        );
        assert_every_signing_refused(&mut wallet)
    }

    /// Signs, builds a CPFP child and pays from `wallet`, a synced pre-fix wallet holding 1 BTC,
    /// and checks that each is refused with the typed error and that nothing was recorded.
    fn assert_every_signing_refused(wallet: &mut BMPWallet) -> anyhow::Result<()> {
        let address = wallet.get_new_address()?;
        let signed = wallet.sign(&mut empty_psbt()?, SignOptions::default());
        assert!(
            matches!(signed, Err(WalletErrorKind::SeedDescriptorMismatch)),
            "{signed:?}"
        );
        let parent = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![bdk_wallet::bitcoin::TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: address.address.script_pubkey(),
            }],
        };
        let child = wallet.build_cpfp_child(&CpfpRequest {
            parent: &parent,
            own_vout: 0,
            parent_fee: Amount::ZERO,
            target: FEE_RATE,
            funding: CpfpFunding::WalletCoins,
            max_package_fee: Amount::from_sat(100_000),
            replaces: None,
        });
        assert!(
            matches!(child, Err(WalletErrorKind::SeedDescriptorMismatch)),
            "{child:?}"
        );
        let transactions = wallet.list_transactions().len();
        let payment = wallet.send_to_address(&payee(), Amount::from_sat(10_000), FEE_RATE);
        assert!(
            matches!(payment, Err(WalletErrorKind::SeedDescriptorMismatch)),
            "{payment:?}"
        );
        assert_eq!(wallet.balance(), Amount::ONE_BTC, "nothing was recorded");
        assert_eq!(wallet.list_transactions().len(), transactions);
        Ok(())
    }

    /// RW-30: the refusal comes before any input is signed, so a PSBT that spends an imported
    /// coin of such a wallet comes back as it went in.
    #[test]
    fn a_pre_fix_wallet_refuses_before_it_signs_an_imported_input() -> anyhow::Result<()> {
        let (_mem_storage, mut wallet) = pre_fix_wallet()?;
        wallet.import_private_key(new_private_key(), None)?;
        let imported = wallet.imported_keys().remove(0);
        let mut psbt = psbt::Psbt::from_unsigned_tx(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn {
                previous_output: OutPoint::new("01".repeat(32).parse()?, 0),
                ..Default::default()
            }],
            output: vec![bdk_wallet::bitcoin::TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: payee().script_pubkey(),
            }],
        })?;
        psbt.inputs[0].witness_utxo = Some(bdk_wallet::bitcoin::TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: imported.script_pubkey(),
        });
        let unsigned = psbt.clone();

        let signed = wallet.sign(&mut psbt, SignOptions::default());
        assert!(
            matches!(signed, Err(WalletErrorKind::SeedDescriptorMismatch)),
            "{signed:?}"
        );
        assert_eq!(psbt, unsigned);
        Ok(())
    }

    /// RW-30: loading such a wallet logs one error, which points to the note, and nothing it
    /// logs at load or while it is used holds a seed word, a key or descriptor text.
    #[tokio::test]
    async fn a_pre_fix_wallet_logs_one_error_at_load_and_no_secret() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mnemonic = Mnemonic::parse_normalized(PRE_FIX_WORDS)?;
        create_pre_fix_wallet(
            &mem_storage.store,
            &mnemonic,
            &test_password(),
            Network::Regtest,
        )?;

        let (loaded, load_log) = capture_log(|| {
            BMPWallet::load_wallet(
                mem_storage.store.clone(),
                Network::Regtest,
                &test_password(),
            )
        });
        let mut wallet = loaded?;
        assert!(
            load_log.iter().any(|line| line.contains(LOAD_LINE)),
            "{load_log:#?}"
        );
        let load_errors = errors(&load_log);
        assert_eq!(load_errors.len(), 1, "{load_log:#?}");
        assert!(
            load_errors[0].contains("pre-fix-seeds.md"),
            "{}",
            load_errors[0]
        );

        // Outside the capture, which sees only this thread: the sync may use others.
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        let (used, use_log) = capture_log(|| {
            assert_every_signing_refused(&mut wallet)?;
            anyhow::Ok(wallet.get_seed_phrase(&test_password())?)
        });
        used?;
        assert!(
            use_log
                .iter()
                .any(|line| line.contains("Loading the signers")),
            "{use_log:#?}"
        );
        assert!(errors(&use_log).is_empty(), "{use_log:#?}");

        let secp = Secp256k1::new();
        let old_master = Xpriv::new_master(Network::Regtest, &mnemonic.to_entropy())?;
        let new_master = Xpriv::new_master(Network::Regtest, &mnemonic.to_seed(""))?;
        let salt = mem_storage.store.load_salt(BMPWallet::DB_NAME)?;
        let mut needles = vec![
            mnemonic.to_entropy().to_lower_hex_string(),
            mnemonic.to_seed("").to_lower_hex_string(),
            wallet.trade_store_key()?.to_lower_hex_string(),
            wallet.imported_wallets_db_key()?.to_lower_hex_string(),
            derive_key_from_password(&test_password(), &salt)?
                .as_str()
                .to_owned(),
        ];
        for master in [old_master, new_master] {
            needles.push(master.to_string());
            needles.push(master.private_key.secret_bytes().to_lower_hex_string());
            needles.push(master.fingerprint(&secp).to_string());
            for keychain in [KeychainKind::External, KeychainKind::Internal] {
                let (descriptor, keymap, _) =
                    Bip86(master, keychain).build(Network::Regtest.into())?;
                needles.push(descriptor.to_string());
                needles.push(descriptor.to_string_with_secret(&keymap));
            }
        }
        for line in load_log.iter().chain(&use_log) {
            assert!(!line.contains("tpub") && !line.contains("tprv"), "{line}");
            assert!(needles.iter().all(|n| !line.contains(n.as_str())), "{line}");
            let lower = line.to_lowercase();
            let tokens = lower
                .split(|c: char| !c.is_ascii_alphanumeric())
                .collect::<BTreeSet<_>>();
            assert!(
                mnemonic.words().all(|word| !tokens.contains(word)),
                "a seed word in {line}"
            );
        }
        Ok(())
    }

    /// RW-30: the check comes before the load steps that can still fail, so a wallet that does
    /// not load names the cause as well, here with an imported key row that does not parse.
    #[test]
    fn a_pre_fix_wallet_that_fails_to_load_still_logs_the_cause() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mnemonic = Mnemonic::parse_normalized(PRE_FIX_WORDS)?;
        create_pre_fix_wallet(
            &mem_storage.store,
            &mnemonic,
            &test_password(),
            Network::Regtest,
        )?;
        open_wallet_db(&mem_storage.store)?.execute(
            &format!(
                "INSERT INTO {} (key, descriptor) VALUES ('not hex', 'not a descriptor')",
                BMPWallet::IMPORTED_KEYS_TABLE_NAME
            ),
            [],
        )?;

        let (loaded, log) = capture_log(|| {
            BMPWallet::load_wallet(
                mem_storage.store.clone(),
                Network::Regtest,
                &test_password(),
            )
        });
        assert!(loaded.is_err(), "the bad row fails the load");
        let load_errors = errors(&log);
        assert_eq!(load_errors.len(), 1, "{log:#?}");
        assert!(
            load_errors[0].contains("pre-fix-seeds.md"),
            "{}",
            load_errors[0]
        );
        Ok(())
    }

    #[test]
    fn a_wallet_whose_words_give_its_descriptors_logs_no_error_at_load() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        drop(BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?);

        let (loaded, log) = capture_log(|| {
            BMPWallet::load_wallet(
                mem_storage.store.clone(),
                Network::Regtest,
                &test_password(),
            )
        });
        loaded?;
        assert!(log.iter().any(|line| line.contains(LOAD_LINE)), "{log:#?}");
        assert!(errors(&log).is_empty(), "{log:#?}");
        Ok(())
    }

    /// The check at load is best effort: stored words that do not parse, with no imported key
    /// that needs them, neither fail the load nor log an error or the unreadable-row warning at
    /// it.
    #[test]
    fn a_wallet_whose_stored_words_do_not_parse_still_loads() -> anyhow::Result<()> {
        let (reloaded, log) = capture_log(|| reload_with_stored_seed("abandon abandon abandon"));
        let (_mem_storage, mut wallet) = reloaded?;
        assert!(log.iter().any(|line| line.contains(LOAD_LINE)), "{log:#?}");
        assert!(errors(&log).is_empty(), "{log:#?}");
        assert_eq!(seed_row_warnings(&log), 0, "{log:#?}");
        assert_eq!(wallet.balance(), Amount::ZERO);
        // Loaded before any sync: a restore to the wallet, which reveals its addresses only after
        // the recovery scan.
        assert!(matches!(
            wallet.get_new_address(),
            Err(WalletErrorKind::Recovering)
        ));
        wallet.peek_address(KeychainKind::External, 0);
        Ok(())
    }

    /// A seed row that cannot be read is not a parse failure: the load goes on, but with a
    /// warning, since the first signing will fail.
    #[test]
    fn a_wallet_whose_seed_row_cannot_be_read_warns_at_load() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        drop(BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?);
        open_wallet_db(&mem_storage.store)?
            .execute(&format!("DROP TABLE {}", BMPWallet::SEEDS_TABLE_NAME), [])?;

        let (loaded, log) = capture_log(|| {
            BMPWallet::load_wallet(
                mem_storage.store.clone(),
                Network::Regtest,
                &test_password(),
            )
        });
        let mut wallet = loaded?;
        assert!(errors(&log).is_empty(), "{log:#?}");
        assert_eq!(seed_row_warnings(&log), 1, "{log:#?}");
        assert!(
            wallet
                .sign(&mut empty_psbt()?, SignOptions::default())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn get_seed_phrase_rejects_an_invalid_stored_phrase() -> anyhow::Result<()> {
        let bad_checksum = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        let unknown_word = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notaword";

        for (corrupt, expected) in [
            ("abandon abandon abandon", Bip39Error::BadWordCount(3)),
            (bad_checksum, Bip39Error::InvalidChecksum),
            (unknown_word, Bip39Error::UnknownWord(11)),
        ] {
            let (_mem_storage, wallet) = reload_with_stored_seed(corrupt)?;

            let error = wallet.get_seed_phrase(&test_password()).unwrap_err();

            assert!(
                matches!(error, WalletErrorKind::Mnemonic(e) if e == expected),
                "unexpected error: {error}"
            );
            let message = error.to_string();
            assert!(!message.contains("abandon") && !message.contains("notaword"));
        }
        Ok(())
    }

    #[test]
    fn get_seed_phrase_requires_the_wallet_password() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        let wrong_password: Password = "Attacker#9".parse()?;

        let error = wallet.get_seed_phrase(&wrong_password).unwrap_err();
        assert!(
            matches!(error, WalletErrorKind::InvalidPassword),
            "unexpected error: {error:?}"
        );
        assert_eq!(wallet.get_seed_phrase(&test_password())?.word_count(), 24);

        Ok(())
    }

    const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    /// The main database of the wallet in `storage`, opened with the key of [`test_password`].
    fn open_wallet_db(storage: &DBStorage) -> anyhow::Result<Connection> {
        let salt = storage.load_salt(BMPWallet::DB_NAME)?;
        let db = storage.open(BMPWallet::DB_NAME)?;
        let key = derive_key_from_password(&test_password(), &salt)?;
        db.pragma_update(None, "key", key.as_str())?;
        Ok(db)
    }

    /// Creates a wallet, replaces its stored seed with `seed`, and reloads it.
    fn reload_with_stored_seed(seed: &str) -> anyhow::Result<(MemDbHandle, BMPWallet)> {
        let mem_storage = MemDbHandle::new()?;
        let storage = mem_storage.store.clone();

        let wallet = BMPWallet::new(storage.clone(), &test_password(), Network::Regtest)?;
        drop(wallet);

        let mut db = open_wallet_db(&storage)?;
        db.execute(&format!("DELETE FROM {}", BMPWallet::SEEDS_TABLE_NAME), [])?;
        Connection::persist_seed_phrase(&mut db, BMPWallet::SEEDS_TABLE_NAME, seed)?;
        drop(db);

        let wallet = BMPWallet::load_wallet(storage, Network::Regtest, &test_password())?;
        Ok((mem_storage, wallet))
    }

    #[test]
    fn signing_with_a_corrupt_stored_seed_reports_unable_to_load_keys() -> anyhow::Result<()> {
        let (_mem_storage, mut wallet) = reload_with_stored_seed("abandon abandon abandon")?;
        let mut psbt = psbt::Psbt::from_unsigned_tx(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        })?;

        let error = wallet.sign(&mut psbt, SignOptions::default()).unwrap_err();

        assert!(
            matches!(
                error,
                WalletErrorKind::Signer(SignerError::External(ref m))
                    if m.contains("Unable to load keys")
            ),
            "unexpected error: {error}"
        );
        assert!(!error.to_string().contains("abandon"));
        Ok(())
    }

    #[test]
    fn test_load_wallet() -> anyhow::Result<()> {
        let stored_seed: Mnemonic;
        let stored_balance: Amount;
        let last_generated_addr: AddressInfo;
        let mem_storage = MemDbHandle::new()?;

        {
            let mut wallet = BMPWallet::new(
                mem_storage.store.clone(),
                &test_password(),
                Network::Regtest,
            )?;
            assert_eq!(wallet.imported_keys().len(), 0);
            stored_seed = wallet.get_seed_phrase(&test_password()).unwrap();
            last_generated_addr = wallet.get_new_address()?;

            receive_output_to_address(
                &mut wallet,
                last_generated_addr.address.clone(),
                Amount::ONE_BTC * 2,
                ReceiveTo::Block(chain::ConfirmationBlockTime {
                    block_id: BlockId {
                        height: 2,
                        hash: BlockHash::all_zeros(),
                    },
                    confirmation_time: 2,
                }),
            );
            // Synced to the block of the payment, so that the reload is no restore.
            insert_checkpoint(
                &mut wallet,
                BlockId {
                    height: 2,
                    hash: BlockHash::all_zeros(),
                },
            );
            // With the payment confirmed in the wallet's chain, so that the reload shows it too.
            stored_balance = wallet.balance();
            assert_eq!(stored_balance, Amount::ONE_BTC * 2);

            wallet.persist()?;
        }

        let mut wallet =
            BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &test_password())?;
        let loaded_seed = wallet.get_seed_phrase(&test_password())?;

        let new_receiving_addr = wallet.get_new_address()?;

        assert_eq!(wallet.imported_keys().len(), 0);
        assert_eq!(wallet.balance(), stored_balance);
        assert_eq!(loaded_seed, stored_seed);

        // After reloading with previously used address make sure the next generated one is
        // different
        assert_ne!(new_receiving_addr, last_generated_addr);
        Ok(())
    }

    #[test]
    fn load_recreates_wallet_when_seed_is_present() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let storage = mem_storage.store.clone();
        let seed_phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mut db = storage.open(BMPWallet::DB_NAME)?;
        let salt = storage.persist_salt(BMPWallet::DB_NAME)?;
        let key = derive_key_from_password(&test_password(), &salt)?;
        db.pragma_update(None, "key", key.as_str())?;
        Connection::init(
            &mut db,
            BMPWallet::IMPORTED_KEYS_TABLE_NAME,
            BMPWallet::SEEDS_TABLE_NAME,
        )?;
        Connection::persist_seed_phrase(&mut db, BMPWallet::SEEDS_TABLE_NAME, seed_phrase)?;
        drop(db);

        let mut wallet = BMPWallet::load_wallet(storage, Network::Regtest, &test_password())?;
        assert_eq!(wallet.imported_keys().len(), 0);
        assert_eq!(
            wallet.get_seed_phrase(&test_password())?.to_string(),
            seed_phrase
        );
        // Recreated from the seed, it is a restore that hands out no address before its recovery
        // scan: its first address shows the descriptor.
        assert!(matches!(
            wallet.get_new_address(),
            Err(WalletErrorKind::Recovering)
        ));
        assert_eq!(
            wallet
                .peek_address(KeychainKind::External, 0)
                .address
                .address_type(),
            Some(AddressType::P2tr)
        );
        Ok(())
    }

    /// BIP-86 test vectors for the "abandon … about" mnemonic (mainnet, account 0).
    #[test]
    fn recovered_wallet_matches_bip86_test_vectors() -> anyhow::Result<()> {
        const EXTERNAL_0: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";
        const INTERNAL_0: &str = "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7";

        let mem_storage = MemDbHandle::new()?;
        let storage = mem_storage.store.clone();
        let mut db = storage.open(BMPWallet::DB_NAME)?;
        let salt = storage.persist_salt(BMPWallet::DB_NAME)?;
        let key = derive_key_from_password(&test_password(), &salt)?;
        db.pragma_update(None, "key", key.as_str())?;
        Connection::init(
            &mut db,
            BMPWallet::IMPORTED_KEYS_TABLE_NAME,
            BMPWallet::SEEDS_TABLE_NAME,
        )?;
        Connection::persist_seed_phrase(&mut db, BMPWallet::SEEDS_TABLE_NAME, ABANDON)?;
        drop(db);

        // Only the seed is persisted, so loading takes the recovery path.
        let wallet = BMPWallet::load_wallet(storage, Network::Bitcoin, &test_password())?;

        // A restore before its recovery scan hands out no address, so the first ones are peeked.
        assert_eq!(
            wallet.peek_address(KeychainKind::External, 0).address,
            Address::from_str(EXTERNAL_0)?.assume_checked()
        );
        assert_eq!(
            wallet.peek_address(KeychainKind::Internal, 0).address,
            Address::from_str(INTERNAL_0)?.assume_checked()
        );
        Ok(())
    }

    #[test]
    fn test_imported_keys() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut bmp_wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let pk1 = new_private_key();
        let pk2 = new_private_key();

        bmp_wallet.import_private_key(pk1, None)?;
        bmp_wallet.import_private_key(pk2, None)?;

        assert_eq!(bmp_wallet.imported_keys().len(), 2);

        // Persist
        bmp_wallet.persist()?;
        let loaded_wallet =
            BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &test_password())?;
        assert_eq!(loaded_wallet.imported_keys(), bmp_wallet.imported_keys());
        Ok(())
    }

    #[test]
    fn imported_key_is_persisted_without_an_explicit_persist() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut bmp_wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let (a, b) = (
            derive_public_key(&new_private_key()),
            derive_public_key(&new_private_key()),
        );
        bmp_wallet.import_private_key(new_private_key(), Some(sample_tap_tree(&a, &b)))?;

        // A trade payout key must survive a crash right after the import.
        let loaded_wallet =
            BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &test_password())?;
        assert_eq!(loaded_wallet.imported_keys(), bmp_wallet.imported_keys());
        assert_eq!(loaded_wallet.imported_keys().len(), 1);
        Ok(())
    }

    #[test]
    fn load_rejects_duplicate_imported_internal_key() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let pk = new_private_key();

        wallet.import_private_key(pk, None)?;
        wallet.persist()?;

        let descriptor = wallet.imported_keys()[0].descriptor().to_string();
        let negated_pk = -pk;
        assert_eq!(derive_public_key(&pk), derive_public_key(&negated_pk));

        let db = mem_storage.store.open(BMPWallet::DB_NAME)?;
        db.execute(
            &format!(
                "INSERT INTO {} (key, descriptor) VALUES (?1, ?2)",
                BMPWallet::IMPORTED_KEYS_TABLE_NAME
            ),
            bdk_wallet::rusqlite::params![negated_pk.serialize().to_lower_hex_string(), descriptor],
        )?;
        drop(db);

        let result = BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &test_password());
        assert!(matches!(result, Err(WalletErrorKind::DuplicateKey)));
        Ok(())
    }

    #[test]
    fn test_duplicate_key_import() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut bmp_wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let pk1 = new_private_key();

        bmp_wallet.import_private_key(pk1, None)?;
        assert_eq!(bmp_wallet.imported_keys().len(), 1);

        let res = bmp_wallet.import_private_key(pk1, None);
        assert!(matches!(res, Err(WalletErrorKind::DuplicateKey)));
        assert_eq!(bmp_wallet.imported_keys().len(), 1);

        let (a, b) = (
            derive_public_key(&new_private_key()),
            derive_public_key(&new_private_key()),
        );
        let tap_tree = sample_tap_tree(&a, &b);
        let res = bmp_wallet.import_private_key(pk1, Some(tap_tree));
        assert!(matches!(res, Err(WalletErrorKind::DuplicateKey)));
        assert_eq!(bmp_wallet.imported_keys().len(), 1);
        Ok(())
    }

    #[test]
    fn test_imported_keys_with_tap_tree() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;

        let mut bmp_wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let pk = new_private_key();

        // A tap tree like the protocol's deposit payout: and_v(v:pk(A),pk(B))
        let (a, b) = (
            derive_public_key(&new_private_key()),
            derive_public_key(&new_private_key()),
        );
        let tap_tree = sample_tap_tree(&a, &b);

        bmp_wallet.import_private_key(pk, Some(tap_tree.clone()))?;

        assert_eq!(bmp_wallet.imported_keys().len(), 1);
        let merkle_root = bmp_wallet.imported_keys()[0]
            .merkle_root()
            .expect("merkle root should be present");

        // Persist
        bmp_wallet.persist()?;
        let loaded_wallet = BMPWallet::load_wallet(
            mem_storage.store.clone(),
            Network::Regtest,
            &test_password(),
        )?;

        assert_eq!(loaded_wallet.imported_keys().len(), 1);

        let loaded_keys = loaded_wallet.imported_keys();
        let loaded = &loaded_keys[0];
        assert_eq!(loaded.secret(), pk);
        assert_eq!(loaded.internal_key(), derive_public_key(&pk));
        assert_eq!(loaded.tap_tree(), Some(&tap_tree));
        assert_eq!(loaded.merkle_root(), Some(merkle_root));
        assert_eq!(loaded_wallet.imported_keys(), bmp_wallet.imported_keys());

        // RW-20: the secret never shows in a key's Debug output, which logs and panics use.
        let shown = format!("{loaded:?} {loaded:#?}");
        let secret = pk.serialize();
        assert!(!shown.contains(&secret.to_lower_hex_string()), "{shown}");
        assert!(!shown.contains(&format!("{secret:?}")), "{shown}");
        assert!(!shown.contains(&format!("{pk:?}")), "{shown}");
        assert!(
            shown.contains("<redacted>") && shown.contains("descriptor"),
            "{shown}"
        );

        Ok(())
    }

    #[test]
    fn persist_reports_a_failed_imported_key_write() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.import_private_key(new_private_key(), None)?;
        let address = wallet.reveal_next_address(KeychainKind::External);

        // Make only the imported-key write fail. BDK's own tables stay writable.
        let db = mem_storage.store.open(BMPWallet::DB_NAME)?;
        db.execute_batch(&format!(
            "CREATE TRIGGER fail_import BEFORE INSERT ON {} \
             BEGIN SELECT RAISE(ABORT, 'imported key write failed'); END",
            BMPWallet::IMPORTED_KEYS_TABLE_NAME
        ))?;

        assert!(wallet.persist().is_err());
        assert!(
            wallet.staged().is_some(),
            "unsaved BDK changes must be kept for a retry"
        );

        db.execute_batch("DROP TRIGGER fail_import")?;
        drop(db);
        assert!(wallet.persist()?);
        drop(wallet);

        let reloaded =
            BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &test_password())?;
        assert_eq!(reloaded.imported_keys().len(), 1);
        assert_eq!(
            reloaded.derivation_index(KeychainKind::External),
            Some(address.index)
        );
        Ok(())
    }

    #[test]
    fn retried_import_after_a_failed_save_persists_the_key() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.import_private_key(new_private_key(), None)?;
        let db = mem_storage.store.open(BMPWallet::DB_NAME)?;
        db.execute_batch(&format!(
            "CREATE TRIGGER fail_import BEFORE INSERT ON {} \
             BEGIN SELECT RAISE(ABORT, 'imported key write failed'); END",
            BMPWallet::IMPORTED_KEYS_TABLE_NAME
        ))?;
        let payout_key = new_private_key();
        assert!(wallet.import_private_key(payout_key, None).is_err());
        db.execute_batch("DROP TRIGGER fail_import")?;
        drop(db);

        // A trade close retried after the failed save sees the key as already imported...
        let retry = wallet.import_private_key(payout_key, None);
        assert!(
            matches!(retry, Err(WalletErrorKind::DuplicateKey)),
            "{retry:?}"
        );
        drop(wallet);

        // ...and may rely on it being on disk.
        let reloaded =
            BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &test_password())?;
        assert_eq!(reloaded.imported_keys().len(), 2);
        Ok(())
    }

    #[test]
    fn persist_does_not_open_clean_file_backed_imported_wallet() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let storage: DBStorage = dir.path().into();
        let mut wallet = BMPWallet::new(storage, &test_password(), Network::Regtest)?;
        let key = new_private_key();

        wallet.import_private_key(key, None)?;
        wallet.persist()?;

        let imported_db = dir
            .path()
            .join(format!("bmp_{}.db3", derive_public_key(&key)));
        assert!(imported_db.exists());
        std::fs::remove_file(&imported_db)?;

        assert!(!wallet.persist()?);
        assert!(!imported_db.exists());
        Ok(())
    }

    #[test]
    fn an_imported_keys_database_is_encrypted_and_an_old_plaintext_one_is_on_load()
    -> anyhow::Result<()> {
        // RW-19: the wallet database of an imported key holds its descriptor and history.
        let dir = tempfile::tempdir()?;
        let storage: DBStorage = dir.path().into();
        let mut wallet = BMPWallet::new(storage.clone(), &test_password(), Network::Regtest)?;
        let key = new_private_key();
        wallet.import_private_key(key, None)?;
        wallet.persist()?;
        drop(wallet);
        let imported = ImportedKey::new(key, None)?;
        let db_name = format!("bmp_{}.db3", imported.internal_key());
        let db_path = dir.path().join(&db_name);
        let descriptor = imported.descriptor().to_string();
        let opens_in_plaintext = |path: &std::path::Path| {
            Connection::open(path)
                .and_then(|c| {
                    c.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
                        r.get::<_, i64>(0)
                    })
                })
                .is_ok()
        };
        let holds = |bytes: &[u8], needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
        let bytes = std::fs::read(&db_path)?;
        assert!(!opens_in_plaintext(&db_path));
        assert!(!holds(&bytes, b"SQLite format 3") && !holds(&bytes, descriptor.as_bytes()));

        // The plaintext database of an earlier version, with an address revealed.
        std::fs::remove_file(&db_path)?;
        {
            let mut db = Connection::open(&db_path)?;
            let mut sub = bdk_wallet::Wallet::create_single(descriptor.clone())
                .network(Network::Regtest)
                .create_wallet(&mut db)?;
            sub.reveal_next_address(KeychainKind::External);
            sub.persist(&mut db)?;
        }
        assert!(opens_in_plaintext(&db_path));
        // Left by a crash during an earlier encryption, and removed before this one.
        for stale in [".encrypting", ".encrypting-journal"] {
            std::fs::write(dir.path().join(format!("{db_name}{stale}")), b"stale")?;
        }
        #[cfg(unix)]
        let mode = |path: &std::path::Path| -> std::io::Result<u32> {
            use std::os::unix::fs::PermissionsExt as _;
            Ok(std::fs::metadata(path)?.permissions().mode() & 0o777)
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600))?;
        }
        let loaded = BMPWallet::load_wallet(storage.clone(), Network::Regtest, &test_password())?;
        assert_eq!(loaded.imported_keys(), vec![imported]);
        assert!(!opens_in_plaintext(&db_path), "encrypted on load");
        #[cfg(unix)]
        assert_eq!(
            mode(&db_path)?,
            0o600,
            "no more readable than the file it replaced"
        );
        let mut db = storage.open_keyed(&db_name, &*loaded.imported_wallets_db_key()?)?;
        let sub = bdk_wallet::Wallet::load()
            .descriptor(KeychainKind::External, Some(descriptor))
            .extract_keys()
            .load_wallet(&mut db)?
            .ok_or_else(|| anyhow::anyhow!("the wallet is still in the database"))?;
        assert_eq!(
            sub.derivation_index(KeychainKind::External),
            Some(0),
            "history kept"
        );
        drop((db, loaded));
        let names: Vec<_> = std::fs::read_dir(dir.path())?
            .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_, _>>()?;
        assert!(!names.iter().any(|n| n.contains("encrypting")), "{names:?}");

        // A file that neither the key nor plaintext opens is refused and left as it is: no
        // wallet goes on without its imported key's history.
        std::fs::write(&db_path, [0x5a_u8; 4096])?;
        let load = BMPWallet::load_wallet(storage, Network::Regtest, &test_password());
        assert!(load.is_err());
        assert_eq!(std::fs::read(&db_path)?, [0x5a_u8; 4096]);
        Ok(())
    }

    #[tokio::test]
    async fn test_sync() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;

        let mut bmp_wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        let client = MockedBDKElectrum {};

        tracing::info!("Wallet balance before syncing {}", bmp_wallet.balance());
        assert_eq!(bmp_wallet.balance(), Amount::from_int_btc(0));

        bmp_wallet.sync_all(&client).await?;

        assert_eq!(bmp_wallet.balance(), Amount::from_int_btc(1));

        tracing::info!("Wallet balance after syncing {}", bmp_wallet.balance());

        tracing::info!("{:#?}", bmp_wallet.tx_graph());
        Ok(())
    }

    #[tokio::test]
    async fn test_sync_with_imported_keys() -> anyhow::Result<()> {
        let pk1 = new_private_key();
        let pk2 = new_private_key();

        let mem_storage = MemDbHandle::new()?;

        let mut bmp_wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;

        bmp_wallet.import_private_key(pk1, None)?;
        bmp_wallet.import_private_key(pk2, None)?;

        assert_eq!(bmp_wallet.imported_keys().len(), 2);

        let client = MockedBDKElectrum {};

        tracing::info!("Wallet balance before syncing {}", bmp_wallet.balance());
        assert_eq!(bmp_wallet.balance(), Amount::from_int_btc(0));

        bmp_wallet.sync_all(&client).await?;

        assert_eq!(bmp_wallet.balance(), Amount::from_int_btc(3));

        tracing::info!("Wallet balance after syncing {}", bmp_wallet.balance());
        Ok(())
    }

    #[tokio::test]
    async fn sign_inputs_main_wallet_only() -> anyhow::Result<()> {
        let client = MockedBDKElectrum {};
        let mem_storage = MemDbHandle::new()?;

        let mut bmp_wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;

        tracing::info!("Wallet balance before syncing {}", bmp_wallet.balance());
        assert_eq!(bmp_wallet.balance(), Amount::from_int_btc(0));

        bmp_wallet.sync_all(&client).await?;

        assert_eq!(bmp_wallet.balance(), Amount::from_int_btc(1));

        let to_address = "tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz";
        let to_address = to_address.parse::<Address<_>>()?.assume_checked();
        let to_spend = Amount::from_sat(100_000);

        let mut tx_builder = bmp_wallet.build_tx();
        tx_builder.add_recipient(to_address, to_spend);

        let mut res_psbt = tx_builder.finish()?;

        bmp_wallet.sign(&mut res_psbt, SignOptions::default())?;

        assert!(
            res_psbt
                .inputs
                .iter()
                .all(|i| i.final_script_witness.is_some())
        );

        Ok(())
    }

    #[tokio::test]
    async fn sign_inputs_main_and_imported_keys() -> anyhow::Result<()> {
        let client = MockedBDKElectrum {};
        let mut mem_storage = MemDbHandle::new()?;

        let mut bmp_wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;

        let keys_to_import = [new_private_key(), new_private_key()];

        for k in &keys_to_import {
            bmp_wallet.import_private_key(*k, None)?;
        }

        // Anchor the connections of the imported keys
        for key in &bmp_wallet.imported_keys() {
            mem_storage.anchor_imported_key(key)?;
        }

        tracing::info!("Wallet balance before syncing {}", bmp_wallet.balance());
        assert_eq!(bmp_wallet.balance(), Amount::from_int_btc(0));

        bmp_wallet.sync_all(&client).await?;

        assert_eq!(bmp_wallet.balance(), Amount::from_int_btc(3));

        let to_address = "tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz";
        let to_address = to_address.parse::<Address<_>>()?.assume_checked();
        let to_spend = Amount::from_int_btc(2);

        let keys = keys_to_import
            .iter()
            .map(|k| ImportedKey::new(*k, None).unwrap())
            .collect::<Vec<_>>();
        let mut tx_builder = bmp_wallet.build_tx();
        tx_builder.add_recipient(to_address, to_spend);

        let imported_wallets = BMPWallet::load_imported_wallets(
            &keys,
            &mem_storage.store,
            Network::Regtest,
            &[0; 32],
        )?;
        let first_key_unspents = imported_wallets[0]
            .wallet
            .list_unspent()
            .collect::<Vec<_>>();
        let second_key_unspents = imported_wallets[1]
            .wallet
            .list_unspent()
            .collect::<Vec<_>>();

        assert_eq!(first_key_unspents.len(), 1);
        assert_eq!(second_key_unspents.len(), 1);

        for i in &first_key_unspents {
            let psbt_input = psbt::Input {
                witness_utxo: Some(i.txout.clone()),
                tap_internal_key: Some(derive_public_key(&keys_to_import[0])),
                ..Default::default()
            };
            tx_builder
                .add_foreign_utxo(i.outpoint, psbt_input, Weight::from_wu(66))
                .unwrap();
        }

        for i in &second_key_unspents {
            let psbt_input = psbt::Input {
                witness_utxo: Some(i.txout.clone()),
                tap_internal_key: Some(derive_public_key(&keys_to_import[1])),
                ..Default::default()
            };
            tx_builder
                .add_foreign_utxo(i.outpoint, psbt_input, Weight::from_wu(66))
                .unwrap();
        }

        let mut res_psbt = tx_builder.finish()?;

        bmp_wallet.sign(&mut res_psbt, SignOptions::default())?;

        assert!(
            res_psbt
                .inputs
                .iter()
                .all(|i| i.final_script_witness.is_some())
        );

        Ok(())
    }

    #[test]
    fn sign_refuses_an_input_without_its_witness_utxo() -> anyhow::Result<()> {
        let mut bmp_wallet = BMPWallet::new(
            MemDbHandle::new()?.store,
            &test_password(),
            Network::Regtest,
        )?;
        // As a peer's half of a deposit PSBT might arrive.
        let mut psbt = psbt::Psbt::from_unsigned_tx(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn::default()],
            output: vec![],
        })?;

        let result = bmp_wallet.sign(&mut psbt, SignOptions::default());

        assert!(
            matches!(
                result,
                Err(WalletErrorKind::Signer(SignerError::MissingWitnessUtxo))
            ),
            "{result:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn sign_with_imported_key_tap_tree() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;

        let mut bmp_wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;

        let pk = new_private_key();
        let (a, b) = (
            derive_public_key(&new_private_key()),
            derive_public_key(&new_private_key()),
        );
        let tap_tree = sample_tap_tree(&a, &b);

        // Import private key with tap tree
        bmp_wallet.import_private_key(pk, Some(tap_tree))?;
        let imported = bmp_wallet.imported_keys()[0].clone();
        let merkle_root = imported
            .merkle_root()
            .expect("merkle root should be present");

        // The output the key controls is tr(P, tap_tree), *not* tr(P)
        let secp = Secp256k1::new();
        let xonly = derive_public_key(&pk);
        assert_eq!(
            imported.script_pubkey(),
            ScriptBuf::new_p2tr(&secp, xonly, Some(merkle_root))
        );

        // Syncing validates the imported wallet's output and makes it available to the normal
        // build path.
        bmp_wallet.sync_all(&MockedBDKElectrum {}).await?;

        let mut tx_builder = bmp_wallet.build_tx();

        // Add a recipient so transaction can be built
        let to_address = "tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz";
        let to_address = to_address.parse::<Address<_>>()?.assume_checked();
        tx_builder.add_recipient(to_address, Amount::from_sat(100_000));

        let mut res_psbt = tx_builder.finish()?;

        assert_eq!(res_psbt.inputs.len(), 1);
        assert_eq!(res_psbt.inputs[0].tap_internal_key, Some(xonly));
        assert_eq!(res_psbt.inputs[0].tap_merkle_root, Some(merkle_root));

        bmp_wallet.sign(&mut res_psbt, SignOptions::default())?;

        assert!(
            res_psbt
                .inputs
                .iter()
                .all(|i| i.final_script_witness.is_some())
        );

        // The key-path signature must verify against the *tweaked* output key
        let witness = res_psbt.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(
            witness.len(),
            1,
            "key-path spend has a single witness element"
        );
        let sig = taproot::Signature::from_slice(&witness[0])?;
        let output_key = xonly
            .tap_tweak(&secp, Some(merkle_root))
            .0
            .to_x_only_public_key();
        let sighash = {
            let prevouts = [res_psbt.inputs[0].witness_utxo.clone().unwrap()];
            let mut cache = SighashCache::new(&res_psbt.unsigned_tx);
            cache.taproot_key_spend_signature_hash(
                0,
                &Prevouts::All(&prevouts),
                sig.sighash_type,
            )?
        };
        secp.verify_schnorr(&sig.signature, &Message::from(sighash), &output_key)?;

        Ok(())
    }

    /// The protocol redacts the taproot fields of its half-deposit PSBT inputs before it sends
    /// the PSBT to the peer (`protocol::psbt::Redact`), so a trade funded with an earlier trade's
    /// imported payout must still be signable from the bare `witness_utxo`.
    #[tokio::test]
    async fn sign_selected_inputs_restores_redacted_taproot_fields_of_imported_inputs()
    -> anyhow::Result<()> {
        let (a, b) = (
            derive_public_key(&new_private_key()),
            derive_public_key(&new_private_key()),
        );
        signs_an_imported_input_with_redacted_fields(Some(sample_tap_tree(&a, &b))).await
    }

    /// The same for a key-path-only import, the shape of a cooperative payout key, whose tweak
    /// has no merkle root.
    #[tokio::test]
    async fn sign_selected_inputs_restores_redacted_fields_of_a_key_path_only_import()
    -> anyhow::Result<()> {
        signs_an_imported_input_with_redacted_fields(None).await
    }

    async fn signs_an_imported_input_with_redacted_fields(
        tap_tree: Option<TapTree<XOnlyPublicKey>>,
    ) -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.import_private_key(new_private_key(), tap_tree)?;
        let imported_spk = wallet.imported_keys()[0].script_pubkey();
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        // 1.5 BTC needs the imported coin and an HD coin (1 BTC each).
        let mut psbt = wallet.create_psbt(
            vec![(payee().script_pubkey(), Amount::from_btc(1.5)?)],
            FeeRate::from_sat_per_kwu(250),
        )?;
        assert_eq!(psbt.inputs.len(), 2);
        // What `protocol::psbt::Redact` removes from an input.
        for input in &mut psbt.inputs {
            input.tap_key_origins.clear();
            input.tap_scripts.clear();
            input.tap_script_sigs.clear();
            input.tap_internal_key = None;
            input.tap_merkle_root = None;
        }

        wallet.sign_selected_inputs(&mut psbt, &|_| true)?;

        let imported_index = psbt
            .inputs
            .iter()
            .position(|i| i.witness_utxo.as_ref().unwrap().script_pubkey == imported_spk)
            .expect("the imported coin should be spent");
        assert!(
            psbt.inputs.iter().all(|i| i.final_script_witness.is_some()),
            "every input should be signed, the imported one at {imported_index} included"
        );
        let prevouts = psbt
            .inputs
            .iter()
            .map(|i| i.witness_utxo.clone().unwrap())
            .collect::<Vec<_>>();
        let tx = psbt.extract_tx()?;
        let secp = Secp256k1::new();
        let sig = taproot::Signature::from_slice(&tx.input[imported_index].witness[0])?;
        let sighash = SighashCache::new(&tx).taproot_key_spend_signature_hash(
            imported_index,
            &Prevouts::All(&prevouts),
            sig.sighash_type,
        )?;
        let output_key = XOnlyPublicKey::from_slice(&imported_spk.as_bytes()[2..])?;
        secp.verify_schnorr(&sig.signature, &Message::from(sighash), &output_key)?;
        Ok(())
    }

    #[tokio::test]
    async fn test_selection_with_main_and_imported() -> anyhow::Result<()> {
        let client = MockedBDKElectrum {};
        let mem_storage = MemDbHandle::new()?;

        let mut bmp_wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;

        let pk1: [u8; 32] = [
            180, 143, 139, 78, 9, 248, 73, 139, 169, 173, 99, 191, 248, 54, 50, 207, 137, 222, 85,
            70, 228, 53, 252, 227, 191, 26, 160, 101, 121, 195, 74, 212,
        ];

        let pk2: [u8; 32] = [
            78, 212, 125, 103, 117, 115, 156, 113, 203, 95, 207, 59, 190, 106, 63, 162, 225, 131,
            186, 216, 94, 123, 55, 23, 125, 232, 214, 160, 33, 172, 124, 61,
        ];

        bmp_wallet.import_private_key(Scalar::from_slice(&pk1).unwrap(), None)?;
        bmp_wallet.import_private_key(Scalar::from_slice(&pk2).unwrap(), None)?;

        bmp_wallet.sync_all(&client).await?;

        let to_address = "tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz";
        let to_address = to_address.parse::<Address<_>>()?.assume_checked();
        let to_spend = Amount::from_int_btc(2);

        let mut tx_builder = bmp_wallet.build_tx();

        tx_builder.add_recipient(to_address, to_spend);

        let mut res_psbt = tx_builder.finish()?;

        bmp_wallet.sign(&mut res_psbt, SignOptions::default())?;

        assert!(
            res_psbt
                .inputs
                .iter()
                .all(|i| i.final_script_witness.is_some())
        );

        Ok(())
    }

    #[tokio::test]
    async fn locked_imported_utxo_is_not_selected() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.import_private_key(new_private_key(), None)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let locked_imported = wallet
            .list_utxos()
            .into_iter()
            .find(|utxo| utxo.imported)
            .expect("sync should provide an imported UTXO");
        let locked_outpoint = OutPoint::new(locked_imported.tx_id, locked_imported.vout);
        wallet.lock_utxo(locked_outpoint)?;

        assert!(wallet.is_utxo_locked(locked_outpoint));

        let mut builder = wallet.build_tx();
        builder
            .fee_rate(FeeRate::from_sat_per_kwu(250))
            .add_recipient(ScriptBuf::default(), Amount::from_sat(50_000_000));
        let psbt = builder.finish()?;

        assert_eq!(psbt.unsigned_tx.input.len(), 1);
        assert_ne!(
            psbt.unsigned_tx.input[0].previous_output, locked_outpoint,
            "locked imported UTXO must not be selected"
        );

        Ok(())
    }

    #[tokio::test]
    async fn locked_wallet_utxo_is_not_selected_without_imported_utxos() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let own_utxo = wallet
            .list_utxos()
            .into_iter()
            .find(|utxo| !utxo.imported)
            .expect("sync should provide a wallet-owned UTXO");
        let locked_outpoint = OutPoint::new(own_utxo.tx_id, own_utxo.vout);
        wallet.lock_utxo(locked_outpoint)?;

        let mut builder = wallet.build_tx();
        builder
            .fee_rate(FeeRate::from_sat_per_kwu(250))
            .add_recipient(ScriptBuf::default(), Amount::from_sat(50_000_000));
        let err = builder
            .finish()
            .expect_err("the only wallet UTXO is locked");

        assert!(err.to_string().contains("Insufficient funds"), "got: {err}");

        Ok(())
    }

    #[tokio::test]
    async fn a_coin_held_for_a_trade_is_not_selected_and_its_hold_survives_a_reload()
    -> anyhow::Result<()> {
        // ADR-0003 D4 (e), INV-0003-10: the Redirect reserve is held by outpoint before its
        // coin exists, by compare-and-set, durably, and coin selection skips it like a lock.
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        let coin = wallet
            .list_unspent()
            .next()
            .expect("sync should provide a UTXO")
            .outpoint;
        let not_yet = OutPoint::new(Txid::all_zeros(), 7);
        let select = |wallet: &mut BMPWallet| {
            <BMPWallet as crate::protocol_wallet_api::ProtocolWalletApi>::create_psbt(
                wallet,
                vec![(ScriptBuf::default(), Amount::from_sat(1_000))],
                FeeRate::from_sat_per_kwu(250),
            )
        };
        assert!(
            select(&mut wallet).is_ok(),
            "the coin funds a trade while free"
        );
        wallet.reserve_utxos("trade-a", &[coin, not_yet])?;
        wallet.reserve_utxos("trade-a", &[coin])?;
        assert!(matches!(
            wallet.reserve_utxos("trade-b", &[coin]),
            Err(WalletErrorKind::AlreadyReserved(o)) if o == coin
        ));
        assert!(wallet.is_utxo_locked(coin));
        assert!(
            matches!(
                select(&mut wallet),
                Err(WalletErrorKind::CreateTx(
                    bdk_wallet::error::CreateTxError::CoinSelection(_)
                ))
            ),
            "the only coin is held"
        );

        let mut wallet = BMPWallet::load_wallet(
            mem_storage.store.clone(),
            Network::Regtest,
            &test_password(),
        )?;
        let mut held = wallet.reserved_utxos();
        held.sort();
        let mut expected = vec![
            (coin, "trade-a".to_owned()),
            (not_yet, "trade-a".to_owned()),
        ];
        expected.sort();
        assert_eq!(held, expected);
        assert!(
            wallet.is_utxo_locked(coin),
            "the lock is back after the reload"
        );
        assert!(
            wallet.is_utxo_locked(not_yet),
            "and the coin to come is locked too"
        );

        let mut released = wallet.release_utxos("trade-a")?;
        released.sort();
        let mut both = vec![coin, not_yet];
        both.sort();
        assert_eq!(released, both);
        assert_eq!(wallet.release_utxos("trade-a")?, vec![]);
        assert!(!wallet.is_utxo_locked(coin));
        let wallet = BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &test_password())?;
        assert_eq!(wallet.reserved_utxos(), vec![]);
        assert!(!wallet.is_utxo_locked(coin));
        Ok(())
    }

    #[tokio::test]
    async fn a_hold_whose_lock_was_lost_is_locked_again_on_load() -> anyhow::Result<()> {
        // A stop between the row and the lock: the next load locks the held coin.
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        let coin = wallet
            .list_unspent()
            .next()
            .expect("sync should provide a UTXO")
            .outpoint;
        wallet.reserve_utxos("trade-a", &[coin])?;
        wallet.unlock_outpoint(coin);
        wallet.persist()?;
        let wallet = BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &test_password())?;
        assert!(wallet.is_utxo_locked(coin));
        Ok(())
    }

    #[tokio::test]
    async fn a_wallet_stored_before_coin_holds_loads_with_none_and_can_hold() -> anyhow::Result<()>
    {
        // The hold table is created on load, which is the migration of a wallet stored by an
        // earlier binary.
        let mem_storage = MemDbHandle::new()?;
        let storage = mem_storage.store.clone();
        let mut wallet = BMPWallet::new(storage.clone(), &test_password(), Network::Regtest)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        let coin = wallet
            .list_unspent()
            .next()
            .expect("sync should provide a UTXO")
            .outpoint;
        drop(wallet);
        let salt = storage.load_salt(BMPWallet::DB_NAME)?;
        let db = storage.open(BMPWallet::DB_NAME)?;
        let key = derive_key_from_password(&test_password(), &salt)?;
        db.pragma_update(None, "key", key.as_str())?;
        db.execute(
            &format!("DROP TABLE {}", BMPWallet::COIN_RESERVATIONS_TABLE),
            [],
        )?;
        drop(db);

        let mut wallet =
            BMPWallet::load_wallet(storage.clone(), Network::Regtest, &test_password())?;
        assert_eq!(wallet.reserved_utxos(), vec![]);
        wallet.reserve_utxos("trade-a", &[coin])?;
        let wallet = BMPWallet::load_wallet(storage, Network::Regtest, &test_password())?;
        assert_eq!(wallet.reserved_utxos(), vec![(coin, "trade-a".to_owned())]);
        assert!(wallet.is_utxo_locked(coin));
        Ok(())
    }

    #[tokio::test]
    async fn a_hold_whose_row_cannot_be_read_fails_the_load_and_is_not_dropped()
    -> anyhow::Result<()> {
        // A wallet that loaded without the hold would give its coin to another trade.
        let mem_storage = MemDbHandle::new()?;
        let storage = mem_storage.store.clone();
        let mut wallet = BMPWallet::new(storage.clone(), &test_password(), Network::Regtest)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        let coin = wallet
            .list_unspent()
            .next()
            .expect("sync should provide a UTXO")
            .outpoint;
        wallet.reserve_utxos("trade-a", &[coin])?;
        drop(wallet);
        let salt = storage.load_salt(BMPWallet::DB_NAME)?;
        let db = storage.open(BMPWallet::DB_NAME)?;
        let key = derive_key_from_password(&test_password(), &salt)?;
        db.pragma_update(None, "key", key.as_str())?;
        let table = BMPWallet::COIN_RESERVATIONS_TABLE;
        for malformed in [
            "outpoint = 'no outpoint'",
            "outpoint = CAST(x'ff' AS TEXT)",
            "owner = CAST(x'ff' AS TEXT)",
        ] {
            db.execute_batch(&format!("UPDATE {table} SET {malformed}"))?;
            let loaded =
                BMPWallet::load_wallet(storage.clone(), Network::Regtest, &test_password());
            assert!(loaded.is_err(), "{malformed}");
            db.execute_batch(&format!(
                "UPDATE {table} SET outpoint = '{coin}', owner = 'trade-a'"
            ))?;
            // The load fails for the value only, and not for the second connection.
            let wallet =
                BMPWallet::load_wallet(storage.clone(), Network::Regtest, &test_password())?;
            assert_eq!(wallet.reserved_utxos(), vec![(coin, "trade-a".to_owned())]);
            assert!(wallet.is_utxo_locked(coin));
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_unlock_of_a_held_coin_changes_nothing() -> anyhow::Result<()> {
        // Only the release of its owner unlocks a held coin, whatever other path asks.
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        let coin = wallet
            .list_unspent()
            .next()
            .expect("sync should provide a UTXO")
            .outpoint;
        wallet.reserve_utxos("trade-a", &[coin])?;
        assert!(matches!(
            wallet.unlock_utxo(coin),
            Err(WalletErrorKind::AlreadyReserved(o)) if o == coin
        ));
        assert!(wallet.is_utxo_locked(coin));
        assert_eq!(wallet.release_utxos("trade-a")?, vec![coin]);
        assert!(!wallet.is_utxo_locked(coin));
        wallet.lock_utxo(coin)?;
        wallet.unlock_utxo(coin)?;
        assert!(!wallet.is_utxo_locked(coin), "a lock no hold owns");
        Ok(())
    }

    #[tokio::test]
    async fn lock_utxo_only_accepts_valid_outpoints() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let valid = wallet
            .list_unspent()
            .next()
            .expect("sync should provide a valid UTXO")
            .outpoint;
        wallet.lock_utxo(valid)?;
        assert!(wallet.is_utxo_locked(valid));

        let unknown = OutPoint::null();
        assert!(matches!(wallet.lock_utxo(unknown), Err(InvalidUTXO)));

        Ok(())
    }

    #[tokio::test]
    async fn list_locked_utxos_omits_unknown_outpoints() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let unknown = OutPoint::null();
        // bypass lock_utxo to add unknown outpoint to the wallet without an error
        wallet.lock_outpoint(unknown);
        wallet.persist()?;
        assert!(wallet.is_utxo_locked(unknown));
        assert!(!wallet.list_locked_utxos().contains(&unknown));

        Ok(())
    }

    #[tokio::test]
    async fn locked_outpoint_is_removed_from_active_locks_when_spent() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let owned = wallet
            .list_utxos()
            .into_iter()
            .find(|utxo| !utxo.imported)
            .expect("sync should provide a wallet-owned UTXO");
        let outpoint = OutPoint::new(owned.tx_id, owned.vout);
        wallet.lock_utxo(outpoint)?;
        assert!(wallet.list_locked_utxos().contains(&outpoint));

        wallet.sync_all(&MockedBDKElectrumWithSpend {}).await?;

        assert!(wallet.is_utxo_locked(outpoint));
        assert!(!wallet.list_locked_utxos().contains(&outpoint));
        assert!(
            !wallet
                .list_utxos()
                .iter()
                .any(|utxo| OutPoint::new(utxo.tx_id, utxo.vout) == outpoint)
        );

        Ok(())
    }

    #[tokio::test]
    async fn evicted_imported_spend_does_not_hide_the_imported_utxo() -> anyhow::Result<()> {
        let mut mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.import_private_key(new_private_key(), None)?;
        mem_storage.anchor_imported_key(&wallet.imported_keys()[0])?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let imported = wallet
            .list_utxos()
            .into_iter()
            .find(|utxo| utxo.imported)
            .expect("sync should provide an imported UTXO");
        let outpoint = OutPoint::new(imported.tx_id, imported.vout);
        wallet.lock_utxo(outpoint)?;

        wallet
            .sync_all(&MockedBDKElectrumWithEvictedSpend { outpoint })
            .await?;

        assert!(wallet.is_utxo_locked(outpoint));
        assert!(wallet.list_locked_utxos().contains(&outpoint));
        assert!(
            wallet
                .list_utxos()
                .iter()
                .any(|utxo| OutPoint::new(utxo.tx_id, utxo.vout) == outpoint)
        );
        assert_eq!(wallet.imported_balance().confirmed, Amount::ONE_BTC);

        wallet.unlock_utxo(outpoint)?;
        let mut builder = wallet.build_tx();
        builder
            .fee_rate(FeeRate::from_sat_per_kwu(250))
            .add_recipient(ScriptBuf::default(), Amount::from_sat(50_000_000));
        let psbt = builder.finish()?;
        assert!(
            psbt.unsigned_tx
                .input
                .iter()
                .any(|input| input.previous_output == outpoint)
        );

        Ok(())
    }

    #[tokio::test]
    async fn locked_utxos_remain_locked_after_wallet_reload() -> anyhow::Result<()> {
        let mut mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.import_private_key(new_private_key(), None)?;
        mem_storage.anchor_imported_key(&wallet.imported_keys()[0])?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let utxos = wallet.list_utxos();
        let imported = utxos
            .iter()
            .find(|utxo| utxo.imported)
            .expect("sync should provide an imported UTXO");
        let owned = utxos
            .iter()
            .find(|utxo| !utxo.imported)
            .expect("sync should provide a wallet-owned UTXO");
        let imported_outpoint = OutPoint::new(imported.tx_id, imported.vout);
        let owned_outpoint = OutPoint::new(owned.tx_id, owned.vout);

        wallet.lock_utxo(imported_outpoint)?;
        wallet.lock_utxo(owned_outpoint)?;
        let locked_outpoints = wallet.list_locked_utxos();
        assert!(locked_outpoints.contains(&imported_outpoint));
        assert!(locked_outpoints.contains(&owned_outpoint));
        drop(wallet);

        let mut reloaded = BMPWallet::load_wallet(
            mem_storage.store.clone(),
            Network::Regtest,
            &test_password(),
        )?;

        assert!(reloaded.is_utxo_locked(imported_outpoint));
        assert!(reloaded.is_utxo_locked(owned_outpoint));
        let locked_outpoints = reloaded.list_locked_utxos();
        assert!(locked_outpoints.contains(&imported_outpoint));
        assert!(locked_outpoints.contains(&owned_outpoint));

        let reloaded_utxos = reloaded.list_utxos();
        assert!(
            reloaded_utxos
                .iter()
                .find(|utxo| OutPoint::new(utxo.tx_id, utxo.vout) == imported_outpoint)
                .is_some_and(|utxo| utxo.is_locked)
        );
        assert!(
            reloaded_utxos
                .iter()
                .find(|utxo| OutPoint::new(utxo.tx_id, utxo.vout) == owned_outpoint)
                .is_some_and(|utxo| utxo.is_locked)
        );

        // Unlocking immediately makes the imported outpoint eligible for coin selection again.
        reloaded.unlock_utxo(imported_outpoint)?;
        assert!(!reloaded.is_utxo_locked(imported_outpoint));
        let locked_outpoints = reloaded.list_locked_utxos();
        assert!(!locked_outpoints.contains(&imported_outpoint));
        assert!(locked_outpoints.contains(&owned_outpoint));

        let mut builder = reloaded.build_tx();
        builder
            .fee_rate(FeeRate::from_sat_per_kwu(250))
            .add_recipient(ScriptBuf::default(), Amount::from_sat(50_000_000));
        let psbt = builder.finish()?;
        assert!(
            psbt.unsigned_tx
                .input
                .iter()
                .any(|input| input.previous_output == imported_outpoint)
        );

        // Persist both unlocks, reload, and verify the unlocked state and selection behavior.
        reloaded.unlock_utxo(owned_outpoint)?;
        drop(reloaded);

        let mut reloaded =
            BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &test_password())?;
        assert!(!reloaded.is_utxo_locked(imported_outpoint));
        assert!(!reloaded.is_utxo_locked(owned_outpoint));
        assert_eq!(reloaded.list_locked_utxos(), [] as [OutPoint; 0]);

        let mut builder = reloaded.build_tx();
        builder
            .fee_rate(FeeRate::from_sat_per_kwu(250))
            .add_recipient(ScriptBuf::default(), Amount::from_sat(50_000_000));
        let psbt = builder.finish()?;
        assert!(
            psbt.unsigned_tx
                .input
                .iter()
                .any(|input| input.previous_output == imported_outpoint)
        );

        // The owned outpoint is selectable too when the imported one is locked.
        reloaded.lock_utxo(imported_outpoint)?;
        let locked_outpoints = reloaded.list_locked_utxos();
        assert!(locked_outpoints.contains(&imported_outpoint));
        assert!(!locked_outpoints.contains(&owned_outpoint));
        let mut builder = reloaded.build_tx();
        builder
            .fee_rate(FeeRate::from_sat_per_kwu(250))
            .add_recipient(ScriptBuf::default(), Amount::from_sat(50_000_000));
        let psbt = builder.finish()?;
        assert!(
            psbt.unsigned_tx
                .input
                .iter()
                .any(|input| input.previous_output == owned_outpoint)
        );

        Ok(())
    }

    #[tokio::test]
    async fn balance_excludes_locked_hd_and_imported_utxos() -> anyhow::Result<()> {
        let mut mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.import_private_key(new_private_key(), None)?;
        mem_storage.anchor_imported_key(&wallet.imported_keys()[0])?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let utxos = wallet.list_utxos();
        let imported = utxos.iter().find(|utxo| utxo.imported).unwrap();
        let owned = utxos.iter().find(|utxo| !utxo.imported).unwrap();
        let imported_outpoint = OutPoint::new(imported.tx_id, imported.vout);
        let owned_outpoint = OutPoint::new(owned.tx_id, owned.vout);

        wallet.lock_utxo(imported_outpoint)?;
        wallet.lock_utxo(owned_outpoint)?;

        assert_eq!(wallet.full_balance().confirmed, Amount::from_int_btc(2));
        assert_eq!(
            wallet.available_balance() + wallet.locked_balance(),
            wallet.full_balance(),
            "available and locked balances must partition the full balance"
        );
        assert_eq!(wallet.locked_balance().confirmed, Amount::from_int_btc(2));
        assert_eq!(wallet.available_balance().trusted_spendable(), Amount::ZERO);
        assert_eq!(wallet.balance(), Amount::ZERO);

        wallet.unlock_utxo(imported_outpoint)?;
        assert_eq!(
            wallet.available_balance().trusted_spendable(),
            Amount::from_int_btc(1)
        );
        assert_eq!(
            wallet.locked_balance().trusted_spendable(),
            Amount::from_int_btc(1)
        );

        Ok(())
    }

    #[tokio::test]
    async fn immature_imported_coinbase_is_not_selected_until_mature() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.import_private_key(new_private_key(), None)?;

        wallet
            .sync_all(&MockedBDKElectrumWithCoinbase { tip_height: 1 })
            .await?;
        let _immature = wallet
            .list_utxos()
            .into_iter()
            .find(|utxo| utxo.imported)
            .expect("sync should provide an imported coinbase UTXO");
        assert_eq!(wallet.imported_balance().immature, Amount::ONE_BTC);

        let mut builder = wallet.build_tx();
        builder
            .fee_rate(FeeRate::from_sat_per_kwu(250))
            .add_recipient(ScriptBuf::default(), Amount::from_sat(50_000_000));
        let error = builder
            .finish()
            .expect_err("immature imported coinbase must not be selected");
        assert!(error.to_string().contains("Insufficient funds"));

        let mem_storage = MemDbHandle::new()?;
        let mut mature_wallet =
            BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        mature_wallet.import_private_key(new_private_key(), None)?;
        mature_wallet
            .sync_all(&MockedBDKElectrumWithCoinbase { tip_height: 100 })
            .await?;
        let mature = mature_wallet
            .list_utxos()
            .into_iter()
            .find(|utxo| utxo.imported)
            .expect("mature sync should provide an imported coinbase UTXO");
        let mut builder = mature_wallet.build_tx();
        builder
            .fee_rate(FeeRate::from_sat_per_kwu(250))
            .add_recipient(ScriptBuf::default(), Amount::from_sat(50_000_000));
        let psbt = builder.finish()?;
        assert!(
            psbt.unsigned_tx
                .input
                .iter()
                .any(|input| input.previous_output == OutPoint::new(mature.tx_id, mature.vout))
        );

        Ok(())
    }

    #[test]
    fn load_wallet_with_the_right_password() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let bmp_wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let seed = bmp_wallet.get_seed_phrase(&test_password()).unwrap();

        assert_eq!(seed.word_count(), 24);

        let lw =
            BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &test_password()).unwrap();
        assert_eq!(lw.get_seed_phrase(&test_password()).unwrap(), seed);
        Ok(())
    }

    #[tokio::test]
    async fn drain_wallet() -> anyhow::Result<()> {
        let pk1 = new_private_key();
        let pk2 = new_private_key();

        let mem_storage = MemDbHandle::new()?;
        let mut bmp_wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;

        bmp_wallet.import_private_key(pk1, None)?;
        bmp_wallet.import_private_key(pk2, None)?;

        assert_eq!(bmp_wallet.imported_keys().len(), 2);

        let client = MockedBDKElectrum {};

        tracing::info!("Wallet balance before syncing {}", bmp_wallet.balance());
        assert_eq!(bmp_wallet.balance(), Amount::from_int_btc(0));

        bmp_wallet.sync_all(&client).await?;

        assert_eq!(bmp_wallet.balance(), Amount::from_int_btc(3));
        assert_eq!(
            bmp_wallet.imported_balance().trusted_spendable(),
            Amount::from_int_btc(2)
        );

        // Now attempt to drain the 2 BTC from the imported wallets
        let psbt = bmp_wallet.drain_imported_balance(FeeRate::from_sat_per_kwu(25_000))?;
        let tx = psbt.extract_tx()?;
        assert_eq!(tx.input.len(), 2);
        assert_eq!(tx.output.len(), 1);
        assert_eq!(tx.output[0].value, Amount::from_str("1.99983150 BTC")?);

        Ok(())
    }

    #[tokio::test]
    async fn drain_imported_balance_preserves_locked_imported_coins() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.import_private_key(new_private_key(), None)?;
        wallet.import_private_key(new_private_key(), None)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let locked = wallet
            .list_utxos()
            .into_iter()
            .find(|utxo| utxo.imported)
            .expect("sync should provide an imported UTXO");
        let locked_outpoint = OutPoint::new(locked.tx_id, locked.vout);
        wallet.lock_utxo(locked_outpoint)?;

        let psbt = wallet.drain_imported_balance(FeeRate::from_sat_per_kwu(25_000))?;

        assert_eq!(psbt.unsigned_tx.input.len(), 1);
        assert!(
            psbt.unsigned_tx
                .input
                .iter()
                .all(|input| input.previous_output != locked_outpoint)
        );
        // Building a PSBT does not mark its inputs spent. Once the imported wallet sees the
        // spending transaction, the locked coin is the only imported balance left.
        let spent_outpoint = psbt.unsigned_tx.input[0].previous_output;
        wallet
            .sync_all(&MockedBDKElectrumWithSpendOf {
                outpoint: spent_outpoint,
            })
            .await?;
        assert_eq!(wallet.imported_balance().trusted_spendable(), locked.amount);

        Ok(())
    }

    #[tokio::test]
    async fn drain_imported_balance_updates_the_spent_balance() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.import_private_key(new_private_key(), None)?;
        wallet.import_private_key(new_private_key(), None)?;
        wallet.sync_all(&MockedBDKElectrumWithPending {}).await?;

        let imported = wallet
            .list_utxos()
            .into_iter()
            .filter(|utxo| utxo.imported)
            .collect::<Vec<_>>();
        let confirmed = imported
            .iter()
            .find(|utxo| utxo.num_confirmations > 0)
            .expect("the test chain should provide one confirmed imported UTXO");
        let pending = imported
            .iter()
            .find(|utxo| utxo.num_confirmations == 0)
            .expect("the test chain should provide one pending imported UTXO");
        let confirmed_outpoint = OutPoint::new(confirmed.tx_id, confirmed.vout);
        let pending_outpoint = OutPoint::new(pending.tx_id, pending.vout);

        wallet.lock_utxo(confirmed_outpoint)?;
        assert_eq!(
            wallet.imported_balance().confirmed,
            Amount::from_sat(10_000)
        );
        assert_eq!(
            wallet.imported_balance().untrusted_pending,
            Amount::from_sat(20_000)
        );

        let psbt = wallet.drain_imported_balance(FeeRate::from_sat_per_kwu(25_000))?;

        assert_eq!(psbt.unsigned_tx.input.len(), 1);
        assert_eq!(psbt.unsigned_tx.input[0].previous_output, pending_outpoint);
        // The balance is recomputed from the imported wallets, so the PSBT must be seen by the
        // imported wallet before its input is considered spent.
        wallet
            .sync_all(&MockedBDKElectrumWithSpendOf {
                outpoint: pending_outpoint,
            })
            .await?;
        assert_eq!(
            wallet.imported_balance().confirmed,
            Amount::from_sat(10_000)
        );
        assert_eq!(wallet.imported_balance().untrusted_pending, Amount::ZERO);

        Ok(())
    }

    #[tokio::test]
    async fn drain_imported_balance_returns_insufficient_funds_when_fee_exceeds_amount()
    -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.import_private_key(new_private_key(), None)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let err = wallet
            .drain_imported_balance(FeeRate::from_sat_per_kwu(1_000_000_000))
            .expect_err("fees exceeding the imported amount must not panic");

        assert!(matches!(
            err,
            WalletErrorKind::CreateTx(bdk_wallet::error::CreateTxError::CoinSelection(_))
        ));

        Ok(())
    }

    #[tokio::test]
    async fn test_wallet_with_path_creation() -> anyhow::Result<()> {
        let mem_storage_one = MemDbHandle::new()?;

        let mem_storage_two = MemDbHandle::new()?;

        let client = MockedBDKElectrum {};

        let mut w1 = BMPWallet::new(mem_storage_one.store, &test_password(), Network::Regtest)?;
        let w2 = BMPWallet::new(mem_storage_two.store, &test_password(), Network::Regtest)?;

        tracing::debug!("Wallet one balance before syncing {}", w1.balance());
        assert_eq!(w1.balance(), Amount::from_int_btc(0));
        w1.sync_all(&client).await?;

        assert_eq!(w1.balance(), Amount::from_int_btc(1));
        assert_eq!(w2.balance(), Amount::ZERO);
        Ok(())
    }

    #[test]
    fn test_address_generation() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;

        let mut add_vec: Vec<AddressInfo> = vec![];

        loop {
            add_vec.push(wallet.next_address(KeychainKind::External)?);
            if add_vec.len() >= STOP_GAP {
                break;
            }
        }

        // Since we reached STOP_GAP, next_address should return one address from the add_vec list
        let new_addr = wallet.next_address(KeychainKind::External)?;
        assert!(add_vec.contains(&new_addr));

        // Returned next address should be different from previous one but still exist in the list
        let new_addr2 = wallet.next_address(KeychainKind::External)?;
        assert!(add_vec.contains(&new_addr2) && new_addr != new_addr2);

        Ok(())
    }

    #[test]
    fn the_turn_of_unused_addresses_goes_on_after_a_restart() -> anyhow::Result<()> {
        // RW-04: once the gap is full, a restarted wallet goes on after the address it showed
        // last, instead of showing the first unused one to every new payer.
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        for _ in 0..STOP_GAP {
            wallet.next_address(KeychainKind::External)?;
        }
        let first = wallet.next_address(KeychainKind::External)?;
        let second = wallet.next_address(KeychainKind::External)?;
        assert_eq!((first.index, second.index), (0, 1));

        synced_once(&mut wallet)?;
        let mut wallet = reload(&mem_storage, wallet)?;
        let third = wallet.next_address(KeychainKind::External)?;
        assert_eq!(third.index, 2, "after the restart, the turn goes on");
        let mut wallet = reload(&mem_storage, wallet)?;
        let last = u32::try_from(STOP_GAP)? - 1;
        for index in 3..=last {
            assert_eq!(wallet.next_address(KeychainKind::External)?.index, index);
        }
        assert_eq!(
            wallet.next_address(KeychainKind::External)?.index,
            0,
            "and wraps around"
        );
        Ok(())
    }

    #[test]
    fn test_list_unused_addresses_since_last_used() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;

        // Reveal a handful of addresses (indices 0..=4).
        let revealed: Vec<AddressInfo> = (0..5)
            .map(|_| wallet.reveal_next_address(KeychainKind::External))
            .collect();
        let revealed_indices: Vec<u32> = revealed.iter().map(|a| a.index).collect();
        assert_eq!(revealed_indices, vec![0, 1, 2, 3, 4]);

        // With no on-chain activity, the new method returns the same set
        // as list_unused_addresses.
        let baseline: Vec<u32> = wallet
            .list_unused_addresses(KeychainKind::External)
            .map(|a| a.index)
            .collect();
        let since_last: Vec<u32> = wallet
            .list_unused_addresses_since_last_used(KeychainKind::External)
            .map(|a| a.index)
            .collect();
        assert_eq!(since_last, baseline);
        assert_eq!(since_last, vec![0, 1, 2, 3, 4]);

        // Receive an output on the address at index 2. The "last used" index
        // is now 2, so list_unused_addresses_since_last_used must exclude
        // indices 0 and 1 (gap addresses) even though list_unused_addresses
        // still includes them.
        receive_output_to_address(
            &mut wallet,
            revealed[2].address.clone(),
            Amount::ONE_BTC,
            ReceiveTo::Block(chain::ConfirmationBlockTime {
                block_id: BlockId {
                    height: 2,
                    hash: BlockHash::all_zeros(),
                },
                confirmation_time: 2,
            }),
        );

        let baseline: Vec<u32> = wallet
            .list_unused_addresses(KeychainKind::External)
            .map(|a| a.index)
            .collect();
        // The unfiltered list still surfaces the gap indices 0 and 1.
        assert_eq!(baseline, vec![0, 1, 3, 4]);

        let since_last: Vec<u32> = wallet
            .list_unused_addresses_since_last_used(KeychainKind::External)
            .map(|a| a.index)
            .collect();
        // Filtered list drops everything at or below the last used index.
        assert_eq!(since_last, vec![3, 4]);

        // Receive on the highest revealed index (4). No unused address with
        // a greater index exists yet, so the iterator should be empty —
        // confirming the threshold tracks the *maximum* used index.
        receive_output_to_address(
            &mut wallet,
            revealed[4].address.clone(),
            Amount::ONE_BTC,
            ReceiveTo::Block(chain::ConfirmationBlockTime {
                block_id: BlockId {
                    height: 3,
                    hash: BlockHash::all_zeros(),
                },
                confirmation_time: 3,
            }),
        );

        let since_last: Vec<u32> = wallet
            .list_unused_addresses_since_last_used(KeychainKind::External)
            .map(|a| a.index)
            .collect();
        assert!(
            since_last.is_empty(),
            "expected no unused addresses past the highest used index, got {since_last:?}"
        );

        // Reveal one more address; it should now be the sole result.
        let new_addr = wallet.reveal_next_address(KeychainKind::External);
        assert_eq!(new_addr.index, 5);

        let since_last: Vec<u32> = wallet
            .list_unused_addresses_since_last_used(KeychainKind::External)
            .map(|a| a.index)
            .collect();
        assert_eq!(since_last, vec![5]);

        // The internal keychain has had no on-chain activity at all, so the
        // method must fall back to "all revealed unused" for that keychain.
        let internal_addr = wallet.reveal_next_address(KeychainKind::Internal);
        let internal_since_last: Vec<u32> = wallet
            .list_unused_addresses_since_last_used(KeychainKind::Internal)
            .map(|a| a.index)
            .collect();
        assert!(internal_since_last.contains(&internal_addr.index));

        Ok(())
    }

    /// An unsigned transaction paying 1 BTC to `script_pubkey`, spending output `vout` of a
    /// made-up transaction.
    fn payment_to(script_pubkey: ScriptBuf, vout: u32) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn {
                previous_output: OutPoint::new(Txid::all_zeros(), vout),
                ..Default::default()
            }],
            output: vec![bdk_wallet::bitcoin::TxOut {
                value: Amount::ONE_BTC,
                script_pubkey,
            }],
        }
    }

    /// The GUI hands out up to `STOP_GAP` unused addresses before it cycles, so a chain source
    /// must watch that many unrevealed addresses past the last revealed one: a restored wallet
    /// has revealed none, and its first payment may sit at any index below `STOP_GAP`.
    #[test]
    fn the_wallet_watches_stop_gap_unrevealed_addresses() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let last = u32::try_from(STOP_GAP)? - 1;
        // The boundary: the first index past the lookahead is not watched.
        let beyond = wallet.peek_address(KeychainKind::External, last + 1);
        wallet.record_unconfirmed_tx(&payment_to(beyond.script_pubkey(), 2))?;
        assert_eq!(wallet.full_balance().total(), Amount::ZERO);
        let far = wallet.peek_address(KeychainKind::External, last);
        wallet.record_unconfirmed_tx(&payment_to(far.script_pubkey(), 0))?;
        assert_eq!(wallet.full_balance().total(), Amount::ONE_BTC);

        // The lookahead is not persisted, so loading must set it again.
        let mut wallet = reload(&mem_storage, wallet)?;
        let far = wallet.peek_address(KeychainKind::Internal, last);
        wallet.record_unconfirmed_tx(&payment_to(far.script_pubkey(), 1))?;
        assert_eq!(wallet.full_balance().total(), Amount::ONE_BTC * 2);
        Ok(())
    }

    /// A plain BDK wallet cannot hold imported keys. The protocol imports the payout key when a
    /// trade closes, so this must be an error the trade can report, not a panic of the daemon.
    #[test]
    fn a_plain_wallet_refuses_key_imports_with_an_error() {
        let (descriptor, change) =
            bdk_wallet::test_utils::get_test_tr_single_sig_xprv_and_change_desc();
        let (mut wallet, _) = bdk_wallet::test_utils::get_funded_wallet(descriptor, change);
        let result = crate::protocol_wallet_api::ProtocolWalletApi::import_private_key(
            &mut wallet,
            new_private_key(),
            None,
        );
        assert!(
            matches!(result, Err(WalletErrorKind::ImportUnsupported)),
            "{result:?}"
        );
    }

    // --- restore from seed words (RW-27) ----------------------------------------------------

    #[test]
    fn restore_recreates_the_wallet_of_the_seed_words() -> anyhow::Result<()> {
        let original_storage = MemDbHandle::new()?;
        let original = BMPWallet::new(
            original_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let words = original.get_seed_phrase(&test_password())?;

        let restored_storage = MemDbHandle::new()?;
        let other_password: Password = "Other-Passw0rd".parse()?;
        let restored = BMPWallet::restore(
            restored_storage.store.clone(),
            &words,
            &other_password,
            Network::Regtest,
        )?;

        for kind in [KeychainKind::External, KeychainKind::Internal] {
            for index in [0, 7, 70] {
                assert_eq!(
                    restored.peek_address(kind, index),
                    original.peek_address(kind, index)
                );
            }
        }
        assert_eq!(restored.get_seed_phrase(&other_password)?, words);
        assert!(
            restored.list_wallet_addresses().is_empty(),
            "nothing revealed yet"
        );

        // The restored wallet is an ordinary wallet: it opens with its new password.
        drop(restored);
        let reopened = BMPWallet::load_wallet(
            restored_storage.store.clone(),
            Network::Regtest,
            &other_password,
        )?;
        assert_eq!(
            reopened.peek_address(KeychainKind::External, 0),
            original.peek_address(KeychainKind::External, 0)
        );
        Ok(())
    }

    #[test]
    fn the_trade_store_key_is_a_known_answer_of_the_seed_words() -> anyhow::Result<()> {
        // INV-0004-05 (known answer, ADR-0004 D2): computed independently with HMAC-SHA512
        // hardened BIP32 derivation and a BIP340-style tagged hash. It survives a password
        // change and a restore from the seed words.
        let words: Mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon \
            abandon abandon abandon about"
            .parse()?;
        let expected = [
            (
                Network::Bitcoin,
                "9851668030fbe0620c84d5f4c2688a2158da7d9df6d2750171ce008456cb2480",
            ),
            (
                Network::Regtest,
                "8e13eba469a3327a5c3c33fd1724ab060b777e5caf48de19bd443c3883ad2965",
            ),
            (
                Network::Testnet,
                "8e13eba469a3327a5c3c33fd1724ab060b777e5caf48de19bd443c3883ad2965",
            ),
        ];
        for (network, key) in expected {
            let storage = MemDbHandle::new()?;
            let mut wallet =
                BMPWallet::restore(storage.store.clone(), &words, &test_password(), network)?;
            assert_eq!(
                wallet.trade_store_key()?.to_lower_hex_string(),
                key,
                "{network}"
            );

            let other_password: Password = "Other-Passw0rd".parse()?;
            wallet.change_password(&test_password(), &other_password)?;
            assert_eq!(wallet.trade_store_key()?.to_lower_hex_string(), key);
        }
        Ok(())
    }

    /// The restore lookahead is not persisted. A wallet whose first sync has not completed may
    /// be a restore still recovering, so it gets that lookahead again when it is reopened; once
    /// a sync has completed, it gets the normal one.
    #[tokio::test]
    async fn a_wallet_reopened_before_its_first_sync_keeps_the_restore_lookahead()
    -> anyhow::Result<()> {
        let original = BMPWallet::new(
            MemDbHandle::new()?.store,
            &test_password(),
            Network::Regtest,
        )?;
        let words = original.get_seed_phrase(&test_password())?;
        let mem_storage = MemDbHandle::new()?;
        let restored = BMPWallet::restore(
            mem_storage.store.clone(),
            &words,
            &test_password(),
            Network::Regtest,
        )?;
        assert_eq!(restored.spk_index().lookahead(), RESTORE_LOOKAHEAD);

        let mut reopened = reload(&mem_storage, restored)?;
        assert_eq!(reopened.spk_index().lookahead(), RESTORE_LOOKAHEAD);

        reopened.sync_all(&MockedBDKElectrum {}).await?;
        assert_ne!(reopened.latest_checkpoint().height(), 0);
        let synced = reload(&mem_storage, reopened)?;
        assert_eq!(synced.spk_index().lookahead(), u32::try_from(STOP_GAP)?);
        Ok(())
    }

    #[test]
    fn restore_never_overwrites_an_existing_wallet() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let storage = DBStorage::from(dir.path());
        let existing = BMPWallet::new(storage.clone(), &test_password(), Network::Regtest)?;
        let first_address = existing.peek_address(KeychainKind::External, 0);
        drop(existing);

        let other_words = Mnemonic::from_entropy(&[7u8; 32])?;
        let err = BMPWallet::restore(
            storage.clone(),
            &other_words,
            &test_password(),
            Network::Regtest,
        )
        .err()
        .expect("restore over an existing wallet must fail");
        assert!(
            matches!(err, WalletErrorKind::WalletAlreadyExists),
            "{err:?}"
        );

        let kept = BMPWallet::load_wallet(storage, Network::Regtest, &test_password())?;
        assert_eq!(kept.peek_address(KeychainKind::External, 0), first_address);
        Ok(())
    }

    /// A restore that fails part way, here on writing the salt, leaves no wallet files, so
    /// that it can be retried instead of failing for good with `WalletAlreadyExists`. A stale
    /// staged salt goes too: with no database it belongs to no wallet.
    #[test]
    fn a_failed_restore_can_be_retried() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let storage = DBStorage::from(dir.path());
        let words = Mnemonic::from_entropy(&[7u8; 32])?;
        let salt_path = storage
            .committed_salt_path(BMPWallet::DB_NAME)
            .expect("a file storage");
        std::fs::create_dir(&salt_path)?;
        let staged_salt_path = storage
            .staged_salt_path(BMPWallet::DB_NAME)
            .expect("a file storage");
        std::fs::write(&staged_salt_path, "stale")?;

        let failed =
            BMPWallet::restore(storage.clone(), &words, &test_password(), Network::Regtest);
        assert!(failed.is_err(), "the salt cannot be written");
        assert!(!storage.db_exists(BMPWallet::DB_NAME));
        assert!(!staged_salt_path.exists());

        std::fs::remove_dir(&salt_path)?;
        let restored =
            BMPWallet::restore(storage.clone(), &words, &test_password(), Network::Regtest)?;
        drop(restored);
        BMPWallet::load_wallet(storage, Network::Regtest, &test_password())?;
        Ok(())
    }

    /// The mode of `path` and of every entry in it, by name ("." for `path` itself).
    #[cfg(unix)]
    fn modes_in(path: &std::path::Path) -> anyhow::Result<BTreeSet<(String, u32)>> {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &std::path::Path| -> std::io::Result<u32> {
            Ok(std::fs::metadata(p)?.permissions().mode() & 0o777)
        };
        let mut modes = BTreeSet::from([(".".to_owned(), mode(path)?)]);
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            modes.insert((
                entry.file_name().to_string_lossy().into_owned(),
                mode(&entry.path())?,
            ));
        }
        Ok(modes)
    }

    #[cfg(unix)]
    fn assert_owner_only(dir: &std::path::Path) -> anyhow::Result<()> {
        let modes = modes_in(dir)?;
        assert!(modes.len() > 3, "the wallet's files are there: {modes:?}");
        for (name, mode) in &modes {
            let expected = if name == "." { 0o700 } else { 0o600 };
            assert_eq!(*mode, expected, "{name} in {modes:?}");
        }
        Ok(())
    }

    /// SR-65: the wallet's directory and files hold its encrypted seed and keys and the salt of
    /// their key, so no other local user may read them. New files are created owner-only, and
    /// files an earlier version left readable are tightened when the wallet opens.
    #[cfg(unix)]
    #[test]
    fn wallet_files_are_owner_only_when_created_and_tightened_when_opened() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let set_mode = |path: &std::path::Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        };
        let root = tempfile::tempdir()?;
        let dir = root.path().join("wallet");
        // As `create_dir_all` leaves it with the usual umask of 022.
        std::fs::create_dir(&dir)?;
        set_mode(&dir, 0o755)?;
        let storage = DBStorage::from(dir.as_path());
        let fresh: Password = "Fresh#2024".parse()?;
        let mut wallet = BMPWallet::new(storage.clone(), &test_password(), Network::Regtest)?;
        wallet.import_private_key(new_private_key(), None)?;
        wallet.change_password(&test_password(), &fresh)?;
        drop(wallet);
        assert_owner_only(&dir)?;

        // As an earlier version left them, with a staged salt of an interrupted password change.
        let staged = storage
            .staged_salt_path(BMPWallet::DB_NAME)
            .expect("a file storage");
        std::fs::write(&staged, "stale")?;
        for entry in std::fs::read_dir(&dir)? {
            set_mode(&entry?.path(), 0o644)?;
        }
        set_mode(&dir, 0o755)?;
        let wallet = BMPWallet::load_wallet(storage.clone(), Network::Regtest, &fresh)?;
        assert_eq!(wallet.imported_keys().len(), 1, "every database was opened");
        assert_owner_only(&dir)?;

        // A staged salt written over a readable file is owner-only before it holds the salt.
        std::fs::write(&staged, "stale")?;
        set_mode(&staged, 0o644)?;
        storage.write_staged_salt(BMPWallet::DB_NAME, &[7; 16])?;
        assert_owner_only(&dir)?;
        Ok(())
    }

    /// SR-65: a wallet file that cannot be made owner-only keeps the wallet closed, and the error
    /// names the file, so that the operator can fix its owner or the directory. Of the three
    /// sources of [`PersistenceError::OwnerOnly`] this reaches the create of the database file;
    /// a refused mode change needs a file of another user, which a test cannot make.
    #[cfg(unix)]
    #[test]
    fn a_wallet_file_that_cannot_be_made_owner_only_is_an_error_naming_it() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        // A file where the wallet directory should be, so no database can be created in it.
        let not_a_dir = root.path().join("wallet");
        std::fs::write(&not_a_dir, b"")?;
        let error = DBStorage::from(not_a_dir.as_path())
            .open(BMPWallet::DB_NAME)
            .expect_err("no database in a file");
        let db = not_a_dir.join(BMPWallet::DB_NAME);
        assert!(
            matches!(&error, PersistenceError::OwnerOnly { path, mode: 0o600, .. } if *path == db),
            "{error:?}"
        );
        assert!(error.to_string().contains(&format!("{db:?}")), "{error}");
        Ok(())
    }

    /// SR-65 with RW-19: a plaintext imported-key database that an earlier version left readable
    /// by others is encrypted into an owner-only file, as the wallet tightens it before the
    /// encrypted copy takes its mode.
    #[cfg(unix)]
    #[test]
    fn a_readable_plaintext_database_is_encrypted_into_an_owner_only_file() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir()?;
        let dir = root.path().join("wallet");
        std::fs::create_dir(&dir)?;
        let storage = DBStorage::from(dir.as_path());
        let mut wallet = BMPWallet::new(storage.clone(), &test_password(), Network::Regtest)?;
        let key = new_private_key();
        wallet.import_private_key(key, None)?;
        wallet.persist()?;
        drop(wallet);
        let imported = ImportedKey::new(key, None)?;
        let db_path = dir.join(format!("bmp_{}.db3", imported.internal_key()));
        std::fs::remove_file(&db_path)?;
        {
            let mut db = Connection::open(&db_path)?;
            let mut sub = bdk_wallet::Wallet::create_single(imported.descriptor().to_string())
                .network(Network::Regtest)
                .create_wallet(&mut db)?;
            sub.reveal_next_address(KeychainKind::External);
            sub.persist(&mut db)?;
        }
        let plaintext = |path: &std::path::Path| -> std::io::Result<bool> {
            Ok(std::fs::read(path)?.starts_with(b"SQLite format 3"))
        };
        assert!(plaintext(&db_path)?);
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644))?;
        let loaded = BMPWallet::load_wallet(storage, Network::Regtest, &test_password())?;
        assert_eq!(loaded.imported_keys(), vec![imported]);
        drop(loaded);
        assert!(!plaintext(&db_path)?, "encrypted on load");
        assert_owner_only(&dir)
    }

    // --- address reservation for trades (ADR-0003 D4 (a)) -----------------------------------

    fn external_index(wallet: &BMPWallet, address: &Address) -> u32 {
        wallet
            .derivation_of_spk(address.script_pubkey())
            .filter(|(kind, _)| *kind == KeychainKind::External)
            .expect("an external address of this wallet")
            .1
    }

    fn internal_key_index(wallet: &BMPWallet, key: XOnlyPublicKey) -> u32 {
        (0..=wallet.derivation_index(KeychainKind::External).unwrap())
            .find(|&i| {
                let spk = wallet
                    .peek_address(KeychainKind::External, i)
                    .script_pubkey();
                // The output key of index `i` is its internal key tweaked without a script tree.
                spk == ScriptBuf::new_p2tr(&Secp256k1::new(), key, None)
            })
            .expect("the internal key of an external index")
    }

    /// Many trades in sequence, each taking addresses and multisig keys, never share an index,
    /// also after more than `STOP_GAP` unused addresses exist. Concurrent trades go through the
    /// service's wallet lock (`rpc` test `concurrent_trades_and_the_gui_never_share_an_index`).
    #[test]
    fn protocol_addresses_are_never_handed_out_twice() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        let mut seen = BTreeSet::new();
        for _ in 0..(STOP_GAP + 20) {
            let address = wallet.new_address()?;
            assert!(
                seen.insert(external_index(&wallet, &address)),
                "index reused"
            );
            let key = wallet.new_internal_key()?;
            assert!(
                seen.insert(internal_key_index(&wallet, key)),
                "index reused"
            );
        }
        Ok(())
    }

    /// The GUI cycles through unused addresses once `STOP_GAP` are unused, but never hands out
    /// one a trade holds.
    #[test]
    fn gui_address_cycling_skips_reserved_addresses() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        let reserved = (0..3)
            .map(|_| wallet.new_address().map(|a| external_index(&wallet, &a)))
            .collect::<Result<BTreeSet<_>, _>>()?;
        for _ in 0..(3 * STOP_GAP) {
            let info = wallet.get_new_address()?;
            assert!(
                !reserved.contains(&info.index),
                "handed out reserved {}",
                info.index
            );
        }
        Ok(())
    }

    /// When every unused address is held by a trade, the GUI gets a fresh one.
    #[test]
    fn gui_gets_a_fresh_address_when_trades_hold_all_unused_ones() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        for _ in 0..STOP_GAP {
            wallet.new_address()?;
        }
        let gui = wallet.get_new_address()?;
        assert_eq!(gui.index, u32::try_from(STOP_GAP)?);
        Ok(())
    }

    #[test]
    fn address_reservations_survive_reload() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let reserved = wallet.new_address()?;
        synced_once(&mut wallet)?;
        let mut wallet = reload(&mem_storage, wallet)?;
        assert_eq!(
            wallet
                .reserved_addresses()
                .into_iter()
                .map(|a| a.address)
                .collect::<Vec<_>>(),
            vec![reserved.clone()]
        );
        for _ in 0..(2 * STOP_GAP) {
            assert_ne!(wallet.get_new_address()?.address, reserved);
            assert_ne!(wallet.new_address()?, reserved);
        }
        Ok(())
    }

    /// A trade that ends without using its address releases it, and the next trade takes it
    /// again, which keeps the gap of unused addresses bounded. A used one is not taken again,
    /// and neither is the index of a multisig key, which has no release.
    #[test]
    fn a_released_unused_address_is_reused_by_the_next_trade() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let first = wallet.new_address()?;
        let key = wallet.new_internal_key()?;
        assert!(wallet.release_address(&first.script_pubkey())?);
        assert!(
            !wallet.release_address(&first.script_pubkey())?,
            "released twice"
        );
        synced_once(&mut wallet)?;
        let mut wallet = reload(&mem_storage, wallet)?;
        let again = [wallet.new_address()?, wallet.new_address()?];
        assert!(again.contains(&first));
        let key_index = internal_key_index(&wallet, key);
        assert!(
            again
                .iter()
                .all(|address| external_index(&wallet, address) != key_index),
            "the multisig key's index was handed out again"
        );
        assert_eq!(wallet.reserved_addresses().len(), 3);
        Ok(())
    }

    /// Trade reservations widen the gap of unused external indices that a restore must cross;
    /// the wallet tracks it to warn before it nears what a restore finds.
    #[tokio::test]
    async fn trade_reservations_widen_the_unused_external_gap() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        assert_eq!(wallet.unused_external_gap(), 0);
        wallet.new_address()?;
        wallet.new_internal_key()?;
        assert_eq!(wallet.unused_external_gap(), 2);

        // MockedBDKElectrum pays to index 0, the first reservation.
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        assert_eq!(wallet.unused_external_gap(), 1);
        wallet.new_address()?;
        assert_eq!(wallet.unused_external_gap(), 2);
        Ok(())
    }

    /// The key-path script of a multisig key is the address of its index, but releasing that
    /// address must not free the index: a chain scan cannot see the key in an aggregated key,
    /// so the next trade would reuse it. Also after a reload.
    #[test]
    fn releasing_the_address_of_a_multisig_key_frees_nothing() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let key = wallet.new_internal_key()?;
        let key_path_script = ScriptBuf::new_p2tr(&Secp256k1::new(), key, None);
        assert!(!wallet.release_address(&key_path_script)?);

        synced_once(&mut wallet)?;
        let mut wallet = reload(&mem_storage, wallet)?;
        assert!(!wallet.release_address(&key_path_script)?);
        let next = wallet.new_address()?;
        assert_ne!(
            external_index(&wallet, &next),
            internal_key_index(&wallet, key)
        );
        Ok(())
    }

    /// A reservation that cannot be saved hands out nothing: the trade gets an error, not an
    /// address that the next trade or the GUI could get too.
    #[test]
    fn a_failed_reservation_write_hands_out_nothing() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let db = mem_storage.store.open(BMPWallet::DB_NAME)?;
        db.execute_batch(&format!(
            "CREATE TRIGGER fail_reservation BEFORE INSERT ON {} \
             BEGIN SELECT RAISE(ABORT, 'reservation write failed'); END",
            BMPWallet::RESERVED_ADDRESSES_TABLE
        ))?;

        assert!(wallet.new_address().is_err());
        assert!(wallet.new_internal_key().is_err());
        assert_eq!(wallet.reserved_addresses().len(), 0);

        db.execute_batch("DROP TRIGGER fail_reservation")?;
        drop(db);
        let address = wallet.new_address()?;
        let wallet = reload(&mem_storage, wallet)?;
        assert_eq!(
            wallet
                .reserved_addresses()
                .into_iter()
                .map(|a| a.address)
                .collect::<Vec<_>>(),
            vec![address]
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_released_used_address_is_not_reused() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        let address = wallet.new_address()?;
        receive_output_to_address(
            &mut wallet,
            address.clone(),
            Amount::ONE_BTC,
            ReceiveTo::Mempool(1),
        );
        assert!(wallet.release_address(&address.script_pubkey())?);
        assert_ne!(wallet.new_address()?, address);
        Ok(())
    }

    /// An unconfirmed output on an address a trade holds, such as the anchor of a trade
    /// transaction just published, is not spent by another transaction: the trade may need it
    /// to bump its parent. Once confirmed it is spendable, since nothing releases a reservation
    /// yet (a recorded deviation from ADR-0003 D4 (a)).
    #[tokio::test]
    async fn an_unconfirmed_output_on_a_trade_address_is_not_spent() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        // 1 BTC, confirmed, on a GUI address.
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        let held = wallet.new_address()?;
        receive_output_to_address(
            &mut wallet,
            held.clone(),
            Amount::from_int_btc(2),
            ReceiveTo::Mempool(1),
        );
        let needs_the_held_coin = Amount::from_btc(1.5)?;
        let result = wallet.send_to_address(&payee(), needs_the_held_coin, FEE_RATE);
        assert!(
            matches!(
                result,
                Err(WalletErrorKind::CreateTx(
                    bdk_wallet::error::CreateTxError::CoinSelection(_)
                ))
            ),
            "{result:?}"
        );

        let block_id = wallet.latest_checkpoint().block_id();
        receive_output_to_address(
            &mut wallet,
            held,
            Amount::from_int_btc(2),
            ReceiveTo::Block(chain::ConfirmationBlockTime {
                block_id,
                confirmation_time: 1,
            }),
        );
        wallet.send_to_address(&payee(), needs_the_held_coin, FEE_RATE)?;
        Ok(())
    }

    /// Trade funding never spends an unconfirmed coin, such as the change of a payment or of
    /// another trade's deposit: if that parent is replaced, the half-deposit, whose txid the
    /// trade fixes, is invalid (ADR-0003 D4 (b)). A payment may still spend its own change.
    #[tokio::test]
    async fn trade_funding_leaves_unconfirmed_change_alone() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        // 1 BTC, confirmed, then spent by a payment whose change is unconfirmed.
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        wallet.send_to_address(&payee(), Amount::from_btc(0.3)?, FEE_RATE)?;
        let change = wallet.list_utxos();
        assert_eq!(change.len(), 1, "{change:?}");
        assert_eq!(change[0].num_confirmations, 0);

        let funding = wallet.create_psbt(
            vec![(payee().script_pubkey(), Amount::from_btc(0.5)?)],
            FEE_RATE,
        );
        assert!(
            matches!(
                funding,
                Err(WalletErrorKind::CreateTx(
                    bdk_wallet::error::CreateTxError::CoinSelection(_)
                ))
            ),
            "{funding:?}"
        );
        wallet.send_to_address(&payee(), Amount::from_btc(0.5)?, FEE_RATE)?;
        Ok(())
    }

    // --- the GUI-facing query/mutation surface ---------------------------------------------

    #[tokio::test]
    async fn list_transactions_describes_an_incoming_payment() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        assert!(
            wallet.list_transactions().is_empty(),
            "nothing before syncing"
        );

        // MockedBDKElectrum confirms 1 BTC to the wallet in the latest block.
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let txs = wallet.list_transactions();
        assert_eq!(txs.len(), 1);
        let tx = &txs[0];

        assert!(tx.incoming, "a received payment must be flagged incoming");
        assert_eq!(
            tx.amount,
            Amount::ONE_BTC,
            "amount is the net effect on the wallet"
        );
        assert_eq!(tx.outputs.len(), 1);
        assert_eq!(tx.outputs[0].value, Amount::ONE_BTC);
        assert!(
            tx.outputs[0].address.is_some(),
            "a P2TR output must decode to an address"
        );
        assert_eq!(tx.lock_time, 0);

        // Confirmed in the tip block, so exactly one confirmation, with a real timestamp.
        assert!(
            tx.block_height.is_some(),
            "expected a confirmed tx, got {:?}",
            tx.block_height
        );
        assert_eq!(tx.num_confirmations, 1);
        assert!(tx.timestamp.is_some());
        // bisq2 decodes this with Instant.ofEpochSecond; a millisecond value would be absurd.
        assert!(
            tx.timestamp.unwrap() < 4_000_000_000,
            "timestamp must be in seconds"
        );

        Ok(())
    }

    /// The fee of a spend of imported coins pays for the weight of the signed transaction: the
    /// estimate of an imported key-path input must not be lighter than its real witness.
    #[tokio::test]
    async fn spending_imported_coins_pays_the_requested_fee_rate() -> anyhow::Result<()> {
        let (_mem_storage, mut wallet) = wallet_with_imported_key().await?;
        let fee_rate = FeeRate::from_sat_per_vb(100).unwrap();
        let mut psbt = wallet.drain_imported_balance(fee_rate)?;
        wallet.sign(&mut psbt, SignOptions::default())?;
        let fee = psbt.fee()?;
        let tx = psbt.extract_tx()?;
        assert_eq!(tx.input.len(), 1);
        assert!(
            fee >= fee_rate.fee_wu(tx.weight()).unwrap(),
            "fee {fee} is below {fee_rate} for weight {}",
            tx.weight()
        );
        Ok(())
    }

    const PAYOUT: Amount = Amount::from_sat(40_000_000);

    /// A wallet whose HD graph already holds a payment of [`PAYOUT`] from HD coins to a key that
    /// is not imported yet: the trade case, where the deposit is known and the payout key is
    /// imported when the trade closes. The payment is confirmed at height 2001 if `confirmed`.
    async fn wallet_that_paid_an_unimported_key(
        confirmed: bool,
    ) -> anyhow::Result<(MemDbHandle, BMPWallet, Scalar, Transaction)> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        let pk = new_private_key();
        let spk = ImportedKey::new(pk, None)?.script_pubkey();
        let address = Address::from_script(&spk, Network::Regtest)?;
        let tx = wallet.send_to_address(&address, PAYOUT, FEE_RATE)?;
        if confirmed {
            wallet
                .sync_all(&MockedBDKElectrumWithConfirmedTx { tx: tx.clone() })
                .await?;
        }
        Ok((mem_storage, wallet, pk, tx))
    }

    #[tokio::test]
    async fn imported_key_sees_a_known_confirmed_funding_at_import() -> anyhow::Result<()> {
        let (mut mem_storage, mut wallet, pk, _tx) =
            wallet_that_paid_an_unimported_key(true).await?;
        mem_storage.anchor_imported_key(&ImportedKey::new(pk, None)?)?;
        wallet.import_private_key(pk, None)?;

        let check = |wallet: &BMPWallet| {
            assert_eq!(wallet.imported_balance().confirmed, PAYOUT);
            assert_eq!(imported_amounts(wallet), vec![PAYOUT]);
            // The sub-wallet starts at the funding block, so the next sync scans from there and
            // still finds a spend of the payout, instead of rescanning from genesis.
            assert_eq!(wallet.imported_tip_heights(), vec![2_001]);
        };
        check(&wallet);
        check(&reload(&mem_storage, wallet)?);
        Ok(())
    }

    #[tokio::test]
    async fn imported_key_sees_a_known_pending_funding_at_import() -> anyhow::Result<()> {
        let (_mem_storage, mut wallet, pk, _tx) = wallet_that_paid_an_unimported_key(false).await?;
        wallet.import_private_key(pk, None)?;

        assert_eq!(wallet.imported_balance().total(), PAYOUT);
        assert_eq!(imported_amounts(&wallet), vec![PAYOUT]);
        // No confirmed funding bounds the history, so the next sync scans from genesis.
        assert_eq!(wallet.imported_tip_heights(), vec![0]);
        Ok(())
    }

    /// A payout still pending at import is shown, but no payment spends it: the payment, a
    /// half-deposit for instance, would fail with it if the payout were replaced. A drain to
    /// the wallet itself may (`drain_imported_balance_updates_the_spent_balance`).
    #[tokio::test]
    async fn a_pending_imported_coin_is_not_spent() -> anyhow::Result<()> {
        let (_mem_storage, mut wallet, pk, funding) =
            wallet_that_paid_an_unimported_key(false).await?;
        wallet.import_private_key(pk, None)?;
        assert_eq!(wallet.imported_balance().total(), PAYOUT);

        let spk = ImportedKey::new(pk, None)?.script_pubkey();
        let vout = funding
            .output
            .iter()
            .position(|o| o.script_pubkey == spk)
            .unwrap();
        let payout = OutPoint::new(funding.compute_txid(), u32::try_from(vout)?);

        let payment = wallet.send_to_address(&payee(), Amount::from_sat(10_000), FEE_RATE)?;
        assert!(
            payment
                .input
                .iter()
                .all(|input| input.previous_output != payout),
            "spent the pending payout: {payment:#?}"
        );
        Ok(())
    }

    /// RW-28, the payout exit: a wallet whose only confirmed coin is a trade payout under an
    /// imported key pays an address outside the wallet with it, through `send_to_address`, the
    /// path of `SendToAddress`. A pending payout of a second key, the larger coin, stays unspent
    /// (as with HD coins at hand in `a_pending_imported_coin_is_not_spent`).
    #[tokio::test]
    async fn a_wallet_with_only_imported_coins_pays_a_foreign_address_from_the_confirmed_one()
    -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.import_private_key(new_private_key(), None)?;
        wallet.import_private_key(new_private_key(), None)?;
        // No HD coin, 10 000 sat confirmed to the first key and 20 000 sat pending to the second.
        wallet.sync_all(&MockedBDKElectrumWithPending {}).await?;
        let utxos = wallet.list_utxos();
        assert!(utxos.iter().all(|u| u.imported), "no HD coin: {utxos:#?}");
        let confirmed = utxos
            .iter()
            .find(|u| u.num_confirmations > 0)
            .expect("a confirmed payout");
        assert!(
            utxos.iter().any(|u| u.num_confirmations == 0),
            "a pending payout"
        );
        let payout = OutPoint::new(confirmed.tx_id, confirmed.vout);
        let payout_spk = confirmed
            .address
            .as_ref()
            .expect("a P2TR payout")
            .address
            .script_pubkey();
        assert!(
            wallet
                .imported_keys()
                .iter()
                .any(|k| k.script_pubkey() == payout_spk)
        );
        let foreign = payee().script_pubkey();
        assert!(!wallet.is_mine(foreign.clone()));
        assert!(
            wallet
                .imported_keys()
                .iter()
                .all(|k| k.script_pubkey() != foreign)
        );

        let amount = Amount::from_sat(5_000);
        let tx = wallet.send_to_address(&payee(), amount, FEE_RATE)?;

        let spent = tx
            .input
            .iter()
            .map(|i| i.previous_output)
            .collect::<Vec<_>>();
        assert_eq!(spent, vec![payout], "the confirmed payout alone");
        assert!(
            tx.output
                .iter()
                .any(|o| o.script_pubkey == foreign && o.value == amount),
            "no output of {amount} to the foreign address: {tx:#?}"
        );
        let prevout = bdk_wallet::bitcoin::TxOut {
            value: confirmed.amount,
            script_pubkey: payout_spk.clone(),
        };
        // A key-path spend: one 64-byte signature, so the default sighash, which commits to
        // every input and output.
        assert_eq!(tx.input[0].witness.len(), 1, "{tx:#?}");
        let sig = taproot::Signature::from_slice(&tx.input[0].witness[0])?;
        assert_eq!(sig.sighash_type, TapSighashType::Default);
        let sighash = SighashCache::new(&tx).taproot_key_spend_signature_hash(
            0,
            &Prevouts::All(&[prevout]),
            TapSighashType::Default,
        )?;
        let output_key = XOnlyPublicKey::from_slice(&payout_spk.as_bytes()[2..])?;
        Secp256k1::verification_only().verify_schnorr(
            &sig.signature,
            &Message::from(sighash),
            &output_key,
        )?;
        Ok(())
    }

    /// An unsigned spend of the payout of `pk` in `funding` back to the HD wallet.
    fn payout_spend_to_hd(
        wallet: &mut BMPWallet,
        pk: Scalar,
        funding: &Transaction,
    ) -> anyhow::Result<Transaction> {
        let spk = ImportedKey::new(pk, None)?.script_pubkey();
        let vout = funding
            .output
            .iter()
            .position(|o| o.script_pubkey == spk)
            .unwrap();
        let back_to_hd = wallet.get_new_address()?;
        Ok(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn {
                previous_output: OutPoint::new(funding.compute_txid(), u32::try_from(vout)?),
                ..Default::default()
            }],
            output: vec![bdk_wallet::bitcoin::TxOut {
                value: PAYOUT - Amount::from_sat(1_000),
                script_pubkey: back_to_hd.script_pubkey(),
            }],
        })
    }

    /// A known spend of the payout is seeded too, or the spent coin would look spendable.
    #[tokio::test]
    async fn imported_key_sees_a_known_spend_of_its_funding_at_import() -> anyhow::Result<()> {
        let (_mem_storage, mut wallet, pk, funding) =
            wallet_that_paid_an_unimported_key(true).await?;
        let spend = payout_spend_to_hd(&mut wallet, pk, &funding)?;
        wallet.record_unconfirmed_tx(&spend)?;

        wallet.import_private_key(pk, None)?;

        assert_eq!(wallet.imported_balance().total(), Amount::ZERO);
        assert_eq!(imported_amounts(&wallet), Vec::<Amount>::new());
        Ok(())
    }

    /// A known spend confirmed above the funding block does not move the sub-wallet's chain past
    /// the funding, so the next sync scans from the funding on and still finds a later funding
    /// or spend that the graphs missed.
    #[tokio::test]
    async fn imported_key_chain_starts_at_its_lowest_funding_block() -> anyhow::Result<()> {
        let (_mem_storage, mut wallet, pk, funding) =
            wallet_that_paid_an_unimported_key(true).await?;
        let spend = payout_spend_to_hd(&mut wallet, pk, &funding)?;
        let block_id = BlockId {
            height: 2_005,
            hash: BlockHash::all_zeros(),
        };
        let mut tx_update = chain::TxUpdate::default();
        tx_update.anchors.insert((
            chain::ConfirmationBlockTime {
                block_id,
                confirmation_time: 2_005,
            },
            spend.compute_txid(),
        ));
        tx_update.txs.push(std::sync::Arc::new(spend));
        let chain = Some(wallet.latest_checkpoint().insert(block_id));
        wallet.apply_update(bdk_wallet::Update {
            tx_update,
            chain,
            ..Default::default()
        })?;

        wallet.import_private_key(pk, None)?;

        assert_eq!(wallet.imported_tip_heights(), vec![2_001]);
        assert_eq!(wallet.imported_balance().total(), Amount::ZERO);
        Ok(())
    }

    /// Negative case: a key funded by a transaction the wallet has not seen keeps an empty
    /// sub-wallet at genesis, so that the next sync scans the whole chain for it.
    #[tokio::test]
    async fn imported_key_with_unknown_funding_is_scanned_from_genesis() -> anyhow::Result<()> {
        let (_mem_storage, mut wallet, _pk, _tx) = wallet_that_paid_an_unimported_key(true).await?;
        wallet.import_private_key(new_private_key(), None)?;

        assert_eq!(wallet.imported_balance().total(), Amount::ZERO);
        assert_eq!(wallet.imported_tip_heights(), vec![0]);
        Ok(())
    }

    /// The signed net amount of `tx`: positive when the wallet gained.
    fn net_sats(tx: &crate::wallet_info::TxInfo) -> i64 {
        let amount = i64::try_from(tx.amount.to_sat()).unwrap();
        if tx.incoming { amount } else { -amount }
    }

    /// Every coin the wallet holds came from a listed transaction, and every coin it gave away
    /// went out in one, so the listed net amounts add up to the total balance, and the UTXO
    /// list adds up to it too. Checked for HD and imported funds alike.
    fn assert_views_agree(wallet: &BMPWallet) {
        let total = wallet.full_balance().total();
        let utxo_sum: Amount = wallet.list_utxos().iter().map(|u| u.amount).sum();
        assert_eq!(utxo_sum, total, "UTXO list and balance disagree");
        let listed = wallet.list_transactions();
        let net: i64 = listed.iter().map(net_sats).sum();
        assert_eq!(
            net,
            i64::try_from(total.to_sat()).unwrap(),
            "transaction list and balance disagree: {listed:#?}"
        );
    }

    #[tokio::test]
    async fn list_transactions_includes_the_funding_of_an_imported_key() -> anyhow::Result<()> {
        // MockedBDKElectrum confirms 1 BTC to the HD wallet and 1 BTC to the imported key.
        let (_mem_storage, wallet) = wallet_with_imported_key().await?;
        let incoming = wallet
            .list_transactions()
            .into_iter()
            .filter(|t| t.incoming && t.amount == Amount::ONE_BTC)
            .count();
        assert_eq!(incoming, 2);
        assert_views_agree(&wallet);
        Ok(())
    }

    /// Moves the chain tip of each imported key's sub-wallet 5 blocks up, not the HD wallet's.
    struct AdvanceImportedTips;

    impl crate::chain_data_source::ChainDataSource for AdvanceImportedTips {
        #[expect(
            clippy::unused_async_trait_impl,
            reason = "the ChainDataSource trait requires an async method"
        )]
        async fn sync(
            &self,
            persister: Vec<
                &mut bdk_wallet::PersistedWallet<impl crate::persisted::BMPWalletPersister>,
            >,
        ) -> Result<(), crate::error::ChainDataSourceError> {
            for wallet in persister.into_iter().skip(1) {
                let height = wallet.latest_checkpoint().height() + 5;
                insert_checkpoint(
                    wallet,
                    BlockId {
                        height,
                        hash: BlockHash::all_zeros(),
                    },
                );
            }
            Ok(())
        }
    }

    /// A transaction confirmed in an imported key's sub-wallet counts its confirmations up to
    /// that sub-wallet's tip, as its UTXO does, not up to the HD wallet's.
    #[tokio::test]
    async fn list_transactions_counts_confirmations_in_the_graph_that_confirmed()
    -> anyhow::Result<()> {
        let (_mem_storage, mut wallet) = wallet_with_imported_key().await?;
        wallet.sync_all(&AdvanceImportedTips).await?;
        let imported_utxo = wallet
            .list_utxos()
            .into_iter()
            .find(|utxo| utxo.imported)
            .expect("the imported coin");
        assert_eq!(imported_utxo.num_confirmations, 6);
        let funding = wallet
            .list_transactions()
            .into_iter()
            .find(|tx| tx.tx_id == imported_utxo.tx_id)
            .expect("the imported coin's funding");
        assert_eq!(funding.num_confirmations, 6);
        Ok(())
    }

    #[tokio::test]
    async fn list_transactions_includes_an_imported_only_spend() -> anyhow::Result<()> {
        let (_mem_storage, wallet, txid) = imported_only_spend().await?;
        let spend = wallet
            .list_transactions()
            .into_iter()
            .find(|t| t.tx_id == txid)
            .expect("a spend of imported coins without HD change must be listed");
        assert!(!spend.incoming);
        assert_eq!(
            spend.amount,
            Amount::ONE_BTC,
            "the whole imported coin left"
        );
        assert_views_agree(&wallet);
        Ok(())
    }

    /// Draining an imported coin to the HD wallet only moves funds between the wallet's own
    /// keys, so the net effect is the fee, not an incoming payment.
    #[tokio::test]
    async fn list_transactions_nets_a_drain_of_imported_coins() -> anyhow::Result<()> {
        let (_mem_storage, mut wallet) = wallet_with_imported_key().await?;
        let mut psbt = wallet.drain_imported_balance(FEE_RATE)?;
        wallet.sign(&mut psbt, SignOptions::default())?;
        let fee = psbt.fee()?;
        let tx = psbt.extract_tx()?;
        wallet.record_unconfirmed_tx(&tx)?;

        let drain = wallet
            .list_transactions()
            .into_iter()
            .find(|t| t.tx_id == tx.compute_txid())
            .expect("listed");
        assert!(!drain.incoming);
        assert_eq!(drain.amount, fee);
        assert_views_agree(&wallet);
        Ok(())
    }

    #[tokio::test]
    async fn list_transactions_reports_an_outgoing_payment() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let to_address = "tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz"
            .parse::<Address<_>>()?
            .assume_checked();
        let tx = wallet.send_to_address(
            &to_address,
            Amount::from_sat(100_000),
            FeeRate::from_sat_per_kwu(250),
        )?;

        let spend = wallet
            .list_transactions()
            .into_iter()
            .find(|info| info.tx_id == tx.compute_txid())
            .expect("the spend must show up in the transaction list");

        assert!(!spend.incoming, "a spend must not be flagged incoming");
        // Net effect = payment + fee, i.e. everything that left the wallet after change.
        assert!(
            spend.amount >= Amount::from_sat(100_000),
            "outgoing amount {} must cover the payment",
            spend.amount
        );
        assert!(
            spend.amount < Amount::ONE_BTC,
            "change must not be counted as spent"
        );
        assert_eq!(
            spend.num_confirmations, 0,
            "a freshly built tx is unconfirmed"
        );
        assert_eq!(spend.block_height, None);
        // Dated when the wallet first saw it, not 0, which clients show as 1970 (RW-17).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        assert!(
            spend.timestamp.is_some_and(|t| t > 0 && t <= now),
            "unconfirmed timestamp {:?}",
            spend.timestamp
        );
        assert!(!spend.inputs.is_empty(), "a spend must have inputs");
        assert!(
            spend.inputs.iter().all(|input| !input.witness.is_empty()),
            "signed inputs must carry a witness"
        );

        Ok(())
    }

    /// A payment must count as spent the moment it is handed out, not once it confirms —
    /// otherwise the next payment re-selects the same coin and (RBF) replaces the first one.
    #[tokio::test]
    async fn send_to_address_marks_its_inputs_spent() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        assert_eq!(wallet.balance(), Amount::ONE_BTC, "one coin to spend from");

        let to_address = "tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz"
            .parse::<Address<_>>()?
            .assume_checked();
        let amount = Amount::from_sat(60_000_000);
        let fee_rate = FeeRate::from_sat_per_kwu(250);

        let first = wallet.send_to_address(&to_address, amount, fee_rate)?;
        let spent: Vec<OutPoint> = first.input.iter().map(|i| i.previous_output).collect();

        // The coin just spent is gone from the unspent set right away, and the balance drops
        // to the (unconfirmed) change.
        assert!(
            wallet.list_unspent().all(|u| !spent.contains(&u.outpoint)),
            "inputs of an unconfirmed payment must not be listed as unspent"
        );
        assert!(
            wallet.balance() < Amount::ONE_BTC - amount,
            "balance {} must exclude the payment",
            wallet.balance()
        );

        // Only ~0.4 BTC of change is left, so a second 0.6 BTC payment has to fail. Before the
        // spend was recorded it would instead "succeed" by re-selecting the 1 BTC input — a
        // replacement of the first payment.
        let err = wallet
            .send_to_address(&to_address, amount, fee_rate)
            .expect_err("must not re-spend the inputs of an unconfirmed payment");
        assert!(err.to_string().contains("Insufficient funds"), "got: {err}");

        // The spend is persisted, not merely staged: it survives a reload.
        drop(wallet);
        let reloaded =
            BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &test_password())?;
        assert!(
            reloaded
                .list_unspent()
                .all(|u| !spent.contains(&u.outpoint)),
            "a reloaded wallet must still know about the spend"
        );
        assert!(reloaded.balance() < Amount::ONE_BTC - amount);

        Ok(())
    }

    /// An imported-only payment with no change must be recorded by the imported wallet too. If it
    /// is recorded only by the HD wallet, the imported coin remains selectable for a second
    /// payment because the HD wallet ignores a transaction that has no HD-owned output.
    #[tokio::test]
    async fn imported_coin_spent_without_change_is_not_selected_again() -> anyhow::Result<()> {
        let mut mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.import_private_key(new_private_key(), None)?;
        mem_storage.anchor_imported_key(&wallet.imported_keys()[0])?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let imported_outpoint = wallet
            .list_utxos()
            .into_iter()
            .find(|utxo| utxo.imported)
            .map(|utxo| OutPoint {
                txid: utxo.tx_id,
                vout: utxo.vout,
            })
            .expect("the imported wallet should have one coin");
        let own_outpoint = wallet
            .list_utxos()
            .into_iter()
            .find(|utxo| !utxo.imported)
            .map(|utxo| OutPoint {
                txid: utxo.tx_id,
                vout: utxo.vout,
            })
            .expect("the HD wallet should have one coin");
        // Force the first transaction to be an imported-only spend so that it has no HD-owned
        // output/change and exercises the source-of-truth bug from PR #228.
        wallet.lock_utxo(own_outpoint)?;
        let to_address = "tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz"
            .parse::<Address<_>>()?
            .assume_checked();

        let first = wallet.send_to_address(&to_address, Amount::ONE_BTC, FeeRate::ZERO)?;
        assert_eq!(
            first.input.len(),
            1,
            "the first payment must spend one coin"
        );
        assert_eq!(
            first.output.len(),
            1,
            "the first payment must have no change: {:#?}",
            first.output
        );
        assert!(
            first
                .input
                .iter()
                .any(|input| input.previous_output == imported_outpoint),
            "the imported coin should be selected first"
        );

        wallet.unlock_utxo(own_outpoint)?;
        let second = wallet.send_to_address(
            &to_address,
            Amount::from_sat(100_000),
            FeeRate::from_sat_per_kwu(250),
        )?;
        assert!(
            second
                .input
                .iter()
                .all(|input| input.previous_output != imported_outpoint),
            "an imported coin spent without change must not be selected again"
        );

        Ok(())
    }

    #[tokio::test]
    async fn imported_coin_spent_without_change_is_removed_from_utxo_list_and_balance()
    -> anyhow::Result<()> {
        let mut mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.import_private_key(new_private_key(), None)?;
        mem_storage.anchor_imported_key(&wallet.imported_keys()[0])?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let imported_outpoint = wallet
            .list_utxos()
            .into_iter()
            .find(|utxo| utxo.imported)
            .map(|utxo| OutPoint {
                txid: utxo.tx_id,
                vout: utxo.vout,
            })
            .expect("the imported wallet should have one coin");
        let own_outpoint = wallet
            .list_utxos()
            .into_iter()
            .find(|utxo| !utxo.imported)
            .map(|utxo| OutPoint {
                txid: utxo.tx_id,
                vout: utxo.vout,
            })
            .expect("the HD wallet should have one coin");
        wallet.lock_utxo(own_outpoint)?;
        let to_address = "tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz"
            .parse::<Address<_>>()?
            .assume_checked();

        let _ = wallet.send_to_address(&to_address, Amount::ONE_BTC, FeeRate::ZERO)?;

        assert!(
            wallet.list_utxos().iter().all(|utxo| !utxo.imported
                || OutPoint {
                    txid: utxo.tx_id,
                    vout: utxo.vout,
                } != imported_outpoint),
            "the spent imported coin must not remain in the UTXO list"
        );
        assert_eq!(
            wallet.imported_balance().total(),
            Amount::ZERO,
            "the spent imported coin must not remain in imported balance"
        );

        drop(wallet);
        let reloaded =
            BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &test_password())?;
        assert!(
            reloaded.list_utxos().iter().all(|utxo| !utxo.imported
                || OutPoint {
                    txid: utxo.tx_id,
                    vout: utxo.vout,
                } != imported_outpoint),
            "the spent imported coin must remain absent after reload"
        );
        assert_eq!(reloaded.imported_balance().total(), Amount::ZERO);

        Ok(())
    }

    #[tokio::test]
    async fn list_utxos_covers_own_and_imported_outputs() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;

        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        assert!(wallet.list_utxos().is_empty(), "nothing before syncing");

        wallet.import_private_key(new_private_key(), None)?;
        wallet.import_private_key(new_private_key(), None)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let utxos = wallet.list_utxos();
        assert_eq!(utxos.len(), 3, "1 own + 2 imported: {utxos:#?}");

        let own: Vec<_> = utxos.iter().filter(|u| !u.imported).collect();
        let imported: Vec<_> = utxos.iter().filter(|u| u.imported).collect();
        assert_eq!(own.len(), 1);
        assert_eq!(imported.len(), 2);

        assert_eq!(own[0].amount, Amount::ONE_BTC);
        assert_eq!(own[0].num_confirmations, 1);
        assert!(own[0].address.is_some());

        for utxo in imported {
            assert_eq!(utxo.amount, Amount::ONE_BTC);
            assert!(
                utxo.address.is_some(),
                "imported P2TR outputs must decode to an address"
            );
        }

        // The total must agree with what the balance reports, or the GUI contradicts itself.
        let utxo_total: Amount = utxos.iter().map(|u| u.amount).sum();
        assert_eq!(utxo_total, wallet.full_balance().trusted_spendable());

        Ok(())
    }

    #[tokio::test]
    async fn list_utxos_drops_spent_imported_outputs() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;

        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.import_private_key(new_private_key(), None)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let imported = |w: &BMPWallet| w.list_utxos().iter().filter(|u| u.imported).count();
        assert_eq!(imported(&wallet), 1, "the imported coin starts out unspent");

        // Let the imported wallet see a spending transaction. Its own `list_unspent()` result is
        // the source of truth for whether an imported output remains available.
        wallet.sync_all(&MockedBDKElectrumWithSpend {}).await?;

        assert_eq!(
            imported(&wallet),
            0,
            "a spent imported output must not still be listed as unspent"
        );

        Ok(())
    }

    #[tokio::test]
    async fn full_balance_includes_imported_keys() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        assert_eq!(wallet.full_balance().total(), Amount::ZERO);

        wallet.import_private_key(new_private_key(), None)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let balance = wallet.full_balance();
        assert_eq!(
            balance.total(),
            Amount::from_int_btc(2),
            "1 own + 1 imported"
        );
        assert_eq!(balance.confirmed, Amount::from_int_btc(2));
        assert_eq!(balance.untrusted_pending, Amount::ZERO);
        // The flattened `WalletApi::balance` must stay consistent with the breakdown.
        assert_eq!(wallet.balance(), balance.trusted_spendable());

        Ok(())
    }

    #[test]
    fn list_wallet_addresses_covers_both_keychains() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        assert!(
            wallet.list_wallet_addresses().is_empty(),
            "nothing revealed yet"
        );

        let external = wallet.get_new_address()?;
        let internal = wallet.get_change_address()?;

        let addresses = wallet.list_wallet_addresses();
        assert!(
            addresses
                .iter()
                .any(|info| info.address == external.address),
            "missing external address"
        );
        assert!(
            addresses
                .iter()
                .any(|info| info.address == internal.address),
            "missing change address"
        );
        assert_eq!(addresses.len(), 2, "one per keychain so far: {addresses:?}");

        // Revealing more must extend the list rather than replace it.
        let another = wallet.get_new_address()?;
        let addresses = wallet.list_wallet_addresses();
        assert_eq!(addresses.len(), 3);
        assert!(addresses.iter().any(|info| info.address == another.address));

        Ok(())
    }

    #[tokio::test]
    async fn send_to_address_builds_a_fully_signed_tx() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;

        let to_address = "tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz"
            .parse::<Address<_>>()?
            .assume_checked();
        let to_spend = Amount::from_sat(100_000);

        let tx = wallet.send_to_address(&to_address, to_spend, FeeRate::from_sat_per_kwu(250))?;

        assert!(
            tx.input.iter().all(|input| !input.witness.is_empty()),
            "extract_tx must only succeed on a fully signed tx"
        );
        assert!(
            tx.output
                .iter()
                .any(|output| output.script_pubkey == to_address.script_pubkey()
                    && output.value == to_spend),
            "the payment output must be present with the requested amount"
        );

        Ok(())
    }

    #[tokio::test]
    async fn send_to_address_rejects_an_unaffordable_payment() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;

        let to_address = "tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz"
            .parse::<Address<_>>()?
            .assume_checked();
        // Nothing synced, so there is nothing to spend.
        let result = wallet.send_to_address(
            &to_address,
            Amount::from_sat(100_000),
            FeeRate::from_sat_per_kwu(250),
        );
        assert!(result.is_err(), "spending from an empty wallet must fail");

        Ok(())
    }

    /// Re-keying requires proof of the current password, so a caller who cannot present it must
    /// not be able to rotate the key and lock the owner out.
    #[test]
    fn change_password_refuses_a_wrong_old_password() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;

        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let seed = wallet.get_seed_phrase(&test_password())?;

        let attacker: Password = "Attacker#9".parse()?;
        let Err(err) = wallet.change_password(&attacker, &attacker) else {
            panic!("re-keying without the current password must fail");
        };
        assert!(
            matches!(err, WalletErrorKind::InvalidPassword),
            "unexpected error: {err:?}"
        );
        assert!(
            wallet.check_password(&test_password())?,
            "the original password must still be the one in force"
        );
        assert!(
            !wallet.check_password(&attacker)?,
            "the rejected password must not have taken effect"
        );
        drop(wallet);

        // ...and that survives a reload, i.e. nothing reached disk.
        let reloaded =
            BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &test_password())?;
        assert_eq!(reloaded.get_seed_phrase(&test_password())?, seed);

        Ok(())
    }

    /// Replacing one password with another happens in a single authenticated step.
    #[test]
    fn change_password_replaces_the_password_in_one_step() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;

        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let seed = wallet.get_seed_phrase(&test_password())?;

        let fresh: Password = "Fresh#2024".parse()?;
        wallet.change_password(&test_password(), &fresh)?;

        assert!(wallet.check_password(&fresh)?);
        assert!(
            !wallet.check_password(&test_password())?,
            "old password must stop verifying"
        );
        drop(wallet);

        let reloaded = BMPWallet::load_wallet(mem_storage.store, Network::Regtest, &fresh)?;
        assert_eq!(reloaded.get_seed_phrase(&fresh)?, seed);

        Ok(())
    }

    fn txid_set(wallet: &BMPWallet) -> BTreeSet<Txid> {
        wallet.transactions().map(|t| t.tx_node.txid).collect()
    }

    /// Sends three chained payments (each spends the previous one's change).
    async fn spend_chain(wallet: &mut BMPWallet) -> anyhow::Result<[Transaction; 3]> {
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        let parent = wallet.send_to_address(&payee(), Amount::from_sat(60_000_000), FEE_RATE)?;
        let child = wallet.send_to_address(&payee(), Amount::from_sat(10_000_000), FEE_RATE)?;
        let grandchild = wallet.send_to_address(&payee(), Amount::from_sat(5_000_000), FEE_RATE)?;
        for (p, c) in [(&parent, &child), (&child, &grandchild)] {
            assert!(
                c.input
                    .iter()
                    .any(|i| i.previous_output.txid == p.compute_txid())
            );
        }
        Ok([parent, child, grandchild])
    }

    #[tokio::test]
    async fn abandon_transaction_takes_unconfirmed_descendants_and_releases_inputs()
    -> anyhow::Result<()> {
        // From the middle: the parent stays until it is abandoned itself.
        let (mem_storage, mut wallet, [p, c, g]) = chain_wallet().await?;

        let abandoned = wallet.abandon_transaction(c)?;
        assert_eq!(
            abandoned.into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from([c, g])
        );
        assert!(txid_set(&wallet).contains(&p));
        assert_ne!(wallet.balance(), Amount::ONE_BTC);

        assert_eq!(wallet.abandon_transaction(p)?, vec![p]);
        assert_gone(&wallet, &[p, c, g]);
        assert_eq!(wallet.balance(), Amount::ONE_BTC);
        assert_eq!(wallet.abandon_transaction(p)?, Vec::<Txid>::new());

        let wallet = reload(&mem_storage, wallet)?;
        assert_gone(&wallet, &[p, c, g]);
        assert_eq!(wallet.balance(), Amount::ONE_BTC);

        // From the root: the whole chain goes at once.
        let (mem_storage, mut wallet, chain) = chain_wallet().await?;
        let abandoned = wallet.abandon_transaction(chain[0])?;
        assert_eq!(
            abandoned.into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from(chain)
        );
        let wallet = reload(&mem_storage, wallet)?;
        assert_gone(&wallet, &chain);
        assert_eq!(wallet.balance(), Amount::ONE_BTC);
        Ok(())
    }

    #[tokio::test]
    async fn abandon_transaction_rejects_unknown_txid() -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        let unknown = Txid::from_byte_array([7; 32]);
        assert!(matches!(
            wallet.abandon_transaction(unknown),
            Err(WalletErrorKind::TransactionNotFound(id)) if id == unknown
        ));
        Ok(())
    }

    #[tokio::test]
    async fn abandon_transaction_refuses_a_confirmed_chain_and_changes_nothing()
    -> anyhow::Result<()> {
        let (_mem_storage, mut wallet, [parent, child, _]) = imported_chain().await?;
        let (parent_txid, child_txid) = (parent.compute_txid(), child.compute_txid());
        wallet
            .sync_all(&MockedBDKElectrumWithConfirmedTx { tx: child })
            .await?;

        let before = txid_set(&wallet);
        for id in [parent_txid, child_txid] {
            assert!(matches!(
                wallet.abandon_transaction(id),
                Err(WalletErrorKind::TransactionConfirmed(_))
            ));
        }
        assert_eq!(txid_set(&wallet), before);
        Ok(())
    }

    #[tokio::test]
    async fn abandoned_transaction_becomes_canonical_again_when_it_confirms() -> anyhow::Result<()>
    {
        let (mem_storage, mut wallet) = funded_wallet().await?;
        let a = wallet.send_to_address(&payee(), Amount::from_sat(60_000_000), FEE_RATE)?;
        let a_id = a.compute_txid();

        assert_eq!(wallet.abandon_transaction(a_id)?, vec![a_id]);
        assert_gone(&wallet, &[a_id]);
        assert!(matches!(
            wallet.transactions_to_broadcast(a_id),
            Err(WalletErrorKind::TransactionNotPending(_))
        ));

        // The released inputs are spent again before `a` confirms.
        let b = wallet.send_to_address(&payee(), Amount::from_sat(50_000_000), FEE_RATE)?;
        let b_id = b.compute_txid();
        assert!(
            a.input.iter().all(|i| b
                .input
                .iter()
                .any(|j| j.previous_output == i.previous_output)),
            "the replacement must spend the released inputs"
        );
        let expected_balance =
            a.output.iter().map(|o| o.value).sum::<Amount>() - Amount::from_sat(60_000_000);

        wallet
            .sync_all(&MockedBDKElectrumWithConfirmedTx { tx: a })
            .await?;
        let check = |w: &BMPWallet| {
            let listed = w.list_transactions();
            let a = listed
                .iter()
                .find(|t| t.tx_id == a_id)
                .expect("listed again");
            assert!(a.block_height.is_some());
            assert!(listed.iter().all(|t| t.tx_id != b_id));
            assert_eq!(w.balance(), expected_balance);
        };
        check(&wallet);
        check(&reload(&mem_storage, wallet)?);
        Ok(())
    }

    const FEE_RATE: FeeRate = FeeRate::from_sat_per_kwu(250);

    fn payee() -> Address {
        "tb1pyfv094rr0vk28lf8v9yx3veaacdzg26ztqk4ga84zucqqhafnn5q9my9rz"
            .parse::<Address<_>>()
            .unwrap()
            .assume_checked()
    }

    fn assert_gone(wallet: &BMPWallet, ids: &[Txid]) {
        let live = txid_set(wallet);
        assert!(ids.iter().all(|id| !live.contains(id)));
    }

    /// Moves the chain of `wallet` off genesis and saves it, as its first sync does. Reloaded, a
    /// wallet still at genesis is taken for a restore whose recovery has not run, and hands out
    /// no address.
    fn synced_once(wallet: &mut BMPWallet) -> anyhow::Result<()> {
        insert_checkpoint(
            wallet,
            BlockId {
                height: 1,
                hash: BlockHash::all_zeros(),
            },
        );
        wallet.persist()?;
        Ok(())
    }

    /// Drops `wallet` and loads it again from the same database.
    fn reload(mem_storage: &MemDbHandle, wallet: BMPWallet) -> anyhow::Result<BMPWallet> {
        drop(wallet);
        Ok(BMPWallet::load_wallet(
            mem_storage.store.clone(),
            Network::Regtest,
            &test_password(),
        )?)
    }

    async fn funded_wallet() -> anyhow::Result<(MemDbHandle, BMPWallet)> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        Ok((mem_storage, wallet))
    }

    /// An unfunded wallet holding an unconfirmed parent, child and grandchild.
    async fn chain_wallet() -> anyhow::Result<(MemDbHandle, BMPWallet, [Txid; 3])> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        let chain = spend_chain(&mut wallet).await?.map(|t| t.compute_txid());
        Ok((mem_storage, wallet, chain))
    }

    /// A wallet whose imported key holds 1 BTC, next to the HD wallet's own 1 BTC.
    async fn wallet_with_imported_key() -> anyhow::Result<(MemDbHandle, BMPWallet)> {
        let mut mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(
            mem_storage.store.clone(),
            &test_password(),
            Network::Regtest,
        )?;
        wallet.import_private_key(new_private_key(), None)?;
        let key = wallet.imported_keys()[0].clone();
        mem_storage.anchor_imported_key(&key)?;
        wallet.sync_all(&MockedBDKElectrum {}).await?;
        Ok((mem_storage, wallet))
    }

    /// The imported coin is spent by a parent; its descendants are paid from the HD wallet.
    async fn imported_chain() -> anyhow::Result<(MemDbHandle, BMPWallet, [Transaction; 3])> {
        let (mem_storage, mut wallet) = wallet_with_imported_key().await?;
        let parent = wallet.send_to_address(&payee(), Amount::from_sat(60_000_000), FEE_RATE)?;
        let child = wallet.send_to_address(&payee(), Amount::from_sat(101_000_000), FEE_RATE)?;
        let grandchild =
            wallet.send_to_address(&payee(), Amount::from_sat(10_000_000), FEE_RATE)?;
        for (p, c) in [(&parent, &child), (&child, &grandchild)] {
            assert!(
                c.input
                    .iter()
                    .any(|i| i.previous_output.txid == p.compute_txid())
            );
        }
        Ok((mem_storage, wallet, [parent, child, grandchild]))
    }

    /// The imported coin is spent with no change, so only the imported graph holds the tx.
    async fn imported_only_spend() -> anyhow::Result<(MemDbHandle, BMPWallet, Txid)> {
        let (mem_storage, mut wallet) = wallet_with_imported_key().await?;
        // Leaves less than dust, so there is no change output.
        let tx = wallet.send_to_address(&payee(), Amount::from_sat(99_999_600), FEE_RATE)?;
        assert_eq!(tx.output.len(), 1, "expected no change output");
        Ok((mem_storage, wallet, tx.compute_txid()))
    }

    fn imported_amounts(wallet: &BMPWallet) -> Vec<Amount> {
        wallet
            .list_utxos()
            .iter()
            .filter(|u| u.imported)
            .map(|u| u.amount)
            .collect()
    }

    #[tokio::test]
    async fn abandoning_an_imported_parent_evicts_its_hd_descendants_and_survives_reload()
    -> anyhow::Result<()> {
        let (mem_storage, mut wallet, txs) = imported_chain().await?;
        let chain = txs.map(|t| t.compute_txid());

        assert!(
            imported_amounts(&wallet).is_empty(),
            "imported coin is spent"
        );

        let abandoned = wallet.abandon_transaction(chain[0])?;
        assert_eq!(
            abandoned.into_iter().collect::<BTreeSet<_>>(),
            BTreeSet::from(chain)
        );
        assert_gone(&wallet, &chain);
        assert_eq!(imported_amounts(&wallet), vec![Amount::ONE_BTC]);

        let wallet = reload(&mem_storage, wallet)?;
        assert_gone(&wallet, &chain);
        assert_eq!(imported_amounts(&wallet), vec![Amount::ONE_BTC]);
        Ok(())
    }

    #[tokio::test]
    async fn abandoning_an_imported_only_spend_releases_the_imported_funds() -> anyhow::Result<()> {
        let (mem_storage, mut wallet, txid) = imported_only_spend().await?;
        assert_eq!(imported_amounts(&wallet), Vec::<Amount>::new());

        assert_eq!(wallet.abandon_transaction(txid)?, vec![txid]);
        assert_eq!(imported_amounts(&wallet), vec![Amount::ONE_BTC]);

        let wallet = reload(&mem_storage, wallet)?;
        assert_eq!(imported_amounts(&wallet), vec![Amount::ONE_BTC]);
        Ok(())
    }

    #[tokio::test]
    async fn a_conflicted_tx_is_forgotten_as_abandoned_and_a_confirmed_one_is_refused()
    -> anyhow::Result<()> {
        // The protocol's form of an abandon (ADR-0006 A4): an unknown txid and a repeat change
        // nothing, a tx the wallet sees confirmed is refused.
        let (mem_storage, mut wallet, txid) = imported_only_spend().await?;
        // Evicted from the mempool, the tx needs no winner to stop being pending.
        let winner = bdk_wallet::test_utils::new_tx(0);
        wallet.forget_conflicted_tx(Txid::from_byte_array([7; 32]), &winner)?;
        assert_eq!(imported_amounts(&wallet), Vec::<Amount>::new());
        wallet.forget_conflicted_tx(txid, &winner)?;
        wallet.forget_conflicted_tx(txid, &winner)?;
        assert_eq!(imported_amounts(&wallet), vec![Amount::ONE_BTC]);
        let wallet = reload(&mem_storage, wallet)?;
        assert_eq!(imported_amounts(&wallet), vec![Amount::ONE_BTC]);

        let (_mem_storage, mut wallet, [_, child, _]) = imported_chain().await?;
        let child_txid = child.compute_txid();
        wallet
            .sync_all(&MockedBDKElectrumWithConfirmedTx { tx: child })
            .await?;
        assert!(matches!(
            wallet.forget_conflicted_tx(child_txid, &winner),
            Err(WalletErrorKind::TransactionConfirmed(id)) if id == child_txid
        ));
        Ok(())
    }

    #[test]
    fn a_bare_wallet_forgets_a_conflicted_tx_and_refuses_a_confirmed_one() -> anyhow::Result<()> {
        let (mut wallet, funding) = bdk_wallet::test_utils::get_funded_wallet_single(
            "tr(cPZzKuNmpuUjD1e8jUU4PVzy2b5LngbSip8mBsxf4e7rSFZVb4Uh)",
        );
        let coins = |wallet: &bdk_wallet::Wallet| {
            wallet
                .list_unspent()
                .map(|utxo| utxo.outpoint)
                .collect::<BTreeSet<_>>()
        };
        let before = coins(&wallet);
        let mut builder = wallet.build_tx();
        builder.add_recipient(payee().script_pubkey(), Amount::from_sat(10_000));
        let mut psbt = builder.finish()?;
        assert!(wallet.sign(&mut psbt, SignOptions::default())?);
        let spend = psbt.extract_tx()?;
        wallet.apply_unconfirmed_txs([(spend.clone(), 100)]);
        assert_ne!(coins(&wallet), before, "the spend is pending");

        let winner = bdk_wallet::test_utils::new_tx(0);
        wallet.forget_conflicted_tx(Txid::from_byte_array([7; 32]), &winner)?;
        wallet.forget_conflicted_tx(spend.compute_txid(), &winner)?;
        assert_eq!(coins(&wallet), before, "the spent coin is back");
        assert!(matches!(
            wallet.forget_conflicted_tx(funding, &winner),
            Err(WalletErrorKind::TransactionConfirmed(id)) if id == funding
        ));
        Ok(())
    }

    #[test]
    fn a_spend_left_in_a_block_that_a_reorg_replaced_is_forgotten_by_the_tx_that_beat_it()
    -> anyhow::Result<()> {
        // ADR-0006 A4 after a reorg: `bdk_chain` keeps a tx whose only block left the best chain
        // canonical, as unconfirmed, whatever its eviction, until a conflicting tx is. Here the
        // spend, of a wallet coin and a foreign one, confirmed in a block that a reorg replaced,
        // and a tx of the foreign coin alone, none of the wallet's, beat it.
        use bdk_wallet::bitcoin::{TxIn, TxOut};
        use bdk_wallet::chain::{ChainPosition, ConfirmationBlockTime};
        use bdk_wallet::test_utils::{insert_anchor, insert_checkpoint, insert_tx, new_tx};
        let (mut wallet, funding) = bdk_wallet::test_utils::get_funded_wallet_single(
            "tr(cPZzKuNmpuUjD1e8jUU4PVzy2b5LngbSip8mBsxf4e7rSFZVb4Uh)",
        );
        let coins = |wallet: &bdk_wallet::Wallet| {
            wallet
                .list_unspent()
                .map(|utxo| utxo.outpoint)
                .collect::<BTreeSet<_>>()
        };
        let before = coins(&wallet);
        let input = |previous_output| TxIn {
            previous_output,
            ..TxIn::default()
        };
        let pay = |sats| TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: payee().script_pubkey(),
        };
        let foreign = OutPoint::new(Txid::from_byte_array([9; 32]), 0);
        let spend = Transaction {
            input: vec![input(OutPoint::new(funding, 0)), input(foreign)],
            output: vec![pay(60_000)],
            ..new_tx(0)
        };
        let spend_txid = spend.compute_txid();
        let winner = Transaction {
            input: vec![input(foreign)],
            output: vec![pay(9_000)],
            ..new_tx(0)
        };
        let unrelated = Transaction {
            input: vec![input(OutPoint::new(Txid::from_byte_array([8; 32]), 0))],
            output: vec![pay(1_000)],
            ..new_tx(0)
        };
        let block = |n: u8| BlockId {
            height: 2001,
            hash: BlockHash::from_byte_array([n; 32]),
        };
        let confirm_in = |wallet: &mut bdk_wallet::Wallet, n| {
            insert_checkpoint(wallet, block(n));
            insert_anchor(
                wallet,
                spend_txid,
                ConfirmationBlockTime {
                    block_id: block(n),
                    confirmation_time: 300,
                },
            );
        };
        let position =
            |wallet: &bdk_wallet::Wallet| wallet.get_tx(spend_txid).map(|t| t.chain_position);
        insert_tx(&mut wallet, spend.clone());
        confirm_in(&mut wallet, 1);
        assert!(matches!(
            position(&wallet),
            Some(ChainPosition::Confirmed { .. })
        ));
        insert_checkpoint(&mut wallet, block(2));
        assert!(matches!(
            position(&wallet),
            Some(ChainPosition::Unconfirmed { .. })
        ));
        assert_ne!(coins(&wallet), before, "the reorged spend is pending");

        assert!(matches!(
            wallet.forget_conflicted_tx(spend_txid, &unrelated),
            Err(WalletErrorKind::NoConflict(id)) if id == spend_txid
        ));
        assert_ne!(
            coins(&wallet),
            before,
            "not displaced by a tx it does not conflict with"
        );
        wallet.forget_conflicted_tx(spend_txid, &winner)?;
        assert_eq!(position(&wallet), None);
        assert_eq!(coins(&wallet), before, "the spent coin is back");
        assert!(
            wallet
                .transactions()
                .all(|t| t.tx_node.txid != winner.compute_txid()),
            "the winner is none of the wallet's txs"
        );

        // A later reorg onto a block with the spend: canonical again from its block.
        confirm_in(&mut wallet, 3);
        assert!(matches!(
            position(&wallet),
            Some(ChainPosition::Confirmed { .. })
        ));
        assert_ne!(coins(&wallet), before);
        Ok(())
    }

    #[tokio::test]
    async fn abandon_handles_a_last_seen_in_the_future() -> anyhow::Result<()> {
        let (_mem_storage, mut wallet) = funded_wallet().await?;
        let tx = wallet.send_to_address(&payee(), Amount::from_sat(60_000_000), FEE_RATE)?;
        let txid = tx.compute_txid();
        let last_seen = std::time::UNIX_EPOCH.elapsed()?.as_secs() + 86_400;
        wallet
            .sync_all(&MockedBDKElectrumWithSeenTx { tx, last_seen })
            .await?;

        assert_eq!(wallet.abandon_transaction(txid)?, vec![txid]);
        assert_gone(&wallet, &[txid]);
        assert_eq!(wallet.abandon_transaction(txid)?, Vec::<Txid>::new());
        Ok(())
    }

    /// The wallet's coins, by outpoint.
    fn coins(wallet: &BMPWallet) -> Vec<OutPoint> {
        wallet
            .list_utxos()
            .iter()
            .map(|u| OutPoint::new(u.tx_id, u.vout))
            .collect()
    }

    /// Records a tx that spends `inputs` and pays 1,000 sat to a new address of `wallet`, as a
    /// trade tx or a CPFP child is recorded once handed out for broadcast.
    fn record_spend_of(wallet: &mut BMPWallet, inputs: &[OutPoint]) -> anyhow::Result<Txid> {
        let to = wallet.get_new_address()?.address;
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: inputs
                .iter()
                .map(|previous_output| bdk_wallet::bitcoin::TxIn {
                    previous_output: *previous_output,
                    ..Default::default()
                })
                .collect(),
            output: vec![bdk_wallet::bitcoin::TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: to.script_pubkey(),
            }],
        };
        wallet.record_unconfirmed_tx(&tx)?;
        Ok(tx.compute_txid())
    }

    fn assert_held(result: &Result<Vec<Txid>, WalletErrorKind>, by: Txid) {
        assert!(
            matches!(result, Err(WalletErrorKind::TransactionHeldByTrade(id)) if *id == by),
            "{result:?}"
        );
    }

    /// INV-0005-16 (RW-07): a tx that spends a coin a trade holds is not abandoned, whether the
    /// coin is reserved (the Redirect reserve) or only locked (a deposit input at HEAD), and the
    /// wallet and its database stay as they were.
    #[tokio::test]
    async fn abandon_refuses_a_tx_that_spends_a_coin_a_trade_holds_and_changes_nothing()
    -> anyhow::Result<()> {
        for reserved in [true, false] {
            let (mem_storage, mut wallet) = funded_wallet().await?;
            let [coin] = coins(&wallet)[..] else {
                panic!("one funded coin");
            };
            if reserved {
                wallet.reserve_utxos("trade", &[coin])?;
            } else {
                wallet.lock_utxo(coin)?;
            }
            let txid = record_spend_of(&mut wallet, &[coin])?;
            let before = txid_set(&wallet);
            assert!(before.contains(&txid));

            assert_held(&wallet.abandon_transaction(txid), txid);
            assert_eq!(txid_set(&wallet), before, "reserved: {reserved}");
            let wallet = reload(&mem_storage, wallet)?;
            assert_eq!(txid_set(&wallet), before, "reserved: {reserved}, reloaded");
        }
        Ok(())
    }

    /// INV-0005-16: the guard holds only while a trade holds the coin. Once the trade released
    /// its reservation or its lock (RW-02 for a dropped deposit, the daemon's start for a stray
    /// lock), the tx is abandoned like any other.
    #[tokio::test]
    async fn abandon_takes_a_tx_whose_coin_the_trade_released() -> anyhow::Result<()> {
        for reserved in [true, false] {
            let (_mem_storage, mut wallet) = funded_wallet().await?;
            let [coin] = coins(&wallet)[..] else {
                panic!("one funded coin");
            };
            if reserved {
                wallet.reserve_utxos("trade", &[coin])?;
            } else {
                wallet.lock_utxo(coin)?;
            }
            let txid = record_spend_of(&mut wallet, &[coin])?;
            assert_held(&wallet.abandon_transaction(txid), txid);
            if reserved {
                assert_eq!(wallet.release_utxos("trade")?, vec![coin]);
            } else {
                wallet.unlock_utxo(coin)?;
            }
            assert_eq!(
                wallet.abandon_transaction(txid)?,
                vec![txid],
                "reserved: {reserved}"
            );
            assert_gone(&wallet, &[txid]);
        }
        Ok(())
    }

    /// INV-0005-16: a CPFP child pays from a locked coin, so it is refused, and so is the
    /// payment it spends from, whose abandon would take the child along.
    #[tokio::test]
    async fn abandon_refuses_a_child_on_a_locked_coin_and_a_payment_with_such_a_descendant()
    -> anyhow::Result<()> {
        let (_mem_storage, mut wallet) = wallet_with_imported_key().await?;
        let [locked, _] = coins(&wallet)[..] else {
            panic!("two funded coins");
        };
        wallet.lock_utxo(locked)?;
        let payment = wallet.send_to_address(&payee(), Amount::from_sat(10_000), FEE_RATE)?;
        let payment = payment.compute_txid();
        let change = coins(&wallet)
            .into_iter()
            .find(|coin| coin.txid == payment)
            .expect("the payment's change");
        let child = record_spend_of(&mut wallet, &[change, locked])?;
        let before = txid_set(&wallet);

        assert_held(&wallet.abandon_transaction(child), child);
        assert_held(&wallet.abandon_transaction(payment), child);
        assert_eq!(txid_set(&wallet), before);
        Ok(())
    }

    /// The guard looks at the inputs only: a payment with its descendants abandons as before
    /// next to a held coin it does not spend, and so does a tx that spends no coin of the
    /// wallet, such as a closing tx that spends only the escrow output. That narrowness is the
    /// documented one (ADR-0005 D8): the outbox, not the wallet, keeps resubmitting such a tx.
    #[tokio::test]
    async fn abandon_still_takes_a_payment_next_to_a_held_coin_and_an_escrow_only_spend()
    -> anyhow::Result<()> {
        let (_mem_storage, mut wallet) = wallet_with_imported_key().await?;
        let [held, _] = coins(&wallet)[..] else {
            panic!("two funded coins");
        };
        wallet.reserve_utxos("trade", &[held])?;
        let payment = wallet.send_to_address(&payee(), Amount::from_sat(10_000), FEE_RATE)?;
        let payment = payment.compute_txid();
        let change = coins(&wallet)
            .into_iter()
            .find(|coin| coin.txid == payment)
            .expect("the payment's change");
        let child = record_spend_of(&mut wallet, &[change])?;
        let abandoned: BTreeSet<_> = wallet.abandon_transaction(payment)?.into_iter().collect();
        assert_eq!(abandoned, BTreeSet::from([payment, child]));
        assert_gone(&wallet, &[payment, child]);

        let escrow = OutPoint::new(Txid::from_byte_array([9; 32]), 0);
        let closing = record_spend_of(&mut wallet, &[escrow])?;
        assert_eq!(wallet.abandon_transaction(closing)?, vec![closing]);
        assert_gone(&wallet, &[closing]);
        Ok(())
    }

    /// A tx recorded again after an abandon is pending again, even with a `last_seen` that the
    /// eviction did not pass (RW-07): a refused payment that is retried unchanged, or recorded
    /// again because its eviction could not be saved, must not stay evicted while it is sent.
    #[tokio::test]
    async fn a_tx_recorded_again_after_its_abandon_is_pending_again() -> anyhow::Result<()> {
        let (mem_storage, mut wallet) = funded_wallet().await?;
        let tx = wallet.send_to_address(&payee(), Amount::from_sat(60_000_000), FEE_RATE)?;
        let txid = tx.compute_txid();
        // A last_seen ahead of the clock makes the eviction later than any stamp of now.
        let last_seen = std::time::UNIX_EPOCH.elapsed()?.as_secs() + 86_400;
        wallet
            .sync_all(&MockedBDKElectrumWithSeenTx {
                tx: tx.clone(),
                last_seen,
            })
            .await?;
        assert_eq!(wallet.abandon_transaction(txid)?, vec![txid]);
        assert_gone(&wallet, &[txid]);

        wallet.record_unconfirmed_tx(&tx)?;
        assert!(txid_set(&wallet).contains(&txid));
        assert!(
            !coins(&wallet).contains(&tx.input[0].previous_output),
            "its input is spent again"
        );
        let wallet = reload(&mem_storage, wallet)?;
        assert!(txid_set(&wallet).contains(&txid), "reloaded");
        Ok(())
    }

    #[tokio::test]
    async fn transactions_to_broadcast_orders_ancestors_first_and_skips_confirmed()
    -> anyhow::Result<()> {
        let mem_storage = MemDbHandle::new()?;
        let mut wallet = BMPWallet::new(mem_storage.store, &test_password(), Network::Regtest)?;
        let [parent, child, grandchild] = spend_chain(&mut wallet).await?;
        let ids = [
            parent.compute_txid(),
            child.compute_txid(),
            grandchild.compute_txid(),
        ];
        let ordered = |w: &BMPWallet, t| -> Vec<Txid> {
            w.transactions_to_broadcast(t)
                .unwrap()
                .iter()
                .map(Transaction::compute_txid)
                .collect()
        };

        assert_eq!(ordered(&wallet, ids[2]), ids.to_vec());
        assert_eq!(ordered(&wallet, ids[0]), vec![ids[0]]);
        assert!(matches!(
            wallet.transactions_to_broadcast(Txid::from_byte_array([7; 32])),
            Err(WalletErrorKind::TransactionNotFound(_))
        ));

        wallet
            .sync_all(&MockedBDKElectrumWithConfirmedTx { tx: parent })
            .await?;
        assert_eq!(ordered(&wallet, ids[2]), vec![ids[1], ids[2]]);
        assert!(matches!(
            wallet.transactions_to_broadcast(ids[0]),
            Err(WalletErrorKind::TransactionConfirmed(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn abandon_retry_after_a_failed_save_reports_nothing_but_persists() -> anyhow::Result<()>
    {
        let (mem_storage, mut wallet, txid) = imported_only_spend().await?;
        let key = wallet.imported_keys()[0].clone();

        let blocker = mem_storage.block_imported_db(&key)?;
        assert!(wallet.abandon_transaction(txid).is_err());
        assert_eq!(
            imported_amounts(&wallet),
            vec![Amount::ONE_BTC],
            "evicted in memory despite the failed save"
        );
        drop(blocker);

        assert_eq!(wallet.abandon_transaction(txid)?, Vec::<Txid>::new());
        let wallet = reload(&mem_storage, wallet)?;
        assert_eq!(imported_amounts(&wallet), vec![Amount::ONE_BTC]);
        Ok(())
    }
}
