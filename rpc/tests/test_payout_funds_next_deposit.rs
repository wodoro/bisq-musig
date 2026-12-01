//! An earlier trade's payout, held by a key the wallet imported, funds the next trade's half
//! deposit. The protocol redacts the taproot fields of the half-deposit PSBT before it leaves
//! the wallet (`protocol::psbt::Redact`), so the wallet must sign the imported input from its
//! own key. Unlike the wallet's unit test, this goes through the protocol's real builder and
//! redaction. The same wallet also shows that a CPFP child never takes such an imported coin.

use std::sync::Arc;

use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::secp256k1::{Message, Secp256k1};
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache};
use bdk_wallet::bitcoin::{
    Amount, BlockHash, FeeRate, Network, OutPoint, Transaction, TxIn, TxOut, Txid, XOnlyPublicKey,
    absolute, taproot, transaction,
};
use bdk_wallet::chain::{BlockId, ConfirmationBlockTime, TxUpdate};
use bdk_wallet::miniscript::Descriptor;
use bdk_wallet::miniscript::descriptor::TapTree;
use bdk_wallet::{KeychainKind, PersistedWallet, Update};
use musig2::secp::Scalar;
use protocol::transaction::DepositTxBuilder;
use wallet::bmp_wallet::{BMPWallet, WalletApi as _};
use wallet::chain_data_source::ChainDataSource;
use wallet::cpfp::{CpfpError, CpfpFunding, CpfpRequest};
use wallet::error::{ChainDataSourceError, WalletErrorKind};
use wallet::password::Password;
use wallet::persisted::{BMPWalletPersister, DBStorage};
use wallet::protocol_wallet_api::ProtocolWalletApi as _;

const PASSWORD: &str = "S3cret!!";

/// Confirms 1 BTC to the first external script of every wallet in block 1.
struct FundsEveryWallet;

impl ChainDataSource for FundsEveryWallet {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the ChainDataSource trait requires an async method"
    )]
    async fn sync(
        &self,
        wallets: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> Result<(), ChainDataSourceError> {
        let block = BlockId {
            height: 1,
            hash: BlockHash::from_byte_array([1; 32]),
        };
        for (wallet, vout) in wallets.into_iter().zip(0..) {
            let tx = Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::new(Txid::all_zeros(), vout),
                    ..TxIn::default()
                }],
                output: vec![TxOut {
                    value: Amount::ONE_BTC,
                    script_pubkey: wallet
                        .peek_address(KeychainKind::External, 0)
                        .script_pubkey(),
                }],
            };
            let mut tx_update = TxUpdate::default();
            tx_update.anchors.insert((
                ConfirmationBlockTime {
                    block_id: block,
                    confirmation_time: 1,
                },
                tx.compute_txid(),
            ));
            tx_update.txs.push(Arc::new(tx));
            let chain = Some(wallet.latest_checkpoint().insert(block));
            wallet.apply_update(Update {
                tx_update,
                chain,
                ..Update::default()
            })?;
        }
        Ok(())
    }
}

fn scalar(byte: u8) -> Scalar {
    Scalar::from_slice(&[byte; 32]).unwrap()
}

fn xonly(secret: Scalar) -> XOnlyPublicKey {
    XOnlyPublicKey::from_slice(&secret.base_point_mul().serialize_xonly()).unwrap()
}

/// The single-leaf tap tree of a deposit payout, `and_v(v:pk(a),pk(b))`.
fn payout_tap_tree() -> TapTree<XOnlyPublicKey> {
    let (a, b) = (xonly(scalar(8)), xonly(scalar(9)));
    let Descriptor::Tr(tr) = format!("tr({a},and_v(v:pk({a}),pk({b})))")
        .parse::<Descriptor<XOnlyPublicKey>>()
        .unwrap()
    else {
        unreachable!()
    };
    tr.tap_tree().clone().unwrap()
}

async fn half_deposit_of_an_imported_payout_signs(
    tap_tree: Option<TapTree<XOnlyPublicKey>>,
) -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let password: Password = PASSWORD.parse()?;
    let mut wallet = BMPWallet::new(
        DBStorage::File(dir.path().to_owned()),
        &password,
        Network::Regtest,
    )?;
    wallet.import_private_key(scalar(7), tap_tree)?;
    wallet.sync_all(&FundsEveryWallet).await?;
    assert_eq!(wallet.imported_balance().confirmed, Amount::ONE_BTC);

    let mut builder = DepositTxBuilder::default();
    builder
        .set_buyers_security_deposit(Amount::from_btc(0.5)?)
        .set_fee_rate(FeeRate::from_sat_per_vb_u32(2))
        .init_buyers_half_psbt(&mut wallet, None, &mut rand::rng())?;
    let mut psbt = builder.buyers_half_psbt()?.clone();

    let prevouts = psbt
        .inputs
        .iter()
        .map(|input| {
            input
                .witness_utxo
                .clone()
                .expect("every input has its prevout")
        })
        .collect::<Vec<_>>();
    let imported = wallet
        .list_utxos()
        .into_iter()
        .find(|utxo| utxo.imported)
        .expect("the payout is a coin of the wallet");
    let imported_index = psbt
        .unsigned_tx
        .input
        .iter()
        .position(|i| i.previous_output == OutPoint::new(imported.tx_id, imported.vout))
        .expect("the half deposit spends the payout");
    let input = &psbt.inputs[imported_index];
    assert!(
        input.tap_internal_key.is_none() && input.tap_merkle_root.is_none(),
        "the protocol redacts the half-deposit PSBT"
    );

    wallet.sign_selected_inputs(&mut psbt, &|_| true)?;

    let witness = psbt.inputs[imported_index]
        .final_script_witness
        .as_ref()
        .expect("the payout input is signed");
    assert_eq!(witness.len(), 1, "a key-path spend");
    let sig = taproot::Signature::from_slice(&witness[0])?;
    let sighash = SighashCache::new(&psbt.unsigned_tx).taproot_key_spend_signature_hash(
        imported_index,
        &Prevouts::All(&prevouts),
        sig.sighash_type,
    )?;
    let output_key =
        XOnlyPublicKey::from_slice(&prevouts[imported_index].script_pubkey.as_bytes()[2..])?;
    Secp256k1::verification_only().verify_schnorr(
        &sig.signature,
        &Message::from(sighash),
        &output_key,
    )?;
    Ok(())
}

#[tokio::test]
async fn redacted_half_deposit_psbt_of_an_imported_payout_still_signs() -> anyhow::Result<()> {
    half_deposit_of_an_imported_payout_signs(Some(payout_tap_tree())).await
}

#[tokio::test]
async fn redacted_half_deposit_psbt_of_a_key_path_payout_still_signs() -> anyhow::Result<()> {
    half_deposit_of_an_imported_payout_signs(None).await
}

#[tokio::test]
async fn a_cpfp_child_takes_only_unlocked_hd_coins_and_never_an_imported_one() -> anyhow::Result<()>
{
    // CPFP funding on the trade wallet itself: an imported payout key holds a confirmed 1 BTC next
    // to the HD wallet's 1 BTC. With the HD coin locked, as a trade's reserved inputs are, the
    // child has nothing to take: the imported coin is in another sub-wallet, out of selection.
    let dir = tempfile::tempdir()?;
    let password: Password = PASSWORD.parse()?;
    let mut wallet = BMPWallet::new(
        DBStorage::File(dir.path().to_owned()),
        &password,
        Network::Regtest,
    )?;
    wallet.import_private_key(scalar(7), None)?;
    wallet.sync_all(&FundsEveryWallet).await?;
    assert_eq!(wallet.imported_balance().confirmed, Amount::ONE_BTC);
    let hd_coin = wallet
        .list_utxos()
        .into_iter()
        .find(|utxo| !utxo.imported)
        .map(|utxo| OutPoint::new(utxo.tx_id, utxo.vout))
        .expect("the HD wallet's coin");

    // An unconfirmed parent with an anchor to the HD wallet, as a Warning Tx has.
    let anchor = wallet.new_address()?;
    let parent = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([2; 32]), 0),
            ..TxIn::default()
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: bdk_wallet::bitcoin::ScriptBuf::new_op_return([0; 32]),
            },
            TxOut {
                value: Amount::from_sat(330),
                script_pubkey: anchor.script_pubkey(),
            },
        ],
    };
    let request = CpfpRequest {
        parent: &parent,
        own_vout: 1,
        parent_fee: Amount::from_sat(250),
        target: FeeRate::from_sat_per_kwu(10_000),
        funding: CpfpFunding::WalletCoins,
        max_package_fee: Amount::MAX_MONEY,
        replaces: None,
    };

    wallet.lock_utxo(hd_coin)?;
    let refused = wallet
        .build_cpfp_child(&request)
        .expect_err("no unlocked HD coin");
    assert!(
        matches!(refused, WalletErrorKind::Cpfp(CpfpError::Unfunded { .. })),
        "{refused:?}"
    );

    wallet.unlock_utxo(hd_coin)?;
    let child = wallet.build_cpfp_child(&request)?;
    let spent: Vec<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(spent, [OutPoint::new(parent.compute_txid(), 1), hd_coin]);

    // The change address the child revealed is persisted: the wallet loaded again reveals the
    // next one for its next child, so no change script is handed out twice.
    let [change] = &child.output[..] else {
        anyhow::bail!("one change output: {:?}", child.output);
    };
    drop(wallet);
    let mut reloaded = BMPWallet::load_wallet(
        DBStorage::File(dir.path().to_owned()),
        Network::Regtest,
        &password,
    )?;
    let again = reloaded.build_cpfp_child(&request)?;
    let [next_change] = &again.output[..] else {
        anyhow::bail!("one change output: {:?}", again.output);
    };
    assert_ne!(next_change.script_pubkey, change.script_pubkey);
    Ok(())
}
