//! Two traders that run the setup of a trade against each other in memory. The `TradeModel`s are
//! called in the order the `Musig` handlers of `server.rs` call them, and messages pass through
//! the same proto conversions.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::Arc;

use bdk_electrum::electrum_client::ElectrumApi as _;
use bdk_wallet::bitcoin::constants::genesis_block;
use bdk_wallet::bitcoin::hashes::{Hash as _, sha256};
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    Address, Amount, BlockHash, FeeRate, Network, OutPoint, Psbt, ScriptBuf, TapSighash,
    Transaction, TxIn, TxOut, Witness, XOnlyPublicKey, absolute, relative,
};
use bdk_wallet::chain::{BlockId, CheckPoint, ConfirmationBlockTime, TxUpdate};
use bdk_wallet::miniscript::descriptor::TapTree;
use bdk_wallet::{KeychainKind, Update, Wallet, serde_json};
use musig2::secp::{Point, Scalar};
use protocol::multisig::{MultisigErrorKind, PointExt as _};
use protocol::receiver::Receiver;
use protocol::state::{ClosureType, TradeState};
use protocol::transaction::{
    ClaimTxBuilder, RedirectTxBuilder, TransactionErrorKind, TransactionExt as _, WarningTxBuilder,
    swap_tx_key_spend_sighash,
};
use testenv::TestEnv;
use wallet::protocol_wallet_api::ProtocolWalletApi;

use super::{ExchangedKeys, PeerWarningTxResponse, ProtocolErrorKind, Role, SigCtx, TradeModel};
use crate::pb::convert::{SentNonceShares, TryProtoInto};
use crate::pb::musigrpc::{
    CloseTradeRequest, CloseTradeResponse, DepositPsbt, NonceSharesMessage,
    PartialSignaturesMessage, SwapTxSignatureResponse,
};

type Result<T, E = anyhow::Error> = std::result::Result<T, E>;

//noinspection SpellCheckingInspection
const TPRV: &str = "tprv8ZgxMBicQKsPdDArR4xSAECuVxeX1jwwSXR4ApKbkYgZiziDc4LdBy2WvJeGDfUSE4UT4hHhb\
    gEwbdq8ajjUHiKDegkwrNU6V55CxcxonVN";
//noinspection SpellCheckingInspection
const RECEIVER_ADDRESS: &str = "bcrt1p88h9s6lq8jw3ehdlljp7sa85kwpp9lvyrl077twvjnackk4lxt0sffnlrk";
const FUNDS: Amount = Amount::from_sat(1_000_000);
pub(super) const TRADE_AMOUNT: Amount = Amount::from_sat(200_000);
pub(super) const SECURITY_DEPOSIT: Amount = Amount::from_sat(30_000);
pub(super) const FEE_RATE: FeeRate = FeeRate::from_sat_per_kwu(2_500);

/// A wallet holding one confirmed coin, which accepts key imports (`Wallet` itself panics).
pub(crate) struct TestWallet {
    wallet: Wallet,
    pub(super) imported_keys: Vec<Scalar>,
}

impl TestWallet {
    pub(crate) fn funded(keychain: u32) -> Self {
        Self::with_coin(keychain, |script_pubkey| {
            let funding_tx = Transaction {
                version: Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![],
                output: vec![TxOut {
                    value: FUNDS,
                    script_pubkey,
                }],
            };
            let block = BlockId {
                height: 100,
                hash: BlockHash::all_zeros(),
            };
            Ok((funding_tx, block))
        })
        .expect("funding update should apply")
    }

    /// Like [`Self::funded`], but `env` pays and confirms the coin, so the trade's txs are valid
    /// on its chain.
    fn funded_on_chain(env: &mut TestEnv, keychain: u32) -> Result<Self> {
        Self::with_coin(keychain, |script_pubkey| {
            let address = Address::from_script(&script_pubkey, Network::Regtest)?;
            let txid = env.fund_address(&address, FUNDS)?;
            let hash = env.mine_block()?;
            let height = u32::try_from(env.block_count()?)?;
            let funding_tx = env.electrum_client().transaction_get(&txid)?;
            Ok((funding_tx, BlockId { height, hash }))
        })
    }

    /// A wallet of `keychain` whose first address is paid by the tx `confirm` returns, confirmed
    /// in the block it returns.
    fn with_coin(
        keychain: u32,
        confirm: impl FnOnce(ScriptBuf) -> Result<(Transaction, BlockId)>,
    ) -> Result<Self> {
        let mut wallet = Wallet::create_single(format!("tr({TPRV}/{keychain}/*)"))
            .network(Network::Regtest)
            .create_wallet_no_persist()
            .expect("descriptor should be valid");
        let (funding_tx, tip) = confirm(
            wallet
                .reveal_next_address(KeychainKind::External)
                .script_pubkey(),
        )?;
        let genesis = BlockId {
            height: 0,
            hash: genesis_block(Network::Regtest).block_hash(),
        };
        let mut tx_update = TxUpdate::default();
        tx_update.anchors = [(
            ConfirmationBlockTime {
                block_id: tip,
                confirmation_time: 0,
            },
            funding_tx.compute_txid(),
        )]
        .into();
        tx_update.txs = vec![Arc::new(funding_tx)];
        wallet.apply_update(Update {
            chain: CheckPoint::from_block_ids([genesis, tip]).ok(),
            tx_update,
            ..Update::default()
        })?;
        Ok(Self {
            wallet,
            imported_keys: Vec::new(),
        })
    }
}

impl ProtocolWalletApi for TestWallet {
    fn network(&self) -> Network {
        ProtocolWalletApi::network(&self.wallet)
    }

    fn new_address(&mut self) -> wallet::error::Result<Address> {
        self.wallet.new_address()
    }

    fn new_internal_key(&mut self) -> wallet::error::Result<XOnlyPublicKey> {
        self.wallet.new_internal_key()
    }

    fn create_psbt(
        &mut self,
        recipients: Vec<(ScriptBuf, Amount)>,
        fee_rate: FeeRate,
    ) -> wallet::error::Result<Psbt> {
        self.wallet.create_psbt(recipients, fee_rate)
    }

    fn sign_selected_inputs(
        &mut self,
        psbt: &mut Psbt,
        is_selected: &dyn Fn(&OutPoint) -> bool,
    ) -> wallet::error::Result<()> {
        self.wallet.sign_selected_inputs(psbt, is_selected)
    }

    fn import_private_key(
        &mut self,
        pk: Scalar,
        _tap_tree: Option<TapTree<XOnlyPublicKey>>,
    ) -> wallet::error::Result<()> {
        self.imported_keys.push(pk);
        Ok(())
    }

    fn lock_utxo(&mut self, utxo: OutPoint) -> wallet::error::Result<()> {
        self.wallet.lock_utxo(utxo)
    }

    fn list_locked_utxos(&self) -> Vec<OutPoint> {
        self.wallet.list_locked_utxos()
    }

    fn unlock_utxo(&mut self, utxo: OutPoint) -> wallet::error::Result<()> {
        self.wallet.unlock_utxo(utxo)
    }

    fn is_utxo_locked(&self, utxo: OutPoint) -> bool {
        self.wallet.is_utxo_locked(utxo)
    }

    fn build_cpfp_child(
        &mut self,
        request: &wallet::cpfp::CpfpRequest<'_>,
    ) -> wallet::error::Result<Transaction> {
        self.wallet.build_cpfp_child(request)
    }
}

pub(crate) struct Trader {
    pub(crate) model: TradeModel,
    pub(crate) wallet: TestWallet,
    /// The fee rate the client passes for the prepared txs.
    pub(super) prepared_fee_rate: FeeRate,
}

pub(super) struct PubKeys {
    buyer_payout: Point,
    seller_payout: Point,
    multisig_script: XOnlyPublicKey,
}

impl Trader {
    /// The wallet keychain of `role`, so that the buyer and the seller own different coins.
    fn keychain(role: Role) -> u32 {
        u32::from(matches!(role, Role::BuyerAsMaker | Role::BuyerAsTaker))
    }

    /// `InitTrade` on regtest with the locks of `profile`, with `wallet` as the trade wallet.
    fn init_with(
        role: Role,
        wallet: TestWallet,
        profile: protocol::timelocks::NetworkProfile,
    ) -> Result<(Self, PubKeys)> {
        let mut trader = Self {
            model: TradeModel::with_timelocks(
                format!("{role:?}"),
                role,
                Network::Regtest,
                profile,
            )?,
            wallet,
            prepared_fee_rate: FEE_RATE,
        };
        trader.model.init_my_key_shares(&mut trader.wallet)?;
        let keys = trader.model.my_key_shares()?;
        let keys = PubKeys {
            buyer_payout: *keys.buyer_payout,
            seller_payout: *keys.seller_payout,
            multisig_script: *keys.multisig_script,
        };
        Ok((trader, keys))
    }

    /// `GetNonceShares`.
    pub(super) fn get_nonce_shares(&mut self, peer: &PubKeys) -> Result<NonceSharesMessage> {
        let model = &mut self.model;
        model.set_peer_key_shares(&ExchangedKeys {
            buyer_payout: peer.buyer_payout,
            seller_payout: peer.seller_payout,
            multisig_script: peer.multisig_script,
        })?;
        model.aggregate_key_shares()?;
        model.set_trade_amount(TRADE_AMOUNT)?;
        model.set_buyers_security_deposit(SECURITY_DEPOSIT)?;
        model.set_sellers_security_deposit(SECURITY_DEPOSIT)?;
        model.set_deposit_tx_fee_rate(FEE_RATE)?;
        model.set_prepared_tx_fee_rate(self.prepared_fee_rate)?;
        model.set_trade_fee_receiver(None)?;
        model.init_my_addresses(&mut self.wallet)?;
        model.init_my_half_deposit_psbt(&mut self.wallet)?;
        model.init_my_nonce_shares()?;
        self.nonce_shares_message()
    }

    /// The response of `GetNonceShares`.
    pub(super) fn nonce_shares_message(&self) -> Result<NonceSharesMessage> {
        let model = &self.model;
        Ok(SentNonceShares {
            addresses: model.my_addresses()?,
            half_deposit_psbt: model.my_half_deposit_psbt()?,
            redirection_amount_msat: model.redirection_amount_msat()?,
            nonces: model.my_nonce_shares()?,
        }
        .into())
    }

    /// `GetPartialSignatures`, before the buyer is ready to release.
    pub(super) fn get_partial_signatures(
        &mut self,
        peer: NonceSharesMessage,
        receivers: &[Receiver],
    ) -> Result<PartialSignaturesMessage> {
        let model = &mut self.model;
        model.set_peer_half_deposit_psbt((&peer.half_deposit_psbt[..]).try_proto_into()?)?;
        model.compute_unsigned_deposit_tx()?;
        model.set_redirection_receivers(receivers.iter().map(|r| {
            Ok::<_, ProtocolErrorKind>(Receiver {
                address: r.address.as_unchecked().clone(),
                amount: r.amount,
            })
        }))?;
        model.check_redirect_tx_params()?;
        let (addresses, nonce_shares) = peer.try_proto_into()?;
        model.set_peer_addresses(addresses)?;
        model.compute_unsigned_prepared_txs()?;
        model.set_peer_nonce_shares(nonce_shares)?;
        model.aggregate_nonce_shares()?;
        model.sign_partial()?;
        Ok(model.my_partial_signatures_on_peer_txs()?.into())
    }

    /// `SignDepositTx`.
    pub(super) fn sign_deposit_tx(&mut self, peer: PartialSignaturesMessage) -> Result<()> {
        let model = &mut self.model;
        if model.am_buyer() {
            let sighash = peer
                .swap_tx_input_sighash
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("missing swap tx input sighash"))?;
            let outputs_hash = peer
                .swap_tx_outputs_hash
                .as_deref()
                .map(TryProtoInto::try_proto_into)
                .transpose()?;
            model.sign_swap_tx_input_partial(sighash.try_proto_into()?, outputs_hash)?;
        }
        model.set_peer_partial_signatures_on_my_txs(&peer.try_proto_into()?)?;
        model.aggregate_partial_signatures()?;
        model.compute_my_signed_prepared_txs()?;
        model.sign_deposit_psbt(&mut self.wallet)?;
        Ok(())
    }
}

/// The receiver list the client would pass, paying all of `available_msat` to one receiver.
pub(super) fn receivers(available_msat: u64) -> Vec<Receiver> {
    let address = RECEIVER_ADDRESS
        .parse::<Address<_>>()
        .expect("valid address")
        .assume_checked();
    Receiver::compute_receivers_from_shares(vec![(address, 1.0)], available_msat, FEE_RATE)
        .expect("the redirection amount should cover one receiver")
        .to_vec()
}

/// Both traders of a trade, after `InitTrade`.
pub(crate) struct Trade {
    pub(crate) buyer: Trader,
    pub(crate) seller: Trader,
    buyer_keys: PubKeys,
    seller_keys: PubKeys,
}

/// The messages each trader sent to the other, buyer first.
pub(super) type Sent<T> = [T; 2];

impl Trade {
    pub(super) fn new(buyer_is_maker: bool) -> Result<Self> {
        Self::with_wallets(buyer_is_maker, |role| {
            Ok(TestWallet::funded(Trader::keychain(role)))
        })
    }

    /// A trade whose traders get their wallets from `wallet`, buyer first.
    fn with_wallets(
        buyer_is_maker: bool,
        wallet: impl FnMut(Role) -> Result<TestWallet>,
    ) -> Result<Self> {
        Self::with_profile(
            buyer_is_maker,
            protocol::timelocks::profile(Network::Regtest),
            wallet,
        )
    }

    /// A trade on regtest with the locks of `profile`, whose traders get their wallets from
    /// `wallet`, buyer first.
    fn with_profile(
        buyer_is_maker: bool,
        profile: protocol::timelocks::NetworkProfile,
        mut wallet: impl FnMut(Role) -> Result<TestWallet>,
    ) -> Result<Self> {
        let (buyer_role, seller_role) = if buyer_is_maker {
            (Role::BuyerAsMaker, Role::SellerAsTaker)
        } else {
            (Role::BuyerAsTaker, Role::SellerAsMaker)
        };
        let (buyer, buyer_keys) = Trader::init_with(buyer_role, wallet(buyer_role)?, profile)?;
        let (seller, seller_keys) = Trader::init_with(seller_role, wallet(seller_role)?, profile)?;
        Ok(Self {
            buyer,
            seller,
            buyer_keys,
            seller_keys,
        })
    }

    pub(super) fn exchange_nonce_shares(&mut self) -> Result<Sent<NonceSharesMessage>> {
        Ok([
            self.buyer.get_nonce_shares(&self.seller_keys)?,
            self.seller.get_nonce_shares(&self.buyer_keys)?,
        ])
    }

    pub(super) fn exchange_partial_signatures(
        &mut self,
        [from_buyer, from_seller]: Sent<NonceSharesMessage>,
    ) -> Result<Sent<PartialSignaturesMessage>> {
        let receivers = receivers(from_seller.redirection_amount_msat);
        Ok([
            self.buyer.get_partial_signatures(from_seller, &receivers)?,
            self.seller.get_partial_signatures(from_buyer, &receivers)?,
        ])
    }

    pub(super) fn sign_deposit_txs(
        &mut self,
        [from_buyer, from_seller]: Sent<PartialSignaturesMessage>,
    ) -> Result<()> {
        self.buyer.sign_deposit_tx(from_seller)?;
        self.seller.sign_deposit_tx(from_buyer)?;
        Ok(())
    }

    /// Runs the setup up to and including `SignDepositTx` for both traders.
    pub(crate) fn set_up(buyer_is_maker: bool) -> Result<Self> {
        let mut trade = Self::new(buyer_is_maker)?;
        let nonce_shares = trade.exchange_nonce_shares()?;
        let partial_signatures = trade.exchange_partial_signatures(nonce_shares)?;
        trade.sign_deposit_txs(partial_signatures)?;
        Ok(trade)
    }

    /// The buyer releases its Swap Tx partial signature (`GetPartialSignatures` with
    /// `buyerReadyToRelease`, then `SignSwapTx` on the seller's side).
    pub(crate) fn release_swap_partial_signature(&mut self) -> Result<()> {
        self.buyer.model.set_buyer_ready_to_release()?;
        let sigs = self.buyer.model.my_partial_signatures_on_peer_txs()?;
        let swap_sig = *sigs
            .swap_tx_input_partial_signature
            .ok_or_else(|| anyhow::anyhow!("buyer did not release its swap partial signature"))?;
        let seller = &mut self.seller.model;
        seller.set_swap_tx_input_peers_partial_signature(swap_sig)?;
        seller.aggregate_swap_tx_partial_signatures()?;
        seller.set_buyer_ready_to_release()?;
        Ok(())
    }

    /// The seller releases its key share (message F) and the buyer closes with it, then the
    /// buyer's key share (message G) closes the seller's side.
    pub(super) fn close_cooperatively(&mut self) -> Result<()> {
        let seller = &mut self.seller.model;
        seller.compute_signed_swap_tx()?;
        seller.set_seller_ready_to_release()?;
        let sellers_share = *seller.my_private_key_share_for_peer_output()?;
        Self::close_with(&mut self.buyer, sellers_share)?;
        let buyers_share = *self.buyer.model.my_private_key_share_for_peer_output()?;
        Self::close_with(&mut self.seller, buyers_share)?;
        Ok(())
    }

    /// `CloseTrade` with the peer's key share for our payout.
    pub(super) fn close_with(trader: &mut Trader, peers_share: Scalar) -> Result<()> {
        let model = &mut trader.model;
        model.set_penalty_tx_fee_rate(None)?;
        model.compute_unsigned_penalty_tx()?;
        model.set_peer_private_key_share_for_my_output(peers_share)?;
        model.aggregate_private_keys_for_my_output()?;
        model.compute_signed_penalty_tx()?;
        model.close_trade(ClosureType::Cooperative, &mut trader.wallet)?;
        Ok(())
    }
}

/// The scriptPubKeys of BP, SP, `E_B` and `E_S`, as `model` computed them.
fn multisig_output_scripts(model: &TradeModel) -> Result<[ScriptBuf; 4]> {
    Ok([
        model
            .deposit_tx
            .builder
            .buyer_payout()?
            .prevout
            .script_pubkey
            .clone(),
        model
            .deposit_tx
            .builder
            .seller_payout()?
            .prevout
            .script_pubkey
            .clone(),
        model
            .buyer_txs
            .warning
            .builder
            .escrow()?
            .prevout
            .script_pubkey,
        model
            .seller_txs
            .warning
            .builder
            .escrow()?
            .prevout
            .script_pubkey,
    ])
}

/// The messages signed by the nine `MuSig2` contexts and by the Penalty context.
fn signed_messages(model: &TradeModel) -> Result<Vec<TapSighash>> {
    let mut messages = vec![
        model
            .swap_tx
            .input_sighash
            .ok_or_else(|| anyhow::anyhow!("no swap sighash"))?,
    ];
    for txs in [&model.buyer_txs, &model.seller_txs] {
        messages.extend([
            txs.warning.builder.buyer_input_sighash()?,
            txs.warning.builder.seller_input_sighash()?,
            txs.redirect.builder.input_sighash()?,
            txs.claim.builder.input_sighash()?,
        ]);
    }
    messages.push(model.penalty_tx.builder.input_sighash()?);
    Ok(messages)
}

#[test]
fn both_traders_agree_on_the_multisig_outputs_and_contractual_txids() -> Result<()> {
    // INV-0001-19 (agreement), for both role pairings.
    for buyer_is_maker in [true, false] {
        let trade = Trade::set_up(buyer_is_maker)?;
        let [buyer, seller] = [&trade.buyer.model, &trade.seller.model];

        let scripts = multisig_output_scripts(buyer)?;
        assert_eq!(scripts, multisig_output_scripts(seller)?);
        let distinct: BTreeSet<_> = scripts.iter().collect();
        assert_eq!(
            distinct.len(),
            4,
            "BP, SP, E_B and E_S must differ: {scripts:?}"
        );

        let [buyer_txids, seller_txids] = [buyer, seller].map(TradeModel::contractual_txids);
        let [buyer_txids, seller_txids] = [buyer_txids?, seller_txids?];
        assert_eq!(buyer_txids.deposit, seller_txids.deposit);
        assert_eq!(buyer_txids.buyers_warning, seller_txids.buyers_warning);
        assert_eq!(buyer_txids.sellers_warning, seller_txids.sellers_warning);
        assert_eq!(buyer_txids.buyers_redirect, seller_txids.buyers_redirect);
        assert_eq!(buyer_txids.sellers_redirect, seller_txids.sellers_redirect);
        assert_eq!([buyer.state, seller.state], [TradeState::Deposit; 2]);
    }
    Ok(())
}

#[test]
fn every_context_signs_a_different_message() -> Result<()> {
    // INV-0001-13.
    let mut trade = Trade::set_up(true)?;
    for trader in [&mut trade.buyer, &mut trade.seller] {
        trader.model.set_penalty_tx_fee_rate(None)?;
        trader.model.compute_unsigned_penalty_tx()?;
        let messages = signed_messages(&trader.model)?;
        let distinct: BTreeSet<_> = messages.iter().collect();
        assert_eq!(distinct.len(), 10, "{messages:?}");
    }
    // The swap sighash the buyer signs is the one the seller computed.
    assert_eq!(
        trade.buyer.model.swap_tx.input_sighash,
        trade.seller.model.swap_tx.input_sighash
    );
    Ok(())
}

#[test]
fn the_buyer_sends_its_swap_partial_signature_only_when_ready_to_release() -> Result<()> {
    // INV-0001-14, first bullet.
    let mut trade = Trade::new(true)?;
    let nonce_shares = trade.exchange_nonce_shares()?;
    let [from_buyer, from_seller] = trade.exchange_partial_signatures(nonce_shares)?;
    assert_eq!(from_buyer.swap_tx_input_partial_signature, None);
    assert!(
        from_seller.swap_tx_input_partial_signature.is_some(),
        "the seller's is not secret"
    );

    trade.sign_deposit_txs([from_buyer, from_seller])?;
    let sigs = trade.buyer.model.my_partial_signatures_on_peer_txs()?;
    assert!(
        sigs.swap_tx_input_partial_signature.is_none(),
        "not in Deposit"
    );

    trade.release_swap_partial_signature()?;
    assert_eq!(trade.buyer.model.state, TradeState::BuyerReadyToRelease);
    Ok(())
}

#[test]
fn key_shares_are_released_only_in_the_release_states() -> Result<()> {
    // INV-0001-21 (c).
    let mut trade = Trade::set_up(false)?;
    trade.release_swap_partial_signature()?;
    for trader in [&mut trade.buyer, &mut trade.seller] {
        let actual_state = trader.model.state;
        for state in TradeState::VALUES {
            trader.model.state = state;
            let readable = trader.model.my_private_key_share_for_peer_output().is_ok();
            let expected = matches!(
                state,
                TradeState::SellerReadyToRelease
                    | TradeState::TradeClosed(ClosureType::Cooperative)
            );
            assert_eq!(readable, expected, "{state}");
        }
        trader.model.state = actual_state;
    }

    // The seller reaches SellerReadyToRelease only with a completed Swap Tx signature.
    assert!(trade.seller.model.set_seller_ready_to_release().is_err());
    assert_eq!(trade.seller.model.state, TradeState::BuyerReadyToRelease);

    // The buyer closes only with a share that matches the seller's public share.
    let wrong_share = *trade
        .buyer
        .model
        .keys
        .buyer_payout_ctx
        .my_key_share()?
        .prv_key()?;
    assert!(Trade::close_with(&mut trade.buyer, wrong_share).is_err());
    assert_eq!(trade.buyer.model.state, TradeState::BuyerReadyToRelease);

    trade.close_cooperatively()?;
    for trader in [&trade.buyer, &trade.seller] {
        assert_eq!(
            trader.model.state,
            TradeState::TradeClosed(ClosureType::Cooperative)
        );
        assert_eq!(
            trader.wallet.imported_keys.len(),
            1,
            "the payout key is handed to the wallet"
        );
    }
    Ok(())
}

/// A trade in which the buyer holds the adaptor signature and the seller its signed Swap Tx.
pub(crate) fn trade_with_signed_swap_tx() -> Result<Trade> {
    let mut trade = Trade::set_up(true)?;
    trade.release_swap_partial_signature()?;
    trade.seller.model.compute_signed_swap_tx()?;
    Ok(trade)
}

/// The seller's Swap Tx, with the input signature re-encoded with `type_byte`, an optional annex
/// and optionally an unrelated input in front of the one spending SP.
fn swap_tx_variant(
    trade: &Trade,
    type_byte: Option<u8>,
    annex: bool,
    extra_input: bool,
) -> Result<Transaction> {
    let mut tx = trade.seller.model.swap_tx.builder.signed_tx()?.clone();
    let mut signature = tx.input[0]
        .witness
        .nth(0)
        .expect("key spend witness")
        .to_vec();
    assert_eq!(signature.len(), 64);
    signature.extend(type_byte);
    let mut witness = Witness::from_slice(&[signature]);
    if annex {
        witness.push([0x50, 1, 2, 3]);
    }
    tx.input[0].witness = witness;
    if extra_input {
        let other = TxIn {
            previous_output: OutPoint::new(tx.compute_txid(), 7),
            witness: Witness::from_slice(&[[0x11; 64]]),
            ..TxIn::default()
        };
        tx.input.insert(0, other);
    }
    Ok(tx)
}

fn has_sellers_share(trade: &Trade) -> Result<bool> {
    let ctx = &trade.buyer.model.keys.buyer_payout_ctx;
    Ok(ctx.peers_key_share()?.prv_key().is_ok())
}

#[test]
fn the_buyer_recovers_the_sellers_share_from_any_valid_swap_tx_signature() -> Result<()> {
    // INV-0001-12, extraction (Defect 3). Fresh trades, so no case sees a share already set.
    let cases = [
        (None, false, false),
        (Some(0x01), false, false),
        (Some(0x02), false, false),
        (Some(0x03), false, false),
        (Some(0x81), true, false),
        (Some(0x82), false, true),
        (Some(0x83), true, true),
        (None, true, true),
        // Invalid by consensus, but parsed as SIGHASH_DEFAULT by rust-bitcoin.
        (Some(0x00), false, false),
    ];
    for (type_byte, annex, extra_input) in cases {
        let mut trade = trade_with_signed_swap_tx()?;
        let swap_tx = swap_tx_variant(&trade, type_byte, annex, extra_input)?;
        let sellers_share = *trade
            .seller
            .model
            .keys
            .buyer_payout_ctx
            .my_key_share()?
            .prv_key()?;

        trade
            .buyer
            .model
            .recover_seller_private_key_share_for_buyer_output(&swap_tx)
            .map_err(|e| {
                anyhow::anyhow!("{type_byte:?}, annex {annex}, extra input {extra_input}: {e}")
            })?;
        let recovered = *trade
            .buyer
            .model
            .keys
            .buyer_payout_ctx
            .peers_key_share()?
            .prv_key()?;
        assert_eq!(recovered, sellers_share);
    }
    Ok(())
}

#[test]
fn the_buyer_closes_on_the_swap_tx_again_after_a_close_that_failed_halfway() -> Result<()> {
    // A close that failed after the share was taken must not hide the Swap Tx from the retry,
    // and a Penalty Tx fee rate the client set through CloseTrade must not make it fail.
    let mut trade = trade_with_signed_swap_tx()?;
    let swap_tx = trade.seller.model.swap_tx.builder.signed_tx()?.clone();
    let buyer = &mut trade.buyer.model;
    buyer.set_penalty_tx_fee_rate(Some(FeeRate::from_sat_per_kwu(
        4 * FEE_RATE.to_sat_per_kwu(),
    )))?;
    assert!(buyer.reveals_sellers_share(&swap_tx));
    buyer.recover_seller_private_key_share_for_buyer_output(&swap_tx)?;
    buyer.aggregate_private_keys_for_my_output()?;
    assert!(buyer.has_sellers_share_for_my_output() && !buyer.is_closed());

    assert!(
        buyer.reveals_sellers_share(&swap_tx),
        "the share already held must not change what the Swap Tx reveals"
    );
    buyer.close_on_swap_tx(&swap_tx, &mut trade.buyer.wallet)?;
    assert!(buyer.is_closed());
    assert_eq!(trade.buyer.wallet.imported_keys.len(), 1, "the payout key");
    Ok(())
}

#[test]
fn a_spend_of_sp_that_is_not_the_swap_tx_reveals_nothing() -> Result<()> {
    // INV-0001-12, extraction negative cases: a typed error, and keys and state unchanged.
    let mut trade = trade_with_signed_swap_tx()?;
    let buyers_warning_tx = trade
        .buyer
        .model
        .buyer_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let buyers_claim_tx = trade
        .buyer
        .model
        .buyer_txs
        .claim
        .builder
        .signed_tx()?
        .clone();
    let mut script_path_spend = swap_tx_variant(&trade, None, false, false)?;
    let signature = script_path_spend.input[0]
        .witness
        .nth(0)
        .expect("signature")
        .to_vec();
    script_path_spend.input[0].witness =
        Witness::from_slice(&[signature.clone(), signature, vec![0x51], vec![0xc0; 33]]);
    let mut garbage = swap_tx_variant(&trade, Some(0x00), false, false)?;
    garbage.input[0].witness = Witness::from_slice(&[[0x22; 64]]);

    // The chain engine's question, read-only, for each of them; and never true for the seller,
    // even for the real Swap Tx.
    for tx in [
        &buyers_warning_tx,
        &buyers_claim_tx,
        &script_path_spend,
        &garbage,
    ] {
        assert!(!trade.buyer.model.reveals_sellers_share(tx));
    }
    let swap_tx = trade.seller.model.swap_tx.builder.signed_tx()?.clone();
    assert!(trade.buyer.model.reveals_sellers_share(&swap_tx));
    assert!(!trade.seller.model.reveals_sellers_share(&swap_tx));

    let model = &mut trade.buyer.model;
    assert!(matches!(
        model.recover_seller_private_key_share_for_buyer_output(&buyers_warning_tx),
        Err(ProtocolErrorKind::Multisig(
            MultisigErrorKind::MismatchedSigs
        ))
    ));
    assert!(matches!(
        model.recover_seller_private_key_share_for_buyer_output(&buyers_claim_tx),
        Err(ProtocolErrorKind::Transaction(
            TransactionErrorKind::MissingSignature
        ))
    ));
    assert!(matches!(
        model.recover_seller_private_key_share_for_buyer_output(&script_path_spend),
        Err(ProtocolErrorKind::Transaction(
            TransactionErrorKind::InvalidWitness
        ))
    ));
    assert!(
        model
            .recover_seller_private_key_share_for_buyer_output(&garbage)
            .is_err()
    );

    assert!(!has_sellers_share(&trade)?);
    assert_eq!(trade.buyer.model.state, TradeState::BuyerReadyToRelease);
    Ok(())
}

#[test]
fn presigned_txs_of_a_miswired_context_are_refused_before_the_deposit_is_signed() -> Result<()> {
    // INV-0001-03 (a, b) (Defect 5): both traders wire the buyer's ClaimTx context to SP's key.
    // They agree with each other, so the signatures aggregate, but the ClaimTx would be invalid.
    let mut trade = Trade::new(true)?;
    trade.exchange_nonce_shares()?;
    for trader in [&mut trade.buyer, &mut trade.seller] {
        let model = &mut trader.model;
        let sp_key_ctx = model.swap_tx.input_sig_ctx.tweaked_key_ctx()?.clone();
        model.buyer_txs.claim.input_sig_ctx = SigCtx::default();
        model
            .buyer_txs
            .claim
            .input_sig_ctx
            .set_tweaked_key_ctx(sp_key_ctx);
        model.buyer_txs.claim.input_sig_ctx.init_my_nonce_share()?;
    }
    let nonce_shares = [
        trade.buyer.nonce_shares_message()?,
        trade.seller.nonce_shares_message()?,
    ];
    let [_, from_seller] = trade.exchange_partial_signatures(nonce_shares)?;

    let error = trade
        .buyer
        .sign_deposit_tx(from_seller)
        .expect_err("must not sign the deposit");
    assert!(
        matches!(
            error.downcast_ref(),
            Some(ProtocolErrorKind::Transaction(
                TransactionErrorKind::InvalidSignature(0)
            ))
        ),
        "{error}"
    );
    assert_eq!(trade.buyer.model.state, TradeState::Init);
    let psbt = trade.buyer.model.deposit_tx.builder.psbt()?;
    assert!(
        psbt.inputs
            .iter()
            .all(|i| i.final_script_witness.is_none() && i.tap_key_sig.is_none())
    );
    Ok(())
}

#[test]
fn the_buyers_swap_pre_signature_completes_to_a_valid_sp_spend() -> Result<()> {
    // INV-0001-03 (c).
    let trade = Trade::set_up(true)?;
    let sellers_share = *trade
        .seller
        .model
        .keys
        .buyer_payout_ctx
        .my_key_share()?
        .prv_key()?;
    let swap_ctx = &trade.buyer.model.swap_tx.input_sig_ctx;
    let signature = swap_ctx.compute_taproot_signature(sellers_share.into())?;

    let sp = &trade
        .buyer
        .model
        .deposit_tx
        .builder
        .seller_payout()?
        .prevout
        .script_pubkey;
    let output_key = Point::lift_x(sp.as_bytes()[2..34].try_into()?)?;
    let sighash = trade
        .buyer
        .model
        .swap_tx
        .input_sighash
        .expect("buyer stored the sighash");
    musig2::verify_single(
        output_key,
        signature.signature.as_ref(),
        sighash.as_byte_array(),
    )?;
    assert_eq!(swap_ctx.reveal_adaptor_secret(signature)?, sellers_share);
    Ok(())
}

#[test]
fn a_retried_call_succeeds_and_a_conflicting_value_is_refused() -> Result<()> {
    // INV-0001-14 (b, c): every write-once value that comes from the client or the peer.
    let conflict = |r: Result<(), ProtocolErrorKind>| match r {
        Err(
            ProtocolErrorKind::Multisig(MultisigErrorKind::ConflictingValue)
            | ProtocolErrorKind::Transaction(TransactionErrorKind::ConflictingValue(_))
            | ProtocolErrorKind::ConflictingValue(_),
        ) => true,
        other => panic!("expected a conflict, got {other:?}"),
    };
    let mut trade = Trade::new(true)?;
    let mut other = Trade::new(true)?;
    let nonce_shares = trade.exchange_nonce_shares()?;
    let other_nonce_shares = other.exchange_nonce_shares()?;
    let buyer = &mut trade.buyer.model;

    let keys = |k: &PubKeys| ExchangedKeys {
        buyer_payout: k.buyer_payout,
        seller_payout: k.seller_payout,
        multisig_script: k.multisig_script,
    };
    buyer.set_peer_key_shares(&keys(&trade.seller_keys))?;
    assert!(conflict(
        buyer.set_peer_key_shares(&keys(&trade.buyer_keys))
    ));
    let mut mixed = keys(&trade.seller_keys);
    mixed.multisig_script = trade.buyer_keys.multisig_script;
    assert!(conflict(buyer.set_peer_key_shares(&mixed)));
    buyer.set_trade_amount(TRADE_AMOUNT)?;
    assert!(conflict(
        buyer.set_trade_amount(TRADE_AMOUNT + Amount::ONE_SAT)
    ));
    assert!(conflict(buyer.set_sellers_security_deposit(
        SECURITY_DEPOSIT + Amount::ONE_SAT
    )));
    assert!(conflict(
        buyer.set_prepared_tx_fee_rate(FeeRate::from_sat_per_kwu(2_501))
    ));
    assert!(conflict(
        buyer.set_deposit_tx_fee_rate(FeeRate::from_sat_per_kwu(2_501))
    ));

    let partial_signatures = trade.exchange_partial_signatures(nonce_shares.clone())?;
    let buyer = &mut trade.buyer.model;
    let (_, sellers_nonce_shares) = nonce_shares[1].clone().try_proto_into()?;
    let (_, strangers_nonces) = other_nonce_shares[1].clone().try_proto_into()?;
    buyer.set_peer_nonce_shares(sellers_nonce_shares)?;
    assert!(conflict(buyer.set_peer_nonce_shares(strangers_nonces)));
    let mut changed = nonce_shares[1].clone();
    changed.claim_tx_payout_address = RECEIVER_ADDRESS.into();
    let (changed_addresses, _) = changed.try_proto_into()?;
    assert!(conflict(buyer.set_peer_addresses(changed_addresses)));
    let buyers_own_psbt = (&nonce_shares[0].half_deposit_psbt[..]).try_proto_into()?;
    assert!(conflict(buyer.set_peer_half_deposit_psbt(buyers_own_psbt)));

    // The Swap Tx sighash comes from the seller; the buyer signs it once.
    let [from_buyer, from_seller] = partial_signatures;
    let sighash: TapSighash = from_seller
        .swap_tx_input_sighash
        .as_deref()
        .expect("sent")
        .try_proto_into()?;
    let outputs_hash: sha256::Hash = from_seller
        .swap_tx_outputs_hash
        .as_deref()
        .expect("sent")
        .try_proto_into()?;
    trade.buyer.sign_deposit_tx(from_seller.clone())?;
    let buyer = &mut trade.buyer.model;
    let swap_partial_sig = *buyer.swap_tx.input_sig_ctx.my_partial_sig()?;
    buyer.sign_swap_tx_input_partial(sighash, Some(outputs_hash))?;
    // A second, self-consistent pair for other outputs is a conflict.
    let other_outputs_hash = sha256::Hash::hash(b"other outputs");
    let other_sighash = swap_tx_key_spend_sighash(
        buyer.deposit_tx.builder.seller_payout()?,
        other_outputs_hash,
    );
    assert!(conflict(buyer.sign_swap_tx_input_partial(
        other_sighash,
        Some(other_outputs_hash)
    )));
    assert_eq!(buyer.swap_tx.input_sighash, Some(sighash));
    assert_eq!(
        *buyer.swap_tx.input_sig_ctx.my_partial_sig()?,
        swap_partial_sig
    );
    buyer.set_peer_partial_signatures_on_my_txs(&from_seller.try_proto_into()?)?;

    // The trade still completes after the refused calls.
    trade.seller.sign_deposit_tx(from_buyer)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    Ok(())
}

/// The partial signatures of `message`, without the swap sighash and txids that come with them.
fn partial_signatures(message: &PartialSignaturesMessage) -> [&[u8]; 5] {
    [
        &message.peers_warning_tx_buyer_input_partial_signature,
        &message.peers_warning_tx_seller_input_partial_signature,
        &message.peers_redirect_tx_input_partial_signature,
        &message.peers_claim_tx_input_partial_signature,
        message
            .swap_tx_input_partial_signature
            .as_deref()
            .unwrap_or_default(),
    ]
}

#[test]
fn a_refused_peer_half_psbt_ends_the_setup_and_signs_nothing() -> Result<()> {
    // The peer's half PSBT is stored before the merge checks it, so the write-once rule keeps a
    // refused one: a corrected resend is a conflict, not a fresh start. The trade must then be
    // aborted and its coins released (RP-04).
    let mut trade = Trade::new(true)?;
    let [_, from_seller] = trade.exchange_nonce_shares()?;
    let receivers = receivers(from_seller.redirection_amount_msat);
    let mut bad = from_seller.clone();
    let mut psbt: Psbt = (&bad.half_deposit_psbt[..]).try_proto_into()?;
    psbt.unsigned_tx.input[0].sequence = bdk_wallet::bitcoin::Sequence::MAX;
    bad.half_deposit_psbt = psbt.serialize();

    let error = trade
        .buyer
        .get_partial_signatures(bad, &receivers)
        .expect_err("a half PSBT input that does not signal RBF");
    assert!(
        matches!(
            error.downcast_ref(),
            Some(ProtocolErrorKind::Transaction(
                TransactionErrorKind::InvalidPsbt
            ))
        ),
        "{error:?}"
    );
    let error = trade
        .buyer
        .get_partial_signatures(from_seller, &receivers)
        .expect_err("the corrected resend");
    assert!(
        matches!(
            error.downcast_ref(),
            Some(ProtocolErrorKind::Transaction(
                TransactionErrorKind::ConflictingValue(_)
            ))
        ),
        "{error:?}"
    );
    let buyer = &trade.buyer.model;
    assert_eq!(buyer.state, TradeState::Init);
    assert!(buyer.my_partial_signatures_on_peer_txs().is_err());
    Ok(())
}

#[test]
fn a_retried_get_partial_signatures_returns_the_same_signatures() -> Result<()> {
    // INV-0001-14 (idempotent retry) for the whole call, before and after `SignDepositTx`, for
    // both traders: nothing is signed again and the signed Deposit Tx PSBT is kept.
    let mut trade = Trade::new(true)?;
    let [from_buyer, from_seller] = trade.exchange_nonce_shares()?;
    let receivers = receivers(from_seller.redirection_amount_msat);
    let mut first = vec![];
    for (trader, peer) in [
        (&mut trade.buyer, &from_seller),
        (&mut trade.seller, &from_buyer),
    ] {
        let sent = trader.get_partial_signatures(peer.clone(), &receivers)?;
        assert_eq!(
            trader.get_partial_signatures(peer.clone(), &receivers)?,
            sent
        );
        first.push(sent);
    }
    let [to_seller, to_buyer] = [first[0].clone(), first[1].clone()];
    trade.sign_deposit_txs([to_seller.clone(), to_buyer.clone()])?;

    for (trader, peer, sent) in [
        (&mut trade.buyer, &from_seller, &to_seller),
        (&mut trade.seller, &from_buyer, &to_buyer),
    ] {
        let signed_psbt = trader.model.deposit_psbt()?.clone();
        assert!(
            signed_psbt
                .inputs
                .iter()
                .any(|i| i.final_script_witness.is_some() || i.tap_key_sig.is_some()),
            "own deposit inputs are signed"
        );
        let again = trader.get_partial_signatures(peer.clone(), &receivers)?;
        assert_eq!(partial_signatures(&again), partial_signatures(sent));
        assert_eq!(*trader.model.deposit_psbt()?, signed_psbt);

        let other_receivers = two_receivers(peer.redirection_amount_msat, false);
        let error = trader
            .get_partial_signatures(peer.clone(), &other_receivers)
            .expect_err("other receivers");
        assert!(
            matches!(
                error.downcast_ref(),
                Some(ProtocolErrorKind::Transaction(
                    TransactionErrorKind::ConflictingValue(_)
                ))
            ),
            "{error}"
        );
        assert_eq!(*trader.model.deposit_psbt()?, signed_psbt);
        let kept =
            PartialSignaturesMessage::from(trader.model.my_partial_signatures_on_peer_txs()?);
        assert_eq!(partial_signatures(&kept), partial_signatures(sent));
    }
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    Ok(())
}

/// The buyer's `GetPartialSignatures` for a seller message changed by `change`, which sees the
/// buyer's model after `GetNonceShares`.
fn buyer_signs_changed_message(
    change: impl FnOnce(&TradeModel, &mut NonceSharesMessage) -> Result<()>,
) -> Result<(Trade, Result<PartialSignaturesMessage>)> {
    let mut trade = Trade::new(true)?;
    let [_, mut from_seller] = trade.exchange_nonce_shares()?;
    change(&trade.buyer.model, &mut from_seller)?;
    let receivers = receivers(from_seller.redirection_amount_msat);
    let result = trade.buyer.get_partial_signatures(from_seller, &receivers);
    Ok((trade, result))
}

fn assert_refused(
    trade: &Trade,
    result: Result<PartialSignaturesMessage>,
    expected: &ProtocolErrorKind,
) {
    let error = result.expect_err("the buyer must not sign");
    let kind = error
        .downcast_ref::<ProtocolErrorKind>()
        .unwrap_or_else(|| panic!("{error}"));
    assert_eq!(
        std::mem::discriminant(kind),
        std::mem::discriminant(expected),
        "{error}"
    );
    assert!(
        trade
            .buyer
            .model
            .my_partial_signatures_on_peer_txs()
            .is_err()
    );
}

#[test]
fn a_peer_address_that_is_not_p2tr_is_refused() -> Result<()> {
    // INV-0001-10, 15: a non-P2TR output would make the fees of the prepared txs too low, and a
    // P2A anchor of 330 sat is not standard.
    //noinspection SpellCheckingInspection
    let p2wpkh = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_owned();
    let p2a = Address::from_script(&ScriptBuf::new_p2a(), Network::Regtest)?.to_string();
    for address in [p2wpkh, p2a] {
        for field in 0..3 {
            let (trade, result) = buyer_signs_changed_message(|_, message| {
                *[
                    &mut message.warning_tx_fee_bump_address,
                    &mut message.redirect_tx_fee_bump_address,
                    &mut message.claim_tx_payout_address,
                ][field] = address.clone();
                Ok(())
            })?;
            assert_refused(&trade, result, &ProtocolErrorKind::NonTaprootAddress);
        }
    }
    Ok(())
}

#[test]
fn a_peer_output_with_the_script_of_a_multisig_output_is_refused() -> Result<()> {
    // INV-0001-01, 02: the seller makes one of its own outputs pay to SP, BP or an escrow, which
    // would let the buyer's swap signature or a presigned tx spend more than intended.
    type Pick = fn(&TradeModel) -> Result<Address, TransactionErrorKind>;
    let multisig_addresses: [Pick; 4] = [
        |m| m.deposit_tx.builder.seller_payout_address().cloned(),
        |m| m.deposit_tx.builder.buyer_payout_address().cloned(),
        |m| m.buyer_txs.warning.builder.escrow_address().cloned(),
        |m| m.seller_txs.warning.builder.escrow_address().cloned(),
    ];
    for pick in multisig_addresses {
        for field in 0..3 {
            let (trade, result) = buyer_signs_changed_message(|buyer, message| {
                *[
                    &mut message.warning_tx_fee_bump_address,
                    &mut message.redirect_tx_fee_bump_address,
                    &mut message.claim_tx_payout_address,
                ][field] = pick(buyer)?.to_string();
                Ok(())
            })?;
            assert_refused(&trade, result, &ProtocolErrorKind::SharedOutputScript);
        }
    }
    Ok(())
}

#[test]
fn signed_prepared_txs_have_the_weights_their_fees_assume() -> Result<()> {
    // INV-0001-10, 15.
    let mut trade = Trade::set_up(true)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    for model in [&trade.buyer.model, &trade.seller.model] {
        let my_txs = if model.am_buyer() {
            &model.buyer_txs
        } else {
            &model.seller_txs
        };
        let redirect_tx = my_txs.redirect.builder.signed_tx()?;
        let receiver_weight: u64 = redirect_tx
            .output
            .iter()
            .rev()
            .skip(1)
            .map(|o| o.weight().to_wu())
            .sum();
        assert_eq!(my_txs.warning.builder.signed_tx()?.weight().to_wu(), 846);
        assert_eq!(redirect_tx.weight().to_wu(), 444 + receiver_weight);
        assert_eq!(my_txs.claim.builder.signed_tx()?.weight().to_wu(), 444);
        assert_eq!(model.signed_penalty_tx()?.weight().to_wu(), 444);
        for tx in [
            my_txs.claim.builder.signed_tx()?,
            model.signed_penalty_tx()?,
        ] {
            assert_eq!(tx.output.len(), 1);
        }
    }
    assert_eq!(
        trade
            .seller
            .model
            .swap_tx
            .builder
            .signed_tx()?
            .weight()
            .to_wu(),
        444
    );
    Ok(())
}

/// The operand of the one `OP_CHECKSEQUENCEVERIFY` in `script`.
fn csv_operand(script: &bdk_wallet::bitcoin::Script) -> Result<bdk_wallet::bitcoin::Sequence> {
    use bdk_wallet::bitcoin::opcodes::all::OP_CSV;
    use bdk_wallet::bitcoin::script::Instruction;
    let instructions = script.instructions().collect::<Result<Vec<_>, _>>()?;
    let operand = instructions
        .windows(2)
        .find_map(|w| match w {
            [operand, Instruction::Op(OP_CSV)] => operand.script_num(),
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("no CSV in {script}"))?;
    Ok(bdk_wallet::bitcoin::Sequence(u32::try_from(operand)?))
}

#[test]
fn the_claim_tx_sequence_is_the_csv_operand_of_the_escrow_it_spends() -> Result<()> {
    // INV-0001-07: the lock is read from the leaf script the escrow output commits to, not from
    // the network constant both sides happen to use.
    use bdk_wallet::bitcoin::key::Secp256k1;
    use bdk_wallet::bitcoin::taproot::{LeafVersion, TapNodeHash};
    use protocol::script_paths::warning_escrow_tap_tree;
    use protocol::transaction::NetworkParams as _;

    let leaf_script = |claim_key: &XOnlyPublicKey, network: Network| -> Result<ScriptBuf> {
        match warning_escrow_tap_tree(claim_key, network.claim_lock_time())? {
            TapTree::Leaf(miniscript) => Ok(miniscript.encode()),
            TapTree::Tree { .. } => anyhow::bail!("one leaf expected"),
        }
    };
    let trade = Trade::set_up(true)?;
    for model in [&trade.buyer.model, &trade.seller.model] {
        let (my_txs, my_claim_share, peers_payout) = if model.am_buyer() {
            (
                &model.buyer_txs,
                model.keys.buyer_payout_ctx.my_key_share()?,
                &model.keys.seller_payout_ctx,
            )
        } else {
            (
                &model.seller_txs,
                model.keys.seller_payout_ctx.my_key_share()?,
                &model.keys.buyer_payout_ctx,
            )
        };
        let claim_key = my_claim_share.pub_key().to_public_key().into();
        let script = leaf_script(&claim_key, Network::Regtest)?;
        // This is the leaf of our escrow output: its internal key is the peer's payout key.
        let internal_key = peers_payout
            .aggregated_key()?
            .pub_key()
            .to_public_key()
            .into();
        let root = TapNodeHash::from_script(&script, LeafVersion::TapScript);
        assert_eq!(
            ScriptBuf::new_p2tr(&Secp256k1::verification_only(), internal_key, Some(root)),
            my_txs.warning.builder.escrow()?.prevout.script_pubkey
        );
        let claim_tx = my_txs.claim.builder.signed_tx()?;
        assert_eq!(claim_tx.input[0].sequence, csv_operand(&script)?);
    }

    // The other networks use other locks, built by the same code.
    let claim_key = trade.buyer.model.keys.my_multisig_script_key.expect("set");
    for network in [
        Network::Bitcoin,
        Network::Testnet,
        Network::Testnet4,
        Network::Signet,
    ] {
        let model = TradeModel::new("csv".into(), Role::BuyerAsMaker, network);
        assert_eq!(
            model.buyer_txs.claim.builder.lock_time()?.to_sequence(),
            csv_operand(&leaf_script(&claim_key, network)?)?,
            "{network}"
        );
        assert_eq!(
            *model.buyer_txs.claim.builder.lock_time()?,
            network.claim_lock_time()
        );
    }
    Ok(())
}

#[test]
fn the_penalty_is_signed_up_to_the_highest_fee_rate_and_not_above() -> Result<()> {
    // INV-0001-11 edge: 444 wu at 250,000 sat/kwu is 111,000 sat.
    use protocol::fees::FEE_RATE_CAP as MAX_FEE_RATE;
    let mut trade = Trade::set_up(true)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    for model in [&trade.buyer.model, &trade.seller.model] {
        let peer_txs = if model.am_buyer() {
            &model.seller_txs
        } else {
            &model.buyer_txs
        };
        let escrow = peer_txs.warning.builder.escrow()?;
        let tx = model.sign_penalty_tx(MAX_FEE_RATE)?;
        assert_eq!(
            escrow.prevout.value - tx.output[0].value,
            Amount::from_sat(111_000)
        );
        let above = FeeRate::from_sat_per_kwu(MAX_FEE_RATE.to_sat_per_kwu() + 1);
        assert!(matches!(
            model.sign_penalty_tx(above),
            Err(ProtocolErrorKind::OutOfBounds(_))
        ));
    }
    Ok(())
}

#[test]
fn the_penalty_can_be_signed_again_at_any_fee_rate() -> Result<()> {
    // INV-0001-11 (Defect 4): a Penalty signed at the closure may be needed months later.
    let mut trade = Trade::set_up(true)?;
    for model in [&trade.buyer.model, &trade.seller.model] {
        let error = model
            .sign_penalty_tx(FEE_RATE)
            .expect_err("no full escrow key yet");
        assert!(
            matches!(
                error,
                ProtocolErrorKind::Multisig(MultisigErrorKind::MissingPrvKey)
            ),
            "{error}"
        );
    }
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;

    for (model, peer) in [
        (&trade.buyer.model, &trade.seller.model),
        (&trade.seller.model, &trade.buyer.model),
    ] {
        let peer_txs = if peer.am_buyer() {
            &peer.buyer_txs
        } else {
            &peer.seller_txs
        };
        let peers_warning_tx = peer_txs.warning.builder.signed_tx()?;
        let at_closure = model.signed_penalty_tx()?.clone();
        let again = model.sign_penalty_tx(FEE_RATE)?;
        let higher =
            model.sign_penalty_tx(FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() * 4))?;
        assert_eq!(again, at_closure);
        assert_ne!(higher.input[0].witness, at_closure.input[0].witness);
        // 444 wu at 2,500 sat/kwu is 1,110 sat, and the higher rate pays three times that more.
        assert_eq!(
            at_closure.output[0].value - higher.output[0].value,
            Amount::from_sat(3 * 1_110)
        );
        for tx in [&at_closure, &higher] {
            tx.check_key_spend_signatures(&[peers_warning_tx])?;
            assert_eq!(tx.weight().to_wu(), 444);
        }
        assert!(
            model.penalty_tx.input_sig_ctx.aggregated_sig().is_err(),
            "the template never signs"
        );
    }
    Ok(())
}

#[test]
fn presigned_txs_over_their_fee_budget_are_refused_before_any_nonce_is_used() -> Result<()> {
    // INV-0003-05 for the presigned budget of ADR-0003 D2. BP + SP is 260,000 sat here, so the
    // budget is 13,000 sat. At 10,000 sat/kwu the seller's Warning Tx (846 wu) and its Redirect
    // Tx with two receivers (788 wu) pay 16,340 sat; at 7,000 sat/kwu, 11,438 sat.
    for (fee_rate, refused) in [(10_000, true), (7_000, false)] {
        let fee_rate = FeeRate::from_sat_per_kwu(fee_rate);
        let mut trade = Trade::new(true)?;
        trade.buyer.prepared_fee_rate = fee_rate;
        trade.seller.prepared_fee_rate = fee_rate;
        let [from_buyer, from_seller] = trade.exchange_nonce_shares()?;
        let receivers = receivers_with(
            from_seller.redirection_amount_msat,
            fee_rate,
            [0.5, 0.5],
            false,
        );
        for (trader, peer) in [
            (&mut trade.buyer, &from_seller),
            (&mut trade.seller, &from_buyer),
        ] {
            let result = trader.get_partial_signatures(peer.clone(), &receivers);
            if !refused {
                result?;
                continue;
            }
            let error = result.expect_err("over the budget");
            assert!(
                matches!(
                    error.downcast_ref(),
                    Some(ProtocolErrorKind::FeeBudgetExceeded { fee, budget })
                        if *fee == Amount::from_sat(16_340) && *budget == Amount::from_sat(13_000)
                ),
                "{error:?}"
            );
            // No nonce was used: there is no partial signature to send.
            assert!(trader.model.my_partial_signatures_on_peer_txs().is_err());
        }
    }
    Ok(())
}

#[test]
fn the_nonce_shares_message_carries_the_half_psbt_and_redirection_amount() -> Result<()> {
    // RD-27: the conversion takes every field, so none can be left at a placeholder value.
    let mut trade = Trade::new(true)?;
    let sent = trade.exchange_nonce_shares()?;
    for (message, trader) in sent.iter().zip([&trade.buyer, &trade.seller]) {
        let psbt: Psbt = (&message.half_deposit_psbt[..]).try_proto_into()?;
        assert_eq!(&psbt, trader.model.my_half_deposit_psbt()?);
        assert_eq!(
            message.redirection_amount_msat,
            trader.model.redirection_amount_msat()?
        );
        assert_ne!(message.redirection_amount_msat, 0);
    }
    Ok(())
}

#[test]
fn client_amounts_and_fee_rates_out_of_bounds_are_refused() -> Result<()> {
    // RP-14, with the provisional bounds.
    use protocol::fees::{FEE_RATE_CAP as MAX_FEE_RATE, FEE_RATE_FLOOR as MIN_FEE_RATE};
    type SetFeeRate = fn(&mut TradeModel, FeeRate) -> Result<(), ProtocolErrorKind>;
    let model = || TradeModel::new("bounds".into(), Role::SellerAsMaker, Network::Regtest);
    let out_of_bounds =
        |r: Result<(), ProtocolErrorKind>| matches!(r, Err(ProtocolErrorKind::OutOfBounds(_)));
    let too_much = Amount::MAX_MONEY + Amount::ONE_SAT;
    let one_below = FeeRate::from_sat_per_kwu(MIN_FEE_RATE.to_sat_per_kwu() - 1);
    let one_above = FeeRate::from_sat_per_kwu(MAX_FEE_RATE.to_sat_per_kwu() + 1);

    assert!(out_of_bounds(model().set_trade_amount(Amount::ZERO)));
    assert!(out_of_bounds(model().set_trade_amount(too_much)));
    assert!(out_of_bounds(model().set_buyers_security_deposit(too_much)));
    assert!(out_of_bounds(
        model().set_sellers_security_deposit(too_much)
    ));
    assert!(out_of_bounds(
        model().set_sellers_custom_payout_amount_excluding_fee(too_much)
    ));
    model().set_trade_amount(Amount::MAX_MONEY)?;
    model().set_buyers_security_deposit(Amount::ZERO)?;

    let setters: [SetFeeRate; 4] = [
        TradeModel::set_deposit_tx_fee_rate,
        TradeModel::set_prepared_tx_fee_rate,
        TradeModel::set_custom_payout_tx_fee_rate,
        |m, rate| m.set_penalty_tx_fee_rate(Some(rate)),
    ];
    for set in setters {
        for rate in [FeeRate::ZERO, one_below, one_above] {
            let mut model = model();
            assert!(out_of_bounds(set(&mut model, rate)), "{rate:?}");
            // A refused value is not stored, so the right one can still be set.
            set(&mut model, MIN_FEE_RATE)?;
        }
        set(&mut model(), MAX_FEE_RATE)?;
    }
    // The penalty defaults to the prepared rate, which a fresh model does not have yet.
    assert!(model().set_penalty_tx_fee_rate(None).is_err());

    let mut trade = Trade::set_up(true)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    let error = trade
        .buyer
        .model
        .sign_penalty_tx(one_above)
        .expect_err("out of bounds");
    assert!(
        matches!(error, ProtocolErrorKind::OutOfBounds(_)),
        "{error}"
    );
    Ok(())
}

#[test]
fn prepared_txs_have_the_agreed_versions_lock_times_and_sequences() -> Result<()> {
    // INV-0001-07.
    use bdk_wallet::bitcoin::Sequence;
    use protocol::transaction::{NetworkParams as _, REDIRECT_TX_VERSION};
    // INV-0002-04: the sequences as literals, so that a change of the profile shows here too.
    let mainnet = [0x5A0, 1, 0x5A0];
    for (network, [warning, redirect, claim]) in [
        (Network::Bitcoin, mainnet),
        (Network::Testnet, mainnet),
        (Network::Testnet4, mainnet),
        (Network::Signet, mainnet),
        (Network::Regtest, [5, 1, 5]),
    ] {
        let model = TradeModel::new("locks".into(), Role::BuyerAsMaker, network);
        assert_eq!(
            model.timelocks,
            protocol::timelocks::profile(network).timelocks
        );
        for txs in [&model.buyer_txs, &model.seller_txs] {
            assert_eq!(
                txs.warning.builder.lock_time()?.to_sequence(),
                Sequence(warning),
                "{network}"
            );
            assert_eq!(
                txs.redirect.builder.lock_time()?.to_sequence(),
                Sequence(redirect),
                "{network}"
            );
            assert_eq!(
                txs.claim.builder.lock_time()?.to_sequence(),
                Sequence(claim),
                "{network}"
            );
        }
    }

    let mut trade = Trade::set_up(true)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    let network = Network::Regtest;
    let seller = &trade.seller.model;
    for model in [&trade.buyer.model, seller] {
        let rbf = Sequence::ENABLE_RBF_NO_LOCKTIME;
        let mut txs = vec![(model.signed_penalty_tx()?.clone(), Version::TWO, rbf)];
        for prepared in [&model.buyer_txs, &model.seller_txs] {
            let [warning_sequence, claim_sequence] =
                [network.warning_lock_time(), network.claim_lock_time()].map(|t| t.to_sequence());
            txs.extend([
                (
                    prepared.warning.builder.unsigned_tx()?.clone(),
                    Version::TWO,
                    warning_sequence,
                ),
                (
                    prepared.redirect.builder.unsigned_tx()?.clone(),
                    REDIRECT_TX_VERSION,
                    network.redirect_lock_time().to_sequence(),
                ),
                (
                    prepared.claim.builder.unsigned_tx()?.clone(),
                    Version::TWO,
                    claim_sequence,
                ),
            ]);
        }
        if !model.am_buyer() {
            txs.push((
                seller.swap_tx.builder.signed_tx()?.clone(),
                Version::TWO,
                rbf,
            ));
        }
        for (tx, version, sequence) in txs {
            assert_eq!(tx.version, version, "{}", tx.compute_txid());
            assert_eq!(
                tx.lock_time,
                absolute::LockTime::ZERO,
                "{}",
                tx.compute_txid()
            );
            assert!(
                tx.input.iter().all(|i| i.sequence == sequence),
                "{}",
                tx.compute_txid()
            );
        }
    }
    Ok(())
}

#[test]
fn the_buyer_signs_only_the_swap_sighash_it_computes_itself() -> Result<()> {
    // INV-0001-04 (D3 (d)): checked before the sighash is stored or the nonce is taken.
    let mut trade = Trade::new(true)?;
    let nonce_shares = trade.exchange_nonce_shares()?;
    let [from_buyer, from_seller] = trade.exchange_partial_signatures(nonce_shares)?;
    let sighash: TapSighash = from_seller
        .swap_tx_input_sighash
        .as_deref()
        .expect("sent")
        .try_proto_into()?;
    let outputs_hash: sha256::Hash = from_seller
        .swap_tx_outputs_hash
        .as_deref()
        .expect("sent")
        .try_proto_into()?;
    let seller = &trade.seller.model;
    let seller_payout = seller.deposit_tx.builder.seller_payout()?.clone();
    assert_eq!(
        outputs_hash,
        protocol::transaction::sha_outputs(seller.swap_tx.builder.unsigned_tx()?)
    );
    let warning_sighash = seller.seller_txs.warning.builder.seller_input_sighash()?;
    // The seller's tx signed with SIGHASH_ALL, which would give a 65-byte signature.
    let all_sighash =
        bdk_wallet::bitcoin::sighash::SighashCache::new(seller.swap_tx.builder.unsigned_tx()?)
            .taproot_key_spend_signature_hash(
                0,
                &bdk_wallet::bitcoin::sighash::Prevouts::All(&[&seller_payout.prevout]),
                bdk_wallet::bitcoin::TapSighashType::All,
            )?;

    let buyer = &mut trade.buyer.model;
    let refused = [
        (sighash, None, ProtocolErrorKind::MissingSwapTxOutputsHash),
        (
            sighash,
            Some(sha256::Hash::hash(b"other outputs")),
            ProtocolErrorKind::SwapTxSighashMismatch,
        ),
        (
            warning_sighash,
            Some(outputs_hash),
            ProtocolErrorKind::SwapTxSighashMismatch,
        ),
        (
            all_sighash,
            Some(outputs_hash),
            ProtocolErrorKind::SwapTxSighashMismatch,
        ),
    ];
    for (sighash, outputs_hash, expected) in refused {
        let error = buyer
            .sign_swap_tx_input_partial(sighash, outputs_hash)
            .expect_err("must refuse");
        assert_eq!(
            std::mem::discriminant(&error),
            std::mem::discriminant(&expected),
            "{error}"
        );
        assert_eq!(buyer.swap_tx.input_sighash, None);
        assert!(buyer.swap_tx.input_sig_ctx.my_partial_sig().is_err());
    }
    // The nonce is still unused, so the right pair is signed and the trade completes.
    let mut message = from_seller;
    message.swap_tx_outputs_hash = None;
    let error = trade
        .buyer
        .sign_deposit_tx(message.clone())
        .expect_err("no outputs hash");
    assert!(
        matches!(
            error.downcast_ref(),
            Some(ProtocolErrorKind::MissingSwapTxOutputsHash)
        ),
        "{error}"
    );
    message.swap_tx_outputs_hash = Some(outputs_hash.to_byte_array().to_vec());
    trade.sign_deposit_txs([from_buyer, message])?;
    assert_eq!(trade.buyer.model.swap_tx.input_sighash, Some(sighash));
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    Ok(())
}

#[test]
fn the_buyer_signs_the_swap_sighash_only_with_the_key_of_sp() -> Result<()> {
    // INV-0001-02: checked where the buyer signs, not only with the prepared txs.
    let mut trade = Trade::new(true)?;
    let nonce_shares = trade.exchange_nonce_shares()?;
    let [_, from_seller] = trade.exchange_partial_signatures(nonce_shares)?;
    let sighash = from_seller
        .swap_tx_input_sighash
        .as_deref()
        .expect("sent")
        .try_proto_into()?;
    let outputs_hash = from_seller
        .swap_tx_outputs_hash
        .as_deref()
        .map(TryProtoInto::try_proto_into)
        .transpose()?;
    let buyer = &mut trade.buyer.model;
    let bp_key_ctx = buyer
        .buyer_txs
        .warning
        .buyer_input_sig_ctx
        .tweaked_key_ctx()?
        .clone();
    buyer.swap_tx.input_sig_ctx = SigCtx::default();
    buyer
        .swap_tx
        .input_sig_ctx
        .try_set_tweaked_key_ctx(bp_key_ctx)?;

    let error = buyer
        .sign_swap_tx_input_partial(sighash, outputs_hash)
        .expect_err("must refuse");
    assert!(
        matches!(error, ProtocolErrorKind::MiswiredSigningContext),
        "{error}"
    );
    assert_eq!(buyer.swap_tx.input_sighash, None);
    Ok(())
}

/// Checks that `model` answers the peer's Warning Tx with a valid spend of the peer's escrow, and
/// returns whether that is the Penalty Tx.
fn answers_with_penalty(model: &TradeModel, peer: &TradeModel) -> Result<bool> {
    let peer_txs = if peer.am_buyer() {
        &peer.buyer_txs
    } else {
        &peer.seller_txs
    };
    let peers_warning_tx = peer_txs.warning.builder.unsigned_tx()?;
    let (is_penalty, tx) = match model.response_to_peers_warning_tx(FEE_RATE)? {
        PeerWarningTxResponse::Penalty(tx) => (true, tx),
        PeerWarningTxResponse::Redirect(tx) => (false, tx),
    };
    assert_eq!(
        tx.input[0].previous_output,
        peer_txs.warning.builder.escrow()?.outpoint
    );
    tx.check_key_spend_signatures(&[peers_warning_tx])?;
    Ok(is_penalty)
}

#[test]
fn a_peer_warning_is_answered_with_the_penalty_exactly_when_the_key_is_held() -> Result<()> {
    // INV-0001-20, for the cooperative path: F releases the seller's share, G the buyer's.
    let mut trade = Trade::new(true)?;
    assert!(
        trade
            .buyer
            .model
            .response_to_peers_warning_tx(FEE_RATE)
            .is_err(),
        "no presigned txs yet"
    );
    let nonce_shares = trade.exchange_nonce_shares()?;
    let partial_signatures = trade.exchange_partial_signatures(nonce_shares)?;
    trade.sign_deposit_txs(partial_signatures)?;
    let responses = |t: &Trade| -> Result<[bool; 2]> {
        Ok([
            answers_with_penalty(&t.buyer.model, &t.seller.model)?,
            answers_with_penalty(&t.seller.model, &t.buyer.model)?,
        ])
    };
    assert_eq!(responses(&trade)?, [false, false], "after the deposit");
    trade.release_swap_partial_signature()?;
    assert_eq!(
        responses(&trade)?,
        [false, false],
        "after the buyer's release"
    );

    let seller = &mut trade.seller.model;
    seller.compute_signed_swap_tx()?;
    seller.set_seller_ready_to_release()?;
    let sellers_share = *seller.my_private_key_share_for_peer_output()?;
    // The seller's Warning Tx confirmed before F arrived: the buyer answers it with the Redirect,
    // and with the Penalty as soon as it has processed F.
    assert_eq!(responses(&trade)?, [false, false], "before F is processed");
    Trade::close_with(&mut trade.buyer, sellers_share)?;
    assert_eq!(responses(&trade)?, [true, false], "after F");
    let buyers_share = *trade.buyer.model.my_private_key_share_for_peer_output()?;
    Trade::close_with(&mut trade.seller, buyers_share)?;
    assert_eq!(responses(&trade)?, [true, true], "after G");
    Ok(())
}

/// Collects the fields of every tracing event and span, at every level.
#[derive(Clone, Default)]
struct CapturedLog(Arc<std::sync::Mutex<String>>);

impl CapturedLog {
    /// The log of the whole test process. A scoped subscriber would miss events: tracing caches
    /// per call site whether anyone listens, and tests on other threads fill that cache without
    /// it while it is the only scoped subscriber.
    ///
    /// A process has one global subscriber, so no other test in this binary may set one. Events
    /// of tests on other threads land here too, which can only add matches, never hide one.
    // TODO(INV-0001-16): this covers the trade model only. The ADR asks for the four-role trade
    //  through the gRPC server with real wallets, so that what `handle_request` logs is checked.
    fn global() -> &'static Self {
        static LOG: std::sync::OnceLock<CapturedLog> = std::sync::OnceLock::new();
        LOG.get_or_init(|| {
            let log = Self::default();
            tracing::subscriber::set_global_default(log.clone())
                .expect("no other test sets a global subscriber");
            log
        })
    }

    fn contents(&self) -> String {
        self.0.lock().expect("not poisoned").clone()
    }

    fn append(&self, record: impl FnOnce(&mut dyn tracing::field::Visit)) {
        struct Fields<'a>(&'a mut String);
        impl tracing::field::Visit for Fields<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                let _ = writeln!(self.0, "{}={value:?}", field.name());
            }
        }
        let mut log = self.0.lock().expect("not poisoned");
        record(&mut Fields(&mut log));
    }
}

impl tracing::Subscriber for CapturedLog {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        self.append(|v| span.record(v));
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        self.append(|v| values.record(v));
    }

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        self.append(|v| event.record(v));
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// The ways a 32-byte secret could show up in a log: hex, as in the hex-serialized proto fields,
/// base64, as in the base64-serialized proto fields, and byte lists. (The Debug form of a
/// `Scalar` is a hash of it.)
fn secret_forms(secret: &Scalar) -> Result<Vec<String>> {
    let bytes = secret.serialize();
    let hex = bytes.iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    });
    let base64 = serde_json::to_value(DepositPsbt {
        deposit_psbt: bytes.to_vec(),
    })?["depositPsbt"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("a base64 string"))?
        .to_owned();
    let list = format!("{bytes:?}");
    Ok(vec![
        hex.to_uppercase(),
        hex,
        base64,
        list.replace(' ', ""),
        list,
    ])
}

/// Runs a cooperative trade, and returns every message the traders send serialized as
/// `handle_request` logs it, and the secrets that must not appear in any of them.
fn cooperative_trade_messages(
    buyer_is_maker: bool,
) -> Result<(String, Vec<(Scalar, &'static str)>)> {
    let mut sent = String::new();
    let mut trade = Trade::new(buyer_is_maker)?;
    let nonce_shares = trade.exchange_nonce_shares()?;
    sent += &serde_json::to_string(&nonce_shares)?;
    let partial_signatures = trade.exchange_partial_signatures(nonce_shares)?;
    sent += &serde_json::to_string(&partial_signatures)?;
    trade.sign_deposit_txs(partial_signatures)?;
    for trader in [&trade.buyer, &trade.seller] {
        sent += &serde_json::to_string(&DepositPsbt {
            deposit_psbt: trader.model.deposit_psbt()?.serialize(),
        })?;
    }
    trade.release_swap_partial_signature()?;
    let released: PartialSignaturesMessage = trade
        .buyer
        .model
        .my_partial_signatures_on_peer_txs()?
        .into();
    sent += &serde_json::to_string(&released)?;
    trade.close_cooperatively()?;

    let [buyer, seller] = [&trade.buyer.model, &trade.seller.model];
    let [f, g] = [
        *seller.my_private_key_share_for_peer_output()?,
        *buyer.my_private_key_share_for_peer_output()?,
    ];
    let share = |s: Scalar| Some(s.serialize().to_vec());
    sent += &serde_json::to_string(&SwapTxSignatureResponse {
        peer_output_prv_key_share: share(f),
    })?;
    for (model, peers_share) in [(buyer, f), (seller, g)] {
        let request = CloseTradeRequest {
            my_output_peers_prv_key_share: share(peers_share),
            ..Default::default()
        };
        let response = CloseTradeResponse {
            peer_output_prv_key_share: share(*model.my_private_key_share_for_peer_output()?),
            penalty_tx: Some(bdk_wallet::bitcoin::consensus::serialize(
                model.signed_penalty_tx()?,
            )),
            ..Default::default()
        };
        sent += &serde_json::to_string(&request)?;
        sent += &serde_json::to_string(&response)?;
    }

    // The leaf keys of E_B and E_S are the buyer's share of P' and the seller's share of Q',
    // which are never released.
    let p_b = *buyer.keys.buyer_payout_ctx.my_key_share()?.prv_key()?;
    let q_s = *seller.keys.seller_payout_ctx.my_key_share()?.prv_key()?;
    let escrow_script =
        |key_ctx: &protocol::multisig::KeyCtx, leaf_key: &Scalar| -> Result<ScriptBuf> {
            let leaf_key = leaf_key.base_point_mul().to_public_key().into();
            let merkle_root = protocol::script_paths::warning_escrow_merkle_root(
                &leaf_key,
                protocol::timelocks::REGTEST_TIMELOCKS.claim_lock_time(),
            )?;
            Ok(key_ctx
                .with_taproot_tweak(Some(&merkle_root))?
                .p2tr_address(Network::Regtest)
                .script_pubkey())
        };
    let buyers_escrow = buyer
        .buyer_txs
        .warning
        .builder
        .escrow_address()?
        .script_pubkey();
    assert_eq!(
        buyers_escrow,
        escrow_script(&buyer.keys.seller_payout_ctx, &p_b)?
    );
    let sellers_escrow = seller
        .seller_txs
        .warning
        .builder
        .escrow_address()?
        .script_pubkey();
    assert_eq!(
        sellers_escrow,
        escrow_script(&seller.keys.buyer_payout_ctx, &q_s)?
    );
    assert!([p_b, q_s].iter().all(|leaf| *leaf != f && *leaf != g));

    // Each trader holds the full key of its own payout, whose tweaks give the peer's escrow.
    let secrets = vec![
        (p_b, "p_b"),
        (q_s, "q_s"),
        (
            *buyer.keys.buyer_payout_ctx.aggregated_key()?.prv_key()?,
            "full key of P'",
        ),
        (
            *seller.keys.seller_payout_ctx.aggregated_key()?.prv_key()?,
            "full key of Q'",
        ),
        (f, "share released at F"),
        (g, "share released at G"),
    ];
    Ok((sent, secrets))
}

#[test]
fn leaf_key_secrets_and_full_escrow_keys_appear_in_no_message_or_log() -> Result<()> {
    // INV-0001-16, for all four roles. The shares released at F and G travel only in their
    // redacted fields.
    for buyer_is_maker in [true, false] {
        let log = CapturedLog::global();
        let (sent, secrets) = cooperative_trade_messages(buyer_is_maker)?;
        let log = log.contents();
        assert!(
            log.contains("Updating trade state."),
            "the capture works: {log}"
        );
        assert!(sent.contains("<redacted>"));
        for (secret, name) in secrets {
            for form in secret_forms(&secret)? {
                assert!(
                    !sent.contains(&form),
                    "{name} in a message ({buyer_is_maker})"
                );
                assert!(!log.contains(&form), "{name} in the log ({buyer_is_maker})");
            }
        }
    }
    // The search finds a secret in a field that is not redacted.
    let secret = Scalar::one();
    let control = serde_json::to_string(&DepositPsbt {
        deposit_psbt: secret.serialize().to_vec(),
    })?;
    assert!(
        secret_forms(&secret)?
            .iter()
            .any(|form| control.contains(form))
    );
    Ok(())
}

/// The receiver list for `available_msat`, split evenly between two addresses, in `order`.
fn two_receivers(available_msat: u64, swapped: bool) -> Vec<Receiver> {
    receivers_with(available_msat, FEE_RATE, [0.5, 0.5], swapped)
}

/// Two receivers that share `available_msat` in the ratio of `shares` at `fee_rate`, in reverse
/// order if `swapped`.
fn receivers_with(
    available_msat: u64,
    fee_rate: FeeRate,
    [first_share, second_share]: [f64; 2],
    swapped: bool,
) -> Vec<Receiver> {
    //noinspection SpellCheckingInspection
    let [first, second] = [
        RECEIVER_ADDRESS,
        "bcrt1phhl8d90r9haqwtvw2cv4ryjl8tlnqrv48nhpy7yyks5du6mr66xq5nlwhz",
    ]
    .map(|a| {
        a.parse::<Address<_>>()
            .expect("valid address")
            .assume_checked()
    });
    let mut receivers = Receiver::compute_receivers_from_shares(
        vec![(first, first_share), (second, second_share)],
        available_msat,
        fee_rate,
    )
    .expect("enough for two receivers")
    .to_vec();
    if swapped {
        receivers.reverse();
    }
    receivers
}

// The setters keep the first value, so these replace the builders `TradeModel::new` set up.

fn warning_lock_of_6(t: &mut Trader) {
    for txs in [&mut t.model.buyer_txs, &mut t.model.seller_txs] {
        txs.warning.builder = WarningTxBuilder::default();
        txs.warning
            .builder
            .set_lock_time(relative::LockTime::from_height(6));
    }
}

fn redirect_lock_of_2(t: &mut Trader) {
    for txs in [&mut t.model.buyer_txs, &mut t.model.seller_txs] {
        txs.redirect.builder = RedirectTxBuilder::default();
        txs.redirect
            .builder
            .set_lock_time(relative::LockTime::from_height(2));
    }
}

/// INV-0002-05 for C, which is in the claim leaf of each escrow and in the Claim Txs: as a peer
/// with another profile would hold it, in both.
fn claim_lock_of_6(t: &mut Trader) {
    claim_leaf_lock_of_6(t);
    claim_tx_lock_of_6(t);
}

/// As [`claim_lock_of_6`], in the claim leaf of each escrow only: the Warning Txs pay to another
/// escrow key.
fn claim_leaf_lock_of_6(t: &mut Trader) {
    t.model.timelocks.claim = 6;
}

/// As [`claim_lock_of_6`], in the Claim Txs only: their sequence differs.
fn claim_tx_lock_of_6(t: &mut Trader) {
    for txs in [&mut t.model.buyer_txs, &mut t.model.seller_txs] {
        txs.claim.builder = ClaimTxBuilder::default();
        txs.claim
            .builder
            .set_lock_time(relative::LockTime::from_height(6));
    }
}

#[test]
fn traders_that_disagree_on_the_prepared_txs_fail_before_the_deposit_is_signed() -> Result<()> {
    // INV-0001-19 (fail closed). The seller's side diverges; the outputs hash case is in
    // `the_buyer_signs_only_the_swap_sighash_it_computes_itself`. Each trader computes its
    // receivers from its own redirection amount and fee rate, as its client would.
    // TODO(INV-0001-19): not driven to divergence yet: the Redirect Tx version (a constant
    //  without a test hook; like the lock it is part of the signed message), the deposit amounts
    //  and the trade fee receiver.
    use protocol::transaction::NetworkParams as _;
    type Diverge = fn(&mut Trader);
    type SellerReceivers = fn(u64, FeeRate) -> Vec<Receiver>;
    let network = Network::Regtest;
    let agreed: SellerReceivers =
        |available, fee_rate| receivers_with(available, fee_rate, [0.5, 0.5], false);
    let cases: [(&str, Diverge, SellerReceivers); 9] = [
        ("warning lock", warning_lock_of_6, agreed),
        ("redirect lock", redirect_lock_of_2, agreed),
        ("claim lock", claim_lock_of_6, agreed),
        ("claim lock in the leaf", claim_leaf_lock_of_6, agreed),
        ("claim lock in the Claim Txs", claim_tx_lock_of_6, agreed),
        (
            "prepared fee rate",
            |t| t.prepared_fee_rate = FeeRate::from_sat_per_kwu(2_600),
            agreed,
        ),
        (
            "receiver address",
            |_| {},
            |available, _| receivers(available),
        ),
        (
            "receiver order",
            |_| {},
            |available, fee_rate| receivers_with(available, fee_rate, [0.5, 0.5], true),
        ),
        (
            "receiver amounts",
            |_| {},
            |available, fee_rate| receivers_with(available, fee_rate, [0.6, 0.4], false),
        ),
    ];
    assert_ne!(
        network.warning_lock_time(),
        relative::LockTime::from_height(6)
    );
    assert_ne!(
        network.redirect_lock_time(),
        relative::LockTime::from_height(2)
    );
    assert_ne!(
        network.claim_lock_time(),
        relative::LockTime::from_height(6)
    );
    for (name, diverge, seller_receivers) in cases {
        let mut trade = Trade::new(true)?;
        diverge(&mut trade.seller);
        let [buyers_nonces, sellers_nonces] = trade.exchange_nonce_shares()?;
        let buyer_receivers = agreed(
            buyers_nonces.redirection_amount_msat,
            trade.buyer.prepared_fee_rate,
        );
        let seller_receivers = seller_receivers(
            sellers_nonces.redirection_amount_msat,
            trade.seller.prepared_fee_rate,
        );
        let from_buyer = trade
            .buyer
            .get_partial_signatures(sellers_nonces, &buyer_receivers)?;
        let from_seller = trade
            .seller
            .get_partial_signatures(buyers_nonces, &seller_receivers)?;
        // Each trader's partial signatures are for txs the other did not build.
        for result in [
            trade.buyer.sign_deposit_tx(from_seller),
            trade.seller.sign_deposit_tx(from_buyer),
        ] {
            let error = result.expect_err(name);
            assert!(
                matches!(
                    error.downcast_ref(),
                    Some(ProtocolErrorKind::Multisig(
                        MultisigErrorKind::InvalidPeersPartialSig
                    ))
                ),
                "{name}: {error:?}"
            );
        }
        for trader in [&trade.buyer, &trade.seller] {
            assert_eq!(trader.model.state, TradeState::Init, "{name}");
            let psbt = trader.model.deposit_tx.builder.psbt()?;
            assert!(
                psbt.inputs
                    .iter()
                    .all(|i| i.final_script_witness.is_none() && i.tap_key_sig.is_none()),
                "{name}"
            );
        }
    }
    Ok(())
}

#[test]
fn traders_whose_timing_policies_differ_on_the_same_locks_still_agree() -> Result<()> {
    // INV-0002-05: the timing policy is local and in no tx, so a peer with other margins builds
    // and signs the same txs.
    let mut trade = Trade::new(true)?;
    trade.seller.model.timing = protocol::timelocks::TimingPolicy {
        response_margin: 1,
        swap_margin: 1,
        ..protocol::timelocks::REGTEST_TIMING
    };
    assert_ne!(trade.seller.model.timing, trade.buyer.model.timing);
    let nonces = trade.exchange_nonce_shares()?;
    let partial_signatures = trade.exchange_partial_signatures(nonces)?;
    trade.sign_deposit_txs(partial_signatures)?;
    assert_eq!(
        trade.buyer.model.deposit_psbt()?.unsigned_tx,
        trade.seller.model.deposit_psbt()?.unsigned_tx
    );
    Ok(())
}

#[test]
fn after_our_warning_no_key_share_is_released_and_no_normal_close_follows() -> Result<()> {
    // INV-0002-13, the converse of the test above: once a trader is in its own Warning state, it
    // yields no key share for the peer's payout, and no release or cooperative close follows,
    // even with the peer's share for its own payout at hand.
    let mut trade = trade_with_signed_swap_tx()?;
    // Each trader's key share for the other's payout, taken out of band.
    let buyers_share = *trade
        .buyer
        .model
        .keys
        .peers_payout_ctx()
        .my_key_share()?
        .prv_key()?;
    let sellers_share = *trade
        .seller
        .model
        .keys
        .peers_payout_ctx()
        .my_key_share()?
        .prv_key()?;
    for (trader, peers_share) in [
        (&mut trade.buyer, sellers_share),
        (&mut trade.seller, buyers_share),
    ] {
        let model = &mut trader.model;
        model.decide_to_post_my_warning_tx()?;
        let own = model.state;
        assert!(
            model.my_private_key_share_for_peer_output().is_err(),
            "{own:?}"
        );
        // A ready-to-release state lies behind or off the order: no change, an error or a no-op.
        assert!(
            !matches!(model.set_buyer_ready_to_release(), Ok(true)),
            "{own:?}"
        );
        assert!(
            !matches!(model.set_seller_ready_to_release(), Ok(true)),
            "{own:?}"
        );
        assert_eq!(model.state, own);
        assert!(
            model.my_private_key_share_for_peer_output().is_err(),
            "{own:?}"
        );
        model.set_peer_private_key_share_for_my_output(peers_share)?;
        assert!(
            model
                .close_trade(ClosureType::Cooperative, &mut trader.wallet)
                .is_err(),
            "{own:?}"
        );
        assert_eq!(trader.model.state, own);
        assert!(
            trader.model.my_private_key_share_for_peer_output().is_err(),
            "{own:?}"
        );
    }
    Ok(())
}

/// Whether the node of `env` would take `tx` into its mempool now, or why not.
pub(crate) fn mempool_accepts(env: &TestEnv, tx: &Transaction) -> Result<Result<(), String>> {
    let answer = env
        .bitcoind_client()
        .test_mempool_accept(std::slice::from_ref(tx))?;
    let answer = answer
        .0
        .first()
        .ok_or_else(|| anyhow::anyhow!("no answer for {}", tx.compute_txid()))?;
    Ok(if answer.allowed {
        Ok(())
    } else {
        Err(answer.reject_reason.clone().unwrap_or_default())
    })
}

/// Mines blocks until the node of `env` accepts `tx`, which it may refuse only for its relative
/// lock until then, and returns how many blocks that took.
pub(crate) fn blocks_until_accepted(env: &mut TestEnv, tx: &Transaction) -> Result<u32> {
    for blocks in 0..20 {
        match mempool_accepts(env, tx)? {
            Ok(()) => return Ok(blocks),
            Err(reason) if reason == "non-BIP68-final" => {
                env.mine_block()?;
            }
            Err(reason) => anyhow::bail!("{} refused: {reason}", tx.compute_txid()),
        }
    }
    anyhow::bail!("{} not accepted after 20 blocks", tx.compute_txid())
}

#[test]
fn a_bitcoin_node_accepts_each_prepared_tx_exactly_from_its_first_valid_height() -> Result<()> {
    // INV-0001-08, 11, 15 on regtest, for the txs the live TradeModel path builds: the seller's
    // Warning Tx and its answers, the buyer's Redirect Tx and Penalty Tx and the seller's Claim
    // Tx.
    use protocol::fees::FEE_RATE_FLOOR as MIN_FEE_RATE;
    use protocol::transaction::NetworkParams as _;
    let blocks = |lock: relative::LockTime| lock.to_consensus_u32();
    let network = Network::Regtest;
    let mut env = TestEnv::new()?;
    let version = env.bitcoind_client().get_network_info()?.version;
    assert!(
        version >= 280_000,
        "TRUC relay needs Bitcoin Core 28, the node is {version}"
    );

    let mut trade = Trade::with_wallets(true, |role| {
        TestWallet::funded_on_chain(&mut env, Trader::keychain(role))
    })?;
    let nonce_shares = trade.exchange_nonce_shares()?;
    let partial_signatures = trade.exchange_partial_signatures(nonce_shares)?;
    trade.sign_deposit_txs(partial_signatures)?;
    let deposit_tx = trade
        .buyer
        .model
        .signed_deposit_tx_with(trade.seller.model.deposit_psbt()?.clone())?;
    mempool_accepts(&env, &deposit_tx)?.map_err(anyhow::Error::msg)?;
    env.broadcast(&deposit_tx)?;
    env.mine_block()?;

    // The buyer gets the seller's key share (message F), so it can sign the Penalty Tx.
    trade.release_swap_partial_signature()?;
    let seller = &mut trade.seller.model;
    seller.compute_signed_swap_tx()?;
    seller.set_seller_ready_to_release()?;
    let sellers_share = *seller.my_private_key_share_for_peer_output()?;
    trade
        .buyer
        .model
        .set_peer_private_key_share_for_my_output(sellers_share)?;
    let (buyer, seller) = (&trade.buyer.model, &trade.seller.model);
    let warning_tx = seller.seller_txs.warning.builder.signed_tx()?.clone();
    let redirect_tx = buyer.buyer_txs.redirect.builder.signed_tx()?.clone();
    let claim_tx = seller.seller_txs.claim.builder.signed_tx()?.clone();
    let penalty_txs = [
        MIN_FEE_RATE,
        FeeRate::from_sat_per_kwu(4 * FEE_RATE.to_sat_per_kwu()),
    ]
    .map(|fee_rate| buyer.sign_penalty_tx(fee_rate));

    // The Warning Tx from the block its lock ends in.
    assert_eq!(
        blocks_until_accepted(&mut env, &warning_tx)?,
        blocks(network.warning_lock_time()) - 1
    );
    env.broadcast(&warning_tx)?;
    // The version 3 Redirect Tx only once the Warning Tx has one confirmation.
    assert_eq!(
        blocks_until_accepted(&mut env, &redirect_tx)?,
        blocks(network.redirect_lock_time())
    );
    // The Penalty Tx at any fee rate down to the floor.
    for penalty_tx in penalty_txs {
        mempool_accepts(&env, &penalty_tx?)?.map_err(anyhow::Error::msg)?;
    }
    // The Claim Tx from the block its lock ends in.
    assert_eq!(
        blocks_until_accepted(&mut env, &claim_tx)?,
        blocks(network.claim_lock_time()) - 1
    );
    env.broadcast(&redirect_tx)?;
    env.mine_block()?;
    assert!(
        mempool_accepts(&env, &claim_tx)?.is_err(),
        "the escrow is spent"
    );
    Ok(())
}

impl TestWallet {
    /// Tells the wallet that `tx` is in the block `block`, as a chain sync would.
    fn record_confirmed(&mut self, tx: &Transaction, block: BlockId) -> Result<()> {
        let mut tx_update = TxUpdate::default();
        tx_update.anchors = [(
            ConfirmationBlockTime {
                block_id: block,
                confirmation_time: 0,
            },
            tx.compute_txid(),
        )]
        .into();
        tx_update.txs = vec![Arc::new(tx.clone())];
        let chain = self.wallet.latest_checkpoint().insert(block);
        self.wallet.apply_update(Update {
            chain: Some(chain),
            tx_update,
            ..Update::default()
        })?;
        Ok(())
    }
}

impl TestWallet {
    /// Gives the wallet one more confirmed coin of `value`, in a block above its tip.
    pub(crate) fn add_confirmed_coin(&mut self, value: Amount) -> Result<OutPoint> {
        let script_pubkey = self
            .wallet
            .reveal_next_address(KeychainKind::External)
            .script_pubkey();
        let tx = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![TxOut {
                value,
                script_pubkey,
            }],
        };
        let height = self.wallet.latest_checkpoint().height() + 1;
        self.record_confirmed(
            &tx,
            BlockId {
                height,
                hash: BlockHash::all_zeros(),
            },
        )?;
        Ok(OutPoint::new(tx.compute_txid(), 0))
    }
}

#[test]
fn our_warning_tx_pays_its_presigned_rate_from_its_two_inputs_and_has_its_anchor() -> Result<()> {
    let trade = Trade::set_up(true)?;
    for model in [&trade.buyer.model, &trade.seller.model] {
        let own = model.my_warning_tx()?;
        assert_eq!(own.anchor_vout, 1, "escrow first, anchor second");
        let paid: Amount = own.tx.output.iter().map(|o| o.value).sum();
        assert_eq!(own.spent, paid + own.fee);
        let rate = own.fee / own.tx.weight();
        let just_above = FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() + 5);
        assert!(rate >= FEE_RATE && rate < just_above, "{rate}");
    }
    Ok(())
}

#[test]
fn our_warning_is_decided_only_from_a_state_with_an_edge_to_it_and_no_error_state() -> Result<()> {
    // INV-0004-10 for posting our Warning Tx, and the state order for the rest.
    let mut trade = trade_with_signed_swap_tx()?;
    let buyer = &mut trade.buyer.model;
    buyer.decide_to_post_my_warning_tx()?;
    assert_eq!(buyer.state, TradeState::BuyersWarning);
    buyer.decide_to_post_my_warning_tx()?;
    assert_eq!(
        buyer.state,
        TradeState::BuyersWarning,
        "a retry is no change"
    );

    let seller = &mut trade.seller.model;
    seller.error_state = Some(protocol::state::TradeErrorState::Reorged {
        txid: bdk_wallet::bitcoin::Txid::all_zeros(),
        block: BlockHash::all_zeros(),
    });
    assert!(matches!(
        seller.decide_to_post_my_warning_tx(),
        Err(ProtocolErrorKind::InErrorState)
    ));
    assert_eq!(seller.state, TradeState::BuyerReadyToRelease);
    seller.error_state = None;
    // Once the seller revealed its key share for the buyer's payout, its Warning Tx would let it
    // take back what it gave.
    seller.set_seller_ready_to_release()?;
    assert!(matches!(
        seller.decide_to_post_my_warning_tx(),
        Err(ProtocolErrorKind::IllegalStateTransition { .. })
    ));
    assert_eq!(seller.state, TradeState::SellerReadyToRelease);

    // A closed trade posts no Warning Tx either.
    let mut trade = Trade::set_up(true)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    for model in [&mut trade.buyer.model, &mut trade.seller.model] {
        let closed = model.state;
        assert!(model.decide_to_post_my_warning_tx().is_err());
        assert_eq!(model.state, closed);
    }
    Ok(())
}

/// The node's floor for a new tx, as `CoreRpcChain::relay_floor` reads it.
fn node_relay_floor(client: &bdk_bitcoind_rpc::bitcoincore_rpc::Client) -> Result<FeeRate> {
    use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
    let info = client.get_mempool_info()?;
    // The conversion the daemon's backend reads its relay floor with.
    Ok(crate::chain_backend::rate_of_per_kvb(
        info.mempool_min_fee.max(info.min_relay_tx_fee),
    ))
}

pub(crate) fn tip_of(env: &TestEnv) -> Result<u32> {
    Ok(u32::try_from(env.block_count()?)?)
}

/// Mines a block of exactly `txs`, from the mempool, and returns its height.
pub(crate) fn mine_exactly(env: &TestEnv, txs: &[&Transaction]) -> Result<u32> {
    use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
    let client = env.bitcoin_core_rpc_client()?;
    let address = client.get_new_address(None, None)?.assume_checked();
    let txids: Vec<String> = txs.iter().map(|tx| tx.compute_txid().to_string()).collect();
    let _: serde_json::Value = client.call(
        "generateblock",
        &[
            serde_json::json!(address.to_string()),
            serde_json::json!(txids),
        ],
    )?;
    tip_of(env)
}

/// Sends large `OP_RETURN` fillers from confirmed coins of the node, at 5 sat/vB and up, until the
/// node's minimum for a new tx passes `rate` (its mempool is to be small), and returns that
/// minimum.
pub(crate) fn fill_mempool_above(
    client: &bdk_bitcoind_rpc::bitcoincore_rpc::Client,
    rate: FeeRate,
) -> Result<FeeRate> {
    use anyhow::Context as _;
    use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
    let mut coins = client
        .list_unspent(Some(1), None, None, None, None)?
        .into_iter();
    let data_output = serde_json::json!([{ "data": "00".repeat(99_000) }]);
    // From above the minimum, so that a second fill raises it again.
    let first = node_relay_floor(client)?.to_sat_per_vb_ceil().max(4) + 1;
    for sat_per_vb in first..first + 195 {
        let floor = node_relay_floor(client)?;
        if floor > rate {
            return Ok(floor);
        }
        let coin = coins
            .next()
            .context("out of coins to fill the mempool with")?;
        let inputs = serde_json::json!([{ "txid": coin.txid.to_string(), "vout": coin.vout }]);
        let raw: String = client.call("createrawtransaction", &[inputs, data_output.clone()])?;
        let funded: serde_json::Value = client.call(
            "fundrawtransaction",
            &[
                serde_json::json!(raw),
                serde_json::json!({ "add_inputs": false, "fee_rate": sat_per_vb }),
            ],
        )?;
        let signed: serde_json::Value =
            client.call("signrawtransactionwithwallet", &[funded["hex"].clone()])?;
        let _: serde_json::Value = client.call("sendrawtransaction", &[signed["hex"].clone()])?;
    }
    anyhow::bail!("the mempool minimum never passed {rate}")
}

/// A trade on `env` whose prepared txs and receivers are at `fee_rate`, with its Deposit Tx
/// confirmed and known to both wallets, which hold their change from it.
pub(crate) fn trade_with_a_confirmed_deposit_at(
    env: &mut TestEnv,
    fee_rate: FeeRate,
) -> Result<(Trade, Transaction)> {
    let mut trade = Trade::with_wallets(true, |role| {
        TestWallet::funded_on_chain(env, Trader::keychain(role))
    })?;
    trade.buyer.prepared_fee_rate = fee_rate;
    trade.seller.prepared_fee_rate = fee_rate;
    let [from_buyer, from_seller] = trade.exchange_nonce_shares()?;
    // The receivers of the Redirect Tx at the same rate.
    let receivers = receivers_with(
        from_seller.redirection_amount_msat,
        fee_rate,
        [0.5, 0.5],
        false,
    );
    let partial_signatures = [
        trade
            .buyer
            .get_partial_signatures(from_seller, &receivers)?,
        trade
            .seller
            .get_partial_signatures(from_buyer, &receivers)?,
    ];
    trade.sign_deposit_txs(partial_signatures)?;
    let deposit_tx = trade
        .buyer
        .model
        .signed_deposit_tx_with(trade.seller.model.deposit_psbt()?.clone())?;
    env.broadcast(&deposit_tx)?;
    let hash = env.mine_block()?;
    let height = u32::try_from(env.block_count()?)?;
    for trader in [&mut trade.buyer, &mut trade.seller] {
        trader
            .wallet
            .record_confirmed(&deposit_tx, BlockId { height, hash })?;
    }
    Ok((trade, deposit_tx))
}

/// Submits `parent` and `child` with `submitpackage`, mines a block of exactly the two, checks
/// that both confirmed in it and returns its height.
fn package_confirms(
    env: &TestEnv,
    client: &bdk_bitcoind_rpc::bitcoincore_rpc::Client,
    parent: &Transaction,
    child: &Transaction,
) -> Result<u32> {
    use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
    use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
    let package: serde_json::Value = client.call(
        "submitpackage",
        &[serde_json::json!([
            serialize_hex(parent),
            serialize_hex(child)
        ])],
    )?;
    assert_eq!(package["package_msg"], "success", "{package}");
    let tip = tip_of(env)?;
    let height = mine_exactly(env, &[parent, child])?;
    assert_eq!(height, tip + 1);
    for tx in [parent, child] {
        let info = client.get_raw_transaction_info(&tx.compute_txid(), None)?;
        assert_eq!(info.confirmations, Some(1), "{}", tx.compute_txid());
    }
    Ok(height)
}

#[test]
fn low_fee_warning_and_redirect_txs_are_bumped_by_cpfp_children_on_regtest() -> Result<()> {
    // RW-31 and ADR-0003 D4 (b): a Warning Tx presigned at the floor, refused alone once the
    // node's mempool minimum has risen above it, goes out and confirms with a child of its anchor
    // and a confirmed coin of the poster's wallet, at the target the bump policy computes. Then
    // RW-25 and INV-0003-13 on a node that enforces BIP 431: the peer's version 3 Redirect Tx,
    // refused alone as well, goes out and confirms with a version 3 child of its anchor.
    use anyhow::Context as _;
    use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
    use protocol::fees::{self, BumpInput, FEE_RATE_FLOOR};
    use wallet::cpfp::{CpfpFunding, CpfpRequest};

    let mut config = testenv::Config::default();
    config.bitcoind.args.extend([
        "-maxmempool=5",
        "-datacarriersize=100000",
        "-minrelaytxfee=0.00001",
    ]);
    let mut env = TestEnv::new_with_conf(config)?;
    env.mine_blocks(300)?;
    let (mut trade, deposit_tx) = trade_with_a_confirmed_deposit_at(&mut env, FEE_RATE_FLOOR)?;

    let warning_tx = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let spent: Amount = warning_tx
        .input
        .iter()
        .map(|input| deposit_tx.output[input.previous_output.vout as usize].value)
        .sum();
    let paid: Amount = warning_tx.output.iter().map(|output| output.value).sum();
    let warning_fee = spent - paid;
    let warning_rate = warning_fee / warning_tx.weight();
    assert!(warning_rate >= FEE_RATE_FLOOR && warning_rate < FeeRate::from_sat_per_kwu(300));
    blocks_until_accepted(&mut env, &warning_tx)?;

    let client = env.bitcoin_core_rpc_client()?;
    // The node setup the filler relies on, so that a node that ignores it fails here, by name.
    let mempool: serde_json::Value = client.call("getmempoolinfo", &[])?;
    assert_eq!(mempool["loaded"], true, "{mempool}");
    assert_eq!(mempool["maxmempool"], 5_000_000, "-maxmempool=5: {mempool}");
    let relay_floor = fill_mempool_above(&client, warning_rate)?;
    let refused = mempool_accepts(&env, &warning_tx)?.expect_err("refused alone");
    assert!(refused.contains("min fee not met"), "{refused}");

    let target = fees::bump_target(
        fees::bump_policy(Network::Regtest),
        &BumpInput {
            presigned: warning_rate,
            estimate: Some(crate::fee_estimate::REGTEST_FEE_ESTIMATE),
            relay_floor: Some(relay_floor),
            previous_target: None,
            blocks_to_deadline: None,
            blocks_since_bump: 0,
        },
    );
    assert_eq!(target, relay_floor);
    let anchor = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .anchor_address()?
        .script_pubkey();
    let own_vout = warning_tx
        .output
        .iter()
        .position(|output| output.script_pubkey == anchor)
        .context("the anchor")?;
    let child = trade.seller.wallet.build_cpfp_child(&CpfpRequest {
        parent: &warning_tx,
        own_vout: u32::try_from(own_vout)?,
        parent_fee: warning_fee,
        target,
        funding: CpfpFunding::WalletCoins,
        max_package_fee: fees::bump_spend_cap(spent),
        replaces: None,
    })?;
    assert_eq!(child.version, warning_tx.version);
    assert_eq!(child.input.len(), 2, "the anchor and the deposit change");

    let h_w = package_confirms(&env, &client, &warning_tx, &child)?;

    // The buyer's answer, valid from h_W (R = 1), at the floor as well.
    let escrow = warning_tx.output[0].value;
    let h_r = redirect_confirms_with_a_truc_child(&env, &client, &mut trade.buyer, escrow)?;
    assert_eq!(h_r, h_w + 1);
    Ok(())
}

/// The Redirect Tx of `trader`, the buyer, refused alone at the node's minimum, goes
/// out with a version 3 child of its anchor from the buyer's wallet; returns the block both are
/// in. `escrow` is the value of the Warning escrow it spends.
fn redirect_confirms_with_a_truc_child(
    env: &TestEnv,
    client: &bdk_bitcoind_rpc::bitcoincore_rpc::Client,
    trader: &mut Trader,
    escrow: Amount,
) -> Result<u32> {
    use anyhow::Context as _;
    use protocol::fees;
    use wallet::cpfp::{CpfpFunding, CpfpRequest};

    let redirect_tx = trader.model.buyer_txs.redirect.builder.signed_tx()?.clone();
    assert_eq!(
        redirect_tx.version,
        protocol::transaction::REDIRECT_TX_VERSION
    );
    let refused = mempool_accepts(env, &redirect_tx)?.expect_err("refused alone");
    assert!(refused.contains("min fee not met"), "{refused}");
    let redirect_paid: Amount = redirect_tx.output.iter().map(|output| output.value).sum();
    let anchor = trader
        .model
        .buyer_txs
        .redirect
        .builder
        .anchor_address()?
        .script_pubkey();
    let own_vout = redirect_tx
        .output
        .iter()
        .position(|output| output.script_pubkey == anchor)
        .context("the Redirect Tx's anchor")?;
    let child = trader.wallet.build_cpfp_child(&CpfpRequest {
        parent: &redirect_tx,
        own_vout: u32::try_from(own_vout)?,
        parent_fee: escrow - redirect_paid,
        target: node_relay_floor(client)?,
        funding: CpfpFunding::WalletCoins,
        max_package_fee: fees::bump_spend_cap(escrow),
        replaces: None,
    })?;
    assert_eq!(child.version, protocol::transaction::TRUC_TX_VERSION);
    assert!(child.vsize() <= 1_000, "{}", child.vsize());
    package_confirms(env, client, &redirect_tx, &child)
}

#[test]
fn the_redirect_and_the_claim_race_exactly_at_the_boundary_heights() -> Result<()> {
    // INV-0002-09 on regtest (R = 1, C = 5) and ADR-0002 D5, for a Warning Tx of each trader:
    // from the Warning Tx's block h_W, a Redirect Tx mined in block h_W + C - 1, the last block
    // the Claim Tx cannot be in, wins; one not mined by then races a Claim Tx, which a block
    // h_W + C can hold and which then takes the escrow. The node agrees with the tips
    // `TimelockParams` computes, and `choose_response` (INV-0002-10) answers with the Redirect
    // Tx by the tip at which it still wins.
    use protocol::timelocks::{REGTEST_TIMING, Response, ResponseInput, choose_response};
    let timelocks = protocol::timelocks::REGTEST_TIMELOCKS;
    let response_at = |h_w: u32, tip: u32| {
        choose_response(
            &timelocks,
            &REGTEST_TIMING,
            &ResponseInput {
                key_held: false,
                warning_height: h_w,
                start_tip: h_w,
                messages_processed: false,
                tip,
            },
        )
    };
    let mut env = TestEnv::new()?;
    for (seller_posts, redirect_first) in
        [(true, true), (true, false), (false, true), (false, false)]
    {
        let case = format!("seller posts: {seller_posts}, redirect first: {redirect_first}");
        let mut trade = Trade::with_wallets(true, |role| {
            TestWallet::funded_on_chain(&mut env, Trader::keychain(role))
        })?;
        let nonce_shares = trade.exchange_nonce_shares()?;
        let partial_signatures = trade.exchange_partial_signatures(nonce_shares)?;
        trade.sign_deposit_txs(partial_signatures)?;
        let (buyer, seller) = (&trade.buyer.model, &trade.seller.model);
        let deposit_tx = buyer.signed_deposit_tx_with(seller.deposit_psbt()?.clone())?;
        env.broadcast(&deposit_tx)?;
        env.mine_block()?;
        // The poster's Warning Tx and Claim Tx, and the other trader's Redirect Tx.
        let (warning_tx, claim_tx, redirect_tx) = if seller_posts {
            (
                seller.seller_txs.warning.builder.signed_tx()?.clone(),
                seller.seller_txs.claim.builder.signed_tx()?.clone(),
                buyer.buyer_txs.redirect.builder.signed_tx()?.clone(),
            )
        } else {
            (
                buyer.buyer_txs.warning.builder.signed_tx()?.clone(),
                buyer.buyer_txs.claim.builder.signed_tx()?.clone(),
                seller.seller_txs.redirect.builder.signed_tx()?.clone(),
            )
        };
        blocks_until_accepted(&mut env, &warning_tx)?;
        env.broadcast(&warning_tx)?;
        let h_w = mine_exactly(&env, &[&warning_tx])?;
        assert_eq!(
            response_at(h_w, h_w),
            Response::Wait,
            "{case}: the grace runs"
        );

        while tip_of(&env)? < timelocks.first_claim_tip(h_w) - 1 {
            env.mine_block()?;
        }
        // Tip h_W + C - 2: the Redirect Tx is valid, the Claim Tx not yet, and the daemon has
        // chosen the Redirect Tx, at its response deadline at the latest.
        let last_tip = tip_of(&env)?;
        assert!(last_tip >= timelocks.first_redirect_tip(h_w), "{case}");
        assert!(
            last_tip >= REGTEST_TIMING.response_deadline(&timelocks, h_w),
            "{case}"
        );
        assert_eq!(response_at(h_w, last_tip), Response::Redirect, "{case}");
        assert_eq!(
            mempool_accepts(&env, &claim_tx)?,
            Err("non-BIP68-final".to_owned()),
            "{case}"
        );
        mempool_accepts(&env, &redirect_tx)?.map_err(anyhow::Error::msg)?;
        if redirect_first {
            env.broadcast(&redirect_tx)?;
            let height = mine_exactly(&env, &[&redirect_tx])?;
            assert_eq!(height, h_w + u32::from(timelocks.claim) - 1, "{case}");
            assert_eq!(
                mempool_accepts(&env, &claim_tx)?,
                Err("missing-inputs".to_owned()),
                "{case}: the escrow is spent"
            );
            continue;
        }
        env.mine_block()?;
        // Tip h_W + C - 1, the first claim tip: both are valid and race for block h_W + C.
        assert_eq!(tip_of(&env)?, timelocks.first_claim_tip(h_w), "{case}");
        mempool_accepts(&env, &claim_tx)?.map_err(anyhow::Error::msg)?;
        mempool_accepts(&env, &redirect_tx)?.map_err(anyhow::Error::msg)?;
        env.broadcast(&claim_tx)?;
        let height = mine_exactly(&env, &[&claim_tx])?;
        assert_eq!(height, h_w + u32::from(timelocks.claim), "{case}");
        assert_eq!(
            mempool_accepts(&env, &redirect_tx)?,
            Err("missing-inputs".to_owned()),
            "{case}: too late"
        );
    }
    Ok(())
}

#[test]
fn an_unconfirmed_redirect_at_the_first_claim_tip_is_not_displaced_by_the_claim() -> Result<()> {
    // SR-17 with both txs valid at tip h_W + C - 1 and the Redirect Tx already in the mempool:
    // the Claim Tx, presigned at the same rate but the smaller tx, pays less and cannot replace
    // it, and block h_W + C holds the Redirect Tx. This characterizes a node today. A Redirect
    // Tx priced out by the market needs the reserve child of ADR-0003 D4 (e) (INV-0003-11, not
    // built, a mainnet gate) to get into the mempool first; that race is the reserve's test.
    use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
    let timelocks = protocol::timelocks::REGTEST_TIMELOCKS;
    let mut env = TestEnv::new()?;
    let (trade, _) = trade_with_a_confirmed_deposit_at(&mut env, FEE_RATE)?;
    let (buyer, seller) = (&trade.buyer.model, &trade.seller.model);
    let warning_tx = seller.seller_txs.warning.builder.signed_tx()?.clone();
    let claim_tx = seller.seller_txs.claim.builder.signed_tx()?.clone();
    let redirect_tx = buyer.buyer_txs.redirect.builder.signed_tx()?.clone();
    let paid = |tx: &Transaction| tx.output.iter().map(|o| o.value).sum::<Amount>();
    assert!(
        paid(&claim_tx) > paid(&redirect_tx),
        "from one escrow, the Claim Tx pays the smaller fee"
    );
    blocks_until_accepted(&mut env, &warning_tx)?;
    env.broadcast(&warning_tx)?;
    let h_w = mine_exactly(&env, &[&warning_tx])?;
    while tip_of(&env)? < timelocks.first_claim_tip(h_w) - 1 {
        env.mine_block()?;
    }
    env.broadcast(&redirect_tx)?;
    // An empty block: the Redirect Tx waits in the mempool while the Claim Tx's lock ends.
    assert_eq!(
        mine_exactly(&env, &[])?,
        timelocks.first_claim_tip(h_w),
        "tip h_W + C - 1"
    );
    let refused = mempool_accepts(&env, &claim_tx)?.expect_err("no replacement");
    assert!(refused.starts_with("insufficient fee"), "{refused}");
    env.mine_block()?;
    let client = env.bitcoin_core_rpc_client()?;
    let redirect = client.get_raw_transaction_info(&redirect_tx.compute_txid(), None)?;
    assert_eq!(redirect.confirmations, Some(1), "in block h_W + C");
    assert_eq!(
        mempool_accepts(&env, &claim_tx)?,
        Err("missing-inputs".to_owned())
    );
    Ok(())
}

#[test]
fn the_fee_rate_floor_is_taken_alone_by_a_node_with_default_relay_settings() -> Result<()> {
    // INV-0003-16 on regtest: a node started without fee options asks no more of a tx on its
    // own than `FEE_RATE_FLOOR`, and takes the Warning, Redirect and Claim Txs presigned at the
    // floor alone from their first valid tips. A Bitcoin Core release that raises its default
    // minimum fails here.
    use protocol::fees::FEE_RATE_FLOOR;
    let mut env = TestEnv::new()?;
    let client = env.bitcoin_core_rpc_client()?;
    let floor = node_relay_floor(&client)?;
    assert!(floor <= FEE_RATE_FLOOR, "{floor} above {FEE_RATE_FLOOR}");
    let (trade, _) = trade_with_a_confirmed_deposit_at(&mut env, FEE_RATE_FLOOR)?;
    let (buyer, seller) = (&trade.buyer.model, &trade.seller.model);
    let warning_tx = seller.seller_txs.warning.builder.signed_tx()?.clone();
    blocks_until_accepted(&mut env, &warning_tx)?;
    env.broadcast(&warning_tx)?;
    mine_exactly(&env, &[&warning_tx])?;
    let redirect_tx = buyer.buyer_txs.redirect.builder.signed_tx()?;
    mempool_accepts(&env, redirect_tx)?.map_err(anyhow::Error::msg)?;
    let claim_tx = seller.seller_txs.claim.builder.signed_tx()?;
    blocks_until_accepted(&mut env, claim_tx)?;
    Ok(())
}

#[test]
fn the_mainnet_locks_hold_on_a_node_exactly_at_their_boundary_heights() -> Result<()> {
    // INV-0002-04 and INV-0002-09 once with the mainnet profile (W = 1440, R = 1, C = 1440), on
    // regtest: 1440 is a two-byte operand of the claim leaf's CSV and the sequence 0x000005A0,
    // where the regtest profile has the one-byte OP_5. A node takes the Warning Tx and the Claim
    // Tx exactly from the tips `TimelockParams` computes, and the Redirect Tx at once.
    use protocol::timelocks::{MAINNET_TIMELOCKS, MAINNET_TIMING, NetworkProfile};
    let timelocks = MAINNET_TIMELOCKS;
    let profile = NetworkProfile {
        timelocks,
        timing: MAINNET_TIMING,
    };
    let mut env = TestEnv::new()?;
    let mut trade = Trade::with_profile(true, profile, |role| {
        TestWallet::funded_on_chain(&mut env, Trader::keychain(role))
    })?;
    let nonce_shares = trade.exchange_nonce_shares()?;
    let partial_signatures = trade.exchange_partial_signatures(nonce_shares)?;
    trade.sign_deposit_txs(partial_signatures)?;
    let (buyer, seller) = (&trade.buyer.model, &trade.seller.model);
    let deposit_tx = buyer.signed_deposit_tx_with(seller.deposit_psbt()?.clone())?;
    let warning_tx = seller.seller_txs.warning.builder.signed_tx()?.clone();
    let claim_tx = seller.seller_txs.claim.builder.signed_tx()?.clone();
    let redirect_tx = buyer.buyer_txs.redirect.builder.signed_tx()?.clone();
    let sequence = |tx: &Transaction| tx.input[0].sequence.to_consensus_u32();
    assert_eq!(sequence(&claim_tx), 0x0000_05A0);
    assert!(warning_tx.input.iter().all(|i| sequence_is(i, 1440)));
    assert_eq!(sequence(&redirect_tx), 1);
    env.broadcast(&deposit_tx)?;
    let h_d = mine_exactly(&env, &[&deposit_tx])?;
    let mine_to = |env: &mut TestEnv, tip: u32| -> Result<()> {
        let count = tip.saturating_sub(tip_of(env)?);
        if count > 0 {
            env.mine_blocks(usize::try_from(count)?)?;
        }
        assert_eq!(tip_of(env)?, tip);
        Ok(())
    };

    mine_to(&mut env, timelocks.first_warning_tip(h_d) - 1)?;
    assert_eq!(
        mempool_accepts(&env, &warning_tx)?,
        Err("non-BIP68-final".to_owned())
    );
    env.mine_block()?;
    assert_eq!(tip_of(&env)?, timelocks.first_warning_tip(h_d));
    env.broadcast(&warning_tx)?;
    let h_w = mine_exactly(&env, &[&warning_tx])?;
    assert_eq!(h_w, h_d + u32::from(timelocks.warning));
    mempool_accepts(&env, &redirect_tx)?.map_err(anyhow::Error::msg)?;

    mine_to(&mut env, timelocks.first_claim_tip(h_w) - 1)?;
    assert_eq!(
        mempool_accepts(&env, &claim_tx)?,
        Err("non-BIP68-final".to_owned())
    );
    env.mine_block()?;
    mempool_accepts(&env, &claim_tx)?.map_err(anyhow::Error::msg)?;
    env.broadcast(&claim_tx)?;
    let height = mine_exactly(&env, &[&claim_tx])?;
    assert_eq!(height, h_w + u32::from(timelocks.claim));
    assert_eq!(
        mempool_accepts(&env, &redirect_tx)?,
        Err("missing-inputs".to_owned()),
        "the escrow is claimed"
    );
    Ok(())
}

/// Whether `input` has a relative lock of `blocks` blocks.
fn sequence_is(input: &TxIn, blocks: u16) -> bool {
    input.sequence == relative::LockTime::from_height(blocks).to_sequence()
}

/// The keys of one trader, for a chain engine that watches its trade.
struct ModelKeys<'a>(&'a TradeModel);

impl crate::chain_engine::TradeOracle for ModelKeys<'_> {
    fn holds_seller_payout_key(&self, _: &str) -> bool {
        self.0.has_sellers_share_for_my_output()
    }

    fn reveals_sellers_share(&self, _: &str, tx: &Transaction) -> bool {
        self.0.reveals_sellers_share(tx)
    }
}

#[test]
fn the_chain_engine_on_a_bitcoin_node_alerts_on_a_peer_warning_until_it_is_answered() -> Result<()>
{
    // The engine on a real node, with a real trade's txs and keys: the seller's Warning Tx is the
    // peer's Warning for the buyer, its unsent answer is an alert, and the buyer's Redirect Tx
    // ends that alert. It syncs the engine directly; the driver's part is in the chain driver
    // tests below, on a mock chain.
    use anyhow::Context as _;
    use chain::observe::{Broadcaster, ChainSource};
    use protocol::chain_watch::{Party, SpendClass, WatchedOutput};

    use crate::chain_backend::CoreRpcChain;
    use crate::chain_engine::{ChainEngine, MemoryOutbox, TradeChainStatus};

    let mut env = TestEnv::new()?;
    let mut trade = Trade::with_wallets(true, |role| {
        TestWallet::funded_on_chain(&mut env, Trader::keychain(role))
    })?;
    let nonce_shares = trade.exchange_nonce_shares()?;
    let partial_signatures = trade.exchange_partial_signatures(nonce_shares)?;
    trade.sign_deposit_txs(partial_signatures)?;
    let start_height = u32::try_from(env.block_count()?)?;
    let core = Arc::new(CoreRpcChain::new(Arc::new(env.bitcoin_core_rpc_client()?)));
    let engine = ChainEngine::new(
        Arc::clone(&core) as Arc<dyn ChainSource>,
        core as Arc<dyn Broadcaster>,
        Arc::new(MemoryOutbox::default()),
        start_height,
    );
    let (buyer, seller) = (&trade.buyer.model, &trade.seller.model);
    engine.track("trade", buyer.tracked_trade(start_height)?);
    let runtime = tokio::runtime::Runtime::new()?;
    let status = || -> Result<TradeChainStatus> {
        runtime.block_on(engine.sync(&ModelKeys(buyer)))?;
        engine
            .subscribe("trade")
            .borrow()
            .clone()
            .context("a status after a sync")
    };

    let deposit_tx = buyer.signed_deposit_tx_with(seller.deposit_psbt()?.clone())?;
    env.broadcast(&deposit_tx)?;
    env.mine_block()?;
    assert_eq!(status()?.deposit.confirmations, 1);

    let warning_tx = seller.seller_txs.warning.builder.signed_tx()?.clone();
    blocks_until_accepted(&mut env, &warning_tx)?;
    env.broadcast(&warning_tx)?;
    env.mine_block()?;
    let s = status()?;
    for payout in [WatchedOutput::BuyerPayout, WatchedOutput::SellerPayout] {
        let spend = s
            .spends
            .iter()
            .find(|x| x.watched == payout && x.class == SpendClass::Warning(Party::Seller))
            .with_context(|| format!("{:?}", s.spends))?;
        assert_eq!(spend.txid, warning_tx.compute_txid());
        assert_eq!(*spend.tx, warning_tx, "the tx the protocol reads");
    }
    assert!(
        s.alerts.iter().any(|a| a.contains("does not answer")),
        "{:?}",
        s.alerts
    );

    let redirect_tx = buyer.buyer_txs.redirect.builder.signed_tx()?.clone();
    blocks_until_accepted(&mut env, &redirect_tx)?;
    env.broadcast(&redirect_tx)?;
    env.mine_block()?;
    let s = status()?;
    assert!(
        s.spends
            .iter()
            .any(|x| x.watched == WatchedOutput::Escrow(Party::Seller)
                && x.class == SpendClass::Redirect(Party::Buyer)),
        "{:?}",
        s.spends
    );
    assert!(s.alerts.is_empty(), "{:?}", s.alerts);
    Ok(())
}

/// One trader's wallet as the chain driver uses it: its lock fails `lock_failures` times first,
/// and it counts what is published through it.
struct DriverWallet {
    wallet: tokio::sync::Mutex<TestWallet>,
    lock_failures: std::sync::atomic::AtomicU32,
    published: std::sync::atomic::AtomicU32,
}

#[tonic::async_trait]
impl crate::trade_wallet::TradeWallet for DriverWallet {
    async fn lock(&self) -> Result<crate::trade_wallet::TradeWalletGuard<'_>> {
        use std::sync::atomic::Ordering;
        let failures_left = self.lock_failures.load(Ordering::SeqCst);
        if failures_left > 0 {
            self.lock_failures
                .store(failures_left - 1, Ordering::SeqCst);
            anyhow::bail!("the wallet is busy");
        }
        Ok(tokio::sync::MutexGuard::map(
            self.wallet.lock().await,
            |wallet| wallet as &mut (dyn ProtocolWalletApi + Send),
        ))
    }

    fn network(&self) -> Network {
        Network::Regtest
    }

    fn tip_height(&self) -> Option<u32> {
        None
    }

    async fn publish(&self, tx: &Transaction) -> Result<bdk_wallet::bitcoin::Txid> {
        self.published
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(tx.compute_txid())
    }

    fn tx_confidence_stream(
        &self,
        _: bdk_wallet::bitcoin::Txid,
    ) -> futures_util::stream::BoxStream<'static, Option<crate::wallet::TxConfidence>> {
        use futures_util::StreamExt as _;
        futures_util::stream::empty().boxed()
    }
}

/// What a test of the chain driver looks at.
struct Driven {
    driver: crate::chain_driver::ChainDriver,
    chain: Arc<chain::mock::MockChain>,
    wallet: Arc<DriverWallet>,
    model: Arc<std::sync::Mutex<TradeModel>>,
    trade_id: String,
}

/// The chain driver of `trader`'s daemon, over a mock chain whose last block holds `deposit`.
fn driven(trader: Trader, deposit: &Transaction, lock_failures: u32) -> Result<Driven> {
    use crate::protocol::TradeModelStore as _;
    let chain = Arc::new(chain::mock::MockChain::new());
    let start_height = chain.tip().height;
    let engine = Arc::new(crate::chain_engine::ChainEngine::new(
        Arc::clone(&chain) as _,
        Arc::clone(&chain) as _,
        Arc::new(crate::chain_engine::MemoryOutbox::default()),
        start_height,
    ));
    chain.mine_with(vec![deposit.clone()]);
    let trade_id = trader.model.trade_id.clone();
    engine.track(&trade_id, trader.model.tracked_trade(start_height)?);
    let trade_models = Arc::new(crate::protocol::TradeModelMemoryStore::default());
    assert!(trade_models.add_trade_model(trader.model));
    let model = trade_models
        .get_trade_model(&trade_id)
        .ok_or_else(|| anyhow::anyhow!("just added"))?;
    let wallet = Arc::new(DriverWallet {
        wallet: tokio::sync::Mutex::new(trader.wallet),
        lock_failures: lock_failures.into(),
        published: 0.into(),
    });
    let driver = crate::chain_driver::ChainDriver {
        engine,
        trade_models,
        trade_wallet: Some(Arc::clone(&wallet) as _),
        durable: Arc::default(),
    };
    Ok(Driven {
        driver,
        chain,
        wallet,
        model,
        trade_id,
    })
}

fn deposit_of(trade: &Trade) -> Result<Transaction> {
    let seller_psbt = trade.seller.model.deposit_psbt()?.clone();
    Ok(trade.buyer.model.signed_deposit_tx_with(seller_psbt)?)
}

fn is_closed(model: &std::sync::Mutex<TradeModel>) -> bool {
    model.lock().expect("not poisoned").is_closed()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_chain_driver_closes_the_buyers_trade_on_the_swap_tx_once_and_retries_a_failed_try()
-> Result<()> {
    // INV-0005-07 through the driver: the close is retried at the next sync, then done once.
    let trade = trade_with_signed_swap_tx()?;
    let swap_tx = trade.seller.model.swap_tx.builder.signed_tx()?.clone();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 1)?;
    d.chain.mine_with(vec![swap_tx]);
    let mut failed_syncs = 0;
    d.driver.tick(&mut failed_syncs).await;
    assert!(!is_closed(&d.model), "the wallet was busy");
    d.driver.tick(&mut failed_syncs).await;
    assert!(is_closed(&d.model), "closed at the next sync");
    d.chain.mine();
    d.driver.tick(&mut failed_syncs).await;
    assert_eq!(failed_syncs, 0);
    assert_eq!(
        d.wallet.wallet.lock().await.imported_keys.len(),
        1,
        "the payout key, once"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_chain_driver_leaves_the_sellers_trade_alone_on_its_own_swap_tx() -> Result<()> {
    let trade = trade_with_signed_swap_tx()?;
    let swap_tx = trade.seller.model.swap_tx.builder.signed_tx()?.clone();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.seller, &deposit, 0)?;
    d.chain.mine_with(vec![swap_tx]);
    d.driver.tick(&mut 0).await;
    let status = d.driver.engine.subscribe(&d.trade_id).borrow().clone();
    let spends: Vec<_> = status
        .into_iter()
        .flat_map(|s| s.spends)
        .map(|s| s.class)
        .collect();
    assert!(
        spends.contains(&protocol::chain_watch::SpendClass::PayoutSweep(
            protocol::chain_watch::Party::Seller
        )),
        "{spends:?}"
    );
    assert!(!is_closed(&d.model));
    assert_eq!(d.wallet.wallet.lock().await.imported_keys.len(), 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_chain_driver_computes_the_answer_to_a_peer_warning_and_sends_nothing() -> Result<()> {
    // INV-0001-21: while the known gaps are open, the answer is logged, never broadcast.
    let log = CapturedLog::global();
    let trade = Trade::set_up(true)?;
    let warning_tx = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let redirect_txid = trade
        .buyer
        .model
        .buyer_txs
        .redirect
        .builder
        .signed_tx()?
        .compute_txid();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    let status = d
        .driver
        .engine
        .subscribe(&d.trade_id)
        .borrow()
        .clone()
        .ok_or_else(|| anyhow::anyhow!("a status after the sync"))?;
    assert!(
        status.alerts.iter().any(|a| a.contains("does not answer")),
        "{:?}",
        status.alerts
    );
    assert!(
        log.contents()
            .contains(&format!("Redirect Tx {redirect_txid}")),
        "the answer is computed"
    );
    assert_eq!(d.chain.submissions(), vec![], "nothing sent to the chain");
    assert_eq!(
        d.wallet.published.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nor through the wallet"
    );
    assert!(!is_closed(&d.model));
    Ok(())
}
