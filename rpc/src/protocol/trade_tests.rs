//! Two traders that run the setup of a trade against each other in memory. The `TradeModel`s are
//! called in the order the `Musig` handlers of `server.rs` call them, and messages pass through
//! the same proto conversions.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::Context as _;
use bdk_electrum::electrum_client::ElectrumApi as _;
use bdk_wallet::bitcoin::constants::genesis_block;
use bdk_wallet::bitcoin::hashes::{Hash as _, sha256};
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    Address, Amount, BlockHash, FeeRate, Network, OutPoint, Psbt, ScriptBuf, TapSighash,
    Transaction, TxIn, TxOut, Txid, Witness, XOnlyPublicKey, absolute, relative,
};
use bdk_wallet::chain::{BlockId, CheckPoint, ConfirmationBlockTime, TxUpdate};
use bdk_wallet::miniscript::descriptor::TapTree;
use bdk_wallet::{KeychainKind, Update, Wallet, serde_json};
use musig2::secp::{Point, Scalar};
use protocol::chain_watch::FINAL_DEPTH;
use protocol::multisig::{MultisigErrorKind, PointExt as _};
use protocol::receiver::Receiver;
use protocol::state::{ClosureType, TradeErrorState, TradeState};
use protocol::transaction::{
    ClaimTxBuilder, DepositTxBuilder, RedirectTxBuilder, TransactionErrorKind, TransactionExt as _,
    TxOutput, WarningTxBuilder, swap_tx_key_spend_sighash,
};
use testenv::TestEnv;
use wallet::protocol_wallet_api::ProtocolWalletApi;
use wallet::reservation::CoinReservations;

use super::{ExchangedKeys, PeerWarningTxResponse, ProtocolErrorKind, Role, SigCtx, TradeModel};
use crate::pb::convert::{SentNonceShares, TryProtoInto};
use crate::pb::musigrpc::{
    CloseTradeRequest, CloseTradeResponse, DepositPsbt, NonceSharesMessage,
    PartialSignaturesMessage, SwapTxSignatureResponse,
};

/// The bound of each test that starts a node ([`testenv::procs::Watchdog::for_test`]).
const NODE_TEST_BOUND: std::time::Duration = std::time::Duration::from_secs(600);

mod malformed_rows;
pub(crate) mod stale_rows;
mod wallet_wait;

type Result<T, E = anyhow::Error> = std::result::Result<T, E>;

//noinspection SpellCheckingInspection
const TPRV: &str = "tprv8ZgxMBicQKsPdDArR4xSAECuVxeX1jwwSXR4ApKbkYgZiziDc4LdBy2WvJeGDfUSE4UT4hHhb\
    gEwbdq8ajjUHiKDegkwrNU6V55CxcxonVN";
//noinspection SpellCheckingInspection
const RECEIVER_ADDRESS: &str = "bcrt1p88h9s6lq8jw3ehdlljp7sa85kwpp9lvyrl077twvjnackk4lxt0sffnlrk";
const FUNDS: Amount = Amount::from_sat(1_000_000);
pub(super) const TRADE_AMOUNT: Amount = Amount::from_sat(200_000);
pub(super) const SECURITY_DEPOSIT: Amount = Amount::from_sat(30_000);
pub(crate) const FEE_RATE: FeeRate = FeeRate::from_sat_per_kwu(2_500);

/// A wallet holding one confirmed coin, which accepts key imports (`Wallet` itself panics).
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent fault switches of a test double"
)]
pub(crate) struct TestWallet {
    wallet: Wallet,
    pub(super) imported_keys: Vec<Scalar>,
    /// The txids of [`ProtocolWalletApi::forget_conflicted_tx`], in call order.
    pub(super) forgotten: Vec<Txid>,
    /// Whether `forget_conflicted_tx` fails, as for a wallet that still sees the tx confirmed.
    pub(super) forget_fails: bool,
    /// The holds of `reserve_utxos`, each also locked in `wallet`, as `BMPWallet` keeps them.
    reserved: CoinReservations,
    /// Answers `reserve_utxos` as a wallet that keeps no owners does.
    pub(crate) refuses_holds: bool,
    /// Fails `sign_selected_inputs`, as a signer that refuses.
    pub(crate) refuses_signing: bool,
    /// Spoils every script path signature that `sign_selected_inputs` makes, as a faulty signer.
    pub(crate) spoils_signatures: bool,
    /// Fails `unlock_utxo`, as a wallet whose database refuses the write.
    pub(crate) refuses_unlocks: bool,
    /// Answers `is_recovering` as a restore that has not found its coins yet.
    pub(crate) recovering: bool,
    /// Refuses to lock an outpoint that is no coin of the wallet, as `BMPWallet` does.
    pub(crate) refuses_unknown_coins: bool,
    /// Answers `holds_no_trade_key` as a restore that took no trade key yet.
    pub(crate) holds_no_trade_key: bool,
    /// How many reclaims `build_reclaim_tx` built.
    pub(super) reclaims_built: u32,
}

impl TestWallet {
    pub(crate) fn funded(keychain: u32) -> Self {
        Self::with_funds(keychain, FUNDS)
    }

    /// A wallet of `keychain` with one confirmed coin of `value`.
    pub(crate) fn with_funds(keychain: u32, value: Amount) -> Self {
        Self::with_coin(keychain, |script_pubkey| {
            let funding_tx = Transaction {
                version: Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![],
                output: vec![TxOut {
                    value,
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
            forgotten: Vec::new(),
            forget_fails: false,
            reserved: CoinReservations::default(),
            refuses_holds: false,
            refuses_signing: false,
            spoils_signatures: false,
            refuses_unlocks: false,
            recovering: false,
            refuses_unknown_coins: false,
            holds_no_trade_key: false,
            reclaims_built: 0,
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
        if self.refuses_signing {
            return Err(wallet::error::WalletErrorKind::Signer(
                bdk_wallet::signer::SignerError::UserCanceled,
            ));
        }
        self.wallet.sign_selected_inputs(psbt, is_selected)?;
        if self.spoils_signatures {
            for sig in psbt
                .inputs
                .iter_mut()
                .flat_map(|input| input.tap_script_sigs.values_mut())
            {
                let mut bytes = sig.signature.serialize();
                bytes[0] ^= 1;
                sig.signature =
                    bdk_wallet::bitcoin::secp256k1::schnorr::Signature::from_slice(&bytes)
                        .expect("64 bytes");
            }
        }
        Ok(())
    }

    fn import_private_key(
        &mut self,
        pk: Scalar,
        _tap_tree: Option<TapTree<XOnlyPublicKey>>,
    ) -> wallet::error::Result<()> {
        // As `BMPWallet`: a key imported before is refused, which a retried close accepts.
        if self.imported_keys.contains(&pk) {
            return Err(wallet::error::WalletErrorKind::DuplicateKey);
        }
        self.imported_keys.push(pk);
        Ok(())
    }

    fn lock_utxo(&mut self, utxo: OutPoint) -> wallet::error::Result<()> {
        // As `BMPWallet`, when asked to: an outpoint that is no coin of the wallet is refused.
        if self.refuses_unknown_coins && self.wallet.get_utxo(utxo).is_none() {
            return Err(wallet::error::WalletErrorKind::InvalidUTXO);
        }
        self.wallet.lock_utxo(utxo)
    }

    fn list_locked_utxos(&self) -> Vec<OutPoint> {
        self.wallet.list_locked_utxos()
    }

    fn unlock_utxo(&mut self, utxo: OutPoint) -> wallet::error::Result<()> {
        if self.refuses_unlocks {
            return Err(wallet::error::WalletErrorKind::Signer(
                bdk_wallet::signer::SignerError::UserCanceled,
            ));
        }
        self.wallet.unlock_utxo(utxo)
    }

    fn is_utxo_locked(&self, utxo: OutPoint) -> bool {
        self.wallet.is_utxo_locked(utxo)
    }

    fn is_recovering(&self) -> bool {
        self.recovering
    }

    fn holds_no_trade_key(&self) -> bool {
        self.holds_no_trade_key
    }

    fn reserve_utxos(&mut self, owner: &str, outpoints: &[OutPoint]) -> wallet::error::Result<()> {
        if self.refuses_holds {
            return Err(wallet::error::WalletErrorKind::ReservationUnsupported);
        }
        for outpoint in self.reserved.reserve(owner, outpoints)? {
            self.wallet.lock_outpoint(outpoint);
        }
        Ok(())
    }

    fn release_utxos(&mut self, owner: &str) -> wallet::error::Result<Vec<OutPoint>> {
        let released = self.reserved.release(owner);
        for outpoint in &released {
            self.wallet.unlock_outpoint(*outpoint);
        }
        Ok(released)
    }

    fn reserved_utxos(&self) -> Vec<(OutPoint, String)> {
        self.reserved.to_vec()
    }

    fn build_cpfp_child(
        &mut self,
        request: &wallet::cpfp::CpfpRequest<'_>,
    ) -> wallet::error::Result<Transaction> {
        self.wallet.build_cpfp_child(request)
    }

    fn forget_conflicted_tx(
        &mut self,
        txid: Txid,
        _winner: &Transaction,
    ) -> wallet::error::Result<()> {
        if self.forget_fails {
            return Err(wallet::error::WalletErrorKind::TransactionConfirmed(txid));
        }
        self.forgotten.push(txid);
        Ok(())
    }

    fn build_reclaim_tx(
        &mut self,
        coins: &[OutPoint],
        fee_rate: FeeRate,
    ) -> wallet::error::Result<Transaction> {
        let reclaim = self.wallet.build_reclaim_tx(coins, fee_rate)?;
        self.reclaims_built += 1;
        Ok(reclaim)
    }
}

pub(crate) struct Trader {
    pub(crate) model: TradeModel,
    pub(crate) wallet: TestWallet,
    /// The fee rate the client passes for the prepared txs.
    pub(super) prepared_fee_rate: FeeRate,
    /// The `redirectReceiverBound` the client passes, if any: with one, the trader's half has a
    /// Redirect reserve.
    pub(crate) redirect_receiver_bound: Option<u32>,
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
            redirect_receiver_bound: None,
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
        if let Some(bound) = self.redirect_receiver_bound {
            model.set_redirect_receiver_bound(bound)?;
        }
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
pub(crate) fn receivers(available_msat: u64) -> Vec<Receiver> {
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
pub(crate) type Sent<T> = [T; 2];

impl Trade {
    pub(crate) fn new(buyer_is_maker: bool) -> Result<Self> {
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

    pub(crate) fn exchange_nonce_shares(&mut self) -> Result<Sent<NonceSharesMessage>> {
        Ok([
            self.buyer.get_nonce_shares(&self.seller_keys)?,
            self.seller.get_nonce_shares(&self.buyer_keys)?,
        ])
    }

    pub(crate) fn exchange_partial_signatures(
        &mut self,
        [from_buyer, from_seller]: Sent<NonceSharesMessage>,
    ) -> Result<Sent<PartialSignaturesMessage>> {
        let receivers = receivers(from_seller.redirection_amount_msat);
        Ok([
            self.buyer.get_partial_signatures(from_seller, &receivers)?,
            self.seller.get_partial_signatures(from_buyer, &receivers)?,
        ])
    }

    pub(crate) fn sign_deposit_txs(
        &mut self,
        [from_buyer, from_seller]: Sent<PartialSignaturesMessage>,
    ) -> Result<()> {
        self.buyer.sign_deposit_tx(from_seller)?;
        self.seller.sign_deposit_tx(from_buyer)?;
        Ok(())
    }

    /// Runs the setup up to and including `SignDepositTx` for both traders.
    pub(crate) fn set_up(buyer_is_maker: bool) -> Result<Self> {
        Self::set_up_with_profile(
            buyer_is_maker,
            protocol::timelocks::profile(Network::Regtest),
        )
    }

    /// [`Self::set_up`] with the coins of the two keychains from `first_keychain` on, which is 0
    /// there. The ids of the trade follow from `buyer_is_maker` alone.
    pub(crate) fn set_up_with_coins(buyer_is_maker: bool, first_keychain: u32) -> Result<Self> {
        let mut trade = Self::with_wallets(buyer_is_maker, |role| {
            Ok(TestWallet::funded(first_keychain + Trader::keychain(role)))
        })?;
        let nonce_shares = trade.exchange_nonce_shares()?;
        let partial_signatures = trade.exchange_partial_signatures(nonce_shares)?;
        trade.sign_deposit_txs(partial_signatures)?;
        Ok(trade)
    }

    /// [`Self::set_up`] with each trader's Redirect reserve sized for `bound` receivers.
    pub(crate) fn set_up_with_reserves(buyer_is_maker: bool, bound: u32) -> Result<Self> {
        let mut trade = Self::new(buyer_is_maker)?;
        trade.buyer.redirect_receiver_bound = Some(bound);
        trade.seller.redirect_receiver_bound = Some(bound);
        let nonce_shares = trade.exchange_nonce_shares()?;
        let partial_signatures = trade.exchange_partial_signatures(nonce_shares)?;
        trade.sign_deposit_txs(partial_signatures)?;
        Ok(trade)
    }

    /// [`Self::set_up`] with the locks of `profile`.
    pub(crate) fn set_up_with_profile(
        buyer_is_maker: bool,
        profile: protocol::timelocks::NetworkProfile,
    ) -> Result<Self> {
        let mut trade = Self::with_profile(buyer_is_maker, profile, |role| {
            Ok(TestWallet::funded(Trader::keychain(role)))
        })?;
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
    pub(crate) fn close_with(trader: &mut Trader, peers_share: Scalar) -> Result<()> {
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
    for state in TradeState::VALUES {
        trade.buyer.model.state = state;
        let sigs = trade.buyer.model.my_partial_signatures_on_peer_txs()?;
        assert_eq!(
            sigs.swap_tx_input_partial_signature.is_some(),
            state == TradeState::BuyerReadyToRelease,
            "{state}"
        );
    }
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
    buyer.close_on_swap_tx(&swap_tx, BlockHash::all_zeros(), &mut trade.buyer.wallet)?;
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
    // aborted and its coins released.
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
    // The conversion takes every field, so none can be left at a placeholder value.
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
    // With the provisional bounds.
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
    let custom_payout = |amount, rate| model().custom_payout_draft(amount, rate).map(drop);
    assert!(out_of_bounds(custom_payout(too_much, MIN_FEE_RATE)));
    model().set_trade_amount(Amount::MAX_MONEY)?;
    model().set_buyers_security_deposit(Amount::ZERO)?;

    let setters: [SetFeeRate; 3] = [
        TradeModel::set_deposit_tx_fee_rate,
        TradeModel::set_prepared_tx_fee_rate,
        |m, rate| m.set_penalty_tx_fee_rate(Some(rate)),
    ];
    // The custom payout rate is no setter: a draft checks it before anything is built.
    for rate in [FeeRate::ZERO, one_below, one_above] {
        assert!(
            out_of_bounds(custom_payout(Amount::ONE_SAT, rate)),
            "{rate:?}"
        );
    }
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
pub(crate) struct CapturedLog(Arc<std::sync::Mutex<String>>);

impl CapturedLog {
    /// The log of the whole test process. A scoped subscriber would miss events: tracing caches
    /// per call site whether anyone listens, and tests on other threads fill that cache without
    /// it while it is the only scoped subscriber.
    ///
    /// A process has one global subscriber, so no other test in this binary may set one. Events
    /// of tests on other threads land here too, which can only add matches, never hide one.
    // TODO(INV-0001-16): this covers the trade model only. The ADR asks for the four-role trade
    //  through the gRPC server with real wallets, so that what `handle_request` logs is checked.
    pub(crate) fn global() -> &'static Self {
        static LOG: std::sync::OnceLock<CapturedLog> = std::sync::OnceLock::new();
        LOG.get_or_init(|| {
            let log = Self::default();
            tracing::subscriber::set_global_default(log.clone())
                .expect("no other test sets a global subscriber");
            log
        })
    }

    pub(crate) fn contents(&self) -> String {
        self.0.lock().expect("not poisoned").clone()
    }

    /// The fields of one event or span, together, and an event's level after them.
    fn append(
        &self,
        level: Option<tracing::Level>,
        record: impl FnOnce(&mut dyn tracing::field::Visit),
    ) {
        struct Fields<'a>(&'a mut String);
        impl tracing::field::Visit for Fields<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                let _ = writeln!(self.0, "{}={value:?}", field.name());
            }
        }
        let mut log = self.0.lock().expect("not poisoned");
        record(&mut Fields(&mut log));
        if let Some(level) = level {
            let _ = writeln!(log, "level={level}");
        }
    }
}

impl tracing::Subscriber for CapturedLog {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        self.append(None, |v| span.record(v));
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        self.append(None, |v| values.record(v));
    }

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        self.append(Some(*event.metadata().level()), |v| event.record(v));
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// The ways a secret could show up in a log: hex, as in the hex-serialized proto fields,
/// base64, as in the base64-serialized proto fields, and byte lists. (The Debug form of a
/// `Scalar` is a hash of it.)
pub(crate) fn secret_forms(bytes: &[u8]) -> Result<Vec<String>> {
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
            for form in secret_forms(&secret.serialize())? {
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
        secret_forms(&secret.serialize())?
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
    let _watchdog = testenv::procs::Watchdog::for_test(NODE_TEST_BOUND);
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
    /// Tells the wallet that `tx` is in a block above its tip, so its own outputs are coins.
    pub(crate) fn learn_confirmed(&mut self, tx: &Transaction) -> Result<()> {
        let height = self.wallet.latest_checkpoint().height() + 1;
        self.record_confirmed(
            tx,
            BlockId {
                height,
                hash: BlockHash::all_zeros(),
            },
        )
    }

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
fn each_trader_holds_its_redirect_reserve_from_its_deposit_signature() -> Result<()> {
    // ADR-0003 D4 (e), INV-0003-11: R for the bound at the prepared rate, an own output of the
    // Deposit Tx, held by trade id from before the deposit signature, and not before.
    let mut trade = Trade::new(true)?;
    trade.buyer.redirect_receiver_bound = Some(5);
    trade.seller.redirect_receiver_bound = Some(5);
    let nonce_shares = trade.exchange_nonce_shares()?;
    let partial_signatures = trade.exchange_partial_signatures(nonce_shares)?;
    for trader in [&trade.buyer, &trade.seller] {
        assert_eq!(
            trader.wallet.reserved_utxos(),
            vec![],
            "nothing held before signing"
        );
        assert!(!trader.model.redirect_reserve_held());
    }
    trade.sign_deposit_txs(partial_signatures)?;
    // 12,500 sat/kwu, as 4 x 2,500 is below the floor, for 444 + 5 x 172 + 674 wu.
    let reserve = Amount::from_sat(24_725);
    assert_eq!(protocol::fees::reserve_amount(FEE_RATE, 5)?, reserve);
    let deposit = trade.buyer.model.deposit_psbt()?.unsigned_tx.clone();
    let mut outpoints = BTreeSet::new();
    for trader in [&trade.buyer, &trade.seller] {
        let model = &trader.model;
        assert_eq!(model.redirect_reserve_amount()?, Some(reserve));
        let own = model.redirect_reserve()?.expect("a reserve");
        let vout = usize::try_from(own.outpoint.vout)?;
        assert_eq!(own.outpoint.txid, deposit.compute_txid());
        assert_eq!(deposit.output[vout], own.prevout);
        assert!(
            trader
                .wallet
                .wallet
                .is_mine(own.prevout.script_pubkey.clone())
        );
        let correction = own.prevout.value.checked_sub(reserve).expect("at least R");
        assert!(correction < Amount::from_sat(100), "{correction}");
        assert_eq!(
            trader.wallet.reserved_utxos(),
            vec![(own.outpoint, model.trade_id().to_owned())]
        );
        assert!(model.redirect_reserve_held());
        outpoints.insert(own.outpoint);
    }
    assert_eq!(outpoints.len(), 2, "each trader funds its own reserve");
    Ok(())
}

#[test]
fn a_trader_with_a_reserve_and_one_without_merge_and_only_the_first_holds() -> Result<()> {
    // A daemon without a chain engine sizes no reserve (ADR-0003 D4 (e)), so a trade can pair a
    // half with a reserve and one without: the halves merge, and only the buyer's reserve is in
    // the Deposit Tx and held.
    let mut trade = Trade::new(true)?;
    trade.buyer.redirect_receiver_bound = Some(1);
    let nonce_shares = trade.exchange_nonce_shares()?;
    let partial_signatures = trade.exchange_partial_signatures(nonce_shares)?;
    trade.sign_deposit_txs(partial_signatures)?;
    let deposit = trade.buyer.model.deposit_psbt()?.unsigned_tx.clone();
    assert_eq!(
        trade.seller.model.deposit_psbt()?.unsigned_tx,
        deposit,
        "one Deposit Tx"
    );
    let own = trade
        .buyer
        .model
        .redirect_reserve()?
        .expect("the buyer's reserve");
    assert_eq!(
        deposit.output[usize::try_from(own.outpoint.vout)?],
        own.prevout
    );
    assert_eq!(
        trade.buyer.wallet.reserved_utxos(),
        vec![(own.outpoint, trade.buyer.model.trade_id().to_owned())]
    );
    assert_eq!(trade.seller.model.redirect_reserve()?, None);
    assert!(!trade.seller.model.redirect_reserve_held());
    assert_eq!(trade.seller.wallet.reserved_utxos(), vec![]);
    Ok(())
}

#[test]
fn a_trade_without_a_reserve_holds_nothing() -> Result<()> {
    // A trade set up before the bound existed: its record has none, nor its wallet a hold.
    let trade = Trade::set_up(true)?;
    for trader in [&trade.buyer, &trade.seller] {
        assert_eq!(trader.model.redirect_reserve()?, None);
        assert_eq!(trader.wallet.reserved_utxos(), vec![]);
        assert!(!trader.model.redirect_reserve_held());
    }
    Ok(())
}

#[test]
fn a_wallet_that_cannot_fund_the_reserve_is_refused_before_any_nonce() -> Result<()> {
    // ADR-0003 D4 (e): the shortfall is a typed error naming R, before any nonce or lock. The
    // same coin funds the half without a reserve, so the refusal is the reserve's.
    let seller_funds = SECURITY_DEPOSIT + TRADE_AMOUNT + Amount::from_sat(10_000);
    let mut trade = Trade::with_wallets(true, |role| {
        Ok(match role {
            Role::SellerAsMaker | Role::SellerAsTaker => {
                TestWallet::with_funds(Trader::keychain(role), seller_funds)
            }
            _ => TestWallet::funded(Trader::keychain(role)),
        })
    })?;
    trade.seller.redirect_receiver_bound = Some(1);
    let refused = trade
        .seller
        .get_nonce_shares(&trade.buyer_keys)
        .expect_err("no funds for the reserve");
    let reserve = protocol::fees::reserve_amount(FEE_RATE, 1)?;
    let missing = match refused.downcast_ref::<ProtocolErrorKind>() {
        Some(ProtocolErrorKind::NoFundsForRedirectReserve {
            reserve: r,
            missing,
        }) if *r == reserve && *missing > Amount::ZERO && *missing <= reserve => *missing,
        _ => panic!("{refused}"),
    };
    assert!(
        refused.to_string().contains(&reserve.to_string()),
        "{refused}"
    );
    assert!(
        trade.seller.model.my_nonce_shares().is_err(),
        "no nonce was made"
    );
    assert_eq!(trade.seller.wallet.list_locked_utxos(), vec![]);

    let role = trade.seller.model.my_role;
    let mut seller = Trader::init_with(
        role,
        TestWallet::with_funds(Trader::keychain(role), seller_funds),
        protocol::timelocks::profile(Network::Regtest),
    )?
    .0;
    seller.get_nonce_shares(&trade.buyer_keys)?;

    // INV-0003-01: the refusal changed nothing that a retry of the same trade conflicts with, so
    // once the wallet can fund the reserve the same request succeeds. One new
    // coin of exactly `missing` is enough, the fee of the input it adds included.
    trade.seller.wallet.add_confirmed_coin(missing)?;
    trade.seller.get_nonce_shares(&trade.buyer_keys)?;
    assert!(trade.seller.model.my_nonce_shares().is_ok());
    Ok(())
}

#[test]
fn a_receiver_list_longer_than_the_bound_is_refused_before_any_partial_signature() -> Result<()> {
    // ADR-0003 D4 (e): the reserve is sized for the bound, so a longer list is refused.
    let mut trade = Trade::new(true)?;
    trade.buyer.redirect_receiver_bound = Some(1);
    let [from_buyer, from_seller] = trade.exchange_nonce_shares()?;
    let address = |a: &str| a.parse::<Address<_>>().expect("valid").assume_checked();
    let two = Receiver::compute_receivers_from_shares(
        vec![
            (address(RECEIVER_ADDRESS), 0.5),
            (
                address("bcrt1pf5vmdnfx03tlwx0j70cpct8zxpg9upf6p5sgsn624yg4a0lnxwxsegnwnx"),
                0.5,
            ),
        ],
        from_seller.redirection_amount_msat,
        FEE_RATE,
    )
    .expect("two receivers fit")
    .to_vec();
    let refused = trade
        .buyer
        .get_partial_signatures(from_seller, &two)
        .expect_err("above the bound");
    assert!(
        matches!(
            refused.downcast_ref::<ProtocolErrorKind>(),
            Some(ProtocolErrorKind::TooManyRedirectReceivers { count: 2, bound: 1 })
        ),
        "{refused}"
    );
    assert!(
        trade
            .buyer
            .model
            .my_partial_signatures_on_peer_txs()
            .is_err()
    );
    // The seller, with no bound, takes the same list.
    trade.seller.get_partial_signatures(from_buyer, &two)?;
    Ok(())
}

#[test]
fn a_wallet_that_cannot_hold_the_reserve_refuses_the_deposit_signature() -> Result<()> {
    // INV-0003-11: the hold comes before our Deposit Tx signature; without it nothing is signed.
    let mut trade = Trade::new(true)?;
    trade.buyer.redirect_receiver_bound = Some(5);
    trade.buyer.wallet.refuses_holds = true;
    let nonce_shares = trade.exchange_nonce_shares()?;
    let [from_buyer, from_seller] = trade.exchange_partial_signatures(nonce_shares)?;
    let refused = trade
        .buyer
        .sign_deposit_tx(from_seller)
        .expect_err("no hold");
    assert!(
        matches!(
            refused.downcast_ref::<ProtocolErrorKind>(),
            Some(ProtocolErrorKind::Wallet(
                wallet::error::WalletErrorKind::ReservationUnsupported
            ))
        ),
        "{refused}"
    );
    assert_eq!(trade.buyer.model.state(), TradeState::Init);
    let psbt = trade.buyer.model.deposit_tx.builder.psbt()?;
    assert!(
        psbt.inputs
            .iter()
            .all(|input| input.final_script_witness.is_none()),
        "the deposit is not signed"
    );
    trade.seller.sign_deposit_tx(from_buyer)?;
    Ok(())
}

#[test]
fn a_deposit_signature_that_fails_after_the_hold_ends_the_hold() -> Result<()> {
    // ADR-0003 D4 (e) (4), setup ended without a signed Deposit Tx: the hold taken right before
    // our signature ends when the signature fails, not only at the next open of the store, and a
    // retry takes it again.
    let mut trade = Trade::new(true)?;
    trade.buyer.redirect_receiver_bound = Some(5);
    let nonce_shares = trade.exchange_nonce_shares()?;
    let [_, from_seller] = trade.exchange_partial_signatures(nonce_shares)?;
    trade.buyer.wallet.refuses_signing = true;
    trade
        .buyer
        .sign_deposit_tx(from_seller.clone())
        .expect_err("the signer refuses");
    assert_eq!(trade.buyer.model.state(), TradeState::Init);
    assert_eq!(trade.buyer.wallet.reserved_utxos(), vec![], "no hold left");
    let reserve = trade.buyer.model.redirect_reserve()?.expect("a reserve");
    assert!(!trade.buyer.wallet.is_utxo_locked(reserve.outpoint));

    trade.buyer.wallet.refuses_signing = false;
    trade.buyer.sign_deposit_tx(from_seller)?;
    assert_eq!(
        trade.buyer.wallet.reserved_utxos(),
        vec![(reserve.outpoint, trade.buyer.model.trade_id().to_owned())]
    );
    Ok(())
}

#[test]
fn a_repeated_deposit_signature_after_the_release_takes_no_hold_again() -> Result<()> {
    // A client retry of SignDepositTx under a new step id runs the signature again. Once the
    // reserve is released, as the chain driver releases it, nothing ends a new hold in that run,
    // so the retry must take none.
    let mut trade = Trade::new(true)?;
    trade.buyer.redirect_receiver_bound = Some(5);
    let nonce_shares = trade.exchange_nonce_shares()?;
    let [_, from_seller] = trade.exchange_partial_signatures(nonce_shares)?;
    trade.buyer.sign_deposit_tx(from_seller.clone())?;
    let reserve = trade.buyer.model.redirect_reserve()?.expect("a reserve");
    assert!(trade.buyer.model.release_redirect_reserve());
    trade
        .buyer
        .wallet
        .release_utxos(trade.buyer.model.trade_id())?;

    trade.buyer.sign_deposit_tx(from_seller)?;
    assert_eq!(trade.buyer.model.state(), TradeState::Deposit);
    assert_eq!(trade.buyer.wallet.reserved_utxos(), vec![], "no hold again");
    assert!(!trade.buyer.wallet.is_utxo_locked(reserve.outpoint));
    Ok(())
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
    seller.error_state = Some(TradeErrorState::Reorged {
        txid: Txid::all_zeros(),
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
    // Coinbase-sized coins only, as in the e2e copy: a small coin of the node, such as a trade
    // fee output, cannot pay a filler.
    let mut coins = client
        .list_unspent(Some(1), None, None, None, None)?
        .into_iter()
        .filter(|coin| coin.amount.to_sat() >= 100_000_000);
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
    // ADR-0003 D4 (b): a Warning Tx presigned at the floor, refused alone once the
    // node's mempool minimum has risen above it, goes out and confirms with a child of its anchor
    // and a confirmed coin of the poster's wallet, at the target the bump policy computes. Then
    // INV-0003-13 on a node that enforces BIP 431: the peer's version 3 Redirect Tx,
    // refused alone as well, goes out and confirms with a version 3 child of its anchor.
    use anyhow::Context as _;
    use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
    use protocol::fees::{self, BumpInput, FEE_RATE_FLOOR};
    use wallet::cpfp::{CpfpFunding, CpfpRequest};
    let _watchdog = testenv::procs::Watchdog::for_test(NODE_TEST_BOUND);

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

#[test]
fn a_swap_tx_below_the_mempool_minimum_confirms_with_a_child_of_its_own_output_on_regtest()
-> Result<()> {
    // ADR-0002 D4 with ADR-0003 D4 (f) on a Bitcoin Core node: the seller's Swap Tx, presigned
    // at the floor and refused alone once the node's mempool minimum rose above it, confirms in a
    // version 2 package with a child of its one output, which the seller's wallet owns as the
    // address it gave at setup, at the target the bump policy computes. The chain driver asks
    // for this child (`swap_child`: own output 0, the spend cap of SP); when it does is covered on
    // the mock chain.
    use protocol::fees::{self, BumpInput, FEE_RATE_FLOOR};
    use wallet::cpfp::{CpfpFunding, CpfpRequest};
    let _watchdog = testenv::procs::Watchdog::for_test(NODE_TEST_BOUND);

    let mut config = testenv::Config::default();
    config.bitcoind.args.extend([
        "-maxmempool=5",
        "-datacarriersize=100000",
        "-minrelaytxfee=0.00001",
    ]);
    let mut env = TestEnv::new_with_conf(config)?;
    env.mine_blocks(300)?;
    let (mut trade, _) = trade_with_a_confirmed_deposit_at(&mut env, FEE_RATE_FLOOR)?;
    trade.release_swap_partial_signature()?;
    trade.seller.model.compute_signed_swap_tx()?;
    let (swap_tx, sp_value) = {
        let (tx, sp_value) = trade.seller.model.my_swap_tx()?;
        (tx.clone(), sp_value)
    };
    let parent_fee = sp_value - swap_tx.output[0].value;
    let presigned = parent_fee / swap_tx.weight();
    assert!(presigned >= FEE_RATE_FLOOR && presigned < FeeRate::from_sat_per_kwu(300));
    blocks_until_accepted(&mut env, &swap_tx)?;

    let client = env.bitcoin_core_rpc_client()?;
    let relay_floor = fill_mempool_above(&client, presigned)?;
    let refused = mempool_accepts(&env, &swap_tx)?.expect_err("refused alone");
    assert!(refused.contains("min fee not met"), "{refused}");
    let target = fees::bump_target(
        fees::bump_policy(Network::Regtest),
        &BumpInput {
            presigned,
            estimate: Some(crate::fee_estimate::REGTEST_FEE_ESTIMATE),
            relay_floor: Some(relay_floor),
            previous_target: None,
            blocks_to_deadline: None,
            blocks_since_bump: 0,
        },
    );
    assert_eq!(target, relay_floor);
    let child = trade.seller.wallet.build_cpfp_child(&CpfpRequest {
        parent: &swap_tx,
        own_vout: 0,
        parent_fee,
        target,
        funding: CpfpFunding::WalletCoins,
        max_package_fee: fees::bump_spend_cap(sp_value),
        replaces: None,
    })?;
    assert_swap_child(&swap_tx, sp_value, &child, target)?;
    package_confirms(&env, &client, &swap_tx, &child)?;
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
    let _watchdog = testenv::procs::Watchdog::for_test(NODE_TEST_BOUND);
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
fn a_node_takes_the_script_path_claim_of_either_poster_exactly_from_the_claim_tip() -> Result<()> {
    let _watchdog = testenv::procs::Watchdog::for_test(NODE_TEST_BOUND);
    // INV-0001-17 through Bitcoin Core's interpreter: the claim leaf's CSV and checksig, the
    // control block and the three-item witness. For each poster, the script-path claim is
    // refused as non-BIP68-final one tip before the first claim tip and taken at it; one at a
    // higher rate replaces it in the mempool and is mined, paying the Claim Tx's payout script.
    let mut env = TestEnv::new()?;
    for buyer_posts in [true, false] {
        let (trade, _) = trade_with_a_confirmed_deposit_at(&mut env, FEE_RATE)?;
        let poster = if buyer_posts {
            &trade.buyer.model
        } else {
            &trade.seller.model
        };
        let case = format!("buyer posts: {buyer_posts}");
        let warning_tx = poster.my_warning_tx()?.tx;
        blocks_until_accepted(&mut env, &warning_tx)?;
        env.broadcast(&warning_tx)?;
        let h_w = mine_exactly(&env, &[&warning_tx])?;
        let claim_tip = poster.timelocks().first_claim_tip(h_w);
        let first = poster.sign_script_path_claim(FEE_RATE)?;
        while tip_of(&env)? + 1 < claim_tip {
            env.mine_block()?;
        }
        assert_eq!(
            mempool_accepts(&env, &first)?,
            Err("non-BIP68-final".to_owned()),
            "{case}"
        );
        env.mine_block()?;
        assert_eq!(tip_of(&env)?, claim_tip, "{case}");
        mempool_accepts(&env, &first)?.map_err(anyhow::Error::msg)?;
        env.broadcast(&first)?;
        let higher_rate = FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() * 2);
        let higher = poster.sign_script_path_claim(higher_rate)?;
        env.broadcast(&higher)?;
        let height = mine_exactly(&env, &[&higher])?;
        assert_eq!(height, h_w + u32::from(poster.timelocks().claim), "{case}");
        let escrow = poster.my_escrow()?;
        assert_eq!(
            rate_paid(&higher, escrow.prevout.value),
            higher_rate,
            "{case}"
        );
        let (presigned, _) = poster.my_claim_tx()?;
        assert_eq!(
            higher.output[0].script_pubkey, presigned.output[0].script_pubkey,
            "{case}: the Claim Tx's payout"
        );
    }
    Ok(())
}

#[test]
fn a_node_takes_a_claim_leaf_with_a_two_byte_csv_operand_exactly_at_its_lock() -> Result<()> {
    // The mainnet claim lock C = 1440 is a two-byte CSV operand, and the regtest profile's lock
    // a one-opcode push. A claim leaf of 200 blocks, which `ScriptPathClaim` signs as it does
    // for any lock, is refused as non-BIP68-final one tip before its lock ends and taken at it.
    use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
    use bdk_wallet::bitcoin::key::{Keypair, Secp256k1};
    use bdk_wallet::bitcoin::taproot::TaprootBuilder;
    use protocol::claim::ScriptPathClaim;
    use protocol::script_paths::claim_script;
    let _watchdog = testenv::procs::Watchdog::for_test(NODE_TEST_BOUND);

    let lock = relative::LockTime::from_height(200);
    let mut env = TestEnv::new()?;
    let secp = Secp256k1::new();
    let leaf = Scalar::from_slice(&[0x21; 32])?;
    let internal = Scalar::from_slice(&[0x42; 32])?;
    let x_only = |secret: &Scalar| -> Result<XOnlyPublicKey> {
        Ok(Keypair::from_seckey_slice(&secp, &secret.serialize())?
            .x_only_public_key()
            .0)
    };
    let internal_key = x_only(&internal)?;
    let leaf_script = claim_script(&x_only(&leaf)?, lock);
    // `<32-byte key> OP_CHECKSIGVERIFY <200, two bytes> OP_CSV`.
    assert_eq!(&leaf_script.as_bytes()[33..37], &[0xad, 0x02, 0xc8, 0x00]);
    let spend_info = TaprootBuilder::new()
        .add_leaf(0, leaf_script)?
        .finalize(&secp, internal_key)
        .map_err(|_| anyhow::anyhow!("a one-leaf tree"))?;
    let escrow_address = Address::p2tr_tweaked(spend_info.output_key(), Network::Regtest);
    let funding_txid = env.fund_address(&escrow_address, Amount::from_sat(100_000))?;
    let client = env.bitcoin_core_rpc_client()?;
    let funding = client.get_raw_transaction(&funding_txid, None)?;
    let vout = funding
        .output
        .iter()
        .position(|o| o.script_pubkey == escrow_address.script_pubkey())
        .ok_or_else(|| anyhow::anyhow!("the escrow output"))?;
    let funded_at = mine_exactly(&env, &[&funding])?;
    let escrow = TxOutput::new(
        OutPoint::new(funding_txid, u32::try_from(vout)?),
        funding.output[vout].clone(),
    );
    let payout = client.get_new_address(None, None)?.assume_checked();
    let claim = ScriptPathClaim {
        escrow: &escrow,
        internal_key,
        claim_lock_time: lock,
        payout_address: &payout,
    }
    .sign(&leaf, FEE_RATE)?;
    while tip_of(&env)? < funded_at + 198 {
        env.mine_block()?;
    }
    assert_eq!(
        mempool_accepts(&env, &claim)?,
        Err("non-BIP68-final".to_owned())
    );
    env.mine_block()?;
    mempool_accepts(&env, &claim)?.map_err(anyhow::Error::msg)?;
    env.broadcast(&claim)?;
    assert_eq!(mine_exactly(&env, &[&claim])?, funded_at + 200);
    Ok(())
}

#[test]
fn an_unconfirmed_redirect_at_the_first_claim_tip_is_not_displaced_by_the_claim() -> Result<()> {
    // The race of the Redirect and Claim locks, with both txs valid at tip h_W + C - 1 and the
    // Redirect Tx already in the mempool: the Claim Tx, presigned at the same rate but the smaller
    // tx, pays less and cannot replace it, and block h_W + C holds the Redirect Tx. This
    // characterizes a node today. A Redirect Tx priced out by the market needs the reserve child of
    // ADR-0003 D4 (e) (INV-0003-11, not built, a mainnet gate) to get into the mempool first; that
    // race is the reserve's test.
    use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
    let _watchdog = testenv::procs::Watchdog::for_test(NODE_TEST_BOUND);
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
    let _watchdog = testenv::procs::Watchdog::for_test(NODE_TEST_BOUND);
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
    let _watchdog = testenv::procs::Watchdog::for_test(NODE_TEST_BOUND);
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
    let _watchdog = testenv::procs::Watchdog::for_test(NODE_TEST_BOUND);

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
        s.alerts.iter().any(|a| a.contains("not answered yet")),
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
    /// How often the wallet's lock was asked for, also by a wait that ran out or failed.
    locks: std::sync::atomic::AtomicU32,
}

#[tonic::async_trait]
impl crate::trade_wallet::TradeWallet for DriverWallet {
    async fn lock(&self) -> Result<crate::trade_wallet::TradeWalletGuard<'_>> {
        self.locks.fetch_add(1, Ordering::SeqCst);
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

    async fn publish(&self, tx: &Transaction) -> Result<Txid> {
        self.published.fetch_add(1, Ordering::SeqCst);
        Ok(tx.compute_txid())
    }

    fn tx_confidence_stream(
        &self,
        _: Txid,
    ) -> futures_util::stream::BoxStream<'static, Option<crate::wallet::TxConfidence>> {
        use futures_util::StreamExt as _;
        futures_util::stream::empty().boxed()
    }

    /// Asked only by a driver whose trades are kept in a store ([`driven_in`]).
    async fn trade_store_key(&self) -> Result<zeroize::Zeroizing<[u8; 32]>> {
        Ok(zeroize::Zeroizing::new([7; 32]))
    }
}

/// What a test of the chain driver looks at.
pub(crate) struct Driven {
    pub(crate) driver: crate::chain_driver::ChainDriver,
    pub(crate) chain: Arc<chain::mock::MockChain>,
    wallet: Arc<DriverWallet>,
    model: Arc<std::sync::Mutex<TradeModel>>,
    trade_id: String,
}

/// The chain driver of `trader`'s daemon, over a mock chain whose last block holds `deposit`.
fn driven(trader: Trader, deposit: &Transaction, lock_failures: u32) -> Result<Driven> {
    driven_on(trader, Some(deposit), lock_failures)
}

/// [`driven`], with the Deposit Tx in no block if `deposit` is `None`.
fn driven_on(trader: Trader, deposit: Option<&Transaction>, lock_failures: u32) -> Result<Driven> {
    driven_with(trader, deposit, lock_failures, None)
}

/// [`driven`], with the trades and the outbox kept in the store in `dir`, as musigd keeps them:
/// its first tick opens the store.
pub(crate) fn driven_in(
    trader: Trader,
    deposit: &Transaction,
    dir: &std::path::Path,
) -> Result<Driven> {
    driven_with(trader, Some(deposit), 0, Some(dir))
}

fn driven_with(
    trader: Trader,
    deposit: Option<&Transaction>,
    lock_failures: u32,
    dir: Option<&std::path::Path>,
) -> Result<Driven> {
    use crate::protocol::TradeModelStore as _;
    let chain = Arc::new(chain::mock::MockChain::new());
    let start_height = chain.tip().height;
    let wallet = Arc::new(DriverWallet {
        wallet: tokio::sync::Mutex::new(trader.wallet),
        lock_failures: lock_failures.into(),
        published: 0.into(),
        locks: 0.into(),
    });
    let driver = driver_on(&chain, &wallet, dir);
    if let Some(deposit) = deposit {
        chain.mine_with(vec![deposit.clone()]);
    }
    let trade_id = trader.model.trade_id.clone();
    let tracked = trader.model.tracked_trade(start_height)?;
    driver.engine.track(&trade_id, tracked);
    assert!(driver.trade_models.add_trade_model(trader.model));
    let model = driver
        .trade_models
        .get_trade_model(&trade_id)
        .ok_or_else(|| anyhow::anyhow!("just added"))?;
    Ok(Driven {
        driver,
        chain,
        wallet,
        model,
        trade_id,
    })
}

/// A chain driver without trades on `chain`, with the trades and the outbox kept in the store in
/// `dir`, if given.
fn driver_on(
    chain: &Arc<chain::mock::MockChain>,
    wallet: &Arc<DriverWallet>,
    dir: Option<&std::path::Path>,
) -> crate::chain_driver::ChainDriver {
    use crate::durable_trades::DurableTrades;
    let store_outbox = dir.map(|_| Arc::new(crate::trade_store::StoreOutbox::default()));
    let outbox: Arc<dyn crate::chain_engine::Outbox> = match &store_outbox {
        Some(outbox) => Arc::clone(outbox) as _,
        None => Arc::new(crate::chain_engine::MemoryOutbox::default()),
    };
    let engine = Arc::new(crate::chain_engine::ChainEngine::new(
        Arc::clone(chain) as _,
        Arc::clone(chain) as _,
        outbox,
        chain.tip().height,
    ));
    let durable = match (dir, store_outbox) {
        (Some(dir), Some(outbox)) => {
            let durable = DurableTrades::in_dir(dir.to_path_buf(), outbox);
            durable.set_engine(Arc::clone(&engine));
            Arc::new(durable)
        }
        _ => Arc::default(),
    };
    crate::chain_driver::ChainDriver {
        engine,
        trade_models: Arc::default(),
        trade_wallet: Some(Arc::clone(wallet) as _),
        durable,
        fee_estimator: Arc::default(),
        memory: crate::chain_driver::DriverMemory::default(),
    }
}

pub(crate) fn deposit_of(trade: &Trade) -> Result<Transaction> {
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
async fn a_swap_tx_on_chain_closes_a_degraded_buyers_trade() -> Result<()> {
    // ADR-0004 D3: chain-driven closes run for a degraded trade. The Swap Tx reveals the seller's
    // share, so the closure-time Penalty Tx is signed by the full key alone and the payout key is
    // imported, as for a trade that is not degraded.
    let trade = trade_with_signed_swap_tx()?;
    let swap_tx = trade.seller.model.swap_tx.builder.signed_tx()?.clone();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.driver.durable.mark_degraded_for_test(&d.trade_id);
    d.chain.mine_with(vec![swap_tx]);
    d.driver.tick(&mut 0).await;
    assert!(is_closed(&d.model));
    assert_eq!(
        d.wallet.wallet.lock().await.imported_keys.len(),
        1,
        "the payout key"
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

/// The main txids the mock chain was sent, in order, each once.
fn sent_txids(chain: &chain::mock::MockChain) -> Vec<Txid> {
    let mut sent = vec![];
    for submission in chain.submissions() {
        let txid = submission.main_tx().compute_txid();
        if !sent.contains(&txid) {
            sent.push(txid);
        }
    }
    sent
}

/// The last tx the mock chain was sent whose main tx spends `outpoint`.
fn last_sent_spend_of(chain: &chain::mock::MockChain, outpoint: OutPoint) -> Option<Transaction> {
    chain
        .submissions()
        .iter()
        .rev()
        .map(|s| s.main_tx().clone())
        .find(|tx| tx.input.iter().any(|i| i.previous_output == outpoint))
}

fn state_of(model: &std::sync::Mutex<TradeModel>) -> TradeState {
    model.lock().expect("not poisoned").state()
}

fn rate_paid(tx: &Transaction, spent: Amount) -> FeeRate {
    let paid: Amount = tx.output.iter().map(|o| o.value).sum();
    (spent - paid) / tx.weight()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_below_the_relay_floor_goes_out_with_a_child_from_wallet_coins() -> Result<()> {
    // ADR-0003 D4 (f), with no Redirect reserve built: the relay floor is above the Redirect
    // Tx's presigned rate, so the buyer's driver sends it in a package with a v3 child that
    // spends its anchor and a wallet coin, at the floor's rate, and locks that coin.
    let mut trade = Trade::set_up(true)?;
    let coin = trade
        .buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    let warning_tx = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let redirect_tx = trade
        .buyer
        .model
        .buyer_txs
        .redirect
        .builder
        .signed_tx()?
        .clone();
    let escrow_value = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .escrow()?
        .prevout
        .value;
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    let floor = FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() * 3);
    d.chain.set_relay_floor(Some(floor));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let Some(chain::observe::Submission::Package { parent, child }) =
        d.chain.submissions().last().cloned()
    else {
        anyhow::bail!("a package: {:?}", d.chain.submissions());
    };
    assert_eq!(parent, redirect_tx);
    assert_eq!(child.version, Version(3), "a TRUC child");
    let inputs: Vec<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(inputs.len(), 2);
    assert!(inputs.contains(&coin), "a wallet coin");
    let anchor = inputs
        .iter()
        .find(|o| o.txid == redirect_tx.compute_txid())
        .ok_or_else(|| anyhow::anyhow!("the anchor"))?;
    assert!(d.wallet.wallet.lock().await.is_utxo_locked(coin));
    let anchor_value = redirect_tx.output[usize::try_from(anchor.vout)?].value;
    let parent_fee = escrow_value - redirect_tx.output.iter().map(|o| o.value).sum();
    let child_fee =
        anchor_value + Amount::from_sat(50_000) - child.output.iter().map(|o| o.value).sum();
    // The package at the floor on the vbytes a node counts, the child's at its planned weight,
    // and the wallet coin's change is all that is left.
    let package_vsize = redirect_tx.vsize() as u64 + wallet::cpfp::child_weight(2).to_vbytes_ceil();
    assert_eq!(
        parent_fee + child_fee,
        floor
            .fee_vb(package_vsize)
            .ok_or_else(|| anyhow::anyhow!("no overflow"))?,
        "the package pays exactly the floor"
    );
    let entry = d
        .driver
        .engine
        .queued(redirect_tx.compute_txid())
        .ok_or_else(|| anyhow::anyhow!("queued"))?;
    assert_eq!(entry.package_fee, Some(parent_fee + child_fee));
    d.driver.tick(&mut 0).await;
    assert_eq!(d.chain.submissions().len(), 1, "once");
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::BuyersRedirect)
    );
    Ok(())
}

/// The seller's signed Warning Tx and the buyer's signed Redirect Tx of `trade`, and the value of
/// the seller's escrow.
fn sellers_warning_and_buyers_redirect(
    trade: &Trade,
) -> Result<(Transaction, Transaction, Amount)> {
    let warning = &trade.seller.model.seller_txs.warning.builder;
    Ok((
        warning.signed_tx()?.clone(),
        trade
            .buyer
            .model
            .buyer_txs
            .redirect
            .builder
            .signed_tx()?
            .clone(),
        warning.escrow()?.prevout.value,
    ))
}

fn reserve_holds(d: &Driven) -> Vec<(OutPoint, String)> {
    d.wallet
        .wallet
        .try_lock()
        .expect("the wallet is free")
        .reserved_utxos()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_below_the_relay_floor_goes_out_with_a_child_from_its_reserve() -> Result<()> {
    // ADR-0003 D4 (e), INV-0003-11: the buyer's driver funds the Redirect Tx's child from the
    // buyer's reserve alone, at the floor's rate, so the child's output is what is left of the
    // reserve and the anchor. The hold ends once the Redirect Tx is final, not before.
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    let deposit = deposit_of(&trade)?;
    trade.buyer.wallet.learn_confirmed(&deposit)?;
    let reserve = trade.buyer.model.redirect_reserve()?.expect("a reserve");
    let (warning_tx, redirect_tx, escrow_value) = sellers_warning_and_buyers_redirect(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    let floor = FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() * 3);
    d.chain.set_relay_floor(Some(floor));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let Some(chain::observe::Submission::Package { parent, child }) =
        d.chain.submissions().last().cloned()
    else {
        anyhow::bail!("a package: {:?}", d.chain.submissions());
    };
    assert_eq!(parent, redirect_tx);
    assert_eq!(child.version, Version(3), "a TRUC child");
    let inputs: Vec<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(inputs.len(), 2, "the anchor and the reserve");
    assert!(inputs.contains(&reserve.outpoint), "the reserve");
    let anchor = inputs
        .iter()
        .find(|o| o.txid == redirect_tx.compute_txid())
        .ok_or_else(|| anyhow::anyhow!("the anchor"))?;
    let anchor_value = redirect_tx.output[usize::try_from(anchor.vout)?].value;
    let parent_fee = escrow_value - redirect_tx.output.iter().map(|o| o.value).sum();
    assert_eq!(child.output.len(), 1);
    let child_fee = anchor_value + reserve.prevout.value - child.output[0].value;
    let package_vsize = redirect_tx.vsize() as u64 + wallet::cpfp::child_weight(2).to_vbytes_ceil();
    assert_eq!(
        parent_fee + child_fee,
        floor
            .fee_vb(package_vsize)
            .ok_or_else(|| anyhow::anyhow!("no overflow"))?,
        "the package pays exactly the floor"
    );
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::BuyersRedirect)
    );
    d.chain.mine_blocks(FINAL_DEPTH - 2);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        reserve_holds(&d),
        vec![(reserve.outpoint, d.trade_id.clone())],
        "held until the Redirect Tx is final"
    );
    d.chain.mine_blocks(2);
    d.driver.tick(&mut 0).await;
    d.driver.tick(&mut 0).await;
    assert_eq!(reserve_holds(&d), vec![], "released once final");
    assert!(
        d.model
            .lock()
            .expect("not poisoned")
            .redirect_reserve_released()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reserve_not_yet_in_the_wallet_leaves_the_child_to_wallet_coins_and_stays_held()
-> Result<()> {
    // ADR-0003 D4 (f): a reserve the wallet does not see confirmed cannot fund the child, so a
    // wallet coin does; the reserve is not unlocked by that.
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    let coin = trade
        .buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    let reserve = trade.buyer.model.redirect_reserve()?.expect("a reserve");
    let (warning_tx, redirect_tx, _) = sellers_warning_and_buyers_redirect(&trade)?;
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.set_relay_floor(Some(FeeRate::from_sat_per_kwu(
        FEE_RATE.to_sat_per_kwu() * 3,
    )));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let Some(chain::observe::Submission::Package { parent, child }) =
        d.chain.submissions().last().cloned()
    else {
        anyhow::bail!("a package: {:?}", d.chain.submissions());
    };
    assert_eq!(parent, redirect_tx);
    let inputs: Vec<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    assert!(inputs.contains(&coin), "a wallet coin");
    assert!(!inputs.contains(&reserve.outpoint));
    assert_eq!(
        reserve_holds(&d),
        vec![(reserve.outpoint, d.trade_id.clone())]
    );
    assert!(
        d.wallet
            .wallet
            .lock()
            .await
            .is_utxo_locked(reserve.outpoint)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reserve_that_cannot_be_read_leaves_the_child_to_wallet_coins_and_stays_held()
-> Result<()> {
    // A stored half deposit whose reserve output no longer matches the Deposit Tx, as a corrupt
    // record would have: the lookup fails, so the Redirect Tx still goes out with a wallet coin's
    // child (it does not wait for a reserve it cannot find), and once the Redirect Tx is final
    // the hold stays, as the coin to release cannot be told (fail closed).
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    let deposit = deposit_of(&trade)?;
    trade.buyer.wallet.learn_confirmed(&deposit)?;
    let coin = trade
        .buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    let reserve = trade.buyer.model.redirect_reserve()?.expect("a reserve");
    trade
        .buyer
        .model
        .mismatch_buyers_redirect_reserve_for_test();
    assert!(trade.buyer.model.redirect_reserve().is_err(), "unreadable");
    assert!(trade.buyer.model.redirect_reserve_held());
    let (warning_tx, redirect_tx, _) = sellers_warning_and_buyers_redirect(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let (parent, child) = last_package(&d.chain)?;
    assert_eq!(parent, redirect_tx);
    let inputs: Vec<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    assert!(inputs.contains(&coin), "a wallet coin");
    assert!(!inputs.contains(&reserve.outpoint), "not the reserve");
    d.chain.mine_with(vec![parent, child]);
    d.chain.mine_blocks(FINAL_DEPTH);
    d.driver.tick(&mut 0).await;
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::BuyersRedirect)
    );
    assert_eq!(
        reserve_holds(&d),
        vec![(reserve.outpoint, d.trade_id.clone())],
        "held, as it cannot be found"
    );
    assert!(
        !d.model
            .lock()
            .expect("not poisoned")
            .redirect_reserve_released()
    );
    Ok(())
}

/// `FEE_RATE` times `factor`.
fn times_fee_rate(factor: u64) -> FeeRate {
    FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() * factor)
}

/// The parent and the child of the last package sent to `chain`.
fn last_package(chain: &chain::mock::MockChain) -> Result<(Transaction, Transaction)> {
    match chain.submissions().last().cloned() {
        Some(chain::observe::Submission::Package { parent, child }) => Ok((parent, child)),
        other => anyhow::bail!("a package: {other:?}"),
    }
}

/// Locks every coin of `wallet` but `keep`, as a wallet with no spare coin.
fn lock_all_coins_but(wallet: &mut TestWallet, keep: OutPoint) -> Result<()> {
    let coins: Vec<OutPoint> = wallet
        .wallet
        .list_unspent()
        .map(|coin| coin.outpoint)
        .filter(|coin| *coin != keep)
        .collect();
    for coin in coins {
        wallet.lock_utxo(coin)?;
    }
    Ok(())
}

/// The fee that `parent` and `child` pay together, `child` spending `parent`'s output and
/// `reserve` only.
fn package_fee_paid(
    parent: &Transaction,
    child: &Transaction,
    spent: Amount,
    reserve: Amount,
) -> Result<Amount> {
    let parent_txid = parent.compute_txid();
    let anchor = child
        .input
        .iter()
        .find(|i| i.previous_output.txid == parent_txid)
        .ok_or_else(|| anyhow::anyhow!("the anchor"))?;
    let anchor_value = parent.output[usize::try_from(anchor.previous_output.vout)?].value;
    let parent_paid: Amount = parent.output.iter().map(|o| o.value).sum();
    let child_paid: Amount = child.output.iter().map(|o| o.value).sum();
    Ok(spent - parent_paid + anchor_value + reserve - child_paid)
}

/// What a package of `parent` and a two-input child pays at `rate`, on the vbytes a node counts.
fn package_fee_at(rate: FeeRate, parent: &Transaction) -> Result<Amount> {
    let package_vsize = parent.vsize() as u64 + wallet::cpfp::child_weight(2).to_vbytes_ceil();
    rate.fee_vb(package_vsize)
        .ok_or_else(|| anyhow::anyhow!("no overflow"))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_queued_reserve_package_gets_a_new_child_from_the_reserve_when_the_floor_rises_again()
-> Result<()> {
    // ADR-0003 D4 (d), (e): the package the reserve funded at the first floor pays less than a
    // floor that rose after it was queued. At the next block the driver replaces its child with
    // one on the same two coins at the new floor, and the queue keeps the new package only. The
    // wallet has no spare coin, so only the reserve funds the children.
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    let deposit = deposit_of(&trade)?;
    trade.buyer.wallet.learn_confirmed(&deposit)?;
    let reserve = trade.buyer.model.redirect_reserve()?.expect("a reserve");
    lock_all_coins_but(&mut trade.buyer.wallet, reserve.outpoint)?;
    let (warning_tx, redirect_tx, escrow_value) = sellers_warning_and_buyers_redirect(&trade)?;
    let redirect_txid = redirect_tx.compute_txid();
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let (_, first_child) = last_package(&d.chain)?;

    // Above the old rate grown by the bump factor, which the urgent window of the regtest locks
    // asks for, and within what the reserve funds.
    let floor = times_fee_rate(5);
    d.chain.set_relay_floor(Some(floor));
    d.driver.tick(&mut 0).await;
    assert_eq!(
        last_package(&d.chain)?.1,
        first_child,
        "at most one child per block"
    );
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let (parent, child) = last_package(&d.chain)?;
    assert_eq!(parent, redirect_tx);
    assert_ne!(child, first_child, "a new child");
    let inputs: BTreeSet<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    let first_inputs: BTreeSet<OutPoint> = first_child
        .input
        .iter()
        .map(|i| i.previous_output)
        .collect();
    assert_eq!(inputs, first_inputs, "the anchor and the reserve again");
    assert!(inputs.contains(&reserve.outpoint));
    let paid = package_fee_paid(&parent, &child, escrow_value, reserve.prevout.value)?;
    assert_eq!(
        paid,
        package_fee_at(floor, &parent)?,
        "the package pays exactly the new floor"
    );
    let entry = d
        .driver
        .engine
        .queued(redirect_txid)
        .ok_or_else(|| anyhow::anyhow!("queued"))?;
    assert_eq!(
        entry.submission,
        chain::observe::Submission::Package {
            parent: redirect_tx.clone(),
            child: child.clone(),
        },
        "the new package takes the old one's place"
    );
    assert_eq!(entry.package_fee, Some(paid));
    // The urgent window grows the target past what the reserve funds: the package stays.
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        d.driver
            .engine
            .queued(redirect_txid)
            .map(|entry| entry.submission),
        Some(entry.submission)
    );
    assert_eq!(
        reserve_holds(&d),
        vec![(reserve.outpoint, d.trade_id.clone())]
    );
    d.chain.mine_with(vec![redirect_tx, child]);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::BuyersRedirect)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_queued_reserve_package_stays_as_it_is_when_no_new_child_can_be_funded() -> Result<()> {
    // A floor past the spend cap and past the reserve, in a wallet with no spare coin: no
    // replacement child can be built, and the queued package is kept, never the Redirect Tx
    // alone in its place.
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    let deposit = deposit_of(&trade)?;
    trade.buyer.wallet.learn_confirmed(&deposit)?;
    let reserve = trade.buyer.model.redirect_reserve()?.expect("a reserve");
    lock_all_coins_but(&mut trade.buyer.wallet, reserve.outpoint)?;
    let (warning_tx, redirect_tx, _) = sellers_warning_and_buyers_redirect(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let (_, first_child) = last_package(&d.chain)?;
    let queued = chain::observe::Submission::Package {
        parent: redirect_tx.clone(),
        child: first_child,
    };

    d.chain.set_relay_floor(Some(times_fee_rate(40)));
    let sent = d.chain.submissions().len();
    for _ in 0..3 {
        d.chain.mine_with(vec![]);
        d.driver.tick(&mut 0).await;
    }
    assert!(
        d.chain.submissions()[sent..].iter().all(|s| *s == queued),
        "only the queued package: {:?}",
        &d.chain.submissions()[sent..]
    );
    assert_eq!(
        d.driver
            .engine
            .queued(redirect_tx.compute_txid())
            .map(|entry| entry.submission),
        Some(queued)
    );
    assert_eq!(
        reserve_holds(&d),
        vec![(reserve.outpoint, d.trade_id.clone())]
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_whose_target_outgrows_the_reserve_is_lifted_to_the_reserve_rate_by_the_reserve()
-> Result<()> {
    // ADR-0003 D4 (e), the last funding: the estimate puts the target past what the reserve
    // funds, and the wallet has no spare coin, so the reserve lifts the Redirect Tx to the rate
    // it is sized for, not only to the relay floor below it. Later blocks keep that package: no
    // new child can reach the target either.
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    let deposit = deposit_of(&trade)?;
    trade.buyer.wallet.learn_confirmed(&deposit)?;
    let reserve = trade.buyer.model.redirect_reserve()?.expect("a reserve");
    lock_all_coins_but(&mut trade.buyer.wallet, reserve.outpoint)?;
    let (warning_tx, redirect_tx, escrow_value) = sellers_warning_and_buyers_redirect(&trade)?;
    let mut d = driven(trade.buyer, &deposit, 0)?;
    d.driver.fee_estimator = fixed_estimate(times_fee_rate(40));
    let floor = times_fee_rate(3);
    let reserve_rate = protocol::fees::reserve_fee_rate(FEE_RATE);
    assert!(
        floor < reserve_rate,
        "the floor alone would leave the reserve unspent"
    );
    d.chain.set_relay_floor(Some(floor));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let (parent, child) = last_package(&d.chain)?;
    assert_eq!(parent, redirect_tx);
    let inputs: Vec<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(inputs.len(), 2, "the anchor and the reserve");
    assert!(inputs.contains(&reserve.outpoint));
    assert_eq!(
        package_fee_paid(&parent, &child, escrow_value, reserve.prevout.value)?,
        package_fee_at(reserve_rate, &parent)?,
        "the package pays exactly the reserve rate"
    );
    let queued = chain::observe::Submission::Package { parent, child };
    for _ in 0..2 {
        d.chain.mine_with(vec![]);
        d.driver.tick(&mut 0).await;
    }
    assert_eq!(d.chain.submissions().last(), Some(&queued));
    assert_eq!(
        d.driver
            .engine
            .queued(redirect_tx.compute_txid())
            .map(|entry| entry.submission),
        Some(queued)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_queued_reserve_package_is_lifted_to_the_reserve_rate_once_the_target_outgrows_it()
-> Result<()> {
    // ADR-0003 D4 (d), (e): the reserve's package went out at the relay floor; then the estimate
    // jumps past what the reserve funds. At the next block the child is replaced by one on the
    // same coins at the reserve rate, and no child replaces that one, as none reaches the target.
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    let deposit = deposit_of(&trade)?;
    trade.buyer.wallet.learn_confirmed(&deposit)?;
    let reserve = trade.buyer.model.redirect_reserve()?.expect("a reserve");
    lock_all_coins_but(&mut trade.buyer.wallet, reserve.outpoint)?;
    let (warning_tx, redirect_tx, escrow_value) = sellers_warning_and_buyers_redirect(&trade)?;
    let mut d = driven(trade.buyer, &deposit, 0)?;
    let floor = times_fee_rate(3);
    d.chain.set_relay_floor(Some(floor));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let (parent, first_child) = last_package(&d.chain)?;
    assert_eq!(
        package_fee_paid(&parent, &first_child, escrow_value, reserve.prevout.value)?,
        package_fee_at(floor, &parent)?,
        "first at the floor, the target then"
    );

    d.driver.fee_estimator = fixed_estimate(times_fee_rate(40));
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let (parent, child) = last_package(&d.chain)?;
    assert_ne!(child, first_child, "a new child");
    let inputs: BTreeSet<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    let first_inputs: BTreeSet<OutPoint> = first_child
        .input
        .iter()
        .map(|i| i.previous_output)
        .collect();
    assert_eq!(inputs, first_inputs, "the anchor and the reserve again");
    assert_eq!(
        package_fee_paid(&parent, &child, escrow_value, reserve.prevout.value)?,
        package_fee_at(protocol::fees::reserve_fee_rate(FEE_RATE), &parent)?,
        "the package pays exactly the reserve rate"
    );
    let queued = chain::observe::Submission::Package { parent, child };
    for _ in 0..2 {
        d.chain.mine_with(vec![]);
        d.driver.tick(&mut 0).await;
    }
    assert_eq!(
        d.driver
            .engine
            .queued(redirect_tx.compute_txid())
            .map(|entry| entry.submission),
        Some(queued)
    );
    Ok(())
}

/// A fee estimator that always answers `rate`.
fn fixed_estimate(rate: FeeRate) -> Arc<crate::fee_estimate::FeeEstimator> {
    Arc::new(crate::fee_estimate::FeeEstimator::new(Arc::new(
        crate::fee_estimate::FixedFeeSource(rate),
    )))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_whose_target_outgrows_the_reserve_gets_its_child_from_a_spare_wallet_coin()
-> Result<()> {
    // ADR-0003 D4 (e) and (f), the second funding: the estimate puts the target above the
    // reserve rate, so the reserve cannot reach it, and a spare wallet coin funds the child at
    // the target instead. The reserve stays unspent, held and locked.
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    let deposit = deposit_of(&trade)?;
    trade.buyer.wallet.learn_confirmed(&deposit)?;
    let reserve = trade.buyer.model.redirect_reserve()?.expect("a reserve");
    lock_all_coins_but(&mut trade.buyer.wallet, reserve.outpoint)?;
    let coin_value = Amount::from_sat(200_000);
    let coin = trade.buyer.wallet.add_confirmed_coin(coin_value)?;
    let (warning_tx, redirect_tx, escrow_value) = sellers_warning_and_buyers_redirect(&trade)?;
    let mut d = driven(trade.buyer, &deposit, 0)?;
    let target = times_fee_rate(8);
    assert!(
        target > protocol::fees::reserve_fee_rate(FEE_RATE),
        "above what the reserve reaches"
    );
    d.driver.fee_estimator = fixed_estimate(target);
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let (parent, child) = last_package(&d.chain)?;
    assert_eq!(parent, redirect_tx);
    let inputs: Vec<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(inputs.len(), 2, "the anchor and the wallet coin");
    assert!(inputs.contains(&coin), "the spare wallet coin");
    assert!(!inputs.contains(&reserve.outpoint), "not the reserve");
    assert_eq!(
        package_fee_paid(&parent, &child, escrow_value, coin_value)?,
        package_fee_at(target, &parent)?,
        "the package pays exactly the target"
    );
    assert_eq!(
        reserve_holds(&d),
        vec![(reserve.outpoint, d.trade_id.clone())]
    );
    assert!(
        d.wallet
            .wallet
            .lock()
            .await
            .is_utxo_locked(reserve.outpoint)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_with_no_funding_goes_out_alone_and_gets_its_reserve_child_once_it_confirms()
-> Result<()> {
    // ADR-0003 D4 (f): the wallet has not seen the deposit, so the reserve is no coin yet, and
    // its one coin is a locked deposit input. The Redirect Tx goes out alone and the hold stays.
    // Once the wallet sees the reserve confirmed, the next look at the queued tx attaches its
    // child.
    let trade = Trade::set_up_with_reserves(true, 1)?;
    let deposit = deposit_of(&trade)?;
    let reserve = trade.buyer.model.redirect_reserve()?.expect("a reserve");
    let (warning_tx, redirect_tx, _) = sellers_warning_and_buyers_redirect(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        d.chain.submissions().last(),
        Some(&chain::observe::Submission::Single(redirect_tx.clone())),
        "alone"
    );
    assert_eq!(
        reserve_holds(&d),
        vec![(reserve.outpoint, d.trade_id.clone())]
    );

    d.wallet.wallet.lock().await.learn_confirmed(&deposit)?;
    d.driver.tick(&mut 0).await;
    let (parent, child) = last_package(&d.chain)?;
    assert_eq!(parent, redirect_tx);
    let inputs: Vec<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(inputs.len(), 2, "the anchor and the reserve");
    assert!(inputs.contains(&reserve.outpoint));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reserve_that_a_queued_package_spends_stays_held_after_the_key_arrives() -> Result<()> {
    // INV-0003-11: the seller's key share arrives while the buyer's Redirect package, whose child
    // spends the reserve, is queued. Release (1) is then due, but the reserve stays held while
    // that package can still confirm, and goes once it left the outbox.
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    trade.release_swap_partial_signature()?;
    trade.seller.model.compute_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    let sellers_share = *trade.seller.model.my_private_key_share_for_peer_output()?;
    let deposit = deposit_of(&trade)?;
    trade.buyer.wallet.learn_confirmed(&deposit)?;
    let reserve = trade.buyer.model.redirect_reserve()?.expect("a reserve");
    let (warning_tx, redirect_tx, _) = sellers_warning_and_buyers_redirect(&trade)?;
    let redirect_txid = redirect_tx.compute_txid();
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.set_relay_floor(Some(times_fee_rate(3)));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let (_, child) = last_package(&d.chain)?;
    assert!(
        child
            .input
            .iter()
            .any(|i| i.previous_output == reserve.outpoint)
    );
    {
        let mut buyer = d.model.lock().expect("not poisoned");
        buyer.set_peer_private_key_share_for_my_output(sellers_share)?;
        buyer.aggregate_private_keys_for_my_output()?;
        assert!(buyer.holds_peers_escrow_key());
    }

    // The mock chain takes no Penalty Tx in place of the Redirect Tx in its mempool, so the
    // package stays queued.
    d.driver.tick(&mut 0).await;
    d.driver.tick(&mut 0).await;
    assert!(d.driver.engine.is_queued(redirect_txid));
    assert_eq!(
        reserve_holds(&d),
        vec![(reserve.outpoint, d.trade_id.clone())],
        "held while the queued package spends it"
    );
    assert!(
        !d.model
            .lock()
            .expect("not poisoned")
            .redirect_reserve_released()
    );

    d.driver.engine.forget(redirect_txid);
    d.driver.tick(&mut 0).await;
    d.driver.tick(&mut 0).await;
    assert_eq!(
        reserve_holds(&d),
        vec![],
        "released once no queued tx spends it"
    );
    assert!(
        d.model
            .lock()
            .expect("not poisoned")
            .redirect_reserve_released()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sellers_redirect_goes_out_with_a_child_from_the_sellers_reserve() -> Result<()> {
    // ADR-0003 D4 (e) for the other side: the buyer posts its Warning Tx, and the seller's
    // reserve, the output after the seller's trade fee receivers, funds the child of the seller's
    // Redirect Tx at the floor. The hold ends once that Redirect Tx is final.
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    let deposit = deposit_of(&trade)?;
    trade.seller.wallet.learn_confirmed(&deposit)?;
    let reserve = trade.seller.model.redirect_reserve()?.expect("a reserve");
    let buyers_warning = &trade.buyer.model.buyer_txs.warning.builder;
    let warning_tx = buyers_warning.signed_tx()?.clone();
    let escrow_value = buyers_warning.escrow()?.prevout.value;
    let redirect_tx = trade
        .seller
        .model
        .seller_txs
        .redirect
        .builder
        .signed_tx()?
        .clone();
    let d = driven(trade.seller, &deposit, 0)?;
    let floor = times_fee_rate(3);
    d.chain.set_relay_floor(Some(floor));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let (parent, child) = last_package(&d.chain)?;
    assert_eq!(parent, redirect_tx);
    let inputs: Vec<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(inputs.len(), 2, "the anchor and the reserve");
    assert!(inputs.contains(&reserve.outpoint));
    assert_eq!(
        package_fee_paid(&parent, &child, escrow_value, reserve.prevout.value)?,
        package_fee_at(floor, &parent)?,
        "the package pays exactly the floor"
    );
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::SellersRedirect)
    );
    d.chain.mine_blocks(FINAL_DEPTH - 2);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        reserve_holds(&d),
        vec![(reserve.outpoint, d.trade_id.clone())],
        "held until the Redirect Tx is final"
    );
    d.chain.mine_blocks(2);
    d.driver.tick(&mut 0).await;
    d.driver.tick(&mut 0).await;
    assert_eq!(reserve_holds(&d), vec![], "released once final");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_warning_alone_never_releases_the_reserve() -> Result<()> {
    // INV-0003-11: however deep the peer's Warning Tx, its escrow still needs our Redirect Tx.
    let trade = Trade::set_up_with_reserves(true, 1)?;
    let reserve = trade.buyer.model.redirect_reserve()?.expect("a reserve");
    let (warning_tx, _, _) = sellers_warning_and_buyers_redirect(&trade)?;
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.mine_with(vec![warning_tx]);
    for _ in 0..FINAL_DEPTH * 2 {
        d.driver.tick(&mut 0).await;
        // Empty blocks: the Redirect Tx the driver sends stays unconfirmed.
        d.chain.mine_with(vec![]);
    }
    d.driver.tick(&mut 0).await;
    assert_eq!(
        reserve_holds(&d),
        vec![(reserve.outpoint, d.trade_id.clone())]
    );
    assert!(
        !d.model
            .lock()
            .expect("not poisoned")
            .redirect_reserve_released()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cooperative_close_releases_each_traders_reserve_at_the_next_sync() -> Result<()> {
    // INV-0003-11 (1): with the peer's key share our answer to its Warning Tx is the Penalty
    // Tx, which needs no reserve.
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    let deposit = deposit_of(&trade)?;
    let drivens = [
        driven(trade.buyer, &deposit, 0)?,
        driven(trade.seller, &deposit, 0)?,
    ];
    for d in drivens {
        assert_eq!(reserve_holds(&d).len(), 1);
        d.driver.tick(&mut 0).await;
        assert_eq!(reserve_holds(&d), vec![], "{}", d.trade_id);
        assert!(
            d.model
                .lock()
                .expect("not poisoned")
                .redirect_reserve_released()
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_chain_driver_redirects_a_peer_warning_after_the_grace_and_closes_on_it() -> Result<()>
{
    // INV-0001-21, INV-0002-10 through the driver on a mock chain: without the key the
    // buyer answers the seller's Warning Tx with its Redirect Tx once the grace for pending
    // messages has passed, sends it once, and closes when it confirms.
    let trade = Trade::set_up(true)?;
    let warning_tx = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let redirect_tx = trade
        .buyer
        .model
        .buyer_txs
        .redirect
        .builder
        .signed_tx()?
        .clone();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx.clone()]);
    d.driver.tick(&mut 0).await;
    assert_eq!(state_of(&d.model), TradeState::SellersWarning);
    assert_eq!(sent_txids(&d.chain), vec![], "the grace of one block runs");
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![redirect_tx.compute_txid()]);
    assert_eq!(
        d.chain.submissions()[0],
        chain::observe::Submission::Single(redirect_tx.clone()),
        "the presigned Redirect Tx, alone"
    );
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::BuyersRedirect)
    );
    assert!(
        d.chain
            .confirmation_height(redirect_tx.compute_txid())
            .is_some(),
        "mined"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_penalty_pays_at_least_the_daemons_fee_estimate() -> Result<()> {
    // ADR-0003 D1: the fee estimate of the daemon is one lower bound of the Penalty Tx's target,
    // as it is of the Warning Tx's in `PublishWarningTx`.
    let mut trade = Trade::set_up(true)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    let warning_tx = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let escrow = trade.seller.model.seller_txs.warning.builder.escrow()?;
    let deposit = deposit_of(&trade)?;
    let mut d = driven(trade.buyer, &deposit, 0)?;
    let estimate = FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() * 4);
    d.driver.fee_estimator = Arc::new(crate::fee_estimate::FeeEstimator::new(Arc::new(
        crate::fee_estimate::FixedFeeSource(estimate),
    )));
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    let penalty = last_sent_spend_of(&d.chain, escrow.outpoint)
        .ok_or_else(|| anyhow::anyhow!("a Penalty Tx at once"))?;
    assert_eq!(rate_paid(&penalty, escrow.prevout.value), estimate);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_chain_driver_penalises_a_stale_warning_and_bumps_the_penalty_in_the_urgent_window()
-> Result<()> {
    // INV-0001-20 and INV-0003-09 through the driver: the buyer closed cooperatively and
    // holds the seller's escrow key, so a Warning Tx of the seller is answered at once with the
    // Penalty Tx; a block later, within the urgent window, it is signed anew at 1.5 times the
    // rate and replaces the first, and the trade closes on it.
    let mut trade = Trade::set_up(true)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    let warning_tx = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let escrow = trade.seller.model.seller_txs.warning.builder.escrow()?;
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    let first = last_sent_spend_of(&d.chain, escrow.outpoint)
        .ok_or_else(|| anyhow::anyhow!("a Penalty Tx at once"))?;
    assert_eq!(
        rate_paid(&first, escrow.prevout.value),
        FEE_RATE,
        "not urgent yet"
    );
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain).len(), 1, "one Penalty Tx per block");

    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let bumped =
        last_sent_spend_of(&d.chain, escrow.outpoint).ok_or_else(|| anyhow::anyhow!("sent"))?;
    assert_ne!(bumped.compute_txid(), first.compute_txid());
    let expected = FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() * 3 / 2);
    assert_eq!(rate_paid(&bumped, escrow.prevout.value), expected);
    assert!(!d.driver.engine.is_queued(first.compute_txid()), "replaced");
    assert!(d.driver.engine.is_queued(bumped.compute_txid()));
    // The mock chain has no replacement by fee (a node's RBF is the regtest test's), so a miner
    // takes the bumped one.
    d.chain.evict(first.compute_txid());
    d.chain.mine_with(vec![bumped]);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::Penalty)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_penalty_replaces_a_queued_redirect_only_at_a_fee_a_node_takes() -> Result<()> {
    // INV-0001-20, BIP 125 rules 3, 4 and 6: the buyer's Redirect Tx is out when the seller's key
    // share arrives. The Penalty Tx that replaces it pays the Redirect Tx's fee plus the
    // increment on its own size, at a higher rate; the Redirect Tx stays queued until the
    // backend takes the Penalty Tx (the mock chain has no replacement by fee, so it refuses it
    // while the Redirect Tx is in its mempool), and the Penalty Tx is tried once per block.
    let mut trade = trade_with_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    let sellers_share = *trade.seller.model.my_private_key_share_for_peer_output()?;
    let warning_tx = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let escrow = trade.seller.model.seller_txs.warning.builder.escrow()?;
    let redirect_tx = trade
        .buyer
        .model
        .buyer_txs
        .redirect
        .builder
        .signed_tx()?
        .clone();
    let redirect_txid = redirect_tx.compute_txid();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        sent_txids(&d.chain),
        vec![redirect_txid],
        "the grace passed"
    );
    assert_eq!(state_of(&d.model), TradeState::SellersWarning);
    {
        // Message F arrives late: `CloseTrade` commits the seller's key share and its
        // aggregation, then fails, as the seller's Warning state has no edge to a cooperative
        // close, and the trade is reloaded as committed: the share, and no stored Penalty Tx.
        let mut buyer = d.model.lock().expect("not poisoned");
        buyer.set_peer_private_key_share_for_my_output(sellers_share)?;
        buyer.aggregate_private_keys_for_my_output()?;
        assert!(buyer.holds_peers_escrow_key());
        assert!(buyer.signed_penalty_tx().is_err());
    }

    d.driver.tick(&mut 0).await;
    let penalty = last_sent_spend_of(&d.chain, escrow.outpoint)
        .filter(|tx| tx.compute_txid() != redirect_txid)
        .ok_or_else(|| anyhow::anyhow!("a Penalty Tx"))?;
    let fee = |tx: &Transaction| escrow.prevout.value - tx.output.iter().map(|o| o.value).sum();
    let increment = FeeRate::from_sat_per_kwu(250) * penalty.weight();
    assert!(
        fee(&penalty) >= fee(&redirect_tx) + increment,
        "{} < {} + {increment}",
        fee(&penalty),
        fee(&redirect_tx)
    );
    assert!(
        rate_paid(&penalty, escrow.prevout.value) > rate_paid(&redirect_tx, escrow.prevout.value)
    );
    assert!(
        d.driver.engine.is_queued(redirect_txid),
        "kept while refused"
    );
    assert!(!d.driver.engine.is_queued(penalty.compute_txid()));
    let sent = d.chain.submissions().len();
    d.driver.tick(&mut 0).await;
    assert_eq!(d.chain.submissions().len(), sent, "once per block");

    // The Redirect Tx leaves the mempool and is refused from now on: the next block's Penalty Tx
    // is taken and replaces its entry.
    d.chain.set_below_floor(redirect_txid);
    assert!(d.chain.evict(redirect_txid));
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let penalty = last_sent_spend_of(&d.chain, escrow.outpoint)
        .ok_or_else(|| anyhow::anyhow!("a Penalty Tx"))?;
    assert_ne!(penalty.compute_txid(), redirect_txid);
    assert!(d.driver.engine.is_queued(penalty.compute_txid()));
    assert!(!d.driver.engine.is_queued(redirect_txid), "replaced");
    let mined = d.chain.mine();
    assert_eq!(
        d.chain.confirmation_height(penalty.compute_txid()),
        Some(mined.height)
    );
    // ADR-0004 D6: the confirmed Penalty Tx closes the trade from the peer's Warning state.
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::Penalty)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_penalty_replaces_a_queued_redirect_package_at_its_fee_not_at_the_cap() -> Result<()> {
    // INV-0001-20, BIP 125 rule 3 for a package: the buyer's Redirect Tx went out with a CPFP
    // child, as the relay floor was above its presigned rate, when the seller's key share
    // arrives. The Penalty Tx outbids parent and child together by the increment on its own
    // size, and no more: before, it paid the spend cap of the escrow.
    let mut trade = trade_with_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    trade
        .buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    let sellers_share = *trade.seller.model.my_private_key_share_for_peer_output()?;
    let warning_tx = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let escrow = trade.seller.model.seller_txs.warning.builder.escrow()?;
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
    d.chain.set_relay_floor(Some(FeeRate::from_sat_per_kwu(
        FEE_RATE.to_sat_per_kwu() * 3,
    )));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let package_fee = d
        .driver
        .engine
        .queued(redirect_txid)
        .and_then(|entry| entry.package_fee)
        .ok_or_else(|| anyhow::anyhow!("the Redirect Tx went out with a child"))?;
    {
        let mut buyer = d.model.lock().expect("not poisoned");
        buyer.set_peer_private_key_share_for_my_output(sellers_share)?;
        buyer.aggregate_private_keys_for_my_output()?;
    }

    d.driver.tick(&mut 0).await;
    let penalty = last_sent_spend_of(&d.chain, escrow.outpoint)
        .filter(|tx| tx.compute_txid() != redirect_txid)
        .ok_or_else(|| anyhow::anyhow!("a Penalty Tx"))?;
    let fee = escrow.prevout.value - penalty.output.iter().map(|o| o.value).sum();
    let needed = package_fee + FeeRate::from_sat_per_kwu(250) * penalty.weight();
    assert!(fee >= needed, "{fee} < {needed}");
    // Rounded up to a whole rate on the Penalty Tx's weight, a sat at most.
    assert!(
        fee <= needed + Amount::from_sat(1),
        "{fee} > {needed} + 1 sat"
    );
    assert!(fee < protocol::fees::bump_spend_cap(escrow.prevout.value));
    Ok(())
}

/// A buyer that closed cooperatively, driven on a mock chain on which the seller's stale
/// Warning Tx is confirmed: the buyer's driver answers with Penalty Txs.
fn penalised_stale_warning() -> Result<(Driven, OutPoint, Amount)> {
    let mut trade = Trade::set_up(true)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    let warning_tx = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let escrow = trade.seller.model.seller_txs.warning.builder.escrow()?;
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.mine_with(vec![warning_tx]);
    Ok((d, escrow.outpoint, escrow.prevout.value))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_penalty_is_bumped_every_urgent_block_up_to_its_cap_and_then_no_more() -> Result<()> {
    // INV-0003-09, ADR-0003 D4 (d): while the Penalty Tx does not confirm, the driver signs it
    // anew once per block of the urgent window (on regtest the window is one block before the
    // deadline and every block after it) at 1.5 times the last rate, its fee never above the
    // spend cap of the escrow, and once the target stops growing it sends nothing new.
    let (d, escrow, spent) = penalised_stale_warning()?;
    let cap = protocol::fees::bump_spend_cap(spent);
    let mut fees = vec![];
    let mut weight = bdk_wallet::bitcoin::Weight::ZERO;
    for _ in 0..40 {
        d.driver.tick(&mut 0).await;
        let penalty =
            last_sent_spend_of(&d.chain, escrow).ok_or_else(|| anyhow::anyhow!("a Penalty Tx"))?;
        let fee = spent - penalty.output.iter().map(|o| o.value).sum();
        assert!(fee <= cap, "{fee} > {cap}");
        if fees.last() != Some(&fee) {
            fees.push(fee);
        }
        weight = penalty.weight();
        d.chain.mine_with(vec![]);
    }
    assert!(fees.len() > 3, "bumped in several blocks: {fees:?}");
    assert!(fees.windows(2).all(|w| w[0] < w[1]), "rising: {fees:?}");
    let top = d
        .model
        .lock()
        .expect("not poisoned")
        .max_penalty_fee_rate()?
        .min(protocol::fees::FEE_RATE_CAP);
    let last = *fees.last().ok_or_else(|| anyhow::anyhow!("a fee"))?;
    // A last step smaller than a node's incremental relay fee is not taken, so the bumps may stop
    // that much short of the top.
    let short = FeeRate::from_sat_per_kwu(250) * weight;
    assert!(
        last + short >= top * weight,
        "it stops at the top rate: {fees:?}"
    );
    let sends = sent_txids(&d.chain).len();
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain).len(), sends, "nothing new at the top");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_starts_the_penalty_bump_interval_again() -> Result<()> {
    // A known limit, pinned (impl-notes, ADR-0003 D4 (d)): the bump clock lives in the driver's
    // memory, so after a restart the interval of the queued Penalty Tx starts at the first sync
    // and its urgent bump comes one interval later than without the restart.
    let (d, escrow, _) = penalised_stale_warning()?;
    d.driver.tick(&mut 0).await;
    let first = last_sent_spend_of(&d.chain, escrow).ok_or_else(|| anyhow::anyhow!("sent"))?;
    // Without the restart this block's sync bumps the Penalty Tx (the test above).
    d.chain.mine_with(vec![]);
    let restarted = crate::chain_driver::ChainDriver {
        engine: Arc::clone(&d.driver.engine),
        trade_models: Arc::clone(&d.driver.trade_models),
        trade_wallet: d.driver.trade_wallet.clone(),
        durable: Arc::clone(&d.driver.durable),
        fee_estimator: Arc::default(),
        memory: crate::chain_driver::DriverMemory::default(),
    };
    restarted.tick(&mut 0).await;
    assert_eq!(
        last_sent_spend_of(&d.chain, escrow).map(|tx| tx.compute_txid()),
        Some(first.compute_txid()),
        "not bumped in the block after the restart"
    );
    d.chain.mine_with(vec![]);
    restarted.tick(&mut 0).await;
    let bumped = last_sent_spend_of(&d.chain, escrow).ok_or_else(|| anyhow::anyhow!("sent"))?;
    assert_ne!(
        bumped.compute_txid(),
        first.compute_txid(),
        "bumped one block later"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_below_the_relay_floor_without_a_spare_coin_stays_queued_alone() -> Result<()> {
    // ADR-0003 D4 (f) without the reserve of D4 (e): the buyer's wallet has no coin besides its
    // locked deposit inputs, so no child is built. The Redirect Tx goes out alone, is refused
    // below the floor, stays queued with the engine's alert, and no coin gets locked.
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
    let locked_before = d.wallet.wallet.lock().await.list_locked_utxos();
    d.chain.set_relay_floor(Some(FeeRate::from_sat_per_kwu(
        FEE_RATE.to_sat_per_kwu() * 3,
    )));
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    // A later sync tries the child again and finds no coin again.
    d.driver.tick(&mut 0).await;
    assert!(!d.chain.submissions().is_empty(), "sent");
    assert!(
        d.chain.submissions().iter().all(|s| matches!(
            s,
            chain::observe::Submission::Single(tx) if tx.compute_txid() == redirect_txid
        )),
        "the Redirect Tx alone: {:?}",
        d.chain.submissions()
    );
    let entry = d
        .driver
        .engine
        .queued(redirect_txid)
        .ok_or_else(|| anyhow::anyhow!("kept queued"))?;
    assert_eq!(entry.package_fee, None);
    assert_eq!(
        d.wallet.wallet.lock().await.list_locked_utxos(),
        locked_before,
        "no coin locked"
    );
    let status = d.driver.engine.subscribe(&d.trade_id).borrow().clone();
    assert!(
        status.is_some_and(|s| !s.alerts.is_empty()),
        "the engine alerts on the refused Redirect Tx"
    );
    assert!(!is_closed(&d.model));
    Ok(())
}

#[test]
fn the_penalty_at_the_drivers_highest_rate_pays_at_most_the_spend_cap() -> Result<()> {
    // ADR-0003 D4 (d), open point 11: the driver's bumps of the Penalty Tx stop at the cap of
    // the escrow's value.
    let mut trade = Trade::set_up(true)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    let buyer = &trade.buyer.model;
    let spent = buyer.peers_escrow()?.prevout.value;
    let cap = protocol::fees::bump_spend_cap(spent);
    let rate = buyer.max_penalty_fee_rate()?;
    let tx = buyer.sign_penalty_tx(rate)?;
    let fee = spent - tx.output[0].value;
    assert!(fee <= cap, "{fee} > {cap}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_conflicting_peer_warning_sets_the_error_state_and_takes_the_one_jump() -> Result<()> {
    // INV-0001-21 (b), ADR-0004 D6, at the daemon level: the buyer posted its Warning Tx, but
    // the seller's confirmed instead. The driver sets ConflictingWarning with the evidence,
    // jumps to SellersWarning, refuses a Custom Payout signature, then redirects and closes.
    let mut trade = Trade::set_up(true)?;
    trade.buyer.model.decide_to_post_my_warning_tx()?;
    let own_txid = trade.buyer.model.my_warning_tx()?.tx.compute_txid();
    let warning_tx = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    let block = d.chain.mine_with(vec![warning_tx.clone()]);
    d.driver.tick(&mut 0).await;
    {
        // Wallet before model, as in the daemon.
        let mut wallet = d.wallet.wallet.lock().await;
        let mut model = d.model.lock().expect("not poisoned");
        assert_eq!(model.state(), TradeState::SellersWarning);
        assert_eq!(
            model.error_state(),
            Some(&TradeErrorState::ConflictingWarning {
                own_txid,
                confirmed_txid: warning_tx.compute_txid(),
                block: block.hash,
            })
        );
        assert!(matches!(
            model.decide_to_post_my_warning_tx(),
            Err(ProtocolErrorKind::InErrorState)
        ));
        assert!(matches!(
            model.sign_custom_payout(
                Amount::from_sat(100_000),
                FeeRate::from_sat_per_kwu(1_000),
                &mut *wallet
            ),
            Err(ProtocolErrorKind::InErrorState)
        ));
    }
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::BuyersRedirect)
    );
    Ok(())
}

/// The buyer's trade after it posted its Warning Tx, which is in the mock chain's last block.
fn buyer_with_confirmed_warning() -> Result<(Driven, Transaction, u32)> {
    let mut trade = Trade::set_up(true)?;
    trade.buyer.model.decide_to_post_my_warning_tx()?;
    let warning_tx = trade.buyer.model.my_warning_tx()?.tx;
    let claim_tx = trade
        .buyer
        .model
        .buyer_txs
        .claim
        .builder
        .signed_tx()?
        .clone();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    let h_w = d.chain.mine_with(vec![warning_tx]).height;
    Ok((d, claim_tx, h_w))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_chain_driver_claims_its_escrow_by_the_key_path_once_the_claim_lock_passed()
-> Result<()> {
    // ADR-0001 D6 (d), INV-0005-02: the presigned Claim Tx goes out at the first tip from which
    // it is valid in the next block, never before, and the trade closes on it.
    let (d, claim_tx, h_w) = buyer_with_confirmed_warning()?;
    let claim_from = d
        .model
        .lock()
        .expect("not poisoned")
        .timelocks()
        .first_claim_tip(h_w);
    while d.chain.tip().height < claim_from {
        d.driver.tick(&mut 0).await;
        assert_eq!(
            sent_txids(&d.chain),
            vec![],
            "at tip {}",
            d.chain.tip().height
        );
        d.chain.mine_with(vec![]);
    }
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![claim_tx.compute_txid()]);
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::BuyersClaim)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_chain_driver_claims_by_the_script_path_when_the_presigned_claim_pays_too_little()
-> Result<()> {
    // ADR-0001 D1, INV-0001-17: a relay floor above the presigned rate makes the driver sign the
    // claim leaf at the floor instead, to the same payout.
    let (d, claim_tx, h_w) = buyer_with_confirmed_warning()?;
    let floor = FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() * 2);
    d.chain.set_relay_floor(Some(floor));
    let claim_from = d
        .model
        .lock()
        .expect("not poisoned")
        .timelocks()
        .first_claim_tip(h_w);
    while d.chain.tip().height < claim_from {
        d.chain.mine_with(vec![]);
    }
    d.driver.tick(&mut 0).await;
    let escrow = claim_tx.input[0].previous_output;
    let sent = last_sent_spend_of(&d.chain, escrow).ok_or_else(|| anyhow::anyhow!("a claim"))?;
    assert_ne!(sent.compute_txid(), claim_tx.compute_txid());
    assert_eq!(sent.input[0].witness.len(), 3, "a script-path spend");
    assert_eq!(sent.input[0].sequence, claim_tx.input[0].sequence);
    assert_eq!(
        sent.output[0].script_pubkey,
        claim_tx.output[0].script_pubkey
    );
    let escrow_value = d
        .model
        .lock()
        .expect("not poisoned")
        .my_escrow()?
        .prevout
        .value;
    assert_eq!(rate_paid(&sent, escrow_value), floor);
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::BuyersClaim)
    );
    Ok(())
}

/// Mines the mock chain of `d` up to the first tip from which our Claim Tx of a Warning Tx in
/// block `h_w` is valid.
fn mine_to_claim_tip(d: &Driven, h_w: u32) {
    let claim_from = d
        .model
        .lock()
        .expect("not poisoned")
        .timelocks()
        .first_claim_tip(h_w);
    while d.chain.tip().height < claim_from {
        d.chain.mine_with(vec![]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_script_path_claim_pays_at_most_the_spend_cap_whatever_the_relay_floor() -> Result<()> {
    // ADR-0003 D4 (d): the relay floor of a compact block filter node is the highest fee filter
    // of a peer, so one peer can raise it to the cap rate; the claim's fee stays within the spend
    // cap of the escrow, and is still above the presigned one.
    let (d, claim_tx, h_w) = buyer_with_confirmed_warning()?;
    d.chain.set_relay_floor(Some(protocol::fees::FEE_RATE_CAP));
    mine_to_claim_tip(&d, h_w);
    d.driver.tick(&mut 0).await;
    let escrow = claim_tx.input[0].previous_output;
    let claim = last_sent_spend_of(&d.chain, escrow).ok_or_else(|| anyhow::anyhow!("a claim"))?;
    assert_eq!(claim.input[0].witness.len(), 3, "a script-path spend");
    let escrow_value = d
        .model
        .lock()
        .expect("not poisoned")
        .my_escrow()?
        .prevout
        .value;
    let fee = escrow_value - claim.output[0].value;
    let cap = protocol::fees::bump_spend_cap(escrow_value);
    assert!(fee <= cap, "{fee} > {cap}");
    assert!(
        fee > escrow_value - claim_tx.output[0].value,
        "more than the presigned fee"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_queued_claim_below_a_risen_relay_floor_is_replaced_by_a_script_path_claim() -> Result<()>
{
    // The relay floor rises after the presigned Claim Tx was queued, and the backend refuses it:
    // at the next bump interval a script-path claim at the floor replaces it, and the presigned
    // one stays queued until the backend took the new one.
    let (d, claim_tx, h_w) = buyer_with_confirmed_warning()?;
    let claim_txid = claim_tx.compute_txid();
    d.chain.set_below_floor(claim_txid);
    mine_to_claim_tip(&d, h_w);
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![claim_txid]);
    assert!(d.driver.engine.is_queued(claim_txid));
    let floor = FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() * 2);
    d.chain.set_relay_floor(Some(floor));
    d.driver.tick(&mut 0).await;
    assert_eq!(
        sent_txids(&d.chain),
        vec![claim_txid],
        "at most once per bump interval"
    );
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    let escrow = claim_tx.input[0].previous_output;
    let claim = last_sent_spend_of(&d.chain, escrow).ok_or_else(|| anyhow::anyhow!("a claim"))?;
    assert_ne!(claim.compute_txid(), claim_txid);
    assert_eq!(claim.input[0].witness.len(), 3, "a script-path spend");
    let escrow_value = d
        .model
        .lock()
        .expect("not poisoned")
        .my_escrow()?
        .prevout
        .value;
    assert!(rate_paid(&claim, escrow_value) >= floor);
    assert!(d.driver.engine.is_queued(claim.compute_txid()));
    assert!(!d.driver.engine.is_queued(claim_txid), "replaced");
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::BuyersClaim)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_degraded_trade_without_a_stored_penalty_answers_with_its_redirect_tx() -> Result<()> {
    // ADR-0004 D3: a degraded trade signs nothing new. One that holds the escrow key but stored
    // no Penalty Tx (the close paths compute it) answers with its presigned Redirect Tx when it
    // is due, instead of retrying a Penalty Tx it may not sign.
    let mut trade = trade_with_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    let sellers_share = *trade.seller.model.my_private_key_share_for_peer_output()?;
    trade
        .buyer
        .model
        .set_peer_private_key_share_for_my_output(sellers_share)?;
    assert!(trade.buyer.model.holds_peers_escrow_key());
    assert!(trade.buyer.model.signed_penalty_tx().is_err());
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
    d.driver.durable.mark_degraded_for_test(&d.trade_id);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    assert!(
        sent_txids(&d.chain).is_empty(),
        "the Redirect Tx's grace and lock"
    );
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![redirect_txid]);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reorged_peer_warning_sets_the_reorged_error_state() -> Result<()> {
    // ADR-0004 D6: the state does not move back, the evidence is kept, and the error
    // state ends once the tx is final in the best chain again.
    let trade = Trade::set_up(true)?;
    let warning_tx = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    let block = d.chain.mine_with(vec![warning_tx.clone()]);
    d.driver.tick(&mut 0).await;
    d.chain.disconnect(1);
    d.chain.evict(warning_tx.compute_txid());
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::SellersWarning,
        "no move back"
    );
    assert_eq!(
        d.model.lock().expect("not poisoned").error_state(),
        Some(&TradeErrorState::Reorged {
            txid: warning_tx.compute_txid(),
            block: block.hash,
        })
    );
    // Mined again and final: the error state ends.
    d.chain.mine_with(vec![warning_tx]);
    d.chain.mine_blocks(FINAL_DEPTH);
    d.driver.tick(&mut 0).await;
    assert_eq!(d.model.lock().expect("not poisoned").error_state(), None);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_coins_of_a_dropped_cpfp_child_are_released_after_a_busy_wallet() -> Result<()> {
    // A wallet that is busy when the child's entry left the outbox keeps the coins due, and the
    // next sync releases them.
    let mut trade = Trade::set_up(true)?;
    let coin = trade
        .buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    trade.buyer.wallet.lock_utxo(coin)?;
    let parent = trade.buyer.model.my_warning_tx()?.tx;
    let child = Transaction {
        version: Version(3),
        lock_time: absolute::LockTime::ZERO,
        input: [OutPoint::new(parent.compute_txid(), 1), coin]
            .into_iter()
            .map(|previous_output| TxIn {
                previous_output,
                ..TxIn::default()
            })
            .collect(),
        output: vec![],
    };
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    let entry = crate::chain_engine::OutboxEntry {
        trade_id: d.trade_id.clone(),
        submission: chain::observe::Submission::Package {
            parent: parent.clone(),
            child,
        },
        parent_fee_rate: None,
        package_fee: None,
    };
    d.driver.engine.enqueue(&entry)?;
    d.driver.tick(&mut 0).await;
    d.driver.engine.forget(parent.compute_txid());
    d.wallet.lock_failures.store(1, Ordering::SeqCst);
    d.driver.tick(&mut 0).await;
    assert!(
        d.wallet.wallet.lock().await.is_utxo_locked(coin),
        "the wallet was busy"
    );
    d.driver.tick(&mut 0).await;
    assert!(
        !d.wallet.wallet.lock().await.is_utxo_locked(coin),
        "released at the next sync"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_coins_of_a_cpfp_child_are_unlocked_once_its_entry_left_the_outbox() -> Result<()> {
    // Carry-over (b): a child that never confirms, whose entry the engine dropped, gives its
    // wallet coins back; the coins of a queued child stay locked.
    let mut trade = Trade::set_up(true)?;
    let coin = trade
        .buyer
        .wallet
        .add_confirmed_coin(Amount::from_sat(50_000))?;
    trade.buyer.wallet.lock_utxo(coin)?;
    let parent = trade.buyer.model.my_warning_tx()?.tx;
    let child = Transaction {
        version: Version(3),
        lock_time: absolute::LockTime::ZERO,
        input: [OutPoint::new(parent.compute_txid(), 1), coin]
            .into_iter()
            .map(|previous_output| TxIn {
                previous_output,
                ..TxIn::default()
            })
            .collect(),
        output: vec![],
    };
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    let entry = crate::chain_engine::OutboxEntry {
        trade_id: d.trade_id.clone(),
        submission: chain::observe::Submission::Package {
            parent: parent.clone(),
            child,
        },
        parent_fee_rate: None,
        package_fee: None,
    };
    d.driver.engine.enqueue(&entry)?;
    d.driver.tick(&mut 0).await;
    assert!(d.wallet.wallet.lock().await.is_utxo_locked(coin), "queued");
    d.driver.engine.forget(parent.compute_txid());
    d.driver.tick(&mut 0).await;
    assert!(
        !d.wallet.wallet.lock().await.is_utxo_locked(coin),
        "released"
    );
    Ok(())
}

#[test]
fn every_escrow_spend_in_every_state_closes_by_the_order_or_changes_nothing() -> Result<()> {
    // ADR-0004 D6: a confirmed spend of an escrow never fails the driver's step, which would be
    // retried at every block; it closes the trade where the order has the edge, else no change.
    use protocol::chain_watch::{Party, SpendClass};
    let mut trade = Trade::set_up(true)?;
    let classes = [Party::Buyer, Party::Seller].into_iter().flat_map(|p| {
        [
            SpendClass::Redirect(p),
            SpendClass::Claim(p),
            SpendClass::Penalty(p),
            SpendClass::UnknownSpend,
        ]
    });
    let classes: Vec<_> = classes.collect();
    for model in [&mut trade.buyer.model, &mut trade.seller.model] {
        for state in TradeState::VALUES {
            for &class in &classes {
                model.state = state;
                let changed = model.close_on_escrow_spend(class)?;
                let precedes = if model.am_buyer() {
                    TradeState::precedes_for_buyer
                } else {
                    TradeState::precedes_for_seller
                };
                if changed {
                    assert!(precedes(state, model.state), "{state} -> {}", model.state);
                    assert!(model.is_closed());
                } else {
                    assert_eq!(model.state, state);
                }
            }
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_degraded_trade_answers_with_its_stored_penalty_and_signs_nothing_new() -> Result<()> {
    // INV-0004-16, ADR-0004 D3: a degraded trade stays watched and sends its stored Penalty Tx
    // as the answer, but the driver signs no bumped one in the urgent window.
    let mut trade = Trade::set_up(true)?;
    trade.release_swap_partial_signature()?;
    trade.close_cooperatively()?;
    let stored = trade.buyer.model.signed_penalty_tx()?.clone();
    let warning_tx = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.driver.durable.mark_degraded_for_test(&d.trade_id);
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![stored.compute_txid()]);
    d.chain.evict(stored.compute_txid());
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        sent_txids(&d.chain),
        vec![stored.compute_txid()],
        "no new signature, only the stored tx again"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn an_own_warning_state_without_a_queued_entry_is_resumed_once_the_warning_is_valid()
-> Result<()> {
    // Carry-over (c): the step committed the own Warning state but stopped before the outbox
    // entry (a crash), and the client does not call again. The driver queues the Warning Tx
    // alone at its first valid tip, when its presigned rate meets the relay floor, and not
    // before; with no floor known it waits.
    let mut trade = Trade::set_up(true)?;
    trade.buyer.model.decide_to_post_my_warning_tx()?;
    let warning_tx = trade.buyer.model.my_warning_tx()?.tx;
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    let deposit_height = d.chain.tip().height;
    let valid_from = d
        .model
        .lock()
        .expect("not poisoned")
        .timelocks()
        .first_warning_tip(deposit_height);
    d.chain.mine_blocks(valid_from - deposit_height);
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![], "no relay floor known");
    d.chain
        .set_relay_floor(Some(FeeRate::from_sat_per_kwu(250)));
    d.chain.disconnect(1);
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![], "one block early");
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![warning_tx.compute_txid()]);
    d.driver.tick(&mut 0).await;
    assert_eq!(d.chain.submissions().len(), 1, "queued once");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seller_that_released_late_answers_the_buyers_warning_with_its_redirect_tx() -> Result<()>
{
    // The late release of `set_seller_ready_to_release`: the seller released its key share, or
    // also force-closed on the Swap Tx, and the buyer's Warning Tx confirmed first. The seller
    // never got the buyer's escrow key, so the driver answers with the presigned Redirect Tx
    // (INV-0001-21 (b)) after the grace, and the trade closes on it.
    for force_closed in [false, true] {
        let mut trade = trade_with_signed_swap_tx()?;
        trade.seller.model.set_seller_ready_to_release()?;
        if force_closed {
            let Trader { model, wallet, .. } = &mut trade.seller;
            model.close_trade(ClosureType::Forced, wallet)?;
        }
        assert!(!trade.seller.model.holds_peers_escrow_key());
        let warning_tx = trade
            .buyer
            .model
            .buyer_txs
            .warning
            .builder
            .signed_tx()?
            .clone();
        let redirect_tx = trade
            .seller
            .model
            .seller_txs
            .redirect
            .builder
            .signed_tx()?
            .clone();
        let deposit = deposit_of(&trade)?;
        let d = driven(trade.seller, &deposit, 0)?;
        d.driver.tick(&mut 0).await;
        d.chain.mine_with(vec![warning_tx]);
        d.driver.tick(&mut 0).await;
        d.chain.mine_with(vec![]);
        d.driver.tick(&mut 0).await;
        assert_eq!(
            sent_txids(&d.chain),
            vec![redirect_tx.compute_txid()],
            "force_closed={force_closed}"
        );
        d.chain.mine();
        d.driver.tick(&mut 0).await;
        assert_eq!(
            state_of(&d.model),
            TradeState::TradeClosed(ClosureType::SellersRedirect),
            "force_closed={force_closed}"
        );
    }
    Ok(())
}

/// The seller of a trade with a signed Swap Tx, after F released at `released_tip` tips after
/// the deposit block (`None`: a release stored without `t_F`), on a driver whose chain tip is the
/// deposit block. Returns the driver, `h_D` and the Swap Tx.
fn released_seller(released_after: Option<u32>) -> Result<(Driven, u32, Transaction)> {
    let mut trade = trade_with_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    let swap_tx = trade.seller.model.swap_tx.builder.signed_tx()?.clone();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.seller, &deposit, 0)?;
    let h_d = d.chain.tip().height;
    if let Some(after) = released_after {
        lock_model(&d).record_release_tip(h_d + after);
    }
    Ok((d, h_d, swap_tx))
}

fn lock_model(d: &Driven) -> std::sync::MutexGuard<'_, TradeModel> {
    d.model.lock().expect("not poisoned")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seller_with_no_g_sends_the_swap_tx_g_wait_blocks_after_f_and_closes_forced() -> Result<()>
{
    // ADR-0002 D4 zone A on regtest (t_cut = h_D + 3, g_wait 1): F at h_D, so the Swap Tx is due
    // at h_D + 1. It is queued, then the trade closes as `CloseTrade` closes it.
    let (d, _, swap_tx) = released_seller(Some(0))?;
    let txid = swap_tx.compute_txid();
    d.driver.tick(&mut 0).await;
    assert!(!sent_txids(&d.chain).contains(&txid), "not due at h_D");
    assert_eq!(lock_model(&d).state(), TradeState::SellerReadyToRelease);
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![txid], "due at h_D + 1");
    assert!(d.driver.engine.queued(txid).is_some(), "queued until final");
    assert_eq!(
        lock_model(&d).state(),
        TradeState::TradeClosed(ClosureType::Forced)
    );
    assert!(
        lock_model(&d).open_swap_obligation().is_none(),
        "the obligation is met"
    );
    d.chain.mine_with(vec![swap_tx]);
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![txid], "sent once");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seller_that_released_at_the_cutoff_sends_the_swap_tx_at_once() -> Result<()> {
    // Zone B: F at t_cut = h_D + 3, the Swap Tx is due in the same sync.
    let (d, _, swap_tx) = released_seller(Some(3))?;
    d.chain.mine_blocks(3);
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![swap_tx.compute_txid()]);
    assert!(is_closed(&d.model));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn after_a_restart_the_due_swap_tx_waits_for_the_grace_and_a_record_without_t_f_for_the_cutoff()
-> Result<()> {
    // F at h_D, first sync at h_D + 2 (a restart): due at min(t_cut, max(h_D + 1, h_D + 2 + 1)).
    let (d, _, swap_tx) = released_seller(Some(0))?;
    d.chain.mine_blocks(2);
    d.driver.tick(&mut 0).await;
    assert!(sent_txids(&d.chain).is_empty(), "the grace after a start");
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![swap_tx.compute_txid()]);
    // Without t_F the Swap Tx is due at the cutoff only.
    let (d, _, swap_tx) = released_seller(None)?;
    d.driver.tick(&mut 0).await;
    d.chain.mine_blocks(2);
    d.driver.tick(&mut 0).await;
    assert!(sent_txids(&d.chain).is_empty(), "before t_cut");
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![swap_tx.compute_txid()]);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seller_holding_g_or_whose_payout_is_spent_sends_no_swap_tx() -> Result<()> {
    // G came in (committed by `CloseTrade` before its close failed, say): no obligation.
    let mut trade = trade_with_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    let sellers_share = *trade.seller.model.my_private_key_share_for_peer_output()?;
    Trade::close_with(&mut trade.buyer, sellers_share)?;
    let buyers_share = *trade.buyer.model.my_private_key_share_for_peer_output()?;
    trade
        .seller
        .model
        .set_peer_private_key_share_for_my_output(buyers_share)?;
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.seller, &deposit, 0)?;
    d.chain.mine_blocks(4);
    d.driver.tick(&mut 0).await;
    assert!(
        sent_txids(&d.chain).is_empty(),
        "{:?}",
        sent_txids(&d.chain)
    );
    assert_eq!(lock_model(&d).state(), TradeState::SellerReadyToRelease);

    // The buyer's Warning Tx in a block spent SP: the Swap Tx has no input left.
    let mut trade = trade_with_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    let swap_txid = trade
        .seller
        .model
        .swap_tx
        .builder
        .signed_tx()?
        .compute_txid();
    let warning_tx = trade
        .buyer
        .model
        .buyer_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.seller, &deposit, 0)?;
    let h_d = d.chain.tip().height;
    lock_model(&d).record_release_tip(h_d);
    d.chain.mine_with(vec![warning_tx]);
    d.chain.mine_blocks(3);
    d.driver.tick(&mut 0).await;
    assert!(!sent_txids(&d.chain).contains(&swap_txid));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_queued_due_swap_tx_whose_close_was_not_committed_closes_the_trade() -> Result<()> {
    // A crash between the outbox entry and the close: the next run closes without a new send.
    let (d, _, swap_tx) = released_seller(Some(0))?;
    let txid = swap_tx.compute_txid();
    d.driver.engine.enqueue(&crate::chain_engine::OutboxEntry {
        trade_id: d.trade_id.clone(),
        submission: chain::observe::Submission::Single(swap_tx),
        parent_fee_rate: None,
        package_fee: None,
    })?;
    d.driver.tick(&mut 0).await;
    assert!(is_closed(&d.model));
    assert!(d.driver.engine.queued(txid).is_some());
    Ok(())
}

/// The packages `chain` was sent, as parent and child.
fn sent_packages(chain: &chain::mock::MockChain) -> Vec<(Transaction, Transaction)> {
    chain
        .submissions()
        .into_iter()
        .filter_map(|s| match s {
            chain::observe::Submission::Package { parent, child } => Some((parent, child)),
            _ => None,
        })
        .collect()
}

/// Asserts that `child` spends the one output of `swap_tx`, the seller's own address, alone,
/// and that the two pay exactly `floor` on the vbytes a node counts (ADR-0003 D4 (f)).
fn assert_swap_child(
    swap_tx: &Transaction,
    sp_value: Amount,
    child: &Transaction,
    floor: FeeRate,
) -> Result<()> {
    let own = OutPoint::new(swap_tx.compute_txid(), 0);
    let inputs: Vec<OutPoint> = child.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(inputs, vec![own], "the Swap Tx's own output funds it");
    assert_eq!(child.version, Version::TWO, "as its parent");
    let parent_fee = sp_value - swap_tx.output[0].value;
    let child_fee = swap_tx.output[0].value - child.output.iter().map(|o| o.value).sum();
    let package_vsize = swap_tx.vsize() as u64 + wallet::cpfp::child_weight(1).to_vbytes_ceil();
    assert_eq!(
        parent_fee + child_fee,
        floor.fee_vb(package_vsize).context("no overflow")?,
        "the package pays exactly the floor"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_due_swap_tx_below_the_relay_floor_goes_out_with_a_child_of_its_own_output() -> Result<()>
{
    // ADR-0002 D4 with ADR-0003 D4 (f): the Swap Tx is presigned with no anchor, but its one
    // output is the seller's own address, so the driver bumps it with a child of that output
    // when the relay floor is above its presigned rate.
    let (d, _, swap_tx) = released_seller(Some(0))?;
    let sp_value = lock_model(&d).my_swap_tx()?.1;
    let floor = FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() * 3);
    d.chain.set_relay_floor(Some(floor));
    d.driver.tick(&mut 0).await;
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    let packages = sent_packages(&d.chain);
    let [(parent, child)] = packages.as_slice() else {
        anyhow::bail!("one package: {:?}", d.chain.submissions());
    };
    assert_eq!(*parent, swap_tx);
    assert_swap_child(&swap_tx, sp_value, child, floor)?;
    assert!(is_closed(&d.model));
    let entry = d
        .driver
        .engine
        .queued(swap_tx.compute_txid())
        .context("queued")?;
    assert!(matches!(
        entry.submission,
        chain::observe::Submission::Package { .. }
    ));
    d.driver.tick(&mut 0).await;
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_packages(&d.chain).len(), 1, "one child");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_due_swap_tx_child_leaves_the_sellers_held_reserve_alone() -> Result<()> {
    // ADR-0002 D4 with ADR-0003 D4 (e): the Swap Tx child and the Redirect child share the
    // wallet's coin selection. The seller's reserve, a confirmed coin of its wallet, stays for
    // its Redirect Tx (a buyer's Warning Tx can still beat the Swap Tx): the Swap Tx child
    // spends its own output only. That output always funds it alone, as the spend cap keeps the
    // child's fee below its value and `plan_child` adds coins only when the parent's output falls
    // short; so this outcome holds even if the reserve were offered, and the driver's choice not
    // to offer it (`ChildParent::Swap`) and the lock on held coins (`wallet::cpfp` tests) are
    // the guards for a parent output that could fall short.
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    trade.release_swap_partial_signature()?;
    trade.seller.model.compute_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    let swap_tx = trade.seller.model.swap_tx.builder.signed_tx()?.clone();
    let deposit = deposit_of(&trade)?;
    trade.seller.wallet.learn_confirmed(&deposit)?;
    let reserve = trade
        .seller
        .model
        .redirect_reserve()?
        .context("a reserve")?;
    let d = driven(trade.seller, &deposit, 0)?;
    lock_model(&d).record_release_tip(d.chain.tip().height);
    let sp_value = lock_model(&d).my_swap_tx()?.1;
    let floor = FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() * 3);
    d.chain.set_relay_floor(Some(floor));
    d.driver.tick(&mut 0).await;
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    let packages = sent_packages(&d.chain);
    let [(parent, child)] = packages.as_slice() else {
        anyhow::bail!("one package: {:?}", d.chain.submissions());
    };
    assert_eq!(*parent, swap_tx);
    assert!(
        child
            .input
            .iter()
            .all(|i| i.previous_output != reserve.outpoint),
        "not the reserve"
    );
    assert_swap_child(&swap_tx, sp_value, child, floor)?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_swap_tx_queued_alone_gets_a_child_at_the_next_block_once_the_floor_is_above_it()
-> Result<()> {
    // The Swap Tx went out alone, as the floor was below its rate (or `CloseTrade` sent it), and
    // the floor then rose: from the next block it is sent with a child, once, and none follows
    // once it is in a block.
    let (d, _, swap_tx) = released_seller(Some(0))?;
    let sp_value = lock_model(&d).my_swap_tx()?.1;
    d.driver.tick(&mut 0).await;
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![swap_tx.compute_txid()]);
    assert!(sent_packages(&d.chain).is_empty(), "no floor, no child");
    assert!(is_closed(&d.model));
    // The floor rises, and the node drops the Swap Tx from its mempool.
    let floor = FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() * 3);
    d.chain.set_relay_floor(Some(floor));
    assert!(d.chain.evict(swap_tx.compute_txid()));
    d.driver.tick(&mut 0).await;
    assert!(sent_packages(&d.chain).is_empty(), "once per block");
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    let packages = sent_packages(&d.chain);
    let [(parent, child)] = packages.as_slice() else {
        anyhow::bail!("one package: {:?}", d.chain.submissions());
    };
    assert_eq!(*parent, swap_tx);
    assert_swap_child(&swap_tx, sp_value, child, floor)?;
    d.chain.mine_with(vec![swap_tx.clone(), child.clone()]);
    d.driver.tick(&mut 0).await;
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_packages(&d.chain).len(), 1, "none once in a block");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_due_swap_tx_that_loses_to_the_buyers_warning_is_answered_with_the_redirect_tx()
-> Result<()> {
    // INV-0002-08 zone C on the mock chain: the driver sent the due Swap Tx and closed the trade
    // `Forced`, and the buyer's Warning Tx took SP first, also after the Swap Tx was in a block
    // that a reorg undid. The seller, without the buyer's escrow key, answers with its Redirect
    // Tx after the grace, and the trade closes on it.
    for reorged in [false, true] {
        let mut trade = trade_with_signed_swap_tx()?;
        trade.seller.model.set_seller_ready_to_release()?;
        let swap_tx = trade.seller.model.swap_tx.builder.signed_tx()?.clone();
        let warning_tx = trade
            .buyer
            .model
            .buyer_txs
            .warning
            .builder
            .signed_tx()?
            .clone();
        let redirect_tx = trade
            .seller
            .model
            .seller_txs
            .redirect
            .builder
            .signed_tx()?
            .clone();
        let deposit = deposit_of(&trade)?;
        let d = driven(trade.seller, &deposit, 0)?;
        let h_d = d.chain.tip().height;
        lock_model(&d).record_release_tip(h_d);
        d.driver.tick(&mut 0).await;
        d.chain.mine();
        d.driver.tick(&mut 0).await;
        assert_eq!(
            sent_txids(&d.chain),
            vec![swap_tx.compute_txid()],
            "{reorged}"
        );
        assert_eq!(
            state_of(&d.model),
            TradeState::TradeClosed(ClosureType::Forced),
            "{reorged}"
        );
        if reorged {
            d.chain.mine_with(vec![swap_tx.clone()]);
            d.driver.tick(&mut 0).await;
            d.chain.disconnect(1);
            assert!(d.chain.evict(swap_tx.compute_txid()));
        }
        d.chain.mine_with(vec![warning_tx.clone()]);
        d.driver.tick(&mut 0).await;
        d.chain.mine_with(vec![]);
        d.driver.tick(&mut 0).await;
        assert!(
            sent_txids(&d.chain).contains(&redirect_tx.compute_txid()),
            "reorged={reorged}: {:?}",
            sent_txids(&d.chain)
        );
        d.chain.mine_with(vec![redirect_tx]);
        d.driver.tick(&mut 0).await;
        assert_eq!(
            state_of(&d.model),
            TradeState::TradeClosed(ClosureType::SellersRedirect),
            "reorged={reorged}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_buyer_closed_on_a_swap_tx_that_a_reorg_undid_answers_the_sellers_warning_with_the_penalty()
-> Result<()> {
    // The buyer's side of the test above (closure matrix row 8i): the buyer closed `Forced` on
    // the seller's Swap Tx, which gave it the seller's share, and a reorg replaced the Swap Tx's
    // block by one with the seller's Warning Tx, which spends SP too. The buyer holds the
    // seller's escrow key, so it answers at once with the Penalty Tx and closes on it.
    let trade = trade_with_signed_swap_tx()?;
    let swap_tx = trade.seller.model.swap_tx.builder.signed_tx()?.clone();
    let warning_tx = trade
        .seller
        .model
        .seller_txs
        .warning
        .builder
        .signed_tx()?
        .clone();
    let escrow = trade.seller.model.seller_txs.warning.builder.escrow()?;
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.buyer, &deposit, 0)?;
    d.chain.mine_with(vec![swap_tx.clone()]);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::Forced)
    );
    d.chain.disconnect(1);
    assert!(d.chain.evict(swap_tx.compute_txid()));
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    let penalty = last_sent_spend_of(&d.chain, escrow.outpoint)
        .ok_or_else(|| anyhow::anyhow!("a Penalty Tx at once: {:?}", sent_txids(&d.chain)))?;
    assert!(sent_txids(&d.chain).contains(&penalty.compute_txid()));
    d.chain.mine_with(vec![penalty]);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::Penalty)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_block_mined_between_a_regtest_release_and_g_makes_the_swap_tx_due() -> Result<()> {
    // Zone A on regtest has one block of slack: F at h_D + 2, as the cooperative flows release,
    // is due at t_cut = h_D + 3. A block mined before G arrives sends the Swap Tx, which pays SP
    // to the seller's own address less its presigned fee, so the seller loses nothing; the
    // regtest flows therefore mine no block between F and G.
    let (d, h_d, swap_tx) = released_seller(Some(2))?;
    d.chain.mine_blocks(2);
    d.driver.tick(&mut 0).await;
    assert!(sent_txids(&d.chain).is_empty(), "not due at h_D + 2");
    assert_eq!(
        crate::chain_driver::swap_due_tip(
            &lock_model(&d),
            d.driver.engine.subscribe(&d.trade_id).borrow().as_ref()
        ),
        h_d + 3
    );
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![swap_tx.compute_txid()]);
    let (_, sp_value) = lock_model(&d).my_swap_tx()?;
    let fee = sp_value - swap_tx.output[0].value;
    assert_eq!(
        fee,
        FEE_RATE * swap_tx.weight(),
        "SP less the presigned fee"
    );
    let own = d
        .wallet
        .wallet
        .lock()
        .await
        .wallet
        .is_mine(swap_tx.output[0].script_pubkey.clone());
    assert!(own, "to the seller's own wallet");
    Ok(())
}

/// The maker of a trade whose Deposit Tx both signed and nobody published, on a driver whose
/// wallet lock fails `lock_failures` times first, with the deposit clock started at the chain
/// tip as `SignDepositTx` starts it. Returns the driver, the Deposit Tx and the clock start.
fn unpublished_deposit_maker(lock_failures: u32) -> Result<(Driven, Transaction, u32)> {
    let trade = Trade::set_up(false)?;
    let deposit = deposit_of(&trade)?;
    let d = driven_on(trade.seller, None, lock_failures)?;
    let start = d.chain.tip().height;
    lock_model(&d).set_deposit_clock_for_test(Some(start));
    Ok((d, deposit, start))
}

/// The value of our coin `coin` of the Deposit Tx, from its PSBT.
fn deposit_coin_value(model: &TradeModel, coin: OutPoint) -> Result<Amount> {
    let psbt = model.deposit_psbt()?;
    let index = psbt
        .unsigned_tx
        .input
        .iter()
        .position(|i| i.previous_output == coin)
        .context("a deposit input")?;
    Ok(psbt.inputs[index]
        .witness_utxo
        .as_ref()
        .context("its output")?
        .value)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sync_whose_trade_store_did_not_load_takes_the_wallet_for_no_trade_step() -> Result<()> {
    // The trade is served, but the store did not load, so the coin steps of the start are not
    // known: its due reclaim waits for a sync after a load, without the wallet.
    let dir = tempfile::tempdir()?;
    std::fs::write(
        dir.path().join(crate::trade_store::STORE_FILE),
        [0x55; 4096],
    )?;
    let trade = Trade::set_up(false)?;
    let d = driven_with(trade.seller, None, 0, Some(dir.path()))?;
    let start = d.chain.tip().height;
    lock_model(&d).set_deposit_clock_for_test(Some(start));
    d.chain.mine_blocks(3);
    d.driver.tick(&mut 0).await;
    d.driver.tick(&mut 0).await;
    assert!(d.driver.durable.store().is_none(), "not loaded");
    assert_eq!(
        d.wallet.locks.load(Ordering::SeqCst),
        0,
        "the wallet is not taken"
    );
    assert!(sent_txids(&d.chain).is_empty(), "no reclaim");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reclaim_held_back_for_a_store_that_did_not_load_goes_out_after_the_load() -> Result<()> {
    // The work that waited for a load is derived again from the chain and the model at the next
    // sync, so once the store loads, the coin steps run and the due reclaim goes out.
    let dir = tempfile::tempdir()?;
    let store = dir.path().join(crate::trade_store::STORE_FILE);
    std::fs::write(&store, [0x55; 4096])?;
    let trade = Trade::set_up(false)?;
    let d = driven_with(trade.seller, None, 0, Some(dir.path()))?;
    let coins = lock_model(&d).my_deposit_inputs()?;
    let start = d.chain.tip().height;
    lock_model(&d).set_deposit_clock_for_test(Some(start));
    d.chain.mine_blocks(3);
    d.driver.tick(&mut 0).await;
    assert!(sent_txids(&d.chain).is_empty(), "held back");

    std::fs::remove_file(&store)?;
    d.driver.tick(&mut 0).await;
    assert!(d.driver.durable.store().is_some(), "loaded");
    let submissions = d.chain.submissions();
    let [submission] = submissions.as_slice() else {
        anyhow::bail!("one reclaim, got {submissions:?}");
    };
    let spent: Vec<OutPoint> = submission
        .main_tx()
        .input
        .iter()
        .map(|i| i.previous_output)
        .collect();
    assert_eq!(spent, coins, "our deposit inputs");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deposit_in_no_block_by_the_timeout_has_our_locked_inputs_reclaimed_once() -> Result<()> {
    // ADR-0005 D7, regtest timeout 3 blocks: from the deadline the reclaim spends exactly our
    // deposit inputs, which stay locked throughout, at the Deposit Tx's fee plus the increment on
    // its own size, so it replaces a Deposit Tx in a mempool (BIP 125). A busy wallet delays it
    // by one sync.
    let (d, _, start) = unpublished_deposit_maker(1)?;
    let coins = lock_model(&d).my_deposit_inputs()?;
    assert_eq!(lock_model(&d).deposit_deadline(), Some(start + 3));
    d.driver.tick(&mut 0).await;
    d.chain.mine_blocks(2);
    d.driver.tick(&mut 0).await;
    assert!(sent_txids(&d.chain).is_empty(), "before the deadline");
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert!(sent_txids(&d.chain).is_empty(), "the wallet was busy");
    d.driver.tick(&mut 0).await;
    let submissions = d.chain.submissions();
    let [submission] = submissions.as_slice() else {
        anyhow::bail!("one reclaim, got {submissions:?}");
    };
    let reclaim = submission.main_tx().clone();
    let spent: Vec<OutPoint> = reclaim.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(spent, coins, "exactly our deposit inputs");
    assert_eq!(reclaim.output.len(), 1);
    let (value, deposit_fee) = {
        let model = lock_model(&d);
        let value = coins
            .iter()
            .map(|c| deposit_coin_value(&model, *c))
            .sum::<Result<Amount>>()?;
        (value, model.deposit_fee()?.1.context("the deposit's fee")?)
    };
    // The deposit's fee plus 1 sat/vB on the reclaim's size, as a rate rounded up to whole
    // sat/kwu, which the reclaim then pays on its weight.
    let n = coins.len() as u64;
    let vsize = wallet::reclaim::reclaim_weight(n).to_vbytes_ceil();
    let needed = deposit_fee.to_sat() + vsize;
    let rate = FeeRate::from_sat_per_kwu((needed * 1000).div_ceil(vsize * 4));
    let fee = wallet::reclaim::reclaim_fee(n, rate).context("a fee")?;
    assert_eq!(
        reclaim.output[0].value,
        value - fee,
        "it replaces a deposit that pays {deposit_fee}"
    );
    {
        let wallet = d.wallet.wallet.lock().await;
        assert!(
            coins.iter().all(|c| wallet.is_utxo_locked(*c)),
            "never unlocked"
        );
    }
    // Queued, it is not built again; mined and final, nothing more is sent.
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![reclaim.clone()]);
    d.chain.mine_blocks(6);
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![reclaim.compute_txid()]);
    assert_eq!(lock_model(&d).state(), TradeState::Deposit);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reclaim_pays_the_market_read_once_the_sync_reaches_its_wallet_work() -> Result<()> {
    // Read there, not while the sync acts on each trade, so that a slow read holds up no later
    // trade's sends: a relay floor that rises in between is the one the reclaim pays.
    let (d, _, _) = unpublished_deposit_maker(0)?;
    let coins = lock_model(&d).my_deposit_inputs()?;
    let value = {
        let model = lock_model(&d);
        coins
            .iter()
            .map(|c| deposit_coin_value(&model, *c))
            .sum::<Result<Amount>>()?
    };
    d.driver.tick(&mut 0).await;
    d.chain.mine_blocks(3);
    let floor = times_fee_rate(5);
    let chain = Arc::clone(&d.chain);
    d.driver
        .memory
        .at_wallet_phase(move || chain.set_relay_floor(Some(floor)));
    d.driver.tick(&mut 0).await;
    let submissions = d.chain.submissions();
    let [submission] = submissions.as_slice() else {
        anyhow::bail!("one reclaim, got {submissions:?}");
    };
    let paid = rate_paid(submission.main_tx(), value);
    assert!(paid >= floor, "{paid} below the floor {floor}");
    Ok(())
}

/// The broadcaster of a mock chain that records, for each read of its relay floor, whether the
/// trade wallet was free at that moment.
struct FloorReads {
    chain: Arc<chain::mock::MockChain>,
    wallet: Arc<DriverWallet>,
    reads: std::sync::Mutex<Vec<bool>>,
}

impl chain::observe::Broadcaster for FloorReads {
    fn submit<'a>(
        &'a self,
        submission: &'a chain::observe::Submission,
    ) -> futures_util::future::BoxFuture<'a, chain::observe::BroadcastOutcome> {
        chain::observe::Broadcaster::submit(&*self.chain, submission)
    }

    fn supports_packages(&self) -> bool {
        chain::observe::Broadcaster::supports_packages(&*self.chain)
    }

    fn relay_floor(&self) -> futures_util::future::BoxFuture<'_, Option<FeeRate>> {
        let free = self.wallet.wallet.try_lock().is_ok();
        self.reads.lock().expect("not poisoned").push(free);
        chain::observe::Broadcaster::relay_floor(&*self.chain)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_due_reclaims_read_the_market_once_with_the_wallet_free() -> Result<()> {
    // A read under the wallet would hold it across the estimator's timeout and the relay floor
    // call, and a read per reclaim would pay that for each: one read before the wallet is taken
    // serves every reclaim of the sync. Both sellers funded from the same test wallet, so this
    // wallet builds both reclaims.
    let (mut d, _, start) = unpublished_deposit_maker(0)?;
    let floor_reads = Arc::new(FloorReads {
        chain: Arc::clone(&d.chain),
        wallet: Arc::clone(&d.wallet),
        reads: std::sync::Mutex::default(),
    });
    let engine = Arc::new(crate::chain_engine::ChainEngine::new(
        Arc::clone(&d.chain) as _,
        Arc::clone(&floor_reads) as _,
        Arc::new(crate::chain_engine::MemoryOutbox::default()),
        start,
    ));
    engine.track(&d.trade_id, lock_model(&d).tracked_trade(start)?);
    let mut other = Trade::set_up(true)?.seller.model;
    other.set_deposit_clock_for_test(Some(start));
    engine.track(other.trade_id(), other.tracked_trade(start)?);
    {
        use crate::protocol::TradeModelStore as _;
        assert!(d.driver.trade_models.add_trade_model(other));
    }
    d.driver.engine = engine;
    d.driver.tick(&mut 0).await;
    d.chain.mine_blocks(3);
    floor_reads.reads.lock().expect("not poisoned").clear();

    d.driver.tick(&mut 0).await;

    assert_eq!(
        *floor_reads.reads.lock().expect("not poisoned"),
        [true],
        "one read in the sync, with the wallet free"
    );
    assert_eq!(d.wallet.wallet.lock().await.reclaims_built, 2, "both due");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reclaim_whose_deposit_clock_stopped_after_its_build_is_not_sent() -> Result<()> {
    // The sends of the other trades of the sync come between the build and the send, and a trade
    // call may move the trade meanwhile: the reclaim's checks are taken again just before it.
    let (d, _, _) = unpublished_deposit_maker(0)?;
    d.driver.tick(&mut 0).await;
    d.chain.mine_blocks(3);
    let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (model, stop) = (Arc::clone(&d.model), Arc::clone(&stopped));
    d.driver.memory.before_sends(move || {
        let done = model.lock().expect("not poisoned").stop_deposit_clock();
        stop.store(done, Ordering::SeqCst);
    });
    d.driver.tick(&mut 0).await;
    assert!(stopped.load(Ordering::SeqCst), "stopped after the build");
    assert_eq!(d.wallet.wallet.lock().await.reclaims_built, 1, "built");
    assert_eq!(sent_txids(&d.chain), vec![], "no reclaim");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deposit_once_in_a_block_stops_its_clock_for_good() -> Result<()> {
    // The peer may act on a deposit it saw confirmed, so a reorg that takes it out after the
    // deadline brings no reclaim: the stopped clock is stored, and never starts again.
    let (d, deposit, _) = unpublished_deposit_maker(0)?;
    d.chain.mine_with(vec![deposit.clone()]);
    d.driver.tick(&mut 0).await;
    assert_eq!(lock_model(&d).deposit_deadline(), None);
    d.chain.disconnect(1);
    assert!(d.chain.evict(deposit.compute_txid()));
    d.chain.mine_blocks(5);
    d.driver.tick(&mut 0).await;
    assert!(
        sent_txids(&d.chain).is_empty(),
        "{:?}",
        sent_txids(&d.chain)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_taker_whose_published_deposit_stays_out_of_blocks_reclaims_and_stops_resending_it()
-> Result<()> {
    // ADR-0005 D7 for the taker: the Deposit Tx it published sits queued, below the relay floor,
    // which is no reclaim before the deadline; from the deadline its own inputs are reclaimed and
    // the Deposit Tx is no longer resubmitted.
    let trade = Trade::set_up(false)?;
    let deposit = deposit_of(&trade)?;
    let d = driven_on(trade.buyer, None, 0)?;
    let start = d.chain.tip().height;
    lock_model(&d).set_deposit_clock_for_test(Some(start));
    let deposit_txid = deposit.compute_txid();
    // Its fee is too low for the mempool, so no block takes it.
    d.chain.set_below_floor(deposit_txid);
    d.driver.engine.enqueue(&crate::chain_engine::OutboxEntry {
        trade_id: d.trade_id.clone(),
        submission: chain::observe::Submission::Single(deposit),
        parent_fee_rate: None,
        package_fee: None,
    })?;
    let coins = lock_model(&d).my_deposit_inputs()?;
    d.driver.tick(&mut 0).await;
    d.chain.mine_blocks(2);
    d.driver.tick(&mut 0).await;
    assert!(
        sent_txids(&d.chain).iter().all(|t| *t == deposit_txid),
        "before the deadline"
    );
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    let reclaims: Vec<Transaction> = d
        .chain
        .submissions()
        .iter()
        .map(|s| s.main_tx().clone())
        .filter(|tx| tx.compute_txid() != deposit_txid)
        .collect();
    let [reclaim] = reclaims.as_slice() else {
        anyhow::bail!("one reclaim, got {reclaims:?}");
    };
    let spent: Vec<OutPoint> = reclaim.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(spent, coins, "exactly the taker's deposit inputs");
    assert!(
        d.driver.engine.queued(deposit_txid).is_none(),
        "no longer resubmitted"
    );
    assert!(d.driver.engine.is_queued(reclaim.compute_txid()));
    Ok(())
}

/// What the deposit timeout of `d`'s trader, whose Deposit Tx nobody published, does at its
/// deadline on a clock started at the chain tip: the txs sent, the status and the reclaim
/// deadline.
async fn at_the_deposit_deadline(d: &Driven) -> (Vec<Txid>, &'static str, Option<u32>) {
    lock_model(d).set_deposit_clock_for_test(Some(d.chain.tip().height));
    d.driver.tick(&mut 0).await;
    d.chain.mine_blocks(3);
    d.driver.tick(&mut 0).await;
    let deadline = lock_model(d).reclaim_deadline();
    (sent_txids(&d.chain), deposit_timeout_of(d), deadline)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_buyers_early_e_does_not_stop_the_sellers_reclaim_but_a_release_of_its_own_does()
-> Result<()> {
    // A buyer that withholds the Deposit Tx can send its partial Swap Tx signature (message E) at
    // once, and SignSwapTx takes it with no check of the deposit. The seller, moved to
    // BuyerReadyToRelease by E alone, still reclaims at the deadline. A trader that moved the
    // trade on by its own step keeps its inputs for the Deposit Tx and reports no timeout: the
    // buyer that sent E, and the seller that released F.
    let mut trade = Trade::set_up(false)?;
    trade.release_swap_partial_signature()?;
    assert_eq!(trade.seller.model.state(), TradeState::BuyerReadyToRelease);
    let (sent, status, deadline) =
        at_the_deposit_deadline(&driven_on(trade.seller, None, 0)?).await;
    assert_eq!(sent.len(), 1, "the seller reclaims after E alone: {sent:?}");
    assert_eq!(status, "RECLAIMING");
    assert!(deadline.is_some());
    let (sent, status, deadline) = at_the_deposit_deadline(&driven_on(trade.buyer, None, 0)?).await;
    assert!(sent.is_empty(), "the buyer that sent E: {sent:?}");
    assert_eq!((status, deadline), ("", None), "the buyer that sent E");

    let mut trade = Trade::set_up(false)?;
    trade.release_swap_partial_signature()?;
    trade.seller.model.compute_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    let (sent, status, deadline) =
        at_the_deposit_deadline(&driven_on(trade.seller, None, 0)?).await;
    assert!(sent.is_empty(), "the seller that released F: {sent:?}");
    assert_eq!((status, deadline), ("", None), "the seller that released F");
    Ok(())
}

/// `TradeStatus.depositTimeout` of `d`'s trade as `GetTradeStatus` reports it.
fn deposit_timeout_of(d: &Driven) -> &'static str {
    let status = d.driver.engine.subscribe(&d.trade_id).borrow().clone();
    let queued = d.driver.engine.queued_for(&d.trade_id);
    crate::chain_driver::deposit_timeout(&lock_model(d), status.as_ref(), &queued)
}

/// The one reclaim that `d`'s driver sent at the deadline of a clock started at its tip.
async fn queued_reclaim(d: &Driven) -> Result<Transaction> {
    d.driver.tick(&mut 0).await;
    d.chain.mine_blocks(3);
    d.driver.tick(&mut 0).await;
    let submissions = d.chain.submissions();
    let [submission] = submissions.as_slice() else {
        anyhow::bail!("one reclaim, got {submissions:?}");
    };
    let reclaim = submission.main_tx().clone();
    assert!(d.driver.engine.is_queued(reclaim.compute_txid()));
    assert_eq!(deposit_timeout_of(d), "RECLAIMING");
    Ok(reclaim)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_deposit_input_spent_before_the_clock_started_leaves_our_reclaim_as_it_was()
-> Result<()> {
    // INV-0005-26 (a): a peer that double-spent its own deposit input before our clock started
    // leaves a Deposit Tx that can never confirm. Our reclaim reads only our own inputs, so it
    // goes as when nobody published: once, of exactly our coins, and reported RECLAIMING.
    let trade = Trade::set_up(false)?;
    let peer_coin = *trade
        .buyer
        .model
        .my_deposit_inputs()?
        .first()
        .context("a peer deposit input")?;
    let d = driven_on(trade.seller, None, 0)?;
    let coins = lock_model(&d).my_deposit_inputs()?;
    let double_spend = Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: peer_coin,
            ..TxIn::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    d.chain.mine_with(vec![double_spend]);
    lock_model(&d).set_deposit_clock_for_test(Some(d.chain.tip().height));
    let reclaim = queued_reclaim(&d).await?;
    let spent: Vec<OutPoint> = reclaim.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(spent, coins, "exactly our deposit inputs");
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![reclaim.compute_txid()], "once");
    assert_eq!(
        deposit_timeout_of(&d),
        "RECLAIMING",
        "in a block, not final"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deposit_that_confirms_after_the_reclaim_was_queued_ends_the_timeout_without_a_second_reclaim()
-> Result<()> {
    // INV-0005-26 (c): the reclaim waits in the outbox and the taker's Deposit Tx wins the
    // block. The clock stops, the status is empty again, no reclaim is built again, and the
    // queued one leaves the outbox at that block, not only once the Deposit Tx is final
    // (INV-0005-28).
    let (d, deposit, _) = unpublished_deposit_maker(0)?;
    let reclaim = queued_reclaim(&d).await?.compute_txid();
    d.chain.mine_with(vec![deposit]);
    d.driver.tick(&mut 0).await;
    assert_eq!(lock_model(&d).deposit_deadline(), None, "the clock stopped");
    assert_eq!(deposit_timeout_of(&d), "");
    assert!(
        !d.driver.engine.is_queued(reclaim),
        "withdrawn at the Deposit Tx's first block"
    );
    d.chain.mine_blocks(5);
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![reclaim], "no second reclaim");
    assert_eq!(deposit_timeout_of(&d), "");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_confirmed_deposit_reads_no_timeout_before_the_driver_withdraws_its_reclaim() -> Result<()>
{
    // The reclaim waits in the outbox and the Deposit Tx wins the block. Before the
    // driver acts on that block (the engine synced, the clock not stopped yet, the reclaim still
    // queued), depositTimeout is already empty, as due_reclaim reads it, and a custom payout
    // signature passes the chain checks.
    let (d, deposit, _) = unpublished_deposit_maker(0)?;
    let reclaim = queued_reclaim(&d).await?.compute_txid();
    d.chain.mine_with(vec![deposit]);
    d.driver.engine.sync(&NoSellerKey).await?;
    assert!(d.driver.engine.is_queued(reclaim), "not withdrawn yet");
    assert!(
        lock_model(&d).deposit_deadline().is_some(),
        "clock not stopped yet"
    );
    assert_eq!(deposit_timeout_of(&d), "");
    let status = d.driver.engine.subscribe(&d.trade_id).borrow().clone();
    crate::server::check_custom_payout_inputs(status.as_ref(), deposit_timeout_of(&d))
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
}

/// A [`crate::chain_engine::TradeOracle`] for a trade that holds no seller payout key.
struct NoSellerKey;

impl crate::chain_engine::TradeOracle for NoSellerKey {
    fn holds_seller_payout_key(&self, _: &str) -> bool {
        false
    }

    fn reveals_sellers_share(&self, _: &str, _: &Transaction) -> bool {
        false
    }
}

/// How often `chain` was sent `txid`, alone or as a package's parent.
fn submissions_of(chain: &chain::mock::MockChain, txid: Txid) -> usize {
    chain
        .submissions()
        .iter()
        .filter(|s| s.main_tx().compute_txid() == txid)
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deposit_that_a_reorg_returns_to_the_mempool_is_not_replaced_by_a_withdrawn_reclaim()
-> Result<()> {
    // INV-0005-28: the peer may act on a Deposit Tx in a block. Our reclaim, queued before, is
    // withdrawn at that block, so after a reorg that puts the Deposit Tx back in the mempool no
    // resubmitted reclaim replaces it there, and none is built again.
    let (d, deposit, _) = unpublished_deposit_maker(0)?;
    let reclaim = queued_reclaim(&d).await?.compute_txid();
    d.chain.mine_with(vec![deposit.clone()]);
    d.driver.tick(&mut 0).await;
    assert!(!d.driver.engine.is_queued(reclaim), "withdrawn");
    let sent = submissions_of(&d.chain, reclaim);
    d.chain.disconnect(1);
    assert!(d.chain.in_mempool(deposit.compute_txid()));
    for _ in 0..3 {
        d.chain.mine_with(vec![]);
        d.driver.tick(&mut 0).await;
    }
    assert_eq!(submissions_of(&d.chain, reclaim), sent, "never sent again");
    assert_eq!(sent_txids(&d.chain), vec![reclaim], "none built again");
    assert!(d.chain.in_mempool(deposit.compute_txid()));
    assert_eq!(lock_model(&d).deposit_deadline(), None);
    assert_eq!(deposit_timeout_of(&d), "");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reclaim_that_a_reorg_takes_out_before_it_is_final_is_never_reported_reclaimed()
-> Result<()> {
    // `RECLAIMED` waits for FINAL_DEPTH: a reclaim five blocks deep that a reorg replaces by the
    // Deposit Tx ends the timeout as a deposit that confirmed.
    let (d, deposit, _) = unpublished_deposit_maker(0)?;
    let reclaim = queued_reclaim(&d).await?;
    d.chain.mine_with(vec![reclaim.clone()]);
    d.chain.mine_blocks(4);
    d.driver.tick(&mut 0).await;
    assert_eq!(deposit_timeout_of(&d), "RECLAIMING", "five blocks deep");
    d.chain.disconnect(5);
    assert!(d.chain.evict(reclaim.compute_txid()));
    d.chain.mine_with(vec![deposit]);
    d.driver.tick(&mut 0).await;
    assert_eq!(deposit_timeout_of(&d), "");
    d.chain.mine_blocks(6);
    d.driver.tick(&mut 0).await;
    assert_eq!(deposit_timeout_of(&d), "");
    assert_eq!(lock_model(&d).deposit_deadline(), None);
    assert_eq!(
        sent_txids(&d.chain),
        vec![reclaim.compute_txid()],
        "built once"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_crash_between_queueing_the_reclaim_and_forgetting_the_deposit_tx_forgets_it_next_time()
-> Result<()> {
    // The taker's run queued its reclaim and stopped before the Deposit Tx left the outbox: the
    // next sync past the deadline forgets the Deposit Tx and builds no second reclaim.
    let trade = Trade::set_up(false)?;
    let deposit = deposit_of(&trade)?;
    let d = driven_on(trade.buyer, None, 0)?;
    let start = d.chain.tip().height;
    lock_model(&d).set_deposit_clock_for_test(Some(start));
    let deposit_txid = deposit.compute_txid();
    d.chain.set_below_floor(deposit_txid);
    let coins = lock_model(&d).my_deposit_inputs()?;
    let reclaim = d
        .wallet
        .wallet
        .lock()
        .await
        .build_reclaim_tx(&coins, FeeRate::from_sat_per_vb_u32(5))?;
    for tx in [deposit, reclaim.clone()] {
        d.driver.engine.enqueue(&crate::chain_engine::OutboxEntry {
            trade_id: d.trade_id.clone(),
            submission: chain::observe::Submission::Single(tx),
            parent_fee_rate: None,
            package_fee: None,
        })?;
    }
    d.chain.mine_blocks(3);
    d.driver.tick(&mut 0).await;
    assert!(
        d.driver.engine.queued(deposit_txid).is_none(),
        "no longer resubmitted"
    );
    assert!(d.driver.engine.is_queued(reclaim.compute_txid()));
    let built: BTreeSet<Txid> = d
        .chain
        .submissions()
        .iter()
        .map(|s| s.main_tx().compute_txid())
        .filter(|txid| *txid != deposit_txid)
        .collect();
    assert_eq!(
        built,
        BTreeSet::from([reclaim.compute_txid()]),
        "no second reclaim"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_swap_due_tip_is_g_wait_after_f_or_the_cutoff_while_the_obligation_is_open()
-> Result<()> {
    let (d, h_d, _) = released_seller(Some(0))?;
    let status = || d.driver.engine.subscribe(&d.trade_id).borrow().clone();
    d.driver.tick(&mut 0).await;
    let tip = |m: &TradeModel| crate::chain_driver::swap_due_tip(m, status().as_ref());
    assert_eq!(tip(&lock_model(&d)), h_d + 1);
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(tip(&lock_model(&d)), 0, "sent and closed");
    let (d, h_d, _) = released_seller(None)?;
    d.driver.tick(&mut 0).await;
    let status = d.driver.engine.subscribe(&d.trade_id).borrow().clone();
    assert_eq!(
        crate::chain_driver::swap_due_tip(&lock_model(&d), status.as_ref()),
        h_d + 3,
        "a release without t_F is due at the cutoff"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_deposit_timeout_status_goes_from_reclaiming_to_reclaimed() -> Result<()> {
    use crate::chain_driver::deposit_timeout;
    let (d, _, _) = unpublished_deposit_maker(0)?;
    let timeout = || {
        let status = d.driver.engine.subscribe(&d.trade_id).borrow().clone();
        let queued = d.driver.engine.queued_for(&d.trade_id);
        deposit_timeout(&lock_model(&d), status.as_ref(), &queued)
    };
    d.driver.tick(&mut 0).await;
    assert_eq!(timeout(), "");
    d.chain.mine_blocks(3);
    d.driver.tick(&mut 0).await;
    assert_eq!(timeout(), "RECLAIMING");
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(timeout(), "RECLAIMING", "in a block, not final");
    d.chain.mine_blocks(5);
    d.driver.tick(&mut 0).await;
    assert_eq!(timeout(), "RECLAIMED");
    Ok(())
}

/// The maker of a trade with Redirect reserves whose Deposit Tx both signed and nobody published,
/// as [`unpublished_deposit_maker`], and its reserve.
fn unpublished_deposit_maker_with_reserve(buyer_is_maker: bool) -> Result<(Driven, TxOutput)> {
    let trade = Trade::set_up_with_reserves(buyer_is_maker, 1)?;
    let maker = if buyer_is_maker {
        trade.buyer
    } else {
        trade.seller
    };
    let reserve = maker.model.redirect_reserve()?.context("a reserve")?;
    let d = driven_on(maker, None, 0)?;
    let start = d.chain.tip().height;
    lock_model(&d).set_deposit_clock_for_test(Some(start));
    Ok((d, reserve))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_timed_out_deposit_keeps_its_reserve_held_until_the_reclaim_is_final() -> Result<()> {
    // ADR-0003 D4 (e) with ADR-0005 D7: the reserve is an output of a Deposit Tx that never
    // confirms. The reclaim spends our deposit inputs only, the reserve stays held while the
    // timeout is RECLAIMING, and the sync that sees the reclaim final (RECLAIMED: the deposit can
    // never confirm) ends the hold, so no lock is left on a coin that will never exist.
    for buyer_is_maker in [true, false] {
        let (d, reserve) = unpublished_deposit_maker_with_reserve(buyer_is_maker)?;
        let held = vec![(reserve.outpoint, d.trade_id.clone())];
        let released = || lock_model(&d).redirect_reserve_released();
        assert_eq!(reserve_holds(&d), held, "{buyer_is_maker}");
        let reclaim = queued_reclaim(&d).await?;
        let spent: Vec<OutPoint> = reclaim.input.iter().map(|i| i.previous_output).collect();
        assert_eq!(
            spent,
            lock_model(&d).my_deposit_inputs()?,
            "{buyer_is_maker}"
        );
        assert!(!spent.contains(&reserve.outpoint), "{buyer_is_maker}");
        assert_eq!(reserve_holds(&d), held, "{buyer_is_maker}: reclaiming");
        d.chain.mine_with(vec![reclaim]);
        d.chain.mine_blocks(FINAL_DEPTH - 2);
        d.driver.tick(&mut 0).await;
        assert_eq!(deposit_timeout_of(&d), "RECLAIMING", "{buyer_is_maker}");
        assert_eq!(reserve_holds(&d), held, "{buyer_is_maker}: not final");
        assert!(!released(), "{buyer_is_maker}");
        d.chain.mine();
        d.driver.tick(&mut 0).await;
        assert_eq!(deposit_timeout_of(&d), "RECLAIMED", "{buyer_is_maker}");
        assert!(released(), "{buyer_is_maker}");
        assert_eq!(reserve_holds(&d), vec![], "{buyer_is_maker}: final");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_final_reclaim_stores_the_reserve_release_before_a_busy_wallet_ends_the_hold()
-> Result<()> {
    // INV-0003-11 release order across the join: the sync that sees the reclaim final commits the
    // released flag even when the wallet is busy, and the next sync ends the hold.
    let (d, reserve) = unpublished_deposit_maker_with_reserve(true)?;
    let reclaim = queued_reclaim(&d).await?;
    d.chain.mine_with(vec![reclaim]);
    d.chain.mine_blocks(FINAL_DEPTH - 1);
    d.wallet.lock_failures.store(1, Ordering::SeqCst);
    d.driver.tick(&mut 0).await;
    assert_eq!(deposit_timeout_of(&d), "RECLAIMED");
    assert!(lock_model(&d).redirect_reserve_released(), "stored first");
    assert_eq!(
        reserve_holds(&d),
        vec![(reserve.outpoint, d.trade_id.clone())],
        "the wallet was busy"
    );
    d.driver.tick(&mut 0).await;
    assert_eq!(reserve_holds(&d), vec![], "at the next sync");
    Ok(())
}

/// A tx of someone else's that spends `coin`, as a peer that double-spends its deposit input.
fn foreign_spend_of(coin: OutPoint) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: coin,
            ..TxIn::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::new(),
        }],
    }
}

/// The first deposit input of `trader`, the coin its peer sees as the peer's.
fn first_deposit_input(trader: &Trader) -> Result<OutPoint> {
    trader
        .model
        .my_deposit_inputs()?
        .first()
        .copied()
        .context("a deposit input")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_final_spend_of_a_peer_deposit_input_ends_the_reserve_hold_in_every_state() -> Result<()>
{
    // ADR-0003 D4 (e) (4): once another tx spends a deposit input at FINAL_DEPTH the Deposit Tx
    // can never confirm, so its reserve never exists, whatever the trade's state. The hold ends
    // so also for a trader with no reclaim: one that moved the trade on by its own E or F, which
    // keeps its inputs for the Deposit Tx (ADR-0005 D7), and a record without a deposit clock.
    // A maker whose own reclaim still waits in the mempool ends it too: the timeout reads
    // RECLAIMING, as RECLAIMED is the special case of our own inputs.
    let mut cases = vec![];
    let trade = Trade::set_up_with_reserves(false, 1)?;
    let coin = first_deposit_input(&trade.buyer)?;
    cases.push((
        "a reclaiming seller",
        trade.seller,
        coin,
        true,
        "RECLAIMING",
    ));
    let trade = Trade::set_up_with_reserves(false, 1)?;
    let coin = first_deposit_input(&trade.buyer)?;
    cases.push(("a seller without a clock", trade.seller, coin, false, ""));
    let mut trade = Trade::set_up_with_reserves(false, 1)?;
    trade.release_swap_partial_signature()?;
    let coin = first_deposit_input(&trade.seller)?;
    cases.push(("the buyer after its E", trade.buyer, coin, true, ""));
    let mut trade = Trade::set_up_with_reserves(false, 1)?;
    trade.release_swap_partial_signature()?;
    trade.seller.model.compute_signed_swap_tx()?;
    trade.seller.model.set_seller_ready_to_release()?;
    let coin = first_deposit_input(&trade.buyer)?;
    cases.push(("the seller after its F", trade.seller, coin, true, ""));
    for (case, trader, peer_coin, clock, timeout) in cases {
        let reserve = trader.model.redirect_reserve()?.context("a reserve")?;
        let d = driven_on(trader, None, 0)?;
        let start = d.chain.tip().height;
        lock_model(&d).set_deposit_clock_for_test(clock.then_some(start));
        let held = vec![(reserve.outpoint, d.trade_id.clone())];
        d.chain.mine_with(vec![foreign_spend_of(peer_coin)]);
        for _ in 1..FINAL_DEPTH {
            d.driver.tick(&mut 0).await;
            assert_eq!(reserve_holds(&d), held, "{case}: not final");
            // Empty blocks: a reclaim stays in the mempool.
            d.chain.mine_with(vec![]);
        }
        d.driver.tick(&mut 0).await;
        assert!(lock_model(&d).redirect_reserve_released(), "{case}");
        assert_eq!(reserve_holds(&d), vec![], "{case}: final");
        assert_eq!(deposit_timeout_of(&d), timeout, "{case}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_taker_whose_queued_deposit_timed_out_ends_its_reserve_hold_once_its_reclaim_is_final()
-> Result<()> {
    // ADR-0005 D7 for the taker: its queued Deposit Tx, below the relay floor, is forgotten for
    // the reclaim at the deadline. The reserve, an output of that Deposit Tx, stays held while
    // the reclaim is not final, and its hold ends once it is.
    let trade = Trade::set_up_with_reserves(false, 1)?;
    let deposit = deposit_of(&trade)?;
    let deposit_txid = deposit.compute_txid();
    let reserve = trade.buyer.model.redirect_reserve()?.context("a reserve")?;
    let d = driven_on(trade.buyer, None, 0)?;
    let start = d.chain.tip().height;
    lock_model(&d).set_deposit_clock_for_test(Some(start));
    d.chain.set_below_floor(deposit_txid);
    d.driver.engine.enqueue(&crate::chain_engine::OutboxEntry {
        trade_id: d.trade_id.clone(),
        submission: chain::observe::Submission::Single(deposit),
        parent_fee_rate: None,
        package_fee: None,
    })?;
    let held = vec![(reserve.outpoint, d.trade_id.clone())];
    d.driver.tick(&mut 0).await;
    d.chain.mine_blocks(3);
    d.driver.tick(&mut 0).await;
    let reclaims: Vec<Transaction> = d
        .chain
        .submissions()
        .iter()
        .map(|s| s.main_tx().clone())
        .filter(|tx| tx.compute_txid() != deposit_txid)
        .collect();
    let [reclaim] = reclaims.as_slice() else {
        anyhow::bail!("one reclaim, got {reclaims:?}");
    };
    assert!(d.driver.engine.queued(deposit_txid).is_none(), "forgotten");
    assert_eq!(deposit_timeout_of(&d), "RECLAIMING");
    assert_eq!(reserve_holds(&d), held, "reclaiming");
    d.chain.mine_with(vec![reclaim.clone()]);
    d.chain.mine_blocks(FINAL_DEPTH - 2);
    d.driver.tick(&mut 0).await;
    assert_eq!(reserve_holds(&d), held, "not final");
    assert!(!lock_model(&d).redirect_reserve_released());
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(deposit_timeout_of(&d), "RECLAIMED");
    assert!(lock_model(&d).redirect_reserve_released());
    assert_eq!(reserve_holds(&d), vec![], "final");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reclaim_that_a_reorg_takes_out_before_it_is_final_leaves_the_reserve_held() -> Result<()>
{
    // INV-0003-11 across the join: a reclaim five blocks deep that a reorg replaces by the
    // Deposit Tx releases nothing, and the reserve, now a real coin of the confirmed Deposit Tx,
    // stays held for the Redirect Tx also once the Deposit Tx is final.
    let trade = Trade::set_up_with_reserves(true, 1)?;
    let deposit = deposit_of(&trade)?;
    let reserve = trade.buyer.model.redirect_reserve()?.context("a reserve")?;
    let d = driven_on(trade.buyer, None, 0)?;
    let start = d.chain.tip().height;
    lock_model(&d).set_deposit_clock_for_test(Some(start));
    let held = vec![(reserve.outpoint, d.trade_id.clone())];
    let reclaim = queued_reclaim(&d).await?;
    d.chain.mine_with(vec![reclaim.clone()]);
    d.chain.mine_blocks(FINAL_DEPTH - 2);
    d.driver.tick(&mut 0).await;
    assert_eq!(deposit_timeout_of(&d), "RECLAIMING", "not final");
    assert_eq!(reserve_holds(&d), held, "not final");
    d.chain.disconnect(FINAL_DEPTH - 1);
    assert!(d.chain.evict(reclaim.compute_txid()));
    d.chain.mine_with(vec![deposit]);
    d.driver.tick(&mut 0).await;
    assert_eq!(deposit_timeout_of(&d), "");
    assert_eq!(reserve_holds(&d), held, "the Deposit Tx won");
    d.chain.mine_blocks(FINAL_DEPTH);
    d.driver.tick(&mut 0).await;
    assert!(!lock_model(&d).redirect_reserve_released());
    assert_eq!(reserve_holds(&d), held, "the Deposit Tx is final");
    Ok(())
}

#[test]
fn a_peer_that_overstates_its_deposit_inputs_cannot_raise_the_fee_a_reclaim_outbids() -> Result<()>
{
    // The peer declares the amounts of its own deposit inputs. An honest Deposit Tx pays the
    // agreed rate, which the bound covers; one whose declared inputs imply a higher fee is
    // capped at the bound, so our reclaim never outbids more than an honest Deposit Tx pays.
    let mut trade = Trade::set_up(false)?;
    let model = &mut trade.seller.model;
    let (rate, fee) = model.deposit_fee()?;
    let mut psbt = model.deposit_psbt()?.clone();
    let honest = psbt.fee()?;
    assert_eq!(fee, Some(honest), "an honest deposit is not capped");
    let bound = super::deposit_fee_bound(&psbt, rate).context("a bound")?;
    assert!(
        honest <= bound
            && bound - honest
                < rate
                    .fee_wu(bdk_wallet::bitcoin::Weight::from_wu(1_000))
                    .context("fee")?
    );
    let peers = model.my_deposit_inputs()?;
    let index = psbt
        .unsigned_tx
        .input
        .iter()
        .position(|i| !peers.contains(&i.previous_output))
        .context("a buyer's input")?;
    let output = psbt.inputs[index]
        .witness_utxo
        .as_mut()
        .context("its output")?;
    output.value += Amount::from_btc(1.0)?;
    assert_eq!(psbt.fee()?, honest + Amount::from_btc(1.0)?);
    assert_eq!(
        super::deposit_fee_bound(&psbt, rate),
        Some(bound),
        "amounts change no weight"
    );
    // The model whose merged PSBT carries the overstated amount outbids the bound, not them.
    let mut parts = model.deposit_tx.builder.to_parts();
    parts.psbt = Some(psbt);
    model.deposit_tx.builder = DepositTxBuilder::from_parts(parts);
    assert_eq!(model.deposit_fee()?, (rate, Some(bound)));
    Ok(())
}

/// Signs the Custom Payout Tx of `trade` on both sides, each with its own wallet, and returns it
/// finalized from the seller's PSBT and the buyer's signatures.
pub(crate) fn sign_custom_payout_on_both_sides(trade: &mut Trade) -> Result<Transaction> {
    for trader in [&mut trade.buyer, &mut trade.seller] {
        let (amount, rate) = (Amount::from_sat(100_000), FeeRate::from_sat_per_kwu(1_000));
        trader
            .model
            .sign_custom_payout(amount, rate, &mut trader.wallet)?;
    }
    let buyers_psbt = trade.buyer.model.custom_payout_psbt()?.clone();
    Ok(trade.seller.model.finalize_custom_payout(&buyers_psbt)?)
}

#[test]
fn a_new_custom_payout_signature_drops_the_stored_send_outcome() -> Result<()> {
    // The outcome belongs to the payout it was seen for, not to the trade.
    let mut trade = Trade::set_up(true)?;
    let seller = &mut trade.seller;
    seller.model.custom_payout_last_send = Some(crate::chain_engine::SendOutcome::Refused);
    let (amount, rate) = (Amount::from_sat(100_000), FeeRate::from_sat_per_kwu(1_000));
    seller
        .model
        .sign_custom_payout(amount, rate, &mut seller.wallet)?;
    assert_eq!(seller.model.custom_payout_last_send(), None);
    Ok(())
}

#[test]
fn a_custom_payout_is_signed_only_in_deposit_and_buyer_ready_to_release() -> Result<()> {
    // ADR-0006 D1, INV-0006-03: a new signature only before either trader released anything of
    // the cooperative close but the buyer's message E; every other state is refused and keeps
    // the model as it was. A preview signs nothing, so it is given in every state but Init, and
    // a custom close of a trade that never signed is refused and changes nothing.
    let (amount, rate) = (Amount::from_sat(100_000), FeeRate::from_sat_per_kwu(1_000));
    for state in TradeState::VALUES {
        let mut trade = Trade::set_up(true)?;
        let buyers_psbt = {
            let mut other = Trade::set_up(true)?;
            let buyer = &mut other.buyer;
            buyer
                .model
                .sign_custom_payout(amount, rate, &mut buyer.wallet)?;
            buyer.model.custom_payout_psbt()?.clone()
        };
        for trader in [&mut trade.buyer, &mut trade.seller] {
            let model = &mut trader.model;
            model.state = state;
            let role = model.my_role;
            let preview = model.preview_custom_payout(amount, rate);
            assert_eq!(
                preview.is_ok(),
                state != TradeState::Init,
                "{role:?} in {state}"
            );
            if !model.am_buyer() {
                let closed = model.finalize_custom_payout(&buyers_psbt);
                assert!(closed.is_err(), "{role:?} in {state}: {closed:?}");
                assert!(model.signed_custom_payout_tx().is_err(), "{state}");
                assert_eq!(model.state, state);
            }
            let signed = model.sign_custom_payout(amount, rate, &mut trader.wallet);
            if matches!(state, TradeState::Deposit | TradeState::BuyerReadyToRelease) {
                signed?;
                assert_eq!(trader.model.state, TradeState::CustomPayoutSigned);
            } else {
                assert!(
                    matches!(signed, Err(ProtocolErrorKind::AccessDenied)),
                    "{role:?} in {state}: {signed:?}"
                );
                assert_eq!(trader.model.state, state, "{role:?}");
                assert!(
                    trader.model.custom_payout().is_none(),
                    "{role:?} in {state}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn a_custom_payout_signature_that_fails_or_does_not_verify_leaves_the_trade_unsigned() -> Result<()>
{
    // ADR-0006 D4: our signature is checked before it leaves, and a failed signing stores
    // nothing, so a corrected request may sign once the wallet works.
    let mut trade = Trade::set_up(true)?;
    let seller = &mut trade.seller;
    let (amount, rate) = (Amount::from_sat(100_000), FeeRate::from_sat_per_kwu(1_000));
    seller.wallet.spoils_signatures = true;
    let spoiled = seller
        .model
        .sign_custom_payout(amount, rate, &mut seller.wallet);
    assert!(
        matches!(
            spoiled,
            Err(ProtocolErrorKind::OwnSignatureInvalid(
                TransactionErrorKind::InvalidSignature(0)
            ))
        ),
        "{spoiled:?}"
    );
    seller.wallet.spoils_signatures = false;
    seller.wallet.refuses_signing = true;
    let refused = seller
        .model
        .sign_custom_payout(amount, rate, &mut seller.wallet);
    assert!(
        matches!(
            refused,
            Err(ProtocolErrorKind::Transaction(
                TransactionErrorKind::Wallet(_)
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(seller.model.state(), TradeState::Deposit);
    assert!(seller.model.custom_payout().is_none());
    seller.wallet.refuses_signing = false;
    let other = Amount::from_sat(120_000);
    seller
        .model
        .sign_custom_payout(other, rate, &mut seller.wallet)?;
    assert_eq!(seller.model.state(), TradeState::CustomPayoutSigned);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signed_trade_closes_on_its_custom_payout_at_one_confirmation() -> Result<()> {
    // INV-0006-10, ADR-0006 D5: the trader that did not finalize the payout closes on the chain,
    // at one confirmation; an unconfirmed sighting changes nothing.
    use chain::observe::{Broadcaster as _, Submission};
    let mut trade = Trade::set_up(true)?;
    let custom_payout = sign_custom_payout_on_both_sides(&mut trade)?;
    let deposit = deposit_of(&trade)?;
    for d in [
        driven(trade.buyer, &deposit, 0)?,
        driven(trade.seller, &deposit, 0)?,
    ] {
        d.driver.tick(&mut 0).await;
        d.chain
            .submit(&Submission::Single(custom_payout.clone()))
            .await;
        d.driver.tick(&mut 0).await;
        assert_eq!(
            state_of(&d.model),
            TradeState::CustomPayoutSigned,
            "{}",
            d.trade_id
        );
        d.chain.mine();
        d.driver.tick(&mut 0).await;
        assert_eq!(
            state_of(&d.model),
            TradeState::TradeClosed(ClosureType::Custom),
            "{}",
            d.trade_id
        );
        assert_eq!(d.model.lock().expect("not poisoned").error_state(), None);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_payout_confirmed_instead_of_our_warning_closes_the_trade_with_the_conflict()
-> Result<()> {
    // ADR-0006 D6: a trader whose peer stalled posts its own Warning Tx, and the payout
    // signed before confirms instead. The own Warning state has no edge to the custom closure,
    // so the error state records the conflict and authorises the one jump.
    let mut trade = Trade::set_up(true)?;
    let custom_payout = sign_custom_payout_on_both_sides(&mut trade)?;
    let deposit = deposit_of(&trade)?;
    let mut own_warnings = vec![];
    for trader in [&mut trade.buyer, &mut trade.seller] {
        trader.model.decide_to_post_my_warning_tx()?;
        own_warnings.push(trader.model.my_warning_tx()?.tx.compute_txid());
    }
    let drivens = [
        driven(trade.buyer, &deposit, 0)?,
        driven(trade.seller, &deposit, 0)?,
    ];
    for (d, own_warning) in drivens.into_iter().zip(own_warnings) {
        let block = d.chain.mine_with(vec![custom_payout.clone()]);
        d.driver.tick(&mut 0).await;
        assert_eq!(
            state_of(&d.model),
            TradeState::TradeClosed(ClosureType::Custom),
            "{}",
            d.trade_id
        );
        assert_eq!(
            d.model.lock().expect("not poisoned").error_state().cloned(),
            Some(TradeErrorState::ConflictingCustomPayout {
                own_txid: own_warning,
                confirmed_txid: custom_payout.compute_txid(),
                block: block.hash,
            })
        );
        d.driver.tick(&mut 0).await;
        assert!(
            !sent_txids(&d.chain).contains(&own_warning),
            "no lost Warning Tx is resumed"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_finalized_custom_payout_that_nothing_queues_is_sent_by_the_driver() -> Result<()> {
    // ADR-0006 D5, ADR-0005 D8, restart recovery: `CustomCloseTrade` stored the signed payout
    // but its outbox entry is gone, before or after the close. The driver sends it once a sync
    // sees BP and SP unspent, and queues it so that it goes out once. A trader that holds no
    // signed payout sends none, and one whose payout inputs are spent sends nothing either.
    let mut trade = Trade::set_up(true)?;
    let custom_payout = sign_custom_payout_on_both_sides(&mut trade)?;
    let txid = custom_payout.compute_txid();
    let mut closed = Trade::set_up(true)?;
    sign_custom_payout_on_both_sides(&mut closed)?;
    assert!(closed.seller.model.close_with_custom_payout()?);
    let (deposit, closed_deposit) = (deposit_of(&trade)?, deposit_of(&closed)?);
    let closed_txid = closed
        .seller
        .model
        .signed_custom_payout_tx()?
        .compute_txid();
    for (d, sent) in [
        (driven(trade.seller, &deposit, 0)?, Some(txid)),
        (
            driven(closed.seller, &closed_deposit, 0)?,
            Some(closed_txid),
        ),
        (driven(trade.buyer, &deposit, 0)?, None),
    ] {
        d.driver.tick(&mut 0).await;
        d.driver.tick(&mut 0).await;
        let payouts: Vec<Txid> = d
            .chain
            .submissions()
            .iter()
            .map(|s| s.main_tx().compute_txid())
            .filter(|t| [txid, closed_txid].contains(t))
            .collect();
        assert_eq!(payouts, Vec::from_iter(sent), "{}", d.trade_id);
    }

    let mut spent = Trade::set_up(true)?;
    sign_custom_payout_on_both_sides(&mut spent)?;
    let peer_warning = spent.buyer.model.my_warning_tx()?.tx;
    let spent_txid = spent.seller.model.signed_custom_payout_tx()?.compute_txid();
    let spent_deposit = deposit_of(&spent)?;
    let d = driven(spent.seller, &spent_deposit, 0)?;
    d.chain.mine_with(vec![peer_warning]);
    d.driver.tick(&mut 0).await;
    assert!(!sent_txids(&d.chain).contains(&spent_txid));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_warning_that_beats_a_sent_custom_payout_is_answered_by_the_redirect() -> Result<()>
{
    // ADR-0006 D5 residual risk, ADR-0004 D6 `Custom` row: the seller sent the payout and closed,
    // but the buyer's Warning Tx confirms instead. The seller's watch is still on BP and SP, so
    // its driver answers with its Redirect Tx and the closure changes to it. The wallet, which
    // recorded the payout at its broadcast, forgets it once, and a refusal is retried.
    let mut trade = Trade::set_up(true)?;
    let payout = sign_custom_payout_on_both_sides(&mut trade)?;
    assert!(trade.seller.model.close_with_custom_payout()?);
    let warning_tx = trade.buyer.model.my_warning_tx()?.tx;
    let deposit = deposit_of(&trade)?;
    trade.seller.wallet.forget_fails = true;
    let d = driven(trade.seller, &deposit, 0)?;
    d.driver.tick(&mut 0).await;
    assert_eq!(
        d.wallet.wallet.lock().await.forgotten,
        [],
        "alive while BP and SP are unspent"
    );
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.wallet.wallet.lock().await.forget_fails = false;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::SellersRedirect)
    );
    assert_eq!(
        d.wallet.wallet.lock().await.forgotten,
        [payout.compute_txid()],
        "forgotten once, after the refusal"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_payout_that_beats_a_restored_sellers_swap_tx_leaves_it_forced() -> Result<()> {
    // ADR-0006 A4, the other side of the Swap race: a seller restored from a backup taken
    // before it signed the payout releases and force-closes, and the buyer's payout confirms
    // instead of its Swap Tx. The restored seller knows no payout, so `record_custom_payout`
    // leaves it in TradeClosed(Forced) with no error state; its payout share reached its own
    // address, and its Redirect reserve goes once the payout is final, which ends every Warning
    // obligation.
    use protocol::chain_watch::FINAL_DEPTH;
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    trade.release_swap_partial_signature()?;
    trade.seller.model.compute_signed_swap_tx()?;
    let backup = trade.seller.model.encode_record();
    let payout = sign_custom_payout_on_both_sides(&mut trade)?;
    let deposit = deposit_of(&trade)?;
    let mut seller = trade.seller;
    seller.model = TradeModel::decode_record(&backup)?;
    seller.model.set_seller_ready_to_release()?;
    seller
        .model
        .close_trade(ClosureType::Forced, &mut seller.wallet)?;
    let d = driven(seller, &deposit, 0)?;
    d.driver.tick(&mut 0).await;
    assert_eq!(
        reserve_holds(&d).len(),
        1,
        "held while BP and SP are unspent"
    );
    d.chain.mine_with(vec![payout]);
    d.chain.mine_blocks(FINAL_DEPTH - 1);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::Forced)
    );
    assert_eq!(d.model.lock().expect("not poisoned").error_state(), None);
    assert_eq!(reserve_holds(&d), vec![], "released at FINAL_DEPTH");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_payout_reorged_after_it_closed_the_trade_keeps_the_watch() -> Result<()> {
    // INV-0006-10, ADR-0004 D6: the seller closed on the payout's first confirmation without a
    // finalized tx of its own; a reorg takes the payout and the buyer's Warning Tx confirms
    // instead. The closed trade records the reorg, its watch stays, and its driver answers the
    // Warning Tx with the Redirect Tx, as for a payout that never confirmed.
    let mut trade = Trade::set_up(true)?;
    for trader in [&mut trade.buyer, &mut trade.seller] {
        let (amount, rate) = (Amount::from_sat(100_000), FeeRate::from_sat_per_kwu(1_000));
        trader
            .model
            .sign_custom_payout(amount, rate, &mut trader.wallet)?;
    }
    let sellers_psbt = trade.seller.model.custom_payout_psbt()?.clone();
    let payout = trade.buyer.model.finalize_custom_payout(&sellers_psbt)?;
    let warning_tx = trade.buyer.model.my_warning_tx()?.tx;
    let deposit = deposit_of(&trade)?;
    let d = driven(trade.seller, &deposit, 0)?;
    let block = d.chain.mine_with(vec![payout.clone()]);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::Custom)
    );
    d.chain.disconnect(1);
    d.chain.evict(payout.compute_txid());
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    assert_eq!(
        d.model.lock().expect("not poisoned").error_state(),
        Some(&TradeErrorState::Reorged {
            txid: payout.compute_txid(),
            block: block.hash,
        })
    );
    d.chain.mine_with(vec![warning_tx]);
    d.driver.tick(&mut 0).await;
    d.chain.mine_with(vec![]);
    d.driver.tick(&mut 0).await;
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::SellersRedirect)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_swap_tx_that_beats_a_custom_payout_closes_the_buyer_forced_with_its_key() -> Result<()> {
    // ADR-0006 D5 and D7: the buyer signed a custom payout after message E. An honest
    // seller that signed it too cannot force-close; one that broadcasts its Swap Tx anyway (or
    // one that never signed) leaves the buyer the seller's key share for BP in the Swap Tx's
    // adaptor signature. The buyer closes Forced and imports its payout key, from
    // CustomPayoutSigned and also from TradeClosed(Custom) after it sent the payout, where the
    // ConflictingSwap error state records the one jump; without the key BP stays locked. The
    // wallet forgets the payout, which would otherwise keep BP spent in its books.
    let mut honest = trade_with_signed_swap_tx()?;
    let (amount, rate) = (Amount::from_sat(100_000), FeeRate::from_sat_per_kwu(1_000));
    let seller = &mut honest.seller;
    seller
        .model
        .sign_custom_payout(amount, rate, &mut seller.wallet)?;
    assert!(matches!(
        seller
            .model
            .close_trade(ClosureType::Forced, &mut seller.wallet),
        Err(ProtocolErrorKind::IllegalStateTransition { .. })
    ));

    // The buyer still signed; closed after it sent the payout; closed on the payout's first
    // confirmation, which a reorg then took, without a finalized tx of its own.
    for (buyer_sent_it, closed_on_chain) in [(false, false), (true, false), (false, true)] {
        let mut trade = trade_with_signed_swap_tx()?;
        let swap_tx = trade.seller.model.swap_tx.builder.signed_tx()?.clone();
        let payout = sign_custom_payout_on_both_sides(&mut trade)?;
        if buyer_sent_it {
            let sellers_psbt = trade.seller.model.custom_payout_psbt()?.clone();
            trade.buyer.model.finalize_custom_payout(&sellers_psbt)?;
            assert!(trade.buyer.model.close_with_custom_payout()?);
        }
        if closed_on_chain {
            let buyer = &mut trade.buyer.model;
            assert!(buyer.record_custom_payout(payout.compute_txid(), BlockHash::all_zeros())?);
            assert!(
                buyer.signed_custom_payout_tx().is_err(),
                "nothing finalized"
            );
        }
        let buyer_sent_it = buyer_sent_it || closed_on_chain;
        let deposit = deposit_of(&trade)?;
        let state_before = trade.buyer.model.state();
        // A wallet that still sees the payout confirmed (before it synced the reorg) leaves the
        // trade as it was, and the next sync closes it.
        trade.buyer.wallet.forget_fails = true;
        let d = driven(trade.buyer, &deposit, 0)?;
        let block = d.chain.mine_with(vec![swap_tx.clone()]);
        d.driver.tick(&mut 0).await;
        assert_eq!(state_of(&d.model), state_before, "sent: {buyer_sent_it}");
        d.wallet.wallet.lock().await.forget_fails = false;
        d.chain.mine_with(vec![]);
        d.driver.tick(&mut 0).await;
        // At the next block the Swap Tx, still in its block, is classified as the seller's sweep,
        // as the buyer holds the share now: no reorg.
        d.chain.mine_with(vec![]);
        d.driver.tick(&mut 0).await;
        let (state, has_share, error_state, record) = {
            let model = d.model.lock().expect("not poisoned");
            (
                model.state(),
                model.has_sellers_share_for_my_output(),
                model.error_state().cloned(),
                model.encode_record(),
            )
        };
        assert_eq!(
            state,
            TradeState::TradeClosed(ClosureType::Forced),
            "sent: {buyer_sent_it}"
        );
        assert!(has_share);
        let expected = buyer_sent_it.then(|| TradeErrorState::ConflictingSwap {
            own_txid: payout.compute_txid(),
            confirmed_txid: swap_tx.compute_txid(),
            block: block.hash,
        });
        assert_eq!(error_state, expected);
        let wallet = d.wallet.wallet.lock().await;
        assert_eq!(
            wallet.imported_keys.len(),
            1,
            "the payout key, sent: {buyer_sent_it}"
        );
        // The payout spends BP too and can no longer confirm: a wallet that recorded it at its
        // broadcast would count BP spent by it for good.
        assert_eq!(
            wallet.forgotten,
            [payout.compute_txid()],
            "sent: {buyer_sent_it}"
        );
        drop(wallet);
        let restored = TradeModel::decode_record(&record)?;
        assert_eq!(restored.error_state().cloned(), expected);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seller_that_signed_a_custom_payout_releases_no_f_and_sends_no_swap_tx() -> Result<()> {
    // ADR-0002 D4, ADR-0006: a seller that signed a payout after message E
    // is refused F in CustomPayoutSigned, once its payout is sent and closed, and once it is
    // confirmed, as neither state is comparable with SellerReadyToRelease. Its driver sends no
    // Swap Tx past the cutoff even with a t_F stored by hand: only SellerReadyToRelease opens the
    // obligation (with that check taken out of `open_swap_obligation`, this test fails).
    for case in ["signed", "sent", "confirmed"] {
        let mut trade = trade_with_signed_swap_tx()?;
        let swap_txid = trade
            .seller
            .model
            .swap_tx
            .builder
            .signed_tx()?
            .compute_txid();
        let payout = if case == "signed" {
            let (amount, rate) = (Amount::from_sat(100_000), FeeRate::from_sat_per_kwu(1_000));
            let seller = &mut trade.seller;
            seller
                .model
                .sign_custom_payout(amount, rate, &mut seller.wallet)?;
            None
        } else {
            let payout = sign_custom_payout_on_both_sides(&mut trade)?;
            assert!(trade.seller.model.close_with_custom_payout()?);
            Some(payout)
        };
        let state = trade.seller.model.state();
        assert!(
            matches!(
                trade.seller.model.set_seller_ready_to_release(),
                Err(ProtocolErrorKind::IllegalStateTransition { .. })
            ),
            "{case}"
        );
        assert_eq!(trade.seller.model.state(), state, "{case}");
        let deposit = deposit_of(&trade)?;
        let d = driven(trade.seller, &deposit, 0)?;
        let h_d = d.chain.tip().height;
        lock_model(&d).record_release_tip(h_d);
        if case == "confirmed" {
            d.chain.mine_with(payout.into_iter().collect());
        }
        for _ in 0..5 {
            d.chain.mine();
            d.driver.tick(&mut 0).await;
        }
        assert!(!sent_txids(&d.chain).contains(&swap_txid), "{case}");
        let status = d.driver.engine.subscribe(&d.trade_id).borrow().clone();
        assert_eq!(
            crate::chain_driver::swap_due_tip(&lock_model(&d), status.as_ref()),
            0,
            "{case}"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restored_sellers_due_swap_tx_beats_a_custom_payout_and_closes_the_buyer_forced()
-> Result<()> {
    // With the chain driver (ADR-0006 A4, ADR-0002 D4): the seller runs a backup taken
    // before it signed the payout and releases F, and no client force-closes: its own driver
    // sends the Swap Tx once due. That tx, mined, closes the buyer Forced with the seller's key
    // share, from CustomPayoutSigned, and from TradeClosed(Custom) with ConflictingSwap once the
    // buyer had sent the payout.
    for buyer_sent_it in [false, true] {
        let mut trade = trade_with_signed_swap_tx()?;
        let backup = trade.seller.model.encode_record();
        let payout = sign_custom_payout_on_both_sides(&mut trade)?;
        if buyer_sent_it {
            let sellers_psbt = trade.seller.model.custom_payout_psbt()?.clone();
            trade.buyer.model.finalize_custom_payout(&sellers_psbt)?;
            assert!(trade.buyer.model.close_with_custom_payout()?);
        }
        let deposit = deposit_of(&trade)?;
        let mut seller = trade.seller;
        seller.model = TradeModel::decode_record(&backup)?;
        seller.model.set_seller_ready_to_release()?;
        let s = driven(seller, &deposit, 0)?;
        let h_d = s.chain.tip().height;
        lock_model(&s).record_release_tip(h_d);
        s.driver.tick(&mut 0).await;
        s.chain.mine();
        s.driver.tick(&mut 0).await;
        let swap_tx = s
            .chain
            .submissions()
            .first()
            .map(|sub| sub.main_tx().clone())
            .ok_or_else(|| anyhow::anyhow!("the driver sent the due Swap Tx"))?;
        assert_eq!(
            state_of(&s.model),
            TradeState::TradeClosed(ClosureType::Forced)
        );

        let b = driven(trade.buyer, &deposit, 0)?;
        let block = b.chain.mine_with(vec![swap_tx.clone()]);
        for _ in 0..3 {
            b.driver.tick(&mut 0).await;
            b.chain.mine_with(vec![]);
        }
        let (state, has_share, error_state) = {
            let model = b.model.lock().expect("not poisoned");
            (
                model.state(),
                model.has_sellers_share_for_my_output(),
                model.error_state().cloned(),
            )
        };
        assert_eq!(
            state,
            TradeState::TradeClosed(ClosureType::Forced),
            "sent: {buyer_sent_it}"
        );
        assert!(has_share);
        let expected = buyer_sent_it.then(|| TradeErrorState::ConflictingSwap {
            own_txid: payout.compute_txid(),
            confirmed_txid: swap_tx.compute_txid(),
            block: block.hash,
        });
        assert_eq!(error_state, expected);
        assert_eq!(b.wallet.wallet.lock().await.imported_keys.len(), 1);
    }
    Ok(())
}

/// `CustomPayoutStatus.sendState` of the trade `d` drives.
fn send_state(d: &Driven) -> &'static str {
    let status = d.driver.engine.subscribe(&d.trade_id).borrow().clone();
    crate::chain_driver::custom_payout_send_state(
        &lock_model(d),
        status.as_ref(),
        Some(&d.driver.engine),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_payouts_send_state_follows_its_signature_submissions_and_the_chain() -> Result<()>
{
    // The status tells signed, queued, sent and refused apart. Empty
    // before a signature; SIGNED with our signature alone; a finalized payout QUEUED until a
    // submission, REFUSED while the node refuses it, SENT once a node took it (a later
    // submission whose outcome is unknown keeps that) and once the chain shows it; and BEATEN
    // once another spend of BP or SP is in a block, so it can never confirm.
    use crate::chain_engine::SendOutcome;
    let mut trade = Trade::set_up(true)?;
    let deposit = deposit_of(&trade)?;
    let (amount, rate) = (Amount::from_sat(100_000), FeeRate::from_sat_per_kwu(1_000));
    assert_eq!(
        crate::chain_driver::custom_payout_send_state(&trade.seller.model, None, None),
        ""
    );
    let buyer = &mut trade.buyer;
    buyer
        .model
        .sign_custom_payout(amount, rate, &mut buyer.wallet)?;
    assert_eq!(
        crate::chain_driver::custom_payout_send_state(&trade.buyer.model, None, None),
        "SIGNED"
    );
    let seller = &mut trade.seller;
    seller
        .model
        .sign_custom_payout(amount, rate, &mut seller.wallet)?;
    let buyers_psbt = trade.buyer.model.custom_payout_psbt()?.clone();
    let payout = trade.seller.model.finalize_custom_payout(&buyers_psbt)?;
    let d = driven(trade.seller, &deposit, 0)?;
    assert_eq!(send_state(&d), "QUEUED", "finalized, nothing sent yet");
    d.chain
        .script_outcome(Some(chain::observe::BroadcastOutcome::Conflict));
    d.driver.tick(&mut 0).await;
    assert_eq!(sent_txids(&d.chain), vec![payout.compute_txid()]);
    assert_eq!(send_state(&d), "REFUSED", "the node refused it");
    d.chain.script_outcome(None);
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(send_state(&d), "SENT", "resubmitted and taken");
    assert_eq!(state_of(&d.model), TradeState::CustomPayoutSigned);
    // The chain shows the payout in the mempool now, so the outcome memory is checked alone.
    let txid = payout.compute_txid();
    for known in [SendOutcome::Sent, SendOutcome::Refused] {
        d.driver.engine.note_send(txid, known);
        d.driver.engine.note_send(txid, SendOutcome::Unknown);
        assert_eq!(
            d.driver.engine.last_send(txid),
            Some(known),
            "an unknown outcome keeps what was known"
        );
    }
    d.driver.engine.note_send(txid, SendOutcome::Sent);
    d.chain.mine_with(vec![payout]);
    d.driver.tick(&mut 0).await;
    assert_eq!(send_state(&d), "SENT", "in a block");
    assert_eq!(
        state_of(&d.model),
        TradeState::TradeClosed(ClosureType::Custom)
    );
    assert!(d.driver.engine.last_send(txid).is_some());
    d.driver.engine.forget(txid);
    assert_eq!(
        d.driver.engine.last_send(txid),
        None,
        "a forgotten tx keeps no entry"
    );

    // The buyer closed after its own send, and the seller's Warning Tx won instead.
    let mut trade = Trade::set_up(true)?;
    let deposit = deposit_of(&trade)?;
    sign_custom_payout_on_both_sides(&mut trade)?;
    let sellers_psbt = trade.seller.model.custom_payout_psbt()?.clone();
    trade.buyer.model.finalize_custom_payout(&sellers_psbt)?;
    assert!(trade.buyer.model.close_with_custom_payout()?);
    assert_eq!(
        crate::chain_driver::custom_payout_send_state(&trade.buyer.model, None, None),
        "SENT",
        "closed on it, with no engine"
    );
    let sellers_warning = trade.seller.model.my_warning_tx()?.tx;
    let d = driven(trade.buyer, &deposit, 0)?;
    // One confirmation is TRIGGER_DEPTH.
    d.chain.mine_with(vec![sellers_warning]);
    d.driver.tick(&mut 0).await;
    assert_eq!(send_state(&d), "BEATEN", "another spend of BP and SP");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_payouts_send_state_survives_a_restart_and_unqueued_outcomes_go() -> Result<()> {
    // The driver stores the payout's last known send outcome in the trade record, so a
    // restarted daemon reads REFUSED or SENT before its first resubmission, not QUEUED; a fresh
    // outcome of the running engine still comes first. The engine drops the outcome of a tx
    // that the outbox no longer holds once a whole resubmission has passed without it.
    use crate::chain_engine::SendOutcome;
    let mut trade = Trade::set_up(true)?;
    let deposit = deposit_of(&trade)?;
    let payout = sign_custom_payout_on_both_sides(&mut trade)?;
    let txid = payout.compute_txid();
    let d = driven(trade.seller, &deposit, 0)?;
    d.chain
        .script_outcome(Some(chain::observe::BroadcastOutcome::Conflict));
    // The first sync sends the payout that nothing queued; the next one stores the refusal.
    d.driver.tick(&mut 0).await;
    d.driver.tick(&mut 0).await;
    assert_eq!(send_state(&d), "REFUSED");
    let restarted = || TradeModel::decode_record(&lock_model(&d).encode_record());
    let restored = restarted()?;
    assert_eq!(
        crate::chain_driver::custom_payout_send_state(&restored, None, None),
        "REFUSED",
        "a restart before any resubmission reads the stored refusal"
    );
    d.driver.engine.note_send(txid, SendOutcome::Sent);
    assert_eq!(
        crate::chain_driver::custom_payout_send_state(&restored, None, Some(&d.driver.engine)),
        "SENT",
        "this run's outcome comes first"
    );
    d.driver.tick(&mut 0).await;
    assert_eq!(
        crate::chain_driver::custom_payout_send_state(&restarted()?, None, None),
        "SENT",
        "the change is stored"
    );

    // A tx noted but no longer queued keeps its outcome through one resubmission, so that the
    // driver can store it, and loses it at the next; the queued payout keeps its own.
    let gone = Txid::all_zeros();
    d.driver.engine.note_send(gone, SendOutcome::Refused);
    d.chain.script_outcome(None);
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(d.driver.engine.last_send(gone), Some(SendOutcome::Refused));
    d.chain.mine();
    d.driver.tick(&mut 0).await;
    assert_eq!(d.driver.engine.last_send(gone), None, "pruned");
    assert!(d.driver.engine.last_send(txid).is_some(), "queued, kept");
    d.driver.engine.forget(txid);
    d.driver.engine.note_send(txid, SendOutcome::Unknown);
    assert_eq!(
        crate::chain_driver::custom_payout_send_state(&restored, None, Some(&d.driver.engine)),
        "REFUSED",
        "an unknown outcome of this run leaves the stored one"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_chain_driver_stores_a_custom_payouts_refusal_for_a_restart() -> Result<()> {
    // Through the store: the refusal the driver saw is in the record a restarted daemon
    // loads from disk, not only in the running daemon's model.
    use crate::durable_trades::DurableTrades;
    use crate::durable_trades::tests::StoreWallet;
    use crate::protocol::TradeModelStore as _;
    let dir = tempfile::tempdir()?;
    let mut trade = Trade::set_up(true)?;
    let deposit = deposit_of(&trade)?;
    sign_custom_payout_on_both_sides(&mut trade)?;
    let d = driven_in(trade.seller, &deposit, dir.path())?;
    d.chain
        .script_outcome(Some(chain::observe::BroadcastOutcome::Conflict));
    // The first tick opens the store and sends the payout; the next one stores the refusal.
    d.driver.tick(&mut 0).await;
    d.driver.tick(&mut 0).await;
    assert_eq!(send_state(&d), "REFUSED");
    assert!(d.driver.durable.is_stored(&d.trade_id));
    let trade_id = d.trade_id.clone();
    drop(d);

    let durable = DurableTrades::in_dir(
        dir.path().to_path_buf(),
        Arc::new(crate::trade_store::StoreOutbox::default()),
    );
    let models = crate::protocol::TradeModelMemoryStore::default();
    durable
        .open(&models, &StoreWallet::new(TestWallet::funded(0)))
        .await?;
    let model = models.get_trade_model(&trade_id).context("reloaded")?;
    let restored = model.lock().map_err(|_| anyhow::anyhow!("poisoned"))?;
    assert_eq!(
        crate::chain_driver::custom_payout_send_state(&restored, None, None),
        "REFUSED"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_payout_releases_each_traders_reserve_once_it_is_final() -> Result<()> {
    // INV-0003-11 (2) for the custom closure: the payout ends every Warning obligation,
    // but only at FINAL_DEPTH, as a reorg may still bring the peer's Warning Tx.
    use protocol::chain_watch::FINAL_DEPTH;
    let mut trade = Trade::set_up_with_reserves(true, 1)?;
    let custom_payout = sign_custom_payout_on_both_sides(&mut trade)?;
    let deposit = deposit_of(&trade)?;
    for d in [
        driven(trade.buyer, &deposit, 0)?,
        driven(trade.seller, &deposit, 0)?,
    ] {
        d.chain.mine_with(vec![custom_payout.clone()]);
        d.chain.mine_blocks(FINAL_DEPTH - 2);
        d.driver.tick(&mut 0).await;
        assert_eq!(
            state_of(&d.model),
            TradeState::TradeClosed(ClosureType::Custom)
        );
        assert_eq!(
            reserve_holds(&d).len(),
            1,
            "{} held below FINAL_DEPTH",
            d.trade_id
        );
        d.chain.mine();
        d.driver.tick(&mut 0).await;
        assert_eq!(reserve_holds(&d), vec![], "{} released", d.trade_id);
        assert!(
            d.model
                .lock()
                .expect("not poisoned")
                .redirect_reserve_released()
        );
    }
    Ok(())
}
