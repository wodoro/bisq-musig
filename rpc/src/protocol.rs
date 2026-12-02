use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::{Arc, Mutex, PoisonError};

use bdk_wallet::bitcoin::address::{NetworkChecked, NetworkUnchecked, NetworkValidation};
use bdk_wallet::bitcoin::hashes::sha256;
use bdk_wallet::bitcoin::{
    Address, Amount, BlockHash, FeeRate, Network, OutPoint, Psbt, Script, ScriptBuf, TapSighash,
    Transaction, Txid, Weight, XOnlyPublicKey,
};
use bdk_wallet::error::CreateTxError;
use musig2::secp::{MaybeScalar, Point, Scalar};
use musig2::{PartialSignature, PubNonce};
use protocol::chain_watch::{ESCROW_VOUT, Party, SpendClass, TradeTxids};
use protocol::claim::ScriptPathClaim;
use protocol::fees::FeeRateRange;
use protocol::multisig::{KeyCtx, KeyPair, PointExt as _, SigCtx};
use protocol::receiver::{REDIRECT_TX_EXTRA_OUTPUTS, Receiver, ReceiverList};
use protocol::state::{ClosureType, TradeErrorState, TradeState};
use protocol::timelocks::{self, NetworkProfile, TimelockParams, TimingPolicy};
use protocol::transaction::{
    self, ANCHOR_AMOUNT, ClaimTxBuilder, CustomPayoutTxBuilder, DepositTxBuilder, PenaltyTxBuilder,
    RedirectTxBuilder, SwapTxBuilder, TransactionErrorKind, TransactionExt as _, WarningTxBuilder,
};
use protocol::{fees, script_paths};
use thiserror::Error;
use tracing::{info, instrument, warn};
use wallet::error::WalletErrorKind;
use wallet::protocol_wallet_api::ProtocolWalletApi;

use crate::chain_engine::{SendOutcome, TrackedTrade};
use crate::storage::{ByRef, ByVal, Storage};

pub trait TradeModelStore {
    /// Adds `trade_model`, unless a trade with the same ID exists, in which case the existing
    /// one is kept and `false` returned.
    fn add_trade_model(&self, trade_model: TradeModel) -> bool;
    fn get_trade_model(&self, trade_id: &str) -> Option<Arc<Mutex<TradeModel>>>;
    /// Removes the trade, as an aborted setup is (ADR-0004 D5); returns whether it was there.
    fn remove_trade_model(&self, trade_id: &str) -> bool;
}

pub type TradeModelMemoryStore = Mutex<BTreeMap<String, Arc<Mutex<TradeModel>>>>;

impl TradeModelStore for TradeModelMemoryStore {
    fn add_trade_model(&self, trade_model: TradeModel) -> bool {
        // Each access is one map operation, so a lock poisoned by a panic elsewhere still guards
        // a whole map; refusing it would make every trade unusable.
        match self
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(trade_model.trade_id.clone())
        {
            Entry::Occupied(_) => false,
            Entry::Vacant(entry) => {
                entry.insert(Arc::new(Mutex::new(trade_model)));
                true
            }
        }
    }

    fn get_trade_model(&self, trade_id: &str) -> Option<Arc<Mutex<TradeModel>>> {
        self.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(trade_id)
            .map(Arc::clone)
    }

    fn remove_trade_model(&self, trade_id: &str) -> bool {
        self.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(trade_id)
            .is_some()
    }
}

/// The state of one trade. Methods that need the trade wallet take it as an argument, so the
/// caller decides how long the wallet stays locked (e.g. across coin selection and locking the
/// selected coins).
pub struct TradeModel {
    trade_id: String,
    my_role: Role,
    network: Network,
    state: TradeState,
    /// A chain conflict with no edge in the state order (ADR-0004 D6), which the chain driver sets
    /// from its evidence.
    error_state: Option<TradeErrorState>,
    /// The wallet tip when the trade was created. No tx of the trade is in a block below it, so
    /// a reloaded trade is watched from there.
    start_height: u32,
    /// The lock values of the trade, fixed when it is created and restored from its record, never
    /// from the profile of the running binary (ADR-0002 D3 (e)).
    timelocks: TimelockParams,
    /// When the trade acts on a Warning Tx (ADR-0002 D5): a local policy, not part of any tx.
    timing: TimingPolicy,
    keys: Keys,
    deposit_tx: DepositTx,
    swap_tx: SwapTx,
    penalty_tx: PenaltyTx,
    custom_payout_tx: CustomPayoutTx,
    buyer_txs: ArbitrationTxs,
    seller_txs: ArbitrationTxs,
    /// The negotiated fee rates, if the trade was set up with negotiation (ADR-0003 D2).
    fee_agreement: Option<FeeAgreement>,
    /// The receiver bound that sized our Redirect reserve (ADR-0003 D4 (e)); `None` for a trade
    /// set up before it, which has no reserve.
    redirect_receiver_bound: Option<u32>,
    /// Set once INV-0003-11 lets the reserve go, and committed before the wallet's hold ends.
    redirect_reserve_released: bool,
    /// The start of the deposit timeout (ADR-0005 D7): the tip at which the Deposit Tx was
    /// signed, until the chain driver sees it in a block. Never set again once cleared.
    deposit_clock: Option<u32>,
    /// Whether the chain driver saw the Deposit Tx in a block in this run. Not in the record: it
    /// holds the reclaim back while the store refuses the stopped clock, over every reload.
    deposit_seen: bool,
    /// `t_F` of ADR-0002 D4, the seller's only: the tip at which it released message F.
    released_tip: Option<u32>,
    /// The first `t_F` read, kept over a reload like [`Self::deposit_seen`]: a failed commit may
    /// have written the release with it, and the store refuses a retry with a later one.
    pending_release_tip: Option<u32>,
    /// The known outcome (sent or refused) of the last submission of the finalized custom
    /// payout, stored so that its `sendState` survives a restart.
    custom_payout_last_send: Option<SendOutcome>,
}

/// The fee rates the two traders negotiated (ADR-0003 D2): the taker's ranges, which the taker's
/// daemon handed out and the maker's daemon received, and, once agreed, the rates inside them. A
/// trade set up without negotiation has none, and its rates are only checked against the bounds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FeeAgreement {
    pub deposit_range: FeeRateRange,
    pub prepared_range: FeeRateRange,
    pub rates: Option<AgreedFeeRates>,
}

/// The Deposit Tx rate and the prepared tx rate of a trade.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AgreedFeeRates {
    pub deposit: FeeRate,
    pub prepared: FeeRate,
}

impl FeeAgreement {
    /// Refuses `rates` unless they equal the agreed ones or, while none are, lie in the ranges.
    pub fn check(&self, rates: AgreedFeeRates) -> Result<()> {
        let fits = |rate: FeeRate, range: &FeeRateRange, agreed: Option<FeeRate>| {
            agreed.map_or_else(
                || fees::check_accepted_rate(rate, range).is_ok(),
                |agreed| agreed == rate,
            )
        };
        if !fits(
            rates.deposit,
            &self.deposit_range,
            self.rates.map(|r| r.deposit),
        ) {
            return Err(ProtocolErrorKind::FeeRateMismatch {
                field: "depositTxFeeRate",
                rate: rates.deposit,
            });
        }
        if !fits(
            rates.prepared,
            &self.prepared_range,
            self.rates.map(|r| r.prepared),
        ) {
            return Err(ProtocolErrorKind::FeeRateMismatch {
                field: "preparedTxFeeRate",
                rate: rates.prepared,
            });
        }
        Ok(())
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Default, Debug)]
pub enum Role {
    #[default] SellerAsMaker,
    SellerAsTaker,
    BuyerAsMaker,
    BuyerAsTaker,
}

#[derive(Default)]
struct Keys {
    am_buyer: bool,
    buyer_payout_ctx: KeyCtx,
    seller_payout_ctx: KeyCtx,
    my_multisig_script_key: Option<XOnlyPublicKey>,
    peers_multisig_script_key: Option<XOnlyPublicKey>,
}

#[derive(Default)]
struct ArbitrationTxs {
    warning: WarningTx,
    redirect: RedirectTx,
    claim: ClaimTx,
}

#[derive(Default)]
struct DepositTx {
    builder: DepositTxBuilder,
}

#[derive(Default)]
struct SwapTx {
    builder: SwapTxBuilder,
    input_sighash: Option<TapSighash>,
    input_sig_ctx: SigCtx,
}

#[derive(Default)]
struct WarningTx {
    builder: WarningTxBuilder,
    buyer_input_sig_ctx: SigCtx,
    seller_input_sig_ctx: SigCtx,
}

#[derive(Default)]
struct RedirectTx {
    builder: RedirectTxBuilder,
    input_sig_ctx: SigCtx,
}

#[derive(Default)]
struct ClaimTx {
    builder: ClaimTxBuilder,
    input_sig_ctx: SigCtx,
}

#[derive(Default)]
struct PenaltyTx {
    /// Holds the payout address and the fee rate of the closure. Each signing uses a copy, so
    /// that the Penalty Tx can be signed again at another fee rate.
    builder: PenaltyTxBuilder,
    input_sig_ctx: SigCtx,
    signed_tx: Option<Transaction>,
}

#[derive(Default)]
struct CustomPayoutTx {
    /// Holds our signed PSBT once `SignCustomPayoutTx` signed, and nothing before.
    builder: CustomPayoutTxBuilder,
    /// Finalized with the peer's verified signatures, before it is sent (ADR-0006 D5).
    signed_tx: Option<Transaction>,
}

pub struct ExchangedKeys<'a, S: Storage> {
    pub buyer_payout: S::Store<'a, Point>,
    pub seller_payout: S::Store<'a, Point>,
    pub multisig_script: S::Store<'a, XOnlyPublicKey>,
}

pub struct ExchangedAddresses<'a, S: Storage, V: NetworkValidation + 'a = NetworkChecked> {
    pub warning_tx_fee_bump: S::Store<'a, Address<V>>,
    pub redirect_tx_fee_bump: S::Store<'a, Address<V>>,
    pub claim_tx_payout: S::Store<'a, Address<V>>,
}

impl<'a> ExchangedAddresses<'a, ByVal, NetworkUnchecked> {
    fn require_network(self, required: Network) -> Result<ExchangedAddresses<'a, ByVal>> {
        Ok(ExchangedAddresses {
            warning_tx_fee_bump: self.warning_tx_fee_bump.require_network(required)?,
            redirect_tx_fee_bump: self.redirect_tx_fee_bump.require_network(required)?,
            claim_tx_payout: self.claim_tx_payout.require_network(required)?,
        })
    }
}

#[expect(clippy::struct_field_names,
reason = "removing common suffix probably wouldn't make things clearer")]
pub struct ExchangedNonces<'a, S: Storage> {
    pub swap_tx_input: S::Store<'a, PubNonce>,
    pub buyers_warning_tx_buyer_input: S::Store<'a, PubNonce>,
    pub buyers_warning_tx_seller_input: S::Store<'a, PubNonce>,
    pub sellers_warning_tx_buyer_input: S::Store<'a, PubNonce>,
    pub sellers_warning_tx_seller_input: S::Store<'a, PubNonce>,
    pub buyers_redirect_tx_input: S::Store<'a, PubNonce>,
    pub sellers_redirect_tx_input: S::Store<'a, PubNonce>,
    pub buyers_claim_tx_input: S::Store<'a, PubNonce>,
    pub sellers_claim_tx_input: S::Store<'a, PubNonce>,
}

pub struct ExchangedSigs<'a, S: Storage> {
    pub peers_warning_tx_buyer_input_partial_signature: S::Store<'a, PartialSignature>,
    pub peers_warning_tx_seller_input_partial_signature: S::Store<'a, PartialSignature>,
    pub peers_redirect_tx_input_partial_signature: S::Store<'a, PartialSignature>,
    pub peers_claim_tx_input_partial_signature: S::Store<'a, PartialSignature>,
    pub swap_tx_input_partial_signature: Option<S::Store<'a, PartialSignature>>,
    pub swap_tx_input_sighash: Option<S::Store<'a, TapSighash>>,
    pub swap_tx_outputs_hash: Option<sha256::Hash>,
    pub contractual_txids: Option<ContractualTxids>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum PeerWarningTxResponse {
    Penalty(Transaction),
    Redirect(Transaction),
}

pub struct ContractualTxids {
    pub deposit: Txid,
    pub buyers_warning: Txid,
    pub sellers_warning: Txid,
    pub buyers_redirect: Txid,
    pub sellers_redirect: Txid,
}

macro_rules! access {
    ($name:ident, $pattern:pat $(if $guard:expr)?) => {
        {
            use ClosureType::*;
            use TradeState::*;
            #[expect(path_statements, reason="HACK to prevent `unused_imports` warning")]
            Cooperative;
            match $name.state {
                $pattern $(if $guard)? => Ok(()),
                _ => Err(ProtocolErrorKind::AccessDenied)
            }
        }
    };
}

/// The most a Deposit Tx of `psbt` pays at the agreed `rate` when each half pays its share, as
/// the merge checks: the rate on its signed weight with the heaviest witness a deposit input may
/// have (P2WPKH, 107 wu), plus a satoshi of rounding per half. The peer declares the amounts of its
/// inputs and may overpay, so a reclaim that replaces the Deposit Tx outbids at most this, and a
/// peer cannot make it burn our coins in fees.
fn deposit_fee_bound(psbt: &Psbt, rate: FeeRate) -> Option<Amount> {
    const SEGWIT_MARKER_AND_FLAG: Weight = Weight::from_wu(2);
    const MAX_INPUT_WITNESS: Weight = Weight::from_wu(107);
    let inputs = u64::try_from(psbt.unsigned_tx.input.len()).ok()?;
    let weight = psbt
        .unsigned_tx
        .weight()
        .checked_add(SEGWIT_MARKER_AND_FLAG)?
        .checked_add(MAX_INPUT_WITNESS.checked_mul(inputs)?)?;
    rate.fee_wu(weight)?.checked_add(Amount::from_sat(2))
}

impl TradeModel {
    pub fn new(trade_id: String, my_role: Role, network: Network) -> Self {
        Self::with_profile(trade_id, my_role, network, timelocks::profile(network))
    }

    /// A trade with other lock values than the profile of its network, for tests only (ADR-0002
    /// D3 (f)). The values must still keep the bounds.
    #[cfg(test)]
    pub(crate) fn with_timelocks(
        trade_id: String,
        my_role: Role,
        network: Network,
        profile: NetworkProfile,
    ) -> Result<Self, timelocks::TimelockError> {
        profile.timelocks.check()?;
        profile.timing.check(&profile.timelocks)?;
        Ok(Self::with_profile(trade_id, my_role, network, profile))
    }

    fn with_profile(
        trade_id: String,
        my_role: Role,
        network: Network,
        profile: NetworkProfile,
    ) -> Self {
        let timelocks = profile.timelocks;
        let mut trade_model = Self {
            trade_id,
            my_role,
            network,
            state: TradeState::default(),
            error_state: None,
            start_height: 0,
            timelocks,
            timing: profile.timing,
            keys: Keys::default(),
            deposit_tx: DepositTx::default(),
            swap_tx: SwapTx::default(),
            penalty_tx: PenaltyTx::default(),
            custom_payout_tx: CustomPayoutTx::default(),
            buyer_txs: ArbitrationTxs::default(),
            seller_txs: ArbitrationTxs::default(),
            fee_agreement: None,
            redirect_receiver_bound: None,
            redirect_reserve_released: false,
            deposit_clock: None,
            deposit_seen: false,
            released_tip: None,
            pending_release_tip: None,
            custom_payout_last_send: None,
        };
        for txs in [&mut trade_model.buyer_txs, &mut trade_model.seller_txs] {
            txs.warning.builder.set_lock_time(timelocks.warning_lock_time());
            txs.redirect.builder.set_lock_time(timelocks.redirect_lock_time());
            txs.claim.builder.set_lock_time(timelocks.claim_lock_time());
        }
        trade_model.swap_tx.builder.disable_lock_time();
        trade_model.penalty_tx.builder.disable_lock_time();
        trade_model.keys.am_buyer = trade_model.am_buyer();
        trade_model
    }

    pub fn trade_id(&self) -> &str {
        &self.trade_id
    }

    pub const fn network(&self) -> Network {
        self.network
    }

    /// The lock values of the trade: its network's profile, or those of its stored record.
    pub const fn timelocks(&self) -> TimelockParams {
        self.timelocks
    }

    pub const fn state(&self) -> TradeState {
        self.state
    }

    pub const fn error_state(&self) -> Option<&TradeErrorState> {
        self.error_state.as_ref()
    }

    /// The stable name of our role in the trade store.
    pub const fn role_name(&self) -> &'static str {
        record::role_name(self.my_role)
    }

    /// The height below which no tx of the trade is in a block.
    pub const fn start_height(&self) -> u32 {
        self.start_height
    }

    /// The coins the Deposit Tx spends, ours and the peer's.
    pub fn deposit_inputs(&self) -> Result<Vec<OutPoint>> {
        Ok(self
            .deposit_tx
            .builder
            .psbt()?
            .unsigned_tx
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect())
    }

    /// Records the wallet tip at `InitTrade`, see [`Self::start_height`].
    pub const fn set_start_height(&mut self, height: u32) {
        self.start_height = height;
    }

    /// Our own coins among [`Self::deposit_inputs`], those of our half-deposit PSBT.
    pub fn my_deposit_inputs(&self) -> Result<Vec<OutPoint>> {
        let builder = &self.deposit_tx.builder;
        let half = if self.am_buyer() {
            builder.buyers_half_psbt()?
        } else {
            builder.sellers_half_psbt()?
        };
        Ok(half
            .unsigned_tx
            .input
            .iter()
            .map(|input| input.previous_output)
            .collect())
    }

    /// What [`Self::my_deposit_inputs`] are worth, from our half-deposit PSBT. Every own input
    /// carries its `witness_utxo`, as the wallet signs it as a P2TR input, which commits to every
    /// spent output (BIP 341): one without it is a malformed record, and the deposit timeout then
    /// reclaims nothing and warns at each sync.
    pub fn my_deposit_inputs_value(&self) -> Result<Amount> {
        let builder = &self.deposit_tx.builder;
        let half = if self.am_buyer() {
            builder.buyers_half_psbt()?
        } else {
            builder.sellers_half_psbt()?
        };
        half.inputs.iter().try_fold(Amount::ZERO, |sum, input| {
            let value = input
                .witness_utxo
                .as_ref()
                .ok_or(ProtocolErrorKind::MalformedPreparedTx("own half deposit"))?
                .value;
            sum.checked_add(value)
                .ok_or(ProtocolErrorKind::OutOfBounds("own deposit inputs"))
        })
    }

    /// The agreed rate and the fee of the Deposit Tx, which a reclaim of its inputs must beat
    /// to replace it (BIP 125), at most [`deposit_fee_bound`]. The fee is `None` if a PSBT input
    /// lacks its output.
    pub fn deposit_fee(&self) -> Result<(FeeRate, Option<Amount>)> {
        let builder = &self.deposit_tx.builder;
        let rate = *builder.fee_rate()?;
        let psbt = builder.psbt()?;
        let fee = psbt.fee().ok().zip(deposit_fee_bound(psbt, rate));
        Ok((rate, fee.map(|(fee, bound)| fee.min(bound))))
    }

    /// Stops the deposit timeout for good, once the Deposit Tx was in a block: from then on the
    /// peer may act on it, so its inputs are not reclaimed in this run, nor in a later one once
    /// the stop is stored. Whether the clock ran.
    pub const fn stop_deposit_clock(&mut self) -> bool {
        self.deposit_seen = true;
        self.deposit_clock.take().is_some()
    }

    /// The first tip at which the Deposit Tx timed out, while the clock runs.
    pub const fn deposit_deadline(&self) -> Option<u32> {
        match self.deposit_clock {
            Some(start) => {
                Some(start.saturating_add(timelocks::deposit_timeout_blocks(self.network)))
            }
            None => None,
        }
    }

    /// [`Self::deposit_deadline`] while the timeout reclaims our inputs in the trade's state,
    /// which is while we released nothing since the Deposit Tx was signed: in `Deposit`, or as a
    /// seller in `BuyerReadyToRelease`, which only the buyer's partial Swap Tx signature (message
    /// E) moves it to. A buyer that withholds the Deposit Tx may send E, and no step checks the
    /// deposit's confirmation first, so E alone must not end the timeout. A trade we moved
    /// on ourselves (our own E or F, a Custom Payout, our Warning Tx) keeps its inputs for the
    /// Deposit Tx, and so does one whose Deposit Tx was seen in a block in this run.
    pub fn reclaim_deadline(&self) -> Option<u32> {
        let reclaims = match self.state {
            TradeState::Deposit => true,
            TradeState::BuyerReadyToRelease => !self.am_buyer(),
            _ => false,
        };
        self.deposit_deadline()
            .filter(|_| reclaims && !self.deposit_seen)
    }

    /// Whether the Deposit Tx was seen in a block in this run.
    pub const fn deposit_seen(&self) -> bool {
        self.deposit_seen
    }

    /// Keeps [`Self::deposit_seen`] of the model that this one takes the place of.
    pub const fn keep_deposit_seen(&mut self, seen: bool) {
        self.deposit_seen |= seen;
    }

    /// Puts the trade in `state`, whatever it held before.
    #[cfg(test)]
    pub(crate) const fn set_state_for_test(&mut self, state: TradeState) {
        self.state = state;
    }

    /// Sets the deposit clock as a signed trade's record would hold it.
    #[cfg(test)]
    pub(crate) const fn set_deposit_clock_for_test(&mut self, start: Option<u32>) {
        self.deposit_clock = start;
    }

    /// Makes the buyer's half deposit pay its Redirect reserve 5 sat more than the Deposit Tx
    /// does, as a corrupt record would, so the buyer's reserve cannot be read.
    #[cfg(test)]
    pub(crate) fn mismatch_buyers_redirect_reserve_for_test(&mut self) {
        let mut parts = self.deposit_tx.builder.to_parts();
        let half = parts.buyers_half_psbt.as_mut().expect("the buyer's half");
        half.unsigned_tx.output[1].value += Amount::from_sat(5);
        self.deposit_tx.builder = DepositTxBuilder::from_parts(parts);
    }

    /// Whether [`Self::start_deposit_clock`] would start the clock, so the step needs a tip.
    pub const fn deposit_clock_due(&self) -> bool {
        matches!(self.state, TradeState::Init)
    }

    /// Starts the deposit timeout at `tip` (ADR-0005 D7), in the step that signs the Deposit Tx:
    /// only before it is signed, so a clock that stopped never runs again.
    pub const fn start_deposit_clock(&mut self, tip: u32) {
        if matches!(self.state, TradeState::Init) {
            self.deposit_clock = Some(tip);
        }
    }

    /// Records `t_F` at `tip` for the seller (ADR-0002 D4). Write-once: a retried release keeps
    /// the first tip, also one whose commit failed and may have written it, so a retry never
    /// postpones the Swap Tx. A retry reads no tip (`None`) while it has one to keep.
    pub fn record_release_tip(&mut self, tip: impl Into<Option<u32>>) {
        let tip = self.pending_release_tip.or(tip.into());
        if !self.am_buyer() && self.released_tip.is_none() && tip.is_some() {
            self.released_tip = tip;
            self.pending_release_tip = tip;
        }
    }

    /// The tip of a release whose commit failed, see [`Self::record_release_tip`].
    pub const fn pending_release_tip(&self) -> Option<u32> {
        self.pending_release_tip
    }

    /// Drops [`Self::pending_release_tip`], after a commit that provably wrote nothing.
    pub const fn forget_pending_release_tip(&mut self) {
        self.pending_release_tip = None;
    }

    /// Keeps [`Self::pending_release_tip`] of the model that this one takes the place of.
    pub const fn keep_pending_release_tip(&mut self, tip: Option<u32>) {
        if self.pending_release_tip.is_none() {
            self.pending_release_tip = tip;
        }
    }

    /// `t_F`, see [`Self::record_release_tip`].
    pub const fn released_tip(&self) -> Option<u32> {
        self.released_tip
    }

    /// Records the outcome of the last submission of the finalized custom payout, and tells
    /// whether it changed, so that the caller commits only then. An unknown outcome tells
    /// nothing and is not recorded, as in [`crate::chain_engine::ChainEngine::note_send`].
    pub fn record_custom_payout_send(&mut self, outcome: SendOutcome) -> bool {
        let known = outcome != SendOutcome::Unknown && self.custom_payout_tx.signed_tx.is_some();
        let changed = known && self.custom_payout_last_send != Some(outcome);
        if changed {
            self.custom_payout_last_send = Some(outcome);
        }
        changed
    }

    /// The outcome stored by [`Self::record_custom_payout_send`].
    pub const fn custom_payout_last_send(&self) -> Option<SendOutcome> {
        self.custom_payout_last_send
    }

    /// The seller's signed Swap Tx, whatever the trade's state, and the value of SP that it
    /// spends: what a CPFP child of a queued Swap Tx is built from.
    pub fn my_swap_tx(&self) -> Result<(&Transaction, Amount)> {
        if self.am_buyer() {
            return Err(ProtocolErrorKind::AccessDenied);
        }
        let builder = &self.swap_tx.builder;
        Ok((builder.signed_tx()?, builder.input()?.prevout.value))
    }

    /// The seller's signed Swap Tx while its obligation is open (ADR-0002 D4): F was released and
    /// no G received, so the chain driver sends it once [`timelocks::swap_due`].
    pub fn open_swap_obligation(&self) -> Option<&Transaction> {
        if self.am_buyer()
            || self.state != TradeState::SellerReadyToRelease
            || self.peer_private_key_share_for_my_output().is_some()
        {
            return None;
        }
        self.swap_tx.builder.signed_tx().ok()
    }

    /// The tip from which the open Swap Tx obligation is due with the Deposit Tx at
    /// `deposit_height`, with no restart since F; `None` without an open obligation.
    pub fn swap_due_tip(&self, deposit_height: u32) -> Option<u32> {
        self.open_swap_obligation()?;
        Some(timelocks::swap_due_tip(
            &self.timelocks,
            &self.timing,
            deposit_height,
            self.released_tip,
            0,
        ))
    }

    /// The seller's forced close as the chain driver sends its due Swap Tx, which it has queued
    /// already: the close `CloseTrade` makes without a share. A G that comes in later is
    /// committed by `CloseTrade` all the same, but the trade stays `Forced`.
    pub fn close_on_swap_due(&mut self) -> Result<bool> {
        self.open_swap_obligation()
            .ok_or(ProtocolErrorKind::AccessDenied)?;
        self.update_state(TradeState::TradeClosed(ClosureType::Forced))
    }

    pub const fn am_buyer(&self) -> bool {
        matches!(self.my_role, Role::BuyerAsMaker | Role::BuyerAsTaker)
    }

    #[instrument(skip_all)]
    fn update_state(&mut self, new_state: TradeState) -> Result<bool> {
        if self.state >= new_state {
            return Ok(false);
        }
        let (role, old_state) = (self.my_role, self.state);
        if self.am_buyer() && !self.state.precedes_for_buyer(new_state) ||
            !self.am_buyer() && !self.state.precedes_for_seller(new_state) {
            return Err(ProtocolErrorKind::IllegalStateTransition { role, old_state, new_state });
        }
        // The new state is persisted by the step's commit (`durable_trades`), before its response
        // leaves, so the old one is observed until then.
        info!(trade_id = self.trade_id, %old_state, %new_state, "Updating trade state.");
        self.state = new_state;
        Ok(true)
    }

    // The trade parameters are write-once. A retry with the same value succeeds, and one with a
    // different value fails and keeps the first, so the trade never runs on a value the client
    // or the peer did not see. A setter of several values writes all of them on its first call,
    // as only a conflict fails it, so a later conflict never leaves a partial write behind.

    pub fn set_trade_amount(&mut self, trade_amount: Amount) -> Result<()> {
        if trade_amount == Amount::ZERO {
            return Err(ProtocolErrorKind::OutOfBounds("trade amount"));
        }
        self.deposit_tx
            .builder
            .try_set_trade_amount(check_amount(trade_amount, "trade amount")?)?;
        Ok(())
    }

    pub fn set_buyers_security_deposit(&mut self, buyers_security_deposit: Amount) -> Result<()> {
        let deposit = check_amount(buyers_security_deposit, "buyer's security deposit")?;
        self.deposit_tx
            .builder
            .try_set_buyers_security_deposit(deposit)?;
        Ok(())
    }

    pub fn set_sellers_security_deposit(&mut self, sellers_security_deposit: Amount) -> Result<()> {
        let deposit = check_amount(sellers_security_deposit, "seller's security deposit")?;
        self.deposit_tx
            .builder
            .try_set_sellers_security_deposit(deposit)?;
        Ok(())
    }

    /// Makes the trade one with negotiated fee rates, before any rate is set.
    pub const fn set_fee_agreement(&mut self, agreement: FeeAgreement) {
        self.fee_agreement = Some(agreement);
    }

    #[cfg(test)]
    pub const fn fee_agreement(&self) -> Option<&FeeAgreement> {
        self.fee_agreement.as_ref()
    }

    /// Refuses rates that do not fit the trade's fee agreement, if it has one (ADR-0003 D2):
    /// called before any setter of a step that takes them.
    pub fn check_fee_rates(&self, rates: AgreedFeeRates) -> Result<()> {
        self.fee_agreement
            .as_ref()
            .map_or(Ok(()), |agreement| agreement.check(rates))
    }

    /// Records `rates` as the agreed ones, once they passed [`Self::check_fee_rates`].
    pub fn agree_fee_rates(&mut self, rates: AgreedFeeRates) -> Result<()> {
        self.check_fee_rates(rates)?;
        if let Some(agreement) = self.fee_agreement.as_mut() {
            agreement.rates = Some(rates);
        }
        Ok(())
    }

    pub fn set_deposit_tx_fee_rate(&mut self, fee_rate: FeeRate) -> Result<()> {
        self.deposit_tx
            .builder
            .try_set_fee_rate(check_fee_rate(fee_rate)?)?;
        Ok(())
    }

    fn prepared_tx_fee_rate(&self) -> Result<FeeRate> { Ok(*self.swap_tx.builder.fee_rate()?) }

    pub fn set_prepared_tx_fee_rate(&mut self, fee_rate: FeeRate) -> Result<()> {
        self.swap_tx
            .builder
            .try_set_fee_rate(check_fee_rate(fee_rate)?)?;
        for txs in [&mut self.buyer_txs, &mut self.seller_txs] {
            txs.warning.builder.try_set_fee_rate(fee_rate)?;
            txs.claim.builder.try_set_fee_rate(fee_rate)?;
        }
        Ok(())
    }

    pub fn set_penalty_tx_fee_rate(&mut self, fee_rate: Option<FeeRate>) -> Result<()> {
        let fee_rate = check_fee_rate(fee_rate.map_or_else(|| self.prepared_tx_fee_rate(), Ok)?)?;
        self.penalty_tx.builder.try_set_fee_rate(fee_rate)?;
        Ok(())
    }

    pub fn set_trade_fee_receiver(
        &mut self,
        receiver: Option<Receiver<NetworkUnchecked>>,
    ) -> Result<()> {
        let network = self.network;
        self.deposit_tx.builder.try_set_trade_fee_receivers(receiver
            .map(|r| r.require_network(network)).transpose()?
            .into_iter().collect())?;
        Ok(())
    }

    /// The most receivers our Redirect Tx may have, which sizes our Redirect reserve (ADR-0003
    /// D4 (e)): 1 to [`fees::MAX_REDIRECT_RECEIVERS`], and the same again on a retry.
    pub fn set_redirect_receiver_bound(&mut self, bound: u32) -> Result<()> {
        if !(1..=fees::MAX_REDIRECT_RECEIVERS).contains(&bound) {
            return Err(ProtocolErrorKind::OutOfBounds("redirectReceiverBound"));
        }
        if self.redirect_receiver_bound.is_some_and(|set| set != bound) {
            return Err(ProtocolErrorKind::ConflictingValue("redirectReceiverBound"));
        }
        self.redirect_receiver_bound = Some(bound);
        Ok(())
    }

    /// R of ADR-0003 D4 (e), if the trade has a reserve: enough for a child that lifts a Redirect
    /// Tx with the bound's receivers to the reserve rate.
    pub fn redirect_reserve_amount(&self) -> Result<Option<Amount>> {
        self.redirect_receiver_bound
            .map(|bound| {
                fees::reserve_amount(self.prepared_tx_fee_rate()?, bound)
                    .map_err(|_| ProtocolErrorKind::OutOfBounds("redirectReceiverBound"))
            })
            .transpose()
    }

    /// Our Redirect reserve in the Deposit Tx, if the trade has one.
    pub fn redirect_reserve(&self) -> Result<Option<transaction::TxOutput>> {
        if self.redirect_receiver_bound.is_none() {
            return Ok(None);
        }
        Ok(Some(
            self.deposit_tx.builder.redirect_reserve(self.am_buyer())?,
        ))
    }

    /// Whether the wallet holds our Redirect reserve for the trade: from before our Deposit Tx
    /// signature until INV-0003-11 lets it go.
    pub fn redirect_reserve_held(&self) -> bool {
        self.redirect_receiver_bound.is_some()
            && !self.redirect_reserve_released
            && self.state != TradeState::Init
    }

    pub const fn redirect_reserve_released(&self) -> bool {
        self.redirect_reserve_released
    }

    /// Records that the reserve is no longer needed. Returns whether the model changed.
    pub fn release_redirect_reserve(&mut self) -> bool {
        let held = self.redirect_reserve_held();
        self.redirect_reserve_released |= held;
        held
    }

    /// Undoes [`Self::release_redirect_reserve`] whose commit failed.
    pub const fn undo_redirect_reserve_release(&mut self) {
        self.redirect_reserve_released = false;
    }

    pub fn redirection_amount_msat(&self) -> Result<u64> {
        let split_input_amounts = [
            *self.deposit_tx.builder.trade_amount()?,
            *self.deposit_tx.builder.buyers_security_deposit()?,
            *self.deposit_tx.builder.sellers_security_deposit()?,
        ];
        let escrow_amount =
            WarningTxBuilder::escrow_amount(split_input_amounts, self.prepared_tx_fee_rate()?)?;

        Ok(RedirectTxBuilder::available_amount_msat(escrow_amount, self.prepared_tx_fee_rate()?)?)
    }

    pub fn init_my_key_shares(&mut self, wallet: &mut dyn ProtocolWalletApi) -> Result<()> {
        self.keys.buyer_payout_ctx.init_my_key_share();
        self.keys.seller_payout_ctx.init_my_key_share();
        if self.keys.my_multisig_script_key.is_none() {
            self.keys.my_multisig_script_key = Some(wallet.new_internal_key()?);
        }
        Ok(())
    }

    pub fn my_key_shares(&self) -> Result<ExchangedKeys<'_, ByRef>> {
        Ok(ExchangedKeys {
            buyer_payout: self.keys.buyer_payout_ctx.my_key_share()?.pub_key(),
            seller_payout: self.keys.seller_payout_ctx.my_key_share()?.pub_key(),
            multisig_script: self.keys.my_multisig_script_key.as_ref()
                .ok_or(ProtocolErrorKind::MissingScriptKey)?,
        })
    }

    pub fn set_peer_key_shares(&mut self, keys: &ExchangedKeys<ByVal>) -> Result<()> {
        if self
            .keys
            .peers_multisig_script_key
            .is_some_and(|k| k != keys.multisig_script)
        {
            return Err(ProtocolErrorKind::ConflictingValue(
                "peer's multisig script key",
            ));
        }
        self.keys
            .buyer_payout_ctx
            .set_peers_pub_key(keys.buyer_payout)?;
        self.keys
            .seller_payout_ctx
            .set_peers_pub_key(keys.seller_payout)?;
        self.keys.peers_multisig_script_key.get_or_insert(keys.multisig_script);
        Ok(())
    }

    // TODO: Try to refactor this method:
    pub fn aggregate_key_shares(&mut self) -> Result<()> {
        let network = self.network;
        self.keys.buyer_payout_ctx.aggregate_pub_key_shares()?;
        self.keys.seller_payout_ctx.aggregate_pub_key_shares()?;

        let [buyer_pub_key, seller_pub_key] = self.keys.multisig_script_keys()?;
        let [buyer_internal_key, seller_internal_key] = self.keys.internal_keys()?;

        let deposit_merkle_root = script_paths::deposit_payout_merkle_root(buyer_pub_key, seller_pub_key)?;
        let buyer_payout_tweaked_key_ctx = self.keys.buyer_payout_ctx.with_taproot_tweak(
            Some(&deposit_merkle_root))?;
        let seller_payout_tweaked_key_ctx = self.keys.seller_payout_ctx.with_taproot_tweak(
            Some(&deposit_merkle_root))?;

        self.deposit_tx.builder
            .set_buyer_payout_address(buyer_payout_tweaked_key_ctx.p2tr_address(network))
            .set_seller_payout_address(seller_payout_tweaked_key_ctx.p2tr_address(network));
        self.custom_payout_tx.builder
            .set_buyer_input_descriptor(script_paths::deposit_payout_descriptor(
                &buyer_internal_key, buyer_pub_key, seller_pub_key)?)
            .set_seller_input_descriptor(script_paths::deposit_payout_descriptor(
                &seller_internal_key, buyer_pub_key, seller_pub_key)?);

        self.buyer_txs
            .warning
            .buyer_input_sig_ctx
            .try_set_tweaked_key_ctx(buyer_payout_tweaked_key_ctx.clone())?;
        self.seller_txs
            .warning
            .buyer_input_sig_ctx
            .try_set_tweaked_key_ctx(buyer_payout_tweaked_key_ctx)?;
        self.swap_tx.input_sig_ctx.set_adaptor_point(*self.keys.adaptor_key_share()?.pub_key())?;
        self.swap_tx
            .input_sig_ctx
            .try_set_tweaked_key_ctx(seller_payout_tweaked_key_ctx.clone())?;
        self.buyer_txs
            .warning
            .seller_input_sig_ctx
            .try_set_tweaked_key_ctx(seller_payout_tweaked_key_ctx.clone())?;
        self.seller_txs
            .warning
            .seller_input_sig_ctx
            .try_set_tweaked_key_ctx(seller_payout_tweaked_key_ctx)?;

        let claim_lock_time = self.timelocks.claim_lock_time();
        let [buyer_claim_merkle_root, seller_claim_merkle_root] = self.keys.claim_key_shares()?
            .map(|p| script_paths::warning_escrow_merkle_root(&p.pub_key().to_public_key().into(), claim_lock_time));
        let buyers_warning_escrow_tweaked_key_ctx = self.keys.seller_payout_ctx.with_taproot_tweak(
            Some(&buyer_claim_merkle_root?))?;
        let sellers_warning_escrow_tweaked_key_ctx = self.keys.buyer_payout_ctx.with_taproot_tweak(
            Some(&seller_claim_merkle_root?))?;

        let buyers_warning_escrow_address = buyers_warning_escrow_tweaked_key_ctx.p2tr_address(network);
        let sellers_warning_escrow_address = sellers_warning_escrow_tweaked_key_ctx.p2tr_address(network);
        self.buyer_txs.warning.builder.set_escrow_address(buyers_warning_escrow_address);
        self.seller_txs.warning.builder.set_escrow_address(sellers_warning_escrow_address);

        let peers_warning_escrow_tweaked_key_ctx = if self.am_buyer() {
            &sellers_warning_escrow_tweaked_key_ctx
        } else {
            &buyers_warning_escrow_tweaked_key_ctx
        };
        self.penalty_tx
            .input_sig_ctx
            .try_set_tweaked_key_ctx(peers_warning_escrow_tweaked_key_ctx.clone())?;

        self.buyer_txs
            .claim
            .input_sig_ctx
            .try_set_tweaked_key_ctx(buyers_warning_escrow_tweaked_key_ctx.clone())?;
        self.seller_txs
            .redirect
            .input_sig_ctx
            .try_set_tweaked_key_ctx(buyers_warning_escrow_tweaked_key_ctx)?;
        self.seller_txs
            .claim
            .input_sig_ctx
            .try_set_tweaked_key_ctx(sellers_warning_escrow_tweaked_key_ctx.clone())?;
        self.buyer_txs
            .redirect
            .input_sig_ctx
            .try_set_tweaked_key_ctx(sellers_warning_escrow_tweaked_key_ctx)?;
        Ok(())
    }

    pub fn init_my_addresses(&mut self, wallet: &mut dyn ProtocolWalletApi) -> Result<()> {
        if self.penalty_tx.builder.payout_address().is_err() {
            if !self.am_buyer() {
                self.swap_tx.builder.set_payout_address(wallet.new_address()?);
            }
            let my_txs = if self.am_buyer() { &mut self.buyer_txs } else { &mut self.seller_txs };
            my_txs.warning.builder.set_anchor_address(wallet.new_address()?);
            my_txs.redirect.builder.set_anchor_address(wallet.new_address()?);
            my_txs.claim.builder.set_payout_address(wallet.new_address()?);
            self.penalty_tx.builder.set_payout_address(my_txs.claim.builder.payout_address()?.clone());
        }
        Ok(())
    }

    pub fn my_addresses(&self) -> Result<ExchangedAddresses<'_, ByRef>> {
        let my_txs = if self.am_buyer() { &self.buyer_txs } else { &self.seller_txs };
        Ok(ExchangedAddresses {
            warning_tx_fee_bump: my_txs.warning.builder.anchor_address()?,
            redirect_tx_fee_bump: my_txs.redirect.builder.anchor_address()?,
            claim_tx_payout: my_txs.claim.builder.payout_address()?,
        })
    }

    pub fn set_peer_addresses(
        &mut self,
        addresses: ExchangedAddresses<ByVal, NetworkUnchecked>,
    ) -> Result<()> {
        let addresses = addresses.require_network(self.network)?;
        // The fee of every prepared tx assumes P2TR outputs, and only P2TR anchors are standard
        // for any amount (INV-0001-10, 15).
        for address in [
            &addresses.warning_tx_fee_bump,
            &addresses.redirect_tx_fee_bump,
            &addresses.claim_tx_payout,
        ] {
            if !address.script_pubkey().is_p2tr() {
                return Err(ProtocolErrorKind::NonTaprootAddress);
            }
        }
        let peer_txs = if self.am_buyer() { &mut self.seller_txs } else { &mut self.buyer_txs };
        peer_txs
            .warning
            .builder
            .try_set_anchor_address(addresses.warning_tx_fee_bump)?;
        peer_txs
            .redirect
            .builder
            .try_set_anchor_address(addresses.redirect_tx_fee_bump)?;
        peer_txs
            .claim
            .builder
            .try_set_payout_address(addresses.claim_tx_payout)?;
        Ok(())
    }

    /// Selects our funding coins and locks them in `wallet`, which must stay borrowed throughout
    /// so that nothing else can select them in between.
    ///
    /// With a receiver bound, the half has our Redirect reserve; a wallet that cannot fund it is
    /// refused here, before any nonce of the trade.
    pub fn init_my_half_deposit_psbt(&mut self, wallet: &mut dyn ProtocolWalletApi) -> Result<()> {
        let reserve = self.redirect_reserve_amount()?;
        let fee_rate = *self.deposit_tx.builder.fee_rate()?;
        let am_buyer = self.am_buyer();
        let builder = &mut self.deposit_tx.builder;
        let made = if am_buyer {
            builder
                .init_buyers_half_psbt(wallet, reserve, &mut rand::rng())
                .map(drop)
        } else {
            builder
                .init_sellers_half_psbt(wallet, reserve, &mut rand::rng())
                .map(drop)
        };
        match (made, reserve) {
            (
                Err(TransactionErrorKind::Wallet(WalletErrorKind::CreateTx(
                    CreateTxError::CoinSelection(short),
                ))),
                Some(reserve),
            ) => Err(ProtocolErrorKind::NoFundsForRedirectReserve {
                reserve,
                missing: top_up(short.needed, short.available, fee_rate),
            }),
            (made, _) => Ok(made?),
        }
    }

    pub fn my_half_deposit_psbt(&self) -> Result<&Psbt> {
        Ok(if self.am_buyer() {
            self.deposit_tx.builder.buyers_half_psbt()?
        } else {
            self.deposit_tx.builder.sellers_half_psbt()?
        })
    }

    pub fn set_peer_half_deposit_psbt(&mut self, half_deposit_psbt: Psbt) -> Result<()> {
        if self.am_buyer() {
            self.deposit_tx.builder.try_set_sellers_half_psbt(half_deposit_psbt)?;
        } else {
            self.deposit_tx.builder.try_set_buyers_half_psbt(half_deposit_psbt)?;
        }
        Ok(())
    }

    pub fn compute_unsigned_deposit_tx(&mut self) -> Result<()> {
        self.deposit_tx.builder.compute_unsigned_tx()?;
        Ok(())
    }

    pub fn compute_unsigned_prepared_txs(&mut self) -> Result<()> {
        if !self.am_buyer() {
            // Only the seller has all the params necessary to compute the unsigned swap tx.
            self.swap_tx.builder.set_input(self.deposit_tx.builder.seller_payout()?.clone());
            self.swap_tx.builder.compute_unsigned_tx()?;
        }
        self.buyer_txs.compute_unsigned_warning_tx(&self.deposit_tx)?;
        self.seller_txs.compute_unsigned_warning_tx(&self.deposit_tx)?;
        self.buyer_txs.compute_unsigned_redirect_and_claim_txs(&self.seller_txs)?;
        self.seller_txs.compute_unsigned_redirect_and_claim_txs(&self.buyer_txs)?;
        self.check_unsigned_prepared_txs()?;
        self.check_presigned_fee_budget()
    }

    /// The presigned fee budget of ADR-0003 D2 (INV-0003-05), for each trader's Warning Tx: its
    /// fee plus the larger fee of the two txs that can spend its escrow, the poster's Claim Tx and
    /// the peer's Redirect Tx, is at most `PRESIGNED_FEE_BUDGET_BPS` of BP + SP. A rate within the
    /// bounds can still be too high for a small trade; it is refused here, before any partial
    /// signature is made and so before any secret nonce is consumed. The public nonce shares have
    /// already gone to the peer by then: BP and SP are known only once the peer's half deposit is.
    fn check_presigned_fee_budget(&self) -> Result<()> {
        let deposit = &self.deposit_tx.builder;
        let total = deposit
            .buyer_payout()?
            .prevout
            .value
            .checked_add(deposit.seller_payout()?.prevout.value)
            .ok_or(ProtocolErrorKind::OutOfBounds("deposit amounts"))?;
        for (poster, peer) in [
            (&self.buyer_txs, &self.seller_txs),
            (&self.seller_txs, &self.buyer_txs),
        ] {
            let escrow = poster.warning.builder.escrow()?.prevout.value;
            let warning_fee = fee_of(poster.warning.builder.unsigned_tx()?, total)?;
            let claim_fee = fee_of(poster.claim.builder.unsigned_tx()?, escrow)?;
            let redirect_fee = fee_of(peer.redirect.builder.unsigned_tx()?, escrow)?;
            let fee = warning_fee
                .checked_add(claim_fee.max(redirect_fee))
                .ok_or(ProtocolErrorKind::MalformedPreparedTx("fees"))?;
            fees::check_budget(fee, total, fees::PRESIGNED_FEE_BUDGET_BPS).map_err(
                |e| match e {
                    fees::FeeError::BudgetExceeded { fee, budget } => {
                        ProtocolErrorKind::FeeBudgetExceeded { fee, budget }
                    }
                    _ => ProtocolErrorKind::MalformedPreparedTx("fees"),
                },
            )?;
        }
        Ok(())
    }

    /// Several of the outputs are the peer's choice, so check the shape of the prepared txs before
    /// any partial signature is made (INV-0001-01, 02, 10).
    fn check_unsigned_prepared_txs(&self) -> Result<()> {
        let deposit_tx = &self.deposit_tx.builder.psbt()?.unsigned_tx;
        let mut txs = vec![deposit_tx];
        for prepared in [&self.buyer_txs, &self.seller_txs] {
            let [warning_tx, redirect_tx, claim_tx] = [
                prepared.warning.builder.unsigned_tx(),
                prepared.redirect.builder.unsigned_tx(),
                prepared.claim.builder.unsigned_tx(),
            ];
            let [warning_tx, redirect_tx, claim_tx] = [warning_tx?, redirect_tx?, claim_tx?];
            check_anchor(
                warning_tx,
                prepared.warning.builder.anchor_address()?,
                WARNING_TX_OUTPUT_COUNT,
            )?;
            let receiver_count = prepared.redirect.builder.receivers()?.len();
            check_anchor(
                redirect_tx,
                prepared.redirect.builder.anchor_address()?,
                receiver_count + usize::from(REDIRECT_TX_EXTRA_OUTPUTS),
            )?;
            check_single_output(claim_tx)?;
            txs.extend([warning_tx, redirect_tx, claim_tx]);
        }
        // Only the seller knows its Swap Tx; a collision there would only harm the seller.
        if !self.am_buyer() {
            let swap_tx = self.swap_tx.builder.unsigned_tx()?;
            check_single_output(swap_tx)?;
            txs.push(swap_tx);
        }

        let seller_payout = self.deposit_tx.builder.seller_payout()?;
        let multisig_scripts = [
            &self
                .deposit_tx
                .builder
                .buyer_payout()?
                .prevout
                .script_pubkey,
            &seller_payout.prevout.script_pubkey,
            &self
                .buyer_txs
                .warning
                .builder
                .escrow()?
                .prevout
                .script_pubkey,
            &self
                .seller_txs
                .warning
                .builder
                .escrow()?
                .prevout
                .script_pubkey,
        ];
        for script_pubkey in multisig_scripts {
            let count = txs
                .iter()
                .flat_map(|tx| &tx.output)
                .filter(|o| o.script_pubkey == *script_pubkey)
                .count();
            if count != 1 {
                return Err(ProtocolErrorKind::SharedOutputScript);
            }
        }
        // The buyer blind-signs for the swap context's key, which must lock SP and nothing else.
        check_output_key(
            &self.swap_tx.input_sig_ctx,
            &seller_payout.prevout.script_pubkey,
        )
    }

    pub fn compute_unsigned_penalty_tx(&mut self) -> Result<()> {
        let peer_txs = if self.am_buyer() { &self.seller_txs } else { &self.buyer_txs };
        self.penalty_tx.builder
            .set_input(peer_txs.warning.builder.escrow()?.clone())
            .compute_unsigned_tx()?;
        Ok(())
    }

    fn contractual_txids(&self) -> Result<ContractualTxids> {
        Ok(ContractualTxids {
            deposit: *self.deposit_tx.builder.txid()?,
            buyers_warning: *self.buyer_txs.warning.builder.txid()?,
            sellers_warning: *self.seller_txs.warning.builder.txid()?,
            buyers_redirect: *self.buyer_txs.redirect.builder.txid()?,
            sellers_redirect: *self.seller_txs.redirect.builder.txid()?,
        })
    }

    fn redirection_receivers(&self) -> Result<&[Receiver]> {
        Ok(&self.buyer_txs.redirect.builder.receivers()?[..])
    }

    pub fn set_redirection_receivers<I, E>(&mut self, receivers: I) -> Result<(), E>
    where
        I: IntoIterator<Item = Result<Receiver<NetworkUnchecked>, E>>,
        E: From<ProtocolErrorKind>,
    {
        let network = self.network;
        let mut vec = Vec::new();
        for receiver in receivers {
            vec.push(receiver?.require_network(network).map_err(ProtocolErrorKind::from)?);
        }
        let receivers: ReceiverList = vec.into();
        self.buyer_txs
            .redirect
            .builder
            .try_set_receivers(receivers.clone())
            .map_err(ProtocolErrorKind::from)?;
        self.seller_txs
            .redirect
            .builder
            .try_set_receivers(receivers)
            .map_err(ProtocolErrorKind::from)?;
        Ok(())
    }

    pub fn check_redirect_tx_params(&self) -> Result<()> {
        let receivers = self.redirection_receivers()?;
        if let Some(bound) = self.redirect_receiver_bound {
            if usize::try_from(bound).is_ok_and(|bound| receivers.len() > bound) {
                return Err(ProtocolErrorKind::TooManyRedirectReceivers {
                    count: receivers.len(),
                    bound,
                });
            }
        }
        let fee_rate = self.prepared_tx_fee_rate()?;
        let available_msat = self.redirection_amount_msat()?;
        let used_msat =
            Receiver::total_output_cost_msat(receivers, fee_rate, REDIRECT_TX_EXTRA_OUTPUTS)?;

        if used_msat > available_msat {
            return Err(ProtocolErrorKind::InsufficientRedirectionFunds { available_msat, used_msat });
        }
        if used_msat.saturating_add(999) < available_msat {
            return Err(ProtocolErrorKind::ExcessRedirectionFunds { available_msat, used_msat });
        }
        Ok(())
    }

    pub fn init_my_nonce_shares(&mut self) -> Result<()> {
        for ctx in self.all_sig_ctxs_mut() {
            ctx.init_my_nonce_share()?;
        }
        Ok(())
    }

    pub fn my_nonce_shares(&self) -> Result<ExchangedNonces<'_, ByRef>> {
        Ok(ExchangedNonces {
            swap_tx_input:
            self.swap_tx.input_sig_ctx.my_nonce_share()?,
            buyers_warning_tx_buyer_input:
            self.buyer_txs.warning.buyer_input_sig_ctx.my_nonce_share()?,
            buyers_warning_tx_seller_input:
            self.buyer_txs.warning.seller_input_sig_ctx.my_nonce_share()?,
            sellers_warning_tx_buyer_input:
            self.seller_txs.warning.buyer_input_sig_ctx.my_nonce_share()?,
            sellers_warning_tx_seller_input:
            self.seller_txs.warning.seller_input_sig_ctx.my_nonce_share()?,
            buyers_redirect_tx_input:
            self.buyer_txs.redirect.input_sig_ctx.my_nonce_share()?,
            sellers_redirect_tx_input:
            self.seller_txs.redirect.input_sig_ctx.my_nonce_share()?,
            buyers_claim_tx_input:
            self.buyer_txs.claim.input_sig_ctx.my_nonce_share()?,
            sellers_claim_tx_input:
            self.seller_txs.claim.input_sig_ctx.my_nonce_share()?,
        })
    }

    const fn all_sig_ctxs_mut(&mut self) -> [&mut SigCtx; 9] {
        [
            &mut self.swap_tx.input_sig_ctx,
            &mut self.buyer_txs.warning.buyer_input_sig_ctx,
            &mut self.buyer_txs.warning.seller_input_sig_ctx,
            &mut self.seller_txs.warning.buyer_input_sig_ctx,
            &mut self.seller_txs.warning.seller_input_sig_ctx,
            &mut self.buyer_txs.redirect.input_sig_ctx,
            &mut self.seller_txs.redirect.input_sig_ctx,
            &mut self.buyer_txs.claim.input_sig_ctx,
            &mut self.seller_txs.claim.input_sig_ctx
        ]
    }

    pub fn set_peer_nonce_shares(&mut self, nonce_shares: ExchangedNonces<ByVal>) -> Result<()> {
        let sig_ctxs = self.all_sig_ctxs_mut();
        sig_ctxs[0].set_peers_nonce_share(nonce_shares.swap_tx_input)?;
        sig_ctxs[1].set_peers_nonce_share(nonce_shares.buyers_warning_tx_buyer_input)?;
        sig_ctxs[2].set_peers_nonce_share(nonce_shares.buyers_warning_tx_seller_input)?;
        sig_ctxs[3].set_peers_nonce_share(nonce_shares.sellers_warning_tx_buyer_input)?;
        sig_ctxs[4].set_peers_nonce_share(nonce_shares.sellers_warning_tx_seller_input)?;
        sig_ctxs[5].set_peers_nonce_share(nonce_shares.buyers_redirect_tx_input)?;
        sig_ctxs[6].set_peers_nonce_share(nonce_shares.sellers_redirect_tx_input)?;
        sig_ctxs[7].set_peers_nonce_share(nonce_shares.buyers_claim_tx_input)?;
        sig_ctxs[8].set_peers_nonce_share(nonce_shares.sellers_claim_tx_input)?;
        Ok(())
    }

    pub fn aggregate_nonce_shares(&mut self) -> Result<()> {
        for ctx in self.all_sig_ctxs_mut() {
            ctx.aggregate_nonce_shares()?;
        }
        Ok(())
    }

    pub fn sign_partial(&mut self) -> Result<()> {
        for txs in [&mut self.buyer_txs, &mut self.seller_txs] {
            txs.warning.buyer_input_sig_ctx
                .sign_partial(txs.warning.builder.buyer_input_sighash()?)?;
            txs.warning.seller_input_sig_ctx
                .sign_partial(txs.warning.builder.seller_input_sighash()?)?;
            txs.redirect.input_sig_ctx
                .sign_partial(txs.redirect.builder.input_sighash()?)?;
            txs.claim.input_sig_ctx
                .sign_partial(txs.claim.builder.input_sighash()?)?;
        }
        if !self.am_buyer() {
            // Unlike the other multisig sighashes, only the seller is able to independently compute
            // the swap-tx-input sighash. The buyer must wait for the next round, when the deposit
            // tx is signed, to partially sign the swap tx using the sighash passed by the seller.
            self.sign_swap_tx_input_sighash(self.swap_tx.builder.input_sighash()?)?;
        }
        Ok(())
    }

    /// The buyer signs the Swap Tx sighash the seller sent only if it equals the one computed from
    /// SP and the seller's outputs hash, so the seller cannot use the buyer as a signing oracle or
    /// choose the hash type, version, lock time or inputs (INV-0001-04). Nothing is stored and no
    /// nonce is taken unless it matches.
    pub fn sign_swap_tx_input_partial(
        &mut self,
        sighash: TapSighash,
        outputs_hash: Option<sha256::Hash>,
    ) -> Result<()> {
        let seller_payout = self.deposit_tx.builder.seller_payout()?;
        // Also checked with the prepared txs, but this signature must never be for another key.
        check_output_key(
            &self.swap_tx.input_sig_ctx,
            &seller_payout.prevout.script_pubkey,
        )?;
        match outputs_hash {
            Some(outputs_hash) => {
                if transaction::swap_tx_key_spend_sighash(seller_payout, outputs_hash) != sighash {
                    return Err(ProtocolErrorKind::SwapTxSighashMismatch);
                }
            }
            None if REQUIRE_SWAP_TX_OUTPUTS_HASH => {
                return Err(ProtocolErrorKind::MissingSwapTxOutputsHash);
            }
            None => warn!(
                trade_id = self.trade_id,
                "Signing a swap tx sighash that the seller sent without its outputs hash."
            ),
        }
        self.sign_swap_tx_input_sighash(sighash)
    }

    fn sign_swap_tx_input_sighash(&mut self, sighash: TapSighash) -> Result<()> {
        if self.swap_tx.input_sighash.is_some_and(|s| s != sighash) {
            return Err(ProtocolErrorKind::ConflictingValue("swap tx input sighash"));
        }
        let sighash = self.swap_tx.input_sighash.get_or_insert(sighash);
        self.swap_tx.input_sig_ctx.sign_partial(*sighash)?;
        Ok(())
    }

    pub fn my_partial_signatures_on_peer_txs(&self) -> Result<ExchangedSigs<'_, ByRef>> {
        let peer_txs = if self.am_buyer() { &self.seller_txs } else { &self.buyer_txs };
        let ready_to_release = self.state == TradeState::BuyerReadyToRelease || !self.am_buyer();
        let contractual_txids_needed = self.state == TradeState::Init;

        Ok(ExchangedSigs {
            peers_warning_tx_buyer_input_partial_signature:
            peer_txs.warning.buyer_input_sig_ctx.my_partial_sig()?,
            peers_warning_tx_seller_input_partial_signature:
            peer_txs.warning.seller_input_sig_ctx.my_partial_sig()?,
            peers_redirect_tx_input_partial_signature:
            peer_txs.redirect.input_sig_ctx.my_partial_sig()?,
            peers_claim_tx_input_partial_signature:
            peer_txs.claim.input_sig_ctx.my_partial_sig()?,
            swap_tx_input_partial_signature:
            self.swap_tx.input_sig_ctx.my_partial_sig().ok().filter(|_| ready_to_release),
            swap_tx_input_sighash:
            self.swap_tx.input_sighash.as_ref(),
            swap_tx_outputs_hash:
            self.swap_tx.builder.unsigned_tx().ok().map(transaction::sha_outputs),
            contractual_txids:
            self.contractual_txids().ok().filter(|_| contractual_txids_needed),
        })
    }

    pub fn set_peer_partial_signatures_on_my_txs(
        &mut self,
        sigs: &ExchangedSigs<ByVal>,
    ) -> Result<()> {
        let my_txs = if self.am_buyer() { &mut self.buyer_txs } else { &mut self.seller_txs };
        my_txs.warning.buyer_input_sig_ctx
            .set_peers_partial_sig(sigs.peers_warning_tx_buyer_input_partial_signature)?;
        my_txs.warning.seller_input_sig_ctx
            .set_peers_partial_sig(sigs.peers_warning_tx_seller_input_partial_signature)?;
        my_txs.redirect.input_sig_ctx
            .set_peers_partial_sig(sigs.peers_redirect_tx_input_partial_signature)?;
        my_txs.claim.input_sig_ctx
            .set_peers_partial_sig(sigs.peers_claim_tx_input_partial_signature)?;

        // NOTE: This passed field would normally be 'None' for the seller, as the buyer should redact the field
        // at the trade start and reveal it later, after payment is started, to prevent premature trade closure:
        if let Some(sig) = sigs.swap_tx_input_partial_signature {
            self.swap_tx.input_sig_ctx.set_peers_partial_sig(sig)?;
        }
        Ok(())
    }

    pub fn aggregate_partial_signatures(&mut self) -> Result<()> {
        let my_txs = if self.am_buyer() { &mut self.buyer_txs } else { &mut self.seller_txs };
        my_txs.warning.buyer_input_sig_ctx.aggregate_partial_signatures()?;
        my_txs.warning.seller_input_sig_ctx.aggregate_partial_signatures()?;
        my_txs.redirect.input_sig_ctx.aggregate_partial_signatures()?;
        my_txs.claim.input_sig_ctx.aggregate_partial_signatures()?;
        if self.am_buyer() {
            // This forms a validated adaptor signature on the swap tx for the buyer, ensuring that the seller's
            // private key share is revealed if the swap tx is published. The seller doesn't get the full adaptor
            // signature (or the ordinary signature) until later on in the trade, when the buyer confirms payment:
            self.swap_tx.input_sig_ctx.aggregate_partial_signatures()?;
        }
        Ok(())
    }

    pub fn compute_my_signed_prepared_txs(&mut self) -> Result<()> {
        use MaybeScalar::Zero;
        let my_txs = if self.am_buyer() { &mut self.buyer_txs } else { &mut self.seller_txs };
        my_txs.warning.builder
            .set_buyer_input_signature(my_txs.warning.buyer_input_sig_ctx.compute_taproot_signature(Zero)?)
            .set_seller_input_signature(my_txs.warning.seller_input_sig_ctx.compute_taproot_signature(Zero)?)
            .compute_signed_tx()?;
        my_txs.redirect.builder
            .set_input_signature(my_txs.redirect.input_sig_ctx.compute_taproot_signature(Zero)?)
            .compute_signed_tx()?;
        my_txs.claim.builder
            .set_input_signature(my_txs.claim.input_sig_ctx.compute_taproot_signature(Zero)?)
            .compute_signed_tx()?;
        Ok(())
    }

    pub fn sign_deposit_psbt(&mut self, wallet: &mut dyn ProtocolWalletApi) -> Result<bool> {
        // Check that we have all the prepared tx data we need:
        let my_txs = if self.am_buyer() { &self.buyer_txs } else { &self.seller_txs };
        my_txs.warning.builder.signed_tx()?;
        my_txs.redirect.builder.signed_tx()?;
        my_txs.claim.builder.signed_tx()?;
        if self.am_buyer() {
            self.swap_tx.input_sig_ctx.aggregated_sig()?;
        } else {
            self.swap_tx.builder.unsigned_tx()?;
            self.swap_tx.input_sig_ctx.my_partial_sig()?;
        }
        self.penalty_tx.builder.payout_address()?;
        self.penalty_tx.input_sig_ctx.tweaked_key_ctx()?;
        self.check_presigned_txs_spend_their_parents()?;
        // No secret nonce is stored, so one still unused here could never sign after a restart
        // (ADR-0004 D3, INV-0004-03). The Penalty context signs alone and never makes one.
        for ctx in self.all_sig_ctxs_mut() {
            ctx.ensure_secret_nonce_used()?;
        }
        self.penalty_tx.input_sig_ctx.ensure_secret_nonce_used()?;
        // INV-0003-11: the reserve is held before our Deposit Tx signature, so from the moment
        // the deposit can confirm no other spend of the wallet can take it. A wallet that cannot
        // hold it refuses the trade here, before the deposit is signed. A retried signature after
        // the release takes no hold again, as nothing would end it.
        if let Some(reserve) = self
            .redirect_reserve()?
            .filter(|_| !self.redirect_reserve_released)
        {
            wallet.reserve_utxos(&self.trade_id, &[reserve.outpoint])?;
        }
        // Now sign the Deposit Tx. It is CRITICAL that we don't share the PSBT or signed tx until
        // the trade state has successfully advanced past `Init` to `Deposit`.
        let am_buyer = self.am_buyer();
        let builder = &mut self.deposit_tx.builder;
        let signed = if am_buyer {
            builder.sign_buyer_inputs(wallet).map(drop)
        } else {
            builder.sign_seller_inputs(wallet).map(drop)
        };
        let signed = signed
            .map_err(ProtocolErrorKind::from)
            .and_then(|()| self.update_state(TradeState::Deposit));
        if signed.is_err() && self.state == TradeState::Init {
            // Nothing signed has left the process, so the hold ends with this attempt. A commit
            // of the step that fails afterwards leaves it to the next open of the store.
            if let Err(e) = wallet.release_utxos(&self.trade_id) {
                warn!(trade_id = self.trade_id, error = %e, "The Redirect reserve of a failed deposit signature stays held.");
            }
        }
        signed
    }

    /// Peers who agree on wrongly wired signing contexts would produce prepared txs that are
    /// invalid on chain, so check the signatures and keys against the actual parent outputs.
    fn check_presigned_txs_spend_their_parents(&self) -> Result<()> {
        let (my_txs, peer_txs) = if self.am_buyer() {
            (&self.buyer_txs, &self.seller_txs)
        } else {
            (&self.seller_txs, &self.buyer_txs)
        };
        let deposit_tx = &self.deposit_tx.builder.psbt()?.unsigned_tx;
        let [my_warning_tx, peers_warning_tx] =
            [my_txs, peer_txs].map(|txs| txs.warning.builder.unsigned_tx());
        let [my_warning_tx, peers_warning_tx] = [my_warning_tx?, peers_warning_tx?];
        my_txs
            .warning
            .builder
            .signed_tx()?
            .check_key_spend_signatures(&[deposit_tx])?;
        my_txs
            .redirect
            .builder
            .signed_tx()?
            .check_key_spend_signatures(&[peers_warning_tx])?;
        my_txs
            .claim
            .builder
            .signed_tx()?
            .check_key_spend_signatures(&[my_warning_tx])?;

        // The Swap Tx and Penalty Tx are signed later, so check their keys.
        let seller_payout_vout = self.deposit_tx.builder.seller_payout()?.outpoint.vout;
        let [seller_payout, peers_escrow] = [
            usize::try_from(seller_payout_vout)
                .ok()
                .and_then(|vout| deposit_tx.output.get(vout)),
            peers_warning_tx.output.first(),
        ]
        .map(|o| o.ok_or(TransactionErrorKind::MissingTxOutput));
        check_output_key(&self.swap_tx.input_sig_ctx, &seller_payout?.script_pubkey)?;
        check_output_key(&self.penalty_tx.input_sig_ctx, &peers_escrow?.script_pubkey)?;
        Ok(())
    }

    pub fn deposit_psbt(&self) -> Result<&Psbt> {
        access!(self, _ if self.state >= Deposit)?;
        Ok(self.deposit_tx.builder.psbt()?)
    }

    pub fn combine_deposit_psbts(&mut self, other: Psbt) -> Result<()> {
        self.deposit_tx.builder.combine_psbts(other)?;
        Ok(())
    }

    /// The fully signed Deposit Tx, with the peer's signatures from `peers_psbt`. Unlike
    /// [`Self::combine_deposit_psbts`], this does not keep them, so that a set the network
    /// rejects can be replaced by a retry.
    pub fn signed_deposit_tx_with(&self, peers_psbt: Psbt) -> Result<Transaction> {
        access!(self, _ if self.state >= Deposit)?;
        Ok(self
            .deposit_tx
            .builder
            .signed_tx_combined_with(peers_psbt)?)
    }

    /// The txid of the Deposit Tx, known to both peers once we have signed it, even before we
    /// hold the peer's signatures.
    pub fn deposit_txid(&self) -> Result<Txid> {
        access!(self, _ if self.state >= Deposit)?;
        Ok(*self.deposit_tx.builder.txid()?)
    }

    pub fn set_swap_tx_input_peers_partial_signature(
        &mut self,
        sig: PartialSignature,
    ) -> Result<()> {
        self.swap_tx.input_sig_ctx.set_peers_partial_sig(sig)?;
        Ok(())
    }

    pub fn aggregate_swap_tx_partial_signatures(&mut self) -> Result<()> {
        self.swap_tx.input_sig_ctx.aggregate_partial_signatures()?;
        Ok(())
    }

    pub fn my_private_key_share_for_peer_output(&self) -> Result<&Scalar> {
        access!(self, SellerReadyToRelease | TradeClosed(Cooperative))?;
        Ok(self.keys.peers_payout_ctx().my_key_share()?.prv_key()?)
    }

    /// The peer's key share for our payout output, once received: in `CloseTrade` (message F
    /// or G) or, for the buyer, from the Swap Tx.
    pub fn peer_private_key_share_for_my_output(&self) -> Option<Scalar> {
        self.keys
            .my_payout_ctx()
            .peers_key_share()
            .and_then(KeyPair::prv_key)
            .ok()
            .copied()
    }

    pub fn set_peer_private_key_share_for_my_output(&mut self, prv_key_share: Scalar) -> Result<()> {
        self.keys.my_payout_ctx_mut().set_peers_prv_key(prv_key_share)?;
        Ok(())
    }

    pub fn aggregate_private_keys_for_my_output(&mut self) -> Result<&Scalar> {
        Ok(self.keys.my_payout_ctx_mut().aggregate_prv_key_shares()?)
    }

    pub fn compute_signed_swap_tx(&mut self) -> Result<()> {
        let adaptor_secret = (*self.keys.adaptor_key_share()?.prv_key()?).into();
        self.swap_tx.builder
            .set_input_signature(self.swap_tx.input_sig_ctx.compute_taproot_signature(adaptor_secret)?)
            .compute_signed_tx()?;
        Ok(())
    }

    pub fn signed_swap_tx(&self) -> Result<&Transaction> {
        access!(self, TradeClosed(Forced))?;
        Ok(self.swap_tx.builder.signed_tx()?)
    }

    /// Whether `tx` reveals the seller's key share for the buyer's payout through the adaptor
    /// signature of its key-path spend of SP, which makes it the Swap Tx. Always false for the
    /// seller. Reads only, so the chain engine can ask it of any spend.
    pub fn reveals_sellers_share(&self, tx: &Transaction) -> bool {
        let reveal = || -> Result<bool> {
            let input_signature =
                tx.find_key_spend_signature(self.deposit_tx.builder.seller_payout()?)?;
            let secret = self
                .swap_tx
                .input_sig_ctx
                .reveal_adaptor_secret(input_signature)?;
            Ok(secret.base_point_mul() == *self.keys.buyer_payout_ctx.peers_key_share()?.pub_key())
        };
        self.am_buyer() && reveal().unwrap_or(false)
    }

    /// Whether the buyer holds the seller's key share for its payout, received in a cooperative
    /// close or extracted from the Swap Tx. Always false for the seller.
    pub fn has_sellers_share_for_my_output(&self) -> bool {
        self.am_buyer()
            && self
                .keys
                .buyer_payout_ctx
                .peers_key_share()
                .and_then(KeyPair::prv_key)
                .is_ok()
    }

    /// The buyer's close from the seller's Swap Tx on chain (ADR-0001 D3 (c)): the share the
    /// adaptor signature reveals completes the key of BP, which is imported into the wallet, and
    /// the trade closes `Forced`. Safe to call again after a failure at any step: the share is
    /// set at most once, and a Penalty Tx fee rate set earlier through `CloseTrade` is kept.
    ///
    /// A buyer that closed on its Custom Payout Tx, still unconfirmed when the Swap Tx confirmed
    /// instead, takes the share and imports the key the same way, then sets
    /// [`TradeErrorState::ConflictingSwap`] with the evidence and its one jump to
    /// `TradeClosed(Forced)` (ADR-0006 D5): without the share its payout stays locked for good.
    ///
    /// Either way, a buyer that signed a custom payout has the wallet forget it: it spends BP too
    /// and can no longer confirm, and a wallet that recorded it at its broadcast would count BP
    /// spent by it for good, as no compact block filter sync reports a tx evicted.
    pub fn close_on_swap_tx(
        &mut self,
        swap_tx: &Transaction,
        block: BlockHash,
        wallet: &mut dyn ProtocolWalletApi,
    ) -> Result<()> {
        if self.penalty_tx.builder.fee_rate().is_err() {
            self.set_penalty_tx_fee_rate(None)?;
        }
        self.compute_unsigned_penalty_tx()?;
        self.recover_seller_private_key_share_for_buyer_output(swap_tx)?;
        self.aggregate_private_keys_for_my_output()?;
        self.compute_signed_penalty_tx()?;
        let prv_key = *self.keys.my_payout_ctx_mut().aggregated_key()?.prv_key()?;
        // The import seeds BP's wallet with the txs the wallet holds, so it goes first; both go
        // before the close, so that a failure leaves the trade open for the next sync.
        self.import_my_payout_key(prv_key, wallet)?;
        if let Some((payout, ..)) = self.custom_payout() {
            wallet.forget_conflicted_tx(payout.compute_txid(), swap_tx)?;
        }
        let Some(target) = self.state.conflicting_swap_target(self.am_buyer()) else {
            self.close_trade(ClosureType::Forced, wallet)?;
            return Ok(());
        };
        // From our signed PSBT: a trade closed on the payout's first confirmation, which a reorg
        // then took, holds no finalized tx.
        let own_txid = self
            .custom_payout()
            .map(|(tx, ..)| tx.compute_txid())
            .ok_or(TransactionErrorKind::MissingTransaction)?;
        let confirmed_txid = swap_tx.compute_txid();
        warn!(trade_id = self.trade_id, %own_txid, %confirmed_txid, replaced = ?self.error_state,
            "The seller's Swap Tx confirmed instead of our Custom Payout Tx.");
        self.error_state = Some(TradeErrorState::ConflictingSwap {
            own_txid,
            confirmed_txid,
            block,
        });
        self.state = target;
        Ok(())
    }

    /// Whether a Swap Tx on chain still closes the trade: the buyer's, while open, or closed on
    /// a Custom Payout Tx that the Swap Tx beat ([`Self::close_on_swap_tx`]).
    pub const fn closes_on_swap_tx(&self) -> bool {
        self.am_buyer() && (!self.is_closed() || self.state.conflicting_swap_target(true).is_some())
    }

    pub const fn is_closed(&self) -> bool {
        matches!(self.state, TradeState::TradeClosed(_))
    }

    /// The chain engine's view of the trade (ADR-0005 D2): its txids, and the outpoints to watch
    /// with their scripts. Available once the prepared txs and the deposit are built.
    pub fn tracked_trade(&self, start_height: u32) -> Result<TrackedTrade> {
        let deposit = self.deposit_tx.builder.psbt()?;
        let buyer_payout = self.deposit_tx.builder.buyer_payout()?;
        let seller_payout = self.deposit_tx.builder.seller_payout()?;
        let mut scripts = BTreeMap::new();
        let mut deposit_inputs = vec![];
        for (txin, input) in deposit.unsigned_tx.input.iter().zip(&deposit.inputs) {
            deposit_inputs.push(txin.previous_output);
            if let Some(utxo) = &input.witness_utxo {
                scripts.insert(txin.previous_output, utxo.script_pubkey.clone());
            }
        }
        for payout in [buyer_payout, seller_payout] {
            scripts.insert(payout.outpoint, payout.prevout.script_pubkey.clone());
        }
        let warnings = [
            self.buyer_txs.warning.builder.unsigned_tx()?,
            self.seller_txs.warning.builder.unsigned_tx()?,
        ];
        let warning = warnings.map(Transaction::compute_txid);
        for (tx, txid) in warnings.iter().zip(warning) {
            if let Some(escrow) = tx.output.get(ESCROW_VOUT as usize) {
                scripts.insert(
                    OutPoint::new(txid, ESCROW_VOUT),
                    escrow.script_pubkey.clone(),
                );
            }
        }
        Ok(TrackedTrade {
            me: if self.am_buyer() {
                Party::Buyer
            } else {
                Party::Seller
            },
            txids: TradeTxids {
                deposit: deposit.unsigned_tx.compute_txid(),
                warning,
                redirect: [
                    *self.buyer_txs.redirect.builder.txid()?,
                    *self.seller_txs.redirect.builder.txid()?,
                ],
                claim: [
                    self.buyer_txs.claim.builder.unsigned_tx()?.compute_txid(),
                    self.seller_txs.claim.builder.unsigned_tx()?.compute_txid(),
                ],
                custom_payout: self
                    .custom_payout_tx
                    .builder
                    .psbt()
                    .ok()
                    .map(|p| p.unsigned_tx.compute_txid()),
            },
            deposit_inputs,
            buyer_payout: buyer_payout.outpoint,
            seller_payout: seller_payout.outpoint,
            start_height,
            scripts,
        })
    }

    pub fn recover_seller_private_key_share_for_buyer_output(&mut self, swap_tx: &Transaction) -> Result<()> {
        if self.am_buyer() {
            let swap_tx_input = self.deposit_tx.builder.seller_payout()?;
            let input_signature = swap_tx.find_key_spend_signature(swap_tx_input)?;
            let adaptor_secret = self.swap_tx.input_sig_ctx.reveal_adaptor_secret(input_signature)?;
            self.keys.buyer_payout_ctx.set_peers_prv_key(adaptor_secret)?;
        }
        Ok(())
    }

    pub fn compute_signed_penalty_tx(&mut self) -> Result<()> {
        let tx = self.sign_penalty_tx(*self.penalty_tx.builder.fee_rate()?)?;
        self.penalty_tx.signed_tx = Some(tx);
        Ok(())
    }

    pub fn signed_penalty_tx(&self) -> Result<&Transaction> {
        Ok(self
            .penalty_tx
            .signed_tx
            .as_ref()
            .ok_or(TransactionErrorKind::MissingTransaction)?)
    }

    /// Signs the Penalty Tx at `fee_rate`, which may differ on every call, since it may be needed
    /// long after the closure (INV-0001-11). This needs the full key of the peer's escrow. The
    /// nonce is derived from the key and the message, and the context has no adaptor point, so a
    /// new fee rate never reuses a nonce.
    pub fn sign_penalty_tx(&self, fee_rate: FeeRate) -> Result<Transaction> {
        let fee_rate = check_fee_rate(fee_rate)?;
        let peers_prv_key = *self.keys.my_payout_ctx().peers_key_share()?.prv_key()?;
        let peer_txs = if self.am_buyer() {
            &self.seller_txs
        } else {
            &self.buyer_txs
        };
        let mut builder = PenaltyTxBuilder::default();
        builder
            .disable_lock_time()
            .set_input(peer_txs.warning.builder.escrow()?)
            .set_payout_address(self.penalty_tx.builder.payout_address()?.clone())
            .set_fee_rate(fee_rate)
            .compute_unsigned_tx()?;
        let mut sig_ctx = SigCtx::default();
        sig_ctx.set_tweaked_key_ctx(self.penalty_tx.input_sig_ctx.tweaked_key_ctx()?.clone());
        sig_ctx.sign_solo(builder.input_sighash()?, peers_prv_key)?;
        builder
            .set_input_signature(sig_ctx.compute_taproot_signature(MaybeScalar::Zero)?)
            .compute_signed_tx()?;
        let tx = builder.signed_tx()?.clone();
        tx.check_key_spend_signatures(&[peer_txs.warning.builder.unsigned_tx()?])?;
        Ok(tx)
    }

    /// The highest rate the chain driver bumps the Penalty Tx to: its fee stays within
    /// [`fees::bump_spend_cap`] of the escrow (ADR-0003 D4 (d), open point 11). A rate the client
    /// passes is bound by the fee rate cap only (INV-0001-11).
    pub fn max_penalty_fee_rate(&self) -> Result<FeeRate> {
        let spent = self.peer_txs().warning.builder.escrow()?.prevout.value;
        Ok(fees::bump_spend_cap(spent) / transaction::SIGNED_FORWARDING_TX_WEIGHT)
    }

    /// The answer to a confirmed Warning Tx of the peer: the Penalty Tx if the full key of the
    /// peer's escrow is held, else our Redirect Tx (ADR-0001 D6 (c), INV-0001-20). It depends only
    /// on the model as it is now, so call it again on every new block until a spend of the escrow
    /// confirms: a key share that arrives after the Warning Tx confirmed turns the answer into the
    /// Penalty Tx, which then replaces a Redirect Tx still in the mempool.
    pub fn response_to_peers_warning_tx(
        &self,
        penalty_fee_rate: FeeRate,
    ) -> Result<PeerWarningTxResponse> {
        if self.holds_peers_escrow_key() {
            return Ok(PeerWarningTxResponse::Penalty(
                self.sign_penalty_tx(penalty_fee_rate)?,
            ));
        }
        Ok(PeerWarningTxResponse::Redirect(self.my_redirect_tx()?))
    }

    /// Whether the trade's locks keep the margins of the running binary's policy for its network.
    /// A stored trade whose locks do not is served degraded (ADR-0004 D3): a damaged or old record
    /// must not make new signatures on a lock that may be a theft window, but it is still watched
    /// and answered with its stored txs.
    pub const fn fits_network_margins(&self) -> bool {
        timelocks::profile(self.network)
            .timing
            .check(&self.timelocks)
            .is_ok()
    }

    /// When the trade acts on a Warning Tx (ADR-0002 D5).
    pub const fn timing(&self) -> TimingPolicy {
        self.timing
    }

    /// Our party in the chain classes.
    pub const fn party(&self) -> Party {
        if self.am_buyer() {
            Party::Buyer
        } else {
            Party::Seller
        }
    }

    /// The rate all presigned txs pay.
    pub fn prepared_fee_rate(&self) -> Result<FeeRate> {
        self.prepared_tx_fee_rate()
    }

    /// Whether the full key of the peer's escrow is held, so the Penalty Tx is our answer to the
    /// peer's Warning Tx.
    pub fn holds_peers_escrow_key(&self) -> bool {
        self.keys
            .my_payout_ctx()
            .peers_key_share()
            .and_then(KeyPair::prv_key)
            .is_ok()
    }

    /// Records the peer's Warning Tx `txid`, confirmed in `block` (ADR-0004 D6). The trade moves
    /// to the peer's Warning state where the order has an edge to it. From our own Warning
    /// state, where our Warning Tx lost the race, it sets [`TradeErrorState::ConflictingWarning`]
    /// and takes the one jump that authorises. A closed trade keeps its closure until the answer
    /// confirms, and a state without an edge (once our key share is released, say) stays: the
    /// answer depends on the chain and the keys, never on this move. Returns whether the model
    /// changed; the same facts again change nothing.
    pub fn record_peers_warning(&mut self, txid: Txid, block: BlockHash) -> Result<bool> {
        let peers = self.peers_warning_state();
        if self.state == peers || self.is_closed() {
            return Ok(false);
        }
        if let Some(target) = self.state.conflicting_warning_target(self.am_buyer()) {
            let own_txid = self.my_warning_tx()?.tx.compute_txid();
            warn!(trade_id = self.trade_id, %own_txid, confirmed_txid = %txid,
                "The peer's Warning Tx confirmed instead of ours.");
            self.error_state = Some(TradeErrorState::ConflictingWarning {
                own_txid,
                confirmed_txid: txid,
                block,
            });
            self.state = target;
            return Ok(true);
        }
        match self.update_state(peers) {
            Err(ProtocolErrorKind::IllegalStateTransition { .. }) => Ok(false),
            changed => changed,
        }
    }

    /// Records the Custom Payout Tx `txid`, confirmed in `block` (ADR-0006 D5): a trade in
    /// `CustomPayoutSigned` closes with it, as the trader that did not finalize it learns of it
    /// only from the chain. From our own Warning state, where our Warning Tx lost the race to the
    /// payout signed before, it sets [`TradeErrorState::ConflictingCustomPayout`] and takes the
    /// one jump that authorises. Any other state stays. Returns whether the model changed; the
    /// same facts again change nothing.
    ///
    /// A script path spend of both BP and SP needs our signature, so a txid other than that of
    /// our signed PSBT is still a custom payout of this trade (one signed again after a restore,
    /// say): in `CustomPayoutSigned` it closes the trade as well, as nothing else can once BP and
    /// SP are spent, and is logged. A trade restored from a backup taken before its signature
    /// stays in its state, as ADR-0004 detects no stale store: from `TradeClosed(Forced)` after
    /// its Swap Tx lost, say, with its payout share paid all the same and its queued Swap Tx
    /// dropped with an alert once the payout is final. The one error state slot (ADR-0004 D6)
    /// takes the newer evidence; the replaced one is logged.
    pub fn record_custom_payout(&mut self, txid: Txid, block: BlockHash) -> Result<bool> {
        let signed = self.custom_payout().map(|(tx, ..)| tx.compute_txid());
        if signed != Some(txid) {
            warn!(trade_id = self.trade_id, confirmed_txid = %txid, signed_txid = ?signed,
                "A custom payout other than the one we signed confirmed.");
        }
        if let Some(target) = self.state.conflicting_custom_payout_target(self.am_buyer()) {
            let own_txid = self.my_warning_tx()?.tx.compute_txid();
            warn!(trade_id = self.trade_id, %own_txid, confirmed_txid = %txid,
                replaced = ?self.error_state,
                "The Custom Payout Tx confirmed instead of our Warning Tx.");
            self.error_state = Some(TradeErrorState::ConflictingCustomPayout {
                own_txid,
                confirmed_txid: txid,
                block,
            });
            self.state = target;
            return Ok(true);
        }
        if self.state != TradeState::CustomPayoutSigned {
            return Ok(false);
        }
        self.update_state(TradeState::TradeClosed(ClosureType::Custom))
    }

    /// The closure that a confirmed spend of a Warning Tx escrow means (ADR-0004 D6): a Redirect
    /// or Claim Tx of either party, or our own Penalty Tx. Any other spend, and one the order has
    /// no edge to (the peer's Claim Tx after we released our key share, say), leaves the state:
    /// the engine alerts on the escrows that are lost. Returns whether the state changed.
    pub fn close_on_escrow_spend(&mut self, class: SpendClass) -> Result<bool> {
        let closure = match class {
            SpendClass::Redirect(Party::Buyer) => ClosureType::BuyersRedirect,
            SpendClass::Redirect(Party::Seller) => ClosureType::SellersRedirect,
            SpendClass::Claim(Party::Buyer) => ClosureType::BuyersClaim,
            SpendClass::Claim(Party::Seller) => ClosureType::SellersClaim,
            SpendClass::Penalty(taker) if taker == self.party() => ClosureType::Penalty,
            _ => return Ok(false),
        };
        match self.update_state(TradeState::TradeClosed(closure)) {
            Err(ProtocolErrorKind::IllegalStateTransition { .. }) => Ok(false),
            changed => changed,
        }
    }

    /// Sets [`TradeErrorState::Reorged`]: the confirmed `txid` that the state rests on, seen in
    /// `block`, is no longer in the best chain. The state does not move back. An error state
    /// already set is kept, as its evidence came first. Returns whether the model changed.
    pub fn set_reorged(&mut self, txid: Txid, block: BlockHash) -> bool {
        if let Some(kept) = &self.error_state {
            warn!(trade_id = self.trade_id, %txid, %block, ?kept,
                "A confirmed tx of the trade was reorged out; the earlier error state is kept.");
            return false;
        }
        warn!(trade_id = self.trade_id, %txid, %block, "A confirmed tx of the trade was reorged out.");
        self.error_state = Some(TradeErrorState::Reorged { txid, block });
        true
    }

    /// Clears [`TradeErrorState::Reorged`] once the tx it names is final in the best chain again
    /// (ADR-0004 D6). Returns whether it did. A tx that a conflicting one replaced for good never
    /// is, so the state then stays, as evidence, until a human resolves the trade.
    pub fn clear_reorged(&mut self) -> bool {
        if matches!(self.error_state, Some(TradeErrorState::Reorged { .. })) {
            info!(trade_id = self.trade_id, "The reorged tx is final again.");
            self.error_state = None;
            return true;
        }
        false
    }

    /// Our presigned Redirect Tx.
    pub fn my_redirect_tx(&self) -> Result<Transaction> {
        Ok(self.my_txs().redirect.builder.signed_tx()?.clone())
    }

    /// The output of our Redirect Tx that a CPFP child spends, its anchor to our wallet.
    pub fn my_redirect_anchor_vout(&self) -> Result<u32> {
        let builder = &self.my_txs().redirect.builder;
        let anchor = builder.anchor_address()?.script_pubkey();
        builder
            .signed_tx()?
            .output
            .iter()
            .position(|o| o.script_pubkey == anchor)
            .and_then(|vout| u32::try_from(vout).ok())
            .ok_or(ProtocolErrorKind::MalformedPreparedTx("own redirect tx"))
    }

    /// Our presigned key-path Claim Tx and the rate it pays.
    pub fn my_claim_tx(&self) -> Result<(Transaction, FeeRate)> {
        let builder = &self.my_txs().claim.builder;
        let tx = builder.signed_tx()?.clone();
        let rate = fee_of(&tx, builder.input()?.prevout.value)? / tx.weight();
        Ok((tx, rate))
    }

    /// Our claim through the escrow's claim leaf at `fee_rate` (ADR-0001 D1, INV-0001-17), to
    /// the payout of the presigned Claim Tx, for when that one pays too little.
    pub fn sign_script_path_claim(&self, fee_rate: FeeRate) -> Result<Transaction> {
        let fee_rate = check_fee_rate(fee_rate)?;
        let leaf_secret = self.keys.my_payout_ctx().my_key_share()?.prv_key()?;
        self.with_script_path_claim(|claim| Ok(claim.sign(leaf_secret, fee_rate)?))
    }

    /// The signed weight of our script-path claim, the same at every fee rate, from the public
    /// key of the leaf: pricing a claim signs nothing.
    pub fn script_path_claim_weight(&self) -> Result<Weight> {
        let leaf_key = self.keys.my_payout_ctx().my_key_share()?.pub_key();
        let leaf_key = XOnlyPublicKey::from_slice(&leaf_key.serialize_xonly())
            .map_err(|_| ProtocolErrorKind::MalformedPreparedTx("own claim leaf key"))?;
        self.with_script_path_claim(|claim| Ok(claim.weight(leaf_key)?))
    }

    fn with_script_path_claim<T>(
        &self,
        use_claim: impl FnOnce(&ScriptPathClaim<'_>) -> Result<T>,
    ) -> Result<T> {
        let my_txs = self.my_txs();
        let [buyer_internal_key, seller_internal_key] = self.keys.internal_keys()?;
        let escrow = my_txs.warning.builder.escrow()?;
        use_claim(&ScriptPathClaim {
            escrow: &escrow,
            // Our escrow is the peer's payout key, tweaked with our claim leaf.
            internal_key: if self.am_buyer() {
                seller_internal_key
            } else {
                buyer_internal_key
            },
            claim_lock_time: self.timelocks.claim_lock_time(),
            payout_address: my_txs.claim.builder.payout_address()?,
        })
    }

    /// The escrow output of our own Warning Tx.
    pub fn my_escrow(&self) -> Result<transaction::TxOutput> {
        Ok(self.my_txs().warning.builder.escrow()?)
    }

    /// The escrow output of the peer's Warning Tx.
    pub fn peers_escrow(&self) -> Result<transaction::TxOutput> {
        Ok(self.peer_txs().warning.builder.escrow()?)
    }

    const fn my_txs(&self) -> &ArbitrationTxs {
        if self.am_buyer() {
            &self.buyer_txs
        } else {
            &self.seller_txs
        }
    }

    const fn peer_txs(&self) -> &ArbitrationTxs {
        if self.am_buyer() {
            &self.seller_txs
        } else {
            &self.buyer_txs
        }
    }

    /// The Warning state of the peer, which its confirmed Warning Tx moves the trade to.
    const fn peers_warning_state(&self) -> TradeState {
        if self.am_buyer() {
            TradeState::SellersWarning
        } else {
            TradeState::BuyersWarning
        }
    }

    pub fn set_buyer_ready_to_release(&mut self) -> Result<bool> {
        // Regardless of role, make sure we have the Swap Tx adaptor signature before proceeding:
        self.swap_tx.input_sig_ctx.aggregated_sig()?;
        self.update_state(TradeState::BuyerReadyToRelease)
    }

    /// The seller's release of F. A release past `t_cut` is allowed (zones B and C of ADR-0002
    /// D4): the chain driver then sends the Swap Tx at once, as it does `g_wait` blocks after an
    /// earlier release that no G followed ([`Self::open_swap_obligation`]). Such a late release
    /// can lose the seller's funds: the Swap Tx then races the buyer's Warning Tx, and a Warning
    /// Tx that wins is answered only with the seller's Redirect Tx (INV-0001-21 (b)), which pays
    /// the escrow to the redirection receivers, not to the seller, as the seller holds no Penalty
    /// Tx before G. bisq2 warns before such a release (mainnet release gate in `server.rs`).
    pub fn set_seller_ready_to_release(&mut self) -> Result<bool> {
        // Regardless of role, make sure we have the Swap Tx final signature before proceeding:
        self.swap_tx.builder.signed_tx()?;
        self.update_state(TradeState::SellerReadyToRelease)
    }

    /// Our signed Warning Tx, with the fee it pays and the index of its anchor.
    pub fn my_warning_tx(&self) -> Result<OwnWarningTx> {
        let my_txs = if self.am_buyer() {
            &self.buyer_txs
        } else {
            &self.seller_txs
        };
        let builder = &my_txs.warning.builder;
        let tx = builder.signed_tx()?.clone();
        let malformed = || ProtocolErrorKind::MalformedPreparedTx("own warning tx");
        let spent = builder
            .buyer_input()?
            .prevout
            .value
            .checked_add(builder.seller_input()?.prevout.value)
            .ok_or_else(malformed)?;
        let paid = tx
            .output
            .iter()
            .try_fold(Amount::ZERO, |sum, o| sum.checked_add(o.value))
            .ok_or_else(malformed)?;
        let fee = spent.checked_sub(paid).ok_or_else(malformed)?;
        let anchor = builder.anchor_address()?.script_pubkey();
        let anchor_vout = tx
            .output
            .iter()
            .position(|o| o.script_pubkey == anchor)
            .and_then(|vout| u32::try_from(vout).ok())
            .ok_or_else(malformed)?;
        Ok(OwnWarningTx {
            tx,
            spent,
            fee,
            anchor_vout,
        })
    }

    /// The state our own Warning Tx moves the trade to.
    const fn my_warning_state(&self) -> TradeState {
        if self.am_buyer() {
            TradeState::BuyersWarning
        } else {
            TradeState::SellersWarning
        }
    }

    /// Whether the trade is in our own Warning state, which
    /// [`Self::decide_to_post_my_warning_tx`] sets.
    pub fn posted_my_warning_tx(&self) -> bool {
        self.state == self.my_warning_state()
    }

    /// Moves the trade to our own Warning state, from which it never closes normally; the step
    /// commits it before the Warning Tx leaves (ADR-0004 D3). Refused while an error state is
    /// set (INV-0004-10) and from every state the order has no edge from, such as once we
    /// released our key share or the trade closed. A retry in the state is no change.
    pub fn decide_to_post_my_warning_tx(&mut self) -> Result<()> {
        if self.error_state.is_some() {
            return Err(ProtocolErrorKind::InErrorState);
        }
        let own = self.my_warning_state();
        let old_state = self.state;
        self.update_state(own)?;
        if self.state != own {
            // A later state, such as a closure after the Warning: the Warning Tx is no answer.
            return Err(ProtocolErrorKind::IllegalStateTransition {
                role: self.my_role,
                old_state,
                new_state: own,
            });
        }
        Ok(())
    }

    pub fn close_trade(
        &mut self,
        closure_type: ClosureType,
        wallet: &mut dyn ProtocolWalletApi,
    ) -> Result<bool> {
        match closure_type {
            ClosureType::Forced if !self.am_buyer() => {
                // `CloseTrade` queues the Swap Tx in the same step, before the closed state is
                // committed: with a chain engine it is resubmitted until final, without one it is
                // sent once per call (the retry contract of rpc.proto).
                self.swap_tx.builder.signed_tx()?;
            }
            ClosureType::Cooperative => {
                // TODO(deposit confirmation check): Neither this nor the release of our key share
                //  in SignSwapTx checks that the deposit is confirmed; the trade state alone gates
                //  them, and the client owns the confirmation check. The daemon now sees the
                //  deposit through the trade wallet, so the protocol ADR should decide whether it
                //  checks too.
                let prv_key = *self.keys.my_payout_ctx_mut().aggregated_key()?.prv_key()?;
                self.signed_penalty_tx()?;
                // Import before closing, so a failed import leaves the trade open for a retry.
                self.import_my_payout_key(prv_key, wallet)?;
            }
            ClosureType::Forced => {
                // The buyer, with the seller's share from the Swap Tx. As in the cooperative
                // close, the key is imported first, so a failed import leaves the trade open.
                let prv_key = *self.keys.my_payout_ctx_mut().aggregated_key()?.prv_key()?;
                self.signed_penalty_tx()?;
                self.import_my_payout_key(prv_key, wallet)?;
            }
            _ => return Err(ProtocolErrorKind::UnsupportedClosureType(closure_type)),
        }
        self.update_state(TradeState::TradeClosed(closure_type))
    }

    /// Hands the wallet the full key of our Deposit Tx payout output, so it can spend it.
    fn import_my_payout_key(
        &self,
        prv_key: Scalar,
        wallet: &mut dyn ProtocolWalletApi,
    ) -> Result<()> {
        let [buyer_pub_key, seller_pub_key] = self.keys.multisig_script_keys()?;
        let my_payout = if self.am_buyer() {
            self.deposit_tx.builder.buyer_payout()?
        } else {
            self.deposit_tx.builder.seller_payout()?
        };
        // Never import a key that does not control our payout output, as the payout would then
        // silently stay unspendable.
        check_payout_key(
            prv_key,
            [buyer_pub_key, seller_pub_key],
            &my_payout.prevout.script_pubkey,
        )?;
        let tap_tree = script_paths::deposit_payout_tap_tree(buyer_pub_key, seller_pub_key)?;
        // TODO(one database per imported key): Each imported key gets a wallet database of its own,
        //  synced from that wallet's own checkpoint, which on compact block filters can mean a scan
        //  from genesis.
        // TODO(payout key backup): The key cannot be derived from the seed, so until the payout is
        //  spent to an HD address, a restore from the seed words alone does not recover it.
        match wallet.import_private_key(prv_key, Some(tap_tree)) {
            // A retried close finds the key already imported.
            Ok(()) | Err(WalletErrorKind::DuplicateKey) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// The Custom Payout Tx that pays the seller `seller_amount` less half the fee at `fee_rate`,
    /// unsigned and stored nowhere, or why there is none: a rate outside the floor and
    /// cap, a fee above the presigned budget of BP + SP (ADR-0006 D3), or an output that would be
    /// dust or negative (D2).
    pub fn custom_payout_draft(
        &self,
        seller_amount: Amount,
        fee_rate: FeeRate,
    ) -> Result<CustomPayoutTxBuilder> {
        let seller_amount = check_amount(seller_amount, "seller's custom payout amount")?;
        let fee_rate = check_fee_rate(fee_rate)?;
        let [buyer_payout, seller_payout] = [
            self.deposit_tx.builder.buyer_payout()?,
            self.deposit_tx.builder.seller_payout()?,
        ];
        let mut base = CustomPayoutTxBuilder::from_parts(self.custom_payout_tx.builder.to_parts());
        base.set_buyer_input(buyer_payout.clone())
            .set_seller_input(seller_payout.clone())
            .set_buyer_payout_address(self.buyer_txs.claim.builder.payout_address()?.clone())
            .set_seller_payout_address(self.seller_txs.claim.builder.payout_address()?.clone());
        let draft = base.draft(seller_amount, fee_rate).map_err(|e| match e {
            TransactionErrorKind::DustOutput(..)
            | TransactionErrorKind::Overflow
            | TransactionErrorKind::NonstandardOutputScript(_)
            | TransactionErrorKind::NonstandardTxWeight(_) => {
                ProtocolErrorKind::PayoutNotBuildable(e)
            }
            e => e.into(),
        })?;
        let total = buyer_payout
            .prevout
            .value
            .checked_add(seller_payout.prevout.value)
            .ok_or(TransactionErrorKind::Overflow)?;
        let paid = draft
            .psbt()?
            .unsigned_tx
            .output
            .iter()
            .map(|o| o.value)
            .try_fold(Amount::ZERO, Amount::checked_add)
            .ok_or(TransactionErrorKind::Overflow)?;
        let fee = total
            .checked_sub(paid)
            .ok_or(TransactionErrorKind::Overflow)?;
        fees::check_budget(fee, total, fees::PRESIGNED_FEE_BUDGET_BPS).map_err(|e| match e {
            fees::FeeError::BudgetExceeded { fee, budget } => {
                ProtocolErrorKind::CustomPayoutFeeOverBudget { fee, budget }
            }
            _ => ProtocolErrorKind::OutOfBounds("fee rate"),
        })?;
        Ok(draft)
    }

    /// The unsigned tx, fee and signed weight of [`Self::custom_payout_draft`], for
    /// `PreviewCustomPayoutTx`: in any state from `Deposit` on, as it signs and stores
    /// nothing.
    pub fn preview_custom_payout(
        &self,
        seller_amount: Amount,
        fee_rate: FeeRate,
    ) -> Result<(Transaction, Amount, Weight)> {
        if self.state == TradeState::Init {
            return Err(ProtocolErrorKind::AccessDenied);
        }
        let draft = self.custom_payout_draft(seller_amount, fee_rate)?;
        let tx = draft.psbt()?.unsigned_tx.clone();
        let fee = draft
            .psbt()?
            .fee()
            .map_err(|_| TransactionErrorKind::Overflow)?;
        Ok((tx, fee, draft.signed_tx_weight()?))
    }

    /// Our stored Custom Payout PSBT, for a request with the values we signed (ADR-0006 D4), in
    /// any state once signed, as the step store replays it within one run (ADR-0009 D4); or
    /// `None` while the trade may still sign one, in `Deposit` and `BuyerReadyToRelease`. Other
    /// values once signed are a conflict, as a second signed version would be a second payout
    /// the peer could broadcast, and every other state is illegal (D1).
    pub fn custom_payout_replay(
        &self,
        seller_amount: Amount,
        fee_rate: FeeRate,
    ) -> Result<Option<Psbt>> {
        let builder = &self.custom_payout_tx.builder;
        let Ok(psbt) = builder.psbt() else {
            access!(self, Deposit | BuyerReadyToRelease)?;
            return Ok(None);
        };
        if *builder.seller_payout_amount_excluding_fee()? != seller_amount
            || *builder.fee_rate()? != fee_rate
        {
            return Err(ProtocolErrorKind::ConflictingValue("custom payout"));
        }
        Ok(Some(psbt.clone()))
    }

    /// Signs [`Self::custom_payout_draft`] of these values with our wallet and moves to
    /// `CustomPayoutSigned` (ADR-0006 D1, D4): only from `Deposit` or `BuyerReadyToRelease` and
    /// with no error state (INV-0004-10). Nothing is stored unless both building and signing
    /// succeeded, so a failed request changes nothing and one with other values may follow.
    pub fn sign_custom_payout(
        &mut self,
        seller_amount: Amount,
        fee_rate: FeeRate,
        wallet: &mut dyn ProtocolWalletApi,
    ) -> Result<Psbt> {
        if self.error_state.is_some() {
            return Err(ProtocolErrorKind::InErrorState);
        }
        access!(self, Deposit | BuyerReadyToRelease)?;
        let my_key = self
            .keys
            .my_multisig_script_key
            .ok_or(ProtocolErrorKind::MissingScriptKey)?;
        let mut draft = self.custom_payout_draft(seller_amount, fee_rate)?;
        draft.sign_partial(wallet)?;
        // Our valid signature of each input and no more, or the payout can never be finalized;
        // checked while it has not left, as no other version may be signed (D4).
        draft
            .verify_own_signatures(&my_key)
            .map_err(ProtocolErrorKind::OwnSignatureInvalid)?;
        let psbt = draft.psbt()?.clone();
        self.update_state(TradeState::CustomPayoutSigned)?;
        self.custom_payout_tx = CustomPayoutTx {
            builder: draft,
            signed_tx: None,
        };
        // The stored send outcome was the replaced payout's.
        self.custom_payout_last_send = None;
        Ok(psbt)
    }

    /// Our signed Custom Payout PSBT, which the peer finalizes with.
    #[cfg(test)]
    pub fn custom_payout_psbt(&self) -> Result<&Psbt> {
        access!(self, CustomPayoutSigned | TradeClosed(Custom))?;
        Ok(self.custom_payout_tx.builder.psbt()?)
    }

    /// The signed Custom Payout Tx from our signature and the peer's two in `peers_psbt`, all
    /// verified (ADR-0006 D5, see [`CustomPayoutTxBuilder::finalize_with_peer_signatures`]),
    /// stored before anything sends it. A peer PSBT that gives another signed tx than the stored
    /// one is a conflict. The trade stays in `CustomPayoutSigned` until the tx reached the
    /// network ([`Self::close_with_custom_payout`]).
    pub fn finalize_custom_payout(&mut self, peers_psbt: &Psbt) -> Result<Transaction> {
        let tx = self.custom_payout_finalized_with(peers_psbt)?;
        match &self.custom_payout_tx.signed_tx {
            Some(stored) if *stored != tx => {
                return Err(ProtocolErrorKind::ConflictingValue("custom payout tx"));
            }
            Some(_) => {}
            None => self.custom_payout_tx.signed_tx = Some(tx.clone()),
        }
        Ok(tx)
    }

    /// Fails as [`Self::finalize_custom_payout`] would for `peers_psbt`, and stores nothing: the
    /// check that a tampered PSBT gets before any earlier answer may be replayed.
    pub fn check_peers_custom_payout_psbt(&self, peers_psbt: &Psbt) -> Result<()> {
        self.custom_payout_finalized_with(peers_psbt).map(drop)
    }

    fn custom_payout_finalized_with(&self, peers_psbt: &Psbt) -> Result<Transaction> {
        access!(self, CustomPayoutSigned | TradeClosed(Custom))?;
        let [my_key, peer_key] = [
            self.keys.my_multisig_script_key,
            self.keys.peers_multisig_script_key,
        ]
        .map(|key| key.ok_or(ProtocolErrorKind::MissingScriptKey));
        Ok(self
            .custom_payout_tx
            .builder
            .finalize_with_peer_signatures(peers_psbt, &my_key?, &peer_key?)?)
    }

    /// The Custom Payout Tx that [`Self::finalize_custom_payout`] stored.
    pub fn signed_custom_payout_tx(&self) -> Result<&Transaction> {
        self.custom_payout_tx
            .signed_tx
            .as_ref()
            .ok_or(ProtocolErrorKind::Transaction(
                TransactionErrorKind::MissingTransaction,
            ))
    }

    /// Closes the trade with its stored Custom Payout Tx, once the tx reached the network
    /// (ADR-0006 D5). A trade closed already, or one that posted or saw a Warning Tx since,
    /// stays as it is: the chain decides which spend confirms, and the driver follows it (D7).
    pub fn close_with_custom_payout(&mut self) -> Result<bool> {
        self.signed_custom_payout_tx()?;
        if self.state != TradeState::CustomPayoutSigned {
            return Ok(false);
        }
        self.update_state(TradeState::TradeClosed(ClosureType::Custom))
    }

    /// Our Custom Payout Tx once signed: its unsigned tx, its fee rate, and whether the signed
    /// tx is stored.
    pub fn custom_payout(&self) -> Option<(&Transaction, FeeRate, bool)> {
        let builder = &self.custom_payout_tx.builder;
        let psbt = builder.psbt().ok()?;
        let fee_rate = *builder.fee_rate().ok()?;
        Some((
            &psbt.unsigned_tx,
            fee_rate,
            self.custom_payout_tx.signed_tx.is_some(),
        ))
    }
}

impl ArbitrationTxs {
    fn compute_unsigned_warning_tx(&mut self, deposit_tx: &DepositTx) -> Result<()> {
        self.warning.builder
            .set_buyer_input(deposit_tx.builder.buyer_payout()?.clone())
            .set_seller_input(deposit_tx.builder.seller_payout()?.clone())
            .compute_unsigned_tx()?;
        Ok(())
    }

    fn compute_unsigned_redirect_and_claim_txs(&mut self, peer: &Self) -> Result<()> {
        self.redirect.builder
            .set_input(peer.warning.builder.escrow()?.clone())
            .compute_unsigned_tx()?;
        self.claim.builder
            .set_input(self.warning.builder.escrow()?.clone())
            .compute_unsigned_tx()?;
        Ok(())
    }
}

impl Keys {
    const fn my_payout_ctx(&self) -> &KeyCtx {
        if self.am_buyer {
            &self.buyer_payout_ctx
        } else {
            &self.seller_payout_ctx
        }
    }

    const fn my_payout_ctx_mut(&mut self) -> &mut KeyCtx {
        if self.am_buyer { &mut self.buyer_payout_ctx } else { &mut self.seller_payout_ctx }
    }

    const fn peers_payout_ctx(&self) -> &KeyCtx {
        if self.am_buyer { &self.seller_payout_ctx } else { &self.buyer_payout_ctx }
    }

    fn adaptor_key_share(&self) -> Result<&KeyPair> {
        Ok(if self.am_buyer {
            self.buyer_payout_ctx.peers_key_share()?
        } else {
            self.buyer_payout_ctx.my_key_share()?
        })
    }

    fn claim_key_shares(&self) -> Result<[&KeyPair; 2]> {
        Ok(if self.am_buyer {
            [self.buyer_payout_ctx.my_key_share()?, self.seller_payout_ctx.peers_key_share()?]
        } else {
            [self.buyer_payout_ctx.peers_key_share()?, self.seller_payout_ctx.my_key_share()?]
        })
    }

    fn multisig_script_keys(&self) -> Result<[&XOnlyPublicKey; 2]> {
        (|| Some(if self.am_buyer {
            [self.my_multisig_script_key.as_ref()?, self.peers_multisig_script_key.as_ref()?]
        } else {
            [self.peers_multisig_script_key.as_ref()?, self.my_multisig_script_key.as_ref()?]
        }))().ok_or(ProtocolErrorKind::MissingScriptKey)
    }

    fn internal_keys(&self) -> Result<[XOnlyPublicKey; 2]> {
        Ok([self.buyer_payout_ctx.aggregated_key()?, self.seller_payout_ctx.aggregated_key()?]
            .map(|p| p.pub_key().to_public_key().into()))
    }
}

/// Fails with [`ProtocolErrorKind::PayoutKeyMismatch`] unless `prv_key`, with the Deposit Tx
/// payout tap tree of the two multisig script keys, controls `payout_script`. This is the output
/// the wallet derives when the key is imported with that tap tree.
fn check_payout_key(
    prv_key: Scalar,
    [buyer_pub_key, seller_pub_key]: [&XOnlyPublicKey; 2],
    payout_script: &Script,
) -> Result<()> {
    let internal_key = XOnlyPublicKey::from_slice(&prv_key.base_point_mul().serialize_xonly())
        .map_err(|_| ProtocolErrorKind::PayoutKeyMismatch)?;
    let descriptor =
        script_paths::deposit_payout_descriptor(&internal_key, buyer_pub_key, seller_pub_key)?;
    if descriptor.script_pubkey().as_script() != payout_script {
        return Err(ProtocolErrorKind::PayoutKeyMismatch);
    }
    Ok(())
}

/// Whether the buyer refuses a swap sighash that comes without the seller's outputs hash. This is
/// ADR-0001 D3 (d), a wire change released together with bisq2's support for the field;
/// release-gated on ADR-0001 open point 3. With `false` the buyer still checks a hash it gets,
/// but signs any sighash that comes without one, which is the signing oracle INV-0001-04 closes.
pub const REQUIRE_SWAP_TX_OUTPUTS_HASH: bool = true;

// Only a build signed off for bisq2 peers without proto field 8 may remove this, and it must ship
// after the bisq2 proto carries the field.
const _: () = assert!(
    REQUIRE_SWAP_TX_OUTPUTS_HASH,
    "the buyer would sign a swap sighash it cannot check"
);

/// The fee of `tx`, whose inputs are worth `input_value`.
fn fee_of(tx: &Transaction, input_value: Amount) -> Result<Amount> {
    tx.output
        .iter()
        .try_fold(Amount::ZERO, |sum, o| sum.checked_add(o.value))
        .and_then(|paid| input_value.checked_sub(paid))
        .ok_or(ProtocolErrorKind::MalformedPreparedTx("fee"))
}

/// Every fee rate a client passes in keeps the bounds of ADR-0003 D2.
fn check_fee_rate(fee_rate: FeeRate) -> Result<FeeRate> {
    fees::check_fee_rate(fee_rate).map_err(|_| ProtocolErrorKind::OutOfBounds("fee rate"))
}

fn check_amount(amount: Amount, name: &'static str) -> Result<Amount> {
    if amount > Amount::MAX_MONEY {
        return Err(ProtocolErrorKind::OutOfBounds(name));
    }
    Ok(amount)
}

/// The escrow and the anchor.
const WARNING_TX_OUTPUT_COUNT: usize = 2;

/// Fails unless the last of the `output_count` outputs of `tx` is a P2TR anchor to `address`.
fn check_anchor(tx: &Transaction, address: &Address, output_count: usize) -> Result<()> {
    let script_pubkey = address.script_pubkey();
    match tx.output.last() {
        Some(anchor)
            if tx.output.len() == output_count
                && anchor.value == ANCHOR_AMOUNT
                && anchor.script_pubkey.is_p2tr()
                && anchor.script_pubkey == script_pubkey =>
        {
            Ok(())
        }
        _ => Err(ProtocolErrorKind::MalformedPreparedTx("anchor")),
    }
}

const fn check_single_output(tx: &Transaction) -> Result<()> {
    if tx.output.len() != 1 {
        return Err(ProtocolErrorKind::MalformedPreparedTx("output count"));
    }
    Ok(())
}

/// Fails unless `sig_ctx` signs for the P2TR output with `script_pubkey`.
fn check_output_key(sig_ctx: &SigCtx, script_pubkey: &Script) -> Result<()> {
    let tweaked_key = sig_ctx.tweaked_key_ctx()?.tweaked_public_key();
    if ScriptBuf::new_p2tr_tweaked(tweaked_key) != *script_pubkey {
        return Err(ProtocolErrorKind::MiswiredSigningContext);
    }
    Ok(())
}

type Result<T, E = ProtocolErrorKind> = std::result::Result<T, E>;

/// Our Warning Tx as [`TradeModel::my_warning_tx`] gives it.
pub struct OwnWarningTx {
    pub tx: Transaction,
    /// The value of its two inputs, the deposit escrows.
    pub spent: Amount,
    /// The value of its two inputs less its outputs.
    pub fee: Amount,
    /// The output a CPFP child spends.
    pub anchor_vout: u32,
}

/// The weight one more wallet coin adds as an input: the input itself and a P2WPKH witness, the
/// largest the trade wallet's own coins need (a P2TR key-path witness is smaller).
const TOP_UP_INPUT_WEIGHT: Weight = Weight::from_wu(4 * 41 + 1 + 108);

/// What one new coin must hold for a funding attempt that coin selection found `available` of
/// `needed` short of to succeed: the shortfall plus the fee, at the deposit's
/// `fee_rate`, of the input that the coin adds.
fn top_up(needed: Amount, available: Amount, fee_rate: FeeRate) -> Amount {
    let input_fee = fee_rate
        .fee_wu(TOP_UP_INPUT_WEIGHT)
        .unwrap_or(Amount::MAX_MONEY);
    needed
        .checked_sub(available)
        .unwrap_or(Amount::ZERO)
        .checked_add(input_fee)
        .unwrap_or(Amount::MAX_MONEY)
}

#[derive(Error, Debug)]
#[error(transparent)]
#[non_exhaustive]
pub enum ProtocolErrorKind {
    #[error("missing script key")]
    MissingScriptKey,
    #[error("access denied")]
    AccessDenied,
    #[error("the aggregated payout key does not control our Deposit Tx payout output")]
    PayoutKeyMismatch,
    #[error("a different {0} was already set")]
    ConflictingValue(&'static str),
    #[error("missing swap tx outputs hash")]
    MissingSwapTxOutputsHash,
    #[error("the swap tx sighash does not match the one computed from the outputs hash")]
    SwapTxSighashMismatch,
    #[error("{0} out of bounds")]
    OutOfBounds(&'static str),
    #[error("peer address is not P2TR")]
    NonTaprootAddress,
    #[error("a multisig output script is not unique among the outputs of the trade's txs")]
    SharedOutputScript,
    #[error("malformed prepared tx: {0}")]
    MalformedPreparedTx(&'static str),
    #[error("a signing context does not sign for the output its tx spends")]
    MiswiredSigningContext,
    #[error("unsupported closure type: {0:?}")]
    UnsupportedClosureType(ClosureType),
    #[error("the trade has an error state")]
    InErrorState,
    #[error("{field} {rate} is not the fee rate the traders agreed on")]
    FeeRateMismatch {
        field: &'static str,
        rate: FeeRate,
    },
    #[error("the custom payout cannot be built: {0}")]
    PayoutNotBuildable(TransactionErrorKind),
    #[error("our wallet's custom payout signature is not one a peer can finalize with: {0}")]
    OwnSignatureInvalid(TransactionErrorKind),
    #[error("the custom payout would pay {fee} in fees, above its budget of {budget}")]
    CustomPayoutFeeOverBudget {
        fee: Amount,
        budget: Amount,
    },
    #[error("the presigned txs would pay {fee} in fees, above their budget of {budget}")]
    FeeBudgetExceeded {
        fee: Amount,
        budget: Amount,
    },
    #[error("illegal state transition for {role:?}: {old_state} -> {new_state}")]
    IllegalStateTransition {
        role: Role,
        old_state: TradeState,
        new_state: TradeState,
    },
    #[error(
        "insufficient redirection funds (available {available_msat} msat, used {used_msat} msat)"
    )]
    InsufficientRedirectionFunds {
        available_msat: u64,
        used_msat: u64,
    },
    #[error("excess redirection funds (available {available_msat} msat, used {used_msat} msat)")]
    ExcessRedirectionFunds {
        available_msat: u64,
        used_msat: u64,
    },
    #[error("{count} redirection receivers, above the bound of {bound} the reserve is sized for")]
    TooManyRedirectReceivers {
        count: usize,
        bound: u32,
    },
    #[error(
        "the wallet cannot fund the deposit, its fee and the Redirect reserve of {reserve}: \
         {missing} more is needed"
    )]
    NoFundsForRedirectReserve {
        reserve: Amount,
        missing: Amount,
    },
    AddressParse(#[from] bdk_wallet::bitcoin::address::ParseError),
    Transaction(#[from] TransactionErrorKind),
    Multisig(#[from] protocol::multisig::MultisigErrorKind),
    Wallet(#[from] WalletErrorKind),
}

mod record;

#[cfg(test)]
pub(crate) mod trade_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> Scalar {
        Scalar::from_slice(&[byte; 32]).unwrap()
    }

    fn x_only(key: Scalar) -> XOnlyPublicKey {
        XOnlyPublicKey::from_slice(&key.base_point_mul().serialize_xonly()).unwrap()
    }

    fn has_odd_y(key: Scalar) -> bool {
        key.base_point_mul().serialize()[0] == 0x03
    }

    /// A panic while the store was locked made every later trade call panic too.
    #[test]
    fn the_trade_store_still_serves_after_a_panic_while_it_was_locked() {
        let store = TradeModelMemoryStore::default();
        assert!(store.add_trade_model(TradeModel::new(
            "a".to_owned(),
            Role::SellerAsMaker,
            Network::Regtest
        )));
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = store.lock().unwrap();
            panic!("a panic while the store is locked");
        }));
        assert!(panicked.is_err() && store.is_poisoned());

        assert!(store.get_trade_model("a").is_some());
        assert!(!store.add_trade_model(TradeModel::new(
            "a".to_owned(),
            Role::BuyerAsTaker,
            Network::Regtest
        )));
        assert!(store.add_trade_model(TradeModel::new(
            "b".to_owned(),
            Role::BuyerAsTaker,
            Network::Regtest
        )));
    }

    #[test]
    fn a_payout_key_of_either_parity_is_accepted() -> Result<()> {
        let (buyer, seller) = (x_only(key(2)), x_only(key(3)));
        let even = (1..=u8::MAX).map(key).find(|&k| !has_odd_y(k)).unwrap();
        let odd = (1..=u8::MAX).map(key).find(|&k| has_odd_y(k)).unwrap();
        for payout_key in [even, odd] {
            let payout_script =
                script_paths::deposit_payout_descriptor(&x_only(payout_key), &buyer, &seller)?
                    .script_pubkey();
            check_payout_key(payout_key, [&buyer, &seller], &payout_script)?;
        }
        Ok(())
    }

    #[test]
    fn only_a_key_controlling_the_payout_output_may_be_imported() -> Result<()> {
        let (payout_key, buyer, seller) = (key(1), x_only(key(2)), x_only(key(3)));
        let payout_script =
            script_paths::deposit_payout_descriptor(&x_only(payout_key), &buyer, &seller)?
                .script_pubkey();

        check_payout_key(payout_key, [&buyer, &seller], &payout_script)?;
        // Another key, e.g. one aggregated from a wrong share:
        assert!(matches!(
            check_payout_key(key(4), [&buyer, &seller], &payout_script),
            Err(ProtocolErrorKind::PayoutKeyMismatch)
        ));
        // The right key with the script keys swapped: another tap tree, so another output.
        assert!(matches!(
            check_payout_key(payout_key, [&seller, &buyer], &payout_script),
            Err(ProtocolErrorKind::PayoutKeyMismatch)
        ));
        Ok(())
    }
}
