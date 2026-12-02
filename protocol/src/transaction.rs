use std::collections::BTreeSet;

use bdk_wallet::bitcoin::amount::CheckedSum as _;
use bdk_wallet::bitcoin::hashes::{Hash as _, HashEngine as _, sha256};
use bdk_wallet::bitcoin::policy::MAX_STANDARD_TX_WEIGHT;
use bdk_wallet::bitcoin::psbt::ExtractTxError;
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache};
use bdk_wallet::bitcoin::taproot::{Signature, TAPROOT_ANNEX_PREFIX};
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    Address, Amount, FeeRate, Network, OutPoint, Psbt, Sequence, TapSighash, TapSighashType,
    Transaction, TxIn, TxOut, Txid, Weight, Witness, XOnlyPublicKey, absolute, consensus, relative,
};
use bdk_wallet::miniscript::DefiniteDescriptorKey;
use bdk_wallet::miniscript::psbt::PsbtInputExt as _;
use musig2::secp::Point;
use paste::paste;
use rand::RngCore;
use relative::LockTime;
use thiserror::Error;
use wallet::protocol_wallet_api::ProtocolWalletApi;

use crate::receiver::ReceiverList;
use crate::{custom_payout, psbt, timelocks};

/// TRUC (BIP 431), so that the Redirect Tx and its fee-bumping child are a package no third
/// party can pin with a large descendant (ADR-0001 D6 (e), INV-0001-07). Proposal, release-gated
/// on ADR-0001 open point 6; revert it here.
// TODO(ADR-0001 open point 6): no code builds the fee-bumping child of the Redirect Tx anchor
//  yet. It must be version 3 and at most 1000 vB, or nodes refuse the package; the wallet crate
//  owns it, for the chain watcher to broadcast.
pub const REDIRECT_TX_VERSION: Version = Version(3);
/// The version that makes a tx TRUC (BIP 431), whatever version the Redirect Tx has.
pub const TRUC_TX_VERSION: Version = Version(3);
/// The weight limit of a TRUC tx (BIP 431).
pub const MAX_TRUC_TX_WEIGHT: Weight = Weight::from_wu(40_000);

pub const ANCHOR_AMOUNT: Amount = Amount::from_sat(330);
// With P2TR outputs and 64-byte key spend signatures. Non-witness bytes: version 4, input count
// 1, 41 per input, output count 1, 43 per output, lock time 4; witness bytes: marker and flag 2,
// then 66 per input (item count, length, signature). One input and one output give 4 x 94 + 68;
// two inputs and two outputs give 4 x 178 + 134.
pub const SIGNED_FORWARDING_TX_WEIGHT: Weight = Weight::from_wu(444);
pub const SIGNED_WARNING_TX_WEIGHT: Weight = Weight::from_wu(846);
pub const SIGNED_REDIRECT_TX_BASE_WEIGHT: Weight = SIGNED_FORWARDING_TX_WEIGHT;
pub const SIGNED_CUSTOM_PAYOUT_TX_WEIGHT: Weight = Weight::from_wu(1182);
/// What a 64-byte key spend signature adds to the weight of an unsigned tx with one input: the
/// segwit marker and flag (2) and the input's witness (66).
const ONE_KEY_SPEND_WITNESS_WEIGHT: Weight = Weight::from_wu(68);

pub trait NetworkParams {
    fn warning_lock_time(&self) -> LockTime;

    fn redirect_lock_time(&self) -> LockTime;

    fn claim_lock_time(&self) -> LockTime;
}

/// Reads the profile of the network (ADR-0002): the locks a new trade on the network gets. A
/// stored trade keeps the locks it was set up with (`TimelockParams` of its record, ADR-0002 D3
/// (e)), which differ after a profile change, so code for an existing trade must not read these.
impl NetworkParams for Network {
    fn warning_lock_time(&self) -> LockTime {
        timelocks::profile(*self).timelocks.warning_lock_time()
    }

    fn redirect_lock_time(&self) -> LockTime {
        timelocks::profile(*self).timelocks.redirect_lock_time()
    }

    fn claim_lock_time(&self) -> LockTime {
        timelocks::profile(*self).timelocks.claim_lock_time()
    }
}

macro_rules! make_getter {
    ($field_name:ident: $field_type:ident) => {
        make_getter!($field_name: $field_type: $field_type);
    };
    ($field_name:ident: $field_type:ident: $base_field_type:ident) => {
        paste! {
            pub fn $field_name(&self) -> Result<&$field_type> {
                self.$field_name.as_ref().ok_or(TransactionErrorKind::[<Missing $base_field_type>])
            }
        }
    };
}

macro_rules! make_setter {
    ($field_name:ident: $field_type:ident) => {
        paste! {
            pub fn [<set_ $field_name>](&mut self, $field_name: $field_type) -> &mut Self {
                self.$field_name.get_or_insert($field_name);
                self
            }

            pub fn [<try_set_ $field_name>](&mut self, $field_name: $field_type) -> Result<&mut Self> {
                set_once(&mut self.$field_name, $field_name, stringify!($field_name))?;
                Ok(self)
            }
        }
    };
}

/// Sets a write-once field, as the `set_` methods do, but fails if a different value is already
/// set, instead of keeping the first value silently. Setting the same value again succeeds, so
/// that a retried call is harmless.
fn set_once<T: PartialEq>(field: &mut Option<T>, value: T, name: &'static str) -> Result<()> {
    match field {
        Some(old) if *old != value => Err(TransactionErrorKind::ConflictingValue(name)),
        _ => {
            field.get_or_insert(value);
            Ok(())
        }
    }
}

macro_rules! make_getter_setter {
    ($field_name:ident: $field_type:ident) => {
        make_getter!($field_name: $field_type);
        make_setter!($field_name: $field_type);
    };
}

/// Defines the stored form of a builder (ADR-0004 D3): every field, supplied or derived, as a
/// public option, so a restored builder is the one that was stored. A builder field missing from
/// the list fails to compile in `from_parts`.
macro_rules! builder_parts {
    ($builder:ident => $parts:ident { $($field:ident: $field_type:ty),* $(,)? }) => {
        #[derive(Clone, Debug, Default, Eq, PartialEq)]
        pub struct $parts {
            $(pub $field: Option<$field_type>,)*
        }

        impl $builder {
            pub fn to_parts(&self) -> $parts {
                $parts { $($field: self.$field.clone(),)* }
            }

            pub fn from_parts(parts: $parts) -> Self {
                Self { $($field: parts.$field,)* }
            }
        }
    };
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxOutput {
    pub outpoint: OutPoint,
    pub prevout: TxOut,
}

impl TxOutput {
    pub const fn new(outpoint: OutPoint, prevout: TxOut) -> Self { Self { outpoint, prevout } }

    pub(crate) fn estimated_input_weight(&self) -> Option<Weight> {
        Some(Weight::from_wu(match &self.prevout.script_pubkey {
            // Assumes a keyspend with default sighash type:
            // NOTE: We're trusting the peer to make only keyspends for P2TR Deposit inputs, since
            //  they should never be using the script paths of the outputs of previous trades (and
            //  their keychain addresses are keyspend-only anyway). To actually enforce a bound on
            //  the satisfaction weight would leak metadata and lead to consistent fee overpayment.
            //  (The worst they can do is cause the Deposit Tx to get stuck, which is impossible to
            //  prevent without additionally checking the entire ancestor tree of unconfirmed txs.)
            // weight = 230 = 4 * (36 + 1 + 4) (non-witness part) + 2 + 64 (signature)
            s if s.is_p2tr() => 230,
            // Assumes low-R nonce grinding:
            // weight = 271 = 4 * (36 + 1 + 4) (non-witness part) + 3 + 33 (pubkey) + 71 (signature)
            s if s.is_p2wpkh() => 271,
            // Other spk types are forbidden, as they lead to either tx malleability or an
            // arbitrarily long and unstructured witness program, or no standard spends:
            _ => return None
        }))
    }

    #[cfg(test)]
    pub(crate) fn mock_1_btc_coin(outpoint: &'static str) -> Self {
        let script_pubkey = bdk_wallet::bitcoin::script::Builder::new()
            .push_int(1)
            .push_slice([0; 32])
            .into_script();
        Self {
            outpoint: outpoint.parse().expect("for mocking only; assumed valid outpoint str"),
            prevout: TxOut { value: Amount::ONE_BTC, script_pubkey },
        }
    }
}

pub trait TransactionExt: Sized {
    /// # Panics
    /// Will panic if `input_index` is out of bounds
    #[must_use]
    fn with_key_spend_witness(self, input_index: usize, signature: &Signature) -> Self;

    fn key_spend_signature(&self, input_index: usize) -> Result<Signature>;

    fn find_key_spend_signature(&self, input: &TxOutput) -> Result<Signature>;

    fn check_no_dust_outputs(&self) -> Result<()>;

    /// Checks that every output pays to a P2TR, P2WPKH, P2WSH, P2PKH or P2SH script.
    fn check_standard_output_scripts(&self) -> Result<()>;

    fn check_standard_weight(&self) -> Result<()>;

    /// Checks that every input is a key spend of a P2TR output of one of `parents`, with a
    /// signature that verifies under that output's key, so the tx is valid on chain whatever key
    /// the signers aggregated. The witness must be one 64-byte signature, `SIGHASH_DEFAULT` and no
    /// annex, as the protocol signs every tx it presigns (INV-0001-12).
    fn check_key_spend_signatures(&self, parents: &[&Transaction]) -> Result<()>;
}

impl TransactionExt for Transaction {
    fn with_key_spend_witness(mut self, input_index: usize, signature: &Signature) -> Self {
        self.input[input_index].witness = Witness::p2tr_key_spend(signature);
        self
    }

    fn key_spend_signature(&self, input_index: usize) -> Result<Signature> {
        let witness = &self.tx_in(input_index)?.witness;
        match (witness.len(), witness.last()) {
            (1, Some(sl)) => {
                Ok(Signature::from_slice(sl)?)
            }
            (2, Some(sl)) if sl.starts_with(&[TAPROOT_ANNEX_PREFIX]) => {
                Ok(Signature::from_slice(witness.second_to_last().expect("len > 1"))?)
            }
            _ => Err(TransactionErrorKind::InvalidWitness)
        }
    }

    fn find_key_spend_signature(&self, input: &TxOutput) -> Result<Signature> {
        for (input_index, TxIn { previous_output, .. }) in self.input.iter().enumerate() {
            if previous_output == &input.outpoint {
                return self.key_spend_signature(input_index);
            }
        }
        Err(TransactionErrorKind::MissingSignature)
    }

    fn check_no_dust_outputs(&self) -> Result<()> {
        for (i, o) in self.output.iter().enumerate() {
            if o.value < o.script_pubkey.minimal_non_dust() {
                return Err(TransactionErrorKind::DustOutput(o.value, i));
            }
        }
        Ok(())
    }

    fn check_standard_output_scripts(&self) -> Result<()> {
        for (i, o) in self.output.iter().enumerate() {
            let s = &o.script_pubkey;
            if !(s.is_p2tr() || s.is_p2wpkh() || s.is_p2wsh() || s.is_p2pkh() || s.is_p2sh()) {
                return Err(TransactionErrorKind::NonstandardOutputScript(i));
            }
        }
        Ok(())
    }

    fn check_standard_weight(&self) -> Result<()> {
        let weight = self.weight();
        if weight.to_wu() > u64::from(MAX_STANDARD_TX_WEIGHT) {
            return Err(TransactionErrorKind::NonstandardTxWeight(weight));
        }
        Ok(())
    }

    fn check_key_spend_signatures(&self, parents: &[&Transaction]) -> Result<()> {
        let prevouts = self
            .input
            .iter()
            .map(|input| {
                let outpoint = input.previous_output;
                parents
                    .iter()
                    .find(|tx| tx.compute_txid() == outpoint.txid)
                    .and_then(|tx| tx.output.get(usize::try_from(outpoint.vout).ok()?))
                    .ok_or(TransactionErrorKind::MissingTxOutput)
            })
            .collect::<Result<Vec<_>>>()?;
        let mut cache = SighashCache::new(self);
        for (input_index, prevout) in prevouts.iter().enumerate() {
            if self.tx_in(input_index)?.witness.len() != 1 {
                return Err(TransactionErrorKind::InvalidWitness);
            }
            let signature = self.key_spend_signature(input_index)?;
            if signature.sighash_type != TapSighashType::Default {
                return Err(TransactionErrorKind::InvalidSignature(input_index));
            }
            let output_key = prevout
                .script_pubkey
                .as_bytes()
                .get(2..34)
                .filter(|_| prevout.script_pubkey.is_p2tr())
                .and_then(|x| Point::lift_x(x.try_into().ok()?).ok())
                .ok_or(TransactionErrorKind::InvalidSignature(input_index))?;
            let sighash = cache.taproot_key_spend_signature_hash(
                input_index,
                &Prevouts::All(&prevouts),
                signature.sighash_type,
            )?;
            musig2::verify_single(
                output_key,
                signature.signature.as_ref(),
                sighash.as_byte_array(),
            )
            .map_err(|_| TransactionErrorKind::InvalidSignature(input_index))?;
        }
        Ok(())
    }
}

trait WithFixedInputs<const N: usize> {
    fn inputs(&self) -> Result<[&TxOutput; N]>;

    fn tx_ins(&self, lock_time: LockTime) -> Result<[TxIn; N]> {
        let sequence = if lock_time == LockTime::ZERO {
            Sequence::ENABLE_RBF_NO_LOCKTIME
        } else {
            lock_time.to_sequence()
        };
        Ok(self.inputs()?.map(|input|
            TxIn { previous_output: input.outpoint, sequence, ..TxIn::default() }))
    }

    fn key_spend_sighash(&self, tx: &Transaction, input_index: usize) -> Result<TapSighash> {
        let prevouts = self.inputs()?.map(|input| &input.prevout);
        let prevouts = Prevouts::All(&prevouts);
        // rust-bitcoin checks the index only for ANYONECANPAY: a DEFAULT sighash encodes it as is.
        tx.tx_in(input_index)?;
        let mut cache = SighashCache::new(tx);
        Ok(cache.taproot_key_spend_signature_hash(input_index, &prevouts, TapSighashType::Default)?)
    }
}

#[derive(Default)]
pub struct DepositTxBuilder {
    // Supplied fields:
    trade_amount: Option<Amount>,
    buyers_security_deposit: Option<Amount>,
    sellers_security_deposit: Option<Amount>,
    buyer_payout_address: Option<Address>,
    seller_payout_address: Option<Address>,
    trade_fee_receivers: Option<ReceiverList>,
    fee_rate: Option<FeeRate>,
    // Externally derived fields:
    buyers_half_psbt: Option<Psbt>,
    sellers_half_psbt: Option<Psbt>,
    // Derived fields:
    psbt: Option<Psbt>,
    buyer_payout: Option<TxOutput>,
    seller_payout: Option<TxOutput>,
}

builder_parts!(DepositTxBuilder => DepositTxParts {
    trade_amount: Amount,
    buyers_security_deposit: Amount,
    sellers_security_deposit: Amount,
    buyer_payout_address: Address,
    seller_payout_address: Address,
    trade_fee_receivers: ReceiverList,
    fee_rate: FeeRate,
    buyers_half_psbt: Psbt,
    sellers_half_psbt: Psbt,
    psbt: Psbt,
    buyer_payout: TxOutput,
    seller_payout: TxOutput,
});

impl DepositTxBuilder {
    make_getter_setter!(trade_amount: Amount);
    make_getter_setter!(buyers_security_deposit: Amount);
    make_getter_setter!(sellers_security_deposit: Amount);
    make_getter_setter!(buyer_payout_address: Address);
    make_getter_setter!(seller_payout_address: Address);
    make_getter_setter!(trade_fee_receivers: ReceiverList);
    make_getter_setter!(fee_rate: FeeRate);
    make_getter_setter!(buyers_half_psbt: Psbt);
    make_getter_setter!(sellers_half_psbt: Psbt);
    make_getter!(psbt: Psbt: Transaction);
    make_getter!(buyer_payout: TxOutput: Transaction);
    make_getter!(seller_payout: TxOutput: Transaction);

    fn sellers_trade_deposit(&self) -> Result<Amount> {
        self.trade_amount()?.checked_add(*self.sellers_security_deposit()?)
            .ok_or(TransactionErrorKind::Overflow)
    }

    /// Selects the funding coins from `wallet` and locks them there, unless already done. A
    /// `redirect_reserve` adds the buyer's Redirect reserve, see
    /// [`psbt::create_half_deposit_psbt`].
    pub fn init_buyers_half_psbt(
        &mut self,
        wallet: &mut (impl ProtocolWalletApi + ?Sized),
        redirect_reserve: Option<Amount>,
        rng: &mut dyn RngCore,
    ) -> Result<&mut Self> {
        if self.buyers_half_psbt.is_some() {
            return Ok(self);
        }
        let deposit_amount = *self.buyers_security_deposit()?;
        let fee_rate = *self.fee_rate()?;
        let half_psbt = psbt::create_half_deposit_psbt(
            wallet,
            deposit_amount,
            fee_rate,
            &[],
            redirect_reserve,
            rng,
        )?;
        psbt::reserve_inputs(wallet, &half_psbt)?;
        Ok(self.set_buyers_half_psbt(half_psbt))
    }

    /// Selects the funding coins from `wallet` and locks them there, unless already done. A
    /// `redirect_reserve` adds the seller's Redirect reserve, see
    /// [`psbt::create_half_deposit_psbt`].
    pub fn init_sellers_half_psbt(
        &mut self,
        wallet: &mut (impl ProtocolWalletApi + ?Sized),
        redirect_reserve: Option<Amount>,
        rng: &mut dyn RngCore,
    ) -> Result<&mut Self> {
        if self.sellers_half_psbt.is_some() {
            return Ok(self);
        }
        let deposit_amount = self.sellers_trade_deposit()?;
        let fee_rate = *self.fee_rate()?;
        let trade_fee_receivers = self.trade_fee_receivers()?;
        let half_psbt = psbt::create_half_deposit_psbt(
            wallet,
            deposit_amount,
            fee_rate,
            trade_fee_receivers,
            redirect_reserve,
            rng,
        )?;
        psbt::reserve_inputs(wallet, &half_psbt)?;
        Ok(self.set_sellers_half_psbt(half_psbt))
    }

    pub fn compute_unsigned_tx(&mut self) -> Result<&mut Self> {
        // Its inputs are write-once, so a retry would compute the same tx. Keep the first PSBT, as
        // it may carry our signatures by now.
        if self.psbt.is_some() {
            return Ok(self);
        }
        // Check that the placeholder output & receiver outputs of each PSBT half are correct.
        let [buyer_psbt, seller_psbt] = [self.buyers_half_psbt()?, self.sellers_half_psbt()?];
        psbt::check_placeholder_output(buyer_psbt, *self.buyers_security_deposit()?)?;
        psbt::check_placeholder_output(seller_psbt, self.sellers_trade_deposit()?)?;
        psbt::check_receiver_outputs(seller_psbt, self.trade_fee_receivers()?)?;

        // Compute a raw merged PSBT.
        let target_fee_rate = *self.fee_rate()?;
        let num_receivers = self.trade_fee_receivers()?.len();
        let mut psbt = psbt::merge_psbt_halves(buyer_psbt, seller_psbt, target_fee_rate, num_receivers)?;

        // Set the payout outputs of the PSBT and shuffle all its inputs and outputs.
        let mut buyer_payout = TxOutput::new(OutPoint::null(), TxOut {
            value: self.buyers_security_deposit()?.checked_add(*self.trade_amount()?)
                .ok_or(TransactionErrorKind::Overflow)?,
            script_pubkey: self.buyer_payout_address()?.script_pubkey(),
        });
        let mut seller_payout = TxOutput::new(OutPoint::null(), TxOut {
            value: *self.sellers_security_deposit()?,
            script_pubkey: self.seller_payout_address()?.script_pubkey(),
        });
        psbt::set_payouts_and_shuffle(&mut psbt, &mut buyer_payout, &mut seller_payout);
        psbt.unsigned_tx.check_no_dust_outputs()?;
        // The peer chooses its change outputs and pays no fee for a Deposit Tx that is never
        // broadcast, so refuse one that nodes would not relay before anyone signs it.
        psbt.unsigned_tx.check_standard_output_scripts()?;
        psbt.unsigned_tx.check_standard_weight()?;

        // Initialize the computed fields.
        self.psbt = Some(psbt);
        self.buyer_payout = Some(buyer_payout);
        self.seller_payout = Some(seller_payout);
        Ok(self)
    }

    pub fn txid(&self) -> Result<&Txid> { Ok(&self.buyer_payout()?.outpoint.txid) }

    /// The Redirect reserve of the buyer or the seller in the Deposit Tx (ADR-0003 D4 (e)): the
    /// output of that trader's half right after its trade fee receivers, found by its script and
    /// its value or 1 sat more, as the merge may add one. Only for a half made with a reserve.
    /// `InvalidPsbt` unless exactly one output matches: a peer that pays our reserve's script and
    /// value too would leave it open which output the hold and the child take, so such a deposit
    /// is never signed.
    pub fn redirect_reserve(&self, of_buyer: bool) -> Result<TxOutput> {
        let (half, index) = if of_buyer {
            (self.buyers_half_psbt()?, 1)
        } else {
            (
                self.sellers_half_psbt()?,
                1 + self.trade_fee_receivers()?.len(),
            )
        };
        let own = half
            .unsigned_tx
            .output
            .get(index)
            .ok_or(TransactionErrorKind::InvalidPsbt)?;
        let most = own
            .value
            .checked_add(Amount::ONE_SAT)
            .ok_or(TransactionErrorKind::Overflow)?;
        let output = &self.psbt()?.unsigned_tx.output;
        let mut matching = output.iter().enumerate().filter(|(_, o)| {
            o.script_pubkey == own.script_pubkey && (own.value..=most).contains(&o.value)
        });
        let (vout, _) = matching.next().ok_or(TransactionErrorKind::InvalidPsbt)?;
        if matching.next().is_some() {
            return Err(TransactionErrorKind::InvalidPsbt);
        }
        Ok(TxOutput::new(
            OutPoint::new(
                *self.txid()?,
                u32::try_from(vout).map_err(|_| TransactionErrorKind::Overflow)?,
            ),
            output[vout].clone(),
        ))
    }

    pub fn sign_buyer_inputs(
        &mut self,
        wallet: &mut (impl ProtocolWalletApi + ?Sized),
    ) -> Result<&mut Self> {
        self.sign_matching_inputs(wallet, &psbt::prevout_set(self.buyers_half_psbt()?))
    }

    pub fn sign_seller_inputs(
        &mut self,
        wallet: &mut (impl ProtocolWalletApi + ?Sized),
    ) -> Result<&mut Self> {
        self.sign_matching_inputs(wallet, &psbt::prevout_set(self.sellers_half_psbt()?))
    }

    fn sign_matching_inputs(
        &mut self,
        wallet: &mut (impl ProtocolWalletApi + ?Sized),
        prevouts: &BTreeSet<OutPoint>,
    ) -> Result<&mut Self> {
        let psbt = self.psbt.as_mut().ok_or(TransactionErrorKind::MissingTransaction)?;
        wallet.sign_selected_inputs(psbt, &|o| prevouts.contains(o))?;
        Ok(self)
    }

    pub fn combine_psbts(&mut self, other: Psbt) -> Result<&mut Self> {
        self.psbt.as_mut().ok_or(TransactionErrorKind::MissingTransaction)?.combine(other)?;
        Ok(self)
    }

    pub fn signed_tx(&self) -> Result<Transaction> { psbt::extract_signed_tx(self.psbt()?) }

    /// The signed tx of our PSBT combined with `other`, leaving our PSBT as it is. Combining
    /// never replaces a signature already present, so keeping a bad one would make it stick.
    pub fn signed_tx_combined_with(&self, other: Psbt) -> Result<Transaction> {
        let mut psbt = self.psbt()?.clone();
        psbt.combine(other)?;
        psbt::extract_signed_tx(&psbt)
    }
}

/// The BIP341 `sha_outputs` of `tx`: the SHA256 of its serialized outputs.
pub fn sha_outputs(tx: &Transaction) -> sha256::Hash {
    let mut engine = sha256::Hash::engine();
    for output in &tx.output {
        engine.input(&consensus::serialize(output));
    }
    sha256::Hash::from_engine(engine)
}

/// The BIP341 key path sighash of the one Swap Tx the buyer agrees to sign: version 2,
/// nLockTime 0, the single input `seller_payout` with nSequence 0xFFFFFFFD, the outputs given by
/// their hash, `SIGHASH_DEFAULT` and no annex (ADR-0001 D3 (d), INV-0001-04). The buyer never
/// sees the outputs, so the message is computed here field by field instead of from a tx.
pub fn swap_tx_key_spend_sighash(
    seller_payout: &TxOutput,
    sha_outputs: sha256::Hash,
) -> TapSighash {
    let single_hash = |bytes: &[u8]| sha256::Hash::hash(bytes).to_byte_array();
    let mut engine = TapSighash::engine();
    engine.input(&[0x00, TapSighashType::Default as u8]); // epoch, hash type
    engine.input(&Version::TWO.0.to_le_bytes());
    engine.input(&absolute::LockTime::ZERO.to_consensus_u32().to_le_bytes());
    engine.input(&single_hash(&consensus::serialize(&seller_payout.outpoint))); // sha_prevouts
    engine.input(&single_hash(&consensus::serialize(
        &seller_payout.prevout.value,
    ))); // sha_amounts
    engine.input(&single_hash(&consensus::serialize(
        &seller_payout.prevout.script_pubkey,
    )));
    engine.input(&single_hash(&consensus::serialize(
        &Sequence::ENABLE_RBF_NO_LOCKTIME,
    )));
    engine.input(sha_outputs.as_byte_array());
    engine.input(&[0x00]); // spend type: key path, no annex
    engine.input(&0_u32.to_le_bytes()); // input index
    TapSighash::from_engine(engine)
}

#[derive(Default)]
pub struct WarningTxBuilder {
    // Supplied fields:
    buyer_input: Option<TxOutput>,
    seller_input: Option<TxOutput>,
    escrow_address: Option<Address>,
    anchor_address: Option<Address>,
    lock_time: Option<LockTime>,
    fee_rate: Option<FeeRate>,
    buyer_input_signature: Option<Signature>,
    seller_input_signature: Option<Signature>,
    // Derived fields:
    unsigned_tx: Option<Transaction>,
    signed_tx: Option<Transaction>,
    txid: Option<Txid>,
}

builder_parts!(WarningTxBuilder => WarningTxParts {
    buyer_input: TxOutput,
    seller_input: TxOutput,
    escrow_address: Address,
    anchor_address: Address,
    lock_time: LockTime,
    fee_rate: FeeRate,
    buyer_input_signature: Signature,
    seller_input_signature: Signature,
    unsigned_tx: Transaction,
    signed_tx: Transaction,
    txid: Txid,
});

impl WarningTxBuilder {
    make_getter_setter!(buyer_input: TxOutput);
    make_getter_setter!(seller_input: TxOutput);
    make_getter_setter!(escrow_address: Address);
    make_getter_setter!(anchor_address: Address);
    make_getter_setter!(lock_time: LockTime);
    make_getter_setter!(fee_rate: FeeRate);
    make_getter_setter!(buyer_input_signature: Signature);
    make_getter_setter!(seller_input_signature: Signature);
    make_getter!(unsigned_tx: Transaction);
    make_getter!(signed_tx: Transaction);
    make_getter!(txid: Txid: Transaction);

    pub fn escrow_amount(input_amounts: impl IntoIterator<Item = Amount>, fee_rate: FeeRate) -> Result<Amount> {
        (|| input_amounts.into_iter().checked_sum()?
            .checked_sub(ANCHOR_AMOUNT)?
            .checked_sub(fee_rate.checked_mul_by_weight(SIGNED_WARNING_TX_WEIGHT)?)
        )().ok_or(TransactionErrorKind::Overflow)
    }

    pub fn compute_unsigned_tx(&mut self) -> Result<&mut Self> {
        let escrow_output = TxOut {
            value: Self::escrow_amount(
                self.inputs()?.map(|input| input.prevout.value),
                *self.fee_rate()?)?,
            script_pubkey: self.escrow_address()?.script_pubkey(),
        };
        let anchor_output = TxOut {
            value: ANCHOR_AMOUNT,
            script_pubkey: self.anchor_address()?.script_pubkey(),
        };
        let tx = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: self.tx_ins(*self.lock_time()?)?.to_vec(),
            output: vec![escrow_output, anchor_output],
        };
        tx.check_no_dust_outputs()?;
        self.txid = Some(self.unsigned_tx.get_or_insert(tx).compute_txid());
        Ok(self)
    }

    pub fn escrow(&self) -> Result<TxOutput> {
        let output = self.unsigned_tx()?.output[0].clone();
        Ok(TxOutput::new(OutPoint::new(*self.txid()?, 0), output))
    }

    pub fn buyer_input_sighash(&self) -> Result<TapSighash> {
        self.key_spend_sighash(self.unsigned_tx()?, 0)
    }

    pub fn seller_input_sighash(&self) -> Result<TapSighash> {
        self.key_spend_sighash(self.unsigned_tx()?, 1)
    }

    pub fn compute_signed_tx(&mut self) -> Result<&mut Self> {
        let tx = self.unsigned_tx()?.clone()
            .with_key_spend_witness(0, self.buyer_input_signature()?)
            .with_key_spend_witness(1, self.seller_input_signature()?);
        tx.check_standard_weight()?;
        tx.check_no_dust_outputs()?;
        self.signed_tx.get_or_insert(tx);
        Ok(self)
    }
}

impl WithFixedInputs<2> for WarningTxBuilder {
    fn inputs(&self) -> Result<[&TxOutput; 2]> { Ok([self.buyer_input()?, self.seller_input()?]) }
}

#[derive(Default)]
pub struct RedirectTxBuilder {
    // Supplied fields:
    input: Option<TxOutput>,
    receivers: Option<ReceiverList>,
    anchor_address: Option<Address>,
    lock_time: Option<LockTime>,
    input_signature: Option<Signature>,
    // Derived fields:
    unsigned_tx: Option<Transaction>,
    signed_tx: Option<Transaction>,
    txid: Option<Txid>,
}

builder_parts!(RedirectTxBuilder => RedirectTxParts {
    input: TxOutput,
    receivers: ReceiverList,
    anchor_address: Address,
    lock_time: LockTime,
    input_signature: Signature,
    unsigned_tx: Transaction,
    signed_tx: Transaction,
    txid: Txid,
});

impl RedirectTxBuilder {
    make_getter_setter!(input: TxOutput);
    make_getter_setter!(receivers: ReceiverList);
    make_getter_setter!(anchor_address: Address);
    make_getter_setter!(lock_time: LockTime);
    make_getter_setter!(input_signature: Signature);
    make_getter!(unsigned_tx: Transaction);
    make_getter!(signed_tx: Transaction);
    make_getter!(txid: Txid: Transaction);

    pub fn available_amount_msat(escrow_amount: Amount, fee_rate: FeeRate) -> Result<u64> {
        (|| {
            let redirection_tx_base_fee = fee_rate.to_sat_per_kwu()
                .checked_mul(SIGNED_REDIRECT_TX_BASE_WEIGHT.to_wu())?;
            escrow_amount
                .checked_sub(ANCHOR_AMOUNT)?
                .to_sat().checked_mul(1000)?
                .checked_sub(redirection_tx_base_fee)
        })().ok_or(TransactionErrorKind::Overflow)
    }

    pub fn compute_unsigned_tx(&mut self) -> Result<&mut Self> {
        let mut output = Vec::with_capacity(self.receivers()?.len() + 1);
        output.extend(self.receivers()?.iter().map(TxOut::from));
        output.push(TxOut {
            value: ANCHOR_AMOUNT,
            script_pubkey: self.anchor_address()?.script_pubkey(),
        });
        let tx = Transaction {
            version: REDIRECT_TX_VERSION,
            lock_time: absolute::LockTime::ZERO,
            input: self.tx_ins(*self.lock_time()?)?.to_vec(),
            output,
        };
        tx.check_no_dust_outputs()?;
        // Refuse a receiver list that is too long before anyone signs.
        check_truc_weight(&tx, tx.weight() + ONE_KEY_SPEND_WITNESS_WEIGHT)?;
        self.txid = Some(self.unsigned_tx.get_or_insert(tx).compute_txid());
        Ok(self)
    }

    pub fn input_sighash(&self) -> Result<TapSighash> {
        self.key_spend_sighash(self.unsigned_tx()?, 0)
    }

    pub fn compute_signed_tx(&mut self) -> Result<&mut Self> {
        let tx = self.unsigned_tx()?.clone().with_key_spend_witness(0, self.input_signature()?);
        tx.check_standard_weight()?;
        check_truc_weight(&tx, tx.weight())?;
        tx.check_no_dust_outputs()?;
        self.signed_tx.get_or_insert(tx);
        Ok(self)
    }
}

fn check_truc_weight(tx: &Transaction, weight: Weight) -> Result<()> {
    if tx.version == TRUC_TX_VERSION && weight > MAX_TRUC_TX_WEIGHT {
        return Err(TransactionErrorKind::NonstandardTxWeight(weight));
    }
    Ok(())
}

impl WithFixedInputs<1> for RedirectTxBuilder {
    fn inputs(&self) -> Result<[&TxOutput; 1]> { Ok([self.input()?]) }
}

#[derive(Default)]
pub struct ForwardingTxBuilder {
    // Supplied fields:
    input: Option<TxOutput>,
    payout_address: Option<Address>,
    lock_time: Option<LockTime>,
    fee_rate: Option<FeeRate>,
    input_signature: Option<Signature>,
    // Derived fields:
    unsigned_tx: Option<Transaction>,
    signed_tx: Option<Transaction>,
}

builder_parts!(ForwardingTxBuilder => ForwardingTxParts {
    input: TxOutput,
    payout_address: Address,
    lock_time: LockTime,
    fee_rate: FeeRate,
    input_signature: Signature,
    unsigned_tx: Transaction,
    signed_tx: Transaction,
});

pub type SwapTxBuilder = ForwardingTxBuilder;
pub type ClaimTxBuilder = ForwardingTxBuilder;
pub type PenaltyTxBuilder = ForwardingTxBuilder;

impl ForwardingTxBuilder {
    make_getter_setter!(input: TxOutput);
    make_getter_setter!(payout_address: Address);
    make_getter_setter!(lock_time: LockTime);
    make_getter_setter!(fee_rate: FeeRate);
    make_getter_setter!(input_signature: Signature);
    make_getter!(unsigned_tx: Transaction);
    make_getter!(signed_tx: Transaction);

    pub fn disable_lock_time(&mut self) -> &mut Self { self.set_lock_time(LockTime::ZERO) }

    fn payout_amount(input_amount: Amount, fee_rate: FeeRate) -> Option<Amount> {
        input_amount.checked_sub(fee_rate.checked_mul_by_weight(SIGNED_FORWARDING_TX_WEIGHT)?)
    }

    pub fn compute_unsigned_tx(&mut self) -> Result<&mut Self> {
        let output = vec![TxOut {
            value: Self::payout_amount(self.input()?.prevout.value, *self.fee_rate()?)
                .ok_or(TransactionErrorKind::Overflow)?,
            script_pubkey: self.payout_address()?.script_pubkey(),
        }];
        let tx = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: self.tx_ins(*self.lock_time()?)?.to_vec(),
            output,
        };
        tx.check_no_dust_outputs()?;
        self.unsigned_tx.get_or_insert(tx);
        Ok(self)
    }

    pub fn input_sighash(&self) -> Result<TapSighash> {
        self.key_spend_sighash(self.unsigned_tx()?, 0)
    }

    pub fn compute_signed_tx(&mut self) -> Result<&mut Self> {
        let tx = self.unsigned_tx()?.clone().with_key_spend_witness(0, self.input_signature()?);
        tx.check_standard_weight()?;
        tx.check_no_dust_outputs()?;
        self.signed_tx.get_or_insert(tx);
        Ok(self)
    }
}

impl WithFixedInputs<1> for ForwardingTxBuilder {
    fn inputs(&self) -> Result<[&TxOutput; 1]> { Ok([self.input()?]) }
}

type Descriptor = bdk_wallet::miniscript::Descriptor<DefiniteDescriptorKey>;

#[derive(Default)]
pub struct CustomPayoutTxBuilder {
    // Supplied fields:
    buyer_input: Option<TxOutput>,
    seller_input: Option<TxOutput>,
    buyer_input_descriptor: Option<Descriptor>,
    seller_input_descriptor: Option<Descriptor>,
    buyer_payout_address: Option<Address>,
    seller_payout_address: Option<Address>,
    seller_payout_amount_excluding_fee: Option<Amount>,
    fee_rate: Option<FeeRate>,
    // Derived fields:
    psbt: Option<Psbt>,
}

builder_parts!(CustomPayoutTxBuilder => CustomPayoutTxParts {
    buyer_input: TxOutput,
    seller_input: TxOutput,
    buyer_input_descriptor: Descriptor,
    seller_input_descriptor: Descriptor,
    buyer_payout_address: Address,
    seller_payout_address: Address,
    seller_payout_amount_excluding_fee: Amount,
    fee_rate: FeeRate,
    psbt: Psbt,
});

impl CustomPayoutTxBuilder {
    make_getter_setter!(buyer_input: TxOutput);
    make_getter_setter!(seller_input: TxOutput);
    make_getter_setter!(buyer_input_descriptor: Descriptor);
    make_getter_setter!(seller_input_descriptor: Descriptor);
    make_getter_setter!(buyer_payout_address: Address);
    make_getter_setter!(seller_payout_address: Address);
    make_getter_setter!(seller_payout_amount_excluding_fee: Amount);
    make_getter_setter!(fee_rate: FeeRate);
    make_getter!(psbt: Psbt: Transaction);

    fn payout_amounts(
        input_amounts: impl IntoIterator<Item = Amount>,
        seller_payout_amount_excluding_fee: Amount,
        signed_tx_weight: Weight,
        fee_rate: FeeRate,
    ) -> Option<[Amount; 2]> {
        let total_fee = fee_rate.checked_mul_by_weight(signed_tx_weight)?;
        let seller_payout = seller_payout_amount_excluding_fee
            .checked_sub(total_fee / 2)?;
        let buyer_payout = input_amounts.into_iter().checked_sum()?.checked_sub(seller_payout)?
            .checked_sub(total_fee)?;
        Some([buyer_payout, seller_payout])
    }

    /// The weight of the signed tx, which its fee pays for: the fixed weight of a payout to two
    /// P2TR outputs, corrected for payout addresses that in exceptional cases are not P2TR.
    pub fn signed_tx_weight(&self) -> Result<Weight> {
        const P2TR_SPK_WEIGHT: Weight = Weight::from_wu(34 * 4);
        let buyer_payout_spk = self.buyer_payout_address()?.script_pubkey();
        let seller_payout_spk = self.seller_payout_address()?.script_pubkey();
        Ok(SIGNED_CUSTOM_PAYOUT_TX_WEIGHT
            + Weight::from_wu_usize(buyer_payout_spk.len() * 4) - P2TR_SPK_WEIGHT
            + Weight::from_wu_usize(seller_payout_spk.len() * 4) - P2TR_SPK_WEIGHT)
    }

    pub fn compute_unsigned_tx(&mut self) -> Result<&mut Self> {
        let buyer_payout_spk = self.buyer_payout_address()?.script_pubkey();
        let seller_payout_spk = self.seller_payout_address()?.script_pubkey();
        let signed_tx_weight = self.signed_tx_weight()?;

        let [buyer_payout_amount, seller_payout_amount] = Self::payout_amounts(
            self.inputs()?.map(|input| input.prevout.value),
            *self.seller_payout_amount_excluding_fee()?,
            signed_tx_weight,
            *self.fee_rate()?,
        ).ok_or(TransactionErrorKind::Overflow)?;
        let buyer_payout = TxOut {
            value: buyer_payout_amount,
            script_pubkey: buyer_payout_spk,
        };
        let seller_payout = TxOut {
            value: seller_payout_amount,
            script_pubkey: seller_payout_spk,
        };
        let tx = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: self.tx_ins(LockTime::ZERO)?.to_vec(),
            output: vec![buyer_payout, seller_payout],
        };
        tx.check_no_dust_outputs()?;
        tx.check_standard_output_scripts()?;
        tx.check_standard_weight()?;
        let mut psbt = Psbt::from_unsigned_tx(tx).expect("tx is unsigned by construction");
        psbt.inputs[0].witness_utxo = Some(self.buyer_input()?.prevout.clone());
        psbt.inputs[1].witness_utxo = Some(self.seller_input()?.prevout.clone());
        psbt.inputs[0].update_with_descriptor_unchecked(self.buyer_input_descriptor()?)?;
        psbt.inputs[1].update_with_descriptor_unchecked(self.seller_input_descriptor()?)?;
        self.psbt = Some(psbt);
        Ok(self)
    }

    pub fn sign_partial(
        &mut self,
        wallet: &mut (impl ProtocolWalletApi + ?Sized),
    ) -> Result<&mut Self> {
        let psbt = self.psbt.as_mut().ok_or(TransactionErrorKind::MissingTransaction)?;
        wallet.sign_selected_inputs(psbt, &|_| true)?;
        Ok(self)
    }

    /// A copy of this builder with `seller_payout_amount_excluding_fee` and `fee_rate` in place of
    /// ours, its unsigned tx computed and nothing signed: a draft that changes nothing here, so a
    /// payout that does not build leaves this builder as it was (ADR-0006 D4).
    pub fn draft(
        &self,
        seller_payout_amount_excluding_fee: Amount,
        fee_rate: FeeRate,
    ) -> Result<Self> {
        let mut parts = self.to_parts();
        parts.seller_payout_amount_excluding_fee = Some(seller_payout_amount_excluding_fee);
        parts.fee_rate = Some(fee_rate);
        parts.psbt = None;
        let mut draft = Self::from_parts(parts);
        draft.compute_unsigned_tx()?;
        Ok(draft)
    }

    /// The signed tx from our signed PSBT and the peer's two signatures; see
    /// [`custom_payout::finalize`].
    pub fn finalize_with_peer_signatures(
        &self,
        peers_psbt: &Psbt,
        my_key: &XOnlyPublicKey,
        peer_key: &XOnlyPublicKey,
    ) -> Result<Transaction> {
        custom_payout::finalize(self.psbt()?, peers_psbt, my_key, peer_key)
    }

    /// See [`custom_payout::verify_signed`].
    pub fn verify_signed_tx(&self, tx: &Transaction) -> Result<()> {
        custom_payout::verify_signed(self.psbt()?, tx)
    }

    /// See [`custom_payout::verify_own_signatures`].
    pub fn verify_own_signatures(&self, my_key: &XOnlyPublicKey) -> Result<()> {
        custom_payout::verify_own_signatures(self.psbt()?, my_key)
    }

    /// The signed tx of a PSBT that this builder signed with both traders' keys itself, as a test
    /// or a single-process driver can. A peer's PSBT is never merged in: it goes through
    /// [`Self::finalize_with_peer_signatures`] (ADR-0006 D5).
    pub fn signed_tx(&self) -> Result<Transaction> { psbt::extract_signed_tx(self.psbt()?) }
}

impl WithFixedInputs<2> for CustomPayoutTxBuilder {
    fn inputs(&self) -> Result<[&TxOutput; 2]> { Ok([self.buyer_input()?, self.seller_input()?]) }
}

pub(crate) type Result<T, E = TransactionErrorKind> = std::result::Result<T, E>;

#[derive(Error, Debug)]
#[error(transparent)]
#[non_exhaustive]
pub enum TransactionErrorKind {
    #[error("missing lock time")]
    MissingLockTime,
    #[error("missing tx output")]
    MissingTxOutput,
    #[error("missing descriptor")]
    MissingDescriptor,
    #[error("missing address")]
    MissingAddress,
    #[error("missing BTC amount")]
    MissingAmount,
    #[error("missing receiver list")]
    MissingReceiverList,
    #[error("missing fee rate")]
    MissingFeeRate,
    #[error("missing PSBT")]
    MissingPsbt,
    #[error("missing transaction")]
    MissingTransaction,
    #[error("missing signature")]
    MissingSignature,
    #[error("overflow")]
    Overflow,
    #[error("invalid witness")]
    InvalidWitness,
    #[error("invalid PSBT")]
    InvalidPsbt,
    #[error("a different {0} was already set")]
    ConflictingValue(&'static str),
    #[error("dust output of {0} at index {1}")]
    DustOutput(Amount, usize),
    #[error("transaction weight {0} exceeds policy maximum")]
    NonstandardTxWeight(Weight),
    #[error("nonstandard output script at index {0}")]
    NonstandardOutputScript(usize),
    #[error("the signature of input {0} does not verify under the key of the output it spends")]
    InvalidSignature(usize),
    #[error("the claim leaf and the internal key do not give the escrow's output key")]
    ClaimLeafMismatch,
    #[error("the peer's PSBT {0}")]
    UntrustedPsbt(&'static str),
    AddressParse(#[from] bdk_wallet::bitcoin::address::ParseError),
    Taproot(#[from] bdk_wallet::bitcoin::sighash::TaprootError),
    InputsIndex(#[from] bdk_wallet::bitcoin::transaction::InputsIndexError),
    SigFromSlice(#[from] bdk_wallet::bitcoin::taproot::SigFromSliceError),
    Psbt(#[from] bdk_wallet::bitcoin::psbt::Error),
    ExtractTx(#[from] Box<ExtractTxError>),
    Miniscript(#[from] bdk_wallet::miniscript::Error),
    Conversion(#[from] bdk_wallet::miniscript::descriptor::ConversionError),
    Wallet(#[from] wallet::error::WalletErrorKind),
}

impl From<ExtractTxError> for TransactionErrorKind {
    fn from(error: ExtractTxError) -> Self { Box::new(error).into() }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bdk_wallet::bitcoin::consensus;
    use bdk_wallet::bitcoin::hex::test_hex_unwrap as hex;
    use bdk_wallet::bitcoin::secp256k1::schnorr;
    use bdk_wallet::bitcoin::taproot::TapLeafHash;
    use const_format::str_index;
    use rand::SeedableRng as _;
    use rand_chacha::ChaCha20Rng;

    use super::*;
    use crate::mocks::{mock_buyer_trade_wallet, mock_seller_trade_wallet};
    use crate::receiver::Receiver;
    use crate::script_paths::deposit_payout_descriptor;

    // Valid signed txs pulled from an integration test run. We should be able to rebuild them exactly...

    //noinspection SpellCheckingInspection
    const SIGNED_DEPOSIT_TX: &str = "\
        0200000000010300236055317618f2c54bd6a20f7e0a55bed37fb39ebd65e946ebbb5b575486650000000000fdffffff\
        23f5cc956695307d15a860d166ac2ef3f6130a565f78c6118fb78dec72cc5e4a0000000000fdffffffa3e0fd235828ce\
        bebd1f4f69b4067d59b59b65d472276749965e13b9a03c3b370100000000fdffffff0470769303000000002251203bcd\
        ca25f304ba34cf38bc37f5d4e79262b258c7c33a51673817e1cae3c6a53cf3a7c4040000000022512044245eb9ee6429\
        7d0a5e3bdb29f15af3352e8b69cd9dbaa2a0ac35d345d15bff003b58080000000022512050ae873bc1665acda868f35e\
        205cbac0d37e71ad2c1ff8930f2cf1de9b7c131b002d3101000000002251206667c68404a48b32eb80a4d117d96c8310\
        6d02ca0d8fccd6ba0348aaacf4aa260140f631ae99b4743315b237af9c48ae1f9bb87b6c5404e84d8e3907269218d1bb\
        a54c397158aa233fd3f2227f4dc46922ef62eb8cc39a06b7a339b33e2401d512c101402376111ed79dac9ff6f2d85dfe\
        57d142f6075f4df9381aeab87a9414774252247555f791ddf82354a3d73fa24955f6c5330ae44b2b238fa74be2eee9a4\
        6fcb720140637f4a624bfc46bdb52e01b923d157a97148210f1a2669716815d3249c61567317d543868698f30130e0aa\
        f693ce265c544e3db5eda568bffb6ccd03d25a31df00000000";

    //noinspection SpellCheckingInspection
    const SIGNED_SWAP_TX: &str = "\
        0200000000010123a9879fc1262d360aaee74c72610cc5d5cf326fbc8d3656b51f34ad800909440300000000fdffffff\
        0118293101000000002251204d19b6cd267c57f719f2f3f01c2ce230505e053a0d20884f4aa9115ebff3338d01400555\
        c9a53b9f233186937e090d6116dd0e5215742ed56d44bd7dce0c10b40cf4c61a573b1fd1f68ca386f7ea9e420f8bd3c2\
        552a661222e1792d63caaad3353200000000";

    //noinspection SpellCheckingInspection
    const SIGNED_SELLERS_WARNING_TX: &str = "\
        0200000000010223a9879fc1262d360aaee74c72610cc5d5cf326fbc8d3656b51f34ad80090944020000000002000000\
        23a9879fc1262d360aaee74c72610cc5d5cf326fbc8d3656b51f34ad8009094403000000000200000002ce6289090000\
        00002251206667c68404a48b32eb80a4d117d96c83106d02ca0d8fccd6ba0348aaacf4aa264a01000000000000225120\
        4d19b6cd267c57f719f2f3f01c2ce230505e053a0d20884f4aa9115ebff3338d0140623b8be648c7fb330062ae29c30e\
        9cc13c7a18b756095490c6f673f900c56a8ba0759711fe395a5b98e053dd1e3bc39dbe2d5c2c1f162d9ab5f24144f61d\
        31810140bcc2a8b0aab906ae6f32444c4e7ac163153d134f1075a4153fe735fd83ff9e172b16b14efd5cb5995f1e3553\
        c9ceed572a3419e4aab7a2dd86cdb440181c597000000000";

    //noinspection SpellCheckingInspection
    /// As broadcast in an integration run, with version 2. The signature is valid for this tx.
    const SIGNED_BUYERS_REDIRECT_TX_V2: &str = "\
        02000000000101f703021407bbdc217f56b8256dd620e0252cc83eb9eacba7370b96091ccc20c60000000000fdffffff\
        0388d2b8050000000022512039ee586be03c9d1cddbffc83e874f4b38212fd841fdfef2dcc94fb8b5abf32df5c8cd003\
        00000000225120bdfe7695e32dfa072d8e561951925f3aff300d953cee127884b428de6b63d68c4a0100000000000022\
        51206661819664b49934b8a84a665b6d61c1d36a4537bb0fe074843864abd21aa0dd01407881f2345129f9305e4efe84\
        5d043ba98d0538352ffc6a50db35ca661b50ba6fd3e5553bdc71e27ba274ce0b862db53dde316da92614b91e8208fe1e\
        164ae0b400000000";
    /// The version 3 Redirect Tx the builder makes from the same inputs. The signature is carried
    /// over from the version 2 tx and is therefore invalid; the builder does not check it.
    const BUYERS_REDIRECT_TX_V3_WITH_V2_SIGNATURE: &str =
        const_format::concatcp!("03", str_index!(SIGNED_BUYERS_REDIRECT_TX_V2, 2..));

    //noinspection SpellCheckingInspection
    const SIGNED_SELLERS_CLAIM_TX: &str = "\
        02000000000101f703021407bbdc217f56b8256dd620e0252cc83eb9eacba7370b96091ccc20c6000000000002000000\
        01e65e8909000000002251204d19b6cd267c57f719f2f3f01c2ce230505e053a0d20884f4aa9115ebff3338d0140b1ec\
        0464f04ced9ce0d5715f3740b24fd4226f72c2d990b2bbdad29898e15051082ffc3f3626170a992e7a5a8b48fffd58e4\
        e5520b2c45d5b09a6f07c4c2a2dc00000000";

    const SWAP_TX_SIGNATURE: &str = str_index!(SIGNED_SWAP_TX, 188..316);
    const SELLERS_WARNING_TX_BUYER_INPUT_SIGNATURE: &str = str_index!(SIGNED_SELLERS_WARNING_TX, 356..484);
    const SELLERS_WARNING_TX_SELLER_INPUT_SIGNATURE: &str = str_index!(SIGNED_SELLERS_WARNING_TX, 488..616);
    const BUYERS_REDIRECT_TX_SIGNATURE: &str =
        str_index!(BUYERS_REDIRECT_TX_V3_WITH_V2_SIGNATURE, 360..488);
    const SELLERS_CLAIM_TX_SIGNATURE: &str = str_index!(SIGNED_SELLERS_CLAIM_TX, 188..316);

    //noinspection SpellCheckingInspection
    #[test]
    fn test_txids() {
        let deposit_tx = tx(SIGNED_DEPOSIT_TX);
        let swap_tx = tx(SIGNED_SWAP_TX);
        let warning_tx = tx(SIGNED_SELLERS_WARNING_TX);
        let redirect_tx = tx(BUYERS_REDIRECT_TX_V3_WITH_V2_SIGNATURE);
        let claim_tx = tx(SIGNED_SELLERS_CLAIM_TX);

        let [deposit_txid, swap_txid, warning_txid, redirect_txid, claim_txid] =
            [&deposit_tx, &swap_tx, &warning_tx, &redirect_tx, &claim_tx].map(Transaction::compute_txid);

        assert_eq!("44090980ad341fb556368dbc6f32cfd5c50c61724ce7ae0a362d26c19f87a923", deposit_txid.to_string());
        assert_eq!("41e2045e54060bfe2e094e76a7ce4fbd7185384d34afcb77353cd359b465c93d", swap_txid.to_string());
        assert_eq!("c620cc1c09960b37a7cbeab93ec82c25e020d66d25b8567f21dcbb07140203f7", warning_txid.to_string());
        assert_eq!(
            "8e69384c81b5a70f234b8415e42c5415970ed764084af50a93c630b33c4642f8",
            redirect_txid.to_string()
        );
        assert_eq!(
            "ecdb3995689d8e23e4c467692ab400af66eb9f5a35b99753ee3bfdaa10b0b1d6",
            tx(SIGNED_BUYERS_REDIRECT_TX_V2).compute_txid().to_string()
        );
        assert_eq!("81be3cf683c4a65979bbbe35264c8d0e4cd6fe33e80d094463f13ecf4d5eb2df", claim_txid.to_string());
    }

    #[test]
    fn signed_fixture_txs_verify_against_their_parents() -> Result<()> {
        let deposit_tx = tx(SIGNED_DEPOSIT_TX);
        let warning_tx = tx(SIGNED_SELLERS_WARNING_TX);
        tx(SIGNED_SWAP_TX).check_key_spend_signatures(&[&deposit_tx])?;
        warning_tx.check_key_spend_signatures(&[&deposit_tx])?;
        tx(SIGNED_BUYERS_REDIRECT_TX_V2).check_key_spend_signatures(&[&deposit_tx, &warning_tx])?;
        tx(SIGNED_SELLERS_CLAIM_TX).check_key_spend_signatures(&[&warning_tx])?;
        assert!(matches!(
            tx(BUYERS_REDIRECT_TX_V3_WITH_V2_SIGNATURE).check_key_spend_signatures(&[&warning_tx]),
            Err(TransactionErrorKind::InvalidSignature(0))
        ));
        Ok(())
    }

    #[test]
    fn a_key_spend_that_does_not_verify_against_its_parent_is_refused() {
        let [deposit_tx, warning_tx] = [SIGNED_DEPOSIT_TX, SIGNED_SELLERS_WARNING_TX].map(tx);
        let claim_tx = tx(SIGNED_SELLERS_CLAIM_TX);

        assert!(matches!(
            claim_tx.check_key_spend_signatures(&[&deposit_tx]),
            Err(TransactionErrorKind::MissingTxOutput)
        ));

        let mut other_amount = warning_tx.clone();
        other_amount.output[0].value -= Amount::ONE_SAT;
        let mut other_tx = claim_tx.clone();
        other_tx.input[0].previous_output.txid = other_amount.compute_txid();
        assert!(matches!(
            other_tx.check_key_spend_signatures(&[&other_amount]),
            Err(TransactionErrorKind::InvalidSignature(0))
        ));

        let mut tampered = claim_tx.clone();
        let mut signature = tampered.input[0].witness.nth(0).unwrap().to_vec();
        signature[63] ^= 1;
        tampered.input[0].witness = Witness::from_slice(&[signature]);
        assert!(matches!(
            tampered.check_key_spend_signatures(&[&warning_tx]),
            Err(TransactionErrorKind::InvalidSignature(0))
        ));

        let mut script_path = claim_tx;
        script_path.input[0].witness = Witness::from_slice(&[[1; 64], [2; 64]]);
        assert!(matches!(
            script_path.check_key_spend_signatures(&[&warning_tx]),
            Err(TransactionErrorKind::InvalidWitness)
        ));
    }

    #[test]
    fn a_valid_key_spend_of_another_sighash_type_or_with_an_annex_is_refused() -> Result<()> {
        // INV-0001-12: every presigned tx carries one 64-byte signature. Signatures of another
        // type, or with an annex, that are valid on chain are still refused.
        use bdk_wallet::bitcoin::key::{Keypair, Secp256k1, TweakedPublicKey};
        use bdk_wallet::bitcoin::{ScriptBuf, secp256k1};

        let secp = Secp256k1::new();
        let keypair = Keypair::from_seckey_slice(&secp, &[7; 32]).unwrap();
        let output_key = TweakedPublicKey::dangerous_assume_tweaked(keypair.x_only_public_key().0);
        let parent = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::ONE_BTC,
                script_pubkey: ScriptBuf::new_p2tr_tweaked(output_key),
            }],
        };
        let unsigned = Transaction {
            input: vec![TxIn {
                previous_output: OutPoint::new(parent.compute_txid(), 0),
                ..TxIn::default()
            }],
            ..parent.clone()
        };
        let signed = |sighash_type, annex: Option<&[u8]>| -> Result<Transaction> {
            let mut cache = SighashCache::new(&unsigned);
            let sighash = match annex {
                Some(annex) => cache.taproot_signature_hash(
                    0,
                    &Prevouts::All(&parent.output),
                    Some(bdk_wallet::bitcoin::sighash::Annex::new(annex).unwrap()),
                    None,
                    sighash_type,
                )?,
                None => cache.taproot_key_spend_signature_hash(
                    0,
                    &Prevouts::All(&parent.output),
                    sighash_type,
                )?,
            };
            let message = secp256k1::Message::from_digest(sighash.to_byte_array());
            let signature = Signature {
                signature: secp.sign_schnorr_no_aux_rand(&message, &keypair),
                sighash_type,
            };
            let mut tx = unsigned.clone();
            tx.input[0].witness = Witness::p2tr_key_spend(&signature);
            if let Some(annex) = annex {
                tx.input[0].witness.push(annex);
            }
            Ok(tx)
        };

        signed(TapSighashType::Default, None)?.check_key_spend_signatures(&[&parent])?;
        assert!(matches!(
            signed(TapSighashType::All, None)?.check_key_spend_signatures(&[&parent]),
            Err(TransactionErrorKind::InvalidSignature(0))
        ));
        assert!(matches!(
            signed(TapSighashType::Default, Some(&[TAPROOT_ANNEX_PREFIX, 1]))?
                .check_key_spend_signatures(&[&parent]),
            Err(TransactionErrorKind::InvalidWitness)
        ));
        Ok(())
    }

    #[test]
    fn a_deposit_tx_with_a_peer_output_nodes_would_not_relay_is_refused() -> Result<()> {
        // A change output of the peer's half with a nonstandard script.
        let mut rng = ChaCha20Rng::from_seed([0x96; 32]);
        let mut builder = DepositTxBuilder::default();
        builder
            .set_trade_amount(Amount::from_sat(119_999_984))
            .set_buyers_security_deposit(Amount::from_sat(20_000_016))
            .set_sellers_security_deposit(Amount::from_sat(20_000_000))
            .set_buyer_payout_address(
                "bcrt1p2zhgww7pvedvm2rg7d0zqh96crfhuudd9s0l3yc09ncaaxmuzvds5zhh8t"
                    .parse::<Address<_>>()?
                    .assume_checked(),
            )
            .set_seller_payout_address(
                "bcrt1pvenudpqy5j9n96uq5ng30ktvsvgx6qk2pk8ue446qdy24t854gnq5sp2l6"
                    .parse::<Address<_>>()?
                    .assume_checked(),
            )
            .set_trade_fee_receivers(ReceiverList::default())
            .set_fee_rate(FeeRate::from_sat_per_kwu(5158))
            .init_buyers_half_psbt(&mut mock_buyer_trade_wallet(), None, &mut rng)?;
        let mut sellers_half = DepositTxBuilder::default();
        sellers_half
            .set_trade_amount(Amount::from_sat(119_999_984))
            .set_sellers_security_deposit(Amount::from_sat(20_000_000))
            .set_trade_fee_receivers(ReceiverList::default())
            .set_fee_rate(FeeRate::from_sat_per_kwu(5158))
            .init_sellers_half_psbt(&mut mock_seller_trade_wallet(), None, &mut rng)?;
        let mut half = sellers_half.sellers_half_psbt()?.clone();
        assert!(
            half.unsigned_tx.output.len() > 1,
            "the seller's half has change"
        );
        let change = half.unsigned_tx.output.last_mut().expect("change");
        // A bare OP_TRUE: shorter than the P2TR change, so the half still pays enough fee.
        change.script_pubkey = bdk_wallet::bitcoin::ScriptBuf::from_bytes(vec![0x51]);
        builder.set_sellers_half_psbt(half);

        assert!(matches!(
            builder.compute_unsigned_tx(),
            Err(TransactionErrorKind::NonstandardOutputScript(_))
        ));
        assert!(builder.psbt().is_err());
        Ok(())
    }

    #[test]
    fn test_deposit_tx_builder() -> Result<()> {
        let builder = filled_deposit_tx_builder(false)?;
        let signed_tx = builder.signed_tx()?;

        assert_eq!(tx(SIGNED_DEPOSIT_TX), signed_tx);
        Ok(())
    }

    #[test]
    fn test_swap_tx_builder() -> Result<()> {
        let builder = filled_swap_tx_builder(&filled_deposit_tx_builder(false)?)?;
        let signed_tx = builder.signed_tx()?;

        assert_eq!(&tx(SIGNED_SWAP_TX), signed_tx);
        Ok(())
    }

    #[test]
    fn test_warning_tx_builder() -> Result<()> {
        let builder = filled_warning_tx_builder(&filled_deposit_tx_builder(false)?)?;
        let signed_tx = builder.signed_tx()?;

        assert_eq!(&tx(SIGNED_SELLERS_WARNING_TX), signed_tx);
        Ok(())
    }

    #[test]
    fn test_redirect_tx_builder() -> Result<()> {
        let builder = filled_redirect_tx_builder(
            &filled_warning_tx_builder(&filled_deposit_tx_builder(false)?)?)?;
        let signed_tx = builder.signed_tx()?;

        assert_eq!(&tx(BUYERS_REDIRECT_TX_V3_WITH_V2_SIGNATURE), signed_tx);
        Ok(())
    }

    /// rust-bitcoin encodes the input index of a `SIGHASH_DEFAULT` key spend sighash without
    /// checking it against the tx, so an index past the inputs would sign a message for an input
    /// that does not exist.
    #[test]
    fn key_spend_sighash_refuses_an_out_of_range_input_index() -> Result<()> {
        let builder = filled_redirect_tx_builder(&filled_warning_tx_builder(
            &filled_deposit_tx_builder(false)?,
        )?)?;
        let tx = builder.unsigned_tx()?;
        assert_eq!(tx.input.len(), 1);

        builder.key_spend_sighash(tx, 0)?;
        let err = builder
            .key_spend_sighash(tx, 1)
            .expect_err("there is no input 1");
        assert!(
            matches!(err, TransactionErrorKind::InputsIndex(_)),
            "{err:?}"
        );
        Ok(())
    }

    //noinspection SpellCheckingInspection
    #[test]
    fn redirect_tx_fee_matches_its_weight_at_the_output_count_boundary() -> Result<()> {
        // From 253 outputs on, that is 252 receivers and the anchor, the output count takes
        // three bytes instead of one.
        use crate::receiver::REDIRECT_TX_EXTRA_OUTPUTS;
        let warning_tx_builder = filled_warning_tx_builder(&filled_deposit_tx_builder(false)?)?;
        let receiver_address = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"
            .parse::<Address<_>>()?
            .require_network(Network::Regtest)?;
        let anchor_address = "bcrt1pvescr9nykjvnfw9gffn9kmtpc8fk53fhhv87qayy8pj2h5s65rwsjm9ja4"
            .parse::<Address<_>>()?
            .require_network(Network::Regtest)?;
        let fee_rate = FeeRate::from_sat_per_kwu(1_000);
        for count in [251, 252, 253] {
            let receiver = Receiver {
                address: receiver_address.clone(),
                amount: Amount::from_sat(10_000),
            };
            let receivers: ReceiverList = vec![receiver; count].into();
            let mut builder = RedirectTxBuilder::default();
            builder
                .set_input(warning_tx_builder.escrow()?)
                .set_receivers(receivers.clone())
                .set_anchor_address(anchor_address.clone())
                .set_lock_time(LockTime::ZERO)
                .compute_unsigned_tx()?
                .set_input_signature(sig(BUYERS_REDIRECT_TX_SIGNATURE))
                .compute_signed_tx()?;
            let weight = builder.signed_tx()?.weight();
            let count_bytes = if count > 251 { 2 } else { 0 };
            let receiver_weight = TxOut::from(&receivers[0]).weight() * count as u64;
            assert_eq!(
                weight,
                SIGNED_REDIRECT_TX_BASE_WEIGHT
                    + receiver_weight
                    + Weight::from_vb_unchecked(count_bytes),
                "{count} receivers"
            );

            let output_cost_msat = Receiver::total_output_cost_msat(
                receivers.iter(),
                fee_rate,
                REDIRECT_TX_EXTRA_OUTPUTS,
            )?;
            let amounts_msat = 10_000_000 * count as u64;
            let fee_msat =
                fee_rate.to_sat_per_kwu() * (weight - SIGNED_REDIRECT_TX_BASE_WEIGHT).to_wu();
            assert_eq!(
                output_cost_msat,
                amounts_msat + fee_msat,
                "{count} receivers"
            );

            // The receivers computed from shares spend exactly the amount available for them.
            let shares = vec![(receiver_address.clone(), 1.0); count];
            let computed =
                Receiver::compute_receivers_from_shares(shares, output_cost_msat, fee_rate)
                    .expect("enough for all receivers");
            assert_eq!(computed, receivers, "{count} receivers");
        }
        Ok(())
    }

    #[test]
    fn the_redirect_lock_is_one_block_and_shorter_than_the_claim_lock_on_every_network()
    -> Result<()> {
        // INV-0001-07.
        for network in [
            Network::Bitcoin,
            Network::Testnet,
            Network::Testnet4,
            Network::Signet,
            Network::Regtest,
        ] {
            let [warning, redirect, claim] = [
                network.warning_lock_time(),
                network.redirect_lock_time(),
                network.claim_lock_time(),
            ];
            assert_eq!(redirect.to_sequence(), Sequence(1), "{network}");
            assert!(
                redirect.is_block_height() && claim.is_block_height(),
                "{network}"
            );
            assert!(
                redirect.to_consensus_u32() < claim.to_consensus_u32(),
                "{network}"
            );
            assert_ne!(warning, LockTime::ZERO, "{network}");
        }
        let warning_tx_builder = filled_warning_tx_builder(&filled_deposit_tx_builder(false)?)?;
        let fixture = filled_redirect_tx_builder(&warning_tx_builder)?;
        let mut builder = RedirectTxBuilder::default();
        builder
            .set_input(warning_tx_builder.escrow()?)
            .set_receivers(fixture.receivers()?.clone())
            .set_anchor_address(fixture.anchor_address()?.clone())
            .set_lock_time(Network::Regtest.redirect_lock_time())
            .compute_unsigned_tx()?;
        assert_eq!(builder.unsigned_tx()?.input[0].sequence, Sequence(1));
        Ok(())
    }

    //noinspection SpellCheckingInspection
    #[test]
    fn a_redirect_tx_above_the_truc_weight_limit_is_refused_before_signing() -> Result<()> {
        // INV-0001-07 (D6 (e)): 444 wu plus 172 wu per P2TR receiver, against 40,000 wu. The
        // reserve of ADR-0003 D4 (e) is sized on the same two weights (`fees::reserve_amount`).
        let warning_tx_builder = filled_warning_tx_builder(&filled_deposit_tx_builder(false)?)?;
        let fixture = filled_redirect_tx_builder(&warning_tx_builder)?;
        let receiver = fixture.receivers()?[0].clone();
        for (count, fits) in [(229, true), (230, false)] {
            let mut builder = RedirectTxBuilder::default();
            let result = builder
                .set_input(warning_tx_builder.escrow()?)
                .set_receivers(
                    vec![
                        Receiver {
                            amount: Amount::from_sat(1_000),
                            ..receiver.clone()
                        };
                        count
                    ]
                    .into(),
                )
                .set_anchor_address(fixture.anchor_address()?.clone())
                .set_lock_time(Network::Regtest.redirect_lock_time())
                .compute_unsigned_tx()
                .map(|b| b.unsigned_tx().map(|tx| tx.version));
            match result {
                Ok(version) if fits => assert_eq!(version?, REDIRECT_TX_VERSION),
                Err(TransactionErrorKind::NonstandardTxWeight(weight)) if !fits => {
                    assert_eq!(weight, Weight::from_wu(444 + 172 * 230));
                    assert_eq!(
                        weight,
                        crate::fees::REDIRECT_TX_BASE_WEIGHT
                            + crate::fees::P2TR_OUTPUT_WEIGHT * 230
                    );
                }
                other => panic!("{count} receivers: {other:?}"),
            }
        }
        Ok(())
    }

    #[test]
    fn a_signed_prepared_tx_with_dust_or_too_much_weight_is_not_stored() -> Result<()> {
        // INV-0001-15. `compute_unsigned_tx` already refuses such outputs, so the checks in
        // `compute_signed_tx` are reached here by changing the stored unsigned tx.
        macro_rules! assert_refused_on_signing {
            ($builder:expr, $extra_output:expr, $error:pat) => {{
                let mut builder = $builder;
                let mut tx = builder.unsigned_tx()?.clone();
                tx.output.push($extra_output);
                builder.unsigned_tx = Some(tx);
                builder.signed_tx = None;
                let result = builder.compute_signed_tx().map(|_| ());
                assert!(matches!(result, Err($error)), "{result:?}");
                assert!(matches!(builder.signed_tx(), Err(TransactionErrorKind::MissingTransaction)));
            }};
        }
        let deposit_tx_builder = filled_deposit_tx_builder(false)?;
        let warning_tx_builder = filled_warning_tx_builder(&deposit_tx_builder)?;
        let p2tr = warning_tx_builder.anchor_address()?.script_pubkey();
        let dust = || TxOut {
            value: Amount::from_sat(329),
            script_pubkey: p2tr.clone(),
        };
        // 100,000 script bytes alone weigh 400,000 wu, the standard limit.
        let heavy = || TxOut {
            value: Amount::ONE_BTC,
            script_pubkey: bdk_wallet::bitcoin::ScriptBuf::from_bytes(vec![0x51; 100_000]),
        };

        assert_refused_on_signing!(
            filled_warning_tx_builder(&deposit_tx_builder)?,
            dust(),
            TransactionErrorKind::DustOutput(_, 2)
        );
        assert_refused_on_signing!(
            filled_warning_tx_builder(&deposit_tx_builder)?,
            heavy(),
            TransactionErrorKind::NonstandardTxWeight(_)
        );
        assert_refused_on_signing!(
            filled_redirect_tx_builder(&warning_tx_builder)?,
            dust(),
            TransactionErrorKind::DustOutput(_, 3)
        );
        assert_refused_on_signing!(
            filled_redirect_tx_builder(&warning_tx_builder)?,
            heavy(),
            TransactionErrorKind::NonstandardTxWeight(_)
        );
        assert_refused_on_signing!(
            filled_claim_tx_builder(&warning_tx_builder)?,
            dust(),
            TransactionErrorKind::DustOutput(_, 1)
        );
        assert_refused_on_signing!(
            filled_claim_tx_builder(&warning_tx_builder)?,
            heavy(),
            TransactionErrorKind::NonstandardTxWeight(_)
        );
        assert_refused_on_signing!(
            filled_swap_tx_builder(&deposit_tx_builder)?,
            dust(),
            TransactionErrorKind::DustOutput(_, 1)
        );
        Ok(())
    }

    #[test]
    fn the_buyer_computed_swap_sighash_matches_rust_bitcoin() -> Result<()> {
        // INV-0001-04, known-answer test against rust-bitcoin's BIP341 implementation, on the
        // integration-run Swap Tx, whose signature verifies under SP's key for that sighash.
        let deposit_tx = tx(SIGNED_DEPOSIT_TX);
        let swap_tx = tx(SIGNED_SWAP_TX);
        swap_tx.check_key_spend_signatures(&[&deposit_tx])?;
        let seller_payout = filled_deposit_tx_builder(false)?.seller_payout()?.clone();
        assert_eq!(swap_tx.input[0].previous_output, seller_payout.outpoint);

        let sighash = |tx: &Transaction, hash_type| {
            SighashCache::new(tx).taproot_key_spend_signature_hash(
                0,
                &Prevouts::All(&[&seller_payout.prevout]),
                hash_type,
            )
        };
        let computed = swap_tx_key_spend_sighash(&seller_payout, sha_outputs(&swap_tx));
        assert_eq!(computed, sighash(&swap_tx, TapSighashType::Default)?);

        // Any other choice of the seller gives another message.
        assert_ne!(computed, sighash(&swap_tx, TapSighashType::All)?);
        let mut other = swap_tx.clone();
        other.version = Version(3);
        assert_ne!(computed, sighash(&other, TapSighashType::Default)?);
        let mut other = swap_tx.clone();
        other.lock_time = absolute::LockTime::from_consensus(1);
        assert_ne!(computed, sighash(&other, TapSighashType::Default)?);
        let mut other = swap_tx.clone();
        other.input[0].sequence = Sequence::MAX;
        assert_ne!(computed, sighash(&other, TapSighashType::Default)?);
        let mut other = swap_tx;
        other.output[0].value -= Amount::ONE_SAT;
        assert_ne!(
            computed,
            swap_tx_key_spend_sighash(&seller_payout, sha_outputs(&other))
        );
        Ok(())
    }

    #[test]
    fn a_forwarding_tx_builder_refuses_what_it_cannot_build() -> Result<()> {
        // Missing fields, an input too small for the fee, a dust payout and a retry with
        // another value.
        let warning_tx_builder = filled_warning_tx_builder(&filled_deposit_tx_builder(false)?)?;
        let escrow = warning_tx_builder.escrow()?;
        let payout_address = warning_tx_builder.anchor_address()?.clone();
        let builder = |input: TxOutput, fee_rate| {
            let mut builder = ClaimTxBuilder::default();
            builder
                .set_input(input)
                .set_payout_address(payout_address.clone())
                .set_lock_time(LockTime::from_height(5))
                .set_fee_rate(fee_rate);
            builder
        };
        assert!(matches!(
            ClaimTxBuilder::default().compute_unsigned_tx(),
            Err(TransactionErrorKind::MissingTxOutput)
        ));
        let mut built = builder(escrow.clone(), FeeRate::from_sat_per_kwu(1_000));
        built.compute_unsigned_tx()?;
        assert!(matches!(
            built.compute_signed_tx(),
            Err(TransactionErrorKind::MissingSignature)
        ));
        assert!(matches!(
            built.signed_tx(),
            Err(TransactionErrorKind::MissingTransaction)
        ));
        assert!(matches!(
            built.try_set_fee_rate(FeeRate::from_sat_per_kwu(1_001)),
            Err(TransactionErrorKind::ConflictingValue("fee_rate"))
        ));
        built.try_set_fee_rate(FeeRate::from_sat_per_kwu(1_000))?;

        let mut small = escrow.clone();
        small.prevout.value = Amount::from_sat(443);
        assert!(matches!(
            builder(small.clone(), FeeRate::from_sat_per_kwu(1_000)).compute_unsigned_tx(),
            Err(TransactionErrorKind::Overflow)
        ));
        // 700 sat minus a 444 sat fee leaves 256 sat, below the 330 sat dust limit of P2TR.
        small.prevout.value = Amount::from_sat(700);
        assert!(matches!(
            builder(small, FeeRate::from_sat_per_kwu(1_000)).compute_unsigned_tx(),
            Err(TransactionErrorKind::DustOutput(_, 0))
        ));
        Ok(())
    }

    #[test]
    fn test_claim_tx_builder() -> Result<()> {
        let builder = filled_claim_tx_builder(
            &filled_warning_tx_builder(&filled_deposit_tx_builder(false)?)?)?;
        let signed_tx = builder.signed_tx()?;

        assert_eq!(&tx(SIGNED_SELLERS_CLAIM_TX), signed_tx);
        Ok(())
    }

    //noinspection SpellCheckingInspection
    #[test]
    fn test_custom_payout_tx_builder() -> Result<()> {
        let mut fake_buyer_trade_wallet = bdk_wallet::test_utils::get_funded_wallet_single(
            "tr(cPZzKuNmpuUjD1e8jUU4PVzy2b5LngbSip8mBsxf4e7rSFZVb4Uh)").0;
        let mut fake_seller_trade_wallet = bdk_wallet::test_utils::get_funded_wallet_single(
            "tr(cNaQCDwmmh4dS9LzCgVtyy1e1xjCJ21GUDHe9K98nzb689JvinGV)").0;

        let mut builder0 = filled_unsigned_custom_payout_tx_builder(
            &filled_deposit_tx_builder(true)?)?;
        let mut builder1 = filled_unsigned_custom_payout_tx_builder(
            &filled_deposit_tx_builder(true)?)?;

        // Check that signing with the mock buyer/seller wallets has exactly the same effect as
        // signing with the above fake BDK trade wallets (with the particular params chosen)...

        builder0.sign_partial(&mut fake_buyer_trade_wallet)?;
        builder1.sign_partial(&mut mock_buyer_trade_wallet())?;
        assert_eq!(builder0.psbt()?, builder1.psbt()?);

        builder0.sign_partial(&mut fake_seller_trade_wallet)?;
        builder1.sign_partial(&mut mock_seller_trade_wallet())?;
        assert_eq!(builder0.psbt()?, builder1.psbt()?);

        // Now check the final signed tx...

        let signed_tx = builder0.signed_tx()?;
        assert_eq!(SIGNED_CUSTOM_PAYOUT_TX_WEIGHT, signed_tx.weight());
        Ok(())
    }

    /// The buyer's and the seller's builder of the payout above, each signed by its own wallet
    /// only, and the buyer's and the seller's leaf key.
    fn custom_payout_signed_apart() -> Result<([CustomPayoutTxBuilder; 2], [XOnlyPublicKey; 2])> {
        custom_payout_signed_apart_with(|_| Ok(()))
    }

    /// As [`custom_payout_signed_apart`], with `change` applied to both builders before they
    /// are signed.
    //noinspection SpellCheckingInspection
    fn custom_payout_signed_apart_with(
        change: impl Fn(&mut CustomPayoutTxBuilder) -> Result<()>,
    ) -> Result<([CustomPayoutTxBuilder; 2], [XOnlyPublicKey; 2])> {
        let mut buyer_wallet = bdk_wallet::test_utils::get_funded_wallet_single(
            "tr(cPZzKuNmpuUjD1e8jUU4PVzy2b5LngbSip8mBsxf4e7rSFZVb4Uh)",
        )
        .0;
        let mut seller_wallet = bdk_wallet::test_utils::get_funded_wallet_single(
            "tr(cNaQCDwmmh4dS9LzCgVtyy1e1xjCJ21GUDHe9K98nzb689JvinGV)",
        )
        .0;
        let mut buyer =
            filled_unsigned_custom_payout_tx_builder(&filled_deposit_tx_builder(true)?)?;
        let mut seller =
            filled_unsigned_custom_payout_tx_builder(&filled_deposit_tx_builder(true)?)?;
        change(&mut buyer)?;
        change(&mut seller)?;
        buyer.sign_partial(&mut buyer_wallet)?;
        seller.sign_partial(&mut seller_wallet)?;
        let keys = [
            "51494dc22e24a32fe9dcfbd7e85faf345fa1df296fb49d156e859ef345201295"
                .parse()
                .unwrap(),
            "fcba7ecf41bc7e1be4ee122d9d22e3333671eb0a3a87b5cdf099d59874e1940f"
                .parse()
                .unwrap(),
        ];
        for (builder, key) in [(&buyer, keys[0]), (&seller, keys[1])] {
            let input = &builder.psbt()?.inputs[0];
            assert!(
                input.final_script_witness.is_none(),
                "one signature finalizes nothing"
            );
            assert_eq!(
                input
                    .tap_script_sigs
                    .keys()
                    .map(|k| k.0)
                    .collect::<Vec<_>>(),
                [key]
            );
        }
        Ok(([buyer, seller], keys))
    }

    #[test]
    fn both_traders_finalize_the_same_custom_payout_from_the_peers_signatures_alone() -> Result<()>
    {
        // INV-0006-02, the protocol part: either side, in either order, gets the same bytes.
        let ([buyer, seller], [buyer_key, seller_key]) = custom_payout_signed_apart()?;
        let by_buyer =
            buyer.finalize_with_peer_signatures(seller.psbt()?, &buyer_key, &seller_key)?;
        let by_seller =
            seller.finalize_with_peer_signatures(buyer.psbt()?, &seller_key, &buyer_key)?;
        assert_eq!(
            consensus::serialize(&by_buyer),
            consensus::serialize(&by_seller)
        );
        assert_eq!(
            by_buyer.compute_txid(),
            buyer.psbt()?.unsigned_tx.compute_txid()
        );
        assert_eq!(SIGNED_CUSTOM_PAYOUT_TX_WEIGHT, by_buyer.weight());
        buyer.verify_signed_tx(&by_buyer)?;
        seller.verify_signed_tx(&by_buyer)?;
        for (index, input) in by_buyer.input.iter().enumerate() {
            let [seller_sig, buyer_sig] = [0, 1].map(|i| input.witness.nth(i).unwrap().to_vec());
            let sig = |builder: &CustomPayoutTxBuilder| {
                builder.psbt().unwrap().inputs[index]
                    .tap_script_sigs
                    .values()
                    .next()
                    .unwrap()
                    .serialize()
                    .to_vec()
            };
            assert_eq!(
                (seller_sig, buyer_sig),
                (sig(&seller), sig(&buyer)),
                "input {index}"
            );
        }
        Ok(())
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "one row per refused case")]
    fn a_peer_psbt_with_anything_but_its_two_signatures_is_refused() -> Result<()> {
        // INV-0006-01, the protocol part: each case fails with a typed error and gives no tx.
        type Change = Box<dyn Fn(&mut Psbt)>;
        let ([buyer, seller], [buyer_key, seller_key]) = custom_payout_signed_apart()?;
        let peer = seller.psbt()?;
        let own_sig = *buyer.psbt()?.inputs[0]
            .tap_script_sigs
            .values()
            .next()
            .unwrap();
        let leaf_hash = peer.inputs[0].tap_script_sigs.keys().next().unwrap().1;
        let tampered = |change: &dyn Fn(&mut Psbt)| {
            let mut psbt = peer.clone();
            change(&mut psbt);
            buyer.finalize_with_peer_signatures(&psbt, &buyer_key, &seller_key)
        };
        let script = bdk_wallet::bitcoin::ScriptBuf::from_bytes(vec![0x51]);
        let untrusted: [(&str, Change); 8] = [
            (
                "final witness",
                Box::new(|p| {
                    p.inputs[0].final_script_witness = Some(Witness::from_slice(&[[1u8; 64]]));
                }),
            ),
            (
                "final script sig",
                Box::new(move |p| {
                    p.inputs[1].final_script_sig = Some(script.clone());
                }),
            ),
            (
                "own key",
                Box::new(move |p| {
                    p.inputs[0]
                        .tap_script_sigs
                        .insert((buyer_key, leaf_hash), own_sig);
                }),
            ),
            (
                "no peer signature",
                Box::new(|p| p.inputs[1].tap_script_sigs.clear()),
            ),
            (
                "a second signature",
                Box::new(move |p| {
                    p.inputs[0]
                        .tap_script_sigs
                        .insert((seller_key, TapLeafHash::all_zeros()), own_sig);
                }),
            ),
            (
                "explicit sighash",
                Box::new(|p| {
                    for sig in p.inputs[0].tap_script_sigs.values_mut() {
                        sig.sighash_type = TapSighashType::All;
                    }
                }),
            ),
            (
                "another leaf",
                Box::new(|p| {
                    for (script, _) in p.inputs[0].tap_scripts.values_mut() {
                        script.push_opcode(bdk_wallet::bitcoin::opcodes::OP_TRUE);
                    }
                }),
            ),
            (
                "another unsigned tx",
                Box::new(|p| p.unsigned_tx.output[1].value -= Amount::ONE_SAT),
            ),
        ];
        for (case, change) in untrusted {
            let result = tampered(&*change);
            assert!(
                matches!(result, Err(TransactionErrorKind::UntrustedPsbt(_))),
                "{case}: {result:?}"
            );
        }
        let invalid: [(&str, Change, usize); 2] = [
            // The peer's signature of the other input: valid, but for another sighash.
            (
                "swapped",
                Box::new(|p| {
                    let other = *p.inputs[1].tap_script_sigs.values().next().unwrap();
                    for sig in p.inputs[0].tap_script_sigs.values_mut() {
                        *sig = other;
                    }
                }),
                0,
            ),
            (
                "flipped",
                Box::new(|p| {
                    for sig in p.inputs[1].tap_script_sigs.values_mut() {
                        let mut bytes = sig.signature.serialize();
                        bytes[63] ^= 1;
                        sig.signature = schnorr::Signature::from_slice(&bytes).unwrap();
                    }
                }),
                1,
            ),
        ];
        for (case, change, index) in invalid {
            let result = tampered(&*change);
            assert!(
                matches!(result, Err(TransactionErrorKind::InvalidSignature(i)) if i == index),
                "{case}: {result:?}"
            );
        }
        let big = vec![0u8; custom_payout::MAX_PEER_PSBT_BYTES + 1];
        assert!(matches!(
            custom_payout::parse_peer_psbt(&big),
            Err(TransactionErrorKind::UntrustedPsbt(_))
        ));
        assert!(matches!(custom_payout::parse_peer_psbt(&peer.serialize()), Ok(p) if p == *peer));
        // Untouched, it finalizes.
        tampered(&|_| {})?;
        Ok(())
    }

    #[test]
    fn a_signed_custom_payout_tx_is_verified_in_full() -> Result<()> {
        let ([buyer, seller], [buyer_key, seller_key]) = custom_payout_signed_apart()?;
        let tx = buyer.finalize_with_peer_signatures(seller.psbt()?, &buyer_key, &seller_key)?;
        let altered = |change: &dyn Fn(&mut Vec<Vec<u8>>)| {
            let mut tx = tx.clone();
            let mut items = tx.input[1].witness.to_vec();
            change(&mut items);
            tx.input[1].witness = Witness::from_slice(&items);
            buyer.verify_signed_tx(&tx)
        };
        assert!(matches!(
            altered(&|w| w[0][10] ^= 1),
            Err(TransactionErrorKind::InvalidSignature(1))
        ));
        assert!(matches!(
            altered(&|w| w.swap(0, 1)),
            Err(TransactionErrorKind::InvalidSignature(1))
        ));
        assert!(matches!(
            altered(&|w| w[0].push(1)),
            Err(TransactionErrorKind::InvalidSignature(1))
        ));
        // A 65-byte signature with sighash byte 0x00 parses as the default type, but BIP 341
        // refuses it.
        assert!(matches!(
            altered(&|w| w[1].push(0)),
            Err(TransactionErrorKind::InvalidSignature(1))
        ));
        assert!(matches!(
            altered(&|w| w[3][0] ^= 1),
            Err(TransactionErrorKind::InvalidWitness)
        ));
        assert!(matches!(
            altered(&|w| {
                w.pop();
            }),
            Err(TransactionErrorKind::InvalidWitness)
        ));
        let mut other = tx.clone();
        other.output[0].value -= Amount::ONE_SAT;
        assert!(matches!(
            buyer.verify_signed_tx(&other),
            Err(TransactionErrorKind::ConflictingValue(_))
        ));
        Ok(())
    }

    #[test]
    fn our_own_custom_payout_signatures_are_verified_before_they_leave() -> Result<()> {
        // ADR-0006 D4: a wallet fault is found while no signature has left, not by the peer.
        type Change = Box<dyn Fn(&mut Psbt)>;
        let ([buyer, seller], [buyer_key, seller_key]) = custom_payout_signed_apart()?;
        buyer.verify_own_signatures(&buyer_key)?;
        seller.verify_own_signatures(&seller_key)?;
        assert!(matches!(
            buyer.verify_own_signatures(&seller_key),
            Err(TransactionErrorKind::MissingSignature)
        ));
        let own = buyer.psbt()?;
        let leaf_hash = own.inputs[0].tap_script_sigs.keys().next().unwrap().1;
        let cases: [(&str, Change, usize); 5] = [
            (
                "flipped",
                Box::new(|p| {
                    for sig in p.inputs[1].tap_script_sigs.values_mut() {
                        let mut bytes = sig.signature.serialize();
                        bytes[63] ^= 1;
                        sig.signature = schnorr::Signature::from_slice(&bytes).unwrap();
                    }
                }),
                1,
            ),
            (
                "the other input's",
                Box::new(|p| {
                    let other = *p.inputs[1].tap_script_sigs.values().next().unwrap();
                    for sig in p.inputs[0].tap_script_sigs.values_mut() {
                        *sig = other;
                    }
                }),
                0,
            ),
            (
                "explicit sighash",
                Box::new(|p| {
                    for sig in p.inputs[1].tap_script_sigs.values_mut() {
                        sig.sighash_type = TapSighashType::All;
                    }
                }),
                1,
            ),
            (
                "a second signature",
                Box::new(move |p| {
                    let sig = *p.inputs[0].tap_script_sigs.values().next().unwrap();
                    p.inputs[0]
                        .tap_script_sigs
                        .insert((seller_key, leaf_hash), sig);
                }),
                0,
            ),
            (
                "finalized",
                Box::new(|p| {
                    p.inputs[1].final_script_witness = Some(Witness::from_slice(&[[1u8; 64]]));
                }),
                1,
            ),
        ];
        for (case, change, index) in cases {
            let mut psbt = own.clone();
            change(&mut psbt);
            let result = custom_payout::verify_own_signatures(&psbt, &buyer_key);
            assert!(
                matches!(result, Err(TransactionErrorKind::InvalidSignature(i)) if i == index),
                "{case}: {result:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_custom_payout_to_other_standard_scripts_pays_the_fee_of_its_weight() -> Result<()> {
        // The fee follows the weight of the signed tx for each standard output type, and a
        // payout to another script, outside the five types the deposit allows, is not built, so
        // nothing is signed for it.
        use bdk_wallet::bitcoin::hashes::Hash as _;
        use bdk_wallet::bitcoin::{
            PubkeyHash, ScriptBuf, ScriptHash, WPubkeyHash, WScriptHash, WitnessProgram,
            WitnessVersion,
        };
        let scripts = [
            ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([1; 20])),
            ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([2; 20])),
            ScriptBuf::new_p2sh(&ScriptHash::from_byte_array([3; 20])),
            ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array([4; 32])),
        ];
        for (buyers, sellers) in scripts.iter().zip(scripts.iter().rev()) {
            let [buyers_address, sellers_address] =
                [buyers, sellers].map(|s| Address::from_script(s, Network::Regtest).unwrap());
            let ([buyer, seller], [buyer_key, seller_key]) =
                custom_payout_signed_apart_with(|builder| {
                    // The setters keep the first value, so the builder is made anew.
                    let mut parts = builder.to_parts();
                    parts.buyer_payout_address = Some(buyers_address.clone());
                    parts.seller_payout_address = Some(sellers_address.clone());
                    parts.psbt = None;
                    *builder = CustomPayoutTxBuilder::from_parts(parts);
                    builder.compute_unsigned_tx()?;
                    Ok(())
                })?;
            let tx =
                buyer.finalize_with_peer_signatures(seller.psbt()?, &buyer_key, &seller_key)?;
            let p2tr_output = Weight::from_wu(34 * 4);
            let expected = SIGNED_CUSTOM_PAYOUT_TX_WEIGHT - p2tr_output - p2tr_output
                + Weight::from_wu_usize(buyers.len() * 4)
                + Weight::from_wu_usize(sellers.len() * 4);
            assert_eq!(tx.weight(), expected, "{buyers:?} and {sellers:?}");
            assert_eq!(
                buyer.signed_tx_weight()?,
                expected,
                "{buyers:?} and {sellers:?}"
            );
            let fee = buyer.psbt()?.fee().unwrap();
            assert_eq!(
                Some(fee),
                buyer.fee_rate()?.checked_mul_by_weight(tx.weight()),
                "{buyers:?} and {sellers:?}"
            );
            assert_eq!(tx.output[0].script_pubkey, *buyers);
            assert_eq!(tx.output[1].script_pubkey, *sellers);
        }
        let program = WitnessProgram::new(WitnessVersion::V2, &[5; 32]).unwrap();
        let other_type =
            Address::from_script(&ScriptBuf::new_witness_program(&program), Network::Regtest)
                .unwrap();
        let mut parts =
            filled_unsigned_custom_payout_tx_builder(&filled_deposit_tx_builder(true)?)?.to_parts();
        parts.seller_payout_address = Some(other_type);
        let base = CustomPayoutTxBuilder::from_parts(parts);
        assert!(matches!(
            base.draft(
                Amount::from_sat(1_000_000),
                FeeRate::from_sat_per_kwu(1_000)
            ),
            Err(TransactionErrorKind::NonstandardOutputScript(1))
        ));
        Ok(())
    }

    #[test]
    fn a_custom_payout_draft_splits_the_fee_or_builds_nothing() -> Result<()> {
        // INV-0006-05: seller output s - floor(F/2), buyer output BP + SP - seller output - F,
        // F = ceil(rate x 1182 / 1000); dust or underflow is a typed error and changes nothing.
        let base = filled_unsigned_custom_payout_tx_builder(&filled_deposit_tx_builder(true)?)?;
        let total: Amount = base.inputs()?.iter().map(|i| i.prevout.value).sum();
        for rate in [250, 1_000, 2_252, 25_000, 250_000] {
            let fee_rate = FeeRate::from_sat_per_kwu(rate);
            let fee = Amount::from_sat((rate * 1182).div_ceil(1000));
            for s in [
                Amount::from_sat(1_000_000),
                total / 2,
                total - Amount::from_sat(1_000_000),
            ] {
                let draft = base.draft(s, fee_rate)?;
                let out = &draft.psbt()?.unsigned_tx.output;
                assert_eq!(out[1].value, s - fee / 2, "rate {rate}, s {s}");
                assert_eq!(
                    out[0].value,
                    total - out[1].value - fee,
                    "rate {rate}, s {s}"
                );
                assert_eq!(
                    out[0].script_pubkey,
                    base.buyer_payout_address()?.script_pubkey()
                );
                assert_eq!(
                    out[1].script_pubkey,
                    base.seller_payout_address()?.script_pubkey()
                );
            }
        }
        let fee_rate = FeeRate::from_sat_per_kwu(1_000);
        assert!(matches!(
            base.draft(Amount::from_sat(100), fee_rate),
            Err(TransactionErrorKind::Overflow)
        ));
        assert!(matches!(
            base.draft(Amount::from_sat(900), fee_rate),
            Err(TransactionErrorKind::DustOutput(_, 1))
        ));
        assert!(matches!(
            base.draft(total, fee_rate),
            Err(TransactionErrorKind::Overflow)
        ));
        assert!(matches!(
            base.draft(total - Amount::from_sat(800), fee_rate),
            Err(TransactionErrorKind::DustOutput(_, 0))
        ));
        assert_eq!(
            base.to_parts(),
            filled_unsigned_custom_payout_tx_builder(&filled_deposit_tx_builder(true)?)?.to_parts()
        );
        Ok(())
    }

    #[test]
    fn a_restored_builder_builds_the_same_signed_tx() -> Result<()> {
        // ADR-0004 D3: every supplied and derived field survives a restore.
        let deposit = filled_deposit_tx_builder(false)?;
        let warning = filled_warning_tx_builder(&deposit)?;
        let restored = DepositTxBuilder::from_parts(deposit.to_parts());
        assert_eq!(restored.to_parts(), deposit.to_parts());
        assert_eq!(restored.signed_tx()?, deposit.signed_tx()?);
        assert_eq!(restored.seller_payout()?, deposit.seller_payout()?);

        let restored = WarningTxBuilder::from_parts(warning.to_parts());
        assert_eq!(restored.to_parts(), warning.to_parts());
        assert_eq!(restored.signed_tx()?, warning.signed_tx()?);
        assert_eq!(restored.txid()?, warning.txid()?);
        assert_eq!(
            restored.buyer_input_sighash()?,
            warning.buyer_input_sighash()?
        );

        let redirect = filled_redirect_tx_builder(&warning)?;
        let restored = RedirectTxBuilder::from_parts(redirect.to_parts());
        assert_eq!(restored.signed_tx()?, redirect.signed_tx()?);
        assert_eq!(restored.input_sighash()?, redirect.input_sighash()?);

        let claim = filled_claim_tx_builder(&warning)?;
        let restored = ClaimTxBuilder::from_parts(claim.to_parts());
        assert_eq!(restored.signed_tx()?, claim.signed_tx()?);

        let custom = filled_unsigned_custom_payout_tx_builder(&filled_deposit_tx_builder(true)?)?;
        let restored = CustomPayoutTxBuilder::from_parts(custom.to_parts());
        assert_eq!(restored.to_parts(), custom.to_parts());
        assert_eq!(restored.psbt()?, custom.psbt()?);
        Ok(())
    }

    #[test]
    fn init_half_psbt_twice_selects_and_locks_coins_once() -> Result<()> {
        let mut rng = ChaCha20Rng::from_seed([0x96; 32]);
        let mut wallet = mock_buyer_trade_wallet();
        let mut builder = DepositTxBuilder::default();
        builder
            .set_buyers_security_deposit(Amount::from_sat(20_000_016))
            .set_fee_rate(FeeRate::from_sat_per_kwu(5158))
            .init_buyers_half_psbt(&mut wallet, None, &mut rng)?;
        let half_psbt = builder.buyers_half_psbt()?.clone();
        let locked = wallet.list_locked_utxos();
        assert_eq!(
            psbt::prevout_set(&half_psbt)
                .into_iter()
                .collect::<Vec<_>>(),
            locked
        );

        // E.g. a retried GetNonceShares: selecting again would lock coins the trade never uses.
        builder.init_buyers_half_psbt(&mut wallet, None, &mut rng)?;

        assert_eq!(&half_psbt, builder.buyers_half_psbt()?);
        assert_eq!(locked, wallet.list_locked_utxos());
        Ok(())
    }

    #[test]
    fn each_traders_redirect_reserve_is_found_in_the_shuffled_deposit_tx() -> Result<()> {
        // ADR-0003 D4 (e): each trader funds its own reserve in its half; after the merge, which
        // may add 1 sat to it, and the shuffle, the trader finds it by script and value.
        let descriptors = bdk_wallet::test_utils::get_test_tr_single_sig_xprv_and_change_desc();
        let mut buyer_wallet = bdk_wallet::test_utils::get_funded_wallet_single(descriptors.0).0;
        let mut seller_wallet = bdk_wallet::test_utils::get_funded_wallet_single(descriptors.1).0;
        let receiver = Receiver {
            address: "bcrt1pf5vmdnfx03tlwx0j70cpct8zxpg9upf6p5sgsn624yg4a0lnxwxsegnwnx"
                .parse::<Address<_>>()?
                .require_network(Network::Regtest)?,
            amount: Amount::from_sat(1_000),
        };
        let reserves = [Amount::from_sat(3_000), Amount::from_sat(4_000)];
        let mut rng = ChaCha20Rng::from_seed([0x5a; 32]);
        let mut builder = DepositTxBuilder::default();
        builder
            .set_trade_amount(Amount::from_sat(10_000))
            .set_buyers_security_deposit(Amount::from_sat(6_000))
            .set_sellers_security_deposit(Amount::from_sat(6_000))
            .set_buyer_payout_address(buyer_wallet.new_address()?)
            .set_seller_payout_address(seller_wallet.new_address()?)
            .set_trade_fee_receivers(vec![receiver].into())
            .set_fee_rate(FeeRate::from_sat_per_vb_u32(2))
            .init_buyers_half_psbt(&mut buyer_wallet, Some(reserves[0]), &mut rng)?
            .init_sellers_half_psbt(&mut seller_wallet, Some(reserves[1]), &mut rng)?
            .compute_unsigned_tx()?;
        let deposit = builder.psbt()?.unsigned_tx.clone();
        for (of_buyer, reserve, wallet) in [
            (true, reserves[0], &buyer_wallet),
            (false, reserves[1], &seller_wallet),
        ] {
            let found = builder.redirect_reserve(of_buyer)?;
            assert_eq!(found.outpoint.txid, deposit.compute_txid());
            let vout = usize::try_from(found.outpoint.vout).expect("small");
            assert_eq!(deposit.output[vout], found.prevout);
            assert!(wallet.is_mine(found.prevout.script_pubkey.clone()));
            assert!(found.prevout.value >= reserve, "{}", found.prevout.value);
        }
        assert_ne!(
            builder.redirect_reserve(true)?.outpoint,
            builder.redirect_reserve(false)?.outpoint
        );
        Ok(())
    }

    #[test]
    fn a_deposit_tx_with_no_or_two_outputs_like_our_reserve_gives_no_reserve() -> Result<()> {
        // The lookup takes our reserve with the merge's 1 sat award, and nothing else: a second
        // output of its script and value, which only a peer can add, or no such output at all,
        // refuses it, so our deposit signature never follows (`sign_deposit_psbt`).
        fn outputs(builder: &mut DepositTxBuilder) -> &mut Vec<TxOut> {
            &mut builder.psbt.as_mut().expect("computed").unsigned_tx.output
        }
        let descriptors = bdk_wallet::test_utils::get_test_tr_single_sig_xprv_and_change_desc();
        let mut buyer_wallet = bdk_wallet::test_utils::get_funded_wallet_single(descriptors.0).0;
        let mut seller_wallet = bdk_wallet::test_utils::get_funded_wallet_single(descriptors.1).0;
        let mut rng = ChaCha20Rng::from_seed([0x5a; 32]);
        let mut builder = DepositTxBuilder::default();
        builder
            .set_trade_amount(Amount::from_sat(10_000))
            .set_buyers_security_deposit(Amount::from_sat(6_000))
            .set_sellers_security_deposit(Amount::from_sat(6_000))
            .set_buyer_payout_address(buyer_wallet.new_address()?)
            .set_seller_payout_address(seller_wallet.new_address()?)
            .set_trade_fee_receivers(Vec::<Receiver>::new().into())
            .set_fee_rate(FeeRate::from_sat_per_vb_u32(2))
            .init_buyers_half_psbt(&mut buyer_wallet, Some(Amount::from_sat(3_000)), &mut rng)?
            .init_sellers_half_psbt(&mut seller_wallet, Some(Amount::from_sat(4_000)), &mut rng)?
            .compute_unsigned_tx()?;
        let found = builder.redirect_reserve(true)?;
        let vout = usize::try_from(found.outpoint.vout).expect("small");
        let half_value = builder.buyers_half_psbt()?.unsigned_tx.output[1].value;

        // The value of our half, and 1 sat more: the same output.
        outputs(&mut builder)[vout].value = half_value + Amount::ONE_SAT;
        assert_eq!(builder.redirect_reserve(true)?.outpoint, found.outpoint);
        outputs(&mut builder)[vout].value = half_value + Amount::from_sat(2);
        assert!(matches!(
            builder.redirect_reserve(true),
            Err(TransactionErrorKind::InvalidPsbt)
        ));
        outputs(&mut builder)[vout].value = half_value;

        // A second output like it.
        outputs(&mut builder).push(found.prevout.clone());
        assert!(matches!(
            builder.redirect_reserve(true),
            Err(TransactionErrorKind::InvalidPsbt)
        ));
        outputs(&mut builder).pop();
        assert_eq!(builder.redirect_reserve(true)?.outpoint, found.outpoint);

        // None at all.
        outputs(&mut builder).remove(vout);
        assert!(matches!(
            builder.redirect_reserve(true),
            Err(TransactionErrorKind::InvalidPsbt)
        ));
        Ok(())
    }

    fn tx(hex: &str) -> Transaction { consensus::deserialize(&hex!(hex)).unwrap() }

    fn sig(hex: &str) -> Signature { Signature::from_slice(&hex!(hex)).unwrap() }

    //noinspection SpellCheckingInspection
    fn filled_deposit_tx_builder(for_custom_payout: bool) -> Result<DepositTxBuilder> {
        let [buyer_payout_address, seller_payout_address] = if for_custom_payout {
            ["bcrt1ppavdcmx98s6xg86csr9t5nkul746kvhpplkveylsfeg7g88csm3qfyegr3"; 2]
        } else {
            [
                "bcrt1p2zhgww7pvedvm2rg7d0zqh96crfhuudd9s0l3yc09ncaaxmuzvds5zhh8t",
                "bcrt1pvenudpqy5j9n96uq5ng30ktvsvgx6qk2pk8ue446qdy24t854gnq5sp2l6",
            ]
        }.map(|addr| addr.parse::<Address<_>>().unwrap().assume_checked());

        // The RNG seed determines the shuffling of the deposit inputs & outputs. The byte 0x96 is
        // the smallest (of the two) array fill values which happen to give the correct shuffling.
        let mut rng = ChaCha20Rng::from_seed([0x96; 32]);

        let mut builder = DepositTxBuilder::default();
        builder
            .set_trade_amount(Amount::from_sat(119_999_984))
            .set_buyers_security_deposit(Amount::from_sat(20_000_016))
            .set_sellers_security_deposit(Amount::from_sat(20_000_000))
            .set_buyer_payout_address(buyer_payout_address)
            .set_seller_payout_address(seller_payout_address)
            .set_trade_fee_receivers(ReceiverList::default())
            .set_fee_rate(FeeRate::from_sat_per_kwu(5158)) // gives 7325-sat absolute fee
            .init_buyers_half_psbt(&mut mock_buyer_trade_wallet(), None, &mut rng)?
            .init_sellers_half_psbt(&mut mock_seller_trade_wallet(), None, &mut rng)?
            .compute_unsigned_tx()?
            .sign_buyer_inputs(&mut mock_buyer_trade_wallet())?
            .sign_seller_inputs(&mut mock_seller_trade_wallet())?;
        Ok(builder)
    }

    //noinspection SpellCheckingInspection
    fn filled_swap_tx_builder(deposit_tx_builder: &DepositTxBuilder) -> Result<SwapTxBuilder> {
        let payout_address = "bcrt1pf5vmdnfx03tlwx0j70cpct8zxpg9upf6p5sgsn624yg4a0lnxwxsegnwnx"
            .parse::<Address<_>>()?.require_network(Network::Regtest)?;

        let mut builder = SwapTxBuilder::default();
        builder
            .set_input(deposit_tx_builder.seller_payout()?.clone())
            .set_payout_address(payout_address)
            .disable_lock_time()
            .set_fee_rate(FeeRate::from_sat_per_kwu(2252)) // gives 1000-sat absolute fee
            .compute_unsigned_tx()?
            .set_input_signature(sig(SWAP_TX_SIGNATURE))
            .compute_signed_tx()?;
        Ok(builder)
    }

    //noinspection SpellCheckingInspection
    fn filled_warning_tx_builder(deposit_tx_builder: &DepositTxBuilder) -> Result<WarningTxBuilder> {
        let escrow_address = "bcrt1pvenudpqy5j9n96uq5ng30ktvsvgx6qk2pk8ue446qdy24t854gnq5sp2l6"
            .parse::<Address<_>>()?.require_network(Network::Regtest)?;
        let anchor_address = "bcrt1pf5vmdnfx03tlwx0j70cpct8zxpg9upf6p5sgsn624yg4a0lnxwxsegnwnx"
            .parse::<Address<_>>()?.require_network(Network::Regtest)?;

        let mut builder = WarningTxBuilder::default();
        builder
            .set_buyer_input(deposit_tx_builder.buyer_payout()?.clone())
            .set_seller_input(deposit_tx_builder.seller_payout()?.clone())
            .set_escrow_address(escrow_address)
            .set_anchor_address(anchor_address)
            .set_lock_time(LockTime::from_height(2))
            .set_fee_rate(FeeRate::from_sat_per_kwu(1182)) // gives 1000-sat absolute fee
            .compute_unsigned_tx()?
            .set_buyer_input_signature(sig(SELLERS_WARNING_TX_BUYER_INPUT_SIGNATURE))
            .set_seller_input_signature(sig(SELLERS_WARNING_TX_SELLER_INPUT_SIGNATURE))
            .compute_signed_tx()?;
        Ok(builder)
    }

    //noinspection SpellCheckingInspection
    fn filled_redirect_tx_builder(warning_tx_builder: &WarningTxBuilder) -> Result<RedirectTxBuilder> {
        let receiver_address1 = "bcrt1p88h9s6lq8jw3ehdlljp7sa85kwpp9lvyrl077twvjnackk4lxt0sffnlrk"
            .parse::<Address<_>>()?.require_network(Network::Regtest)?;
        let receiver_address2 = "bcrt1phhl8d90r9haqwtvw2cv4ryjl8tlnqrv48nhpy7yyks5du6mr66xq5nlwhz"
            .parse::<Address<_>>()?.require_network(Network::Regtest)?;
        let anchor_address = "bcrt1pvescr9nykjvnfw9gffn9kmtpc8fk53fhhv87qayy8pj2h5s65rwsjm9ja4"
            .parse::<Address<_>>()?.require_network(Network::Regtest)?;
        let receivers = [
            Receiver { address: receiver_address1, amount: Amount::from_sat(95_998_600) },
            Receiver { address: receiver_address2, amount: Amount::from_sat(63_999_068) },
        ];

        let mut builder = RedirectTxBuilder::default();
        builder
            .set_input(warning_tx_builder.escrow()?)
            .set_receivers(Arc::new(receivers))
            .set_anchor_address(anchor_address)
            .set_lock_time(LockTime::ZERO)
            .compute_unsigned_tx()?
            .set_input_signature(sig(BUYERS_REDIRECT_TX_SIGNATURE))
            .compute_signed_tx()?;
        Ok(builder)
    }

    //noinspection SpellCheckingInspection
    fn filled_claim_tx_builder(warning_tx_builder: &WarningTxBuilder) -> Result<ClaimTxBuilder> {
        let payout_address = "bcrt1pf5vmdnfx03tlwx0j70cpct8zxpg9upf6p5sgsn624yg4a0lnxwxsegnwnx"
            .parse::<Address<_>>()?.require_network(Network::Regtest)?;

        let mut builder = ClaimTxBuilder::default();
        builder
            .set_input(warning_tx_builder.escrow()?)
            .set_payout_address(payout_address)
            .set_lock_time(LockTime::from_height(2))
            .set_fee_rate(FeeRate::from_sat_per_kwu(2252)) // gives 1000-sat absolute fee
            .compute_unsigned_tx()?
            .set_input_signature(sig(SELLERS_CLAIM_TX_SIGNATURE))
            .compute_signed_tx()?;
        Ok(builder)
    }

    //noinspection SpellCheckingInspection
    fn filled_unsigned_custom_payout_tx_builder(deposit_tx_builder: &DepositTxBuilder) -> Result<CustomPayoutTxBuilder> {
        let buyer_input_internal_key =
            "b511bd5771e47ee27558b1765e87b541668304ec567721c7b880edc0a010da55".parse().unwrap();
        let seller_input_internal_key =
            "b511bd5771e47ee27558b1765e87b541668304ec567721c7b880edc0a010da55".parse().unwrap();
        let buyer_pub_key =
            "51494dc22e24a32fe9dcfbd7e85faf345fa1df296fb49d156e859ef345201295".parse().unwrap();
        let seller_pub_key =
            "fcba7ecf41bc7e1be4ee122d9d22e3333671eb0a3a87b5cdf099d59874e1940f".parse().unwrap();

        let buyer_input_descriptor = deposit_payout_descriptor(
            &buyer_input_internal_key, &buyer_pub_key, &seller_pub_key)?;
        let seller_input_descriptor = deposit_payout_descriptor(
            &seller_input_internal_key, &buyer_pub_key, &seller_pub_key)?;

        let buyer_payout_address = "bcrt1p2zhgww7pvedvm2rg7d0zqh96crfhuudd9s0l3yc09ncaaxmuzvds5zhh8t"
            .parse::<Address<_>>()?.require_network(Network::Regtest)?;
        let seller_payout_address = "bcrt1pvenudpqy5j9n96uq5ng30ktvsvgx6qk2pk8ue446qdy24t854gnq5sp2l6"
            .parse::<Address<_>>()?.require_network(Network::Regtest)?;

        let mut builder = CustomPayoutTxBuilder::default();
        builder
            .set_buyer_input(deposit_tx_builder.buyer_payout()?.clone())
            .set_seller_input(deposit_tx_builder.seller_payout()?.clone())
            .set_buyer_input_descriptor(buyer_input_descriptor)
            .set_seller_input_descriptor(seller_input_descriptor)
            .set_buyer_payout_address(buyer_payout_address)
            .set_seller_payout_address(seller_payout_address)
            .set_seller_payout_amount_excluding_fee(Amount::from_sat(30_000_000))
            .set_fee_rate(FeeRate::from_sat_per_vb_u32(15))
            .compute_unsigned_tx()?;
        Ok(builder)
    }
}
