use std::collections::BTreeSet;
use std::mem;

use bdk_wallet::bitcoin::amount::CheckedSum as _;
use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::opcodes::all::{OP_PUSHBYTES_27, OP_RETURN};
use bdk_wallet::bitcoin::{
    Amount, FeeRate, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxOut, Weight, psbt, script,
};
use rand::{RngCore, SeedableRng as _};
use rand_chacha::ChaCha20Rng;
use tracing::warn;
use wallet::protocol_wallet_api::ProtocolWalletApi;

use crate::receiver::Receiver;
use crate::swap::Swap as _;
use crate::transaction::{Result, TransactionErrorKind, TxOutput};

// We disallow half-deposit PSBTs with more than half the single-byte VarInt-representable limit
// number (252) of inputs or outputs, as otherwise merging the peer's PSBT could cause it to tip
// over the limit and lead to an unexpected (but slight) underpaying of the deposit tx fee.
// TODO: Maybe this is a little too restrictive. We could instead choose length limits that are on
//  the boundary of what would guarantee a standard deposit tx if both sides maxed them out.
pub const MAX_ALLOWED_HALF_PSBT_INPUT_NUM: usize = 126;
pub const MAX_ALLOWED_HALF_PSBT_OUTPUT_NUM: usize = 126;

// The wallet forces imported coins into a half-deposit only up to its own bound, so that the half
// leaves room within the input limit for at least as many coins that the wallet adds to reach the
// amount. A wallet that needs more than that still gets its half refused.
const _: () = assert!(wallet::MAX_FORCED_IMPORTED_INPUTS < MAX_ALLOWED_HALF_PSBT_INPUT_NUM);

/// A `redirect_reserve` is paid to a fresh address of `wallet`, right after the trade fee
/// receivers: the trader's Redirect reserve of ADR-0003 D4 (e), an own output that only the CPFP
/// child of the trader's Redirect Tx spends while the trade may need it. It gets the fee overpay
/// correction, so it is worth at least the amount asked for.
pub fn create_half_deposit_psbt(
    wallet: &mut (impl ProtocolWalletApi + ?Sized),
    deposit_amount: Amount,
    fee_rate: FeeRate,
    trade_fee_receivers: &[Receiver],
    redirect_reserve: Option<Amount>,
    rng: &mut dyn RngCore,
) -> Result<Psbt> {
    let mut recipients = Vec::with_capacity(2 + trade_fee_receivers.len());
    recipients.push((half_deposit_placeholder_spk(rng), deposit_amount));
    recipients.extend(trade_fee_receivers.iter()
        .map(|r| (r.address.script_pubkey(), r.amount)));
    if let Some(reserve) = redirect_reserve {
        recipients.push((wallet.new_address()?.script_pubkey(), reserve));
    }

    // TODO(trade coin selection): The BMP wallet selects with `AlwaysSpendImportedFirst`, so
    //  the confirmed and unlocked imported coins (such as an earlier trade's payout) become
    //  required inputs, up to the wallet's bounds. Trade funding needs its own policy.
    let mut psbt = wallet.create_psbt(recipients, fee_rate)?;

    // Calculate tx fee overpay unconditionally, as this performs additional checks on the PSBT:
    let overpay_msat = u64::try_from(half_psbt_fee_overpay_msat(&psbt, fee_rate)?)
        .map_err(|_| TransactionErrorKind::InvalidPsbt)?;
    // The reserve if there is one, else the change if there is one.
    let change_output_index = 1 + trade_fee_receivers.len();
    if psbt.unsigned_tx.output.len() > change_output_index {
        // Correct any tx fee overpay due to overly conservative input witness size estimation by
        // BDK (as each witness is assumed to potentially have a non-default sighash type in the
        // case of P2TR and not grind for low R in the case of P2WPKH), and also due to the fact
        // that each would-be-signed half-deposit PSBT is 1 wu bigger than ideal.
        let overpay = Amount::from_sat(overpay_msat / 1000);
        psbt.unsigned_tx.output[change_output_index].value += overpay;
    }
    psbt.redact_sensitive_fields();
    Ok(psbt)
}

pub trait Redact {
    fn redact_sensitive_fields(&mut self);
}

impl Redact for Psbt {
    fn redact_sensitive_fields(&mut self) {
        self.inputs.iter_mut().for_each(psbt::Input::redact_sensitive_fields);
        self.outputs.iter_mut().for_each(psbt::Output::redact_sensitive_fields);
    }
}

impl Redact for psbt::Input {
    fn redact_sensitive_fields(&mut self) {
        self.tap_key_origins.clear();
        self.tap_scripts.clear();
        self.tap_script_sigs.clear();
        self.tap_internal_key = None;
        self.tap_merkle_root = None;
    }
}

impl Redact for psbt::Output {
    fn redact_sensitive_fields(&mut self) {
        self.tap_key_origins.clear();
        self.tap_internal_key = None;
        self.tap_tree = None;
    }
}

// The outputs of each trader's half-deposit PSBT consists of a temporary OP_RETURN placeholder with
// a 27-byte random datagram, burning their trade deposit, followed by any fee receivers(s) in the
// case of the seller (who the Rust side shall deem responsible for paying the trade fees), followed
// by optional change output(s).
//
// A 27-byte-length datagram is chosen to make the estimated weights of the signed half-deposit
// PSBTs sum to 2 wu more than the final signed deposit tx weight. (Attaining an exact match is not
// possible, due to the 4 wu granularity of non-witness part of the tx.)
//
// When the half-PSBTs are merged, the placeholders are replaced with the actual payout UTXOs. The
// injected randomness of the (trade-private) OP_RETURN datagrams ensures that a _deterministic_
// shuffling of the merged deposit PSBT inputs & outputs is unpredictable to any 3rd party.
fn half_deposit_placeholder_spk<R: RngCore + ?Sized>(rng: &mut R) -> ScriptBuf {
    let mut data = [0u8; 27];
    rng.fill_bytes(&mut data);
    script::Builder::new()
        .push_opcode(OP_RETURN)
        .push_slice(data)
        .into_script()
}

/// Locks every coin `psbt` spends in `wallet`, so that no other trade or wallet payment selects
/// them while the trade that owns `psbt` is open. Either all coins end up locked or, on error,
/// none of those this call locked stay locked. Call it under the same wallet borrow as the coin
/// selection that produced `psbt`, so nothing can select the coins in between.
///
/// The daemon releases these locks when it aborts a setup that its own `SignDepositTx` did not
/// commit (ADR-0004 D5): on the client's `AbortTradeSetup`, at `SETUP_TTL` and at a restart.
///
/// TODO(trade error states): Nothing releases the locks of a committed trade that never spends
///  its coins, besides the deposit timeout's reclaim (ADR-0005 D7): one closed cooperatively
///  before its deposit was published, or moved on by its own step before its deposit confirmed.
pub fn reserve_inputs(wallet: &mut (impl ProtocolWalletApi + ?Sized), psbt: &Psbt) -> Result<()> {
    let mut locked = Vec::new();
    for outpoint in prevout_set(psbt) {
        // Locking a locked coin succeeds, and a rollback must not release another holder's lock.
        if wallet.is_utxo_locked(outpoint) {
            continue;
        }
        if let Err(e) = wallet.lock_utxo(outpoint) {
            for outpoint in locked {
                // Best effort: the error being returned matters more than a failed unlock.
                if let Err(unlock_error) = wallet.unlock_utxo(outpoint) {
                    warn!(%outpoint, "Coin stays locked after a failed reservation: {unlock_error}");
                }
            }
            return Err(TransactionErrorKind::Wallet(e));
        }
        locked.push(outpoint);
    }
    Ok(())
}

pub fn prevout_set(psbt: &Psbt) -> BTreeSet<OutPoint> {
    psbt.unsigned_tx.input.iter().map(|input| input.previous_output).collect()
}

pub fn check_placeholder_output(psbt: &Psbt, expected_deposit: Amount) -> Result<()> {
    let Some(TxOut { value, script_pubkey }) = psbt.unsigned_tx.output.first() else {
        return Err(TransactionErrorKind::InvalidPsbt);
    };
    if *value != expected_deposit || !script_pubkey.is_op_return() || script_pubkey.len() != 29
        || script_pubkey.as_bytes()[1] != OP_PUSHBYTES_27.to_u8() {
        return Err(TransactionErrorKind::InvalidPsbt);
    }
    Ok(())
}

pub fn check_receiver_outputs(psbt: &Psbt, trade_fee_receivers: &[Receiver]) -> Result<()> {
    if psbt.unsigned_tx.output.len() <= trade_fee_receivers.len() ||
        (0..trade_fee_receivers.len())
            .any(|i| psbt.unsigned_tx.output[i + 1] != (&trade_fee_receivers[i]).into()) {
        return Err(TransactionErrorKind::InvalidPsbt);
    }
    Ok(())
}

fn input_coin(psbt: &Psbt, index: usize) -> Result<TxOutput> {
    if psbt.unsigned_tx.input[index].sequence != Sequence::ENABLE_RBF_NO_LOCKTIME {
        // Enforce that all deposit PSBT inputs have a sequence number of 0xFFFFFFFD.
        return Err(TransactionErrorKind::InvalidPsbt);
    }
    Ok(TxOutput {
        outpoint: psbt.unsigned_tx.input[index].previous_output,
        prevout: psbt.inputs[index].witness_utxo.clone()
            .ok_or(TransactionErrorKind::InvalidPsbt)?,
    })
}

fn half_psbt_fee_overpay_msat(psbt: &Psbt, target_fee_rate: FeeRate) -> Result<i64> {
    const INPUT_NON_WITNESS_WEIGHT: Weight = Weight::from_wu(164);

    // This is the extra weight of witness vs non-witness consensus-serialization (2 wu) minus 1 wu
    // to account for the fact that the base weight of a half-deposit PSBT is 194 wu, which is 1 wu
    // more than half the base weight (386 wu) of the final deposit tx, so just pretend it's 193 wu.
    const EXTRA_WEIGHT: Weight = Weight::from_wu(1);

    if psbt.inputs.len() > MAX_ALLOWED_HALF_PSBT_INPUT_NUM ||
        psbt.outputs.len() > MAX_ALLOWED_HALF_PSBT_OUTPUT_NUM {
        return Err(TransactionErrorKind::InvalidPsbt);
    }
    let mut signed_tx_weight = psbt.unsigned_tx.weight() + EXTRA_WEIGHT
        - INPUT_NON_WITNESS_WEIGHT * psbt.inputs.len() as u64;
    let mut input_amount = Amount::ZERO;

    for i in 0..psbt.inputs.len() {
        let coin = input_coin(psbt, i)?;
        signed_tx_weight += coin.estimated_input_weight()
            .ok_or(TransactionErrorKind::InvalidPsbt)?;
        input_amount = input_amount.checked_add(coin.prevout.value)
            .ok_or(TransactionErrorKind::Overflow)?;
    }
    (|| {
        let output_amount = psbt.unsigned_tx.output.iter().map(|o| o.value).checked_sum()?;
        let actual_fee_msat = input_amount.checked_sub(output_amount)?.to_sat().checked_mul(1000)?;
        let target_fee_msat = target_fee_rate.to_sat_per_kwu().checked_mul(signed_tx_weight.to_wu())?;

        Some(i64::try_from(actual_fee_msat).ok()? - i64::try_from(target_fee_msat).ok()?)
    })().ok_or(TransactionErrorKind::Overflow)
}

fn is_well_formed(psbt: &Psbt) -> bool {
    psbt.inputs.len() == psbt.unsigned_tx.input.len() &&
        psbt.outputs.len() == psbt.unsigned_tx.output.len() &&
        psbt.unsigned_tx.input.iter().all(|i| i.script_sig.is_empty() && i.witness.is_empty())
}

pub fn merge_psbt_halves(
    buyer_psbt: &Psbt,
    seller_psbt: &Psbt,
    target_fee_rate: FeeRate,
    num_receivers: usize,
) -> Result<Psbt> {
    fn re<T: Clone>(dest: &mut Vec<T>, src: &[T]) -> Vec<T> {
        let mut cloned_src = Vec::with_capacity(src.len() + dest.len());
        cloned_src.extend(src.iter().cloned());
        mem::replace(dest, cloned_src)
    }
    use std::convert::identity as id;

    if !is_well_formed(buyer_psbt) || buyer_psbt.outputs.is_empty() ||
        !is_well_formed(seller_psbt) || seller_psbt.outputs.is_empty() {
        return Err(TransactionErrorKind::InvalidPsbt);
    }

    let buyer_overpay_msat = half_psbt_fee_overpay_msat(buyer_psbt, target_fee_rate)?;
    let seller_overpay_msat = half_psbt_fee_overpay_msat(seller_psbt, target_fee_rate)?;
    if buyer_overpay_msat.is_negative() || seller_overpay_msat.is_negative() {
        return Err(TransactionErrorKind::InvalidPsbt);
    }
    #[expect(clippy::cast_sign_loss, reason = "already checked for negatives")]
    let overpay_total_msat = buyer_overpay_msat as u64 + seller_overpay_msat as u64;
    let buyer_has_change = buyer_psbt.outputs.len() > 1;
    let seller_has_change = seller_psbt.outputs.len() > 1 + num_receivers;

    // Because each PSBT half must pay tx fees rounded up to the next satoshi, the fee overpay of
    // the merged deposit tx can exceed 1 sat, even when neither half is overpaying. In that case,
    // give the extra 1 sat to whoever suffered the greater rounding error. Don't redistribute more
    // than 1 sat of overpay, however, as we probably shouldn't allow one peer to recover the other
    // peer's loss of change to dust.
    let award_1_sat_to_buyer = overpay_total_msat > 999 && buyer_has_change
        && (buyer_overpay_msat >= seller_overpay_msat || !seller_has_change);
    let award_1_sat_to_seller = overpay_total_msat > 999 && seller_has_change
        && !award_1_sat_to_buyer;

    let mut merged_psbt = seller_psbt.clone();
    let seller_tx_input = re(&mut merged_psbt.unsigned_tx.input, &buyer_psbt.unsigned_tx.input);
    let seller_tx_output = re(&mut merged_psbt.unsigned_tx.output, &buyer_psbt.unsigned_tx.output);
    let seller_inputs = re(&mut merged_psbt.inputs, &buyer_psbt.inputs);
    let seller_outputs = re(&mut merged_psbt.outputs, &buyer_psbt.outputs);
    if merged_psbt != *buyer_psbt {
        // All fields of the PSBT halves, apart from their input & output lists, must exactly match.
        return Err(TransactionErrorKind::InvalidPsbt);
    }
    merged_psbt.unsigned_tx.input.append(&mut id(seller_tx_input));
    merged_psbt.unsigned_tx.output.append(&mut id(seller_tx_output));
    merged_psbt.inputs.append(&mut id(seller_inputs));
    merged_psbt.outputs.append(&mut id(seller_outputs));

    let seller_output_start = buyer_psbt.outputs.len();
    if award_1_sat_to_buyer {
        merged_psbt.unsigned_tx.output[1].value += Amount::ONE_SAT;
    }
    if award_1_sat_to_seller {
        let i = seller_output_start + 1 + num_receivers;
        merged_psbt.unsigned_tx.output[i].value += Amount::ONE_SAT;
    }
    // Move the seller's placeholder output to the 2nd position (after the buyer's) for convenience:
    (&mut merged_psbt.outputs[..], &mut merged_psbt.unsigned_tx.output[..])
        .swap(1, seller_output_start);
    // Check for duplicate prevouts, which may be caused by the peer attempting to use some of ours:
    if prevout_set(&merged_psbt).len() != merged_psbt.inputs.len() {
        return Err(TransactionErrorKind::InvalidPsbt);
    }

    Ok(merged_psbt)
}

pub fn set_payouts_and_shuffle(psbt: &mut Psbt, buyer_payout: &mut TxOutput, seller_payout: &mut TxOutput) {
    let seed = psbt.unsigned_tx.compute_txid().to_byte_array();
    psbt.unsigned_tx.output[0] = buyer_payout.prevout.clone();
    psbt.unsigned_tx.output[1] = seller_payout.prevout.clone();
    [buyer_payout.outpoint.vout, seller_payout.outpoint.vout] = [0, 1];

    let mut rng = ChaCha20Rng::from_seed(seed);
    (&mut psbt.inputs[..], &mut psbt.unsigned_tx.input[..])
        .shuffle(&mut rng);
    (&mut psbt.outputs[..], (&mut psbt.unsigned_tx.output[..],
        (&mut buyer_payout.outpoint.vout, &mut seller_payout.outpoint.vout)))
        .shuffle(&mut rng);

    let txid = psbt.unsigned_tx.compute_txid();
    [buyer_payout.outpoint.txid, seller_payout.outpoint.txid] = [txid; 2];
}

pub fn extract_signed_tx(psbt: &Psbt) -> Result<Transaction> {
    if !is_well_formed(psbt) || psbt.inputs.iter().any(|input| input.final_script_sig.is_some()) {
        return Err(TransactionErrorKind::InvalidPsbt);
    }
    if psbt.inputs.iter().any(|input| input.final_script_witness.is_none()) {
        return Err(TransactionErrorKind::MissingSignature);
    }
    // TODO: Report undocumented panics in `Psbt::extract_tx` & `Psbt::fee` if the PSBT is malformed.
    Ok(psbt.clone().extract_tx()?)
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use bdk_wallet::bitcoin::transaction::Version;
    use bdk_wallet::bitcoin::{Address, Network, TxIn, Witness, absolute, secp256k1};
    use bdk_wallet::miniscript::psbt::PsbtInputExt as _;
    use bdk_wallet::psbt::PsbtUtils as _;
    use bdk_wallet::{KeychainKind, test_utils};

    use super::*;
    use crate::script_paths::deposit_payout_descriptor;

    static LIBSECP256K1_CTX: LazyLock<secp256k1::Secp256k1<secp256k1::All>> =
        LazyLock::new(secp256k1::Secp256k1::new);

    //noinspection SpellCheckingInspection
    #[test]
    fn bdk_trade_wallet_half_deposit_psbt() -> Result<()> {
        let descriptor = test_utils::get_test_tr_single_sig_xprv();
        let mut wallet = test_utils::get_funded_wallet_single(descriptor).0;
        let mut rng = rand::rng();

        let deposit_amount = Amount::from_sat(40_000);
        let fee_rate = FeeRate::from_sat_per_vb_u32(10);
        let receiver_address = "bcrt1qwk6p86mzqmstcsg99qlu2mhsp3766u68jktv6k"
            .parse::<Address<_>>()?.require_network(Network::Regtest)?;
        let trade_fee_receivers = [
            Receiver { address: receiver_address, amount: Amount::from_sat(5_000) }
        ];

        // Create a test half-deposit PSBT with one 50_000 sat input, one 40_000 sat OP_RETURN
        // output, one 5_000 sat trade fee output and one change output.
        let mut psbt = create_half_deposit_psbt(
            &mut wallet,
            deposit_amount,
            fee_rate,
            &trade_fee_receivers,
            None,
            &mut rng,
        )?;
        assert_eq!([40_000, 5_000, 3_202], psbt.unsigned_tx.output.first_chunk().unwrap().clone()
            .map(|o| o.value.to_sat()));

        let overpay_msat = half_psbt_fee_overpay_msat(&psbt, fee_rate)?;
        assert!((0..1000).contains(&overpay_msat));

        // (The PSBT halves would not ever be signed in production, only the merged and shuffled
        // Deposit Tx resulting from them.)
        wallet.sign_selected_inputs(&mut psbt, &|_| true)?;

        let fee_amount = psbt.fee_amount().unwrap();
        let actual_weight = psbt.extract_tx()?.weight();
        // The ideal weights of each would-be-signed deposit PSBT half are 1 wu less than their
        // actual signed tx weights. They sum exactly to the weight of the final signed Deposit Tx
        // and should accordingly each give rise to the target fee rate (10 sat/vB in this case).
        let ideal_weight = actual_weight - Weight::from_wu(1);
        assert!(fee_rate * actual_weight > fee_amount);
        assert_eq!(fee_rate * ideal_weight, fee_amount);
        Ok(())
    }

    #[test]
    fn a_half_deposit_psbt_pays_the_redirect_reserve_to_an_own_address_after_the_receivers()
    -> Result<()> {
        // ADR-0003 D4 (e): the reserve is an own output of at least R, after the receivers,
        // so the peer's checks of the placeholder and the receivers see the same half.
        let descriptor = test_utils::get_test_tr_single_sig_xprv();
        let mut wallet = test_utils::get_funded_wallet_single(descriptor).0;
        let fee_rate = FeeRate::from_sat_per_vb_u32(10);
        let receiver = Receiver {
            address: "bcrt1qwk6p86mzqmstcsg99qlu2mhsp3766u68jktv6k"
                .parse::<Address<_>>()?
                .require_network(Network::Regtest)?,
            amount: Amount::from_sat(5_000),
        };
        let reserve = Amount::from_sat(2_500);
        let psbt = create_half_deposit_psbt(
            &mut wallet,
            Amount::from_sat(40_000),
            fee_rate,
            std::slice::from_ref(&receiver),
            Some(reserve),
            &mut rand::rng(),
        )?;
        check_placeholder_output(&psbt, Amount::from_sat(40_000))?;
        check_receiver_outputs(&psbt, std::slice::from_ref(&receiver))?;
        let output = &psbt.unsigned_tx.output;
        assert_eq!(
            output.len(),
            3,
            "the reserve takes the change, which is dust"
        );
        assert!(wallet.is_mine(output[2].script_pubkey.clone()));
        let overpay_msat = half_psbt_fee_overpay_msat(&psbt, fee_rate)?;
        assert!(output[2].value >= reserve, "{}", output[2].value);
        assert!(
            (0..1_000).contains(&overpay_msat),
            "the correction went to the reserve: {overpay_msat} msat left"
        );

        // Without the coins for it, the half is refused: before any nonce of the trade.
        let refused = create_half_deposit_psbt(
            &mut wallet,
            Amount::from_sat(40_000),
            fee_rate,
            &[],
            Some(Amount::from_sat(10_000)),
            &mut rand::rng(),
        );
        assert!(
            matches!(
                refused,
                Err(TransactionErrorKind::Wallet(
                    wallet::error::WalletErrorKind::CreateTx(
                        bdk_wallet::error::CreateTxError::CoinSelection(_)
                    )
                ))
            ),
            "{refused:?}"
        );
        Ok(())
    }

    /// A wallet that must spend both of its coins to fund a 60k sat deposit.
    fn two_coin_wallet() -> bdk_wallet::Wallet {
        let descriptor = test_utils::get_test_tr_single_sig_xprv();
        let mut wallet = test_utils::get_funded_wallet_single(descriptor).0;
        test_utils::receive_output_in_latest_block(&mut wallet, Amount::from_sat(30_000));
        wallet
    }

    fn two_coin_half_psbt(wallet: &mut (impl ProtocolWalletApi + ?Sized)) -> Result<Psbt> {
        let psbt = create_half_deposit_psbt(
            wallet,
            Amount::from_sat(60_000),
            FeeRate::from_sat_per_vb_u32(2),
            &[],
            None,
            &mut rand::rng(),
        )?;
        assert_eq!(2, psbt.unsigned_tx.input.len());
        Ok(psbt)
    }

    #[test]
    fn reserved_half_deposit_psbt_inputs_are_locked_and_not_reselected() -> Result<()> {
        let mut wallet = two_coin_wallet();
        let psbt = two_coin_half_psbt(&mut wallet)?;

        reserve_inputs(&mut wallet, &psbt)?;

        let locked: BTreeSet<OutPoint> = wallet.list_locked_utxos().into_iter().collect();
        assert_eq!(prevout_set(&psbt), locked);
        assert!(
            create_half_deposit_psbt(
                &mut wallet,
                Amount::from_sat(1_000),
                FeeRate::from_sat_per_vb_u32(2),
                &[],
                None,
                &mut rand::rng()
            )
            .is_err(),
            "reserved coins must not be selected again"
        );
        Ok(())
    }

    /// Delegates to a BDK wallet, but fails to lock `fails_on`.
    struct FailingLock {
        wallet: bdk_wallet::Wallet,
        fails_on: OutPoint,
    }

    impl FailingLock {
        /// A two-coin wallet that fails to lock the second coin of `psbt` (in the order
        /// [`reserve_inputs`] locks them), returned with `psbt`.
        fn for_second_coin() -> Result<(Self, Psbt)> {
            let mut wallet = two_coin_wallet();
            let psbt = two_coin_half_psbt(&mut wallet)?;
            let fails_on = *prevout_set(&psbt).last().expect("two coins");
            Ok((Self { wallet, fails_on }, psbt))
        }
    }

    impl ProtocolWalletApi for FailingLock {
        fn network(&self) -> Network {
            self.wallet.network()
        }
        fn new_address(&mut self) -> wallet::error::Result<Address> {
            self.wallet.new_address()
        }
        fn new_internal_key(
            &mut self,
        ) -> wallet::error::Result<bdk_wallet::bitcoin::XOnlyPublicKey> {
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
            pk: musig2::secp::Scalar,
            tap_tree: Option<
                bdk_wallet::miniscript::descriptor::TapTree<bdk_wallet::bitcoin::XOnlyPublicKey>,
            >,
        ) -> wallet::error::Result<()> {
            self.wallet.import_private_key(pk, tap_tree)
        }
        fn lock_utxo(&mut self, utxo: OutPoint) -> wallet::error::Result<()> {
            if utxo == self.fails_on {
                return Err(wallet::error::WalletErrorKind::InvalidUTXO);
            }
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
        fn is_recovering(&self) -> bool {
            self.wallet.is_recovering()
        }
        fn holds_no_trade_key(&self) -> bool {
            self.wallet.holds_no_trade_key()
        }
        fn reserve_utxos(
            &mut self,
            owner: &str,
            outpoints: &[OutPoint],
        ) -> wallet::error::Result<()> {
            self.wallet.reserve_utxos(owner, outpoints)
        }
        fn release_utxos(&mut self, owner: &str) -> wallet::error::Result<Vec<OutPoint>> {
            self.wallet.release_utxos(owner)
        }
        fn reserved_utxos(&self) -> Vec<(OutPoint, String)> {
            self.wallet.reserved_utxos()
        }
        fn build_cpfp_child(
            &mut self,
            request: &wallet::cpfp::CpfpRequest<'_>,
        ) -> wallet::error::Result<Transaction> {
            self.wallet.build_cpfp_child(request)
        }
        fn forget_conflicted_tx(
            &mut self,
            txid: bdk_wallet::bitcoin::Txid,
            winner: &Transaction,
        ) -> wallet::error::Result<()> {
            self.wallet.forget_conflicted_tx(txid, winner)
        }

        fn build_reclaim_tx(
            &mut self,
            coins: &[OutPoint],
            fee_rate: FeeRate,
        ) -> wallet::error::Result<Transaction> {
            self.wallet.build_reclaim_tx(coins, fee_rate)
        }
    }

    #[test]
    fn failed_reservation_leaves_no_coin_locked() -> Result<()> {
        let (mut wallet, psbt) = FailingLock::for_second_coin()?;

        assert!(reserve_inputs(&mut wallet, &psbt).is_err());
        assert!(
            wallet.list_locked_utxos().is_empty(),
            "a failed reservation must be rolled back"
        );
        Ok(())
    }

    #[test]
    fn failed_reservation_keeps_a_lock_it_did_not_take() -> Result<()> {
        let (mut wallet, psbt) = FailingLock::for_second_coin()?;
        let held_elsewhere = *prevout_set(&psbt).first().expect("two coins");
        wallet.lock_utxo(held_elsewhere)?;

        assert!(reserve_inputs(&mut wallet, &psbt).is_err());
        assert_eq!(
            wallet.list_locked_utxos(),
            [held_elsewhere],
            "the rollback must not release a coin another holder locked"
        );
        Ok(())
    }

    #[test]
    fn bdk_trade_wallet_new_address() -> Result<()> {
        let descriptor = test_utils::get_test_tr_single_sig_xprv();
        let mut wallet = test_utils::get_funded_wallet_single(descriptor).0;

        // Wallet was created with one already-used non-change address at index 0.
        assert_eq!(Some(0), wallet.derivation_index(KeychainKind::External));

        let addresses = [wallet.new_address()?, wallet.new_address()?];
        let spk_indices = addresses.map(|addr|
            wallet.spk_index().index_of_spk(addr.script_pubkey()).expect("missing address").1);

        assert_eq!([1, 2], spk_indices);
        Ok(())
    }

    #[test]
    fn bdk_trade_wallet_new_internal_key() -> Result<()> {
        let descriptor = test_utils::get_test_tr_single_sig_xprv();
        let mut wallet = test_utils::get_funded_wallet_single(descriptor).0;

        // Wallet was created with one already-used non-change address at index 0.
        assert_eq!(Some(0), wallet.derivation_index(KeychainKind::External));

        let ik1 = wallet.new_internal_key()?;
        let addr2 = wallet.new_address()?;
        let ik3 = wallet.new_internal_key()?;

        let spk1 = ScriptBuf::new_p2tr(&*LIBSECP256K1_CTX, ik1, None);
        let spk2 = addr2.script_pubkey();
        let spk3 = ScriptBuf::new_p2tr(&*LIBSECP256K1_CTX, ik3, None);

        let spk_indices = [spk1, spk2, spk3].map(|spk|
            wallet.spk_index().index_of_spk(spk).expect("missing spk").1);

        assert_eq!([1, 2, 3], spk_indices);
        Ok(())
    }

    const FEE_RATE: FeeRate = FeeRate::from_sat_per_kwu(5158);
    const BUYERS_DEPOSIT: Amount = Amount::from_sat(20_000_016);
    const SELLERS_DEPOSIT: Amount = Amount::from_sat(139_999_984);

    /// The half deposit PSBTs of the mock buyer and seller wallets.
    fn halves() -> Result<[Psbt; 2]> {
        let mut rng = ChaCha20Rng::from_seed([0x96; 32]);
        Ok([
            create_half_deposit_psbt(
                &mut crate::mocks::mock_buyer_trade_wallet(),
                BUYERS_DEPOSIT,
                FEE_RATE,
                &[],
                None,
                &mut rng,
            )?,
            create_half_deposit_psbt(
                &mut crate::mocks::mock_seller_trade_wallet(),
                SELLERS_DEPOSIT,
                FEE_RATE,
                &[],
                None,
                &mut rng,
            )?,
        ])
    }

    #[test]
    fn merged_halves_keep_every_input_and_output() -> Result<()> {
        // No input or output of either half is lost or added, and the placeholders lead.
        let [buyer, seller] = halves()?;
        let merged = merge_psbt_halves(&buyer, &seller, FEE_RATE, 0)?;
        assert_eq!(
            prevout_set(&merged),
            &prevout_set(&buyer) | &prevout_set(&seller)
        );
        assert_eq!(
            merged.inputs.len(),
            buyer.inputs.len() + seller.inputs.len()
        );
        assert_eq!(
            merged.outputs.len(),
            buyer.outputs.len() + seller.outputs.len()
        );
        assert_eq!(merged.unsigned_tx.output[0], buyer.unsigned_tx.output[0]);
        assert_eq!(merged.unsigned_tx.output[1], seller.unsigned_tx.output[0]);
        assert!(is_well_formed(&merged));
        assert!(matches!(
            extract_signed_tx(&merged),
            Err(TransactionErrorKind::MissingSignature)
        ));
        Ok(())
    }

    #[test]
    fn halves_that_do_not_fit_together_are_refused() -> Result<()> {
        // What a peer could send instead of a proper half.
        let [buyer, seller] = halves()?;
        let refused = |seller: &Psbt, fee_rate| {
            matches!(
                merge_psbt_halves(&buyer, seller, fee_rate, 0),
                Err(TransactionErrorKind::InvalidPsbt)
            )
        };
        assert!(refused(&buyer, FEE_RATE), "the buyer's own coins");
        assert!(
            refused(
                &seller,
                FeeRate::from_sat_per_kwu(FEE_RATE.to_sat_per_kwu() + 100)
            ),
            "fee too low"
        );

        let mut signed = seller.clone();
        signed.unsigned_tx.input[0].witness = Witness::from_slice(&[[1; 64]]);
        assert!(refused(&signed, FEE_RATE), "witness in the unsigned tx");

        let mut other_version = seller.clone();
        other_version.unsigned_tx.version = Version(3);
        assert!(refused(&other_version, FEE_RATE), "another version");

        let mut final_sequence = seller.clone();
        final_sequence.unsigned_tx.input[0].sequence = Sequence::MAX;
        assert!(refused(&final_sequence, FEE_RATE), "a non-RBF sequence");

        let mut no_utxo = seller.clone();
        no_utxo.inputs[0].witness_utxo = None;
        assert!(refused(&no_utxo, FEE_RATE), "no witness UTXO");

        let mut no_outputs = seller.clone();
        no_outputs.unsigned_tx.output.clear();
        no_outputs.outputs.clear();
        assert!(refused(&no_outputs, FEE_RATE), "no outputs");

        let mut missing_input_map = seller.clone();
        missing_input_map.inputs.pop();
        assert!(
            refused(&missing_input_map, FEE_RATE),
            "input maps do not match the tx"
        );

        let mut repeated_input = seller.clone();
        repeated_input
            .unsigned_tx
            .input
            .push(repeated_input.unsigned_tx.input[0].clone());
        repeated_input.inputs.push(repeated_input.inputs[0].clone());
        assert!(
            refused(&repeated_input, FEE_RATE),
            "one coin twice in the peer's half"
        );

        let mut p2wsh_input = seller;
        p2wsh_input.inputs[0]
            .witness_utxo
            .as_mut()
            .expect("set")
            .script_pubkey = ScriptBuf::new_p2wsh(&ScriptBuf::new().wscript_hash());
        assert!(
            refused(&p2wsh_input, FEE_RATE),
            "a coin of unknown spend weight"
        );
        Ok(())
    }

    #[test]
    fn merged_halves_with_receivers_lose_no_value_and_give_a_rounding_sat_to_a_change() -> Result<()>
    {
        // The seller's half carries the trade fee receivers, so the seller's change
        // follows them.
        //noinspection SpellCheckingInspection
        let addresses = [
            "bcrt1p88h9s6lq8jw3ehdlljp7sa85kwpp9lvyrl077twvjnackk4lxt0sffnlrk",
            "bcrt1phhl8d90r9haqwtvw2cv4ryjl8tlnqrv48nhpy7yyks5du6mr66xq5nlwhz",
        ];
        let total = |outputs: &[TxOut]| -> Amount { outputs.iter().map(|o| o.value).sum() };
        for num_receivers in [1, 2] {
            let receivers: Vec<Receiver> = addresses[..num_receivers]
                .iter()
                .map(|a| Receiver {
                    address: a.parse::<Address<_>>().expect("valid").assume_checked(),
                    amount: Amount::from_sat(5_000),
                })
                .collect();
            let mut rng = ChaCha20Rng::from_seed([0x96; 32]);
            let buyer = create_half_deposit_psbt(
                &mut crate::mocks::mock_buyer_trade_wallet(),
                BUYERS_DEPOSIT,
                FEE_RATE,
                &[],
                None,
                &mut rng,
            )?;
            let seller = create_half_deposit_psbt(
                &mut crate::mocks::mock_seller_trade_wallet(),
                SELLERS_DEPOSIT,
                FEE_RATE,
                &receivers,
                None,
                &mut rng,
            )?;
            check_receiver_outputs(&seller, &receivers)?;
            let change_index = 1 + num_receivers;
            assert_eq!(
                seller.unsigned_tx.output.len(),
                change_index + 1,
                "seller has change"
            );

            // Each half rounds its fee up by less than a sat, so at most one sat is awarded, to a
            // change output.
            let merged = merge_psbt_halves(&buyer, &seller, FEE_RATE, num_receivers)?;
            let halves_total = total(&buyer.unsigned_tx.output) + total(&seller.unsigned_tx.output);
            let awarded = total(&merged.unsigned_tx.output) - halves_total;
            assert!(awarded <= Amount::ONE_SAT, "{awarded}");
            let change_outputs = [
                &buyer.unsigned_tx.output[1],
                &seller.unsigned_tx.output[change_index],
            ];
            let new_outputs: Vec<_> = merged
                .unsigned_tx
                .output
                .iter()
                .filter(|o| {
                    !buyer.unsigned_tx.output.contains(o) && !seller.unsigned_tx.output.contains(o)
                })
                .collect();
            assert_eq!(new_outputs.len(), usize::from(awarded == Amount::ONE_SAT));
            for output in new_outputs {
                assert!(
                    change_outputs
                        .iter()
                        .any(|c| c.script_pubkey == output.script_pubkey
                            && c.value + Amount::ONE_SAT == output.value)
                );
            }

            // One sat less of seller change makes the overpay exceed a sat, which goes back to
            // the seller's change, not to a receiver.
            let mut overpaying = seller.clone();
            overpaying.unsigned_tx.output[change_index].value -= Amount::ONE_SAT;
            let merged = merge_psbt_halves(&buyer, &overpaying, FEE_RATE, num_receivers)?;
            assert_eq!(total(&merged.unsigned_tx.output), halves_total);
            let seller_change = &seller.unsigned_tx.output[change_index];
            assert_eq!(
                merged
                    .unsigned_tx
                    .output
                    .iter()
                    .filter(|o| *o == seller_change)
                    .count(),
                1
            );
            for receiver in &receivers {
                let output = TxOut::from(receiver);
                assert_eq!(
                    merged
                        .unsigned_tx
                        .output
                        .iter()
                        .filter(|o| **o == output)
                        .count(),
                    1
                );
            }
        }
        Ok(())
    }

    #[test]
    fn bdk_trade_wallet_multisig_signing() -> Result<()> {
        let descriptors = test_utils::get_test_tr_single_sig_xprv_and_change_desc();
        let mut buyer_wallet = test_utils::get_funded_wallet_single(descriptors.0).0;
        let mut seller_wallet = test_utils::get_funded_wallet_single(descriptors.1).0;

        let payout_address = buyer_wallet.new_address()?;

        // Generate buyer and seller pubkeys from their respective wallet HD keychains.
        let internal_key =
            &"0000000000000000000000000000000000000000000000000000000000000001".parse().unwrap();
        let buyer_pub_key = &buyer_wallet.new_internal_key()?;
        let seller_pub_key = &seller_wallet.new_internal_key()?;

        // Input descriptor: tr({internal_key},and_v(v:pk({buyer_pub_key}),pk({seller_pub_key})))
        let multisig_desc = deposit_payout_descriptor(internal_key, buyer_pub_key, seller_pub_key)?;

        // Create a PSBT paying from a single 1 BTC dummy input into the buyer's wallet, with zero
        // fee, and update the input metadata with the above descriptor.
        let unsigned_tx = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::ONE_BTC,
                script_pubkey: payout_address.script_pubkey(),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(unsigned_tx)?;
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::ONE_BTC,
            script_pubkey: multisig_desc.script_pubkey(),
        });
        psbt.inputs[0].update_with_descriptor_unchecked(&multisig_desc)?;

        // After the buyer signs, the PSBT holds one tapscript signature but is not yet finalized.
        buyer_wallet.sign_selected_inputs(&mut psbt, &|_| true)?;
        assert_eq!(1, psbt.inputs[0].tap_script_sigs.len());
        assert!(psbt.inputs[0].final_script_witness.is_none());

        // After the seller signs, the PSBT is automatically finalized, clearing remaining metadata.
        seller_wallet.sign_selected_inputs(&mut psbt, &|_| true)?;
        assert!(psbt.inputs[0].tap_script_sigs.is_empty());
        assert!(psbt.inputs[0].final_script_witness.is_some());

        // Expected weight of signed multisig tx is 168 wu greater than that of a regular single-
        // keyspend-input, single-P2TR-output tx (namely, `SIGNED_FORWARDING_TX_WEIGHT` = 444 wu).
        assert_eq!(Weight::from_wu(612), psbt.extract_tx()?.weight());
        Ok(())
    }
}
