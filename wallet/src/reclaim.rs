//! The reclaim of a trade's deposit inputs (ADR-0005 D7): a tx that spends exactly the given
//! coins of this wallet, locked ones included, to one fresh change output. It double-spends a
//! Deposit Tx that never confirmed on purpose, so its inputs come back to the wallet without a
//! lock ever being released by a timeout alone (ADR-0003 D4 (e), ordering rule).

use std::collections::BTreeSet;

use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    Amount, FeeRate, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Weight,
    Witness, absolute, psbt,
};
use bdk_wallet::{KeychainKind, SignOptions, Wallet};
use thiserror::Error;

use crate::cpfp;
use crate::error::{Result, WalletErrorKind};

/// The dust limit of a P2TR output.
const P2TR_DUST: Amount = Amount::from_sat(330);

#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReclaimError {
    #[error("no coin to reclaim")]
    NoCoins,
    #[error("the coin {0} is listed twice")]
    Duplicate(OutPoint),
    #[error("the coin {0} is not an unspent coin of this wallet")]
    NotOwned(OutPoint),
    #[error("the coins are worth {value}, not more than the fee {fee} and dust")]
    Unfunded { value: Amount, fee: Amount },
    #[error("the reclaim could not be signed in full")]
    NotSigned,
    #[error("the reclaim would weigh {0}, more than its fee was planned for")]
    TooHeavy(Weight),
}

/// The signed weight of a reclaim of `coins` P2TR key-path coins to one P2TR output: the shape
/// of a CPFP child, see [`cpfp::child_weight`]. A key-path spend of an imported payout key, which
/// a deposit may spend too, has the same 64-byte witness. Our own deposit inputs are always one
/// of the two (BIP86 keychains and imported P2TR keys); only a peer's input may be P2WPKH, which
/// a reclaim never spends.
pub const fn reclaim_weight(coins: u64) -> Weight {
    cpfp::child_weight(coins)
}

/// The fee of a reclaim of `coins` coins at `fee_rate`, on its size in whole vbytes, as a node
/// checks a tx against its minimum.
pub fn reclaim_fee(coins: u64, fee_rate: FeeRate) -> Option<Amount> {
    fee_rate.fee_vb(reclaim_weight(coins).to_vbytes_ceil())
}

/// The unsigned reclaim of `coins`, each with the PSBT input that lets its wallet sign it, to
/// the script `change_script` gives: version 2, nLockTime 0, every input replaceable (BIP 125),
/// so a reclaim that is stuck can be replaced and one that loses to its Deposit Tx simply never
/// confirms. The script is asked for only once the coins pay the fee and dust, as revealing an
/// address persists it, and a reclaim that fails is tried again at every sync.
pub(crate) fn reclaim_psbt(
    coins: Vec<(OutPoint, psbt::Input)>,
    fee_rate: FeeRate,
    change_script: impl FnOnce() -> ScriptBuf,
) -> Result<Psbt> {
    let fee = reclaim_fee(coins.len() as u64, fee_rate).ok_or(ReclaimError::Unfunded {
        value: Amount::ZERO,
        fee: Amount::MAX,
    })?;
    let value = coins
        .iter()
        .try_fold(Amount::ZERO, |sum, (outpoint, input)| {
            let txout = input
                .witness_utxo
                .as_ref()
                .ok_or(ReclaimError::NotOwned(*outpoint))?;
            sum.checked_add(txout.value).ok_or(ReclaimError::Unfunded {
                value: Amount::MAX,
                fee,
            })
        })?;
    let change = value
        .checked_sub(fee)
        .filter(|change| *change >= P2TR_DUST)
        .ok_or(ReclaimError::Unfunded { value, fee })?;
    let tx = Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: coins
            .iter()
            .map(|(outpoint, _)| TxIn {
                previous_output: *outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: change,
            script_pubkey: change_script(),
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|_| WalletErrorKind::MalformedPsbt)?;
    for (psbt_input, (_, input)) in psbt.inputs.iter_mut().zip(coins) {
        *psbt_input = input;
    }
    Ok(psbt)
}

/// Refuses an empty or repeated coin list, before anything is revealed or signed.
pub(crate) fn check_coins(coins: &[OutPoint]) -> Result<()> {
    if coins.is_empty() {
        return Err(ReclaimError::NoCoins.into());
    }
    let mut seen = BTreeSet::new();
    for coin in coins {
        if !seen.insert(*coin) {
            return Err(ReclaimError::Duplicate(*coin).into());
        }
    }
    Ok(())
}

/// The PSBT input of an unspent coin of `wallet`, locked or not, or `None` if it has none.
pub(crate) fn hd_input(wallet: &Wallet, coin: OutPoint) -> Result<Option<psbt::Input>> {
    let Some(local) = wallet.get_utxo(coin).filter(|local| !local.is_spent) else {
        return Ok(None);
    };
    let txout = local.txout.clone();
    let mut input = wallet.get_psbt_input(local, None, true)?;
    input.witness_utxo = Some(txout);
    Ok(Some(input))
}

/// The signed tx of a reclaim PSBT, once every input is final and the tx weighs no more than its
/// fee was planned for.
pub(crate) fn extract(psbt: Psbt) -> Result<Transaction> {
    if psbt
        .inputs
        .iter()
        .any(|input| input.final_script_witness.is_none())
    {
        return Err(ReclaimError::NotSigned.into());
    }
    let planned = reclaim_weight(psbt.inputs.len() as u64);
    let tx = psbt.extract_tx()?;
    if tx.weight() > planned {
        return Err(ReclaimError::TooHeavy(tx.weight()).into());
    }
    Ok(tx)
}

/// The signing options of a reclaim: its PSBT carries each coin's output, not its parent tx.
pub(crate) fn sign_options() -> SignOptions {
    SignOptions {
        trust_witness_utxo: true,
        ..SignOptions::default()
    }
}

/// Builds and signs the reclaim of `coins`, all of `wallet`'s HD keychains, at `fee_rate`, its
/// change to a fresh internal address. Nothing is broadcast nor recorded.
pub fn build_reclaim_tx(
    wallet: &mut Wallet,
    coins: &[OutPoint],
    fee_rate: FeeRate,
) -> Result<Transaction> {
    check_coins(coins)?;
    let inputs = coins
        .iter()
        .map(|coin| {
            hd_input(wallet, *coin)?
                .map(|input| (*coin, input))
                .ok_or_else(|| ReclaimError::NotOwned(*coin).into())
        })
        .collect::<Result<Vec<_>>>()?;
    let mut psbt = reclaim_psbt(inputs, fee_rate, || {
        wallet
            .reveal_next_address(KeychainKind::Internal)
            .script_pubkey()
    })?;
    wallet.sign(&mut psbt, sign_options())?;
    extract(psbt)
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::Txid;
    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::chain::ChainPosition;
    use bdk_wallet::test_utils::{
        ReceiveTo, get_funded_wallet, get_test_tr_single_sig_xprv_and_change_desc, receive_output,
    };

    use super::*;

    /// A wallet with a confirmed coin of 50,000 sat and an unconfirmed one of 1,000,000 sat.
    fn wallet() -> Wallet {
        let (descriptor, change) = get_test_tr_single_sig_xprv_and_change_desc();
        let (mut wallet, _) = get_funded_wallet(descriptor, change);
        receive_output(
            &mut wallet,
            Amount::from_sat(1_000_000),
            ReceiveTo::Mempool(1),
        );
        wallet
    }

    fn coins(wallet: &Wallet) -> Vec<OutPoint> {
        wallet.list_unspent().map(|coin| coin.outpoint).collect()
    }

    #[test]
    fn a_reclaim_spends_exactly_its_coins_locked_or_not_to_one_change_output() {
        let mut wallet = wallet();
        let coins = coins(&wallet);
        assert_eq!(coins.len(), 2);
        // A trade's deposit inputs are locked; the reclaim spends them all the same.
        wallet.lock_outpoint(coins[0]);
        let value: Amount = coins
            .iter()
            .map(|c| wallet.get_utxo(*c).expect("a coin").txout.value)
            .sum();
        let rate = FeeRate::from_sat_per_vb_u32(7);
        let tx = build_reclaim_tx(&mut wallet, &coins, rate).unwrap();
        let spent: Vec<OutPoint> = tx.input.iter().map(|i| i.previous_output).collect();
        assert_eq!(spent, coins, "exactly the coins, in order");
        assert_eq!(tx.version, Version::TWO);
        assert_eq!(tx.lock_time, absolute::LockTime::ZERO);
        assert!(tx.input.iter().all(|i| i.sequence.is_rbf()));
        assert_eq!(tx.output.len(), 1);
        let change = &tx.output[0];
        assert_eq!(
            wallet
                .derivation_of_spk(change.script_pubkey.clone())
                .map(|(k, _)| k),
            Some(KeychainKind::Internal)
        );
        let fee = reclaim_fee(2, rate).unwrap();
        assert_eq!(
            fee,
            Amount::from_sat(7 * 169),
            "two inputs weigh 674 wu, 169 vB"
        );
        assert_eq!(change.value, value - fee, "the coins less the fee, exactly");
        assert!(tx.weight() <= reclaim_weight(2));
        assert!(tx.weight() >= reclaim_weight(2) - Weight::from_wu(2));
    }

    #[test]
    fn a_reclaim_of_a_foreign_spent_repeated_or_no_coin_is_refused_before_any_address() {
        let mut wallet = wallet();
        let coins = coins(&wallet);
        let rate = FeeRate::from_sat_per_vb_u32(1);
        let revealed = wallet.derivation_index(KeychainKind::Internal);
        let foreign = OutPoint::new(Txid::all_zeros(), 3);
        for (bad, expected) in [
            (vec![], ReclaimError::NoCoins),
            (vec![coins[0], coins[0]], ReclaimError::Duplicate(coins[0])),
            (vec![coins[0], foreign], ReclaimError::NotOwned(foreign)),
        ] {
            let result = build_reclaim_tx(&mut wallet, &bad, rate);
            assert!(
                matches!(&result, Err(WalletErrorKind::Reclaim(e)) if *e == expected),
                "{result:?}"
            );
        }
        assert_eq!(wallet.derivation_index(KeychainKind::Internal), revealed);
        // A coin the wallet saw spent is no longer its to reclaim.
        let confirmed = wallet
            .list_unspent()
            .find(|c| matches!(c.chain_position, ChainPosition::Confirmed { .. }))
            .expect("a confirmed coin")
            .outpoint;
        let spend = build_reclaim_tx(&mut wallet, &[confirmed], rate).unwrap();
        receive_spend(&mut wallet, spend);
        let result = build_reclaim_tx(&mut wallet, &[confirmed], rate);
        assert!(
            matches!(&result, Err(WalletErrorKind::Reclaim(ReclaimError::NotOwned(c))) if *c == confirmed),
            "{result:?}"
        );
    }

    #[test]
    fn coins_worth_no_more_than_the_fee_and_dust_are_refused() {
        let mut wallet = wallet();
        let coins = coins(&wallet);
        // One coin weighs 444 wu, 111 vB: 50,000 sat at 447 sat/vB leaves 383 sat of change, at
        // 448 sat/vB 272 sat, below dust.
        let small = wallet
            .list_unspent()
            .find(|c| c.txout.value == Amount::from_sat(50_000))
            .expect("the 50,000 sat coin")
            .outpoint;
        assert!(coins.contains(&small));
        let revealed = wallet.derivation_index(KeychainKind::Internal);
        let result = build_reclaim_tx(&mut wallet, &[small], FeeRate::from_sat_per_vb_u32(448));
        assert!(
            matches!(
                result,
                Err(WalletErrorKind::Reclaim(ReclaimError::Unfunded { .. }))
            ),
            "{result:?}"
        );
        assert_eq!(
            wallet.derivation_index(KeychainKind::Internal),
            revealed,
            "no address revealed for a reclaim that cannot be paid"
        );
        let tx =
            build_reclaim_tx(&mut wallet, &[small], FeeRate::from_sat_per_vb_u32(447)).unwrap();
        assert_eq!(reclaim_weight(1), Weight::from_wu(444));
        assert_eq!(
            tx.weight(),
            Weight::from_wu(444),
            "one input with a 64-byte signature"
        );
    }

    fn receive_spend(wallet: &mut Wallet, tx: Transaction) {
        wallet.apply_unconfirmed_txs([(std::sync::Arc::new(tx), 1)]);
    }
}
