//! The child that pays for a trade tx the wallet did not build (CPFP, ADR-0003 D4 (b)): an
//! output of that tx paying this wallet, such as the anchor of a Warning Tx or a Redirect Tx,
//! spent with confirmed coins of the HD wallet to one fresh change output. The parent is handed
//! in, as a wallet on compact block filters does not see an unconfirmed tx it did not build.
//! A later child of the same output replaces the earlier one in a mempool (`BumpFee`).

use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    Amount, FeeRate, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Weight,
    Witness, absolute,
};
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::{KeychainKind, LocalOutput, SignOptions, Wallet};
use thiserror::Error;

use crate::error::{Result, WalletErrorKind};

/// The version that makes a tx TRUC (BIP 431).
pub const TRUC_VERSION: Version = Version(3);
/// The most a child of an unconfirmed TRUC parent may weigh: 1,000 vB (BIP 431).
pub const MAX_TRUC_CHILD_WEIGHT: Weight = Weight::from_wu(4_000);
/// Every child pays at least this on its own weight: 1 sat/vB, ADR-0003 `FEE_RATE_FLOOR`.
pub const CHILD_FEE_RATE_FLOOR: FeeRate = FeeRate::from_sat_per_kwu(250);
/// The dust limit of a P2TR output.
const P2TR_DUST: Amount = Amount::from_sat(330);

#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CpfpError {
    #[error("the parent output is not one of this wallet's")]
    ParentOutputNotOwned,
    #[error("a parent of version {0} is not supported")]
    UnsupportedVersion(Version),
    #[error("the reserve coin {0} is not a confirmed unspent coin of this wallet")]
    ReserveUnusable(OutPoint),
    #[error("{needed} more is needed for the child")]
    Unfunded { needed: Amount },
    #[error("the child would weigh {0}, above what its parent allows")]
    TooHeavy(Weight),
    #[error("the child could not be signed in full")]
    NotSigned,
    #[error("parent and child would pay {fee} in fees, above their cap of {cap}")]
    OverSpendCap { fee: Amount, cap: Amount },
    #[error("the child to replace already takes its package to the target")]
    AlreadyAtTarget,
    #[error("the child to replace does not spend the parent's output, or not only known coins")]
    NotAReplacement,
}

/// Where the coins besides the parent's output come from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CpfpFunding {
    /// Confirmed, unlocked coins of the HD wallet: the smallest one that funds the child alone,
    /// else the largest first, as many as the fee needs; for a Warning Tx, whose poster chooses
    /// when to post it (ADR-0003 D4 (b)). The child links the trade's anchor to the coins it
    /// spends on chain; a reserve coin of the trade's own (D4 (e)) does not tie the trade to the
    /// rest of the wallet. Coins under an imported key, such as earlier trades' payouts, are never
    /// taken, so a wallet that holds only those funds no Warning child; the Warning Tx then goes
    /// alone if it pays the relay floor. The chain driver also funds a Redirect Tx's child this
    /// way when its trade has no usable reserve (D4 (f)), a child that links the trade to the
    /// wallet and fails when the wallet has no spare coin. Held coins (`reserve_utxos`) are
    /// locked, so another trade's reserve is never taken.
    WalletCoins,
    /// The trade's reserve coin and nothing else, which the trade keeps locked for this use
    /// (ADR-0003 D4 (e)).
    Reserve(OutPoint),
}

/// A child to build: it spends `parent.output[own_vout]`, which pays this wallet.
#[derive(Clone, Debug)]
pub struct CpfpRequest<'a> {
    pub parent: &'a Transaction,
    pub own_vout: u32,
    /// The parent's fee, the value of its inputs less its outputs, which the wallet cannot
    /// compute as it does not know the parent's inputs.
    pub parent_fee: Amount,
    /// The rate of parent and child together.
    pub target: FeeRate,
    pub funding: CpfpFunding,
    /// The most parent and child may pay in fees together, so that a wrong fee source or relay
    /// floor costs a bounded amount (ADR-0003 D4 (d), `BUMP_SPEND_CAP_BPS`).
    pub max_package_fee: Amount,
    /// An earlier child of the same output, which this one replaces in a mempool: it pays at
    /// least the earlier one's fee plus the floor on its own size, and a higher rate than it
    /// (BIP 125 rules 3, 4 and 6 for a version 2 parent such as the Warning Tx, and TRUC sibling
    /// eviction for a version 3 one; ADR-0003 D4 (b)). Its coins may be spent again although the
    /// caller locked them for it.
    pub replaces: Option<&'a Transaction>,
}

/// The fee and the size of the child a new one replaces.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Replaced {
    pub fee: Amount,
    pub weight: Weight,
}

/// The signed weight of a child with `inputs` P2TR key-path inputs and one P2TR output, with
/// 64-byte signatures: non-witness bytes 4 + 1 + 41 per input + 1 + 43 + 4, witness bytes 2 + 66
/// per input. Two inputs give 674 wu, ADR-0003 `CPFP_CHILD_WEIGHT`.
pub const fn child_weight(inputs: u64) -> Weight {
    Weight::from_wu(4 * (53 + 41 * inputs) + 2 + 66 * inputs)
}

/// The fee of a child of `weight` for `request`: the package at the target, less what the parent
/// pays, and never less than the floor on the child's own size (ADR-0003 D4 (b)). Sizes are in
/// vbytes rounded up per tx, as a node checks a package against its minimum: on weight units a
/// package can fall a vbyte's fee short of the target. A child that replaces another pays what a
/// node asks of a replacement on top (see [`CpfpRequest::replaces`]).
fn child_fee(
    request: &CpfpRequest<'_>,
    weight: Weight,
    replaced: Option<Replaced>,
) -> Result<Amount, CpfpError> {
    let overflow = CpfpError::Unfunded {
        needed: Amount::MAX,
    };
    let child_vsize = weight.to_vbytes_ceil();
    let package_fee = u64::try_from(request.parent.vsize())
        .ok()
        .and_then(|parent_vsize| parent_vsize.checked_add(child_vsize))
        .and_then(|package_vsize| request.target.fee_vb(package_vsize))
        .ok_or_else(|| overflow.clone())?;
    let floor_fee = CHILD_FEE_RATE_FLOOR
        .fee_vb(child_vsize)
        .ok_or_else(|| overflow.clone())?;
    let fee = package_fee
        .checked_sub(request.parent_fee)
        .unwrap_or(Amount::ZERO)
        .max(floor_fee);
    let Some(replaced) = replaced else {
        return Ok(fee);
    };
    // The fee of the old child plus the incremental relay fee, which is the floor, on the new
    // size, and one sat more than the old rate on the new size.
    let increment = replaced.fee.checked_add(floor_fee);
    let old_vsize = replaced.weight.to_vbytes_ceil().max(1);
    let higher_rate = replaced
        .fee
        .to_sat()
        .checked_mul(child_vsize)
        .map(|scaled| Amount::from_sat(scaled / old_vsize + 1));
    match (increment, higher_rate) {
        (Some(increment), Some(higher_rate)) => Ok(fee.max(increment).max(higher_rate)),
        _ => Err(overflow),
    }
}

/// Whether `replaced` already takes the package of `request` to its target, so that no
/// replacement is needed.
fn at_target(request: &CpfpRequest<'_>, replaced: Replaced) -> bool {
    u64::try_from(request.parent.vsize())
        .ok()
        .and_then(|parent_vsize| parent_vsize.checked_add(replaced.weight.to_vbytes_ceil()))
        .and_then(|package_vsize| request.target.fee_vb(package_vsize))
        .zip(request.parent_fee.checked_add(replaced.fee))
        .is_some_and(|(needed, paid)| paid >= needed)
}

/// The fees that the parent of `request` and `child`, which [`build_cpfp_child`] built for it,
/// pay together: what a tx that replaces the package has to outbid (BIP 125 rule 3). The child's
/// fee is the one its plan priced at the weight of its input count, which its signed weight never
/// exceeds. A child that [`CpfpRequest::replaces`] another was priced against `replaced`, that
/// child's fee and size.
pub fn package_fee(
    request: &CpfpRequest<'_>,
    child: &Transaction,
    replaced: Option<Replaced>,
) -> Result<Amount, CpfpError> {
    let fee = child_fee(request, child_weight(child.input.len() as u64), replaced)?;
    request
        .parent_fee
        .checked_add(fee)
        .ok_or(CpfpError::Unfunded {
            needed: Amount::MAX,
        })
}

/// The change and the weight of a child that takes `chosen` besides the parent's output, or
/// `None` if they leave less than dust. Fails when no child with as many inputs can be built.
fn plan_with(
    request: &CpfpRequest<'_>,
    own_value: Amount,
    chosen: &[LocalOutput],
    replaced: Option<Replaced>,
) -> Result<Option<(Amount, Weight)>, CpfpError> {
    let weight = child_weight(1 + chosen.len() as u64);
    if request.parent.version == TRUC_VERSION && weight > MAX_TRUC_CHILD_WEIGHT {
        return Err(CpfpError::TooHeavy(weight));
    }
    let fee = child_fee(request, weight, replaced)?;
    let package_fee = request.parent_fee.checked_add(fee);
    if package_fee.is_none_or(|total| total > request.max_package_fee) {
        return Err(CpfpError::OverSpendCap {
            fee: package_fee.unwrap_or(Amount::MAX),
            cap: request.max_package_fee,
        });
    }
    let value = chosen
        .iter()
        .try_fold(own_value, |sum, coin| sum.checked_add(coin.txout.value))
        .ok_or(CpfpError::Unfunded {
            needed: Amount::MAX,
        })?;
    Ok(value
        .checked_sub(fee)
        .filter(|change| *change >= P2TR_DUST)
        .map(|change| (change, weight)))
}

/// The coins a child takes besides the parent's output, its change and its weight, as
/// [`CpfpFunding::WalletCoins`] says: none if the parent's output pays for the child, else the
/// smallest coin that does it alone, so that no more value than needed waits on an unconfirmed
/// tx, else the largest coins first until the change is at least dust. With `replaced`, the
/// child that [`CpfpRequest::replaces`], it pays a replacement's fee, and none is planned if that
/// child takes the package to the target already. Pure, so the selection is testable alone.
pub fn plan_child(
    request: &CpfpRequest<'_>,
    own_value: Amount,
    coins: &[LocalOutput],
    replaced: Option<Replaced>,
) -> Result<(Vec<LocalOutput>, Amount, Weight), CpfpError> {
    if replaced.is_some_and(|replaced| at_target(request, replaced)) {
        return Err(CpfpError::AlreadyAtTarget);
    }
    if let Some((change, weight)) = plan_with(request, own_value, &[], replaced)? {
        return Ok((vec![], change, weight));
    }
    let mut by_value: Vec<&LocalOutput> = coins.iter().collect();
    by_value.sort_by_key(|coin| coin.txout.value);
    for coin in &by_value {
        let one = std::slice::from_ref(*coin);
        if let Some((change, weight)) = plan_with(request, own_value, one, replaced)? {
            return Ok((one.to_vec(), change, weight));
        }
    }
    by_value.reverse();
    let largest_first: Vec<LocalOutput> = by_value.into_iter().cloned().collect();
    for count in 2..=largest_first.len() {
        let chosen = &largest_first[..count];
        if let Some((change, weight)) = plan_with(request, own_value, chosen, replaced)? {
            return Ok((chosen.to_vec(), change, weight));
        }
    }
    let weight = child_weight(1 + coins.len() as u64);
    let needed = child_fee(request, weight, replaced)?
        .checked_add(P2TR_DUST)
        .and_then(|needed| {
            let value = coins
                .iter()
                .try_fold(own_value, |sum, coin| sum.checked_add(coin.txout.value))?;
            needed.checked_sub(value)
        })
        .unwrap_or(Amount::MAX);
    Err(CpfpError::Unfunded { needed })
}

/// [`plan_child`], from the coins of the child that [`CpfpRequest::replaces`] first: they are
/// locked for that child already, so a bump they fund locks no coin beyond them, and the set of
/// locked coins stays the same across bumps (RP-04 releases none). The new child may leave one
/// of them out, which then stays locked unused. Only when they cannot fund the replacement are
/// all `coins` planned with, also past the spend cap: another coin may fund it with fewer inputs,
/// so a lighter child with a lower fee.
fn plan_replacement(
    request: &CpfpRequest<'_>,
    own_value: Amount,
    coins: &[LocalOutput],
    replaced: Option<Replaced>,
) -> Result<(Vec<LocalOutput>, Amount, Weight), CpfpError> {
    if let Some(child) = request.replaces {
        let reused: Vec<LocalOutput> = coins
            .iter()
            .filter(|coin| {
                child
                    .input
                    .iter()
                    .any(|input| input.previous_output == coin.outpoint)
            })
            .cloned()
            .collect();
        match plan_child(request, own_value, &reused, replaced) {
            Err(CpfpError::Unfunded { .. } | CpfpError::OverSpendCap { .. }) => {}
            planned => return planned,
        }
    }
    plan_child(request, own_value, coins, replaced)
}

/// The coins a child may take besides the parent's output: confirmed ones only, so that the
/// parent is the child's one unconfirmed ancestor, as TRUC requires and ADR-0003 D6 asks of
/// every child; for [`CpfpFunding::WalletCoins`] never a locked one, as trades lock their
/// deposit inputs and reserves, but for the coins of the child it replaces, locked for it.
fn candidate_coins(
    wallet: &Wallet,
    funding: CpfpFunding,
    is_locked: &dyn Fn(OutPoint) -> bool,
    replaces: Option<&Transaction>,
) -> Result<Vec<LocalOutput>, CpfpError> {
    let replaced_spends = |outpoint: OutPoint| {
        replaces.is_some_and(|child| {
            child
                .input
                .iter()
                .any(|input| input.previous_output == outpoint)
        })
    };
    let usable = |coin: &LocalOutput| {
        !coin.is_spent && matches!(coin.chain_position, ChainPosition::Confirmed { .. })
    };
    match funding {
        CpfpFunding::Reserve(outpoint) => {
            let coin = wallet
                .get_utxo(outpoint)
                .filter(usable)
                .ok_or(CpfpError::ReserveUnusable(outpoint))?;
            Ok(vec![coin])
        }
        CpfpFunding::WalletCoins => Ok(wallet
            .list_unspent()
            .filter(|coin| {
                usable(coin) && (!is_locked(coin.outpoint) || replaced_spends(coin.outpoint))
            })
            .collect()),
    }
}

/// The parent's output as a coin of the wallet, so that the wallet derives its key, although the
/// parent is not in its graph.
fn own_output(wallet: &Wallet, request: &CpfpRequest<'_>) -> Result<LocalOutput, CpfpError> {
    let txout = usize::try_from(request.own_vout)
        .ok()
        .and_then(|vout| request.parent.output.get(vout))
        .ok_or(CpfpError::ParentOutputNotOwned)?;
    let (keychain, derivation_index) = wallet
        .derivation_of_spk(txout.script_pubkey.clone())
        .ok_or(CpfpError::ParentOutputNotOwned)?;
    Ok(LocalOutput {
        outpoint: OutPoint::new(request.parent.compute_txid(), request.own_vout),
        txout: txout.clone(),
        keychain,
        is_spent: false,
        derivation_index,
        chain_position: ChainPosition::Unconfirmed {
            first_seen: None,
            last_seen: None,
        },
    })
}

/// The fee and the size of the child `request` replaces: it must spend the parent's output and
/// otherwise only coins whose values the wallet knows, as every child it built does.
fn replaced_child(
    wallet: &Wallet,
    request: &CpfpRequest<'_>,
    own: &LocalOutput,
) -> Result<Option<Replaced>, CpfpError> {
    let Some(child) = request.replaces else {
        return Ok(None);
    };
    if child.input.first().map(|input| input.previous_output) != Some(own.outpoint) {
        return Err(CpfpError::NotAReplacement);
    }
    let graph = wallet.tx_graph();
    let value_in = child
        .input
        .iter()
        .skip(1)
        .try_fold(own.txout.value, |sum, input| {
            graph
                .get_txout(input.previous_output)
                .and_then(|txout| sum.checked_add(txout.value))
        });
    let value_out = child
        .output
        .iter()
        .try_fold(Amount::ZERO, |sum, txout| sum.checked_add(txout.value));
    let fee = value_in
        .zip(value_out)
        .and_then(|(value_in, value_out)| value_in.checked_sub(value_out))
        .ok_or(CpfpError::NotAReplacement)?;
    Ok(Some(Replaced {
        fee,
        weight: child.weight(),
    }))
}

/// Builds, signs and checks the child of `request`, its change to a fresh internal address of
/// `wallet`. `is_locked` says which coins the caller's wallet keeps out of selection.
pub fn build_cpfp_child(
    wallet: &mut Wallet,
    request: &CpfpRequest<'_>,
    is_locked: &dyn Fn(OutPoint) -> bool,
) -> Result<Transaction> {
    if ![Version::TWO, TRUC_VERSION].contains(&request.parent.version) {
        return Err(CpfpError::UnsupportedVersion(request.parent.version).into());
    }
    let own = own_output(wallet, request)?;
    let replaced = replaced_child(wallet, request, &own)?;
    let coins = candidate_coins(wallet, request.funding, is_locked, request.replaces)?;
    let (chosen, change, weight) = plan_replacement(request, own.txout.value, &coins, replaced)?;
    let inputs: Vec<LocalOutput> = std::iter::once(own).chain(chosen).collect();
    let change_script = wallet
        .reveal_next_address(KeychainKind::Internal)
        .script_pubkey();
    let mut psbt = child_psbt(
        wallet,
        request.parent.version,
        &inputs,
        change,
        change_script,
    )?;
    let options = SignOptions {
        trust_witness_utxo: true,
        ..SignOptions::default()
    };
    if !wallet.sign(&mut psbt, options)? {
        return Err(CpfpError::NotSigned.into());
    }
    let tx = psbt.extract_tx()?;
    if tx.weight() > weight {
        // A longer witness than the fee assumed would leave the package below its target.
        return Err(CpfpError::TooHeavy(tx.weight()).into());
    }
    Ok(tx)
}

fn child_psbt(
    wallet: &Wallet,
    version: Version,
    inputs: &[LocalOutput],
    change: Amount,
    change_script: ScriptBuf,
) -> Result<Psbt> {
    let tx = Transaction {
        version,
        lock_time: absolute::LockTime::ZERO,
        input: inputs
            .iter()
            .map(|coin| TxIn {
                previous_output: coin.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: change,
            script_pubkey: change_script,
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|_| WalletErrorKind::MalformedPsbt)?;
    for (psbt_input, coin) in psbt.inputs.iter_mut().zip(inputs) {
        *psbt_input = wallet.get_psbt_input(coin.clone(), None, true)?;
        // Not filled for the parent, whose tx the wallet's graph does not hold.
        psbt_input.witness_utxo = Some(coin.txout.clone());
    }
    Ok(psbt)
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::bitcoin::{Address, Txid};
    use bdk_wallet::test_utils::{
        ReceiveTo, get_funded_wallet, get_test_tr_single_sig_xprv_and_change_desc, receive_output,
    };

    use super::*;

    /// A parent of `version` with an anchor of 330 sat to `anchor` at output 1.
    fn parent(version: Version, anchor: &Address) -> Transaction {
        Transaction {
            version,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::all_zeros(), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::from_slice(&[[0; 64]]),
            }],
            output: vec![
                TxOut {
                    value: Amount::from_sat(100_000),
                    script_pubkey: ScriptBuf::new_op_return([0; 32]),
                },
                TxOut {
                    value: P2TR_DUST,
                    script_pubkey: anchor.script_pubkey(),
                },
            ],
        }
    }

    /// A wallet with a confirmed coin of 50,000 sat and a larger unconfirmed one, and the
    /// address of an anchor it owns.
    fn wallet() -> (Wallet, Address) {
        let (descriptor, change) = get_test_tr_single_sig_xprv_and_change_desc();
        let (mut wallet, _) = get_funded_wallet(descriptor, change);
        receive_output(
            &mut wallet,
            Amount::from_sat(1_000_000),
            ReceiveTo::Mempool(1),
        );
        let anchor = wallet.reveal_next_address(KeychainKind::External).address;
        (wallet, anchor)
    }

    fn request(parent: &Transaction, target: u64, funding: CpfpFunding) -> CpfpRequest<'_> {
        CpfpRequest {
            parent,
            own_vout: 1,
            parent_fee: Amount::from_sat(250),
            target: FeeRate::from_sat_per_kwu(target),
            funding,
            max_package_fee: Amount::MAX,
            replaces: None,
        }
    }

    #[test]
    fn the_child_weight_is_674_wu_for_two_inputs_and_230_more_per_input() {
        assert_eq!(child_weight(2), Weight::from_wu(674));
        assert_eq!(child_weight(3) - child_weight(2), Weight::from_wu(230));
        assert_eq!(child_weight(1), Weight::from_wu(444));
    }

    #[test]
    fn a_child_spends_the_anchor_and_a_confirmed_coin_at_the_parents_version() {
        // INV-0003-06 part: the version of the parent, its output first, exact weight and fee.
        for version in [Version::TWO, TRUC_VERSION] {
            let (mut wallet, anchor) = wallet();
            let parent = parent(version, &anchor);
            let request = request(&parent, 2_500, CpfpFunding::WalletCoins);
            let child = build_cpfp_child(&mut wallet, &request, &|_| false).unwrap();
            assert_eq!(child.version, version);
            assert_eq!(child.input.len(), 2);
            assert_eq!(
                child.input[0].previous_output,
                OutPoint::new(parent.compute_txid(), 1)
            );
            assert_eq!(child.output.len(), 1);
            assert!(wallet.is_mine(child.output[0].script_pubkey.clone()));
            assert!(child.weight() <= child_weight(2), "{}", child.weight());
            assert!(child.weight() >= child_weight(2) - Weight::from_wu(2));
            let coin = wallet
                .get_utxo(child.input[1].previous_output)
                .expect("a wallet coin");
            assert!(matches!(
                coin.chain_position,
                ChainPosition::Confirmed { .. }
            ));
            let fee = P2TR_DUST + coin.txout.value - child.output[0].value;
            assert_eq!(
                fee,
                child_fee(&request, child_weight(2), None).unwrap(),
                "the planned fee"
            );
            assert_eq!(
                package_fee(&request, &child, None).unwrap(),
                fee + request.parent_fee
            );
            // At the target on the sizes a node rounds up to whole vbytes.
            let package_vsize = (parent.vsize() + child.vsize()) as u64;
            assert!((fee + request.parent_fee).to_sat() * 1000 >= 10_000 * package_vsize);
        }
    }

    #[test]
    fn a_child_takes_no_unconfirmed_and_no_locked_coin() {
        // The larger unconfirmed coin is never taken: it would be a second unconfirmed parent of
        // the child (TRUC, ADR-0003 D6).
        let (mut wallet, anchor) = wallet();
        let parent = parent(TRUC_VERSION, &anchor);
        let confirmed: Vec<_> = wallet
            .list_unspent()
            .filter(|c| matches!(c.chain_position, ChainPosition::Confirmed { .. }))
            .map(|c| c.outpoint)
            .collect();
        assert_eq!(confirmed.len(), 1);
        assert!(wallet.list_unspent().count() > 1, "an unconfirmed coin too");
        let locked = confirmed[0];
        let result = build_cpfp_child(
            &mut wallet,
            &request(&parent, 2_500, CpfpFunding::WalletCoins),
            &|outpoint| outpoint == locked,
        );
        assert!(
            matches!(
                result,
                Err(WalletErrorKind::Cpfp(CpfpError::Unfunded { .. }))
            ),
            "{result:?}"
        );
    }

    #[test]
    fn a_reserve_funded_child_takes_the_reserve_alone_even_if_locked() {
        let (mut wallet, anchor) = wallet();
        let parent = parent(TRUC_VERSION, &anchor);
        let reserve = wallet
            .list_unspent()
            .find(|c| matches!(c.chain_position, ChainPosition::Confirmed { .. }))
            .expect("a confirmed coin")
            .outpoint;
        let request = request(&parent, 12_500, CpfpFunding::Reserve(reserve));
        let child = build_cpfp_child(&mut wallet, &request, &|_| true).unwrap();
        assert_eq!(child.input[1].previous_output, reserve);
        assert_eq!(child.input.len(), 2);

        let unknown = OutPoint::new(Txid::all_zeros(), 7);
        let result = build_cpfp_child(
            &mut wallet,
            &CpfpRequest {
                funding: CpfpFunding::Reserve(unknown),
                ..request
            },
            &|_| false,
        );
        assert!(
            matches!(
                result,
                Err(WalletErrorKind::Cpfp(CpfpError::ReserveUnusable(o))) if o == unknown
            ),
            "{result:?}"
        );
    }

    #[test]
    fn a_child_of_an_output_not_of_the_wallet_or_of_another_version_is_refused() {
        let (mut wallet, anchor) = wallet();
        let parent = parent(Version::TWO, &anchor);
        let foreign = CpfpRequest {
            own_vout: 0,
            ..request(&parent, 2_500, CpfpFunding::WalletCoins)
        };
        assert!(matches!(
            build_cpfp_child(&mut wallet, &foreign, &|_| false),
            Err(WalletErrorKind::Cpfp(CpfpError::ParentOutputNotOwned))
        ));
        let missing = CpfpRequest {
            own_vout: 9,
            ..request(&parent, 2_500, CpfpFunding::WalletCoins)
        };
        assert!(matches!(
            build_cpfp_child(&mut wallet, &missing, &|_| false),
            Err(WalletErrorKind::Cpfp(CpfpError::ParentOutputNotOwned))
        ));
        let v1 = self::parent(Version::ONE, &anchor);
        assert!(matches!(
            build_cpfp_child(
                &mut wallet,
                &request(&v1, 2_500, CpfpFunding::WalletCoins),
                &|_| false
            ),
            Err(WalletErrorKind::Cpfp(CpfpError::UnsupportedVersion(_)))
        ));
    }

    fn coin(sat: u64, vout: u32) -> LocalOutput {
        LocalOutput {
            outpoint: OutPoint::new(Txid::all_zeros(), vout),
            txout: TxOut {
                value: Amount::from_sat(sat),
                script_pubkey: ScriptBuf::new(),
            },
            keychain: KeychainKind::External,
            is_spent: false,
            derivation_index: vout,
            chain_position: ChainPosition::Unconfirmed {
                first_seen: None,
                last_seen: None,
            },
        }
    }

    #[test]
    fn coins_are_added_until_the_change_is_above_dust_and_a_truc_child_stays_small() {
        // INV-0003-13 part: at most 1,000 vB for a child of a TRUC parent.
        let anchor_only = Transaction {
            output: vec![],
            ..parent(TRUC_VERSION, &wallet().1)
        };
        let req = request(&anchor_only, 2_500, CpfpFunding::WalletCoins);
        let coins: Vec<_> = (0..20).map(|i| coin(2_000, i)).collect();
        let (chosen, change, weight) = plan_child(&req, P2TR_DUST, &coins, None).unwrap();
        assert!(change >= P2TR_DUST);
        assert_eq!(weight, child_weight(1 + chosen.len() as u64));
        let fee = child_fee(&req, weight, None).unwrap();
        assert_eq!(
            P2TR_DUST + Amount::from_sat(2_000) * chosen.len() as u64 - fee,
            change
        );
        // One coin does not cover the fee of a child with two inputs and dust change.
        assert!(chosen.len() >= 2);

        // Tiny coins at a high target: the child would pass the TRUC limit before it is funded.
        let tiny: Vec<_> = (0..40).map(|i| coin(400, i)).collect();
        let high = request(&anchor_only, 250_000, CpfpFunding::WalletCoins);
        assert!(matches!(
            plan_child(&high, P2TR_DUST, &tiny, None),
            Err(CpfpError::TooHeavy(w)) if w > MAX_TRUC_CHILD_WEIGHT
        ));
        // The same coins for a version 2 parent run out instead.
        let v2 = Transaction {
            version: Version::TWO,
            ..anchor_only
        };
        let high = request(&v2, 250_000, CpfpFunding::WalletCoins);
        assert!(matches!(
            plan_child(&high, P2TR_DUST, &tiny, None),
            Err(CpfpError::Unfunded { .. })
        ));
    }

    #[test]
    fn a_child_takes_the_smallest_coin_that_funds_it_alone_else_the_largest_first() {
        // The parent's output is dust, so a coin of exactly the child's fee leaves dust change.
        let parent = parent(Version::TWO, &wallet().1);
        let req = request(&parent, 12_500, CpfpFunding::WalletCoins);
        let one = child_fee(&req, child_weight(2), None).unwrap().to_sat();
        let two = child_fee(&req, child_weight(3), None).unwrap().to_sat();
        let coins = [
            coin(one * 10, 0),
            coin(one - 1, 1),
            coin(one, 2),
            coin(one * 2, 3),
        ];
        let (chosen, change, _) = plan_child(&req, P2TR_DUST, &coins, None).unwrap();
        assert_eq!(
            chosen,
            [coin(one, 2)],
            "no more value than needed waits on the parent"
        );
        assert_eq!(change, P2TR_DUST);

        // No coin funds it alone: the largest coins first, as few as the fee needs.
        let (largest, second) = (one - 1, two - (one - 1));
        assert!(second < largest);
        let coins = [coin(1, 0), coin(second, 1), coin(largest, 2)];
        let (chosen, change, weight) = plan_child(&req, P2TR_DUST, &coins, None).unwrap();
        assert_eq!(chosen, [coin(largest, 2), coin(second, 1)]);
        assert_eq!(change, P2TR_DUST);
        assert_eq!(weight, child_weight(3));
    }

    #[test]
    fn a_child_that_would_take_the_package_fee_above_its_cap_is_refused() {
        let (mut wallet, anchor) = wallet();
        let parent = parent(Version::TWO, &anchor);
        let req = request(&parent, 2_500, CpfpFunding::WalletCoins);
        let (_, _, weight) = plan_child(&req, P2TR_DUST, &[coin(100_000, 0)], None).unwrap();
        let package_fee = req.parent_fee + child_fee(&req, weight, None).unwrap();
        // At the cap it passes, one sat below it is refused before any coin is signed.
        let at_cap = CpfpRequest {
            max_package_fee: package_fee,
            ..req
        };
        plan_child(&at_cap, P2TR_DUST, &[coin(100_000, 0)], None).unwrap();
        let below = CpfpRequest {
            max_package_fee: package_fee - Amount::ONE_SAT,
            ..req
        };
        assert_eq!(
            plan_child(&below, P2TR_DUST, &[coin(100_000, 0)], None),
            Err(CpfpError::OverSpendCap {
                fee: package_fee,
                cap: package_fee - Amount::ONE_SAT
            })
        );
        assert!(matches!(
            build_cpfp_child(&mut wallet, &below, &|_| false),
            Err(WalletErrorKind::Cpfp(CpfpError::OverSpendCap { .. }))
        ));
    }

    #[test]
    fn a_replacement_pays_the_old_fee_plus_the_floor_and_a_higher_rate() {
        // RW-25, ADR-0003 D4 (b): BIP 125 rules 3, 4 and 6 on the new child's own size.
        let parent = parent(Version::TWO, &wallet().1);
        let req = request(&parent, 12_500, CpfpFunding::WalletCoins);
        let weight = child_weight(2);
        let first = child_fee(&req, weight, None).unwrap();
        let floor = CHILD_FEE_RATE_FLOOR
            .fee_vb(weight.to_vbytes_ceil())
            .unwrap();
        // A cheap old child: the target decides.
        let cheap = Replaced {
            fee: Amount::from_sat(200),
            weight,
        };
        assert_eq!(child_fee(&req, weight, Some(cheap)).unwrap(), first);
        // An old child that paid nearly as much: the increment decides.
        let close = Replaced {
            fee: first - Amount::from_sat(10),
            weight,
        };
        assert_eq!(
            child_fee(&req, weight, Some(close)).unwrap(),
            close.fee + floor
        );
        // A small old child at a high rate, replaced by a heavier one: the rate decides.
        let small = Replaced {
            fee: Amount::from_sat(20_000),
            weight: child_weight(1),
        };
        let heavy = child_weight(4);
        let fee = child_fee(&req, heavy, Some(small)).unwrap();
        let (old_vsize, new_vsize) = (child_weight(1).to_vbytes_ceil(), heavy.to_vbytes_ceil());
        assert!(fee.to_sat() * old_vsize > small.fee.to_sat() * new_vsize);
        assert!((fee - Amount::ONE_SAT).to_sat() * old_vsize <= small.fee.to_sat() * new_vsize);
        assert!(fee >= small.fee + CHILD_FEE_RATE_FLOOR.fee_vb(new_vsize).unwrap());
    }

    #[test]
    fn no_replacement_is_planned_for_a_child_that_reaches_the_target() {
        let parent = parent(Version::TWO, &wallet().1);
        let req = request(&parent, 12_500, CpfpFunding::WalletCoins);
        let weight = child_weight(2);
        let at = Replaced {
            fee: child_fee(&req, weight, None).unwrap(),
            weight,
        };
        assert_eq!(
            plan_child(&req, P2TR_DUST, &[coin(100_000, 0)], Some(at)),
            Err(CpfpError::AlreadyAtTarget)
        );
        let below = Replaced {
            fee: at.fee - Amount::ONE_SAT,
            ..at
        };
        let (_, change, weight) =
            plan_child(&req, P2TR_DUST, &[coin(100_000, 0)], Some(below)).unwrap();
        assert_eq!(
            Amount::from_sat(100_000) + P2TR_DUST - change,
            child_fee(&req, weight, Some(below)).unwrap()
        );
    }

    #[test]
    fn a_replacement_takes_the_coins_of_the_child_it_replaces_first() {
        // The smallest coin that funds the child alone would be the new one; the old child's
        // coin, locked for it already, is taken instead. When it cannot fund the replacement,
        // the other coins can.
        let parent = parent(Version::TWO, &wallet().1);
        let old_coin = coin(100_000, 1);
        let new_coin = coin(60_000, 2);
        let old_child = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: [OutPoint::new(parent.compute_txid(), 1), old_coin.outpoint]
                .into_iter()
                .map(|previous_output| TxIn {
                    previous_output,
                    ..TxIn::default()
                })
                .collect(),
            output: vec![],
        };
        let req = CpfpRequest {
            replaces: Some(&old_child),
            ..request(&parent, 12_500, CpfpFunding::WalletCoins)
        };
        let replaced = Replaced {
            fee: Amount::from_sat(1_000),
            weight: child_weight(2),
        };
        let coins = [old_coin.clone(), new_coin.clone()];
        let (chosen, _, _) = plan_child(&req, P2TR_DUST, &coins, Some(replaced)).unwrap();
        assert_eq!(chosen, vec![new_coin.clone()]);
        let (chosen, _, _) = plan_replacement(&req, P2TR_DUST, &coins, Some(replaced)).unwrap();
        assert_eq!(chosen, vec![old_coin]);

        let poor = coin(1_000, 1);
        let coins = [poor, new_coin.clone()];
        let (chosen, _, _) = plan_replacement(&req, P2TR_DUST, &coins, Some(replaced)).unwrap();
        assert_eq!(chosen, vec![new_coin]);
    }

    #[test]
    fn a_child_with_a_coin_the_wallet_never_saw_is_no_replacement() {
        // The fee of a replaced child is needed for the replacement's, and only a coin the
        // wallet's graph knows has a value.
        let (mut wallet, anchor) = wallet();
        let parent = parent(Version::TWO, &anchor);
        let first_request = request(&parent, 2_500, CpfpFunding::WalletCoins);
        let mut first = build_cpfp_child(&mut wallet, &first_request, &|_| false).unwrap();
        first.input[1].previous_output = OutPoint::new(Txid::from_byte_array([9; 32]), 0);
        let replacing = CpfpRequest {
            replaces: Some(&first),
            ..request(&parent, 12_500, CpfpFunding::WalletCoins)
        };
        assert!(matches!(
            build_cpfp_child(&mut wallet, &replacing, &|_| false),
            Err(WalletErrorKind::Cpfp(CpfpError::NotAReplacement))
        ));
    }

    #[test]
    fn a_replacement_child_may_spend_the_coins_of_the_one_it_replaces() {
        // The old child's coin is locked for it; the new child takes it again, at a higher fee,
        // and conflicts with the old one on the parent's output.
        let (mut wallet, anchor) = wallet();
        let parent = parent(TRUC_VERSION, &anchor);
        let first_request = request(&parent, 2_500, CpfpFunding::WalletCoins);
        let first = build_cpfp_child(&mut wallet, &first_request, &|_| false).unwrap();
        let coin = first.input[1].previous_output;
        let locked = |outpoint| outpoint == coin;
        let higher = request(&parent, 12_500, CpfpFunding::WalletCoins);
        assert!(matches!(
            build_cpfp_child(&mut wallet, &higher, &locked),
            Err(WalletErrorKind::Cpfp(CpfpError::Unfunded { .. }))
        ));
        let replacing = CpfpRequest {
            replaces: Some(&first),
            ..higher.clone()
        };
        let second = build_cpfp_child(&mut wallet, &replacing, &locked).unwrap();
        assert_eq!(
            second.input[0].previous_output,
            first.input[0].previous_output
        );
        assert_eq!(second.input[1].previous_output, coin);
        assert!(
            second.output[0].value < first.output[0].value,
            "a higher fee"
        );
        // Priced as a replacement of the first child, as the wallet built it.
        let first_fee =
            package_fee(&first_request, &first, None).unwrap() - first_request.parent_fee;
        let replaced = Replaced {
            fee: first_fee,
            weight: first.weight(),
        };
        let own_value = parent.output[1].value;
        let second_fee =
            own_value + wallet.get_utxo(coin).unwrap().txout.value - second.output[0].value;
        assert_eq!(
            package_fee(&replacing, &second, Some(replaced)).unwrap(),
            second_fee + replacing.parent_fee
        );

        // At the first target it is not replaced, and a tx of another output is no child of it.
        let same = CpfpRequest {
            replaces: Some(&first),
            ..first_request.clone()
        };
        assert!(matches!(
            build_cpfp_child(&mut wallet, &same, &locked),
            Err(WalletErrorKind::Cpfp(CpfpError::AlreadyAtTarget))
        ));
        let mut other = first.clone();
        other.input.swap(0, 1);
        let foreign = CpfpRequest {
            replaces: Some(&other),
            ..higher
        };
        assert!(matches!(
            build_cpfp_child(&mut wallet, &foreign, &locked),
            Err(WalletErrorKind::Cpfp(CpfpError::NotAReplacement))
        ));
    }
}
