use std::cmp::Reverse;

use bdk_wallet::WeightedUtxo;
use bdk_wallet::bitcoin::{Amount, FeeRate, Script, TxIn, Weight, key};
use bdk_wallet::coin_selection::{
    CoinSelectionAlgorithm, CoinSelectionResult, DefaultCoinSelectionAlgorithm, InsufficientFunds,
};

/// Spends the given imported coins (the wallet passes the unlocked, mature and confirmed ones)
/// that pay for their input, up to [`MAX_FORCED_IMPORTED_WEIGHT`] and
/// [`MAX_FORCED_IMPORTED_INPUTS`], plus whatever else BDK's default selection adds.
///
/// Imported coins become required inputs, next to the coins the caller must spend
/// (`required_utxos`, e.g. from `add_utxo`), which BDK's contract says are always selected.
#[derive(Debug)]
pub struct AlwaysSpendImportedFirst(pub Vec<WeightedUtxo>);
/// Spends the imported coins, plus the coins the caller must spend, and nothing else.
#[derive(Debug)]
pub struct SpendImportedOnly(pub Vec<WeightedUtxo>);

/// The most input weight of imported coins forced into one transaction: a quarter of the
/// standard transaction weight (400 000 wu). Anyone who knows a payout script can pay many coins
/// to it, and forcing them all in would push every payment and half-deposit past what nodes
/// relay. The largest coins go first; the rest are left for later transactions. For the wallet's
/// own imported coins, key path spends, [`MAX_FORCED_IMPORTED_INPUTS`] binds long before this
/// bound, which stays as the backstop for heavier inputs.
pub(crate) const MAX_FORCED_IMPORTED_WEIGHT: Weight = Weight::from_wu(100_000);

/// The most imported coins forced into one transaction. A half-deposit may have at most 126
/// inputs, and the coins the wallet adds to reach the amount must fit beside the forced ones.
/// Half of that limit is a provisional value: no code or spec derives one, and the right value
/// waits on the maintainers. It bounds every transaction that forces imported coins, payments and
/// the drain of imported coins included, so one payment spends at most this many of them, the
/// largest, and the rest go out in later transactions.
pub const MAX_FORCED_IMPORTED_INPUTS: usize = 63;

/// `required` followed by the imported coins it does not already hold and that are worth more
/// than their input costs at `fee_rate`, largest first, up to [`MAX_FORCED_IMPORTED_WEIGHT`] and
/// [`MAX_FORCED_IMPORTED_INPUTS`]. A cheaper coin would only lower what the transaction can send,
/// and anyone who knows a payout script can pay dust to it.
fn required_with_imported(
    mut required: Vec<WeightedUtxo>,
    imported: &[WeightedUtxo],
    fee_rate: FeeRate,
) -> Vec<WeightedUtxo> {
    let mut economic = imported
        .iter()
        .filter(|utxo| {
            let outpoint = utxo.utxo.outpoint();
            pays_for_its_input(utxo, fee_rate)
                && !required.iter().any(|r| r.utxo.outpoint() == outpoint)
        })
        .collect::<Vec<_>>();
    economic.sort_by_key(|utxo| Reverse(utxo.utxo.txout().value));
    let mut weight = Weight::ZERO;
    for utxo in economic.into_iter().take(MAX_FORCED_IMPORTED_INPUTS) {
        weight += input_weight(utxo);
        if weight > MAX_FORCED_IMPORTED_WEIGHT {
            break;
        }
        required.push(utxo.clone());
    }
    required
}

/// The input weight BDK's selection counts for `utxo`.
fn input_weight(utxo: &WeightedUtxo) -> Weight {
    TxIn::default().segwit_weight() + utxo.satisfaction_weight
}

fn pays_for_its_input(utxo: &WeightedUtxo, fee_rate: FeeRate) -> bool {
    fee_rate
        .fee_wu(input_weight(utxo))
        .is_some_and(|fee| utxo.utxo.txout().value > fee)
}

impl CoinSelectionAlgorithm for AlwaysSpendImportedFirst {
    fn coin_select<R: key::rand::RngCore>(
        &self,
        required_utxos: Vec<WeightedUtxo>,
        optional_utxos: Vec<WeightedUtxo>,
        fee_rate: FeeRate,
        target_amount: Amount,
        drain_script: &Script,
        rand: &mut R,
    ) -> Result<CoinSelectionResult, InsufficientFunds> {
        let required = required_with_imported(required_utxos, &self.0, fee_rate);
        let optional = optional_utxos
            .into_iter()
            .filter(|o| {
                !required
                    .iter()
                    .any(|r| r.utxo.outpoint() == o.utxo.outpoint())
            })
            .collect();
        DefaultCoinSelectionAlgorithm::default().coin_select(
            required,
            optional,
            fee_rate,
            target_amount,
            drain_script,
            rand,
        )
    }
}

impl CoinSelectionAlgorithm for SpendImportedOnly {
    fn coin_select<R: key::rand::RngCore>(
        &self,
        required_utxos: Vec<WeightedUtxo>,
        _optional_utxos: Vec<WeightedUtxo>,
        fee_rate: FeeRate,
        target_amount: Amount,
        drain_script: &Script,
        rand: &mut R,
    ) -> Result<CoinSelectionResult, InsufficientFunds> {
        // No optional coins, so that no HD coin is added.
        DefaultCoinSelectionAlgorithm::default().coin_select(
            required_with_imported(required_utxos, &self.0, fee_rate),
            Vec::new(),
            fee_rate,
            target_amount,
            drain_script,
            rand,
        )
    }
}
#[cfg(test)]
mod tests {
    use bdk_wallet::Utxo;
    use bdk_wallet::bitcoin::key::rand::thread_rng;
    use bdk_wallet::bitcoin::{Amount, FeeRate, ScriptBuf, TxIn, Weight};
    use bdk_wallet::coin_selection::{CoinSelectionAlgorithm as _, Excess};

    use crate::coin_selection::{
        AlwaysSpendImportedFirst, MAX_FORCED_IMPORTED_INPUTS, MAX_FORCED_IMPORTED_WEIGHT,
        SpendImportedOnly,
    };
    use crate::test_utils::{confirmed_utxo, foreign_utxo};

    fn selected_outpoints(
        res: &bdk_wallet::coin_selection::CoinSelectionResult,
    ) -> Vec<bdk_wallet::bitcoin::OutPoint> {
        res.selected.iter().map(Utxo::outpoint).collect()
    }

    /// A coin the caller must spend (BDK's `required_utxos`, e.g. from `add_utxo`) is spent even
    /// when the imported coins alone would cover the target.
    #[test]
    fn always_spend_imported_first_keeps_required_utxos() {
        let imported = vec![foreign_utxo(Amount::from_int_btc(1), 1)];
        let must_spend = confirmed_utxo(Amount::from_sat(50_000), 7, 1, 1_231_006_505);
        let optional = (0..3)
            .map(|i| confirmed_utxo(Amount::from_int_btc(1), i, 1, 1_231_006_505))
            .collect::<Vec<_>>();

        let res = AlwaysSpendImportedFirst(imported.clone())
            .coin_select(
                vec![must_spend.clone()],
                optional,
                FeeRate::from_sat_per_kwu(250),
                Amount::from_sat(100_000),
                &ScriptBuf::default(),
                &mut thread_rng(),
            )
            .unwrap();

        let selected = selected_outpoints(&res);
        assert!(selected.contains(&must_spend.utxo.outpoint()));
        assert!(selected.contains(&imported[0].utxo.outpoint()));
        assert_eq!(selected.len(), 2);
    }

    #[test]
    fn spend_imported_only_keeps_required_utxos() {
        let imported = vec![foreign_utxo(Amount::from_int_btc(1), 1)];
        let must_spend = confirmed_utxo(Amount::from_sat(50_000), 7, 1, 1_231_006_505);
        let optional = vec![confirmed_utxo(Amount::from_int_btc(1), 0, 1, 1_231_006_505)];

        let res = SpendImportedOnly(imported.clone())
            .coin_select(
                vec![must_spend.clone()],
                optional,
                FeeRate::from_sat_per_kwu(250),
                Amount::from_sat(100_000),
                &ScriptBuf::default(),
                &mut thread_rng(),
            )
            .unwrap();

        let mut selected = selected_outpoints(&res);
        selected.sort();
        let mut expected = vec![must_spend.utxo.outpoint(), imported[0].utxo.outpoint()];
        expected.sort();
        assert_eq!(selected, expected);
    }

    /// An imported coin the caller also passed as required is spent once, not twice.
    #[test]
    fn always_spend_imported_first_does_not_duplicate_an_imported_required_utxo() {
        let imported = vec![foreign_utxo(Amount::from_int_btc(1), 1)];

        let res = AlwaysSpendImportedFirst(imported.clone())
            .coin_select(
                imported.clone(),
                vec![],
                FeeRate::from_sat_per_kwu(250),
                Amount::from_sat(100_000),
                &ScriptBuf::default(),
                &mut thread_rng(),
            )
            .unwrap();

        assert_eq!(selected_outpoints(&res), vec![imported[0].utxo.outpoint()]);
    }

    /// An imported coin that costs more to spend than it is worth is not forced into the
    /// transaction (dust paid to a known payout script), for a payment and a drain alike.
    #[test]
    fn imported_coins_worth_less_than_their_input_are_left_out() {
        let fee_rate = FeeRate::from_sat_per_vb(10).unwrap();
        // Its input weighs 272 wu, which costs 680 sat at 10 sat/vB.
        let dust = foreign_utxo(Amount::from_sat(600), 2);
        let payout = foreign_utxo(Amount::from_int_btc(1), 1);
        let imported = vec![dust.clone(), payout.clone()];
        let optional = vec![confirmed_utxo(Amount::from_int_btc(1), 0, 1, 1_231_006_505)];

        let payment = AlwaysSpendImportedFirst(imported.clone())
            .coin_select(
                vec![],
                optional,
                fee_rate,
                Amount::from_sat(100_000),
                &ScriptBuf::default(),
                &mut thread_rng(),
            )
            .unwrap();
        assert_eq!(selected_outpoints(&payment), vec![payout.utxo.outpoint()]);

        let drain = SpendImportedOnly(imported)
            .coin_select(
                vec![],
                vec![],
                fee_rate,
                Amount::from_sat(100_000),
                &ScriptBuf::default(),
                &mut thread_rng(),
            )
            .unwrap();
        assert_eq!(selected_outpoints(&drain), vec![payout.utxo.outpoint()]);
    }

    /// However many economic coins are paid to imported scripts, the forced ones stay within
    /// [`MAX_FORCED_IMPORTED_WEIGHT`], largest first, so a flood cannot push every spend past
    /// the standard transaction weight.
    #[test]
    fn forced_imported_coins_are_bounded_by_weight_largest_first() {
        // Heavy enough that the weight bound binds before the count bound.
        let coins = (0..500_u32)
            .map(|vout| {
                let mut utxo = foreign_utxo(Amount::from_sat(100_000 + u64::from(vout)), 0);
                if let Utxo::Foreign { outpoint, .. } = &mut utxo.utxo {
                    outpoint.vout = vout;
                }
                utxo.satisfaction_weight = Weight::from_wu(2_000);
                utxo
            })
            .collect::<Vec<_>>();
        let input_weight = TxIn::default().segwit_weight() + coins[0].satisfaction_weight;
        let fit = MAX_FORCED_IMPORTED_WEIGHT.to_wu() / input_weight.to_wu();
        assert!(fit < u64::try_from(MAX_FORCED_IMPORTED_INPUTS).unwrap());

        let drain = SpendImportedOnly(coins)
            .coin_select(
                vec![],
                vec![],
                FeeRate::from_sat_per_vb(1).unwrap(),
                Amount::from_sat(1_000),
                &ScriptBuf::default(),
                &mut thread_rng(),
            )
            .unwrap();

        let mut vouts = drain
            .selected
            .iter()
            .map(|utxo| utxo.outpoint().vout)
            .collect::<Vec<_>>();
        vouts.sort_unstable();
        let largest = (500 - u32::try_from(fit).unwrap()..500).collect::<Vec<_>>();
        assert_eq!(vouts, largest);
    }

    /// However many economic coins are paid to imported scripts, at most
    /// [`MAX_FORCED_IMPORTED_INPUTS`] of them are forced in, largest first, so that a half-deposit
    /// keeps room within its input limit for the coins the wallet adds.
    #[test]
    fn forced_imported_coins_are_bounded_by_count() {
        let coins = (0..200_u32)
            .map(|vout| {
                let mut utxo = foreign_utxo(Amount::from_sat(10_000 + u64::from(vout)), 0);
                if let Utxo::Foreign { outpoint, .. } = &mut utxo.utxo {
                    outpoint.vout = vout;
                }
                utxo
            })
            .collect::<Vec<_>>();
        let input_weight = TxIn::default().segwit_weight() + coins[0].satisfaction_weight;
        assert!(
            input_weight * 200 < MAX_FORCED_IMPORTED_WEIGHT,
            "the weight bound does not bind"
        );

        let drain = SpendImportedOnly(coins)
            .coin_select(
                vec![],
                vec![],
                FeeRate::from_sat_per_vb(1).unwrap(),
                Amount::from_sat(1_000),
                &ScriptBuf::default(),
                &mut thread_rng(),
            )
            .unwrap();

        let mut vouts = drain
            .selected
            .iter()
            .map(|utxo| utxo.outpoint().vout)
            .collect::<Vec<_>>();
        vouts.sort_unstable();
        let largest =
            (200 - u32::try_from(MAX_FORCED_IMPORTED_INPUTS).unwrap()..200).collect::<Vec<_>>();
        assert_eq!(vouts, largest);
    }

    /// An imported coin that BDK also offers as optional is spent once, not twice.
    #[test]
    fn always_spend_imported_first_does_not_double_count_an_imported_optional_utxo() {
        let imported = vec![foreign_utxo(Amount::from_int_btc(1), 1)];

        let res = AlwaysSpendImportedFirst(imported.clone())
            .coin_select(
                vec![],
                imported.clone(),
                FeeRate::from_sat_per_kwu(250),
                Amount::from_sat(100_000),
                &ScriptBuf::default(),
                &mut thread_rng(),
            )
            .unwrap();

        assert_eq!(selected_outpoints(&res), vec![imported[0].utxo.outpoint()]);
    }

    #[test]
    fn test_coin_selection() {
        let mut imported_utxos = (0..1)
            .map(|i| foreign_utxo(Amount::from_int_btc(1), i))
            .collect::<Vec<_>>();

        imported_utxos.push(foreign_utxo(Amount::from_btc(0.3).unwrap(), 0));

        let local_utxos = (0..3)
            .map(|i| confirmed_utxo(Amount::from_int_btc(1), i, 1, 1_231_006_505))
            .collect::<Vec<_>>();

        let selection_strategy = AlwaysSpendImportedFirst(imported_utxos.clone());
        let target_amount = Amount::from_int_btc(1);
        let drain_script = ScriptBuf::default();

        let res = selection_strategy
            .coin_select(
                imported_utxos.clone(),
                local_utxos.clone(),
                FeeRate::from_sat_per_kwu(50_000),
                target_amount,
                &drain_script,
                &mut thread_rng(),
            )
            .unwrap();

        // Target amount is 1 BTC so the selected coins + fees should be from foreign
        let selected = res.selected;

        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].txout().script_pubkey.as_bytes(), vec![0, 0, 1]);

        // Target amount is 1.5 imported only have 1.3 so this will include another output from main
        // wallet
        let target_amount = Amount::from_btc(1.5).unwrap();

        let res = selection_strategy
            .coin_select(
                imported_utxos.clone(),
                local_utxos.clone(),
                FeeRate::from_sat_per_kwu(50_000),
                target_amount,
                &drain_script,
                &mut thread_rng(),
            )
            .unwrap();

        assert_eq!(res.selected.len(), 3);
        assert!(matches!(res.excess, Excess::Change { amount: _, fee: _ }));

        // Target is 0.5 and there's no imported keys, the main wallet should be able to fulfill
        let target_amount = Amount::from_btc(0.5).unwrap();
        let selection_strategy = AlwaysSpendImportedFirst(vec![]);

        let res = selection_strategy
            .coin_select(
                vec![],
                local_utxos.clone(),
                FeeRate::from_sat_per_kwu(50_000),
                target_amount,
                &drain_script,
                &mut thread_rng(),
            )
            .unwrap();

        assert_eq!(res.selected.len(), 1);
        assert!(matches!(res.excess, Excess::Change { amount: _, fee: _ }));
    }
}
