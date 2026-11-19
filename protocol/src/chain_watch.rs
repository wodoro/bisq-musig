//! What a spend of a watched trade output means, and the depths at which chain facts trigger and
//! end a watch (ADR-0005 D2, D4). Pure: no backend, no I/O, so the rules can be tested on fixtures
//! and the daemon's watcher, the mock chain and the real backends all share them.

use bdk_wallet::bitcoin::{OutPoint, Transaction, Txid, Witness};

/// Confirmations at which every response is triggered (ADR-0001 D6 (c), ADR-0005 D4).
pub const TRIGGER_DEPTH: u32 = 1;

/// Confirmations at which a spend counts as final: watches end, and keys and reservations may be
/// released, only then (ADR-0005 D4). This is the single definition; other code cites it by name.
pub const FINAL_DEPTH: u32 = 6;

/// Whether the daemon sends its answer (the Redirect or Penalty Tx) to a peer's confirmed Warning
/// Tx. A test in `state` keeps it false while a gap of INV-0001-21 is known; the last two closed
/// with the `ConflictingWarning` jump that the daemon's chain driver takes. It stays as the guard
/// of that test: a gap that reopens must turn it off, which fails the driver's build.
pub const ANSWERS_PEER_WARNINGS: bool = true;

/// The confirmations at `tip` of a tx confirmed at `conf_height`; 0 if `tip` is below it, which
/// happens only between a reorg and the next scan.
pub const fn confirmations(conf_height: u32, tip: u32) -> u32 {
    if tip < conf_height {
        0
    } else {
        (tip - conf_height).saturating_add(1)
    }
}

pub const fn is_final(conf_height: u32, tip: u32) -> bool {
    confirmations(conf_height, tip) >= FINAL_DEPTH
}

/// The first tip from which a tx with a relative lock of `lock_blocks` blocks, spending an output
/// confirmed at `parent_height`, can be submitted: it is first valid in the next block, at
/// `parent_height + lock_blocks` (ADR-0005 D4, INV-0005-02). A lock of 0 is treated as 1, as no
/// tx of the protocol spends an output in the block that creates it.
pub const fn first_submit_tip(parent_height: u32, lock_blocks: u32) -> u32 {
    let lock_blocks = if lock_blocks == 0 { 1 } else { lock_blocks };
    parent_height.saturating_add(lock_blocks - 1)
}

/// The output of a Warning Tx that holds the escrow; the anchor follows it.
pub const ESCROW_VOUT: u32 = 0;

/// A trader of the trade.
#[expect(clippy::exhaustive_enums, reason = "a trade has exactly two parties")]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Party {
    Buyer,
    Seller,
}

impl Party {
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::Buyer => Self::Seller,
            Self::Seller => Self::Buyer,
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Buyer => 0,
            Self::Seller => 1,
        }
    }
}

/// An outpoint the daemon watches for spends (ADR-0005 D2).
#[expect(
    clippy::exhaustive_enums,
    reason = "every match must handle each watched output, so a new one is a breaking change"
)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum WatchedOutput {
    /// An input of the Deposit Tx, own or the peer's.
    DepositInput,
    /// BP, the buyer's payout output of the Deposit Tx.
    BuyerPayout,
    /// SP, the seller's payout output of the Deposit Tx.
    SellerPayout,
    /// The escrow output of the Warning Tx posted by the given party.
    Escrow(Party),
}

/// The meaning of a spend of a watched output (ADR-0005 D2, the classification table).
#[expect(
    clippy::exhaustive_enums,
    reason = "every match must handle each class, so a new one is a breaking change"
)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SpendClass {
    Deposit,
    /// An input of the Deposit Tx was spent by another tx, the own reclaim included.
    DepositConflicted,
    /// The Warning Tx of the given party.
    Warning(Party),
    CustomPayout,
    /// The Swap Tx, from which the buyer extracted the seller's share of SP.
    Swap,
    /// A key-path spend of the given party's payout output by the holder of its full key.
    PayoutSweep(Party),
    /// The Redirect Tx of the given party, spending the other party's escrow.
    Redirect(Party),
    /// The Claim Tx of the given party, spending its own escrow.
    Claim(Party),
    /// A Penalty taken by the given party, spending the other party's escrow.
    Penalty(Party),
    /// A spend that fits no row; it changes no key and no state and raises a critical alert.
    UnknownSpend,
}

impl SpendClass {
    /// Whether this spend, once final, ends every Warning Tx obligation of the trade: a Warning Tx
    /// needs both BP and SP, so after a final spend of either by anything else none can confirm
    /// (ADR-0005 D2, retirement).
    pub const fn ends_warning_obligations(self) -> bool {
        matches!(
            self,
            Self::Swap | Self::PayoutSweep(_) | Self::CustomPayout | Self::DepositConflicted
        )
    }
}

/// The txids both traders agreed on during setup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TradeTxids {
    pub deposit: Txid,
    /// Indexed by [`Party`]: the buyer's, then the seller's.
    pub warning: [Txid; 2],
    pub redirect: [Txid; 2],
    pub claim: [Txid; 2],
    pub custom_payout: Option<Txid>,
}

impl TradeTxids {
    pub const fn warning_of(&self, party: Party) -> &Txid {
        &self.warning[party.index()]
    }

    pub const fn redirect_of(&self, party: Party) -> &Txid {
        &self.redirect[party.index()]
    }

    pub const fn claim_of(&self, party: Party) -> &Txid {
        &self.claim[party.index()]
    }

    /// The escrow output of the Warning Tx of `poster`.
    pub const fn escrow_of(&self, poster: Party) -> OutPoint {
        OutPoint::new(self.warning[poster.index()], ESCROW_VOUT)
    }
}

/// What [`classify_spend`] needs to know about the trade and the trader.
pub struct SpendContext<'a> {
    pub me: Party,
    pub txids: &'a TradeTxids,
    pub buyer_payout: OutPoint,
    pub seller_payout: OutPoint,
    /// For the buyer: whether it holds the seller's key share for its own payout (BP), received in
    /// a cooperative close or extracted from the Swap Tx; a key-path spend of SP is then the
    /// seller's sweep. Ignored for the seller.
    pub holds_seller_payout_key: bool,
    /// For a buyer without the seller's share: whether `tx` reveals that share through the
    /// adaptor signature on SP (ADR-0001 D3 (c)). Must not panic on any input.
    pub reveals_sellers_share: &'a dyn Fn(&Transaction) -> bool,
}

/// Classifies the spend of `watched` by `spending_tx` (ADR-0005 D2, INV-0005-01). Total: any tx
/// gives a class, and one that fits no row gives [`SpendClass::UnknownSpend`].
pub fn classify_spend(
    ctx: &SpendContext<'_>,
    watched: WatchedOutput,
    spending_tx: &Transaction,
) -> SpendClass {
    use SpendClass::{
        Claim, CustomPayout, Deposit, DepositConflicted, PayoutSweep, Penalty, Redirect, Swap,
        UnknownSpend, Warning,
    };
    let path_of = |outpoint: OutPoint| {
        spending_tx
            .input
            .iter()
            .find(|input| input.previous_output == outpoint)
            .map(|input| spend_path(&input.witness))
    };
    let txid = spending_tx.compute_txid();
    let txids = ctx.txids;
    match watched {
        WatchedOutput::DepositInput if txid == txids.deposit => Deposit,
        WatchedOutput::DepositInput => DepositConflicted,
        WatchedOutput::BuyerPayout | WatchedOutput::SellerPayout => {
            let watched_outpoint = if watched == WatchedOutput::BuyerPayout {
                ctx.buyer_payout
            } else {
                ctx.seller_payout
            };
            if path_of(watched_outpoint).is_none() {
                return UnknownSpend;
            }
            if let Some(poster) = [Party::Buyer, Party::Seller]
                .into_iter()
                .find(|&poster| *txids.warning_of(poster) == txid)
            {
                return Warning(poster);
            }
            match (path_of(ctx.buyer_payout), path_of(ctx.seller_payout)) {
                _ if txids.custom_payout == Some(txid) => CustomPayout,
                (Some(SpendPath::Script), Some(SpendPath::Script)) => CustomPayout,
                (None, Some(SpendPath::Key)) => match ctx.me {
                    Party::Buyer if !ctx.holds_seller_payout_key => {
                        if (ctx.reveals_sellers_share)(spending_tx) {
                            Swap
                        } else {
                            UnknownSpend
                        }
                    }
                    _ => PayoutSweep(Party::Seller),
                },
                (Some(SpendPath::Key), None) => PayoutSweep(Party::Buyer),
                _ => UnknownSpend,
            }
        }
        WatchedOutput::Escrow(poster) => {
            let Some(path) = path_of(txids.escrow_of(poster)) else {
                return UnknownSpend;
            };
            let redirector = poster.other();
            if txid == *txids.redirect_of(redirector) {
                Redirect(redirector)
            } else if txid == *txids.claim_of(poster) || path == SpendPath::Script {
                // The escrow has a single leaf, the poster's claim script.
                Claim(poster)
            } else if path == SpendPath::Key {
                // Only the holder of the full escrow key can sign anything else on the key path.
                Penalty(poster.other())
            } else {
                UnknownSpend
            }
        }
    }
}

/// How an input spends a taproot output.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum SpendPath {
    /// One 64- or 65-byte signature, with or without an annex.
    Key,
    /// A leaf script and a well-formed control block, with or without an annex.
    Script,
    Other,
}

fn spend_path(witness: &Witness) -> SpendPath {
    // BIP341: with two or more elements, a last one starting with 0x50 is the annex.
    let elements = match witness.len() {
        n if n >= 2 && witness.last().is_some_and(|e| e.first() == Some(&0x50)) => n - 1,
        n => n,
    };
    let is_control_block = |e: &[u8]| {
        e.len() >= 33
            && (e.len() - 33).is_multiple_of(32)
            && e.first().is_some_and(|b| b & 0xfe == 0xc0)
    };
    match elements {
        1 if witness
            .nth(0)
            .is_some_and(|sig| matches!(sig.len(), 64 | 65)) =>
        {
            SpendPath::Key
        }
        n if n >= 2 && witness.nth(n - 1).is_some_and(is_control_block) => SpendPath::Script,
        _ => SpendPath::Other,
    }
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::hashes::Hash as _;
    use bdk_wallet::bitcoin::transaction::Version;
    use bdk_wallet::bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut};

    use super::*;

    #[test]
    fn confirmations_count_the_confirming_block_and_those_above_it() {
        assert_eq!(
            confirmations(100, 99),
            0,
            "tip below the block, after a reorg"
        );
        assert_eq!(confirmations(100, 100), 1);
        assert_eq!(confirmations(100, 105), 6);
        assert_eq!(confirmations(0, u32::MAX), u32::MAX, "saturates");
        assert!(!is_final(100, 104));
        assert!(is_final(100, 105));
        assert_eq!(TRIGGER_DEPTH, confirmations(100, 100));
    }

    #[test]
    fn a_relative_lock_of_n_blocks_is_submitted_from_the_tip_h_plus_n_minus_1() {
        // INV-0005-02: valid in block h + n, so it goes out once the tip is one below that.
        assert_eq!(
            first_submit_tip(100, 1),
            100,
            "the Redirect: the tip that confirms its parent"
        );
        assert_eq!(first_submit_tip(100, 5), 104);
        assert_eq!(
            first_submit_tip(100, 0),
            100,
            "no protocol tx spends in its parent's block"
        );
        assert_eq!(first_submit_tip(u32::MAX, 10), u32::MAX, "saturates");
    }

    fn txid(byte: u8) -> Txid {
        Txid::from_byte_array([byte; 32])
    }

    fn outpoint(byte: u8, vout: u32) -> OutPoint {
        OutPoint::new(txid(byte), vout)
    }

    fn deposit_input() -> OutPoint {
        outpoint(0xd0, 0)
    }

    fn key_witness(len: usize) -> Witness {
        Witness::from_slice(&[vec![1_u8; len]])
    }

    fn with_annex(mut witness: Witness) -> Witness {
        witness.push([0x50, 1, 2]);
        witness
    }

    fn script_witness() -> Witness {
        // Two signatures, the leaf script and its control block.
        Witness::from_slice(&[vec![1_u8; 64], vec![2; 64], vec![0x20; 68], vec![0xc0; 33]])
    }

    fn tx(inputs: &[(OutPoint, Witness)], marker: u8) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs
                .iter()
                .map(|(previous_output, witness)| TxIn {
                    previous_output: *previous_output,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: witness.clone(),
                })
                .collect(),
            // Makes txs with the same inputs differ.
            output: vec![TxOut {
                value: Amount::from_sat(u64::from(marker) + 1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        }
    }

    struct Fixture {
        bp: OutPoint,
        sp: OutPoint,
        deposit: Transaction,
        warnings: [Transaction; 2],
        redirects: [Transaction; 2],
        claims: [Transaction; 2],
        custom_payout: Transaction,
        swap: Transaction,
        txids: TradeTxids,
    }

    impl Fixture {
        fn new() -> Self {
            let deposit = tx(&[(deposit_input(), key_witness(64))], 0);
            let deposit_txid = deposit.compute_txid();
            let (bp, sp) = (
                OutPoint::new(deposit_txid, 0),
                OutPoint::new(deposit_txid, 1),
            );
            let warning = |m| tx(&[(bp, key_witness(64)), (sp, key_witness(64))], m);
            let warnings = [warning(1), warning(2)];
            let escrow = |w: &Transaction| OutPoint::new(w.compute_txid(), 0);
            // Each party's Redirect spends the other's escrow, its Claim its own.
            let redirects = [
                tx(&[(escrow(&warnings[1]), key_witness(64))], 3),
                tx(&[(escrow(&warnings[0]), key_witness(64))], 4),
            ];
            let claims = [
                tx(&[(escrow(&warnings[0]), key_witness(64))], 5),
                tx(&[(escrow(&warnings[1]), key_witness(64))], 6),
            ];
            let custom_payout = tx(&[(bp, script_witness()), (sp, script_witness())], 7);
            let swap = tx(&[(sp, key_witness(64))], 8);
            let ids = |txs: &[Transaction; 2]| txs.each_ref().map(Transaction::compute_txid);
            let txids = TradeTxids {
                deposit: deposit_txid,
                warning: ids(&warnings),
                redirect: ids(&redirects),
                claim: ids(&claims),
                custom_payout: Some(custom_payout.compute_txid()),
            };
            Self {
                bp,
                sp,
                deposit,
                warnings,
                redirects,
                claims,
                custom_payout,
                swap,
                txids,
            }
        }

        fn escrow(&self, poster: Party) -> OutPoint {
            OutPoint::new(self.txids.warning[poster.index()], 0)
        }

        fn classify(
            &self,
            me: Party,
            holds_seller_payout_key: bool,
            watched: WatchedOutput,
            spending_tx: &Transaction,
        ) -> SpendClass {
            let swap_txid = self.swap.compute_txid();
            let reveals = move |tx: &Transaction| tx.compute_txid() == swap_txid;
            let ctx = SpendContext {
                me,
                txids: &self.txids,
                buyer_payout: self.bp,
                seller_payout: self.sp,
                holds_seller_payout_key,
                reveals_sellers_share: &reveals,
            };
            classify_spend(&ctx, watched, spending_tx)
        }
    }

    use Party::{Buyer, Seller};
    use SpendClass::*;
    use WatchedOutput::{BuyerPayout, DepositInput, Escrow, SellerPayout};

    #[test]
    fn every_row_of_the_table_is_classified_for_both_roles() {
        // INV-0005-01.
        let f = Fixture::new();
        let reclaim = tx(&[(deposit_input(), key_witness(64))], 9);
        for me in [Buyer, Seller] {
            let c =
                |watched, spending_tx: &Transaction| f.classify(me, false, watched, spending_tx);
            assert_eq!(c(DepositInput, &f.deposit), Deposit);
            assert_eq!(
                c(DepositInput, &reclaim),
                DepositConflicted,
                "the own reclaim too"
            );
            for watched in [BuyerPayout, SellerPayout] {
                assert_eq!(c(watched, &f.warnings[0]), Warning(Buyer));
                assert_eq!(c(watched, &f.warnings[1]), Warning(Seller));
                assert_eq!(c(watched, &f.custom_payout), CustomPayout);
            }
            for poster in [Buyer, Seller] {
                let other = poster.other();
                assert_eq!(
                    c(Escrow(poster), &f.redirects[other.index()]),
                    Redirect(other)
                );
                assert_eq!(c(Escrow(poster), &f.claims[poster.index()]), Claim(poster));
            }
        }
    }

    #[test]
    fn a_custom_payout_with_an_unknown_txid_is_recognised_by_its_script_path_spends() {
        let mut f = Fixture::new();
        f.txids.custom_payout = None;
        let other_custom = tx(
            &[
                (f.bp, script_witness()),
                (f.sp, with_annex(script_witness())),
            ],
            10,
        );
        assert_eq!(
            f.classify(Buyer, false, SellerPayout, &other_custom),
            CustomPayout
        );
        // Script path on one output only is no custom payout.
        let half = tx(&[(f.bp, script_witness()), (f.sp, key_witness(64))], 11);
        assert_eq!(f.classify(Buyer, false, SellerPayout, &half), UnknownSpend);
    }

    #[test]
    fn a_key_path_spend_of_sp_is_the_swap_only_for_a_buyer_it_reveals_the_share_to() {
        let f = Fixture::new();
        assert_eq!(f.classify(Buyer, false, SellerPayout, &f.swap), Swap);
        // A Swap Tx with a further input (if ADR-0001 D3 (d) were struck) is still the swap.
        let mut wider = f.swap.clone();
        wider
            .input
            .push(tx(&[(outpoint(0xee, 0), key_witness(64))], 0).input[0].clone());
        let reveals = |tx: &Transaction| tx.input.len() == 2;
        let ctx = SpendContext {
            me: Buyer,
            txids: &f.txids,
            buyer_payout: f.bp,
            seller_payout: f.sp,
            holds_seller_payout_key: false,
            reveals_sellers_share: &reveals,
        };
        assert_eq!(classify_spend(&ctx, SellerPayout, &wider), Swap);
        // A scalar that does not match P_s: unknown, keys and state unchanged.
        let not_swap = tx(&[(f.sp, key_witness(65))], 12);
        assert_eq!(
            f.classify(Buyer, false, SellerPayout, &not_swap),
            UnknownSpend
        );
        // The seller, or a buyer that already holds the full key, sees a sweep of SP.
        assert_eq!(
            f.classify(Seller, false, SellerPayout, &f.swap),
            PayoutSweep(Seller)
        );
        assert_eq!(
            f.classify(Buyer, true, SellerPayout, &f.swap),
            PayoutSweep(Seller)
        );
    }

    #[test]
    fn payout_sweeps_after_a_cooperative_close_raise_no_alert() {
        let f = Fixture::new();
        let bp_sweep = tx(&[(f.bp, key_witness(64))], 13);
        let sp_sweep = tx(&[(f.sp, with_annex(key_witness(64)))], 14);
        for me in [Buyer, Seller] {
            assert_eq!(
                f.classify(me, true, BuyerPayout, &bp_sweep),
                PayoutSweep(Buyer)
            );
            assert_eq!(
                f.classify(me, true, SellerPayout, &sp_sweep),
                PayoutSweep(Seller)
            );
        }
    }

    #[test]
    fn a_key_path_spend_of_an_escrow_is_a_penalty_whatever_its_txid() {
        let f = Fixture::new();
        // A re-signed Penalty has an unknown txid and any fee rate.
        let penalty = |poster| tx(&[(f.escrow(poster), key_witness(64))], 15);
        assert_eq!(
            f.classify(Buyer, false, Escrow(Seller), &penalty(Seller)),
            Penalty(Buyer)
        );
        assert_eq!(
            f.classify(Buyer, false, Escrow(Buyer), &penalty(Buyer)),
            Penalty(Seller)
        );
        assert_eq!(
            f.classify(Seller, false, Escrow(Buyer), &penalty(Buyer)),
            Penalty(Seller)
        );
        assert_eq!(
            f.classify(Seller, false, Escrow(Seller), &penalty(Seller)),
            Penalty(Buyer)
        );
        // The script-path claim (built when the presigned Claim Tx pays too little).
        let script_claim = tx(&[(f.escrow(Seller), script_witness())], 16);
        assert_eq!(
            f.classify(Buyer, false, Escrow(Seller), &script_claim),
            Claim(Seller)
        );
    }

    #[test]
    fn anything_else_is_an_unknown_spend_and_no_input_panics() {
        let f = Fixture::new();
        let odd_witnesses = [
            Witness::new(),
            key_witness(63),
            key_witness(66),
            Witness::from_slice(&[vec![0x50_u8]]),
            Witness::from_slice(&[vec![1_u8; 64], vec![2; 64]]),
        ];
        for (i, witness) in odd_witnesses.into_iter().enumerate() {
            let marker = u8::try_from(i).unwrap() + 20;
            for (watched, spent) in [
                (BuyerPayout, f.bp),
                (SellerPayout, f.sp),
                (Escrow(Buyer), f.escrow(Buyer)),
                (Escrow(Seller), f.escrow(Seller)),
            ] {
                let spend = tx(&[(spent, witness.clone())], marker);
                for me in [Buyer, Seller] {
                    for holds in [false, true] {
                        let class = f.classify(me, holds, watched, &spend);
                        assert_eq!(class, UnknownSpend, "{watched:?} {i} {me:?}");
                    }
                }
            }
        }
        // A tx that does not spend the watched output at all.
        let unrelated = tx(&[(outpoint(0xab, 3), key_witness(64))], 30);
        assert_eq!(
            f.classify(Buyer, false, SellerPayout, &unrelated),
            UnknownSpend
        );
        assert_eq!(
            f.classify(Buyer, false, Escrow(Seller), &unrelated),
            UnknownSpend
        );
        let empty = tx(&[], 31);
        assert_eq!(f.classify(Seller, true, BuyerPayout, &empty), UnknownSpend);
    }

    #[test]
    fn only_final_spends_that_close_the_payouts_end_the_warning_obligations() {
        // INV-0005-01, retirement: a final Warning ends none on its escrow.
        for class in [
            Swap,
            PayoutSweep(Buyer),
            PayoutSweep(Seller),
            CustomPayout,
            DepositConflicted,
        ] {
            assert!(class.ends_warning_obligations(), "{class:?}");
        }
        for class in [
            Deposit,
            Warning(Buyer),
            Warning(Seller),
            Redirect(Buyer),
            Claim(Seller),
            Penalty(Buyer),
            UnknownSpend,
        ] {
            assert!(!class.ends_warning_obligations(), "{class:?}");
        }
    }
}
