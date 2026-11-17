use std::cmp::Ordering;
use std::fmt::{Display, Formatter};

#[expect(clippy::exhaustive_enums)]
#[derive(Copy, Clone, Eq, PartialEq, Default, Debug)]
pub enum TradeState {
    /// Initial data exchange phase at the start of the trade. No real commitments have been made
    /// yet and it is safe to abandon the trade without persisting any of its state.
    #[default]
    Init,
    /// We have signed the Deposit PSBT and are ready to share it. The peer may or may not already
    /// have our signatures on it. The Deposit Tx may or may not have been broadcast or confirmed.
    Deposit,
    /// - (If buyer) we are ready to release our lock on the escrow by sharing our partial signature
    ///   on the Swap Tx, which the seller may or may not have already received.
    /// - (If seller) we have already received the buyer's partial signature on the Swap Tx and
    ///   persisted it, releasing their lock on the escrow.
    BuyerReadyToRelease,
    /// (For seller only.) We are ready to release our lock on the escrow by revealing our key share
    /// for the buyer's payout. The buyer may or may not already have it.
    SellerReadyToRelease,
    /// We have signed a Custom Payout PSBT and are ready to share it. The peer may or may not
    /// already have our signatures on it. The fully signed Custom Payout Tx has not yet been seen
    /// on the network. Meanwhile, we will not attempt to close the trade normally.
    CustomPayoutSigned,
    /// - (If buyer) we have persisted our decision not to close the trade normally and broadcast
    ///   our Warning Tx instead. It may or may not have successfully broadcast or confirmed yet.
    /// - (If seller) we have seen the buyer's Warning Tx and persisted its full signature.
    BuyersWarning,
    /// - (If buyer) we have seen the seller's Warning Tx and persisted its full signature.
    /// - (If seller) we have persisted our decision not to close the trade normally and broadcast
    ///   our Warning Tx instead. It may or may not have successfully broadcast or confirmed yet.
    SellersWarning,
    /// The trade closed with the given [`ClosureType`], which may subsequently change, such as from
    /// [`ClosureType::Cooperative`] to [`ClosureType::BuyersPenaltyTx`]. The trade will not reopen.
    TradeClosed(ClosureType),
}

#[expect(clippy::exhaustive_enums)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum ClosureType {
    Cooperative,
    Forced,
    Custom,
    BuyersRedirect,
    SellersRedirect,
    BuyersClaim,
    SellersClaim,
    BuyersPenaltyTx,
    SellersPenaltyTx,
}

impl TradeState {
    /// All possible trade states, in (non-unique) topological order with respect to the
    /// [`PartialOrd`] impl of [`TradeState`].
    pub const VALUES: [Self; 16] = [
        Self::Init,
        Self::Deposit,
        Self::BuyerReadyToRelease,
        Self::SellerReadyToRelease,
        Self::CustomPayoutSigned,
        Self::BuyersWarning,
        Self::SellersWarning,
        Self::TradeClosed(ClosureType::Cooperative),
        Self::TradeClosed(ClosureType::Forced),
        Self::TradeClosed(ClosureType::Custom),
        Self::TradeClosed(ClosureType::BuyersRedirect),
        Self::TradeClosed(ClosureType::SellersRedirect),
        Self::TradeClosed(ClosureType::BuyersClaim),
        Self::TradeClosed(ClosureType::SellersClaim),
        Self::TradeClosed(ClosureType::BuyersPenaltyTx),
        Self::TradeClosed(ClosureType::SellersPenaltyTx),
    ];

    pub fn precedes_for_buyer(self, new_state: Self) -> bool {
        use ClosureType::{BuyersClaim, Cooperative, SellersPenaltyTx};
        use TradeState::{SellerReadyToRelease, TradeClosed};

        match (self, new_state) {
            (_, SellerReadyToRelease)
            | (SellerReadyToRelease, _)
            | (TradeClosed(Cooperative), TradeClosed(BuyersClaim | SellersPenaltyTx)) => false,
            _ => self.precedes(new_state),
        }
    }

    pub fn precedes_for_seller(self, new_state: Self) -> bool {
        use ClosureType::{BuyersPenaltyTx, Cooperative, Forced, SellersClaim};
        use TradeState::{BuyerReadyToRelease, CustomPayoutSigned, TradeClosed};

        match (self, new_state) {
            (BuyerReadyToRelease, TradeClosed(_))
            | (CustomPayoutSigned, TradeClosed(Forced))
            | (TradeClosed(Cooperative), TradeClosed(SellersClaim | BuyersPenaltyTx)) => false,
            _ => self.precedes(new_state),
        }
    }

    pub fn precedes(self, new_state: Self) -> bool {
        self < new_state && new_state.minimal_predecessors().iter().any(|s| *s <= self)
    }

    const fn minimal_predecessors(self) -> &'static [Self] {
        use ClosureType::Cooperative;
        use TradeState::{BuyersWarning, CustomPayoutSigned, SellersWarning, TradeClosed};
        const COOP: TradeState = TradeClosed(Cooperative);

        match self {
            Self::Init => &[],
            Self::Deposit => &[Self::Init],
            Self::BuyerReadyToRelease | CustomPayoutSigned | BuyersWarning | SellersWarning => {
                &[Self::Deposit]
            }
            Self::SellerReadyToRelease | TradeClosed(Cooperative | ClosureType::Forced) => {
                &[Self::BuyerReadyToRelease]
            }
            TradeClosed(ClosureType::Custom) => &[CustomPayoutSigned],
            TradeClosed(ClosureType::BuyersRedirect) => &[SellersWarning],
            TradeClosed(ClosureType::SellersRedirect) => &[BuyersWarning],
            TradeClosed(ClosureType::BuyersClaim) => &[BuyersWarning, COOP],
            TradeClosed(ClosureType::SellersClaim) => &[SellersWarning, COOP],
            TradeClosed(ClosureType::BuyersPenaltyTx | ClosureType::SellersPenaltyTx) => &[COOP],
        }
    }

    const fn bits(self) -> u16 {
        match self {
            Self::Init /*                                      -*/ => 0x000, // .. .... ....
            Self::Deposit /*                                   -*/ => 0x001, // .. .... ...1
            Self::BuyerReadyToRelease /*                       -*/ => 0x003, // .. .... ..11
            Self::SellerReadyToRelease /*                      -*/ => 0x007, // .. .... .111
            Self::CustomPayoutSigned /*                        -*/ => 0x00b, // .. .... 1.11
            Self::BuyersWarning /*                             -*/ => 0x01b, // .. ...1 1.11
            Self::SellersWarning /*                            -*/ => 0x02b, // .. ..1. 1.11
            Self::TradeClosed(ClosureType::Cooperative) /*     -*/ => 0x047, // .. .1.. .111
            Self::TradeClosed(ClosureType::Forced) /*          -*/ => 0x08f, // .. 1... 1111
            Self::TradeClosed(ClosureType::Custom) /*          -*/ => 0x10b, // .1 .... 1.11
            Self::TradeClosed(ClosureType::BuyersRedirect) /*  -*/ => 0x22b, // 1. ..1. 1.11
            Self::TradeClosed(ClosureType::SellersRedirect) /* -*/ => 0x21b, // 1. ...1 1.11
            Self::TradeClosed(ClosureType::BuyersClaim) /*     -*/ => 0x05f, // .. .1.1 1111
            Self::TradeClosed(ClosureType::SellersClaim) /*    -*/ => 0x06f, // .. .11. 1111
            Self::TradeClosed(ClosureType::BuyersPenaltyTx) /* -*/ => 0x147, // .1 .1.. .111
            Self::TradeClosed(ClosureType::SellersPenaltyTx) /*-*/ => 0x247, // 1. .1.. .111
        }
    }
}

impl PartialOrd for TradeState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        let [x, y] = [self.bits(), other.bits()];
        if x == y {
            Some(Ordering::Equal)
        } else if x & y == x {
            Some(Ordering::Less)
        } else if x & y == y {
            Some(Ordering::Greater)
        } else {
            None
        }
    }
}

// We shouldn't really define a `Display` impl via the derived `Debug` impl, since the latter makes
// no stability promise. However, it is extremely unlikely to change in this simple case (and any
// such change would break the unit tests below).
impl Display for TradeState {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

// Valid embedded DOT file for the full state transition DAG, which can be rendered by Graphviz.
//
// - Red arrows are state transitions valid only for the seller.
// - Green arrows are state transitions valid only for the buyer.
// - The remaining (black) arrows are state transitions valid for either trader.
// - The arrows are dashed when the path between states is non-unique for a trader of fixed role.
//   (This is not quite the same thing as transitivity/non-uniqueness for the DAG overall, as seen
//   in the case of the `BuyerReadyToRelease -> TradeClosed(Cooperative)` transition, which has a
//   unique path for the buyer, but there is a different path between those states for the seller.)
#[cfg(test)]
const TRADE_STATE_TRANSITION_GRAPH: &str = r#"digraph transitions {
    "Init" -> "Deposit"
    "Deposit" -> "BuyerReadyToRelease"
    "Deposit" -> "CustomPayoutSigned" [style=dashed]
    "Deposit" -> "BuyersWarning" [style=dashed]
    "Deposit" -> "SellersWarning" [style=dashed]
    "BuyerReadyToRelease" -> "SellerReadyToRelease" [color=red]
    "BuyerReadyToRelease" -> "CustomPayoutSigned"
    "BuyerReadyToRelease" -> "BuyersWarning" [style=dashed]
    "BuyerReadyToRelease" -> "SellersWarning" [style=dashed]
    "BuyerReadyToRelease" -> "TradeClosed\n(Cooperative)" [color=green3]
    "BuyerReadyToRelease" -> "TradeClosed\n(Forced)" [style=dashed,color=green3]
    "SellerReadyToRelease" -> "TradeClosed\n(Cooperative)" [color=red]
    "SellerReadyToRelease" -> "TradeClosed\n(Forced)" [color=red]
    "CustomPayoutSigned" -> "BuyersWarning"
    "CustomPayoutSigned" -> "SellersWarning"
    "CustomPayoutSigned" -> "TradeClosed\n(Forced)" [color=green3]
    "CustomPayoutSigned" -> "TradeClosed\n(Custom)"
    "BuyersWarning" -> "TradeClosed\n(SellersRedirect)"
    "BuyersWarning" -> "TradeClosed\n(BuyersClaim)"
    "SellersWarning" -> "TradeClosed\n(BuyersRedirect)"
    "SellersWarning" -> "TradeClosed\n(SellersClaim)"
    "TradeClosed\n(Cooperative)" -> "TradeClosed\n(BuyersClaim)" [color=red]
    "TradeClosed\n(Cooperative)" -> "TradeClosed\n(SellersClaim)" [color=green3]
    "TradeClosed\n(Cooperative)" -> "TradeClosed\n(BuyersPenaltyTx)" [color=green3]
    "TradeClosed\n(Cooperative)" -> "TradeClosed\n(SellersPenaltyTx)" [color=red]
}
"#;

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use const_format::str_replace;

    use super::*;

    const RELABELED_DAG: &str = str_replace!(TRADE_STATE_TRANSITION_GRAPH, "\\n", "");
    const COLORED_MINIMAL_DAG: &str = str_replace!(
        str_replace!(
            RELABELED_DAG,
            "    \"Deposit\" -> \"CustomPayoutSigned\" [style=dashed]\n    \
                 \"Deposit\" -> \"BuyersWarning\" [style=dashed]\n    \
                 \"Deposit\" -> \"SellersWarning\" [style=dashed]\n",
            ""
        ),
        "    \"BuyerReadyToRelease\" -> \"BuyersWarning\" [style=dashed]\n    \
             \"BuyerReadyToRelease\" -> \"SellersWarning\" [style=dashed]\n    \
             \"BuyerReadyToRelease\" -> \"TradeClosed(Cooperative)\" [color=green3]\n    \
             \"BuyerReadyToRelease\" -> \"TradeClosed(Forced)\" [style=dashed,color=green3]\n",
        ""
    );

    const EXPECTED_MINIMAL_DAG: &str = str_replace!(
        str_replace!(COLORED_MINIMAL_DAG, " [color=red]", ""),
        " [color=green3]",
        ""
    );
    const EXPECTED_FULL_DAG: &str = str_replace!(
        str_replace!(RELABELED_DAG, " [style=dashed]", ""),
        "style=dashed,",
        ""
    );

    #[test]
    fn trade_state_partial_order_has_expected_minimal_dag() -> std::fmt::Result {
        let mut dag = "digraph transitions {\n".to_owned();
        for s in TradeState::VALUES {
            for t in TradeState::VALUES {
                if s < t && TradeState::VALUES.into_iter().all(|u| !(s < u && u < t)) {
                    writeln!(&mut dag, r#"    "{s}" -> "{t}""#)?;
                }
            }
        }
        writeln!(&mut dag, "}}")?;
        assert_eq!(dag, EXPECTED_MINIMAL_DAG);
        Ok(())
    }

    /// The states a trader can move to from `from`, directly or in several steps.
    fn reachable(
        from: TradeState,
        precedes: fn(TradeState, TradeState) -> bool,
    ) -> Vec<TradeState> {
        let mut reached = vec![from];
        let mut i = 0;
        while let Some(&s) = reached.get(i) {
            for t in TradeState::VALUES {
                if precedes(s, t) && !reached.contains(&t) {
                    reached.push(t);
                }
            }
            i += 1;
        }
        reached
    }

    #[test]
    fn a_trader_that_released_its_key_share_never_reaches_its_own_warning() {
        // INV-0001-21 (a): the seller releases its share in `SellerReadyToRelease`, the buyer
        // when it closes cooperatively.
        use ClosureType::Cooperative;
        use TradeState::{BuyersWarning, SellerReadyToRelease, SellersWarning, TradeClosed};

        for from in [SellerReadyToRelease, TradeClosed(Cooperative)] {
            let reached = reachable(from, TradeState::precedes_for_seller);
            assert!(
                !reached.contains(&SellersWarning),
                "seller from {from}: {reached:?}"
            );
        }
        let reached = reachable(TradeClosed(Cooperative), TradeState::precedes_for_buyer);
        assert!(!reached.contains(&BuyersWarning), "buyer: {reached:?}");
    }

    /// The states of one role in which a confirmed peer Warning Tx needs an answer.
    struct ResponseCase {
        role: &'static str,
        precedes: fn(TradeState, TradeState) -> bool,
        /// The trader lacks the full key of the peer's escrow, and the deposit payouts may be
        /// unspent.
        lacking_key: &'static [TradeState],
        holding_key: &'static [TradeState],
        redirect: TradeState,
        penalty: TradeState,
    }

    /// The cases of INV-0001-21 (b) and (d) that the state machine does not allow yet. Each is a
    /// missing transition for ADR-0004 to add; remove its entry when it does.
    // TODO(INV-0001-21): open, owned by ADR-0004. The chain watcher must not answer a peer's
    //  Warning Tx while this list is not empty (`chain_watch::ANSWERS_PEER_WARNINGS`, pinned by
    //  the test below); `trades_allowed_on` lists it.
    const KNOWN_GAPS: [&str; 5] = [
        "buyer from BuyersWarning to TradeClosed(BuyersRedirect)",
        "buyer from TradeClosed(Forced) to TradeClosed(BuyersPenaltyTx)",
        "seller from SellerReadyToRelease to TradeClosed(SellersRedirect)",
        "seller from SellersWarning to TradeClosed(SellersRedirect)",
        "seller from TradeClosed(Forced) to TradeClosed(SellersRedirect)",
    ];

    #[test]
    fn a_confirmed_peer_warning_is_answered_from_every_state_but_the_known_gaps() {
        // INV-0001-21 (b, d): without the peer's key the trader reaches its Redirect closure,
        // with it its Penalty closure.
        use ClosureType::{
            BuyersPenaltyTx, BuyersRedirect, Cooperative, Forced, SellersPenaltyTx, SellersRedirect,
        };
        use TradeState::{
            BuyerReadyToRelease, BuyersWarning, CustomPayoutSigned, Deposit, SellerReadyToRelease,
            SellersWarning, TradeClosed,
        };
        let cases = [
            ResponseCase {
                role: "buyer",
                precedes: TradeState::precedes_for_buyer,
                lacking_key: &[
                    Deposit,
                    BuyerReadyToRelease,
                    CustomPayoutSigned,
                    BuyersWarning,
                    SellersWarning,
                ],
                holding_key: &[TradeClosed(Cooperative), TradeClosed(Forced)],
                redirect: TradeClosed(BuyersRedirect),
                penalty: TradeClosed(BuyersPenaltyTx),
            },
            ResponseCase {
                role: "seller",
                precedes: TradeState::precedes_for_seller,
                lacking_key: &[
                    Deposit,
                    BuyerReadyToRelease,
                    SellerReadyToRelease,
                    CustomPayoutSigned,
                    BuyersWarning,
                    SellersWarning,
                    TradeClosed(Forced),
                ],
                holding_key: &[TradeClosed(Cooperative)],
                redirect: TradeClosed(SellersRedirect),
                penalty: TradeClosed(SellersPenaltyTx),
            },
        ];
        let mut gaps = vec![];
        for case in cases {
            for (states, target) in [
                (case.lacking_key, case.redirect),
                (case.holding_key, case.penalty),
            ] {
                for &from in states {
                    if !reachable(from, case.precedes).contains(&target) {
                        gaps.push(format!("{} from {from} to {target}", case.role));
                    }
                }
            }
        }
        assert_eq!(
            gaps, KNOWN_GAPS,
            "INV-0001-21 (b)(d): a gap closed or opened; update KNOWN_GAPS and ADR-0004"
        );
    }

    #[test]
    fn peer_warnings_are_answered_only_once_no_gap_is_known() {
        assert_eq!(
            crate::chain_watch::ANSWERS_PEER_WARNINGS,
            KNOWN_GAPS.is_empty(),
            "INV-0001-21: the daemon must not answer a peer's Warning Tx while a gap is known"
        );
    }

    #[test]
    fn trade_state_has_expected_full_dag() -> std::fmt::Result {
        let mut dag = "digraph transitions {\n".to_owned();
        for s in TradeState::VALUES {
            for t in TradeState::VALUES {
                match (s.precedes_for_buyer(t), s.precedes_for_seller(t)) {
                    (false, true) => writeln!(&mut dag, r#"    "{s}" -> "{t}" [color=red]"#)?,
                    (true, false) => writeln!(&mut dag, r#"    "{s}" -> "{t}" [color=green3]"#)?,
                    (true, true) => writeln!(&mut dag, r#"    "{s}" -> "{t}""#)?,
                    _ => assert!(!s.precedes(t)),
                }
            }
        }
        writeln!(&mut dag, "}}")?;
        assert_eq!(dag, EXPECTED_FULL_DAG);
        Ok(())
    }
}
