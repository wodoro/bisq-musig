use std::cmp::Ordering;
use std::fmt::{Display, Formatter};

use bdk_wallet::bitcoin::{BlockHash, Txid};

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
    /// [`ClosureType::Cooperative`] to [`ClosureType::Penalty`]. The trade will not reopen.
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
    /// Our Penalty Tx took the peer's escrow. There is one type for both roles, since the peer's
    /// Penalty Tx is never expected to be used against us: we never post our Warning Tx once we
    /// released our key share.
    Penalty,
}

impl TradeState {
    /// All possible trade states, in (non-unique) topological order with respect to the
    /// [`PartialOrd`] impl of [`TradeState`].
    pub const VALUES: [Self; 15] = [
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
        Self::TradeClosed(ClosureType::Penalty),
    ];

    pub fn precedes_for_buyer(self, new_state: Self) -> bool {
        use ClosureType::{BuyersClaim, Cooperative, Custom, Forced, Penalty, SellersRedirect};
        use TradeState::{BuyersWarning, SellerReadyToRelease, TradeClosed};

        match (self, new_state) {
            (_, SellerReadyToRelease)
            | (SellerReadyToRelease, _)
            | (BuyersWarning, TradeClosed(Penalty))
            | (TradeClosed(Cooperative), TradeClosed(BuyersClaim))
            | (TradeClosed(Forced | Custom), TradeClosed(SellersRedirect | BuyersClaim)) => false,
            _ => self.precedes(new_state),
        }
    }

    pub fn precedes_for_seller(self, new_state: Self) -> bool {
        use ClosureType::{BuyersRedirect, Cooperative, Custom, Forced, Penalty, SellersClaim};
        use TradeState::{BuyerReadyToRelease, CustomPayoutSigned, SellersWarning, TradeClosed};

        match (self, new_state) {
            (BuyerReadyToRelease, TradeClosed(_))
            | (SellersWarning, TradeClosed(Penalty))
            | (CustomPayoutSigned, TradeClosed(Forced))
            | (TradeClosed(Cooperative), TradeClosed(SellersClaim))
            | (TradeClosed(Forced), TradeClosed(Penalty | SellersClaim))
            | (TradeClosed(Custom), TradeClosed(BuyersRedirect | SellersClaim)) => false,
            _ => self.precedes(new_state),
        }
    }

    pub fn precedes(self, new_state: Self) -> bool {
        self < new_state && new_state.minimal_predecessors().iter().any(|s| *s <= self)
    }

    const fn minimal_predecessors(self) -> &'static [Self] {
        use ClosureType::{Cooperative, Custom, Forced};
        use TradeState::{BuyersWarning, CustomPayoutSigned, SellersWarning, TradeClosed};
        const COOP: TradeState = TradeClosed(Cooperative);
        const FORCED: TradeState = TradeClosed(Forced);
        const CUSTOM: TradeState = TradeClosed(Custom);

        match self {
            Self::Init => &[],
            Self::Deposit => &[Self::Init],
            Self::BuyerReadyToRelease | CustomPayoutSigned | BuyersWarning | SellersWarning => {
                &[Self::Deposit]
            }
            Self::SellerReadyToRelease | TradeClosed(Cooperative | Forced) => {
                &[Self::BuyerReadyToRelease]
            }
            TradeClosed(Custom) => &[CustomPayoutSigned],
            // A closure that did not confirm (a Swap Tx or a Custom Payout Tx still unconfirmed
            // when the peer's Warning Tx confirms) changes to the response closure (ADR-0004 D6).
            TradeClosed(ClosureType::BuyersRedirect) => &[SellersWarning, CUSTOM],
            TradeClosed(ClosureType::SellersRedirect) => &[BuyersWarning, FORCED, CUSTOM],
            TradeClosed(ClosureType::BuyersClaim) => &[BuyersWarning, COOP, FORCED, CUSTOM],
            TradeClosed(ClosureType::SellersClaim) => &[SellersWarning, COOP, FORCED, CUSTOM],
            // A trader in the peer's Warning state that received the peer's key share late
            // closes when its Penalty Tx confirms (ADR-0004 D6).
            TradeClosed(ClosureType::Penalty) => &[BuyersWarning, SellersWarning, COOP, FORCED, CUSTOM],
        }
    }

    /// One bit per state but `Init`, set in that state and in every state after it, so the bits
    /// of a state are the states at or before it and `<` is the subset order (a down-set
    /// encoding). Every transition, closure-type changes included, goes up in this order.
    const fn bits(self) -> u16 {
        match self {
            Self::Init /*                                      -*/ => 0x0000, // .. .... .... ....
            Self::Deposit /*                                   -*/ => 0x0001, // .. .... .... ...1
            Self::BuyerReadyToRelease /*                       -*/ => 0x0003, // .. .... .... ..11
            Self::SellerReadyToRelease /*                      -*/ => 0x0007, // .. .... .... .111
            Self::CustomPayoutSigned /*                        -*/ => 0x000b, // .. .... .... 1.11
            Self::BuyersWarning /*                             -*/ => 0x001f, // .. .... ...1 1111
            Self::SellersWarning /*                            -*/ => 0x002b, // .. .... ..1. 1.11
            Self::TradeClosed(ClosureType::Cooperative) /*     -*/ => 0x0047, // .. .... .1.. .111
            Self::TradeClosed(ClosureType::Forced) /*          -*/ => 0x008f, // .. .... 1... 1111
            Self::TradeClosed(ClosureType::Custom) /*          -*/ => 0x010b, // .. ...1 .... 1.11
            Self::TradeClosed(ClosureType::BuyersRedirect) /*  -*/ => 0x032b, // .. ..11 ..1. 1.11
            Self::TradeClosed(ClosureType::SellersRedirect) /* -*/ => 0x059f, // .. .1.1 1..1 1111
            Self::TradeClosed(ClosureType::BuyersClaim) /*     -*/ => 0x09df, // .. 1..1 11.1 1111
            Self::TradeClosed(ClosureType::SellersClaim) /*    -*/ => 0x11ef, // .1 ...1 111. 1111
            Self::TradeClosed(ClosureType::Penalty) /*         -*/ => 0x21ff, // 1. ...1 1111 1111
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

impl TradeState {
    /// The stable name of this state in the trade store, such as `TradeClosed:Penalty`. Unlike
    /// [`Display`] and [`Self::bits`], it never changes once released (ADR-0004 D3).
    pub const fn stored_name(self) -> &'static str {
        match self {
            Self::Init => "Init",
            Self::Deposit => "Deposit",
            Self::BuyerReadyToRelease => "BuyerReadyToRelease",
            Self::SellerReadyToRelease => "SellerReadyToRelease",
            Self::CustomPayoutSigned => "CustomPayoutSigned",
            Self::BuyersWarning => "BuyersWarning",
            Self::SellersWarning => "SellersWarning",
            Self::TradeClosed(ClosureType::Cooperative) => "TradeClosed:Cooperative",
            Self::TradeClosed(ClosureType::Forced) => "TradeClosed:Forced",
            Self::TradeClosed(ClosureType::Custom) => "TradeClosed:Custom",
            Self::TradeClosed(ClosureType::BuyersRedirect) => "TradeClosed:BuyersRedirect",
            Self::TradeClosed(ClosureType::SellersRedirect) => "TradeClosed:SellersRedirect",
            Self::TradeClosed(ClosureType::BuyersClaim) => "TradeClosed:BuyersClaim",
            Self::TradeClosed(ClosureType::SellersClaim) => "TradeClosed:SellersClaim",
            Self::TradeClosed(ClosureType::Penalty) => "TradeClosed:Penalty",
        }
    }

    /// The state with the given stored name. Both Penalty names of the time before they were merged
    /// load as `TradeClosed:Penalty` (ADR-0004 D9); an unknown name gives `None`.
    pub fn from_stored_name(name: &str) -> Option<Self> {
        match name {
            "TradeClosed:BuyersPenaltyTx" | "TradeClosed:SellersPenaltyTx" => {
                Some(Self::TradeClosed(ClosureType::Penalty))
            }
            _ => Self::VALUES.into_iter().find(|s| s.stored_name() == name),
        }
    }

    /// The one move outside the order that [`TradeErrorState::ConflictingWarning`] authorises:
    /// from the own Warning state to the peer's, whose Warning Tx confirmed instead of ours
    /// (ADR-0004 D6). `None` in every other state.
    pub const fn conflicting_warning_target(self, am_buyer: bool) -> Option<Self> {
        match (self, am_buyer) {
            (Self::BuyersWarning, true) => Some(Self::SellersWarning),
            (Self::SellersWarning, false) => Some(Self::BuyersWarning),
            _ => None,
        }
    }

    /// The one move outside the order that [`TradeErrorState::ConflictingCustomPayout`]
    /// authorises: from the own Warning state to `TradeClosed(Custom)`, as the Custom Payout Tx
    /// confirmed instead of our Warning Tx (ADR-0006 D5, ADR-0004 D6). `None` in every other
    /// state.
    pub const fn conflicting_custom_payout_target(self, am_buyer: bool) -> Option<Self> {
        match (self, am_buyer) {
            (Self::BuyersWarning, true) | (Self::SellersWarning, false) => {
                Some(Self::TradeClosed(ClosureType::Custom))
            }
            _ => None,
        }
    }

    /// The one move outside the order that [`TradeErrorState::ConflictingSwap`] authorises: the
    /// buyer's, from `TradeClosed(Custom)` to `TradeClosed(Forced)`, as the seller's Swap Tx
    /// confirmed instead of the Custom Payout Tx the buyer sent (ADR-0006 D5). The Swap Tx
    /// reveals the seller's key share for the buyer's payout, which only the buyer takes, so
    /// `None` for the seller and in every other state.
    pub const fn conflicting_swap_target(self, am_buyer: bool) -> Option<Self> {
        match (self, am_buyer) {
            (Self::TradeClosed(ClosureType::Custom), true) => {
                Some(Self::TradeClosed(ClosureType::Forced))
            }
            _ => None,
        }
    }
}

/// A chain conflict that has no edge in the [`TradeState`] order, kept beside the state with its
/// evidence (ADR-0004 D6). Only [`Self::ConflictingWarning`], [`Self::ConflictingCustomPayout`]
/// and [`Self::ConflictingSwap`] move the state, once, to
/// [`TradeState::conflicting_warning_target`], [`TradeState::conflicting_custom_payout_target`]
/// and [`TradeState::conflicting_swap_target`]; the others never move it.
///
/// The daemon's chain driver sets them from its evidence, and while one is set the model refuses
/// our Warning Tx and a Custom Payout signature (INV-0004-10).
#[expect(clippy::exhaustive_enums)]
#[derive(Clone, Eq, PartialEq, Debug)]
pub enum TradeErrorState {
    /// Our Warning Tx was posted, but the peer's confirmed instead.
    ConflictingWarning {
        own_txid: Txid,
        confirmed_txid: Txid,
        block: BlockHash,
    },
    /// Our Warning Tx was posted, but the Custom Payout Tx, signed before, confirmed instead.
    ConflictingCustomPayout {
        own_txid: Txid,
        confirmed_txid: Txid,
        block: BlockHash,
    },
    /// The buyer sent the Custom Payout Tx, but the seller's Swap Tx confirmed instead.
    ConflictingSwap {
        own_txid: Txid,
        confirmed_txid: Txid,
        block: BlockHash,
    },
    /// A confirmed tx behind the current state was reorged out. The state does not move back.
    Reorged { txid: Txid, block: BlockHash },
    /// The store lacks facts that the client or the peer proved.
    StaleStore { missing_facts: Vec<StoreFact> },
}

/// A fact that the trade store may lack after a restore (ADR-0004 D7).
#[expect(clippy::exhaustive_enums)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum StoreFact {
    BuyersSwapPartialReleased,
    OwnShareReleased,
    PeerShareReceived,
    CustomPayoutSigned,
}

impl TradeErrorState {
    /// The stable name of the variant in the trade store; the evidence is stored beside it.
    pub const fn stored_name(&self) -> &'static str {
        match self {
            Self::ConflictingWarning { .. } => "ConflictingWarning",
            Self::ConflictingCustomPayout { .. } => "ConflictingCustomPayout",
            Self::ConflictingSwap { .. } => "ConflictingSwap",
            Self::Reorged { .. } => "Reorged",
            Self::StaleStore { .. } => "StaleStore",
        }
    }
}

impl StoreFact {
    pub const VALUES: [Self; 4] = [
        Self::BuyersSwapPartialReleased,
        Self::OwnShareReleased,
        Self::PeerShareReceived,
        Self::CustomPayoutSigned,
    ];

    /// The stable name of this fact in the trade store.
    pub const fn stored_name(self) -> &'static str {
        match self {
            Self::BuyersSwapPartialReleased => "BuyersSwapPartialReleased",
            Self::OwnShareReleased => "OwnShareReleased",
            Self::PeerShareReceived => "PeerShareReceived",
            Self::CustomPayoutSigned => "CustomPayoutSigned",
        }
    }

    pub fn from_stored_name(name: &str) -> Option<Self> {
        Self::VALUES.into_iter().find(|f| f.stored_name() == name)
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
    "SellerReadyToRelease" -> "BuyersWarning" [color=red]
    "SellerReadyToRelease" -> "TradeClosed\n(Cooperative)" [color=red]
    "SellerReadyToRelease" -> "TradeClosed\n(Forced)" [color=red]
    "CustomPayoutSigned" -> "BuyersWarning"
    "CustomPayoutSigned" -> "SellersWarning"
    "CustomPayoutSigned" -> "TradeClosed\n(Forced)" [color=green3]
    "CustomPayoutSigned" -> "TradeClosed\n(Custom)"
    "BuyersWarning" -> "TradeClosed\n(SellersRedirect)"
    "BuyersWarning" -> "TradeClosed\n(BuyersClaim)"
    "BuyersWarning" -> "TradeClosed\n(Penalty)" [color=red]
    "SellersWarning" -> "TradeClosed\n(BuyersRedirect)"
    "SellersWarning" -> "TradeClosed\n(SellersClaim)"
    "SellersWarning" -> "TradeClosed\n(Penalty)" [color=green3]
    "TradeClosed\n(Cooperative)" -> "TradeClosed\n(BuyersClaim)" [color=red]
    "TradeClosed\n(Cooperative)" -> "TradeClosed\n(SellersClaim)" [color=green3]
    "TradeClosed\n(Cooperative)" -> "TradeClosed\n(Penalty)"
    "TradeClosed\n(Forced)" -> "TradeClosed\n(SellersRedirect)" [color=red]
    "TradeClosed\n(Forced)" -> "TradeClosed\n(BuyersClaim)" [color=red]
    "TradeClosed\n(Forced)" -> "TradeClosed\n(SellersClaim)" [color=green3]
    "TradeClosed\n(Forced)" -> "TradeClosed\n(Penalty)" [color=green3]
    "TradeClosed\n(Custom)" -> "TradeClosed\n(BuyersRedirect)" [color=green3]
    "TradeClosed\n(Custom)" -> "TradeClosed\n(SellersRedirect)" [color=red]
    "TradeClosed\n(Custom)" -> "TradeClosed\n(BuyersClaim)" [color=red]
    "TradeClosed\n(Custom)" -> "TradeClosed\n(SellersClaim)" [color=green3]
    "TradeClosed\n(Custom)" -> "TradeClosed\n(Penalty)"
}
"#;

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use bdk_wallet::bitcoin::hashes::Hash as _;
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

    /// As [`reachable`], plus the [`TradeErrorState::ConflictingWarning`] jump: the peer's
    /// Warning Tx confirmed instead of the own one, so a trader in its own Warning state is put
    /// in the peer's.
    fn reachable_with_jump(
        from: TradeState,
        precedes: fn(TradeState, TradeState) -> bool,
        am_buyer: bool,
    ) -> Vec<TradeState> {
        let mut reached = reachable(from, precedes);
        let jumps: Vec<_> = reached
            .iter()
            .filter_map(|s| s.conflicting_warning_target(am_buyer))
            .collect();
        for target in jumps {
            for s in reachable(target, precedes) {
                if !reached.contains(&s) {
                    reached.push(s);
                }
            }
        }
        reached
    }

    #[test]
    fn a_conflicting_warning_jumps_once_from_the_own_warning_to_the_peers() {
        // INV-0004-09: the only move outside the order, one way and for one role each.
        use TradeState::{BuyersWarning, SellersWarning};
        for state in TradeState::VALUES {
            for am_buyer in [true, false] {
                let target = state.conflicting_warning_target(am_buyer);
                let expected = match (state, am_buyer) {
                    (BuyersWarning, true) => Some(SellersWarning),
                    (SellersWarning, false) => Some(BuyersWarning),
                    _ => None,
                };
                assert_eq!(target, expected, "{state} am_buyer={am_buyer}");
                if let Some(target) = target {
                    assert_eq!(
                        state.partial_cmp(&target),
                        None,
                        "a jump is outside the order"
                    );
                    assert_eq!(target.conflicting_warning_target(am_buyer), None, "one way");
                }
            }
        }
    }

    #[test]
    fn a_conflicting_custom_payout_jumps_once_from_the_own_warning_to_the_custom_closure() {
        // ADR-0006 D5: the Custom Payout Tx confirmed instead of our Warning Tx. The only other
        // move outside the order, one way and for one role each, and none into the peer's state.
        use TradeState::{BuyersWarning, SellersWarning, TradeClosed};
        for state in TradeState::VALUES {
            for am_buyer in [true, false] {
                let target = state.conflicting_custom_payout_target(am_buyer);
                let expected = match (state, am_buyer) {
                    (BuyersWarning, true) | (SellersWarning, false) => {
                        Some(TradeClosed(ClosureType::Custom))
                    }
                    _ => None,
                };
                assert_eq!(target, expected, "{state} am_buyer={am_buyer}");
                if let Some(target) = target {
                    assert_eq!(state.partial_cmp(&target), None, "outside the order");
                    assert_eq!(target.conflicting_custom_payout_target(am_buyer), None);
                    assert_eq!(target.conflicting_warning_target(am_buyer), None);
                }
            }
        }
    }

    #[test]
    fn a_conflicting_swap_jumps_once_from_the_buyers_custom_closure_to_the_forced_one() {
        // ADR-0006 D5: the seller's Swap Tx confirmed instead of the Custom Payout Tx the buyer
        // sent. The buyer's only move out of TradeClosed(Custom) outside the order, one way.
        use ClosureType::{Custom, Forced};
        use TradeState::TradeClosed;
        for state in TradeState::VALUES {
            for am_buyer in [true, false] {
                let target = state.conflicting_swap_target(am_buyer);
                let expected =
                    (state == TradeClosed(Custom) && am_buyer).then_some(TradeClosed(Forced));
                assert_eq!(target, expected, "{state} am_buyer={am_buyer}");
                if let Some(target) = target {
                    assert_eq!(state.partial_cmp(&target), None, "outside the order");
                    assert_eq!(target.conflicting_swap_target(am_buyer), None);
                }
            }
        }
    }

    #[test]
    fn every_state_and_error_state_survives_its_stored_name() {
        // INV-0004-07.
        use ClosureType::Penalty;
        use TradeState::TradeClosed;
        let mut names = vec![];
        for state in TradeState::VALUES {
            assert_eq!(
                TradeState::from_stored_name(state.stored_name()),
                Some(state)
            );
            names.push(state.stored_name());
        }
        for fact in StoreFact::VALUES {
            assert_eq!(StoreFact::from_stored_name(fact.stored_name()), Some(fact));
            names.push(fact.stored_name());
        }
        let error_names = [
            TradeErrorState::ConflictingWarning {
                own_txid: Txid::all_zeros(),
                confirmed_txid: Txid::all_zeros(),
                block: BlockHash::all_zeros(),
            },
            TradeErrorState::ConflictingCustomPayout {
                own_txid: Txid::all_zeros(),
                confirmed_txid: Txid::all_zeros(),
                block: BlockHash::all_zeros(),
            },
            TradeErrorState::ConflictingSwap {
                own_txid: Txid::all_zeros(),
                confirmed_txid: Txid::all_zeros(),
                block: BlockHash::all_zeros(),
            },
            TradeErrorState::Reorged {
                txid: Txid::all_zeros(),
                block: BlockHash::all_zeros(),
            },
            TradeErrorState::StaleStore {
                missing_facts: vec![],
            },
        ]
        .map(|e| e.stored_name());
        assert_eq!(
            error_names,
            [
                "ConflictingWarning",
                "ConflictingCustomPayout",
                "ConflictingSwap",
                "Reorged",
                "StaleStore"
            ]
        );
        let mut sorted = TradeState::VALUES.map(TradeState::stored_name).to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            TradeState::VALUES.len(),
            "stored names are distinct"
        );

        for old in [
            "TradeClosed:BuyersPenaltyTx",
            "TradeClosed:SellersPenaltyTx",
        ] {
            assert_eq!(
                TradeState::from_stored_name(old),
                Some(TradeClosed(Penalty))
            );
        }
        for unknown in [
            "",
            "TradeClosed",
            "TradeClosed:Unknown",
            "init",
            "TradeClosed(Forced)",
        ] {
            assert_eq!(TradeState::from_stored_name(unknown), None, "{unknown:?}");
        }
        assert_eq!(StoreFact::from_stored_name("Unknown"), None);
    }

    #[test]
    fn every_adr_0004_edge_goes_up_for_its_role_only() {
        // INV-0004-09: the edges and closure-type changes of ADR-0004 D6, each for one role or
        // both, are transitions under `<`; none leaves a closed trade for an open state.
        use ClosureType::{
            BuyersClaim, BuyersRedirect, Cooperative, Custom, Forced, Penalty, SellersClaim,
            SellersRedirect,
        };
        use TradeState::{BuyersWarning, SellerReadyToRelease, SellersWarning, TradeClosed};
        let (buyer, seller) = (true, false);
        let edges = [
            (SellerReadyToRelease, BuyersWarning, &[seller][..]),
            // The peer's key share came late, in the peer's Warning state.
            (BuyersWarning, TradeClosed(Penalty), &[seller]),
            (SellersWarning, TradeClosed(Penalty), &[buyer]),
            (TradeClosed(Forced), TradeClosed(SellersRedirect), &[seller]),
            (TradeClosed(Forced), TradeClosed(BuyersClaim), &[seller]),
            (TradeClosed(Forced), TradeClosed(Penalty), &[buyer]),
            (TradeClosed(Forced), TradeClosed(SellersClaim), &[buyer]),
            (TradeClosed(Custom), TradeClosed(SellersRedirect), &[seller]),
            (TradeClosed(Custom), TradeClosed(BuyersClaim), &[seller]),
            (TradeClosed(Custom), TradeClosed(BuyersRedirect), &[buyer]),
            (TradeClosed(Custom), TradeClosed(SellersClaim), &[buyer]),
            (TradeClosed(Custom), TradeClosed(Penalty), &[buyer, seller]),
            (
                TradeClosed(Cooperative),
                TradeClosed(Penalty),
                &[buyer, seller],
            ),
        ];
        for (from, to, roles) in edges {
            assert_eq!(from.partial_cmp(&to), Some(Ordering::Less), "{from} < {to}");
            assert_eq!(
                from.precedes_for_buyer(to),
                roles.contains(&buyer),
                "buyer {from} -> {to}"
            );
            assert_eq!(
                from.precedes_for_seller(to),
                roles.contains(&seller),
                "seller {from} -> {to}"
            );
        }
        for from in TradeState::VALUES {
            for to in TradeState::VALUES {
                if matches!(from, TradeClosed(_)) && !matches!(to, TradeClosed(_)) {
                    assert!(!from.precedes(to), "{from} -> {to} reopens the trade");
                }
            }
        }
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

    #[test]
    fn a_trader_in_its_own_warning_state_never_reaches_a_state_that_releases_its_key_share() {
        // INV-0002-13, the converse of INV-0001-21 (a): once a trader decided to post its
        // Warning Tx, no move of the order, nor the ConflictingWarning jump, leads to a state in
        // which its key share for the peer's payout is handed out (`SellerReadyToRelease` and the
        // cooperative close, the access set of `my_private_key_share_for_peer_output`) or to the
        // forced close. Else the peer would take the escrow of that Warning Tx with a Penalty.
        use ClosureType::{Cooperative, Forced};
        use TradeState::{BuyersWarning, SellerReadyToRelease, SellersWarning, TradeClosed};
        type Precedes = fn(TradeState, TradeState) -> bool;
        let releasing = [
            SellerReadyToRelease,
            TradeClosed(Cooperative),
            TradeClosed(Forced),
        ];
        let roles: [(bool, TradeState, Precedes); 2] = [
            (true, BuyersWarning, TradeState::precedes_for_buyer),
            (false, SellersWarning, TradeState::precedes_for_seller),
        ];
        for (am_buyer, own_warning, precedes) in roles {
            let reached = reachable_with_jump(own_warning, precedes, am_buyer);
            for state in TradeState::VALUES {
                if releasing.contains(&state) {
                    assert!(
                        !reached.contains(&state),
                        "buyer: {am_buyer}, {own_warning} reaches {state}: {reached:?}"
                    );
                }
            }
            assert!(reached.len() > 1, "the own Warning state has its closures");
        }
    }

    /// The states of one role in which a confirmed peer Warning Tx needs an answer.
    struct ResponseCase {
        role: &'static str,
        am_buyer: bool,
        precedes: fn(TradeState, TradeState) -> bool,
        /// The trader lacks the full key of the peer's escrow, and the deposit payouts may be
        /// unspent.
        lacking_key: &'static [TradeState],
        holding_key: &'static [TradeState],
        redirect: TradeState,
        penalty: TradeState,
    }

    /// The cases of INV-0001-21 (b) and (d) that the daemon cannot take, which would keep the
    /// chain watcher from answering a peer's Warning Tx (`chain_watch::ANSWERS_PEER_WARNINGS`,
    /// pinned by the test below). ADR-0004 closed most with edges of the order and the last two
    /// with the `ConflictingWarning` jump, which the chain driver takes.
    const KNOWN_GAPS: [&str; 0] = [];

    /// The cases that only the `ConflictingWarning` jump closes: the order alone has no edge.
    const CLOSED_BY_THE_JUMP: [&str; 2] = [
        "buyer from BuyersWarning to TradeClosed(BuyersRedirect)",
        "seller from SellersWarning to TradeClosed(SellersRedirect)",
    ];

    #[test]
    fn a_confirmed_peer_warning_is_answered_from_every_state_but_the_known_gaps() {
        // INV-0001-21 (b, d): without the peer's key the trader reaches its Redirect closure,
        // with it its Penalty closure.
        use ClosureType::{BuyersRedirect, Cooperative, Custom, Forced, Penalty, SellersRedirect};
        use TradeState::{
            BuyerReadyToRelease, BuyersWarning, CustomPayoutSigned, Deposit, SellerReadyToRelease,
            SellersWarning, TradeClosed,
        };
        let cases = [
            ResponseCase {
                role: "buyer",
                am_buyer: true,
                precedes: TradeState::precedes_for_buyer,
                lacking_key: &[
                    Deposit,
                    BuyerReadyToRelease,
                    CustomPayoutSigned,
                    BuyersWarning,
                    SellersWarning,
                    TradeClosed(Custom),
                ],
                holding_key: &[
                    SellersWarning,
                    TradeClosed(Cooperative),
                    TradeClosed(Forced),
                ],
                redirect: TradeClosed(BuyersRedirect),
                penalty: TradeClosed(Penalty),
            },
            ResponseCase {
                role: "seller",
                am_buyer: false,
                precedes: TradeState::precedes_for_seller,
                lacking_key: &[
                    Deposit,
                    BuyerReadyToRelease,
                    SellerReadyToRelease,
                    CustomPayoutSigned,
                    BuyersWarning,
                    SellersWarning,
                    TradeClosed(Forced),
                    TradeClosed(Custom),
                ],
                holding_key: &[BuyersWarning, TradeClosed(Cooperative)],
                redirect: TradeClosed(SellersRedirect),
                penalty: TradeClosed(Penalty),
            },
        ];
        let gaps = |reach: &dyn Fn(TradeState, &ResponseCase) -> Vec<TradeState>| {
            let mut gaps: Vec<String> = vec![];
            for case in &cases {
                for (states, target) in [
                    (case.lacking_key, case.redirect),
                    (case.holding_key, case.penalty),
                ] {
                    for &from in states {
                        if !reach(from, case).contains(&target) {
                            gaps.push(format!("{} from {from} to {target}", case.role));
                        }
                    }
                }
            }
            gaps
        };
        assert_eq!(
            gaps(&|from, case| reachable(from, case.precedes)),
            CLOSED_BY_THE_JUMP,
            "INV-0001-21 (b)(d): the order alone gained or lost an edge; update ADR-0004"
        );
        assert_eq!(
            gaps(&|from, case| reachable_with_jump(from, case.precedes, case.am_buyer)),
            KNOWN_GAPS,
            "the ConflictingWarning jump, which the daemon takes, closes every other gap"
        );
    }

    #[test]
    fn peer_warnings_are_answered_only_once_no_gap_is_known() {
        // Both ways: a gap that opens again (an edge removed, or the jump no longer taken) must
        // stop the daemon from answering in the same commit.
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
