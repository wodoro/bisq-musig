//! Fee rates and fee arithmetic of a trade (ADR-0003): bounds, the range negotiation between the
//! peers, budgets, the CPFP child fee, the Redirect reserve and the bump target. Pure integer
//! functions: lower bounds round down, upper bounds and fees round up, comparisons are inclusive.
//! Every constant is a proposal that needs maintainer ratification (ADR-0003 Open point 1).

use std::time::Duration;

use bdk_wallet::bitcoin::{Amount, FeeRate, Network, Weight};
use thiserror::Error;

use crate::timelocks;

/// No tx built or signed for a trade pays less: 1 sat/vB, at or above the default static relay
/// minimum of the pinned Bitcoin Core version (INV-0003-16).
pub const FEE_RATE_FLOOR: FeeRate = FeeRate::from_sat_per_kwu(250);
/// No higher rate is accepted or used: 1,000 sat/vB, the sanity range of bisq2 (bisq2
/// b02a552d62); it also catches unit errors such as sat/vB passed as sat/kvB.
pub const FEE_RATE_CAP: FeeRate = FeeRate::from_sat_per_kwu(250_000);
/// `F_w + max(F_r, F_c)` is at most this share, in basis points, of the trade's two payouts.
pub const PRESIGNED_FEE_BUDGET_BPS: u64 = 500;
/// The fee of the own half-deposit PSBT is at most this share of the trade's two payouts.
pub const DEPOSIT_FEE_BUDGET_BPS: u64 = 500;
/// The deposit rate is the estimate plus 20 percent (stejbac, bisq2 f79f3d8dfe).
pub const DEPOSIT_FEE_MARGIN_PERMILLE: u64 = 1200;
/// The own range around an estimate `e` is `[e x 800 / 1000, e x 1500 / 1000]`: asymmetric, as a
/// rate too low leans on CPFP while one too high only costs fees.
pub const FEE_TOLERANCE_LOW_PERMILLE: u64 = 800;
pub const FEE_TOLERANCE_HIGH_PERMILLE: u64 = 1500;
/// An estimate older than this is not fresh.
pub const FEE_ESTIMATE_MAX_AGE: Duration = Duration::from_mins(30);
/// In the urgent window the bump target grows by this factor per bump interval.
pub const BUMP_FACTOR_PERMILLE: u64 = 1500;
/// The fee of a tx plus its child, or of a re-signed tx, is at most this share of what it spends.
pub const BUMP_SPEND_CAP_BPS: u64 = 2500;
/// The Redirect reserve is sized at `min(cap, max(RESERVE_MIN_FEE_RATE, 4 x prepared rate))`.
pub const RESERVE_FEE_RATE_MULTIPLIER: u64 = 4;
pub const RESERVE_MIN_FEE_RATE: FeeRate = FeeRate::from_sat_per_kwu(12_500);
/// A signed CPFP child with two P2TR key-path inputs and one P2TR output: non-witness bytes 135
/// (version 4, input count 1, 2 x 41, output count 1, 43, lock time 4), witness 2 + 2 x 66.
pub const CPFP_CHILD_WEIGHT: Weight = Weight::from_wu(674);
/// What one more P2TR key-path input adds to a child: 4 x 41 + 66.
pub const P2TR_KEY_SPEND_INPUT_WEIGHT: Weight = Weight::from_wu(230);
/// What one P2TR output adds to a tx: 4 x 43.
pub const P2TR_OUTPUT_WEIGHT: Weight = Weight::from_wu(172);
/// The signed weight of a Redirect Tx without receivers: one input, the anchor, the base. The
/// one that `transaction`'s tests check against signed Redirect Txs.
pub const REDIRECT_TX_BASE_WEIGHT: Weight = crate::transaction::SIGNED_REDIRECT_TX_BASE_WEIGHT;
/// The most receivers whose Redirect Tx stays within the TRUC weight limit, `floor((40,000 - 444)
/// / 172)` (ADR-0007 D6): the largest receiver bound a trade's reserve is sized for.
pub const MAX_REDIRECT_RECEIVERS: u32 = 229;

/// How often and how hard an unconfirmed tx is bumped (ADR-0003 D4 (d)).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BumpPolicy {
    /// At most one bump of a tx per this many blocks.
    pub interval_blocks: u32,
    /// Blocks before a deadline in which the target grows blindly.
    pub urgent_window_blocks: u32,
}

pub const MAINNET_BUMP_POLICY: BumpPolicy = BumpPolicy {
    interval_blocks: 6,
    urgent_window_blocks: 72,
};
pub const REGTEST_BUMP_POLICY: BumpPolicy = BumpPolicy {
    interval_blocks: 1,
    urgent_window_blocks: 1,
};

/// The bump policy of `network`, mainnet values on every public network as for the locks.
#[deny(clippy::wildcard_enum_match_arm)]
pub const fn bump_policy(network: Network) -> BumpPolicy {
    match network {
        Network::Bitcoin | Network::Testnet | Network::Testnet4 | Network::Signet => {
            MAINNET_BUMP_POLICY
        }
        Network::Regtest => REGTEST_BUMP_POLICY,
    }
}

/// The urgent phase starts no earlier than the margins it has to fit in (ADR-0003 Constants,
/// INV-0003-09): `URGENT_WINDOW_BLOCKS <= min(swap_margin, response_margin)`.
const fn urgent_window_fits(network: Network) -> bool {
    let timing = timelocks::profile(network).timing;
    let window = bump_policy(network).urgent_window_blocks;
    window <= timing.swap_margin as u32 && window <= timing.response_margin as u32
}

const _: () = {
    let mut i = 0;
    while i < timelocks::NETWORKS.len() {
        assert!(urgent_window_fits(timelocks::NETWORKS[i]));
        i += 1;
    }
};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FeeError {
    #[error("fee rate {0} is outside the floor and the cap")]
    OutOfBounds(FeeRate),
    #[error("malformed fee rate range: {0}")]
    MalformedRange(&'static str),
    #[error("fee rate {0} is outside the own acceptable range")]
    OutsideOwnRange(FeeRate),
    #[error("fee rate {0} is outside the range that was sent")]
    OutsideSentRange(FeeRate),
    #[error("fees of {fee} exceed the budget of {budget}")]
    BudgetExceeded { fee: Amount, budget: Amount },
    #[error("fee arithmetic overflow")]
    Overflow,
}

type Result<T, E = FeeError> = std::result::Result<T, E>;

/// Refuses a rate outside [`FEE_RATE_FLOOR`], [`FEE_RATE_CAP`]. Every rate that enters the
/// daemon goes through this before anything depends on it (ADR-0003 D2, INV-0003-01).
pub fn check_fee_rate(fee_rate: FeeRate) -> Result<FeeRate> {
    if (FEE_RATE_FLOOR..=FEE_RATE_CAP).contains(&fee_rate) {
        Ok(fee_rate)
    } else {
        Err(FeeError::OutOfBounds(fee_rate))
    }
}

/// `rate`, clamped to `[FEE_RATE_FLOOR, FEE_RATE_CAP]`.
pub fn clamp_to_bounds(fee_rate: FeeRate) -> FeeRate {
    fee_rate.clamp(FEE_RATE_FLOOR, FEE_RATE_CAP)
}

/// `fee_rate x numerator / denominator`, rounded down or up.
fn scaled(fee_rate: FeeRate, numerator: u64, denominator: u64, round_up: bool) -> FeeRate {
    let product = u128::from(fee_rate.to_sat_per_kwu()) * u128::from(numerator);
    let denominator = u128::from(denominator);
    let quotient = if round_up {
        product.div_ceil(denominator)
    } else {
        product / denominator
    };
    FeeRate::from_sat_per_kwu(u64::try_from(quotient).unwrap_or(u64::MAX))
}

/// An inclusive range of fee rates, as the taker sends one per tx kind (ADR-0003 D2). Built
/// outside this module only through [`Self::new`], which refuses a malformed range.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FeeRateRange {
    min: FeeRate,
    max: FeeRate,
}

impl FeeRateRange {
    /// The range `[min, max]`, refused as [`Self::check`] refuses one.
    pub fn new(min: FeeRate, max: FeeRate) -> Result<Self> {
        let range = Self { min, max };
        range.check()?;
        Ok(range)
    }

    /// A range read back from a trade's own store: well formed, but not checked against the
    /// floor and the cap of this release, which may have moved since the trade agreed it. Each
    /// rate a step takes is checked against them on its own.
    pub fn stored(min: FeeRate, max: FeeRate) -> Result<Self> {
        if min > max {
            Err(FeeError::MalformedRange("min above max"))
        } else {
            Ok(Self { min, max })
        }
    }

    pub const fn min(&self) -> FeeRate {
        self.min
    }

    pub const fn max(&self) -> FeeRate {
        self.max
    }

    pub fn contains(&self, fee_rate: FeeRate) -> bool {
        (self.min..=self.max).contains(&fee_rate)
    }

    /// Refuses a range received from the peer that no honest client sends.
    pub fn check(&self) -> Result<()> {
        if self.min > self.max {
            Err(FeeError::MalformedRange("min above max"))
        } else if self.min < FEE_RATE_FLOOR {
            Err(FeeError::MalformedRange("min below the floor"))
        } else if self.max > FEE_RATE_CAP {
            Err(FeeError::MalformedRange("max above the cap"))
        } else {
            Ok(())
        }
    }

    /// `fee_rate` clamped into the range. Never panics, unlike `Ord::clamp` on a range whose
    /// minimum is above its maximum.
    pub fn clamp(&self, fee_rate: FeeRate) -> FeeRate {
        fee_rate.max(self.min).min(self.max)
    }
}

/// The own acceptable range around `estimate`: `[floor(e x 800/1000), ceil(e x 1500/1000)]`, each
/// end clamped to `[FEE_RATE_FLOOR, min(FEE_RATE_CAP, user_max)]` (ADR-0003 Constants, D1, D2).
pub fn own_range(estimate: FeeRate, user_max: Option<FeeRate>) -> FeeRateRange {
    let upper = user_max
        .map_or(FEE_RATE_CAP, |m| m.min(FEE_RATE_CAP))
        .max(FEE_RATE_FLOOR);
    let bound = |rate: FeeRate| rate.clamp(FEE_RATE_FLOOR, upper);
    FeeRateRange {
        min: bound(scaled(estimate, FEE_TOLERANCE_LOW_PERMILLE, 1000, false)),
        max: bound(scaled(estimate, FEE_TOLERANCE_HIGH_PERMILLE, 1000, true)),
    }
}

/// The deposit estimate of a prepared-tx estimate: `min(cap, ceil(e x 1200 / 1000))`.
pub fn deposit_estimate(estimate: FeeRate) -> FeeRate {
    scaled(estimate, DEPOSIT_FEE_MARGIN_PERMILLE, 1000, true).min(FEE_RATE_CAP)
}

/// The maker's answer to the taker's range for one tx kind: `clamp(e_m, range)`, accepted only if
/// it also lies in the maker's own range around its estimate `e_m`; a malformed range is refused
/// first (ADR-0003 D2).
pub fn accept_peer_range(
    peer_range: &FeeRateRange,
    own_estimate: FeeRate,
    user_max: Option<FeeRate>,
) -> Result<FeeRate> {
    peer_range.check()?;
    let rate = peer_range.clamp(own_estimate);
    if own_range(own_estimate, user_max).contains(rate) {
        Ok(rate)
    } else {
        Err(FeeError::OutsideOwnRange(rate))
    }
}

/// The taker's check of the rate the maker accepted: it must lie in the range the taker sent.
pub fn check_accepted_rate(rate: FeeRate, sent_range: &FeeRateRange) -> Result<FeeRate> {
    if sent_range.contains(rate) {
        Ok(rate)
    } else {
        Err(FeeError::OutsideSentRange(rate))
    }
}

/// The fee of `weight` at `fee_rate`, rounded up to the next satoshi.
pub fn fee_at(fee_rate: FeeRate, weight: Weight) -> Result<Amount> {
    fee_rate.fee_wu(weight).ok_or(FeeError::Overflow)
}

/// Fails unless `fee x 10,000 <= budget_bps x total`, so that it passes at equality.
pub fn check_budget(fee: Amount, total: Amount, budget_bps: u64) -> Result<()> {
    let fee_bps = u128::from(fee.to_sat()) * 10_000;
    let budget = u128::from(total.to_sat()) * u128::from(budget_bps);
    if fee_bps <= budget {
        Ok(())
    } else {
        Err(FeeError::BudgetExceeded {
            fee,
            budget: Amount::from_sat(u64::try_from(budget / 10_000).unwrap_or(u64::MAX)),
        })
    }
}

/// The fee a CPFP child pays (ADR-0003 D4 (b)): enough to lift the package of `parent_weight`,
/// which pays `parent_fee`, and the child to `target`, and never less than the floor for the
/// child alone. The sizes are vbytes rounded up per tx, as a node checks a package against its
/// minimum; the ADR's formula on weight units can fall a vbyte's fee short of it.
pub fn cpfp_child_fee(
    target: FeeRate,
    parent_weight: Weight,
    parent_fee: Amount,
    child_weight: Weight,
) -> Result<Amount> {
    let child_vsize = child_weight.to_vbytes_ceil();
    let package_vsize = parent_weight
        .to_vbytes_ceil()
        .checked_add(child_vsize)
        .ok_or(FeeError::Overflow)?;
    let package_fee = target.fee_vb(package_vsize).ok_or(FeeError::Overflow)?;
    let child_floor = FEE_RATE_FLOOR
        .fee_vb(child_vsize)
        .ok_or(FeeError::Overflow)?;
    Ok(package_fee
        .checked_sub(parent_fee)
        .unwrap_or(Amount::ZERO)
        .max(child_floor))
}

/// The rate at which the Redirect reserve is sized: `min(cap, max(RESERVE_MIN_FEE_RATE, 4 x
/// prepared rate))` (ADR-0003 D4 (e)).
pub fn reserve_fee_rate(prepared_rate: FeeRate) -> FeeRate {
    scaled(prepared_rate, RESERVE_FEE_RATE_MULTIPLIER, 1, false)
        .max(RESERVE_MIN_FEE_RATE)
        .min(FEE_RATE_CAP)
}

/// The value of a trader's Redirect reserve, for at most `receiver_bound` receivers: enough for a
/// child that lifts the largest Redirect Tx to [`reserve_fee_rate`] on its own (ADR-0003 D4 (e)).
pub fn reserve_amount(prepared_rate: FeeRate, receiver_bound: u32) -> Result<Amount> {
    let redirect_weight = P2TR_OUTPUT_WEIGHT
        .checked_mul(u64::from(receiver_bound))
        .and_then(|w| w.checked_add(REDIRECT_TX_BASE_WEIGHT))
        .ok_or(FeeError::Overflow)?;
    let weight = redirect_weight
        .checked_add(CPFP_CHILD_WEIGHT)
        .ok_or(FeeError::Overflow)?;
    fee_at(reserve_fee_rate(prepared_rate), weight)
}

/// What the bump target of an unconfirmed tx depends on (ADR-0003 D4 (d)). Block height is the
/// only clock.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BumpInput {
    /// The rate the tx was presigned at (or first built at, for a re-signed one).
    pub presigned: FeeRate,
    /// The fresh estimate, else the last known one.
    pub estimate: Option<FeeRate>,
    /// The backend's relay floor, a lower bound and never an estimate.
    pub relay_floor: Option<FeeRate>,
    /// The target of the last bump, persisted, so a restart never starts lower.
    pub previous_target: Option<FeeRate>,
    /// Blocks left before the tx's deadline; `None` for a tx without one, which never turns
    /// urgent (Warning Tx, claims, Custom Payout Tx).
    pub blocks_to_deadline: Option<u32>,
    /// Blocks since the last bump, or since the first broadcast.
    pub blocks_since_bump: u32,
}

/// The target rate of a tx at this block: `max(presigned, floor, relay floor, estimate, previous
/// target)`, grown by [`BUMP_FACTOR_PERMILLE`] per interval in the urgent window, and at most
/// [`FEE_RATE_CAP`]. It never decreases (INV-0003-09).
pub fn bump_target(policy: BumpPolicy, input: &BumpInput) -> FeeRate {
    let mut target = [input.estimate, input.relay_floor, input.previous_target]
        .into_iter()
        .flatten()
        .fold(input.presigned.max(FEE_RATE_FLOOR), FeeRate::max);
    let urgent = input
        .blocks_to_deadline
        .is_some_and(|left| left <= policy.urgent_window_blocks);
    if let (true, Some(previous)) = (urgent, input.previous_target)
        && input.blocks_since_bump >= policy.interval_blocks
    {
        target = target.max(scaled(previous, BUMP_FACTOR_PERMILLE, 1000, true));
    }
    target.min(FEE_RATE_CAP)
}

/// Whether to bump a tx that pays `paid` now towards `target`: only when it pays less than the
/// target or the backend refused it for its fee, and at most once per interval (D4 (d)).
/// `blocks_since_bump` is `None` for a tx never bumped, which is bumped at once: a tx refused at
/// its first broadcast does not wait for an interval that has not started.
pub fn should_bump(
    policy: BumpPolicy,
    paid: FeeRate,
    target: FeeRate,
    fee_rejected: bool,
    blocks_since_bump: Option<u32>,
) -> bool {
    (paid < target || fee_rejected)
        && blocks_since_bump.is_none_or(|blocks| blocks >= policy.interval_blocks)
}

/// The most a tx and its child, or a re-signed tx, may pay in fees: [`BUMP_SPEND_CAP_BPS`] of
/// the value the tx spends, rounded down.
pub fn bump_spend_cap(value_spent: Amount) -> Amount {
    let cap = u128::from(value_spent.to_sat()) * u128::from(BUMP_SPEND_CAP_BPS) / 10_000;
    Amount::from_sat(u64::try_from(cap).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn kwu(sat: u64) -> FeeRate {
        FeeRate::from_sat_per_kwu(sat)
    }

    #[test]
    fn rates_outside_the_floor_and_the_cap_are_refused_and_the_bounds_accepted() {
        // INV-0003-01 for the shared check.
        assert_eq!(check_fee_rate(kwu(250)), Ok(kwu(250)));
        assert_eq!(check_fee_rate(kwu(250_000)), Ok(kwu(250_000)));
        assert_eq!(
            check_fee_rate(kwu(249)),
            Err(FeeError::OutOfBounds(kwu(249)))
        );
        assert_eq!(
            check_fee_rate(kwu(250_001)),
            Err(FeeError::OutOfBounds(kwu(250_001)))
        );
        assert_eq!(clamp_to_bounds(kwu(1)), FEE_RATE_FLOOR);
        assert_eq!(clamp_to_bounds(kwu(u64::MAX)), FEE_RATE_CAP);
    }

    #[test]
    fn the_own_range_rounds_outwards_and_stays_within_the_bounds_and_the_user_maximum() {
        // INV-0003-03, Rust half: the range formula.
        assert_eq!(
            own_range(kwu(2_501), None),
            FeeRateRange {
                min: kwu(2_000),
                max: kwu(3_752)
            }
        );
        // An estimate at the cap, and one below the floor.
        assert_eq!(own_range(FEE_RATE_CAP, None).max, FEE_RATE_CAP);
        assert_eq!(own_range(kwu(100), None).min, FEE_RATE_FLOOR);
        // A user maximum below the estimate caps both ends.
        let capped = own_range(kwu(10_000), Some(kwu(5_000)));
        assert_eq!(
            capped,
            FeeRateRange {
                min: kwu(5_000),
                max: kwu(5_000)
            }
        );
        // A user maximum below the floor cannot push the range below it.
        assert_eq!(own_range(kwu(1_000), Some(kwu(10))).max, FEE_RATE_FLOOR);
        assert_eq!(deposit_estimate(kwu(2_501)), kwu(3_002));
        assert_eq!(deposit_estimate(FEE_RATE_CAP), FEE_RATE_CAP);
    }

    #[test]
    fn the_maker_accepts_a_rate_inside_both_ranges_and_refuses_one_outside() {
        // INV-0003-03 cases: e_m = 2 x e_t is refused, e_m = 1.3 x e_t accepted at e_m.
        let e_t = kwu(10_000);
        let taker_range = own_range(e_t, None);
        assert_eq!(
            taker_range,
            FeeRateRange {
                min: kwu(8_000),
                max: kwu(15_000)
            }
        );
        assert_eq!(
            accept_peer_range(&taker_range, kwu(13_000), None),
            Ok(kwu(13_000))
        );
        // 2 x e_t: the clamp gives 15,000, below the maker's own minimum of 16,000.
        assert_eq!(
            accept_peer_range(&taker_range, kwu(20_000), None),
            Err(FeeError::OutsideOwnRange(kwu(15_000)))
        );
        // At the range's ends.
        assert_eq!(
            accept_peer_range(&taker_range, kwu(15_000), None),
            Ok(kwu(15_000))
        );
        assert_eq!(
            accept_peer_range(&taker_range, kwu(8_000), None),
            Ok(kwu(8_000))
        );
        // Below the range, the clamp lands on its minimum, which the maker's own range takes.
        assert_eq!(
            accept_peer_range(&taker_range, kwu(7_000), None),
            Ok(kwu(8_000))
        );
        // A maker whose user maximum is below the taker's minimum refuses.
        assert_eq!(
            accept_peer_range(&taker_range, kwu(10_000), Some(kwu(7_999))),
            Err(FeeError::OutsideOwnRange(kwu(10_000)))
        );
    }

    #[test]
    fn a_malformed_range_from_the_peer_is_refused_before_any_clamp() {
        let estimate = kwu(10_000);
        for (range, why) in [
            (
                FeeRateRange {
                    min: kwu(9_000),
                    max: kwu(8_000),
                },
                "min above max",
            ),
            (
                FeeRateRange {
                    min: kwu(249),
                    max: kwu(8_000),
                },
                "min below the floor",
            ),
            (
                FeeRateRange {
                    min: kwu(9_000),
                    max: kwu(250_001),
                },
                "max above the cap",
            ),
        ] {
            assert_eq!(
                accept_peer_range(&range, estimate, None),
                Err(FeeError::MalformedRange(why))
            );
        }
        let bounds = FeeRateRange {
            min: FEE_RATE_FLOOR,
            max: FEE_RATE_CAP,
        };
        assert_eq!(bounds.check(), Ok(()), "the widest well-formed range");
        assert_eq!(FeeRateRange::new(FEE_RATE_FLOOR, FEE_RATE_CAP), Ok(bounds));
        assert_eq!(
            FeeRateRange::new(kwu(9_000), kwu(8_000)),
            Err(FeeError::MalformedRange("min above max"))
        );
        // A malformed range clamps without a panic.
        let inverted = FeeRateRange {
            min: kwu(9_000),
            max: kwu(8_000),
        };
        assert_eq!(inverted.clamp(estimate), kwu(8_000));
    }

    #[test]
    fn the_taker_takes_only_a_rate_inside_the_range_it_sent() {
        let sent = FeeRateRange {
            min: kwu(8_000),
            max: kwu(15_000),
        };
        for rate in [kwu(8_000), kwu(15_000), kwu(10_000)] {
            assert_eq!(check_accepted_rate(rate, &sent), Ok(rate));
        }
        for rate in [kwu(7_999), kwu(15_001)] {
            assert_eq!(
                check_accepted_rate(rate, &sent),
                Err(FeeError::OutsideSentRange(rate))
            );
        }
    }

    #[test]
    fn a_budget_passes_at_equality_and_fails_one_satoshi_above() {
        // INV-0003-05 for the shared check: 5 percent of 1,000,000 sat.
        let total = Amount::from_sat(1_000_000);
        assert_eq!(check_budget(Amount::from_sat(50_000), total, 500), Ok(()));
        assert!(matches!(
            check_budget(Amount::from_sat(50_001), total, 500),
            Err(FeeError::BudgetExceeded { .. })
        ));
    }

    #[test]
    fn a_cpfp_child_lifts_its_package_to_the_target_and_pays_the_floor_itself() {
        // INV-0003-02 for the child formula, on the vsizes a node checks a package with: each tx
        // rounded up to whole vbytes, here 212 and 169 vB.
        let (parent, child) = (Weight::from_wu(846), CPFP_CHILD_WEIGHT);
        let package_vsize = parent.to_vbytes_ceil() + child.to_vbytes_ceil();
        for target in [FEE_RATE_FLOOR, kwu(2_500), kwu(12_345), FEE_RATE_CAP] {
            for parent_fee in [0, 212, 5_000, 1_000_000] {
                let parent_fee = Amount::from_sat(parent_fee);
                let fee = cpfp_child_fee(target, parent, parent_fee, child).unwrap();
                let package = (parent_fee + fee).to_sat() * 1000;
                assert!(
                    package >= target.to_sat_per_kwu() * 4 * package_vsize,
                    "{target} {parent_fee}"
                );
                assert!(fee.to_sat() * 1000 >= FEE_RATE_FLOOR.to_sat_per_kwu() * child.to_wu());
            }
        }
        // 381 vB at 10 sat/vB is 3,810 sat, of which the parent pays 212.
        assert_eq!(
            cpfp_child_fee(kwu(2_500), parent, Amount::from_sat(212), child),
            Ok(Amount::from_sat(3_598))
        );
        // The regtest case: a node minimum of 6 sat/vB asks 2,286 sat of the package, which
        // 1,520 wu at 1,500 sat/kwu (2,280 sat) misses.
        assert_eq!(
            cpfp_child_fee(kwu(1_500), parent, Amount::from_sat(212), child),
            Ok(Amount::from_sat(2_286 - 212))
        );
        // A parent that pays enough already: the child pays its floor share, 169 sat.
        assert_eq!(
            cpfp_child_fee(kwu(2_500), parent, Amount::from_sat(10_000), child),
            Ok(Amount::from_sat(169))
        );
    }

    /// A parent with a witness item of `witness_bytes` and `data` bytes of `OP_RETURN`, so that its
    /// weight takes every value modulo 4.
    fn parent_of(witness_bytes: usize, data: usize) -> bdk_wallet::bitcoin::Transaction {
        use bdk_wallet::bitcoin::hashes::Hash as _;
        use bdk_wallet::bitcoin::transaction::Version;
        use bdk_wallet::bitcoin::{
            OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness, absolute,
        };
        Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::all_zeros(), 0),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::from_slice(&[vec![0; witness_bytes]]),
            }],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new_op_return(
                    <&bdk_wallet::bitcoin::script::PushBytes>::try_from(&[0u8; 80][..data])
                        .expect("at most 80 bytes"),
                ),
            }],
        }
    }

    #[test]
    fn the_wallet_sizes_a_cpfp_child_as_these_rules_do() {
        // The wallet crate cannot depend on this one, so its copies of the floor, the child weight
        // and the child fee are pinned here (the fee formula, `cpfp_child_fee`, sizes by vsizes
        // rounded up per tx and was checked against the regtest node): a change to either side
        // fails this test.
        use wallet::cpfp::{self, CpfpFunding, CpfpRequest};
        assert_eq!(cpfp::CHILD_FEE_RATE_FLOOR, FEE_RATE_FLOOR);
        assert_eq!(cpfp::child_weight(2), CPFP_CHILD_WEIGHT);
        assert_eq!(
            cpfp::child_weight(3) - cpfp::child_weight(2),
            P2TR_KEY_SPEND_INPUT_WEIGHT
        );
        let own_value = Amount::ONE_BTC;
        for witness_bytes in 0..4 {
            for data in [0, 33, 80] {
                let parent = parent_of(witness_bytes, data);
                for target in [FEE_RATE_FLOOR, kwu(2_500), kwu(12_345), FEE_RATE_CAP] {
                    for parent_fee in [0, 1, 212, 5_000, 1_000_000] {
                        let request = CpfpRequest {
                            parent: &parent,
                            own_vout: 0,
                            parent_fee: Amount::from_sat(parent_fee),
                            target,
                            funding: CpfpFunding::WalletCoins,
                            max_package_fee: Amount::MAX,
                            replaces: None,
                        };
                        let (chosen, change, weight) =
                            cpfp::plan_child(&request, own_value, &[], None).unwrap();
                        assert_eq!(chosen, [] as [bdk_wallet::LocalOutput; 0]);
                        assert_eq!(
                            own_value - change,
                            cpfp_child_fee(target, parent.weight(), request.parent_fee, weight)
                                .unwrap(),
                            "{} wu, {target}, {parent_fee} sat",
                            parent.weight()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn an_accepted_peer_rate_lies_in_both_ranges_and_the_bounds() {
        // INV-0003-03 as a property, over a grid of estimates, user maxima and peer ranges.
        let rates = [
            250, 251, 1_000, 2_499, 2_500, 9_999, 10_000, 12_345, 100_000, 249_999, 250_000,
        ];
        let mut ranges: Vec<FeeRateRange> =
            rates.iter().map(|&e| own_range(kwu(e), None)).collect();
        for (i, &min) in rates.iter().enumerate() {
            for &max in &rates[i..] {
                ranges.push(FeeRateRange::new(kwu(min), kwu(max)).unwrap());
            }
        }
        let mut accepted = 0;
        for peer_range in &ranges {
            for &estimate in &[1, 100, 250, 2_500, 10_000, 99_999, 250_000, 1_000_000] {
                for user_max in [None, Some(kwu(250)), Some(kwu(5_000)), Some(FEE_RATE_CAP)] {
                    let estimate = kwu(estimate);
                    if let Ok(rate) = accept_peer_range(peer_range, estimate, user_max) {
                        accepted += 1;
                        assert!(peer_range.contains(rate), "{peer_range:?} {rate}");
                        assert!(own_range(estimate, user_max).contains(rate), "{rate}");
                        assert_eq!(check_fee_rate(rate), Ok(rate));
                        assert_eq!(check_accepted_rate(rate, peer_range), Ok(rate));
                    }
                }
            }
        }
        assert!(
            accepted > 100,
            "the grid accepts often enough to mean something"
        );
    }

    #[test]
    fn the_reserve_covers_a_child_of_the_largest_redirect_at_the_reserve_rate() {
        // ADR-0003 D4 (e) examples at a prepared rate of 10 sat/vB.
        let prepared = kwu(2_500);
        assert_eq!(reserve_fee_rate(prepared), RESERVE_MIN_FEE_RATE);
        assert_eq!(reserve_amount(prepared, 5), Ok(Amount::from_sat(24_725)));
        assert_eq!(reserve_amount(prepared, 20), Ok(Amount::from_sat(56_975)));
        let redirect_weight = |n: u64| REDIRECT_TX_BASE_WEIGHT + P2TR_OUTPUT_WEIGHT * n;
        let max = u64::from(MAX_REDIRECT_RECEIVERS);
        assert!(redirect_weight(max) <= crate::transaction::MAX_TRUC_TX_WEIGHT);
        assert!(redirect_weight(max + 1) > crate::transaction::MAX_TRUC_TX_WEIGHT);
        // Above the minimum the rate is four times the prepared rate, and never above the cap.
        assert_eq!(reserve_fee_rate(kwu(5_000)), kwu(20_000));
        assert_eq!(reserve_fee_rate(kwu(200_000)), FEE_RATE_CAP);
    }

    #[test]
    fn the_reserve_over_every_bound_and_rates_on_both_sides_of_its_minimum() {
        // INV-0003-10, as a table: n up to the ADR-0007 cap, prepared rates below, at and above
        // the 4x minimum and at the cap. R is the reserve rate on the largest Redirect Tx and its
        // child, rounded up, computed here on its own, never overflows, and grows with both.
        let bounds = [1, 5, 20, MAX_REDIRECT_RECEIVERS];
        let prepared = [
            250,
            2_500,
            3_125,
            5_000,
            62_500,
            FEE_RATE_CAP.to_sat_per_kwu(),
        ];
        let mut by_rate = vec![Amount::ZERO; bounds.len()];
        for sat_per_kwu in prepared {
            let rate = (sat_per_kwu * 4).clamp(12_500, 250_000);
            assert_eq!(reserve_fee_rate(kwu(sat_per_kwu)), kwu(rate));
            let mut by_bound = Amount::ZERO;
            for (i, n) in bounds.into_iter().enumerate() {
                let weight = REDIRECT_TX_BASE_WEIGHT.to_wu()
                    + 172 * u64::from(n)
                    + CPFP_CHILD_WEIGHT.to_wu();
                let reserve = reserve_amount(kwu(sat_per_kwu), n).expect("no overflow");
                assert_eq!(
                    reserve,
                    Amount::from_sat((rate * weight).div_ceil(1_000)),
                    "n = {n} at {sat_per_kwu} sat/kwu"
                );
                assert!(reserve > by_bound && reserve >= by_rate[i]);
                by_bound = reserve;
                by_rate[i] = reserve;
            }
        }
        // The largest R of all: the cap rate on 229 receivers.
        assert_eq!(by_rate[3], Amount::from_sat(10_126_500));
    }

    fn input(previous: Option<u64>, to_deadline: Option<u32>, since_bump: u32) -> BumpInput {
        BumpInput {
            presigned: kwu(1_000),
            estimate: Some(kwu(2_000)),
            relay_floor: Some(kwu(1_500)),
            previous_target: previous.map(kwu),
            blocks_to_deadline: to_deadline,
            blocks_since_bump: since_bump,
        }
    }

    #[test]
    fn the_bump_target_follows_the_market_outside_the_urgent_window() {
        // INV-0003-09: never below max(floor, presigned, relay floor), never decreasing, and in a
        // flat market no bump follows the first broadcast.
        let policy = MAINNET_BUMP_POLICY;
        assert_eq!(bump_target(policy, &input(None, None, 0)), kwu(2_000));
        assert_eq!(
            bump_target(policy, &input(Some(3_000), None, 100)),
            kwu(3_000)
        );
        assert_eq!(
            bump_target(policy, &input(Some(3_000), Some(73), 100)),
            kwu(3_000)
        );
        let low = BumpInput {
            estimate: None,
            relay_floor: None,
            presigned: kwu(100),
            ..input(None, None, 0)
        };
        assert_eq!(bump_target(policy, &low), FEE_RATE_FLOOR);
        let target = bump_target(policy, &input(None, None, 0));
        assert!(
            !should_bump(policy, target, target, false, Some(100)),
            "flat market"
        );
        assert!(should_bump(policy, kwu(1_000), target, false, Some(6)));
        assert!(
            !should_bump(policy, kwu(1_000), target, false, Some(5)),
            "one bump per interval"
        );
        assert!(
            should_bump(policy, target, target, true, Some(6)),
            "a fee rejection"
        );
        // A tx refused at its first broadcast is bumped at once, not an interval later.
        assert!(should_bump(policy, target, target, true, None));
        assert!(should_bump(policy, kwu(1_000), target, false, None));
        assert!(!should_bump(policy, target, target, false, None));
    }

    #[test]
    fn the_bump_target_grows_by_the_factor_per_interval_in_the_urgent_window_up_to_the_cap() {
        let policy = MAINNET_BUMP_POLICY;
        assert_eq!(
            bump_target(policy, &input(Some(3_000), Some(72), 6)),
            kwu(4_500)
        );
        assert_eq!(
            bump_target(policy, &input(Some(3_000), Some(0), 6)),
            kwu(4_500)
        );
        // Not before an interval has passed since the last bump.
        assert_eq!(
            bump_target(policy, &input(Some(3_000), Some(10), 5)),
            kwu(3_000)
        );
        assert_eq!(
            bump_target(policy, &input(Some(200_000), Some(1), 6)),
            FEE_RATE_CAP
        );
        // Repeated growth stays at the cap.
        let mut previous = 3_000;
        for _ in 0..40 {
            let target = bump_target(policy, &input(Some(previous), Some(1), 6));
            assert!(target.to_sat_per_kwu() >= previous && target <= FEE_RATE_CAP);
            previous = target.to_sat_per_kwu();
        }
        assert_eq!(previous, FEE_RATE_CAP.to_sat_per_kwu());
        assert_eq!(
            bump_spend_cap(Amount::from_sat(1_000_001)),
            Amount::from_sat(250_000)
        );
    }

    #[test]
    fn the_urgent_window_fits_the_margins_of_every_profile() {
        // INV-0003-09, last case; also asserted at compile time.
        for network in timelocks::NETWORKS {
            assert!(urgent_window_fits(network), "{network}");
        }
    }
}
