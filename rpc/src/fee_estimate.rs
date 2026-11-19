//! The fee estimate of the daemon (ADR-0003 D1): one slot holding the last estimate, clamped to
//! the floor and the cap, fresh for [`FEE_ESTIMATE_MAX_AGE`] from when it was observed. The client
//! pushes its estimate (`SetFeeRateEstimate`), and the latest observation wins. When the slot is
//! not fresh, the daemon asks its source: the Bitcoin Core node it already talks to for
//! `--chain-watch` (a deviation from D1, which has the daemon fetch no fee data; no new network
//! path exists), none on compact block filters, and a fixed value on regtest, where Core has no
//! estimate. A failed or empty answer keeps the last value, which then ages: the estimate is a
//! lower bound on a bump target, never the only input of one, and a new trade needs a fresh one.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bdk_wallet::bitcoin::{FeeRate, Network};
use chain::observe::BoxFuture;
use protocol::fees::{FEE_ESTIMATE_MAX_AGE, FEE_RATE_FLOOR, clamp_to_bounds};
use tokio::time;
use tracing::{debug, warn};

/// The confirmation target asked of an estimator: about an hour, as for the prepared txs.
pub const ESTIMATE_TARGET_BLOCKS: u16 = 6;
/// The estimate on regtest, whose node has no fee market to estimate from: the floor, so that a
/// target there is driven by the node's relay floor, which a test can raise.
pub const REGTEST_FEE_ESTIMATE: FeeRate = FEE_RATE_FLOOR;
/// An estimator that answers later than this is taken as failed. The call to the node itself is
/// not cancelled by it: it runs on until the node's client gives up.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Where the daemon asks for an estimate when the slot is not fresh.
pub trait FeeSource: Send + Sync {
    /// The rate for confirmation within `target_blocks`, or `None` if the source has none.
    fn fetch(&self, target_blocks: u16) -> BoxFuture<'_, Option<FeeRate>>;
}

/// A source that always answers the same rate.
pub struct FixedFeeSource(pub FeeRate);

impl FeeSource for FixedFeeSource {
    fn fetch(&self, _target_blocks: u16) -> BoxFuture<'_, Option<FeeRate>> {
        let rate = self.0;
        Box::pin(async move { Some(rate) })
    }
}

/// A source that never has an estimate: a daemon whose only source is the client's push.
pub struct NoFeeSource;

impl FeeSource for NoFeeSource {
    fn fetch(&self, _target_blocks: u16) -> BoxFuture<'_, Option<FeeRate>> {
        Box::pin(async { None })
    }
}

/// What the slot holds at a time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum FeeEstimate {
    Fresh(FeeRate),
    /// Older than [`FEE_ESTIMATE_MAX_AGE`]: the last known value, which a target uses only as one
    /// lower bound among others.
    Stale(FeeRate),
    Missing,
}

impl FeeEstimate {
    /// The fresh or else the last known rate.
    pub const fn rate(self) -> Option<FeeRate> {
        match self {
            Self::Fresh(rate) | Self::Stale(rate) => Some(rate),
            Self::Missing => None,
        }
    }
}

/// The last estimate, the last instant at which it is fresh (`None` if it never is), and for a
/// pushed one when it was observed, since the Unix epoch.
#[derive(Clone, Copy, Debug)]
struct Slot {
    rate: FeeRate,
    fresh_until: Option<Instant>,
    observed: Option<Duration>,
}

impl Slot {
    fn fresh_at(self, now: Instant) -> Option<FeeRate> {
        self.fresh_until
            .is_some_and(|until| now <= until)
            .then_some(self.rate)
    }
}

/// The estimate slot of the daemon.
pub struct FeeEstimator {
    source: Arc<dyn FeeSource>,
    last: Mutex<Option<Slot>>,
    /// Held across a fetch, so that callers that find the slot old wait for one fetch instead of
    /// each starting their own, and take its result, a miss included: a node that hangs costs the
    /// callers that queue up at once one timeout, not one each.
    fetching: tokio::sync::Mutex<()>,
    /// The fetches that ended, failed or not.
    fetches: AtomicU64,
    fetch_timeout: Duration,
}

impl FeeEstimator {
    pub fn new(source: Arc<dyn FeeSource>) -> Self {
        Self {
            source,
            last: Mutex::new(None),
            fetching: tokio::sync::Mutex::new(()),
            fetches: AtomicU64::new(0),
            fetch_timeout: FETCH_TIMEOUT,
        }
    }

    /// The estimator of `network`: [`REGTEST_FEE_ESTIMATE`] on regtest, `node` elsewhere.
    pub fn for_network(network: Network, node: Arc<dyn FeeSource>) -> Self {
        if network == Network::Regtest {
            Self::new(Arc::new(FixedFeeSource(REGTEST_FEE_ESTIMATE)))
        } else {
            Self::new(node)
        }
    }

    /// The estimator of a daemon with no node to ask: on regtest the fixed estimate, elsewhere
    /// only what the client pushes.
    pub fn without_node(network: Network) -> Self {
        Self::for_network(network, Arc::new(NoFeeSource))
    }

    /// Takes the client's estimate, observed at `observed` since the Unix epoch, while the
    /// daemon's clock reads `wall` and `now` (ADR-0003 D1). It is fresh for what is left of
    /// [`FEE_ESTIMATE_MAX_AGE`], so an old value lands stale, and a time ahead of `wall` counts
    /// as `wall`, never as longer. While the held value is fresh, a push is ignored if it lands
    /// stale, or if it was observed before the held push, such as a retried call that arrives
    /// late: the latest observation wins, the later arrival on a tie. A held observation after
    /// `wall` shows that the clock stepped back, so it orders nothing, and a stale held value
    /// gives way to any push, so pushes are never locked out. A fresh fetched value gives way to a
    /// fresh push, as the client is the source D1 names. The caller checks the rate against the
    /// floor and the cap; it is clamped here as every source's is.
    pub fn push(&self, rate: FeeRate, observed: Duration, wall: Duration, now: Instant) {
        let observed = observed.min(wall);
        let fresh_until = FEE_ESTIMATE_MAX_AGE
            .checked_sub(wall.saturating_sub(observed))
            .and_then(|left| now.checked_add(left));
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let ignored = last
            .filter(|slot| slot.fresh_at(now).is_some())
            .and_then(|held| {
                if fresh_until.is_none() {
                    Some("it is stale and a fresh estimate is held")
                } else if held
                    .observed
                    .is_some_and(|held| held > observed && held <= wall)
                {
                    Some("it was observed before the one held")
                } else {
                    None
                }
            });
        if let Some(why) = ignored {
            debug!(%rate, observed_secs = observed.as_secs(), why, "Fee estimate push ignored.");
            return;
        }
        *last = Some(Slot {
            rate: clamp_to_bounds(rate),
            fresh_until,
            observed: Some(observed),
        });
    }

    /// The estimate at `now`: the stored one while it is fresh, else a new one from the source,
    /// clamped to the bounds. A source that fails or has none leaves the old value, stale, and a
    /// push that lands while the source is asked wins over its answer.
    pub async fn estimate(&self, now: Instant) -> FeeEstimate {
        if let Some(rate) = self.fresh(now) {
            return FeeEstimate::Fresh(rate);
        }
        let fetches_before = self.fetches.load(Ordering::SeqCst);
        let _fetching = self.fetching.lock().await;
        // A fetch that ended while this call waited may have filled the slot.
        if let Some(rate) = self.fresh(now) {
            return FeeEstimate::Fresh(rate);
        }
        let last = *self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if self.fetches.load(Ordering::SeqCst) != fetches_before {
            // It ended with no value: its miss is this call's too, rather than another timeout.
            return last.map_or(FeeEstimate::Missing, |slot| FeeEstimate::Stale(slot.rate));
        }
        let fetched = time::timeout(
            self.fetch_timeout,
            self.source.fetch(ESTIMATE_TARGET_BLOCKS),
        )
        .await
        .ok()
        .flatten();
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        // A push that landed during the fetch is the client's newer value (D1): it stays.
        if let Some(rate) = last.and_then(|slot| slot.fresh_at(now)) {
            return FeeEstimate::Fresh(rate);
        }
        match (fetched, *last) {
            (Some(rate), _) => {
                let rate = clamp_to_bounds(rate);
                *last = Some(Slot {
                    rate,
                    fresh_until: now.checked_add(FEE_ESTIMATE_MAX_AGE),
                    observed: None,
                });
                FeeEstimate::Fresh(rate)
            }
            (None, Some(Slot { rate, .. })) => {
                warn!(%rate, "No new fee estimate: the last one is used, stale.");
                FeeEstimate::Stale(rate)
            }
            (None, None) => FeeEstimate::Missing,
        }
    }

    /// The stored rate, if it is fresh at `now`.
    fn fresh(&self, now: Instant) -> Option<FeeRate> {
        let last = *self.last.lock().unwrap_or_else(PoisonError::into_inner);
        last.and_then(|slot| slot.fresh_at(now))
    }
}

impl Default for FeeEstimator {
    /// An estimator that has only what the client pushes, on regtest too: the fixed regtest
    /// value comes with [`FeeEstimator::without_node`].
    fn default() -> Self {
        Self::new(Arc::new(NoFeeSource))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The daemon's wall clock in these tests, since the Unix epoch.
    const WALL: Duration = Duration::from_hours(500_000);

    /// The observation time of an estimate `age` old at [`WALL`].
    fn ago(age: Duration) -> Duration {
        WALL.saturating_sub(age)
    }

    /// A source whose answer the test sets, 0 for none.
    #[derive(Default)]
    struct Scripted(AtomicU64);

    impl Scripted {
        fn answer(&self, sat_per_kwu: u64) {
            self.0.store(sat_per_kwu, Ordering::SeqCst);
        }
    }

    impl FeeSource for Scripted {
        fn fetch(&self, target_blocks: u16) -> BoxFuture<'_, Option<FeeRate>> {
            assert_eq!(target_blocks, ESTIMATE_TARGET_BLOCKS);
            let rate = self.0.load(Ordering::SeqCst);
            Box::pin(async move { (rate != 0).then(|| FeeRate::from_sat_per_kwu(rate)) })
        }
    }

    fn scripted() -> (Arc<Scripted>, FeeEstimator) {
        let source = Arc::new(Scripted::default());
        (Arc::clone(&source), FeeEstimator::new(source))
    }

    #[tokio::test]
    async fn an_estimate_is_clamped_to_the_floor_and_the_cap() {
        let (source, estimator) = scripted();
        let t0 = Instant::now();
        source.answer(1);
        assert_eq!(
            estimator.estimate(t0).await,
            FeeEstimate::Fresh(FEE_RATE_FLOOR)
        );
        source.answer(10_000_000);
        let later = t0 + FEE_ESTIMATE_MAX_AGE + Duration::from_secs(1);
        assert_eq!(
            estimator.estimate(later).await,
            FeeEstimate::Fresh(protocol::fees::FEE_RATE_CAP)
        );
    }

    #[tokio::test]
    async fn a_fresh_estimate_is_kept_for_its_max_age_and_then_fetched_again() {
        let (source, estimator) = scripted();
        let t0 = Instant::now();
        source.answer(2_500);
        assert_eq!(
            estimator.estimate(t0).await.rate(),
            Some(FeeRate::from_sat_per_kwu(2_500))
        );
        source.answer(5_000);
        assert_eq!(
            estimator.estimate(t0 + FEE_ESTIMATE_MAX_AGE).await,
            FeeEstimate::Fresh(FeeRate::from_sat_per_kwu(2_500)),
            "fresh up to and at its max age"
        );
        assert_eq!(
            estimator
                .estimate(t0 + FEE_ESTIMATE_MAX_AGE + Duration::from_secs(1))
                .await,
            FeeEstimate::Fresh(FeeRate::from_sat_per_kwu(5_000))
        );
    }

    #[tokio::test]
    async fn a_failing_source_leaves_the_last_estimate_stale_or_none() {
        let (source, estimator) = scripted();
        let t0 = Instant::now();
        assert_eq!(estimator.estimate(t0).await, FeeEstimate::Missing);
        assert_eq!(FeeEstimate::Missing.rate(), None);
        source.answer(2_500);
        estimator.estimate(t0).await;
        source.answer(0);
        let later = t0 + FEE_ESTIMATE_MAX_AGE * 3;
        assert_eq!(
            estimator.estimate(later).await,
            FeeEstimate::Stale(FeeRate::from_sat_per_kwu(2_500))
        );
        // A recovering source makes it fresh again.
        source.answer(3_000);
        assert_eq!(
            estimator.estimate(later).await,
            FeeEstimate::Fresh(FeeRate::from_sat_per_kwu(3_000))
        );
    }

    /// A slow source: it answers 2,500 once the test lets it, and counts its calls.
    #[derive(Default)]
    struct Slow {
        calls: AtomicU64,
        release: tokio::sync::Notify,
    }

    impl FeeSource for Arc<Slow> {
        fn fetch(&self, _: u16) -> BoxFuture<'_, Option<FeeRate>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                self.release.notified().await;
                Some(FeeRate::from_sat_per_kwu(2_500))
            })
        }
    }

    #[tokio::test]
    async fn callers_that_find_the_slot_old_share_one_fetch() {
        let source = Arc::new(Slow::default());
        let estimator = FeeEstimator::new(Arc::new(Arc::clone(&source)));
        let now = Instant::now();
        let release = async {
            while source.calls.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
            // Every caller is now in the estimator: the first fetches, the others wait for it.
            for _ in 0..10 {
                tokio::task::yield_now().await;
            }
            source.release.notify_one();
        };
        let (first, second, third, ()) = tokio::join!(
            estimator.estimate(now),
            estimator.estimate(now),
            estimator.estimate(now),
            release
        );
        let fresh = FeeEstimate::Fresh(FeeRate::from_sat_per_kwu(2_500));
        assert_eq!([first, second, third], [fresh; 3]);
        assert_eq!(source.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_push_that_lands_while_the_node_is_asked_is_kept() {
        // ADR-0003 D1: the client is the source, so the node's answer to a fetch that started
        // before the push does not overwrite it.
        let source = Arc::new(Slow::default());
        let estimator = FeeEstimator::new(Arc::new(Arc::clone(&source)));
        let now = Instant::now();
        let pushed = FeeRate::from_sat_per_kwu(3_000);
        let push = async {
            while source.calls.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
            estimator.push(pushed, ago(Duration::ZERO), WALL, now);
            source.release.notify_one();
        };
        let (answered, ()) = tokio::join!(estimator.estimate(now), push);
        assert_eq!(answered, FeeEstimate::Fresh(pushed));
        assert_eq!(estimator.estimate(now).await, FeeEstimate::Fresh(pushed));
        assert_eq!(source.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_source_that_never_answers_fails_once_for_the_callers_that_wait_on_it() {
        // A hung node: the fetch times out, and the callers queued behind it take that miss, the
        // last value stale, instead of each waiting out a timeout of its own.
        #[derive(Default)]
        struct Hangs {
            calls: AtomicU64,
        }
        impl FeeSource for Arc<Hangs> {
            fn fetch(&self, _: u16) -> BoxFuture<'_, Option<FeeRate>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(std::future::pending())
            }
        }
        let timeout = Duration::from_millis(50);
        let source = Arc::new(Hangs::default());
        let mut estimator = FeeEstimator::new(Arc::new(Arc::clone(&source)));
        estimator.fetch_timeout = timeout;
        let now = Instant::now();
        let started = Instant::now();
        let (first, second, third) = tokio::join!(
            estimator.estimate(now),
            estimator.estimate(now),
            estimator.estimate(now)
        );
        assert_eq!([first, second, third], [FeeEstimate::Missing; 3]);
        assert_eq!(source.calls.load(Ordering::SeqCst), 1);
        assert!(started.elapsed() >= timeout, "the fetch was waited for");

        // With a value in the slot, the miss leaves it stale for every waiting caller.
        let rate = FeeRate::from_sat_per_kwu(2_500);
        estimator.push(rate, ago(Duration::ZERO), WALL, now);
        let later = now + FEE_ESTIMATE_MAX_AGE + Duration::from_secs(1);
        let (first, second) = tokio::join!(estimator.estimate(later), estimator.estimate(later));
        assert_eq!([first, second], [FeeEstimate::Stale(rate); 2]);
        assert_eq!(source.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_pushed_estimate_is_fresh_for_what_is_left_of_its_max_age() {
        // ADR-0003 D1: the age counts from when the client observed the estimate.
        let estimator = FeeEstimator::default();
        let t0 = Instant::now();
        let rate = FeeRate::from_sat_per_kwu(2_500);
        assert_eq!(estimator.estimate(t0).await, FeeEstimate::Missing);
        estimator.push(rate, ago(Duration::from_mins(10)), WALL, t0);
        let left = Duration::from_mins(20);
        assert_eq!(FEE_ESTIMATE_MAX_AGE, Duration::from_mins(30));
        assert_eq!(
            estimator.estimate(t0 + left).await,
            FeeEstimate::Fresh(rate)
        );
        assert_eq!(
            estimator.estimate(t0 + left + Duration::from_secs(1)).await,
            FeeEstimate::Stale(rate),
            "a source that has none leaves the push stale"
        );
    }

    #[tokio::test]
    async fn a_pushed_estimate_too_old_lands_stale_and_one_from_the_future_counts_from_now() {
        let estimator = FeeEstimator::default();
        let t0 = Instant::now();
        let rate = FeeRate::from_sat_per_kwu(2_500);
        estimator.push(
            rate,
            ago(FEE_ESTIMATE_MAX_AGE + Duration::from_secs(1)),
            WALL,
            t0,
        );
        assert_eq!(estimator.estimate(t0).await, FeeEstimate::Stale(rate));
        estimator.push(rate, ago(Duration::MAX), WALL, t0);
        assert_eq!(estimator.estimate(t0).await, FeeEstimate::Stale(rate));
        // A clock ahead of ours counts as ours: no more than the max age from now.
        estimator.push(rate, WALL + Duration::from_hours(1), WALL, t0);
        assert_eq!(
            estimator.estimate(t0 + FEE_ESTIMATE_MAX_AGE).await,
            FeeEstimate::Fresh(rate)
        );
        assert_eq!(
            estimator
                .estimate(t0 + FEE_ESTIMATE_MAX_AGE + Duration::from_secs(1))
                .await,
            FeeEstimate::Stale(rate)
        );
    }

    #[tokio::test]
    async fn a_push_replaces_a_fetched_estimate_and_the_latest_observation_wins() {
        let (source, estimator) = scripted();
        let kwu = FeeRate::from_sat_per_kwu;
        let t0 = Instant::now();
        source.answer(4_000);
        assert_eq!(estimator.estimate(t0).await, FeeEstimate::Fresh(kwu(4_000)));
        // A push replaces the node's fresh value, and a push observed later an earlier one,
        // whatever order they arrive in: a retried call that comes late changes nothing.
        estimator.push(kwu(3_000), ago(Duration::from_mins(1)), WALL, t0);
        estimator.push(kwu(2_000), ago(Duration::ZERO), WALL, t0);
        estimator.push(kwu(5_000), ago(Duration::from_mins(2)), WALL, t0);
        assert_eq!(estimator.estimate(t0).await, FeeEstimate::Fresh(kwu(2_000)));
        // Observed at the same time: the later arrival.
        estimator.push(kwu(2_200), ago(Duration::ZERO), WALL, t0);
        assert_eq!(estimator.estimate(t0).await, FeeEstimate::Fresh(kwu(2_200)));
        // Once that push is stale the node is asked again, and a push that lands stale leaves its
        // fresh value: a late or cached old observation must not discard it, or a node that fails
        // the next fetch would leave the daemon with the old push alone.
        let later = t0 + FEE_ESTIMATE_MAX_AGE + Duration::from_secs(1);
        assert_eq!(
            estimator.estimate(later).await,
            FeeEstimate::Fresh(kwu(4_000))
        );
        source.answer(0);
        estimator.push(kwu(3_000), ago(Duration::MAX), WALL, later);
        assert_eq!(
            estimator.estimate(later).await,
            FeeEstimate::Fresh(kwu(4_000))
        );
        // Pushed values are clamped as fetched ones are.
        estimator.push(kwu(1), WALL, WALL, later);
        assert_eq!(
            estimator.estimate(later).await,
            FeeEstimate::Fresh(FEE_RATE_FLOOR)
        );
    }

    #[tokio::test]
    async fn an_older_push_replaces_a_held_one_that_is_stale() {
        // A wall clock stepped back after a push: once the held push is stale, a new push with
        // an earlier observation is taken, or a daemon with no node would stay stale.
        let estimator = FeeEstimator::default();
        let kwu = FeeRate::from_sat_per_kwu;
        let t0 = Instant::now();
        estimator.push(kwu(2_000), WALL, WALL, t0);
        let later = t0 + FEE_ESTIMATE_MAX_AGE + Duration::from_secs(1);
        assert_eq!(
            estimator.estimate(later).await,
            FeeEstimate::Stale(kwu(2_000))
        );
        let stepped_back = ago(Duration::from_hours(1));
        estimator.push(kwu(3_000), stepped_back, stepped_back, later);
        assert_eq!(
            estimator.estimate(later).await,
            FeeEstimate::Fresh(kwu(3_000))
        );
        // A stale push replaces a stale value too: it is the newer of two old ones.
        let much_later = later + FEE_ESTIMATE_MAX_AGE + Duration::from_secs(1);
        estimator.push(kwu(3_500), ago(Duration::from_hours(2)), WALL, much_later);
        assert_eq!(
            estimator.estimate(much_later).await,
            FeeEstimate::Stale(kwu(3_500))
        );
    }

    #[tokio::test]
    async fn a_push_after_the_clock_stepped_back_replaces_a_fresh_one_from_the_daemons_future() {
        // The held push was observed at WALL; the daemon's clock then reads an hour less. Every
        // later push has an earlier observation, and the held one, after `wall`, orders nothing.
        let estimator = FeeEstimator::default();
        let kwu = FeeRate::from_sat_per_kwu;
        let t0 = Instant::now();
        estimator.push(kwu(2_000), WALL, WALL, t0);
        let stepped_back = ago(Duration::from_hours(1));
        let soon = t0 + Duration::from_mins(1);
        estimator.push(kwu(3_000), stepped_back, stepped_back, soon);
        assert_eq!(
            estimator.estimate(soon).await,
            FeeEstimate::Fresh(kwu(3_000))
        );
        // Without a step back, an earlier observation than the held one is still ignored.
        let earlier = ago(Duration::from_hours(1) + Duration::from_secs(1));
        estimator.push(kwu(4_000), earlier, stepped_back, soon);
        assert_eq!(
            estimator.estimate(soon).await,
            FeeEstimate::Fresh(kwu(3_000))
        );
    }

    #[tokio::test]
    async fn a_daemon_without_a_node_has_the_fixed_estimate_on_regtest_and_else_only_pushes() {
        let now = Instant::now();
        assert_eq!(
            FeeEstimator::without_node(Network::Regtest)
                .estimate(now)
                .await,
            FeeEstimate::Fresh(REGTEST_FEE_ESTIMATE)
        );
        let signet = FeeEstimator::without_node(Network::Signet);
        assert_eq!(signet.estimate(now).await, FeeEstimate::Missing);
        let rate = FeeRate::from_sat_per_kwu(1_000);
        signet.push(rate, ago(Duration::ZERO), WALL, now);
        assert_eq!(signet.estimate(now).await, FeeEstimate::Fresh(rate));
        // On regtest a fresh push wins over the fixed value too.
        let regtest = FeeEstimator::without_node(Network::Regtest);
        regtest.push(rate, ago(Duration::ZERO), WALL, now);
        assert_eq!(regtest.estimate(now).await, FeeEstimate::Fresh(rate));
    }

    #[tokio::test]
    async fn regtest_has_a_fixed_estimate_and_other_networks_the_node() {
        let (source, _) = scripted();
        source.answer(4_000);
        let now = Instant::now();
        let regtest = FeeEstimator::for_network(Network::Regtest, Arc::<Scripted>::clone(&source));
        assert_eq!(
            regtest.estimate(now).await,
            FeeEstimate::Fresh(REGTEST_FEE_ESTIMATE)
        );
        let mainnet = FeeEstimator::for_network(Network::Bitcoin, source);
        assert_eq!(
            mainnet.estimate(now).await,
            FeeEstimate::Fresh(FeeRate::from_sat_per_kwu(4_000))
        );
    }
}
