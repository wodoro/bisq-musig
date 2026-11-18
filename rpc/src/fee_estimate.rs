//! The fee estimate of the daemon (ADR-0003 D1): one slot holding the last estimate, clamped to
//! the floor and the cap, fresh for [`FEE_ESTIMATE_MAX_AGE`]. ADR-0003 D1 has the client push the
//! estimate; until a client does (WP-10), the daemon reads it from the Bitcoin Core node it
//! already talks to for `--chain-watch`, so no new network path exists, and on regtest, where
//! Core has no estimate, it is fixed. A failed or empty answer keeps the last value, which then
//! ages: the estimate is a lower bound on a bump target, never the only input of one.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bdk_wallet::bitcoin::{FeeRate, Network};
use chain::observe::BoxFuture;
use protocol::fees::{FEE_ESTIMATE_MAX_AGE, FEE_RATE_FLOOR, clamp_to_bounds};
use tokio::time;
use tracing::warn;

/// The confirmation target asked of an estimator: about an hour, as for the prepared txs.
pub const ESTIMATE_TARGET_BLOCKS: u16 = 6;
/// The estimate on regtest, whose node has no fee market to estimate from: the floor, so that a
/// target there is driven by the node's relay floor, which a test can raise.
pub const REGTEST_FEE_ESTIMATE: FeeRate = FEE_RATE_FLOOR;
/// An estimator that answers later than this is taken as failed. The call to the node itself is
/// not cancelled by it: it runs on until the node's client gives up.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Where an estimate comes from.
// TODO(WP-10): ADR-0003 D1 has the client push the estimate (`SetFeeRateEstimate`); that source,
//  which also serves a daemon on the compact-filter backend, replaces the node's.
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

/// The estimate slot of the daemon.
pub struct FeeEstimator {
    source: Arc<dyn FeeSource>,
    last: Mutex<Option<(FeeRate, Instant)>>,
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

    /// The estimate at `now`: the stored one while it is fresh, else a new one from the source,
    /// clamped to the bounds. A source that fails or has none leaves the old value, stale.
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
            return last.map_or(FeeEstimate::Missing, |(rate, _)| FeeEstimate::Stale(rate));
        }
        let fetched = time::timeout(
            self.fetch_timeout,
            self.source.fetch(ESTIMATE_TARGET_BLOCKS),
        )
        .await
        .ok()
        .flatten();
        self.fetches.fetch_add(1, Ordering::SeqCst);
        match (fetched, last) {
            (Some(rate), _) => {
                let rate = clamp_to_bounds(rate);
                *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some((rate, now));
                FeeEstimate::Fresh(rate)
            }
            (None, Some((rate, _))) => {
                warn!(%rate, "No new fee estimate: the last one is used, stale.");
                FeeEstimate::Stale(rate)
            }
            (None, None) => FeeEstimate::Missing,
        }
    }

    /// The stored rate, if it is fresh at `now`.
    fn fresh(&self, now: Instant) -> Option<FeeRate> {
        let last = *self.last.lock().unwrap_or_else(PoisonError::into_inner);
        last.filter(|(_, at)| now.saturating_duration_since(*at) <= FEE_ESTIMATE_MAX_AGE)
            .map(|(rate, _)| rate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[tokio::test]
    async fn callers_that_find_the_slot_old_share_one_fetch() {
        // A slow source: it answers once the test lets it, and counts its calls.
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
        *estimator.last.lock().unwrap() = Some((rate, now));
        let later = now + FEE_ESTIMATE_MAX_AGE + Duration::from_secs(1);
        let (first, second) = tokio::join!(estimator.estimate(later), estimator.estimate(later));
        assert_eq!([first, second], [FeeEstimate::Stale(rate); 2]);
        assert_eq!(source.calls.load(Ordering::SeqCst), 2);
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
