//! The relative locks of the prepared txs and the local timing policy on top of them, per
//! network (ADR-0002). This is the single source of every lock value: the builders, the claim
//! leaf and the deadline functions below all read a [`TimelockParams`].
//!
//! # The Redirect and Claim race (ADR-0002 D5)
//!
//! A Warning Tx confirmed at height `h_W` creates an escrow that two presigned txs spend: the
//! peer's Redirect Tx (relative lock R) and the poster's Claim Tx (relative lock C, also the CSV
//! operand of the escrow's claim leaf). By BIP68 a tx with relative lock n can be mined from
//! height `h_W + n`, so a node takes it into its mempool from tip `h_W + n - 1`. With R = 1 < C:
//!
//! - The peer of the poster, if it holds the full key of the escrow (it received the poster's key
//!   share), answers with its Penalty Tx at the first tip `t >= h_W`, with no grace.
//! - Otherwise it broadcasts its Redirect Tx, which a node accepts from tip
//!   [`TimelockParams::first_redirect_tip`] (`h_W + R - 1`). It waits for the trade's pending
//!   messages first (the grace of [`choose_response`]) but never past
//!   [`TimingPolicy::response_deadline`] (`h_W + C - 1 - response_margin`), which leaves
//!   `response_margin` blocks for it to confirm, as long as it pays what the blocks then ask: it is
//!   presigned, so a fee market above its rate is met by its CPFP child from the trader's Redirect
//!   reserve (ADR-0003 D4 (e)), which lifts it to the reserve rate, or else from wallet coins; a
//!   market above what either funds can keep it out of them until the Claim Tx is valid.
//! - The poster may broadcast its Claim Tx from tip [`TimelockParams::first_claim_tip`] (`h_W + C -
//!   1`); it is mined at height `h_W + C` at the earliest.
//! - So a Redirect Tx (or Penalty Tx) mined at a height up to `h_W + C - 1` wins: the escrow is
//!   spent before the Claim Tx is valid. From height `h_W + C` on both are valid and conflict, and
//!   the first one mined wins, which is a fee race the peer must not rely on.
//! - `h_W` is re-read on every block, so every height here follows a reorg in either direction.

use bdk_wallet::bitcoin::Network;
use bdk_wallet::bitcoin::hashes::{Hash as _, HashEngine as _, sha256};
use bdk_wallet::bitcoin::relative::LockTime;
use thiserror::Error;

/// The relative locks of the prepared txs, in blocks (ADR-0002 D1: height-based BIP68 locks only,
/// so a count is all a lock needs).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TimelockParams {
    /// W: both inputs of both Warning Txs, counted from the Deposit Tx's block.
    pub warning: u16,
    /// R: the input of both Redirect Txs, counted from the Warning Tx's block.
    pub redirect: u16,
    /// C: the input of both Claim Txs and the CSV operand of both claim leaves.
    pub claim: u16,
}

/// When a trader acts for its own protection (ADR-0002 D2, D4, D5). None of these values is in a
/// tx or agreed with the peer, so a peer with other values harms only itself (D3 (d)).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TimingPolicy {
    /// Blocks the seller's Swap Tx has before a Buyer's Warning Tx can be mined (D4).
    pub swap_margin: u16,
    /// Blocks after message F before the seller's Swap Tx is due without G (D4).
    pub g_wait: u16,
    /// Blocks a response to a peer Warning Tx has to confirm before the Claim Tx can (D5).
    pub response_margin: u16,
    /// Blocks after a start or after `h_W` that a Redirect waits for pending messages (D5).
    pub message_grace: u16,
}

/// The values of one network.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NetworkProfile {
    pub timelocks: TimelockParams,
    pub timing: TimingPolicy,
}

/// Bitcoin, Testnet, Testnet4 and Signet (ADR-0002 D2, Q4 option A: what is tested is what
/// ships). Release-gated, each needs maintainer ratification:
/// - W = 1440 (10 days) is the placeholder of 329b3b0, kept (ADR-0002 Open point 1);
/// - R = 1 (ADR-0001 D2, its Open point 1);
/// - C = 1440 (10 days) replaces 720: with 720 a trader on the weekly check of the watchtower note
///   has under 4 usable days (ADR-0002 Open point 2). Changing it changes both escrow scripts, so
///   it needs the `MuSigProtocol.VERSION` bump and the version check of INV-0001-27.
pub const MAINNET_TIMELOCKS: TimelockParams = TimelockParams {
    warning: 1440,
    redirect: 1,
    claim: 1440,
};

/// Release-gated like [`MAINNET_TIMELOCKS`] (ADR-0002 D2; Open points 3 and 5 for `g_wait` and
/// `message_grace`).
pub const MAINNET_TIMING: TimingPolicy = TimingPolicy {
    swap_margin: 144,
    g_wait: 144,
    response_margin: 144,
    message_grace: 6,
};

/// Small enough for a fast test suite, with every window non-empty (ADR-0002 D2).
pub const REGTEST_TIMELOCKS: TimelockParams = TimelockParams {
    warning: 5,
    redirect: 1,
    claim: 5,
};

/// `swap_margin` is 1, so `t_cut = h_D + 3`: the cooperative regtest flows release message F at
/// `h_D + 2`, after 3 confirmations, in zone A, and no Swap Tx is due before G (ADR-0002 D4).
pub const REGTEST_TIMING: TimingPolicy = TimingPolicy {
    swap_margin: 1,
    g_wait: 1,
    response_margin: 2,
    message_grace: 1,
};

/// SHA-256 of the canonical encoding of (network, W, R, C) for every network, see
/// [`profile_digest`]. A change to any lock of any network changes it, and with it the escrow
/// scripts or sequences that both peers sign, so it must come with a bump of bisq2's
/// `MuSigProtocol.VERSION`, whose test pins this value next to the version (INV-0002-06).
pub const TIMELOCK_PROFILE_DIGEST: &str =
    "40be0b970fb84a0b8db4751487613d005a822ec924f3efdfcf82f8eb3ccafe62";

/// Every network, in the order of [`profile_digest`].
pub const NETWORKS: [Network; 5] = [
    Network::Bitcoin,
    Network::Testnet,
    Network::Testnet4,
    Network::Signet,
    Network::Regtest,
];

/// The values of `network`. Exhaustive, so a network added by a later bitcoin crate fails to
/// compile here instead of getting the mainnet values silently (ADR-0002 D2).
#[deny(clippy::wildcard_enum_match_arm)]
pub const fn profile(network: Network) -> NetworkProfile {
    match network {
        Network::Bitcoin | Network::Testnet | Network::Testnet4 | Network::Signet => {
            NetworkProfile {
                timelocks: MAINNET_TIMELOCKS,
                timing: MAINNET_TIMING,
            }
        }
        Network::Regtest => NetworkProfile {
            timelocks: REGTEST_TIMELOCKS,
            timing: REGTEST_TIMING,
        },
    }
}

const _: () = assert!(MAINNET_TIMELOCKS.violation().is_none());
const _: () = assert!(REGTEST_TIMELOCKS.violation().is_none());
const _: () = assert!(MAINNET_TIMING.violation(MAINNET_TIMELOCKS).is_none());
const _: () = assert!(REGTEST_TIMING.violation(REGTEST_TIMELOCKS).is_none());

/// Lock values that may not be used, or that differ from the local ones.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TimelockError {
    #[error("lock times out of range: {0}")]
    OutOfRange(&'static str),
    #[error("timing policy out of range: {0}")]
    PolicyOutOfRange(&'static str),
    #[error("the {lock} lock is {received} blocks, not {local}")]
    Mismatch {
        lock: &'static str,
        local: u16,
        received: u16,
    },
}

impl TimelockParams {
    pub const fn warning_lock_time(&self) -> LockTime {
        LockTime::from_height(self.warning)
    }

    pub const fn redirect_lock_time(&self) -> LockTime {
        LockTime::from_height(self.redirect)
    }

    pub const fn claim_lock_time(&self) -> LockTime {
        LockTime::from_height(self.claim)
    }

    /// The bound of INV-0002-02 that the locks break, if any: W >= 2 (so that a Swap Tx margin
    /// fits), 1 <= R < C. The upper bound 65535 is the type's.
    const fn violation(self) -> Option<&'static str> {
        if self.warning < 2 {
            Some("warning lock below 2 blocks")
        } else if self.redirect < 1 {
            Some("redirect lock below 1 block")
        } else if self.redirect >= self.claim {
            Some("redirect lock not shorter than the claim lock")
        } else {
            None
        }
    }

    /// Checks lock values that did not come from [`profile`], such as those of a stored trade.
    pub const fn check(&self) -> Result<(), TimelockError> {
        match self.violation() {
            Some(bound) => Err(TimelockError::OutOfRange(bound)),
            None => Ok(()),
        }
    }

    /// Checks lock values received from outside, which are only ever compared with the local
    /// ones and never adopted (ADR-0002 D3 (a)): a peer-chosen claim lock of one block would be a
    /// theft window. No message carries them yet; a later one that does must use this.
    // TODO(lock values in messages): no caller until a message carries lock values.
    pub fn check_received(&self, received: &Self) -> Result<(), TimelockError> {
        received.check()?;
        for (lock, local, received) in [
            ("warning", self.warning, received.warning),
            ("redirect", self.redirect, received.redirect),
            ("claim", self.claim, received.claim),
        ] {
            if local != received {
                return Err(TimelockError::Mismatch {
                    lock,
                    local,
                    received,
                });
            }
        }
        Ok(())
    }

    /// The first tip at which a node accepts a Warning Tx of a Deposit Tx confirmed at
    /// `deposit_height`; it can be mined one block later.
    pub const fn first_warning_tip(&self, deposit_height: u32) -> u32 {
        first_tip(deposit_height, self.warning)
    }

    /// The first tip at which a node accepts a Redirect Tx of a Warning Tx confirmed at
    /// `warning_height`.
    pub const fn first_redirect_tip(&self, warning_height: u32) -> u32 {
        first_tip(warning_height, self.redirect)
    }

    /// The first tip at which a node accepts the poster's Claim Tx of a Warning Tx confirmed at
    /// `warning_height`. A response mined after this tip races the Claim Tx.
    pub const fn first_claim_tip(&self, warning_height: u32) -> u32 {
        first_tip(warning_height, self.claim)
    }
}

/// `height + lock - 1`, the tip from which a tx with relative lock `lock` on an output confirmed
/// at `height` is accepted (BIP68). Saturates instead of wrapping on a height near `u32::MAX`.
const fn first_tip(height: u32, lock: u16) -> u32 {
    height.saturating_add(lock as u32).saturating_sub(1)
}

impl TimingPolicy {
    /// The bound of INV-0002-02 that the policy breaks on top of `timelocks`, if any. Locks that
    /// break their own bounds are refused first, so the arithmetic below cannot underflow.
    const fn violation(self, timelocks: TimelockParams) -> Option<&'static str> {
        if let Some(bound) = timelocks.violation() {
            return Some(bound);
        }
        let (w, r, c) = (
            timelocks.warning as u32,
            timelocks.redirect as u32,
            timelocks.claim as u32,
        );
        let (swap_margin, response_margin, message_grace) = (
            self.swap_margin as u32,
            self.response_margin as u32,
            self.message_grace as u32,
        );
        if swap_margin < 1 || swap_margin + 2 > w {
            Some("swap margin not in 1..=W-2")
        } else if self.g_wait < 1 {
            Some("wait for G below 1 block")
        } else if message_grace < 1 || self.message_grace > self.g_wait {
            Some("message grace not in 1..=g_wait")
        } else if response_margin < 1 {
            Some("response margin below 1 block")
        } else if r - 1 + message_grace + response_margin > c - 1 {
            // With R = 1 this is ADR-0002's `message_grace + response_margin <= C - 1`; for a
            // longer R it also keeps the response deadline at or after the first Redirect tip.
            Some("message grace and response margin do not fit in the claim lock")
        } else {
            None
        }
    }

    /// Checks a policy that did not come from [`profile`] against the locks it is used with.
    pub const fn check(&self, timelocks: &TimelockParams) -> Result<(), TimelockError> {
        match self.violation(*timelocks) {
            Some(bound) => Err(TimelockError::PolicyOutOfRange(bound)),
            None => Ok(()),
        }
    }

    /// The last tip at which a Redirect Tx of a Warning Tx confirmed at `warning_height` is
    /// first broadcast: `h_W + C - 1 - response_margin` (ADR-0002 D5).
    pub const fn response_deadline(&self, timelocks: &TimelockParams, warning_height: u32) -> u32 {
        timelocks
            .first_claim_tip(warning_height)
            .saturating_sub(self.response_margin as u32)
    }

    /// `t_cut = h_D + W - 1 - swap_margin` (ADR-0002 D4): a Swap Tx sent at this tip has
    /// `swap_margin` blocks before a Buyer's Warning Tx of a Deposit Tx confirmed at
    /// `deposit_height` can be mined.
    pub const fn swap_cutoff(&self, timelocks: &TimelockParams, deposit_height: u32) -> u32 {
        timelocks
            .first_warning_tip(deposit_height)
            .saturating_sub(self.swap_margin as u32)
    }
}

/// The facts [`swap_due`] decides on, all as of the current tip.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SwapDueInput {
    /// `h_D`, the height of the block holding the Deposit Tx in the best chain.
    pub deposit_height: u32,
    /// `t_F`, the tip at which the seller released its key share (message F). `None` for a
    /// release stored without it, by an older binary: the Swap Tx is then due at `t_cut` only.
    pub released_tip: Option<u32>,
    /// `t_start`, the tip at which the daemon last started.
    pub start_tip: u32,
    /// bisq2 has passed every pending message of the trade to the daemon since the last start
    /// (ADR-0005 D7 `AckObligations`; no such signal exists yet, so callers pass `false`).
    pub messages_processed: bool,
    pub tip: u32,
}

/// The first tip at which the seller's Swap Tx is due without the messages-processed signal
/// (ADR-0002 D4): `min(t_cut, max(t_F + g_wait, t_start + message_grace))`. Without a restart
/// since F this is `min(t_cut, t_F + g_wait)`, as `message_grace <= g_wait`; at or past `t_cut`
/// (zones B and C) it is at most `t_F`, so the Swap Tx is due at once.
pub const fn swap_due_tip(
    timelocks: &TimelockParams,
    timing: &TimingPolicy,
    deposit_height: u32,
    released_tip: Option<u32>,
    start_tip: u32,
) -> u32 {
    let cutoff = timing.swap_cutoff(timelocks, deposit_height);
    let Some(released) = released_tip else {
        return cutoff;
    };
    let waited = released.saturating_add(timing.g_wait as u32);
    let graced = start_tip.saturating_add(timing.message_grace as u32);
    let due = if waited > graced { waited } else { graced };
    if due < cutoff { due } else { cutoff }
}

/// `swap_due` of ADR-0002 D4, the single rule for when the seller's Swap Tx goes out while its
/// obligation is open (F sent, no G): at `t_cut` at the latest, after `g_wait` blocks from F
/// once the trade's pending messages were processed or the grace after a start ran out. The
/// client's forced close is the third trigger and goes through `CloseTrade`, not here.
pub const fn swap_due(
    timelocks: &TimelockParams,
    timing: &TimingPolicy,
    input: &SwapDueInput,
) -> bool {
    let due_tip = swap_due_tip(
        timelocks,
        timing,
        input.deposit_height,
        input.released_tip,
        input.start_tip,
    );
    let signalled = match input.released_tip {
        Some(released) => {
            input.messages_processed && input.tip >= released.saturating_add(timing.g_wait as u32)
        }
        None => false,
    };
    input.tip >= due_tip || signalled
}

/// `DEPOSIT_TIMEOUT_BLOCKS` (ADR-0002 D2): the blocks after the clock start of a Deposit Tx
/// never seen confirmed from which the daemon reclaims its own inputs (ADR-0005 D7). Release-gated
/// like the locks (ADR-0002 Open point 11).
#[deny(clippy::wildcard_enum_match_arm)]
pub const fn deposit_timeout_blocks(network: Network) -> u32 {
    match network {
        Network::Bitcoin | Network::Testnet | Network::Testnet4 | Network::Signet => 144,
        Network::Regtest => 3,
    }
}

/// What a trader does about a confirmed peer Warning Tx at the current tip (ADR-0002 D5).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Response {
    Penalty,
    Redirect,
    /// Not yet: the grace for pending messages runs, or the Redirect Tx is not valid yet.
    Wait,
}

/// The facts [`choose_response`] decides on, all as of the current tip.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ResponseInput {
    /// The trader holds the full key of the escrow (the peer's key share was processed).
    pub key_held: bool,
    /// `h_W`, the height of the block holding the peer Warning Tx in the best chain.
    pub warning_height: u32,
    /// `t_start`, the tip at which the daemon last started.
    pub start_tip: u32,
    /// bisq2 has passed every pending message of the trade to the daemon since the last start
    /// (ADR-0005 D7 `AckObligations`; no such signal exists yet, so callers pass `false`).
    pub messages_processed: bool,
    pub tip: u32,
}

/// The response to a peer Warning Tx (ADR-0002 D5, INV-0002-10): the Penalty Tx as soon as the
/// key is held, else the Redirect Tx after the grace for pending messages, and at the response
/// deadline at the latest. It never answers [`Response::Wait`] at or after the deadline.
pub const fn choose_response(
    timelocks: &TimelockParams,
    timing: &TimingPolicy,
    input: &ResponseInput,
) -> Response {
    let h_w = input.warning_height;
    if input.tip < h_w {
        // The Warning Tx is not in a block at or below this tip: nothing to answer yet.
        return Response::Wait;
    }
    if input.key_held {
        return Response::Penalty;
    }
    if input.tip < timelocks.first_redirect_tip(h_w) {
        return Response::Wait;
    }
    let grace_from = if input.start_tip > h_w {
        input.start_tip
    } else {
        h_w
    };
    if input.messages_processed
        || input.tip >= grace_from.saturating_add(timing.message_grace as u32)
        || input.tip >= timing.response_deadline(timelocks, h_w)
    {
        Response::Redirect
    } else {
        Response::Wait
    }
}

/// The canonical encoding of every network's locks: per network in [`NETWORKS`] order, its
/// `bitcoind -chain` name, a zero byte, then W, R and C as big-endian `u16`s.
pub fn profile_encoding() -> Vec<u8> {
    let mut encoding = Vec::new();
    for network in NETWORKS {
        let locks = profile(network).timelocks;
        encoding.extend_from_slice(network.to_core_arg().as_bytes());
        encoding.push(0);
        for lock in [locks.warning, locks.redirect, locks.claim] {
            encoding.extend_from_slice(&lock.to_be_bytes());
        }
    }
    encoding
}

/// SHA-256 of [`profile_encoding`], as hex; see [`TIMELOCK_PROFILE_DIGEST`].
pub fn profile_digest() -> String {
    let mut engine = sha256::Hash::engine();
    engine.input(&profile_encoding());
    sha256::Hash::from_engine(engine).to_string()
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::Sequence;

    use super::*;

    #[test]
    fn every_network_has_the_locks_of_its_profile() {
        // INV-0002-01.
        for network in NETWORKS {
            let locks = profile(network).timelocks;
            let sequences = [
                locks.warning_lock_time(),
                locks.redirect_lock_time(),
                locks.claim_lock_time(),
            ]
            .map(|lock| {
                assert!(lock.is_block_height(), "{network}");
                lock.to_sequence()
            });
            let expected = if network == Network::Regtest {
                [Sequence(5), Sequence(1), Sequence(5)]
            } else {
                [Sequence(0x5A0), Sequence(1), Sequence(0x5A0)]
            };
            assert_eq!(sequences, expected, "{network}");
        }
    }

    #[test]
    fn every_profile_keeps_the_bounds() {
        // INV-0002-02, also asserted at compile time.
        for network in NETWORKS {
            let NetworkProfile { timelocks, timing } = profile(network);
            assert_eq!(timelocks.check(), Ok(()), "{network}");
            assert_eq!(timing.check(&timelocks), Ok(()), "{network}");
        }
    }

    #[test]
    fn the_mainnet_profile_fits_the_trade_periods_and_a_weekly_check() {
        // INV-0002-03: 994 blocks are 6 days at 15 percent fast blocks, 1152 are 8 days at the
        // nominal rate and 1160 one week at 15 percent fast blocks.
        let (w, c) = (
            u32::from(MAINNET_TIMELOCKS.warning),
            u32::from(MAINNET_TIMELOCKS.claim),
        );
        let t = MAINNET_TIMING;
        let release_window = w - 1 - u32::from(t.swap_margin);
        assert!(
            release_window >= 994 + u32::from(t.g_wait),
            "{release_window}"
        );
        assert!(release_window > 1152, "{release_window}");
        let response_window = c - 1 - u32::from(t.response_margin) - u32::from(t.message_grace);
        assert!(response_window >= 1160, "{response_window}");
    }

    #[test]
    fn the_lock_profile_is_pinned_by_its_digest() {
        // INV-0002-06.
        assert_eq!(
            profile_digest(),
            TIMELOCK_PROFILE_DIGEST,
            "a lock value changed: bump bisq2's MuSigProtocol.VERSION with it and update both \
             pins"
        );
        assert_eq!(
            profile_encoding().len(),
            5 * 6 + "maintesttestnet4signetregtest".len() + 5
        );
    }

    #[test]
    fn lock_values_out_of_range_are_refused_and_good_ones_accepted() {
        let good = REGTEST_TIMELOCKS;
        assert_eq!(good.check(), Ok(()));
        let shortest = TimelockParams {
            warning: 2,
            redirect: 1,
            claim: 2,
        };
        assert_eq!(shortest.check(), Ok(()), "the boundary values");
        for bad in [
            TimelockParams { warning: 1, ..good },
            TimelockParams { warning: 0, ..good },
            TimelockParams {
                redirect: 0,
                ..good
            },
            TimelockParams {
                redirect: 5,
                ..good
            },
            TimelockParams {
                redirect: 6,
                ..good
            },
            TimelockParams { claim: 1, ..good },
            TimelockParams { claim: 0, ..good },
        ] {
            assert!(
                matches!(bad.check(), Err(TimelockError::OutOfRange(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn received_lock_values_are_compared_and_never_adopted() {
        let local = MAINNET_TIMELOCKS;
        assert_eq!(local.check_received(&local), Ok(()));
        assert_eq!(
            local.check_received(&TimelockParams {
                claim: 1439,
                ..local
            }),
            Err(TimelockError::Mismatch {
                lock: "claim",
                local: 1440,
                received: 1439
            })
        );
        assert_eq!(
            local.check_received(&TimelockParams {
                warning: 1441,
                ..local
            }),
            Err(TimelockError::Mismatch {
                lock: "warning",
                local: 1440,
                received: 1441
            })
        );
        // A theft-window value is refused for its range before it is compared.
        assert!(matches!(
            local.check_received(&TimelockParams { claim: 1, ..local }),
            Err(TimelockError::OutOfRange(_))
        ));
    }

    #[test]
    fn a_policy_that_does_not_fit_its_locks_is_refused() {
        let locks = REGTEST_TIMELOCKS;
        let good = REGTEST_TIMING;
        assert_eq!(good.check(&locks), Ok(()));
        for bad in [
            TimingPolicy {
                swap_margin: 0,
                ..good
            },
            TimingPolicy {
                swap_margin: 4,
                ..good
            },
            TimingPolicy { g_wait: 0, ..good },
            TimingPolicy {
                message_grace: 0,
                ..good
            },
            TimingPolicy {
                message_grace: 2,
                ..good
            },
            TimingPolicy {
                response_margin: 0,
                ..good
            },
            TimingPolicy {
                response_margin: 4,
                ..good
            },
        ] {
            assert!(
                matches!(bad.check(&locks), Err(TimelockError::PolicyOutOfRange(_))),
                "{bad:?}"
            );
        }
        // Locks out of their own bounds are refused before the policy arithmetic on them.
        for locks in [
            TimelockParams {
                redirect: 0,
                ..locks
            },
            TimelockParams { claim: 0, ..locks },
            TimelockParams {
                redirect: 0,
                claim: 0,
                ..locks
            },
        ] {
            assert!(
                matches!(good.check(&locks), Err(TimelockError::PolicyOutOfRange(_))),
                "{locks:?}"
            );
        }
        assert_eq!(
            TimingPolicy {
                swap_margin: 3,
                response_margin: 3,
                message_grace: 1,
                g_wait: 1
            }
            .check(&locks),
            Ok(()),
            "the boundary values: W - 2 and C - 1 - message_grace"
        );
    }

    #[test]
    fn the_first_valid_tips_follow_bip68() {
        let locks = REGTEST_TIMELOCKS;
        assert_eq!(locks.first_warning_tip(100), 104);
        assert_eq!(locks.first_redirect_tip(200), 200);
        assert_eq!(locks.first_claim_tip(200), 204);
        assert_eq!(REGTEST_TIMING.response_deadline(&locks, 200), 202);
        let mainnet = MAINNET_TIMELOCKS;
        assert_eq!(mainnet.first_claim_tip(800_000), 801_439);
        assert_eq!(MAINNET_TIMING.response_deadline(&mainnet, 800_000), 801_295);
        // No wrap on a garbage height.
        assert_eq!(mainnet.first_claim_tip(u32::MAX), u32::MAX - 1);
    }

    fn swap_is_due(network: Network, input: SwapDueInput) -> bool {
        let NetworkProfile { timelocks, timing } = profile(network);
        swap_due(&timelocks, &timing, &input)
    }

    /// The first tip in `from..` at which the Swap Tx is due, with nothing else changing.
    fn first_due_tip(network: Network, input: SwapDueInput, from: u32) -> u32 {
        (from..from + 5000)
            .find(|&tip| swap_is_due(network, SwapDueInput { tip, ..input }))
            .expect("due within 5000 blocks")
    }

    #[test]
    fn the_swap_tx_is_due_after_the_wait_for_g_or_at_the_cutoff() {
        // INV-0002-07, without a restart: due exactly from min(t_F + g_wait, t_cut) in zone A,
        // and at t_F in zones B and C.
        for network in [Network::Regtest, Network::Bitcoin] {
            let NetworkProfile { timelocks, timing } = profile(network);
            let h_d = 1000;
            let w = u32::from(timelocks.warning);
            let cutoff = timing.swap_cutoff(&timelocks, h_d);
            assert_eq!(cutoff, h_d + w - 1 - u32::from(timing.swap_margin));
            let g_wait = u32::from(timing.g_wait);
            for released in [
                h_d,
                h_d + 1,
                cutoff - 1,
                cutoff,
                h_d + w - 2,
                h_d + w - 1,
                h_d + w + 10,
            ] {
                let input = SwapDueInput {
                    deposit_height: h_d,
                    released_tip: Some(released),
                    start_tip: h_d - 10,
                    messages_processed: false,
                    tip: released,
                };
                let expected = (released + g_wait).min(cutoff).max(released);
                assert_eq!(
                    first_due_tip(network, input, released),
                    expected,
                    "{network} t_F={released}"
                );
                if released >= cutoff {
                    assert!(swap_is_due(network, input), "{network} zone B/C at t_F");
                }
            }
        }
    }

    #[test]
    fn after_a_restart_the_swap_tx_waits_for_the_signal_or_the_grace_but_never_past_the_cutoff() {
        // INV-0002-07, after a restart with t_F + g_wait passed.
        for network in [Network::Regtest, Network::Bitcoin] {
            let NetworkProfile { timelocks, timing } = profile(network);
            let h_d = 1000;
            let cutoff = timing.swap_cutoff(&timelocks, h_d);
            let grace = u32::from(timing.message_grace);
            let released = h_d;
            let start = released + u32::from(timing.g_wait);
            let input = SwapDueInput {
                deposit_height: h_d,
                released_tip: Some(released),
                start_tip: start,
                messages_processed: false,
                tip: start,
            };
            assert!(!swap_is_due(network, input), "{network}: the grace runs");
            assert_eq!(
                first_due_tip(network, input, start),
                (start + grace).min(cutoff),
                "{network}"
            );
            assert!(
                swap_is_due(
                    network,
                    SwapDueInput {
                        messages_processed: true,
                        ..input
                    }
                ),
                "{network}: the signal ends the grace"
            );
            // A start so late that the grace passes the cutoff: due at the cutoff regardless.
            let late = SwapDueInput {
                start_tip: cutoff,
                tip: cutoff,
                ..input
            };
            assert!(swap_is_due(network, late), "{network}");
            // The signal never makes it due before t_F + g_wait.
            let early = SwapDueInput {
                start_tip: released,
                tip: released + u32::from(timing.g_wait) - 1,
                messages_processed: true,
                ..input
            };
            assert!(!swap_is_due(network, early), "{network}");
        }
    }

    #[test]
    fn the_swap_tx_due_tip_follows_a_reorg_of_the_deposit() {
        // INV-0002-07: h_D moved by one block in either direction.
        for network in [Network::Regtest, Network::Bitcoin] {
            let NetworkProfile { timelocks, timing } = profile(network);
            for h_d in [999, 1000, 1001] {
                let input = SwapDueInput {
                    deposit_height: h_d,
                    released_tip: None,
                    start_tip: 0,
                    messages_processed: true,
                    tip: 0,
                };
                // A release stored without its tip is due at the cutoff only, signal or not.
                assert_eq!(
                    first_due_tip(network, input, 0),
                    timing.swap_cutoff(&timelocks, h_d),
                    "{network} h_D={h_d}"
                );
            }
        }
    }

    #[test]
    fn a_regtest_release_two_blocks_after_the_deposit_is_in_zone_a() {
        // The cooperative regtest flows release message F at tip h_D + 2, after the deposit has
        // 3 confirmations, and close at the same tip: zone A, so no Swap Tx is due before G.
        let NetworkProfile { timelocks, timing } = profile(Network::Regtest);
        let h_d = 1000;
        assert_eq!(timing.swap_cutoff(&timelocks, h_d), h_d + 3);
        let at_release = SwapDueInput {
            deposit_height: h_d,
            released_tip: Some(h_d + 2),
            start_tip: h_d,
            messages_processed: false,
            tip: h_d + 2,
        };
        assert!(!swap_is_due(Network::Regtest, at_release));
        // The mainnet cutoff is unchanged: h_D + 1295.
        let NetworkProfile { timelocks, timing } = profile(Network::Bitcoin);
        assert_eq!(timing.swap_cutoff(&timelocks, h_d), h_d + 1295);
    }

    #[test]
    fn the_deposit_timeout_is_a_day_on_public_networks_and_three_blocks_on_regtest() {
        for network in NETWORKS {
            let expected = if network == Network::Regtest { 3 } else { 144 };
            assert_eq!(deposit_timeout_blocks(network), expected, "{network}");
        }
    }

    fn respond(network: Network, input: ResponseInput) -> Response {
        let NetworkProfile { timelocks, timing } = profile(network);
        choose_response(&timelocks, &timing, &input)
    }

    #[test]
    fn the_penalty_goes_out_at_once_whenever_the_key_is_held() {
        // INV-0002-10, first case.
        for network in [Network::Regtest, Network::Bitcoin] {
            let h_w = 1000;
            for tip in [h_w, h_w + 1, h_w + 5000] {
                let input = ResponseInput {
                    key_held: true,
                    warning_height: h_w,
                    start_tip: tip,
                    messages_processed: false,
                    tip,
                };
                assert_eq!(
                    respond(network, input),
                    Response::Penalty,
                    "{network} {tip}"
                );
            }
        }
    }

    #[test]
    fn without_the_key_the_redirect_waits_for_the_grace_and_never_past_the_deadline() {
        // INV-0002-10: the signal, the grace from max(h_W, t_start), the deadline.
        for network in [Network::Regtest, Network::Bitcoin] {
            let NetworkProfile { timelocks, timing } = profile(network);
            let h_w = 1000;
            let grace = u32::from(timing.message_grace);
            let deadline = timing.response_deadline(&timelocks, h_w);
            let input = |start_tip, tip, messages_processed| ResponseInput {
                key_held: false,
                warning_height: h_w,
                start_tip,
                messages_processed,
                tip,
            };
            assert_eq!(respond(network, input(0, h_w, true)), Response::Redirect);
            assert_eq!(respond(network, input(0, h_w, false)), Response::Wait);
            assert_eq!(
                respond(network, input(0, h_w + grace - 1, false)),
                Response::Wait
            );
            assert_eq!(
                respond(network, input(0, h_w + grace, false)),
                Response::Redirect
            );
            // Started after h_W, before the deadline: the grace counts from the start.
            let start = h_w + 1;
            assert_eq!(respond(network, input(start, start, false)), Response::Wait);
            assert_eq!(
                respond(network, input(start, start + grace, false)),
                Response::Redirect
            );
            // Started so late that the grace would pass the deadline: the deadline wins, and not
            // a block earlier.
            assert_eq!(
                respond(network, input(deadline - 1, deadline - 1, false)),
                Response::Wait,
                "{network}: the tip before the deadline still waits for the grace"
            );
            for start in [deadline, deadline - 1, deadline + 3] {
                for tip in [deadline, deadline + 1, timelocks.first_claim_tip(h_w) + 1] {
                    if tip < start {
                        continue;
                    }
                    assert_eq!(
                        respond(network, input(start, tip, false)),
                        Response::Redirect,
                        "{network} start {start} tip {tip}"
                    );
                }
            }
            // A key processed at, before or after the deadline makes it the Penalty Tx.
            for tip in [deadline - 1, deadline, deadline + 1] {
                let with_key = ResponseInput {
                    key_held: true,
                    ..input(0, tip, false)
                };
                assert_eq!(respond(network, with_key), Response::Penalty, "{tip}");
            }
            // Nothing to answer below the Warning Tx's block.
            assert_eq!(respond(network, input(0, h_w - 1, true)), Response::Wait);
        }
    }

    #[test]
    fn the_deadlines_follow_the_warning_block_through_a_reorg() {
        // INV-0002-10, last case: h_W moved by one block either way.
        let NetworkProfile { timelocks, timing } = profile(Network::Regtest);
        for h_w in [999, 1000, 1001] {
            assert_eq!(timelocks.first_claim_tip(h_w), h_w + 4);
            assert_eq!(timing.response_deadline(&timelocks, h_w), h_w + 2);
            let at_deadline = ResponseInput {
                key_held: false,
                warning_height: h_w,
                start_tip: h_w + 2,
                messages_processed: false,
                tip: h_w + 2,
            };
            assert_eq!(
                choose_response(&timelocks, &timing, &at_deadline),
                Response::Redirect
            );
        }
    }
}
