//! The obligations the chain driver meets on a deadline alone, with no tx of the peer to answer:
//! the seller's Swap Tx once it is due (ADR-0002 D4) and the reclaim of our deposit inputs once
//! the Deposit Tx timed out (ADR-0005 D7).

use bdk_wallet::bitcoin::{Amount, FeeRate, Network, OutPoint, Transaction, Txid};
use chain::observe::Submission;
use protocol::chain_watch::{FINAL_DEPTH, SpendClass, TRIGGER_DEPTH, WatchedOutput};
use protocol::fees::{self, BumpInput};
use protocol::timelocks::{self, SwapDueInput};
use tokio::task;
use tonic::Status;
use tracing::{info, warn};
use wallet::protocol_wallet_api::ProtocolWalletApi;
use wallet::reclaim;

use super::{
    ChainDriver, ChildFor, ChildParent, Facts, INCREMENTAL_RELAY_FEE, Market, NextTx, WalletWork,
};
use crate::chain_engine::{OutboxEntry, SpendStatus, TradeChainStatus};
use crate::protocol::{TradeModel, TradeModelStore as _};

impl ChainDriver {
    /// The seller's Swap Tx once [`timelocks::swap_due`], while F is out and no G came in. It is
    /// queued first and the trade then closes `Forced`, as `CloseTrade` closes it, so a crash in
    /// between still sends it and closes at the next sync; a queued or mined Swap Tx of an open
    /// obligation only closes. Degraded and error states send it too: it is the trade's own
    /// signed tx, and an unanswered buyer's Warning Tx can win while it waits. It goes with a
    /// CPFP child while its presigned rate is below the target, see [`swap_child`].
    pub(super) fn due_swap(&self, model: &mut TradeModel, facts: &Facts<'_>) -> Option<NextTx> {
        let swap_tx = model.open_swap_obligation()?.clone();
        let status = facts.status;
        let txid = swap_tx.compute_txid();
        if facts.queued.iter().any(|e| e.txid() == txid)
            || status.spends.iter().any(|s| s.txid == txid)
        {
            self.close_on_due_swap(model);
            return None;
        }
        let deposit_height = status.deposit.block_height?;
        // A payout spent in a block, such as by the buyer's Warning Tx, leaves the Swap Tx no
        // input: the answer to that Warning Tx is `next_tx`'s.
        if payout_in_a_block(status) {
            return None;
        }
        let input = SwapDueInput {
            deposit_height,
            released_tip: model.released_tip(),
            start_tip: facts.start_tip,
            messages_processed: false,
            tip: status.tip_height,
        };
        if !timelocks::swap_due(&model.timelocks(), &model.timing(), &input) {
            return None;
        }
        let mut next = NextTx::single(swap_tx, "Swap Tx, due");
        model.trade_id().clone_into(&mut next.entry.trade_id);
        if let Some((child, presigned)) = swap_child(model, facts) {
            next.entry.parent_fee_rate = Some(presigned);
            next.child = Some(child);
        }
        self.memory
            .lock()
            .swap_child_at
            .insert(model.trade_id().to_owned(), status.tip_height);
        if let Err(e) = self.engine.enqueue(&next.entry) {
            warn!(trade_id = model.trade_id(), error = %e, "The due Swap Tx is not queued; retrying.");
            return None;
        }
        info!(
            trade_id = model.trade_id(),
            tip = status.tip_height,
            released_tip = ?model.released_tip(),
            "The Swap Tx is due: F was released and no G came in."
        );
        self.close_on_due_swap(model);
        Some(next)
    }

    /// A CPFP child for our Swap Tx queued alone and in no block, whether the driver sent it as
    /// due or `CloseTrade` did, once the target outgrew its presigned rate: looked at once per
    /// block, as for a Redirect Tx queued alone. The child is built once, at the target of that
    /// block, and nothing bumps it again: `BumpFee` has no Swap Tx kind (and bumps no Redirect Tx
    /// yet), so a market that rises past it is a residual of the mainnet release gate list in
    /// `server.rs`.
    pub(super) fn queued_swap_child(
        &self,
        model: &TradeModel,
        facts: &Facts<'_>,
    ) -> Option<NextTx> {
        let entry = queued_swap_alone(model, facts.status, facts.queued)?;
        let tip = facts.status.tip_height;
        let tried_at = self
            .memory
            .lock()
            .swap_child_at
            .insert(model.trade_id().to_owned(), tip);
        if tried_at == Some(tip) {
            return None;
        }
        let (child, presigned) = swap_child(model, facts)?;
        let mut next = NextTx::single(entry.submission.main_tx().clone(), "Swap Tx");
        model.trade_id().clone_into(&mut next.entry.trade_id);
        next.entry.parent_fee_rate = Some(presigned);
        next.child = Some(child);
        Some(next)
    }

    fn close_on_due_swap(&self, model: &mut TradeModel) {
        let closed = model.close_on_swap_due().map_err(Status::from);
        match self.durable.finish(model, closed) {
            Ok(_) => info!(
                trade_id = model.trade_id(),
                "Trade closed on its due Swap Tx."
            ),
            Err(e) => {
                warn!(trade_id = model.trade_id(), error = %e, "The trade is not closed on its due Swap Tx; retrying.");
            }
        }
    }

    /// Acts on what [`due_reclaim`] found, with no trade locked: a due reclaim goes to the wallet
    /// phase of the sync, which reads its market.
    pub(super) fn on_reclaim(
        &self,
        trade_id: &str,
        reclaim: Reclaim,
        work: &mut Vec<(String, WalletWork)>,
    ) {
        match reclaim {
            Reclaim::Due(due) => {
                if self.trade_wallet.is_some() {
                    work.push((trade_id.to_owned(), WalletWork::Reclaim { due }));
                }
            }
            Reclaim::Queued(deposit_txid) => {
                self.engine.forget(deposit_txid);
                info!(trade_id, %deposit_txid, "The reclaim is queued: the Deposit Tx leaves the outbox.");
            }
            Reclaim::Withdrawn(reclaims) => {
                for txid in reclaims {
                    self.engine.forget(txid);
                    info!(trade_id, %txid, "The Deposit Tx is in a block: our queued reclaim leaves the outbox.");
                }
            }
        }
    }

    /// Builds the reclaim of `due` at the rate of `market` with the wallet held, if the deposit
    /// timeout still calls for it as it did when the sync found it: the trade's latest status and
    /// queue are read again, and its model with the wallet held, so a Deposit Tx seen meanwhile
    /// builds nothing. The wallet reveals the change address once the coins pay the fee; a queue
    /// write that then fails leaves it revealed, one per sync while the store fails, a gap-limit
    /// effect, and so does a reclaim dropped by the recheck before its send. Both are on the
    /// internal keychain, which no client hands out.
    pub(super) fn build_reclaim(
        &self,
        trade_id: &str,
        due: DueReclaim,
        market: Market,
        wallet: &mut (dyn ProtocolWalletApi + Send),
    ) -> Option<BuiltReclaim> {
        if !self.reclaim_still_due(trade_id, &due) {
            info!(trade_id, deposit_txid = %due.deposit_txid, "The reclaim is no longer due.");
            return None;
        }
        let rate = reclaim_rate(&due, market);
        // A wallet that persists writes its database, which blocks (Q-18).
        match task::block_in_place(|| wallet.build_reclaim_tx(&due.coins, rate)) {
            Ok(tx) => Some(BuiltReclaim { tx, due, rate }),
            Err(e) => {
                warn!(trade_id, error = %e, "The reclaim of the timed-out deposit is not built; retrying.");
                None
            }
        }
    }

    /// Whether [`due_reclaim`] on the trade's latest status and queue still finds `due`.
    fn reclaim_still_due(&self, trade_id: &str, due: &DueReclaim) -> bool {
        let Some(status) = self.engine.subscribe(trade_id).borrow().clone() else {
            return false;
        };
        let Some(model) = self.trade_models.get_trade_model(trade_id) else {
            return false;
        };
        let queued = self.engine.queued_for(trade_id);
        let start_tip = self.memory.lock().start_tip.unwrap_or(status.tip_height);
        let Ok(model) = model.lock() else {
            return false;
        };
        let facts = Facts {
            status: &status,
            start_tip,
            relay_floor: None,
            estimate: None,
            degraded: false,
            queued: &queued,
        };
        matches!(
            due_reclaim(&model, &facts),
            Some(Reclaim::Due(now)) if now.deposit_txid == due.deposit_txid && now.coins == due.coins
        )
    }

    /// Sends a reclaim built in the wallet phase through the outbox, which resubmits it until it
    /// is final, or until the Deposit Tx it double-spends is in a block ([`Reclaim::Withdrawn`]).
    /// Its checks are taken again first, as the sends before it and a trade call may have moved
    /// the trade since the build.
    pub(super) async fn send_reclaim(&self, trade_id: &str, built: BuiltReclaim) {
        let BuiltReclaim { tx, due, rate } = built;
        let deposit_txid = due.deposit_txid;
        if !self.reclaim_still_due(trade_id, &due) {
            info!(trade_id, %deposit_txid, "The reclaim is no longer due: it is not sent.");
            return;
        }
        let entry = OutboxEntry {
            trade_id: trade_id.to_owned(),
            submission: Submission::Single(tx),
            parent_fee_rate: None,
            package_fee: None,
        };
        let txid = entry.txid();
        // Queued first: a Deposit Tx we published is no longer resubmitted after the timeout
        // (ADR-0005 D7). A crash in between leaves it queued, which the chain decides as before.
        let sent = self.engine.broadcast(entry).await;
        if self.engine.is_queued(txid) {
            self.engine.forget(deposit_txid);
        }
        match sent {
            Ok(outcome) => {
                info!(trade_id, %txid, %rate, ?outcome, "The deposit timed out: our inputs are reclaimed.");
            }
            Err(e) => warn!(trade_id, %txid, error = %e, "The reclaim is not queued; retrying."),
        }
    }
}

/// Whether a buyer's or seller's payout is spent in a block, which leaves the Swap Tx no input.
fn payout_in_a_block(status: &TradeChainStatus) -> bool {
    status.spends.iter().any(|s| {
        matches!(
            s.watched,
            WatchedOutput::BuyerPayout | WatchedOutput::SellerPayout
        ) && s.confirmations >= TRIGGER_DEPTH
    })
}

/// The outbox entry of our Swap Tx, queued alone with no payout spent in a block.
fn queued_swap_alone<'a>(
    model: &TradeModel,
    status: &TradeChainStatus,
    queued: &'a [OutboxEntry],
) -> Option<&'a OutboxEntry> {
    let (swap_tx, _) = model.my_swap_tx().ok()?;
    let txid = swap_tx.compute_txid();
    if payout_in_a_block(status) {
        return None;
    }
    queued
        .iter()
        .find(|e| e.txid() == txid && matches!(e.submission, Submission::Single(_)))
}

/// Whether the driver needs the fee market for our Swap Tx at this sync: one queued alone, or
/// an open obligation from its due tip on (without the restart grace, which only delays it).
pub(super) fn swap_wants_market(
    model: &TradeModel,
    status: &TradeChainStatus,
    queued: &[OutboxEntry],
) -> bool {
    let due = status
        .deposit
        .block_height
        .and_then(|h_d| model.swap_due_tip(h_d))
        .is_some_and(|due| status.tip_height >= due);
    (due && !payout_in_a_block(status)) || queued_swap_alone(model, status, queued).is_some()
}

/// The CPFP child of our Swap Tx and its presigned rate, while that rate is below the target
/// and a relay floor says a child is needed, as for the Redirect Tx (ADR-0003 D4 (f)). The Swap
/// Tx's one output pays the seller's own wallet address, so the child spends it, with wallet
/// coins if needed, and nothing of the trade is signed anew; parent and child pay at most the
/// spend cap of SP. Without a relay floor (a backend that gives none) or with no child possible,
/// the Swap Tx goes alone at its presigned rate. The wallet coins are taken, locked and unlocked
/// on the path of the Redirect Tx's child (`attach_child`, tested by
/// `a_redirect_below_the_relay_floor_goes_out_with_a_child_from_wallet_coins`). A child helps
/// against the node's mempool minimum only: a Swap Tx below a node's static `-minrelaytxfee` is
/// refused also in a package, as it is not TRUC (the release gate's runtime check of the node
/// against the prepared tx fee floor).
fn swap_child(model: &TradeModel, facts: &Facts<'_>) -> Option<(ChildFor, FeeRate)> {
    let (swap_tx, spent) = model.my_swap_tx().ok()?;
    let paid: Amount = swap_tx.output.iter().map(|o| o.value).sum();
    let parent_fee = spent.checked_sub(paid)?;
    let presigned = parent_fee / swap_tx.weight();
    let target = fees::bump_target(
        fees::bump_policy(model.network()),
        &BumpInput {
            presigned,
            estimate: facts.estimate,
            relay_floor: facts.relay_floor,
            previous_target: None,
            blocks_to_deadline: None,
            blocks_since_bump: 0,
        },
    );
    if facts.relay_floor.is_none() || presigned >= target {
        return None;
    }
    let child = ChildFor {
        own_vout: 0,
        parent_fee,
        target,
        max_package_fee: fees::bump_spend_cap(spent),
        // The seller's Redirect reserve stays for its Redirect Tx, which a buyer's Warning Tx
        // that beats this Swap Tx still calls for (ADR-0003 D4 (e)).
        parent: ChildParent::Swap,
    };
    Some((child, presigned))
}

/// What the deposit timeout calls for at a sync, read with the trade locked.
pub(super) enum Reclaim {
    /// The reclaim is to be built and sent.
    Due(DueReclaim),
    /// The reclaim is queued, and so is the Deposit Tx `0` we published: a crash after the
    /// reclaim's entry kept it, and it is no longer to be resubmitted.
    Queued(Txid),
    /// The Deposit Tx is in a block, and these reclaims of its inputs are still queued: they
    /// leave the outbox, so that none is resubmitted and replaces the Deposit Tx in a mempool
    /// after a reorg, once the peer may have acted on it (INV-0005-28).
    Withdrawn(Vec<Txid>),
}

/// A reclaim built in the wallet phase, to send once the wallet is free again.
pub(super) struct BuiltReclaim {
    tx: Transaction,
    /// What it was built for, whose Deposit Tx it double-spends.
    due: DueReclaim,
    rate: FeeRate,
}

/// A reclaim that is due.
pub(super) struct DueReclaim {
    network: Network,
    deposit_txid: Txid,
    coins: Vec<OutPoint>,
    /// What `coins` are worth.
    value: Amount,
    deposit_rate: FeeRate,
    deposit_fee: Option<Amount>,
}

/// The reclaim of our deposit inputs, once the clock that `SignDepositTx` started reached the
/// deadline ([`TradeModel::reclaim_deadline`]) with the Deposit Tx in no block since: while no
/// other tx spends one of them and none is queued to. A deposit that was ever in a block stopped
/// the clock for good once that is committed (`record_facts`), and a reclaim still queued then is
/// withdrawn, so the peer never loses a trade it saw confirmed. While the store refuses the stop,
/// the model keeps for this run that the deposit was seen; a restart in between loses that
/// (ADR-0004 D7).
pub(super) fn due_reclaim(model: &TradeModel, facts: &Facts<'_>) -> Option<Reclaim> {
    let status = facts.status;
    // At every sync with the Deposit Tx in a block, not only at the one that stops the clock, so
    // a crash after the stopped clock was stored still withdraws a queued reclaim.
    if status.deposit.confirmations >= TRIGGER_DEPTH {
        let coins = model.my_deposit_inputs().ok()?;
        let deposit_txid = model.deposit_txid().ok()?;
        let queued: Vec<Txid> = reclaims(facts.queued, deposit_txid, &coins)
            .map(OutboxEntry::txid)
            .collect();
        return (!queued.is_empty()).then_some(Reclaim::Withdrawn(queued));
    }
    let deadline = model.reclaim_deadline()?;
    if status.tip_height < deadline || status.deposit.confirmations > 0 {
        return None;
    }
    let coins = match model.my_deposit_inputs() {
        Ok(coins) if !coins.is_empty() => coins,
        Ok(_) => return None,
        Err(e) => {
            warn!(trade_id = model.trade_id(), error = %e, "The deposit timed out, but its inputs are unknown.");
            return None;
        }
    };
    let deposit_txid = match model.deposit_txid() {
        Ok(txid) => txid,
        Err(e) => {
            warn!(trade_id = model.trade_id(), error = %e, "The deposit timed out, but its txid is unknown.");
            return None;
        }
    };
    if reclaim_queued(facts.queued, deposit_txid, &coins) {
        return facts
            .queued
            .iter()
            .any(|e| e.txid() == deposit_txid)
            .then_some(Reclaim::Queued(deposit_txid));
    }
    if !own_spends(status, &coins).is_empty() {
        return None;
    }
    let (deposit_rate, deposit_fee) = model.deposit_fee().ok()?;
    let value = match model.my_deposit_inputs_value() {
        Ok(value) => value,
        Err(e) => {
            warn!(trade_id = model.trade_id(), error = %e, "The deposit timed out, but its inputs' value is unknown.");
            return None;
        }
    };
    Some(Reclaim::Due(DueReclaim {
        network: model.network(),
        deposit_txid,
        coins,
        value,
        deposit_rate,
        deposit_fee,
    }))
}

/// The rate of a reclaim: the market target with the deposit's agreed rate as the presigned
/// one, and, if the deposit's fee is known, enough to replace it in a mempool (BIP 125 rules 3
/// and 4: its fee plus the increment on the reclaim's size), at most [`fees::FEE_RATE_CAP`] and
/// at most the spend cap of the coins on the reclaim's size (ADR-0003 D4 (d)), so a high
/// estimate or agreed rate never burns most of a small coin. A reclaim held to the spend cap may
/// not replace a Deposit Tx in a mempool; it still confirms once no Deposit Tx is in its way.
fn reclaim_rate(due: &DueReclaim, market: Market) -> FeeRate {
    let target = fees::bump_target(
        fees::bump_policy(due.network),
        &BumpInput {
            presigned: due.deposit_rate,
            estimate: market.estimate,
            relay_floor: market.relay_floor,
            previous_target: None,
            blocks_to_deadline: None,
            blocks_since_bump: 0,
        },
    );
    let weight_wu = reclaim::reclaim_weight(due.coins.len() as u64)
        .to_vbytes_ceil()
        .saturating_mul(4);
    let replacing = due.deposit_fee.map_or(FeeRate::ZERO, |fee| {
        let increment = INCREMENTAL_RELAY_FEE
            .to_sat_per_kwu()
            .saturating_mul(weight_wu)
            .div_ceil(1000);
        let needed = fee.to_sat().saturating_add(increment);
        FeeRate::from_sat_per_kwu(needed.saturating_mul(1000).div_ceil(weight_wu.max(1)))
    });
    let affordable = FeeRate::from_sat_per_kwu(
        fees::bump_spend_cap(due.value)
            .to_sat()
            .saturating_mul(1000)
            / weight_wu.max(1),
    );
    target
        .max(replacing)
        .min(fees::FEE_RATE_CAP)
        .min(affordable)
}

/// The queued txs other than the Deposit Tx `deposit_txid`, which we may have published, that
/// spend one of our deposit inputs `coins`: our reclaims. Only a reclaim spends them, as they
/// stay locked for the trade, and a CPFP child takes the parent's output and unlocked wallet
/// coins only.
fn reclaims<'a>(
    queued: &'a [OutboxEntry],
    deposit_txid: Txid,
    coins: &'a [OutPoint],
) -> impl Iterator<Item = &'a OutboxEntry> {
    queued
        .iter()
        .filter(move |e| e.txid() != deposit_txid && takes_any(e.submission.main_tx(), coins))
}

/// Whether one of [`reclaims`] is queued.
fn reclaim_queued(queued: &[OutboxEntry], deposit_txid: Txid, coins: &[OutPoint]) -> bool {
    reclaims(queued, deposit_txid, coins).next().is_some()
}

/// Whether `tx` spends one of `coins`.
fn takes_any(tx: &Transaction, coins: &[OutPoint]) -> bool {
    tx.input.iter().any(|i| coins.contains(&i.previous_output))
}

/// The spends of `coins` by a tx other than the Deposit Tx: our reclaim, or a double spend.
fn own_spends<'a>(status: &'a TradeChainStatus, coins: &[OutPoint]) -> Vec<&'a SpendStatus> {
    status
        .spends
        .iter()
        .filter(|s| {
            s.watched == WatchedOutput::DepositInput
                && s.class == SpendClass::DepositConflicted
                && takes_any(&s.tx, coins)
        })
        .collect()
}

/// `TradeStatus.depositTimeout`: `RECLAIMED` once a tx other than the Deposit Tx spent one of
/// our deposit inputs with [`FINAL_DEPTH`] confirmations, so the deposit can never confirm;
/// `RECLAIMING` from the deadline at which [`due_reclaim`] reclaims, or once such a spend is seen
/// or queued, until then; empty otherwise, and always with the Deposit Tx in a block, as
/// [`due_reclaim`] reads it, before the driver has withdrawn a reclaim still queued.
pub(crate) fn deposit_timeout(
    model: &TradeModel,
    status: Option<&TradeChainStatus>,
    queued: &[OutboxEntry],
) -> &'static str {
    let (Ok(coins), Ok(deposit_txid)) = (model.my_deposit_inputs(), model.deposit_txid()) else {
        return "";
    };
    if status.is_some_and(|s| s.deposit.confirmations >= TRIGGER_DEPTH) {
        return "";
    }
    let spends = status.map(|s| own_spends(s, &coins)).unwrap_or_default();
    if spends.iter().any(|s| s.confirmations >= FINAL_DEPTH) {
        return "RECLAIMED";
    }
    let past_deadline = model
        .reclaim_deadline()
        .zip(status)
        .is_some_and(|(deadline, s)| s.tip_height >= deadline && s.deposit.confirmations == 0);
    if past_deadline
        || !spends.is_empty()
        || (model.deposit_deadline().is_some() && reclaim_queued(queued, deposit_txid, &coins))
    {
        "RECLAIMING"
    } else {
        ""
    }
}

/// `TradeStatus.swapDueTip`: the tip at which the driver sends the seller's Swap Tx while its
/// obligation is open and the Deposit Tx is in a block, else 0. Without the restart grace, which
/// can only make it later, by at most `message_grace` blocks after a start.
pub(crate) fn swap_due_tip(model: &TradeModel, status: Option<&TradeChainStatus>) -> u32 {
    status
        .and_then(|s| s.deposit.block_height)
        .and_then(|h_d| model.swap_due_tip(h_d))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::hashes::Hash as _;

    use super::*;

    fn due(value: Amount, deposit_fee: Option<Amount>) -> DueReclaim {
        DueReclaim {
            network: Network::Regtest,
            deposit_txid: Txid::all_zeros(),
            coins: vec![OutPoint::null()],
            value,
            deposit_rate: FeeRate::from_sat_per_vb_u32(10),
            deposit_fee,
        }
    }

    fn market(estimate_sat_per_vb: u32) -> Market {
        Market {
            relay_floor: None,
            estimate: Some(FeeRate::from_sat_per_vb_u32(estimate_sat_per_vb)),
        }
    }

    /// The fee the wallet charges a one-coin reclaim at `rate`.
    fn fee(rate: FeeRate) -> Amount {
        reclaim::reclaim_fee(1, rate).expect("no overflow")
    }

    #[test]
    fn a_reclaim_pays_the_market_or_what_replaces_the_deposit_whichever_is_more() {
        // One coin: 444 wu, 111 vB. A Deposit Tx paying 2,000 sat needs 2,000 + 111 sat, here
        // 4,755 sat/kwu once rounded up, which the wallet charges on 111 vB as 2,112 sat.
        let coin = Amount::from_btc(1.0).expect("valid");
        let replacing = reclaim_rate(&due(coin, Some(Amount::from_sat(2_000))), market(1));
        assert_eq!(replacing, FeeRate::from_sat_per_kwu(4_755));
        assert_eq!(fee(replacing), Amount::from_sat(2_112));
        let rate = reclaim_rate(&due(coin, Some(Amount::from_sat(2_000))), market(50));
        assert_eq!(rate, FeeRate::from_sat_per_vb_u32(50), "the market is more");
        assert_eq!(
            reclaim_rate(&due(coin, None), market(1)),
            FeeRate::from_sat_per_vb_u32(10),
            "without a known deposit fee: the agreed rate as the floor of the target"
        );
    }

    #[test]
    fn a_reclaim_never_pays_more_than_the_rate_cap_or_the_spend_cap_of_its_coins() {
        // A deposit fee and an estimate far above any cap.
        let huge = Some(Amount::from_btc(1.0).expect("valid"));
        let rate = reclaim_rate(
            &due(Amount::from_btc(10.0).expect("valid"), huge),
            market(5_000),
        );
        assert_eq!(rate, fees::FEE_RATE_CAP);
        // 40,000 sat of coins may pay 10,000 sat of fees at most (BUMP_SPEND_CAP_BPS).
        let coin = Amount::from_sat(40_000);
        let rate = reclaim_rate(&due(coin, huge), market(5_000));
        assert!(fee(rate) <= Amount::from_sat(10_000), "{}", fee(rate));
        assert!(fee(rate) > Amount::from_sat(9_900), "{}", fee(rate));
        assert_eq!(fees::bump_spend_cap(coin), Amount::from_sat(10_000));
    }
}
