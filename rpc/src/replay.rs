//! Idempotent replay of trade steps (ADR-0009 D4). bisq2 retries a step whose outcome it does
//! not know with the request it stored before the first send. The daemon keeps the encoded
//! response of each completed step: a request equal in every field the step uses gets those
//! bytes back and changes nothing (no new nonce, address or key); one that differs in a used
//! field is a `CONFLICTING_REPLAY` and changes nothing either. A difference in a field the step
//! ignores is no conflict, so that a retry can never block a step whose signature has left.
//!
//! Only a digest of the used fields is kept, as some requests carry a private key share. A
//! SHA-256 of a request with a share is safe to keep: the share alone has 256 bits of entropy,
//! so the digest gives no way back to it.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use bdk_wallet::bitcoin::Psbt;
use bdk_wallet::bitcoin::hashes::{Hash as _, sha256};
use prost::Message;
use protocol::custom_payout;
use tonic::Result;
use zeroize::Zeroizing;

use crate::error::{self, Reason};
use crate::pb::musigrpc::{
    BumpFeeRequest, CloseTradeRequest, CustomCloseTradeRequest, CustomPayoutPsbtRequest,
    DepositTxSignatureRequest, NonceSharesRequest, PartialSignaturesRequest, PubKeySharesRequest,
    PublishWarningTxRequest, SwapTxSignatureRequest,
};

/// A step of a trade, as the table of ADR-0009 D4 names it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum Step {
    InitTrade,
    GetNonceShares,
    GetPartialSignatures { buyer_ready_to_release: bool },
    SignDepositTx,
    SignSwapTx { seller_ready_to_release: bool },
    CloseTrade(CloseBranch),
    SignCustomPayoutTx,
    CustomCloseTrade,
    PublishWarningTx,
    BumpFee(i32, u64),
}

/// The three ways to close a trade; whether another may follow is the state machine's answer.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum CloseBranch {
    PeerShare,
    SuppliedSwapTx,
    Forced,
}

/// A request that is one step of a trade, with the digest of the fields that step uses.
pub(crate) trait StepRequest {
    fn step(&self) -> (Step, sha256::Hash);
}

fn digest(used: &impl Message) -> sha256::Hash {
    sha256::Hash::hash(&used.encode_to_vec())
}

/// Every field is used.
// Skipped: rustfmt over changed lines only re-indents a macro body on every run.
#[rustfmt::skip]
macro_rules! impl_whole_request_step {
    ($request_type:ty, $step:expr) => {
        impl StepRequest for $request_type {
            fn step(&self) -> (Step, sha256::Hash) {
                ($step, digest(self))
            }
        }
    };
}

impl_whole_request_step!(PubKeySharesRequest, Step::InitTrade);
impl_whole_request_step!(NonceSharesRequest, Step::GetNonceShares);
impl_whole_request_step!(DepositTxSignatureRequest, Step::SignDepositTx);
impl_whole_request_step!(CustomPayoutPsbtRequest, Step::SignCustomPayoutTx);
impl_whole_request_step!(PublishWarningTxRequest, Step::PublishWarningTx);

impl StepRequest for BumpFeeRequest {
    /// One step per tx kind and target, so that a higher target is a new step, not a conflict.
    fn step(&self) -> (Step, sha256::Hash) {
        let step = Step::BumpFee(self.tx_kind, self.target_fee_rate);
        (step, digest(self))
    }
}

impl StepRequest for PartialSignaturesRequest {
    /// With `buyerReadyToRelease`, only the trade id and the flag are used (2693220).
    fn step(&self) -> (Step, sha256::Hash) {
        let step = Step::GetPartialSignatures {
            buyer_ready_to_release: self.buyer_ready_to_release,
        };
        if self.buyer_ready_to_release {
            let used = Self {
                trade_id: self.trade_id.clone(),
                buyer_ready_to_release: true,
                ..Self::default()
            };
            (step, digest(&used))
        } else {
            (step, digest(self))
        }
    }
}

impl StepRequest for SwapTxSignatureRequest {
    /// With `sellerReadyToRelease`, the peer's partial signature is ignored (2693220).
    fn step(&self) -> (Step, sha256::Hash) {
        let step = Step::SignSwapTx {
            seller_ready_to_release: self.seller_ready_to_release,
        };
        if self.seller_ready_to_release {
            let used = Self {
                trade_id: self.trade_id.clone(),
                seller_ready_to_release: true,
                ..Self::default()
            };
            (step, digest(&used))
        } else {
            (step, digest(self))
        }
    }
}

impl StepRequest for CloseTradeRequest {
    /// The branch is the first of peer share, supplied Swap Tx and neither (forced) that the
    /// request has, as in the handler; it uses its own field and the Penalty Tx fee rate.
    fn step(&self) -> (Step, sha256::Hash) {
        let (branch, used) = if self.my_output_peers_prv_key_share.is_some() {
            let used = Self {
                swap_tx: None,
                ..self.clone()
            };
            (CloseBranch::PeerShare, used)
        } else if self.swap_tx.is_some() {
            (CloseBranch::SuppliedSwapTx, self.clone())
        } else {
            (CloseBranch::Forced, self.clone())
        };
        (Step::CloseTrade(branch), digest(&used))
    }
}

impl StepRequest for CustomCloseTradeRequest {
    /// Only our unsigned tx and the peer's signatures are used (ADR-0006 D5): a PSBT that differs
    /// in a field the step ignores is the same request. One that does not parse is used whole.
    fn step(&self) -> (Step, sha256::Hash) {
        let used = used_peer_psbt(&self.peers_custom_payout_psbt).map_or_else(
            || self.clone(),
            |psbt| Self {
                trade_id: self.trade_id.clone(),
                peers_custom_payout_psbt: psbt,
            },
        );
        (Step::CustomCloseTrade, digest(&used))
    }
}

/// The unsigned tx and the script signatures of a peer's custom payout PSBT, as a PSBT.
fn used_peer_psbt(bytes: &[u8]) -> Option<Vec<u8>> {
    let peers = custom_payout::parse_peer_psbt(bytes).ok()?;
    let mut used = Psbt::from_unsigned_tx(peers.unsigned_tx).ok()?;
    for (input, peers_input) in used.inputs.iter_mut().zip(peers.inputs) {
        input.tap_script_sigs = peers_input.tap_script_sigs;
    }
    Some(used.serialize())
}

struct StoredStep {
    used_fields: sha256::Hash,
    /// Wiped on drop: a `CloseTrade` response carries a private key share.
    response: Zeroizing<Vec<u8>>,
}

/// The completed steps of every trade. Kept for the daemon's lifetime: dropping the steps of a
/// closed trade waits for the trade-store lifecycle (ADR-0004), as a trade model is kept as long.
#[derive(Default)]
pub(crate) struct StepStore {
    steps: Mutex<HashMap<(String, Step), StoredStep>>,
}

/// What a request finds in the store.
pub(crate) enum Replay<Res> {
    /// The step has not completed yet.
    New,
    /// The stored response of the step, decoded.
    Stored(Res),
    /// The step completed with another request.
    Conflict,
}

impl StepStore {
    pub(crate) fn lookup<Res: Message + Default>(
        &self,
        trade_id: &str,
        (step, used_fields): (Step, sha256::Hash),
    ) -> Result<Replay<Res>> {
        // Inserts and reads are single map operations, so a poisoned map is still whole.
        let steps = self.steps.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(stored) = steps.get(&(trade_id.to_owned(), step)) else {
            return Ok(Replay::New);
        };
        if stored.used_fields != used_fields {
            return Ok(Replay::Conflict);
        }
        let response = Res::decode(stored.response.as_slice()).map_err(|e| {
            error::status(
                Reason::InternalError,
                format!("the stored response of the step is unreadable: {e}"),
            )
        })?;
        Ok(Replay::Stored(response))
    }

    pub(crate) fn record(
        &self,
        trade_id: &str,
        (step, used_fields): (Step, sha256::Hash),
        response: &impl Message,
    ) {
        self.steps
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                (trade_id.to_owned(), step),
                StoredStep {
                    used_fields,
                    response: Zeroizing::new(response.encode_to_vec()),
                },
            );
    }

    /// The stored response of `step` if it completed with an equal request,
    /// `CONFLICTING_REPLAY` if with another, else nothing.
    pub(crate) fn replayed<Res: Message + Default>(
        &self,
        trade_id: &str,
        step: (Step, sha256::Hash),
    ) -> Result<Option<Res>> {
        match self.lookup(trade_id, step)? {
            Replay::Stored(response) => Ok(Some(response)),
            Replay::Conflict => Err(error::status(
                Reason::ConflictingReplay,
                format!("{:?} already completed with a different request", step.0),
            )),
            Replay::New => Ok(None),
        }
    }

    /// Runs `step`, the step of a request, once: as [`Self::replayed`] if it completed, else
    /// `run`, whose response is stored if it succeeds. The caller holds the trade's lock across
    /// the call, so that two equal requests cannot both run.
    pub(crate) fn run<Res: Message + Default>(
        &self,
        trade_id: &str,
        step: (Step, sha256::Hash),
        run: impl FnOnce() -> Result<Res>,
    ) -> Result<Res> {
        if let Some(response) = self.replayed(trade_id, step)? {
            return Ok(response);
        }
        let response = run()?;
        self.record(trade_id, step, &response);
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::pb::musigrpc::{
        NonceSharesMessage, PartialSignaturesMessage, SwapTxSignatureResponse,
    };

    #[test]
    fn a_custom_close_uses_only_the_unsigned_tx_and_the_peers_signatures() {
        // ADR-0009 D4 for CustomCloseTrade (ADR-0006 D5): a field the step ignores makes no new
        // request, another signature does, and bytes that are no PSBT are used whole.
        use bdk_wallet::bitcoin::taproot::{Signature, TapLeafHash};
        use bdk_wallet::bitcoin::{
            Amount, Psbt, ScriptBuf, Transaction, TxIn, TxOut, XOnlyPublicKey,
        };
        let key: XOnlyPublicKey =
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                .parse()
                .unwrap();
        let tx = Transaction {
            version: bdk_wallet::bitcoin::transaction::Version::TWO,
            lock_time: bdk_wallet::bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        let sig = |byte| Signature::from_slice(&[byte; 64]).unwrap();
        psbt.inputs[0]
            .tap_script_sigs
            .insert((key, TapLeafHash::all_zeros()), sig(1));
        let step = |psbt: &Psbt| {
            CustomCloseTradeRequest {
                trade_id: "t".to_owned(),
                peers_custom_payout_psbt: psbt.serialize(),
            }
            .step()
        };
        let mut ignored = psbt.clone();
        ignored.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::ONE_SAT,
            script_pubkey: ScriptBuf::new(),
        });
        ignored.inputs[0].tap_internal_key = Some(key);
        assert_eq!(step(&ignored), step(&psbt));
        let mut other = psbt.clone();
        other.inputs[0]
            .tap_script_sigs
            .insert((key, TapLeafHash::all_zeros()), sig(2));
        assert_ne!(step(&other), step(&psbt));
        let garbage = CustomCloseTradeRequest {
            trade_id: "t".to_owned(),
            peers_custom_payout_psbt: vec![1, 2, 3],
        };
        assert_eq!(garbage.step(), (Step::CustomCloseTrade, digest(&garbage)));
    }

    fn partial_signatures(
        trade_id: &str,
        released: bool,
        nonce_byte: u8,
    ) -> PartialSignaturesRequest {
        PartialSignaturesRequest {
            trade_id: trade_id.to_owned(),
            peers_nonce_shares: Some(NonceSharesMessage {
                swap_tx_input_nonce_share: vec![nonce_byte; 66],
                ..NonceSharesMessage::default()
            }),
            redirection_receivers: vec![],
            buyer_ready_to_release: released,
        }
    }

    fn response(byte: u8) -> PartialSignaturesMessage {
        PartialSignaturesMessage {
            peers_claim_tx_input_partial_signature: vec![byte; 32],
            ..PartialSignaturesMessage::default()
        }
    }

    /// INV-0009-10, for the store: equal used fields replay the stored bytes without running the
    /// step, a differing used field conflicts without running it, a differing ignored field
    /// replays, both modes are separate steps, and a failed step is not stored.
    #[test]
    fn a_completed_step_is_replayed_and_never_run_twice() {
        let store = StepStore::default();
        let runs = Cell::new(0);
        let step = |request: &PartialSignaturesRequest, byte: u8| {
            store.run(&request.trade_id, request.step(), || {
                runs.set(runs.get() + 1);
                Ok(response(byte))
            })
        };

        let first = step(&partial_signatures("t", false, 1), 1).unwrap();
        let again = step(&partial_signatures("t", false, 1), 2).unwrap();
        assert_eq!(
            again.encode_to_vec(),
            first.encode_to_vec(),
            "byte-identical"
        );
        assert_eq!(runs.get(), 1);

        let conflict = step(&partial_signatures("t", false, 9), 3).unwrap_err();
        assert_eq!(
            error::detail(&conflict).map(|d| d.reason()),
            Some(Reason::ConflictingReplay)
        );
        assert_eq!(runs.get(), 1);

        // The release mode is a step of its own, and ignores the nonce shares.
        let released = step(&partial_signatures("t", true, 1), 4).unwrap();
        assert_eq!(released, response(4));
        let released_again = step(&partial_signatures("t", true, 9), 5).unwrap();
        assert_eq!(released_again, response(4));
        assert_eq!(runs.get(), 2);

        // Another trade is another step.
        assert_eq!(
            step(&partial_signatures("u", false, 1), 6).unwrap(),
            response(6)
        );
        assert_eq!(runs.get(), 3);
    }

    #[test]
    fn a_failed_step_is_not_stored_and_can_be_retried() {
        let store = StepStore::default();
        let request = partial_signatures("t", false, 1);
        let failed: Result<PartialSignaturesMessage> = store.run("t", request.step(), || {
            Err(error::status(Reason::DaemonNotReady, "later"))
        });
        assert!(failed.is_err());
        let changed = partial_signatures("t", false, 2);
        assert_eq!(
            store.run("t", changed.step(), || Ok(response(1))).unwrap(),
            response(1)
        );
    }

    #[test]
    fn release_steps_use_only_the_trade_id_and_the_flag() {
        let sign = |share: u8, released: bool| SwapTxSignatureRequest {
            trade_id: "t".to_owned(),
            swap_tx_input_peers_partial_signature: vec![share; 32],
            seller_ready_to_release: released,
        };
        assert_eq!(sign(1, true).step(), sign(2, true).step());
        assert_ne!(sign(1, false).step(), sign(2, false).step());
        assert_ne!(sign(1, true).step().0, sign(1, false).step().0);

        let store = StepStore::default();
        let first = store
            .run("t", sign(1, true).step(), || {
                Ok(SwapTxSignatureResponse {
                    peer_output_prv_key_share: Some(vec![7; 32]),
                })
            })
            .unwrap();
        let replayed: SwapTxSignatureResponse = store
            .run("t", sign(2, true).step(), || {
                panic!("a released share is never computed twice")
            })
            .unwrap();
        assert_eq!(replayed, first);
    }

    #[test]
    fn a_bump_is_one_step_per_tx_kind_and_target() {
        let bump = |tx_kind: i32, target_fee_rate: u64| BumpFeeRequest {
            trade_id: "t".to_owned(),
            tx_kind,
            target_fee_rate,
        };
        assert_eq!(bump(1, 2_000).step(), bump(1, 2_000).step());
        assert_ne!(bump(1, 2_000).step().0, bump(1, 2_001).step().0);
        assert_ne!(bump(1, 2_000).step().0, bump(2, 2_000).step().0);
    }

    #[test]
    fn each_close_branch_is_a_step_that_uses_its_own_field_and_the_fee_rate() {
        let close =
            |share: Option<u8>, swap_tx: Option<u8>, fee_rate: Option<u64>| CloseTradeRequest {
                trade_id: "t".to_owned(),
                my_output_peers_prv_key_share: share.map(|b| vec![b; 32]),
                swap_tx: swap_tx.map(|b| vec![b; 10]),
                penalty_tx_fee_rate: fee_rate,
            };
        let (peer_share, _) = close(Some(1), None, None).step();
        let (supplied, _) = close(None, Some(1), None).step();
        let (forced, _) = close(None, None, None).step();
        assert_eq!(peer_share, Step::CloseTrade(CloseBranch::PeerShare));
        assert_eq!(supplied, Step::CloseTrade(CloseBranch::SuppliedSwapTx));
        assert_eq!(forced, Step::CloseTrade(CloseBranch::Forced));

        // The handler ignores a Swap Tx next to a peer share, and so does the step.
        assert_eq!(
            close(Some(1), None, None).step(),
            close(Some(1), Some(2), None).step()
        );
        assert_ne!(
            close(Some(1), None, None).step(),
            close(Some(2), None, None).step()
        );
        assert_ne!(
            close(Some(1), None, Some(250)).step(),
            close(Some(1), None, Some(251)).step()
        );
    }
}
