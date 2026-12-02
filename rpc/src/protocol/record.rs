//! The stored form of a [`TradeModel`] (ADR-0004 D3): a `trade_store.proto` record that holds
//! every field of the model, secret key shares included, and never a secret nonce. Decoding checks
//! what one field determines of another (in `protocol`), so a damaged record is refused rather
//! than loaded. A record and the buffers it is encoded into hold secrets: callers keep the
//! encoded bytes in [`Zeroizing`] buffers, and the decoded message's secret fields are wiped.

use std::sync::Arc;

use bdk_wallet::bitcoin::address::NetworkUnchecked;
use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::{
    Address, Amount, BlockHash, FeeRate, Network, OutPoint, Psbt, TapSighash, Transaction, TxOut,
    Txid, XOnlyPublicKey, consensus, relative, taproot,
};
use bdk_wallet::miniscript::{DefiniteDescriptorKey, Descriptor};
use musig2::adaptor::AdaptorSignature;
use musig2::secp::{MaybePoint, MaybeScalar, Point, Scalar};
use musig2::{AggNonce, BinaryEncoding as _, KeyAggContext, PubNonce};
use prost::Message as _;
use protocol::fees::FeeRateRange;
use protocol::multisig::{
    KeyCtx, KeyCtxParts, KeyPairParts, SigCtx, SigCtxParts, TweakedKeyCtxParts,
};
use protocol::receiver::{Receiver, ReceiverList};
use protocol::state::{StoreFact, TradeErrorState, TradeState};
use protocol::timelocks::{TimelockParams, TimingPolicy};
use protocol::transaction::{
    CustomPayoutTxBuilder, CustomPayoutTxParts, DepositTxBuilder, DepositTxParts,
    ForwardingTxBuilder, ForwardingTxParts, RedirectTxBuilder, RedirectTxParts, TxOutput,
    WarningTxBuilder, WarningTxParts,
};
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};

use super::{
    AgreedFeeRates, ArbitrationTxs, ClaimTx, CustomPayoutTx, DepositTx, FeeAgreement, Keys,
    PenaltyTx, RedirectTx, Role, SwapTx, TradeModel, WarningTx,
};
use crate::chain_engine::SendOutcome;
use crate::pb::trade_store as pb;

/// The version of [`pb::TradeRecord`] this build writes and reads.
pub const RECORD_VERSION: u32 = 1;

/// Why a record cannot be loaded. It names the field, never its value.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum RecordError {
    #[error("record is not a valid trade store message")]
    Decode,
    #[error("unsupported record version {0}")]
    Version(u32),
    #[error("invalid field: {0}")]
    Field(&'static str),
    #[error("inconsistent field: {0}")]
    Inconsistent(&'static str),
}

type Result<T, E = RecordError> = std::result::Result<T, E>;

impl TradeModel {
    /// The model as a store record, in a buffer that is wiped on drop.
    pub fn encode_record(&self) -> Zeroizing<Vec<u8>> {
        let mut record = self.to_record();
        let bytes = Zeroizing::new(record.encode_to_vec());
        wipe_secrets(&mut record);
        bytes
    }

    /// The model of a store record.
    pub fn decode_record(bytes: &[u8]) -> Result<Self> {
        let mut record = pb::TradeRecord::decode(bytes).map_err(|_| RecordError::Decode)?;
        let model = Self::from_record(&record);
        wipe_secrets(&mut record);
        model
    }

    fn to_record(&self) -> pb::TradeRecord {
        pb::TradeRecord {
            record_version: RECORD_VERSION,
            trade_id: self.trade_id.clone(),
            role: role_name(self.my_role).to_owned(),
            network: self.network.to_core_arg().to_owned(),
            state: self.state.stored_name().to_owned(),
            error_state: self.error_state.as_ref().map(error_state_record),
            start_height: self.start_height,
            timing_policy: Some(timing_record(self.timing)),
            fee_agreement: self.fee_agreement.as_ref().map(fee_agreement_record),
            redirect_receiver_bound: self.redirect_receiver_bound,
            redirect_reserve_released: self.redirect_reserve_released,
            deposit_clock_tip: self.deposit_clock,
            seller_released_tip: self.released_tip,
            custom_payout_last_send: self
                .custom_payout_last_send
                .and_then(send_outcome_name)
                .map(str::to_owned),
            custom_payout_signed_tx: self
                .custom_payout_tx
                .signed_tx
                .as_ref()
                .map(consensus::serialize),
            keys: Some(pb::Keys {
                buyer_payout_ctx: Some(key_ctx_record(&self.keys.buyer_payout_ctx)),
                seller_payout_ctx: Some(key_ctx_record(&self.keys.seller_payout_ctx)),
                my_multisig_script_key: self.keys.my_multisig_script_key.map(xonly_bytes),
                peers_multisig_script_key: self.keys.peers_multisig_script_key.map(xonly_bytes),
            }),
            deposit_tx: Some(deposit_record(self.deposit_tx.builder.to_parts())),
            swap_tx: Some(pb::SwapTx {
                builder: Some(forwarding_record(self.swap_tx.builder.to_parts())),
                input_sighash: self
                    .swap_tx
                    .input_sighash
                    .map(|h| h.to_byte_array().to_vec()),
                input_sig_ctx: Some(sig_ctx_record(&self.swap_tx.input_sig_ctx)),
            }),
            penalty_tx: Some(pb::PenaltyTx {
                builder: Some(forwarding_record(self.penalty_tx.builder.to_parts())),
                input_sig_ctx: Some(sig_ctx_record(&self.penalty_tx.input_sig_ctx)),
                signed_tx: self.penalty_tx.signed_tx.as_ref().map(consensus::serialize),
            }),
            custom_payout_tx: Some(custom_payout_record(
                self.custom_payout_tx.builder.to_parts(),
            )),
            buyer_txs: Some(arbitration_record(&self.buyer_txs)),
            seller_txs: Some(arbitration_record(&self.seller_txs)),
        }
    }

    fn from_record(record: &pb::TradeRecord) -> Result<Self> {
        if record.record_version != RECORD_VERSION {
            return Err(RecordError::Version(record.record_version));
        }
        let my_role = role_of(&record.role).ok_or(RecordError::Field("role"))?;
        let network =
            Network::from_core_arg(&record.network).map_err(|_| RecordError::Field("network"))?;
        let state =
            TradeState::from_stored_name(&record.state).ok_or(RecordError::Field("state"))?;
        let keys = record.keys.as_ref().ok_or(RecordError::Field("keys"))?;
        let am_buyer = matches!(my_role, Role::BuyerAsMaker | Role::BuyerAsTaker);
        let swap = record
            .swap_tx
            .as_ref()
            .ok_or(RecordError::Field("swap_tx"))?;
        let penalty = record
            .penalty_tx
            .as_ref()
            .ok_or(RecordError::Field("penalty_tx"))?;
        let buyer_txs = arbitration_of(record.buyer_txs.as_ref(), network)?;
        let seller_txs = arbitration_of(record.seller_txs.as_ref(), network)?;
        let timelocks = timelocks_of(&buyer_txs, &seller_txs)?;
        let timing = timing_of(record.timing_policy.as_ref(), network, timelocks)?;
        Ok(Self {
            trade_id: record.trade_id.clone(),
            my_role,
            network,
            state,
            error_state: record
                .error_state
                .as_ref()
                .map(error_state_of)
                .transpose()?,
            start_height: record.start_height,
            timelocks,
            timing,
            keys: Keys {
                am_buyer,
                buyer_payout_ctx: key_ctx_of(keys.buyer_payout_ctx.as_ref())?,
                seller_payout_ctx: key_ctx_of(keys.seller_payout_ctx.as_ref())?,
                my_multisig_script_key: opt(keys.my_multisig_script_key.as_deref(), xonly_of)?,
                peers_multisig_script_key: opt(
                    keys.peers_multisig_script_key.as_deref(),
                    xonly_of,
                )?,
            },
            deposit_tx: DepositTx {
                builder: DepositTxBuilder::from_parts(deposit_of(
                    record.deposit_tx.as_ref(),
                    network,
                )?),
            },
            swap_tx: SwapTx {
                builder: ForwardingTxBuilder::from_parts(forwarding_of(
                    swap.builder.as_ref(),
                    network,
                )?),
                input_sighash: opt(swap.input_sighash.as_deref(), sighash_of)?,
                input_sig_ctx: sig_ctx_of(swap.input_sig_ctx.as_ref())?,
            },
            penalty_tx: PenaltyTx {
                builder: ForwardingTxBuilder::from_parts(forwarding_of(
                    penalty.builder.as_ref(),
                    network,
                )?),
                input_sig_ctx: sig_ctx_of(penalty.input_sig_ctx.as_ref())?,
                signed_tx: opt(penalty.signed_tx.as_deref(), tx_of)?,
            },
            custom_payout_tx: custom_payout_tx_of(record, network)?,
            buyer_txs,
            seller_txs,
            fee_agreement: record
                .fee_agreement
                .as_ref()
                .map(fee_agreement_of)
                .transpose()?,
            redirect_receiver_bound: record
                .redirect_receiver_bound
                .map(|bound| {
                    (1..=protocol::fees::MAX_REDIRECT_RECEIVERS)
                        .contains(&bound)
                        .then_some(bound)
                        .ok_or(RecordError::Field("redirect_receiver_bound"))
                })
                .transpose()?,
            redirect_reserve_released: record.redirect_reserve_released,
            deposit_clock: record.deposit_clock_tip,
            deposit_seen: false,
            pending_release_tip: None,
            released_tip: record.seller_released_tip.filter(|_| !am_buyer),
            custom_payout_last_send: record
                .custom_payout_last_send
                .as_deref()
                .and_then(send_outcome_of),
        })
    }
}

/// The stored name of a known send outcome; an unknown one is never stored.
const fn send_outcome_name(outcome: SendOutcome) -> Option<&'static str> {
    match outcome {
        SendOutcome::Sent => Some("Sent"),
        SendOutcome::Refused => Some("Refused"),
        SendOutcome::Unknown => None,
    }
}

/// A stored send outcome. Another value loads as none: the status then reads as after a restart
/// before this field, and refusing the record would leave the trade unwatched for a hint.
fn send_outcome_of(name: &str) -> Option<SendOutcome> {
    match name {
        "Sent" => Some(SendOutcome::Sent),
        "Refused" => Some(SendOutcome::Refused),
        _ => None,
    }
}

fn fee_agreement_record(agreement: &FeeAgreement) -> pb::FeeAgreement {
    let range = |range: FeeRateRange| pb::FeeRateRange {
        min: range.min().to_sat_per_kwu(),
        max: range.max().to_sat_per_kwu(),
    };
    pb::FeeAgreement {
        deposit_range: Some(range(agreement.deposit_range)),
        prepared_range: Some(range(agreement.prepared_range)),
        deposit_rate: agreement.rates.map(|r| r.deposit.to_sat_per_kwu()),
        prepared_rate: agreement.rates.map(|r| r.prepared.to_sat_per_kwu()),
    }
}

/// A stored agreement, refused unless its ranges are well formed and its rates, if any, lie in
/// them, as the steps that wrote it checked. The floor and the cap of this release are not
/// applied: they may move before mainnet, and a trade agreed under others must still load, or it
/// would not be watched. `GetNonceShares` checks each rate it takes against them.
fn fee_agreement_of(record: &pb::FeeAgreement) -> Result<FeeAgreement> {
    let field = RecordError::Field("fee agreement");
    let range = |range: Option<&pb::FeeRateRange>| {
        let range = range.ok_or(RecordError::Field("fee agreement"))?;
        FeeRateRange::stored(
            FeeRate::from_sat_per_kwu(range.min),
            FeeRate::from_sat_per_kwu(range.max),
        )
        .map_err(|_| RecordError::Field("fee agreement"))
    };
    let deposit_range = range(record.deposit_range.as_ref())?;
    let prepared_range = range(record.prepared_range.as_ref())?;
    let rates = match (record.deposit_rate, record.prepared_rate) {
        (None, None) => None,
        (Some(deposit), Some(prepared)) => Some(AgreedFeeRates {
            deposit: FeeRate::from_sat_per_kwu(deposit),
            prepared: FeeRate::from_sat_per_kwu(prepared),
        }),
        _ => return Err(field),
    };
    let outside = rates.is_some_and(|rates| {
        !deposit_range.contains(rates.deposit) || !prepared_range.contains(rates.prepared)
    });
    if outside {
        return Err(RecordError::Inconsistent("fee agreement"));
    }
    Ok(FeeAgreement {
        deposit_range,
        prepared_range,
        rates,
    })
}

/// The lock values of a stored trade, read from its own builders, which hold the same three for
/// the txs of both traders (ADR-0002 D3 (e)). They are checked, as they did not come from the
/// profile.
fn timelocks_of(buyer_txs: &ArbitrationTxs, seller_txs: &ArbitrationTxs) -> Result<TimelockParams> {
    let height = |lock: Option<&relative::LockTime>| match lock {
        Some(relative::LockTime::Blocks(height)) => Ok(height.value()),
        _ => Err(RecordError::Field("lock time")),
    };
    let of = |txs: &ArbitrationTxs| -> Result<TimelockParams> {
        Ok(TimelockParams {
            warning: height(txs.warning.builder.lock_time().ok())?,
            redirect: height(txs.redirect.builder.lock_time().ok())?,
            claim: height(txs.claim.builder.lock_time().ok())?,
        })
    };
    let timelocks = of(buyer_txs)?;
    if of(seller_txs)? != timelocks {
        return Err(RecordError::Inconsistent("lock times"));
    }
    timelocks
        .check()
        .map_err(|_| RecordError::Field("lock times"))?;
    // Locks that keep their own bounds but not the margins of the running binary's policy load,
    // and the trade is served degraded (ADR-0004 D3, `TradeModel::fits_network_margins`).
    Ok(timelocks)
}

const fn timing_record(timing: TimingPolicy) -> pb::TimingPolicy {
    pb::TimingPolicy {
        swap_margin: timing.swap_margin as u32,
        g_wait: timing.g_wait as u32,
        response_margin: timing.response_margin as u32,
        message_grace: timing.message_grace as u32,
    }
}

/// The timing policy of a stored trade. A record written before the policy was stored takes the
/// profile of its network: the policy is local and in no tx, so no peer depends on its value.
fn timing_of(
    record: Option<&pb::TimingPolicy>,
    network: Network,
    timelocks: TimelockParams,
) -> Result<TimingPolicy> {
    let field = |value: u32| u16::try_from(value).map_err(|_| RecordError::Field("timing policy"));
    let timing = match record {
        Some(r) => TimingPolicy {
            swap_margin: field(r.swap_margin)?,
            g_wait: field(r.g_wait)?,
            response_margin: field(r.response_margin)?,
            message_grace: field(r.message_grace)?,
        },
        None => protocol::timelocks::profile(network).timing,
    };
    timing
        .check(&timelocks)
        .map_err(|_| RecordError::Inconsistent("timing policy"))?;
    Ok(timing)
}

/// Fails to compile if one of the types holds a `Debug` impl (INV-0004-18): a record, its secret
/// parts and the protocol parts they come from must never reach a log.
macro_rules! assert_no_debug {
    ($($ty:ty),* $(,)?) => {
        const _: () = {
            trait NoDebug<A> {
                const OK: () = ();
            }
            impl<T: ?Sized> NoDebug<()> for T {}
            struct HasDebug;
            impl<T: ?Sized + std::fmt::Debug> NoDebug<HasDebug> for T {}
            $(let () = <$ty as NoDebug<_>>::OK;)*
        };
    };
}

assert_no_debug!(
    TradeModel,
    Keys,
    PenaltyTx,
    pb::TradeRecord,
    pb::Keys,
    pb::KeyCtx,
    pb::KeyPair,
    pb::SigCtx,
    KeyCtx,
    KeyCtxParts,
    protocol::multisig::KeyPair,
    KeyPairParts,
    SigCtx,
    SigCtxParts,
    protocol::multisig::TweakedKeyCtx,
    TweakedKeyCtxParts,
);

/// Overwrites the secret fields of a record: our key shares, a received peer share, the full
/// payout key, and the key share of every signing context.
fn wipe_secrets(record: &mut pb::TradeRecord) {
    fn wipe_key_ctx(ctx: Option<&mut pb::KeyCtx>) {
        let Some(ctx) = ctx else { return };
        for pair in [
            &mut ctx.my_key_share,
            &mut ctx.peers_key_share,
            &mut ctx.aggregated_key,
        ]
        .into_iter()
        .flatten()
        {
            pair.prv_key.zeroize();
        }
    }
    fn wipe_sig_ctx(ctx: Option<&mut pb::SigCtx>) {
        if let Some(ctx) = ctx {
            ctx.my_prv_key.zeroize();
        }
    }
    if let Some(keys) = &mut record.keys {
        wipe_key_ctx(keys.buyer_payout_ctx.as_mut());
        wipe_key_ctx(keys.seller_payout_ctx.as_mut());
    }
    if let Some(swap) = &mut record.swap_tx {
        wipe_sig_ctx(swap.input_sig_ctx.as_mut());
    }
    if let Some(penalty) = &mut record.penalty_tx {
        wipe_sig_ctx(penalty.input_sig_ctx.as_mut());
    }
    for txs in [&mut record.buyer_txs, &mut record.seller_txs]
        .into_iter()
        .flatten()
    {
        if let Some(warning) = &mut txs.warning {
            wipe_sig_ctx(warning.buyer_input_sig_ctx.as_mut());
            wipe_sig_ctx(warning.seller_input_sig_ctx.as_mut());
        }
        if let Some(redirect) = &mut txs.redirect {
            wipe_sig_ctx(redirect.input_sig_ctx.as_mut());
        }
        if let Some(claim) = &mut txs.claim {
            wipe_sig_ctx(claim.input_sig_ctx.as_mut());
        }
    }
}

/// The stable stored name of a role.
pub const fn role_name(role: Role) -> &'static str {
    match role {
        Role::SellerAsMaker => "SellerAsMaker",
        Role::SellerAsTaker => "SellerAsTaker",
        Role::BuyerAsMaker => "BuyerAsMaker",
        Role::BuyerAsTaker => "BuyerAsTaker",
    }
}

fn role_of(name: &str) -> Option<Role> {
    [
        Role::SellerAsMaker,
        Role::SellerAsTaker,
        Role::BuyerAsMaker,
        Role::BuyerAsTaker,
    ]
    .into_iter()
    .find(|&role| role_name(role) == name)
}

fn opt<T>(bytes: Option<&[u8]>, decode: impl FnOnce(&[u8]) -> Result<T>) -> Result<Option<T>> {
    bytes.map(decode).transpose()
}

fn opt_str<T>(text: Option<&str>, decode: impl FnOnce(&str) -> Result<T>) -> Result<Option<T>> {
    text.map(decode).transpose()
}

fn error_state_record(error_state: &TradeErrorState) -> pb::ErrorState {
    let mut record = pb::ErrorState {
        name: error_state.stored_name().to_owned(),
        ..pb::ErrorState::default()
    };
    match error_state {
        TradeErrorState::ConflictingWarning {
            own_txid,
            confirmed_txid,
            block,
        }
        | TradeErrorState::ConflictingCustomPayout {
            own_txid,
            confirmed_txid,
            block,
        }
        | TradeErrorState::ConflictingSwap {
            own_txid,
            confirmed_txid,
            block,
        } => {
            record.own_txid = Some(own_txid.to_byte_array().to_vec());
            record.confirmed_txid = Some(confirmed_txid.to_byte_array().to_vec());
            record.block = Some(block.to_byte_array().to_vec());
        }
        TradeErrorState::Reorged { txid, block } => {
            record.txid = Some(txid.to_byte_array().to_vec());
            record.block = Some(block.to_byte_array().to_vec());
        }
        TradeErrorState::StaleStore { missing_facts } => {
            record.missing_facts = missing_facts
                .iter()
                .map(|f| f.stored_name().to_owned())
                .collect();
        }
    }
    record
}

fn error_state_of(record: &pb::ErrorState) -> Result<TradeErrorState> {
    let txid = |bytes: Option<&Vec<u8>>| txid_of(bytes.ok_or(RecordError::Field("error txid"))?);
    let block = || {
        let bytes = record
            .block
            .as_deref()
            .ok_or(RecordError::Field("error block"))?;
        BlockHash::from_slice(bytes).map_err(|_| RecordError::Field("error block"))
    };
    match record.name.as_str() {
        "ConflictingWarning" => Ok(TradeErrorState::ConflictingWarning {
            own_txid: txid(record.own_txid.as_ref())?,
            confirmed_txid: txid(record.confirmed_txid.as_ref())?,
            block: block()?,
        }),
        "ConflictingCustomPayout" => Ok(TradeErrorState::ConflictingCustomPayout {
            own_txid: txid(record.own_txid.as_ref())?,
            confirmed_txid: txid(record.confirmed_txid.as_ref())?,
            block: block()?,
        }),
        "ConflictingSwap" => Ok(TradeErrorState::ConflictingSwap {
            own_txid: txid(record.own_txid.as_ref())?,
            confirmed_txid: txid(record.confirmed_txid.as_ref())?,
            block: block()?,
        }),
        "Reorged" => Ok(TradeErrorState::Reorged {
            txid: txid(record.txid.as_ref())?,
            block: block()?,
        }),
        "StaleStore" => Ok(TradeErrorState::StaleStore {
            missing_facts: record
                .missing_facts
                .iter()
                .map(|name| StoreFact::from_stored_name(name).ok_or(RecordError::Field("fact")))
                .collect::<Result<_>>()?,
        }),
        _ => Err(RecordError::Field("error state")),
    }
}

fn key_pair_record(pair: &KeyPairParts) -> pb::KeyPair {
    pb::KeyPair {
        pub_key: pair.pub_key.serialize().to_vec(),
        prv_key: pair.prv_key.map(|k| k.serialize().to_vec()),
    }
}

fn key_pair_of(record: &pb::KeyPair) -> Result<KeyPairParts> {
    Ok(KeyPairParts {
        pub_key: point_of(&record.pub_key)?,
        prv_key: opt(record.prv_key.as_deref(), scalar_of)?,
    })
}

fn key_ctx_record(ctx: &KeyCtx) -> pb::KeyCtx {
    let parts = ctx.to_parts();
    pb::KeyCtx {
        my_key_share: parts.my_key_share.as_ref().map(key_pair_record),
        peers_key_share: parts.peers_key_share.as_ref().map(key_pair_record),
        aggregated_key: parts.aggregated_key.as_ref().map(key_pair_record),
    }
}

fn key_ctx_of(record: Option<&pb::KeyCtx>) -> Result<KeyCtx> {
    let record = record.ok_or(RecordError::Field("key context"))?;
    let parts = KeyCtxParts {
        my_key_share: record.my_key_share.as_ref().map(key_pair_of).transpose()?,
        peers_key_share: record
            .peers_key_share
            .as_ref()
            .map(key_pair_of)
            .transpose()?,
        aggregated_key: record
            .aggregated_key
            .as_ref()
            .map(key_pair_of)
            .transpose()?,
    };
    KeyCtx::from_parts(parts).map_err(|_| RecordError::Inconsistent("key context"))
}

fn sig_ctx_record(ctx: &SigCtx) -> pb::SigCtx {
    let parts = ctx.to_parts();
    pb::SigCtx {
        my_prv_key: parts
            .tweaked_key_ctx
            .as_ref()
            .map(|c| c.my_prv_key.serialize().to_vec()),
        key_agg_ctx: parts
            .tweaked_key_ctx
            .as_ref()
            .map(|c| c.key_agg_ctx.to_bytes()),
        adaptor_point: match parts.adaptor_point {
            MaybePoint::Valid(point) => Some(point.serialize().to_vec()),
            MaybePoint::Infinity => None,
        },
        my_nonce_share: parts.my_nonce_share.map(|n| n.to_bytes().to_vec()),
        peers_nonce_share: parts.peers_nonce_share.map(|n| n.to_bytes().to_vec()),
        aggregated_nonce: parts.aggregated_nonce.map(|n| n.to_bytes().to_vec()),
        message: parts.message.map(|m| m.to_byte_array().to_vec()),
        my_partial_sig: parts.my_partial_sig.map(|s| s.serialize().to_vec()),
        peers_partial_sig: parts.peers_partial_sig.map(|s| s.serialize().to_vec()),
        aggregated_sig: parts.aggregated_sig.map(|s| s.to_bytes().to_vec()),
    }
}

fn sig_ctx_of(record: Option<&pb::SigCtx>) -> Result<SigCtx> {
    let record = record.ok_or(RecordError::Field("signing context"))?;
    let tweaked_key_ctx = match (&record.my_prv_key, &record.key_agg_ctx) {
        (Some(prv_key), Some(key_agg_ctx)) => Some(TweakedKeyCtxParts {
            my_prv_key: scalar_of(prv_key)?,
            key_agg_ctx: KeyAggContext::from_bytes(key_agg_ctx)
                .map_err(|_| RecordError::Field("key aggregation context"))?,
        }),
        (None, None) => None,
        _ => return Err(RecordError::Inconsistent("tweaked key context")),
    };
    let parts = SigCtxParts {
        tweaked_key_ctx,
        adaptor_point: match &record.adaptor_point {
            Some(bytes) => MaybePoint::Valid(point_of(bytes)?),
            None => MaybePoint::Infinity,
        },
        my_nonce_share: opt(record.my_nonce_share.as_deref(), |b| {
            PubNonce::from_bytes(b).map_err(|_| RecordError::Field("nonce share"))
        })?,
        peers_nonce_share: opt(record.peers_nonce_share.as_deref(), |b| {
            PubNonce::from_bytes(b).map_err(|_| RecordError::Field("peer nonce share"))
        })?,
        aggregated_nonce: opt(record.aggregated_nonce.as_deref(), |b| {
            AggNonce::from_bytes(b).map_err(|_| RecordError::Field("aggregated nonce"))
        })?,
        message: opt(record.message.as_deref(), sighash_of)?,
        my_partial_sig: opt(record.my_partial_sig.as_deref(), |b| {
            MaybeScalar::from_slice(b).map_err(|_| RecordError::Field("partial signature"))
        })?,
        peers_partial_sig: opt(record.peers_partial_sig.as_deref(), |b| {
            MaybeScalar::from_slice(b).map_err(|_| RecordError::Field("peer partial signature"))
        })?,
        aggregated_sig: opt(record.aggregated_sig.as_deref(), |b| {
            AdaptorSignature::from_bytes(b).map_err(|_| RecordError::Field("aggregated signature"))
        })?,
    };
    SigCtx::from_parts(parts).map_err(|_| RecordError::Inconsistent("signing context"))
}

fn arbitration_record(txs: &ArbitrationTxs) -> pb::ArbitrationTxs {
    pb::ArbitrationTxs {
        warning: Some(pb::WarningTx {
            builder: Some(warning_record(txs.warning.builder.to_parts())),
            buyer_input_sig_ctx: Some(sig_ctx_record(&txs.warning.buyer_input_sig_ctx)),
            seller_input_sig_ctx: Some(sig_ctx_record(&txs.warning.seller_input_sig_ctx)),
        }),
        redirect: Some(pb::RedirectTx {
            builder: Some(redirect_record(txs.redirect.builder.to_parts())),
            input_sig_ctx: Some(sig_ctx_record(&txs.redirect.input_sig_ctx)),
        }),
        claim: Some(pb::ClaimTx {
            builder: Some(forwarding_record(txs.claim.builder.to_parts())),
            input_sig_ctx: Some(sig_ctx_record(&txs.claim.input_sig_ctx)),
        }),
    }
}

fn arbitration_of(record: Option<&pb::ArbitrationTxs>, network: Network) -> Result<ArbitrationTxs> {
    let record = record.ok_or(RecordError::Field("arbitration txs"))?;
    let warning = record
        .warning
        .as_ref()
        .ok_or(RecordError::Field("warning tx"))?;
    let redirect = record
        .redirect
        .as_ref()
        .ok_or(RecordError::Field("redirect tx"))?;
    let claim = record
        .claim
        .as_ref()
        .ok_or(RecordError::Field("claim tx"))?;
    Ok(ArbitrationTxs {
        warning: WarningTx {
            builder: WarningTxBuilder::from_parts(warning_of(warning.builder.as_ref(), network)?),
            buyer_input_sig_ctx: sig_ctx_of(warning.buyer_input_sig_ctx.as_ref())?,
            seller_input_sig_ctx: sig_ctx_of(warning.seller_input_sig_ctx.as_ref())?,
        },
        redirect: RedirectTx {
            builder: RedirectTxBuilder::from_parts(redirect_of(
                redirect.builder.as_ref(),
                network,
            )?),
            input_sig_ctx: sig_ctx_of(redirect.input_sig_ctx.as_ref())?,
        },
        claim: ClaimTx {
            builder: ForwardingTxBuilder::from_parts(forwarding_of(
                claim.builder.as_ref(),
                network,
            )?),
            input_sig_ctx: sig_ctx_of(claim.input_sig_ctx.as_ref())?,
        },
    })
}

fn deposit_record(parts: DepositTxParts) -> pb::DepositTxParts {
    pb::DepositTxParts {
        trade_amount: parts.trade_amount.map(Amount::to_sat),
        buyers_security_deposit: parts.buyers_security_deposit.map(Amount::to_sat),
        sellers_security_deposit: parts.sellers_security_deposit.map(Amount::to_sat),
        buyer_payout_address: parts.buyer_payout_address.map(|a| a.to_string()),
        seller_payout_address: parts.seller_payout_address.map(|a| a.to_string()),
        trade_fee_receivers: parts.trade_fee_receivers.as_deref().map(receivers_record),
        fee_rate: parts.fee_rate.map(FeeRate::to_sat_per_kwu),
        buyers_half_psbt: parts.buyers_half_psbt.map(|p| p.serialize()),
        sellers_half_psbt: parts.sellers_half_psbt.map(|p| p.serialize()),
        psbt: parts.psbt.map(|p| p.serialize()),
        buyer_payout: parts.buyer_payout.as_ref().map(tx_output_record),
        seller_payout: parts.seller_payout.as_ref().map(tx_output_record),
    }
}

fn deposit_of(record: Option<&pb::DepositTxParts>, network: Network) -> Result<DepositTxParts> {
    let r = record.ok_or(RecordError::Field("deposit tx"))?;
    let address = |a: &str| address_of(a, network);
    Ok(DepositTxParts {
        trade_amount: r.trade_amount.map(Amount::from_sat),
        buyers_security_deposit: r.buyers_security_deposit.map(Amount::from_sat),
        sellers_security_deposit: r.sellers_security_deposit.map(Amount::from_sat),
        buyer_payout_address: opt_str(r.buyer_payout_address.as_deref(), address)?,
        seller_payout_address: opt_str(r.seller_payout_address.as_deref(), address)?,
        trade_fee_receivers: r
            .trade_fee_receivers
            .as_ref()
            .map(|l| receivers_of(l, network))
            .transpose()?,
        fee_rate: r.fee_rate.map(FeeRate::from_sat_per_kwu),
        buyers_half_psbt: opt(r.buyers_half_psbt.as_deref(), psbt_of)?,
        sellers_half_psbt: opt(r.sellers_half_psbt.as_deref(), psbt_of)?,
        psbt: opt(r.psbt.as_deref(), psbt_of)?,
        buyer_payout: r.buyer_payout.as_ref().map(tx_output_of).transpose()?,
        seller_payout: r.seller_payout.as_ref().map(tx_output_of).transpose()?,
    })
}

fn warning_record(parts: WarningTxParts) -> pb::WarningTxParts {
    pb::WarningTxParts {
        buyer_input: parts.buyer_input.as_ref().map(tx_output_record),
        seller_input: parts.seller_input.as_ref().map(tx_output_record),
        escrow_address: parts.escrow_address.map(|a| a.to_string()),
        anchor_address: parts.anchor_address.map(|a| a.to_string()),
        lock_time: parts.lock_time.map(|l| l.to_consensus_u32()),
        fee_rate: parts.fee_rate.map(FeeRate::to_sat_per_kwu),
        buyer_input_signature: parts.buyer_input_signature.map(taproot::Signature::to_vec),
        seller_input_signature: parts.seller_input_signature.map(taproot::Signature::to_vec),
        unsigned_tx: parts.unsigned_tx.as_ref().map(consensus::serialize),
        signed_tx: parts.signed_tx.as_ref().map(consensus::serialize),
        txid: parts.txid.map(|t| t.to_byte_array().to_vec()),
    }
}

fn warning_of(record: Option<&pb::WarningTxParts>, network: Network) -> Result<WarningTxParts> {
    let r = record.ok_or(RecordError::Field("warning tx builder"))?;
    let address = |a: &str| address_of(a, network);
    Ok(WarningTxParts {
        buyer_input: r.buyer_input.as_ref().map(tx_output_of).transpose()?,
        seller_input: r.seller_input.as_ref().map(tx_output_of).transpose()?,
        escrow_address: opt_str(r.escrow_address.as_deref(), address)?,
        anchor_address: opt_str(r.anchor_address.as_deref(), address)?,
        lock_time: r.lock_time.map(lock_time_of).transpose()?,
        fee_rate: r.fee_rate.map(FeeRate::from_sat_per_kwu),
        buyer_input_signature: opt(r.buyer_input_signature.as_deref(), signature_of)?,
        seller_input_signature: opt(r.seller_input_signature.as_deref(), signature_of)?,
        unsigned_tx: opt(r.unsigned_tx.as_deref(), tx_of)?,
        signed_tx: opt(r.signed_tx.as_deref(), tx_of)?,
        txid: opt(r.txid.as_deref(), txid_of)?,
    })
}

fn redirect_record(parts: RedirectTxParts) -> pb::RedirectTxParts {
    pb::RedirectTxParts {
        input: parts.input.as_ref().map(tx_output_record),
        receivers: parts.receivers.as_deref().map(receivers_record),
        anchor_address: parts.anchor_address.map(|a| a.to_string()),
        lock_time: parts.lock_time.map(|l| l.to_consensus_u32()),
        input_signature: parts.input_signature.map(taproot::Signature::to_vec),
        unsigned_tx: parts.unsigned_tx.as_ref().map(consensus::serialize),
        signed_tx: parts.signed_tx.as_ref().map(consensus::serialize),
        txid: parts.txid.map(|t| t.to_byte_array().to_vec()),
    }
}

fn redirect_of(record: Option<&pb::RedirectTxParts>, network: Network) -> Result<RedirectTxParts> {
    let r = record.ok_or(RecordError::Field("redirect tx builder"))?;
    Ok(RedirectTxParts {
        input: r.input.as_ref().map(tx_output_of).transpose()?,
        receivers: r
            .receivers
            .as_ref()
            .map(|l| receivers_of(l, network))
            .transpose()?,
        anchor_address: opt_str(r.anchor_address.as_deref(), |a| address_of(a, network))?,
        lock_time: r.lock_time.map(lock_time_of).transpose()?,
        input_signature: opt(r.input_signature.as_deref(), signature_of)?,
        unsigned_tx: opt(r.unsigned_tx.as_deref(), tx_of)?,
        signed_tx: opt(r.signed_tx.as_deref(), tx_of)?,
        txid: opt(r.txid.as_deref(), txid_of)?,
    })
}

fn forwarding_record(parts: ForwardingTxParts) -> pb::ForwardingTxParts {
    pb::ForwardingTxParts {
        input: parts.input.as_ref().map(tx_output_record),
        payout_address: parts.payout_address.map(|a| a.to_string()),
        lock_time: parts.lock_time.map(|l| l.to_consensus_u32()),
        fee_rate: parts.fee_rate.map(FeeRate::to_sat_per_kwu),
        input_signature: parts.input_signature.map(taproot::Signature::to_vec),
        unsigned_tx: parts.unsigned_tx.as_ref().map(consensus::serialize),
        signed_tx: parts.signed_tx.as_ref().map(consensus::serialize),
    }
}

fn forwarding_of(
    record: Option<&pb::ForwardingTxParts>,
    network: Network,
) -> Result<ForwardingTxParts> {
    let r = record.ok_or(RecordError::Field("forwarding tx builder"))?;
    Ok(ForwardingTxParts {
        input: r.input.as_ref().map(tx_output_of).transpose()?,
        payout_address: opt_str(r.payout_address.as_deref(), |a| address_of(a, network))?,
        lock_time: r.lock_time.map(lock_time_of).transpose()?,
        fee_rate: r.fee_rate.map(FeeRate::from_sat_per_kwu),
        input_signature: opt(r.input_signature.as_deref(), signature_of)?,
        unsigned_tx: opt(r.unsigned_tx.as_deref(), tx_of)?,
        signed_tx: opt(r.signed_tx.as_deref(), tx_of)?,
    })
}

fn custom_payout_record(parts: CustomPayoutTxParts) -> pb::CustomPayoutTxParts {
    pb::CustomPayoutTxParts {
        buyer_input: parts.buyer_input.as_ref().map(tx_output_record),
        seller_input: parts.seller_input.as_ref().map(tx_output_record),
        buyer_input_descriptor: parts.buyer_input_descriptor.map(|d| d.to_string()),
        seller_input_descriptor: parts.seller_input_descriptor.map(|d| d.to_string()),
        buyer_payout_address: parts.buyer_payout_address.map(|a| a.to_string()),
        seller_payout_address: parts.seller_payout_address.map(|a| a.to_string()),
        seller_payout_amount_excluding_fee: parts
            .seller_payout_amount_excluding_fee
            .map(Amount::to_sat),
        fee_rate: parts.fee_rate.map(FeeRate::to_sat_per_kwu),
        psbt: parts.psbt.map(|p| p.serialize()),
    }
}

/// The custom payout builder and its stored signed tx, which must verify against our PSBT.
fn custom_payout_tx_of(record: &pb::TradeRecord, network: Network) -> Result<CustomPayoutTx> {
    let builder = CustomPayoutTxBuilder::from_parts(custom_payout_of(
        record.custom_payout_tx.as_ref(),
        network,
    )?);
    let signed_tx = opt(record.custom_payout_signed_tx.as_deref(), tx_of)?;
    if let Some(tx) = &signed_tx {
        builder
            .verify_signed_tx(tx)
            .map_err(|_| RecordError::Field("custom_payout_signed_tx"))?;
    }
    Ok(CustomPayoutTx { builder, signed_tx })
}

fn custom_payout_of(
    record: Option<&pb::CustomPayoutTxParts>,
    network: Network,
) -> Result<CustomPayoutTxParts> {
    let r = record.ok_or(RecordError::Field("custom payout tx builder"))?;
    let address = |a: &str| address_of(a, network);
    Ok(CustomPayoutTxParts {
        buyer_input: r.buyer_input.as_ref().map(tx_output_of).transpose()?,
        seller_input: r.seller_input.as_ref().map(tx_output_of).transpose()?,
        buyer_input_descriptor: opt_str(r.buyer_input_descriptor.as_deref(), descriptor_of)?,
        seller_input_descriptor: opt_str(r.seller_input_descriptor.as_deref(), descriptor_of)?,
        buyer_payout_address: opt_str(r.buyer_payout_address.as_deref(), address)?,
        seller_payout_address: opt_str(r.seller_payout_address.as_deref(), address)?,
        seller_payout_amount_excluding_fee: r
            .seller_payout_amount_excluding_fee
            .map(Amount::from_sat),
        fee_rate: r.fee_rate.map(FeeRate::from_sat_per_kwu),
        psbt: opt(r.psbt.as_deref(), psbt_of)?,
    })
}

fn receivers_record(receivers: &[Receiver]) -> pb::ReceiverList {
    pb::ReceiverList {
        receivers: receivers
            .iter()
            .map(|r| pb::Receiver {
                address: r.address.to_string(),
                amount: r.amount.to_sat(),
            })
            .collect(),
    }
}

fn receivers_of(record: &pb::ReceiverList, network: Network) -> Result<ReceiverList> {
    let receivers = record
        .receivers
        .iter()
        .map(|r| {
            Ok(Receiver {
                address: address_of(&r.address, network)?,
                amount: Amount::from_sat(r.amount),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Arc::from(receivers))
}

fn tx_output_record(output: &TxOutput) -> pb::TxOutput {
    pb::TxOutput {
        txid: output.outpoint.txid.to_byte_array().to_vec(),
        vout: output.outpoint.vout,
        prevout: consensus::serialize(&output.prevout),
    }
}

fn tx_output_of(record: &pb::TxOutput) -> Result<TxOutput> {
    Ok(TxOutput {
        outpoint: OutPoint::new(txid_of(&record.txid)?, record.vout),
        prevout: consensus::deserialize::<TxOut>(&record.prevout)
            .map_err(|_| RecordError::Field("tx output"))?,
    })
}

fn address_of(text: &str, network: Network) -> Result<Address> {
    text.parse::<Address<NetworkUnchecked>>()
        .ok()
        .and_then(|a| a.require_network(network).ok())
        .ok_or(RecordError::Field("address"))
}

fn descriptor_of(text: &str) -> Result<Descriptor<DefiniteDescriptorKey>> {
    text.parse::<Descriptor<DefiniteDescriptorKey>>()
        .map_err(|_| RecordError::Field("descriptor"))
}

fn psbt_of(bytes: &[u8]) -> Result<Psbt> {
    Psbt::deserialize(bytes).map_err(|_| RecordError::Field("psbt"))
}

fn tx_of(bytes: &[u8]) -> Result<Transaction> {
    consensus::deserialize(bytes).map_err(|_| RecordError::Field("tx"))
}

fn txid_of(bytes: &[u8]) -> Result<Txid> {
    Txid::from_slice(bytes).map_err(|_| RecordError::Field("txid"))
}

fn sighash_of(bytes: &[u8]) -> Result<TapSighash> {
    TapSighash::from_slice(bytes).map_err(|_| RecordError::Field("sighash"))
}

fn signature_of(bytes: &[u8]) -> Result<taproot::Signature> {
    taproot::Signature::from_slice(bytes).map_err(|_| RecordError::Field("signature"))
}

fn lock_time_of(value: u32) -> Result<relative::LockTime> {
    relative::LockTime::from_consensus(value).map_err(|_| RecordError::Field("lock time"))
}

fn point_of(bytes: &[u8]) -> Result<Point> {
    Point::from_slice(bytes).map_err(|_| RecordError::Field("public key"))
}

fn scalar_of(bytes: &[u8]) -> Result<Scalar> {
    Scalar::from_slice(bytes).map_err(|_| RecordError::Field("private key"))
}

fn xonly_bytes(key: XOnlyPublicKey) -> Vec<u8> {
    key.serialize().to_vec()
}

fn xonly_of(bytes: &[u8]) -> Result<XOnlyPublicKey> {
    XOnlyPublicKey::from_slice(bytes).map_err(|_| RecordError::Field("script key"))
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::FeeRate;
    use protocol::multisig::{MultisigErrorKind, SigCtx};
    use protocol::state::{ClosureType, TradeState};

    use super::super::ProtocolErrorKind;
    use super::super::trade_tests::{
        FEE_RATE, SECURITY_DEPOSIT, TRADE_AMOUNT, Trade, sign_custom_payout_on_both_sides,
    };
    use super::*;

    type Result<T, E = anyhow::Error> = std::result::Result<T, E>;

    fn restored(model: &TradeModel) -> Result<TradeModel> {
        Ok(TradeModel::decode_record(&model.encode_record())?)
    }

    /// What a model computes and sends, as text, so that a field lost in the record shows as a
    /// difference even where it is lost on both sides of a re-encoding.
    fn behaviour(model: &TradeModel) -> Vec<String> {
        let my_txs = if model.am_buyer() {
            &model.buyer_txs
        } else {
            &model.seller_txs
        };
        let keys = model
            .my_key_shares()
            .map(|k| [k.buyer_payout.serialize(), k.seller_payout.serialize()]);
        let sigs = model.my_partial_signatures_on_peer_txs().map(|s| {
            format!(
                "{:?} {:?} {:?} {:?} {:?} {:?}",
                s.peers_warning_tx_buyer_input_partial_signature.serialize(),
                s.peers_warning_tx_seller_input_partial_signature
                    .serialize(),
                s.peers_redirect_tx_input_partial_signature.serialize(),
                s.peers_claim_tx_input_partial_signature.serialize(),
                s.swap_tx_input_partial_signature
                    .map(MaybeScalar::serialize),
                s.swap_tx_input_sighash,
            )
        });
        let response = model
            .response_to_peers_warning_tx(FeeRate::from_sat_per_kwu(5_000))
            .map(|r| format!("{r:?}"));
        vec![
            format!("{} {:?} {}", model.state, model.my_role, model.start_height),
            format!("{:?} {:?}", model.timelocks, model.timing),
            format!("{keys:?}"),
            format!("{sigs:?}"),
            format!("{:?}", model.deposit_psbt().map(Psbt::serialize)),
            format!("{:?}", my_txs.warning.builder.signed_tx()),
            format!("{:?}", my_txs.redirect.builder.signed_tx()),
            format!("{:?}", my_txs.claim.builder.signed_tx()),
            format!("{:?}", model.signed_swap_tx()),
            format!("{:?}", model.signed_penalty_tx()),
            format!("{:?}", model.custom_payout_psbt().map(Psbt::serialize)),
            format!("{:?}", model.signed_custom_payout_tx()),
            format!(
                "{:?}",
                model
                    .my_private_key_share_for_peer_output()
                    .map(Scalar::serialize)
            ),
            format!("{:?}", model.tracked_trade(7).map(|t| (t.txids, t.scripts))),
            format!("{:?}", model.has_sellers_share_for_my_output()),
            format!("{response:?}"),
        ]
    }

    /// Replaces both models of `trade` by their restored copies, after checking that the copies
    /// behave as the originals.
    fn restart(trade: &mut Trade) -> Result<()> {
        for trader in [&mut trade.buyer, &mut trade.seller] {
            let copy = restored(&trader.model)?;
            assert_eq!(
                behaviour(&copy),
                behaviour(&trader.model),
                "{}",
                trader.model.state
            );
            assert_eq!(*copy.encode_record(), *trader.model.encode_record());
            trader.model = copy;
        }
        Ok(())
    }

    #[test]
    fn every_trade_state_survives_a_record_round_trip() -> Result<()> {
        // INV-0004-07, over a set-up trade of both roles.
        let mut trade = Trade::set_up(true)?;
        for trader in [&mut trade.buyer, &mut trade.seller] {
            for state in TradeState::VALUES {
                trader.model.state = state;
                let copy = restored(&trader.model)?;
                assert_eq!(copy.state, state);
                assert_eq!(*copy.encode_record(), *trader.model.encode_record());
            }
        }
        Ok(())
    }

    #[test]
    fn every_error_state_survives_a_record_round_trip() -> Result<()> {
        // INV-0004-07: every error state, with its evidence, survives the codec.
        let trade = Trade::set_up(true)?;
        let mut model = restored(&trade.seller.model)?;
        let txid = |byte| Txid::from_byte_array([byte; 32]);
        let block = BlockHash::from_byte_array([9; 32]);
        let conflicting = TradeErrorState::ConflictingWarning {
            own_txid: txid(1),
            confirmed_txid: txid(2),
            block,
        };
        for error_state in [
            conflicting.clone(),
            TradeErrorState::ConflictingCustomPayout {
                own_txid: txid(4),
                confirmed_txid: txid(5),
                block,
            },
            TradeErrorState::ConflictingSwap {
                own_txid: txid(6),
                confirmed_txid: txid(7),
                block,
            },
            TradeErrorState::Reorged {
                txid: txid(3),
                block,
            },
            TradeErrorState::StaleStore {
                missing_facts: vec![],
            },
            TradeErrorState::StaleStore {
                missing_facts: vec![StoreFact::OwnShareReleased],
            },
            TradeErrorState::StaleStore {
                missing_facts: StoreFact::VALUES.to_vec(),
            },
        ] {
            model.error_state = Some(error_state.clone());
            let copy = restored(&model)?;
            assert_eq!(copy.error_state, Some(error_state));
            assert_eq!(*copy.encode_record(), *model.encode_record());
        }

        model.error_state = Some(conflicting);
        let mut record = model.to_record();
        if let Some(error_state) = record.error_state.as_mut() {
            error_state.block = None;
        }
        assert!(matches!(
            TradeModel::from_record(&record),
            Err(RecordError::Field("error block"))
        ));
        if let Some(error_state) = record.error_state.as_mut() {
            error_state.name = "Unknown".to_owned();
        }
        assert!(matches!(
            TradeModel::from_record(&record),
            Err(RecordError::Field("error state"))
        ));
        Ok(())
    }

    #[test]
    fn a_trade_restored_at_every_phase_closes_cooperatively() -> Result<()> {
        for buyer_is_maker in [true, false] {
            let mut trade = Trade::set_up(buyer_is_maker)?;
            restart(&mut trade)?;
            trade.release_swap_partial_signature()?;
            restart(&mut trade)?;
            let seller = &mut trade.seller.model;
            seller.compute_signed_swap_tx()?;
            seller.set_seller_ready_to_release()?;
            restart(&mut trade)?;
            trade.close_cooperatively()?;
            restart(&mut trade)?;
            for trader in [&trade.buyer, &trade.seller] {
                assert_eq!(
                    trader.model.state,
                    TradeState::TradeClosed(ClosureType::Cooperative)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_trade_restored_after_a_custom_payout_is_signed_closes_with_it() -> Result<()> {
        // `SignCustomPayoutTx` on both sides, a restart, then `CustomCloseTrade` on both sides,
        // and a restart after the close: the restored trades build the same signed tx.
        // ADR-0006 D5, D6: also restarted between the stored signed tx and the close.
        let mut trade = Trade::set_up(true)?;
        for trader in [&mut trade.buyer, &mut trade.seller] {
            let model = &mut trader.model;
            model.sign_custom_payout(
                SECURITY_DEPOSIT + TRADE_AMOUNT,
                FEE_RATE,
                &mut trader.wallet,
            )?;
            assert_eq!(model.state, TradeState::CustomPayoutSigned);
        }
        restart(&mut trade)?;
        let psbts = [&trade.seller, &trade.buyer].map(|t| t.model.custom_payout_psbt().cloned());
        let [from_seller, from_buyer] = psbts;
        for (trader, peers_psbt) in [
            (&mut trade.buyer, from_seller?),
            (&mut trade.seller, from_buyer?),
        ] {
            trader.model.finalize_custom_payout(&peers_psbt)?;
            assert_eq!(trader.model.state, TradeState::CustomPayoutSigned);
        }
        restart(&mut trade)?;
        for trader in [&mut trade.buyer, &mut trade.seller] {
            trader.model.close_with_custom_payout()?;
        }
        let signed = trade.buyer.model.signed_custom_payout_tx()?.clone();
        assert_eq!(*trade.seller.model.signed_custom_payout_tx()?, signed);
        restart(&mut trade)?;
        for trader in [&trade.buyer, &trade.seller] {
            assert_eq!(
                trader.model.state,
                TradeState::TradeClosed(ClosureType::Custom)
            );
            assert_eq!(*trader.model.signed_custom_payout_tx()?, signed);
        }
        // A stored signed tx that does not verify against our PSBT makes the record unloadable.
        let mut record = trade.buyer.model.to_record();
        let mut tampered = signed.clone();
        tampered.input[0].witness = tampered.input[1].witness.clone();
        record.custom_payout_signed_tx = Some(consensus::serialize(&tampered));
        assert!(matches!(
            TradeModel::from_record(&record),
            Err(RecordError::Field("custom_payout_signed_tx"))
        ));
        Ok(())
    }

    #[test]
    fn a_restored_trade_signs_nothing_new() -> Result<()> {
        // INV-0004-03: the restored contexts have no secret nonce, so a prepared tx can be signed
        // for its stored sighash only.
        let mut trade = Trade::set_up(true)?;
        restart(&mut trade)?;
        let model = &mut trade.seller.model;
        let other = model.buyer_txs.claim.builder.input_sighash()?;
        assert!(matches!(
            model.swap_tx.input_sig_ctx.sign_partial(other),
            Err(MultisigErrorKind::NonceReuse)
        ));
        Ok(())
    }

    #[test]
    fn a_record_of_a_trade_with_unused_nonces_holds_none_of_them() -> Result<()> {
        // INV-0004-03 over the bytes the store would write, taken when every context holds its
        // secret nonce: after the nonce shares are exchanged and before any partial signature.
        // Such a model is never committed (`Init` is not stored), so this checks the codec. Our
        // private key share is the positive control.
        let mut trade = Trade::new(true)?;
        trade.exchange_nonce_shares()?;
        for trader in [&mut trade.buyer, &mut trade.seller] {
            let model = &mut trader.model;
            let record = model.encode_record();
            let key_share = model
                .keys
                .my_payout_ctx()
                .my_key_share()?
                .prv_key()?
                .serialize();
            assert!(
                record.windows(key_share.len()).any(|w| w == key_share),
                "the record holds our key share"
            );
            for ctx in model.all_sig_ctxs_mut() {
                assert_eq!(
                    ctx.secret_nonce_occurs_in(&record),
                    Some(false),
                    "a secret nonce scalar is in the record"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn the_deposit_is_signed_only_once_every_nonce_is_used() -> Result<()> {
        // INV-0004-03: a context whose secret nonce is unused would be lost at a restart.
        let mut trade = Trade::new(true)?;
        let nonce_shares = trade.exchange_nonce_shares()?;
        let [from_buyer, from_seller] = trade.exchange_partial_signatures(nonce_shares)?;
        let ctx = &mut trade.buyer.model.seller_txs.claim.input_sig_ctx;
        let mut unused = SigCtx::default();
        unused.set_tweaked_key_ctx(ctx.tweaked_key_ctx()?.clone());
        unused.init_my_nonce_share()?;
        *ctx = unused;

        let error = trade.buyer.sign_deposit_tx(from_seller).unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<ProtocolErrorKind>(),
                Some(ProtocolErrorKind::Multisig(
                    MultisigErrorKind::UnusedSecretNonce
                ))
            ),
            "{error}"
        );
        assert_eq!(trade.buyer.model.state, TradeState::Init);
        trade.seller.sign_deposit_tx(from_buyer)?;
        Ok(())
    }

    #[test]
    fn a_restored_trade_keeps_its_stored_lock_values() -> Result<()> {
        // INV-0002-12 (ADR-0002 D3 (e)): a trade stored with C = 720 by an older build keeps it
        // after the profile moved to 1440, and keeps a timing policy it stored.
        use protocol::timelocks::{MAINNET_TIMING, NetworkProfile, profile};
        let stored = NetworkProfile {
            timelocks: TimelockParams {
                warning: 1440,
                redirect: 1,
                claim: 720,
            },
            timing: TimingPolicy {
                swap_margin: 100,
                ..MAINNET_TIMING
            },
        };
        assert_ne!(stored, profile(Network::Bitcoin));
        let model =
            TradeModel::with_timelocks("old".into(), Role::BuyerAsMaker, Network::Bitcoin, stored)?;
        let copy = restored(&model)?;
        assert_eq!(copy.timelocks, stored.timelocks);
        assert_eq!(copy.timing, stored.timing);
        for txs in [&copy.buyer_txs, &copy.seller_txs] {
            assert_eq!(
                *txs.claim.builder.lock_time()?,
                relative::LockTime::from_height(720)
            );
        }
        Ok(())
    }

    #[test]
    fn a_record_without_a_timing_policy_takes_the_profile_of_its_network() -> Result<()> {
        // The field is new in this record version: an older record decodes to the profile.
        for network in [Network::Bitcoin, Network::Regtest] {
            let model = TradeModel::new("pre".into(), Role::SellerAsTaker, network);
            let mut record = model.to_record();
            record.timing_policy = None;
            let copy = TradeModel::from_record(&record)?;
            assert_eq!(
                copy.timing,
                protocol::timelocks::profile(network).timing,
                "{network}"
            );
            assert_eq!(copy.timelocks, model.timelocks, "{network}");
        }
        Ok(())
    }

    fn agreement(rates: Option<(u64, u64)>) -> FeeAgreement {
        let range = |min, max| {
            FeeRateRange::new(
                FeeRate::from_sat_per_kwu(min),
                FeeRate::from_sat_per_kwu(max),
            )
            .unwrap()
        };
        FeeAgreement {
            deposit_range: range(960, 1_800),
            prepared_range: range(800, 1_500),
            rates: rates.map(|(deposit, prepared)| AgreedFeeRates {
                deposit: FeeRate::from_sat_per_kwu(deposit),
                prepared: FeeRate::from_sat_per_kwu(prepared),
            }),
        }
    }

    #[test]
    fn a_fee_agreement_survives_a_record_round_trip() -> Result<()> {
        // ADR-0003 Consequences for ADR-0004: the agreed rates persist with the trade, before
        // and after they are agreed.
        for rates in [None, Some((1_200, 1_000)), Some((960, 1_500))] {
            let mut model = TradeModel::new("agreed".into(), Role::BuyerAsTaker, Network::Regtest);
            model.set_fee_agreement(agreement(rates));
            let copy = restored(&model)?;
            assert_eq!(copy.fee_agreement(), Some(&agreement(rates)));
            assert_eq!(*copy.encode_record(), *model.encode_record());
        }
        // A set-up trade with one keeps it beside everything else.
        let mut trade = Trade::set_up(true)?;
        trade
            .seller
            .model
            .set_fee_agreement(agreement(Some((1_200, 1_000))));
        restart(&mut trade)?;
        assert_eq!(
            trade.seller.model.fee_agreement(),
            Some(&agreement(Some((1_200, 1_000))))
        );
        Ok(())
    }

    #[test]
    fn a_custom_payouts_send_outcome_survives_a_record_round_trip() -> Result<()> {
        // Only a known outcome of a finalized payout is kept; a record without the field,
        // or with a value this build does not know, loads with none rather than failing.
        let mut trade = Trade::set_up(true)?;
        assert!(
            !trade
                .seller
                .model
                .record_custom_payout_send(SendOutcome::Sent),
            "nothing finalized to send"
        );
        sign_custom_payout_on_both_sides(&mut trade)?;
        let model = &mut trade.seller.model;
        assert!(!model.record_custom_payout_send(SendOutcome::Unknown));
        assert!(model.record_custom_payout_send(SendOutcome::Refused));
        assert!(
            !model.record_custom_payout_send(SendOutcome::Refused),
            "no change"
        );
        assert_eq!(
            restored(model)?.custom_payout_last_send(),
            Some(SendOutcome::Refused)
        );
        assert!(model.record_custom_payout_send(SendOutcome::Sent));
        let copy = restored(model)?;
        assert_eq!(copy.custom_payout_last_send(), Some(SendOutcome::Sent));
        assert_eq!(*copy.encode_record(), *model.encode_record());
        for stored in [None, Some("Later".to_owned())] {
            let mut record = model.to_record();
            record.custom_payout_last_send = stored;
            let copy = TradeModel::decode_record(&record.encode_to_vec())?;
            assert_eq!(copy.custom_payout_last_send(), None);
        }
        Ok(())
    }

    #[test]
    fn the_deposit_clock_and_the_release_tip_survive_a_record_round_trip() -> Result<()> {
        // ADR-0005 D7 and ADR-0002 D4: both clocks are on-disk facts, so a restart neither
        // restarts the deposit timeout nor postpones a due Swap Tx.
        let mut model = TradeModel::new("clock".into(), Role::SellerAsMaker, Network::Regtest);
        assert_eq!(model.to_record().deposit_clock_tip, None, "not signed yet");
        model.start_deposit_clock(7);
        let copy = restored(&model)?;
        assert_eq!(copy.to_record().deposit_clock_tip, Some(7));
        assert_eq!(*copy.encode_record(), *model.encode_record());

        let mut trade = Trade::set_up(true)?;
        trade.seller.model.record_release_tip(11);
        trade.buyer.model.record_release_tip(11);
        restart(&mut trade)?;
        assert_eq!(trade.seller.model.to_record().seller_released_tip, Some(11));
        assert_eq!(
            trade.buyer.model.to_record().seller_released_tip,
            None,
            "the buyer releases no F"
        );
        // Write-once: a retried release keeps the first tip.
        trade.seller.model.record_release_tip(20);
        assert_eq!(trade.seller.model.to_record().seller_released_tip, Some(11));
        // A record written before the fields has neither, and a buyer's record never a t_F.
        let mut record = trade.seller.model.to_record();
        record.deposit_clock_tip = None;
        record.seller_released_tip = None;
        let copy = TradeModel::decode_record(&record.encode_to_vec())?;
        let copied = copy.to_record();
        assert_eq!(
            (copied.deposit_clock_tip, copied.seller_released_tip),
            (None, None)
        );
        let mut record = trade.buyer.model.to_record();
        record.seller_released_tip = Some(3);
        let copy = TradeModel::decode_record(&record.encode_to_vec())?;
        assert_eq!(copy.to_record().seller_released_tip, None);
        Ok(())
    }

    #[test]
    fn the_deposit_clock_starts_only_before_the_deposit_is_signed() -> Result<()> {
        let mut trade = Trade::set_up(true)?;
        let model = &mut trade.seller.model;
        assert_eq!(model.state(), TradeState::Deposit);
        model.start_deposit_clock(5);
        assert_eq!(
            model.to_record().deposit_clock_tip,
            None,
            "a signed deposit starts no clock"
        );
        Ok(())
    }

    #[test]
    fn the_redirect_reserve_survives_a_record_round_trip() -> Result<()> {
        // ADR-0003 D4 (e): the bound and the release flag are stored; the outpoint follows from
        // the stored PSBTs.
        let mut trade = Trade::set_up_with_reserves(true, 5)?;
        let reserve = trade.buyer.model.redirect_reserve()?;
        restart(&mut trade)?;
        assert_eq!(trade.buyer.model.redirect_reserve()?, reserve);
        assert!(trade.buyer.model.redirect_reserve_held());
        assert!(trade.buyer.model.release_redirect_reserve());
        assert!(!trade.buyer.model.release_redirect_reserve(), "once");
        let copy = restored(&trade.buyer.model)?;
        assert!(!copy.redirect_reserve_held(), "released stays released");
        assert_eq!(copy.redirect_reserve()?, reserve);
        Ok(())
    }

    #[test]
    fn a_record_without_a_receiver_bound_has_no_reserve() -> Result<()> {
        // Records written before the field, and a bound out of range, which no record can have.
        let trade = Trade::set_up_with_reserves(true, 5)?;
        let mut record = trade.buyer.model.to_record();
        assert_eq!(record.redirect_receiver_bound, Some(5));
        record.redirect_receiver_bound = None;
        let copy = TradeModel::decode_record(&record.encode_to_vec())?;
        assert_eq!(copy.redirect_reserve()?, None);
        assert!(!copy.redirect_reserve_held());
        for bad in [0, protocol::fees::MAX_REDIRECT_RECEIVERS + 1] {
            record.redirect_receiver_bound = Some(bad);
            assert!(
                TradeModel::decode_record(&record.encode_to_vec()).is_err(),
                "{bad}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_record_without_a_fee_agreement_is_a_trade_without_negotiation() -> Result<()> {
        // Records written before the field, and trades set up without negotiation.
        let trade = Trade::set_up(true)?;
        let mut record = trade.buyer.model.to_record();
        assert!(record.fee_agreement.is_none());
        record.fee_agreement = None;
        let bytes = record.encode_to_vec();
        let copy = TradeModel::decode_record(&bytes)?;
        assert_eq!(copy.fee_agreement(), None);
        assert_eq!(behaviour(&copy), behaviour(&trade.buyer.model));
        Ok(())
    }

    #[test]
    fn a_record_with_a_damaged_fee_agreement_is_refused() {
        let mut model = TradeModel::new("agreed".into(), Role::SellerAsMaker, Network::Regtest);
        model.set_fee_agreement(agreement(Some((1_200, 1_000))));
        let damaged = |damage: fn(&mut pb::FeeAgreement)| {
            let mut record = model.to_record();
            damage(record.fee_agreement.as_mut().expect("an agreement"));
            TradeModel::from_record(&record)
        };
        let field = |result: Result<TradeModel, RecordError>| {
            matches!(result, Err(RecordError::Field("fee agreement")))
        };
        assert!(field(damaged(|a| a.prepared_rate = None)), "one rate only");
        assert!(field(damaged(|a| a.deposit_range = None)), "no range");
        assert!(
            field(damaged(|a| {
                if let Some(range) = a.prepared_range.as_mut() {
                    range.min = 2_000;
                }
            })),
            "min above max"
        );
        assert!(matches!(
            damaged(|a| a.deposit_rate = Some(1_801)),
            Err(RecordError::Inconsistent("fee agreement"))
        ));
    }

    #[test]
    fn a_fee_agreement_made_under_other_bounds_still_loads() -> Result<()> {
        // A release that moves the floor or the cap must not make a stored trade unloadable,
        // and so unwatched: the agreement only has to be consistent in itself.
        let mut model = TradeModel::new("agreed".into(), Role::SellerAsMaker, Network::Regtest);
        model.set_fee_agreement(agreement(Some((1_200, 1_000))));
        let mut record = model.to_record();
        let stored = record.fee_agreement.as_mut().expect("an agreement");
        stored.deposit_range = Some(pb::FeeRateRange {
            min: 100,
            max: 300_000,
        });
        stored.deposit_rate = Some(260_000);
        let copy = TradeModel::from_record(&record)?;
        let agreement = copy.fee_agreement().expect("an agreement");
        assert_eq!(
            agreement.deposit_range.max(),
            FeeRate::from_sat_per_kwu(300_000)
        );
        assert_eq!(
            agreement.rates.map(|rates| rates.deposit),
            Some(FeeRate::from_sat_per_kwu(260_000))
        );
        Ok(())
    }

    #[test]
    fn a_record_with_lock_values_out_of_range_or_apart_is_refused() {
        let model = TradeModel::new("locks".into(), Role::BuyerAsTaker, Network::Regtest);
        let set_claim = |txs: Option<&mut pb::ArbitrationTxs>, blocks: u16| {
            let parts = txs
                .and_then(|t| t.claim.as_mut())
                .and_then(|c| c.builder.as_mut())
                .expect("claim builder");
            parts.lock_time = Some(relative::LockTime::from_height(blocks).to_consensus_u32());
        };

        let mut record = model.to_record();
        set_claim(record.seller_txs.as_mut(), 6);
        assert!(matches!(
            TradeModel::from_record(&record),
            Err(RecordError::Inconsistent("lock times"))
        ));

        // A claim lock of one block, as the redirect lock: a theft window (INV-0002-02).
        let mut record = model.to_record();
        set_claim(record.buyer_txs.as_mut(), 1);
        set_claim(record.seller_txs.as_mut(), 1);
        assert!(matches!(
            TradeModel::from_record(&record),
            Err(RecordError::Field("lock times"))
        ));

        // A policy whose response deadline falls before the Redirect Tx is valid.
        let mut record = model.to_record();
        if let Some(timing) = record.timing_policy.as_mut() {
            timing.response_margin = 5;
        }
        assert!(matches!(
            TradeModel::from_record(&record),
            Err(RecordError::Inconsistent("timing policy"))
        ));

        let mut record = model.to_record();
        if let Some(timing) = record.timing_policy.as_mut() {
            timing.g_wait = 70_000;
        }
        assert!(matches!(
            TradeModel::from_record(&record),
            Err(RecordError::Field("timing policy"))
        ));

        // A mainnet claim lock of 100 blocks, with a stored policy that fits it, is below the
        // margins of the mainnet policy (response margin 144 plus message grace 6): it loads,
        // to be served degraded (ADR-0004 D3), as its trade must still be watched and answered.
        let model = TradeModel::new("short".into(), Role::BuyerAsTaker, Network::Bitcoin);
        let mut record = model.to_record();
        set_claim(record.buyer_txs.as_mut(), 100);
        set_claim(record.seller_txs.as_mut(), 100);
        if let Some(timing) = record.timing_policy.as_mut() {
            timing.response_margin = 50;
        }
        let restored = TradeModel::from_record(&record).expect("loads");
        assert!(!restored.fits_network_margins());
        // The shortest claim lock the mainnet policy takes, 151 blocks, fits.
        set_claim(record.buyer_txs.as_mut(), 151);
        set_claim(record.seller_txs.as_mut(), 151);
        let restored = TradeModel::from_record(&record).expect("in the margins");
        assert_eq!(restored.timelocks.claim, 151);
        assert!(restored.fits_network_margins());
    }

    #[test]
    fn a_damaged_record_is_refused() -> Result<()> {
        let trade = Trade::set_up(true)?;
        let model = &trade.seller.model;
        let mut record = model.to_record();
        record.state = "TradeClosed(Forced)".to_owned();
        assert!(matches!(
            TradeModel::from_record(&record),
            Err(RecordError::Field("state"))
        ));

        let mut record = model.to_record();
        record.record_version = RECORD_VERSION + 1;
        assert!(matches!(
            TradeModel::from_record(&record),
            Err(RecordError::Version(_))
        ));

        let mut record = model.to_record();
        let sig_ctx = record
            .swap_tx
            .as_mut()
            .and_then(|s| s.input_sig_ctx.as_mut());
        if let Some(ctx) = sig_ctx {
            ctx.message = Some(vec![7; 32]);
        }
        assert!(matches!(
            TradeModel::from_record(&record),
            Err(RecordError::Inconsistent("signing context"))
        ));

        assert!(matches!(
            TradeModel::decode_record(&[0xff; 9]),
            Err(RecordError::Decode)
        ));
        Ok(())
    }
}
