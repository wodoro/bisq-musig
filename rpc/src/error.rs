//! The error model of ADR-0009 D3: every non-OK status that a musigd handler or the
//! authentication check produces carries exactly one [`ErrorDetail`] in a `google.rpc.Status` in
//! the `grpc-status-details-bin` trailer, so that bisq2 can tell "safe to retry" from "outcome
//! unknown" without parsing messages.
//!
//! [`class`] is the one reason table: the gRPC code and the outcome class of a reason. Callers
//! name a reason; they never pick a code themselves.

use prost::Message as _;
use protocol::multisig::MultisigErrorKind;
use protocol::transaction::TransactionErrorKind;
use tonic::codegen::Bytes;
use tonic::{Code, Status};
use wallet::error::WalletErrorKind;

pub use crate::pb::musigd::{ErrorDetail, Outcome, Reason, ReserveShortfall};
use crate::protocol::ProtocolErrorKind;

/// The `google.protobuf.Any` type URL of [`ErrorDetail`].
pub const DETAIL_TYPE_URL: &str = "type.googleapis.com/musigd.ErrorDetail";

/// Descriptions are plain English for the user and the log, never a carrier of data.
pub const MAX_DESCRIPTION_BYTES: usize = 512;

/// The description of a failure whose outcome is unknown: its own text is the daemon's and can
/// name local paths or backend internals (RW-22), so it goes to the log only.
const DAEMON_FAULT_DESCRIPTION: &str = "the step failed inside the daemon";
const WALLET_FAULT_DESCRIPTION: &str = "the trade wallet failed";
const UNCLASSIFIED_DESCRIPTION: &str = "the daemon failed without classifying the failure";

/// `google.rpc.Status` of `google/rpc/status.proto`, field for field, so that grpc-java's
/// `StatusProto` reads it. Written out here rather than taken from `tonic-types`, which is not a
/// dependency of this crate.
#[derive(Clone, PartialEq, prost::Message)]
struct RpcStatus {
    #[prost(int32, tag = "1")]
    code: i32,
    #[prost(string, tag = "2")]
    message: String,
    #[prost(message, repeated, tag = "3")]
    details: Vec<ProtoAny>,
}

/// `google.protobuf.Any`, field for field.
#[derive(Clone, PartialEq, prost::Message)]
struct ProtoAny {
    #[prost(string, tag = "1")]
    type_url: String,
    #[prost(bytes = "vec", tag = "2")]
    value: Vec<u8>,
}

/// The gRPC code and outcome class of `reason`: the table of ADR-0009 D3. The match has no
/// wildcard, so a new reason does not compile until it is classified here.
pub const fn class(reason: Reason) -> (Code, Outcome) {
    use Outcome::{MaybeApplied, NotAppliedPermanent, NotAppliedRetryable};
    use Reason as R;
    match reason {
        R::StoreLocked | R::DaemonNotReady | R::ChainBackendUnavailable | R::ShuttingDown => {
            (Code::Unavailable, NotAppliedRetryable)
        }
        R::Unauthenticated => (Code::Unauthenticated, NotAppliedRetryable),
        R::WalletNotOpen
        | R::TxNotYetValid
        | R::InsufficientFunds
        | R::FeeEstimateStale
        | R::TradeUnreconciled
        | R::FeesTooHigh
        | R::DepositReclaiming => (Code::FailedPrecondition, NotAppliedRetryable),
        R::IllegalState
        | R::ConflictingReplay
        | R::SetupAborted
        | R::TradeDegraded
        | R::TradeQuarantined
        | R::FeeTooLow
        | R::FeeRateMismatch
        | R::PayoutNotBuildable
        | R::InputsSpent
        | R::TxAlreadyConfirmed
        | R::BroadcastRejected
        | R::TradeWalletNotConfigured
        | R::TradesDisabledOnNetwork
        | R::ProtocolVersionUnsupported
        | R::DepositTimedOut
        | R::TradeCommitted => (Code::FailedPrecondition, NotAppliedPermanent),
        R::InvalidRequest
        | R::InvalidPeerData
        | R::PeerSignatureInvalid
        | R::PeerPsbtInvalid
        | R::InvalidReceiverList
        | R::InvalidEvidence
        | R::NonceReuseRefused
        | R::InvalidTradeParameters
        | R::WeakPassword => (Code::InvalidArgument, NotAppliedPermanent),
        R::TradeNotFound | R::TxNotFound => (Code::NotFound, NotAppliedPermanent),
        R::TradeAlreadyExists | R::WalletAlreadyExists => {
            (Code::AlreadyExists, NotAppliedPermanent)
        }
        R::WrongPassword => (Code::PermissionDenied, NotAppliedPermanent),
        // Only a status that no handler classified has no reason; nothing is known about it.
        R::InternalError
        | R::StoreFailure
        | R::BroadcastFailed
        | R::RecordFailed
        | R::Unspecified => (Code::Internal, MaybeApplied),
    }
}

/// A failure with its reason, before it becomes a [`Status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonError {
    reason: Reason,
    description: String,
    detail: ErrorDetail,
}

impl DaemonError {
    pub fn new(reason: Reason, description: impl Into<String>) -> Self {
        Self {
            reason,
            description: description.into(),
            detail: ErrorDetail {
                reason: reason.into(),
                outcome: class(reason).1.into(),
                ..ErrorDetail::default()
            },
        }
    }

    #[must_use]
    pub fn with_txid(mut self, txid: &impl ToString) -> Self {
        self.detail.txid = Some(txid.to_string());
        self
    }

    #[must_use]
    pub fn with_field(mut self, field: &str) -> Self {
        self.detail.field = Some(field.to_owned());
        self
    }

    /// The Redirect reserve R and what the wallet lacks besides it (RP-30), for
    /// `INSUFFICIENT_FUNDS` from `GetNonceShares`.
    #[must_use]
    pub fn with_reserve_shortfall(
        mut self,
        reserve: bdk_wallet::bitcoin::Amount,
        missing: bdk_wallet::bitcoin::Amount,
    ) -> Self {
        self.detail.reserve_shortfall = Some(ReserveShortfall {
            reserve: reserve.to_sat(),
            missing: missing.to_sat(),
        });
        self
    }

    /// `cause` is a fixed name, such as "lock poisoned", never data.
    #[must_use]
    pub fn with_cause(mut self, cause: &'static str) -> Self {
        self.detail.cause = Some(cause.to_owned());
        self
    }

    pub const fn reason(&self) -> Reason {
        self.reason
    }
}

impl From<DaemonError> for Status {
    fn from(error: DaemonError) -> Self {
        let code = class(error.reason).0;
        let description = bounded(error.description);
        let details = encode_details(code, &description, &error.detail);
        Self::with_details(code, description, details)
    }
}

/// A status for `reason` with `description`.
pub fn status(reason: Reason, description: impl Into<String>) -> Status {
    DaemonError::new(reason, description).into()
}

fn encode_details(code: Code, description: &str, detail: &ErrorDetail) -> Bytes {
    RpcStatus {
        code: code as i32,
        message: description.to_owned(),
        details: vec![ProtoAny {
            type_url: DETAIL_TYPE_URL.to_owned(),
            value: detail.encode_to_vec(),
        }],
    }
    .encode_to_vec()
    .into()
}

/// `description` cut to [`MAX_DESCRIPTION_BYTES`] at a character boundary.
fn bounded(mut description: String) -> String {
    if description.len() > MAX_DESCRIPTION_BYTES {
        let mut end = MAX_DESCRIPTION_BYTES;
        while !description.is_char_boundary(end) {
            end -= 1;
        }
        description.truncate(end);
    }
    description
}

/// The [`ErrorDetail`] of `status`, if it carries exactly the one the error model puts there.
pub fn detail(status: &Status) -> Option<ErrorDetail> {
    let rpc_status = RpcStatus::decode(status.details()).ok()?;
    if rpc_status.code != status.code() as i32 {
        return None;
    }
    let [any] = rpc_status.details.as_slice() else {
        return None;
    };
    (any.type_url == DETAIL_TYPE_URL)
        .then(|| ErrorDetail::decode(any.value.as_slice()).ok())
        .flatten()
}

/// `status` with a detail: unchanged if it has one, else with reason `UNSPECIFIED` and outcome
/// `MAYBE_APPLIED`, since a handler that did not classify its failure may have changed state
/// before it failed. Its text is the daemon's own and may name internals, so it is logged and
/// replaced by a fixed description; the metadata is kept.
pub(crate) fn with_detail(status: Status) -> Status {
    if status.code() == Code::Ok || detail(&status).is_some() {
        return status;
    }
    tracing::error!(code = ?status.code(), "Unclassified failure: {}", status.message());
    let detail = ErrorDetail {
        reason: Reason::Unspecified.into(),
        outcome: Outcome::MaybeApplied.into(),
        ..ErrorDetail::default()
    };
    let description = UNCLASSIFIED_DESCRIPTION.to_owned();
    let details = encode_details(status.code(), &description, &detail);
    Status::with_details_and_metadata(
        status.code(),
        description,
        details,
        status.metadata().clone(),
    )
}

/// The reason of a trade protocol failure. The variants of this crate are matched without a
/// wildcard. Those of the `protocol` and `wallet` crates are `#[non_exhaustive]`, so a wildcard
/// is required: every variant that exists is listed by name, and only one added later falls back
/// to `INTERNAL_ERROR`, the class that claims nothing (a deviation from INV-0009-08, whose
/// "fails the build" a foreign `#[non_exhaustive]` enum cannot give).
pub(crate) const fn protocol_reason(error: &ProtocolErrorKind) -> Reason {
    use ProtocolErrorKind as P;
    match error {
        P::MissingScriptKey
        | P::AccessDenied
        | P::IllegalStateTransition { .. }
        | P::InErrorState => Reason::IllegalState,
        P::ConflictingValue(_) => Reason::ConflictingReplay,
        P::FeeRateMismatch { .. } => Reason::FeeRateMismatch,
        P::OutOfBounds(_) | P::AddressParse(_) | P::CustomPayoutFeeOverBudget { .. } => {
            Reason::InvalidRequest
        }
        P::PayoutKeyMismatch
        | P::MissingSwapTxOutputsHash
        | P::SwapTxSighashMismatch
        | P::NonTaprootAddress
        | P::SharedOutputScript
        | P::MalformedPreparedTx(_) => Reason::InvalidPeerData,
        P::InsufficientRedirectionFunds { .. }
        | P::ExcessRedirectionFunds { .. }
        | P::TooManyRedirectReceivers { .. } => Reason::InvalidReceiverList,
        P::NoFundsForRedirectReserve { .. } => Reason::InsufficientFunds,
        P::FeeBudgetExceeded { .. } => Reason::InvalidTradeParameters,
        P::PayoutNotBuildable(_) => Reason::PayoutNotBuildable,
        P::MiswiredSigningContext | P::UnsupportedClosureType(_) | P::OwnSignatureInvalid(_) => {
            Reason::InternalError
        }
        P::Transaction(e) => transaction_reason(e),
        P::Multisig(e) => multisig_reason(e),
        P::Wallet(e) => wallet_reason(e),
    }
}

#[expect(
    clippy::match_same_arms,
    reason = "every variant is named, so that only one added later reaches the wildcard"
)]
const fn transaction_reason(error: &TransactionErrorKind) -> Reason {
    use TransactionErrorKind as T;
    match error {
        T::MissingLockTime
        | T::MissingTxOutput
        | T::MissingDescriptor
        | T::MissingAddress
        | T::MissingAmount
        | T::MissingReceiverList
        | T::MissingFeeRate
        | T::MissingPsbt
        | T::MissingTransaction
        | T::MissingSignature => Reason::IllegalState,
        T::ConflictingValue(_) => Reason::ConflictingReplay,
        // `Psbt` and `UntrustedPsbt` come only from the peer's PSBT.
        T::InvalidWitness | T::InvalidPsbt | T::Psbt(_) | T::UntrustedPsbt(_) => {
            Reason::PeerPsbtInvalid
        }
        // `SigFromSlice`: a witness signature of a peer's or a chain tx that does not parse.
        T::InvalidSignature(_) | T::SigFromSlice(_) => Reason::PeerSignatureInvalid,
        T::NonstandardOutputScript(_) | T::AddressParse(_) => Reason::InvalidPeerData,
        T::Overflow | T::DustOutput(..) | T::NonstandardTxWeight(_) => {
            Reason::InvalidTradeParameters
        }
        T::Wallet(e) => wallet_reason(e),
        // The daemon's own tx building and signing.
        T::Taproot(_)
        | T::InputsIndex(_)
        | T::ExtractTx(_)
        | T::Miniscript(_)
        | T::Conversion(_) => Reason::InternalError,
        _ => Reason::InternalError,
    }
}

const fn multisig_reason(error: &MultisigErrorKind) -> Reason {
    use MultisigErrorKind as M;
    match error {
        M::MissingPrvKey
        | M::MissingKeyShare
        | M::MissingNonceShare
        | M::MissingPartialSig
        | M::MissingAggPubKey
        | M::MissingAggSig
        | M::MissingAggNonce => Reason::IllegalState,
        M::NonceReuse => Reason::NonceReuseRefused,
        M::ConflictingValue => Reason::ConflictingReplay,
        M::InvalidPeersPartialSig => Reason::PeerSignatureInvalid,
        // `KeyAgg`: a peer key share that cancels ours. `DecodeLiftedSignature` and `ZeroScalar`:
        // a Swap Tx signature that reveals no adaptor secret.
        M::ZeroNonce
        | M::MismatchedKeyPair
        | M::MismatchedSigs
        | M::KeyAgg(_)
        | M::DecodeLiftedSignature(_)
        | M::ZeroScalar(_) => Reason::InvalidPeerData,
        // The daemon's own signing, after the peer values passed their checks.
        M::Signing(_) | M::Verify(_) | M::Tweak(_) | M::InvalidSecretKeys(_) => {
            Reason::InternalError
        }
        _ => Reason::InternalError,
    }
}

/// The reason of a wallet failure, wherever it surfaces.
#[expect(
    clippy::match_same_arms,
    reason = "every variant is named, so that only one added later reaches the wildcard"
)]
pub(crate) const fn wallet_reason(error: &WalletErrorKind) -> Reason {
    use WalletErrorKind as W;
    use bdk_wallet::error::CreateTxError;
    use bdk_wallet::signer::SignerError;
    match error {
        W::InvalidPassword => Reason::WrongPassword,
        W::WalletAlreadyExists => Reason::WalletAlreadyExists,
        W::TransactionNotFound(_) => Reason::TxNotFound,
        W::TransactionConfirmed(_) => Reason::TxAlreadyConfirmed,
        W::TransactionNotPending(_) => Reason::IllegalState,
        W::InvalidUTXO => Reason::InputsSpent,
        W::CreateTx(CreateTxError::CoinSelection(_))
        | W::Cpfp(wallet::cpfp::CpfpError::Unfunded { .. }) => Reason::InsufficientFunds,
        // The fee market, not the request, stands in the way: the same request can go through
        // once it falls. `BumpFee`, whose target is the request's, maps its own cap hit.
        W::Cpfp(wallet::cpfp::CpfpError::OverSpendCap { .. }) => Reason::FeesTooHigh,
        // A child that needs no replacement, or a tx that is no child to replace: nothing was
        // built, and the same request fails again.
        W::Cpfp(
            wallet::cpfp::CpfpError::AlreadyAtTarget | wallet::cpfp::CpfpError::NotAReplacement,
        ) => Reason::IllegalState,
        // A coin of another trade: the request that asked for it cannot get it, whatever retries.
        W::AlreadyReserved(_) => Reason::IllegalState,
        // A trade's tx, which the outbox may still resubmit: the same request fails again.
        W::TransactionHeldByTrade(_) => Reason::IllegalState,
        // Stored seed words that do not give the wallet's descriptors (RW-30): no signing works
        // until the wallet is recreated, and the text says so.
        W::SeedDescriptorMismatch => Reason::IllegalState,
        W::NotTaprootAddress => Reason::InvalidRequest,
        W::MalformedPsbt | W::Signer(SignerError::MissingWitnessUtxo) => Reason::PeerPsbtInvalid,
        W::Persistence(_) => Reason::StoreFailure,
        // A password change that did not take, and one whose outcome is unknown: either way the
        // client keeps both passwords until the next unlock shows which one is in force.
        W::PasswordNotChanged | W::PasswordChangeUnresolved => Reason::StoreFailure,
        // An earlier change left its staged salt or closed the wallet; this one changed nothing.
        W::PasswordChangeUnfinished => Reason::IllegalState,
        // A restore whose recovery scan is not applied yet: the same request goes through once it
        // is, without anything the client must change. Without a chain data source no scan comes,
        // and the wallet service refuses it as `NoChainSource` instead.
        W::Recovering => Reason::DaemonNotReady,
        W::Miniscript(_)
        | W::KeyDerivation(_)
        | W::DuplicateKey
        | W::ImportUnsupported
        | W::ReservationUnsupported
        | W::Signer(_)
        | W::Conversion(_)
        | W::CreateTx(_)
        | W::MismatchedDescriptor
        | W::NoWallet
        | W::ExtractTx(_)
        | W::LoadWallet(_)
        | W::CreateWallet(_)
        | W::Bip32(_)
        | W::Descriptor(_)
        | W::Mnemonic(_)
        | W::Electrum(_)
        | W::ApplyUpdate(_)
        | W::ChainDataSource(_)
        | W::Cpfp(_)
        | W::Reclaim(_)
        | W::NoConflict(_)
        | W::Generic(_) => Reason::InternalError,
        _ => Reason::InternalError,
    }
}

impl From<ProtocolErrorKind> for DaemonError {
    /// Protocol and multisig descriptions name a value, never its bytes. A failure of unknown
    /// outcome is the daemon's own (a database, I/O or signing error, also one nested in a
    /// transaction error) and its text can name local paths, so it is logged here and described
    /// by a fixed text only.
    fn from(error: ProtocolErrorKind) -> Self {
        let reason = protocol_reason(&error);
        let description = if class(reason).1 == Outcome::MaybeApplied {
            tracing::error!("Trade step failed inside the daemon: {error}");
            let in_wallet = matches!(
                error,
                ProtocolErrorKind::Wallet(_)
                    | ProtocolErrorKind::Transaction(TransactionErrorKind::Wallet(_))
            );
            if in_wallet {
                WALLET_FAULT_DESCRIPTION
            } else {
                DAEMON_FAULT_DESCRIPTION
            }
            .to_owned()
        } else {
            error.to_string()
        };
        match error {
            ProtocolErrorKind::FeeRateMismatch { field, .. } => {
                Self::new(reason, description).with_field(field)
            }
            ProtocolErrorKind::CustomPayoutFeeOverBudget { .. } => {
                Self::new(reason, description).with_field("feeRate")
            }
            ProtocolErrorKind::NoFundsForRedirectReserve { reserve, missing } => {
                Self::new(reason, description).with_reserve_shortfall(reserve, missing)
            }
            _ => Self::new(reason, description),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_reasons() -> Vec<Reason> {
        (0..=i32::from(u8::MAX))
            .filter_map(|n| Reason::try_from(n).ok())
            .collect()
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "one row per class of the table")]
    fn the_reason_table_matches_adr_0009() {
        use Code as C;
        use Outcome as O;
        use Reason as R;
        let rows: &[(&[Reason], Code, Outcome)] = &[
            (
                &[
                    R::StoreLocked,
                    R::DaemonNotReady,
                    R::ChainBackendUnavailable,
                    R::ShuttingDown,
                ],
                C::Unavailable,
                O::NotAppliedRetryable,
            ),
            (
                &[R::Unauthenticated],
                C::Unauthenticated,
                O::NotAppliedRetryable,
            ),
            (
                &[
                    R::WalletNotOpen,
                    R::TxNotYetValid,
                    R::InsufficientFunds,
                    R::FeeEstimateStale,
                    R::TradeUnreconciled,
                    R::FeesTooHigh,
                    R::DepositReclaiming,
                ],
                C::FailedPrecondition,
                O::NotAppliedRetryable,
            ),
            (
                &[
                    R::IllegalState,
                    R::ConflictingReplay,
                    R::SetupAborted,
                    R::TradeDegraded,
                    R::TradeQuarantined,
                    R::FeeTooLow,
                    R::FeeRateMismatch,
                    R::PayoutNotBuildable,
                    R::InputsSpent,
                    R::TxAlreadyConfirmed,
                    R::BroadcastRejected,
                    R::TradeWalletNotConfigured,
                    R::TradesDisabledOnNetwork,
                    R::ProtocolVersionUnsupported,
                    R::DepositTimedOut,
                    R::TradeCommitted,
                ],
                C::FailedPrecondition,
                O::NotAppliedPermanent,
            ),
            (
                &[
                    R::InvalidRequest,
                    R::InvalidPeerData,
                    R::PeerSignatureInvalid,
                    R::PeerPsbtInvalid,
                    R::InvalidReceiverList,
                    R::InvalidEvidence,
                    R::NonceReuseRefused,
                    R::InvalidTradeParameters,
                    R::WeakPassword,
                ],
                C::InvalidArgument,
                O::NotAppliedPermanent,
            ),
            (
                &[R::TradeNotFound, R::TxNotFound],
                C::NotFound,
                O::NotAppliedPermanent,
            ),
            (
                &[R::TradeAlreadyExists, R::WalletAlreadyExists],
                C::AlreadyExists,
                O::NotAppliedPermanent,
            ),
            (
                &[R::WrongPassword],
                C::PermissionDenied,
                O::NotAppliedPermanent,
            ),
            (
                &[
                    R::InternalError,
                    R::StoreFailure,
                    R::BroadcastFailed,
                    R::RecordFailed,
                    R::Unspecified,
                ],
                C::Internal,
                O::MaybeApplied,
            ),
        ];
        let mut listed: Vec<Reason> = rows.iter().flat_map(|row| row.0.iter().copied()).collect();
        for &(reasons, code, outcome) in rows {
            for &reason in reasons {
                assert_eq!(class(reason), (code, outcome), "{reason:?}");
            }
        }
        listed.sort_unstable();
        assert_eq!(listed, all_reasons(), "every reason is in exactly one row");
    }

    #[test]
    fn every_status_carries_one_decodable_detail_with_its_own_code() {
        for reason in all_reasons() {
            let status = status(reason, "a description");
            let (code, outcome) = class(reason);
            assert_eq!(status.code(), code, "{reason:?}");
            assert_eq!(status.message(), "a description");
            let detail = detail(&status).expect("one detail");
            assert_eq!(detail.reason(), reason);
            assert_eq!(detail.outcome(), outcome);

            // The embedded google.rpc.Status repeats the outer code and message, as grpc-java's
            // StatusProto requires, and names the detail type.
            let rpc_status = RpcStatus::decode(status.details()).unwrap();
            assert_eq!(rpc_status.code, code as i32);
            assert_eq!(rpc_status.message, "a description");
            assert_eq!(rpc_status.details.len(), 1);
            assert_eq!(rpc_status.details[0].type_url, DETAIL_TYPE_URL);
        }
    }

    /// The bytes of a reference encoding, put together by hand from the wire format of
    /// `google/rpc/status.proto` and `google/protobuf/any.proto`, so that the hand-written
    /// messages are checked against something other than themselves.
    #[test]
    fn a_status_detail_has_the_wire_bytes_of_google_rpc_status() {
        let mut expected = vec![
            0x08, 0x05, // code = 5 (NOT_FOUND)
            0x12, 0x01, b'x', // message = "x"
            0x1a, 0x2e, // details[0], an Any of 46 bytes
            0x0a, 0x26, // Any.type_url, 38 bytes
        ];
        expected.extend_from_slice(b"type.googleapis.com/musigd.ErrorDetail");
        expected.extend_from_slice(&[
            0x12, 0x04, // Any.value, 4 bytes: the ErrorDetail
            0x08, 0x22, // reason = 34 (TRADE_NOT_FOUND)
            0x10, 0x01, // outcome = 1 (NOT_APPLIED_PERMANENT)
        ]);
        assert_eq!(status(Reason::TradeNotFound, "x").details(), expected);
    }

    #[test]
    fn optional_detail_values_are_carried() {
        let status: Status = DaemonError::new(Reason::BroadcastFailed, "broadcast failed")
            .with_txid(&"ab".repeat(32))
            .with_field("peersDepositPsbt")
            .with_cause("lock poisoned")
            .into();
        let detail = detail(&status).unwrap();
        assert_eq!(detail.txid.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(detail.field.as_deref(), Some("peersDepositPsbt"));
        assert_eq!(detail.cause.as_deref(), Some("lock poisoned"));
        assert_eq!(detail.retry_at_tip, None);
    }

    #[test]
    fn descriptions_are_bounded_at_a_character_boundary() {
        let long = "\u{e9}".repeat(MAX_DESCRIPTION_BYTES);
        let status = status(Reason::InvalidRequest, long);
        assert!(status.message().len() <= MAX_DESCRIPTION_BYTES);
        assert!(status.message().len() >= MAX_DESCRIPTION_BYTES - 1);
        assert!(status.message().chars().all(|c| c == '\u{e9}'));
    }

    #[test]
    fn an_unclassified_status_gets_a_maybe_applied_detail_and_keeps_its_metadata() {
        let mut status = Status::invalid_argument("cannot open /home/user/wallet.sqlite");
        status
            .metadata_mut()
            .insert("x-broadcast-failed-txid", "00".parse().unwrap());
        let status = with_detail(status);
        assert_eq!(status.code(), Code::InvalidArgument);
        // Its own text went to the log: nothing classified it, so nothing vetted it (RW-22).
        assert_eq!(status.message(), UNCLASSIFIED_DESCRIPTION);
        assert!(!format!("{:?}", status.details()).contains("/home"));
        assert!(status.metadata().get("x-broadcast-failed-txid").is_some());
        let detail = detail(&status).unwrap();
        assert_eq!(detail.reason(), Reason::Unspecified);
        assert_eq!(detail.outcome(), Outcome::MaybeApplied);

        // A classified status is left alone.
        let classified = self::status(Reason::TradeNotFound, "missing");
        let again = with_detail(classified.clone());
        assert_eq!(again.details(), classified.details());
    }

    #[test]
    fn a_status_with_a_foreign_or_mismatched_detail_has_no_error_detail() {
        assert_eq!(detail(&Status::internal("no detail")), None);
        let classified = status(Reason::TradeNotFound, "missing");
        let wrong_code = Status::with_details(
            Code::Internal,
            "missing",
            Bytes::copy_from_slice(classified.details()),
        );
        assert_eq!(detail(&wrong_code), None);
    }
    /// The description a failure of `reason` must have: a fixed text when its outcome is unknown
    /// (RW-22), else its own.
    fn assert_described(status: &Status, reason: Reason, own: &str) {
        if class(reason).1 == Outcome::MaybeApplied {
            assert!(
                [DAEMON_FAULT_DESCRIPTION, WALLET_FAULT_DESCRIPTION].contains(&status.message()),
                "{own}: {}",
                status.message()
            );
        } else {
            assert_eq!(status.message(), own);
        }
    }

    /// INV-0009-08: every variant that exists of every error enum a handler can return, with its
    /// reviewed reason. The match in `protocol_reason` and its helpers lists them all by name; a
    /// variant missing here is one whose value could not be built in a test.
    #[test]
    #[expect(clippy::too_many_lines, reason = "one row per error variant")]
    fn every_protocol_error_has_its_reason() {
        use MultisigErrorKind as M;
        use TransactionErrorKind as T;
        use WalletErrorKind as W;
        use bdk_wallet::bitcoin::absolute::LockTime;
        use bdk_wallet::bitcoin::address::NetworkUnchecked;
        use bdk_wallet::bitcoin::psbt::{self, ExtractTxError};
        use bdk_wallet::bitcoin::sighash::TaprootError;
        use bdk_wallet::bitcoin::transaction::Version;
        use bdk_wallet::bitcoin::{Transaction, taproot};
        use bdk_wallet::miniscript::descriptor::ConversionError;
        use musig2::LiftedSignature;
        use musig2::errors::{
            InvalidSecretKeysError, KeyAggError, SigningError, TweakError, VerifyError,
        };
        use musig2::secp::{MaybeScalar, Scalar};
        use protocol::state::{ClosureType, TradeState};
        use wallet::cpfp::CpfpError;

        use crate::protocol::{ProtocolErrorKind as P, Role};

        let empty_tx = || Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        let io = || std::io::Error::other("cannot write /home/user/wallet.sqlite");
        let no_address = || {
            "no address"
                .parse::<bdk_wallet::bitcoin::Address<NetworkUnchecked>>()
                .unwrap_err()
        };
        let rows = [
            (P::MissingScriptKey, Reason::IllegalState),
            (P::AccessDenied, Reason::IllegalState),
            (
                P::IllegalStateTransition {
                    role: Role::BuyerAsTaker,
                    old_state: TradeState::Init,
                    new_state: TradeState::Init,
                },
                Reason::IllegalState,
            ),
            (P::ConflictingValue("fee rate"), Reason::ConflictingReplay),
            (P::OutOfBounds("fee rate"), Reason::InvalidRequest),
            (
                P::FeeRateMismatch {
                    field: "depositTxFeeRate",
                    rate: bdk_wallet::bitcoin::FeeRate::from_sat_per_kwu(1_000),
                },
                Reason::FeeRateMismatch,
            ),
            (
                P::Wallet(W::Cpfp(CpfpError::Unfunded {
                    needed: bdk_wallet::bitcoin::Amount::ONE_SAT,
                })),
                Reason::InsufficientFunds,
            ),
            (
                P::Wallet(W::Cpfp(CpfpError::OverSpendCap {
                    fee: bdk_wallet::bitcoin::Amount::ONE_SAT,
                    cap: bdk_wallet::bitcoin::Amount::ZERO,
                })),
                Reason::FeesTooHigh,
            ),
            (
                P::Wallet(W::Cpfp(CpfpError::AlreadyAtTarget)),
                Reason::IllegalState,
            ),
            (
                P::Wallet(W::Cpfp(CpfpError::NotAReplacement)),
                Reason::IllegalState,
            ),
            (P::AddressParse(no_address()), Reason::InvalidRequest),
            (P::PayoutKeyMismatch, Reason::InvalidPeerData),
            (P::MissingSwapTxOutputsHash, Reason::InvalidPeerData),
            (P::SwapTxSighashMismatch, Reason::InvalidPeerData),
            (P::NonTaprootAddress, Reason::InvalidPeerData),
            (P::SharedOutputScript, Reason::InvalidPeerData),
            (P::MalformedPreparedTx("anchor"), Reason::InvalidPeerData),
            (
                P::InsufficientRedirectionFunds {
                    available_msat: 1,
                    used_msat: 2,
                },
                Reason::InvalidReceiverList,
            ),
            (
                P::ExcessRedirectionFunds {
                    available_msat: 2,
                    used_msat: 1,
                },
                Reason::InvalidReceiverList,
            ),
            (
                P::TooManyRedirectReceivers { count: 2, bound: 1 },
                Reason::InvalidReceiverList,
            ),
            (
                P::NoFundsForRedirectReserve {
                    reserve: bdk_wallet::bitcoin::Amount::from_sat(24_725),
                    missing: bdk_wallet::bitcoin::Amount::ONE_SAT,
                },
                Reason::InsufficientFunds,
            ),
            (
                P::FeeBudgetExceeded {
                    fee: bdk_wallet::bitcoin::Amount::from_sat(2),
                    budget: bdk_wallet::bitcoin::Amount::ONE_SAT,
                },
                Reason::InvalidTradeParameters,
            ),
            (P::MiswiredSigningContext, Reason::InternalError),
            (
                P::OwnSignatureInvalid(T::InvalidSignature(0)),
                Reason::InternalError,
            ),
            (
                P::UnsupportedClosureType(ClosureType::Custom),
                Reason::InternalError,
            ),
            // Transaction errors.
            (P::Transaction(T::MissingLockTime), Reason::IllegalState),
            (P::Transaction(T::MissingTxOutput), Reason::IllegalState),
            (P::Transaction(T::MissingDescriptor), Reason::IllegalState),
            (P::Transaction(T::MissingAddress), Reason::IllegalState),
            (P::Transaction(T::MissingAmount), Reason::IllegalState),
            (P::Transaction(T::MissingReceiverList), Reason::IllegalState),
            (P::Transaction(T::MissingFeeRate), Reason::IllegalState),
            (P::Transaction(T::MissingPsbt), Reason::IllegalState),
            (P::Transaction(T::MissingTransaction), Reason::IllegalState),
            (P::Transaction(T::MissingSignature), Reason::IllegalState),
            (P::Transaction(T::Overflow), Reason::InvalidTradeParameters),
            (P::Transaction(T::InvalidWitness), Reason::PeerPsbtInvalid),
            (P::Transaction(T::InvalidPsbt), Reason::PeerPsbtInvalid),
            (
                P::Transaction(T::UntrustedPsbt("adds a leaf")),
                Reason::PeerPsbtInvalid,
            ),
            (
                P::Transaction(T::ConflictingValue("fee_rate")),
                Reason::ConflictingReplay,
            ),
            (
                P::Transaction(T::DustOutput(bdk_wallet::bitcoin::Amount::ONE_SAT, 0)),
                Reason::InvalidTradeParameters,
            ),
            (
                P::Transaction(T::NonstandardTxWeight(
                    bdk_wallet::bitcoin::Weight::MAX_BLOCK,
                )),
                Reason::InvalidTradeParameters,
            ),
            (
                P::Transaction(T::NonstandardOutputScript(1)),
                Reason::InvalidPeerData,
            ),
            (
                P::Transaction(T::InvalidSignature(0)),
                Reason::PeerSignatureInvalid,
            ),
            (
                P::Transaction(T::AddressParse(no_address())),
                Reason::InvalidPeerData,
            ),
            (
                P::Transaction(T::Taproot(TaprootError::InvalidSighashType(9))),
                Reason::InternalError,
            ),
            (
                P::Transaction(T::InputsIndex(empty_tx().tx_in(0).unwrap_err())),
                Reason::InternalError,
            ),
            (
                P::Transaction(T::SigFromSlice(
                    taproot::Signature::from_slice(&[]).unwrap_err(),
                )),
                Reason::PeerSignatureInvalid,
            ),
            (
                P::Transaction(T::Psbt(psbt::Error::InvalidMagic)),
                Reason::PeerPsbtInvalid,
            ),
            (
                P::Transaction(T::ExtractTx(Box::new(ExtractTxError::MissingInputValue {
                    tx: empty_tx(),
                }))),
                Reason::InternalError,
            ),
            (
                P::Transaction(T::Miniscript(
                    bdk_wallet::miniscript::Error::NonMinimalVerify("x".to_owned()),
                )),
                Reason::InternalError,
            ),
            (
                P::Transaction(T::Conversion(ConversionError::HardenedChild)),
                Reason::InternalError,
            ),
            (
                P::Transaction(T::Wallet(W::InvalidUTXO)),
                Reason::InputsSpent,
            ),
            (
                P::Transaction(T::Wallet(W::Persistence(io().into()))),
                Reason::StoreFailure,
            ),
            // Multisig errors.
            (P::Multisig(M::MissingPrvKey), Reason::IllegalState),
            (P::Multisig(M::MissingKeyShare), Reason::IllegalState),
            (P::Multisig(M::MissingNonceShare), Reason::IllegalState),
            (P::Multisig(M::MissingPartialSig), Reason::IllegalState),
            (P::Multisig(M::MissingAggPubKey), Reason::IllegalState),
            (P::Multisig(M::MissingAggSig), Reason::IllegalState),
            (P::Multisig(M::MissingAggNonce), Reason::IllegalState),
            (P::Multisig(M::NonceReuse), Reason::NonceReuseRefused),
            (P::Multisig(M::ZeroNonce), Reason::InvalidPeerData),
            (P::Multisig(M::MismatchedKeyPair), Reason::InvalidPeerData),
            (P::Multisig(M::MismatchedSigs), Reason::InvalidPeerData),
            (P::Multisig(M::ConflictingValue), Reason::ConflictingReplay),
            (
                P::Multisig(M::InvalidPeersPartialSig),
                Reason::PeerSignatureInvalid,
            ),
            (P::Multisig(M::KeyAgg(KeyAggError)), Reason::InvalidPeerData),
            (
                P::Multisig(M::Signing(SigningError::UnknownKey)),
                Reason::InternalError,
            ),
            (
                P::Multisig(M::Verify(VerifyError::UnknownKey)),
                Reason::InternalError,
            ),
            (P::Multisig(M::Tweak(TweakError)), Reason::InternalError),
            (
                P::Multisig(M::InvalidSecretKeys(InvalidSecretKeysError)),
                Reason::InternalError,
            ),
            (
                P::Multisig(M::DecodeLiftedSignature(
                    LiftedSignature::from_bytes(&[]).unwrap_err(),
                )),
                Reason::InvalidPeerData,
            ),
            (
                P::Multisig(M::ZeroScalar(
                    Scalar::try_from(MaybeScalar::Zero).unwrap_err(),
                )),
                Reason::InvalidPeerData,
            ),
            // Wallet errors (also those wrapped above in a transaction error).
            (P::Wallet(W::InvalidPassword), Reason::WrongPassword),
            (
                P::Wallet(W::WalletAlreadyExists),
                Reason::WalletAlreadyExists,
            ),
            (P::Wallet(W::InvalidUTXO), Reason::InputsSpent),
            (P::Wallet(W::NotTaprootAddress), Reason::InvalidRequest),
            (
                P::Wallet(W::AlreadyReserved(bdk_wallet::bitcoin::OutPoint::null())),
                Reason::IllegalState,
            ),
            (P::Wallet(W::ReservationUnsupported), Reason::InternalError),
            (P::Wallet(W::MalformedPsbt), Reason::PeerPsbtInvalid),
            (P::Wallet(W::Persistence(io().into())), Reason::StoreFailure),
            (P::Wallet(W::PasswordNotChanged), Reason::StoreFailure),
            (P::Wallet(W::PasswordChangeUnresolved), Reason::StoreFailure),
            (P::Wallet(W::PasswordChangeUnfinished), Reason::IllegalState),
            (P::Wallet(W::DuplicateKey), Reason::InternalError),
            (P::Wallet(W::MismatchedDescriptor), Reason::InternalError),
            (P::Wallet(W::NoWallet), Reason::InternalError),
            (P::Wallet(W::SeedDescriptorMismatch), Reason::IllegalState),
            (P::Wallet(W::Recovering), Reason::DaemonNotReady),
            (P::Wallet(W::generic(io())), Reason::InternalError),
            (
                P::Wallet(W::Conversion(ConversionError::MultiKey)),
                Reason::InternalError,
            ),
            (
                P::Wallet(W::TransactionNotFound(empty_tx().compute_txid())),
                Reason::TxNotFound,
            ),
            (
                P::Wallet(W::TransactionConfirmed(empty_tx().compute_txid())),
                Reason::TxAlreadyConfirmed,
            ),
            (
                P::Wallet(W::TransactionNotPending(empty_tx().compute_txid())),
                Reason::IllegalState,
            ),
        ];
        for (error, reason) in rows {
            let description = error.to_string();
            let status = Status::from(DaemonError::from(error));
            assert_eq!(detail(&status).unwrap().reason(), reason, "{description}");
            assert_described(&status, reason, &description);
        }
    }

    /// RW-30: a wallet whose stored seed words do not give its descriptors can never sign, so the
    /// refusal is a permanent `ILLEGAL_STATE` that carries its own cause and remedy, on the trade
    /// path and on the wallet service path, and names no local path or table.
    #[test]
    fn a_seed_descriptor_mismatch_is_a_permanent_illegal_state_with_its_own_text() {
        use WalletErrorKind::SeedDescriptorMismatch as Mismatch;

        use crate::protocol::ProtocolErrorKind as P;
        let path = "/home/user/.local/share/Bisq2/musigd/wallet/bmp_bdk_wallet.db3";
        let own = Mismatch.to_string();
        let trade_path = [
            P::Wallet(Mismatch),
            P::Transaction(TransactionErrorKind::Wallet(Mismatch)),
        ]
        .map(|error| {
            assert!(error.to_string().contains(&own), "{error}");
            Status::from(DaemonError::from(error))
        });
        let wallet_path = crate::bmp_wallet_service::status_from(
            &anyhow::Error::new(Mismatch).context(format!("while signing with {path}")),
        );
        for status in trade_path.iter().chain([&wallet_path]) {
            assert_eq!(status.code(), Code::FailedPrecondition, "{status:?}");
            let detail = detail(status).unwrap();
            assert_eq!(detail.reason(), Reason::IllegalState);
            assert_eq!(detail.outcome(), Outcome::NotAppliedPermanent);
            assert!(status.message().contains(&own), "{}", status.message());
            assert!(status.message().len() <= MAX_DESCRIPTION_BYTES);
            for remedy in [
                "keep its wallet and data directories",
                "empty wallet directory",
                "empty data directory for a new wallet, and move the coins",
                "pre-fix-seeds.md",
            ] {
                assert!(status.message().contains(remedy), "{}", status.message());
            }
            for leak in [path, ".db3", "bmp_", "table"] {
                assert!(!status.message().contains(leak), "{}", status.message());
            }
            assert!(!format!("{:?}", status.details()).contains("/home"));
        }
    }

    #[test]
    fn a_wallet_failure_of_the_daemon_does_not_describe_local_paths() {
        use crate::protocol::ProtocolErrorKind as P;
        let path = "/home/user/.local/share/Bisq2/musigd/wallet.sqlite";
        let io = std::io::Error::other(format!("cannot write {path}"));
        let error = P::Wallet(WalletErrorKind::Persistence(io.into()));
        assert!(
            error.to_string().contains(path),
            "the test needs a path in the error"
        );

        let status = Status::from(DaemonError::from(error));
        let detail = detail(&status).unwrap();
        assert_eq!(detail.reason(), Reason::StoreFailure);
        assert_eq!(detail.outcome(), Outcome::MaybeApplied);
        assert!(!status.message().contains("/home"), "{}", status.message());
        assert!(!format!("{:?}", status.details()).contains("/home"));

        // Nor when the wallet failure surfaces inside a transaction error, or as a daemon fault
        // of the transaction layer whose text names a path.
        let nested = P::Transaction(TransactionErrorKind::Wallet(WalletErrorKind::Persistence(
            std::io::Error::other(format!("cannot write {path}")).into(),
        )));
        let miniscript = P::Transaction(TransactionErrorKind::Miniscript(
            bdk_wallet::miniscript::Error::NonMinimalVerify(path.to_owned()),
        ));
        for error in [nested, miniscript] {
            assert!(error.to_string().contains(path));
            let status = Status::from(DaemonError::from(error));
            assert!(!status.message().contains("/home"), "{}", status.message());
            assert!(!format!("{:?}", status.details()).contains("/home"));
        }
    }
}
