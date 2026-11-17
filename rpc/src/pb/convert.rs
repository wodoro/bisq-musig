use bdk_wallet::bitcoin::address::NetworkUnchecked;
use bdk_wallet::bitcoin::hashes::{Hash as _, sha256};
use bdk_wallet::bitcoin::{
    Address, Amount, Psbt, TapSighash, Transaction, Txid, XOnlyPublicKey, consensus,
};
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::error::CreateTxError;
use bdk_wallet::{Balance, LocalOutput};
use musig2::PubNonce;
use musig2::secp::{MaybeScalar, Point, Scalar};
use prost::UnknownEnumValue;
use protocol::receiver::Receiver;
use tonic::{Result, Status};

use crate::pb::musigrpc::{
    self, NonceSharesMessage, PartialSignaturesMessage, ReceiverAddressAndAmount,
};
use crate::pb::walletrpc::{
    ConfEvent, ConfidenceType, ConfirmationBlockTime, TransactionOutput, WalletBalanceResponse,
};
use crate::protocol::{
    ContractualTxids, ExchangedAddresses, ExchangedNonces, ExchangedSigs, ProtocolErrorKind, Role,
};
use crate::storage::{ByRef, ByVal};
use crate::wallet::TxConfidence;

/// Serializers that stand in for a secret's value.
///
/// `handle_request` logs every request (and response) as JSON, so any field carrying a password,
/// passphrase or seed phrase is wired up to one of these in `build.rs`. The field still shows up
/// in the log — so it's obvious whether the client sent one — but never its content.
pub(crate) mod redact {
    use serde::Serializer;

    const PLACEHOLDER: &str = "<redacted>";

    pub fn string<S: Serializer>(_value: &String, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(PLACEHOLDER)
    }

    pub fn string_vec<S: Serializer>(value: &[String], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(value.iter().map(|_| PLACEHOLDER))
    }

    /// For private key shares, which are as sensitive as a password.
    #[expect(
        clippy::ref_option,
        reason = "serde's `serialize_with` passes the field by reference"
    )]
    pub fn opt_bytes<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(_) => serializer.serialize_some(PLACEHOLDER),
            None => serializer.serialize_none(),
        }
    }
}

pub(crate) mod hex {
    use serde::Serializer;
    use serde_with::SerializeAs;
    use serde_with::formats::Lowercase;
    use serde_with::hex::Hex;

    pub struct ByteReversedHex;

    impl<T: AsRef<[u8]>> SerializeAs<T> for ByteReversedHex {
        fn serialize_as<S: Serializer>(source: &T, serializer: S) -> Result<S::Ok, S::Error> {
            let mut source = source.as_ref().to_owned();
            source.reverse();
            Hex::<Lowercase>::serialize_as(&source, serializer)
        }
    }
}

pub trait CheckInSignedRange: Sized {
    /// # Errors
    /// Will return `Err` if casting to a signed integer of the same size would overflow
    fn check_in_signed_range(self) -> Result<Self>;
}

impl CheckInSignedRange for u64 {
    fn check_in_signed_range(self) -> Result<Self> {
        if self > i64::MAX as Self {
            return Err(Status::invalid_argument(format!("out of signed range: {self}")));
        }
        Ok(self)
    }
}

pub trait TryProtoInto<T> {
    /// # Errors
    /// Will return `Err` if conversion from proto fails
    fn try_proto_into(self) -> Result<T>;
}

macro_rules! impl_try_proto_into_for_slice {
    ($into_type:ty, $try_from_fn:expr, $err_msg:literal) => {
        impl TryProtoInto<$into_type> for &[u8] {
            fn try_proto_into(self) -> Result<$into_type> {
                $try_from_fn(self).map_err(|e| {
                    Status::invalid_argument(format!("could not decode {}: {e}", $err_msg))
                })
            }
        }
    };
}

impl_try_proto_into_for_slice!(Point, Point::try_from, "nonzero point");
impl_try_proto_into_for_slice!(PubNonce, PubNonce::try_from, "pub nonce");
impl_try_proto_into_for_slice!(Scalar, Scalar::try_from, "nonzero scalar");
impl_try_proto_into_for_slice!(MaybeScalar, MaybeScalar::try_from, "scalar");

impl_try_proto_into_for_slice!(Txid, Txid::from_slice, "txid");
impl_try_proto_into_for_slice!(TapSighash, TapSighash::from_slice, "sighash");
impl_try_proto_into_for_slice!(sha256::Hash, sha256::Hash::from_slice, "SHA256 hash");
impl_try_proto_into_for_slice!(XOnlyPublicKey, XOnlyPublicKey::from_slice, "x-only pubkey");
impl_try_proto_into_for_slice!(Transaction, consensus::deserialize, "transaction");
impl_try_proto_into_for_slice!(Psbt, Psbt::deserialize, "PSBT");

impl TryProtoInto<Role> for i32 {
    fn try_proto_into(self) -> Result<Role> {
        TryInto::<musigrpc::Role>::try_into(self)
            .map_err(|UnknownEnumValue(i)| Status::out_of_range(format!("unknown enum value: {i}")))
            .map(Into::into)
    }
}

impl TryProtoInto<Address<NetworkUnchecked>> for &str {
    fn try_proto_into(self) -> Result<Address<NetworkUnchecked>> {
        self.parse::<Address<_>>()
            .map_err(|e| Status::invalid_argument(format!("could not parse address: {e}")))
    }
}

impl TryProtoInto<Receiver<NetworkUnchecked>> for ReceiverAddressAndAmount {
    fn try_proto_into(self) -> Result<Receiver<NetworkUnchecked>> {
        Ok(Receiver {
            address: self.address.try_proto_into()?,
            amount: Amount::from_sat(self.amount.check_in_signed_range()?),
        })
    }
}

impl<T> TryProtoInto<T> for Vec<u8> where for<'a> &'a [u8]: TryProtoInto<T> {
    fn try_proto_into(self) -> Result<T> { (&self[..]).try_proto_into() }
}

impl<T> TryProtoInto<T> for String where for<'a> &'a str: TryProtoInto<T> {
    fn try_proto_into(self) -> Result<T> { (&self[..]).try_proto_into() }
}

impl<T, S: TryProtoInto<T>> TryProtoInto<Option<T>> for Option<S> {
    fn try_proto_into(self) -> Result<Option<T>> {
        Ok(match self {
            None => None,
            Some(x) => Some(x.try_proto_into()?)
        })
    }
}

/// Everything a `NonceSharesMessage` carries, so that no field is left at a placeholder value.
pub struct SentNonceShares<'a> {
    pub addresses: ExchangedAddresses<'a, ByRef>,
    pub half_deposit_psbt: &'a Psbt,
    pub redirection_amount_msat: u64,
    pub nonces: ExchangedNonces<'a, ByRef>,
}

type ReceivedAddressesNoncesPair<'a> = (ExchangedAddresses<'a, ByVal, NetworkUnchecked>, ExchangedNonces<'a, ByVal>);

impl<'a> TryProtoInto<ReceivedAddressesNoncesPair<'a>> for NonceSharesMessage {
    fn try_proto_into(self) -> Result<ReceivedAddressesNoncesPair<'a>> {
        Ok((ExchangedAddresses {
            warning_tx_fee_bump:
            self.warning_tx_fee_bump_address.try_proto_into()?,
            redirect_tx_fee_bump:
            self.redirect_tx_fee_bump_address.try_proto_into()?,
            claim_tx_payout:
            self.claim_tx_payout_address.try_proto_into()?,
        }, ExchangedNonces {
            swap_tx_input:
            self.swap_tx_input_nonce_share.try_proto_into()?,
            buyers_warning_tx_buyer_input:
            self.buyers_warning_tx_buyer_input_nonce_share.try_proto_into()?,
            buyers_warning_tx_seller_input:
            self.buyers_warning_tx_seller_input_nonce_share.try_proto_into()?,
            sellers_warning_tx_buyer_input:
            self.sellers_warning_tx_buyer_input_nonce_share.try_proto_into()?,
            sellers_warning_tx_seller_input:
            self.sellers_warning_tx_seller_input_nonce_share.try_proto_into()?,
            buyers_redirect_tx_input:
            self.buyers_redirect_tx_input_nonce_share.try_proto_into()?,
            sellers_redirect_tx_input:
            self.sellers_redirect_tx_input_nonce_share.try_proto_into()?,
            buyers_claim_tx_input:
            self.buyers_claim_tx_input_nonce_share.try_proto_into()?,
            sellers_claim_tx_input:
            self.sellers_claim_tx_input_nonce_share.try_proto_into()?,
        }))
    }
}

impl<'a> TryProtoInto<ExchangedSigs<'a, ByVal>> for PartialSignaturesMessage {
    fn try_proto_into(self) -> Result<ExchangedSigs<'a, ByVal>> {
        Ok(ExchangedSigs {
            peers_warning_tx_buyer_input_partial_signature:
            self.peers_warning_tx_buyer_input_partial_signature.try_proto_into()?,
            peers_warning_tx_seller_input_partial_signature:
            self.peers_warning_tx_seller_input_partial_signature.try_proto_into()?,
            peers_redirect_tx_input_partial_signature:
            self.peers_redirect_tx_input_partial_signature.try_proto_into()?,
            peers_claim_tx_input_partial_signature:
            self.peers_claim_tx_input_partial_signature.try_proto_into()?,
            swap_tx_input_partial_signature:
            self.swap_tx_input_partial_signature.try_proto_into()?,
            swap_tx_input_sighash:
            self.swap_tx_input_sighash.try_proto_into()?,
            swap_tx_outputs_hash:
            self.swap_tx_outputs_hash.try_proto_into()?,
            contractual_txids:
            None, // ignore any contract-forming txids passed by the client
        })
    }
}

impl From<musigrpc::Role> for Role {
    fn from(value: musigrpc::Role) -> Self {
        match value {
            musigrpc::Role::SellerAsMaker => Self::SellerAsMaker,
            musigrpc::Role::SellerAsTaker => Self::SellerAsTaker,
            musigrpc::Role::BuyerAsMaker => Self::BuyerAsMaker,
            musigrpc::Role::BuyerAsTaker => Self::BuyerAsTaker
        }
    }
}

impl From<SentNonceShares<'_>> for NonceSharesMessage {
    fn from(sent: SentNonceShares) -> Self {
        let SentNonceShares {
            addresses,
            half_deposit_psbt,
            redirection_amount_msat,
            nonces,
        } = sent;
        Self {
            half_deposit_psbt: half_deposit_psbt.serialize(),
            redirection_amount_msat,
            // Addresses...
            warning_tx_fee_bump_address: addresses.warning_tx_fee_bump.to_string(),
            redirect_tx_fee_bump_address: addresses.redirect_tx_fee_bump.to_string(),
            claim_tx_payout_address: addresses.claim_tx_payout.to_string(),
            // Actual nonce shares...
            swap_tx_input_nonce_share:
            nonces.swap_tx_input.serialize().into(),
            buyers_warning_tx_buyer_input_nonce_share:
            nonces.buyers_warning_tx_buyer_input.serialize().into(),
            buyers_warning_tx_seller_input_nonce_share:
            nonces.buyers_warning_tx_seller_input.serialize().into(),
            sellers_warning_tx_buyer_input_nonce_share:
            nonces.sellers_warning_tx_buyer_input.serialize().into(),
            sellers_warning_tx_seller_input_nonce_share:
            nonces.sellers_warning_tx_seller_input.serialize().into(),
            buyers_redirect_tx_input_nonce_share:
            nonces.buyers_redirect_tx_input.serialize().into(),
            sellers_redirect_tx_input_nonce_share:
            nonces.sellers_redirect_tx_input.serialize().into(),
            buyers_claim_tx_input_nonce_share:
            nonces.buyers_claim_tx_input.serialize().into(),
            sellers_claim_tx_input_nonce_share:
            nonces.sellers_claim_tx_input.serialize().into(),
        }
    }
}

impl From<ContractualTxids> for musigrpc::ContractualTxIds {
    fn from(value: ContractualTxids) -> Self {
        Self {
            deposit_tx_id: value.deposit.to_string(),
            buyers_warning_tx_id: value.buyers_warning.to_string(),
            sellers_warning_tx_id: value.sellers_warning.to_string(),
            buyers_redirect_tx_id: value.buyers_redirect.to_string(),
            sellers_redirect_tx_id: value.sellers_redirect.to_string(),
        }
    }
}

impl From<ExchangedSigs<'_, ByRef>> for PartialSignaturesMessage {
    fn from(value: ExchangedSigs<ByRef>) -> Self {
        Self {
            peers_warning_tx_buyer_input_partial_signature:
            value.peers_warning_tx_buyer_input_partial_signature.serialize().into(),
            peers_warning_tx_seller_input_partial_signature:
            value.peers_warning_tx_seller_input_partial_signature.serialize().into(),
            peers_redirect_tx_input_partial_signature:
            value.peers_redirect_tx_input_partial_signature.serialize().into(),
            peers_claim_tx_input_partial_signature:
            value.peers_claim_tx_input_partial_signature.serialize().into(),
            swap_tx_input_partial_signature:
            value.swap_tx_input_partial_signature.map(|s| s.serialize().into()),
            swap_tx_input_sighash:
            value.swap_tx_input_sighash.map(|s| s.as_byte_array().into()),
            swap_tx_outputs_hash:
            value.swap_tx_outputs_hash.map(|h| h.as_byte_array().into()),
            contractual_tx_ids:
            value.contractual_txids.map(ContractualTxids::into),
        }
    }
}

impl From<Balance> for WalletBalanceResponse {
    fn from(value: Balance) -> Self {
        Self {
            immature: value.immature.to_sat(),
            trusted_pending: value.trusted_pending.to_sat(),
            untrusted_pending: value.untrusted_pending.to_sat(),
            confirmed: value.confirmed.to_sat(),
        }
    }
}

impl From<LocalOutput> for TransactionOutput {
    fn from(value: LocalOutput) -> Self {
        Self {
            tx_id: value.outpoint.txid.to_byte_array().into(),
            vout: value.outpoint.vout,
            script_pub_key: value.txout.script_pubkey.into_bytes(),
            value: value.txout.value.to_sat(),
        }
    }
}

impl From<TxConfidence> for ConfEvent {
    fn from(TxConfidence { wallet_tx, num_confirmations }: TxConfidence) -> Self {
        let raw_tx = Some(consensus::serialize(&wallet_tx.tx));
        let (confidence_type, confirmation_block_time) = match wallet_tx.chain_position {
            ChainPosition::Confirmed { anchor, .. } =>
                (ConfidenceType::Confirmed, Some(ConfirmationBlockTime {
                    block_hash: anchor.block_id.hash.to_byte_array().into(),
                    block_height: anchor.block_id.height,
                    confirmation_time: anchor.confirmation_time,
                })),
            ChainPosition::Unconfirmed { .. } => (ConfidenceType::Unconfirmed, None)
        };
        Self {
            raw_tx,
            confidence_type: confidence_type.into(),
            num_confirmations,
            confirmation_block_time,
        }
    }
}

impl From<ProtocolErrorKind> for Status {
    /// The client or the peer sent something the trade cannot use, so that a client can tell it
    /// from a daemon failure. Everything else stays INTERNAL until RD-22 sorts it.
    fn from(value: ProtocolErrorKind) -> Self {
        use ProtocolErrorKind as P;
        use protocol::multisig::MultisigErrorKind as M;
        use protocol::transaction::TransactionErrorKind as T;
        use wallet::error::WalletErrorKind as W;
        let message = value.to_string();
        match value {
            P::OutOfBounds(_)
            | P::NonTaprootAddress
            | P::SharedOutputScript
            | P::MalformedPreparedTx(_)
            | P::SwapTxSighashMismatch
            | P::MissingSwapTxOutputsHash
            | P::Multisig(M::InvalidPeersPartialSig)
            | P::Transaction(T::NonstandardOutputScript(_)) => Self::invalid_argument(message),
            // A retry that differs from what this trade already took.
            P::ConflictingValue(_)
            | P::Multisig(M::ConflictingValue)
            | P::Transaction(T::ConflictingValue(_)) => Self::failed_precondition(message),
            // Too few spendable coins to fund the trade (RW-17): the user can fund the wallet.
            P::Wallet(W::CreateTx(CreateTxError::CoinSelection(_)))
            | P::Transaction(T::Wallet(W::CreateTx(CreateTxError::CoinSelection(_)))) => {
                Self::failed_precondition(message)
            }
            _ => Self::internal(message),
        }
    }
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::Amount;
    use bdk_wallet::coin_selection::InsufficientFunds;
    use bdk_wallet::error::CreateTxError;
    use bdk_wallet::serde_json;

    use crate::pb::musigrpc::{CloseTradeRequest, CloseTradeResponse, SwapTxSignatureResponse};
    use crate::pb::walletrpc::{ConfEvent, ConfidenceType};

    #[test]
    fn private_key_shares_are_redacted_in_the_request_log() {
        // Base64 of these bytes would be "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".
        let share = || Some((0..32).collect::<Vec<u8>>());
        let logged = [
            serde_json::to_string(&CloseTradeRequest {
                my_output_peers_prv_key_share: share(),
                ..Default::default()
            }),
            serde_json::to_string(&CloseTradeResponse {
                peer_output_prv_key_share: share(),
                ..Default::default()
            }),
            serde_json::to_string(&SwapTxSignatureResponse {
                peer_output_prv_key_share: share(),
            }),
        ];
        for json in logged {
            let json = json.unwrap();
            assert!(json.contains("<redacted>"), "{json}");
            assert!(!json.contains("AAECAwQF"), "a key share leaked: {json}");
        }
        let absent = serde_json::to_string(&CloseTradeRequest::default()).unwrap();
        assert!(!absent.contains("<redacted>"), "{absent}");
    }

    #[test]
    fn peer_messages_with_a_field_of_the_wrong_length_are_refused() {
        // SR-24, Rust side: every fixed-length field of a peer message is decoded at its exact
        // length, so a truncated or padded field is an invalid argument, not a silent misread.
        use musig2::secp::Scalar;
        type Field = fn(&mut PartialSignaturesMessage) -> &mut Vec<u8>;

        use super::{ExchangedSigs, ReceivedAddressesNoncesPair, TryProtoInto};
        use crate::pb::musigrpc::{NonceSharesMessage, PartialSignaturesMessage};
        use crate::storage::ByVal;

        let partial_signatures = || PartialSignaturesMessage {
            peers_warning_tx_buyer_input_partial_signature: vec![1; 32],
            peers_warning_tx_seller_input_partial_signature: vec![1; 32],
            peers_redirect_tx_input_partial_signature: vec![1; 32],
            peers_claim_tx_input_partial_signature: vec![1; 32],
            swap_tx_input_partial_signature: Some(vec![1; 32]),
            swap_tx_input_sighash: Some(vec![2; 32]),
            swap_tx_outputs_hash: Some(vec![3; 32]),
            contractual_tx_ids: None,
        };
        let decodes = |m: PartialSignaturesMessage| {
            match TryProtoInto::<ExchangedSigs<ByVal>>::try_proto_into(m) {
                Ok(_) => true,
                Err(status) => {
                    assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status}");
                    false
                }
            }
        };
        assert!(decodes(partial_signatures()));
        let fields: [Field; 7] = [
            |m| &mut m.peers_warning_tx_buyer_input_partial_signature,
            |m| &mut m.peers_warning_tx_seller_input_partial_signature,
            |m| &mut m.peers_redirect_tx_input_partial_signature,
            |m| &mut m.peers_claim_tx_input_partial_signature,
            |m| m.swap_tx_input_partial_signature.as_mut().expect("set"),
            |m| m.swap_tx_input_sighash.as_mut().expect("set"),
            |m| m.swap_tx_outputs_hash.as_mut().expect("set"),
        ];
        for (i, field) in fields.into_iter().enumerate() {
            for len in [0, 31, 33] {
                let mut message = partial_signatures();
                field(&mut message).resize(len, 1);
                assert!(!decodes(message), "field {i} with {len} bytes");
            }
        }

        let [r1, r2] = [Scalar::one(), Scalar::two()].map(|k| k.base_point_mul());
        let nonce = musig2::PubNonce::new(r1, r2).serialize().to_vec();
        let address = "bcrt1p88h9s6lq8jw3ehdlljp7sa85kwpp9lvyrl077twvjnackk4lxt0sffnlrk".to_owned();
        let nonce_shares = || NonceSharesMessage {
            warning_tx_fee_bump_address: address.clone(),
            redirect_tx_fee_bump_address: address.clone(),
            claim_tx_payout_address: address.clone(),
            half_deposit_psbt: vec![],
            redirection_amount_msat: 0,
            swap_tx_input_nonce_share: nonce.clone(),
            buyers_warning_tx_buyer_input_nonce_share: nonce.clone(),
            buyers_warning_tx_seller_input_nonce_share: nonce.clone(),
            sellers_warning_tx_buyer_input_nonce_share: nonce.clone(),
            sellers_warning_tx_seller_input_nonce_share: nonce.clone(),
            buyers_redirect_tx_input_nonce_share: nonce.clone(),
            sellers_redirect_tx_input_nonce_share: nonce.clone(),
            buyers_claim_tx_input_nonce_share: nonce.clone(),
            sellers_claim_tx_input_nonce_share: nonce.clone(),
        };
        let decodes = |m: NonceSharesMessage| {
            match TryProtoInto::<ReceivedAddressesNoncesPair>::try_proto_into(m) {
                Ok(_) => true,
                Err(status) => {
                    assert_eq!(status.code(), tonic::Code::InvalidArgument, "{status}");
                    false
                }
            }
        };
        assert!(decodes(nonce_shares()));
        for len in [0, 65, 67] {
            let mut message = nonce_shares();
            message.sellers_claim_tx_input_nonce_share.resize(len, 2);
            assert!(!decodes(message), "nonce with {len} bytes");
        }
        let mut message = nonce_shares();
        message.claim_tx_payout_address.pop();
        assert!(!decodes(message), "address with a bad checksum");
    }

    #[test]
    fn faults_of_the_client_or_the_peer_are_not_internal_errors() {
        use protocol::multisig::MultisigErrorKind;
        use protocol::transaction::TransactionErrorKind;
        use tonic::{Code, Status};

        use crate::protocol::ProtocolErrorKind as P;
        let code = |e: P| Status::from(e).code();
        for e in [
            P::OutOfBounds("fee rate"),
            P::NonTaprootAddress,
            P::SharedOutputScript,
            P::MalformedPreparedTx("anchor"),
            P::SwapTxSighashMismatch,
            P::MissingSwapTxOutputsHash,
            P::Multisig(MultisigErrorKind::InvalidPeersPartialSig),
            P::Transaction(TransactionErrorKind::NonstandardOutputScript(0)),
        ] {
            assert_eq!(code(e), Code::InvalidArgument);
        }
        for e in [
            P::ConflictingValue("peer's multisig script key"),
            P::Multisig(MultisigErrorKind::ConflictingValue),
            P::Transaction(TransactionErrorKind::ConflictingValue("fee_rate")),
        ] {
            assert_eq!(code(e), Code::FailedPrecondition);
        }
        let short = || {
            wallet::error::WalletErrorKind::CreateTx(CreateTxError::CoinSelection(
                InsufficientFunds {
                    needed: Amount::from_sat(2),
                    available: Amount::from_sat(1),
                },
            ))
        };
        // Funding a trade from too few coins, as the half deposit PSBT does (RW-17).
        assert_eq!(code(P::Wallet(short())), Code::FailedPrecondition);
        assert_eq!(
            code(P::Transaction(TransactionErrorKind::Wallet(short()))),
            Code::FailedPrecondition
        );
        assert_eq!(code(P::MiswiredSigningContext), Code::Internal);
        assert_eq!(code(P::AccessDenied), Code::Internal);
        let status = Status::from(P::OutOfBounds("fee rate"));
        assert_eq!(status.message(), "fee rate out of bounds");
    }

    #[test]
    fn conf_event_default() {
        let missing_tx_conf_event = ConfEvent {
            raw_tx: None,
            confidence_type: ConfidenceType::Missing.into(),
            num_confirmations: 0,
            confirmation_block_time: None,
        };
        assert_eq!(ConfEvent::default(), missing_tx_conf_event);
    }
}
