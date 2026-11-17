use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::key::TweakedPublicKey;
use bdk_wallet::bitcoin::taproot::Signature;
use bdk_wallet::bitcoin::{Address, Network, PublicKey, TapNodeHash, TapSighash};
use musig2::adaptor::AdaptorSignature;
use musig2::secp::{MaybePoint, MaybeScalar, Point, Scalar};
use musig2::{
    AggNonce, KeyAggContext, LiftedSignature, NonceSeed, PartialSignature, PubNonce, SecNonce,
    SecNonceBuilder,
};
use thiserror::Error;

pub struct KeyPair {
    pub_key: Point,
    prv_key: Option<Scalar>,
}

impl KeyPair {
    pub const fn pub_key(&self) -> &Point { &self.pub_key }

    pub fn prv_key(&self) -> Result<&Scalar> {
        self.prv_key.as_ref().ok_or(MultisigErrorKind::MissingPrvKey)
    }

    const fn from_public(pub_key: Point) -> Self {
        Self { pub_key, prv_key: None }
    }

    fn from_private(prv_key: Scalar) -> Self {
        Self { pub_key: prv_key.base_point_mul(), prv_key: Some(prv_key) }
    }

    fn random<R: rand::RngCore + rand::CryptoRng>(rng: &mut R) -> Self {
        Self::from_private(Scalar::random(rng))
    }

    fn set_prv_key(&mut self, prv_key: Scalar) -> Result<&Scalar> {
        if self.pub_key != prv_key.base_point_mul() {
            return Err(MultisigErrorKind::MismatchedKeyPair);
        }
        Ok(self.prv_key.insert(prv_key))
    }
}

struct NoncePair {
    pub_nonce: PubNonce,
    sec_nonce: Option<SecNonce>,
}

impl NoncePair {
    fn new(nonce_seed: impl Into<NonceSeed>, seckey: Scalar, aggregated_pubkey: Point) -> Self {
        let sec_nonce = SecNonceBuilder::from_seckey(nonce_seed, seckey)
            .with_aggregated_pubkey(aggregated_pubkey)
            .build();
        Self { pub_nonce: sec_nonce.public_nonce(), sec_nonce: Some(sec_nonce) }
    }
}

#[derive(Default)]
pub struct KeyCtx {
    my_key_share: Option<KeyPair>,
    peers_key_share: Option<KeyPair>,
    aggregated_key: Option<KeyPair>,
    key_agg_ctx: Option<KeyAggContext>,
}

impl KeyCtx {
    pub fn init_my_key_share(&mut self) -> &KeyPair {
        // TODO: Consider making the RNG configurable, to aid unit testing. (Also, we may not
        //  necessarily want to use a nondeterministic random key share):
        self.my_key_share.get_or_insert_with(|| KeyPair::random(&mut rand::rng()))
    }

    pub fn my_key_share(&self) -> Result<&KeyPair> {
        self.my_key_share.as_ref().ok_or(MultisigErrorKind::MissingKeyShare)
    }

    pub fn set_peers_pub_key(&mut self, pub_key: Point) -> Result<&KeyPair> {
        let key_share = self
            .peers_key_share
            .get_or_insert(KeyPair::from_public(pub_key));
        if *key_share.pub_key() != pub_key {
            return Err(MultisigErrorKind::ConflictingValue);
        }
        Ok(key_share)
    }

    pub fn peers_key_share(&self) -> Result<&KeyPair> {
        self.peers_key_share.as_ref().ok_or(MultisigErrorKind::MissingKeyShare)
    }

    pub fn aggregated_key(&self) -> Result<&KeyPair> {
        self.aggregated_key.as_ref().ok_or(MultisigErrorKind::MissingAggPubKey)
    }

    fn key_shares(&self) -> Result<[&KeyPair; 2]> {
        let mut shares = [self.my_key_share()?, self.peers_key_share()?];
        shares.sort_by_key(|p| p.pub_key());
        Ok(shares)
    }

    pub fn aggregate_pub_key_shares(&mut self) -> Result<()> {
        let agg_ctx = KeyAggContext::new(self.key_shares()?.map(|p| *p.pub_key()))?;
        self.aggregated_key.get_or_insert(KeyPair::from_public(agg_ctx.aggregated_pubkey()));
        self.key_agg_ctx = Some(agg_ctx);
        Ok(())
    }

    fn prv_key_shares(&self) -> Result<[Scalar; 2]> {
        let shares = self.key_shares()?;
        Ok([*shares[0].prv_key()?, *shares[1].prv_key()?])
    }

    pub fn aggregate_prv_key_shares(&mut self) -> Result<&Scalar> {
        let prv_key_shares = self.prv_key_shares()?;
        let agg_ctx = self.key_agg_ctx.as_ref()
            .ok_or(MultisigErrorKind::MissingAggPubKey)?;
        let agg_key = self.aggregated_key.as_mut()
            .ok_or(MultisigErrorKind::MissingAggPubKey)?;
        agg_key.set_prv_key(agg_ctx.aggregated_seckey(prv_key_shares)?)
    }

    pub fn set_peers_prv_key(&mut self, prv_key: Scalar) -> Result<&Scalar> {
        self.peers_key_share.as_mut().ok_or(MultisigErrorKind::MissingKeyShare)?.set_prv_key(prv_key)
    }

    pub fn with_taproot_tweak(&self, merkle_root: Option<&TapNodeHash>) -> Result<TweakedKeyCtx> {
        let key_agg_ctx = self.compute_tweaked_key_agg_ctx(merkle_root)?;
        let my_prv_key = *self.my_key_share()?.prv_key()?;
        Ok(TweakedKeyCtx { my_prv_key, key_agg_ctx })
    }

    fn compute_tweaked_key_agg_ctx(&self, merkle_root: Option<&TapNodeHash>) -> Result<KeyAggContext> {
        let key_agg_ctx = self.key_agg_ctx.clone()
            .ok_or(MultisigErrorKind::MissingAggPubKey)?;
        Ok(if let Some(merkle_root) = merkle_root {
            key_agg_ctx.with_taproot_tweak(merkle_root.as_byte_array())?
        } else {
            key_agg_ctx.with_unspendable_taproot_tweak()?
        })
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct TweakedKeyCtx {
    my_prv_key: Scalar,
    key_agg_ctx: KeyAggContext,
}

impl TweakedKeyCtx {
    pub fn tweaked_public_key(&self) -> TweakedPublicKey {
        let pub_key: Point = self.key_agg_ctx.aggregated_pubkey();
        let pub_key = pub_key.to_public_key().into();

        // This is safe, as `self` can only be constructed with a Taproot tweak applied to its
        // inner KeyAggContext (performed via the 'musig2::secp' crate):
        TweakedPublicKey::dangerous_assume_tweaked(pub_key)
    }

    pub fn p2tr_address(&self, network: Network) -> Address {
        Address::p2tr_tweaked(self.tweaked_public_key(), network)
    }
}

#[derive(Default)]
pub struct SigCtx {
    tweaked_key_ctx: Option<TweakedKeyCtx>,
    adaptor_point: MaybePoint,
    my_nonce_pair_share: Option<NoncePair>,
    peers_nonce_share: Option<PubNonce>,
    aggregated_nonce: Option<AggNonce>,
    message: Option<TapSighash>,
    my_partial_sig: Option<PartialSignature>,
    peers_partial_sig: Option<PartialSignature>,
    aggregated_sig: Option<AdaptorSignature>,
}

impl SigCtx {
    pub fn tweaked_key_ctx(&self) -> Result<&TweakedKeyCtx> {
        self.tweaked_key_ctx.as_ref().ok_or(MultisigErrorKind::MissingAggPubKey)
    }

    /// Keeps the first context and ignores a later one; see [`Self::try_set_tweaked_key_ctx`].
    pub fn set_tweaked_key_ctx(&mut self, tweaked_key_ctx: TweakedKeyCtx) -> &TweakedKeyCtx {
        self.tweaked_key_ctx.get_or_insert(tweaked_key_ctx)
    }

    /// Sets the context once: the same context again is Ok, another one is an error and keeps the
    /// first (INV-0001-14).
    pub fn try_set_tweaked_key_ctx(
        &mut self,
        tweaked_key_ctx: TweakedKeyCtx,
    ) -> Result<&TweakedKeyCtx> {
        set_once(&mut self.tweaked_key_ctx, tweaked_key_ctx)
    }

    pub fn my_nonce_share(&self) -> Result<&PubNonce> {
        Ok(&self.my_nonce_pair_share.as_ref().ok_or(MultisigErrorKind::MissingNonceShare)?.pub_nonce)
    }

    fn peers_nonce_share(&self) -> Result<&PubNonce> {
        self.peers_nonce_share.as_ref().ok_or(MultisigErrorKind::MissingNonceShare)
    }

    pub fn set_peers_nonce_share(&mut self, nonce_share: PubNonce) -> Result<()> {
        set_once(&mut self.peers_nonce_share, nonce_share)?;
        Ok(())
    }

    pub fn my_partial_sig(&self) -> Result<&PartialSignature> {
        self.my_partial_sig.as_ref().ok_or(MultisigErrorKind::MissingPartialSig)
    }

    fn peers_partial_sig(&self) -> Result<&PartialSignature> {
        self.peers_partial_sig.as_ref().ok_or(MultisigErrorKind::MissingPartialSig)
    }

    /// Stores the peer's partial signature, once it verifies against the peer's key and nonce
    /// share for our message, so that a faulty peer is named and a bad value never takes the
    /// write-once slot.
    pub fn set_peers_partial_sig(
        &mut self,
        partial_signature: PartialSignature,
    ) -> Result<&PartialSignature> {
        if self.peers_partial_sig.is_none() {
            self.verify_peers_partial_sig(partial_signature)?;
        }
        set_once(&mut self.peers_partial_sig, partial_signature)
    }

    fn verify_peers_partial_sig(&self, partial_signature: PartialSignature) -> Result<()> {
        let tweaked_key_ctx = self.tweaked_key_ctx()?;
        let my_pub_key = tweaked_key_ctx.my_prv_key.base_point_mul();
        let peers_pub_key = *tweaked_key_ctx
            .key_agg_ctx
            .pubkeys()
            .iter()
            .find(|&&p| p != my_pub_key)
            .ok_or(MultisigErrorKind::MissingKeyShare)?;
        let aggregated_nonce = self
            .aggregated_nonce
            .as_ref()
            .ok_or(MultisigErrorKind::MissingAggNonce)?;
        // We sign before the peer's partial signature is accepted, so our message is known.
        let message = self
            .message
            .as_ref()
            .ok_or(MultisigErrorKind::MissingPartialSig)?;
        musig2::adaptor::verify_partial(
            &tweaked_key_ctx.key_agg_ctx,
            partial_signature,
            aggregated_nonce,
            self.adaptor_point,
            peers_pub_key,
            self.peers_nonce_share()?,
            message.as_byte_array(),
        )
        .map_err(|_| MultisigErrorKind::InvalidPeersPartialSig)
    }

    pub fn set_adaptor_point(&mut self, adaptor_point: Point) -> Result<&Point> {
        // In order to have a better chance of provable security, don't allow the adaptor point to
        // be set after our local nonce share has already been initialized, as otherwise an attacker
        // may gain too much control over the challenge hash or final adapted signature nonce.
        // Like the other write-once values, it can be set again only to the same point.
        let unset = self.adaptor_point == MaybePoint::Infinity;
        if unset && self.my_nonce_pair_share.is_none() && self.aggregated_sig.is_none() {
            self.adaptor_point = adaptor_point.into();
        }
        match self.adaptor_point {
            MaybePoint::Valid(ref x) if *x == adaptor_point => Ok(x),
            _ => Err(MultisigErrorKind::ConflictingValue),
        }
    }

    pub fn aggregated_sig(&self) -> Result<&AdaptorSignature> {
        self.aggregated_sig.as_ref().ok_or(MultisigErrorKind::MissingAggSig)
    }

    pub fn init_my_nonce_share(&mut self) -> Result<()> {
        let seckey = self.tweaked_key_ctx()?.my_prv_key;
        let aggregated_pubkey = self.tweaked_key_ctx()?.key_agg_ctx.aggregated_pubkey();
        // TODO: Consider making the RNG configurable, to aid unit testing:
        self.my_nonce_pair_share.get_or_insert_with(||
            NoncePair::new(&mut rand::rng(), seckey, aggregated_pubkey));
        Ok(())
    }

    pub fn aggregate_nonce_shares(&mut self) -> Result<&AggNonce> {
        let agg_nonce = AggNonce::sum([self.my_nonce_share()?, self.peers_nonce_share()?]);
        Ok(self.aggregated_nonce.insert(agg_nonce))
    }

    pub fn sign_partial(&mut self, message: TapSighash) -> Result<&PartialSignature> {
        if self.aggregated_sig.is_some() && self.my_partial_sig.is_none() {
            return Err(MultisigErrorKind::MismatchedSigs);
        }
        if self.message == Some(message) {
            return self.my_partial_sig();
        }
        let tweaked_key_ctx = self.tweaked_key_ctx.as_ref()
            .ok_or(MultisigErrorKind::MissingAggPubKey)?;
        let key_agg_ctx = &tweaked_key_ctx.key_agg_ctx;
        let seckey = tweaked_key_ctx.my_prv_key;
        let aggregated_nonce = self.aggregated_nonce.as_ref()
            .ok_or(MultisigErrorKind::MissingAggNonce)?;
        let secnonce = self.my_nonce_pair_share.as_mut()
            .ok_or(MultisigErrorKind::MissingNonceShare)?.sec_nonce.take()
            .ok_or(MultisigErrorKind::NonceReuse)?;

        let sig = musig2::adaptor::sign_partial(key_agg_ctx, seckey, secnonce, aggregated_nonce,
            self.adaptor_point, message.as_byte_array())?;
        self.message = Some(message);
        Ok(self.my_partial_sig.insert(sig))
    }

    pub fn aggregate_partial_signatures(&mut self) -> Result<&AdaptorSignature> {
        let key_agg_ctx = &self.tweaked_key_ctx()?.key_agg_ctx;
        let aggregated_nonce = &self.aggregated_nonce.as_ref()
            .ok_or(MultisigErrorKind::MissingAggNonce)?;
        let partial_signatures = [*self.my_partial_sig()?, *self.peers_partial_sig()?];
        let message = self.message.as_ref()
            .ok_or(MultisigErrorKind::MissingPartialSig)?;

        let sig = musig2::adaptor::aggregate_partial_signatures(key_agg_ctx, aggregated_nonce,
            self.adaptor_point, partial_signatures, message)?;
        Ok(self.aggregated_sig.insert(sig))
    }

    pub fn compute_taproot_signature(&self, adaptor_secret: MaybeScalar) -> Result<Signature> {
        let adaptor_sig = self.aggregated_sig
            .ok_or(MultisigErrorKind::MissingAggSig)?;
        if self.adaptor_point != adaptor_secret.base_point_mul() {
            return Err(MultisigErrorKind::MismatchedKeyPair);
        }
        let sig_bytes: [u8; 64] = adaptor_sig.adapt(adaptor_secret)
            .ok_or(MultisigErrorKind::ZeroNonce)?;
        Ok(Signature::from_slice(&sig_bytes).expect("len = 64"))
    }

    pub fn reveal_adaptor_secret(&self, signature: Signature) -> Result<Scalar> {
        // Only the 64-byte Schnorr part: the signer of the message picks the sighash type, and
        // any type other than the default appends a byte to the serialized signature.
        let final_sig = LiftedSignature::from_bytes(signature.signature.as_ref())?;
        let adaptor_sig = self.aggregated_sig()?;
        let adaptor_secret: MaybeScalar = adaptor_sig.reveal_secret(&final_sig)
            .ok_or(MultisigErrorKind::MismatchedSigs)?;
        Ok(adaptor_secret.try_into()?)
    }

    pub fn sign_solo(&mut self, message: TapSighash, peers_prv_key: Scalar) -> Result<&AdaptorSignature> {
        let tweaked_key_ctx = self.tweaked_key_ctx()?;
        let mut prv_key_shares = [tweaked_key_ctx.my_prv_key, peers_prv_key];
        prv_key_shares.sort_by_key(Scalar::base_point_mul);
        let seckey: Scalar = tweaked_key_ctx.key_agg_ctx.aggregated_seckey(prv_key_shares)?;

        let sig = musig2::deterministic::adaptor::sign_solo(seckey, message, self.adaptor_point);
        if self.aggregated_sig.is_some_and(|s| s != sig) {
            return Err(MultisigErrorKind::MismatchedSigs);
        }
        self.message = Some(message);
        Ok(self.aggregated_sig.insert(sig))
    }
}

pub trait PointExt {
    fn to_public_key(&self) -> PublicKey;
}

impl PointExt for Point {
    fn to_public_key(&self) -> PublicKey {
        // NOTE: We have to round-trip the public key because 'musig2' & 'bitcoin' currently use
        // different versions of the 'secp256k1' crate. TODO: Consider unifying the versions.
        PublicKey::from_slice(&self.serialize_uncompressed())
            .expect("curve point should have a valid uncompressed DER encoding")
    }
}

/// Sets a write-once field. Setting it again to the same value succeeds, so that a retried call
/// is harmless, but a different value is an error and leaves the field as it was.
fn set_once<T: PartialEq>(field: &mut Option<T>, value: T) -> Result<&T> {
    match field {
        Some(old) if *old != value => Err(MultisigErrorKind::ConflictingValue),
        _ => Ok(field.get_or_insert(value)),
    }
}

type Result<T, E = MultisigErrorKind> = std::result::Result<T, E>;

#[derive(Error, Debug)]
#[error(transparent)]
#[non_exhaustive]
pub enum MultisigErrorKind {
    #[error("missing private key")]
    MissingPrvKey,
    #[error("missing key share")]
    MissingKeyShare,
    #[error("missing nonce share")]
    MissingNonceShare,
    #[error("missing partial signature")]
    MissingPartialSig,
    #[error("missing aggregated pubkey")]
    MissingAggPubKey,
    #[error("missing aggregated signature")]
    MissingAggSig,
    #[error("missing aggregated nonce")]
    MissingAggNonce,
    #[error("nonce has already been used")]
    NonceReuse,
    #[error("nonce is zero")]
    ZeroNonce,
    #[error("public-private key mismatch")]
    MismatchedKeyPair,
    #[error("mismatched adaptor and signature")]
    MismatchedSigs,
    #[error("a different value was already set")]
    ConflictingValue,
    #[error("the peer's partial signature does not verify")]
    InvalidPeersPartialSig,
    KeyAgg(#[from] musig2::errors::KeyAggError),
    Signing(#[from] musig2::errors::SigningError),
    Verify(#[from] musig2::errors::VerifyError),
    Tweak(#[from] musig2::errors::TweakError),
    InvalidSecretKeys(#[from] musig2::errors::InvalidSecretKeysError),
    DecodeLiftedSignature(#[from] musig2::errors::DecodeError<LiftedSignature>),
    ZeroScalar(#[from] musig2::secp::errors::ZeroScalarError),
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use bdk_wallet::bitcoin::TapSighashType;
    use rand::RngCore as _;

    use super::*;

    /// Two key contexts that aggregated each other's random key shares.
    fn key_ctxs() -> Result<[KeyCtx; 2]> {
        let mut ctxs = [KeyCtx::default(), KeyCtx::default()];
        let pub_keys = ctxs.each_mut().map(|c| *c.init_my_key_share().pub_key());
        ctxs[0].set_peers_pub_key(pub_keys[1])?;
        ctxs[1].set_peers_pub_key(pub_keys[0])?;
        for ctx in &mut ctxs {
            ctx.aggregate_pub_key_shares()?;
        }
        Ok(ctxs)
    }

    /// Two signing contexts for the key of `key_ctxs`, tweaked with `merkle_root`, with the
    /// adaptor point set and the nonces exchanged and aggregated.
    fn sig_ctxs(
        key_ctxs: &[KeyCtx; 2],
        merkle_root: Option<&TapNodeHash>,
        adaptor_point: Option<Point>,
    ) -> Result<[SigCtx; 2]> {
        let mut ctxs = [SigCtx::default(), SigCtx::default()];
        for (sig_ctx, key_ctx) in ctxs.iter_mut().zip(key_ctxs) {
            sig_ctx.set_tweaked_key_ctx(key_ctx.with_taproot_tweak(merkle_root)?);
            if let Some(adaptor_point) = adaptor_point {
                sig_ctx.set_adaptor_point(adaptor_point)?;
            }
            sig_ctx.init_my_nonce_share()?;
        }
        let nonces = [
            ctxs[0].my_nonce_share()?.clone(),
            ctxs[1].my_nonce_share()?.clone(),
        ];
        ctxs[0].set_peers_nonce_share(nonces[1].clone())?;
        ctxs[1].set_peers_nonce_share(nonces[0].clone())?;
        for ctx in &mut ctxs {
            ctx.aggregate_nonce_shares()?;
        }
        Ok(ctxs)
    }

    /// Both signers sign `message`, exchange their partial signatures and aggregate them.
    fn sign(ctxs: &mut [SigCtx; 2], message: TapSighash) -> Result<()> {
        let partial_sigs = [
            *ctxs[0].sign_partial(message)?,
            *ctxs[1].sign_partial(message)?,
        ];
        ctxs[0].set_peers_partial_sig(partial_sigs[1])?;
        ctxs[1].set_peers_partial_sig(partial_sigs[0])?;
        for ctx in ctxs {
            ctx.aggregate_partial_signatures()?;
        }
        Ok(())
    }

    fn random_message() -> TapSighash {
        let mut bytes = [0; 32];
        rand::rng().fill_bytes(&mut bytes);
        TapSighash::from_byte_array(bytes)
    }

    #[test]
    fn a_peers_value_can_be_set_again_but_not_changed() -> Result<()> {
        // INV-0001-14: a retried message is harmless, a conflicting one is an error and leaves
        // the first value in place.
        let [mut ctx, other] = key_ctxs()?;
        let peers_pub_key = *ctx.peers_key_share.as_ref().expect("aggregated").pub_key();
        assert_eq!(
            *ctx.set_peers_pub_key(peers_pub_key)?.pub_key(),
            peers_pub_key
        );
        let [stranger, _] = key_ctxs()?;
        let other_pub_key = *stranger.my_key_share()?.pub_key();
        assert!(matches!(
            ctx.set_peers_pub_key(other_pub_key),
            Err(MultisigErrorKind::ConflictingValue)
        ));
        assert_eq!(
            *ctx.peers_key_share.as_ref().expect("kept").pub_key(),
            peers_pub_key
        );

        let key_ctxs = [ctx, other];
        let [mut first, second] = sig_ctxs(&key_ctxs, None, None)?;
        let [mut third, _] = sig_ctxs(&key_ctxs, None, None)?;
        let peers_nonce = second.my_nonce_share()?.clone();
        first.set_peers_nonce_share(peers_nonce.clone())?;
        let other_nonce = third.my_nonce_share()?.clone();
        assert!(matches!(
            first.set_peers_nonce_share(other_nonce),
            Err(MultisigErrorKind::ConflictingValue)
        ));
        assert_eq!(*first.peers_nonce_share()?, peers_nonce);

        let message = random_message();
        let mut pair = [first, second];
        sign(&mut pair, message)?;
        let [mut first, second] = pair;
        let peers_partial_sig = *second.my_partial_sig()?;
        first.set_peers_partial_sig(peers_partial_sig)?;
        let other_partial_sig = *third.sign_partial(message)?;
        assert!(matches!(
            first.set_peers_partial_sig(other_partial_sig),
            Err(MultisigErrorKind::ConflictingValue)
        ));
        assert_eq!(first.peers_partial_sig, Some(peers_partial_sig));
        Ok(())
    }

    #[test]
    fn the_adaptor_point_is_fixed_before_the_nonce() -> Result<()> {
        // INV-0001-14: the adaptor point is write-once, and it cannot be set at all once the own
        // nonce exists.
        let [key_ctx, _] = key_ctxs()?;
        let [point, other_point] = [
            Scalar::random(&mut rand::rng()),
            Scalar::random(&mut rand::rng()),
        ]
        .map(|s| s.base_point_mul());
        let mut ctx = SigCtx::default();
        ctx.set_tweaked_key_ctx(key_ctx.with_taproot_tweak(None)?);
        ctx.set_adaptor_point(point)?;
        assert!(matches!(
            ctx.set_adaptor_point(other_point),
            Err(MultisigErrorKind::ConflictingValue)
        ));
        ctx.init_my_nonce_share()?;
        assert_eq!(*ctx.set_adaptor_point(point)?, point);
        assert!(matches!(
            ctx.set_adaptor_point(other_point),
            Err(MultisigErrorKind::ConflictingValue)
        ));
        assert_eq!(ctx.adaptor_point, MaybePoint::Valid(point));

        let mut without = SigCtx::default();
        without.set_tweaked_key_ctx(key_ctx.with_taproot_tweak(None)?);
        without.init_my_nonce_share()?;
        assert!(matches!(
            without.set_adaptor_point(point),
            Err(MultisigErrorKind::ConflictingValue)
        ));
        assert_eq!(without.adaptor_point, MaybePoint::Infinity);
        Ok(())
    }

    #[test]
    fn the_key_context_can_be_set_again_but_not_changed() -> Result<()> {
        // INV-0001-14.
        let [key_ctx, _] = key_ctxs()?;
        let tweaked = key_ctx.with_taproot_tweak(None)?;
        let other = key_ctx.with_taproot_tweak(Some(&TapNodeHash::from_byte_array([7; 32])))?;
        let mut ctx = SigCtx::default();
        ctx.try_set_tweaked_key_ctx(tweaked.clone())?;
        ctx.try_set_tweaked_key_ctx(tweaked.clone())?;
        assert!(matches!(
            ctx.try_set_tweaked_key_ctx(other),
            Err(MultisigErrorKind::ConflictingValue)
        ));
        assert!(ctx.tweaked_key_ctx()? == &tweaked);
        Ok(())
    }

    #[test]
    fn a_partial_signature_of_another_session_is_refused() -> Result<()> {
        // TC-03: a wrong peer partial signature is caught before it is stored, so the peer's
        // correct one can still be set.
        let key_ctxs = key_ctxs()?;
        let mut ctxs = sig_ctxs(&key_ctxs, None, None)?;
        let mut others = sig_ctxs(&key_ctxs, None, None)?;
        let message = random_message();
        sign(&mut others, message)?;
        ctxs[0].sign_partial(message)?;
        assert!(matches!(
            ctxs[0].set_peers_partial_sig(*others[1].my_partial_sig()?),
            Err(MultisigErrorKind::InvalidPeersPartialSig)
        ));
        assert!(ctxs[0].peers_partial_sig.is_none());
        assert!(ctxs[0].aggregate_partial_signatures().is_err());
        assert!(ctxs[0].aggregated_sig().is_err());

        let peers_partial_sig = *ctxs[1].sign_partial(message)?;
        ctxs[0].set_peers_partial_sig(peers_partial_sig)?;
        ctxs[0].aggregate_partial_signatures()?;
        Ok(())
    }

    #[test]
    fn a_peer_partial_signature_is_accepted_only_after_our_own() -> Result<()> {
        // Without our own message there is nothing to verify the peer's partial signature for.
        let key_ctxs = key_ctxs()?;
        let mut ctxs = sig_ctxs(&key_ctxs, None, None)?;
        let message = random_message();
        let peers_partial_sig = *ctxs[1].sign_partial(message)?;
        assert!(matches!(
            ctxs[0].set_peers_partial_sig(peers_partial_sig),
            Err(MultisigErrorKind::MissingPartialSig)
        ));
        ctxs[0].sign_partial(message)?;
        ctxs[0].set_peers_partial_sig(peers_partial_sig)?;
        Ok(())
    }

    #[test]
    fn signing_alone_with_both_shares_matches_the_aggregate_key() -> Result<()> {
        // TC-03: the Penalty Tx path, a deterministic signature by the full key.
        let [mut key_ctx, peer] = key_ctxs()?;
        let peers_prv_key = *peer.my_key_share()?.prv_key()?;
        key_ctx.set_peers_prv_key(peers_prv_key)?;
        let merkle_root = TapNodeHash::from_byte_array([7; 32]);
        let mut ctx = SigCtx::default();
        ctx.set_tweaked_key_ctx(key_ctx.with_taproot_tweak(Some(&merkle_root))?);
        let message = random_message();
        let signature = *ctx.sign_solo(message, peers_prv_key)?;
        assert_eq!(
            *ctx.sign_solo(message, peers_prv_key)?,
            signature,
            "deterministic"
        );
        let final_sig: LiftedSignature = signature
            .adapt(MaybeScalar::Zero)
            .expect("no adaptor point");
        let output_key: Point = ctx.tweaked_key_ctx()?.key_agg_ctx.aggregated_pubkey();
        musig2::verify_single(output_key, final_sig, message.as_byte_array())?;
        assert!(
            ctx.sign_solo(random_message(), peers_prv_key).is_err(),
            "one message per context"
        );
        Ok(())
    }

    #[test]
    fn a_nonce_signs_one_message_only() -> Result<()> {
        // INV-0001-14: signing the same message again returns the same partial signature, and a
        // second message is refused, as the secret nonce is gone.
        let key_ctxs = key_ctxs()?;
        let [mut ctx, _] = sig_ctxs(&key_ctxs, None, None)?;
        let message = random_message();
        let partial_sig = *ctx.sign_partial(message)?;
        assert_eq!(*ctx.sign_partial(message)?, partial_sig);
        assert!(matches!(
            ctx.sign_partial(random_message()),
            Err(MultisigErrorKind::NonceReuse)
        ));
        assert_eq!(*ctx.my_partial_sig()?, partial_sig);
        Ok(())
    }

    #[test]
    fn adaptor_secret_is_revealed_by_a_signature_of_any_sighash_type() -> Result<()> {
        // INV-0001-12 (Defect 3): the seller chooses the sighash the buyer signs, so it may use
        // an explicit sighash type, which makes the on-chain signature 65 bytes long.
        use TapSighashType::{
            All, AllPlusAnyoneCanPay, Default, None, NonePlusAnyoneCanPay, Single,
            SinglePlusAnyoneCanPay,
        };
        let merkle_root = TapNodeHash::from_byte_array([7; 32]);
        let mut parities = BTreeSet::new();
        // Key shares and nonces are random, so run sessions until each parity combination of
        // internal key, output key and adapted nonce has occurred.
        for _ in 0..1000 {
            let secret = Scalar::random(&mut rand::rng());
            let key_ctxs = key_ctxs()?;
            let mut sig_ctxs =
                sig_ctxs(&key_ctxs, Some(&merkle_root), Some(secret.base_point_mul()))?;
            sign(&mut sig_ctxs, random_message())?;
            let completed = sig_ctxs[0].compute_taproot_signature(secret.into())?;

            for sighash_type in [
                Default,
                All,
                None,
                Single,
                AllPlusAnyoneCanPay,
                NonePlusAnyoneCanPay,
                SinglePlusAnyoneCanPay,
            ] {
                let on_chain = Signature {
                    signature: completed.signature,
                    sighash_type,
                }
                .serialize();
                let signature = Signature::from_slice(&on_chain).expect("valid encoding");
                assert_eq!(
                    sig_ctxs[1].reveal_adaptor_secret(signature)?,
                    secret,
                    "{sighash_type}"
                );
            }

            let (nonce, _): (MaybePoint, MaybeScalar) = sig_ctxs[0].aggregated_sig()?.unzip();
            parities.insert([
                key_ctxs[0].aggregated_key()?.pub_key().has_even_y(),
                sig_ctxs[0]
                    .tweaked_key_ctx()?
                    .key_agg_ctx
                    .aggregated_pubkey::<Point>()
                    .has_even_y(),
                (nonce + secret.base_point_mul()).has_even_y(),
            ]);
            if parities.len() == 8 {
                return Ok(());
            }
        }
        panic!("not all parity combinations occurred: {parities:?}");
    }
}
