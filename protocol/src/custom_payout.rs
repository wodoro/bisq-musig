//! Finalization of the Custom Payout Tx from the peer's PSBT (ADR-0006 D5): only the peer's two
//! deposit leaf signatures are taken from it, each checked, and the signed tx is verified in full
//! before anyone may act on it. Nothing of the peer's PSBT reaches a wallet, a combine or a
//! finalizer, so finalization data the peer made up has no way into the signed tx.

use std::sync::LazyLock;

use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::key::Secp256k1;
use bdk_wallet::bitcoin::secp256k1::{All, Message};
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache};
use bdk_wallet::bitcoin::taproot::{ControlBlock, LeafVersion, Signature, TapLeafHash};
use bdk_wallet::bitcoin::{
    Psbt, ScriptBuf, TapSighashType, Transaction, TxOut, Witness, XOnlyPublicKey,
};

use crate::script_paths::multisig_script;
use crate::transaction::{Result, TransactionErrorKind};

/// The most bytes of a peer's PSBT that are parsed: a two-input custom payout PSBT with the
/// peer's signatures takes about a quarter of it.
pub const MAX_PEER_PSBT_BYTES: usize = 4_096;
// The refusal of `parse_peer_psbt` names the limit.
const _: () = assert!(MAX_PEER_PSBT_BYTES == 4_096);

static SECP: LazyLock<Secp256k1<All>> = LazyLock::new(Secp256k1::new);

const fn untrusted(why: &'static str) -> TransactionErrorKind {
    TransactionErrorKind::UntrustedPsbt(why)
}

/// The peer's PSBT, refused above [`MAX_PEER_PSBT_BYTES`] before it is parsed.
pub fn parse_peer_psbt(bytes: &[u8]) -> Result<Psbt> {
    if bytes.len() > MAX_PEER_PSBT_BYTES {
        return Err(untrusted("is larger than 4096 bytes"));
    }
    Ok(Psbt::deserialize(bytes)?)
}

/// The signed tx of `own`, our signed PSBT, with the peer's signatures from `peer` (ADR-0006
/// D5). The peer's PSBT must have our unsigned tx, no finalization data, no leaf we lack, and
/// per input exactly one signature: under `peer_key`, for the deposit leaf, with the default
/// sighash type. Our signature comes from `own`, never from `peer`.
pub fn finalize(
    own: &Psbt,
    peer: &Psbt,
    my_key: &XOnlyPublicKey,
    peer_key: &XOnlyPublicKey,
) -> Result<Transaction> {
    if peer.unsigned_tx != own.unsigned_tx || peer.inputs.len() != own.inputs.len() {
        return Err(untrusted("is for another tx"));
    }
    let mut tx = own.unsigned_tx.clone();
    for (index, (mine, theirs)) in own.inputs.iter().zip(&peer.inputs).enumerate() {
        if theirs.final_script_sig.is_some() || theirs.final_script_witness.is_some() {
            return Err(untrusted("has finalization data"));
        }
        if theirs
            .tap_scripts
            .iter()
            .any(|(control_block, leaf)| mine.tap_scripts.get(control_block) != Some(leaf))
        {
            return Err(untrusted("adds a leaf"));
        }
        let (script, control_block) = leaf(own, index)?;
        let leaf_hash = TapLeafHash::from_script(&script, LeafVersion::TapScript);
        if theirs.tap_script_sigs.keys().any(|(key, _)| key == my_key) {
            return Err(untrusted("has a signature under our key"));
        }
        let peer_sig = match theirs.tap_script_sigs.get(&(*peer_key, leaf_hash)) {
            Some(sig) if theirs.tap_script_sigs.len() == 1 => *sig,
            _ => return Err(untrusted("lacks the one signature of the peer per input")),
        };
        if peer_sig.sighash_type != TapSighashType::Default {
            return Err(untrusted("has a signature with an explicit sighash type"));
        }
        let own_sig = *mine
            .tap_script_sigs
            .get(&(*my_key, leaf_hash))
            .ok_or(TransactionErrorKind::MissingSignature)?;
        let sig_of = |key: &XOnlyPublicKey| {
            if key == my_key {
                Ok(own_sig)
            } else if key == peer_key {
                Ok(peer_sig)
            } else {
                Err(TransactionErrorKind::InvalidWitness)
            }
        };
        let [first_key, second_key] = leaf_keys(&script)?;
        tx.input[index].witness = Witness::from_slice(&[
            sig_of(&second_key)?.serialize().to_vec(),
            sig_of(&first_key)?.serialize().to_vec(),
            script.to_bytes(),
            control_block.serialize(),
        ]);
    }
    verify_signed(own, &tx)?;
    Ok(tx)
}

/// Fails unless `own`, our signed PSBT, holds per input one signature and no finalization data:
/// a valid default sighash signature under `my_key` for the deposit leaf, as the peer's
/// [`finalize`] takes nothing else. A wallet fault is so found before the signature leaves, as
/// ADR-0006 D4 allows one signed version per trade.
pub fn verify_own_signatures(own: &Psbt, my_key: &XOnlyPublicKey) -> Result<()> {
    let prevouts = prevouts(own)?;
    let mut sighashes = SighashCache::new(&own.unsigned_tx);
    for (index, input) in own.inputs.iter().enumerate() {
        let (script, _) = leaf(own, index)?;
        let leaf_hash = TapLeafHash::from_script(&script, LeafVersion::TapScript);
        let sig = input
            .tap_script_sigs
            .get(&(*my_key, leaf_hash))
            .ok_or(TransactionErrorKind::MissingSignature)?;
        let message = leaf_message(&mut sighashes, index, &prevouts, leaf_hash)?;
        if input.final_script_witness.is_some()
            || input.final_script_sig.is_some()
            || input.tap_script_sigs.len() != 1
            || sig.sighash_type != TapSighashType::Default
            || SECP
                .verify_schnorr(&sig.signature, &message, my_key)
                .is_err()
        {
            return Err(TransactionErrorKind::InvalidSignature(index));
        }
    }
    Ok(())
}

/// Fails unless `tx` is the unsigned tx of `own` with, per input, the deposit leaf, its control
/// block for the output spent, and two valid default sighash signatures of the leaf's keys, each
/// of 64 bytes (BIP 341 refuses a 65-byte one whose sighash byte is 0x00).
pub fn verify_signed(own: &Psbt, tx: &Transaction) -> Result<()> {
    let mut unsigned = tx.clone();
    unsigned
        .input
        .iter_mut()
        .for_each(|input| input.witness.clear());
    if unsigned != own.unsigned_tx {
        return Err(TransactionErrorKind::ConflictingValue("custom payout tx"));
    }
    let prevouts = prevouts(own)?;
    let mut sighashes = SighashCache::new(tx);
    for (index, prevout) in prevouts.iter().enumerate() {
        let (script, control_block) = leaf(own, index)?;
        let witness = &tx.input[index].witness;
        let [
            Some(second_sig),
            Some(first_sig),
            Some(witness_script),
            Some(witness_block),
            None,
        ] = [0, 1, 2, 3, 4].map(|i| witness.nth(i))
        else {
            return Err(TransactionErrorKind::InvalidWitness);
        };
        if witness_script != script.as_bytes() || witness_block != control_block.serialize() {
            return Err(TransactionErrorKind::InvalidWitness);
        }
        let output_key = output_key(prevout)?;
        if !control_block.verify_taproot_commitment(&SECP, output_key, &script) {
            return Err(TransactionErrorKind::InvalidWitness);
        }
        let leaf_hash = TapLeafHash::from_script(&script, LeafVersion::TapScript);
        let message = leaf_message(&mut sighashes, index, &prevouts, leaf_hash)?;
        let [first_key, second_key] = leaf_keys(&script)?;
        for (sig, key) in [(first_sig, first_key), (second_sig, second_key)] {
            let invalid = TransactionErrorKind::InvalidSignature(index);
            if sig.len() != 64 {
                return Err(invalid);
            }
            let sig = Signature::from_slice(sig).map_err(|_| invalid)?;
            if sig.sighash_type != TapSighashType::Default
                || SECP.verify_schnorr(&sig.signature, &message, &key).is_err()
            {
                return Err(TransactionErrorKind::InvalidSignature(index));
            }
        }
    }
    Ok(())
}

/// The outputs that the inputs of our own PSBT spend.
fn prevouts(own: &Psbt) -> Result<Vec<TxOut>> {
    own.inputs
        .iter()
        .map(|input| {
            input
                .witness_utxo
                .clone()
                .ok_or(TransactionErrorKind::MissingTxOutput)
        })
        .collect()
}

/// The message that a default sighash signature of input `index` for the leaf signs.
fn leaf_message<T: std::borrow::Borrow<Transaction>>(
    sighashes: &mut SighashCache<T>,
    index: usize,
    prevouts: &[TxOut],
    leaf_hash: TapLeafHash,
) -> Result<Message> {
    let sighash = sighashes.taproot_script_spend_signature_hash(
        index,
        &Prevouts::All(prevouts),
        leaf_hash,
        TapSighashType::Default,
    )?;
    Ok(Message::from_digest(sighash.to_byte_array()))
}

/// The one leaf of input `index` of our own PSBT, which setup filled from the deposit payout
/// descriptor.
fn leaf(own: &Psbt, index: usize) -> Result<(ScriptBuf, ControlBlock)> {
    let input = own
        .inputs
        .get(index)
        .ok_or(TransactionErrorKind::InvalidPsbt)?;
    let mut leaves = input.tap_scripts.iter();
    match (leaves.next(), leaves.next()) {
        (Some((control_block, (script, LeafVersion::TapScript))), None) => {
            Ok((script.clone(), control_block.clone()))
        }
        _ => Err(TransactionErrorKind::InvalidPsbt),
    }
}

/// The buyer's and the seller's key of a deposit leaf, `<B> OP_CHECKSIGVERIFY <S> OP_CHECKSIG`;
/// its witness has the seller's signature first.
fn leaf_keys(script: &ScriptBuf) -> Result<[XOnlyPublicKey; 2]> {
    let bytes = script.as_bytes();
    let key = |range: std::ops::Range<usize>| {
        bytes
            .get(range)
            .and_then(|b| XOnlyPublicKey::from_slice(b).ok())
            .ok_or(TransactionErrorKind::InvalidWitness)
    };
    let keys = [key(1..33)?, key(35..67)?];
    if multisig_script(&keys[0], &keys[1]) != *script {
        return Err(TransactionErrorKind::InvalidWitness);
    }
    Ok(keys)
}

/// The output key of a P2TR output.
fn output_key(prevout: &TxOut) -> Result<XOnlyPublicKey> {
    let spk = &prevout.script_pubkey;
    if !spk.is_p2tr() {
        return Err(TransactionErrorKind::InvalidWitness);
    }
    XOnlyPublicKey::from_slice(&spk.as_bytes()[2..])
        .map_err(|_| TransactionErrorKind::InvalidWitness)
}
