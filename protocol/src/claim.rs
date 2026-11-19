//! The script-path claim of a Warning Tx escrow (ADR-0001 D1, D5, INV-0001-17): the poster spends
//! its own escrow through the claim leaf once the claim lock has passed, at a fee rate and to a
//! payout chosen when it is built. It needs neither the peer nor the presigned rate, so it is the
//! claim to fall back to when the presigned Claim Tx pays too little.

use std::sync::LazyLock;

use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::key::{Keypair, Secp256k1};
use bdk_wallet::bitcoin::secp256k1::{All, Message, SecretKey};
use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache};
use bdk_wallet::bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash, TaprootBuilder};
use bdk_wallet::bitcoin::transaction::Version;
use bdk_wallet::bitcoin::{
    Address, Amount, FeeRate, ScriptBuf, TapSighash, TapSighashType, Transaction, TxIn, TxOut,
    Weight, Witness, XOnlyPublicKey, absolute, relative,
};
use musig2::secp::Scalar;

use crate::script_paths::claim_script;
use crate::transaction::{Result, TransactionErrorKind, TransactionExt as _, TxOutput};

/// One signing and verification context for every claim, as building one is costly.
static SECP: LazyLock<Secp256k1<All>> = LazyLock::new(Secp256k1::new);

/// The escrow and the leaf of one trader's script-path claim. The signing key is the poster's
/// key share whose secret is never sent (`P_b` for the buyer's escrow, `Q_s` for the seller's).
pub struct ScriptPathClaim<'a> {
    /// The escrow output of the poster's Warning Tx.
    pub escrow: &'a TxOutput,
    /// The untweaked internal key of the escrow: the aggregated key of the other payout.
    pub internal_key: XOnlyPublicKey,
    /// The trade's claim lock, the CSV operand of the leaf and the input's nSequence.
    pub claim_lock_time: relative::LockTime,
    pub payout_address: &'a Address,
}

impl ScriptPathClaim<'_> {
    /// The claim at `fee_rate`, signed under `leaf_secret` with a BIP340 signature whose nonce is
    /// derived from the key, the message and fresh auxiliary randomness, never from a `MuSig2`
    /// nonce: a claim at another rate is a new message with a new nonce, and the randomness
    /// hedges against fault attacks on this long-lived key share. The signer negates a key of odd
    /// Y, as BIP340 does. The copies of the secret are erased before return, as far as the
    /// library's `non_secure_erase` goes. Fails if the leaf of `leaf_secret` over the internal key
    /// is not the escrow's output key.
    pub fn sign(&self, leaf_secret: &Scalar, fee_rate: FeeRate) -> Result<Transaction> {
        let mut bytes = leaf_secret.serialize();
        let secret = SecretKey::from_slice(&bytes);
        bytes.fill(0);
        std::hint::black_box(&bytes);
        let mut secret = secret.map_err(|_| TransactionErrorKind::ClaimLeafMismatch)?;
        let mut keypair = Keypair::from_secret_key(&SECP, &secret);
        secret.non_secure_erase();
        let signed = self.sign_with(&keypair, fee_rate);
        keypair.non_secure_erase();
        signed
    }

    /// The signed weight of the claim under `leaf_key`, the public key of the leaf secret, at
    /// any fee rate: the witness has the same size at every rate. Signs nothing, so pricing a
    /// claim needs no signature with the leaf secret. Fails as [`Self::sign`] does for a leaf
    /// that is not the escrow's.
    pub fn weight(&self, leaf_key: XOnlyPublicKey) -> Result<Weight> {
        let script = claim_script(&leaf_key, self.claim_lock_time);
        let control_block = self.control_block(&SECP, &script)?;
        Ok(self
            .unsigned_tx(&script, &control_block, FeeRate::ZERO)?
            .weight())
    }

    fn sign_with(&self, keypair: &Keypair, fee_rate: FeeRate) -> Result<Transaction> {
        let secp = &*SECP;
        let (leaf_key, _) = keypair.x_only_public_key();
        let script = claim_script(&leaf_key, self.claim_lock_time);
        let control_block = self.control_block(secp, &script)?;
        let mut tx = self.unsigned_tx(&script, &control_block, fee_rate)?;
        let message = Message::from_digest(self.sighash(&tx, &script)?.to_byte_array());
        let signature = secp.sign_schnorr_with_aux_rand(&message, keypair, &rand::random());
        secp.verify_schnorr(&signature, &message, &leaf_key)
            .map_err(|_| TransactionErrorKind::InvalidSignature(0))?;
        tx.input[0].witness = Witness::from_slice(&[
            signature.as_ref().as_slice(),
            script.as_bytes(),
            control_block.serialize().as_slice(),
        ]);
        tx.check_standard_weight()?;
        Ok(tx)
    }

    fn control_block(&self, secp: &Secp256k1<All>, script: &ScriptBuf) -> Result<ControlBlock> {
        let spend_info = TaprootBuilder::new()
            .add_leaf(0, script.clone())
            .map_err(|_| TransactionErrorKind::ClaimLeafMismatch)?
            .finalize(secp, self.internal_key)
            .map_err(|_| TransactionErrorKind::ClaimLeafMismatch)?;
        if ScriptBuf::new_p2tr_tweaked(spend_info.output_key()) != self.escrow.prevout.script_pubkey
        {
            return Err(TransactionErrorKind::ClaimLeafMismatch);
        }
        spend_info
            .control_block(&(script.clone(), LeafVersion::TapScript))
            .ok_or(TransactionErrorKind::ClaimLeafMismatch)
    }

    /// The claim with a placeholder witness of the signed size, so that its weight, and so its
    /// fee, is the signed one.
    fn unsigned_tx(
        &self,
        script: &ScriptBuf,
        control_block: &ControlBlock,
        fee_rate: FeeRate,
    ) -> Result<Transaction> {
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: self.escrow.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: self.claim_lock_time.to_sequence(),
                witness: Witness::from_slice(&[
                    [0_u8; 64].as_slice(),
                    script.as_bytes(),
                    control_block.serialize().as_slice(),
                ]),
            }],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: self.payout_address.script_pubkey(),
            }],
        };
        let fee = fee_rate
            .checked_mul_by_weight(tx.weight())
            .ok_or(TransactionErrorKind::Overflow)?;
        tx.output[0].value = self
            .escrow
            .prevout
            .value
            .checked_sub(fee)
            .ok_or(TransactionErrorKind::Overflow)?;
        tx.check_no_dust_outputs()?;
        Ok(tx)
    }

    fn sighash(&self, tx: &Transaction, script: &ScriptBuf) -> Result<TapSighash> {
        Ok(SighashCache::new(tx).taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[&self.escrow.prevout]),
            TapLeafHash::from_script(script, LeafVersion::TapScript),
            TapSighashType::Default,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::key::{Keypair, Parity, Secp256k1};
    use bdk_wallet::bitcoin::opcodes::all::OP_CSV;
    use bdk_wallet::bitcoin::script::Instruction;
    use bdk_wallet::bitcoin::secp256k1::{Message, schnorr};
    use bdk_wallet::bitcoin::sighash::{Prevouts, SighashCache};
    use bdk_wallet::bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash, TaprootBuilder};
    use bdk_wallet::bitcoin::{
        Amount, Network, OutPoint, ScriptBuf, Sequence, TapSighashType, TxOut, Txid,
    };

    use super::*;
    use crate::transaction::TransactionErrorKind;

    const LOCK: relative::LockTime = relative::LockTime::from_height(1440);

    fn scalar(seed: u8) -> Scalar {
        let mut bytes = [0x11; 32];
        bytes[31] = seed;
        Scalar::from_slice(&bytes).unwrap()
    }

    fn x_only(secret: &Scalar) -> (XOnlyPublicKey, bool) {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_seckey_slice(&secp, &secret.serialize()).unwrap();
        let (key, parity) = keypair.x_only_public_key();
        (key, parity == Parity::Odd)
    }

    struct Escrow {
        output: TxOutput,
        internal_key: XOnlyPublicKey,
        output_key_odd: bool,
        payout: Address,
    }

    /// An escrow of `leaf` over the internal key of `internal`, as the trade builds it.
    fn escrow(leaf: &Scalar, internal: &Scalar) -> Escrow {
        let secp = Secp256k1::new();
        let (leaf_key, _) = x_only(leaf);
        let (internal_key, _) = x_only(internal);
        let spend_info = TaprootBuilder::new()
            .add_leaf(0, claim_script(&leaf_key, LOCK))
            .unwrap()
            .finalize(&secp, internal_key)
            .unwrap();
        let output = TxOutput::new(
            OutPoint::new(Txid::from_byte_array([7; 32]), 0),
            TxOut {
                value: Amount::from_sat(1_300_000),
                script_pubkey: ScriptBuf::new_p2tr_tweaked(spend_info.output_key()),
            },
        );
        let payout = Address::p2tr(&secp, x_only(&scalar(200)).0, None, Network::Regtest);
        Escrow {
            output,
            internal_key,
            output_key_odd: spend_info.output_key_parity() == Parity::Odd,
            payout,
        }
    }

    fn claim(escrow: &Escrow) -> ScriptPathClaim<'_> {
        ScriptPathClaim {
            escrow: &escrow.output,
            internal_key: escrow.internal_key,
            claim_lock_time: LOCK,
            payout_address: &escrow.payout,
        }
    }

    /// The CSV operand of a claim leaf.
    fn csv_operand(script: &ScriptBuf) -> Sequence {
        let instructions: Vec<_> = script.instructions().map(Result::unwrap).collect();
        let at = instructions
            .iter()
            .position(|i| *i == Instruction::Op(OP_CSV))
            .unwrap();
        let Instruction::PushBytes(bytes) = &instructions[at - 1] else {
            panic!("no operand before OP_CSV");
        };
        let mut value = 0_u32;
        for (i, byte) in bytes.as_bytes().iter().enumerate() {
            value |= u32::from(*byte) << (8 * i);
        }
        Sequence(value)
    }

    #[test]
    fn a_script_path_claim_spends_the_leaf_with_its_lock_and_a_bip340_signature() {
        // INV-0001-17: the witness, the nSequence, the message and the fee of the claim.
        let (leaf, internal) = (scalar(1), scalar(2));
        let escrow = escrow(&leaf, &internal);
        let rate = FeeRate::from_sat_per_kwu(2_500);
        let tx = claim(&escrow).sign(&leaf, rate).unwrap();
        let (leaf_key, _) = x_only(&leaf);
        let script = claim_script(&leaf_key, LOCK);

        assert_eq!(tx.input.len(), 1);
        assert_eq!(tx.input[0].previous_output, escrow.output.outpoint);
        assert_eq!(tx.input[0].sequence, LOCK.to_sequence());
        assert_eq!(
            csv_operand(&script),
            tx.input[0].sequence,
            "nSequence is the CSV operand"
        );
        let witness: Vec<&[u8]> = tx.input[0].witness.iter().collect();
        assert_eq!(witness.len(), 3);
        assert_eq!(witness[0].len(), 64, "SIGHASH_DEFAULT, no type byte");
        assert_eq!(witness[1], script.as_bytes());
        let control_block = ControlBlock::decode(witness[2]).unwrap();
        assert_eq!(witness[2].len(), 33, "one leaf, no path");
        assert_eq!(control_block.internal_key, escrow.internal_key);

        // KAT: the signed message is rust-bitcoin's script-path sighash of the leaf.
        let sighash = SighashCache::new(&tx)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&[&escrow.output.prevout]),
                TapLeafHash::from_script(&script, LeafVersion::TapScript),
                TapSighashType::Default,
            )
            .unwrap();
        let signature = schnorr::Signature::from_slice(witness[0]).unwrap();
        Secp256k1::new()
            .verify_schnorr(
                &signature,
                &Message::from_digest(sighash.to_byte_array()),
                &leaf_key,
            )
            .unwrap();

        assert_eq!(tx.output.len(), 1);
        assert_eq!(tx.output[0].script_pubkey, escrow.payout.script_pubkey());
        let fee = escrow.output.prevout.value - tx.output[0].value;
        assert_eq!(fee, rate.checked_mul_by_weight(tx.weight()).unwrap());
        assert_eq!(tx.version.0, 2);
        assert_eq!(tx.lock_time.to_consensus_u32(), 0);
    }

    #[test]
    fn a_claim_at_another_rate_is_a_new_message_with_a_new_signature() {
        let (leaf, internal) = (scalar(3), scalar(4));
        let escrow = escrow(&leaf, &internal);
        let claim = claim(&escrow);
        let low = claim.sign(&leaf, FeeRate::from_sat_per_kwu(250)).unwrap();
        let high = claim.sign(&leaf, FeeRate::from_sat_per_kwu(5_000)).unwrap();
        assert!(high.output[0].value < low.output[0].value);
        let nonce = |tx: &Transaction| tx.input[0].witness.nth(0).unwrap()[..32].to_vec();
        assert_ne!(nonce(&low), nonce(&high), "a new nonce for a new message");
        // Fresh auxiliary randomness: the same message gets another nonce, and the same tx.
        let again = claim.sign(&leaf, FeeRate::from_sat_per_kwu(250)).unwrap();
        assert_ne!(nonce(&again), nonce(&low), "a hedged nonce");
        assert_eq!(again.compute_txid(), low.compute_txid());
    }

    #[test]
    fn the_weight_of_a_claim_is_its_signed_weight_at_every_rate() {
        let (leaf, internal) = (scalar(5), scalar(6));
        let escrow = escrow(&leaf, &internal);
        let claim = claim(&escrow);
        let (leaf_key, _) = x_only(&leaf);
        let weight = claim.weight(leaf_key).unwrap();
        for rate in [250, 2_500, 25_000] {
            let tx = claim.sign(&leaf, FeeRate::from_sat_per_kwu(rate)).unwrap();
            assert_eq!(tx.weight(), weight, "{rate} sat/kwu");
        }
        let (other_key, _) = x_only(&scalar(7));
        assert!(matches!(
            claim.weight(other_key),
            Err(TransactionErrorKind::ClaimLeafMismatch)
        ));
    }

    #[test]
    fn every_parity_of_the_leaf_key_and_the_output_key_gives_a_valid_claim() {
        // INV-0001-17: the signer negates an odd leaf key and the control block carries the
        // output key's parity; all four combinations are found and signed.
        let mut seen = std::collections::BTreeSet::new();
        for seed in 0..=255_u8 {
            let (leaf, internal) = (scalar(seed), scalar(seed.wrapping_add(101)));
            let escrow = escrow(&leaf, &internal);
            let combination = (x_only(&leaf).1, escrow.output_key_odd);
            if !seen.insert(combination) {
                continue;
            }
            let tx = claim(&escrow)
                .sign(&leaf, FeeRate::from_sat_per_kwu(1_000))
                .unwrap();
            let control_block = ControlBlock::decode(tx.input[0].witness.nth(2).unwrap()).unwrap();
            assert_eq!(
                control_block.output_key_parity == Parity::Odd,
                escrow.output_key_odd
            );
            let script = ScriptBuf::from_bytes(tx.input[0].witness.nth(1).unwrap().to_vec());
            assert!(
                control_block.verify_taproot_commitment(
                    &Secp256k1::new(),
                    bdk_wallet::bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(
                        XOnlyPublicKey::from_slice(
                            &escrow.output.prevout.script_pubkey.as_bytes()[2..]
                        )
                        .unwrap()
                    )
                    .to_x_only_public_key(),
                    &script
                )
            );
            if seen.len() == 4 {
                return;
            }
        }
        panic!("not every parity combination was found: {seen:?}");
    }

    #[test]
    fn a_claim_under_a_key_that_is_not_the_escrows_leaf_is_refused() {
        let (leaf, internal) = (scalar(5), scalar(6));
        let escrow = escrow(&leaf, &internal);
        assert!(matches!(
            claim(&escrow).sign(&scalar(7), FeeRate::from_sat_per_kwu(1_000)),
            Err(TransactionErrorKind::ClaimLeafMismatch)
        ));
        let other_internal = ScriptPathClaim {
            internal_key: x_only(&scalar(8)).0,
            ..claim(&escrow)
        };
        assert!(matches!(
            other_internal.sign(&leaf, FeeRate::from_sat_per_kwu(1_000)),
            Err(TransactionErrorKind::ClaimLeafMismatch)
        ));
    }

    #[test]
    fn a_claim_whose_fee_takes_the_escrow_is_refused() {
        let (leaf, internal) = (scalar(9), scalar(10));
        let mut escrow = escrow(&leaf, &internal);
        escrow.output.prevout.value = Amount::from_sat(600);
        assert!(
            claim(&escrow)
                .sign(&leaf, FeeRate::from_sat_per_kwu(250_000))
                .is_err()
        );
    }
}
