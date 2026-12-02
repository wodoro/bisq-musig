use argon2::{Algorithm, Argon2, Block, Params, Version};
use bdk_wallet::bitcoin::hashes::{Hash as _, sha256};
use zeroize::Zeroizing;

use crate::error::Result;
use crate::password::Password;

/// Derives a 256-bit key from a password and salt using Argon2.
///
/// The returned hex-encoded key is wrapped in [`Zeroizing`], so it is wiped from memory on drop:
/// pass it to `PRAGMA key`/`rekey` and let it go out of scope rather than storing it. When a
/// password needs to be verifiable later, retain [`key_verifier`]'s one-way fingerprint instead
/// of the key.
///
/// The parameters are fixed here, not taken from the crate's defaults, since the key of every
/// existing wallet depends on them: Argon2id, version 0x13, 19 MiB, 2 passes, 1 lane, 32 bytes.
pub fn derive_key_from_password(password: &Password, salt: &[u8]) -> Result<Zeroizing<String>> {
    let params = Params::new(19 * 1024, 2, 1, None)?;
    // Wiped on drop, on the error path too: the key is one hash away from its last block.
    let mut memory = Zeroizing::new(vec![Block::default(); params.block_count()]);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key_bytes = Zeroizing::new([0u8; 32]);

    argon2
        .hash_password_into_with_memory(
            password.as_str().as_bytes(),
            salt,
            &mut *key_bytes,
            memory.as_mut_slice(),
        )?;

    Ok(Zeroizing::new(hex::encode(key_bytes.as_slice())))
}

/// A one-way fingerprint of a derived database key.
///
/// Safe to keep in memory for verifying a later password attempt (re-derive, fingerprint,
/// compare): unlike the key itself, the fingerprint cannot be used to open the database.
#[must_use]
pub fn key_verifier(key_hex: &str) -> [u8; 32] {
    sha256::Hash::hash(key_hex.as_bytes()).to_byte_array()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key of a wallet database depends on every Argon2 parameter, so a change of any of them
    /// (by a crate update that changes its defaults, say) would lock out every existing wallet.
    /// The expected key was computed by OpenSSL 4.0 (`openssl kdf -keylen 32 -kdfopt
    /// pass:Test-Passw0rd -kdfopt hexsalt:000102030405060708090a0b0c0d0e0f -kdfopt iter:2
    /// -kdfopt memcost:19456 -kdfopt lanes:1 ARGON2ID`), an implementation apart from this one.
    #[test]
    fn derive_key_from_password_matches_known_answer() -> Result<()> {
        let password = Password::check("Test-Passw0rd").unwrap();
        let salt: [u8; 16] = std::array::from_fn(|i| u8::try_from(i).unwrap());

        let key = derive_key_from_password(&password, &salt)?;

        assert_eq!(
            *key,
            "d296f4eb2f945a248249417e2931fdba8267e97cd28ba1ee1387f6a6aaef1a47"
        );
        Ok(())
    }
}
