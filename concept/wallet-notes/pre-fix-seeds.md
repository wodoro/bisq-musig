# Wallets created before the BIP39 seed fix

Status: Proposed, needs maintainer ratification. Task: RW-30.

## Now

- Before 13c2921 (merged in #218, closing #199) the wallet derived its master key from the mnemonic's raw entropy (`Xpriv::new_master(network, &mnemonic.to_entropy())`). Since then it uses the standard BIP39 seed (`mnemonic.to_seed("")`), so the seed words restore the same wallet in any BIP39 wallet and through `RestoreWallet`.
- A wallet created before the fix still loads: BDK reads its public descriptors from the database, so it shows its addresses and balance. The first signing fails with `SeedDescriptorMismatch` (`BMPWallet::sign`, test in `wallet/src/lib.rs`), because the keys derived from the stored words no longer match those descriptors.
- Restoring a pre-fix wallet's seed words gives a different, empty wallet. The funds are not lost: the old keys still follow from the words by the old rule.
- Assumption for maintainers to confirm: no MuSig wallet was released for real funds before #218, so only development and test wallets are affected.

## Options

- A: no migration. Affected users create a new wallet and move test coins by hand.
- B: a one-off sweep: on `SeedDescriptorMismatch`, derive the old keys from the stored words by the old rule, check them against the stored descriptors, and sweep the funds to a new standard wallet.
- C: keep supporting both derivations. Rejected: two ways to read the same words is a permanent restore hazard.

## Proposal

A, with the release notes stating that wallets from before #218 must be recreated. B only if a maintainer knows of a pre-fix wallet holding real funds.
