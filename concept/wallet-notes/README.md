# Wallet decision notes

Short notes on wallet questions, one per question. Each note states what the code does now, the options, and a proposal or a decision. A note is "Proposed, needs maintainer ratification" while no option is chosen, and "Decided by the effort <date>, awaiting maintainer ratification" once the MuSig completion effort has chosen one. Neither binds the maintainers until they accept it. Where an ADR in `../decisions/` already decides a question, the note points there instead of deciding again.

Code citations hold at the commit named in the note; a note that names none is cited at the commit that last changed it. Task IDs refer to the MuSig completion task list, which is kept outside this repository.

| Note | Question | Status |
|---|---|---|
| [mempool-access.md](mempool-access.md) | Mempool access over Tor, and the removed `mem` crate (RW-26) | Decided by the effort 2026-11-21 (option C), awaiting maintainer ratification |
| [external-funding.md](external-funding.md) | Funding trades from an external wallet, and payouts to keys held elsewhere (RW-28) | Decided by the effort 2026-11-21, awaiting maintainer ratification |
| [bundled-bitcoind.md](bundled-bitcoind.md) | A bundled pruned bitcoind, and the pruned-node refusal of `--chain-watch` (RW-29) | Decided by the effort 2026-11-21, awaiting maintainer ratification |
| [pre-fix-seeds.md](pre-fix-seeds.md) | Wallets created before the BIP39 seed fix (RW-30) | Decided by the effort 2026-11-21 (option A), awaiting maintainer ratification |
| [chain-backend.md](chain-backend.md) | CBF or Electrum for the wallet, the scan floor, Windows builds, CBF test stability, the BDK sign deprecation (RW-33) | Decided by the effort 2026-11-21, awaiting maintainer ratification |
| [cbf-dependency-audit.md](cbf-dependency-audit.md) | Audit of the compact block filter crates for the move to `bdk_kyoto` 0.19.0 and `bip157` 0.9.0 | Audit by the effort 2026-11-29; the lock change waits for the user |
| [legacy-wallet-service.md](legacy-wallet-service.md) | The legacy `walletrpc.Wallet` service (RW-16), pointing at ADR-0009 | Proposed, needs maintainer ratification |
| [crate-layout.md](crate-layout.md) | Moving wallet logic out of `rpc` (RW-15, plan) | Proposed, needs maintainer ratification |
| [wallet-api-tracking.md](wallet-api-tracking.md) | Account per sub-issue of #180 (RD-12, RW-14) | Account, no decision |
