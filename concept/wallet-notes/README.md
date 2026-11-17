# Wallet decision notes

Short notes on open wallet questions, one per question. Each note states what the code does now, the options, and a proposal. Every note is "Proposed, needs maintainer ratification" until maintainers accept it. Where an ADR in `../decisions/` already decides a question, the note points there instead of deciding again.

Code citations are at the commit that added the note. Task IDs refer to the MuSig completion task list, which is kept outside this repository.

| Note | Question | Status |
|---|---|---|
| [mempool-access.md](mempool-access.md) | Mempool access over Tor, and the `mem` crate (RW-26) | Proposed, needs maintainer ratification |
| [external-funding.md](external-funding.md) | Funding trades from an external wallet, and payouts to keys held elsewhere (RW-28) | Proposed, needs maintainer ratification |
| [bundled-bitcoind.md](bundled-bitcoind.md) | A bundled pruned bitcoind (RW-29) | Proposed, needs maintainer ratification |
| [pre-fix-seeds.md](pre-fix-seeds.md) | Wallets created before the BIP39 seed fix (RW-30) | Proposed, needs maintainer ratification |
| [chain-backend.md](chain-backend.md) | CBF or Electrum for the wallet, CBF tests, the BDK sign deprecation (RW-33) | Proposed, needs maintainer ratification |
| [legacy-wallet-service.md](legacy-wallet-service.md) | The legacy `walletrpc.Wallet` service (RW-16), pointing at ADR-0009 | Proposed, needs maintainer ratification |
| [crate-layout.md](crate-layout.md) | Moving wallet logic out of `rpc` (RW-15, plan) | Proposed, needs maintainer ratification |
| [wallet-api-tracking.md](wallet-api-tracking.md) | Account of tracking issue #180 (RW-14) | Account, no decision |
