# Funding trades from an external wallet, and payouts to keys held elsewhere

Status: Proposed, needs maintainer ratification. Task: RW-28.

## Now

- A trade's deposit inputs come from the daemon wallet: the protocol calls `ProtocolWalletApi::create_psbt` on the wallet and signs with `sign_selected_inputs`. There is no path for inputs the daemon cannot sign.
- After a trade, each trader's funds sit in an output whose full key the wallet imports (`BMPWallet::import_private_key`; ADR-0004 D8 and D10 on wallet effects and custody). These outputs are spendable only by a wallet that knows the key and its tap tree (`concept/SingleTxOverview.md`, Disadvantages: "only the build-in wallet may handle this protocol").
- bisq2#4141 asks for external funding.

## Options

- A: internal wallet only for v1. Users fund the daemon wallet with an ordinary payment first.
- B: external funding through a PSBT round trip: the daemon builds the half-deposit PSBT with foreign inputs, an external wallet signs them. Needs foreign-input weights from the user's wallet, a timeout on the external signature inside the trade setup, and a way to keep the external coins from being spent meanwhile.
- C: export the payout key (and tap tree) so another wallet can hold the payout.

## Proposal

A for v1, since B adds an external signer to the setup's time limits and C moves a key that ADR-0004 keeps inside the daemon. Revisit B after v1 together with the reservation model of ADR-0003 D4 (e). The daemon already sweeps imported payouts into HD coins with `drain_imported_balance`, which a user can follow with an ordinary payment to an external wallet.
