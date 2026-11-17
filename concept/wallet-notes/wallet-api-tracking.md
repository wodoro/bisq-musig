# Wallet API tracking issue #180

Status: account of WP-08, for the maintainers who own #180. Task: RW-14.

| #180 item | State after WP-08 |
|---|---|
| Address pool persistence | Revealed indices are persisted by BDK; protocol reservations are persisted in `bmp_reserved_addresses`, created on open for older wallets. |
| Reservations for the protocol | Done (ADR-0003 D4 (a)): `new_address` and `new_internal_key` of the protocol API always reserve a new index; the GUI never cycles to a reserved index; `release_address` and `release_internal_key` free an unused index for reuse. The reservation does not name its trade, because `ProtocolWalletApi` carries no trade id (open: ADR-0003 D4 (e)). Calling the release methods at trade end belongs to the trade lifecycle. |
| Global guard | Unchanged: the daemon serializes wallet access through the service's wallet lock and the trade wallet lock. |
| Imported keys in all views | Done: balance, UTXOs, coin selection, transaction list and signing cover imported payout keys, also when the key is imported after its funding is known. |
| Restore | Done: `RestoreWallet` RPC and `BMPWallet::restore`. Imported payout keys are not part of the seed and are not restored. |
| Events | Done: `SubscribeWalletEvents` server stream. |
