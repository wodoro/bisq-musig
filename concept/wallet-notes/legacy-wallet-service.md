# The legacy `walletrpc.Wallet` service

Status: Proposed, needs maintainer ratification. Task: RW-16.

## Now

- `rpc::wallet::WalletServiceImpl` (`rpc/src/wallet.rs`) is a regtest-only wallet with fixed test `tprv` descriptors, no persistence and no reconnect, synced from bitcoind RPC. `musigd` always serves it as `walletrpc.Wallet` (`rpc/src/bin/musigd.rs`), for `musig-cli`.
- `TxConfidence` from that module is also the confidence type of the trade wallet (`rpc/src/trade_wallet.rs`) and of `musigrpc` (`rpc/src/server.rs`), so the module cannot simply be deleted.
- ADR-0009 already decides: production `musigd` serves `walletrpc.Wallet` only behind an explicit developer flag (INV-0009-22). stejbac called it legacy and offered to exclude it (PR #155).

## Proposal

Follow ADR-0009: put `walletrpc.Wallet` behind the developer flag in `musigd` (WP-07's change to `musigd.rs`). Then move `TxConfidence` next to the trade wallet, so `rpc/src/wallet.rs` holds only the developer service, and retire it once `musig-cli` talks to `wallet.Wallet`. Its sync test (`rpc/tests/test_wallet_service.rs`) runs again since WP-08 and guards the module until then. When the module goes, that test goes with it: the same payment-and-confirmation path of the BMP wallet service is covered by `wallet_event_stream_reports_payments_and_their_confirmation` in `rpc/tests/test_bmp_wallet_regtest.rs`.
