# Moving wallet logic out of `rpc`

Status: Proposed, needs maintainer ratification. Task: RW-15 (plan only).

## Now

- `rpc/src/bmp_wallet_service.rs` holds the wallet service (opening, the sync loop, the confidence map, the event state, sending, abandoning) next to its gRPC adapter. `BitcoinCoreChainApi`, the bitcoind broadcaster, also lives there.
- The `chain` crate does not depend on `bdk_bitcoind_rpc`, so moving `BitcoinCoreChainApi` into it changes `chain/Cargo.toml`.

## Plan

1. Split `bmp_wallet_service.rs` into the service (`BmpWalletService` trait, `BMPWalletServiceImpl`, `WalletChange`) and the gRPC adapter (`BmpWalletImpl`, the `From` conversions, `status_from`). Pure move, no behavior change; the 44 unit tests move with the service.
2. Move the service into the `wallet` crate behind the `ChainApi` trait the service already takes for broadcasting, so the wallet crate needs no gRPC or bitcoind types. The adapter stays in `rpc`.
3. Move `BitcoinCoreChainApi` into `chain`, which adds `bdk_bitcoind_rpc` (already in the lockfile through `rpc`) to `chain/Cargo.toml`. This is a dependency change and needs maintainer approval.
4. Settle where `TxConfidence` lives together with the legacy service note (`legacy-wallet-service.md`).

Not done in WP-08: step 3 changes a manifest, and steps 1 and 2 are a large move of `rpc` while other work packages edit `rpc`. Each step is mechanical once those edits have landed.
