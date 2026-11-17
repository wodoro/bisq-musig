# CBF or Electrum for the wallet, CBF tests, and the BDK sign deprecation

Status: Proposed, needs maintainer ratification. Task: RW-33.

## Now

- ADR-0005 decides the backend: CBF is the release default, and Electrum is not a v1 trade-observation backend, because every watched script would go to the server (follows maintainer position: #127, Discussion #138).
- The wallet's production sync is CBF (`ChainDataSource for CBFScanner`). Electrum is used only by tests: the `testenv` test chain and `MemWallet` (`wallet/src/protocol_wallet_api.rs`), which only tests construct.
- A CBF scan watches the revealed scripts plus the lookahead and never revisits blocks it passed. The wallet now uses a lookahead of `STOP_GAP` (50), a restored wallet one of 1000 until it is reopened, and a wallet whose chain is still at genesis is scanned from genesis again past its highest used index while that index lies near the scan's edge. Regtest tests cover a restore past both lookaheads over CBF.
- The workspace uses `bdk_wallet` 3.1.0 (#168), whose `Wallet::sign` carries no deprecation, so nothing pins BDK for it any more.

## Options for the remaining items

- CBF tests on Windows: run the CBF regtest tests in CI on Windows, or mark the platform unsupported for the daemon. The tests use loopback P2P to a local bitcoind, which needs no platform-specific code in the wallet.
- A wallet birthday: a restore scans from genesis, which over CBF on mainnet means fetching every filter. A birthday height stored by bisq2 next to the seed words would bound the scan (`ScanType::Recovery` takes a start checkpoint).

## Proposal

Keep ADR-0005's decision; nothing here reopens it. Add a Windows CI job for the CBF tests before release instead of marking them platform-specific. Add an optional birthday to `RestoreWallet` (an additive field) once bisq2 stores the wallet's creation height; until then a restore scans from genesis, which is correct but slow on mainnet.
