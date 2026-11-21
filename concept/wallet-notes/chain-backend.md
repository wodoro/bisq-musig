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

## CBF test stability, measured (RW-33)

Measured on 2026-11-21 at e1dfcd6 in the pinned dev container (8 CPUs, 6 GB memory limit, no network), with the test binaries built once and each run with `RUST_LOG=off`. Set: every test that starts a `CBFScanner` against a regtest node, found with `grep -n "CBFScanner::\(new\|from_hostnames\)" wallet/tests rpc/tests`, plus the CBF cases of `rpc/tests/test_trade_e2e.rs` named in the RW-33 record:

- `wallet/tests/wallet_integration_test.rs`: `test_cbf_main_wallet`, `restored_wallet_sees_the_funds_of_the_original`, `restored_wallet_reopened_before_its_first_sync_still_finds_all_funds`, `test_cbf_imported`, `test_cbf_imported_and_main`, `test_cbf_persistence`, and the scan floor tests `a_restore_from_a_scan_floor_finds_the_funds_mined_after_it`, `a_new_wallet_syncs_from_a_scan_floor_and_then_from_its_checkpoint`, `a_new_wallet_finds_funds_beyond_the_gap_through_the_scan_floor`, `funds_at_or_below_the_scan_floor_are_not_found` (10 tests).
- `rpc/tests/test_cbf_backend.rs`: all 4 tests.
- `rpc/tests/test_bmp_wallet_regtest.rs`: both tests.
- `rpc/tests/test_trade_e2e.rs`: `a_swap_tx_on_chain_closes_the_buyers_trade_through_the_chain_engine` and `cooperative_trade_over_grpc_with_real_wallets_on_cbf` (both through the `Daemon::start_on_chain` harness with `ChainSource::Cbf`), `a_cbf_wallet_follows_a_batch_of_101_blocks` (in-process), and `a_cbf_wallet_down_while_101_blocks_are_mined_syncs_them_after_a_restart`, which runs musigd as a process (`Traders::new(EngineOn::CompactFilters)`).

Left out: `rpc/tests/test_bmp_wallet_service.rs`, which uses `CBFScanner` only as a type parameter and configures no chain source; `trade_rpcs_without_an_open_wallet_fail_precondition` and `trades_are_refused_on_mainnet_even_with_an_open_wallet` in `test_trade_e2e.rs`, for the same reason; and, in these five rows, the other musigd-process trade tests of `test_trade_e2e.rs`, whose daemons sync over compact block filters inside musigd (every one starts musigd with `--wallet-peer`), which the grep rule does not select. They run in the full gate; the re-run below adds the five whose chain engine runs on compact block filters too.

| `--test-threads` | `TEST_MULTITHREADED` | Binary runs | Test runs | Failures |
|---|---|---|---|---|
| 1 | unset | 40 | 200 | 0 |
| 4 | unset | 40 | 200 | 0 |
| 16 | unset | 40 | 200 | 0 |
| 4 | true | 40 | 200 | 0 |
| 16 | true | 40 | 200 | 0 |

Unset, `TestEnv` holds a process-wide lock for its lifetime, so the regtest tests of one binary run one at a time whatever `--test-threads` says; run times at 1, 4 and 16 threads were the same within noise (wallet binary about 51 to 55 s per run). The two rows with `TEST_MULTITHREADED=true` lift that lock, so the nodes of one binary run side by side (wallet binary about 16 s per run). Result: ten runs per configuration, no failure, not proof of stability.

Re-run on 2026-11-21 at abc766f, after the review fixes (the per-wallet floor, and the final version of `a_new_wallet_syncs_from_a_scan_floor_and_then_from_its_checkpoint`, whose second step changed after e1dfcd6), pinned to two of the container's eight CPUs with `taskset -c 0,1`, with `--test-threads 2`, while another build used the host. Whether that matches a CI runner was not checked. Set: the 20 tests above plus the musigd-process cases whose chain engine runs on compact block filters, `a_trade_goes_on_across_kills_of_both_daemons_on_compact_block_filters_only`, `a_swap_tx_mined_while_the_buyers_daemon_is_down_closes_its_trade_on_compact_block_filters`, `a_swap_tx_mined_while_the_buyers_daemon_is_down_closes_its_trade_on_filters_beside_core`, `a_peer_warning_mined_instead_of_our_own_sets_the_conflict_and_is_redirected` and `a_warning_that_replaces_a_forced_swap_tx_is_answered_across_a_restart` (25 tests per round). Still left out: the musigd-process tests whose engine runs on Bitcoin Core RPC; their wallets sync over compact block filters too.

| CPUs | `--test-threads` | `TEST_MULTITHREADED` | Binary runs | Test runs | Failures |
|---|---|---|---|---|---|
| 2 | 2 | unset | 50 | 250 | 0 |

Mean seconds per run: wallet binary 60, `test_cbf_backend` 26, `test_bmp_wallet_regtest` 10, the four trade tests of the first set (three in-process, one musigd-process) 42, the five musigd-process tests 185. Result: ten runs per configuration, no failure, not proof of stability.
