# CBF or Electrum for the wallet, CBF tests, and the BDK sign deprecation

Status: Decided by the effort 2026-11-21, awaiting maintainer ratification. Task: RW-33.

Code citations are at commit 4361cde.

## Now

- [ADR-0005](../decisions/0005-chain-observation-broadcast.md) decides the backends: CBF is the release default (D3 (a)), a Bitcoin Core RPC backend serves regtest and users with their own node (D3 (d)), and Electrum is not a v1 trade-observation backend, because every watched script would go to the server (D3 (e); follows maintainer position: #127, Discussion #138).
- The wallet syncs over compact block filters from the `--wallet-peer` peers on every network (`ChainDataSource for CBFScanner`, `wallet/src/chain_data_source.rs`).
- Trust and privacy of that sync: CBF sends no script to a server, which is why Electrum is rejected above. The wallet's `sync_cbf` sets no `required_peers` (`chain/src/lib.rs:194-196`), so it runs on the `bip157` default of one peer (`bip157-0.6.3/src/lib.rs:391`) and trusts whichever of its `--wallet-peer` peers serves it. The trade chain node already refuses a mainnet configuration below the quorum (`chain/src/cbf.rs:372`), but the wallet's builder does not yet set the quorum that ADR-0005 D3 (b) asks of it as a mainnet release gate. Each serving peer also sees the blocks it fetches for the wallet, which hold the wallet's coins or false positives of the filters. With `--chain-watch` the trade chain engine asks only the user's own node; the wallet still syncs over CBF ([bundled-bitcoind.md](bundled-bitcoind.md)).
- Separately, the trade chain engine runs on compact block filters on regtest only at this head (`genesis_sync_is_cheap`, `rpc/src/bin/musigd.rs:189-191`); elsewhere it runs on Bitcoin Core RPC with `--chain-watch`, or not at all ([bundled-bitcoind.md](bundled-bitcoind.md)).
- Electrum is used only by tests: the `testenv` test chain and `MemWallet` (`wallet/src/protocol_wallet_api.rs`), which only tests construct. `bdk_electrum` is a normal dependency of `wallet` (`wallet/Cargo.toml:9`), used for re-exported types, and a dev-dependency of `rpc` (`rpc/Cargo.toml:43`).
- A CBF scan watches the revealed scripts plus the lookahead and never revisits blocks it passed. The wallet uses a lookahead of `STOP_GAP` (50), a restored wallet one of 1000 until it is reopened, and a restored wallet whose chain is still at genesis is scanned again past its highest used index while that index lies near the scan's edge. Regtest tests cover a restore past both lookaheads over CBF.
- Scan floor: on mainnet a wallet at genesis whose descriptors are all `tr(..)` starts its scan after the block before Taproot activated, height 709631, the `bip157` constant `HashCheckpoint::taproot_activation()` (`taproot_floor`, `wallet/src/chain_data_source.rs:40-42`; the descriptor rule in `floor_of`, `wallet/src/chain_data_source.rs:196-203`). Other networks, and a wallet with any other descriptor, start at genesis. A wallet whose keys were made after activation holds nothing from earlier blocks; a wallet restored or imported from keys paid before activation would miss such an output, even one still unspent at activation and so protected since.
- The floor is a trusted checkpoint, as a later sync trusts the wallet's own: `bip157` checks each header after a checkpoint against its own difficulty bits, and the bits against the retarget rule only from the first retarget whose period starts above the checkpoint (`bip157-0.6.3/src/chain/graph.rs:48-54,316-322`). From the floor, headers 709632 to 711647 are checked against their own bits only, and the retarget rule applies from 711648. A wrong checkpoint stalls the sync; it does not hide funds.
- The workspace uses `bdk_wallet` 3.1.0 (`Cargo.toml:12`, #168), whose `Wallet::sign` carries no deprecation, and the tree has no `allow(deprecated)` or `expect(deprecated)`. The pin of #102 is gone.

## Windows builds

- Windows x86_64 is one of the five release targets of musigd ([ADR-0009](../decisions/0009-daemon-transport-errors-distribution.md) D7). On Windows `--owner-pid` is refused (exit 78) and the owner-only modes are not applied yet (`rpc/README.md`).
- The `wallet` and `rpc` test targets cannot build on Windows: `testenv` depends on `electrsd` 0.36.1 with a feature that enables its `download` feature (`testenv/Cargo.toml:25`), and that build script uses `std::os::unix` unconditionally (`electrsd-0.36.1/build.rs:14`). Build scripts compile for the host. This is read in the build script, not built on Windows.
- Known by reading the build scripts, not built on Windows: `wallet` builds SQLCipher with `rusqlite`'s `bundled-sqlcipher` (`Cargo.toml:24`). On a Windows host and target that build needs `OPENSSL_DIR` (or `OPENSSL_LIB_DIR` and `OPENSSL_INCLUDE_DIR`) and then links the system libcrypto dynamically (`libsqlite3-sys-0.28.0/build.rs:66-75,149-166,196-200`). That contradicts the release rule of ADR-0009 D7 and INV-0009-24 (no libcrypto or libssl on Linux and Windows). The `chain` crate reaches `rusqlite` only through `bdk_chain` with plain `bundled`, so it has no OpenSSL need on its own.
- CI has two Windows jobs. `windows-chain` builds, lints and unit-tests the `chain` crate, one package per step and with no OpenSSL variable; it is expected to pass. `windows-daemon` builds and lints `wallet` and `rpc` with `OPENSSL_DIR` set to the runner's preinstalled OpenSSL and `protoc` 35.1.0 from Chocolatey; it is `continue-on-error`, expected to pass only if that OpenSSL location is right, and a red run does not fail the workflow, so its result is read by hand. Neither job runs a wallet, rpc or CBF test, since those test targets cannot build there. Both jobs are unverified until their first upstream run. A green daemon job would not make the build releasable while it links the system libcrypto.
- A release before follow-up 2 has no Windows build of musigd: a build that links the system libcrypto does not meet ADR-0009 D7. Windows stays a release target all the same (decision 4).

## Decision

1. Backend: CBF is the release backend for the wallet and for trade observation, Bitcoin Core RPC serves regtest and own-node users, and Electrum stays test-only. At this head that holds for the wallet on every network, but for the trade chain engine on regtest only: off regtest the engine needs RW-02 (persisted headers or a trusted checkpoint) and, on mainnet, the quorum of ADR-0005 D3 (b); [bundled-bitcoind.md](bundled-bitcoind.md) names the release gate. This restates ADR-0005 D3 (a), (d) and (e) as closed for RW-33; nothing here reopens it. #110 is no longer demo code pending a backend decision.
2. The BDK sign deprecation is moot: closed with no action.
3. Wallet birthday: no `birthday_height` in `RestoreWallet` now. The taproot floor, applied to all `tr(..)` wallets only, is the birthday step. A user-supplied birthday stays deferred until (a) the scan from 709631 is measured on mainnet and found too slow, and (b) bisq2 stores the wallet creation height next to the seed words. A too-late user birthday hides funds, which is the worst failure of a restore, so it needs a measured reason. The floor has the same effect, with no warning, for one rare case: `RestoreWallet` takes any BIP39 seed words and its response says nothing of the floor, so a seed whose Taproot addresses were paid before activation, by a wallet that made such addresses before Taproot was active, restores without those outputs. This is accepted for now, as such outputs could be spent by anyone until activation; whether a restore warns of the floor or offers a scan from genesis is follow-up 6.
4. Windows stays a release target. It is neither declared unsupported nor claimed supported: the two CI jobs above show what builds, the known build limits are stated here, and a release before follow-up 2 has no Windows build.
5. CBF test stability is measured, not assumed, and any failure gets a named cause, with no retry wrapper and no longer timeout. The measurements are below.

## Follow-ups

1. Make the `electrsd` dependency of `testenv` buildable on Windows (for example `cfg(unix)`), and only then add a soft CBF regtest step to the Windows CI (RW-33).
2. Under ADR-0009 D7, build the release with `bundled-sqlcipher-vendored-openssl` or a static libcrypto, after an audit of `openssl-src` (PM-90, which owns the per-OS bundling of musigd and blocks the release).
3. Make `bdk_electrum` dev-only in `wallet`, as it already is in `rpc` (RW-33).
4. Read the result of the first `windows-daemon` run, and drop `continue-on-error` once the job is green (RW-33).
5. Sync mainnet headers from the floor once before a release, to see the checkpoint start and measure the scan cost that the birthday decision waits for (RW-33, next to RW-02).
6. Decide whether `RestoreWallet` warns of the scan floor or offers a scan from genesis, for a seed whose Taproot addresses were paid before activation (RW-33).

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
