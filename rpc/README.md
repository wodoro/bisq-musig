### Rust gRPC interface for the Bisq2 MuSig trade protocol

This is an experimental Rust-based gRPC interface being developed for Bisq's upcoming single-tx trade protocol, along
with Java test clients. The `.proto` files live in [src/main/proto](src/main/proto); the Rust code is generated from
them by `build.rs` (into `src/pb`), the Java code by Maven. The server hosts these services:

| Service                               | Proto                | Purpose                                                                                                                        |
|---------------------------------------|----------------------|--------------------------------------------------------------------------------------------------------------------------------|
| `musigrpc.Musig`                      | `rpc.proto`          | The trade protocol, run on the Bisq2-facing wallet (see below)                                                                 |
| `bmp_protocol.BmpProtocolService`     | `bmp_protocol.proto` | Round-based (`Initialize`, `ExecuteRound1`…`5`) interface onto the `protocol` crate's `BMPProtocol`                            |
| `walletrpc.Wallet`                    | `wallet.proto`       | Experimental wallet and chain notification API, used by `musig-cli`                                                            |
| `wallet.Wallet`                       | `bmp_wallet.proto`   | Bisq2-facing wallet API backed by a persistent `BMPWallet`; derived from bisq2's own `wallet.proto` (see below)                 |
| `musigd.Daemon`                       | `daemon.proto`       | `GetInfo`: API and daemon version, network, supported protocol versions, instance id and readiness (ADR-0009 D5)               |

`musigd` serves `Musig` and `musigd.Daemon` always, `wallet.Wallet` when started with `--wallet-dir`, and the legacy
`walletrpc.Wallet` only with the developer flag `--dev-legacy-wallet-rpc`. Without `--wallet-dir`, `Musig` refuses every
trade. `BmpProtocolService` is never served by `musigd`, only by the test daemon in
[tests/test_bmp_service.rs](tests/test_bmp_service.rs) (see [Integration tests](#integration-tests-using-testenv-crate)).

#### Authentication, cookie and errors (ADR-0009)

`musigd` listens only on `127.0.0.1`. Every call of every service must carry the header `authorization: Bearer <token>`; without it, or with another token, the call fails with `UNAUTHENTICATED` before any handler runs. The token is fresh on every start. After binding its port, `musigd` writes `musigd.cookie` into its `--data-dir` (created owner-only, 0700; an existing directory must be empty or one `musigd` used before, and not a link), owner-only (0600), one `key=value` per line:

```
version=1
pid=<musigd pid>
port=<bound port>
instance-id=<32 hex digits, new on every start>
token=<64 hex digits>
```

A clean exit removes the cookie, and a cookie left by a killed run (SIGKILL, a crash, another signal) is removed as soon as the next run holds the lock. Once serving (the signal handlers are installed right before the cookie is written), SIGTERM and SIGINT (Ctrl-C) stop the daemon cleanly with exit 0, like the end of its owner: steps still running get 3 s to finish and the cookie is removed. A signal during startup, before then, still ends the process by its default action, before any cookie exists. On Windows only Ctrl-C is handled; a termination (`TerminateProcess`, which Java's `Process.destroy()` uses) cannot be caught and leaves the cookie until the next start removes it. Only one `musigd` runs per data directory (`musigd.lock`). Exit codes: 0 clean, 1 other failure (a restart can help: a port in use, a cookie that cannot be written, an I/O error), 75 data directory in use, 78 configuration or usage error (65 is reserved for a refused data format). With `--owner-pid <pid>` the daemon exits within 5 s once that process has ended, also when it was killed; steps still running get 3 s to finish. The owner must be the daemon's parent, except on Linux; `--owner-pid` is not supported on Windows yet (exit 78), where the owner-only modes are not applied either. With `--log-file` it appends its log to an owner-only file (not a link) instead of writing to stdout; with `RUST_LOG=off` nothing is logged and the file is not written. Whatever `RUST_LOG` says, the gRPC transport crates (`h2`, `hyper`, `hyper_util`, `tonic`, `tower`) log at `info` at most, as their debug output can hold the token.

Every error carries a `google.rpc.Status` in the `grpc-status-details-bin` trailer with one
`musigd.ErrorDetail` (`daemon.proto`): a `reason`, and an `outcome` that says whether the call had no effect and may
be retried (`NOT_APPLIED_RETRYABLE`), had no effect and must not be retried as is (`NOT_APPLIED_PERMANENT`), or may
have taken effect (`MAYBE_APPLIED`). A trade step that completed is not run again within a daemon run: the identical
request returns the stored response, and a request that differs in a used field fails with `CONFLICTING_REPLAY`. A
restart forgets the stored responses, as they are not yet kept with the trade (ADR-0004 D3): a repeated call then runs
again on the stored trade, which can refuse it or give another answer than the first one (see
[TradeMessages.md](../concept/TradeMessages.md#setup-calls-repeated-after-a-restart)).

#### Trade protocol (`Musig` service)

The Rust code uses the `musig2` crate to construct aggregated signatures for the traders' warning and redirect
transactions, with pubkey & nonce shares and partial signatures exchanged with the Java client, to pass them back in as
fields of the simulated peer's RPC requests, setting up the trade.

Trades run on the same `BMPWallet` that serves `wallet.Wallet`, so `musigd` must be started with `--wallet-dir`, and the client must have opened the wallet with `OpenOrCreateWallet`. `InitTrade` reports the wallet's synced chain tip as the block height, so the wallet must sync with the chain (`--wallet-peer`). `GetNonceShares` selects the trader's funding coins from the wallet and locks them, `SignDepositTx` signs with the wallet, `PublishDepositTx` broadcasts the deposit through the Bitcoin Core RPC connection, both confirmation streams follow the wallet's view of the deposit, and a cooperative `CloseTrade` imports the payout key into the wallet, which can then spend the payout like any other coin.

Trades are refused on every network but regtest, signet, testnet and testnet4. What still keeps them off mainnet is listed on `trades_allowed_on` in [src/server.rs](src/server.rs). Trades and the chain engine's outbox are kept in `musig_trades.db3` in the `--data-dir`, under its one-daemon lock (ADR-0004 D2), a SQLCipher database whose key is derived from the wallet's seed words, so it opens only once the client has opened the wallet. From `SignDepositTx` on, a trade survives a restart of `musigd` and is watched again; a trade set up only up to `GetPartialSignatures` is aborted by a restart (its secret nonces are never stored), and its locked funding coins are released then. While the daemon runs, a setup that its own `SignDepositTx` did not commit is aborted, and its locked funding coins released, by `AbortTradeSetup`, which the client calls as soon as it gives the setup up, and otherwise 24 hours after its `InitTrade` (`SETUP_TTL`, ADR-0002 D2); neither ever touches a trade whose `SignDepositTx` committed, whose own deposit inputs come back by the deposit timeout's reclaim. The client contract of `AbortTradeSetup` is in ADR-0004 D7. The store is the only copy of each trade's key shares, adaptor secrets and presigned txs: the seed words give its key, not its contents, so a lost or deleted `musig_trades.db3` leaves an open trade's escrow to a cooperative payout by the peer. Back it up while `musigd` is stopped; no backup RPC exists yet. A store that is gone is not noticed: `musigd` starts a new, empty one. A store that does not open with the wallet's seed words, because it is another wallet's or damaged, fails every trade call; do not delete it. The store file is owner-only (0600) in the owner-only data directory (ADR-0004 D2). Keep one data directory per wallet: a store belongs to the wallet whose seed words opened it, and two daemons with different data directories must not share a `--wallet-dir`. A reloaded trade whose chain watch cannot be set up again, or whose stored tx does not load, is reported as `degraded` by `GetTradeStatus` and needs the daemon log. The forced and custom closes return the signed swap or custom payout tx and broadcast it: with a chain engine it stays queued until final, without one it goes out once per call, so a client repeats a call whose outcome is unknown. A custom close takes only the peer's two verified signatures from its PSBT and closes the trade only once the tx reached the network (ADR-0006 D5); a failed broadcast leaves the trade in `CustomPayoutSigned` for the retry. `PreviewCustomPayoutTx` shows a custom payout's txid, outputs and fee before anyone signs it, and `GetTradeStatus` reports the signed one. Mediation and arbitration run in bisq2: the daemon's part is the custom payout and the Redirect Tx to the receivers the client supplies, with no arbitration states of its own (ADR-0006 D8).

What a client sees from the trade RPCs:

- Without `--wallet-dir`, or on a network where trades are refused, every RPC that needs the wallet returns `FAILED_PRECONDITION`. On a refused network the message says "MuSig trades are disabled on <network>".
- With the wallet not open, every trade RPC returns `UNAVAILABLE`, reason `STORE_LOCKED` ("the trade store is locked"), as the trade store opens with the wallet. A change that cannot be written returns `INTERNAL`, reason `STORE_FAILURE` ("trade store failure"), and the trade stays as it was before the call, except that the change may have been stored all the same (see the next item), and that the abort of `AbortTradeSetup` may have been stored: from then on no step of the setup runs anew (`SETUP_ABORTED`; a replay of a step answered before and `GetTradeStatus` may still answer), and a repeat completes the abort unless the setup's row is gone or live (another daemon, a restored store), which stays `STORE_FAILURE` in this run. A setup aborted by a restart, by `AbortTradeSetup` or at `SETUP_TTL` is `SETUP_ABORTED`, also for an `InitTrade` of its id; a stored row that cannot be read, or whose record does not load, is `TRADE_QUARANTINED` (cause "record undecodable"), and the other trades go on. The row is left as it is and the log names it. While one has no readable trade id, every id that the daemon does not know is `TRADE_QUARANTINED`, so that no new trade is set up under the stored one's id. A `PublishDepositTx` that fails after its deposit was broadcast is `MAYBE_APPLIED` with the deposit's txid in the detail.
- A change that failed with `STORE_FAILURE` and was stored all the same is found by a repeat of the step, if it is not refused and makes the same change. In `Deposit` and `BuyerReadyToRelease` `GetTradeStatus` answers the status `unsettled` until then. If it stays so, read the daemon log, which says whether to restart `musigd` once its data directory is copied: over a row that is missing, replaced or damaged a restart can lose the trade, and over one that cannot be read it does not load the trade. The trade's steps and its closures may wait for a restart. Its answer to a Warning Tx of the peer does not. It waits only while the store takes no queue entry for it either: the log then says that a trade tx is not queued, and the peer's Claim Tx can take the escrow once its lock ends. In a later state a trade can wait for a restart in the same way while its status is `live`, and only the log says so.
- `InitTrade` returns `INVALID_ARGUMENT` (`INVALID_REQUEST`, field `tradeId`) for an empty trade id or one longer than 256 bytes, the stored response for an identical retry, `ALREADY_EXISTS` for an id in use by another request, `FAILED_PRECONDITION` (`SETUP_ABORTED`) for the id of an aborted setup, and `UNAVAILABLE` (`DAEMON_NOT_READY`) while the wallet has not synced with the chain (always, without `--wallet-peer`).
- A call of the eight that ADR-0009 D4 names, if it still waits for the wallet 50 s after its arrival, returns `UNAVAILABLE` (`DAEMON_NOT_READY`) with nothing done. Repeat it. The refusal speaks for this call only: an earlier one of the same step may still complete, and a refused `AbortTradeSetup` is no word on the trade. A call that got the wallet runs to its end (ADR-0009 D4).
- `AbortTradeSetup` returns the coins it unlocked (`releasedCoins`) and those the wallet refused to unlock, which the daemon retries (`pendingCoins`); a repeat after a successful call returns `alreadyAborted`, one after a `STORE_FAILURE` completes the abort and answers as a first call, and a repeat is safe at any time. It returns `FAILED_PRECONDITION` (`TRADE_COMMITTED`) for a trade whose `SignDepositTx` committed, which keeps its coins, `NOT_FOUND` (`TRADE_NOT_FOUND`) for an unknown trade, and `INVALID_ARGUMENT` (`INVALID_REQUEST`) for an empty or overlong id. Coins that the daemon holds back after a restart because a stored row or outbox entry does not load stay in `pendingCoins` until a restart at which all of them load.
- After a restart, a trade whose setup was aborted answers `FAILED_PRECONDITION`. `GetTradeStatus` tells such a trade ("aborted") from an unknown one (`NOT_FOUND`), and gives a live trade's state and `stateSeq`.
- `PublishDepositTx` returns `FAILED_PRECONDITION` when the node refuses the deposit (nothing is recorded, and a retry with valid signatures can succeed), `UNAVAILABLE` when the node is still starting up (nothing is recorded, retry later), and `INTERNAL` when the outcome is unknown or the wallet failed to record the deposit (it may be on the network, and publishing it again is safe). Each of these carries the deposit txid in the `x-broadcast-failed-txid` response metadata. A repeated publish of a published deposit succeeds.
- The confirmation streams send nothing while the wallet does not know the deposit, and end only when the client drops them. A deposit that is replaced or dropped just stops producing events.
- Private key shares are shown as `<redacted>` in the request and response logs.

See [TradeMessages.md](../concept/TradeMessages.md) for the trade messages between the peers, the fields they carry and the `Musig` call that produces and consumes each one, including the Warning path, which has no peer message. The earlier sketch [musig-trade-protocol-messages.txt](musig-trade-protocol-messages.txt) predates `rpc.proto` and is kept for its history only.

#### Experimental wallet gRPC interface and test CLI + Java client (`walletrpc.Wallet` service)

To help test and develop the wallet and chain notification API that will be needed by Bisq, a small Rust gRPC client
with a command-line interface is also included as a binary target (`musig-cli`). Currently, this is providing access to
a handful of experimental wallet RPC endpoints that will talk to BDK to get account balance, new addresses, UTXO set,
tx confidence notifications, etc. (only partially implemented). Run `cargo run -- --help` for the available commands.

A non-interactive Java test gRPC client has also been written to query the UTXO set, then open an RPC stream for each
UTXO and listen for confidence updates (confirmations, reorgs, etc.), running for a few seconds.

This wallet is currently just hardwired to use _regtest_ with a fixed descriptor, without persistence. It uses the `bdk_bitcoind_rpc` crate to talk to a `bitcoind` instance via JSON-RPC, by default at `http://localhost:18443` (`--bitcoin-rpc-url`, which must not hold credentials), authenticated with the `user:password` line of `--bitcoin-rpc-credentials-file` if given (such as the node's `.cookie` file; no password on the command line). `musigd` warns when that file can be read by other users, and when credentials go to a host that is not loopback, as basic authentication sends them readable. It is served only with `--dev-legacy-wallet-rpc`. It does a full scan once upon startup, then polls once per second. A `bitcoind` regtest instance may be started up as follows:

```sh
bitcoind -regtest -prune=0 -txindex=1 -blockfilterindex=1 -peerblockfilters=1 -server \
  -rpcuser=bitcoin -rpcpassword=bitcoin -datadir=.localnet/bitcoind
```

The `-blockfilterindex` and `-peerblockfilters` (compact filters) options are needed if you also want the `BMPWallet`
below to sync from this node.

#### Bisq2-facing wallet (`wallet.Wallet` service)

When `musigd` is started with `--wallet-dir <dir>`, it serves the `wallet.Wallet` service from a `BMPWallet` stored in
that directory. The wallet is not opened at startup: the client opens (or creates) it with the `OpenOrCreateWallet`
RPC, which carries the wallet password. Before that, `IsWalletReady` tells a client, without a password, whether a
wallet database exists in the directory (`exists`) and whether it has been opened (`open`), so it can tell whether
`OpenOrCreateWallet` would open its wallet or create a new, empty one. The wallet syncs over Compact Block Filters
from the peers given with `--wallet-peer <host:port>` (repeatable), re-syncing every `--wallet-poll-secs` seconds (at least 1: musigd exits with 78 for 0, as a zero period would spin the sync loops);
a `--wallet-peer` is required with `--wallet-dir` on every network but regtest (musigd exits with 78 without one), and on mainnet as many peers on distinct IP addresses as the quorum that must agree on every filter header (2; musigd exits with 78 with fewer). On mainnet each `--wallet-peer` must be an IP address with its port (`203.0.113.5:8333`, `[2001:db8::5]:8333`; musigd exits with 78 for a host name), as a host name can resolve to several addresses of one node, each dialed as a peer of its own, so one name could make up the whole quorum; two peers on one IP address count once, whatever their ports. A host that ends in a number but is no dotted IPv4 address (`127.1`, `0x7f000001`) is refused on every network. On mainnet name one more to let a sync outlast the drop of a peer; with exactly two, musigd warns at start. The quorum checks only as far as the peers are independent: name nodes run apart, reached over paths no one party controls; two spellings of one address (`localhost` and `127.0.0.1`, two forms of one IPv6 address) count once, but two addresses of one machine (its IPv4 and its IPv6 one) count as two peers, as no check can tell, and off mainnet two host names of one node count twice. With no peer, on regtest, the wallet does not sync: it sees no funds, and a wallet that has not synced hands out no address and makes no payment after a restart, nor a restored one at all (`ILLEGAL_STATE`, naming `--wallet-peer`). `--wallet-network` selects the network (default `regtest`). Transactions are
broadcast via the Bitcoin Core RPC connection above; on regtest with a `--wallet-peer` and no `--chain-watch`, a tx the node did not judge (it is down, still starting up, or refuses the credentials) goes to the peers instead.

#### Chain engine

The chain engine watches every trade's deposit and outputs, resubmits the trade txs it sent until they are final, and closes the buyer's trade from a Swap Tx on chain. It runs on:

- the Bitcoin Core RPC node with `--chain-watch` (any network; the node gets every tx and sees every watched output). The engine fetches every block from the oldest open trade's start height, so the node must not prune: `musigd` refuses a pruned node at start with exit code 78;
- otherwise, on regtest only, compact block filters from the `--wallet-peer` peers, through a filter node apart from the wallet's own sync. Its peers see which blocks it fetches and which txs it sends. On other networks that node would download every header and filter from genesis at each start, so there nothing watches open trades without `--chain-watch`, and `musigd` warns of it.

A running engine syncs every `--wallet-poll-secs` seconds (default 10). Until the filter node has synced, trade calls that need the chain tip answer `UNAVAILABLE` with reason `CHAIN_BACKEND_UNAVAILABLE` and can be retried.

[bmp_wallet.proto](src/main/proto/bmp_wallet.proto) is derived from bisq2's own `wallet/src/main/proto/wallet.proto`
(same package, service name and field numbers), but it is not a drop-in replacement yet. The wallet is always
password-protected, so `EncryptWallet` / `DecryptWallet` / `IsWalletEncrypted` are gone, replaced by the authenticated
`ChangePassword`, and `SendToAddress` requires the passphrase; `GetNewAddress` is gone, `GetSeedWords` takes the wallet
password, and addresses travel as `PubAddressInfo` messages rather than bare strings. A password set through
`OpenOrCreateWallet` (when it creates the wallet) or `ChangePassword` must follow the password rules documented on
`OpenOrCreateWalletRequest` in the proto; one that doesn't is refused with `INVALID_ARGUMENT`, whose message states the
rules in plain English for the user. These divergences are listed at the top of the proto and are meant to be upstreamed
into bisq2; until then, bisq2's `WalletGrpcClient` needs matching changes to talk to this service.

### Where this is tracked

- The bisq2-facing wallet API (`wallet.Wallet` service): [bisq-musig#180](https://github.com/bisq-network/bisq-musig/issues/180) and its sub-issues.
- Daemon transport, authentication, errors and versioning: [ADR-0009](../concept/decisions/0009-daemon-transport-errors-distribution.md).
- The trade protocol engine: [bisq-musig#62](https://github.com/bisq-network/bisq-musig/issues/62).

### Building and running the code

The Rust gRPC server listens on 127.0.0.1 port 50051 by default (`--port`, 0 for any free port). `--data-dir` is
required. See `cargo run --bin musigd -- --help` for all options.

1. To successfully build the Rust server, the `protoc` compiler must be installed separately. Make sure it is on the
   current path, or the `PROTOC` environment variable is set to the path of the binary. It can be installed with your
   package manager (e.g. `apt-get install -y protobuf-compiler`) or downloaded from:

> https://github.com/protocolbuffers/protobuf/releases

2. To build and run the Rust server, run:

```sh
cargo run --bin musigd -- --data-dir /tmp/musigd
```

or, to also serve the Bisq2-facing wallet:

```sh
(umask 077 && printf 'bitcoin:bitcoin\n' > /tmp/bitcoind-rpc.credentials)
cargo run --bin musigd -- --data-dir /tmp/musigd --wallet-dir /tmp/bmp-wallet --wallet-peer 127.0.0.1:18444 \
  --bitcoin-rpc-credentials-file /tmp/bitcoind-rpc.credentials
```

3. To build and run the Rust wallet CLI client (default-run), just run:

```sh
cargo run -- --cookie /tmp/musigd/musigd.cookie wallet-balance
```

It talks to the legacy `walletrpc.Wallet` service, so `musigd` must run with `--dev-legacy-wallet-rpc`.

The following Java clients are run from this directory (`rpc`). The standalone clients of steps 5 and 6 do not send
the `musigd` token yet, so they fail with `UNAUTHENTICATED` until they read the cookie; the integration tests below
launch `musigd` themselves and do (`MusigdProcess`).

4. The Java gRPC test client `TradeProtocolClient` (`mvn install exec:java`) does not work with the current `Musig` service. It plays both traders against one daemon without funding a wallet, so its trades fail at `InitTrade` or `GetNonceShares`, and it waits for confirmation streams that now only end when the client drops them. Until it is adapted, [tests/test_trade_e2e.rs](tests/test_trade_e2e.rs) shows how to drive a trade, with one daemon and one funded wallet per trader.

5. To subsequently run the Java test client for the wallet gRPC interface, run:

```sh
mvn exec:java -Pwallet
```

6. To exercise the Bisq2-facing wallet (needs `musigd` started with `--wallet-dir`), run the following. It calls the ten RPCs of the first version of the service, not `RebroadcastTransaction`, `AbandonTransaction`, `RestoreWallet` or `SubscribeWalletEvents`; those are covered by the Rust tests in [tests/test_bmp_wallet_service.rs](tests/test_bmp_wallet_service.rs), [tests/test_bmp_wallet_regtest.rs](tests/test_bmp_wallet_regtest.rs) and `src/bmp_wallet_service.rs`.

```sh
mvn exec:java -Pbmp-wallet
```

The host and port can be overridden with `-Dwallet.host=...` / `-Dwallet.port=...`.

7. To run the `BmpClient` against the `BmpProtocolService` (needs the test daemon from the next section on port 50051):

```bash
mvn exec:java -Pbmp
```

### Integration tests using testenv crate

The Rust integration test [tests/test_trade_e2e.rs](tests/test_trade_e2e.rs) runs trades over gRPC between two daemons (in process, or `musigd` processes where a test kills and restarts them) with funded regtest wallets, syncing over Electrum or compact block filters. It covers the cooperative trade from `InitTrade` until each trader has spent their payout, the other closure paths (Swap Tx on chain or sent when due, custom payout, Warning Tx answered by the Redirect or Penalty Tx or claimed, deposit reclaim after the timeout), restarts of both daemons, reorgs of closing txs, and a scan of the daemon logs for secrets. It starts its own `bitcoind` and `electrs` through the testenv crate, like the other Rust tests (`cargo test -p rpc --test test_trade_e2e`).

The Java integration tests (`mvn verify`) are:

- `BmpServiceIntegrationTest` — simulates a complete trade via the `BmpProtocolService` and verifies it on-chain.
  Needs a running testenv and two externally started test daemons (steps 1 & 2 below).
- `BmpWalletServiceIntegrationTest` — funds and spends a `BMPWallet` through the `wallet.Wallet` service. Needs a running
  testenv; it starts its own `musigd` (step 3 below).
- `BmpWalletLifecycleIntegrationTest` — opening, password changes and restarts of the `BMPWallet`. Starts its own
  `musigd` and needs no chain.
- `BmpWalletEndToEndIntegrationTest`: the ten RPCs of the first version of the `wallet.Wallet` service against a regtest chain, with three
  real transactions, a password change and a restart. Self-contained: starts its own `testenv-server` and `musigd`,
  so it needs none of the steps below — see [readme-full-blown-wallet-test.md](readme-full-blown-wallet-test.md).

1. **Start the testenv-server binary crate**

The integration tests require you to have a running instance of the testenv binary crate.
To do so run the following command:

```sh
cargo run --bin testenv-server -p testenv
```

It prints its connection details as `TESTENV_*=...` lines. Export them in the shell where you'll run Maven (step 4),
e.g. `TESTENV_RPC_URL`, `TESTENV_RPC_USER`, `TESTENV_RPC_PASS` and `TESTENV_P2P_ADDR`. Note the `TESTENV_RPC_URL`,
`TESTENV_RPC_PASS` and `TESTENV_ELECTRUM_URL` for step 2 as well.

2. **Start two test daemons:**

`BmpServiceIntegrationTest` requires two server instances to represent the two parties in the trade (Alice and Bob).
They are started from an ignored test case in [tests/test_bmp_service.rs](tests/test_bmp_service.rs), as `musigd` does not serve
the `BmpProtocolService` (ADR-0009 D6). Run these commands from the project's root directory, replacing `RPC_URL`, `RPC_PASS` and
`ELECTRUM_URL` with the values printed in step 1. It's best to run them in separate terminal windows so you can monitor
their output. `RPC_PASS` is the `TESTENV_RPC_PASS` of step 1, a random password per run.

*   Server for Bob (port 50051):
    ```sh
    ELECTRUM_URL=127.0.0.1:33575 RPC_URL=http://127.0.0.1:46111 RPC_USER=bitcoin RPC_PASS=... MUSIGD_PORT=50051 cargo test -p rpc --test test_bmp_service -- --ignored run_musigd_server --nocapture
    ```
*   Server for Alice (port 50052):
    ```sh
    ELECTRUM_URL=127.0.0.1:33575 RPC_URL=http://127.0.0.1:46111 RPC_USER=bitcoin RPC_PASS=... MUSIGD_PORT=50052 cargo test -p rpc --test test_bmp_service -- --ignored run_musigd_server --nocapture
    ```

3. **Build `musigd`:**

The wallet integration tests launch the `musigd` binary themselves, from `target/debug/musigd` (override with
`-Dmusigd.bin=/path/to/musigd`):

```sh
cargo build --bin musigd
```

4. **Run the Maven test command:**

   This command will compile the Java code and execute the integration tests. Run it from the project's root directory,
   in the shell where you exported the `TESTENV_*` variables from step 1.

   ```sh
   mvn -f rpc/pom.xml clean verify
   ```
