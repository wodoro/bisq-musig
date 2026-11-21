# Contributing to bisq-musig

bisq-musig holds keys and signs Bitcoin transactions, the MVP is kept small on purpose, and only a few people can review protocol and wallet code. Most rules below are about agreeing on scope early and keeping secrets safe.

## Before you start

- Talk to the maintainers in the [Matrix room](https://matrix.to/#/#bisq-muSig-dev:matrix.org).
- Claim an issue with a comment before you work on it.
- Keep pull requests small and focused on one change.
- Announce a new feature ahead of time, in the Matrix room or as an issue comment, and confirm with the maintainers that it is in the current MVP scope before you write it. Features that are not intended for the first launch may be closed.
- Review and compensation of new contributors are temporarily paused: read [Compensation and review capacity](#compensation-and-review-capacity) before you invest time.

## Ask first

Ask the maintainers before you change any of the following. One message in the Matrix room or on the issue is enough. These parts sign or move funds, and few people can review them.

- the `protocol` crate;
- `ProtocolWalletApi`;
- the proto files in [`rpc/src/main/proto/`](rpc/src/main/proto/): `rpc.proto`, `bmp_wallet.proto`, `wallet.proto`, `daemon.proto` and `bmp_protocol.proto`. `rpc.proto` is mirrored in bisq2 and `bmp_wallet.proto` is derived from bisq2's `wallet.proto`, so say in the pull request whether your change breaks the bisq2 client, as [bisq2#3647](https://github.com/bisq-network/bisq2/pull/3647) did for the matching client change;
- anything that signs, derives keys, or stores or logs seeds and keys;
- behaviour that is deliberate by design, for example an invalid PSBT from a peer is treated as an attack and is not resubmitted.

Once the scope is agreed, and outside the areas listed above, these kinds of change usually carry little risk: tests, docs, and small fixes in code that an open issue already describes. The area of code does not replace the scope check.

## Local checks that mirror CI

CI ([`.github/workflows/cont_integration.yml`](.github/workflows/cont_integration.yml)) runs jobs chosen by the paths a change touches. The wallet and protocol jobs run these commands from the repository root, and the rpc job runs the same three with `--locked -p chain -p rpc -p testenv`. Run them from the repository root before you push:

```bash
cargo build
cargo clippy --all-targets
RUST_LOG=off cargo test
```

- A plain `cargo build`, or an IDE, can rewrite `Cargo.lock` without telling you. Unless your change updates dependencies on purpose, run `cargo build --locked` once before you push (it fails instead of rewriting the file) and check that `git status` does not list `Cargo.lock`.
- The build downloads bitcoind and electrs for the regtest test environment, so the first build needs network access ([testenv/README.md](testenv/README.md)); only the regtest block explorer needs podman. The [README](README.md#contribution) shows the basic test run, and [rpc/README.md](rpc/README.md) the Java integration tests.
- Building the `rpc` crate needs the protobuf compiler `protoc` on your `PATH` (or the `PROTOC` environment variable pointing at it).
- Format with nightly rustfmt (`rustfmt.toml` uses nightly-only options), and only the lines you changed: the pre-commit hook below does this. If you run `cargo +nightly fmt` on the whole tree, commit only the formatting of code you changed, never a reformat of code you did not otherwise touch.
- Optional: `bash install-hooks.sh` installs a pre-commit hook that runs clippy and formats the lines you changed (it needs `jq` and a nightly `rustfmt`).

## What reviewers have asked for

Review comments in this repository have asked for:

- tests with the change ([#105](https://github.com/bisq-network/bisq-musig/pull/105#discussion_r2576039490));
- no clippy warnings in new code ([#73](https://github.com/bisq-network/bisq-musig/pull/73#issuecomment-3057376658), [#81](https://github.com/bisq-network/bisq-musig/pull/81#discussion_r2318773313));
- no `Cargo.lock` churn ([#89](https://github.com/bisq-network/bisq-musig/pull/89#discussion_r2393386616));
- no reformatting of code the change does not otherwise touch ([#81](https://github.com/bisq-network/bisq-musig/pull/81#discussion_r2316650151));
- named structs over tuples ([#83](https://github.com/bisq-network/bisq-musig/pull/83#discussion_r2321310811));
- `?` over `unwrap`, and panics only for programmatic errors: an IO or database error is returned, not panicked on ([#88](https://github.com/bisq-network/bisq-musig/pull/88#discussion_r2387863994), [#81](https://github.com/bisq-network/bisq-musig/pull/81#discussion_r2317930804));
- wallet invariants held once, in one place: for example the network is a field of the wallet instead of being passed around ([#81](https://github.com/bisq-network/bisq-musig/pull/81#discussion_r2316488768));
- clean crate boundaries: the wallet implementation lives in its own crate and does not build parts of protocol transactions ([#83](https://github.com/bisq-network/bisq-musig/pull/83#discussion_r2321460738)); `ProtocolWalletApi` was kept "as small as possible" by its author ([#89](https://github.com/bisq-network/bisq-musig/pull/89)).

## AI assisted work and AI review

The team agreed on the rules for AI use, AI review and the review bot in its meeting of 2026-09-18. Parts marked *(proposal)* go beyond that agreement. The last two items restate SECURITY.md and the bisq2 review scheme.

- The `protocol` crate is written by hand: no AI code generation there. AI review and analysis of it are fine.
- Run an AI review of your change before you request a human review, at reasoning level high. Point it at a specific direction with adversarial follow-up questions rather than "go review this".
- In the pull request description, fill in `Harness:`, `Model:`, `Reasoning Level:` and `Prompt:` (the prompt if meaningful, else `n/a`). The [pull request template](.github/pull_request_template.md) has the fields.
- *(proposal)* If no AI tool was involved at all, write the single line `AI assistance: none` instead of the fields and leave the "AI review run" box unticked. The maintainers decide whether such a pull request still needs an AI review.
- When you review, never paste raw AI output. Understand each item and give your own assessment.
- The review bot (CodeRabbit, once it is installed on this repository) is an advisory first pass and not enough on its own. Neither its comments nor a bot approval, if one ever appears, carries ACK weight.
- *(proposal)* The bot's configuration skips `Cargo.lock`, so reviewers check lock-file and dependency changes by hand.
- *(proposal)* Do not use `@coderabbitai approve` or `@coderabbitai resolve`.
- *(proposal)* Reply to each bot finding you act on or dismiss: fixed in `<hash>`, or declined with the reason.
- Security fixes follow [SECURITY.md](SECURITY.md). Never open a public pull request or draft pull request for an embargoed issue, not even to get a bot review.
- Human review uses the ACK scheme (ACK, utACK, Concept ACK, NACK) of the bisq2 [contributing guide](https://github.com/bisq-network/bisq2/blob/main/docs/dev/contributing.md#reviewing-pull-requests).

## Secrets

- Never log or print seeds, private keys, key shares, secret nonces, adaptor secrets, passphrases, passwords or xprv values. A leaked secret nonce or adaptor secret can give away a private key or a trade's escrow.
- Use `zeroize` for owned secret buffers, as the `wallet` crate does.
- No mainnet keys in tests, issues or pull requests.
- *(proposal)* Do not paste any of these secrets, or details of an embargoed security issue, into AI tools, bot comments or chat.

## Security reports

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), never in a public issue, pull request or chat.

## Compensation and review capacity

Bisq has temporarily paused accepting new contributors for compensated development and routinely reviewing their PRs. New contributors should not assume that a submitted PR will be reviewed or compensated. Before investing substantial time, please contact the relevant maintainers to discuss priorities, review capacity, and whether funded work is available. See [Open Source Software Development in the Age of AI](https://bisq.network/blog/open-source-development-in-the-age-of-ai/) for the background.

For Bisq development conventions in general, start at the bisq2 [developer guide](https://github.com/bisq-network/bisq2/blob/main/docs/dev/dev-guide.md).

## Status of the MuSig completion branch (remove on adoption upstream)

- Status: AI-assisted, unaudited, regtest only. This applies to the whole `feat/musig-completion` branch, including this file.
- Most of the branch's changes to the `protocol` crate were written by AI agents, which the hand-written rule above does not allow. The protocol owners decide whether to review them, use them as a reference to port by hand, or drop them.
- The items marked *(proposal)* above (the `AI assistance: none` option, the `Cargo.lock` note, the rules on bot commands and on replies to bot findings, the rule on secrets in AI tools), `.coderabbit.yaml` and the pull request template are proposals of this branch that go beyond the 2026-09-18 agreement.
