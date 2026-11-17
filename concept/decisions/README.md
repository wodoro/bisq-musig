# Architecture decision records

Decision records for the bisq-musig trade protocol and its integration. Each ADR contains:

- Context, with file:line evidence at a stated commit.
- The positions maintainers have already stated, each with its source.
- The options considered, and the decision for each sub-question, marked "follows maintainer position" or "new proposal".
- Consequences for the other ADRs, and executable invariants (`INV-NNNN-xx`) precise enough for a unit or regtest test.

An ADR stays "Proposed (needs maintainer ratification)" until maintainers accept it. "Reserved" numbers are placeholders for decisions that build on ADR-0001.

Task IDs refer to the MuSig completion task list, which is kept outside this repository.

| Number | Title | Status | Tasks |
|---|---|---|---|
| [0001](0001-transaction-set-model.md) | Final transaction-set model: ClaimTx, RedirectTx delay, SwapTx signing, PenaltyTx, CSV leaves, pinning | Proposed (needs maintainer ratification) | RP-11, SR-15, RP-09, SR-17 (Redirect lock), RW-31, RP-10 (Penalty re-signing), RP-13 (standard-weight check), SR-44 (claim-leaf key argument) |
| 0002 | Timelocks | Reserved | RP-08, SR-17, RP-07 |
| 0003 | Fees and fee-rate sourcing | Reserved | RP-10, RW-01, BT-21, RW-31 |
| 0004 | Trade state and key persistence | Reserved | RP-03, RP-05, RW-08 |
| 0005 | Chain observation and broadcast API | Reserved | RW-02, RP-02, RP-04, RD-19, RW-24, RW-06, RW-07 |
| 0006 | Dispute and custom payouts | Reserved | DR-01, DR-02, DR-12, DR-22, RP-17 |
| 0007 | Trade fee and burningman receivers | Reserved | DS-01, BT-17, BT-20, BI-25, RP-18, PM-12 |
| 0008 | Limits, deposits and activation gate | Reserved | PM-01, PM-02, BT-24, BT-18, DR-04, BI-26 |
| 0009 | Daemon transport, errors and distribution | Reserved | SR-23, SR-06, RD-22, RD-24, PM-90 |
