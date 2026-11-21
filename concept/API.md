# Java Protocol & Rust API

Rust protocol intention is to keep all cryptogrphy and blockchain access inside rust, but not more. All other logic shall be implemented in Java Protocol.

Notation: P' and Q' are the keys of the two DepositTx payouts, P' for the buyer's payout and Q' for the seller's. R' and S' are the keys of the two WarningTx escrows in the design of [proposals#456](https://github.com/bisq-network/proposals/issues/456#issuecomment-2265261766) (2024-08-02) and of `OverallProtocol.drawio`: R' for the seller's escrow, whose share the seller hands over together with its share of P', and S' for the buyer's escrow. The implemented protocol has no separate escrow keys: the seller's WarningTx escrow is P' and the buyer's is Q', each tweaked with its claim leaf (`TradeModel::aggregate_key_shares` in `rpc/src/protocol.rs`). So in the steps below the share of R' is the share of P', and the share of S' is the share of Q'. The transaction to myself of step 11 is the PenaltyTx. For the messages and calls of the implemented protocol see [TradeMessages.md](TradeMessages.md).

1. User accepts Offer -> api call init(), signing of Transactions and DepositTx broadcast (1+2)
2. On the UI a Button for sending the WarningTx appears.
1. automatic timeout on broadcasting DepositTx, if DepositTx not broadcasted, but has been signed already,
   then Alice must broadcast a transaction to spend the input of the DepositTx to herself. Status changes to FAILED. Java protocol needs to get a message.
2. automatic timeout, init() take too long (but signing of DepsoitTx has not been done),
3. Bob pays amount -> state of Java protocol changes, Rust protocol : no changes.
4. Alice receives Fiat -> state of Java protocol changes (Button for SwapTx appears on UI), Rust: Seller sends secret key for P'  (and R').
4. P2P event Bob receives seckey for P' (and R'):  Bob responds with secret key for Q' (and S') -> TradeState changes to 'success'.
7. Automatic event: Timeout on Alice side -> Alice broadcasts SwapTx
8. Alice may also press the Button for immediate release (swap-Button); SwapTx is broadcasts
6. blockchain event: Bob discovers SwapTx on blockchain: Bob reveals the adaptor from the SwapTx signature and constructs P'. (diagramm 3+6)
10. Warning Button pressed -> Java protocol changes, Rust: broadcast WarningTx and set a timer for t2 to expire. (diagram 5)
11. blockchain event: WarningTx is detected: Rust: if we have the keys R' or S' then automatically create a transaction to myself and broadcast it. (WarningTx payout).(diagram 8+9)
    if we dont have the key, set a timer to wait until t1 expires.(diagram 10)
12. timeout event, t1 has expired: Rust automatic: broadcasts RedirectTx.(diagram 10+11),
13. timeout event, t2 has expired: Rust automatic: broadcasts ClaimTx (diagram 12+13)
