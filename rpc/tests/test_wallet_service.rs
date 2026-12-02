use std::sync::Arc;

use anyhow::{Result, anyhow};
use bdk_bitcoind_rpc::bitcoincore_rpc;
use bdk_wallet::Balance;
use bdk_wallet::bitcoin::Amount;
use futures_util::StreamExt as _;
use futures_util::stream::BoxStream;
use rpc::wallet::{TxConfidence, WalletService, WalletServiceImpl};
use testenv::{TestEnv, procs};
use tokio::time::{self, Duration};

/// The bound of each test ([`procs::Watchdog::for_test`]).
const TEST_BOUND: Duration = Duration::from_secs(600);

/// How long the wallet may take to see a change on the chain.
const TIMEOUT: Duration = Duration::from_secs(60);

/// The first value of `stream` that is a confidence satisfying `wanted`. The stream yields the
/// current value first and then every change, so this waits on the wallet's own sync instead of
/// on a guess of how long a sync takes.
async fn confidence_where(
    stream: &mut BoxStream<'static, Option<TxConfidence>>,
    wanted: impl Fn(&TxConfidence) -> bool,
) -> Result<TxConfidence> {
    let wait = async {
        while let Some(confidence) = stream.next().await {
            match confidence {
                Some(confidence) if wanted(&confidence) => return Ok(confidence),
                _ => {}
            }
        }
        Err(anyhow!("the confidence stream ended"))
    };
    time::timeout(TIMEOUT, wait).await?
}

// Two workers: the test calls blocking `TestEnv` methods (mining, waiting for the node), which
// must not stall the worker that runs the wallet's sync task.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_wallet_service_mine_single_tx() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut testenv = TestEnv::new()?;

    let rpc_client = testenv.bitcoin_core_rpc_client()?;

    let wallet_service = start_wallet_service(rpc_client);
    let balance1 = wallet_service.balance();

    // Send 0.01 BTC from bitcoind to a fresh wallet address.
    let addr = wallet_service.reveal_next_address();
    let amount = Amount::from_sat(1_000_000);

    let txid = testenv.fund_address(&addr.address, amount)?;
    testenv.wait_for_tx(txid)?;

    // Wait until the wallet has seen the (unconfirmed) paying tx. The wallet is updated before
    // the confidence map, so the balance includes it from then on.
    let mut stream = wallet_service.get_tx_confidence_stream(txid);
    confidence_where(&mut stream, |c| c.num_confirmations == 0).await?;

    let balance2 = wallet_service.balance();
    assert_eq!(balance2.total(), balance1.total() + amount);
    assert!(balance2.untrusted_pending >= amount);

    // Mine a block and wait until the wallet has seen the confirmation.
    testenv.mine_block()?;
    let confirmed = confidence_where(&mut stream, |c| c.num_confirmations > 0).await?;
    assert_eq!(confirmed.num_confirmations, 1);

    let balance3 = wallet_service.balance();
    assert_eq!(balance3.total(), balance2.total());
    assert_eq!(balance3.confirmed, amount);
    assert_eq!(balance3.trusted_pending, Amount::ZERO);
    assert_eq!(balance3.untrusted_pending, Amount::ZERO);
    Ok(())
}

fn start_wallet_service(rpc_client: bitcoincore_rpc::Client) -> Arc<impl WalletService> {
    let wallet_service = Arc::new(WalletServiceImpl::new()
        .with_poll_period(Duration::from_millis(100)));
    assert_eq!(wallet_service.balance(), Balance::default());

    wallet_service
        .clone()
        .spawn_connection(Arc::new(rpc_client));
    wallet_service
}
