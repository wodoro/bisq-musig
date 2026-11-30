//! The connections of the wallet's compact block filter syncs to their peer (H2): a sync leaves
//! no connection, task or thread behind, whatever way it ends. And a race only a proxy can
//! stage: a block reorganized out while a sync waits for it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};
use bdk_bitcoind_rpc::bitcoincore_rpc::RpcApi as _;
use bdk_wallet::KeychainKind;
use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::{Amount, BlockHash, Network};
use chain::cbf::{CbfChain, CbfConfig, RESTART_PAUSE};
use chain::observe::ChainSource as _;
use chain::{CBFScanner, PEER_RESPONSE_TIMEOUT, SyncError};
use rpc::bmp_wallet_service::{BMPWalletServiceImpl, BmpWalletService as _};
use tempfile::TempDir;
use testenv::{TestEnv, procs};
use wallet::bmp_wallet::{BMPWallet, WalletApi as _};
use wallet::error::{ChainDataSourceError, WalletErrorKind};
use wallet::password::Password;

/// The bound of each test ([`procs::Watchdog::for_test`]).
const TEST_BOUND: Duration = Duration::from_secs(600);

/// How long a connection the sync closed may take to leave the node's peer list.
const CLOSE_WAIT: Duration = Duration::from_secs(5);

/// A new wallet in its own directory.
fn new_wallet() -> Result<(TempDir, BMPWallet)> {
    let dir = tempfile::tempdir()?;
    let password: Password = "Regtest-Passw0rd".parse()?;
    let wallet = BMPWallet::new(dir.path().into(), &password, Network::Regtest)?;
    Ok((dir, wallet))
}

/// A scanner of the node's P2P port.
fn scanner(env: &TestEnv) -> Result<CBFScanner> {
    let peer = env
        .p2p_socket_addr()
        .context("the node listens for peers")?;
    Ok(CBFScanner::from_hostnames(&[peer.to_string()])?)
}

/// Waits until the node has no inbound peer left.
async fn no_inbound_peers(env: &TestEnv) -> Result<()> {
    let deadline = Instant::now() + CLOSE_WAIT;
    loop {
        let count = env.inbound_peer_count()?;
        if count == 0 {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "{count} inbound connections still open after {CLOSE_WAIT:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Fails unless `wallet` is synced to `height`.
fn ensure_at(wallet: &BMPWallet, height: u32) -> Result<()> {
    let at = wallet.latest_checkpoint().height();
    ensure!(at == height, "the wallet is at {at}, not at {height}");
    Ok(())
}

/// The threads of this process named `name`, where `/proc` tells.
fn threads_named(name: &str) -> Option<usize> {
    let tasks = std::fs::read_dir("/proc/self/task").ok()?;
    Some(
        tasks
            .filter_map(Result::ok)
            .filter(|task| {
                std::fs::read_to_string(task.path().join("comm"))
                    .is_ok_and(|comm| comm.trim_end() == name)
            })
            .count(),
    )
}

/// The name of the threads of a wallet sync's runtime, 15 bytes, so `comm` holds all of it.
const SYNC_THREAD: &str = "cbf-wallet-sync";

/// How many [`SYNC_THREAD`] threads other syncs may hold at a time: a previous test's runtime that
/// is still shutting down, or, with `TEST_MULTITHREADED` set, the syncs of the tests of this
/// binary that then run side by side (unset, `TestEnv` runs them one at a time). A coarse bound,
/// far below the one runtime per sync that a leak would leave.
const OTHER_SYNC_THREADS: usize = 16;

/// T1 and T2: before H2, every sync left its peer task connected and spinning, so a daemon
/// polling every second filled the node's 114 inbound slots within two minutes and then locked
/// itself out. Each of 150 syncs in a row leaves no connection open. The tasks the syncs spawn
/// on this test's runtime, which no other test shares, all end, and so do the threads of the
/// syncs' own runtimes.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_sync_leaves_no_connection_to_its_peer_open() -> Result<()> {
    const SYNCS: usize = 150;
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let scanner = scanner(&env)?;
    let (_dir, mut wallet) = new_wallet()?;
    let metrics = tokio::runtime::Handle::current().metrics();
    let tasks = metrics.num_alive_tasks();
    for sync in 1..=SYNCS {
        if sync % 50 == 0 {
            env.mine_block()?;
        }
        wallet
            .sync_all(&scanner)
            .await
            .with_context(|| format!("sync {sync}"))?;
        no_inbound_peers(&env)
            .await
            .with_context(|| format!("after sync {sync}"))?;
    }
    ensure_at(&wallet, u32::try_from(env.block_count()?)?)?;
    if threads_named(SYNC_THREAD).is_none() {
        eprintln!("no /proc/self/task here: the {SYNC_THREAD} threads are not counted");
    }
    let deadline = Instant::now() + CLOSE_WAIT;
    loop {
        let (alive, threads) = (metrics.num_alive_tasks(), threads_named(SYNC_THREAD));
        if alive <= tasks && threads.is_none_or(|n| n <= OTHER_SYNC_THREADS) {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "{SYNCS} syncs left {alive} tasks on the test's runtime (before: {tasks}) and \
             {threads:?} {SYNC_THREAD} threads after {CLOSE_WAIT:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A TCP proxy between a compact block filter node and the regtest node that a test can freeze,
/// cut, slow down or make drop a message, also on a command of the node's, which it reads from the
/// plaintext (v1) P2P framing. A connection that does not start with the regtest magic, such as a
/// BIP324 one, is passed through as bytes.
mod proxy {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::watch;
    use tokio::task::JoinHandle;

    const REGTEST_MAGIC: [u8; 4] = [0xfa, 0xbf, 0xb5, 0xda];
    /// Bitcoin Core's limit on a P2P message.
    const MAX_PAYLOAD: usize = 32 * 1024 * 1024;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Mode {
        /// Forwards everything.
        Open,
        /// Holds every message, and every new connection, without closing anything.
        Frozen,
        /// Closes every connection and each new one at once.
        Cut,
    }

    #[derive(Default)]
    struct Rules {
        /// The mode to switch to, once, when the node sends this command.
        trigger: Option<(String, Mode)>,
        /// When the trigger switched the mode.
        fired: Option<Instant>,
        /// How long each message of this command from the peer is held.
        delay: Option<(String, Duration)>,
        /// A command whose next message from the node with these bytes in it is dropped.
        drop: Option<(String, Vec<u8>)>,
        /// The message dropped for `drop`, header and payload.
        dropped: Option<Vec<u8>>,
    }

    struct Control {
        mode: watch::Sender<Mode>,
        rules: Mutex<Rules>,
        accepted: AtomicUsize,
        open: AtomicUsize,
    }

    impl Control {
        fn rules(&self) -> std::sync::MutexGuard<'_, Rules> {
            self.rules.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn on_node_command(&self, command: &str) {
            let mut rules = self.rules();
            if rules.trigger.as_ref().is_some_and(|(c, _)| c == command) {
                if let Some((_, mode)) = rules.trigger.take() {
                    self.mode.send_replace(mode);
                    rules.fired = Some(Instant::now());
                }
            }
        }

        /// Whether this message from the node is dropped, kept for the test if it is.
        fn drops(&self, command: &str, message: &[u8]) -> bool {
            let mut rules = self.rules();
            let Some((dropped, bytes)) = &rules.drop else {
                return false;
            };
            if dropped != command
                || !message
                    .windows(bytes.len().max(1))
                    .any(|w| w.starts_with(bytes))
            {
                return false;
            }
            rules.drop = None;
            rules.dropped = Some(message.to_vec());
            true
        }

        fn delay_of(&self, command: &str) -> Option<Duration> {
            self.rules()
                .delay
                .as_ref()
                .filter(|(c, _)| c == command)
                .map(|&(_, by)| by)
        }
    }

    pub struct Proxy {
        addr: SocketAddr,
        control: Arc<Control>,
        accept: JoinHandle<()>,
    }

    impl Proxy {
        pub async fn start(upstream: SocketAddr) -> anyhow::Result<Self> {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let control = Arc::new(Control {
                mode: watch::Sender::new(Mode::Open),
                rules: Mutex::default(),
                accepted: AtomicUsize::new(0),
                open: AtomicUsize::new(0),
            });
            let accept = tokio::spawn(accept_loop(listener, upstream, Arc::clone(&control)));
            Ok(Self {
                addr,
                control,
                accept,
            })
        }

        /// The address a node dials to reach the peer through this proxy.
        pub fn peer(&self) -> String {
            self.addr.to_string()
        }

        pub fn set(&self, mode: Mode) {
            self.control.mode.send_replace(mode);
        }

        /// Switches to `mode` when the node next sends `command`, before forwarding it.
        pub fn on_command(&self, command: &str, mode: Mode) {
            self.control.rules().trigger = Some((command.to_owned(), mode));
        }

        /// Whether a mode set with [`Self::on_command`] still waits for its command.
        pub fn trigger_pending(&self) -> bool {
            self.control.rules().trigger.is_some()
        }

        /// When a mode set with [`Self::on_command`] was switched to, before its command was
        /// forwarded.
        pub fn fired_at(&self) -> Option<Instant> {
            self.control.rules().fired
        }

        /// Holds each message of `command` from the peer for `by`.
        pub fn delay(&self, command: &str, by: Duration) {
            self.control.rules().delay = Some((command.to_owned(), by));
        }

        /// Drops the next message of `command` from the node that holds `bytes`, without closing
        /// anything.
        pub fn drop_next_with(&self, command: &str, bytes: &[u8]) {
            self.control.rules().drop = Some((command.to_owned(), bytes.to_vec()));
        }

        /// The message dropped for [`Self::drop_next_with`], header and payload.
        pub fn dropped(&self) -> Option<Vec<u8>> {
            self.control.rules().dropped.clone()
        }

        /// Open, with no trigger, no delay and no drop.
        pub fn reset(&self) {
            *self.control.rules() = Rules::default();
            self.set(Mode::Open);
        }

        /// The connections accepted so far, also those closed at once.
        pub fn accepted(&self) -> usize {
            self.control.accepted.load(Ordering::SeqCst)
        }

        /// The connections relayed now.
        pub fn open(&self) -> usize {
            self.control.open.load(Ordering::SeqCst)
        }
    }

    impl Drop for Proxy {
        fn drop(&mut self) {
            self.set(Mode::Cut);
            self.accept.abort();
        }
    }

    async fn accept_loop(listener: TcpListener, upstream: SocketAddr, control: Arc<Control>) {
        while let Ok((client, _)) = listener.accept().await {
            control.accepted.fetch_add(1, Ordering::SeqCst);
            if *control.mode.borrow() == Mode::Cut {
                continue;
            }
            tokio::spawn(relay(client, upstream, Arc::clone(&control)));
        }
    }

    /// Counts a relayed connection while it lives.
    struct OpenGuard(Arc<Control>);

    impl Drop for OpenGuard {
        fn drop(&mut self) {
            self.0.open.fetch_sub(1, Ordering::SeqCst);
        }
    }

    async fn relay(client: TcpStream, upstream: SocketAddr, control: Arc<Control>) {
        let Ok(peer) = TcpStream::connect(upstream).await else {
            return;
        };
        control.open.fetch_add(1, Ordering::SeqCst);
        let _open = OpenGuard(Arc::clone(&control));
        let mut mode = control.mode.subscribe();
        let (from_node, to_node) = client.into_split();
        let (from_peer, to_peer) = peer.into_split();
        tokio::select! {
            _ = pump(from_node, to_peer, &control, true) => {}
            _ = pump(from_peer, to_node, &control, false) => {}
            _ = mode.wait_for(|m| *m == Mode::Cut) => {}
        }
    }

    async fn pump(
        mut from: OwnedReadHalf,
        mut to: OwnedWriteHalf,
        control: &Control,
        from_node: bool,
    ) -> std::io::Result<()> {
        let mut mode = control.mode.subscribe();
        let mut framed = true;
        loop {
            let (command, bytes) = next_message(&mut from, &mut framed).await?;
            if let (true, Some(command)) = (from_node, &command) {
                control.on_node_command(command);
                if control.drops(command, &bytes) {
                    continue;
                }
            }
            // A frozen proxy holds the message; a cut one ends the relay in `relay`.
            mode.wait_for(|m| *m == Mode::Open)
                .await
                .map_err(std::io::Error::other)?;
            let delay = command.as_deref().and_then(|c| control.delay_of(c));
            if let (false, Some(by)) = (from_node, delay) {
                tokio::time::sleep(by).await;
            }
            to.write_all(&bytes).await?;
        }
    }

    /// The next v1 message with its command, or the next bytes of a connection that is not v1.
    async fn next_message(
        from: &mut OwnedReadHalf,
        framed: &mut bool,
    ) -> std::io::Result<(Option<String>, Vec<u8>)> {
        if *framed {
            let mut header = [0u8; 24];
            from.read_exact(&mut header[..4]).await?;
            if header[..4] != REGTEST_MAGIC {
                *framed = false;
                return Ok((None, header[..4].to_vec()));
            }
            from.read_exact(&mut header[4..]).await?;
            let mut length = [0u8; 4];
            length.copy_from_slice(&header[16..20]);
            let length = usize::try_from(u32::from_le_bytes(length))
                .ok()
                .filter(|&n| n <= MAX_PAYLOAD)
                .ok_or_else(|| std::io::Error::other("oversized message"))?;
            let mut bytes = header.to_vec();
            bytes.resize(header.len() + length, 0);
            from.read_exact(&mut bytes[header.len()..]).await?;
            let command = String::from_utf8_lossy(&header[4..16])
                .trim_end_matches('\0')
                .to_owned();
            return Ok((Some(command), bytes));
        }
        let mut bytes = vec![0u8; 16 * 1024];
        let read = from.read(&mut bytes).await?;
        if read == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        bytes.truncate(read);
        Ok((None, bytes))
    }
}

use proxy::{Mode, Proxy};

/// A proxy to the node's P2P port and a scanner that syncs through it.
async fn proxied(env: &TestEnv) -> Result<(Proxy, CBFScanner)> {
    let peer = env
        .p2p_socket_addr()
        .context("the node listens for peers")?;
    let proxy = Proxy::start(peer.into()).await?;
    let scanner = CBFScanner::from_hostnames(&[proxy.peer()])?;
    Ok((proxy, scanner))
}

/// Waits until the proxy relays no connection.
async fn no_relayed_connections(proxy: &Proxy) -> Result<()> {
    let deadline = Instant::now() + CLOSE_WAIT;
    while proxy.open() > 0 {
        ensure!(
            Instant::now() < deadline,
            "{} connections still relayed after {CLOSE_WAIT:?}",
            proxy.open()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

/// The outcome of `sync` within `bound`, in words, for a failed check.
fn outcome<T>(
    result: &Result<Result<T, impl std::fmt::Display>, tokio::time::error::Elapsed>,
) -> String {
    match result {
        Ok(Ok(_)) => "succeeded".to_owned(),
        Ok(Err(e)) => format!("failed: {e}"),
        Err(_) => "did not end".to_owned(),
    }
}

/// A payment whose block is reorganized out while a sync waits for it, and mined again in the
/// new branch, is shown unconfirmed or in the new block after that sync, and in the new block
/// after the next. The proxy drops the sync's request for the paying block, which the peer then
/// never sees, and the chain is reorganized long before the node asks again, so the node drops
/// the request on the reorganization while it still runs: the sync skips the block and succeeds.
/// It may already hold the node's word that its filters are synced, sent before the
/// reorganization; it then ends without the new block, which the next sync, starting 7
/// checkpoints back, matches. A sync that fails fails the test: one whose request the
/// reorganization left in place would wait for it until `bip157`'s response timer drops the
/// peer. Only the request for the paying block is dropped, as a filter can also match an earlier
/// block by chance, and a dropped request for that block, which no reorganization removes, left
/// the sync waiting until that timer.
#[tokio::test(flavor = "multi_thread")]
async fn a_payment_reorganized_while_its_block_is_fetched_is_shown_in_its_new_block() -> Result<()>
{
    reorganized_while_its_block_is_fetched(false).await
}

/// As above, with the peer held past `bip157`'s response timer for the dropped request, which a
/// reorganization does not clear: the node drops its only peer and halts, the sync fails without
/// an update, and the next sync shows the payment in the new block.
#[tokio::test(flavor = "multi_thread")]
async fn a_sync_held_past_the_timer_of_a_reorganized_request_fails_and_the_next_one_repairs()
-> Result<()> {
    reorganized_while_its_block_is_fetched(true).await
}

async fn reorganized_while_its_block_is_fetched(held_past_the_timer: bool) -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let (proxy, scanner) = proxied(&env).await?;
    let (_dir, mut wallet) = new_wallet()?;
    let address = wallet.peek_address(KeychainKind::External, 0).address;
    let amount = Amount::from_sat(100_000);
    let txid = env.fund_address(&address, amount)?;
    let [old] = env.mine_blocks(1)?[..] else {
        anyhow::bail!("one block mined");
    };
    let height = u32::try_from(env.block_count()?)?;
    proxy.drop_next_with("getdata", &old.to_byte_array());

    // The RPC calls block this task, so the sync future is not polled while they run; the node
    // runs on its own runtime and the frozen proxy holds its messages, so nothing waits on it.
    let reorganize = async {
        let deadline = Instant::now() + Duration::from_secs(60);
        let (request, dropped) = loop {
            if let Some(request) = proxy.dropped() {
                break (request, Instant::now());
            }
            ensure!(Instant::now() < deadline, "the sync asked for no block");
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        // Well before the node asks again for the block, after its response timeout and 1 s.
        // Frozen until the node's filter index has the new branch: a filter request for a block
        // the index lacks is left unanswered, and the node would drop the peer at its timeout.
        proxy.set(Mode::Frozen);
        env.bitcoin_core_rpc_client()?.invalidate_block(&old)?;
        // Two blocks, so that the new branch has more work; the first mines the payment again.
        let branch = env.mine_blocks(2)?;
        env.wait_for_filter_index()?;
        if held_past_the_timer {
            let past = dropped + PEER_RESPONSE_TIMEOUT + Duration::from_secs(2);
            tokio::time::sleep_until(past.into()).await;
        }
        eprintln!(
            "the proxy opened {:?} after the dropped request",
            dropped.elapsed()
        );
        proxy.set(Mode::Open);
        Ok::<_, anyhow::Error>((request, branch, dropped))
    };
    let started = Instant::now();
    let sync = async { (wallet.sync_all(&scanner).await, Instant::now()) };
    let ((synced, ended), reorganized) = tokio::join!(sync, reorganize);
    let (request, branch, dropped) = reorganized?;

    // A getdata of one inventory: a count of 1, a type of 4 bytes, the block hash.
    ensure!(
        request.get(24) == Some(&1) && request.get(29..61) == Some(&old.to_byte_array()[..]),
        "the dropped request was not for the payment's block alone"
    );
    if held_past_the_timer {
        let error = synced
            .err()
            .context("the sync succeeded with its peer held past the timer")?;
        // `bdk_kyoto`'s update error has one variant: the node halted.
        let halted = matches!(
            &error,
            WalletErrorKind::ChainDataSource(ChainDataSourceError::Scanner(SyncError::Updates(_)))
        );
        let at_the_timer = ended.duration_since(started) >= PEER_RESPONSE_TIMEOUT
            && ended.duration_since(dropped) < PEER_RESPONSE_TIMEOUT + Duration::from_secs(5);
        ensure!(
            halted && at_the_timer,
            "the sync failed {:?} after the dropped request, not with its node halted at the \
             response timer: {error}",
            ended.duration_since(dropped)
        );
    } else {
        synced.context("the sync of the reorganization")?;
    }

    let shown_in = |wallet: &BMPWallet| {
        let confirmed = wallet
            .list_transactions()
            .into_iter()
            .any(|tx| tx.tx_id == txid && tx.block_height == Some(height));
        confirmed
            .then(|| wallet.latest_checkpoint().get(height))
            .flatten()
            .map(|cp| cp.hash())
    };
    let first = shown_in(&wallet);
    eprintln!("after the sync of the reorganization the payment is in {first:?}");
    ensure!(
        first.is_none() || first == branch.first().copied(),
        "after the sync of the reorganization the payment is shown in {first:?}"
    );

    wallet.sync_all(&scanner).await.context("the next sync")?;
    ensure!(
        shown_in(&wallet) == branch.first().copied(),
        "the payment is not shown in the new branch's block at {height}"
    );
    ensure!(wallet.latest_checkpoint().hash() == env.best_block_hash()?);
    ensure!(wallet.full_balance().confirmed == amount);
    no_relayed_connections(&proxy).await
}

/// T3 (c): the peer closes the connection in the middle of a sync. Before H2 the wallet's node
/// fell back to its address book and dialed the peer again every 10 ms, without end, while the
/// sync held the wallet lock. Now the sync fails at once, without a second dial, and the next
/// one, once the peer is back, succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_sync_whose_peer_drops_fails_at_once_without_redialing() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let (proxy, scanner) = proxied(&env).await?;
    let (_dir, mut wallet) = new_wallet()?;

    proxy.on_command("getcfheaders", Mode::Cut);
    let started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(20), wallet.sync_all(&scanner)).await;
    let took = started.elapsed();
    // Dials that come later than the sync's end count too.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let accepted = proxy.accepted();
    // Within the response timeout: a node that missed the cut would fail only after it.
    ensure!(
        matches!(result, Ok(Err(_))) && took < PEER_RESPONSE_TIMEOUT,
        "the sync {} after {took:?}, with {accepted} dials",
        outcome(&result)
    );
    ensure!(accepted == 1, "{accepted} dials, not one");

    proxy.reset();
    wallet
        .sync_all(&scanner)
        .await
        .context("the sync once the peer is back")?;
    ensure_at(&wallet, 101)?;
    no_relayed_connections(&proxy).await?;
    no_inbound_peers(&env).await
}

/// With two named peers, a sync whose peer drops goes on with the other one and succeeds, so a
/// restore that names two peers does not start its scan over at a single drop.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_sync_whose_peer_drops_goes_on_with_its_other_peer() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let peer = env
        .p2p_socket_addr()
        .context("the node listens for peers")?;
    let proxies = [
        Proxy::start(peer.into()).await?,
        Proxy::start(peer.into()).await?,
    ];
    // Time to see which peer the node dialed before it asks for filter headers.
    for proxy in &proxies {
        proxy.delay("headers", Duration::from_secs(2));
    }
    let scanner = CBFScanner::from_hostnames(&[proxies[0].peer(), proxies[1].peer()])?;
    let (_dir, mut wallet) = new_wallet()?;

    let cut_the_first = async {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(first) = proxies.iter().position(|proxy| proxy.open() > 0) {
                proxies[first].on_command("getcfheaders", Mode::Cut);
                return Ok(first);
            }
            ensure!(Instant::now() < deadline, "the node dialed neither peer");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let (result, first) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(60), wallet.sync_all(&scanner)),
        cut_the_first
    );
    let first = first?;
    ensure!(
        matches!(result, Ok(Ok(()))),
        "the sync {}",
        outcome(&result)
    );
    ensure!(
        !proxies[first].trigger_pending(),
        "the first peer was not asked for filter headers"
    );
    ensure_at(&wallet, 101)?;
    let dials = proxies.each_ref().map(Proxy::accepted);
    ensure!(dials == [1, 1], "{dials:?} dials, not one per peer");
    for proxy in &proxies {
        no_relayed_connections(proxy).await?;
    }
    no_inbound_peers(&env).await
}

/// A node ends its connection to a peer once it has lasted the node's maximum connection time,
/// and with only the named peers, which `bip157` does not dial twice, the sync then fails: with
/// `bip157`'s default of two hours a restore's scan would end after two hours per named peer.
/// With a limit of 2 s, a sync whose peer takes 4 s to send the filter headers loses its only
/// peer and fails without a second dial; with [`chain::MAX_PEER_CONNECTION_TIME`], the same
/// sync completes.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_sync_outlasting_the_maximum_connection_time_loses_its_peer() -> Result<()> {
    const ANSWER_DELAY: Duration = Duration::from_secs(4);
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let (proxy, scanner) = proxied(&env).await?;
    let (_dir, mut wallet) = new_wallet()?;
    proxy.delay("cfheaders", ANSWER_DELAY);

    let limited = CBFScanner::from_hostnames(&[proxy.peer()])?
        .with_max_connection_time(Duration::from_secs(2));
    let result = tokio::time::timeout(Duration::from_secs(30), wallet.sync_all(&limited)).await;
    ensure!(
        matches!(result, Ok(Err(_))),
        "the sync with a limit of 2 s {}",
        outcome(&result)
    );
    ensure!(proxy.accepted() == 1, "{} dials, not one", proxy.accepted());
    no_relayed_connections(&proxy).await?;

    let result = tokio::time::timeout(Duration::from_secs(60), wallet.sync_all(&scanner)).await;
    ensure!(
        matches!(result, Ok(Ok(()))),
        "the sync without a limit {}",
        outcome(&result)
    );
    ensure_at(&wallet, 101)?;
    no_relayed_connections(&proxy).await?;
    no_inbound_peers(&env).await
}

/// T3 (b): the peer stops answering in the middle of a sync, with the connection open. The sync
/// fails once the peer has not answered within the node's response timeout, instead of hanging
/// with the wallet lock held, and leaves no connection behind; the next sync succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_sync_whose_peer_stops_answering_fails_and_the_next_one_succeeds() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let (proxy, scanner) = proxied(&env).await?;
    let (_dir, mut wallet) = new_wallet()?;

    proxy.on_command("getcfheaders", Mode::Frozen);
    let started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(45), wallet.sync_all(&scanner)).await;
    ensure!(
        matches!(result, Ok(Err(_))) && started.elapsed() < Duration::from_secs(30),
        "the sync {} after {:?}",
        outcome(&result),
        started.elapsed()
    );
    // Thawed, the proxy forwards what it held and sees the node's side closed.
    proxy.reset();
    no_relayed_connections(&proxy).await?;

    wallet
        .sync_all(&scanner)
        .await
        .context("the sync once the peer answers again")?;
    ensure_at(&wallet, 101)?;
    no_relayed_connections(&proxy).await?;
    no_inbound_peers(&env).await
}

/// T3 (b), the wallet: a sync whose peer stopped answering holds the wallet only to copy what its
/// scan reads and to apply what it found, not during the scan, so a call that needs the wallet, as
/// the chain driver's tick and trade calls do, does not wait for the stalled scan. The scan still
/// ends at its stall timeout: the next sync dials the peer again before `bip157`'s response
/// timeout could have ended it, and once the peer answers again a sync finds a payment mined
/// while it was frozen. Before the scan ran without the wallet, the call waited for the stall.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_takes_the_wallet_during_a_stalled_scan_which_ends_at_its_stall_timeout()
-> Result<()> {
    const STALL: Duration = Duration::from_secs(3);
    const POLL_PERIOD: Duration = Duration::from_millis(200);
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let (proxy, scanner) = proxied(&env).await?;
    let dir = tempfile::tempdir()?;
    let service = Arc::new(
        BMPWalletServiceImpl::new(dir.path(), Network::Regtest)
            .with_chain_data_source(scanner.with_stall_timeout(STALL))
            .with_poll_period(POLL_PERIOD),
    );
    service.open_or_create_wallet("Regtest-Passw0rd").await?;
    let sync = Arc::clone(&service).spawn_connection();
    let deadline = Instant::now() + Duration::from_secs(60);
    while !service.is_ready() {
        ensure!(Instant::now() < deadline, "the first sync did not end");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let address = service.unused_address().await?.address;

    // A payment in a new block, so that the next sync asks for its filter header and the proxy
    // freezes, the connection open, and holds every new one until it is reset.
    proxy.on_command("getcfheaders", Mode::Frozen);
    let amount = Amount::from_sat(100_000);
    env.fund_address(&address, amount)?;
    env.mine_block()?;
    while proxy.trigger_pending() {
        ensure!(
            Instant::now() < deadline,
            "no sync asked for the new filter header"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let frozen = proxy.fired_at().context("the proxy froze")?;
    let dials = proxy.accepted();
    let asked = Instant::now();
    service.full_balance().await?;
    let waited = asked.elapsed();
    // From the frozen request, not from the end of the polling above, which may lag it under
    // load: the stall timeout counts from about that moment.
    let since_frozen = frozen.elapsed();
    eprintln!(
        "a wallet call waited {waited:?} during a scan whose peer stopped answering \
         {since_frozen:?} before"
    );
    ensure!(
        since_frozen < STALL,
        "the call returned {since_frozen:?} after the peer froze, when a scan with a stall \
         timeout of {STALL:?} may have ended"
    );
    ensure!(
        waited < Duration::from_secs(1),
        "the call waited {waited:?} for a scan whose peer stopped answering"
    );

    while proxy.accepted() == dials {
        ensure!(Instant::now() < deadline, "no sync dialed after the stall");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let redialed = frozen.elapsed();
    eprintln!("the next sync dialed {redialed:?} after the peer froze");
    // Below the response timeout, which would end the scan if the stall timeout did not, with the
    // half second of `bip157`'s peer loop, plus the wait for the next poll.
    let ended_by_the_stall =
        PEER_RESPONSE_TIMEOUT.saturating_sub(Duration::from_millis(500)) + POLL_PERIOD;
    ensure!(
        redialed >= STALL && redialed < ended_by_the_stall,
        "the next sync dialed {redialed:?} after the peer froze, for a scan with a stall timeout \
         of {STALL:?}"
    );

    proxy.reset();
    while service.full_balance().await?.confirmed != amount {
        ensure!(
            Instant::now() < deadline,
            "no sync found the payment once the peer answered again"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    sync.abort();
    no_relayed_connections(&proxy).await?;
    no_inbound_peers(&env).await
}

/// T4: a peer that takes 7 s to send the filter headers, longer than `bip157`'s default
/// response timeout of 5 s, still serves the sync.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_sync_rides_out_a_peer_that_answers_slowly() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let (proxy, scanner) = proxied(&env).await?;
    let (_dir, mut wallet) = new_wallet()?;

    proxy.delay("cfheaders", Duration::from_secs(7));
    let result = tokio::time::timeout(Duration::from_secs(60), wallet.sync_all(&scanner)).await;
    ensure!(
        matches!(result, Ok(Ok(()))),
        "the sync {}",
        outcome(&result)
    );
    ensure_at(&wallet, 101)?;
    no_relayed_connections(&proxy).await?;
    no_inbound_peers(&env).await
}

/// T3 (b), the stall bound: a peer that stops answering is noticed by the sync's own stall
/// timeout, here 3 s, before `bip157`'s response timeout, and the node is shut down then too.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_sync_without_progress_fails_at_its_stall_timeout() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let (proxy, scanner) = proxied(&env).await?;
    let scanner = scanner.with_stall_timeout(Duration::from_secs(3));
    let (_dir, mut wallet) = new_wallet()?;

    proxy.on_command("getcfheaders", Mode::Frozen);
    let started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(30), wallet.sync_all(&scanner)).await;
    let stalled = matches!(
        &result,
        Ok(Err(WalletErrorKind::ChainDataSource(
            ChainDataSourceError::Scanner(SyncError::Stalled(_))
        )))
    );
    // The error tells the stall from the response timeout, so the time bound is loose: it only
    // catches a sync that hung far past both.
    ensure!(
        stalled && started.elapsed() < Duration::from_secs(12),
        "the sync {} after {:?}",
        outcome(&result),
        started.elapsed()
    );
    proxy.reset();
    no_relayed_connections(&proxy).await?;
    no_inbound_peers(&env).await
}

/// T4: a sync started right after a burst of blocks, while Bitcoin Core's filter index may still
/// lag its tip and leave a filter request unanswered. It succeeds, or fails within the response
/// timeout and the next sync succeeds; it never hangs. It does not show that the race is handled:
/// no sync failed in the dev container, so the race was not met there. The deterministic stand-in
/// for a peer that leaves a request unanswered is
/// `a_wallet_sync_whose_peer_stops_answering_fails_and_the_next_one_succeeds`.
#[tokio::test(flavor = "multi_thread")]
async fn a_wallet_sync_right_after_a_burst_of_blocks_never_hangs() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let scanner = scanner(&env)?;
    let (_dir, mut wallet) = new_wallet()?;
    wallet.sync_all(&scanner).await?;
    let rpc = env.bitcoin_core_rpc_client()?;
    let address = env.new_address()?;
    let mut failed = 0;
    for round in 1..=5 {
        // Straight through RPC: `TestEnv::mine_blocks` would wait for the filter index.
        rpc.generate_to_address(10, &address)?;
        let started = Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(45), wallet.sync_all(&scanner)).await;
        match result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                failed += 1;
                ensure!(
                    started.elapsed() < Duration::from_secs(30),
                    "round {round}: the sync failed after {:?}: {e}",
                    started.elapsed()
                );
                wallet
                    .sync_all(&scanner)
                    .await
                    .with_context(|| format!("round {round}: the sync after a failed one"))?;
            }
            Err(_) => anyhow::bail!("round {round}: the sync did not end"),
        }
        let tip = u32::try_from(rpc.get_block_count()?)?;
        ensure_at(&wallet, tip).with_context(|| format!("round {round}"))?;
        no_inbound_peers(&env).await?;
    }
    eprintln!("{failed} of 5 syncs right after a burst failed and were retried");
    Ok(())
}

/// Waits until `chain` reports `hash` as its tip.
async fn engine_synced_to(chain: &CbfChain, hash: BlockHash, within: Duration) -> Result<()> {
    let deadline = Instant::now() + within;
    loop {
        if chain.tip().await.is_ok_and(|tip| tip.hash == hash) {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "the engine's node did not sync to {hash} within {within:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// T3 (a): the chain engine's node needs both of its peers. When one is cut, the node stops, and
/// so does its connection to the other peer: before H2 that connection stayed open and its task
/// spun, one more at each restart. While the peer is cut the node is started again at most once
/// per pause, and once the peer is back it syncs a new block.
#[tokio::test(flavor = "multi_thread")]
async fn the_engine_node_stops_cleanly_when_a_peer_drops_and_comes_back_with_it() -> Result<()> {
    let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
    let mut env = TestEnv::node_only()?;
    env.mine_blocks(101)?;
    let peer = env
        .p2p_socket_addr()
        .context("the node listens for peers")?;
    let (cut, kept) = (
        Proxy::start(peer.into()).await?,
        Proxy::start(peer.into()).await?,
    );
    let peers = CBFScanner::from_hostnames(&[cut.peer(), kept.peer()])?.peers;
    let mut config = CbfConfig::new(Network::Regtest, peers);
    config.required_peers = 2;
    let chain = CbfChain::new(config)?;
    engine_synced_to(&chain, env.best_block_hash()?, Duration::from_secs(60)).await?;
    ensure!(
        cut.open() == 1 && kept.open() == 1,
        "{} and {} connections relayed, not one each",
        cut.open(),
        kept.open()
    );

    cut.set(Mode::Cut);
    no_relayed_connections(&kept)
        .await
        .context("the stopped node's connection to the peer it kept")?;
    let dials = cut.accepted();
    // Each call may start the node again, at most once per pause, and each start dials the cut
    // peer once.
    let watched = Instant::now();
    while watched.elapsed() < RESTART_PAUSE + Duration::from_secs(2) {
        let _ = chain.tip().await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let window = watched.elapsed();
    let starts = usize::try_from(window.as_millis() / RESTART_PAUSE.as_millis())? + 1;
    let redials = cut.accepted() - dials;
    ensure!(
        redials <= starts,
        "{redials} dials in {window:?} while the peer was cut, more than {starts} starts"
    );
    no_relayed_connections(&kept).await?;

    cut.set(Mode::Open);
    let hash = env.mine_block()?;
    engine_synced_to(&chain, hash, Duration::from_secs(40)).await?;
    Ok(())
}
