//! Bitcoin regtest environment using electrsd with automatic executable downloads

use std::net::SocketAddrV4;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, Result};
use bdk_bitcoind_rpc::bitcoincore_rpc;
use bdk_bitcoind_rpc::bitcoincore_rpc::{Auth, RpcApi as _};
use bdk_electrum::BdkElectrumClient;
use bdk_electrum::bdk_core::bitcoin::{KnownHrp, XOnlyPublicKey};
use bdk_electrum::electrum_client::Error;
use bdk_wallet::bitcoin::address::NetworkChecked;
use bdk_wallet::bitcoin::key::Secp256k1;
use bdk_wallet::bitcoin::secp256k1::All;
use bdk_wallet::bitcoin::{Address, Amount, BlockHash, Network, Transaction, Txid};
use bdk_wallet::chain::spk_client::{FullScanRequest, FullScanResponse};
use bdk_wallet::{PersistedWallet, Update, Wallet, serde_json};
use bmp_tracing::tracing;
use chain::{ChainApi, ChainApiError, ChainScanner, FullScanError};
use electrsd::corepc_node::Node;
use electrsd::electrum_client::{Client, ElectrumApi};
use electrsd::{ElectrsD, corepc_node};
use hmac::{Hmac, Mac as _};
use rand::{Rng as _, RngCore as _};
use secp::Scalar;
use sha2::Sha256;
use tempfile::TempDir;
use tokio::net::TcpListener;
use typed_arena::Arena;
use wallet::chain_data_source::{ChainDataSource, ScanSource};
use wallet::error::ChainDataSourceError;
use wallet::persisted::BMPWalletPersister;

/// Bitcoin regtest environment manager
pub struct TestEnv {
    /// Declared, and so dropped, before the node it reads from.
    electrs: Option<Electrs>,
    bitcoind: Node,
    timeout: Duration,
    delay: Duration,
    ctx: Secp256k1<All>,
    explorer_process: Option<std::process::Child>,
    container_name: Option<String>,
    explorer_port: Option<u16>,
    bitcoin_rpc_pwd: String,
    rpc_open_to_containers: bool,
    _guard: Option<MutexGuard<'static, ()>>,
    /// Append-only arena of every `TempDir` we've handed out a `&Path` to.
    ///
    /// `typed_arena::Arena` lets us insert through `&self` (interior mutability) and
    /// guarantees that prior items never move when we allocate more — so `&Path`s borrowed
    /// from earlier `TempDir`s stay valid for the lifetime of the `TestEnv`. The arena is
    /// dropped with `TestEnv`, which triggers each `TempDir`'s cleanup-on-drop.
    dirs: Arena<TempDir>,
}

/// An electrs process and this environment's client of it.
struct Electrs {
    /// With a read timeout, unlike `ElectrsD::client`: a request that a server never answers
    /// fails instead of blocking the test for good.
    client: BdkElectrumClient<Client>,
    electrsd: ElectrsD,
}

/// How long a call to electrs may wait for its answer.
const ELECTRUM_TIMEOUT_SECS: u8 = 60;

/// Configuration parameters.
#[derive(Debug, Clone)]
pub struct Config<'a> {
    /// [`bitcoind::Conf`]
    pub bitcoind: corepc_node::Conf<'a>,
    /// [`electrsd::Conf`]
    pub electrsd: electrsd::Conf<'a>,
    pub timeout: Duration,
    pub delay: Duration,
    pub runmultithreaded: bool,
    pub password: Option<String>,
    /// Whether to start electrs. A test that only talks to the node runs without it, which it
    /// must if it moves the node's tip back to a block electrs has indexed (`invalidateblock`):
    /// electrs (esplora a33e97e1) panics on such a tip (`new_index/schema.rs:293`), and so does
    /// every later wait for it.
    pub electrs: bool,
    /// Whether the node's RPC listens on every interface for any address, as
    /// [`TestEnv::start_explorer_in_container`] needs; set by
    /// [`Config::with_rpc_open_to_containers`]. Otherwise it listens on localhost only.
    pub rpc_open_to_containers: bool,
}

impl Config<'_> {
    /// Opens the node's RPC to every interface and address, so that a container, such as
    /// the explorer's, reaches it through podman's network. Only for a debugging session: any
    /// host that can reach this one can then try the RPC credentials, so the environment refuses
    /// to start with a [`Config::password`] given, which may be known, and takes a random one.
    #[must_use]
    pub fn with_rpc_open_to_containers(mut self) -> Self {
        self.bitcoind
            .args
            .extend(["-rpcbind=0.0.0.0", "-rpcallowip=0.0.0.0/0"]);
        self.rpc_open_to_containers = true;
        self
    }
}

impl Default for Config<'_> {
    fn default() -> Self {
        Self {
            bitcoind: {
                let mut conf = corepc_node::Conf::default();
                // The RPC listens on localhost only, Bitcoin Core's default without -rpcbind;
                // P2P is bound to 127.0.0.1 by corepc_node.
                conf.args.push("-listen=1");
                conf.args.push("-blockfilterindex=1");
                conf.args.push("-peerblockfilters=1");
                conf.args.push("-txindex=1");
                conf
            },
            electrsd: {
                let mut conf = electrsd::Conf::default();
                conf.http_enabled = true;
                conf.args.push("--cors");
                conf.args.push("*");
                // conf.view_stderr = true;
                conf
            },
            // The waits end as soon as their condition holds, so this bounds only a failure.
            timeout: Duration::from_secs(60),
            delay: Duration::from_millis(200),
            password: None,
            electrs: true,
            rpc_open_to_containers: false,
            runmultithreaded: runs_multithreaded(),
        }
    }
}

/// Whether `TEST_MULTITHREADED` lets several environments run at once
/// ([`Config::runmultithreaded`]).
fn runs_multithreaded() -> bool {
    "true"
        == std::env::var("TEST_MULTITHREADED")
            .unwrap_or_default()
            .trim()
            .to_lowercase()
}

const NETWORK: Network = Network::Regtest;

/// Builder for `TestEnv` configuration with optional data directory support
#[derive(Debug, Clone, Default)]
pub struct TestEnvBuilder {
    config: Config<'static>,
    data_dir: Option<std::path::PathBuf>,
}

impl TestEnvBuilder {
    pub fn new(password: Option<String>) -> Self {
        Self {
            config: Config {
                password,
                ..Config::default()
            },
            data_dir: Option::default(),
        }
    }

    /// Set a persistent data directory for bitcoind and electrs data
    ///
    /// If not set, a temporary directory will be used (auto-deleted on exit).
    /// If set, the directory will be created if it doesn't exist and persist across runs.
    #[must_use]
    pub fn with_data_dir(mut self, path: Option<std::path::PathBuf>) -> Self {
        self.data_dir = path;
        self
    }

    /// Build the `TestEnv` with the configured settings
    pub fn build(mut self) -> Result<TestEnv> {
        if let Some(data_dir) = &self.data_dir {
            // Create the data directory if it doesn't exist
            std::fs::create_dir_all(data_dir).map_err(|e| {
                anyhow::anyhow!(
                    "Failed to create data directory {}: {}",
                    data_dir.display(),
                    e
                )
            })?;

            // Wire the persistent directory into bitcoind and electrs. Both back-ends treat a
            // `staticdir` as a persistent work directory (reused across runs), whereas the
            // default `tmpdir`/`None` behaviour creates a throwaway temp dir. They must not share
            // the same directory, so each gets its own sub-directory under `data_dir`.
            //
            // Note: `staticdir` and `tmpdir` are mutually exclusive in both `corepc_node::Conf`
            // and `electrsd::Conf`, so we leave `tmpdir` as its default `None`.
            self.config.bitcoind.staticdir = Some(data_dir.join("bitcoind"));
            self.config.electrsd.staticdir = Some(data_dir.join("electrsd"));
        }
        TestEnv::new_with_conf(self.config)
    }
}

// Type alias for Hmac-Sha256
type HmacSha256 = Hmac<Sha256>;

/// Generates a Bitcoin Core rpcauth string.
///
/// - `username`: The RPC username.
/// - `password`: The password (if None, a random one is generated).
///
/// Returns a tuple of (`rpcauth_string`, `password`).
pub fn generate_rpcauth(username: &str, password: Option<&str>) -> (String, String) {
    // Generate or use provided password
    let pw = if let Some(p) = password {
        p.to_owned()
    } else {
        // Generate a random 32-char alphanumeric password
        let mut rng = rand::rng();
        (0..32)
            .map(|_| {
                let chars = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
                chars[rng.random_range(0..chars.len())] as char
            })
            .collect()
    };

    // Generate a random 16-byte salt
    let mut salt_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut salt_bytes);
    let salt_hex = hex::encode(salt_bytes);

    // Compute HMAC-SHA256(salt, password)
    let mut mac =
        HmacSha256::new_from_slice(salt_hex.as_bytes()).expect("HMAC can take key of any size");
    mac.update(pw.as_bytes());
    let hash_bytes = mac.finalize().into_bytes();
    let hash_hex = hex::encode(hash_bytes);

    // Build the rpcauth string
    let rpcauth = format!("rpcauth={username}:{salt_hex}${hash_hex}");

    (rpcauth, pw)
}

pub fn validate_rpcauth(rpcauth_line: &str, username: &str, password: &str) -> bool {
    let line = rpcauth_line
        .trim()
        .strip_prefix("rpcauth=")
        .unwrap_or(rpcauth_line.trim());

    // Expected format: <user>:<salt_hex>$<hmac_hex>
    let Some((user_part, rest)) = line.split_once(':') else {
        return false;
    };
    if user_part != username {
        return false;
    }
    let Some((salt_hex, hmac_hex_expected)) = rest.split_once('$') else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(salt_hex.as_bytes()) else {
        return false;
    };
    mac.update(password.as_bytes());
    let hmac_hex_actual = hex::encode(mac.finalize().into_bytes());

    // Constant-time compare would be ideal; for most local tooling this is OK,
    // but you can use `subtle` crate if you want constant-time equality.
    hmac_hex_actual.eq_ignore_ascii_case(hmac_hex_expected)
}

static TESTENV_LOCK: Mutex<()> = Mutex::new(());

/// The bound of the start of a node and its electrs, which takes seconds; past it, a
/// [`procs::Watchdog`] ends the process.
const START_BOUND: Duration = Duration::from_secs(300);
/// How long a start waits for the start lock of [`start_lock`], held by one start at a time.
const START_LOCK_WAIT: Duration = Duration::from_secs(300);
/// The least bound of the wait for electrs to serve the tip at a start, whatever
/// [`Config::timeout`].
const START_WAIT: Duration = Duration::from_secs(60);

/// Holds the start of a node and its electrs against the starts of other processes on this
/// machine: their ports are picked free and released before they bind them, so a start
/// in another test binary between the pick and the bind could take one. This narrows that race,
/// not the one with other programs. The file is in `XDG_RUNTIME_DIR`, which is this user's,
/// where one is set, so that a file of another user's in the shared temp dir neither holds nor
/// skips the lock. The wait is bounded by [`START_LOCK_WAIT`]: a start that holds it longer has
/// hung (its own watchdog ends it at [`START_BOUND`]) or the holder is stopped. Without the file,
/// as when it cannot be created, the start goes on unheld, with a warning.
fn start_lock() -> Result<Option<std::fs::File>> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .unwrap_or_else(std::env::temp_dir);
    let path = dir.join("testenv-start.lock");
    let unheld = |error: &dyn std::fmt::Display| {
        tracing::warn!(path = %path.display(), %error, "Starting without the start lock.");
        Ok(None)
    };
    let file = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        Ok(file) => file,
        Err(e) => return unheld(&e),
    };
    let start = std::time::Instant::now();
    let mut told = false;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(std::fs::TryLockError::WouldBlock) => {
                anyhow::ensure!(
                    start.elapsed() < START_LOCK_WAIT,
                    "another start held {} for {START_LOCK_WAIT:?}: it hangs, or its process is stopped",
                    path.display()
                );
                // A slow start of another binary shows here, not only as a slow test.
                if !told && start.elapsed() > Duration::from_secs(5) {
                    told = true;
                    tracing::info!(path = %path.display(), "Waiting for another start to end.");
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(std::fs::TryLockError::Error(e)) => return unheld(&e),
        }
    }
}

impl TestEnv {
    /// Create a new test environment with automatic executable downloads
    pub fn new() -> Result<Self> {
        Self::new_with_conf(Config::default())
    }

    /// Creates a fresh temp directory owned by this `TestEnv` and returns its `&Path`.
    ///
    /// The returned reference borrows from `&self`, so it stays valid for as long as the
    /// `TestEnv` lives — even after subsequent calls (the arena never moves prior items)
    /// and even across `&mut self` calls (the borrow ends at the call boundary if you use
    /// it inline). Each call returns a *different* directory.
    pub fn new_temp_path(&self) -> &Path {
        let tmp = TempDir::new().unwrap();
        self.dirs.alloc(tmp).path()
    }

    /// A test environment with the node only, no electrs ([`Config::electrs`]).
    pub fn node_only() -> Result<Self> {
        Self::new_with_conf(Config {
            electrs: false,
            ..Config::default()
        })
    }

    /// Create a new test environment with ZMQ enabled on bitcoind.
    ///
    /// The ZMQ socket addresses are available via
    /// [`zmq_pub_raw_tx_socket`](Self::zmq_pub_raw_tx_socket) and
    /// [`zmq_pub_raw_block_socket`](Self::zmq_pub_raw_block_socket).
    pub fn enable_zmq() -> Result<Self> {
        let mut config = Config::default();
        config.bitcoind.enable_zmq = true;
        Self::new_with_conf(config)
    }

    /// ZMQ socket for raw transaction notifications (set when created via
    /// [`enable_zmq`](Self::enable_zmq)).
    pub fn zmq_pub_raw_tx_socket(&self) -> Option<String> {
        self.bitcoind
            .params
            .zmq_pub_raw_tx_socket
            .map(|socket| format!("tcp://{socket}"))
    }

    /// ZMQ socket for raw block notifications (set when created via
    /// [`enable_zmq`](Self::enable_zmq)).
    pub const fn zmq_pub_raw_block_socket(&self) -> Option<SocketAddrV4> {
        self.bitcoind.params.zmq_pub_raw_block_socket
    }

    /// create environment with automatic downloads
    pub fn new_with_conf(config: Config) -> Result<Self> {
        anyhow::ensure!(
            !(config.rpc_open_to_containers && config.password.is_some()),
            "an RPC open to containers takes a random password, not Config::password"
        );
        let guard = if config.runmultithreaded {
            None
        } else {
            // can recover because unit type won't corrupt
            Some(TESTENV_LOCK.lock().unwrap_or_else(PoisonError::into_inner))
        };
        let _start_lock = start_lock()?;
        let watchdog = procs::Watchdog::start("the testenv start", START_BOUND);
        watchdog.stage("bitcoind");
        // Try to start bitcoind (from environment or downloads)
        tracing::info!("Starting bitcoind...");
        // rpcauth for each bitcoind and save the pwd
        let (rpc_auth, bitcoin_rpc_pwd) = generate_rpcauth("bitcoin", config.password.as_deref());

        let auth_config = format!("-{rpc_auth}");
        let mut bitcoin_config = config.bitcoind;
        bitcoin_config.p2p = corepc_node::P2P::Yes;
        bitcoin_config.args.push(&*auth_config);

        let bitcoind = if let Ok(path) = std::env::var("BITCOIND_EXEC") {
            tracing::info!("Using custom bitcoind executable: {path}");
            Node::with_conf(&path, &bitcoin_config)?
        } else {
            tracing::info!(
                "BITCOIND_EXEC not set! Falling back to downloaded version at {}",
                corepc_node::downloaded_exe_path()?
            );
            Node::from_downloaded_with_conf(&bitcoin_config)?
        };

        // initialize global tracing subscriber, defaulting to `info`.
        bmp_tracing::init("info");

        let electrs = if config.electrs {
            watchdog.stage("electrs");
            Some(Electrs::start(&bitcoind, &config.electrsd)?)
        } else {
            None
        };
        let test_env = Self {
            electrs,
            bitcoind,
            timeout: config.timeout,
            delay: config.delay,
            ctx: Secp256k1::new(),
            explorer_process: None,
            container_name: None,
            explorer_port: None,
            bitcoin_rpc_pwd,
            rpc_open_to_containers: config.rpc_open_to_containers,
            _guard: guard,
            dirs: Arena::new(),
        };
        if test_env.electrs.is_some() {
            watchdog.stage("electrs serving the node's tip");
            // The ports of electrs are picked free and released before it binds them, so a
            // process of another test may take one first. Then electrs fails to bind, or this
            // client reaches the other process: either way it never serves this node's tip.
            // Bounded apart from the waits of a test, which may be short.
            test_env
                .wait_for_block_within(test_env.timeout.max(START_WAIT))
                .context("electrs never served this node's tip: was a port taken?")?;
        }
        tracing::info!("Bitcoin regtest environment ready!");
        Ok(test_env)
    }

    /// The electrs of this environment. Panics for one built without it ([`Config::electrs`]).
    const fn electrs(&self) -> &Electrs {
        self.electrs
            .as_ref()
            .expect("this TestEnv runs no electrs (Config::electrs)")
    }

    /// Broadcasts `tx` through electrs, or through the node without it, and waits until both
    /// know it.
    pub fn broadcast(&mut self, tx: &Transaction) -> Result<Txid> {
        let txid = match &self.electrs {
            Some(electrs) => electrs.client.transaction_broadcast(tx)?,
            None => self.bitcoin_core_rpc_client()?.send_raw_transaction(tx)?,
        };
        self.wait_for_tx(txid)?;
        Ok(txid)
    }

    pub fn new_client(&self) -> Result<BdkElectrumClient<Client>> {
        electrum_client(&self.electrs().electrsd.electrum_url)
    }

    /// Create a new [`Testchain`] backed by a fresh electrum client connected to this environment.
    ///
    /// Each call returns an independent owned handle (with its own Electrum connection and
    /// transaction cache), suitable for `Box<dyn ChainApi>` consumers that want one handle per
    /// simulated peer. For ergonomic single-instance use, `&TestEnv` itself implements
    /// [`ChainApi`] and [`ChainScanner`].
    pub fn new_testchain(&self) -> Result<Testchain> {
        Ok(Testchain::new(self.new_client()?))
    }

    /// Starts the explorer's container for debugging. It reaches the node's RPC through podman's
    /// network, so the environment must come from [`Config::with_rpc_open_to_containers`].
    pub fn start_explorer_in_container(&mut self) -> Result<()> {
        anyhow::ensure!(
            self.rpc_open_to_containers,
            "the explorer needs the node's RPC open to containers: Config::with_rpc_open_to_containers"
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let browser_port = listener.local_addr()?.port();
        let container_name = format!("btc-explorer-{browser_port}");
        let child = self
            .explorer_container(&container_name, browser_port)?
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .context("Failed to spawn rpc_proxy")?;

        self.explorer_process = Some(child);
        self.container_name = Some(container_name);
        self.explorer_port = Some(browser_port);

        // Drop the listener to free the port for the container
        drop(listener);

        tracing::info!(
            "Starting explorer in container, access it at http://127.0.0.1:{browser_port}/blocks"
        );
        tracing::info!("you can check the container logs with: ");
        tracing::info!(
            "podman logs -f --timestamps {}",
            self.container_name.as_ref().unwrap()
        );
        Ok(())
    }

    /// The podman command of [`Self::start_explorer_in_container`].
    fn explorer_container(
        &self,
        container_name: &str,
        browser_port: u16,
    ) -> Result<std::process::Command> {
        let bitcoind_rpc_port = self.bitcoin_rpc_port();
        let electrum_port = self
            .electrs
            .as_ref()
            .context("the explorer needs electrs (Config::electrs)")?
            .electrsd
            .electrum_url
            .split(':')
            .next_back()
            .context("Failed to parse electrum port")?;
        Ok(explorer_command(
            container_name,
            browser_port,
            bitcoind_rpc_port,
            electrum_port,
            &self.bitcoin_rpc_pwd,
        ))
    }

    pub fn debug_tx(&self, txid: Txid) {
        if let Some(port) = self.explorer_port {
            tracing::info!("explorer tx: http://127.0.0.1:{port}/tx/{txid}");
        }
    }

    pub const fn bitcoin_rpc_port(&self) -> u16 {
        self.bitcoind.params.rpc_socket.port()
    }

    /// Get the Bitcoin RPC password
    pub fn bitcoin_rpc_password(&self) -> &str {
        &self.bitcoin_rpc_pwd
    }

    /// Get the electrum client for blockchain operations
    pub fn electrum_client(&self) -> &impl ElectrumApi {
        &self.electrs().client.inner
    }

    pub const fn bitcoind_client(&self) -> &corepc_node::Client {
        &self.bitcoind.client
    }

    pub fn bitcoin_core_rpc_client(&self) -> bitcoincore_rpc::Result<bitcoincore_rpc::Client> {
        let url = &self.bitcoind.rpc_url();
        let auth: Auth = Auth::CookieFile(self.bitcoind.params.cookie_file.clone());
        bitcoincore_rpc::Client::new(url, auth)
    }

    /// Get the electrum URL
    pub fn electrum_url(&self) -> String {
        self.electrs()
            .electrsd
            .electrum_url
            .replace("0.0.0.0", "127.0.0.1")
    }

    pub const fn bdk_electrum_client(&self) -> &BdkElectrumClient<Client> {
        &self.electrs().client
    }

    /// Get the Esplora REST URL
    pub fn esplora_url(&self) -> Option<String> {
        self.electrs()
            .electrsd
            .esplora_url
            .as_ref()
            .map(|url| url.replace("0.0.0.0", "127.0.0.1"))
    }

    /// Mines `count` blocks with bitcoind and waits until electrs, if any, has them all.
    pub fn mine_blocks(&mut self, count: usize) -> Result<Vec<BlockHash>> {
        let block_hashes = self
            .bitcoind
            .client
            .generate_to_address(count, &self.new_address()?)?;
        self.wait_for_block()?;
        block_hashes
            .0
            .into_iter()
            .map(|hash_str| hash_str.parse::<BlockHash>().map_err(anyhow::Error::msg))
            .collect()
    }

    /// Mine a single block
    pub fn mine_block(&mut self) -> Result<BlockHash> {
        let hashes = self.mine_blocks(1)?;
        Ok(hashes[0])
    }

    pub fn fund_from_prv_key(&mut self, key: &Scalar, amount: Amount) -> Result<Txid> {
        let xonly_pubkey = key.base_point_mul().serialize_xonly();
        let pbk = XOnlyPublicKey::from_slice(&xonly_pubkey)?;
        let address = Address::p2tr(&self.ctx, pbk, None, KnownHrp::Regtest);
        self.fund_address(&address, amount)
    }

    /// Fund an address using bitcoind RPC
    pub fn fund_address(
        &mut self,
        address: &Address<NetworkChecked>,
        amount: Amount,
    ) -> Result<Txid> {
        // First ensure we have some coins by mining blocks if needed
        let balance = self.bitcoind.client.get_balance()?.balance()?;

        if balance < amount {
            // Mine 101 blocks (standard for regtest to make coins spendable)
            // The wallet calls below wait for the wallet to have these blocks.
            self.bitcoind
                .client
                .generate_to_address(101, &self.new_address()?)?;
            self.wait_for_filter_index()?;
        }

        // Send money to the address
        let txid = self
            .bitcoind
            .client
            .send_to_address(address, amount)?
            .txid()?;
        Ok(txid)
    }

    /// Create a new address for testing using bitcoind RPC
    pub fn new_address(&self) -> Result<Address<NetworkChecked>> {
        Ok(self
            .bitcoind
            .client
            .get_new_address(None, None)?
            .address()?
            .require_network(NETWORK)?)
    }

    /// Waits until the node's basic block filter index and electrs, if any, have the node's
    /// best block. Not a wait for a header notification: one that came before the wait, or none
    /// at all for a block electrs indexed before it, would end it too early or never.
    pub fn wait_for_block(&self) -> Result<()> {
        self.wait_for_block_within(self.timeout)
    }

    /// Waits until the node's basic block filter index has the node's best block, at once on a
    /// node without that index. Bitcoin Core builds the index behind its tip, and v29 reads as
    /// leaving a filter request for a block the index lacks unanswered (from a summary of
    /// `ProcessGetCFHeaders`, not seen in a run), so a compact block filter node started before
    /// the index caught up could lose its peer.
    pub fn wait_for_filter_index(&self) -> Result<()> {
        self.wait_for_filter_index_within(self.timeout)
    }

    fn wait_for_filter_index_within(&self, timeout: Duration) -> Result<()> {
        const INDEX: &str = "basic block filter index";
        let rpc = self.bitcoin_core_rpc_client()?;
        let best = rpc.get_block_count()?;
        let start = std::time::Instant::now();
        loop {
            let info: serde_json::Value = rpc.call("getindexinfo", &[INDEX.into()])?;
            let Some(index) = info.get(INDEX) else {
                return Ok(());
            };
            let height = index["best_block_height"].as_u64().unwrap_or(0);
            if index["synced"] == true && height >= best {
                return Ok(());
            }
            anyhow::ensure!(
                start.elapsed() < timeout,
                "the node's filter index is at {height}, not at its tip {best}, after {timeout:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The number of peers connected to the node that it did not dial itself, such as the
    /// compact block filter nodes of a test.
    pub fn inbound_peer_count(&self) -> Result<usize> {
        let peers = self.bitcoin_core_rpc_client()?.get_peer_info()?;
        Ok(peers.iter().filter(|peer| peer.inbound).count())
    }

    fn wait_for_block_within(&self, timeout: Duration) -> Result<()> {
        self.wait_for_filter_index_within(timeout)?;
        let Some(electrs) = &self.electrs else {
            return Ok(());
        };
        let best = self.best_block_hash()?;
        let start = std::time::Instant::now();
        loop {
            electrs.electrsd.trigger()?;
            let tip = electrs.client.inner.block_headers_subscribe()?;
            while electrs.client.inner.block_headers_pop()?.is_some() {}
            if tip.header.block_hash() == best {
                return Ok(());
            }
            anyhow::ensure!(
                start.elapsed() < timeout,
                "electrs is at {} (height {}), not at the node's tip {best}, after {timeout:?}",
                tip.header.block_hash(),
                tip.height,
            );
            std::thread::sleep(self.delay);
        }
    }

    /// Waits until the node and electrs, if any, know `txid`, in their mempool or in a block.
    /// A failure names the last error of either, which tells a tx not known yet from a node or an
    /// electrs that does not answer.
    pub fn wait_for_tx(&self, txid: Txid) -> Result<()> {
        let start = std::time::Instant::now();
        let rpc = self.bitcoin_core_rpc_client()?;
        let mut last_error = String::from("none");
        loop {
            self.trigger_sync()?;
            let node_seen = match rpc.get_raw_transaction(&txid, None) {
                Ok(_) => true,
                Err(e) => {
                    last_error = format!("the node: {e}");
                    false
                }
            };
            let electrs_seen = match &self.electrs {
                None => true,
                Some(electrs) => match electrs.client.inner.transaction_get(&txid) {
                    Ok(_) => true,
                    Err(e) => {
                        last_error = format!("electrs: {e}");
                        false
                    }
                },
            };
            if node_seen && electrs_seen {
                return Ok(());
            }
            anyhow::ensure!(
                start.elapsed() < self.timeout,
                "tx {txid} not seen after {:?}: by the node {node_seen}, by electrs {electrs_seen}; last error from {last_error}",
                self.timeout
            );
            std::thread::sleep(self.delay);
        }
    }

    /// Get the current block count from bitcoind
    pub fn block_count(&self) -> Result<u64> {
        let count = self.bitcoind.client.get_block_count()?.0;
        Ok(count)
    }

    /// Get the best block hash from bitcoind
    pub fn best_block_hash(&self) -> Result<BlockHash> {
        let hash = self.bitcoind.client.get_best_block_hash()?.block_hash()?;
        Ok(hash)
    }

    /// Get the genesis block hash from bitcoind
    pub fn genesis_hash(&self) -> Result<BlockHash> {
        let hash = self.bitcoind.client.get_block_hash(0)?.block_hash()?;
        Ok(hash)
    }

    /// Trigger electrs sync
    pub fn trigger_sync(&self) -> Result<()> {
        match &self.electrs {
            Some(electrs) => electrs.electrsd.trigger(),
            None => Ok(()),
        }
    }

    /// The working directory of electrs.
    pub fn workdir(&self) -> std::path::PathBuf {
        self.electrs().electrsd.workdir()
    }

    /// Get the running bitcoind socket address
    pub const fn p2p_socket_addr(&self) -> Option<SocketAddrV4> {
        self.bitcoind.params.p2p_socket
    }

    /// Reorganises the chain onto `count` empty blocks built on `fork_point`, which must be more
    /// than the blocks above it, and returns their hashes. The node switches to them in one step,
    /// so the txs of the blocks it leaves go back to its mempool while its tip never moves back
    /// to a block that electrs has indexed (see [`Config::electrs`]), as `invalidateblock` does.
    pub fn reorg_onto_empty_blocks(
        &mut self,
        fork_point: BlockHash,
        count: usize,
    ) -> Result<Vec<BlockHash>> {
        use bdk_wallet::bitcoin::blockdata::block::{Block, Header, Version as BlockVersion};
        use bdk_wallet::bitcoin::opcodes::OP_0;
        use bdk_wallet::bitcoin::script::Builder;
        use bdk_wallet::bitcoin::{
            OutPoint, Sequence, TxIn, TxMerkleNode, TxOut, Witness, absolute, consensus,
            transaction,
        };

        let rpc = self.bitcoin_core_rpc_client()?;
        let info = rpc.get_block_header_info(&fork_point)?;
        let mut parent = rpc.get_block_header(&fork_point)?;
        // Each block's time is above the median time past of the chain it extends.
        let start_time = parent.time.max(
            info.median_time
                .map_or(0, |t| u32::try_from(t).unwrap_or(u32::MAX)),
        );
        let script_pubkey = self.new_address()?.script_pubkey();
        let mut hashes = Vec::with_capacity(count);
        for (height, time) in (info.height + 1..).zip(start_time + 1..).take(count) {
            // BIP 34: the coinbase starts with its height. As in Bitcoin Core's miner, an OP_0
            // after it, as a height up to 16 is one opcode and a coinbase script needs two bytes.
            let coinbase = Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: Builder::new()
                        .push_int(i64::try_from(height)?)
                        .push_opcode(OP_0)
                        .into_script(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::ZERO,
                    script_pubkey: script_pubkey.clone(),
                }],
            };
            let mut header = Header {
                version: BlockVersion::from_consensus(0x2000_0000),
                prev_blockhash: parent.block_hash(),
                merkle_root: TxMerkleNode::from_raw_hash(coinbase.compute_txid().to_raw_hash()),
                time,
                bits: parent.bits,
                nonce: 0,
            };
            while header.validate_pow(header.target()).is_err() {
                header.nonce += 1;
            }
            let block = Block {
                header,
                txdata: vec![coinbase],
            };
            let hex = consensus::encode::serialize_hex(&block);
            let result: serde_json::Value = rpc.call("submitblock", &[hex.into()])?;
            // "inconclusive": valid, but not (yet) on the best chain.
            anyhow::ensure!(
                result.is_null() || result == "inconclusive",
                "submitblock refused block {height} of the branch: {result}"
            );
            hashes.push(header.block_hash());
            parent = header;
        }
        let best = self.best_block_hash()?;
        anyhow::ensure!(
            hashes.last() == Some(&best),
            "the node stayed on {best}: the branch must have more blocks than it replaces"
        );
        self.wait_for_block()?;
        Ok(hashes)
    }

    /// Returns a `TcpListener` bound to an available port (port 0 lets OS assign).
    /// This avoids race conditions by keeping the port bound until used.
    pub async fn get_bound_port() -> Result<(u16, TcpListener)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr().unwrap().port();
        Ok((port, listener))
    }
}

// Note: `TestEnv` itself cannot implement `ChainApi` because it holds a non-`Send`
// `MutexGuard` (used to serialize tests by default), but `ChainApi: Send + Sync`. Callers
// that need an owned `Box<dyn ChainApi>` use [`TestEnv::new_testchain`], which returns a
// `Testchain` handle with its own electrum client. `ChainScanner`, which has no thread-safety
// bound, is implemented directly for ergonomic test use (e.g. `wallet.sync_all(&env)`).
impl ChainScanner for TestEnv {
    fn populate_tx_cache(&self, txs: impl IntoIterator<Item = impl Into<Arc<Transaction>>>) {
        self.electrs().client.populate_tx_cache(txs);
    }

    fn full_scan<K: Ord + Clone>(
        &self,
        request: impl Into<FullScanRequest<K>>,
        stop_gap: usize,
        batch_size: usize,
        fetch_prev_txouts: bool,
    ) -> std::result::Result<FullScanResponse<K>, FullScanError> {
        self.electrs()
            .client
            .full_scan(request, stop_gap, batch_size, fetch_prev_txouts)
            .map_err(FullScanError::backend)
    }
}

impl Electrs {
    fn start(bitcoind: &Node, conf: &electrsd::Conf) -> Result<Self> {
        let exe = if let Ok(path) = std::env::var("ELECTRS_EXEC") {
            tracing::info!("Using custom electrs executable: {path}");
            path
        } else {
            let path = electrsd::downloaded_exe_path()
                .context("no electrs: set ELECTRS_EXEC or enable an electrsd download feature")?;
            tracing::info!("Using downloaded electrs: {path}");
            path
        };
        tracing::info!("Starting electrsd...");
        let electrsd =
            ElectrsD::with_conf(exe, bitcoind, conf).context("Starting electrsd failed")?;
        let client = electrum_client(&electrsd.electrum_url)?;
        Ok(Self { client, electrsd })
    }
}

/// A client of the electrs at `url` whose calls time out ([`ELECTRUM_TIMEOUT_SECS`]).
fn electrum_client(url: &str) -> Result<BdkElectrumClient<Client>> {
    let config = bdk_electrum::electrum_client::ConfigBuilder::new()
        .timeout(Some(ELECTRUM_TIMEOUT_SECS))
        .build();
    Ok(BdkElectrumClient::new(Client::from_config(url, config)?))
}

/// Owned Electrum-backed [`ChainApi`] / [`ChainScanner`] handle.
///
/// Each instance owns its own [`BdkElectrumClient`] (and therefore its own connection and
/// transaction cache). Construct via [`TestEnv::new_testchain`] to get a handle connected to
/// this environment's Electrum endpoint.
pub struct Testchain {
    client: BdkElectrumClient<Client>,
}

impl Testchain {
    pub const fn new(client: BdkElectrumClient<Client>) -> Self {
        Self { client }
    }
}

impl ChainApi for Testchain {
    fn transaction_broadcast(&self, tx: &Transaction) -> std::result::Result<Txid, ChainApiError> {
        broadcast_via(&self.client, tx)
    }
}

impl ChainScanner for Testchain {
    fn populate_tx_cache(&self, txs: impl IntoIterator<Item = impl Into<Arc<Transaction>>>) {
        self.client.populate_tx_cache(txs);
    }

    fn full_scan<K: Ord + Clone>(
        &self,
        request: impl Into<FullScanRequest<K>>,
        stop_gap: usize,
        batch_size: usize,
        fetch_prev_txouts: bool,
    ) -> std::result::Result<FullScanResponse<K>, FullScanError> {
        self.client
            .full_scan(request, stop_gap, batch_size, fetch_prev_txouts)
            .map_err(FullScanError::backend)
    }
}

/// Full-scan parameters of [`Testchain`], the values the live Electrum-backed implementation
/// used.
const ELECTRUM_STOP_GAP: usize = 10;
const ELECTRUM_BATCH_SIZE: usize = 16;

/// `ChainDataSource` implementation for the Electrum-backed [`testenv::Testchain`] handle.
///
/// `Testchain` lives in the `testenv` crate alongside `TestEnv`; this impl ties it into the
/// wallet's sync routine.
impl ChainDataSource for Testchain {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the ChainDataSource trait requires an async method"
    )]
    async fn sync(
        &self,
        persister: Vec<&mut PersistedWallet<impl BMPWalletPersister>>,
    ) -> std::result::Result<(), ChainDataSourceError> {
        for wallet in persister {
            let update = self.scan_one(wallet)?;
            wallet.apply_update(update)?;
        }
        Ok(())
    }
}

impl Testchain {
    /// A full scan of `wallet`, not applied.
    fn scan_one(&self, wallet: &Wallet) -> std::result::Result<Update, ChainDataSourceError> {
        let tx_nodes = wallet.tx_graph().full_txs().map(|tx_node| tx_node.tx);
        self.populate_tx_cache(tx_nodes);
        let request = wallet.start_full_scan();
        Ok(self
            .full_scan(request, ELECTRUM_STOP_GAP, ELECTRUM_BATCH_SIZE, false)?
            .into())
    }
}

/// The same full scans over the copies of a split sync, each update applied to its copy and
/// returned.
impl ScanSource for Testchain {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the ScanSource trait requires an async method"
    )]
    async fn scan(
        &self,
        wallets: Vec<&mut Wallet>,
    ) -> (
        Vec<Vec<Update>>,
        std::result::Result<(), ChainDataSourceError>,
    ) {
        let count = wallets.len();
        let mut applied = Vec::with_capacity(count);
        for wallet in wallets {
            let scanned = self.scan_one(wallet).and_then(|update| {
                wallet.apply_update(update.clone())?;
                Ok(update)
            });
            match scanned {
                Ok(update) => applied.push(vec![update]),
                Err(e) => {
                    // A result per wallet, so that the failure, not a short result, is reported.
                    applied.resize_with(count, Vec::new);
                    return (applied, Err(e));
                }
            }
        }
        (applied, Ok(()))
    }
}

/// Shared `ChainApi::transaction_broadcast` body — swallows the idempotent
/// "Transaction outputs already in utxo set" Electrum error (forwarded bitcoin RPC error -27) and
/// returns the computed txid.
fn broadcast_via(
    client: &BdkElectrumClient<Client>,
    tx: &Transaction,
) -> std::result::Result<Txid, ChainApiError> {
    match client.transaction_broadcast(tx) {
        Ok(txid) => Ok(txid),
        Err(Error::Protocol(serde_json::Value::String(e))) if e.starts_with(
            "sendrawtransaction RPC error: {\"code\":-27,") => {
            Ok(tx.compute_txid())
        }
        Err(e) => Err(ChainApiError::backend(e)),
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        if let Some(name) = self.container_name.take() {
            tracing::info!("Stopping explorer container {name}...");
            let output = std::process::Command::new("podman")
                .args(["stop", &name])
                .output();
            tracing::info!("explorer container returned {output:?}...");
        }

        // The container was stopped above; its `podman run` client is killed (SIGKILL) and
        // reaped.
        if let Some(mut child) = self.explorer_process.take() {
            tracing::info!("Shutting down explorer process...");
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The processes a test starts, read from `/proc`, to show that a test leaves none behind. With no
/// `/proc` (macOS), it finds none.
pub mod procs {
    use std::io::Write as _;
    use std::process::Command;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use anyhow::{Context as _, Result, ensure};

    /// Set for the run of a test in a process of its own by [`probe_pids`].
    pub const PROBE_ENV: &str = "TESTENV_PANIC_PROBE";
    const PROBE_LINE: &str = "PROBE_PIDS";

    /// The pids of the processes whose parent is `parent`.
    pub fn child_pids(parent: u32) -> Vec<u32> {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return vec![];
        };
        entries
            .flatten()
            .filter_map(|entry| {
                let pid: u32 = entry.file_name().to_str()?.parse().ok()?;
                let stat = std::fs::read_to_string(entry.path().join("stat")).ok()?;
                (parent_pid(&stat)? == parent).then_some(pid)
            })
            .collect()
    }

    /// The parent pid of a `/proc/<pid>/stat` line.
    pub fn parent_pid(stat: &str) -> Option<u32> {
        stat_field(stat, 1)?.parse().ok()
    }

    /// Field `n` after the command name, which is in parentheses and may hold any character.
    fn stat_field(stat: &str, n: usize) -> Option<&str> {
        stat.rsplit_once(')')?.1.split_whitespace().nth(n)
    }

    /// Whether `pid` runs: it exists and is not a zombie, which holds no resources but its pid.
    pub fn runs(pid: u32) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| stat_field(&stat, 0).map(|state| state != "Z"))
            .unwrap_or(false)
    }

    /// In the test process that [`probe_pids`] started: prints the pids it is to check.
    pub fn report_probe_pids(pids: &[u32]) {
        let pids: Vec<String> = pids.iter().map(u32::to_string).collect();
        println!("\n{PROBE_LINE} {}", pids.join(" "));
    }

    /// Runs the test `name` of this test binary alone in a process of its own, with
    /// [`PROBE_ENV`] set, in which the test is to [`report_probe_pids`] and panic. Once that
    /// process ended, fails if any of the pids still runs within `grace`, and returns them.
    pub fn probe_pids(name: &str, grace: Duration) -> Result<Vec<u32>> {
        let output = Command::new(std::env::current_exe()?)
            .args([name, "--exact", "--nocapture", "--test-threads", "1"])
            .env(PROBE_ENV, "1")
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        ensure!(
            !output.status.success() && stderr.contains("panicked"),
            "the probe did not panic: {stdout}{stderr}"
        );
        let pids: Vec<u32> = stdout
            .lines()
            .find_map(|line| Some(line.split_once(PROBE_LINE)?.1))
            .with_context(|| format!("the probe printed no pids: {stdout}{stderr}"))?
            .split_whitespace()
            .map(str::parse)
            .collect::<Result<_, _>>()?;
        let start = Instant::now();
        while pids.iter().any(|&pid| runs(pid)) && start.elapsed() < grace {
            std::thread::sleep(Duration::from_millis(100));
        }
        let left: Vec<u32> = pids.iter().copied().filter(|&pid| runs(pid)).collect();
        ensure!(
            left.is_empty(),
            "processes left after a panicking test: {left:?}"
        );
        Ok(pids)
    }

    /// Each thread of this process with the kernel function it waits in (`/proc/self/task`), the
    /// evidence of a hang that an exit would lose.
    pub fn thread_waits() -> String {
        let Ok(tasks) = std::fs::read_dir("/proc/self/task") else {
            return "no /proc/self/task".to_owned();
        };
        let mut lines: Vec<String> = tasks
            .flatten()
            .map(|task| {
                let read =
                    |file| std::fs::read_to_string(task.path().join(file)).unwrap_or_default();
                format!(
                    "thread {} {}: waits in {}",
                    task.file_name().to_string_lossy(),
                    read("comm").trim(),
                    read("wchan").trim()
                )
            })
            .collect();
        lines.sort();
        lines.join("\n")
    }

    /// Kills the children of this process, which would outlive its exit with their ports and
    /// data directories, as no `Drop` runs then. The shell's `kill`, as the standard library
    /// kills only the children it holds a handle of.
    pub fn kill_children() {
        let pids: Vec<String> = child_pids(std::process::id())
            .iter()
            .map(u32::to_string)
            .collect();
        if !pids.is_empty() {
            let _ = Command::new("sh")
                .arg("-c")
                .arg(format!("kill -KILL {}", pids.join(" ")))
                .status();
        }
    }

    /// The full name of the running test, which the harness gives its thread.
    pub fn this_test() -> Result<String> {
        std::thread::current()
            .name()
            .map(str::to_owned)
            .context("a test thread has its test's name")
    }

    /// Ends this process when what it bounds outlives its bound. A thread blocked on a
    /// lock or in an unbounded call is not preempted, not even by a tokio timeout, and such a
    /// hang held a gate's build slot until the gate's timeout, naming no test. It prints the name
    /// of the thread that armed it (a test's), what it bounds, the stage reached and each
    /// thread's kernel wait, and kills this process's children, which no `Drop` stops then (exit
    /// 124). Dropping it ends the bound and its thread.
    pub struct Watchdog {
        stage: Arc<Mutex<Option<&'static str>>>,
        running: Option<mpsc::Sender<()>>,
        thread: Option<JoinHandle<()>>,
        /// Dropped after the thread ended.
        _turn: Option<MutexGuard<'static, ()>>,
    }

    impl Watchdog {
        /// Bounds `what` by `bound` from now on.
        #[must_use]
        pub fn start(what: &'static str, bound: Duration) -> Self {
            Self::armed(what, bound, None)
        }

        /// Bounds the test that runs on this thread by `bound`, its drops included when it holds
        /// the watchdog first. The bound starts once the test has its turn: the node tests of a
        /// binary run one at a time anyway, as a [`super::TestEnv`] holds a process-wide lock for
        /// its life unless `TEST_MULTITHREADED` is set, so a bound that counted the queue would
        /// end a healthy run of a binary with many tests on a machine with many cores. The
        /// shutdown of the runtime that `#[tokio::test]` builds, after the test returned, is
        /// outside the bound.
        #[must_use]
        pub fn for_test(bound: Duration) -> Self {
            static TURN: Mutex<()> = Mutex::new(());
            let turn = (!super::runs_multithreaded())
                .then(|| TURN.lock().unwrap_or_else(PoisonError::into_inner));
            Self::armed("the test", bound, turn)
        }

        fn armed(
            what: &'static str,
            bound: Duration,
            turn: Option<MutexGuard<'static, ()>>,
        ) -> Self {
            let name = std::thread::current().name().unwrap_or("a test").to_owned();
            let stage = Arc::new(Mutex::new(None));
            let reached = Arc::clone(&stage);
            let (running, ended) = mpsc::channel::<()>();
            let thread = std::thread::spawn(move || {
                if ended.recv_timeout(bound) == Err(RecvTimeoutError::Timeout) {
                    let at = reached
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .map_or_else(String::new, |stage| format!(", at {stage}"));
                    // Past the harness's output capture, which the exit would lose.
                    let mut stderr = std::io::stderr().lock();
                    let _ = writeln!(
                        stderr,
                        "{name}: {what} did not end within {bound:?}{at}: stopping the process"
                    );
                    let _ = writeln!(stderr, "{}", thread_waits());
                    kill_children();
                    std::process::exit(124);
                }
            });
            Self {
                stage,
                running: Some(running),
                thread: Some(thread),
                _turn: turn,
            }
        }

        /// Names the stage that the message gives if the bound passes.
        pub fn stage(&self, stage: &'static str) {
            *self.stage.lock().unwrap_or_else(PoisonError::into_inner) = Some(stage);
        }
    }

    impl Drop for Watchdog {
        fn drop(&mut self) {
            drop(self.running.take());
            if let Some(thread) = self.thread.take() {
                // It returns at once for the closed channel, or never, as it ends the process.
                let _ = thread.join();
            }
        }
    }
}

/// The podman command of [`TestEnv::start_explorer_in_container`], for a node whose RPC listens on
/// `bitcoind_rpc_port` with `password` and an electrs on `electrum_port`.
fn explorer_command(
    container_name: &str,
    browser_port: u16,
    bitcoind_rpc_port: u16,
    electrum_port: &str,
    password: &str,
) -> std::process::Command {
    let mut container = std::process::Command::new("podman");
    #[rustfmt::skip]
    container.args(["run", "--rm",
        "--name", container_name,
        // On this host only: the explorer shows the node and passes calls to its RPC.
        "-p", &format!("127.0.0.1:{browser_port}:3002"),
        "--add-host=host.containers.internal:host-gateway",
        "-e", "BTCEXP_BITCOIND_HOST=host.containers.internal",
        "-e", "BTCEXP_HOST=0.0.0.0",
        "-e", &format!("BTCEXP_BITCOIND_PORT={bitcoind_rpc_port}"),
        "-e", "BTCEXP_BITCOIND_USER=bitcoin",
        // Taken from podman's environment, so the password is in no command line.
        "-e", "BTCEXP_BITCOIND_PASS",
        "-e", "BTCEXP_ADDRESS_API=electrum",
        "-e", &format!("BTCEXP_ELECTRUM_SERVERS=tcp://host.containers.internal:{electrum_port}"),
        "docker.io/getumbrel/btc-rpc-explorer:v3.5.1",
    ]);

    container.env("BTCEXP_BITCOIND_PASS", password);
    container
}

#[cfg(test)]
mod tests {
    use bmp_tracing::tracing;

    use super::*;

    /// The bound of a test that starts an environment ([`procs::Watchdog::for_test`]).
    const TEST_BOUND: Duration = Duration::from_secs(600);

    #[cfg(target_os = "linux")]
    #[test]
    fn a_panicking_test_leaves_no_bitcoind_or_electrs() -> Result<()> {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        if std::env::var_os(procs::PROBE_ENV).is_some() {
            let _env = TestEnv::new()?;
            procs::report_probe_pids(&procs::child_pids(std::process::id()));
            panic!("the probe panics with its TestEnv alive");
        }
        let pids = procs::probe_pids(&procs::this_test()?, Duration::from_secs(10))?;
        assert_eq!(pids.len(), 2, "bitcoind and electrs: {pids:?}");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_start_that_outlives_its_bound_ends_the_process_with_its_stage() -> Result<()> {
        let start = |bound| procs::Watchdog::start("the testenv start", bound);
        if std::env::var_os(procs::PROBE_ENV).is_some() {
            let watchdog = start(Duration::from_millis(200));
            watchdog.stage("electrs");
            std::thread::sleep(Duration::from_secs(30));
            return Ok(());
        }
        // A start that ends in time ends its watchdog: the drop returns once its thread ended
        // without firing, as firing would end this process.
        drop(start(Duration::from_secs(60)));
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                &procs::this_test()?,
                "--exact",
                "--nocapture",
                "--test-threads",
                "1",
            ])
            .env(procs::PROBE_ENV, "1")
            .output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(124), "{stderr}");
        assert!(
            stderr.contains("the testenv start did not end within 200ms, at electrs: stopping"),
            "{stderr}"
        );
        assert!(stderr.contains("waits in"), "{stderr}");
        Ok(())
    }

    #[test]
    fn the_node_rpc_is_open_to_other_hosts_only_on_request() {
        // Without -rpcbind, Bitcoin Core binds its RPC on localhost only.
        let open = |config: &Config<'_>| {
            config
                .bitcoind
                .args
                .iter()
                .filter(|arg| arg.starts_with("-rpcbind") || arg.starts_with("-rpcallowip"))
                .count()
        };
        let default = Config::default();
        assert_eq!((open(&default), default.rpc_open_to_containers), (0, false));
        let explorer = Config::default().with_rpc_open_to_containers();
        assert_eq!(
            (open(&explorer), explorer.rpc_open_to_containers),
            (2, true)
        );
    }

    #[test]
    fn a_given_password_is_refused_for_an_rpc_open_to_containers() {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        // The open RPC listens for any host, so its password must not be one others know.
        let config = Config {
            password: Some("bitcoin".to_owned()),
            ..Config::default()
        }
        .with_rpc_open_to_containers();
        let Err(error) = TestEnv::new_with_conf(config) else {
            panic!("started with a known password on an open RPC");
        };
        assert!(error.to_string().contains("random password"), "{error}");
    }

    #[test]
    fn the_explorer_needs_the_rpc_open_to_containers() -> Result<()> {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        let mut env = TestEnv::node_only()?;
        let error = env
            .start_explorer_in_container()
            .expect_err("a localhost-only RPC");
        assert!(
            error.to_string().contains("with_rpc_open_to_containers"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn the_explorer_without_electrs_is_an_error() -> Result<()> {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        let config = Config {
            electrs: false,
            ..Config::default()
        };
        let env = TestEnv::new_with_conf(config.with_rpc_open_to_containers())?;
        let Err(error) = env.explorer_container("btc-explorer-test", 1) else {
            panic!("an explorer with no electrs to ask");
        };
        assert!(error.to_string().contains("needs electrs"), "{error}");
        Ok(())
    }

    #[test]
    fn the_explorers_command_line_holds_no_rpc_password() -> Result<()> {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        let env = TestEnv::new()?;
        let container = env.explorer_container("btc-explorer-test", 1)?;
        let password = env.bitcoin_rpc_password();
        assert!(
            container
                .get_args()
                .all(|arg| !arg.to_string_lossy().contains(password)),
            "the password is in an argument"
        );
        assert!(
            container
                .get_envs()
                .any(|(key, value)| key == "BTCEXP_BITCOIND_PASS"
                    && value == Some(std::ffi::OsStr::new(password)))
        );
        Ok(())
    }

    /// The calls that start a node in a test binary of the workspace.
    const NODE_STARTS: [&str; 5] = [
        "TestEnv::new(",
        "TestEnv::new_with_conf(",
        "TestEnv::node_only(",
        "TestEnv::enable_zmq(",
        "TestEnvBuilder::new(",
    ];

    /// A node test that hangs holds its binary and the gate's slot to the outer timeout, with no
    /// test named, unless a watchdog bounds it. Every test function of the workspace, in a test
    /// binary or in a crate's own tests, that starts a node itself arms a `_watchdog` before its
    /// first node start; an ignored one is not run. A test that starts its node through a helper is
    /// not seen by that rule, so a test binary that starts a node anywhere must also hold a
    /// watchdog somewhere.
    #[test]
    fn every_node_test_runs_under_the_watchdog() -> Result<()> {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .context("the workspace")?;
        let mut sources = vec![];
        for crate_dir in std::fs::read_dir(workspace)? {
            let crate_dir = crate_dir?.path();
            for dir in ["src", "tests"] {
                rust_files(&crate_dir.join(dir), &mut sources)?;
            }
        }
        let starts_node = |code: &str| NODE_STARTS.iter().any(|call| code.contains(call));
        let mut unbounded = vec![];
        for path in &sources {
            let source = std::fs::read_to_string(path)?;
            let name = path.strip_prefix(workspace)?.display().to_string();
            let is_test_binary = path
                .strip_prefix(workspace)?
                .components()
                .nth(1)
                .is_some_and(|dir| dir.as_os_str() == "tests");
            if is_test_binary && starts_node(&source) && !source.contains("Watchdog::for_test(") {
                unbounded.push(name.clone());
            }
            for (test, body) in test_functions(&source) {
                if !watchdog_before_node(body) {
                    unbounded.push(format!("{name}: {test}"));
                }
            }
        }
        unbounded.sort();
        assert!(unbounded.is_empty(), "no watchdog: {unbounded:?}");
        Ok(())
    }

    /// Whether `body` binds its watchdog before its first node start, if it has one. A watchdog
    /// bound later leaves the start unbounded, and one that is only named binds nothing.
    fn watchdog_before_node(body: &str) -> bool {
        let first_start = NODE_STARTS.iter().filter_map(|call| body.find(call)).min();
        first_start.is_none_or(|start| {
            body.find("let _watchdog = ")
                .is_some_and(|watchdog| watchdog < start)
        })
    }

    /// The `.rs` files under `dir`, if it exists, in every depth.
    fn rust_files(dir: &Path, files: &mut Vec<std::path::PathBuf>) -> Result<()> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Ok(());
        };
        for entry in entries {
            let path = entry?.path();
            if path.is_dir() {
                rust_files(&path, files)?;
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
        Ok(())
    }

    /// How an ignored test starts its attribute; split, so that the gate's count of ignored tests
    /// does not take this text for one.
    const IGNORE: &str = concat!("#", "[ignore");

    /// The name and the text, attributes to closing brace, of each test function in `source`
    /// that is not ignored. It relies on rustfmt's layout: the function ends at the first line
    /// that is a closing brace at the indentation of its attributes.
    fn test_functions(source: &str) -> Vec<(&str, &str)> {
        let lines = source.lines().collect::<Vec<_>>();
        let offset = |line: &str| line.as_ptr() as usize - source.as_ptr() as usize;
        let mut tests = vec![];
        let mut i = 0;
        while i < lines.len() {
            let trimmed = lines[i].trim_start();
            if !(trimmed.starts_with("#[test]") || trimmed.starts_with("#[tokio::test")) {
                i += 1;
                continue;
            }
            let indent = &lines[i][..lines[i].len() - trimmed.len()];
            let end = format!("{indent}}}");
            let Some(last) = (i..lines.len()).find(|&j| lines[j] == end) else {
                break;
            };
            let text = &source[offset(lines[i])..offset(lines[last]) + lines[last].len()];
            let ignored = lines[i..=last]
                .iter()
                .take_while(|line| !line.contains("fn "))
                .any(|line| line.trim_start().starts_with(IGNORE));
            let name = text
                .split("fn ")
                .nth(1)
                .and_then(|rest| rest.split('(').next())
                .unwrap_or("?");
            if !ignored {
                tests.push((name, text));
            }
            i = last + 1;
        }
        tests
    }

    /// The guard's reader finds each test with its own text, and leaves out an ignored one. The
    /// sample's node starts are put in at run time, so the commit gate does not take this test
    /// for a node test and skip it.
    #[test]
    fn the_watchdog_guard_reads_each_test_on_its_own() {
        let source = &"    #[test]\n    fn bounded() {\n        let _watchdog = arm();\n        \
                      START()?;\n    }\n\n    #[tokio::test]\n    async fn unbounded() {\n        \
                      START()?;\n    }\n\n    #[test]\n    IGNORE = \"manual\"]\n    \
                      fn manual() {\n        START()?;\n    }\n"
            .replace("IGNORE", IGNORE)
            .replace("START(", NODE_STARTS[0]);
        let tests = test_functions(source);
        let names = tests.iter().map(|(name, _)| *name).collect::<Vec<_>>();
        assert_eq!(names, ["bounded", "unbounded"]);
        assert!(watchdog_before_node(tests[0].1) && !watchdog_before_node(tests[1].1));
        assert!(tests[1].1.ends_with("new()?;\n    }"));
    }

    /// The guard wants the watchdog bound before the first node start. The sample's node starts
    /// are put in at run time, as above.
    #[test]
    fn the_watchdog_guard_wants_the_watchdog_before_the_node() {
        let start = format!("{})?;", NODE_STARTS[0]);
        let bound = "let _watchdog = arm();";
        for (body, bounded) in [
            (format!("{bound}\n{start}\n{start}"), true),
            (format!("{start}\n{bound}"), false),
            (format!("let _ = {start}\n{bound}\n{start}"), false),
            (format!("let _watchdog_note = 1;\n{start}"), false),
            (start.clone(), false),
            ("let x = 1;".to_owned(), true),
        ] {
            assert_eq!(watchdog_before_node(&body), bounded, "{body}");
        }
    }

    /// The explorer gives a view of the node and its RPC, so only this host may reach it.
    #[test]
    fn the_explorer_is_published_on_localhost_only() -> Result<()> {
        let container = explorer_command("btc-explorer-test", 1, 18443, "50001", "secret");
        let args = container
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let published = args
            .iter()
            .skip_while(|arg| *arg != "-p")
            .nth(1)
            .context("no published port")?;
        assert_eq!(published, "127.0.0.1:1:3002");
        Ok(())
    }

    #[test]
    fn test_basic_creation() -> Result<()> {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        let env = TestEnv::new()?;

        // Basic checks
        assert!(env.block_count().is_ok());
        assert!(env.genesis_hash().is_ok());
        assert_ne!(env.electrum_url(), "");

        Ok(())
    }

    #[test]
    fn test_core_rpc() -> Result<()> {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        let env = TestEnv::new()?;
        let rpc = env.bitcoin_core_rpc_client()?;
        // check if the connection works
        rpc.ping()?;
        assert_eq!(rpc.get_block_count()?, 1);

        Ok(())
    }

    #[test]
    fn test_mining() -> Result<()> {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        let mut env = TestEnv::new()?;
        let initial_count = env.block_count()?;

        env.mine_block()?;

        let new_count = env.block_count()?;
        assert_eq!(new_count, initial_count + 1);

        Ok(())
    }

    #[test]
    fn test_address_operations() -> Result<()> {
        use electrsd::corepc_node::vtype::TransactionCategory;
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);

        let mut env = TestEnv::new()?;

        // Create new address
        let address = env.new_address()?;
        tracing::info!("Created address: {address}");

        // Address is already verified to be on regtest network when created via new_address()

        // Get initial balance
        let initial_balance = env.bitcoind.client.get_balance()?;
        tracing::info!("Initial balance: {initial_balance:?} BTC");

        // Fund address with 1000 satoshis
        let amount = Amount::from_sat(1000);
        let txid = env.fund_address(&address, amount)?;
        tracing::info!("Funded address with txid: {txid}");

        // Verify the transaction was created
        assert_ne!(
            txid.to_string(),
            "0000000000000000000000000000000000000000000000000000000000000000"
        );

        // Mine a block to confirm the transaction
        env.mine_block()?;

        // Wait for electrum to sync
        env.trigger_sync()?;

        // Wait for the transaction to appear in electrum
        env.wait_for_tx(txid)?;
        tracing::info!("Transaction confirmed in electrum");

        // Verify we can get the transaction from bitcoind
        let tx = env.bitcoind.client.get_transaction(txid)?;

        // Extract the received amount from transaction details
        let receive_amount = tx
            .details
            .iter()
            .find(|detail| detail.category == TransactionCategory::Receive)
            .map(|detail| Amount::from_btc(detail.amount).unwrap())
            .unwrap();

        assert_eq!(receive_amount, amount);
        tracing::info!("Transaction amount verified: {receive_amount}");

        Ok(())
    }

    #[test]
    fn test_persistent_data_dir() -> Result<()> {
        // Number of blocks beyond the initial height we mine in the first run.
        const MINED: usize = 5;
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);

        // A persistent `data_dir` should make bitcoind's chain state survive a full
        // shut-down/restart cycle, in contrast to the default throwaway temp dirs.
        let data_root = TempDir::new()?;
        let data_dir = data_root.path().to_path_buf();
        let bitcoind_dir = data_dir.join("bitcoind");
        let electrsd_dir = data_dir.join("electrsd");

        let persisted_height = {
            let mut env = TestEnvBuilder::new(None)
                .with_data_dir(Some(data_dir.clone()))
                .build()?;

            // The configured sub-directories must actually be the ones in use.
            assert!(
                bitcoind_dir.is_dir(),
                "bitcoind data dir should exist: {}",
                bitcoind_dir.display()
            );
            assert!(
                electrsd_dir.is_dir(),
                "electrs data dir should exist: {}",
                electrsd_dir.display()
            );
            // bitcoind writes its regtest data (incl. the cookie) under its sub-directory.
            assert!(
                bitcoind_dir.join("regtest").is_dir(),
                "bitcoind should populate its regtest dir: {}",
                bitcoind_dir.join("regtest").display()
            );
            // electrs reports the persistent dir we asked for as its workdir.
            assert_eq!(
                env.workdir(),
                electrsd_dir,
                "electrs workdir should be the persistent dir"
            );

            let initial_height = env.block_count()?;
            env.mine_blocks(MINED)?;
            let height = env.block_count()?;
            assert_eq!(height, initial_height + MINED as u64);
            tracing::info!("First run mined up to height {height}");

            height
            // `env` is dropped here, shutting down bitcoind and electrs.
        };

        // Re-create the environment against the same data dir. bitcoind should reload the
        // existing chain state rather than starting from a fresh genesis-only chain.
        let env2 = TestEnvBuilder::new(None)
            .with_data_dir(Some(data_dir.clone()))
            .build()?;
        let reloaded_height = env2.block_count()?;
        tracing::info!("Second run reloaded chain at height {reloaded_height}");

        assert_eq!(
            reloaded_height, persisted_height,
            "block height should persist across restarts when a data dir is set"
        );
        drop(env2);

        // Sanity check: a default (non-persistent) env is independent and starts fresh.
        let ephemeral = TestEnv::new()?;
        assert!(
            ephemeral.block_count()? < persisted_height,
            "a fresh ephemeral env should not see the persisted blocks"
        );

        Ok(())
    }

    #[test]
    #[ignore = "for debugging only"]
    fn test_container_ui_manual() -> Result<()> {
        let mut env = TestEnv::new_with_conf(Config::default().with_rpc_open_to_containers())?;
        env.start_explorer_in_container()?;
        env.mine_block()?;
        // put a breakpoint on the Ok statement so you inspect the blockchain before it is dropped
        Ok(())
    }

    #[test]
    fn test_enable_zmq() -> Result<()> {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        let mut env = TestEnv::enable_zmq()?;

        // Verify ZMQ sockets were assigned
        let tx_socket = env.zmq_pub_raw_tx_socket().expect("zmq rawtx socket");
        let block_socket = env.zmq_pub_raw_block_socket().expect("zmq rawblock socket");
        tracing::info!("ZMQ rawtx={tx_socket}, rawblock={block_socket}");

        // Verify the environment is fully functional with ZMQ enabled
        assert!(env.block_count().is_ok());
        env.mine_block()?;

        // Verify ZMQ is configured by querying bitcoind
        let rpc = env.bitcoin_core_rpc_client()?;
        let notifications: serde_json::Value = rpc.call("getzmqnotifications", &[])?;
        let types: Vec<&str> = notifications
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["type"].as_str().unwrap())
            .collect();
        assert!(types.contains(&"pubrawtx"));
        assert!(types.contains(&"pubrawblock"));

        Ok(())
    }

    #[test]
    fn wait_for_block_returns_for_a_block_electrs_indexed_before_the_wait() -> Result<()> {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        // A wait for a header notification after the block was indexed got none and
        // timed out; the wait is for electrs to serve the node's tip.
        let env = TestEnv::new()?;
        let address = env.new_address()?;
        env.bitcoind_client().generate_to_address(1, &address)?;
        let best = env.best_block_hash()?;
        let start = std::time::Instant::now();
        while env
            .electrum_client()
            .block_headers_subscribe()?
            .header
            .block_hash()
            != best
        {
            assert!(
                start.elapsed() < env.timeout,
                "electrs never indexed {best}"
            );
            env.trigger_sync()?;
            std::thread::sleep(env.delay);
        }
        env.wait_for_block()?;
        Ok(())
    }

    #[test]
    fn wait_for_tx_sees_a_tx_outside_the_nodes_default_wallet() -> Result<()> {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        // The wait required the tx in the node's wallet, so it timed out for any other
        // tx, which `broadcast` and `mine_blocks` hid.
        let mut env = TestEnv::new()?;
        env.mine_blocks(101)?;
        let other = env.bitcoind.create_wallet("other")?;
        let address = other
            .get_new_address(None, None)?
            .address()?
            .assume_checked();
        let funding = env.fund_address(&address, Amount::from_sat(100_000))?;
        env.mine_block()?;
        env.wait_for_tx(funding)?;
        let back = other
            .get_new_address(None, None)?
            .address()?
            .assume_checked();
        let txid = other
            .send_to_address(&back, Amount::from_sat(50_000))?
            .txid()?;
        env.wait_for_tx(txid)?;
        Ok(())
    }

    #[test]
    fn electrs_exits_when_the_tip_moves_back_to_a_block_it_indexed() -> Result<()> {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        // Why `Config::electrs` exists: electrs (esplora a33e97e1) panics on a tip it indexed
        // already (`new_index/schema.rs:293`), so a test that invalidates a block cannot use it.
        // It pins electrsd's electrs, not testenv: if it fails, electrs survives such a tip, and
        // this test goes with the node-only env's reason.
        let mut env = TestEnv::new()?;
        let block = env.mine_block()?;
        env.bitcoin_core_rpc_client()?.invalidate_block(&block)?;
        let start = std::time::Instant::now();
        while env.electrum_client().ping().is_ok() {
            assert!(start.elapsed() < env.timeout, "electrs still serves");
            let _ = env.trigger_sync();
            std::thread::sleep(env.delay);
        }
        Ok(())
    }

    #[test]
    fn a_reorg_onto_empty_blocks_returns_its_txs_to_the_mempool_and_electrs_follows() -> Result<()>
    {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        let mut env = TestEnv::new()?;
        let address = env.new_address()?;
        let txid = env.fund_address(&address, Amount::from_sat(100_000))?;
        let fork_point = env.best_block_hash()?;
        let mined = env.mine_block()?;
        let rpc = env.bitcoin_core_rpc_client()?;
        assert_eq!(
            rpc.get_raw_transaction_info(&txid, None)?.blockhash,
            Some(mined)
        );

        let branch = env.reorg_onto_empty_blocks(fork_point, 2)?;
        assert_eq!(env.best_block_hash()?, branch[1]);
        assert!(rpc.get_mempool_entry(&txid).is_ok(), "back in the mempool");
        let tip = env.electrum_client().block_headers_subscribe()?;
        assert_eq!(tip.header.block_hash(), branch[1], "electrs follows");
        env.mine_block()?;
        assert!(
            rpc.get_raw_transaction_info(&txid, None)?
                .blockhash
                .is_some()
        );
        Ok(())
    }

    #[test]
    fn a_node_only_env_mines_and_broadcasts_without_electrs() -> Result<()> {
        let _watchdog = procs::Watchdog::for_test(TEST_BOUND);
        let mut env = TestEnv::node_only()?;
        env.mine_blocks(101)?;
        let address = env.new_address()?;
        let txid = env.fund_address(&address, Amount::from_sat(100_000))?;
        let rpc = env.bitcoin_core_rpc_client()?;
        let tx = rpc.get_raw_transaction(&txid, None)?;
        assert_eq!(env.broadcast(&tx)?, txid, "a rebroadcast of a mempool tx");
        let block = env.mine_block()?;
        rpc.invalidate_block(&block)?;
        rpc.reconsider_block(&block)?;
        env.mine_block()?;
        Ok(())
    }

    #[test]
    fn test_rpcauth_validation() {
        let username = "bitcoin";
        let password = "bitcoin";
        let rpcauth_line = "rpcauth=bitcoin:81ad5d600eb1df69d27323dd1ef31162$7c4315f44d8eea5cb6764295c0233a5e0d51d5ea461e122f337bc6e8502f0d93";

        assert!(validate_rpcauth(rpcauth_line, username, password));

        // Test with wrong password
        assert!(!validate_rpcauth(rpcauth_line, username, "wrongpassword"));

        // Test with wrong username
        assert!(!validate_rpcauth(rpcauth_line, "wronguser", password));

        // Test generation and validation
        let (generated_auth, generated_pw) = generate_rpcauth("testuser", None);
        assert!(validate_rpcauth(&generated_auth, "testuser", &generated_pw));
    }
}
