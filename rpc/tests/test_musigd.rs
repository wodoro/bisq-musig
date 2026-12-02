//! The musigd binary as bisq2 launches it (ADR-0009 D2, D8): cookie, token, data directory lock,
//! owner watch and exit codes.

use std::fs;
use std::io::{Read as _, Write as _};
#[cfg(target_os = "linux")]
use std::net::{Ipv6Addr, SocketAddr};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rpc::auth::{BearerAuth, COOKIE_FILE, Cookie};
use rpc::error::{self, Reason};
use rpc::lifecycle::exit_code;
use rpc::pb::bmp_wallet::wallet_client::WalletClient;
use rpc::pb::bmp_wallet::{OpenOrCreateWalletRequest, PubAddressInfo, SendToAddressRequest};
use rpc::pb::musigd::GetInfoRequest;
use rpc::pb::musigd::daemon_client::DaemonClient;
use rpc::pb::musigrpc::GetTradeStatusRequest;
use rpc::pb::musigrpc::musig_client::MusigClient;
use rpc::trade_store::STORE_FILE;
use tonic::Code;
use tonic::transport::Channel;

const START_TIMEOUT: Duration = Duration::from_secs(30);

fn musigd(data_dir: &Path, extra: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_musigd"));
    command
        .args(["--port", "0", "--data-dir"])
        .arg(data_dir)
        .args(extra)
        .env("RUST_LOG", "info")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

fn wait_for_cookie(child: &mut Child, data_dir: &Path) -> Cookie {
    let deadline = Instant::now() + START_TIMEOUT;
    while Instant::now() < deadline {
        assert_eq!(
            child.try_wait().unwrap(),
            None,
            "musigd exited during startup"
        );
        if let Ok(cookie) = Cookie::read(&data_dir.join(COOKIE_FILE)) {
            return cookie;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("musigd wrote no cookie within {START_TIMEOUT:?}");
}

/// Kills the process on drop, so that a failed assertion leaves no daemon behind.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// INV-0009-02, -04, -05, -26 for one daemon: the cookie names the bound port and grants
/// access, nothing listens on `::1`, the files are owner-only, a second daemon on the directory
/// exits with 75 and touches nothing, and the daemon exits cleanly, removing its cookie, once its
/// owner has ended. The owner here is not the daemon's parent, so the watch reads `/proc`.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn musigd_serves_only_with_its_cookie_token_and_ends_with_its_owner() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let mut owner = Running(Command::new("sleep").arg("60").spawn().unwrap());
    let owner_pid = owner.0.id().to_string();
    let wallet_dir = dir.path().join("wallet");
    let wallet_dir = wallet_dir.to_str().unwrap();
    // With a wallet and the legacy service, as bisq2 and a developer start it: their background
    // tasks must not keep the daemon alive once its owner is gone.
    let mut daemon = Running(
        musigd(
            &data_dir,
            &[
                "--owner-pid",
                &owner_pid,
                "--wallet-dir",
                wallet_dir,
                "--dev-legacy-wallet-rpc",
            ],
        )
        .spawn()
        .unwrap(),
    );
    let cookie = wait_for_cookie(&mut daemon.0, &data_dir);
    assert_eq!(cookie.pid, daemon.0.id());
    assert_ne!(cookie.port, 0);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&data_dir), 0o700);
        assert_eq!(mode(&data_dir.join(COOKIE_FILE)), 0o600);
    }

    let channel = Channel::from_shared(format!("http://127.0.0.1:{}", cookie.port))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let info = DaemonClient::with_interceptor(channel.clone(), BearerAuth::new(&cookie.token))
        .get_info(GetInfoRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(info.instance_id, cookie.instance_id.as_bytes());
    let status = DaemonClient::new(channel)
        .get_info(GetInfoRequest {})
        .await
        .expect_err("no token");
    assert_eq!(status.code(), Code::Unauthenticated);
    assert_eq!(
        error::detail(&status).map(|d| d.reason()),
        Some(Reason::Unauthenticated)
    );
    // Only meaningful where the host has IPv6 loopback at all.
    if TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok() {
        assert!(
            TcpStream::connect_timeout(
                &SocketAddr::from((Ipv6Addr::LOCALHOST, cookie.port)),
                Duration::from_secs(1)
            )
            .is_err(),
            "nothing listens on ::1"
        );
    }

    let cookie_text = fs::read_to_string(data_dir.join(COOKIE_FILE)).unwrap();
    let mut second = Running(musigd(&data_dir, &[]).spawn().unwrap());
    let status = wait_for_exit(&mut second.0, Duration::from_secs(5)).expect("exits within 5 s");
    assert_eq!(status.code(), Some(exit_code::DATA_DIR_IN_USE.into()));
    assert_eq!(
        fs::read_to_string(data_dir.join(COOKIE_FILE)).unwrap(),
        cookie_text,
        "the first daemon's cookie is untouched"
    );

    owner.0.kill().unwrap();
    owner.0.wait().unwrap();
    let status = wait_for_exit(&mut daemon.0, Duration::from_secs(5)).expect("exits within 5 s");
    assert_eq!(status.code(), Some(exit_code::OK.into()));
    assert!(
        !data_dir.join(COOKIE_FILE).exists(),
        "a clean exit removes the cookie"
    );
}

/// INV-0004-15 with INV-0009-05: the trade store is in the locked data directory, so a second
/// musigd on that directory exits with 75 before it opens the store, which stays as the first
/// daemon wrote it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_musigd_never_opens_the_trade_store_of_the_first() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let wallet_dir = dir.path().join("wallet");
    let wallet_dir = wallet_dir.to_str().unwrap();
    let mut daemon = Running(
        musigd(&data_dir, &["--wallet-dir", wallet_dir])
            .spawn()
            .unwrap(),
    );
    let cookie = wait_for_cookie(&mut daemon.0, &data_dir);
    let channel = Channel::from_shared(format!("http://127.0.0.1:{}", cookie.port))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let auth = BearerAuth::new(&cookie.token);
    WalletClient::with_interceptor(channel.clone(), auth.clone())
        .open_or_create_wallet(OpenOrCreateWalletRequest {
            password: "Trade-Passw0rd".to_owned(),
        })
        .await
        .unwrap();
    // The first Musig call after the wallet opened opens the store.
    let status = MusigClient::with_interceptor(channel, auth)
        .get_trade_status(GetTradeStatusRequest {
            trade_id: "none".to_owned(),
        })
        .await
        .expect_err("no such trade");
    assert_eq!(
        error::detail(&status).map(|d| d.reason()),
        Some(Reason::TradeNotFound),
        "{status}"
    );
    let store = data_dir.join(STORE_FILE);
    let before = fs::read(&store).expect("the store is in the data directory");
    assert!(!Path::new(wallet_dir).join(STORE_FILE).exists());

    let mut second = Running(
        musigd(&data_dir, &["--wallet-dir", wallet_dir])
            .spawn()
            .unwrap(),
    );
    let status = wait_for_exit(&mut second.0, Duration::from_secs(5)).expect("exits within 5 s");
    assert_eq!(status.code(), Some(exit_code::DATA_DIR_IN_USE.into()));
    assert_eq!(fs::read(&store).unwrap(), before, "the store is untouched");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }
}

/// A payment from the wallet waits for the coin steps that the trades run after a start, also
/// in the daemon as it is built: with a trade store that does not open, those steps cannot run,
/// so the payment is refused before any coin is selected. The wallet is empty, so a payment that
/// skipped the steps would be refused for its funds instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn musigd_refuses_a_payment_while_its_trade_store_does_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let wallet_dir = dir.path().join("wallet");
    let wallet_dir = wallet_dir.to_str().unwrap();
    let mut daemon = Running(
        musigd(&data_dir, &["--wallet-dir", wallet_dir])
            .spawn()
            .unwrap(),
    );
    let cookie = wait_for_cookie(&mut daemon.0, &data_dir);
    // The store opens only once the wallet is open, so this is what it finds.
    fs::write(data_dir.join(STORE_FILE), [0x55; 4096]).unwrap();
    let channel = Channel::from_shared(format!("http://127.0.0.1:{}", cookie.port))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut wallet = WalletClient::with_interceptor(channel, BearerAuth::new(&cookie.token));
    let password = "Trade-Passw0rd".to_owned();
    wallet
        .open_or_create_wallet(OpenOrCreateWalletRequest {
            password: password.clone(),
        })
        .await
        .unwrap();

    let status = wallet
        .send_to_address(SendToAddressRequest {
            passphrase: password,
            address: Some(PubAddressInfo {
                address: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_owned(),
            }),
            amount: 10_000,
            fee_rate_per_kwu: None,
        })
        .await
        .expect_err("held back");

    let detail = error::detail(&status).expect("a detail");
    assert_eq!(
        (detail.reason(), detail.outcome()),
        (Reason::DaemonNotReady, error::Outcome::NotAppliedRetryable),
        "{status}"
    );
    assert!(
        status.message().contains("the trade store did not open"),
        "{status}"
    );
}

/// INV-0009-07: credentials come only from a file, and a partial one is refused, as is an
/// unknown option.
#[test]
fn musigd_refuses_partial_credentials_and_unknown_options_with_exit_78() {
    let dir = tempfile::tempdir().unwrap();
    let credentials = dir.path().join("credentials");
    fs::write(&credentials, "bitcoin\n").unwrap();
    let credentials = credentials.to_str().unwrap();
    for args in [
        &["--bitcoin-rpc-credentials-file", credentials][..],
        &["--bitcoin-rpc-pass", "bitcoin"],
        &["--bitcoin-rpc-url", "http://alice:s3cret@127.0.0.1:18443"],
        &["--wallet-peer", "no-port"],
    ] {
        let mut child = Running(musigd(&dir.path().join("data"), args).spawn().unwrap());
        let status = wait_for_exit(&mut child.0, START_TIMEOUT).expect("exits");
        assert_eq!(status.code(), Some(exit_code::CONFIG.into()), "{args:?}");
        assert!(!dir.path().join("data").join(COOKIE_FILE).exists());
    }
}

/// A poll period of 0 would spin the wallet's and the chain engine's sync loops, so it is refused
/// on every path, with or without a chain engine.
#[test]
fn musigd_refuses_a_wallet_poll_period_of_zero_with_exit_78() {
    let dir = tempfile::tempdir().unwrap();
    let wallet_dir = dir.path().join("wallet");
    let wallet_dir = wallet_dir.to_str().unwrap();
    for extra in [
        &[][..],
        &["--chain-watch"],
        &["--wallet-dir", wallet_dir, "--wallet-peer", "127.0.0.1:1"],
        &[
            "--wallet-dir",
            wallet_dir,
            "--wallet-peer",
            "127.0.0.1:1",
            "--wallet-network",
            "signet",
        ],
    ] {
        let args = [&["--wallet-poll-secs", "0"][..], extra].concat();
        let mut command = musigd(&dir.path().join("data"), &args);
        command.stderr(Stdio::piped());
        let mut child = Running(command.spawn().unwrap());
        let status = wait_for_exit(&mut child.0, START_TIMEOUT).expect("exits");
        assert_eq!(status.code(), Some(exit_code::CONFIG.into()), "{args:?}");
        let mut stderr = String::new();
        child
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(stderr.contains("--wallet-poll-secs"), "{args:?}: {stderr}");
        assert!(!dir.path().join("data").join(COOKIE_FILE).exists());
    }
}

/// Off regtest a wallet without a `--wallet-peer` never syncs, so musigd does not start, with
/// `--chain-watch` too: the node then watches the trades, not the wallet.
#[test]
fn musigd_refuses_a_wallet_without_a_peer_off_regtest_with_exit_78() {
    let dir = tempfile::tempdir().unwrap();
    let wallet_dir = dir.path().join("wallet");
    let wallet_dir = wallet_dir.to_str().unwrap();
    for extra in [&[][..], &["--chain-watch"]] {
        let args = [
            &["--wallet-dir", wallet_dir, "--wallet-network", "signet"][..],
            extra,
        ]
        .concat();
        let mut command = musigd(&dir.path().join("data"), &args);
        command.stderr(Stdio::piped());
        let mut child = Running(command.spawn().unwrap());
        let status = wait_for_exit(&mut child.0, START_TIMEOUT).expect("exits");
        assert_eq!(status.code(), Some(exit_code::CONFIG.into()), "{args:?}");
        let mut stderr = String::new();
        child
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(stderr.contains("--wallet-peer"), "{args:?}: {stderr}");
        assert!(!dir.path().join("data").join(COOKIE_FILE).exists());
    }
}

/// A mainnet sync asks two peers to agree on every filter header, so a mainnet wallet with fewer
/// `--wallet-peer` peers on distinct IP addresses does not start; a peer named twice, in any
/// spelling or on another port of its IP address, counts once, and a host name, which can
/// resolve to several addresses of one node, is refused.
#[test]
fn musigd_refuses_a_mainnet_wallet_with_fewer_peers_than_the_quorum_with_exit_78() {
    let dir = tempfile::tempdir().unwrap();
    let wallet_dir = dir.path().join("wallet");
    let wallet_dir = wallet_dir.to_str().unwrap();
    let peer = "127.0.0.1:8333";
    for peers in [
        &["--wallet-peer", peer][..],
        &["--wallet-peer", peer, "--wallet-peer", peer],
        &["--wallet-peer", "localhost:8333", "--wallet-peer", peer],
        &[
            "--wallet-peer",
            "[::ffff:127.0.0.1]:8333",
            "--wallet-peer",
            peer,
        ],
        &["--wallet-peer", "127.0.0.1:8334", "--wallet-peer", peer],
        &["--wallet-peer", "node.example:8333", "--wallet-peer", peer],
    ] {
        let args = [
            &["--wallet-dir", wallet_dir, "--wallet-network", "bitcoin"][..],
            peers,
        ]
        .concat();
        let mut command = musigd(&dir.path().join("data"), &args);
        command.stderr(Stdio::piped());
        let mut child = Running(command.spawn().unwrap());
        let status = wait_for_exit(&mut child.0, START_TIMEOUT).expect("exits");
        assert_eq!(status.code(), Some(exit_code::CONFIG.into()), "{args:?}");
        let mut stderr = String::new();
        child
            .0
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        let why = if peers.contains(&"node.example:8333") {
            "--wallet-peer \"node.example:8333\" on bitcoin must be an IP address"
        } else {
            "needs 2 --wallet-peer peers on distinct IP addresses, not 1"
        };
        assert!(stderr.contains(why), "{args:?}: {stderr}");
        assert!(!dir.path().join("data").join(COOKIE_FILE).exists());
        assert!(!dir.path().join("wallet").exists(), "no wallet is created");
    }
}

/// INV-0009-26 in managed mode: bisq2 is the daemon's parent and passes its own pid. Killing the
/// parent with SIGKILL reparents the daemon, which then exits cleanly within 5 s.
#[cfg(unix)]
#[test]
fn musigd_ends_when_its_parent_owner_is_killed() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    // The shell is the owner and the parent: `$$` is its pid.
    let mut parent = Running(
        Command::new("sh")
            .args([
                "-c",
                "\"$MUSIGD\" --port 0 --data-dir \"$DATA_DIR\" --owner-pid $$ & wait",
            ])
            .env("MUSIGD", env!("CARGO_BIN_EXE_musigd"))
            .env("DATA_DIR", &data_dir)
            .env("RUST_LOG", "info")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let cookie = wait_for_cookie(&mut parent.0, &data_dir);
    let daemon = Pid(cookie.pid);

    parent.0.kill().unwrap();
    parent.0.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while daemon.alive() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !daemon.alive(),
        "musigd outlived its parent by more than 5 s"
    );
    assert!(
        !data_dir.join(COOKIE_FILE).exists(),
        "a clean exit removes the cookie"
    );
}

/// INV-0009-26: SIGTERM, which bisq2's `Process.destroy()` and a service manager send, and SIGINT
/// (Ctrl-C) stop the daemon cleanly: exit 0 and the cookie removed.
#[cfg(unix)]
#[test]
fn musigd_exits_cleanly_and_removes_its_cookie_on_sigterm_and_sigint() {
    for signal in ["TERM", "INT"] {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let wallet_dir = dir.path().join("wallet");
        let mut daemon = Running(
            musigd(&data_dir, &["--wallet-dir", wallet_dir.to_str().unwrap()])
                .spawn()
                .unwrap(),
        );
        wait_for_cookie(&mut daemon.0, &data_dir);

        let sent = Command::new("kill")
            .arg(format!("-{signal}"))
            .arg(daemon.0.id().to_string())
            .status()
            .unwrap();
        assert!(sent.success(), "kill -{signal}");
        let status = wait_for_exit(&mut daemon.0, Duration::from_secs(5))
            .unwrap_or_else(|| panic!("musigd still runs 5 s after SIG{signal}"));
        assert_eq!(
            status.code(),
            Some(exit_code::OK.into()),
            "SIG{signal}: {status}"
        );
        assert!(
            !data_dir.join(COOKIE_FILE).exists(),
            "SIG{signal} left the cookie"
        );
    }
}

/// A process that is not a child of the test, killed on drop if still alive.
#[cfg(unix)]
struct Pid(u32);

#[cfg(unix)]
impl Pid {
    fn alive(&self) -> bool {
        Command::new("kill")
            .args(["-0", &self.0.to_string()])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }
}

#[cfg(unix)]
impl Drop for Pid {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-9", &self.0.to_string()])
            .stderr(Stdio::null())
            .status();
    }
}

/// INV-0009-07, -22, -35: at `RUST_LOG=trace`, with the token sent and refused and the
/// node polled with credentials from a file, the log holds neither the token, the instance id,
/// the password nor the encoded credentials; the node gets the credentials from the file; and an
/// HTTP/1.1 request gets no gRPC answer.
#[test]
fn musigd_logs_no_secret_at_trace_and_sends_the_file_credentials_to_the_node() {
    const PASSWORD: &str = "Trace-Pass-1234";
    // base64("alice:Trace-Pass-1234"), as HTTP basic authentication sends it.
    const BASIC: &str = "YWxpY2U6VHJhY2UtUGFzcy0xMjM0";
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let log_file = dir.path().join("musigd.log");
    let credentials = dir.path().join("credentials");
    fs::write(&credentials, format!("alice:{PASSWORD}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&credentials, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // A node that records the first request it gets.
    let node = TcpListener::bind("127.0.0.1:0").unwrap();
    let node_url = format!("http://{}", node.local_addr().unwrap());
    let request_to_node = std::thread::spawn(move || {
        let (mut stream, _) = node.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        while !request.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(n) => request.extend_from_slice(&buffer[..n]),
            }
        }
        String::from_utf8_lossy(&request).into_owned()
    });

    let mut daemon = Running(
        musigd(
            &data_dir,
            &[
                "--log-file",
                log_file.to_str().unwrap(),
                "--bitcoin-rpc-url",
                &node_url,
                "--bitcoin-rpc-credentials-file",
                credentials.to_str().unwrap(),
                "--dev-legacy-wallet-rpc",
            ],
        )
        .env("RUST_LOG", "trace")
        .spawn()
        .unwrap(),
    );
    let cookie = wait_for_cookie(&mut daemon.0, &data_dir);
    let request = request_to_node.join().unwrap();
    assert!(
        request.contains(&format!("Basic {BASIC}")),
        "the node got the file's credentials: {request}"
    );

    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let channel = Channel::from_shared(format!("http://127.0.0.1:{}", cookie.port))
            .unwrap()
            .connect()
            .await
            .unwrap();
        DaemonClient::with_interceptor(channel.clone(), BearerAuth::new(&cookie.token))
            .get_info(GetInfoRequest {})
            .await
            .unwrap();
        let status = DaemonClient::new(channel)
            .get_info(GetInfoRequest {})
            .await
            .expect_err("no token");
        assert_eq!(status.code(), Code::Unauthenticated);
    });

    // INV-0009-22: plain HTTP/1.1 is not served.
    let mut http1 = TcpStream::connect(("127.0.0.1", cookie.port)).unwrap();
    http1
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    http1
        .write_all(b"GET /musigd.Daemon/GetInfo HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .unwrap();
    let mut answer = Vec::new();
    let _ = http1.read_to_end(&mut answer);
    let answer = String::from_utf8_lossy(&answer);
    assert!(
        !answer.contains("grpc-status") && !answer.contains(" 200 "),
        "{answer}"
    );

    drop(daemon);
    let log = fs::read_to_string(&log_file).unwrap();
    assert!(log.contains("TRACE"), "the log is at trace");
    for secret in [
        cookie.token.to_hex().to_string(),
        cookie.instance_id.to_string(),
        PASSWORD.to_owned(),
        BASIC.to_owned(),
    ] {
        assert!(!log.contains(&secret), "the log holds a secret");
    }
}

/// INV-0009-26: a port in use is no configuration error, so the exit code is 1, which bisq2
/// restarts, and not 78.
#[test]
fn musigd_exits_with_1_when_its_port_is_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port().to_string();
    let mut child = Running(
        Command::new(env!("CARGO_BIN_EXE_musigd"))
            .args(["--port", &port, "--data-dir"])
            .arg(dir.path().join("data"))
            .env("RUST_LOG", "info")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let status = wait_for_exit(&mut child.0, START_TIMEOUT).expect("exits");
    assert_eq!(status.code(), Some(exit_code::FAILURE.into()));
    assert!(!dir.path().join("data").join(COOKIE_FILE).exists());
}
