//! Who may call musigd (ADR-0009 D2). Loopback is not authorization: any local process can
//! reach the port, and the port can make the daemon release a key share. So every call of every
//! service must carry `authorization: Bearer <token>`, where the token is fresh on every start
//! and readable only by the user who started the daemon, from the cookie file the daemon writes
//! after it has bound its port.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bdk_wallet::bitcoin::hashes::{Hash as _, cmp, sha256};
use bdk_wallet::bitcoin::hex::{DisplayHex as _, FromHex as _};
use rand::RngCore as _;
use thiserror::Error;
use tonic::metadata::{Ascii, MetadataValue};
use tonic::service::Interceptor;
use tonic::{Request, Status};
use zeroize::Zeroizing;

use crate::error::{self, Reason};

pub const AUTHORIZATION: &str = "authorization";
pub const COOKIE_FILE: &str = "musigd.cookie";
pub const COOKIE_VERSION: u32 = 1;

/// The per-launch secret every call must present. Never logged: its `Debug` is redacted, and
/// it compares in constant time.
#[derive(Clone)]
pub struct AuthToken(Arc<Zeroizing<[u8; 32]>>);

impl PartialEq for AuthToken {
    fn eq(&self, other: &Self) -> bool {
        cmp::fixed_time_eq(self.0.as_slice(), other.0.as_slice())
    }
}

impl Eq for AuthToken {}

impl AuthToken {
    /// 256 bits from the thread-local CSPRNG, which the OS seeds.
    pub fn generate() -> Self {
        let mut token = Zeroizing::new([0; 32]);
        rand::rng().fill_bytes(&mut *token);
        Self(Arc::new(token))
    }

    pub fn from_hex(hex: &str) -> Option<Self> {
        <[u8; 32]>::from_hex(hex)
            .ok()
            .map(|bytes| Self(Arc::new(Zeroizing::new(bytes))))
    }

    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(self.0.as_slice().to_lower_hex_string())
    }

    /// The value of the `authorization` header that carries this token.
    pub fn bearer(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("Bearer {}", *self.to_hex()))
    }

    /// Whether `header` is exactly [`Self::bearer`]. Both sides are hashed first, so the time the
    /// comparison takes says nothing about how much of the token a guess got right, whatever its
    /// length.
    fn accepts(&self, header: &[u8]) -> bool {
        let expected = sha256::Hash::hash(self.bearer().as_bytes());
        let presented = sha256::Hash::hash(header);
        cmp::fixed_time_eq(expected.as_byte_array(), presented.as_byte_array())
    }
}

impl fmt::Debug for AuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthToken(<redacted>)")
    }
}

/// The random id of one daemon run. A new id on a channel means the daemon restarted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct InstanceId([u8; 16]);

impl InstanceId {
    pub fn generate() -> Self {
        let mut id = [0; 16];
        rand::rng().fill_bytes(&mut id);
        Self(id)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.as_slice().as_hex())
    }
}

/// Refusals are logged at most this often, so that a local process probing the port is seen
/// without filling the disk.
const REFUSAL_LOG_PERIOD: Duration = Duration::from_secs(60);

/// Refuses every call that does not carry the token, before any handler runs. Installed as one
/// server-wide layer, so it covers every service, also those added later.
#[derive(Clone)]
pub struct AuthInterceptor {
    token: AuthToken,
    last_logged_refusal: Arc<Mutex<Option<Instant>>>,
}

impl AuthInterceptor {
    pub fn new(token: AuthToken) -> Self {
        Self {
            token,
            last_logged_refusal: Arc::default(),
        }
    }

    /// Never logs what the caller presented.
    fn log_refusal(&self) {
        let mut last = self
            .last_logged_refusal
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.is_none_or(|at| at.elapsed() >= REFUSAL_LOG_PERIOD) {
            *last = Some(Instant::now());
            tracing::warn!(
                "Refused a call without the right authorization token (further refusals within \
                 {}s are not logged).",
                REFUSAL_LOG_PERIOD.as_secs()
            );
        }
    }
}

impl Interceptor for AuthInterceptor {
    fn call(&mut self, request: Request<()>) -> Result<Request<()>, Status> {
        match request.metadata().get(AUTHORIZATION) {
            Some(header) if self.token.accepts(header.as_bytes()) => Ok(request),
            _ => {
                self.log_refusal();
                Err(error::status(
                    Reason::Unauthenticated,
                    "missing or wrong authorization token: read it from the daemon's cookie file",
                ))
            }
        }
    }
}

/// The client side: adds the token to every call.
#[derive(Clone)]
pub struct BearerAuth {
    header: MetadataValue<Ascii>,
}

impl BearerAuth {
    pub fn new(token: &AuthToken) -> Self {
        let mut header: MetadataValue<Ascii> = token
            .bearer()
            .parse()
            .expect("a hex token is a valid header value");
        header.set_sensitive(true);
        Self { header }
    }
}

impl fmt::Debug for BearerAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerAuth(<redacted>)")
    }
}

impl Interceptor for BearerAuth {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        request
            .metadata_mut()
            .insert(AUTHORIZATION, self.header.clone());
        Ok(request)
    }
}

/// Which listen addresses [`check_listen_addr`] accepts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum BindPolicy {
    /// Only `127.0.0.1` (ADR-0009 D1). Not `::1`: clients connect to the literal `127.0.0.1`,
    /// and a second loopback listener would be a second door. The only policy musigd uses.
    LoopbackOnly,
    /// Any address, for an embedding that brings its own transport security. No musigd option
    /// selects it.
    AllowNonLoopback,
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("refusing to listen on {0}: musigd listens only on 127.0.0.1")]
pub struct NonLoopbackAddress(pub SocketAddr);

/// # Errors
/// If `policy` does not allow `addr`.
pub fn check_listen_addr(addr: SocketAddr, policy: BindPolicy) -> Result<(), NonLoopbackAddress> {
    match policy {
        BindPolicy::AllowNonLoopback => Ok(()),
        BindPolicy::LoopbackOnly if addr.ip() == Ipv4Addr::LOCALHOST => Ok(()),
        BindPolicy::LoopbackOnly => Err(NonLoopbackAddress(addr)),
    }
}

/// What a client needs to reach this daemon run and prove that it may.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Cookie {
    pub pid: u32,
    pub port: u16,
    pub instance_id: InstanceId,
    pub token: AuthToken,
}

#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum CookieError {
    #[error("unsupported cookie format version")]
    UnsupportedVersion,
    #[error("malformed cookie line {0}")]
    Malformed(usize),
    #[error("cookie lacks {0}")]
    Missing(&'static str),
}

impl Cookie {
    /// One `key=value` per line, in this order, so that a client in any language can read it.
    pub fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "version={COOKIE_VERSION}\npid={}\nport={}\ninstance-id={}\ntoken={}\n",
            self.pid,
            self.port,
            self.instance_id,
            *self.token.to_hex()
        ))
    }

    /// # Errors
    /// If `text` is not a cookie of [`COOKIE_VERSION`].
    pub fn parse(text: &str) -> Result<Self, CookieError> {
        let (mut version, mut pid, mut port, mut instance_id, mut token) =
            (None, None, None, None, None);
        for (n, line) in text.lines().enumerate() {
            let malformed = || CookieError::Malformed(n + 1);
            let (key, value) = line.split_once('=').ok_or_else(malformed)?;
            match key {
                "version" => version = Some(value.parse::<u32>().map_err(|_| malformed())?),
                "pid" => pid = Some(value.parse().map_err(|_| malformed())?),
                "port" => port = Some(value.parse().map_err(|_| malformed())?),
                "instance-id" => {
                    instance_id = Some(InstanceId(
                        <[u8; 16]>::from_hex(value).map_err(|_| malformed())?,
                    ));
                }
                "token" => token = Some(AuthToken::from_hex(value).ok_or_else(malformed)?),
                _ => return Err(malformed()),
            }
        }
        if version.ok_or(CookieError::Missing("version"))? != COOKIE_VERSION {
            return Err(CookieError::UnsupportedVersion);
        }
        Ok(Self {
            pid: pid.ok_or(CookieError::Missing("pid"))?,
            port: port.ok_or(CookieError::Missing("port"))?,
            instance_id: instance_id.ok_or(CookieError::Missing("instance-id"))?,
            token: token.ok_or(CookieError::Missing("token"))?,
        })
    }

    /// # Errors
    /// If the file cannot be read or is not a cookie.
    pub fn read(path: &Path) -> io::Result<Self> {
        let text = Zeroizing::new(fs::read_to_string(path)?);
        Self::parse(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Removes a cookie left in `dir` by a run that did not end cleanly. The caller holds the data
    /// directory lock, which proves that no live daemon owns that cookie, so from now on a cookie
    /// in `dir` is one this run wrote. Anything but a regular file is left for
    /// [`Self::write_into`] to refuse.
    ///
    /// # Errors
    /// If a stale cookie cannot be removed.
    pub fn remove_stale(dir: &Path) -> io::Result<()> {
        for name in [COOKIE_FILE.to_owned(), format!("{COOKIE_FILE}.tmp")] {
            let path = dir.join(name);
            if fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file()) {
                fs::remove_file(&path)?;
            }
        }
        Ok(())
    }

    /// Writes the cookie into `dir` as [`COOKIE_FILE`], owner-only. It is written to a temporary
    /// file created exclusively, so that the token never goes through a link planted at the
    /// temporary path, and renamed into place, so that a reader never sees half a cookie. A link
    /// at the cookie path itself is refused rather than replaced. The caller holds the data
    /// directory lock, so no other daemon writes here.
    ///
    /// # Errors
    /// If the cookie cannot be written, or something other than a file is at its path.
    pub fn write_into(&self, dir: &Path) -> io::Result<CookieGuard> {
        let path = dir.join(COOKIE_FILE);
        let existing = fs::symlink_metadata(&path).map(|meta| meta.file_type());
        if existing.is_ok_and(|file_type| !file_type.is_file()) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} is not a regular file", path.display()),
            ));
        }
        let tmp = dir.join(format!("{COOKIE_FILE}.tmp"));
        match fs::remove_file(&tmp) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(self.encode().as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &path)?;
        Ok(CookieGuard { path })
    }
}

/// Removes the cookie when the daemon ends cleanly, so that a stale token is not left behind.
#[derive(Debug)]
pub struct CookieGuard {
    path: PathBuf,
}

impl CookieGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for CookieGuard {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_file(&self.path) {
            tracing::warn!("Could not remove the cookie file: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use tonic::Code;

    use super::*;

    fn call(interceptor: &mut AuthInterceptor, header: Option<&str>) -> Result<(), Status> {
        let mut request = Request::new(());
        if let Some(header) = header {
            request
                .metadata_mut()
                .insert(AUTHORIZATION, header.parse().unwrap());
        }
        interceptor.call(request).map(drop)
    }

    #[test]
    fn only_the_exact_bearer_token_passes() {
        let token = AuthToken::generate();
        let mut interceptor = AuthInterceptor::new(token.clone());
        let right = token.bearer();
        assert!(call(&mut interceptor, Some(&right)).is_ok());

        let mut last_byte = right.to_string();
        let last = last_byte.pop().unwrap();
        last_byte.push(if last == '0' { '1' } else { '0' });
        let other = AuthToken::generate().bearer();
        let lowercase_scheme = right.replacen("Bearer", "bearer", 1);
        let bare_token = token.to_hex();
        for wrong in [
            None,
            Some(""),
            Some("Bearer "),
            Some(other.as_str()),
            Some(last_byte.as_str()),
            Some(&right[..right.len() - 1]),
            Some(lowercase_scheme.as_str()),
            Some(bare_token.as_str()),
        ] {
            let status = call(&mut interceptor, wrong).expect_err("refused");
            assert_eq!(status.code(), Code::Unauthenticated, "{wrong:?}");
            let detail = error::detail(&status).expect("the interceptor's status has a detail");
            assert_eq!(detail.reason(), Reason::Unauthenticated);
            assert!(!status.message().contains(&*token.to_hex()));
        }
    }

    #[test]
    fn the_client_interceptor_sends_what_the_server_accepts() {
        let token = AuthToken::generate();
        let request = BearerAuth::new(&token).call(Request::new(())).unwrap();
        assert!(AuthInterceptor::new(token).call(request).is_ok());
    }

    #[test]
    fn secrets_are_redacted_in_debug_output() {
        let token = AuthToken::generate();
        let hex = token.to_hex();
        assert!(!format!("{token:?}").contains(&*hex));
        assert!(!format!("{:?}", BearerAuth::new(&token)).contains(&*hex));
        let cookie = Cookie {
            pid: 1,
            port: 2,
            instance_id: InstanceId::generate(),
            token,
        };
        assert!(!format!("{cookie:?}").contains(&*hex));
    }

    #[test]
    fn tokens_and_instance_ids_are_fresh() {
        assert_ne!(AuthToken::generate(), AuthToken::generate());
        assert_ne!(InstanceId::generate(), InstanceId::generate());
    }

    #[test]
    fn only_127_0_0_1_is_a_loopback_listen_address() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(
            check_listen_addr(addr("127.0.0.1:0"), BindPolicy::LoopbackOnly),
            Ok(())
        );
        for refused in [
            "0.0.0.0:1",
            "10.0.0.5:1",
            "127.0.0.2:1",
            "[::1]:1",
            "[::]:1",
        ] {
            assert_eq!(
                check_listen_addr(addr(refused), BindPolicy::LoopbackOnly),
                Err(NonLoopbackAddress(addr(refused))),
                "{refused}"
            );
            assert_eq!(
                check_listen_addr(addr(refused), BindPolicy::AllowNonLoopback),
                Ok(())
            );
        }
    }

    #[test]
    fn a_cookie_round_trips_and_a_malformed_one_is_refused() {
        let cookie = Cookie {
            pid: 4242,
            port: 50051,
            instance_id: InstanceId::generate(),
            token: AuthToken::generate(),
        };
        let text = cookie.encode();
        assert_eq!(Cookie::parse(&text), Ok(cookie));
        assert_eq!(
            Cookie::parse(&text.replace("version=1", "version=2")),
            Err(CookieError::UnsupportedVersion)
        );
        assert_eq!(
            Cookie::parse(&text.replace("pid=4242\n", "")),
            Err(CookieError::Missing("pid"))
        );
        assert!(matches!(
            Cookie::parse(&text.replace("port=50051", "port=70000")),
            Err(CookieError::Malformed(3))
        ));
        assert!(Cookie::parse(&format!("{}extra=1\n", *text)).is_err());
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rpc-auth-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_cookie_file_is_owner_only_and_removed_on_drop() {
        let dir = temp_dir("write");
        let cookie = Cookie {
            pid: std::process::id(),
            port: 1,
            instance_id: InstanceId::generate(),
            token: AuthToken::generate(),
        };
        // A stale cookie of an earlier run is replaced.
        fs::write(dir.join(COOKIE_FILE), "stale").unwrap();
        let guard = cookie.write_into(&dir).unwrap();
        assert_eq!(Cookie::read(guard.path()).unwrap(), cookie);
        assert!(!dir.join(format!("{COOKIE_FILE}.tmp")).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(guard.path()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let path = guard.path().to_owned();
        drop(guard);
        assert!(!path.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_stale_cookie_is_removed_and_a_link_is_left_alone() {
        let dir = temp_dir("stale");
        fs::write(dir.join(COOKIE_FILE), "stale").unwrap();
        fs::write(dir.join(format!("{COOKIE_FILE}.tmp")), "half").unwrap();
        Cookie::remove_stale(&dir).unwrap();
        assert!(!dir.join(COOKIE_FILE).exists());
        assert!(!dir.join(format!("{COOKIE_FILE}.tmp")).exists());
        Cookie::remove_stale(&dir).expect("nothing to remove is no error");
        #[cfg(unix)]
        {
            let target = dir.join("elsewhere");
            fs::write(&target, "kept").unwrap();
            std::os::unix::fs::symlink(&target, dir.join(COOKIE_FILE)).unwrap();
            Cookie::remove_stale(&dir).unwrap();
            assert!(fs::symlink_metadata(dir.join(COOKIE_FILE)).is_ok());
            assert_eq!(fs::read_to_string(&target).unwrap(), "kept");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_at_the_cookie_path_is_refused() {
        let dir = temp_dir("link");
        let target = dir.join("elsewhere");
        std::os::unix::fs::symlink(&target, dir.join(COOKIE_FILE)).unwrap();
        let cookie = Cookie {
            pid: 1,
            port: 1,
            instance_id: InstanceId::generate(),
            token: AuthToken::generate(),
        };
        assert!(cookie.write_into(&dir).is_err());
        assert!(!target.exists(), "nothing is written through the link");
        fs::remove_dir_all(dir).unwrap();
    }
}
