//! The process side of musigd as a managed child of bisq2 (ADR-0009 D2 and D8): one daemon per
//! data directory, the exit codes bisq2 acts on, and the end of the daemon when its owner ends.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;

/// Exit codes bisq2 acts on (ADR-0009 D8); any other failure is 1.
pub mod exit_code {
    pub const OK: u8 = 0;
    pub const FAILURE: u8 = 1;
    /// A data format this build refuses (ADR-0004 D9). Reserved: the trade store opens with the
    /// wallet, after the start, so a refused schema fails the trade calls with `STORE_FAILURE`.
    pub const DATA_FORMAT_REFUSED: u8 = 65;
    /// Another daemon holds the data directory.
    pub const DATA_DIR_IN_USE: u8 = 75;
    /// A configuration or usage error.
    pub const CONFIG: u8 = 78;
}

pub const LOCK_FILE: &str = "musigd.lock";

/// How often the owner process is looked for.
pub const OWNER_POLL_PERIOD: Duration = Duration::from_secs(1);

/// How long the daemon waits at exit for steps still running on the blocking pool. With
/// [`OWNER_POLL_PERIOD`] it keeps the exit within 5 s of the owner's end (INV-0009-26).
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(3);

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DataDirError {
    #[error("the data directory {} is in use by another musigd", .0.display())]
    InUse(PathBuf),
    #[error("cannot prepare the data directory {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// A link, or a directory that holds files but no `musigd.lock`, such as a home directory:
    /// musigd would make it owner-only, which is not its to change.
    #[error(
        "{} is not a musigd data directory: name a new or empty directory, or one musigd used \
         before",
        .0.display()
    )]
    NotDataDir(PathBuf),
}

/// The daemon's data directory, held exclusively for the life of this value.
#[derive(Debug)]
pub struct DataDir {
    path: PathBuf,
    /// Holds the OS lock; released when the process ends, however it ends.
    _lock: File,
}

impl DataDir {
    /// Creates `path` if needed, makes it owner-only and locks it. Touches nothing else in it, so
    /// a second daemon that fails here leaves the first one's cookie and wallet alone. An
    /// existing directory must be empty or hold `musigd.lock`, and not be a link; changing its
    /// mode fails unless the user owns it.
    ///
    /// # Errors
    /// [`DataDirError::InUse`] if another process holds the lock, [`DataDirError::NotDataDir`]
    /// for a directory that is not musigd's.
    pub fn lock(path: &Path) -> Result<Self, DataDirError> {
        let io_error = |source| DataDirError::Io {
            path: path.to_owned(),
            source,
        };
        match fs::symlink_metadata(path) {
            Ok(meta) if !meta.is_dir() => return Err(DataDirError::NotDataDir(path.to_owned())),
            Ok(_) => {
                let used_before = path.join(LOCK_FILE).exists();
                if !used_before && fs::read_dir(path).map_err(io_error)?.next().is_some() {
                    return Err(DataDirError::NotDataDir(path.to_owned()));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_error(e)),
        }
        fs::create_dir_all(path).map_err(io_error)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(io_error)?;
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.join(LOCK_FILE))
            .map_err(io_error)?;
        match lock.try_lock() {
            Ok(()) => Ok(Self {
                path: path.to_owned(),
                _lock: lock,
            }),
            Err(TryLockError::WouldBlock) => Err(DataDirError::InUse(path.to_owned())),
            Err(TryLockError::Error(e)) => Err(io_error(e)),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnerWatchError {
    #[error("the owner process {0} is not running")]
    NotRunning(u32),
    #[error(
        "--owner-pid needs the owner to be the parent process on this platform, but the parent \
         is not {0}"
    )]
    Unsupported(u32),
}

/// Watches the process that owns this daemon, so the daemon does not outlive it (ADR-0009 D8:
/// an open wallet must not stay behind in a process the user thinks closed).
///
/// Without `libc` there is no portable "is this pid alive" check, so:
/// - if the owner is the parent, the owner is gone once the parent pid changes, as the kernel
///   reparents an orphan; this works on every Unix and also after a SIGKILL of the owner;
/// - otherwise, on Linux, the owner is alive while `/proc/<pid>` exists (a recycled pid would keep
///   the daemon running, which the parent check does not suffer from);
/// - otherwise the start fails rather than run unwatched.
#[derive(Clone, Copy, Debug)]
pub struct OwnerWatch {
    pid: u32,
    is_parent: bool,
}

impl OwnerWatch {
    /// # Errors
    /// If the owner is not running, or cannot be watched on this platform.
    pub fn new(pid: u32) -> Result<Self, OwnerWatchError> {
        let watch = Self {
            pid,
            is_parent: parent_pid() == Some(pid),
        };
        if watch.is_parent {
            return Ok(watch);
        }
        if !cfg!(target_os = "linux") {
            return Err(OwnerWatchError::Unsupported(pid));
        }
        if watch.owner_alive() {
            Ok(watch)
        } else {
            Err(OwnerWatchError::NotRunning(pid))
        }
    }

    pub fn owner_alive(&self) -> bool {
        if self.is_parent {
            parent_pid() == Some(self.pid)
        } else {
            Path::new("/proc").join(self.pid.to_string()).exists() && !is_zombie(self.pid)
        }
    }

    /// Resolves once the owner has ended.
    pub async fn ended(self) {
        let mut interval = tokio::time::interval(OWNER_POLL_PERIOD);
        loop {
            interval.tick().await;
            if !self.owner_alive() {
                return;
            }
        }
    }
}

/// Runs `future` to its end on a new multi-threaded runtime, then waits at most `grace` for the
/// blocking tasks still running. Dropping a runtime instead waits for them without a limit, so a
/// step parked on the wallet lock would keep the daemon, and its open wallet, alive after its
/// owner has gone. A step cut off here is the same as a SIGKILL, which trades must survive anyway.
///
/// # Errors
/// If the runtime cannot be built.
pub fn block_on_bounded<F: Future>(future: F, grace: Duration) -> io::Result<F::Output> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let output = runtime.block_on(future);
    runtime.shutdown_timeout(grace);
    Ok(output)
}

#[cfg(unix)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "None where the platform has no parent pid"
)]
fn parent_pid() -> Option<u32> {
    Some(std::os::unix::process::parent_id())
}

#[cfg(not(unix))]
const fn parent_pid() -> Option<u32> {
    None
}

/// A process that has exited but was not reaped yet is not alive.
fn is_zombie(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        // The state follows the parenthesised command name, which may itself contain spaces.
        stat.rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .is_some_and(|state| state == "Z" || state == "X")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_lock_on_the_data_directory_is_refused_and_touches_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data");
        let first = DataDir::lock(&path).unwrap();
        fs::write(path.join("musigd.cookie"), "first").unwrap();

        assert!(matches!(DataDir::lock(&path), Err(DataDirError::InUse(_))));
        assert_eq!(
            fs::read_to_string(path.join("musigd.cookie")).unwrap(),
            "first"
        );

        drop(first);
        assert!(
            lock_once_free(&path).is_ok(),
            "the lock goes with its holder"
        );
    }

    /// [`DataDir::lock`] of `path`, waiting a bounded time while another process holds it. A
    /// child that another test of this binary spawns holds the lock's file description from its
    /// fork to its exec, as the next test shows, so a lock just dropped can still be held for that
    /// moment. musigd spawns no child process, so the daemon itself never meets this.
    fn lock_once_free(path: &Path) -> Result<DataDir, DataDirError> {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            match DataDir::lock(path) {
                Err(DataDirError::InUse(_)) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                locked => return locked,
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_child_between_its_fork_and_its_exec_holds_the_lock_until_its_exec() {
        use std::io::{Read as _, Write as _};
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
        use std::os::unix::process::CommandExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data");
        let first = DataDir::lock(&path).unwrap();
        let (mut forked, forked_tx) = io::pipe().unwrap();
        let (go_rx, mut go) = io::pipe().unwrap();
        let go_fd = go.as_raw_fd();
        let mut child = std::process::Command::new("true");
        // SAFETY: the closure runs in the forked child before its exec and only closes, writes and
        // reads pipes, which is async-signal-safe and allocates nothing. The child's copy of `go`
        // is closed by its descriptor alone: its value is never dropped in the child, which execs
        // or exits.
        unsafe {
            child.pre_exec(move || {
                // With its own copy closed, the child reads an end of file once the parent drops
                // `go`, as when it fails before the write, rather than wait for good.
                drop(OwnedFd::from_raw_fd(go_fd));
                (&forked_tx).write_all(b"f")?;
                (&go_rx).read_exact(&mut [0u8; 1])
            });
        }
        let spawner = std::thread::spawn(move || child.status());
        forked.read_exact(&mut [0u8; 1]).unwrap();
        drop(first);
        let held = DataDir::lock(&path).map(drop);
        go.write_all(b"g").unwrap();
        assert!(spawner.join().unwrap().unwrap().success());
        assert!(
            matches!(held, Err(DataDirError::InUse(_))),
            "held by the child: {held:?}"
        );
        assert!(
            lock_once_free(&path).is_ok(),
            "free once the child ran its exec"
        );
    }

    #[test]
    fn a_directory_that_is_not_musigds_is_refused_and_left_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        fs::write(home.join("notes.txt"), "mine").unwrap();
        assert!(matches!(
            DataDir::lock(&home),
            Err(DataDirError::NotDataDir(_))
        ));
        assert!(!home.join(LOCK_FILE).exists(), "nothing is created in it");

        let file = dir.path().join("file");
        fs::write(&file, "").unwrap();
        assert!(matches!(
            DataDir::lock(&file),
            Err(DataDirError::NotDataDir(_))
        ));

        // A directory musigd used before is its own, also with a cookie and a log in it.
        let used = dir.path().join("used");
        drop(DataDir::lock(&used).unwrap());
        fs::write(used.join("musigd.log"), "").unwrap();
        assert!(lock_once_free(&used).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_not_a_data_directory() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            DataDir::lock(&link),
            Err(DataDirError::NotDataDir(_))
        ));
        assert!(!target.join(LOCK_FILE).exists());
    }

    /// INV-0009-26: a step still running at exit does not hold the daemon up past the grace.
    #[test]
    fn a_blocking_step_does_not_hold_up_the_exit() {
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let start = std::time::Instant::now();
        let output = block_on_bounded(
            async move {
                drop(tokio::task::spawn_blocking(move || {
                    started_tx.send(()).unwrap();
                    std::thread::sleep(Duration::from_secs(60));
                }));
                tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
                    .await
                    .unwrap();
                "served"
            },
            Duration::from_millis(100),
        )
        .unwrap();
        assert_eq!(output, "served");
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_data_directory_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data");
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let data_dir = DataDir::lock(&path).unwrap();
        let mode = fs::metadata(data_dir.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn the_parent_is_a_watchable_owner() {
        let watch = OwnerWatch::new(std::os::unix::process::parent_id()).unwrap();
        assert!(watch.owner_alive());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_owner_that_ended_is_seen_as_gone() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let watch = OwnerWatch::new(child.id()).unwrap();
        assert!(watch.owner_alive());
        child.kill().unwrap();
        // Unreaped, the killed child is a zombie, which counts as ended ...
        std::thread::sleep(Duration::from_millis(200));
        assert!(!watch.owner_alive());
        // ... and so does a reaped one.
        child.wait().unwrap();
        assert!(!watch.owner_alive());
        assert_eq!(
            OwnerWatch::new(child.id()).unwrap_err(),
            OwnerWatchError::NotRunning(child.id())
        );
    }
}
