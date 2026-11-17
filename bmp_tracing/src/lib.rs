use std::error::Error as _;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

pub use tracing;
pub use tracing_subscriber;
use tracing_subscriber::filter::{EnvFilter, LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{Layer, fmt};

#[derive(Debug, Clone)]
#[expect(clippy::exhaustive_enums)]
pub enum LogConfig {
    /// Appends to the file, creating it owner-only if it does not exist yet.
    File(PathBuf),
    Stdout,
    Stderr,
}

impl LogConfig {
    /// # Errors
    /// If the log file cannot be opened for appending or made owner-only.
    pub fn layer<S>(self) -> io::Result<Box<dyn Layer<S> + Send + Sync + 'static>>
    where
        S: tracing_core::Subscriber,
        for<'a> S: LookupSpan<'a>,
    {
        // Shared configuration regardless of where logs are output to.
        let fmt_layer = fmt::layer()
            .with_line_number(true)
            .with_file(true)
            .with_thread_ids(false)
            .with_thread_names(false)
            .map_fmt_fields(tracing_subscriber::field::MakeExt::debug_alt);

        Ok(match self {
            Self::File(path) => Box::new(
                fmt_layer
                    .with_ansi(false)
                    .with_writer(open_log_file(&path)?),
            ),
            Self::Stdout => Box::new(fmt_layer.with_writer(io::stdout)),
            Self::Stderr => Box::new(fmt_layer.with_writer(io::stderr)),
        })
    }
}

/// Opens `path` for appending, so a restart keeps the log of the run before it, which is the
/// one that explains a crash. Logs name trades and txids, so the file is owner-only. A link at
/// `path` is refused, as the mode change and the log would go to a file that is not the log's.
fn open_log_file(path: &Path) -> io::Result<File> {
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("the log file {} is a link", path.display()),
        ));
    }
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        options.mode(0o600);
        let file = options.open(path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    options.open(path)
}

/// Initialize tracing with default configuration
pub fn init(default_level: &str) {
    // Stdout needs no file, so this cannot fail.
    let _installed = init_with_config(default_level, LogConfig::Stdout);
}

static TRACE_INIT: Mutex<()> = Mutex::new(());

/// The crates of the gRPC transport. At debug and trace they may print request headers, among
/// them the daemon's authorization token, so they log at info at most, whatever `RUST_LOG` says.
const TRANSPORT_CRATES: [&str; 5] = ["h2", "hyper", "hyper_util", "tonic", "tower"];

/// A global filter that caps [`TRANSPORT_CRATES`] at info and lets everything else through to
/// the `RUST_LOG` filter.
fn transport_cap() -> Targets {
    Targets::new()
        .with_default(LevelFilter::TRACE)
        .with_targets(TRANSPORT_CRATES.map(|target| (target, LevelFilter::INFO)))
}

/// Initialize tracing with custom output configuration.
///
/// Returns whether this call installed the subscriber: `false` if one was already set (the first
/// configuration stays in force) or `RUST_LOG` turns tracing off.
///
/// # Errors
/// If the output of `config` cannot be opened; nothing is installed then.
pub fn init_with_config(default_level: &str, config: LogConfig) -> io::Result<bool> {
    // ignoring the error from lock with unit type is safe
    let _lock = TRACE_INIT.lock().unwrap_or_else(PoisonError::into_inner);
    if tracing::dispatcher::has_been_set() {
        return Ok(false);
    }

    // Check if tracing is explicitly disabled
    if let Ok(val) = std::env::var("RUST_LOG")
        && (val.eq_ignore_ascii_case("off") || val.eq_ignore_ascii_case("none"))
    {
        return Ok(false);
    }

    // Create the filter layer
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|e| {
        if matches!(e.source(), Some(s) if s.is::<tracing_subscriber::filter::ParseError>()) {
            eprintln!("Could not parse `RUST_LOG` environment variable: {e}");
        }
        EnvFilter::new(default_level)
    });

    // Build and init the subscriber
    tracing_subscriber::registry()
        .with(filter)
        .with(transport_cap())
        .with(config.layer()?)
        .init();
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tracing_subscriber::Registry;

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bmp_tracing-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_log_file_that_cannot_be_opened_is_an_error_not_a_panic() {
        let dir = temp_dir("missing");
        let path = dir.join("no-such-dir").join("musigd.log");
        let result = LogConfig::File(path).layer::<Registry>();
        assert!(result.is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_log_file_is_appended_to_not_truncated() {
        let dir = temp_dir("append");
        let path = dir.join("musigd.log");
        fs::write(&path, "line of the previous run\n").unwrap();

        let layer = LogConfig::File(path.clone()).layer::<Registry>().unwrap();
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || tracing::info!("line of this run"));

        let log = fs::read_to_string(&path).unwrap();
        assert!(log.starts_with("line of the previous run\n"), "{log}");
        assert!(log.contains("line of this run"), "{log}");
        assert!(
            !log.contains('\u{1b}'),
            "no terminal colours in a file: {log}"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    /// SR-20, INV-0009-35: also at trace, and also when `RUST_LOG` names a transport module, the
    /// transport crates, which may print request headers, log at info at most.
    #[test]
    fn the_transport_crates_never_log_below_info() {
        let dir = temp_dir("cap");
        let path = dir.join("musigd.log");
        let subscriber = tracing_subscriber::registry()
            .with(EnvFilter::new("trace,h2::codec=trace,hyper=trace"))
            .with(transport_cap())
            .with(LogConfig::File(path.clone()).layer().unwrap());
        tracing::subscriber::with_default(subscriber, || {
            tracing::trace!(target: "h2::codec", "authorization: Bearer secret-token");
            tracing::debug!(target: "hyper::proto::h1", "secret-token");
            tracing::trace!(target: "tonic::transport", "secret-token");
            tracing::info!(target: "h2", "a transport line at info");
            tracing::trace!(target: "musigd", "a daemon line at trace");
        });
        let log = fs::read_to_string(&path).unwrap();
        assert!(!log.contains("secret-token"), "{log}");
        assert!(log.contains("a transport line at info"), "{log}");
        assert!(log.contains("a daemon line at trace"), "{log}");
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_as_the_log_file_is_refused() {
        let dir = temp_dir("link");
        let target = dir.join("target");
        fs::write(&target, "").unwrap();
        let link = dir.join("musigd.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(LogConfig::File(link).layer::<Registry>().is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_log_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = temp_dir("mode");
        let new = dir.join("new.log");
        let loose = dir.join("loose.log");
        fs::write(&loose, "").unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).unwrap();

        for path in [new, loose] {
            drop(LogConfig::File(path.clone()).layer::<Registry>().unwrap());
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", path.display());
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
