use std::fs;
use std::io::Write as _;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose;
use bdk_wallet::bitcoin::OutPoint;
use bdk_wallet::bitcoin::hex::DisplayHex as _;
use bdk_wallet::{ChangeSet, WalletPersister};
use rand::RngCore as _;
use rusqlite::types::Type;
use rusqlite::{Connection, ErrorCode, named_params};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::bmp_wallet::ImportedKey;

#[cfg(any(test, feature = "test-utils"))]
static MEMORY_SALT_STORE: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
> = std::sync::LazyLock::new(Default::default);

/// Where a wallet's `SQLite` database lives.
/// It could either leaves in memory or in a file
/// The Memory variant is reserve for unit-tests only.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DBStorage {
    File(PathBuf),
    #[cfg(any(test, feature = "test-utils"))]
    Memory(String),
}

pub type Result<T, E = PersistenceError> = std::result::Result<T, E>;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PersistenceError {
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("salt decode error: {0}")]
    SaltDecode(#[from] base64::DecodeError),
    #[error("no committed salt path for database {database}")]
    MissingSaltPath { database: String },
    #[error("no salt registered for in-memory database {name}")]
    MissingMemorySalt { name: String },
    #[error("no staged salt is available to commit")]
    MissingStagedSalt,
    /// SR-65: a wallet file or directory whose mode cannot be set, such as one owned by another
    /// user. The wallet does not open, as its files might be readable by others.
    #[error("cannot make {path:?} owner-only (mode {mode:o}): {source}")]
    OwnerOnly {
        path: PathBuf,
        mode: u32,
        source: std::io::Error,
    },
}

impl PersistenceError {
    /// The error for a log line, with a database error as [`without_sql`] puts it.
    pub(crate) fn without_sql(&self) -> String {
        match self {
            Self::Database(e) => without_sql(e),
            other => other.to_string(),
        }
    }
}

/// Keys `conn` with `key`, the value of `PRAGMA key`. A refused keying fails with its SQLite
/// result code alone ([`keying_failure`]), as its statement carries the key.
pub(crate) fn apply_key(conn: &Connection, key: &str) -> rusqlite::Result<()> {
    conn.pragma_update(None, "key", key)
        .map_err(|e| keying_failure(&e))
}

/// The error of a statement that keys a database, with no text of the statement: rusqlite
/// quotes the statement in some errors, SQLite a token of it in its message, and a string error
/// may hold its bytes. Only the SQLite result code is kept.
fn keying_failure(e: &rusqlite::Error) -> rusqlite::Error {
    let error = match e {
        rusqlite::Error::SqliteFailure(error, _) | rusqlite::Error::SqlInputError { error, .. } => {
            *error
        }
        _ => rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
    };
    rusqlite::Error::SqliteFailure(error, None)
}

/// `e` for a log line, its SQLite result code only: rusqlite quotes the statement in some errors,
/// and SQLite a token of it in its message, and the statements that key the wallet database
/// carry the key.
pub(crate) fn without_sql(e: &rusqlite::Error) -> String {
    match e {
        rusqlite::Error::SqliteFailure(error, _) | rusqlite::Error::SqlInputError { error, .. } => {
            error.to_string()
        }
        _ => "an error of the SQLite library".to_owned(),
    }
}

impl DBStorage {
    /// Build the storage for sub-wallets
    #[must_use]
    pub fn sibling(&self, file_name: &str) -> Self {
        match self {
            Self::File(path) => {
                tracing::debug!("Ignoring argument {file_name}");
                Self::File(path.clone())
            }
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(name) => Self::Memory(format!("{name}_{file_name}")),
        }
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn open_uri(&self) -> String {
        match self {
            Self::File(path) => path.to_string_lossy().into_owned(),
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(name) => format!("file:{name}?mode=memory&cache=shared"),
        }
    }

    pub fn db_exists(&self, db_name: &str) -> bool {
        match self {
            Self::File(path) => {
                let path = path.join(db_name);
                path.exists()
            }
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(_) => false,
        }
    }

    pub fn open(&self, db_name: &str) -> Result<Connection> {
        match self {
            Self::File(path) => {
                restrict_to_owner(path, db_name)?;
                Ok(Connection::open(path.join(db_name))?)
            }
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(_) => Ok(Connection::open_with_flags(
                self.open_uri(),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                    | rusqlite::OpenFlags::SQLITE_OPEN_URI,
            )?),
        }
    }

    /// Opens `db_name` with the raw `SQLCipher` key `key` (RW-19). A file that an earlier version
    /// wrote in plaintext is encrypted first, into a new file that then replaces it; a file that
    /// neither `key` nor plaintext opens is an error, and is left as it is. The connection is
    /// never a plaintext one. In-memory test databases are not encrypted.
    pub fn open_keyed(&self, db_name: &str, key: &[u8; 32]) -> Result<Connection> {
        let dir = match self {
            Self::File(dir) => dir,
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(_) => return self.open(db_name),
        };
        // Before the plaintext copy below, which takes the mode of the file it replaces.
        restrict_to_owner(dir, db_name)?;
        let path = dir.join(db_name);
        let raw_key = Zeroizing::new(format!("x'{}'", key.to_lower_hex_string()));
        match open_with_raw_key(&path, &raw_key) {
            Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == ErrorCode::NotADatabase => {
                encrypt_plaintext_db(&path, &raw_key)?;
                tracing::info!(db_name, "A plaintext wallet database was encrypted.");
                Ok(open_with_raw_key(&path, &raw_key)?)
            }
            opened => Ok(opened?),
        }
    }

    pub fn base_path(&self) -> Option<PathBuf> {
        match self {
            Self::File(p) => Some(p.clone()),
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(_) => None,
        }
    }

    //// Persist and return the persisted salt
    pub fn persist_salt(&self, db_name: &str) -> Result<Vec<u8>> {
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        match self {
            Self::File(dir) => {
                let full_p = self
                    .committed_salt_path(db_name)
                    .expect("file-backed storage should have a committed salt path");
                write_owner_only(&full_p, general_purpose::STANDARD.encode(salt).as_bytes())?;
                sync_dir(dir)?;
            }
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(name) => {
                MEMORY_SALT_STORE
                    .lock()
                    .unwrap()
                    .entry(name.clone())
                    .insert_entry(salt.to_vec());
            }
        }
        Ok(salt.to_vec())
    }

    pub fn load_salt(&self, db_name: &str) -> Result<Vec<u8>> {
        match self {
            Self::File(_) => {
                let salt_path = self.committed_salt_path(db_name).ok_or_else(|| {
                    PersistenceError::MissingSaltPath {
                        database: db_name.to_owned(),
                    }
                })?;
                let salt_str = fs::read_to_string(&salt_path)?;
                Ok(general_purpose::STANDARD.decode(salt_str.as_bytes())?)
            }
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(name) => MEMORY_SALT_STORE
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .ok_or_else(|| PersistenceError::MissingMemorySalt { name: name.clone() }),
        }
    }

    /// Removes the database `db_name`, its journal, its salt and any staged salt, after creating
    /// the wallet in it failed. Best effort: a file that cannot be removed is logged.
    pub fn remove_unfinished(&self, db_name: &str) {
        let Some(base) = self.base_path() else {
            return;
        };
        let files = [
            Some(base.join(db_name)),
            Some(base.join(format!("{db_name}-journal"))),
            self.committed_salt_path(db_name),
            self.staged_salt_path(db_name),
        ];
        for file in files.into_iter().flatten() {
            match fs::remove_file(&file) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    tracing::warn!(path = %file.display(), "Cannot remove an unfinished wallet file: {e}");
                }
            }
        }
    }

    /// Path to the staged salt file (`<db>.salt.new`) for file-backed storage.
    pub fn staged_salt_path(&self, db_name: &str) -> Option<PathBuf> {
        self.base_path()
            .map(|p| p.join(format!("{db_name}.salt.new")))
    }

    /// Path to the committed salt file (`<db>.salt`) for file-backed storage.
    pub fn committed_salt_path(&self, db_name: &str) -> Option<PathBuf> {
        self.base_path().map(|p| p.join(format!("{db_name}.salt")))
    }

    /// Writes a staged salt, its directory entry synced too: after the re-key it is the only salt
    /// that opens the database.
    pub fn write_staged_salt(&self, db_name: &str, salt: &[u8]) -> Result<()> {
        match self {
            Self::File(dir) => {
                let staged = self
                    .staged_salt_path(db_name)
                    .expect("file-backed storage should have a staged salt path");
                write_owner_only(&staged, general_purpose::STANDARD.encode(salt).as_bytes())?;
                sync_dir(dir)?;
                Ok(())
            }
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(name) => {
                let mut map = MEMORY_SALT_STORE.lock().unwrap();
                map.insert(format!("{name}.salt.new"), salt.to_vec());
                Ok(())
            }
        }
    }

    /// Read the staged salt if present. Returns `None` when there is no staged salt.
    pub fn read_staged_salt(&self, db_name: &str) -> Option<Vec<u8>> {
        match self {
            Self::File(_) => self.staged_salt_path(db_name).and_then(|staged| {
                fs::read_to_string(staged)
                    .ok()
                    .and_then(|s| general_purpose::STANDARD.decode(s.as_bytes()).ok())
            }),
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(name) => MEMORY_SALT_STORE
                .lock()
                .unwrap()
                .get(&format!("{name}.salt.new"))
                .cloned(),
        }
    }

    /// Whether a staged salt of `db_name` is on disk. One whose presence cannot be checked counts
    /// as there.
    pub(crate) fn has_staged_salt(&self, db_name: &str) -> bool {
        match self {
            Self::File(_) => self
                .staged_salt_path(db_name)
                .expect("file-backed storage should have a staged salt path")
                .try_exists()
                .unwrap_or(true),
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(name) => MEMORY_SALT_STORE
                .lock()
                .unwrap()
                .contains_key(&format!("{name}.salt.new")),
        }
    }

    /// A connection to `db_name` keyed by `passphrase`, the hex form of a key derived from the
    /// password, as the wallet database is keyed, checked to decrypt the first page.
    pub(crate) fn open_with_passphrase(
        &self,
        db_name: &str,
        passphrase: &str,
    ) -> Result<Connection> {
        Ok(keyed(self.open(db_name)?, passphrase)?)
    }

    /// A connection of its own on which every page of `db_name` that holds data proved to be on
    /// the key of `passphrase`, or `None`. `PRAGMA quick_check` reads through the pager: it takes
    /// the shared lock, plays back a hot journal and decrypts page 1, every b-tree and overflow
    /// page and the freelist trunk pages. It does not read the freelist leaf pages, which hold no
    /// data; that they are on the same key rests on the re-key, which rewrites every page in one
    /// write transaction, so a file is on one key or the other. Any failure proves nothing,
    /// a lock that another connection holds included. (`PRAGMA cipher_integrity_check` reads the
    /// file without a lock and ignores a hot journal, so it could prove a key the file is not
    /// settled on.) The check ends its read, so the connection holds no lock.
    pub(crate) fn proven_connection(&self, db_name: &str, passphrase: &str) -> Option<Connection> {
        let conn = self.open_with_passphrase(db_name, passphrase).ok()?;
        let check: String = conn
            .query_row("PRAGMA quick_check", [], |row| row.get(0))
            .ok()?;
        (check == "ok").then_some(conn)
    }

    /// Syncs the entries of the directory of the files, so that a file created, renamed or
    /// removed there is so on disk too.
    pub(crate) fn sync_entries(&self) -> Result<()> {
        match self {
            Self::File(dir) => Ok(sync_dir(dir)?),
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(_) => Ok(()),
        }
    }

    pub fn remove_staged_salt(&self, db_name: &str) {
        match self {
            Self::File(_) => {
                let staged = self
                    .staged_salt_path(db_name)
                    .expect("file-backed storage should have a staged salt path");
                let _ = fs::remove_file(staged);
            }
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(name) => {
                let mut map = MEMORY_SALT_STORE.lock().unwrap();
                map.remove(&format!("{name}.salt.new"));
            }
        }
    }

    /// Removes the staged salt once the directory is synced, after the file proved to be on the
    /// committed salt's key. A re-key that put it there, such as the undo of a failed rename,
    /// removed its journal without a directory sync. Were a power cut to keep the removal of the
    /// staged salt and lose that of the journal, the journal would roll the file back to the key
    /// of the salt just removed. So on a failed sync the staged salt stays for the next load,
    /// which tries both salts.
    pub(crate) fn remove_staged_salt_after_sync(&self, db_name: &str) -> Result<()> {
        self.sync_entries()?;
        self.remove_staged_salt(db_name);
        Ok(())
    }

    /// Commit a staged salt rename `<db>.salt.new` to `<db>.salt`, syncing the directory before
    /// and after.
    ///
    /// The re-key that put the file on the staged salt's key removed its journal without a
    /// directory sync. Were a power cut to keep the rename and lose that removal, the journal
    /// would roll the file back to the old key under the new salt, so a failed sync before the
    /// rename is an error, as is a failed rename; both normally leave the staged salt. A rename
    /// can also report an error after it took effect (a network filesystem), so the caller reads
    /// the committed salt back before it undoes anything. A failed sync after the rename is not
    /// an error: the committed salt is then the new one, and an error would make the caller undo
    /// the re-key; a rename that a power cut loses leaves the staged salt, whose entry was synced
    /// when it was written, for the next load.
    pub fn commit_staged_salt(&self, db_name: &str) -> Result<()> {
        match self {
            Self::File(dir) => {
                let staged = self
                    .staged_salt_path(db_name)
                    .expect("file-backed storage should have a staged salt path");
                let committed = self
                    .committed_salt_path(db_name)
                    .expect("file-backed storage should have a committed salt path");
                sync_dir(dir)?;
                fs::rename(staged, committed)?;
                if let Err(e) = sync_dir(dir) {
                    tracing::warn!("Cannot sync the wallet directory after the salt rename: {e}");
                }
                Ok(())
            }
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(name) => {
                let mut map = MEMORY_SALT_STORE.lock().unwrap();
                if let Some(s) = map.remove(&format!("{name}.salt.new")) {
                    map.insert(name.clone(), s);
                    Ok(())
                } else {
                    Err(PersistenceError::MissingStagedSalt)
                }
            }
        }
    }
}

/// Makes `dir` and the files of the database `db_name` in it owner-only, 0700 and 0600, as they
/// hold the encrypted seed and keys and the salt of their key (SR-65). The database file is
/// created here if it is missing, as `SQLite` would create it with the process umask; its
/// journals get its mode from `SQLite`. A file that an earlier version left readable by others
/// is tightened, and so is `dir`, whatever directory it is, each change with a warning that names
/// the path and both modes. The modes follow symlinks, so a symlinked wallet directory has its
/// target tightened. A mode that cannot be set (a file of another user, a filesystem without
/// modes, or one that accepts the change and keeps its own mode) is
/// [`PersistenceError::OwnerOnly`] with its path, and the wallet does not open.
#[cfg(unix)]
fn restrict_to_owner(dir: &Path, db_name: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let failed = |path: &Path, mode: u32| {
        let path = path.to_owned();
        move |source| PersistenceError::OwnerOnly { path, mode, source }
    };
    let set_mode = |path: &Path, permissions| fs::set_permissions(path, permissions);
    tighten(dir, 0o700, set_mode)?;
    let db = dir.join(db_name);
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&db)
    {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(failed(&db, 0o600)(e));
        }
        _ => {}
    }
    // A journal takes the database's mode when SQLite creates it, so only one left from an
    // earlier version, made while the database was readable by others, needs this. The wallet
    // does not use WAL mode, but WAL is a setting stored in the file, which another SQLite tool
    // may have set, so its `-wal` and `-shm` are tightened too.
    for suffix in ["", "-journal", "-wal", "-shm", ".salt", ".salt.new"] {
        tighten(&dir.join(format!("{db_name}{suffix}")), 0o600, set_mode)?;
    }
    Ok(())
}

/// Gives `path` the `mode` by `set_mode` unless it is missing or has it, and reads the mode back:
/// some filesystems accept a mode change and keep their fixed mode (CIFS without Unix extensions,
/// vfat). The warning comes only after the read-back shows the change.
#[cfg(unix)]
fn tighten(
    path: &Path,
    mode: u32,
    set_mode: impl Fn(&Path, fs::Permissions) -> std::io::Result<()>,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let failed = |source| PersistenceError::OwnerOnly {
        path: path.to_owned(),
        mode,
        source,
    };
    let mode_of = |meta: fs::Metadata| meta.permissions().mode() & 0o777;
    let old = match fs::metadata(path) {
        Ok(meta) => mode_of(meta),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(failed(e)),
    };
    if old == mode {
        return Ok(());
    }
    set_mode(path, fs::Permissions::from_mode(mode)).map_err(failed)?;
    let new = fs::metadata(path).map(mode_of).map_err(failed)?;
    if new != mode {
        let kept = format!("the filesystem kept mode {new:o}");
        return Err(failed(std::io::Error::other(kept)));
    }
    // Only on a change, so that an operator learns why a mode they set is gone.
    tracing::warn!(
        path = %path.display(),
        "Made a wallet path owner-only: mode {old:o} is now {mode:o}."
    );
    Ok(())
}

/// Changes nothing: off Unix the wallet files have the access that the ACL of their directory
/// gives, which the daemon does not check (SR-65 is Unix only).
#[cfg(not(unix))]
fn restrict_to_owner(_dir: &Path, _db_name: &str) -> Result<()> {
    Ok(())
}

/// Writes `contents` to `path`, synced, in a file that is owner-only before it holds them.
fn write_owner_only(path: &Path, contents: &[u8]) -> Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(path)?;
    // The mode above applies only to a file this call creates.
    #[cfg(unix)]
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

/// Syncs the entries of `dir`, so that a file created or renamed in it is still there after a
/// power cut.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if crate::bmp_wallet::rekey_faults::dir_sync_fails() {
        return Err(std::io::Error::other("the test failed the directory sync"));
    }
    fs::File::open(dir)?.sync_all()
}

/// Does nothing: off Unix `File::open` cannot open a directory. So there a power cut can lose
/// the entry of a new or renamed salt, and with it, after a password change, the only salt of
/// the database's key. Windows needs a sync of its own (a directory handle opened with
/// `FILE_FLAG_BACKUP_SEMANTICS`) before the daemon ships for it.
#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

/// A connection to `path` with `raw_key`, checked to decrypt the file.
fn open_with_raw_key(path: &Path, raw_key: &str) -> rusqlite::Result<Connection> {
    keyed(Connection::open(path)?, raw_key)
}

/// `conn` with `key`, the value of `PRAGMA key`, checked to decrypt the first page.
fn keyed(conn: Connection, key: &str) -> rusqlite::Result<Connection> {
    apply_key(&conn, key)?;
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    })?;
    Ok(conn)
}

/// Replaces the plaintext database at `path` by an encrypted copy, written beside it first and
/// then renamed over it, so a crash leaves either file whole. The copy gets the mode of the file
/// it replaces. Fails, with nothing changed, if `path` is not a plaintext database. The blocks of
/// the plaintext file are freed, not overwritten, so they may stay readable on the disk.
fn encrypt_plaintext_db(path: &Path, raw_key: &str) -> Result<()> {
    let plain = Connection::open(path)?;
    plain.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    })?;
    let encrypted = path.with_extension("db3.encrypting");
    for stale in [
        encrypted.clone(),
        encrypted.with_extension("encrypting-journal"),
    ] {
        match fs::remove_file(stale) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
    }
    create_with_mode_of(path, &encrypted)?;
    let user_version: i64 = plain.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    plain.execute(
        "ATTACH DATABASE ?1 AS encrypted KEY ?2",
        rusqlite::params![encrypted.to_string_lossy(), raw_key],
    )?;
    plain.query_row("SELECT sqlcipher_export('encrypted')", [], |_| Ok(()))?;
    plain.pragma_update(
        Some(rusqlite::DatabaseName::Attached("encrypted")),
        "user_version",
        user_version,
    )?;
    plain.execute("DETACH DATABASE encrypted", [])?;
    drop(plain);
    fs::File::open(&encrypted)?.sync_all()?;
    fs::rename(&encrypted, path)?;
    if let Some(dir) = path.parent() {
        sync_dir(dir)?;
    }
    Ok(())
}

/// Creates the empty file `copy` with the mode of `original`, as SQLite would create it with the
/// process umask, which may let others read it.
#[cfg(unix)]
fn create_with_mode_of(original: &Path, copy: &Path) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let mode = fs::metadata(original)?.permissions().mode() & 0o777;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(copy)?;
    Ok(())
}

#[cfg(not(unix))]
fn create_with_mode_of(_original: &Path, _copy: &Path) -> Result<()> {
    Ok(())
}

impl From<&Path> for DBStorage {
    fn from(p: &Path) -> Self {
        Self::File(p.to_path_buf())
    }
}

pub struct BMPDatabase<C: BMPWalletPersister> {
    storage: DBStorage,
    conn: C,
    closed: bool,
}

impl<C: BMPWalletPersister> BMPDatabase<C> {
    pub const fn new(storage: DBStorage, conn: C) -> Self {
        Self {
            storage,
            conn,
            closed: false,
        }
    }

    pub const fn storage(&self) -> &DBStorage {
        &self.storage
    }

    /// Whether [`BMPDatabase::close`] closed the connection and nothing reopened it.
    pub(crate) const fn is_closed(&self) -> bool {
        self.closed
    }
}

impl BMPDatabase<Connection> {
    /// A connection to an empty in-memory database that refuses every write, for
    /// [`Self::close`]. It is made apart from the close, so that the close cannot fail.
    pub(crate) fn stand_in() -> Result<Connection> {
        let conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "query_only", true)?;
        Ok(conn)
    }

    /// Closes the connection to the database, with `stand_in` from [`Self::stand_in`] in its
    /// place until [`Self::reopen`], so nothing reaches the file. A connection that fails to
    /// close is kept open by rusqlite with what it holds, but nothing uses it any more, and a
    /// lock it keeps only makes a later proof of the file's key fail.
    pub(crate) fn close(&mut self, stand_in: Connection) {
        let conn = std::mem::replace(&mut self.conn, stand_in);
        self.closed = true;
        if let Err((_, e)) = conn.close() {
            tracing::warn!("Closing the wallet database failed: {e}");
        }
    }

    pub(crate) fn reopen(&mut self, conn: Connection) {
        self.conn = conn;
        self.closed = false;
    }
}

impl<C: BMPWalletPersister> Deref for BMPDatabase<C> {
    type Target = C;
    fn deref(&self) -> &C {
        &self.conn
    }
}

impl<C: BMPWalletPersister> DerefMut for BMPDatabase<C> {
    fn deref_mut(&mut self) -> &mut C {
        &mut self.conn
    }
}

pub trait BMPWalletPersister: WalletPersister {
    type DB;

    fn new(db_location: DBStorage, db_name: &str) -> Result<Self::DB>;

    fn init(db: &mut Self::DB, imported_keys_table: &str, seeds_table_name: &str) -> Result<()>;

    fn persist_seed_phrase(
        db: &mut Self::DB,
        seeds_table_name: &str,
        seed_phrase: &str,
    ) -> Result<()>;

    fn load_imported_key_rows(
        db: &mut Self::DB,
        keys_table_name: &str,
    ) -> Result<Vec<(String, String)>>;

    fn persist_imported_keys(
        db: &mut Self::DB,
        keys_table_name: &str,
        keys: &[&ImportedKey],
    ) -> Result<()>;

    fn get_seed_phrase(db: &Self::DB, seeds_table_name: &str) -> Result<String>;

    fn has_seed_phrase(db: &Self::DB, seeds_table_name: &str) -> Result<bool>;

    fn persist_staged_changes(db: &mut Self::DB, cs: &ChangeSet) -> Result<()>;

    /// Creates the address reservation table unless it exists, so that wallets made before it
    /// get it on load.
    fn init_reserved_addresses(db: &mut Self::DB, table: &str) -> Result<()>;

    /// Every reservation row as `(external index, released)`.
    fn load_reserved_addresses(db: &mut Self::DB, table: &str) -> Result<Vec<(u32, bool)>>;

    fn store_reserved_address(
        db: &mut Self::DB,
        table: &str,
        index: u32,
        released: bool,
    ) -> Result<()>;

    /// Creates the table of the last address index handed out per keychain, if needed.
    fn init_address_cursors(db: &mut Self::DB, table: &str) -> Result<()>;

    /// Every row as `(keychain, index)`, the keychain 0 for external and 1 for internal.
    fn load_address_cursors(db: &mut Self::DB, table: &str) -> Result<Vec<(u8, u32)>>;

    fn store_address_cursor(db: &mut Self::DB, table: &str, keychain: u8, index: u32)
    -> Result<()>;

    /// Creates the table of coins held for trades unless it exists, so that wallets made before
    /// it get it on load.
    fn init_coin_reservations(db: &mut Self::DB, table: &str) -> Result<()>;

    /// Every row as `(outpoint, owner)`.
    fn load_coin_reservations(db: &mut Self::DB, table: &str) -> Result<Vec<(OutPoint, String)>>;

    /// Adds a row for `owner` per outpoint, all in one transaction.
    fn store_coin_reservations(
        db: &mut Self::DB,
        table: &str,
        owner: &str,
        outpoints: &[OutPoint],
    ) -> Result<()>;

    /// Deletes every row of `owner`.
    fn delete_coin_reservations(db: &mut Self::DB, table: &str, owner: &str) -> Result<()>;
}

impl BMPWalletPersister for Connection {
    type DB = Self;

    fn new(db_location: DBStorage, db_name: &str) -> Result<Self::DB> {
        db_location.open(db_name)
    }

    fn persist_staged_changes(db: &mut Self::DB, cs: &ChangeSet) -> Result<()> {
        Ok(Self::persist(db, cs)?)
    }

    fn init(db: &mut Self::DB, imported_keys_table: &str, seeds_table_name: &str) -> Result<()> {
        let create_imported_keys_table = format!(
            "CREATE TABLE {imported_keys_table} ( \
                    key TEXT PRIMARY KEY NOT NULL,
                    descriptor TEXT NOT NULL
                ) STRICT"
        );

        let create_seeds_table = format!(
            "CREATE TABLE {seeds_table_name} ( \
                    seed TEXT PRIMARY KEY NOT NULL
                ) STRICT"
        );

        let query = format!("{create_imported_keys_table}; {create_seeds_table}");

        let trx = db.transaction()?;

        trx.execute_batch(&query)?;
        trx.commit()?;
        Ok(())
    }

    fn persist_seed_phrase(
        db: &mut Self::DB,
        seeds_table_name: &str,
        seed_phrase: &str,
    ) -> Result<()> {
        let trx = db.transaction()?;
        {
            let mut stmt = trx.prepare(&format!(
                "INSERT INTO {seeds_table_name}(seed) VALUES(:seed)"
            ))?;

            stmt.execute(named_params! {
                ":seed": seed_phrase
            })?;
        }

        trx.commit()?;
        Ok(())
    }

    fn load_imported_key_rows(
        db: &mut Self::DB,
        keys_table_name: &str,
    ) -> Result<Vec<(String, String)>> {
        let mut imported_key_rows = vec![];

        let mut statement =
            db.prepare(&format!("SELECT key, descriptor FROM {keys_table_name}"))?;

        let row_iter = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>("key")?,
                row.get::<_, String>("descriptor")?,
            ))
        })?;

        for row in row_iter {
            imported_key_rows.push(row?);
        }

        Ok(imported_key_rows)
    }

    fn persist_imported_keys(
        db: &mut Self::DB,
        keys_table_name: &str,
        keys: &[&ImportedKey],
    ) -> Result<()> {
        let db_trx = db.transaction()?;
        {
            let mut statement = db_trx.prepare_cached(&format!(
                "INSERT OR IGNORE INTO {keys_table_name} (key, descriptor) \
                 VALUES (:key, :descriptor)"
            ))?;

            for key in keys {
                let secret = Zeroizing::new(key.secret().serialize());
                let secret_hex = Zeroizing::new(secret.to_lower_hex_string());
                statement.execute(named_params! {
                    ":key": secret_hex.as_str(),
                    ":descriptor": key.descriptor().to_string(),
                })?;
            }
        }

        db_trx.commit()?;
        Ok(())
    }

    fn get_seed_phrase(db: &Self::DB, seeds_table_name: &str) -> Result<String> {
        let mnemonic =
            db.query_row(&format!("SELECT seed FROM {seeds_table_name}"), (), |row| {
                row.get::<_, String>("seed")
            })?;

        Ok(mnemonic)
    }

    fn has_seed_phrase(db: &Self::DB, seeds_table_name: &str) -> Result<bool> {
        let mut stmt = db.prepare(&format!("SELECT 1 FROM {seeds_table_name}"))?;
        Ok(stmt.exists([])?)
    }

    fn init_reserved_addresses(db: &mut Self::DB, table: &str) -> Result<()> {
        db.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {table} ( \
                idx INTEGER PRIMARY KEY NOT NULL, \
                released INTEGER NOT NULL \
            ) STRICT"
        ))?;
        Ok(())
    }

    fn load_reserved_addresses(db: &mut Self::DB, table: &str) -> Result<Vec<(u32, bool)>> {
        let mut statement = db.prepare(&format!("SELECT idx, released FROM {table}"))?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, u32>("idx")?, row.get::<_, bool>("released")?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn store_reserved_address(
        db: &mut Self::DB,
        table: &str,
        index: u32,
        released: bool,
    ) -> Result<()> {
        db.execute(
            &format!("INSERT OR REPLACE INTO {table} (idx, released) VALUES (:idx, :released)"),
            named_params! { ":idx": index, ":released": released },
        )?;
        Ok(())
    }

    fn init_address_cursors(db: &mut Self::DB, table: &str) -> Result<()> {
        db.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {table} ( \
                keychain INTEGER PRIMARY KEY NOT NULL, \
                idx INTEGER NOT NULL \
            ) STRICT"
        ))?;
        Ok(())
    }

    fn load_address_cursors(db: &mut Self::DB, table: &str) -> Result<Vec<(u8, u32)>> {
        let mut statement = db.prepare(&format!("SELECT keychain, idx FROM {table}"))?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, u8>("keychain")?, row.get::<_, u32>("idx")?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn store_address_cursor(
        db: &mut Self::DB,
        table: &str,
        keychain: u8,
        index: u32,
    ) -> Result<()> {
        db.execute(
            &format!("INSERT OR REPLACE INTO {table} (keychain, idx) VALUES (:keychain, :idx)"),
            named_params! { ":keychain": keychain, ":idx": index },
        )?;
        Ok(())
    }

    fn init_coin_reservations(db: &mut Self::DB, table: &str) -> Result<()> {
        db.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS {table} ( \
                outpoint TEXT PRIMARY KEY NOT NULL, \
                owner TEXT NOT NULL \
            ) STRICT"
        ))?;
        Ok(())
    }

    fn load_coin_reservations(db: &mut Self::DB, table: &str) -> Result<Vec<(OutPoint, String)>> {
        let mut statement = db.prepare(&format!("SELECT outpoint, owner FROM {table}"))?;
        let rows = statement.query_map([], |row| {
            let outpoint = row.get::<_, String>("outpoint")?.parse().map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(0, Type::Text, Box::new(e))
            })?;
            Ok((outpoint, row.get::<_, String>("owner")?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn store_coin_reservations(
        db: &mut Self::DB,
        table: &str,
        owner: &str,
        outpoints: &[OutPoint],
    ) -> Result<()> {
        let trx = db.transaction()?;
        {
            let mut statement = trx.prepare(&format!(
                "INSERT INTO {table} (outpoint, owner) VALUES (:outpoint, :owner)"
            ))?;
            for outpoint in outpoints {
                statement.execute(
                    named_params! { ":outpoint": outpoint.to_string(), ":owner": owner },
                )?;
            }
        }
        trx.commit()?;
        Ok(())
    }

    fn delete_coin_reservations(db: &mut Self::DB, table: &str, owner: &str) -> Result<()> {
        db.execute(
            &format!("DELETE FROM {table} WHERE owner = :owner"),
            named_params! { ":owner": owner },
        )?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    /// The keying of a database fails with the SQLite result code alone: its statement and the
    /// token that SQLite quotes from it carry the key, and the error may reach a log or a client.
    #[test]
    fn a_keying_error_keeps_no_text_of_its_statement() -> anyhow::Result<()> {
        let conn = Connection::open_in_memory()?;
        let error = conn
            .prepare("SELECT x'5ec7e7' FROM no_such_table_5ec7e7")
            .expect_err("no such table");
        let failed = PersistenceError::from(keying_failure(&error));
        let shown = format!("{failed} {failed:?}");
        assert!(!shown.contains("5ec7e7"), "{shown}");
        assert!(
            matches!(
                failed,
                PersistenceError::Database(rusqlite::Error::SqliteFailure(_, None))
            ),
            "{shown}"
        );
        Ok(())
    }

    /// A keying that SQLite refuses fails with no text of its key. A NUL in the key ends the
    /// statement for SQLite, which then quotes the open string literal, the key, in its message.
    #[test]
    fn a_refused_keying_keeps_no_text_of_its_key() -> anyhow::Result<()> {
        let conn = Connection::open_in_memory()?;
        let failed = apply_key(&conn, "5ec7e7\0").expect_err("an open string literal");
        let shown = format!("{failed} {failed:?}");
        assert!(!shown.contains("5ec7e7"), "{shown}");
        Ok(())
    }

    /// The wallet databases are keyed through [`apply_key`] alone, outside the tests, so that
    /// every keying error leaves out the key.
    #[test]
    fn the_wallet_databases_are_keyed_through_apply_key_only() {
        let keying = ["(None, ", "\"key\""].concat();
        for (file, source, sites) in [
            ("persisted.rs", include_str!("persisted.rs"), 1),
            ("bmp_wallet.rs", include_str!("bmp_wallet.rs"), 0),
        ] {
            assert_eq!(source.matches(keying.as_str()).count(), sites, "{file}");
        }
    }

    /// A statement that keys the database carries the key, so a log line of its error leaves
    /// out the statement and the token that SQLite quotes from it.
    #[test]
    fn an_error_for_the_log_quotes_no_sql() -> anyhow::Result<()> {
        let conn = Connection::open_in_memory()?;
        let error = conn
            .prepare("SELECT x'5ec7e7' FROM no_such_table_5ec7e7")
            .expect_err("no such table");
        assert!(error.to_string().contains("5ec7e7"), "{error}");
        let logged = without_sql(&error);
        assert!(!logged.contains("5ec7e7"), "{logged}");
        assert!(
            !PersistenceError::from(error)
                .without_sql()
                .contains("5ec7e7")
        );
        Ok(())
    }

    /// SR-65: a filesystem that accepts a mode change and keeps its own mode leaves the file
    /// readable by others, so the wallet does not open. A test cannot mount such a filesystem
    /// without root, so the mode change here does nothing instead.
    #[test]
    fn a_mode_the_filesystem_does_not_keep_is_an_error_naming_the_path() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("wallet.db3");
        fs::write(&path, b"")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        let error = tighten(&path, 0o600, |_, _| Ok(())).expect_err("the mode did not take");
        assert!(
            matches!(&error, PersistenceError::OwnerOnly { path: p, mode: 0o600, .. } if *p == path),
            "{error:?}"
        );
        assert!(error.to_string().contains("kept mode 644"), "{error}");

        tighten(&path, 0o600, |p, m| fs::set_permissions(p, m))?;
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        Ok(())
    }
}
