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

    pub fn open(&self, db_name: &str) -> rusqlite::Result<Connection> {
        match self {
            Self::File(path) => {
                let path = path.join(db_name);
                Connection::open(path)
            }
            #[cfg(any(test, feature = "test-utils"))]
            Self::Memory(_) => Connection::open_with_flags(
                self.open_uri(),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                    | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                    | rusqlite::OpenFlags::SQLITE_OPEN_URI,
            ),
        }
    }

    /// Opens `db_name` with the raw `SQLCipher` key `key` (RW-19). A file that an earlier version
    /// wrote in plaintext is encrypted first, into a new file that then replaces it; a file that
    /// neither `key` nor plaintext opens is an error, and is left as it is. The connection is
    /// never a plaintext one. In-memory test databases are not encrypted.
    pub fn open_keyed(&self, db_name: &str, key: &[u8; 32]) -> Result<Connection> {
        let Self::File(dir) = self else {
            return Ok(self.open(db_name)?);
        };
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
            Self::File(_) => {
                let full_p = self
                    .committed_salt_path(db_name)
                    .expect("file-backed storage should have a committed salt path");
                fs::write(full_p, general_purpose::STANDARD.encode(salt))?;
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

    /// Write a staged salt
    pub fn write_staged_salt(&self, db_name: &str, salt: &[u8]) -> Result<()> {
        match self {
            Self::File(_) => {
                let staged = self
                    .staged_salt_path(db_name)
                    .expect("file-backed storage should have a staged salt path");
                let mut staged_salt_file = fs::File::create(&staged)?;
                staged_salt_file.write_all(general_purpose::STANDARD.encode(salt).as_bytes())?;
                staged_salt_file.sync_all()?;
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

    /// Commit a staged salt rename `<db>.salt.new` to `<db>.salt`
    pub fn commit_staged_salt(&self, db_name: &str) -> Result<()> {
        match self {
            Self::File(_) => {
                let staged = self
                    .staged_salt_path(db_name)
                    .expect("file-backed storage should have a staged salt path");
                let committed = self
                    .committed_salt_path(db_name)
                    .expect("file-backed storage should have a committed salt path");
                fs::rename(staged, committed)?;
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

/// A connection to `path` with `raw_key`, checked to decrypt the file.
fn open_with_raw_key(path: &Path, raw_key: &str) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "key", raw_key)?;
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
        fs::File::open(dir)?.sync_all()?;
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
}

impl<C: BMPWalletPersister> BMPDatabase<C> {
    pub const fn new(storage: DBStorage, conn: C) -> Self {
        Self { storage, conn }
    }

    pub const fn storage(&self) -> &DBStorage {
        &self.storage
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
        Ok(db_location.open(db_name)?)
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
