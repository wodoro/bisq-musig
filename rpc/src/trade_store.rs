//! The daemon's trade store (ADR-0004 D2, D3): one `SQLCipher` database beside the wallet's,
//! keyed from the wallet seed, with one row per trade and the durable outbox of the chain engine.
//! Every write is one transaction that is on disk before it returns, as the pragmas of D2 make
//! SQLite sync each commit.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::{Amount, FeeRate, Transaction, Txid, consensus};
use bdk_wallet::rusqlite::{
    self, Connection, ErrorCode, OptionalExtension as _, TransactionBehavior, params,
};
use chain::ChainApiError;
use chain::observe::Submission;
use prost::Message as _;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::chain_engine::{Outbox, OutboxEntry};
use crate::pb::trade_store as pb;
use crate::runtime::blocking;

/// The store's file in the daemon's data directory.
pub const STORE_FILE: &str = "musig_trades.db3";

/// The statement that keys the connection with `key` as a raw key. It is built in one wiped
/// buffer of its final size: `format!`, a hex string or `pragma_update` would each leave an
/// unwiped heap copy of the key on our side (`SQLCipher` keeps its own).
fn key_pragma(key: &[u8; 32]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    const HEAD: &str = "PRAGMA key='x''";
    const TAIL: &str = "'''";
    let mut sql = Zeroizing::new(String::with_capacity(
        HEAD.len() + 2 * key.len() + TAIL.len(),
    ));
    sql.push_str(HEAD);
    for byte in key {
        sql.push(char::from(HEX[usize::from(byte >> 4)]));
        sql.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    sql.push_str(TAIL);
    sql
}

/// Runs the keying statement `sql` on `conn`. Its error is dropped: SQLite may quote the
/// statement, and so the key, back in it, and the error ends up in the log.
fn apply_key(conn: &Connection, sql: &str) -> Result<()> {
    conn.execute_batch(sql).map_err(|_| StoreError::Keying)
}

/// The schema this build writes, in `PRAGMA user_version`.
const SCHEMA_VERSION: i64 = 1;

/// The durability settings of ADR-0004 D2, with the value each reads back as.
const PRAGMAS: [(&str, &str, &str); 4] = [
    ("journal_mode", "DELETE", "delete"),
    ("synchronous", "EXTRA", "3"),
    ("fullfsync", "ON", "1"),
    ("secure_delete", "ON", "1"),
];

#[derive(Error, Debug)]
#[non_exhaustive]
pub enum StoreError {
    #[error("the trade store key does not open the trade store")]
    WrongKey,
    #[error("the trade store key could not be applied")]
    Keying,
    #[error("trade store pragma {0} reads back as {1}")]
    Pragma(&'static str, String),
    #[error("trade store schema version {0} is newer than this daemon's ({SCHEMA_VERSION})")]
    NewerSchema(i64),
    #[error("trade store row {0} is malformed")]
    MalformedRow(&'static str),
    #[error("the trade's stored row is not the one this daemon last wrote")]
    Stale,
    #[error("trade store: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("trade store file: {0}")]
    Io(#[from] std::io::Error),
}

type Result<T, E = StoreError> = std::result::Result<T, E>;

/// The lifecycle of a trade row (ADR-0004 D3, D5). `void` and `erased` are not built yet.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RowStatus {
    /// Created by `InitTrade`, before `SignDepositTx` committed. Holds no secret.
    Setup,
    /// Committed from `Deposit` on.
    Live,
    /// A setup that a restart, the client or `SETUP_TTL` ended.
    Aborted,
}

impl RowStatus {
    const fn name(self) -> &'static str {
        match self {
            Self::Setup => "setup",
            Self::Live => "live",
            Self::Aborted => "aborted",
        }
    }

    fn of(name: &str) -> Option<Self> {
        [Self::Setup, Self::Live, Self::Aborted]
            .into_iter()
            .find(|s| s.name() == name)
    }
}

/// One trade row to write.
pub struct TradeRow<'a> {
    pub trade_id: &'a str,
    pub role: &'a str,
    pub network: &'a str,
    pub state: &'a str,
    pub error_state: Option<&'a str>,
    pub state_seq: u64,
    pub status: RowStatus,
    /// The encoded `TradeRecord`; empty for a new setup row, whose `SetupRecord` is written by
    /// [`TradeStore::write_setup_record`].
    pub record: &'a [u8],
}

/// One trade row as read.
pub struct StoredTrade {
    pub trade_id: String,
    pub status: RowStatus,
    pub state_seq: u64,
    pub record: Zeroizing<Vec<u8>>,
}

/// A row with a value that this daemon never writes, by its first such column. It is left as it is.
#[derive(Debug, Eq, PartialEq)]
pub struct UnreadableRow {
    pub rowid: i64,
    /// `None` if the trade's id cannot be read either.
    pub trade_id: Option<String>,
    pub column: &'static str,
}

/// A row as far as it can be read. A fault of the whole store is an error of the read instead.
pub type RowRead<T> = Result<T, UnreadableRow>;

/// The open store. Its connection is used by one caller at a time.
pub struct TradeStore {
    conn: Mutex<Connection>,
}

impl TradeStore {
    /// Opens or creates the store in `dir` with `key`. A key that does not open an existing store
    /// fails with [`StoreError::WrongKey`] before anything is written. The file gets mode 0600
    /// and `dir` 0700 on Unix (ADR-0004 D2), and the store refuses to run if a durability pragma
    /// does not read back as set, or if its schema is newer than this build's. A row it reads
    /// counts as committed only once [`Self::sync`] succeeded.
    pub fn open(dir: &Path, key: &[u8; 32]) -> Result<Self> {
        restrict_dir(dir)?;
        let path = dir.join(STORE_FILE);
        create_private_file(&path)?;
        let conn = Connection::open(&path)?;
        restrict_file(&path)?;
        Self::with_connection(conn, key)
    }

    fn with_connection(conn: Connection, key: &[u8; 32]) -> Result<Self> {
        Self::keyed_by(conn, &key_pragma(key))
    }

    /// [`Self::with_connection`] with the keying statement `keying`.
    fn keyed_by(conn: Connection, keying: &str) -> Result<Self> {
        apply_key(&conn, keying)?;
        let checked = conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
            r.get::<_, i64>(0)
        });
        match checked {
            Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == ErrorCode::NotADatabase => {
                return Err(StoreError::WrongKey);
            }
            checked => checked?,
        };
        for (name, value, _) in PRAGMAS {
            conn.pragma_update_and_check(None, name, value, |_| Ok(()))
                .optional()?;
        }
        check_pragmas(&conn)?;
        migrate(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Makes what is on disk durable. A commit whose last sync failed left its row and the unlink
    /// of its journal in the page cache, where a power loss can still take them back, also after a
    /// restart. A transaction that changes the header and sets it back is journaled and synced
    /// like any commit, and with it the directory.
    pub fn sync(&self) -> Result<()> {
        blocking(|| {
            let mut conn = self.conn();
            let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.pragma_update(None, "user_version", version.wrapping_add(1))?;
            tx.pragma_update(None, "user_version", version)?;
            tx.commit()?;
            Ok(())
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every trade row. One that cannot be read takes none of the others with it.
    pub fn trades(&self) -> Result<Vec<RowRead<StoredTrade>>> {
        self.read_all(
            "SELECT rowid, trade_id, status, state_seq, record FROM trades",
            stored_trade,
        )
    }

    /// The row of one trade, if it has one.
    pub fn trade(&self, trade_id: &str) -> Result<Option<StoredTrade>> {
        let row = self
            .conn()
            .query_row(
                "SELECT rowid, trade_id, status, state_seq, record FROM trades WHERE trade_id = ?1",
                params![trade_id],
                stored_trade,
            )
            .optional()?;
        row.transpose()
            .map_err(|bad| StoreError::MalformedRow(bad.column))
    }

    /// Every row that `sql` selects, as `map` reads it. A page that does not authenticate fails
    /// the read.
    fn read_all<T>(
        &self,
        sql: &str,
        map: fn(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let rows = tx
            .prepare(sql)?
            .query_map([], map)?
            .collect::<rusqlite::Result<_>>()?;
        // For its page alone: SQLCipher gives a page that does not authenticate as zeros, with the
        // error at the next page that the same transaction reads, and the last row reads none.
        tx.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))?;
        tx.commit()?;
        Ok(rows)
    }

    /// Writes `row` in one transaction, in place of the row with `state_seq` `expected`, or as a
    /// new row for `None`. If the stored row is another one, nothing is written and the commit
    /// fails with [`StoreError::Stale`], so a writer with an old view of a trade, such as a
    /// second daemon on the same directory, never puts it back to an earlier state.
    pub fn commit(&self, row: &TradeRow<'_>, expected: Option<u64>) -> Result<()> {
        blocking(|| self.write_row(row, expected, false))
    }

    /// [`Self::commit`] of `row` over the same row as stored, which a commit that failed may have
    /// written without its last sync. A stored row with another record is [`StoreError::Stale`]. An
    /// UPDATE that leaves the row's bytes as they are changes no page, and SQLite then syncs
    /// nothing, so the transaction first changes the row and then writes it back.
    pub fn rewrite(&self, row: &TradeRow<'_>) -> Result<()> {
        blocking(|| self.write_row(row, Some(row.state_seq), true))
    }

    fn write_row(&self, row: &TradeRow<'_>, expected: Option<u64>, rewrite: bool) -> Result<()> {
        let state_seq = sql_seq(row.state_seq)?;
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let values = params![
            row.trade_id,
            row.role,
            row.network,
            row.state,
            row.error_state,
            state_seq,
            row.status.name(),
            row.record,
        ];
        let written = match expected {
            None => tx.execute(
                "INSERT INTO trades (trade_id, role, protocol_version, network, state, \
                 error_state, state_seq, status, record) VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7, \
                 ?8) ON CONFLICT (trade_id) DO NOTHING",
                values,
            )?,
            Some(expected) => {
                let mut values = values.to_vec();
                let expected = sql_seq(expected)?;
                values.push(&expected);
                let aborted = RowStatus::Aborted.name();
                values.push(&aborted);
                if rewrite {
                    // Only the very row found: a rewrite never stands in for a commit.
                    let changed = tx.execute(
                        "UPDATE trades SET record = x'' WHERE trade_id = ?1 AND state_seq = ?2 \
                         AND status <> ?3 AND record = ?4",
                        params![row.trade_id, expected, aborted, row.record],
                    )?;
                    if changed != 1 {
                        return Err(StoreError::Stale);
                    }
                }
                // An aborted setup never goes on: a step that took the trade before its abort
                // finds the row stale (ADR-0004 D5).
                tx.execute(
                    "UPDATE trades SET role = ?2, network = ?3, state = ?4, error_state = ?5, \
                     state_seq = ?6, status = ?7, record = ?8 WHERE trade_id = ?1 AND \
                     state_seq = ?9 AND status <> ?10",
                    values.as_slice(),
                )?
            }
        };
        if written != 1 {
            return Err(StoreError::Stale);
        }
        tx.commit()?;
        Ok(())
    }

    /// Writes the encoded `SetupRecord` of a setup row in place of its record (D5); its status
    /// and `state_seq` stay. Returns false, writing nothing, for a row that is not a setup.
    pub fn write_setup_record(&self, trade_id: &str, record: &[u8]) -> Result<bool> {
        let changed = blocking(|| {
            self.conn().execute(
                "UPDATE trades SET record = ?2 WHERE trade_id = ?1 AND status = ?3",
                params![trade_id, record, RowStatus::Setup.name()],
            )
        })?;
        Ok(changed == 1)
    }

    /// Empties the record of an aborted setup row once the coins it lists are released (D5).
    /// Returns false, writing nothing, for a row that is not aborted.
    pub fn clear_aborted_record(&self, trade_id: &str) -> Result<bool> {
        let changed = blocking(|| {
            self.conn().execute(
                "UPDATE trades SET record = ?2 WHERE trade_id = ?1 AND status = ?3",
                params![trade_id, [0u8; 0], RowStatus::Aborted.name()],
            )
        })?;
        Ok(changed == 1)
    }

    /// Marks the row of a setup as aborted (D5), by a restart, the client or `SETUP_TTL`; its
    /// record, which lists the coins to release, stays. A row that is no longer a setup is left
    /// alone, as a second writer on the file may have taken the trade on; returns whether the
    /// row was aborted.
    pub fn abort_setup(&self, trade_id: &str) -> Result<bool> {
        let changed = blocking(|| {
            self.conn().execute(
                "UPDATE trades SET status = ?2 WHERE trade_id = ?1 AND status = ?3",
                params![trade_id, RowStatus::Aborted.name(), RowStatus::Setup.name()],
            )
        })?;
        Ok(changed == 1)
    }

    /// [`Self::abort_setup`] once more for a row already `aborted`, which an abort whose call
    /// failed may have written without its last sync. The transaction changes the row and writes
    /// it back, so SQLite journals and syncs it. Returns false, writing nothing, for a row that
    /// is not aborted.
    pub fn rewrite_abort(&self, trade_id: &str) -> Result<bool> {
        blocking(|| {
            let mut conn = self.conn();
            let tx = conn.transaction()?;
            let (setup, aborted) = (RowStatus::Setup.name(), RowStatus::Aborted.name());
            let sql = "UPDATE trades SET status = ?2 WHERE trade_id = ?1 AND status = ?3";
            if tx.execute(sql, params![trade_id, setup, aborted])? != 1 {
                return Ok(false);
            }
            tx.execute(sql, params![trade_id, aborted, setup])?;
            tx.commit()?;
            Ok(true)
        })
    }

    /// Makes every later trade commit fail, as a full disk would.
    #[cfg(test)]
    pub(crate) fn fail_commits(&self) -> Result<()> {
        self.conn().execute_batch(
            "CREATE TEMP TRIGGER fail_inserts BEFORE INSERT ON main.trades \
             BEGIN SELECT RAISE(FAIL, 'injected failure'); END;
             CREATE TEMP TRIGGER fail_updates BEFORE UPDATE ON main.trades \
             BEGIN SELECT RAISE(FAIL, 'injected failure'); END;",
        )?;
        Ok(())
    }

    /// Makes every later commit of a trade into a state whose stored name starts with `prefix`
    /// fail, so that a step's earlier commits go through.
    #[cfg(test)]
    pub(crate) fn fail_commits_to(&self, prefix: &str) -> Result<()> {
        self.conn().execute_batch(&format!(
            "CREATE TEMP TRIGGER fail_state_updates BEFORE UPDATE ON main.trades \
             WHEN substr(NEW.state, 1, {}) = '{prefix}' \
             BEGIN SELECT RAISE(FAIL, 'injected failure'); END;",
            prefix.len()
        ))?;
        Ok(())
    }

    /// Runs `sql` on the store's connection, to damage or repair it in a test.
    #[cfg(test)]
    pub(crate) fn execute_for_test(&self, sql: &str) -> Result<()> {
        self.conn().execute_batch(sql)?;
        Ok(())
    }

    /// The one text value that `sql` selects.
    #[cfg(test)]
    pub(crate) fn text_for_test(&self, sql: &str) -> Result<String> {
        Ok(self.conn().query_row(sql, [], |row| row.get(0))?)
    }

    /// Lets trade commits succeed again after [`Self::fail_commits`] or [`Self::fail_commits_to`].
    #[cfg(test)]
    pub(crate) fn heal_commits(&self) -> Result<()> {
        self.conn().execute_batch(
            "DROP TRIGGER IF EXISTS temp.fail_inserts; DROP TRIGGER IF EXISTS temp.fail_updates;
             DROP TRIGGER IF EXISTS temp.fail_state_updates;",
        )?;
        Ok(())
    }

    /// Every outbox entry that loads, and the trades of the rows that do not. Such a row is
    /// logged and left in the table, rather than failing the store, as that would stop every
    /// trade, including the defensive broadcasts of the others.
    pub(crate) fn outbox_entries(&self) -> Result<Restored> {
        let mut restored = Restored::default();
        let mut unloaded = vec![];
        for row in self.read_all(
            "SELECT rowid, txid, trade_id, entry FROM outbox",
            stored_entry,
        )? {
            match row {
                Ok(StoredEntry {
                    mut entry,
                    misfiled,
                }) => {
                    if let Some(Misfiled { rowid, trade_id }) = misfiled {
                        // The driver of a trade reads the entries of its id only. Which of the
                        // two ids was damaged is told only if one of them is no stored trade's.
                        if let Some(id) = trade_id {
                            if self.has_trade(&id)? && !self.has_trade(&entry.trade_id)? {
                                entry.trade_id = id;
                            }
                        }
                        tracing::error!(
                            trade_id = entry.trade_id,
                            txid = %entry.txid(),
                            rowid,
                            "An outbox row and its entry name two trades: the tx is sent."
                        );
                        restored.misfiled = true;
                    }
                    restored.entries.push(entry);
                }
                Err(row) => unloaded.push(row),
            }
        }
        let loaded: BTreeSet<_> = restored.entries.iter().map(OutboxEntry::txid).collect();
        for row in unloaded {
            let queued_anew = row.set_aside_for.is_some_and(|txid| loaded.contains(&txid));
            tracing::error!(
                trade_ids = ?row.trade_ids(),
                txid = row
                    .entry
                    .as_ref()
                    .map(|(_, txid)| tracing::field::display(txid)),
                rowid = row.rowid,
                column = row.column,
                queued_anew,
                "An outbox entry does not load: it is not sent."
            );
            let mut trades = vec![];
            // Once the tx that was queued over it has left, a row that holds another one says
            // only that the other's trade misses that: its own trade misses nothing.
            if row.set_aside_for.is_none() || queued_anew || row.entry.is_none() {
                trades.push((row.trade_id, queued_anew));
            }
            trades.extend(
                row.entry
                    .map(|(id, txid)| (Some(id), loaded.contains(&txid))),
            );
            for (trade, is_queued) in trades {
                if is_queued {
                    restored.set_aside.insert(trade);
                } else {
                    restored.damaged.insert(trade);
                }
            }
        }
        Ok(restored)
    }

    /// Whether there is a row of this trade id, readable or not.
    fn has_trade(&self, trade_id: &str) -> Result<bool> {
        let found = self.conn().query_row(
            "SELECT EXISTS (SELECT 1 FROM trades WHERE trade_id = ?1)",
            params![trade_id],
            |row| row.get(0),
        )?;
        Ok(found)
    }

    fn put_outbox(&self, entry: &OutboxEntry) -> Result<()> {
        blocking(|| self.write_outbox(entry))
    }

    fn write_outbox(&self, entry: &OutboxEntry) -> Result<()> {
        let record = outbox_record(entry)?.encode_to_vec();
        let txid = entry.txid().to_byte_array();
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        set_aside(&tx, &txid)?;
        tx.execute(
            "INSERT OR REPLACE INTO outbox (txid, trade_id, entry) VALUES (?1, ?2, ?3)",
            params![txid.as_slice(), entry.trade_id, record],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Deletes the row of `txid`, with those that were set aside for it and do not decode. One that
    /// holds another tx is all that says that the trade of that one misses it.
    fn remove_outbox(&self, txid: Txid) -> Result<()> {
        blocking(|| self.delete_outbox(&txid.to_byte_array()))
    }

    fn delete_outbox(&self, txid: &[u8; 32]) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let set_aside = tx
            .prepare(
                "SELECT rowid, txid, trade_id, entry FROM outbox WHERE txid > ?1 AND txid < ?2",
            )?
            .query_map(params![txid.as_slice(), set_aside_end(txid)], stored_entry)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        tx.execute(
            "DELETE FROM outbox WHERE txid = ?1",
            params![txid.as_slice()],
        )?;
        for row in set_aside.into_iter().filter_map(Result::err) {
            if row.entry.is_none() {
                tx.execute("DELETE FROM outbox WHERE rowid = ?1", params![row.rowid])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

/// Moves a row under `txid` that does not load to a key that is no txid and begins with this one.
/// It is all that says, at a later start, that a tx which is not known may spend coins of its
/// trade: no lock and no hold may end for it.
fn set_aside(conn: &Connection, txid: &[u8; 32]) -> Result<()> {
    let row = conn
        .query_row(
            "SELECT rowid, txid, trade_id, entry FROM outbox WHERE txid = ?1",
            params![txid.as_slice()],
            stored_entry,
        )
        .optional()?;
    let Some(Err(row)) = row else {
        return Ok(());
    };
    let longest: usize = conn.query_row(
        "SELECT max(length(txid)) FROM outbox WHERE txid >= ?1 AND txid < ?2",
        params![txid.as_slice(), set_aside_end(txid)],
        |row| row.get(0),
    )?;
    let mut key = txid.to_vec();
    key.resize(longest + 1, 0);
    conn.execute(
        "UPDATE outbox SET txid = ?2 WHERE rowid = ?1",
        params![row.rowid, key],
    )?;
    Ok(())
}

/// The key after the last that [`set_aside`] gives a row for `txid`. A range takes the pages of
/// its own keys only, where a term over the column takes those of every key.
fn set_aside_end(txid: &[u8; 32]) -> Vec<u8> {
    [&txid[..], &[1]].concat()
}

fn stored_trade(row: &rusqlite::Row<'_>) -> rusqlite::Result<RowRead<StoredTrade>> {
    let rowid = row.get(0)?;
    let trade_id = text(row, 1)?;
    let status = text(row, 2)?.as_deref().and_then(RowStatus::of);
    let state_seq = row.get_ref(3)?.as_i64().ok();
    let state_seq = state_seq.and_then(|seq| u64::try_from(seq).ok());
    let record = row.get_ref(4)?.as_blob().ok();
    let record = record.map(|bytes| Zeroizing::new(bytes.to_vec()));
    Ok(match (trade_id, status, state_seq, record) {
        (Some(trade_id), Some(status), Some(state_seq), Some(record)) => Ok(StoredTrade {
            trade_id,
            status,
            state_seq,
            record,
        }),
        (trade_id, status, state_seq, _) => Err(UnreadableRow {
            rowid,
            column: match (&trade_id, status, state_seq) {
                (None, ..) => "trade_id",
                (_, None, _) => "status",
                (.., None) => "state_seq",
                _ => "record",
            },
            trade_id,
        }),
    })
}

/// An outbox entry as read.
struct StoredEntry {
    entry: OutboxEntry,
    misfiled: Option<Misfiled>,
}

/// The row of an entry that names another trade.
struct Misfiled {
    rowid: i64,
    trade_id: Option<String>,
}

/// An outbox row whose tx is not sent. It is left as it is.
struct UnloadedEntry {
    rowid: i64,
    /// That of the row. It and that of the entry may miss their tx: which of the two was damaged
    /// is not known.
    trade_id: Option<String>,
    /// The trade and the txid of the entry if it decodes; the row's are never taken for them.
    entry: Option<(String, Txid)>,
    /// The tx that was queued anew over the row, see [`set_aside`].
    set_aside_for: Option<Txid>,
    column: &'static str,
}

impl UnloadedEntry {
    /// The trades that the row names, `None` for an id that cannot be read.
    fn trade_ids(&self) -> BTreeSet<Option<&str>> {
        let mut ids = BTreeSet::from([self.trade_id.as_deref()]);
        ids.extend(self.entry.as_ref().map(|(id, _)| Some(id.as_str())));
        ids
    }
}

/// The outbox entry of a row, which is kept under its txid: one under another txid could not be
/// removed, and would be sent again after each restart. The row's trade id withholds no tx.
fn stored_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<StoredEntry, UnloadedEntry>> {
    let rowid = row.get(0)?;
    let txid = row.get_ref(1)?.as_blob().ok();
    let set_aside_for = txid.and_then(|key| match key.split_at_checked(Txid::LEN) {
        Some((txid, [_, ..])) => Txid::from_slice(txid).ok(),
        _ => None,
    });
    let trade_id = text(row, 2)?;
    let entry = row.get_ref(3)?.as_blob().ok();
    let Some(entry) = entry.and_then(|bytes| outbox_entry_of(bytes).ok()) else {
        return Ok(Err(UnloadedEntry {
            rowid,
            trade_id,
            entry: None,
            set_aside_for,
            column: "entry",
        }));
    };
    Ok(if txid == Some(entry.txid().as_byte_array()) {
        let misfiled =
            (trade_id.as_ref() != Some(&entry.trade_id)).then_some(Misfiled { rowid, trade_id });
        Ok(StoredEntry { entry, misfiled })
    } else {
        Err(UnloadedEntry {
            rowid,
            trade_id,
            entry: Some((entry.trade_id.clone(), entry.txid())),
            set_aside_for,
            column: "txid",
        })
    })
}

/// The text in column `index`, `None` for a value that is none.
fn text(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<Option<String>> {
    Ok(row.get_ref(index)?.as_str().ok().map(str::to_owned))
}

fn sql_seq(state_seq: u64) -> Result<i64> {
    i64::try_from(state_seq).map_err(|_| StoreError::MalformedRow("state_seq"))
}

/// Fails unless every pragma of [`PRAGMAS`] reads back with its value (INV-0004-23).
fn check_pragmas(conn: &Connection) -> Result<()> {
    for (name, _, expected) in PRAGMAS {
        let actual = conn.query_row(&format!("PRAGMA {name}"), [], |row| {
            row.get::<_, rusqlite::types::Value>(0)
        })?;
        let actual = match actual {
            rusqlite::types::Value::Integer(i) => i.to_string(),
            rusqlite::types::Value::Text(t) => t.to_lowercase(),
            other => format!("{other:?}"),
        };
        if actual != expected {
            return Err(StoreError::Pragma(name, actual));
        }
    }
    Ok(())
}

/// Creates the schema of a new store; refuses one newer than [`SCHEMA_VERSION`].
fn migrate(conn: &Connection) -> Result<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    match version {
        0 => {
            conn.execute_batch(
                "BEGIN;
                 CREATE TABLE trades (
                     trade_id TEXT PRIMARY KEY NOT NULL,
                     role TEXT NOT NULL,
                     protocol_version INTEGER NOT NULL,
                     network TEXT NOT NULL,
                     state TEXT NOT NULL,
                     error_state TEXT,
                     state_seq INTEGER NOT NULL,
                     status TEXT NOT NULL,
                     record BLOB NOT NULL
                 );
                 CREATE TABLE outbox (
                     txid BLOB PRIMARY KEY NOT NULL,
                     trade_id TEXT NOT NULL,
                     entry BLOB NOT NULL
                 );
                 PRAGMA user_version = 1;
                 COMMIT;",
            )?;
            Ok(())
        }
        SCHEMA_VERSION => Ok(()),
        newer => Err(StoreError::NewerSchema(newer)),
    }
}

#[cfg(unix)]
fn restrict_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_dir(_dir: &Path) -> Result<()> {
    Ok(())
}

/// Creates the store file with mode 0600 if it is missing, so it is never readable by others.
#[cfg(unix)]
fn create_private_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(not(unix))]
fn create_private_file(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn restrict_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_file(_path: &Path) -> Result<()> {
    Ok(())
}

fn outbox_record(entry: &OutboxEntry) -> Result<pb::OutboxEntry> {
    let (tx, child) = match &entry.submission {
        Submission::Single(tx) => (tx, None),
        Submission::Package { parent, child } => (parent, Some(consensus::serialize(child))),
        _ => return Err(StoreError::MalformedRow("outbox submission")),
    };
    Ok(pb::OutboxEntry {
        trade_id: entry.trade_id.clone(),
        tx: consensus::serialize(tx),
        child,
        parent_fee_rate: entry.parent_fee_rate.map(FeeRate::to_sat_per_kwu),
        package_fee: entry.package_fee.map(Amount::to_sat),
    })
}

fn outbox_entry_of(bytes: &[u8]) -> Result<OutboxEntry> {
    let record =
        pb::OutboxEntry::decode(bytes).map_err(|_| StoreError::MalformedRow("outbox entry"))?;
    let tx = |bytes: &[u8]| {
        consensus::deserialize::<Transaction>(bytes)
            .map_err(|_| StoreError::MalformedRow("outbox tx"))
    };
    let submission = match &record.child {
        None => Submission::Single(tx(&record.tx)?),
        Some(child) => Submission::Package {
            parent: tx(&record.tx)?,
            child: tx(child)?,
        },
    };
    Ok(OutboxEntry {
        trade_id: record.trade_id,
        submission,
        parent_fee_rate: record.parent_fee_rate.map(FeeRate::from_sat_per_kwu),
        // Kept for a package only, so that a damaged record never prices the replacement of a
        // single tx.
        package_fee: record
            .package_fee
            .filter(|_| record.child.is_some())
            .map(Amount::from_sat),
    })
}

/// The outbox entries an earlier run left in the store.
#[derive(Debug, Default, PartialEq)]
pub struct Restored {
    pub entries: Vec<OutboxEntry>,
    /// The trades that may miss an entry that does not load, which is not sent; `None` for one
    /// that cannot be told.
    pub damaged: BTreeSet<Option<String>>,
    /// The trades of such entries whose tx is queued from another row: none is missing, but the
    /// entry that does not load may spend other coins.
    pub set_aside: BTreeSet<Option<String>>,
    /// Whether an entry was read from a row that names another trade.
    pub misfiled: bool,
}

impl Restored {
    /// Whether every entry loaded, from a row with its trade id.
    pub fn all_loaded(&self) -> bool {
        self.damaged.is_empty() && self.set_aside.is_empty() && !self.misfiled
    }
}

/// The engine's [`Outbox`] over the trade store (ADR-0005 D8): a put is durable before it
/// returns. Until the store is attached, which needs the open wallet, a put fails; no trade can
/// queue a tx before then, as the `Musig` calls wait for the store.
#[derive(Default)]
pub struct StoreOutbox {
    store: Mutex<Option<Arc<TradeStore>>>,
    entries: Mutex<BTreeMap<Txid, OutboxEntry>>,
}

impl StoreOutbox {
    /// Puts the store under the outbox and returns what an earlier run left in it.
    pub fn attach(&self, store: Arc<TradeStore>) -> Result<Restored> {
        let restored = store.outbox_entries()?;
        let mut entries = self.mirror();
        for entry in &restored.entries {
            entries.insert(entry.txid(), entry.clone());
        }
        *self.store.lock().unwrap_or_else(PoisonError::into_inner) = Some(store);
        Ok(restored)
    }

    fn store(&self) -> Option<Arc<TradeStore>> {
        self.store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn mirror(&self) -> MutexGuard<'_, BTreeMap<Txid, OutboxEntry>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Error, Debug)]
#[error("the trade store is locked until the wallet is open")]
pub struct StoreLocked;

impl Outbox for StoreOutbox {
    fn put(&self, entry: OutboxEntry) -> Result<(), ChainApiError> {
        let store = self
            .store()
            .ok_or_else(|| ChainApiError::backend(StoreLocked))?;
        store.put_outbox(&entry).map_err(ChainApiError::backend)?;
        self.mirror().insert(entry.txid(), entry);
        Ok(())
    }

    fn entries(&self) -> Vec<OutboxEntry> {
        self.mirror().values().cloned().collect()
    }

    fn remove(&self, txid: Txid) {
        if let Some(store) = self.store() {
            if let Err(e) = store.remove_outbox(txid) {
                // Kept in the store, the entry is sent again after a restart and then dropped
                // again, which is harmless.
                tracing::warn!(%txid, error = %e, "An outbox entry could not be removed.");
            }
        }
        self.mirror().remove(&txid);
    }
}

#[cfg(test)]
impl TradeStore {
    /// Renames a table, so that a test can make a later read of it fail.
    pub(crate) fn rename_table_for_test(&self, from: &str, to: &str) -> Result<()> {
        self.conn()
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
pub(crate) use failing_dir_sync::FailingDirSync;

/// Makes SQLite's sync of a directory fail, through the system call overrides that its unix VFS
/// has for fault injection. The sync is the last part of a commit, when its row is written.
#[cfg(all(test, unix))]
mod failing_dir_sync {
    use std::ffi::{CStr, OsStr, c_char, c_int};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, MutexGuard, Once, OnceLock, PoisonError};
    use std::{io, mem, ptr};

    use bdk_wallet::rusqlite::ffi;

    /// How SQLite opens the directory of a file, to sync it.
    type OpenDirectory = unsafe extern "C" fn(*const c_char, *mut c_int) -> c_int;
    /// How SQLite passes any of its system calls.
    type SystemCall = unsafe extern "C" fn();

    static SQLITES: OnceLock<OpenDirectory> = OnceLock::new();
    static FAILING: Mutex<Vec<PathBuf>> = Mutex::new(vec![]);

    fn failing() -> MutexGuard<'static, Vec<PathBuf>> {
        FAILING.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every sync of one directory by SQLite fails while this lives.
    pub(crate) struct FailingDirSync(PathBuf);

    impl FailingDirSync {
        pub(crate) fn new(dir: &Path) -> io::Result<Self> {
            static OVERRIDDEN: Once = Once::new();
            OVERRIDDEN.call_once(override_open_directory);
            // As SQLite names the files in it.
            let dir = dir.canonicalize()?;
            failing().push(dir.clone());
            Ok(Self(dir))
        }
    }

    impl Drop for FailingDirSync {
        fn drop(&mut self) {
            failing().retain(|dir| *dir != self.0);
        }
    }

    /// Puts [`open_directory`] in the place of SQLite's own, for the whole process and for good.
    fn override_open_directory() {
        let name = c"openDirectory".as_ptr();
        // SAFETY: the default VFS of SQLite on unix is static and has both functions, and the
        // system call of this name has the type `OpenDirectory`. The write is not synchronised
        // with other tests' threads, which read the pointer as they sync a directory: a data race,
        // tolerated in a test, on one aligned pointer whose old and new values are both good.
        unsafe {
            let vfs = ffi::sqlite3_vfs_find(ptr::null());
            let get = (*vfs).xGetSystemCall.expect("a unix VFS");
            let set = (*vfs).xSetSystemCall.expect("a unix VFS");
            let sqlites = get(vfs, name).expect("SQLite's own");
            SQLITES.get_or_init(|| mem::transmute::<SystemCall, OpenDirectory>(sqlites));
            let ours = mem::transmute::<OpenDirectory, SystemCall>(open_directory);
            assert_eq!(set(vfs, name, Some(ours)), ffi::SQLITE_OK);
        }
    }

    unsafe extern "C" fn open_directory(file: *const c_char, fd: *mut c_int) -> c_int {
        // SAFETY: SQLite passes the path of a file, with a NUL at its end, and a place for the
        // file descriptor, which it closes.
        unsafe {
            let path = Path::new(OsStr::from_bytes(CStr::from_ptr(file).to_bytes()));
            if path
                .parent()
                .is_some_and(|dir| failing().iter().any(|f| f == dir))
            {
                // The fsync of no file fails. An error from here would not do: SQLite goes on
                // without the sync then. It only logs that the close fails too.
                *fd = -1;
                return ffi::SQLITE_OK;
            }
            SQLITES
                .get()
                .map_or(ffi::SQLITE_CANTOPEN, |sqlites| sqlites(file, fd))
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;

    use bdk_wallet::bitcoin::hex::DisplayHex as _;
    use bdk_wallet::bitcoin::{Amount, absolute, transaction};

    use super::*;
    use crate::protocol::trade_tests::Trade;

    type Result<T, E = anyhow::Error> = std::result::Result<T, E>;

    const KEY: [u8; 32] = [0x5a; 32];

    fn row<'a>(trade_id: &'a str, state_seq: u64, record: &'a [u8]) -> TradeRow<'a> {
        TradeRow {
            trade_id,
            role: "SellerAsMaker",
            network: "regtest",
            state: "Deposit",
            error_state: None,
            state_seq,
            status: RowStatus::Live,
            record,
        }
    }

    fn tx(value: u64) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![],
            output: vec![bdk_wallet::bitcoin::TxOut {
                value: Amount::from_sat(value),
                script_pubkey: bdk_wallet::bitcoin::ScriptBuf::new(),
            }],
        }
    }

    fn entry(trade_id: &str, value: u64) -> OutboxEntry {
        OutboxEntry {
            trade_id: trade_id.to_owned(),
            submission: Submission::Single(tx(value)),
            parent_fee_rate: Some(FeeRate::from_sat_per_kwu(1_000)),
            package_fee: None,
        }
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn a_store_keyed_by_a_pragma_update_opens_with_the_same_key() -> Result<()> {
        // Stores on disk were keyed through `pragma_update` with the key as an `x'..'` string.
        let dir = tempfile::tempdir()?;
        let conn = Connection::open(dir.path().join(STORE_FILE))?;
        conn.pragma_update(None, "key", format!("x'{}'", KEY.to_lower_hex_string()))?;
        conn.execute_batch("CREATE TABLE keyed (x INTEGER)")?;
        drop(conn);

        let store = TradeStore::open(dir.path(), &KEY)?;
        assert_eq!(store.trades()?.len(), 0);
        let wrong = TradeStore::open(dir.path(), &[0xa5; 32]);
        assert!(
            matches!(wrong, Err(StoreError::WrongKey)),
            "{:?}",
            wrong.err()
        );
        Ok(())
    }

    #[test]
    fn a_keying_statement_that_fails_reports_no_part_of_the_key() -> Result<()> {
        use std::fmt::Write as _;

        let marker = [0x3c; 32].to_lower_hex_string();
        let conn = Connection::open_in_memory()?;
        // Unterminated, so SQLite refuses it and may quote it back. Through the open of the
        // store, so that a keying that bypasses the mapping fails here too.
        let failed = TradeStore::keyed_by(conn, &format!("PRAGMA key='x''{marker}''"));
        let Err(e @ StoreError::Keying) = failed else {
            panic!("a malformed keying statement was accepted");
        };
        let mut report = format!("{e} {e:?}");
        let mut source = std::error::Error::source(&e);
        while let Some(s) = source {
            write!(report, " {s} {s:?}")?;
            source = s.source();
        }
        assert!(!report.contains(&marker[..16]), "{report}");
        Ok(())
    }

    #[test]
    fn the_key_pragma_holds_the_key_as_lower_case_hex_and_is_built_without_growing() {
        let key: [u8; 32] = std::array::from_fn(|i| u8::try_from(i * 8 + 3).expect("small"));
        let sql = key_pragma(&key);
        assert_eq!(
            sql.as_str(),
            format!("PRAGMA key='x''{}'''", key.to_lower_hex_string())
        );
        assert_eq!(
            sql.len(),
            sql.capacity(),
            "one allocation of the final size"
        );
    }

    #[test]
    fn a_store_reopens_with_its_key_only() -> Result<()> {
        // INV-0004-05: a wrong key is a typed error and leaves the file as it was.
        let dir = tempfile::tempdir()?;
        let store = TradeStore::open(dir.path(), &KEY)?;
        store.commit(&row("t1", 1, b"record one"), None)?;
        drop(store);
        let before = fs::read(dir.path().join(STORE_FILE))?;

        let wrong = TradeStore::open(dir.path(), &[0xa5; 32]);
        assert!(
            matches!(wrong, Err(StoreError::WrongKey)),
            "{:?}",
            wrong.err()
        );
        assert_eq!(fs::read(dir.path().join(STORE_FILE))?, before);

        let store = TradeStore::open(dir.path(), &KEY)?;
        let trades = store.trades()?;
        assert_eq!(trades.len(), 1);
        let trade = trades[0].as_ref().expect("readable");
        assert_eq!((trade.trade_id.as_str(), trade.state_seq), ("t1", 1));
        assert_eq!(trade.status, RowStatus::Live);
        assert_eq!(&**trade.record, b"record one");
        Ok(())
    }

    #[test]
    fn an_unreadable_row_is_named_and_takes_no_other_row_with_it() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = TradeStore::open(dir.path(), &KEY)?;
        store.commit(&row("t1", 1, b"one"), None)?;
        for (trade_id, damage, column) in [
            (None, "trade_id = x'ff'", "trade_id"),
            (None, "trade_id = CAST(x'ff' AS TEXT)", "trade_id"),
            (Some("t2"), "status = 'x'", "status"),
            (Some("t2"), "state_seq = -1", "state_seq"),
            (Some("t2"), "record = 'x'", "record"),
            (Some("t2"), "record = 1, state_seq = 'x'", "state_seq"),
            (Some("t2"), "state_seq = 'x', status = 1", "status"),
            (None, "status = 1, trade_id = x''", "trade_id"),
        ] {
            store.commit(&row("t2", 1, b"a secret"), None)?;
            store.execute_for_test(&format!("UPDATE trades SET {damage} WHERE trade_id = 't2'"))?;
            let mut trades = store.trades()?;
            assert_eq!(trades.len(), 2, "{damage}");
            let bad = trades.pop().and_then(Result::err).expect("unreadable");
            let expected = UnreadableRow {
                rowid: 2,
                trade_id: trade_id.map(str::to_owned),
                column,
            };
            assert_eq!(bad, expected, "{damage}");
            let good = trades.pop().and_then(Result::ok).expect("readable");
            assert_eq!((&*good.trade_id, &**good.record), ("t1", &b"one"[..]));
            if trade_id.is_some() {
                assert!(
                    matches!(store.trade("t2"), Err(StoreError::MalformedRow(c)) if c == column),
                    "{damage}"
                );
            }
            store.execute_for_test("DELETE FROM trades WHERE rowid = 2")?;
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_commit_whose_directory_sync_fails_is_an_error_and_is_written() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = TradeStore::open(dir.path(), &KEY)?;
        store.commit(&row("t1", 1, b"one"), None)?;
        let fault = FailingDirSync::new(dir.path())?;
        let failed = store.commit(&row("t1", 2, b"two"), Some(1));
        let Err(StoreError::Sql(rusqlite::Error::SqliteFailure(e, _))) = failed else {
            anyhow::bail!("not an SQLite error: {failed:?}");
        };
        assert_eq!(e.extended_code, rusqlite::ffi::SQLITE_IOERR_DIR_FSYNC);
        let seq = |store: &TradeStore| store.trade("t1").map(|t| t.map(|t| t.state_seq));
        assert_eq!(seq(&store)?, Some(2));
        // An open reads the row, which counts as committed only once a sync succeeded: the sync
        // fails while the fault lasts, and leaves the connection usable.
        let reopened = TradeStore::open(dir.path(), &KEY)?;
        assert_eq!(seq(&reopened)?, Some(2));
        let synced = reopened.sync();
        let Err(StoreError::Sql(rusqlite::Error::SqliteFailure(e, _))) = synced else {
            anyhow::bail!("a sync under the fault: {synced:?}");
        };
        assert_eq!(e.extended_code, rusqlite::ffi::SQLITE_IOERR_DIR_FSYNC);
        drop(fault);
        reopened.sync()?;
        assert_eq!(seq(&reopened)?, Some(2));
        drop(reopened);
        let stale = store.commit(&row("t1", 2, b"two"), Some(1));
        assert!(matches!(stale, Err(StoreError::Stale)), "{stale:?}");
        store.commit(&row("t1", 3, b"three"), Some(2))?;
        Ok(())
    }

    /// A rewrite writes back the very row it finds, so it never stands in for a commit.
    #[test]
    fn a_rewrite_of_a_row_with_another_record_is_stale_and_writes_nothing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = TradeStore::open(dir.path(), &KEY)?;
        store.commit(&row("t1", 1, b"one"), None)?;
        let foreign = store.rewrite(&row("t1", 1, b"other"));
        assert!(matches!(foreign, Err(StoreError::Stale)), "{foreign:?}");
        let record = |store: &TradeStore| store.trade("t1").map(|t| t.map(|t| t.record.to_vec()));
        assert_eq!(record(&store)?, Some(b"one".to_vec()));
        store.rewrite(&row("t1", 1, b"one"))?;
        assert_eq!(record(&store)?, Some(b"one".to_vec()));
        Ok(())
    }

    #[test]
    fn a_commit_replaces_the_row_and_an_abort_ends_only_a_setup() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = TradeStore::open(dir.path(), &KEY)?;
        store.commit(&row("t1", 1, b"one"), None)?;
        store.commit(&row("t1", 2, b"two"), Some(1))?;
        store.commit(
            &TradeRow {
                status: RowStatus::Setup,
                ..row("t2", 0, b"")
            },
            None,
        )?;
        assert!(!store.abort_setup("t1")?, "a live row is not a setup");
        assert!(store.abort_setup("t2")?);
        let t1 = store.trade("t1")?.expect("a row");
        assert_eq!((t1.state_seq, &**t1.record), (2, &b"two"[..]));
        assert_eq!(t1.status, RowStatus::Live);
        assert_eq!(
            store.trade("t2")?.map(|t| t.status),
            Some(RowStatus::Aborted)
        );
        assert!(store.trade("t3")?.is_none());
        assert_eq!(store.trades()?.len(), 2);
        Ok(())
    }

    #[test]
    fn a_setup_row_lists_its_coins_until_its_abort_released_them_and_never_goes_live() -> Result<()>
    {
        // ADR-0004 D5: the coins stay listed through the abort, are emptied only on request, and
        // an aborted row takes no commit of the trade going on, as one from a step that held the
        // trade from before the abort would be.
        let dir = tempfile::tempdir()?;
        let store = TradeStore::open(dir.path(), &KEY)?;
        let setup = TradeRow {
            status: RowStatus::Setup,
            state: "Init",
            ..row("t1", 0, b"")
        };
        store.commit(&setup, None)?;
        store.commit(&row("live", 1, b"one"), None)?;
        assert!(store.write_setup_record("t1", b"coins")?);
        assert!(!store.write_setup_record("live", b"coins")?, "not a setup");
        assert!(!store.clear_aborted_record("t1")?, "not aborted yet");
        assert!(store.abort_setup("t1")?);
        assert!(!store.write_setup_record("t1", b"other")?, "aborted");
        let aborted = store.trade("t1")?.expect("a row");
        assert_eq!(
            (aborted.status, aborted.state_seq, &**aborted.record),
            (RowStatus::Aborted, 0, &b"coins"[..])
        );
        assert!(matches!(
            store.commit(&row("t1", 1, b"signed"), Some(0)),
            Err(StoreError::Stale)
        ));
        assert!(store.clear_aborted_record("t1")?);
        let aborted = store.trade("t1")?.expect("a row");
        assert_eq!(
            (aborted.status, &**aborted.record),
            (RowStatus::Aborted, &b""[..])
        );
        let live = store.trade("live")?.expect("a row");
        assert_eq!(
            (live.status, &**live.record),
            (RowStatus::Live, &b"one"[..])
        );
        Ok(())
    }

    #[test]
    fn a_commit_from_an_old_view_of_the_trade_writes_nothing() -> Result<()> {
        // A second writer on the same file, as a second daemon on one directory would be: its
        // commits fail with `Stale` and the newer row stays.
        let dir = tempfile::tempdir()?;
        let first = TradeStore::open(dir.path(), &KEY)?;
        let second = TradeStore::open(dir.path(), &KEY)?;
        first.commit(&row("t1", 1, b"one"), None)?;
        first.commit(&row("t1", 2, b"two"), Some(1))?;
        for (stale, expected) in [
            (row("t1", 1, b"old"), None),
            (row("t1", 2, b"old"), Some(1)),
        ] {
            assert!(matches!(
                second.commit(&stale, expected),
                Err(StoreError::Stale)
            ));
        }
        let trades = second.trades()?;
        assert_eq!(trades.len(), 1);
        let trade = trades[0].as_ref().expect("readable");
        assert_eq!((trade.state_seq, &**trade.record), (2, &b"two"[..]));
        Ok(())
    }

    #[test]
    fn the_store_is_private_and_durable() -> Result<()> {
        // INV-0004-23: the pragmas read back as set, and a store whose pragma differs is
        // refused; the file is 0600 and its directory 0700.
        let dir = tempfile::tempdir()?;
        #[cfg(unix)]
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755))?;
        let store = TradeStore::open(dir.path(), &KEY)?;
        check_pragmas(&store.conn())?;
        #[cfg(unix)]
        {
            let mode = |p: &Path| fs::metadata(p).map(|m| m.permissions().mode() & 0o777);
            assert_eq!(mode(&dir.path().join(STORE_FILE))?, 0o600);
            assert_eq!(mode(dir.path())?, 0o700);
        }

        store.conn().pragma_update(None, "synchronous", "NORMAL")?;
        assert!(matches!(
            check_pragmas(&store.conn()),
            Err(StoreError::Pragma("synchronous", value)) if value == "1"
        ));
        Ok(())
    }

    #[test]
    fn a_newer_schema_is_refused_with_no_write() -> Result<()> {
        // INV-0004-08, first sentence.
        let dir = tempfile::tempdir()?;
        let store = TradeStore::open(dir.path(), &KEY)?;
        store.conn().pragma_update(None, "user_version", 2)?;
        drop(store);
        let before = fs::read(dir.path().join(STORE_FILE))?;
        assert!(matches!(
            TradeStore::open(dir.path(), &KEY),
            Err(StoreError::NewerSchema(2))
        ));
        assert_eq!(fs::read(dir.path().join(STORE_FILE))?, before);
        Ok(())
    }

    #[test]
    fn the_file_holds_no_trade_data_in_plaintext() -> Result<()> {
        // INV-0004-05: the store file holds none of the trade's ids, keys, txids or addresses in
        // plaintext; the decrypted record holds them, as the positive control. The scan reads the
        // directory after the store is closed, when SQLite has deleted the rollback journal, so
        // the journal is not checked here; that it is encrypted rests on SQLCipher, which
        // encrypts journal pages with the database key.
        let trade = Trade::set_up(true)?;
        let model = &trade.seller.model;
        let record = model.encode_record();
        let deposit = model.deposit_psbt()?.unsigned_tx.compute_txid();
        let keys = model.my_key_shares()?;
        let address = model.my_addresses()?.claim_tx_payout.to_string();
        let needles: Vec<Vec<u8>> = vec![
            b"SellerAsMaker-trade-id".to_vec(),
            deposit.to_byte_array().to_vec(),
            keys.buyer_payout.serialize().to_vec(),
            keys.seller_payout.serialize().to_vec(),
            keys.multisig_script.serialize().to_vec(),
            address.as_bytes().to_vec(),
        ];
        assert!(
            contains(&record, &needles[2]),
            "the record holds the key share"
        );

        let dir = tempfile::tempdir()?;
        let store = TradeStore::open(dir.path(), &KEY)?;
        store.commit(
            &TradeRow {
                trade_id: "SellerAsMaker-trade-id",
                ..row("", 1, &record)
            },
            None,
        )?;
        store.attach_for_test(&entry("SellerAsMaker-trade-id", 7))?;
        let decrypted = store.trades()?;
        assert!(
            contains(
                &decrypted[0].as_ref().expect("readable").record,
                &needles[2]
            ),
            "decrypted, it is there"
        );
        drop(store);

        for file in fs::read_dir(dir.path())? {
            let bytes = fs::read(file?.path())?;
            for needle in &needles {
                assert!(!contains(&bytes, needle), "plaintext in the store file");
            }
        }
        Ok(())
    }

    impl TradeStore {
        fn attach_for_test(&self, entry: &OutboxEntry) -> Result<(), StoreError> {
            self.put_outbox(entry)
        }
    }

    #[test]
    fn a_put_is_in_the_store_before_it_returns() -> Result<()> {
        // INV-0004-14: an entry put but never removed comes back after a restart, once; a
        // removed one does not.
        let dir = tempfile::tempdir()?;
        let outbox = StoreOutbox::default();
        assert!(
            outbox.put(entry("t1", 1)).is_err(),
            "locked before the store is attached"
        );
        let restored = outbox.attach(Arc::new(TradeStore::open(dir.path(), &KEY)?))?;
        assert_eq!(restored, Restored::default());
        outbox.put(entry("t1", 1))?;
        outbox.put(entry("t1", 2))?;
        outbox.put(entry("t1", 2))?;
        outbox.remove(entry("t1", 1).txid());
        drop(outbox);

        // The process stopped here; a new one finds the queued entry once.
        let outbox = StoreOutbox::default();
        let restored = outbox.attach(Arc::new(TradeStore::open(dir.path(), &KEY)?))?;
        assert_eq!(restored.entries, vec![entry("t1", 2)]);
        assert_eq!(Outbox::entries(&outbox), vec![entry("t1", 2)]);
        Ok(())
    }

    #[test]
    fn a_package_and_an_entry_without_a_fee_rate_come_back_as_put() -> Result<()> {
        // INV-0004-14 for the other shapes of an entry: a lost or swapped child would replay a
        // fee-bumped package as a lone parent.
        let dir = tempfile::tempdir()?;
        let package = OutboxEntry {
            trade_id: "t1".to_owned(),
            submission: Submission::Package {
                parent: tx(1),
                child: tx(2),
            },
            parent_fee_rate: Some(FeeRate::from_sat_per_kwu(2_000)),
            package_fee: Some(Amount::from_sat(5_000)),
        };
        let no_fee_rate = OutboxEntry {
            parent_fee_rate: None,
            package_fee: None,
            ..entry("t2", 3)
        };
        let outbox = StoreOutbox::default();
        outbox.attach(Arc::new(TradeStore::open(dir.path(), &KEY)?))?;
        outbox.put(package.clone())?;
        outbox.put(no_fee_rate.clone())?;
        drop(outbox);

        let outbox = StoreOutbox::default();
        let mut restored = outbox
            .attach(Arc::new(TradeStore::open(dir.path(), &KEY)?))?
            .entries;
        restored.sort_by(|a, b| a.trade_id.cmp(&b.trade_id));
        assert_eq!(restored, vec![package, no_fee_rate]);
        Ok(())
    }

    #[test]
    fn a_put_keeps_the_row_that_it_cannot_read_until_its_tx_leaves() -> Result<()> {
        // In place of it the row's fault would be forgotten at the next start, and with it that
        // coins of the row's trade may be spent.
        let dir = tempfile::tempdir()?;
        let store = Arc::new(TradeStore::open(dir.path(), &KEY)?);
        let outbox = StoreOutbox::default();
        outbox.attach(Arc::clone(&store))?;
        let (first, second) = (entry("t1", 1), entry("t2", 2));
        outbox.put(first.clone())?;
        outbox.put(second.clone())?;
        let damage = "UPDATE outbox SET entry = x'ff' WHERE trade_id = 't1'";
        let rows = "SELECT group_concat(trade_id || ' ' || (entry = x'ff'), ', ') FROM \
                    (SELECT * FROM outbox ORDER BY trade_id, entry = x'ff')";
        let of = |id: &str| BTreeSet::from([Some(id.to_owned())]);
        let none = BTreeSet::new();

        // Twice, as the new row may be damaged as well.
        for kept in 1..=2 {
            store.execute_for_test(damage)?;
            let outbox = StoreOutbox::default();
            let restored = outbox.attach(Arc::clone(&store))?;
            assert_eq!(restored.entries, std::slice::from_ref(&second));
            assert_eq!(
                (restored.damaged, restored.set_aside),
                (of("t1"), none.clone())
            );
            for _ in 0..2 {
                outbox.put(first.clone())?;
            }
            let mut left = vec!["t1 0"];
            left.extend(vec!["t1 1"; kept]);
            left.push("t2 0");
            assert_eq!(store.text_for_test(rows)?, left.join(", "));

            let mut restored = StoreOutbox::default().attach(Arc::clone(&store))?;
            restored.entries.sort_by(|a, b| a.trade_id.cmp(&b.trade_id));
            assert_eq!(restored.entries, [first.clone(), second.clone()]);
            assert_eq!(
                (restored.damaged, restored.set_aside),
                (none.clone(), of("t1"))
            );
        }
        outbox.remove(first.txid());
        assert_eq!(store.text_for_test(rows)?, "t2 0");

        // Left without its tx, as by a daemon that deletes the one row of a txid.
        outbox.put(first.clone())?;
        store.execute_for_test(damage)?;
        outbox.put(first)?;
        store.execute_for_test("DELETE FROM outbox WHERE trade_id = 't1' AND entry <> x'ff'")?;
        let restored = StoreOutbox::default().attach(store)?;
        assert_eq!((restored.damaged, restored.set_aside), (of("t1"), none));
        Ok(())
    }

    #[test]
    fn a_row_that_a_put_moved_outlives_its_tx_if_it_holds_another() -> Result<()> {
        // It is all that says, then, that the trade of that tx misses it.
        let dir = tempfile::tempdir()?;
        let store = Arc::new(TradeStore::open(dir.path(), &KEY)?);
        let outbox = StoreOutbox::default();
        outbox.attach(Arc::clone(&store))?;
        let (first, second) = (entry("t1", 1), entry("t2", 2));
        outbox.put(first.clone())?;
        outbox.put(second)?;
        store.execute_for_test(
            "UPDATE outbox SET entry = (SELECT entry FROM outbox WHERE trade_id = 't2') WHERE \
             trade_id = 't1'; DELETE FROM outbox WHERE trade_id = 't2'",
        )?;
        let start = |entries: &[OutboxEntry], damaged: &[&str], set_aside: &[&str]| {
            let restored = StoreOutbox::default().attach(Arc::clone(&store))?;
            let of = |ids: &[&str]| ids.iter().map(|id| Some((*id).to_owned())).collect();
            let expected = Restored {
                entries: entries.to_vec(),
                damaged: of(damaged),
                set_aside: of(set_aside),
                misfiled: false,
            };
            assert_eq!(restored, expected);
            anyhow::Ok(())
        };
        let first = [first];
        start(&[], &["t1", "t2"], &[])?;
        for _ in 0..2 {
            // The coins of the row's own trade may be spent as long as its tx may be out.
            outbox.put(first[0].clone())?;
            start(&first, &["t2"], &["t1"])?;
            outbox.remove(first[0].txid());
            start(&[], &["t2"], &[])?;
        }
        // The one that does not decode leaves from beside it.
        outbox.put(first[0].clone())?;
        store.execute_for_test("UPDATE outbox SET entry = x'ff' WHERE length(txid) = 32")?;
        start(&[], &["t1", "t2"], &[])?;
        outbox.put(first[0].clone())?;
        let lengths = "SELECT group_concat(length(txid)) FROM (SELECT * FROM outbox ORDER BY txid)";
        assert_eq!(store.text_for_test(lengths)?, "32,33,34");
        start(&first, &["t2"], &["t1"])?;
        outbox.remove(first[0].txid());
        assert_eq!(store.text_for_test(lengths)?, "33");
        start(&[], &["t2"], &[])
    }

    #[test]
    fn a_damaged_page_of_other_queue_rows_stops_no_write() -> Result<()> {
        // A removal and a put read the pages on the way to their own rows only.
        const ROWS: usize = 1_000;
        let dir = tempfile::tempdir()?;
        let store = TradeStore::open(dir.path(), &KEY)?;
        {
            // In one transaction, as each waits for the disk. A put moves a row that cannot be
            // read.
            let mut conn = store.conn();
            let tx = conn.transaction()?;
            for value in 0..ROWS {
                let txid = entry("t1", u64::try_from(value)?).txid().to_byte_array();
                tx.execute(
                    "INSERT INTO outbox (txid, trade_id, entry) VALUES (?1, 't1', x'ff')",
                    params![txid.as_slice()],
                )?;
            }
            tx.commit()?;
        }
        drop(store);
        let file = fs::read(dir.path().join(STORE_FILE))?;
        let page_size = 4096;
        let pages = file.len() / page_size;
        assert!(pages > 12, "{pages} pages");

        let (mut none_removed, mut none_put) = (vec![], vec![]);
        for page in 1..pages {
            let dir = tempfile::tempdir()?;
            let mut damaged = file.clone();
            damaged[page * page_size + page_size / 2] ^= 1;
            fs::write(dir.path().join(STORE_FILE), damaged)?;
            let store = TradeStore::open(dir.path(), &KEY)?;
            let all_fail = |write: &dyn Fn(OutboxEntry) -> super::Result<()>, from: u64| {
                (from..)
                    .step_by(ROWS / 6)
                    .take(6)
                    .all(|value| write(entry("t1", value)).is_err())
            };
            if all_fail(&|entry| store.remove_outbox(entry.txid()), 0) {
                none_removed.push(page);
            }
            if all_fail(&|entry| store.put_outbox(&entry), 1) {
                none_put.push(page);
            }
        }
        // The roots of the table and of its index, and for a put the last page of the table.
        assert!(none_removed.len() <= 2, "{none_removed:?} of {pages}");
        assert!(none_put.len() <= 3, "{none_put:?} of {pages}");
        Ok(())
    }

    #[test]
    fn a_damaged_outbox_row_is_skipped_and_kept() -> Result<()> {
        // A row that does not decode leaves the store and the other entries usable, is named by
        // its trade, and stays in the table for inspection.
        let dir = tempfile::tempdir()?;
        let store = TradeStore::open(dir.path(), &KEY)?;
        store.attach_for_test(&entry("t1", 1))?;
        store.conn().execute(
            "INSERT INTO outbox (txid, trade_id, entry) VALUES (?1, 't2', ?2)",
            params![[9_u8; 32].as_slice(), b"not an entry".as_slice()],
        )?;
        let outbox = StoreOutbox::default();
        assert_eq!(
            outbox.attach(Arc::new(store))?,
            Restored {
                entries: vec![entry("t1", 1)],
                damaged: [Some("t2".to_owned())].into(),
                set_aside: BTreeSet::new(),
                misfiled: false,
            }
        );
        drop(outbox);
        let store = TradeStore::open(dir.path(), &KEY)?;
        let rows: i64 = store
            .conn()
            .query_row("SELECT count(*) FROM outbox", [], |row| row.get(0))?;
        assert_eq!(rows, 2);
        Ok(())
    }
}
