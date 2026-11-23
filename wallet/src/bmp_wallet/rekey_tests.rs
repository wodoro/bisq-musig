//! A password change against the wallet file. `SQLCipher` 4.5.3 reports success from a re-key
//! whose rewrite or commit failed (`sqlite3_rekey_v2` ends in `return SQLITE_OK`), so these tests
//! make it fail with a second connection on the file, inject faults around it, or crash inside
//! it, and then check which password opens the file.

use std::fs;
use std::path::Path;

use bdk_wallet::bitcoin::Network;
use bdk_wallet::rusqlite::Connection;

use super::rekey_faults::{self, Faults, RenameFault, Step};
use super::{BMPWallet, WalletApi as _};
use crate::error::WalletErrorKind;
use crate::password::Password;
use crate::persisted::{BMPDatabase, DBStorage};
use crate::test_utils::test_password;
use crate::utils::derive_key_from_password;

const DB: &str = BMPWallet::DB_NAME;

fn new_password() -> Password {
    "Rotated#2026".parse().expect("follows the password rules")
}

fn load(dir: &Path, password: &Password) -> crate::error::Result<BMPWallet> {
    BMPWallet::load_wallet(dir.into(), Network::Regtest, password)
}

fn salt_file(dir: &Path) -> std::path::PathBuf {
    dir.join(format!("{DB}.salt"))
}

fn staged_salt_file(dir: &Path) -> std::path::PathBuf {
    dir.join(format!("{DB}.salt.new"))
}

/// A connection to the wallet file keyed by `password` with `salt`, as another process would
/// hold it.
fn connection_with(dir: &Path, password: &Password, salt: &[u8]) -> anyhow::Result<Connection> {
    let key = derive_key_from_password(password, salt)?;
    let conn = Connection::open(dir.join(DB))?;
    conn.pragma_update(None, "key", key.as_str())?;
    Ok(conn)
}

fn keyed_connection(dir: &Path, password: &Password) -> anyhow::Result<Connection> {
    let salt = DBStorage::from(dir).load_salt(DB)?;
    connection_with(dir, password, &salt)
}

/// Which of the two passwords opens the wallet in `dir` after a reload, for a failure message.
fn which_opens(dir: &Path) -> String {
    let old = load(dir, &test_password()).is_ok();
    let new = load(dir, &new_password()).is_ok();
    format!("after a reload the old password opens: {old}, the new one: {new}")
}

/// What a password change must not lose: the seed words and an imported payout key, which the
/// seed words do not restore.
struct Kept {
    seed: String,
    imported: Vec<super::ImportedKey>,
}

impl Kept {
    fn of(wallet: &BMPWallet, password: &Password) -> anyhow::Result<Self> {
        Ok(Self {
            seed: wallet.get_seed_phrase(password)?.to_string(),
            imported: wallet.imported_keys(),
        })
    }

    fn assert_in(&self, wallet: &BMPWallet, password: &Password) -> anyhow::Result<()> {
        assert_eq!(wallet.get_seed_phrase(password)?.to_string(), self.seed);
        assert_eq!(wallet.imported_keys(), self.imported);
        Ok(())
    }
}

/// A wallet in a new directory with one imported key.
fn wallet_with_a_key() -> anyhow::Result<(tempfile::TempDir, BMPWallet, Kept)> {
    let dir = tempfile::tempdir()?;
    let mut wallet = BMPWallet::new(dir.path().into(), &test_password(), Network::Regtest)?;
    let mut secret = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut secret);
    let secret = secp::Scalar::from_slice(&secret).expect("32 random bytes are a scalar");
    wallet.import_private_key(secret, None)?;
    let kept = Kept::of(&wallet, &test_password())?;
    Ok((dir, wallet, kept))
}

/// Runs `test` with `faults` injected into the password changes of this thread.
fn with_faults<T>(faults: Faults, test: impl FnOnce() -> T) -> T {
    rekey_faults::set(faults);
    let result = test();
    rekey_faults::set(Faults::default());
    result
}

/// Another connection holds the write lock, so the rewrite cannot start. The change fails, the
/// old password stays in force in this session and on disk, and a later write in the same
/// session lands in the file the old password opens.
#[test]
fn a_rekey_under_a_write_lock_fails_and_the_old_password_keeps_the_later_writes()
-> anyhow::Result<()> {
    let (dir, mut wallet, kept) = wallet_with_a_key()?;
    let blocker = keyed_connection(dir.path(), &test_password())?;
    blocker.execute_batch("BEGIN IMMEDIATE")?;

    let changed = wallet.change_password(&test_password(), &new_password());
    drop(blocker);
    if changed.is_ok() {
        drop(wallet);
        panic!(
            "the change reported success over a re-key that could not write; {}",
            which_opens(dir.path())
        );
    }

    assert!(
        matches!(changed, Err(WalletErrorKind::PasswordNotChanged)),
        "{changed:?}"
    );
    assert!(!staged_salt_file(dir.path()).exists());
    assert!(wallet.check_password(&test_password())?);
    assert!(!wallet.check_password(&new_password())?);
    let address = wallet.get_new_address()?.address;
    drop(wallet);
    assert!(
        matches!(
            load(dir.path(), &new_password()),
            Err(WalletErrorKind::InvalidPassword)
        ),
        "the new password never took"
    );
    let reloaded = load(dir.path(), &test_password())?;
    kept.assert_in(&reloaded, &test_password())?;
    assert!(
        reloaded
            .list_wallet_addresses()
            .iter()
            .any(|shown| shown.address == address),
        "the write after the failed change is kept"
    );
    Ok(())
}

/// Another connection holds a read transaction, so the re-key rewrites every page but its commit
/// cannot take the exclusive lock. Closing the connection rolls the rewrite back, and the change
/// fails with the old password in force.
#[test]
fn a_rekey_whose_commit_waits_on_a_reader_fails_and_the_old_password_keeps_the_later_writes()
-> anyhow::Result<()> {
    let (dir, mut wallet, kept) = wallet_with_a_key()?;
    let reader = keyed_connection(dir.path(), &test_password())?;
    reader.execute_batch("BEGIN")?;
    reader.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    })?;

    let changed = wallet.change_password(&test_password(), &new_password());
    drop(reader);
    if changed.is_ok() {
        drop(wallet);
        panic!(
            "the change reported success over a re-key that could not commit; {}",
            which_opens(dir.path())
        );
    }

    assert!(
        matches!(changed, Err(WalletErrorKind::PasswordNotChanged)),
        "{changed:?}"
    );
    let address = wallet.get_new_address()?.address;
    drop(wallet);
    assert!(load(dir.path(), &new_password()).is_err());
    let reloaded = load(dir.path(), &test_password())?;
    kept.assert_in(&reloaded, &test_password())?;
    assert!(
        reloaded
            .list_wallet_addresses()
            .iter()
            .any(|shown| shown.address == address)
    );
    Ok(())
}

/// Another connection holds an exclusive lock through the whole change, so no connection can
/// read the file and neither key can be proven. Both salt files stay as they are, the wallet is
/// closed and writes nothing more, and the next load, which tries both salts, opens it with the
/// password the file is on.
#[test]
fn a_rekey_that_proves_neither_key_keeps_both_salts_and_closes_the_wallet() -> anyhow::Result<()> {
    let (dir, mut wallet, kept) = wallet_with_a_key()?;
    let committed = fs::read(salt_file(dir.path()))?;
    let blocker = keyed_connection(dir.path(), &test_password())?;
    blocker.execute_batch("BEGIN EXCLUSIVE")?;

    let changed = wallet.change_password(&test_password(), &new_password());
    let staged = fs::read(staged_salt_file(dir.path()));
    drop(blocker);
    if changed.is_ok() {
        drop(wallet);
        panic!(
            "the change reported success over a re-key that could not write; {}",
            which_opens(dir.path())
        );
    }

    assert!(
        matches!(changed, Err(WalletErrorKind::PasswordChangeUnresolved)),
        "{changed:?}"
    );
    assert_eq!(fs::read(salt_file(dir.path()))?, committed);
    let staged = staged.expect("the staged salt is kept");
    assert_eq!(fs::read(staged_salt_file(dir.path()))?, staged);
    let file = fs::read(dir.path().join(DB))?;
    assert!(
        wallet.get_new_address().is_err(),
        "a closed wallet writes nothing"
    );
    assert!(
        matches!(
            wallet.change_password(&test_password(), &new_password()),
            Err(WalletErrorKind::PasswordChangeUnfinished)
        ),
        "a closed wallet changes no password"
    );
    assert_eq!(
        fs::read(dir.path().join(DB))?,
        file,
        "the file is untouched"
    );
    drop(wallet);

    assert!(load(dir.path(), &new_password()).is_err());
    let reloaded = load(dir.path(), &test_password())?;
    kept.assert_in(&reloaded, &test_password())?;
    assert!(
        !staged_salt_file(dir.path()).exists(),
        "the load cleaned it up"
    );
    Ok(())
}

/// A failed rename of the staged salt is undone by a re-key back to the old key, which is
/// proven like the first one.
#[test]
fn a_failed_salt_rename_is_undone_and_the_old_password_stays() -> anyhow::Result<()> {
    let (dir, mut wallet, kept) = wallet_with_a_key()?;
    let fail_rename = Faults {
        rename: Some(RenameFault::Fails),
        ..Faults::default()
    };

    let changed = with_faults(fail_rename, || {
        wallet.change_password(&test_password(), &new_password())
    });

    assert!(
        matches!(changed, Err(WalletErrorKind::Persistence(_))),
        "{changed:?}"
    );
    assert!(!staged_salt_file(dir.path()).exists());
    assert!(wallet.check_password(&test_password())?);
    let address = wallet.get_new_address()?.address;
    drop(wallet);
    assert!(load(dir.path(), &new_password()).is_err());
    let reloaded = load(dir.path(), &test_password())?;
    kept.assert_in(&reloaded, &test_password())?;
    assert!(
        reloaded
            .list_wallet_addresses()
            .iter()
            .any(|shown| shown.address == address)
    );
    Ok(())
}

/// The double fault: the rename fails and so does the re-key back. The file is on the new key
/// and only the staged salt opens it, so the wallet is closed with the staged salt kept, a
/// second change is refused without touching it, and the next load opens with the new password.
#[test]
fn a_change_after_a_double_fault_is_refused_and_leaves_the_staged_salt() -> anyhow::Result<()> {
    let (dir, mut wallet, kept) = wallet_with_a_key()?;
    let committed = fs::read(salt_file(dir.path()))?;
    let double_fault = Faults {
        rename: Some(RenameFault::Fails),
        skip_undo: true,
        ..Faults::default()
    };

    let changed = with_faults(double_fault, || {
        wallet.change_password(&test_password(), &new_password())
    });
    assert!(
        matches!(changed, Err(WalletErrorKind::PasswordChangeUnresolved)),
        "{changed:?}"
    );
    let staged = fs::read(staged_salt_file(dir.path()))?;

    let other: Password = "Another#2027".parse()?;
    let again = wallet.change_password(&test_password(), &other);
    assert!(
        matches!(again, Err(WalletErrorKind::PasswordChangeUnfinished)),
        "{again:?}"
    );
    assert_eq!(fs::read(staged_salt_file(dir.path()))?, staged);
    assert_eq!(fs::read(salt_file(dir.path()))?, committed);
    drop(wallet);

    assert!(load(dir.path(), &test_password()).is_err());
    assert!(load(dir.path(), &other).is_err());
    let reloaded = load(dir.path(), &new_password())?;
    kept.assert_in(&reloaded, &new_password())?;
    assert_eq!(
        fs::read(salt_file(dir.path()))?,
        staged,
        "the load committed it"
    );
    Ok(())
}

/// A rename of the staged salt that reports an error after it took effect, as a network
/// filesystem can, is not undone: the committed salt is the new one, so a re-key back to the old
/// key would leave no salt of the file's key. The change takes, in the session and after a reload.
#[test]
fn a_salt_rename_that_fails_after_it_took_effect_keeps_the_new_password() -> anyhow::Result<()> {
    let (dir, mut wallet, kept) = wallet_with_a_key()?;
    let committed = fs::read(salt_file(dir.path()))?;
    let rename_then_fail = Faults {
        rename: Some(RenameFault::FailsAfterIt),
        ..Faults::default()
    };

    let changed = with_faults(rename_then_fail, || {
        wallet.change_password(&test_password(), &new_password())
    });

    assert!(changed.is_ok(), "{changed:?}, {}", which_opens(dir.path()));
    assert!(!staged_salt_file(dir.path()).exists());
    assert_ne!(fs::read(salt_file(dir.path()))?, committed);
    assert!(wallet.check_password(&new_password())?);
    let address = wallet.get_new_address()?.address;
    drop(wallet);
    assert!(load(dir.path(), &test_password()).is_err());
    let reloaded = load(dir.path(), &new_password())?;
    kept.assert_in(&reloaded, &new_password())?;
    assert!(
        reloaded
            .list_wallet_addresses()
            .iter()
            .any(|shown| shown.address == address)
    );
    Ok(())
}

/// A failed rename after which the committed salt cannot be read back leaves it unknown whether
/// the rename took effect, and with it which salt an undo would need. So nothing is undone: the
/// wallet is closed with its salt files as they are, and the next load opens the file with the
/// new password, whether the rename happened or not.
#[test]
fn a_failed_salt_rename_whose_result_cannot_be_read_closes_the_wallet_without_an_undo()
-> anyhow::Result<()> {
    for rename_happened in [true, false] {
        let (dir, mut wallet, kept) = wallet_with_a_key()?;
        let unreadable = Faults {
            rename: Some(if rename_happened {
                RenameFault::FailsAfterIt
            } else {
                RenameFault::Fails
            }),
            fail_salt_read: true,
            ..Faults::default()
        };

        let changed = with_faults(unreadable, || {
            wallet.change_password(&test_password(), &new_password())
        });

        assert!(
            matches!(changed, Err(WalletErrorKind::PasswordChangeUnresolved)),
            "rename happened: {rename_happened}, {changed:?}"
        );
        assert_eq!(staged_salt_file(dir.path()).exists(), !rename_happened);
        let again = wallet.change_password(&test_password(), &new_password());
        assert!(
            matches!(again, Err(WalletErrorKind::PasswordChangeUnfinished)),
            "{again:?}"
        );
        drop(wallet);
        assert!(
            load(dir.path(), &test_password()).is_err(),
            "rename happened: {rename_happened}"
        );
        let reloaded = load(dir.path(), &new_password())?;
        kept.assert_in(&reloaded, &new_password())?;
        assert!(!staged_salt_file(dir.path()).exists());
    }
    Ok(())
}

/// Each change commits its salt in the session, without a reload to finish it, so a second
/// change in the same session takes too.
#[test]
fn two_password_changes_in_one_session_both_take() -> anyhow::Result<()> {
    let (dir, mut wallet, kept) = wallet_with_a_key()?;
    let third = || -> Password { "Another#2027".parse().expect("follows the password rules") };
    let mut salts = vec![fs::read(salt_file(dir.path()))?];

    for (old, new) in [(test_password(), new_password()), (new_password(), third())] {
        wallet.change_password(&old, &new)?;
        assert!(!staged_salt_file(dir.path()).exists());
        let salt = fs::read(salt_file(dir.path()))?;
        assert!(!salts.contains(&salt), "a new salt is committed");
        salts.push(salt);
        assert!(wallet.check_password(&new)?);
    }
    drop(wallet);

    assert!(load(dir.path(), &test_password()).is_err());
    assert!(load(dir.path(), &new_password()).is_err());
    kept.assert_in(&load(dir.path(), &third())?, &third())?;
    Ok(())
}

/// A failed sync of the directory after the staged salt was written stops the change before
/// the re-key: the staged salt is removed, the old password stays, and the wallet stays open
/// for a later change.
#[test]
fn a_failed_sync_of_the_staged_salt_leaves_no_staged_salt_and_the_old_password()
-> anyhow::Result<()> {
    let (dir, mut wallet, kept) = wallet_with_a_key()?;
    let committed = fs::read(salt_file(dir.path()))?;
    let file = fs::read(dir.path().join(DB))?;
    let fail_dir_sync = Faults {
        failing_dir_syncs: rekey_faults::ALL_DIR_SYNCS,
        ..Faults::default()
    };

    let changed = with_faults(fail_dir_sync, || {
        wallet.change_password(&test_password(), &new_password())
    });

    assert!(
        matches!(changed, Err(WalletErrorKind::Persistence(_))),
        "{changed:?}"
    );
    assert!(!staged_salt_file(dir.path()).exists());
    assert_eq!(fs::read(salt_file(dir.path()))?, committed);
    assert_eq!(
        fs::read(dir.path().join(DB))?,
        file,
        "the re-key never started"
    );
    assert!(wallet.check_password(&test_password())?);
    wallet.change_password(&test_password(), &new_password())?;
    drop(wallet);
    kept.assert_in(&load(dir.path(), &new_password())?, &new_password())?;
    Ok(())
}

/// The second sync of the directory, after the new key is proven and before the salt rename,
/// makes the removal of the re-key's journal durable. If it fails, the salt is not renamed: the
/// re-key is undone, the staged salt removed, the old password stays, and a later change takes.
#[test]
fn a_failed_sync_before_the_salt_rename_undoes_the_rekey_and_keeps_the_old_password()
-> anyhow::Result<()> {
    let (dir, mut wallet, kept) = wallet_with_a_key()?;
    let committed = fs::read(salt_file(dir.path()))?;
    let fail_pre_rename_sync = Faults {
        failing_dir_syncs: 1 << 1,
        ..Faults::default()
    };

    let changed = with_faults(fail_pre_rename_sync, || {
        wallet.change_password(&test_password(), &new_password())
    });

    assert!(
        matches!(changed, Err(WalletErrorKind::Persistence(_))),
        "{changed:?}"
    );
    assert!(!staged_salt_file(dir.path()).exists());
    assert_eq!(fs::read(salt_file(dir.path()))?, committed);
    assert!(wallet.check_password(&test_password())?);
    assert!(!wallet.check_password(&new_password())?);
    let address = wallet.get_new_address()?.address;
    wallet.change_password(&test_password(), &new_password())?;
    drop(wallet);
    assert!(load(dir.path(), &test_password()).is_err());
    let reloaded = load(dir.path(), &new_password())?;
    kept.assert_in(&reloaded, &new_password())?;
    assert!(
        reloaded
            .list_wallet_addresses()
            .iter()
            .any(|shown| shown.address == address)
    );
    Ok(())
}

/// After an undone change the directory is synced before the staged salt is removed, as the undo
/// removed its journal, which holds the new key's pages, without a sync. If that sync fails, the
/// staged salt stays: the wallet is open with the old password, a further change is refused until
/// a reload, and the reload removes the staged salt.
#[test]
fn a_failed_sync_after_an_undone_change_keeps_the_staged_salt_until_a_reload() -> anyhow::Result<()>
{
    let (dir, mut wallet, kept) = wallet_with_a_key()?;
    let committed = fs::read(salt_file(dir.path()))?;
    let faults = Faults {
        rename: Some(RenameFault::Fails),
        failing_dir_syncs: 1 << 1,
        ..Faults::default()
    };

    let changed = with_faults(faults, || {
        wallet.change_password(&test_password(), &new_password())
    });

    assert!(
        matches!(changed, Err(WalletErrorKind::Persistence(_))),
        "{changed:?}"
    );
    assert!(staged_salt_file(dir.path()).exists());
    assert_eq!(fs::read(salt_file(dir.path()))?, committed);
    assert!(wallet.check_password(&test_password())?);
    let address = wallet.get_new_address()?.address;
    let again = wallet.change_password(&test_password(), &new_password());
    assert!(
        matches!(again, Err(WalletErrorKind::PasswordChangeUnfinished)),
        "{again:?}"
    );
    drop(wallet);

    assert!(load(dir.path(), &new_password()).is_err());
    let mut reloaded = load(dir.path(), &test_password())?;
    assert!(!staged_salt_file(dir.path()).exists());
    kept.assert_in(&reloaded, &test_password())?;
    assert!(
        reloaded
            .list_wallet_addresses()
            .iter()
            .any(|shown| shown.address == address)
    );
    reloaded.change_password(&test_password(), &new_password())?;
    drop(reloaded);
    kept.assert_in(&load(dir.path(), &new_password())?, &new_password())?;
    Ok(())
}

/// The proof of a key reads every b-tree page: a file whose page 1 is on one key and a table's
/// root page on the other proves neither, as a commit cut short could leave it.
#[test]
fn a_file_partly_on_each_key_proves_neither() -> anyhow::Result<()> {
    let (dir, mut wallet, _kept) = wallet_with_a_key()?;
    for _ in 0..20 {
        wallet.get_new_address()?;
    }
    drop(wallet);
    let salt = DBStorage::from(dir.path()).load_salt(DB)?;
    let old_key = derive_key_from_password(&test_password(), &salt)?;
    let new_key = derive_key_from_password(&new_password(), &salt)?;
    let before = fs::read(dir.path().join(DB))?;
    let (page_size, root): (usize, usize) = {
        let conn = connection_with(dir.path(), &test_password(), &salt)?;
        let page_size = conn.query_row("PRAGMA page_size", [], |row| row.get(0))?;
        let root = conn.query_row(
            "SELECT max(rootpage) FROM sqlite_master WHERE type = 'table'",
            [],
            |row| row.get(0),
        )?;
        (page_size, root)
    };
    assert!(root > 1, "a table whose root is not page 1");

    let rekeyed = tempfile::tempdir()?;
    fs::write(rekeyed.path().join(DB), &before)?;
    connection_with(rekeyed.path(), &test_password(), &salt)?.pragma_update(
        None,
        "rekey",
        new_key.as_str(),
    )?;
    let rekeyed = fs::read(rekeyed.path().join(DB))?;
    let page = (root - 1) * page_size..root * page_size;

    let mixed = tempfile::tempdir()?;
    let mut file = before.clone();
    file[page.clone()].copy_from_slice(&rekeyed[page]);
    fs::write(mixed.path().join(DB), file)?;

    let storage = DBStorage::from(dir.path());
    assert!(storage.proven_connection(DB, &old_key).is_some(), "control");
    let mixed = DBStorage::from(mixed.path());
    assert!(
        mixed.open_with_passphrase(DB, &old_key).is_ok(),
        "page 1 is on the old key"
    );
    assert!(mixed.proven_connection(DB, &old_key).is_none());
    assert!(mixed.proven_connection(DB, &new_key).is_none());
    Ok(())
}

/// A staged salt on disk may be the only salt of the database's key, so no change starts while
/// one is there, and the change leaves it alone.
#[test]
fn a_change_is_refused_while_a_staged_salt_is_on_disk() -> anyhow::Result<()> {
    let (dir, mut wallet, _kept) = wallet_with_a_key()?;
    fs::write(staged_salt_file(dir.path()), "bm90LXRoZS1yZWFsLXNhbHQ=")?;

    let changed = wallet.change_password(&test_password(), &new_password());

    assert!(
        matches!(changed, Err(WalletErrorKind::PasswordChangeUnfinished)),
        "{changed:?}"
    );
    assert_eq!(
        fs::read_to_string(staged_salt_file(dir.path()))?,
        "bm90LXRoZS1yZWFsLXNhbHQ="
    );
    assert!(wallet.check_password(&test_password())?);
    Ok(())
}

/// A wallet whose database a change closed refuses another change, without staging a salt,
/// also where no staged salt is on disk: the closed wallet's connection is a stand-in, which a
/// re-key would not take off the file.
#[test]
fn a_change_is_refused_while_the_wallet_is_closed() -> anyhow::Result<()> {
    let (dir, mut wallet, kept) = wallet_with_a_key()?;
    wallet.db.close(BMPDatabase::stand_in()?);

    let changed = wallet.change_password(&test_password(), &new_password());

    assert!(
        matches!(changed, Err(WalletErrorKind::PasswordChangeUnfinished)),
        "{changed:?}"
    );
    assert!(!staged_salt_file(dir.path()).try_exists()?);
    drop(wallet);
    assert_eq!(
        which_opens(dir.path()),
        "after a reload the old password opens: true, the new one: false"
    );
    kept.assert_in(&load(dir.path(), &test_password())?, &test_password())?;
    Ok(())
}

/// Stops a change after `step`, as a crash there would, and returns the wallet's directory.
fn crash_after(step: Step) -> anyhow::Result<(tempfile::TempDir, Kept)> {
    let (dir, mut wallet, kept) = wallet_with_a_key()?;
    let faults = Faults {
        stop_after: Some(step),
        ..Faults::default()
    };
    let changed = with_faults(faults, || {
        wallet.change_password(&test_password(), &new_password())
    });
    assert!(changed.is_err(), "stopped after {step:?}");
    drop(wallet);
    Ok((dir, kept))
}

/// A crash before the re-key: the old password opens, the new one never took.
#[test]
fn a_crash_after_the_staged_salt_leaves_the_old_password() -> anyhow::Result<()> {
    let (dir, kept) = crash_after(Step::StagedSalt)?;
    assert!(load(dir.path(), &new_password()).is_err());
    let wallet = load(dir.path(), &test_password())?;
    kept.assert_in(&wallet, &test_password())?;
    assert!(!staged_salt_file(dir.path()).exists());
    Ok(())
}

/// A crash after the re-key and before the rename: the staged salt opens the file with the new
/// password, and that load commits it.
#[test]
fn a_crash_after_the_rekey_leaves_the_new_password() -> anyhow::Result<()> {
    let (dir, kept) = crash_after(Step::Rekey)?;
    let wallet = load(dir.path(), &new_password())?;
    kept.assert_in(&wallet, &new_password())?;
    drop(wallet);
    assert!(load(dir.path(), &test_password()).is_err());
    assert!(!staged_salt_file(dir.path()).exists());
    Ok(())
}

/// A crash after the rename: the change is complete.
#[test]
fn a_crash_after_the_rename_leaves_the_new_password() -> anyhow::Result<()> {
    let (dir, kept) = crash_after(Step::Rename)?;
    assert!(
        !staged_salt_file(dir.path()).exists(),
        "the rename took before the load"
    );
    let wallet = load(dir.path(), &new_password())?;
    kept.assert_in(&wallet, &new_password())?;
    drop(wallet);
    assert!(load(dir.path(), &test_password()).is_err());
    Ok(())
}

/// A load that opens the file with the staged salt syncs the directory before it renames that
/// salt, as the re-key removed its journal without a sync. If the sync fails, the load fails and
/// both salts stay, so the next load completes the change.
#[test]
fn a_load_that_cannot_sync_before_committing_the_staged_salt_keeps_both_salts() -> anyhow::Result<()>
{
    let (dir, kept) = crash_after(Step::Rekey)?;
    let committed = fs::read(salt_file(dir.path()))?;
    let staged = fs::read(staged_salt_file(dir.path()))?;
    let fail_syncs = Faults {
        failing_dir_syncs: rekey_faults::ALL_DIR_SYNCS,
        ..Faults::default()
    };

    let loaded = with_faults(fail_syncs, || load(dir.path(), &new_password()));

    assert!(
        matches!(loaded, Err(WalletErrorKind::Persistence(_))),
        "{:?}",
        loaded.map(|_| ())
    );
    assert_eq!(fs::read(salt_file(dir.path()))?, committed);
    assert_eq!(fs::read(staged_salt_file(dir.path()))?, staged);
    let wallet = load(dir.path(), &new_password())?;
    kept.assert_in(&wallet, &new_password())?;
    drop(wallet);
    assert_eq!(fs::read(salt_file(dir.path()))?, staged);
    assert!(!staged_salt_file(dir.path()).exists());
    Ok(())
}

/// A load that opens the file with the committed salt removes a staged salt left beside it only
/// after a directory sync. If the sync fails, the wallet opens and the staged salt stays for the
/// next load.
#[test]
fn a_load_that_cannot_sync_keeps_a_staged_salt_left_beside_the_committed_one() -> anyhow::Result<()>
{
    let (dir, kept) = crash_after(Step::StagedSalt)?;
    let fail_syncs = Faults {
        failing_dir_syncs: rekey_faults::ALL_DIR_SYNCS,
        ..Faults::default()
    };

    let wallet = with_faults(fail_syncs, || load(dir.path(), &test_password()))?;

    kept.assert_in(&wallet, &test_password())?;
    assert!(staged_salt_file(dir.path()).exists());
    drop(wallet);
    load(dir.path(), &test_password())?;
    assert!(!staged_salt_file(dir.path()).exists());
    Ok(())
}

/// The child of [`a_crash_inside_the_page_rewrite_leaves_the_old_password`] opens the wallet in
/// this directory and crashes inside the re-key.
const CRASH_DIR: &str = "MUSIG_TEST_REKEY_CRASH_DIR";
/// `OFF` or `FULL`: the journal sync mode of the child's re-key.
const CRASH_SYNC: &str = "MUSIG_TEST_REKEY_CRASH_SYNC";

fn crash_now(_attempts: i32) -> bool {
    std::process::abort()
}

/// The hook of the child: a cache of a few pages makes the rewrite spill to the file part way
/// through its page loop, and a spill first waits for the exclusive lock, which the child's
/// reader holds back, so the busy handler runs inside the loop and crashes the process there.
fn crash_inside_the_rewrite(conn: &Connection) {
    let sync = std::env::var(CRASH_SYNC).expect("set by the parent");
    conn.pragma_update(None, "synchronous", sync)
        .expect("sync mode");
    conn.pragma_update(None, "cache_size", 4)
        .expect("cache size");
    conn.busy_handler(Some(crash_now)).expect("busy handler");
}

fn crash_child(dir: &Path) -> ! {
    let mut wallet = load(dir, &test_password()).expect("the child opens the wallet");
    let reader = keyed_connection(dir, &test_password()).expect("reader");
    reader.execute_batch("BEGIN").expect("begin");
    reader
        .query_row("SELECT count(*) FROM sqlite_master", [], |row| {
            row.get::<_, i64>(0)
        })
        .expect("the reader holds the shared lock");
    let crash = Faults {
        before_rekey: Some(crash_inside_the_rewrite),
        ..Faults::default()
    };
    let changed = with_faults(crash, || {
        wallet.change_password(&test_password(), &new_password())
    });
    // Only a re-key that never waited for a lock gets here, and the parent fails on this code.
    eprintln!("the re-key did not crash: {changed:?}");
    std::process::exit(3)
}

/// Copies the files of the wallet in `from` (database, journal, salts) to `to`.
fn copy_wallet(from: &Path, to: &Path) -> anyhow::Result<()> {
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        fs::copy(entry.path(), to.join(entry.file_name()))?;
    }
    Ok(())
}

/// After a crash inside the re-key's page rewrite, the user may type the new password first:
/// the load tries it with the committed salt and the staged one, on a file with a journal the
/// re-key left. The old password must still open the file afterwards with nothing lost. The
/// crash is a real one, the abort of a child process at the busy handler that the rewrite runs
/// when it spills. With sync mode `OFF` the journal is hot at that point, which the load plays
/// back, and a second case writes page 1 of the new key into the file, as a crash part way
/// through writing the rewritten pages leaves it. With `FULL` the journal is not yet hot, so that
/// case shows only that a journal left that way is harmless.
#[cfg(unix)]
#[test]
fn a_crash_inside_the_page_rewrite_leaves_the_old_password() -> anyhow::Result<()> {
    use std::os::unix::process::ExitStatusExt as _;
    if let Ok(dir) = std::env::var(CRASH_DIR) {
        crash_child(Path::new(&dir));
    }
    for sync in ["FULL", "OFF"] {
        let (dir, mut wallet, kept) = wallet_with_a_key()?;
        // Pages enough that a cache of four spills inside the loop.
        for _ in 0..40 {
            wallet.get_new_address()?;
        }
        drop(wallet);
        let before = fs::read(dir.path().join(DB))?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args([
                "bmp_wallet::rekey_tests::a_crash_inside_the_page_rewrite_leaves_the_old_password",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CRASH_DIR, dir.path())
            .env(CRASH_SYNC, sync)
            .status()?;
        assert_eq!(status.signal(), Some(6), "the child aborted: {status:?}");

        let journal = dir.path().join(format!("{DB}-journal"));
        let journal_len = fs::metadata(&journal)?.len();
        assert!(journal_len > 0, "the crash came inside the rewrite");
        assert!(
            journal_len < u64::try_from(before.len())?,
            "the crash came part way through the page loop, before every page was journaled"
        );
        assert_eq!(
            fs::read(dir.path().join(DB))?,
            before,
            "no rewritten page reached the file"
        );
        assert!(staged_salt_file(dir.path()).exists());
        let hot =
            fs::read(&journal)?.starts_with(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]);
        // Under FULL the journal header gets its magic number only when the journal is synced,
        // which the crash came before: the leftover journal is not hot, and is ignored.
        assert_eq!(hot, sync == "OFF", "a journal written without sync is hot");

        let mut cases = vec![(sync, dir)];
        if sync == "OFF" {
            let partly = tempfile::tempdir()?;
            copy_wallet(cases[0].1.path(), partly.path())?;
            write_new_key_page_one(partly.path(), &before)?;
            cases.push(("OFF, page 1 rewritten", partly));
        }
        for (case, dir) in cases {
            assert!(
                matches!(
                    load(dir.path(), &new_password()),
                    Err(WalletErrorKind::InvalidPassword)
                ),
                "{case}: the new password never took"
            );
            let wallet = load(dir.path(), &test_password())
                .unwrap_or_else(|e| panic!("{case}: the old password opens: {e:?}"));
            kept.assert_in(&wallet, &test_password())?;
            drop(wallet);
            let check: String = keyed_connection(dir.path(), &test_password())?.query_row(
                "PRAGMA quick_check",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(check, "ok", "{case}");
            assert!(!staged_salt_file(dir.path()).exists(), "{case}");
        }
    }
    Ok(())
}

/// The child of [`a_rekey_that_cannot_write_its_journal_keeps_the_old_password`] changes the
/// password of the wallet in this directory, under a file size limit of this many bytes.
#[cfg(target_os = "linux")]
const SHORT_DIR: &str = "MUSIG_TEST_REKEY_SHORT_DIR";
#[cfg(target_os = "linux")]
const SHORT_LIMIT: &str = "MUSIG_TEST_REKEY_SHORT_LIMIT";

/// Exits 0 if the change failed with the old password in force, 4 if it took, 3 otherwise.
#[cfg(target_os = "linux")]
fn short_child(dir: &Path, limit: &str) -> ! {
    let limits = fs::read_to_string("/proc/self/limits").expect("the limits of the child");
    assert!(
        limits.lines().any(|line| line.starts_with("Max file size")
            && line.split_whitespace().nth(3) == Some(limit)),
        "the file size limit is {limit} bytes: {limits}"
    );
    let mut wallet = load(dir, &test_password()).expect("the child opens the wallet");
    let changed = wallet.change_password(&test_password(), &new_password());
    let old_in_force = wallet.check_password(&test_password()).unwrap_or(false);
    match changed {
        Err(WalletErrorKind::PasswordNotChanged) if old_in_force => std::process::exit(0),
        Ok(()) => std::process::exit(4),
        other => {
            eprintln!("the change: {other:?}, the old password in force: {old_in_force}");
            std::process::exit(3)
        }
    }
}

/// Runs [`short_child`] on the wallet in `dir` under a file size limit of `limit` bytes, a
/// multiple of 512, with the signal of an oversized write ignored, so the write fails instead.
#[cfg(target_os = "linux")]
fn run_short_child(dir: &Path, limit: u64) -> anyhow::Result<std::process::ExitStatus> {
    Ok(std::process::Command::new("sh")
        .args([
            "-c",
            r#"trap "" XFSZ; ulimit -f "$1"; shift; exec "$@""#,
            "sh",
        ])
        .arg((limit / 512).to_string())
        .arg(std::env::current_exe()?)
        .args([
            "bmp_wallet::rekey_tests::a_rekey_that_cannot_write_its_journal_keeps_the_old_password",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(SHORT_DIR, dir)
        .env(SHORT_LIMIT, limit.to_string())
        .status()?)
}

/// A disk that runs out of space inside the re-key fails a write of its rollback journal, after
/// part of the journal was written. A file size limit of the size of the database stands in for
/// the full disk: the database's own pages can still be written in place, but the journal,
/// which holds a copy of every page, outgrows it. The change fails, the old password stays in
/// force, and nothing is lost. The same change under a larger limit takes, so the limit is what
/// fails it.
#[cfg(target_os = "linux")]
#[test]
fn a_rekey_that_cannot_write_its_journal_keeps_the_old_password() -> anyhow::Result<()> {
    if let (Ok(dir), Ok(limit)) = (std::env::var(SHORT_DIR), std::env::var(SHORT_LIMIT)) {
        short_child(Path::new(&dir), &limit);
    }
    let (dir, mut wallet, kept) = wallet_with_a_key()?;
    for _ in 0..40 {
        wallet.get_new_address()?;
    }
    drop(wallet);
    let size = fs::metadata(dir.path().join(DB))?.len();
    assert_eq!(size % 512, 0, "whole pages");

    let control = tempfile::tempdir()?;
    copy_wallet(dir.path(), control.path())?;
    let status = run_short_child(control.path(), 4 * size)?;
    assert_eq!(
        status.code(),
        Some(4),
        "under a larger limit the change takes"
    );

    let status = run_short_child(dir.path(), size)?;
    assert_eq!(status.code(), Some(0), "the change failed: {status:?}");
    assert!(!staged_salt_file(dir.path()).exists());
    assert!(
        matches!(
            load(dir.path(), &new_password()),
            Err(WalletErrorKind::InvalidPassword)
        ),
        "the new password never took"
    );
    let wallet = load(dir.path(), &test_password())?;
    kept.assert_in(&wallet, &test_password())?;
    drop(wallet);
    let check: String = keyed_connection(dir.path(), &test_password())?.query_row(
        "PRAGMA quick_check",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(check, "ok");
    Ok(())
}

/// Writes page 1 of the database `before` re-keyed to the new password and the staged salt in
/// `dir` over page 1 of the file there. The journal in `dir` holds the old page 1, as the
/// rewrite journals pages in order.
fn write_new_key_page_one(dir: &Path, before: &[u8]) -> anyhow::Result<()> {
    let scratch = tempfile::tempdir()?;
    fs::write(scratch.path().join(DB), before)?;
    let committed = DBStorage::from(dir).load_salt(DB)?;
    let staged = DBStorage::from(dir)
        .read_staged_salt(DB)
        .expect("the staged salt");
    let conn = connection_with(scratch.path(), &test_password(), &committed)?;
    let page_size: usize = conn.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    let new_key = derive_key_from_password(&new_password(), &staged)?;
    conn.pragma_update(None, "rekey", new_key.as_str())?;
    drop(conn);
    let rekeyed = fs::read(scratch.path().join(DB))?;
    let mut file = fs::read(dir.join(DB))?;
    file[..page_size].copy_from_slice(&rekeyed[..page_size]);
    fs::write(dir.join(DB), file)?;
    Ok(())
}
