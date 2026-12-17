// SPDX-License-Identifier: Apache-2.0
//! The settings of a store's connections (pragmas, WAL mode), and what
//! keeps its log small: checkpoint, compaction and shrink.

use super::*;
use std::os::fd::OwnedFd;
use std::path::PathBuf;

impl Database {
    pub(super) async fn init_pragmas(&self) -> DbResult<()> {
        let file = self.path.is_some();
        self.conn
            .call(move |conn| {
                apply_pragmas(conn, file, CACHE_KIB)?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Remove the database at `path` and the files that go with it (the
    /// log and the shared memory of SQLite, the notice file of the
    /// changes, the mark of a log not synced).  A file that is not there is
    /// no error.
    pub fn remove_files(path: &Path) -> std::io::Result<()> {
        for suffix in ["", "-wal", "-shm", "-changes", volatile::UNSYNCED] {
            let mut file = path.as_os_str().to_owned();
            file.push(suffix);
            match std::fs::remove_file(&file) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!("remove {}: {e}", Path::new(&file).display()),
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The size of the write-ahead log, 0 when there is none.
    pub fn wal_size(&self) -> u64 {
        let Some(path) = &self.path else {
            return 0;
        };
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        std::fs::metadata(wal).map(|m| m.len()).unwrap_or(0)
    }

    /// Write the log back to the database and truncate it when it grew past
    /// `limit` bytes (SQLite's own checkpoints never shrink the file, and
    /// cannot finish while readers keep old pages).  Whether it was done.
    pub async fn compact_wal(&self, limit: u64) -> DbResult<bool> {
        if self.wal_size() <= limit {
            return Ok(false);
        }
        self.checkpoint().await?;
        Ok(true)
    }

    /// Make the files under `dirs` durable (a `syncfs` of each file system
    /// they are on), then every commit so far (see `volatile`): what a row
    /// names is on disk before the row.  Each directory comes opened, with
    /// its path for the errors (the caller resolves it as it wrote into it).
    /// The log is synced, no checkpoint is made; a database in memory has
    /// no log.
    pub async fn sync_log(&self, dirs: Vec<(PathBuf, OwnedFd)>) -> DbResult<()> {
        // (the name SQLite gives the log; nothing else needs the connection:
        // its thread is not held for the syncs)
        let log = self.conn.call(|c| Ok(volatile::log_path(c))).await?;
        #[cfg(any(test, feature = "test-support"))]
        crate::testing::LOG_SYNCS.with(|s| {
            let paths = dirs.iter().map(|(p, _)| p.clone()).collect();
            s.borrow_mut().push((paths, log.clone()))
        });
        tokio::task::spawn_blocking(move || {
            let dev = |fd: &OwnedFd| Ok(rustix::fs::fstat(fd)?.st_dev);
            for (dir, fd) in one_per_file_system(&dirs, dev)? {
                rustix::fs::syncfs(fd).map_err(|e| io_error(dir, e.into()))?;
            }
            log.map_or(Ok(()), |log| volatile::sync_log(&log))
        })
        .await
        .map_err(|e| velarx_types::SqlError::Other(Box::new(e)))?
    }

    /// Checkpoint the WAL file to main database (call periodically or at clean shutdown)
    pub async fn checkpoint(&self) -> DbResult<()> {
        self.conn
            .call(|conn| {
                conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Give the pages the removed rows freed back to the file system and
    /// empty the log: the file stays what its rows need.  The free pages go
    /// in steps of `SHRINK_STEP`, each its own write, so that the other
    /// processes of the store are never held for long.
    /// A store made before its file had `auto_vacuum` keeps its free pages
    /// (they are used again by the next rows).
    pub async fn shrink(&self) -> DbResult<()> {
        let mut before = i64::MAX;
        loop {
            let left = self.shrink_step().await?;
            // (none left, or none given back: a file without auto_vacuum)
            if left == 0 || left >= before {
                break;
            }
            before = left;
        }
        self.checkpoint().await
    }

    /// Give back up to [`SHRINK_STEP`] free pages in one write; the pages
    /// still free.  The pragma gives a row, and frees a page, for each step
    /// of its statement: it is stepped to its end here (`execute_batch` steps
    /// a statement once, and gives back one page).
    async fn shrink_step(&self) -> DbResult<i64> {
        Ok(self
            .conn
            .call(|conn| {
                let mut stmt =
                    conn.prepare(&format!("PRAGMA incremental_vacuum({SHRINK_STEP})"))?;
                let mut rows = stmt.query([])?;
                while rows.next()?.is_some() {}
                drop(rows);
                drop(stmt);
                Ok(conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?)
            })
            .await?)
    }
}

/// How long a connection waits for the others.  Several processes share the
/// database (the API server, the engine run by a unit, monitors): a writer
/// waits for the others instead of failing with SQLITE_BUSY.
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How many free pages one step of [`Database::shrink`] gives back.
const SHRINK_STEP: u32 = 1000;

/// The journal mode the database of `conn` is in after it was asked to be in
/// WAL: SQLite answers the mode it has, which is not WAL for a file system
/// that cannot share memory between the processes.
fn set_wal(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
    check_wal(&mode)
}

/// Whether `mode` is the WAL the store needs.
fn check_wal(mode: &str) -> rusqlite::Result<()> {
    if mode.eq_ignore_ascii_case("wal") {
        return Ok(());
    }
    Err(rusqlite::Error::ToSqlConversionFailure(Box::new(
        std::io::Error::other(format!(
            "the database is in the journal mode `{mode}`, not WAL: the processes of a store \
             share it through WAL (is the store on a file system that cannot map shared memory?)"
        )),
    )))
}

/// The value of `PRAGMA auto_vacuum` for INCREMENTAL.
const AUTO_VACUUM_INCREMENTAL: i64 = 2;

/// The settings of every connection to a store's database.  `file`: it is a
/// file (an in-memory database has no WAL).
pub(super) fn apply_pragmas(
    conn: &rusqlite::Connection,
    file: bool,
    cache_kib: u32,
) -> rusqlite::Result<()> {
    conn.busy_timeout(BUSY_TIMEOUT)?;
    // (first: a write of the pragmas below commits without a sync)
    conn.execute_batch("PRAGMA synchronous = NORMAL;")?;
    if file {
        // (before the first table: the pages the rows free are given back
        // by `Database::shrink`, in steps.  Asked first: setting it is a
        // write of the header of the file, a commit at every open of every
        // command, which the next process's open of a store another one is
        // closing waited for)
        let mode: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
        if mode != AUTO_VACUUM_INCREMENTAL {
            conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")?;
            volatile::mark_durable();
        }
        set_wal(conn)?;
    }
    // Foreign keys for the CASCADE deletes.
    conn.execute_batch(&format!(
        "PRAGMA foreign_keys = ON;
         PRAGMA wal_autocheckpoint = {AUTOCHECKPOINT};
         PRAGMA cache_size = -{cache_kib};
         PRAGMA temp_store = MEMORY;"
    ))
}

/// The pages of the log after which a commit writes it back.
const AUTOCHECKPOINT: u32 = 1000;

/// The page cache of the connections of the engine, in KiB.
const CACHE_KIB: u32 = 64000;

/// The first of `dirs` on each file system, as `dev` (the device of one)
/// tells them apart.
fn one_per_file_system<T>(
    dirs: &[(PathBuf, T)],
    dev: impl Fn(&T) -> std::io::Result<u64>,
) -> DbResult<Vec<(&Path, &T)>> {
    let mut seen = Vec::new();
    let mut first = Vec::new();
    for (dir, t) in dirs {
        let d = dev(t).map_err(|e| io_error(dir, e))?;
        if !seen.contains(&d) {
            seen.push(d);
            first.push((dir.as_path(), t));
        }
    }
    Ok(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pages of `rows` rows of 4 KiB, written and removed.
    async fn free_pages(db: &Database, rows: u32) {
        db.conn()
            .call(move |conn| {
                conn.execute_batch("CREATE TABLE scratch (b BLOB);")?;
                for _ in 0..rows {
                    conn.execute("INSERT INTO scratch VALUES (zeroblob(4096))", [])?;
                }
                Ok(conn.execute_batch("DROP TABLE scratch;")?)
            })
            .await
            .unwrap();
    }

    fn file_bytes(path: &Path) -> u64 {
        ["", "-wal"]
            .iter()
            .filter_map(|s| std::fs::metadata(format!("{}{s}", path.display())).ok())
            .map(|m| m.len())
            .sum()
    }

    /// The pages of the rows a store removed go back to the file system, in
    /// steps, and the log is emptied.
    #[tokio::test]
    async fn shrink_gives_back_the_free_pages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let db = Database::open(&path).await.unwrap();
        free_pages(&db, 3 * SHRINK_STEP).await;
        let big = file_bytes(&path);
        db.shrink().await.unwrap();
        let free: i64 = db
            .conn()
            .call(|conn| Ok(conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?))
            .await
            .unwrap();
        assert_eq!(free, 0);
        assert!(
            file_bytes(&path) * 4 < big,
            "{} of {big}",
            file_bytes(&path)
        );
    }

    /// One step of the shrink gives back its pages in one write, not one
    /// page: with 3 steps of pages to give back, a step leaves two.
    #[tokio::test]
    async fn a_step_of_the_shrink_gives_back_all_its_pages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let db = Database::open(&path).await.unwrap();
        free_pages(&db, 3 * SHRINK_STEP).await;
        let before: i64 = db
            .conn()
            .call(|conn| Ok(conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?))
            .await
            .unwrap();
        let left = db.shrink_step().await.unwrap();
        assert_eq!(before - left, i64::from(SHRINK_STEP));
    }

    /// A store whose file has no auto_vacuum keeps its free pages: the
    /// shrink ends all the same.
    #[tokio::test]
    async fn shrink_of_a_file_without_auto_vacuum_ends() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let db = Database::open(&path).await.unwrap();
        db.conn()
            .call(|conn| Ok(conn.execute_batch("PRAGMA auto_vacuum = NONE; VACUUM;")?))
            .await
            .unwrap();
        free_pages(&db, 100).await;
        tokio::time::timeout(std::time::Duration::from_secs(30), db.shrink())
            .await
            .expect("the shrink does not end")
            .unwrap();
    }

    /// A journal mode that is not WAL is refused, not taken for WAL.
    #[test]
    fn only_wal_is_the_journal_mode_of_a_store() {
        assert!(check_wal("wal").is_ok());
        assert!(check_wal("WAL").is_ok());
        for mode in ["delete", "truncate", "memory"] {
            assert!(check_wal(mode).unwrap_err().to_string().contains(mode));
        }
        let dir = tempfile::tempdir().unwrap();
        let conn = rusqlite::Connection::open(dir.path().join("db.sqlite")).unwrap();
        assert!(set_wal(&conn).is_ok());
        // (a database in memory cannot be in WAL)
        assert!(set_wal(&rusqlite::Connection::open_in_memory().unwrap()).is_err());
    }

    /// The sync of a store in a file syncs its log, the one SQLite names
    /// after the target of a link to the database, and fails without it.
    #[tokio::test]
    async fn the_log_of_a_store_syncs() {
        let dir = tempfile::tempdir().unwrap();
        let (real, link) = (dir.path().join("real.sqlite"), dir.path().join("db.sqlite"));
        Database::open(&real).await.unwrap().close().await.unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let db = Database::open(&link).await.unwrap();
        db.conn
            .call(|c| Ok(c.execute("DELETE FROM containers", [])?))
            .await
            .unwrap();
        let opened = || vec![(dir.path().to_path_buf(), open(dir.path()))];
        db.sync_log(opened()).await.unwrap();
        let wal = dir.path().join("real.sqlite-wal");
        assert!(wal.is_file());
        let synced = crate::testing::LOG_SYNCS.with(|s| s.take());
        assert_eq!(synced, [(vec![dir.path().into()], Some(wal.clone()))]);
        std::fs::remove_file(&wal).unwrap();
        assert!(db.sync_log(opened()).await.is_err());
    }

    fn open(dir: &Path) -> OwnedFd {
        std::fs::File::open(dir).unwrap().into()
    }

    /// Each file system is synced once, through the first directory on it.
    #[test]
    fn one_directory_per_file_system_is_synced() {
        let dirs: Vec<(PathBuf, u64)> = [("/a", 1), ("/b", 2), ("/c", 1), ("/d", 2)]
            .map(|(p, d)| (p.into(), d))
            .into();
        let first = one_per_file_system(&dirs, |d| Ok(*d)).unwrap();
        assert_eq!(first, [(Path::new("/a"), &1), (Path::new("/b"), &2)]);
        let denied = |_: &u64| Err(std::io::ErrorKind::PermissionDenied.into());
        assert!(one_per_file_system(&dirs, denied).is_err());
    }

    /// The open of a store writes nothing (no commit, which syncs): the
    /// settings of the file were written when it was made.
    #[tokio::test]
    async fn opening_a_store_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let db = Database::open(&path).await.unwrap();
        db.close().await.unwrap();
        let db = Database::open(&path).await.unwrap();
        assert_eq!(db.wal_size(), 0);
        let mode: i64 = db
            .conn
            .call(|conn| Ok(conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?))
            .await
            .unwrap();
        assert_eq!(mode, AUTO_VACUUM_INCREMENTAL);
        db.close().await.unwrap();
    }
}
