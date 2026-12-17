// SPDX-License-Identifier: Apache-2.0
//! The connection of a store: its handle ([`Conn`]), the open, the close
//! (at the end of a process, or of the last handle), and the announcement
//! of the commits.

use super::*;

impl Database {
    /// Watch the commits to the database, made by this process or another
    /// one (a container, an image, a layer, a manifest: whatever changed
    /// rows): look at them after making the watch, and again after each
    /// return.
    pub fn watch_changes(&self) -> std::io::Result<ChangeWatch> {
        ChangeWatch::new(
            self.path
                .as_deref()
                .zip(self.conn.changes.as_deref())
                .map(|(p, c)| (p.as_path(), c)),
        )
    }

    /// Tell the other processes that something they watch changed, which
    /// no row says (what is kept in other files of the store).
    pub fn announce_change(&self) {
        if let Some(c) = self.conn.changes.as_deref() {
            c.signal();
        }
    }

    pub async fn open<P: AsRef<Path>>(path: P) -> DbResult<Self> {
        let path = path.as_ref().to_path_buf();
        trace_open();
        velarx_base::ipc::make_private_file(&path).map_err(|e| io_error(&path, e))?;
        let changes =
            changes::open(&path).map_err(|e| velarx_types::SqlError::Other(Box::new(e)))?;
        let conn = Connection::open(&path).await?;
        KEPT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let conn = Arc::new(Conn::new(conn, true, Some(changes::Changes::new(changes))));
        {
            let mut open = OPEN.locked();
            open.retain(|c| c.strong_count() > 0);
            open.push(Arc::downgrade(&conn));
        }
        CLOSER.get_or_init(|| {
            velarx_sys::process::at_exit(close_at_exit);
            std::process::id()
        });
        let db = Self {
            conn,
            files: layer_files::of_directory(path.parent()),
            path: Some(Arc::new(path)),
            more: Arc::new(Vec::new()),
            missing: Arc::new(Vec::new()),
        };
        db.init_pragmas().await?;
        db.init_schema().await?;
        // (the connection of the namespaces of the command closes now that
        // this one is open: this one writes the log back)
        volatile::release(db.path.as_deref().map(|p| p.as_path()));
        velarx_base::trace::point("db ready");
        Ok(db)
    }

    pub async fn open_in_memory() -> DbResult<Self> {
        let conn = Connection::open_in_memory().await?;
        let db = Self {
            conn: Arc::new(Conn::new(conn, false, None)),
            path: None,
            files: layer_files::of_directory(None),
            more: Arc::new(Vec::new()),
            missing: Arc::new(Vec::new()),
        };
        db.init_pragmas().await?;
        db.init_schema().await?;
        Ok(db)
    }

    async fn init_schema(&self) -> DbResult<()> {
        self.conn
            .call(|conn| schema::init(conn).map_err(|e| velarx_types::SqlError::Other(Box::new(e))))
            .await?;
        Ok(())
    }

    /// Run `function` on the connection ([`Conn::call`]), its error as a
    /// [`DbError`].
    pub async fn call<F, R>(&self, function: F) -> DbResult<R>
    where
        F: FnOnce(&mut rusqlite::Connection) -> velarx_types::SqlResult<R> + Send + 'static,
        R: Send + 'static,
    {
        Ok(self.conn.call(function).await?)
    }

    /// Get a reference to the underlying connection (for raw queries)
    pub fn conn(&self) -> &Conn {
        &self.conn
    }

    /// Close the connection.  When it is the last one to the store, SQLite
    /// writes the log of the database back into it and removes the `-wal` and
    /// `-shm` files (a disk wait for the log, none when nothing was written);
    /// another process that has the store open leaves that to the one that
    /// closes last, and this does not wait for it.  The database of this
    /// handle, and of its clones, is empty from then on: the end of a
    /// process, not a pause.
    pub async fn close(&self) -> DbResult<()> {
        close_connection(&self.conn).await?;
        Ok(())
    }

    /// Stop the thread of the connection, as a connection that went away:
    /// every later call fails.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn stop(&self) -> DbResult<()> {
        self.conn.raw().clone().close().await?;
        Ok(())
    }

    /// Whether the database was closed, at the end of the process: a task
    /// that still runs finds every call refused, which is not a fault of
    /// the store.
    pub fn is_closed(&self) -> bool {
        self.conn.closed.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether the database answers: a read of its schema.
    pub async fn ping(&self) -> DbResult<()> {
        self.conn
            .call(|conn| {
                conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// The file of the database (none in memory).
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref().map(|p| p.as_path())
    }
}

/// How many connections to the store this process has opened.  While one is
/// open, a new connection finds the index of the log in shared memory; the
/// first one of a process rebuilds it from the whole -wal file (milliseconds,
/// more as the log grows).  Counted for the trace: a command opens the store
/// cold once (`db open cold`, tests/perf/phases.py and
/// tests/e2e/bats/run-*.bats).
pub(super) static KEPT: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);

/// The connections of the stores this process opened (the engine's, the
/// service's), which `close_all` closes when the process ends.
static OPEN: std::sync::Mutex<Vec<std::sync::Weak<Conn>>> = std::sync::Mutex::new(Vec::new());

/// The process that registered `close_all` with the end of the process: a
/// child that forks from it and ends has no connection thread to ask.
static CLOSER: std::sync::OnceLock<u32> = std::sync::OnceLock::new();

/// A connection to the store is opened: the trace point says whether it is
/// the first of the process.
fn trace_open() {
    let cold = KEPT.load(std::sync::atomic::Ordering::Relaxed) <= 0;
    velarx_base::trace::point(if cold { "db open cold" } else { "db open" });
}

/// Close the connections of the stores this process opened, for the end of
/// the process (`exit` skips the `Drop`s that would close them, and SQLite
/// leaves the log of a connection that does not close).
pub fn close_all() {
    let open: Vec<_> = std::mem::take(&mut *OPEN.locked())
        .into_iter()
        .filter_map(|c| c.upgrade())
        .collect();
    if open.is_empty() {
        return;
    }
    velarx_base::trace::point("db close");
    // (a thread: the process may end in a task of a runtime, which cannot
    // wait for another future)
    let _ = std::thread::Builder::new()
        .name("db-close".into())
        .spawn(move || {
            for conn in open {
                block_on(async { close_connection(&conn).await });
            }
        })
        .map(|t| t.join());
    velarx_base::trace::point("db closed");
}

/// The connection of a `Database`, which is closed, and waited for, when the
/// last handle of the database goes: the connection thread of
/// `tokio_rusqlite` closes at its own pace, and a process that ends before
/// it has done leaves the log of the store.
pub struct Conn {
    conn: Option<Connection>,
    /// Touched after each commit that changed rows (see `changes`); none
    /// for a database in memory or a read-only store
    changes: Option<Arc<changes::Changes>>,
    /// Whether it has a log to write back (not a database in memory, nor
    /// a read-only store opened immutable)
    file: bool,
    /// Whether it was closed (`close_connection`): every call fails from
    /// then on (the empty database that took its place is not the store)
    closed: Arc<std::sync::atomic::AtomicBool>,
}

impl Conn {
    pub(super) fn new(conn: Connection, file: bool, changes: Option<changes::Changes>) -> Self {
        Self {
            conn: Some(conn),
            changes: changes.map(Arc::new),
            file,
            closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }
}

impl Conn {
    /// Run `function` on the connection.  When it changed rows (what it
    /// committed is published when it returns), the other processes are
    /// told, once and after the commit: every write of the database goes
    /// through here, so no writer has to remember to.  (A write that is
    /// rolled back tells too: whoever wakes looks and finds nothing new.)
    ///
    /// Rows changed in a transaction that the call leaves open are told by
    /// the call that ends it, never before its commit.
    pub async fn call<F, R>(&self, function: F) -> velarx_types::SqlResult<R>
    where
        F: FnOnce(&mut rusqlite::Connection) -> velarx_types::SqlResult<R> + Send + 'static,
        R: Send + 'static,
    {
        let connection = self.raw();
        // (checked on the thread of the connection, after the close that
        // set it: a call queued behind the close finds it set)
        let closed = self.closed.clone();
        let Some(changes) = self.changes.clone() else {
            return connection
                .call(move |conn| {
                    if closed.load(std::sync::atomic::Ordering::Acquire) {
                        return Err(velarx_types::SqlError::ConnectionClosed);
                    }
                    function(conn)
                })
                .await
                .map_err(Into::into);
        };
        connection
            .call(move |conn| {
                if closed.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(velarx_types::SqlError::ConnectionClosed);
                }
                let before = conn.total_changes();
                volatile::call_begins();
                let result = function(conn);
                let changed = conn.total_changes().saturating_sub(before);
                volatile::call_ends(conn, i64::try_from(changed).unwrap_or(i64::MAX));
                changes.changed(changed != 0, conn.is_autocommit());
                result
            })
            .await
            .map_err(Into::into)
    }

    /// The connection itself, which tells nobody: for this module only
    /// (the close), every other call goes through [`Self::call`].
    fn raw(&self) -> &Connection {
        self.conn
            .as_ref()
            .expect("the connection is there until the drop")
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take().filter(|_| self.file) else {
            return;
        };
        // (a thread: this may be a task of a runtime, which cannot wait for
        // another future)
        let _ = std::thread::Builder::new()
            .name("db-close".into())
            .spawn(move || block_on(close_raw(&conn)))
            .map(|t| t.join());
    }
}

/// Wait for `future` on a runtime of its own.
fn block_on<F: std::future::Future>(future: F) -> Option<F::Output> {
    let rt = tokio::runtime::Builder::new_current_thread().build().ok()?;
    Some(rt.block_on(future))
}

/// Close `conn` (see `Database::close`).
async fn close_connection(conn: &Conn) -> velarx_types::SqlResult<()> {
    conn.closed
        .store(true, std::sync::atomic::Ordering::Release);
    close_raw(conn.raw()).await
}

async fn close_raw(conn: &Connection) -> velarx_types::SqlResult<()> {
    conn.call(|conn| -> velarx_types::SqlResult<()> {
        // (in memory: nothing to write back, and nothing left behind)
        if conn.path().is_none_or(str::is_empty) {
            return Ok(());
        }
        let open = std::mem::replace(conn, rusqlite::Connection::open_in_memory()?);
        // (a process that wrote only volatile rows leaves the log to the next
        // one, see `volatile`)
        volatile::before_close(&open);
        let path = open.path().map(std::path::PathBuf::from);
        open.close().map_err(|(_, e)| e)?;
        if let Some(path) = path {
            volatile::after_close(&path);
        }
        Ok(())
    })
    .await
    .map_err(Into::into)
}

extern "C" fn close_at_exit() {
    if CLOSER.get() == Some(&std::process::id()) {
        close_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::m_digest;
    use crate::testing::image;
    use velarx_types::digest::Algorithm;

    /// Wait for the next change, a failure when none comes (the bound is
    /// for a hung test, not a measure).
    async fn next_commit(watch: &mut ChangeWatch) {
        tokio::time::timeout(std::time::Duration::from_secs(10), watch.changed())
            .await
            .expect("the commit was announced")
            .unwrap();
    }

    /// Any commit that changes rows is announced to the watches of the
    /// other connections: an image, and a write made through the raw
    /// connection (the collector's).
    #[tokio::test]
    async fn any_commit_is_announced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let writer = Database::open(&path).await.unwrap();
        let reader = Database::open(&path).await.unwrap();
        let mut watch = reader.watch_changes().unwrap();
        writer.insert_image(&image("a")).await.unwrap();
        next_commit(&mut watch).await;
        writer
            .conn()
            .call(|conn| {
                let tx = crate::write_tx(conn)?;
                tx.execute("DELETE FROM images WHERE id = 'a'", [])?;
                tx.commit()?;
                Ok(())
            })
            .await
            .unwrap();
        next_commit(&mut watch).await;
    }

    /// Rows changed in a transaction left open by a call are told by the
    /// call that commits it, not before: the touch of the change file
    /// (its time, set back to the epoch here) waits for the commit.
    #[tokio::test]
    async fn a_transaction_is_told_at_its_commit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let db = Database::open(&path).await.unwrap();
        let file = std::fs::File::options()
            .write(true)
            .open(changes::path_of(&path))
            .unwrap();
        let touched = || file.metadata().unwrap().modified().unwrap() != std::time::UNIX_EPOCH;
        file.set_times(std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
            .unwrap();
        db.conn()
            .call(|conn| {
                conn.execute_batch(
                    "BEGIN; INSERT INTO images (id, manifest_digest, config_digest, manifest, config, created_at) VALUES ('i','m','c','{}','{}','now');",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        assert!(!touched(), "told before the commit");
        db.conn()
            .call(|conn| Ok(conn.execute_batch("COMMIT")?))
            .await
            .unwrap();
        assert!(touched(), "the commit was not told");
    }

    /// The announcement comes after the commit is published: whoever wakes
    /// finds the rows, for each of many commits.
    #[tokio::test]
    async fn an_announced_commit_is_visible() {
        const COMMITS: usize = 200;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let writer = Database::open(&path).await.unwrap();
        let reader = Database::open(&path).await.unwrap();
        let mut watch = reader.watch_changes().unwrap();
        let writing = tokio::spawn(async move {
            for n in 0..COMMITS {
                writer.insert_image(&image(&format!("i{n}"))).await.unwrap();
            }
        });
        let mut seen = 0;
        while seen < COMMITS {
            next_commit(&mut watch).await;
            let now = reader.list_images().await.unwrap().len();
            assert!(now >= seen, "the images only grow: {now} after {seen}");
            seen = now;
        }
        writing.await.unwrap();
    }

    /// A task that still runs when the process closes the store is refused,
    /// and does not read the empty database that took the place of the
    /// store: the database says that it was closed, so that the task can
    /// tell that from a fault.
    #[tokio::test]
    async fn a_closed_database_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("db.sqlite")).await.unwrap();
        assert!(!db.is_closed());
        db.close().await.unwrap();
        assert!(db.is_closed());
        // (the clones of the handle are closed with it)
        assert!(db.clone().is_closed());
        let err = db.get_container_ext("x").await.unwrap_err().to_string();
        assert!(!err.contains("no such table"), "{err}");
        assert!(db.list_containers(true).await.is_err());
    }

    /// The directories and the file a new store makes are its user's alone;
    /// an existing directory keeps its mode.
    #[tokio::test]
    async fn a_new_store_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("existing");
        std::fs::create_dir(&existing).unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = existing.join("a/b/db.sqlite");
        let db = Database::open(&path).await.unwrap();
        // (a connection makes the `-wal` file once it writes)
        db.insert_image(&ImageRecord {
            id: "img".into(),
            manifest_digest: m_digest(),
            config_digest: Digest::of(Algorithm::Sha256, b"c"),
            created_at: "now".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(mode(&existing), 0o755);
        assert_eq!(mode(&existing.join("a")), 0o700);
        assert_eq!(mode(&existing.join("a/b")), 0o700);
        assert_eq!(mode(&path), 0o600);
        let wal = existing.join("a/b/db.sqlite-wal");
        if wal.exists() {
            assert_eq!(mode(&wal), 0o600);
        }
    }

    /// The files of the database in `dir` (the notice file of the changes
    /// is not SQLite's).
    fn files(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| !n.ends_with("-changes"))
            .collect();
        names.sort();
        names
    }

    /// A store that was written and closed is its main file alone.
    #[tokio::test]
    async fn a_closed_store_is_one_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let db = Database::open(&path).await.unwrap();
        db.insert_image(&image("aaa")).await.unwrap();
        assert!(db.wal_size() > 0);
        let clone = db.clone();
        db.close().await.unwrap();
        // (what was written is in the file, and the clones are closed too)
        assert_eq!(files(dir.path()), ["db.sqlite"]);
        assert!(clone.list_images().await.is_err());
        assert!(Database::open_read_only(&path).await.is_ok());
        let db = Database::open(&path).await.unwrap();
        assert_eq!(db.list_images().await.unwrap().len(), 1);
        // closing twice, and a store that was only read
        db.close().await.unwrap();
        db.close().await.unwrap();
        assert_eq!(files(dir.path()), ["db.sqlite"]);
    }

    /// The last of two connections to close leaves nothing; the first leaves
    /// the files, and does not wait for the other.
    #[tokio::test]
    async fn the_last_connection_to_close_removes_the_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let first = Database::open(&path).await.unwrap();
        let second = Database::open(&path).await.unwrap();
        first.insert_image(&image("aaa")).await.unwrap();
        first.close().await.unwrap();
        assert!(first.wal_size() > 0);
        assert!(files(dir.path()).contains(&"db.sqlite-shm".to_string()));
        assert_eq!(second.list_images().await.unwrap().len(), 1);
        second.close().await.unwrap();
        assert_eq!(files(dir.path()), ["db.sqlite"]);
    }

    /// A process of this test that holds a store open until its input ends,
    /// after it wrote an image (`CLOSE_TEST_HOLDER`: the path).
    #[tokio::test]
    async fn holder_of_a_store() {
        let Some(path) = std::env::var_os("CLOSE_TEST_HOLDER") else {
            return;
        };
        let db = Database::open(&path).await.unwrap();
        db.insert_image(&image("bbb")).await.unwrap();
        println!("held");
        std::io::Read::read_to_end(&mut std::io::stdin(), &mut Vec::new()).unwrap();
        // (this one ends as a command does: through `exit`)
        std::process::exit(0);
    }

    /// Start the holder in another process; it has written when this returns.
    fn hold(path: &Path) -> std::process::Child {
        use std::io::BufRead;
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "conn::tests::holder_of_a_store", "--nocapture"])
            .env("CLOSE_TEST_HOLDER", path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        // (one test thread: libtest writes "test NAME ... " before the
        // test runs, on the line "held" ends)
        while !line.trim_end().ends_with("held") {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "the holder ended");
        }
        child
    }

    /// Two processes: the one that closes last cleans, whichever it is.
    #[tokio::test]
    async fn the_last_process_to_close_removes_the_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let db = Database::open(&path).await.unwrap();
        let mut holder = hold(&path);
        db.insert_image(&image("aaa")).await.unwrap();
        // this one closes first: the other holds the store, so the files stay
        // (and the close does not wait for it)
        db.close().await.unwrap();
        assert!(files(dir.path()).contains(&"db.sqlite-shm".to_string()));
        // the holder ends through `exit`, the last: the files go
        drop(holder.stdin.take());
        assert!(holder.wait().unwrap().success());
        assert_eq!(files(dir.path()), ["db.sqlite"]);
        let db = Database::open(&path).await.unwrap();
        assert_eq!(db.list_images().await.unwrap().len(), 2);
        db.close().await.unwrap();
    }

    /// A process that is killed leaves its log, which the next open recovers.
    #[tokio::test]
    async fn a_killed_process_leaves_a_log_that_the_next_open_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let mut holder = hold(&path);
        holder.kill().unwrap();
        holder.wait().unwrap();
        assert!(files(dir.path()).contains(&"db.sqlite-wal".to_string()));
        assert!(Database::open_read_only(&path).await.is_err());
        let db = Database::open(&path).await.unwrap();
        assert_eq!(db.get_image("bbb").await.unwrap().id, "bbb");
        db.close().await.unwrap();
        assert_eq!(files(dir.path()), ["db.sqlite"]);
        assert!(Database::open_read_only(&path).await.is_ok());
    }
}
