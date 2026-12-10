// SPDX-License-Identifier: Apache-2.0
//! The processes that live in the namespaces of the rootless tree, as the
//! store's database records them.

use crate::{own, start_time, store, Holder, Kind};
use std::io;
use std::path::PathBuf;
use std::sync::OnceLock;
use velarx_tree_core::{self as tree_core, Record, Replaced, Seen, Write};

/// The store's database (its namespaces tables) this process joined, and
/// the boot: where the processes it starts record themselves
/// (`register_holder`).
static STORE: OnceLock<(PathBuf, String)> = OnceLock::new();

/// Run `f` on a connection opened for the call at `db`.
fn with_connection<T>(
    db: &std::path::Path,
    f: impl FnOnce(&mut rusqlite::Connection) -> io::Result<T>,
) -> io::Result<T> {
    f(&mut *store::open(db)?)
}

/// Whether `enter` recorded this process as a holder (in its transaction).
static RECORDED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn db_error(what: &'static str) -> impl FnOnce(rusqlite::Error) -> io::Error {
    move |e| io::Error::other(format!("the namespaces in the database ({what}): {e}"))
}

/// This process is in the namespaces that the store `db` records (it was
/// started in them): what it starts can be recorded there.
pub fn remember(db: PathBuf) -> io::Result<()> {
    let boot_id = store::boot_id()?;
    let _ = STORE.set((db, boot_id));
    Ok(())
}

/// Record that process `pid` lives in the namespaces of this one and
/// outlives it perhaps (the monitor of a container, pasta, the DNS server):
/// the next command joins the namespaces through it.  Nothing for a process
/// that did not join them (root).
pub fn register_holder(pid: u32, role: &str) {
    let Some((db, boot_id)) = STORE.get() else {
        return;
    };
    // (`enter` recorded it already)
    if pid == std::process::id() && RECORDED.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let result = (|| -> io::Result<()> {
        let pid = pid as i32;
        // (gone already: nothing to record)
        let Some(start) = start_time(pid) else {
            return Ok(());
        };
        let holder = Holder {
            pid,
            start,
            role: role.to_string(),
        };
        // (one transaction: the holder, and the others that are gone, so the
        // list stays the size of what lives)
        with_connection(db, |conn| {
            let recorded = RECORDED.load(std::sync::atomic::Ordering::Relaxed);
            velarx_lock_core::traced!(saw_tree(|s| s.later = Some(true)));
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(db_error("lock"))?;
            let notes = TxNotes::begun();
            // A process that joined or made the namespaces and recorded
            // nothing (a command that only reads, a process started in
            // them) records the pair it is in, if it is not the recorded
            // one, now that it starts what outlives it.
            let write = if recorded {
                Write::Add
            } else {
                record_tree(&tx, boot_id)?
            };
            store::add_holder(&tx, boot_id, store::TREE, &holder).map_err(db_error("add"))?;
            let gone: Vec<Holder> = store::load(&tx, boot_id, store::TREE)
                .map_err(db_error("read"))?
                .holders
                .into_iter()
                .filter(|h| start_time(h.pid) != Some(h.start))
                .collect();
            store::remove_holders(&tx, boot_id, store::TREE, &gone).map_err(db_error("forget"))?;
            tx.commit().map_err(db_error("commit"))?;
            notes.committed(write);
            RECORDED.store(true, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        })
    })();
    if let Err(e) = result {
        tracing::warn!("Cannot record the {role} {pid} as a member of the user namespace: {e}");
    }
}

/// The notes of one write transaction of the tree, for the replay of the
/// steps through `velarx_tree_core` (a test with the feature `trace`): the
/// begin when the transaction has begun, and its end when the guard goes: a
/// commit if `committed` was called after the real one, an abort if not
/// (the transaction is rolled back with it).  What the commit wrote is what
/// the decision said, as the caller gives it.
pub struct TxNotes {
    #[allow(
        dead_code,
        reason = "read only by the notes, which are nothing without the feature"
    )]
    written: Option<Write>,
}

impl TxNotes {
    /// The write lock of the database is taken.
    pub fn begun() -> Self {
        velarx_lock_core::traced!(did_tree(velarx_tree_core::Op::Begin));
        Self { written: None }
    }

    /// The transaction is committed, having written `write`.
    pub fn committed(mut self, write: Write) {
        self.written = Some(write);
    }
}

impl Drop for TxNotes {
    fn drop(&mut self) {
        velarx_lock_core::traced!(did_tree(match self.written {
            Some(write) => velarx_tree_core::Op::Commit(write),
            None => velarx_tree_core::Op::Abort,
        }));
    }
}

/// Record in `tx` that this process, `me`, is in the pair of the tree.  What
/// `write` says (`velarx_tree_core::written`): with `Fresh` a pair of its
/// own (the holders of the pair recorded before are not in it), with
/// `NewMnt` a mount namespace of its own in the recorded user namespace.
/// The holders that are `gone` are forgotten.
pub fn record_pair(
    tx: &rusqlite::Connection,
    boot_id: &str,
    write: Write,
    gone: &[Holder],
    me: &Holder,
) -> io::Result<()> {
    if matches!(write, Write::Fresh) {
        store::clear_holders(tx, boot_id, store::TREE).map_err(db_error("clear"))?;
        store::store(tx, boot_id, store::TREE, Kind::User, &own(Kind::User)?)
            .map_err(db_error("store user"))?;
    }
    if matches!(write, Write::Fresh | Write::NewMnt) {
        store::store(tx, boot_id, store::TREE, Kind::Mnt, &own(Kind::Mnt)?)
            .map_err(db_error("store mnt"))?;
    }
    store::remove_holders(tx, boot_id, store::TREE, gone).map_err(db_error("forget"))?;
    store::add_holder(tx, boot_id, store::TREE, me).map_err(db_error("add"))
}

/// This process recorded nothing when it joined: record the pair it is in
/// when it is not the recorded one (`velarx_tree_core::record`).  A recorded
/// namespace that a holder lives in is not replaced (this process made its
/// own while the holder of that one was not recorded yet): what this
/// process starts would split the processes of the user in two trees, so it
/// is an error.  What it writes is what the commit that follows, in
/// `register_holder`, makes of the holder as well.
fn record_tree(tx: &rusqlite::Transaction<'_>, boot_id: &str) -> io::Result<Write> {
    let stored = store::load(tx, boot_id, store::TREE).map_err(db_error("read"))?;
    let is_recorded = |kind: Kind| -> io::Result<bool> {
        let own = own(kind)?;
        Ok(stored.namespace(kind).is_some_and(|s| s.is_same(&own)))
    };
    let (in_user, in_mnt) = (is_recorded(Kind::User)?, is_recorded(Kind::Mnt)?);
    let replaced = tree_core::replaced(in_user, in_mnt);
    velarx_lock_core::traced!(saw_tree(|s| {
        s.in_user = Some(in_user);
        s.in_mnt = Some(in_mnt);
    }));
    let (kind, seen) = match replaced {
        Replaced::Nothing => return Ok(Write::Add),
        Replaced::User => (Kind::User, holders_seen(&stored, Kind::User)),
        Replaced::Mnt => (Kind::Mnt, holders_seen(&stored, Kind::Mnt)),
    };
    velarx_lock_core::traced!(saw_tree(|s| match kind {
        Kind::User => s.user = Some(seen),
        _ => s.mnt = Some(seen),
    }));
    let write = match tree_core::record(replaced, seen) {
        Record::Refuse => {
            return Err(io::Error::other(format!(
                "this process is not in the recorded {} namespace, which a process lives in",
                kind.name()
            )));
        }
        Record::Do(write) => write,
    };
    let pid = std::process::id() as i32;
    let me = Holder {
        pid,
        start: start_time(pid).ok_or_else(|| io::Error::other("cannot read my start time"))?,
        role: "engine".to_string(),
    };
    record_pair(tx, boot_id, write, &[], &me)?;
    Ok(write)
}

/// Whether a holder that lives is in the recorded namespace `recorded` of
/// `kind`.
pub enum Membership {
    /// It is not (another namespace, or it is gone: its namespace file does
    /// not exist).
    No,
    /// It is, and this is the descriptor of the namespace.
    Yes(std::os::fd::OwnedFd),
    /// The file of its namespace cannot be opened by this process (a holder
    /// that is not dumpable, looked at from another user namespace than the
    /// pair's): it lives, and nothing says it is not in the recorded one, so
    /// it is taken to be in it.  Taking it for absent would make a second
    /// pair while it lives.  The error of the open.
    Unknown(io::Error),
}

/// What the live holder `h` is to the recorded namespace of `kind`.  The
/// one test of who lives in a namespace: whoever decides that nobody does
/// (and so makes a pair, or replaces a namespace) asks this.
pub fn membership(h: &Holder, kind: Kind, recorded: &crate::NamespaceId) -> Membership {
    match crate::open_of(&h.pid.to_string(), kind) {
        Ok(fd) => {
            if crate::id_of(std::os::fd::AsFd::as_fd(&fd)).is_ok_and(|id| id.is_same(recorded)) {
                Membership::Yes(fd)
            } else {
                Membership::No
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Membership::No,
        // (gone since its start time was read: the kernel answers EACCES
        // for a process reaped during the open, and its pid may be another
        // process's now, one this process may not open)
        Err(_) if start_time(h.pid) != Some(h.start) => Membership::No,
        Err(e) => Membership::Unknown(e),
    }
}

/// What the holders of `stored` that live are to its namespace of `kind`: one
/// is in it (`Found`), none is but one cannot be looked at (`Unknown`), or
/// none lives in it (`Absent`).
fn holders_seen(stored: &crate::Stored, kind: Kind) -> Seen {
    let Some(recorded) = stored.namespace(kind) else {
        return Seen::Absent;
    };
    let mut seen = Seen::Absent;
    for h in stored
        .holders
        .iter()
        .filter(|h| start_time(h.pid) == Some(h.start))
    {
        match membership(h, kind, recorded) {
            Membership::Yes(_) => return Seen::Found,
            Membership::Unknown(_) => seen = Seen::Unknown,
            Membership::No => {}
        }
    }
    seen
}

/// The processes that live in the namespaces of this store, as far as the
/// database knows: the pids of the holders that are alive.  Empty for a
/// process that did not join them; a database that cannot be read is an
/// error.  Whoever looks for a process in some
/// other namespace (the network namespace of the bridges, when the process
/// that named it is gone) starts here.
pub fn members() -> io::Result<Vec<i32>> {
    let Some((db, boot_id)) = STORE.get() else {
        return Ok(Vec::new());
    };
    with_connection(db, |conn| {
        store::live_holders(conn, boot_id, store::TREE).map_err(db_error("read"))
    })
}

/// Remember that this process joined the namespaces recorded in `db` (for
/// `boot_id`), and whether `enter` recorded it as a holder in its own
/// transaction.
pub fn joined(db: &std::path::Path, boot_id: &str, recorded: bool) {
    let _ = STORE.set((db.to_path_buf(), boot_id.to_string()));
    RECORDED.store(recorded, std::sync::atomic::Ordering::Relaxed);
}
