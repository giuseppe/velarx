// SPDX-License-Identifier: Apache-2.0
//! The namespaces of a boot, in a file of the run directory.
//!
//! The file `<run>/ns/namespaces` has a record per scope: the namespaces of
//! the scope (one per kind: the device and inode of the namespace file and
//! the file handle of `name_to_handle_at`, which carries the unique id of
//! the namespace), the processes known to live in them (holders: monitors,
//! helpers, the engine), each with its start time so that a recycled pid is
//! not taken for them, and the descriptors a holder keeps them open as.  A
//! scope is whoever the namespaces belong to: [`ROOTLESS_NETNS`] for the
//! network namespace of the rootless bridge networks, [`container_scope`]
//! for the namespaces of a container or of the sandbox of a pod.
//!
//! ```text
//! boot BOOT
//! changes N
//! scope SCOPE
//! ns KIND DEV INO TYPE MOUNT HANDLE
//! holder PID START ROLE
//! fd PID START KIND FD
//! scope ...
//! ```
//!
//! The file names the boot it is of (`/proc/sys/kernel/random/boot_id`):
//! one of another boot describes namespaces that are gone and reads as
//! empty.  The run directory is a tmpfs, so it is never synced.  A
//! [`Store::change`] writes it whole, every scope it changed and the count
//! of changes together (a file beside it, renamed over it), under the lock
//! `<run>/ns/namespaces.lock`: a reader, which takes no lock, sees all of a
//! change or none of it.  The functions use no thread: they are called
//! before the process has any (the user namespace of a rootless command) as
//! well as on a blocking thread of the engine.

use crate::{Holder, Kind, NamespaceId, Stored};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// The scope of the network namespace of the rootless bridge networks.
pub const ROOTLESS_NETNS: &str = "rootless-netns";

/// The scope of the namespaces of the container (or pod) `id`.
pub fn container_scope(id: &str) -> String {
    format!("container/{id}")
}

/// The file of the records, below [`crate::RUN_DIR`].
const FILE: &str = "namespaces";
/// The lock of every change of the records.
const LOCK: &str = "namespaces.lock";

/// The descriptor `fd` of the holder `pid` (started at `start`) is the
/// namespace of `kind` of its scope.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HeldFd {
    pid: i32,
    start: u64,
    kind: Kind,
    fd: i32,
}

/// The record of a scope as it is in its file.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Record {
    stored: Stored,
    fds: Vec<HeldFd>,
}

impl Record {
    fn is_empty(&self) -> bool {
        self.stored.namespaces.is_empty() && self.stored.holders.is_empty()
    }

    /// One line per namespace (`ns KIND DEV INO TYPE MOUNT HANDLE`), per
    /// holder (`holder PID START ROLE`, the first recorded first) and per
    /// descriptor (`fd PID START KIND FD`).
    fn to_text(&self) -> String {
        let mut text = String::new();
        for (kind, id) in &self.stored.namespaces {
            text += &format!("ns {} {}\n", kind.name(), id.to_fields());
        }
        for h in &self.stored.holders {
            text += &format!("holder {} {} {}\n", h.pid, h.start, h.role);
        }
        for f in &self.fds {
            text += &format!("fd {} {} {} {}\n", f.pid, f.start, f.kind.name(), f.fd);
        }
        text
    }

    /// Add the line `line` of the record; `None` when it is none.
    fn parse_line(&mut self, line: &str) -> Option<()> {
        let mut fields = line.split(' ');
        match fields.next()? {
            "ns" => {
                let kind = Kind::parse(fields.next()?)?;
                let id = NamespaceId::from_fields(&mut fields)?;
                fields.next().is_none().then_some(())?;
                self.stored.namespaces.push((kind, id));
            }
            "holder" => {
                let pid = fields.next()?.parse().ok()?;
                let start = fields.next()?.parse().ok()?;
                let role = fields.collect::<Vec<_>>().join(" ");
                self.stored.holders.push(Holder { pid, start, role });
            }
            "fd" => {
                let held = HeldFd {
                    pid: fields.next()?.parse().ok()?,
                    start: fields.next()?.parse().ok()?,
                    kind: Kind::parse(fields.next()?)?,
                    fd: fields.next()?.parse().ok()?,
                };
                fields.next().is_none().then_some(())?;
                self.fds.push(held);
            }
            _ => return None,
        }
        Some(())
    }

    /// The descriptors of the namespace of `kind` of the holders that live,
    /// as (pid, descriptor): the holder recorded last first.
    fn held(&self, kind: Kind) -> Vec<(i32, i32)> {
        (self.stored.holders.iter().rev())
            .filter(|h| crate::start_time(h.pid) == Some(h.start))
            .flat_map(|h| {
                (self.fds.iter())
                    .filter(move |f| f.pid == h.pid && f.start == h.start && f.kind == kind)
                    .map(|f| (f.pid, f.fd))
            })
            .collect()
    }
}

/// The file of the records: every scope, and the count of changes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Records {
    changes: i64,
    scopes: BTreeMap<String, Record>,
}

impl Records {
    fn to_text(&self, boot: &str) -> String {
        let mut text = format!("boot {boot}\nchanges {}\n", self.changes);
        for (scope, record) in &self.scopes {
            if !record.is_empty() {
                text += &format!("scope {scope}\n{}", record.to_text());
            }
        }
        text
    }

    /// The records in `text` if they are of `boot`, none if of another;
    /// `None` when `text` is not the file of the records.
    fn parse(text: &str, boot: &str) -> Option<Records> {
        let mut lines = text.lines();
        if lines.next()?.strip_prefix("boot ")? != boot {
            return Some(Records::default());
        }
        let mut records = Records {
            changes: lines.next()?.strip_prefix("changes ")?.parse().ok()?,
            scopes: BTreeMap::new(),
        };
        let mut scope: Option<&mut Record> = None;
        for line in lines {
            if let Some(name) = line.strip_prefix("scope ") {
                check_scope(name).ok()?;
                scope = Some(records.scopes.entry(name.to_string()).or_default());
            } else {
                scope.as_deref_mut()?.parse_line(line)?;
            }
        }
        Some(records)
    }
}

/// The records of the namespaces of the run directory `<run>`, of this
/// boot.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
    boot: String,
}

/// What [`Store::change`] gives its closure: the records, read once under
/// the lock and written when the closure succeeds.
pub struct Change {
    records: Records,
    /// a namespace was recorded or forgotten
    moved: bool,
}

/// The records of the namespaces in the run directory `run`.
pub fn open(run: &Path) -> io::Result<Store> {
    Ok(Store {
        dir: run.join(crate::RUN_DIR),
        boot: crate::boot_id()?,
    })
}

fn context(what: String, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// Whether `scope` is one: names of letters, digits, `-`, `_` and `.`
/// joined by `/`, none of them `.` or `..`.
fn check_scope(scope: &str) -> io::Result<()> {
    let fine = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    if !scope.split('/').all(fine) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{scope:?} is not a scope of namespaces"),
        ));
    }
    Ok(())
}

impl Store {
    fn file(&self) -> PathBuf {
        self.dir.join(FILE)
    }

    /// Every record, as the file has them now.
    fn records(&self) -> io::Result<Records> {
        let path = self.file();
        match std::fs::read_to_string(&path) {
            Ok(text) => Records::parse(&text, &self.boot).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: not the records of namespaces", path.display()),
                )
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Records::default()),
            Err(e) => Err(context(format!("read {}", path.display()), e)),
        }
    }

    fn record(&self, scope: &str) -> io::Result<Record> {
        check_scope(scope)?;
        Ok(self.records()?.scopes.remove(scope).unwrap_or_default())
    }

    /// What is recorded for `scope`.
    pub fn load(&self, scope: &str) -> io::Result<Stored> {
        Ok(self.record(scope)?.stored)
    }

    /// What is recorded for each of `scopes`, read at once: one change
    /// made all of them or none.
    pub fn load_each(&self, scopes: &[&str]) -> io::Result<Vec<Stored>> {
        for scope in scopes {
            check_scope(scope)?;
        }
        let mut records = self.records()?;
        Ok((scopes.iter())
            .map(|scope| records.scopes.remove(*scope).unwrap_or_default().stored)
            .collect())
    }

    /// The descriptors recorded for the namespace of `kind` of `scope`, of
    /// the holders that live, as (pid, descriptor); the latest recorded
    /// first.
    pub fn held(&self, scope: &str, kind: Kind) -> io::Result<Vec<(i32, i32)>> {
        Ok(self.record(scope)?.held(kind))
    }

    /// The namespace of `kind` of `scope`, opened again: the descriptor a
    /// live holder keeps it as, else its handle (which the kernel refuses
    /// to a rootless process that is not in the namespace).  Only the
    /// recorded namespace is returned; `None` when nothing opens it.
    pub fn reopen(&self, scope: &str, kind: Kind) -> io::Result<Option<OwnedFd>> {
        let record = self.record(scope)?;
        let Some(recorded) = record.stored.namespace(kind) else {
            return Ok(None);
        };
        let is_it = |fd: OwnedFd| {
            crate::id_of(fd.as_fd())
                .is_ok_and(|got| got.is_same(recorded))
                .then_some(fd)
        };
        Ok((record.held(kind).into_iter())
            .find_map(|(pid, fd)| {
                crate::open_held(&crate::path_in(pid as u32, fd))
                    .ok()
                    .and_then(is_it)
            })
            .or_else(|| crate::open(recorded).ok().and_then(is_it)))
    }

    /// A number that moves when a namespace is recorded or forgotten.
    pub fn changes(&self) -> io::Result<i64> {
        Ok(self.records()?.changes)
    }

    /// Run `f` on the records under their lock, and write what it changed,
    /// whole, when it succeeds; nothing is written when it fails.
    pub fn change<T>(&self, f: impl FnOnce(&mut Change) -> io::Result<T>) -> io::Result<T> {
        velarx_base::ipc::create_private_dirs(&self.dir)?;
        let path = self.dir.join(LOCK);
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .map_err(|e| context(format!("open {}", path.display()), e))?;
        let lock = velarx_sys::flock::Held::lock(lock, rustix::fs::FlockOperation::LockExclusive)
            .map_err(|e| context(format!("lock {}", path.display()), e))?;
        let before = self.records()?;
        let mut change = Change {
            records: before.clone(),
            moved: false,
        };
        let out = f(&mut change)?;
        let mut after = change.records;
        after.scopes.retain(|_, record| !record.is_empty());
        if change.moved {
            after.changes = after.changes.wrapping_add(1);
        }
        if after != before {
            self.write(&after)?;
        }
        drop(lock);
        Ok(out)
    }

    /// Write `records` as the file, whole.
    fn write(&self, records: &Records) -> io::Result<()> {
        let path = self.file();
        let tmp = self.dir.join(format!(".{FILE}.tmp"));
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| f.write_all(records.to_text(&self.boot).as_bytes()))
            .and_then(|()| std::fs::rename(&tmp, &path))
            .map_err(|e| context(format!("write {}", path.display()), e))
    }
}

impl Change {
    fn record(&mut self, scope: &str) -> io::Result<&mut Record> {
        check_scope(scope)?;
        Ok(self.records.scopes.entry(scope.to_string()).or_default())
    }

    /// What is recorded for `scope`, with what this change did to it.
    pub fn load(&mut self, scope: &str) -> io::Result<Stored> {
        Ok(self.record(scope)?.stored.clone())
    }

    /// Record the namespace of `kind` of `scope`.
    pub fn store(&mut self, scope: &str, kind: Kind, id: &NamespaceId) -> io::Result<()> {
        let record = self.record(scope)?;
        match record
            .stored
            .namespaces
            .iter_mut()
            .find(|(k, _)| *k == kind)
        {
            Some((_, old)) if old == id => return Ok(()),
            Some((_, old)) => *old = id.clone(),
            None => record.stored.namespaces.push((kind, id.clone())),
        }
        self.moved = true;
        Ok(())
    }

    /// Record a process that lives in the namespaces of `scope`: the last
    /// recorded, if it was already.
    pub fn add_holder(&mut self, scope: &str, holder: &Holder) -> io::Result<()> {
        let holders = &mut self.record(scope)?.stored.holders;
        holders.retain(|h| (h.pid, h.start) != (holder.pid, holder.start));
        holders.push(holder.clone());
        Ok(())
    }

    /// Record that `holder` keeps the namespace of `kind` of `scope` open
    /// as its descriptor `fd`; the holders of the scope that are gone are
    /// forgotten.
    pub fn add_held(
        &mut self,
        scope: &str,
        holder: &Holder,
        kind: Kind,
        fd: i32,
    ) -> io::Result<()> {
        let gone: Vec<Holder> = (self.record(scope)?.stored.holders.iter())
            .filter(|h| crate::start_time(h.pid) != Some(h.start))
            .cloned()
            .collect();
        self.remove_holders(scope, &gone)?;
        self.add_holder(scope, holder)?;
        let fds = &mut self.record(scope)?.fds;
        fds.retain(|f| (f.pid, f.start, f.kind) != (holder.pid, holder.start, kind));
        fds.push(HeldFd {
            pid: holder.pid,
            start: holder.start,
            kind,
            fd,
        });
        Ok(())
    }

    /// Forget the processes `gone`, and the descriptors they kept.
    pub fn remove_holders(&mut self, scope: &str, gone: &[Holder]) -> io::Result<()> {
        let record = self.record(scope)?;
        let is_gone = |pid: i32, start: u64| gone.iter().any(|g| (g.pid, g.start) == (pid, start));
        record.stored.holders.retain(|h| !is_gone(h.pid, h.start));
        record.fds.retain(|f| !is_gone(f.pid, f.start));
        Ok(())
    }

    /// Forget every process of `scope`: the namespaces they lived in are not
    /// the ones that are recorded any more.
    pub fn clear_holders(&mut self, scope: &str) -> io::Result<()> {
        let record = self.record(scope)?;
        record.stored.holders.clear();
        record.fds.clear();
        Ok(())
    }

    /// Forget `scope`: its namespaces and its holders (the namespace of a
    /// container that ended).  The other scopes stay.
    pub fn drop_scope(&mut self, scope: &str) -> io::Result<()> {
        let record = self.record(scope)?;
        let had = !record.stored.namespaces.is_empty();
        *record = Record::default();
        self.moved |= had;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Handle;

    fn store() -> (Store, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        (open(dir.path()).unwrap(), dir)
    }

    fn id(ino: u64, with_handle: bool) -> NamespaceId {
        NamespaceId {
            dev: 4,
            ino,
            handle: with_handle.then(|| Handle {
                handle_type: 241,
                mount_id: 7,
                bytes: ino.to_le_bytes().to_vec(),
            }),
        }
    }

    fn holder(pid: i32) -> Holder {
        Holder {
            pid,
            start: 1000 + pid as u64,
            role: "monitor".into(),
        }
    }

    fn me() -> Holder {
        let pid = std::process::id() as i32;
        Holder {
            pid,
            start: crate::start_time(pid).unwrap(),
            role: "monitor".into(),
        }
    }

    /// A descriptor is held by a process that lives with the start time
    /// recorded; a pid another process took over holds nothing.
    #[test]
    fn a_holder_that_is_not_the_process_recorded_holds_nothing() {
        let (s, _dir) = store();
        let mine = me();
        s.change(|c| c.add_held("s", &mine, Kind::Net, 3)).unwrap();
        assert_eq!(s.held("s", Kind::Net).unwrap(), [(mine.pid, 3)]);
        let reused = Holder {
            start: mine.start + 1,
            ..mine.clone()
        };
        s.change(|c| {
            c.clear_holders("s")?;
            c.add_held("s", &reused, Kind::Net, 3)
        })
        .unwrap();
        assert!(s.held("s", Kind::Net).unwrap().is_empty());
    }

    /// Every field of a record reads back, a handle or none, a role with
    /// spaces; a file that is no record is an error that names it.
    #[test]
    fn a_record_reads_back_as_it_was_written() {
        let (s, dir) = store();
        assert_eq!(s.load("s").unwrap(), Stored::default());
        let spaced = Holder {
            role: "a role".into(),
            ..holder(5)
        };
        s.change(|c| {
            c.store("s", Kind::User, &id(10, true))?;
            c.store("s", Kind::Mnt, &id(11, false))?;
            c.add_holder("s", &spaced)
        })
        .unwrap();
        let a = s.load("s").unwrap();
        assert_eq!(a.namespace(Kind::User), Some(&id(10, true)));
        assert_eq!(a.namespace(Kind::Mnt), Some(&id(11, false)));
        assert_eq!(a.holders, vec![spaced]);
        let file = dir.path().join("ns/namespaces");
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(
            text.starts_with(&format!("boot {}\nchanges ", s.boot)),
            "{text}"
        );
        assert!(text.contains("\nscope s\n"), "{text}");
        std::fs::write(&file, "boot x\nnope\n").unwrap();
        assert!(s.load("s").is_ok(), "another boot reads as empty");
        for bad in [
            format!("boot {}\nnope\n", s.boot),
            format!("boot {}\nchanges 1\nns net 1 2 3 4 -\n", s.boot),
            format!("boot {}\nchanges 1\nscope ../x\n", s.boot),
            format!("boot {}\nchanges x\n", s.boot),
        ] {
            std::fs::write(&file, bad).unwrap();
            let e = s.load("s").unwrap_err();
            assert!(e.to_string().contains(&file.display().to_string()), "{e}");
            assert!(
                s.change(|c| c.add_holder("s", &holder(1))).is_err(),
                "no change on it"
            );
        }
    }

    /// The record of another boot is of namespaces that are gone.
    #[test]
    fn the_record_of_another_boot_is_empty() {
        let (s, _dir) = store();
        s.change(|c| c.store("s", Kind::User, &id(10, true)))
            .unwrap();
        let other = Store {
            boot: "another-boot".into(),
            ..s.clone()
        };
        assert_eq!(other.load("s").unwrap(), Stored::default());
        other
            .change(|c| c.store("s", Kind::User, &id(20, true)))
            .unwrap();
        assert_eq!(s.load("s").unwrap(), Stored::default());
    }

    #[test]
    fn one_kind_is_replaced_and_the_other_stays() {
        let (s, _dir) = store();
        s.change(|c| {
            c.store("s", Kind::User, &id(10, true))?;
            c.store("s", Kind::Mnt, &id(11, true))
        })
        .unwrap();
        s.change(|c| c.store("s", Kind::Mnt, &id(12, true)))
            .unwrap();
        let got = s.load("s").unwrap();
        assert_eq!(got.namespace(Kind::User), Some(&id(10, true)));
        assert_eq!(got.namespace(Kind::Mnt), Some(&id(12, true)));
    }

    #[test]
    fn every_kind_is_stored() {
        let (s, _dir) = store();
        s.change(|c| {
            (Kind::ALL.into_iter().enumerate())
                .try_for_each(|(i, kind)| c.store("s", kind, &id(10 + i as u64, true)))
        })
        .unwrap();
        let got = s.load("s").unwrap();
        for (i, kind) in Kind::ALL.into_iter().enumerate() {
            assert_eq!(got.namespace(kind), Some(&id(10 + i as u64, true)));
        }
    }

    #[test]
    fn holders_are_added_removed_and_cleared() {
        let (s, _dir) = store();
        // the same pid with another start time is another process
        let recycled = Holder {
            start: 5,
            ..holder(2)
        };
        s.change(|c| {
            for pid in [1, 2, 3] {
                c.add_holder("s", &holder(pid))?;
            }
            c.add_holder("s", &recycled)
        })
        .unwrap();
        assert_eq!(s.load("s").unwrap().holders.len(), 4);
        s.change(|c| c.remove_holders("s", &[holder(2)])).unwrap();
        let left = s.load("s").unwrap().holders;
        assert_eq!(left, vec![holder(1), holder(3), recycled]);
        s.change(|c| c.clear_holders("s")).unwrap();
        assert!(s.load("s").unwrap().holders.is_empty());
    }

    /// A change that fails halfway writes nothing.
    #[test]
    fn a_failed_change_writes_nothing() {
        let (s, _dir) = store();
        s.change(|c| c.add_holder("s", &holder(1))).unwrap();
        let before = s.changes().unwrap();
        let r: io::Result<()> = s.change(|c| {
            c.clear_holders("s")?;
            c.store("s", Kind::Net, &id(1, true))?;
            Err(io::Error::other("halfway"))
        });
        assert!(r.is_err());
        assert_eq!(s.load("s").unwrap().holders, vec![holder(1)]);
        assert_eq!(s.changes().unwrap(), before);
    }

    /// A scope has its own namespaces and holders: dropping one leaves the
    /// others, and the same kind lives in each.
    #[test]
    fn scopes_are_kept_apart_and_dropped_alone() {
        let (s, dir) = store();
        let (a, b) = (container_scope("a"), container_scope("b"));
        s.change(|c| {
            c.store(&a, Kind::Net, &id(10, true))?;
            c.store(&b, Kind::Net, &id(20, true))?;
            c.store(ROOTLESS_NETNS, Kind::User, &id(30, true))?;
            c.add_holder(&a, &holder(1))?;
            c.add_holder(&b, &holder(1))?;
            c.add_holder(&b, &holder(2))
        })
        .unwrap();
        assert_eq!(
            s.load(&a).unwrap().namespace(Kind::Net),
            Some(&id(10, true))
        );
        assert_eq!(s.load(&b).unwrap().holders.len(), 2);
        s.change(|c| c.remove_holders(&b, &[holder(1)])).unwrap();
        assert_eq!(s.load(&b).unwrap().holders, vec![holder(2)]);
        assert_eq!(s.load(&a).unwrap().holders, vec![holder(1)]);
        s.change(|c| c.drop_scope(&a)).unwrap();
        assert_eq!(s.load(&a).unwrap(), Stored::default());
        let text = std::fs::read_to_string(dir.path().join("ns/namespaces")).unwrap();
        assert!(!text.contains("scope container/a\n"), "{text}");
        assert_eq!(
            s.load(&b).unwrap().namespace(Kind::Net),
            Some(&id(20, true))
        );
        assert_eq!(
            s.load(ROOTLESS_NETNS).unwrap().namespace(Kind::User),
            Some(&id(30, true))
        );
        s.change(|c| c.clear_holders(&b)).unwrap();
        assert!(s.load(&b).unwrap().holders.is_empty());
        assert!(s.load(&b).unwrap().namespace(Kind::Net).is_some());
    }

    /// A scope is a name of the directory of the records, never a path out
    /// of it.
    #[test]
    fn a_scope_stays_in_the_directory() {
        let (s, _dir) = store();
        for bad in ["", "../x", "a/../../x", "/x", "a//b", "a b"] {
            assert!(s.load(bad).is_err(), "{bad:?}");
            assert!(
                s.change(|c| c.add_holder(bad, &holder(1))).is_err(),
                "{bad:?}"
            );
        }
    }

    /// The changes move when a namespace is recorded or forgotten, not when
    /// a holder is.
    #[test]
    fn the_changes_move_with_the_namespaces() {
        let (s, _dir) = store();
        let n0 = s.changes().unwrap();
        s.change(|c| c.add_holder("s", &holder(1))).unwrap();
        assert_eq!(s.changes().unwrap(), n0);
        s.change(|c| c.store("s", Kind::Net, &id(1, true))).unwrap();
        let n1 = s.changes().unwrap();
        assert_ne!(n1, n0);
        s.change(|c| c.store("s", Kind::Net, &id(1, true))).unwrap();
        assert_eq!(s.changes().unwrap(), n1, "the same namespace again");
        s.change(|c| c.drop_scope("s")).unwrap();
        assert_ne!(s.changes().unwrap(), n1);
    }

    /// The scopes a change touches and its count are written together, in
    /// one file renamed over the old: a change that cannot be written
    /// leaves all of the old one.
    #[test]
    fn a_change_is_written_whole_or_not_at_all() {
        use std::os::unix::fs::PermissionsExt;
        let (s, dir) = store();
        let (a, b) = (container_scope("a"), container_scope("b"));
        s.change(|c| {
            c.store(&a, Kind::Net, &id(1, true))?;
            c.add_holder(&b, &holder(1))
        })
        .unwrap();
        let before = std::fs::read_to_string(dir.path().join("ns/namespaces")).unwrap();
        let ns = dir.path().join("ns");
        let mode = |m| std::fs::set_permissions(&ns, std::fs::Permissions::from_mode(m));
        mode(0o500).unwrap();
        let refused = s.change(|c| {
            c.drop_scope(&a)?;
            c.store(&b, Kind::Net, &id(2, true))
        });
        mode(0o700).unwrap();
        // (root writes anyway)
        if rustix::process::geteuid().is_root() {
            return;
        }
        assert!(refused.is_err());
        let after = std::fs::read_to_string(dir.path().join("ns/namespaces")).unwrap();
        assert_eq!(after, before);
    }

    /// Changes by processes at once are made one after the other: none is
    /// lost.
    #[test]
    fn concurrent_changes_are_all_kept() {
        let (s, _dir) = store();
        std::thread::scope(|t| {
            for pid in 1..=8 {
                let s = &s;
                t.spawn(move || s.change(|c| c.add_holder("s", &holder(pid))).unwrap());
            }
        });
        assert_eq!(s.load("s").unwrap().holders.len(), 8);
    }

    /// A namespace is opened again through the descriptor a holder keeps it
    /// as, and only when it is the recorded one.
    #[test]
    fn a_namespace_is_opened_through_the_descriptor_of_a_holder() {
        let (s, _dir) = store();
        let file = crate::open_file("/proc/self/ns/net").unwrap();
        let mine = crate::id_of(file.as_fd()).unwrap();
        let holder = Holder {
            role: "engine".into(),
            ..me()
        };
        // (with no handle only a holder opens it)
        let recorded = NamespaceId {
            handle: None,
            ..mine.clone()
        };
        s.change(|c| c.store("s", Kind::Net, &recorded)).unwrap();
        assert!(s.reopen("s", Kind::Net).unwrap().is_none());
        let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
        s.change(|c| c.add_held("s", &holder, Kind::Net, fd))
            .unwrap();
        assert_eq!(s.held("s", Kind::Net).unwrap(), vec![(holder.pid, fd)]);
        let opened = s.reopen("s", Kind::Net).unwrap();
        // (a handle of the kernel is part of the identity: without one
        // recorded, only a kernel that gives none finds it the same)
        assert_eq!(opened.is_some(), mine.handle.is_none());
        s.change(|c| c.store("s", Kind::Net, &mine)).unwrap();
        assert!(s.reopen("s", Kind::Net).unwrap().is_some());
        s.change(|c| c.drop_scope("s")).unwrap();
        assert!(s.held("s", Kind::Net).unwrap().is_empty());
    }

    /// A holder keeps one descriptor of each kind, the last recorded; what a
    /// process that is gone kept is forgotten with it.
    #[test]
    fn a_holder_keeps_one_descriptor_of_each_kind() {
        let (s, _dir) = store();
        let mine = me();
        // (a holder with no descriptor, and one of a process that is gone)
        s.change(|c| {
            c.add_holder("s", &mine)?;
            c.add_holder("s", &holder(i32::MAX))
        })
        .unwrap();
        assert!(s.held("s", Kind::Net).unwrap().is_empty());
        s.change(|c| {
            c.add_held("s", &mine, Kind::Net, 7)?;
            c.add_held("s", &mine, Kind::Ipc, 8)?;
            c.add_held("s", &mine, Kind::Net, 9)
        })
        .unwrap();
        assert_eq!(s.held("s", Kind::Net).unwrap(), vec![(mine.pid, 9)]);
        assert_eq!(s.held("s", Kind::Ipc).unwrap(), vec![(mine.pid, 8)]);
        let holders = s.load("s").unwrap().holders;
        assert_eq!(holders, vec![mine], "the dead one is forgotten");
    }

    /// A recorded number may be another file by now: a FIFO is not waited
    /// for, and nothing but a namespace is returned.
    #[test]
    fn what_is_held_is_opened_only_as_a_namespace() {
        assert!(crate::open_held("/proc/self/ns/net").is_ok());
        assert!(crate::open_held("/dev/null").is_err());
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        assert!(crate::open_held(fifo.to_str().unwrap()).is_err());
    }
}
