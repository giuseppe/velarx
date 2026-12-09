// SPDX-License-Identifier: Apache-2.0
//! The tenants of a store: the engines that use it, each named by the id of
//! its marker (`Claim`), bound to the user that first claimed it.  What the
//! store keeps of them is in its state directory:
//!
//! ```text
//! store.id                    the id of the store, 32 hex digits
//! tenants.lock                flock: shared by what adds files, exclusive
//!                             for a claim and for what removes them
//! tenants/<tenant>/owner      the uid that claimed the tenant
//! tenants/<tenant>/claimed    when it last claimed, in seconds
//! tenants/<tenant>/generation how many syncs made its layers durable
//! tenants/<tenant>/lock       flock: one use of its journal at a time (a
//!                             sync, its end, its replacement)
//! tenants/<tenant>/keep       what its last collection kept, a key a line
//! tenants/<tenant>/live       what its last sweep named, a key a line
//! tenants/<tenant>/put-ID     what a put took, before it linked anything
//! tenants/<tenant>/synced-ID  the same, once a sync made it durable
//! ```
//!
//! A key of `keep` and of the journal is a letter and a name: `L` a layer,
//! `I` an image, `P` a pull in progress; a file of the pool is `F` and its
//! name.  (They are all keys of `velarx_reconcile_core`, which knows no
//! more of them than their bytes.)
//!
//! A state directory of another shape is refused, never converted.

use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use velarx_reconcile_core::{Key, Tenant};

/// Where a store keeps its tenants, and how many it keeps.
#[derive(Debug, Clone)]
pub struct Tenancy {
    /// The state directory of the store: private to its user, outside what
    /// the driver keeps.
    pub state_dir: PathBuf,
    /// The most tenants at once: what `Capabilities::tenants` says.
    pub tenants: usize,
}

/// The tenants of one store.
pub(super) struct Tenants {
    dir: PathBuf,
    id: String,
    max: usize,
}

/// Why a claim was refused.
#[derive(Debug)]
pub(super) enum Refusal {
    /// The tenant is another user's, or the store has no room for it.
    Claimed(String),
    /// The name is not one a tenant can have.
    BadName(String),
    /// The state of the store could not be read or written.
    Io(io::Error),
}

impl From<io::Error> for Refusal {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// The key of `name` of the kind `kind` (`L`, `I`, `P`, `F`), which a line
/// of a file holds: a name with a line end is none.
pub(super) fn key(kind: u8, name: &str) -> Result<Key, String> {
    if name.is_empty() || name.contains(['\n', '\0']) {
        return Err(format!(
            "`{}` is no name of a key of the store",
            name.escape_debug()
        ));
    }
    let mut key = Vec::with_capacity(name.len() + 1);
    key.push(kind);
    key.extend_from_slice(name.as_bytes());
    Ok(key)
}

/// The longest name of a tenant.
const NAME_MAX: usize = 64;

/// Whether `name` can name a tenant: letters, digits, `-` and `_`, as the
/// ids of the markers are, and a directory name that leads nowhere else.
pub fn is_tenant_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The text of a number kept in a file, and why it is none.
fn number(path: &Path) -> io::Result<Option<u64>> {
    match std::fs::read_to_string(path) {
        Ok(text) => text.trim().parse().map(Some).map_err(|_| {
            io::Error::other(format!(
                "{}: not a number (a state directory of another velarx?)",
                path.display()
            ))
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    }
}

/// The keys of the file `path`, one a line, as a set: none when it is not
/// there.
fn read_keys(path: &Path) -> io::Result<Vec<Key>> {
    let text = match std::fs::read(path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
    };
    let mut keys: Vec<Key> = text
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(<[u8]>::to_vec)
        .collect();
    keys.sort_unstable();
    keys.dedup();
    Ok(keys)
}

/// `keys`, a set, in the file `path`: one a line, durable.
fn write_keys(path: &Path, keys: &[Key]) -> io::Result<()> {
    let mut text = Vec::with_capacity(keys.iter().map(|k| k.len() + 1).sum());
    for key in keys {
        text.extend_from_slice(key);
        text.push(b'\n');
    }
    write_state(path, &text)
}

/// `data` in the file `path`, durable, and the directory entry too.
pub(super) fn write_state(path: &Path, data: &[u8]) -> io::Result<()> {
    velarx_base::atomic_file::write_durable(path, data, 0o600)?;
    sync_dir(path.parent().unwrap_or(Path::new(".")))
}

/// The directory `dir` made durable.
pub(super) fn sync_dir(dir: &Path) -> io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

impl Tenants {
    /// The tenants kept in `tenancy.state_dir`, which is made when it is
    /// not there; the store has an id from its first start.
    pub(super) fn open(tenancy: &Tenancy) -> io::Result<Self> {
        let dir = tenancy.state_dir.clone();
        velarx_base::ipc::create_private_dirs(&dir.join("tenants"))?;
        let path = dir.join("store.id");
        let id = match std::fs::read_to_string(&path) {
            Ok(id) if id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()) => id,
            Ok(_) => {
                return Err(io::Error::other(format!(
                    "{}: not the id of a store (a state directory of another velarx?)",
                    path.display()
                )))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let id = velarx_base::random::token();
                write_state(&path, id.as_bytes())?;
                id
            }
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
        };
        let tenants = Self {
            dir,
            id,
            max: tenancy.tenants,
        };
        // (what a claim that died left; none is being made while this holds
        // the lock)
        let _lock = tenants.exclusive()?;
        for entry in std::fs::read_dir(tenants.dir.join("tenants"))? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with('.') {
                velarx_base::tree::remove_dir_all(entry.path())?;
            }
        }
        drop(_lock);
        Ok(tenants)
    }

    /// The id of the store.
    pub(super) fn id(&self) -> &str {
        &self.id
    }

    /// The most tenants.
    pub(super) fn max(&self) -> usize {
        self.max
    }

    fn tenant_dir(&self, tenant: &str) -> PathBuf {
        self.dir.join("tenants").join(tenant)
    }

    /// The lock of the store's tenants, held for one call and never across
    /// calls: `exclusive` for a claim and for what removes files (nothing
    /// that adds a file runs meanwhile), shared for what adds them.
    fn flock(&self, op: rustix::fs::FlockOperation) -> io::Result<std::fs::File> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(self.dir.join("tenants.lock"))?;
        velarx_sys::flock::flock_retrying(&file, op)?;
        Ok(file)
    }

    /// The lock of what adds files (a put, the making of a layer).
    pub(super) fn shared(&self) -> io::Result<std::fs::File> {
        self.flock(rustix::fs::FlockOperation::LockShared)
    }

    /// The lock of a claim and of what removes files.
    pub(super) fn exclusive(&self) -> io::Result<std::fs::File> {
        self.flock(rustix::fs::FlockOperation::LockExclusive)
    }

    /// Say that the tenant at `dir` claimed now.
    fn touch(&self, dir: &Path) -> io::Result<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        velarx_base::atomic_file::write(&dir.join("claimed"), now.to_string().as_bytes(), 0o600)
    }

    /// The tenants the store keeps, by name.
    fn names(&self) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(self.dir.join("tenants"))? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            // (a tenant being made has a name that starts with a dot)
            if !name.starts_with('.') {
                names.push(name);
            }
        }
        Ok(names)
    }

    /// The generation of `tenant`: how many syncs made its layers durable.
    pub(super) fn generation(&self, tenant: &str) -> io::Result<u64> {
        Ok(number(&self.tenant_dir(tenant).join("generation"))?.unwrap_or(0))
    }

    /// The tenants the store keeps, as it knows what each declared.
    pub(super) fn load_all(&self) -> io::Result<Vec<(String, Tenant)>> {
        let mut names = self.names()?;
        names.sort();
        names
            .into_iter()
            .map(|name| self.load(&name).map(|t| (name, t)))
            .collect()
    }

    /// What `tenant` declared and put since.
    pub(super) fn load(&self, tenant: &str) -> io::Result<Tenant> {
        let dir = self.tenant_dir(tenant);
        let mut journal = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("put-") || name.starts_with("synced-") {
                journal = velarx_reconcile_core::union(&journal, &read_keys(&entry.path())?);
            }
        }
        Ok(Tenant {
            keep: read_keys(&dir.join("keep"))?,
            live: read_keys(&dir.join("live"))?,
            journal,
        })
    }

    /// `tenant` as it is after a declaration: its `keep` and `live` kept, and
    /// the journal that the declaration ended removed.  The sets are
    /// durable before the journal goes, so a crash in between leaves more
    /// retained, never less.
    pub(super) fn declare(&self, tenant: &str, declared: &Tenant) -> io::Result<()> {
        let dir = self.tenant_dir(tenant);
        write_keys(&dir.join("keep"), &declared.keep)?;
        write_keys(&dir.join("live"), &declared.live)?;
        self.end_journal(tenant)
    }

    /// The journal of `tenant` ended: its files removed.
    fn end_journal(&self, tenant: &str) -> io::Result<()> {
        let dir = self.tenant_dir(tenant);
        let _serial = self.serial(tenant)?;
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("put-") || name.starts_with("synced-") {
                std::fs::remove_file(entry.path())?;
            }
        }
        sync_dir(&dir)
    }

    /// `tenant` as it is after `RemoveFiles`: `declared` is the whole of it
    /// (the files are out of its rows and its journal), which replaces the
    /// journal by one file made durable before the others go.
    pub(super) fn replace(&self, tenant: &str, declared: &Tenant) -> io::Result<()> {
        let dir = self.tenant_dir(tenant);
        write_keys(&dir.join("live"), &declared.live)?;
        let _serial = self.serial(tenant)?;
        let old = self.journal_files(tenant)?;
        if !declared.journal.is_empty() {
            let kept = dir.join(format!("synced-{}", velarx_base::random::token()));
            write_keys(&kept, &declared.journal)?;
        }
        for file in old {
            std::fs::remove_file(file)?;
        }
        sync_dir(&dir)
    }

    /// The lock of the journal of `tenant`, held while the guard lives: what
    /// lists the journal files and renames or removes them takes turns, so
    /// none finds a file another one just moved.
    fn serial(&self, tenant: &str) -> io::Result<velarx_sys::flock::Held> {
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(self.tenant_dir(tenant).join("lock"))?;
        velarx_sys::flock::flock_retrying(&lock, rustix::fs::FlockOperation::LockExclusive)?;
        Ok(velarx_sys::flock::Held::new(lock))
    }

    fn journal_files(&self, tenant: &str) -> io::Result<Vec<PathBuf>> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(self.tenant_dir(tenant))? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("put-") || name.starts_with("synced-") {
                files.push(entry.path());
            }
        }
        Ok(files)
    }

    /// What `tenant` is about to put: the file of its journal, before the
    /// store links anything, so a crash leaves a journal that has at least
    /// what was linked.
    pub(super) fn journal(&self, tenant: &str, keys: &[Key]) -> io::Result<()> {
        let file = self
            .tenant_dir(tenant)
            .join(format!("put-{}", velarx_base::random::token()));
        let mut keys = keys.to_vec();
        keys.sort_unstable();
        keys.dedup();
        write_keys(&file, &keys)
    }

    /// Make the journal of `tenant` durable: what it names was put and the
    /// barrier of the store came after it.  When it had a file that was not
    /// durable yet the generation of the tenant is one more, and durable
    /// too; its generation.
    pub(super) fn sync_journal(&self, tenant: &str) -> io::Result<u64> {
        let dir = self.tenant_dir(tenant);
        // (one use of the journal at a time: two pulls of an engine end
        // together, and each would rename the files the other listed)
        let _serial = self.serial(tenant)?;
        let mut dirty = false;
        for file in self.journal_files(tenant)? {
            let name = file.file_name().unwrap_or_default().to_string_lossy();
            let Some(id) = name.strip_prefix("put-") else {
                continue;
            };
            std::fs::File::open(&file)?.sync_all()?;
            std::fs::rename(&file, dir.join(format!("synced-{id}")))?;
            dirty = true;
        }
        if !dirty {
            return self.generation(tenant);
        }
        sync_dir(&dir)?;
        let generation = self.generation(tenant)? + 1;
        write_state(&dir.join("generation"), generation.to_string().as_bytes())?;
        Ok(generation)
    }

    /// Forget `tenant`: what the store kept of it is removed, the lock held
    /// (exclusive) by the caller.  How many tenants are left.
    pub(super) fn forget_locked(&self, tenant: &str) -> io::Result<usize> {
        match velarx_base::tree::remove_dir_all(self.tenant_dir(tenant)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        sync_dir(&self.dir.join("tenants"))?;
        Ok(self.names()?.len())
    }

    /// What the store says of its tenants: for each, its user, its
    /// generation and when it last claimed.
    pub(super) fn status(&self) -> io::Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        for (name, _) in self.load_all()? {
            let dir = self.tenant_dir(&name);
            let uid = number(&dir.join("owner"))?.unwrap_or(0);
            let claimed = number(&dir.join("claimed"))?.unwrap_or(0);
            out.push((
                format!("tenant {name}"),
                format!(
                    "user {uid}, generation {}, last claim {}",
                    self.generation(&name)?,
                    velarx_storage::rfc3339((claimed as i64, 0)).unwrap_or_default()
                ),
            ));
        }
        Ok(out)
    }

    /// Bind `tenant` to the user `uid`, when it is new and the store has
    /// room for it, and give its generation.  A tenant of another user, or
    /// one more than the store keeps, is refused.
    pub(super) fn claim(&self, tenant: &str, uid: u32) -> Result<u64, Refusal> {
        if !is_tenant_name(tenant) {
            return Err(Refusal::BadName(format!(
                "`{tenant}` is no name of a tenant: 1 to {NAME_MAX} letters, digits, - or _"
            )));
        }
        let _lock = self.exclusive()?;
        let here = self.tenant_dir(tenant);
        if let Some(owner) = number(&here.join("owner"))? {
            if owner != u64::from(uid) {
                return Err(Refusal::Claimed(format!(
                    "the tenant {tenant} belongs to the user {owner}, not to the user {uid}"
                )));
            }
            self.touch(&here)?;
            return Ok(self.generation(tenant)?);
        }
        let names = self.names()?;
        if names.len() >= self.max {
            return Err(Refusal::Claimed(format!(
                "the store keeps {} tenant{} and the tenant {tenant} is not {}",
                self.max,
                if self.max == 1 { "" } else { "s" },
                if self.max == 1 { "it" } else { "one of them" },
            )));
        }
        // (made whole, then named: a crash leaves no tenant without its owner)
        let making = self
            .dir
            .join("tenants")
            .join(format!(".{tenant}.{}", velarx_base::random::token()));
        let made = std::fs::create_dir(&making)
            .and_then(|()| write_state(&making.join("owner"), uid.to_string().as_bytes()))
            .and_then(|()| self.touch(&making))
            .and_then(|()| std::fs::rename(&making, &here))
            .and_then(|()| sync_dir(&self.dir.join("tenants")));
        if let Err(e) = made {
            let _ = velarx_base::tree::remove_dir_all(&making);
            return Err(e.into());
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(dir: &Path) -> Tenants {
        Tenants::open(&Tenancy {
            state_dir: dir.to_path_buf(),
            tenants: 1,
        })
        .unwrap()
    }

    fn keys(names: &[&str]) -> Vec<Key> {
        let mut keys: Vec<Key> = names.iter().map(|n| key(b'F', n).unwrap()).collect();
        keys.sort();
        keys
    }

    fn why(r: Result<u64, Refusal>) -> String {
        match r {
            Err(Refusal::Claimed(why)) | Err(Refusal::BadName(why)) => why,
            Err(Refusal::Io(e)) => panic!("{e}"),
            Ok(_) => panic!("claimed"),
        }
    }

    #[test]
    fn names_are_ids_and_lead_nowhere_else() {
        for ok in ["a", "9", "A_b-c", &"x".repeat(NAME_MAX)] {
            assert!(is_tenant_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a.b",
            "a/b",
            "/a",
            "a b",
            "é",
            &"x".repeat(NAME_MAX + 1),
        ] {
            assert!(!is_tenant_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_store_has_one_id_for_ever_and_a_tenant_one_user() {
        let dir = tempfile::tempdir().unwrap();
        let first = open(dir.path());
        assert_eq!(first.id().len(), 32);
        assert_eq!(first.claim("a", 1000).unwrap(), 0);
        // (the same user comes back, to the same store)
        let again = open(dir.path());
        assert_eq!(again.id(), first.id());
        assert_eq!(again.claim("a", 1000).unwrap(), 0);
        let e = why(again.claim("a", 1001));
        assert!(e.contains("tenant a") && e.contains("user 1000"), "{e}");
        let e = why(again.claim("b", 1000));
        assert!(
            e.contains("keeps 1 tenant") && e.contains("tenant b"),
            "{e}"
        );
    }

    #[test]
    fn a_forgotten_tenant_leaves_its_place() {
        let dir = tempfile::tempdir().unwrap();
        let tenants = open(dir.path());
        tenants.claim("a", 7).unwrap();
        assert_eq!(tenants.forget_locked("a").unwrap(), 0);
        // (forgetting what is not there is no error)
        assert_eq!(tenants.forget_locked("a").unwrap(), 0);
        tenants.claim("b", 8).unwrap();
        assert_eq!(tenants.forget_locked("b").unwrap(), 0);
    }

    #[test]
    fn a_claim_that_died_leaves_no_tenant_and_no_directory() {
        let dir = tempfile::tempdir().unwrap();
        let tenants = open(dir.path());
        let half = dir.path().join("tenants/.a.dead");
        std::fs::create_dir(&half).unwrap();
        // (a tenant being made is no tenant: the place is free, and a new
        // opening removes what it left)
        tenants.claim("a", 7).unwrap();
        assert!(half.exists());
        open(dir.path());
        assert!(!half.exists());
    }

    #[test]
    fn a_state_directory_of_another_shape_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        open(dir.path());
        std::fs::write(dir.path().join("store.id"), "not an id").unwrap();
        let e = Tenants::open(&Tenancy {
            state_dir: dir.path().to_path_buf(),
            tenants: 1,
        })
        .err()
        .expect("refused")
        .to_string();
        assert!(
            e.contains("store.id") && e.contains("not the id of a store"),
            "{e}"
        );
        std::fs::write(dir.path().join("store.id"), "x".repeat(32)).unwrap();
        assert!(Tenants::open(&Tenancy {
            state_dir: dir.path().to_path_buf(),
            tenants: 1
        })
        .is_err());
        let ok = tempfile::tempdir().unwrap();
        let tenants = open(ok.path());
        tenants.claim("a", 1).unwrap();
        std::fs::write(ok.path().join("tenants/a/owner"), "someone").unwrap();
        assert!(matches!(tenants.claim("a", 1), Err(Refusal::Io(_))));
    }

    /// Two syncs of a tenant at the same time (two pulls of an engine that
    /// end together): neither fails on a file the other made durable, and
    /// both give the generation after it.
    #[test]
    fn two_syncs_of_a_tenant_at_once_both_succeed() {
        let dir = tempfile::tempdir().unwrap();
        let tenants = open(dir.path());
        tenants.claim("a", 1).unwrap();
        for n in 0..64 {
            tenants.journal("a", &keys(&[&n.to_string()])).unwrap();
        }
        let start = std::sync::Barrier::new(2);
        let sync = || {
            start.wait();
            tenants.sync_journal("a")
        };
        let (one, two) = std::thread::scope(|s| {
            let (one, two) = (s.spawn(sync), s.spawn(sync));
            (one.join().unwrap(), two.join().unwrap())
        });
        assert_eq!((one.unwrap(), two.unwrap()), (1, 1));
    }

    /// A sync and the end of the journal of a tenant at the same time (a
    /// pull while the engine prunes) take turns: the sync fails on no file
    /// the end removed, and no `synced-` file is left behind.
    #[test]
    fn a_sync_and_the_end_of_the_journal_take_turns() {
        overlap(|tenants| tenants.end_journal("a").unwrap(), 0);
    }

    /// The same for the replacement of the journal: one file is left.
    #[test]
    fn a_sync_and_the_replacement_of_the_journal_take_turns() {
        let kept = Tenant {
            journal: keys(&["x"]),
            ..Tenant::default()
        };
        overlap(|tenants| tenants.replace("a", &kept).unwrap(), 1);
    }

    /// `other` runs against `sync_journal` of a tenant with 200 files in its
    /// journal, many times; `left` files of the journal remain.
    fn overlap(other: impl Fn(&Tenants) + Sync, left: usize) {
        let dir = tempfile::tempdir().unwrap();
        let tenants = open(dir.path());
        tenants.claim("a", 1).unwrap();
        for _ in 0..20 {
            for i in 0..200 {
                tenants.journal("a", &keys(&[&format!("k{i}")])).unwrap();
            }
            let start = std::sync::Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    start.wait();
                    tenants.sync_journal("a").unwrap();
                });
                s.spawn(|| {
                    start.wait();
                    other(&tenants);
                });
            });
            assert_eq!(tenants.journal_files("a").unwrap().len(), left);
        }
    }

    /// What the claims of tools/verify/reconcile-core ask of the lists: every
    /// list of a tenant that is loaded is a set, in the order of `compare`,
    /// whatever order and repeats the files and the callers had.
    #[test]
    fn the_lists_of_a_tenant_are_sets_whatever_was_written() {
        let dir = tempfile::tempdir().unwrap();
        let tenants = open(dir.path());
        tenants.claim("a", 1000).unwrap();
        let at = tenants.tenant_dir("a");
        let messy: &[u8] = b"Fb\nFa\n\nF\xff\nFab\nFa\nF\n\nF\x80z\nFb\n";
        std::fs::write(at.join("keep"), messy).unwrap();
        std::fs::write(at.join("live"), messy).unwrap();
        let ask: Vec<Key> = [&b"Fz"[..], b"Fa", b"F\xfe", b"Fz", b"F"]
            .iter()
            .map(|k| k.to_vec())
            .collect();
        tenants.journal("a", &ask).unwrap();
        tenants.journal("a", &ask[..2]).unwrap();
        let a = tenants.load("a").unwrap();
        for list in [&a.keep, &a.live, &a.journal] {
            assert!(velarx_reconcile_core::is_set(list), "{list:?}");
        }
        assert_eq!(a.keep.len(), 6);
        assert_eq!(a.journal.len(), 4);
    }

    #[test]
    fn what_a_tenant_declared_and_put_is_what_it_retains() {
        let dir = tempfile::tempdir().unwrap();
        let tenants = Tenants::open(&Tenancy {
            state_dir: dir.path().to_path_buf(),
            tenants: 4,
        })
        .unwrap();
        tenants.claim("a", 1).unwrap();
        tenants.claim("b", 1).unwrap();
        tenants.journal("a", &keys(&["x", "y"])).unwrap();
        tenants.journal("a", &keys(&["y", "z"])).unwrap();
        let a = tenants.load("a").unwrap();
        assert_eq!(a.journal, keys(&["x", "y", "z"]));
        assert!(a.keep.is_empty() && a.live.is_empty());
        // (a journal made durable is the same journal)
        assert_eq!(tenants.sync_journal("a").unwrap(), 1);
        assert_eq!(tenants.sync_journal("a").unwrap(), 1);
        assert_eq!(tenants.load("a").unwrap(), a);
        // a declaration keeps its sets and ends the journal; b is not touched
        let declared = Tenant {
            keep: keys(&["k"]),
            live: keys(&["x"]),
            journal: Vec::new(),
        };
        tenants.declare("a", &declared).unwrap();
        assert_eq!(tenants.load("a").unwrap(), declared);
        assert_eq!(tenants.load("b").unwrap(), Tenant::default());
        // what a forgets leaves its rows and its journal by one file
        tenants.journal("a", &keys(&["p", "q"])).unwrap();
        let forgot = Tenant {
            live: Vec::new(),
            journal: keys(&["q"]),
            ..declared
        };
        tenants.replace("a", &forgot).unwrap();
        assert_eq!(tenants.load("a").unwrap(), forgot);
        let files = tenants.journal_files("a").unwrap();
        assert_eq!(files.len(), 1, "{files:?}");
        let names: Vec<_> = tenants
            .load_all()
            .unwrap()
            .into_iter()
            .map(|t| t.0)
            .collect();
        assert_eq!(names, ["a", "b"]);
    }

    #[test]
    fn a_key_has_no_line_end_in_it() {
        assert_eq!(key(b'L', "toc:sha256:ab").unwrap(), b"Ltoc:sha256:ab");
        for bad in ["", "a\nb", "a\0b"] {
            assert!(key(b'I', bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_tenants_are_told_in_the_status_with_their_user_and_generation() {
        let dir = tempfile::tempdir().unwrap();
        let tenants = open(dir.path());
        tenants.claim("a", 1234).unwrap();
        let status = tenants.status().unwrap();
        assert_eq!(status.len(), 1);
        assert_eq!(status[0].0, "tenant a");
        assert!(
            status[0]
                .1
                .starts_with("user 1234, generation 0, last claim 20"),
            "{status:?}"
        );
    }

    #[test]
    fn a_generation_grows_with_a_sync_that_put_and_stays_for_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let tenants = Tenants::open(&Tenancy {
            state_dir: dir.path().to_path_buf(),
            tenants: 4,
        })
        .unwrap();
        tenants.claim("a", 1).unwrap();
        tenants.claim("b", 1).unwrap();
        // (a sync of nothing is the generation it was)
        assert_eq!(tenants.sync_journal("a").unwrap(), 0);
        tenants.journal("a", &keys(&["x"])).unwrap();
        tenants.journal("a", &keys(&["y"])).unwrap();
        // (two puts, one sync: one more)
        assert_eq!(tenants.sync_journal("a").unwrap(), 1);
        assert_eq!(tenants.sync_journal("a").unwrap(), 1);
        tenants.journal("a", &keys(&["z"])).unwrap();
        assert_eq!(tenants.sync_journal("a").unwrap(), 2);
        // the other tenant has its own, and a claim says it
        assert_eq!(tenants.sync_journal("b").unwrap(), 0);
        assert_eq!(tenants.claim("a", 1).unwrap(), 2);
        assert_eq!(tenants.claim("b", 1).unwrap(), 0);
        // (a declaration ends the journal, not the count)
        tenants.declare("a", &Tenant::default()).unwrap();
        assert_eq!(tenants.sync_journal("a").unwrap(), 2);
    }
}
