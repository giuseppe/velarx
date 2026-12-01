// SPDX-License-Identifier: Apache-2.0
//! The tenants of a store: the engines that use it, each named by the id of
//! its marker (`Claim`), bound to the user that first claimed it.  What the
//! store keeps of them is in its state directory:
//!
//! ```text
//! store.id                    the id of the store, 32 hex digits
//! tenants.lock                flock: one claim at a time
//! tenants/<tenant>/owner      the uid that claimed the tenant
//! tenants/<tenant>/generation how many syncs made its layers durable
//! ```
//!
//! A state directory of another shape is refused, never converted.

use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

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

/// The longest name of a tenant.
const NAME_MAX: usize = 64;

/// Whether `name` can name a tenant: letters, digits, `-` and `_`, as the
/// ids of the markers are, and a directory name that leads nowhere else.
pub fn valid_name(name: &str) -> bool {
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
        if tenancy.tenants != 1 {
            return Err(io::Error::other(format!(
                "a store of {} tenants: only a store of one is kept so far",
                tenancy.tenants
            )));
        }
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
        let _lock = tenants.lock()?;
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

    /// The lock that serializes the claims (and, with the retention, every
    /// change of what a tenant retains): held for one call, never across
    /// calls.
    fn lock(&self) -> io::Result<std::fs::File> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(self.dir.join("tenants.lock"))?;
        velarx_sys::flock::flock_retrying(&file, rustix::fs::FlockOperation::LockExclusive)?;
        Ok(file)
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

    /// Forget `tenant`: what the store kept of it is removed.  How many
    /// tenants are left.
    pub(super) fn forget(&self, tenant: &str) -> io::Result<usize> {
        let _lock = self.lock()?;
        match velarx_base::tree::remove_dir_all(self.tenant_dir(tenant)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        sync_dir(&self.dir.join("tenants"))?;
        Ok(self.names()?.len())
    }

    /// Bind `tenant` to the user `uid`, when it is new and the store has
    /// room for it, and give its generation.  A tenant of another user, or
    /// one more than the store keeps, is refused.
    pub(super) fn claim(&self, tenant: &str, uid: u32) -> Result<u64, Refusal> {
        if !valid_name(tenant) {
            return Err(Refusal::BadName(format!(
                "`{tenant}` is no name of a tenant: 1 to {NAME_MAX} letters, digits, - or _"
            )));
        }
        let _lock = self.lock()?;
        let here = self.tenant_dir(tenant);
        if let Some(owner) = number(&here.join("owner"))? {
            if owner != u64::from(uid) {
                return Err(Refusal::Claimed(format!(
                    "the tenant {tenant} belongs to the user {owner}, not to the user {uid}"
                )));
            }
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
            assert!(valid_name(ok), "{ok}");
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
            assert!(!valid_name(bad), "{bad:?}");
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
        assert_eq!(tenants.forget("a").unwrap(), 0);
        // (forgetting what is not there is no error)
        assert_eq!(tenants.forget("a").unwrap(), 0);
        tenants.claim("b", 8).unwrap();
        assert_eq!(tenants.forget("b").unwrap(), 0);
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

    #[test]
    fn a_store_of_several_tenants_is_not_kept_yet() {
        let dir = tempfile::tempdir().unwrap();
        let e = Tenants::open(&Tenancy {
            state_dir: dir.path().to_path_buf(),
            tenants: 2,
        })
        .err()
        .expect("refused")
        .to_string();
        assert!(e.contains("only a store of one"), "{e}");
    }
}
