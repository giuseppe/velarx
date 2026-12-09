// SPDX-License-Identifier: Apache-2.0
//! The admission of builds, the scratch space they share, the private
//! directories they work in and the process that owns one.

use super::*;

pub(super) fn admit_to(
    pending: &Arc<std::sync::atomic::AtomicUsize>,
    max: usize,
) -> Option<Admission> {
    use std::sync::atomic::Ordering::SeqCst;
    pending
        .try_update(SeqCst, SeqCst, |n| (n < max).then_some(n + 1))
        .ok()?;
    Some(Admission(pending.clone()))
}

/// A place among the builds that run or wait ([`BuildService::admit`]).
#[derive(Debug)]
pub struct Admission(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for Admission {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The scratch space of the builds: what is reserved of it.
#[derive(Debug, Clone)]
pub struct Scratch {
    pub(super) used: Arc<std::sync::atomic::AtomicU64>,
    pub(super) max: u64,
}

/// Bytes of scratch space held until dropped.
#[derive(Debug)]
pub struct Reservation {
    pub(super) scratch: Scratch,
    amount: u64,
}

pub(super) fn scratch_full() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::StorageFull,
        "the scratch space of the builds is exhausted ([build] max_scratch_gib)",
    )
}

impl Scratch {
    pub fn new(max: u64) -> Self {
        Self {
            used: Default::default(),
            max,
        }
    }

    /// Nothing reserved yet.
    pub fn reservation(&self) -> Reservation {
        Reservation {
            scratch: self.clone(),
            amount: 0,
        }
    }

    pub(super) fn available(&self) -> u64 {
        self.max
            .saturating_sub(self.used.load(std::sync::atomic::Ordering::Relaxed))
    }
}

impl Reservation {
    /// Hold `n` bytes more.
    pub fn grow(&mut self, n: u64) -> std::io::Result<()> {
        use std::sync::atomic::Ordering;
        let used = &self.scratch.used;
        let mut cur = used.load(Ordering::Relaxed);
        loop {
            let new = cur.checked_add(n).filter(|v| *v <= self.scratch.max);
            let Some(new) = new else {
                return Err(scratch_full());
            };
            match used.compare_exchange_weak(cur, new, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => break,
                Err(v) => cur = v,
            }
        }
        self.amount += n;
        Ok(())
    }

    /// Hold `n` bytes: more (if there is room) or less.
    pub fn set(&mut self, n: u64) -> std::io::Result<()> {
        if n >= self.amount {
            return self.grow(n - self.amount);
        }
        self.scratch
            .used
            .fetch_sub(self.amount - n, std::sync::atomic::Ordering::AcqRel);
        self.amount = n;
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.scratch
            .used
            .fetch_sub(self.amount, std::sync::atomic::Ordering::AcqRel);
    }
}

/// The space the files below `dir` take, nothing followed.
pub(super) fn disk_usage(dir: &Path) -> std::io::Result<u64> {
    let u = velarx_base::tree::usage(dir, &velarx_base::tree::Measure::default())?;
    Ok(u.blocks.saturating_mul(512))
}

/// Whether the process `pid` exists (a process of another user too).
pub(super) fn process_alive(pid: i32) -> bool {
    // 0 and below would name a process group.
    if pid <= 0 {
        return false;
    }
    let Some(pid) = rustix::process::Pid::from_raw(pid) else {
        return false;
    };
    match rustix::process::test_kill_process(pid) {
        Ok(()) => true,
        Err(e) => e == rustix::io::Errno::PERM,
    }
}

/// Create `dir` and its parents for this user only.
pub(super) fn private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// A directory of a context sent by a client and the scratch space it
/// holds.
pub struct ContextDir {
    pub(super) dir: tempfile::TempDir,
    pub reservation: Reservation,
}

impl ContextDir {
    pub fn path(&self) -> &Path {
        self.dir.path()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_disk_a_scratch_directory_uses_is_the_blocks_of_what_is_below_it() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("a/b")).unwrap();
        std::fs::write(d.path().join("a/b/f"), vec![1u8; 64 << 10]).unwrap();
        let used = super::disk_usage(d.path()).unwrap();
        assert!(used >= 64 << 10, "{used}");
        assert!(super::disk_usage(&d.path().join("nothing")).is_err());
    }

    #[test]
    fn builds_above_the_limit_are_refused_until_one_ends() {
        let pending = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let a = super::admit_to(&pending, 2).unwrap();
        let _b = super::admit_to(&pending, 2).unwrap();
        assert!(super::admit_to(&pending, 2).is_none());
        // a refused build holds no place
        drop(a);
        let _c = super::admit_to(&pending, 2).expect("the place of the build that ended");
        assert!(super::admit_to(&pending, 2).is_none());
    }

    #[test]
    fn test_scratch_reservations() {
        let s = Scratch::new(100);
        let mut a = s.reservation();
        a.grow(60).unwrap();
        let mut b = s.reservation();
        assert!(b.grow(41).is_err());
        b.grow(40).unwrap();
        a.set(10).unwrap();
        assert_eq!(s.available(), 50);
        drop(b);
        assert_eq!(s.available(), 90);
        drop(a);
        assert_eq!(s.available(), 100);
    }

    #[test]
    fn test_live_processes() {
        assert!(process_alive(std::process::id() as i32));
        assert!(!process_alive(0));
        assert!(!process_alive(-1));
    }

    #[test]
    fn test_private_dirs() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("build/contexts");
        private_dir(&dir).unwrap();
        for p in [d.path().join("build"), dir] {
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "{}", p.display());
        }
    }
}
