// SPDX-License-Identifier: Apache-2.0
//! What the CPU tuning writes in the cgroup v2 hierarchy: the CPUs of a
//! container taken out of the scheduler's load balancing (an isolated
//! cpuset partition, remote from the root: every cgroup above it lists the
//! CPUs in `cpuset.cpus.exclusive`), CFS quotas, and the child cgroup of a
//! container with shared CPUs.

use super::cpuset::CpuSet;
use std::io;
use std::path::{Path, PathBuf};

/// The cgroup below a container with shared CPUs whose cpuset is the
/// container's exclusive CPUs (CRI-O's name: the workload moves the
/// processes that run on them there).
pub const CHILD: &str = "cgroup-child";

const TYPE: &str = "cgroup.type";

const CPUS: &str = "cpuset.cpus";
const EXCLUSIVE: &str = "cpuset.cpus.exclusive";
const PARTITION: &str = "cpuset.cpus.partition";

/// One cgroup of a partition: the CPUs its `cpuset.cpus` must have, and
/// those of its `cpuset.cpus.exclusive`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Level {
    pub dir: PathBuf,
    pub cpus: CpuSet,
    pub exclusive: CpuSet,
}

/// The cgroups of an isolated partition, from below the root of the
/// hierarchy down to the cgroup that is the partition.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Partition {
    pub levels: Vec<Level>,
}

/// A cgroup that is gone, or going (its files go with it).
fn gone(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENODEV)
}

fn read_set(dir: &Path, file: &str) -> io::Result<CpuSet> {
    let path = dir.join(file);
    std::fs::read_to_string(&path)
        .and_then(|t| CpuSet::parse(&t))
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
}

fn write_file(dir: &Path, file: &str, value: &str) -> io::Result<()> {
    let path = dir.join(file);
    std::fs::write(&path, value)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
}

/// Add `cpus` to the list `file` of `dir` (`add`), or take them out.  An
/// empty `cpuset.cpus.exclusive` is written as a new line (the kernel
/// refuses an empty write).  A cgroup that is gone has nothing to remove.
fn change(dir: &Path, file: &str, cpus: &CpuSet, add: bool) -> io::Result<()> {
    let current = match read_set(dir, file) {
        Err(e) if !add && gone(&e) => return Ok(()),
        r => r?,
    };
    let target = if add {
        current.union(cpus)
    } else {
        current.difference(cpus)
    };
    if target == current {
        return Ok(());
    }
    let text = match target.to_string() {
        t if t.is_empty() => "\n".to_string(),
        t => t,
    };
    match write_file(dir, file, &text) {
        Err(e) if !add && gone(&e) => Ok(()),
        r => r,
    }
}

impl Partition {
    /// The partition of the CPUs `exclusive` at `leaf`: the cgroups from the
    /// one below `root` down to `pod` share their CPUs with others (their
    /// `cpuset.cpus` gets every CPU of `all`), those from below `pod` to
    /// `leaf` are the container's (`container_cpus`, the leaf `exclusive`).
    pub fn of(
        root: &Path,
        pod: &Path,
        leaf: &Path,
        all: &CpuSet,
        container_cpus: &CpuSet,
        exclusive: &CpuSet,
    ) -> io::Result<Self> {
        let outside = |what: &Path, of: &Path| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not below {}", what.display(), of.display()),
            )
        };
        let shared = pod.strip_prefix(root).map_err(|_| outside(pod, root))?;
        let own = leaf.strip_prefix(pod).map_err(|_| outside(leaf, pod))?;
        let mut levels = Vec::new();
        let mut dir = root.to_path_buf();
        for c in shared.components() {
            dir.push(c);
            levels.push(Level {
                dir: dir.clone(),
                cpus: all.clone(),
                exclusive: exclusive.clone(),
            });
        }
        let own: Vec<_> = own.components().collect();
        for (i, c) in own.iter().enumerate() {
            dir.push(c);
            let last = i + 1 == own.len();
            levels.push(Level {
                dir: dir.clone(),
                cpus: if last {
                    exclusive.clone()
                } else {
                    container_cpus.clone()
                },
                exclusive: exclusive.clone(),
            });
        }
        if own.is_empty() {
            return Err(outside(leaf, pod));
        }
        Ok(Self { levels })
    }

    /// Make the partition: top down, the CPUs into `cpuset.cpus` then into
    /// `cpuset.cpus.exclusive`, then the leaf `isolated`.  What was done is
    /// undone on a failure.
    pub fn isolate(&self) -> io::Result<()> {
        let done = (|| {
            for l in &self.levels {
                change(&l.dir, CPUS, &l.cpus, true)?;
                change(&l.dir, EXCLUSIVE, &l.exclusive, true)?;
            }
            let leaf = &self.levels[self.levels.len() - 1].dir;
            write_file(leaf, PARTITION, "isolated")?;
            // (the kernel takes a partition it cannot make, and says why)
            let state = std::fs::read_to_string(leaf.join(PARTITION)).unwrap_or_default();
            match state.trim() {
                "isolated" => Ok(()),
                s => Err(io::Error::other(format!(
                    "{}: the partition is {s:?}",
                    leaf.join(PARTITION).display()
                ))),
            }
        })();
        if let Err(e) = &done {
            if let Err(back) = self.release() {
                return Err(io::Error::new(
                    e.kind(),
                    format!("{e} (and its undoing failed: {back})"),
                ));
            }
        }
        done
    }

    /// Give the CPUs back: bottom up, out of `cpuset.cpus.exclusive`, and
    /// out of the `cpuset.cpus` of the cgroups that had only them.  The
    /// cgroups that are gone are skipped; every level is tried.
    pub fn release(&self) -> io::Result<()> {
        let leaf = &self.levels[self.levels.len() - 1].dir;
        let mut first = match write_file(leaf, PARTITION, "member") {
            Err(e) if !gone(&e) => Some(e),
            _ => None,
        };
        for l in self.levels.iter().rev() {
            let step = || {
                change(&l.dir, EXCLUSIVE, &l.exclusive, false)?;
                if l.exclusive == l.cpus {
                    change(&l.dir, CPUS, &l.cpus, false)?;
                }
                Ok(())
            };
            if let Err(e) = step() {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }
}

/// No CFS quota in the cgroups `dirs` (`cpu.max` is `max`).
pub fn no_quota(dirs: &[&Path]) -> io::Result<()> {
    for d in dirs {
        write_file(d, "cpu.max", "max")?;
    }
    Ok(())
}

/// The quota and the period of `cpu.max` of `dir` (no quota: `None`).
fn quota_of(dir: &Path) -> io::Result<(Option<u64>, u64)> {
    let path = dir.join("cpu.max");
    let text = std::fs::read_to_string(&path)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    let mut it = text.split_whitespace();
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {text:?}", path.display()),
        )
    };
    let quota = match it.next().ok_or_else(bad)? {
        "max" => None,
        q => Some(q.parse().map_err(|_| bad())?),
    };
    let period = it
        .next()
        .map_or(Ok(100_000), |p| p.parse().map_err(|_| bad()))?;
    Ok((quota, period))
}

/// The cgroup below the container `container` with shared CPUs: `CHILD`
/// with the exclusive CPUs, the `cpu` and `cpuset` controllers enabled for
/// it (threaded ones: allowed in a cgroup with processes); the quota of the
/// container is the time of all its CPUs, and the pod's quota (when it has
/// one) gets the time of the shared ones.  The child is a threaded cgroup:
/// the container's cgroup has processes, so a domain child would be
/// "domain invalid" and refuse them (`EOPNOTSUPP`); threaded, the
/// container moves processes (`cgroup.procs`) or single threads
/// (`cgroup.threads`) into it and back.
pub fn shared_child(
    pod: &Path,
    container: &Path,
    exclusive: &CpuSet,
    shared: &CpuSet,
) -> io::Result<PathBuf> {
    write_file(container, "cgroup.subtree_control", "+cpu +cpuset")?;
    let child = container.join(CHILD);
    match std::fs::create_dir(&child) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            return Err(io::Error::new(
                e.kind(),
                format!("{}: {e}", child.display()),
            ))
        }
        _ => {}
    }
    write_file(&child, TYPE, "threaded")?;
    write_file(&child, CPUS, &exclusive.to_string())?;
    let (_, period) = quota_of(container)?;
    if let (Some(quota), pod_period) = quota_of(pod)? {
        let more = shared.len() as u64 * pod_period;
        write_file(pod, "cpu.max", &format!("{} {pod_period}", quota + more))?;
    }
    let all = exclusive.union(shared).len() as u64 * period;
    write_file(container, "cpu.max", &format!("{all} {period}"))?;
    Ok(child)
}

/// Remove the child cgroup of a container with shared CPUs (it has no
/// process once the container ended).
pub fn remove_child(child: &Path) -> io::Result<()> {
    match std::fs::remove_dir(child) {
        Err(e) if !gone(&e) => Err(io::Error::new(
            e.kind(),
            format!("{}: {e}", child.display()),
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A cgroup directory with the cpuset and cpu files of the kernel.
    pub(crate) fn fake_cgroup(dir: &Path, cpus: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(CPUS), format!("{cpus}\n")).unwrap();
        std::fs::write(dir.join(EXCLUSIVE), "\n").unwrap();
        std::fs::write(dir.join(PARTITION), "member\n").unwrap();
        std::fs::write(dir.join("cpu.max"), "max 100000\n").unwrap();
        std::fs::write(dir.join("cgroup.subtree_control"), "").unwrap();
        std::fs::write(dir.join(TYPE), "domain\n").unwrap();
    }

    pub(crate) fn read(dir: &Path, file: &str) -> String {
        std::fs::read_to_string(dir.join(file))
            .unwrap()
            .trim()
            .to_string()
    }

    #[test]
    fn a_partition_lists_the_cpus_from_the_top_and_gives_them_back() {
        let root = tempfile::tempdir().unwrap();
        let pod = root.path().join("kubepods.slice/kubepods-podu.slice");
        let ctr = pod.join("velarx-1.scope");
        fake_cgroup(&root.path().join("kubepods.slice"), "");
        fake_cgroup(&pod, "");
        fake_cgroup(&ctr, "2-3");
        let all = CpuSet::parse("0-7").unwrap();
        let excl = CpuSet::parse("2-3").unwrap();
        let p = Partition::of(root.path(), &pod, &ctr, &all, &excl, &excl).unwrap();
        assert_eq!(p.levels.len(), 3);
        // (a fake file system keeps what was written: the kernel would too)
        p.isolate().unwrap();
        for d in [root.path().join("kubepods.slice"), pod.clone()] {
            assert_eq!(read(&d, CPUS), "0-7");
            assert_eq!(read(&d, EXCLUSIVE), "2-3");
        }
        assert_eq!(read(&ctr, CPUS), "2-3");
        assert_eq!(read(&ctr, EXCLUSIVE), "2-3");
        assert_eq!(read(&ctr, PARTITION), "isolated");
        // (the container's cgroup is gone first: the others are still given back)
        std::fs::remove_dir_all(&ctr).unwrap();
        p.release().unwrap();
        p.release().unwrap();
        for d in [root.path().join("kubepods.slice"), pod.clone()] {
            assert_eq!(read(&d, CPUS), "0-7");
            assert_eq!(read(&d, EXCLUSIVE), "");
        }
    }

    #[test]
    fn a_partition_the_kernel_refuses_is_undone() {
        let root = tempfile::tempdir().unwrap();
        let pod = root.path().join("pod");
        let ctr = pod.join("ctr");
        fake_cgroup(&pod, "0-3");
        fake_cgroup(&ctr, "1");
        // (the leaf has no partition file: the write fails)
        std::fs::remove_file(ctr.join(PARTITION)).unwrap();
        std::fs::create_dir(ctr.join(PARTITION)).unwrap();
        let excl = CpuSet::of([1]);
        let p = Partition::of(
            root.path(),
            &pod,
            &ctr,
            &CpuSet::parse("0-3").unwrap(),
            &excl,
            &excl,
        )
        .unwrap();
        assert!(p.isolate().is_err());
        assert_eq!(read(&pod, EXCLUSIVE), "");
        assert_eq!(read(&ctr, EXCLUSIVE), "");
    }

    #[test]
    fn a_leaf_outside_its_pod_is_refused() {
        let root = Path::new("/sys/fs/cgroup");
        let one = CpuSet::of([1]);
        assert!(Partition::of(root, &root.join("a"), &root.join("b"), &one, &one, &one).is_err());
        assert!(Partition::of(root, &root.join("a"), &root.join("a"), &one, &one, &one).is_err());
    }

    #[test]
    fn shared_cpus_widen_the_quotas_and_have_a_child() {
        let root = tempfile::tempdir().unwrap();
        let pod = root.path().join("pod");
        let ctr = pod.join("ctr");
        fake_cgroup(&pod, "");
        fake_cgroup(&ctr, "0-3");
        std::fs::write(pod.join("cpu.max"), "200000 100000\n").unwrap();
        std::fs::write(ctr.join("cpu.max"), "200000 100000\n").unwrap();
        let excl = CpuSet::parse("0-1").unwrap();
        let shared = CpuSet::parse("2-3").unwrap();
        let child = shared_child(&pod, &ctr, &excl, &shared).unwrap();
        assert_eq!(read(&child, CPUS), "0-1");
        assert_eq!(read(&child, TYPE), "threaded");
        assert_eq!(read(&ctr, "cgroup.subtree_control"), "+cpu +cpuset");
        assert_eq!(read(&pod, "cpu.max"), "400000 100000");
        assert_eq!(read(&ctr, "cpu.max"), "400000 100000");
        // (no quota in the pod: none is added)
        std::fs::write(pod.join("cpu.max"), "max 100000\n").unwrap();
        shared_child(&pod, &ctr, &excl, &shared).unwrap();
        assert_eq!(read(&pod, "cpu.max"), "max 100000");
        std::fs::remove_file(child.join(CPUS)).unwrap();
        std::fs::remove_file(child.join(TYPE)).unwrap();
        remove_child(&child).unwrap();
        remove_child(&child).unwrap();
        no_quota(&[&pod, &ctr]).unwrap();
        assert_eq!(read(&ctr, "cpu.max"), "max");
    }
}
