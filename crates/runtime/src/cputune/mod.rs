// SPDX-License-Identifier: Apache-2.0
//! The tuning of the CPUs of a container for low latency, as CRI-O's
//! high-performance hooks do it: its CPUs out of the scheduler's load
//! balancing, out of the interrupts' affinity, no CFS quota, their C-states
//! and cpufreq governor, and shared CPUs beside its exclusive ones.
//!
//! The engine applies it when the container starts ([`apply`]); whoever
//! settles the end of the container (its monitor, else the engine) undoes
//! it ([`restore`]).  What is changed is written first to a record of the
//! container, `<state>/cputune/<id>.json`, with the values it replaces: a
//! restore after a crash of the engine or of the monitor finds it, and every
//! step of a restore can be done again.  The files that several containers
//! change (the IRQ affinity, the irqbalance file, the cgroups above the
//! containers) are changed under one lock, `<state>/cputune/lock`.
//!
//! Every path of the host is given ([`Host`]), so that the tests run it on
//! trees of their own.

pub mod cgroup;
pub mod cpuset;
pub mod irq;
pub mod power;

use cpuset::CpuSet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
pub use velarx_proto::request::{CpuTuning, IrqBalancing};

/// The directory of the records, below the state directory of the engine.
pub const DIR: &str = "cputune";

/// The variables a container with shared CPUs gets (CRI-O's, OpenShift's).
pub const ISOLATED_CPUS_ENV: &str = "OPENSHIFT_ISOLATED_CPUS";
pub const SHARED_CPUS_ENV: &str = "OPENSHIFT_SHARED_CPUS";
pub const HOUSEKEEPING_CPUS_ENV: &str = "OPENSHIFT_HOUSEKEEPING_CPUS";

/// The places of the host the tuning changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    /// `<sysfs>/devices/system/cpu`
    pub cpu_dir: PathBuf,
    pub irq: irq::IrqHost,
    /// The mount of the cgroup v2 hierarchy
    pub cgroup_root: PathBuf,
    /// `<state>/cputune`: the records and the lock
    pub dir: PathBuf,
}

impl Host {
    pub fn record_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn lock(&self) -> io::Result<velarx_sys::flock::Held> {
        crate::settle::lock::exclusive(&self.dir.join("lock"))
    }
}

/// What a container asks for, with what the engine resolved for it.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    pub id: &'a str,
    pub tuning: &'a CpuTuning,
    /// The cpuset of the container (its shared CPUs included)
    pub cpus: CpuSet,
    /// The shared CPUs of the node, when the container has them
    pub shared: CpuSet,
    /// The cgroup of the pod, the container's, and the one its process is in
    pub pod_dir: PathBuf,
    pub container_dir: PathBuf,
    pub leaf_dir: PathBuf,
}

/// What was changed for a container, and what it replaced.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub host: Option<Host>,
    /// The exclusive CPUs of the container
    pub cpus: CpuSet,
    /// The CPUs out of the IRQ affinity
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub irq: Option<CpuSet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition: Option<cgroup::Partition>,
    /// The child cgroup of shared CPUs
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child: Option<PathBuf>,
    /// The resume latency of each CPU before
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub latency: BTreeMap<u32, String>,
    /// The governor of each CPU before
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub governor: BTreeMap<u32, String>,
}

impl Record {
    fn save(&self, path: &Path) -> io::Result<()> {
        velarx_base::atomic_file::write_durable(
            path,
            &serde_json::to_vec(self).map_err(io::Error::other)?,
            0o600,
        )
    }

    fn load(path: &Path) -> io::Result<Option<Self>> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b).map(Some).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: {e}", path.display()),
                )
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// Whether `t` changes the host (more than the CPU of the execs, which is
/// in the configuration of the container).
pub fn changes_host(t: &CpuTuning) -> bool {
    t.no_load_balancing
        || t.no_cfs_quota
        || t.irq != IrqBalancing::Balanced
        || t.c_states.is_some()
        || t.freq_governor.is_some()
        || t.shared_cpus
}

/// The exclusive CPUs of a container: its cpuset without the shared CPUs.
pub fn exclusive_of(cpus: &CpuSet, shared: &CpuSet) -> CpuSet {
    cpus.difference(shared)
}

/// The CPU the processes of an exec run on (`exec_cpu_affinity = "first"`):
/// the first shared CPU when the container has some, else its first.
pub fn exec_cpu(exclusive: &CpuSet, shared: &CpuSet) -> Option<u32> {
    shared.first().or_else(|| exclusive.first())
}

/// The housekeeping CPUs of a container (`irq-load-balancing.crio.io:
/// housekeeping`): the threads of the core of its first CPU that it has,
/// which keep their interrupts.
pub fn housekeeping(cpu_dir: &Path, cpus: &CpuSet) -> io::Result<CpuSet> {
    match cpus.first() {
        Some(first) => Ok(cpus.intersection(&power::thread_siblings(cpu_dir, first)?)),
        None => Ok(CpuSet::default()),
    }
}

/// Tune the CPUs of the container of `req`, which runs (its runtime made
/// it) and has not started.  The record is written before each change; a
/// failure undoes what was done and removes it.
pub fn apply(host: &Host, req: &Request<'_>) -> io::Result<()> {
    let t = req.tuning;
    let exclusive = exclusive_of(&req.cpus, &req.shared);
    if exclusive.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "the container has no exclusive CPUs (its cpuset {:?}, the shared ones {:?})",
                req.cpus.to_string(),
                req.shared.to_string()
            ),
        ));
    }
    let path = host.record_path(req.id);
    std::fs::create_dir_all(&host.dir)?;
    let _lock = host.lock()?;
    let mut rec = Record::load(&path)?.unwrap_or_default();
    rec.host = Some(host.clone());
    rec.cpus = exclusive.clone();
    rec.save(&path)?;
    let done = (|| {
        if t.shared_cpus {
            rec.child = Some(req.container_dir.join(cgroup::CHILD));
            rec.save(&path)?;
            cgroup::shared_child(&req.pod_dir, &req.container_dir, &exclusive, &req.shared)?;
        }
        if t.no_load_balancing {
            let leaf = match &rec.child {
                Some(child) => child.clone(),
                None => req.leaf_dir.clone(),
            };
            let partition = cgroup::Partition::of(
                &host.cgroup_root,
                &req.pod_dir,
                &leaf,
                &power::online(&host.cpu_dir)?,
                &req.cpus,
                &exclusive,
            )?;
            rec.partition = Some(partition.clone());
            rec.save(&path)?;
            partition.isolate()?;
        }
        if t.irq != IrqBalancing::Balanced {
            let mut cpus = exclusive.clone();
            if t.irq == IrqBalancing::Housekeeping {
                cpus = cpus.difference(&housekeeping(&host.cpu_dir, &exclusive)?);
            }
            rec.irq = Some(cpus.clone());
            rec.save(&path)?;
            irq::update(&host.irq, &cpus, false)?;
        }
        if t.no_cfs_quota {
            let mut dirs = vec![req.pod_dir.as_path(), req.container_dir.as_path()];
            if req.leaf_dir != req.container_dir {
                dirs.push(&req.leaf_dir);
            }
            cgroup::no_quota(&dirs)?;
        }
        if let Some(value) = &t.c_states {
            let mut saved = std::mem::take(&mut rec.latency);
            let r =
                power::set_resume_latency(&host.cpu_dir, &exclusive, value, &mut saved, &mut |s| {
                    Record {
                        latency: s.clone(),
                        ..rec.clone()
                    }
                    .save(&path)
                });
            rec.latency = saved;
            r?;
        }
        if let Some(governor) = &t.freq_governor {
            let mut saved = std::mem::take(&mut rec.governor);
            let r =
                power::set_governor(&host.cpu_dir, &exclusive, governor, &mut saved, &mut |s| {
                    Record {
                        governor: s.clone(),
                        ..rec.clone()
                    }
                    .save(&path)
                });
            rec.governor = saved;
            r?;
        }
        Ok(())
    })();
    if let Err(e) = done {
        return match undo(&rec, &path) {
            Ok(()) => Err(e),
            Err(back) => Err(io::Error::new(
                e.kind(),
                format!(
                    "{e} (and its undoing failed, {} is kept: {back})",
                    path.display()
                ),
            )),
        };
    }
    Ok(())
}

/// Undo what the record at `path` says was changed, and remove it.  Nothing
/// when there is none.  Each step is tried; the record stays when one failed,
/// for the next restore.
pub fn restore(path: &Path) -> io::Result<()> {
    let lock_path = match path.parent() {
        Some(dir) if path.exists() => dir.join("lock"),
        _ => return Ok(()),
    };
    let _lock = crate::settle::lock::exclusive(&lock_path)?;
    match Record::load(path)? {
        Some(rec) => undo(&rec, path),
        None => Ok(()),
    }
}

fn undo(rec: &Record, path: &Path) -> io::Result<()> {
    let Some(host) = &rec.host else {
        return remove(path);
    };
    let mut first: Option<io::Error> = None;
    let mut step = |r: io::Result<()>| {
        if let Err(e) = r {
            first.get_or_insert(e);
        }
    };
    if let Some(cpus) = &rec.irq {
        step(irq::update(&host.irq, cpus, true));
    }
    // (the child first: a partition of its own goes with it, and the
    // cgroups above give its CPUs back)
    if let Some(child) = &rec.child {
        step(cgroup::remove_child(child));
    }
    if let Some(p) = &rec.partition {
        step(p.release());
    }
    step(power::restore_resume_latency(&host.cpu_dir, &rec.latency));
    step(power::restore_governor(&host.cpu_dir, &rec.governor));
    match first {
        Some(e) => Err(io::Error::new(
            e.kind(),
            format!("the CPU tuning of {} is not undone: {e}", path.display()),
        )),
        None => remove(path),
    }
}

fn remove(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The ids of the containers that have a record in `dir`.
pub fn recorded(dir: &Path) -> io::Result<Vec<String>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut ids = Vec::new();
    for e in entries {
        let name = e?.file_name();
        if let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".json")) {
            ids.push(id.to_string());
        }
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::cgroup::tests::{fake_cgroup, read};
    use super::*;

    struct Fake {
        _tmp: tempfile::TempDir,
        host: Host,
        pod: PathBuf,
        ctr: PathBuf,
    }

    fn fake() -> Fake {
        let tmp = tempfile::tempdir().unwrap();
        let t = tmp.path();
        power::tests::fake_cpus(&t.join("sys/devices/system/cpu"), 8);
        std::fs::create_dir_all(t.join("proc/irq")).unwrap();
        std::fs::write(t.join("proc/irq/default_smp_affinity"), "ff\n").unwrap();
        std::fs::write(t.join("irqbalance"), "IRQBALANCE_BANNED_CPUS=\"\"\n").unwrap();
        let root = t.join("cgroup");
        let pod = root.join("kubepods.slice/kubepods-pod1.slice");
        let ctr = pod.join("velarx-c1.scope");
        fake_cgroup(&root.join("kubepods.slice"), "");
        fake_cgroup(&pod, "");
        fake_cgroup(&ctr, "2-5");
        std::fs::write(pod.join("cpu.max"), "400000 100000\n").unwrap();
        std::fs::write(ctr.join("cpu.max"), "400000 100000\n").unwrap();
        let host = Host {
            cpu_dir: t.join("sys/devices/system/cpu"),
            irq: irq::IrqHost {
                affinity: t.join("proc/irq/default_smp_affinity"),
                irqbalance_file: Some(t.join("irqbalance")),
                irqbalance_service: String::new(),
            },
            cgroup_root: root,
            dir: t.join("state/cputune"),
        };
        Fake {
            _tmp: tmp,
            host,
            pod,
            ctr,
        }
    }

    fn request<'a>(f: &Fake, tuning: &'a CpuTuning, shared: &str) -> Request<'a> {
        Request {
            id: "c1",
            tuning,
            cpus: CpuSet::parse("2-5").unwrap(),
            shared: CpuSet::parse(shared).unwrap(),
            pod_dir: f.pod.clone(),
            container_dir: f.ctr.clone(),
            leaf_dir: f.ctr.clone(),
        }
    }

    fn text(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap().trim().to_string()
    }

    fn cpu(f: &Fake, cpu: u32, file: &str) -> String {
        read(&f.host.cpu_dir.join(format!("cpu{cpu}")), file)
    }

    #[test]
    fn everything_is_tuned_at_the_start_and_undone_at_the_end() {
        let f = fake();
        let tuning = CpuTuning {
            no_load_balancing: true,
            no_cfs_quota: true,
            irq: IrqBalancing::Off,
            c_states: Some("n/a".into()),
            freq_governor: Some("performance".into()),
            ..Default::default()
        };
        apply(&f.host, &request(&f, &tuning, "")).unwrap();
        let rec = f.host.record_path("c1");
        assert!(rec.exists());
        assert_eq!(read(&f.ctr, "cpuset.cpus.partition"), "isolated");
        assert_eq!(read(&f.pod, "cpuset.cpus.exclusive"), "2-5");
        assert_eq!(read(&f.ctr, "cpu.max"), "max");
        assert_eq!(read(&f.pod, "cpu.max"), "max");
        assert_eq!(text(&f.host.irq.affinity), "c3");
        let irqbalance = f.host.irq.irqbalance_file.as_deref().unwrap();
        assert_eq!(irq::banned(irqbalance).unwrap(), "3c");
        assert_eq!(cpu(&f, 3, "power/pm_qos_resume_latency_us"), "n/a");
        assert_eq!(cpu(&f, 5, "cpufreq/scaling_governor"), "performance");
        assert_eq!(cpu(&f, 1, "cpufreq/scaling_governor"), "powersave");
        // (applied again, as a restart of the monitor would: the originals stay)
        apply(&f.host, &request(&f, &tuning, "")).unwrap();
        assert_eq!(text(&f.host.irq.affinity), "c3");
        // (the container is gone, its cgroup too)
        std::fs::remove_dir_all(&f.ctr).unwrap();
        restore(&rec).unwrap();
        assert!(!rec.exists());
        assert_eq!(text(&f.host.irq.affinity), "ff");
        assert_eq!(irq::banned(irqbalance).unwrap(), "00");
        assert_eq!(read(&f.pod, "cpuset.cpus.exclusive"), "");
        assert_eq!(cpu(&f, 3, "power/pm_qos_resume_latency_us"), "0");
        assert_eq!(cpu(&f, 5, "cpufreq/scaling_governor"), "powersave");
        // (a second restore finds nothing)
        restore(&rec).unwrap();
    }

    #[test]
    fn shared_cpus_have_a_child_cgroup_that_is_the_partition() {
        let f = fake();
        let tuning = CpuTuning {
            no_load_balancing: true,
            shared_cpus: true,
            ..Default::default()
        };
        let child = f.ctr.join(cgroup::CHILD);
        fake_cgroup(&child, "");
        apply(&f.host, &request(&f, &tuning, "4-5")).unwrap();
        assert_eq!(read(&child, "cpuset.cpus"), "2-3");
        assert_eq!(read(&child, "cpuset.cpus.partition"), "isolated");
        assert_eq!(read(&f.ctr, "cpuset.cpus"), "2-5");
        assert_eq!(read(&f.ctr, "cpuset.cpus.exclusive"), "2-3");
        assert_eq!(read(&f.ctr, "cpu.max"), "400000 100000");
        assert_eq!(read(&f.pod, "cpu.max"), "600000 100000");
        // (the files of the fake child are not the kernel's: they go with it)
        for file in std::fs::read_dir(&child).unwrap() {
            std::fs::remove_file(file.unwrap().path()).unwrap();
        }
        restore(&f.host.record_path("c1")).unwrap();
        assert!(!child.exists());
        assert_eq!(read(&f.ctr, "cpuset.cpus.exclusive"), "");
        assert_eq!(read(&f.ctr, "cpuset.cpus"), "2-5");
    }

    #[test]
    fn the_housekeeping_threads_keep_their_interrupts() {
        let f = fake();
        let tuning = CpuTuning {
            irq: IrqBalancing::Housekeeping,
            ..Default::default()
        };
        assert_eq!(
            housekeeping(&f.host.cpu_dir, &CpuSet::parse("2-5").unwrap())
                .unwrap()
                .to_string(),
            "2-3"
        );
        apply(&f.host, &request(&f, &tuning, "")).unwrap();
        assert_eq!(text(&f.host.irq.affinity), "cf");
        restore(&f.host.record_path("c1")).unwrap();
        assert_eq!(text(&f.host.irq.affinity), "ff");
    }

    #[test]
    fn a_failure_undoes_what_was_done() {
        let f = fake();
        let tuning = CpuTuning {
            irq: IrqBalancing::Off,
            freq_governor: Some("ondemand".into()),
            ..Default::default()
        };
        let err = apply(&f.host, &request(&f, &tuning, "")).unwrap_err();
        assert!(err.to_string().contains("ondemand"), "{err}");
        assert_eq!(text(&f.host.irq.affinity), "ff");
        assert!(!f.host.record_path("c1").exists());
        // (no CPU of its own)
        let err = apply(&f.host, &request(&f, &CpuTuning::default(), "2-5")).unwrap_err();
        assert!(err.to_string().contains("no exclusive CPUs"), "{err}");
    }

    #[test]
    fn a_record_left_by_a_crash_is_restored_and_listed() {
        let f = fake();
        let tuning = CpuTuning {
            c_states: Some("disable".into()),
            irq: IrqBalancing::Off,
            ..Default::default()
        };
        apply(&f.host, &request(&f, &tuning, "")).unwrap();
        assert_eq!(recorded(&f.host.dir).unwrap(), ["c1"]);
        // (a CPU of the record whose restore fails keeps the record)
        let latency = f.host.cpu_dir.join("cpu2/power/pm_qos_resume_latency_us");
        std::fs::remove_file(&latency).unwrap();
        std::fs::create_dir(&latency).unwrap();
        assert!(restore(&f.host.record_path("c1")).is_err());
        assert_eq!(recorded(&f.host.dir).unwrap(), ["c1"]);
        std::fs::remove_dir(&latency).unwrap();
        restore(&f.host.record_path("c1")).unwrap();
        assert!(recorded(&f.host.dir).unwrap().is_empty());
        assert_eq!(text(&f.host.irq.affinity), "ff");
        assert!(recorded(&f.host.dir.join("absent")).unwrap().is_empty());
    }
}
