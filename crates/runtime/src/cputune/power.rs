// SPDX-License-Identifier: Apache-2.0
//! The power settings of CPUs in sysfs (`<sysfs>/devices/system/cpu`): the
//! PM QoS resume latency that limits their C-states, and their cpufreq
//! governor; and what the topology says of them.

use super::cpuset::CpuSet;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

fn latency_file(cpu_dir: &Path, cpu: u32) -> PathBuf {
    cpu_dir.join(format!("cpu{cpu}/power/pm_qos_resume_latency_us"))
}

fn governor_file(cpu_dir: &Path, cpu: u32) -> PathBuf {
    cpu_dir.join(format!("cpu{cpu}/cpufreq/scaling_governor"))
}

fn read_trimmed(path: &Path) -> io::Result<String> {
    std::fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
}

fn write(path: &Path, value: &str) -> io::Result<()> {
    std::fs::write(path, value)
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
}

/// The value of `pm_qos_resume_latency_us` the annotation
/// `cpu-c-states.crio.io` asks for: `enable` (no limit, `0`), `disable` (no
/// C-state but the polling one, `n/a`), `max_latency:N` (N microseconds).
pub fn resume_latency_of(annotation: &str) -> Result<String, String> {
    match annotation {
        "enable" => Ok("0".into()),
        "disable" => Ok("n/a".into()),
        a => match a.strip_prefix("max_latency:").map(str::parse::<u32>) {
            Some(Ok(n)) if n > 0 => Ok(n.to_string()),
            _ => Err(format!(
                "the C-states {a:?} are not enable, disable or max_latency:MICROSECONDS"
            )),
        },
    }
}

/// Set the resume latency of `cpus` to `value`; the value a CPU had before
/// is kept in `saved` (once: a second setting keeps the first original),
/// before it is changed.  `save` is called after each new original.
pub fn set_resume_latency(
    cpu_dir: &Path,
    cpus: &CpuSet,
    value: &str,
    saved: &mut BTreeMap<u32, String>,
    save: &mut dyn FnMut(&BTreeMap<u32, String>) -> io::Result<()>,
) -> io::Result<()> {
    for cpu in cpus.iter() {
        let file = latency_file(cpu_dir, cpu);
        if let std::collections::btree_map::Entry::Vacant(e) = saved.entry(cpu) {
            e.insert(read_trimmed(&file)?);
            save(saved)?;
        }
        write(&file, value)?;
    }
    Ok(())
}

/// Set the governor of `cpus` to `governor`, which each must offer
/// (`scaling_available_governors`); originals kept as for
/// [`set_resume_latency`].
pub fn set_governor(
    cpu_dir: &Path,
    cpus: &CpuSet,
    governor: &str,
    saved: &mut BTreeMap<u32, String>,
    save: &mut dyn FnMut(&BTreeMap<u32, String>) -> io::Result<()>,
) -> io::Result<()> {
    for cpu in cpus.iter() {
        let available =
            read_trimmed(&cpu_dir.join(format!("cpu{cpu}/cpufreq/scaling_available_governors")))?;
        if !available.split_whitespace().any(|g| g == governor) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the governor {governor:?} is not one of CPU {cpu} ({available})"),
            ));
        }
        let file = governor_file(cpu_dir, cpu);
        if let std::collections::btree_map::Entry::Vacant(e) = saved.entry(cpu) {
            e.insert(read_trimmed(&file)?);
            save(saved)?;
        }
        write(&file, governor)?;
    }
    Ok(())
}

/// Write back the resume latencies of `saved`.  A CPU that is gone
/// (hot-unplugged) is skipped; the first other failure is returned once
/// every CPU was tried.
pub fn restore_resume_latency(cpu_dir: &Path, saved: &BTreeMap<u32, String>) -> io::Result<()> {
    restore(saved, |cpu| latency_file(cpu_dir, cpu))
}

/// Write back the governors of `saved`, as [`restore_resume_latency`].
pub fn restore_governor(cpu_dir: &Path, saved: &BTreeMap<u32, String>) -> io::Result<()> {
    restore(saved, |cpu| governor_file(cpu_dir, cpu))
}

fn restore(saved: &BTreeMap<u32, String>, file: impl Fn(u32) -> PathBuf) -> io::Result<()> {
    let mut first = None;
    for (cpu, value) in saved {
        match write(&file(*cpu), value) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                first.get_or_insert(e);
            }
            Ok(()) => {}
        }
    }
    first.map_or(Ok(()), Err)
}

/// The CPUs that are online.
pub fn online(cpu_dir: &Path) -> io::Result<CpuSet> {
    CpuSet::parse(&read_trimmed(&cpu_dir.join("online"))?)
}

/// The hardware threads of the core of `cpu` (itself alone when the
/// topology does not say).
pub fn thread_siblings(cpu_dir: &Path, cpu: u32) -> io::Result<CpuSet> {
    match std::fs::read_to_string(cpu_dir.join(format!("cpu{cpu}/topology/thread_siblings_list"))) {
        Ok(list) => {
            let set = CpuSet::parse(&list)?;
            Ok(if set.is_empty() {
                CpuSet::of([cpu])
            } else {
                set
            })
        }
        Err(_) => Ok(CpuSet::of([cpu])),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A tree of `<sysfs>/devices/system/cpu` with `n` CPUs: latency 0,
    /// governor `powersave` of `performance powersave`, two threads a core.
    pub(crate) fn fake_cpus(dir: &Path, n: u32) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("online"), format!("0-{}\n", n - 1)).unwrap();
        for cpu in 0..n {
            let c = dir.join(format!("cpu{cpu}"));
            for sub in ["power", "cpufreq", "topology"] {
                std::fs::create_dir_all(c.join(sub)).unwrap();
            }
            std::fs::write(c.join("power/pm_qos_resume_latency_us"), "0\n").unwrap();
            std::fs::write(c.join("cpufreq/scaling_governor"), "powersave\n").unwrap();
            std::fs::write(
                c.join("cpufreq/scaling_available_governors"),
                "performance powersave\n",
            )
            .unwrap();
            let pair = cpu - cpu % 2;
            std::fs::write(
                c.join("topology/thread_siblings_list"),
                format!("{pair}-{}\n", pair + 1),
            )
            .unwrap();
        }
    }

    fn read(dir: &Path, cpu: u32, file: &str) -> String {
        std::fs::read_to_string(dir.join(format!("cpu{cpu}/{file}"))).unwrap()
    }

    #[test]
    fn the_annotation_of_the_c_states_is_a_latency() {
        assert_eq!(resume_latency_of("enable").unwrap(), "0");
        assert_eq!(resume_latency_of("disable").unwrap(), "n/a");
        assert_eq!(resume_latency_of("max_latency:10").unwrap(), "10");
        for bad in ["max_latency:0", "max_latency:-1", "max_latency:x", "on", ""] {
            assert!(resume_latency_of(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_settings_of_the_cpus_are_saved_once_and_restored() {
        let dir = tempfile::tempdir().unwrap();
        fake_cpus(dir.path(), 4);
        let cpus = CpuSet::parse("1-2").unwrap();
        let (mut lat, mut gov) = (BTreeMap::new(), BTreeMap::new());
        let saves = std::cell::Cell::new(0);
        let mut save = |_: &BTreeMap<u32, String>| {
            saves.set(saves.get() + 1);
            Ok(())
        };
        set_resume_latency(dir.path(), &cpus, "n/a", &mut lat, &mut save).unwrap();
        // (a second setting keeps the first originals)
        set_resume_latency(dir.path(), &cpus, "5", &mut lat, &mut save).unwrap();
        set_governor(dir.path(), &cpus, "performance", &mut gov, &mut save).unwrap();
        assert_eq!(saves.get(), 4);
        assert_eq!(read(dir.path(), 1, "power/pm_qos_resume_latency_us"), "5");
        assert_eq!(
            read(dir.path(), 2, "cpufreq/scaling_governor"),
            "performance"
        );
        assert_eq!(
            read(dir.path(), 0, "cpufreq/scaling_governor"),
            "powersave\n"
        );
        restore_resume_latency(dir.path(), &lat).unwrap();
        restore_governor(dir.path(), &gov).unwrap();
        assert_eq!(read(dir.path(), 1, "power/pm_qos_resume_latency_us"), "0");
        assert_eq!(read(dir.path(), 2, "cpufreq/scaling_governor"), "powersave");
        let err = set_governor(dir.path(), &cpus, "ondemand", &mut gov, &mut save).unwrap_err();
        assert!(err.to_string().contains("ondemand"), "{err}");
        // (a CPU that is gone is skipped)
        std::fs::remove_dir_all(dir.path().join("cpu2")).unwrap();
        restore_governor(dir.path(), &gov).unwrap();
    }

    #[test]
    fn the_topology_gives_the_online_cpus_and_the_siblings() {
        let dir = tempfile::tempdir().unwrap();
        fake_cpus(dir.path(), 4);
        assert_eq!(online(dir.path()).unwrap().to_string(), "0-3");
        assert_eq!(thread_siblings(dir.path(), 3).unwrap().to_string(), "2-3");
        assert_eq!(thread_siblings(dir.path(), 9).unwrap().to_string(), "9");
    }
}
