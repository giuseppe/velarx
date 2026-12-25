// SPDX-License-Identifier: Apache-2.0
//! The CPUs the interrupts may go to: the default affinity of new IRQs
//! (`/proc/irq/default_smp_affinity`) and the CPUs irqbalance keeps them off
//! (`IRQBALANCE_BANNED_CPUS` of its configuration file), as CRI-O's
//! high-performance hooks change them.

use super::cpuset::{CpuSet, Mask};
use std::io;
use std::path::Path;
use std::time::Duration;

/// The variable of the irqbalance configuration that lists the banned CPUs.
pub const BANNED_CPUS: &str = "IRQBALANCE_BANNED_CPUS";

/// Where interrupts may go and how irqbalance is told.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IrqHost {
    /// `<procfs>/irq/default_smp_affinity`
    pub affinity: std::path::PathBuf,
    /// The configuration file of irqbalance (none: not changed)
    pub irqbalance_file: Option<std::path::PathBuf>,
    /// The unit restarted after a change, when it runs (empty: none)
    pub irqbalance_service: String,
}

/// Take `cpus` out of the default IRQ affinity (`on` false) or give them
/// back (`on` true), write the CPUs that are left out as the banned ones of
/// irqbalance and restart it.  A missing irqbalance file is made (where its
/// directory is): the unit reads it when it is there
/// (`EnvironmentFile=-/etc/sysconfig/irqbalance`), and a distribution may
/// ship none.  The affinity is put back when the file cannot be written.
pub fn update(host: &IrqHost, cpus: &CpuSet, on: bool) -> io::Result<()> {
    let original = std::fs::read_to_string(&host.affinity)?;
    let (mask, banned) = Mask::parse(&original)?.with(cpus, on);
    std::fs::write(&host.affinity, mask.to_string())?;
    if let Some(file) = host
        .irqbalance_file
        .as_deref()
        .filter(|f| f.parent().is_some_and(Path::is_dir))
    {
        if let Err(e) = set_banned(file, &banned.to_string()) {
            if let Err(back) = std::fs::write(&host.affinity, original.trim()) {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "{}: {e}; {} is not put back: {back}",
                        file.display(),
                        host.affinity.display()
                    ),
                ));
            }
            return Err(io::Error::new(e.kind(), format!("{}: {e}", file.display())));
        }
        restart(&host.irqbalance_service);
    }
    Ok(())
}

/// Write `value` as the banned CPUs of the irqbalance file `path`: the line
/// of the variable is replaced, or one is added.
/// A file that is not there is made with that line alone.
pub fn set_banned(path: &Path, value: &str) -> io::Result<()> {
    let text = match std::fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        r => r?,
    };
    let line = format!("{BANNED_CPUS}=\"{value}\"");
    let prefix = format!("{BANNED_CPUS}=");
    let mut found = false;
    let mut lines: Vec<String> = text
        .split('\n')
        .map(|l| {
            if l.starts_with(&prefix) {
                found = true;
                line.clone()
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        if text.is_empty() {
            return std::fs::write(path, format!("{line}\n"));
        }
        lines.push(format!("{line}\n"));
    }
    std::fs::write(path, lines.join("\n"))
}

/// The banned CPUs of the irqbalance file `path` (empty when it names none,
/// or is not there).
pub fn banned(path: &Path) -> io::Result<String> {
    let prefix = format!("{BANNED_CPUS}=");
    let text = match std::fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
        r => r?,
    };
    Ok(text
        .split('\n')
        .find_map(|l| l.strip_prefix(&prefix))
        .map(|v| v.trim_matches('"').to_string())
        .unwrap_or_default())
}

/// Restart the unit `service` of irqbalance if it runs (systemd's
/// `TryRestartUnit`), so that it reads its file again.  What fails is
/// logged: the IRQs keep their affinity until irqbalance runs again.
pub fn restart(service: &str) {
    if service.is_empty() {
        return;
    }
    if let Err(e) = velarx_wire::sdbus::call_system_bus(
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "TryRestartUnit",
        &[service, "replace"],
        Duration::from_secs(10),
    ) {
        tracing::warn!("The service {service} is not restarted: {e}");
    }
}

/// What the start of the engine does with the banned CPUs of irqbalance
/// (CRI-O's `RestoreIrqBalanceConfig`): after a boot (every CPU in the
/// default IRQ affinity), the banned CPUs of the file are those the host
/// had: the first time they are saved in `restore_file`, later the file
/// gets them back from it.  Whether the irqbalance file changed.
pub fn restore_at_boot(host: &IrqHost, restore_file: &Path) -> io::Result<bool> {
    let Some(file) = host
        .irqbalance_file
        .as_deref()
        .filter(|f| f.parent().is_some_and(Path::is_dir))
    else {
        return Ok(false);
    };
    if !Mask::parse(&std::fs::read_to_string(&host.affinity)?)?.all_set() {
        // (not a boot: containers have CPUs out of it)
        return Ok(false);
    }
    let current = match banned(file) {
        Ok(b) => b,
        Err(e) => {
            tracing::info!(
                "The banned CPUs of {} are not read, nothing to restore: {e}",
                file.display()
            );
            return Ok(false);
        }
    };
    let saved = match std::fs::read_to_string(restore_file) {
        Ok(s) => s.trim().to_string(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            tracing::info!(
                "The banned CPUs of irqbalance ({current:?}) are saved in {}",
                restore_file.display()
            );
            std::fs::write(restore_file, &current)?;
            return Ok(false);
        }
        Err(e) => return Err(e),
    };
    if saved == current {
        return Ok(false);
    }
    tracing::info!(
        "The banned CPUs of {} are restored to {saved:?} (from {})",
        file.display(),
        restore_file.display()
    );
    set_banned(file, &saved)?;
    restart(&host.irqbalance_service);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(dir: &Path, irqbalance: Option<&str>) -> IrqHost {
        std::fs::write(dir.join("default_smp_affinity"), "ff\n").unwrap();
        let file = irqbalance.map(|text| {
            let f = dir.join("irqbalance");
            std::fs::write(&f, text).unwrap();
            f
        });
        IrqHost {
            affinity: dir.join("default_smp_affinity"),
            irqbalance_file: file,
            irqbalance_service: String::new(),
        }
    }

    fn read(p: &Path) -> String {
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn the_cpus_leave_the_irq_affinity_and_come_back() {
        let dir = tempfile::tempdir().unwrap();
        let h = host(dir.path(), Some("# irqbalance\nIRQBALANCE_ARGS=\"\"\n"));
        let cpus = CpuSet::parse("2-3").unwrap();
        update(&h, &cpus, false).unwrap();
        assert_eq!(read(&h.affinity), "f3");
        let file = h.irqbalance_file.as_deref().unwrap();
        assert_eq!(banned(file).unwrap(), "0c");
        assert!(read(file).starts_with("# irqbalance\nIRQBALANCE_ARGS=\"\"\n"));
        update(&h, &CpuSet::of([5]), false).unwrap();
        assert_eq!(read(&h.affinity), "d3");
        assert_eq!(banned(file).unwrap(), "2c");
        // (the line is replaced, not added again)
        assert_eq!(read(file).matches(BANNED_CPUS).count(), 1);
        update(&h, &cpus, true).unwrap();
        update(&h, &CpuSet::of([5]), true).unwrap();
        assert_eq!(read(&h.affinity), "ff");
        assert_eq!(banned(file).unwrap(), "00");
    }

    #[test]
    fn a_missing_irqbalance_file_is_made_where_its_directory_is() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = host(dir.path(), None);
        h.irqbalance_file = Some(dir.path().join("irqbalance"));
        update(&h, &CpuSet::of([0]), false).unwrap();
        assert_eq!(read(&h.affinity), "fe");
        assert_eq!(
            read(&dir.path().join("irqbalance")),
            "IRQBALANCE_BANNED_CPUS=\"01\"\n"
        );
        // (no directory: a system without the file's place, nothing is made)
        h.irqbalance_file = Some(dir.path().join("absent/irqbalance"));
        update(&h, &CpuSet::of([1]), false).unwrap();
        assert_eq!(read(&h.affinity), "fc");
        assert!(!dir.path().join("absent").exists());
    }

    #[test]
    fn the_banned_cpus_are_saved_at_the_first_boot_and_restored_at_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let h = host(dir.path(), Some("IRQBALANCE_BANNED_CPUS=\"1\"\n"));
        let restore = dir.path().join("orig_irq_banned_cpus");
        let file = h.irqbalance_file.clone().unwrap();
        assert!(!restore_at_boot(&h, &restore).unwrap());
        assert_eq!(read(&restore), "1");
        // (a container banned more, the host rebooted)
        set_banned(&file, "0000000d").unwrap();
        assert!(restore_at_boot(&h, &restore).unwrap());
        assert_eq!(banned(&file).unwrap(), "1");
        assert!(!restore_at_boot(&h, &restore).unwrap());
        // (not a boot: a container has CPUs out of the affinity)
        std::fs::write(&h.affinity, "f3").unwrap();
        set_banned(&file, "0c").unwrap();
        assert!(!restore_at_boot(&h, &restore).unwrap());
        assert_eq!(banned(&file).unwrap(), "0c");
    }

    #[test]
    fn a_missing_irqbalance_file_bans_nothing_at_the_boot() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = host(dir.path(), None);
        let file = dir.path().join("irqbalance");
        h.irqbalance_file = Some(file.clone());
        let restore = dir.path().join("orig_irq_banned_cpus");
        assert!(!restore_at_boot(&h, &restore).unwrap());
        assert_eq!(read(&restore), "");
        assert!(!file.exists());
        // (a crash left CPUs banned in the file a container made)
        set_banned(&file, "0c").unwrap();
        assert!(restore_at_boot(&h, &restore).unwrap());
        assert_eq!(banned(&file).unwrap(), "");
    }
}
