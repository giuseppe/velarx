// SPDX-License-Identifier: Apache-2.0
//! The tuning of the CPUs of a container for low latency
//! (`velarx_runtime::cputune`): what a create resolves of it, its
//! application when the container starts, its restore after a crash, and
//! the CPUs of the monitors and infra containers (`[cpu]`).

use super::*;
use velarx_runtime::cputune::{self, cpuset::CpuSet, CpuTuning, IrqBalancing};

fn invalid(why: String) -> ContainerError {
    ContainerError::InvalidArgument(why)
}

/// Variables of the process of a container.
type ProcessEnv = Vec<(&'static str, String)>;

/// What a create makes of `t` for a container of the cpuset `own`, with
/// the shared CPUs of the node `shared`: its cpuset (the shared CPUs join
/// it), and the variables of its process.
fn tuned_create(
    t: &CpuTuning,
    own: &CpuSet,
    shared: &CpuSet,
    cpu_dir: &Path,
) -> Result<(CpuSet, ProcessEnv), String> {
    if let Some(v) = &t.c_states {
        if !(v == "0" || v == "n/a" || v.parse::<u32>().is_ok_and(|n| n > 0)) {
            return Err(format!(
                "the resume latency of the CPUs {v:?} is not 0, n/a or microseconds"
            ));
        }
    }
    if let Some(g) = &t.freq_governor {
        if g.is_empty() || g.contains(['/', '\n']) {
            return Err(format!("{g:?} is not the name of a governor"));
        }
    }
    if own.is_empty() {
        return Err(
            "the tuning of the CPUs of a container is for one with a cpuset of its own".into(),
        );
    }
    let shared = if t.shared_cpus {
        if shared.is_empty() {
            return Err(
                "the container asks for shared CPUs and the node has none ([cpu] shared_cpuset)"
                    .into(),
            );
        }
        shared.clone()
    } else {
        CpuSet::default()
    };
    let exclusive = cputune::exclusive_of(own, &shared);
    if exclusive.is_empty() {
        return Err(format!(
            "the container has no exclusive CPUs: its cpuset {own} is in the shared CPUs {shared}"
        ));
    }
    let mut env = Vec::new();
    if t.shared_cpus {
        env.push((cputune::ISOLATED_CPUS_ENV, exclusive.to_string()));
        env.push((cputune::SHARED_CPUS_ENV, shared.to_string()));
    }
    if t.irq == IrqBalancing::Housekeeping {
        let housekeeping = cputune::housekeeping(cpu_dir, &exclusive)
            .map_err(|e| format!("the housekeeping CPUs: {e}"))?;
        if !housekeeping.is_empty() {
            env.push((cputune::HOUSEKEEPING_CPUS_ENV, housekeeping.to_string()));
        }
    }
    Ok((own.union(&shared), env))
}

impl ContainerService {
    /// Use the `[cpu]` section of the configuration.
    pub fn with_cpu(mut self, cpu: velarx_config::CpuConfig) -> Self {
        self.cpu = cpu;
        self
    }

    /// Where the tuning of the CPUs writes, and its records.
    pub(crate) fn cputune_host(&self) -> cputune::Host {
        cputune::Host {
            cpu_dir: self.cpu.sysfs.join("devices/system/cpu"),
            irq: cputune::irq::IrqHost {
                affinity: self.cpu.procfs.join("irq/default_smp_affinity"),
                irqbalance_file: Some(self.cpu.irqbalance_config_file.clone())
                    .filter(|f| !f.as_os_str().is_empty()),
                irqbalance_service: self.cpu.irqbalance_service.clone(),
            },
            cgroup_root: PathBuf::from(velarx_base::cgroup::ROOT),
            dir: self.state_dir.join(cputune::DIR),
        }
    }

    /// The record of the tuning of the CPUs of the container `id`.
    pub(crate) fn cputune_record(&self, id: &str) -> PathBuf {
        self.cputune_host().record_path(id)
    }

    fn shared_cpus(&self) -> ContainerResult<CpuSet> {
        CpuSet::parse(&self.cpu.shared_cpuset)
            .map_err(|e| invalid(format!("[cpu] shared_cpuset: {e}")))
    }

    /// The CPUs the monitor of a container runs on: its own
    /// (`monitor_cpuset`, a workload's), else `[cpu] infra_ctr_cpuset`.
    pub(crate) fn monitor_cpus(&self, config: &ContainerConfig) -> Option<String> {
        config
            .monitor_cpuset
            .clone()
            .or_else(|| Some(self.cpu.infra_ctr_cpuset.clone()))
            .filter(|c| !c.is_empty())
    }

    /// The cpuset of the infra containers (`[cpu] infra_ctr_cpuset`).
    pub fn infra_cpuset(&self) -> Option<&str> {
        Some(self.cpu.infra_ctr_cpuset.as_str()).filter(|c| !c.is_empty())
    }

    /// What a create asks of the tuning of the CPUs, checked and made part of
    /// the container: its shared CPUs join its cpuset, and its process is
    /// told its CPUs (the variables of OpenShift, as CRI-O sets them).
    pub(super) fn resolve_cpu_tuning(
        &self,
        req: &mut CreateContainerRequest,
    ) -> ContainerResult<()> {
        if let Some(m) = req.monitor_cpuset.as_deref().filter(|c| !c.is_empty()) {
            CpuSet::parse(m).map_err(|e| invalid(format!("the CPUs of the monitor: {e}")))?;
        }
        let Some(t) = req.cpu_tuning.clone() else {
            return Ok(());
        };
        if cputune::changes_host(&t) && !rustix::process::geteuid().is_root() {
            return Err(invalid(
                "the tuning of the CPUs of a container changes the host: only an engine that runs as root does it".into(),
            ));
        }
        if req.cgroups == CgroupsMode::Disabled {
            return Err(invalid(
                "the tuning of the CPUs of a container needs a cgroup of its own (not --cgroups=disabled)".into(),
            ));
        }
        let resources = req.resources.get_or_insert_with(Default::default);
        let own = CpuSet::parse(resources.cpuset_cpus.as_deref().unwrap_or_default())
            .map_err(|e| invalid(format!("the cpuset: {e}")))?;
        let (cpus, env) =
            tuned_create(&t, &own, &self.shared_cpus()?, &self.cputune_host().cpu_dir)
                .map_err(invalid)?;
        resources.cpuset_cpus = Some(cpus.to_string());
        for (k, v) in env {
            req.env.retain(|e| e.split('=').next() != Some(k));
            req.env.push(format!("{k}={v}"));
        }
        Ok(())
    }

    /// The CPU the execs of a container run on (`exec_first_cpu`): the first
    /// of its shared CPUs, else of its cpuset.
    pub(super) fn exec_cpus(
        &self,
        tuning: &CpuTuning,
        cpuset: Option<&str>,
    ) -> ContainerResult<Option<String>> {
        if !tuning.exec_first_cpu {
            return Ok(None);
        }
        let cpus = CpuSet::parse(cpuset.unwrap_or_default())
            .map_err(|e| invalid(format!("the cpuset: {e}")))?;
        let shared = if tuning.shared_cpus {
            self.shared_cpus()?
        } else {
            CpuSet::default()
        };
        Ok(
            cputune::exec_cpu(&cputune::exclusive_of(&cpus, &shared), &shared)
                .map(|c| c.to_string()),
        )
    }

    /// Tune the CPUs of `container`, made by its runtime with the process
    /// `pid` and not started yet (CRI-O's PreStart).  Its monitor, or the
    /// engine, undoes it when it ends.
    pub(in crate::services) async fn tune_cpus(
        &self,
        container: &ContainerRecord,
        pid: i32,
    ) -> ContainerResult<()> {
        let config = stored_config(container)?;
        let Some(tuning) = config.cpu_tuning.clone().filter(cputune::changes_host) else {
            return Ok(());
        };
        let path = config.cgroups_path.clone().ok_or_else(|| {
            invalid(format!(
                "the container {} has no cgroup of its own, its CPUs cannot be tuned",
                container.id
            ))
        })?;
        let cpus = config
            .resources
            .as_ref()
            .and_then(|r| r.cpuset_cpus.clone())
            .unwrap_or_default();
        let shared = if tuning.shared_cpus {
            self.shared_cpus()?
        } else {
            CpuSet::default()
        };
        let host = self.cputune_host();
        let id = container.id.clone();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            let container_dir = crate::services::cgroup::container_dir(&path, pid)
                .map_err(std::io::Error::other)?;
            let leaf_dir = velarx_base::cgroup::of_process(Some(pid))
                .map(|rel| velarx_base::cgroup::dir(&rel))?;
            let pod_dir = container_dir
                .parent()
                .map(Path::to_path_buf)
                .ok_or_else(|| {
                    std::io::Error::other("the cgroup of the container has no parent")
                })?;
            let req = cputune::Request {
                id: &id,
                tuning: &tuning,
                cpus: CpuSet::parse(&cpus)?,
                shared,
                pod_dir,
                container_dir,
                leaf_dir,
            };
            info!("Tuning the CPUs {cpus} of container {id}: {tuning:?}");
            cputune::apply(&host, &req)
        })
        .await
        .map_err(std::io::Error::other)?
        .map_err(|e| {
            ContainerError::Io(std::io::Error::new(
                e.kind(),
                format!("the CPUs of container {} are not tuned: {e}", container.id),
            ))
        })
    }

    /// Undo the tuning of the CPUs of the containers that ended without it
    /// being undone (their monitor or the engine was killed): those that do
    /// not run, or have no row.  After a new boot, the banned CPUs of
    /// irqbalance get back those of the host (CRI-O's restore file).
    pub async fn restore_cpu_tuning(self: &Arc<Self>, new_boot: bool) {
        if !rustix::process::geteuid().is_root() {
            return;
        }
        let host = self.cputune_host();
        if new_boot {
            if let Some(file) = self.cpu.irqbalance_restore_file().map(Path::to_path_buf) {
                let irq = host.irq.clone();
                let done =
                    tokio::task::spawn_blocking(move || cputune::irq::restore_at_boot(&irq, &file))
                        .await;
                if let Ok(Err(e)) = done {
                    warn!("The banned CPUs of irqbalance are not restored: {e}");
                }
            }
        }
        let ids = match cputune::recorded(&host.dir) {
            Ok(ids) => ids,
            Err(e) => {
                warn!("Cannot list the tunings of CPUs to undo: {e}");
                return;
            }
        };
        for id in ids {
            match self.db.get_container(&id).await {
                Ok(c) if c.state.is_alive() => continue,
                _ => {}
            }
            let path = host.record_path(&id);
            info!("Undoing the tuning of the CPUs of container {id}, which ended without it");
            match tokio::task::spawn_blocking(move || cputune::restore(&path)).await {
                Ok(Err(e)) => warn!("{e}"),
                Err(e) => warn!("{e}"),
                Ok(Ok(())) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(list: &str) -> CpuSet {
        CpuSet::parse(list).unwrap()
    }

    #[test]
    fn a_create_with_shared_cpus_widens_its_cpuset_and_tells_its_process() {
        let none = Path::new("/nonexistent");
        let t = CpuTuning {
            shared_cpus: true,
            ..Default::default()
        };
        let (cpus, env) = tuned_create(&t, &set("0-1"), &set("6-7"), none).unwrap();
        assert_eq!(cpus.to_string(), "0-1,6-7");
        assert_eq!(
            env,
            [
                (cputune::ISOLATED_CPUS_ENV, "0-1".to_string()),
                (cputune::SHARED_CPUS_ENV, "6-7".to_string())
            ]
        );
        let err = tuned_create(&t, &set("0-1"), &set(""), none).unwrap_err();
        assert!(err.contains("shared_cpuset"), "{err}");
        let err = tuned_create(&t, &set("6"), &set("6-7"), none).unwrap_err();
        assert!(err.contains("no exclusive CPUs"), "{err}");
        // (without shared CPUs asked for the node's are not added)
        let (cpus, env) =
            tuned_create(&CpuTuning::default(), &set("0-1"), &set("6-7"), none).unwrap();
        assert_eq!(cpus.to_string(), "0-1");
        assert!(env.is_empty());
    }

    #[test]
    fn a_create_is_refused_what_cannot_be_tuned() {
        let none = Path::new("/nonexistent");
        let err = tuned_create(&CpuTuning::default(), &set(""), &set(""), none).unwrap_err();
        assert!(err.contains("cpuset"), "{err}");
        for bad in ["", "-1", "x", "0x10"] {
            let t = CpuTuning {
                c_states: Some(bad.into()),
                ..Default::default()
            };
            assert!(
                tuned_create(&t, &set("1"), &set(""), none).is_err(),
                "{bad}"
            );
        }
        for good in ["0", "n/a", "20"] {
            let t = CpuTuning {
                c_states: Some(good.into()),
                ..Default::default()
            };
            assert!(
                tuned_create(&t, &set("1"), &set(""), none).is_ok(),
                "{good}"
            );
        }
        let t = CpuTuning {
            freq_governor: Some("../x".into()),
            ..Default::default()
        };
        assert!(tuned_create(&t, &set("1"), &set(""), none).is_err());
    }

    #[test]
    fn the_housekeeping_threads_are_told_to_the_process() {
        let dir = tempfile::tempdir().unwrap();
        let c = dir.path().join("cpu2/topology");
        std::fs::create_dir_all(&c).unwrap();
        std::fs::write(c.join("thread_siblings_list"), "2,6\n").unwrap();
        let t = CpuTuning {
            irq: IrqBalancing::Housekeeping,
            ..Default::default()
        };
        let (_, env) = tuned_create(&t, &set("2-3,6-7"), &set(""), dir.path()).unwrap();
        assert_eq!(env, [(cputune::HOUSEKEEPING_CPUS_ENV, "2,6".to_string())]);
    }
}
