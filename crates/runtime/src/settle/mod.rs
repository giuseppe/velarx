// SPDX-License-Identifier: Apache-2.0
//! What happens to a container's rows, network and files when it runs, exits
//! and goes: one implementation, blocking, over `velarx_db::sync::Access`.
//!
//! The monitor of the container calls it from its job threads (the engine
//! need not live), and the engine calls the same functions for the
//! containers whose monitor is gone.  The plan ([`SettlePlan`]) is built
//! once by the engine when the container starts and handed to the monitor.

pub mod cgroup;
pub mod exit;
pub mod lock;
pub mod mounts;
pub mod record;
pub mod remove;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use velarx_netdetach::teardown::Detach;
use velarx_wire::events::log::EventLog;

/// Why a step of the end of a container failed.
#[derive(Debug, thiserror::Error)]
pub enum SettleError {
    #[error("{0}")]
    Db(#[from] velarx_types::DbError),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

pub type SettleResult<T> = Result<T, SettleError>;

/// What the monitor of one container needs to record and release it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SettlePlan {
    pub id: String,
    /// `StorePaths::database()`
    pub db: PathBuf,
    /// The lock of the container's start (`<state>/mon/<id>.lock`): held
    /// while the monitor records, as the engine's start and removal hold it
    pub start_lock: PathBuf,
    /// The lock of the store (`<root>/storage.lock`): held shared while the
    /// container's files are removed
    pub storage_lock: PathBuf,
    /// The staging area of the store, whose holds pin the images of the
    /// builds that run: `--rmi` leaves an image one pins
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging: Option<PathBuf>,
    /// Where the events are kept
    pub events: EventLog,
    /// The release of the network
    pub network: Detach,
    pub removal: RemovalPlan,
    /// `--rmi`: the image the container goes with
    pub image: Option<ImageRef>,
    /// The pod the container is a member of: its exit policy runs with the
    /// exit
    pub pod: Option<crate::pods::exit::PodPlan>,
    /// The cgroups the monitor leaves and removes at its end (none: systemd
    /// removes its scope, or the container has none of the engine's)
    pub cgroup: Option<cgroup::CgroupPlan>,
    /// The names of the container in the /etc/hosts it shares with the
    /// container whose network namespace it joined: they go with its exit
    #[serde(default)]
    pub hosts: Option<SharedHosts>,
    /// The record of the tuning of its CPUs (`crate::cputune`), undone with
    /// its exit
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cputune: Option<PathBuf>,
}

/// The names a member of a pod (or of `--network container:ID`) has in the
/// /etc/hosts it shares.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SharedHosts {
    /// The file, in the bundle of the member
    pub path: PathBuf,
    pub names: Vec<String>,
}

impl SharedHosts {
    /// The names of the member are on a line of the loopback of the file
    /// (the ones the file has already stay as they are).
    pub fn join(&self) -> std::io::Result<()> {
        let names: Vec<&str> = self.names.iter().map(String::as_str).collect();
        velarx_base::etchosts::edit_path(&self.path, |c| {
            velarx_base::etchosts::hosts_add_names(c, "127.0.0.1", &names).map(|(text, _)| text)
        })
    }

    /// The names go: those of the lines `join` wrote, not the ones the file
    /// had before (`pod create --add-host m1:127.0.0.1`).
    pub fn leave(&self) -> std::io::Result<()> {
        let names: Vec<&str> = self.names.iter().map(String::as_str).collect();
        velarx_base::etchosts::edit_path(&self.path, |c| {
            velarx_base::etchosts::hosts_remove_added(c, "127.0.0.1", &names)
        })
    }
}

/// The image `--rmi` removes with the container (a name of it, or all of
/// it).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImageRef {
    /// The image's id (its row)
    pub id: String,
    /// The hex digest of its configuration, which the events name it by
    pub event_id: String,
    /// The name the container was made with: its repository and tag.  None:
    /// by the id, the whole image goes.
    pub name: Option<(String, String)>,
}

/// What an `--rm` container leaves to remove.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemovalPlan {
    pub bundle: PathBuf,
    pub mon_dir: PathBuf,
    pub log_dir: PathBuf,
    pub secrets_dir: PathBuf,
    /// Where a killed monitor leaves the root file system bound
    pub public_rootfs: Option<PathBuf>,
    /// `pid_file`, `conmon_pid_file` and `cid_file` of the configuration
    pub named_files: Vec<PathBuf>,
    /// The request the API kept of the container
    pub api_record: Option<PathBuf>,
    /// The directory of the volumes the volume service made
    pub volumes_dir: PathBuf,
    /// The lock of the volumes (`<root>/volumes.lock`): held shared while
    /// its anonymous volumes are removed
    pub volumes_lock: PathBuf,
    /// The lock files of the container that go with it (`<state>/mon`)
    pub lock_files: Vec<PathBuf>,
}

/// The rfc 3339 time of nanoseconds since the epoch, as the rows keep it.
pub fn rfc3339(ns: i64) -> String {
    chrono::DateTime::from_timestamp_nanos(ns).to_rfc3339()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::SharedHosts;
    use std::path::Path;
    use velarx_netdetach::teardown::Detach;
    use velarx_netkernel::bridge::BridgeOptions;
    use velarx_netkernel::driver::Drivers;
    use velarx_netkernel::firewall::Firewall;

    #[test]
    fn a_member_has_its_names_in_the_shared_hosts_while_it_runs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, "127.0.0.1\tlocalhost\n10.0.0.2\tpod1\n").unwrap();
        let shared = SharedHosts {
            path: path.clone(),
            names: vec!["m1".into(), "pod1".into()],
        };
        shared.join().unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "127.0.0.1\tlocalhost\n10.0.0.2\tpod1\n127.0.0.1\tm1 # velarx\n"
        );
        // (a second start finds them there)
        shared.join().unwrap();
        shared.leave().unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "127.0.0.1\tlocalhost\n10.0.0.2\tpod1\n"
        );
        // a name the pod had before the member is not the member's
        std::fs::write(&path, "127.0.0.1\tm1\n").unwrap();
        shared.join().unwrap();
        shared.leave().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "127.0.0.1\tm1\n");
        // a bundle that is gone is no failure
        std::fs::remove_file(&path).unwrap();
        shared.leave().unwrap();
    }

    /// The release of the networks of an engine whose run root is DIR.
    pub(crate) fn detach(dir: &Path) -> Detach {
        let run = dir.join("networks");
        Detach {
            run: run.clone(),
            pool_dir: dir.join("netns-pool"),
            state_dir: dir.to_path_buf(),
            drivers: Drivers {
                bridge: BridgeOptions {
                    state_dir: run,
                    firewall: Firewall {
                        table: "velarx".into(),
                    },
                    helper_exe: "velarx".into(),
                    netns: None,
                    rootless: None,
                },
                cni: Default::default(),
                remote: Default::default(),
                supervisor: None,
            },
            cfg: Default::default(),
        }
    }
}
