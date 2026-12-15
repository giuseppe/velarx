// SPDX-License-Identifier: Apache-2.0
//! The release of the network of a container that ended: what
//! `ContainerNetworks::teardown` of the engine did, as one piece of code the
//! monitor of the container runs too.
//!
//! [`Detach::begin`] does what a confined thread may not (the bind mount of
//! the pool, the first half of the detach of each attachment, see
//! `NetDriver::begin_detach`); [`Detach::finish`] the rest: the second
//! halves (among them the detach of the networks of the drivers that are
//! processes of their own) and the record of the namespace.  Every step is
//! idempotent and best effort: the first error is kept and the rest is
//! done.

use crate::input::{attachments, remote_attachments};
use crate::spec::read_spec;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tracing::debug;
use velarx_config::BridgeConfig;
use velarx_db::sync::Access;
use velarx_netkernel::bridge::NetnsFate;
use velarx_netkernel::driver::{begin_detach_all, finish_all, Drivers, NetDriver, Rest};
use velarx_netkernel::error::{NetworkError, NetworkResult};
use velarx_netkernel::netns::{Netns, Records};
use velarx_proto::workload::NetworkDriver;
use velarx_wire::request::NetworkMode;

/// What the release of a container's network needs, beside the store: built
/// once by the engine and serialised into the plan of the monitor.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Detach {
    /// `<state>/networks`
    pub run: PathBuf,
    /// `<state>/netns-pool`
    pub pool_dir: PathBuf,
    /// The run root
    pub state_dir: PathBuf,
    /// The store's database (the namespaces tables)
    pub db: PathBuf,
    pub drivers: Drivers,
    /// The network of the configuration
    pub cfg: BridgeConfig,
}

/// What [`Detach::begin`] did and [`Detach::finish`] goes on from.
pub struct Begun {
    id: String,
    /// The first error so far
    result: NetworkResult<()>,
    /// The namespace went to the pool
    pooled: bool,
    /// What the store said when the setup or the attachments could not be
    /// read from it: the record of the namespace stays, the next release
    /// redoes it
    aborted: Option<NetworkError>,
    /// The second halves of the detach of the attachments
    rests: Vec<Rest>,
    /// The namespace of the container, held open for them: they name it
    /// by the path of its descriptor
    ns: Option<Netns>,
}

/// What the release did.
#[derive(Debug, Default)]
pub struct Detached {
    /// The namespace went to the pool
    pub pooled: bool,
}

pub fn check_id(id: &str) -> NetworkResult<()> {
    if id.is_empty()
        || id.starts_with('.')
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(NetworkError::InvalidConfig(format!(
            "invalid container id `{id}`"
        )));
    }
    Ok(())
}

impl Detach {
    pub fn records(&self) -> Records {
        Records::new(&self.db)
    }

    /// The namespace of the container: the one the caller holds, else the
    /// one its record names.
    fn namespace(&self, id: &str, held: Option<Netns>) -> Option<Netns> {
        // (no record: a container no network was set up for)
        held.or_else(|| self.records().open(id, &[]))
    }

    /// The first half of the release: what a confined thread may not do.
    /// `held` is the namespace as the caller holds it (the monitor's own
    /// descriptor, the engine's held one); none: the recorded one is opened.
    pub fn begin(&self, a: &impl Access, id: &str, held: Option<Netns>) -> NetworkResult<Begun> {
        check_id(id)?;
        let mut begun = Begun {
            id: id.to_string(),
            result: Ok(()),
            pooled: false,
            aborted: None,
            rests: Vec::new(),
            ns: None,
        };
        // A setup that cannot be read is the result, and the namespace is
        // forgotten: the next release could not read it either.
        let spec = match read_spec(a, id) {
            Ok(Some(spec)) => spec,
            Ok(None) => return Ok(begun),
            Err(e @ (NetworkError::InvalidConfig(_) | NetworkError::Unreadable(_))) => {
                self.forget(id);
                begun.result = Err(e);
                return Ok(begun);
            }
            Err(e) => {
                begun.aborted = Some(e);
                return Ok(begun);
            }
        };
        let ns = self.namespace(id, held);
        let pin = ns.as_ref().map(Netns::path);
        // (the drivers that are processes of their own are told whatever
        // became of the namespace: a container of theirs alone has no
        // record of it)
        match remote_attachments(&self.drivers, id, &spec) {
            Ok(remote) => {
                for (driver, at) in remote {
                    match driver.begin_detach(pin.as_deref(), &at, NetnsFate::Released) {
                        Ok(rest) => begun.rests.push(rest),
                        Err(e) => begun.result = Err(e),
                    }
                }
            }
            Err(e) => begun.result = Err(e),
        }
        // (nothing recorded and no namespace: no setup, or released already)
        if ns.is_none() && !self.records().exists(id) {
            return Ok(begun);
        }
        let bridges = spec.mode == Some(NetworkDriver::Bridge);
        if bridges && spec.shareable {
            if let Some(pin) = &pin {
                match self.pool_return(a, id, pin) {
                    Ok(true) => {
                        self.forget(id);
                        begun.pooled = true;
                        return Ok(begun);
                    }
                    Ok(false) => {}
                    Err(e) => debug!("the namespace of {id} is not pooled: {e}"),
                }
            }
        }
        // (the namespace of a shareable one may be held by the containers
        // that joined it, as that of any container by one that runs with
        // `--network container:ID`)
        let fate = if spec.shareable || self.joined_by_live(a, id) {
            NetnsFate::Stays
        } else {
            NetnsFate::Released
        };
        // (an error of the database aborts: without what the database has
        // of the attachments nothing is undone yet, which the next release
        // does; one that cannot be read is the result, and the namespace
        // goes, with the container's end of its links)
        match attachments(a, &self.cfg, &self.drivers, id, &spec) {
            Ok(all) => {
                let (rests, result) = begin_detach_all(pin.as_deref(), &all, fate);
                begun.rests.extend(rests);
                begun.ns = ns;
                begun.result = begun.result.and(result);
            }
            Err(e @ NetworkError::InvalidConfig(_)) => {
                self.forget(id);
                begun.result = begun.result.and(Err(e));
            }
            Err(e) => begun.aborted = Some(e),
        }
        Ok(begun)
    }

    fn forget(&self, id: &str) {
        if let Err(e) = self.records().forget(id) {
            debug!("cannot forget the network namespace of {id}: {e}");
        }
    }

    /// The rest of the release.
    pub fn finish(&self, begun: Begun) -> NetworkResult<Detached> {
        let Begun {
            id,
            result,
            pooled,
            aborted,
            rests,
            // (open until the rests are done)
            ns: _ns,
        } = begun;
        if let Some(e) = aborted {
            return Err(e);
        }
        if pooled {
            return Ok(Detached { pooled: true });
        }
        // (one that failed keeps the record: the next release tries again
        // in the namespace it names)
        let result = result.and(finish_all(rests));
        match &result {
            Ok(()) => self.forget(&id),
            // (and says so: the GC of the CNI cache does not take it for
            // one a setup is making)
            Err(_) => {
                if let Err(e) = self.records().release_failed(&id) {
                    debug!("cannot record that the release of {id} failed: {e}");
                }
            }
        }
        result.map(|()| Detached { pooled: false })
    }

    /// Whether a container that is alive joins the network namespace of the
    /// container `id` (`--network container:ID`): the namespace outlives
    /// it, so its interfaces are deleted, not left to the kernel.  A store
    /// that cannot be read says yes: the interfaces are deleted then too.
    fn joined_by_live(&self, a: &impl Access, id: &str) -> bool {
        let owned = id.to_string();
        a.call(move |c| {
            let this = velarx_db::get_container(c, &owned)?;
            let name = this.name.unwrap_or_default();
            for dependent in velarx_db::container_dependents(c, &this.id, &name)? {
                let dependent = velarx_db::get_container(c, &dependent)?;
                let joins = serde_json::from_str::<JoinedNetwork>(&dependent.config)
                    .is_ok_and(|j| matches!(j.network_mode, NetworkMode::Container(_)));
                if joins && dependent.state.is_alive() {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .unwrap_or(true)
    }

    /// Both halves in a row (the engine's paths).
    pub fn release(
        &self,
        a: &impl Access,
        id: &str,
        held: Option<Netns>,
    ) -> NetworkResult<Detached> {
        let begun = self.begin(a, id, held)?;
        self.finish(begun)
    }
}

/// The part of a container's stored configuration that says whether it
/// joins the network of another container.
#[derive(Deserialize)]
struct JoinedNetwork {
    #[serde(default)]
    network_mode: NetworkMode,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::path::Path;

    pub fn detach(dir: &Path) -> Detach {
        let run = dir.join("networks");
        Detach {
            run: run.clone(),
            pool_dir: dir.join("netns-pool"),
            state_dir: dir.to_path_buf(),
            db: dir.join("db.sqlite"),
            drivers: Drivers {
                bridge: velarx_netkernel::bridge::BridgeOptions {
                    state_dir: run,
                    firewall: velarx_netkernel::firewall::Firewall {
                        table: "velarx".into(),
                    },
                    helper_exe: "velarx".into(),
                    netns: None,
                    rootless: None,
                },
                cni: velarx_netkernel::cni::CniConfig::default(),
                remote: [("p".to_string(), "/run/p.sock".into())].into(),
                supervisor: None,
            },
            cfg: velarx_config::Config::default().network.bridge,
        }
    }

    #[test]
    fn what_releases_a_network_travels_in_a_plan() {
        let dir = tempfile::tempdir().unwrap();
        let d = detach(dir.path());
        let back: Detach = serde_json::from_str(&serde_json::to_string(&d).unwrap()).unwrap();
        assert_eq!(back.run, d.run);
        assert_eq!(back.drivers.remote, d.drivers.remote);
        assert_eq!(back.cfg.default_bridge, d.cfg.default_bridge);
    }

    /// A release that failed keeps the record of the namespace, for the
    /// next one to try again; one that did not forgets it.
    #[test]
    fn a_failed_release_keeps_the_record() {
        let dir = tempfile::tempdir().unwrap();
        let d = detach(dir.path());
        let me = velarx_nsid::own(velarx_nsid::Kind::Net).unwrap();
        d.records().record("c1", &me).unwrap();
        let begun = |result| Begun {
            id: "c1".into(),
            result,
            pooled: false,
            aborted: None,
            rests: Vec::new(),
            ns: None,
        };
        let failed = Err(NetworkError::Netlink("no".into()));
        assert!(d.finish(begun(failed)).is_err());
        assert!(d.records().exists("c1"));
        assert!(d.records().release_failed_at("c1"));
        assert!(d.finish(begun(Ok(()))).is_ok());
        assert!(!d.records().exists("c1"));
        assert!(!d.records().release_failed_at("c1"));
    }

    #[test]
    fn an_id_is_checked_before_anything() {
        for bad in ["", ".x", "a/b", "a b"] {
            assert!(check_id(bad).is_err(), "{bad}");
        }
        assert!(check_id("abc-DEF_09").is_ok());
    }

    #[test]
    fn a_container_the_database_does_not_know_is_released_with_nothing_to_do() {
        let dir = tempfile::tempdir().unwrap();
        let d = detach(dir.path());
        let db = dir.path().join("db.sqlite");
        {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let database = velarx_db::Database::open(&db).await.unwrap();
                database.close().await.unwrap();
            });
        }
        let store = velarx_db::sync::Store::open(&db).unwrap();
        let done = d.release(&store, "c1", None).unwrap();
        assert!(!done.pooled);
    }

    /// The interfaces of a container are deleted, not left to the kernel,
    /// when a container that is alive has its network namespace.
    #[test]
    fn a_live_container_that_joins_the_network_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let d = detach(dir.path());
        let db = dir.path().join("db.sqlite");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            velarx_db::Database::open(&db)
                .await
                .unwrap()
                .close()
                .await
                .unwrap();
        });
        let store = velarx_db::sync::Store::open(&db).unwrap();
        store
            .call(|c| {
                c.execute_batch(
                    "INSERT INTO images (id, manifest_digest, config_digest, manifest, config, created_at) VALUES ('i','m','c','{}','{}','now');
                     INSERT INTO containers (id, name, image_id, config, state, created_at) VALUES
                       ('a', 'an', 'i', '{}', 'exited', 'now'),
                       ('b', 'bn', 'i', '{\"network_mode\":\"container:an\"}', 'running', 'now'),
                       ('c', 'cn', 'i', '{\"options\":{\"pid_ns\":\"container:a\"}}', 'running', 'now'),
                       ('e', 'en', 'i', '{\"network_mode\":\"container:a\"}', 'exited', 'now');
                     INSERT INTO container_deps (container_id, target) VALUES ('b','an'), ('c','a'), ('e','a');",
                )?;
                Ok(())
            })
            .unwrap();
        assert!(d.joined_by_live(&store, "a"));
        // (only a container that has ended joins it, or only its pid
        // namespace)
        store
            .call(|c| {
                c.execute_batch("UPDATE containers SET state = 'exited' WHERE id = 'b'")?;
                Ok(())
            })
            .unwrap();
        assert!(!d.joined_by_live(&store, "a"));
    }
}
