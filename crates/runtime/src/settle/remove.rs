// SPDX-License-Identifier: Apache-2.0
//! The removal of a container that goes with its exit (`--rm`): its files,
//! its anonymous volumes, then its row with the `remove` event.
//!
//! The files go first: a container whose files cannot be removed (the disk
//! says no) stays listed, and the next `rm` finishes it.  [`prepare`] does
//! what a confined thread may not (the unmounts); [`finish`] the rest.

use super::record::{event_details, row, write_event};
use super::{mounts, ImageRef, SettlePlan, SettleResult};
use crate::container::ContainerConfig;
use std::io;
use std::path::{Path, PathBuf};
use velarx_db::sync::Access;
use velarx_db::ContainerRecord;
use velarx_lock_core::store::{image_verdict, Image as ImageVerdict, Role as StoreRole};
use velarx_lock_core::volume::{verdict, volumes_mode, Role, Verdict};
use velarx_lock_core::Mode;
use velarx_types::{DbError, DbResult};
use velarx_wire::events::{container_event, image_events};
use velarx_wire::monitor::iface::{ImageChange, ImageName};

/// What [`prepare`] found.
pub enum Prepare {
    /// The row is gone already
    Gone,
    /// Other containers depend on this one (podman's removal fails then): it
    /// stays stopped
    Kept,
    /// It goes
    Go(Box<Prepared>),
}

/// What [`prepare`] decided.
pub struct Prepared {
    container: ContainerRecord,
    volumes: Vec<PathBuf>,
    /// The lock of the store, shared until the removal is done: a
    /// collection of the store waits for the removal of a container's root
    storage: StoreHeld,
}

/// The lock of the volumes, held by a removal; its release is noted as
/// `StoreHeld`'s is.
struct VolumesHeld {
    _held: velarx_storage::StorageLock,
}

impl Drop for VolumesHeld {
    fn drop(&mut self) {
        velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::Unlock(
            velarx_lock_core::volume::Lock::Volumes
        )));
    }
}

/// The lock of the store, held by a removal: the lock and its release are
/// noted for the replay of the steps through `velarx_lock_core` (a test with
/// the feature `trace`), for the program of the store by the guard of the
/// lock and for the one of the volumes here.
struct StoreHeld {
    _held: velarx_storage::StoreHeld,
}

impl StoreHeld {
    /// Wait for the lock of the store at `path`, in the mode `role` asks.
    fn take(path: &Path, role: StoreRole) -> io::Result<Self> {
        let held = velarx_storage::StoreHeld::blocking(path, role)?;
        velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::Lock(
            velarx_lock_core::volume::Lock::Storage,
            velarx_lock_core::store::store_mode(role)
        )));
        Ok(Self { _held: held })
    }
}

impl Drop for StoreHeld {
    fn drop(&mut self) {
        velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::Unlock(
            velarx_lock_core::volume::Lock::Storage
        )));
    }
}

impl Prepared {
    /// The data of the anonymous volumes that went with the container, to
    /// delete: their rows are gone.
    pub fn volumes(&self) -> &[PathBuf] {
        &self.volumes
    }
}

/// Whether a container other than `me` mounts the volume `name`
/// (`mountpoint`): a configuration that cannot be read may, so the volume
/// stays.
fn used_by_others(a: &impl Access, me: &str, name: &str, mountpoint: &str) -> DbResult<bool> {
    let containers = a.call(|c| velarx_db::list_containers(c, true))?;
    Ok(containers.into_iter().filter(|c| c.id != me).any(|c| {
        serde_json::from_str::<ContainerConfig>(&c.config).map_or(true, |cfg| {
            cfg.mounts.iter().any(|m| {
                m.volume.as_deref() == Some(name)
                    || m.source == mountpoint
                    || (m.mount_type.as_deref() == Some("volume") && m.source == name)
            })
        })
    }))
}

/// What a confined thread may not do: decide which volumes go and unmount
/// what the container left mounted (the bundle, the root file system, a
/// volume with options).  The caller holds the lock of the container's
/// start; the lock of the store is taken here, shared, and held by
/// [`Prepared`] until [`finish`].  The volumes that go are taken away under
/// the lock of the volumes, exclusive, as `volume rm` does: the check that
/// no other container uses them, the move of their directories to a
/// `.dead-` name and the delete of their rows are one hold, so a create
/// that names one finds it with its data or not at all.  [`finish`] deletes
/// the data.
pub fn prepare(a: &impl Access, plan: &SettlePlan, with_volumes: bool) -> SettleResult<Prepare> {
    let Some(container) = row(a, &plan.id)? else {
        return Ok(Prepare::Gone);
    };
    let id = plan.id.clone();
    // (the row says `removing` before a file goes, durably for a container
    // that stays; one that others need is kept)
    let stays = serde_json::from_str::<ContainerConfig>(&container.config)
        .map_or(true, |c| !c.throw_away());
    if !a.call(move |c| {
        let marked = velarx_db::mark_removing(c, &id)?;
        if marked && stays {
            velarx_db::sync_commits_of(c)?;
        }
        Ok(marked)
    })? {
        // (it stays: nobody finishes a removal that was not due)
        let id = plan.id.clone();
        a.call(move |c| velarx_db::clear_removal(c, &id))?;
        return Ok(Prepare::Kept);
    }
    let storage = StoreHeld::take(&plan.storage_lock, StoreRole::Use)?;
    let r = &plan.removal;
    if let Some(public) = r.public_rootfs.as_deref().filter(|p| p.exists()) {
        mounts::detach_mounts_below(public);
    }
    mounts::detach_mounts_below(&r.bundle);
    mounts::detach_mounts_below(&r.mon_dir);
    let volumes = match serde_json::from_str::<ContainerConfig>(&container.config) {
        Ok(config) if with_volumes && config.mounts.iter().any(|m| m.volume.is_some()) => {
            let mode = volumes_mode(Role::Take);
            let held = match mode {
                Mode::Shared => velarx_storage::StorageLock::shared_blocking(&r.volumes_lock)?,
                Mode::Exclusive => {
                    velarx_storage::StorageLock::exclusive_blocking(&r.volumes_lock)?
                }
            };
            velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::Lock(
                velarx_lock_core::volume::Lock::Volumes,
                mode
            )));
            let _volumes = VolumesHeld { _held: held };
            take_away(a, plan, &config)?
        }
        _ => Vec::new(),
    };
    Ok(Prepare::Go(Box::new(Prepared {
        container,
        volumes,
        storage,
    })))
}

/// The anonymous volumes of `config` that no other container uses and that
/// were made for it, taken away (the lock of the volumes is held exclusive,
/// once for all of them: the program of a removal goes on to the next name
/// with the lock it holds): each is unmounted, its directory moved away and
/// its row deleted.  Returns what is left to delete.
fn take_away(
    a: &impl Access,
    plan: &SettlePlan,
    config: &ContainerConfig,
) -> DbResult<Vec<PathBuf>> {
    let mut left = Vec::new();
    let mut asked = false;
    for name in config.mounts.iter().filter_map(|m| m.volume.as_deref()) {
        let owned = name.to_string();
        let found = match a.call(move |c| velarx_db::volumes::get(c, &owned)) {
            Ok(v) => v,
            Err(DbError::NotFound(_)) => continue,
            Err(e) => return Err(e),
        };
        if !found.anonymous() {
            continue;
        }
        let used = used_by_others(a, &plan.id, name, &found.mountpoint)?;
        if asked {
            velarx_lock_core::traced!(next_volume());
        }
        asked = true;
        velarx_lock_core::traced!(saw_volume(|s| {
            s.row = Some(true);
            s.users = Some(used);
        }));
        if !matches!(verdict(true, used), Verdict::Go) {
            continue;
        }
        let dir = plan.removal.volumes_dir.join(name);
        let own = (Path::new(&found.mountpoint) == dir.join("_data")).then_some(dir);
        let (name, mountpoint) = (name.to_string(), found.mountpoint);
        mounts::detach_mounts_below(Path::new(&mountpoint));
        let parent = plan.removal.volumes_dir.clone();
        let dir = own.clone();
        // (the anonymous volume of a container that stays is as durable as
        // it; one thrown away is not)
        let durable = !config.throw_away();
        let dead = a.call(move |c| {
            velarx_db::volumes::take_away(c, &name, dir.as_deref(), &parent, durable)
        })?;
        // (the two writes of `take_away` of the database are in this order)
        if dead.is_some() {
            velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::MoveAway));
        }
        velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::DeleteRow));
        // (a volume whose data is elsewhere has no directory to move: its
        // data is deleted where it is)
        left.push(match (own, dead) {
            (Some(_), dead) => dead,
            (None, _) => Some(PathBuf::from(mountpoint)),
        });
    }
    Ok(left.into_iter().flatten().collect())
}

/// Remove the directory `path` and what is below it; no error when it is not
/// there.
pub fn remove_tree(path: &Path) -> io::Result<()> {
    match velarx_base::tree::remove_dir_all_confined(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn remove_file(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The files of the container: its bundle (with the layer it wrote, which
/// the local drivers keep there), its volumes' data, its logs, its monitor
/// directory, its secrets, the files its configuration named, its lock
/// files.  All of it is tried; the first error is given back.  Also what
/// removes the files of a container no row names.
pub fn files(r: &super::RemovalPlan, volumes: &[PathBuf]) -> io::Result<()> {
    let first = files_but_locks(r, volumes).err();
    let locks = lock_files(r).err();
    first.or(locks).map_or(Ok(()), Err)
}

/// The lock files of the container.  They go after its row:
/// a process that takes the lock of its start meanwhile makes the file
/// again, and leaves it only while the row is there.
fn lock_files(r: &super::RemovalPlan) -> io::Result<()> {
    let mut first = None;
    for f in &r.lock_files {
        if let Err(e) = remove_file(f) {
            first.get_or_insert(e);
        }
    }
    first.map_or(Ok(()), Err)
}

/// [`files`] but the lock files.
fn files_but_locks(r: &super::RemovalPlan, volumes: &[PathBuf]) -> io::Result<()> {
    let mut first = None;
    let mut note = |res: io::Result<()>| {
        if let Err(e) = res {
            first.get_or_insert(e);
        }
    };
    note(remove_tree(&r.bundle));
    for v in volumes {
        note(remove_tree(v));
    }
    // (the data of every volume that went is the one step of the program)
    if !volumes.is_empty() {
        velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::DeleteTree));
    }
    if let Some(public) = r.public_rootfs.as_deref() {
        let _ = std::fs::remove_dir(public);
    }
    for dir in [&r.log_dir, &r.secrets_dir] {
        note(remove_tree(dir));
    }
    for f in r.named_files.iter().chain(r.api_record.iter()) {
        note(remove_file(f));
    }
    // (the monitor directory last: the monitor's own files are in it)
    note(remove_tree(&r.mon_dir));
    if first.is_none() {
        velarx_lock_core::traced!(did_store(velarx_lock_core::store::Op::RemoveDir));
    }
    first.map_or(Ok(()), Err)
}

/// What the removal came to.
#[derive(Debug)]
pub struct Removal {
    /// The row is gone
    pub removed: bool,
    /// The step that failed
    pub failure: Option<String>,
    /// `--rmi`: what went of the image
    pub image: Option<ImageChange>,
}

/// The removal after [`prepare`]: the files, then the volumes' rows and the
/// container's with its `remove` event, then its lock files.  A file that
/// cannot be removed keeps the container listed.
pub fn finish(
    a: &impl Access,
    plan: &SettlePlan,
    prepared: Prepared,
    code: Option<i32>,
) -> Removal {
    let Prepared {
        container,
        volumes,
        storage,
    } = prepared;
    if let Err(e) = files_but_locks(&plan.removal, &volumes) {
        tracing::warn!("Cannot remove the files of container {}: {e}", plan.id);
        // (reported once; it stays listed for the `rm` that finishes it, and
        // no command that opens the store tries it again)
        let id = plan.id.clone();
        if let Err(e) = a.call(move |c| velarx_db::clear_removal(c, &id)) {
            tracing::warn!("Cannot mark the removal of {} as given up: {e}", plan.id);
        }
        return Removal {
            removed: false,
            failure: Some(format!("the files of the container: {e}")),
            image: None,
        };
    }
    // (the image goes under the lock of the store EXCLUSIVE, as every other
    // removal of an image: a create or a pull holding it shared never sees
    // half of it.  The shared hold is let go first, one process asking for
    // both would wait for itself; the files are gone, and what the
    // transaction below reads is read again under the exclusive hold)
    let _storage = if plan.image.is_some() {
        drop(storage);
        match StoreHeld::take(&plan.storage_lock, StoreRole::Take) {
            Ok(held) => held,
            Err(e) => {
                return Removal {
                    removed: false,
                    failure: Some(format!("the lock of the store: {e}")),
                    image: None,
                }
            }
        }
    } else {
        storage
    };
    let (image, _) = event_details(&container);
    let mut event = container_event(
        &container.id,
        &container.name.clone().unwrap_or_default(),
        "remove",
    )
    .image(&image);
    if let Some(code) = code {
        event = event.attr("containerExitCode", code.to_string());
    }
    // (the image goes in the transaction of the row: a process that is
    // killed between the two would never remove it, no row says it is due)
    let (id, rmi, staging) = (plan.id.clone(), plan.image.clone(), plan.staging.clone());
    let deleted = a.call(move |c| {
        velarx_db::delete_container_then(c, &id, |c| {
            // (the row is deleted: the transaction goes on with the image)
            velarx_lock_core::traced!(did_store(velarx_lock_core::store::Op::DeleteRow));
            rmi.as_ref()
                .and_then(|i| remove_image(c, &id, i, staging.as_deref()))
        })
    });
    if matches!(deleted, Ok(_) | Err(DbError::NotFound(_))) {
        if let Err(e) = lock_files(&plan.removal) {
            tracing::warn!("Cannot remove the lock files of container {}: {e}", plan.id);
        }
    }
    match deleted {
        Ok(image) => {
            write_event(&plan.events, &event);
            for event in image.iter().flat_map(image_events) {
                write_event(&plan.events, &event);
            }
            Removal {
                removed: true,
                failure: None,
                image,
            }
        }
        // (another process that followed it may have removed it: the rest
        // is then that one's)
        Err(DbError::NotFound(_)) => Removal {
            removed: true,
            failure: None,
            image: None,
        },
        Err(e) => Removal {
            removed: false,
            failure: Some(format!("the row of the container: {e}")),
            image: None,
        },
    }
}

/// `--rmi`, once the container's row is gone (in the same transaction): the
/// name the container was made with is untagged when the image has other
/// names, else the image goes, unless another container uses it (podman's
/// `rmi NAME`).  Its layers are released by the next collection
/// (`gc_pending`).  What went is told as events by the caller, once the
/// transaction is committed.  A failure is logged and leaves the image: the
/// container's removal stands.
fn remove_image(
    conn: &mut rusqlite::Connection,
    container: &str,
    image: &ImageRef,
    staging: Option<&std::path::Path>,
) -> Option<ImageChange> {
    let warn = |why: &dyn std::fmt::Display| {
        tracing::warn!("The image of the container {container} is not removed: {why}");
        None::<ImageChange>
    };
    let tags = match velarx_db::image_tags(conn, &image.id) {
        Ok(tags) => tags,
        Err(e) => return warn(&e),
    };
    // (the name the container was made with must still be one of the
    // image's: a name that moved to another image is that one's)
    if let Some((repository, tag)) = &image.name {
        if !tags
            .iter()
            .any(|t| t.repository == *repository && t.tag == *tag)
        {
            return None;
        }
    }
    // (the image is there: the tags above are its)
    match velarx_db::containers_using_image(conn, &image.id) {
        Ok(users) => {
            // (the pins of the builds that run, under the lock of the store
            // held exclusive: a build pins under it held shared)
            let pinned = match staging.map(velarx_storage::holds::pinned).transpose() {
                Ok(p) => p.is_some_and(|p| p.images.contains(&image.id)),
                Err(e) => return warn(&format!("the holds of the builds: {e}")),
            };
            velarx_lock_core::traced!(saw_store(|s| {
                s.image = Some(true);
                s.rows = Some(!users.is_empty());
                s.image_pinned = Some(pinned);
            }));
            // (podman's words when another container uses it)
            match image_verdict(true, !users.is_empty(), pinned, false) {
                ImageVerdict::Go => {}
                ImageVerdict::InUse => return warn(&"image is in use by a container"),
                ImageVerdict::Pinned => return warn(&"image is in use by a build in progress"),
                // (it was looked at above: not reached, and said as it is)
                ImageVerdict::Absent => return warn(&"the image is not there"),
            }
        }
        Err(e) => return warn(&e),
    }
    let only_the_name = image.name.is_some() && tags.len() > 1;
    let names: Vec<ImageName> = if only_the_name {
        image
            .name
            .iter()
            .map(|(repository, tag)| ImageName {
                repository: repository.clone(),
                tag: tag.clone(),
            })
            .collect()
    } else {
        tags.iter()
            .map(|t| ImageName {
                repository: t.repository.clone(),
                tag: t.tag.clone(),
            })
            .collect()
    };
    // (its own savepoint: what fails here leaves the container's removal)
    let done = (|| -> Result<(), String> {
        let sql =
            |c: &mut rusqlite::Connection, s: &str| c.execute_batch(s).map_err(|e| e.to_string());
        sql(conn, "SAVEPOINT rmi")?;
        let written = if let (true, Some((repository, tag))) = (only_the_name, image.name.as_ref())
        {
            velarx_db::delete_image_tag(conn, repository, tag).map_err(|e| e.to_string())
        } else {
            // (the collection is asked for first: an image whose row went
            // with its layers left would otherwise wait for the next prune;
            // a collection that finds the image still there releases
            // nothing)
            velarx_db::set_gc_pending(conn, true)
                .and_then(|()| velarx_db::delete_image_rows(conn, &image.id))
                .inspect(|()| {
                    velarx_lock_core::traced!(did_store(velarx_lock_core::store::Op::DeleteImage));
                })
                .map_err(|e| e.to_string())
        };
        match written {
            Ok(()) => sql(conn, "RELEASE rmi"),
            Err(e) => {
                sql(conn, "ROLLBACK TO rmi")?;
                sql(conn, "RELEASE rmi")?;
                Err(e)
            }
        }
    })();
    if let Err(e) = done {
        return warn(&e);
    }
    Some(ImageChange {
        id: image.event_id.clone(),
        names,
        removed: !only_the_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settle::RemovalPlan;
    use velarx_db::sync::Store;
    use velarx_db::{Database, RecordState};
    use velarx_wire::events::log::EventLog;

    const CONFIG: &str = r#"{"image":"localhost/i:1"}"#;

    struct Fixture {
        dir: tempfile::TempDir,
        plan: SettlePlan,
        store: Store,
    }

    /// A store with the image `img` (named `localhost/i:1`) and the
    /// stopped container `c1` whose exit was recorded with its removal
    /// due, and the plan with its files in a directory of their own.
    fn fixture(image: bool) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let d = Database::open(&db).await.unwrap();
            d.conn()
                .call(|c| {
                    c.execute_batch(
                        "INSERT INTO images (id, manifest_digest, config_digest, manifest, config, created_at)
                           VALUES ('img','m','c','{}','{}','now');
                         INSERT INTO image_tags (repository, tag, image_id) VALUES ('localhost/i','1','img');",
                    )?;
                    Ok(())
                })
                .await
                .unwrap();
            d.insert_container(&velarx_db::ContainerRecord { id: "c1".into(), name: Some("c1".into()), image_id: "img".into(), config: CONFIG.into(), state: RecordState::Running, pid: Some(3), created_at: "now".into(), ..Default::default() })
            .await
            .unwrap();
            d.record_container_exit_announcing("c1", "t".into(), 7, None, true, Box::new(|| {}))
                .await
                .unwrap();
            assert_eq!(d.removals_pending().await.unwrap(), ["c1"]);
        });
        drop(rt);
        let bundle = dir.path().join("bundle");
        let mon_dir = dir.path().join("mon");
        for d in [&bundle, &mon_dir] {
            std::fs::create_dir_all(d.join("sub")).unwrap();
            std::fs::write(d.join("sub/file"), b"x").unwrap();
        }
        let plan = SettlePlan {
            id: "c1".into(),
            db: db.clone(),
            start_lock: dir.path().join("c1.lock"),
            storage_lock: dir.path().join("storage.lock"),
            staging: None,
            events: EventLog::File {
                path: dir.path().join("events"),
                max_size: 0,
            },
            network: crate::settle::tests::detach(dir.path()),
            removal: RemovalPlan {
                bundle,
                mon_dir,
                log_dir: dir.path().join("log"),
                secrets_dir: dir.path().join("secrets"),
                public_rootfs: None,
                named_files: Vec::new(),
                api_record: None,
                volumes_dir: dir.path().join("volumes"),
                volumes_lock: dir.path().join("volumes.lock"),
                lock_files: Vec::new(),
            },
            image: image.then(|| ImageRef {
                id: "img".into(),
                event_id: "c".into(),
                name: Some(("localhost/i".into(), "1".into())),
            }),
            pod: None,
            cgroup: None,
            hosts: None,
            cputune: None,
        };
        let store = Store::open(&db).unwrap();
        Fixture { dir, plan, store }
    }

    fn rows(f: &Fixture, sql: &'static str) -> i64 {
        f.store
            .call(move |c| Ok(c.query_row(sql, [], |r| r.get(0))?))
            .unwrap()
    }

    fn go(f: &Fixture) -> Prepared {
        match prepare(&f.store, &f.plan, true).unwrap() {
            Prepare::Go(p) => *p,
            _ => panic!("the container goes"),
        }
    }

    /// The row, the image and the mark go in one transaction, and the files
    /// before: a removal that is done again after a kill finds nothing left
    /// of the files and finishes the rest.
    #[test]
    fn a_removal_done_again_finishes_what_was_left() {
        let f = fixture(true);
        // (killed in the middle of the files: some are gone)
        std::fs::remove_dir_all(&f.plan.removal.bundle).unwrap();
        let removal = finish(&f.store, &f.plan, go(&f), Some(7));
        assert!(removal.removed, "{:?}", removal.failure);
        assert!(removal.image.as_ref().is_some_and(|i| i.removed));
        assert_eq!(rows(&f, "SELECT count(*) FROM containers"), 0);
        assert_eq!(rows(&f, "SELECT count(*) FROM images"), 0);
        assert!(!f.plan.removal.mon_dir.exists());
        // (the layers of the image are released by the next collection)
        assert_eq!(
            rows(
                &f,
                "SELECT count(*) FROM store_settings WHERE key = 'gc_pending'"
            ),
            1
        );
        let events = std::fs::read_to_string(f.dir.path().join("events")).unwrap();
        assert!(events.contains("remove"), "{events}");
        // (another process that finished it first: not an error)
        let again = prepare(&f.store, &f.plan, true).unwrap();
        assert!(matches!(again, Prepare::Gone));
    }

    /// A name of an image with other names is untagged, the image stays, and
    /// an image another container uses stays with its container's removal
    /// done.
    #[test]
    fn the_image_goes_with_the_row_or_stays_with_it() {
        let f = fixture(true);
        f.store
            .call(|c| {
                c.execute_batch(
                    "INSERT INTO image_tags (repository, tag, image_id) VALUES ('localhost/i','2','img');",
                )?;
                Ok(())
            })
            .unwrap();
        let removal = finish(&f.store, &f.plan, go(&f), None);
        assert!(removal.removed);
        assert!(removal.image.is_some_and(|i| !i.removed));
        assert_eq!(rows(&f, "SELECT count(*) FROM images"), 1);
        assert_eq!(rows(&f, "SELECT count(*) FROM image_tags"), 1);

        let f = fixture(true);
        f.store
            .call(|c| {
                c.execute_batch(
                    "INSERT INTO containers (id, image_id, config, created_at) VALUES ('c2','img','{}','now');",
                )?;
                Ok(())
            })
            .unwrap();
        let removal = finish(&f.store, &f.plan, go(&f), None);
        assert!(removal.removed && removal.image.is_none());
        assert_eq!(rows(&f, "SELECT count(*) FROM images"), 1);
        assert_eq!(rows(&f, "SELECT count(*) FROM containers"), 1);
    }

    /// `--rmi` takes the store exclusive for the image: a create or a pull that
    /// holds it shared is done before the image goes.
    #[test]
    fn the_image_goes_only_when_no_one_holds_the_store() {
        let f = fixture(true);
        let held = velarx_storage::StorageLock::shared_blocking(&f.plan.storage_lock).unwrap();
        let prepared = go(&f);
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            let t = s.spawn(|| {
                let store = Store::open(&f.plan.db).unwrap();
                let r = finish(&store, &f.plan, prepared, None);
                done.store(true, std::sync::atomic::Ordering::SeqCst);
                r
            });
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(!done.load(std::sync::atomic::Ordering::SeqCst));
            assert_eq!(rows(&f, "SELECT count(*) FROM images"), 1);
            drop(held);
            let removal = t.join().unwrap();
            assert!(removal.image.is_some_and(|i| i.removed));
        });
        assert_eq!(rows(&f, "SELECT count(*) FROM images"), 0);
    }

    /// A container others depend on stays, and nobody tries its removal
    /// again: the mark is cleared.
    #[test]
    fn a_container_that_stays_is_not_a_removal_to_finish() {
        let f = fixture(false);
        f.store
            .call(|c| {
                c.execute_batch(
                    "INSERT INTO containers (id, name, image_id, config, created_at) VALUES ('c2','c2','img','{}','now');
                     INSERT INTO container_deps (container_id, target_id) VALUES ('c2','c1');",
                )?;
                Ok(())
            })
            .unwrap();
        assert!(matches!(
            prepare(&f.store, &f.plan, true).unwrap(),
            Prepare::Kept
        ));
        assert_eq!(
            rows(&f, "SELECT count(*) FROM containers WHERE removing = 1"),
            0
        );
        assert!(f.plan.removal.bundle.exists());
    }

    /// Files that cannot be removed keep the container listed, and the mark
    /// is cleared: the failure was reported, `rm` finishes it.
    #[test]
    fn a_failed_removal_is_not_tried_again_by_every_start() {
        let mut f = fixture(false);
        // (a directory is not a file `remove_file` can remove)
        let stuck = f.dir.path().join("stuck");
        std::fs::create_dir(&stuck).unwrap();
        f.plan.removal.named_files = vec![stuck];
        let removal = finish(&f.store, &f.plan, go(&f), Some(7));
        assert!(!removal.removed && removal.failure.is_some());
        assert_eq!(rows(&f, "SELECT count(*) FROM containers"), 1);
        assert_eq!(
            rows(&f, "SELECT count(*) FROM containers WHERE removing = 1"),
            0
        );
    }

    /// The anonymous volume of the container, as the row and the directory
    /// the volume service made.
    fn anonymous_volume(f: &Fixture) {
        anonymous_volumes(f, &["anon"]);
    }

    /// The anonymous volumes `names` of the container, each as the row and
    /// the directory the volume service made.
    fn anonymous_volumes(f: &Fixture, names: &[&str]) {
        let dir = &f.plan.removal.volumes_dir;
        let config = ContainerConfig {
            id: "c1".into(),
            mounts: names
                .iter()
                .map(|name| crate::container::MountConfig {
                    source: dir.join(name).join("_data").display().to_string(),
                    target: format!("/{name}"),
                    volume: Some(name.to_string()),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        for name in names {
            let data = dir.join(name).join("_data");
            std::fs::create_dir_all(&data).unwrap();
            std::fs::write(data.join("file"), b"x").unwrap();
            let (name, mountpoint) = (name.to_string(), data.display().to_string());
            f.store
                .call(move |c| {
                    c.execute(
                        r#"INSERT INTO volumes (name, driver, mountpoint, labels, options, created_at, scope, state)
                             VALUES (?1, '"local"', ?2, '{}', '{}', 't', 'local', '{"anonymous":true}')"#,
                        [name, mountpoint],
                    )?;
                    Ok(())
                })
                .unwrap();
        }
        f.store
            .call(move |c| {
                c.execute(
                    "UPDATE containers SET config = ?1",
                    [serde_json::to_string(&config).unwrap()],
                )?;
                Ok(())
            })
            .unwrap();
    }

    fn dead_dirs(f: &Fixture) -> Vec<PathBuf> {
        std::fs::read_dir(&f.plan.removal.volumes_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(velarx_db::volumes::DEAD)
            })
            .collect()
    }

    /// The volumes that go with the container are taken away under the lock
    /// of the volumes, exclusive, and the lock is free before their data is
    /// deleted: a create does not wait for a tree to go.
    #[test]
    fn the_volumes_lock_is_held_while_anonymous_volumes_are_taken_away() {
        let f = fixture(false);
        anonymous_volume(&f);
        let lock = &f.plan.removal.volumes_lock;
        let prepared = go(&f);
        assert_eq!(prepared.volumes().len(), 1);
        assert!(velarx_storage::StorageLock::try_exclusive(lock)
            .unwrap()
            .is_some());
        // (the name and the row are gone, the data waits to be deleted)
        assert_eq!(rows(&f, "SELECT count(*) FROM volumes"), 0);
        assert!(!f.plan.removal.volumes_dir.join("anon").exists());
        assert_eq!(dead_dirs(&f).len(), 1);
        assert!(finish(&f.store, &f.plan, prepared, None).removed);
        assert!(dead_dirs(&f).is_empty());
    }

    /// The steps of the removal of a container with an anonymous volume are,
    /// in the order they are taken, a run of the program of a settle of
    /// `velarx-lock-core` (the one the Lean proofs are about): the record of
    /// the steps is replayed through `step`.  The `--rmi` removal, which lets
    /// the shared store go and takes it exclusive, is not that program.
    #[test]
    fn the_steps_of_a_settle_are_those_of_the_program() {
        use velarx_lock_core::trace::{replay, start_record, take_record, Volume};
        use velarx_lock_core::volume::Pc;
        let f = fixture(false);
        anonymous_volume(&f);
        start_record();
        let prepared = go(&f);
        assert!(finish(&f.store, &f.plan, prepared, None).removed);
        let record = take_record();
        assert_eq!(
            replay::<Volume>(Pc::SettleStart, &record).unwrap().pc,
            Pc::Done,
            "{record:?}"
        );
    }

    /// The `--rmi` of a settle is two programs one after the other, and the
    /// record of its steps is replayed as that: the settle (the store shared
    /// until its files are gone, and let go), then an actor that takes the
    /// store exclusive and holds nothing else (`GcStart`, the program of a
    /// collection: the image rows are removed under it).  What the model does
    /// not have is the one actor that is both, the two holds of the store
    /// being apart in time (and that the image goes only when the
    /// transaction of the container's row says so: not a step of it).
    #[test]
    fn the_rmi_of_a_settle_is_a_settle_and_then_a_collection_of_the_store() {
        use velarx_lock_core::trace::{replay, start_record, take_record, Entry, Line, Volume};
        use velarx_lock_core::volume::{Lock, Op, Pc};
        let f = fixture(true);
        anonymous_volume(&f);
        start_record();
        let prepared = go(&f);
        assert!(finish(&f.store, &f.plan, prepared, None).removed);
        let record = take_record();
        let exclusive = record
            .iter()
            .position(|e| {
                matches!(
                    e,
                    Entry::Volume(Line::Did(Op::Lock(Lock::Storage, Mode::Exclusive)))
                )
            })
            .expect("the image goes under the exclusive lock of the store");
        let (settle, collection) = record.split_at(exclusive);
        assert_eq!(
            replay::<Volume>(Pc::SettleStart, settle).unwrap().pc,
            Pc::Done,
            "{settle:?}"
        );
        assert_eq!(
            replay::<Volume>(Pc::GcStart, collection).unwrap().pc,
            Pc::Done,
            "{collection:?}"
        );
    }

    /// A container with three anonymous volumes, one of them used by another
    /// container: the lock of the volumes is taken once, held from the check
    /// of the first volume to the delete of the row of the last, and the
    /// record goes on from one name to the next (`Next`), as the program of a
    /// settle does; the volume another container uses stays.
    #[test]
    fn a_settle_of_several_volumes_holds_one_lock_for_every_name() {
        use velarx_lock_core::trace::{replay, start_record, take_record, Entry, Line, Volume};
        use velarx_lock_core::volume::{Op, Pc};
        let f = fixture(false);
        anonymous_volumes(&f, &["a1", "a2", "a3"]);
        let other = ContainerConfig {
            id: "c2".into(),
            mounts: vec![crate::container::MountConfig {
                source: "x".into(),
                target: "/d".into(),
                volume: Some("a2".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let other = serde_json::to_string(&other).unwrap();
        f.store
            .call(move |c| {
                c.execute(
                    "INSERT INTO containers (id, image_id, config, created_at) VALUES ('c2','img',?1,'now')",
                    [other],
                )?;
                Ok(())
            })
            .unwrap();
        start_record();
        let prepared = go(&f);
        assert_eq!(prepared.volumes().len(), 2);
        assert!(finish(&f.store, &f.plan, prepared, None).removed);
        let record = take_record();
        assert_eq!(
            replay::<Volume>(Pc::SettleStart, &record).unwrap().pc,
            Pc::Done,
            "{record:?}"
        );
        let nexts = record
            .iter()
            .filter(|e| matches!(e, Entry::Volume(Line::Next)))
            .count();
        assert_eq!(nexts, 2, "{record:?}");
        let moves = record
            .iter()
            .filter(|e| **e == Entry::Volume(Line::Did(Op::MoveAway)))
            .count();
        assert_eq!(moves, 2);
        assert_eq!(rows(&f, "SELECT count(*) FROM volumes"), 1);
    }

    /// The removal of a container, with its files, its row and with `--rmi`
    /// its image, is the program of a settle of the store lock: the store
    /// shared (taken by the guard) while the files go and the row is
    /// deleted; with `--rmi` it is let go and taken exclusive for the row
    /// and the image, which `image_verdict` decides on the containers that
    /// use it.  (An `--rmi` that only untags an image that has other names
    /// is no step of the program.)
    #[test]
    fn the_settle_follows_the_program_of_the_store_lock() {
        use velarx_lock_core::store::Pc;
        use velarx_lock_core::trace::{replay, start_record, take_record, Store};
        for (rmi, start) in [
            (false, Pc::SettleStart(false)),
            (true, Pc::SettleStart(true)),
        ] {
            let f = fixture(rmi);
            start_record();
            let prepared = go(&f);
            let removal = finish(&f.store, &f.plan, prepared, None);
            let record = take_record();
            assert!(removal.removed);
            assert_eq!(removal.image.is_some(), rmi);
            assert_eq!(
                replay::<Store>(start, &record).unwrap().pc,
                Pc::Done,
                "{record:?}"
            );
        }
    }

    /// A create that names the volume (`--volumes-from`) holds the lock
    /// shared from the volume to the row of its container: the check of the
    /// users waits for it and finds the container, and the volume stays
    /// with its data.
    #[test]
    fn a_create_using_the_volume_while_the_container_settles_keeps_it() {
        let f = fixture(false);
        anonymous_volume(&f);
        let lock = f.plan.removal.volumes_lock.clone();
        let creating = velarx_storage::StorageLock::shared_blocking(&lock).unwrap();
        let prepared = std::thread::scope(|s| {
            let preparing = s.spawn(|| {
                let store = Store::open(&f.plan.db).unwrap();
                match prepare(&store, &f.plan, true).unwrap() {
                    Prepare::Go(p) => *p,
                    _ => panic!("the container goes"),
                }
            });
            assert!(
                velarx_base::testing::wait_lock_waiter(&lock, std::time::Duration::from_secs(20)),
                "prepare does not wait for the creates in flight"
            );
            assert!(!preparing.is_finished());
            // (the row of the container that names the volume)
            f.store
                .call(|c| {
                    c.execute(
                        "INSERT INTO containers (id, image_id, config, created_at) VALUES ('c2','img','{\"mounts\":[{\"source\":\"x\",\"target\":\"/d\",\"volume\":\"anon\"}]}','now')",
                        [],
                    )?;
                    Ok(())
                })
                .unwrap();
            drop(creating);
            preparing.join().unwrap()
        });
        assert!(prepared.volumes().is_empty());
        assert_eq!(rows(&f, "SELECT count(*) FROM volumes"), 1);
        assert!(f.plan.removal.volumes_dir.join("anon/_data/file").exists());
        assert!(finish(&f.store, &f.plan, prepared, None).removed);
        assert!(f.plan.removal.volumes_dir.join("anon/_data/file").exists());
    }
}
