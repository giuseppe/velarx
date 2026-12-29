// SPDX-License-Identifier: Apache-2.0
//! The service of named volumes: create, remove, rename, mount.

use super::{
    local_volume_mount, local_volume_owner, valid_volume_name, MountSpec, MountType, Volume,
    VolumeDriver, VolumeError, VolumeMeta, VolumeMount, VolumeResult, VolumeState, VOLUME_DATA,
    VOLUME_META,
};
use crate::container::MountConfig;
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};
use velarx_db::Database;
use velarx_lock_core::volume::{
    ensure, rename_verdict, verdict, volumes_mode, Ensure, Rename, Role, Verdict,
};
use velarx_lock_core::Mode;

/// Whether `path` is a mount point of this process.  A path that is not
/// there is not one; any other failure of the lookup is an error, for the
/// caller to refuse what it was about to do (never "not mounted").
pub fn is_mount_point(path: &Path) -> io::Result<bool> {
    match velarx_sys::statmount::is_mount_point(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        r => r,
    }
}

/// Volume service for managing named volumes
pub struct VolumeService {
    pub(in crate::services) db: Database,
    pub(in crate::services) volumes_dir: PathBuf,
    /// `<root>/volumes.lock`: held shared by whoever changes a volume
    /// directory or a row and by a container create while it names
    /// volumes, exclusive by `rename` and by the check, after the lock of
    /// the store when both are taken
    lock: PathBuf,
}

/// What to create.
#[derive(Debug, Default, Clone)]
pub struct CreateVolume {
    pub name: Option<String>,
    pub labels: HashMap<String, String>,
    pub options: HashMap<String, String>,
    /// For a container: removed with it
    pub anonymous: bool,
    /// The container whose create makes it
    pub container: Option<String>,
}

/// What there is of a volume name: see [`VolumeService::look`].
pub(crate) enum Look {
    Whole(Box<Volume>),
    Missing,
    Half,
}

/// The refusal of a volume name that has a row or a directory but not both.
fn half(name: &str) -> VolumeError {
    VolumeError::Parse(format!(
        "volume {name} is half there (a row or a directory is missing): \
         `system check` completes it"
    ))
}

/// Label the directory of a volume for every container: the file type at the
/// level s0.
fn label_for_all(dir: &Path) -> VolumeResult<()> {
    use crate::container::selinux;
    if selinux::enabled() {
        let c = selinux::Contexts::host();
        let label = format!("{}:{}:{}:s0", c.file_user, c.file_role, c.file_type);
        selinux::relabel_path(dir, &label, &[])?;
    }
    Ok(())
}

/// Move the directory `from` to `to`, which must not be there.
fn move_into_place(from: &Path, to: &Path, name: &str) -> VolumeResult<()> {
    velarx_sys::unnamed::rename_noreplace_path(from, to).map_err(|e| match e.raw_os_error() {
        Some(libc::EEXIST | libc::ENOTEMPTY) => VolumeError::AlreadyExists(name.to_string()),
        _ => e.into(),
    })
}

/// The lock of the volumes, held: its release is noted for the replay of the
/// steps through `velarx_lock_core` (a test with the feature `trace`).
pub(crate) struct VolumesLock {
    _held: velarx_storage::StorageLock,
}

impl Drop for VolumesLock {
    fn drop(&mut self) {
        velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::Unlock(
            velarx_lock_core::volume::Lock::Volumes
        )));
    }
}

/// The lock of the volumes, held by a rename: its take and its release are
/// noted for the replay of the steps of the program of `velarx_lock_core::rename`.
struct RenameHeld {
    _held: VolumesLock,
}

impl RenameHeld {
    fn take(held: VolumesLock) -> Self {
        velarx_lock_core::traced!(did_rename(velarx_lock_core::rename::Op::Lock(
            volumes_mode(Role::Take)
        )));
        Self { _held: held }
    }
}

impl Drop for RenameHeld {
    fn drop(&mut self) {
        velarx_lock_core::traced!(did_rename(velarx_lock_core::rename::Op::Unlock));
    }
}

/// Remove the directory of a volume nothing was put into: `volume.json`,
/// the empty `_data`, itself.  Never a tree.
fn discard(dir: &Path) {
    let _ = fs::remove_file(dir.join(VOLUME_META));
    let _ = fs::remove_dir(dir.join(VOLUME_DATA));
    let _ = fs::remove_dir(dir);
}

fn random_name() -> String {
    format!(
        "{}{}",
        velarx_base::random::token(),
        velarx_base::random::token()
    )
}

/// The name of the anonymous volume of `target` that the create of
/// `container` makes: the same one each time the container is made again
/// with its id, as a preview that NRI plugins see and the creation after
/// their answers do (the mount source is in the spec they are shown).
fn anonymous_name(container: &str, target: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(container.as_bytes());
    hash.update([0]);
    hash.update(target.as_bytes());
    hex::encode(hash.finalize())
}

impl VolumeService {
    /// The directory of the volumes the service made.
    pub fn volumes_dir(&self) -> &Path {
        &self.volumes_dir
    }

    /// The data directories of the volumes the engine has, to tell a place
    /// inside a volume (`velarx_base::volroot::locate`).
    pub async fn volume_roots(&self) -> VolumeResult<Vec<PathBuf>> {
        Ok(self
            .list()
            .await?
            .into_iter()
            .map(|v| v.mountpoint)
            .collect())
    }

    pub fn new(db: Database, volumes_dir: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&volumes_dir).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "cannot create the volumes directory {}: {e}",
                    volumes_dir.display()
                ),
            )
        })?;

        let lock = volumes_dir
            .parent()
            .unwrap_or(&volumes_dir)
            .join("volumes.lock");
        Ok(Self {
            db,
            volumes_dir,
            lock,
        })
    }

    /// The lock file of the volumes.
    pub fn lock_path(&self) -> &Path {
        &self.lock
    }

    /// The anonymous volume `name` of a create of `container` that an earlier
    /// create of the same id left (a rollback that could not remove it), when
    /// nothing is in it and no container uses it: the create goes on with it,
    /// and removes it again if it fails.  (Creates run one at a time, and the
    /// name is that of the id, so one that is used is a container's.)
    async fn left_over(&self, name: Option<&str>) -> Option<Volume> {
        let v = self.get(name?).await.ok()?;
        let empty = fs::read_dir(&v.mountpoint).is_ok_and(|mut d| d.next().is_none());
        let unused = self.users(&v.name).await.is_ok_and(|u| u.is_empty());
        (v.state.anonymous && empty && unused).then_some(v)
    }

    /// Hold the lock shared: a change of a volume is not seen half done.
    /// (`remove` and `prune` hold it exclusive for the check that nothing
    /// uses the volume and the move of its directory away, not for the
    /// deletion of its data, which no create waits for)
    pub(crate) async fn changing(&self) -> VolumeResult<VolumesLock> {
        self.volumes_lock(Role::Make).await
    }

    /// The lock of the volumes, in the mode `volumes_mode` gives the operation.
    pub(in crate::services) async fn volumes_lock(&self, role: Role) -> VolumeResult<VolumesLock> {
        let mode = volumes_mode(role);
        let lock = match mode {
            Mode::Shared => velarx_storage::StorageLock::shared(&self.lock).await?,
            Mode::Exclusive => velarx_storage::StorageLock::exclusive(&self.lock).await?,
        };
        velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::Lock(
            velarx_lock_core::volume::Lock::Volumes,
            mode
        )));
        Ok(VolumesLock { _held: lock })
    }

    /// What there is of the volume `name`, asked with the lock of the volumes
    /// held and decided by `velarx_lock_core::volume::ensure`: the volume
    /// (its row and its directory), nothing, or half of one (a row with no
    /// directory, or a directory no row names: a create or a removal is
    /// between its two writes, or a death left it; it is not taken, and the
    /// check of the volumes completes it).
    pub(crate) async fn look(&self, name: &str) -> VolumeResult<Look> {
        let row = match self.get(name).await {
            Ok(v) => Some(v),
            Err(VolumeError::NotFound(_)) => None,
            Err(e) => return Err(e),
        };
        let dir = self.volumes_dir.join(name).exists();
        velarx_lock_core::traced!(saw_volume(|s| {
            s.row = Some(row.is_some());
            s.dir = Some(dir);
        }));
        Ok(match (ensure(row.is_some(), dir), row) {
            (Ensure::Use, Some(volume)) => Look::Whole(Box::new(volume)),
            (Ensure::Make, _) => Look::Missing,
            _ => Look::Half,
        })
    }

    /// The volume `name` as [`Self::look`] finds it: whole, or an error
    /// (not found, or half of one).
    pub(crate) async fn whole(&self, name: &str) -> VolumeResult<Volume> {
        match self.look(name).await? {
            Look::Whole(volume) => Ok(*volume),
            Look::Missing => Err(VolumeError::NotFound(name.to_string())),
            Look::Half => Err(half(name)),
        }
    }

    /// Create a new named volume
    pub async fn create(
        &self,
        name: &str,
        driver: VolumeDriver,
        labels: HashMap<String, String>,
        options: HashMap<String, String>,
    ) -> VolumeResult<Volume> {
        if driver != VolumeDriver::Local {
            return Err(VolumeError::Parse(
                "only the local volume driver is supported".into(),
            ));
        }
        self.create_with(CreateVolume {
            name: Some(name.to_string()),
            labels,
            options,
            anonymous: false,
            container: None,
        })
        .await
    }

    pub async fn create_with(&self, c: CreateVolume) -> VolumeResult<Volume> {
        // (podman's: a volume nobody gave a name is anonymous)
        let (name, anonymous) = match c.name {
            Some(n) => (n, c.anonymous),
            None => (random_name(), true),
        };
        if !valid_volume_name(&name) {
            return Err(VolumeError::InvalidName(name));
        }
        let _lock = self.changing().await?;
        if let Some(m) = local_volume_mount(&c.options)? {
            // podman checks that what a bind volume binds is there
            if m.fstype == "bind" {
                if let Err(e) = rustix::fs::access(m.device.as_str(), rustix::fs::Access::EXISTS) {
                    let why = if e == rustix::io::Errno::NOENT {
                        "no such file or directory".to_string()
                    } else {
                        e.to_string()
                    };
                    return Err(VolumeError::InvalidOption(format!(
                        "invalid volume option device for driver 'local': faccessat {}: {why}",
                        m.device
                    )));
                }
            }
        }

        // (a name that has a row or a directory is not made again: a row
        // with no directory, or a directory with no row, is half of a
        // volume and is left to the check, not replaced)
        if !matches!(self.look(&name).await?, Look::Missing) {
            return Err(VolumeError::AlreadyExists(name));
        }

        let (uid, gid) = (
            local_volume_owner(&c.options, "uid"),
            local_volume_owner(&c.options, "gid"),
        );

        // The data of the volume is in `_data` of its directory, as
        // podman's; the directory is the daemon's only.  The volume is
        // built under a name no volume has and moves into place whole, so
        // a directory is a volume or is not there.
        let dir = self.volumes_dir.join(&name);
        let mountpoint = dir.join(VOLUME_DATA);
        let volume = Volume {
            name: name.clone(),
            driver: VolumeDriver::Local,
            mountpoint,
            labels: c.labels,
            options: c.options,
            created_at: chrono::Utc::now().to_rfc3339(),
            scope: "local".to_string(),
            state: VolumeState {
                needs_copy_up: true,
                // An owner given at creation is the owner: the first
                // container does not change it.
                needs_chown: uid.is_none() && gid.is_none(),
                copied_up: false,
                anonymous,
                container: c.container,
                uid: uid.unwrap_or(0),
                gid: gid.unwrap_or(0),
            },
        };
        let building = self.volumes_dir.join(format!(".new-{}", random_name()));
        let build = || -> VolumeResult<()> {
            fs::create_dir(&building)?;
            fs::set_permissions(&building, fs::Permissions::from_mode(0o700))?;
            let data = building.join(VOLUME_DATA);
            fs::create_dir(&data)?;
            fs::set_permissions(&data, fs::Permissions::from_mode(0o755))?;
            if uid.is_some() || gid.is_some() {
                std::os::unix::fs::chown(&data, uid, gid)?;
            }
            label_for_all(&data)?;
            VolumeMeta::of(&volume).write(&building)?;
            Ok(())
        };
        let placed = build().and_then(|()| move_into_place(&building, &dir, &name));
        if let Err(e) = placed {
            discard(&building);
            // (the move fails where a directory is: that is what was seen)
            if matches!(e, VolumeError::AlreadyExists(_)) {
                velarx_lock_core::traced!(saw_volume(|s| s.dir = Some(true)));
            }
            return Err(e);
        }
        velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::MakeDir));
        // A volume the user made is durable when the create returns: its
        // directory first (a `syncfs` of the file system of the volumes),
        // then its row and the log.  (one a container makes is made durable
        // with the container, which syncs the same file system, or not at
        // all when it is thrown away)
        let durable = volume.state.container.is_none();
        if durable {
            let volumes = self.volumes_dir.clone();
            let synced = crate::off_thread(move || {
                let dir = std::fs::File::open(&volumes)?;
                rustix::fs::syncfs(&dir).map_err(std::io::Error::from)
            })
            .await;
            if let Err(e) = synced {
                discard(&dir);
                return Err(e.into());
            }
        }
        if let Err(e) = self.store_volume(&volume).await {
            discard(&dir);
            return Err(e);
        }
        velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::StoreRow));
        if durable {
            self.db
                .sync_commits()
                .await
                .map_err(|e| VolumeError::Database(e.to_string()))?;
        }

        info!("Created volume: {}", name);
        Ok(volume)
    }

    /// Get a volume by name
    pub async fn get(&self, name: &str) -> VolumeResult<Volume> {
        let name_clone = name.to_string();
        self.db
            .conn()
            .call(move |conn| velarx_db::volumes::get(conn, &name_clone))
            .await
            .map(Volume::from)
            .map_err(|e| match e {
                velarx_types::SqlError::Rusqlite(rusqlite::Error::QueryReturnedNoRows) => {
                    VolumeError::NotFound(name.to_string())
                }
                // (a database that cannot be read, or a row that cannot be
                // decoded, is not a volume that is not there)
                e => VolumeError::Database(e.to_string()),
            })
    }

    /// List all volumes
    pub async fn list(&self) -> VolumeResult<Vec<Volume>> {
        self.db
            .conn()
            .call(velarx_db::volumes::list)
            .await
            .map(|rows| rows.into_iter().map(Volume::from).collect())
            .map_err(|e| VolumeError::Database(e.to_string()))
    }

    /// Remove a volume
    pub async fn remove(&self, name: &str, force: bool) -> VolumeResult<()> {
        let doomed = {
            // (no create is between the volume and the row of its
            // container, and none finds the name again before the row is
            // gone: whoever creates it next makes a new one)
            let _lock = self.volumes_lock(Role::Take).await?;
            self.take_away(name, force, None).await?
        };
        // Its data is deleted off the async threads, with no lock held.
        crate::off_thread(move || {
            for d in doomed.iter().filter(|d| d.exists()) {
                velarx_base::tree::remove_dir_all_confined(d)?;
            }
            Ok(())
        })
        .await?;
        velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::DeleteTree));
        info!("Removed volume: {}", name);
        Ok(())
    }

    /// Take the volume away from its name (the lock is held exclusive): its
    /// row is deleted and its directory is moved to a name no volume has.
    /// Returns what is left to delete.
    async fn take_away(
        &self,
        name: &str,
        force: bool,
        mounts: Option<&[(String, Option<crate::container::ContainerConfig>)]>,
    ) -> VolumeResult<Vec<PathBuf>> {
        let volume = match self.get(name).await {
            Err(VolumeError::NotFound(gone)) => {
                velarx_lock_core::traced!(saw_volume(|s| s.row = Some(false)));
                return Err(VolumeError::NotFound(gone));
            }
            found => found?,
        };
        velarx_lock_core::traced!(saw_volume(|s| s.row = Some(true)));

        // (`rm -f` does not look at the users: the user asked)
        let users = !force
            && !match mounts {
                Some(mounts) => self.users_among(name, mounts).await?,
                None => self.users(name).await?,
            }
            .is_empty();
        if !force {
            velarx_lock_core::traced!(saw_volume(|s| {
                s.row = Some(true);
                s.users = Some(users);
            }));
        }
        if !matches!(verdict(true, users), Verdict::Go) {
            return Err(VolumeError::InUse(name.to_string()));
        }

        // The data of a volume that is a mount is not ours to delete.
        self.unmount_path(&volume.mountpoint)?;
        match is_mount_point(&volume.mountpoint) {
            Ok(false) => {}
            Ok(true) => {
                return Err(VolumeError::InUse(format!(
                    "{name}: still mounted at {}",
                    volume.mountpoint.display()
                )))
            }
            Err(e) => {
                return Err(VolumeError::InUse(format!(
                    "{name}: cannot tell whether it is mounted at {}: {e}",
                    volume.mountpoint.display()
                )))
            }
        }

        // The directory of the volume (the one of `_data` too) goes first:
        // a crash leaves a `.dead-` directory the check removes, never a
        // row of a volume whose data is half deleted.
        let own = self.own_dir(&volume);
        let (name_clone, dir, parent) = (name.to_string(), own.clone(), self.volumes_dir.clone());
        let dead = self
            .db
            .conn()
            .call(move |conn| {
                velarx_db::volumes::take_away(conn, &name_clone, dir.as_deref(), &parent, true)
            })
            .await
            .map_err(|e| VolumeError::Database(e.to_string()))?;
        // (the two writes of `take_away` of the database are in this order,
        // and the move is undone when the delete fails)
        if dead.is_some() {
            velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::MoveAway));
        }
        velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::DeleteRow));
        // (a volume whose data is elsewhere has no directory to move: its
        // data is deleted where it is)
        Ok(match own {
            Some(_) => dead.into_iter().collect(),
            None => vec![volume.mountpoint],
        })
    }

    /// Rename a volume that no container uses (podman's RenameVolume); its
    /// data directory moves with it when it is in the volumes directory.
    pub async fn rename(&self, name: &str, new_name: &str) -> VolumeResult<Volume> {
        if !valid_volume_name(new_name) {
            return Err(VolumeError::InvalidName(new_name.to_string()));
        }
        // (a create holds the lock shared from its mounts to its row: no
        // container starts to use the volume between the users and the move)
        let _lock = RenameHeld::take(self.volumes_lock(Role::Take).await?);
        let found = match self.get(name).await {
            Ok(volume) => Some(volume),
            Err(VolumeError::NotFound(_)) => None,
            Err(e) => return Err(e),
        };
        velarx_lock_core::traced!(saw_rename(|s| s.row = Some(found.is_some())));
        if let Some(volume) = &found {
            if volume.name == new_name {
                return Ok(volume.clone());
            }
            if volume.driver != VolumeDriver::Local {
                return Err(VolumeError::Parse(format!(
                    "renaming volume {name}: rename is not supported for this driver"
                )));
            }
        }
        let users = match &found {
            Some(volume) => self.users(&volume.name).await?,
            None => Vec::new(),
        };
        let old_dir = self.volumes_dir.join(name);
        let new_dir = self.volumes_dir.join(new_name);
        // (the new name is free when it has neither a row nor a directory)
        let free =
            !new_dir.exists() && matches!(self.get(new_name).await, Err(VolumeError::NotFound(_)));
        if found.is_some() {
            velarx_lock_core::traced!(saw_rename(|s| {
                s.users = Some(!users.is_empty());
                s.free = Some(free);
            }));
        }
        let volume = match (
            rename_verdict(found.is_some(), !users.is_empty(), free),
            found,
        ) {
            (Rename::Go, Some(volume)) => volume,
            (Rename::InUse, _) => {
                return Err(VolumeError::InUse(format!(
                    "volume {name} is being used by the following container(s): {}",
                    users.join(", ")
                )))
            }
            (Rename::Taken, _) => return Err(VolumeError::AlreadyExists(new_name.to_string())),
            (Rename::Absent | Rename::Go, _) => {
                return Err(VolumeError::NotFound(name.to_string()))
            }
        };
        let mut volume = volume;
        if is_mount_point(&volume.mountpoint)? {
            return Err(VolumeError::InUse(format!(
                "{name}: volume is currently mounted"
            )));
        }
        // The directory first: once it moved the volume is `new_name`,
        // whatever the rows say, and one transaction replaces its row.  A
        // crash before it leaves a volume directory no row names and a row
        // no directory has, which the check completes.
        // (a volume made for a container is a named one once renamed: said
        // before it moves, so a crash keeps the volume rather than leaving
        // a renamed one that goes with a container; a failure says it back)
        let anonymous = volume.state.anonymous;
        let undo = |dir: &Path, volume: &Volume| {
            if anonymous {
                let mut meta = VolumeMeta::of(volume);
                meta.state.anonymous = true;
                if let Err(e) = meta.write(dir) {
                    warn!("rename volume {name}: mark it anonymous again: {e}");
                }
            }
        };
        if anonymous {
            volume.state.anonymous = false;
            VolumeMeta::of(&volume).write(&old_dir)?;
        }
        if let Err(e) = move_into_place(&old_dir, &new_dir, new_name) {
            undo(&old_dir, &volume);
            return Err(e);
        }
        velarx_lock_core::traced!(did_rename(velarx_lock_core::rename::Op::MoveDir));
        // (the move is durable before the row names the new directory)
        let parent = self.volumes_dir.clone();
        crate::off_thread(move || std::fs::File::open(&parent)?.sync_all()).await?;
        volume.name = new_name.to_string();
        volume.mountpoint = new_dir.join(VOLUME_DATA);
        let (from, row) = (
            name.to_string(),
            velarx_db::volumes::VolumeRow::from(&volume),
        );
        let stored = self
            .db
            .conn()
            .call(move |conn| velarx_db::volumes::rename(conn, &from, &row))
            .await;
        if let Err(e) = stored {
            match move_into_place(&new_dir, &old_dir, name) {
                Ok(()) => undo(&old_dir, &volume),
                Err(u) => warn!("rename volume {name}: move its directory back: {u}"),
            }
            return Err(VolumeError::Database(e.to_string()));
        }
        velarx_lock_core::traced!(did_rename(velarx_lock_core::rename::Op::MoveRow));
        self.db
            .sync_commits()
            .await
            .map_err(|e| VolumeError::Database(e.to_string()))?;
        info!("Renamed volume {} to {}", name, volume.name);
        Ok(volume)
    }

    /// Prune unused volumes: the lock of the volumes is taken once, exclusive,
    /// and held from the check of the first volume to the delete of the row of
    /// the last (the program of a removal goes on to the next name with the
    /// lock it holds), so no create finds a volume between the check that
    /// nothing uses it and its removal.  The data of all of them is deleted
    /// after, with no lock held.
    pub async fn prune(&self) -> VolumeResult<Vec<String>> {
        let mut pruned = Vec::new();
        let mut doomed = Vec::new();
        {
            let _lock = self.volumes_lock(Role::Take).await?;
            let mut asked = false;
            // (no container is made while the lock is held exclusive: what
            // they mount is read once for all the volumes)
            let mounts = self.container_mounts().await?;
            for vol in self.list().await? {
                if asked {
                    velarx_lock_core::traced!(next_volume());
                }
                asked = true;
                match self.take_away(&vol.name, false, Some(&mounts)).await {
                    Ok(dead) => {
                        pruned.push(vol.name);
                        doomed.extend(dead);
                    }
                    Err(VolumeError::InUse(_) | VolumeError::NotFound(_)) => {}
                    Err(e) => warn!("Failed to prune volume {}: {}", vol.name, e),
                }
            }
        }
        if !doomed.is_empty() {
            let deleted = crate::off_thread(move || {
                for d in doomed.iter().filter(|d| d.exists()) {
                    velarx_base::tree::remove_dir_all_confined(d)?;
                }
                Ok(())
            })
            .await;
            // (the rows are gone: what is left is a `.dead-` directory the
            // check removes)
            if let Err(e) = deleted {
                warn!("Failed to delete the data of the pruned volumes: {e}");
            }
            velarx_lock_core::traced!(did_volume(velarx_lock_core::volume::Op::DeleteTree));
        }
        Ok(pruned)
    }

    /// The ids of the containers that mount the volume.
    pub async fn users(&self, name: &str) -> VolumeResult<Vec<String>> {
        let mounts = self.container_mounts().await?;
        self.users_among(name, &mounts).await
    }

    /// The configuration of every container, read once: what `users`
    /// looks at for a volume, for the callers that ask it for many.
    async fn container_mounts(
        &self,
    ) -> VolumeResult<Vec<(String, Option<crate::container::ContainerConfig>)>> {
        let containers = self
            .db
            .list_containers(true)
            .await
            .map_err(|e| VolumeError::Database(e.to_string()))?;
        Ok(containers
            .into_iter()
            .map(|c| {
                // (a container whose configuration cannot be read may use
                // the volume: it is counted, the volume is not removed
                // under it)
                let config = serde_json::from_str(&c.config)
                    .map_err(|e| warn!("Cannot read the configuration of container {}: {e}", c.id))
                    .ok();
                (c.id, config)
            })
            .collect())
    }

    /// [`Self::users`], among the containers `mounts` made
    /// ([`Self::container_mounts`]).
    async fn users_among(
        &self,
        name: &str,
        mounts: &[(String, Option<crate::container::ContainerConfig>)],
    ) -> VolumeResult<Vec<String>> {
        let mountpoint = match self.get(name).await {
            Ok(v) => v.mountpoint.to_string_lossy().to_string(),
            Err(VolumeError::NotFound(_)) => self
                .volumes_dir
                .join(name)
                .join(VOLUME_DATA)
                .to_string_lossy()
                .to_string(),
            Err(e) => return Err(e),
        };
        Ok(mounts
            .iter()
            .filter(|(_, config)| {
                config.as_ref().is_none_or(|cfg| {
                    cfg.mounts.iter().any(|m| {
                        m.volume.as_deref() == Some(name)
                            || m.source == mountpoint
                            || (m.mount_type.as_deref() == Some("volume") && m.source == name)
                    })
                })
            })
            .map(|(id, _)| id.clone())
            .collect())
    }

    /// Store a volume in the database
    pub(in crate::services) async fn store_volume(&self, volume: &Volume) -> VolumeResult<()> {
        let row = velarx_db::volumes::VolumeRow::from(volume);
        self.db
            .conn()
            .call(move |conn| velarx_db::volumes::upsert(conn, &row))
            .await
            .map_err(|e| VolumeError::Database(e.to_string()))
    }

    /// Replace the state of a volume: its file, then its row.
    pub async fn set_state(&self, name: &str, state: &VolumeState) -> VolumeResult<()> {
        let _lock = self.changing().await?;
        let dir = self.volumes_dir.join(name);
        let mut meta = VolumeMeta::read(&dir)?;
        meta.state = state.clone();
        meta.write(&dir)?;
        let (name, json) = (
            name.to_string(),
            serde_json::to_string(state).map_err(std::io::Error::from)?,
        );
        self.db
            .conn()
            .call(move |conn| {
                conn.execute(
                    "UPDATE volumes SET state = ?2 WHERE name = ?1",
                    [&name, &json],
                )?;
                Ok(())
            })
            .await
            .map_err(|e| VolumeError::Database(e.to_string()))
    }

    /// Mount what the options of the volume ask for (`type`, `device`, `o`)
    /// at its mount point, if it is not mounted already; the path.
    pub async fn mount(&self, name: &str) -> VolumeResult<PathBuf> {
        let volume = self.get(name).await?;
        if let Some(m) = local_volume_mount(&volume.options)? {
            if !is_mount_point(&volume.mountpoint)? {
                mount_volume(&m, &volume.mountpoint)?;
                // (a new tmpfs has the label of tmpfs, no container's)
                if m.fstype == "tmpfs" {
                    label_for_all(&volume.mountpoint)?;
                }
            }
        }
        Ok(volume.mountpoint)
    }

    /// Unmount a volume that `mount` mounted; it is no error when it was not.
    pub async fn unmount(&self, name: &str) -> VolumeResult<()> {
        let volume = self.get(name).await?;
        if !self.users(name).await?.is_empty() {
            return Err(VolumeError::InUse(name.to_string()));
        }
        self.unmount_path(&volume.mountpoint)
    }

    /// Unmount what is mounted at `path` (a volume mounted more than once
    /// has them all taken, the last on top first); busy is an error.
    fn unmount_path(&self, path: &Path) -> VolumeResult<()> {
        // (`is_mount_point` does not follow a link at the end: neither
        // does the unmount)
        while is_mount_point(path)? {
            rustix::mount::unmount(path, rustix::mount::UnmountFlags::NOFOLLOW)
                .map_err(io::Error::from)?;
        }
        Ok(())
    }

    /// The mount of a `-v` or `--mount` for a container: named volumes are
    /// created when missing (anonymous ones when there is no name) and mounted
    /// when their options ask for it, a bind source has to exist.  Images are
    /// resolved later, by the container service.
    pub async fn resolve_mount(&self, spec: MountSpec) -> VolumeResult<MountConfig> {
        Ok(self.resolve_mount_new(spec, None).await?.0)
    }

    /// `resolve_mount` for the create of `container` (an anonymous volume
    /// says it was made for it), and whether it created the volume.
    pub async fn resolve_mount_new(
        &self,
        spec: MountSpec,
        container: Option<&str>,
    ) -> VolumeResult<(MountConfig, bool)> {
        let mut spec = spec;
        let mut created = false;
        match spec.mount_type {
            MountType::Volume => {
                let name = match spec.source.clone() {
                    Some(n) => n,
                    None => {
                        let name = container.map(|c| anonymous_name(c, &spec.target));
                        let v = match self.left_over(name.as_deref()).await {
                            Some(v) => v,
                            None => {
                                self.create_with(CreateVolume {
                                    name,
                                    anonymous: true,
                                    container: container.map(str::to_string),
                                    ..Default::default()
                                })
                                .await?
                            }
                        };
                        spec.source = Some(v.name.clone());
                        created = true;
                        v.name
                    }
                };
                match self.look(&name).await? {
                    Look::Whole(_) => {}
                    Look::Half => return Err(half(&name)),
                    Look::Missing => {
                        match self
                            .create_with(CreateVolume {
                                name: Some(name.clone()),
                                ..Default::default()
                            })
                            .await
                        {
                            Ok(_) => created = true,
                            // Another container made it first.
                            Err(VolumeError::AlreadyExists(_)) => {}
                            Err(e) => return Err(e),
                        }
                    }
                }
                let mountpoint = self.mount(&name).await?;
                let mut cfg = spec.to_mount_config(&self.volumes_dir)?;
                cfg.source = mountpoint.to_string_lossy().to_string();
                cfg.volume = Some(name);
                Ok((cfg, created))
            }
            MountType::Bind => {
                let src = spec.source.as_deref().unwrap_or_default();
                // (a link that is mounted or copied is the source, wherever
                // it leads)
                let found = if super::spec::keeps_link(&spec.options.extra) {
                    fs::symlink_metadata(src)
                } else {
                    fs::metadata(src)
                };
                if let Err(e) = found {
                    // (as the system says it, in the words of podman's `statfs`)
                    let why = e.to_string();
                    let why = why.split(" (os error").next().unwrap_or(&why);
                    let mut why = why.to_string();
                    if let Some(first) = why.get_mut(..1) {
                        first.make_ascii_lowercase();
                    }
                    return Err(VolumeError::Parse(format!("statfs {src}: {why}")));
                }
                Ok((spec.to_mount_config(&self.volumes_dir)?, false))
            }
            _ => Ok((spec.to_mount_config(&self.volumes_dir)?, false)),
        }
    }

    /// The directory of a volume of this service (its data is in `_data`).
    #[cfg(test)]
    pub fn volume_path(&self, name: &str) -> PathBuf {
        self.volumes_dir.join(name)
    }

    /// The directory the service made for a volume: `NAME` holding `_data`.
    fn own_dir(&self, volume: &Volume) -> Option<PathBuf> {
        let dir = self.volumes_dir.join(&volume.name);
        (volume.mountpoint == dir.join(VOLUME_DATA)).then_some(dir)
    }
}

impl From<velarx_db::volumes::VolumeRow> for Volume {
    fn from(row: velarx_db::volumes::VolumeRow) -> Self {
        Volume {
            name: row.name,
            driver: serde_json::from_str(&row.driver).unwrap_or(VolumeDriver::Local),
            mountpoint: PathBuf::from(row.mountpoint),
            labels: serde_json::from_str(&row.labels).unwrap_or_default(),
            options: serde_json::from_str(&row.options).unwrap_or_default(),
            created_at: row.created_at,
            scope: row.scope,
            state: row
                .state
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default(),
        }
    }
}

impl From<&Volume> for velarx_db::volumes::VolumeRow {
    fn from(volume: &Volume) -> Self {
        fn json(v: &impl Serialize) -> String {
            serde_json::to_string(v).unwrap_or_default()
        }
        Self {
            name: volume.name.clone(),
            driver: json(&volume.driver),
            mountpoint: volume.mountpoint.to_string_lossy().to_string(),
            labels: json(&volume.labels),
            options: json(&volume.options),
            created_at: volume.created_at.clone(),
            scope: volume.scope.clone(),
            state: Some(json(&volume.state)),
        }
    }
}

/// Mount a local-driver volume.
fn mount_volume(m: &VolumeMount, target: &Path) -> VolumeResult<()> {
    use rustix::mount::{mount, mount_bind, MountFlags};
    let err = |e: rustix::io::Errno| {
        VolumeError::Io(std::io::Error::other(format!(
            "mounting {} at {}: {}",
            m.device,
            target.display(),
            std::io::Error::from_raw_os_error(e.raw_os_error())
        )))
    };
    if m.fstype == "bind" {
        mount_bind(m.device.as_str(), target).map_err(err)?;
        if m.flags.iter().any(|f| f == "ro") {
            let flags = MountFlags::BIND | MountFlags::RDONLY;
            rustix::mount::mount_remount(target, flags, "").map_err(err)?;
        }
        return Ok(());
    }
    let mut flags = MountFlags::empty();
    for f in &m.flags {
        flags |= match f.as_str() {
            "ro" => MountFlags::RDONLY,
            "nosuid" => MountFlags::NOSUID,
            "nodev" => MountFlags::NODEV,
            "noexec" => MountFlags::NOEXEC,
            "noatime" => MountFlags::NOATIME,
            "relatime" => MountFlags::RELATIME,
            "sync" => MountFlags::SYNCHRONOUS,
            "dirsync" => MountFlags::DIRSYNC,
            _ => MountFlags::empty(),
        };
    }
    debug!("mount -t {} {} {}", m.fstype, m.device, target.display());
    let data = std::ffi::CString::new(m.data.as_str())
        .map_err(|_| VolumeError::Parse("a NUL in the mount options".into()))?;
    mount(
        m.device.as_str(),
        target,
        m.fstype.as_str(),
        flags,
        Some(data.as_c_str()),
    )
    .map_err(err)
}

#[cfg(test)]
mod tests {
    /// A volume directory is put in place only where none is, on any file
    /// system: one without RENAME_NOREPLACE too.
    #[test]
    fn a_volume_is_never_put_over_another() {
        for pretend in [0, velarx_sys::unnamed::NO_NOREPLACE] {
            let _p = velarx_sys::unnamed::pretend_missing(pretend);
            let dir = tempfile::tempdir().unwrap();
            let p = |n: &str| dir.path().join(n);
            for d in ["new", "there"] {
                std::fs::create_dir_all(p(d).join(super::VOLUME_DATA)).unwrap();
            }
            assert!(matches!(
                super::move_into_place(&p("new"), &p("there"), "there"),
                Err(super::VolumeError::AlreadyExists(_))
            ));
            assert!(p("new").exists() && p("there").join(super::VOLUME_DATA).exists());
            super::move_into_place(&p("new"), &p("v"), "v").unwrap();
            assert!(!p("new").exists() && p("v").join(super::VOLUME_DATA).exists());
        }
    }

    use super::*;

    fn volume(arg: &str) -> MountSpec {
        MountSpec::parse_volume_arg(arg).unwrap()
    }

    #[test]
    fn a_mount_point_is_the_root_of_a_mount() {
        assert!(is_mount_point(Path::new("/proc")).unwrap());
        assert!(!is_mount_point(Path::new("/proc/self/cwd/definitely-not")).unwrap());
    }

    /// A directory with each of the bytes the kernel's mount table writes
    /// as an octal escape (space, tab, newline, backslash) or that are not
    /// UTF-8: every mount stacked on it is found and unmounted, the top one
    /// first, and a directory next to it is not taken.
    #[test]
    fn mounts_at_a_path_of_any_bytes_are_found_and_taken() {
        velarx_base::testing::in_child(|| {
            use rustix::mount::{mount, MountFlags};
            use std::os::unix::ffi::OsStrExt;
            if !velarx_base::testing::private_namespace() {
                return;
            }
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let (svc, dir) = rt.block_on(service());
            let tmpfs = |at: &Path| mount("t", at, "tmpfs", MountFlags::empty(), None).unwrap();
            for name in [&b"a b"[..], b"a\tb\n\\c", b"x\xffy"] {
                let at = dir.path().join(std::ffi::OsStr::from_bytes(name));
                let next = dir
                    .path()
                    .join(std::ffi::OsStr::from_bytes(&[name, b"2"].concat()));
                fs::create_dir(&at).unwrap();
                fs::create_dir(&next).unwrap();
                assert!(!is_mount_point(&at).unwrap());
                tmpfs(&at);
                tmpfs(&at);
                tmpfs(&next);
                assert!(is_mount_point(&at).unwrap(), "{at:?}");
                fs::write(at.join("top"), b"").unwrap();
                svc.unmount_path(&at).unwrap();
                assert!(!is_mount_point(&at).unwrap(), "{at:?}");
                assert!(!at.join("top").exists());
                assert!(is_mount_point(&next).unwrap(), "{next:?}");
            }
        });
    }

    /// A mount point that cannot be looked up (a loop of links above it) is
    /// not "not mounted": the removal is refused and the data stays.
    #[tokio::test]
    async fn a_failing_lookup_does_not_remove_the_data() {
        let (svc, _dir) = service().await;
        let v = svc
            .create("v", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        fs::write(v.mountpoint.join("keep"), b"x").unwrap();
        let dir = svc.volume_path("v");
        let real = svc.volume_path("real");
        fs::rename(&dir, &real).unwrap();
        std::os::unix::fs::symlink("v", &dir).unwrap();
        assert!(is_mount_point(&v.mountpoint).is_err());
        assert!(svc.remove("v", true).await.is_err());
        assert!(svc.get("v").await.is_ok());
        assert_eq!(fs::read(real.join("_data/keep")).unwrap(), b"x");
    }

    /// A link at the end of the path of a volume is not followed by the
    /// unmount, as `is_mount_point` does not: the mount it points to stays.
    #[test]
    fn a_link_at_the_end_does_not_unmount_what_it_points_to() {
        velarx_base::testing::in_child(|| {
            use rustix::mount::{mount, MountFlags};
            if !velarx_base::testing::private_namespace() {
                return;
            }
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let (svc, dir) = rt.block_on(service());
            let other = dir.path().join("other");
            let link = dir.path().join("link");
            fs::create_dir(&other).unwrap();
            mount("t", &other, "tmpfs", MountFlags::empty(), None).unwrap();
            std::os::unix::fs::symlink(&other, &link).unwrap();
            assert!(!is_mount_point(&link).unwrap());
            svc.unmount_path(&link).unwrap();
            assert!(is_mount_point(&other).unwrap());
        });
    }

    async fn service() -> (VolumeService, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_in_memory().await.unwrap();
        (
            VolumeService::new(db, dir.path().join("volumes")).unwrap(),
            dir,
        )
    }

    /// A volume that is not there is `NotFound`; a database that cannot be
    /// read is an error of its own, and a create does not take it for a
    /// name that is free.
    #[tokio::test]
    async fn a_database_that_cannot_be_read_is_not_a_missing_volume() {
        let (svc, _dir) = service().await;
        assert!(matches!(svc.get("a").await, Err(VolumeError::NotFound(_))));
        svc.db
            .conn()
            .call(|c| {
                c.execute("ALTER TABLE volumes RENAME TO hidden", [])?;
                Ok(())
            })
            .await
            .unwrap();
        assert!(matches!(svc.get("a").await, Err(VolumeError::Database(_))));
        assert!(matches!(
            svc.create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
                .await,
            Err(VolumeError::Database(_))
        ));
    }

    #[tokio::test]
    async fn test_rename() {
        let (svc, _dir) = service().await;
        let v = svc
            .create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        fs::write(v.mountpoint.join("f"), "x").unwrap();
        svc.create("b", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        assert!(matches!(
            svc.rename("a", "b").await,
            Err(VolumeError::AlreadyExists(_))
        ));
        assert!(matches!(
            svc.rename("a", "../x").await,
            Err(VolumeError::InvalidName(_))
        ));
        assert!(matches!(
            svc.rename("nope", "c").await,
            Err(VolumeError::NotFound(_))
        ));
        let r = svc.rename("a", "c").await.unwrap();
        assert_eq!(r.name, "c");
        assert_eq!(fs::read_to_string(r.mountpoint.join("f")).unwrap(), "x");
        assert!(svc.get("a").await.is_err());
        assert_eq!(svc.get("c").await.unwrap().mountpoint, r.mountpoint);
        assert!(!v.mountpoint.exists());
        assert!(r.mountpoint.ends_with("c/_data"));
        // the directories go with the volume
        svc.remove("c", false).await.unwrap();
        assert!(!svc.volume_path("c").exists());
    }

    /// A rename that dies after the directory moved and before its row:
    /// the directory has the new name, the row the old one, and the
    /// directory is the volume.
    #[tokio::test]
    async fn a_rename_killed_before_its_row_leaves_the_new_directory() {
        let (svc, _dir) = service().await;
        let v = svc
            .create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        fs::write(v.mountpoint.join("f"), "x").unwrap();
        ignore(&svc, "DELETE").await;
        ignore(&svc, "INSERT").await;
        svc.rename("a", "c").await.unwrap();
        assert_eq!(entries(&svc), ["c"]);
        assert_eq!(
            fs::read_to_string(svc.volume_path("c").join("_data/f")).unwrap(),
            "x"
        );
        assert!(VolumeMeta::read(&svc.volume_path("c")).is_ok());
        assert_eq!(svc.get("a").await.unwrap().mountpoint, v.mountpoint);
        assert!(matches!(svc.get("c").await, Err(VolumeError::NotFound(_))));
    }

    /// A database that refuses the row gets the directory back, as it was.
    #[tokio::test]
    async fn a_rename_the_database_refuses_moves_the_directory_back() {
        let (svc, _dir) = service().await;
        let v = svc
            .create_with(CreateVolume {
                name: Some("a".into()),
                anonymous: true,
                ..Default::default()
            })
            .await
            .unwrap();
        fs::write(v.mountpoint.join("f"), "x").unwrap();
        svc.db
            .conn()
            .call(|conn| {
                conn.execute_batch(
                    "CREATE TRIGGER refused BEFORE INSERT ON volumes \
                     BEGIN SELECT RAISE(FAIL, 'refused'); END",
                )?;
                Ok(())
            })
            .await
            .unwrap();
        assert!(matches!(
            svc.rename("a", "c").await,
            Err(VolumeError::Database(_))
        ));
        assert_eq!(entries(&svc), ["a"]);
        assert_eq!(fs::read_to_string(v.mountpoint.join("f")).unwrap(), "x");
        assert_eq!(svc.get("a").await.unwrap().mountpoint, v.mountpoint);
        assert_eq!(
            VolumeMeta::read(&svc.volume_path("a")).unwrap(),
            VolumeMeta::of(&v)
        );
    }

    /// A move that fails changes nothing: the row was not touched.
    #[tokio::test]
    async fn a_rename_whose_directory_is_gone_changes_nothing() {
        let (svc, _dir) = service().await;
        let v = svc
            .create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        fs::remove_dir_all(svc.volume_path("a")).unwrap();
        assert!(matches!(
            svc.rename("a", "c").await,
            Err(VolumeError::Io(_))
        ));
        assert_eq!(svc.get("a").await.unwrap().mountpoint, v.mountpoint);
        assert!(matches!(svc.get("c").await, Err(VolumeError::NotFound(_))));
        assert!(entries(&svc).is_empty());
    }

    /// A name a directory has is refused before anything moves, whether or
    /// not a row names it; the file of an anonymous volume is not touched.
    #[tokio::test]
    async fn a_rename_to_an_existing_directory_moves_nothing() {
        let (svc, _dir) = service().await;
        svc.create_with(CreateVolume {
            name: Some("a".into()),
            anonymous: true,
            ..Default::default()
        })
        .await
        .unwrap();
        fs::create_dir(svc.volume_path("c")).unwrap();
        let before = fs::read(svc.volume_path("a").join(VOLUME_META)).unwrap();
        assert!(matches!(
            svc.rename("a", "c").await,
            Err(VolumeError::AlreadyExists(_))
        ));
        assert_eq!(entries(&svc), ["a", "c"]);
        assert_eq!(
            fs::read(svc.volume_path("a").join(VOLUME_META)).unwrap(),
            before
        );
        assert!(svc.get("a").await.unwrap().state.anonymous);
        // a link is a name taken too, found by the move itself
        std::os::unix::fs::symlink("nowhere", svc.volume_path("d")).unwrap();
        assert!(matches!(
            svc.rename("a", "d").await,
            Err(VolumeError::AlreadyExists(_))
        ));
        assert_eq!(entries(&svc), ["a", "c", "d"]);
        assert!(
            VolumeMeta::read(&svc.volume_path("a"))
                .unwrap()
                .state
                .anonymous
        );
    }

    /// A volume made for a container is a named one after a rename, in its
    /// file as in its row.
    #[tokio::test]
    async fn a_renamed_anonymous_volume_is_not_anonymous_in_its_file() {
        let (svc, _dir) = service().await;
        svc.create_with(CreateVolume {
            name: Some("a".into()),
            anonymous: true,
            ..Default::default()
        })
        .await
        .unwrap();
        svc.rename("a", "c").await.unwrap();
        assert!(
            !VolumeMeta::read(&svc.volume_path("c"))
                .unwrap()
                .state
                .anonymous
        );
        assert!(!svc.get("c").await.unwrap().state.anonymous);
    }

    #[tokio::test]
    async fn test_create_state_and_options() {
        let (svc, _dir) = service().await;
        let v = svc
            .create_with(CreateVolume {
                name: Some("data".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(v.state.needs_copy_up && v.state.needs_chown && !v.state.anonymous);
        assert_eq!(
            fs::metadata(&v.mountpoint).unwrap().permissions().mode() & 0o777,
            0o755
        );
        let got = svc.get("data").await.unwrap();
        assert_eq!(got.state, v.state);
        // The same name again.
        assert!(matches!(
            svc.create_with(CreateVolume {
                name: Some("data".into()),
                ..Default::default()
            })
            .await,
            Err(VolumeError::AlreadyExists(_))
        ));
        // An owner at creation: kept by the first container.
        let uid = rustix::process::getuid().as_raw().to_string();
        let o = svc
            .create_with(CreateVolume {
                name: Some("owned".into()),
                options: HashMap::from([("uid".to_string(), uid)]),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(!o.state.needs_chown);
        // Anonymous volumes have a random name.
        let a = svc
            .create_with(CreateVolume {
                anonymous: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(a.name.len(), 64);
        assert!(a.state.anonymous);
        // What a bind volume binds has to be there (podman's words)
        let r = svc
            .create_with(CreateVolume {
                name: Some("bound".into()),
                options: HashMap::from([
                    ("type".to_string(), "bind".to_string()),
                    ("device".to_string(), "/nonexistent-velarx".to_string()),
                ]),
                ..Default::default()
            })
            .await;
        assert_eq!(
            r.unwrap_err().to_string(),
            "invalid volume option device for driver 'local': faccessat /nonexistent-velarx: no such file or directory"
        );
        // Bad ones are refused and leave nothing.
        for (name, opt) in [
            ("../x", None),
            ("ok", Some(("bogus", "1"))),
            ("sz", Some(("size", "1m"))),
        ] {
            let r = svc
                .create_with(CreateVolume {
                    name: Some(name.into()),
                    options: opt
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .into_iter()
                        .collect(),
                    ..Default::default()
                })
                .await;
            assert!(r.is_err(), "{name}");
        }
        assert_eq!(svc.list().await.unwrap().len(), 3);
        assert!(!svc.volume_path("ok").exists());
        // A state update is stored.
        let mut st = got.state.clone();
        st.needs_copy_up = false;
        svc.set_state("data", &st).await.unwrap();
        assert!(!svc.get("data").await.unwrap().state.needs_copy_up);
        svc.remove("data", false).await.unwrap();
        assert!(svc.get("data").await.is_err());
        assert!(!svc.volume_path("data").exists());
    }

    /// A change of a volume waits for the holder of the lock, exclusive,
    /// with nothing done: a check never sees one half done.  Changes share
    /// it.
    #[tokio::test]
    async fn a_change_waits_while_the_volumes_are_locked_exclusive() {
        let (svc, _dir) = service().await;
        let svc = std::sync::Arc::new(svc);
        svc.create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        let lock = svc.lock_path().to_path_buf();
        for change in ["create", "set_state", "rename", "remove"] {
            let held = velarx_storage::StorageLock::exclusive(&lock).await.unwrap();
            let before = entries(&svc);
            let task = tokio::spawn({
                let svc = svc.clone();
                async move {
                    let none = HashMap::new;
                    match change {
                        "create" => svc
                            .create("b", VolumeDriver::Local, none(), none())
                            .await
                            .map(drop),
                        "set_state" => svc.set_state("a", &VolumeState::default()).await,
                        "rename" => svc.rename("a", "c").await.map(drop),
                        _ => svc.remove("c", true).await,
                    }
                }
            });
            // (asleep in the lock, and so not ended while it is held)
            let waiter = lock.clone();
            let waits = tokio::task::spawn_blocking(move || {
                velarx_base::testing::wait_lock_waiter(&waiter, std::time::Duration::from_secs(20))
            });
            assert!(waits.await.unwrap(), "{change} does not take the lock");
            assert!(!task.is_finished());
            assert_eq!(entries(&svc), before, "{change}");
            drop(held);
            task.await.unwrap().unwrap();
        }
        assert_eq!(entries(&svc), ["b"]);
        let first = svc.changing().await.unwrap();
        svc.set_state("b", &VolumeState::default()).await.unwrap();
        drop(first);
    }

    /// The steps `create`, `remove` and `prune` take, in the order they take
    /// them, are a run of the programs of `velarx-lock-core` that the Lean
    /// proofs are about: the record of the steps is replayed through `step`.
    #[tokio::test]
    async fn the_steps_of_a_volume_are_those_of_the_programs() {
        use velarx_lock_core::trace::{replay, start_record, take_record, Mismatch, Volume};
        use velarx_lock_core::volume::{Lock, Op, Pc};
        let (svc, _dir) = service().await;
        let none = HashMap::new;

        start_record();
        svc.create("a", VolumeDriver::Local, none(), none())
            .await
            .unwrap();
        let made = take_record();
        assert_eq!(
            replay::<Volume>(Pc::VolumeStart, &made).unwrap().pc,
            Pc::Done
        );

        start_record();
        svc.remove("a", false).await.unwrap();
        let removed = take_record();
        assert_eq!(
            replay::<Volume>(Pc::RemoveStart, &removed).unwrap().pc,
            Pc::Done
        );

        // (a volume a container uses is refused, with the lock let go)
        svc.create("b", VolumeDriver::Local, none(), none())
            .await
            .unwrap();
        let config = crate::container::ContainerConfig {
            id: "c".into(),
            mounts: vec![MountConfig {
                volume: Some("b".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        svc.db
            .insert_container(&velarx_db::ContainerRecord {
                id: "c".into(),
                config: serde_json::to_string(&config).unwrap(),
                ..Default::default()
            })
            .await
            .unwrap();
        start_record();
        assert!(matches!(
            svc.remove("b", false).await,
            Err(VolumeError::InUse(_))
        ));
        let refused = take_record();
        assert_eq!(
            replay::<Volume>(Pc::RemoveStart, &refused).unwrap().pc,
            Pc::Done
        );

        // (a name that is taken, one that is not there: refused, the lock let go)
        start_record();
        assert!(matches!(
            svc.create("b", VolumeDriver::Local, none(), none()).await,
            Err(VolumeError::AlreadyExists(_))
        ));
        assert_eq!(
            replay::<Volume>(Pc::VolumeStart, &take_record())
                .unwrap()
                .pc,
            Pc::Done
        );
        start_record();
        assert!(matches!(
            svc.remove("nothing", false).await,
            Err(VolumeError::NotFound(_))
        ));
        assert_eq!(
            replay::<Volume>(Pc::RemoveStart, &take_record())
                .unwrap()
                .pc,
            Pc::Done
        );

        // (`rm -f` looks at no user: it is not the program, and the replay says so)
        svc.create("f", VolumeDriver::Local, none(), none())
            .await
            .unwrap();
        start_record();
        svc.remove("f", true).await.unwrap();
        assert!(matches!(
            replay::<Volume>(Pc::RemoveStart, &take_record()),
            Err(Mismatch::Unseen { .. })
        ));

        // (the replay finds a shell out of order: the same steps with the
        // delete of the row after the unlock)
        let mut late = removed.clone();
        let row = late
            .iter()
            .position(|e| {
                matches!(
                    e,
                    velarx_lock_core::trace::Entry::Volume(velarx_lock_core::trace::Line::Did(
                        Op::DeleteRow
                    ))
                )
            })
            .unwrap();
        late.swap(row, row + 1);
        assert!(matches!(
            replay::<Volume>(Pc::RemoveStart, &late),
            Err(Mismatch::Order {
                expected: Op::DeleteRow,
                did: Op::Unlock(Lock::Volumes),
                ..
            })
        ));
    }

    /// A name that has a row and no directory (a remover died between its
    /// two writes) or a directory and no row (a creator died) is half of a
    /// volume: `create` does not take it (`ensure` says refuse), leaves the
    /// row and the directory as they were, and the replay of what it looked
    /// at is the program's refusal.  The check completes it, and then the
    /// name is free.
    #[tokio::test]
    async fn a_create_does_not_take_half_of_a_volume() {
        use velarx_lock_core::trace::{replay, start_record, take_record, Volume};
        use velarx_lock_core::volume::Pc;
        let (svc, dir) = service().await;
        let none = HashMap::new;
        svc.create("stale", VolumeDriver::Local, none(), none())
            .await
            .unwrap();
        let first = svc.get("stale").await.unwrap();
        fs::remove_dir_all(dir.path().join("volumes/stale")).unwrap();
        fs::create_dir(dir.path().join("volumes/orphan")).unwrap();
        for name in ["stale", "orphan"] {
            start_record();
            let again = svc.create(name, VolumeDriver::Local, none(), none()).await;
            assert!(
                matches!(again, Err(VolumeError::AlreadyExists(_))),
                "{name}"
            );
            let record = take_record();
            assert_eq!(
                replay::<Volume>(Pc::VolumeStart, &record).unwrap().pc,
                Pc::Done,
                "{name}: {record:?}"
            );
        }
        assert_eq!(svc.get("stale").await.unwrap().created_at, first.created_at);
        assert!(!dir.path().join("volumes/stale").exists());
        assert!(svc.get("orphan").await.is_err());
        svc.check(true).await.unwrap();
        svc.create("stale", VolumeDriver::Local, none(), none())
            .await
            .unwrap();
        assert!(dir.path().join("volumes/stale").exists());
    }

    /// A name that is half of a volume (a row with no directory, a directory
    /// with no row) is taken for a rename too: `rename_verdict` says taken,
    /// and the volume stays under its name.
    #[tokio::test]
    async fn a_rename_does_not_take_half_of_a_volume() {
        let (svc, dir) = service().await;
        let none = HashMap::new;
        for name in ["a", "stale"] {
            svc.create(name, VolumeDriver::Local, none(), none())
                .await
                .unwrap();
        }
        fs::remove_dir_all(dir.path().join("volumes/stale")).unwrap();
        fs::create_dir(dir.path().join("volumes/orphan")).unwrap();
        for new in ["stale", "orphan"] {
            assert!(
                matches!(
                    svc.rename("a", new).await,
                    Err(VolumeError::AlreadyExists(_))
                ),
                "{new}"
            );
        }
        assert!(svc.get("a").await.is_ok());
        assert!(dir.path().join("volumes/a").exists());
        assert!(!dir.path().join("volumes/orphan/volume.json").exists());
    }

    /// The steps of `rename` are a run of the program of
    /// `velarx_lock_core::rename`: the lock, the look (the volume, its users,
    /// the new name), the move of the directory, the replace of the row, the
    /// release; and for a refusal (a volume that is not there, one a container
    /// uses, a new name that is taken or half of a volume) the lock and its
    /// release and no move.
    #[tokio::test]
    async fn the_steps_of_a_rename_are_those_of_the_program() {
        use velarx_lock_core::rename::{Op, Pc};
        use velarx_lock_core::trace::{replay, start_record, take_record, Entry, Line, Rename};
        let (svc, dir) = service().await;
        let none = HashMap::new;
        for name in ["a", "b", "used", "stale"] {
            svc.create(name, VolumeDriver::Local, none(), none())
                .await
                .unwrap();
        }
        fs::remove_dir_all(dir.path().join("volumes/stale")).unwrap();
        let config = crate::container::ContainerConfig {
            id: "c".into(),
            mounts: vec![MountConfig {
                volume: Some("used".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        svc.db
            .insert_container(&velarx_db::ContainerRecord {
                id: "c".into(),
                config: serde_json::to_string(&config).unwrap(),
                ..Default::default()
            })
            .await
            .unwrap();
        let moves = |record: &[Entry]| {
            record
                .iter()
                .filter(|e| matches!(e, Entry::Rename(Line::Did(Op::MoveDir | Op::MoveRow))))
                .count()
        };

        start_record();
        svc.rename("a", "c").await.unwrap();
        let record = take_record();
        assert_eq!(moves(&record), 2, "{record:?}");
        assert_eq!(
            replay::<Rename>(Pc::Start, &record).unwrap().pc,
            Pc::Done,
            "{record:?}"
        );
        assert!(svc.get("c").await.is_ok() && svc.get("a").await.is_err());

        for (from, to) in [("nothing", "x"), ("used", "x"), ("b", "c"), ("b", "stale")] {
            start_record();
            assert!(svc.rename(from, to).await.is_err(), "{from} {to}");
            let record = take_record();
            assert_eq!(moves(&record), 0, "{record:?}");
            assert_eq!(
                replay::<Rename>(Pc::Start, &record).unwrap().pc,
                Pc::Done,
                "{from} {to}: {record:?}"
            );
        }
    }

    /// `prune` is the program of a removal that holds the lock of the volumes
    /// once and goes on from one name to the next (the record has a `Next`
    /// between two names): the ones nothing uses go, the one a container
    /// uses is refused, the data of those that went is deleted once, after
    /// the lock is let go.  (The last name here is one that goes: the program
    /// deletes data only after a name that went.)
    #[tokio::test]
    async fn a_prune_is_a_removal_that_holds_one_lock_for_every_name() {
        use velarx_lock_core::trace::{replay, start_record, take_record, Volume};
        use velarx_lock_core::volume::Pc;
        let (svc, _dir) = service().await;
        for name in ["a", "used", "z"] {
            svc.create(name, VolumeDriver::Local, HashMap::new(), HashMap::new())
                .await
                .unwrap();
        }
        let config = crate::container::ContainerConfig {
            id: "c".into(),
            mounts: vec![MountConfig {
                volume: Some("used".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        svc.db
            .insert_container(&velarx_db::ContainerRecord {
                id: "c".into(),
                config: serde_json::to_string(&config).unwrap(),
                ..Default::default()
            })
            .await
            .unwrap();
        start_record();
        let mut pruned = svc.prune().await.unwrap();
        pruned.sort();
        assert_eq!(pruned, ["a", "z"]);
        let record = take_record();
        assert_eq!(
            replay::<Volume>(Pc::RemoveStart, &record).unwrap().pc,
            Pc::Done,
            "{record:?}"
        );
        assert_eq!(entries(&svc), ["used"]);
        // (one hold: the lock is taken once and let go once)
        let locks = record
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    velarx_lock_core::trace::Entry::Volume(velarx_lock_core::trace::Line::Did(
                        velarx_lock_core::volume::Op::Lock(..)
                    ))
                )
            })
            .count();
        assert_eq!(locks, 1, "{record:?}");
    }

    /// A create holds the lock shared from the volume it makes to the row of
    /// its container: a prune does not look at the users, and remove the
    /// volume, in that time (the container found its mount source gone).
    #[tokio::test]
    async fn a_prune_waits_for_a_create_in_flight() {
        let (svc, _dir) = service().await;
        let svc = std::sync::Arc::new(svc);
        svc.create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        let creating = svc.changing().await.unwrap();
        let prune = tokio::spawn({
            let svc = svc.clone();
            async move { svc.prune().await }
        });
        let lock = svc.lock_path().to_path_buf();
        let waits = tokio::task::spawn_blocking(move || {
            velarx_base::testing::wait_lock_waiter(&lock, std::time::Duration::from_secs(20))
        });
        assert!(waits.await.unwrap(), "prune does not take the lock");
        assert!(!prune.is_finished());
        assert!(svc.get("a").await.is_ok());
        drop(creating);
        assert_eq!(prune.await.unwrap().unwrap(), ["a"]);
    }

    /// Creates and removals of one name leave a directory with a row, or
    /// neither: a removal took the row of the volume a create made while it
    /// deleted the data of the one before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn creates_and_removals_of_one_name_leave_no_volume_without_a_row() {
        let (svc, _dir) = service().await;
        let svc = std::sync::Arc::new(svc);
        let mut tasks = Vec::new();
        for n in 0..5 {
            let svc = svc.clone();
            tasks.push(tokio::spawn(async move {
                for _ in 0..40 {
                    if n < 3 {
                        let _ = svc
                            .create("same", VolumeDriver::Local, HashMap::new(), HashMap::new())
                            .await;
                    } else {
                        let _ = svc.remove("same", true).await;
                    }
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let dirs: Vec<String> = entries(&svc);
        let row = svc.get("same").await.is_ok();
        assert_eq!(
            dirs,
            if row {
                vec!["same"]
            } else {
                Vec::<&str>::new()
            }
        );
    }

    /// A rename waits for every holder of the lock, shared as well, and a
    /// change that asks for it again meanwhile is not held back by the
    /// rename that waits: a create holds it shared and calls the changes.
    #[tokio::test]
    async fn a_rename_waits_for_a_shared_holder() {
        let (svc, _dir) = service().await;
        let svc = std::sync::Arc::new(svc);
        svc.create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        let held = svc.changing().await.unwrap();
        let task = tokio::spawn({
            let svc = svc.clone();
            async move { svc.rename("a", "c").await.map(drop) }
        });
        let lock = svc.lock_path().to_path_buf();
        let waits = tokio::task::spawn_blocking(move || {
            velarx_base::testing::wait_lock_waiter(&lock, std::time::Duration::from_secs(20))
        });
        assert!(waits.await.unwrap(), "rename does not take the lock");
        assert!(!task.is_finished());
        assert_eq!(entries(&svc), ["a"]);
        // (the shared lock is granted while an exclusive one waits)
        svc.set_state("a", &VolumeState::default()).await.unwrap();
        drop(held);
        task.await.unwrap().unwrap();
        assert_eq!(entries(&svc), ["c"]);
    }

    /// What is in the volumes directory, by name.
    fn entries(svc: &VolumeService) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(svc.volumes_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Make the statements of `kind` (`INSERT`, `DELETE`) on the rows of
    /// the volumes do nothing and say nothing: the process that dies
    /// between the directory and the row, with no error to clean up.
    async fn ignore(svc: &VolumeService, kind: &str) {
        let sql = format!(
            "CREATE TRIGGER ignored_{kind} BEFORE {kind} ON volumes \
             BEGIN SELECT RAISE(IGNORE); END"
        );
        svc.db
            .conn()
            .call(move |conn| Ok(conn.execute_batch(&sql)?))
            .await
            .unwrap();
    }

    /// The directory says what the volume is: labels, options, creation
    /// time and state are in `volume.json`, and it reads back as made.
    #[tokio::test]
    async fn a_volume_directory_holds_what_the_row_holds() {
        let (svc, _dir) = service().await;
        let v = svc
            .create_with(CreateVolume {
                name: Some("a".into()),
                labels: HashMap::from([("k".to_string(), "v".to_string())]),
                options: HashMap::from([("type".to_string(), "tmpfs".to_string())]),
                anonymous: true,
                container: Some("c1".into()),
            })
            .await
            .unwrap();
        let meta = VolumeMeta::read(&svc.volume_path("a")).unwrap();
        assert_eq!(meta, VolumeMeta::of(&v));
        assert_eq!(meta.labels["k"], "v");
        assert_eq!(meta.options["type"], "tmpfs");
        assert!(meta.state.anonymous && meta.state.needs_copy_up);
        assert_eq!(meta.state.container.as_deref(), Some("c1"));
        let mode = fs::metadata(svc.volume_path("a").join(VOLUME_META))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(entries(&svc), ["a"]);
    }

    /// A create that dies after the directory moved into place and before
    /// the row: a whole volume directory, no row.
    #[tokio::test]
    async fn a_create_killed_before_its_row_leaves_a_whole_directory() {
        let (svc, _dir) = service().await;
        ignore(&svc, "INSERT").await;
        svc.create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        assert!(matches!(svc.get("a").await, Err(VolumeError::NotFound(_))));
        let dir = svc.volume_path("a");
        assert!(dir.join(VOLUME_DATA).is_dir());
        assert!(!VolumeMeta::read(&dir).unwrap().created_at.is_empty());
        assert_eq!(entries(&svc), ["a"]);
    }

    /// The directory decides whether a name is taken: one no row names is,
    /// and nothing of it is touched; so is a row whose directory is gone
    /// (what a remover that died leaves: half of a volume, which a create
    /// does not take), until a removal or the check completes it.
    #[tokio::test]
    async fn the_directory_decides_that_a_name_is_taken() {
        let (svc, _dir) = service().await;
        let v = svc
            .create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        fs::write(v.mountpoint.join("f"), "x").unwrap();
        let before = fs::read(svc.volume_path("a").join(VOLUME_META)).unwrap();
        svc.db
            .conn()
            .call(|c| velarx_db::volumes::delete(c, "a"))
            .await
            .unwrap();
        assert!(matches!(
            svc.create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
                .await,
            Err(VolumeError::AlreadyExists(_))
        ));
        assert_eq!(fs::read_to_string(v.mountpoint.join("f")).unwrap(), "x");
        assert_eq!(
            fs::read(svc.volume_path("a").join(VOLUME_META)).unwrap(),
            before
        );
        assert_eq!(entries(&svc), ["a"]);

        // the row of a directory that is gone blocks too, and is kept
        fs::remove_dir_all(svc.volume_path("a")).unwrap();
        svc.store_volume(&v).await.unwrap();
        assert!(matches!(
            svc.create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
                .await,
            Err(VolumeError::AlreadyExists(_))
        ));
        assert!(svc.get("a").await.is_ok());
        // (the removal completes it)
        svc.remove("a", false).await.unwrap();
        svc.create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        assert!(svc.volume_path("a").join(VOLUME_DATA).is_dir());
    }

    /// A create that cannot move its directory into place (a file has the
    /// name) leaves nothing of its own.
    #[tokio::test]
    async fn a_create_that_cannot_place_its_directory_leaves_no_temporary() {
        let (svc, _dir) = service().await;
        // (the name of a build is no volume name)
        assert!(!valid_volume_name(".new-x"));
        fs::write(svc.volume_path("a"), "x").unwrap();
        assert!(matches!(
            svc.create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
                .await,
            Err(VolumeError::AlreadyExists(_))
        ));
        assert_eq!(entries(&svc), ["a"]);
    }

    /// A removal that dies after the directory is gone and before the row
    /// leaves the row alone.
    #[tokio::test]
    async fn a_removal_killed_before_its_row_leaves_a_row() {
        let (svc, _dir) = service().await;
        svc.create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        ignore(&svc, "DELETE").await;
        svc.remove("a", false).await.unwrap();
        assert!(entries(&svc).is_empty());
        assert!(svc.get("a").await.is_ok());
    }

    /// What a create or a removal that died leaves does not stand in the
    /// way: a `.new-*` of a build, a volume whose `_data` is gone.
    #[tokio::test]
    async fn leftovers_of_a_killed_change_do_not_block() {
        let (svc, _dir) = service().await;
        fs::create_dir_all(svc.volume_path(".new-x").join(VOLUME_DATA)).unwrap();
        svc.create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        fs::remove_dir(svc.volume_path("a").join(VOLUME_DATA)).unwrap();
        svc.remove("a", false).await.unwrap();
        assert!(matches!(svc.get("a").await, Err(VolumeError::NotFound(_))));
        assert_eq!(entries(&svc), [".new-x"]);
    }

    /// A state is written to the file, then to the row.
    #[tokio::test]
    async fn set_state_writes_the_file_and_the_row() {
        let (svc, _dir) = service().await;
        let v = svc
            .create("a", VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        let mut state = v.state.clone();
        state.needs_copy_up = false;
        state.copied_up = true;
        svc.set_state("a", &state).await.unwrap();
        let meta = VolumeMeta::read(&svc.volume_path("a")).unwrap();
        assert_eq!(meta.state, state);
        assert_eq!(meta.created_at, v.created_at);
        assert_eq!(svc.get("a").await.unwrap().state, state);
        assert_eq!(entries(&svc), ["a"]);
    }

    #[tokio::test]
    async fn test_resolve_mounts() {
        let (svc, dir) = service().await;
        // A named volume that does not exist is created, once.
        let (cfg, created) = svc.resolve_mount_new(volume("vol:/d"), None).await.unwrap();
        assert!(created);
        assert_eq!(cfg.volume.as_deref(), Some("vol"));
        assert_eq!(
            cfg.source,
            svc.volume_path("vol").join(VOLUME_DATA).to_string_lossy()
        );
        let (_, created) = svc.resolve_mount_new(volume("vol:/d"), None).await.unwrap();
        assert!(!created);
        // `-v /path`: an anonymous volume.
        let (cfg, created) = svc
            .resolve_mount_new(volume("/anon"), Some("c"))
            .await
            .unwrap();
        assert!(created);
        let v = svc.get(cfg.volume.as_deref().unwrap()).await.unwrap();
        assert!(v.state.anonymous);
        assert_eq!(v.state.container.as_deref(), Some("c"));
        // A bind mount of something that is not there.
        let missing = dir.path().join("missing");
        let spec = volume(&format!("{}:/d", missing.display()));
        let e = svc.resolve_mount(spec).await.unwrap_err().to_string();
        assert!(e.contains("missing"), "{e}");
        let spec = volume(&format!("{}:/d", dir.path().display()));
        assert_eq!(
            svc.resolve_mount(spec).await.unwrap().source,
            dir.path().to_string_lossy()
        );
        // Removing a volume that is in use is refused without force.
        assert!(svc.users("vol").await.unwrap().is_empty());
    }

    /// The anonymous volume of a container's target has the name that the
    /// container and the target give, so that a preview and the create
    /// after it make the same mount (the source is in the spec NRI plugins
    /// are shown); another container or target has another name.
    #[tokio::test]
    async fn an_anonymous_volume_is_named_for_its_container_and_target() {
        let (svc, _dir) = service().await;
        let (cfg, _) = svc
            .resolve_mount_new(volume("/anon"), Some("c"))
            .await
            .unwrap();
        let name = cfg.volume.unwrap();
        assert_eq!(name, anonymous_name("c", "/anon"));
        assert_eq!(name.len(), 64);
        assert!(name.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(name, anonymous_name("c", "/other"));
        assert_ne!(name, anonymous_name("d", "/anon"));
        // (made again, as after a rollback that left it: the same volume)
        let (again, _) = svc
            .resolve_mount_new(volume("/anon"), Some("c"))
            .await
            .unwrap();
        assert_eq!(again.volume.as_deref(), Some(name.as_str()));
        // (not one a container uses: refused)
        let config = crate::container::ContainerConfig {
            id: "c".into(),
            mounts: vec![MountConfig {
                volume: Some(name.clone()),
                ..Default::default()
            }],
            ..Default::default()
        };
        svc.db
            .insert_container(&velarx_db::ContainerRecord {
                id: "c".into(),
                config: serde_json::to_string(&config).unwrap(),
                ..Default::default()
            })
            .await
            .unwrap();
        let e = svc
            .resolve_mount_new(volume("/anon"), Some("c"))
            .await
            .unwrap_err();
        assert!(matches!(e, VolumeError::AlreadyExists(_)), "{e}");
        svc.db.delete_container("c").await.unwrap();
        // (nor a volume of the user's that has the name)
        svc.remove(&name, true).await.unwrap();
        svc.create(&name, VolumeDriver::Local, HashMap::new(), HashMap::new())
            .await
            .unwrap();
        let e = svc
            .resolve_mount_new(volume("/anon"), Some("c"))
            .await
            .unwrap_err();
        assert!(matches!(e, VolumeError::AlreadyExists(_)), "{e}");
        svc.remove(&name, true).await.unwrap();
        let (again, _) = svc
            .resolve_mount_new(volume("/anon"), Some("c"))
            .await
            .unwrap();
        assert_eq!(again.volume.as_deref(), Some(name.as_str()));
        // (nor one with something in it)
        std::fs::write(svc.volume_path(&name).join(VOLUME_DATA).join("f"), "x").unwrap();
        let e = svc
            .resolve_mount_new(volume("/anon"), Some("c"))
            .await
            .unwrap_err();
        assert!(matches!(e, VolumeError::AlreadyExists(_)), "{e}");
        // (without a container, as ever, a name of its own each time)
        let (a, _) = svc.resolve_mount_new(volume("/anon"), None).await.unwrap();
        let (b, _) = svc.resolve_mount_new(volume("/anon"), None).await.unwrap();
        assert_ne!(a.volume, b.volume);
    }

    #[test]
    fn overlay_volumes() {
        let m = MountSpec::parse_volume_arg("/src:/dst:O").unwrap();
        assert!(m.options.overlay && m.options.upperdir.is_none());
        let c = m.to_mount_config(Path::new("/v")).unwrap();
        assert_eq!(c.source, "/src");
        assert_eq!(
            c.overlay,
            Some(crate::container::OverlayMountConfig::default())
        );
        let m = MountSpec::parse_volume_arg("/src:/dst:O,upperdir=/u,workdir=/w").unwrap();
        let ov = m.to_mount_config(Path::new("/v")).unwrap().overlay.unwrap();
        assert_eq!(
            (ov.upperdir.as_deref(), ov.workdir.as_deref()),
            (Some("/u"), Some("/w"))
        );
        let named = MountSpec::parse_volume_arg("data:/dst:O").unwrap();
        assert_eq!(
            named.to_mount_config(Path::new("/v")).unwrap().source,
            "/v/data"
        );
        for bad in [
            "/src:/dst:O,upperdir=/u",
            "/src:/dst:O,workdir=/w",
            "/src:/dst:upperdir=/u,workdir=/w",
            "/src:/dst:O,upperdir=u,workdir=/w",
            "/src:/dst:O,z",
            "/src:/dst:O,U",
            "/src:/dst:O,idmap",
            "/dst:O",
        ] {
            assert!(MountSpec::parse_volume_arg(bad).is_err(), "{bad}");
        }
        // U goes to the directory of the sub path
        assert!(MountSpec::parse_mount_arg("type=volume,src=v,dst=/d,subpath=a,U").is_ok());
        let c = MountSpec::parse_mount_arg("type=volume,src=v,dst=/d,subpath=a/b")
            .unwrap()
            .to_mount_config(Path::new("/v"))
            .unwrap();
        assert_eq!(
            (c.subpath.as_deref(), c.subpath_root.as_deref()),
            (Some("a/b"), None)
        );
    }
}
