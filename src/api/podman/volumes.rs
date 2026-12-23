// SPDX-License-Identifier: Apache-2.0
//! Volumes: podman's VolumeConfigResponse and Docker's Volume.

use super::call::{check_prune_until, label_matches, Filters};
use super::convert::record_time_ns;
use super::error::{ApiError, ApiResult};
use super::events::Event;
use crate::api::AppState;
use bytes::Bytes;
use futures::StreamExt;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::{Component, Path};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use velarx_core::services::{Volume, VolumeDriver};
use velarx_proto::workload::EventKind;
use velarx_proto::workload::{VolumeRecord, VolumeSpec};

/// A volume as the engine answers it.
pub(crate) fn record(v: &Volume) -> VolumeRecord {
    VolumeRecord {
        name: v.name.clone(),
        driver: match &v.driver {
            VolumeDriver::Local => "local".into(),
            VolumeDriver::Named => "named".into(),
            VolumeDriver::Custom(name) => name.clone(),
        },
        mountpoint: v.mountpoint.to_string_lossy().into_owned(),
        created_ns: record_time_ns(&v.created_at),
        labels: v.labels.clone().into_iter().collect(),
        options: v.options.clone().into_iter().collect(),
        scope: v.scope.clone(),
        uid: i64::from(v.state.uid),
        gid: i64::from(v.state.gid),
        anonymous: v.state.anonymous,
        needs_copy_up: v.state.needs_copy_up,
        needs_chown: v.state.needs_chown,
    }
}

/// Create the volume `spec` says (a name of the engine's if it has none);
/// with `ignore_if_exists` a volume of that name is the answer.
pub(crate) async fn create_of(
    state: &Arc<AppState>,
    spec: &VolumeSpec,
    ignore_if_exists: bool,
) -> ApiResult<VolumeRecord> {
    if !spec.driver.is_empty() && spec.driver != "local" {
        return Err(ApiError::not_implemented(format!(
            "the volume driver `{}` is not supported",
            spec.driver
        )));
    }
    let svc = &state.volume_service;
    if ignore_if_exists && !spec.name.is_empty() {
        if let Ok(v) = svc.get(&spec.name).await {
            return Ok(record(&v));
        }
    }
    let v = svc
        .create_with(velarx_core::services::CreateVolume {
            name: (!spec.name.is_empty()).then(|| spec.name.clone()),
            labels: spec.labels.clone().into_iter().collect(),
            options: spec.options.clone().into_iter().collect(),
            anonymous: spec.anonymous,
            ..Default::default()
        })
        .await
        .map_err(|e| match e {
            velarx_core::services::VolumeError::AlreadyExists(_) => {
                ApiError::conflict(e.to_string()).with_cause("volume already exists")
            }
            velarx_core::services::VolumeError::InvalidOption(_)
            | velarx_core::services::VolumeError::Parse(_) => ApiError::bad_request(e.to_string()),
            e => e.into(),
        })?;
    state
        .podman
        .events
        .emit(Event::new(EventKind::Volume, "create", "", &v.name).labels(&v.labels));
    Ok(record(&v))
}

/// podman's MatchLabelFilters: every `KEY` or `KEY=VALUE` matches.
fn labels_match(labels: &HashMap<String, String>, specs: &[String]) -> bool {
    specs.iter().all(|s| label_matches(labels, s))
}

fn bool_filter(key: &str, values: &[String]) -> ApiResult<Vec<bool>> {
    values
        .iter()
        .map(|v| match v.to_lowercase().as_str() {
            "true" | "1" => Ok(true),
            "false" | "0" => Ok(false),
            _ => Err(ApiError::bad_request(format!(
                "{v:?} is not a valid value for the {key:?} filter - must be true or false"
            ))),
        })
        .collect()
}

/// The volumes of `all` that the filters of a list (or, with `prune`, of a
/// prune) select, as podman's GenerateVolumeFilters and
/// GeneratePruneVolumeFilters: the filters are ANDed, the values of one are
/// ORed but for the labels; an unknown filter is an error.
pub(super) async fn select(
    svc: &velarx_core::services::VolumeService,
    filters: &Filters,
    all: Vec<Volume>,
    prune: bool,
) -> ApiResult<Vec<Volume>> {
    let created = |v: &Volume| {
        chrono::DateTime::parse_from_rfc3339(&v.created_at)
            .ok()
            .and_then(|t| t.timestamp_nanos_opt())
            .unwrap_or(0)
    };
    // (checked before the first volume: no volume is no reason to accept
    // a filter that is not one)
    for (key, values) in &filters.0 {
        match key.as_str() {
            "label" | "label!" | "after" | "since" => {}
            "until" => {
                if !values
                    .iter()
                    .any(|u| super::events::parse_since(u).is_some())
                {
                    return Err(ApiError::bad_request(format!(
                        "invalid until filter {values:?}"
                    )));
                }
            }
            "anonymous" => {
                bool_filter(key, values)?;
            }
            "dangling" if !prune => {
                bool_filter(key, values)?;
            }
            "name" | "driver" | "scope" | "opt" if !prune => {}
            _ => {
                return Err(
                    ApiError::bad_request(format!("{key:?} is an invalid volume filter"))
                        .with_cause(format!("{key:?} is an invalid volume filter")),
                )
            }
        }
    }
    let mut out = Vec::new();
    'volumes: for v in all {
        for (key, values) in &filters.0 {
            let ok = match key.as_str() {
                "label" => labels_match(&v.labels, values),
                "label!" => !values.iter().any(|s| label_matches(&v.labels, s)),
                "until" => {
                    let until = values
                        .iter()
                        .filter_map(|u| super::events::parse_since(u))
                        .max()
                        .ok_or_else(|| {
                            ApiError::bad_request(format!("invalid until filter {values:?}"))
                        })?;
                    created(&v) < until
                }
                "anonymous" => bool_filter(key, values)?.contains(&v.state.anonymous),
                "after" | "since" => {
                    let mut after = None;
                    for name in values {
                        let other = svc.get(name).await?;
                        let t = created(&other);
                        after = Some(after.map_or(t, |a: i64| a.min(t)));
                    }
                    after.is_some_and(|a| created(&v) > a)
                }
                // podman's StringMatchRegexSlice: the name, or a regular
                // expression that matches it
                "name" if !prune => values.iter().any(|s| {
                    v.name == *s || regex_lite::Regex::new(s).is_ok_and(|r| r.is_match(&v.name))
                }),
                "driver" if !prune => values.iter().any(|s| s == "local"),
                "scope" if !prune => values.contains(&v.scope),
                "opt" if !prune => values.iter().any(|s| {
                    let (k, want) = s.split_once('=').unwrap_or((s, ""));
                    v.options
                        .get(k)
                        .is_some_and(|o| want.is_empty() || o == want)
                }),
                "dangling" if !prune => {
                    let used = !svc.users(&v.name).await?.is_empty();
                    bool_filter(key, values)?.contains(&!used)
                }
                _ => {
                    return Err(ApiError::bad_request(format!(
                        "{key:?} is an invalid volume filter"
                    ))
                    .with_cause(format!("{key:?} is an invalid volume filter")))
                }
            };
            if !ok {
                continue 'volumes;
            }
        }
        out.push(v);
    }
    Ok(out)
}

/// Give the volume another name.
pub(crate) async fn rename_of(state: &Arc<AppState>, name: &str, new_name: &str) -> ApiResult<()> {
    let labels = state
        .volume_service
        .get(name)
        .await
        .map(|v| v.labels)
        .unwrap_or_default();
    state
        .volume_service
        .rename(name, new_name)
        .await
        .map_err(|e| match e {
            velarx_core::services::VolumeError::AlreadyExists(_) => {
                ApiError::conflict(e.to_string())
            }
            velarx_core::services::VolumeError::InUse(_) => ApiError::invalid_state(e.to_string()),
            e => e.into(),
        })?;
    state.podman.events.emit(
        Event::new(EventKind::Volume, "rename", "", new_name)
            .labels(&labels)
            .attr("oldName", name),
    );
    Ok(())
}

/// The volumes `filters` selects.
pub(crate) async fn list_of(state: &AppState, filters: &Filters) -> ApiResult<Vec<VolumeRecord>> {
    let svc = &state.volume_service;
    Ok(select(svc, filters, svc.list().await?, false)
        .await?
        .iter()
        .map(record)
        .collect())
}

pub(crate) async fn inspect_of(state: &AppState, name: &str) -> ApiResult<VolumeRecord> {
    Ok(record(&state.volume_service.get(name).await?))
}

/// The volume is there.
pub(crate) async fn exists_of(state: &AppState, name: &str) -> ApiResult<()> {
    state.volume_service.get(name).await?;
    Ok(())
}

/// Remove the volume; with `force`, the containers that use it go first
/// (given `timeout` seconds to stop, none: their own): podman's warnings of
/// the stops that needed the kill.
pub(crate) async fn remove_of(
    state: &Arc<AppState>,
    name: &str,
    force: bool,
    timeout: Option<u64>,
) -> ApiResult<Vec<String>> {
    let svc = &state.volume_service;
    let mut warnings = Vec::new();
    // (what the event says; a volume that is not whole can be removed too)
    let labels = svc.get(name).await.map(|v| v.labels).unwrap_or_default();
    if force {
        for id in svc.users(name).await? {
            let rec = super::lifecycle::resolve(state, &id).await?;
            warnings.extend(
                super::lifecycle::remove_with_timeout(state, &rec, true, false, timeout).await?,
            );
        }
    }
    if let Err(e) = svc.remove(name, force).await {
        return Err(match e {
            velarx_core::services::VolumeError::InUse(_) => {
                // podman's words: who uses it
                let users = svc.users(name).await.unwrap_or_default();
                ApiError::invalid_state(format!(
                    "volume {name} is being used by the following container(s): {}: volume is being used",
                    users.join(", ")
                ))
            }
            e => e.into(),
        });
    }
    state
        .podman
        .events
        .emit(Event::new(EventKind::Volume, "remove", "", name).labels(&labels));
    Ok(warnings)
}

/// Mount what the options of a volume ask for: where it is.
pub(crate) async fn mount_of(state: &AppState, name: &str) -> ApiResult<String> {
    let path = state.volume_service.mount(name).await?;
    Ok(path.to_string_lossy().into_owned())
}

/// Unmount what [`mount_of`] mounted.
pub(crate) async fn unmount_of(state: &AppState, name: &str) -> ApiResult<()> {
    Ok(state.volume_service.unmount(name).await?)
}

/// Whether a prune takes the named volumes too, and its filters but `all`:
/// podman's NormalizeVolumePruneFilters, the same for libpod and Docker's
/// API.  Only the anonymous ones are candidates of a prune with no filter;
/// `all` (its first value) or any other filter makes candidates of all.  A
/// filter without a value is none.
fn split_all_filter(filters: &Filters) -> ApiResult<(bool, Filters)> {
    let mut all = false;
    let mut rest = Vec::new();
    for (key, values) in filters.0.iter().filter(|(_, values)| !values.is_empty()) {
        if key == "all" {
            all = bool_filter(key, values)?.first() == Some(&true);
        } else {
            rest.push((key.clone(), values.clone()));
        }
    }
    Ok((all || !rest.is_empty(), Filters(rest)))
}

/// Remove the volumes no container uses that `filters` selects: their names and
/// the bytes they had.  Without a filter only the anonymous ones
/// ([`split_all_filter`]).  With `dry_run`, only say which: nothing is removed.
pub(crate) async fn prune_of(
    state: &Arc<AppState>,
    filters: &Filters,
    dry_run: bool,
) -> ApiResult<Vec<(String, i64)>> {
    let (all, filters) = split_all_filter(filters)?;
    prune_volumes(state, &filters, dry_run, all).await
}

/// [`prune_of`] with the choice of the named volumes made by the caller
/// (`system prune --volumes` takes all of them).
pub(crate) async fn prune_volumes(
    state: &Arc<AppState>,
    filters: &Filters,
    dry_run: bool,
    named_too: bool,
) -> ApiResult<Vec<(String, i64)>> {
    check_prune_until(filters)?;
    let svc = &state.volume_service;
    let mut unused = Vec::new();
    // (a volume is listed, then removed by `remove`, which checks that no
    // container uses it but not the anonymous flag again: a volume that
    // became a named one in between, by a rename, may go.  Accepted: the
    // window is that of the list and the volume is unused)
    for v in select(svc, filters, svc.list().await?, true).await? {
        if !named_too && !v.state.anonymous {
            continue;
        }
        if svc.users(&v.name).await?.is_empty() {
            unused.push(v);
        }
    }
    // (before anything is removed: what the volumes had)
    let mountpoints: Vec<_> = unused.iter().map(|v| v.mountpoint.clone()).collect();
    let sizes = tokio::task::spawn_blocking(move || {
        mountpoints
            .iter()
            .map(|p| super::system::dir_usage(p))
            .collect::<Vec<i64>>()
    })
    .await?;
    let mut deleted = Vec::new();
    for (v, size) in unused.into_iter().zip(sizes) {
        if dry_run {
            deleted.push((v.name, size));
        } else if svc.remove(&v.name, false).await.is_ok() {
            state
                .podman
                .events
                .emit(Event::new(EventKind::Volume, "remove", "", &v.name).labels(&v.labels));
            deleted.push((v.name, size));
        }
    }
    Ok(deleted)
}

/// A `Write` that sends what it gets to a response body.
struct ChannelWriter {
    tx: tokio::sync::mpsc::Sender<Result<Bytes, io::Error>>,
    buf: Vec<u8>,
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= 64 * 1024 {
            self.flush()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = Bytes::from(std::mem::take(&mut self.buf));
        self.tx
            .blocking_send(Ok(chunk))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the client is gone"))
    }
}

/// The content of the volume as a tar: nothing is followed, directories
/// have a trailing slash as in the archives of the container engines, and
/// an entry removed while the volume is walked is left out.
pub(crate) fn write_volume_tar(dir: &Path, w: impl Write) -> io::Result<()> {
    use rustix::fs::{openat, FileType, Mode, OFlags};
    use std::os::fd::BorrowedFd;
    use velarx_base::walk::{Visit, Walk};
    use velarx_wire::cp::TreeWriter;
    /// The walk of the volume: the state of a directory is its name in the
    /// archive.  Each entry is a node opened with `O_PATH | O_NOFOLLOW`
    /// and archived from that descriptor, so a name replaced by a link is
    /// not followed.
    struct Tar<'a, W: Write>(TreeWriter<'a, W>);
    impl<W: Write> Visit for Tar<'_, W> {
        type Dir = std::path::PathBuf;

        fn entry(
            &mut self,
            dir: BorrowedFd<'_>,
            name: &std::ffi::OsStr,
            st: &rustix::fs::Stat,
            _: usize,
            prefix: &mut std::path::PathBuf,
        ) -> io::Result<Option<std::path::PathBuf>> {
            let fd = match openat(
                dir,
                name,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                // removed since the directory was read
                Err(rustix::io::Errno::NOENT) => return Ok(None),
                Err(e) => return Err(e.into()),
            };
            let name = prefix.join(name);
            if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                self.0.add_node(fd, &name, true)?;
                return Ok(None);
            }
            let mut with_slash = name.clone().into_os_string();
            with_slash.push("/");
            self.0.add_node(fd, Path::new(&with_slash), true)?;
            Ok(Some(name))
        }
    }
    let mut b = tar::Builder::new(w);
    Walk {
        max_depth: velarx_base::tree::MAX_DEPTH,
        sorted: true,
        skip_gone: true,
        lenient: false,
    }
    .run(
        velarx_base::tree::open_root(dir)?,
        std::path::PathBuf::new(),
        &mut Tar(TreeWriter {
            builder: &mut b,
            ids: None,
            links: Default::default(),
        }),
    )?;
    b.into_inner()?.flush()
}

/// The content of a volume as the body of a response.
pub(crate) fn export_stream(dir: std::path::PathBuf) -> crate::api::ops::ByteStream {
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tokio::task::spawn_blocking(move || {
        let w = ChannelWriter {
            tx: tx.clone(),
            buf: Vec::new(),
        };
        if let Err(e) = write_volume_tar(&dir, w) {
            // the stream started: the client sees a truncated tar
            let _ = tx.blocking_send(Err(e));
        }
    });
    Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx))
}

/// The content of the volume `name` as a tar.
pub(crate) async fn export_of(
    state: &AppState,
    name: &str,
) -> ApiResult<crate::api::ops::ByteStream> {
    // (what its options mount is its content: a volume no container mounted
    // yet has an empty directory)
    Ok(export_stream(state.volume_service.mount(name).await?))
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Open the directory `name` of `dir`, creating it when it is missing; a
/// symlink or anything else that is not a directory is refused.
fn enter_dir(dir: &OwnedFd, name: &std::ffi::OsStr) -> io::Result<OwnedFd> {
    use rustix::fs::{mkdirat, openat, Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(rustix::io::Errno::NOENT) => {
            mkdirat(dir, name, Mode::from_raw_mode(0o755))?;
            openat(dir, name, flags, Mode::empty()).map_err(io::Error::from)
        }
        // A symlink (ELOOP) or a file (ENOTDIR) where the archive needs a
        // directory: the archive is refused, not the server at fault.
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => Err(invalid(format!(
            "{} in the archive is not a directory",
            name.to_string_lossy()
        ))),
        Err(e) => Err(io::Error::from(e)),
    }
}

/// Remove what is at `name` unless it is a directory.
fn clear_leaf(dir: &OwnedFd, name: &std::ffi::OsStr) -> io::Result<()> {
    use rustix::fs::{statat, unlinkat, AtFlags, FileType};
    match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
                return Err(invalid("a directory is replaced by a file"));
            }
            unlinkat(dir, name, AtFlags::empty()).map_err(io::Error::from)
        }
        Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(e) => Err(io::Error::from(e)),
    }
}

/// Give a file the owner the archive says, as `tar -x` does for root.  Ids that
/// the daemon cannot give (not mapped in its user namespace, or no privilege)
/// leave the file with the owner of the daemon.
fn give(fd: impl std::os::fd::AsFd, owner: (Option<u32>, Option<u32>)) {
    let (uid, gid) = owner_ids(owner);
    if let Err(e) = rustix::fs::fchown(fd, uid, gid) {
        tracing::debug!("volume import: the owner is not set: {e}");
    }
}

fn give_link(dir: &OwnedFd, name: &std::ffi::OsStr, owner: (Option<u32>, Option<u32>)) {
    let (uid, gid) = owner_ids(owner);
    if let Err(e) = rustix::fs::chownat(dir, name, uid, gid, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
    {
        tracing::debug!("volume import: the owner of {name:?} is not set: {e}");
    }
}

/// The ids of an owner, `(uid_t)-1` meaning no change: it is filtered out.
fn owner_ids(
    owner: (Option<u32>, Option<u32>),
) -> (Option<rustix::fs::Uid>, Option<rustix::fs::Gid>) {
    (
        owner
            .0
            .filter(|u| *u != u32::MAX)
            .map(rustix::fs::Uid::from_raw),
        owner
            .1
            .filter(|g| *g != u32::MAX)
            .map(rustix::fs::Gid::from_raw),
    )
}

/// Extract a tar below `dest`.  Every component is opened with O_NOFOLLOW
/// from the directory before it, so no symlink of the archive (or one that
/// is in the volume) is followed, and `..` and absolute names are refused.
pub(crate) fn extract_tar(dest: &Path, reader: impl Read) -> io::Result<()> {
    use rustix::fs::{fchmod, openat, symlinkat, AtFlags, FileType, Mode, OFlags, ResolveFlags};
    use tar::EntryType;

    let root = rustix::fs::open(
        dest,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut ar = velarx_wire::sparse::archive(reader);
    for entry in ar.entries()? {
        let mut e = entry?;
        let path = velarx_wire::sparse::path(&mut e)?;
        let mut names = Vec::new();
        for c in path.components() {
            match c {
                Component::Normal(n) => names.push(n.to_os_string()),
                Component::CurDir => {}
                _ => return Err(invalid(format!("invalid path in the archive: {path:?}"))),
            }
        }
        let Some((leaf, parents)) = names.split_last() else {
            continue;
        };
        let mut dir = rustix::io::dup(&root)?;
        for p in parents {
            dir = enter_dir(&dir, p)?;
        }
        let mode = e.header().mode().unwrap_or(0o644) & 0o7777;
        let xattrs = velarx_wire::cp::entry_xattrs(&mut e)?;
        // (after the owner, whose change clears a capability, and before the
        // mode, which may not let a user write)
        let set_xattrs = |at: &Path| velarx_wire::cp::set_xattrs(at, true, &xattrs, &path);
        let owner = (
            e.header().uid().ok().and_then(|u| u32::try_from(u).ok()),
            e.header().gid().ok().and_then(|g| u32::try_from(g).ok()),
        );
        match e.header().entry_type() {
            EntryType::Directory => {
                let sub = enter_dir(&dir, leaf)?;
                give(&sub, owner);
                set_xattrs(&velarx_sys::fd::proc_path(&sub))?;
                fchmod(&sub, Mode::from_raw_mode(mode))?;
            }
            EntryType::Regular | EntryType::Continuous | EntryType::GNUSparse => {
                clear_leaf(&dir, leaf)?;
                let fd = openat(
                    &dir,
                    leaf,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )?;
                let mut f = std::fs::File::from(fd);
                velarx_wire::sparse::copy(&mut e, &mut f, velarx_wire::sparse::MAX_REAL_SIZE)?;
                give(&f, owner);
                set_xattrs(&velarx_sys::fd::proc_path(&f))?;
                fchmod(&f, Mode::from_raw_mode(mode))?;
            }
            EntryType::Symlink => {
                let target = e
                    .link_name()?
                    .ok_or_else(|| invalid("a symlink without a target"))?
                    .into_owned();
                clear_leaf(&dir, leaf)?;
                symlinkat(&target, &dir, leaf)?;
                give_link(&dir, leaf, owner);
            }
            // (a file with several names, as `volume export` writes it: the
            // name before it, looked up with no link in the way; a symbolic
            // link has several names too, and is linked itself)
            EntryType::Link => {
                let target = e
                    .link_name()?
                    .ok_or_else(|| invalid("a hard link without a target"))?
                    .into_owned();
                let file = rustix::fs::openat2(
                    &root,
                    &target,
                    OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                    ResolveFlags::BENEATH
                        | ResolveFlags::NO_SYMLINKS
                        | ResolveFlags::NO_MAGICLINKS
                        | ResolveFlags::NO_XDEV,
                )
                .map_err(|e| {
                    invalid(format!(
                        "the hard link {path:?} of the archive to {target:?}: {e}"
                    ))
                })?;
                // (the name is one of the file already, as the second entry
                // of `tar cf v.tar f f`: removing it could remove the last)
                let st = rustix::fs::fstat(&file)?;
                if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
                    return Err(invalid(format!(
                        "the hard link {path:?} of the archive to {target:?}: a directory"
                    )));
                }
                let there = rustix::fs::statat(&dir, leaf, AtFlags::SYMLINK_NOFOLLOW);
                if there.is_ok_and(|t| (t.st_dev, t.st_ino) == (st.st_dev, st.st_ino)) {
                    continue;
                }
                clear_leaf(&dir, leaf)?;
                rustix::fs::linkat(
                    rustix::fs::CWD,
                    velarx_sys::fd::proc_path(&file),
                    &dir,
                    leaf,
                    AtFlags::SYMLINK_FOLLOW,
                )?;
            }
            EntryType::XGlobalHeader | EntryType::XHeader => {}
            t => {
                return Err(invalid(format!(
                    "unsupported entry type {t:?} in the archive"
                )))
            }
        }
    }
    Ok(())
}

/// Extract the tar in the body of a request into a volume.  An archive
/// that is not valid is `InvalidData`.
pub(crate) async fn import_stream(
    mountpoint: &Path,
    mut data: crate::api::ops::ByteStream,
) -> io::Result<()> {
    // The archive is staged next to the volumes: /tmp is a small tmpfs.
    let parent = mountpoint
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| mountpoint.to_path_buf());
    let staged = tokio::task::spawn_blocking(move || tempfile::tempfile_in(parent))
        .await
        .map_err(io::Error::other)??;
    let mut file = tokio::fs::File::from_std(staged);
    // (what is not a tar archive is refused at its first block)
    let mut guard =
        velarx_content::archive::guard::Guard::new(velarx_content::archive::guard::Accept::Tar);
    while let Some(chunk) = data.next().await {
        let chunk = chunk.map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("read the archive: {e}"))
        })?;
        guard.feed(&chunk)?;
        file.write_all(&chunk).await?;
    }
    guard.end()?;
    file.flush().await?;
    let mut file = file.into_std().await;
    let dest = mountpoint.to_path_buf();
    tokio::task::spawn_blocking(move || {
        use std::io::Seek;
        file.rewind()?;
        extract_tar(&dest, io::BufReader::new(file))
    })
    .await
    .map_err(io::Error::other)?
}

/// Extract the tar `input` into the volume `name`.
pub(crate) async fn import_of(
    state: &AppState,
    name: &str,
    input: crate::api::ops::ByteStream,
) -> ApiResult<()> {
    let dir = state.volume_service.mount(name).await?;
    import_stream(&dir, input)
        .await
        .map_err(|e| match e.kind() {
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
                ApiError::bad_request(e.to_string())
            }
            _ => ApiError::internal(e.to_string()),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The dangling filter fails when the users of a volume cannot be
    /// read: it does not take every volume for an unused one.
    #[tokio::test]
    async fn a_failed_read_of_the_users_fails_the_dangling_filter() {
        use crate::api::podman::test_store;
        let dir = tempfile::tempdir().unwrap();
        let state = test_store::state_in(dir.path()).await;
        state
            .volume_service
            .create(
                "v1",
                velarx_core::services::VolumeDriver::Local,
                Default::default(),
                Default::default(),
            )
            .await
            .unwrap();
        let dangling = Filters(vec![("dangling".into(), vec!["true".into()])]);
        assert_eq!(list_of(&state, &dangling).await.unwrap().len(), 1);
        test_store::alter(&state, "ALTER TABLE containers RENAME TO gone");
        let e = list_of(&state, &dangling).await.unwrap_err();
        assert!(e.message.contains("no such table"), "{}", e.message);
    }

    /// A prune takes the unused anonymous volumes, and the named ones only
    /// with `all`; what a prune with `all` would remove is the same list
    /// as a dry run says.
    #[tokio::test]
    async fn a_prune_takes_the_anonymous_volumes_unless_all() {
        use crate::api::podman::test_store;
        use velarx_core::services::CreateVolume;
        let dir = tempfile::tempdir().unwrap();
        let state = test_store::state_in(dir.path()).await;
        for (name, anonymous) in [("named", false), ("anon", true)] {
            state
                .volume_service
                .create_with(CreateVolume {
                    name: Some(name.into()),
                    anonymous,
                    ..Default::default()
                })
                .await
                .unwrap();
        }
        let names = |r: Vec<(String, i64)>| r.into_iter().map(|(n, _)| n).collect::<Vec<_>>();
        let none = Filters(Vec::new());
        let all = Filters(vec![("all".into(), vec!["true".into()])]);
        assert_eq!(
            names(prune_of(&state, &none, true).await.unwrap()),
            ["anon"]
        );
        let mut both = names(prune_of(&state, &all, true).await.unwrap());
        both.sort();
        assert_eq!(both, ["anon", "named"]);
        // a dry run removed nothing
        assert_eq!(list_of(&state, &none).await.unwrap().len(), 2);
        assert_eq!(
            names(prune_of(&state, &none, false).await.unwrap()),
            ["anon"]
        );
        assert!(exists_of(&state, "named").await.is_ok());
        assert!(exists_of(&state, "anon").await.is_err());
        // another filter makes candidates of the named ones too, as podman's
        // API: only those it selects go
        let other = Filters(vec![("label".into(), vec!["nosuch".into()])]);
        assert!(prune_of(&state, &other, false).await.unwrap().is_empty());
        // (`label!=keep*` is podman's pattern)
        let keep = VolumeSpec {
            name: "kept".into(),
            labels: [("keep-this".to_string(), String::new())].into(),
            ..Default::default()
        };
        create_of(&state, &keep, false).await.unwrap();
        let not = Filters(vec![("label!".into(), vec!["keep*".into()])]);
        assert_eq!(
            names(prune_of(&state, &not, true).await.unwrap()),
            ["named"]
        );
        remove_of(&state, "kept", false, None).await.unwrap();
        // (with `anonymous`, the command's, they are not)
        let label = || ("label!".to_string(), vec!["nosuch".to_string()]);
        let anonymous = Filters(vec![
            label(),
            ("anonymous".into(), vec!["true".into()]),
            ("all".into(), vec!["false".into()]),
        ]);
        assert!(prune_of(&state, &anonymous, false)
            .await
            .unwrap()
            .is_empty());
        assert!(exists_of(&state, "named").await.is_ok());
        let label = Filters(vec![label()]);
        assert_eq!(
            names(prune_of(&state, &label, false).await.unwrap()),
            ["named"]
        );
    }

    /// A volume created without a name is anonymous (a prune takes it), one
    /// with a name is not; the events of both have their labels.
    #[tokio::test]
    async fn a_volume_without_a_name_is_anonymous() {
        use crate::api::podman::test_store;
        let dir = tempfile::tempdir().unwrap();
        let state = test_store::state_in(dir.path()).await;
        let spec = |name: &str| VolumeSpec {
            name: name.into(),
            labels: [("l".to_string(), "v".to_string())].into(),
            ..Default::default()
        };
        let anon = create_of(&state, &spec(""), false).await.unwrap();
        assert!(anon.anonymous);
        assert!(
            !create_of(&state, &spec("n"), false)
                .await
                .unwrap()
                .anonymous
        );
        let gone = prune_of(&state, &Filters(Vec::new()), false).await.unwrap();
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].0, anon.name);
        rename_of(&state, "n", "m").await.unwrap();
        remove_of(&state, "m", false, None).await.unwrap();
        let (events, _) = state.podman.events.subscribe();
        assert_eq!(events.len(), 5);
        for e in events {
            assert_eq!(e.attributes["l"], "v", "{} {}", e.action, e.name);
        }
    }

    /// A volume whose file has no `anonymous` field is a named one: kept
    /// without `all`.
    #[tokio::test]
    async fn a_volume_without_the_anonymous_field_is_kept_without_all() {
        use crate::api::podman::test_store;
        use velarx_core::services::CreateVolume;
        let dir = tempfile::tempdir().unwrap();
        let state = test_store::state_in(dir.path()).await;
        let v = state
            .volume_service
            .create_with(CreateVolume {
                name: Some("old".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        let file = v.mountpoint.parent().unwrap().join("volume.json");
        let mut json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        json["state"].as_object_mut().unwrap().remove("anonymous");
        std::fs::write(&file, serde_json::to_vec(&json).unwrap()).unwrap();
        let none = Filters(Vec::new());
        assert!(prune_of(&state, &none, false).await.unwrap().is_empty());
        assert!(exists_of(&state, "old").await.is_ok());
    }

    #[test]
    fn the_all_filter_of_a_prune_widens_it_to_the_named_volumes() {
        let filters = |all: &[&str]| {
            Filters(vec![
                ("label".to_string(), vec!["a=b".to_string()]),
                (
                    "all".to_string(),
                    all.iter().map(|s| s.to_string()).collect(),
                ),
            ])
        };
        for (given, named) in [
            (vec!["true"], true),
            (vec!["1"], true),
            (vec!["false"], false),
            // (podman reads the first value)
            (vec!["false", "true"], false),
            (vec![], false),
        ] {
            let mut f = filters(&given);
            // (any other filter widens it too)
            let (all, rest) = split_all_filter(&f).unwrap();
            assert!(all, "{given:?}");
            assert_eq!(rest.0.len(), 1);
            assert_eq!(rest.0[0].0, "label");
            // but not one without a value
            f.0[0].1.clear();
            let (all, rest) = split_all_filter(&f).unwrap();
            assert_eq!(all, named, "{given:?}");
            assert!(rest.0.is_empty());
        }
        assert!(split_all_filter(&filters(&["maybe"])).is_err());
        assert!(!split_all_filter(&Filters(Vec::new())).unwrap().0);
    }

    fn tar_with(f: impl FnOnce(&mut tar::Builder<Vec<u8>>)) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        f(&mut b);
        b.into_inner().unwrap_or_default()
    }

    fn file(b: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8]) {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, name, data).unwrap();
    }

    #[test]
    fn the_record_of_a_volume() {
        let v = Volume {
            name: "v".into(),
            driver: VolumeDriver::Local,
            mountpoint: "/x/v".into(),
            labels: std::collections::HashMap::from([("k".to_string(), "x".to_string())]),
            options: std::collections::HashMap::new(),
            created_at: "2026-01-02T03:04:05Z".into(),
            scope: "local".into(),
            state: Default::default(),
        };
        let r = record(&v);
        assert_eq!(r.labels["k"], "x");
        assert_eq!(r.created_ns, 1_767_323_045_000_000_000);
        assert_eq!(r.driver, "local");
        assert_eq!(r.mountpoint, "/x/v");
    }

    #[test]
    fn extract_creates_files_and_dirs() {
        let d = tempfile::tempdir().unwrap();
        let t = tar_with(|b| {
            file(b, "sub/f", b"data");
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            b.append_link(&mut h, "link", "sub/f").unwrap();
        });
        extract_tar(d.path(), &t[..]).unwrap();
        assert_eq!(std::fs::read(d.path().join("sub/f")).unwrap(), b"data");
        assert_eq!(
            std::fs::read_link(d.path().join("link")).unwrap(),
            Path::new("sub/f")
        );
    }

    #[test]
    fn extract_refuses_escapes() {
        let d = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        // a symlink to the outside, then a file through it
        let t = tar_with(|b| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            b.append_link(&mut h, "esc", out.path()).unwrap();
            file(b, "esc/pwned", b"x");
        });
        let e = extract_tar(d.path(), &t[..]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        assert!(!out.path().join("pwned").exists());

        // `..` and absolute names cannot be written with the tar builder
        let mut raw = tar_with(|b| file(b, "aaaa", b"x"));
        raw[..4].copy_from_slice(b"/etc");
        // the checksum is wrong now; fix it
        let sum: u32 = raw[..512]
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    b' ' as u32
                } else {
                    *b as u32
                }
            })
            .sum();
        let s = format!("{sum:06o}\0 ");
        raw[148..156].copy_from_slice(s.as_bytes());
        assert!(extract_tar(d.path(), &raw[..]).is_err());
    }

    #[test]
    fn extract_replaces_a_symlink_leaf_without_following_it() {
        let d = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        std::fs::write(out.path().join("t"), "orig").unwrap();
        std::os::unix::fs::symlink(out.path().join("t"), d.path().join("f")).unwrap();
        let t = tar_with(|b| file(b, "f", b"new"));
        extract_tar(d.path(), &t[..]).unwrap();
        assert_eq!(std::fs::read(out.path().join("t")).unwrap(), b"orig");
        assert_eq!(std::fs::read(d.path().join("f")).unwrap(), b"new");
    }

    #[test]
    fn export_has_no_root_entry() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        std::fs::write(d.path().join("sub/f"), "x").unwrap();
        std::os::unix::fs::symlink("sub/f", d.path().join("link")).unwrap();
        let mut out = Vec::new();
        write_volume_tar(d.path(), &mut out).unwrap();
        let mut ar = tar::Archive::new(&out[..]);
        let mut names: Vec<String> = ar
            .entries()
            .unwrap()
            .map(|e| String::from_utf8_lossy(&e.unwrap().path_bytes()).into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["link", "sub/", "sub/f"]);
    }

    /// The entries of a tar, as `kind path mode uid gid link content`.
    fn listing(tar: &[u8]) -> Vec<String> {
        let mut ar = tar::Archive::new(tar);
        ar.entries()
            .unwrap()
            .map(|e| {
                let mut e = e.unwrap();
                let h = e.header().clone();
                let mut content = Vec::new();
                e.read_to_end(&mut content).unwrap();
                format!(
                    "{:?} {} {:o} {} {} {:?} {:?}",
                    h.entry_type(),
                    String::from_utf8_lossy(&e.path_bytes()),
                    h.mode().unwrap(),
                    h.uid().unwrap(),
                    h.gid().unwrap(),
                    e.link_name_bytes()
                        .map(|l| String::from_utf8_lossy(&l).into_owned()),
                    String::from_utf8_lossy(&content),
                )
            })
            .collect()
    }

    #[test]
    fn export_of_every_kind_of_entry() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "host").unwrap();
        let p = |n: &str| d.path().join(n);
        std::fs::create_dir(p("dir")).unwrap();
        std::fs::set_permissions(p("dir"), std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::write(p("dir/file"), "data").unwrap();
        std::fs::set_permissions(p("dir/file"), std::fs::Permissions::from_mode(0o4755)).unwrap();
        std::fs::hard_link(p("dir/file"), p("hard")).unwrap();
        symlink("dir/file", p("rel")).unwrap();
        symlink(outside.path().join("secret"), p("abs")).unwrap();
        symlink("dir", p("todir")).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            p("fifo"),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o640),
            0,
        )
        .unwrap();
        let _sock = std::os::unix::net::UnixListener::bind(p("sock")).unwrap();
        let mut out = Vec::new();
        write_volume_tar(d.path(), &mut out).unwrap();
        // (a socket is left out)
        let (uid, gid) = (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        );
        let host = outside.path().join("secret");
        let host = host.display();
        let want = [
            format!("Symlink abs 777 {uid} {gid} Some(\"{host}\") \"\""),
            format!("Directory dir/ 750 {uid} {gid} None \"\""),
            format!("Regular dir/file 4755 {uid} {gid} None \"data\""),
            format!("Fifo fifo 640 {uid} {gid} None \"\""),
            // (a hard link is a link to the first name of the file)
            format!("Link hard 4755 {uid} {gid} Some(\"dir/file\") \"\""),
            format!("Symlink rel 777 {uid} {gid} Some(\"dir/file\") \"\""),
            format!("Symlink todir 777 {uid} {gid} Some(\"dir\") \"\""),
        ];
        // the content of the host file is nowhere: a link is a link
        assert_eq!(listing(&out), want);
    }

    /// A file with two names comes back from its export with both, and a
    /// hard link of an archive names nothing outside the volume.
    #[test]
    fn the_hard_links_of_an_export_are_imported() {
        use std::os::unix::fs::MetadataExt;
        let from = tempfile::tempdir().unwrap();
        std::fs::create_dir(from.path().join("sub")).unwrap();
        std::fs::write(from.path().join("a"), "data").unwrap();
        std::fs::hard_link(from.path().join("a"), from.path().join("sub/b")).unwrap();
        let mut tar = Vec::new();
        write_volume_tar(from.path(), &mut tar).unwrap();
        let to = tempfile::tempdir().unwrap();
        extract_tar(to.path(), &tar[..]).unwrap();
        let ino = |n: &str| std::fs::metadata(to.path().join(n)).unwrap().ino();
        assert_eq!(std::fs::read(to.path().join("sub/b")).unwrap(), b"data");
        assert_eq!(ino("a"), ino("sub/b"));

        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret");
        std::fs::write(&secret, "host").unwrap();
        std::os::unix::fs::symlink(outside.path(), to.path().join("out")).unwrap();
        for target in [secret.as_path(), Path::new("out/secret")] {
            let t = tar_with(|b| {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Link);
                h.set_size(0);
                b.append_link(&mut h, "got", target).unwrap();
            });
            extract_tar(to.path(), &t[..]).expect_err("a link to a file of the host");
            assert!(!to.path().join("got").exists());
        }
    }

    /// The second name of a symbolic link, as GNU tar and podman write it,
    /// is another name of the link, wherever it leads; an entry that links
    /// a file to itself (`tar cf v.tar f f`) leaves the file there.
    #[test]
    fn a_hard_link_to_a_symlink_or_to_itself_is_imported() {
        use std::os::unix::fs::MetadataExt;
        let to = tempfile::tempdir().unwrap();
        let t = tar_with(|b| {
            let link = |b: &mut tar::Builder<_>, kind, name: &str, target: &str| {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(kind);
                h.set_size(0);
                b.append_link(&mut h, name, target).unwrap();
            };
            file(b, "f", b"data");
            link(b, tar::EntryType::Link, "f", "f");
            link(b, tar::EntryType::Symlink, "s", "/etc/passwd");
            link(b, tar::EntryType::Link, "s2", "s");
            file(b, "last", b"x");
        });
        extract_tar(to.path(), &t[..]).unwrap();
        let at = |n: &str| to.path().join(n);
        assert_eq!(std::fs::read(at("f")).unwrap(), b"data");
        let ino = |n: &str| std::fs::symlink_metadata(at(n)).unwrap().ino();
        assert_eq!(ino("s"), ino("s2"));
        assert_eq!(
            std::fs::read_link(at("s2")).unwrap(),
            Path::new("/etc/passwd")
        );
        assert!(at("last").exists());
        // a link to a directory, or to nothing: an error that names both,
        // and the file of that name stays
        std::fs::create_dir(at("dir")).unwrap();
        for target in ["dir", "nothing"] {
            let t = tar_with(|b| {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Link);
                h.set_size(0);
                b.append_link(&mut h, "f", target).unwrap();
            });
            let e = extract_tar(to.path(), &t[..]).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
            let e = e.to_string();
            assert!(e.contains("\"f\"") && e.contains(target), "{e}");
            assert_eq!(std::fs::read(at("f")).unwrap(), b"data", "{target}");
        }
    }

    /// The xattrs of the files of a volume are in its export and in what
    /// is made of it; an archive sets none of the host's.
    #[test]
    fn the_xattrs_of_a_volume_are_exported_and_imported() {
        use rustix::fs::{lgetxattr, setxattr, XattrFlags};
        let from = tempfile::tempdir().unwrap();
        std::fs::write(from.path().join("f"), "data").unwrap();
        let f = from.path().join("f");
        if setxattr(&f, "user.k", b"v", XattrFlags::empty()).is_err() {
            eprintln!("skipped: no user xattrs here");
            return;
        }
        let mut tar = Vec::new();
        write_volume_tar(from.path(), &mut tar).unwrap();
        let to = tempfile::tempdir().unwrap();
        extract_tar(to.path(), &tar[..]).unwrap();
        let get = |f: &str, n: &str| {
            let mut v = [0u8; 16];
            let n = lgetxattr(to.path().join(f), n, &mut v).ok()?;
            Some(v[..n].to_vec())
        };
        assert_eq!(get("f", "user.k").as_deref(), Some(&b"v"[..]));
        let t = tar_with(|b| {
            let records = ["trusted.t", "user.overlay.redirect", "user.fine"]
                .map(|n| (format!("SCHILY.xattr.{n}"), b"/x"));
            b.append_pax_extensions(records.iter().map(|(k, v)| (k.as_str(), &v[..])))
                .unwrap();
            file(b, "g", b"x");
        });
        extract_tar(to.path(), &t[..]).unwrap();
        assert_eq!(get("g", "trusted.t"), None);
        assert_eq!(get("g", "user.overlay.redirect"), None);
        assert_eq!(get("g", "user.fine").as_deref(), Some(&b"/x"[..]));
    }
}
