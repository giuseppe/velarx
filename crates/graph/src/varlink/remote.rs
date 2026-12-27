// SPDX-License-Identifier: Apache-2.0
//! The driver of a store in another process: each call of the traits is a
//! call of `org.velarx.Storage`, blocking, on a connection of its own while it
//! runs (connections are made as calls need them, and kept for the next).

use super::*;
use crate::{
    Collected, ContainerRoots, DriverResult, FilesChecked, Keep, LayerRef, LayerStore, Mountable,
    MountsRequest, Problem, Roots, Swept, WritableOptions, WritablePaths,
};
use serde::de::DeserializeOwned;
use std::collections::{HashMap, HashSet};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Mutex;
use velarx_base::sync::Locked;
use velarx_types::digest::Algorithm;
use velarx_wire::varlink::{CallError, Conn};

/// How a new connection to the store is made.
enum Dial {
    /// On its socket.
    Socket(PathBuf),
    /// By `Connect` on the first one, which no other call uses (a store
    /// started for this process, whose only socket is the end of a pair).
    Connect(Mutex<Conn>),
}

/// A store reached over `org.velarx.Storage`.
pub struct Remote {
    info: Info,
    /// The tenant every connection claims, and what the store said at the
    /// first claim.
    tenant: String,
    claim: Claim,
    dial: Dial,
    idle: Mutex<Vec<Conn>>,
    /// The process of a store started for this one (after the connections:
    /// the fields are dropped in order).
    _child: Option<Started>,
}

/// A connection with the limits of the interface.
fn conn(stream: UnixStream) -> Conn {
    let mut c = Conn::from_stream(stream);
    c.set_max_message(MAX_MESSAGE);
    c.set_max_fds(velarx_wire::varlink::MAX_MESSAGE_FDS);
    c
}

/// Why an exchange failed: the connection is gone, or the store answered an
/// error.
pub enum Failed {
    Conn(String),
    Answer(DriverError),
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failed::Conn(m) => f.write_str(m),
            Failed::Answer(e) => std::fmt::Display::fmt(e, f),
        }
    }
}

#[derive(Deserialize)]
struct Head {
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct Body<T> {
    parameters: Option<T>,
}

#[derive(Deserialize)]
struct FailedParameters {
    failure: Failure,
}

/// The call `method` with `parameters` and `fds` on `c`, and its answer.
fn exchange<R: DeserializeOwned>(
    c: &mut Conn,
    driver: &str,
    method: &str,
    parameters: &impl Serialize,
    fds: &[BorrowedFd<'_>],
) -> Result<(R, Vec<OwnedFd>), Failed> {
    let lost = |e: String| Failed::Conn(format!("{method}: {e}"));
    c.call(&format!("{INTERFACE}.{method}"), parameters, false, fds)
        .map_err(|e| lost(e.to_string()))?;
    let bytes = c.message().map_err(|e: CallError| lost(e.to_string()))?;
    let fds = c.take_fds();
    Ok((answer(driver, method, &bytes)?, fds))
}

/// What the store `driver` answered to `method` in the message `bytes`: the
/// parameters of its reply, or the error it answered.
pub fn answer<R: DeserializeOwned>(driver: &str, method: &str, bytes: &[u8]) -> Result<R, Failed> {
    let lost = |e: String| Failed::Conn(format!("{method}: {e}"));
    let bad = |e: serde_json::Error| lost(format!("an answer: {e}"));
    let head: Head = serde_json::from_slice(bytes).map_err(bad)?;
    match head.error {
        Some(e) if e == format!("{INTERFACE}.Failed") => {
            let b: Body<FailedParameters> = serde_json::from_slice(bytes).map_err(bad)?;
            let failure = b
                .parameters
                .ok_or_else(|| lost("a failure without its parameters".into()))?;
            Err(Failed::Answer(failure.failure.into_error(driver)))
        }
        Some(e) => Err(Failed::Answer(DriverError::storage(
            driver,
            format!("{method}: {e}"),
        ))),
        None => {
            let b: Body<R> = serde_json::from_slice(bytes).map_err(bad)?;
            match b.parameters {
                Some(r) => Ok(r),
                // (a reply of no fields may have no parameters)
                None => serde_json::from_slice(b"{}").map_err(bad),
            }
        }
    }
}

/// The parameters of a call that has none.
#[derive(Serialize)]
struct No {}

/// Ask the store on `c` who it is: a store that speaks another version of
/// the interface is refused, with both versions said.
fn info(c: &mut Conn) -> std::io::Result<Info> {
    let (info, _): (Info, _) = exchange(c, "the store", "GetInfo", &No {}, &[])
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    if info.proto != PROTO {
        return Err(std::io::Error::other(format!(
            "the store {} speaks {INTERFACE} version {}, and this velarx speaks version {PROTO}",
            info.name, info.proto
        )));
    }
    Ok(info)
}

/// Name `tenant` to the store on `c`: the first call after `GetInfo`.
fn claim(c: &mut Conn, name: &str, tenant: &str) -> DriverResult<Claim> {
    #[derive(Serialize)]
    struct P<'a> {
        tenant: &'a str,
    }
    exchange::<Claim>(c, name, "Claim", &P { tenant }, &[])
        .map(|(claim, _)| claim)
        .map_err(|e| match e {
            Failed::Conn(m) => DriverError::storage(name, format!("the store {name}: {m}")),
            Failed::Answer(e) => e,
        })
}

/// What the store at the other end of `stream` says of itself, as the
/// engine asks it first: a store of another version is refused, both said.
/// No tenant is claimed.
pub fn probe(stream: UnixStream) -> std::io::Result<Info> {
    info(&mut conn(stream))
}

impl Remote {
    /// The store that serves on the socket `path`, for the tenant `tenant`.
    pub fn connect(path: &Path, tenant: &str) -> std::io::Result<Self> {
        let mut first = conn(UnixStream::connect(path)?);
        let info = info(&mut first)?;
        let claimed = claim(&mut first, &info.name, tenant).map_err(DriverError::into_io)?;
        Ok(Self::with(
            info,
            tenant,
            claimed,
            Dial::Socket(path.to_path_buf()),
            vec![first],
            None,
        ))
    }

    /// The store `command` (its absolute path and its arguments, no shell)
    /// started for this process, for the tenant `tenant`: the connection to
    /// it is its descriptor 3, nothing is added to its arguments, its
    /// environment is empty and its standard error is this process's.
    pub fn start(command: &[String], tenant: &str) -> std::io::Result<Self> {
        let (program, args) = command
            .split_first()
            .ok_or_else(|| std::io::Error::other("an empty command"))?;
        let (ours, theirs) = UnixStream::pair()?;
        let mut cmd = std::process::Command::new(program);
        cmd.args(args)
            .env_clear()
            .current_dir("/")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null());
        velarx_sys::spawn::pass_fds(
            &mut cmd,
            std::os::fd::AsRawFd::as_raw_fd(&theirs),
            Vec::new(),
        );
        let child = cmd
            .spawn()
            .map_err(|e| std::io::Error::new(e.kind(), format!("start {program}: {e}")))?;
        drop(theirs);
        Self::on(ours, Some(child), tenant)
    }

    /// The store on the connected socket `stream`, the first of its
    /// connections, for the tenant `tenant`; `child` is its process, when it
    /// was started for this one.  The connections it hands out work for the
    /// same tenant.
    pub fn on(
        stream: UnixStream,
        child: Option<std::process::Child>,
        tenant: &str,
    ) -> std::io::Result<Self> {
        let mut first = conn(stream);
        let info = info(&mut first)?;
        let claimed = claim(&mut first, &info.name, tenant).map_err(DriverError::into_io)?;
        Ok(Self::with(
            info,
            tenant,
            claimed,
            Dial::Connect(Mutex::new(first)),
            Vec::new(),
            child,
        ))
    }

    fn with(
        info: Info,
        tenant: &str,
        claim: Claim,
        dial: Dial,
        idle: Vec<Conn>,
        child: Option<std::process::Child>,
    ) -> Self {
        Self {
            info: Info {
                capabilities: over_the_wire(info.capabilities),
                ..info
            },
            tenant: tenant.to_string(),
            claim,
            dial,
            idle: Mutex::new(idle),
            _child: child.map(Started),
        }
    }

    /// What the store said when this engine claimed its tenant: the id of
    /// the store, and the generation of the tenant.
    pub fn claimed(&self) -> &Claim {
        &self.claim
    }

    /// A connection no call uses.
    fn take(&self) -> Result<Conn, String> {
        if let Some(c) = self.idle.locked().pop() {
            return Ok(c);
        }
        match &self.dial {
            Dial::Socket(path) => {
                let mut c = UnixStream::connect(path)
                    .map(conn)
                    .map_err(|e| format!("connect to {}: {e}", path.display()))?;
                let name = self.name();
                let claimed = claim(&mut c, name, &self.tenant).map_err(|e| e.to_string())?;
                if claimed.store != self.claim.store {
                    return Err(format!(
                        "the store at {} is another store (id {}) than the one this \
                         engine started with (id {})",
                        path.display(),
                        claimed.store,
                        self.claim.store
                    ));
                }
                Ok(c)
            }
            Dial::Connect(control) => {
                let mut control = control.locked();
                let (_, mut fds): (Opened, _) =
                    exchange(&mut control, self.name(), "Connect", &No {}, &[])
                        .map_err(|e| e.to_string())?;
                let fd = fds.pop().ok_or("Connect: no connection in the answer")?;
                Ok(conn(UnixStream::from(fd)))
            }
        }
    }

    /// The call `method` and its answer, with the descriptors of each.
    fn call<R: DeserializeOwned>(
        &self,
        method: &str,
        parameters: &impl Serialize,
        fds: &[BorrowedFd<'_>],
    ) -> DriverResult<(R, Vec<OwnedFd>)> {
        let name = self.name();
        let lost = |m: String| DriverError::storage(name, format!("the store {name}: {m}"));
        let mut c = self.take().map_err(lost)?;
        match exchange(&mut c, name, method, parameters, fds) {
            Ok(r) => {
                self.idle.locked().push(c);
                Ok(r)
            }
            Err(Failed::Answer(e)) => {
                self.idle.locked().push(c);
                Err(e)
            }
            // (a connection that broke is not used again)
            Err(Failed::Conn(m)) => Err(lost(m)),
        }
    }

    /// [`Remote::call`] of an answer with no descriptors.
    fn ask<R: DeserializeOwned>(
        &self,
        method: &str,
        parameters: &impl Serialize,
    ) -> DriverResult<R> {
        self.call(method, parameters, &[]).map(|(r, _)| r)
    }

    /// The file `at` of `fds`.
    fn file(&self, fds: Vec<OwnedFd>, at: u32) -> DriverResult<std::fs::File> {
        let mut fds = Descriptors::new(fds);
        let fd = fds.take("the file", at).map_err(|e| self.bad(e))?;
        fds.finish().map_err(|e| self.bad(e))?;
        Ok(fd.into())
    }

    /// The mount `req` as the wire carries it: a lazy image (the store has
    /// no lazy layers over the wire) and more layers than one reply carries
    /// are refused, as its capabilities say.
    fn ask_of(&self, req: &MountRequest<'_>) -> DriverResult<MountAsk> {
        let name = self.name();
        if req.image.is_lazy {
            return Err(DriverError::of(
                name,
                DriverErrorKind::Unsupported,
                format!(
                    "image {}: the store {name} has no lazy layers",
                    req.image.id
                ),
            ));
        }
        if req.layers.len() > MAX_LAYERS {
            return Err(DriverError::storage(
                name,
                format!(
                    "image {}: {} layers, and the store {name} mounts at most {MAX_LAYERS}",
                    req.image.id,
                    req.layers.len()
                ),
            ));
        }
        Ok(req.into())
    }

    /// An answer that names its descriptors wrong.
    fn bad(&self, why: String) -> DriverError {
        DriverError::storage(self.name(), format!("the store {}: {why}", self.name()))
    }
}

/// The process of a store started for this one, waited for when this is
/// dropped: after the connections, which it ends with.
struct Started(std::process::Child);

impl Drop for Started {
    fn drop(&mut self) {
        let _ = self.0.wait();
    }
}

/// The parameters of the calls about one container.
#[derive(Serialize)]
struct OfContainer {
    container: Container,
}

impl OfContainer {
    fn new(w: &Writable) -> Self {
        Self {
            container: w.into(),
        }
    }
}

#[derive(Serialize)]
struct OfKeys<'a> {
    keys: &'a [String],
}

#[derive(Serialize)]
struct OfLayers<'a, T> {
    layers: &'a [T],
}

#[derive(Serialize)]
struct OfImage<'a> {
    image_id: &'a str,
}

#[async_trait::async_trait]
impl LayerStore for Remote {
    fn name(&self) -> &str {
        &self.info.name
    }

    fn graph_name(&self) -> &str {
        &self.info.graph_name
    }

    fn capabilities(&self) -> &Capabilities {
        &self.info.capabilities
    }

    fn status(&self) -> DriverResult<Vec<(String, String)>> {
        self.ask::<Pairs>("Status", &No {}).map(Pairs::into_pairs)
    }

    fn put(&self, put: BorrowedFd<'_>, layers: &[crate::NewLayer]) -> DriverResult<()> {
        #[derive(Serialize)]
        struct Put {
            put: u32,
            layers: Vec<NewLayer>,
        }
        let io = |e| DriverError::io(self.name(), e);
        // (two descriptors a layer: a batch fits in one message, with the
        // put directory; the files alone are a call of their own)
        let mut batches: Vec<&[crate::NewLayer]> = layers.chunks(PUT_LAYERS).collect();
        if batches.is_empty() {
            batches.push(&[]);
        }
        for batch in batches {
            let mut files = Vec::with_capacity(2 * batch.len());
            let mut wire = Vec::with_capacity(batch.len());
            for (i, l) in batch.iter().enumerate() {
                let image = match &l.image.image {
                    crate::ImageBytes::File(f) => f.try_clone().map_err(io)?,
                    crate::ImageBytes::Memory(bytes) => memory(bytes).map_err(io)?,
                };
                files.push(image);
                files.push(memory(&l.image.index).map_err(io)?);
                wire.push(NewLayer {
                    key: l.key,
                    image: 1 + 2 * i as u32,
                    index: 2 + 2 * i as u32,
                    artifact: l.artifact.clone(),
                });
            }
            let fds: Vec<BorrowedFd<'_>> = std::iter::once(put)
                .chain(files.iter().map(AsFd::as_fd))
                .collect();
            self.call::<Ack>(
                "Put",
                &Put {
                    put: 0,
                    layers: wire,
                },
                &fds,
            )?;
        }
        Ok(())
    }

    fn sync(&self) -> DriverResult<crate::Synced> {
        self.ask::<Synced>("Sync", &No {}).map(|s| crate::Synced {
            store: Some(s.store),
            generation: Some(s.generation),
        })
    }

    fn holds_object(&self, key: &str, size: u64) -> DriverResult<bool> {
        #[derive(Serialize)]
        struct P<'a> {
            key: &'a str,
            size: u64,
        }
        self.ask::<Flag>("HoldsObject", &P { key, size })
            .map(|f| f.yes)
    }

    async fn has_layers(&self, layers: &[LayerRef]) -> DriverResult<Vec<bool>> {
        crate::blocking(|| self.ask::<Flags>("HasLayers", &OfLayers { layers })).map(|f| f.yes)
    }

    async fn repair(&self, layers: &[LayerRef]) -> DriverResult<HashMap<LayerKey, LayerArtifact>> {
        let made = crate::blocking(|| self.ask::<Artifacts>("Repair", &OfLayers { layers }))?;
        Ok(made
            .artifacts
            .into_iter()
            .map(|a| (a.key, a.artifact))
            .collect())
    }

    fn open_object(&self, key: &str, size: u64) -> DriverResult<std::fs::File> {
        #[derive(Serialize)]
        struct P<'a> {
            key: &'a str,
            size: u64,
        }
        let (o, fds): (Opened, _) = self.call("OpenObject", &P { key, size }, &[])?;
        self.file(fds, o.file)
    }

    fn open_file(&self, key: &str) -> DriverResult<velarx_storage::ChunkFile> {
        #[derive(Serialize)]
        struct P<'a> {
            key: &'a str,
        }
        let (r, fds): (Range, _) = self.call("OpenFile", &P { key }, &[])?;
        Ok(velarx_storage::ChunkFile {
            file: self.file(fds, r.file)?,
            offset: r.offset,
            len: r.len,
        })
    }

    fn open_additional(&self, roots: &[PathBuf]) -> DriverResult<()> {
        #[derive(Serialize)]
        struct P<'a> {
            roots: &'a [PathBuf],
        }
        self.ask::<Ack>("OpenAdditional", &P { roots }).map(drop)
    }

    fn holds(&self, keys: &[String]) -> DriverResult<Vec<bool>> {
        self.ask::<Flags>("Holds", &OfKeys { keys }).map(|f| f.yes)
    }

    fn remove_image(&self, image_id: &str) -> DriverResult<()> {
        self.ask::<Ack>("RemoveImage", &OfImage { image_id })
            .map(drop)
    }

    fn profile(&self, image_id: &str) -> DriverResult<Option<std::fs::File>> {
        let (m, fds) = self.call::<MaybeFile>("Profile", &OfImage { image_id }, &[])?;
        m.file.map(|at| self.file(fds, at)).transpose()
    }

    fn image_files(
        &self,
        image_id: &str,
        layers: &[LayerRecord],
    ) -> DriverResult<Vec<std::fs::File>> {
        #[derive(Serialize)]
        struct P<'a> {
            image_id: &'a str,
            layers: &'a [LayerRecord],
        }
        let (f, fds): (Files, _) = self.call("ImageFiles", &P { image_id, layers }, &[])?;
        let mut fds = Descriptors::new(fds);
        let files = (f.files.iter())
            .map(|at| fds.take("an image", *at).map(std::fs::File::from))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| self.bad(e))?;
        fds.finish().map_err(|e| self.bad(e))?;
        if files.len() != layers.len() {
            return Err(self.bad(format!(
                "{} images for {} layers",
                files.len(),
                layers.len()
            )));
        }
        Ok(files)
    }

    async fn check(
        &self,
        image: &ImageRecord,
        layers: &[LayerRecord],
        full: bool,
    ) -> DriverResult<Vec<Problem>> {
        #[derive(Serialize)]
        struct P<'a> {
            image: &'a ImageRecord,
            layers: &'a [LayerRecord],
            full: bool,
        }
        crate::blocking(|| {
            self.ask::<Problems>(
                "Check",
                &P {
                    image,
                    layers,
                    full,
                },
            )
        })
        .map(|p| p.problems)
    }

    async fn leftovers(
        &self,
        recorded: &HashSet<String>,
        grace: std::time::Duration,
        repair: bool,
    ) -> DriverResult<Leftovers> {
        #[derive(Serialize)]
        struct P<'a> {
            recorded: &'a HashSet<String>,
            grace_ms: u64,
            repair: bool,
        }
        let p = P {
            recorded,
            grace_ms: grace.as_millis() as u64,
            repair,
        };
        crate::blocking(|| self.ask::<Found>("Leftovers", &p)).map(Leftovers::from)
    }

    fn check_files(
        &self,
        files: &[(String, u64)],
        full: bool,
        deadline: Option<std::time::Instant>,
    ) -> DriverResult<FilesChecked> {
        #[derive(Serialize)]
        struct P {
            files: Vec<FileSize>,
            full: bool,
            deadline_ms: Option<u64>,
        }
        let p = P {
            files: (files.iter())
                .map(|(key, size)| FileSize {
                    key: key.clone(),
                    size: *size,
                })
                .collect(),
            full,
            deadline_ms: deadline.map(|d| {
                d.saturating_duration_since(std::time::Instant::now())
                    .as_millis() as u64
            }),
        };
        self.ask("CheckFiles", &p)
    }

    fn enable_verity(&self, keys: &[String]) -> DriverResult<Vec<Result<(), Unenabled>>> {
        let e = self.ask::<Enablings>("EnableVerity", &OfKeys { keys })?;
        Ok(e.files.into_iter().map(Into::into).collect())
    }

    fn staged_images(&self, layers: &[LayerKey]) -> DriverResult<Vec<bool>> {
        self.ask::<Flags>("StagedImages", &OfLayers { layers })
            .map(|f| f.yes)
    }

    fn measure_layers(&self, layers: &[LayerRecord]) -> DriverResult<Vec<LayerKey>> {
        self.ask::<Keys>("MeasureLayers", &OfLayers { layers })
            .map(|k| k.keys)
    }

    fn probe_verity(&self, alg: Algorithm, required: bool) -> Result<(), String> {
        #[derive(Serialize)]
        struct P {
            alg: Algorithm,
            required: bool,
        }
        match self.ask::<Probed>("ProbeVerity", &P { alg, required }) {
            Ok(Probed { refused: None }) => Ok(()),
            Ok(Probed { refused: Some(why) }) => Err(why),
            Err(e) => Err(e.to_string()),
        }
    }

    fn mountable(&self, lazy: bool) -> DriverResult<Option<Mountable>> {
        #[derive(Serialize)]
        struct P {
            lazy: bool,
        }
        let limit = self.ask::<Limit>("MountLimit", &P { lazy })?.limit;
        // (within what one reply carries)
        Ok(limit.map(|m| Mountable {
            limit: (self.capabilities().max_image_layers(m.stores, m.lazy))
                .map_or(m.limit, |n| n.min(m.limit)),
            overlay: m.overlay.min(MAX_LAYERS),
            ..m
        }))
    }

    fn collect(&self, keep: &Keep) -> DriverResult<Collected> {
        #[derive(Serialize)]
        struct P<'a> {
            keep: &'a Keep,
        }
        self.ask("Collect", &P { keep })
    }

    fn remove_files(&self, keys: &[String]) -> DriverResult<Collected> {
        self.ask("RemoveFiles", &OfKeys { keys })
    }

    fn sweep(&self, live: &HashSet<String>, dry_run: bool) -> DriverResult<Swept> {
        #[derive(Serialize)]
        struct P<'a> {
            live: &'a HashSet<String>,
            dry_run: bool,
        }
        self.ask("Sweep", &P { live, dry_run })
    }

    fn destroy(&self) -> DriverResult<()> {
        self.ask::<Ack>("Destroy", &No {}).map(drop)
    }

    fn lock_unused_layers(&self, layers: &[LayerKey]) -> DriverResult<UnusedLayers> {
        let (u, fds): (Unused, _) = self.call("LockUnusedLayers", &OfLayers { layers }, &[])?;
        let mut fds = Descriptors::new(fds);
        let hold = (u.hold.iter())
            .map(|at| {
                fds.take("a lease", *at)
                    .map(|fd| velarx_sys::flock::Held::new(fd.into()))
            })
            .collect::<Result<_, _>>()
            .map_err(|e| self.bad(e))?;
        fds.finish().map_err(|e| self.bad(e))?;
        Ok(UnusedLayers {
            in_use: u.in_use.into_iter().collect(),
            hold,
        })
    }

    fn usage(&self) -> DriverResult<Usage> {
        self.ask::<Used>("Usage", &No {}).map(Usage::from)
    }
}

impl ContainerRoots for Remote {
    fn graph_data(&self, w: &Writable) -> DriverResult<Vec<(String, String)>> {
        self.ask::<Pairs>("GraphData", &OfContainer::new(w))
            .map(Pairs::into_pairs)
    }

    fn image_volume_create(&self, req: &MountRequest<'_>) -> DriverResult<Planned> {
        #[derive(Serialize)]
        struct P {
            ask: MountAsk,
        }
        let p = self.ask::<Plans>(
            "ImageVolumeCreate",
            &P {
                ask: self.ask_of(req)?,
            },
        )?;
        Ok(p.planned.into())
    }

    /// One `Mount` for each mount asked: the descriptors of all of them may
    /// not fit in one message.
    fn roots(&self, req: &MountsRequest<'_>) -> DriverResult<Roots> {
        #[derive(Serialize)]
        struct P {
            ask: MountAsk,
        }
        let mount = |m: &MountRequest<'_>| {
            let (mounted, fds): (Mounted, _) = self.call(
                "Mount",
                &P {
                    ask: self.ask_of(m)?,
                },
                &[],
            )?;
            mounted.root(fds).map_err(|e| self.bad(e))
        };
        Ok(Roots {
            root: req.root.as_ref().map(mount).transpose()?,
            volumes: req.volumes.iter().map(mount).collect::<DriverResult<_>>()?,
        })
    }

    fn writable_create(
        &self,
        w: &Writable,
        owner: Option<(u32, u32)>,
        opts: &WritableOptions,
        base: Option<&MountRequest<'_>>,
    ) -> DriverResult<Option<Planned>> {
        #[derive(Serialize)]
        struct P<'a> {
            container: Container,
            owner: Option<Owner>,
            options: &'a WritableOptions,
            base: Option<MountAsk>,
        }
        let p = P {
            container: w.into(),
            owner: owner.map(|(uid, gid)| Owner { uid, gid }),
            options: opts,
            base: base.map(|b| self.ask_of(b)).transpose()?,
        };
        let m = self.ask::<MaybePlans>("WritableCreate", &p)?;
        Ok(m.planned.map(Planned::from))
    }

    fn writable_paths(&self, w: &Writable) -> DriverResult<WritablePaths> {
        self.ask("WritablePaths", &OfContainer::new(w))
    }

    fn writable_root(&self, w: &Writable) -> DriverResult<OwnedFd> {
        let (o, fds): (Opened, _) = self.call("WritableRoot", &OfContainer::new(w), &[])?;
        self.file(fds, o.file).map(OwnedFd::from)
    }

    fn writable_size(&self, w: &Writable) -> DriverResult<u64> {
        self.ask::<Count>("WritableSize", &OfContainer::new(w))
            .map(|c| c.count)
    }

    fn writable_remove(&self, w: &Writable) -> DriverResult<()> {
        self.ask::<Ack>("WritableRemove", &OfContainer::new(w))
            .map(drop)
    }

    fn writable_exists(&self, w: &Writable) -> DriverResult<bool> {
        self.ask::<Flag>("WritableExists", &OfContainer::new(w))
            .map(|f| f.yes)
    }
}

/// `bytes` in a memory file sealed against changes.
fn memory(bytes: &[u8]) -> std::io::Result<std::fs::File> {
    use rustix::fs::{fcntl_add_seals, memfd_create, MemfdFlags};
    use std::os::unix::fs::FileExt;
    let file = std::fs::File::from(memfd_create(
        "velarx-layer",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    file.write_all_at(bytes, 0)?;
    fcntl_add_seals(&file, velarx_base::sealed::memory_seals())?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MountCaps, Prefs};

    /// A store that speaks another version of the interface is refused when
    /// the engine connects, with both versions said.
    #[test]
    fn a_store_of_another_version_is_refused() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let mut c = Conn::from_stream(theirs);
            c.message().unwrap();
            let info = Info {
                name: "other".into(),
                graph_name: "other".into(),
                proto: PROTO + 1,
                capabilities: Capabilities {
                    lazy: true,
                    serve_content: false,
                    rootless: true,
                    verity: Prefs::NONE,
                    max_layers: None,
                    writable_size_limit: false,
                    root: MountCaps { idmap: Prefs::NONE },
                    volume: None,
                    tenants: 1,
                },
            };
            let reply = velarx_wire::varlink::encode_reply(&info, false);
            c.send(&reply, &[]).unwrap();
        });
        let e = Remote::on(ours, None, "t")
            .err()
            .expect("refused")
            .to_string();
        server.join().unwrap();
        assert_eq!(
            e,
            format!(
                "the store other speaks {INTERFACE} version {}, and this velarx speaks version {PROTO}",
                PROTO + 1
            )
        );
    }
}
