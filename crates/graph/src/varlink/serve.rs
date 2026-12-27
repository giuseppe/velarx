// SPDX-License-Identifier: Apache-2.0
//! The service of a store: a driver of this process served as
//! `org.velarx.Storage`.  The calls of the driver that block run on the
//! blocking pool, its `async` ones on the runtime (both may block in place).

use super::*;
use crate::{Keep, LayerRef, StorageDriver, WritableOptions, WritablePaths};
use std::collections::HashSet;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Mutex;
use tracing::debug;
use velarx_base::sync::Locked;

mod retention;
mod tenants;
pub use tenants::{is_tenant_name, Tenancy};
use tenants::{Refusal, Tenants};

/// What every connection of a store shares.
struct Shared {
    driver: Arc<dyn StorageDriver>,
    tenants: Tenants,
}

/// A driver served on a connection, and the connections it handed out.
#[derive(Clone)]
pub struct Served {
    shared: Arc<Shared>,
    /// The tenant this connection works for, once it claimed one (or was
    /// made by a connection that had).
    tenant: Arc<Mutex<Option<String>>>,
    /// The user at the other end, bound to a tenant by its `Claim`.
    uid: u32,
    /// Held while a connection lives: [`serve`] returns when none does.
    _alive: tokio::sync::mpsc::Sender<()>,
}

/// Serve `driver` on `connection`, and on every connection a client asks
/// for on it (`Connect`), until they all ended: what a store started for
/// one engine process runs (`[[store]] kind = "command"`, its descriptor 3).
/// The engines it keeps are `tenancy`'s.
pub fn serve(
    connection: UnixStream,
    driver: Arc<dyn StorageDriver>,
    tenancy: &Tenancy,
) -> std::io::Result<()> {
    run(driver, tenancy, |served| async move {
        served.admit(connection, None)
    })
}

/// Serve `driver` on the connections of `listener` until the process is
/// stopped: a store that runs as a service (`[[store]] kind = "socket"`).
pub fn serve_listener(
    listener: UnixListener,
    driver: Arc<dyn StorageDriver>,
    tenancy: &Tenancy,
) -> std::io::Result<()> {
    run(driver, tenancy, |served| async move {
        listener.set_nonblocking(true)?;
        let listener = tokio::net::UnixListener::from_std(listener)?;
        loop {
            let (stream, _) = listener.accept().await?;
            served.admit(stream.into_std()?, None)?;
        }
    })
}

/// The `main` of a store program: serve the driver and the tenancy `make`
/// gives on descriptor 3,
/// which the process that started this passed.  A connected socket (the
/// engine's, `kind = "command"`) is served with the connections it hands
/// out, and the process leaves at their end; a listening one (a service
/// manager's, `kind = "socket"`) until the process is stopped.  Call it
/// before `main` opens any file: descriptor 3 must be the one passed.
pub fn main(
    make: impl FnOnce() -> std::io::Result<(Arc<dyn StorageDriver>, Tenancy)>,
) -> std::io::Result<()> {
    let startup = velarx_sys::fd::Startup::take()
        .ok_or_else(|| std::io::Error::other("the descriptors of the start were taken"))?;
    let socket = startup
        .adopt(3)
        .ok_or_else(|| std::io::Error::other("no socket on descriptor 3"))?;
    // (not passed on to anything this process starts)
    rustix::io::fcntl_setfd(&socket, rustix::io::FdFlags::CLOEXEC)?;
    let (driver, tenancy) = make()?;
    if rustix::net::sockopt::socket_acceptconn(&socket)? {
        serve_listener(UnixListener::from(socket), driver, &tenancy)
    } else {
        serve(UnixStream::from(socket), driver, &tenancy)
    }
}

/// Forget the tenant `tenant` of a store that is not running, and remove
/// what no other tenant keeps: an engine that is gone for good (its
/// directory deleted) keeps its layers retained until then.
pub fn forget(
    driver: Arc<dyn StorageDriver>,
    tenancy: &Tenancy,
    tenant: &str,
) -> std::io::Result<()> {
    let shared = Shared {
        driver,
        tenants: Tenants::open(tenancy)?,
    };
    shared.destroy(tenant).map_err(crate::DriverError::into_io)
}

/// `serving` on a runtime of this thread (the servers of zlink are not
/// `Send`), then until every connection it admitted ended.
fn run<F, Fut>(driver: Arc<dyn StorageDriver>, tenancy: &Tenancy, serving: F) -> std::io::Result<()>
where
    F: FnOnce(Served) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<()>>,
{
    let shared = Arc::new(Shared {
        driver,
        tenants: Tenants::open(tenancy)?,
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    tokio::task::LocalSet::new().block_on(&runtime, async move {
        let (alive, mut gone) = tokio::sync::mpsc::channel(1);
        serving(Served {
            shared,
            tenant: Arc::new(Mutex::new(None)),
            uid: 0,
            _alive: alive,
        })
        .await?;
        // (every connection holds a sender: no message comes, the channel
        // ends when the last one is gone)
        gone.recv().await;
        Ok(())
    })
}

impl Served {
    /// Serve the connection `stream` on this thread's set of tasks, for the
    /// tenant `tenant` when a connection that claimed it made this one.
    fn admit(&self, stream: UnixStream, tenant: Option<String>) -> std::io::Result<()> {
        let uid = velarx_sys::peer::cred(&stream)?.uid;
        stream.set_nonblocking(true)?;
        let stream =
            zlink::tokio::unix::Stream::try_from(tokio::net::UnixStream::from_std(stream)?)
                .map_err(std::io::Error::other)?;
        let served = Self {
            tenant: Arc::new(Mutex::new(tenant)),
            uid,
            ..self.clone()
        };
        tokio::task::spawn_local(async move {
            let server = zlink::Server::new(zlink::ReadyListener::new(stream), served);
            if let Err(e) = server.run().await {
                debug!("org.velarx.Storage: a connection ended: {e}");
            }
        });
        Ok(())
    }

    /// The tenant this connection works for: every call but `GetInfo` and
    /// `Claim` is about one.
    fn claimed(&self) -> Result<String, StorageError> {
        self.tenant.locked().clone().ok_or_else(|| {
            refusal(
                FailureKind::Unclaimed,
                "no tenant: the first call of a connection after GetInfo is Claim".into(),
            )
        })
    }

    /// `f` of the driver on the blocking pool.
    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&dyn StorageDriver) -> crate::DriverResult<T> + Send + 'static,
    ) -> Result<T, StorageError> {
        self.retaining(move |shared, _| f(&*shared.driver)).await
    }

    /// `f` of the store (the driver, and what it keeps of its tenants) for the
    /// tenant of this connection, on the blocking pool.
    async fn retaining<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Shared, &str) -> crate::DriverResult<T> + Send + 'static,
    ) -> Result<T, StorageError> {
        let tenant = self.claimed()?;
        let shared = self.shared.clone();
        tokio::task::spawn_blocking(move || f(&shared, &tenant))
            .await
            .map_err(stopped)?
            .map_err(StorageError::from)
    }

    /// The `async` call `f` of the driver, on the runtime.
    async fn spawned<T, Fut>(
        &self,
        f: impl FnOnce(Arc<dyn StorageDriver>) -> Fut,
    ) -> Result<T, StorageError>
    where
        T: Send + 'static,
        Fut: std::future::Future<Output = crate::DriverResult<T>> + Send + 'static,
    {
        self.claimed()?;
        tokio::spawn(f(self.shared.driver.clone()))
            .await
            .map_err(stopped)?
            .map_err(StorageError::from)
    }
}

/// A call that stopped before it answered (it panicked or was cancelled).
fn stopped(e: tokio::task::JoinError) -> StorageError {
    failed(format!("the call stopped: {e}"))
}

/// A failure of the service itself (no error of the driver).
fn failed(reason: String) -> StorageError {
    refusal(FailureKind::Storage, reason)
}

/// The failure `kind` of the service itself, with its words.
fn refusal(kind: FailureKind, reason: String) -> StorageError {
    StorageError::Failed {
        failure: Failure {
            kind,
            reason,
            remedy: None,
            errno: None,
            layer: None,
            unaccepted: None,
        },
    }
}

/// A call that names its descriptors wrong.
fn bad(reason: String) -> StorageError {
    failed(format!("a bad call: {reason}"))
}

/// The answer and its descriptors, or the error and none.
fn with_fds<T>(
    r: Result<(T, Vec<OwnedFd>), StorageError>,
) -> (Result<T, StorageError>, Vec<OwnedFd>) {
    match r {
        Ok((t, fds)) => (Ok(t), fds),
        Err(e) => (Err(e), Vec::new()),
    }
}

/// The file of `fd`, read whole from its start.
fn read_whole(fd: OwnedFd) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek};
    let mut file = std::fs::File::from(fd);
    file.rewind()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

mod service {
    #![allow(
        missing_docs,
        reason = "the service macro writes the methods of the interface"
    )]
    use super::*;
    use crate::{
        FileCheck, FileFinding, IdmapWay, MountCaps, Mountable, Problem, ProblemKind,
        VerityEnforcement,
    };

    #[zlink::service(
        interface = "org.velarx.Storage",
        vendor = "org.velarx",
        product = "velarx",
        version = env!("CARGO_PKG_VERSION"),
        url = env!("CARGO_PKG_REPOSITORY")
    )]
    impl Served {
        /// Who the store is and what it can do: read once, when the engine
        /// connects.
        #[zlink(
            interface = "org.velarx.Storage",
            types = [Capabilities, MountCaps, VerityEnforcement, IdmapWay, LayerArtifact, NewLayer, Artifact, LayerRef, ImageRecord, LayerRecord, LayerStatus, Problem, ProblemKind, Leftover, Gone, FileSize, FileCheck, FileFinding, Enabled, Mountable, Keep, Amount, Container, Owner, Ids, IdMapping, WritableOptions, MountAsk, Plan, Planning, IdmapDone, LabelDone, Enforced, Followed, Layer, Layers, Tree, Pair, FailureKind, Refused, Failure, Remedy]
        )]
        pub async fn get_info(&self) -> Info {
            let driver = &self.shared.driver;
            Info {
                name: driver.name().to_string(),
                graph_name: driver.graph_name().to_string(),
                proto: PROTO,
                capabilities: Capabilities {
                    tenants: self.shared.tenants.max(),
                    ..over_the_wire(driver.capabilities().clone())
                },
            }
        }

        /// Name the engine this connection works for: every call after it
        /// is about that tenant.  The first call of a connection after
        /// `GetInfo`; any other call before it fails `unclaimed`.  A new
        /// tenant is bound to the user at the other end of the connection,
        /// and refused to any other (`claimed`), as it is when the store
        /// has no room for it.
        pub async fn claim(&self, tenant: String) -> Result<Claim, StorageError> {
            let (shared, uid) = (self.shared.clone(), self.uid);
            let named = tenant.clone();
            let generation = tokio::task::spawn_blocking(move || shared.tenants.claim(&named, uid))
                .await
                .map_err(stopped)?
                .map_err(|r| match r {
                    Refusal::Claimed(why) => refusal(FailureKind::Claimed, why),
                    Refusal::BadName(why) => bad(why),
                    Refusal::Io(e) => failed(format!("the state of the store: {e}")),
                })?;
            let mut mine = self.tenant.locked();
            match mine.as_deref() {
                Some(was) if was != tenant => {
                    return Err(refusal(
                        FailureKind::Claimed,
                        format!("this connection works for the tenant {was}, not {tenant}"),
                    ))
                }
                _ => *mine = Some(tenant),
            }
            Ok(Claim {
                store: self.shared.tenants.id().to_string(),
                generation,
            })
        }

        /// Another connection to the store: the reply carries its
        /// descriptor.
        #[zlink(return_fds)]
        pub async fn connect(&self) -> (Result<Opened, StorageError>, Vec<OwnedFd>) {
            with_fds((|| {
                let tenant = self.claimed()?;
                let (ours, theirs) = UnixStream::pair().map_err(|e| failed(e.to_string()))?;
                self.admit(ours, Some(tenant))
                    .map_err(|e| failed(e.to_string()))?;
                Ok((Opened { file: 0 }, vec![theirs.into()]))
            })())
        }

        /// What the store reports of itself.
        pub async fn status(&self) -> Result<Pairs, StorageError> {
            let mut pairs = self.blocking(|d| d.status()).await?;
            let shared = self.shared.clone();
            let tenants = tokio::task::spawn_blocking(move || shared.tenants.status())
                .await
                .map_err(stopped)?
                .map_err(|e| failed(format!("the state of the store: {e}")))?;
            pairs.extend(tenants);
            Ok(Pairs::of(pairs))
        }

        /// Take the layers of a pull: every file of `put` (a directory open
        /// for reading, laid out like the objects) is linked by its name, or
        /// copied where it cannot be, and the image of each of `layers`
        /// written.  Durable after `Sync`.
        pub async fn put(
            &self,
            #[zlink(fds)] fds: Vec<OwnedFd>,
            put: u32,
            layers: Vec<NewLayer>,
        ) -> Result<Ack, StorageError> {
            let mut fds = Descriptors::new(fds);
            let dir = fds.take("the put directory", put).map_err(bad)?;
            let mut made = Vec::with_capacity(layers.len());
            for l in layers {
                let image = fds.take("an image", l.image).map_err(bad)?;
                let index = fds.take("an index", l.index).map_err(bad)?;
                made.push((l, image, index));
            }
            fds.finish().map_err(bad)?;
            self.retaining(move |shared, tenant| {
                let d = &*shared.driver;
                let io = |e| DriverError::io(d.name(), e);
                let layers = made
                    .into_iter()
                    .map(|(l, image, index)| {
                        Ok(crate::NewLayer {
                            key: l.key,
                            image: crate::MadeImage {
                                image: crate::ImageBytes::File(image.into()),
                                index: read_whole(index).map_err(io)?,
                            },
                            artifact: l.artifact,
                        })
                    })
                    .collect::<crate::DriverResult<Vec<_>>>()?;
                shared.put(tenant, std::os::fd::AsFd::as_fd(&dir), &layers)
            })
            .await?;
            Ok(Ack {})
        }

        /// Make durable what `Put` took, with one barrier, and say how many
        /// syncs of this tenant made layers durable: one more than before
        /// when it put since the last.
        pub async fn sync(&self) -> Result<Synced, StorageError> {
            let generation = self.retaining(|shared, tenant| shared.sync(tenant)).await?;
            Ok(Synced {
                store: self.shared.tenants.id().to_string(),
                generation,
            })
        }

        /// Whether the store has the object `key` whole, `size` bytes long.
        pub async fn holds_object(&self, key: String, size: u64) -> Result<Flag, StorageError> {
            let yes = self.blocking(move |d| d.holds_object(&key, size)).await?;
            Ok(Flag { yes })
        }

        /// Which of `layers` the store has, committed and complete.
        pub async fn has_layers(&self, layers: Vec<LayerRef>) -> Result<Flags, StorageError> {
            let yes = self
                .spawned(|d| async move { d.has_layers(&layers).await })
                .await?;
            Ok(Flags { yes })
        }

        /// Make the artifacts of `layers` again.
        pub async fn repair(&self, layers: Vec<LayerRef>) -> Result<Artifacts, StorageError> {
            let made = self
                .spawned(|d| async move { d.repair(&layers).await })
                .await?;
            Ok(Artifacts {
                artifacts: made
                    .into_iter()
                    .map(|(key, artifact)| Artifact { key, artifact })
                    .collect(),
            })
        }

        /// The object `key`, `size` bytes, as a file of the reply.
        #[zlink(return_fds)]
        pub async fn open_object(
            &self,
            key: String,
            size: u64,
        ) -> (Result<Opened, StorageError>, Vec<OwnedFd>) {
            with_fds(
                self.blocking(move |d| d.open_object(&key, size))
                    .await
                    .map(|f| (Opened { file: 0 }, vec![f.into()])),
            )
        }

        /// Where the content of the file `key` is: a range of a file of the
        /// reply.
        #[zlink(return_fds)]
        pub async fn open_file(&self, key: String) -> (Result<Range, StorageError>, Vec<OwnedFd>) {
            with_fds(self.blocking(move |d| d.open_file(&key)).await.map(|c| {
                let range = Range {
                    file: 0,
                    offset: c.offset,
                    len: c.len,
                };
                (range, vec![c.file.into()])
            }))
        }

        /// Open the roots of other stores of this kind, read-only.
        pub async fn open_additional(&self, roots: Vec<PathBuf>) -> Result<Ack, StorageError> {
            self.blocking(move |d| d.open_additional(&roots)).await?;
            Ok(Ack {})
        }

        /// Which of the files `keys` the store has as files of their own.
        pub async fn holds(&self, keys: Vec<String>) -> Result<Flags, StorageError> {
            let yes = self.blocking(move |d| d.holds(&keys)).await?;
            Ok(Flags { yes })
        }

        /// Forget what the store keeps of a removed image.
        pub async fn remove_image(&self, image_id: String) -> Result<Ack, StorageError> {
            self.blocking(move |d| d.remove_image(&image_id)).await?;
            Ok(Ack {})
        }

        /// The startup profile of an image, a file of the reply, if the
        /// store has one.
        #[zlink(return_fds)]
        pub async fn profile(
            &self,
            image_id: String,
        ) -> (Result<MaybeFile, StorageError>, Vec<OwnedFd>) {
            with_fds(
                self.blocking(move |d| d.profile(&image_id))
                    .await
                    .map(|f| match f {
                        Some(f) => (MaybeFile { file: Some(0) }, vec![f.into()]),
                        None => (MaybeFile { file: None }, Vec::new()),
                    }),
            )
        }

        /// The EROFS images of `layers` of an image, files of the reply in the
        /// order asked: the format of a layer image (`velarx_fuse::layer_erofs`)
        /// is part of the interface.
        #[zlink(return_fds)]
        pub async fn image_files(
            &self,
            image_id: String,
            layers: Vec<LayerRecord>,
        ) -> (Result<Files, StorageError>, Vec<OwnedFd>) {
            with_fds(
                self.blocking(move |d| d.image_files(&image_id, &layers))
                    .await
                    .map(|files| {
                        let n = files.len() as u32;
                        let fds = files.into_iter().map(OwnedFd::from).collect();
                        (
                            Files {
                                files: (0..n).collect(),
                            },
                            fds,
                        )
                    }),
            )
        }

        /// What is wrong with what the store made of the layers of `image`.
        pub async fn check(
            &self,
            image: ImageRecord,
            layers: Vec<LayerRecord>,
            full: bool,
        ) -> Result<Problems, StorageError> {
            let problems = self
                .spawned(|d| async move { d.check(&image, &layers, full).await })
                .await?;
            Ok(Problems { problems })
        }

        /// The files nothing accounts for, unchanged for `grace_ms`, and the
        /// recorded files whose content is gone; with `repair` removed.
        pub async fn leftovers(
            &self,
            recorded: Vec<String>,
            grace_ms: u64,
            repair: bool,
        ) -> Result<Found, StorageError> {
            let (tenant, shared) = (self.claimed()?, self.shared.clone());
            let found = tokio::spawn(async move {
                let recorded: HashSet<String> = recorded.into_iter().collect();
                let grace = std::time::Duration::from_millis(grace_ms);
                shared.leftovers(&tenant, recorded, grace, repair).await
            })
            .await
            .map_err(stopped)??;
            Ok(found.into())
        }

        /// What is wrong with `files`, read until `deadline_ms` from now.
        pub async fn check_files(
            &self,
            files: Vec<FileSize>,
            full: bool,
            deadline_ms: Option<u64>,
        ) -> Result<crate::FilesChecked, StorageError> {
            let deadline = deadline_ms
                .map(|ms| std::time::Instant::now() + std::time::Duration::from_millis(ms));
            self.blocking(move |d| {
                let files: Vec<(String, u64)> =
                    files.into_iter().map(|f| (f.key, f.size)).collect();
                d.check_files(&files, full, deadline)
            })
            .await
        }

        /// Enable fs-verity on the files `keys`.
        pub async fn enable_verity(&self, keys: Vec<String>) -> Result<Enablings, StorageError> {
            let done = self.blocking(move |d| d.enable_verity(&keys)).await?;
            Ok(Enablings {
                files: done.into_iter().map(Enabled::from).collect(),
            })
        }

        /// Which of `layers` have the EROFS image of a pull in progress.
        pub async fn staged_images(&self, layers: Vec<LayerKey>) -> Result<Flags, StorageError> {
            let yes = self.blocking(move |d| d.staged_images(&layers)).await?;
            Ok(Flags { yes })
        }

        /// Which of `layers` have the image recorded for them, as the kernel
        /// measures it.
        pub async fn measure_layers(&self, layers: Vec<LayerRecord>) -> Result<Keys, StorageError> {
            let keys = self.blocking(move |d| d.measure_layers(&layers)).await?;
            Ok(Keys { keys })
        }

        /// Whether the files of the store can have fs-verity with `alg`.
        pub async fn probe_verity(
            &self,
            alg: velarx_types::digest::Algorithm,
            required: bool,
        ) -> Result<Probed, StorageError> {
            let refused = self
                .blocking(move |d| Ok(d.probe_verity(alg, required).err()))
                .await?;
            Ok(Probed { refused })
        }

        /// The most layers an image of a pull can have to be mounted.
        pub async fn mount_limit(&self, lazy: bool) -> Result<Limit, StorageError> {
            let limit = self.blocking(move |d| d.mountable(lazy)).await?;
            Ok(Limit { limit })
        }

        /// Remove what the store holds that `keep` does not name.
        pub async fn collect(&self, keep: Keep) -> Result<crate::Collected, StorageError> {
            self.retaining(move |shared, tenant| shared.collect(tenant, &keep))
                .await
        }

        /// Remove the files `keys`.
        pub async fn remove_files(
            &self,
            keys: Vec<String>,
        ) -> Result<crate::Collected, StorageError> {
            self.retaining(move |shared, tenant| shared.remove_files(tenant, &keys))
                .await
        }

        /// Remove the files none of `live` names.
        pub async fn sweep(
            &self,
            live: Vec<String>,
            dry_run: bool,
        ) -> Result<crate::Swept, StorageError> {
            self.retaining(move |shared, tenant| shared.sweep(tenant, &live, dry_run))
                .await
        }

        /// Forget this tenant, and remove what no other tenant keeps:
        /// everything the store keeps when it was the last.
        pub async fn destroy(&self) -> Result<Ack, StorageError> {
            self.retaining(|shared, tenant| shared.destroy(tenant))
                .await?;
            Ok(Ack {})
        }

        /// Which of `layers` something uses; a lease on each of the others,
        /// descriptors of the reply.
        #[zlink(return_fds)]
        pub async fn lock_unused_layers(
            &self,
            layers: Vec<LayerKey>,
        ) -> (Result<Unused, StorageError>, Vec<OwnedFd>) {
            with_fds(
                self.blocking(move |d| d.lock_unused_layers(&layers))
                    .await
                    .map(|u| {
                        let unused = Unused {
                            in_use: u.in_use.into_iter().collect(),
                            hold: (0..u.hold.len() as u32).collect(),
                        };
                        // (handed over: the reply is what holds the locks
                        // from here)
                        let hold = u.hold.into_iter().map(|h| h.into_file().into()).collect();
                        (unused, hold)
                    }),
            )
        }

        /// What the store holds on the disk.
        pub async fn usage(&self) -> Result<Used, StorageError> {
            Ok(self.blocking(|d| d.usage()).await?.into())
        }

        /// What `inspect` of a container reports as its graph driver's data.
        pub async fn graph_data(&self, container: Container) -> Result<Pairs, StorageError> {
            let pairs = self
                .blocking(move |d| d.graph_data(&container.writable()))
                .await?;
            Ok(Pairs::of(pairs))
        }

        /// Make what the store keeps for an image mount, and say its plan.
        pub async fn image_volume_create(&self, ask: MountAsk) -> Result<Plans, StorageError> {
            let planned = self
                .retaining(move |shared, _| {
                    shared.adding(|| ask.with(|req| shared.driver.image_volume_create(req)))
                })
                .await?;
            Ok(Plans {
                planned: (&planned).into(),
            })
        }

        /// The layers of one mount of a start, or the mount made ready: its
        /// descriptors are in the reply.
        #[zlink(return_fds)]
        pub async fn mount(&self, ask: MountAsk) -> (Result<Mounted, StorageError>, Vec<OwnedFd>) {
            with_fds(
                self.blocking(move |d| {
                    let roots = ask.with(|req| {
                        d.roots(&crate::MountsRequest {
                            root: (req.purpose == Purpose::Root).then(|| req.clone()),
                            volumes: (req.purpose != Purpose::Root)
                                .then(|| req.clone())
                                .into_iter()
                                .collect(),
                        })
                    })?;
                    let mut root = roots
                        .root
                        .or(roots.volumes.into_iter().next())
                        .ok_or_else(|| DriverError::storage(d.name(), "no mount in the answer"))?;
                    // (a mount of the store's process has no monitor of this
                    // side to serve it)
                    if let crate::Root::Lowers(lowers) = &mut root {
                        lowers.serve_alone(d.name())?;
                    }
                    Mounted::of(root).map_err(|e| DriverError::io(d.name(), e))
                })
                .await,
            )
        }

        /// Make the writable layer of a container.
        pub async fn writable_create(
            &self,
            container: Container,
            owner: Option<Owner>,
            options: WritableOptions,
            base: Option<MountAsk>,
        ) -> Result<MaybePlans, StorageError> {
            let planned = self
                .retaining(move |shared, _| {
                    let d = &*shared.driver;
                    let (w, owner) = (container.writable(), owner.map(|o| (o.uid, o.gid)));
                    shared.adding(|| match &base {
                        Some(b) => b.with(|req| d.writable_create(&w, owner, &options, Some(req))),
                        None => d.writable_create(&w, owner, &options, None),
                    })
                })
                .await?;
            Ok(MaybePlans {
                planned: planned.as_ref().map(Planning::from),
            })
        }

        /// Where the writable layer of a container is.
        pub async fn writable_paths(
            &self,
            container: Container,
        ) -> Result<WritablePaths, StorageError> {
            self.blocking(move |d| d.writable_paths(&container.writable()))
                .await
        }

        /// The root of the writable layer, a directory of the reply.
        #[zlink(return_fds)]
        pub async fn writable_root(
            &self,
            container: Container,
        ) -> (Result<Opened, StorageError>, Vec<OwnedFd>) {
            with_fds(
                self.blocking(move |d| d.writable_root(&container.writable()))
                    .await
                    .map(|fd| (Opened { file: 0 }, vec![fd])),
            )
        }

        /// The bytes of the files the container wrote.
        pub async fn writable_size(&self, container: Container) -> Result<Count, StorageError> {
            let count = self
                .blocking(move |d| d.writable_size(&container.writable()))
                .await?;
            Ok(Count { count })
        }

        /// Remove the writable layer and what the store keeps with it.
        pub async fn writable_remove(&self, container: Container) -> Result<Ack, StorageError> {
            self.blocking(move |d| d.writable_remove(&container.writable()))
                .await?;
            Ok(Ack {})
        }

        /// Whether the container has a writable layer made.
        pub async fn writable_exists(&self, container: Container) -> Result<Flag, StorageError> {
            let yes = self
                .blocking(move |d| d.writable_exists(&container.writable()))
                .await?;
            Ok(Flag { yes })
        }
    }

    /// The interface as the macro described it.
    #[cfg(test)]
    pub(super) fn description() -> String {
        format!("{}", __Served_INTERFACE_0)
    }
}

/// The text of the interface definition
/// (`interfaces/org.velarx.Storage.varlink`), made from the types and the
/// methods above, with the rules of the protocol in its header.
#[cfg(test)]
fn definition() -> String {
    format!(
        "# SPDX-License-Identifier: Apache-2.0\n\
         #\n\
         # The interface of a store: a process that keeps the layers of the images\n\
         # of an engine, and makes the writable layer of each container.  It is the\n\
         # two Rust traits LayerStore and ContainerRoots of crates/graph as varlink.\n\
         # Generated from the Rust types (crates/graph/src/lib.rs and\n\
         # crates/graph/src/varlink) by the test\n\
         # `varlink::serve::tests::the_interface_file_is_current`:\n\
         # VELARX_WRITE_INTERFACES=1 cargo test -p velarx-graph --lib varlink writes it.\n\
         #\n\
         # THE STORE.  A store holds layers, keyed by their layer key, as the engine\n\
         # gives them (Put).  It sees no image but the records the engine sends, no\n\
         # registry, no credentials; every byte it is given was verified first.  The\n\
         # engine owns the database, every check, the overlay and every mount the\n\
         # monitor attaches; a store answers plain data and descriptors.  A store is\n\
         # trusted code, like the OCI runtime: what it measured is a claim the engine\n\
         # checks against the manifest.\n\
         #\n\
         # REACHING A STORE.  [[store]] kind = \"command\": the engine starts the\n\
         # command for each of its processes, with the connection as descriptor 3\n\
         # and nothing added to its arguments; the store serves that connection and\n\
         # those it hands out (Connect), and ends when they all closed.  kind =\n\
         # \"socket\": the engine connects to a store that runs as a service, a peer\n\
         # of the same user or root.  Connections are made as calls need them; a\n\
         # call runs on a connection of its own.\n\
         #\n\
         # STARTUP.  The engine calls GetInfo first.  A store of another `proto`\n\
         # is refused at the start, both versions said.  The capabilities are what\n\
         # the engine negotiates options with (an option the store lacks is refused\n\
         # up front); `lazy` is false over the wire, and `max_layers` is at most\n\
         # {MAX_LAYERS}.\n\
         #\n\
         # TENANTS.  A store may be used by several engines, each a tenant named by\n\
         # the id of its marker.  The first call of a connection after GetInfo is\n\
         # Claim: every call after it is about that tenant, and a call before it\n\
         # fails `unclaimed`.  A store binds a tenant to the user at the other end\n\
         # of the connection (SO_PEERCRED) at its first Claim and refuses it to any\n\
         # other user, and refuses a tenant beyond the `tenants` of its\n\
         # capabilities: both are `claimed`.  A connection that Connect gave works\n\
         # for the tenant of the one that asked.  The store persists what it knows\n\
         # of its tenants; Claim answers its id and the tenant's generation.\n\
         #\n\
         # RETENTION.  A store removes a file, a layer or an image only when no\n\
         # tenant retains it.  What a tenant retains is what its last Collect kept\n\
         # (`keep`), what its last Sweep named (`live`), and what it Put since: the\n\
         # store notes a Put (its files, its layers and every file their images\n\
         # name) before it links anything.  HoldsObject retains nothing: a file\n\
         # that a layer of a Put names, that the Put does not bring and that the\n\
         # store has no more (another tenant ended it since) fails the Put with\n\
         # `not_found`, nothing of it is noted or linked, and the engine brings\n\
         # the file with the next one.  Collect, Sweep and\n\
         # RemoveFiles are about the tenant of the connection: they replace what it\n\
         # declared, end what it put since, and remove what no tenant retains\n\
         # (a dry run declares nothing).  Leftovers finds the files the caller\n\
         # does not record and no other tenant names, and the recorded files that\n\
         # are gone are the caller's own.\n\
         # Destroy forgets the tenant and removes what no other retains,\n\
         # everything with the last.  The caller of a call that removes holds its\n\
         # engine's exclusive lock of the store: no Put of that tenant runs.  The\n\
         # store holds a lock of its own for the length of one call, never across\n\
         # calls, and never waits for the engine.\n\
         #\n\
         # VERSION.  `proto` changes with every change of the shape of a call or of\n\
         # its meaning, and with a field added to an answer: the interface has no\n\
         # flags but the capabilities, and a store is not converted.\n\
         #\n\
         # LAYER IMAGES.  ImageFiles gives the EROFS image of each layer\n\
         # (crates/fuse/src/layer_erofs.rs is the format): the engine reads the\n\
         # root file system of an image from them, mmapped, with no call for each\n\
         # file.  Put gives the image the engine made of each layer, and its index of\n\
         # stubs, each a memory file sealed against changes.\n\
         #\n\
         # MOUNTS.  Mount answers one mount of a start: the layers for the engine to\n\
         # stack (detached mounts, new at each call, and a pidfd of the process that\n\
         # serves them and a descriptor that keeps their images locked), or a mount\n\
         # the store made ready.  An enforced mount (`accepted`) says what the store\n\
         # measured on each layer; an image none of the accepted digests name fails\n\
         # with `unaccepted`, the layer and what it found.\n\
         #\n\
         # DESCRIPTORS.  A descriptor is a field of type `int` (or `?int`, or\n\
         # `[]int`), named after what it is, whose value is its position among the\n\
         # descriptors of its message; a message carries at most 253 (the kernel's\n\
         # limit of one sendmsg): a Put of many layers is several calls.\n\
         #\n\
         # ERRORS.  Every error is Failed, with its kind, its reason (what the user\n\
         # reads), the remedy of a missing or corrupt artifact, the errno of an I/O\n\
         # error and the layer it is about.  A method a store does not have is the\n\
         # varlink MethodNotFound.\n\
         \n{}\n",
        service::description()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interface_file_is_current() {
        let text = definition();
        velarx_base::testing::assert_interface_file("interfaces/org.velarx.Storage.varlink", &text);
        for method in [
            "GetInfo",
            "Connect",
            "Put",
            "Sync",
            "Mount",
            "ImageFiles",
            "WritableRoot",
        ] {
            assert!(text.contains(&format!("method {method}(")), "{method}");
        }
    }
}
