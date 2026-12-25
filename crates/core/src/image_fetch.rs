// SPDX-License-Identifier: Apache-2.0
//! The engine's end of `org.velarx.ImageFetch`
//! (`velarx_content::imagefetch`): what the FUSE servers of the containers
//! of lazily pulled images ask the engine service of the store for.
//!
//! The engine service of the store binds ONE socket for every lazy layer of
//! the store, for as long as it runs; a connection is scoped to one layer by
//! `OpenLayer`, which carries the token of the layer
//! (`staging/meta/<stem>/token`).  A fetch goes through the funnel of the
//! engine (`ImageService::stage_lazy`): the fetches of every FUSE server
//! and the completion of the pull for the same file wait for one fetch,
//! which the engine's list of fetchers makes, on demand, into the staging
//! directory of the layer.  The engine measures each file it hands over.  A
//! call runs on the runtime of the engine, never on the thread that reads
//! the connections, so that no call waits for another's fetch or commit.

use crate::services::ImageService;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::{Arc, Mutex};
use velarx_base::sync::Locked;
use velarx_content::activation;
use velarx_content::imagefetch::{Ack, FetchReply, Fetched, ImageFetchError, ProfileReply, PROTO};
use velarx_db::LayerKey;
use velarx_proto::info::Info;
use velarx_proto::transfer::{Failure, FailureClass};

/// What the FUSE servers of the lazy layers of a store reach.  Each
/// connection has an endpoint of its own (a clone has no layer yet):
/// `OpenLayer` gives it its layer and the token it showed.
pub struct ProxyEndpoint {
    inner: Arc<Inner>,
    opened: Arc<Mutex<Option<(String, String)>>>,
}

impl Clone for ProxyEndpoint {
    /// The endpoint of another connection: it has no layer until it is
    /// opened.
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            opened: Arc::default(),
        }
    }
}

struct Inner {
    service: ImageService,
    runtime: tokio::runtime::Handle,
}

/// Equal, in a time that does not depend on where they differ.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// What an error of the engine's fetch is: the class and the party that
/// failed.
fn failure_of(e: &velarx_types::ImageError) -> (Failure, Option<String>) {
    match e {
        velarx_types::ImageError::Transfer { party, failure, .. } => {
            (failure.clone(), Some(party.clone()))
        }
        e => (
            Failure {
                class: if matches!(e, velarx_types::ImageError::RegistryNotFound(_)) {
                    FailureClass::NotFound
                } else {
                    FailureClass::Failed
                },
                reason: e.to_string(),
            },
            None,
        ),
    }
}

/// [`failure_of`] as the error of a call.
fn failed(e: &velarx_types::ImageError) -> ImageFetchError {
    let (failure, party) = failure_of(e);
    ImageFetchError::Failed { failure, party }
}

/// An id of an image names a file of the store: nothing else is looked up.
pub fn image_id(image: &str) -> Result<(), ImageFetchError> {
    match matches!(image.len(), 64 | 128)
        && image
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        true => Ok(()),
        false => Err(ImageFetchError::InvalidArgument {
            reason: format!("{image:?} is not the id of an image"),
        }),
    }
}

/// Whether the content of `file` is the one `digest` names: the kernel's
/// measure of it when it has fs-verity, else the fs-verity digest of its
/// content, read from this same descriptor.
fn measured(file: &File, digest: &str) -> Result<(), String> {
    use velarx_storage::FsVerityError;
    let alg = velarx_types::digest::Digest::parse_fsverity(digest)
        .map_err(|e| e.to_string())?
        .alg();
    let found = match velarx_storage::measure_file(file) {
        Ok(m) => m.object().map(|d| d.to_string()),
        Err(FsVerityError::NotEnabled | FsVerityError::NotSupported) => {
            velarx_storage::fsverity_digest_file(alg, file)
                .map(Some)
                .map_err(|e| e.to_string())?
        }
        Err(e) => return Err(e.to_string()),
    };
    match found.as_deref() {
        Some(found) if found == digest => Ok(()),
        found => Err(format!(
            "the file has the fs-verity digest {}, not {digest}",
            found.unwrap_or("none")
        )),
    }
}

impl ProxyEndpoint {
    /// The endpoint of the layers of `service`; the calls run on `runtime`.
    pub fn new(service: ImageService, runtime: tokio::runtime::Handle) -> Self {
        Self {
            inner: Arc::new(Inner { service, runtime }),
            opened: Arc::default(),
        }
    }

    /// The layer `layer`, when `token` is its token.
    fn check(&self, layer: &str, token: &str) -> Result<LayerKey, ImageFetchError> {
        let key = LayerKey::parse(layer).ok_or_else(|| ImageFetchError::InvalidArgument {
            reason: format!("{layer:?} is not the key of a layer"),
        })?;
        let theirs = self
            .inner
            .service
            .staging_area()
            .layer_token(&key)
            .map_err(|_| ImageFetchError::Refused {
                reason: format!("{layer} is not a staged layer"),
            })?;
        if !same(token, &theirs) {
            return Err(ImageFetchError::Refused {
                reason: format!("not the token of the layer {layer}"),
            });
        }
        Ok(key)
    }

    /// The layer this connection was opened for, checked again at each
    /// call: the token goes with the layer, and a connection opened before
    /// is refused from then on.
    fn opened(&self) -> Result<LayerKey, ImageFetchError> {
        let opened = self.opened.locked().clone();
        let (layer, token) = opened.ok_or_else(|| ImageFetchError::NotScoped {
            reason: "a call before OpenLayer".into(),
        })?;
        self.check(&layer, &token)
    }

    /// The image `image`, when the layer of this connection is a layer of
    /// its pull: the profile of an image is asked by its own FUSE servers.
    fn image_of_layer(&self, image: &str) -> Result<(), ImageFetchError> {
        let key = self.opened()?;
        image_id(image)?;
        let pull = self.inner.service.staging_area().pull(image).ok().flatten();
        match pull.is_some_and(|p| p.layers.contains(&key.to_string())) {
            true => Ok(()),
            false => Err(ImageFetchError::Refused {
                reason: format!("the layer {key} is not one of a pull of {image}"),
            }),
        }
    }

    /// The files `digests` of the layer of this connection, fetched together
    /// and measured: the items, in the order asked, and the descriptors they
    /// name.
    async fn fetch_all(
        &self,
        digests: Vec<String>,
    ) -> Result<(Vec<Fetched>, Vec<OwnedFd>), ImageFetchError> {
        let key = self.opened()?;
        if digests.len() > velarx_wire::varlink::MAX_FDS {
            return Err(ImageFetchError::InvalidArgument {
                reason: format!(
                    "{} files, at most {}",
                    digests.len(),
                    velarx_wire::varlink::MAX_FDS
                ),
            });
        }
        for digest in &digests {
            if velarx_types::digest::Digest::parse_fsverity(digest).is_err() {
                return Err(ImageFetchError::InvalidArgument {
                    reason: format!("{digest:?} is not the fs-verity digest of a file"),
                });
            }
            // (a file of the table of contents of the layer, not any digest)
            match self.inner.service.is_file_of_lazy_layer(&key, digest).await {
                Ok(true) => {}
                Ok(false) => {
                    return Err(ImageFetchError::InvalidArgument {
                        reason: format!("{digest} is not a file of the layer {key}"),
                    })
                }
                Err(e) => return Err(failed(&e)),
            }
        }
        let got =
            futures::future::join_all(digests.iter().map(|d| self.fetch_one(d.clone(), key))).await;
        let (mut items, mut fds) = (Vec::new(), Vec::new());
        for (digest, got) in digests.into_iter().zip(got) {
            items.push(match got {
                Ok(file) => Fetched {
                    digest,
                    fd: Some(velarx_sys::fd::position(&mut fds, OwnedFd::from(file))),
                    failure: None,
                    party: None,
                },
                Err((failure, party)) => Fetched {
                    digest,
                    fd: None,
                    failure: Some(failure),
                    party,
                },
            });
        }
        Ok((items, fds))
    }

    /// The file `digest` of `layer`, on demand, through the funnel of the
    /// engine (joined when one is in flight), and measured.
    async fn fetch_one(
        &self,
        digest: String,
        layer: LayerKey,
    ) -> Result<File, (Failure, Option<String>)> {
        let (service, file) = (self.inner.service.clone(), digest.clone());
        let fetched = self
            .inner
            .runtime
            .spawn(async move {
                // (and the files that follow it, in the background)
                service.fetch_lazy_file(&file, &layer).await
            })
            .await
            .unwrap_or_else(|e| {
                Err(velarx_types::ImageError::Io(std::io::Error::other(
                    format!("the fetch ended: {e}"),
                )))
            })
            .map_err(|e| {
                tracing::info!("{digest} of {layer}: {e}");
                failure_of(&e)
            })?;
        let invalid = |reason: String| {
            let failure = Failure {
                class: FailureClass::Invalid,
                reason,
            };
            (failure, None)
        };
        self.inner
            .runtime
            .spawn_blocking(move || {
                measured(&fetched, &digest)?;
                // (a hash that was read from it leaves its position at the end)
                std::io::Seek::rewind(&mut &fetched).map_err(|e| e.to_string())?;
                Ok(fetched)
            })
            .await
            .map_err(|e| invalid(format!("the measure ended: {e}")))?
            .map_err(invalid)
    }
}

mod service {
    #![allow(
        missing_docs,
        reason = "the service macro writes the methods of the interface"
    )]
    use super::*;

    #[zlink::service(
        interface = "org.velarx.ImageFetch",
        vendor = "org.velarx",
        product = "velarx",
        version = env!("CARGO_PKG_VERSION"),
        url = env!("CARGO_PKG_REPOSITORY"),
        types = [FailureClass, Failure, Fetched]
    )]
    impl ProxyEndpoint {
        /// Who serves the interface and what it can do.
        pub async fn get_info(&self) -> Info {
            Info {
                name: "engine".into(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                proto: PROTO,
                ..Info::default()
            }
        }

        /// Scope the connection to the layer `layer` (its key), with the
        /// token of the layer the FUSE server was handed at its start.
        /// Once, before any other call but GetInfo; `Refused` for a wrong
        /// token.
        pub async fn open_layer(
            &self,
            layer: String,
            token: String,
        ) -> Result<Ack, ImageFetchError> {
            self.check(&layer, &token)?;
            let mut opened = self.opened.locked();
            if opened.is_some() {
                return Err(ImageFetchError::NotScoped {
                    reason: "OpenLayer twice".into(),
                });
            }
            *opened = Some((layer, token));
            Ok(Ack {})
        }

        /// Bring the files `digests` (their fs-verity digests, at most
        /// 16) of the layer, which are in neither the store
        /// nor the staging of the layer.  The reply comes when they are
        /// there: one item for each digest, in the order asked, with the
        /// position among the descriptors of the reply of the file the
        /// engine measured, or why it has none (the reader gets EIO).
        #[zlink(return_fds)]
        pub async fn fetch(
            &self,
            digests: Vec<String>,
        ) -> (Result<FetchReply, ImageFetchError>, Vec<OwnedFd>) {
            match self.fetch_all(digests).await {
                Ok((items, fds)) => (Ok(FetchReply { items }), fds),
                Err(e) => (Err(e), Vec::new()),
            }
        }

        /// The startup profile of the image `image` (its id): digests of
        /// files, one a line, at most `max` bytes, in `file`, a sealed
        /// memory file in the reply.
        #[zlink(return_fds)]
        pub async fn get_profile(
            &self,
            image: String,
            max: u64,
        ) -> (Result<ProfileReply, ImageFetchError>, Vec<OwnedFd>) {
            if let Err(e) = self.image_of_layer(&image) {
                return (Err(e), Vec::new());
            }
            let (service, max) = (
                self.inner.service.clone(),
                max.min(velarx_content::fetcher::fetch::PROFILE_MAX_BYTES),
            );
            let files = self
                .inner
                .runtime
                .spawn(async move { service.peer_profile(&image, 65536).await })
                .await
                .unwrap_or_default();
            let mut text = String::new();
            for file in files {
                if (text.len() + file.len() + 1) as u64 > max {
                    break;
                }
                text.push_str(&file);
                text.push('\n');
            }
            match velarx_base::sealed::sealed_memory(text.as_bytes()) {
                Ok(fd) => (Ok(ProfileReply { file: 0 }), vec![fd]),
                Err(e) => (
                    Err(ImageFetchError::Failed {
                        failure: Failure {
                            class: FailureClass::Failed,
                            reason: format!("a memory file for the profile: {e}"),
                        },
                        party: None,
                    }),
                    Vec::new(),
                ),
            }
        }
    }

    /// The interface as the macro described it.
    #[cfg(test)]
    pub(super) fn description() -> String {
        format!("{}", __ProxyEndpoint_INTERFACE_0)
    }
}

/// The text of the interface definition
/// (`interfaces/org.velarx.ImageFetch.varlink`), made from the types and
/// the methods above, with the rules in its header.
#[cfg(test)]
pub fn definition() -> String {
    format!(
        "# SPDX-License-Identifier: Apache-2.0\n\
         #\n\
         # What the FUSE server of a container of a lazily pulled image asks the\n\
         # engine that holds the pull for.  Generated from the Rust types\n\
         # (crates/content/src/imagefetch.rs and crates/core/src/image_fetch.rs) by the\n\
         # test `image_fetch::tests::the_interface_file_is_current`:\n\
         # VELARX_WRITE_INTERFACES=1 cargo test -p velarx-core --lib image_fetch writes it.\n\
         #\n\
         # ONE CONNECTION PER LAYER.  The FUSE server knows no fetcher.  It scopes\n\
         # the connection to one layer with OpenLayer (the key and the token of the\n\
         # layer), once.  For files that are in neither the store nor the staging of\n\
         # the layer it asks Fetch, at most 16 of them, and holds the lookup\n\
         # until the reply.  The engine brings the files through its own list of\n\
         # fetchers, measures each one (its fs-verity digest, or the hash of the same\n\
         # descriptor) and hands it over as a descriptor of the reply, one item for\n\
         # each digest in the order asked.  The FUSE server still takes the\n\
         # kernel's fs-verity measure of what it serves: nothing the engine says is\n\
         # believed beyond a measure.\n\
         #\n\
         # THE SOCKET.  <services>/image-fetch/engine, ONE for the store, bound by the\n\
         # engine service of the store (velarx varlink) and kept bound across its\n\
         # restarts: a reload hands the listener to the next engine, and a service\n\
         # manager with a file descriptor store keeps it for the next start (named\n\
         # velarx-image-fetch.DEV.INO, the socket file it was bound at), so that a\n\
         # FUSE server that connects meanwhile waits in its backlog.  It is bound\n\
         # again only when it is gone.  The FUSE servers reach it by that name, so\n\
         # they reconnect after a restart.  Client and server run as the same user.  The\n\
         # token of a layer is handed to the FUSE server at its start.  A profile is\n\
         # a sealed memory file of digests, one a line, which carries no length.  A\n\
         # descriptor is a field of type `int` whose value is its position among the\n\
         # descriptors of its message.\n\
         #\n\
         # WHEN NO ENGINE ANSWERS.  With the socket kept, a fetch waits for the next\n\
         # engine, up to its timeout; with none (the engine stopped and no store\n\
         # keeps the socket) it is EIO for the container until the next command\n\
         # starts the engine service.  The files that are there are served as\n\
         # before.\n\
         # Who may call: a peer of the same user or root (SO_PEERCRED); any\n\
         # accepted peer may make every call.\n\
         \n{}\n",
        service::description()
    )
}

/// The name of the listener in the file descriptor store of the service
/// manager ([`activation::KeptListener`]).
pub const STORED_PREFIX: &str = "velarx-image-fetch";

/// Whether `name` is that of the listener in the store.
pub fn is_stored(name: &str) -> bool {
    activation::kept_listener_file(STORED_PREFIX, name).is_some()
}

/// The proxy of the store, served while this is held.  When it goes, its
/// socket goes with it (unless another engine bound it since), but for a
/// listener that the service manager keeps, or that is handed on
/// ([`Proxy::hand_on`]): its socket file stays bound, and the FUSE servers
/// that connect meanwhile wait for the next engine in its backlog.
pub struct Proxy {
    listener: Option<activation::KeptListener>,
    /// Its end: dropped, it cuts the connections; sent a time, it drains
    /// them in that time ([`Proxy::drain`])
    stop: Option<tokio::sync::oneshot::Sender<std::time::Duration>>,
    /// Closed when the thread that serves has ended
    ended: Option<tokio::sync::oneshot::Receiver<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// The engine service that the connections of the FUSE servers keep
    /// (given when it serves)
    service: Option<tokio::sync::oneshot::Sender<Arc<activation::Activity>>>,
}

/// What the proxy serves at once: a FUSE server keeps a connection idle
/// for each of a few layers, and one more for each miss it waits for, so a store with many
/// lazy containers needs more than the frontends of the engine do.
const LIMITS: activation::Limits = activation::Limits {
    connections: 1024,
    per_client: 64,
    first_call: std::time::Duration::from_secs(10),
};

impl Drop for Proxy {
    fn drop(&mut self) {
        if let Some(listener) = self.listener.take().filter(|l| !l.stored()) {
            listener.remove_socket();
        }
    }
}

impl Proxy {
    /// The connections of the FUSE servers keep `service` from leaving:
    /// the containers of lazy pulls need the proxy while they run, whatever
    /// the engine does.
    pub fn keep(&mut self, service: Arc<activation::Activity>) {
        if let Some(tx) = self.service.take() {
            let _ = tx.send(service);
        }
    }

    /// Whether the service manager keeps the listener for the next engine.
    pub fn stored(&self) -> bool {
        self.listener.as_ref().is_some_and(|l| l.stored())
    }

    /// Stop accepting connections, for the next engine (they wait in the
    /// backlog), and end those it serves once the calls in progress are
    /// answered, the idle ones at once (their FUSE servers connect again for
    /// the next call); those that take longer than `limit` are cut.
    pub async fn drain(&mut self, limit: std::time::Duration) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(limit);
        }
        if let Some(ended) = self.ended.take() {
            let _ = ended.await;
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    /// Stop serving (no connection is taken after this returns; those
    /// [`Proxy::drain`] did not end are cut) and give the listener, by its
    /// name in the store, to the engine that this process executes (a
    /// reload): its socket file stays.
    pub fn hand_on(mut self) -> Option<(String, std::os::fd::OwnedFd)> {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.listener.take()?.hand_on()
    }

    /// Serve the socket of the store under `services` on a thread of its own
    /// (the servers of zlink are not `Send`); the calls run on the runtime
    /// of the endpoint.  The listener is the one of `kept` that the last
    /// engine kept, when its socket file is there, else bound here; the
    /// service manager of `store` keeps it ([`activation::KeptListener`]).
    /// An error when another engine serves it.
    pub fn start(
        services: &Path,
        endpoint: ProxyEndpoint,
        kept: Vec<(String, std::os::fd::OwnedFd)>,
        store: Option<&std::ffi::OsStr>,
    ) -> std::io::Result<Self> {
        let socket = velarx_content::imagefetch::socket(services);
        if let Some(dir) = socket.parent() {
            velarx_base::ipc::create_private_dirs(dir)?;
        }
        // (a socket nobody listens on is bound again; the path may be longer
        // than a socket address holds)
        let Some((kept, listener)) = activation::KeptListener::take_or_bind(
            &socket,
            STORED_PREFIX,
            kept,
            store,
            Self::bind,
        )?
        else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("another engine serves {}", socket.display()),
            ));
        };
        listener.set_nonblocking(true)?;
        let (stop, stopped) = tokio::sync::oneshot::channel::<std::time::Duration>();
        let (ended_tx, ended) = tokio::sync::oneshot::channel::<()>();
        let (service, keeps) = tokio::sync::oneshot::channel::<Arc<activation::Activity>>();
        let thread = std::thread::Builder::new()
            .name("image-fetch".into())
            .spawn(move || {
                let _ended = ended_tx;
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::warn!("image-fetch: {e}");
                        return;
                    }
                };
                let local = tokio::task::LocalSet::new();
                local.block_on(&runtime, async move {
                    let listener = match tokio::net::UnixListener::from_std(listener) {
                        Ok(l) => l,
                        Err(e) => {
                            tracing::warn!("image-fetch: {e}");
                            return;
                        }
                    };
                    let activity = activation::Activity::new(LIMITS);
                    let kept = async {
                        match keeps.await {
                            Ok(service) => activity.clone().keep_while_served(service).await,
                            Err(_) => std::future::pending().await,
                        }
                    };
                    let serving = activation::serve_varlink_on(
                        listener,
                        None,
                        velarx_base::ipc::trusted_uid,
                        activity.clone(),
                        "image-fetch",
                        endpoint,
                    );
                    tokio::pin!(serving);
                    let drain = tokio::select! {
                        () = &mut serving => None,
                        () = kept => None,
                        asked = stopped => asked.ok(),
                    };
                    if let Some(limit) = drain {
                        let drained = async {
                            tokio::join!(activity.stop_accepting(), &mut serving);
                        };
                        if tokio::time::timeout(limit, drained).await.is_err() {
                            tracing::warn!(
                                "image-fetch: calls not answered in {}s are cut",
                                limit.as_secs()
                            );
                        }
                    }
                });
            })?;
        Ok(Self {
            listener: Some(kept),
            stop: Some(stop),
            ended: Some(ended),
            thread: Some(thread),
            service: Some(service),
        })
    }

    /// The listener of `socket`, bound here unless another engine serves
    /// it (None); under its lock.
    fn bind(socket: &Path) -> std::io::Result<Option<std::os::unix::net::UnixListener>> {
        match velarx_content::imagefetch::connect(socket) {
            Ok(_) => Ok(None),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                let listener = velarx_base::ipc::bind_private_long(socket)?;
                velarx_base::ipc::tag_varlink(&listener, Some(socket));
                Ok(Some(listener))
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interface_file_is_current() {
        let text = definition();
        velarx_base::testing::assert_interface_file(
            "interfaces/org.velarx.ImageFetch.varlink",
            &text,
        );
        for method in ["GetInfo", "OpenLayer", "Fetch", "GetProfile"] {
            assert!(text.contains(&format!("method {method}(")), "{method}");
        }
        assert!(!text.contains("[`"), "a rustdoc link in the definition");
    }

    #[tokio::test]
    async fn a_call_needs_the_token_of_its_layer() {
        use velarx_types::digest::{Algorithm, Digest};
        let dir = tempfile::tempdir().unwrap();
        let db = velarx_db::Database::open_in_memory().await.unwrap();
        let pool = crate::storage_driver::Pool::at(dir.path());
        let service = ImageService::new(
            db,
            pool,
            dir.path().join("staging"),
            velarx_storage::VerityMode::Off,
        )
        .unwrap();
        let endpoint = ProxyEndpoint::new(service.clone(), tokio::runtime::Handle::current());
        let key = LayerKey::Toc(Digest::of(Algorithm::Sha256, b"toc"));
        let area = service.staging_area();
        let layer = velarx_content::pull::staged::StagedLayerMeta {
            key: key.to_string(),
            blob: Digest::of(Algorithm::Sha256, b"blob").to_string(),
            size: 1,
            registry_ref: None,
            reach: Default::default(),
            erofs: "sha256:00".into(),
            owners: "[[0],[0]]".into(),
            inline: 0,
            inlined: Vec::new(),
            created_at: "2026-01-01T00:00:00+00:00".into(),
        };
        area.publish_layer(&velarx_content::pull::staged::NewLayer {
            meta: layer,
            tarsplit: b"ts",
            toc_z: b"tz",
        })
        .unwrap();
        let token = area.layer_token(&key).unwrap();
        let layer = key.to_string();
        assert_eq!(endpoint.check(&layer, &token).unwrap(), key);
        assert!(matches!(
            endpoint.check(&layer, &"0".repeat(32)),
            Err(ImageFetchError::Refused { .. })
        ));
        // (another layer, a name that is not one)
        let other = LayerKey::Toc(Digest::of(Algorithm::Sha256, b"other")).to_string();
        assert!(matches!(
            endpoint.check(&other, &token),
            Err(ImageFetchError::Refused { .. })
        ));
        assert!(matches!(
            endpoint.check("../x", &token),
            Err(ImageFetchError::InvalidArgument { .. })
        ));
        // (an opened connection is refused once the token went with the
        // layer, and asks for the profile of no other image)
        let conn = endpoint.clone();
        assert!(matches!(
            conn.opened(),
            Err(ImageFetchError::NotScoped { .. })
        ));
        conn.open_layer(layer.clone(), token).await.unwrap();
        assert_eq!(conn.opened().unwrap(), key);
        assert!(matches!(
            conn.image_of_layer(&"c".repeat(64)),
            Err(ImageFetchError::Refused { .. })
        ));
        std::fs::remove_file(area.layer_dir(&key).join("token")).unwrap();
        assert!(matches!(
            conn.opened(),
            Err(ImageFetchError::Refused { .. })
        ));
    }

    /// What the engine hands over is measured: a file that has the digest it
    /// is asked for, with or without fs-verity of its own, and no other.
    #[test]
    fn a_file_is_measured_before_it_is_handed_over() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("f");
        std::fs::write(&path, b"hello\n").unwrap();
        let file = File::open(&path).unwrap();
        let digest =
            velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, b"hello\n");
        assert_eq!(measured(&file, &digest), Ok(()));
        let other =
            velarx_storage::fsverity_digest_of(velarx_types::digest::Algorithm::Sha256, b"bye\n");
        assert!(measured(&file, &other).unwrap_err().contains("not"));
    }

    #[test]
    fn tokens_are_compared_whole() {
        assert!(same("abcd", "abcd"));
        assert!(!same("abcd", "abce"));
        assert!(!same("abcd", "abc"));
        assert!(!same("", "a"));
    }
}
