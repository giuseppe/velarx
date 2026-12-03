// SPDX-License-Identifier: Apache-2.0
//! The registry reached through the registry fetcher (`velarx-registry`):
//! this process holds no credentials for it and makes no request.
//!
//! A pull's metadata (manifests and small blobs) comes with `GetFile` and
//! `GetBlob` on a connection scoped to its repository (`Open`), the calls of
//! `org.velarx.Registry` (tags, search, login, download) on a connection of
//! their own.
//! Everything the fetcher sends is untrusted: the callers check the digests.

use crate::fetcher::fetch::{Blob, FetcherError, FileKind, SignedRecord, SIGNATURES_MAX_BYTES};
use crate::fetcher::fetch_client::{Access, CallError, FetchConn, Scoping};
use crate::fetcher::proto::{Hit, RegistryError, Remote};
use crate::list::RegistryOrigin;
use bytes::Bytes;
use std::sync::Arc;
use velarx_proto::transfer::FailureClass;
use velarx_registry::target::MAX_MANIFEST_SIZE;
use velarx_types::digest::Digest;
use velarx_types::{ImageError, ImageResult};

/// The party of the origin of a pull: the registry fetcher.
const REGISTRY: &str = "registry";

/// The party of the origin of a path: the directory fetcher.
const PATH: &str = "dir";

/// The process of the origin of a path (`velarx-dir --origin`) and the
/// connection that holds its scope: the metadata comes on a connection it
/// hands out (`Connect`), and so do the layers.
pub struct PathOrigin {
    scoped: tokio::sync::Mutex<FetchConn>,
    /// How long it may be silent in a call
    idle: std::time::Duration,
}

impl PathOrigin {
    /// Start the origin process of `source` (the scheme and the selector,
    /// `Origin::source_text`) and give it `target`, the path as a
    /// descriptor the client opened.
    pub async fn start(
        origin: &RegistryOrigin,
        source: &str,
        target: std::os::fd::OwnedFd,
        verity: bool,
    ) -> ImageResult<Arc<Self>> {
        let party = PATH;
        let mut conn = origin
            .connect_dir_origin(crate::list::Direction::Pull)
            .await
            .map_err(|e| {
                ImageError::transfer(
                    party,
                    FailureClass::Transient,
                    format!("the directory origin: {e}"),
                )
            })?;
        conn.get_info().await.map_err(path_error)?;
        conn.open(Scoping {
            verity,
            source: Some(source),
            tls_verify: None,
            mirrors: true,
            target: Some(target),
            access: None,
            idle: origin.idle(),
        })
        .await
        .map_err(path_error)?;
        Ok(Arc::new(Self {
            scoped: tokio::sync::Mutex::new(conn),
            idle: origin.idle(),
        }))
    }

    /// Another connection with the scope of the origin.
    pub async fn connect(&self) -> ImageResult<FetchConn> {
        self.scoped.lock().await.connect().await.map_err(path_error)
    }
}

/// What the origin process of a path answered, as an error of the image: a
/// Docker format it refuses by name is the image's.
fn path_error(e: CallError) -> ImageError {
    match e {
        CallError::Fetcher(FetcherError::NotSupported { feature }) => {
            ImageError::DockerFormat(feature)
        }
        e => image_error_of(PATH, e),
    }
}

/// What the registry fetcher answered, as an error of the image.
pub(super) fn image_error(e: CallError) -> ImageError {
    image_error_of(REGISTRY, e)
}

/// What the fetcher `party` answered, as an error of the image.
pub fn image_error_of(party: &str, e: CallError) -> ImageError {
    let (class, reason) = match e {
        CallError::Fetcher(FetcherError::Failed { failure })
        | CallError::Registry(RegistryError::Failed { failure }) => (failure.class, failure.reason),
        e @ CallError::NoMethod => (FailureClass::Unavailable, e.to_string()),
        e => (FailureClass::Transient, e.to_string()),
    };
    ImageError::transfer(party, class, reason)
}

/// Whether the registry says it does not have the item.
fn absent(e: &CallError) -> bool {
    let failure = match e {
        CallError::NoMethod => return true,
        CallError::Fetcher(FetcherError::Failed { failure })
        | CallError::Registry(RegistryError::Failed { failure }) => failure,
        _ => return false,
    };
    matches!(
        failure.class,
        FailureClass::Unavailable | FailureClass::NotFound
    )
}

/// The bytes of the sealed memory file `file` that `party` answered for
/// `name`: at most `max`, and sealed.
fn sealed_bytes(party: &str, file: &std::fs::File, max: u64, name: &str) -> ImageResult<Vec<u8>> {
    velarx_base::sealed::read_sealed_whole(file, max).map_err(|what| {
        ImageError::transfer_of(
            party,
            name,
            FailureClass::Invalid,
            format!("the item {what}"),
        )
    })
}

/// Which process answers the metadata calls of a pull.
#[derive(Clone)]
enum Via {
    /// The registry fetcher
    Registry(Arc<RegistryOrigin>),
    /// `velarx-dir --origin`: a path
    Path(Arc<PathOrigin>),
    /// The process of a `[[transports]]`, as its entry reaches it, and how
    /// long it may be silent in a call (its `idle_timeout_secs`)
    Transport(velarx_config::Reach, std::time::Duration),
}

/// Where one pull gets its metadata: the registry fetcher, on a connection
/// scoped to the repository (with its TLS setting and the credentials of
/// the command), made at the first call and kept for the next.
#[derive(Clone)]
pub struct OriginNet {
    via: Via,
    repository: String,
    tls_verify: bool,
    /// The registry is reached through its mirrors (the pull of an image);
    /// not when what is read is the state of the destination of a push
    mirrors: bool,
    /// The credentials and certificates of the command, for the scope
    access: Option<Access>,
    /// fs-verity is enabled on the files of the process before they have
    /// their name
    verity: bool,
    conn: Arc<tokio::sync::Mutex<Option<FetchConn>>>,
    /// Asked in order: the registry, and fetchers for what a digest names
    sources: Vec<Source>,
}

/// One place [`OriginNet`] asks.
#[derive(Clone)]
pub enum Source {
    /// Fetchers of `[pull] sources`, for what a digest names
    Fetchers(Arc<MetadataSources>),
    /// The origin (the registry fetcher), for a tag too
    Registry,
}

impl OriginNet {
    /// What is asked, in order, instead of the registry alone; without
    /// [`Source::Registry`] the registry is not asked at all.
    pub fn with_sources(mut self, sources: Vec<Source>) -> Self {
        self.sources = sources;
        self
    }

    /// `repository`: the reference the image is pulled from, as it is
    /// recorded for its layers (`registry_ref`).
    pub fn new(origin: Arc<RegistryOrigin>, repository: String, tls_verify: bool) -> Self {
        Self {
            via: Via::Registry(origin),
            repository,
            tls_verify,
            mirrors: true,
            access: None,
            verity: false,
            conn: Arc::default(),
            sources: vec![Source::Registry],
        }
    }

    /// Where the metadata of a pull of a path comes from: the origin
    /// process, on a connection it hands out of its own scope.
    pub fn of_path(path: Arc<PathOrigin>) -> Self {
        Self {
            via: Via::Path(path),
            repository: String::new(),
            tls_verify: false,
            mirrors: true,
            access: None,
            verity: false,
            conn: Arc::default(),
            sources: vec![Source::Registry],
        }
    }

    /// Where the metadata of a pull from the transport at `reach` comes
    /// from: its process, scoped to `location` (`SCHEME://...`) and with
    /// the credentials of the command.
    pub fn of_transport(
        reach: velarx_config::Reach,
        idle: std::time::Duration,
        location: String,
        tls_verify: bool,
    ) -> Self {
        Self {
            via: Via::Transport(reach, idle),
            repository: location,
            tls_verify,
            mirrors: true,
            access: None,
            verity: false,
            conn: Arc::default(),
            sources: vec![Source::Registry],
        }
    }

    /// Another connection with the scope of the origin (`Connect`), for the
    /// calls with replies to come.
    pub async fn connect(&self) -> ImageResult<FetchConn> {
        let mut slot = self.conn.lock().await;
        let conn = self.scoped(&mut slot).await?;
        conn.connect().await.map_err(|e| self.failed(e))
    }

    /// How long the fetcher may be silent in a call.
    pub fn idle(&self) -> std::time::Duration {
        match &self.via {
            Via::Registry(origin) => origin.idle(),
            Via::Path(path) => path.idle,
            Via::Transport(_, idle) => *idle,
        }
    }

    /// The party the answers are of.
    pub(crate) fn party(&self) -> &str {
        match &self.via {
            Via::Registry(_) => REGISTRY,
            Via::Path(_) => PATH,
            Via::Transport(..) => self.repository.split("://").next().unwrap_or("transport"),
        }
    }

    fn failed(&self, e: CallError) -> ImageError {
        match &self.via {
            Via::Path(_) => path_error(e),
            _ => image_error_of(self.party(), e),
        }
    }

    /// The scope has the credentials and certificates of `access` (a sealed
    /// memory file the fetcher reads; none: it uses its own).
    pub fn with_access(mut self, access: Option<Access>) -> Self {
        self.access = access;
        self
    }

    /// The scope reaches the registry itself, never through its mirrors:
    /// what is read of the destination of a push (the manifest and the
    /// index it extends) is its own state, not a copy of it.
    pub fn without_mirrors(mut self) -> Self {
        self.mirrors = false;
        self
    }

    /// The scope has fs-verity enabled on the files the process writes
    /// before they have their name.
    pub fn with_verity(mut self, verity: bool) -> Self {
        self.verity = verity;
        self
    }

    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// The connection scoped to the repository (or the origin), made at the
    /// first call.
    async fn scoped<'a>(&self, slot: &'a mut Option<FetchConn>) -> ImageResult<&'a mut FetchConn> {
        if slot.is_none() {
            let (mut conn, idle) = match &self.via {
                Via::Path(path) => {
                    *slot = Some(path.connect().await?);
                    return Ok(slot.as_mut().expect("made above"));
                }
                Via::Registry(origin) => {
                    let conn = origin.connect().await.map_err(|e| {
                        ImageError::transfer(REGISTRY, FailureClass::Transient, e.to_string())
                    })?;
                    (conn, origin.idle())
                }
                Via::Transport(reach, idle) => {
                    let mut conn = crate::list::connect_reach(reach).await.map_err(|e| {
                        ImageError::transfer(self.party(), FailureClass::Unavailable, e.to_string())
                    })?;
                    conn.get_info().await.map_err(|e| self.failed(e))?;
                    (conn, *idle)
                }
            };
            conn.open(Scoping {
                verity: self.verity,
                source: Some(&self.repository),
                tls_verify: Some(self.tls_verify),
                mirrors: self.mirrors,
                target: None,
                access: Access::fds(self.access.as_ref()).into_iter().next(),
                idle,
            })
            .await
            .map_err(|e| self.failed(e))?;
            *slot = Some(conn);
        }
        Ok(slot.as_mut().expect("made above"))
    }

    /// What a call to the registry fetcher answered: None when it does not
    /// have the item; a connection that failed is not used again.
    fn answered<T>(
        &self,
        slot: &mut Option<FetchConn>,
        got: Result<T, CallError>,
    ) -> ImageResult<Option<T>> {
        match got {
            Ok(item) => Ok(Some(item)),
            Err(e) if absent(&e) => Ok(None),
            Err(e) => {
                if matches!(e, CallError::Io(_) | CallError::Protocol(_)) {
                    *slot = None;
                }
                Err(self.failed(e))
            }
        }
    }

    /// What is said of `what` (a tag or a digest) when `registry` is not
    /// one of the sources and no other had it.
    fn unlisted(what: &str) -> ImageError {
        let reason = match what.parse::<Digest>() {
            Ok(_) => "`registry` is not one of the sources, and no other has it",
            Err(_) => "`registry` is not one of the sources",
        };
        ImageError::transfer_of(REGISTRY, what, FailureClass::Unavailable, reason)
    }

    /// The records of the signatures of the manifest `digest` that the
    /// sources give: `reference` is the name of the image (`NAME[:TAG]`)
    /// with the digest (`@DIGEST`).  The registry fetcher reads the
    /// lookaside storage on the network and the sigstore attachments; an
    /// error of it is the pull's, as the fetchers of `[pull] sources` have
    /// none (what they cannot give is left out), unless it cannot be
    /// reached and a source before it gave records: fewer signatures can
    /// only make the policy refuse more.
    pub async fn fetched_signatures(
        &self,
        reference: &str,
        digest: &Digest,
    ) -> ImageResult<Vec<SignedRecord>> {
        let mut records = Vec::new();
        for source in &self.sources {
            match source {
                Source::Fetchers(fetchers) => {
                    records.extend(fetchers.signatures(&digest.to_string()).await);
                }
                Source::Registry => match self.registry_signatures(reference).await {
                    Ok(given) => records.extend(given),
                    Err(e)
                        if !records.is_empty()
                            && matches!(
                                e.class(),
                                Some(FailureClass::Transient | FailureClass::Unavailable)
                            ) =>
                    {
                        tracing::debug!("The registry gives no signatures: {e}");
                    }
                    Err(e) => return Err(e),
                },
            }
        }
        Ok(records)
    }

    async fn registry_signatures(&self, reference: &str) -> ImageResult<Vec<SignedRecord>> {
        let mut slot = self.conn.lock().await;
        let conn = self.scoped(&mut slot).await?;
        let got = conn
            .get_file(FileKind::Signatures, Some(reference), SIGNATURES_MAX_BYTES)
            .await
            .map(|(file, _)| file);
        let Some(file) = self.answered(&mut slot, got)? else {
            return Ok(Vec::new());
        };
        let body = sealed_bytes(self.party(), &file, SIGNATURES_MAX_BYTES, reference)?;
        serde_json::from_slice(&body).map_err(|e| {
            ImageError::transfer_of(
                self.party(),
                reference,
                FailureClass::Invalid,
                format!("the signatures are not records: {e}"),
            )
        })
    }

    /// What the registry fetcher says of the referrers of the manifest
    /// `reference` (`NAME@DIGEST`) names: the JSON of the signature layers
    /// they hold, untrusted.  None when the registry does not answer.
    pub async fn referrers(&self, reference: &str) -> ImageResult<Option<Vec<u8>>> {
        let mut slot = self.conn.lock().await;
        let conn = self.scoped(&mut slot).await?;
        let got = conn
            .get_file(FileKind::Referrers, Some(reference), SIGNATURES_MAX_BYTES)
            .await
            .map(|(file, _)| file);
        let Some(file) = self.answered(&mut slot, got)? else {
            return Ok(None);
        };
        sealed_bytes(self.party(), &file, SIGNATURES_MAX_BYTES, reference).map(Some)
    }

    /// The manifest `reference` (a tag or a digest) names and the digest of
    /// its bytes, from the first source that has it (only the registry
    /// resolves a tag); None if the registry does not have it.
    pub async fn manifest_opt(&self, reference: &str) -> ImageResult<Option<(Bytes, Digest)>> {
        let digest = reference.parse::<Digest>().ok();
        let mut got = Err(Self::unlisted(reference));
        for source in &self.sources {
            match (source, digest) {
                (Source::Registry, _) => {
                    got = self.registry_manifest(reference).await;
                    if matches!(got, Ok(Some(_))) {
                        break;
                    }
                }
                (Source::Fetchers(fetchers), Some(digest)) => {
                    if let Some(bytes) = fetchers.manifest(&digest).await {
                        return Ok(Some((bytes, digest)));
                    }
                }
                (Source::Fetchers(_), None) => {}
            }
        }
        got
    }

    /// [`OriginNet::manifest_opt`] of the origin; no reference (`""`) is the
    /// manifest the location of the scope names.
    async fn registry_manifest(&self, reference: &str) -> ImageResult<Option<(Bytes, Digest)>> {
        let mut slot = self.conn.lock().await;
        let conn = self.scoped(&mut slot).await?;
        let named = (!reference.is_empty()).then_some(reference);
        let got = conn
            .get_file(FileKind::Manifest, named, MAX_MANIFEST_SIZE)
            .await;
        let Some((file, _)) = self.answered(&mut slot, got)? else {
            return Ok(None);
        };
        let body = sealed_bytes(self.party(), &file, MAX_MANIFEST_SIZE, reference)?;
        // (bytes that are not those of the digest asked for: the party lied)
        let digest =
            velarx_registry::target::manifest_digest(reference, &body).map_err(|e| match e {
                ImageError::DigestMismatch { .. } => ImageError::transfer_of(
                    self.party(),
                    reference,
                    FailureClass::Invalid,
                    e.to_string(),
                ),
                e => e,
            })?;
        Ok(Some((Bytes::from(body), digest)))
    }

    pub async fn manifest(&self, reference: &str) -> ImageResult<(Bytes, Digest)> {
        self.manifest_opt(reference).await?.ok_or_else(|| {
            let hint = match reference.parse::<Digest>() {
                Ok(d) if d.alg() != velarx_types::digest::Algorithm::Sha256 => format!(
                    ": a registry may not address manifests by {}; name the tag as well (NAME:TAG@{d})",
                    d.alg()
                ),
                _ => String::new(),
            };
            ImageError::transfer_of(
                self.party(),
                reference,
                FailureClass::NotFound,
                format!("manifest of {} is unknown{hint}", self.repository),
            )
        })
    }

    /// The index of the images of the origin of a path.
    pub async fn path_index(&self) -> ImageResult<Bytes> {
        let mut slot = self.conn.lock().await;
        let conn = self.scoped(&mut slot).await?;
        let (file, _) = match conn
            .get_file(FileKind::Manifest, None, MAX_MANIFEST_SIZE)
            .await
        {
            Ok(got) => got,
            Err(e) => {
                if matches!(e, CallError::Io(_) | CallError::Protocol(_)) {
                    *slot = None;
                }
                // (what the origin says of its index, absent or not, is
                // what is wrong with the archive)
                return Err(self.failed(e));
            }
        };
        Ok(Bytes::from(sealed_bytes(
            self.party(),
            &file,
            MAX_MANIFEST_SIZE,
            "the index",
        )?))
    }

    /// The blob, written into `file` (empty, the engine's, open for
    /// reading and writing) by the first source that has it, and measured:
    /// its size and its digest are the descriptor's.
    pub async fn blob_into(&self, blob: &Blob, file: &std::fs::File) -> ImageResult<()> {
        let mut got = Err(Self::unlisted(&blob.digest));
        for source in &self.sources {
            match source {
                Source::Registry => {
                    got = self.registry_blob(blob, file).await;
                    if got.is_ok() {
                        break;
                    }
                }
                Source::Fetchers(fetchers) => {
                    if fetchers.blob(blob, file).await {
                        return Ok(());
                    }
                }
            }
        }
        got
    }

    /// A small blob (a configuration): its bytes, of the size of its
    /// descriptor and of its digest.
    pub async fn small_blob(&self, blob: &Blob, limit: u64) -> ImageResult<Bytes> {
        if blob.size > limit {
            return Err(ImageError::transfer_of(
                self.party(),
                blob.digest.clone(),
                FailureClass::Invalid,
                "the blob is too large",
            ));
        }
        let file = rustix::fs::memfd_create("blob", rustix::fs::MemfdFlags::CLOEXEC)
            .map(std::fs::File::from)
            .map_err(|e| ImageError::Io(e.into()))?;
        self.blob_into(blob, &file).await?;
        Ok(Bytes::from(written_bytes(
            &file,
            blob.size,
            limit,
            &blob.digest,
        )?))
    }

    async fn registry_blob(&self, blob: &Blob, file: &std::fs::File) -> ImageResult<()> {
        let mut slot = self.conn.lock().await;
        let conn = self.scoped(&mut slot).await?;
        reset(file)?;
        let got = conn.get_blob(blob, file, self.idle()).await;
        self.answered(&mut slot, got)?.ok_or_else(|| {
            ImageError::transfer_of(
                self.party(),
                blob.digest.clone(),
                FailureClass::NotFound,
                if matches!(self.via, Via::Registry(_)) {
                    "the registry has no such blob"
                } else {
                    "the origin has no such blob"
                },
            )
        })?;
        measure(self.party(), blob, file).await
    }
}

/// `file` empty and at its start, for a source to write the blob into.
fn reset(file: &std::fs::File) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom};
    file.set_len(0)?;
    (&*file).seek(SeekFrom::Start(0)).map(|_| ())
}

/// That `file`, which `party` wrote, is the blob `blob` describes: it has
/// its size and its digest.  Read in pieces, so that no blob is in memory.
async fn measure(party: &str, blob: &Blob, file: &std::fs::File) -> ImageResult<()> {
    let invalid = |what: String| {
        ImageError::transfer_of(party, blob.digest.clone(), FailureClass::Invalid, what)
    };
    let digest: Digest = blob
        .digest
        .parse()
        .map_err(|_| invalid("not the digest of a blob".into()))?;
    let (file, size) = (file.try_clone()?, blob.size);
    let (length, got) = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
        use std::os::unix::fs::FileExt;
        let mut hasher = velarx_types::digest::DigestWriter::for_digest(&digest);
        let mut buf = vec![0u8; 1 << 20];
        let mut at = 0u64;
        loop {
            let n = file.read_at(&mut buf, at)?;
            if n == 0 {
                return Ok((at, (hasher.finalize(), digest)));
            }
            hasher.update(&buf[..n]);
            at += n as u64;
        }
    })
    .await
    .map_err(std::io::Error::other)??;
    if length != size {
        return Err(invalid(format!(
            "{length} bytes, the descriptor says {size}"
        )));
    }
    if got.0 != got.1 {
        return Err(invalid(format!("the digest of what it sent is {}", got.0)));
    }
    Ok(())
}

/// The bytes of a file the fetcher wrote (not sealed: the engine made it and
/// the fetcher wrote into it): `length` of them, which the file has, at most
/// `max`.
fn written_bytes(file: &std::fs::File, length: u64, max: u64, name: &str) -> ImageResult<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let invalid =
        |what: String| ImageError::transfer_of(REGISTRY, name, FailureClass::Invalid, what);
    let meta = file.metadata().map_err(|e| invalid(e.to_string()))?;
    if length > max || meta.len() != length {
        return Err(invalid(format!(
            "the fetcher wrote {} bytes for {length}, at most {max}",
            meta.len()
        )));
    }
    let mut bytes = vec![0u8; length as usize];
    file.read_exact_at(&mut bytes, 0)
        .map_err(|e| invalid(e.to_string()))?;
    Ok(bytes)
}

/// Fetchers of `[pull] sources` asked for the metadata of a pull by digest:
/// what one sends is untrusted, and is used only when it has the digest
/// asked for, so that the next source is asked when nobody sent it right.
pub struct MetadataSources {
    links: tokio::sync::Mutex<Vec<crate::pull::staged_fetch::Link>>,
}

impl MetadataSources {
    /// The links that accept a bare scope.
    pub async fn open(links: Vec<crate::pull::staged_fetch::Link>) -> Arc<Self> {
        let mut opened = Vec::new();
        for mut link in links {
            let scope = Scoping::bare(link.idle);
            match crate::idle::within(link.idle, link.conn.open(scope)).await {
                Ok(()) => opened.push(link),
                Err(e) => tracing::debug!("The fetcher {} is left out: {e}", link.name),
            }
        }
        Arc::new(Self {
            links: tokio::sync::Mutex::new(opened),
        })
    }

    /// The manifest `digest` names, from the first fetcher that has it.
    pub async fn manifest(&self, digest: &Digest) -> Option<Bytes> {
        let mut links = self.links.lock().await;
        for link in links.iter_mut() {
            let got = crate::idle::within(
                link.idle,
                link.conn.get_file(
                    FileKind::Manifest,
                    Some(&digest.to_string()),
                    MAX_MANIFEST_SIZE,
                ),
            )
            .await;
            if let Some(bytes) =
                checked(&link.name, digest, got.ok().map(|g| g.0), MAX_MANIFEST_SIZE)
            {
                return Some(bytes);
            }
        }
        None
    }

    /// The records of the signatures of `reference` (a manifest digest, or
    /// a name and tag) that the fetchers give, together: those of one
    /// manifest digest are one record, each signature once.  Untrusted, to
    /// be judged.
    pub async fn signatures(&self, reference: &str) -> Vec<SignedRecord> {
        let mut links = self.links.lock().await;
        let mut records = Vec::new();
        for link in links.iter_mut() {
            let got = crate::idle::within(
                link.idle,
                link.conn
                    .get_file(FileKind::Signatures, Some(reference), SIGNATURES_MAX_BYTES),
            )
            .await
            .map(|(file, _)| file);
            let file = match got {
                Ok(file) => file,
                Err(e) => {
                    tracing::debug!("The fetcher {} gives no signatures: {e}", link.name);
                    continue;
                }
            };
            let given = velarx_base::sealed::read_sealed_whole(&file, SIGNATURES_MAX_BYTES).ok();
            let Some(given) =
                given.and_then(|b| serde_json::from_slice::<Vec<SignedRecord>>(&b).ok())
            else {
                continue;
            };
            records.extend(given);
        }
        SignedRecord::merged(records)
    }

    /// The blob `blob` names, written into `file` by the first fetcher that
    /// has it with its size and digest.
    pub async fn blob(&self, blob: &Blob, file: &std::fs::File) -> bool {
        let mut links = self.links.lock().await;
        for link in links.iter_mut() {
            if reset(file).is_err() {
                return false;
            }
            let got = link.conn.get_blob(blob, file, link.idle).await;
            if got.is_ok() && measure(&link.name, blob, file).await.is_ok() {
                return true;
            }
            tracing::debug!(
                "The fetcher {}: {} is not what it says",
                link.name,
                blob.digest
            );
        }
        false
    }
}

/// The bytes of the sealed memory file `file` if they have the digest.
fn checked(party: &str, digest: &Digest, file: Option<std::fs::File>, max: u64) -> Option<Bytes> {
    let bytes = velarx_base::sealed::read_sealed_whole(&file?, max).ok()?;
    if Digest::of(digest.alg(), &bytes) != *digest {
        tracing::debug!("The fetcher {party}: {digest} is not what it says");
        return None;
    }
    Some(Bytes::from(bytes))
}

/// A repository of a registry reached through the registry fetcher for
/// what a pull does not do: the tags, a search, a login and a push.  This
/// process opens no connection to the registry and holds no credential of
/// it: the credentials and certificates of the command (when it has some)
/// go to the fetcher in a sealed memory file, never in a message.
#[derive(Clone)]
pub struct OriginRemote {
    origin: Arc<RegistryOrigin>,
    remote: Remote,
    access: Option<Access>,
}

impl OriginRemote {
    /// `repository`: `registry/name`, with no tag or digest.
    pub fn new(
        origin: Arc<RegistryOrigin>,
        repository: &str,
        tls_verify: bool,
        access: &velarx_registry::auth::RegistryAccess,
    ) -> ImageResult<Self> {
        let access = Access::new(access).map_err(ImageError::Io)?;
        Ok(Self {
            remote: Remote {
                repository: repository.to_string(),
                tls_verify: Some(tls_verify),
                access: access.as_ref().map(|_| 0),
            },
            origin,
            access,
        })
    }

    /// A connection for one call.
    async fn conn(&self) -> ImageResult<FetchConn> {
        self.origin
            .connect()
            .await
            .map_err(|e| ImageError::transfer(REGISTRY, FailureClass::Transient, e.to_string()))
    }

    /// The tags of the repository, every page of them.
    pub async fn tags(&self) -> ImageResult<Vec<String>> {
        // (a call of the registry fetcher is bounded as those of a pull)
        let mut conn = self.conn().await?;
        crate::idle::within(
            self.origin.idle(),
            conn.tags(&self.remote, self.access.as_ref()),
        )
        .await
        .map_err(image_error)
    }

    /// The hits of a search of `needle` in the registry, at most `n`.
    pub async fn search(&self, needle: &str, n: usize) -> ImageResult<Vec<Hit>> {
        let mut conn = self.conn().await?;
        crate::idle::within(
            self.origin.idle(),
            conn.search(
                &self.remote,
                self.access.as_ref(),
                (needle, u64::try_from(n).unwrap_or(u64::MAX)),
            ),
        )
        .await
        .map_err(image_error)
    }

    /// Whether the registry takes the credentials of the command: why not
    /// otherwise (`Unauthorized`: it refused them, in its words).
    pub async fn login(&self) -> ImageResult<()> {
        let Some(access) = &self.access else {
            return Err(ImageError::transfer(
                REGISTRY,
                FailureClass::Failed,
                "there are no credentials to check",
            ));
        };
        let mut conn = self.conn().await?;
        match crate::idle::within(self.origin.idle(), conn.login(&self.remote, access)).await {
            Ok(()) => Ok(()),
            Err(e) => Err(image_error(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use velarx_proto::transfer::Failure;

    /// A Docker format that the origin of a path refuses by name is the
    /// image's; what another fetcher refuses is that fetcher's.
    #[test]
    fn only_the_origin_of_a_path_refuses_a_docker_format() {
        let refused = || {
            CallError::Fetcher(FetcherError::NotSupported {
                feature: "v1".into(),
            })
        };
        assert!(matches!(
            path_error(refused()),
            ImageError::DockerFormat(f) if f == "v1"
        ));
        assert!(!matches!(
            image_error_of("dir", refused()),
            ImageError::DockerFormat(_)
        ));
    }

    /// Without `registry` among the sources a digest comes from the
    /// fetchers alone, and what they lack is said to be nobody's.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_digest_comes_from_the_fetchers_without_the_registry() {
        let body = br#"{"schemaVersion":2}"#;
        let right = Digest::of(velarx_types::digest::Algorithm::Sha256, body);
        let (sources, _keep) = sources_of(body).await;
        // (a socket that would be an error of another kind if it were used)
        let net = OriginNet::of_transport(
            velarx_config::Reach::Socket("/nonexistent/velarx-registry.sock".into()),
            std::time::Duration::from_secs(5),
            "docker://example.com/a".into(),
            true,
        )
        .with_sources(vec![Source::Fetchers(sources)]);
        let got = net.manifest(&right.to_string()).await.unwrap();
        assert_eq!((&got.0[..], got.1), (&body[..], right));
        let wrong = Digest::of(velarx_types::digest::Algorithm::Sha256, b"other");
        let e = net.manifest(&wrong.to_string()).await.unwrap_err();
        assert!(e.to_string().contains("no other has it"), "{e}");
    }

    /// The records of several fetchers are together, those of a digest one
    /// record with each signature once; what is not records is nobody's.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_signatures_of_the_fetchers_are_together() {
        use crate::pull::staged_fetch::Link;
        let mut links = Vec::new();
        let mut keep = Vec::new();
        for (name, body) in [
            ("one", r#"[{"digest":"sha256:aa","signatures":["a"]}]"#),
            (
                "two",
                r#"[{"digest":"sha256:aa","signatures":["b","a"]},{"digest":"sha256:bb","signatures":["c"]}]"#,
            ),
            ("three", "not records"),
        ] {
            let fetcher = crate::serve_fetch::LocalFetcher::start(
                Arc::new(crate::fakes::Metadata(body.as_bytes().to_vec())),
                crate::activation::Limits::default(),
            )
            .unwrap();
            links.push(Link {
                name: name.into(),
                conn: FetchConn::new(fetcher.connect().unwrap()).unwrap(),
                idle: crate::pull::staged_fetch::TEST_IDLE,
            });
            keep.push(fetcher);
        }
        let sources = MetadataSources::open(links).await;
        let got = sources.signatures("r.io/a:1").await;
        let shown: Vec<(&str, &[String])> = got
            .iter()
            .map(|r| (r.digest.as_str(), &r.signatures[..]))
            .collect();
        assert_eq!(
            shown,
            [
                ("sha256:aa", &["a".to_string(), "b".to_string()][..]),
                ("sha256:bb", &["c".to_string()][..])
            ]
        );
    }

    /// The registry cannot be reached: the records of a fetcher before it
    /// are judged, and with no record before it the pull has the error.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_signatures_of_a_fetcher_are_judged_when_the_registry_is_not_reached() {
        let body = br#"[{"digest":"sha256:aa","signatures":["a"]}]"#;
        let (fetchers, _keep) = sources_of(body).await;
        let digest = Digest::of(velarx_types::digest::Algorithm::Sha256, b"manifest");
        let net = |sources: Vec<Source>| {
            OriginNet::of_transport(
                velarx_config::Reach::Socket("/nonexistent/velarx-registry.sock".into()),
                std::time::Duration::from_secs(5),
                "docker://example.com/a".into(),
                true,
            )
            .with_sources(sources)
        };
        let after = net(vec![Source::Fetchers(fetchers), Source::Registry]);
        let got = after.fetched_signatures("example.com/a", &digest).await;
        assert_eq!(got.unwrap()[0].signatures, ["a"]);
        let alone = net(vec![Source::Registry]);
        let refused = alone.fetched_signatures("example.com/a", &digest).await;
        assert!(refused.is_err());
    }

    async fn sources_of(bytes: &[u8]) -> (Arc<MetadataSources>, crate::serve_fetch::LocalFetcher) {
        use crate::pull::staged_fetch::Link;
        let fetcher = crate::serve_fetch::LocalFetcher::start(
            Arc::new(crate::fakes::Metadata(bytes.to_vec())),
            crate::activation::Limits::default(),
        )
        .unwrap();
        let conn = FetchConn::new(fetcher.connect().unwrap()).unwrap();
        let link = Link {
            name: "peer".into(),
            conn,
            idle: crate::pull::staged_fetch::TEST_IDLE,
        };
        (MetadataSources::open(vec![link]).await, fetcher)
    }

    /// What a fetcher sends for a digest is used when it has that digest and
    /// is not used otherwise: the pull then asks the next source.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_fetcher_before_the_registry_is_believed_only_by_the_digest() {
        let body = br#"{"schemaVersion":2}"#;
        let right = Digest::of(velarx_types::digest::Algorithm::Sha256, body);
        let (sources, _keep) = sources_of(body).await;
        assert_eq!(sources.manifest(&right).await.as_deref(), Some(&body[..]));
        let blob = Blob {
            digest: right.to_string(),
            size: body.len() as u64,
            media_type: "x".into(),
            annotations: None,
        };
        let file = tempfile::tempfile().unwrap();
        assert!(sources.blob(&blob, &file).await);
        // (a descriptor that says another size is not the blob sent, and
        // the fetcher itself says so)
        let bigger = Blob {
            size: blob.size + 1,
            ..blob.clone()
        };
        assert!(!sources.blob(&bigger, &file).await);
        let wrong = Digest::of(velarx_types::digest::Algorithm::Sha256, b"other");
        assert!(sources.manifest(&wrong).await.is_none());
        let other = Blob {
            digest: wrong.to_string(),
            ..blob
        };
        assert!(!sources.blob(&other, &file).await);
    }

    /// What a fetcher wrote is measured by the engine, whatever the fetcher
    /// checked: a file of another size or of other bytes is not the blob.
    #[tokio::test]
    async fn a_blob_a_fetcher_wrote_is_measured() {
        let blob = Blob {
            digest: crate::sha256(b"abcdef").to_string(),
            size: 6,
            media_type: "x".into(),
            annotations: None,
        };
        let written = |bytes: &[u8]| {
            let mut file = tempfile::tempfile().unwrap();
            std::io::Write::write_all(&mut file, bytes).unwrap();
            file
        };
        let class = |e: ImageError| match e {
            ImageError::Transfer { failure, .. } => failure.class,
            e => panic!("{e}"),
        };
        measure("peer", &blob, &written(b"abcdef")).await.unwrap();
        for wrong in [&b"abcdefg"[..], b"abcde", b"abcdeX"] {
            let got = measure("peer", &blob, &written(wrong)).await;
            assert_eq!(class(got.unwrap_err()), FailureClass::Invalid);
        }
    }

    /// The refusals and the absences the fetcher tells keep their class: the
    /// status of the API comes from it.
    #[test]
    fn the_kind_of_a_registry_answer_survives_the_fetcher() {
        let of = |class| {
            let failure = Failure {
                class,
                reason: "x".into(),
            };
            (
                image_error(CallError::Registry(RegistryError::Failed {
                    failure: failure.clone(),
                }))
                .registry_status(),
                image_error(CallError::Fetcher(FetcherError::Failed { failure })).registry_status(),
            )
        };
        assert_eq!(of(FailureClass::Unauthorized), (401, 401));
        assert_eq!(of(FailureClass::Forbidden), (403, 403));
        assert_eq!(of(FailureClass::NotFound), (404, 404));
        assert_eq!(of(FailureClass::Failed), (500, 500));
    }
}

/// The bodies of http and https URLs (an import, an ADD of a build, a remote
/// build context), read by the registry fetcher: this process makes no
/// request.  The fetcher writes a body into a file with no name beneath the
/// staging and hands it over; its bytes are the server's, untrusted.
#[derive(Clone)]
pub struct OriginUrls {
    origin: Arc<RegistryOrigin>,
    /// Where the file a body is written into is made (with no name)
    staging: std::path::PathBuf,
}

impl OriginUrls {
    pub fn new(origin: Arc<RegistryOrigin>, staging: std::path::PathBuf) -> Self {
        Self { origin, staging }
    }

    /// The body of `url`, at most `limit` bytes, given to `sink` in order;
    /// a 404 is an error.
    pub async fn fetch(
        &self,
        url: &str,
        limit: u64,
        sink: &mut (dyn FnMut(&[u8]) -> std::io::Result<()> + Send),
    ) -> Result<UrlTrailer, UrlError> {
        self.fetch_opt(url, limit, sink)
            .await?
            .ok_or_else(|| UrlError::Failed(format!("{url}: 404 Not Found")))
    }

    /// [`OriginUrls::fetch`], None when the server answers 404.
    pub async fn fetch_opt(
        &self,
        url: &str,
        limit: u64,
        sink: &mut (dyn FnMut(&[u8]) -> std::io::Result<()> + Send),
    ) -> Result<Option<UrlTrailer>, UrlError> {
        use std::os::unix::fs::FileExt;
        let failed = |e: String| UrlError::Failed(e);
        let mut conn = self
            .origin
            .connect()
            .await
            .map_err(|e| failed(format!("the registry fetcher: {e}")))?;
        let file = crate::pull::unnamed::unnamed_file(&self.staging)
            .map_err(|e| failed(format!("a file for the body of {url}: {e}")))?;
        let reply = match conn.download(url, limit.max(1), &file).await {
            Ok(got) => got,
            Err(e) if absent(&e) => return Ok(None),
            Err(CallError::Registry(RegistryError::TooLarge { max })) => {
                return Err(UrlError::TooLarge(max))
            }
            Err(e) => return Err(failed(e.to_string())),
        };
        // (a regular file of the length said, no more than asked)
        let meta = file.metadata().map_err(|e| failed(e.to_string()))?;
        if !meta.is_file() || meta.len() != reply.length {
            return Err(failed(format!(
                "{url}: the fetcher handed {} bytes for {}",
                meta.len(),
                reply.length
            )));
        }
        if reply.length > limit {
            return Err(UrlError::TooLarge(limit));
        }
        let mut buf = vec![0u8; 1 << 20];
        let mut at = 0u64;
        while at < reply.length {
            let n = (reply.length - at).min(buf.len() as u64) as usize;
            file.read_exact_at(&mut buf[..n], at)
                .map_err(|e| failed(e.to_string()))?;
            sink(&buf[..n]).map_err(|e| failed(e.to_string()))?;
            at += n as u64;
        }
        Ok(Some(UrlTrailer {
            size: reply.length,
            last_modified: reply.modified,
        }))
    }
}

/// Why the download of a URL failed.
#[derive(Debug)]
pub enum UrlError {
    /// The body is longer than the limit (in bytes).
    TooLarge(u64),
    Failed(String),
}

impl std::fmt::Display for UrlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UrlError::TooLarge(limit) => write!(f, "larger than {limit} bytes"),
            UrlError::Failed(m) => f.write_str(m),
        }
    }
}

impl From<velarx_types::ImageError> for UrlError {
    fn from(e: velarx_types::ImageError) -> Self {
        UrlError::Failed(e.to_string())
    }
}

impl From<String> for UrlError {
    fn from(m: String) -> Self {
        UrlError::Failed(m)
    }
}

/// The reply to a URL request.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct UrlTrailer {
    pub size: u64,
    /// The Last-Modified header, as the server sent it.
    pub last_modified: Option<String>,
}

/// The words of a failed login: what the registry or the connection said,
/// without the kind of the error before it.
pub fn failure_text(e: &ImageError) -> String {
    match e {
        ImageError::Transfer { failure, .. } => velarx_types::printable(&failure.reason),
        ImageError::Registry(what)
        | ImageError::Unauthorized(what)
        | ImageError::Forbidden(what)
        | ImageError::Unreachable(what)
        | ImageError::RegistryNotFound(what) => velarx_types::printable(what),
        e => e.to_string(),
    }
}
