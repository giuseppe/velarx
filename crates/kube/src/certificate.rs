// SPDX-License-Identifier: Apache-2.0
//! `kube certificate`: the certificate of a node, asked of a signer of a
//! Kubernetes cluster and kept in a file of the node.
//!
//! The command runs in a pod, one on each node.  It is given a PKCS#10
//! request, made on the node for a key that stays there, and carries it to
//! the cluster as a CertificateSigningRequest (`certificates.k8s.io/v1`) for
//! a signer by its name.  The API server records who made the request (the
//! service account, and for the token of a pod its pod and its node), which
//! the request cannot say itself: that is what the signer decides on.  When
//! the signer has written the certificate the command writes it to its file,
//! and what follows it in the answer (the authorities) to another, for the
//! service of the node that reads them.  It then waits until two thirds of
//! the life of the certificate, less a part by the node, and asks again.
//!
//! Nothing here asks for the state again and again.  The request is
//! watched until it is signed, denied or gone; an API server that fails is
//! asked again after a wait that doubles each time, with the same request
//! when it is still there.  A request that is denied, or a certificate that
//! is not for the key of the request or that is to be replaced already (it
//! has expired, or two thirds of its life are past), ends the command with
//! an error, for what runs it to start it again: a new request is made
//! then, never at once.
//!
//! The wait for the time of the next certificate is counted again every
//! hour at most, by the clock of the node, which may have been set since.
//!
//! A file is replaced by a whole one: it is written with no name, the one
//! it replaces is removed, and it is given the name.  The confined process
//! renames nothing, so for a moment there is no file by that name; a
//! service that reads the file again when it changes keeps what it has
//! when there is none.  With a file for the authorities the certificate
//! is removed first and written last, so a command that is stopped between
//! the two leaves no certificate, never one next to authorities that are
//! not its own: the next start finds none to keep ([`Files::kept`]) and
//! asks again.
//!
//! A signer whose certificates live a few seconds would be asked without
//! end: a certificate that lives less than `--min-life` ends the command
//! too.

use crate::apply;
use crate::peers::{
    body, number, retry_wait, Cluster, Watch, MAX_EVENT, WATCH_AT_LEAST, WATCH_GRACE, WATCH_SECS,
    WATCH_SPREAD_SECS,
};
use openssl::asn1::{Asn1Time, Asn1TimeRef};
use openssl::pkey::{PKey, Public};
use openssl::x509::{X509Req, X509};
use rustix::fs::{AtFlags, Mode, OFlags, CWD};
use serde::Deserialize;
use std::convert::Infallible;
use std::ffi::OsString;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The longest the command waits before it counts again how long is left of
/// a certificate: the clock of a node is set after it starts, and stands
/// still while the node sleeps.
const COUNT_AGAIN: Duration = Duration::from_secs(3600);
/// The most bytes of a request, and of a certificate file read when the
/// command starts.
const MAX_FILE: u64 = 64 * 1024;
/// How long one request to the API server may take, answer included (a
/// watch aside).
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// What the name of a request starts with: the API server ends it.
const NAME_PREFIX: &str = "velarx-kube-";
/// What the certificate is for: both ends of a connection between nodes.
pub(crate) const USAGES: [&str; 3] = ["digital signature", "client auth", "server auth"];

/// The PKCS#10 request of the node, read once: it is the same for every
/// certificate of its key.
pub struct Request {
    pem: Vec<u8>,
    key: PKey<Public>,
}

/// What `file`, which is at `path`, holds: at most `MAX_FILE` bytes.
fn content(file: std::fs::File, path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut data = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if data.len() as u64 > MAX_FILE {
        return Err(format!("{}: larger than {MAX_FILE} bytes", path.display()));
    }
    Ok(data)
}

/// What the server, or a signer, says in its own words, for a message of
/// this command: no line of its own, no control of the terminal.
pub(crate) fn said(text: &str) -> std::str::EscapeDebug<'_> {
    text.escape_debug()
}

impl Request {
    /// The request of the file `path` (PEM): its signature is the proof
    /// that who made it has the key, and is checked here, before a signer
    /// is asked.
    pub fn read(path: &Path) -> Result<Self, String> {
        let named = |e: String| format!("{}: {e}", path.display());
        let file = std::fs::File::open(path).map_err(|e| named(e.to_string()))?;
        Self::of_pem(content(file, path)?).map_err(named)
    }

    fn of_pem(pem: Vec<u8>) -> Result<Self, String> {
        let request =
            X509Req::from_pem(&pem).map_err(|_| "not a PKCS#10 request in PEM".to_string())?;
        let key = request
            .public_key()
            .map_err(|_| "the key of the request is not one this build reads".to_string())?;
        if !request.verify(&key).unwrap_or(false) {
            return Err("the request is not signed by its own key".into());
        }
        // (written again: the API server takes one form of the first line,
        // and this build reads two)
        let pem = request
            .to_pem()
            .map_err(|e| format!("the request cannot be written again: {e}"))?;
        Ok(Self { pem, key })
    }
}

/// The seconds from `from` to `to` (negative: `to` is before).
fn seconds(from: &Asn1TimeRef, to: &Asn1TimeRef) -> Result<i64, String> {
    let diff = from
        .diff(to)
        .map_err(|e| format!("a date of the certificate: {e}"))?;
    Ok(i64::from(diff.days) * 86400 + i64::from(diff.secs))
}

fn now() -> Result<Asn1Time, String> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("the clock: {e}"))?
        .as_secs();
    i64::try_from(secs)
        .ok()
        .and_then(|s| Asn1Time::from_unix(s).ok())
        .ok_or_else(|| "the clock: not a date of a certificate".to_string())
}

/// How long after the start of a certificate that lives `life` seconds
/// another is asked for: two thirds of its life, less up to a tenth by
/// `who` asks, so that the nodes that were given theirs together do not
/// return together.
fn renew_after(life: u64, who: u64) -> u64 {
    life / 3 * 2 - who % (life / 10 + 1)
}

/// How long from now until another certificate is asked for in the place of
/// `leaf` (nothing: it is time, or past it).
fn renew_in(leaf: &X509, who: u64) -> Result<Duration, String> {
    let life = seconds(leaf.not_before(), leaf.not_after())?;
    let age = seconds(leaf.not_before(), &*now()?)?;
    let after = renew_after(u64::try_from(life).unwrap_or(0), who);
    let left = i64::try_from(after).unwrap_or(i64::MAX).saturating_sub(age);
    Ok(Duration::from_secs(u64::try_from(left).unwrap_or(0)))
}

/// Whether the key of one of `authorities` signed `leaf`.
fn signed_by(leaf: &X509, authorities: &[X509]) -> bool {
    authorities.iter().any(|authority| {
        authority
            .public_key()
            .is_ok_and(|key| leaf.verify(&key).unwrap_or(false))
    })
}

/// What a signer gave: the certificate of the node and what followed it.
struct Issued {
    leaf: X509,
    /// The same, as PEM
    first: Vec<u8>,
    /// The certificates after it, as PEM (the authorities)
    rest: Vec<u8>,
}

impl Issued {
    /// The certificates of `pem`, the first of which is to be for the key
    /// of `request` and, when others follow it, signed by one of them: what
    /// reads the two would not take the first otherwise.
    fn read(pem: &[u8], request: &Request) -> Result<Self, String> {
        // (what is written is read again by the next start)
        if pem.len() as u64 > MAX_FILE {
            return Err(format!("more than {MAX_FILE} bytes of certificates"));
        }
        let malformed = |_| "not certificates in PEM".to_string();
        let mut certs = X509::stack_from_pem(pem).map_err(malformed)?.into_iter();
        let leaf = certs.next().ok_or_else(|| "no certificate".to_string())?;
        let same = leaf
            .public_key()
            .is_ok_and(|key| key.public_eq(&request.key));
        if !same {
            return Err("its first certificate is not for the key of the request".into());
        }
        let authorities: Vec<X509> = certs.collect();
        if !authorities.is_empty() && !signed_by(&leaf, &authorities) {
            return Err("none of the certificates after its first signed it".into());
        }
        let written = |e| format!("a certificate cannot be written again: {e}");
        let first = leaf.to_pem().map_err(written)?;
        let mut rest = Vec::new();
        for cert in &authorities {
            rest.extend(cert.to_pem().map_err(written)?);
        }
        Ok(Self { leaf, first, rest })
    }
}

/// A file the command replaces: its directory, opened before the process
/// confines itself, and its name there.
#[derive(Debug)]
struct Place {
    path: PathBuf,
    dir: OwnedFd,
    name: OsString,
}

impl Place {
    fn open(path: &Path) -> Result<Self, String> {
        let path = std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(format!("{}: not the path of a file", path.display()));
        };
        let dir = rustix::fs::open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("the directory {}: {e}", parent.display()))?;
        Ok(Self {
            name: name.to_os_string(),
            dir,
            path,
        })
    }

    /// Whether `other` is this file: the same name in the same directory,
    /// by whatever paths the two were given.
    fn is(&self, other: &Self) -> Result<bool, String> {
        let of = |place: &Self| {
            rustix::fs::fstat(&place.dir)
                .map(|stat| (stat.st_dev, stat.st_ino))
                .map_err(|e| format!("{}: {}", place.path.display(), std::io::Error::from(e)))
        };
        Ok(self.name == other.name && of(self)? == of(other)?)
    }

    /// What the file holds, none when there is no file by its name.  It is
    /// looked up in the directory, where a link is not followed, and what is
    /// not a file (a pipe, a directory) is not read.
    fn read(&self) -> Result<Option<Vec<u8>>, String> {
        let named = |e: std::io::Error| format!("{}: {e}", self.path.display());
        let opened = rustix::fs::openat(
            &self.dir,
            &self.name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        );
        let file = match opened {
            Ok(fd) => std::fs::File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(named(e.into())),
        };
        if !file.metadata().map_err(named)?.is_file() {
            return Err(format!("{}: not a file", self.path.display()));
        }
        content(file, &self.path).map(Some)
    }

    /// Remove the file, when there is one.
    fn remove(&self) -> Result<(), String> {
        match rustix::fs::unlinkat(&self.dir, &self.name, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(e) => Err(format!(
                "{}: {}",
                self.path.display(),
                std::io::Error::from(e)
            )),
        }
    }

    /// A file with no name in the directory, to be given the name of this
    /// one.  Its file system is to make one (`O_TMPFILE`): a file with a
    /// name for the moment would be read again to be held, which the
    /// confined process may not, and left there.
    fn unnamed(&self) -> Result<std::fs::File, String> {
        rustix::fs::openat(
            &self.dir,
            ".",
            OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )
        .map(std::fs::File::from)
        .map_err(|e| {
            format!(
                "a file next to {}: {}",
                self.path.display(),
                std::io::Error::from(e)
            )
        })
    }

    /// A file of `content`, whole and with no name yet.
    fn made(&self, content: &[u8]) -> Result<std::fs::File, String> {
        let named = |e: std::io::Error| format!("{}: {e}", self.path.display());
        let mut file = self.unnamed()?;
        file.write_all(content).map_err(named)?;
        file.sync_all().map_err(named)?;
        Ok(file)
    }

    /// Give `file` ([`Place::made`]) the name, in the place of the file
    /// that has it: see the module for the moment there is none.
    fn name(&self, file: &std::fs::File) -> Result<(), String> {
        let named =
            |e: rustix::io::Errno| format!("{}: {}", self.path.display(), std::io::Error::from(e));
        self.remove()?;
        rustix::fs::linkat(
            CWD,
            velarx_sys::fd::proc_str(file).as_str(),
            &self.dir,
            &self.name,
            AtFlags::SYMLINK_FOLLOW,
        )
        .map_err(named)?;
        rustix::fs::fsync(&self.dir).map_err(named)
    }
}

/// Where the command writes what a signer gave.
#[derive(Debug)]
pub struct Files {
    certificate: Place,
    authorities: Option<Place>,
}

impl Files {
    /// The file of the certificate and, when the certificates that follow
    /// it in the answer of the signer go to a file of their own, that one.
    /// Their directories are there already.
    pub fn open(certificate: &Path, authorities: Option<&Path>) -> Result<Self, String> {
        let certificate = Place::open(certificate)?;
        let authorities = authorities.map(Place::open).transpose()?;
        if let Some(authorities) = &authorities {
            if authorities.is(&certificate)? {
                return Err(format!(
                    "{}: the certificate and the authorities are one file",
                    certificate.path.display()
                ));
            }
        }
        Ok(Self {
            certificate,
            authorities,
        })
    }

    fn places(&self) -> impl Iterator<Item = &Place> {
        std::iter::once(&self.certificate).chain(&self.authorities)
    }

    /// The directories the files are in: what the confined process makes
    /// files in and beneath, writes them, and removes them.
    pub fn directories(&self) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = self
            .places()
            .filter_map(|p| p.path.parent())
            .map(Path::to_path_buf)
            .collect();
        dirs.dedup();
        dirs
    }

    /// The certificate the node has, when it is one to keep: it is for the
    /// key of `request`, it has not expired, and the file of the
    /// authorities, when they have one, has certificates.  Any other (none,
    /// one of another key, one that cannot be read, one whose authorities
    /// are gone) is replaced by a new one.  Call it before the process
    /// confines itself: it reads nothing after.
    pub fn kept(&self, request: &Request) -> Option<X509> {
        let kept = || {
            let Some(pem) = self.certificate.read()? else {
                return Ok(None);
            };
            let leaf = Issued::read(&pem, request)?.leaf;
            if seconds(&*now()?, leaf.not_after())? <= 0 {
                return Err("it has expired".into());
            }
            if let Some(authorities) = &self.authorities {
                let certs = authorities.read()?.map(|pem| X509::stack_from_pem(&pem));
                let Some(Ok(certs)) = certs else {
                    return Err(format!(
                        "{} has no certificate of an authority",
                        authorities.path.display()
                    ));
                };
                if !signed_by(&leaf, &certs) {
                    return Err(format!(
                        "no certificate of {} signed it",
                        authorities.path.display()
                    ));
                }
            }
            Ok::<_, String>(Some(leaf))
        };
        kept().unwrap_or_else(|e| {
            eprintln!(
                "Warning: the certificate {} is not kept: {e}",
                self.certificate.path.display()
            );
            None
        })
    }

    /// Whether the process, confined as it is, makes a file in each
    /// directory: told before a signer is asked, not after it signed.
    fn writable(&self) -> Result<(), String> {
        self.places()
            .try_for_each(|place| place.unnamed().map(drop))
    }

    /// Write what the signer gave.  With a file for the authorities, the
    /// certificate is removed before they are replaced and written after:
    /// whenever the command is stopped, there is no certificate next to
    /// authorities that are not its own.  Nothing is removed before both
    /// are written, with no name yet.
    fn write(&self, issued: &Issued) -> Result<(), String> {
        let certificate = &self.certificate;
        match &self.authorities {
            None => {
                let whole = [&issued.first[..], &issued.rest].concat();
                certificate.name(&certificate.made(&whole)?)
            }
            Some(_) if issued.rest.is_empty() => Err(
                "the signer gave one certificate and no authority after it to write to \
                 --authorities"
                    .into(),
            ),
            Some(authorities) => {
                // (the two are whole before the certificate the node has is
                // removed: a file that cannot be written removes nothing;
                // and its removal is kept before the authorities change,
                // their directory being another)
                let rest = authorities.made(&issued.rest)?;
                let first = certificate.made(&issued.first)?;
                certificate.remove()?;
                rustix::fs::fsync(&certificate.dir).map_err(|e| {
                    format!(
                        "{}: {}",
                        certificate.path.display(),
                        std::io::Error::from(e)
                    )
                })?;
                authorities.name(&rest)?;
                certificate.name(&first)
            }
        }
    }
}

#[derive(Default, Deserialize)]
struct Meta {
    #[serde(default)]
    name: String,
    #[serde(default)]
    uid: String,
    #[serde(default, rename = "resourceVersion")]
    version: String,
}

#[derive(Default, Deserialize)]
struct Condition {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    message: String,
}

#[derive(Default, Deserialize)]
struct Status {
    /// The certificates, PEM in base64
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    conditions: Vec<Condition>,
}

/// What this command reads of a CertificateSigningRequest.
#[derive(Default, Deserialize)]
struct Csr {
    #[serde(default)]
    metadata: Meta,
    #[serde(default)]
    status: Status,
}

/// Where a request is.
#[derive(Debug, PartialEq, Eq)]
enum State {
    /// Not signed yet (approved or not), or with a certificate and not
    /// approved: what may sign may not approve
    Pending,
    /// Signed: the certificates, as PEM
    Issued(Vec<u8>),
    /// Denied, or the signer failed: it is never signed
    Refused(String),
}

impl Csr {
    fn state(&self) -> State {
        use base64::Engine;
        let refused = self
            .status
            .conditions
            .iter()
            .find(|c| matches!(c.kind.as_str(), "Denied" | "Failed") && c.status != "False");
        if let Some(c) = refused {
            return State::Refused(format!(
                "the request {} was {}: {} {}",
                said(&self.metadata.name),
                if c.kind == "Denied" {
                    "denied"
                } else {
                    "not signed (the signer failed)"
                },
                said(&c.reason),
                said(&c.message)
            ));
        }
        let approved = self
            .status
            .conditions
            .iter()
            .any(|c| c.kind == "Approved" && c.status != "False");
        let certificate = self.status.certificate.as_deref();
        match certificate.filter(|c| approved && !c.is_empty()) {
            None => State::Pending,
            Some(encoded) => base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_or_else(
                    |e| {
                        State::Refused(format!(
                            "the certificate of the request {} is not base64: {e}",
                            said(&self.metadata.name)
                        ))
                    },
                    State::Issued,
                ),
        }
    }
}

/// What a line of a watch says.
#[derive(Debug, PartialEq, Eq)]
enum Event {
    /// Where the request is now, and the version of the watch after it
    Now(State, String),
    /// The request was removed, or another one has its name
    Gone,
    /// The version of the watch, nothing else
    Bookmark(String),
    /// The version the watch was asked from is gone: the request is read
    /// again
    Expired,
}

/// What `line` of the watch of the request `uid` says.
fn event(line: &[u8], uid: &str) -> Result<Event, String> {
    #[derive(Deserialize)]
    struct Kind {
        r#type: String,
    }
    #[derive(Deserialize)]
    struct OfCsr {
        object: Csr,
    }
    #[derive(Deserialize)]
    struct Failed {
        #[serde(default)]
        code: u16,
        #[serde(default)]
        message: String,
    }
    #[derive(Deserialize)]
    struct OfFailed {
        object: Failed,
    }
    let bad = |e: serde_json::Error| format!("an event of the watch: {e}");
    let kind: Kind = serde_json::from_slice(line).map_err(bad)?;
    match kind.r#type.as_str() {
        "DELETED" => Ok(Event::Gone),
        "ADDED" | "MODIFIED" | "BOOKMARK" => {
            let csr = serde_json::from_slice::<OfCsr>(line).map_err(bad)?.object;
            if kind.r#type == "BOOKMARK" {
                return Ok(Event::Bookmark(csr.metadata.version));
            }
            // (a request is removed after a while, and a name can be taken
            // again by whoever may make requests)
            if csr.metadata.uid != uid {
                return Ok(Event::Gone);
            }
            Ok(Event::Now(csr.state(), csr.metadata.version))
        }
        "ERROR" => {
            let failed = serde_json::from_slice::<OfFailed>(line)
                .map_err(bad)?
                .object;
            if failed.code == 410 {
                Ok(Event::Expired)
            } else {
                Err(format!(
                    "the watch of the request: status {}: {}",
                    failed.code,
                    said(&failed.message)
                ))
            }
        }
        other => Err(format!("an event of the watch of type `{other}`")),
    }
}

/// Why there is no certificate.
#[derive(Debug)]
enum Failure {
    /// The API server, or a request that is gone: asked again after a
    /// while
    Api(String),
    /// The request is never signed: the command fails
    Refused(String),
}

/// The waits before an API server that failed is asked again.
pub(crate) struct Again {
    pub(crate) who: u64,
    /// How many times it failed since a certificate was written or a watch
    /// kept
    pub(crate) failed: u32,
}

impl Again {
    pub(crate) async fn pause(&mut self, why: &str) {
        let wait = retry_wait(self.who, self.failed);
        self.failed = self.failed.saturating_add(1);
        eprintln!(
            "Warning: {why}: the API server is asked again in {} ms",
            wait.as_millis()
        );
        tokio::time::sleep(wait).await;
    }
}

/// The requests of the cluster, as the API server tells them.
struct Api {
    client: reqwest::Client,
    cluster: Cluster,
    requests: url::Url,
    watch_secs: u64,
}

impl Api {
    fn new(cluster: Cluster, who: u64) -> Result<Self, String> {
        let requests = url::Url::parse(&format!(
            "{}/apis/certificates.k8s.io/v1/certificatesigningrequests",
            cluster.server.url
        ))
        .map_err(|e| format!("the API server {:?}: {e}", cluster.server.url))?;
        Ok(Self {
            client: apply::client(cluster.server.insecure, &cluster.server.secrets)?,
            cluster,
            requests,
            watch_secs: WATCH_SECS + who % WATCH_SPREAD_SECS,
        })
    }

    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        url: &url::Url,
        timeout: Duration,
    ) -> Result<reqwest::Response, String> {
        let mut request = request.timeout(timeout);
        if let Some(token) = self.cluster.token()? {
            request = request.bearer_auth(token);
        }
        request.send().await.map_err(|e| format!("{url}: {e}"))
    }

    /// The request named `name` alone.
    fn one(&self, name: &str) -> Result<url::Url, String> {
        let mut url = self.requests.clone();
        url.path_segments_mut()
            .map_err(|()| {
                format!(
                    "the API server {:?}: not the address of a request",
                    self.cluster.server.url
                )
            })?
            .push(name);
        Ok(url)
    }

    /// Ask `signer` for a certificate: the request the API server made, and
    /// its version.  A request the server says is not valid (the name of
    /// the signer, the request itself) is never taken: it is refused, not
    /// asked again.
    async fn create(&self, signer: &str, request: &Request) -> Result<(Made, String), Failure> {
        use base64::Engine;
        let csr = serde_json::json!({
            "apiVersion": "certificates.k8s.io/v1",
            "kind": "CertificateSigningRequest",
            "metadata": {"generateName": NAME_PREFIX},
            "spec": {
                "request": base64::engine::general_purpose::STANDARD.encode(&request.pem),
                "signerName": signer,
                "usages": USAGES,
            },
        });
        let url = &self.requests;
        let post = self.client.post(url.clone()).json(&csr);
        let res = self
            .send(post, url, REQUEST_TIMEOUT)
            .await
            .map_err(Failure::Api)?;
        match res.status().as_u16() {
            201 => {}
            400 | 422 => return Err(Failure::Refused(apply::refusal(res, url.as_str()).await)),
            _ => return Err(Failure::Api(apply::refusal(res, url.as_str()).await)),
        }
        let made = body(res, url.as_str(), MAX_EVENT).await.and_then(|made| {
            serde_json::from_slice::<Csr>(&made).map_err(|e| format!("{url}: {e}"))
        });
        match made.map_err(Failure::Api)?.metadata {
            Meta { name, uid, .. } if name.is_empty() || uid.is_empty() => Err(Failure::Api(
                format!("{url}: the request it made has no name or no uid"),
            )),
            Meta { name, uid, version } => Ok((Made { name, uid }, version)),
        }
    }

    /// Where the request `made` is, and its version; none when it is gone
    /// (one of its name that is another request is not it).
    async fn get(&self, made: &Made) -> Result<Option<(State, String)>, String> {
        let url = self.one(&made.name)?;
        let res = self
            .send(self.client.get(url.clone()), &url, REQUEST_TIMEOUT)
            .await?;
        match res.status().as_u16() {
            200 => {
                let csr: Csr = serde_json::from_slice(&body(res, url.as_str(), MAX_EVENT).await?)
                    .map_err(|e| format!("{url}: {e}"))?;
                if csr.metadata.uid != made.uid {
                    return Ok(None);
                }
                Ok(Some((csr.state(), csr.metadata.version)))
            }
            404 => Ok(None),
            _ => Err(apply::refusal(res, url.as_str()).await),
        }
    }

    /// The changes of the request `name` after `version`; none when that
    /// version is gone.
    async fn watch(&self, name: &str, version: &str) -> Result<Option<Watch>, String> {
        let mut url = self.requests.clone();
        url.query_pairs_mut()
            .append_pair("fieldSelector", &format!("metadata.name={name}"))
            .append_pair("watch", "true")
            .append_pair("allowWatchBookmarks", "true")
            .append_pair("resourceVersion", version)
            .append_pair("timeoutSeconds", &self.watch_secs.to_string());
        let timeout = Duration::from_secs(self.watch_secs) + WATCH_GRACE;
        let res = self
            .send(self.client.get(url.clone()), &url, timeout)
            .await?;
        match res.status().as_u16() {
            200 => Ok(Some(Watch::new(res, url.to_string()))),
            410 => Ok(None),
            _ => Err(apply::refusal(res, url.as_str()).await),
        }
    }

    /// Ask `signer` for a certificate and wait for it: the certificates, as
    /// PEM.  The request is made once; the API server is asked for it again
    /// when it fails, as long as the request is there.
    async fn issue(
        &self,
        signer: &str,
        request: &Request,
        again: &mut Again,
    ) -> Result<Vec<u8>, Failure> {
        let (made, version) = self.create(signer, request).await?;
        let name = &made.name;
        eprintln!(
            "the request {} was made for the signer {signer}",
            said(name)
        );
        // (none: the request is read before it is watched again)
        let mut version = Some(version);
        loop {
            let from = match version.take() {
                Some(v) => v,
                None => match self.get(&made).await {
                    Ok(Some((State::Pending, v))) => v,
                    Ok(Some((State::Issued(pem), _))) => return Ok(pem),
                    Ok(Some((State::Refused(why), _))) => return Err(Failure::Refused(why)),
                    Ok(None) => return Err(gone(name)),
                    Err(e) => {
                        again.pause(&e).await;
                        continue;
                    }
                },
            };
            let started = tokio::time::Instant::now();
            match self.follow(&made, from).await {
                Ok(Followed::Settled(pem)) => return Ok(pem),
                Ok(Followed::Ended(after)) => {
                    let lasted = started.elapsed();
                    version = after;
                    if lasted >= WATCH_AT_LEAST {
                        again.failed = 0;
                    } else {
                        let why = format!(
                            "the API server {} a watch of {} seconds after {} ms",
                            if version.is_none() {
                                "took back"
                            } else {
                                "ended"
                            },
                            self.watch_secs,
                            lasted.as_millis()
                        );
                        again.pause(&why).await;
                    }
                }
                Ok(Followed::Gone) => return Err(gone(name)),
                Err(Failure::Api(e)) => again.pause(&e).await,
                Err(refused) => return Err(refused),
            }
        }
    }

    /// One watch of the request `made` from the version `from`, until the
    /// request is signed or the watch ends.
    async fn follow(&self, made: &Made, mut from: String) -> Result<Followed, Failure> {
        let watch = self.watch(&made.name, &from).await;
        let Some(mut watch) = watch.map_err(Failure::Api)? else {
            return Ok(Followed::Ended(None));
        };
        while let Some(line) = watch.line().await.map_err(Failure::Api)? {
            match event(&line, &made.uid).map_err(Failure::Api)? {
                Event::Now(State::Issued(pem), _) => return Ok(Followed::Settled(pem)),
                Event::Now(State::Refused(why), _) => return Err(Failure::Refused(why)),
                Event::Now(State::Pending, after) | Event::Bookmark(after) => from = after,
                Event::Gone => return Ok(Followed::Gone),
                Event::Expired => return Ok(Followed::Ended(None)),
            }
        }
        Ok(Followed::Ended(Some(from)))
    }
}

/// A request the API server made: its name, and what tells it from
/// another request of that name.
struct Made {
    name: String,
    uid: String,
}

fn gone(name: &str) -> Failure {
    Failure::Api(format!(
        "the request {} was removed before it was signed: another is made",
        said(name)
    ))
}

/// How a watch of a request came out.
enum Followed {
    /// The request is signed: the certificates, as PEM
    Settled(Vec<u8>),
    /// The watch ended: the version to watch from next, none when the
    /// request is to be read first
    Ended(Option<String>),
    /// The request was removed
    Gone,
}

/// The shortest life of a certificate that is taken: `explicit`
/// (`--min-life`), or else `[kube] certificate_min_life_secs` of the
/// configuration file `config` names (its default when there is no file).
pub fn min_life(
    explicit: Option<u64>,
    config: impl FnOnce() -> PathBuf,
) -> Result<Duration, String> {
    if let Some(secs) = explicit {
        return Ok(Duration::from_secs(secs));
    }
    let file = config();
    let kube = velarx_config::Config::load_or_default(&file)
        .map_err(|e| format!("{}: {e}", file.display()))?
        .kube;
    kube.validate_timeouts()
        .map_err(|e| format!("{}: {e}", file.display()))?;
    Ok(Duration::from_secs(kube.certificate_min_life_secs))
}

/// What `kube certificate` was asked.
pub struct Options {
    /// The name of the signer (`spec.signerName`)
    pub signer: String,
    pub request: Request,
    pub files: Files,
    /// The certificate the node has, when it is one to keep
    /// ([`Files::kept`])
    pub kept: Option<X509>,
    /// The shortest life of a certificate that is taken ([`min_life`])
    pub min_life: Duration,
}

/// Keep the certificate of the node one a signer of `cluster` gave for its
/// request, until a request is refused or a file cannot be written.
pub async fn run(cluster: &Cluster, opts: Options) -> Result<Infallible, String> {
    let who = number(&opts.request.pem);
    let api = Api::new(cluster.clone(), who)?;
    let mut again = Again { who, failed: 0 };
    opts.files.writable()?;
    let place = opts.files.certificate.path.display();
    let mut have = opts.kept;
    loop {
        if let Some(leaf) = &have {
            let mut wait = renew_in(leaf, who)?;
            eprintln!(
                "the certificate {place} is valid from {} until {}: another is asked for in {} \
                 seconds",
                leaf.not_before(),
                leaf.not_after(),
                wait.as_secs()
            );
            while !wait.is_zero() {
                tokio::time::sleep(wait.min(COUNT_AGAIN)).await;
                wait = renew_in(leaf, who)?;
            }
        }
        let issued = loop {
            match api.issue(&opts.signer, &opts.request, &mut again).await {
                Ok(pem) => {
                    break Issued::read(&pem, &opts.request)
                        .map_err(|e| format!("what the signer gave: {e}"))?
                }
                Err(Failure::Refused(why)) => return Err(why),
                Err(Failure::Api(why)) => again.pause(&why).await,
            }
        };
        // (a signer of certificates that live a moment, or are to be
        // replaced as soon as they are written, would be asked without end;
        // one that starts later, by the clock of this node, is written: the
        // clocks of the node and of the signer are two)
        let life = seconds(issued.leaf.not_before(), issued.leaf.not_after())?;
        if u64::try_from(life).unwrap_or(0) < opts.min_life.as_secs().max(1) {
            return Err(format!(
                "the certificate the signer gave is valid from {} until {}: less than the {} \
                 seconds of --min-life",
                issued.leaf.not_before(),
                issued.leaf.not_after(),
                opts.min_life.as_secs().max(1)
            ));
        }
        if renew_in(&issued.leaf, who)?.is_zero() {
            return Err(format!(
                "the certificate the signer gave is valid from {} until {}: it is to be \
                 replaced already (it has expired, or most of its life is past)",
                issued.leaf.not_before(),
                issued.leaf.not_after()
            ));
        }
        opts.files.write(&issued)?;
        again.failed = 0;
        have = Some(issued.leaf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn csr(status: &str) -> Csr {
        serde_json::from_str(&format!(
            r#"{{"metadata":{{"name":"velarx-kube-x","resourceVersion":"7"}},"status":{status}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn a_request_is_pending_until_it_has_a_certificate() {
        assert_eq!(csr("{}").state(), State::Pending);
        let approved = r#"{"conditions":[{"type":"Approved","status":"True","reason":"ok"}]}"#;
        assert_eq!(csr(approved).state(), State::Pending);
        assert_eq!(csr(r#"{"certificate":""}"#).state(), State::Pending);
        // "PEM" in base64
        assert_eq!(
            csr(r#"{"certificate":"UEVN","conditions":[{"type":"Approved","status":"True"}]}"#)
                .state(),
            State::Issued(b"PEM".to_vec())
        );
        assert!(matches!(
            csr(
                r#"{"certificate":"not base64","conditions":[{"type":"Approved","status":"True"}]}"#
            )
            .state(),
            State::Refused(_)
        ));
        // a certificate of a request that nobody approved is not taken
        assert_eq!(csr(r#"{"certificate":"UEVN"}"#).state(), State::Pending);
        let not = r#"{"certificate":"UEVN","conditions":[{"type":"Approved","status":"False"}]}"#;
        assert_eq!(csr(not).state(), State::Pending);
        // no status at all: just made
        let made: Csr = serde_json::from_str(r#"{"metadata":{"name":"n"}}"#).unwrap();
        assert_eq!(made.state(), State::Pending);
    }

    #[test]
    fn a_request_that_is_denied_or_failed_is_refused_whatever_else_it_has() {
        for (kind, said) in [
            ("Denied", "was denied: NotANode no"),
            ("Failed", "was not signed (the signer failed): NotANode no"),
        ] {
            let status = format!(
                r#"{{"certificate":"UEVN","conditions":[{{"type":"Approved","status":"True"}},{{"type":"{kind}","status":"True","reason":"NotANode","message":"no"}}]}}"#
            );
            let State::Refused(why) = csr(&status).state() else {
                panic!("{kind} is not refused");
            };
            assert_eq!(why, format!("the request velarx-kube-x {said}"));
        }
        // what a signer says is told on one line, as text
        let lines = r#"{"conditions":[{"type":"Denied","status":"True","reason":"No","message":"no\nError: forged\u001b[2K"}]}"#;
        assert_eq!(
            csr(lines).state(),
            State::Refused(
                "the request velarx-kube-x was denied: No no\\nError: forged\\u{1b}[2K".into()
            )
        );
        let not = r#"{"conditions":[{"type":"Denied","status":"False"}]}"#;
        assert_eq!(csr(not).state(), State::Pending);
    }

    #[test]
    fn the_events_of_a_watch_are_read() {
        let of = |kind: &str, object: &str| {
            event(
                format!(r#"{{"type":"{kind}","object":{object}}}"#).as_bytes(),
                "u1",
            )
        };
        let pending = r#"{"metadata":{"name":"n","uid":"u1","resourceVersion":"8"}}"#;
        for kind in ["ADDED", "MODIFIED"] {
            assert_eq!(
                of(kind, pending),
                Ok(Event::Now(State::Pending, "8".into()))
            );
        }
        let signed = r#"{"metadata":{"name":"n","uid":"u1","resourceVersion":"9"},"status":{"certificate":"UEVN","conditions":[{"type":"Approved","status":"True"}]}}"#;
        assert_eq!(
            of("MODIFIED", signed),
            Ok(Event::Now(State::Issued(b"PEM".to_vec()), "9".into()))
        );
        assert_eq!(of("DELETED", signed), Ok(Event::Gone));
        // a request of the same name that is another one: ours is gone
        let other = signed.replace("u1", "u2");
        for kind in ["ADDED", "MODIFIED"] {
            assert_eq!(of(kind, &other), Ok(Event::Gone));
        }
        assert_eq!(
            of("BOOKMARK", r#"{"metadata":{"resourceVersion":"12"}}"#),
            Ok(Event::Bookmark("12".into()))
        );
        assert_eq!(
            of(
                "ERROR",
                r#"{"kind":"Status","code":410,"message":"too old"}"#
            ),
            Ok(Event::Expired)
        );
        let failed = of("ERROR", r#"{"kind":"Status","code":500,"message":"down"}"#).unwrap_err();
        assert!(failed.ends_with("status 500: down"), "{failed}");
        assert!(of("RENAMED", pending).is_err());
        assert!(event(b"not json", "u1").is_err());
    }

    /// What the server and a signer say is told on one line, with nothing
    /// that moves the cursor of a terminal.
    #[test]
    fn the_words_of_the_server_are_told_on_one_line() {
        let named = r#"{"metadata":{"name":"a\nb","uid":"u1"},"status":{"conditions":[{"type":"Denied","status":"True","reason":"r\u001b[2J","message":"m\r"}]}}"#;
        let csr: Csr = serde_json::from_str(named).unwrap();
        assert_eq!(
            csr.state(),
            State::Refused(r"the request a\nb was denied: r\u{1b}[2J m\r".into())
        );
        let failed = r#"{"type":"ERROR","object":{"code":500,"message":"down\n\u001b[2J"}}"#;
        assert_eq!(
            event(failed.as_bytes(), "u1"),
            Err(r"the watch of the request: status 500: down\n\u{1b}[2J".into())
        );
    }

    /// The flag is over the configuration file, which is over the default;
    /// a file that says 0 is refused.
    #[test]
    fn the_shortest_life_is_of_the_flag_then_of_the_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        let life = |explicit| min_life(explicit, || file.clone());
        assert_eq!(life(None), Ok(Duration::from_secs(600)));
        std::fs::write(&file, "[kube]\ncertificate_min_life_secs = 60\n").unwrap();
        assert_eq!(life(None), Ok(Duration::from_secs(60)));
        assert_eq!(life(Some(5)), Ok(Duration::from_secs(5)));
        std::fs::write(&file, "[kube]\ncertificate_min_life_secs = 0\n").unwrap();
        let e = life(None).unwrap_err();
        assert!(e.contains("certificate_min_life_secs must not be 0"), "{e}");
    }

    #[test]
    fn another_certificate_is_asked_for_before_the_last_third_of_its_life() {
        let day = 86400;
        for life in [600, day, 7 * day, 365 * day] {
            let afters: std::collections::BTreeSet<u64> = (0..50)
                .map(|node| renew_after(life, number(node)))
                .collect();
            let (first, last) = (afters.first().unwrap(), afters.last().unwrap());
            assert!(*last <= life / 3 * 2, "{last} of {life}");
            assert!(*first >= life / 3 * 2 - life / 10, "{first} of {life}");
            assert!(afters.len() > 25, "{} of {life}", afters.len());
        }
        // (a life of nothing is not a division by nothing)
        assert_eq!(renew_after(0, 7), 0);
        assert_eq!(renew_after(2, 7), 0);
    }
}
