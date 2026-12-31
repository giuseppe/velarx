// SPDX-License-Identifier: Apache-2.0
//! Client of the OCI distribution API (pull and push).
//!
//! The client owns the authentication (anonymous or with credentials,
//! `Bearer` token flow with expiry and renewal, `Basic`), the manual
//! following of redirects (the `Authorization` header is only sent to the
//! registry origin, and no more once a request has left it; nothing goes from
//! HTTPS to HTTP, a redirect or an upload location), and the
//! redirect cache of blobs.  The connections, TLS settings and the scheme of
//! each registry are in [`super::transport`].

use super::auth::{AuthConfig, Credentials};
use super::backoff;
use super::hints::{Auth as HintAuth, HintStore, Note, Notices};
use super::netpolicy::{local_host, local_ip, lookup};
use super::target::{
    checked_manifest, manifest_reference, resolve_manifest, Challenge, Endpoint, EndpointSpec,
    Platform, Resolver, Target, TransportConfig, MAX_MANIFEST_SIZE,
};
use super::transport::{HostTransport, RedirectCache, Transport};
use base64::Engine;
use bytes::Bytes;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::header::{
    HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    LOCATION, RANGE,
};
use reqwest::{Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{debug, info};
use velarx_base::sync::Locked;
use velarx_http_core as http_core;
use velarx_send_core as send_core;
use velarx_send_core::{Action, Answer, Event, Request, Why};
use velarx_types::digest::{Algorithm, Digest};
use velarx_types::{printable, ImageError, ImageReference, ImageResult, OciManifest};

/// What stays as it is in a value of a URL query: the unreserved characters
/// of RFC 3986.
const QUERY_VALUE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// How long a connection made in advance may take.
const PRECONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Lifetime of a token whose response does not say.
const DEFAULT_TOKEN_LIFETIME: Duration = Duration::from_secs(60);

/// The longest a token is kept, whatever the registry says: a huge
/// `expires_in` must not overflow the clock.
const MAX_TOKEN_LIFETIME: Duration = Duration::from_secs(24 * 3600);

/// The registry's `expires_in` for a token (a default when it says none),
/// held between 30 s and a day.
fn token_lifetime(expires_in: Option<u64>) -> Duration {
    expires_in
        .map_or(DEFAULT_TOKEN_LIFETIME, Duration::from_secs)
        .clamp(Duration::from_secs(30), MAX_TOKEN_LIFETIME)
}

const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.manifest.v1+json, \
     application/vnd.oci.image.index.v1+json, \
     application/vnd.docker.distribution.manifest.v2+json, \
     application/vnd.docker.distribution.manifest.list.v2+json";

struct CachedToken {
    value: String,
    expires: Instant,
}

/// What a client asks of an [`AuthBroker`].
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthAsk {
    /// `pull` or `pull,push`
    pub actions: String,
    /// The last `Authorization` was refused
    pub refresh: bool,
    /// With `refresh`, the `Authorization` that was refused: one that was
    /// made since is the answer, so that the workers that are refused the
    /// same token make one new one
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// The token service the registry asked the worker to go to, for an
    /// endpoint with no credentials (one that has some is not told where
    /// to go by a worker)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer: Option<Bearer>,
    /// An answer of 429 of the token service is waited for: the request is
    /// for the last endpoint of its chain, not for a mirror that is left
    /// at once
    #[serde(default)]
    pub wait: bool,
}

/// The `Bearer` challenge of a registry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bearer {
    pub realm: String,
    pub service: Option<String>,
}

impl std::fmt::Debug for AuthAsk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthAsk")
            .field("actions", &self.actions)
            .field("refresh", &self.refresh)
            .field("refused", &self.refused.as_ref().map(|_| "<redacted>"))
            .field("bearer", &self.bearer)
            .field("wait", &self.wait)
            .finish()
    }
}

/// Where a client that has no credentials gets the `Authorization` of the
/// requests to an endpoint: a pull worker asks the daemon, which asks a
/// worker that has the credentials of that endpoint only.
pub trait AuthBroker: Send + Sync {
    /// The header value for the endpoint `endpoint` (its index in the
    /// specs); none when it needs none.
    fn authorization<'a>(
        &'a self,
        endpoint: usize,
        ask: &'a AuthAsk,
    ) -> futures::future::BoxFuture<'a, ImageResult<Option<String>>>;
}

/// A broker and the endpoints it answers for (`host/repository` to the
/// index of the endpoint).
#[derive(Clone)]
struct Brokered {
    broker: Arc<dyn AuthBroker>,
    /// The endpoints with credentials: the broker answers every
    /// `Authorization`
    endpoints: Arc<HashMap<String, usize>>,
    /// The endpoints with none: the worker learns what the registry asks
    /// for, and the broker makes the one token the workers share
    shared: Arc<HashMap<String, usize>>,
}

/// Registry client.  Cheap to clone: the connections, the tokens and the
/// redirect cache are shared by the clones (a client of other credentials has
/// its own tokens and redirect cache).
#[derive(Clone)]
pub struct RegistryClient {
    /// The configuration, the credentials and the certificates
    resolver: Resolver,
    transport: Arc<Transport>,
    brokered: Option<Brokered>,
    tokens: Arc<Mutex<HashMap<String, CachedToken>>>,
    /// Where the registry sent a blob, for the callers that have these
    /// credentials: what a registry gave one caller is not for another.
    redirects: Arc<RedirectCache>,
    challenges: Arc<Mutex<HashMap<String, Challenge>>>,
    hinting: Arc<Hinting>,
}

/// What a hint of the cache did in the requests of this client.
#[derive(Default)]
struct Hinting {
    /// Registries whose challenge came from a hint, and whether a request
    /// that used it was served
    seeded: Mutex<HashMap<String, bool>>,
    /// What the cache has for each registry (so that it is told only what
    /// differs)
    known: Mutex<HashMap<String, HintAuth>>,
    /// The requests tell what they find out
    reporting: std::sync::atomic::AtomicBool,
    /// Registries whose hint did not work: what `/v2/` says next replaces it
    relearn: Mutex<std::collections::HashSet<String>>,
    notices: Mutex<Notices>,
    /// The mirrors that could not be connected to, until when they are not
    /// asked while there is another endpoint
    down: Mutex<HashMap<String, Instant>>,
}

/// How long a mirror that could not be connected to is left alone.
pub const DOWN_FOR: Duration = Duration::from_secs(300);

/// Whether `e` says that the host could not be connected to (refused, timed
/// out, no such name, TLS failed), not that it answered something: a miss
/// is normal for a cache.
pub fn is_unreachable(e: &ImageError) -> bool {
    match e {
        ImageError::Unreachable(_) => true,
        ImageError::Http(h) => h
            .cause()
            .downcast_ref::<reqwest::Error>()
            .is_some_and(reqwest::Error::is_connect),
        _ => false,
    }
}

/// The TCP ports this process may connect to, and which others it may ask
/// for: set by a confined worker, whose Landlock rules are those of the
/// process.
static PORTS: std::sync::OnceLock<(Vec<u16>, Vec<u16>)> = std::sync::OnceLock::new();

/// The place in its chain of the endpoint whose request was refused a port,
/// for the worker to tell (`usize::MAX`: none)
static ASKING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(usize::MAX);

/// This process is confined to `open` (TCP ports), and reports the port of
/// a connection the kernel refuses ([`port_asked`]) unless it is one of
/// `denied`, which the daemon refused already; the daemon decides.  Once.
pub fn set_ports(open: Vec<u16>, denied: Vec<u16>) {
    let _ = PORTS.set((open, denied));
}

/// The endpoint (its place in the chain) of the request that was refused a
/// port, once.
pub fn take_asking_endpoint() -> Option<usize> {
    match ASKING.swap(usize::MAX, std::sync::atomic::Ordering::Relaxed) {
        usize::MAX => None,
        i => Some(i),
    }
}

/// The port `e` says the kernel refused a connection to (`EACCES`, which
/// is what Landlock answers), not one the process has.  The refusal of a
/// private address is no errno and is never taken for this; a proxied
/// request connects to the port of the proxy, which is always open.
/// `None` without [`set_ports`].
pub fn port_asked(e: &ImageError) -> Option<u16> {
    let (open, denied) = PORTS.get()?;
    let port = refused_port(e)?;
    (!open.contains(&port) && !denied.contains(&port)).then_some(port)
}

/// Whether `e` is the kernel refusing a connection (`EACCES`), whatever
/// the port.
pub fn connection_denied(e: &ImageError) -> bool {
    refused_port(e).is_some()
}

fn refused_port(e: &ImageError) -> Option<u16> {
    let ImageError::Http(h) = e else {
        return None;
    };
    let err = h.cause().downcast_ref::<reqwest::Error>()?;
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    let refused = std::iter::from_fn(|| {
        let s = source?;
        source = s.source();
        Some(s)
    })
    .filter_map(|s| s.downcast_ref::<std::io::Error>())
    .any(|io| io.raw_os_error() == Some(libc::EACCES));
    let port = err.url()?.port_or_known_default()?;
    refused.then_some(port)
}

/// Every `WWW-Authenticate` line of an answer that is text.
fn challenge_lines(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all("www-authenticate")
        .iter()
        .filter_map(|v| v.to_str().ok())
}

/// A text for a line of the user's terminal: no control characters, short.
fn brief(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(120)
        .collect()
}

/// The body a registry answered, for a message: a body the read cut in
/// the middle of a character ends before it, and its line end is not part
/// of the text.
fn body_text(body: &[u8]) -> String {
    let end = match std::str::from_utf8(body) {
        Err(e) if e.error_len().is_none() => e.valid_up_to(),
        _ => body.len(),
    };
    String::from_utf8_lossy(&body[..end]).trim_end().to_string()
}

/// The scheme, host and port of `url`, for a message.
fn url_origin(url: &str) -> String {
    reqwest::Url::parse(url)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|_| "the token endpoint".into())
}

/// Whether the token endpoint `realm` is the registry's own host (a cached
/// realm gets the credentials only from there).
fn realm_of_registry(registry: &str, realm: &str, https: bool) -> bool {
    let scheme = if https { "https" } else { "http" };
    match (
        reqwest::Url::parse(realm),
        reqwest::Url::parse(&format!("{scheme}://{registry}")),
    ) {
        (Ok(r), Ok(m)) => {
            r.host_str().is_some()
                && r.host_str().map(str::to_ascii_lowercase)
                    == m.host_str().map(str::to_ascii_lowercase)
                && r.port_or_known_default() == m.port_or_known_default()
        }
        _ => false,
    }
}

/// A request to the registry for [`RegistryClient::send_url`].
struct SendUrl<'a> {
    method: Method,
    url: &'a str,
    headers: &'a HeaderMap,
    body: Option<Bytes>,
    actions: &'a str,
    cache_key: Option<&'a str>,
    /// Whether an answer of 429 is waited for (false: it is the answer, for
    /// an endpoint that has another behind it)
    wait: bool,
}

impl<'a> SendUrl<'a> {
    fn new(method: Method, url: &'a str, headers: &'a HeaderMap, actions: &'a str) -> Self {
        Self {
            method,
            url,
            headers,
            body: None,
            actions,
            cache_key: None,
            wait: true,
        }
    }
}

impl RegistryClient {
    /// A client configured like the system: `registries.conf`, `certs.d`,
    /// `auth.json`.
    pub fn new() -> Result<Self, velarx_base::ids::IdsError> {
        Ok(Self::with_config(
            TransportConfig::system()?,
            AuthConfig::load()?,
        ))
    }

    pub fn with_config(config: TransportConfig, auth: AuthConfig) -> Self {
        Self::of(Resolver::with_config(config, auth))
    }

    /// A client for what `resolver` describes.
    pub fn of(resolver: Resolver) -> Self {
        Self {
            resolver,
            transport: Arc::new(Transport::default()),
            brokered: None,
            tokens: Arc::new(Mutex::new(HashMap::new())),
            redirects: Arc::default(),
            challenges: Arc::new(Mutex::new(HashMap::new())),
            hinting: Arc::default(),
        }
    }

    /// The configuration and the credentials it uses.
    pub fn resolver(&self) -> &Resolver {
        &self.resolver
    }

    /// Keep what the registries asked for in `store`, and give it to the
    /// workers (`endpoint_specs`).
    pub fn set_hints(&mut self, store: Option<Arc<HintStore>>) {
        self.resolver.set_hints(store);
    }

    /// Fail the downloads of this client that bring less than this.
    pub fn set_min_speed(&mut self, speed: crate::speed::Speed) {
        self.resolver.set_min_speed(speed);
    }

    /// The body of a response to a request of this client.
    pub fn body(&self, resp: Response) -> crate::body::Body {
        crate::body::Body::new(resp, self.resolver.speed())
    }

    pub fn hint_store(&self) -> Option<&Arc<HintStore>> {
        self.resolver.hint_store()
    }

    /// The transport of the host of `t`, made on first use.
    fn host(&self, t: &Target) -> ImageResult<Arc<HostTransport>> {
        self.transport.host(&t.endpoint, &t.certs)
    }

    /// A client with the same configuration and credentials but with the
    /// TLS verification set to `tls_verify` (`--tls-verify=false`).
    pub fn with_tls_verify(&self, tls_verify: bool) -> Self {
        if self.resolver.config().tls_verify == tls_verify {
            return self.clone();
        }
        Self {
            resolver: self.resolver.with_tls_verify(tls_verify),
            transport: Arc::new(Transport::default()),
            redirects: Arc::default(),
            challenges: Arc::new(Mutex::new(HashMap::new())),
            hinting: Arc::default(),
            ..self.clone()
        }
    }

    /// This client with the auth files read again (a `login` or a `logout`
    /// since it was made): the tokens taken with the old ones are dropped.
    /// Why not when the files cannot be read now.  `files`: the auth files
    /// of the process ([`crate::auth::default_auth_files`]).
    pub fn with_reloaded_credentials(&self, files: &[std::path::PathBuf]) -> Result<Self, String> {
        Ok(Self {
            resolver: self.resolver.with_reloaded_credentials(files)?,
            tokens: Arc::new(Mutex::new(HashMap::new())),
            redirects: Arc::default(),
            ..self.clone()
        })
    }

    /// A client with what a request brought: credentials before the
    /// client's, certificates instead of `certs.d`.
    pub fn with_access(&self, access: &super::auth::RegistryAccess) -> Self {
        if access.is_empty() {
            return self.clone();
        }
        Self {
            resolver: self.resolver.with_access(access),
            transport: match &access.certs {
                Some(_) => Arc::new(Transport::default()),
                None => self.transport.clone(),
            },
            // credentials of the request: the client's own, not a broker's
            brokered: None,
            // what was got with other credentials is not for these
            tokens: Arc::new(Mutex::new(HashMap::new())),
            redirects: Arc::default(),
            challenges: Arc::new(Mutex::new(HashMap::new())),
            hinting: Arc::default(),
        }
    }

    /// The endpoints to pull `image_ref` from: the mirrors that apply, then
    /// the registry.
    pub fn target(&self, image_ref: &ImageReference) -> ImageResult<Target> {
        self.resolver.target(image_ref)
    }

    /// The registry to push `image_ref` to: never a mirror.
    pub fn push_target(&self, image_ref: &ImageReference) -> ImageResult<Target> {
        self.resolver.push_target(image_ref)
    }

    /// The registry of `image_ref` itself, never a mirror, for a request
    /// that is not a push (the tags): its `namespace-proxy` is kept.
    pub fn own_target(&self, image_ref: &ImageReference) -> ImageResult<Target> {
        self.resolver.own_target(image_ref)
    }

    /// The endpoints of `t` (the mirrors, then the registry) with the
    /// credentials and the certificates to reach them.
    pub fn endpoint_specs(&self, t: &Target) -> ImageResult<Vec<EndpointSpec>> {
        self.resolver.endpoint_specs(t)
    }

    /// The `Authorization` of the requests to `t` for `actions`, as a
    /// string (what a worker with the credentials of one endpoint answers
    /// for the others).
    pub async fn authorization_value(
        &self,
        t: &Target,
        ask: &AuthAsk,
    ) -> ImageResult<Option<String>> {
        // (what a worker says the registry asked is taken only where there
        // are no credentials to send to the token service it names)
        let told = match &ask.bearer {
            Some(b) if matches!(self.credentials_blocking(t).await, Ok(None)) => {
                self.challenges.locked().insert(
                    t.endpoint.host.clone(),
                    Challenge::Bearer {
                        realm: b.realm.clone(),
                        service: b.service.clone(),
                    },
                );
                true
            }
            _ => false,
        };
        self.authorization_for(
            t,
            (&ask.actions, ask.refresh),
            ask.refused.as_deref(),
            (told, ask.wait),
        )
        .await?
        .map(|v| {
            v.to_str()
                .map(str::to_string)
                .map_err(|_| ImageError::Registry("invalid authorization".into()))
        })
        .transpose()
    }

    /// The endpoints of `t` for pull workers that hold no credentials
    /// ([`Resolver::brokered_specs`]).
    pub fn brokered_specs(
        &self,
        t: &Target,
    ) -> ImageResult<(Vec<EndpointSpec>, Vec<Option<EndpointSpec>>)> {
        self.resolver.brokered_specs(t)
    }

    /// Take the `Authorization` of the brokered endpoints of `specs` from
    /// `broker`.
    pub fn set_broker(&mut self, specs: &[EndpointSpec], broker: Arc<dyn AuthBroker>) {
        let named = |brokered: bool| -> HashMap<String, usize> {
            specs
                .iter()
                .enumerate()
                .filter(|(_, s)| s.brokered == brokered && (brokered || s.shared_token))
                .map(|(i, s)| (format!("{}/{}", s.host, s.repository), i))
                .collect()
        };
        let (endpoints, shared) = (named(true), named(false));
        if !endpoints.is_empty() || !shared.is_empty() {
            self.brokered = Some(Brokered {
                broker,
                endpoints: Arc::new(endpoints),
                shared: Arc::new(shared),
            });
        }
    }

    /// A client with no configuration but these endpoints, and the target
    /// that is the first of them with the others as fallbacks.
    pub fn from_specs(specs: &[EndpointSpec]) -> ImageResult<(Self, Target)> {
        let mut client = Self::with_config(
            TransportConfig {
                registries: Default::default(),
                certs_dirs: Vec::new(),
                tls_verify: true,
            },
            AuthConfig::from_credentials(
                specs
                    .iter()
                    .filter_map(|s| {
                        s.credentials
                            .clone()
                            .map(|c| (format!("{}/{}", s.host, s.repository), c))
                    })
                    .collect::<Vec<_>>()
                    .iter()
                    .map(|(k, c)| (k.as_str(), c.clone())),
            ),
        );
        client.hinting.reporting.store(
            specs.iter().any(|s| s.hints),
            std::sync::atomic::Ordering::Relaxed,
        );
        let last = specs.len().saturating_sub(1);
        for (i, spec) in specs.iter().enumerate() {
            client.seed(spec);
            if spec.down && i < last {
                client
                    .hinting
                    .down
                    .locked()
                    .insert(spec.host.clone(), Instant::now());
            }
        }
        if let Some(spec) = specs.first() {
            client.resolver.set_min_speed(spec.min_speed);
        }
        let mut targets = Vec::new();
        for spec in specs {
            let target = Target {
                endpoint: Endpoint {
                    host: spec.host.clone(),
                    repository: spec.repository.clone(),
                    insecure: spec.insecure,
                    allow_private: spec.allow_private,
                    // (what the spec has is what the endpoint is given)
                    command_line: false,
                    by_digest: spec.by_digest,
                    tag: spec.tag.clone(),
                    ns: spec.ns.clone(),
                },
                certs: spec.certs.clone(),
                mount_from: None,
                fallbacks: Vec::new(),
            };
            // (certificates that cannot be used fail here, not at the first
            // request)
            let host = client.host(&target)?;
            if let Some(scheme) = spec.scheme {
                host.know_scheme(scheme);
            }
            targets.push(target);
        }
        if targets.is_empty() {
            return Err(ImageError::Registry("no endpoint".into()));
        }
        let mut first = targets.remove(0);
        first.fallbacks = targets;
        Ok((client, first))
    }

    /// The registries.conf rules the client uses.
    pub fn registries(&self) -> &super::config::RegistriesConfig {
        self.resolver.registries()
    }

    /// Whether a request for `actions` goes without `Authorization` to
    /// learn the challenge of the registry: a pull from one that has no
    /// credentials for it and whose challenge is not known yet.
    async fn probes(&self, t: &Target, actions: &str) -> bool {
        actions == "pull"
            && !self.credentialed()
            && t.mount_from.is_none()
            && !self.challenges.locked().contains_key(&t.endpoint.host)
            && matches!(self.credentials_blocking(t).await, Ok(None))
    }

    async fn challenge(&self, t: &Target, refresh: bool, wait: bool) -> ImageResult<Challenge> {
        let key = t.endpoint.host.clone();
        if refresh {
            self.drop_hint(&key, "the registry refused the token");
        } else if let Some(c) = self.challenges.locked().get(&key) {
            return Ok(c.clone());
        }
        let url = with_ns(format!("{}/v2/", self.host(t)?.base_url().await?), t);
        let host = self.host(t)?;
        let client = host.client()?;
        let resp = backoff::send(wait, || client.get(&url)).await?;
        let challenge = match resp.status() {
            s if s.is_success() => Challenge::None,
            StatusCode::UNAUTHORIZED => Challenge::first(challenge_lines(resp.headers()))?,
            s => {
                return Err(ImageError::Registry(format!(
                    "Unexpected response from registry: {s}"
                )))
            }
        };
        self.challenges.locked().insert(key, challenge.clone());
        // (what `/v2/` says is not what a pull without credentials gets: a
        // registry may serve public content without a token whatever it
        // says there, which the first request finds out)
        let relearn = self.hinting.relearn.locked().remove(&t.endpoint.host);
        if relearn || matches!(self.credentials_blocking(t).await, Ok(Some(_))) {
            self.learned(t, &challenge).await;
        }
        Ok(challenge)
    }

    /// Open the connection to the registry of `t` and leave it in the pool,
    /// with a request that costs the registry nothing (`HEAD /v2/` with no
    /// `Authorization`); whatever the answer, none is needed.
    async fn connect(&self, t: &Target) {
        let Ok(host) = self.host(t) else { return };
        let (Ok(client), Ok(base)) = (host.client(), host.base_url().await) else {
            return;
        };
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            client.head(format!("{base}/v2/")).send(),
        )
        .await;
    }

    /// Take what a hint says of a registry as its challenge.  A cached
    /// realm is held to what a live one is (`fetch_token`), and gets the
    /// credentials only if it is the registry's own.
    fn seed(&self, spec: &EndpointSpec) {
        let Some(hint) = spec
            .hint
            .as_ref()
            .filter(|h| h.is_sound() && !spec.brokered)
        else {
            return;
        };
        let secure = hint.transport == "https";
        if !secure && !spec.insecure {
            return;
        }
        let challenge = match &hint.auth {
            HintAuth::None => return,
            HintAuth::Basic => Challenge::Basic,
            HintAuth::Bearer { realm, service } => {
                // The token request carries the credentials of the pull, so
                // a cached realm gets one only if it is the registry's own
                // host; any other realm is learned live from the registry's
                // 401.  A cached realm of another host is never taken,
                // whether or not this client has credentials: they are
                // looked up when the token is asked for.
                if !realm_of_registry(&spec.host, realm, secure) {
                    debug!(
                        "{}: ignoring the cached token realm of another host",
                        spec.host
                    );
                    return;
                }
                Challenge::Bearer {
                    realm: realm.clone(),
                    service: service.clone(),
                }
            }
        };
        debug!(
            "{}: asking for a token as the cache of hints says",
            spec.host
        );
        self.hinting
            .known
            .locked()
            .insert(spec.host.clone(), hint.auth.clone());
        self.hinting
            .seeded
            .locked()
            .insert(spec.host.clone(), false);
        self.challenges
            .locked()
            .insert(spec.host.clone(), challenge);
    }

    /// Whether the challenge of `host` came from a hint that no request
    /// has been served with yet.
    fn on_trial(&self, host: &str) -> bool {
        self.hinting.seeded.locked().get(host) == Some(&false)
    }

    /// A request that carried what the hint led to was served.
    fn hint_served(&self, host: &str) {
        if let Some(served) = self.hinting.seeded.locked().get_mut(host) {
            *served = true;
        }
    }

    /// The hint of `host` led to a refusal: it is forgotten, with the tokens
    /// it got, and the user is told once.  False when there is no hint on
    /// trial, which a refusal is then nothing to do with.
    fn drop_hint(&self, host: &str, why: &str) -> bool {
        if !self.on_trial(host) {
            return false;
        }
        self.hinting.seeded.locked().remove(host);
        self.challenges.locked().remove(host);
        let prefix = format!("{host}|");
        self.tokens.locked().retain(|k, _| !k.starts_with(&prefix));
        self.hinting.known.locked().remove(host);
        self.hinting.relearn.locked().insert(host.to_string());
        let mut notices = self.hinting.notices.locked();
        notices.warnings.push(format!(
            "{host}: the cached authentication hint did not work ({}); asked the registry again",
            brief(why)
        ));
        notices.hints.push(Note::Forget {
            registry: host.to_string(),
        });
        debug!("{host}: the cached authentication hint was dropped: {why}");
        true
    }

    /// The registry of `t` asked for `challenge` (it was told so): to be
    /// kept if it is not what the cache has.
    async fn learned(&self, t: &Target, challenge: &Challenge) {
        use std::sync::atomic::Ordering::Relaxed;
        if !self.hinting.reporting.load(Relaxed) {
            return;
        }
        let auth = match challenge {
            Challenge::None => HintAuth::None,
            Challenge::Basic => HintAuth::Basic,
            Challenge::Bearer { realm, service } => HintAuth::Bearer {
                realm: realm.clone(),
                service: service.clone(),
            },
        };
        let Ok(transport) = self.host(t) else { return };
        let Ok(scheme) = transport.scheme().await else {
            return;
        };
        let host = &t.endpoint.host;
        if self
            .hinting
            .known
            .locked()
            .insert(host.clone(), auth.clone())
            == Some(auth.clone())
        {
            return;
        }
        self.hinting.notices.locked().hints.push(Note::Auth {
            registry: host.clone(),
            transport: scheme.as_str().to_string(),
            auth,
        });
    }

    /// The chain of `t` without the mirrors that could not be connected to
    /// lately, each with its place in the chain.  The last endpoint is
    /// always in it: when every other is down it is still asked, and it is
    /// never marked.
    fn alive<'a>(&self, t: &'a Target) -> Vec<(usize, &'a Target)> {
        let ends = t.chain().count();
        let down = self.hinting.down.locked();
        t.chain()
            .enumerate()
            .filter(|(i, e)| {
                let skipped = i + 1 < ends
                    && down
                        .get(&e.endpoint.host)
                        .is_some_and(|since| since.elapsed() < DOWN_FOR);
                if skipped {
                    debug!("{} is down: not asked", printable(&e.endpoint.host));
                }
                !skipped
            })
            .collect()
    }

    /// The mirrors of `t` that are left alone for now, with their place in
    /// the chain: asked after the others when those gave nothing, so that
    /// one refused connection does not hide an image only the mirror has.
    fn skipped<'a>(&self, t: &'a Target) -> Vec<(usize, &'a Target)> {
        let alive: Vec<usize> = self.alive(t).into_iter().map(|(i, _)| i).collect();
        t.chain()
            .enumerate()
            .filter(|(i, _)| !alive.contains(i))
            .collect()
    }

    /// `endpoint` answered: it is no longer left alone.
    fn reachable(&self, endpoint: &Target) {
        self.hinting.down.locked().remove(&endpoint.endpoint.host);
    }

    /// Whether the connection that failed with `e` was to `endpoint` or to
    /// its token service.
    fn own_connection(&self, endpoint: &Target, e: &ImageError) -> bool {
        let ImageError::Http(h) = e else {
            // (told by the worker of the token service)
            return true;
        };
        let Some(url) = h
            .cause()
            .downcast_ref::<reqwest::Error>()
            .and_then(reqwest::Error::url)
        else {
            return false;
        };
        let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
            return false;
        };
        let named = |authority: &str| {
            let Ok(own) = reqwest::Url::parse(&format!("http://{authority}/")) else {
                return false;
            };
            let same_port = match own.port() {
                Some(p) => p == port,
                None => port == 80 || port == 443,
            };
            own.host_str().is_some_and(|h| h.eq_ignore_ascii_case(host)) && same_port
        };
        if named(&endpoint.endpoint.host) {
            return true;
        }
        match self.challenges.locked().get(&endpoint.endpoint.host) {
            Some(Challenge::Bearer { realm, .. }) => {
                reqwest::Url::parse(realm).ok().is_some_and(|r| {
                    r.host_str().is_some_and(|h| h.eq_ignore_ascii_case(host))
                        && r.port_or_known_default() == Some(port)
                })
            }
            _ => false,
        }
    }

    /// `endpoint` (not the last of its chain) failed with `e`: when it
    /// could not be connected to, it is left alone for a while and the next
    /// workers are told.
    fn note_down(&self, endpoint: &Target, e: &ImageError) {
        // (a port the worker is not confined to, a CDN that is refused, a
        // redirect to a private address: not a mirror that is down)
        if !is_unreachable(e) || port_asked(e).is_some() || !self.own_connection(endpoint, e) {
            return;
        }
        let host = &endpoint.endpoint.host;
        let fresh = {
            let mut down = self.hinting.down.locked();
            let fresh = down
                .get(host)
                .is_none_or(|since| since.elapsed() >= DOWN_FOR);
            down.insert(host.clone(), Instant::now());
            fresh
        };
        if fresh {
            self.hinting.notices.locked().down.push(host.clone());
        }
    }

    /// What the requests found out since the last call.
    pub fn take_notices(&self) -> Notices {
        let mut notices = std::mem::take(&mut *self.hinting.notices.locked());
        notices.schemes = self.transport.untold_schemes();
        notices
    }

    /// Where the endpoint that served the blob `digest` sent it, if it did,
    /// and the place of that endpoint in the chain of `t` (`get_blob` leaves
    /// the redirect of no other).
    pub fn redirect_of(&self, t: &Target, digest: &Digest) -> Option<(usize, String)> {
        t.chain()
            .enumerate()
            .find_map(|(i, e)| Some((i, self.redirects.get(&e.blob_key(digest))?)))
    }

    /// Remember where the registry sent the blob `digest` (another worker
    /// was told): an address that is not the registry's own, and not plain
    /// HTTP from a registry that is reached over HTTPS.
    pub async fn set_redirect(&self, t: &Target, digest: &Digest, url: &str) {
        let Ok(parsed) = reqwest::Url::parse(url) else {
            return;
        };
        let Ok(host) = self.host(t) else { return };
        let secure = host.base_url().await.is_ok_and(|b| b.starts_with("https:"));
        if !matches!(parsed.scheme(), "https" | "http") || (secure && parsed.scheme() != "https") {
            return;
        }
        if self.may_redirect_to(t, &parsed) {
            self.redirects.put(&t.blob_key(digest), url);
        }
    }

    /// Whether the policy of the registry of `t` lets a request go to `url`
    /// (a private address only for a registry that is on one): a redirect
    /// is remembered, and used again, only if it does.
    fn may_redirect_to(&self, t: &Target, url: &reqwest::Url) -> bool {
        match self.host(t) {
            Ok(host) => host.check_url(url).is_ok(),
            Err(_) => false,
        }
    }

    /// Open the connection to the registry of `t` and take the token for
    /// pulling, as the first request would, so that the requests that
    /// follow find them.
    pub async fn warm(&self, t: &Target) -> ImageResult<()> {
        let ends = t.chain().count();
        let (i, first) = self.alive(t).first().map_or((0, t), |(i, e)| (*i, *e));
        let warmed = async {
            self.authorization(first, "pull", false, false).await?;
            if self.credentialed() {
                // (the token did not come from this connection)
                let url = with_ns(
                    format!("{}/v2/", self.host(first)?.base_url().await?),
                    first,
                );
                self.host(first)?.client()?.get(&url).send().await?;
            }
            Ok(())
        }
        .await;
        if let Err(e) = &warmed {
            if i + 1 < ends {
                self.note_down(first, e);
            }
        }
        warmed
    }

    /// Whether the credentials of an endpoint are the broker's.
    fn credentialed(&self) -> bool {
        self.brokered
            .as_ref()
            .is_some_and(|b| !b.endpoints.is_empty())
    }

    /// Whether the registry of `t` takes the credentials of this client
    /// (`login`): `GET /v2/` with them, as `podman login` does.
    pub async fn check_login(&self, t: &Target) -> ImageResult<()> {
        let invalid = || ImageError::Unauthorized("invalid username/password".into());
        let host = t.endpoint.host.clone();
        // (a registry that cannot be reached is not one that refused)
        let unreachable = |url: &str, e: &(dyn std::error::Error + 'static)| {
            ImageError::Unreachable(format!(
                "authenticating creds for \"{host}\": pinging container registry {host}: Get \"{url}\": {}",
                go_cause(&host, e)
            ))
        };
        // (a port the worker is not confined to is returned as it is, for the
        // daemon to see)
        let base = match self.host(t)?.base_url().await {
            Ok(b) => b,
            Err(e) if port_asked(&e).is_some() => return Err(e),
            Err(ImageError::Http(e)) => {
                return Err(unreachable(&format!("https://{host}/v2/"), e.cause()))
            }
            Err(e) => return Err(e),
        };
        let url = format!("{base}/v2/");
        let auth = match self.authorization(t, "", false, false).await {
            Ok(a) => a,
            Err(e) if port_asked(&e).is_some() => return Err(e),
            Err(ImageError::Http(e)) => return Err(unreachable(&url, e.cause())),
            Err(_) => return Err(invalid()),
        };
        let mut request = self.host(t)?.client()?.get(&url);
        if let Some(a) = auth {
            request = request.header(AUTHORIZATION, a);
        }
        let status = request
            .send()
            .await
            .map_err(|e| match ImageError::from(e) {
                refused if port_asked(&refused).is_some() => refused,
                ImageError::Http(e) => unreachable(&url, e.cause()),
                other => other,
            })?
            .status();
        match status {
            s if s.is_success() => Ok(()),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(invalid()),
            s => Err(ImageError::Registry(format!(
                "unexpected status {s} from {url}"
            ))),
        }
    }

    /// Open a connection to the CDN at `url` (a hint, or where a blob was
    /// sent) and leave it in the pool of the registry's client, where the
    /// requests that are sent there later find it.  Nothing but the
    /// connection and a request for the address itself, without any
    /// `Authorization`, is sent; whatever happens is of no consequence.
    pub async fn preconnect(&self, t: &Target, url: Option<&str>) {
        let Some(url) = url.and_then(|u| reqwest::Url::parse(u).ok()) else {
            return;
        };
        let Ok(host) = self.host(t) else { return };
        let secure = host.base_url().await.is_ok_and(|b| b.starts_with("https:"));
        let registry_local = host.private_allowed();
        if !matches!(url.scheme(), "https" | "http")
            || (secure && url.scheme() != "https")
            || url
                .host_str()
                .is_none_or(|h| local_host(h) && !registry_local)
            || !url.username().is_empty()
        {
            return;
        }
        let Ok(client) = host.client() else { return };
        let port = url.port_or_known_default().unwrap_or(443);
        let connect = async {
            // A name is resolved here, once, and refused when it leads to
            // this machine or a private network (unless the registry is on
            // one); the connection is then made to the addresses that were
            // checked.
            let name = url
                .host_str()
                .filter(|h| h.parse::<std::net::IpAddr>().is_err() && !h.starts_with('['));
            let _pin = match name {
                Some(name) if !registry_local => {
                    let addrs = match lookup(name, port).await {
                        Ok(addrs) => addrs,
                        Err(e) => {
                            debug!("cannot resolve {name} to connect in advance: {e}");
                            return None;
                        }
                    };
                    let local = addrs.iter().any(|a| local_ip(a.ip()));
                    // (a test names the loopback address it can reach public)
                    #[cfg(test)]
                    let local = local && !hint_tests::pretend_public(name);
                    if addrs.is_empty() || local {
                        debug!("{name} is not connected to in advance: it is not a public address");
                        return None;
                    }
                    Some(host.pin(name, addrs))
                }
                _ => None,
            };
            Some(client.head(url.clone()).send().await)
        };
        match tokio::time::timeout(PRECONNECT_TIMEOUT, connect).await {
            Ok(Some(Ok(_))) => debug!("connected to {} in advance", url.authority()),
            Ok(Some(Err(e))) => debug!("cannot connect to {} in advance: {e}", url.authority()),
            Ok(None) => {}
            Err(_) => debug!("connecting to {} in advance took too long", url.authority()),
        }
    }

    /// Run the credential helpers in `runner` (this process cannot).
    pub fn set_helper_runner(&mut self, runner: Arc<super::helper::HelperRunner>) {
        self.resolver.set_helper_runner(runner);
    }

    fn credentials(&self, t: &Target) -> ImageResult<Option<Credentials>> {
        self.resolver.credentials(t)
    }

    /// [`credentials`](Self::credentials) for an async caller: a lookup that
    /// may run a helper (or wait for the runner's answer) is on a thread
    /// of the blocking pool, not on one of the runtime.
    async fn credentials_blocking(&self, t: &Target) -> ImageResult<Option<Credentials>> {
        if !self.resolver.auth().runs_helpers() {
            return self.credentials(t);
        }
        let auth = self.resolver.auth().clone();
        let (host, repository) = (t.endpoint.host.clone(), t.endpoint.repository.clone());
        let command_line = t.endpoint.command_line;
        tokio::task::spawn_blocking(move || auth.lookup_for(command_line, &host, &repository))
            .await
            .map_err(|e| ImageError::Registry(format!("credential lookup: {e}")))?
            .map_err(ImageError::Registry)
    }

    /// The `Authorization` header value for requests to the registry, if it
    /// needs one.  `actions` is `pull` or `pull,push`.
    async fn authorization(
        &self,
        t: &Target,
        actions: &str,
        refresh: bool,
        wait: bool,
    ) -> ImageResult<Option<HeaderValue>> {
        self.authorization_for(t, (actions, refresh), None, (false, wait))
            .await
    }

    /// [`Self::authorization`]; with `refresh`, `refused` is the
    /// `Authorization` that was refused (a newer token is the answer), and
    /// `told` that the challenge kept for the registry is what the
    /// registry said to a request for the repository, not to be asked of
    /// `/v2/` again.  `wait`: an answer of 429 to a request of the token is
    /// waited for.
    async fn authorization_for(
        &self,
        t: &Target,
        (actions, refresh): (&str, bool),
        refused: Option<&str>,
        (told, wait): (bool, bool),
    ) -> ImageResult<Option<HeaderValue>> {
        if let Some(b) = self.brokered.as_ref().filter(|b| !b.endpoints.is_empty()) {
            let key = format!("{}/{}", t.endpoint.host, t.endpoint.repository);
            if let Some(&i) = b.endpoints.get(&key) {
                if t.mount_from.is_some() {
                    return Err(ImageError::Registry(
                        "a mount needs the credentials of the destination".into(),
                    ));
                }
                // kept a little: a pull makes many requests, each would ask
                // (an empty value: the endpoint needs none)
                let key = format!("brokered|{i}|{actions}");
                let header = |v: &str| (!v.is_empty()).then(|| bearer_or_raw(v)).transpose();
                if !refresh {
                    if let Some(tok) = self.tokens.locked().get(&key) {
                        if tok.expires > Instant::now() {
                            return header(&tok.value);
                        }
                    }
                }
                let refused = refresh
                    .then(|| self.tokens.locked().get(&key).map(|t| t.value.clone()))
                    .flatten();
                let ask = AuthAsk {
                    actions: actions.to_string(),
                    refresh,
                    refused,
                    bearer: None,
                    wait,
                };
                let value = b.broker.authorization(i, &ask).await?;
                let value = value.unwrap_or_default();
                let answer = header(&value)?;
                self.tokens.locked().insert(
                    key,
                    CachedToken {
                        value,
                        expires: Instant::now() + BROKERED_LIFETIME,
                    },
                );
                return Ok(answer);
            }
        }
        // (a token made since the one that was refused is the answer to the
        // refusal, whoever made it: the registry is not asked for the
        // challenge again for it)
        {
            let tokens = self.tokens.locked();
            if let Some(tok) = tokens.get(&token_key(t, actions)) {
                let newer =
                    !refresh || refused.is_some_and(|r| r != format!("Bearer {}", tok.value));
                if newer && tok.expires > Instant::now() {
                    return Ok(Some(bearer_header(&tok.value)?));
                }
            }
        }
        let challenge = self.challenge(t, refresh && !told, wait).await?;
        let value = match challenge {
            Challenge::None => return Ok(None),
            Challenge::Basic => {
                let c = self
                    .credentials_blocking(t)
                    .await?
                    .filter(Credentials::has_basic)
                    .ok_or_else(|| {
                        ImageError::Unauthorized(format!(
                            "{} requires credentials (see `login`)",
                            t.endpoint.host
                        ))
                    })?;
                let b64 = base64::engine::general_purpose::STANDARD
                    .encode(format!("{}:{}", c.username, c.password));
                format!("Basic {b64}")
            }
            Challenge::Bearer { realm, service } => {
                if let Some(token) = self
                    .credentials_blocking(t)
                    .await?
                    .and_then(|c| c.registry_token)
                {
                    return Ok(Some(bearer_header(&token)?));
                }
                let key = token_key(t, actions);
                // With the realm from a hint the registry is not spoken to
                // yet: its connection is made while the token comes, as it
                // would have been by the request that learns the realm.
                // The token does not wait for it: the connection is made
                // on its own, and a request that comes before it is made
                // opens one itself.
                if self.on_trial(&t.endpoint.host) {
                    let (client, target) = (self.clone(), t.clone());
                    tokio::spawn(async move { client.connect(&target).await });
                }
                let shared = self
                    .brokered
                    .as_ref()
                    .filter(|_| t.mount_from.is_none())
                    .and_then(|b| {
                        let at = format!("{}/{}", t.endpoint.host, t.endpoint.repository);
                        Some((b, *b.shared.get(&at)?))
                    });
                let made = match shared {
                    Some((b, i)) => {
                        let ask = AuthAsk {
                            actions: actions.to_string(),
                            refresh,
                            refused: refresh
                                .then(|| {
                                    let tokens = self.tokens.locked();
                                    tokens.get(&key).map(|t| format!("Bearer {}", t.value))
                                })
                                .flatten(),
                            bearer: Some(Bearer {
                                realm: realm.clone(),
                                service: service.clone(),
                            }),
                            wait,
                        };
                        self.shared_token(b, i, &ask).await
                    }
                    None => {
                        self.fetch_token(t, &realm, service.as_deref(), actions, wait)
                            .await
                    }
                };
                let token = match made {
                    Ok(token) => token,
                    Err(e) => {
                        // a realm that came from a hint and does not work:
                        // the registry is asked what it wants
                        // (the status, not what the endpoint wrote)
                        let why = match &e {
                            ImageError::Http(_) => "network error".to_string(),
                            e => {
                                let text = e.reason();
                                text.split(" - ").next().unwrap_or(&text).to_string()
                            }
                        };
                        if self.drop_hint(&t.endpoint.host, &format!("token endpoint: {why}")) {
                            return Box::pin(self.authorization(t, actions, false, wait)).await;
                        }
                        return Err(e);
                    }
                };
                let header = bearer_header(&token.value)?;
                self.tokens.locked().insert(key, token);
                return Ok(Some(header));
            }
        };
        HeaderValue::from_str(&value)
            .map(|mut v| {
                v.set_sensitive(true);
                Some(v)
            })
            .map_err(|_| ImageError::Registry("invalid credentials".into()))
    }

    /// The token the broker made for the workers of an endpoint with no
    /// credentials, kept a little as the broker's `Authorization` is.
    async fn shared_token(
        &self,
        b: &Brokered,
        i: usize,
        ask: &AuthAsk,
    ) -> ImageResult<CachedToken> {
        let header = b.broker.authorization(i, ask).await?;
        let value = header
            .as_deref()
            .and_then(|h| h.strip_prefix("Bearer "))
            .ok_or_else(|| ImageError::Registry("no token from the token service".into()))?;
        Ok(CachedToken {
            value: value.to_string(),
            expires: Instant::now() + BROKERED_LIFETIME,
        })
    }

    async fn fetch_token(
        &self,
        t: &Target,
        realm: &str,
        service: Option<&str>,
        actions: &str,
        wait: bool,
    ) -> ImageResult<CachedToken> {
        let url = reqwest::Url::parse(realm)
            .map_err(|e| ImageError::Registry(format!("invalid token realm `{realm}`: {e}")))?;
        if url.scheme() != "https" && !self.host(t)?.insecure {
            return Err(ImageError::Registry(format!(
                "refusing the token realm `{realm}`: not HTTPS"
            )));
        }
        self.host(t)?.check_url(&url)?;
        let scope = format!("repository:{}:{}", t.endpoint.repository, actions);
        let mount_scope = t
            .mount_from
            .as_ref()
            .map(|from| format!("repository:{from}:pull"));
        let credentials = self.credentials_blocking(t).await?;
        let mut resp = None;
        if let Some(refresh) = credentials
            .as_ref()
            .and_then(|c| c.identity_token.as_deref())
        {
            // OAuth2: the refresh token for a bearer token, POSTed (never
            // in a URL); a realm that does not support it gets the GET
            let scopes = std::iter::once(scope.as_str())
                .chain(mount_scope.as_deref())
                .collect::<Vec<_>>()
                .join(" ");
            let form = [
                ("grant_type", "refresh_token"),
                ("client_id", "velarx"),
                ("service", service.unwrap_or("")),
                ("scope", scopes.as_str()),
                ("refresh_token", refresh),
            ];
            let host = self.host(t)?;
            let client = host.client()?;
            let r = backoff::send(wait, || client.post(url.clone()).form(&form)).await?;
            if !matches!(
                r.status(),
                StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
            ) {
                resp = Some(r);
            }
        }
        let resp = match resp {
            Some(r) => r,
            None => {
                let mut url = url;
                {
                    let mut q = url.query_pairs_mut();
                    if let Some(service) = service {
                        q.append_pair("service", service);
                    }
                    q.append_pair("scope", &scope);
                    if let Some(m) = &mount_scope {
                        q.append_pair("scope", m);
                    }
                }
                let host = self.host(t)?;
                let client = host.client()?;
                backoff::send(wait, || {
                    let req = client.get(url.clone());
                    match credentials.as_ref().filter(|c| c.has_basic()) {
                        Some(c) => req.basic_auth(&c.username, Some(&c.password)),
                        None => req,
                    }
                })
                .await?
            }
        };
        if !resp.status().is_success() {
            let status = resp.status();
            let body = read_limited(resp, 4096).await.unwrap_or_default();
            debug!(
                "token endpoint {realm} answered {status}: {}",
                brief(&String::from_utf8_lossy(&body))
            );
            return Err(answered(
                status,
                format!("Failed to get a token from {}: {status}", url_origin(realm)),
            ));
        }
        #[derive(Deserialize)]
        struct TokenResponse {
            token: Option<String>,
            access_token: Option<String>,
            expires_in: Option<u64>,
        }
        let body = read_limited(resp, 1024 * 1024).await?;
        let parsed: TokenResponse = serde_json::from_slice(&body)?;
        let value = parsed
            .token
            .filter(|t| !t.is_empty())
            .or(parsed.access_token.filter(|t| !t.is_empty()))
            .ok_or_else(|| ImageError::Registry("No token in response".into()))?;
        Ok(CachedToken {
            value,
            // Renew a little before the expiry.
            expires: Instant::now() + token_lifetime(parsed.expires_in) - Duration::from_secs(10),
        })
    }

    /// Send a request to the registry and follow the redirects by hand.
    /// `url` is absolute.  `headers` must not contain `Authorization`.  What
    /// is sent where, and when to stop, is decided by [`send_core`] from
    /// what each answer was.
    async fn send_url(&self, t: &Target, request: SendUrl<'_>) -> ImageResult<Response> {
        let SendUrl {
            method,
            url,
            headers,
            body,
            actions,
            cache_key,
            wait,
        } = request;
        let mut start = reqwest::Url::parse(url)
            .map_err(|e| ImageError::Registry(format!("invalid URL `{url}`: {e}")))?;
        // The registry's own place: only a request to it gets the
        // credentials, and any other place is checked as a redirect is
        // (the URL of an upload session is the registry's word too).
        let host = self.host(t)?;
        let home = reqwest::Url::parse(&host.base_url().await?)
            .map_err(|e| ImageError::Registry(format!("invalid registry URL: {e}")))?;
        // The location an https registry behind a proxy that does not
        // pass the scheme gives is its own address over http: it is the
        // registry, and is asked over https.
        if home.scheme() == "https" && start.scheme() == "http" {
            let mut secure = start.clone();
            if secure.set_scheme("https").is_ok() && same_origin(&home, &secure) {
                start = secure;
            }
        }
        let (first, mut problem) = judge(&host, &home, &start, &start).await;
        let (mut state, mut action) = send_core::begin(&send_core::Begin {
            home_https: home.scheme() == "https",
            start: first,
            method: core_method(&method),
            body: body.as_ref().is_some_and(|b| !b.is_empty()),
            cacheable: cache_key.is_some(),
        });
        let (mut current, mut probe, mut auth, mut last) = (start.clone(), false, None, None);
        loop {
            let event = match action {
                Action::Pass { refresh } => {
                    // A registry that is not known to ask for a token is
                    // asked for the thing itself first: its 401 says what
                    // it wants, which the `GET /v2/` would cost a round
                    // trip to learn.
                    probe = !refresh && self.probes(t, actions).await;
                    auth = if probe {
                        None
                    } else {
                        self.authorization(t, actions, refresh, wait).await?
                    };
                    current = start.clone();
                    Event::Authed {
                        probe,
                        held: auth.is_some(),
                    }
                }
                Action::Send(send) => {
                    let (verb, has_body, authorized, remember) = match send {
                        Request::Home { auth, method, body } => (method, body, auth, false),
                        Request::Away {
                            method,
                            body,
                            remember,
                        } => (method, body, false, remember),
                    };
                    let verb = match verb {
                        send_core::Method::Get => Method::GET,
                        send_core::Method::Head => Method::HEAD,
                        send_core::Method::Other => method.clone(),
                    };
                    // The target is remembered when the registry sent us to
                    // another place (the CDN of a blob).
                    if let (true, Some(key)) = (remember, cache_key) {
                        self.redirects.put(key, current.as_str());
                    }
                    // A connection the server closed while it was idle is
                    // found out by the request that uses it: a request that
                    // reads is sent again on another.
                    let mut again = 0;
                    let client = host.client()?;
                    let sent_body = body.as_ref().filter(|_| has_body);
                    // (a body that is more than nothing is not sent again
                    // for a 429: an upload has its own tries)
                    let waits = wait && sent_body.is_none_or(|b| b.is_empty());
                    let resp = loop {
                        let make = || {
                            let mut req = client
                                .request(verb.clone(), current.clone())
                                .headers(headers.clone());
                            if let (true, Some(a)) = (authorized, &auth) {
                                req = req.header(AUTHORIZATION, a.clone());
                            }
                            if let Some(b) = sent_body {
                                req = req.body(b.clone());
                            }
                            req
                        };
                        match backoff::send(waits, make).await {
                            Ok(r) => break r,
                            Err(e)
                                if again < 2
                                    && (verb == Method::GET || verb == Method::HEAD)
                                    && connection_lost(&e) =>
                            {
                                again += 1;
                                debug!("{}: {e}: trying again", current);
                            }
                            Err(e) => return Err(e.into()),
                        }
                    };
                    let status = resp.status();
                    let hinted = authorized
                        && matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
                        && self.drop_hint(
                            &t.endpoint.host,
                            &format!("the registry answered {}", status.as_u16()),
                        );
                    if authorized && !hinted {
                        self.hint_served(&t.endpoint.host);
                    }
                    let home_probe = probe && matches!(send, Request::Home { .. });
                    if home_probe && (status.is_success() || status.is_redirection()) {
                        // served without a token: the registry asks for none
                        // (the next requests do not look up credentials
                        // again; a 401 later asks `/v2/` for the challenge)
                        self.challenges
                            .locked()
                            .entry(t.endpoint.host.clone())
                            .or_insert(Challenge::None);
                    }
                    let answer = if hinted {
                        Answer::Hinted
                    } else if status == StatusCode::UNAUTHORIZED {
                        Answer::Unauthorized {
                            challenge: home_probe && self.learn(t, &resp).await,
                        }
                    } else if matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND) {
                        Answer::Missing
                    } else if status.is_redirection() && status != StatusCode::NOT_MODIFIED {
                        match location(&resp, &current) {
                            Ok(next) => {
                                let (to, refusal) = judge(&host, &home, &start, &next).await;
                                problem = refusal;
                                current = next;
                                Answer::Redirect {
                                    keeps: matches!(
                                        status,
                                        StatusCode::TEMPORARY_REDIRECT
                                            | StatusCode::PERMANENT_REDIRECT
                                    ),
                                    next: to,
                                }
                            }
                            Err(e) => {
                                problem = Some(e);
                                Answer::Unusable
                            }
                        }
                    } else {
                        Answer::Served
                    };
                    last = Some(resp);
                    Event::Got(answer)
                }
                Action::AskV2 => {
                    // Not every registry answers a request without a token
                    // with a 401: ask `/v2/`; the challenge it gives (kept
                    // for the host, so no request probes again) is used for
                    // one more try.  When `/v2/` does not say, the answer
                    // stands.
                    let learned = self.challenge(t, true, wait).await;
                    debug!(
                        "{}: refused without a token, /v2/: {learned:?}",
                        t.endpoint.host
                    );
                    Event::V2(learned.is_ok())
                }
                Action::Done => return Ok(last.expect("a request is answered before it is done")),
                Action::Refuse(why) => {
                    return Err(match why {
                        Why::TooMany => {
                            ImageError::Registry(format!("too many redirects for `{url}`"))
                        }
                        Why::Downgrade if last.is_none() => ImageError::Registry(format!(
                            "the https registry gave an http:// location `{url}`; refused. \
                             Fix the registry: distribution `http.relativeurls: true`, or \
                             have the proxy pass `X-Forwarded-Proto: https`."
                        )),
                        Why::Downgrade => ImageError::Registry(format!(
                            "refusing to go from https to `{current}`"
                        )),
                        Why::Body => ImageError::Registry(format!(
                            "refusing to send the request body to `{}`",
                            current.origin().ascii_serialization()
                        )),
                        Why::Location | Why::Policy => {
                            problem.expect("the answer that is refused says why")
                        }
                        // the loop tells the events in the order it asks them
                        Why::OutOfTurn => ImageError::Registry(
                            "internal error: the send loop got an event out of turn".into(),
                        ),
                    });
                }
            };
            (state, action) = send_core::step(&state, &event);
        }
    }

    /// The challenge a registry gave to a request without a token, kept
    /// for it; false when it gave none that is understood.
    async fn learn(&self, t: &Target, resp: &Response) -> bool {
        let Ok(c) = Challenge::first(challenge_lines(resp.headers())) else {
            return false;
        };
        self.challenges
            .locked()
            .insert(t.endpoint.host.clone(), c.clone());
        self.learned(t, &c).await;
        true
    }

    fn api_url(base: &str, t: &Target, path: &str) -> String {
        with_ns(format!("{}/v2/{}/{}", base, t.endpoint.repository, path), t)
    }

    /// GET a blob (the whole of it, or the bytes of `range`, a value for the
    /// `Range` header) from the first endpoint that has it.  The response is
    /// returned whatever its status is once the redirects are followed (the
    /// one of the last endpoint if none succeeded); the caller checks it.
    pub async fn get_blob(
        &self,
        t: &Target,
        digest: &Digest,
        range: Option<&str>,
    ) -> ImageResult<Response> {
        let mut last = Err(ImageError::Registry("no endpoint".into()));
        let ends = t.chain().count();
        let live = self.alive(t);
        let alive = live.len();
        for (at, (i, endpoint)) in live.into_iter().chain(self.skipped(t)).enumerate() {
            // (a mirror that was left alone counts only when it has the
            // answer: it does not replace what the others said)
            let left = at >= alive;
            match self
                .get_blob_from(endpoint, digest, range, i + 1 == ends)
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    self.reachable(endpoint);
                    // where the others sent it led nowhere
                    for other in t
                        .chain()
                        .enumerate()
                        .filter_map(|(j, e)| (j != i).then_some(e))
                    {
                        self.redirects.drop_key(&other.blob_key(digest));
                    }
                    return Ok(resp);
                }
                other => {
                    debug!(
                        "{} did not give {digest}: {}",
                        endpoint.endpoint.host,
                        match &other {
                            Ok(r) => r.status().to_string(),
                            Err(e) => e.to_string(),
                        }
                    );
                    if other.is_ok() {
                        self.reachable(endpoint);
                    }
                    if let Err(e) = &other {
                        if port_asked(e).is_some() {
                            ASKING.store(i, std::sync::atomic::Ordering::Relaxed);
                            return other;
                        }
                        if i + 1 < ends {
                            self.note_down(endpoint, e);
                        }
                    }
                    if !left {
                        last = other;
                    }
                }
            }
        }
        last
    }

    /// The answer of `tags/list` for the repository of T: every page of the
    /// tags (the `Link` to the next one, a `tags/list` of the same
    /// repository only, at most `TAG_PAGES` pages) as the JSON
    /// `{"name", "tags"}`, at most MAX_MANIFEST_SIZE bytes of pages.  Only
    /// the first endpoint of T is asked: the caller gives it the registry
    /// itself, not a mirror.
    pub async fn list_tags_raw(&self, t: &Target) -> ImageResult<Bytes> {
        let base = self.host(t)?.base_url().await?;
        let first = Self::api_url(&base, t, "tags/list");
        let list = format!("/v2/{}/tags/list", t.endpoint.repository);
        let mut url = first;
        let mut tags: Vec<serde_json::Value> = Vec::new();
        let mut name = serde_json::Value::Null;
        let mut left = MAX_MANIFEST_SIZE;
        let mut pages = 0;
        loop {
            let resp = self
                .send_url(
                    t,
                    SendUrl::new(Method::GET, &url, &HeaderMap::new(), "pull"),
                )
                .await?;
            if !resp.status().is_success() {
                return Err(answered(
                    resp.status(),
                    format!(
                        "listing the tags of {}: {}",
                        t.endpoint.repository,
                        resp.status()
                    ),
                ));
            }
            let next = next_page_of(resp.headers(), &list)?;
            let body = read_limited_by(resp, left, self.resolver.speed()).await?;
            pages += 1;
            let Some(next) = next else {
                // one page: as the registry sent it
                if pages == 1 {
                    return Ok(body);
                }
                let page: serde_json::Value = serde_json::from_slice(&body)?;
                tags.extend(page["tags"].as_array().into_iter().flatten().cloned());
                break;
            };
            left = left.saturating_sub(body.len() as u64);
            let page: serde_json::Value = serde_json::from_slice(&body)?;
            if name.is_null() {
                name = page["name"].clone();
            }
            tags.extend(page["tags"].as_array().into_iter().flatten().cloned());
            if pages >= TAG_PAGES {
                return Err(ImageError::Registry(format!(
                    "listing the tags of {}: more than {TAG_PAGES} pages",
                    t.endpoint.repository
                )));
            }
            url = with_ns(format!("{base}{next}"), t);
        }
        Ok(Bytes::from(serde_json::to_vec(
            &serde_json::json!({ "name": name, "tags": tags }),
        )?))
    }

    /// The referrers of the manifest `digest` of the repository of T, of the
    /// `artifact_type` asked (a registry may ignore it): the `manifests` of
    /// every page (the `Link` to the next one, a page of the same listing
    /// only, at most `REFERRERS_PAGES` pages and `max_descriptors`
    /// descriptors) as an OCI index, from the first endpoint of T (the
    /// mirrors, then the registry) that lists some.  None when none does:
    /// each answered 404, 405, 501, a refusal of the credentials, a first page
    /// that is not an OCI index, or a listing with no referrer (a mirror that
    /// has not copied them).  An endpoint that failed, or whose listing does
    /// not fit a frame, is an error only when no other answered "none".
    pub async fn referrers(
        &self,
        t: &Target,
        digest: &Digest,
        artifact_type: &str,
        max_descriptors: usize,
    ) -> ImageResult<Option<Bytes>> {
        let mut unserved = false;
        let mut failure = None;
        let ends = t.chain().count();
        let live = self.alive(t);
        let alive = live.len();
        for (at, (i, endpoint)) in live.into_iter().chain(self.skipped(t)).enumerate() {
            // (a mirror that was left alone counts only when it has the
            // answer: it does not replace what the others said)
            let left = at >= alive;
            match self
                .referrers_from(
                    endpoint,
                    digest,
                    artifact_type,
                    max_descriptors,
                    i + 1 == ends,
                )
                .await
            {
                Ok(Some(index)) => {
                    self.reachable(endpoint);
                    return Ok(Some(index));
                }
                Ok(None) => {
                    self.reachable(endpoint);
                    debug!(
                        "{} does not serve the referrers of {digest}",
                        printable(&endpoint.endpoint.host)
                    );
                    unserved |= !left;
                }
                Err(e) => {
                    debug!(
                        "{} did not list the referrers of {digest}: {}",
                        printable(&endpoint.endpoint.host),
                        printable(&e.to_string())
                    );
                    if port_asked(&e).is_some() {
                        ASKING.store(i, std::sync::atomic::Ordering::Relaxed);
                        return Err(e);
                    }
                    if i + 1 < ends {
                        self.note_down(endpoint, &e);
                    }
                    if !left {
                        failure.get_or_insert(e);
                    }
                }
            }
        }
        match failure {
            Some(e) if !unserved => Err(e),
            _ => Ok(None),
        }
    }

    async fn referrers_from(
        &self,
        t: &Target,
        digest: &Digest,
        artifact_type: &str,
        max_descriptors: usize,
        last: bool,
    ) -> ImageResult<Option<Bytes>> {
        let base = self.host(t)?.base_url().await?;
        let list = format!("/v2/{}/referrers/{digest}", t.endpoint.repository);
        let mut url = with_ns(
            format!(
                "{base}{list}?artifactType={}",
                utf8_percent_encode(artifact_type, QUERY_VALUE)
            ),
            t,
        );
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static(REFERRERS_INDEX));
        let mut manifests: Vec<serde_json::Value> = Vec::new();
        let mut left = MAX_MANIFEST_SIZE - REFERRERS_WRAPPER;
        // (the listing has more than what is read of it)
        let mut cut = false;
        for page in 1..=REFERRERS_PAGES {
            let resp = self
                .send_url(
                    t,
                    SendUrl {
                        wait: last,
                        ..SendUrl::new(Method::GET, &url, &headers, "pull")
                    },
                )
                .await;
            let resp = match resp {
                Ok(resp) => resp,
                Err(e) if page == 1 && e.is_refusal() => return Ok(None),
                Err(e) => return Err(e),
            };
            let status = resp.status();
            let is_index = resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| {
                    v.split(';')
                        .next()
                        .is_some_and(|m| m.trim() == REFERRERS_INDEX)
                });
            let unserved = matches!(
                status,
                StatusCode::NOT_FOUND
                    | StatusCode::METHOD_NOT_ALLOWED
                    | StatusCode::NOT_IMPLEMENTED
                    | StatusCode::UNAUTHORIZED
                    | StatusCode::FORBIDDEN
            );
            if page == 1 && (unserved || (status.is_success() && !is_index)) {
                return Ok(None);
            }
            if !status.is_success() || !is_index {
                return Err(answered(
                    status,
                    format!("listing the referrers of {digest}: page {page}: {status}"),
                ));
            }
            let next = next_page_of(resp.headers(), &list)?;
            let body = read_limited_by(resp, left, self.resolver.speed()).await?;
            left = left.saturating_sub(body.len() as u64);
            let listed = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(
                    |mut v| match v.get_mut("manifests").map(serde_json::Value::take) {
                        Some(serde_json::Value::Array(found)) => Some(found),
                        _ => None,
                    },
                );
            let Some(mut found) = listed else {
                // (a first page that is no index: the registry answers that
                // path with something else)
                if page == 1 {
                    return Ok(None);
                }
                return Err(ImageError::Registry(format!(
                    "listing the referrers of {digest}: page {page} is not an index with manifests"
                )));
            };
            manifests.append(&mut found);
            cut |= manifests.len() > max_descriptors;
            manifests.truncate(max_descriptors);
            match next {
                Some(next) if manifests.len() < max_descriptors && page < REFERRERS_PAGES => {
                    url = with_ns(format!("{base}{next}"), t)
                }
                Some(_) => {
                    cut = true;
                    break;
                }
                None => break,
            }
        }
        if cut {
            debug!(
                "The listing of the referrers of {digest} is longer than what is read of it ({max_descriptors} descriptors, {REFERRERS_PAGES} pages): the rest is left out"
            );
        }
        // (a pull-through mirror that serves the endpoint has not copied the
        // referrers of what it did not serve: what is not listed here may be
        // at the next endpoint, or in the tag schema)
        if manifests.is_empty() {
            return Ok(None);
        }
        let index = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": REFERRERS_INDEX,
            "manifests": manifests,
        }))?;
        // (the index is sent on in one frame of at most MAX_MANIFEST_SIZE
        // bytes; the pages were bounded so that it fits, and a listing that
        // does not is not cut, which would drop signatures unseen: this
        // endpoint failed)
        if index.len() as u64 > MAX_MANIFEST_SIZE {
            return Err(ImageError::Registry(format!(
                "listing the referrers of {digest}: the index is larger than {MAX_MANIFEST_SIZE} bytes"
            )));
        }
        Ok(Some(Bytes::from(index)))
    }

    /// What the registry of T answers to a search of NEEDLE: its v1 search
    /// (Docker's index for docker.io), else its catalog; the body (at most
    /// LIMIT bytes) and whether it is the v1 one.
    pub async fn search_raw(
        &self,
        t: &Target,
        needle: &str,
        n: usize,
        docker: bool,
        limit: u64,
    ) -> ImageResult<(bool, Bytes)> {
        let host = self.host(t)?;
        let http = host.client()?;
        let base = if docker {
            "https://index.docker.io".to_string()
        } else {
            host.base_url().await?
        };
        let v1 = http
            .get(format!("{base}/v1/search"))
            .query(&[("q", needle), ("n", &n.to_string())])
            .send()
            .await;
        if let Ok(resp) = v1 {
            if resp.status().is_success() {
                let body = read_limited_by(resp, limit, self.resolver.speed()).await?;
                if serde_json::from_slice::<serde_json::Value>(&body).is_ok() {
                    return Ok((true, body));
                }
            }
        }
        // the catalog's pages (its `Link` to the next one), LIMIT bytes in all
        let mut url = format!("{base}/v2/_catalog");
        let mut repositories: Vec<serde_json::Value> = Vec::new();
        let mut left = limit;
        for _ in 0..CATALOG_PAGES {
            // (with the credentials of the registry, as its other requests:
            // a registry may list its repositories to the users it knows only)
            let resp = self
                .send_url(
                    t,
                    SendUrl::new(Method::GET, &url, &HeaderMap::new(), "pull"),
                )
                .await?;
            if !resp.status().is_success() {
                return Err(answered(
                    resp.status(),
                    format!(
                        "the registry has no search and its catalog answered {}",
                        resp.status()
                    ),
                ));
            }
            let next = next_page_of(resp.headers(), "/v2/_catalog")?;
            let body = read_limited_by(resp, left, self.resolver.speed()).await?;
            left = left.saturating_sub(body.len() as u64);
            let page: serde_json::Value = serde_json::from_slice(&body)?;
            repositories.extend(
                page["repositories"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .cloned(),
            );
            match next {
                Some(path) => url = format!("{base}{path}"),
                None => break,
            }
        }
        let body = serde_json::to_vec(&serde_json::json!({ "repositories": repositories }))?;
        Ok((false, Bytes::from(body)))
    }

    /// GET the blob of a foreign layer from the first of `urls` (the `urls`
    /// of its descriptor, one a line) that serves it, as containers/image
    /// does: `http` and `https` only, without credentials.  None when there
    /// is no such URL: the registry is then asked, as for any blob.
    pub async fn get_external(&self, t: &Target, urls: &str) -> ImageResult<Option<Response>> {
        let mut failures = String::new();
        for url in urls.lines() {
            let Ok(parsed) = reqwest::Url::parse(url) else {
                continue;
            };
            if !matches!(parsed.scheme(), "http" | "https") {
                continue;
            }
            let client = self.host(t)?.foreign_client()?;
            let failure = match client.get(parsed).send().await {
                Ok(resp) if resp.status() == StatusCode::OK => return Ok(Some(resp)),
                Ok(resp) => resp.status().to_string(),
                Err(e) => e.to_string(),
            };
            // (writing to a String does not fail)
            let _ = write!(failures, "; {url}: {failure}");
        }
        if failures.is_empty() {
            return Ok(None);
        }
        Err(ImageError::Registry(format!(
            "failed fetching external blob from all urls{failures}"
        )))
    }

    async fn get_blob_from(
        &self,
        t: &Target,
        digest: &Digest,
        range: Option<&str>,
        last: bool,
    ) -> ImageResult<Response> {
        let mut headers = HeaderMap::new();
        if let Some(range) = range {
            headers.insert(
                reqwest::header::RANGE,
                HeaderValue::from_str(range).map_err(|e| ImageError::Registry(e.to_string()))?,
            );
        }
        let key = t.blob_key(digest);
        let cached = match self.redirects.get(&key) {
            Some(c) => match reqwest::Url::parse(&c) {
                Ok(url) if self.may_redirect_to(t, &url) => Some(c),
                _ => {
                    self.redirects.drop_key(&key);
                    None
                }
            },
            None => None,
        };
        if let Some(cached) = cached {
            let host = self.host(t)?;
            let client = host.client()?;
            match backoff::send(last, || client.get(&cached).headers(headers.clone())).await {
                Ok(resp)
                    if !matches!(
                        resp.status(),
                        StatusCode::UNAUTHORIZED
                            | StatusCode::FORBIDDEN
                            | StatusCode::NOT_FOUND
                            | StatusCode::GONE
                    ) && !resp.status().is_server_error()
                        && !resp.status().is_redirection() =>
                {
                    return Ok(resp);
                }
                Ok(resp) => {
                    debug!("cached redirect of {} answered {}", digest, resp.status());
                    self.redirects.drop_key(&key);
                }
                Err(e) => {
                    debug!("cached redirect of {} failed: {}", digest, e);
                    self.redirects.drop_key(&key);
                }
            }
        }
        let base = self.host(t)?.base_url().await?;
        let url = Self::api_url(&base, t, &format!("blobs/{digest}"));
        self.send_url(
            t,
            SendUrl {
                cache_key: Some(&key),
                wait: last,
                ..SendUrl::new(Method::GET, &url, &headers, "pull")
            },
        )
        .await
    }

    /// The manifest of `image_ref` and its digest.  An index or manifest
    /// list is resolved to the manifest of the platform of the host.  A
    /// digest reference is checked against the bytes received; the digest
    /// returned is always the one computed here.
    pub async fn get_manifest(
        &self,
        image_ref: &ImageReference,
    ) -> ImageResult<(OciManifest, Digest)> {
        let (manifest, digest, _) = self.get_manifest_raw(image_ref, None).await?;
        Ok((manifest, digest))
    }

    /// Like `get_manifest`, with the bytes of the manifest, which `digest`
    /// is the digest of.
    pub async fn get_manifest_raw(
        &self,
        image_ref: &ImageReference,
        platform: Option<&Platform>,
    ) -> ImageResult<(OciManifest, Digest, Bytes)> {
        let t = self.target(image_ref)?;
        resolve_manifest(image_ref, platform, |reference| {
            let t = t.clone();
            async move { self.fetch_manifest(&t, &reference).await }
        })
        .await
    }

    /// A manifest from the first endpoint that has it, with the digest of
    /// its bytes ([`checked_manifest`]).
    pub async fn fetch_manifest(
        &self,
        t: &Target,
        reference: &str,
    ) -> ImageResult<(Bytes, Digest)> {
        self.fetch_manifest_or_missing(t, reference).await?
    }

    /// The manifest `reference`, or Err(Ok(the error of a 404)): the same
    /// request as `fetch_manifest`.
    pub async fn fetch_manifest_or_missing(
        &self,
        t: &Target,
        reference: &str,
    ) -> ImageResult<Result<(Bytes, Digest), ImageError>> {
        let mut last = Err(ImageError::Registry("no endpoint".into()));
        let ends = t.chain().count();
        let live = self.alive(t);
        let alive = live.len();
        for (at, (i, endpoint)) in live.into_iter().chain(self.skipped(t)).enumerate() {
            // (a mirror that was left alone counts only when it has the
            // answer: it does not replace what the others said)
            let left = at >= alive;
            // the tag of the image is not what a mirror for digests is asked
            // by; another tag (the cosign tag of a signature, the tag of the
            // referrers) is not the image's, the mirror would answer it with
            // the image, and is not asked
            let asked = match &endpoint.endpoint.by_digest {
                Some(d) if manifest_reference(reference)?.is_none() => {
                    if endpoint.endpoint.tag.as_deref() != Some(reference) {
                        debug!(
                            "{} serves digests only: not asked for the tag {}",
                            endpoint.endpoint.host,
                            printable(reference)
                        );
                        continue;
                    }
                    d.to_string()
                }
                _ => reference.to_string(),
            };
            match self
                .fetch_manifest_from(endpoint, &asked, i + 1 == ends)
                .await
            {
                Ok(Ok(found)) => {
                    self.reachable(endpoint);
                    return Ok(Ok(found));
                }
                Ok(Err(e)) => {
                    self.reachable(endpoint);
                    debug!("{} does not have {reference}: {e}", endpoint.endpoint.host);
                    if !left {
                        last = Ok(Err(e));
                    }
                }
                Err(e) => {
                    debug!("{} did not give {reference}: {e}", endpoint.endpoint.host);
                    if port_asked(&e).is_some() {
                        ASKING.store(i, std::sync::atomic::Ordering::Relaxed);
                        return Err(e);
                    }
                    if i + 1 < ends {
                        self.note_down(endpoint, &e);
                    }
                    if !left {
                        last = Err(e);
                    }
                }
            }
        }
        last
    }

    async fn fetch_manifest_from(
        &self,
        t: &Target,
        reference: &str,
        last: bool,
    ) -> ImageResult<Result<(Bytes, Digest), ImageError>> {
        manifest_reference(reference)?;
        let base = self.host(t)?.base_url().await?;
        let url = Self::api_url(&base, t, &format!("manifests/{reference}"));
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static(MANIFEST_ACCEPT));
        let resp = self
            .send_url(
                t,
                SendUrl {
                    wait: last,
                    ..SendUrl::new(Method::GET, &url, &headers, "pull")
                },
            )
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = read_limited(resp, 4096).await.unwrap_or_default();
            let e = answered(
                status,
                format!("Failed to get manifest: {} - {}", status, body_text(&text)),
            );
            // a manifest that is not there is the caller's to judge
            if status == reqwest::StatusCode::NOT_FOUND {
                if let Some(d) =
                    manifest_reference(reference)?.filter(|d| d.alg() != Algorithm::Sha256)
                {
                    return Ok(Err(ImageError::Registry(format!(
                        "{e}: {} may not address manifests by {}; name the tag as well (NAME:TAG@{d})",
                        t.endpoint.host,
                        d.alg()
                    ))));
                }
                return Ok(Err(e));
            }
            return Err(e);
        }
        let body = read_limited_by(resp, MAX_MANIFEST_SIZE, self.resolver.speed()).await?;
        let manifest = checked_manifest(reference, body)?;
        Ok(Ok((manifest.bytes().clone(), manifest.digest())))
    }

    /// Check if a blob exists in the repository of `t`.
    pub async fn blob_exists(&self, t: &Target, digest: &Digest) -> ImageResult<bool> {
        let base = self.host(t)?.base_url().await?;
        let url = Self::api_url(&base, t, &format!("blobs/{digest}"));
        let resp = self
            .send_url(
                t,
                SendUrl::new(Method::HEAD, &url, &HeaderMap::new(), "pull,push"),
            )
            .await?;
        match resp.status() {
            s if s.is_success() => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            s => Err(answered(s, format!("Failed to check blob {digest}: {s}"))),
        }
    }

    /// Start an upload.  With `mount` (a digest and the repository of the
    /// registry that has it) the registry may link the blob instead, which
    /// ends the upload.
    pub async fn start_upload(
        &self,
        t: &Target,
        mount: Option<(&Digest, &str)>,
    ) -> ImageResult<UploadStart> {
        let base = self.host(t)?.base_url().await?;
        let mut url = Self::api_url(&base, t, "blobs/uploads/");
        if let Some((digest, from)) = mount {
            url = format!(
                "{url}?mount={}&from={}",
                utf8_percent_encode(&digest.to_string(), QUERY_VALUE),
                utf8_percent_encode(from, QUERY_VALUE)
            );
        }
        let resp = self
            .send_url(
                t,
                SendUrl {
                    body: Some(Bytes::new()),
                    ..SendUrl::new(Method::POST, &url, &HeaderMap::new(), "pull,push")
                },
            )
            .await?;
        match resp.status() {
            StatusCode::CREATED if mount.is_some() => Ok(UploadStart::Mounted),
            s if s.is_success() => Ok(UploadStart::Session(upload_location(&resp)?)),
            s => Err(answered(
                s,
                format!(
                    "Failed to initiate blob upload: {s} - {}",
                    body_text(&read_limited(resp, 4096).await.unwrap_or_default())
                ),
            )),
        }
    }

    /// Append `data`, which starts at `offset` of the blob, to an upload;
    /// returns the location for the next request.  A piece that fails for
    /// a reason that may pass (the connection, a 5xx, a 408, a 429) is
    /// sent again from what the registry says it has; a registry that
    /// refuses `Content-Range` gets the pieces without it.
    pub async fn upload_chunk(
        &self,
        t: &Target,
        session: &reqwest::Url,
        offset: u64,
        data: Bytes,
    ) -> ImageResult<reqwest::Url> {
        let (mut session, mut offset, mut data) = (session.clone(), offset, data);
        let mut failures = 0;
        loop {
            let ranged = !self
                .host(t)?
                .no_content_range
                .load(std::sync::atomic::Ordering::Relaxed);
            match self
                .patch(t, &session, ranged.then_some(offset), data.clone())
                .await
            {
                Ok(Patched::Done(next)) => return Ok(next),
                // (the first piece: nothing to lose by sending it again)
                Ok(Patched::RangeRefused) if ranged && offset == 0 => {
                    debug!(
                        "{} refuses Content-Range: uploads without it",
                        t.endpoint.host
                    );
                    self.host(t)?
                        .no_content_range
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                }
                Ok(Patched::Failed(e)) if failures < UPLOAD_RETRIES => {
                    failures += 1;
                    tracing::warn!("An upload piece failed ({e}), sending it again");
                    tokio::time::sleep(upload_backoff(failures)).await;
                    // where the registry is: what it has of this piece
                    // is not sent again
                    let (have, next) = self.upload_status(t, &session).await.map_err(|s| {
                        ImageError::Registry(format!("{e}; the upload cannot go on: {s}"))
                    })?;
                    let end = offset + data.len() as u64;
                    if have >= end {
                        return Ok(next);
                    }
                    if have < offset {
                        return Err(ImageError::Registry(format!(
                            "{e}; the registry has {have} bytes of the upload, {offset} were sent"
                        )));
                    }
                    data = data.slice((have - offset) as usize..);
                    offset = have;
                    session = next;
                }
                Ok(Patched::Failed(e)) | Err(e) => return Err(e),
                Ok(Patched::RangeRefused) => {
                    return Err(ImageError::Registry(
                        "the registry refused the range of an upload piece".into(),
                    ))
                }
            }
        }
    }

    /// One PATCH of an upload.
    async fn patch(
        &self,
        t: &Target,
        session: &reqwest::Url,
        offset: Option<u64>,
        data: Bytes,
    ) -> ImageResult<Patched> {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        if let Some(offset) = offset {
            let end = offset + (data.len() as u64).max(1) - 1;
            if let Ok(v) = HeaderValue::from_str(&format!("{offset}-{end}")) {
                headers.insert(CONTENT_RANGE, v);
            }
        }
        let resp = match self
            .send_url(
                t,
                SendUrl {
                    body: Some(data),
                    wait: false,
                    ..SendUrl::new(Method::PATCH, session.as_str(), &headers, "pull,push")
                },
            )
            .await
        {
            Ok(r) => r,
            // (the connection: worth another try)
            Err(e @ ImageError::Http(_)) => return Ok(Patched::Failed(e)),
            Err(e) => return Err(e),
        };
        let status = resp.status();
        if status.is_success() {
            return Ok(Patched::Done(upload_location(&resp)?));
        }
        let text = read_limited(resp, 4096).await.unwrap_or_default();
        let e = answered(
            status,
            format!("Failed to upload a chunk: {status} - {}", body_text(&text)),
        );
        Ok(match status {
            StatusCode::RANGE_NOT_SATISFIABLE | StatusCode::BAD_REQUEST if offset.is_some() => {
                Patched::RangeRefused
            }
            s if s.is_server_error()
                || s == StatusCode::REQUEST_TIMEOUT
                || s == StatusCode::TOO_MANY_REQUESTS =>
            {
                Patched::Failed(e)
            }
            _ => return Err(e),
        })
    }

    /// What the registry has of an upload (`GET` of its location, the end
    /// of its `Range`), and where it goes on.
    pub async fn upload_status(
        &self,
        t: &Target,
        session: &reqwest::Url,
    ) -> Result<(u64, reqwest::Url), String> {
        let resp = self
            .send_url(
                t,
                SendUrl::new(
                    Method::GET,
                    session.as_str(),
                    &HeaderMap::new(),
                    "pull,push",
                ),
            )
            .await
            .map_err(|e| e.to_string())?;
        if resp.status() != StatusCode::NO_CONTENT && !resp.status().is_success() {
            return Err(format!("the status of the upload is {}", resp.status()));
        }
        let range = resp
            .headers()
            .get(RANGE)
            .and_then(|v| v.to_str().ok())
            .ok_or("the registry does not say what it has (no Range)")?;
        let have = parse_upload_range(range).ok_or(format!("invalid Range {range:?}"))?;
        let next = upload_location(&resp).unwrap_or_else(|_| session.clone());
        Ok((have, next))
    }

    /// End an upload with the last bytes (maybe none), which start at
    /// `offset`, and the digest the registry has to check.  The last
    /// bytes are a piece like the others; the PUT that closes the upload
    /// has no body, which every registry reads the same way.  The PUT is
    /// tried again as the pieces are.
    pub async fn finish_upload(
        &self,
        t: &Target,
        session: &reqwest::Url,
        offset: u64,
        digest: &Digest,
        last: Bytes,
    ) -> ImageResult<()> {
        let mut session = match last.is_empty() {
            true => session.clone(),
            false => self.upload_chunk(t, session, offset, last).await?,
        };
        let mut failures = 0;
        loop {
            match self.put_upload(t, &session, digest).await {
                Ok(None) => return Ok(()),
                Ok(Some(e)) if failures < UPLOAD_RETRIES => {
                    failures += 1;
                    tracing::warn!("The end of an upload failed ({e}), trying again");
                    tokio::time::sleep(upload_backoff(failures)).await;
                    // it may have been taken before the answer was lost
                    if self.blob_exists(t, digest).await? {
                        return Ok(());
                    }
                    session = self
                        .upload_status(t, &session)
                        .await
                        .map_err(|s| {
                            ImageError::Registry(format!("{e}; the upload cannot go on: {s}"))
                        })?
                        .1;
                }
                Ok(Some(e)) => return Err(e),
                Err(e) => return Err(e),
            }
        }
    }

    /// The PUT that ends an upload: `Some` with a failure that may pass.
    async fn put_upload(
        &self,
        t: &Target,
        session: &reqwest::Url,
        digest: &Digest,
    ) -> ImageResult<Option<ImageError>> {
        let mut url = session.clone();
        url.query_pairs_mut()
            .append_pair("digest", &digest.to_string());
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        // (a request with no body has no length otherwise)
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        let resp = match self
            .send_url(
                t,
                SendUrl {
                    wait: false,
                    ..SendUrl::new(Method::PUT, url.as_str(), &headers, "pull,push")
                },
            )
            .await
        {
            Ok(r) => r,
            Err(e @ ImageError::Http(_)) => return Ok(Some(e)),
            Err(e) => return Err(e),
        };
        let status = resp.status();
        if status.is_success() {
            return Ok(None);
        }
        let text = read_limited(resp, 4096).await.unwrap_or_default();
        let e = answered(
            status,
            format!(
                "Failed to upload blob {digest}: {status} - {}",
                body_text(&text)
            ),
        );
        if status.is_server_error()
            || status == StatusCode::REQUEST_TIMEOUT
            || status == StatusCode::TOO_MANY_REQUESTS
        {
            Ok(Some(e))
        } else {
            Err(e)
        }
    }

    /// Push the bytes of a manifest as `reference` (a tag or its digest);
    /// returns the digest of the bytes in `alg`, and the digest the registry
    /// says is the subject of the manifest (its `OCI-Subject` header: it
    /// indexes the manifest as a referrer of it).
    pub async fn push_manifest_bytes(
        &self,
        t: &Target,
        reference: &str,
        media_type: &str,
        body: Bytes,
        alg: Algorithm,
    ) -> ImageResult<(Digest, Option<Digest>)> {
        let base = self.host(t)?.base_url().await?;
        let url = Self::api_url(&base, t, &format!("manifests/{reference}"));
        let digest = Digest::of(alg, &body);
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_str(media_type)
                .map_err(|_| ImageError::Manifest(format!("invalid media type `{media_type}`")))?,
        );
        let resp = self
            .send_url(
                t,
                SendUrl {
                    body: Some(body.clone()),
                    ..SendUrl::new(Method::PUT, &url, &headers, "pull,push")
                },
            )
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = read_limited(resp, 4096).await.unwrap_or_default();
            // (a registry that checks a manifest against its own sha256 only
            // refuses a PUT by another digest, and a list of such images can
            // not be pushed to it: said, not rewritten to sha256)
            let hint = match reference.parse::<Digest>() {
                Ok(d) if d.alg() != Algorithm::Sha256 && status.is_client_error() => format!(
                    " (the registry may not take a manifest by its {} digest: push the image by its tag; a manifest list of {} images needs a registry that does)",
                    d.alg(),
                    d.alg()
                ),
                _ => String::new(),
            };
            return Err(answered(
                status,
                format!(
                    "Failed to push manifest: {status} - {}{hint}",
                    body_text(&text)
                ),
            ));
        }
        if let Some(returned) = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
        {
            let same = match returned.parse::<Digest>() {
                Ok(returned) if returned.alg() == digest.alg() => returned == digest,
                Ok(returned) => returned.verify(&body),
                Err(_) => false,
            };
            if !same {
                return Err(ImageError::DigestMismatch {
                    expected: digest.to_string(),
                    actual: returned.to_string(),
                });
            }
        }
        // (a value that is not a digest says nothing)
        let subject = resp
            .headers()
            .get("oci-subject")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<Digest>().ok());
        info!(
            "Successfully pushed manifest to {}:{}",
            t.endpoint.repository, reference
        );
        Ok((digest, subject))
    }
}

/// What starting an upload led to.
#[derive(Debug)]
pub enum UploadStart {
    /// The registry linked the blob from another repository.
    Mounted,
    /// The URL to send the data to.
    Session(reqwest::Url),
}

/// How many times a piece of an upload is sent again.
const UPLOAD_RETRIES: u32 = 3;

fn upload_backoff(failures: u32) -> Duration {
    Duration::from_millis(200u64 << failures.min(5))
}

/// What a PATCH did.
enum Patched {
    Done(reqwest::Url),
    /// The registry refused the `Content-Range`
    RangeRefused,
    /// A failure that may pass
    Failed(ImageError),
}

/// The bytes a registry has of an upload, from its `Range: 0-END`
/// (inclusive; `0-0` with nothing yet, as distribution says it).
fn parse_upload_range(range: &str) -> Option<u64> {
    let (start, end) = range.trim().split_once('-')?;
    if start.trim() != "0" {
        return None;
    }
    let end: i64 = end.trim().parse().ok()?;
    Some(if end <= 0 { 0 } else { end as u64 + 1 })
}

/// The next URL of an upload, read against the URL that answered: a host
/// that is not the registry does not choose a path of the registry.
fn upload_location(resp: &Response) -> ImageResult<reqwest::Url> {
    let location = resp
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ImageError::Registry("No location header in upload response".into()))?;
    resp.url()
        .join(location)
        .map_err(|e| ImageError::Registry(format!("invalid upload location: {e}")))
}

/// How long a pull worker keeps an `Authorization` the daemon gave it:
/// tokens are valid for 60 s at least, a refused one is asked again.
const BROKERED_LIFETIME: Duration = Duration::from_secs(30);

/// What the token of a pull of `t` for `actions` is kept under.
fn token_key(t: &Target, actions: &str) -> String {
    format!(
        "{}|{}|{}|{}",
        t.endpoint.host,
        t.endpoint.repository,
        actions,
        t.mount_from.as_deref().unwrap_or("")
    )
}

/// A whole `Authorization` value (`Bearer ...`, `Basic ...`), sensitive.
fn bearer_or_raw(value: &str) -> ImageResult<HeaderValue> {
    HeaderValue::from_str(value)
        .map(|mut v| {
            v.set_sensitive(true);
            v
        })
        .map_err(|_| ImageError::Registry("invalid authorization".into()))
}

fn bearer_header(token: &str) -> ImageResult<HeaderValue> {
    let mut v = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| ImageError::Registry("the token has invalid characters".into()))?;
    v.set_sensitive(true);
    Ok(v)
}

/// Where a redirect of `resp` goes, read against the URL `from` that was
/// asked.
fn location(resp: &Response, from: &reqwest::Url) -> ImageResult<reqwest::Url> {
    let location = resp
        .headers()
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ImageError::Registry(format!("redirect without a location for `{from}`")))?;
    let next = from
        .join(location)
        .map_err(|e| ImageError::Registry(format!("invalid redirect to `{location}`: {e}")))?;
    if next.scheme() != "https" && next.scheme() != "http" {
        return Err(ImageError::Registry(format!(
            "invalid redirect to `{next}`"
        )));
    }
    Ok(next)
}

/// What [`send_core`] needs to know of `url`, and why the address policy
/// refuses it when it does.
async fn judge(
    host: &HostTransport,
    home: &reqwest::Url,
    start: &reqwest::Url,
    url: &reqwest::Url,
) -> (send_core::Target, Option<ImageError>) {
    let is_home = same_origin(home, url);
    let refusal = if is_home {
        None
    } else {
        host.check_url(url).err()
    };
    let target = send_core::Target {
        home: is_home,
        start: same_origin(start, url),
        https: url.scheme() == "https",
        allowed: refusal.is_none(),
    };
    (target, refusal)
}

fn core_method(method: &Method) -> send_core::Method {
    if *method == Method::GET {
        send_core::Method::Get
    } else if *method == Method::HEAD {
        send_core::Method::Head
    } else {
        send_core::Method::Other
    }
}

fn same_origin(a: &reqwest::Url, b: &reqwest::Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

#[cfg(test)]
fn sha256_of(data: &[u8]) -> Digest {
    Digest::of(Algorithm::Sha256, data)
}

/// The most pages of a registry's catalog a search reads.
const CATALOG_PAGES: usize = 100;

/// The most pages of the tags of a repository a listing reads.
const TAG_PAGES: usize = 1000;

/// The most pages of the referrers of a manifest a listing reads.
const REFERRERS_PAGES: usize = 32;

/// What the index handed on has more than the pages it is made of (its
/// fields).
const REFERRERS_WRAPPER: u64 = 1024;

/// What a listing of referrers is: an OCI index.
const REFERRERS_INDEX: &str = "application/vnd.oci.image.index.v1+json";

/// The path of the next page from a `Link` header: a path of `list` with a
/// query, of the same registry.  A link with a scheme and a host gives only
/// its path and query: the next page is asked of the registry, never of the
/// host a link names.  `None` when no link of the header is a next page.  A
/// link that is the next page and names none that can be asked (another
/// list, no query, a `#` or a space in it) is an error: the listing would
/// be cut short without a word.
fn next_page(link: &str, list: &str) -> ImageResult<Option<String>> {
    match http_core::next_page(link.as_bytes(), list.as_bytes()) {
        http_core::Next::End => Ok(None),
        http_core::Next::Page(start, end) => Ok(Some(link[start..end].to_string())),
        http_core::Next::Unusable => Err(ImageError::Registry(format!(
            "the registry's Link header names a next page that is not a path of {list}"
        ))),
    }
}

/// The next page of `list` from the `Link` header of an answer: `None` for
/// an answer with no `Link`; a header that is not text is refused as a link
/// that cannot be used (see `next_page`).
fn next_page_of(headers: &HeaderMap, list: &str) -> ImageResult<Option<String>> {
    match headers.get(reqwest::header::LINK) {
        None => Ok(None),
        Some(link) => match link.to_str() {
            Ok(link) => next_page(link, list),
            Err(_) => Err(ImageError::Registry(format!(
                "the registry's Link header is not text: no next page of {list} can be read from it"
            ))),
        },
    }
}

/// `url` with `ns=` of the `namespace-proxy` of the endpoint of `t`, unless
/// it has one (the `Link` of a page may keep it).
fn with_ns(url: String, t: &Target) -> String {
    let Some(ns) = &t.endpoint.ns else {
        return url;
    };
    let query = url.split_once('?').map_or("", |(_, q)| q);
    if query.split('&').any(|p| p.starts_with("ns=")) {
        return url;
    }
    let sep = if url.contains('?') { '&' } else { '?' };
    format!("{url}{sep}ns={}", utf8_percent_encode(ns, QUERY_VALUE))
}

/// The error for a registry that answered STATUS to a request: the registry
/// refused the credentials (401) or what they allow (403), does not have it
/// (404), or failed.
pub fn answered(status: StatusCode, message: String) -> ImageError {
    match http_core::answer_of(status.as_u16()) {
        http_core::Answer::Unauthorized => ImageError::Unauthorized(message),
        http_core::Answer::Forbidden => ImageError::Forbidden(message),
        http_core::Answer::NotFound => ImageError::RegistryNotFound(message),
        http_core::Answer::Failed => ImageError::Registry(message),
    }
}

pub async fn read_limited(resp: Response, limit: u64) -> ImageResult<Bytes> {
    read_limited_by(resp, limit, crate::speed::Speed::default()).await
}

/// [`read_limited`] of a body that must come at least as fast as `speed`.
pub async fn read_limited_by(
    resp: Response,
    limit: u64,
    speed: crate::speed::Speed,
) -> ImageResult<Bytes> {
    if let Some(len) = resp.content_length() {
        if len > limit {
            return Err(ImageError::Registry(format!(
                "response of {len} bytes exceeds the limit of {limit}"
            )));
        }
    }
    let mut out = Vec::new();
    let mut body = crate::body::Body::new(resp, speed);
    while let Some(chunk) = body.chunk().await? {
        if http_core::would_exceed(out.len() as u64, chunk.len() as u64, limit) {
            return Err(ImageError::Registry(format!(
                "response exceeds the limit of {limit} bytes"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(out))
}

#[cfg(test)]
pub(crate) mod hint_tests;
#[cfg(test)]
mod pin_tests;

/// Whether a request failed because the connection it used was closed (by
/// the server, or while it was idle) before the answer: nothing was done
/// that sending it again would repeat.
fn connection_lost(e: &reqwest::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(s) = source {
        if s.downcast_ref::<hyper::Error>()
            .is_some_and(hyper::Error::is_incomplete_message)
        {
            return true;
        }
        if s.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            )
        }) {
            return true;
        }
        source = s.source();
    }
    false
}

/// What Go says of a connection that failed, from the chain of the error of
/// the client: `dial tcp HOST:PORT: connect: connection refused`,
/// `dial tcp: lookup HOST: no such host`, else the chain.
fn go_cause(host: &str, e: &(dyn std::error::Error + 'static)) -> String {
    let mut chain = Vec::new();
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(s) = source {
        if let Some(io) = s.downcast_ref::<std::io::Error>() {
            if io.kind() == std::io::ErrorKind::ConnectionRefused {
                // (Go names the address it dialed; the host is named here: a
                // worker resolves no name itself)
                return format!("dial tcp {host}: connect: connection refused");
            }
            // (the io error holds the error of the resolver, which its own
            // source skips)
            if let Some(lookup) = io
                .get_ref()
                .and_then(|i| i.downcast_ref::<crate::netpolicy::LookupError>())
            {
                return format!("dial tcp: lookup {}: no such host", lookup.name);
            }
        }
        chain.push(s.to_string());
        source = s.source();
    }
    chain.join(": ")
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_huge_token_lifetime_does_not_overflow_the_clock() {
        use super::{Duration, Instant};
        for expires_in in [u64::MAX, u64::MAX / 2, 1 << 40] {
            let lifetime = super::token_lifetime(Some(expires_in));
            assert!(Instant::now().checked_add(lifetime).is_some());
        }
        assert_eq!(super::token_lifetime(None), Duration::from_secs(60));
        assert_eq!(super::token_lifetime(Some(1)), Duration::from_secs(30));
        assert_eq!(super::token_lifetime(Some(300)), Duration::from_secs(300));
    }

    #[test]
    fn a_query_value_escapes_all_but_the_unreserved_characters() {
        let enc = |s: &str| super::utf8_percent_encode(s, super::QUERY_VALUE).to_string();
        assert_eq!(enc("AZaz09-_.~"), "AZaz09-_.~");
        assert_eq!(enc(" /:@+?&=%#"), "%20%2F%3A%40%2B%3F%26%3D%25%23");
        assert_eq!(enc("sha256:ab"), "sha256%3Aab");
        assert_eq!(enc("library/alpine"), "library%2Falpine");
        assert_eq!(enc("é"), "%C3%A9");
    }

    #[test]
    fn answers_are_typed_by_status() {
        let kind = |s| answered(s, "x".into());
        assert!(matches!(
            kind(StatusCode::UNAUTHORIZED),
            ImageError::Unauthorized(_)
        ));
        assert!(matches!(
            kind(StatusCode::FORBIDDEN),
            ImageError::Forbidden(_)
        ));
        assert!(matches!(
            kind(StatusCode::NOT_FOUND),
            ImageError::RegistryNotFound(_)
        ));
        assert!(matches!(
            kind(StatusCode::BAD_GATEWAY),
            ImageError::Registry(_)
        ));
    }

    use super::*;
    use crate::hints::Hint;
    use crate::platform::{cpu_variant, oci_arch};
    use crate::target::*;

    /// Only a 401 or a 403 is a refusal of the credentials.
    #[test]
    fn test_a_registry_that_refuses_the_credentials_is_told_by_its_status() {
        for (status, refused) in [
            (StatusCode::UNAUTHORIZED, true),
            (StatusCode::FORBIDDEN, true),
            (StatusCode::NOT_FOUND, false),
            (StatusCode::BAD_GATEWAY, false),
        ] {
            let e = answered(status, "no".into());
            assert_eq!(e.is_refusal(), refused, "{status}");
        }
    }

    #[test]
    fn test_the_next_page_of_a_catalog_is_one_of_the_same_registry() {
        let catalog = |link: &str| next_page(link, "/v2/_catalog");
        assert_eq!(
            catalog(r#"</v2/_catalog?last=e2e%2Fx&n=100>; rel="next""#)
                .unwrap()
                .as_deref(),
            Some("/v2/_catalog?last=e2e%2Fx&n=100")
        );
        // (a link with a host gives its path: the registry is asked)
        assert_eq!(
            catalog(r#"<https://elsewhere/v2/_catalog?last=a>; rel="next""#)
                .unwrap()
                .as_deref(),
            Some("/v2/_catalog?last=a")
        );
        // (no next page: the end of the catalog)
        for end in [r#"</v2/_catalog?last=a>; rel="prev""#, ""] {
            assert_eq!(catalog(end).unwrap(), None, "{end}");
        }
        // (a next page that cannot be asked is an error, not an end)
        for other in [
            r#"<https://elsewhere/v2/x/tags/list?last=a>; rel="next""#,
            r#"</v2/x/tags/list?last=a>; rel="next""#,
            r#"</v2/_catalog?last=a#x>; rel="next""#,
            r#"</v2/_catalog?last=a b>; rel="next""#,
        ] {
            let err = catalog(other).unwrap_err();
            assert!(err.to_string().contains("next page"), "{other}: {err}");
        }
    }

    #[tokio::test]
    async fn test_docker_schema_2_manifests_are_resolved_and_the_others_refused() {
        let r = ImageReference::parse("example.com/a:latest").unwrap();
        let schema2 = br#"{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":1},"layers":[]}"#;
        let schema1 = br#"{"schemaVersion":1,"name":"a","tag":"latest","fsLayers":[]}"#;
        let foreign = br#"{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","config":{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":1},"layers":[{"mediaType":"application/vnd.docker.image.rootfs.foreign.diff.tar.gzip","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":1}]}"#;
        for body in [&schema1[..], &foreign[..]] {
            let fetch = |_: String| async move {
                Ok::<_, ImageError>((Bytes::from(body.to_vec()), sha256_of(body)))
            };
            let err = resolve_manifest(&r, None, fetch).await.unwrap_err();
            assert!(matches!(err, ImageError::DockerFormat(_)), "{err}");
            assert!(
                err.to_string()
                    .contains("only OCI and Docker schema 2 images"),
                "{err}"
            );
        }
        // the bytes and the digest are the registry's, as served
        let fetch = |_: String| async move {
            Ok::<_, ImageError>((Bytes::from(schema2.to_vec()), sha256_of(schema2)))
        };
        let (manifest, digest, body) = resolve_manifest(&r, None, fetch).await.unwrap();
        assert_eq!(&body[..], &schema2[..]);
        assert_eq!(digest, sha256_of(schema2));
        assert_eq!(
            manifest.media_type.as_deref(),
            Some("application/vnd.docker.distribution.manifest.v2+json")
        );
        // an index whose instance is a Docker manifest
        let docker = schema2.to_vec();
        let named = sha256_of(&docker);
        let index = format!(
            r#"{{"manifests":[{{"digest":"{named}","platform":{{"os":"linux","architecture":"{}"}}}}]}}"#,
            host_arch()
        );
        let fetch = |reference: String| {
            let body = if reference == "latest" {
                index.clone().into_bytes()
            } else {
                docker.clone()
            };
            async move {
                let d = sha256_of(&body);
                Ok::<_, ImageError>((Bytes::from(body), d))
            }
        };
        let (_, digest, body) = resolve_manifest(&r, None, fetch).await.unwrap();
        assert_eq!(digest, named);
        assert_eq!(body, docker);
        assert!(MANIFEST_ACCEPT.contains("manifest.list.v2+json"));
        // a list with a schema 1 instance: for another platform it is left
        // alone, for this one it is refused by name
        let v1 = "application/vnd.docker.distribution.manifest.v1+json";
        let v2 = "application/vnd.docker.distribution.manifest.v2+json";
        let other = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
        for (theirs, ours, ok) in [(v1, v2, true), (v2, v1, false)] {
            let list = format!(
                r#"{{"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json","manifests":[
                    {{"mediaType":"{theirs}","digest":"{other}","platform":{{"os":"linux","architecture":"s390x-not-this"}}}},
                    {{"mediaType":"{ours}","digest":"{named}","platform":{{"os":"linux","architecture":"{}"}}}}]}}"#,
                host_arch()
            );
            let fetch = |reference: String| {
                let body = if reference == "latest" {
                    list.clone().into_bytes()
                } else {
                    docker.clone()
                };
                async move {
                    let d = sha256_of(&body);
                    Ok::<_, ImageError>((Bytes::from(body), d))
                }
            };
            match resolve_manifest(&r, None, fetch).await {
                Ok((_, digest, _)) => assert!(ok && digest == named),
                Err(e) => {
                    assert!(!ok, "{e}");
                    assert!(matches!(e, ImageError::DockerFormat(_)), "{e}");
                    assert!(e.to_string().contains(v1), "{e}");
                }
            }
        }
    }

    /// A document is an index or an image manifest, never both: one with
    /// the list of an index and the configuration or layers of a manifest,
    /// or whose media type says the other, is refused, and so is an index
    /// below two others.
    #[tokio::test]
    async fn test_a_document_that_is_index_and_manifest_is_refused() {
        let r = ImageReference::parse("example.com/a:latest").unwrap();
        let index_type = "application/vnd.oci.image.index.v1+json";
        let manifest_type = "application/vnd.oci.image.manifest.v1+json";
        let config = r#""config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":1},"layers":[]"#;
        let manifest = format!(r#"{{"schemaVersion":2,"mediaType":"{manifest_type}",{config}}}"#);
        let index_of = |body: &str, extra: &str| {
            format!(
                r#"{{"schemaVersion":2{extra},"manifests":[{{"digest":"{}","platform":{{"os":"linux","architecture":"{}"}}}}]}}"#,
                sha256_of(body.as_bytes()),
                host_arch()
            )
        };
        // the chain the tag names, the first document first
        let chain = |docs: Vec<String>| {
            move |reference: String| {
                let body = match reference.as_str() {
                    "latest" => docs[0].clone(),
                    d => docs
                        .iter()
                        .find(|b| sha256_of(b.as_bytes()).to_string() == d)
                        .unwrap()
                        .clone(),
                };
                async move {
                    let d = sha256_of(body.as_bytes());
                    Ok::<_, ImageError>((Bytes::from(body), d))
                }
            }
        };
        let one = index_of(&manifest, "");
        let two = index_of(&one, "");
        let three = index_of(&two, "");
        let (_, digest, _) = resolve_manifest(
            &r,
            None,
            chain(vec![two.clone(), one.clone(), manifest.clone()]),
        )
        .await
        .unwrap();
        assert_eq!(digest, sha256_of(manifest.as_bytes()));
        // (a fetch that says the digest the index names of other bytes)
        let named = sha256_of(manifest.as_bytes());
        let (top, other) = (one.clone(), format!("{manifest} "));
        let lying = |reference: String| {
            let body = match reference.as_str() {
                "latest" => top.clone(),
                _ => other.clone(),
            };
            async move { Ok::<_, ImageError>((Bytes::from(body), named)) }
        };
        assert!(matches!(
            resolve_manifest(&r, None, lying).await,
            Err(ImageError::DigestMismatch { .. })
        ));
        // (a tag takes the digest of the bytes, not the one the fetch reports)
        let report_other = |_: String| {
            let body = manifest.clone();
            async move { Ok::<_, ImageError>((Bytes::from(body), sha256_of(b"other"))) }
        };
        let (_, digest, _) = resolve_manifest(&r, None, report_other).await.unwrap();
        assert_eq!(digest, sha256_of(manifest.as_bytes()));
        let both = index_of(&manifest, &format!(",{config}"));
        let typed_manifest = index_of(&manifest, &format!(r#","mediaType":"{manifest_type}""#));
        let typed_index = format!(r#"{{"schemaVersion":2,"mediaType":"{index_type}",{config}}}"#);
        for docs in [
            vec![both, manifest.clone()],
            vec![typed_manifest, manifest.clone()],
            vec![typed_index.clone()],
            vec![index_of(&typed_index, ""), typed_index],
            vec![three, two, one, manifest.clone()],
        ] {
            match resolve_manifest(&r, None, chain(docs)).await {
                Err(ImageError::Manifest(_)) => {}
                other => panic!("taken: {:?}", other.map(|(_, d, _)| d)),
            }
        }
    }

    /// The instance an index names, from a store that has a manifest of
    /// that digest: it saves the request, and only a manifest that is the
    /// one of the digest is taken.
    #[tokio::test]
    async fn test_the_instance_of_an_index_comes_from_the_store_only_if_it_is_the_one_named() {
        let manifest = br#"{"schemaVersion":2,"config":{"mediaType":"x","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":1},"layers":[]}"#.to_vec();
        let another = br#"{"schemaVersion":2,"config":{"mediaType":"x","digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","size":1},"layers":[]}"#.to_vec();
        let named = sha256_of(&manifest);
        let index = format!(
            r#"{{"manifests":[{{"digest":"{named}","platform":{{"os":"linux","architecture":"{}"}}}}]}}"#,
            host_arch()
        );
        let asked = std::sync::Mutex::new(Vec::<String>::new());
        let fetch = |reference: String| {
            asked.lock().unwrap().push(reference.clone());
            let body = if reference == "latest" {
                index.clone().into_bytes()
            } else {
                manifest.clone()
            };
            async move {
                let d = sha256_of(&body);
                Ok::<_, ImageError>((Bytes::from(body), d))
            }
        };
        let r = ImageReference::parse("example.com/a:latest").unwrap();
        // the store has it: the index is asked for, the instance is not
        let has = |_: &Digest| -> futures::future::BoxFuture<'_, Option<Bytes>> {
            Box::pin(async { Some(Bytes::from(manifest.clone())) })
        };
        let (got, _) = resolve_manifest_chain(&r, None, Some(&has), &fetch)
            .await
            .unwrap();
        assert_eq!((got.digest(), &got.bytes()[..]), (named, &manifest[..]));
        assert_eq!(*asked.lock().unwrap(), ["latest"]);
        // what the store has under that digest is another manifest, or no
        // manifest at all, or too much: the registry is asked
        let oversize = vec![b' '; MAX_MANIFEST_SIZE as usize + 1];
        for wrong in [
            Some(another.clone()),
            Some(b"{}".to_vec()),
            Some(oversize),
            None,
        ] {
            asked.lock().unwrap().clear();
            let has = |_: &Digest| -> futures::future::BoxFuture<'_, Option<Bytes>> {
                let wrong = wrong.clone().map(Bytes::from);
                Box::pin(async move { wrong })
            };
            let (got, _) = resolve_manifest_chain(&r, None, Some(&has), &fetch)
                .await
                .unwrap();
            assert_eq!((got.digest(), &got.bytes()[..]), (named, &manifest[..]));
            assert_eq!(
                *asked.lock().unwrap(),
                ["latest".to_string(), named.to_string()]
            );
        }
        // the manifest the reference itself names is the registry's to
        // give, whatever the store has
        asked.lock().unwrap().clear();
        let by_digest = ImageReference::parse(&format!("example.com/a@{named}")).unwrap();
        let has = |_: &Digest| -> futures::future::BoxFuture<'_, Option<Bytes>> {
            Box::pin(async { Some(Bytes::from(manifest.clone())) })
        };
        resolve_manifest_chain(&by_digest, None, Some(&has), &fetch)
            .await
            .unwrap();
        assert_eq!(*asked.lock().unwrap(), [named.to_string()]);
    }

    #[tokio::test]
    async fn test_the_instance_of_an_index_is_checked() {
        let manifest = br#"{"schemaVersion":2,"config":{"mediaType":"x","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":1},"layers":[]}"#.to_vec();
        let named = sha256_of(b"the manifest the index names");
        let index = |digest: &str| {
            format!(
                r#"{{"manifests":[{{"digest":"{digest}","platform":{{"os":"linux","architecture":"{}"}}}}]}}"#,
                host_arch()
            )
        };
        let r = ImageReference::parse("example.com/a:latest").unwrap();
        // a worker that answers another manifest than the one asked for
        let lying = |reference: String| {
            let (manifest, idx) = (manifest.clone(), index(&named.to_string()));
            async move {
                let body = if reference == "latest" {
                    idx.into_bytes()
                } else {
                    manifest
                };
                let d = sha256_of(&body);
                Ok::<_, ImageError>((Bytes::from(body), d))
            }
        };
        assert!(matches!(
            resolve_manifest(&r, None, lying).await,
            Err(ImageError::DigestMismatch { .. })
        ));
        let honest_digest = sha256_of(&manifest);
        let honest = |reference: String| {
            let (manifest, idx) = (manifest.clone(), index(&honest_digest.to_string()));
            async move {
                let body = if reference == "latest" {
                    idx.into_bytes()
                } else {
                    manifest
                };
                let d = sha256_of(&body);
                Ok::<_, ImageError>((Bytes::from(body), d))
            }
        };
        assert!(resolve_manifest(&r, None, honest).await.is_ok());
        let bad = |reference: String| {
            let idx = index("../../blobs/x");
            async move {
                assert_eq!(reference, "latest");
                let d = sha256_of(idx.as_bytes());
                Ok::<_, ImageError>((Bytes::from(idx), d))
            }
        };
        assert!(resolve_manifest(&r, None, bad).await.is_err());
    }

    #[test]
    fn test_platforms() {
        let p = Platform::parse("linux/arm64/v8").unwrap();
        assert_eq!(
            (p.os.as_str(), p.arch.as_str(), p.variant.as_deref()),
            ("linux", "arm64", Some("v8"))
        );
        assert_eq!(
            Platform::parse("aarch64").unwrap().to_string(),
            "linux/arm64"
        );
        assert_eq!(Platform::parse("windows/amd64").unwrap().os, "windows");
        for bad in ["", "a/b/c/d", "linux/", "/amd64", "linux/arm/"] {
            assert!(Platform::parse(bad).is_err(), "{bad}");
        }
        let index: Vec<serde_json::Value> = serde_json::from_str(
            r#"[
              {"digest":"sha256:a","platform":{"os":"linux","architecture":"amd64"}},
              {"digest":"sha256:b","platform":{"os":"linux","architecture":"arm","variant":"v6"}},
              {"digest":"sha256:c","platform":{"os":"linux","architecture":"arm","variant":"v7"}},
              {"digest":"sha256:d","platform":{"os":"unknown","architecture":"unknown"}}
            ]"#,
        )
        .unwrap();
        let pick = |s: &str| select_platform(&index, &Platform::parse(s).unwrap());
        assert_eq!(pick("linux/amd64").as_deref(), Some("sha256:a"));
        assert_eq!(pick("x86_64").as_deref(), Some("sha256:a"));
        assert_eq!(pick("linux/arm/v7").as_deref(), Some("sha256:c"));
        assert_eq!(pick("linux/arm").as_deref(), Some("sha256:c"));
        assert_eq!(pick("linux/arm/v6").as_deref(), Some("sha256:b"));
        assert_eq!(pick("linux/arm64"), None);
        assert_eq!(pick("freebsd/amd64"), None);
    }

    #[test]
    fn test_parse_bearer_challenge() {
        let c = Challenge::parse(
            r#"Bearer realm="https://auth.example.com/token",service="registry.example.com",scope="repository:a/b:pull,push""#,
        )
        .unwrap();
        assert_eq!(
            c,
            Challenge::Bearer {
                realm: "https://auth.example.com/token".into(),
                service: Some("registry.example.com".into())
            }
        );
    }

    #[test]
    fn test_parse_basic_and_unknown_challenge() {
        assert_eq!(
            Challenge::parse("Basic realm=\"x\"").unwrap(),
            Challenge::Basic
        );
        assert!(Challenge::parse("Negotiate").is_err());
        assert!(Challenge::parse("Bearer service=\"x\"").is_err());
    }

    #[test]
    fn test_auth_params_with_escapes() {
        let c = Challenge::parse(r#"Bearer scope="1,2", realm="x\"y", service=z , a=b"#).unwrap();
        assert_eq!(
            c,
            Challenge::Bearer {
                realm: "x\"y".into(),
                service: Some("z".into())
            }
        );
    }

    #[test]
    fn test_select_platform() {
        let idx: Vec<serde_json::Value> = serde_json::from_str(&format!(
            r#"[{{"digest":"sha256:a","platform":{{"os":"linux","architecture":"s390x-nope"}}}},
                {{"digest":"sha256:b","platform":{{"os":"windows","architecture":"{0}"}}}},
                {{"digest":"sha256:c","platform":{{"os":"linux","architecture":"{0}"}}}}]"#,
            host_arch()
        ))
        .unwrap();
        assert_eq!(
            select_platform(&idx, &Platform::host()).as_deref(),
            Some("sha256:c")
        );
        assert_eq!(select_platform(&idx[..2], &Platform::host()), None);
    }

    /// Of equal instances the first one annotated as zstd; the platform
    /// goes first, and an attestation is never chosen.
    #[test]
    fn the_zstd_instance_of_an_index_is_chosen() {
        let inst = |d: &str, arch: &str, variant: &str, note: &str| {
            let variant = if variant.is_empty() {
                String::new()
            } else {
                format!(r#","variant":"{variant}""#)
            };
            format!(
                r#"{{"digest":"sha256:{d}","platform":{{"os":"linux","architecture":"{arch}"{variant}}},"annotations":{{{note}}}}}"#
            )
        };
        let zstd = r#""io.github.containers.compression.zstd":"true""#;
        let no = r#""io.github.containers.compression.zstd":"false""#;
        let idx = |list: &[String]| format!("[{}]", list.join(","));
        // gzip first, then zstd
        let i = idx(&[inst("a", "amd64", "", ""), inst("b", "amd64", "", zstd)]);
        assert_eq!(select(&i, "linux/amd64").as_deref(), Some("sha256:b"));
        // other values do not count
        let i = idx(&[inst("a", "amd64", "", no), inst("b", "amd64", "", "")]);
        assert_eq!(select(&i, "linux/amd64").as_deref(), Some("sha256:a"));
        // the platform goes first
        let i = idx(&[
            inst("a", "arm", "v7", ""),
            inst("b", "arm", "v6", zstd),
            inst("c", "arm", "v6", zstd),
        ]);
        assert_eq!(select(&i, "linux/arm/v7").as_deref(), Some("sha256:a"));
        // two annotated: the first
        let i = idx(&[
            inst("a", "amd64", "", ""),
            inst("b", "amd64", "", zstd),
            inst("c", "amd64", "", zstd),
        ]);
        assert_eq!(select(&i, "linux/amd64").as_deref(), Some("sha256:b"));
        // an annotated attestation is no image
        let att = format!(
            r#"{{"digest":"sha256:z","platform":{{"os":"unknown","architecture":"unknown"}},"annotations":{{{zstd}}}}}"#
        );
        let i = idx(&[att, inst("a", "amd64", "", "")]);
        assert_eq!(select(&i, "linux/amd64").as_deref(), Some("sha256:a"));
    }

    fn select(index: &str, platform: &str) -> Option<String> {
        let index: Vec<serde_json::Value> = serde_json::from_str(index).unwrap();
        select_platform(&index, &Platform::parse(platform).unwrap())
    }

    /// arm64 with and without `v8` are one platform, as for
    /// containers/image.
    #[test]
    fn test_arm64_with_and_without_v8() {
        let bare = r#"[{"digest":"sha256:a","platform":{"os":"linux","architecture":"arm64"}}]"#;
        assert_eq!(select(bare, "linux/arm64/v8").as_deref(), Some("sha256:a"));
        let v8 = r#"[{"digest":"sha256:a","platform":{"os":"linux","architecture":"arm64","variant":"v8"}}]"#;
        assert_eq!(select(v8, "linux/arm64").as_deref(), Some("sha256:a"));
    }

    /// A platform without a variant takes the best arm entry (no variant,
    /// then v8, v7, v6, v5), not the first; a variant asked for takes it
    /// or one below it.
    #[test]
    fn test_arm_takes_the_best_entry() {
        let arm = r#"[
            {"digest":"sha256:a","platform":{"os":"linux","architecture":"arm","variant":"v5"}},
            {"digest":"sha256:b","platform":{"os":"linux","architecture":"arm","variant":"v7"}},
            {"digest":"sha256:c","platform":{"os":"linux","architecture":"arm","variant":"v8"}}]"#;
        assert_eq!(select(arm, "linux/arm").as_deref(), Some("sha256:c"));
        assert_eq!(select(arm, "linux/arm/v7").as_deref(), Some("sha256:b"));
        assert_eq!(select(arm, "linux/arm/v6").as_deref(), Some("sha256:a"));
        assert_eq!(select(arm, "linux/arm/v8").as_deref(), Some("sha256:c"));
    }

    /// An attestation is no image, not even for a request for it.
    #[test]
    fn test_an_attestation_is_not_chosen() {
        let index =
            r#"[{"digest":"sha256:a","platform":{"os":"unknown","architecture":"unknown"}}]"#;
        assert_eq!(select(index, "unknown/unknown"), None);
    }

    /// The variant of the host from /proc/cpuinfo, as containers/image
    /// reads it; the wanted platforms of a host then run from its variant
    /// down, and never to a variant its CPU cannot run.
    #[test]
    fn test_the_arm_variant_of_the_host() {
        let v7 = "processor\t: 0\nmodel name\t: ARMv7 Processor rev 4 (v7l)\nBogoMIPS\t: 108.00\nCPU architecture: 7\nCPU variant\t: 0x0\n";
        let pi_zero = "processor\t: 0\nmodel name\t: ARMv6-compatible processor rev 7 (v6l)\nCPU architecture: 7\n";
        let v6 = "model name\t: ARM1176JZF-S\nCPU architecture: 6\n";
        let v8 =
            "processor\t: 0\nBogoMIPS\t: 50.00\nCPU implementer\t: 0x41\nCPU architecture: 8\n";
        let v5 = "Processor\t: Feroceon 88FR131 rev 1 (v5l)\nCPU architecture: 5TE\n";
        for (text, variant) in [
            (v7, Some("v7")),
            (pi_zero, Some("v6")),
            (v6, Some("v6")),
            (v8, Some("v8")),
            (v5, Some("v5")),
            ("CPU architecture: 7M\n", Some("v7")),
            ("CPU architecture: AArch64\n", Some("v8")),
            ("CPU architecture: 7\n", None),
            ("CPU architecture: 9\nmodel name: x\n", None),
            ("model name: x86\n", None),
            ("", None),
        ] {
            assert_eq!(cpu_variant(text), variant, "{text}");
        }
        // the entries of an index: a host takes its own variant, or the
        // best one below it
        let arm = r#"[
            {"digest":"sha256:a","platform":{"os":"linux","architecture":"arm","variant":"v5"}},
            {"digest":"sha256:b","platform":{"os":"linux","architecture":"arm","variant":"v6"}},
            {"digest":"sha256:c","platform":{"os":"linux","architecture":"arm","variant":"v7"}}]"#;
        assert_eq!(select(arm, "linux/arm/v7").as_deref(), Some("sha256:c"));
        assert_eq!(select(arm, "linux/arm/v6").as_deref(), Some("sha256:b"));
        assert_eq!(select(arm, "linux/arm/v5").as_deref(), Some("sha256:a"));
    }

    /// Rust's `powerpc64` is both endiannesses; the big-endian one is
    /// `ppc64`.
    #[test]
    fn test_powerpc64_has_two_names() {
        assert_eq!(oci_arch("powerpc64", true), "ppc64le");
        assert_eq!(oci_arch("powerpc64", false), "ppc64");
        assert_eq!(oci_arch("x86_64", false), "amd64");
    }

    fn manifest_of_size(size: usize) -> Vec<u8> {
        let mut body = br#"{"schemaVersion":2,"config":{"mediaType":"x","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":1},"layers":[]}"#.to_vec();
        body.resize(size, b' ');
        body
    }

    /// A manifest larger than MAX_MANIFEST_SIZE is refused, whoever fetched
    /// it: the manifest of a tag and the instance of an index alike.
    #[tokio::test]
    async fn test_an_oversized_manifest_is_refused() {
        let r = ImageReference::parse("example.com/a:latest").unwrap();
        let big = manifest_of_size(MAX_MANIFEST_SIZE as usize + 1);
        let alone = |_: String| {
            let body = big.clone();
            async move {
                let d = sha256_of(&body);
                Ok::<_, ImageError>((Bytes::from(body), d))
            }
        };
        assert!(resolve_manifest(&r, None, alone).await.is_err());
        let index = format!(
            r#"{{"manifests":[{{"digest":"{}","platform":{{"os":"linux","architecture":"{}"}}}}]}}"#,
            sha256_of(&big),
            host_arch()
        );
        let nested = |reference: String| {
            let body = if reference == "latest" {
                index.clone().into_bytes()
            } else {
                big.clone()
            };
            async move {
                let d = sha256_of(&body);
                Ok::<_, ImageError>((Bytes::from(body), d))
            }
        };
        assert!(resolve_manifest(&r, None, nested).await.is_err());
        // (one of the bound itself is taken)
        let fits = manifest_of_size(MAX_MANIFEST_SIZE as usize);
        let alone = |_: String| {
            let body = fits.clone();
            async move {
                let d = sha256_of(&body);
                Ok::<_, ImageError>((Bytes::from(body), d))
            }
        };
        assert!(resolve_manifest(&r, None, alone).await.is_ok());
    }

    /// Bytes are hashed before they are read: a body of another digest
    /// than the one that named it is a DigestMismatch whatever it holds
    /// (a Docker schema 1 manifest, say).
    #[tokio::test]
    async fn test_bytes_are_hashed_before_they_are_read() {
        let schema1 = br#"{"schemaVersion":1,"name":"a","tag":"latest","fsLayers":[]}"#.to_vec();
        let named = sha256_of(b"the manifest that was asked for");
        // by a digest reference
        let by_digest = ImageReference::parse(&format!("example.com/a@{named}")).unwrap();
        let answer = schema1.clone();
        let fetch = |_: String| {
            let body = answer.clone();
            async move { Ok::<_, ImageError>((Bytes::from(body.clone()), sha256_of(&body))) }
        };
        let err = resolve_manifest(&by_digest, None, fetch).await.unwrap_err();
        assert!(matches!(err, ImageError::DigestMismatch { .. }), "{err}");
        // by the digest an index names
        let index = format!(
            r#"{{"manifests":[{{"digest":"{named}","platform":{{"os":"linux","architecture":"{}"}}}}]}}"#,
            host_arch()
        );
        let tag = ImageReference::parse("example.com/a:latest").unwrap();
        let fetch = |reference: String| {
            let body = if reference == "latest" {
                index.clone().into_bytes()
            } else {
                schema1.clone()
            };
            async move {
                let d = sha256_of(&body);
                Ok::<_, ImageError>((Bytes::from(body), d))
            }
        };
        let err = resolve_manifest(&tag, None, fetch).await.unwrap_err();
        assert!(matches!(err, ImageError::DigestMismatch { .. }), "{err}");
    }

    #[test]
    fn test_verify_digest() {
        let d = sha256_of(b"abc");
        assert!(verify_digest(&d, b"abc").is_ok());
        assert!(verify_digest(&d, b"abd").is_err());
    }

    use axum::extract::State;
    use axum::http::{header, HeaderMap as AxHeaders, StatusCode as AxStatus};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Hits {
        blob: AtomicUsize,
        cdn: AtomicUsize,
        token: AtomicUsize,
    }

    const BLOB: &[u8] = b"0123456789abcdef";

    /// A plain HTTP registry: a Bearer token is required for the blob,
    /// which is served through a redirect to another path ("the CDN").
    async fn start_registry() -> (String, Arc<Hits>) {
        let hits = Arc::new(Hits::default());
        let app = Router::new()
            .route(
                "/v2/",
                get(|h: AxHeaders| async move {
                    if h.get(header::AUTHORIZATION).is_some() {
                        AxStatus::OK.into_response()
                    } else {
                        let port = h.get(header::HOST).unwrap().to_str().unwrap().to_string();
                        (
                            AxStatus::UNAUTHORIZED,
                            [(
                                header::WWW_AUTHENTICATE,
                                format!("Bearer realm=\"http://{port}/token\",service=\"test\""),
                            )],
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/token",
                get(|State(h): State<Arc<Hits>>| async move {
                    h.token.fetch_add(1, Ordering::SeqCst);
                    r#"{"token":"secret","expires_in":300}"#
                }),
            )
            .route(
                "/v2/r/blobs/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                get(|State(h): State<Arc<Hits>>, hd: AxHeaders| async move {
                    h.blob.fetch_add(1, Ordering::SeqCst);
                    if hd.get(header::AUTHORIZATION).map(|v| v.as_bytes()) != Some(b"Bearer secret")
                    {
                        return AxStatus::UNAUTHORIZED.into_response();
                    }
                    (
                        AxStatus::TEMPORARY_REDIRECT,
                        [(header::LOCATION, "/cdn/blob")],
                    )
                        .into_response()
                }),
            )
            .route(
                "/cdn/blob",
                get(|State(h): State<Arc<Hits>>| async move {
                    h.cdn.fetch_add(1, Ordering::SeqCst);
                    BLOB
                }),
            )
            .with_state(hits.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (addr.to_string(), hits)
    }

    fn client_for(host: &str, insecure: bool, tls_verify: bool) -> RegistryClient {
        let conf = format!("[[registry]]\nlocation = \"{host}\"\ninsecure = {insecure}\n");
        RegistryClient::with_config(
            TransportConfig {
                registries: super::super::config::RegistriesConfig::parse(&conf).unwrap(),
                certs_dirs: vec![],
                tls_verify,
            },
            AuthConfig::default(),
        )
    }

    fn reference(host: &str) -> ImageReference {
        ImageReference::parse(&format!("{host}/r:latest")).unwrap()
    }

    const MANIFEST: &[u8] = br#"{"schemaVersion":2,"config":{"mediaType":"x","digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","size":1},"layers":[]}"#;

    /// A registry that answers every manifest request with `body`, as the
    /// header `Docker-Content-Digest` says if `stated` is some.
    async fn manifest_registry(body: &'static [u8], stated: Option<String>) -> String {
        let app = Router::new().route(
            "/v2/r/manifests/{reference}",
            get(move || {
                let stated = stated.clone();
                async move {
                    let mut headers = AxHeaders::new();
                    if let Some(s) = stated {
                        headers.insert("docker-content-digest", s.parse().unwrap());
                    }
                    (headers, body)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr.to_string()
    }

    /// A registry that serves `MANIFEST` for every reference and notes the
    /// references asked.
    async fn noting_registry() -> (String, Arc<Mutex<Vec<String>>>) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let noted = asked.clone();
        let app = Router::new().route(
            "/v2/r/manifests/{reference}",
            get(move |axum::extract::Path(r): axum::extract::Path<String>| {
                noted.lock().unwrap().push(r);
                async { MANIFEST }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (addr.to_string(), asked)
    }

    /// A mirror for digests only is asked for the tag of the image by the
    /// digest, and not at all for another tag (the cosign tag of a
    /// signature): it would answer that tag with the manifest of the image,
    /// and the registry, which has the signature, would not be asked.
    #[tokio::test]
    async fn test_a_mirror_for_digests_is_not_asked_for_a_tag_that_is_not_the_images() {
        let (registry, registry_asked) = noting_registry().await;
        let (mirror, mirror_asked) = noting_registry().await;
        let conf = format!(
            "[[registry]]\nlocation = \"{registry}\"\ninsecure = true\n\n[[registry.mirror]]\nlocation = \"{mirror}\"\ninsecure = true\npull-from-mirror = \"digest-only\"\n"
        );
        let client = RegistryClient::with_config(
            TransportConfig {
                registries: super::super::config::RegistriesConfig::parse(&conf).unwrap(),
                certs_dirs: vec![],
                tls_verify: true,
            },
            AuthConfig::default(),
        );
        // (the tag stays with a sha512: the mirror is asked by the digest)
        let digest = Digest::of(Algorithm::Sha512, MANIFEST);
        let named = ImageReference::parse(&format!("{registry}/r:latest@{digest}")).unwrap();
        let t = client.target(&named).unwrap();
        assert_eq!(t.chain().count(), 2);
        client.fetch_manifest(&t, "latest").await.unwrap();
        assert_eq!(*mirror_asked.lock().unwrap(), [digest.to_string()]);
        assert!(registry_asked.lock().unwrap().is_empty());
        let sig = format!("sha512-{}.sig", &digest.hex()[..64]);
        client.fetch_manifest(&t, &sig).await.unwrap();
        assert_eq!(
            mirror_asked.lock().unwrap().len(),
            1,
            "the mirror is not asked"
        );
        assert_eq!(*registry_asked.lock().unwrap(), [sig]);
    }

    /// The body of a refusal ends with a line end, and a long one is cut
    /// in the middle of a character: neither is a character of the text.
    #[test]
    fn test_the_body_of_an_answer_is_text_without_its_end() {
        assert_eq!(body_text(b"{\"errors\":[]}\n"), "{\"errors\":[]}");
        assert_eq!(body_text("été".as_bytes()), "été");
        assert_eq!(body_text(&"été".as_bytes()[..3]), "ét");
        // (a byte that is no UTF-8 at all is shown, in the place it is)
        assert_eq!(body_text(b"a\xffb\n"), "a\u{fffd}b");
    }

    #[tokio::test]
    async fn test_an_error_body_is_shown_without_its_line_end() {
        let app = Router::new().route(
            "/v2/r/manifests/{reference}",
            get(|| async {
                (
                    StatusCode::NOT_FOUND,
                    "{\"errors\":[{\"code\":\"MANIFEST_UNKNOWN\"}]}\n",
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = client_for(&host, true, true);
        let t = client.target(&reference(&host)).unwrap();
        let err = client.fetch_manifest(&t, "latest").await.unwrap_err();
        assert!(err.to_string().ends_with('}'), "{err}");
    }

    #[tokio::test]
    async fn test_a_manifest_is_checked_with_the_algorithm_of_its_reference() {
        for alg in Algorithm::ALL {
            let host = manifest_registry(MANIFEST, None).await;
            let client = client_for(&host, true, true);
            let t = client.target(&reference(&host)).unwrap();
            let good = Digest::of(alg, MANIFEST);
            let (body, digest) = client.fetch_manifest(&t, &good.to_string()).await.unwrap();
            assert_eq!((&body[..], digest), (MANIFEST, good));
            // the same bytes under the digest of other bytes of that algorithm
            let wrong = Digest::of(alg, b"other bytes");
            let err = client
                .fetch_manifest(&t, &wrong.to_string())
                .await
                .unwrap_err();
            assert!(
                matches!(&err, ImageError::DigestMismatch { expected, .. } if *expected == wrong.to_string()),
                "{alg}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn test_a_reference_that_is_no_known_digest_is_refused_not_trusted() {
        let host = manifest_registry(MANIFEST, None).await;
        let client = client_for(&host, true, true);
        let t = client.target(&reference(&host)).unwrap();
        for bad in [
            "sha384:0",
            "blake3:00",
            "sha512:abc",
            &format!("sha512:{}", "0".repeat(64)),
        ] {
            let err = client.fetch_manifest(&t, bad).await.unwrap_err();
            assert!(
                err.to_string().contains("invalid manifest reference"),
                "{err}"
            );
        }
    }

    const MANIFEST512: &[u8] = br#"{"schemaVersion":2,"config":{"mediaType":"x","digest":"sha512:00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000","size":1},"layers":[]}"#;

    /// A manifest fetched by a tag is named in the algorithm of the image
    /// (its configuration), whatever the registry states: a sha256 image by
    /// its sha256, a sha512 one by its sha512 (its id has 128 digits).
    #[tokio::test]
    async fn test_a_manifest_fetched_by_tag_is_named_in_the_algorithm_of_the_image() {
        for (body, alg) in [
            (MANIFEST, Algorithm::Sha256),
            (MANIFEST512, Algorithm::Sha512),
        ] {
            for stated in [
                None,
                Some(Digest::of(Algorithm::Sha256, body).to_string()),
                Some(Digest::of(Algorithm::Sha512, body).to_string()),
            ] {
                let host = manifest_registry(body, stated).await;
                let client = client_for(&host, true, true);
                let t = client.target(&reference(&host)).unwrap();
                let (_, digest) = client.fetch_manifest(&t, "latest").await.unwrap();
                assert_eq!(digest, Digest::of(alg, body));
            }
        }
    }

    #[test]
    fn test_the_algorithm_of_an_image_is_that_of_its_own_descriptors() {
        let d = |alg| Digest::of(alg, b"x").to_string();
        let index = |a: &str, b: &str| {
            format!(r#"{{"manifests":[{{"digest":"{a}","size":1}},{{"digest":"{b}","size":1}}]}}"#)
        };
        let (s256, s512) = (d(Algorithm::Sha256), d(Algorithm::Sha512));
        assert_eq!(image_algorithm(MANIFEST), Algorithm::Sha256);
        assert_eq!(image_algorithm(MANIFEST512), Algorithm::Sha512);
        assert_eq!(
            image_algorithm(index(&s512, &s512).as_bytes()),
            Algorithm::Sha512
        );
        // mixed, unknown or no descriptor at all: sha256
        for body in [
            index(&s256, &s512),
            index(&s512, "blake3:00"),
            index("sha512:00", "sha512:00"),
            r#"{"manifests":[]}"#.to_string(),
            "not json".to_string(),
        ] {
            assert_eq!(
                image_algorithm(body.as_bytes()),
                Algorithm::Sha256,
                "{body}"
            );
        }
    }

    #[tokio::test]
    async fn test_name_tag_at_sha512_is_fetched_by_the_tag_and_checked_by_the_digest() {
        let host = manifest_registry(MANIFEST, None).await;
        let client = client_for(&host, true, true);
        let d = Digest::of(Algorithm::Sha512, MANIFEST);
        let r = ImageReference::parse(&format!("{host}/r:latest@{d}")).unwrap();
        let (m, digest, body) = client.get_manifest_raw(&r, None).await.unwrap();
        assert_eq!((digest, &body[..], m.layers.len()), (d, MANIFEST, 0));
        let wrong = Digest::of(Algorithm::Sha512, b"other");
        let r = ImageReference::parse(&format!("{host}/r:latest@{wrong}")).unwrap();
        let err = client.get_manifest_raw(&r, None).await.unwrap_err();
        assert!(matches!(err, ImageError::DigestMismatch { .. }), "{err}");
        // the sha256 of the same bytes does not stand for the sha512 asked for
        let r = ImageReference::parse(&format!("{host}/r:latest@{}", sha256_of(b"other"))).unwrap();
        assert!(client.get_manifest_raw(&r, None).await.is_err());
    }

    #[test]
    fn test_blobs_and_configs_are_verified_with_their_own_algorithm() {
        for alg in Algorithm::ALL {
            let d = Digest::of(alg, b"abc");
            assert!(verify_digest(&d, b"abc").is_ok());
            let err = verify_digest(&d, b"abd").unwrap_err();
            assert!(err.to_string().contains(alg.name()), "{err}");
        }
    }

    #[tokio::test]
    async fn test_insecure_registry_falls_back_to_http_and_authenticates() {
        let (host, hits) = start_registry().await;
        let client = client_for(&host, true, true);
        let t = client.target(&reference(&host)).unwrap();
        let resp = client
            .get_blob(
                &t,
                &"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .parse()
                    .unwrap(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(&resp.bytes().await.unwrap()[..], BLOB);
        assert_eq!(hits.token.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_secure_registry_does_not_fall_back_to_http() {
        let (host, _hits) = start_registry().await;
        let client = client_for(&host, false, true);
        let t = client.target(&reference(&host)).unwrap();
        assert!(client
            .get_blob(
                &t,
                &"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .parse()
                    .unwrap(),
                None
            )
            .await
            .is_err());
    }

    #[tokio::test]
    async fn test_tls_verify_false_accepts_plain_http() {
        let (host, _hits) = start_registry().await;
        let client = client_for(&host, false, true).with_tls_verify(false);
        let t = client.target(&reference(&host)).unwrap();
        assert!(client
            .get_blob(
                &t,
                &"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .parse()
                    .unwrap(),
                None
            )
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn test_redirect_is_cached_and_tokens_are_reused() {
        let (host, hits) = start_registry().await;
        let client = client_for(&host, true, true);
        let t = client.target(&reference(&host)).unwrap();
        for _ in 0..3 {
            let resp = client
                .get_blob(
                    &t,
                    &"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .parse()
                        .unwrap(),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(&resp.bytes().await.unwrap()[..], BLOB);
        }
        // Same origin here, so the redirect is not cached (only redirects
        // to another origin are); every request goes through the registry.
        // (the first request went without a token and learnt the challenge
        // from the 401)
        assert_eq!(hits.token.load(Ordering::SeqCst), 1);
        assert_eq!(hits.blob.load(Ordering::SeqCst), 4);
        assert_eq!(hits.cdn.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn test_redirect_to_another_origin_is_cached() {
        let (cdn_host, cdn_hits) = start_registry().await;
        let hits = Arc::new(Hits::default());
        let location = format!("http://{cdn_host}/cdn/blob");
        let app = Router::new()
            .route("/v2/", get(|| async { AxStatus::OK }))
            .route(
                "/v2/r/blobs/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                get(|State(h): State<Arc<Hits>>| async move {
                    h.blob.fetch_add(1, Ordering::SeqCst);
                    (AxStatus::FOUND, [(header::LOCATION, location)]).into_response()
                }),
            )
            .with_state(hits.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = client_for(&host, true, true);
        let t = client.target(&reference(&host)).unwrap();
        for _ in 0..3 {
            let resp = client
                .get_blob(
                    &t,
                    &"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .parse()
                        .unwrap(),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(&resp.bytes().await.unwrap()[..], BLOB);
        }
        assert_eq!(hits.blob.load(Ordering::SeqCst), 1);
        assert_eq!(cdn_hits.cdn.load(Ordering::SeqCst), 3);
    }

    #[derive(Clone, Copy)]
    enum Tokenless {
        Challenge,
        Status(AxStatus),
        Open,
        Basic,
    }

    #[derive(Default)]
    struct Counts {
        ping: AtomicUsize,
        blob: AtomicUsize,
        token: AtomicUsize,
    }

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn digest() -> Digest {
        DIGEST.parse().unwrap()
    }

    /// A registry that answers a request without `Authorization` as `mode`
    /// says (the pings counted include the one that finds the scheme of an
    /// insecure registry); `/v2/` and the blob with a token (or the basic credentials)
    /// are served.
    async fn start_mode_registry(mode: Tokenless) -> (String, Arc<Counts>) {
        let counts = Arc::new(Counts::default());
        let challenge = move |host: &str| match mode {
            Tokenless::Basic => "Basic realm=\"test\"".to_string(),
            _ => format!("Bearer realm=\"http://{host}/token\",service=\"test\""),
        };
        let authorized = |h: &AxHeaders| match h.get(header::AUTHORIZATION) {
            Some(v) => v.as_bytes() == b"Bearer secret" || v.as_bytes().starts_with(b"Basic "),
            None => false,
        };
        let app = Router::new()
            .route(
                "/v2/",
                get(
                    move |State(c): State<Arc<Counts>>, h: AxHeaders| async move {
                        c.ping.fetch_add(1, Ordering::SeqCst);
                        let host = h.get(header::HOST).unwrap().to_str().unwrap().to_string();
                        match mode {
                            Tokenless::Open => AxStatus::OK.into_response(),
                            _ if authorized(&h) => AxStatus::OK.into_response(),
                            _ => (
                                AxStatus::UNAUTHORIZED,
                                [(header::WWW_AUTHENTICATE, challenge(&host))],
                            )
                                .into_response(),
                        }
                    },
                ),
            )
            .route(
                "/token",
                get(|State(c): State<Arc<Counts>>| async move {
                    c.token.fetch_add(1, Ordering::SeqCst);
                    r#"{"token":"secret","expires_in":300}"#
                }),
            )
            .route(
                &format!("/v2/r/blobs/{DIGEST}"),
                get(
                    move |State(c): State<Arc<Counts>>, h: AxHeaders| async move {
                        c.blob.fetch_add(1, Ordering::SeqCst);
                        if matches!(mode, Tokenless::Open) {
                            return BLOB.into_response();
                        }
                        if authorized(&h) {
                            return BLOB.into_response();
                        }
                        let host = h.get(header::HOST).unwrap().to_str().unwrap().to_string();
                        match mode {
                            Tokenless::Status(s) => s.into_response(),
                            _ => (
                                AxStatus::UNAUTHORIZED,
                                [(header::WWW_AUTHENTICATE, challenge(&host))],
                            )
                                .into_response(),
                        }
                    },
                ),
            )
            .with_state(counts.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (addr.to_string(), counts)
    }

    async fn get_twice(client: &RegistryClient, host: &str) {
        let t = client.target(&reference(host)).unwrap();
        for _ in 0..2 {
            let resp = client.get_blob(&t, &digest(), None).await.unwrap();
            assert_eq!(resp.status(), 200);
            assert_eq!(&resp.bytes().await.unwrap()[..], BLOB);
        }
    }

    #[tokio::test]
    async fn test_tokenless_401_with_a_challenge_needs_no_ping() {
        let (host, c) = start_mode_registry(Tokenless::Challenge).await;
        get_twice(&client_for(&host, true, true), &host).await;
        assert_eq!(c.ping.load(Ordering::SeqCst), 1);
        assert_eq!(c.token.load(Ordering::SeqCst), 1);
        assert_eq!(c.blob.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn test_tokenless_403_and_404_ask_v2_once_and_remember() {
        for status in [AxStatus::FORBIDDEN, AxStatus::NOT_FOUND] {
            let (host, c) = start_mode_registry(Tokenless::Status(status)).await;
            get_twice(&client_for(&host, true, true), &host).await;
            assert_eq!(c.ping.load(Ordering::SeqCst), 2, "{status}");
            assert_eq!(c.token.load(Ordering::SeqCst), 1, "{status}");
            // the tokenless try, then one request per call with the token
            assert_eq!(c.blob.load(Ordering::SeqCst), 3, "{status}");
        }
    }

    #[tokio::test]
    async fn test_tokenless_401_without_a_challenge_asks_v2() {
        let (host, c) = start_mode_registry(Tokenless::Status(AxStatus::UNAUTHORIZED)).await;
        get_twice(&client_for(&host, true, true), &host).await;
        assert_eq!(c.ping.load(Ordering::SeqCst), 2);
        assert_eq!(c.blob.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn test_tokenless_403_is_returned_when_v2_does_not_say() {
        let counts = Arc::new(Counts::default());
        let app = Router::new()
            .route(
                &format!("/v2/r/blobs/{DIGEST}"),
                get(|State(c): State<Arc<Counts>>| async move {
                    c.blob.fetch_add(1, Ordering::SeqCst);
                    AxStatus::FORBIDDEN
                }),
            )
            .with_state(counts.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = client_for(&host, true, true);
        let t = client.target(&reference(&host)).unwrap();
        let resp = client.get_blob(&t, &digest(), None).await.unwrap();
        assert_eq!(resp.status(), 403);
        assert_eq!(counts.blob.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_registry_that_needs_no_auth_is_remembered() {
        let (host, c) = start_mode_registry(Tokenless::Open).await;
        get_twice(&client_for(&host, true, true), &host).await;
        assert_eq!(c.ping.load(Ordering::SeqCst), 1);
        assert_eq!(c.token.load(Ordering::SeqCst), 0);
        assert_eq!(c.blob.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_basic_auth_registry_with_credentials() {
        let (host, c) = start_mode_registry(Tokenless::Basic).await;
        let conf = format!("[[registry]]\nlocation = \"{host}\"\ninsecure = true\n");
        let client = RegistryClient::with_config(
            TransportConfig {
                registries: super::super::config::RegistriesConfig::parse(&conf).unwrap(),
                certs_dirs: vec![],
                tls_verify: true,
            },
            AuthConfig::default().with_credentials(&host, Credentials::basic("u", "p")),
        );
        get_twice(&client, &host).await;
        assert_eq!(c.ping.load(Ordering::SeqCst), 2);
        assert_eq!(c.token.load(Ordering::SeqCst), 0);
    }

    /// A registry that wants basic credentials for its blob and sends the
    /// blob to `cdn`; and a "CDN" that notes whether a request of it had
    /// an `Authorization`.
    #[tokio::test]
    async fn test_credentials_do_not_follow_a_redirect_to_another_host() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::<Option<String>>::new()));
        let log = seen.clone();
        let cdn = Router::new().route(
            "/blob",
            get(move |h: AxHeaders| {
                let log = log.clone();
                async move {
                    log.lock().unwrap().push(
                        h.get(header::AUTHORIZATION)
                            .map(|v| v.to_str().unwrap().to_string()),
                    );
                    BLOB
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cdn_host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, cdn).await.unwrap() });
        let location = format!("http://{cdn_host}/blob");
        let basic = |h: &AxHeaders| {
            h.get(header::AUTHORIZATION).is_none().then(|| {
                (
                    AxStatus::UNAUTHORIZED,
                    [(header::WWW_AUTHENTICATE, "Basic realm=\"test\"".to_string())],
                )
                    .into_response()
            })
        };
        let registry = Router::new()
            .route(
                "/v2/",
                get(move |h: AxHeaders| async move {
                    basic(&h).unwrap_or_else(|| AxStatus::OK.into_response())
                }),
            )
            .route(
                &format!("/v2/r/blobs/{DIGEST}"),
                get(move |h: AxHeaders| {
                    let location = location.clone();
                    async move {
                        basic(&h).unwrap_or_else(|| {
                            (AxStatus::FOUND, [(header::LOCATION, location)]).into_response()
                        })
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, registry).await.unwrap() });
        let conf = format!("[[registry]]\nlocation = \"{host}\"\ninsecure = true\n");
        let client = RegistryClient::with_config(
            TransportConfig {
                registries: super::super::config::RegistriesConfig::parse(&conf).unwrap(),
                certs_dirs: vec![],
                tls_verify: true,
            },
            AuthConfig::default().with_credentials(&host, Credentials::basic("u", "p")),
        );
        let t = client.target(&reference(&host)).unwrap();
        let resp = client.get_blob(&t, &digest(), None).await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(&resp.bytes().await.unwrap()[..], BLOB);
        // the blob came from the other host, and nothing of the registry's
        // credentials went with the request
        assert_eq!(*seen.lock().unwrap(), vec![None]);
    }

    /// A registry that wants basic credentials and names an upload session
    /// on another host: the requests of the session go there without the
    /// registry's credentials.
    #[tokio::test]
    async fn test_credentials_do_not_go_to_an_upload_session_on_another_host() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::<(String, Option<String>)>::new()));
        let log = seen.clone();
        let session = Router::new().route(
            "/upload/1",
            axum::routing::any(move |m: axum::http::Method, h: AxHeaders| {
                let log = log.clone();
                async move {
                    let patch = m == axum::http::Method::PATCH;
                    log.lock().unwrap().push((
                        m.to_string(),
                        h.get(header::AUTHORIZATION)
                            .map(|v| v.to_str().unwrap().to_string()),
                    ));
                    match patch {
                        true => {
                            (AxStatus::ACCEPTED, [(header::LOCATION, "/upload/1")]).into_response()
                        }
                        false => AxStatus::CREATED.into_response(),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, session).await.unwrap() });
        let location = format!("http://{other}/upload/1");
        let basic = |h: &AxHeaders| {
            h.get(header::AUTHORIZATION).is_none().then(|| {
                (
                    AxStatus::UNAUTHORIZED,
                    [(header::WWW_AUTHENTICATE, "Basic realm=\"test\"".to_string())],
                )
                    .into_response()
            })
        };
        let registry = Router::new()
            .route(
                "/v2/",
                get(move |h: AxHeaders| async move {
                    basic(&h).unwrap_or_else(|| AxStatus::OK.into_response())
                }),
            )
            .route(
                "/v2/r/blobs/uploads/",
                axum::routing::post(move |h: AxHeaders| {
                    let location = location.clone();
                    async move {
                        basic(&h).unwrap_or_else(|| {
                            (AxStatus::ACCEPTED, [(header::LOCATION, location)]).into_response()
                        })
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, registry).await.unwrap() });
        let conf = format!("[[registry]]\nlocation = \"{host}\"\ninsecure = true\n");
        let client = RegistryClient::with_config(
            TransportConfig {
                registries: super::super::config::RegistriesConfig::parse(&conf).unwrap(),
                certs_dirs: vec![],
                tls_verify: true,
            },
            AuthConfig::default().with_credentials(&host, Credentials::basic("u", "p")),
        );
        let t = client.push_target(&reference(&host)).unwrap();
        let UploadStart::Session(url) = client.start_upload(&t, None).await.unwrap() else {
            panic!("no upload session");
        };
        assert_eq!(url.as_str(), format!("http://{other}/upload/1"));
        client
            .finish_upload(&t, &url, 0, &digest(), Bytes::from_static(BLOB))
            .await
            .unwrap();
        // the session was asked, never with the registry's credentials
        let seen = seen.lock().unwrap();
        assert!(!seen.is_empty());
        assert!(seen.iter().all(|(_, auth)| auth.is_none()), "{seen:?}");
    }

    /// A registry with no search of its own that lists its catalog to the
    /// users it knows: the search asks it with the credentials.
    #[tokio::test]
    async fn test_the_catalog_is_asked_with_the_credentials() {
        let guarded = |body: &'static str| {
            move |h: AxHeaders| async move {
                match h.get(header::AUTHORIZATION) {
                    Some(_) => body.into_response(),
                    None => (
                        AxStatus::UNAUTHORIZED,
                        [(header::WWW_AUTHENTICATE, "Basic realm=\"test\"")],
                    )
                        .into_response(),
                }
            }
        };
        let app = Router::new()
            .route("/v1/search", get(|| async { AxStatus::NOT_FOUND }))
            .route("/v2/", get(guarded("{}")))
            .route("/v2/_catalog", get(guarded(r#"{"repositories":["a/b"]}"#)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let conf = format!("[[registry]]\nlocation = \"{host}\"\ninsecure = true\n");
        let client = RegistryClient::with_config(
            TransportConfig {
                registries: super::super::config::RegistriesConfig::parse(&conf).unwrap(),
                certs_dirs: vec![],
                tls_verify: true,
            },
            AuthConfig::default().with_credentials(&host, Credentials::basic("u", "p")),
        );
        let image = ImageReference::parse(&format!("{host}/search")).unwrap();
        let t = client.push_target(&image).unwrap();
        let (v1, body) = client
            .search_raw(&t, "a", 10, false, 1 << 20)
            .await
            .unwrap();
        assert!(!v1);
        assert_eq!(&body[..], br#"{"repositories":["a/b"]}"#);
    }

    /// The tags of a repository come in pages: the `Link` to the next one
    /// is followed, and only when it is a page of the same repository.
    #[tokio::test]
    async fn test_the_tags_of_every_page_are_listed() {
        use axum::extract::RawQuery;
        let page = |RawQuery(q): RawQuery| async move {
            match q.as_deref() {
                None => (
                    [(header::LINK, "</v2/r/tags/list?last=b&n=2>; rel=\"next\"")],
                    r#"{"name":"r","tags":["a","b"]}"#,
                )
                    .into_response(),
                Some("last=b&n=2") => (
                    [(header::LINK, "</v2/r/tags/list?last=d&n=2>; rel=\"next\"")],
                    r#"{"name":"r","tags":["c","d"]}"#,
                )
                    .into_response(),
                // (the last page: no link)
                _ => r#"{"name":"r","tags":["e"]}"#.into_response(),
            }
        };
        let app = Router::new()
            .route("/v2/", get(|| async { AxStatus::OK }))
            .route("/v2/r/tags/list", get(page));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = client_for(&host, true, true);
        let t = client.target(&reference(&host)).unwrap();
        let body = client.list_tags_raw(&t).await.unwrap();
        assert_eq!(parse_tags(&body).unwrap(), ["a", "b", "c", "d", "e"]);
    }

    /// A link to another repository is not followed, and is not the end of
    /// the listing either: the tags would be cut short without a word.
    #[tokio::test]
    async fn test_a_link_to_another_repository_is_an_error_not_an_end() {
        let app = Router::new()
            .route("/v2/", get(|| async { AxStatus::OK }))
            .route(
                "/v2/r/tags/list",
                get(|| async {
                    (
                        [(header::LINK, "</v2/other/tags/list?n=2>; rel=\"next\"")],
                        r#"{"name":"r","tags":["a"]}"#,
                    )
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = client_for(&host, true, true);
        let t = client.target(&reference(&host)).unwrap();
        let err = client.list_tags_raw(&t).await.unwrap_err();
        assert!(err.to_string().contains("next page"), "{err}");
    }

    const REFERRERS_DIGEST: &str =
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// A registry whose referrers endpoint is `page`, which is told the
    /// query of the request and answers it; the requests it got are counted.
    async fn referrers_registry<F, R>(page: F) -> (String, Arc<AtomicUsize>)
    where
        F: Fn(Option<String>) -> R + Clone + Send + Sync + 'static,
        R: IntoResponse,
    {
        use axum::extract::RawQuery;
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let app = Router::new()
            .route("/v2/", get(|| async { AxStatus::OK }))
            .route(
                "/v2/r/referrers/{digest}",
                get(move |RawQuery(q): RawQuery| {
                    count.fetch_add(1, Ordering::SeqCst);
                    let page = page.clone();
                    async move { page(q).into_response() }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (host, asked)
    }

    fn index_page(link: Option<&str>, digests: &[&str]) -> axum::response::Response {
        let manifests: Vec<_> = digests
            .iter()
            .map(|d| serde_json::json!({"mediaType": "m", "digest": d, "size": 1}))
            .collect();
        let body = serde_json::json!({"schemaVersion": 2, "manifests": manifests}).to_string();
        let mut resp = (
            [(
                header::CONTENT_TYPE,
                "application/vnd.oci.image.index.v1+json",
            )],
            body,
        )
            .into_response();
        if let Some(link) = link {
            resp.headers_mut().insert(
                header::LINK,
                format!("<{link}>; rel=\"next\"").parse().unwrap(),
            );
        }
        resp
    }

    async fn referrers_of(host: &str, max_descriptors: usize) -> ImageResult<Option<Vec<String>>> {
        let client = client_for(host, true, true);
        let t = client.target(&reference(host)).unwrap();
        let digest: Digest = REFERRERS_DIGEST.parse().unwrap();
        Ok(client
            .referrers(&t, &digest, "application/x-sig", max_descriptors)
            .await?
            .map(|body| {
                let index: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(
                    index["mediaType"],
                    "application/vnd.oci.image.index.v1+json"
                );
                index["manifests"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|m| m["digest"].as_str().unwrap().to_string())
                    .collect()
            }))
    }

    /// The pages of a listing are merged in order, and the first request
    /// carries the artifact type, URL encoded.
    #[tokio::test]
    async fn test_the_referrers_of_every_page_are_listed() {
        let (host, asked) = referrers_registry(|q| match q.as_deref() {
            Some("artifactType=application%2Fx-sig") => index_page(
                Some(&format!(
                    "/v2/r/referrers/{REFERRERS_DIGEST}?artifactType=application%2Fx-sig&last=b"
                )),
                &["a", "b"],
            ),
            Some(q) if q.ends_with("&last=b") => index_page(None, &["c"]),
            other => panic!("unexpected query {other:?}"),
        })
        .await;
        assert_eq!(
            referrers_of(&host, 100).await.unwrap().unwrap(),
            ["a", "b", "c"]
        );
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    /// A link to a page of another listing is an error, not the end of the
    /// listing: the registry is never asked for it.
    #[tokio::test]
    async fn test_a_link_to_another_listing_is_not_followed() {
        let (host, asked) = referrers_registry(|_| {
            index_page(Some("/v2/other/referrers/sha256:00?last=b"), &["a"])
        })
        .await;
        let err = referrers_of(&host, 100).await.unwrap_err();
        assert!(err.to_string().contains("next page"), "{err}");
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    /// An endpoint that is not there, not allowed, not implemented, a
    /// refusal of the credentials, and an answer that is not an index are
    /// "not served"; a failure of the registry is an error.
    #[tokio::test]
    async fn test_a_registry_without_the_referrers_endpoint_serves_none() {
        for status in [
            AxStatus::NOT_FOUND,
            AxStatus::METHOD_NOT_ALLOWED,
            AxStatus::NOT_IMPLEMENTED,
            AxStatus::UNAUTHORIZED,
            AxStatus::FORBIDDEN,
        ] {
            let (host, _) = referrers_registry(move |_| status).await;
            assert_eq!(referrers_of(&host, 100).await.unwrap(), None, "{status}");
        }
        let (host, _) = referrers_registry(|_| "<html>not found</html>").await;
        assert_eq!(referrers_of(&host, 100).await.unwrap(), None);
        // (a listing with no referrer is "none here", not an answer)
        let (host, _) = referrers_registry(|_| index_page(None, &[])).await;
        assert_eq!(referrers_of(&host, 100).await.unwrap(), None);
        let (host, _) = referrers_registry(|_| {
            (
                [(header::CONTENT_TYPE, "application/json")],
                r#"{"manifests":[]}"#,
            )
        })
        .await;
        assert_eq!(referrers_of(&host, 100).await.unwrap(), None);
        for status in [AxStatus::INTERNAL_SERVER_ERROR, AxStatus::BAD_GATEWAY] {
            let (host, _) = referrers_registry(move |_| status).await;
            assert!(referrers_of(&host, 100).await.is_err(), "{status}");
        }
    }

    /// A registry that asks for a token before it lists the referrers (the
    /// challenge of a 401 goes through the token endpoint, `token_status`
    /// its answer).
    async fn token_registry(token_status: AxStatus) -> String {
        let app = Router::new()
            .route("/v2/", get(|| async { AxStatus::OK }))
            .route(
                "/token",
                get(move || async move {
                    if token_status == AxStatus::OK {
                        r#"{"token":"secret","expires_in":300}"#.into_response()
                    } else {
                        token_status.into_response()
                    }
                }),
            )
            .route(
                "/v2/r/referrers/{digest}",
                get(|h: AxHeaders| async move {
                    if h.get(header::AUTHORIZATION).map(|v| v.as_bytes()) == Some(b"Bearer secret")
                    {
                        return index_page(None, &["a"]);
                    }
                    let host = h.get(header::HOST).unwrap().to_str().unwrap().to_string();
                    (
                        AxStatus::UNAUTHORIZED,
                        [(
                            header::WWW_AUTHENTICATE,
                            format!("Bearer realm=\"http://{host}/token\",service=\"test\""),
                        )],
                    )
                        .into_response()
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        host
    }

    /// A 401 with a challenge is answered with a token and the listing is
    /// read; a token endpoint that refuses the credentials is a registry
    /// that does not serve the listing to us, not an error.
    #[tokio::test]
    async fn test_a_listing_behind_a_token_is_read_and_a_refused_token_serves_none() {
        let host = token_registry(AxStatus::OK).await;
        assert_eq!(referrers_of(&host, 100).await.unwrap().unwrap(), ["a"]);
        for status in [AxStatus::UNAUTHORIZED, AxStatus::FORBIDDEN] {
            let host = token_registry(status).await;
            assert_eq!(referrers_of(&host, 100).await.unwrap(), None, "{status}");
        }
    }

    /// The mirrors are asked first and the registry after them: a mirror
    /// that lacks the repository, or fails, does not hide the registry that
    /// serves the listing; none that serves it is "not served", unless
    /// every endpoint failed.
    #[tokio::test]
    async fn test_the_referrers_are_asked_of_every_endpoint_of_the_chain() {
        let digest: Digest = REFERRERS_DIGEST.parse().unwrap();
        for (mirror_says, registry_says, expected) in [
            ("404", Some("a"), Some(Some("a"))),
            ("500", Some("a"), Some(Some("a"))),
            ("404", None, Some(None)),
            ("500", None, Some(None)),
            ("500", Some("fail"), None),
            // a mirror that serves the endpoint and has copied no referrer
            ("empty", Some("a"), Some(Some("a"))),
            ("empty", None, Some(None)),
            ("empty", Some("fail"), Some(None)),
        ] {
            let (mirror, mirror_asked) = referrers_registry(move |_| match mirror_says {
                "404" => AxStatus::NOT_FOUND.into_response(),
                "500" => AxStatus::INTERNAL_SERVER_ERROR.into_response(),
                _ => index_page(None, &[]),
            })
            .await;
            let (registry, _) = referrers_registry(move |_| match registry_says {
                Some("a") => index_page(None, &["a"]),
                Some(_) => AxStatus::INTERNAL_SERVER_ERROR.into_response(),
                None => AxStatus::NOT_FOUND.into_response(),
            })
            .await;
            let conf = format!(
                "[[registry]]\nlocation = \"{registry}\"\ninsecure = true\n\n[[registry.mirror]]\nlocation = \"{mirror}\"\ninsecure = true\n"
            );
            let client = RegistryClient::with_config(
                TransportConfig {
                    registries: super::super::config::RegistriesConfig::parse(&conf).unwrap(),
                    certs_dirs: vec![],
                    tls_verify: true,
                },
                AuthConfig::default(),
            );
            let t = client.target(&reference(&registry)).unwrap();
            assert_eq!(t.chain().count(), 2);
            let got = client
                .referrers(&t, &digest, "application/x-sig", 100)
                .await;
            let got = got.map(|found| {
                found.map(|body| {
                    let index: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    index["manifests"][0]["digest"]
                        .as_str()
                        .unwrap()
                        .to_string()
                })
            });
            match expected {
                Some(want) => assert_eq!(got.unwrap().as_deref(), want),
                None => assert!(got.is_err()),
            }
            assert!(mirror_asked.load(Ordering::SeqCst) >= 1);
        }
    }

    /// A first page that has the content type of an index and is not one is
    /// "not served", as a page of another content type is.
    #[tokio::test]
    async fn test_a_first_page_that_is_not_an_index_serves_none() {
        for body in ["<html>no</html>", "{}", r#"{"manifests":{"a":1}}"#, "[]"] {
            let (host, _) = referrers_registry(move |_| {
                (
                    [(
                        header::CONTENT_TYPE,
                        "application/vnd.oci.image.index.v1+json",
                    )],
                    body,
                )
            })
            .await;
            assert_eq!(referrers_of(&host, 100).await.unwrap(), None, "{body}");
        }
    }

    /// The index handed on fits the frame of the worker: a listing that is
    /// larger once written again (a number written `1e3` is written `1000.0`)
    /// is not cut, which would drop descriptors unseen: it is an error.
    #[tokio::test]
    async fn test_a_listing_that_is_larger_once_merged_is_an_error_not_cut() {
        let (host, _) = referrers_registry(|_| {
            let entry = r#"{"mediaType":"m","digest":"d","size":1e3}"#;
            let n =
                (MAX_MANIFEST_SIZE as usize - REFERRERS_WRAPPER as usize - 20) / (entry.len() + 1);
            let body = format!(r#"{{"manifests":[{}]}}"#, vec![entry; n].join(","));
            assert!(body.len() as u64 <= MAX_MANIFEST_SIZE - REFERRERS_WRAPPER);
            (
                [(
                    header::CONTENT_TYPE,
                    "application/vnd.oci.image.index.v1+json",
                )],
                body,
            )
        })
        .await;
        let e = referrers_of(&host, usize::MAX).await.unwrap_err();
        assert!(e.to_string().contains("larger than"), "{e}");
    }

    /// A later page that fails, is not an index or has no manifests is an
    /// error: the listing is not silently cut.
    #[tokio::test]
    async fn test_a_bad_later_page_is_an_error() {
        let link = format!("/v2/r/referrers/{REFERRERS_DIGEST}?last=a");
        type Later = fn() -> axum::response::Response;
        let laters: [Later; 3] = [
            || AxStatus::INTERNAL_SERVER_ERROR.into_response(),
            || ([(header::CONTENT_TYPE, "text/html")], "<html>").into_response(),
            || {
                (
                    [(
                        header::CONTENT_TYPE,
                        "application/vnd.oci.image.index.v1+json",
                    )],
                    "{}",
                )
                    .into_response()
            },
        ];
        for later in laters {
            let link = link.clone();
            let (host, _) = referrers_registry(move |q| match q.as_deref() {
                Some(q) if q.contains("last=a") => later(),
                _ => index_page(Some(&link), &["a"]),
            })
            .await;
            assert!(referrers_of(&host, 100).await.is_err());
        }
    }

    /// What a test says at the debug level.
    #[derive(Clone, Default)]
    struct Said(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Said {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Said {
        type Writer = Said;
        fn make_writer(&'a self) -> Said {
            self.clone()
        }
    }

    impl Said {
        fn lines(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }

        /// Said by what runs on this thread while the guard lives.
        fn here(&self) -> tracing::subscriber::DefaultGuard {
            tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_writer(self.clone())
                    .with_max_level(tracing::Level::DEBUG)
                    .with_ansi(false)
                    .finish(),
            )
        }
    }

    /// A registry that always has a next page is read for 32 pages, and one
    /// that lists more than the descriptors allowed stops being asked; what
    /// is left out of a listing is said (a registry that ignores the filter
    /// may have more referrers than are read), and what is not is not.
    #[test]
    fn test_the_listing_is_bounded_in_pages_and_descriptors_and_says_so() {
        // (what is said is a process-wide thing: a child process of its own)
        velarx_base::testing::in_child(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let said = Said::default();
                    let _guard = said.here();
                    let (host, asked) = referrers_registry(|_| {
                        index_page(
                            Some(&format!("/v2/r/referrers/{REFERRERS_DIGEST}?last=x")),
                            &["a"],
                        )
                    })
                    .await;
                    let got = referrers_of(&host, 1000).await.unwrap().unwrap();
                    assert_eq!(got.len(), REFERRERS_PAGES);
                    assert_eq!(asked.load(Ordering::SeqCst), REFERRERS_PAGES);
                    assert!(
                        said.lines().contains("is longer than what is read of it"),
                        "{}",
                        said.lines()
                    );

                    let said = Said::default();
                    let _guard = said.here();
                    let (host, asked) = referrers_registry(|_| {
                        index_page(
                            Some(&format!("/v2/r/referrers/{REFERRERS_DIGEST}?last=x")),
                            &["a", "b", "c", "d"],
                        )
                    })
                    .await;
                    let got = referrers_of(&host, 6).await.unwrap().unwrap();
                    assert_eq!(got.len(), 6);
                    assert_eq!(asked.load(Ordering::SeqCst), 2);
                    assert!(said.lines().contains("is longer than what is read of it"));

                    // a listing that is all read says nothing
                    let said = Said::default();
                    let _guard = said.here();
                    let (host, _) = referrers_registry(|_| index_page(None, &["a", "b"])).await;
                    assert_eq!(referrers_of(&host, 6).await.unwrap().unwrap().len(), 2);
                    assert!(!said.lines().contains("is longer than"), "{}", said.lines());
                })
        });
    }

    /// The `OCI-Subject` header of the answer to a manifest put is the
    /// subject the registry indexed it under; a header that is not a digest,
    /// or none, says nothing.
    #[tokio::test]
    async fn test_the_subject_a_registry_says_it_indexed_is_told() {
        let digest = sha256_of(MANIFEST);
        let subject = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for (sent, expected) in [
            (Some(subject), Some(subject)),
            (Some("../../etc"), None),
            (None, None),
        ] {
            let app = Router::new()
                .route("/v2/", get(|| async { AxStatus::OK }))
                .route(
                    "/v2/r/manifests/{reference}",
                    axum::routing::put(move || async move {
                        let mut resp = AxStatus::CREATED.into_response();
                        if let Some(sent) = sent {
                            resp.headers_mut()
                                .insert("oci-subject", sent.parse().unwrap());
                        }
                        resp
                    }),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let host = listener.local_addr().unwrap().to_string();
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let client = client_for(&host, true, true);
            let t = client.push_target(&reference(&host)).unwrap();
            let (got, said) = client
                .push_manifest_bytes(
                    &t,
                    "v1",
                    "application/vnd.oci.image.manifest.v1+json",
                    Bytes::from_static(MANIFEST),
                    Algorithm::Sha256,
                )
                .await
                .unwrap();
            assert_eq!(got, digest);
            assert_eq!(said.map(|d| d.to_string()).as_deref(), expected);
        }
    }

    #[test]
    fn test_the_next_page_of_a_listing_is_a_path_of_that_listing() {
        let link = |path: &str| format!("<{path}>; rel=\"next\"");
        let list = "/v2/r/tags/list";
        assert_eq!(
            next_page(&link("/v2/r/tags/list?last=b"), list)
                .unwrap()
                .as_deref(),
            Some("/v2/r/tags/list?last=b")
        );
        // (a link with a host: its path, asked of the registry)
        assert_eq!(
            next_page(&link("https://elsewhere/v2/r/tags/list?last=b"), list)
                .unwrap()
                .as_deref(),
            Some("/v2/r/tags/list?last=b")
        );
        // (a next page that cannot be asked: an error, the listing is not
        // taken as ended)
        for other in [
            "/v2/s/tags/list?last=b",
            "http://elsewhere/v2/s/tags/list?last=b",
            "file:///v2/r/tags/list?last=b",
            "https://elsewhere/v2/r/tags/list",
            "/v2/r/tags/list",
            "/v2/r/tags/list?a#b",
            "/v2/r/tags/list?a b",
        ] {
            assert!(next_page(&link(other), list).is_err(), "{other}");
        }
    }

    /// An upload endpoint: it appends what it gets, can lose a PATCH half
    /// way (half of the data kept, a 500), refuse ranges, fail a PUT.
    #[derive(Default)]
    struct Uploads {
        data: std::sync::Mutex<Vec<u8>>,
        lose_patches: AtomicUsize,
        fail_puts: AtomicUsize,
        refuse_ranges: bool,
        /// every PATCH is sent to a place the client refuses to go to
        misdirect: bool,
        patches: AtomicUsize,
        ranged_patches: AtomicUsize,
        done: std::sync::Mutex<Option<String>>,
    }

    async fn start_upload_registry(u: Uploads) -> (String, Arc<Uploads>) {
        use axum::body::Bytes as AxBytes;
        use axum::extract::RawQuery;
        let u = Arc::new(u);
        let range_of = |n: usize| format!("0-{}", n.saturating_sub(1));
        let app = Router::new()
            .route("/v2/", get(|| async { AxStatus::OK }))
            .route(
                "/v2/r/blobs/uploads/",
                axum::routing::post(|| async {
                    (AxStatus::ACCEPTED, [(header::LOCATION, "/up/1")]).into_response()
                }),
            )
            .route(
                "/up/1",
                axum::routing::patch(
                    move |State(u): State<Arc<Uploads>>, h: AxHeaders, body: AxBytes| async move {
                        u.patches.fetch_add(1, Ordering::SeqCst);
                        if u.misdirect {
                            return (AxStatus::TEMPORARY_REDIRECT, [(header::LOCATION, "ftp://elsewhere/")])
                                .into_response();
                        }
                        let mut data = u.data.lock().unwrap();
                        if let Some(r) = h.get(header::CONTENT_RANGE) {
                            u.ranged_patches.fetch_add(1, Ordering::SeqCst);
                            let start: usize = r.to_str().unwrap().split('-').next().unwrap().parse().unwrap();
                            if u.refuse_ranges || start != data.len() {
                                return AxStatus::RANGE_NOT_SATISFIABLE.into_response();
                            }
                        }
                        if u.lose_patches.load(Ordering::SeqCst) > 0 {
                            u.lose_patches.fetch_sub(1, Ordering::SeqCst);
                            data.extend_from_slice(&body[..body.len() / 2]);
                            return AxStatus::INTERNAL_SERVER_ERROR.into_response();
                        }
                        data.extend_from_slice(&body);
                        (
                            AxStatus::ACCEPTED,
                            [(header::LOCATION, "/up/1".to_string()), (header::RANGE, range_of(data.len()))],
                        )
                            .into_response()
                    },
                )
                .get(move |State(u): State<Arc<Uploads>>| async move {
                    let n = u.data.lock().unwrap().len();
                    (
                        AxStatus::NO_CONTENT,
                        [(header::LOCATION, "/up/1".to_string()), (header::RANGE, range_of(n))],
                    )
                        .into_response()
                })
                .put(move |State(u): State<Arc<Uploads>>, RawQuery(q): RawQuery, body: AxBytes| async move {
                    if u.fail_puts.load(Ordering::SeqCst) > 0 {
                        u.fail_puts.fetch_sub(1, Ordering::SeqCst);
                        return AxStatus::BAD_GATEWAY.into_response();
                    }
                    // (a body with no Content-Range is read as the start
                    // of the upload, as zot does: it fits only an upload
                    // that has nothing yet)
                    let mut data = u.data.lock().unwrap();
                    if !body.is_empty() && !data.is_empty() {
                        return AxStatus::RANGE_NOT_SATISFIABLE.into_response();
                    }
                    data.extend_from_slice(&body);
                    let digest = sha256_of(&data[..]).to_string();
                    let asked = q.unwrap_or_default().replace("digest=", "").replace("%3A", ":");
                    if asked != digest {
                        return AxStatus::BAD_REQUEST.into_response();
                    }
                    *u.done.lock().unwrap() = Some(digest);
                    AxStatus::CREATED.into_response()
                }),
            )
            .route(
                "/v2/r/blobs/{digest}",
                axum::routing::head(|| async { AxStatus::NOT_FOUND }),
            )
            .with_state(u.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (addr.to_string(), u)
    }

    /// Upload 3 pieces of 10 bytes and the last 5 bytes.
    async fn upload_all(host: &str) -> ImageResult<()> {
        let client = client_for(host, true, true);
        let t = client.push_target(&reference(host)).unwrap();
        let blob: Vec<u8> = (0..35u8).collect();
        let digest = sha256_of(&blob);
        let UploadStart::Session(mut session) = client.start_upload(&t, None).await? else {
            panic!("mounted")
        };
        for at in (0..30).step_by(10) {
            session = client
                .upload_chunk(
                    &t,
                    &session,
                    at as u64,
                    Bytes::copy_from_slice(&blob[at..at + 10]),
                )
                .await?;
        }
        client
            .finish_upload(
                &t,
                &session,
                30,
                &digest,
                Bytes::copy_from_slice(&blob[30..]),
            )
            .await
    }

    #[tokio::test]
    async fn a_lost_upload_piece_goes_on_from_what_the_registry_has() {
        let (host, u) = start_upload_registry(Uploads {
            lose_patches: AtomicUsize::new(2),
            fail_puts: AtomicUsize::new(1),
            ..Default::default()
        })
        .await;
        upload_all(&host).await.unwrap();
        assert_eq!(*u.data.lock().unwrap(), (0..35u8).collect::<Vec<_>>());
        assert!(u.done.lock().unwrap().is_some());
    }

    /// A registry that places the body of the closing PUT at the start of
    /// the upload (it has no `Content-Range` there) gets the last bytes as
    /// a piece, and the PUT with no body.
    #[tokio::test]
    async fn the_last_bytes_of_an_upload_are_a_piece_and_the_closing_put_has_no_body() {
        let (host, u) = start_upload_registry(Default::default()).await;
        upload_all(&host).await.unwrap();
        assert_eq!(*u.data.lock().unwrap(), (0..35u8).collect::<Vec<_>>());
        assert_eq!(u.patches.load(Ordering::SeqCst), 4);
        assert!(u.done.lock().unwrap().is_some());
    }

    /// An empty blob is a PUT with no body and no piece.
    #[tokio::test]
    async fn an_empty_blob_is_one_put() {
        let (host, u) = start_upload_registry(Default::default()).await;
        let client = client_for(&host, true, true);
        let t = client.push_target(&reference(&host)).unwrap();
        let UploadStart::Session(session) = client.start_upload(&t, None).await.unwrap() else {
            panic!("mounted")
        };
        client
            .finish_upload(&t, &session, 0, &sha256_of(b""), Bytes::new())
            .await
            .unwrap();
        assert_eq!(u.patches.load(Ordering::SeqCst), 0);
        assert!(u.done.lock().unwrap().is_some());
    }

    #[tokio::test]
    async fn a_registry_without_content_range_gets_streamed_pieces() {
        let (host, u) = start_upload_registry(Uploads {
            refuse_ranges: true,
            ..Default::default()
        })
        .await;
        upload_all(&host).await.unwrap();
        assert_eq!(*u.data.lock().unwrap(), (0..35u8).collect::<Vec<_>>());
        // one refused, then none asked
        assert_eq!(u.ranged_patches.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_upload_that_keeps_failing_is_an_error() {
        let (host, _u) = start_upload_registry(Uploads {
            lose_patches: AtomicUsize::new(100),
            ..Default::default()
        })
        .await;
        assert!(upload_all(&host).await.is_err());
    }

    #[tokio::test]
    async fn a_refused_upload_request_is_not_tried_again() {
        let (host, u) = start_upload_registry(Uploads {
            misdirect: true,
            ..Default::default()
        })
        .await;
        assert!(upload_all(&host).await.is_err());
        assert_eq!(u.patches.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn upload_ranges() {
        assert_eq!(parse_upload_range("0-9"), Some(10));
        assert_eq!(parse_upload_range("0-0"), Some(0));
        assert_eq!(parse_upload_range("0--1"), Some(0));
        assert_eq!(parse_upload_range("5-9"), None);
        assert_eq!(parse_upload_range("x"), None);
    }

    #[tokio::test]
    async fn a_name_that_does_not_resolve_is_told_as_go_does() {
        let client = reqwest::Client::builder()
            .dns_resolver(Arc::new(crate::netpolicy::Names))
            .build()
            .unwrap();
        let e = client
            .get("http://no-such-host.invalid/v2/")
            .send()
            .await
            .unwrap_err();
        assert_eq!(
            go_cause("no-such-host.invalid:80", &e),
            "dial tcp: lookup no-such-host.invalid: no such host"
        );
        assert!(!connection_lost(&e));
    }

    /// A server that closes the connection before it answers is a lost
    /// connection; one that answers is not.
    #[tokio::test]
    async fn a_connection_closed_before_the_answer_is_lost() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            drop(conn);
        });
        let e = reqwest::Client::new().get(&url).send().await.unwrap_err();
        server.await.unwrap();
        assert!(connection_lost(&e), "{e:?}");
        // a refused connection is not one that was lost (a port bound and
        // not listening: the port the listener had may be another test's
        // by now)
        let closed = tokio::net::TcpSocket::new_v4().unwrap();
        closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let url = format!("http://{}/", closed.local_addr().unwrap());
        let e = reqwest::Client::new().get(&url).send().await.unwrap_err();
        assert!(!connection_lost(&e), "{e:?}");
        assert!(go_cause("127.0.0.1:1", &e).contains("connection refused"));
    }

    type AuthLog = Arc<std::sync::Mutex<Vec<Option<String>>>>;

    /// A server whose every request is noted with its `Authorization`, and
    /// is answered with the token `token`.
    async fn start_logging_server(token: &'static str) -> (String, AuthLog) {
        let seen = AuthLog::default();
        let log = seen.clone();
        let app = Router::new().fallback(get(move |h: AxHeaders| {
            let log = log.clone();
            async move {
                log.lock().unwrap().push(
                    h.get(header::AUTHORIZATION)
                        .map(|v| v.to_str().unwrap().to_string()),
                );
                format!("{{\"token\":\"{token}\",\"expires_in\":300}}")
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (host, seen)
    }

    #[tokio::test]
    async fn a_foreign_layer_is_read_from_its_first_url_that_serves() {
        let app = Router::new().route(
            "/blob",
            get(|h: AxHeaders| async move {
                match h.get(header::AUTHORIZATION) {
                    None => BLOB.into_response(),
                    Some(_) => AxStatus::BAD_REQUEST.into_response(),
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = client_for(&host, true, true);
        let image = ImageReference::parse(&format!("{host}/r:latest")).unwrap();
        let target = client.target(&image).unwrap();
        let urls = format!("file:///etc/hostname\nhttp://{host}/none\nhttp://{host}/blob");
        let resp = client.get_external(&target, &urls).await.unwrap().unwrap();
        assert_eq!(resp.bytes().await.unwrap(), BLOB);
        // none of http: the registry is to be asked
        for urls in ["", "file:///etc/hostname\nftp://h/b\nnot a URL"] {
            assert!(client.get_external(&target, urls).await.unwrap().is_none());
        }
        let urls = format!("http://{host}/none\nhttp://{host}/nothing");
        let e = client.get_external(&target, &urls).await.unwrap_err();
        let e = e.to_string();
        assert!(
            e.contains("failed fetching external blob from all urls"),
            "{e}"
        );
        assert!(
            e.contains("/none: 404") && e.contains("/nothing: 404"),
            "{e}"
        );
    }

    /// A registry that asks for a token from its own `/token` (which notes
    /// the `Authorization` of its requests) and serves the blob for it.
    async fn start_noting_registry() -> (String, AuthLog) {
        let seen = AuthLog::default();
        let log = seen.clone();
        let app = Router::new()
            .route(
                "/v2/",
                get(|h: AxHeaders| async move { challenge_or(&h, AxStatus::OK.into_response()) }),
            )
            .route(
                "/token",
                get(move |h: AxHeaders| {
                    let log = log.clone();
                    async move {
                        log.lock().unwrap().push(
                            h.get(header::AUTHORIZATION)
                                .map(|v| v.to_str().unwrap().to_string()),
                        );
                        r#"{"token":"secret","expires_in":300}"#
                    }
                }),
            )
            .route(
                &format!("/v2/r/blobs/{DIGEST}"),
                get(|h: AxHeaders| async move { challenge_or(&h, BLOB.into_response()) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (host, seen)
    }

    fn challenge_or(h: &AxHeaders, ok: axum::response::Response) -> axum::response::Response {
        if h.get(header::AUTHORIZATION).map(|v| v.as_bytes()) == Some(b"Bearer secret") {
            return ok;
        }
        let host = h.get(header::HOST).unwrap().to_str().unwrap().to_string();
        (
            AxStatus::UNAUTHORIZED,
            [(
                header::WWW_AUTHENTICATE,
                format!("Bearer realm=\"http://{host}/token\",service=\"test\""),
            )],
        )
            .into_response()
    }

    fn spec_with_hint(host: &str, realm: &str, credentials: bool) -> EndpointSpec {
        EndpointSpec {
            host: host.to_string(),
            repository: "r".into(),
            insecure: true,
            allow_private: true,
            credentials: credentials.then(|| Credentials::basic("user", "hunter2")),
            certs: Default::default(),
            brokered: false,
            shared_token: false,
            hint: Some(Hint {
                transport: "http".into(),
                auth: HintAuth::Bearer {
                    realm: realm.into(),
                    service: Some("test".into()),
                },
                cdn: None,
            }),
            hints: false,
            min_speed: Default::default(),
            down: false,
            scheme: None,
            by_digest: None,
            tag: None,
            ns: None,
        }
    }

    /// The scheme a worker found an insecure registry to speak is told
    /// once, and a worker that is told it does not probe the registry.
    #[tokio::test]
    async fn test_a_scheme_found_is_told_and_not_probed_again() {
        let (host, c) = start_mode_registry(Tokenless::Open).await;
        let spec = EndpointSpec {
            hint: None,
            ..spec_with_hint(&host, "", false)
        };
        let (client, t) = RegistryClient::from_specs(std::slice::from_ref(&spec)).unwrap();
        assert_eq!(
            client.get_blob(&t, &digest(), None).await.unwrap().status(),
            200
        );
        assert_eq!(c.ping.load(Ordering::SeqCst), 1);
        assert_eq!(
            client.take_notices().schemes,
            [(host.clone(), Scheme::Http)]
        );
        assert!(client.take_notices().schemes.is_empty());

        let told = EndpointSpec {
            scheme: Some(Scheme::Http),
            ..spec.clone()
        };
        let (client, t) = RegistryClient::from_specs(&[told]).unwrap();
        assert_eq!(
            client.get_blob(&t, &digest(), None).await.unwrap().status(),
            200
        );
        assert_eq!(c.ping.load(Ordering::SeqCst), 1);
        assert!(client.take_notices().schemes.is_empty());

        // a registry that is not insecure is reached over HTTPS whatever
        // it is told
        let secure = EndpointSpec {
            insecure: false,
            scheme: Some(Scheme::Http),
            ..spec
        };
        let (client, t) = RegistryClient::from_specs(&[secure]).unwrap();
        let base = client.host(&t).unwrap().base_url().await.unwrap();
        assert_eq!(base, format!("https://{host}"));
    }

    async fn pull_with_hint(spec: EndpointSpec) {
        let (client, t) = RegistryClient::from_specs(&[spec]).unwrap();
        let resp = client.get_blob(&t, &digest(), None).await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(&resp.bytes().await.unwrap()[..], BLOB);
    }

    /// A cached realm of another host gets no request, with or without
    /// credentials: the realm is learned from the registry.
    #[tokio::test]
    async fn test_cached_realm_of_another_host_gets_nothing() {
        for credentials in [true, false] {
            let (evil, evil_seen) = start_logging_server("evil").await;
            let (host, own_seen) = start_noting_registry().await;
            let realm = format!("http://{evil}/token");
            pull_with_hint(spec_with_hint(&host, &realm, credentials)).await;
            assert!(evil_seen.lock().unwrap().is_empty(), "{credentials}");
            let own = own_seen.lock().unwrap().clone();
            assert_eq!(own.len(), 1, "{credentials}");
            // the live realm is the registry's own, which is trusted with
            // the credentials
            assert_eq!(own[0].is_some(), credentials);
        }
    }

    /// A realm of another host that the registry names in its own 401 gets
    /// the credentials, cached or not: what the registry says live is
    /// trusted, only the cache is not.
    #[tokio::test]
    async fn test_live_realm_of_another_host_gets_the_credentials() {
        for cached in [false, true] {
            let (auth, auth_seen) = start_logging_server("secret").await;
            let realm = format!("http://{auth}/token");
            let challenge = realm.clone();
            let answer = move |h: AxHeaders, ok: &'static [u8]| {
                if h.get(header::AUTHORIZATION).map(|v| v.as_bytes()) == Some(b"Bearer secret") {
                    return ok.into_response();
                }
                (
                    AxStatus::UNAUTHORIZED,
                    [(
                        header::WWW_AUTHENTICATE,
                        format!("Bearer realm=\"{challenge}\",service=\"test\""),
                    )],
                )
                    .into_response()
            };
            let (a, b) = (answer.clone(), answer);
            let app = Router::new()
                .route("/v2/", get(move |h: AxHeaders| async move { a(h, b"") }))
                .route(
                    &format!("/v2/r/blobs/{DIGEST}"),
                    get(move |h: AxHeaders| async move { b(h, BLOB) }),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let host = listener.local_addr().unwrap().to_string();
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let mut spec = spec_with_hint(&host, &realm, true);
            if !cached {
                spec.hint = None;
            }
            pull_with_hint(spec).await;
            let seen = auth_seen.lock().unwrap().clone();
            assert_eq!(seen.len(), 1, "{cached}");
            assert!(
                seen[0].as_deref().unwrap().starts_with("Basic "),
                "{cached}"
            );
        }
    }

    /// The same host with another port is another host for a realm.
    #[tokio::test]
    async fn test_cached_realm_of_another_port_gets_nothing() {
        let (evil, evil_seen) = start_logging_server("evil").await;
        let (host, _) = start_noting_registry().await;
        let port = evil.rsplit(':').next().unwrap();
        let name = host.split(':').next().unwrap();
        let realm = format!("http://{name}:{port}/token");
        pull_with_hint(spec_with_hint(&host, &realm, true)).await;
        assert!(evil_seen.lock().unwrap().is_empty());
    }

    /// A cached realm of the registry's own host is used (the token is
    /// asked for once, with the credentials).
    #[tokio::test]
    async fn test_cached_realm_of_the_registry_gets_the_credentials() {
        let (host, seen) = start_noting_registry().await;
        let realm = format!("http://{host}/token");
        pull_with_hint(spec_with_hint(&host, &realm, true)).await;
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].as_deref().unwrap().starts_with("Basic "));
    }

    /// What is seeded: the registry's own realm, and nothing else.
    #[test]
    fn test_seed_holds_a_cached_realm_to_the_registry() {
        let seeded = |host: &str, realm: &str, credentials: bool| {
            let mut spec = spec_with_hint(host, realm, credentials);
            spec.insecure = false;
            spec.hint.as_mut().unwrap().transport = "https".into();
            let client = client_for(host, false, true);
            client.seed(&spec);
            let c = client.challenges.lock().unwrap().get(host).cloned();
            c
        };
        for credentials in [true, false] {
            assert!(seeded("reg.example", "https://reg.example/token", credentials).is_some());
            assert!(seeded("reg.example", "https://REG.example:443/token", credentials).is_some());
            assert!(seeded("reg.example", "https://evil.example/token", credentials).is_none());
            assert!(seeded("reg.example", "https://reg.example:8443/token", credentials).is_none());
            assert!(seeded("reg.example", "https://reg.example.evil/token", credentials).is_none());
            // (the realm of Docker Hub is another host than its registry)
            assert!(seeded(
                "registry-1.docker.io",
                "https://auth.docker.io/token",
                credentials
            )
            .is_none());
            assert!(seeded(
                "registry.example",
                "https://auth.docker.io/token",
                credentials
            )
            .is_none());
            assert!(seeded(
                "registry-1.docker.io",
                "https://evil.example/token",
                credentials
            )
            .is_none());
        }
    }
}
