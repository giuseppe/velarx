// SPDX-License-Identifier: Apache-2.0
//! HTTP transport for registries.
//!
//! One [`HostTransport`] per registry host: its own connection pool (HTTP/2
//! when the server speaks it, connections reused by all the requests of the
//! process), the TLS trust and client certificate configured for the host in
//! `certs.d`, and the scheme: registries marked `insecure` in
//! `registries.conf` (or every registry with `--tls-verify=false`) skip the
//! certificate checks and may be reached over plain HTTP, tried after HTTPS
//! like containers/image does.  The flag is the registry's, and so wide as
//! its requests: the client of a host is also the one of the token endpoint
//! the registry names and of the CDN it redirects a blob to, so those are
//! reached without certificate checks too (and with the client certificate
//! of the registry).
//!
//! The directories searched for `<dir>/<host[:port]>/` are
//! `/etc/velarx/certs.d`, `/etc/docker/certs.d` and, rootless,
//! `$XDG_CONFIG_HOME/velarx/certs.d` (`~/.config` without it).  In them `*.crt` files are CA
//! certificates added to the system roots, and a `*.cert` file with the
//! `*.key` file of the same name is a client certificate.

use super::netpolicy::Policy;
use reqwest::{Certificate, Identity};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{debug, warn};
use velarx_base::sync::Locked;
use velarx_types::{ImageError, ImageResult};

use super::certs::RawCerts;
use super::target::Endpoint;

/// How long to wait for a connection (and TLS handshake) to be established.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// A transfer that makes no progress for this long fails.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Entries kept by the redirect cache.
const REDIRECT_CACHE_SIZE: usize = 64;

/// What `certs.d/<host>` holds.
#[derive(Default, Clone)]
pub struct HostCerts {
    pub ca: Vec<Certificate>,
    pub identity: Option<Identity>,
}

impl HostCerts {
    /// The certificates in PEM files.
    pub fn from_raw(raw: &RawCerts) -> ImageResult<Self> {
        let mut certs = HostCerts::default();
        for pem in &raw.ca {
            certs.ca.extend(
                Certificate::from_pem_bundle(pem.as_bytes())
                    .map_err(|e| ImageError::Registry(format!("invalid CA certificate: {e}")))?,
            );
        }
        if let (Some(cert), Some(key)) = (&raw.cert, &raw.key) {
            let key = pkcs8(key).map_err(ImageError::Registry)?;
            certs.identity = Some(
                Identity::from_pkcs8_pem(cert.as_bytes(), &key).map_err(|e| {
                    ImageError::Registry(format!("invalid client certificate: {e}"))
                })?,
            );
        }
        Ok(certs)
    }
}

/// A private key in PEM as PKCS#8: the key may be in the PKCS#1 or the SEC1
/// form, with text or `EC PARAMETERS` before it.  An encrypted key is an
/// error (the callback gives no password, so nothing asks on the terminal).
fn pkcs8(key: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let unreadable =
        || "the key of the client certificate cannot be read (an encrypted key is not supported)";
    let key = openssl::pkey::PKey::private_key_from_pem_callback(key.as_bytes(), |_| Ok(0))
        .map_err(|_| unreadable())?;
    key.private_key_to_pem_pkcs8()
        .map(zeroize::Zeroizing::new)
        .map_err(|_| unreadable().to_string())
}

pub use super::target::Scheme;

/// Names whose addresses were checked before a connection in advance, and
/// that the connections to them are made to (so that the name is resolved
/// once: what is checked is what is connected to).  A name stays for as long
/// as one of the connections in advance that pinned it is being made.
#[derive(Default)]
pub struct Pinned {
    names: Mutex<HashMap<String, (Vec<std::net::SocketAddr>, usize)>>,
}

/// The pin of a name, undone when it is dropped.
pub struct Pin {
    pinned: Arc<Pinned>,
    name: String,
}

impl Drop for Pin {
    fn drop(&mut self) {
        let mut names = self.pinned.names.locked();
        if let Some(entry) = names.get_mut(&self.name) {
            entry.1 -= 1;
            if entry.1 == 0 {
                names.remove(&self.name);
            }
        }
    }
}

/// The resolver of the clients: the system's, but for the names pinned.
struct PinResolver(Arc<Pinned>, Arc<Policy>);

impl reqwest::dns::Resolve for PinResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let name = name.as_str().to_ascii_lowercase();
        let policy = self.1.clone();
        let pinned = self
            .0
            .names
            .locked()
            .get(&name)
            .map(|(addrs, _)| addrs.clone());
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = match pinned {
                Some(addrs) => addrs,
                None => {
                    let addrs = super::netpolicy::lookup(&name, 0).await?;
                    policy.filter(&name, addrs)?
                }
            };
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Connection state of one registry host.
pub struct HostTransport {
    pub host: String,
    pub insecure: bool,
    certs: HostCerts,
    /// Built when the first request is made: a process that only describes
    /// the registry to another one never needs it.
    client: std::sync::OnceLock<Result<reqwest::Client, String>>,
    scheme: tokio::sync::OnceCell<Scheme>,
    /// The scheme was told, or came from who found it out
    scheme_told: std::sync::atomic::AtomicBool,
    pinned: Arc<Pinned>,
    policy: Arc<Policy>,
    /// The registry refused a `Content-Range` on an upload: its pieces go
    /// without one (streamed, appended in order)
    pub no_content_range: std::sync::atomic::AtomicBool,
}

impl HostTransport {
    fn new(host: &str, insecure: bool, allow_private: bool, certs: HostCerts) -> Self {
        Self {
            host: host.to_string(),
            insecure,
            certs,
            client: std::sync::OnceLock::new(),
            scheme: tokio::sync::OnceCell::new(),
            scheme_told: std::sync::atomic::AtomicBool::new(false),
            pinned: Arc::default(),
            policy: Arc::new(Policy::new(host, allow_private)),
            no_content_range: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn build_client(&self) -> Result<reqwest::Client, String> {
        self.builder()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(PinResolver(
                self.pinned.clone(),
                self.policy.clone(),
            )))
            .build()
            .map_err(|e| format!("cannot create the HTTP client: {e}"))
    }

    /// A client for the `urls` of a foreign layer, as containers/image asks
    /// them: with the TLS settings of the registry, to whatever address,
    /// following redirects.
    pub(crate) fn foreign_client(&self) -> ImageResult<reqwest::Client> {
        self.builder()
            .dns_resolver(Arc::new(super::netpolicy::Names))
            .build()
            .map_err(|e| ImageError::Registry(format!("cannot create the HTTP client: {e}")))
    }

    /// What the two clients share.
    fn builder(&self) -> reqwest::ClientBuilder {
        let certs = self.certs.clone();
        let insecure = self.insecure;
        let mut builder = reqwest::Client::builder()
            .user_agent("velarx/1.0")
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .tcp_nodelay(true)
            .pool_max_idle_per_host(16)
            // Blobs are large: the default HTTP/2 flow control windows
            // (64 KiB) would stall the transfers on every round trip.
            .http2_initial_stream_window_size(8 * 1024 * 1024)
            .http2_initial_connection_window_size(32 * 1024 * 1024);
        for ca in certs.ca {
            builder = builder.add_root_certificate(ca);
        }
        if let Some(identity) = certs.identity {
            builder = builder.identity(identity);
        }
        if insecure {
            builder = builder
                .danger_accept_invalid_certs(true)
                .danger_accept_invalid_hostnames(true);
        }
        builder
    }

    /// The HTTP client of this host (connections are pooled and shared by
    /// all its clones).
    pub fn client(&self) -> ImageResult<&reqwest::Client> {
        self.client
            .get_or_init(|| self.build_client())
            .as_ref()
            .map_err(|e| ImageError::Registry(e.clone()))
    }

    /// Make the connections to `name` go to `addrs` (already checked) until
    /// the pin is dropped.
    pub fn pin(&self, name: &str, addrs: Vec<std::net::SocketAddr>) -> Pin {
        let name = name.to_ascii_lowercase();
        let mut names = self.pinned.names.locked();
        let entry = names.entry(name.clone()).or_insert((Vec::new(), 0));
        entry.0 = addrs;
        entry.1 += 1;
        Pin {
            pinned: self.pinned.clone(),
            name,
        }
    }

    /// Refuse a URL that a registry gave (a token realm, a redirect) when it
    /// is a private address and the registry is not on one.
    pub fn check_url(&self, url: &reqwest::Url) -> ImageResult<()> {
        self.policy.check_url(url).map_err(ImageError::Registry)
    }

    /// Whether the registry may send the client to private addresses (see
    /// `Policy::private_allowed`).
    pub fn private_allowed(&self) -> bool {
        self.policy.private_allowed()
    }

    /// How many names are pinned.
    #[cfg(test)]
    pub fn pinned_names(&self) -> usize {
        self.pinned.names.locked().len()
    }

    /// The scheme to use.  A secure registry is reached over HTTPS only; an
    /// insecure one is probed once, HTTPS first, and falls back to HTTP when
    /// the HTTPS connection cannot be established.
    pub async fn scheme(&self) -> ImageResult<Scheme> {
        if !self.insecure {
            return Ok(Scheme::Https);
        }
        self.scheme
            .get_or_try_init(|| async {
                let https = format!("https://{}/v2/", self.host);
                match self.client()?.get(&https).send().await {
                    Ok(_) => Ok(Scheme::Https),
                    Err(https_err) => {
                        debug!(
                            "{} does not speak HTTPS ({}), trying HTTP",
                            self.host, https_err
                        );
                        let http = format!("http://{}/v2/", self.host);
                        match self.client()?.get(&http).send().await {
                            Ok(_) => Ok(Scheme::Http),
                            Err(_) => Err(https_err.into()),
                        }
                    }
                }
            })
            .await
            .copied()
    }

    /// Take `scheme` as the one an insecure host speaks (another process
    /// found it out): the host is not probed.
    pub fn know_scheme(&self, scheme: Scheme) {
        if self.insecure && self.scheme.set(scheme).is_ok() {
            self.scheme_told
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// The scheme the probe found, once.
    fn untold_scheme(&self) -> Option<Scheme> {
        let scheme = *self.scheme.get()?;
        (!self
            .scheme_told
            .swap(true, std::sync::atomic::Ordering::Relaxed))
        .then_some(scheme)
    }

    /// `scheme://host`.
    pub async fn base_url(&self) -> ImageResult<String> {
        Ok(format!("{}://{}", self.scheme().await?.as_str(), self.host))
    }
}

/// Where a registry redirected a blob to (typically the signed URL of a
/// CDN), for the requests that follow: it saves the round trip to the
/// registry and its redirect.  Bounded, the oldest entry is replaced.  A
/// client keeps one for the credentials it has: the URL is a signed answer
/// to the caller that was asked.
#[derive(Default)]
pub struct RedirectCache {
    entries: Mutex<VecDeque<(String, String)>>,
}

impl RedirectCache {
    pub fn get(&self, key: &str) -> Option<String> {
        let entries = self.entries.locked();
        entries
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, u)| u.clone())
    }

    pub fn put(&self, key: &str, url: &str) {
        let mut entries = self.entries.locked();
        entries.retain(|(k, _)| k != key);
        if entries.len() >= REDIRECT_CACHE_SIZE {
            entries.pop_front();
        }
        entries.push_back((key.to_string(), url.to_string()));
    }

    pub fn drop_key(&self, key: &str) {
        self.entries.locked().retain(|(k, _)| k != key);
    }
}

/// The transports of all the registries a process talks to.
#[derive(Default)]
pub struct Transport {
    hosts: Mutex<HashMap<String, Arc<HostTransport>>>,
}

impl Transport {
    /// The transport of the host of `endpoint` with the certificates
    /// `certs`, made on first use.
    pub fn host(&self, endpoint: &Endpoint, certs: &RawCerts) -> ImageResult<Arc<HostTransport>> {
        let (host, insecure, allow_private) =
            (&endpoint.host, endpoint.insecure, endpoint.allow_private);
        let key = format!("{host}#{}{}", insecure as u8, allow_private as u8);
        let mut hosts = self.hosts.locked();
        if let Some(h) = hosts.get(&key) {
            return Ok(h.clone());
        }
        let certs = HostCerts::from_raw(certs).map_err(|e| {
            warn!("Cannot use the certificates of {}: {}", host, e);
            e
        })?;
        let transport = Arc::new(HostTransport::new(host, insecure, allow_private, certs));
        hosts.insert(key, transport.clone());
        Ok(transport)
    }

    /// The schemes the insecure hosts were found to speak since the last
    /// call.
    pub fn untold_schemes(&self) -> Vec<(String, Scheme)> {
        self.hosts
            .locked()
            .values()
            .filter_map(|h| Some((h.host.clone(), h.untold_scheme()?)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::asn1::Asn1Time;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::{PKey, Private};
    use openssl::rsa::Rsa;
    use openssl::symm::Cipher;
    use openssl::x509::{X509Builder, X509NameBuilder};

    fn cert_of(key: &PKey<Private>) -> String {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "client").unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(key).unwrap();
        b.set_not_before(&Asn1Time::from_unix(1_000_000_000).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(3).unwrap())
            .unwrap();
        b.sign(key, MessageDigest::sha256()).unwrap();
        String::from_utf8(b.build().to_pem().unwrap()).unwrap()
    }

    fn identity(key: &PKey<Private>, key_pem: String) -> ImageResult<HostCerts> {
        HostCerts::from_raw(&RawCerts {
            ca: vec![],
            cert: Some(cert_of(key)),
            key: Some(key_pem),
        })
    }

    #[test]
    fn a_pkcs1_key_is_a_client_key() {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let pem = String::from_utf8(key.rsa().unwrap().private_key_to_pem().unwrap()).unwrap();
        assert!(pem.contains("BEGIN RSA PRIVATE KEY"));
        assert!(identity(&key, pem).unwrap().identity.is_some());
    }

    #[test]
    fn a_sec1_key_with_parameters_is_a_client_key() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let key = PKey::from_ec_key(ec.clone()).unwrap();
        let pem = format!(
            "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n{}",
            String::from_utf8(ec.private_key_to_pem().unwrap()).unwrap()
        );
        assert!(pem.contains("BEGIN EC PRIVATE KEY"));
        assert!(identity(&key, format!("some text\n{pem}"))
            .unwrap()
            .identity
            .is_some());
    }

    #[test]
    fn a_pkcs8_key_stays_a_client_key() {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let pem = String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        assert!(identity(&key, pem).unwrap().identity.is_some());
    }

    #[test]
    fn an_encrypted_key_is_an_error_that_asks_nothing() {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let pem = String::from_utf8(
            key.private_key_to_pem_pkcs8_passphrase(Cipher::aes_128_cbc(), b"secret")
                .unwrap(),
        )
        .unwrap();
        let err = match identity(&key, pem) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("an encrypted key was taken"),
        };
        assert!(err.contains("an encrypted key is not supported"), "{err}");
    }

    #[test]
    fn test_invalid_ca_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("r:5000");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(
            d.join("ca.crt"),
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let raw = crate::target::load_certs_dir(tmp.path(), "r:5000")
            .unwrap()
            .unwrap();
        assert!(HostCerts::from_raw(&raw).is_err());
    }

    #[test]
    fn test_redirect_cache_is_bounded() {
        let cache = RedirectCache::default();
        for i in 0..REDIRECT_CACHE_SIZE + 10 {
            cache.put(&format!("k{i}"), &format!("http://cdn/{i}"));
        }
        assert!(cache.get("k0").is_none());
        assert_eq!(
            cache
                .get(&format!("k{}", REDIRECT_CACHE_SIZE + 9))
                .as_deref(),
            Some(&*format!("http://cdn/{}", REDIRECT_CACHE_SIZE + 9))
        );
        cache.put("k100", "http://a");
        cache.put("k100", "http://b");
        assert_eq!(cache.get("k100").as_deref(), Some("http://b"));
        cache.drop_key("k100");
        assert!(cache.get("k100").is_none());
    }
}
