// SPDX-License-Identifier: Apache-2.0
//! Where the registry sent the workers for a blob, and the CDN it is known to use.

use super::Pool;
use std::sync::Arc;
use std::time::Duration;
use velarx_base::sync::Locked;
use velarx_registry::target::EndpointSpec;
use velarx_types::digest::Digest;

/// How long the address a worker was sent to for a blob is given to the
/// others (the signed URLs of the CDNs of registries last minutes), and how
/// many blobs are kept.
const REDIRECT_KEPT: Duration = Duration::from_secs(120);
const REDIRECTS_KEPT: usize = 64;

/// `host[:port]` of an address.
fn authority_of(url: &reqwest::Url) -> Option<String> {
    let host = url.host_str()?;
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

impl Pool {
    /// Where the blobs of the registry come from, as far as it is known:
    /// where the registry sent a blob in this pull, else the hint of the
    /// registry (the scheme and `host[:port]`).  Never the registry itself.
    pub(super) fn cdn(&self) -> Option<(String, String)> {
        let registry = self.endpoints.first().filter(|e| e.hints)?;
        let told = self
            .redirects
            .locked()
            .values()
            .filter(|(_, at)| at.elapsed() < REDIRECT_KEPT)
            .max_by_key(|(_, at)| *at)
            .and_then(|(url, _)| reqwest::Url::parse(url).ok())
            .filter(|url| matches!(url.scheme(), "https" | "http"))
            .and_then(|url| Some((url.scheme().to_string(), authority_of(&url)?)))
            .filter(|(_, cdn)| *cdn != registry.host);
        told.or_else(|| {
            let hint = registry.hint.as_ref()?;
            Some((hint.transport.clone(), hint.cdn.clone()?))
        })
        .filter(|(_, cdn)| *cdn != registry.host)
    }

    /// The endpoints a worker is told about: the hint of the first has the
    /// CDN this pool knows, the insecure ones the scheme a worker found.
    pub(super) fn endpoints_for_a_worker(&self) -> Vec<EndpointSpec> {
        let mut endpoints = self.endpoints.clone();
        let schemes = self.schemes.locked();
        for e in &mut endpoints {
            e.scheme = schemes.get(&e.host).copied();
        }
        drop(schemes);
        let last = endpoints.len().saturating_sub(1);
        let down = self.down.locked();
        for e in endpoints.iter_mut().take(last) {
            e.down = down
                .get(&e.host)
                .is_some_and(|since| since.elapsed() < velarx_registry::client::DOWN_FOR);
        }
        drop(down);
        if let (Some(first), Some((scheme, cdn))) = (endpoints.first_mut(), self.cdn()) {
            let hint = first
                .hint
                .get_or_insert_with(|| velarx_registry::hints::Hint {
                    transport: if first.insecure {
                        scheme
                    } else {
                        "https".into()
                    },
                    auth: velarx_registry::hints::Auth::None,
                    cdn: None,
                });
            hint.cdn = Some(cdn);
        }
        endpoints
    }

    /// Where a worker was sent for the blob `digest` not long ago.
    pub(super) fn redirect_for(&self, digest: &Digest) -> Option<String> {
        let redirects = self.redirects.locked();
        let (url, at) = redirects.get(digest)?;
        (at.elapsed() < REDIRECT_KEPT).then(|| url.clone())
    }

    /// The endpoint `endpoint` (a mirror may be one of the fallbacks) sent a
    /// blob to `url`: its host is kept as the CDN of that endpoint when it is
    /// another host.
    fn note_cdn(&self, endpoint: usize, url: &str) {
        let (Some(store), Some(registry)) = (self.hints.get(), self.endpoints.get(endpoint)) else {
            return;
        };
        let Ok(url) = reqwest::Url::parse(url) else {
            return;
        };
        let (true, Some(cdn)) = (matches!(url.scheme(), "https" | "http"), authority_of(&url))
        else {
            return;
        };
        if cdn == registry.host {
            return;
        }
        let mut told = self.cdn_told.locked();
        if told.get(&endpoint) == Some(&cdn) {
            return;
        }
        let transport = if registry.insecure {
            url.scheme()
        } else {
            "https"
        };
        store.learn_cdn(&registry.host, transport, &cdn);
        told.insert(endpoint, cdn);
    }

    /// A worker was sent to `url` for the blob `digest` by the endpoint
    /// number `endpoint`.  Only what the first endpoint sent is where the
    /// next workers connect in advance and go for that blob.
    pub(super) fn note_redirect(self: &Arc<Self>, digest: &Digest, url: String, endpoint: usize) {
        self.note_cdn(endpoint, &url);
        if endpoint != 0 {
            return;
        }
        {
            let mut redirects = self.redirects.locked();
            if redirects.len() >= REDIRECTS_KEPT && !redirects.contains_key(digest) {
                redirects.retain(|_, (_, at)| at.elapsed() < REDIRECT_KEPT);
                if redirects.len() >= REDIRECTS_KEPT {
                    return;
                }
            }
            redirects.insert(*digest, (url.clone(), std::time::Instant::now()));
        }
    }
}
