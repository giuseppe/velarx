// SPDX-License-Identifier: Apache-2.0
//! The TCP ports a worker may connect to.

use velarx_content::list::ENVIRONMENT;
use velarx_registry::target::EndpointSpec;

/// The TCP ports of HTTPS and HTTP: a registry named without a port, the
/// hosts it sends the client to (its token service, the CDN of its blobs).
const WEB_PORTS: [u16; 2] = [443, 80];

/// The port `authority` (`host:port`, `[v6]:port`, `host`) names.
pub(crate) fn authority_port(authority: &str) -> Option<u16> {
    let rest = match authority.strip_prefix('[') {
        Some(v6) => v6.split_once(']')?.1,
        None => match authority.rsplit_once(':') {
            Some((host, _)) if host.contains(':') => return None,
            Some(_) => &authority[authority.rfind(':')?..],
            None => return None,
        },
    };
    rest.strip_prefix(':')?.parse().ok().filter(|p| *p != 0)
}

/// The ports of the proxies of the environment the workers get
/// ([`ENVIRONMENT`]).
pub(super) fn proxy_ports() -> Vec<u16> {
    ENVIRONMENT
        .iter()
        .filter(|n| {
            n.to_ascii_lowercase().ends_with("_proxy") && !n.eq_ignore_ascii_case("no_proxy")
        })
        .filter_map(|n| std::env::var(n).ok())
        .filter(|v| !v.is_empty())
        .filter_map(|v| {
            let url = if v.contains("://") {
                v
            } else {
                format!("http://{v}")
            };
            reqwest::Url::parse(&url).ok()?.port_or_known_default()
        })
        .collect()
}

/// The ports the workers of `endpoints` are sent to: of each endpoint and
/// of what its hint names (the token service, the host of its blobs).
fn endpoint_ports(endpoints: &[EndpointSpec]) -> impl Iterator<Item = u16> + '_ {
    endpoints.iter().flat_map(|e| {
        let hint = e.hint.as_ref();
        let realm = hint.and_then(|h| match &h.auth {
            velarx_registry::hints::Auth::Bearer { realm, .. } => {
                reqwest::Url::parse(realm).ok()?.port_or_known_default()
            }
            _ => None,
        });
        let cdn = hint.and_then(|h| authority_port(h.cdn.as_deref()?));
        [authority_port(&e.host), realm, cdn].into_iter().flatten()
    })
}

/// The TCP ports a worker for `endpoints` may connect to (its Landlock
/// rules): 443 and 80, the ports the endpoints and their hints name, those
/// of the proxies.  A registry that sends the client to a host on
/// another port (a token service, a CDN) the hints do not know is not
/// reached.
pub fn connect_ports(endpoints: &[EndpointSpec]) -> Vec<u16> {
    let mut ports: Vec<u16> = WEB_PORTS.to_vec();
    ports.extend(endpoint_ports(endpoints));
    ports.extend(proxy_ports());
    ports.sort_unstable();
    ports.dedup();
    ports
}
