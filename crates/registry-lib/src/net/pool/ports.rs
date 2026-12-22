// SPDX-License-Identifier: Apache-2.0
//! The TCP ports a worker may connect to.

use velarx_content::list::ENVIRONMENT;
use velarx_registry::target::EndpointSpec;
use velarx_xchg_core as xchg;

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
/// of what its hint names (the token service, the host of its blobs).  A
/// hint is the word of a registry, as what a worker is refused is: its port
/// counts only when 80, 443, from 1024 on, or the endpoint's own.
fn endpoint_ports(endpoints: &[EndpointSpec]) -> impl Iterator<Item = u16> + '_ {
    endpoints.iter().flat_map(|e| {
        let own = authority_port(&e.host);
        let hint = e.hint.as_ref();
        let realm = hint.and_then(|h| match &h.auth {
            velarx_registry::hints::Auth::Bearer { realm, .. } => {
                reqwest::Url::parse(realm).ok()?.port_or_known_default()
            }
            _ => None,
        });
        let cdn = hint.and_then(|h| authority_port(h.cdn.as_deref()?));
        let told = [realm, cdn]
            .into_iter()
            .flatten()
            .filter(move |p| WEB_PORTS.contains(p) || xchg::port_on_request(*p) || Some(*p) == own);
        own.into_iter().chain(told)
    })
}

/// How many ports of `endpoint` a registry told that count against the two
/// it may be sent to: those of its hints that are from 1024 on and are not
/// its own.
pub(super) fn ports_told(endpoint: &EndpointSpec) -> usize {
    let mut told: Vec<u16> = endpoint_ports(std::slice::from_ref(endpoint))
        .filter(|p| xchg::port_on_request(*p) && Some(*p) != authority_port(&endpoint.host))
        .collect();
    told.sort_unstable();
    told.dedup();
    told.len()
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

#[cfg(test)]
mod tests {
    use super::*;
    use velarx_registry::hints::{Auth, Hint};

    fn spec(host: &str, realm: &str, cdn: Option<&str>) -> EndpointSpec {
        EndpointSpec {
            host: host.into(),
            repository: "r".into(),
            insecure: false,
            allow_private: false,
            credentials: None,
            certs: Default::default(),
            brokered: false,
            shared_token: false,
            hint: Some(Hint {
                transport: "https".into(),
                auth: Auth::Bearer {
                    realm: realm.into(),
                    service: None,
                },
                cdn: cdn.map(String::from),
            }),
            hints: true,
            min_speed: Default::default(),
            scheme: None,
            down: false,
            by_digest: None,
            tag: None,
            ns: None,
        }
    }

    fn ports_of(endpoints: &[EndpointSpec]) -> Vec<u16> {
        endpoint_ports(endpoints).collect()
    }

    /// A hint is the word of a registry: a port below 1024 that is not 80
    /// or 443, nor the endpoint's own, opens nothing; one from 1024 on does.
    #[test]
    fn a_hint_opens_the_ports_the_rule_allows() {
        let low = spec(
            "r.example",
            "https://auth.example:22/token",
            Some("c.example:25"),
        );
        assert!(ports_of(&[low]).is_empty());
        let web = spec(
            "r.example",
            "https://auth.example/token",
            Some("c.example:80"),
        );
        assert_eq!(ports_of(&[web]), [443, 80]);
        let high = spec(
            "r.example",
            "https://auth.example:5001/t",
            Some("c.example:9000"),
        );
        assert_eq!(ports_of(&[high]), [5001, 9000]);
        let own = spec(
            "r.example:444",
            "https://r.example:444/t",
            Some("c.example:445"),
        );
        assert_eq!(ports_of(&[own]), [444, 444]);
        let own_low = spec(
            "r.example:22",
            "https://r.example:22/t",
            Some("c.example:23"),
        );
        assert_eq!(ports_of(&[own_low]), [22, 22]);
    }
}
