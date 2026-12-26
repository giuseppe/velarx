// SPDX-License-Identifier: Apache-2.0
//! The defaults of the containers (`default_ulimits` and the like of the
//! configuration), given to a request where it says nothing: the command
//! line, the REST API and the CRI all make their containers here.  What a
//! container was made with is kept with it: a later change of the
//! configuration is for new containers.

use super::*;
use velarx_config::ContainersConfig;

impl ContainerService {
    /// Complete `req` with the defaults of the configuration.  A request that
    /// has them already stays as it is.
    pub fn apply_defaults(&self, req: &mut CreateContainerRequest) -> ContainerResult<()> {
        apply(&self.containers_config, self.default_stop_timeout, req)
            .map_err(ContainerError::InvalidArgument)
    }

    /// The DNS settings of the configuration, for a container whose network is
    /// planned (`etc`) and that has a resolv.conf of its own.
    pub(super) fn apply_default_dns(
        &self,
        etc: &crate::network::engine::EtcInfo,
        req: &mut CreateContainerRequest,
    ) {
        apply_dns(&self.containers_config, etc, req);
    }

    /// The variables of the configuration for the container of `req`: under
    /// those of its image, so not a part of the request.  The RUN steps of a
    /// build have the proxy variables alone, which the build gives them.
    pub(super) fn default_env(&self, req: &CreateContainerRequest) -> ContainerResult<Vec<String>> {
        if req.restored || req.build_hold.is_some() || req.unsetenv_all {
            return Ok(Vec::new());
        }
        self.containers_config
            .env_vars()
            .map_err(ContainerError::InvalidArgument)
    }
}

/// The variables of `env`, the environment of a container, that it has from
/// `defaults`, those of the configuration, and neither its image nor its
/// request sets: what a container made again from its request has to be
/// given, where the configuration may say something else.
pub(super) fn env_of_defaults(
    defaults: &[String],
    image: &[String],
    user: &[String],
    env: &[String],
) -> Vec<String> {
    let name = |e: &String| e.split('=').next().unwrap_or_default().to_string();
    let has = |list: &[String], n: &str| list.iter().any(|e| e.contains('=') && name(e) == n);
    let ours = |e: &&String| {
        let n = name(e);
        has(defaults, &n) && !has(image, &n) && !has(user, &n)
    };
    env.iter().filter(ours).cloned().collect()
}

fn apply(
    conf: &ContainersConfig,
    stop_timeout: Option<u32>,
    req: &mut CreateContainerRequest,
) -> Result<(), String> {
    if req.restored {
        return Ok(());
    }
    req.stop_timeout = req.stop_timeout.or(stop_timeout);
    // (the RUN steps of a build have these too, as buildah's)
    let limits = conf.ulimits()?;
    let same = |a: &Ulimit, b: &Ulimit| rlimit_type(&a.name).ok() == rlimit_type(&b.name).ok();
    for (i, limit) in limits.iter().enumerate() {
        // (of a name listed twice the last counts, as with --ulimit)
        let later = &limits[i + 1..];
        if !later.iter().chain(&req.ulimits).any(|u| same(u, limit)) {
            req.ulimits.push(limit.clone());
        }
    }
    for (key, value) in conf.sysctls()? {
        let own = sysctl_namespace(&key).is_some_and(|ns| owns_sysctls_of(req, ns));
        if own && !req.sysctls.keys().any(|k| k.replace('/', ".") == key) {
            req.sysctls.insert(key, value);
        }
    }
    let given =
        req.shm_size.is_some() || req.resources.as_ref().is_some_and(|r| r.shm_size.is_some());
    let own_shm = matches!(
        req.ipc_mode,
        NsMode::Default | NsMode::Private | NsMode::Shareable
    );
    if own_shm && !given {
        req.shm_size = conf.shm_bytes()?;
    }
    // (buildah's RUN steps have the umask 0022 and the zone of the image)
    if req.build_hold.is_none() {
        let set = |s: &String| Some(s.clone()).filter(|s| !s.is_empty());
        req.timezone = req.timezone.take().or_else(|| set(&conf.tz));
        req.umask = req.umask.take().or_else(|| set(&conf.umask));
    }
    Ok(())
}

fn apply_dns(
    conf: &ContainersConfig,
    etc: &crate::network::engine::EtcInfo,
    req: &mut CreateContainerRequest,
) {
    // (none has the resolv.conf of its image, one that joins the network of
    // another that one's)
    if req.restored || req.has_network_mode(&NetworkMode::Off) || req.joins_network_of_container() {
        return;
    }
    // (the name server of the network knows the names of its containers)
    let networks_own = !etc.nameservers.is_empty() && !etc.keep_host_servers;
    if req.dns.is_empty() && !networks_own {
        req.dns = conf.dns_servers.clone();
    }
    if req.dns_search.is_empty() {
        req.dns_search = conf.dns_searches.clone();
    }
    if req.dns_options.is_empty() {
        req.dns_options = conf.dns_options.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf() -> ContainersConfig {
        ContainersConfig {
            default_ulimits: vec!["nofile=1000:2000".into(), "core=0".into()],
            default_sysctls: vec![
                "net.ipv4.ip_default_ttl=99".into(),
                "kernel.msgmax=9000".into(),
            ],
            shm_size: "1m".into(),
            tz: "UTC".into(),
            umask: "0077".into(),
            ..Default::default()
        }
    }

    /// The request `f` makes, with the defaults.
    fn made(f: impl FnOnce(&mut CreateContainerRequest)) -> CreateContainerRequest {
        let mut req = CreateContainerRequest::default();
        f(&mut req);
        apply(&conf(), Some(7), &mut req).unwrap();
        let once = serde_json::to_value(&req).unwrap();
        apply(&conf(), Some(7), &mut req).unwrap();
        assert_eq!(serde_json::to_value(&req).unwrap(), once, "applied twice");
        req
    }

    fn sysctls(req: &CreateContainerRequest) -> Vec<(&str, &str)> {
        req.sysctls
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    #[test]
    fn with_no_key_set_a_request_stays_as_it_is() {
        let mut req = CreateContainerRequest::default();
        apply(&ContainersConfig::default(), None, &mut req).unwrap();
        assert_eq!(
            serde_json::to_value(&req).unwrap(),
            serde_json::to_value(CreateContainerRequest::default()).unwrap()
        );
    }

    #[test]
    fn a_container_made_from_a_checkpoint_takes_no_default() {
        let req = made(|r| r.restored = true);
        assert!(req.ulimits.is_empty() && req.sysctls.is_empty() && req.shm_size.is_none());
    }

    #[test]
    fn the_kept_request_has_the_default_variables_the_container_got() {
        let list = |l: &[&str]| l.iter().map(|e| e.to_string()).collect::<Vec<_>>();
        let defaults = list(&["I=conf", "U=conf", "C=conf", "GONE=conf"]);
        let kept = env_of_defaults(
            &defaults,
            &list(&["I=image", "PATH=/bin"]),
            &list(&["U=user"]),
            // (GONE: --unsetenv)
            &list(&["I=image", "PATH=/bin", "C=conf", "U=user", "HOSTNAME=h"]),
        );
        assert_eq!(kept, ["C=conf"]);
        assert!(env_of_defaults(&[], &[], &[], &defaults).is_empty());
    }

    #[test]
    fn the_zone_and_the_umask_are_those_of_the_request_if_it_has_them() {
        let of = |r: &CreateContainerRequest| (r.timezone.clone(), r.umask.clone());
        let pair = |tz: &str, umask: &str| (Some(tz.to_string()), Some(umask.to_string()));
        assert_eq!(of(&made(|_| {})), pair("UTC", "0077"));
        let r = made(|r| r.timezone = Some("local".into()));
        assert_eq!(of(&r), pair("local", "0077"));
        let r = made(|r| r.umask = Some("0".into()));
        assert_eq!(of(&r), pair("UTC", "0"));
        let step = made(|r| r.build_hold = Some("build-1".into()));
        assert_eq!(of(&step), (None, None));
        assert_eq!(step.shm_size, Some(1 << 20));
    }

    #[test]
    fn the_dns_settings_are_for_a_resolv_conf_of_the_containers_own() {
        use crate::network::engine::EtcInfo;
        let conf = ContainersConfig {
            dns_servers: vec!["192.0.2.1".into()],
            dns_searches: vec!["conf.test".into()],
            dns_options: vec!["ndots:3".into()],
            ..Default::default()
        };
        let made = |etc: &EtcInfo, f: &dyn Fn(&mut CreateContainerRequest)| {
            let mut req = CreateContainerRequest::default();
            f(&mut req);
            apply_dns(&conf, etc, &mut req);
            [req.dns, req.dns_search, req.dns_options].map(|l| l.join(" "))
        };
        let mode = |m: &str| {
            let m = NetworkMode::parse(m);
            made(&EtcInfo::default(), &|r| r.network_mode = m.clone())
        };
        let all = ["192.0.2.1", "conf.test", "ndots:3"];
        for m in ["", "host", "pasta", "bridge", "ns:/proc/1/ns/net"] {
            assert_eq!(mode(m), all, "{m}");
        }
        for m in ["none", "container:x"] {
            assert_eq!(mode(m), ["", "", ""], "{m}");
        }
        // each list of the request replaces its own
        let r = made(&EtcInfo::default(), &|r| r.dns = vec!["192.0.2.9".into()]);
        assert_eq!(r, ["192.0.2.9", "conf.test", "ndots:3"]);
        let r = made(&EtcInfo::default(), &|r| {
            r.dns_search = vec![".".into()];
            r.dns_options = vec!["rotate".into()];
        });
        assert_eq!(r, ["192.0.2.1", ".", "rotate"]);
        // a network with a name server, and one with a forwarder to the host's
        let mut etc = EtcInfo {
            nameservers: vec!["10.89.0.1".into()],
            ..Default::default()
        };
        assert_eq!(made(&etc, &|_| {}), ["", "conf.test", "ndots:3"]);
        etc.keep_host_servers = true;
        assert_eq!(made(&etc, &|_| {}), all);
    }

    #[test]
    fn the_stop_timeout_is_that_of_the_request_if_it_has_one() {
        assert_eq!(made(|_| {}).stop_timeout, Some(7));
        assert_eq!(made(|r| r.stop_timeout = Some(0)).stop_timeout, Some(0));
    }

    #[test]
    fn a_limit_of_the_request_replaces_the_default_of_its_name() {
        let limits = |r: &CreateContainerRequest| -> Vec<(String, u64, u64)> {
            (r.ulimits.iter())
                .map(|u| (u.name.clone(), u.soft, u.hard))
                .collect()
        };
        let defaults = [
            ("nofile".to_string(), 1000, 2000),
            ("core".to_string(), 0, 0),
        ];
        assert_eq!(limits(&made(|_| {})), defaults);
        let r = made(|r| r.ulimits = vec![Ulimit::parse("RLIMIT_NOFILE=5").unwrap()]);
        assert_eq!(
            limits(&r),
            [("RLIMIT_NOFILE".to_string(), 5, 5), defaults[1].clone()]
        );
        let twice = ContainersConfig {
            default_ulimits: ["nofile=1", "core=0", "RLIMIT_NOFILE=2"]
                .map(String::from)
                .into(),
            ..Default::default()
        };
        let mut req = CreateContainerRequest::default();
        apply(&twice, None, &mut req).unwrap();
        assert_eq!(
            limits(&req),
            [defaults[1].clone(), ("RLIMIT_NOFILE".to_string(), 2, 2)]
        );
    }

    #[test]
    fn a_default_sysctl_is_for_a_namespace_of_the_containers_own() {
        let (ttl, msg) = (("net.ipv4.ip_default_ttl", "99"), ("kernel.msgmax", "9000"));
        assert_eq!(sysctls(&made(|_| {})), [msg, ttl]);
        assert_eq!(
            sysctls(&made(|r| r.network_mode = NetworkMode::Off)),
            [msg, ttl]
        );
        // (a namespace another has is left as it is, and is no error)
        for mode in ["host", "container:x", "ns:/proc/1/ns/net"] {
            let r = made(|r| r.network_mode = NetworkMode::parse(mode));
            assert_eq!(sysctls(&r), [msg], "{mode}");
            validate_sysctls(&r.sysctls, &r).unwrap();
            let r = made(|r| r.networks = vec![mode.into()]);
            assert_eq!(sysctls(&r), [msg], "{mode}");
        }
        for mode in ["host", "container:x", "ns:/proc/1/ns/ipc"] {
            let r = made(|r| r.ipc_mode = NsMode::parse(mode).unwrap());
            assert_eq!(sysctls(&r), [ttl], "{mode}");
            validate_sysctls(&r.sysctls, &r).unwrap();
        }
        // the UTS namespace has none that a container can set
        assert_eq!(sysctls(&made(|r| r.uts_mode = NsMode::Host)), [msg, ttl]);
        // the request wins, whatever way it writes the name
        for name in ["kernel.msgmax", "kernel/msgmax"] {
            let r = made(|r| {
                r.sysctls.insert(name.into(), "1".into());
            });
            assert_eq!(sysctls(&r), [(name, "1"), ttl]);
        }
    }

    #[test]
    fn the_shm_size_is_for_a_container_with_its_own_dev_shm() {
        assert_eq!(made(|_| {}).shm_size, Some(1 << 20));
        assert_eq!(made(|r| r.shm_size = Some(5)).shm_size, Some(5));
        // (a zero that was given is refused as ever, not replaced)
        assert_eq!(made(|r| r.shm_size = Some(0)).shm_size, Some(0));
        let limits = ResourceLimits {
            shm_size: Some(7),
            ..Default::default()
        };
        assert_eq!(made(|r| r.resources = Some(limits)).shm_size, None);
        for (mode, own) in [
            ("private", true),
            ("shareable", true),
            ("host", false),
            ("none", false),
            ("container:x", false),
            ("ns:/proc/1/ns/ipc", false),
        ] {
            let r = made(|r| r.ipc_mode = NsMode::parse(mode).unwrap());
            assert_eq!(r.shm_size.is_some(), own, "{mode}");
        }
    }
}
