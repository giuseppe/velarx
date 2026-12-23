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
        apply(&self.containers_config, req).map_err(ContainerError::InvalidArgument)
    }
}

fn apply(conf: &ContainersConfig, req: &mut CreateContainerRequest) -> Result<(), String> {
    if req.restored {
        return Ok(());
    }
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
    Ok(())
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
            ..Default::default()
        }
    }

    /// The request `f` makes, with the defaults.
    fn made(f: impl FnOnce(&mut CreateContainerRequest)) -> CreateContainerRequest {
        let mut req = CreateContainerRequest::default();
        f(&mut req);
        apply(&conf(), &mut req).unwrap();
        let once = serde_json::to_value(&req).unwrap();
        apply(&conf(), &mut req).unwrap();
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
        apply(&ContainersConfig::default(), &mut req).unwrap();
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
        apply(&twice, &mut req).unwrap();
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
