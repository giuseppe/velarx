// SPDX-License-Identifier: Apache-2.0
//! The annotations of a pod that CRI-O reads (`pkg/annotations/v2` of
//! cri-o/cri-o) and that map to settings of the engine: honoured, as in
//! CRI-O, only when the runtime handler of the pod allows them (its
//! `allowed_annotations`, or `--allowed-annotation`); one that is not allowed
//! is ignored, as CRI-O drops it.

use std::collections::BTreeMap;
use tonic::Status;
use velarx_proto::request::CreateContainerRequest;

/// An annotation by its name and its older one (`io.kubernetes.cri-o.`),
/// which CRI-O still reads.
pub(crate) struct Annotation {
    pub(crate) name: &'static str,
    pub(crate) old: &'static str,
}

/// The size of `/dev/shm` of a pod (a quantity: `64Mi`).
pub(crate) const SHM_SIZE: Annotation = Annotation {
    name: "shm-size.crio.io",
    old: "io.kubernetes.cri-o.ShmSize",
};
/// The umask of the processes of the containers of a pod (octal).
pub(crate) const UMASK: Annotation = Annotation {
    name: "umask.crio.io",
    old: "io.kubernetes.cri-o.umask",
};
/// Devices of the node for the containers of a pod, separated by commas
/// (`HOST[:CONTAINER[:PERMISSIONS]]`), each one of `[cri] allowed_devices`.
pub(crate) const DEVICES: Annotation = Annotation {
    name: "devices.crio.io",
    old: "io.kubernetes.cri-o.Devices",
};
/// `/CONTAINER`: cgroup v2 files of that container, `FILE=VALUE` separated
/// by `;`, a value in base64 or as it is.
pub(crate) const UNIFIED_CGROUP: Annotation = Annotation {
    name: "unified-cgroup.crio.io",
    old: "io.kubernetes.cri-o.UnifiedCgroup",
};
/// `true`: a volume whose top is labeled already is not labeled again.
pub(crate) const TRY_SKIP_VOLUME_SELINUX_LABEL: Annotation = Annotation {
    name: "try-skip-volume-selinux-label.crio.io",
    old: "io.kubernetes.cri-o.TrySkipVolumeSELinuxLabel",
};

/// The annotations of a pod and the patterns of those its handler allows.
pub(crate) struct PodAnnotations<'a> {
    pub(crate) annotations: &'a BTreeMap<String, String>,
    pub(crate) allowed: &'a [String],
}

impl PodAnnotations<'_> {
    /// The value of `a` (its name before its older one), with `/SUFFIX` for
    /// one of a container; none when the handler does not allow it, which is
    /// logged (debug).  A pattern that matches either name without the
    /// suffix allows it with any suffix and under both names.
    pub(crate) fn get(&self, a: &Annotation, suffix: &str) -> Result<Option<&str>, Status> {
        let keys = [
            (format!("{}{suffix}", a.name), a.name),
            (format!("{}{suffix}", a.old), a.old),
        ];
        let Some((key, base, value)) = keys
            .iter()
            .find_map(|(k, base)| self.annotations.get(k).map(|v| (k, base, v)))
        else {
            return Ok(None);
        };
        let matches = |name: &str| {
            self.allowed
                .iter()
                .any(|p| velarx_wire::parse::fnmatch(p, name))
        };
        if ![key.as_str(), base, a.name, a.old]
            .iter()
            .any(|n| matches(n))
        {
            tracing::debug!(
                "the annotation {key} is ignored: the runtime handler's allowed_annotations in [runtimes], or --allowed-annotation, do not list it"
            );
            return Ok(None);
        }
        Ok(Some(value.as_str()))
    }
}

/// A Kubernetes quantity of bytes as a whole number: digits and an SI
/// (`k`, `M`, `G`, `T`, `P`, `E`) or binary (`Ki`...`Ei`) suffix.
pub(crate) fn quantity(text: &str) -> Option<u64> {
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, unit) = text.split_at(split);
    let n: u64 = digits.parse().ok()?;
    let exp = |base: u64, e: u32| base.checked_pow(e);
    let mult = match unit {
        "" => Some(1),
        "k" => exp(1000, 1),
        "M" => exp(1000, 2),
        "G" => exp(1000, 3),
        "T" => exp(1000, 4),
        "P" => exp(1000, 5),
        "E" => exp(1000, 6),
        "Ki" => exp(1024, 1),
        "Mi" => exp(1024, 2),
        "Gi" => exp(1024, 3),
        "Ti" => exp(1024, 4),
        "Pi" => exp(1024, 5),
        "Ei" => exp(1024, 6),
        _ => None,
    }?;
    n.checked_mul(mult)
}

/// The size of `/dev/shm` the annotation of a pod asks for.
pub(crate) fn shm_size_of(pod: &PodAnnotations<'_>) -> Result<Option<u64>, Status> {
    let Some(v) = pod.get(&SHM_SIZE, "")? else {
        return Ok(None);
    };
    match quantity(v) {
        Some(n) if n > 0 => Ok(Some(n)),
        _ => Err(Status::invalid_argument(format!(
            "the annotation {}: {v:?} is not a positive quantity of bytes",
            SHM_SIZE.name
        ))),
    }
}

/// What the annotations of its pod change in the container `ctr`: the umask,
/// the devices (each one of `allowed_devices`) and cgroup files.  The
/// relabel skip is taken: the engine labels a volume whose top has the label
/// already as any other, which leaves it as the skip would.
pub(crate) fn apply(
    pod: &PodAnnotations<'_>,
    ctr: &str,
    allowed_devices: &[String],
    spec: &mut CreateContainerRequest,
) -> Result<(), Status> {
    if let Some(v) = pod.get(&UMASK, "")? {
        if v.is_empty() || v.len() > 4 || !v.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return Err(Status::invalid_argument(format!(
                "the annotation {}: {v:?} is not an octal umask",
                UMASK.name
            )));
        }
        spec.umask = Some(v.to_string());
    }
    if let Some(v) = pod.get(&DEVICES, "")? {
        for d in v.split(',').filter(|d| !d.is_empty()) {
            let device = crate::config::device(d).map_err(|e| {
                Status::invalid_argument(format!("the annotation {}: {e}", DEVICES.name))
            })?;
            if !allowed_devices.contains(&device.path_on_host) {
                return Err(Status::permission_denied(format!(
                    "velarx: the annotation {}: {} is not one of [cri] allowed_devices",
                    DEVICES.name, device.path_on_host
                )));
            }
            super::convert::push_device(&mut spec.devices, device);
        }
    }
    if let Some(v) = pod.get(&UNIFIED_CGROUP, &format!("/{ctr}"))? {
        let files = spec
            .resources
            .get_or_insert_with(Default::default)
            .cgroup_conf
            .get_or_insert_with(Default::default);
        for entry in v.split(';').filter(|e| !e.is_empty()) {
            let Some((file, value)) = entry.split_once('=') else {
                return Err(Status::invalid_argument(format!(
                    "the annotation {}/{ctr}: {entry:?} is not FILE=VALUE",
                    UNIFIED_CGROUP.name
                )));
            };
            use base64::Engine as _;
            let value = base64::engine::general_purpose::STANDARD
                .decode(value)
                .ok()
                .and_then(|d| String::from_utf8(d).ok())
                .unwrap_or_else(|| value.to_string());
            files.insert(file.to_string(), value);
        }
    }
    if let Some(v) = pod.get(&TRY_SKIP_VOLUME_SELINUX_LABEL, "")? {
        if !matches!(v, "true" | "false") {
            return Err(Status::invalid_argument(format!(
                "the annotation {}: {v:?} is not true or false",
                TRY_SKIP_VOLUME_SELINUX_LABEL.name
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn quantities() {
        assert_eq!(quantity("64Mi"), Some(64 << 20));
        assert_eq!(quantity("1G"), Some(1_000_000_000));
        assert_eq!(quantity("4096"), Some(4096));
        assert_eq!(quantity("1.5Gi"), None);
        assert_eq!(quantity("-1"), None);
        assert_eq!(quantity("16Ei"), None);
        assert_eq!(quantity("Mi"), None);
    }

    #[test]
    fn an_annotation_the_handler_does_not_allow_is_ignored() {
        let a = pod(&[("io.kubernetes.cri-o.ShmSize", "128Mi")]);
        let allowed = ["shm-size.crio.io".to_string()];
        let p = PodAnnotations {
            annotations: &a,
            allowed: &allowed,
        };
        assert_eq!(shm_size_of(&p).unwrap(), Some(128 << 20));
        let p = PodAnnotations {
            annotations: &a,
            allowed: &[],
        };
        assert_eq!(shm_size_of(&p).unwrap(), None, "ignored");
        let none = BTreeMap::new();
        let p = PodAnnotations {
            annotations: &none,
            allowed: &[],
        };
        assert_eq!(shm_size_of(&p).unwrap(), None);
    }

    #[test]
    fn the_annotations_of_a_container() {
        let a = pod(&[
            ("umask.crio.io", "0027"),
            ("devices.crio.io", "/dev/fuse,/dev/net/tun:/dev/tun:rw"),
            (
                "unified-cgroup.crio.io/app",
                "memory.high=MTA0ODU3Ng==;pids.max=10",
            ),
            ("unified-cgroup.crio.io/other", "memory.high=1"),
            ("try-skip-volume-selinux-label.crio.io", "true"),
        ]);
        let allowed = ["*.crio.io".to_string()];
        let p = PodAnnotations {
            annotations: &a,
            allowed: &allowed,
        };
        let devices = ["/dev/fuse".to_string(), "/dev/net/tun".to_string()];
        let mut spec = CreateContainerRequest::default();
        apply(&p, "app", &devices, &mut spec).unwrap();
        assert_eq!(spec.umask.as_deref(), Some("0027"));
        let d: Vec<_> = spec
            .devices
            .iter()
            .map(|d| {
                (
                    d.path_on_host.as_str(),
                    d.path_in_container.as_str(),
                    d.cgroup_permissions.as_str(),
                )
            })
            .collect();
        assert_eq!(
            d,
            [
                ("/dev/fuse", "/dev/fuse", "rwm"),
                ("/dev/net/tun", "/dev/tun", "rw")
            ]
        );
        let files = spec.resources.unwrap().cgroup_conf.unwrap();
        assert_eq!(
            files.get("memory.high").map(String::as_str),
            Some("1048576")
        );
        assert_eq!(files.get("pids.max").map(String::as_str), Some("10"));
        // (a device the node does not allow)
        let mut spec = CreateContainerRequest::default();
        let e = apply(&p, "app", &devices[..1], &mut spec).unwrap_err();
        assert_eq!(e.code(), tonic::Code::PermissionDenied);
        // (the older name of one of a container is allowed by its base)
        let a = pod(&[("io.kubernetes.cri-o.UnifiedCgroup/app", "memory.max=1M")]);
        let allowed = ["io.kubernetes.cri-o.UnifiedCgroup".to_string()];
        let p = PodAnnotations {
            annotations: &a,
            allowed: &allowed,
        };
        let mut spec = CreateContainerRequest::default();
        apply(&p, "app", &[], &mut spec).unwrap();
        assert!(spec
            .resources
            .unwrap()
            .cgroup_conf
            .unwrap()
            .contains_key("memory.max"));
        for (k, v) in [
            ("umask.crio.io", "999"),
            ("unified-cgroup.crio.io/app", "nofile"),
        ] {
            let a = pod(&[(k, v)]);
            let p = PodAnnotations {
                annotations: &a,
                allowed: &["*".to_string()],
            };
            let e = apply(&p, "app", &[], &mut CreateContainerRequest::default()).unwrap_err();
            assert_eq!(e.code(), tonic::Code::InvalidArgument, "{k}");
        }
    }
}
