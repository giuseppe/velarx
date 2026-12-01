// SPDX-License-Identifier: Apache-2.0
//! The plugins of NRI in the creation of a container.  The CRI frontend
//! talks to the plugins; the engine makes the container.  The frontend asks
//! for a [`ContainerService::preview`] of the container (the `config.json`
//! the engine would make), shows it to the plugins, and creates the
//! container with their answers: the engine makes it again, and when it
//! comes to the same draft ([`draft_of`]) it merges the answers, refuses
//! what the policy of `velarx_nri_core` does not allow, applies the rest to
//! the configuration and goes on with its own OCI hooks.  Nothing of a
//! preview stays: no container, bundle, volume or record.

use super::*;
use sha2::{Digest, Sha256};
use velarx_nri_core::{apply, policy, Facts, Merged, Policy};
use velarx_proto::nri::{spec_of_oci, write_oci, NriAdjust};

/// What a preview made: the configuration, the image and the draft.
pub struct Previewed {
    pub spec: serde_json::Value,
    pub image_id: String,
    pub draft: String,
}

/// The digest of the configuration of a container and of its image, without
/// what the engine picks at random for each creation (the SELinux level, in
/// the labels and in the options of the mounts that carry it): two
/// creations of the same request have the same draft, unless something
/// they depend on changed between them (the image, a CDI specification, a
/// network device).
pub fn draft_of(spec: &serde_json::Value, image_id: &str) -> String {
    let mut text = spec.to_string();
    let labels = [
        spec.pointer("/process/selinuxLabel"),
        spec.pointer("/linux/mountLabel"),
    ];
    for label in labels.into_iter().flatten().filter_map(|l| l.as_str()) {
        // (`system_u:system_r:container_t:s0:c12,c34`: the categories)
        if let Some(level) = label
            .rsplit_once(':')
            .map(|(_, l)| l)
            .filter(|l| l.contains(','))
        {
            text = text.replace(level, "<level>");
        }
    }
    let mut hash = Sha256::new();
    hash.update(image_id.as_bytes());
    hash.update([0]);
    hash.update(text.as_bytes());
    hex::encode(hash.finalize())
}

impl ContainerService {
    /// Apply the answers of the plugins to `spec`, the configuration of the
    /// container as the engine made it (see [`adjust`]).
    pub(super) async fn apply_nri(
        &self,
        nri: &NriAdjust,
        req: &CreateContainerRequest,
        config: &ContainerConfig,
        image_id: &str,
        spec: &mut serde_json::Value,
    ) -> ContainerResult<()> {
        let runtime = self.runtime_for(config);
        let path = runtime.runtime_path().to_path_buf();
        let features = crate::off_thread(move || {
            Ok::<_, std::io::Error>(velarx_runtime::container::runtime_features(&path))
        })
        .await?;
        let hugetlb = self
            .cgroup_manager
            .as_ref()
            .is_some_and(|m| m.controllers().iter().any(|c| c == "hugetlb"));
        let facts = facts_of(req, config, hugetlb, &features);
        let dirs = crate::cdi::spec_dirs(&self.containers_config.cdi_spec_dirs);
        adjust(
            nri,
            &self.nri_policy,
            &facts,
            &dirs,
            config.options.bind_devices,
            image_id,
            spec,
        )
    }
}

/// What the rules of NRI need to know of the container: `hugetlb` says the
/// cgroups of the engine have that controller, `features` is what the OCI
/// runtime prints of itself.
fn facts_of(
    req: &CreateContainerRequest,
    config: &ContainerConfig,
    hugetlb: bool,
    features: &str,
) -> Facts {
    // (a container of a pod joins the namespaces of the infra container of
    // the pod, which are the pod's own: only the host's are not)
    let own = |joined: bool, host: bool| !host && (!joined || req.pod.is_some());
    let joined_net = req.network_mode.is_joined()
        || req
            .networks
            .iter()
            .any(|n| NetworkMode::parse(n).is_joined());
    let features: serde_json::Value =
        serde_json::from_str(features).unwrap_or(serde_json::Value::Null);
    Facts {
        privileged: req.privileged,
        own_net: own(joined_net, req.has_network_mode(&NetworkMode::Host)),
        own_ipc: own(req.ipc_mode.is_joined(), req.ipc_mode == NsMode::Host),
        hugetlb,
        memory_policy: features["linux"].get("memoryPolicy").is_some(),
        image_mounts: config
            .mounts
            .iter()
            .filter(|m| m.image.is_some())
            .map(|m| m.target.clone())
            .collect(),
    }
}

/// Apply the answers of the plugins to `spec`: the draft must be the one the
/// plugins were shown, the answers must not conflict, and the policy must
/// allow them; `cdi_dirs` are where the names of CDI devices are looked
/// up.  `spec` is left as it was when this fails.
pub(crate) fn adjust(
    nri: &NriAdjust,
    policy: &Policy,
    facts: &Facts,
    cdi_dirs: &[std::path::PathBuf],
    bind_devices: bool,
    image_id: &str,
    spec: &mut serde_json::Value,
) -> ContainerResult<()> {
    if draft_of(spec, image_id) != nri.draft {
        return Err(ContainerError::NriDraftChanged(
            "the container is not the one the NRI plugins were shown: it changed while they answered"
                .into(),
        ));
    }
    let mut merged = Merged::new();
    for answer in &nri.answers {
        merged
            .merge(&answer.plugin, &answer.adjustment)
            .map_err(|c| ContainerError::InvalidArgument(c.to_string()))?;
    }
    policy::check(policy, facts, &merged)
        .map_err(|r| ContainerError::InvalidArgument(r.to_string()))?;
    let adjustment = merged.adjustment();
    let mut made = spec.clone();
    // (the devices of CDI, by the engine's trust check, before the plugins'
    // view of the container: they may be removed or replaced)
    if !adjustment.cdi_devices.is_empty() {
        let edits = crate::cdi::resolve(&adjustment.cdi_devices, cdi_dirs)
            .map_err(ContainerError::InvalidArgument)?;
        crate::cdi::apply(&mut made, &edits, bind_devices);
    }
    let before = spec_of_oci(&made);
    let mut after = before.clone();
    apply(&mut after, &adjustment);
    // (the policy checked the merge; this checks the result of applying it,
    // and a failure of it is a bug of the rules, not a plugin's)
    policy::kept(policy, facts, &before, &after).map_err(|v| {
        ContainerError::InvalidArgument(format!("NRI: the adjustment breaks a rule: {}", v.0))
    })?;
    write_oci(&mut made, &before, &after);
    *spec = made;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use velarx_nri_core::{
        Adjustment, Device, Edit, Hook, KeyValue, Mount, Namespace, Rlimit, SeccompPolicy,
    };
    use velarx_proto::nri::NriAnswer;

    /// The configuration the engine makes of a plain container.
    fn generated() -> Value {
        let state = tempfile::tempdir().unwrap();
        let rt = crate::container::OciRuntime::new(state.path().to_path_buf()).unwrap();
        let config = ContainerConfig {
            id: "c1".into(),
            ..Default::default()
        };
        let root = tempfile::tempdir().unwrap();
        serde_json::to_value(rt.generate_spec(&config, root.path()).unwrap()).unwrap()
    }

    fn facts() -> Facts {
        Facts {
            own_net: true,
            own_ipc: true,
            ..Facts::default()
        }
    }

    fn answer(plugin: &str, adjustment: Adjustment) -> NriAnswer {
        NriAnswer {
            plugin: plugin.into(),
            adjustment,
        }
    }

    fn adjusted(
        spec: &mut Value,
        policy: &Policy,
        facts: &Facts,
        answers: Vec<NriAnswer>,
    ) -> ContainerResult<()> {
        let nri = NriAdjust {
            draft: draft_of(spec, "img"),
            answers,
        };
        adjust(&nri, policy, facts, &[], false, "img", spec)
    }

    fn refused(adj: Adjustment, policy: &Policy, facts: &Facts) -> String {
        let mut spec = generated();
        let before = spec.clone();
        let e = adjusted(&mut spec, policy, facts, vec![answer("10-p", adj)]).unwrap_err();
        assert!(matches!(e, ContainerError::InvalidArgument(_)), "{e}");
        assert_eq!(spec, before, "a refused adjustment changes nothing");
        e.to_string()
    }

    #[test]
    fn the_draft_does_not_depend_on_what_is_picked_at_random() {
        let spec = generated();
        // (the level is in the labels and in the options of the mounts)
        let labeled = |level: &str| {
            let mut s = spec.clone();
            s["process"]["selinuxLabel"] =
                json!(format!("system_u:system_r:container_t:s0:{level}"));
            s["linux"]["mountLabel"] =
                json!(format!("system_u:object_r:container_file_t:s0:{level}"));
            s["mounts"][0]["options"] = json!([format!(
                "context=\"system_u:object_r:container_file_t:s0:{level}\""
            )]);
            s
        };
        assert_eq!(
            draft_of(&labeled("c1,c2"), "img"),
            draft_of(&labeled("c7,c800"), "img")
        );
        assert_ne!(draft_of(&spec, "img"), draft_of(&labeled("c1,c2"), "img"));
        assert_ne!(draft_of(&spec, "img"), draft_of(&spec, "other"));
        let mut changed = spec.clone();
        changed["process"]["env"] = json!(["A=1"]);
        assert_ne!(draft_of(&spec, "img"), draft_of(&changed, "img"));
        assert_eq!(draft_of(&spec, "img").len(), 64);
    }

    #[test]
    fn an_adjustment_is_applied_to_the_configuration() {
        let mut spec = generated();
        let adj = Adjustment {
            annotations: vec![Edit::Set(KeyValue::new("plugin.io/a", "1"))],
            env: vec![Edit::Set(KeyValue::new("FROM_NRI", "yes"))],
            mounts: vec![Edit::Set(Mount {
                destination: "/nri".into(),
                kind: "bind".into(),
                source: "/var/tmp".into(),
                options: vec!["ro".into(), "rbind".into()],
            })],
            devices: vec![Edit::Set(Device {
                path: "/dev/nri0".into(),
                kind: "c".into(),
                major: 240,
                minor: 1,
                ..Device::default()
            })],
            rlimits: vec![Rlimit {
                kind: "RLIMIT_NOFILE".into(),
                hard: 2048,
                soft: 1024,
            }],
            ..Adjustment::default()
        };
        adjusted(
            &mut spec,
            &Policy::default(),
            &facts(),
            vec![answer("10-p", adj)],
        )
        .unwrap();
        assert_eq!(spec["annotations"]["plugin.io/a"], "1");
        assert!(spec["process"]["env"]
            .as_array()
            .unwrap()
            .contains(&json!("FROM_NRI=yes")));
        assert!(spec["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["destination"] == "/nri" && m["options"] == json!(["ro", "rbind"])));
        let node = spec["linux"]["devices"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["path"] == "/dev/nri0")
            .unwrap();
        assert_eq!(
            (node["major"].as_i64(), node["minor"].as_i64()),
            (Some(240), Some(1))
        );
        // (and only that major and minor is added to the device cgroup)
        let rules = |s: &Value| {
            s["linux"]["resources"]["devices"]
                .as_array()
                .unwrap()
                .clone()
        };
        let base = rules(&generated());
        let added: Vec<Value> = rules(&spec)
            .into_iter()
            .filter(|r| !base.contains(r))
            .collect();
        assert_eq!(added.len(), 1, "{added:?}");
        assert_eq!(
            (
                added[0]["allow"].as_bool(),
                added[0]["major"].as_i64(),
                added[0]["minor"].as_i64()
            ),
            (Some(true), Some(240), Some(1))
        );
        let nofile = spec["process"]["rlimits"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["type"] == "RLIMIT_NOFILE")
            .unwrap();
        assert_eq!(
            (nofile["hard"].as_u64(), nofile["soft"].as_u64()),
            (Some(2048), Some(1024))
        );
    }

    #[test]
    fn no_answers_change_nothing() {
        let mut spec = generated();
        let before = spec.clone();
        adjusted(&mut spec, &Policy::default(), &facts(), vec![]).unwrap();
        adjusted(
            &mut spec,
            &Policy::default(),
            &facts(),
            vec![answer("10-p", Adjustment::default())],
        )
        .unwrap();
        assert_eq!(spec, before);
    }

    #[test]
    fn a_draft_that_is_not_the_one_shown_is_refused() {
        let mut spec = generated();
        let nri = NriAdjust {
            draft: draft_of(&spec, "img"),
            answers: vec![],
        };
        let e = adjust(
            &nri,
            &Policy::default(),
            &facts(),
            &[],
            false,
            "another",
            &mut spec,
        )
        .unwrap_err();
        assert!(matches!(e, ContainerError::NriDraftChanged(_)), "{e}");
        assert_eq!(e.cause(), Some("nri-draft-changed"));
        // (a 409 of the state, not an invalid argument)
        assert!(e.condition().is_none());
        spec["process"]["args"] = json!(["changed"]);
        let e = adjust(
            &nri,
            &Policy::default(),
            &facts(),
            &[],
            false,
            "img",
            &mut spec,
        )
        .unwrap_err();
        assert!(matches!(e, ContainerError::NriDraftChanged(_)), "{e}");
    }

    #[test]
    fn two_plugins_that_set_one_thing_are_refused_naming_both() {
        let set = |v: &str| Adjustment {
            env: vec![Edit::Set(KeyValue::new("X", v))],
            ..Adjustment::default()
        };
        let mut spec = generated();
        let e = adjusted(
            &mut spec,
            &Policy::default(),
            &facts(),
            vec![answer("10-a", set("1")), answer("20-b", set("2"))],
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("10-a") && e.contains("20-b"), "{e}");
    }

    #[test]
    fn what_the_policy_refuses_is_refused_with_the_plugin_and_the_rule() {
        let policy = Policy::default();
        let namespaces = Adjustment {
            namespaces: vec![Edit::Set(Namespace {
                kind: "network".into(),
                path: "/proc/1/ns/net".into(),
            })],
            ..Adjustment::default()
        };
        let e = refused(namespaces, &policy, &facts());
        assert!(
            e.contains("10-p") && e.contains("namespaces cannot be adjusted"),
            "{e}"
        );

        for key in ["run.oci.keep_original_groups", "io.velarx.x", "org.criu.y"] {
            let adj = Adjustment {
                annotations: vec![Edit::Set(KeyValue::new(key, "1"))],
                ..Adjustment::default()
            };
            assert!(
                refused(adj, &policy, &facts()).contains("annotations"),
                "{key}"
            );
        }

        let seccomp = Adjustment {
            seccomp_policy: Some(SeccompPolicy {
                default_action: "SCMP_ACT_ERRNO".into(),
                ..SeccompPolicy::default()
            }),
            ..Adjustment::default()
        };
        assert!(refused(seccomp.clone(), &policy, &facts()).contains("allow_seccomp"));

        let over_image = Adjustment {
            mounts: vec![Edit::Set(Mount {
                destination: "/data/sub".into(),
                kind: "bind".into(),
                source: "/var/tmp".into(),
                options: vec![],
            })],
            ..Adjustment::default()
        };
        let with_image = Facts {
            image_mounts: vec!["/data".into()],
            ..facts()
        };
        assert!(refused(over_image.clone(), &policy, &with_image).contains("mounts of the image"));
        // (the same mount is fine where the image has none there)
        let mut spec = generated();
        adjusted(
            &mut spec,
            &policy,
            &facts(),
            vec![answer("10-p", over_image)],
        )
        .unwrap();

        let system = Adjustment {
            mounts: vec![Edit::Set(Mount {
                destination: "/sys/fs/cgroup".into(),
                kind: "bind".into(),
                source: "/sys/fs/cgroup".into(),
                options: vec![],
            })],
            ..Adjustment::default()
        };
        assert!(refused(system, &policy, &facts()).contains("/proc and /sys"));
    }

    #[test]
    fn the_policy_of_the_operator_is_what_allows_hooks_and_seccomp() {
        let hooks = Adjustment {
            hooks: velarx_nri_core::Hooks {
                poststop: vec![Hook {
                    path: "/usr/bin/true".into(),
                    ..Hook::default()
                }],
                ..Default::default()
            },
            ..Adjustment::default()
        };
        let no_hooks = Policy {
            allow_hooks: false,
            ..Policy::default()
        };
        assert!(refused(hooks.clone(), &no_hooks, &facts()).contains("allow_hooks"));
        let mut spec = generated();
        adjusted(
            &mut spec,
            &Policy::default(),
            &facts(),
            vec![answer("10-p", hooks)],
        )
        .unwrap();
        assert_eq!(spec["hooks"]["poststop"][0]["path"], "/usr/bin/true");

        let seccomp = Adjustment {
            seccomp_policy: Some(SeccompPolicy {
                default_action: "SCMP_ACT_ERRNO".into(),
                ..SeccompPolicy::default()
            }),
            ..Adjustment::default()
        };
        let allowed = Policy {
            allow_seccomp: true,
            ..Policy::default()
        };
        let mut spec = generated();
        adjusted(&mut spec, &allowed, &facts(), vec![answer("10-p", seccomp)]).unwrap();
        assert_eq!(spec["linux"]["seccomp"]["defaultAction"], "SCMP_ACT_ERRNO");
    }

    #[test]
    fn a_cdi_device_of_an_answer_is_resolved_by_the_engine() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("fake.yaml");
        std::fs::write(
            &file,
            "cdiVersion: \"0.6.0\"\nkind: fake.vendor.com/dev\ndevices:\n  - name: d0\n    containerEdits:\n      env: [\"FAKE_DEV=d0\"]\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let adj = Adjustment {
            cdi_devices: vec!["fake.vendor.com/dev=d0".into()],
            ..Adjustment::default()
        };
        let mut spec = generated();
        let nri = NriAdjust {
            draft: draft_of(&spec, "img"),
            answers: vec![answer("10-p", adj)],
        };
        adjust(
            &nri,
            &Policy::default(),
            &facts(),
            &[dir.path().into()],
            false,
            "img",
            &mut spec,
        )
        .unwrap();
        assert!(spec["process"]["env"]
            .as_array()
            .unwrap()
            .contains(&json!("FAKE_DEV=d0")));
        // (a name no specification has is an error and changes nothing)
        let mut other = generated();
        let before = other.clone();
        let nri = NriAdjust {
            draft: draft_of(&other, "img"),
            answers: vec![answer(
                "10-p",
                Adjustment {
                    cdi_devices: vec!["fake.vendor.com/dev=nope".into()],
                    ..Adjustment::default()
                },
            )],
        };
        let e = adjust(
            &nri,
            &Policy::default(),
            &facts(),
            &[dir.path().into()],
            false,
            "img",
            &mut other,
        )
        .unwrap_err();
        assert!(matches!(e, ContainerError::InvalidArgument(_)), "{e}");
        assert_eq!(other, before);
    }

    #[test]
    fn the_facts_follow_the_namespaces_of_the_container() {
        let config = ContainerConfig::default();
        let facts = |f: &dyn Fn(&mut CreateContainerRequest)| {
            let mut req = CreateContainerRequest::default();
            f(&mut req);
            facts_of(&req, &config, true, r#"{"linux":{"memoryPolicy":{}}}"#)
        };
        let own = facts(&|_| {});
        assert!(own.own_net && own.own_ipc && own.hugetlb && own.memory_policy);
        let host = facts(&|r| {
            r.network_mode = NetworkMode::Host;
            r.ipc_mode = NsMode::Host;
            r.privileged = true;
        });
        assert!(!host.own_net && !host.own_ipc && host.privileged);
        // a member of a pod is in the namespaces of its infra container
        let member = facts(&|r| {
            r.pod = Some("p".into());
            r.network_mode = NetworkMode::Container("infra".into());
            r.ipc_mode = NsMode::Container("infra".into());
        });
        assert!(member.own_net && member.own_ipc);
        // (not another container's)
        let joined = facts(&|r| r.network_mode = NetworkMode::Container("other".into()));
        assert!(!joined.own_net);
        // (a runtime that prints no features has no memory policy)
        let none = facts_of(&CreateContainerRequest::default(), &config, false, "");
        assert!(!none.memory_policy && !none.hugetlb);
    }

    #[test]
    fn the_image_mounts_are_the_targets_of_the_mounts_of_an_image() {
        let mount = |target: &str, image: bool| velarx_wire::request::MountConfig {
            target: target.into(),
            image: image.then(Default::default),
            ..Default::default()
        };
        let config = ContainerConfig {
            mounts: vec![mount("/plain", false), mount("/img", true)],
            ..Default::default()
        };
        let facts = facts_of(&CreateContainerRequest::default(), &config, false, "");
        assert_eq!(facts.image_mounts, ["/img"]);
    }
}
