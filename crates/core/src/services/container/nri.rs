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
use velarx_nri_core::{apply, policy, Facts, Merged, Policy, SeccompKind, Spec};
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
        // (the policy reads directories, mountinfo and resctrl: not on an
        // async thread)
        let (nri, policy) = (nri.clone(), self.nri_policy);
        let (bind_devices, image_id, id) = (
            config.options.bind_devices,
            image_id.to_string(),
            config.id.clone(),
        );
        let mut made = spec.clone();
        // (`panic = "abort"` of the release profile ends the engine at a
        // panic of this closure, and no `catch_unwind` could stop it: what
        // runs here, the merge, the policy, CDI and
        // the conversion of the configuration, has been read for an index
        // that can be out of range, a slice that can fall in the middle of a
        // character, an `unwrap` or an `expect` that an answer of a plugin or
        // an image could reach, and has none; a change here keeps it so)
        let made = crate::off_thread(move || {
            let mut facts = facts;
            (facts.resctrl_groups, facts.resctrl_unknown) = resctrl_state();
            let done = adjust(
                &nri,
                &policy,
                &facts,
                &dirs,
                bind_devices,
                &image_id,
                &id,
                &mut made,
            );
            Ok(done.map(|()| made))
        })
        .await
        .map_err(|e| ContainerError::InvalidArgument(format!("NRI: {e}")))??;
        *spec = made;
        Ok(())
    }
}

/// Make the annotations of the container's options the ones the plugins left
/// in the configuration (`before`, `after`): what they set or changed is
/// added, what they removed is dropped.  The options are what the inspection
/// of a container the API did not make reads its annotations from.  An
/// annotation the engine writes itself (`engine`: the record of the options of
/// podman, the stop signal) is not the plugins' to change: it is written to the
/// specification again with the engine's value whenever that is made, so a
/// plugin that changes or removes one is refused.
pub(super) fn follow_annotations(
    before: &serde_json::Value,
    after: &serde_json::Value,
    annotations: &mut std::collections::HashMap<String, String>,
    engine: &std::collections::HashMap<String, String>,
) -> Result<(), String> {
    let of = |spec: &serde_json::Value| -> std::collections::BTreeMap<String, String> {
        spec["annotations"]
            .as_object()
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                    .collect()
            })
            .unwrap_or_default()
    };
    let (was, now) = (of(before), of(after));
    if let Some(k) = engine.keys().find(|k| was.get(*k) != now.get(*k)) {
        return Err(format!(
            "NRI: the annotation {k} is the engine's, not the plugins'"
        ));
    }
    annotations.retain(|k, _| now.contains_key(k) || !was.contains_key(k));
    for (k, v) in now {
        if was.get(&k) != Some(&v) {
            annotations.insert(k, v);
        }
    }
    Ok(())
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
        seccomp: match config.security_opt.seccomp.as_str() {
            _ if req.privileged => SeccompKind::Unconfined,
            "unconfined" => SeccompKind::Unconfined,
            "" => SeccompKind::RuntimeDefault,
            _ => SeccompKind::Custom,
        },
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
        // (read where the policy runs: `resctrl_state`)
        resctrl_groups: Vec::new(),
        resctrl_unknown: false,
    }
}

/// The names in resctrl and whether it is mounted but could not be read.
fn resctrl_state() -> (Vec<String>, bool) {
    match velarx_runtime::resctrl::root() {
        None => (Vec::new(), false),
        Some(root) => match velarx_runtime::resctrl::names(&root) {
            Some(names) => (names, false),
            None => (Vec::new(), true),
        },
    }
}

/// The RDT group of the container, when it is new (resctrl has none of that
/// name, [`Facts::resctrl_groups`]) or gets schemata, is named for the
/// container (`gold` is `gold-<id>`): two containers created at the same time
/// that name the same new group would both pass the check (it asks resctrl
/// for the groups that exist), and the runtime of the second would write its
/// schemata to the group of the first.  So the groups the engine removes when
/// a container goes (those named `-<id>`, see
/// `velarx_runtime::resctrl::remove_groups_in`) are exactly those it made for
/// that container: a plugin that asks for `foo-<id of another container>`
/// gets `foo-<id of another container>-<its own id>`, and the other
/// container's removal does not take it.  A group that exists and gets no
/// schemata is joined as it is, and a group that the container had before the
/// adjustment is as it was.
fn unique_group(
    after: &mut Spec,
    original: &Spec,
    facts: &Facts,
    container: &str,
) -> ContainerResult<()> {
    if after.rdt == original.rdt {
        return Ok(());
    }
    let was = original.rdt.as_ref().and_then(|r| r.clos_id.as_deref());
    let Some(rdt) = after.rdt.as_mut() else {
        return Ok(());
    };
    let writes =
        rdt.schemata.is_some() || rdt.l3_cache_schema.is_some() || rdt.mem_bw_schema.is_some();
    if let Some(id) = rdt.clos_id.as_mut() {
        let new = Some(id.as_str()) != was && !facts.resctrl_groups.contains(id);
        if writes || new {
            id.push('-');
            id.push_str(container);
            if !policy::group_written(id) {
                return Err(ContainerError::InvalidArgument(format!(
                    "NRI: the RDT group {id:?} is not a name resctrl has"
                )));
            }
        }
    }
    Ok(())
}

/// Apply the answers of the plugins to `spec`: the draft must be the one the
/// plugins were shown, the answers must not conflict, and the policy must
/// allow them; `cdi_dirs` are where the names of CDI devices are looked
/// up.  `spec` is left as it was when this fails.
///
/// The devices of CDI the plugins name are made first, so that the policy
/// is run on the whole: what a plugin's CDI specification adds (mounts,
/// devices, hooks, an RDT group) is held to the rules of what a plugin adds
/// itself, which is what [`policy::kept`] checks of the container before
/// the CDI devices and the one after the adjustment.
#[allow(clippy::too_many_arguments)]
pub(crate) fn adjust(
    nri: &NriAdjust,
    policy: &Policy,
    facts: &Facts,
    cdi_dirs: &[std::path::PathBuf],
    bind_devices: bool,
    image_id: &str,
    container: &str,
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
    // (before anything is done with it)
    policy::check_size(&merged).map_err(|r| ContainerError::InvalidArgument(r.to_string()))?;
    let adjustment = merged.adjustment();
    let mut made = spec.clone();
    if !adjustment.cdi_devices.is_empty() {
        let edits = crate::cdi::resolve(&adjustment.cdi_devices, cdi_dirs)
            .map_err(ContainerError::InvalidArgument)?;
        crate::cdi::apply(&mut made, &edits, bind_devices);
    }
    let original = spec_of_oci(spec);
    let with_cdi = spec_of_oci(&made);
    let mut after = with_cdi.clone();
    apply(&mut after, &adjustment);
    policy::check(policy, facts, &merged)
        .map_err(|r| ContainerError::InvalidArgument(r.to_string()))?;
    // (`check` judged what the plugins ask; this judges the result, with
    // what the CDI devices added)
    policy::kept(policy, facts, &original, &after).map_err(|v| {
        ContainerError::InvalidArgument(format!("NRI: the adjustment breaks a rule: {}", v.0))
    })?;
    let before = with_cdi;
    // (and the name of an RDT group is judged as the engine writes it)
    unique_group(&mut after, &original, facts, container)?;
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

    /// What a plugin set, changed or removed in the annotations of the
    /// configuration is so in the request's; the rest stays.
    #[test]
    fn the_options_follow_the_annotations_the_plugins_left() {
        let spec = |a: Value| json!({ "annotations": a });
        let mut annotations: std::collections::HashMap<String, String> =
            [("kept", "1"), ("changed", "old"), ("removed", "1")]
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .into();
        let engine = [("engine".to_string(), "e".to_string())].into();
        follow_annotations(
            &spec(json!({"kept": "1", "changed": "old", "removed": "1", "engine": "e"})),
            &spec(json!({"kept": "1", "changed": "new", "added": "a", "engine": "e"})),
            &mut annotations,
            &engine,
        )
        .unwrap();
        let mut left: Vec<_> = annotations.into_iter().collect();
        left.sort();
        assert_eq!(
            left,
            [("added", "a"), ("changed", "new"), ("kept", "1")]
                .map(|(k, v)| (k.to_string(), v.to_string()))
        );
    }

    /// A plugin that changes or removes an annotation the engine writes
    /// itself is refused, whatever else it does.
    #[test]
    fn the_annotations_of_the_engine_are_not_the_plugins() {
        let spec = |a: Value| json!({ "annotations": a });
        let engine = [("engine".to_string(), "e".to_string())].into();
        let before = spec(json!({"engine": "e", "other": "1"}));
        for after in [
            spec(json!({"engine": "plugin", "other": "1"})),
            spec(json!({"other": "1"})),
        ] {
            let mut annotations = Default::default();
            let e = follow_annotations(&before, &after, &mut annotations, &engine).unwrap_err();
            assert!(e.contains("annotation engine is the engine's"), "{e}");
        }
        let mut annotations = Default::default();
        assert!(follow_annotations(
            &before,
            &spec(json!({"engine": "e", "other": "2"})),
            &mut annotations,
            &engine
        )
        .is_ok());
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
        adjust(&nri, policy, facts, &[], false, "img", "c1", spec)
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
            "c1",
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
            "c1",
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
            "c1",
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
            "c1",
            &mut other,
        )
        .unwrap_err();
        assert!(matches!(e, ContainerError::InvalidArgument(_)), "{e}");
        assert_eq!(other, before);
    }

    /// A directory of one CDI specification, `device` of the kind
    /// `fake.vendor.com/dev` having the edits `edits` (YAML).
    fn cdi_dir(edits: &str) -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("fake.yaml");
        std::fs::write(
            &file,
            format!(
                "cdiVersion: \"0.8.0\"\nkind: fake.vendor.com/dev\ndevices:\n  - name: d0\n    containerEdits:\n{edits}"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        dir
    }

    /// What a plugin that names the CDI device `d0` of [`cdi_dir`] gets of
    /// `policy` and `facts`: the configuration it makes, or the refusal.
    fn named_cdi(
        dir: &tempfile::TempDir,
        spec: &mut Value,
        policy: &Policy,
        facts: &Facts,
    ) -> ContainerResult<()> {
        let nri = NriAdjust {
            draft: draft_of(spec, "img"),
            answers: vec![answer(
                "10-p",
                Adjustment {
                    cdi_devices: vec!["fake.vendor.com/dev=d0".into()],
                    ..Adjustment::default()
                },
            )],
        };
        adjust(
            &nri,
            policy,
            facts,
            &[dir.path().into()],
            false,
            "img",
            "c1",
            spec,
        )
    }

    #[test]
    fn what_a_cdi_device_of_an_answer_adds_is_held_to_the_policy() {
        // (hooks, with the policy that forbids them)
        let hook =
            cdi_dir("      hooks:\n        - hookName: poststop\n          path: /usr/bin/true\n");
        let no_hooks = Policy {
            allow_hooks: false,
            ..Policy::default()
        };
        let mut spec = generated();
        let before = spec.clone();
        let e = named_cdi(&hook, &mut spec, &no_hooks, &facts()).unwrap_err();
        assert!(e.to_string().contains("breaks a rule"), "{e}");
        assert_eq!(spec, before, "a refused adjustment changes nothing");
        // (and the policy that allows them gets the hook)
        named_cdi(&hook, &mut spec, &Policy::default(), &facts()).unwrap();
        assert_eq!(spec["hooks"]["poststop"][0]["path"], "/usr/bin/true");

        // (a mount over a mount of the image, one in /proc)
        for target in ["/data/x", "/proc/x"] {
            let dir = cdi_dir(&format!(
                "      mounts:\n        - hostPath: /etc\n          containerPath: {target}\n          options: [ro, bind]\n"
            ));
            let facts = Facts {
                image_mounts: vec!["/data".into()],
                ..facts()
            };
            let mut spec = generated();
            let e = named_cdi(&dir, &mut spec, &Policy::default(), &facts).unwrap_err();
            assert!(
                e.to_string().contains("a mount is where none may be"),
                "{target}: {e}"
            );
        }
        // (a device node in /sys)
        let dir = cdi_dir(
            "      deviceNodes:\n        - path: /sys/null\n          hostPath: /dev/null\n",
        );
        let mut spec = generated();
        let e = named_cdi(&dir, &mut spec, &Policy::default(), &facts()).unwrap_err();
        // (a mount at it, or the node: either way it is where none may be)
        assert!(e.to_string().contains("where none may be"), "{e}");
        // (an RDT group that is not a name, which the CDI library lets by)
        let dir = cdi_dir("      intelRdt:\n        closID: \"a\\0b\"\n");
        let mut spec = generated();
        let e = named_cdi(&dir, &mut spec, &Policy::default(), &facts()).unwrap_err();
        assert!(e.to_string().contains("RDT group"), "{e}");
        // (a mount at a place of its own is fine)
        let dir = cdi_dir(
            "      mounts:\n        - hostPath: /etc\n          containerPath: /mnt/etc\n          options: [ro, bind]\n",
        );
        let mut spec = generated();
        named_cdi(&dir, &mut spec, &Policy::default(), &facts()).unwrap();
        assert!(spec["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["destination"] == "/mnt/etc"));
    }

    #[test]
    fn an_adjustment_of_too_many_mounts_is_refused_before_it_is_applied() {
        let adj = Adjustment {
            mounts: (0..4097)
                .map(|i| {
                    Edit::Set(Mount {
                        destination: format!("/m{i}"),
                        kind: "tmpfs".into(),
                        source: "tmpfs".into(),
                        options: vec![],
                    })
                })
                .collect(),
            ..Adjustment::default()
        };
        assert!(refused(adj, &Policy::default(), &facts()).contains("at most 4096"));
    }

    fn node_at(path: &str) -> Adjustment {
        Adjustment {
            devices: vec![Edit::Set(Device {
                path: path.into(),
                kind: "c".into(),
                major: 1,
                minor: 3,
                ..Device::default()
            })],
            ..Adjustment::default()
        }
    }

    fn mount_at(dest: &str) -> Adjustment {
        Adjustment {
            mounts: vec![Edit::Set(Mount {
                destination: dest.into(),
                kind: "bind".into(),
                source: "/etc".into(),
                options: vec!["rbind".into()],
            })],
            ..Adjustment::default()
        }
    }

    /// The configuration of a plain container with `extra` mounts.
    fn with_mounts(extra: Vec<Value>) -> Value {
        let mut spec = generated();
        spec["mounts"].as_array_mut().unwrap().extend(extra);
        spec
    }

    fn bind_json(dest: &str, source: &str) -> Value {
        json!({"destination": dest, "type": "bind", "source": source, "options": ["rbind"]})
    }

    /// A plugin's answer that adds `adj`, on the configuration `spec`.
    fn adjust_plain(spec: &mut Value, facts: &Facts, adj: Adjustment) -> ContainerResult<()> {
        adjusted(spec, &Policy::default(), facts, vec![answer("10-p", adj)])
    }

    #[test]
    fn a_pod_with_nested_volumes_gets_its_devices_and_mounts() {
        // (the service account is mounted at /var/run/secrets/..., where
        // the images of most distributions have /var/run -> /run, and a
        // volume under it: the engine judges clean text, the runtime places
        // the mounts)
        let sa = "/var/run/secrets/kubernetes.io/serviceaccount";
        let spec = || {
            with_mounts(vec![
                bind_json(sa, "/srv/sa"),
                bind_json(&format!("{sa}/token"), "/srv/token"),
            ])
        };
        for adj in [
            node_at("/dev/nvidia0"),
            mount_at("/opt/x"),
            mount_at(&format!("{sa}/more")),
            mount_at("/var/run/x"),
        ] {
            adjust_plain(&mut spec(), &facts(), adj).unwrap();
        }
        let mut both = mount_at("/opt/x");
        both.devices = node_at("/dev/nvidia0").devices;
        adjust_plain(&mut spec(), &facts(), both).unwrap();
        // (a mount over /proc stays refused)
        let e = adjust_plain(&mut spec(), &facts(), mount_at("/proc/x")).unwrap_err();
        assert!(e.to_string().contains("/proc"), "{e}");
    }

    #[test]
    fn a_mount_that_went_leaves_nothing_under_it_in_the_image() {
        // (a plugin that removes /dev, the tmpfs of the runtime: /dev/pts
        // and the nodes would be made in the /dev of the image)
        let remove = |dest: &str| Adjustment {
            mounts: vec![Edit::Remove(dest.into())],
            ..Adjustment::default()
        };
        let mut spec = generated();
        let before = spec.clone();
        let e = adjust_plain(&mut spec, &facts(), remove("/dev")).unwrap_err();
        assert!(e.to_string().contains("went that mounts or devices"), "{e}");
        assert_eq!(spec, before);
        // (one with nothing under it goes: the container's /dev/mqueue)
        let mut spec = generated();
        adjust_plain(&mut spec, &facts(), remove("/dev/mqueue")).unwrap();
    }

    #[test]
    fn an_rdt_group_is_judged_by_the_name_the_engine_writes() {
        let edit = Adjustment {
            rdt: Some(velarx_nri_core::RdtEdit {
                clos_id: Some("g".repeat(128)),
                schemata: Some(vec!["L3:0=f".into()]),
                ..Default::default()
            }),
            ..Adjustment::default()
        };
        let run = |container: &str| {
            let mut spec = generated();
            let nri = NriAdjust {
                draft: draft_of(&spec, "img"),
                answers: vec![answer("10-p", edit.clone())],
            };
            let done = adjust(
                &nri,
                &Policy::default(),
                &facts(),
                &[],
                false,
                "img",
                container,
                &mut spec,
            );
            (done, spec)
        };
        // (the name and the id of the container: a name of the file system)
        let (done, spec) = run("c1");
        done.unwrap();
        assert_eq!(
            spec["linux"]["intelRdt"]["closID"],
            format!("{}-c1", "g".repeat(128))
        );
        // (and not one that is too long for it)
        let before = generated();
        let (done, spec) = run(&"c".repeat(200));
        let e = done.unwrap_err();
        assert!(e.to_string().contains("not a name resctrl has"), "{e}");
        assert_eq!(
            spec["linux"].get("intelRdt"),
            before["linux"].get("intelRdt")
        );
    }

    #[test]
    fn a_group_without_schemata_is_named_for_its_container_unless_it_exists() {
        // (a plugin that names a group `foo-<id of another container>`: the
        // removal of that container takes the groups named `-<its id>`, and
        // this one is not made under that name)
        let other = "0123456789abcdef0123456789abcdef";
        let group = |name: &str, facts: &Facts| {
            let mut spec = generated();
            let adj = Adjustment {
                rdt: Some(velarx_nri_core::RdtEdit {
                    clos_id: Some(name.into()),
                    ..Default::default()
                }),
                ..Adjustment::default()
            };
            adjusted(
                &mut spec,
                &Policy::default(),
                facts,
                vec![answer("10-p", adj)],
            )
            .unwrap();
            spec["linux"]["intelRdt"]["closID"].clone()
        };
        let name = format!("foo-{other}");
        assert_eq!(group(&name, &facts()), json!(format!("{name}-c1")));
        // (one that exists is joined as it is: the plugin makes nothing)
        let facts = Facts {
            resctrl_groups: vec!["shared".into()],
            ..facts()
        };
        assert_eq!(group("shared", &facts), json!("shared"));
        assert_eq!(group("new", &facts), json!("new-c1"));
    }

    #[test]
    fn a_cdi_device_does_not_add_groups_or_write_schemata_of_a_group_that_exists() {
        let gids = cdi_dir("      additionalGids: [44]\n");
        let mut spec = generated();
        let before = spec.clone();
        let e = named_cdi(&gids, &mut spec, &Policy::default(), &facts()).unwrap_err();
        assert!(e.to_string().contains("supplementary groups"), "{e}");
        assert_eq!(spec, before);
        // (a group the container had stays: nothing is added)
        let mut with = generated();
        with["process"]["user"]["additionalGids"] = json!([44]);
        named_cdi(&gids, &mut with, &Policy::default(), &facts()).unwrap();
        // the group `/` and a group of another container, with schemata
        for id in ["\"/\"", "shared", "info"] {
            let dir = cdi_dir(&format!(
                "      intelRdt:\n        closID: {id}\n        l3CacheSchema: \"L3:0=f\"\n"
            ));
            let facts = Facts {
                resctrl_groups: vec!["shared".into()],
                ..facts()
            };
            let e = named_cdi(&dir, &mut generated(), &Policy::default(), &facts).unwrap_err();
            assert!(
                e.to_string().contains("RDT group") || e.to_string().contains("schemata"),
                "{id}: {e}"
            );
        }
        // a new group is fine, and a plugin that changes the group of the
        // device keeps the schemata the device wrote (the model has them)
        let dir = cdi_dir(
            "      intelRdt:\n        closID: gold\n        l3CacheSchema: \"L3:0=f\"\n        memBwSchema: \"MB:0=50\"\n",
        );
        let mut spec = generated();
        let nri = NriAdjust {
            draft: draft_of(&spec, "img"),
            answers: vec![answer(
                "10-p",
                Adjustment {
                    cdi_devices: vec!["fake.vendor.com/dev=d0".into()],
                    rdt: Some(velarx_nri_core::RdtEdit {
                        enable_monitoring: Some(true),
                        ..Default::default()
                    }),
                    ..Adjustment::default()
                },
            )],
        };
        adjust(
            &nri,
            &Policy::default(),
            &facts(),
            &[dir.path().into()],
            false,
            "img",
            "c1",
            &mut spec,
        )
        .unwrap();
        let rdt = &spec["linux"]["intelRdt"];
        // (a new group that gets schemata is the container's: two that
        // name `gold` at once do not share it)
        assert_eq!(rdt["closID"], "gold-c1");
        assert_eq!(rdt["l3CacheSchema"], "L3:0=f");
        assert_eq!(rdt["memBwSchema"], "MB:0=50");
        assert_eq!(rdt["enableMonitoring"], true);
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
