// SPDX-License-Identifier: Apache-2.0
//! The fields of the Kubernetes objects `kube play` reads and what is done
//! with the others, as podman decodes the documents: a known field of the
//! wrong type is an error; the fields that are not known, those that have no
//! effect and the kinds that are not played are skipped (`ignore`, the
//! default), skipped with a warning (`warn`) or an error (`strict`).

use serde_json::{Map, Value};

/// The fields podman knows, by the object they are in, and those of
/// Kubernetes that only this play applies (`appArmorProfile`,
/// `recursiveReadOnly`).  A name is followed by what it holds: `:TYPE` an
/// object of this table, `%` a map, `?` a boolean, `#` an integer, `~` not
/// looked at, else a scalar; then `*` for a list of them.  `!A|B` ends the
/// name of a field that has no effect in a play, unless it says what is the
/// case anyway (A or B).
const TYPES: &[(&str, &str)] = &[
    ("Pod", "kind apiVersion metadata:Meta spec:PodSpec status~"),
    (
        "Meta",
        "name generateName namespace selfLink uid resourceVersion \
         generation# creationTimestamp deletionTimestamp \
         deletionGracePeriodSeconds# labels% annotations% \
         ownerReferences~ finalizers* clusterName managedFields~",
    ),
    (
        "PodSpec",
        "volumes:Volume* initContainers:Container* containers:Container* \
         ephemeralContainers~! restartPolicy \
         terminationGracePeriodSeconds# activeDeadlineSeconds#! \
         dnsPolicy!ClusterFirst|ClusterFirstWithHostNet nodeSelector% \
         serviceAccountName serviceAccount automountServiceAccountToken? \
         nodeName hostNetwork? hostPID? hostIPC? shareProcessNamespace? \
         securityContext:PodSecurity \
         imagePullSecrets:LocalObjectReference* hostname subdomain \
         affinity:Affinity schedulerName hostAliases:HostAlias* \
         priorityClassName priority# dnsConfig:PodDNSConfig \
         readinessGates~! runtimeClassName! enableServiceLinks? \
         preemptionPolicy overhead% \
         topologySpreadConstraints:TopologySpreadConstraint* \
         setHostnameAsFQDN?!false hostUsers?",
    ),
    (
        "Volume",
        "name hostPath:HostPathVolumeSource \
         persistentVolumeClaim:ClaimSource \
         configMap:ConfigMapVolumeSource secret:SecretVolumeSource \
         emptyDir:EmptyDirVolumeSource image:ImageVolumeSource",
    ),
    ("HostPathVolumeSource", "path type"),
    ("ClaimSource", "claimName readOnly?!false"),
    (
        "ConfigMapVolumeSource",
        "name items:KeyToPath* defaultMode# optional?",
    ),
    ("KeyToPath", "key path mode#"),
    (
        "SecretVolumeSource",
        "secretName items:KeyToPath* defaultMode# optional?",
    ),
    ("EmptyDirVolumeSource", "medium sizeLimit"),
    ("ImageVolumeSource", "reference pullPolicy!"),
    (
        "Container",
        "name image command* args* workingDir ports:Port* \
         envFrom:EnvFrom* env:Env* resources:Resources \
         volumeMounts:VolumeMount* volumeDevices~! livenessProbe:Liveness \
         readinessProbe:Probe startupProbe:Probe lifecycle:Lifecycle \
         terminationMessagePath!/dev/termination-log \
         terminationMessagePolicy!File imagePullPolicy \
         securityContext:Security stdin? stdinOnce?!false tty?",
    ),
    ("Port", "name hostPort# containerPort# protocol hostIP"),
    (
        "EnvFrom",
        "prefix configMapRef:ConfigMapEnvSource secretRef:SecretEnvSource",
    ),
    ("ConfigMapEnvSource", "name optional?"),
    ("SecretEnvSource", "name optional?"),
    ("Env", "name value valueFrom:EnvSource"),
    (
        "EnvSource",
        "fieldRef:ObjectFieldSelector \
         resourceFieldRef:ResourceFieldSelector \
         configMapKeyRef:ConfigMapKeySelector \
         secretKeyRef:SecretKeySelector",
    ),
    ("ObjectFieldSelector", "apiVersion fieldPath"),
    ("ResourceFieldSelector", "containerName resource divisor"),
    ("ConfigMapKeySelector", "name key optional?"),
    ("SecretKeySelector", "name key optional?"),
    ("Resources", "limits% requests%"),
    (
        "VolumeMount",
        "name readOnly? mountPath subPath mountPropagation subPathExpr! \
         recursiveReadOnly",
    ),
    (
        "Liveness",
        "exec:ExecAction httpGet:HTTPGetAction tcpSocket:TCPSocketAction \
         initialDelaySeconds# timeoutSeconds# periodSeconds# \
         successThreshold#!1 failureThreshold# \
         terminationGracePeriodSeconds#!",
    ),
    ("ExecAction", "command*"),
    (
        "HTTPGetAction",
        "path port host scheme httpHeaders:HTTPHeader*",
    ),
    ("HTTPHeader", "name value"),
    ("TCPSocketAction", "port host"),
    (
        "Probe",
        "exec:ExecAction httpGet:HTTPGetAction tcpSocket:TCPSocketAction \
         initialDelaySeconds# timeoutSeconds# periodSeconds# \
         successThreshold# failureThreshold# \
         terminationGracePeriodSeconds#!",
    ),
    ("Lifecycle", "postStart~! preStop~! stopSignal"),
    (
        "Security",
        "capabilities:Capabilities privileged? \
         seLinuxOptions:SELinuxOptions runAsUser# runAsGroup# \
         runAsNonRoot? readOnlyRootFilesystem? allowPrivilegeEscalation? \
         procMount seccompProfile:SeccompProfile \
         appArmorProfile:AppArmorProfile",
    ),
    ("Capabilities", "add* drop*"),
    ("SELinuxOptions", "user role type filetype level"),
    ("SeccompProfile", "type localhostProfile"),
    ("AppArmorProfile", "type localhostProfile"),
    (
        "PodSecurity",
        "seLinuxOptions:SELinuxOptions runAsUser# runAsGroup# \
         runAsNonRoot? supplementalGroups* fsGroup#! sysctls:Sysctl* \
         fsGroupChangePolicy! seccompProfile:SeccompProfile \
         appArmorProfile:AppArmorProfile",
    ),
    ("Sysctl", "name value"),
    ("LocalObjectReference", "name"),
    (
        "Affinity",
        "nodeAffinity:NodeAffinity podAffinity:PodAffinity \
         podAntiAffinity:PodAntiAffinity",
    ),
    (
        "NodeAffinity",
        "requiredDuringSchedulingIgnoredDuringExecution:NodeSelector \
         preferredDuringSchedulingIgnoredDuringExecution:PreferredSchedulingTerm*",
    ),
    ("NodeSelector", "nodeSelectorTerms:NodeSelectorTerm*"),
    (
        "NodeSelectorTerm",
        "matchExpressions:NodeSelectorRequirement* \
         matchFields:NodeSelectorRequirement*",
    ),
    ("NodeSelectorRequirement", "key operator values*"),
    (
        "PreferredSchedulingTerm",
        "weight# preference:NodeSelectorTerm",
    ),
    (
        "PodAffinity",
        "requiredDuringSchedulingIgnoredDuringExecution:PodAffinityTerm* \
         preferredDuringSchedulingIgnoredDuringExecution:WeightedPodAffinityTerm*",
    ),
    (
        "PodAffinityTerm",
        "labelSelector:LabelSelector namespaces* topologyKey \
         namespaceSelector:LabelSelector",
    ),
    (
        "LabelSelector",
        "matchLabels% matchExpressions:LabelSelectorRequirement*",
    ),
    ("LabelSelectorRequirement", "key operator values*"),
    (
        "WeightedPodAffinityTerm",
        "weight# podAffinityTerm:PodAffinityTerm",
    ),
    (
        "PodAntiAffinity",
        "requiredDuringSchedulingIgnoredDuringExecution:PodAffinityTerm* \
         preferredDuringSchedulingIgnoredDuringExecution:WeightedPodAffinityTerm*",
    ),
    ("HostAlias", "ip hostnames*"),
    (
        "PodDNSConfig",
        "nameservers* searches* options:PodDNSConfigOption*",
    ),
    ("PodDNSConfigOption", "name value"),
    (
        "TopologySpreadConstraint",
        "maxSkew# topologyKey whenUnsatisfiable \
         labelSelector:LabelSelector",
    ),
    (
        "Deployment",
        "kind apiVersion metadata:Meta spec:DeploymentSpec status~",
    ),
    (
        "DeploymentSpec",
        "replicas# selector:LabelSelector template:Template \
         strategy:DeploymentStrategy minReadySeconds# \
         revisionHistoryLimit# paused? progressDeadlineSeconds#",
    ),
    ("Template", "metadata:Meta spec:PodSpec"),
    (
        "DeploymentStrategy",
        "type rollingUpdate:RollingUpdateDeployment",
    ),
    ("RollingUpdateDeployment", "maxUnavailable maxSurge"),
    (
        "ReplicaSet",
        "kind apiVersion metadata:Meta spec:ReplicaSetSpec status~",
    ),
    (
        "ReplicaSetSpec",
        "replicas# minReadySeconds# selector:LabelSelector \
         template:Template",
    ),
    (
        "DaemonSet",
        "kind apiVersion metadata:Meta spec:DaemonSetSpec status~",
    ),
    (
        "DaemonSetSpec",
        "selector:LabelSelector template:Template \
         updateStrategy:DaemonSetUpdateStrategy minReadySeconds# \
         revisionHistoryLimit#",
    ),
    (
        "DaemonSetUpdateStrategy",
        "type rollingUpdate:RollingUpdateDaemonSet",
    ),
    ("RollingUpdateDaemonSet", "maxUnavailable maxSurge"),
    ("Job", "kind apiVersion metadata:Meta spec:JobSpec status~"),
    (
        "JobSpec",
        "parallelism# completions# activeDeadlineSeconds#! \
         podFailurePolicy~! successPolicy~! backoffLimit# \
         backoffLimitPerIndex#! maxFailedIndexes#! selector:LabelSelector \
         manualSelector?!false template:Template \
         ttlSecondsAfterFinished#! completionMode!NonIndexed \
         suspend?!false podReplacementPolicy! managedBy!",
    ),
    (
        "PersistentVolumeClaim",
        "kind apiVersion metadata:Meta spec:ClaimSpec status~",
    ),
    (
        "ClaimSpec",
        "accessModes* selector~! resources:Resources volumeName! \
         storageClassName volumeMode!Filesystem dataSource~! \
         dataSourceRef~!",
    ),
    (
        "ConfigMap",
        "kind apiVersion metadata:Meta immutable? data% binaryData%",
    ),
    (
        "Secret",
        "kind apiVersion metadata:Meta immutable? data% stringData% type",
    ),
];

struct Field {
    name: &'static str,
    /// The type, `` of a scalar, or `%`, `?`, `#`, `~`
    holds: &'static str,
    list: bool,
    /// For a field without an effect, the values that ask for nothing
    without_effect: Option<&'static str>,
}

fn field(text: &'static str) -> Field {
    let (text, without_effect) = match text.split_once('!') {
        Some((text, values)) => (text, Some(values)),
        None => (text, None),
    };
    let (text, list) = match text.strip_suffix('*') {
        Some(text) => (text, true),
        None => (text, false),
    };
    let (name, holds) = match text.split_once(':') {
        Some(parts) => parts,
        None => text.split_at(text.trim_end_matches(['%', '?', '#', '~']).len()),
    };
    Field {
        name,
        holds,
        list,
        without_effect,
    }
}

/// The fields of an object, none for a type that is not in the table (a
/// kind that is not played).
fn fields(of: &str) -> Option<Vec<Field>> {
    let (_, text) = TYPES.iter().find(|(name, _)| *name == of)?;
    Some(text.split_whitespace().map(field).collect())
}

/// Whether the names are one to podman's JSON decoder.
fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn join(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_string()
    } else {
        format!("{path}.{name}")
    }
}

/// `from` over `to`, as podman's JSON decoder reads a second value of a
/// field: the fields of an object are added, anything else replaces it.
fn merge(to: &mut Value, from: Value) {
    match (to, from) {
        (Value::Object(to), Value::Object(from)) => {
            for (k, v) in from {
                merge(to.entry(k).or_insert(Value::Null), v);
            }
        }
        (to, from) => *to = from,
    }
}

/// The value with the names of its fields as Kubernetes writes them (podman
/// takes `readonlyRootFilesystem` for `readOnlyRootFilesystem`; two spellings
/// of one are merged in the order of the names), or what is not of the type of its field.
fn typed(v: Value, holds: &str, list: bool, path: &str) -> Result<Value, String> {
    if v.is_null() {
        return Ok(v);
    }
    if list {
        let Value::Array(items) = v else {
            return Err(format!("{path} is not a list"));
        };
        return items
            .into_iter()
            .enumerate()
            .map(|(i, item)| typed(item, holds, false, &format!("{path}[{i}]")))
            .collect();
    }
    let not = |what: &str| Err(format!("{path} is not {what}"));
    match (holds, v) {
        ("~", v) => Ok(v),
        ("%", v) if !v.is_object() => not("a map"),
        ("%", v) => Ok(v),
        ("?", v) if !matches!(v.as_str(), Some("true" | "false")) => not("true or false"),
        ("#", v) if v.as_str().is_none_or(|n| n.parse::<i64>().is_err()) => not("an integer"),
        ("" | "?" | "#", v) if v.is_object() || v.is_array() => not("a single value"),
        ("" | "?" | "#", v) => Ok(v),
        (of, Value::Object(map)) => {
            let known = fields(of).unwrap_or_default();
            let mut given: Vec<(String, Value)> = map.into_iter().collect();
            given.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = Map::new();
            for (k, x) in given {
                match known.iter().find(|f| same(f.name, &k)) {
                    Some(f) => {
                        let x = typed(x, f.holds, f.list, &join(path, f.name))?;
                        merge(out.entry(f.name).or_insert(Value::Null), x);
                    }
                    None => {
                        out.insert(k, x);
                    }
                }
            }
            Ok(Value::Object(out))
        }
        _ => not("a map of fields"),
    }
}

/// The value of the field `name` of a document, taken out of it.
fn take(doc: &mut Map<String, Value>, name: &str) -> Option<Value> {
    let mut keys: Vec<String> = doc.keys().filter(|k| same(k, name)).cloned().collect();
    keys.sort();
    keys.into_iter().filter_map(|k| doc.remove(&k)).last()
}

/// The documents of a YAML for a play or a down.  The items of a `List` are
/// documents of their own.
pub fn documents(yaml: &str) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for doc in crate::yaml::parse_documents(yaml).map_err(|e| e.to_string())? {
        let (kind, mut doc) = with_kind(doc)?;
        if kind != "List" {
            out.push(checked(&kind, doc)?);
            continue;
        }
        match take(&mut doc, "items") {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for item in items {
                    let (kind, item) = with_kind(item)?;
                    out.push(checked(&kind, item)?);
                }
            }
            Some(_) => return Err("kube List: items is not a list".into()),
        }
    }
    Ok(out)
}

/// The kind of a document, empty when it has none, and the document.
fn with_kind(doc: Value) -> Result<(String, Map<String, Value>), String> {
    let Value::Object(mut doc) = doc else {
        return Err("a document that is not a Kubernetes object".into());
    };
    let kind = match take(&mut doc, "kind") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(kind)) => kind,
        Some(_) => return Err("the kind of a document is not a string".into()),
    };
    doc.insert("kind".into(), kind.clone().into());
    Ok((kind, doc))
}

fn checked(kind: &str, doc: Map<String, Value>) -> Result<Value, String> {
    let doc = Value::Object(doc);
    if fields(kind).is_none() || !crate::play::is_played(kind) {
        return Ok(doc);
    }
    typed(doc, kind, false, "").map_err(|e| format!("kube {kind}: {e}"))
}

/// Whether a value asks for something.
fn is_set(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => true,
    }
}

fn walk(v: &Value, of: &str, path: &str, out: &mut Vec<String>) {
    if let Value::Array(items) = v {
        for (i, x) in items.iter().enumerate() {
            walk(x, of, &format!("{path}[{i}]"), out);
        }
        return;
    }
    let (Value::Object(map), Some(known)) = (v, fields(of)) else {
        return;
    };
    for (k, x) in map {
        let path = join(path, k);
        match known.iter().find(|f| same(f.name, k)) {
            None => out.push(format!("unknown field \"{path}\"")),
            Some(Field {
                without_effect: Some(values),
                ..
            }) if is_set(x)
                && !x
                    .as_str()
                    .is_some_and(|x| values.split('|').any(|v| v == x)) =>
            {
                out.push(format!("the field \"{path}\" has no effect"));
            }
            Some(f) => walk(x, f.holds, &path, out),
        }
    }
    if of == "Meta" {
        for k in map
            .get("annotations")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(Map::keys)
            .filter(|k| crate::play::annotation_without_effect(k))
        {
            out.push(format!("the annotation {k} has no effect"));
        }
    }
}

/// The fields of a document a play skips, as messages naming the kind and
/// the path of each (`kube Pod: unknown field
/// "spec.containers[0].bogusfield"`).
pub fn skipped_fields(doc: &Value) -> Vec<String> {
    let kind = doc.get("kind").and_then(Value::as_str).unwrap_or("");
    let mut found = Vec::new();
    walk(doc, kind, "", &mut found);
    found
        .into_iter()
        .map(|f| format!("kube {kind}: {f}"))
        .collect()
}

/// What a play does with what it skips of a YAML.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Ignore,
    Warn,
    Strict,
}

/// The warnings of the documents in a mode, or the error.
pub fn check(docs: &[Value], mode: Mode) -> Result<Vec<String>, String> {
    if mode == Mode::Ignore {
        return Ok(Vec::new());
    }
    let found: Vec<String> = docs
        .iter()
        .flat_map(|d| match d.get("kind").and_then(Value::as_str) {
            Some(kind) if crate::play::is_played(kind) => skipped_fields(d),
            kind => vec![format!(
                "kube kind \"{}\" is not supported",
                kind.unwrap_or("")
            )],
        })
        .collect();
    if mode == Mode::Warn || found.is_empty() {
        return Ok(found);
    }
    Err(format!("validating {}", found.join("; ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(spec: &str, container: &str) -> String {
        format!(
            "kind: Pod\nmetadata: {{name: p}}\nspec:\n{spec}  containers:\n  - name: c\n    image: i\n{container}"
        )
    }

    #[test]
    fn the_table_names_only_types_it_has() {
        for (of, _) in TYPES {
            assert_eq!(TYPES.iter().filter(|(n, _)| n == of).count(), 1, "{of}");
            for f in fields(of).unwrap() {
                assert!(
                    matches!(f.holds, "" | "%" | "?" | "#" | "~") || fields(f.holds).is_some(),
                    "{of}.{}: {}",
                    f.name,
                    f.holds
                );
                assert!(
                    f.name.bytes().all(|b| b.is_ascii_alphanumeric()),
                    "{}",
                    f.name
                );
            }
        }
    }

    #[test]
    fn the_modes() {
        let docs = documents(
            "kind: Service\nspec: {}\n---\nmetadata: {name: x}\n---\nkind: Pod\nmetadata: {name: p, nope: 1}\n",
        )
        .unwrap();
        let kind = "kube kind \"Service\" is not supported";
        let none = "kube kind \"\" is not supported";
        let field = "kube Pod: unknown field \"metadata.nope\"";
        assert_eq!(check(&docs, Mode::default()).unwrap(), Vec::<String>::new());
        assert_eq!(check(&docs, Mode::Warn).unwrap(), [kind, none, field]);
        assert_eq!(
            check(&docs, Mode::Strict).unwrap_err(),
            format!("validating {kind}; {none}; {field}")
        );
        let plain = documents(&pod("", "")).unwrap();
        assert!(check(&plain, Mode::Strict).unwrap().is_empty());
    }

    #[test]
    fn the_unknown_fields_and_only_them() {
        let found = |yaml: &str| -> Vec<String> {
            documents(yaml)
                .unwrap()
                .iter()
                .flat_map(skipped_fields)
                .collect()
        };
        let yaml = pod(
            "  affinity: {nodeAffinity: {x: 1}}\n  nodeSelector: {any: thing}\n",
            "    bogusfield: nope\n    ports:\n    - {containerPort: 80, bad: 1}\n    livenessProbe:\n      exec: {command: [x], y: 1}\n      periodSeconds: 1\n    env: [{name: A, valueFrom: {nope: 1}}]\n",
        );
        assert_eq!(
            found(&yaml),
            [
                "spec.affinity.nodeAffinity.x",
                "spec.containers[0].bogusfield",
                "spec.containers[0].env[0].valueFrom.nope",
                "spec.containers[0].livenessProbe.exec.y",
                "spec.containers[0].ports[0].bad",
            ]
            .map(|p| format!("kube Pod: unknown field \"{p}\""))
        );
        assert_eq!(
            found("kind: ConfigMap\nmetadata: {name: m}\ndata: {k: v}\nspec: x\n"),
            ["kube ConfigMap: unknown field \"spec\""]
        );
    }

    #[test]
    fn the_fields_without_an_effect_are_told() {
        let job = |spec: &str| {
            format!(
                "kind: Job\nmetadata: {{name: j}}\nspec: {{template: {{spec: {{}}}}, {spec}}}\n"
            )
        };
        let claim = |spec: &str| format!("kind: PersistentVolumeClaim\nspec: {{{spec}}}\n");
        for (yaml, path) in [
            (pod("  activeDeadlineSeconds: 5\n", ""), "spec.activeDeadlineSeconds"),
            (pod("  dnsPolicy: None\n", ""), "spec.dnsPolicy"),
            (pod("  setHostnameAsFQDN: true\n", ""), "spec.setHostnameAsFQDN"),
            (pod("  runtimeClassName: gvisor\n", ""), "spec.runtimeClassName"),
            (
                pod("", "    volumeMounts: [{name: v, mountPath: /v, subPathExpr: $(A)}]\n"),
                "spec.containers[0].volumeMounts[0].subPathExpr",
            ),
            (pod("  securityContext: {fsGroup: 1000}\n", ""), "spec.securityContext.fsGroup"),
            (
                pod("", "    lifecycle: {preStop: {exec: {command: [x]}}}\n"),
                "spec.containers[0].lifecycle.preStop",
            ),
            (
                pod("", "    volumeDevices: [{name: a, devicePath: /d}]\n"),
                "spec.containers[0].volumeDevices",
            ),
            (
                pod("", "    terminationMessagePath: /x\n"),
                "spec.containers[0].terminationMessagePath",
            ),
            (
                pod("", "    livenessProbe: {exec: {command: [x]}, successThreshold: 2}\n"),
                "spec.containers[0].livenessProbe.successThreshold",
            ),
            (
                pod("  volumes: [{name: v, persistentVolumeClaim: {claimName: c, readOnly: true}}]\n", ""),
                "spec.volumes[0].persistentVolumeClaim.readOnly",
            ),
            (job("ttlSecondsAfterFinished: 4"), "spec.ttlSecondsAfterFinished"),
            (claim("volumeMode: Block"), "spec.volumeMode"),
            (claim("dataSource: {kind: x, name: o}"), "spec.dataSource"),
        ] {
            let docs = documents(&yaml).unwrap();
            let want = format!("the field \"{path}\" has no effect");
            let e = check(&docs, Mode::Strict).unwrap_err();
            assert!(e.contains(&want), "{yaml}: {e}");
            assert!(check(&docs, Mode::Ignore).unwrap().is_empty());
        }
        // the defaults of Kubernetes, and what only steers a cluster
        let docs = documents(&pod(
            "  dnsPolicy: ClusterFirst\n  nodeSelector: {a: b}\n  setHostnameAsFQDN: false\n",
            "    terminationMessagePath: /dev/termination-log\n    stdinOnce: false\n    livenessProbe: {exec: {command: [x]}, successThreshold: 1}\n    lifecycle: {}\n",
        ))
        .unwrap();
        check(&docs, Mode::Strict).unwrap();
        let docs = documents(
            "kind: Pod\nmetadata: {name: p, annotations: {io.podman.annotations.bogus: x, a: b}}\n",
        )
        .unwrap();
        assert_eq!(
            check(&docs, Mode::Warn).unwrap(),
            ["kube Pod: the annotation io.podman.annotations.bogus has no effect"]
        );
    }

    #[test]
    fn a_known_field_of_a_wrong_type_is_an_error() {
        for (yaml, what) in [
            (
                pod("", "    securityContext: {readOnlyRootFilesystem: yes}\n"),
                "spec.containers[0].securityContext.readOnlyRootFilesystem is not true or false",
            ),
            (
                pod("", "    securityContext: [a]\n"),
                "spec.containers[0].securityContext is not a map of fields",
            ),
            (
                pod("", "    command: true\n"),
                "spec.containers[0].command is not a list",
            ),
            (
                pod("", "    command: [{a: b}]\n"),
                "command[0] is not a single value",
            ),
            (
                pod("  priority: high\n", ""),
                "spec.priority is not an integer",
            ),
            (
                pod("  nodeSelector: x\n", ""),
                "spec.nodeSelector is not a map",
            ),
            ("kind: List\nitems: 3\n".into(), "items is not a list"),
            ("kind: [Pod]\n".into(), "kind"),
            ("some text\n".into(), "not a Kubernetes object"),
        ] {
            let e = documents(&yaml).unwrap_err();
            assert!(e.contains(what), "{yaml}: {e}");
        }
        documents(&pod("  securityContext:\n", "    ports:\n    tty: True\n")).unwrap();
        // nothing is known of a kind that is not played
        documents("kind: Service\nmetadata: 3\n").unwrap();
    }

    #[test]
    fn the_case_of_a_name_does_not_matter() {
        let docs = documents(
            "Kind: Pod\nMetadata: {Name: p}\nspec:\n  containers:\n  - name: c\n    image: i\n    securityContext: {readonlyRootFilesystem: true, readOnlyRootFilesystem: false}\n",
        )
        .unwrap();
        assert_eq!(docs[0]["kind"], "Pod");
        assert_eq!(docs[0]["metadata"]["name"], "p");
        assert_eq!(
            docs[0]["spec"]["containers"][0]["securityContext"],
            serde_json::json!({"readOnlyRootFilesystem": "true"})
        );
        assert!(check(&docs, Mode::Strict).unwrap().is_empty());
        // a block in two spellings is one block; a later null clears it
        let of = |second: &str| {
            let yaml = pod("", &format!("    SecurityContext: {{runAsUser: 5, capabilities: {{drop: [ALL]}}}}\n    securityContext: {second}\n"));
            documents(&yaml).unwrap()[0]["spec"]["containers"][0]["securityContext"].clone()
        };
        assert_eq!(
            of("{privileged: false, capabilities: {add: [X]}}"),
            serde_json::json!({"runAsUser": "5", "privileged": "false",
                "capabilities": {"add": ["X"], "drop": ["ALL"]}})
        );
        assert!(of("null").is_null());
    }

    #[test]
    fn the_items_of_a_list_are_documents() {
        let docs = documents(
            "kind: List\nitems:\n- kind: Pod\n  metadata: {name: a}\n- kind: List\n  items: [{kind: Pod}]\n---\nkind: Pod\nmetadata: {name: b}\n",
        )
        .unwrap();
        let kinds: Vec<_> = docs.iter().map(|d| d["kind"].as_str().unwrap()).collect();
        // (a List in a List is a kind that is not played)
        assert_eq!(kinds, ["Pod", "List", "Pod"]);
        assert_eq!(docs[0]["metadata"]["name"], "a");
        assert!(documents("kind: List\n").unwrap().is_empty());
    }
}
