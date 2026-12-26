// SPDX-License-Identifier: Apache-2.0
//! What a BuildKit client asks of the `dockerfile.v0` frontend, as a build
//! of velarx: the frontend attributes (`build-arg:NAME`, `label:NAME`,
//! `target`, `platform`, `context:NAME`...), the exporter (the names of
//! the image), the cache, and the secrets and ssh agents the Dockerfile
//! mounts.  What velarx does not do is refused by name
//! (`Unimplemented`), never ignored when it changes the image.

use crate::proto::moby::buildkit::v1::{CacheOptions, CacheOptionsEntry, Exporter};
use std::collections::HashMap;
use tonic::Status;
use velarx_proto::buildspec::{
    BuildClient, BuildContextKind, BuildContextSpec, BuildEntitlement, BuildPair, BuildPull,
    BuildSpec,
};

/// The frontend velarx is.
pub(crate) const DOCKERFILE_FRONTEND: &str = "dockerfile.v0";

/// Where the build context is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ContextSource {
    /// The directory of the session of that name
    Local(String),
    /// A git repository or the URL of a tar
    Remote(String),
}

/// A build as the frontend attributes ask it.
#[derive(Debug, Clone)]
pub(crate) struct Frontend {
    pub spec: BuildSpec,
    /// The Dockerfile, a path in its directory
    pub filename: String,
    /// The directory of the session the Dockerfile is in: none when it is
    /// in the remote context
    pub dockerfile_local: Option<String>,
    pub context: ContextSource,
    /// The named contexts that are directories of the session: their
    /// names, and the names of the directories
    pub named_locals: Vec<(String, String)>,
}

fn unimplemented(what: impl std::fmt::Display) -> Status {
    Status::unimplemented(format!("velarx does not build with {what}"))
}

fn invalid(what: impl std::fmt::Display) -> Status {
    Status::invalid_argument(what.to_string())
}

/// Whether `s` is a context that is fetched: a git repository or an
/// http(s) URL, as BuildKit's frontend tells them.
fn is_remote(s: &str) -> bool {
    ["http://", "https://", "git://", "git@", "ssh://"]
        .iter()
        .any(|p| s.starts_with(p))
}

/// A path the client names in one of its directories, relative and
/// within it.
fn relative_path(what: &str, p: &str) -> Result<String, Status> {
    let p = p.trim_start_matches("./");
    if p.is_empty() || p.starts_with('/') || p.split('/').any(|c| c == "..") {
        return Err(invalid(format!("{what} {p:?}: a path in its directory")));
    }
    Ok(p.to_string())
}

/// The build that the attributes `attrs` of the `dockerfile.v0` frontend
/// ask, with the entitlements the client allows (`network.host`,
/// `security.insecure`).
pub(crate) fn frontend_of(
    attrs: &HashMap<String, String>,
    entitlements: &[String],
) -> Result<Frontend, Status> {
    let mut spec = BuildSpec {
        client: BuildClient::Docker,
        layers: true,
        tls_verify: true,
        ask_credentials: true,
        ..Default::default()
    };
    for e in entitlements {
        match e.as_str() {
            "network.host" => spec.allow.push(BuildEntitlement::NetworkHost),
            "security.insecure" => spec.allow.push(BuildEntitlement::SecurityInsecure),
            other => return Err(unimplemented(format_args!("the entitlement {other}"))),
        }
    }
    let attr = |k: &str| attrs.get(k).map(String::as_str);
    let filename = relative_path("the Dockerfile", attr("filename").unwrap_or("Dockerfile"))?;
    let context_key = attr("contextkey").unwrap_or("context").to_string();
    let context = match attr("context") {
        None => ContextSource::Local(context_key),
        Some(c) if is_remote(c) => ContextSource::Remote(c.to_string()),
        Some(c) => match c.strip_prefix("local:") {
            Some(name) => ContextSource::Local(name.to_string()),
            None => return Err(unimplemented(format_args!("the context {c:?}"))),
        },
    };
    let dockerfile_local = match (&context, attr("dockerfilekey")) {
        (_, Some(key)) => Some(key.to_string()),
        (ContextSource::Remote(_), None) => None,
        (ContextSource::Local(_), None) => Some("dockerfile".to_string()),
    };
    let mut named_locals = Vec::new();
    let mut keys: Vec<&String> = attrs.keys().collect();
    keys.sort();
    for key in keys {
        let value = attrs[key].as_str();
        if let Some(name) = key.strip_prefix("build-arg:") {
            spec.build_args.push(BuildPair {
                name: name.to_string(),
                value: value.to_string(),
            });
        } else if let Some(name) = key.strip_prefix("label:") {
            spec.labels.push(BuildPair {
                name: name.to_string(),
                value: value.to_string(),
            });
        } else if let Some(name) = key.strip_prefix("context:") {
            let (kind, source) = if let Some(image) = value.strip_prefix("docker-image://") {
                (BuildContextKind::Image, image.to_string())
            } else if is_remote(value) {
                (BuildContextKind::Url, value.to_string())
            } else if let Some(local) = value.strip_prefix("local:") {
                named_locals.push((name.to_string(), local.to_string()));
                continue;
            } else {
                return Err(unimplemented(format_args!(
                    "the build context {name}={value} (velarx takes docker-image://, a URL or a \
                     directory)"
                )));
            };
            spec.contexts.push(BuildContextSpec {
                name: name.to_string(),
                kind,
                source,
            });
        } else if key.starts_with("attest:") {
            return Err(unimplemented(format_args!(
                "attestations ({key}: --sbom, --provenance)"
            )));
        } else if key.starts_with("input:") || key.starts_with("input-metadata:") {
            return Err(unimplemented(format_args!("the frontend input {key}")));
        } else {
            match key.as_str() {
                "filename" | "contextkey" | "dockerfilekey" | "context" | "multi-platform"
                | "frontend.caps" => {}
                k if k.starts_with("sharedkey:") => {}
                "target" => spec.target = Some(value.to_string()).filter(|t| !t.is_empty()),
                "platform" if value.contains(',') => {
                    return Err(unimplemented(format_args!(
                        "several platforms at once ({value}) through BuildKit: build them with \
                         `velarx build --platform`"
                    )))
                }
                "platform" => spec.platform = Some(value.to_string()).filter(|p| !p.is_empty()),
                "no-cache" if value.is_empty() => spec.no_cache = true,
                "no-cache" => {
                    return Err(unimplemented(format_args!(
                        "the cache of some stages only (--no-cache-filter {value})"
                    )))
                }
                "image-resolve-mode" => {
                    spec.pull = match value {
                        "pull" => BuildPull::Always,
                        "default" | "local" | "" => BuildPull::Missing,
                        other => return Err(invalid(format!("image-resolve-mode {other:?}"))),
                    }
                }
                "force-network-mode" => {
                    spec.network = match value {
                        "" | "sandbox" | "default" => None,
                        "none" => Some("none".to_string()),
                        "host" => {
                            if !spec.allow.contains(&BuildEntitlement::NetworkHost) {
                                return Err(Status::permission_denied(
                                    "network.host is not allowed: --allow network.host",
                                ));
                            }
                            Some("host".to_string())
                        }
                        other => return Err(invalid(format!("the network mode {other:?}"))),
                    }
                }
                "add-hosts" => {
                    for h in value.split(',').filter(|h| !h.is_empty()) {
                        let (host, ip) = h
                            .split_once('=')
                            .ok_or_else(|| invalid(format!("add-hosts {h:?}: HOST=IP")))?;
                        spec.run.add_hosts.push(format!("{host}:{ip}"));
                    }
                }
                "shm-size" => {
                    let n: u64 = value
                        .parse()
                        .map_err(|_| invalid(format!("shm-size {value:?}")))?;
                    spec.run.shm_size = (n != 0).then_some(n);
                }
                "ulimit" => {
                    for u in value.split(',').filter(|u| !u.is_empty()) {
                        spec.run
                            .ulimits
                            .push(velarx_proto::request::Ulimit::parse(u).map_err(invalid)?);
                    }
                }
                "cgroup-parent" => {
                    spec.run.cgroup_parent = Some(value.to_string()).filter(|c| !c.is_empty())
                }
                "cache-imports" => {
                    let entries: Vec<CacheEntryJson> = serde_json::from_str(value)
                        .map_err(|e| invalid(format!("cache-imports: {e}")))?;
                    for e in entries {
                        if let Some(r) = cache_ref("--cache-from", &e.r#type, &e.attrs)? {
                            spec.flags.cache_from.push(r);
                        }
                    }
                }
                "cache-from" => spec
                    .flags
                    .cache_from
                    .extend(value.split(',').filter(|v| !v.is_empty()).map(String::from)),
                "requestid" => {
                    return Err(unimplemented(format_args!(
                        "the request {value} (--call, --check, --print)"
                    )))
                }
                "hostname" | "cmdline" | "source" => {
                    return Err(unimplemented(format_args!("the attribute {key}")))
                }
                other => tracing::debug!("the frontend attribute {other} is not read"),
            }
        }
    }
    match &context {
        ContextSource::Remote(url) => spec.remote = Some(url.clone()),
        ContextSource::Local(_) => {}
    }
    if dockerfile_local.is_none() {
        spec.containerfile = Some(filename.clone());
    }
    Ok(Frontend {
        spec,
        filename,
        dockerfile_local,
        context,
        named_locals,
    })
}

/// An entry of the attribute `cache-imports`, as the clients write it.
#[derive(serde::Deserialize)]
struct CacheEntryJson {
    #[serde(rename = "Type")]
    r#type: String,
    #[serde(rename = "Attrs", default)]
    attrs: HashMap<String, String>,
}

/// The repository of a cache of the type `kind` (`registry`), none for
/// one that needs nothing of the build (`inline`).
fn cache_ref(
    flag: &str,
    kind: &str,
    attrs: &HashMap<String, String>,
) -> Result<Option<String>, Status> {
    match kind {
        "registry" => attrs
            .get("ref")
            .filter(|r| !r.is_empty())
            .cloned()
            .map(Some)
            .ok_or_else(|| invalid(format!("{flag} type=registry without a ref"))),
        "inline" => Ok(None),
        other => Err(unimplemented(format_args!(
            "{flag} type={other} (velarx takes a registry)"
        ))),
    }
}

/// The caches of a `Solve`: those to read (`--cache-from`), those to
/// write (`--cache-to`).
pub(crate) fn cache_of(cache: Option<&CacheOptions>) -> Result<(Vec<String>, Vec<String>), Status> {
    let (mut from, mut to) = (Vec::new(), Vec::new());
    let Some(c) = cache else {
        return Ok((from, to));
    };
    let entry = |e: &CacheOptionsEntry, flag| cache_ref(flag, &e.r#type, &e.attrs);
    for e in &c.imports {
        from.extend(entry(e, "--cache-from")?);
    }
    from.extend(c.import_refs_deprecated.iter().cloned());
    for e in &c.exports {
        to.extend(entry(e, "--cache-to")?);
    }
    if !c.export_ref_deprecated.is_empty() {
        to.push(c.export_ref_deprecated.clone());
    }
    Ok((from, to))
}

/// The names the image gets of the exporter of a `Solve`: the image goes
/// into the store of velarx (`image`, `moby`, `docker` without a file,
/// the `--load` of buildx); a push is buildx's (it pushes with the API
/// after the build).  No exporter: the image has no name.
pub(crate) fn names_of(
    exporters: &[Exporter],
    deprecated: &str,
    deprecated_attrs: &HashMap<String, String>,
    session_exporter: bool,
) -> Result<Vec<String>, Status> {
    if session_exporter {
        return Err(unimplemented("the exporters of the session"));
    }
    let given;
    let exporters = if exporters.is_empty() && !deprecated.is_empty() {
        given = [Exporter {
            r#type: deprecated.to_string(),
            attrs: deprecated_attrs.clone(),
        }];
        &given[..]
    } else {
        exporters
    };
    match exporters {
        [] => Ok(Vec::new()),
        [e] => match e.r#type.as_str() {
            "image" | "moby" | "docker" => {
                if e.attrs.get("dest").is_some_and(|d| !d.is_empty()) {
                    return Err(unimplemented(format_args!(
                        "the exporter {} to a file: the image goes into the store",
                        e.r#type
                    )));
                }
                Ok(e.attrs
                    .get("name")
                    .into_iter()
                    .flat_map(|n| n.split(','))
                    .map(str::trim)
                    .filter(|n| !n.is_empty())
                    .map(String::from)
                    .collect())
            }
            other => Err(unimplemented(format_args!(
                "the exporter {other} (--output): the image goes into the store (--load, \
                 --push, or no output)"
            ))),
        },
        _ => Err(unimplemented("several exporters at once")),
    }
}

/// What the Dockerfile mounts of the client: the ids of its secrets and of
/// its ssh agents (`RUN --mount=type=secret`, `--mount=type=ssh`).  A
/// build asks only those of the session; an id that is a variable is not
/// known before the build and is left out.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Mounts {
    pub secrets: Vec<String>,
    pub ssh: Vec<String>,
}

pub(crate) fn mounts_of(dockerfile: &str) -> Mounts {
    let mut mounts = Mounts::default();
    const FLAG: &str = "--mount=";
    for (at, _) in dockerfile.match_indices(FLAG) {
        let value = dockerfile[at + FLAG.len()..]
            .split(|c: char| c.is_whitespace())
            .next()
            .unwrap_or("")
            .trim_matches(|c| c == '"' || c == '\'');
        let (mut kind, mut id, mut target) = (None, None, None);
        for kv in value.split(',') {
            match kv.split_once('=') {
                Some(("type", v)) => kind = Some(v),
                Some(("id", v)) => id = Some(v),
                Some(("target" | "dst" | "destination", v)) => target = Some(v),
                _ => {}
            }
        }
        let (list, id) = match kind {
            Some("secret") => (
                &mut mounts.secrets,
                id.or_else(|| target.and_then(|t| t.rsplit('/').next())),
            ),
            Some("ssh") => (&mut mounts.ssh, id.or(Some("default"))),
            _ => continue,
        };
        if let Some(id) = id.filter(|i| !i.is_empty() && !i.contains('$')) {
            if !list.iter().any(|x| x == id) {
                list.push(id.to_string());
            }
        }
    }
    mounts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(list: &[(&str, &str)]) -> HashMap<String, String> {
        list.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn the_attributes_buildx_sends_are_a_spec() {
        let f = frontend_of(
            &attrs(&[
                ("filename", "Dockerfile.dev"),
                ("build-arg:A", "1"),
                ("build-arg:B", ""),
                ("label:org.x", "y"),
                ("target", "final"),
                ("platform", "linux/arm64"),
                ("no-cache", ""),
                ("image-resolve-mode", "pull"),
                ("force-network-mode", "host"),
                ("add-hosts", "a=1.2.3.4,b=::1"),
                ("shm-size", "1048576"),
                ("ulimit", "nofile=1024:2048"),
                ("context:base", "docker-image://alpine:3"),
                ("context:src", "local:src"),
                ("context:git", "https://github.com/x/y.git"),
                ("sharedkey:localdir:src", "k"),
                ("multi-platform", "false"),
                (
                    "cache-imports",
                    r#"[{"Type":"registry","Attrs":{"ref":"r/cache"}}]"#,
                ),
            ]),
            &["network.host".to_string()],
        )
        .unwrap();
        let s = &f.spec;
        assert_eq!(s.client, BuildClient::Docker);
        assert!(s.layers && s.tls_verify && s.ask_credentials && s.no_cache);
        assert_eq!(f.filename, "Dockerfile.dev");
        assert_eq!(f.dockerfile_local.as_deref(), Some("dockerfile"));
        assert_eq!(f.context, ContextSource::Local("context".into()));
        assert_eq!(
            s.build_args,
            [BuildPair::parse("A=1"), BuildPair::parse("B=")]
        );
        assert_eq!(s.labels, [BuildPair::parse("org.x=y")]);
        assert_eq!(s.target.as_deref(), Some("final"));
        assert_eq!(s.platform.as_deref(), Some("linux/arm64"));
        assert_eq!(s.pull, BuildPull::Always);
        assert_eq!(s.network.as_deref(), Some("host"));
        assert_eq!(s.allow, [BuildEntitlement::NetworkHost]);
        assert_eq!(s.run.add_hosts, ["a:1.2.3.4", "b:::1"]);
        assert_eq!(s.run.shm_size, Some(1 << 20));
        assert_eq!(s.run.ulimits.len(), 1);
        assert_eq!(s.flags.cache_from, ["r/cache"]);
        assert_eq!(
            s.contexts,
            [
                BuildContextSpec {
                    name: "base".into(),
                    kind: BuildContextKind::Image,
                    source: "alpine:3".into()
                },
                BuildContextSpec {
                    name: "git".into(),
                    kind: BuildContextKind::Url,
                    source: "https://github.com/x/y.git".into()
                },
            ]
        );
        assert_eq!(f.named_locals, [("src".to_string(), "src".to_string())]);
        assert!(s.remote.is_none() && s.containerfile.is_none());
    }

    #[test]
    fn a_remote_context_has_its_dockerfile() {
        let f = frontend_of(&attrs(&[("context", "https://x/y.git#main")]), &[]).unwrap();
        assert_eq!(f.spec.remote.as_deref(), Some("https://x/y.git#main"));
        assert_eq!(f.dockerfile_local, None);
        assert_eq!(f.spec.containerfile.as_deref(), Some("Dockerfile"));
        // (-f of a file of the client)
        let f = frontend_of(
            &attrs(&[
                ("context", "https://x/y.git"),
                ("dockerfilekey", "dockerfile"),
            ]),
            &[],
        )
        .unwrap();
        assert_eq!(f.dockerfile_local.as_deref(), Some("dockerfile"));
        assert_eq!(f.spec.containerfile, None);
    }

    #[test]
    fn what_velarx_does_not_build_is_refused() {
        for (list, code) in [
            (
                vec![("platform", "linux/amd64,linux/arm64")],
                tonic::Code::Unimplemented,
            ),
            (vec![("no-cache", "stage")], tonic::Code::Unimplemented),
            (
                vec![("attest:provenance", "mode=min")],
                tonic::Code::Unimplemented,
            ),
            (
                vec![("requestid", "frontend.outline")],
                tonic::Code::Unimplemented,
            ),
            (
                vec![("context:x", "target:other")],
                tonic::Code::Unimplemented,
            ),
            (
                vec![("context", "input:context")],
                tonic::Code::Unimplemented,
            ),
            (
                vec![("force-network-mode", "host")],
                tonic::Code::PermissionDenied,
            ),
            (
                vec![("filename", "../Dockerfile")],
                tonic::Code::InvalidArgument,
            ),
            (
                vec![("cache-imports", r#"[{"Type":"gha"}]"#)],
                tonic::Code::Unimplemented,
            ),
        ] {
            let e = frontend_of(&attrs(&list), &[]).unwrap_err();
            assert_eq!(e.code(), code, "{list:?}: {e}");
        }
        assert!(frontend_of(&HashMap::new(), &["device".into()]).is_err());
    }

    #[test]
    fn the_exporter_names_the_image() {
        let e = |t: &str, attrs: &[(&str, &str)]| Exporter {
            r#type: t.into(),
            attrs: super::tests::attrs(attrs),
        };
        let none = HashMap::new();
        assert_eq!(
            names_of(
                &[e("moby", &[("name", "a:1,b:2"), ("push", "true")])],
                "",
                &none,
                false
            )
            .unwrap(),
            ["a:1", "b:2"]
        );
        assert!(names_of(&[], "", &none, false).unwrap().is_empty());
        assert_eq!(
            names_of(&[], "image", &attrs(&[("name", "c")]), false).unwrap(),
            ["c"]
        );
        for refused in [
            vec![e("local", &[("dest", "/x")])],
            vec![e("docker", &[("dest", "/x.tar")])],
            vec![e("image", &[]), e("oci", &[])],
        ] {
            assert_eq!(
                names_of(&refused, "", &none, false).unwrap_err().code(),
                tonic::Code::Unimplemented
            );
        }
        assert!(names_of(&[], "", &none, true).is_err());
    }

    #[test]
    fn the_caches_are_registries() {
        let entry = |t: &str, r: &str| CacheOptionsEntry {
            r#type: t.into(),
            attrs: attrs(&[("ref", r)]),
        };
        let c = CacheOptions {
            imports: vec![entry("registry", "r/a")],
            exports: vec![entry("registry", "r/b"), entry("inline", "")],
            ..Default::default()
        };
        assert_eq!(
            cache_of(Some(&c)).unwrap(),
            (vec!["r/a".to_string()], vec!["r/b".to_string()])
        );
        let c = CacheOptions {
            exports: vec![entry("local", "x")],
            ..Default::default()
        };
        assert!(cache_of(Some(&c)).is_err());
    }

    #[test]
    fn the_mounts_of_the_dockerfile() {
        let m = mounts_of(
            "FROM a\nRUN --mount=type=secret,id=npm --mount=type=secret,target=/run/s/tok \\\n  \
             --mount=type=ssh cat\nRUN --mount=type=ssh,id=gh,required=true \
             --mount=type=secret,id=$X --mount=type=cache,target=/c x\n\
             RUN --mount=\"type=secret,id=npm\" y\n",
        );
        assert_eq!(
            m,
            Mounts {
                secrets: vec!["npm".into(), "tok".into()],
                ssh: vec!["default".into(), "gh".into()],
            }
        );
    }
}
