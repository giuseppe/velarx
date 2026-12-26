// SPDX-License-Identifier: Apache-2.0
//! The build arguments of a stage, the platform arguments (`TARGETARCH`...),
//! the platforms of the bases of the stages and the network of RUN.

use super::*;

/// The network of the RUN containers: any mode of `run --network` that
/// does not name another container or a pod: the build has none.
pub(super) fn build_network(mode: Option<&str>) -> BuildResult<Option<NetworkMode>> {
    match NetworkMode::parse(mode.unwrap_or("")) {
        NetworkMode::Unset | NetworkMode::Default | NetworkMode::Private => Ok(None),
        NetworkMode::Pod | NetworkMode::Container(_) => Err(BuildError::Parse(format!(
            "unsupported network `{}` for a build",
            mode.unwrap_or("")
        ))),
        m => Ok(Some(m)),
    }
}

impl<'a> Build<'a> {
    /// ARG: the arguments it declares, each with the value of the build
    /// argument, else of the platform argument (`TARGETARCH`: a default does
    /// not change it, as buildah's), else the default, else (for an argument
    /// declared again) its value among `outer`.
    pub(super) fn declare_args(
        &self,
        i: &Instr,
        lookup: parse::Lookup<'_>,
        outer: &[(String, Option<String>)],
    ) -> BuildResult<Vec<(String, Option<String>)>> {
        let words =
            parse::split_words(&i.args, self.file.escape, lookup).map_err(|e| step_error(i, e))?;
        if words.is_empty() {
            return Err(step_error(i, "ARG requires an argument"));
        }
        let mut declared = Vec::with_capacity(words.len());
        for w in words {
            let (name, default) = match w.split_once('=') {
                Some((n, d)) => (n.to_string(), Some(d.to_string())),
                None => (w.clone(), None),
            };
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(step_error(i, format!("invalid argument name `{name}`")));
            }
            let value = self
                .opts
                .build_args
                .get(&name)
                .cloned()
                // (`--source-date-epoch` is the value of its argument)
                .or_else(|| {
                    (name == "SOURCE_DATE_EPOCH")
                        .then(|| self.opts.flags.source_date_epoch.map(|t| t.to_string()))
                        .flatten()
                })
                .or_else(|| {
                    self::lookup(&platform_args(
                        self.platform.as_ref(),
                        &self.opts.build_args,
                    ))(&name)
                })
                .or(default)
                .or_else(|| self::lookup(outer)(&name));
            declared.push((name, value));
        }
        Ok(declared)
    }
}

/// Whether the image is for `platform` (any if none).
pub(super) fn platform_matches(
    image: &ImageMeta,
    platform: Option<&velarx_registry::platform::Platform>,
) -> bool {
    let Some(platform) = platform else {
        return true;
    };
    let Ok(config) = serde_json::from_str::<Value>(&image.config) else {
        return false;
    };
    let field = |k: &str| config.get(k).and_then(Value::as_str);
    platform.matches(
        field("os").unwrap_or("linux"),
        field("architecture").unwrap_or(""),
        field("variant"),
    )
}

/// The platform arguments every build has (`FROM --platform=$BUILDPLATFORM`,
/// `ARG TARGETARCH`): of the platform the image is for (the build's
/// platform, else the host's) and of the host; a `--build-arg` of a name
/// overrides it.
pub(super) fn platform_args(
    target: Option<&velarx_registry::platform::Platform>,
    build_args: &HashMap<String, String>,
) -> Vec<(String, Option<String>)> {
    use velarx_registry::platform::Platform;
    let host = Platform::host();
    let mut out = Vec::new();
    for (prefix, p) in [("TARGET", target.unwrap_or(&host)), ("BUILD", &host)] {
        let variant = p.variant.clone().unwrap_or_default();
        let all = [
            ("PLATFORM", p.to_string()),
            ("OS", p.os.clone()),
            ("ARCH", p.arch.clone()),
            ("VARIANT", variant),
        ];
        for (suffix, value) in all {
            let name = format!("{prefix}{suffix}");
            let value = build_args.get(&name).cloned().unwrap_or(value);
            out.push((name, Some(value)));
        }
    }
    out
}

/// The base images of the stages (not scratch, not an earlier stage), the
/// global arguments expanded as the build expands them; `from` (`--from`)
/// is the base of the first stage.
pub(super) fn base_images(
    file: &Containerfile,
    build_args: &HashMap<String, String>,
    platform: Option<&velarx_registry::platform::Platform>,
    from: Option<&str>,
) -> BuildResult<Vec<String>> {
    let predefined = platform_args(platform, build_args);
    let mut globals = predefined.clone();
    for i in &file.global_args {
        let words = parse::split_words(&i.args, file.escape, &lookup(&globals));
        for w in words.map_err(BuildError::Parse)? {
            let (name, default) = match w.split_once('=') {
                Some((n, d)) => (n.to_string(), Some(d.to_string())),
                None => (w.clone(), None),
            };
            let value = build_args
                .get(&name)
                .cloned()
                .or_else(|| lookup(&predefined)(&name))
                .or(default);
            set_kv(&mut globals, &name, value);
        }
    }
    let lookup = lookup(&globals);
    let mut out: Vec<String> = Vec::new();
    for (i, stage) in file.stages.iter().enumerate() {
        let base = match (from, i) {
            // `--from`: the base of the first stage
            (Some(from), 0) => from.to_string(),
            _ => parse::expand(&stage.base, file.escape, &lookup).map_err(BuildError::Parse)?,
        };
        let earlier = stage_before(&file.stages, &base, i).is_some();
        if base != "scratch" && !earlier && !out.contains(&base) {
            out.push(base);
        }
    }
    Ok(out)
}

/// The platform of an instance of an index, as --all-platforms takes it:
/// none for an artifact, an unknown OS or an architecture Go does not
/// know; arm64/v8 is arm64, arm is arm/v7.
pub(super) fn index_platform(instance: &Value) -> Option<velarx_registry::platform::Platform> {
    if instance["artifactType"]
        .as_str()
        .is_some_and(|a| !a.is_empty())
    {
        return None;
    }
    let p = instance.get("platform")?;
    let os = p["os"]
        .as_str()
        .filter(|o| !o.is_empty() && *o != "unknown")?;
    let arch = p["architecture"].as_str().filter(|a| !a.is_empty())?;
    let mut platform = velarx_registry::platform::Platform::parse(&format!("{os}/{arch}")).ok()?;
    if !velarx_types::oci::GO_ARCH.contains(&platform.arch.as_str()) {
        return None;
    }
    platform.variant = p["variant"]
        .as_str()
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    match (platform.arch.as_str(), platform.variant.as_deref()) {
        ("arm64", Some("v8")) => platform.variant = None,
        ("arm", None) => platform.variant = Some("v7".into()),
        _ => {}
    }
    Some(platform)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_platforms_and_bases_of_all_platforms() {
        let p = |v: Value| index_platform(&v).map(|p| p.to_string());
        let inst = |os: &str, arch: &str, variant: &str| json!({"platform": {"os": os, "architecture": arch, "variant": variant}});
        assert_eq!(
            p(inst("linux", "arm64", "v8")).as_deref(),
            Some("linux/arm64")
        );
        assert_eq!(p(inst("linux", "arm", "")).as_deref(), Some("linux/arm/v7"));
        assert_eq!(
            p(inst("linux", "x86_64", "")).as_deref(),
            Some("linux/amd64")
        );
        assert_eq!(p(inst("unknown", "amd64", "")), None);
        assert_eq!(p(inst("linux", "z80", "")), None);
        assert_eq!(p(json!({"digest": "x"})), None);
        let mut artifact = inst("linux", "amd64", "");
        artifact["artifactType"] = json!("application/x");
        assert_eq!(p(artifact), None);

        let f = Containerfile::parse(
            "ARG BASE=a:1\nFROM $BASE AS one\nFROM scratch\nFROM one\nFROM 0\nFROM b\nFROM a:1\n",
        )
        .unwrap();
        assert_eq!(
            base_images(&f, &HashMap::new(), None, None).unwrap(),
            ["a:1", "b"]
        );
        let args = HashMap::from([("BASE".to_string(), "c".to_string())]);
        assert_eq!(
            base_images(&f, &args, None, None).unwrap(),
            ["c", "b", "a:1"]
        );
        // (`--from` is the base of the first stage)
        assert_eq!(
            base_images(&f, &HashMap::new(), None, Some("d")).unwrap(),
            ["d", "b", "a:1"]
        );
    }

    #[test]
    fn test_the_platform_arguments() {
        use velarx_registry::platform::Platform;
        let get = |args: &[(String, Option<String>)], n: &str| lookup(args)(n);
        let target = Platform::parse("linux/arm64/v8").unwrap();
        let args = platform_args(Some(&target), &HashMap::new());
        assert_eq!(get(&args, "TARGETPLATFORM").unwrap(), "linux/arm64/v8");
        assert_eq!(get(&args, "TARGETOS").unwrap(), "linux");
        assert_eq!(get(&args, "TARGETARCH").unwrap(), "arm64");
        assert_eq!(get(&args, "TARGETVARIANT").unwrap(), "v8");
        let host = Platform::host();
        assert_eq!(get(&args, "BUILDARCH").unwrap(), host.arch);
        assert_eq!(get(&args, "BUILDPLATFORM").unwrap(), host.to_string());
        // (none asked: the host's; a build argument wins)
        let over = HashMap::from([("TARGETOS".to_string(), "freebsd".to_string())]);
        let args = platform_args(None, &over);
        assert_eq!(get(&args, "TARGETARCH").unwrap(), host.arch);
        assert_eq!(get(&args, "TARGETOS").unwrap(), "freebsd");
        // (a base image may use them)
        let f = Containerfile::parse("FROM img-$TARGETARCH\n").unwrap();
        assert_eq!(
            base_images(&f, &HashMap::new(), Some(&target), None).unwrap(),
            ["img-arm64"]
        );
    }

    #[test]
    fn test_network_modes() {
        assert_eq!(build_network(None).unwrap(), None);
        assert_eq!(build_network(Some("private")).unwrap(), None);
        assert_eq!(build_network(Some("none")).unwrap(), Some(NetworkMode::Off));
        assert_eq!(
            build_network(Some("mynet")).unwrap(),
            Some(NetworkMode::Network("mynet".into()))
        );
        assert_eq!(
            build_network(Some("ns:/proc/1/ns/net")).unwrap(),
            Some(NetworkMode::Ns("/proc/1/ns/net".into()))
        );
        assert_eq!(
            build_network(Some("pasta:-T,80")).unwrap(),
            Some(NetworkMode::Pasta(Some("-T,80".into())))
        );
        assert_eq!(
            build_network(Some("pasta")).unwrap(),
            Some(NetworkMode::Pasta(None))
        );
        for bad in ["container:abc", "pod"] {
            assert!(build_network(Some(bad)).is_err(), "{bad}");
        }
    }
}
