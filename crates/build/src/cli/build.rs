// SPDX-License-Identifier: Apache-2.0
//! `velarx-build build`: podman's and buildah's options made the request
//! of a build, its context sent as a tar to the builder of this process,
//! and what the command writes after it (the id, its files, `--output`).

use super::args::{BuildArgs, BuildExtra};
use super::local::{BuildEvent, Local};
use super::{
    absolute_path, build_access, check_digest_flag, opt_mode, parse_duration, parse_memory_size,
    retry_of, write_file,
};
use velarx_wire::buildopts::BuildImageRequest;
use velarx_wire::progress::shown_unless;

/// Run the build `args` asks for.
pub fn run(args: BuildArgs, local: &Local) -> anyhow::Result<()> {
    let BuildArgs {
        tag,
        file,
        build_arg,
        label,
        no_cache,
        layers,
        rm,
        force_rm: _,
        target,
        platform,
        os,
        arch,
        variant,
        ignorefile,
        extra,
        unsupported,
        manifest,
        all_platforms,
        squash,
        squash_all,
        network,
        digest,
        tls_verify,
        pull,
        access,
        iidfile,
        iidfile_raw,
        metadata_file,
        quiet,
        context,
    } = args;
    if squash && squash_all {
        anyhow::bail!("cannot specify --squash-all with --squash");
    }
    check_digest_flag(digest.as_deref())?;
    if !rm {
        anyhow::bail!(
            "--rm=false is not supported by velarx: the containers of a build are always removed"
        );
    }
    let refused = unsupported.given();
    if !refused.is_empty() {
        anyhow::bail!(
            "not supported by velarx's build yet: {}",
            refused.join(", ")
        );
    }
    let BuildExtra {
        format,
        pull_always,
        pull_never,
        volume,
        env,
        unsetenv,
        unsetlabel,
        build_arg_file,
        add_host,
        dns,
        dns_option,
        dns_search,
        cap_add,
        cap_drop,
        security_opt,
        ulimit,
        device,
        shm_size,
        logfile,
        logsplit,
        jobs,
        secret,
        ssh,
        allow,
        build_context,
        from_image,
        group_add,
        no_hosts,
        no_hostname,
        stdin: run_stdin,
        memory,
        memory_swap,
        cpu_period,
        cpu_quota,
        cpu_shares,
        cpuset_cpus,
        cpuset_mems,
        cgroup_parent,
        ipc,
        pid,
        uts,
        cgroupns,
        userns,
        userns_uid_map,
        userns_gid_map,
        userns_uid_map_user,
        userns_gid_map_group,
        isolation,
        retry,
        retry_delay,
        timestamp,
        source_date_epoch,
        rewrite_timestamp,
        omit_history,
        inherit_labels,
        skip_unused_stages,
        source_policy_file,
        save_stages,
        stage_labels,
        cache_ttl,
        output,
        compress: _,
        load: _,
        progress: _,
        disable_content_trust: _,
        annotation,
        unsetannotation,
        inherit_annotations,
        created_annotation,
        identity_label,
        compat_volumes,
        cache_from,
        cache_to,
        mount,
        layer_label,
        cpp_flag,
        sbom,
        sbom_scanner_image,
        sbom_scanner_command,
        sbom_merge_strategy,
        sbom_output,
        sbom_purl_output,
        sbom_image_output,
        sbom_image_purl_output,
        os_version,
        os_feature,
        http_proxy,
        disable_compression: _,
        compression_format,
        compression_level: _,
        force_compression: _,
        runtime_flag,
        hooks_dir,
    } = extra;
    if stage_labels == Some(true) && save_stages != Some(true) {
        anyhow::bail!("--stage-labels requires --save-stages");
    }
    let pull = match (pull_always, pull_never) {
        (true, true) => {
            anyhow::bail!("--pull-always and --pull-never cannot be used together")
        }
        (true, false) => "always".to_string(),
        (false, true) => "never".to_string(),
        (false, false) => pull,
    };
    // the output of the build goes to the file; the ID stays on the
    // standard output
    let id_out = match &logfile {
        Some(path) => {
            let log = std::fs::File::create(path)
                .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
            let out = rustix::io::dup(rustix::stdio::stdout())?;
            rustix::stdio::dup2_stdout(&log)?;
            rustix::stdio::dup2_stderr(&log)?;
            Some(std::fs::File::from(out))
        }
        None => None,
    };
    // (buildah's: chroot is not one velarx has)
    match isolation.as_deref() {
        None | Some("" | "oci" | "rootless") => {}
        Some(i) => anyhow::bail!(
            "--isolation {i} is not supported by velarx: the steps run in the OCI runtime (oci)"
        ),
    }
    let memory_of = |s: &Option<String>| -> anyhow::Result<Option<i64>> {
        s.as_deref().map(parse_memory_size).transpose()
    };
    let resources = velarx_wire::request::ResourceLimits {
        memory: memory_of(&memory)?,
        memory_swap: memory_of(&memory_swap)?,
        cpu_period,
        cpu_quota,
        cpu_shares,
        cpuset_cpus,
        cpuset_mems,
        ..Default::default()
    };
    let limited = resources.memory.is_some()
        || resources.memory_swap.is_some()
        || resources.cpu_period.is_some()
        || resources.cpu_quota.is_some()
        || resources.cpu_shares.is_some()
        || resources.cpuset_cpus.is_some()
        || resources.cpuset_mems.is_some();
    let more = velarx_wire::request::BuildRun {
        group_add,
        no_hosts: no_hosts.unwrap_or(false),
        no_hostname: no_hostname.unwrap_or(false),
        resources: limited.then_some(resources),
        cgroup_parent,
        ipc: opt_mode("--ipc", ipc)?,
        pid: opt_mode("--pid", pid)?,
        uts: opt_mode("--uts", uts)?,
        cgroupns: opt_mode("--cgroupns", cgroupns)?,
        userns: opt_mode("--userns", userns)?,
        uidmap: userns_uid_map,
        gidmap: userns_gid_map,
        subuidname: userns_uid_map_user,
        subgidname: userns_gid_map_group,
        runtime_flags: runtime_flag,
        // (the directories of the engine's host, which is this one)
        hooks_dirs: hooks_dir
            .into_iter()
            .map(|d| absolute_path(d.to_string_lossy().into_owned()))
            .collect::<Result<_, _>>()?,
        ..Default::default()
    };
    let retry = retry_of(retry, retry_delay.as_deref()).map_err(anyhow::Error::msg)?;
    let source_date_epoch = match source_date_epoch {
        Some(t) => Some(t),
        None => match std::env::var("SOURCE_DATE_EPOCH")
            .ok()
            .filter(|v| !v.is_empty())
        {
            Some(v) => Some(v.parse::<i64>().map_err(|_| {
                anyhow::anyhow!("SOURCE_DATE_EPOCH `{v}` is not a number of seconds")
            })?),
            None => None,
        },
    };
    let flags = velarx_wire::buildopts::BuildFlags {
        from: from_image,
        retry,
        timestamp,
        source_date_epoch,
        rewrite_timestamp: rewrite_timestamp.unwrap_or(false),
        omit_history: omit_history.unwrap_or(false),
        inherit_labels: inherit_labels.unwrap_or(true),
        skip_unused_stages: skip_unused_stages.unwrap_or(true),
        source_policy: source_policy_file
            .map(|path| {
                std::fs::read_to_string(&path)
                    .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
            })
            .transpose()?,
        save_stages: save_stages.unwrap_or(false),
        stage_labels: stage_labels.unwrap_or(false),
        jobs: jobs.unwrap_or(1),
        cache_ttl_ms: cache_ttl
            .as_deref()
            .map(parse_duration)
            .transpose()
            .map_err(anyhow::Error::msg)?
            .map(|d| d.as_millis() as u64),
        annotations: annotation
            .iter()
            .map(|a| velarx_proto::buildspec::BuildPair::parse(a))
            .collect(),
        unset_annotations: unsetannotation,
        inherit_annotations: inherit_annotations.unwrap_or(true),
        created_annotation: created_annotation.unwrap_or(true),
        os_version,
        os_features: os_feature,
        compat_volumes: compat_volumes.unwrap_or(false),
        identity_label,
        cache_from,
        cache_to,
        run_mounts: mount,
        layer_labels: layer_label
            .iter()
            .map(|a| velarx_proto::buildspec::BuildPair::parse(a))
            .collect(),
        sbom: velarx_wire::sbom::SbomFlags {
            preset: sbom,
            scanner_image: sbom_scanner_image,
            scanner_commands: sbom_scanner_command,
            merge_strategy: sbom_merge_strategy,
            // (the files of the engine's host, which is this one for
            // a command that runs the engine)
            output: sbom_output.map(absolute_path).transpose()?,
            purl_output: sbom_purl_output.map(absolute_path).transpose()?,
            image_output: sbom_image_output,
            image_purl_output: sbom_image_purl_output,
        },
        proxy_env: velarx_wire::request::host_env(
            false,
            http_proxy.unwrap_or(true),
            std::env::vars(),
            &[],
        )
        .iter()
        .map(|a| velarx_proto::buildspec::BuildPair::parse(a))
        .collect(),
    };
    velarx_wire::buildopts::BuildFlagsCheck::check(&flags).map_err(anyhow::Error::msg)?;
    if let Some(c) = compression_format.as_deref() {
        velarx_proto::engine::LayerCompression::check_for_build(c).map_err(anyhow::Error::msg)?;
    }
    let outputs = output
        .iter()
        .map(|o| velarx_wire::buildopts::parse_output(o))
        .collect::<Result<Vec<_>, _>>()
        .map_err(anyhow::Error::msg)?;
    // (two tars one after the other are no archive one can read)
    if outputs
        .iter()
        .filter(|o| **o == velarx_wire::buildopts::Output::Tar(None))
        .count()
        > 1
    {
        anyhow::bail!("only one --output may be the standard output");
    }
    // (read as the build routes of the API read theirs)
    let parsed = velarx_wire::text::RunText {
        volumes: volume
            .iter()
            .map(|v| absolute_volume(v))
            .collect::<Result<_, _>>()?,
        add_hosts: add_host,
        dns,
        dns_search,
        dns_options: dns_option,
        cap_add,
        cap_drop,
        security_opts: security_opt,
        ulimits: ulimit,
        devices: device,
        shm_size: shm_size
            .as_deref()
            .map(parse_memory_size)
            .transpose()?
            .map(|s| s as u64),
        env,
        unset_env: unsetenv,
        unset_labels: unsetlabel,
        format,
        more,
    };
    let velarx_wire::text::RunParsed { run, env } = parsed
        .parse(|k| std::env::var(k).ok())
        .map_err(anyhow::Error::msg)?;
    // (buildah's words)
    let platform = (!platform.is_empty()).then(|| platform.join(","));
    if platform.is_some() && (os.is_some() || arch.is_some() || variant.is_some()) {
        anyhow::bail!("invalid --platform may not be used with --os, --arch, or --variant");
    }
    let platform =
        velarx_wire::flags::platform_of(platform, os, arch, variant).map_err(anyhow::Error::msg)?;
    // buildah: the digests of one image only (the id files take
    // the id the build gives, as podman's)
    if let Some(file) = &metadata_file {
        if all_platforms || platform.as_deref().is_some_and(|p| p.contains(',')) {
            anyhow::bail!(
                "building multiple images, but metadata file {:?} can only be used to store information about one image",
                file.display()
            );
        }
    }
    let (access, auth) = build_access(&access)?;
    let (context, file, pipe) = match context {
        Some(context) => (context, file, None),
        None => default_context(file)?,
    };
    // `-`: the context is a tar on the standard input, or a
    // Containerfile with an empty context
    let stdin = match pipe {
        Some(text) => Some(StdinContext::Containerfile(text)),
        None if context.as_os_str() == "-" => Some(StdinContext::read()?),
        None => None,
    };
    // (an URL or a git repository: the engine fetches it, and the
    // Containerfile is a file of it)
    let remote = context
        .to_str()
        .filter(|c| velarx_wire::buildopts::is_remote_context(c))
        .map(str::to_string);
    let url_file = match file.as_slice() {
        [f] => f
            .to_str()
            .filter(|f| velarx_wire::buildopts::is_remote_file(f)),
        _ => None,
    }
    .map(str::to_string);
    if remote.is_some() {
        if file.len() > 1 || file.iter().any(|f| f.as_os_str() == "-") {
            anyhow::bail!(
                "a remote build context takes one -f file of it, or an URL, not several or `-`"
            );
        }
        if ignorefile.is_some() {
            anyhow::bail!("--ignorefile cannot be used with a remote build context");
        }
    } else if file.len() > 1
        && file.iter().any(|f| {
            f.to_str()
                .is_some_and(velarx_wire::buildopts::is_remote_file)
        })
    {
        anyhow::bail!("an URL as the Containerfile is the only -f file");
    }
    let context = match stdin {
        Some(_) => context,
        None if remote.is_some() => context,
        None => context.canonicalize().map_err(|e| {
            anyhow::anyhow!(
                "the build context {}: {e}",
                velarx_wire::redact::urls(&context.display().to_string())
            )
        })?,
    };
    if file.is_empty()
        && stdin.is_none()
        && remote.is_none()
        && !["Containerfile", "Dockerfile"]
            .iter()
            .any(|n| context.join(n).is_file())
    {
        anyhow::bail!(
            "no Containerfile or Dockerfile specified or found in context directory, {}: no such file or directory",
            context.display()
        );
    }
    // A Containerfile outside of the context is sent with it, and
    // the daemon takes it out before the build.
    let mut extra: Option<(String, Vec<u8>)> = None;
    let mut containerfile_outside = false;
    let mut dockerfile = match (file.as_slice(), &stdin) {
        ([_, ..], Some(StdinContext::Containerfile(_))) => {
            anyhow::bail!("the Containerfile is the standard input: -f names one of a context")
        }
        ([], Some(StdinContext::Containerfile(_))) => Some("Containerfile".to_string()),
        // (a path in the tar of the standard input)
        ([f], Some(StdinContext::Tar(..))) => Some(f.to_string_lossy().into_owned()),
        ([_, _, ..], Some(StdinContext::Tar(..))) => {
            anyhow::bail!("several -f files need a context directory, not a tar on `-`")
        }
        ([], _) => None,
        ([_], _) if url_file.is_some() => None,
        ([f], None) if remote.is_some() => Some(f.to_string_lossy().into_owned()),
        // several files are one Containerfile, one after the other
        (files @ [_, _, ..], None) => {
            let mut text = Vec::new();
            let mut from_stdin = false;
            for f in files {
                let part = if f.as_os_str() == "-" {
                    use std::io::Read;
                    if std::mem::replace(&mut from_stdin, true) {
                        anyhow::bail!("-f - is given twice");
                    }
                    let mut part = Vec::new();
                    std::io::stdin().read_to_end(&mut part)?;
                    part
                } else if is_pipe(f) {
                    std::fs::read(f)
                        .map_err(|e| anyhow::anyhow!("the Containerfile {}: {e}", f.display()))?
                } else {
                    let abs = containerfile_path(f, &context)?;
                    if abs.extension().is_some_and(|e| e == "in") {
                        preprocess(&abs, &context, &cpp_flag)?
                    } else {
                        std::fs::read(&abs).map_err(|e| {
                            anyhow::anyhow!("the Containerfile {}: {e}", f.display())
                        })?
                    }
                };
                // (each file may start with a byte order mark)
                text.extend_from_slice(part.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&part));
                if !text.ends_with(b"\n") {
                    text.push(b'\n');
                }
            }
            let name = format!(".velarx-containerfile-{}", std::process::id());
            extra = Some((name.clone(), text));
            containerfile_outside = true;
            Some(name)
        }
        // `-f -`: the Containerfile is the standard input, the context a
        // directory; `-f <(...)` and `-f /dev/fd/N` are read as it is
        ([f], None) if f.as_os_str() == "-" || is_pipe(f) => {
            use std::io::Read;
            let mut text = Vec::new();
            if f.as_os_str() == "-" {
                std::io::stdin().read_to_end(&mut text)?;
            } else {
                text = std::fs::read(f)
                    .map_err(|e| anyhow::anyhow!("the Containerfile {}: {e}", f.display()))?;
            }
            let name = format!(".velarx-containerfile-{}", std::process::id());
            extra = Some((name.clone(), text));
            containerfile_outside = true;
            Some(name)
        }
        ([f], None) => {
            // as buildah: where the command is, else in the context
            let abs = containerfile_path(f, &context)?;
            if abs.extension().is_some_and(|e| e == "in") {
                let text = preprocess(&abs, &context, &cpp_flag)?;
                let name = format!(".velarx-containerfile-{}", std::process::id());
                extra = Some((name.clone(), text));
                containerfile_outside = true;
                Some(name)
            } else {
                match abs.strip_prefix(&context) {
                    Ok(rel) => Some(rel.to_string_lossy().to_string()),
                    Err(_) => {
                        let name = format!(".velarx-containerfile-{}", std::process::id());
                        extra = Some((name.clone(), std::fs::read(&abs)?));
                        containerfile_outside = true;
                        Some(name)
                    }
                }
            }
        }
    };
    let mut build_args = std::collections::HashMap::new();
    // the files first: an argument of the command line wins
    let mut from_files = Vec::new();
    for f in &build_arg_file {
        let text = std::fs::read_to_string(f)
            .map_err(|e| anyhow::anyhow!("reading the build arguments of {}: {e}", f.display()))?;
        from_files.extend(
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_string),
        );
    }
    for arg in from_files.into_iter().chain(build_arg) {
        match arg.split_once('=') {
            Some((k, v)) => {
                build_args.insert(k.to_string(), v.to_string());
            }
            None => {
                if let Ok(v) = std::env::var(&arg) {
                    build_args.insert(arg, v);
                }
            }
        }
    }
    let mut labels = std::collections::HashMap::new();
    for lbl in label {
        let (k, v) = lbl.split_once('=').unwrap_or((&lbl, ""));
        labels.insert(k.to_string(), v.to_string());
    }
    // `--ignorefile`, else the ignore file of the Containerfile
    let cf_ignore = match (&ignorefile, &stdin) {
        (None, None) if remote.is_none() => {
            let paths: Vec<std::path::PathBuf> = if file.is_empty() {
                // (the one of the two that is used)
                [context.join("Containerfile"), context.join("Dockerfile")]
                    .into_iter()
                    .filter(|p| p.is_file())
                    .take(1)
                    .collect()
            } else {
                file.iter()
                    .filter_map(|f| containerfile_path(f, &context).ok())
                    .collect()
            };
            containerfile_ignore(&paths)
        }
        _ => None,
    };
    // The engine applies (to what COPY sees) the ignore file of the
    // Containerfile it is given, else the context's: when the one
    // applied here is another (`--ignorefile`, that of a Containerfile
    // outside of the context, of several), it goes with the
    // Containerfile, added to the context, as `<name>.dockerignore`.
    let mut extras: Vec<(String, Vec<u8>)> = Vec::new();
    if let (None, Some(applied)) = (&stdin, ignorefile.as_ref().or(cf_ignore.as_ref())) {
        if ignorefile.is_some() || containerfile_outside {
            if extra.is_none() {
                let rel = match &dockerfile {
                    Some(d) => d.clone(),
                    None => ["Containerfile", "Dockerfile"]
                        .into_iter()
                        .find(|n| context.join(n).is_file())
                        .unwrap_or("Containerfile")
                        .to_string(),
                };
                let text = std::fs::read(context.join(&rel))
                    .map_err(|e| anyhow::anyhow!("the Containerfile {rel}: {e}"))?;
                let name = format!(".velarx-containerfile-{}", std::process::id());
                extra = Some((name.clone(), text));
                containerfile_outside = true;
                dockerfile = Some(name);
            }
            let text = std::fs::read(applied)
                .map_err(|e| anyhow::anyhow!("the ignore file {}: {e}", applied.display()))?;
            if text.len() as u64 > velarx_wire::parse::MAX_FILE {
                anyhow::bail!("the ignore file {} is too large", applied.display());
            }
            let name = dockerfile.clone().unwrap_or_default();
            extras.push((format!("{name}.dockerignore"), text));
        }
    }
    extras.splice(0..0, extra);
    // (an ignore file does not leave the build without its file)
    let keep: Vec<String> = match &dockerfile {
        Some(d) => vec![d.clone()],
        None => vec!["Containerfile".to_string(), "Dockerfile".to_string()],
    };
    let getenv = |k: &str| std::env::var(k).ok();
    let mut secrets = Vec::new();
    for spec in &secret {
        let (id, source) =
            velarx_wire::buildopts::parse_secret(spec, &|k| std::env::var_os(k).is_some())
                .map_err(anyhow::Error::msg)?;
        secrets.push(
            velarx_wire::buildopts::read_secret(&id, &source, &getenv)
                .map_err(anyhow::Error::msg)?,
        );
    }
    let mut agents = Vec::new();
    let mut ssh_ids = Vec::new();
    for spec in &ssh {
        let (id, path) =
            velarx_wire::buildopts::parse_ssh(spec, &getenv).map_err(anyhow::Error::msg)?;
        if ssh_ids.contains(&id) {
            anyhow::bail!("--ssh {id} is given twice");
        }
        ssh_ids.push(id);
        agents.push(path);
    }
    let mut contexts = Vec::new();
    let mut named_dirs = Vec::new();
    for spec in &build_context {
        use velarx_wire::buildopts::{ContextSource, ContextValue};
        let (name, value) =
            velarx_wire::buildopts::parse_build_context(spec).map_err(anyhow::Error::msg)?;
        let source = match value {
            ContextValue::Image(i) => ContextSource::Image(i),
            ContextValue::Url(u) => ContextSource::Url(u),
            ContextValue::Dir(d) => {
                if stdin.is_some() || remote.is_some() {
                    anyhow::bail!(
                        "--build-context {name}: a directory goes with a context directory, not `-` or a remote context"
                    );
                }
                let dir = velarx_wire::buildopts::context_dir(&d).map_err(anyhow::Error::msg)?;
                let upload = velarx_wire::buildopts::upload_name(named_dirs.len());
                if context.join(&upload).exists() {
                    anyhow::bail!("the context has a file named {upload}");
                }
                named_dirs.push((upload.clone(), dir));
                ContextSource::Upload(upload)
            }
        };
        contexts.push(velarx_wire::buildopts::NamedContextRequest { name, source });
    }
    let req = BuildImageRequest {
        dockerfile,
        containerfile_outside,
        containerfile_url: url_file,
        remote: remote.clone(),
        tags: tag,
        build_args,
        labels,
        no_cache,
        layers,
        target,
        platform,
        manifest,
        all_platforms,
        squash,
        squash_all,
        network,
        allow: velarx_base::entitlement::Entitlement::parse_list(&allow)
            .map_err(|e| anyhow::anyhow!("--allow: {e}"))?,
        digest,
        tls_verify,
        pull: Some(pull),
        access,
        ask_credentials: false,
        run,
        env,
        unset_env: parsed.unset_env,
        unset_labels: parsed.unset_labels,
        secrets,
        contexts,
        ssh: ssh_ids,
        stdin: run_stdin.unwrap_or(false),
        flags,
    };

    // --logsplit: the output of the build for each platform goes to
    // its own file (a build for one platform at the start, those of
    // several when each starts)
    if logsplit.is_some() && logfile.is_none() {
        anyhow::bail!("cannot use --logsplit without --logfile");
    }
    let split = logfile
        .clone()
        .filter(|_| logsplit == Some(true))
        .map(LogSplit);
    if let Some(split) = &split {
        let platforms: Vec<&str> = req
            .platform
            .as_deref()
            .unwrap_or("")
            .split(',')
            .filter(|p| !p.is_empty())
            .collect();
        if let [one] = platforms.as_slice() {
            split.switch(one)?;
        } else if platforms.is_empty() {
            split.switch(&format!("linux/{}", velarx_wire::flags::host_go_arch()))?;
        }
    }
    let own = local.store_directories();
    if stdin.is_none() && remote.is_none() {
        for dir in std::iter::once(&context).chain(named_dirs.iter().map(|(_, d)| d)) {
            not_in_the_store(dir, &own)?;
        }
    }
    let mut shown = shown_unless(quiet);
    let built = local.build(
        &req,
        Box::new(|w| match stdin {
            Some(s) => s.write(w),
            None if remote.is_some() => Ok(()),
            None => context_tar_without(
                &context,
                ignorefile.as_deref().or(cf_ignore.as_deref()),
                extras,
                &keep,
                &named_dirs,
                &own,
                w,
            )
            .map_err(std::io::Error::other),
        }),
        auth.as_ref(),
        &agents,
        &mut |event| match event {
            BuildEvent::Progress(p) => shown.event(&p),
            BuildEvent::Step(line) if !quiet => {
                shown.next_step();
                shown.print(&format!("{line}\n"));
            }
            BuildEvent::Output(output) if !quiet => shown.print(&output),
            BuildEvent::Run {
                stderr: false,
                output,
            } => shown.print(&output),
            BuildEvent::Run {
                stderr: true,
                output,
            } => shown.print_err(&output),
            BuildEvent::Report(output) if !quiet => shown.print_err(&output),
            BuildEvent::Platform(platform) => {
                if let Some(split) = &split {
                    if let Err(e) = split.switch(&platform) {
                        shown.print_err(&format!("Error: {e}\n"));
                    }
                }
            }
            _ => {}
        },
    );
    shown.finish();
    let image_id = built?;
    for output in &outputs {
        local.export_image(&image_id, output)?;
    }
    // buildah: the id in the files, or else on the standard output
    // (a manifest list is no image: its id is what the build gives)
    let id = match local.image(&image_id)? {
        Some(image) => image.id,
        None => image_id.clone(),
    };
    if let Some(path) = &iidfile {
        write_file(path, &velarx_shape::id_with_algorithm(&id))?;
    }
    if let Some(path) = &iidfile_raw {
        write_file(path, &id)?;
    }
    if let Some(path) = &metadata_file {
        // with --manifest the build gives the list, and the image
        // is its last instance (an instance added again moves to
        // the end)
        let image = match req.manifest {
            Some(_) => local.last_instance(&image_id)?,
            None => image_id.clone(),
        };
        write_file(
            path,
            &build_metadata(
                &local
                    .image(&image)?
                    .ok_or_else(|| anyhow::anyhow!("no image {image}"))?,
            )
            .to_string(),
        )?;
    }
    if iidfile.is_none() && iidfile_raw.is_none() {
        match id_out {
            Some(mut out) => {
                use std::io::Write;
                writeln!(out, "{id}")?;
            }
            None => println!("{id}"),
        }
    }
    Ok(())
}

/// The output of a build split by platform: `FILE_OS_ARCH` for each, which
/// the standard output and error of the command go to from the moment the
/// build for the platform starts.
struct LogSplit(std::path::PathBuf);

impl LogSplit {
    fn switch(&self, platform: &str) -> anyhow::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut parts = platform.split('/');
        let (os, arch) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let mut name = self.0.clone().into_os_string();
        name.push(format!("_{os}_{arch}"));
        let path = std::path::PathBuf::from(name);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| {
                anyhow::anyhow!("opening logfile: {:?}: {e}", path.display().to_string())
            })?;
        let _ = std::io::stdout().flush();
        rustix::stdio::dup2_stdout(&file)?;
        rustix::stdio::dup2_stderr(&file)?;
        Ok(())
    }
}

/// What `--metadata-file` writes (buildx's keys): the digest of the
/// manifest, the digest of the configuration and the descriptor of the
/// manifest.
fn build_metadata(image: &velarx_proto::workload::ImageRecord) -> serde_json::Value {
    serde_json::json!({
        "containerimage.digest": image.digest,
        "containerimage.config.digest": velarx_shape::id_with_algorithm(&image.id),
        "containerimage.descriptor": {
            "mediaType": image.manifest_type,
            "digest": image.digest,
            "size": image.manifest_size,
        },
    })
}

/// The ignore file of the first of `files` that has one, as buildah:
/// `<file>.dockerignore` before `<file>.containerignore`.
fn containerfile_ignore(files: &[std::path::PathBuf]) -> Option<std::path::PathBuf> {
    files.iter().find_map(|f| {
        let name = f.as_os_str().to_os_string();
        ["dockerignore", "containerignore"].iter().find_map(|ext| {
            let mut path = name.clone();
            path.push(format!(".{ext}"));
            let path = std::path::PathBuf::from(path);
            path.is_file().then_some(path)
        })
    })
}

/// The context of a build that names none, and its `-f` files, as podman: the
/// directory of the first file (not the current one, which may be a whole
/// home); with `-f -` alone the standard input (a Containerfile or a tar); the
/// current directory without `-f`.  A file that is a descriptor (/dev/fd,
/// /dev/stdin) has no directory: the text of the files is the last value, the
/// Containerfile of an empty context.
#[allow(clippy::type_complexity)]
fn default_context(
    files: Vec<std::path::PathBuf>,
) -> anyhow::Result<(std::path::PathBuf, Vec<std::path::PathBuf>, Option<Vec<u8>>)> {
    match files.as_slice() {
        [] => return Ok((".".into(), files, None)),
        [f] if f.as_os_str() == "-" => return Ok(("-".into(), Vec::new(), None)),
        _ => {}
    }
    let local = files.iter().find(|f| {
        f.as_os_str() != "-"
            && !f
                .to_str()
                .is_some_and(velarx_wire::buildopts::is_remote_file)
    });
    let Some(first) = local else {
        anyhow::bail!("no context directory and no Containerfile specified");
    };
    not_a_directory(first)?;
    let first = std::path::absolute(first)
        .map_err(|e| anyhow::anyhow!("the Containerfile {}: {e}", first.display()))?;
    if !is_descriptor(&first) {
        return Ok((first.parent().unwrap_or(&first).to_path_buf(), files, None));
    }
    let mut text = Vec::new();
    for f in &files {
        not_a_directory(f)?;
        let part = if f.as_os_str() == "-" {
            use std::io::Read;
            let mut part = Vec::new();
            std::io::stdin().read_to_end(&mut part)?;
            part
        } else {
            std::fs::read(f)
                .map_err(|e| anyhow::anyhow!("the Containerfile {}: {e}", f.display()))?
        };
        text.extend_from_slice(part.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&part));
        if files.len() > 1 && !text.ends_with(b"\n") {
            text.push(b'\n');
        }
    }
    Ok((".".into(), Vec::new(), Some(text)))
}

/// Whether the absolute path `f` names a descriptor of a process.
fn is_descriptor(f: &std::path::Path) -> bool {
    let dir = f.parent().and_then(std::path::Path::to_str).unwrap_or("");
    f.as_os_str() == "/dev/stdin"
        || dir == "/dev/fd"
        || dir
            .strip_prefix("/proc/")
            .is_some_and(|d| d.ends_with("/fd") && !d.contains("/root/"))
}

/// podman's refusal of a directory as the Containerfile, before its parent
/// is sent as the context.
fn not_a_directory(f: &std::path::Path) -> anyhow::Result<()> {
    if f.is_dir() {
        anyhow::bail!(
            "containerfile: {:?} cannot be path to a directory",
            f.display().to_string()
        );
    }
    Ok(())
}

/// Whether `-f` names a pipe (a process substitution): it has no path to
/// canonicalize, and is read once.
fn is_pipe(f: &std::path::Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(f).is_ok_and(|m| m.file_type().is_fifo())
}

/// The path of a Containerfile named by `-f`: where the command is, else in
/// the context.
fn containerfile_path(
    f: &std::path::Path,
    context: &std::path::Path,
) -> anyhow::Result<std::path::PathBuf> {
    let path = f
        .canonicalize()
        .or_else(|e| context.join(f).canonicalize().map_err(|_| e))
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => anyhow::anyhow!(
                "the specified Containerfile or Dockerfile does not exist, {}: no such file or directory",
                f.display()
            ),
            _ => anyhow::anyhow!("the Containerfile {}: {e}", f.display()),
        })?;
    not_a_directory(&path)?;
    Ok(path)
}

/// A Containerfile named `*.in` run through cpp(1) with buildah's options
/// (the context is searched for `#include "file"`; no macro is predefined,
/// and `//` is no comment).  As buildah, the output is used when cpp fails
/// but writes one, with its messages as a warning.
fn preprocess(
    file: &std::path::Path,
    context: &std::path::Path,
    flags: &[String],
) -> anyhow::Result<Vec<u8>> {
    use std::io::Write;
    let text = std::fs::read(file)
        .map_err(|e| anyhow::anyhow!("the Containerfile {}: {e}", file.display()))?;
    let mut child = std::process::Command::new("cpp")
        .args(["-E", "-iquote"])
        .arg(context)
        .args(["-traditional", "-undef", "-"])
        .args(flags)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                anyhow::anyhow!(
                    "{}: a Containerfile named *.in needs cpp: {e}",
                    file.display()
                )
            }
            _ => anyhow::anyhow!("preprocessing {}: cpp: {e}", file.display()),
        })?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("cpp has no input"))?;
    // (cpp writes while it reads: the input goes from a thread of its own)
    let writer = std::thread::spawn(move || stdin.write_all(&text));
    let out = child.wait_with_output()?;
    writer
        .join()
        .map_err(|_| anyhow::anyhow!("writing to cpp panicked"))?
        .ok();
    if !out.status.success() {
        if out.stdout.is_empty() {
            anyhow::bail!(
                "preprocessing {}: cpp {}: {}",
                file.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        if !out.stderr.is_empty() {
            eprintln!(
                "WARNING: ignoring the messages of cpp: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }
    Ok(out.stdout)
}

/// A volume of `build --volume`: a bind source given as a relative path
/// is made absolute (the engine runs elsewhere).
pub(crate) fn absolute_volume(spec: &str) -> anyhow::Result<String> {
    let (source, rest) = spec.split_once(':').unwrap_or((spec, ""));
    if rest.is_empty()
        || !(source.starts_with('.') || source.contains('/'))
        || source.starts_with('/')
    {
        return Ok(spec.to_string());
    }
    let abs = std::path::absolute(source).map_err(|e| anyhow::anyhow!("{source}: {e}"))?;
    Ok(format!("{}:{rest}", abs.display()))
}

/// The context of `build -`: a tar (compressed with gzip or zstd, or not)
/// on the standard input, or a Containerfile.
pub(crate) enum StdinContext {
    /// The start of the standard input, read to tell what it is, and the
    /// rest of it
    Tar(Vec<u8>, std::io::Stdin),
    Containerfile(Vec<u8>),
}

impl StdinContext {
    fn read() -> anyhow::Result<Self> {
        use std::io::{IsTerminal, Read};
        let mut stdin = std::io::stdin();
        if stdin.is_terminal() {
            anyhow::bail!("no context on the standard input (`build -`)");
        }
        // a tar's header is 512 bytes (its magic at 257)
        let mut head = Vec::with_capacity(512);
        (&mut stdin).take(512).read_to_end(&mut head)?;
        let compressed =
            velarx_tarsplit::decompress::sniff(&head) != velarx_tarsplit::decompress::Kind::None;
        if compressed || (head.len() > 262 && &head[257..262] == b"ustar") {
            return Ok(Self::Tar(head, stdin));
        }
        let mut file = head;
        stdin
            .take(velarx_wire::parse::MAX_FILE)
            .read_to_end(&mut file)?;
        Ok(Self::Containerfile(file))
    }

    /// Write the tar of the context to `out`.
    fn write(self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        use std::io::Read;
        match self {
            Self::Tar(head, stdin) => {
                let input = std::io::Cursor::new(head).chain(stdin.lock());
                let input = std::io::BufReader::new(input);
                std::io::copy(
                    &mut velarx_tarsplit::decompress::Decoder::detect(input)?,
                    out,
                )?;
                Ok(())
            }
            Self::Containerfile(text) => {
                let mut tar = tar::Builder::new(out);
                let mut h = tar::Header::new_gnu();
                h.set_size(text.len() as u64);
                h.set_mode(0o644);
                h.set_entry_type(tar::EntryType::Regular);
                tar.append_data(&mut h, "Containerfile", &text[..])?;
                tar.finish()
            }
        }
    }
}

/// [`context_tar_without`] that leaves no directory out.
#[cfg(test)]
pub(crate) fn context_tar(
    dir: &std::path::Path,
    ignorefile: Option<&std::path::Path>,
    extra: Vec<(String, Vec<u8>)>,
    keep: &[String],
    named: &[(String, std::path::PathBuf)],
    out: &mut dyn std::io::Write,
) -> anyhow::Result<()> {
    context_tar_without(dir, ignorefile, extra, keep, named, &[], out)
}

/// Refuse a build context that is the store of the engine, or is in it (see
/// [`Local::store_directories`](super::local::Local::store_directories)).
fn not_in_the_store(context: &std::path::Path, own: &[(u64, u64)]) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let real = context.canonicalize()?;
    for dir in real.ancestors() {
        let m = std::fs::metadata(dir)?;
        if own.contains(&(m.dev(), m.ino())) {
            anyhow::bail!(
                "the build context {} is in the store of velarx ({})",
                context.display(),
                dir.display()
            );
        }
    }
    Ok(())
}

/// Write the tar of a build context to `out`: links as links, nothing
/// followed out of it, what `.containerignore` (or `.dockerignore`) leaves
/// out not sent (but the ignore file and the Containerfile, `keep`);
/// `extra` is added at the top.  The directories `own` (device and inode)
/// are left out, with a warning.
fn context_tar_without(
    dir: &std::path::Path,
    ignorefile: Option<&std::path::Path>,
    extra: Vec<(String, Vec<u8>)>,
    keep: &[String],
    named: &[(String, std::path::PathBuf)],
    own: &[(u64, u64)],
    out: &mut dyn std::io::Write,
) -> anyhow::Result<()> {
    use std::io::Read;
    use velarx_wire::parse::{Ignore, MAX_FILE};
    let mut ignore = Ignore::default();
    // `--ignorefile`, else the context's
    let candidates: Vec<std::path::PathBuf> = match ignorefile {
        Some(f) => vec![f.to_path_buf()],
        None => [".containerignore", ".dockerignore"]
            .iter()
            .map(|n| dir.join(n))
            .collect(),
    };
    if let Some(f) = ignorefile {
        if !f.is_file() {
            anyhow::bail!("the ignore file {}: no such file", f.display());
        }
    }
    for path in candidates {
        // (in the context, a link is not followed out of it)
        let meta = if ignorefile.is_some() {
            std::fs::metadata(&path)
        } else {
            std::fs::symlink_metadata(&path)
        };
        if meta.is_ok_and(|m| m.is_file()) {
            let mut text = String::new();
            std::fs::File::open(&path)?
                .take(MAX_FILE)
                .read_to_string(&mut text)?;
            ignore = Ignore::parse(&text);
            break;
        }
    }
    struct Walk<'a> {
        ignore: Ignore,
        keep: &'a [String],
        own: &'a [(u64, u64)],
    }
    impl Walk<'_> {
        fn sent(&self, rel: &str) -> bool {
            !self.ignore.ignored(rel)
                || rel == ".containerignore"
                || rel == ".dockerignore"
                || self.keep.iter().any(|k| {
                    k == rel
                        || rel
                            .strip_prefix(k.as_str())
                            .is_some_and(|e| e == ".containerignore" || e == ".dockerignore")
                })
        }

        /// Whether something below `rel` may be sent though it is ignored.
        fn may_send_below(&self, rel: &str) -> bool {
            self.ignore.may_take_back(rel)
                || self.keep.iter().any(|k| k.starts_with(&format!("{rel}/")))
        }

        /// Add what the directory `dir` holds, named `rel` in the archive.
        fn add(
            self,
            tar: &mut tar::Builder<&mut dyn std::io::Write>,
            dir: &std::path::Path,
            rel: &str,
        ) -> anyhow::Result<()> {
            velarx_base::walk::Walk {
                max_depth: velarx_base::tree::MAX_DEPTH,
                sorted: true,
                skip_gone: false,
                lenient: false,
            }
            .run(
                velarx_base::tree::open_root(dir)?,
                rel.to_string(),
                &mut Context {
                    walk: self,
                    tar,
                    links: Default::default(),
                },
            )?;
            Ok(())
        }
    }
    /// The walk of a context into a tar: the state of a directory is its
    /// path in the archive.  An entry is read through the descriptor of its
    /// directory (`/proc/self/fd`), so a name replaced by a link is not
    /// followed.
    struct Context<'a, 'b> {
        walk: Walk<'a>,
        tar: &'a mut tar::Builder<&'b mut dyn std::io::Write>,
        /// The path of the first file sent of each node with other links:
        /// the next ones are links to it, as the context has them.
        links: std::collections::HashMap<(u64, u64), String>,
    }
    impl velarx_base::walk::Visit for Context<'_, '_> {
        type Dir = String;

        fn entry(
            &mut self,
            dir: std::os::fd::BorrowedFd<'_>,
            name: &std::ffi::OsStr,
            st: &rustix::fs::Stat,
            _: usize,
            rel: &mut String,
        ) -> std::io::Result<Option<String>> {
            let path = velarx_sys::fd::proc_path(&dir).join(name);
            let Some(name) = name.to_str().map(str::to_string) else {
                return Err(std::io::Error::other(format!(
                    "`{}` is not UTF-8",
                    std::path::Path::new(&*rel).join(name).display()
                )));
            };
            let child = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let ft = rustix::fs::FileType::from_raw_mode(st.st_mode);
            let sent = self.walk.sent(&child);
            let tar = &mut *self.tar;
            let other = |e: anyhow::Error| std::io::Error::other(e.to_string());
            if ft == rustix::fs::FileType::Directory {
                if self.walk.own.contains(&(st.st_dev, st.st_ino)) {
                    eprintln!(
                        "time=\"{}\" level=warning msg={:?}",
                        chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%:z"),
                        format!("the store of velarx, {child}, is left out of the build context")
                    );
                    return Ok(None);
                }
                if sent {
                    append_xattrs(tar, &path).map_err(other)?;
                    tar.append_dir(&child, &path)?;
                }
                return Ok((sent || self.walk.may_send_below(&child)).then_some(child));
            }
            let is_link = ft == rustix::fs::FileType::Symlink;
            if sent && ft == rustix::fs::FileType::RegularFile && st.st_nlink > 1 {
                let node = (st.st_dev, st.st_ino);
                if let Some(first) = self.links.get(&node) {
                    let mut h = tar::Header::new_gnu();
                    h.set_metadata(&std::fs::symlink_metadata(&path)?);
                    h.set_entry_type(tar::EntryType::Link);
                    h.set_size(0);
                    tar.append_link(&mut h, &child, first)?;
                    return Ok(None);
                }
                self.links.insert(node, child.clone());
            }
            if sent && (ft == rustix::fs::FileType::RegularFile || is_link) {
                if !is_link {
                    append_xattrs(tar, &path).map_err(other)?;
                }
                // append_path_with_name keeps a link a link.
                tar.append_path_with_name(&path, &child)?;
            } else if sent && ft == rustix::fs::FileType::Fifo {
                let meta = std::fs::symlink_metadata(&path)?;
                let mut h = tar::Header::new_gnu();
                h.set_metadata(&meta);
                h.set_entry_type(tar::EntryType::Fifo);
                h.set_size(0);
                tar.append_data(&mut h, &child, std::io::empty())?;
            }
            Ok(None)
        }
    }
    /// The xattrs a build keeps (the user's and the file capabilities) of
    /// `path`, as the PAX records of its entry.
    fn append_xattrs(
        tar: &mut tar::Builder<&mut dyn std::io::Write>,
        path: &std::path::Path,
    ) -> anyhow::Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let Ok(names) = xattr::list(path) else {
            return Ok(());
        };
        let mut records = Vec::new();
        for n in names {
            let b = n.as_bytes();
            if !(b.starts_with(b"user.") || b == b"security.capability") {
                continue;
            }
            if let Some(v) = xattr::get(path, &n)? {
                records.extend(velarx_wire::cp::xattr_key(b).map(|key| (key, v)));
            }
        }
        if !records.is_empty() {
            records.sort();
            tar.append_pax_extensions(records.iter().map(|(k, v)| (k.as_str(), v.as_slice())))?;
        }
        Ok(())
    }
    let mut tar = tar::Builder::new(out);
    tar.follow_symlinks(false);
    for (name, content) in extra {
        let mut h = tar::Header::new_gnu();
        h.set_size(content.len() as u64);
        h.set_mode(0o644);
        h.set_entry_type(tar::EntryType::Regular);
        tar.append_data(&mut h, name, &content[..])?;
    }
    Walk { ignore, keep, own }.add(&mut tar, dir, "")?;
    // the named contexts at the top, under the names the request gives
    // them (the ignore file is the main context's)
    for (name, path) in named {
        tar.append_dir(name, path)?;
        Walk {
            ignore: Ignore::default(),
            keep: &[],
            own,
        }
        .add(&mut tar, path, name)?;
    }
    tar.finish()?;
    Ok(())
}

/// Copy `stream` to the standard output.
pub(crate) fn to_stdout(stream: &mut dyn std::io::Read, what: &str) -> anyhow::Result<()> {
    std::io::copy(stream, &mut std::io::stdout().lock())
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("{what}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_context_in_the_store_is_refused() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let store = d.path().join("store");
        std::fs::create_dir_all(store.join("sub")).unwrap();
        let m = std::fs::metadata(&store).unwrap();
        let own = [(m.dev(), m.ino())];
        assert!(not_in_the_store(d.path(), &own).is_ok());
        for dir in [store.clone(), store.join("sub")] {
            let e = not_in_the_store(&dir, &own).unwrap_err().to_string();
            assert!(e.contains("is in the store of velarx"), "{e}");
        }
    }

    /// `build -f FILE` without a context: the directory of FILE, never the
    /// current one.
    #[test]
    fn the_default_context_is_the_directory_of_the_first_file() {
        use std::path::{Path, PathBuf};
        let of = |files: &[&str]| {
            default_context(files.iter().map(PathBuf::from).collect())
                .map(|(context, files, _)| (context, files.len()))
        };
        assert_eq!(of(&[]).unwrap(), (".".into(), 0));
        assert_eq!(of(&["/a/b/Cf"]).unwrap(), ("/a/b".into(), 1));
        assert_eq!(
            of(&["https://h/Cf", "/a/Cf", "/b/Cf"]).unwrap(),
            ("/a".into(), 3)
        );
        let here = std::env::current_dir().unwrap();
        assert_eq!(of(&["sub/Cf"]).unwrap(), (here.join("sub"), 1));
        // (the standard input is the context, not a file of it)
        assert_eq!(of(&["-"]).unwrap(), ("-".into(), 0));
        assert_eq!(of(&["-", "/a/Cf"]).unwrap(), ("/a".into(), 2));
        assert!(of(&["-", "-"]).is_err());
        assert!(of(&["https://h/Cf"]).is_err());
        // (its parent would be sent before the build fails)
        let e = of(&["/usr/bin"]).unwrap_err().to_string();
        assert!(e.contains("cannot be path to a directory"), "{e}");
        // a descriptor has no directory: an empty context, and the text of
        // all the files
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "FROM x").unwrap();
        let fd = std::fs::File::open(file.path()).unwrap();
        let n = std::os::fd::AsRawFd::as_raw_fd(&fd);
        for path in [
            format!("/dev/fd/{n}"),
            format!("/proc/self/fd/{n}"),
            format!("/proc/{}/fd/{n}", std::process::id()),
        ] {
            let (_, files, text) = default_context(vec![Path::new(&path).into()]).unwrap();
            assert!(files.is_empty());
            assert_eq!(text.as_deref(), Some(&b"FROM x"[..]), "{path}");
        }
        let both = vec![format!("/dev/fd/{n}").into(), file.path().into()];
        let (_, files, text) = default_context(both).unwrap();
        assert!(files.is_empty());
        assert_eq!(text.as_deref(), Some(&b"FROM x\nFROM x\n"[..]));
        assert!(is_descriptor(Path::new("/dev/stdin")));
        assert!(!is_descriptor(Path::new("/dev/shm/Cf")));
    }

    #[test]
    fn the_metadata_of_a_build_has_buildx_keys() {
        let image = velarx_proto::workload::ImageRecord {
            id: "c".repeat(64),
            digest: format!("sha256:{}", "d".repeat(64)),
            manifest_type: "application/vnd.oci.image.manifest.v1+json".into(),
            manifest_size: 428,
            ..Default::default()
        };
        assert_eq!(
            build_metadata(&image),
            serde_json::json!({
                "containerimage.digest": format!("sha256:{}", "d".repeat(64)),
                "containerimage.config.digest": format!("sha256:{}", "c".repeat(64)),
                "containerimage.descriptor": {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": format!("sha256:{}", "d".repeat(64)),
                    "size": 428,
                },
            })
        );
    }

    /// A writer that changes `file` when the first header has been
    /// written, so the file changes after its size was taken.
    struct ChangesFile {
        out: Vec<u8>,
        file: std::path::PathBuf,
        change: Option<fn(&std::path::Path)>,
    }

    impl std::io::Write for ChangesFile {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.out.extend_from_slice(buf);
            if let Some(change) = self.change.take() {
                change(&self.file);
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn context_tar_of_changing_file(change: fn(&std::path::Path)) -> (anyhow::Result<()>, Vec<u8>) {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("f"), "abc").unwrap();
        std::fs::write(d.path().join("g"), "next").unwrap();
        let mut out = ChangesFile {
            out: Vec::new(),
            file: d.path().join("f"),
            change: Some(change),
        };
        let r = context_tar(d.path(), None, Vec::new(), &[], &[], &mut out);
        (r, out.out)
    }

    #[test]
    fn test_context_tar_cuts_a_file_that_grew_at_its_size() {
        let (r, out) = context_tar_of_changing_file(|f| {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(f).unwrap();
            f.write_all(&[b'x'; 600]).unwrap();
        });
        r.unwrap();
        let mut files = std::collections::BTreeMap::new();
        for e in tar::Archive::new(&out[..]).entries().unwrap() {
            let mut e = e.unwrap();
            let mut data = String::new();
            std::io::Read::read_to_string(&mut e, &mut data).unwrap();
            files.insert(e.path().unwrap().to_string_lossy().into_owned(), data);
        }
        assert_eq!(files["f"], "abc");
        assert_eq!(files["g"], "next");
    }

    #[test]
    fn test_context_tar_sends_the_hard_links_as_links() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        std::fs::write(d.path().join("a"), "data").unwrap();
        std::fs::hard_link(d.path().join("a"), d.path().join("sub/b")).unwrap();
        let mut out = Vec::new();
        context_tar(d.path(), None, Vec::new(), &[], &[], &mut out).unwrap();
        let entries: Vec<(String, tar::EntryType, Option<String>)> = tar::Archive::new(&out[..])
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.path().unwrap().to_string_lossy().into_owned(),
                    e.header().entry_type(),
                    e.link_name()
                        .unwrap()
                        .map(|l| l.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(
            entries.contains(&("a".into(), tar::EntryType::Regular, None)),
            "{entries:?}"
        );
        assert!(
            entries.contains(&("sub/b".into(), tar::EntryType::Link, Some("a".into()))),
            "{entries:?}"
        );
    }

    /// An xattr whose name has a `=` is not sent: the build would read it as
    /// another one.
    #[test]
    fn test_context_tar_leaves_out_an_xattr_no_record_can_name() {
        use rustix::fs::{setxattr, XattrFlags};
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f");
        std::fs::write(&f, "data").unwrap();
        if setxattr(&f, "user.k", b"real", XattrFlags::empty()).is_err() {
            eprintln!("skipped: no user xattrs here");
            return;
        }
        setxattr(&f, "user.k=evil", b"x", XattrFlags::empty()).unwrap();
        let mut out = Vec::new();
        context_tar(d.path(), None, Vec::new(), &[], &[], &mut out).unwrap();
        let mut found = Vec::new();
        for e in tar::Archive::new(&out[..]).entries().unwrap() {
            for x in e.unwrap().pax_extensions().unwrap().into_iter().flatten() {
                let x = x.unwrap();
                found.push((x.key().unwrap().to_string(), x.value_bytes().to_vec()));
            }
        }
        assert_eq!(found, [("SCHILY.xattr.user.k".into(), b"real".to_vec())]);
    }

    #[test]
    fn test_context_tar_refuses_a_file_that_shrank() {
        let (r, _) = context_tar_of_changing_file(|f| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(f)
                .unwrap()
                .set_len(1)
                .unwrap();
        });
        let e = r.unwrap_err().to_string();
        assert!(e.contains("changed while it was read"), "{e}");
    }

    /// The pieces of a file with holes are copied as long as its map
    /// says too: one that shrank is the same error.
    #[test]
    fn test_context_tar_refuses_a_file_with_holes_that_shrank() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f");
        {
            use std::os::unix::fs::FileExt;
            let file = std::fs::File::create(&f).unwrap();
            file.write_all_at(b"abc", 0).unwrap();
            file.write_all_at(b"end", 1 << 20).unwrap();
        }
        let mut out = Vec::new();
        context_tar(d.path(), None, Vec::new(), &[], &[], &mut out).unwrap();
        let mut entries = tar::Archive::new(&out[..]);
        let e = entries.entries().unwrap().next().unwrap().unwrap();
        if e.header().entry_type() != tar::EntryType::GNUSparse {
            eprintln!("no holes in this file system: skipped");
            return;
        }
        let mut out = ChangesFile {
            out: Vec::new(),
            file: f,
            change: Some(|f| {
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(f)
                    .unwrap()
                    .set_len(1 << 19)
                    .unwrap();
            }),
        };
        let e = context_tar(d.path(), None, Vec::new(), &[], &[], &mut out)
            .unwrap_err()
            .to_string();
        assert!(e.contains("`f` changed while it was read"), "{e}");
    }

    #[test]
    fn test_context_tar_leaves_out_what_is_ignored() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path();
        std::fs::create_dir_all(p.join(".git/objects")).unwrap();
        std::fs::create_dir_all(p.join("sub/keep")).unwrap();
        std::fs::write(p.join(".git/objects/o"), "o").unwrap();
        std::fs::write(p.join("secret.env"), "s").unwrap();
        std::fs::write(p.join("sub/keep/k"), "k").unwrap();
        std::fs::write(p.join("sub/other"), "o").unwrap();
        std::fs::write(p.join("app"), "a").unwrap();
        std::fs::write(p.join("Containerfile"), "FROM x").unwrap();
        std::fs::write(
            p.join(".containerignore"),
            ".git\n*.env\nsub\n!sub/keep\nContainerfile\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("/etc/passwd", p.join("link")).unwrap();
        let mut out = Vec::new();
        context_tar(
            p,
            None,
            vec![("added".into(), b"FROM y".to_vec())],
            &["Containerfile".into()],
            &[],
            &mut out,
        )
        .unwrap();
        let mut names: Vec<(String, tar::EntryType)> = tar::Archive::new(&out[..])
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.path()
                        .unwrap()
                        .to_string_lossy()
                        .trim_end_matches('/')
                        .to_string(),
                    e.header().entry_type(),
                )
            })
            .collect();
        names.sort_by(|a, b| a.0.cmp(&b.0));
        let shown: Vec<&str> = names.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            shown,
            [
                ".containerignore",
                "Containerfile",
                "added",
                "app",
                "link",
                "sub/keep",
                "sub/keep/k"
            ]
        );
        let link = names.iter().find(|(n, _)| n == "link").unwrap();
        assert_eq!(link.1, tar::EntryType::Symlink);

        // --ignorefile replaces the context's
        let other = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(other.path(), "app\n").unwrap();
        let mut out = Vec::new();
        context_tar(p, Some(other.path()), Vec::new(), &[], &[], &mut out).unwrap();
        let names: Vec<String> = tar::Archive::new(&out[..])
            .entries()
            .unwrap()
            .map(|e| {
                e.unwrap()
                    .path()
                    .unwrap()
                    .to_string_lossy()
                    .trim_end_matches('/')
                    .to_string()
            })
            .collect();
        assert!(!names.contains(&"app".to_string()), "{names:?}");
        assert!(names.contains(&"secret.env".to_string()), "{names:?}");
        let missing = d.path().join("nonexistent-ignore");
        assert!(context_tar(p, Some(&missing), Vec::new(), &[], &[], &mut Vec::new()).is_err());
    }
}
