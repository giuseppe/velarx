// SPDX-License-Identifier: Apache-2.0
use super::*;

/// `push --format`: `oci`, the only one; podman's words for a format it
/// does not know, and the refusal of the Docker formats.
fn check_push_format(format: Option<&str>) -> anyhow::Result<()> {
    match format.filter(|f| !f.is_empty()) {
        None | Some("oci") => Ok(()),
        Some(f) => {
            velarx_base::docker::refuse_format_name(f).map_err(anyhow::Error::msg)?;
            anyhow::bail!("unknown format {f:?}. Choose on of the supported formats: 'oci'")
        }
    }
}

/// `inspect --latest`: with no container podman prints `[]` and says there
/// is nothing to inspect.
pub(super) fn inspect_latest(
    client: &client::EngineClient,
    latest: bool,
    named: Vec<String>,
    json: bool,
) -> anyhow::Result<Vec<String>> {
    match cli::run::named_or_latest(client, latest, named) {
        Err(e) if latest && e.to_string() == "no such container" => {
            if json {
                println!("[]");
            }
            anyhow::bail!("no containers to inspect: no such container")
        }
        r => r,
    }
}

fn write_file(path: &std::path::Path, content: &str) -> anyhow::Result<()> {
    std::fs::write(path, content).map_err(|e| anyhow::anyhow!("write {}: {e}", path.display()))
}

/// The digests `image sign --all` signs: the manifests of the list the
/// registry has for `image` (never a list of the store of that name); an
/// image that is no list is an error, as podman's.
fn remote_list_digests(
    client: &client::EngineClient,
    image: &str,
    tls_verify: bool,
    access: &registry::auth::RegistryAccess,
) -> anyhow::Result<Vec<String>> {
    let list = client.manifest_remote(image, tls_verify, access)?;
    if list.manifests.is_empty() {
        anyhow::bail!(
            "{image} is not a multi-architecture image (manifest type {})",
            list.media_type
        );
    }
    Ok(list.manifests.into_iter().map(|m| m.digest).collect())
}

pub(super) fn image_id_of(client: &client::EngineClient, name: &str) -> anyhow::Result<String> {
    // (a manifest list is no image: its id is what the build gives)
    match client.inspect_image(name) {
        Ok(image) => Ok(image.id),
        Err(e) if e.is_not_found() => Ok(name.to_string()),
        Err(e) => Err(e.into()),
    }
}

/// Print pull statistics (used for non-TTY mode)
pub(super) fn print_pull_stats(stats: Option<velarx_proto::workload::TransferStats>) {
    use velarx_proto::workload::SOURCE_STORE;
    let Some(stats) = stats else {
        return;
    };
    let total_bytes: u64 = stats.by_source.iter().map(|s| s.bytes).sum();
    let total_files: u64 = stats.by_source.iter().map(|s| s.files).sum();
    if total_bytes == 0 && total_files == 0 {
        return;
    }
    eprintln!();
    eprintln!("Pull Statistics:");
    if stats.layers_cached > 0 {
        eprintln!("  Layers cached (skipped):    {}", stats.layers_cached);
    }
    for source in &stats.by_source {
        let label = if source.name == SOURCE_STORE {
            "Deduplicated (from store)".to_string()
        } else {
            format!("From {}", source.name)
        };
        eprintln!(
            "  {:<27} {} files, {}",
            format!("{label}:"),
            source.files,
            velarx_proto::size::binary_size(source.bytes, 2)
        );
    }
    if total_bytes > 0 {
        let percents: Vec<String> = stats
            .by_source
            .iter()
            .map(|s| {
                let what = if s.name == SOURCE_STORE {
                    "deduplicated"
                } else {
                    s.name.as_str()
                };
                format!(
                    "{:.1}% {what}",
                    (s.bytes as f64 / total_bytes as f64) * 100.0
                )
            })
            .collect();
        eprintln!();
        eprintln!(
            "  Total: {} ({})",
            velarx_proto::size::binary_size(total_bytes, 2),
            percents.join(", ")
        );
    }
    if stats.duration_ms > 0 {
        let duration_secs = stats.duration_ms as f64 / 1000.0;
        // (what came over the wire, from whichever source)
        let fetched: u64 = stats
            .by_source
            .iter()
            .filter(|s| s.name != velarx_proto::workload::SOURCE_STORE)
            .map(|s| s.bytes)
            .sum();
        let throughput = if fetched > 0 {
            format!(
                " ({:.1} MB/s)",
                (fetched as f64 / 1_000_000.0) / duration_secs
            )
        } else {
            String::new()
        };
        eprintln!(
            "  Time: {}{}",
            format_duration(stats.duration_ms),
            throughput
        );
    }
}

/// Write the archive of `images` to a file, a directory (oci-dir) or the
/// standard output.
pub(super) fn image_save(
    client: &client::EngineClient,
    images: &[String],
    format: &str,
    output: Option<&std::path::Path>,
) -> anyhow::Result<()> {
    use std::io::IsTerminal;
    if images.is_empty() {
        anyhow::bail!("no image to save");
    }
    let location = |path: &std::path::Path| {
        let path = path.to_string_lossy().into_owned();
        match format {
            "oci-dir" => Ok(ImageLocation::OciLayout { path, tag: None }),
            "docker-archive" | "oci-archive" => Ok(ImageLocation::OciArchive { path, tag: None }),
            other => Err(anyhow::anyhow!("unknown archive format `{other}`")),
        }
    };
    match output {
        Some(path) => {
            if format == "oci-dir" && std::fs::read_dir(path).is_ok_and(|mut d| d.next().is_some())
            {
                anyhow::bail!("`{}` is not empty", path.display());
            }
            // (opened here: the engine writes beneath it and nothing else; an
            // archive replaces its file when it is whole)
            let opened = cli::transport::open_destination(&location(path)?, false)?
                .ok_or_else(|| anyhow::anyhow!("`{}` is no destination", path.display()))?;
            client.save_images(images, format, &opened.fd)?;
            opened.finish()?;
        }
        None => {
            if format == "oci-dir" {
                anyhow::bail!("oci-dir needs --output");
            }
            if std::io::stdout().is_terminal() {
                anyhow::bail!("refusing to write the archive to a terminal, use --output");
            }
            let stdout = std::io::stdout().lock();
            let fd = rustix::io::dup(&stdout)?;
            if let Err(e) = client.save_images(images, format, &fd) {
                // A reader that went away (`| head`) ends the command quietly
                // with the status of SIGPIPE, as podman's ends: the write end
                // of a pipe nobody reads says so (`POLLERR`).
                if no_reader(&fd) {
                    return Err(client::ClientError::Interrupted(libc::SIGPIPE).into());
                }
                return Err(e.into());
            }
        }
    }
    Ok(())
}

/// Whether the pipe `fd` (open for writing) has no reader any more.
fn no_reader(fd: &std::os::fd::OwnedFd) -> bool {
    use rustix::event::{poll, PollFd, PollFlags};
    let mut fds = [PollFd::new(fd, PollFlags::OUT)];
    poll(&mut fds, Some(&rustix::event::Timespec::default()))
        .is_ok_and(|n| n > 0 && fds[0].revents().contains(PollFlags::ERR))
}

/// Write what `stream` has to the standard output.  A reader that went
/// away (`| head`) ends the command quietly with the status of SIGPIPE, as
/// podman's ends.
pub(crate) fn to_stdout(stream: &mut dyn std::io::Read, what: &str) -> anyhow::Result<()> {
    match std::io::copy(stream, &mut std::io::stdout().lock()) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
            Err(client::ClientError::Interrupted(libc::SIGPIPE).into())
        }
        Err(e) => Err(anyhow::anyhow!("{what}: {e}")),
    }
}

/// Load an archive from a file, a directory (an OCI layout) or standard
/// input: the engine pulls it from the descriptor the command opens, as from
/// any origin.
pub(super) fn image_load(
    client: &client::EngineClient,
    input: Option<&std::path::Path>,
    platform: Option<&str>,
    quiet: bool,
) -> anyhow::Result<Vec<velarx_proto::workload::PulledImage>> {
    use std::io::IsTerminal;
    let mut shown = progress::shown_unless(quiet);
    let source = match input {
        Some(path) => cli::transport::open_source("archive:", path, path.is_dir())
            .map_err(|e| anyhow::anyhow!("cannot open `{}`: {e}", path.display()))?,
        None => {
            if std::io::stdin().is_terminal() {
                anyhow::bail!(
                    "cannot read from terminal, use command-line redirection or the --input flag"
                );
            }
            cli::transport::open_source("archive:", std::path::Path::new("/dev/stdin"), false)?
        }
    };
    let loaded = source.pull(client, "archive:", platform, Some(&mut |p| shown.event(p)));
    shown.finish();
    Ok(loaded?)
}

/// Pull the image of a command that is about something else (`run`, `create`)
/// with the progress bars on the standard error, nothing on the standard
/// output.
pub fn pull_showing_progress(
    client: &client::EngineClient,
    image: &str,
    ask: &client::PullOptions<'_>,
    quiet: bool,
) -> client::ClientResult<()> {
    // (bars where they can be drawn; elsewhere and with -q only the warnings)
    let mut shown = if quiet || !progress::draws_bars() {
        Renderer::silent()
    } else {
        Renderer::new()
    };
    stream_pull(client, image, ask, &mut shown).map(|_| ())
}

/// podman's question before a prune, after `warning`: whether the answer
/// is yes; the end of the input is an error, as podman's `EOF`.
pub(super) fn confirm_prune(warning: &str) -> anyhow::Result<bool> {
    use std::io::Write;
    print!("{warning}\nAre you sure you want to continue? [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    if std::io::stdin().read_line(&mut answer)? == 0 {
        anyhow::bail!("EOF");
    }
    Ok(answer.to_lowercase().starts_with('y'))
}

/// In a unit of `Type=notify` (`NOTIFY_SOCKET`), ask systemd for more time to
/// start until what is returned is dropped, as podman does during a pull: 30
/// seconds, every 25, ten times at most (a pull that hangs still fails the
/// unit).
fn extend_start_timeout() -> Option<std::sync::mpsc::Sender<()>> {
    use std::os::unix::ffi::OsStrExt;
    use std::sync::mpsc::{channel, RecvTimeoutError};
    let socket = std::env::var_os("NOTIFY_SOCKET")
        .or_else(velarx_wire::sdnotify::notify_socket)
        .filter(|s| !s.is_empty())?;
    let extend =
        move || velarx_wire::sdnotify::notify_to(socket.as_bytes(), "EXTEND_TIMEOUT_USEC=30000000");
    if let Err(e) = extend() {
        tracing::warn!("cannot extend the start timeout of the unit: {e}");
        return None;
    }
    let (pulling, done) = channel::<()>();
    std::thread::spawn(move || {
        for _ in 1..10 {
            let wait = std::time::Duration::from_secs(25);
            if done.recv_timeout(wait) != Err(RecvTimeoutError::Timeout) {
                return;
            }
            let _ = extend();
        }
    });
    Some(pulling)
}

/// Pull `image`, its progress shown by `renderer`.
pub(super) fn stream_pull(
    client: &client::EngineClient,
    image: &str,
    ask: &client::PullOptions<'_>,
    renderer: &mut Renderer,
) -> client::ClientResult<client::PullResponse> {
    let _extended = extend_start_timeout();
    let result = client.pull_image_progress(image, ask, &mut |p| renderer.event(p));
    renderer.finish();
    result
}

/// What `search` prints of `hits`, as podman: a table of the names and the
/// descriptions (cut at 44 bytes unless `no_trunc`; the stars, official
/// and automated columns too with `compatible`), of the names and the tags
/// with `list_tags`, else `format` (`json`: the tags of each name with
/// `list_tags`).
pub(super) fn search_report(
    hits: &[client::SearchHit],
    format: Option<&str>,
    list_tags: bool,
    no_trunc: bool,
    compatible: bool,
) -> anyhow::Result<String> {
    let json = format == Some("json");
    if json && list_tags {
        let mut names: Vec<(String, Vec<String>)> = Vec::new();
        for h in hits {
            match names.iter_mut().find(|(n, _)| *n == h.name) {
                Some((_, tags)) => tags.push(h.tag.clone()),
                None => names.push((h.name.clone(), vec![h.tag.clone()])),
            }
        }
        let list: Vec<serde_json::Value> = names
            .into_iter()
            .map(|(name, tags)| serde_json::json!({"Name": name, "Tags": tags}))
            .collect();
        return Ok(format!("{}\n", serde_json::to_string_pretty(&list)?));
    }
    let ok = |b: bool| if b { "[OK]" } else { "" };
    let rows: Vec<serde_json::Value> = hits
        .iter()
        .map(|h| {
            let mut d = h.description.replace('\n', " ");
            if d.len() > 44 && !no_trunc && !json {
                let mut cut = 44;
                while !d.is_char_boundary(cut) {
                    cut -= 1;
                }
                d = format!("{}...", d[..cut].trim());
            }
            serde_json::json!({
                "Index": h.index,
                "Name": h.name,
                "Description": d,
                "Stars": h.stars,
                "Official": ok(h.official),
                "Automated": ok(h.automated),
                "Tag": h.tag,
            })
        })
        .collect();
    if rows.is_empty() {
        return Ok(String::new());
    }
    if json {
        return Ok(format!("{}\n", serde_json::to_string_pretty(&rows)?));
    }
    let default = if list_tags {
        "table {{.Name}}\t{{.Tag}}"
    } else if compatible {
        "table {{.Name}}\t{{.Description}}\t{{.Stars}}\t{{.Official}}\t{{.Automated}}"
    } else {
        "table {{.Name}}\t{{.Description}}"
    };
    cli::template::format_list(format.unwrap_or(default), &rows, &Default::default())
        .map_err(anyhow::Error::msg)
}

/// `image pulls`: the pulls in progress as a table, ids, or a template.
pub(super) fn pulls_report(
    pulls: &[velarx_proto::workload::PullListed],
    format: Option<&str>,
    quiet: bool,
    no_trunc: bool,
) -> anyhow::Result<String> {
    let shown = |id: &str| -> String {
        if no_trunc {
            id.to_string()
        } else {
            id.chars().take(12).collect()
        }
    };
    if quiet {
        return Ok(pulls
            .iter()
            .map(|p| format!("{}\n", shown(&p.id)))
            .collect());
    }
    let rows: Vec<serde_json::Value> = pulls
        .iter()
        .map(|p| {
            let progress = match p.bytes_total {
                0 => format!("{}%", p.percent),
                total => format!(
                    "{}% {}/{}",
                    p.percent,
                    cli::report::go_size(p.bytes_done as f64),
                    cli::report::go_size(total as f64)
                ),
            };
            serde_json::json!({
                "ID": shown(&p.id),
                "Names": p.names.join(","),
                "State": p.state.word(),
                "Progress": progress,
                "Percent": p.percent,
                "BytesDone": p.bytes_done,
                "BytesTotal": p.bytes_total,
                "LayersDone": p.layers_done,
                "LayersTotal": p.layers_total,
                "Containers": p.containers,
                "Error": p.error,
                "StartedAt": p.started_at,
            })
        })
        .collect();
    if rows.is_empty() && format.is_none() {
        return Ok(String::new());
    }
    let default =
        "table {{.ID}}\t{{.Names}}\t{{.State}}\t{{.Progress}}\t{{.Containers}}\t{{.Error}}";
    cli::template::format_list(format.unwrap_or(default), &rows, &Default::default())
        .map_err(anyhow::Error::msg)
}

/// `pull --all-tags`: the tags of the repository of `image` (its own tag, if
/// any, is not looked at), each pulled as `pull` of that name.
fn pull_all_tags(cmd: ImageCommands, inv: &Invocation<'_>) -> anyhow::Result<()> {
    let ImageCommands::Pull {
        image,
        tls_verify,
        access,
        ..
    } = &cmd
    else {
        unreachable!("pull_all_tags is for pull");
    };
    let [image] = image.as_slice() else {
        unreachable!("pull of several images pulls each");
    };
    if image.contains('@') {
        anyhow::bail!("tag can't be used with --all-tags/-a");
    }
    let repo = velarx_base::reference::split(image).repository;
    let tags = {
        let client = get_client(inv)?;
        let access = registry_access(&client, access, repo, false)?;
        client.search_images(&client::SearchRequest {
            term: repo.to_string(),
            list_tags: true,
            tls_verify: Some(*tls_verify),
            access,
            ..Default::default()
        })?
    };
    if tags.is_empty() {
        anyhow::bail!("no tags found for {repo}");
    }
    for hit in tags {
        let mut one = cmd.clone();
        if let ImageCommands::Pull {
            image, all_tags, ..
        } = &mut one
        {
            *image = vec![format!("{}:{}", hit.name, hit.tag)];
            *all_tags = false;
        }
        run_image_command(one, inv)?;
    }
    Ok(())
}

/// The settings of `commit --config` as podman decodes them (a Docker
/// `Schema2Config`, Go's words for a field of the wrong type): a command or
/// entrypoint may be one string.
fn schema2_config(mut v: serde_json::Value) -> Result<serde_json::Value, String> {
    use serde_json::Value;
    fn kind(v: &Value) -> &'static str {
        match v {
            Value::Null => "null",
            Value::Bool(_) => "bool",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        }
    }
    let Value::Object(fields) = &mut v else {
        return Err(format!(
            "json: cannot unmarshal {} into Go value of type manifest.Schema2Config",
            kind(&v)
        ));
    };
    let strings = |v: &Value| v.as_array().is_some_and(|a| a.iter().all(Value::is_string));
    for (name, value) in fields.iter_mut() {
        let (fits, go) = match name.as_str() {
            "User" | "WorkingDir" | "StopSignal" => (value.is_string(), "string"),
            "Env" => (strings(value), "[]string"),
            "Cmd" | "Entrypoint" => {
                if let Value::String(s) = value {
                    *value = Value::Array(vec![Value::String(std::mem::take(s))]);
                }
                (strings(value), "strslice.StrSlice")
            }
            "Labels" => (
                value
                    .as_object()
                    .is_some_and(|m| m.values().all(Value::is_string)),
                "map[string]string",
            ),
            "ExposedPorts" | "Volumes" => (value.is_object(), "map[string]struct {}"),
            _ => continue,
        };
        if !fits && !value.is_null() {
            return Err(format!(
                "json: cannot unmarshal {} into Go struct field Schema2Config.{name} of type {go}",
                kind(value)
            ));
        }
    }
    Ok(v)
}

pub(super) fn run_image_command(cmd: ImageCommands, inv: &Invocation<'_>) -> anyhow::Result<()> {
    // podman pulls the images one after the other: a failure is said and
    // the next goes on, the last failure is the error of the command
    // (a signal ends it at once)
    if let ImageCommands::Pull { image, .. } = &cmd {
        if image.len() > 1 {
            let mut last: Option<anyhow::Error> = None;
            for each in image {
                let mut one = cmd.clone();
                if let ImageCommands::Pull { image, .. } = &mut one {
                    *image = vec![each.clone()];
                }
                if let Err(e) = run_image_command(one, inv) {
                    if e.downcast_ref::<client::ClientError>()
                        .is_some_and(client::ClientError::is_interrupted)
                    {
                        return Err(e);
                    }
                    if let Some(earlier) = last.replace(e) {
                        eprintln!("{}", crate::cli::error_line(format!("{earlier:#}")));
                    }
                }
            }
            return last.map_or(Ok(()), Err);
        }
    }
    if matches!(cmd, ImageCommands::Pull { all_tags: true, .. }) {
        return pull_all_tags(cmd, inv);
    }
    let client = get_client(inv)?;

    match cmd {
        ImageCommands::Pull {
            platform,
            os,
            arch,
            variant,
            policy,
            retry,
            retry_delay,
            all_tags,
            quiet,
            decryption_key,
            disable_content_trust: _,
            lazy,
            sources,
            tls_verify,
            access,
            image,
        } => {
            debug_assert!(!all_tags, "pull_all_tags took it");
            let [image] = <[String; 1]>::try_from(image)
                .unwrap_or_else(|_| unreachable!("pull of several images pulls each"));
            if !decryption_key.is_empty() {
                anyhow::bail!("--decryption-key is not supported: velarx pulls no encrypted image");
            }
            let platform = velarx_wire::flags::platform_of(platform, os, arch, variant)
                .map_err(anyhow::Error::msg)?;
            let retry = client::policy::retry_of(retry, retry_delay.as_deref())
                .map_err(anyhow::Error::msg)?;
            let image = match cli::transport::pull(&client, &image, platform.as_deref())? {
                cli::transport::Source::Name(name) => name,
                cli::transport::Source::Local(name) => {
                    match client.inspect_image(&name) {
                        Ok(image) => println!("{}", image.id),
                        Err(e) if e.is_not_found() => anyhow::bail!("{name}: image not known"),
                        Err(e) => return Err(e.into()),
                    }
                    return Ok(());
                }
                cli::transport::Source::Imported(images) => {
                    for image in images {
                        println!("{}", image_id_of(&client, &image.id)?);
                    }
                    return Ok(());
                }
            };
            let access = registry_access(&client, &access, &image, false)?;
            let ask = client::PullOptions {
                tls_verify,
                platform: platform.as_deref(),
                access: &access,
                retry,
                sources: sources.as_deref(),
            };
            if policy != cli::PullPolicy::Always {
                let present = match client.inspect_image(&image) {
                    Ok(found) => Some(found.id),
                    Err(e) if e.is_not_found() => None,
                    Err(e) => return Err(e.into()),
                }
                .filter(|_| {
                    policy != cli::PullPolicy::Newer
                        || !client::policy::newer_in_registry(&client, &image, &ask)
                });
                if policy == cli::PullPolicy::Never && present.is_none() {
                    anyhow::bail!("{image}: image not known");
                }
                if let Some(id) = present {
                    println!("{id}");
                    return Ok(());
                }
            }
            let policy = lazy;
            let lazy = lazy.is_lazy();
            if quiet && !lazy {
                // (streamed for its warnings, which podman shows with -q)
                let id = stream_pull(&client, &image, &ask, &mut Renderer::silent())?.id;
                println!("{id}");
            } else if lazy {
                println!("Lazy pulling {} (metadata only)...", image);
                let result = client.pull_image_policy(&image, policy, &ask)?;
                println!("Pulled (lazy): {}", result.id);
                if policy.may_fetch(velarx_proto::lazy::Reason::Completion) {
                    println!("  Files will be fetched when accessed, the rest in the background");
                } else {
                    println!("  Files will be fetched when accessed and never otherwise");
                }
            } else {
                eprintln!("Trying to pull {image}...");
                let done = stream_pull(&client, &image, &ask, &mut Renderer::new())?;
                let (id, stats) = (done.id, done.stats);
                print_pull_stats(stats);
                println!("{id}");
            }
        }
        ImageCommands::List { all, out, args } => cli::report::images(&client, all, &out, &args)?,
        ImageCommands::Remove {
            force,
            all,
            ignore,
            no_prune: _,
            images,
        } => {
            if all {
                if !images.is_empty() {
                    anyhow::bail!(
                        "when using the --all switch, you may not pass any images names or IDs"
                    );
                }
                let r = client.remove_all_images(force, ignore)?;
                for w in r.warnings {
                    client::warn(&w);
                }
                for n in r.untagged {
                    println!("Untagged: {n}");
                }
                for d in r.deleted {
                    println!("Deleted: {d}");
                }
                match r.errors.as_slice() {
                    [] => {}
                    [e] => eprintln!("{}", crate::cli::error_line(e.to_string())),
                    many => eprintln!(
                        "Error: {} errors occurred:\n\t* {}",
                        many.len(),
                        many.join("\n\t* ")
                    ),
                }
                if r.exit_code != 0 {
                    exit_with(r.exit_code);
                }
                return Ok(());
            }
            if images.is_empty() {
                anyhow::bail!("image name or ID must be specified");
            }
            let mut errors: Vec<String> = Vec::new();
            let mut refused = false;
            let mut in_use = false;
            let ended = cli::run::each_item(
                images,
                |image| match client.remove_image(image, force) {
                    Err(e) if (ignore || force) && e.is_not_found() => Ok(()),
                    Ok(r) => {
                        for w in r.warnings {
                            client::warn(&w);
                        }
                        for n in r.untagged {
                            println!("Untagged: {n}");
                        }
                        for d in r.deleted {
                            println!("Deleted: {d}");
                        }
                        Ok(())
                    }
                    Err(e) => Err(e),
                },
                |_, e| {
                    refused |= cli::report::refused_image(&e);
                    in_use |= e.is_conflict();
                    errors.push(e.to_string());
                },
            );
            if let Err(e) = ended {
                for e in &errors {
                    eprintln!("{}", crate::cli::error_line(e.to_string()));
                }
                return Err(e);
            }
            // (as podman: the one error, or go-multierror's list; 125 for a
            // reference it refuses, 2 for an image in use, else 1)
            match errors.as_slice() {
                [] => {}
                [e] => {
                    eprintln!("{}", crate::cli::error_line(e.to_string()));
                    exit_with(if refused {
                        125
                    } else if in_use {
                        2
                    } else {
                        1
                    });
                }
                many => {
                    eprintln!(
                        "Error: {} errors occurred:\n\t* {}",
                        many.len(),
                        many.join("\n\t* ")
                    );
                    exit_with(if refused {
                        125
                    } else if in_use {
                        2
                    } else {
                        1
                    });
                }
            }
        }
        ImageCommands::Exists { image } => {
            exit_with(if client.exists(client::Kind::Image, &image)? {
                0
            } else {
                1
            })
        }
        ImageCommands::History { human, out, image } => {
            cli::report::history(&client, &image, &out, human)?
        }
        ImageCommands::Inspect { format, images } => {
            inspect_as_podman(&client, client::Kind::Image, &images, format.as_deref())?
        }
        ImageCommands::Untag { image, names } => {
            client.untag_image(&image, &names)?;
        }
        ImageCommands::Tag { source, targets } => {
            for target in targets {
                client.tag_image(&source, &target)?;
            }
        }
        ImageCommands::Push {
            image,
            destination,
            all_tags,
            platform,
            compression_format,
            compression_level,
            force_compression: _,
            compress,
            sinks,
            format,
            digestfile,
            retry,
            retry_delay,
            remove_signatures: _,
            disable_content_trust: _,
            encrypt_layer,
            encryption_key,
            signing,
            tls_verify,
            access,
            quiet,
        } => {
            if !encryption_key.is_empty() || !encrypt_layer.is_empty() {
                anyhow::bail!(
                    "--encryption-key and --encrypt-layer are not supported: velarx pushes no encrypted image"
                );
            }
            let sign = signing.spec("push")?;
            if signing.sign_by.is_some() && all_tags {
                anyhow::bail!("--sign-by is not supported with --all-tags");
            }
            let retry = client::policy::retry_of(retry, retry_delay.as_deref())
                .map_err(anyhow::Error::msg)?;
            let image = ImageLocation::local(&image, "push (the image to push)")?;
            check_push_format(format.as_deref())?;
            // (a path is opened here, by the client: the engine and the
            // pusher never resolve what the user typed)
            let mut external = false;
            let (destination, opened) = match destination {
                // (a scheme of `[[transports]]`: the engine finds its
                // pusher, the text goes as it is)
                Some(d) if ImageLocation::external(&d)?.is_some() => {
                    if compress {
                        anyhow::bail!("--compress is for the destinations of the dir: transport")
                    }
                    external = true;
                    (Some(d), None)
                }
                Some(d) => {
                    let location = ImageLocation::parse(&d)?;
                    match cli::transport::open_destination(&location, compress)? {
                        Some(opened) => (Some(d), Some(opened)),
                        None => (cli::transport::registry_destination(&location)?, None),
                    }
                }
                None if compress => {
                    anyhow::bail!("--compress is for the destinations of the dir: transport")
                }
                None => (None, None),
            };
            let to_path = opened.is_some();
            // (where the signature goes is known before anything is pushed)
            let gpg = match &signing.sign_by {
                Some(_) if to_path || external => {
                    anyhow::bail!("--sign-by is for the images of a registry")
                }
                Some(key) => Some((
                    key,
                    cli::gpg::Target::new(destination.as_deref().unwrap_or(&image), None)?,
                )),
                None => None,
            };
            // (`dir: --compress` is `--compression-format gzip` of that destination)
            let compression_format = match (&opened, compress) {
                (Some(_), true) => Some("gzip".to_string()),
                _ => compression_format,
            };
            let target = destination.as_deref().unwrap_or(&image);
            let access = if opened.is_some() {
                Default::default()
            } else {
                registry_access(&client, &access, target, true)?
            };
            let request = client::PushImageRequest {
                destination: destination.clone(),
                platform,
                compression_format,
                compression_level,
                tls_verify,
                access,
                retry,
                sign,
                sinks,
                destination_fd: opened.as_ref().map(|o| o.fd.clone()),
            };
            // (asked for with --digest, or inherited from the image: said once;
            // a sha256 manifest over sha512 layers has sha512 blobs too)
            if !to_path
                && client.inspect_image(&image).is_ok_and(|i| {
                    std::iter::once(&i.digest)
                        .chain(&i.layers)
                        .any(|d| d.starts_with("sha512:"))
                })
            {
                eprintln!("{}", cli::SHA512_PUSH_WARNING);
            }
            if all_tags {
                if opened.is_some() {
                    anyhow::bail!("--all-tags is for the images of a registry");
                }
                if digestfile.is_some() {
                    anyhow::bail!(
                        "--digestfile names the digest of one image: not with --all-tags"
                    );
                }
                let mut shown = progress::shown_unless(quiet);
                let pushed = client.push_image_all_tags(&image, &request, &mut |p| shown.event(p));
                shown.finish();
                let pushed = pushed?;
                if !quiet {
                    eprintln!("Pushed all tags for: {}", image);
                    for (tag, digest) in pushed {
                        eprintln!("  {tag}: {digest}");
                    }
                }
            } else {
                let mut shown = progress::shown_unless(quiet);
                let result = client.push_image(&image, &request, &mut |p| shown.event(p));
                shown.finish();
                let result = result?;
                if let Some(opened) = opened {
                    opened.finish()?;
                }
                if let Some(path) = digestfile {
                    write_file(&path, &result.digest)?;
                }
                if let Some((key, target)) = gpg {
                    target.sign(key, signing.sign_passphrase_file.as_deref(), &result.digest)?;
                }
                if !quiet {
                    eprintln!("Pushed: {}", destination.as_deref().unwrap_or(&image));
                    eprintln!("Digest: {}", result.digest);
                    eprintln!(
                        "Blobs: {} uploaded, {} mounted, {} already there",
                        result.blobs_uploaded, result.blobs_mounted, result.blobs_existing
                    );
                }
                // (a sha512 manifest pushed by a tag is put by its digest too: said
                // when the registry refuses it, even with --quiet)
                if result.digest.starts_with("sha512:") && !to_path {
                    if let Some(name) = cli::pushed_by_digest_name(
                        destination.as_deref().unwrap_or(&image),
                        &result.digest,
                    ) {
                        let refusals = cli::refusal_warnings(&result.placed, &name);
                        if refusals.is_empty() && !quiet {
                            eprintln!("Pushed: {name}");
                        }
                        for line in refusals {
                            eprintln!("{line}");
                        }
                    }
                }
            }
        }
        ImageCommands::Search {
            filter,
            format,
            limit,
            list_tags,
            no_trunc,
            compatible,
            tls_verify,
            access,
            term,
        } => {
            if list_tags && !filter.is_empty() {
                anyhow::bail!("filters are not applicable to list tags result");
            }
            let access = registry_access(&client, &access, "", false)?;
            let hits = client.search_images(&client::SearchRequest {
                term,
                limit: limit.and_then(|l| u32::try_from(l).ok()).unwrap_or(0),
                filters: filter,
                list_tags,
                tls_verify,
                access,
            })?;
            print!(
                "{}",
                search_report(&hits, format.as_deref(), list_tags, no_trunc, compatible)?
            );
        }
        ImageCommands::Sign {
            all,
            sign_by,
            directory,
            passphrase_file,
            tls_verify,
            access,
            images,
        } => {
            for image in images {
                // (the name signed is the one asked of the registry: a short
                // name is not resolved to another registry)
                let target = cli::gpg::Target::new(&image, directory.as_deref())?;
                let image = target.name();
                let access = registry_access(&client, &access, &image, false)?;
                let digests = if all {
                    remote_list_digests(&client, &image, tls_verify, &access)?
                } else {
                    vec![
                        client
                            .remote_digest(&image, tls_verify, None, &access)?
                            .remote,
                    ]
                };
                for digest in digests {
                    target.sign(&sign_by, passphrase_file.as_deref(), &digest)?;
                    println!("Signed {image} ({digest})");
                }
            }
        }
        ImageCommands::Trust(_) => unreachable!("image trust edits files and is run before"),
        ImageCommands::GenerateSigstoreKey { .. } => {
            unreachable!("image generate-sigstore-key writes files and is run before")
        }
        ImageCommands::Tree {
            whatrequires,
            image,
        } => print!("{}", client.image_tree(&image, whatrequires)?),
        ImageCommands::Pulls {
            quiet,
            no_trunc,
            format,
            cancel,
        } => {
            for id in &cancel {
                client.remove_image(id, false)?;
                println!("{id}");
            }
            if cancel.is_empty() {
                let pulls = client.image_pulls()?;
                print!(
                    "{}",
                    pulls_report(&pulls, format.as_deref(), quiet, no_trunc)?
                );
            }
        }
        ImageCommands::Complete { access, image } => {
            let access = complete_access(&client, &access, &image)?;
            let stats = client.complete_image(&image, &access)?;
            println!(
                "Completed {}: {} fetched from the registry, {} already there",
                image,
                stats.from(velarx_proto::workload::SOURCE_REGISTRY).0,
                stats.from(velarx_proto::workload::SOURCE_STORE).0
            );
        }
        ImageCommands::Save {
            output,
            format,
            images,
            quiet: _,
            multi_image_archive: _,
            compress,
            uncompressed: _,
        } => {
            if compress {
                anyhow::bail!("--compress can only be set when --format is 'docker-dir'");
            }
            image_save(&client, &images, &format, output.as_deref())?
        }
        ImageCommands::Load {
            input,
            quiet,
            platform,
        } => {
            let loaded = image_load(&client, input.as_deref(), platform.as_deref(), quiet)?;
            for image in loaded {
                if quiet {
                    println!("{}", short_id(&image.id));
                } else if image.names.is_empty() {
                    println!("Loaded image: {}", short_id(&image.id));
                } else {
                    for name in &image.names {
                        println!("Loaded image: {name}");
                    }
                }
            }
        }
        ImageCommands::Import {
            change,
            message,
            file,
            name,
            quiet,
            arch,
            os,
            variant,
            digest,
        } => {
            use std::io::IsTerminal;
            cli::check_digest_flag(digest.as_deref()).map_err(anyhow::Error::msg)?;
            let platform = velarx_wire::flags::platform_of(None, os, arch, variant)
                .map_err(anyhow::Error::msg)?;
            let mut shown = progress::shown_unless(quiet);
            let id = if file == "-" {
                if std::io::stdin().is_terminal() {
                    anyhow::bail!("no archive on standard input");
                }
                client.import_image(
                    name.as_deref(),
                    &change,
                    message.as_deref(),
                    platform.as_deref(),
                    digest.as_deref(),
                    Box::new(|w| {
                        let mut stdin = Transfer::new(
                            std::io::stdin().lock(),
                            &mut shown,
                            "archive",
                            "importing",
                            0,
                        );
                        std::io::copy(&mut stdin, w)?;
                        stdin.finish();
                        Ok(())
                    }),
                )
            } else {
                let mut f = std::fs::File::open(&file)
                    .map_err(|e| anyhow::anyhow!("cannot open `{file}`: {e}"))?;
                let size = f.metadata().map(|m| m.len()).unwrap_or(0);
                client.import_image(
                    name.as_deref(),
                    &change,
                    message.as_deref(),
                    platform.as_deref(),
                    digest.as_deref(),
                    Box::new(|w| {
                        let mut f = Transfer::new(&mut f, &mut shown, "archive", "importing", size);
                        std::io::copy(&mut f, w)?;
                        f.finish();
                        Ok(())
                    }),
                )
            };
            shown.finish();
            println!("{}", velarx_shape::id_with_algorithm(&id?));
        }
        ImageCommands::Commit {
            author,
            message,
            change,
            config,
            pause,
            format,
            digest,
            include_volumes,
            squash,
            iidfile,
            quiet,
            container,
            image,
        } => {
            velarx_base::docker::refuse_format_name(&format).map_err(anyhow::Error::msg)?;
            cli::check_digest_flag(digest.as_deref()).map_err(anyhow::Error::msg)?;
            if format != "oci" {
                anyhow::bail!("unrecognized image format {format:?}");
            }
            // (podman reads a Schema2Config; an empty file is no settings)
            let override_config = match config {
                Some(path) => {
                    let text = std::fs::read_to_string(&path).map_err(|e| {
                        anyhow::anyhow!(
                            "--config: open {}: {}",
                            path.display(),
                            super::pod::io_text(&e)
                        )
                    })?;
                    match text.trim() {
                        "" => None,
                        t => Some(
                            serde_json::from_str::<serde_json::Value>(t)
                                .map_err(|e| anyhow::anyhow!("--config: {e}"))
                                .and_then(|v| schema2_config(v).map_err(anyhow::Error::msg))?,
                        ),
                    }
                }
                None => None,
            };
            let req = client::CommitContainerRequest {
                container,
                image,
                author,
                message,
                changes: change,
                pause,
                digest,
                include_volumes,
                squash,
                override_config,
            };
            let mut shown = progress::shown_unless(quiet);
            let result = client.commit_container(&req, &mut |p| shown.event(p));
            shown.finish();
            let id = result?;
            if let Some(path) = iidfile {
                let digest = client.inspect_image(&id)?.digest;
                write_file(&path, &digest)?;
            }
            if !quiet {
                eprintln!("Writing manifest to image destination");
            }
            println!("{id}");
        }
        ImageCommands::Diff { format, image } => {
            print_changes(&client.image_changes(&image)?, format.as_deref())?
        }
        ImageCommands::Prune {
            all,
            filter,
            force,
            build_cache,
            external: _,
        } => {
            if !force
                && !confirm_prune(if filter.iter().any(|f| f.starts_with("dangling=")) {
                    // (it chooses the images whatever --all says)
                    "WARNING! This command removes the unused images the dangling filter selects."
                } else if all {
                    "WARNING! This command removes all images without at least one container associated with them."
                } else {
                    "WARNING! This command removes all dangling images."
                })?
            {
                return Ok(());
            }
            let pruned = client.prune_images(all, &filter)?;
            for img in &pruned {
                println!("Deleted: {}", img.id);
            }
            let mut space = pruned.iter().fold(0u64, |n, p| n.saturating_add(p.size));
            // podman's --build-cache: the directories of RUN
            // --mount=type=cache go too
            if build_cache {
                space = space.saturating_add(client.prune_build_cache()?);
            }
            println!(
                "Total reclaimed space: {}",
                velarx_proto::size::binary_size(space, 1)
            );
        }
        ImageCommands::Build { .. } => unreachable!("run before the engine is chosen"),
    }

    Ok(())
}

#[cfg(test)]
mod push_format_tests {
    use super::check_push_format;

    #[test]
    fn only_the_oci_format_is_pushed() {
        assert!(check_push_format(None).is_ok());
        assert!(check_push_format(Some("")).is_ok());
        assert!(check_push_format(Some("oci")).is_ok());
        for f in ["v2s2", "docker", "v2s1"] {
            let e = check_push_format(Some(f)).unwrap_err().to_string();
            assert!(
                e.contains("Docker image formats are not supported"),
                "{f}: {e}"
            );
        }
        let e = check_push_format(Some("OCI")).unwrap_err().to_string();
        assert!(e.contains("unknown format \"OCI\". Choose on of"), "{e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_config_of_a_commit_is_read_as_podman_s() {
        let v = schema2_config(serde_json::json!({"Cmd": "sleep 1", "Env": ["A=1"]})).unwrap();
        assert_eq!(v["Cmd"], serde_json::json!(["sleep 1"]));
        let e = schema2_config(serde_json::json!({"Env": "A=1"})).unwrap_err();
        assert_eq!(
            e,
            "json: cannot unmarshal string into Go struct field Schema2Config.Env of type []string"
        );
        let e = schema2_config(serde_json::json!([1])).unwrap_err();
        assert_eq!(
            e,
            "json: cannot unmarshal array into Go value of type manifest.Schema2Config"
        );
    }

    fn hit(name: &str, description: &str, tag: &str) -> client::SearchHit {
        client::SearchHit {
            index: "r".into(),
            name: name.into(),
            description: description.into(),
            stars: 7,
            official: true,
            tag: tag.into(),
            ..Default::default()
        }
    }

    fn pull(
        id: &str,
        state: velarx_proto::workload::PullState,
        done: u64,
        total: u64,
    ) -> velarx_proto::workload::PullListed {
        velarx_proto::workload::PullListed {
            id: id.repeat(64).chars().take(64).collect(),
            names: vec!["docker.io/library/nginx:latest".into()],
            state,
            error: String::new(),
            percent: (done * 100).checked_div(total).unwrap_or(0),
            bytes_done: done,
            bytes_total: total,
            layers_done: 1,
            layers_total: 2,
            containers: 1,
            started_at: "2026-01-01T00:00:00+00:00".into(),
        }
    }

    #[test]
    fn pulls_are_reported_as_a_table_ids_or_json() {
        assert_eq!(pulls_report(&[], None, false, false).unwrap(), "");
        let pulls = [
            pull(
                "a",
                velarx_proto::workload::PullState::Running,
                62 << 20,
                100 << 20,
            ),
            pull("b", velarx_proto::workload::PullState::Failed, 0, 0),
        ];
        let table = pulls_report(&pulls, None, false, false).unwrap();
        let lines: Vec<&str> = table.lines().collect();
        assert!(
            lines[0].starts_with("ID") && lines[0].contains("PROGRESS"),
            "{table}"
        );
        assert!(lines[1].starts_with("aaaaaaaaaaaa "), "{table}");
        assert!(
            lines[1].contains("62%") && lines[1].contains("running"),
            "{table}"
        );
        assert!(
            lines[2].contains("failed") && lines[2].contains("0%"),
            "{table}"
        );
        assert_eq!(
            pulls_report(&pulls, None, true, false).unwrap(),
            "aaaaaaaaaaaa\nbbbbbbbbbbbb\n"
        );
        let full = pulls_report(&pulls, None, true, true).unwrap();
        assert!(full.starts_with(&"a".repeat(64)), "{full}");
        let json: serde_json::Value =
            serde_json::from_str(&pulls_report(&pulls, Some("json"), false, false).unwrap())
                .unwrap();
        assert_eq!(json[0]["State"], "running");
        assert_eq!(json[1]["LayersTotal"], 2);
    }

    #[test]
    fn search_reports_as_podman() {
        let long = "A minimal image based on Alpine Linux with a\ncomplete package index";
        let hits = [hit("r/a", long, ""), hit("r/b", "short", "")];
        let table = search_report(&hits, None, false, false, false).unwrap();
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[0].starts_with("NAME") && lines[0].contains("DESCRIPTION"));
        assert!(lines[1].ends_with("A minimal image based on Alpine Linux with a..."));
        let full = search_report(&hits, None, false, true, false).unwrap();
        assert!(full.contains("with a complete package index"), "{full}");
        let compat = search_report(&hits, None, false, false, true).unwrap();
        assert!(compat.lines().next().unwrap().contains("STARS"));
        assert!(compat.contains("[OK]"));
        let json: serde_json::Value =
            serde_json::from_str(&search_report(&hits, Some("json"), false, false, false).unwrap())
                .unwrap();
        assert_eq!(json[0]["Description"], long.replace('\n', " "));
        assert_eq!(json[0]["Official"], "[OK]");
        assert_eq!(json[1]["Automated"], "");
        let tags = [
            hit("r/a", "", "1"),
            hit("r/a", "", "2"),
            hit("r/b", "", "3"),
        ];
        let json: serde_json::Value =
            serde_json::from_str(&search_report(&tags, Some("json"), true, false, false).unwrap())
                .unwrap();
        assert_eq!(
            json,
            serde_json::json!([{"Name": "r/a", "Tags": ["1", "2"]}, {"Name": "r/b", "Tags": ["3"]}])
        );
        let table = search_report(&tags, None, true, false, false).unwrap();
        assert!(table.lines().next().unwrap().contains("TAG"));
        assert_eq!(search_report(&[], None, false, false, false).unwrap(), "");
    }

    #[test]
    fn signing_options_read_the_key_and_the_passphrase_files() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("k.private");
        let pass = dir.path().join("pass");
        std::fs::write(&key, "KEY\n").unwrap();
        std::fs::write(&pass, "secret\nsecond line\n").unwrap();
        assert_eq!(cli::SigningArgs::default().spec("push").unwrap(), None);
        let spec = cli::SigningArgs {
            sign_by_sigstore_private_key: Some(key.clone()),
            sign_passphrase_file: Some(pass.clone()),
            ..Default::default()
        }
        .spec("push")
        .unwrap()
        .unwrap();
        assert_eq!(
            (spec.key.as_str(), spec.passphrase.as_str()),
            ("KEY\n", "secret")
        );
        assert!(!format!("{spec:?}").contains("secret"));
        let e = cli::SigningArgs {
            sign_passphrase_file: Some(pass),
            ..Default::default()
        }
        .spec("push")
        .unwrap_err()
        .to_string();
        assert_eq!(
            e,
            "--sign-passphrase-file requires --sign-by-sigstore-private-key"
        );
        let e = cli::SigningArgs {
            sign_by: Some("k".into()),
            sign_by_sigstore: Some("p".into()),
            ..Default::default()
        }
        .spec("manifest push")
        .unwrap_err()
        .to_string();
        assert!(
            e.starts_with("--sign-by, --sign-by-sigstore is not supported for manifest push"),
            "{e}"
        );
        let e = cli::SigningArgs {
            sign_by_sigstore_private_key: Some(dir.path().join("none")),
            ..Default::default()
        }
        .spec("push")
        .unwrap_err()
        .to_string();
        assert!(e.starts_with("reading the signing key"), "{e}");
    }

    #[test]
    fn signing_is_refused_by_name() {
        assert!(cli::SigningArgs::default().refuse("image").is_ok());
        let e = cli::SigningArgs {
            sign_by: Some("k".into()),
            sign_passphrase_file: Some("/p".into()),
            ..Default::default()
        }
        .refuse("image")
        .unwrap_err()
        .to_string();
        assert_eq!(
            e,
            "--sign-by, --sign-passphrase-file is not supported: velarx signs no image"
        );
    }
}
