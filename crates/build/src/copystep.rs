// SPDX-License-Identifier: Apache-2.0
//! COPY and ADD: the sources and destinations of a step, what is downloaded
//! or cloned for it, the digest of what is copied and its copy to a layer.

use super::*;

/// The walk of a layer of files put on `image`: it has the root of the
/// image when that is not a plain one, as a layer without one would give
/// the image a plain root.
pub(super) fn files_onto(image: Option<String>) -> Walk {
    Walk {
        root: WalkRoot::Changed,
        root_of: image,
        ..Default::default()
    }
}

/// Where the sources taken from an image go, and what they are given.
pub(super) struct ImageDest<'a> {
    pub(super) dst: &'a str,
    pub(super) dest_dir: bool,
    pub(super) chown: Option<(u32, u32)>,
    pub(super) chmod: Option<u32>,
    /// `COPY --parents`
    pub(super) parents: bool,
    /// `--exclude`
    pub(super) excludes: &'a [String],
    /// The sources are names, not patterns (those of a mount).
    pub(super) literal: bool,
}

/// The time from which a copy notices a change of a file of a context
/// (`CopyJob::unchanged_since`), taken before the digest of what it copies:
/// now, less two seconds for the file systems whose times are coarser than
/// the clock (a file changed just before is taken as changed, which only
/// keys its step by what was copied).
pub(crate) fn change_horizon() -> (i64, i64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (now.as_secs() as i64 - 2, i64::from(now.subsec_nanos()))
}

impl<'a> Build<'a> {
    /// Download `url` into the new directory `dir` (a file named after the
    /// URL, mode 0600, the time of its Last-Modified as Docker does), at
    /// most what a copy may write, checked against `checksum`
    /// (`sha256:HEX` or `sha512:HEX`) if given.  Returns the name of the file.
    pub(super) async fn download(
        &self,
        url: &str,
        dir: &Path,
        checksum: Option<&str>,
    ) -> Result<String, String> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if !is_url(url) {
            return Err(format!("unsupported URL `{}`", redact::urls(url)));
        }
        let name = url_file_name(url)?;
        let want: Option<Digest> = checksum
            .map(|c| {
                c.parse()
                    .map_err(|e| format!("invalid --checksum `{c}`: {e}"))
            })
            .transpose()?;
        self.say(format!("Downloading {}\n", redact::urls(url)))
            .await;
        // The request and the bytes of the server: in a confined worker
        // when the pulls are confined, the daemon only stores the body.
        std::fs::create_dir(dir).map_err(|e| e.to_string())?;
        let path = dir.join(&name);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| e.to_string())?;
        let mut out = std::io::BufWriter::new(&file);
        let mut hasher = DigestWriter::new(want.map_or(Algorithm::Sha256, |w| w.alg()));
        let limit = self.svc.limits.max_bytes;
        let cancel = self.cancel.clone();
        let fetched = cancel
            .unless(self.svc.backend.fetch_url(url, limit, &mut |chunk| {
                cancel.check()?;
                hasher.update(chunk);
                out.write_all(chunk)
            }))
            .await
            .ok_or_else(|| Cancel::error().to_string())?
            .map_err(|e| match e {
                UrlError::TooLarge(_) => redact::urls(&format!(
                    "{url} is larger than a copy may write ({limit} bytes)"
                )),
                e => redact::urls(&format!("downloading {url}: {e}")),
            })?;
        let modified = fetched
            .last_modified
            .as_deref()
            .and_then(|v| chrono::DateTime::parse_from_rfc2822(v).ok())
            .map(|t| std::time::SystemTime::from(t.with_timezone(&chrono::Utc)));
        out.flush().map_err(|e| e.to_string())?;
        drop(out);
        if let Some(want) = want {
            let got = hasher.finalize();
            if got != want {
                return Err(redact::urls(&format!(
                    "{url}: checksum {got} is not {want}"
                )));
            }
        }
        if let Some(t) = modified {
            file.set_modified(t).map_err(|e| e.to_string())?;
        }
        Ok(name)
    }

    /// Clone `g` into the empty directory `dir`, without its `.git` unless
    /// `keep_git_dir`.
    async fn clone_git(
        &self,
        g: &git::GitSource,
        dir: &Path,
        keep_git_dir: bool,
    ) -> Result<(), String> {
        let Some(exe) = self.svc.runner.exe.clone() else {
            return Err("ADD of a git repository needs the confined helper of the daemon".into());
        };
        self.say(format!("Cloning {} ({})\n", g.url, g.reference))
            .await;
        let (g2, d, limits, timeout) = (
            g.clone(),
            dir.to_path_buf(),
            self.svc.limits,
            self.svc.runner.timeout,
        );
        helper::stoppable(&self.cancel, move |stop| {
            git::clone(&exe, &g2, &d, &limits, timeout, stop)
        })
        .await
        .map_err(|e| e.to_string())?;
        // (the remove and the walk of the clone off the async threads)
        let root = dir.to_path_buf();
        let used = crate::off_thread(move || {
            if !keep_git_dir {
                match velarx_base::tree::remove_dir_all(root.join(".git")) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(std::io::Error::other(format!("removing .git: {e}"))),
                }
            }
            disk_usage(&root)
        })
        .await
        .map_err(|e| e.to_string())?;
        if used > self.svc.limits.max_bytes {
            return Err(format!(
                "the clone of {} is larger than a copy may write ({} bytes)",
                redact::urls(&g.url),
                self.svc.limits.max_bytes
            ));
        }
        Ok(())
    }

    /// The attributes the current image has for the directories on the way
    /// to `paths`, a component of which may be a pattern (every directory it
    /// matches).
    pub(super) fn parents(tree: &dyn ImageTree, paths: &[String]) -> Vec<ParentDir> {
        let mut out: Vec<ParentDir> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for p in paths {
            let mut found = vec![(String::new(), tree.root())];
            for c in p.split('/').filter(|c| !c.is_empty()) {
                let mut next = Vec::new();
                for (path, node) in found {
                    let mut names = vec![c.to_string()];
                    if parse::has_glob(c) {
                        let matched = tree.names(node).into_iter();
                        names.extend(matched.filter(|n| n != c && parse::fnmatch(c, n)));
                    }
                    for name in names {
                        let Some(n) = tree.lookup(node, &name) else {
                            continue;
                        };
                        let Some(e) = tree.entry(n).filter(|e| e.kind == FileKind::Dir) else {
                            continue;
                        };
                        let so_far = format!("{path}/{name}");
                        if seen.insert(so_far.clone()) {
                            out.push(ParentDir {
                                path: so_far.clone(),
                                mode: e.mode & 0o7777,
                                uid: e.uid,
                                gid: e.gid,
                                mtime: e.mtime,
                            });
                        }
                        next.push((so_far, n));
                    }
                }
                found = next;
            }
        }
        out
    }

    /// Warn of the devices and sockets a copy passed over.
    async fn say_skipped(&mut self, copied: &copy::Copied) {
        let mut names: Vec<String> = copied
            .skipped_names
            .iter()
            .map(|n| n.escape_debug().to_string())
            .collect();
        if copied.skipped > names.len() as u64 {
            names.push("...".into());
        }
        self.say(format!(
            "WARNING: devices and sockets are not copied, {} passed over: {}\n",
            copied.skipped,
            names.join(", ")
        ))
        .await;
    }

    pub(super) async fn copy_step(&mut self, st: &mut StageState, i: &Instr) -> BuildResult<()> {
        let add = i.keyword == "ADD";
        if add
            && i.flags
                .iter()
                .any(|f| f == "--parents" || f.starts_with("--parents="))
        {
            return Err(step_error(
                i,
                "ADD only supports the --chmod=<permissions>, --chown=<uid:gid>, --checksum=<checksum>, --link, --keep-git-dir, and --exclude=<pattern> flags",
            ));
        }
        // (`--link` is accepted and changes nothing: the layer of a COPY
        // holds the files it copies and their parent directories only,
        // never the content of the base, and the build cache keeps a step
        // with the image it follows.  Unlike BuildKit, the symbolic links
        // of the base on the way to the destination are followed.)
        let allowed: &[&str] = if add {
            &[
                "chown",
                "chmod",
                "link",
                "checksum",
                "keep-git-dir",
                "exclude",
            ]
        } else {
            &["from", "chown", "chmod", "link", "parents", "exclude"]
        };
        i.check_flags(allowed).map_err(BuildError::Parse)?;
        let esc = self.file.escape;
        let parents_flag = i.flag_bool("parents").map_err(BuildError::Parse)?;
        let excludes: Vec<String> = i
            .flag_values("exclude")
            .into_iter()
            .map(|e| parse::expand(e, esc, &|n| st.lookup(n)))
            .collect::<Result<_, _>>()
            .map_err(|e| step_error(i, e))?;
        let words: Vec<String> = match &i.json {
            Some(v) => v
                .iter()
                .map(|w| parse::expand(w, esc, &|n| st.lookup(n)))
                .collect::<Result<_, _>>(),
            None => parse::split_words(&i.args, esc, &|n| st.lookup(n)),
        }
        .map_err(|e| step_error(i, e))?;
        let Some((dest, sources)) = words.split_last().filter(|(_, s)| !s.is_empty()) else {
            return Err(step_error(
                i,
                format!("{} requires a source and a destination", i.keyword),
            ));
        };
        if dest.is_empty() {
            return Err(step_error(i, "empty destination"));
        }
        let flag = |name: &str| -> BuildResult<Option<String>> {
            i.flag(name)
                .map(|v| parse::expand(v, esc, &|n| st.lookup(n)))
                .transpose()
                .map_err(|e| step_error(i, e))
        };
        let chown = match flag("chown")? {
            Some(spec) => Some(self.chown_of(st, &spec).await?),
            None => None,
        };
        let chmod = match flag("chmod")? {
            Some(m) => Some(
                u32::from_str_radix(&m, 8)
                    .ok()
                    .filter(|m| *m <= 0o7777)
                    .ok_or_else(|| step_error(i, format!("invalid --chmod `{m}`")))?,
            ),
            None => None,
        };
        let joined = if dest.starts_with('/') {
            dest.clone()
        } else {
            format!("{}/{dest}", st.workdir)
        };
        // The current image: the links on the way to the destination and
        // the attributes of its directories.
        let tree = self.svc.backend.image_tree(st.image.as_deref()).await?;
        let tree = &*tree;
        // `.`, `x/` or a directory of the image: the sources go into it.
        let named_dir = dest.ends_with('/')
            || dest == "."
            || dest == ".."
            || dest.ends_with("/.")
            || dest.ends_with("/..");
        let (dst, is_dir) = resolve_dest(tree, &velarx_wire::cp::clean_path(&joined))
            .map_err(|e| step_error(i, e))?;
        let dest_dir = named_dir || is_dir || sources.len() > 1 || dst == "/";
        // (buildah: a destination that is no directory gets the file as it
        // is, but not with --parents)
        if parents_flag && !is_dir && is_file_in_tree(tree, &dst) {
            return Err(step_error(
                i,
                format!("destination {dest} already exists but is not a directory"),
            ));
        }
        let parents = parents_flag && dest_dir;
        let pivot_of = |s: &str| -> Option<usize> { parents.then(|| pivot(s)) };

        // The here-documents: files of their own.
        let (docs, sources): (Vec<&String>, Vec<&String>) = sources
            .iter()
            .partition(|s| i.heredocs.iter().any(|_| i.heredoc_of(s).is_some()));
        let sources: Vec<String> = sources.into_iter().cloned().collect();
        let sources = sources.as_slice();
        if !docs.is_empty() && i.flag("from").is_some() {
            return Err(step_error(
                i,
                "here-documents cannot be copied --from a stage",
            ));
        }
        let mut heredoc_dir = None;
        let mut heredoc_items = Vec::new();
        for d in &docs {
            let h = i
                .heredoc_of(d)
                .ok_or_else(|| step_error(i, format!("no here-document {d}")))?;
            let content = if h.expand {
                parse::expand(&h.content(), esc, &|n| st.lookup(n)).map_err(|e| step_error(i, e))?
            } else {
                h.content()
            };
            let dir = match &heredoc_dir {
                Some(d) => d,
                None => heredoc_dir.insert(self.new_dir("heredoc")?),
            };
            let name = h.file_name();
            std::fs::write(dir.join(&name), content.as_bytes())?;
            heredoc_items.push(Item {
                src: name,
                dst: dst.clone(),
                dest_dir,
                ..Default::default()
            });
        }

        // The git repositories (ADD), apart from the URLs.
        let mut gits = Vec::new();
        for s in sources {
            match git::parse(s) {
                Some(Ok(g)) if add => gits.push(g),
                Some(Ok(_)) => return Err(step_error(i, "COPY of a git repository: use ADD")),
                Some(Err(e)) => return Err(step_error(i, e)),
                None => {}
            }
        }
        let is_git = |s: &str| git::parse(s).is_some();
        let is_url = |s: &str| is_url(s) && !is_git(s);
        let keep_git_dir = match flag("keep-git-dir")?.as_deref() {
            None | Some("false") => false,
            Some("" | "true") => true,
            Some(v) => return Err(step_error(i, format!("invalid --keep-git-dir `{v}`"))),
        };
        let checksum = flag("checksum")?;
        let checksum = checksum.as_deref();
        if checksum.is_some() && !sources.iter().all(|s| is_url(s)) {
            return Err(step_error(
                i,
                "--checksum is only for sources that are URLs",
            ));
        }
        let upper = self.new_dir("upper")?;
        let mut jobs = Vec::new();
        let mut downloads = None;
        let mut clones = Vec::new();
        let mut from_image = None;
        match i.flag("from") {
            None => {
                // ADD of git repositories: cloned in the confined helper,
                // their content (or the subdirectory named) copied.
                for g in gits {
                    let dir = self.new_dir("git")?;
                    clones.push(dir.clone());
                    self.clone_git(&g, &dir, keep_git_dir)
                        .await
                        .map_err(|e| self.failed(i, e))?;
                    let job = CopyJob {
                        items: vec![Item {
                            src: g.subdir.clone(),
                            dst: dst.clone(),
                            dest_dir: true,
                            ..Default::default()
                        }],
                        chown,
                        chmod,
                        limits: self.svc.limits,
                        ..CopyJob::new(Source::Context)
                    };
                    jobs.push((job, JobSource::Dir(dir)));
                }
                // ADD of URLs: downloaded here, copied as they are.
                let urls: Vec<&String> = sources.iter().filter(|s| is_url(s)).collect();
                if !urls.is_empty() {
                    if !add {
                        return Err(step_error(i, "source can't be a URL for COPY: use ADD"));
                    }
                    let dir = self.new_dir("download")?;
                    downloads = Some(dir.clone());
                    let mut items = Vec::new();
                    for (n, url) in urls.iter().enumerate() {
                        let name = self
                            .download(url, &dir.join(n.to_string()), checksum)
                            .await
                            .map_err(|e| self.failed(i, e))?;
                        items.push(Item {
                            src: format!("{n}/{name}"),
                            dst: dst.clone(),
                            dest_dir,
                            ..Default::default()
                        });
                    }
                    let job = CopyJob {
                        items,
                        chown,
                        chmod,
                        limits: self.svc.limits,
                        ..CopyJob::new(Source::Context)
                    };
                    jobs.push((job, JobSource::Dir(dir)));
                }
                let mut items = Vec::new();
                for s in sources.iter().filter(|s| !is_url(s) && !is_git(s)) {
                    if s.contains("://") {
                        return Err(step_error(
                            i,
                            format!("{} from a `{s}` URL is not supported", i.keyword),
                        ));
                    }
                    items.push(Item {
                        src: context_relative(s),
                        dst: dst.clone(),
                        dest_dir,
                        pivot: pivot_of(s),
                        ..Default::default()
                    });
                }
                if let Some(dir) = &heredoc_dir {
                    let job = CopyJob {
                        items: std::mem::take(&mut heredoc_items),
                        chown,
                        chmod,
                        limits: self.svc.limits,
                        ..CopyJob::new(Source::Context)
                    };
                    jobs.push((job, JobSource::Dir(dir.clone())));
                }
                if !items.is_empty() {
                    let job = CopyJob {
                        items,
                        chown,
                        chmod,
                        ignore: self.ignore.lines(),
                        exclude: excludes.clone(),
                        add,
                        limits: self.svc.limits,
                        ..CopyJob::new(Source::Context)
                    };
                    jobs.push((job, JobSource::Fd(self.ctx.fd()?)));
                }
            }
            Some(from) => {
                let from =
                    parse::expand(from, esc, &|n| st.lookup(n)).map_err(|e| step_error(i, e))?;
                // A named context of the build: a directory, or an image.
                let from = match self.opts.contexts.get(&from) {
                    Some(NamedContext::Dir(dir)) => {
                        let mut items = Vec::new();
                        for s in sources {
                            items.push(Item {
                                src: context_relative(s),
                                dst: dst.clone(),
                                dest_dir,
                                pivot: pivot_of(s),
                                ..Default::default()
                            });
                        }
                        let job = CopyJob {
                            items,
                            chown,
                            chmod,
                            ignore: BuildContext::ignore_of_dir(dir)?.lines(),
                            exclude: excludes.clone(),
                            add,
                            limits: self.svc.limits,
                            ..CopyJob::new(Source::Context)
                        };
                        jobs.push((job, JobSource::Dir(dir.clone())));
                        None
                    }
                    Some(NamedContext::Image(image)) => Some(image.clone()),
                    None => Some(from),
                };
                if let Some(from) = from {
                    let image = match self.stage_image(&from, st.index) {
                        Some(id) => id,
                        None => {
                            let from = self.judged(&from, "the COPY --from image").await?;
                            self.ensure_image(&from, self.opts.platform.as_deref())
                                .await?
                        }
                    };
                    // Read once the cache was asked: its files are not
                    // read for a step it has.
                    from_image = Some(image);
                }
            }
        };
        // The files of a context have a digest before they are copied, an
        // image is its manifest's: a step the cache has is not copied at
        // all.
        let mut key = None;
        let from_dirs = jobs
            .iter()
            .all(|(j, s)| j.source == Source::Context && s.is_tree());
        // (taken before the digests: a file changed from then on and copied
        // makes the copy say so, see below)
        let since = change_horizon();
        if self.caching(st) && from_dirs {
            let mut parts = Vec::new();
            if let Some(image) = &from_image {
                let rec = match self.svc.backend.image(image).await {
                    Ok(rec) => rec,
                    Err(e) => {
                        cleanup_copy(&upper, downloads.as_deref(), &clones);
                        return Err(e.into());
                    }
                };
                parts.push(json!({
                    "image": rec.manifest_digest,
                    "sources": sources,
                    "dst": dst,
                    "dest_dir": dest_dir,
                    "chown": chown,
                    "chmod": chmod,
                }));
            }
            for (job, source) in &jobs {
                let paths = item_paths(job);
                let job = CopyJob {
                    parents: Self::parents(tree, &paths),
                    limits: copy::Limits::default(),
                    ..job.clone()
                };
                let digest = self
                    .svc
                    .runner
                    .digest(job.clone(), &upper, source.duplicate()?, &self.cancel)
                    .await
                    .map_err(|e| self.failed(i, e));
                let digest = match digest {
                    Ok(d) => d,
                    Err(e) => {
                        cleanup_copy(&upper, downloads.as_deref(), &clones);
                        return Err(e);
                    }
                };
                parts.push(json!({ "job": job, "digest": digest }));
            }
            let k = self.cache_key(st, &i.raw_text(), json!({ "sources": parts }))?;
            if self.use_cache(st, &k).await? {
                cleanup_copy(&upper, downloads.as_deref(), &clones);
                return Ok(());
            }
            key = Some(k);
        }
        // (kept until the copy is done: its job reads their root)
        let mut image_files = None;
        if let Some(image) = &from_image {
            let found = self
                .image_sources(
                    image,
                    sources,
                    ImageDest {
                        dst: &dst,
                        dest_dir,
                        chown,
                        chmod,
                        parents,
                        excludes: &excludes,
                        literal: false,
                    },
                )
                .await
                .and_then(|(job, files)| {
                    let source = JobSource::Fd(files.root_fd()?);
                    Ok((job, source, files))
                });
            match found {
                Ok((job, source, files)) => {
                    jobs.push((job, source));
                    image_files = Some(files);
                }
                Err(e) => {
                    cleanup_copy(&upper, downloads.as_deref(), &clones);
                    return Err(e);
                }
            }
        }
        let mut space = self.svc.scratch.reservation();
        let mut ran = Ok(());
        for (job, source) in jobs {
            let paths = item_paths(&job);
            let job = CopyJob {
                parents: Self::parents(tree, &paths),
                limits: self.svc.job_limits(&mut space)?,
                // (an image does not change)
                unchanged_since: (key.is_some() && job.source == Source::Context).then_some(since),
                ..job
            };
            ran = match self.svc.runner.run(job, &upper, source, &self.cancel).await {
                Ok(copied) => {
                    // A file of the context changed between its digest and
                    // its copy: what was copied is not what the key says,
                    // and is recorded under the digest of what it is.
                    if copied.changed {
                        key = None;
                    }
                    if copied.skipped > 0 {
                        self.say_skipped(&copied).await;
                    }
                    Ok(())
                }
                Err(e) => Err(e),
            };
            space.set(disk_usage(&upper)?)?;
            if ran.is_err() {
                break;
            }
        }
        if let Some(d) = &downloads {
            remove_dir(d);
        }
        if let Some(d) = &heredoc_dir {
            remove_dir(d);
        }
        for d in &clones {
            remove_dir(d);
        }
        drop(image_files);
        let r = match ran.map_err(|e| self.failed(i, e)) {
            Ok(()) => {
                space.set(disk_usage(&upper)?)?;
                let r = self.commit_copy(st, i, &upper, key).await;
                match (st.squash_dir.clone(), r) {
                    (Some(sq), Ok(())) => self.merge_squash(
                        squash::Source::Path(&upper),
                        &sq,
                        &dirtar::Options::default(),
                    ),
                    (_, r) => r,
                }
            }
            Err(e) => Err(e),
        };
        remove_dir(&upper);
        drop(space);
        r
    }
}

/// The destinations of the items of a job, and for `--parents` what is
/// kept of their sources below them (patterns included): the directories
/// the copy may have to make.
pub(super) fn item_paths(job: &CopyJob) -> Vec<String> {
    job.items
        .iter()
        .map(|i| match i.pivot {
            Some(pivot) => {
                let kept: Vec<&str> = i
                    .src
                    .split('/')
                    .filter(|c| !c.is_empty())
                    .skip(pivot)
                    .collect();
                velarx_wire::cp::clean_path(&format!("{}/{}", i.dst, kept.join("/")))
            }
            None => i.dst.clone(),
        })
        .collect()
}

/// `COPY --parents`: the number of components of the source as it is
/// cleaned that come before its first `/./` (the path is kept from there),
/// none when it has no mark: those of the part before the mark, cleaned by
/// itself, as BuildKit's.
pub(super) fn pivot(source: &str) -> usize {
    let before: Vec<&str> = source
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .take(velarx_imgpath_core::pivot(source.as_bytes()))
        .collect();
    velarx_wire::cp::clean_path(&before.join("/"))
        .split('/')
        .filter(|c| !c.is_empty())
        .count()
}

/// A source of COPY as a path of its context: `..` stays at its root, as
/// BuildKit cleans it.
pub(super) fn context_relative(s: &str) -> String {
    velarx_wire::cp::clean_path(s).split_off(1)
}

/// A source of ADD to download.
fn is_url(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}

/// The name of the file a URL gives, as BuildKit's: the last component of
/// its path, percent-decoded, without the slashes that end it, else
/// `__unnamed__`.  The engine derives it itself: it is a name in the build's
/// directory, and what the fetcher sends is not trusted for that.
fn url_file_name(url: &str) -> Result<String, String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or_else(|| format!("unsupported URL `{}`", redact::urls(url)))?;
    let rest = rest.split(['#', '?']).next().unwrap_or_default();
    let path = rest.find('/').map_or("", |i| &rest[i..]);
    let path = percent_encoding::percent_decode_str(path)
        .decode_utf8()
        .map_err(|e| format!("invalid file name in {}: {e}", redact::urls(url)))?;
    let last = path.trim_end_matches('/').rsplit('/').next();
    let name = match last.unwrap_or_default() {
        "" | "." | ".." => "__unnamed__",
        name => name,
    };
    if name.contains('\0') {
        return Err(format!("invalid file name in {}", redact::urls(url)));
    }
    Ok(name.to_string())
}

/// The digest of the files below `dir` as a layer has them (names, types,
/// owners, modes, link targets, xattrs, contents), but not their times: a
/// COPY of the same files on the same image is the same step even if a
/// directory it made is newer.
pub(super) fn tree_digest(dir: &Path) -> std::io::Result<String> {
    let fd = rustix::fs::openat(
        rustix::fs::CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let (reader, pipe) = std::io::pipe()?;
    let walker = std::thread::Builder::new()
        .name("build-digest".into())
        .spawn(move || -> std::io::Result<()> {
            let out = std::io::BufWriter::with_capacity(256 * 1024, pipe);
            dirtar::write(fd.as_fd(), &dirtar::Options::default(), out)
        })?;
    let hashed = tar_digest(std::io::BufReader::with_capacity(256 * 1024, reader));
    let walked = walker
        .join()
        .map_err(|_| std::io::Error::other("the walk of the directory panicked"))?;
    match (walked, hashed) {
        (Ok(()), r) => r,
        // The reader stopped: its error says why.
        (Err(e), Err(r)) if e.kind() == std::io::ErrorKind::BrokenPipe => Err(r),
        (Err(e), _) => Err(e),
    }
}

/// The digest of the entries of the tar stream `reader` (see
/// [`tree_digest`]).  The stream is read to its end: the archive ends at
/// its first zero block, but the writer still writes the second one and
/// its padding, which a reader that stopped there would leave it to write
/// into a closed pipe (a pipe smaller than what is left, as the kernel
/// makes them once the user has many, fails it with `BrokenPipe`).
fn tar_digest(reader: impl std::io::Read) -> std::io::Result<String> {
    let mut h = DigestWriter::new(Algorithm::Sha256);
    let mut archive = tar::Archive::new(reader);
    {
        let mut buf = vec![0u8; 64 * 1024];
        for entry in archive.entries()? {
            let mut e = entry?;
            let hd = e.header().clone();
            // Each field with its length: no two trees hash the same.
            let mut field = |b: &[u8]| {
                h.update(&(b.len() as u64).to_le_bytes());
                h.update(b);
            };
            field(&e.path_bytes());
            field(&[hd.entry_type().as_byte()]);
            field(&hd.mode()?.to_le_bytes());
            field(&hd.uid()?.to_le_bytes());
            field(&hd.gid()?.to_le_bytes());
            field(&e.link_name_bytes().unwrap_or_default());
            if matches!(
                hd.entry_type(),
                tar::EntryType::Block | tar::EntryType::Char
            ) {
                field(&hd.device_major()?.unwrap_or(0).to_le_bytes());
                field(&hd.device_minor()?.unwrap_or(0).to_le_bytes());
            }
            if let Some(exts) = e.pax_extensions()? {
                for ext in exts {
                    let ext = ext?;
                    field(ext.key_bytes());
                    field(ext.value_bytes());
                }
            }
            field(&e.size().to_le_bytes());
            loop {
                let n = e.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
        }
    }
    std::io::copy(&mut archive.into_inner(), &mut std::io::sink())?;
    Ok(h.finalize().to_string())
}

pub(super) fn open_path_dir(p: &Path) -> std::io::Result<OwnedFd> {
    Ok(rustix::fs::openat(
        rustix::fs::CWD,
        p,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

pub(super) fn remove_dir(p: &Path) {
    if let Err(e) = velarx_base::tree::remove_dir_all_confined(p) {
        warn!("Cannot remove {}: {e}", p.display());
    }
}

/// Remove the directories of a COPY or ADD step.
fn cleanup_copy(upper: &Path, downloads: Option<&Path>, clones: &[PathBuf]) {
    remove_dir(upper);
    if let Some(d) = downloads {
        remove_dir(d);
    }
    for d in clones {
        remove_dir(d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parents_start_where_the_mark_is_once_cleaned() {
        for (source, want) in [
            ("a/b", 0),
            ("./a/b", 0),
            ("a/./b", 1),
            ("x/../a/b/./c/d", 2),
            ("../a/./b", 1),
            ("a/../b/./../c", 1),
        ] {
            assert_eq!(pivot(source), want, "{source}");
        }
        assert_eq!(context_relative("x/../../a//./b/"), "a/b");
        assert_eq!(context_relative("/"), "");
    }

    #[test]
    fn test_the_file_name_of_a_url() {
        assert_eq!(
            url_file_name("http://h/a/b.tar.gz?x=1").unwrap(),
            "b.tar.gz"
        );
        assert_eq!(
            url_file_name("http://h/a/b.tar.gz#frag/x").unwrap(),
            "b.tar.gz"
        );
        assert_eq!(url_file_name("https://h/a%20b").unwrap(), "a b");
        assert_eq!(
            url_file_name("http://h/a/../../etc/passwd").unwrap(),
            "passwd"
        );
        assert_eq!(url_file_name("http://h:80/x?a=/b/c").unwrap(), "x");
        for (url, name) in [
            ("http://h/a/", "a"),
            ("http://h/v2/", "v2"),
            ("http://h/a%2Fb", "b"),
            ("http://h/a%2F..%2F..%2Fx", "x"),
            ("http://h/", "__unnamed__"),
            ("http://h", "__unnamed__"),
            ("http://h?x=/y/z", "__unnamed__"),
            ("http://h/?name=x", "__unnamed__"),
            ("http://h/#/x", "__unnamed__"),
            ("http://h/..", "__unnamed__"),
            ("http://h/a/%2e%2e%2f", "__unnamed__"),
            ("http://h/.", "__unnamed__"),
        ] {
            assert_eq!(url_file_name(url).unwrap(), name, "{url}");
        }
        for bad in [
            "http://h/a%00b",
            "http://h/%ff",
            "ftp://h/x",
            "file:///etc/passwd",
        ] {
            assert!(url_file_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_a_source_url() {
        assert!(is_url("https://h/x") && !is_url("git://h/x") && !is_url("x"));
    }

    #[test]
    fn test_the_digest_of_copied_files_ignores_their_times() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        std::fs::create_dir(dir.join("app")).unwrap();
        std::fs::write(dir.join("app/f"), b"one\n").unwrap();
        std::os::unix::fs::symlink("f", dir.join("app/l")).unwrap();
        let first = tree_digest(dir).unwrap();
        assert!(first.starts_with("sha256:"));
        let old = std::fs::File::open(dir.join("app")).unwrap();
        old.set_modified(std::time::SystemTime::UNIX_EPOCH).unwrap();
        assert_eq!(tree_digest(dir).unwrap(), first, "mtime");
        std::fs::set_permissions(dir.join("app/f"), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let mode = tree_digest(dir).unwrap();
        assert_ne!(mode, first, "mode");
        std::fs::write(dir.join("app/f"), b"two\n").unwrap();
        let content = tree_digest(dir).unwrap();
        assert_ne!(content, mode, "content");
        std::fs::rename(dir.join("app/f"), dir.join("app/g")).unwrap();
        assert_ne!(tree_digest(dir).unwrap(), content, "name");
    }

    /// The digest takes the whole stream, past the end of the archive: the
    /// walk that writes it never writes into a closed pipe.
    #[test]
    fn test_the_digest_of_a_tar_reads_it_to_its_end() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("f"), vec![7u8; 3000]).unwrap();
        let fd =
            rustix::fs::open(d.path(), OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
        let mut tar = Vec::new();
        dirtar::write(fd.as_fd(), &dirtar::Options::default(), &mut tar).unwrap();
        let mut stream = std::io::Cursor::new(&tar);
        let digest = tar_digest(&mut stream).unwrap();
        assert_eq!(stream.position(), tar.len() as u64);
        assert_eq!(digest, tree_digest(d.path()).unwrap());
    }
}
