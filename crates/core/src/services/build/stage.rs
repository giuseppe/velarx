// SPDX-License-Identifier: Apache-2.0
//! The steps of a stage: the instructions that change the configuration,
//! the directories they make, HEALTHCHECK and the container of a RUN.

use super::*;

/// A duration flag of HEALTHCHECK in nanoseconds: a Go duration, and an
/// empty value is 0 (not set), as buildah and Docker read `--interval=`.
fn health_duration_ns(v: &str) -> Option<i64> {
    if v.is_empty() {
        return Some(0);
    }
    velarx_proto::duration::parse_go_duration_ns(v)
}

impl<'a> Build<'a> {
    pub(super) async fn stage(&mut self, index: usize, last: bool) -> BuildResult<String> {
        let stage = self.file.stages[index].clone();
        let base = parse::expand(&stage.base, self.file.escape, &lookup(&self.global_args))
            .map_err(BuildError::Parse)?;
        self.step += 1;
        // As buildah numbers them: the steps of the stage, the stage when
        // there are several.
        let prefix = if self.file.stages.len() > 1 {
            format!("[{}/{}] ", index + 1, self.file.stages.len())
        } else {
            String::new()
        };
        let stage_steps = stage.instrs.len() + 1;
        let header = format!(
            "{prefix}STEP 1/{stage_steps}: FROM {base}{}",
            stage
                .name
                .as_deref()
                .map(|n| format!(" AS {n}"))
                .unwrap_or_default()
        );
        self.send(BuildProgress::StepStarted {
            step: self.step,
            instruction: header,
        })
        .await;
        // `--from`: the base of the first stage
        let base = match (&self.opts.flags.from, index) {
            (Some(from), 0) => from.clone(),
            _ => base,
        };
        // FROM a named context: its image.
        let mut base = match self.opts.contexts.get(&base) {
            Some(NamedContext::Image(image)) => image.clone(),
            Some(NamedContext::Dir(_)) => {
                return Err(BuildError::Parse(format!(
                    "the build context {base} is not an image, it cannot be used for FROM"
                )))
            }
            None => base,
        };
        let image = if base == "scratch" {
            None
        } else {
            match self.stage_image(&base, index) {
                Some(id) => Some(id),
                None => {
                    base = self.judged(&base, "the base image").await?;
                    let platform = stage
                        .platform
                        .as_deref()
                        .map(|p| parse::expand(p, self.file.escape, &lookup(&self.global_args)))
                        .transpose()
                        .map_err(BuildError::Parse)?
                        .or_else(|| self.opts.platform.clone());
                    Some(self.ensure_image(&base, platform.as_deref()).await?)
                }
            }
        };
        let mut st = StageState {
            index,
            base_image: image.clone(),
            image,
            edits: Vec::new(),
            committed: 0,
            author: None,
            env: Vec::new(),
            args: Vec::new(),
            shell: vec!["/bin/sh".into(), "-c".into()],
            workdir: String::new(),
            user: String::new(),
            cmd_set: false,
            onbuild: Vec::new(),
            squash_dir: None,
            base: BaseOf {
                name: Some(String::new()),
                ..Default::default()
            },
            named: false,
            last_commit: false,
            layer_added: Vec::new(),
        };
        let mut triggers = Vec::new();
        if let Some(id) = &st.image {
            let rec = self.svc.image_service.get(id).await?;
            let cfg: Value = serde_json::from_str(&rec.config)?;
            st.base = match stage_before(&self.file.stages, &base, index) {
                // (FROM a stage: its base, as buildah's)
                Some(i) => self.stage_bases[i].clone(),
                None => BaseOf {
                    name: base_name(&base, id),
                    digest: rec.manifest_digest.to_string(),
                    annotations: serde_json::from_str::<Value>(&rec.manifest)
                        .ok()
                        .and_then(|m| m["annotations"].as_object().cloned())
                        .into_iter()
                        .flatten()
                        // (the merged EROFS of the base is not the image's)
                        .filter(|(k, _)| !crate::services::image::is_merged_annotation(k))
                        .filter_map(|(k, v)| Some((k, v.as_str()?.to_string())))
                        .collect(),
                    os_features: cfg["os.features"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|f| Some(f.as_str()?.to_string()))
                        .collect(),
                    args: Vec::new(),
                },
            };
            st.args = st.base.args.clone();
            let c = &cfg["config"];
            for e in c["Env"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if let Some((k, v)) = e.split_once('=') {
                    set_kv(&mut st.env, k, v.to_string());
                }
            }
            st.workdir = c["WorkingDir"].as_str().unwrap_or_default().to_string();
            st.user = c["User"].as_str().unwrap_or_default().to_string();
            if let Some(shell) = c["Shell"].as_array().filter(|a| !a.is_empty()) {
                st.shell = shell
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
            }
            for t in c["OnBuild"].as_array().into_iter().flatten() {
                let text = t.as_str().ok_or_else(|| {
                    BuildError::Parse(
                        "the base image has an ONBUILD trigger that is not a string".into(),
                    )
                })?;
                triggers.push(
                    self.file.trigger(text, stage.line).map_err(|e| {
                        BuildError::Parse(format!("ONBUILD of the base image: {e}"))
                    })?,
                );
            }
        }
        if !self.opts.flags.inherit_labels && st.image.is_some() {
            st.edit(ConfigEdit::Unset("Labels".into()));
        }
        // (a LABEL and `--label` keep it, `--unsetlabel` removes it: as
        // buildah's)
        if self.opts.flags.identity() {
            st.edit(ConfigEdit::Merge(
                "Labels".into(),
                [(IDENTITY_LABEL.to_string(), json!(env!("CARGO_PKG_VERSION")))]
                    .into_iter()
                    .collect(),
            ));
        }
        // `--stage-labels`: the name of the stage and its base, the image
        // of the stage a stage is FROM
        if self.opts.flags.stage_labels && !stage.instrs.is_empty() {
            let name = stage.name.clone().unwrap_or_else(|| index.to_string());
            let from = match self.stage_image(&base, index) {
                Some(id) => self.svc.image_service.get(&id).await?.config_digest.hex(),
                None => base.clone(),
            };
            st.edit(ConfigEdit::Merge(
                "Labels".into(),
                [
                    ("io.buildah.stage.name".to_string(), json!(name)),
                    ("io.buildah.stage.base".to_string(), json!(from)),
                ]
                .into_iter()
                .collect(),
            ));
        }
        // `--env`: every stage, its RUN steps too; an ENV of the
        // Containerfile wins (as buildah)
        if !self.opts.env.is_empty() {
            for (k, v) in &self.opts.env {
                set_kv(&mut st.env, k, v.clone());
            }
            st.edit(ConfigEdit::Env(self.opts.env.clone()));
        }
        if !triggers.is_empty() {
            // The triggers run once: the image of this stage has none of them.
            st.edit(ConfigEdit::Unset("OnBuild".into()));
            self.say(format!("--> Executing {} build triggers\n", triggers.len()))
                .await;
            for i in &triggers {
                self.say(format!("--> ONBUILD {}\n", i.text())).await;
                self.instruction(&mut st, i).await?;
            }
        }
        if last && self.opts.squash && !self.opts.squash_all {
            let dir = self.new_dir("squash")?;
            st.squash_dir = Some(dir);
        }

        // (as buildah: the image of a build without a name is an
        // intermediate one too)
        let named = last && (!self.opts.tags.is_empty() || self.opts.manifest.is_some());
        // (the options that edit the built image make a commit of their own
        // after the last step, as do --squash and MAINTAINER)
        let edits_after = !self.opts.unset_env.is_empty()
            || !self.opts.labels.is_empty()
            || !self.opts.unset_labels.is_empty();
        for (n, i) in stage.instrs.iter().enumerate() {
            st.named = named && n + 1 == stage.instrs.len();
            st.last_commit = last
                && n + 1 == stage.instrs.len()
                && !edits_after
                && st.squash_dir.is_none()
                && st.author.is_none();
            self.step += 1;
            let header = format!("{prefix}STEP {}/{stage_steps}: {}", n + 2, i.text());
            self.send(BuildProgress::StepStarted {
                step: self.step,
                instruction: header,
            })
            .await;
            self.instruction(&mut st, i).await?;
            self.send(BuildProgress::StepCompleted { step: self.step })
                .await;
        }

        st.named = named;
        st.last_commit = last;
        if last && !self.opts.unset_env.is_empty() {
            st.edit(ConfigEdit::UnsetEnv(self.opts.unset_env.clone()));
        }
        if last && !self.opts.labels.is_empty() {
            let mut labels: Vec<_> = self.opts.labels.iter().collect();
            labels.sort();
            let mut labels = labels
                .into_iter()
                .map(|(k, v)| (k.clone(), json!(v)))
                .collect();
            self.keep_identity(&mut labels);
            st.edit(ConfigEdit::Merge("Labels".into(), labels));
        }
        // (`--unsetlabel` wins over `--label`, as buildah's)
        if last && !self.opts.unset_labels.is_empty() {
            st.edit(ConfigEdit::Remove(
                "Labels".into(),
                self.opts.unset_labels.clone(),
            ));
        }
        if let Some(dir) = st.squash_dir.clone() {
            // One layer of all the changes on the base of the stage, with
            // the root the stage has now.
            let tocs = match &st.image {
                Some(id) => {
                    let rec = self.svc.image_service.get(id).await?;
                    self.svc.image_service.layer_tocs(&rec).await?
                }
                None => Vec::new(),
            };
            let refs: Vec<&Toc> = tocs.iter().collect();
            let tree = MergedTree::build(&refs).map_err(BuildError::Parse)?;
            st.image = st.base_image.clone();
            st.layer_added.clear();
            st.committed = 0;
            self.commit(
                &mut st,
                "velarx build --squash",
                Some(Changes::Dir(dir)),
                files_onto(&tree),
                None,
            )
            .await?;
        } else if !st.pending().is_empty()
            || st.image.is_none()
            || st.author.is_some()
            // The built image is a new one, as podman's (never the base,
            // which a removal of the built name would untag only).
            || (last && st.image == st.base_image)
        {
            let key = self.cache_key(&st, "velarx build", json!("config"))?;
            if !self.use_cache(&mut st, &key).await? {
                // (a stage from scratch with nothing in it: an empty layer)
                let empty = if st.image.is_none() {
                    Some(self.new_dir("empty")?)
                } else {
                    None
                };
                self.commit(
                    &mut st,
                    "velarx build",
                    empty.map(Changes::Dir),
                    dirtar::Options::default(),
                    Some(&key),
                )
                .await?;
            }
        }
        if last && self.opts.squash_all {
            self.squash_all(&mut st).await?;
        }
        st.base.args = st.args;
        self.stage_bases[index] = st.base;
        let id = st
            .image
            .ok_or_else(|| BuildError::Parse(format!("the stage {index} has no content")))?;
        if self.opts.flags.save_stages {
            self.cached.insert(id.clone());
        }
        Ok(id)
    }

    pub(super) async fn instruction(&mut self, st: &mut StageState, i: &Instr) -> BuildResult<()> {
        if self.cancel.asked() {
            return Err(BuildError::Cancelled);
        }
        match i.keyword.as_str() {
            "RUN" => Box::pin(self.run_step(st, i)).await,
            "COPY" | "ADD" => self.copy_step(st, i).await,
            _ => self.metadata(st, i).await,
        }
    }

    /// The time of the image and its history (`--timestamp`,
    /// `--source-date-epoch`); none: the time of each commit.
    pub(super) fn created(&self) -> Option<String> {
        self.opts
            .flags
            .timestamp
            .or(self.opts.flags.source_date_epoch)
            .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
            .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
    }

    /// The times of the files of the new layers.
    pub(super) fn mtime(&self) -> dirtar::Mtime {
        match (self.opts.flags.timestamp, self.opts.flags.source_date_epoch) {
            (Some(t), _) => dirtar::Mtime::Fixed(t),
            (None, Some(e)) if self.opts.flags.rewrite_timestamp => dirtar::Mtime::Clamp(e),
            _ => dirtar::Mtime::Keep,
        }
    }

    pub(super) fn new_dir(&mut self, what: &str) -> BuildResult<PathBuf> {
        self.seq += 1;
        let dir = self.work.path().join(format!("{what}-{}", self.seq));
        std::fs::create_dir(&dir)?;
        Ok(dir)
    }

    pub(super) async fn metadata(&mut self, st: &mut StageState, i: &Instr) -> BuildResult<()> {
        let esc = self.file.escape;
        let words = |st: &StageState| -> BuildResult<Vec<String>> {
            match &i.json {
                Some(v) => Ok(v.clone()),
                None => parse::split_words(&i.args, esc, &|n| st.lookup(n))
                    .map_err(|e| step_error(i, e)),
            }
        };
        let expand = |st: &StageState| {
            parse::expand(&i.args, esc, &|n| st.lookup(n)).map_err(|e| step_error(i, e))
        };
        match i.keyword.as_str() {
            "ENV" => {
                let w = words(st)?;
                let first = w
                    .first()
                    .ok_or_else(|| step_error(i, "ENV requires arguments"))?;
                let mut vars = Vec::new();
                if !first.contains('=') {
                    // ENV KEY value with spaces
                    let rest = i.args.trim_start()[i
                        .args
                        .trim_start()
                        .find(char::is_whitespace)
                        .unwrap_or(i.args.trim_start().len())..]
                        .trim_start();
                    let value = parse::expand(rest, esc, &|n| st.lookup(n))
                        .map_err(|e| step_error(i, e))?;
                    vars.push((first.clone(), value));
                } else {
                    for kv in &w {
                        match kv.split_once('=') {
                            Some((k, v)) if !k.is_empty() => {
                                vars.push((k.to_string(), v.to_string()))
                            }
                            _ => return Err(step_error(i, format!("invalid ENV `{kv}`"))),
                        }
                    }
                }
                for (k, v) in &vars {
                    set_kv(&mut st.env, k, v.clone());
                }
                st.edit(ConfigEdit::Env(vars));
            }
            "ARG" => {
                for (name, value) in self.declare_args(i, &|n| st.lookup(n), &self.global_args)? {
                    set_kv(&mut st.args, &name, value);
                }
            }
            "WORKDIR" => {
                let v = expand(st)?;
                if v.is_empty() {
                    return Err(step_error(i, "WORKDIR requires an argument"));
                }
                let joined = if v.starts_with('/') {
                    v
                } else {
                    format!("{}/{v}", st.workdir)
                };
                st.workdir = velarx_wire::cp::clean_path(&joined);
                let w = st.workdir.clone();
                st.edit(ConfigEdit::Set("WorkingDir".into(), json!(w)));
                // (made owned by the USER of now, as buildah's: root when
                // the image does not know it)
                let owner = match st.user.as_str() {
                    "" => None,
                    user => self.chown_of(st, user).await.ok(),
                };
                self.make_dirs(st, i, &[w], owner).await?;
            }
            "USER" => {
                let v = expand(st)?;
                if v.is_empty() {
                    return Err(step_error(i, "USER requires an argument"));
                }
                st.user = v.clone();
                st.edit(ConfigEdit::Set("User".into(), json!(v)));
            }
            "STOPSIGNAL" => {
                let v = expand(st)?;
                if v.is_empty() {
                    return Err(step_error(i, "STOPSIGNAL requires an argument"));
                }
                if crate::services::lifecycle::parse_signal(&v).is_none() {
                    return Err(step_error(i, format!("invalid signal `{v}`")));
                }
                st.edit(ConfigEdit::Set("StopSignal".into(), json!(v)));
            }
            "SHELL" => {
                let shell = i
                    .json
                    .clone()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| step_error(i, "SHELL requires a JSON array"))?;
                st.shell = shell.clone();
                st.edit(ConfigEdit::Set("Shell".into(), json!(shell)));
            }
            "CMD" => {
                st.cmd_set = true;
                let argv = st.argv(i);
                st.edit(ConfigEdit::Set("Cmd".into(), json!(argv)));
            }
            "ENTRYPOINT" => {
                let argv = st.argv(i);
                st.edit(ConfigEdit::Set("Entrypoint".into(), json!(argv)));
                // ENTRYPOINT resets the CMD of the base image.
                if !st.cmd_set {
                    st.edit(ConfigEdit::Unset("Cmd".into()));
                }
            }
            "LABEL" => {
                let mut labels = Map::new();
                for w in words(st)? {
                    match w.split_once('=') {
                        Some((k, v)) if !k.is_empty() => {
                            labels.insert(k.to_string(), json!(v));
                        }
                        _ => return Err(step_error(i, format!("invalid LABEL `{w}`"))),
                    }
                }
                self.keep_identity(&mut labels);
                st.edit(ConfigEdit::Merge("Labels".into(), labels));
            }
            "EXPOSE" => {
                let mut ports = Map::new();
                for w in words(st)? {
                    let (port, proto) = w.split_once('/').unwrap_or((&w, "tcp"));
                    let valid = port.split('-').all(|p| p.parse::<u16>().is_ok())
                        && matches!(proto.to_ascii_lowercase().as_str(), "tcp" | "udp" | "sctp");
                    if !valid {
                        return Err(step_error(i, format!("invalid port `{w}`")));
                    }
                    ports.insert(format!("{port}/{}", proto.to_ascii_lowercase()), json!({}));
                }
                st.edit(ConfigEdit::Merge("ExposedPorts".into(), ports));
            }
            "VOLUME" => {
                let vols: Map<String, Value> = words(st)?
                    .into_iter()
                    .filter(|v| !v.is_empty())
                    .map(|v| (v, json!({})))
                    .collect();
                if vols.is_empty() {
                    return Err(step_error(i, "VOLUME requires an argument"));
                }
                let paths: Vec<String> = vols.keys().cloned().collect();
                st.edit(ConfigEdit::Merge("Volumes".into(), vols));
                self.make_dirs(st, i, &paths, None).await?;
            }
            "MAINTAINER" => st.author = Some(i.args.clone()),
            "HEALTHCHECK" => {
                let hc = self.healthcheck(i)?;
                st.edit(ConfigEdit::Set("Healthcheck".into(), hc));
            }
            "ONBUILD" => {
                st.onbuild.push(json!(i.args));
                let list = st.onbuild.clone();
                st.edit(ConfigEdit::Set("OnBuild".into(), Value::Array(list)));
            }
            other => {
                self.say(format!("WARNING: {other} is not supported, ignored\n"))
                    .await;
            }
        }
        Ok(())
    }

    /// The directories VOLUME or WORKDIR names that the image lacks are
    /// made in a layer, mode 0755 and owned by `owner` (else root), with the
    /// attributes the image has for their parents: a RUN step finds them,
    /// whether it mounts the volumes or not.
    async fn make_dirs(
        &mut self,
        st: &mut StageState,
        i: &Instr,
        paths: &[String],
        owner: Option<(u32, u32)>,
    ) -> BuildResult<()> {
        let tocs = match &st.image {
            Some(id) => {
                let rec = self.svc.image_service.get(id).await?;
                self.svc.image_service.layer_tocs(&rec).await?
            }
            None => Vec::new(),
        };
        let refs: Vec<&Toc> = tocs.iter().collect();
        let tree = MergedTree::build(&refs).map_err(BuildError::Parse)?;
        let mut missing: Vec<String> = Vec::new();
        for p in paths {
            let abs = if p.starts_with('/') {
                p.clone()
            } else {
                format!("{}/{p}", st.workdir)
            };
            let (resolved, node) = resolve_in_tree(&tree, &velarx_wire::cp::clean_path(&abs))
                .map_err(|e| step_error(i, e))?;
            if node.is_none() && !missing.contains(&resolved) {
                missing.push(resolved);
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let source = self.new_dir("volume")?;
        let upper = self.new_dir("upper")?;
        let result = async {
            let mut job = CopyJob::new(Source::Context);
            job.chown = owner;
            job.chmod = Some(0o755);
            for (n, dir) in missing.iter().enumerate() {
                std::fs::create_dir(source.join(n.to_string()))?;
                job.items.push(Item {
                    src: n.to_string(),
                    dst: dir.clone(),
                    dest_dir: false,
                    ..Default::default()
                });
            }
            job.parents = Self::parents(&tree, &missing);
            let mut space = self.svc.scratch.reservation();
            job.limits = self.svc.job_limits(&mut space)?;
            self.svc
                .runner
                .run(job, &upper, JobSource::Dir(source.clone()), &self.cancel)
                .await
                .map_err(|e| self.failed(i, e))?;
            self.commit_copy(st, i, &upper, None, &tree).await?;
            match st.squash_dir.clone() {
                Some(sq) => self.merge_squash(&upper, &sq, &dirtar::Options::default()),
                None => Ok(()),
            }
        }
        .await;
        remove_dir(&source);
        remove_dir(&upper);
        result
    }

    fn healthcheck(&self, i: &Instr) -> BuildResult<Value> {
        i.check_flags(&[
            "interval",
            "timeout",
            "start-period",
            "start-interval",
            "retries",
        ])
        .map_err(BuildError::Parse)?;
        if i.args.trim().eq_ignore_ascii_case("NONE") {
            return Ok(json!({"Test": ["NONE"]}));
        }
        let rest = i.args.trim_start();
        let Some(cmd) = rest
            .get(..3)
            .filter(|k| k.eq_ignore_ascii_case("CMD"))
            .map(|_| rest[3..].trim_start())
        else {
            return Err(step_error(i, "HEALTHCHECK requires NONE or CMD"));
        };
        let test = match parse::json_array(cmd) {
            Some(mut v) => {
                v.insert(0, "CMD".into());
                v
            }
            None => vec!["CMD-SHELL".into(), cmd.to_string()],
        };
        let mut hc = Map::new();
        hc.insert("Test".into(), json!(test));
        for (flag, key) in [
            ("interval", "Interval"),
            ("timeout", "Timeout"),
            ("start-period", "StartPeriod"),
            ("start-interval", "StartInterval"),
        ] {
            if let Some(v) = i.flag(flag) {
                let ns = health_duration_ns(v)
                    .ok_or_else(|| step_error(i, format!("invalid --{flag} `{v}`")))?;
                hc.insert(key.into(), json!(ns));
            }
        }
        if let Some(r) = i.flag("retries") {
            let n: u32 = r
                .parse()
                .map_err(|_| step_error(i, format!("invalid --retries `{r}`")))?;
            hc.insert("Retries".into(), json!(n));
        }
        Ok(Value::Object(hc))
    }

    /// Start a container, show its output, wait for it to end.
    pub(super) async fn run_container(&self, id: &str) -> BuildResult<i32> {
        /// What the thread reading the standard input of the client tells.
        type Chunks = tokio::sync::mpsc::Receiver<Vec<u8>>;
        /// The standard input of the client, read in a thread of its own
        /// that waits for it to be readable (the descriptor is the client's,
        /// shared with its other processes: it is never made non-blocking)
        /// and stops when the step is over: the second is its owner.
        fn read_input(
            fd: Arc<std::os::fd::OwnedFd>,
        ) -> std::io::Result<(Chunks, std::os::fd::OwnedFd)> {
            use rustix::event::{poll, PollFd, PollFlags};
            let (stop_read, stop_write) =
                rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            std::thread::Builder::new()
                .name("build-stdin".into())
                .spawn(move || loop {
                    let mut fds = [
                        PollFd::new(&*fd, PollFlags::IN),
                        PollFd::new(&stop_read, PollFlags::IN),
                    ];
                    match poll(&mut fds, None) {
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(_) => return,
                        Ok(_) => {}
                    }
                    if !fds[1].revents().is_empty() {
                        return;
                    }
                    let mut buf = vec![0u8; 8192];
                    match rustix::io::read(&*fd, &mut buf) {
                        Ok(n) if n > 0 => {
                            buf.truncate(n);
                            if tx.blocking_send(buf).is_err() {
                                return;
                            }
                        }
                        Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => {}
                        _ => return,
                    }
                })?;
            Ok((rx, stop_write))
        }

        use crate::services::AttachEvent;
        let cs = &self.svc.container_service;
        let dir = cs.start_with(id, true).await?;
        let mut stream = cs
            .attach_stream(
                &dir,
                &velarx_wire::monitor::proto::Attach {
                    start: true,
                    stdin: self.opts.stdin.is_some(),
                    ..Default::default()
                },
            )
            .await?;
        // the standard input of the client, read while the step runs
        let (mut input_rx, _input_stop) = match &self.opts.stdin {
            Some(fd) => {
                let (rx, stop) = read_input(fd.clone())?;
                (Some(rx), Some(stop))
            }
            None => (None, None),
        };
        let mut pipe = stream.input();
        let mut cancel = self.cancel.clone();
        let mut killed = false;
        let code = loop {
            if pipe.take_end() {
                let _ = stream.eof().await;
            }
            let event = tokio::select! {
                e = stream.next() => e,
                r = pipe.flush(), if !pipe.is_empty() => {
                    // the step takes no more input
                    if r.is_err() {
                        input_rx = None;
                    }
                    continue;
                }
                chunk = async {
                    match input_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                }, if pipe.is_empty() => {
                    match chunk {
                        Some(data) => pipe.queue(&data),
                        None => {
                            input_rx = None;
                            pipe.end();
                        }
                    }
                    continue;
                }
                () = cancel.wait(), if !killed => {
                    killed = true;
                    if let Err(e) = cs.kill(id, "SIGKILL").await {
                        warn!("Cannot kill the build container {id}: {e}");
                    }
                    continue;
                }
            };
            match event {
                Ok(Some(AttachEvent::Stdout(d))) => self.run_output(false, &d).await,
                Ok(Some(AttachEvent::Stderr(d))) => self.run_output(true, &d).await,
                Ok(Some(AttachEvent::Exit(code))) => break code,
                Ok(None) | Err(_) => break cs.wait(id).await?,
            }
        };
        // The container is stopped (its root file system unmounted) before
        // its upper directory is read.
        let _ = cs.wait(id).await?;
        if killed {
            return Err(BuildError::Cancelled);
        }
        Ok(code)
    }

    /// The owner of `--chown`: numbers, or names of the current image.
    pub(super) async fn chown_of(&self, st: &StageState, spec: &str) -> BuildResult<(u32, u32)> {
        let image = st.image.clone();
        let tocs = match &image {
            Some(id) => {
                let rec = self.svc.image_service.get(id).await?;
                self.svc.image_service.layer_tocs(&rec).await?
            }
            None => Vec::new(),
        };
        let store = self.svc.image_service.clone();
        let spec = spec.to_string();
        tokio::task::spawn_blocking(move || {
            with_image_view(&tocs, &store, |_, view| {
                velarx_wire::cp::user_of(&spec, |p| view.read_file(p, velarx_wire::cp::MAX_ID_FILE))
            })
        })
        .await
        .map_err(std::io::Error::other)?
        .map_err(|e| BuildError::StepFailed(format!("--chown: {e}")))
    }

    pub(super) async fn cleanup(&mut self, keep: Option<&str>) {
        for id in std::mem::take(&mut self.intermediates) {
            if Some(id.as_str()) == keep || self.cached.contains(&id) {
                continue;
            }
            if let Err(e) = self.svc.image_service.remove(&id, true).await {
                warn!("Cannot remove the intermediate image {id}: {e}");
            }
        }
        drop(self.hold.take());
        info!("Build in {} done", self.work.path().display());
    }
}

#[cfg(test)]
mod tests {
    /// The duration flags of HEALTHCHECK: Go's durations, `0`, and an empty
    /// value that leaves the field unset (0), as buildah reads it.
    #[test]
    fn a_healthcheck_duration_is_a_go_duration_and_empty_is_unset() {
        assert_eq!(super::health_duration_ns("1m30s"), Some(90_000_000_000));
        assert_eq!(super::health_duration_ns("0"), Some(0));
        assert_eq!(super::health_duration_ns(""), Some(0));
        for bad in ["30", "1d", "-1s", "s"] {
            assert_eq!(super::health_duration_ns(bad), None, "{bad}");
        }
    }
}
