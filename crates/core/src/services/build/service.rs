// SPDX-License-Identifier: Apache-2.0
//! The build service: the engine's entry point to builds, the contexts it
//! makes and the containers and cache images it prunes.

use super::*;

/// Builds images.
pub struct BuildService {
    pub(super) image_service: Arc<ImageService>,
    pub(super) container_service: Arc<ContainerService>,
    pub(super) work_dir: PathBuf,
    pub(super) runner: Runner,
    pub(super) limits: copy::Limits,
    pub(super) builds: tokio::sync::Semaphore,
    /// The builds that run or wait, and the most there may be.
    pub(super) pending: Arc<std::sync::atomic::AtomicUsize>,
    pub(super) max_pending: usize,
    /// The entitlements the configuration enables.
    pub(super) entitlements: Vec<velarx_base::entitlement::Entitlement>,
    pub(super) scratch: Scratch,
    /// The downloads of ADD.
    pub(super) fetcher: velarx_content::pull::net::origin::OriginUrls,
    /// The directories of RUN --mount=type=cache, which stay between
    /// builds: next to `work_dir`.
    pub(super) cache_dir: PathBuf,
    /// The containers of the RUN steps that run (their ids are chosen
    /// before they are made): [`BuildService::prune_containers`] leaves
    /// them.
    pub(super) steps: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Asks every build to stop: the engine ends ([`BuildService::stop_all`]).
    pub(super) stopping: tokio::sync::watch::Sender<bool>,
    /// The builds that run (or wait for their turn).
    pub(super) running: tokio::sync::watch::Sender<usize>,
}

/// One of the builds [`BuildService::stop_all`] waits for.
struct Running<'a>(&'a tokio::sync::watch::Sender<usize>);

impl<'a> Running<'a> {
    pub(super) fn new(count: &'a tokio::sync::watch::Sender<usize>) -> Self {
        count.send_modify(|n| *n += 1);
        Self(count)
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

impl BuildService {
    /// `work_dir`: where the contexts and the layers of the steps are
    /// written (on the disk of the store, not a tmpfs); `worker`: the binary
    /// that runs the copies confined (this one again in the daemon), none
    /// runs them in this process.
    ///
    /// Each process has a directory of its own below `work_dir` (the API
    /// server and the engines of systemd units share the store); what the
    /// processes that are gone left there is removed: contexts can hold
    /// secrets and set-id files.
    pub fn new(
        image_service: Arc<ImageService>,
        container_service: Arc<ContainerService>,
        work_dir: PathBuf,
        worker: Option<PathBuf>,
        settings: BuildSettings,
    ) -> std::io::Result<Self> {
        private_dir(&work_dir)?;
        let mine = std::process::id();
        for e in std::fs::read_dir(&work_dir)? {
            let e = e?;
            let owner = e
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix('p'))
                .and_then(|p| p.parse::<i32>().ok());
            // A directory of a live process is in use; anything else is a
            // leftover.
            if owner.is_some_and(|p| p as u32 != mine && process_alive(p)) {
                continue;
            }
            let path = e.path();
            let removed = match std::fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() => velarx_base::tree::remove_dir_all_confined(&path),
                Ok(_) => std::fs::remove_file(&path),
                Err(e) => Err(e),
            };
            // (another process that starts, or the one that ends, removes it
            // at the same time)
            if let Err(e) = removed.or_else(|e| match e.kind() {
                std::io::ErrorKind::NotFound => Ok(()),
                _ => Err(e),
            }) {
                warn!("Cannot remove {}: {e}", path.display());
            }
        }
        let cache_dir = work_dir.with_file_name("build-cache");
        let work_dir = work_dir.join(format!("p{mine}"));
        private_dir(&work_dir)?;
        // (the downloads of the builds are the registry fetcher's)
        let fetcher = image_service
            .url_fetcher()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(Self {
            cache_dir,
            steps: Default::default(),
            image_service,
            container_service,
            work_dir,
            fetcher,
            runner: Runner {
                exe: worker,
                timeout: settings.worker_timeout,
            },
            limits: settings.limits,
            builds: tokio::sync::Semaphore::new(settings.max_concurrent.max(1)),
            pending: Arc::default(),
            max_pending: settings.max_pending.max(settings.max_concurrent).max(1),
            scratch: Scratch::new(settings.max_scratch),
            entitlements: settings.entitlements,
            stopping: tokio::sync::watch::channel(false).0,
            running: tokio::sync::watch::channel(0).0,
        })
    }

    /// Stop every build, as one asked to stop is (its RUN container killed,
    /// its containers and intermediate images removed), and wait up to
    /// `limit` for them to end: how many did not.  The builds that come
    /// later stop at once.
    pub async fn stop_all(&self, limit: std::time::Duration) -> usize {
        self.stopping.send_replace(true);
        let mut running = self.running.subscribe();
        let _ = tokio::time::timeout(limit, running.wait_for(|n| *n == 0)).await;
        let left = *running.borrow();
        left
    }

    /// Whether the build may have `needs` (`entitlement::check`).
    pub(super) fn require(
        &self,
        allow: &entitlement::Allow,
        needs: &[(velarx_base::entitlement::Entitlement, String)],
    ) -> BuildResult<()> {
        entitlement::check(&self.entitlements, allow, needs).map_err(BuildError::Parse)
    }

    /// Room for one more build, taken before its context is read and kept
    /// until it ends; `None` when as many run or wait as the limit says.
    pub fn admit(&self) -> Option<Admission> {
        admit_to(&self.pending, self.max_pending)
    }

    /// The limits of a job that may use what is left of `reservation`'s
    /// scratch space: the space is reserved.
    pub(super) fn job_limits(
        &self,
        reservation: &mut Reservation,
    ) -> std::io::Result<copy::Limits> {
        let room = self.limits.max_bytes.min(self.scratch.available());
        if room == 0 {
            return Err(scratch_full());
        }
        reservation.grow(room)?;
        Ok(copy::Limits {
            max_bytes: room,
            ..self.limits
        })
    }

    /// Extract the context a client sent (a tar, maybe compressed) into the
    /// empty directory `dir`, in a worker.
    pub async fn unpack_context(
        &self,
        archive: std::fs::File,
        ctx: &mut ContextDir,
        dir: &Path,
    ) -> BuildResult<()> {
        let job = CopyJob {
            limits: self.job_limits(&mut ctx.reservation)?,
            ..CopyJob::new(Source::Unpack)
        };
        let r = self
            .runner
            .run(
                job,
                dir,
                JobSource::Stream(OwnedFd::from(archive)),
                &Cancel::default(),
            )
            .await
            .map(drop)
            .map_err(|e| BuildError::Parse(format!("invalid build context: {e}")));
        // The archive is gone (unlinked, closed): what is left is the
        // extracted context.
        ctx.reservation.set(disk_usage(dir)?)?;
        r
    }

    /// Clone the git repository `source` into the empty directory `dir`
    /// (a remote context), in the confined helper; the subdirectory it
    /// names is the context, its components no links.
    pub async fn clone_context(&self, source: &git::GitSource, dir: &Path) -> BuildResult<PathBuf> {
        let exe = self.runner.exe.clone().ok_or_else(|| {
            BuildError::Parse("a git context needs the confined helper of the daemon".into())
        })?;
        let (g, d, limits, timeout) = (
            source.clone(),
            dir.to_path_buf(),
            self.limits,
            self.runner.timeout,
        );
        helper::stoppable(&Cancel::default(), move |stop| {
            git::clone(&exe, &g, &d, &limits, timeout, stop)
        })
        .await
        .map_err(|e| BuildError::StepFailed(e.to_string()))?;
        remote::subdir(dir, &source.subdir)
    }

    /// Remove the directories of RUN --mount=type=cache no step uses: the
    /// bytes they took.
    pub fn prune_cache_mounts(&self) -> std::io::Result<u64> {
        prune_cache_mounts(&self.cache_dir)
    }

    /// Remove the containers of builds that are gone (`system prune
    /// --build`): those of a process that ended (a build killed with its
    /// engine or its command), and this process's own that no step runs.
    pub async fn prune_containers(&self) -> BuildResult<Vec<String>> {
        let me = std::process::id() as i32;
        let mut removed = Vec::new();
        for c in self.container_service.list(true).await? {
            let Ok(cfg) = serde_json::from_str::<crate::container::ContainerConfig>(&c.config)
            else {
                continue;
            };
            let Some(owner) = cfg.labels.get(BUILD_LABEL) else {
                continue;
            };
            let pid = owner.parse::<i32>().unwrap_or(0);
            let used = if pid == me {
                self.step_running(&c.id)
            } else {
                process_alive(pid)
            };
            if used {
                continue;
            }
            match self.container_service.delete(&c.id, true).await {
                Ok(()) => removed.push(c.id),
                Err(e) => warn!("Cannot remove the build container {}: {e}", c.id),
            }
        }
        Ok(removed)
    }

    pub(super) fn steps(&self) -> std::sync::MutexGuard<'_, std::collections::HashSet<String>> {
        self.steps.locked()
    }

    fn step_running(&self, id: &str) -> bool {
        self.steps().contains(id)
    }

    /// A directory for a context a client sends (this user's only).
    pub fn context_dir(&self) -> std::io::Result<ContextDir> {
        let dir = self.work_dir.join("contexts");
        private_dir(&dir)?;
        Ok(ContextDir {
            dir: tempfile::Builder::new()
                .prefix("context-")
                .tempdir_in(&dir)?,
            reservation: self.scratch.reservation(),
        })
    }

    /// Build the image, an image for each platform of `opts.platform`, and
    /// add them to the list `opts.manifest`: the id of the image (of the
    /// first one), or of the list.
    pub async fn build(
        &self,
        ctx: &BuildContext,
        opts: &BuildOptions,
        out: Option<mpsc::Sender<BuildProgress>>,
        cancel: Cancel,
    ) -> BuildResult<String> {
        let _running = Running::new(&self.running);
        let cancel = cancel.or(&Cancel::on(self.stopping.subscribe()));
        if cancel.asked() {
            return Err(BuildError::Cancelled);
        }
        let mut platforms = Vec::new();
        for p in opts
            .platform
            .as_deref()
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            let platform =
                velarx_registry::target::Platform::parse(p).map_err(BuildError::Parse)?;
            if !platforms.contains(&platform) {
                platforms.push(platform);
            }
        }
        if opts.all_platforms {
            platforms = self.platforms_of_bases(ctx, opts).await?;
            let shown: Vec<String> = platforms.iter().map(ToString::to_string).collect();
            tell(
                &out,
                BuildProgress::StepOutput {
                    step: 0,
                    output: format!("Building for {}\n", shown.join(", ")),
                },
            )
            .await;
        }
        let manifest = opts.manifest.as_deref().filter(|m| !m.is_empty());
        if let Some(m) = manifest {
            // A name of an image is not taken from it.
            if self.image_service.manifest_lookup(m).await?.is_none()
                && self.image_service.get(m).await.is_ok()
            {
                return Err(BuildError::Parse(format!(
                    "{m} is an image, not a manifest list"
                )));
            }
        }
        if platforms.len() <= 1 && manifest.is_none() {
            return self.build_one(ctx, opts, out, true, cancel).await;
        }
        let mut built = Vec::new();
        for platform in &platforms {
            let one = BuildOptions {
                platform: Some(platform.to_string()),
                ..opts.clone()
            };
            tell(
                &out,
                BuildProgress::Platform {
                    platform: platform.to_string(),
                },
            )
            .await;
            let id = self
                .build_one(ctx, &one, out.clone(), false, cancel.clone())
                .await?;
            tell(
                &out,
                BuildProgress::StepOutput {
                    step: 0,
                    output: format!("{id}\n"),
                },
            )
            .await;
            built.push((id, Some(platform)));
        }
        if platforms.is_empty() {
            built.push((
                self.build_one(ctx, opts, out.clone(), false, cancel.clone())
                    .await?,
                None,
            ));
        }
        let Some(name) = manifest else {
            let id = built.swap_remove(0).0;
            tell(
                &out,
                BuildProgress::Completed {
                    image_id: id.clone(),
                },
            )
            .await;
            return Ok(id);
        };
        let svc = &self.image_service;
        let list = match svc.manifest_lookup(name).await? {
            Some(list) => list.id,
            None => {
                svc.manifest_create(
                    name,
                    &[],
                    &crate::services::AddOptions::default(),
                    &Default::default(),
                    true,
                    Some(svc.creation_algorithm(opts.digest.as_deref())?.name()),
                )
                .await?
            }
        };
        for (id, platform) in built {
            let add = crate::services::AddOptions {
                instance: crate::services::InstanceOptions {
                    os: platform.map(|p| p.os.clone()),
                    arch: platform.map(|p| p.arch.clone()),
                    variant: platform.and_then(|p| p.variant.clone()),
                    ..Default::default()
                },
                ..Default::default()
            };
            svc.manifest_add(&list, &[format!("containers-storage:{id}")], &add)
                .await?;
        }
        tell(
            &out,
            BuildProgress::StepOutput {
                step: 0,
                output: format!("--> added to the manifest list {name}\n"),
            },
        )
        .await;
        tell(
            &out,
            BuildProgress::Completed {
                image_id: list.clone(),
            },
        )
        .await;
        Ok(list)
    }

    /// The platforms every base image of the Containerfile has, from the
    /// indexes their registries serve (buildah's --all-platforms): an
    /// error if a base is not an index or they have none in common.
    async fn platforms_of_bases(
        &self,
        ctx: &BuildContext,
        opts: &BuildOptions,
    ) -> BuildResult<Vec<velarx_registry::target::Platform>> {
        let file = Containerfile::parse(&ctx.containerfile()?).map_err(BuildError::Parse)?;
        let bases = base_images(&file, &opts.build_args, None, opts.flags.from.as_deref())?;
        if bases.is_empty() {
            return Err(BuildError::Parse(
                "--all-platforms: the build uses no base image but scratch".into(),
            ));
        }
        let policy = source_policy(opts)?;
        let mut common: Option<Vec<String>> = None;
        for base in &bases {
            // FROM a named context: its image.
            let base = match opts.contexts.get(base) {
                Some(NamedContext::Image(image)) => image,
                _ => base,
            };
            let base = &judge(
                policy.as_deref(),
                &self.image_service,
                base,
                "the base image",
            )
            .await?;
            let access = access_for(
                &self.image_service,
                &opts.access,
                opts.credentials.as_ref(),
                base,
                false,
            )
            .await?;
            let index = self
                .image_service
                .remote_manifest(base, opts.tls_verify, &access)
                .await?;
            let Some(instances) = index["manifests"].as_array() else {
                return Err(BuildError::Parse(format!(
                    "--all-platforms: the base image {base} is not a manifest list"
                )));
            };
            let mut these: Vec<String> = instances
                .iter()
                .filter_map(index_platform)
                .map(|p| p.to_string())
                .collect();
            these.sort();
            these.dedup();
            common = Some(match common {
                None => these,
                Some(c) => c.into_iter().filter(|p| these.contains(p)).collect(),
            });
        }
        let common = common.unwrap_or_default();
        if common.is_empty() {
            return Err(BuildError::Parse(
                "--all-platforms: the base images have no platform in common".into(),
            ));
        }
        common
            .iter()
            .map(|p| velarx_registry::target::Platform::parse(p).map_err(BuildError::Parse))
            .collect()
    }

    /// One build; `complete`: its end is the end of the whole (it is told).
    async fn build_one(
        &self,
        ctx: &BuildContext,
        opts: &BuildOptions,
        out: Option<mpsc::Sender<BuildProgress>>,
        complete: bool,
        cancel: Cancel,
    ) -> BuildResult<String> {
        let text = ctx.containerfile()?;
        let file = Containerfile::parse(&text).map_err(BuildError::Parse)?;
        let digest = self
            .image_service
            .creation_algorithm(opts.digest.as_deref())?;
        // (before the first step: a store that cannot take it fails here)
        self.image_service.check_digest_algorithm(digest)?;
        for (i, s) in file.stages.iter().enumerate() {
            if let Some(n) = &s.name {
                if file.stages[..i]
                    .iter()
                    .any(|o| o.name.as_deref().is_some_and(|m| m.eq_ignore_ascii_case(n)))
                {
                    return Err(BuildError::Parse(format!("duplicate stage name `{n}`")));
                }
            }
        }
        let target = match &opts.target {
            None => file.stages.len() - 1,
            Some(t) => stage_before(&file.stages, t, file.stages.len()).ok_or_else(|| {
                BuildError::Parse(format!("the target stage `{t}` does not exist"))
            })?,
        };
        let platform = opts
            .platform
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(velarx_registry::target::Platform::parse)
            .transpose()
            .map_err(BuildError::Parse)?;
        let policy = source_policy(opts)?;
        let opts = &BuildOptions {
            network: build_network(opts.network.as_deref())?.map(|m| m.to_string()),
            ..opts.clone()
        };
        // (a build asked to stop while it waits for its turn never starts)
        let _running = cancel
            .unless(self.builds.acquire())
            .await
            .ok_or(BuildError::Cancelled)?
            .map_err(|e| BuildError::Parse(e.to_string()))?;
        private_dir(&self.work_dir)?;
        let n_steps = file.stages[..=target]
            .iter()
            .map(|s| 1 + s.instrs.len())
            .sum();
        let mut b = Build {
            svc: self,
            ctx,
            opts,
            out,
            cancel,
            ignore: ctx.ignore()?,
            digest,
            global_args: platform_args(platform.as_ref(), &opts.build_args),
            stage_images: vec![None; file.stages.len()],
            stage_bases: vec![BaseOf::default(); file.stages.len()],
            intermediates: Vec::new(),
            cached: Default::default(),
            step: 0,
            work: tempfile::Builder::new()
                .prefix("build-")
                .tempdir_in(&self.work_dir)?,
            seq: 0,
            hold: None,
            hold_name: None,
            squash_space: self.scratch.reservation(),
            platform,
            file,
            run_dir: None,
            target,
            policy,
        };
        let needed = b.plan(target)?;
        let hold = self.image_service.hold_build()?;
        b.hold_name = Some(hold.name().to_string());
        b.hold = Some(hold);
        b.send(BuildProgress::Started {
            total_steps: n_steps,
        })
        .await;
        let result = b.run(target, &needed).await;
        let keep = result.as_ref().ok().cloned();
        b.cleanup(keep.as_deref()).await;
        match result {
            Ok(id) => {
                if complete {
                    b.send(BuildProgress::Completed {
                        image_id: id.clone(),
                    })
                    .await;
                }
                Ok(id)
            }
            Err(e) => {
                b.send(BuildProgress::Error {
                    message: e.to_string(),
                })
                .await;
                Err(e)
            }
        }
    }
}
