// SPDX-License-Identifier: Apache-2.0
//! The images a stage starts from or copies from: the source policy that
//! judges a reference, the credentials, and the pull of what is missing.

use super::*;

impl<'a> Build<'a> {
    /// `--source-policy-file`: the image `reference` that the build is
    /// about to pull or use from the store (`what`: a base, the image of a
    /// `COPY --from` or of a `RUN --mount from`, directly or through a
    /// named context), as the policy has it.  A short name is decided,
    /// and then pulled, by the one name it stands for.
    pub(super) async fn judged(&self, reference: &str, what: &str) -> BuildResult<String> {
        judge(self.policy.as_deref(), &*self.svc.backend, reference, what).await
    }

    /// The credentials the build has for the registry of `reference`.
    async fn access_of(
        &self,
        reference: &str,
    ) -> BuildResult<velarx_registry::auth::RegistryAccess> {
        access_for(
            &*self.svc.backend,
            &self.opts.access,
            self.opts.credentials.as_ref(),
            reference,
            false,
        )
        .await
    }

    /// The id of the image `reference` (pulled if the store has not the one
    /// asked), pinned by the hold of the build: a prune leaves it alone as
    /// long as the build runs.
    pub(super) async fn ensure_image(
        &self,
        reference: &str,
        platform: Option<&str>,
    ) -> BuildResult<String> {
        let id = self.pull_missing(reference, platform).await?;
        let Some(hold) = &self.hold_name else {
            return Ok(id);
        };
        match self.svc.backend.pin(hold, id.clone()).await? {
            Some(id) => Ok(id),
            None => Err(ImageError::NotFound(format!(
                "the image {reference} ({id:.12}) was removed before the build could hold it: \
                 run the build again"
            ))
            .into()),
        }
    }

    async fn pull_missing(&self, reference: &str, platform: Option<&str>) -> BuildResult<String> {
        let reference = velarx_types::transport::ImageLocation::local(reference, "FROM")
            .map_err(|e| BuildError::Parse(e.to_string()))?;
        let reference = reference.as_str();
        let wanted = platform
            .map(velarx_registry::target::Platform::parse)
            .transpose()
            .map_err(BuildError::Parse)?;
        let options = |access| PullOptions {
            tls_verify: self.opts.tls_verify,
            platform: platform.map(str::to_string),
            access,
            sources: None,
            hold: None,
        };
        let mut access = None;
        if self.opts.pull != PullPolicy::Always {
            match self.svc.backend.image(reference).await {
                // An image for another platform is not the one asked: pulled
                // again.
                Ok(image) if platform_matches(&image, wanted.as_ref()) => {
                    if self.opts.pull != PullPolicy::Newer {
                        return Ok(image.id);
                    }
                    let a = self.access_of(reference).await?;
                    let remote = self
                        .svc
                        .backend
                        .remote_digest(reference, &options(a.clone()))
                        .await;
                    // (not reachable: the image of the store)
                    if !remote.is_ok_and(|d| d != image.manifest_digest) {
                        return Ok(image.id);
                    }
                    access = Some(a);
                }
                Ok(_) if self.opts.pull == PullPolicy::Never => {
                    return Err(BuildError::Parse(format!(
                        "{reference} is not for the platform {} in the store and the pull policy is never",
                        platform.unwrap_or_default()
                    )))
                }
                Ok(_) => {}
                Err(_) if self.opts.pull == PullPolicy::Never => {
                    return Err(BuildError::Parse(format!(
                        "creating build container: {reference}: image not known"
                    )))
                }
                Err(_) => {}
            }
        }
        self.send(BuildProgress::Report {
            output: format!("Pulling {reference}\n"),
        })
        .await;
        let access = match access {
            Some(a) => a,
            None => self.access_of(reference).await?,
        };
        let opts = options(access);
        // `--retry` (podman sends 3 by default)
        let pulled = self
            .cancel
            .unless(super::super::retried(
                &self.opts.flags.retry,
                || async {
                    let (tx, forwarded) = self.blobs();
                    // (a pull that is dropped leaves nothing: its files are in
                    // the staging area until it is done, and its hold goes
                    // with it)
                    let r = self.svc.backend.pull(reference, &opts, tx).await;
                    // what the pull reported comes before what the build says
                    // next
                    let _ = forwarded.await;
                    r
                },
                |e, a| async move {
                    self.send(BuildProgress::Report {
                        output: redact::urls(&format!("{}\n", a.note(&e))),
                    })
                    .await;
                },
            ))
            .await;
        match pulled {
            Some(Ok(id)) => Ok(id),
            Some(Err(e)) => Err(e.into()),
            None => Err(BuildError::Cancelled),
        }
    }

    /// The tar stream of the sources in the image `image`, for the worker.
    /// The error of the archive after its item list is told by the third
    /// value, which the caller asks once the worker is done: the stream
    /// alone ends as a clean one.
    pub(super) async fn image_sources(
        &self,
        image: &str,
        sources: &[String],
        dest: ImageDest<'_>,
        i: &Instr,
    ) -> BuildResult<(CopyJob, JobSource, ArchiveEnd)> {
        let ImageDest {
            dst,
            dest_dir,
            chown,
            chmod,
            parents,
            excludes,
        } = dest;
        let files = self.svc.backend.image_files(Some(image)).await?;
        let patterns: Vec<String> = sources.to_vec();
        let pivots: Vec<usize> = patterns.iter().map(|p| pivot(p)).collect();
        // Check the sources first: a missing one is an error of the step.
        let (tx_items, rx_items) = std::sync::mpsc::channel::<std::io::Result<Vec<Item>>>();
        let (reader, writer) = std::io::pipe()?;
        let dst = dst.to_string();
        std::thread::Builder::new()
            .name("build-from".into())
            .spawn(move || {
                let r = (|| {
                    let tree = files.tree();
                    // The globs, matched in the image.
                    let mut sources = Vec::new();
                    let mut source_pivots = Vec::new();
                    for (p, pivot) in patterns.iter().zip(&pivots) {
                        if !parse::has_glob(p) {
                            sources.push(velarx_wire::cp::clean_path(p));
                            source_pivots.push(*pivot);
                            continue;
                        }
                        let found = glob_in_tree(tree, p).map_err(std::io::Error::other)?;
                        if found.is_empty() {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::NotFound,
                                format!("`{p}`: no such file or directory"),
                            ));
                        }
                        source_pivots.extend(std::iter::repeat_n(*pivot, found.len()));
                        sources.extend(found);
                    }
                    let several = sources.len() > 1;
                    let mut items = Vec::new();
                    for (s, pivot) in sources.iter().zip(&source_pivots) {
                        let is_dir = files
                            .is_dir(s)
                            .map_err(|e| std::io::Error::new(e.kind(), format!("`{s}`: {e}")))?;
                        let base = s
                            .trim_end_matches('/')
                            .rsplit('/')
                            .next()
                            .unwrap_or_default();
                        let kept: Vec<&str> = s
                            .split('/')
                            .filter(|c| !c.is_empty())
                            .skip(*pivot)
                            .collect();
                        let target = if parents && !kept.is_empty() {
                            velarx_wire::cp::clean_path(&format!("{dst}/{}", kept.join("/")))
                        } else if is_dir || !(dest_dir || several) {
                            dst.clone()
                        } else {
                            velarx_wire::cp::clean_path(&format!("{dst}/{base}"))
                        };
                        items.push(Item {
                            src: s.clone(),
                            dst: target,
                            dest_dir: false,
                            origin: s.trim_start_matches('/').to_string(),
                            ..Default::default()
                        });
                    }
                    let _ = tx_items.send(Ok(items));
                    files.archive(&sources, &mut std::io::BufWriter::new(writer))
                })();
                if let Err(e) = r {
                    let _ = tx_items.send(Err(e));
                }
            })?;
        let items = rx_items
            .recv()
            .map_err(|_| step_error(i, "the sources could not be read"))?
            .map_err(|e| step_error(i, e))?;
        let job = CopyJob {
            items,
            chown,
            chmod,
            ignore: excludes.to_vec(),
            limits: self.svc.limits,
            ..CopyJob::new(Source::Tar)
        };
        Ok((
            job,
            JobSource::Stream(OwnedFd::from(reader)),
            ArchiveEnd(rx_items),
        ))
    }
}

/// `--source-policy-file`, read.
pub(super) fn source_policy(opts: &BuildOptions) -> BuildResult<Option<Arc<policy::SourcePolicy>>> {
    Ok(opts
        .flags
        .source_policy
        .as_deref()
        .map(policy::SourcePolicy::parse)
        .transpose()
        .map_err(BuildError::Parse)?
        .map(Arc::new))
}

/// The image `reference` as the source `policy` has it, an error if it is
/// denied; `what` says what the build takes it for.  A short name is
/// decided, and then pulled, by the one name it stands for.
pub(super) async fn judge(
    policy: Option<&policy::SourcePolicy>,
    backend: &dyn BuildBackend,
    reference: &str,
    what: &str,
) -> BuildResult<String> {
    let Some(policy) = policy else {
        return Ok(reference.to_string());
    };
    decide(policy, backend.qualify(reference).await?, what)
}

/// What the source `policy` makes of the fully qualified `name`.
fn decide(policy: &policy::SourcePolicy, name: String, what: &str) -> BuildResult<String> {
    match policy.decide(&name) {
        policy::Decision::Keep => Ok(name),
        policy::Decision::Convert(to) => Ok(to),
        policy::Decision::Deny(rule) => Err(BuildError::Parse(format!(
            "{what} {name} is denied by the source policy: {rule}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The policy judges a reference as one function for every place the
    /// build reads an image, the platform lists of the bases included.
    #[test]
    fn a_policy_denies_or_converts_a_reference_before_it_is_read() {
        let policy = policy::SourcePolicy::parse(
            r#"{"rules": [
              {"action": "DENY", "selector": {"identifier": "docker-image://r.io/denied:1"}},
              {"action": "CONVERT", "selector": {"identifier": "docker-image://r.io/old:1"},
               "updates": {"identifier": "docker-image://r.io/new:1"}}
            ]}"#,
        )
        .unwrap();
        let judged = |r: &str| decide(&policy, r.to_string(), "the base image");
        let denied = judged("r.io/denied:1").unwrap_err().to_string();
        assert!(
            denied.contains(
                "the base image r.io/denied:1 is denied by the source policy: matched rule 0"
            ),
            "{denied}"
        );
        assert_eq!(judged("r.io/old:1").unwrap(), "r.io/new:1");
        assert_eq!(judged("r.io/other:1").unwrap(), "r.io/other:1");
    }
}
