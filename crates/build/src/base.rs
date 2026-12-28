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
    /// asked), pinned by the hold of the build as it is found or pulled: a
    /// removal but a forced one leaves it alone as long as the build runs.
    pub(super) async fn ensure_image(
        &self,
        reference: &str,
        platform: Option<&str>,
    ) -> BuildResult<String> {
        self.pull_missing(reference, platform).await
    }

    /// The image of the store `image` pinned by the hold: none if it was
    /// removed since it was looked at (it is pulled).
    async fn pinned(&self, image: &ImageMeta) -> BuildResult<Option<String>> {
        Ok(self.svc.backend.pin(&self.hold_name, &image.id).await?)
    }

    async fn pull_missing(&self, reference: &str, platform: Option<&str>) -> BuildResult<String> {
        let reference = velarx_types::transport::ImageLocation::local(reference, "FROM")
            .map_err(|e| BuildError::Parse(e.to_string()))?;
        let reference = reference.as_str();
        let wanted = platform
            .map(velarx_registry::platform::Platform::parse)
            .transpose()
            .map_err(BuildError::Parse)?;
        let options = |access| PullOptions {
            tls_verify: self.opts.tls_verify,
            platform: platform.map(str::to_string),
            access,
            retry: self.opts.flags.retry,
            hold: Some(self.hold_name.clone()),
        };
        let mut access = None;
        if self.opts.pull != PullPolicy::Always {
            match self.svc.backend.image(reference).await {
                // An image for another platform is not the one asked: pulled
                // again.
                Ok(image) if platform_matches(&image, wanted.as_ref()) => {
                    if self.opts.pull != PullPolicy::Newer {
                        if let Some(id) = self.pinned(&image).await? {
                            return Ok(id);
                        }
                    }
                    let a = self.access_of(reference).await?;
                    let remote = self
                        .svc
                        .backend
                        .remote_digest(reference, &options(a.clone()))
                        .await;
                    // (not reachable: the image of the store)
                    if !remote.is_ok_and(|d| d != image.manifest_digest) {
                        if let Some(id) = self.pinned(&image).await? {
                            return Ok(id);
                        }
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
        let (tx, forwarded) = self.blobs();
        // (a pull that is dropped leaves nothing: its files are in the
        // staging area until it is done, and its hold goes with it; the
        // engine tries it again as `--retry` says)
        let pulled = self
            .cancel
            .unless(self.svc.backend.pull(reference, &opts, tx))
            .await;
        // what the pull reported comes before what the build says next
        let _ = forwarded.await;
        match pulled {
            Some(Ok(id)) => Ok(id),
            Some(Err(e)) => Err(e.into()),
            None => Err(BuildError::Cancelled),
        }
    }

    /// The job that copies the sources in the image `image`, for the
    /// worker, which alone reads them, and the files of the image: the job's
    /// source is their root, and they are kept until it is done.
    pub(super) async fn image_sources(
        &self,
        image: &str,
        sources: &[String],
        dest: ImageDest<'_>,
    ) -> BuildResult<(CopyJob, Box<dyn ImageFiles>)> {
        let ImageDest {
            dst,
            dest_dir,
            chown,
            chmod,
            parents,
            excludes,
            literal,
        } = dest;
        let files = self.svc.backend.image_files(Some(image)).await?;
        let items = sources
            .iter()
            .map(|s| Item {
                src: velarx_wire::cp::clean_path(s),
                dst: dst.to_string(),
                dest_dir,
                pivot: parents.then(|| pivot(s)),
                literal,
            })
            .collect();
        let job = CopyJob {
            items,
            chown,
            chmod,
            exclude: excludes.to_vec(),
            limits: self.svc.limits,
            ..CopyJob::new(Source::Image)
        };
        Ok((job, files))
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
