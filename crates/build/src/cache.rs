// SPDX-License-Identifier: Apache-2.0
//! The build cache: the key of a step, the cache image a step finds on its
//! parent, and the pull and push of the cache images of a repository.

use super::*;

impl<'a> Build<'a> {
    /// Whether the steps of this stage are recorded in the build cache:
    /// not without `layers`, nor in a stage that is squashed (its steps run
    /// to fill the squashed layer).
    pub(super) fn caching(&self, st: &StageState) -> bool {
        self.opts.layers && st.squash_dir.is_none()
    }

    /// The changes of the labels the commit of a step makes for
    /// `--layer-label`, as buildah: an intermediate image has the layer
    /// labels the stage has no value for, the image the build names has
    /// none of them.  The edits that go before and after those of the step,
    /// and the labels the image then has from `--layer-label`.
    pub(super) async fn layer_label_edits(
        &self,
        st: &StageState,
    ) -> BuildResult<(Vec<ConfigEdit>, Vec<ConfigEdit>, Vec<String>)> {
        let flags = &self.opts.flags.layer_labels;
        if flags.is_empty() {
            return Ok((Vec::new(), Vec::new(), Vec::new()));
        }
        let before: Vec<ConfigEdit> = (!st.layer_added.is_empty())
            .then(|| ConfigEdit::Remove("Labels".into(), st.layer_added.clone()))
            .into_iter()
            .collect();
        if st.named {
            return Ok((before, Vec::new(), Vec::new()));
        }
        // The labels of the stage once the step is committed.
        let mut config = serde_json::Map::new();
        if let Some(id) = &st.image {
            let image: Value = serde_json::from_str(&self.svc.backend.image(id).await?.config)?;
            if let Some(labels) = image["config"].get("Labels") {
                config.insert("Labels".into(), labels.clone());
            }
        }
        for e in before.iter().chain(st.pending()) {
            e.apply(&mut config);
        }
        let mut added = serde_json::Map::new();
        for l in flags {
            if config.get("Labels").and_then(|c| c.get(&l.name)).is_none() {
                added.insert(l.name.clone(), json!(l.value));
            }
        }
        let keys = added.keys().cloned().collect();
        let after = (!added.is_empty())
            .then(|| ConfigEdit::Merge("Labels".into(), added))
            .into_iter()
            .collect();
        Ok((before, after, keys))
    }

    /// The key of a step in the build cache: what its commit is made of,
    /// `step` being what the step itself ran or copied.
    pub(super) fn cache_key(
        &self,
        st: &StageState,
        created_by: &str,
        step: Value,
    ) -> BuildResult<String> {
        // (version 2: the layers are canonical tars, the images cached
        // before are not what a build makes now)
        let mut key = json!({
            "version": 2,
            "created_by": created_by,
            "edits": st.pending(),
            "author": st.author,
            "platform": self.platform.as_ref().map(ToString::to_string),
            "time": [self.opts.flags.timestamp, self.opts.flags.source_date_epoch],
            "rewrite_timestamp": self.opts.flags.rewrite_timestamp,
            "omit_history": self.opts.flags.omit_history,
            "manifest": self.final_manifest(st),
            "layer_labels": (!self.opts.flags.layer_labels.is_empty())
                .then(|| json!([self.opts.flags.layer_labels, st.named, st.layer_added])),
            "step": step,
        });
        // (an image of sha512 is another image than the one of sha256; the
        // keys of sha256 builds stay what they were)
        if self.digest != Algorithm::Sha256 {
            key["digest"] = json!(self.digest.name());
        }
        // (the key is no digest of an image: SHA-256, whatever the build makes)
        Ok(Digest::of(Algorithm::Sha256, &serde_json::to_vec(&key)?).to_string())
    }

    /// The digest of what `job` reads of the files of the image `image`,
    /// `read` it: an image never changes, so the digest is kept and the
    /// files are read once for each job.  It is kept in a directory among
    /// those of RUN --mount=type=cache, which the prune of the build cache
    /// removes with them (their names are hex: none is this one).
    pub(super) async fn image_digest(
        &self,
        image: &str,
        job: &CopyJob,
        read: impl std::future::Future<Output = BuildResult<String>>,
    ) -> BuildResult<String> {
        let dir = self.svc.cache_dir.join("image-digests");
        kept_or_read(&dir, &digest_name(image, job), read).await
    }

    /// Take the image the build cache has for the step `key` on the
    /// current image as the next image of the stage, if it has one.
    pub(super) async fn use_cache(&mut self, st: &mut StageState, key: &str) -> BuildResult<bool> {
        let Some(id) = self.cached_image(st, key).await? else {
            return Ok(false);
        };
        self.say(format!("--> Using cache {id}\n")).await;
        self.say_commit(st).await;
        self.say(format!("--> {}\n", &id[..12.min(id.len())])).await;
        st.layer_added = self.layer_label_edits(st).await?.2;
        st.committed = st.edits.len();
        st.image = Some(id);
        Ok(true)
    }

    /// The image the build cache has for the step `key` on the current
    /// image, if it may be used.
    async fn cached_image(&self, st: &StageState, key: &str) -> BuildResult<Option<String>> {
        if self.opts.no_cache || !self.caching(st) {
            return Ok(None);
        }
        let hold = self.hold_name.clone();
        let parent = st.image.as_deref().unwrap_or(SCRATCH);
        let local = self.svc.backend.cache_get(&hold, parent, key).await?;
        let id = match local {
            Some(id) => id,
            None => match self.pull_cached(parent, key, &hold).await? {
                Some(id) => id,
                None => return Ok(None),
            },
        };
        if let Some(ttl) = self.opts.flags.cache_ttl() {
            let made = self.svc.backend.image(&id).await?.created_at;
            let fresh = chrono::DateTime::parse_from_rfc3339(&made)
                .ok()
                .and_then(|t| {
                    (chrono::Utc::now() - t.with_timezone(&chrono::Utc))
                        .to_std()
                        .ok()
                })
                .is_some_and(|age| age <= ttl);
            if !fresh {
                return Ok(None);
            }
        }
        Ok(Some(id))
    }

    /// The image a `--cache-from` repository has for the step `key` on
    /// `parent`, if one has: pulled and recorded in the build cache.  A
    /// repository without it, or that cannot be reached, is no cache.
    async fn pull_cached(
        &self,
        parent: &str,
        key: &str,
        hold: &str,
    ) -> BuildResult<Option<String>> {
        let backend = &*self.svc.backend;
        for repository in &self.opts.flags.cache_from {
            let reference = cache_reference(repository, parent, key)?;
            let access = access_for(
                backend,
                &self.opts.access,
                self.opts.credentials.as_ref(),
                &reference,
                false,
            )
            .await?;
            let opts = PullOptions {
                tls_verify: self.opts.tls_verify,
                platform: self.platform.as_ref().map(ToString::to_string),
                access,
                retry: self.opts.flags.retry,
                hold: Some(hold.to_string()),
            };
            let (tx, forwarded) = self.blobs();
            let pulled = self
                .cancel
                .unless(backend.pull(&reference, &opts, tx))
                .await;
            let _ = forwarded.await;
            let id = match pulled {
                Some(Ok(id)) => id,
                Some(Err(e)) => {
                    info!("No cache image {reference}: {e}");
                    continue;
                }
                None => return Err(BuildError::Cancelled),
            };
            if !self.continues(parent, &id).await? {
                warn!("The cache image {reference} is not a step on the image {parent}");
                continue;
            }
            backend.cache_put(hold, parent, key, &id).await?;
            if let Some(id) = backend.cache_get(hold, parent, key).await? {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    /// Whether the layers of the image `child` are those of `parent` and
    /// more.
    async fn continues(&self, parent: &str, child: &str) -> BuildResult<bool> {
        let diff_ids = |config: &str| -> Vec<String> {
            serde_json::from_str::<Value>(config)
                .ok()
                .and_then(|c| {
                    c["rootfs"]["diff_ids"].as_array().map(|a| {
                        a.iter()
                            .filter_map(|d| d.as_str().map(str::to_string))
                            .collect()
                    })
                })
                .unwrap_or_default()
        };
        let backend = &self.svc.backend;
        let have = if parent == SCRATCH {
            Vec::new()
        } else {
            diff_ids(&backend.image(parent).await?.config)
        };
        let layers = diff_ids(&backend.image(child).await?.config);
        Ok(layers.len() > have.len() && layers.starts_with(&have))
    }

    /// Push the image `id` of the step `key` on `parent` to the
    /// repositories of `--cache-to`.
    pub(super) async fn push_cached(&self, parent: &str, key: &str, id: &str) -> BuildResult<()> {
        for repository in &self.opts.flags.cache_to {
            let reference = cache_reference(repository, parent, key)?;
            let access = access_for(
                &*self.svc.backend,
                &self.opts.access,
                self.opts.credentials.as_ref(),
                &reference,
                true,
            )
            .await?;
            self.cancel
                .unless(
                    self.svc
                        .backend
                        .push(id, &reference, self.opts.tls_verify, access),
                )
                .await
                .ok_or(BuildError::Cancelled)?
                .map_err(|e| {
                    BuildError::StepFailed(redact::urls(&format!(
                        "pushing the cache image {reference}: {e}"
                    )))
                })?;
        }
        Ok(())
    }
}

/// The name of the file that keeps the digest of `job` on `image`.
fn digest_name(image: &str, job: &CopyJob) -> String {
    let version = copy::DIGEST_VERSION;
    format!("{version}-{image}-{}", copy::job_digest(job))
}

/// The digest kept as `name` in `dir`, else what `read` gives, which is then
/// kept.
async fn kept_or_read(
    dir: &std::path::Path,
    name: &str,
    read: impl std::future::Future<Output = BuildResult<String>>,
) -> BuildResult<String> {
    let file = dir.join(name);
    if let Some(digest) = kept_digest(&file) {
        return Ok(digest);
    }
    let digest = read.await?;
    // (no sync: a file lost or cut short is read again; nor is the build one
    // that fails for what it could not keep)
    if let Err(e) = private_dir(dir).and_then(|()| std::fs::write(&file, &digest)) {
        tracing::debug!("Cannot keep a digest in {}: {e}", file.display());
    }
    Ok(digest)
}

/// The digest kept in `file`: none if there is none, or not a whole one.
fn kept_digest(file: &std::path::Path) -> Option<String> {
    let digest = std::fs::read_to_string(file).ok()?;
    digest.parse::<Digest>().is_ok().then_some(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digest_is_kept_under_the_version_of_the_walk() {
        let job = CopyJob::new(copy::Source::Image);
        let name = digest_name("image", &job);
        let version = format!("{}-image-", copy::DIGEST_VERSION);
        assert!(name.starts_with(&version), "{name}");
        assert!(name.ends_with(&copy::job_digest(&job)), "{name}");
    }

    #[tokio::test]
    async fn a_kept_digest_reads_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().join("image-digests");
        let digest = Digest::of(Algorithm::Sha256, b"files").to_string();
        let first = kept_or_read(&dir, "name", async { Ok(digest.clone()) }).await;
        assert_eq!(first.unwrap(), digest);
        let again = kept_or_read(&dir, "name", async { panic!("the files are read again") }).await;
        assert_eq!(again.unwrap(), digest);
        // (another job on the image is read)
        let other = Digest::of(Algorithm::Sha256, b"others").to_string();
        let read = kept_or_read(&dir, "other", async { Ok(other.clone()) }).await;
        assert_eq!(read.unwrap(), other);
    }

    #[test]
    fn a_digest_is_kept_whole_or_not_at_all() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("image-job");
        assert_eq!(kept_digest(&file), None);
        let digest = Digest::of(Algorithm::Sha256, b"files").to_string();
        std::fs::write(&file, &digest).unwrap();
        assert_eq!(kept_digest(&file).as_ref(), Some(&digest));
        // (cut short by a crash)
        std::fs::write(&file, &digest[..digest.len() - 1]).unwrap();
        assert_eq!(kept_digest(&file), None);
    }
}
