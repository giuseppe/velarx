// SPDX-License-Identifier: Apache-2.0
//! The commits of a build: the image of a step, the annotations and
//! manifest of the final image, and the squash of its layers.

use super::*;
use filecache::Hints;

/// What the images of the stage give the final image: the annotations of the
/// manifest, and the fields of the configuration.
type FinalManifest = (
    std::collections::BTreeMap<String, String>,
    Vec<(String, Value)>,
);

impl<'a> Build<'a> {
    /// The identity label wins over a LABEL of the Containerfile and over
    /// `--label` (as buildah's): those keep its value.
    pub(super) fn keep_identity(&self, labels: &mut Map<String, Value>) {
        if let (true, Some(v)) = (self.opts.flags.identity(), labels.get_mut(IDENTITY_LABEL)) {
            *v = json!(env!("CARGO_PKG_VERSION"));
        }
    }

    /// The annotations of the manifest of the built image, as buildah's:
    /// those of the base with its name and digest (`--inherit-annotations`),
    /// the time of the image (`--created-annotation`), then `--annotation`
    /// and `--unsetannotation`.
    pub(super) fn annotations(
        &self,
        st: &StageState,
    ) -> std::collections::BTreeMap<String, String> {
        let flags = &self.opts.flags;
        let mut a = std::collections::BTreeMap::new();
        if flags.inherit_annotations {
            a = st.base.annotations.clone();
            match &st.base.name {
                Some(name) => a.insert(BASE_NAME_ANNOTATION.into(), name.clone()),
                None => a.remove(BASE_NAME_ANNOTATION),
            };
            a.insert(
                "org.opencontainers.image.base.digest".into(),
                st.base.digest.clone(),
            );
        }
        if flags.created_annotation {
            // (its value is not in the key: the build cache has the image
            // of the first build that made it, as buildah's)
            a.insert(CREATED_ANNOTATION.into(), String::new());
        }
        for p in &flags.annotations {
            a.insert(p.name.clone(), p.value.clone());
        }
        for k in &flags.unset_annotations {
            a.remove(k);
        }
        a
    }

    /// What the images of the stage of the built image have: the
    /// annotations of their manifest, the time left empty, and the fields
    /// `--os-version` and `--os-feature` of their configuration.
    pub(super) fn final_manifest(&self, st: &StageState) -> Option<FinalManifest> {
        if st.index != self.target {
            return None;
        }
        let flags = &self.opts.flags;
        let mut root = Vec::new();
        if let Some(v) = &flags.os_version {
            root.push(("os.version".to_string(), json!(v)));
        }
        if !flags.os_features.is_empty() {
            // (those of the base, as buildah's: FEATURE- removes one)
            let mut features = st.base.os_features.clone();
            for f in &flags.os_features {
                match f.strip_suffix('-') {
                    Some(gone) => features.retain(|o| o != gone),
                    None if !features.contains(f) => features.push(f.clone()),
                    None => {}
                }
            }
            root.push((
                "os.features".to_string(),
                if features.is_empty() {
                    Value::Null
                } else {
                    json!(features)
                },
            ));
        }
        Some((self.annotations(st), root))
    }

    /// The annotations and the configuration fields of an image the stage
    /// commits ([`Build::final_manifest`]), the time set.
    fn final_commit(&self, st: &StageState, opts: &mut LayerCommit) {
        let Some((mut annotations, root)) = self.final_manifest(st) else {
            return;
        };
        if let Some(created) = annotations.get_mut(CREATED_ANNOTATION) {
            // (the time of the configuration, as buildah's)
            let time = opts.created.get_or_insert_with(|| {
                chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
            });
            *created = time.clone();
        }
        opts.annotations = annotations.into_iter().collect();
        opts.config_root = root;
    }

    /// Replace the image of the stage by one whose only layer is the merged
    /// tree of all its layers (the steps ran with the build cache).
    pub(super) async fn squash_all(&mut self, st: &mut StageState) -> BuildResult<()> {
        let image = st
            .image
            .clone()
            .ok_or_else(|| BuildError::Parse("nothing to squash".into()))?;
        let (progress, forwarded) = self.blobs();
        let mut spec = LayerCommit {
            parent: Some(image),
            created_by: "velarx build --squash-all".into(),
            author: st.author.clone(),
            digest: Some(self.digest.name().to_string()),
            hold: self.hold_name.clone(),
            platform: self.platform.as_ref().map(|p| p.to_string()),
            squash_all: true,
            created: self.created(),
            omit_history: self.opts.flags.omit_history,
            ..LayerCommit::default()
        };
        self.final_commit(st, &mut spec);
        let commit = Commit {
            spec,
            progress: Some(progress),
            cancel: self.cancel.clone(),
        };
        let id = self.svc.backend.commit(None, commit).await;
        let _ = forwarded.await;
        let (id, _) = id.map_err(|e| self.stopped(e))?;
        self.say(format!("--> {}\n", &id[..12.min(id.len())])).await;
        self.intermediates.push(id.clone());
        st.image = Some(id);
        Ok(())
    }

    /// Commit `changes` (none: the configuration only) as the next image of
    /// the stage, recorded in the build cache with `key`.  `hints`: the
    /// large files of a layer of files.
    pub(super) async fn commit(
        &mut self,
        st: &mut StageState,
        created_by: &str,
        changes: Option<LayerChanges>,
        mut walk: Walk,
        key: Option<&str>,
        mut hints: Hints,
    ) -> BuildResult<()> {
        let parent = st.image.clone().unwrap_or_else(|| SCRATCH.to_string());
        let (progress, forwarded) = self.blobs();
        walk.mtime = self.mtime();
        let (mut edits, after, added) = self.layer_label_edits(st).await?;
        st.layer_added = added;
        edits.extend_from_slice(st.pending());
        st.committed = st.edits.len();
        edits.extend(after);
        let mut spec = LayerCommit {
            parent: st.image.clone(),
            edits,
            author: st.author.clone(),
            created_by: created_by.to_string(),
            digest: Some(self.digest.name().to_string()),
            walk,
            created: self.created(),
            omit_history: self.opts.flags.omit_history,
            hold: self.hold_name.clone(),
            platform: self.platform.as_ref().map(|p| p.to_string()),
            known: std::mem::take(&mut hints.files),
            ..LayerCommit::default()
        };
        self.final_commit(st, &mut spec);
        let commit = Commit {
            spec,
            progress: Some(progress),
            cancel: self.cancel.clone(),
        };
        let id = self.svc.backend.commit(changes, commit).await;
        let _ = forwarded.await;
        let (id, verities) = id.map_err(|e| self.stopped(e))?;
        // (the next build writes these files again otherwise)
        if let Err(e) = crate::blocking(|| hints.learn(&verities)) {
            tracing::warn!("Cannot keep the digests of the files of a context: {e}");
        }
        self.say_commit(st).await;
        self.say(format!("--> {}\n", &id[..12.min(id.len())])).await;
        self.intermediates.push(id.clone());
        if let Some(key) = key.filter(|_| self.caching(st)) {
            self.svc
                .backend
                .cache_put(&self.hold_name, &parent, key, &id)
                .await?;
            self.cached.insert(id.clone());
            self.push_cached(&parent, key, &id).await?;
        }
        st.image = Some(id);
        Ok(())
    }

    /// buildah's `COMMIT name` (the first name as given) before the id of
    /// the image of the build, after the progress of its commit: the
    /// output ends as buildah's.
    pub(super) async fn say_commit(&mut self, st: &mut StageState) {
        if std::mem::take(&mut st.last_commit) {
            let name = self.opts.tags.first().map(|t| format!(" {t}"));
            self.say(format!("COMMIT{}\n", name.unwrap_or_default()))
                .await;
        }
    }

    /// Commit what a COPY or ADD put in `upper`, or take the image of the
    /// build cache for the same files on the same image.  `key`: the key
    /// of the step known before the copy, which the cache did not have.
    ///
    /// A step that copied files it saw change is recorded under the digest
    /// of what it copied, so a copy `of_context`, whose files may have been
    /// written just before an earlier build, is looked up under that too.
    pub(super) async fn commit_copy(
        &mut self,
        st: &mut StageState,
        i: &Instr,
        upper: &Path,
        mut key: Option<String>,
        of_context: bool,
        hints: Hints,
    ) -> BuildResult<()> {
        if self.caching(st) && (key.is_none() || of_context && !self.opts.no_cache) {
            let dir = upper.to_path_buf();
            let files = tokio::task::spawn_blocking(move || tree_digest(&dir))
                .await
                .map_err(std::io::Error::other)??;
            let copied = self.cache_key(st, &i.raw_text(), json!({ "files": files }))?;
            if self.use_cache(st, &copied).await? {
                return Ok(());
            }
            key.get_or_insert(copied);
        }
        self.commit(
            st,
            &created_by(i),
            Some(LayerChanges::Dir(upper.to_path_buf())),
            files_onto(st.image.clone()),
            key.as_deref(),
            hints,
        )
        .await
    }

    /// Merge an upper directory into the --squash directory, whose space
    /// is counted.
    pub(super) fn merge_squash(
        &mut self,
        upper: squash::Source<'_>,
        squash: &Path,
        walk: &dirtar::Options,
    ) -> BuildResult<()> {
        squash::merge(upper, squash, walk)?;
        self.squash_space.set(disk_usage(squash)?)?;
        Ok(())
    }
}
