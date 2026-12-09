// SPDX-License-Identifier: Apache-2.0
//! The state of a build and of the stage being built, and what both say of
//! themselves: progress, step errors, history entries, annotations.

use super::*;

/// The annotation of the time of the built image.
pub(super) const CREATED_ANNOTATION: &str = "org.opencontainers.image.created";

/// The annotation that names the base of the built image.
pub(super) const BASE_NAME_ANNOTATION: &str = "org.opencontainers.image.base.name";

/// The name of the base `from` (the image `id`) in the annotations of the
/// built image: fully qualified, none when FROM gives its id (buildah
/// leaves the name out for a reference that is not qualified).
pub(super) fn base_name(from: &str, id: &str) -> Option<String> {
    if from.len() >= 3 && id.starts_with(from) && from.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let Ok(r) = velarx_types::ImageReference::parse(from) else {
        return Some(from.to_string());
    };
    let name = format!("{}/{}", r.registry, r.repository);
    Some(match (&r.digest, &r.tag) {
        (Some(d), _) => format!("{name}@{d}"),
        (None, Some(t)) => format!("{name}:{t}"),
        (None, None) => name,
    })
}

/// The label of the containers a build makes (its RUN steps, the export
/// of `--output`): the pid of the process that makes them.
pub const BUILD_LABEL: &str = "io.velarx.build";

/// The name of the image of the step `key` on `parent` in the repository
/// of `--cache-from` and `--cache-to`: the tag is made of both.
pub(super) fn cache_reference(repository: &str, parent: &str, key: &str) -> BuildResult<String> {
    let repository =
        velarx_types::transport::ImageLocation::local(repository, "a cache repository")
            .map_err(|e| BuildError::Parse(e.to_string()))?;
    let id = Digest::of(Algorithm::Sha256, format!("{parent}\n{key}").as_bytes()).to_string();
    Ok(format!(
        "{}:{}",
        repository,
        velarx_types::digest::without_algorithm(&id)
    ))
}

/// The label of the images a build makes that names the builder.
pub(super) const IDENTITY_LABEL: &str = "io.velarx.version";

/// Where the build is: the steps, the images.
pub(super) struct Build<'a> {
    pub(super) svc: &'a BuildService,
    pub(super) ctx: &'a BuildContext,
    pub(super) opts: &'a BuildOptions,
    pub(super) out: Option<mpsc::Sender<BuildProgress>>,
    pub(super) cancel: Cancel,
    pub(super) file: Containerfile,
    pub(super) ignore: Ignore,
    /// The algorithm of the digests of everything the build makes.
    pub(super) digest: Algorithm,
    pub(super) global_args: Vec<(String, Option<String>)>,
    pub(super) stage_images: Vec<Option<String>>,
    /// The bases of the stages built, for a stage FROM one of them.
    pub(super) stage_bases: Vec<BaseOf>,
    pub(super) intermediates: Vec<String>,
    /// The intermediate images recorded in the build cache: they stay.
    pub(super) cached: std::collections::HashSet<String>,
    pub(super) step: usize,
    pub(super) work: tempfile::TempDir,
    pub(super) seq: usize,
    /// Keeps the intermediate images from a prune until the build ends.
    pub(super) hold: Option<velarx_content::pull::holds::Hold>,
    /// The name of the hold (the stages that run at the same time use it).
    pub(super) hold_name: Option<String>,
    /// The scratch space of the --squash directory.
    pub(super) squash_space: Reservation,
    /// The platform the build is for, if one was asked.
    pub(super) platform: Option<velarx_registry::target::Platform>,
    /// The secrets and agent sockets of the RUN steps, in the state
    /// directory (a tmpfs).
    pub(super) run_dir: Option<tempfile::TempDir>,
    /// The stage of the built image.
    pub(super) target: usize,
    /// `--source-policy-file`.
    pub(super) policy: Option<Arc<policy::SourcePolicy>>,
}

/// What a stage that was built next to others leaves to the build.
pub(super) struct Left {
    pub(super) base: BaseOf,
    pub(super) intermediates: Vec<String>,
    pub(super) cached: std::collections::HashSet<String>,
}

/// The base of a stage, as the annotations of the built image have it.
#[derive(Clone, Debug, Default)]
pub(super) struct BaseOf {
    /// Its fully qualified name (empty for scratch; none for an image
    /// FROM names by its id, as buildah's for a short name).
    pub(super) name: Option<String>,
    /// The digest of its manifest (empty for scratch).
    pub(super) digest: String,
    /// Its annotations, its `os.features`.
    pub(super) annotations: std::collections::BTreeMap<String, String>,
    pub(super) os_features: Vec<String>,
    /// The arguments the stage declared: a stage FROM it has them, as
    /// buildah's (none for an image).
    pub(super) args: Vec<(String, Option<String>)>,
}

/// The state of the stage being built.
pub(super) struct StageState {
    pub(super) index: usize,
    pub(super) image: Option<String>,
    pub(super) base_image: Option<String>,
    /// All the configuration changes of the stage (for `--squash`); those
    /// from `committed` on are not committed yet.
    pub(super) edits: Vec<ConfigEdit>,
    pub(super) committed: usize,
    pub(super) author: Option<String>,
    pub(super) env: Vec<(String, String)>,
    pub(super) args: Vec<(String, Option<String>)>,
    pub(super) shell: Vec<String>,
    pub(super) workdir: String,
    pub(super) user: String,
    pub(super) cmd_set: bool,
    pub(super) onbuild: Vec<Value>,
    pub(super) squash_dir: Option<PathBuf>,
    pub(super) base: BaseOf,
    /// The step being built makes the image the build names (the last one
    /// of the target stage, given a name): it is not an intermediate image.
    pub(super) named: bool,
    /// The next commit (or image of the build cache) is the image of the
    /// build: buildah's `COMMIT name` comes before it.
    pub(super) last_commit: bool,
    /// The `--layer-label` labels the current image has that are not labels
    /// of the stage (an intermediate image has those it has no value for).
    pub(super) layer_added: Vec<String>,
}

/// The value of an argument among `vars`: none when it is not declared or has
/// no value.
pub(super) fn lookup(vars: &[(String, Option<String>)]) -> impl Fn(&str) -> Option<String> + '_ {
    move |name| {
        vars.iter()
            .find(|(k, _)| k == name)
            .and_then(|(_, v)| v.clone())
    }
}

pub(super) fn set_kv<V>(list: &mut Vec<(String, V)>, key: &str, value: V) {
    match list.iter_mut().find(|(k, _)| k == key) {
        Some(e) => e.1 = value,
        None => list.push((key.to_string(), value)),
    }
}

impl StageState {
    pub(super) fn lookup(&self, name: &str) -> Option<String> {
        self.env
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .or_else(|| lookup(&self.args)(name))
    }

    pub(super) fn edit(&mut self, e: ConfigEdit) {
        self.edits.push(e);
    }

    /// The changes not committed yet.
    pub(super) fn pending(&self) -> &[ConfigEdit] {
        &self.edits[self.committed..]
    }

    /// The command of RUN, CMD and ENTRYPOINT.
    pub(super) fn argv(&self, i: &Instr) -> Vec<String> {
        match &i.json {
            Some(v) => v.clone(),
            None => {
                let mut v = self.shell.clone();
                v.push(i.args.clone());
                v
            }
        }
    }
}

/// The `created_by` of the history entry of a step, as buildah writes it:
/// `/bin/sh -c COMMAND` for RUN, `/bin/sh -c #(nop) INSTRUCTION` for the
/// others; without the values of the build arguments, which would be
/// published with the image, and the digest of what a COPY copied.
pub(super) fn created_by(i: &Instr) -> String {
    let text = i.text();
    match text.strip_prefix("RUN ") {
        Some(command) => format!("/bin/sh -c {command}"),
        None => format!("/bin/sh -c #(nop) {text}"),
    }
}

pub(super) fn step_error(i: &Instr, e: impl std::fmt::Display) -> BuildError {
    // as podman's
    BuildError::StepFailed(redact::urls(&format!(
        "building at STEP \"{}\": {e}",
        i.text()
    )))
}

pub(super) async fn tell(out: &Option<mpsc::Sender<BuildProgress>>, p: BuildProgress) {
    if let Some(tx) = out {
        let _ = tx.send(p).await;
    }
}

impl<'a> Build<'a> {
    pub(super) async fn send(&self, p: BuildProgress) {
        tell(&self.out, p).await;
    }

    /// Where the blobs of a step send their progress: to the build's
    /// listener, if it has one.  The task ends when every sender is gone,
    /// with all that was sent forwarded.
    pub(super) fn blobs(&self) -> (mpsc::Sender<TransferProgress>, tokio::task::JoinHandle<()>) {
        let out = self.out.clone();
        let (tx, mut rx) = mpsc::channel::<TransferProgress>(16);
        let forwarded = tokio::spawn(async move {
            while let Some(p) = rx.recv().await {
                if let Some(out) = &out {
                    let _ = out.send(BuildProgress::Blob(p)).await;
                }
            }
        });
        (tx, forwarded)
    }

    pub(super) async fn say(&self, text: String) {
        self.send(BuildProgress::StepOutput {
            step: self.step,
            output: redact::urls(&text),
        })
        .await;
    }

    pub(super) async fn run_output(&self, stderr: bool, data: &[u8]) {
        self.send(BuildProgress::RunOutput {
            step: self.step,
            stderr,
            output: String::from_utf8_lossy(data).into_owned(),
        })
        .await;
    }

    /// The error of step `i` that failed with `e`: the cancellation, when
    /// that is what stopped it.
    pub(super) fn failed(&self, i: &Instr, e: impl std::fmt::Display) -> BuildError {
        if self.cancel.asked() {
            BuildError::Cancelled
        } else {
            step_error(i, e)
        }
    }

    /// `e`, or the cancellation when that is what stopped the operation.
    pub(super) fn stopped(&self, e: impl Into<BuildError>) -> BuildError {
        if self.cancel.asked() {
            BuildError::Cancelled
        } else {
            e.into()
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_cache_image_is_named_by_its_parent_and_its_step() {
        let a =
            super::cache_reference("localhost:5000/cache/app", "sha256:p1", "sha256:k1").unwrap();
        let (repository, tag) = a.rsplit_once(':').unwrap();
        assert_eq!(repository, "localhost:5000/cache/app");
        assert_eq!(tag.len(), 64);
        assert!(tag.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            a,
            super::cache_reference("localhost:5000/cache/app", "sha256:p1", "sha256:k1").unwrap()
        );
        for other in [("sha256:p2", "sha256:k1"), ("sha256:p1", "sha256:k2")] {
            let b = super::cache_reference("localhost:5000/cache/app", other.0, other.1).unwrap();
            assert_ne!(a, b);
        }
        assert!(super::cache_reference("oci-archive:/tmp/x", "p", "k").is_err());
    }
}
