// SPDX-License-Identifier: Apache-2.0
//! The builds of the command line: a [`BuildImageRequest`] and its context,
//! uploaded as a tar.

use super::{Front, FrontError, FrontResult};
use crate::ByteStream;
use crate::NamedContext;
use futures::StreamExt;
use std::sync::Arc;
use tokio::sync::mpsc;
use velarx_archive::guard::{Accept, Guard};
use velarx_wire::buildopts::BuildImageRequest;

/// The largest build context.
const MAX_BUILD_CONTEXT: u64 = 16 << 30;

/// A build made ready: its context on disk and its options.
pub struct Build {
    work: crate::ContextDir,
    context: crate::BuildContext,
    options: crate::BuildOptions,
    /// The client answers questions for credentials.
    pub asks_credentials: bool,
    /// The ids of the ssh agents of the client (`--ssh`): the build needs
    /// [`Build::with_agents`].
    pub ssh: Vec<String>,
    /// The RUN steps read the standard input of the client (`--stdin`): the
    /// build needs [`Build::with_stdin`].
    pub stdin: bool,
}

/// The agents of a client at the other end of a broker socket
/// (`velarx_wire::buildopts`): one ask at a time, the others wait without
/// a thread (a step that opens many connections holds no blocking thread
/// of the engine).
#[derive(Debug)]
pub struct BrokerAgents {
    pub ids: Vec<String>,
    pub broker: Arc<tokio::sync::Mutex<std::os::fd::OwnedFd>>,
}

#[async_trait::async_trait]
impl crate::AgentSource for BrokerAgents {
    fn ids(&self) -> Vec<String> {
        self.ids.clone()
    }

    async fn connect(&self, id: &str) -> std::io::Result<std::os::fd::OwnedFd> {
        let index = self
            .ids
            .iter()
            .position(|i| i == id)
            .ok_or_else(|| std::io::Error::other(format!("no ssh agent {id}")))?;
        let broker = self.broker.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            velarx_wire::buildopts::broker_connect(&*broker, index as u32)
        })
        .await
        .map_err(std::io::Error::other)?
    }
}

impl Build {
    /// Where the RUN steps reach the ssh agents of the client.
    pub fn with_agents(mut self, agents: Arc<dyn crate::AgentSource>) -> Self {
        self.options.agents = Some(agents);
        self
    }

    /// The standard input of the client, which the RUN steps read.
    pub fn with_stdin(mut self, stdin: std::os::fd::OwnedFd) -> Self {
        self.options.stdin = Some(Arc::new(stdin));
        self
    }

    /// Where the build gets the credentials of the client.
    pub fn with_credentials(mut self, source: std::sync::Arc<dyn crate::CredentialSource>) -> Self {
        self.options.credentials = Some(source);
        self
    }
}

/// The upload `input` written to disk as it comes and extracted into the
/// empty directory `dir` by a confined worker.
async fn unpack_upload(
    front: &Front,
    mut input: ByteStream,
    work: &mut crate::ContextDir,
    dir: &std::path::Path,
) -> FrontResult<()> {
    use tokio::io::AsyncWriteExt;
    let bad = FrontError::Invalid;
    let archive = work.path().join("context.tar");
    {
        let mut f = tokio::fs::File::create(&archive)
            .await
            .map_err(FrontError::failed)?;
        let mut total = 0u64;
        let mut guard = Guard::new(Accept::Compressed);
        while let Some(chunk) = input.next().await {
            let chunk = chunk.map_err(|e| bad(format!("read the build context: {e}")))?;
            guard
                .feed(&chunk)
                .map_err(|e| bad(format!("the build context: {e}")))?;
            total += chunk.len() as u64;
            if total > MAX_BUILD_CONTEXT {
                return Err(FrontError::TooLarge(
                    "the build context is too large".into(),
                ));
            }
            work.reservation
                .grow(chunk.len() as u64)
                .map_err(|e| FrontError::NoRoom(e.to_string()))?;
            f.write_all(&chunk).await.map_err(FrontError::failed)?;
        }
        guard
            .end()
            .map_err(|e| bad(format!("the build context: {e}")))?;
        f.flush().await.map_err(FrontError::failed)?;
    }
    let file = crate::off_thread(move || {
        let file = std::fs::File::open(&archive)?;
        std::fs::remove_file(&archive)?;
        Ok(file)
    })
    .await
    .map_err(FrontError::failed)?;
    front
        .builds
        .unpack_context(file, work, dir)
        .await
        .map_err(|e| bad(e.to_string()))?;
    Ok(())
}

/// The context of a build of the command line.
pub enum Source {
    /// A tar, written to disk as it comes and extracted by a confined
    /// worker (for a remote context, nothing)
    Stream(ByteStream),
    Dirs(LocalDirs),
}

/// The directories of a build of the command line, held open: the build
/// reads them where they are, as that of a client that sends a descriptor
/// (nothing of them is copied first, mounted or relabeled).
pub struct LocalDirs {
    pub context: std::os::fd::OwnedFd,
    /// A Containerfile that is not read from the context
    pub containerfile_text: Option<String>,
    /// The ignore file that applies instead of the context's
    pub ignore_text: Option<String>,
    /// The named contexts that are directories
    pub named: Vec<(String, std::os::fd::OwnedFd)>,
}

/// The context `input` of a build and the options of `req`.
pub async fn prepare_build(
    front: &Front,
    req: BuildImageRequest,
    input: Source,
) -> FrontResult<Build> {
    let bad = FrontError::Invalid;
    let containerfile = match req.dockerfile.as_deref().filter(|d| !d.is_empty()) {
        None => None,
        Some(d) => {
            let mut clean = std::path::PathBuf::new();
            for c in std::path::Path::new(d).components() {
                match c {
                    std::path::Component::Normal(n) => clean.push(n),
                    std::path::Component::CurDir => {}
                    _ => {
                        return Err(bad(format!(
                            "the Containerfile `{d}` is outside of the context"
                        )))
                    }
                }
            }
            Some(clean)
        }
    };
    let mut work = front
        .builds
        .context_dir()
        .map_err(|e| FrontError::failed(format!("Failed to create the context directory: {e}")))?;
    let dir = work.path().join("context");
    let made = dir.clone();
    crate::off_thread(move || std::fs::create_dir(made))
        .await
        .map_err(FrontError::failed)?;
    let (root, local) = match (&req.remote, input) {
        (Some(remote), _) => {
            let root = front
                .builds
                .fetch_context(remote, &mut work, &dir)
                .await
                .map_err(|e| bad(e.to_string()))?;
            (root, None)
        }
        (None, Source::Stream(input)) => {
            unpack_upload(front, input, &mut work, &dir).await?;
            (dir.clone(), None)
        }
        (None, Source::Dirs(dirs)) => (dir.clone(), Some(dirs)),
    };
    let containerfile_text = match &req.containerfile_url {
        Some(url) => Some(
            front
                .builds
                .download_containerfile(url, &mut work)
                .await
                .map_err(|e| bad(e.to_string()))?,
        ),
        None => None,
    };
    let invalid = |e: crate::BuildError| bad(format!("Invalid build context: {e}"));
    let mut named = Vec::new();
    let mut context = match local {
        None => crate::blocking(|| crate::BuildContext::new(&root, containerfile.as_deref()))
            .map_err(invalid)?,
        Some(dirs) => {
            for (name, fd) in dirs.named {
                let dir =
                    crate::blocking(|| crate::BuildContext::from_fd(fd, None)).map_err(invalid)?;
                named.push((name, NamedContext::Dir(dir)));
            }
            let mut context = crate::blocking(|| {
                crate::BuildContext::from_fd(dirs.context, containerfile.as_deref())
            })
            .map_err(invalid)?
            .with_ignore_text(dirs.ignore_text);
            context.containerfile_text = dirs.containerfile_text;
            context
        }
    };
    if containerfile_text.is_some() {
        context.containerfile_text = containerfile_text;
    }
    let mut secrets = std::collections::HashMap::new();
    for s in req.secrets {
        if s.value.len() > crate::MAX_BUILD_SECRET {
            return Err(bad(format!("the secret {} is too large", s.id)));
        }
        if secrets
            .insert(s.id.clone(), crate::SecretValue(s.value))
            .is_some()
        {
            return Err(bad(format!("the secret {} is given twice", s.id)));
        }
    }
    let mut contexts = named_contexts(front, req.contexts, &mut work).await?;
    for (name, dir) in named {
        if contexts.insert(name.clone(), dir).is_some() {
            return Err(bad(format!("the build context {name} is given twice")));
        }
    }
    let mut flags = req.flags;
    complete_build_flags(&front.config, &mut flags).map_err(bad)?;
    let options = crate::BuildOptions {
        tags: req.tags,
        build_args: req.build_args,
        labels: req.labels,
        no_cache: req.no_cache,
        layers: req.layers,
        target: req.target,
        platform: req.platform,
        manifest: req.manifest,
        all_platforms: req.all_platforms,
        contexts,
        squash: req.squash,
        squash_all: req.squash_all,
        network: req.network,
        allow: crate::entitlement::Allow::Listed(req.allow),
        digest: req.digest,
        tls_verify: req.tls_verify,
        run: req.run,
        env: req.env,
        unset_env: req.unset_env,
        unset_labels: req.unset_labels,
        pull: match req.pull.as_deref().filter(|p| !p.is_empty()) {
            None => crate::PullPolicy::Missing,
            Some(p) => crate::PullPolicy::parse(p)
                .ok_or_else(|| bad(format!("invalid pull policy `{p}`")))?,
        },
        access: req.access,
        credentials: None,
        secrets,
        agents: None,
        stdin: None,
        flags,
    };
    Ok(Build {
        work,
        context,
        options,
        asks_credentials: req.ask_credentials,
        ssh: req.ssh,
        stdin: req.stdin,
    })
}

/// What the configuration gives a build for what its flags do not say: the
/// builds of the command line and of the API both take it from here.
pub(super) fn complete_build_flags(
    config: &velarx_config::Config,
    flags: &mut velarx_wire::buildopts::BuildFlags,
) -> std::result::Result<(), String> {
    // (podman's build waits 2 s between the tries)
    let every = velarx_proto::retry::Retry {
        count: None,
        delay_ms: Some(2000),
    };
    flags.retry = flags.retry.or(config.engine.retries()?).or(every);
    // (the proxy variables of `[containers] env`, for the RUN steps too)
    for (name, value) in config.containers.proxy_vars() {
        if !flags.proxy_env.iter().any(|p| p.name == name) {
            flags
                .proxy_env
                .push(velarx_proto::buildspec::BuildPair { name, value });
        }
    }
    Ok(())
}

/// The named contexts of a request: the images, the repositories and tars
/// of URLs (fetched into `work`).
async fn named_contexts(
    front: &Front,
    requested: Vec<velarx_wire::buildopts::NamedContextRequest>,
    work: &mut crate::ContextDir,
) -> FrontResult<std::collections::HashMap<String, NamedContext>> {
    use velarx_wire::buildopts::ContextSource;
    let bad = FrontError::Invalid;
    let mut out = std::collections::HashMap::new();
    for (n, c) in requested.into_iter().enumerate() {
        let named = match c.source {
            ContextSource::Image(i) => NamedContext::Image(i),
            ContextSource::Url(url) => {
                let into = work.path().join(format!("named-{n}"));
                let made = into.clone();
                crate::off_thread(move || std::fs::create_dir(made))
                    .await
                    .map_err(FrontError::failed)?;
                let root = front
                    .builds
                    .fetch_context(&url, work, &into)
                    .await
                    .map_err(|e| bad(format!("the build context {}: {e}", c.name)))?;
                super::spec::named_dir(&c.name, &root)?
            }
        };
        if out.insert(c.name.clone(), named).is_some() {
            return Err(bad(format!("the build context {} is given twice", c.name)));
        }
    }
    Ok(out)
}

/// Run a build, what it does told on `progress`: the ID of the image;
/// `cancel` stops it (its containers and layers cleaned up as for a step
/// that failed).
pub(super) async fn build(
    front: &Front,
    build: Build,
    progress: Option<mpsc::Sender<crate::BuildProgress>>,
    cancel: crate::Cancel,
) -> FrontResult<String> {
    let Build {
        work: _work,
        context,
        options,
        asks_credentials: _,
        ssh: _,
        stdin,
    } = build;
    if stdin && options.stdin.is_none() {
        return Err(FrontError::invalid(
            "--stdin: the build has no standard input to give",
        ));
    }
    front
        .builds
        .build(&context, &options, progress, cancel)
        .await
        .map_err(FrontError::failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use velarx_proto::retry::Retry;

    #[test]
    fn a_build_takes_from_the_configuration_what_its_flags_do_not_say() {
        let mut config: velarx_config::Config = toml::from_str(
            "[engine]\nretry = 5\n[containers]\nenv = [\"http_proxy=conf\", \"no_proxy=conf\", \"A=1\"]",
        )
        .unwrap();
        let made = |config: &velarx_config::Config, retry, proxy: &[&str]| {
            let mut flags = velarx_wire::buildopts::BuildFlags {
                retry,
                proxy_env: proxy.iter().map(|p| (*p).into()).collect(),
                ..Default::default()
            };
            complete_build_flags(config, &mut flags).unwrap();
            let proxy = flags.proxy_env.into_iter();
            let proxy: Vec<_> = proxy.map(|p| format!("{}={}", p.name, p.value)).collect();
            (flags.retry.count, flags.retry.delay_ms, proxy)
        };
        assert_eq!(
            made(&config, Retry::UNSET, &["http_proxy=flag"]),
            (
                Some(5),
                Some(2000),
                vec!["http_proxy=flag".into(), "no_proxy=conf".into()]
            )
        );
        config.engine.retry_delay = "7s".into();
        let own = Retry {
            count: Some(0),
            delay_ms: None,
        };
        let (count, delay, _) = made(&config, own, &[]);
        assert_eq!((count, delay), (Some(0), Some(7000)));
    }
}
