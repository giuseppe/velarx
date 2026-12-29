// SPDX-License-Identifier: Apache-2.0
//! The build of the command line, in this process: the [`Builder`] runs it
//! as the service runs those of the frontends, and the engine is asked for
//! what the command does after it (its outputs, the id files).

use crate::builder::store_paths;
use crate::builder::Builder;
use crate::front;
use crate::front::LocalDirs;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use velarx_proto::buildspec::{BuildEvent as Event, BuildEventKind, BuildStream};
use velarx_proto::connect::{self, Dial};
use velarx_proto::engine::EngineProxy;
use velarx_wire::buildopts::BuildImageRequest;

/// What a build tells as it goes.
#[derive(Debug, Clone)]
pub enum BuildEvent {
    /// A step starts: its instruction.
    Step(String),
    /// What the build says of a step (standard output, not with `--quiet`).
    Output(String),
    /// What a RUN writes, on its standard output or error.
    Run { stderr: bool, output: String },
    /// What the build reports (standard error, not with `--quiet`).
    Report(String),
    /// The build for a platform starts.
    Platform(String),
    /// The progress of a pull of a base image.
    Progress(velarx_proto::workload::TransferProgress),
}

/// The tar of a build context, written as it is read.
pub type Upload<'a> = Box<dyn FnOnce(&mut dyn std::io::Write) -> std::io::Result<()> + Send + 'a>;

/// The context of a build of the command line.
pub enum Input<'a> {
    /// A tar, or nothing for a context the build fetches
    Upload(Upload<'a>),
    /// Directories, which the build reads where they are
    Dirs(LocalDirs),
}

/// The builder of this command and the runtime it runs on.
pub struct Local {
    rt: tokio::runtime::Runtime,
    builder: Arc<Builder>,
    dial: Dial,
    config: Arc<velarx_config::Config>,
    /// The signal that stopped the build (0: none)
    signalled: Arc<std::sync::atomic::AtomicI32>,
}

impl Local {
    pub fn new(config: Arc<velarx_config::Config>, dial: Dial) -> anyhow::Result<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;
        let builder = {
            let _in = rt.enter();
            Builder::new(config.clone(), dial.clone())?
        };
        Ok(Self {
            rt,
            builder,
            dial,
            config,
            signalled: Default::default(),
        })
    }

    /// The signal (SIGINT, SIGTERM) that stopped the build, if one did.
    pub fn signalled(&self) -> Option<i32> {
        Some(self.signalled.load(std::sync::atomic::Ordering::Relaxed)).filter(|s| *s != 0)
    }

    /// The directories of the store of the configuration, which a context
    /// they are in (`build ~`) is read without: the engine writes in them
    /// while the context is read.
    pub fn store_paths(&self) -> Vec<std::path::PathBuf> {
        store_paths(&self.config)
    }

    /// [`Self::store_paths`] as (device, inode).
    pub fn store_directories(&self) -> Vec<(u64, u64)> {
        use std::os::unix::fs::MetadataExt;
        self.store_paths()
            .into_iter()
            .filter_map(|d| std::fs::metadata(d).ok())
            .map(|m| (m.dev(), m.ino()))
            .collect()
    }

    /// Build the context `input` gives: the id of the image.
    /// `auth` is the auth file of the command: the build asks for the
    /// entries of the endpoints of each reference it pulls.  `agents`: the
    /// sockets of the ssh agents of `req.ssh`, in its order.
    pub fn build(
        &self,
        req: &BuildImageRequest,
        input: Input<'_>,
        auth: Option<&velarx_registry::AuthConfig>,
        agents: &[std::path::PathBuf],
        on: &mut dyn FnMut(BuildEvent),
    ) -> anyhow::Result<String> {
        let mut req = req.clone();
        req.ask_credentials = auth.is_some();
        if let Some(p) = req.pull.as_deref().filter(|p| !p.is_empty()) {
            if velarx_proto::buildspec::BuildPull::parse(p).is_none() {
                anyhow::bail!("invalid pull policy `{p}`");
            }
        }
        let broker = if agents.is_empty() {
            None
        } else {
            // (the build asks for each connection to an agent through the
            // broker; the thread ends when the build closes its end)
            let (build_end, ours) = std::os::unix::net::UnixStream::pair()?;
            let agents = agents.to_vec();
            std::thread::Builder::new()
                .name("ssh-broker".into())
                .spawn(move || velarx_wire::buildopts::serve_broker(ours, &agents))?;
            Some(OwnedFd::from(build_end))
        };
        let stdin = if req.stdin {
            Some(rustix::io::dup(rustix::stdio::stdin())?)
        } else {
            None
        };
        // (^C and SIGTERM stop the build as a build asked to stop: its RUN
        // containers end, and it fails.  Taken here, also when the shell
        // that started this process in the background ignores SIGINT)
        let (stop, cancel) = crate::Cancel::new();
        let (mut interrupt, mut terminate) = {
            use tokio::signal::unix::{signal, SignalKind};
            let _in = self.rt.enter();
            (
                signal(SignalKind::interrupt())?,
                signal(SignalKind::terminate())?,
            )
        };
        let signalled = self.signalled.clone();
        self.rt.spawn(async move {
            let signal = tokio::select! {
                _ = interrupt.recv() => libc::SIGINT,
                _ = terminate.recv() => libc::SIGTERM,
            };
            signalled.store(signal, std::sync::atomic::Ordering::Relaxed);
            let _ = stop.send(true);
        });
        let front = self.builder.front.clone();
        let finish = |mut build: front::Build| {
            if let Some(broker) = broker {
                let ids = build.ssh.clone();
                build = build.with_agents(Arc::new(front::BrokerAgents {
                    ids,
                    broker: Arc::new(tokio::sync::Mutex::new(broker)),
                }));
            }
            if let Some(stdin) = stdin {
                build = build.with_stdin(stdin);
            }
            anyhow::Ok(front::cli_events(front.clone(), build, cancel))
        };
        let request = req.clone();
        let started = match input {
            Input::Dirs(dirs) => self.rt.block_on(async {
                let dirs = front::Source::Dirs(dirs);
                finish(front::prepare_build(&front, request, dirs).await?)
            }),
            // The context goes from a thread that writes the tar to the
            // build that reads it as it comes.
            Input::Upload(upload) => {
                let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(16);
                std::thread::scope(|scope| {
                    scope.spawn(move || {
                        let mut out = ChannelWriter(tx.clone());
                        if let Err(e) = upload(&mut out) {
                            let _ = tx.blocking_send(Err(e));
                        }
                    });
                    self.rt.block_on(async {
                        let upload: crate::ByteStream =
                            Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx));
                        let upload = front::Source::Stream(upload);
                        finish(front::prepare_build(&front, request, upload).await?)
                    })
                })
            }
        };
        let mut events = started.map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut image_id = None;
        while let Some(line) = events.blocking_recv() {
            let event: Event = serde_json::from_str(&line)?;
            match event.kind {
                BuildEventKind::Credentials => {
                    let answer = match auth {
                        Some(a) => a
                            .export_for(&event.scopes)
                            .map_err(|e| anyhow::anyhow!("the credentials of the build: {e}"))?,
                        None => Default::default(),
                    };
                    self.builder.front.asks.answer(&event.ask, answer);
                }
                BuildEventKind::Progress => {
                    if let Some(p) = event.progress {
                        on(BuildEvent::Progress(p));
                    }
                }
                BuildEventKind::Step => on(BuildEvent::Step(event.text)),
                BuildEventKind::Platform => on(BuildEvent::Platform(event.text)),
                BuildEventKind::Output => {
                    let output = event.text;
                    on(match event.stream {
                        BuildStream::Stdout => BuildEvent::Run {
                            stderr: false,
                            output,
                        },
                        BuildStream::Stderr => BuildEvent::Run {
                            stderr: true,
                            output,
                        },
                        BuildStream::Report => BuildEvent::Report(output),
                        BuildStream::Step => BuildEvent::Output(output),
                    });
                }
                BuildEventKind::Complete => image_id = Some(event.text),
                BuildEventKind::Error => anyhow::bail!("{}", event.text),
                BuildEventKind::Started => {}
            }
        }
        image_id.ok_or_else(|| anyhow::anyhow!("the build ended without an image"))
    }

    /// The image `name`, none when there is none.
    pub fn image(&self, name: &str) -> anyhow::Result<Option<velarx_proto::workload::ImageRecord>> {
        self.rt.block_on(async {
            let mut conn = connect::connect_checked_via(&self.dial).await?;
            match conn.image_inspect(name).await? {
                Ok(r) => Ok(Some(r.image)),
                Err(velarx_proto::engine::EngineError::NoSuchImage { .. }) => Ok(None),
                Err(e) => Err(e.into()),
            }
        })
    }

    /// The digest of the last instance of the manifest list `name`.
    pub fn last_instance(&self, name: &str) -> anyhow::Result<String> {
        self.rt.block_on(async {
            let mut conn = connect::connect_checked_via(&self.dial).await?;
            let list = conn
                .manifest_inspect(name, true, None, Vec::new())
                .await??;
            list.manifests
                .last()
                .map(|m| m.digest.clone())
                .ok_or_else(|| anyhow::anyhow!("the list {name} has no instance"))
        })
    }

    /// `build --output`: the files of the image, from a container made of
    /// it (never started), in a directory or a tar.
    pub fn export_image(
        &self,
        image: &str,
        output: &velarx_wire::buildopts::Output,
    ) -> anyhow::Result<()> {
        use velarx_wire::buildopts::Output;
        let backend = self.builder.front.builds.backend.clone();
        // (a container of a hold of its own: it goes with the hold,
        // however this ends)
        let hold = self.rt.block_on(backend.hold())?;
        let made = self.rt.block_on(backend.create_container(
            velarx_proto::request::CreateContainerRequest {
                image: image.to_string(),
                command: vec!["true".into()],
                build_hold: Some(hold.name().to_string()),
                ..Default::default()
            },
        ));
        let id = match made {
            Ok(id) => id,
            Err(e) => {
                self.rt.block_on(backend.release(hold))?;
                return Err(e.into());
            }
        };
        let exported = (|| -> anyhow::Result<()> {
            let stream = self
                .rt
                .block_on(<crate::builder::EngineHost as front::Host>::export(
                    &self.builder.host,
                    &id,
                ));
            let stream = stream.map_err(anyhow::Error::msg)?;
            let mut reader = StreamReader {
                rt: &self.rt,
                stream,
                rest: bytes::Bytes::new(),
            };
            match output {
                Output::Tar(None) => super::build::to_stdout(&mut reader, "--output")?,
                _ => output.write(&mut reader, &mut |w| eprintln!("{w}"))?,
            }
            Ok(())
        })();
        let removed = self.rt.block_on(backend.release(hold));
        exported?;
        removed?;
        Ok(())
    }
}

/// The bytes written, to the build that reads them.
struct ChannelWriter(tokio::sync::mpsc::Sender<std::io::Result<bytes::Bytes>>);

impl std::io::Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .blocking_send(Ok(bytes::Bytes::copy_from_slice(buf)))
            .map_err(|_| std::io::Error::other("the build stopped reading the context"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A stream of bytes read on this thread.
struct StreamReader<'a> {
    rt: &'a tokio::runtime::Runtime,
    stream: crate::ByteStream,
    rest: bytes::Bytes,
}

impl std::io::Read for StreamReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use futures::StreamExt;
        while self.rest.is_empty() {
            match self.rt.block_on(self.stream.next()) {
                Some(chunk) => self.rest = chunk?,
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.rest.len());
        buf[..n].copy_from_slice(&self.rest.split_to(n));
        Ok(n)
    }
}
