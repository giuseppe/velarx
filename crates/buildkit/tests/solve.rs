// SPDX-License-Identifier: Apache-2.0
//! A build through BuildKit's API, in this process: a fake buildx (the
//! session it serves on one connection, the control API it calls on
//! another, both in memory) and a fake builder.  What is tried is the
//! library's: the files synced from the session (and its `.dockerignore`),
//! the secret the Dockerfile mounts, the question for credentials answered
//! from the session, the progress as `Status`, and what the `Solve`
//! answers, for buildctl's `Solve` with the `dockerfile.v0` frontend and
//! for buildx's build function through the gateway.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio_stream::StreamExt;
use tonic::codegen::Service;
use tonic::{Request, Response, Status};
use velarx_buildkit::proto::fsutil::types::{packet::PacketType, Packet, Stat};
use velarx_buildkit::proto::moby::buildkit::secrets::v1::{
    secrets_server::{Secrets, SecretsServer},
    GetSecretRequest, GetSecretResponse,
};
use velarx_buildkit::proto::moby::buildkit::v1::{
    control_client::ControlClient, frontend, frontend::llb_bridge_client::LlbBridgeClient,
    Exporter, SolveRequest, StatusRequest,
};
use velarx_buildkit::proto::moby::filesync::v1::{
    auth_server::{Auth, AuthServer},
    file_sync_server::{FileSync, FileSyncServer},
    CredentialsRequest, CredentialsResponse, FetchTokenRequest, FetchTokenResponse,
    GetTokenAuthorityRequest, GetTokenAuthorityResponse, VerifyTokenAuthorityRequest,
    VerifyTokenAuthorityResponse,
};
use velarx_buildkit::{BuildRequest, Builds, Options, Sessions};
use velarx_proto::buildspec::{BuildEvent, BuildEventKind, BuildSecretKind, BuildStream};
use velarx_registry::auth::Credentials;

const DOCKERFILE: &str = "FROM alpine\nRUN --mount=type=secret,id=tok cat /run/secrets/tok\n";

/// The files of the client's directory, a directory before what it holds.
fn tree() -> Vec<(&'static str, Option<&'static str>)> {
    vec![
        (".dockerignore", Some("# not sent\nignored.txt\n")),
        ("Dockerfile", Some(DOCKERFILE)),
        ("a.txt", Some("hello")),
        ("ignored.txt", Some("x")),
        ("sub", None),
        ("sub/b.txt", Some("world")),
    ]
}

/// The client's side of the file sync: fsutil's sender, over [`tree`],
/// the patterns taken as exact paths.
struct Files;

type Packets = Pin<Box<dyn tokio_stream::Stream<Item = Result<Packet, Status>> + Send>>;

#[tonic::async_trait]
impl FileSync for Files {
    type DiffCopyStream = Packets;

    async fn diff_copy(
        &self,
        req: Request<tonic::Streaming<Packet>>,
    ) -> Result<Response<Packets>, Status> {
        let meta = req.metadata();
        let values = |k: &str| -> Vec<String> {
            meta.get_all(k)
                .iter()
                .map(|v| v.to_str().unwrap().to_string())
                .collect()
        };
        assert!(
            matches!(values("dir-name").as_slice(), [d] if d == "context" || d == "dockerfile"),
            "{:?}",
            values("dir-name")
        );
        let (includes, excludes) = (values("include-patterns"), values("exclude-patterns"));
        let sent: Vec<_> = tree()
            .into_iter()
            .filter(|(p, _)| includes.is_empty() || includes.iter().any(|i| i == p))
            .filter(|(p, _)| !excludes.iter().any(|e| e == p))
            .collect();
        let mut incoming = req.into_inner();
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            for (path, content) in &sent {
                let stat = Stat {
                    path: path.to_string(),
                    mode: match content {
                        Some(_) => 0o644,
                        None => (1 << 31) | 0o755,
                    },
                    size: content.map_or(0, |c| c.len() as i64),
                    mod_time: 1_700_000_000_000_000_000,
                    ..Default::default()
                };
                let p = Packet {
                    r#type: PacketType::PacketStat as i32,
                    stat: Some(stat),
                    ..Default::default()
                };
                tx.send(Ok(p)).await.unwrap();
            }
            tx.send(Ok(Packet {
                r#type: PacketType::PacketStat as i32,
                ..Default::default()
            }))
            .await
            .unwrap();
            while let Some(Ok(p)) = incoming.next().await {
                match PacketType::try_from(p.r#type).unwrap() {
                    PacketType::PacketReq => {
                        let content = sent[p.id as usize].1.unwrap();
                        for data in [content.as_bytes().to_vec(), Vec::new()] {
                            let d = Packet {
                                r#type: PacketType::PacketData as i32,
                                id: p.id,
                                data,
                                ..Default::default()
                            };
                            tx.send(Ok(d)).await.unwrap();
                        }
                    }
                    PacketType::PacketFin => {
                        let fin = Packet {
                            r#type: PacketType::PacketFin as i32,
                            ..Default::default()
                        };
                        tx.send(Ok(fin)).await.unwrap();
                        return;
                    }
                    other => panic!("the receiver sent {other:?}"),
                }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    type TarStreamStream = Packets;

    async fn tar_stream(
        &self,
        _: Request<tonic::Streaming<Packet>>,
    ) -> Result<Response<Packets>, Status> {
        Err(Status::unimplemented("tar"))
    }
}

struct Secret;

#[tonic::async_trait]
impl Secrets for Secret {
    async fn get_secret(
        &self,
        req: Request<GetSecretRequest>,
    ) -> Result<Response<GetSecretResponse>, Status> {
        match req.into_inner().id.as_str() {
            "tok" => Ok(Response::new(GetSecretResponse {
                data: b"s3cr3t".to_vec(),
            })),
            _ => Err(Status::not_found("no such secret")),
        }
    }
}

struct Creds;

#[tonic::async_trait]
impl Auth for Creds {
    async fn credentials(
        &self,
        req: Request<CredentialsRequest>,
    ) -> Result<Response<CredentialsResponse>, Status> {
        assert_eq!(req.into_inner().host, "registry-1.docker.io");
        Ok(Response::new(CredentialsResponse {
            username: "u".into(),
            secret: "p".into(),
        }))
    }

    async fn fetch_token(
        &self,
        _: Request<FetchTokenRequest>,
    ) -> Result<Response<FetchTokenResponse>, Status> {
        Err(Status::unimplemented("token"))
    }

    async fn get_token_authority(
        &self,
        _: Request<GetTokenAuthorityRequest>,
    ) -> Result<Response<GetTokenAuthorityResponse>, Status> {
        Err(Status::unimplemented("token"))
    }

    async fn verify_token_authority(
        &self,
        _: Request<VerifyTokenAuthorityRequest>,
    ) -> Result<Response<VerifyTokenAuthorityResponse>, Status> {
        Err(Status::unimplemented("token"))
    }
}

/// What the fake builder saw of a build.
#[derive(Debug, Default)]
struct Seen {
    files: BTreeMap<String, String>,
    containerfile: Option<String>,
    secrets: Vec<(String, String)>,
    tags: Vec<String>,
    answer: Option<BTreeMap<String, Credentials>>,
}

/// A builder that reads its context, asks for credentials once, and
/// makes the image `abc123`.
#[derive(Default)]
struct FakeBuilds {
    seen: Mutex<Seen>,
    answered: Arc<tokio::sync::Notify>,
}

/// The files under `dir`, by their paths, with their contents.
fn files_of(dir: &std::path::Path, prefix: &str, out: &mut BTreeMap<String, String>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = format!("{prefix}{}", e.file_name().to_string_lossy());
        if e.file_type().unwrap().is_dir() {
            files_of(&e.path(), &format!("{name}/"), out);
        } else {
            out.insert(name, std::fs::read_to_string(e.path()).unwrap());
        }
    }
}

#[tonic::async_trait]
impl Builds for FakeBuilds {
    async fn build(
        &self,
        req: BuildRequest,
    ) -> Result<tokio::sync::mpsc::Receiver<BuildEvent>, String> {
        use std::os::fd::AsRawFd;
        {
            let mut seen = self.seen.lock().unwrap();
            let context = req.context.expect("a context");
            let dir = format!("/proc/self/fd/{}", context.as_raw_fd());
            files_of(std::path::Path::new(&dir), "", &mut seen.files);
            seen.containerfile = req.containerfile;
            seen.tags = req.spec.tags.clone();
            for s in &req.spec.secrets {
                assert_eq!(s.kind, BuildSecretKind::Value);
                seen.secrets.push((s.id.clone(), s.source.clone()));
            }
        }
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let answered = self.answered.clone();
        let tags = req.spec.tags;
        tokio::spawn(async move {
            let ev = |kind, step, text: &str| BuildEvent {
                kind,
                step,
                text: text.into(),
                ..Default::default()
            };
            tx.send(ev(BuildEventKind::Started, 2, "")).await.unwrap();
            tx.send(ev(BuildEventKind::Step, 1, "FROM alpine"))
                .await
                .unwrap();
            let answered = answered.notified();
            let mut ask = ev(BuildEventKind::Credentials, 0, "");
            ask.ask = "q1".into();
            ask.scopes = vec!["docker.io/library/alpine".into()];
            tx.send(ask).await.unwrap();
            answered.await;
            tx.send(ev(BuildEventKind::Step, 2, "RUN cat"))
                .await
                .unwrap();
            let mut out = ev(BuildEventKind::Output, 2, "s3cr3t");
            out.stream = BuildStream::Stdout;
            tx.send(out).await.unwrap();
            let mut done = ev(BuildEventKind::Complete, 0, "abc123");
            done.tags = tags;
            tx.send(done).await.unwrap();
        });
        Ok(rx)
    }

    async fn answer(&self, ask: &str, creds: BTreeMap<String, Credentials>) -> Result<(), String> {
        assert_eq!(ask, "q1");
        self.seen.lock().unwrap().answer = Some(creds);
        self.answered.notify_one();
        Ok(())
    }

    async fn prune(&self) -> Result<(Vec<String>, u64), String> {
        Ok((vec!["a".into(), "b".into()], 10))
    }
}

/// The client end of HTTP/2 on a connection, as the clients call it.
#[derive(Clone)]
struct Channel(hyper::client::conn::http2::SendRequest<tonic::body::Body>);

impl Service<http::Request<tonic::body::Body>> for Channel {
    type Response = http::Response<hyper::body::Incoming>;
    type Error = hyper::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        Box::pin(self.0.send_request(req))
    }
}

async fn client_of(io: tokio::io::DuplexStream) -> Channel {
    let (send, conn) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(io),
    )
    .await
    .unwrap();
    tokio::spawn(conn);
    Channel(send)
}

fn origin() -> http::Uri {
    http::Uri::from_static("http://buildkit")
}

/// The fake buildx and the builder, connected: the control client and
/// the fake builds.
async fn connected(work: &std::path::Path, session: &str) -> (Channel, Arc<FakeBuilds>) {
    let sessions = Sessions::new(Options {
        work_dir: work.to_path_buf(),
        session_wait: std::time::Duration::from_secs(30),
        max_context: 1 << 20,
    });
    let builds = Arc::new(FakeBuilds::default());
    // the session: the client serves, the builder calls
    let (client_end, builder_end) = tokio::io::duplex(1 << 16);
    let routes = tonic::service::Routes::new(FileSyncServer::new(Files))
        .add_service(SecretsServer::new(Secret))
        .add_service(AuthServer::new(Creds));
    tokio::spawn(async move {
        let svc = hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
            let mut routes = routes.clone();
            async move { routes.call(req.map(tonic::body::Body::new)).await }
        });
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(hyper_util::rt::TokioIo::new(client_end), svc)
            .await;
    });
    let headers = BTreeMap::from([
        (
            "x-docker-expose-session-uuid".to_string(),
            vec![session.to_string()],
        ),
        (
            "x-docker-expose-session-grpc-method".to_string(),
            vec![
                "/moby.filesync.v1.FileSync/DiffCopy".to_string(),
                "/moby.buildkit.secrets.v1.Secrets/GetSecret".to_string(),
                "/moby.filesync.v1.Auth/Credentials".to_string(),
            ],
        ),
    ]);
    let s = sessions.clone();
    tokio::spawn(async move { velarx_buildkit::serve_session(builder_end, &headers, &s).await });
    // the control API: the client calls, the builder serves
    let (client_end, builder_end) = tokio::io::duplex(1 << 16);
    let b: Arc<dyn Builds> = builds.clone();
    tokio::spawn(async move {
        velarx_buildkit::serve_control(builder_end, &BTreeMap::new(), &sessions, b).await
    });
    (client_of(client_end).await, builds)
}

fn exporter() -> Exporter {
    Exporter {
        r#type: "moby".into(),
        attrs: HashMap::from([("name".to_string(), "img:1".to_string())]),
    }
}

/// A call of the build function of the build `r2`.
fn call<T>(m: T) -> Request<T> {
    let mut r = Request::new(m);
    r.metadata_mut().insert("buildid", "r2".parse().unwrap());
    r
}

/// What the build was given and what it told, after a build.
async fn check(
    builds: &FakeBuilds,
    status: Vec<velarx_buildkit::proto::moby::buildkit::v1::StatusResponse>,
) {
    let seen = builds.seen.lock().unwrap();
    assert_eq!(
        seen.files,
        BTreeMap::from([
            (
                ".dockerignore".to_string(),
                "# not sent\nignored.txt\n".to_string()
            ),
            ("Dockerfile".to_string(), DOCKERFILE.to_string()),
            ("a.txt".to_string(), "hello".to_string()),
            ("sub/b.txt".to_string(), "world".to_string()),
        ])
    );
    assert_eq!(seen.containerfile.as_deref(), Some(DOCKERFILE));
    assert_eq!(seen.secrets, [("tok".to_string(), "czNjcjN0".to_string())]);
    assert_eq!(seen.tags, ["img:1"]);
    assert_eq!(
        seen.answer,
        Some(BTreeMap::from([(
            "docker.io/library/alpine".to_string(),
            Credentials::basic("u", "p")
        )]))
    );
    let names: Vec<String> = status
        .iter()
        .flat_map(|s| s.vertexes.iter())
        .filter(|v| v.completed.is_none())
        .map(|v| v.name.clone())
        .collect();
    assert_eq!(names, ["[1/2] FROM alpine", "[2/2] RUN cat"]);
    let logs: Vec<u8> = status
        .iter()
        .flat_map(|s| s.logs.iter())
        .flat_map(|l| l.msg.clone())
        .collect();
    assert_eq!(logs, b"s3cr3t\n");
    let last = status.last().unwrap();
    assert!(last.vertexes[0].completed.is_some() && last.vertexes[0].error.is_empty());
}

#[tokio::test]
async fn buildctl_solves_with_the_dockerfile_frontend() {
    let work = tempfile::tempdir().unwrap();
    let (channel, builds) = connected(work.path(), "s1").await;
    let mut control = ControlClient::with_origin(channel, origin());
    let mut status = control.clone();
    let status = tokio::spawn(async move {
        let mut stream = status
            .status(StatusRequest { r#ref: "r1".into() })
            .await
            .unwrap()
            .into_inner();
        let mut all = Vec::new();
        while let Some(m) = stream.next().await {
            all.push(m.unwrap());
        }
        all
    });
    let answer = control
        .solve(SolveRequest {
            r#ref: "r1".into(),
            session: "s1".into(),
            frontend: "dockerfile.v0".into(),
            exporters: vec![exporter()],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        answer.exporter_response["containerimage.digest"],
        "sha256:abc123"
    );
    assert_eq!(answer.exporter_response["image.name"], "img:1");
    check(&builds, status.await.unwrap()).await;
    // the temporary directory of the build is gone
    assert_eq!(std::fs::read_dir(work.path()).unwrap().count(), 0);
    // the cache
    let pruned: Vec<_> = control
        .prune(velarx_buildkit::proto::moby::buildkit::v1::PruneRequest::default())
        .await
        .unwrap()
        .into_inner()
        .collect::<Vec<_>>()
        .await;
    let sizes: Vec<i64> = pruned.into_iter().map(|r| r.unwrap().size).collect();
    assert_eq!(sizes, [10, 0]);
    // what velarx does not build
    let refused = control
        .solve(SolveRequest {
            r#ref: "r9".into(),
            session: "s1".into(),
            frontend: "gateway.v0".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unimplemented);
}

#[tokio::test]
async fn buildx_builds_through_the_gateway() {
    let work = tempfile::tempdir().unwrap();
    let (channel, builds) = connected(work.path(), "s2").await;
    let mut control = ControlClient::with_origin(channel.clone(), origin());
    let mut status = control.clone();
    let status = tokio::spawn(async move {
        let mut stream = status
            .status(StatusRequest { r#ref: "r2".into() })
            .await
            .unwrap()
            .into_inner();
        let mut all = Vec::new();
        while let Some(m) = stream.next().await {
            all.push(m.unwrap());
        }
        all
    });
    // the build function of the client, which names its build
    let function = tokio::spawn(async move {
        let mut bridge = LlbBridgeClient::with_origin(channel, origin());
        let pong = bridge
            .ping(call(frontend::PingRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert!(pong
            .frontend_api_caps
            .iter()
            .any(|c| c.id == "return" && c.enabled));
        let solved = bridge
            .solve(call(frontend::SolveRequest {
                frontend: "dockerfile.v0".into(),
                frontend_opt: HashMap::from([("filename".to_string(), "Dockerfile".to_string())]),
                allow_result_return: true,
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let result = solved.result.unwrap();
        bridge
            .r#return(call(frontend::ReturnRequest {
                result: Some(result),
                error: None,
            }))
            .await
            .unwrap();
    });
    let answer = control
        .solve(SolveRequest {
            r#ref: "r2".into(),
            session: "s2".into(),
            exporters: vec![exporter()],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    function.await.unwrap();
    assert_eq!(
        answer.exporter_response["containerimage.digest"],
        "sha256:abc123"
    );
    assert_eq!(answer.exporter_response["image.name"], "img:1");
    check(&builds, status.await.unwrap()).await;
}
