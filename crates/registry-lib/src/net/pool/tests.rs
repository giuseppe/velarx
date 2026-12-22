// SPDX-License-Identifier: Apache-2.0
//! The tests of the pool, and the helpers other tests of the crate use: a pool
//! whose workers are scripted.

use super::spawn::{describe_stop, keep_tail};
use super::*;
use crate::net::proto::{
    json, parse, read_bytes, read_header, write_frame, ChunkSpec, Done, ErrorKind, ErrorMsg, Kind,
    Request,
};
use bytes::Bytes;
use std::process::Stdio;
use std::time::Duration;
use tokio::net::UnixStream;
use tokio::process::Command;
use velarx_content::pull::ranges::{Piece, RangesError};
use velarx_types::digest::Algorithm;

/// A spawner of nothing: the pools of these tests start no worker.
fn spawner() -> Arc<Spawner> {
    static NONE: std::sync::OnceLock<Arc<Spawner>> = std::sync::OnceLock::new();
    NONE.get_or_init(|| {
        Arc::new(Spawner::start_beside_idle_threads(Vec::new(), |_| Ok(())).unwrap())
    })
    .clone()
}

/// `[pull] require_userns` is the policy of the pool it confines and of
/// the pools that hold its credentials, not of the other pools.
#[test]
fn the_pools_of_the_credentials_require_a_user_namespace_too() {
    let required = |p: &Pool| p.require_userns.load(std::sync::atomic::Ordering::Relaxed);
    let spec = endpoint("registry.example");
    let pool = Pool::new_brokered(spawner(), Vec::new(), vec![Some(spec)], 1);
    let other = Pool::new(spawner(), Vec::new(), 1);
    // (no limits: no cgroup is made for the workers)
    let config = velarx_config::PullConfig {
        require_userns: true,
        memory_max_mib: 0,
        memory_high_mib: 0,
        pids_max: 0,
        ..Default::default()
    };
    pool.confine(&config);
    assert!(required(&pool));
    let auth: Vec<_> = pool.auth.iter().flatten().collect();
    assert!(!auth.is_empty());
    assert!(auth.iter().all(|p| required(p)));
    assert!(!required(&other));
}

#[tokio::test]
async fn a_worker_gets_only_what_is_brokered() {
    // no worker is started: these are refused before
    let pool = Pool::new_brokered(spawner(), Vec::new(), vec![None], 1);
    let ask = |body: &str| {
        let pool = pool.clone();
        let body = body.to_string();
        async move {
            pool.answer_auth(body.as_bytes())
                .await
                .error
                .unwrap_or_default()
        }
    };
    assert_eq!(ask("not json").await, "invalid authorization request");
    assert_eq!(
        ask(r#"{"endpoint":0,"actions":"pull,push","refresh":false}"#).await,
        "only pulls are brokered"
    );
    assert_eq!(
        ask(r#"{"endpoint":0,"actions":"pull","refresh":false}"#).await,
        "not a brokered endpoint"
    );
    assert_eq!(
        ask(r#"{"endpoint":7,"actions":"pull","refresh":false}"#).await,
        "not a brokered endpoint"
    );
}
use crate::net::proto::write_data;
use tokio::io::AsyncReadExt;

/// A pool with one idle worker that is a task of the test: it reads the
/// request and runs `script` on the socket.
pub(crate) async fn pool_with<F, Fut>(script: F) -> Arc<Pool>
where
    F: FnOnce(UnixStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let pool = Pool::new(spawner(), Vec::new(), 2);
    let (mine, theirs) = UnixStream::pair().unwrap();
    tokio::spawn(async move {
        let mut theirs = theirs;
        let h = read_header(&mut theirs, 0).await.unwrap();
        read_bytes(&mut theirs, h.json_len).await.unwrap();
        script(theirs).await;
    });
    pool.idle.lock().unwrap().push(Conn {
        stream: mine,
        worker: None,
        tail: Arc::default(),
        kills_before: 0,
        ports: pool.ports.lock().unwrap().open.clone(),
    });
    pool
}

pub(crate) fn reply() -> Vec<u8> {
    b"{}".to_vec()
}

/// The frames a worker sends for a request: its data, then its reply or
/// error.
pub(crate) type Frames = Vec<(Kind, Vec<u8>, Vec<u8>)>;

/// A pool with one idle worker, a task of the test, that answers each
/// request with the frames `answer` makes of it; the requests it got
/// are kept.
pub(crate) async fn pool_answering(
    answer: impl Fn(&Request) -> Frames + Send + 'static,
) -> (Arc<Pool>, Arc<Mutex<Vec<Request>>>) {
    let pool = Pool::new(spawner(), Vec::new(), 2);
    let (mine, theirs) = UnixStream::pair().unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    tokio::spawn(async move {
        let mut w = theirs;
        while let Ok(h) = read_header(&mut w, 0).await {
            let json = read_bytes(&mut w, h.json_len).await.unwrap();
            let request: Request = parse(&json).unwrap();
            let frames = answer(&request);
            seen.lock().unwrap().push(request);
            for (kind, json, payload) in frames {
                write_data(&mut w, kind, &json, 0, 0, &payload)
                    .await
                    .unwrap();
            }
        }
    });
    pool.idle.lock().unwrap().push(Conn {
        stream: mine,
        worker: None,
        tail: Arc::default(),
        kills_before: 0,
        ports: pool.ports.lock().unwrap().open.clone(),
    });
    (pool, asked)
}

pub(crate) const INDEX: &[u8] = br#"{"schemaVersion":2,"manifests":[]}"#;

pub(crate) fn data_and_reply(body: &[u8], reply: &[u8]) -> Frames {
    vec![
        (Kind::Data, Vec::new(), body.to_vec()),
        (Kind::Reply, reply.to_vec(), Vec::new()),
    ]
}

/// A registry that serves the endpoint gives its listing, and the tag
/// schema is not read.
#[tokio::test]
async fn test_the_referrers_of_a_registry_that_serves_them() {
    let (pool, asked) = pool_answering(|r| match r {
        Request::Referrers { .. } => data_and_reply(INDEX, br#"{"served":true}"#),
        other => panic!("unexpected {other:?}"),
    })
    .await;
    let listing = pool
        .referrers(&crate::sha256(b"m"), "application/x-sig", 10)
        .await
        .unwrap();
    assert_eq!(&listing.index.unwrap()[..], INDEX);
    assert_eq!(asked.lock().unwrap().len(), 1);
}

/// A registry without the endpoint is read by the index of the tag
/// schema, and asked for the endpoint again by the next call.  The tag
/// of a sha512 is cut to 64 digits.
#[tokio::test]
async fn test_the_referrers_of_a_registry_without_the_endpoint_are_in_a_tag() {
    let (pool, asked) = pool_answering(|r| match r {
        Request::Referrers { .. } => {
            vec![(Kind::Reply, br#"{"served":false}"#.to_vec(), Vec::new())]
        }
        Request::Manifest { .. } => data_and_reply(INDEX, &reply()),
        other => panic!("unexpected {other:?}"),
    })
    .await;
    let first = crate::sha256(b"m");
    let listing = pool.referrers(&first, "t", 10).await.unwrap();
    assert_eq!(&listing.index.unwrap()[..], INDEX);
    let second = Digest::of(Algorithm::Sha512, b"m");
    let listing = pool.referrers(&second, "t", 10).await.unwrap();
    assert_eq!(&listing.index.unwrap()[..], INDEX);
    let asked = asked.lock().unwrap();
    let kinds: Vec<String> = asked
        .iter()
        .map(|r| match r {
            Request::Referrers { .. } => "endpoint".into(),
            Request::Manifest { reference } => reference.clone(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(kinds.len(), 4, "{kinds:?}");
    assert_eq!(kinds[0], "endpoint");
    assert_eq!(kinds[1], format!("sha256-{}", first.hex()));
    assert_eq!(kinds[2], "endpoint");
    assert_eq!(kinds[3], format!("sha512-{}", &second.hex()[..64]));
}

/// A pool is kept for the next pull: a registry that did not serve the
/// endpoint once (an error page of a proxy, a registry being upgraded)
/// is asked again, and what it serves then is found.
#[tokio::test]
async fn test_a_kept_pool_asks_the_endpoint_again() {
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let (pool, _) = pool_answering(move |r| match r {
        Request::Referrers { .. } => {
            if asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                vec![(Kind::Reply, br#"{"served":false}"#.to_vec(), Vec::new())]
            } else {
                data_and_reply(INDEX, br#"{"served":true}"#)
            }
        }
        Request::Manifest { .. } => vec![(
            Kind::Error,
            br#"{"kind":"missing","status":404,"message":"no"}"#.to_vec(),
            Vec::new(),
        )],
        other => panic!("unexpected {other:?}"),
    })
    .await;
    let digest = crate::sha256(b"m");
    let first = pool.referrers(&digest, "t", 10).await.unwrap();
    assert!(first.index.is_none());
    let second = pool.referrers(&digest, "t", 10).await.unwrap();
    assert_eq!(&second.index.unwrap()[..], INDEX);
}

/// The subject a registry says it indexed a manifest under comes with
/// the reply of the put.
#[tokio::test]
async fn test_the_subject_of_a_manifest_put_comes_with_its_reply() {
    let body = b"{\"schemaVersion\":2}".to_vec();
    let ours = Digest::of(Algorithm::Sha256, &body);
    let subject = crate::sha256(b"the subject");
    for said in [Some(subject), None] {
        let reply = serde_json::json!({"digest": ours, "subject": said}).to_string();
        let pool = pool_with(move |mut w| async move {
            // (the manifest the daemon sends, then the reply)
            let h = read_header(&mut w, 1 << 20).await.unwrap();
            read_bytes(&mut w, h.payload_len).await.unwrap();
            write_frame(&mut w, Kind::Reply, reply.as_bytes(), &[])
                .await
                .unwrap();
        })
        .await;
        let (got, subject) = pool
            .put_manifest(
                "v1",
                "application/vnd.oci.image.manifest.v1+json",
                Bytes::from(body.clone()),
                Algorithm::Sha256,
            )
            .await
            .unwrap();
        assert_eq!((got, subject), (ours, said));
    }
}

/// No tag either: no index.
#[tokio::test]
async fn test_a_registry_with_no_referrers_at_all_gives_no_index() {
    let (pool, _) = pool_answering(|r| match r {
        Request::Referrers { .. } => {
            vec![(Kind::Reply, br#"{"served":false}"#.to_vec(), Vec::new())]
        }
        _ => vec![(
            Kind::Error,
            br#"{"kind":"missing","status":404,"message":"no"}"#.to_vec(),
            Vec::new(),
        )],
    })
    .await;
    let listing = pool.referrers(&crate::sha256(b"m"), "t", 10).await.unwrap();
    assert!(listing.index.is_none());
}

/// An error with data is not a frame the worker's stream survives: the
/// worker is not kept for the next request, whose frames would be the
/// data's.
#[tokio::test]
async fn a_worker_whose_error_has_data_is_not_kept() {
    let (pool, _) = pool_answering(|_| {
        vec![(
            Kind::Error,
            br#"{"kind":"missing","status":404,"message":"no"}"#.to_vec(),
            b"left over".to_vec(),
        )]
    })
    .await;
    assert!(pool.tags(10).await.is_err());
    assert!(pool.idle.lock().unwrap().is_empty());
}

/// The workers a pool warms are counted until their task ends: a task
/// that is dropped (the runtime ends) does not leave the pool thinking
/// that workers are on their way.
#[test]
fn a_dropped_warm_up_is_not_counted_any_more() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let pool = Pool::new(spawner(), Vec::new(), 1);
    // (no slot is free: the task waits for one)
    let slot = pool.slots.clone().try_acquire_owned().unwrap();
    // (the task is spawned, never polled)
    rt.block_on(async { pool.warm(1) });
    let warming = || pool.warming.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(warming(), 1);
    drop(rt);
    assert_eq!(warming(), 0);
    drop(slot);
}

/// A warm-up takes the idle worker that was there when it waited for its
/// slot, and only then: with a slot free it makes its own worker (here
/// there is none to make: the spawner starts nothing).
#[tokio::test]
async fn a_warm_up_that_waited_finds_the_worker_that_went_idle() {
    let idle = || {
        let (mine, _theirs) = UnixStream::pair().unwrap();
        Conn {
            stream: mine,
            worker: None,
            tail: Arc::default(),
            kills_before: 0,
            ports: Vec::new(),
        }
    };
    let pool = Pool::new(spawner(), Vec::new(), 1);
    pool.idle.lock().unwrap().push(idle());
    assert!(pool.warm_one().await.is_err(), "a slot was free");
    let slot = pool.slots.clone().try_acquire_owned().unwrap();
    let waiting = tokio::spawn({
        let pool = pool.clone();
        async move { pool.warm_one().await }
    });
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished());
    drop(slot);
    waiting.await.unwrap().unwrap();
}

/// A worker whose reply does not fit its data, or an endpoint that fails
/// (a proxy's 500), is not believed: the index tagged with the digest is
/// read, which holds what Velarx wrote there.
#[tokio::test]
async fn test_a_listing_that_fails_or_does_not_match_its_reply_falls_back_to_the_tag() {
    let failing = vec![(
        Kind::Error,
        br#"{"kind":"failed","status":500,"message":"proxy"}"#.to_vec(),
        Vec::new(),
    )];
    for (frames, what) in [
        (
            data_and_reply(INDEX, br#"{"served":false}"#),
            "data and not served",
        ),
        (
            vec![(Kind::Reply, br#"{"served":true}"#.to_vec(), Vec::new())],
            "served and no data",
        ),
        (failing, "a failure"),
    ] {
        let (pool, asked) = pool_answering(move |r| match r {
            Request::Referrers { .. } => frames.clone(),
            Request::Manifest { .. } => data_and_reply(INDEX, &reply()),
            other => panic!("unexpected {other:?}"),
        })
        .await;
        let digest = crate::sha256(b"m");
        let listing = pool.referrers(&digest, "t", 10).await.unwrap();
        assert_eq!(&listing.index.unwrap()[..], INDEX, "{what}");
        assert!(
            matches!(&asked.lock().unwrap()[1], Request::Manifest { reference } if *reference == format!("sha256-{}", digest.hex())),
            "{what}"
        );
    }
}

#[tokio::test]
async fn test_a_worker_that_sends_more_than_asked_is_refused_and_not_reused() {
    let pool = pool_with(|mut w| async move {
        write_data(&mut w, Kind::Data, &[], 0, 0, &[7u8; 100])
            .await
            .unwrap();
        write_frame(&mut w, Kind::Reply, &reply(), &[])
            .await
            .unwrap();
    })
    .await;
    let err = pool
        .blob(&crate::sha256(b"aa"), 10, &mut |_| Ok(()))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("pull worker"), "{err}");
    assert!(
        pool.idle.lock().unwrap().is_empty(),
        "a bad worker is killed"
    );
}

/// A worker that fails in the middle of an upload ends the push, and
/// the daemon stops sending; a reply before the data ended is refused.
#[tokio::test]
async fn test_a_failed_upload_stops_the_push() {
    let pool = pool_with(|mut w| async move {
        let e = br#"{"kind":"failed","status":null,"message":"PATCH refused"}"#;
        write_frame(&mut w, Kind::Error, e, &[]).await.unwrap();
    })
    .await;
    let mut next = |_at: u64| {
        Box::pin(async { Ok(Bytes::from(vec![1u8; 1024])) })
            as futures::future::BoxFuture<'static, std::io::Result<Bytes>>
    };
    let err = pool
        .upload(&crate::sha256(b"aa"), 1 << 30, 1 << 20, &mut next)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("PATCH refused"), "{err}");
    assert!(pool.idle.lock().unwrap().is_empty());
    let pool = pool_with(|mut w| async move {
        write_frame(&mut w, Kind::Reply, b"{}", &[]).await.unwrap();
    })
    .await;
    let err = pool
        .upload(&crate::sha256(b"aa"), 1 << 30, 1 << 20, &mut next)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("before the data ended"), "{err}");
    // More than the announced size from the daemon's side: refused
    // before it is sent.
    let pool = pool_with(|_w| std::future::pending::<()>()).await;
    let mut big = |_at: u64| {
        Box::pin(async { Ok(Bytes::from(vec![1u8; 100])) })
            as futures::future::BoxFuture<'static, std::io::Result<Bytes>>
    };
    let err = pool
        .upload(&crate::sha256(b"aa"), 50, 1 << 20, &mut big)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not the 50 bytes"), "{err}");
}

#[tokio::test]
async fn test_a_url_comes_in_order_and_whole() {
    let pool = pool_with(|mut w| async move {
        write_data(&mut w, Kind::Data, &[], 0, 0, b"hel")
            .await
            .unwrap();
        write_data(&mut w, Kind::Data, &[], 0, 3, b"lo")
            .await
            .unwrap();
        let t = br#"{"size":5,"last_modified":"Wed, 21 Oct 2015 07:28:00 GMT"}"#;
        write_frame(&mut w, Kind::Reply, t, &[]).await.unwrap();
    })
    .await;
    let mut got = Vec::new();
    let t = pool
        .url("http://x/y", 10, &mut |b| {
            got.extend_from_slice(b);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!((got.as_slice(), t.size), (&b"hello"[..], 5));
    assert!(t.last_modified.is_some());
    // Out of order, or a size that is not what came: refused.
    for (second, size) in [(4u64, 5u64), (3, 6)] {
        let pool = pool_with(move |mut w| async move {
            write_data(&mut w, Kind::Data, &[], 0, 0, b"hel")
                .await
                .unwrap();
            write_data(&mut w, Kind::Data, &[], 0, second, b"lo")
                .await
                .unwrap();
            let t = format!("{{\"size\":{size}}}");
            write_frame(&mut w, Kind::Reply, t.as_bytes(), &[])
                .await
                .unwrap();
        })
        .await;
        assert!(pool.url("http://x/y", 10, &mut |_| Ok(())).await.is_err());
    }
    // More than the limit: refused.
    let pool = pool_with(|mut w| async move {
        write_data(&mut w, Kind::Data, &[], 0, 0, &[1u8; 20])
            .await
            .unwrap();
    })
    .await;
    assert!(pool.url("http://x/y", 10, &mut |_| Ok(())).await.is_err());
}

#[tokio::test]
async fn test_a_good_worker_goes_back_to_the_pool() {
    let pool = pool_with(|mut w| async move {
        write_data(&mut w, Kind::Data, &[], 0, 0, b"manifest")
            .await
            .unwrap();
        write_frame(&mut w, Kind::Reply, &reply(), &[])
            .await
            .unwrap();
    })
    .await;
    let (body, digest) = pool.manifest("latest", 100).await.unwrap();
    assert_eq!(&body[..], b"manifest");
    // The digest is the one of the bytes, whatever the worker says.
    assert_eq!(digest, crate::sha256(b"manifest"));
    assert_eq!(pool.idle.lock().unwrap().len(), 1);
}

/// The workers of a pool that is dropped end, though their parent is
/// the spawner and not the process of the pool.
#[test]
fn the_workers_of_a_dropped_pool_end() {
    velarx_base::testing::in_child(|| {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("worker");
        velarx_base::testing::write_script(&exe, "exec sleep 60");
        let spawner =
            Arc::new(Spawner::start(vec![worker_program(&exe).unwrap()], |_| Ok(())).unwrap());
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let pool = Pool::new(spawner, Vec::new(), 1);
                let conn = pool.spawn().await.unwrap();
                let pid = conn.worker.as_ref().unwrap().pid as i32;
                let held = velarx_sys::pidfd::open(pid).unwrap();
                pool.idle.lock().unwrap().push(conn);
                drop(pool);
                assert!(
                    velarx_sys::pidfd::wait_exit(&held, Duration::from_secs(10)).unwrap(),
                    "the worker runs on"
                );
            });
    });
}

/// The frame of a worker that was refused `port`.
fn port_refused(port: u16) -> Vec<u8> {
    json(&ErrorMsg {
        kind: ErrorKind::Port,
        status: None,
        port: Some(port),
        endpoint: Some(0),
        confined: false,
        message: format!("error sending request for url (https://registry.example:{port}/)"),
        notices: Default::default(),
    })
    .unwrap()
}

/// The ports a pool opens on the word of its workers: not one below 1024,
/// not one the worker had, two for each endpoint, those of its hints
/// counted.
#[test]
fn test_the_pool_opens_two_ports_from_1024_for_each_endpoint() {
    use velarx_registry::hints::{Auth, Hint};
    use velarx_xchg_core::Port;
    let pool = Pool::new(spawner(), vec![endpoint("registry.example")], 1);
    let opened = |p: &Pool| p.ports.lock().unwrap().opened.clone();
    assert!(pool.open_port(22, false, 0) == Port::Refused);
    assert!(pool.open_port(1023, false, 0) == Port::Refused);
    assert!(pool.open_port(9000, true, 0) == Port::Refused);
    assert_eq!(opened(&pool), [0]);
    assert!(pool.open_port(9000, false, 0) == Port::Open);
    assert!(pool.open_port(9000, false, 0) == Port::Again);
    assert!(pool.open_port(5001, false, 0) == Port::Open);
    assert!(pool.open_port(9001, false, 0) == Port::Refused);
    assert_eq!(opened(&pool), [2]);
    let ports = pool.ports.lock().unwrap().open.clone();
    assert!(ports.contains(&9000) && ports.contains(&5001) && !ports.contains(&9001));

    // each endpoint has two: a mirror does not use up the registry's
    let two = Pool::new(
        spawner(),
        vec![endpoint("mirror.example"), endpoint("registry.example")],
        1,
    );
    let by = |endpoint: usize, from: u16| {
        (from..from + 5)
            .filter(|p| two.open_port(*p, false, endpoint) == Port::Open)
            .count()
    };
    assert_eq!(by(0, 9000), 2);
    assert_eq!(by(1, 9100), 2);
    assert_eq!(opened(&two), [2, 2]);

    // the ports of its hints are two of them
    let mut told = endpoint("registry.example");
    told.hint = Some(Hint {
        transport: "https".into(),
        auth: Auth::Bearer {
            realm: "https://auth.example:5001/token".into(),
            service: None,
        },
        cdn: Some("cdn.example:9000".into()),
    });
    let hinted = Pool::new(spawner(), vec![told], 1);
    assert_eq!(opened(&hinted), [2]);
    assert!(hinted.open_port(9100, false, 0) == Port::Refused);
}

/// A worker that is refused a port the pool does not open gets the request
/// sent again to a worker that asks for no port: here none can be started,
/// and nothing is opened.
#[tokio::test]
async fn test_a_port_below_1024_goes_on_without_it() {
    let pool = pool_with(|mut w| async move {
        write_frame(&mut w, Kind::Error, &port_refused(22), &[])
            .await
            .unwrap();
    })
    .await;
    let mut x = pool.begin(&Request::Tags, 0, 0).await.unwrap();
    let Err(Failure::Error(e)) = x.next().await else {
        panic!("not an error");
    };
    // (the spawner of these tests starts nothing: the error is that of
    // starting the worker that asks for no port)
    assert!(e.to_string().contains("pull worker"), "{e}");
    assert_eq!(pool.ports.lock().unwrap().opened, [0]);
    assert!(!pool.ports.lock().unwrap().open.contains(&22));
    // (the worker that was refused ended its request and is kept)
    assert_eq!(pool.idle.lock().unwrap().len(), 1);
}

fn confined_error(message: &str, confined: bool) -> Vec<u8> {
    json(&ErrorMsg {
        kind: ErrorKind::Failed,
        status: None,
        port: None,
        endpoint: None,
        confined,
        message: message.to_string(),
        notices: Default::default(),
    })
    .unwrap()
}

/// A worker that asks for none of the refused ports and fails: the user is
/// told the rule when the kernel refused the connection, not when a
/// registry says "permission denied".
#[tokio::test]
async fn test_only_a_connection_the_kernel_refused_is_told_as_the_rule() {
    for (confined, rule) in [(true, true), (false, false)] {
        let pool = pool_with(move |mut w| async move {
            let e = confined_error("Permission denied on resource", confined);
            write_frame(&mut w, Kind::Error, &e, &[]).await.unwrap();
        })
        .await;
        let mut x = pool.begin(&Request::Tags, 0, 0).await.unwrap();
        x.plain = Some(super::exchange::Denied {
            ports: vec![22],
            why: "refused".into(),
        });
        let Err(Failure::Error(e)) = x.next().await else {
            panic!("not an error");
        };
        let e = e.to_string();
        assert_eq!(e.contains("two ports from 1024 on"), rule, "{e}");
        assert!(e.contains("refused") == rule, "{e}");
    }
}

/// The refusal of the port of a token service is told as the rule, by a
/// login and by an authorization, not as the bare error of the system.
#[tokio::test]
async fn test_a_token_service_port_that_is_refused_is_told_as_the_rule() {
    let pool = pool_with(|mut w| async move {
        let r = json(&crate::net::proto::LoginReply {
            failure: Some("Permission denied (os error 13)".into()),
            unauthorized: false,
            confined: true,
        })
        .unwrap();
        write_frame(&mut w, Kind::Reply, &r, &[]).await.unwrap();
    })
    .await;
    let access = velarx_registry::auth::RegistryAccess::default();
    let e = pool
        .login("registry.example", &access, true)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("two ports from 1024 on"), "{e}");

    let pool = pool_with(|mut w| async move {
        let r = json(&crate::net::proto::AuthReply {
            error: Some("Permission denied (os error 13)".into()),
            confined: true,
            ..Default::default()
        })
        .unwrap();
        write_frame(&mut w, Kind::Reply, &r, &[]).await.unwrap();
    })
    .await;
    let ask = velarx_registry::client::AuthAsk {
        actions: "pull".into(),
        refresh: false,
        refused: None,
        bearer: None,
        wait: true,
    };
    let reply = pool.authorize(&ask).await.unwrap();
    assert!(
        reply.error.unwrap().contains("two ports from 1024 on"),
        "the rule"
    );
}

/// A port that is opened is for a new worker that gets the request: here
/// there is none to start, so the error is that of starting it, not the
/// refusal.
#[tokio::test]
async fn test_a_port_that_is_opened_is_for_a_new_worker() {
    let pool = pool_with(|mut w| async move {
        write_frame(&mut w, Kind::Error, &port_refused(9000), &[])
            .await
            .unwrap();
    })
    .await;
    let mut x = pool.begin(&Request::Tags, 0, 0).await.unwrap();
    let Err(Failure::Error(e)) = x.next().await else {
        panic!("not an error");
    };
    assert!(!e.to_string().contains("two ports from 1024 on"), "{e}");
    assert!(pool.ports.lock().unwrap().open.contains(&9000));
}

/// After data of the request was given to the caller it is not sent again:
/// the refusal is the error and the pool opens nothing.
#[tokio::test]
async fn test_a_request_is_not_sent_again_after_its_data() {
    let pool = pool_with(|mut w| async move {
        write_data(&mut w, Kind::Data, &[], 0, 0, b"abc")
            .await
            .unwrap();
        write_frame(&mut w, Kind::Error, &port_refused(9000), &[])
            .await
            .unwrap();
    })
    .await;
    let mut x = pool.begin(&Request::Tags, 16, 16).await.unwrap();
    assert!(matches!(x.next().await, Ok(Event::Data { .. })));
    assert_eq!(x.payload().await.unwrap(), b"abc");
    let Err(Failure::Error(e)) = x.next().await else {
        panic!("not an error");
    };
    assert!(e.to_string().contains("two ports from 1024 on"), "{e}");
    assert_eq!(pool.ports.lock().unwrap().opened, [0]);
}

/// A manifest put that is refused a port is sent again, its body is held:
/// here no worker can be started, so the error is that of starting it, and
/// the port is open.
#[tokio::test]
async fn test_a_manifest_put_is_sent_again_for_a_port() {
    let pool = pool_with(|mut w| async move {
        write_frame(&mut w, Kind::Error, &port_refused(9000), &[])
            .await
            .unwrap();
    })
    .await;
    let e = pool
        .put_manifest(
            "latest",
            "application/vnd.oci.image.manifest.v1+json",
            Bytes::from_static(b"{}"),
            Algorithm::Sha256,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(!e.contains("two ports from 1024 on"), "{e}");
    assert!(pool.ports.lock().unwrap().open.contains(&9000));
}

/// An idle worker that was started without a port the pool has by now is
/// not used.
#[tokio::test]
async fn test_an_idle_worker_without_a_port_of_the_pool_is_not_used() {
    let pool = Pool::new(spawner(), Vec::new(), 1);
    let idle = |ports: Vec<u16>| {
        let (mine, _theirs) = UnixStream::pair().unwrap();
        Conn {
            stream: mine,
            worker: None,
            tail: Arc::default(),
            kills_before: 0,
            ports,
        }
    };
    let have = pool.ports.lock().unwrap().open.clone();
    pool.idle.lock().unwrap().push(idle(have.clone()));
    assert!(pool.idle_worker().is_some());
    pool.idle.lock().unwrap().push(idle(have));
    assert!(pool.open_port(9000, false, 0) == velarx_xchg_core::Port::Open);
    assert!(pool.idle_worker().is_none());
    assert!(pool.idle.lock().unwrap().is_empty(), "it ended");
}

fn endpoint(host: &str) -> EndpointSpec {
    EndpointSpec {
        host: host.into(),
        repository: "r".into(),
        insecure: false,
        allow_private: false,
        credentials: None,
        certs: Default::default(),
        brokered: false,
        shared_token: false,
        hint: None,
        hints: true,
        min_speed: Default::default(),
        scheme: None,
        down: false,
        by_digest: None,
        tag: None,
        ns: None,
    }
}

/// What a worker found out about the registry reaches the user and the
/// hints, and nothing it says about another registry does.
#[tokio::test]
async fn test_what_a_worker_found_out_is_shown_and_kept() {
    use velarx_registry::hints::{Auth, HintStore, Note, Notices};
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(HintStore::at(dir.path().join("hints")));
    let pool = Pool::new(spawner(), vec![endpoint("registry.example")], 2);
    pool.set_hints(Some(store.clone()));
    let lines = Arc::new(Mutex::new(Vec::new()));
    let seen = lines.clone();
    pool.on_warning(Arc::new(move |l| seen.lock().unwrap().push(l)));
    let (mine, theirs) = UnixStream::pair().unwrap();
    tokio::spawn(async move {
        let mut w = theirs;
        let h = read_header(&mut w, 0).await.unwrap();
        read_bytes(&mut w, h.json_len).await.unwrap();
        let auth = |registry: &str| Note::Auth {
            registry: registry.into(),
            transport: "https".into(),
            auth: Auth::Bearer {
                realm: format!("https://{registry}/token"),
                service: None,
            },
        };
        let done = Done {
            notices: Notices {
                warnings: vec!["registry.example: \x1b[2Jthe hint did not work\n".into(); 3],
                hints: vec![auth("other.example"), auth("registry.example")],
                ..Default::default()
            },
            ..Default::default()
        };
        write_frame(&mut w, Kind::Reply, &json(&done).unwrap(), &[])
            .await
            .unwrap();
    });
    pool.idle.lock().unwrap().push(Conn {
        stream: mine,
        worker: None,
        tail: Arc::default(),
        kills_before: 0,
        ports: pool.ports.lock().unwrap().open.clone(),
    });
    let mut x = pool.begin(&Request::Warm, 0, 0).await.unwrap();
    assert!(matches!(x.next().await, Ok(Event::Reply(_))));
    let lines = lines.lock().unwrap();
    assert_eq!(lines.len(), 1, "the same line is shown once: {lines:?}");
    assert!(
        !lines[0].contains('\x1b') && !lines[0].contains('\n'),
        "{lines:?}"
    );
    assert!(store.get("other.example").is_none());
    assert_eq!(
        store.get("registry.example").unwrap().auth,
        Auth::Bearer {
            realm: "https://registry.example/token".into(),
            service: None
        }
    );
}

#[tokio::test]
async fn test_a_worker_cannot_fill_the_terminal() {
    let pool = Pool::new(spawner(), vec![endpoint("registry.example")], 2);
    let lines = Arc::new(Mutex::new(Vec::new()));
    let seen = lines.clone();
    pool.on_warning(Arc::new(move |l| seen.lock().unwrap().push(l)));
    for i in 0..100 {
        pool.absorb(velarx_registry::hints::Notices {
            warnings: vec![format!("line {i}")],
            ..Default::default()
        });
    }
    assert_eq!(lines.lock().unwrap().len(), WARNINGS_SHOWN);
}

/// The scheme a worker found an insecure endpoint to speak is told to
/// the next workers; what it says of a secure endpoint or of another
/// registry is not.
#[test]
fn test_the_scheme_a_worker_found_is_told_to_the_next() {
    use velarx_registry::target::Scheme;
    let insecure = EndpointSpec {
        insecure: true,
        ..endpoint("mirror.example:5000")
    };
    let pool = Pool::new(spawner(), vec![insecure, endpoint("registry.example")], 2);
    pool.absorb(velarx_registry::hints::Notices {
        schemes: ["mirror.example:5000", "registry.example", "other.example"]
            .map(|h| (h.to_string(), Scheme::Http))
            .into(),
        ..Default::default()
    });
    let told: Vec<_> = pool
        .endpoints_for_a_worker()
        .into_iter()
        .map(|e| e.scheme)
        .collect();
    assert_eq!(told, [Some(Scheme::Http), None]);
}

/// A mirror that a worker could not connect to is told to the next workers,
/// for its own pool's mirrors only: never the registry (the last endpoint),
/// nor a host that is none of the pool's.
#[test]
fn test_a_mirror_that_is_down_is_told_to_the_next_workers() {
    let pool = Pool::new(
        spawner(),
        vec![
            endpoint("mirror.example:5000"),
            endpoint("registry.example"),
        ],
        2,
    );
    let told = |pool: &Arc<Pool>| -> Vec<bool> {
        pool.endpoints_for_a_worker()
            .into_iter()
            .map(|e| e.down)
            .collect()
    };
    assert_eq!(told(&pool), [false, false]);
    pool.absorb(velarx_registry::hints::Notices {
        down: ["registry.example", "other.example"]
            .map(String::from)
            .into(),
        ..Default::default()
    });
    assert_eq!(told(&pool), [false, false]);
    pool.absorb(velarx_registry::hints::Notices {
        down: vec!["mirror.example:5000".into()],
        ..Default::default()
    });
    assert_eq!(told(&pool), [true, false]);
}

/// The host the blobs are sent to is kept for the registry, once.
#[test]
fn test_the_cdn_of_a_registry_is_kept() {
    use velarx_registry::hints::HintStore;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(HintStore::at(dir.path().join("hints")));
    let pool = Pool::new(spawner(), vec![endpoint("registry.example")], 2);
    pool.set_hints(Some(store.clone()));
    pool.note_redirect(
        &crate::sha256(b"aa"),
        "https://registry.example/blob".into(),
        0,
    );
    assert!(
        store.get("registry.example").is_none(),
        "its own host is no CDN"
    );
    pool.note_redirect(
        &crate::sha256(b"aa"),
        "https://cdn.example:8443/blob?sig=x".into(),
        0,
    );
    assert_eq!(
        store.get("registry.example").unwrap().cdn.as_deref(),
        Some("cdn.example:8443")
    );
}

/// A redirect of a fallback is the CDN of that endpoint, not of the first.
#[test]
fn test_the_cdn_of_a_fallback_is_not_the_first_ones() {
    use velarx_registry::hints::HintStore;
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(HintStore::at(dir.path().join("hints")));
    let pool = Pool::new(
        spawner(),
        vec![endpoint("registry.example"), endpoint("mirror.example")],
        2,
    );
    pool.set_hints(Some(store.clone()));
    pool.note_redirect(&crate::sha256(b"aa"), "https://cdn.mirror/blob".into(), 1);
    assert!(store.get("registry.example").is_none());
    assert_eq!(
        store.get("mirror.example").unwrap().cdn.as_deref(),
        Some("cdn.mirror")
    );
    assert_eq!(pool.cdn(), None, "the workers do not connect to it");
    assert_eq!(pool.redirect_for(&crate::sha256(b"aa")), None);
    assert!(pool.endpoints_for_a_worker()[0].hint.is_none());
    // the first endpoint's own redirect is still its own
    pool.note_redirect(&crate::sha256(b"aa"), "https://cdn.first/blob".into(), 0);
    assert_eq!(
        store.get("registry.example").unwrap().cdn.as_deref(),
        Some("cdn.first")
    );
    assert_eq!(
        store.get("mirror.example").unwrap().cdn.as_deref(),
        Some("cdn.mirror")
    );
}

/// Where workers connect in advance: where the registry sent a blob in
/// this pull before the hint, never the registry itself, nothing without
/// hints.
#[test]
fn test_the_cdn_to_connect_to_in_advance() {
    use velarx_registry::hints::{Auth, Hint};
    let cdn = |p: &Arc<Pool>| p.cdn().map(|(s, c)| format!("{s}://{c}"));
    let mut spec = endpoint("registry.example");
    spec.hint = Some(Hint {
        transport: "https".into(),
        auth: Auth::None,
        cdn: Some("cdn.example".into()),
    });
    let pool = Pool::new(spawner(), vec![spec.clone()], 2);
    assert_eq!(cdn(&pool).as_deref(), Some("https://cdn.example"));
    pool.note_redirect(
        &crate::sha256(b"aa"),
        "https://other.example:8443/b?sig=1".into(),
        0,
    );
    assert_eq!(cdn(&pool).as_deref(), Some("https://other.example:8443"));
    let told = pool.endpoints_for_a_worker();
    assert_eq!(
        told[0].hint.as_ref().unwrap().cdn.as_deref(),
        Some("other.example:8443"),
        "the workers that start next are told where the blobs came from"
    );
    let own = Pool::new(spawner(), vec![spec.clone()], 2);
    own.note_redirect(
        &crate::sha256(b"aa"),
        "https://registry.example/b".into(),
        0,
    );
    assert_eq!(
        cdn(&own).as_deref(),
        Some("https://cdn.example"),
        "the registry's own address is no CDN"
    );
    spec.hints = false;
    let off = Pool::new(spawner(), vec![spec.clone()], 2);
    off.note_redirect(&crate::sha256(b"aa"), "https://other.example/b".into(), 0);
    assert_eq!(cdn(&off), None);
    assert_eq!(off.endpoints_for_a_worker()[0].hint, spec.hint);
    spec.hints = true;
    spec.hint.as_mut().unwrap().cdn = Some("registry.example".into());
    let same = Pool::new(spawner(), vec![spec], 2);
    assert_eq!(cdn(&same), None);
    // no hint at all: the first redirect makes one
    let bare = Pool::new(spawner(), vec![endpoint("registry.example")], 2);
    assert!(bare.endpoints_for_a_worker()[0].hint.is_none());
    bare.note_redirect(&crate::sha256(b"aa"), "https://cdn.example/b".into(), 0);
    let hint = bare.endpoints_for_a_worker()[0].hint.clone().unwrap();
    assert_eq!(
        (hint.transport.as_str(), hint.cdn.as_deref()),
        ("https", Some("cdn.example"))
    );
}

#[tokio::test]
async fn test_error_messages_are_truncated_and_cannot_carry_escapes() {
    let pool = pool_with(|mut w| async move {
        let e = ErrorMsg {
            kind: ErrorKind::Failed,
            status: None,
            port: None,
            endpoint: None,
            confined: false,
            message: format!("\x1b[2Jboom{}", "x".repeat(5000)),
            notices: Default::default(),
        };
        write_frame(&mut w, Kind::Error, &json(&e).unwrap(), &[])
            .await
            .unwrap();
    })
    .await;
    let text = pool
        .blob(&crate::sha256(b"aa"), 10, &mut |_| Ok(()))
        .await
        .unwrap_err()
        .to_string();
    assert!(!text.contains('\x1b'), "{text:?}");
    assert!(text.len() < 1200, "{}", text.len());
    // An error is an answer: the worker can go on.
    assert_eq!(pool.idle.lock().unwrap().len(), 1);
}

/// A registry that refused the credentials is told apart by the kind of
/// the worker's answer, not by what its text says.
#[tokio::test]
async fn test_a_refusal_of_the_credentials_is_typed() {
    for (kind, text) in [
        (ErrorKind::Unauthorized, "boom"),
        (ErrorKind::Failed, "401 Unauthorized DENIED"),
    ] {
        let unauthorized = matches!(kind, ErrorKind::Unauthorized);
        let pool = pool_with(move |mut w| async move {
            let e = ErrorMsg {
                kind,
                status: None,
                port: None,
                endpoint: None,
                confined: false,
                message: text.into(),
                notices: Default::default(),
            };
            write_frame(&mut w, Kind::Error, &json(&e).unwrap(), &[])
                .await
                .unwrap();
        })
        .await;
        let e = pool
            .blob(&crate::sha256(b"aa"), 10, &mut |_| Ok(()))
            .await
            .unwrap_err();
        assert_eq!(
            matches!(e, ImageError::Unauthorized(_)),
            unauthorized,
            "{e}"
        );
    }
}

#[tokio::test]
async fn test_rejected_ranges_are_told_apart() {
    let pool = pool_with(|mut w| async move {
        let e = ErrorMsg {
            kind: ErrorKind::Rejected,
            status: Some(416),
            port: None,
            endpoint: None,
            confined: false,
            message: String::new(),
            notices: Default::default(),
        };
        write_frame(&mut w, Kind::Error, &json(&e).unwrap(), &[])
            .await
            .unwrap();
    })
    .await;
    let mut sink = |_p: Piece| {
        Box::pin(async { Ok(()) })
            as futures::future::BoxFuture<'static, velarx_types::ImageResult<()>>
    };
    match pool
        .ranges(&crate::sha256(b"aa"), &[0..10], None, &mut sink)
        .await
    {
        Err(RangesError::Rejected(s)) => assert_eq!(s, 416),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn test_data_out_of_the_ranges_asked_is_refused() {
    for (tag, offset, len) in [(5usize, 0u64, 10usize), (0, 95, 10), (0, 0, 11)] {
        let pool = pool_with(move |mut w| async move {
            write_data(&mut w, Kind::Data, &[], tag, offset, &vec![1u8; len])
                .await
                .unwrap();
            write_frame(&mut w, Kind::Reply, &reply(), &[])
                .await
                .unwrap();
        })
        .await;
        let mut got = 0;
        let mut sink = |p: Piece| {
            got += p.data.len();
            Box::pin(async { Ok(()) })
                as futures::future::BoxFuture<'static, velarx_types::ImageResult<()>>
        };
        let result = pool
            .ranges(&crate::sha256(b"aa"), &[100..110], None, &mut sink)
            .await;
        assert!(result.is_err(), "{tag} {offset} {len}");
        assert_eq!(got, 0);
    }
}

#[tokio::test]
async fn test_chunks_must_be_asked_for_once_with_their_size() {
    let specs = vec![vec![
        ChunkSpec {
            idx: 3,
            compressed: 10,
            size: 4,
            skip: 0,
        },
        ChunkSpec {
            idx: 4,
            compressed: 10,
            size: 6,
            skip: 0,
        },
    ]];
    // (tag, size) sequences: unknown chunk, wrong size, twice.
    for frames in [vec![(9usize, 4usize)], vec![(3, 5)], vec![(3, 4), (3, 4)]] {
        let pool = pool_with(move |mut w| async move {
            for (tag, len) in frames {
                write_data(&mut w, Kind::Data, &[], tag, 0, &vec![0u8; len])
                    .await
                    .unwrap();
            }
            write_frame(&mut w, Kind::Reply, &reply(), &[])
                .await
                .unwrap();
        })
        .await;
        let mut chunks = pool
            .chunks(&crate::sha256(b"aa"), &[0..20], &specs, 100, None)
            .await
            .unwrap();
        let mut failed = false;
        loop {
            match chunks.next().await {
                Ok(Some(_)) => {
                    chunks.payload().await.unwrap();
                }
                Ok(None) => break,
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        assert!(failed);
    }
}

#[tokio::test]
async fn test_garbage_is_refused() {
    for junk in [
        vec![0xffu8; 64],
        vec![
            2, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    ] {
        let pool = pool_with(move |mut w| async move {
            use tokio::io::AsyncWriteExt;
            w.write_all(&junk).await.unwrap();
            let mut sink = Vec::new();
            let _ = w.read_to_end(&mut sink).await;
        })
        .await;
        assert!(pool.manifest("latest", 100).await.is_err());
        assert!(pool.idle.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn test_a_worker_that_stops_is_an_error() {
    let pool = pool_with(|w| async move { drop(w) }).await;
    let err = pool.manifest("latest", 100).await.unwrap_err();
    assert!(err.to_string().contains("pull worker"), "{err}");
}

#[tokio::test]
async fn a_worker_that_stops_is_told_with_its_status_and_last_words() {
    let mut child = Command::new("sh")
        .args([
            "-c",
            "echo Failed to execute: Permission denied >&2; exit 7",
        ])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let tail = Arc::new(Mutex::new(Vec::new()));
    let task = tokio::spawn(keep_tail(child.stderr.take().unwrap(), tail.clone()));
    let status = tokio::time::timeout(WAIT_TIMEOUT, child.wait()).await;
    task.await.unwrap();
    let err = describe_stop("worker", worker_failed("lost: reset"), status, &tail).to_string();
    assert!(
        err.contains("exited with status 7: Failed to execute: Permission denied"),
        "{err}"
    );
}

/// A worker that aborts or is killed is told as that, with its signal:
/// the memory limit is not blamed for what the kernel did not do.
#[tokio::test]
async fn a_worker_that_aborts_is_told_by_its_signal() {
    let mut child = Command::new("sh")
        .args(["-c", "kill -ABRT $$"])
        .spawn()
        .unwrap();
    let tail = Mutex::new(Vec::new());
    let status = tokio::time::timeout(WAIT_TIMEOUT, child.wait()).await;
    let err = describe_stop("job", worker_failed("lost: reset"), status, &tail).to_string();
    assert!(
        err.contains("the job was killed by signal 6 (SIGABRT)"),
        "{err}"
    );
    assert!(!err.contains("memory"), "{err}");
}

/// The chunks asked for come in any order, and a ranges request that
/// ends before it starts asks for nothing (it does not wrap the budget).
#[tokio::test]
async fn test_chunks_of_any_order_and_an_inverted_range() {
    let spec = |idx, size| ChunkSpec {
        idx,
        compressed: 10,
        size,
        skip: 0,
    };
    let specs = vec![vec![spec(9, 6), spec(3, 4)], vec![spec(5, 2), spec(3, 4)]];
    let pool = pool_with(|mut w| async move {
        for (tag, len) in [(3usize, 4usize), (9, 6), (5, 2)] {
            write_data(&mut w, Kind::Data, &[], tag, 0, &vec![0u8; len])
                .await
                .unwrap();
        }
        write_frame(&mut w, Kind::Reply, &reply(), &[])
            .await
            .unwrap();
    })
    .await;
    let mut chunks = pool
        .chunks(&crate::sha256(b"aa"), &[0..20, 30..40], &specs, 100, None)
        .await
        .unwrap();
    let mut got = Vec::new();
    while let Some((tag, _)) = chunks.next().await.unwrap() {
        chunks.payload().await.unwrap();
        got.push(tag);
    }
    assert_eq!(got, [3, 9, 5]);

    let pool = pool_with(|mut w| async move {
        write_data(&mut w, Kind::Data, &[], 0, 5, &[1u8])
            .await
            .unwrap();
        write_frame(&mut w, Kind::Reply, &reply(), &[])
            .await
            .unwrap();
    })
    .await;
    let mut sink = |_p: Piece| {
        Box::pin(async { Ok(()) })
            as futures::future::BoxFuture<'static, velarx_types::ImageResult<()>>
    };
    #[allow(
        clippy::reversed_empty_ranges,
        reason = "the test asks for a range that ends before it starts"
    )]
    let inverted = [10..5];
    assert!(pool
        .ranges(&crate::sha256(b"aa"), &inverted, None, &mut sink)
        .await
        .is_err());
}

/// The answer that has one frame has it at tag 0, offset 0, and no frame
/// of a request comes after its reply.
#[tokio::test]
async fn test_a_manifest_is_one_frame_at_the_start() {
    for (tag, offset) in [(1usize, 0u64), (0, 1)] {
        let pool = pool_with(move |mut w| async move {
            write_data(&mut w, Kind::Data, &[], tag, offset, b"{}")
                .await
                .unwrap();
            write_frame(&mut w, Kind::Reply, &reply(), &[])
                .await
                .unwrap();
        })
        .await;
        assert!(
            pool.manifest("latest", 100).await.is_err(),
            "{tag} {offset}"
        );
    }
}

#[tokio::test]
async fn test_nothing_is_read_after_the_reply() {
    let pool = pool_with(|mut w| async move {
        write_frame(&mut w, Kind::Reply, &reply(), &[])
            .await
            .unwrap();
        write_frame(&mut w, Kind::Reply, &reply(), &[])
            .await
            .unwrap();
    })
    .await;
    let mut x = pool.begin(&Request::Warm, 0, 0).await.unwrap();
    assert!(matches!(x.next().await, Ok(Event::Reply(_))));
    assert!(x.next().await.is_err());
}
