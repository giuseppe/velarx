// SPDX-License-Identifier: Apache-2.0
//! The files of lazily pulled layers, for the image server that serves the
//! image (`crate::imageserver`): asked of the engine service of the store,
//! which owns the pull (`org.velarx.ImageFetch`, `velarx_content::imagefetch`), the one
//! connection the server has for them.  It knows no fetcher, writes no
//! file and takes no lock of the store.
//!
//! The files that are in neither the store nor the staging of the layer
//! are `Fetch`ed, those that wait together in one call: the lookup waits
//! (the FUSE file system holds it, one fetch for all its waiters) until the
//! engine hands the file over, measured, as a descriptor of its reply.  The
//! file system serves that very descriptor, after its own measure of it:
//! the kernel's fs-verity digest, or a hash of the descriptor where the
//! file system has none; it must be the digest of the file.  What to read
//! ahead of a miss, and in which order the rest of the image comes, is the
//! engine's.
//!
//! When no engine service answers (it went away) the miss fails at once:
//! `EIO` for the container until the next command starts the service.  A
//! connection kept from a service that went is replaced by a new one at
//! once, to the same socket name, which the next service binds again; there
//! is no wait and no retry loop.

use crate::imageserver::LazySpec;
use std::sync::Arc;
use std::time::{Duration, Instant};
use velarx_content::imagefetch::Client;
use velarx_fuse::LazyFileFetcher;
use velarx_storage::FileStore;

pub struct LazyLoader {
    client: Client,
    store: Arc<FileStore>,
    /// The files fetched for the image (the data-only layer after the
    /// objects of the store)
    staging: Arc<FileStore>,
}

impl LazyLoader {
    /// The loader of the image of `spec`, whose files are in `store` or
    /// in `staging`.
    pub fn new(
        spec: &LazySpec,
        connector: Arc<velarx_sys::connector::Connector>,
        (store, staging): (Arc<FileStore>, Arc<FileStore>),
    ) -> Self {
        Self {
            client: Client::through(
                connector,
                spec.proxy.clone(),
                spec.image_id.clone(),
                spec.tokens.clone(),
            ),
            store,
            staging,
        }
    }

    /// The file, opened in the store or in the staging as a regular file
    /// beneath it (a FIFO or a symlink there is refused, not followed or
    /// waited on); None when neither has it.
    fn open(&self, digest: &str) -> Option<Result<std::fs::File, String>> {
        self.store
            .open_object(digest)
            .or_else(|| self.staging.open_object(digest))
            .map(|r| r.map_err(|e| format!("{digest}: {e}")))
    }

    /// The startup profile of the image that the engine's fetchers have:
    /// at most `max` digests, empty when nobody has one or no engine
    /// answers in `timeout`.
    pub fn peer_profile(&self, max: usize, timeout: Duration) -> Vec<String> {
        match self.client.profile(
            velarx_content::fetcher::fetch::PROFILE_MAX_BYTES,
            Some(Instant::now() + timeout),
        ) {
            Ok(mut files) => {
                files.retain(|d| velarx_content::pull::is_file_key(d));
                files.truncate(max);
                files
            }
            Err(e) => {
                tracing::debug!("no profile of the peers: {e}");
                Vec::new()
            }
        }
    }
}

impl LazyFileFetcher for LazyLoader {
    fn fetch_files_blocking(
        &self,
        layer_digest: &str,
        file_digests: &[String],
        timeout: Option<Duration>,
    ) -> Vec<Result<std::fs::File, String>> {
        // (a file that is there is not asked for: the caller measures the
        // descriptor it serves, whichever it is)
        let opened: Vec<_> = file_digests.iter().map(|d| self.open(d)).collect();
        let asked: Vec<String> = file_digests
            .iter()
            .zip(&opened)
            .filter(|(_, file)| file.is_none())
            .map(|(digest, _)| digest.clone())
            .collect();
        // (the engine says the class and the party of a failure in its
        // error: the log of the image server shows them, and the reader of
        // the file gets EIO whatever it was)
        let fetched: Vec<_> = match asked.is_empty() {
            true => Vec::new(),
            false => {
                match self
                    .client
                    .fetch(layer_digest, &asked, timeout.map(|t| Instant::now() + t))
                {
                    // (one answer for each digest asked: `Client::fetch` checks it)
                    Ok(got) => got
                        .into_iter()
                        .zip(&asked)
                        .map(|(file, digest)| {
                            file.map_err(|e| format!("the engine: {digest}: {e}"))
                        })
                        .collect(),
                    Err(e) => asked
                        .iter()
                        .map(|digest| Err(format!("the engine: {digest}: {e}")))
                        .collect(),
                }
            }
        };
        let mut fetched = fetched.into_iter();
        opened
            .into_iter()
            .map(|file| match file {
                Some(file) => file,
                None => fetched.next().expect("one answer for each digest asked"),
            })
            .collect()
    }

    fn batch_limit(&self) -> usize {
        velarx_wire::varlink::MAX_FDS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use velarx_wire::varlink::{call_parameters, encode_error, encode_reply, parse_call, Conn};

    #[derive(serde::Deserialize, Default)]
    struct OpenLayer {
        layer: String,
        token: String,
    }

    #[derive(serde::Deserialize, Default)]
    struct Fetch {
        digests: Vec<String>,
    }

    /// An engine that answers each fetch with `answer` (`file`, the file
    /// `served`, or the class of the failure), and counts the fetches.
    struct Engine {
        socket: PathBuf,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    /// The reply of an engine to the call `bytes` of a connection that was
    /// scoped to the layer `scoped` (None: not yet), with the descriptor it
    /// carries.
    fn answered(
        bytes: &[u8],
        scoped: &mut Option<String>,
        answer: &str,
        counted: &std::sync::atomic::AtomicUsize,
    ) -> (Vec<u8>, Vec<std::fs::File>) {
        let head = parse_call(bytes).unwrap();
        match head.method.as_str() {
            "org.velarx.ImageFetch.GetInfo" => (
                encode_reply(
                    &serde_json::json!({"name": "engine", "version": "0", "proto": 1,
                        "capabilities": [], "limits": {}}),
                    false,
                ),
                Vec::new(),
            ),
            "org.velarx.ImageFetch.OpenLayer" => {
                let open: OpenLayer = call_parameters(bytes).unwrap();
                if open.token != "t0ken" {
                    return (
                        encode_error(
                            "org.velarx.ImageFetch.Refused",
                            &serde_json::json!({"reason": "not the token of the layer"}),
                        ),
                        Vec::new(),
                    );
                }
                *scoped = Some(open.layer);
                (encode_reply(&serde_json::json!({}), false), Vec::new())
            }
            "org.velarx.ImageFetch.Fetch" => {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                assert!(scoped.is_some(), "a Fetch before OpenLayer");
                let fetch: Fetch = call_parameters(bytes).unwrap();
                let mut served = Vec::new();
                let items: Vec<_> = fetch
                    .digests
                    .iter()
                    .map(|digest| {
                        if answer == "file" {
                            let mut file = tempfile::tempfile().unwrap();
                            std::io::Write::write_all(&mut file, digest.as_bytes()).unwrap();
                            std::io::Seek::rewind(&mut file).unwrap();
                            served.push(file);
                            serde_json::json!({"digest": digest, "fd": served.len() - 1})
                        } else {
                            serde_json::json!({
                                "digest": digest,
                                "failure": {"class": answer, "reason": "it did not"},
                                "party": "registry"
                            })
                        }
                    })
                    .collect();
                (
                    encode_reply(&serde_json::json!({ "items": items }), false),
                    served,
                )
            }
            other => panic!("{other}"),
        }
    }

    /// One connection of an engine: its answers until it ends.
    fn serve_one(
        stream: std::os::unix::net::UnixStream,
        answer: &str,
        counted: &std::sync::atomic::AtomicUsize,
    ) {
        let mut conn = Conn::from_stream(stream);
        let mut scoped = None;
        while let Ok(bytes) = conn.message() {
            let (reply, fds) = answered(&bytes, &mut scoped, answer, counted);
            let fds: Vec<_> = fds.iter().map(|fd| fd.as_fd()).collect();
            if conn.send(&reply, &fds).is_err() {
                break;
            }
        }
    }

    fn engine(dir: &std::path::Path, answer: &'static str) -> Engine {
        let socket = dir.join("engine.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                serve_one(stream, answer, &counted);
            }
        });
        Engine { socket, calls }
    }

    struct Setup {
        _tmp: tempfile::TempDir,
        store: Arc<FileStore>,
        staging: Arc<FileStore>,
    }

    fn setup() -> Setup {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(tmp.path())).unwrap());
        let staging = Arc::new(FileStore::new(tmp.path().join("staging/files")).unwrap());
        Setup {
            _tmp: tmp,
            store,
            staging,
        }
    }

    fn loader(s: &Setup, socket: PathBuf, token: &str) -> LazyLoader {
        LazyLoader {
            client: Client::through(
                Arc::new(
                    velarx_sys::connector::Connector::start_beside_idle_threads(&socket).unwrap(),
                ),
                socket,
                "a".repeat(64),
                HashMap::from([(LAYER.to_string(), token.to_string())]),
            ),
            store: s.store.clone(),
            staging: s.staging.clone(),
        }
    }

    const DIGEST: &str =
        "fsverity-sha256-12:0000000000000000000000000000000000000000000000000000000000000000";
    const LAYER: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";

    fn fetch_all(l: &LazyLoader, digests: &[&str]) -> Vec<Result<std::fs::File, String>> {
        let digests: Vec<String> = digests.iter().map(|d| d.to_string()).collect();
        l.fetch_files_blocking(LAYER, &digests, Some(Duration::from_secs(30)))
    }

    fn fetch(l: &LazyLoader) -> Result<std::fs::File, String> {
        fetch_all(l, &[DIGEST]).remove(0)
    }

    /// A file the store has is not asked for.
    #[test]
    fn a_file_that_is_there_is_not_asked_for() {
        let s = setup();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine(tmp.path(), "file");
        let path = s.store.local_path(DIGEST).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"x").unwrap();
        let mut file = fetch(&loader(&s, e.socket.clone(), "t0ken")).unwrap();
        assert_eq!(std::io::read_to_string(&mut file).unwrap(), "x");
        assert_eq!(e.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// No engine service runs: the miss fails at once, saying so.
    #[test]
    fn without_an_engine_a_miss_fails_at_once() {
        let s = setup();
        let tmp = tempfile::tempdir().unwrap();
        let started = Instant::now();
        let e = fetch(&loader(&s, tmp.path().join("none"), "t0ken")).unwrap_err();
        assert!(e.contains("no engine service serves the pulls"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// The file the engine hands over is the one served, as the descriptor
    /// of the reply: it is not looked up in the staging.
    #[test]
    fn the_file_of_the_engine_is_the_one_served() {
        let s = setup();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine(tmp.path(), "file");
        let mut file = fetch(&loader(&s, e.socket.clone(), "t0ken")).unwrap();
        assert_eq!(std::io::read_to_string(&mut file).unwrap(), DIGEST);
        assert_eq!(e.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The files that wait together are asked for in one fetch, those that
    /// are there not at all, and each answer is for its digest.
    #[test]
    fn the_misses_of_a_batch_go_in_one_fetch() {
        let s = setup();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine(tmp.path(), "file");
        let there = format!("fsverity-sha256-12:{}", "1".repeat(64));
        let (one, two) = (DIGEST, format!("fsverity-sha256-12:{}", "2".repeat(64)));
        let path = s.store.local_path(&there).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"x").unwrap();
        let got = fetch_all(&loader(&s, e.socket.clone(), "t0ken"), &[one, &there, &two]);
        let read = |f: &Result<std::fs::File, String>| {
            std::io::read_to_string(f.as_ref().unwrap()).unwrap()
        };
        assert_eq!(read(&got[0]), one);
        assert_eq!(read(&got[1]), "x");
        assert_eq!(read(&got[2]), two);
        assert_eq!(e.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// A refusal and a failure of the engine are the read's error, and a
    /// layer the image has no token for is not asked about.
    #[test]
    fn what_the_engine_could_not_do_is_an_error() {
        let s = setup();
        let tmp = tempfile::tempdir().unwrap();
        let e = engine(tmp.path(), "failed");
        let err = fetch(&loader(&s, e.socket.clone(), "t0ken")).unwrap_err();
        // (the log names the class and the party)
        assert!(err.contains("failed: it did not (party registry)"), "{err}");
        let err = fetch(&loader(&s, e.socket.clone(), "other")).unwrap_err();
        assert!(err.contains("Refused"), "{err}");
        let tmp2 = tempfile::tempdir().unwrap();
        let e2 = engine(tmp2.path(), "unavailable");
        let err = fetch(&loader(&s, e2.socket.clone(), "t0ken")).unwrap_err();
        assert!(err.contains("unavailable"), "{err}");
        let other = "sha256:".to_string() + &"2".repeat(64);
        let err = loader(&s, e2.socket.clone(), "t0ken")
            .fetch_files_blocking(&other, &[DIGEST.to_string()], None)
            .remove(0)
            .unwrap_err();
        assert!(err.contains("not a layer with a token"), "{err}");
        assert_eq!(e2.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The engine went and another bound the same socket: the kept
    /// connection is replaced by one to the new engine at once.
    #[test]
    fn a_new_engine_on_the_same_socket_is_asked() {
        let s = setup();
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("engine.sock");
        // the first engine answers one fetch, then goes
        let first = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = first.accept().unwrap();
            let mut conn = Conn::from_stream(stream);
            let mut scoped = None;
            // (GetInfo, OpenLayer, then the fetch it fails)
            for _ in 0..3 {
                let bytes = conn.message().unwrap();
                let (reply, _) = answered(&bytes, &mut scoped, "failed", &Default::default());
                conn.send(&reply, &[]).unwrap();
            }
        });
        let l = loader(&s, socket.clone(), "t0ken");
        assert!(fetch(&l).is_err());
        server.join().unwrap();
        std::fs::remove_file(&socket).unwrap();
        let e = engine(tmp.path(), "unavailable");
        let err = fetch(&l).unwrap_err();
        assert!(err.contains("unavailable"), "{err}");
        assert_eq!(e.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
