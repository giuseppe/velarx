// SPDX-License-Identifier: Apache-2.0
//! A layer read whole and unpacked: what a fetcher does for `Unpack` (the
//! registry fetcher from the stream its workers decompressed, the directory
//! fetcher as an origin from the blob of an archive).  Each regular file is
//! handed over to the engine as a descriptor of a reply (a file with no name,
//! fs-verity enabled when the scope says verity); the table of contents of
//! what went by and its tar-split are a claim, which the engine replays and
//! checks against the diff id.

use crate::fetcher::fetch::{EventKind, FetchEvent, MAX_FDS, TARSPLIT, TOC_CLAIM};
use crate::pull::chunked::io_fail;
use crate::pull::entry::{from_header, MAX_ENTRIES};
use crate::pull::tar::{Kind as TarKind, TarReader};
use crate::serve_fetch::Out;
use crate::stager::{put_named, StageError, Unnamed};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, OwnedFd};
use velarx_storage::Toc;
use velarx_types::digest::{Algorithm, Digest};
use velarx_types::ImageError;

/// A staging failure as the error of the layer: what the content
/// contradicts is `Contradicted`.
pub fn stage_error(path: &str, e: StageError) -> ImageError {
    match e {
        StageError::BadChunk { .. } | StageError::Wrong(_) | StageError::TooLarge(_) => {
            ImageError::Contradicted(format!("`{path}`: {e}"))
        }
        StageError::Io(e) => ImageError::Io(e),
        e => ImageError::Layer(format!("`{path}`: {e}")),
    }
}

/// The bytes of files after which a reply is sent, however few they are: a
/// big file is copied by the engine while the rest of the layer unpacks.
const SEND_AFTER: u64 = 1 << 20;

/// The files of a layer handed over to the engine in the replies of an
/// `Unpack`, as many to a reply as one carries.
pub struct Files {
    out: Out<FetchEvent>,
    waiting: Vec<OwnedFd>,
    bytes: u64,
}

impl Files {
    pub fn new(out: Out<FetchEvent>) -> Self {
        Self {
            out,
            waiting: Vec::new(),
            bytes: 0,
        }
    }

    /// Hand over `file` of `size` bytes: sent with the ones that wait for it
    /// when they are enough.
    pub fn give(&mut self, file: File, size: u64) -> io::Result<()> {
        self.waiting.push(file.into());
        self.bytes += size;
        if self.waiting.len() == MAX_FDS || self.bytes >= SEND_AFTER {
            self.send()?;
        }
        Ok(())
    }

    /// Send the files that wait.
    pub fn send(&mut self) -> io::Result<()> {
        if self.waiting.is_empty() {
            return Ok(());
        }
        self.bytes = 0;
        let files = std::mem::take(&mut self.waiting);
        let event = FetchEvent {
            files: Some((0..files.len() as u32).collect()),
            ..FetchEvent::of(EventKind::Staged)
        };
        self.out
            .blocking_send_with(event, files)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the asker is gone"))
    }
}

/// How many files wait to be named at most, while the next ones are read:
/// enabling fs-verity on a file reads it again, and the thread that reads the
/// archive does not wait for it.
const SEALING: usize = 16;

/// The most threads that seal files while an archive is read.
const SEALERS: usize = 4;

/// A file to seal.
struct Job {
    file: Unnamed,
    at: usize,
    size: u64,
    path: String,
}

fn sealers_gone() -> ImageError {
    ImageError::Layer("the threads that seal the files ended".into())
}

fn received(done: &std::sync::mpsc::Receiver<Sealed>) -> Result<Sealed, ImageError> {
    done.recv().map_err(|_| sealers_gone())
}

/// Tests: no thread can be made for sealing.
#[cfg(test)]
static NO_SEALERS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
static PANIC_IN_SEAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A sealer: seals the files it is given until there are no more, each one
/// answered, a panic of its own too (as the failure of that file).
fn seal_jobs(
    jobs: &std::sync::Mutex<std::sync::mpsc::Receiver<Job>>,
    dirs: &crate::stager::StagingDirs,
    done: std::sync::mpsc::Sender<Sealed>,
) {
    loop {
        let job = jobs.lock().unwrap_or_else(|e| e.into_inner()).recv();
        let Ok(Job {
            file,
            at,
            size,
            path,
        }) = job
        else {
            return;
        };
        let named = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            #[cfg(test)]
            if PANIC_IN_SEAL.swap(false, std::sync::atomic::Ordering::SeqCst) {
                panic!("a panic injected in a sealer");
            }
            file.finish_written(dirs, true)
        }))
        .unwrap_or_else(|_| {
            Err(StageError::Io(io::Error::other(
                "sealing the file panicked",
            )))
        });
        let _ = done.send(Sealed {
            at,
            size,
            path,
            named,
        });
    }
}

/// The file of `entries[at]` is named, or why not.
struct Sealed {
    at: usize,
    size: u64,
    path: String,
    named: Result<(Digest, File), StageError>,
}

/// The entries of the table of what went by, and the files named that are
/// handed over.
struct Unpacked<'f> {
    entries: Vec<velarx_storage::TocEntry>,
    seen: HashSet<Digest>,
    files: &'f mut Files,
}

impl Unpacked<'_> {
    /// The digest of a file that was named, in its entry, and the file
    /// handed over unless one of that content was.
    fn sealed(&mut self, done: Sealed) -> Result<(), ImageError> {
        let (d, file) = done.named.map_err(|e| stage_error(&done.path, e))?;
        let e = &mut self.entries[done.at];
        e.digest = Some(d.to_string());
        e.chunk_digest = e.digest.clone();
        if self.seen.insert(d) {
            self.files.give(file, done.size).map_err(io_fail)?;
        }
        Ok(())
    }
}

/// Unpack the tar stream `reader`: each regular file is written to a file with
/// no name in `staging`, and handed over once (`files`), and the table of
/// contents of what went by, which names each by its digest in `alg`, and the
/// compressed tar-split are returned.  With fs-verity the files are sealed
/// (fs-verity enabled, which reads them) by a few threads while the archive
/// is read on.
pub fn unpack_tar<R: Read>(
    reader: R,
    dirs: &crate::stager::StagingDirs,
    (alg, verity): (Algorithm, bool),
    files: &mut Files,
) -> Result<(Toc, Vec<u8>), ImageError> {
    let recorder = crate::pull::tarsplit::Recorder::new().map_err(io_fail)?;
    let mut tar = TarReader::with_sink(reader, recorder);
    let mut out = Unpacked {
        entries: Vec::new(),
        seen: HashSet::new(),
        files,
    };
    let mut buf = vec![0u8; 256 * 1024];
    let (done_tx, done_rx) = std::sync::mpsc::channel::<Sealed>();
    let (job_tx, job_rx) = std::sync::mpsc::channel::<Job>();
    let job_rx = std::sync::Mutex::new(job_rx);
    let mut sealing = 0usize;
    std::thread::scope(|scope| -> Result<(), ImageError> {
        // (owned here: it is dropped when this ends, and the sealers with it)
        let job_tx = job_tx;
        // (a fixed few, not the cores of the host: the fetcher is confined
        // to a number of threads; where none can be made the files are
        // sealed here)
        #[cfg(test)]
        let verity_sealers = verity && !NO_SEALERS.load(std::sync::atomic::Ordering::SeqCst);
        #[cfg(not(test))]
        let verity_sealers = verity;
        let sealers = if verity_sealers {
            let wanted = std::thread::available_parallelism().map_or(1, |n| n.get().min(SEALERS));
            (0..wanted)
                .filter(|_| {
                    let done = done_tx.clone();
                    std::thread::Builder::new()
                        .name("seal".into())
                        .spawn_scoped(scope, || seal_jobs(&job_rx, dirs, done))
                        .is_ok()
                })
                .count()
        } else {
            0
        };
        // (only the sealers hold senders: when they are all gone no answer
        // is waited for)
        drop(done_tx);
        while let Some(h) = tar.next_entry().map_err(io_fail)? {
            if out.entries.len() >= MAX_ENTRIES {
                return Err(ImageError::Layer(format!(
                    "the layer has too many entries (more than {MAX_ENTRIES})"
                )));
            }
            let (true, size @ 1..) = (h.kind == TarKind::Regular, h.size) else {
                let digest = (h.kind == TarKind::Regular).then(|| Digest::empty(alg).to_string());
                out.entries
                    .push(from_header(&h, digest.as_deref()).map_err(io_fail)?);
                continue;
            };
            let file = Unnamed::for_handover(dirs, size, verity)
                .map_err(io_fail)?
                .hashed(alg);
            let mut at = 0u64;
            while at < size {
                let want = buf
                    .len()
                    .min(usize::try_from(size - at).unwrap_or(usize::MAX));
                let n = tar.read(&mut buf[..want]).map_err(io_fail)?;
                if n == 0 {
                    return Err(ImageError::Layer("the archive ends in a file".into()));
                }
                file.write_chunk(at, &buf[..n], None)
                    .map_err(|e| stage_error(&h.path, e))?;
                at += n as u64;
            }
            // (its digest is put in its entry when it is named)
            let entry = from_header(&h, Some(&Digest::empty(alg).to_string())).map_err(io_fail)?;
            let at = out.entries.len();
            out.entries.push(entry);
            if sealers == 0 {
                let named = file.finish_written(dirs, verity);
                out.sealed(Sealed {
                    at,
                    size,
                    path: h.path,
                    named,
                })?;
                continue;
            }
            while sealing >= SEALING {
                out.sealed(received(&done_rx)?)?;
                sealing -= 1;
            }
            sealing += 1;
            let job = Job {
                file,
                at,
                size,
                path: h.path,
            };
            if job_tx.send(job).is_err() {
                return Err(sealers_gone());
            }
        }
        while sealing > 0 {
            out.sealed(received(&done_rx)?)?;
            sealing -= 1;
        }
        Ok(())
    })?;
    out.files.send().map_err(io_fail)?;
    let (_, recorder) = tar.finish().map_err(io_fail)?;
    let tarsplit = recorder.finish().map_err(io_fail)?.compressed;
    let toc = Toc {
        version: velarx_storage::TOC_VERSION,
        entries: out.entries,
        tar_split_digest: None,
    };
    Ok((toc, tarsplit))
}

/// Give the table of contents `toc` and the tar-split their names in the
/// staging of the layer, last: the names say the layer was unpacked
/// (`indexed`).
pub fn put_claim(staging: &File, toc: &Toc, tarsplit: &[u8]) -> Result<(), ImageError> {
    let claim = serde_json::to_vec(toc)?;
    put_named(staging.as_fd(), TOC_CLAIM, &claim)
        .and_then(|()| put_named(staging.as_fd(), TARSPLIT, tarsplit))
        .map_err(|e| stage_error("the index of the layer", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pull::testnames::{digest_names, is_digest_name, Names};
    use tokio::sync::mpsc;

    /// The tests that seal files in sealers run one at a time (one sets
    /// what makes a sealer panic).
    static VERITY_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// A tar of the files `files` (name, content).
    fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        for (name, data) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            tar.append_data(&mut header, name, *data).unwrap();
        }
        tar.into_inner().unwrap()
    }

    /// Unpack `tar` into `staging`: the claim, and the number of files handed
    /// over.
    async fn unpacked(tar: Vec<u8>, staging: &std::path::Path) -> Result<(Toc, usize), ImageError> {
        unpacked_with(tar, staging, false).await
    }

    async fn unpacked_with(
        tar: Vec<u8>,
        staging: &std::path::Path,
        verity: bool,
    ) -> Result<(Toc, usize), ImageError> {
        let (tx, mut rx) = mpsc::channel(64);
        let staging = File::open(staging).unwrap();
        let work = tokio::task::spawn_blocking(move || {
            let mut files = Files::new(Out::new(tx));
            let dirs = crate::stager::StagingDirs::new(&staging).unwrap();
            unpack_tar(&tar[..], &dirs, (Algorithm::Sha256, verity), &mut files)
        });
        let mut handed = 0;
        while let Some((_, fds)) = rx.recv().await {
            handed += fds.len();
        }
        work.await.unwrap().map(|(toc, _)| (toc, handed))
    }

    /// A plain tar keeps the order of its entries and has no rule of order
    /// (the table of a layer unpacked is the one of version 1): a file and a
    /// path below it, in either order, is read, and it is the image of the
    /// layer that refuses it, at the pull, naming the path.
    #[tokio::test]
    async fn a_path_below_a_file_of_a_tar_is_read_and_refused_by_its_image() {
        for files in [
            [("a", &b"x"[..]), ("a/b", &b"y"[..])],
            [("a/b", &b"y"[..]), ("a", &b"x"[..])],
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (toc, handed) = unpacked(tar_of(&files), dir.path()).await.unwrap();
            assert_eq!((toc.entries.len(), handed), (2, 2));
            let e = velarx_fuse::layer_erofs::layer_image(&toc.entries)
                .err()
                .unwrap();
            assert!(e.contains("`a`"), "{files:?}: {e}");
        }
    }

    /// A content that is twice in a layer is handed over once, and an empty
    /// file is none.
    #[tokio::test]
    async fn a_content_is_handed_over_once() {
        let dir = tempfile::tempdir().unwrap();
        let files: [(&str, &[u8]); 4] =
            [("a", b"same"), ("b", b"same"), ("c", b""), ("d", b"other")];
        let (toc, handed) = unpacked(tar_of(&files), dir.path()).await.unwrap();
        assert_eq!((toc.entries.len(), handed), (4, 2));
    }

    /// While a layer is unpacked nothing in the staging appears under a name
    /// made of a digest, one that stops included: a process that looks a file
    /// up by its digest finds nothing it cannot trust; the names are given by
    /// the engine, after the replay.
    #[tokio::test]
    async fn no_name_of_a_digest_appears_while_a_layer_is_unpacked() {
        let big: Vec<u8> = (0..300 * 1024u32).map(|i| (i * 7 + 3) as u8).collect();
        let tar = tar_of(&[("big", &big), ("small", b"a small file"), ("again", &big)]);
        for cut in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let names = Names::watching(&[dir.path()]);
            let tar = if cut {
                tar[..tar.len() * 3 / 4].to_vec()
            } else {
                tar.clone()
            };
            let done = unpacked(tar, dir.path()).await;
            assert_eq!(done.is_err(), cut);
            let (seen, _) = names.finish();
            let named: Vec<&String> = seen.iter().filter(|n| is_digest_name(n)).collect();
            assert!(named.is_empty(), "named by a digest: {named:?}");
            assert_eq!(digest_names(dir.path()), Vec::<std::path::PathBuf>::new());
        }
    }

    /// The files are named by other threads while the archive is read on,
    /// more of them than wait at once: each entry has the digest of its own
    /// file, a content that is twice is handed over once.
    #[tokio::test]
    async fn the_files_of_a_layer_are_named_with_fs_verity_while_the_archive_is_read() {
        let _one = VERITY_TESTS.lock().await;
        let Ok(on) = std::env::var("VELARX_VERITY_DIR") else {
            return;
        };
        let contents: Vec<Vec<u8>> = (0..100u32).map(|i| i.to_le_bytes().repeat(300)).collect();
        let mut files: Vec<(String, &[u8])> = Vec::new();
        for (i, c) in contents.iter().enumerate() {
            files.push((format!("f{i}"), c));
        }
        files.push(("again".into(), &contents[7]));
        let tar = tar_of(
            &files
                .iter()
                .map(|(n, c)| (n.as_str(), *c))
                .collect::<Vec<_>>(),
        );
        // (with the sealers, and sealed here where none can be made)
        for none in [false, true] {
            NO_SEALERS.store(none, std::sync::atomic::Ordering::SeqCst);
            let dir = tempfile::tempdir_in(&on).unwrap();
            let (toc, handed) = unpacked_with(tar.clone(), dir.path(), true).await.unwrap();
            assert_eq!((toc.entries.len(), handed), (101, 100));
            for (e, (_, content)) in toc.entries.iter().zip(&files) {
                assert_eq!(
                    Digest::parse_key(e.digest.as_deref().unwrap()).unwrap(),
                    Digest::of(Algorithm::Sha256, content),
                    "{}",
                    e.name
                );
            }
        }
        NO_SEALERS.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// A sealer that panics fails its file, the unpacking ends with an error
    /// and does not wait for an answer that never comes.
    #[tokio::test]
    async fn a_sealer_that_panics_fails_the_layer() {
        let _one = VERITY_TESTS.lock().await;
        let files: Vec<(String, Vec<u8>)> = (0..40u32)
            .map(|i| (format!("f{i}"), i.to_le_bytes().repeat(10)))
            .collect();
        let tar = tar_of(
            &files
                .iter()
                .map(|(n, c)| (n.as_str(), &c[..]))
                .collect::<Vec<_>>(),
        );
        let dir = tempfile::tempdir().unwrap();
        PANIC_IN_SEAL.store(true, std::sync::atomic::Ordering::SeqCst);
        let done = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            unpacked_with(tar, dir.path(), true),
        )
        .await
        .expect("the unpacking does not hang");
        PANIC_IN_SEAL.store(false, std::sync::atomic::Ordering::SeqCst);
        let e = done.expect_err("the file that was lost is an error");
        assert!(e.to_string().contains("panicked"), "{e}");
    }
}
