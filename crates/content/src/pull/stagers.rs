// SPDX-License-Identifier: Apache-2.0
//! The small files of a layer made here are hashed and written on a few
//! threads: making a file costs far more than reading a small one, and the
//! walk that reads them for the tar stream does not wait for it.

use super::session::Session;
use super::stream::{stage_bytes, StagedFile};
use std::io;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use velarx_types::digest::Algorithm;

/// The most threads that write files.
const THREADS: usize = 4;

/// Files that wait for a thread (each at most `SMALL_FILE` bytes).
const WAITING: usize = 2 * THREADS;

/// Where a file is in the layer: its entry and its use.
struct Job {
    entry: usize,
    file: usize,
    data: Vec<u8>,
}

type Staged = io::Result<Vec<(usize, usize, StagedFile)>>;

pub(super) struct Stagers {
    session: Arc<Session>,
    alg: Algorithm,
    jobs: Option<SyncSender<Job>>,
    threads: Vec<JoinHandle<Staged>>,
}

fn work(session: &Session, alg: Algorithm, jobs: &Mutex<Receiver<Job>>) -> Staged {
    let mut done = Vec::new();
    loop {
        // (the lock is held while waiting for a job, not while staging it)
        let next = jobs.lock().expect("no thread panics with it").recv();
        let Ok(job) = next else {
            return Ok(done);
        };
        let staged = stage_bytes(session, alg, &job.data)?;
        done.push((job.entry, job.file, staged));
    }
}

impl Stagers {
    /// No thread is made before there is a file for it.
    pub fn new(session: Arc<Session>, alg: Algorithm) -> Self {
        Self {
            session,
            alg,
            jobs: None,
            threads: Vec::new(),
        }
    }

    fn start(&mut self) -> io::Result<SyncSender<Job>> {
        let (send, receive) = sync_channel(WAITING);
        let receive = Arc::new(Mutex::new(receive));
        let n = std::thread::available_parallelism().map_or(1, |n| n.get().min(THREADS));
        for _ in 0..n {
            let (session, alg, jobs) = (self.session.clone(), self.alg, receive.clone());
            self.threads.push(
                std::thread::Builder::new()
                    .name("stage".into())
                    .spawn(move || work(&session, alg, &jobs))?,
            );
        }
        Ok(send)
    }

    pub fn stage(&mut self, entry: usize, file: usize, data: Vec<u8>) -> io::Result<()> {
        let jobs = match &self.jobs {
            Some(jobs) => jobs,
            None => {
                let jobs = self.start()?;
                self.jobs.insert(jobs)
            }
        };
        // (all threads gone: each of them failed, and `finish` says how)
        if jobs.send(Job { entry, file, data }).is_err() {
            self.finish()?;
        }
        Ok(())
    }

    /// What was staged, or the first error.
    pub fn finish(&mut self) -> Staged {
        self.jobs = None;
        let mut all = Vec::new();
        let mut failed = None;
        for thread in self.threads.drain(..) {
            match thread.join() {
                Ok(Ok(done)) => all.extend(done),
                Ok(Err(e)) => failed = failed.or(Some(e)),
                Err(_) => failed = failed.or(Some(io::Error::other("a staging thread panicked"))),
            }
        }
        failed.map_or(Ok(all), Err)
    }
}

impl Drop for Stagers {
    /// A walk that failed: nothing writes to the session any more once it
    /// is over.
    fn drop(&mut self) {
        let _ = self.finish();
    }
}
