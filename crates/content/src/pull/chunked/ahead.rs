// SPDX-License-Identifier: Apache-2.0
//! The files of a replay read ahead of it: opening and reading very many
//! small files takes longer than hashing them, so a few threads do it while
//! the replay hashes, in the order of the layer.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::Arc;

/// The threads that read.
const READERS: usize = 4;
/// The files a thread hands over at once: a wake-up for each would cost
/// what the read ahead saves.
const BATCH: usize = 32;
/// The batches each has read and not handed over, at most.
const WAITING: usize = 2;
/// The fewest files read ahead: threads cost more than they save for a few.
const FEW: usize = 256;
/// The largest file read ahead: a longer one is read as it is hashed.
const SMALL: u64 = 64 << 10;
/// The length of a file that was not read ahead: more than any batch holds.
const UNREAD: u32 = u32::MAX;

pub(super) struct ReadAhead {
    /// The files, in the order they are asked for
    paths: Arc<Vec<PathBuf>>,
    /// The thread `i % READERS` reads the batch `i`: for each file its
    /// length ([`UNREAD`] for none) and its content
    read: Vec<Receiver<Vec<u8>>>,
    /// The batch of the file `next`, and where that file starts in it
    batch: Vec<u8>,
    at: usize,
    next: usize,
}

impl ReadAhead {
    /// Read `paths` ahead: none for a few files, or when no thread can be
    /// made.
    pub(super) fn new(paths: Vec<PathBuf>) -> Option<Self> {
        if paths.len() < FEW {
            return None;
        }
        let paths = Arc::new(paths);
        let read = (0..READERS)
            .map(|first| {
                let (send, read) = sync_channel(WAITING);
                let paths = paths.clone();
                std::thread::Builder::new()
                    .spawn(move || {
                        for files in paths.chunks(BATCH).skip(first).step_by(READERS) {
                            let mut batch = Vec::new();
                            files.iter().for_each(|path| read_small(path, &mut batch));
                            // (ends with the replay, which drops its end)
                            if send.send(batch).is_err() {
                                break;
                            }
                        }
                    })
                    .ok()?;
                Some(read)
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            paths,
            read,
            batch: Vec::new(),
            at: 0,
            next: 0,
        })
    }

    /// The content of the file `path`, when it is the next one and was read.
    /// What is not read here (a long file, a failure, a file out of order)
    /// is the caller's to read.
    pub(super) fn take(&mut self, path: &Path) -> Option<Vec<u8>> {
        if self.paths.get(self.next).is_none_or(|next| next != path) {
            return None;
        }
        if self.next.is_multiple_of(BATCH) {
            self.batch = self.read[self.next / BATCH % READERS].recv().ok()?;
            self.at = 0;
        }
        self.next += 1;
        let (len, rest) = self.batch.get(self.at..)?.split_first_chunk()?;
        self.at += len.len();
        let data = rest.get(..usize::try_from(u32::from_ne_bytes(*len)).ok()?)?;
        self.at += data.len();
        Some(data.to_vec())
    }
}

/// Append to `batch` the length and the content of a file of at most
/// [`SMALL`] bytes; [`UNREAD`] and nothing for another.
fn read_small(path: &Path, batch: &mut Vec<u8>) {
    let start = batch.len();
    batch.extend_from_slice(&UNREAD.to_ne_bytes());
    let read = std::fs::File::open(path).and_then(|file| file.take(SMALL + 1).read_to_end(batch));
    match read {
        Ok(len) if len as u64 <= SMALL => {
            batch[start..start + 4].copy_from_slice(&(len as u32).to_ne_bytes());
        }
        _ => batch.truncate(start + 4),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_files_read_ahead_are_those_of_the_paths_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let paths: Vec<PathBuf> = (0..FEW + BATCH * READERS + 7)
            .map(|i| {
                let path = dir.path().join(i.to_string());
                let len = match i {
                    3 => SMALL as usize + 1,
                    4 => SMALL as usize,
                    _ => i % 100,
                };
                std::fs::write(&path, vec![i as u8; len]).unwrap();
                path
            })
            .collect();
        std::fs::remove_file(&paths[5]).unwrap();
        assert!(ReadAhead::new(paths[..FEW - 1].to_vec()).is_none());
        let mut ahead = ReadAhead::new(paths.clone()).unwrap();
        // (not the next one)
        assert_eq!(ahead.take(&paths[1]), None);
        for (i, path) in paths.iter().enumerate() {
            // (a long file and one that is gone are the caller's to read)
            let want = (i != 3 && i != 5).then(|| std::fs::read(path).unwrap());
            assert_eq!(ahead.take(path), want, "{i}");
        }
        assert_eq!(ahead.take(&paths[0]), None);
    }

    /// The readers end with a replay that stops early.
    #[test]
    fn a_read_ahead_dropped_early_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, "x").unwrap();
        let ahead = ReadAhead::new(vec![path; FEW]).unwrap();
        drop(ahead);
    }
}
