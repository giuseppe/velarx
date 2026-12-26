// SPDX-License-Identifier: Apache-2.0
//! The files of a client's directory, received through its session
//! (`FileSync.DiffCopy`, the protocol of fsutil) into a directory of the
//! builder.
//!
//! The client walks its directory (what the patterns this end sends let
//! through) and sends a `STAT` packet for each entry, in the order of the
//! walk (a directory before what it holds), then a `STAT` without a stat.
//! The entries are numbered from 0 in that order; this end asks for the
//! content of a regular file with a `REQ` of its number, and the client
//! answers `DATA` packets of that number, the empty one last.  Once every
//! file is in, this end sends `FIN`, the client answers `FIN`, and both
//! close.  The modes are Go's (`os.FileMode`), the times nanoseconds.
//!
//! What the client sends is not trusted: a path is relative, has no `.`
//! or `..`, and its parent is a directory this end made for an earlier
//! entry (never a link, so nothing is created through one); a hard link
//! is to a regular file received before; nothing is created over an
//! entry that is there.  Devices, pipes and sockets are left out.

use crate::proto::fsutil::types::{packet::PacketType, Packet, Stat};
use crate::session::Session;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;
use tonic::Status;

const MODE_DIR: u32 = 1 << 31;
const MODE_SYMLINK: u32 = 1 << 27;
const MODE_DEVICE: u32 = 1 << 26;
const MODE_NAMED_PIPE: u32 = 1 << 25;
const MODE_SOCKET: u32 = 1 << 24;
const MODE_SETUID: u32 = 1 << 23;
const MODE_SETGID: u32 = 1 << 22;
const MODE_CHAR_DEVICE: u32 = 1 << 21;
const MODE_STICKY: u32 = 1 << 20;
const MODE_IRREGULAR: u32 = 1 << 19;
const MODE_TYPE: u32 = MODE_DIR
    | MODE_SYMLINK
    | MODE_NAMED_PIPE
    | MODE_SOCKET
    | MODE_DEVICE
    | MODE_CHAR_DEVICE
    | MODE_IRREGULAR;

/// The metadata keys of a `DiffCopy`.
const DIR_NAME: &str = "dir-name";
const INCLUDE_PATTERNS: &str = "include-patterns";
const EXCLUDE_PATTERNS: &str = "exclude-patterns";

/// The Unix permission bits of a Go file mode.
fn unix_mode(mode: u32) -> u32 {
    let mut m = mode & 0o777;
    for (go, unix) in [
        (MODE_SETUID, 0o4000),
        (MODE_SETGID, 0o2000),
        (MODE_STICKY, 0o1000),
    ] {
        if mode & go != 0 {
            m |= unix;
        }
    }
    m
}

/// `path` as the client sent it, checked: its components, and its parent
/// (`""` for the top).
fn checked(path: &str) -> Result<(&str, &str), Status> {
    let bad = || Status::invalid_argument(format!("the client sent the path {path:?}"));
    if path.is_empty()
        || path.starts_with('/')
        || path
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(bad());
    }
    Ok(path.rsplit_once('/').unwrap_or(("", path)))
}

/// What is done once every file is in: the modes and times, deepest
/// first.
struct Finish {
    path: PathBuf,
    mode: u32,
    mtime_ns: i64,
}

/// A file whose content is coming.
struct Incoming {
    file: tokio::fs::File,
    path: String,
}

/// Receive the directory `name` of the session into `dest` (an empty
/// directory): only what the `includes` patterns name, without what the
/// `excludes` patterns name (the client applies them, as `.dockerignore`
/// files are).  `budget` is the most bytes of file content still taken,
/// and goes down by what came.
pub(crate) async fn receive(
    session: &Session,
    name: &str,
    includes: &[String],
    excludes: &[String],
    dest: &Path,
    budget: &mut u64,
) -> Result<(), Status> {
    use crate::proto::moby::filesync::v1::file_sync_client::FileSyncClient;
    if !session.serves(crate::session::DIFF_COPY) {
        return Err(Status::failed_precondition(
            "the session of the client sends no files (FileSync.DiffCopy)",
        ));
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<Packet>(64);
    let mut request = tonic::Request::new(tokio_stream::wrappers::ReceiverStream::new(rx));
    let meta = request.metadata_mut();
    for (key, values) in [
        (DIR_NAME, &[name.to_string()][..]),
        (INCLUDE_PATTERNS, includes),
        (EXCLUDE_PATTERNS, excludes),
    ] {
        for (k, v) in metadata_of(key, values)? {
            meta.append(k, v);
        }
    }
    let mut client =
        FileSyncClient::with_origin(session.channel(), http::Uri::from_static(crate::h2::ORIGIN));
    let mut incoming = client
        .diff_copy(request)
        .await
        .map_err(|s| Status::new(s.code(), format!("the files of {name}: {}", s.message())))?
        .into_inner();
    let mut receiver = Receiver {
        dest: dest.to_path_buf(),
        dirs: HashSet::from([String::new()]),
        regular: HashSet::new(),
        files: HashMap::new(),
        finish: Vec::new(),
        next: 0,
        stats_done: false,
        fin_sent: false,
        name: name.to_string(),
    };
    loop {
        let Some(p) = incoming
            .message()
            .await
            .map_err(|s| Status::new(s.code(), format!("the files of {name}: {}", s.message())))?
        else {
            return Err(Status::aborted(format!(
                "the client ended the transfer of {name} before its end"
            )));
        };
        match PacketType::try_from(p.r#type) {
            Ok(PacketType::PacketStat) => match p.stat {
                Some(stat) => {
                    if let Some(id) = receiver.entry(stat).await? {
                        send(
                            &tx,
                            Packet {
                                r#type: PacketType::PacketReq as i32,
                                id,
                                ..Default::default()
                            },
                        )
                        .await?;
                    }
                }
                None => receiver.stats_done = true,
            },
            Ok(PacketType::PacketData) => {
                let taken = p.data.len() as u64;
                *budget = budget.checked_sub(taken).ok_or_else(|| {
                    Status::resource_exhausted(format!(
                        "the files of {name} are larger than the builder takes"
                    ))
                })?;
                receiver.data(p.id, &p.data).await?;
            }
            Ok(PacketType::PacketFin) => {
                if !receiver.fin_sent {
                    return Err(Status::invalid_argument(format!(
                        "the client ended the transfer of {name} before its files"
                    )));
                }
                break;
            }
            Ok(PacketType::PacketErr) => {
                return Err(Status::unknown(format!(
                    "the files of {name}: {}",
                    String::from_utf8_lossy(&p.data)
                )))
            }
            Ok(PacketType::PacketReq) | Err(_) => {
                return Err(Status::invalid_argument(format!(
                    "the client sent a packet of the type {} in the transfer of {name}",
                    p.r#type
                )))
            }
        }
        if receiver.stats_done && receiver.files.is_empty() && !receiver.fin_sent {
            send(
                &tx,
                Packet {
                    r#type: PacketType::PacketFin as i32,
                    ..Default::default()
                },
            )
            .await?;
            receiver.fin_sent = true;
        }
    }
    drop(tx);
    let finish = std::mem::take(&mut receiver.finish);
    tokio::task::spawn_blocking(move || finish_all(finish))
        .await
        .map_err(|e| Status::internal(e.to_string()))?
        .map_err(|e| Status::internal(format!("the files of {name}: {e}")))
}

async fn send(tx: &tokio::sync::mpsc::Sender<Packet>, p: Packet) -> Result<(), Status> {
    tx.send(p)
        .await
        .map_err(|_| Status::aborted("the transfer of the files ended"))
}

/// The metadata of `key` with `values`: as they are when they are header
/// values, else each escaped (`%XX`) and `KEY-encoded: 1`, as BuildKit's
/// clients decode it.
fn metadata_of(
    key: &'static str,
    values: &[String],
) -> Result<
    Vec<(
        &'static str,
        tonic::metadata::MetadataValue<tonic::metadata::Ascii>,
    )>,
    Status,
> {
    let plain = values
        .iter()
        .all(|v| v.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'%'));
    let mut out = Vec::new();
    for v in values {
        let text = if plain {
            v.clone()
        } else {
            v.bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || b"-._~/*?[]!^".contains(&b) {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect()
        };
        out.push((
            key,
            text.parse()
                .map_err(|_| Status::invalid_argument(format!("the pattern {v:?}")))?,
        ));
    }
    if !plain {
        let encoded: &'static str = match key {
            DIR_NAME => "dir-name-encoded",
            INCLUDE_PATTERNS => "include-patterns-encoded",
            _ => "exclude-patterns-encoded",
        };
        out.push((encoded, tonic::metadata::MetadataValue::from_static("1")));
    }
    Ok(out)
}

struct Receiver {
    dest: PathBuf,
    /// The directories made, by their paths
    dirs: HashSet<String>,
    /// The regular files made, the targets a hard link may have
    regular: HashSet<String>,
    /// The files whose content is coming, by their numbers
    files: HashMap<u32, Incoming>,
    finish: Vec<Finish>,
    next: u32,
    stats_done: bool,
    fin_sent: bool,
    name: String,
}

impl Receiver {
    /// Make the entry `stat`: the number to ask its content by when it is
    /// a file with content.
    async fn entry(&mut self, stat: Stat) -> Result<Option<u32>, Status> {
        let n = self.next;
        self.next += 1;
        if self.stats_done {
            return Err(Status::invalid_argument(format!(
                "the client sent {} after the end of {}",
                stat.path, self.name
            )));
        }
        let (parent, _) = checked(&stat.path)?;
        if !self.dirs.contains(parent) {
            return Err(Status::invalid_argument(format!(
                "the client sent {} before its directory",
                stat.path
            )));
        }
        let path = self.dest.join(&stat.path);
        let failed = |e: std::io::Error| Status::internal(format!("{}: {e}", stat.path));
        let mode = stat.mode;
        let mut asked = None;
        match mode & MODE_TYPE {
            MODE_DIR => {
                tokio::fs::create_dir(&path).await.map_err(failed)?;
                self.dirs.insert(stat.path.clone());
                // (the builder writes into it and removes it: its own bits
                // stay)
                self.finish(path, unix_mode(mode) | 0o700, stat.mod_time);
            }
            MODE_SYMLINK => {
                tokio::fs::symlink(&stat.linkname, &path)
                    .await
                    .map_err(failed)?;
            }
            0 if !stat.linkname.is_empty() => {
                if !self.regular.contains(&stat.linkname) {
                    return Err(Status::invalid_argument(format!(
                        "the client sent {} as a link to {}, which is no file it sent",
                        stat.path, stat.linkname
                    )));
                }
                tokio::fs::hard_link(self.dest.join(&stat.linkname), &path)
                    .await
                    .map_err(failed)?;
            }
            0 => {
                let file = tokio::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                    .await
                    .map_err(failed)?;
                self.regular.insert(stat.path.clone());
                self.files.insert(
                    n,
                    Incoming {
                        file,
                        path: stat.path.clone(),
                    },
                );
                // (the builder reads it)
                self.finish(path, unix_mode(mode) | 0o400, stat.mod_time);
                asked = Some(n);
            }
            _ => tracing::debug!("{}: not a file, a directory or a link: left out", stat.path),
        }
        Ok(asked)
    }

    fn finish(&mut self, path: PathBuf, mode: u32, mtime_ns: i64) {
        self.finish.push(Finish {
            path,
            mode,
            mtime_ns,
        });
    }

    async fn data(&mut self, id: u32, data: &[u8]) -> Result<(), Status> {
        let failed = |path: &str, e: std::io::Error| Status::internal(format!("{path}: {e}"));
        if data.is_empty() {
            let Some(mut done) = self.files.remove(&id) else {
                return Err(Status::invalid_argument(format!(
                    "the client sent the end of a file it was not asked ({id})"
                )));
            };
            return done.file.flush().await.map_err(|e| failed(&done.path, e));
        }
        let Some(f) = self.files.get_mut(&id) else {
            return Err(Status::invalid_argument(format!(
                "the client sent data of a file it was not asked ({id})"
            )));
        };
        f.file.write_all(data).await.map_err(|e| failed(&f.path, e))
    }
}

/// The modes and the times of what was received, the entries inside a
/// directory before the directory.
fn finish_all(finish: Vec<Finish>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for f in finish.into_iter().rev() {
        let time = std::time::UNIX_EPOCH
            + std::time::Duration::from_nanos(u64::try_from(f.mtime_ns).unwrap_or(0));
        let file = std::fs::File::open(&f.path)?;
        file.set_permissions(std::fs::Permissions::from_mode(f.mode))?;
        file.set_modified(time)?;
    }
    Ok(())
}

/// The patterns of a `.dockerignore` file, as Docker's clients read them:
/// a line each, without the comments (`#` first), the blanks around and
/// the empty lines; a path cleaned, relative, and its `!` kept.
pub(crate) fn ignore_patterns(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = if n == 0 {
            line.trim_start_matches('\u{feff}')
        } else {
            line
        };
        if line.starts_with('#') {
            continue;
        }
        let mut pattern = line.trim();
        if pattern.is_empty() {
            continue;
        }
        let invert = pattern.starts_with('!');
        if invert {
            pattern = pattern[1..].trim();
        }
        let mut cleaned = String::new();
        if !pattern.is_empty() {
            cleaned = clean(pattern);
            if cleaned.len() > 1 && cleaned.starts_with('/') {
                cleaned.remove(0);
            }
        }
        out.push(if invert {
            format!("!{cleaned}")
        } else {
            cleaned
        });
    }
    out
}

/// Go's `path.Clean`: one `/` between the names, no `.`, a `..` taking
/// the name before it.
fn clean(path: &str) -> String {
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => match parts.last() {
                Some(&last) if last != ".." => {
                    parts.pop();
                }
                _ if rooted => {}
                _ => parts.push(".."),
            },
            c => parts.push(c),
        }
    }
    let joined = parts.join("/");
    match (rooted, joined.is_empty()) {
        (true, _) => format!("/{joined}"),
        (false, true) => ".".to_string(),
        (false, false) => joined,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignore_files_as_docker_reads_them() {
        let text =
            "\u{feff}# a comment\n\n  node_modules  \n/build/\n!build/keep\n./a/../b//c\n! \n";
        assert_eq!(
            ignore_patterns(text),
            ["node_modules", "build", "!build/keep", "b/c", "!"]
        );
        assert_eq!(clean("a/./b/../../.."), "..");
        assert_eq!(clean("/../a"), "/a");
    }

    #[test]
    fn paths_of_the_client_are_checked() {
        assert_eq!(checked("a").unwrap(), ("", "a"));
        assert_eq!(checked("a/b/c").unwrap(), ("a/b", "c"));
        for bad in ["", "/a", "a/../b", "./a", "a//b", "a/", ".."] {
            assert!(checked(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn go_modes_are_unix_modes() {
        assert_eq!(unix_mode(MODE_DIR | 0o755), 0o755);
        assert_eq!(unix_mode(MODE_SETUID | MODE_STICKY | 0o644), 0o5644);
    }

    #[test]
    fn patterns_that_are_not_header_values_are_escaped() {
        let plain = metadata_of(EXCLUDE_PATTERNS, &["*.o".to_string()]).unwrap();
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0].1, "*.o");
        let escaped = metadata_of(EXCLUDE_PATTERNS, &["é 1%".to_string()]).unwrap();
        assert_eq!(escaped[0].1, "%C3%A9%201%25");
        assert_eq!(escaped[1].0, "exclude-patterns-encoded");
    }
}
