// SPDX-License-Identifier: Apache-2.0
//! The stream of a layer: the frames of its tar (`decompress` inflates what
//! a worker received and hashes the tar, the diff id), and the staging of a
//! regular file of a layer made here (`stage_file`).

use super::session::Session;
use super::LayerReport;
use bytes::Bytes;
use std::io::{self, Read};
use std::sync::Arc;
use tokio::sync::mpsc;
use velarx_files::sparse::{read_sparse, zeros, Piece};
use velarx_storage::Toc;
use velarx_types::digest::{Absorb, Algorithm, Digest, DigestWriter, Offloaded};

/// Size of the frames of the uncompressed stream.
pub const FRAME_SIZE: usize = 1024 * 1024;

/// Files up to this size are kept in memory, hashed and written under their
/// final name: no temporary file, no rename.
pub(super) const SMALL_FILE: u64 = 256 * 1024;

/// From this size on, the digests of a file of a layer made here are each
/// computed on a thread of its own (below it the threads cost more than they
/// save).
const BESIDE_MIN: u64 = 1024 * 1024;

/// The hasher of a file of `size` bytes: beside the read and the other
/// hashes of the same bytes when the file is big.
pub(super) fn file_hasher<H: Absorb + Send + 'static>(size: u64, hasher: H) -> Offloaded<H> {
    if size >= BESIDE_MIN {
        Offloaded::new(hasher)
    } else {
        Offloaded::here(hasher)
    }
}

/// Frames in flight between two stages.
pub const CHANNEL_DEPTH: usize = 4;

pub type Frame = io::Result<Bytes>;

/// A `Read` over a channel of frames.
pub struct ChannelReader {
    rx: mpsc::Receiver<Frame>,
    current: Bytes,
}

impl ChannelReader {
    pub fn new(rx: mpsc::Receiver<Frame>) -> Self {
        Self {
            rx,
            current: Bytes::new(),
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.current.is_empty() {
            match self.rx.blocking_recv() {
                Some(Ok(b)) => self.current = b,
                Some(Err(e)) => return Err(e),
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.current.len());
        buf[..n].copy_from_slice(&self.current[..n]);
        bytes::Buf::advance(&mut self.current, n);
        Ok(n)
    }
}

/// Fill `buf` (of [`FRAME_SIZE`] bytes, which one frame after another
/// reuses) from `r`; the bytes it holds.
fn read_frame<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = r.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Decompress the blob and hand out the frames of the tar stream; its size
/// once uncompressed.
pub fn decompress(
    compressed: mpsc::Receiver<Frame>,
    frames: mpsc::Sender<Frame>,
    max_size: u64,
) -> io::Result<u64> {
    let mut input = ChannelReader::new(compressed);
    let mut head = [0u8; 4];
    let mut got = 0;
    while got < head.len() {
        let n = input.read(&mut head[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    let input = io::Cursor::new(head[..got].to_vec()).chain(input);
    let kind = velarx_tarsplit::decompress::sniff(&head[..got]);
    let mut reader = velarx_tarsplit::decompress::Decoder::new(kind, io::BufReader::new(input))?;

    let mut size = 0u64;
    // (zeroed once: a frame is a copy of what was read into it)
    let mut buf = vec![0u8; FRAME_SIZE];
    loop {
        let filled = read_frame(&mut reader, &mut buf)?;
        if filled == 0 {
            break;
        }
        size += filled as u64;
        if size > max_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the layer is larger than {max_size} bytes once uncompressed ([pull] max_inflate_ratio, inflate_floor_mib, max_layer_gib)"),
            ));
        }
        if frames
            .blocking_send(Ok(Bytes::copy_from_slice(&buf[..filled])))
            .is_err()
        {
            // The parser stopped; its error is the one to report.
            break;
        }
    }
    Ok(size)
}

pub use crate::pull::entry::FileUse;

#[derive(Clone)]
pub struct Ingested {
    pub toc: Arc<Toc>,
    pub files: Vec<FileUse>,
    pub report: LayerReport,
    pub diff_id: Digest,
    /// The zstd compressed tar-split of the layer.
    pub tarsplit: bytes::Bytes,
}

/// A regular file written to the session.
pub(super) struct StagedFile {
    /// What the file is known by from now on: the hash of its content in
    /// the algorithm of its layer, or its fs-verity digest when the store (or
    /// the session) has the file already
    pub(super) key: String,
    /// The hash of its content, in the algorithm of its layer
    pub(super) content: String,
    /// Whether the file was written: it was not if the store has it
    pub(super) added: bool,
    /// Its fs-verity digest, where [`stage_file`] measured it
    pub(super) verity: Option<String>,
}

/// Give the first `size` bytes of `file` to the digest of its content
/// (`hasher`), to `seen` (the tar stream) and to `data` (what is made of the
/// file).  A hole of the file is not read: `data` is told its length, and
/// `hasher` and `seen` take zeros from memory.
pub(super) fn read_content(
    file: &std::fs::File,
    size: u64,
    hasher: &mut Offloaded<DigestWriter>,
    seen: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    data: &mut dyn FnMut(Piece<'_>) -> io::Result<()>,
) -> io::Result<()> {
    read_sparse(file, size, 256 << 10, &mut |piece| match piece {
        Piece::Data(d) => {
            seen(d)?;
            hasher.update(d);
            data(Piece::Data(d))
        }
        Piece::Zeros(len) => {
            data(Piece::Zeros(len))?;
            zeros(len).try_for_each(|z| {
                hasher.update(z);
                seen(z)
            })
        }
    })
}

/// [`stage_file`] of the content of a small file, which is in memory.
pub(super) fn stage_bytes(
    session: &Session,
    alg: Algorithm,
    data: &[u8],
) -> io::Result<StagedFile> {
    let content = Digest::of(alg, data).to_string();
    let verity = velarx_storage::fsverity_digest_of(alg, data);
    let (key, added) = session.put_measured(&content, &verity, data)?;
    Ok(StagedFile {
        key,
        content,
        added,
        verity: None,
    })
}

/// Write the content of a regular file larger than [`SMALL_FILE`] to the
/// session.  Both digests of the
/// content are made in the one pass over its bytes: its hash in `alg` (the
/// algorithm of the digests of its layer), which the layer knows it by, and
/// its fs-verity digest, which the store names it by; a file the store has is
/// not kept, and is known by the digest the store has it by.  `seen` is given
/// every byte of the content, in order.
pub(super) fn stage_file(
    session: &Session,
    alg: Algorithm,
    entry: &std::fs::File,
    size: u64,
    seen: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<StagedFile> {
    let (file, path) = session.create_temp()?;
    let mut hasher = file_hasher(size, DigestWriter::new(alg));
    let mut verity = file_hasher(size, velarx_storage::VerityHasher::new(alg));
    let result = (|| -> io::Result<()> {
        // a sparse file keeps its holes, which cost no disk
        let mut out = velarx_storage::SparseWriter::new(&file);
        read_content(entry, size, &mut hasher, seen, &mut |piece| match piece {
            Piece::Data(d) => {
                verity.update(d);
                out.write(d)
            }
            Piece::Zeros(len) => {
                verity.call(move |v| v.update_zeros(len));
                out.write_zeros(len)
            }
        })?;
        out.finish().map(|_| ())
    })();
    drop(file);
    if let Err(e) = result {
        let _ = std::fs::remove_file(&path);
        return Err(e);
    }
    let content = hasher.finish().finalize().to_string();
    let verity = verity.finish().finish();
    let (key, added) = session.adopt_measured(&path, &content, &verity, size)?;
    Ok(StagedFile {
        key,
        content,
        added,
        verity: Some(verity),
    })
}
