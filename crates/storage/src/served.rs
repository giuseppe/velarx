// SPDX-License-Identifier: Apache-2.0
//! What is served to a peer: the limit and the bytes of a chunk in a file.

/// The most a chunk (or file) served to a peer may weigh.
pub const MAX_SERVED_BYTES: usize = 16 * 1024 * 1024;

/// The bytes of a chunk in a file: `len` bytes of `file` from `offset`.
#[derive(Debug)]
pub struct ChunkFile {
    pub file: std::fs::File,
    pub offset: u64,
    pub len: u64,
}

impl ChunkFile {
    /// The file with its position at the start of the range: a reader that
    /// takes `len` bytes from it reads the range.
    pub fn positioned(mut self) -> std::io::Result<std::fs::File> {
        std::io::Seek::seek(&mut self.file, std::io::SeekFrom::Start(self.offset))?;
        Ok(self.file)
    }
}
