// SPDX-License-Identifier: Apache-2.0
//! The reuse hints of a fetch: the chunks of the store a fetcher may take.

use crate::fetcher::fetch::Reuse;
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;

/// The reuse hints of a fetch: for each file asked for (its content key),
/// the chunks of it the store holds.  The fetcher is never given a file of
/// the store: the engine copies the bytes of exactly those chunks into ONE
/// file with no name in the staging of the layer (a reflink where the file
/// system has them), which it hands read-only.  Only a fetcher that
/// announces the word `reuse` is given it.
#[derive(Default)]
pub struct Reuses {
    /// chunk sha256, offset in `file`, size
    by_key: HashMap<String, Vec<(String, u64, u64)>>,
    /// The chunks, written; then the same file opened read-only
    file: Option<File>,
    len: u64,
}

impl Reuses {
    /// The chunk `chunk` of the file `key` is `size` bytes at `offset` of
    /// `from` (a file of the store): copied into the file of the hints,
    /// made in the staging directory `dir` of the layer on first use.
    pub fn hint(
        &mut self,
        dir: &File,
        key: &str,
        chunk: String,
        from: &File,
        (offset, size): (u64, u64),
    ) -> io::Result<()> {
        if self.file.is_none() {
            self.file = Some(crate::pull::unnamed::unnamed_file_at(dir)?);
        }
        let to = self.file.as_ref().expect("made above");
        let (mut off_in, mut off_out, mut left) = (offset, self.len, size);
        while left > 0 {
            let n = rustix::fs::copy_file_range(
                from,
                Some(&mut off_in),
                to,
                Some(&mut off_out),
                usize::try_from(left).unwrap_or(usize::MAX),
            )?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "a chunk of the store ends early",
                ));
            }
            left -= n as u64;
        }
        self.by_key
            .entry(key.to_string())
            .or_default()
            .push((chunk, self.len, size));
        self.len += size;
        Ok(())
    }

    /// The hints are complete: the file is handed read-only from now on.
    pub fn sealed(mut self) -> io::Result<Self> {
        if let Some(file) = self.file.take() {
            file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o400))?;
            self.file = Some(velarx_sys::fd::reopen_read_only(&file)?);
        }
        Ok(self)
    }

    /// The hints of the files `keys` and the one descriptor they name.
    pub(super) fn of(&self, keys: &[String]) -> io::Result<(Vec<Reuse>, Vec<OwnedFd>)> {
        let hints: Vec<Reuse> = keys
            .iter()
            .filter_map(|k| self.by_key.get(k))
            .flatten()
            .map(|(chunk, offset, size)| Reuse {
                chunk: chunk.clone(),
                fd: 0,
                offset: *offset,
                length: *size,
            })
            .collect();
        match (&self.file, hints.is_empty()) {
            (Some(file), false) => Ok((hints, vec![OwnedFd::from(file.try_clone()?)])),
            _ => Ok((Vec::new(), Vec::new())),
        }
    }
}
