// SPDX-License-Identifier: Apache-2.0
//! A streaming tar reader for archives that are not trusted yet.
//!
//! A layer is parsed while it is downloaded, before its digest can be
//! checked, so everything here is bounded: names, extension headers and
//! extended attributes have caps, nothing is allocated from a size declared
//! in the archive, and a malformed header is an error (never a panic).
//! Sparse files are refused.  The results are only used if the diff id of the
//! layer matches the image configuration.

use std::collections::BTreeMap;
use std::io::{self, Read};

use velarx_base::filename;
use velarx_tar_core::{
    check_names, classify, confine, consume, entry_size, extension_padding, fits_u32, has_devices,
    may_extend, mode_bits, mtime_secs, prefix_field, settle_kind, source, step, Class, Refusal,
    Source,
};
pub use velarx_tar_core::{Kind, MAX_NAME_LEN, MAX_PATH_DEPTH};
use velarx_tarsplit_header::{
    self as header, checksum_ok, cstr, decimal, padding, pax_record, pax_time, NumError, PaxError,
    BLOCK,
};

// (the core and the header crate have each their constant)
const _: () = assert!(velarx_tar_core::BLOCK == BLOCK);

/// Whether a name has more than `MAX_PATH_DEPTH` components.
pub fn too_deep(path: &str) -> bool {
    velarx_tar_core::too_deep(path.as_bytes())
}

/// Extended attributes of one entry.
pub const MAX_XATTRS: usize = 1024;

/// Total size of the names and values of the extended attributes of an entry.
pub const MAX_XATTR_BYTES: usize = 1024 * 1024;

/// The header of an entry, with the PAX and GNU extensions applied.
#[derive(Debug, Clone)]
pub struct Header {
    /// The name of the entry, as the archive has it (not normalized); this
    /// and the link target are texts of names ([`filename`]).
    pub path: String,
    /// The type of the entry.
    pub kind: Kind,
    /// The size of the content that follows the header: as declared for a
    /// regular file, 0 for every other kind.
    pub size: u64,
    /// The permission bits, with setuid, setgid and sticky.
    pub mode: u32,
    /// The owner.
    pub uid: u32,
    /// The group.
    pub gid: u32,
    /// The modification time: seconds since the epoch (before it for a time
    /// before 1970) and the nanoseconds after them.
    pub mtime: (i64, u32),
    /// The target of a symbolic or hard link.
    pub link: Option<String>,
    /// The major number of a device.
    pub dev_major: u32,
    /// The minor number of a device.
    pub dev_minor: u32,
    /// The extended attributes (PAX `SCHILY.xattr.` records).
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// The error of a header the core refuses.
fn refused(r: Refusal) -> io::Error {
    match r {
        Refusal::Sparse => invalid("sparse files are not supported"),
        Refusal::Unsupported(flag) => invalid(format!("unsupported tar entry type {flag:#x}")),
        Refusal::ExtensionTooLarge => invalid("tar extension header is too large"),
        Refusal::TooManyExtensions => invalid("too many tar extension headers"),
        Refusal::NameTooLong => invalid(format!(
            "tar path is too long (more than {MAX_NAME_LEN} bytes)"
        )),
        Refusal::NameTooDeep => invalid(format!(
            "tar path is too deep (more than {MAX_PATH_DEPTH} components)"
        )),
        Refusal::NulInName => invalid("tar path contains a NUL"),
    }
}

/// The value of a property by the rules of the core: what a GNU record
/// says, else what a PAX record says, else `None` for the header block.
fn chosen<T>(gnu: Option<T>, pax: Option<T>) -> Option<T> {
    match source(gnu.is_some(), pax.is_some()) {
        Source::Gnu => gnu,
        Source::Pax => pax,
        Source::Header => None,
    }
}

/// An octal or base-256 number field, as `header::number` reads it.
fn number(field: &[u8], what: &str) -> io::Result<u64> {
    header::number(field).map_err(|e| num_error(e, what))
}

fn num_error(e: NumError, what: &str) -> io::Error {
    invalid(match e {
        NumError::Negative => format!("negative {what}"),
        NumError::Overflow => format!("{what} overflows"),
        NumError::Invalid => format!("invalid {what}"),
    })
}

/// The text of the name `bytes` of an archive.
fn name_of(bytes: &[u8]) -> io::Result<String> {
    if bytes.contains(&0) {
        return Err(refused(Refusal::NulInName));
    }
    Ok(filename::from_bytes(bytes.to_vec()))
}

/// The properties a PAX record or a GNU extension can override.
#[derive(Default)]
struct Overrides {
    path: Option<String>,
    link: Option<String>,
    size: Option<u64>,
    uid: Option<u64>,
    gid: Option<u64>,
    mtime: Option<(i64, u32)>,
    xattrs: BTreeMap<String, Vec<u8>>,
    xattr_bytes: usize,
}

fn nonempty(s: String) -> Option<String> {
    (!s.is_empty()).then_some(s)
}

/// Parse `len key=value\n` records.
fn parse_pax(data: &[u8], out: &mut Overrides) -> io::Result<()> {
    let mut rest = data;
    while !rest.is_empty() {
        let record = pax_record(rest).map_err(|e| match e {
            PaxError::Length => invalid("invalid PAX record length"),
            PaxError::Record => invalid("invalid PAX record"),
        })?;
        let key =
            std::str::from_utf8(&rest[record.key]).map_err(|_| invalid("PAX key is not UTF-8"))?;
        let value = &rest[record.value];
        rest = &rest[record.len..];
        match key {
            // (an empty name keeps that of the header, as for Go)
            "path" => out.path = nonempty(name_of(value)?),
            "linkpath" => out.link = nonempty(name_of(value)?),
            "size" => out.size = Some(decimal(value).map_err(|_| invalid("invalid PAX size"))?),
            "uid" | "gid" => {
                let v = decimal(value).map_err(|_| invalid("invalid PAX id"))?;
                if key == "uid" {
                    out.uid = Some(v)
                } else {
                    out.gid = Some(v)
                }
            }
            "mtime" => {
                out.mtime = Some(pax_time(value).map_err(|_| invalid("invalid PAX mtime"))?);
            }
            // the formats of GNU tar that store a file with holes as a
            // regular entry of its packed data: as the sparse type, refused
            _ if key.starts_with("GNU.sparse.") => {
                return Err(invalid("sparse files are not supported"));
            }
            _ => {
                if let Some(name) = key.strip_prefix("SCHILY.xattr.") {
                    if out.xattrs.len() >= MAX_XATTRS {
                        return Err(invalid("too many extended attributes"));
                    }
                    out.xattr_bytes += name.len() + value.len();
                    if out.xattr_bytes > MAX_XATTR_BYTES {
                        return Err(invalid("extended attributes are too large"));
                    }
                    out.xattrs.insert(name.to_string(), value.to_vec());
                }
            }
        }
    }
    Ok(())
}

/// What a reader of a tar stream reports besides the entries: the bytes of
/// the stream that are not file content, and the content of each entry.
pub trait Sink {
    /// Headers, padding and the end of the archive.
    fn segment(&mut self, data: &[u8]) -> io::Result<()>;
    /// An entry starts (its header was reported as a segment).
    fn file_begin(&mut self, header: &Header) -> io::Result<()>;
    /// Bytes of the content of the entry.
    fn file_data(&mut self, data: &[u8]) -> io::Result<()>;
    /// The content of the entry is over (its padding comes as a segment).
    fn file_end(&mut self) -> io::Result<()>;
}

/// The sink of a reader that only wants the entries.
pub struct NoSink;

impl Sink for NoSink {
    fn segment(&mut self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn file_begin(&mut self, _: &Header) -> io::Result<()> {
        Ok(())
    }
    fn file_data(&mut self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn file_end(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reader of the entries of a tar archive.
pub struct TarReader<R: Read, S: Sink = NoSink> {
    inner: R,
    /// Bytes of the current entry not read yet.
    remaining: u64,
    /// Padding after the data of the current entry.
    padding: u64,
    finished: bool,
    in_entry: bool,
    sink: S,
}

impl<R: Read> TarReader<R> {
    /// A reader of the archive `inner`.
    pub fn new(inner: R) -> Self {
        Self::with_sink(inner, NoSink)
    }
}

impl<R: Read, S: Sink> TarReader<R, S> {
    /// A reader that reports every byte of the stream to `sink`; the stream
    /// has to be read to its end with `finish`.
    pub fn with_sink(inner: R, sink: S) -> Self {
        Self {
            inner,
            remaining: 0,
            padding: 0,
            finished: false,
            in_entry: false,
            sink,
        }
    }

    /// The reader the archive is read from.
    pub fn into_inner(self) -> R {
        self.inner
    }

    /// The reader the archive is read from, to ask it what it saw: reading
    /// from it directly would skip bytes of the archive.
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Read `buf` entirely from what is not file content.
    fn read_raw(&mut self, buf: &mut [u8]) -> io::Result<()> {
        self.inner.read_exact(buf)?;
        self.sink.segment(buf)
    }

    /// Skip `n` bytes: the content of the current entry if `data`, the rest
    /// of the stream (padding, headers) otherwise.
    fn skip(&mut self, mut n: u64, data: bool) -> io::Result<()> {
        let mut buf = [0u8; 8192];
        while n > 0 {
            let want = step(n, buf.len());
            let got = self.inner.read(&mut buf[..want])?;
            if got == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if data {
                self.sink.file_data(&buf[..got])?;
            } else {
                self.sink.segment(&buf[..got])?;
            }
            n = consume(n, got);
        }
        Ok(())
    }

    /// Finish the entry in progress: its content that was not read, and the
    /// padding.
    fn end_entry(&mut self) -> io::Result<()> {
        let remaining = std::mem::take(&mut self.remaining);
        self.skip(remaining, true)?;
        if std::mem::take(&mut self.in_entry) {
            self.sink.file_end()?;
        }
        let padding = std::mem::take(&mut self.padding);
        self.skip(padding, false)
    }

    /// Read the rest of the stream, which is reported to the sink too, and
    /// give back the reader and the sink.
    pub fn finish(mut self) -> io::Result<(R, S)> {
        self.end_entry()?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = self.inner.read(&mut buf)?;
            if n == 0 {
                break;
            }
            self.sink.segment(&buf[..n])?;
        }
        Ok((self.inner, self.sink))
    }

    /// Read a header block; `None` at the end of the archive.
    fn read_block(&mut self) -> io::Result<Option<[u8; BLOCK]>> {
        let mut block = [0u8; BLOCK];
        let mut filled = 0;
        while filled < BLOCK {
            let n = self.inner.read(&mut block[filled..])?;
            if n == 0 {
                if filled == 0 {
                    // A stream that ends without the zero blocks is accepted.
                    return Ok(None);
                }
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            filled += n;
        }
        self.sink.segment(&block)?;
        if block.iter().all(|&b| b == 0) {
            return Ok(None);
        }
        Ok(Some(block))
    }

    fn read_extension(&mut self, size: u64) -> io::Result<Vec<u8>> {
        let padding = extension_padding(size).map_err(refused)?;
        let mut data = vec![0u8; size as usize];
        self.read_raw(&mut data)?;
        self.skip(padding, false)?;
        Ok(data)
    }

    /// The next entry, after skipping what is left of the current one.
    pub fn next_entry(&mut self) -> io::Result<Option<Header>> {
        if self.finished {
            return Ok(None);
        }
        self.end_entry()?;

        let mut ov = Overrides::default();
        let mut gnu_path: Option<String> = None;
        let mut gnu_link: Option<String> = None;

        let mut extensions = 0;
        loop {
            let Some(block) = self.read_block()? else {
                self.finished = true;
                return Ok(None);
            };
            if !checksum_ok(&block).map_err(|e| num_error(e, "checksum"))? {
                return Err(invalid("invalid tar header checksum"));
            }
            let size = number(&block[124..136], "size")?;
            let class = classify(block[156]).map_err(refused)?;
            if !matches!(class, Class::Entry(_)) {
                may_extend(extensions).map_err(refused)?;
                extensions += 1;
            }
            match class {
                Class::Pax => {
                    // (the records of a second one replace those of the
                    // first, as for Go)
                    let data = self.read_extension(size)?;
                    ov = Overrides::default();
                    parse_pax(&data, &mut ov)?;
                    continue;
                }
                Class::Global => {
                    // Global extended headers are not applied.  Go returns
                    // one as an entry: what came before it is dropped.
                    self.read_extension(size)?;
                    ov = Overrides::default();
                    gnu_path = None;
                    gnu_link = None;
                    continue;
                }
                Class::GnuName | Class::GnuLink => {
                    let data = self.read_extension(size)?;
                    let name = nonempty(name_of(cstr(&data))?);
                    if class == Class::GnuName {
                        gnu_path = name;
                    } else {
                        gnu_link = name;
                    }
                    continue;
                }
                Class::Entry(kind) => {
                    return self
                        .finish_header(&block, size, kind, ov, gnu_path, gnu_link)
                        .map(Some);
                }
            }
        }
    }

    /// The header of an entry once its extensions are known. The type and
    /// the size are read as Go's `archive/tar` does (`reader.go` 146-152
    /// and 179-183, `common.go` 742-749): a `\0` entry whose name ends with
    /// `/` is a directory, and only a regular file has data.
    fn finish_header(
        &mut self,
        block: &[u8; BLOCK],
        size: u64,
        kind: Kind,
        ov: Overrides,
        gnu_path: Option<String>,
        gnu_link: Option<String>,
    ) -> io::Result<Header> {
        let prefix = {
            let (start, end) = prefix_field(block);
            cstr(&block[start..end])
        };
        // A GNU long name wins over a PAX one, as for Go.
        let path = match chosen(gnu_path, ov.path) {
            Some(p) => p,
            None => {
                let name = cstr(&block[0..100]);
                if prefix.is_empty() {
                    name_of(name)?
                } else {
                    format!("{}/{}", name_of(prefix)?, name_of(name)?)
                }
            }
        };
        let kind = settle_kind(kind, block[156], &filename::to_bytes(&path));
        let link = match chosen(gnu_link, ov.link) {
            Some(l) => Some(l),
            None => {
                let l = cstr(&block[157..257]);
                if l.is_empty() {
                    None
                } else {
                    Some(name_of(l)?)
                }
            }
        };
        let link_bytes = filename::to_bytes(link.as_deref().unwrap_or(""));
        check_names(&filename::to_bytes(&path), &link_bytes).map_err(refused)?;

        let size = entry_size(kind, size, ov.size);
        let uid = chosen(None, ov.uid).map_or_else(|| number(&block[108..116], "uid"), Ok)?;
        let gid = chosen(None, ov.gid).map_or_else(|| number(&block[116..124], "gid"), Ok)?;
        let mtime = match chosen(None, ov.mtime) {
            Some(m) => m,
            None => {
                let field = &block[136..148];
                let secs = match header::before_epoch(field).map_err(|e| num_error(e, "mtime"))? {
                    Some(secs) => secs,
                    None => mtime_secs(number(field, "mtime")?),
                };
                (secs, 0)
            }
        };
        let uid = fits_u32(uid).ok_or_else(|| invalid("uid is too large"))?;
        let gid = fits_u32(gid).ok_or_else(|| invalid("gid is too large"))?;
        let mode = mode_bits(number(&block[100..108], "mode")?);
        // (an old header, with no magic, has no device numbers)
        let (dev_major, dev_minor) = if has_devices(kind, block) {
            (
                fits_u32(number(&block[329..337], "device major")?)
                    .ok_or_else(|| invalid("device major is too large"))?,
                fits_u32(number(&block[337..345], "device minor")?)
                    .ok_or_else(|| invalid("device minor is too large"))?,
            )
        } else {
            (0, 0)
        };

        self.padding = padding(size).ok_or_else(|| invalid("tar entry size is too large"))?;
        self.remaining = size;
        let header = Header {
            path,
            kind,
            size,
            mode,
            uid,
            gid,
            mtime,
            link,
            dev_major,
            dev_minor,
            xattrs: ov.xattrs,
        };
        self.sink.file_begin(&header)?;
        self.in_entry = true;
        Ok(header)
    }
}

/// The data of the current entry.
impl<R: Read, S: Sink> Read for TarReader<R, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = step(self.remaining, buf.len());
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.sink.file_data(&buf[..n])?;
        self.remaining = consume(self.remaining, n);
        Ok(n)
    }
}

/// The name of an entry as stored in a TOC: no leading `./` or `/`, no
/// trailing `/`, no empty, `.` or `..` components; a `..` is resolved below
/// the root, which no name leaves ([`velarx_tar_core::confine`]).  `None`
/// for a name that is the root.
pub fn normalize_path(path: &str) -> Option<String> {
    let (ranges, count) = confine(path.as_bytes());
    let parts: Vec<&str> = ranges[..count].iter().map(|&(a, b)| &path[a..b]).collect();
    (!parts.is_empty()).then(|| parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn entry(builder: &mut tar::Builder<Vec<u8>>, path: &str, kind: tar::EntryType, data: &[u8]) {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_uid(1000);
        h.set_gid(2000);
        h.set_mtime(1_700_000_000);
        builder.append_data(&mut h, path, data).unwrap();
    }

    fn read_all(archive: Vec<u8>) -> io::Result<Vec<(Header, Vec<u8>)>> {
        let mut r = TarReader::new(Cursor::new(archive));
        let mut out = Vec::new();
        while let Some(h) = r.next_entry()? {
            let mut data = Vec::new();
            r.read_to_end(&mut data)?;
            out.push((h, data));
        }
        Ok(out)
    }

    #[test]
    fn test_basic_entries() {
        let mut b = tar::Builder::new(Vec::new());
        entry(&mut b, "dir/", tar::EntryType::Directory, b"");
        entry(&mut b, "dir/file", tar::EntryType::Regular, b"hello");
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        b.append_link(&mut h, "dir/link", "file").unwrap();
        let entries = read_all(b.into_inner().unwrap()).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].0.kind, Kind::Directory);
        assert_eq!(entries[1].0.path, "dir/file");
        assert_eq!(entries[1].0.size, 5);
        assert_eq!(entries[1].0.uid, 1000);
        assert_eq!(entries[1].0.gid, 2000);
        assert_eq!(entries[1].0.mode, 0o644);
        assert_eq!(entries[1].1, b"hello");
        assert_eq!(entries[2].0.kind, Kind::Symlink);
        assert_eq!(entries[2].0.link.as_deref(), Some("file"));
    }

    #[test]
    fn test_mtime_from_pax() {
        let mut pax = tar::Builder::new(Vec::new());
        pax.append_pax_extensions([("mtime", b"1700000000.25".as_slice())])
            .unwrap();
        entry(&mut pax, "a", tar::EntryType::Regular, b"");
        pax.append_pax_extensions([("mtime", b"-1.5".as_slice())])
            .unwrap();
        entry(&mut pax, "b", tar::EntryType::Regular, b"");
        entry(&mut pax, "c", tar::EntryType::Regular, b"");
        let entries = read_all(pax.into_inner().unwrap()).unwrap();
        assert_eq!(entries[0].0.mtime, (1_700_000_000, 250_000_000));
        assert_eq!(entries[1].0.mtime, (-2, 500_000_000));
        assert_eq!(entries[2].0.mtime, (1_700_000_000, 0));
    }

    /// A time before 1970 as GNU tar writes it in the header: base 256,
    /// two's complement.
    #[test]
    fn test_mtime_before_the_epoch_in_the_header() {
        for secs in [-1i64, -86_400, i64::MIN] {
            let mut h = tar::Header::new_gnu();
            h.set_path("f").unwrap();
            h.set_size(0);
            let mut field = [0xff; 12];
            field[4..].copy_from_slice(&secs.to_be_bytes());
            h.as_old_mut().mtime = field;
            h.set_cksum();
            let mut archive = h.as_bytes().to_vec();
            archive.extend_from_slice(&[0u8; 1024]);
            assert_eq!(read_all(archive).unwrap()[0].0.mtime, (secs, 0));
        }
    }

    #[test]
    fn test_unread_data_is_skipped() {
        let mut b = tar::Builder::new(Vec::new());
        entry(&mut b, "a", tar::EntryType::Regular, &[7u8; 1000]);
        entry(&mut b, "b", tar::EntryType::Regular, b"x");
        let mut r = TarReader::new(Cursor::new(b.into_inner().unwrap()));
        assert_eq!(r.next_entry().unwrap().unwrap().path, "a");
        assert_eq!(r.next_entry().unwrap().unwrap().path, "b");
        assert!(r.next_entry().unwrap().is_none());
    }

    #[test]
    fn test_long_name_and_pax() {
        let long = format!("{}/file", "d".repeat(200));
        let mut b = tar::Builder::new(Vec::new());
        entry(&mut b, &long, tar::EntryType::Regular, b"1");
        let mut pax = tar::Builder::new(Vec::new());
        pax.append_pax_extensions([
            ("path", b"pax/path".as_slice()),
            ("SCHILY.xattr.user.k", b"value".as_slice()),
            ("uid", b"4000000".as_slice()),
        ])
        .unwrap();
        entry(&mut pax, "short", tar::EntryType::Regular, b"22");
        let mut archive = b.into_inner().unwrap();
        archive.truncate(archive.len() - 1024);
        archive.extend(pax.into_inner().unwrap());
        let entries = read_all(archive).unwrap();
        assert_eq!(entries[0].0.path, long);
        assert_eq!(entries[1].0.path, "pax/path");
        assert_eq!(entries[1].0.uid, 4_000_000);
        assert_eq!(entries[1].0.xattrs["user.k"], b"value");
        assert_eq!(entries[1].1, b"22");
    }

    #[test]
    fn test_a_path_that_is_too_deep_is_refused() {
        let deep = |n: usize| vec!["d"; n].join("/");
        assert!(!too_deep(&deep(MAX_PATH_DEPTH)));
        assert!(!too_deep(&format!("./{}//", deep(MAX_PATH_DEPTH))));
        assert!(too_deep(&deep(MAX_PATH_DEPTH + 1)));
        let ok = format!("{}/f", deep(MAX_PATH_DEPTH - 1));
        let mut b = tar::Builder::new(Vec::new());
        entry(&mut b, &ok, tar::EntryType::Regular, b"x");
        assert_eq!(read_all(b.into_inner().unwrap()).unwrap().len(), 1);
        let mut b = tar::Builder::new(Vec::new());
        entry(&mut b, &format!("{ok}/f"), tar::EntryType::Regular, b"x");
        let err = read_all(b.into_inner().unwrap()).unwrap_err();
        assert!(err.to_string().contains("too deep"), "{err}");
    }

    #[test]
    fn test_hardlink_and_devices() {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Link);
        h.set_size(0);
        b.append_link(&mut h, "link", "target").unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Char);
        h.set_size(0);
        h.set_device_major(1).unwrap();
        h.set_device_minor(3).unwrap();
        h.set_mode(0o666);
        b.append_data(&mut h, "dev/null", io::empty()).unwrap();
        let entries = read_all(b.into_inner().unwrap()).unwrap();
        assert_eq!(entries[0].0.kind, Kind::Hardlink);
        assert_eq!(entries[0].0.link.as_deref(), Some("target"));
        assert_eq!(entries[1].0.kind, Kind::Char);
        assert_eq!((entries[1].0.dev_major, entries[1].0.dev_minor), (1, 3));
    }

    /// A size whose padding does not fit in 64 bits is an error, in the
    /// header and in a PAX record.
    #[test]
    fn test_size_at_the_limit_is_refused() {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.as_old_mut().size = [
            0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        h.set_cksum();
        let mut archive = h.as_bytes().to_vec();
        archive.extend_from_slice(&[0u8; 1024]);
        assert!(read_all(archive).is_err());

        let rec = format!("size={}\n", u64::MAX);
        let rec = format!("{} {rec}", rec.len() + 3);
        let mut x = tar::Header::new_ustar();
        x.set_entry_type(tar::EntryType::XHeader);
        x.set_size(rec.len() as u64);
        x.set_cksum();
        let mut archive = x.as_bytes().to_vec();
        archive.extend_from_slice(rec.as_bytes());
        archive.resize(1024, 0);
        let mut h = tar::Header::new_ustar();
        h.set_path("f").unwrap();
        h.set_size(0);
        h.set_cksum();
        archive.extend_from_slice(h.as_bytes());
        archive.extend_from_slice(&[0u8; 1024]);
        assert!(read_all(archive).is_err());
    }

    #[test]
    fn test_bad_checksum_and_truncation() {
        let mut b = tar::Builder::new(Vec::new());
        entry(&mut b, "a", tar::EntryType::Regular, b"abc");
        let archive = b.into_inner().unwrap();
        let mut bad = archive.clone();
        bad[0] ^= 1;
        assert!(read_all(bad).is_err());
        assert!(read_all(archive[..700].to_vec()).is_err());
    }

    #[test]
    fn test_unsupported_entries_are_refused() {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::GNUSparse);
        h.set_size(0);
        b.append_data(&mut h, "sparse", io::empty()).unwrap();
        assert!(read_all(b.into_inner().unwrap()).is_err());
        // the pax formats of GNU tar: a regular entry of the packed data
        for key in ["GNU.sparse.size", "GNU.sparse.major", "GNU.sparse.map"] {
            let record = format!(" {key}=1\n");
            let record = format!("{}{record}", record.len() + 2);
            let mut b = tar::Builder::new(Vec::new());
            let mut x = tar::Header::new_ustar();
            x.set_entry_type(tar::EntryType::XHeader);
            x.set_size(record.len() as u64);
            b.append_data(&mut x, "PaxHeaders/f", record.as_bytes())
                .unwrap();
            let mut h = tar::Header::new_ustar();
            h.set_size(0);
            b.append_data(&mut h, "GNUSparseFile.1/f", io::empty())
                .unwrap();
            let err = read_all(b.into_inner().unwrap()).unwrap_err();
            assert!(err.to_string().contains("sparse"), "{key}: {err}");
        }
    }

    #[test]
    fn test_oversized_extension_is_refused_without_allocating() {
        let mut b = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::XHeader);
        h.set_size(1 << 40);
        h.set_cksum();
        let mut archive = Vec::new();
        archive.extend_from_slice(h.as_bytes());
        drop(b.finish());
        let err = read_all(archive).unwrap_err();
        assert!(err.to_string().contains("too large"));
    }

    /// The PAX record of `key=value`, with its length.
    fn record_of(kv: &str) -> Vec<u8> {
        let mut len = kv.len() + 3;
        while format!("{len} {kv}\n").len() != len {
            len += 1;
        }
        format!("{len} {kv}\n").into_bytes()
    }

    /// A raw header block of `typeflag`, `name` and a size field.
    fn raw(name: &str, typeflag: u8, size: u64) -> Vec<u8> {
        let mut h = tar::Header::new_ustar();
        h.set_path(name).unwrap();
        h.set_mode(0o644);
        h.set_size(size);
        h.as_old_mut().linkname[..1].copy_from_slice(b"t");
        h.as_mut_bytes()[156] = typeflag;
        h.set_cksum();
        h.as_bytes().to_vec()
    }

    fn finished(mut stream: Vec<u8>) -> Vec<u8> {
        stream.extend(vec![0u8; 1024]);
        stream
    }

    #[test]
    fn test_old_style_entry_named_like_a_directory() {
        let mut stream = raw("d/", 0, 0);
        stream.extend(raw("f", 0, 0));
        stream.extend(raw("e/", b'0', 0));
        let entries = read_all(finished(stream)).unwrap();
        assert_eq!(entries[0].0.kind, Kind::Directory);
        assert_eq!(entries[1].0.kind, Kind::Regular);
        assert_eq!(entries[2].0.kind, Kind::Regular);
    }

    /// No data follows a header of a type without any, whatever its size.
    #[test]
    fn test_header_only_types_have_no_data() {
        for typeflag in [b'1', b'2', b'3', b'4', b'5', b'6', 0] {
            let name = if typeflag == 0 { "d/" } else { "x" };
            let mut stream = raw(name, typeflag, 512);
            stream.extend(raw("next", b'0', 0));
            let entries = read_all(finished(stream)).unwrap();
            assert_eq!(entries.len(), 2, "type {typeflag}");
            assert_eq!(entries[0].0.size, 0, "type {typeflag}");
            assert_eq!(entries[1].0.path, "next", "type {typeflag}");
        }
    }

    #[test]
    fn test_header_only_types_ignore_a_pax_size() {
        let pax = record_of("size=512");
        let mut stream = raw("p", b'x', pax.len() as u64);
        stream.extend(&pax);
        stream.resize(stream.len().next_multiple_of(BLOCK), 0);
        stream.extend(raw("d", b'5', 0));
        stream.extend(raw("next", b'0', 0));
        let entries = read_all(finished(stream)).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0.size, 0);
        assert_eq!(entries[1].0.path, "next");
    }

    /// A header with a size on a symlink is replayed byte for byte.
    #[test]
    fn test_tarsplit_of_a_header_with_a_stray_size() {
        use crate::{decoder, Entries, Recorder, Replay, MAX_SIZE};
        struct NoContents;
        impl crate::Contents for NoContents {
            fn open(&mut self, _: &str, _: u64) -> io::Result<Box<dyn Read + Send>> {
                Err(invalid("no content"))
            }
        }
        let mut stream = raw("l", b'2', 512);
        stream.extend(raw("next", b'0', 0));
        let stream = finished(stream);
        let mut r = TarReader::with_sink(Cursor::new(stream.clone()), Recorder::new().unwrap());
        while r.next_entry().unwrap().is_some() {}
        let (_, recorder) = r.finish().unwrap();
        let recorded = recorder.finish().unwrap();
        let input = decoder(recorded.compressed, MAX_SIZE).unwrap();
        let mut out = Vec::new();
        Replay::new(Entries::new(input), NoContents)
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, stream);
    }

    /// An extension header of `typeflag` with `data`, padded.
    fn extension(typeflag: u8, data: &[u8]) -> Vec<u8> {
        let mut out = raw("ext", typeflag, data.len() as u64);
        out.extend(data);
        out.resize(out.len().next_multiple_of(BLOCK), 0);
        out
    }

    /// `block` with its bytes at `at` replaced and its checksum set again.
    fn patched(block: Vec<u8>, at: usize, bytes: &[u8]) -> Vec<u8> {
        let mut h = tar::Header::new_old();
        h.as_mut_bytes().copy_from_slice(&block);
        h.as_mut_bytes()[at..at + bytes.len()].copy_from_slice(bytes);
        h.set_cksum();
        h.as_bytes().to_vec()
    }

    fn paths(stream: Vec<u8>) -> Vec<String> {
        let entries = read_all(finished(stream)).unwrap();
        entries.into_iter().map(|(h, _)| h.path).collect()
    }

    #[test]
    fn test_nuls_in_front_of_a_number() {
        let mut stream = patched(raw("f", b'0', 0), 124, b"\0\x00000000012\0");
        stream.extend(vec![b'D'; 10]);
        stream.resize(BLOCK * 2, 0);
        stream.extend(patched(raw("m", b'0', 0), 100, b"\0 04755\0"));
        let entries = read_all(finished(stream)).unwrap();
        assert_eq!(entries[0].0.size, 10);
        assert_eq!(entries[0].1, vec![b'D'; 10]);
        assert_eq!(entries[1].0.mode, 0o4755);
    }

    /// NULs in front of what is not a number are no 0: Go's `parseOctal`
    /// refuses them, as it refuses the same field with no NULs.
    #[test]
    fn test_nuls_in_front_of_what_is_no_number() {
        for (at, field) in [
            (124, &b"\0+644\0\0\0\0\0\0\0"[..]),
            (124, b"\0-1\0\0\0\0\0\0\0\0"),
            (124, b"\0\x80\0\0\0\0\0\0\0\0\0\0"),
            (100, b" \0 x\0\0\0"),
            (108, b"\0\0-1\0\0\0"),
            (136, b"\0+644\0\0\0\0\0\0\0"),
        ] {
            let stream = patched(raw("f", b'0', 0), at, field);
            assert!(read_all(finished(stream)).is_err(), "{field:?} at {at}");
        }
    }

    #[test]
    fn test_a_gnu_long_name_wins_over_a_pax_one() {
        let mut stream = extension(b'x', &record_of("path=pax"));
        stream.extend(extension(b'L', b"gnu\0"));
        stream.extend(raw("header", b'0', 0));
        stream.extend(extension(b'K', b"gnulink\0"));
        stream.extend(extension(b'x', &record_of("linkpath=paxlink")));
        stream.extend(raw("l", b'2', 0));
        let entries = read_all(finished(stream)).unwrap();
        assert_eq!(entries[0].0.path, "gnu");
        assert_eq!(entries[1].0.link.as_deref(), Some("gnulink"));
    }

    /// The extension headers before an entry are counted whatever their
    /// kind (`x`, `g`, `L`, `K`, mixed): the 17th is refused before its data
    /// is read.
    #[test]
    fn test_every_kind_of_extension_header_counts() {
        let max = velarx_tar_core::MAX_EXTENSION_HEADERS;
        let kinds = *b"xgLK";
        let stream = |flags: Vec<u8>| {
            let mut s = Vec::new();
            for flag in flags {
                s.extend(raw("ext", flag, 0));
            }
            s.extend(raw("file", b'0', 0));
            finished(s)
        };
        let mut sets: Vec<Vec<u8>> = kinds.iter().map(|&k| vec![k; max + 1]).collect();
        sets.push((0..=max).map(|i| kinds[i % kinds.len()]).collect());
        for flags in sets {
            let mut fits = flags.clone();
            fits.pop();
            assert_eq!(read_all(stream(fits)).unwrap().len(), 1, "{flags:?}");
            let err = read_all(stream(flags.clone())).unwrap_err();
            assert!(
                err.to_string().contains("too many tar extension headers"),
                "{flags:?}: {err}"
            );
        }
    }

    #[test]
    fn test_a_second_pax_header_replaces_the_first() {
        let mut first = record_of("path=first");
        first.extend(record_of("uid=7"));
        let mut stream = extension(b'x', &first);
        stream.extend(extension(b'x', &record_of("gid=9")));
        stream.extend(raw("header", b'0', 0));
        let entries = read_all(finished(stream)).unwrap();
        assert_eq!(entries[0].0.path, "header");
        assert_eq!(entries[0].0.uid, 0);
        assert_eq!(entries[0].0.gid, 9);
    }

    #[test]
    fn test_a_global_header_drops_what_came_before() {
        let mut stream = extension(b'x', &record_of("path=fromx"));
        stream.extend(extension(b'L', b"froml\0"));
        stream.extend(extension(b'g', &record_of("comment=c")));
        stream.extend(raw("header", b'0', 0));
        assert_eq!(paths(stream), ["header"]);
    }

    #[test]
    fn test_an_empty_long_name_keeps_the_header_one() {
        let mut stream = extension(b'x', &record_of("path="));
        stream.extend(raw("one", b'0', 0));
        stream.extend(extension(b'L', b"\0"));
        stream.extend(raw("two", b'0', 0));
        stream.extend(extension(b'x', &record_of("linkpath=")));
        stream.extend(raw("l", b'2', 0));
        let entries = read_all(finished(stream)).unwrap();
        assert_eq!(entries[0].0.path, "one");
        assert_eq!(entries[1].0.path, "two");
        assert_eq!(entries[2].0.link.as_deref(), Some("t"));
    }

    /// The prefix of a star header is 131 bytes: its times follow.
    #[test]
    fn test_the_prefix_of_a_star_header() {
        let mut prefix = vec![b'p'; 131];
        prefix.extend(b"00000000000");
        let block = patched(raw("n", b'0', 0), 345, &prefix);
        let block = patched(block, 508, b"tar\0");
        assert_eq!(paths(block), [format!("{}/n", "p".repeat(131))]);
    }

    /// A header without magic has no device numbers.
    #[test]
    fn test_an_old_header_has_no_device_numbers() {
        let mut h = tar::Header::new_ustar();
        h.set_path("c").unwrap();
        h.set_entry_type(tar::EntryType::Char);
        h.set_device_major(5).unwrap();
        h.set_device_minor(7).unwrap();
        h.set_cksum();
        let old = patched(h.as_bytes().to_vec(), 257, &[0; 8]);
        let entries = read_all(finished(old)).unwrap();
        assert_eq!((entries[0].0.dev_major, entries[0].0.dev_minor), (0, 0));
        let entries = read_all(finished(h.as_bytes().to_vec())).unwrap();
        assert_eq!((entries[0].0.dev_major, entries[0].0.dev_minor), (5, 7));
    }

    #[test]
    fn test_pax_limits() {
        let mut ov = Overrides::default();
        assert!(parse_pax(b"6 a=b\n", &mut ov).is_ok());
        assert!(parse_pax(b"99 a=b\n", &mut Overrides::default()).is_err());
        assert!(parse_pax(b"nonsense", &mut Overrides::default()).is_err());
        let mut many = Vec::new();
        for i in 0..=MAX_XATTRS {
            many.extend(record_of(&format!("SCHILY.xattr.k{i}=v")));
        }
        assert!(parse_pax(&many, &mut Overrides::default()).is_err());
    }

    /// `str::parse` took a leading `+` in the length of a record and in
    /// `size`, `uid` and `gid`; they are refused now, as the numbers of a
    /// header are (`mtime` refused it before).
    #[test]
    fn test_pax_plus_is_refused() {
        for kv in ["size=+5", "uid=+5", "gid=+5", "mtime=+5"] {
            let mut ov = Overrides::default();
            assert!(parse_pax(&record_of(kv), &mut ov).is_err(), "{kv}");
        }
        assert!(parse_pax(b"+7 a=b\n", &mut Overrides::default()).is_err());
    }

    #[test]
    fn test_pax_numbers() {
        let mut ov = Overrides::default();
        let mut all = Vec::new();
        for kv in ["size=42", "uid=7", "gid=8", "mtime=-1.5"] {
            all.extend(record_of(kv));
        }
        parse_pax(&all, &mut ov).unwrap();
        assert_eq!((ov.size, ov.uid, ov.gid), (Some(42), Some(7), Some(8)));
        assert_eq!(ov.mtime, Some((-2, 500_000_000)));
        for kv in ["size=4x", "size=", "uid=-1", "mtime=x"] {
            assert!(parse_pax(&record_of(kv), &mut Overrides::default()).is_err());
        }
    }

    #[test]
    fn test_normalize_path() {
        let is = |path, name| assert_eq!(normalize_path(path).as_deref(), name, "{path}");
        is("./etc//passwd", Some("etc/passwd"));
        is("/usr/bin/", Some("usr/bin"));
        is("./", None);
        is("..", None);
        // the cases of containers/storage: nothing leaves the root
        is("../victim/dotdot", Some("victim/dotdot"));
        is("/../victim/slash-dotdot", Some("victim/slash-dotdot"));
        is("p/q/../up", Some("p/up"));
        is("a/../..", None);
        is("..gitme", Some("..gitme"));
        is("d/.../f", Some("d/.../f"));
        is("d/.wh..baz", Some("d/.wh..baz"));
    }

    /// Every path of up to six characters of `a`, `.` and `/` is cleaned as
    /// a stack of its components cleans it.
    #[test]
    fn test_normalize_path_of_every_short_path() {
        let mut paths = vec![String::new()];
        let mut last = paths.clone();
        for _ in 0..6 {
            last = last
                .iter()
                .flat_map(|p| ['a', '.', '/'].map(|c| format!("{p}{c}")))
                .collect();
            paths.extend(last.iter().cloned());
        }
        for path in &paths {
            let mut stack = Vec::new();
            for part in path.split('/') {
                match part {
                    "" | "." => {}
                    ".." => {
                        stack.pop();
                    }
                    p => stack.push(p),
                }
            }
            let want = (!stack.is_empty()).then(|| stack.join("/"));
            assert_eq!(normalize_path(path), want, "{path:?}");
        }
    }

    /// Garbage never panics, whatever the bytes are.
    #[test]
    fn test_random_input_does_not_panic() {
        use rand::{RngExt, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let mut b = tar::Builder::new(Vec::new());
        entry(&mut b, "a/b", tar::EntryType::Regular, b"data");
        let valid = b.into_inner().unwrap();
        for _ in 0..2000 {
            let mut data = valid.clone();
            for _ in 0..rng.random_range(1..8) {
                let i = rng.random_range(0..data.len());
                data[i] = rng.random();
            }
            let _ = read_all(data);
        }
        for _ in 0..200 {
            let len = rng.random_range(0..4096);
            let data: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            let _ = read_all(data);
        }
    }

    /// Replaying the recorded tar-split with the contents gives back the
    /// stream, whatever is in it.
    #[test]
    fn test_recorded_tarsplit_replays_the_stream() {
        use crate::{decoder, Contents, Entries, Recorder, Replay, MAX_SIZE};
        use std::collections::HashMap;

        struct Files(HashMap<String, Vec<u8>>);
        impl Contents for Files {
            fn open(&mut self, name: &str, _: u64) -> io::Result<Box<dyn Read + Send>> {
                let data = self.0.get(name).ok_or_else(|| invalid("missing"))?;
                Ok(Box::new(Cursor::new(data.clone())))
            }
        }

        let long = format!("{}/file", "d".repeat(150));
        let mut b = tar::Builder::new(Vec::new());
        entry(&mut b, "dir/", tar::EntryType::Directory, b"");
        entry(&mut b, "dir/empty", tar::EntryType::Regular, b"");
        entry(&mut b, "dir/small", tar::EntryType::Regular, b"hello");
        entry(&mut b, &long, tar::EntryType::Regular, &vec![7u8; 1500]);
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        b.append_link(&mut h, "dir/link", "small").unwrap();
        let mut stream = b.into_inner().unwrap();
        // Padding to a record, as tar does, and unknown trailing bytes.
        stream.extend(vec![0u8; 4096]);
        stream.extend(b"trailing");

        let contents: HashMap<String, Vec<u8>> = HashMap::from([
            ("dir/small".to_string(), b"hello".to_vec()),
            (long.clone(), vec![7u8; 1500]),
        ]);
        let mut r = TarReader::with_sink(Cursor::new(stream.clone()), Recorder::new().unwrap());
        let mut names = Vec::new();
        while let Some(h) = r.next_entry().unwrap() {
            names.push(h.path.clone());
            // Read the content of some, leave the rest to be skipped.
            if h.path == "dir/small" {
                io::copy(&mut r, &mut io::sink()).unwrap();
            }
        }
        assert_eq!(names.len(), 5);
        let (_, recorder) = r.finish().unwrap();
        let recorded = recorder.finish().unwrap();

        let input = decoder(recorded.compressed, MAX_SIZE).unwrap();
        let mut replay = Replay::new(Entries::new(input), Files(contents));
        let mut out = Vec::new();
        replay.read_to_end(&mut out).unwrap();
        assert_eq!(out, stream);
    }
}
