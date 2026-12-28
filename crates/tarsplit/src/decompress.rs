// SPDX-License-Identifier: Apache-2.0
//! Telling gzip and zstd content by its first bytes and reading it, for
//! content that is not trusted: a gzip stream of several members is read to
//! its end, and a zstd frame may not ask for a window larger than
//! [`crate::ZSTD_WINDOW_LOG_MAX`].

use std::io::{self, BufRead, Read};

/// How a stream is compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Not compressed (or not with a method this knows).
    None,
    /// gzip, of one member or more.
    Gzip,
    /// zstd.
    Zstd,
}

/// The compression of a stream that starts with `head` (its first 4 bytes
/// tell it).
pub fn sniff(head: &[u8]) -> Kind {
    if head.starts_with(&[0x1f, 0x8b]) {
        Kind::Gzip
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Kind::Zstd
    } else {
        Kind::None
    }
}

/// A stream decompressed.
pub enum Decoder<R: BufRead> {
    /// The stream as it is.
    Plain(R),
    /// A gzip stream.
    Gzip(Box<flate2::bufread::MultiGzDecoder<R>>),
    /// A zstd stream, its window capped.
    Zstd(Box<zstd::stream::read::Decoder<'static, R>>),
}

impl<R: BufRead> Decoder<R> {
    /// `input` read as `kind` says.
    pub fn new(kind: Kind, input: R) -> io::Result<Self> {
        Ok(match kind {
            Kind::None => Self::Plain(input),
            Kind::Gzip => Self::Gzip(Box::new(flate2::bufread::MultiGzDecoder::new(input))),
            Kind::Zstd => {
                let mut d = zstd::stream::read::Decoder::with_buffer(input)?;
                d.window_log_max(crate::ZSTD_WINDOW_LOG_MAX)?;
                Self::Zstd(Box::new(d))
            }
        })
    }

    /// `input` read as its first bytes say (nothing is consumed to tell).
    pub fn detect(mut input: R) -> io::Result<Self> {
        let kind = sniff(input.fill_buf()?);
        Self::new(kind, input)
    }
}

impl<R: BufRead> Read for Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(r) => r.read(buf),
            Self::Gzip(r) => r.read(buf),
            Self::Zstd(r) => r.read(buf),
        }
    }
}

/// A gzip or zstd file read to its end, member after member or frame after
/// frame, each checked against its checksum, that zeros may pad: GNU tar and
/// gzip accept those of a gzip file, [`Decoder`] takes them for a broken
/// member.  Those of a zstd file are accepted too, which GNU tar and zstd
/// refuse.  Anything else after a member is an error.
pub struct Padded<R: BufRead> {
    /// None once the end is read.
    member: Option<Member<R>>,
}

enum Member<R: BufRead> {
    Gzip(Box<flate2::bufread::GzDecoder<R>>),
    Zstd(Box<zstd::stream::read::Decoder<'static, R>>),
}

impl<R: BufRead> Member<R> {
    fn gzip(input: R) -> Self {
        Self::Gzip(Box::new(flate2::bufread::GzDecoder::new(input)))
    }

    fn zstd(input: R) -> io::Result<Self> {
        let mut d = zstd::stream::read::Decoder::with_buffer(input)?.single_frame();
        d.window_log_max(crate::ZSTD_WINDOW_LOG_MAX)?;
        Ok(Self::Zstd(Box::new(d)))
    }
}

impl<R: BufRead> Padded<R> {
    /// The gzip file `input`.
    pub fn gzip(input: R) -> Self {
        Self {
            member: Some(Member::gzip(input)),
        }
    }

    /// The zstd file `input`.
    pub fn zstd(input: R) -> io::Result<Self> {
        Ok(Self {
            member: Some(Member::zstd(input)?),
        })
    }
}

impl<R: BufRead> Read for Padded<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while let Some(member) = &mut self.member {
            let (n, input) = match member {
                Member::Gzip(r) => (r.read(buf)?, r.get_mut()),
                Member::Zstd(r) => (r.read(buf)?, r.get_mut()),
            };
            if n > 0 || buf.is_empty() {
                return Ok(n);
            }
            // (looked at while the member is held: after an error here, an
            // interrupted read too, the next read comes back to it)
            let next = input.fill_buf()?.first().copied();
            let (input, zstd) = match self.member.take() {
                Some(Member::Gzip(r)) => (r.into_inner(), false),
                Some(Member::Zstd(r)) => (r.finish(), true),
                None => break,
            };
            match next {
                None => {}
                Some(0) => only_zeros(input)?,
                Some(_) if zstd => self.member = Some(Member::zstd(input)?),
                Some(_) => self.member = Some(Member::gzip(input)),
            }
        }
        Ok(0)
    }
}

/// Read what is left of `input`, an error unless it is all zeros.
fn only_zeros(mut input: impl BufRead) -> io::Result<()> {
    loop {
        let left = match input.fill_buf() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            left => left?,
        };
        if left.is_empty() {
            return Ok(());
        }
        if left.iter().any(|b| *b != 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "data after the end of the compressed stream",
            ));
        }
        let n = left.len();
        input.consume(n);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn read_all(r: impl Read) -> Vec<u8> {
        let mut out = Vec::new();
        io::BufReader::new(r).read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn the_first_bytes_tell_the_compression() {
        assert_eq!(sniff(&[0x1f, 0x8b, 8]), Kind::Gzip);
        assert_eq!(sniff(&[0x28, 0xb5, 0x2f, 0xfd]), Kind::Zstd);
        assert_eq!(sniff(b"ustar"), Kind::None);
        assert_eq!(sniff(b""), Kind::None);
    }

    #[test]
    fn plain_gzip_and_zstd_are_read_back() {
        let data = b"hello hello hello".to_vec();
        let zst = zstd::encode_all(&data[..], 1).unwrap();
        for input in [data.clone(), gzip(&data), zst] {
            let d = Decoder::detect(io::Cursor::new(input)).unwrap();
            assert_eq!(read_all(d), data);
        }
    }

    #[test]
    fn a_gzip_stream_of_two_members_is_read_to_its_end() {
        let mut two = gzip(b"one ");
        two.extend(gzip(b"two"));
        let d = Decoder::detect(io::Cursor::new(two)).unwrap();
        assert_eq!(read_all(d), b"one two");
    }

    fn zst(data: &[u8]) -> Vec<u8> {
        let mut e = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        e.include_checksum(true).unwrap();
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn a_padded_stream_is_read_to_its_end_and_checked() {
        let padded = |input: &[u8], zstd: bool| {
            let input = io::BufReader::with_capacity(16, input);
            let mut out = Vec::new();
            match zstd {
                true => Padded::zstd(input)?.read_to_end(&mut out),
                false => Padded::gzip(input).read_to_end(&mut out),
            }
            .map(|_| out)
        };
        for (compress, zstd) in [
            (gzip as fn(&[u8]) -> Vec<u8>, false),
            (zst as fn(&[u8]) -> Vec<u8>, true),
        ] {
            let mut two = compress(b"one ");
            two.extend(compress(b"two"));
            assert_eq!(padded(&two, zstd).unwrap(), b"one two");
            if zstd {
                // (a skippable frame: its magic, its length, its bytes)
                let mut skip = two.clone();
                skip.extend([0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 1, 2, 3]);
                assert_eq!(padded(&skip, zstd).unwrap(), b"one two");
                assert!(padded(&skip[..skip.len() - 1], zstd).is_err());
            }
            for zeros in [1, 100, 10240] {
                let mut p = two.clone();
                p.resize(two.len() + zeros, 0);
                assert_eq!(padded(&p, zstd).unwrap(), b"one two", "{zeros}");
                p.push(1);
                assert!(padded(&p, zstd).is_err(), "{zeros}");
            }
            let mut garbage = two.clone();
            garbage.extend(b"garbage");
            assert!(padded(&garbage, zstd).is_err());
            // (the checksum ends a member: of gzip with the length)
            let mut bad = two.clone();
            let at = bad.len() - if zstd { 1 } else { 5 };
            bad[at] ^= 1;
            assert!(padded(&bad, zstd).is_err());
            assert!(padded(&two[..two.len() - 1], zstd).is_err());
        }
    }

    /// Every other read of it is interrupted.
    struct Interrupted<'a> {
        data: &'a [u8],
        now: bool,
    }

    impl Read for Interrupted<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.now = !self.now;
            if self.now {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.data.read(buf)
        }
    }

    #[test]
    fn an_interrupted_read_of_a_padded_stream_loses_nothing() {
        for (compress, zstd) in [
            (gzip as fn(&[u8]) -> Vec<u8>, false),
            (zst as fn(&[u8]) -> Vec<u8>, true),
        ] {
            let mut data = compress(b"one ");
            data.extend(compress(b"two"));
            data.resize(data.len() + 100, 0);
            let input = Interrupted {
                data: &data,
                now: false,
            };
            // (a byte at a time: a read ends between any two)
            let input = io::BufReader::with_capacity(1, input);
            let mut out = Vec::new();
            match zstd {
                true => Padded::zstd(input).unwrap().read_to_end(&mut out),
                false => Padded::gzip(input).read_to_end(&mut out),
            }
            .unwrap();
            assert_eq!(out, b"one two");
        }
    }

    #[test]
    fn a_zstd_frame_with_a_window_over_the_cap_is_refused() {
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        enc.window_log(crate::ZSTD_WINDOW_LOG_MAX + 3).unwrap();
        enc.write_all(&vec![7u8; 1 << 20]).unwrap();
        let frame = enc.finish().unwrap();
        let mut d = Decoder::detect(io::Cursor::new(frame)).unwrap();
        assert!(d.read_to_end(&mut Vec::new()).is_err());
    }
}
