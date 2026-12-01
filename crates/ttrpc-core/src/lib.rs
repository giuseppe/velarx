// SPDX-License-Identifier: Apache-2.0
//! The two headers that ttrpc over a multiplexed socket is made of, as the
//! NRI plugins of containerd speak it (`pkg/net/multiplex` and
//! containerd/ttrpc).  The bytes come from a plugin, so the reading says,
//! for any bytes, that more are needed, that a length is over the limit, or
//! what the head says; it never reads a byte that is not there.
//!
//! One socket (the trunk) carries several byte streams, each frame of the
//! trunk prefixed by the **mux head**: 8 bytes, the id of the stream
//! (`conn`, big endian) and the length of the payload that follows.  The
//! payload is a piece of the byte stream of `conn`, cut anywhere: a frame
//! has no meaning of its own, and a message may span several.  `conn` 0 is
//! reserved: its frames, and those of a stream nobody opened, are dropped.
//!
//! A stream carries ttrpc messages, each prefixed by the **message head**:
//! 10 bytes, the length of the payload (`len`, big endian), the id of the
//! call (`stream`), the kind of the message and flags.  The client numbers
//! its calls with the odd ids, 1, 3, 5, ..., and the answer to a call has
//! its id.  A payload is at most [`MAX_MESSAGE`] bytes, a frame of the
//! trunk at most [`MAX_MUX_PAYLOAD`].
//!
//! Written to be translated (tools/verify): plain structs, enums and
//! arrays, no loop, no closure and no iterator adapter.

/// Bytes of the head of a ttrpc message.
pub const HEADER_LEN: usize = 10;
/// The largest payload of a ttrpc message: 4 MiB.
pub const MAX_MESSAGE: usize = 4_194_304;
/// Bytes of the head of a frame of the trunk.
pub const MUX_HEADER_LEN: usize = 8;
/// The largest payload of a frame of the trunk: a message and its head.
pub const MAX_MUX_PAYLOAD: usize = 4_194_314;
/// The stream that no one may open.
pub const RESERVED_CONN: u32 = 0;

/// The message of a call.
pub const KIND_REQUEST: u8 = 1;
/// The answer to a call.
pub const KIND_RESPONSE: u8 = 2;
/// A message of a stream, which a unary call does not have.
pub const KIND_DATA: u8 = 3;

/// The head of a message.  `len` is what the bytes say: it can be over
/// [`MAX_MESSAGE`] (see [`Header::is_oversize`]), so that the reader can
/// answer a call whose payload it will not take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Bytes of the payload that follow the head.
    pub len: u32,
    /// The id of the call.
    pub stream: u32,
    /// [`KIND_REQUEST`], [`KIND_RESPONSE`], [`KIND_DATA`] or another number.
    pub kind: u8,
    pub flags: u8,
}

impl Header {
    /// Whether the payload is over the limit of a message.
    pub fn is_oversize(&self) -> bool {
        self.len as usize > MAX_MESSAGE
    }

    /// Whether the id is one a client chooses (odd).
    pub fn from_client(&self) -> bool {
        self.stream % 2 == 1
    }
}

/// What the first bytes of a trunk are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mux {
    /// The head is not all there yet.
    Need,
    /// The payload would be more than [`MAX_MUX_PAYLOAD`] bytes: the trunk
    /// cannot go on (the frames have no marker to start again from).
    TooLarge,
    /// A head that is all there: `len` bytes of the stream `conn` follow.
    Ready { conn: u32, len: usize },
}

/// The number that the four bytes of `buf` from `at` make, the first the
/// most significant; `buf` has them.
fn be32(buf: &[u8], at: usize) -> u32 {
    u32::from(buf[at]) * 16_777_216
        + u32::from(buf[at + 1]) * 65_536
        + u32::from(buf[at + 2]) * 256
        + u32::from(buf[at + 3])
}

/// The four bytes of `n`, the most significant first, written in `out` from
/// `at`; `out` has room for them.
fn put_be32(out: &mut [u8], at: usize, n: u32) {
    out[at] = (n / 16_777_216) as u8;
    out[at + 1] = (n / 65_536 % 256) as u8;
    out[at + 2] = (n / 256 % 256) as u8;
    out[at + 3] = (n % 256) as u8;
}

/// The head of the frame that the trunk `buf` begins with.
pub fn mux_head(buf: &[u8]) -> Mux {
    if buf.len() < MUX_HEADER_LEN {
        return Mux::Need;
    }
    let len = be32(buf, 4) as usize;
    if len > MAX_MUX_PAYLOAD {
        return Mux::TooLarge;
    }
    Mux::Ready {
        conn: be32(buf, 0),
        len,
    }
}

/// The head of a frame of `len` bytes for the stream `conn`; `None` when
/// `len` is over [`MAX_MUX_PAYLOAD`] (a longer message is written as
/// several frames).
pub fn encode_mux_head(conn: u32, len: usize) -> Option<[u8; MUX_HEADER_LEN]> {
    if len > MAX_MUX_PAYLOAD {
        return None;
    }
    let mut out = [0u8; MUX_HEADER_LEN];
    put_be32(&mut out, 0, conn);
    put_be32(&mut out, 4, len as u32);
    Some(out)
}

/// The head of the message that the stream `buf` begins with; `None` when
/// it is not all there.
pub fn head(buf: &[u8]) -> Option<Header> {
    if buf.len() < HEADER_LEN {
        return None;
    }
    Some(Header {
        len: be32(buf, 0),
        stream: be32(buf, 4),
        kind: buf[8],
        flags: buf[9],
    })
}

/// The bytes of a head.
pub fn encode_head(h: &Header) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    put_be32(&mut out, 0, h.len);
    put_be32(&mut out, 4, h.stream);
    out[8] = h.kind;
    out[9] = h.flags;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limits_are_those_of_nri() {
        assert_eq!(MAX_MESSAGE, 4 << 20);
        assert_eq!(MAX_MUX_PAYLOAD, HEADER_LEN + MAX_MESSAGE);
    }

    #[test]
    fn a_message_head_is_read_field_by_field() {
        let bytes = [0, 0, 1, 2, 0, 0, 0, 5, 1, 0x80, 99];
        assert_eq!(
            head(&bytes),
            Some(Header {
                len: 258,
                stream: 5,
                kind: KIND_REQUEST,
                flags: 0x80
            })
        );
    }

    #[test]
    fn a_message_head_that_is_cut_is_not_there() {
        let bytes = encode_head(&Header {
            len: 7,
            stream: 1,
            kind: 2,
            flags: 0,
        });
        for n in 0..HEADER_LEN {
            assert_eq!(head(&bytes[..n]), None);
        }
        assert!(head(&bytes).is_some());
    }

    #[test]
    fn what_a_message_head_encodes_is_read_back() {
        for len in [0, 1, 255, 256, MAX_MESSAGE as u32, u32::MAX] {
            for stream in [0, 1, 2, 0x0102_0304, u32::MAX] {
                for kind in [0, KIND_REQUEST, KIND_RESPONSE, KIND_DATA, 255] {
                    let h = Header {
                        len,
                        stream,
                        kind,
                        flags: 0xa5,
                    };
                    assert_eq!(head(&encode_head(&h)), Some(h));
                }
            }
        }
    }

    #[test]
    fn the_largest_message_is_not_oversize() {
        let mut h = Header {
            len: MAX_MESSAGE as u32,
            stream: 1,
            kind: KIND_REQUEST,
            flags: 0,
        };
        assert!(!h.is_oversize());
        h.len += 1;
        assert!(h.is_oversize());
    }

    #[test]
    fn the_calls_of_a_client_are_odd() {
        let h = |stream| Header {
            len: 0,
            stream,
            kind: KIND_REQUEST,
            flags: 0,
        };
        assert!(h(1).from_client() && h(3).from_client() && h(u32::MAX).from_client());
        assert!(!h(0).from_client() && !h(2).from_client());
    }

    #[test]
    fn a_mux_head_is_read_field_by_field() {
        assert_eq!(
            mux_head(&[0, 0, 0, 2, 0, 0, 1, 0, 9, 9]),
            Mux::Ready { conn: 2, len: 256 }
        );
    }

    #[test]
    fn a_mux_head_that_is_cut_needs_more() {
        let bytes = encode_mux_head(1, 5).unwrap();
        for n in 0..MUX_HEADER_LEN {
            assert_eq!(mux_head(&bytes[..n]), Mux::Need);
        }
    }

    #[test]
    fn the_largest_frame_is_taken_and_one_more_byte_is_not() {
        let ok = encode_mux_head(1, MAX_MUX_PAYLOAD).unwrap();
        assert_eq!(
            mux_head(&ok),
            Mux::Ready {
                conn: 1,
                len: MAX_MUX_PAYLOAD
            }
        );
        assert_eq!(encode_mux_head(1, MAX_MUX_PAYLOAD + 1), None);
        let mut bad = ok;
        bad[7] += 1;
        assert_eq!(mux_head(&bad), Mux::TooLarge);
        assert_eq!(
            mux_head(&[0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff]),
            Mux::TooLarge
        );
    }

    #[test]
    fn what_a_mux_head_encodes_is_read_back() {
        for conn in [0, 1, 2, 0x0102_0304, u32::MAX] {
            for len in [0, 1, 255, 256, 65535, 65536, MAX_MUX_PAYLOAD] {
                assert_eq!(
                    mux_head(&encode_mux_head(conn, len).unwrap()),
                    Mux::Ready { conn, len }
                );
            }
        }
    }

    /// The bytes after the head are none of its business: the same head
    /// whatever follows.
    #[test]
    fn what_follows_a_head_does_not_matter() {
        let h = Header {
            len: 3,
            stream: 9,
            kind: KIND_RESPONSE,
            flags: 0,
        };
        let mut bytes = encode_head(&h).to_vec();
        bytes.extend_from_slice(&[1, 2, 3, 4, 5]);
        assert_eq!(head(&bytes), Some(h));
        let mut mux = encode_mux_head(4, 8).unwrap().to_vec();
        mux.extend_from_slice(&[0xff; 20]);
        assert_eq!(mux_head(&mux), Mux::Ready { conn: 4, len: 8 });
    }

    /// A request of one byte payload on the stream 1, as the layout of
    /// containerd/ttrpc writes it, in a frame of the mux of NRI.
    #[test]
    fn the_layout_of_the_go_peer_is_read() {
        let msg = [0, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0xaa];
        let mux = [0, 0, 0, 1, 0, 0, 0, 11];
        assert_eq!(mux_head(&mux), Mux::Ready { conn: 1, len: 11 });
        let h = head(&msg).unwrap();
        assert_eq!((h.len, h.stream, h.kind, h.flags), (1, 1, 1, 0));
    }
}
