// SPDX-License-Identifier: Apache-2.0
//! The head of a WebSocket frame (RFC 6455, 5.2): the flags and the opcode,
//! the length of the payload in one of the three forms (7 bits, 16 bits or
//! 64 bits) and the masking key.  The streaming server of the CRI reads the
//! frames of a client from a socket, so the bytes are the client's: the
//! reading says, for any bytes, that more are needed, that the frame is too
//! large, or where the payload is.

/// The largest payload taken: 16 MiB.
pub const MAX_FRAME: usize = 16_777_216;

/// What the first bytes of a stream are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Head {
    /// The head is not all there yet.
    Need,
    /// The payload would be more than [`MAX_FRAME`] bytes.
    TooLarge,
    /// A head that is all there: the payload follows its `header` bytes, is
    /// `len` bytes long and is masked with `mask` when `masked`.
    Ready {
        fin: bool,
        opcode: u8,
        masked: bool,
        mask: [u8; 4],
        header: usize,
        len: usize,
    },
}

/// The number that the `count` bytes of `buf` from `at` make, the first
/// the most significant; at most eight, which the bytes must be.
fn be(buf: &[u8], at: usize, count: usize) -> u64 {
    let mut n = 0u64;
    let mut i = 0;
    while i < count {
        n = n * 256 + u64::from(buf[at + i]);
        i += 1;
    }
    n
}

/// What the length of a payload is, from the bytes that say it.
enum Length {
    /// The bytes that say it are not all there yet.
    Need,
    TooLarge,
    /// The payload is `len` bytes, after `at` bytes of head so far.
    Is {
        len: usize,
        at: usize,
    },
}

/// The length of the payload of the frame of `buf`, which has the two first
/// bytes of its head at least: in the 7 bits of the second byte, or in the
/// two or eight bytes that follow when these say 126 or 127.
fn length(buf: &[u8]) -> Length {
    match buf[1] & 0x7f {
        126 => {
            if buf.len() < 4 {
                return Length::Need;
            }
            Length::Is {
                len: be(buf, 2, 2) as usize,
                at: 4,
            }
        }
        127 => {
            if buf.len() < 10 {
                return Length::Need;
            }
            let n = be(buf, 2, 8);
            if n > MAX_FRAME as u64 {
                return Length::TooLarge;
            }
            Length::Is {
                len: n as usize,
                at: 10,
            }
        }
        n => Length::Is {
            len: usize::from(n),
            at: 2,
        },
    }
}

/// The head of the frame that `buf` begins with.
pub fn head(buf: &[u8]) -> Head {
    if buf.len() < 2 {
        return Head::Need;
    }
    let (len, at) = match length(buf) {
        Length::Need => return Head::Need,
        Length::TooLarge => return Head::TooLarge,
        Length::Is { len, at } => (len, at),
    };
    let masked = buf[1] & 0x80 != 0;
    let mut mask = [0u8; 4];
    let mut header = at;
    if masked {
        header = at + 4;
        if buf.len() < header {
            return Head::Need;
        }
        let mut i = 0;
        while i < 4 {
            mask[i] = buf[at + i];
            i += 1;
        }
    }
    Head::Ready {
        fin: buf[0] & 0x80 != 0,
        opcode: buf[0] & 0x0f,
        masked,
        mask,
        header,
        len,
    }
}

/// The head of an unmasked frame of the opcode `opcode` and a payload of
/// `len` bytes, with the `fin` flag: the shortest form of the length.
pub fn encode_head(opcode: u8, len: usize) -> Vec<u8> {
    let mut out = vec![0x80 | (opcode & 0x0f)];
    let len = len as u64;
    if len < 126 {
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(126);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(127);
        let mut shift = 8;
        while shift > 0 {
            shift -= 1;
            out.push((len >> (8 * shift)) as u8);
        }
    }
    out
}

/// The payload of a masked frame, unmasked (the same operation masks an
/// unmasked one): byte `i` is xored with byte `i mod 4` of the key.
pub fn unmask(payload: &mut [u8], mask: [u8; 4]) {
    let mut i = 0;
    while i < payload.len() {
        payload[i] ^= mask[i % 4];
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_head_is_read_in_its_three_forms() {
        let ready = |fin, opcode, header, len| Head::Ready {
            fin,
            opcode,
            masked: false,
            mask: [0; 4],
            header,
            len,
        };
        assert_eq!(head(&[0x82, 5]), ready(true, 2, 2, 5));
        assert_eq!(head(&[0x02, 126, 1, 0]), ready(false, 2, 4, 256));
        let mut long = vec![0x81, 127, 0, 0, 0, 0, 0, 1, 0, 0];
        assert_eq!(head(&long), ready(true, 1, 10, 65536));
        long[2] = 1;
        assert_eq!(head(&long), Head::TooLarge);
    }

    #[test]
    fn a_mask_is_part_of_the_head() {
        assert_eq!(head(&[0x82, 0x83, 1, 2]), Head::Need);
        assert_eq!(
            head(&[0x82, 0x83, 1, 2, 3, 4]),
            Head::Ready {
                fin: true,
                opcode: 2,
                masked: true,
                mask: [1, 2, 3, 4],
                header: 6,
                len: 3
            }
        );
    }

    #[test]
    fn a_head_that_is_cut_needs_more() {
        for n in 0..10 {
            assert_eq!(head(&[0x82, 127, 0, 0, 0, 0, 0, 0, 0, 7][..n]), Head::Need);
        }
        assert_eq!(head(&[]), Head::Need);
    }

    #[test]
    fn the_largest_frame_is_taken() {
        let max = (16u64 << 20).to_be_bytes();
        let mut buf = vec![0x82, 127];
        buf.extend_from_slice(&max);
        assert!(matches!(head(&buf), Head::Ready { len, .. } if len == MAX_FRAME));
        buf[9] = 1;
        assert_eq!(head(&buf), Head::TooLarge);
    }

    #[test]
    fn what_is_encoded_is_read_back() {
        for len in [0, 1, 125, 126, 127, 65535, 65536, MAX_FRAME] {
            let bytes = encode_head(0x2, len);
            let want = Head::Ready {
                fin: true,
                opcode: 2,
                masked: false,
                mask: [0; 4],
                header: bytes.len(),
                len,
            };
            assert_eq!(head(&bytes), want, "{len}");
        }
    }

    #[test]
    fn unmasking_twice_is_the_identity() {
        let mut p = b"hello world".to_vec();
        unmask(&mut p, [9, 8, 7, 6]);
        assert_ne!(p, b"hello world");
        unmask(&mut p, [9, 8, 7, 6]);
        assert_eq!(p, b"hello world");
    }
}
