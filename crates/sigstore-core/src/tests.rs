// SPDX-License-Identifier: Apache-2.0
//! The rules of the crate, checked against the plain readers the shell
//! used before it (the `base64` crate, the `match` on the first byte, the
//! `split_once` and `all` of the digest, the sum of `usize::from`), over
//! every byte string up to a small length over alphabets that hit every
//! case, and over seeded pseudo-random strings.

use crate::base64::{decode, encode, sextet, symbol};
use crate::blob::{head, Head};
use crate::digest::{algorithm, Algorithm};
use crate::roots::{check, Refusal, Roots};
use base64::Engine;

/// Calls `f` with every byte string of at most `max` bytes over `alphabet`.
fn every(alphabet: &[u8], max: usize, f: &mut dyn FnMut(&[u8])) {
    f(&[]);
    for len in 1..=max {
        let mut digits = vec![0usize; len];
        loop {
            let bytes: Vec<u8> = digits.iter().map(|d| alphabet[*d]).collect();
            f(&bytes);
            let mut i = len;
            while i > 0 && digits[i - 1] == alphabet.len() - 1 {
                digits[i - 1] = 0;
                i -= 1;
            }
            if i == 0 {
                break;
            }
            digits[i - 1] += 1;
        }
    }
}

/// A xorshift generator: the same strings on every run.
fn random(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

fn oracle_decode(text: &[u8]) -> Option<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(text).ok()
}

#[test]
fn symbols_and_values_are_inverse() {
    for v in 0..64u8 {
        assert_eq!(sextet(symbol(v)), v);
    }
    for c in 0..=255u8 {
        let v = sextet(c);
        assert!(v == 64 || symbol(v) == c);
    }
    assert_eq!(symbol(64), b'=');
}

#[test]
fn encode_is_the_standard_encoding() {
    let mut seed = 0x9e37_79b9_7f4a_7c15;
    for len in 0..300 {
        let data: Vec<u8> = (0..len).map(|_| random(&mut seed) as u8).collect();
        let text = base64::engine::general_purpose::STANDARD.encode(&data);
        assert_eq!(encode(&data), text.as_bytes());
        assert_eq!(decode(text.as_bytes()), Some(data));
    }
    every(&[0, 1, 0x7f, 0x80, 0xff], 6, &mut |data| {
        let text = base64::engine::general_purpose::STANDARD.encode(data);
        assert_eq!(encode(data), text.as_bytes());
        assert_eq!(decode(text.as_bytes()), Some(data.to_vec()));
    });
}

#[test]
fn decode_is_the_strict_standard_decoding() {
    // every text over the symbols that matter at the ends of a group
    every(b"AQgw=+/- ", 6, &mut |text| {
        assert_eq!(decode(text), oracle_decode(text), "{text:?}");
    });
    every(
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=",
        4,
        &mut |text| {
            assert_eq!(decode(text), oracle_decode(text), "{text:?}");
        },
    );
    let mut seed = 0x1234_5678_9abc_def1;
    for _ in 0..200_000 {
        let len = (random(&mut seed) % 24) as usize;
        let text: Vec<u8> = (0..len)
            .map(|_| match random(&mut seed) % 8 {
                0 => b'=',
                1 => random(&mut seed) as u8,
                _ => symbol((random(&mut seed) % 64) as u8),
            })
            .collect();
        assert_eq!(decode(&text), oracle_decode(&text), "{text:?}");
    }
    // the bits of the last symbol that carry no data
    assert_eq!(decode(b"Zg=="), Some(b"f".to_vec()));
    assert_eq!(decode(b"Zh=="), None);
    assert_eq!(decode(b"Zm9="), None);
    assert_eq!(decode(b"Zm8="), Some(b"fo".to_vec()));
    assert_eq!(decode(b"Zg==Zg=="), None);
    assert_eq!(decode(b"Zg"), None);
    assert_eq!(decode(b""), Some(Vec::new()));
}

fn oracle_head(blob: &[u8]) -> Head {
    match blob.first() {
        None => Head::Empty,
        Some(0xA0..=0xA3 | 0xC8 | 0x90..=0x92 | 0x3d | 0xC4 | 0x88..=0x8B | 0xC2) => Head::Message,
        Some(0) => match blob[1..].iter().position(|b| *b == b'\n') {
            Some(nl) => Head::Framed(nl + 2),
            None => Head::NoNewline,
        },
        Some(b) => Head::Unknown(*b),
    }
}

#[test]
fn blob_head_is_the_match_of_the_shell() {
    every(
        &[0, b'\n', b'x', 0xA1, 0xC8, 0x3d, 0x3e, 0x87, 0x8c, 0xff],
        5,
        &mut |blob| {
            assert_eq!(head(blob), oracle_head(blob), "{blob:?}");
        },
    );
    for first in 0..=255u8 {
        assert_eq!(head(&[first]), oracle_head(&[first]));
    }
    assert_eq!(head(b"\0sigstore-json\n{}"), Head::Framed(15));
}

fn oracle_algorithm(d: &str) -> Option<Algorithm> {
    let (algo, hex) = d.split_once(':')?;
    let (a, len) = match algo {
        "sha256" => (Algorithm::Sha256, 64),
        "sha384" => (Algorithm::Sha384, 96),
        "sha512" => (Algorithm::Sha512, 128),
        _ => return None,
    };
    (hex.len() == len
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(a)
}

#[test]
fn digest_algorithm_is_the_shape_of_the_shell() {
    for (name, len) in [
        ("sha256", 64usize),
        ("sha384", 96),
        ("sha512", 128),
        ("md5", 32),
    ] {
        for hex_len in [0, 1, len - 1, len, len + 1] {
            for tail in ["0", "a", "f", "g", "A", ":", " "] {
                let mut hex = "0".repeat(hex_len.saturating_sub(1));
                hex.push_str(tail);
                for text in [format!("{name}:{hex}"), format!("{name}{hex}"), hex.clone()] {
                    assert_eq!(
                        algorithm(text.as_bytes()),
                        oracle_algorithm(&text),
                        "{text}"
                    );
                }
            }
        }
    }
}

#[test]
fn roots_are_the_rules_of_the_shell() {
    for bits in 0..(1u32 << 5) {
        for keys in [0, 1, 3] {
            for rekor in [0, 2] {
                let r = Roots {
                    public_keys: keys,
                    fulcio: bits & 1 != 0,
                    fulcio_incomplete: bits & 2 != 0,
                    rekor_keys: rekor,
                    pki: bits & 4 != 0,
                    pki_nameless: bits & 8 != 0,
                };
                let sources = usize::from(keys > 0) + usize::from(r.fulcio) + usize::from(r.pki);
                let want = if sources != 1 {
                    Some(Refusal::Sources)
                } else if r.fulcio && rekor == 0 {
                    Some(Refusal::FulcioWithoutRekor)
                } else if r.pki && rekor > 0 {
                    Some(Refusal::PkiWithRekor)
                } else if r.fulcio && r.fulcio_incomplete {
                    Some(Refusal::FulcioIncomplete)
                } else if r.pki && r.pki_nameless {
                    Some(Refusal::PkiNameless)
                } else {
                    None
                };
                assert_eq!(check(&r), want);
            }
        }
    }
}
