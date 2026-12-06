// SPDX-License-Identifier: Apache-2.0
//! The tests of the grammar: every string of a small alphabet against the
//! grammar written with the methods of `str`, the errors one by one, and
//! decode and encode as inverses.

use super::*;

const ZERO: [u8; MAX_RAW] = [0; MAX_RAW];

fn run(
    f: fn(&[u8], &mut [u8; MAX_RAW]) -> Result<Parsed, Error>,
    text: &str,
) -> Result<Parsed, Error> {
    f(text.as_bytes(), &mut [0; MAX_RAW])
}

fn hex(n: usize, digit: char) -> String {
    digit.to_string().repeat(n)
}

/// The grammar of an OCI digest, with `str`.
fn oci(text: &str) -> Option<Alg> {
    let (name, digits) = text.split_once(':')?;
    let alg = match name {
        "sha256" => Alg::Sha256,
        "sha512" => Alg::Sha512,
        _ => return None,
    };
    let lower = digits
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    (digits.len() == 2 * alg_len(alg) && lower).then_some(alg)
}

/// A walk over every string of at most `depth` of the pieces that matter.
fn walk(depth: usize, mut each: impl FnMut(&str)) {
    let pieces = [
        "sha256",
        "sha512",
        "fsverity-",
        "-12",
        ":",
        "a",
        "F",
        "0",
        "g",
        "é",
        "-",
        " ",
    ];
    let mut stack = vec![(String::new(), 0)];
    while let Some((s, n)) = stack.pop() {
        each(&s);
        if n < depth {
            for p in pieces {
                stack.push((format!("{s}{p}"), n + 1));
            }
        }
    }
}

#[test]
fn parse_accepts_exactly_the_grammar() {
    let mut seen = 0;
    walk(4, |s| {
        let got = run(parse, s).ok().map(|p| p.alg);
        assert_eq!(got, oci(s), "{s:?}");
        seen += 1;
    });
    assert!(seen > 10000);
    for (alg, name) in [(Alg::Sha256, "sha256"), (Alg::Sha512, "sha512")] {
        for d in ['0', 'a', 'f'] {
            let text = format!("{name}:{}", hex(2 * alg_len(alg), d));
            assert_eq!(
                run(parse, &text),
                Ok(Parsed {
                    kind: Kind::Content,
                    alg
                })
            );
            assert!(run(parse, &text.to_uppercase()).is_err());
            assert!(run(parse, &format!("{text}0")).is_err());
            assert!(run(parse, &text[..text.len() - 1]).is_err());
        }
    }
}

#[test]
fn every_refusal_has_its_reason() {
    let h = hex(64, '0');
    assert_eq!(run(parse, ""), Err(Error::NoAlgorithm));
    assert_eq!(run(parse, "sha256"), Err(Error::NoAlgorithm));
    assert_eq!(run(parse, ":"), Err(Error::UnknownAlgorithm(0)));
    assert_eq!(run(parse, "blake3:00"), Err(Error::UnknownAlgorithm(6)));
    assert_eq!(run(parse, "SHA256:00"), Err(Error::UnknownAlgorithm(6)));
    assert_eq!(run(parse, "sha2566:00"), Err(Error::UnknownAlgorithm(7)));
    assert_eq!(
        run(parse, "sha256:abc"),
        Err(Error::Length {
            alg: Alg::Sha256,
            digits: 7,
            got: 3,
            want: 64
        })
    );
    assert_eq!(
        run(parse, &format!("sha512:{h}")),
        Err(Error::Length {
            alg: Alg::Sha512,
            digits: 7,
            got: 64,
            want: 128
        })
    );
    // the length is looked at before the digits
    assert_eq!(
        run(parse, "sha256:g"),
        Err(Error::Length {
            alg: Alg::Sha256,
            digits: 7,
            got: 1,
            want: 64
        })
    );
    assert_eq!(
        run(parse, &format!("sha256:{}G", hex(63, '0'))),
        Err(Error::NotHex { digits: 7 })
    );
    assert_eq!(
        run(parse, &format!("sha256:{}:", hex(63, '0'))),
        Err(Error::NotHex { digits: 7 })
    );
    assert_eq!(
        run(parse, &format!("sha256:{}A", hex(63, '0'))),
        Err(Error::NotHex { digits: 7 })
    );
    // (a bad digit in either place of a pair)
    assert!(run(parse, &format!("sha256:{}g{}", hex(20, '0'), hex(43, '0'))).is_err());
    assert!(run(parse, &format!("sha256:{}g{}", hex(21, '0'), hex(42, '0'))).is_err());
    assert_eq!(run(parse_fsverity, ""), Err(Error::NoAlgorithm));
    assert_eq!(run(parse_fsverity, "sha256:00"), Err(Error::UnknownKind(6)));
    assert_eq!(
        run(parse_fsverity, "fsverity-sha256-13:00"),
        Err(Error::UnknownKind(18))
    );
    assert_eq!(
        run(parse_fsverity, "fsverity-md5-12:00"),
        Err(Error::UnknownKind(15))
    );
    assert_eq!(
        run(parse_fsverity, "fsverity-sha256:00"),
        Err(Error::UnknownKind(15))
    );
    assert_eq!(
        run(parse_toc_fsverity, "sha256:00"),
        Err(Error::UnknownKind(6))
    );
    assert_eq!(
        run(parse_toc_fsverity, "sha256-12"),
        Err(Error::NoAlgorithm)
    );
    let mut raw = ZERO;
    assert_eq!(from_id(b"abc", &mut raw), Err(Error::IdLength(3)));
    assert_eq!(from_id(&[b'a'; 96], &mut raw), Err(Error::IdLength(96)));
    assert_eq!(
        from_id(&[b'A'; 64], &mut raw),
        Err(Error::NotHex { digits: 0 })
    );
}

#[test]
fn the_fsverity_forms_and_the_key() {
    let h256 = hex(64, 'a');
    let h512 = hex(128, 'b');
    let v = |alg, kind| Ok(Parsed { kind, alg });
    assert_eq!(
        run(parse_fsverity, &format!("fsverity-sha256-12:{h256}")),
        v(Alg::Sha256, Kind::FsVerity)
    );
    assert_eq!(
        run(parse_fsverity, &format!("fsverity-sha512-12:{h512}")),
        v(Alg::Sha512, Kind::FsVerity)
    );
    assert_eq!(
        run(parse_toc_fsverity, &format!("sha512-12:{h512}")),
        v(Alg::Sha512, Kind::FsVerity)
    );
    assert_eq!(
        run(parse_key, &format!("sha256:{h256}")),
        v(Alg::Sha256, Kind::Content)
    );
    assert_eq!(
        run(parse_key, &format!("fsverity-sha256-12:{h256}")),
        v(Alg::Sha256, Kind::FsVerity)
    );
    // the digits tell the algorithm, in either kind
    assert!(run(parse_key, &format!("fsverity-sha512-12:{h256}")).is_err());
    assert!(run(parse_key, &format!("fsverity-sha256:{h256}")).is_err());
    assert!(run(parse_fsverity, &format!("sha256:{h256}")).is_err());
    assert!(run(parse, &format!("fsverity-sha256-12:{h256}")).is_err());
    // the keys are the OCI or the fs-verity text, nothing else
    walk(3, |s| {
        let verity = run(parse_fsverity, s).is_ok();
        let key = run(parse_key, s);
        if s.starts_with("fsverity-") {
            assert_eq!(key.is_ok(), verity, "{s:?}");
        } else {
            assert_eq!(key, run(parse, s), "{s:?}");
        }
    });
}

#[test]
fn decode_and_encode_are_inverse() {
    for n in [32usize, 64] {
        let alg = if n == 32 { Alg::Sha256 } else { Alg::Sha512 };
        let mut raw = ZERO;
        for (i, b) in raw.iter_mut().enumerate().take(n) {
            *b = (i * 37 + 11) as u8;
        }
        let mut text = [0; 2 * MAX_RAW];
        assert_eq!(encode(alg, &raw, &mut text), 2 * n);
        let mut back = ZERO;
        assert_eq!(from_id(&text[..2 * n], &mut back), Ok(alg));
        assert_eq!(back[..n], raw[..n]);
        assert!(text[..2 * n]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)));
    }
    // every byte, in every place of a pair
    for v in 0..=255u8 {
        let mut raw = ZERO;
        raw[0] = v;
        raw[31] = v;
        let mut text = [0; 2 * MAX_RAW];
        encode(Alg::Sha256, &raw, &mut text);
        assert_eq!(std::str::from_utf8(&text[..2]).unwrap(), format!("{v:02x}"));
        let mut back = ZERO;
        from_id(&text[..64], &mut back).unwrap();
        assert_eq!(back, raw);
    }
}

#[test]
fn a_hex_id_is_hex_digits_of_either_case() {
    assert!(is_hex_id(b"0aF9") && is_hex_id(b"a"));
    assert!(!is_hex_id(b"") && !is_hex_id(b"g") && !is_hex_id(b"ab c") && !is_hex_id(b"a:"));
    assert!(!is_hex_id("é".as_bytes()));
    walk(3, |s| {
        let want = !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
        assert_eq!(is_hex_id(s.as_bytes()), want, "{s:?}");
    });
}

#[test]
fn the_tables() {
    assert_eq!(
        (alg_name(Alg::Sha256), alg_len(Alg::Sha256)),
        (&b"sha256"[..], 32)
    );
    assert_eq!(
        (alg_name(Alg::Sha512), alg_len(Alg::Sha512)),
        (&b"sha512"[..], 64)
    );
    assert!(alg_len(Alg::Sha512) <= MAX_RAW);
}
