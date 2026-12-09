// SPDX-License-Identifier: Apache-2.0
//! Every small world: each string of a few bytes over the alphabet that
//! matters to the grammar goes through every parser, which returns, and
//! what it accepts keeps the rules.

use super::push_field;
use super::rules::*;

/// The bytes that make or break a mount: the separators, the words'
/// letters, a dot, a NUL and one byte over 127.
const ALPHABET: &[u8] = b"/:,=.aoO\"\0\xc3";

fn walk(max: usize, f: &mut dyn FnMut(&[u8])) {
    let mut word = Vec::new();
    fn go(word: &mut Vec<u8>, left: usize, f: &mut dyn FnMut(&[u8])) {
        f(word);
        if left > 0 {
            for b in ALPHABET {
                word.push(*b);
                go(word, left - 1, f);
                word.pop();
            }
        }
    }
    go(&mut word, max, f);
}

#[test]
fn every_parser_returns_and_keeps_the_rules_on_every_short_string() {
    let mut accepted = 0;
    walk(6, &mut |arg| {
        for p in [volume(arg), mount(arg, false), mount(arg, true), tmpfs(arg)]
            .into_iter()
            .flatten()
        {
            check_accepted(&p.0, &p.1);
            accepted += 1;
        }
    });
    assert!(accepted > 1000, "{accepted}");
}

/// The words of the options, in the places they have, with the separators
/// and the strange bytes between them.
#[test]
fn every_string_of_the_pieces_of_a_mount_keeps_the_rules() {
    const PIECES: &[&str] = &[
        "type=bind",
        "type=volume",
        "type=tmpfs",
        "type=ramfs",
        "type=devpts",
        "type=image",
        "src=/s",
        "src=v",
        "src=",
        "target=/t",
        "target=/t/..",
        "dst=/d",
        "ro",
        "rw=false",
        "bind-propagation=rshared",
        "relabel=z",
        "Z",
        "U",
        "idmap",
        "idmap=uids=0-1-2",
        "subpath=a",
        "subpath=../a",
        "size=1m",
        "mode=1777",
        "uid=1",
        "noswap",
        "rro",
        "nodev",
        "no-dereference",
        "delegated",
        "copy",
        "nocopy=false",
        "bind-nonrecursive",
    ];
    let mut n = 0;
    for a in PIECES {
        for b in PIECES {
            for c in PIECES {
                let arg = format!("{a},{b},{c}");
                for rootless in [false, true] {
                    if let Ok((text, s)) = mount(arg.as_bytes(), rootless) {
                        check_accepted(&text, &s);
                        n += 1;
                    }
                }
            }
        }
    }
    assert!(n > 100, "{n}");
    const OPTS: &[&str] = &[
        "ro",
        "rw",
        "z",
        "Z",
        "O",
        "U",
        "idmap",
        "rro",
        "bind",
        "rbind",
        "RSLAVE",
        "nocopy",
        "upperdir=/u",
        "workdir=/w",
        "upperdir=u",
        "delegated",
        "no-dereference",
        "Nodev",
        "x",
    ];
    for a in OPTS {
        for b in OPTS {
            for c in OPTS {
                let arg = format!("/s:/t:{a},{b},{c}");
                if let Ok((text, s)) = volume(arg.as_bytes()) {
                    check_accepted(&text, &s);
                }
                let arg = format!("v:/t:{a},{b},{c}");
                if let Ok((text, s)) = volume(arg.as_bytes()) {
                    check_accepted(&text, &s);
                }
            }
        }
    }
}

/// The fields `push_field` writes are read back as they were: the source
/// and the target are the strings given, and nothing else is asked, for
/// every string of the alphabet of the grammar and the quote.
#[test]
fn what_push_field_writes_is_read_back_whatever_the_bytes() {
    let mut n = 0;
    walk(5, &mut |v| {
        let mut src = b"/".to_vec();
        src.extend_from_slice(v);
        // (a NUL or a byte over 127 does not break the fields either, the
        // target of a mount has no NUL: the source is what is tried)
        let mut field = b"source=".to_vec();
        field.extend_from_slice(&src);
        let mut arg = Vec::new();
        push_field(&mut arg, b"type=bind");
        push_field(&mut arg, &field);
        push_field(&mut arg, b"target=/t");
        let (text, s) = mount(&arg, false)
            .unwrap_or_else(|(_, f)| panic!("{:?}: {:?}", String::from_utf8_lossy(&arg), f.why));
        assert_eq!(
            &text[s.source.unwrap().start..s.source.unwrap().end],
            &src[..]
        );
        assert_eq!(show(&text, s.target), "/t");
        assert!(!s.read_only && s.extra.is_empty() && s.data.is_empty() && s.subpath.is_none());
        n += 1;
    });
    assert!(n > 10000, "{n}");
}
