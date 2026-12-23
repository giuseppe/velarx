// SPDX-License-Identifier: Apache-2.0
//! The bytes on the wire are fixed (a node of another build must verify what
//! this one signs), and the rules of the head of the crate on every small
//! world.

use super::*;
use std::collections::HashMap;

/// The statement of a broadcast as it was written before the crate: the
/// bytes must not change.
fn broadcast_as_before(topic: &str, sent: u64, nonce: u64, payload: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"velarx-p2p broadcast 1\0");
    bytes.extend_from_slice(&(topic.len() as u64).to_be_bytes());
    bytes.extend_from_slice(topic.as_bytes());
    bytes.extend_from_slice(&sent.to_be_bytes());
    bytes.extend_from_slice(&nonce.to_be_bytes());
    bytes.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    bytes.extend_from_slice(payload.as_bytes());
    bytes
}

#[test]
fn a_broadcast_is_these_bytes() {
    let mut want = b"velarx-p2p broadcast 1\0".to_vec();
    want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 2]);
    want.extend_from_slice(b"ab");
    want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0x01, 0x02]);
    want.extend_from_slice(&[0xff, 0, 0, 0, 0, 0, 0, 0x03]);
    want.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 3]);
    want.extend_from_slice(b"xyz");
    assert_eq!(
        broadcast(b"ab", 0x0102, 0xff00_0000_0000_0003, b"xyz"),
        want
    );
    assert_eq!(
        broadcast_as_before("ab", 0x0102, 0xff00_0000_0000_0003, "xyz"),
        want
    );
}

#[test]
fn a_stream_open_is_these_bytes() {
    let mut want = b"velarx-p2p stream open 1\0".to_vec();
    want.extend_from_slice(&[7u8; 32]);
    want.extend_from_slice(b"org.example.svc");
    assert_eq!(stream_open(&[7u8; 32], b"org.example.svc"), want);
}

#[test]
fn a_stream_answer_is_these_bytes() {
    let mut want = b"velarx-p2p stream answer 1\0".to_vec();
    want.extend_from_slice(&[9u8; 32]);
    want.extend_from_slice(b"svc");
    want.push(2);
    assert_eq!(stream_answer(&[9u8; 32], b"svc", 2), want);
}

#[test]
fn a_request_for_a_certificate_is_these_bytes() {
    let mut want = b"velarx-enrolment/1 ".to_vec();
    want.extend_from_slice(&[1, 2, 3]);
    assert_eq!(enrolment(&[1, 2, 3]), want);
}

/// Every statement of a small world, with the kind and the fields it was
/// made of.
fn world() -> Vec<(String, Vec<u8>)> {
    let texts: [&[u8]; 4] = [b"", b"a", b"b", b"ab"];
    let numbers = [0u64, 1, 256, u64::MAX];
    let exporters = [[0u8; 32], [1u8; 32], {
        let mut e = [0u8; 32];
        e[31] = 1;
        e
    }];
    let mut all = Vec::new();
    for topic in texts {
        for payload in texts {
            for sent in numbers {
                for nonce in numbers {
                    all.push((
                        format!("broadcast {topic:?} {sent} {nonce} {payload:?}"),
                        broadcast(topic, sent, nonce, payload),
                    ));
                }
            }
        }
    }
    for exporter in &exporters {
        for service in texts {
            all.push((
                format!("open {exporter:?} {service:?}"),
                stream_open(exporter, service),
            ));
            for status in [0u8, 1, b'a', 255] {
                all.push((
                    format!("answer {exporter:?} {service:?} {status}"),
                    stream_answer(exporter, service, status),
                ));
            }
        }
    }
    for key in texts {
        all.push((format!("enrolment {key:?}"), enrolment(key)));
    }
    all
}

/// No two different fields, of one kind or of two, make the same bytes.
#[test]
fn two_statements_are_the_same_bytes_only_when_made_of_the_same_fields() {
    let mut seen: HashMap<Vec<u8>, String> = HashMap::new();
    for (fields, bytes) in world() {
        if let Some(other) = seen.insert(bytes, fields.clone()) {
            panic!("{other} and {fields} are the same bytes");
        }
    }
}

/// What the TLS 1.3 handshake and the Noise handshake of libp2p have the
/// same key sign never begins a statement.
#[test]
fn no_statement_begins_as_what_tls_or_noise_sign() {
    for (_, bytes) in world() {
        assert!(!bytes.starts_with(&[0x20u8; 64]));
        assert!(!bytes.starts_with(b"noise-libp2p-static-key:"));
        // (nor a PKCS#10 request, which the CA reads)
        assert!(!bytes.starts_with(&[0x30, 0x82, 0x01, 0x00]));
        assert_eq!(bytes[0], b'v');
    }
    for label in [BROADCAST, OPEN, ANSWER, ENROLMENT] {
        assert_eq!(label[0], b'v');
    }
}

/// No kind begins as another kind does: one is never the start of the
/// other, so a signature made for one is not good for another.
#[test]
fn no_kind_begins_as_another() {
    let all = world();
    let kind = |fields: &str| fields.split(' ').next().unwrap().to_string();
    for (a, x) in &all {
        for (b, y) in &all {
            if kind(a) != kind(b) {
                assert!(!x.starts_with(y), "{a} begins as {b}");
            }
        }
    }
}
