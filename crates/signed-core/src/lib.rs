// SPDX-License-Identifier: Apache-2.0
//! The bytes the ed25519 key of a node signs.  The same key signs the TLS
//! 1.3 handshake of the QUIC connections and the Noise handshake of libp2p,
//! so what it signs for the swarm (a broadcast, the open of a stream, the
//! answer to it, the request for a certificate) must never be bytes that
//! another party could have it sign for another purpose, and two different
//! statements must never be the same bytes (a signature of one would be a
//! signature of the other).
//!
//! Four kinds, each the label of the kind followed by the fields:
//!
//! * [`broadcast`]: `BROADCAST`, the length of the topic (u64, big endian),
//!   the topic, the time sent (u64), the nonce (u64), the length of the
//!   payload (u64), the payload;
//! * [`stream_open`]: `OPEN`, the exporter of the connection (32 bytes),
//!   the service (the rest);
//! * [`stream_answer`]: `ANSWER`, the exporter (32 bytes), the service, the
//!   status (one byte, the last);
//! * [`enrolment`]: `ENROLMENT`, a space, the key of the node (the rest).
//!
//! The rules, for every field:
//!
//! 1. Each kind is injective: two statements of one kind are the same bytes
//!    only when every field is the same (fields of a known length come
//!    first, or carry their length; the one that is the rest comes last).
//! 2. Two statements of two kinds are never the same bytes: the labels
//!    differ in a byte, and neither is the start of another.
//! 3. No statement begins with the 64 spaces (0x20) that TLS 1.3 puts before
//!    what its CertificateVerify signs, nor with `noise-libp2p-static-key:`
//!    that Noise has the key sign: every label begins with `v` (tested
//!    here, not proved).
//!
//! Written to be translated (tools/verify): no iterator, no closure.  The
//! bytes on the wire are the ones the code had before; the tests hold them.

/// What a signature of a broadcast begins with.
pub const BROADCAST: &[u8] = b"velarx-p2p broadcast 1\0";

/// What the opener of a stream signs before the exporter and the service.
pub const OPEN: &[u8] = b"velarx-p2p stream open 1\0";

/// What the listener of a stream signs before the exporter, the service and
/// the status.
pub const ANSWER: &[u8] = b"velarx-p2p stream answer 1\0";

/// The first line of a request for a certificate, and what its signature
/// begins with (a space and the key follow).
pub const ENROLMENT: &[u8] = b"velarx-enrolment/1";

/// What a broadcast is signed as.
pub fn broadcast(topic: &[u8], sent: u64, nonce: u64, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(BROADCAST);
    bytes.extend_from_slice(&(topic.len() as u64).to_be_bytes());
    bytes.extend_from_slice(topic);
    bytes.extend_from_slice(&sent.to_be_bytes());
    bytes.extend_from_slice(&nonce.to_be_bytes());
    bytes.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

/// What the opener of a stream signs, for the exporter of the connection.
pub fn stream_open(exporter: &[u8; 32], service: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(OPEN);
    bytes.extend_from_slice(exporter);
    bytes.extend_from_slice(service);
    bytes
}

/// What the listener of a stream signs: the exporter, the service and the
/// status byte of its answer.
pub fn stream_answer(exporter: &[u8; 32], service: &[u8], status: u8) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(ANSWER);
    bytes.extend_from_slice(exporter);
    bytes.extend_from_slice(service);
    bytes.push(status);
    bytes
}

/// What a node signs to ask for a certificate for `key` (its public key,
/// encoded).
pub fn enrolment(key: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(ENROLMENT);
    bytes.push(b' ');
    bytes.extend_from_slice(key);
    bytes
}

#[cfg(test)]
mod tests;
