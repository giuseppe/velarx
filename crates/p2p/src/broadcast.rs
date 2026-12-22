// SPDX-License-Identifier: Apache-2.0
//! Messages to every member of the swarm (`org.velarx.Broadcast`, on
//! `p2p-broadcast.sock`): a program of the node publishes a payload on a
//! topic, and the programs of every member subscribed to it receive it, this
//! node's included.  Best effort: no order, no history, a member that is away
//! misses what is sent meanwhile.
//!
//! A message is signed by the key of the node that sent it (its peer id), so
//! that a receiver knows the origin and not only the last hop, and every node
//! that takes it passes it on to its peers ([`GossipMessage::Broadcast`]):
//! once, since it remembers what it took.  A topic is any name ([`is_topic`]):
//! a node takes and passes on every topic, whether a program of its own
//! subscribes to it or not, so that a message reaches the members behind it.
//! It takes a message of at most `max_size` bytes of payload, signed, sent
//! less than `max_age` ago or ahead by its clock (the clocks of the members
//! must agree that well), of a member, and within `rate` messages a second
//! of its origin.  In a swarm with a certificate authority a message carries
//! the certificate of its origin, judged by the authority of each node that
//! takes it as a peer would be (signed by a CA of the swarm, valid, not
//! revoked, allowed); with a swarm key, every key is a member's.  What a
//! payload means is the business of the programs that send and receive it.
//!
//! [`GossipMessage::Broadcast`]: crate::gossip::GossipMessage::Broadcast

use crate::authority::{Authority, MAX_CERT_WIRE};
use base64::Engine as _;
use libp2p::identity::{Keypair, PublicKey};
use libp2p::PeerId;
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// What a signature covers before the fields: a signature of this node's key
/// for something else is never one of a broadcast.
const DOMAIN: &[u8] = b"velarx-p2p broadcast 1\0";

/// The messages remembered at most, whatever their age: what a flood of
/// distinct messages within `max_age` costs is bounded by it.  Past it the
/// oldest is forgotten, and a message forgotten while it can still be taken
/// (it is timely for `max_age`) may be taken twice.  A message is
/// remembered for twice `max_age`, 600 s at the default of 300 s; one origin
/// at the default rate of 20 a second fills 12,020 places in that time (a
/// burst of 20 and 20 a second), so six origins overflow it.  A message
/// dated now is lost while it is still timely (300 s) once eleven origins
/// have sent 65,536 messages after it.  With a swarm key and no authority,
/// anybody makes new keys, so the rate of an origin bounds nothing there.
const MAX_SEEN: usize = 1 << 16;

/// The origins whose rate is followed at most: past it the idle ones are
/// forgotten, and a new origin is refused while none is.
const MAX_ORIGINS: usize = 4096;

/// The longest topic.
pub const MAX_TOPIC: usize = 128;

/// The topics subscribed to at once at most: each holds a queue of messages
/// for its subscribers.
const MAX_TOPICS: usize = 1024;

/// Whether `topic` is a topic: 1 to [`MAX_TOPIC`] letters, digits, `-`, `_`
/// and `.`.
pub fn is_topic(topic: &str) -> bool {
    (1..=MAX_TOPIC).contains(&topic.len())
        && topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// The longest key and signature, in base64: those of ed25519 (the keys of
/// the nodes), checked before anything is hashed or decoded.
const MAX_ORIGIN: usize = 48;
const MAX_SIGNATURE: usize = 88;

/// What a node takes and passes on (`[...settings.broadcast]`).
#[derive(Debug, Clone, PartialEq)]
pub struct Limits {
    /// The longest payload, in bytes
    pub max_size: usize,
    /// How old (or ahead of this node's clock) a message may be
    pub max_age: Duration,
    /// Messages a second of one origin, and as many at once
    pub rate: u32,
    /// The messages a subscriber may be behind before it is cut off
    pub queue: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_size: 64 * 1024,
            max_age: Duration::from_secs(300),
            rate: 20,
            queue: 1024,
        }
    }
}

/// A message on the wire: the fields the origin signed, its public key and
/// the signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub topic: String,
    /// The public key of the origin, protobuf-encoded, in base64
    pub origin: String,
    /// When the origin sent it, in milliseconds since the epoch
    pub sent: u64,
    /// Different for each message of the origin
    pub nonce: u64,
    pub payload: String,
    /// In base64
    pub signature: String,
    /// The certificate (DER, in base64) of the origin, in a swarm with an
    /// authority
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
}

/// A message taken: what its subscribers are given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub topic: String,
    pub origin: PeerId,
    /// When the origin sent it, in milliseconds since the epoch
    pub sent: u64,
    pub payload: String,
}

/// Why a message is not taken (or not sent).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Dropped {
    #[error("`{0}` is not a topic: 1 to 128 letters, digits, `-`, `_` and `.`")]
    InvalidTopic(String),
    #[error("the payload is more than {0} bytes")]
    TooLarge(usize),
    #[error("taken already")]
    Duplicate,
    #[error("not a valid message: {0}")]
    Invalid(&'static str),
    #[error("sent {0} ms from now, more than max_age")]
    Stale(i128),
    #[error("more than {0} messages a second of its origin")]
    Limited(u32),
    #[error("its origin is not a member: {0}")]
    NotMember(String),
    #[error("more than {0} origins sending at once")]
    Crowded(usize),
    #[error("more than {0} topics subscribed to at once")]
    TooManyTopics(usize),
}

fn signed(topic: &str, sent: u64, nonce: u64, payload: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(DOMAIN.len() + 32 + topic.len() + payload.len());
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(&(topic.len() as u64).to_be_bytes());
    bytes.extend_from_slice(topic.as_bytes());
    bytes.extend_from_slice(&sent.to_be_bytes());
    bytes.extend_from_slice(&nonce.to_be_bytes());
    bytes.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    bytes.extend_from_slice(payload.as_bytes());
    bytes
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

impl Envelope {
    /// The message `payload` on `topic`, signed by `key`, with the
    /// certificate (DER) of the key if it has one.
    pub fn seal(
        key: &Keypair,
        certificate: Option<&[u8]>,
        topic: String,
        sent: u64,
        nonce: u64,
        payload: String,
    ) -> Self {
        let signature = key
            .sign(&signed(&topic, sent, nonce, &payload))
            .expect("an ed25519 key signs");
        Self {
            origin: b64().encode(key.public().encode_protobuf()),
            signature: b64().encode(signature),
            certificate: certificate.map(|c| b64().encode(c)),
            topic,
            sent,
            nonce,
            payload,
        }
    }

    /// What names the message for the memory of what was taken: the
    /// signature is unforgeable and differs for every message.
    fn id(&self) -> [u8; 32] {
        Sha256::digest(self.signature.as_bytes()).into()
    }

    /// The message, if the signature is the origin's.
    fn open(&self) -> Result<Message, Dropped> {
        let key = b64()
            .decode(&self.origin)
            .ok()
            .and_then(|k| PublicKey::try_decode_protobuf(&k).ok())
            .ok_or(Dropped::Invalid("not a public key"))?;
        let signature = b64()
            .decode(&self.signature)
            .map_err(|_| Dropped::Invalid("not a signature"))?;
        if !key.verify(
            &signed(&self.topic, self.sent, self.nonce, &self.payload),
            &signature,
        ) {
            return Err(Dropped::Invalid("a wrong signature"));
        }
        Ok(Message {
            topic: self.topic.clone(),
            origin: key.to_peer_id(),
            sent: self.sent,
            payload: self.payload.clone(),
        })
    }

    /// Whether `authority` takes the certificate of the message as that of
    /// a member whose key is `origin`.
    fn vouched(&self, authority: &Authority, origin: &PeerId) -> Result<(), Dropped> {
        let der = self
            .certificate
            .as_deref()
            .filter(|c| c.len() <= MAX_CERT_WIRE / 3 * 4 + 4)
            .and_then(|c| b64().decode(c).ok())
            .ok_or(Dropped::NotMember("no certificate".into()))?;
        let who = authority
            .vouch(&CertificateDer::from(der))
            .map_err(|e| Dropped::NotMember(e.to_string()))?;
        if who.peer_id != *origin {
            return Err(Dropped::NotMember(format!(
                "the certificate is that of {}",
                who.peer_id
            )));
        }
        Ok(())
    }
}

/// Who may send: with an authority, the members it admits; with none, every
/// key.
type Vouch<'a> = &'a dyn Fn(&Envelope, &PeerId) -> Result<(), Dropped>;

/// The messages of an origin it may still send now (`bucket`, the cap
/// being the rate, as of the time `at` of the last message that passed).
struct Bucket {
    bucket: velarx_broadcast_core::Bucket,
    at: Instant,
}

/// The nanoseconds from `from` to `now` (none if `now` is earlier, and as many as a
/// `u64` holds: more than a second is the same to a bucket).
fn nanos(from: Instant, now: Instant) -> u64 {
    u64::try_from(now.saturating_duration_since(from).as_nanos()).unwrap_or(u64::MAX)
}

/// The milliseconds of a duration, as many as a `u64` holds.
fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// What a node remembers to judge the messages: those it took, and the rate
/// of each origin.
struct State {
    /// How many messages are remembered at most ([`MAX_SEEN`], less in tests)
    cap: usize,
    seen: HashSet<[u8; 32]>,
    order: VecDeque<(Instant, [u8; 32])>,
    buckets: HashMap<PeerId, Bucket>,
}

impl Default for State {
    fn default() -> Self {
        State {
            cap: MAX_SEEN,
            seen: HashSet::new(),
            order: VecDeque::new(),
            buckets: HashMap::new(),
        }
    }
}

impl State {
    /// Forget the messages taken longer ago than one can still arrive (it
    /// would be timely no more, `kept`), and the oldest past `cap`.
    fn forget(&mut self, now: Instant, max_age: Duration, cap: usize) {
        while let Some((at, id)) = self.order.front() {
            let elapsed = millis(now.saturating_duration_since(*at));
            if velarx_broadcast_core::kept(elapsed, millis(max_age), self.order.len(), cap) {
                break;
            }
            self.seen.remove(id);
            self.order.pop_front();
        }
    }

    /// Whether `origin` may send one more message now, at `rate` a second;
    /// counted when it may.  A message that is refused changes nothing.
    fn spend(&mut self, origin: PeerId, rate: u32, now: Instant) -> Result<(), Dropped> {
        if self.buckets.len() >= MAX_ORIGINS && !self.buckets.contains_key(&origin) {
            self.buckets
                .retain(|_, b| !velarx_broadcast_core::full(b.bucket, rate, nanos(b.at, now)));
            if self.buckets.len() >= MAX_ORIGINS {
                return Err(Dropped::Crowded(MAX_ORIGINS));
            }
        }
        let bucket = self.buckets.entry(origin).or_insert(Bucket {
            bucket: velarx_broadcast_core::Bucket::new(rate),
            at: now,
        });
        match velarx_broadcast_core::spend(bucket.bucket, rate, nanos(bucket.at, now)) {
            Some(left) => {
                *bucket = Bucket {
                    bucket: left,
                    at: now,
                };
                Ok(())
            }
            None => Err(Dropped::Limited(rate)),
        }
    }

    /// Take `envelope` if `limits` and `vouch` let it in at `now` (`unix_ms`
    /// by the clock of the node): the message, which is remembered so that it
    /// is not taken again.
    fn admit(
        &mut self,
        limits: &Limits,
        vouch: Vouch<'_>,
        envelope: &Envelope,
        now: Instant,
        unix_ms: u64,
    ) -> Result<Message, Dropped> {
        if envelope.topic.len() > MAX_TOPIC {
            return Err(Dropped::Invalid("a topic too long"));
        }
        if !is_topic(&envelope.topic) {
            return Err(Dropped::InvalidTopic(envelope.topic.clone()));
        }
        if envelope.payload.len() > limits.max_size {
            return Err(Dropped::TooLarge(limits.max_size));
        }
        self.forget(now, limits.max_age, self.cap);
        if envelope.origin.len() > MAX_ORIGIN || envelope.signature.len() > MAX_SIGNATURE {
            return Err(Dropped::Invalid("a key or a signature too long"));
        }
        let id = envelope.id();
        if self.seen.contains(&id) {
            return Err(Dropped::Duplicate);
        }
        let message = envelope.open()?;
        if !velarx_broadcast_core::timely(envelope.sent, unix_ms, millis(limits.max_age)) {
            return Err(Dropped::Stale(
                i128::from(envelope.sent) - i128::from(unix_ms),
            ));
        }
        vouch(envelope, &message.origin)?;
        self.spend(message.origin, limits.rate, now)?;
        self.seen.insert(id);
        self.order.push_back((now, id));
        Ok(message)
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// The broadcasts of a node: what it sends and takes, and its subscribers.
pub struct Hub {
    limits: Limits,
    key: Keypair,
    /// What admits the members, in a swarm with an authority
    authority: Option<Arc<Authority>>,
    state: Mutex<State>,
    /// (one more each message: different across restarts too, since it
    /// starts at the time of the start)
    nonce: AtomicU64,
    /// The subscribers of each topic subscribed to: a topic busy with
    /// messages does not make those of another fall behind
    delivered: Mutex<HashMap<String, tokio::sync::broadcast::Sender<Arc<Message>>>>,
}

impl Hub {
    pub fn new(limits: Limits, key: Keypair, authority: Option<Arc<Authority>>) -> Self {
        let start = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        Self {
            limits,
            key,
            authority,
            state: Mutex::default(),
            nonce: AtomicU64::new(start),
            delivered: Mutex::default(),
        }
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Take `envelope`, sent by this node (`own`) or by a peer.
    fn admit(&self, envelope: &Envelope, own: bool) -> Result<(), Dropped> {
        // (what this node sends is not held to its allow-list of peers; what
        // comes from a peer is judged whatever key signed it; with no
        // authority, a certificate is not judged and not carried)
        let vouch = |e: &Envelope, origin: &PeerId| match &self.authority {
            Some(authority) if own => authority
                .vouch_own()
                .map(|_| ())
                .map_err(|e| Dropped::NotMember(e.to_string())),
            Some(authority) => e.vouched(authority, origin),
            None if e.certificate.is_some() => Err(Dropped::Invalid(
                "a certificate in a swarm with no authority",
            )),
            None => Ok(()),
        };
        let message = self.state.lock().unwrap_or_else(|e| e.into_inner()).admit(
            &self.limits,
            &vouch,
            envelope,
            Instant::now(),
            unix_ms(),
        )?;
        let mut delivered = self.delivered.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(subscribers) = delivered.get(&message.topic) {
            // (its subscribers all gone: the topic is forgotten)
            let message = Arc::new(message);
            if subscribers.send(message.clone()).is_err() {
                delivered.remove(&message.topic);
            }
        }
        Ok(())
    }

    /// The message of this node with `payload` on `topic`, given to its own
    /// subscribers: what to send to the peers.
    pub fn originate(&self, topic: String, payload: String) -> Result<Envelope, Dropped> {
        if !is_topic(&topic) {
            return Err(Dropped::InvalidTopic(topic));
        }
        if payload.len() > self.limits.max_size {
            return Err(Dropped::TooLarge(self.limits.max_size));
        }
        let nonce = self.nonce.fetch_add(1, Ordering::Relaxed);
        let certificate = self.authority.as_ref().map(|a| a.certificate());
        let envelope = Envelope::seal(
            &self.key,
            certificate.as_deref(),
            topic,
            unix_ms(),
            nonce,
            payload,
        );
        self.admit(&envelope, true)?;
        Ok(envelope)
    }

    /// Take `envelope`, which a peer sent, and give it to the subscribers:
    /// when it is taken, it is passed on to the peers.
    pub fn receive(&self, envelope: &Envelope) -> Result<(), Dropped> {
        self.admit(envelope, false)
    }

    /// The messages on `topic` taken from now on.
    pub fn subscribe(
        &self,
        topic: &str,
    ) -> Result<tokio::sync::broadcast::Receiver<Arc<Message>>, Dropped> {
        if !is_topic(topic) {
            return Err(Dropped::InvalidTopic(topic.to_string()));
        }
        let mut delivered = self.delivered.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = delivered.get(topic) {
            return Ok(tx.subscribe());
        }
        if delivered.len() >= MAX_TOPICS {
            delivered.retain(|_, tx| tx.receiver_count() > 0);
            if delivered.len() >= MAX_TOPICS {
                return Err(Dropped::TooManyTopics(MAX_TOPICS));
            }
        }
        let (tx, rx) = tokio::sync::broadcast::channel(self.limits.queue);
        delivered.insert(topic.to_string(), tx);
        Ok(rx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits {
            max_size: 16,
            max_age: Duration::from_secs(60),
            rate: 2,
            queue: 8,
        }
    }

    fn anyone(_: &Envelope, _: &PeerId) -> Result<(), Dropped> {
        Ok(())
    }

    const NOW_MS: u64 = 1_800_000_000_000;

    fn envelope(key: &Keypair, nonce: u64, payload: &str) -> Envelope {
        Envelope::seal(key, None, "t".into(), NOW_MS, nonce, payload.into())
    }

    #[test]
    fn a_signed_message_is_taken_once_with_its_origin() {
        let key = Keypair::generate_ed25519();
        let mut state = State::default();
        let now = Instant::now();
        let e = envelope(&key, 1, "hello");
        let message = state.admit(&limits(), &anyone, &e, now, NOW_MS).unwrap();
        assert_eq!(message.origin, key.public().to_peer_id());
        assert_eq!(message.payload, "hello");
        assert_eq!(
            state.admit(&limits(), &anyone, &e, now, NOW_MS),
            Err(Dropped::Duplicate)
        );
    }

    #[test]
    fn a_changed_message_is_refused() {
        let key = Keypair::generate_ed25519();
        let mut state = State::default();
        let now = Instant::now();
        let good = envelope(&key, 1, "hello");
        for e in [
            Envelope {
                payload: "hellO".into(),
                ..good.clone()
            },
            Envelope {
                nonce: 2,
                ..good.clone()
            },
            Envelope {
                sent: NOW_MS + 1,
                ..good.clone()
            },
            Envelope {
                origin: envelope(&Keypair::generate_ed25519(), 1, "hello").origin,
                ..good.clone()
            },
            Envelope {
                signature: "!".into(),
                ..good.clone()
            },
        ] {
            assert!(
                matches!(
                    state.admit(&limits(), &anyone, &e, now, NOW_MS),
                    Err(Dropped::Invalid(_))
                ),
                "{e:?}"
            );
        }
        // (a forgery with the signature of a message does not keep the
        // message itself out)
        state.admit(&limits(), &anyone, &good, now, NOW_MS).unwrap();
    }

    #[test]
    fn the_topic_the_size_and_the_age_are_checked() {
        let key = Keypair::generate_ed25519();
        let mut state = State::default();
        let now = Instant::now();
        let other = Envelope::seal(&key, None, "a b".into(), NOW_MS, 1, "x".into());
        assert_eq!(
            state.admit(&limits(), &anyone, &other, now, NOW_MS),
            Err(Dropped::InvalidTopic("a b".into()))
        );
        let large = envelope(&key, 2, &"x".repeat(17));
        assert_eq!(
            state.admit(&limits(), &anyone, &large, now, NOW_MS),
            Err(Dropped::TooLarge(16))
        );
        let e = envelope(&key, 3, "x");
        assert_eq!(
            state.admit(&limits(), &anyone, &e, now, NOW_MS + 60_001),
            Err(Dropped::Stale(-60_001))
        );
        assert_eq!(
            state.admit(&limits(), &anyone, &e, now, NOW_MS - 60_001),
            Err(Dropped::Stale(60_001))
        );
        state
            .admit(&limits(), &anyone, &e, now, NOW_MS + 60_000)
            .unwrap();
    }

    #[test]
    fn an_origin_is_held_to_its_rate() {
        let key = Keypair::generate_ed25519();
        let other = Keypair::generate_ed25519();
        let mut state = State::default();
        let now = Instant::now();
        for nonce in 0..2 {
            state
                .admit(&limits(), &anyone, &envelope(&key, nonce, "x"), now, NOW_MS)
                .unwrap();
        }
        assert_eq!(
            state.admit(&limits(), &anyone, &envelope(&key, 2, "x"), now, NOW_MS),
            Err(Dropped::Limited(2))
        );
        // (refused for the rate, it is not remembered as taken)
        state
            .admit(&limits(), &anyone, &envelope(&other, 0, "x"), now, NOW_MS)
            .unwrap();
        let later = now + Duration::from_millis(500);
        state
            .admit(&limits(), &anyone, &envelope(&key, 2, "x"), later, NOW_MS)
            .unwrap();
    }

    #[test]
    fn what_was_taken_is_forgotten_once_it_would_be_stale() {
        let key = Keypair::generate_ed25519();
        let mut state = State::default();
        let now = Instant::now();
        state
            .admit(&limits(), &anyone, &envelope(&key, 1, "x"), now, NOW_MS)
            .unwrap();
        let max_age = Duration::from_secs(60);
        state.forget(now + Duration::from_secs(121), max_age, MAX_SEEN);
        assert_eq!(state.seen.len(), 1);
        state.forget(now + Duration::from_secs(122), max_age, MAX_SEEN);
        assert!(state.seen.is_empty() && state.order.is_empty());
    }

    #[test]
    fn a_rate_is_kept_to_the_nanosecond() {
        let origin = Keypair::generate_ed25519().public().to_peer_id();
        let mut state = State::default();
        let t0 = Instant::now();
        for _ in 0..3 {
            state.spend(origin, 3, t0).unwrap();
        }
        assert_eq!(state.spend(origin, 3, t0), Err(Dropped::Limited(3)));
        // a third of a second, less a nanosecond, is not a message at 3 a second
        let almost = t0 + Duration::from_nanos(333_333_333);
        assert_eq!(state.spend(origin, 3, almost), Err(Dropped::Limited(3)));
        // (the refusal changed nothing: the nanosecond after still counts
        // from the last message that passed)
        state
            .spend(origin, 3, t0 + Duration::from_nanos(333_333_334))
            .unwrap();
        assert_eq!(
            state.spend(origin, 3, t0 + Duration::from_nanos(333_333_334)),
            Err(Dropped::Limited(3))
        );
    }

    /// What is remembered, the real `State` run through every order of a few
    /// events and compared with a plain list: of three messages, taken and
    /// taken again, and the wait that lets what was taken go.  The memory
    /// holds two (the cap is small here), the oldest forgotten first.
    #[test]
    fn what_is_remembered_is_the_last_few_taken_every_order() {
        let key = Keypair::generate_ed25519();
        let letters: Vec<Envelope> = (0..3)
            .map(|n| envelope(&key, n, &format!("m{n}")))
            .collect();
        let limits = Limits {
            rate: 1000,
            ..limits()
        };
        let wait = limits.max_age * 2 + Duration::from_secs(2);
        let events = 4usize;
        for sequence in 0..events.pow(4) {
            let mut state = State {
                cap: 2,
                ..State::default()
            };
            let mut now = Instant::now();
            let mut reference: Vec<usize> = Vec::new();
            let mut at: Vec<Instant> = Vec::new();
            let mut s = sequence;
            for _ in 0..4 {
                let event = s % events;
                s /= events;
                if event == 3 {
                    now += wait;
                    continue;
                }
                // what the memory holds when a message comes: nothing taken
                // longer ago than twice max_age and a second, and no more
                // than the cap
                while let Some(first) = at.first() {
                    if now.duration_since(*first) > wait - Duration::from_secs(1) {
                        at.remove(0);
                        reference.remove(0);
                    } else {
                        break;
                    }
                }
                while reference.len() > 2 {
                    reference.remove(0);
                    at.remove(0);
                }
                let got = state.admit(&limits, &anyone, &letters[event], now, NOW_MS);
                if reference.contains(&event) {
                    assert_eq!(got, Err(Dropped::Duplicate), "{sequence}");
                } else {
                    assert!(got.is_ok(), "{sequence}: {got:?}");
                    reference.push(event);
                    at.push(now);
                }
                assert!(state.order.len() <= 3 && state.seen.len() == state.order.len());
            }
        }
    }

    /// The simulator carries no broadcast, so the flood is run on the state:
    /// many origins, each within its rate, send more messages than the
    /// memory holds.  The memory stays within its size (and one more, the
    /// message just taken), every origin is held to its rate, and the
    /// oldest are the ones forgotten.
    #[test]
    fn a_flood_from_many_origins_fills_the_memory_and_no_more() {
        let limits = Limits {
            rate: 2,
            ..limits()
        };
        let mut state = State {
            cap: 40,
            ..State::default()
        };
        let now = Instant::now();
        let keys: Vec<Keypair> = (0..30).map(|_| Keypair::generate_ed25519()).collect();
        let mut first = None;
        for (i, key) in keys.iter().enumerate() {
            // each origin sends its two, and a third that its rate refuses
            for nonce in 0..3 {
                let e = envelope(key, nonce, "x");
                let got = state.admit(&limits, &anyone, &e, now, NOW_MS);
                if nonce < 2 {
                    assert!(got.is_ok(), "{i} {nonce}: {got:?}");
                    first.get_or_insert(e);
                } else {
                    assert_eq!(got, Err(Dropped::Limited(2)));
                }
                assert!(state.order.len() <= 41 && state.seen.len() == state.order.len());
            }
        }
        // sixty messages were taken: the oldest are gone (and taken again, if
        // they were sent again while still timely), the last are not
        let first = first.unwrap();
        assert_eq!(
            state.admit(&limits, &anyone, &first, now, NOW_MS).err(),
            Some(Dropped::Limited(2)),
            "forgotten: only its rate holds it"
        );
        let last = envelope(&keys[29], 1, "x");
        assert_eq!(
            state.admit(&limits, &anyone, &last, now, NOW_MS),
            Err(Dropped::Duplicate)
        );
    }

    #[test]
    fn a_message_exactly_as_old_as_it_may_be_is_still_remembered() {
        // Dated as far ahead as it may be, taken at 0.0 ms, and sent again
        // when the clock of the node reads 2 x max_age later (the fraction
        // of a millisecond that `unix_ms` drops is nearly one): by the
        // clock of the node it is exactly max_age old, so it is still
        // accepted, and must still be remembered.
        let key = Keypair::generate_ed25519();
        let mut state = State::default();
        let now = Instant::now();
        let ahead = Envelope::seal(&key, None, "t".into(), NOW_MS + 60_000, 1, "x".into());
        state
            .admit(&limits(), &anyone, &ahead, now, NOW_MS)
            .unwrap();
        let later = now + Duration::from_secs(120) + Duration::from_micros(900);
        assert_eq!(
            state.admit(&limits(), &anyone, &ahead, later, NOW_MS + 120_000),
            Err(Dropped::Duplicate)
        );
    }

    #[tokio::test]
    async fn a_hub_gives_its_own_messages_to_its_subscribers() {
        let key = Keypair::generate_ed25519();
        let hub = Hub::new(limits(), key.clone(), None);
        assert_eq!(
            hub.subscribe("").err(),
            Some(Dropped::InvalidTopic("".into()))
        );
        let mut rx = hub.subscribe("t").unwrap();
        let sent = hub.originate("t".into(), "hi".into()).unwrap();
        let got = rx.recv().await.unwrap();
        assert_eq!(
            (got.origin, got.payload.as_str()),
            (key.public().to_peer_id(), "hi")
        );
        // (its own message, come back from a peer, is not taken again)
        assert_eq!(hub.receive(&sent), Err(Dropped::Duplicate));
        assert_eq!(
            hub.originate("t".into(), "x".repeat(17)),
            Err(Dropped::TooLarge(16))
        );
    }

    #[test]
    fn a_new_origin_is_refused_while_every_one_followed_is_sending() {
        let mut state = State::default();
        let now = Instant::now();
        for _ in 0..MAX_ORIGINS {
            state
                .spend(Keypair::generate_ed25519().public().to_peer_id(), 2, now)
                .unwrap();
        }
        let late = Keypair::generate_ed25519().public().to_peer_id();
        assert_eq!(
            state.spend(late, 2, now),
            Err(Dropped::Crowded(MAX_ORIGINS))
        );
        assert_eq!(state.buckets.len(), MAX_ORIGINS);
        // (once they are idle, they are forgotten for it)
        state.spend(late, 2, now + Duration::from_secs(1)).unwrap();
        assert_eq!(state.buckets.len(), 1);
    }

    #[tokio::test]
    async fn a_busy_topic_does_not_make_the_subscribers_of_another_fall_behind() {
        let key = Keypair::generate_ed25519();
        let limits = Limits {
            rate: 100,
            ..limits()
        };
        let hub = Hub::new(limits, key, None);
        let mut rx = hub.subscribe("t").unwrap();
        let _busy = hub.subscribe("busy").unwrap();
        for _ in 0..20 {
            hub.originate("busy".into(), "x".into()).unwrap();
        }
        hub.originate("t".into(), "hi".into()).unwrap();
        assert_eq!(rx.recv().await.unwrap().payload, "hi");
    }

    #[test]
    fn with_an_authority_only_a_member_sends() {
        use crate::authority::tests::Swarm;
        use crate::authority::Role;
        let swarm = Swarm::new();
        let a = swarm.node("a", None, Role::Both);
        let b = swarm.node("b", None, Role::Pull);
        let hub_a = Hub::new(limits(), a.key.clone(), Some(a.authority()));
        let hub_b = Hub::new(limits(), b.key.clone(), Some(b.authority()));
        let sent = hub_a.originate("t".into(), "hi".into()).unwrap();
        hub_b.receive(&sent).unwrap();

        // a key with no certificate, or with the certificate of another
        let stranger = Keypair::generate_ed25519();
        let bare = Envelope::seal(&stranger, None, "t".into(), unix_ms(), 1, "x".into());
        assert!(matches!(hub_b.receive(&bare), Err(Dropped::NotMember(_))));
        let borrowed = Envelope::seal(
            &stranger,
            Some(a.der().as_ref()),
            "t".into(),
            unix_ms(),
            2,
            "x".into(),
        );
        assert!(matches!(
            hub_b.receive(&borrowed),
            Err(Dropped::NotMember(e)) if e.contains("the certificate is that of")
        ));
        // a certificate of another authority
        let other_swarm = Swarm::new();
        let elsewhere = other_swarm.node("c", None, Role::Both);
        let foreign = Envelope::seal(
            &elsewhere.key,
            Some(elsewhere.der().as_ref()),
            "t".into(),
            unix_ms(),
            3,
            "x".into(),
        );
        assert!(matches!(
            hub_b.receive(&foreign),
            Err(Dropped::NotMember(_))
        ));
    }

    #[test]
    fn with_no_authority_a_certificate_is_refused() {
        let key = Keypair::generate_ed25519();
        let hub = Hub::new(limits(), Keypair::generate_ed25519(), None);
        let carried = Envelope::seal(&key, Some(&[0; 64]), "t".into(), unix_ms(), 1, "x".into());
        assert!(matches!(hub.receive(&carried), Err(Dropped::Invalid(_))));
    }

    #[test]
    fn a_node_sends_whatever_its_allow_list_of_peers() {
        use crate::authority::tests::Swarm;
        use crate::authority::Role;
        let swarm = Swarm::new();
        let mut a = swarm.node("a", None, Role::Both);
        let b = swarm.node("b", None, Role::Both);
        a.config.allow_peers = vec![b.key.public().to_peer_id()];
        let hub = Hub::new(limits(), a.key.clone(), Some(a.authority()));
        hub.originate("t".into(), "hi".into()).unwrap();
    }

    #[test]
    fn a_key_or_a_signature_too_long_is_refused_before_it_is_read() {
        let key = Keypair::generate_ed25519();
        let mut state = State::default();
        let now = Instant::now();
        let good = envelope(&key, 1, "x");
        for e in [
            Envelope {
                signature: "A".repeat(1 << 20),
                ..good.clone()
            },
            Envelope {
                origin: "A".repeat(1 << 20),
                ..good.clone()
            },
        ] {
            assert_eq!(
                state.admit(&limits(), &anyone, &e, now, NOW_MS),
                Err(Dropped::Invalid("a key or a signature too long"))
            );
        }
        state.admit(&limits(), &anyone, &good, now, NOW_MS).unwrap();
    }

    #[test]
    fn a_message_of_this_nodes_key_from_a_peer_is_judged() {
        use crate::authority::tests::Swarm;
        use crate::authority::Role;
        let swarm = Swarm::new();
        let a = swarm.node("a", None, Role::Both);
        let hub = Hub::new(limits(), a.key.clone(), Some(a.authority()));
        let bare = Envelope::seal(&a.key, None, "t".into(), unix_ms(), 1, "x".into());
        assert!(matches!(hub.receive(&bare), Err(Dropped::NotMember(_))));
    }

    #[test]
    fn a_topic_too_long_is_refused_before_it_is_kept() {
        let key = Keypair::generate_ed25519();
        let mut state = State::default();
        let long = Envelope::seal(&key, None, "t".repeat(1 << 20), NOW_MS, 1, "x".into());
        assert_eq!(
            state.admit(&limits(), &anyone, &long, Instant::now(), NOW_MS),
            Err(Dropped::Invalid("a topic too long"))
        );
    }

    #[test]
    fn a_revoked_node_does_not_send() {
        use crate::authority::tests::Swarm;
        use crate::authority::Role;
        let swarm = Swarm::new();
        let a = swarm.node("a", None, Role::Both);
        let authority = a.authority();
        let hub = Hub::new(limits(), a.key.clone(), Some(authority.clone()));
        hub.originate("t".into(), "before".into()).unwrap();
        let list = crate::ca::revoke(&swarm.ca(), &[a.key.public().to_peer_id()]).unwrap();
        assert!(authority.adopt(list.text()));
        assert!(matches!(
            hub.originate("t".into(), "after".into()),
            Err(Dropped::NotMember(_))
        ));
    }

    #[test]
    fn a_topic_is_a_name() {
        for topic in ["t", "velarx-swarm", "a.b_c-9", &"x".repeat(MAX_TOPIC)] {
            assert!(is_topic(topic), "{topic}");
        }
        for topic in ["", "a b", "a/b", "é", &"x".repeat(MAX_TOPIC + 1)] {
            assert!(!is_topic(topic), "{topic}");
        }
    }

    #[tokio::test]
    async fn a_topic_is_followed_while_it_has_subscribers() {
        let hub = Hub::new(limits(), Keypair::generate_ed25519(), None);
        // (a topic nobody here subscribes to is still taken, to pass on)
        hub.originate("nobody".into(), "x".into()).unwrap();
        let rx = hub.subscribe("t").unwrap();
        assert_eq!(hub.delivered.lock().unwrap().len(), 1);
        drop(rx);
        hub.originate("t".into(), "x".into()).unwrap();
        assert!(hub.delivered.lock().unwrap().is_empty());
        let _held: Vec<_> = (0..MAX_TOPICS)
            .map(|n| hub.subscribe(&format!("t{n}")).unwrap())
            .collect();
        assert_eq!(
            hub.subscribe("one-more").err(),
            Some(Dropped::TooManyTopics(MAX_TOPICS))
        );
        // (one more subscriber of a topic followed is no new topic)
        hub.subscribe("t0").unwrap();
    }
}
