// SPDX-License-Identifier: Apache-2.0
//! The arithmetic of the broadcasts a node takes (the shell, `broadcast.rs`
//! of the peer-to-peer provider, checks the signatures, keeps the messages it
//! took and reads the clocks):
//!
//! - [`timely`]: whether a message is of the time, by the clock of the sender
//!   and that of the node, in milliseconds;
//! - [`kept`]: whether a message taken is still remembered, by the time since
//!   it was taken and the number remembered;
//! - [`Bucket`], [`spend`] and [`full`]: the rate of an origin, a bucket of
//!   whole numbers: a message is [`MESSAGE`] units, a bucket holds `rate`
//!   messages, and fills at `rate` messages a second.  The unit is a
//!   billionth of a message, so that the nanoseconds of the clock are the
//!   units a second of `rate = 1` gives, and nothing is rounded.
//!
//! Why these are here: a message that is timely when taken and replayed
//! while it is still timely must still be remembered, or it is taken twice;
//! and an origin must not be able to send more than its rate says, by any
//! pattern of the times of its messages.

/// The units of one message in a bucket.
pub const MESSAGE: u64 = 1_000_000_000;

/// The time, in milliseconds, a message is remembered beyond twice its
/// maximum age: the clock of the node counts milliseconds (it drops the
/// fraction) and the memory counts finer, so a message that is exactly as old
/// as it may be must still be there.
pub const SLACK_MS: u64 = 1000;

/// Whether a message sent at `sent_ms` (by the clock of its sender) is of the
/// time at `now_ms` (the clock of the node): not older than `age_ms`, and not
/// ahead of the node by more than that.  Whole milliseconds since the epoch.
pub fn timely(sent_ms: u64, now_ms: u64, age_ms: u64) -> bool {
    sent_ms <= now_ms.saturating_add(age_ms) && now_ms <= sent_ms.saturating_add(age_ms)
}

/// Whether a message taken `elapsed_ms` ago (by the clock that does not step)
/// is still remembered, when `len` messages are remembered and at most `max`
/// are kept: it is for twice its maximum age (the time it can be sent ahead,
/// and the time it is old) and [`SLACK_MS`], and while the memory holds no
/// more than `max`.  The shell forgets the oldest while this is false.
pub fn kept(elapsed_ms: u64, age_ms: u64, len: usize, max: usize) -> bool {
    elapsed_ms <= age_ms.saturating_add(age_ms).saturating_add(SLACK_MS) && len <= max
}

/// What an origin may still send: whole units, [`MESSAGE`] to a message.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
#[derive(Clone, Copy)]
pub struct Bucket {
    pub level: u64,
}

/// What a bucket holds at most, with `rate` messages a second: `rate`
/// messages.
fn cap(rate: u32) -> u64 {
    u64::from(rate) * MESSAGE
}

impl Bucket {
    /// A bucket of an origin not seen before: full.
    pub fn new(rate: u32) -> Bucket {
        Bucket { level: cap(rate) }
    }

    /// What the bucket holds `elapsed_ns` nanoseconds later: it fills by
    /// `rate` units a nanosecond, up to the cap (a second fills it, so what
    /// is longer than a second counts as a second, and nothing overflows).
    fn later(self, rate: u32, elapsed_ns: u64) -> u64 {
        let refill = elapsed_ns.min(MESSAGE) * u64::from(rate);
        (self.level + refill).min(cap(rate))
    }
}

/// The bucket after a message sent `elapsed_ns` nanoseconds after the bucket
/// was last written, or none when it holds less than a message by then.  A
/// refused message changes nothing: the shell keeps the bucket and the time
/// it had.
pub fn spend(bucket: Bucket, rate: u32, elapsed_ns: u64) -> Option<Bucket> {
    let level = bucket.later(rate, elapsed_ns);
    if level < MESSAGE {
        return None;
    }
    Some(Bucket {
        level: level - MESSAGE,
    })
}

/// Whether the bucket is full `elapsed_ns` nanoseconds later, so that
/// forgetting it changes no answer: an origin not seen is given a full one.
pub fn full(bucket: Bucket, rate: u32, elapsed_ns: u64) -> bool {
    bucket.later(rate, elapsed_ns) == cap(rate)
}

#[cfg(test)]
mod tests;
