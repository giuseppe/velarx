// SPDX-License-Identifier: Apache-2.0
//! The rules of the arithmetic on every small input (and the extremes).

use super::*;

const RATES: [u32; 5] = [0, 1, 2, 20, u32::MAX];
const GAPS: [u64; 7] = [0, 1, 1_000, 49_999_999, 50_000_000, MESSAGE, u64::MAX];

/// The bucket as the shell keeps it: the level and when it was written.
struct Origin {
    bucket: Bucket,
    at: u64,
}

impl Origin {
    fn new(rate: u32, now: u64) -> Self {
        Origin {
            bucket: Bucket::new(rate),
            at: now,
        }
    }

    /// One message at `now` (nanoseconds, not before the last).
    fn send(&mut self, rate: u32, now: u64) -> bool {
        match spend(self.bucket, rate, now - self.at) {
            Some(b) => {
                self.bucket = b;
                self.at = now;
                true
            }
            None => false,
        }
    }
}

#[test]
fn a_message_passes_exactly_when_the_bucket_holds_one_by_then() {
    for rate in RATES {
        let cap = u128::from(rate) * u128::from(MESSAGE);
        for level in [
            0,
            1,
            MESSAGE - 1,
            MESSAGE,
            MESSAGE + 1,
            cap as u64 / 2,
            cap as u64,
        ] {
            let level = level.min(cap as u64);
            for gap in GAPS {
                let b = Bucket { level };
                let refill = u128::from(gap.min(MESSAGE)) * u128::from(rate);
                let held = (u128::from(level) + refill).min(cap);
                let got = spend(b, rate, gap);
                if held >= u128::from(MESSAGE) {
                    assert_eq!(
                        got,
                        Some(Bucket {
                            level: (held - u128::from(MESSAGE)) as u64
                        })
                    );
                } else {
                    assert_eq!(got, None, "rate {rate} level {level} gap {gap}");
                }
            }
        }
    }
}

#[test]
fn after_a_second_idle_the_rate_passes_at_once_and_no_more() {
    for rate in [0u32, 1, 2, 20, 1000] {
        for idle in [MESSAGE, 2 * MESSAGE, u64::MAX] {
            let mut o = Origin::new(rate, 0);
            // empty it first
            while o.send(rate, 0) {}
            let t = idle;
            let mut passed = 0;
            while o.send(rate, t) {
                passed += 1;
            }
            assert_eq!(passed, rate, "rate {rate} idle {idle}");
        }
    }
}

#[test]
fn an_origin_never_sends_more_than_the_rate_allows() {
    // every pattern of up to seven messages at the times of `moments`:
    // within the span T of the first to the last, at most rate + rate * T
    // messages (T in seconds, rounded down) pass.
    let moments: [u64; 6] = [
        0,
        100_000_000,
        500_000_000,
        MESSAGE,
        1_500_000_000,
        3 * MESSAGE,
    ];
    for rate in [1u32, 2, 3, 20] {
        for pattern in 0..6usize.pow(7) {
            let mut times = Vec::new();
            let mut p = pattern;
            for _ in 0..7 {
                times.push(moments[p % 6]);
                p /= 6;
            }
            times.sort_unstable();
            let mut o = Origin::new(rate, times[0]);
            let passed: Vec<u64> = times.iter().copied().filter(|&t| o.send(rate, t)).collect();
            if let (Some(first), Some(last)) = (passed.first(), passed.last()) {
                let span = last - first;
                let most =
                    u128::from(rate) + u128::from(rate) * u128::from(span) / u128::from(MESSAGE);
                assert!(passed.len() as u128 <= most, "rate {rate} {times:?}");
            }
        }
    }
}

#[test]
fn a_refused_message_changes_no_later_answer() {
    // The shell keeps the bucket and its time when a message is refused.  The
    // other way, to write what the bucket holds by then and the time, gives
    // the same answers for every pattern of times.
    let moments: [u64; 5] = [0, 100_000_000, 500_000_000, MESSAGE, 3 * MESSAGE];
    for rate in [1u32, 2, 20] {
        for pattern in 0..5usize.pow(7) {
            let mut times = Vec::new();
            let mut p = pattern;
            for _ in 0..7 {
                times.push(moments[p % 5]);
                p /= 5;
            }
            times.sort_unstable();
            let mut kept = Origin::new(rate, times[0]);
            let mut written = Origin::new(rate, times[0]);
            for &t in &times {
                let a = kept.send(rate, t);
                let b = match spend(written.bucket, rate, t - written.at) {
                    Some(b) => {
                        written.bucket = b;
                        true
                    }
                    None => {
                        written.bucket.level = written.bucket.later(rate, t - written.at);
                        false
                    }
                };
                written.at = t;
                assert_eq!(a, b, "rate {rate} {times:?}");
            }
        }
    }
}

#[test]
fn forgetting_a_full_bucket_is_the_same_as_starting_a_new_one() {
    for rate in RATES {
        let cap = u64::from(rate) * MESSAGE;
        for level in [0, 1, MESSAGE, cap / 2, cap] {
            for gap in GAPS {
                let b = Bucket { level };
                if !full(b, rate, gap) {
                    continue;
                }
                // forgotten when it is full at `gap`, and met again `more`
                // later: a bucket started then answers as the one kept
                for more in GAPS {
                    assert_eq!(
                        spend(b, rate, gap.saturating_add(more)),
                        spend(Bucket::new(rate), rate, more),
                        "rate {rate} level {level} gap {gap} more {more}"
                    );
                }
            }
        }
    }
    // and a bucket that is not full is not dropped
    assert!(!full(Bucket { level: 0 }, 1, MESSAGE - 1));
    assert!(full(Bucket { level: 0 }, 1, MESSAGE));
}

#[test]
fn a_message_timely_twice_is_remembered_between() {
    // `kept` holds for a message whose sent time is timely when it is taken
    // and when it is replayed, the clock that does not step having moved by
    // at most the wall clock and a millisecond (the fraction it drops).
    for age in [0u64, 1, 2, 60_000, 300_000] {
        for sent in [0u64, age, 10_000_000] {
            for taken in sent.saturating_sub(age)..=(sent + age).min(sent.saturating_sub(age) + 5) {
                for back in [0, 1, age, age * 2] {
                    let later = (sent + age).saturating_sub(back).max(taken);
                    for replay in [later, sent + age] {
                        if replay < taken || !timely(sent, taken, age) || !timely(sent, replay, age)
                        {
                            continue;
                        }
                        let wall = replay - taken;
                        for elapsed in [wall, wall + 1] {
                            assert!(kept(elapsed, age, 5, 5), "{sent} {taken} {replay} {age}");
                        }
                    }
                }
            }
        }
    }
    // the case that was lost: a message dated 300 s ahead, taken at 0.0 ms
    // and replayed at 600 s and 0.9 ms of the clock that does not step
    let age = 300_000;
    assert!(timely(300_000, 0, age));
    assert!(timely(300_000, 600_000, age));
    assert!(kept(600_000, age, 1, 10));
}

#[test]
fn what_is_too_old_or_too_many_is_forgotten() {
    assert!(timely(100, 100, 0));
    assert!(!timely(101, 100, 0));
    assert!(!timely(99, 100, 0));
    assert!(timely(u64::MAX, u64::MAX, 0));
    assert!(timely(0, 0, u64::MAX));
    assert!(timely(u64::MAX, 0, u64::MAX));
    assert!(kept(0, 300_000, 3, 3));
    assert!(!kept(0, 300_000, 4, 3));
    assert!(kept(601_000, 300_000, 1, 3));
    assert!(!kept(601_001, 300_000, 1, 3));
}
