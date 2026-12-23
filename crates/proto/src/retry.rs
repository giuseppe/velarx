// SPDX-License-Identifier: Apache-2.0
//! How a transfer that fails on the way is tried again (`--retry`,
//! `--retry-delay`): the policy a pull, a push, an artifact transfer or a
//! build carries to the engine, which is the one that tries again.

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// The tries after the first and the time between them.  What is not said is
/// what the engine is set to (`[engine] retry` and `retry_delay`).
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retry {
    /// The tries after the first; none: 3, as podman's.
    pub count: Option<u32>,
    /// The time between the tries in milliseconds; none: 1 s (podman's).
    pub delay_ms: Option<u64>,
}

/// Not tried again: what the callers of the engine send that try themselves
/// or not at all.
impl Default for Retry {
    fn default() -> Self {
        Self {
            count: Some(0),
            delay_ms: None,
        }
    }
}

impl Retry {
    /// Nothing is said.
    pub const UNSET: Self = Self {
        count: None,
        delay_ms: None,
    };

    /// This, with what it does not say from `other`.
    pub fn or(self, other: Self) -> Self {
        Self {
            count: self.count.or(other.count),
            delay_ms: self.delay_ms.or(other.delay_ms),
        }
    }

    /// The tries after the first.
    pub fn tries(&self) -> u32 {
        self.count.unwrap_or(3)
    }

    /// The time to wait before a try.
    pub fn wait(&self) -> Duration {
        match self.delay_ms {
            Some(ms) => Duration::from_millis(ms),
            None => Duration::from_secs(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_not_said_is_taken_from_the_other() {
        let of = |count, delay_ms| Retry { count, delay_ms };
        let conf = of(Some(5), Some(10));
        assert_eq!(Retry::UNSET.or(conf), conf);
        assert_eq!(Retry::UNSET.or(Retry::UNSET).tries(), 3);
        assert_eq!(of(Some(0), None).or(conf), of(Some(0), Some(10)));
        assert_eq!(of(None, Some(0)).or(conf), of(Some(5), Some(0)));
        assert_eq!(Retry::default().or(conf).tries(), 0);
        // (what a client leaves out is not said)
        for sent in ["{}", r#"{"count": null}"#, r#"{"delay_ms": null}"#] {
            assert_eq!(serde_json::from_str::<Retry>(sent).unwrap(), Retry::UNSET);
        }
        let once = serde_json::to_string(&Retry::default()).unwrap();
        assert_eq!(
            serde_json::from_str::<Retry>(&once).unwrap(),
            Retry::default()
        );
    }

    #[test]
    fn the_wait_is_the_delay_or_a_second() {
        let fixed = Retry {
            count: Some(3),
            delay_ms: Some(250),
        };
        assert_eq!(fixed.wait(), Duration::from_millis(250));
        assert_eq!(Retry::default().wait(), Duration::from_secs(1));
    }
}
