// SPDX-License-Identifier: Apache-2.0
//! A request a registry answers with 429 (too many requests) is sent again
//! after the time it asks for in `Retry-After`, as containers/image does:
//! at most [`SENDS`] sends in all, never a wait of more than [`LONGEST`].

use chrono::{DateTime, Utc};
use reqwest::header::RETRY_AFTER;
use reqwest::{RequestBuilder, Response, StatusCode};
use std::time::Duration;
use tracing::debug;

/// The most sends of one request, the first included.
const SENDS: u32 = 5;
/// The longest wait at once, whatever the registry asks.
const LONGEST: Duration = Duration::from_secs(60);

/// The wait that `Retry-After` (a number of seconds, or an HTTP date) asks
/// for, else `fallback`; never more than [`LONGEST`].  A date that has
/// passed and a value that is not understood ask for nothing.
pub(crate) fn delay(after: Option<&str>, fallback: Duration, now: DateTime<Utc>) -> Duration {
    let asked = after.map(str::trim).and_then(|v| {
        if let Ok(seconds) = v.parse::<u64>() {
            return Some(Duration::from_secs(seconds));
        }
        let date = DateTime::parse_from_rfc2822(v).ok()?;
        (date.with_timezone(&Utc) - now).to_std().ok()
    });
    asked.unwrap_or(fallback).min(LONGEST)
}

/// The response to the request `make` builds, which is built again for
/// each send.  When `wait`, an answer of 429 is waited for and the request
/// is sent again, up to [`SENDS`] sends; the last answer is returned
/// whatever it is.  A request that must not wait (a mirror that has
/// another endpoint behind it) gets the 429 at once.
pub(crate) async fn send(
    wait: bool,
    make: impl Fn() -> RequestBuilder,
) -> reqwest::Result<Response> {
    let mut sends = 1;
    loop {
        let resp = make().send().await?;
        if !wait || resp.status() != StatusCode::TOO_MANY_REQUESTS || sends >= SENDS {
            return Ok(resp);
        }
        let after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok());
        let pause = delay(after, Duration::from_secs(1 << sends), Utc::now());
        let pause = velarx_base::random::jittered(pause).min(LONGEST);
        debug!(
            "{} answered 429: waiting {pause:?} before send {} of {SENDS}",
            resp.url().host_str().unwrap_or(""),
            sends + 1
        );
        drop(resp);
        tokio::time::sleep(pause).await;
        sends += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `Retry-After` says, and what is done with what it does not.
    #[test]
    fn the_wait_is_what_the_registry_asks_within_a_minute() {
        let now = DateTime::parse_from_rfc2822("Wed, 21 Oct 2015 07:28:00 GMT")
            .unwrap()
            .with_timezone(&Utc);
        let fallback = Duration::from_secs(4);
        let secs = Duration::from_secs;
        let table = [
            (Some("7"), secs(7)),
            (Some(" 7 "), secs(7)),
            (Some("0"), secs(0)),
            (Some("3600"), secs(60)),
            (Some("Wed, 21 Oct 2015 07:28:10 GMT"), secs(10)),
            (Some("Wed, 21 Oct 2015 09:28:00 GMT"), secs(60)),
            (Some("Wed, 21 Oct 2015 07:00:00 GMT"), fallback),
            (Some("soon"), fallback),
            (Some("-3"), fallback),
            (Some(""), fallback),
            (None, fallback),
        ];
        for (header, want) in table {
            assert_eq!(delay(header, fallback, now), want, "{header:?}");
        }
        assert_eq!(
            delay(None, Duration::from_secs(600), now),
            LONGEST,
            "the wait of the fallback is bounded too"
        );
    }
}
