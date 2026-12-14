// SPDX-License-Identifier: Apache-2.0
//! What the shaping of the engine shares of podman's requests: filters,
//! Go's booleans, JSON bodies.

use super::error::{ApiError, ApiResult};
use velarx_proto::godecode;

/// Largest JSON request body.
pub const MAX_JSON_BODY: usize = 16 * 1024 * 1024;

/// The JSON of a body, `None` when it is empty.
pub fn json_value_of(b: &[u8]) -> ApiResult<Option<serde_json::Value>> {
    if b.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    Ok(Some(godecode::first_value(b)?))
}

pub use velarx_proto::godecode::{label_matches, parse_bool};

/// podman's FilterID: a prefix of the id when WANT is hexadecimal, else a
/// regular expression found anywhere in the id.
pub fn id_matches(id: &str, want: &str) -> bool {
    if want.bytes().all(|b| b.is_ascii_hexdigit()) {
        return id.starts_with(&want.to_ascii_lowercase());
    }
    regex_lite::Regex::new(want).is_ok_and(|r| r.is_match(id))
}

pub use velarx_proto::godecode::{Filters, FiltersError};

impl From<FiltersError> for ApiError {
    fn from(FiltersError(cause): FiltersError) -> Self {
        ApiError::internal(format!("failed to parse filters: {cause}")).with_cause(cause)
    }
}

/// The `--filter KEY=VALUE` options of a command, by key; one without
/// a `=` is refused (podman's words), it would select nothing or all.
#[cfg(test)]
pub fn filters_of_args(args: &[String]) -> ApiResult<Filters> {
    let mut grouped: Vec<(String, Vec<String>)> = Vec::new();
    for f in args {
        if let Some(message) = crate::client::filter_without_value(std::slice::from_ref(f)) {
            return Err(ApiError::internal(message));
        }
        let (k, v) = f.split_once('=').unwrap_or((f, ""));
        match grouped.iter_mut().find(|(key, _)| key == k) {
            Some((_, values)) => values.push(v.to_string()),
            None => grouped.push((k.to_string(), vec![v.to_string()])),
        }
    }
    Ok(Filters(grouped))
}

/// The `until` of a prune: one time, which parses (podman's words); a
/// prune that ignored it would remove everything.
pub fn check_prune_until(filters: &Filters) -> ApiResult<()> {
    match filters.get("until") {
        [] => Ok(()),
        [u] if super::events::parse_since(u).is_some() => Ok(()),
        [u] => Err(ApiError::internal(format!(
            "failed to parse value as time or duration: {u:?}"
        ))),
        _ => Err(ApiError::internal(
            "specify exactly one timestamp for until",
        )),
    }
}

/// The filters an image prune takes (`label`, `label!`, `until`; Docker's
/// `dangling` is read by the handler), as `key=value`; any other is
/// an error, whether or not there is an image.
pub fn image_prune_filters(filters: &Filters) -> ApiResult<Vec<String>> {
    if let Some(k) = filters
        .keys()
        .find(|k| !matches!(*k, "label" | "label!" | "until" | "dangling"))
    {
        return Err(ApiError::bad_request(format!("invalid filter {k:?}")));
    }
    Ok(filters
        .0
        .iter()
        .filter(|(k, _)| matches!(k.as_str(), "label" | "label!" | "until"))
        .flat_map(|(k, vs)| vs.iter().map(move |v| format!("{k}={v}")))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_image_prune_takes_its_filters_only() {
        let f = |j: &str| Filters::parse(j).unwrap();
        assert_eq!(
            image_prune_filters(&f(
                r#"{"label":["a=b"],"until":["1h"],"dangling":["false"]}"#
            ))
            .unwrap(),
            ["label=a=b", "until=1h"]
        );
        assert!(image_prune_filters(&f(r#"{"bogus":["1"]}"#)).is_err());
    }

    /// A prune's filters that would select all or nothing are refused.
    #[test]
    fn the_filters_of_a_prune_are_checked() {
        let args =
            |a: &[&str]| filters_of_args(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let e = args(&["label"]).unwrap_err();
        assert!(
            e.to_string()
                .contains("filter input must be in the form of filter=value: label is invalid"),
            "{e}"
        );
        assert!(check_prune_until(&args(&["label=", "until=1h"]).unwrap()).is_ok());
        let e = check_prune_until(&args(&["until=garbage"]).unwrap()).unwrap_err();
        assert!(
            e.to_string()
                .contains(r#"failed to parse value as time or duration: "garbage""#),
            "{e}"
        );
        let e = check_prune_until(&args(&["until=1h", "until=2h"]).unwrap()).unwrap_err();
        assert!(
            e.to_string()
                .contains("specify exactly one timestamp for until"),
            "{e}"
        );
    }
}
