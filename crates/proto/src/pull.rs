// SPDX-License-Identifier: Apache-2.0
//! The policy of `--pull` and of `[engine] pull_policy`.

/// When `container run` and `container create` pull the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullPolicy {
    Always,
    Missing,
    Never,
    /// Pull when the registry has another version
    Newer,
}

/// The policy a word is.
pub fn parse_pull_policy(s: &str) -> Result<PullPolicy, String> {
    // (podman's words, in any case; `true` and `false` are Docker's)
    match s.to_lowercase().as_str() {
        "always" | "true" => Ok(PullPolicy::Always),
        "missing" | "ifmissing" | "ifnotpresent" | "" => Ok(PullPolicy::Missing),
        "never" | "false" => Ok(PullPolicy::Never),
        "newer" | "ifnewer" => Ok(PullPolicy::Newer),
        _ => Err(format!("unsupported pull policy \"{s}\"")),
    }
}
