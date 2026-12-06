// SPDX-License-Identifier: Apache-2.0
//! The policy of a lazy pull (`--lazy[=POLICY]`): whether the image is
//! fetched whole, as it is read and then completed in the background, or
//! only as it is read.
//!
//! The text is `NAME[:KEY=VALUE[,KEY=VALUE...]]`.  The name picks the
//! policy; the options after the first `:` belong to that policy alone, so
//! a new policy, or a new option of one, is a new name or a new key and
//! never a new flag.  [`LazyPolicy`]'s `FromStr` is the one place that
//! parses it.

pub use core::Reason;
use serde::{Deserialize, Serialize};
use velarx_lazy_policy_core as core;

/// How much of the image a pull fetches, and when.
#[cfg_attr(feature = "proxy", derive(zlink::introspect::CustomType))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "proxy", zlink(rename_all = "snake_case"))]
pub enum LazyPolicy {
    /// The image is fetched whole, as a pull without the flag does (the
    /// default)
    #[default]
    Full,
    /// Metadata first (the table of contents and the manifest), the files
    /// when they are read, and the rest completed in the background as
    /// `[pull]` says
    Progressive,
    /// Metadata first, the files when a container reads them and never
    /// otherwise: nothing completes the image in the background, until a
    /// command asks for the whole image
    OnDemand,
}

/// The names of the policies, as the errors list them.
const NAMES: &str = "full, progressive and on-demand";

impl LazyPolicy {
    /// What `--lazy` alone means.
    pub const BARE: LazyPolicy = LazyPolicy::Progressive;

    /// The policy as the decisions of `velarx-lazy-policy-core` know it.
    pub fn core(self) -> core::Policy {
        match self {
            Self::Full => core::Policy::Full,
            Self::Progressive => core::Policy::Progressive,
            Self::OnDemand => core::Policy::OnDemand,
        }
    }

    /// The policy of the decisions of `velarx-lazy-policy-core`.
    pub fn of(policy: core::Policy) -> Self {
        match policy {
            core::Policy::Full => Self::Full,
            core::Policy::Progressive => Self::Progressive,
            core::Policy::OnDemand => Self::OnDemand,
        }
    }

    /// Whether the image is pulled as metadata, the files coming later.
    pub fn is_lazy(self) -> bool {
        core::is_lazy(self.core())
    }

    /// Whether the engine may fetch a file for `reason`: an on-demand pull
    /// fetches the file a container missed alone, a progressive one the
    /// files no container has read too (the rest of the image in the
    /// background, the start set, the program of a container, the files that
    /// follow a missed one).
    pub fn may_fetch(self, reason: Reason) -> bool {
        core::may_fetch(self.core(), reason)
    }

    /// The policy of a pull that is lazy or is not (what the podman API
    /// says in a boolean): the lazy pull it knows is today's, progressive.
    pub fn of_flag(lazy: bool) -> Self {
        if lazy {
            Self::Progressive
        } else {
            Self::Full
        }
    }

    /// The name of the policy, as the text writes it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Progressive => "progressive",
            Self::OnDemand => "on-demand",
        }
    }
}

/// A policy, or the bool of the builds before the policies (`false`: full,
/// `true`: progressive): for the requests that were saved (the create
/// request of a bundle or of a checkpoint archive).
pub fn policy_or_flag<'de, D: serde::Deserializer<'de>>(d: D) -> Result<LazyPolicy, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Saved {
        Flag(bool),
        Policy(LazyPolicy),
    }
    Ok(match Saved::deserialize(d)? {
        Saved::Flag(lazy) => LazyPolicy::of_flag(lazy),
        Saved::Policy(policy) => policy,
    })
}

impl std::fmt::Display for LazyPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// The `KEY=VALUE` items of a policy, each taken by the policy that knows
/// it; what is left when the policy is done is unknown to it.
struct Options(Vec<(String, String)>);

impl Options {
    fn of(text: &str) -> Result<Self, String> {
        let mut items: Vec<(String, String)> = Vec::new();
        for item in text.split(',') {
            let (key, value) = item
                .split_once('=')
                .filter(|(key, _)| !key.is_empty())
                .ok_or_else(|| format!("lazy option \"{item}\" is not KEY=VALUE"))?;
            if items.iter().any(|(k, _)| k == key) {
                return Err(format!("lazy option \"{key}\" is given twice"));
            }
            items.push((key.to_string(), value.to_string()));
        }
        Ok(Self(items))
    }

    /// Nothing is left: the policy `name` takes no other option.
    fn done(self, name: &str, keys: &str) -> Result<(), String> {
        match self.0.first() {
            None => Ok(()),
            Some((key, _)) => Err(format!(
                "lazy policy {name} has no option \"{key}\" (its options: {keys})"
            )),
        }
    }
}

impl std::str::FromStr for LazyPolicy {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let (name, options) = match text.split_once(':') {
            Some((name, options)) => (name, Options::of(options)?),
            None => (text, Options(Vec::new())),
        };
        let policy = match name {
            "full" => Self::Full,
            "progressive" => Self::Progressive,
            "on-demand" => Self::OnDemand,
            _ => {
                return Err(format!(
                    "unknown lazy policy \"{name}\": the policies are {NAMES}"
                ))
            }
        };
        options.done(policy.name(), "none")?;
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_are_the_policies() {
        assert_eq!("on-demand".parse(), Ok(LazyPolicy::OnDemand));
        assert_eq!("progressive".parse(), Ok(LazyPolicy::Progressive));
        assert_eq!("full".parse(), Ok(LazyPolicy::Full));
        for policy in [
            LazyPolicy::Full,
            LazyPolicy::Progressive,
            LazyPolicy::OnDemand,
        ] {
            assert_eq!(policy.to_string().parse(), Ok(policy));
        }
    }

    #[test]
    fn bare_is_progressive_and_absent_is_full() {
        assert_eq!(LazyPolicy::BARE, LazyPolicy::Progressive);
        assert_eq!(LazyPolicy::default(), LazyPolicy::Full);
        assert!(!LazyPolicy::of_flag(false).is_lazy());
        let completes = |p: LazyPolicy| p.may_fetch(Reason::Completion);
        assert!(completes(LazyPolicy::of_flag(true)));
        assert!(LazyPolicy::OnDemand.is_lazy() && !completes(LazyPolicy::OnDemand));
        assert!(!LazyPolicy::Full.is_lazy() && !completes(LazyPolicy::Full));
    }

    #[test]
    fn an_unknown_policy_names_the_valid_ones() {
        for text in ["bogus", "", "On-Demand", "bogus:a=1"] {
            let e = text.parse::<LazyPolicy>().unwrap_err();
            assert!(e.contains("unknown lazy policy"), "{text}: {e}");
            assert!(e.contains("full, progressive and on-demand"), "{text}: {e}");
        }
    }

    #[test]
    fn an_unknown_option_names_the_policy() {
        let e = "on-demand:window=4".parse::<LazyPolicy>().unwrap_err();
        assert!(e.contains("on-demand has no option \"window\""), "{e}");
        let e = "full:x=1,y=2".parse::<LazyPolicy>().unwrap_err();
        assert!(e.contains("full has no option \"x\""), "{e}");
    }

    #[test]
    fn a_malformed_or_repeated_option_is_refused() {
        for text in ["full:", "full:x", "full:=1", "full:x=1,"] {
            let e = text.parse::<LazyPolicy>().unwrap_err();
            assert!(e.contains("is not KEY=VALUE"), "{text}: {e}");
        }
        // (the grammar is checked before the policy looks at the keys)
        let e = "on-demand:x=1,x=2".parse::<LazyPolicy>().unwrap_err();
        assert!(e.contains("\"x\" is given twice"), "{e}");
    }

    #[test]
    fn a_saved_bool_is_read_as_the_policy_it_meant() {
        #[derive(Deserialize)]
        struct Saved {
            #[serde(default, deserialize_with = "policy_or_flag")]
            lazy: LazyPolicy,
        }
        let read = |json: &str| serde_json::from_str::<Saved>(json).unwrap().lazy;
        assert_eq!(read(r#"{"lazy":false}"#), LazyPolicy::Full);
        assert_eq!(read(r#"{"lazy":true}"#), LazyPolicy::Progressive);
        assert_eq!(read(r#"{"lazy":"on_demand"}"#), LazyPolicy::OnDemand);
        assert_eq!(read("{}"), LazyPolicy::Full);
    }

    #[test]
    fn the_wire_form_is_the_snake_case_name() {
        let text = serde_json::to_string(&LazyPolicy::OnDemand).unwrap();
        assert_eq!(text, "\"on_demand\"");
        assert_eq!(
            serde_json::from_str::<LazyPolicy>("\"full\"").unwrap(),
            LazyPolicy::Full
        );
    }
}
