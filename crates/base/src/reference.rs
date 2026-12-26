// SPDX-License-Identifier: Apache-2.0
//! What the names of images have in common in every crate: the rule that
//! tells a registry in a name, which is the one of the grammar of the
//! references (`velarx-ref-core`), and the parts of that grammar that are
//! for the shell: the words of an error, and one spelling of an address.

/// Whether the first component of an image name (the part before the first
/// `/`) is a registry: it has a dot or a port, or is `localhost` (the rule
/// of containers/image).
pub fn is_registry_domain(first: &str) -> bool {
    velarx_ref_core::looks_like_host(first.as_bytes())
}

/// The parts of a name as written, `repository[:tag][@digest]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Split<'a> {
    /// The registry and the path, as written: no tag, no digest.
    pub repository: &'a str,
    /// What follows the `:` of the last component of the name.
    pub tag: Option<&'a str>,
    /// What follows the `@`.
    pub digest: Option<&'a str>,
}

/// `name` with the registry a new name gets: its own, else Docker Hub when
/// `docker_hub` (the Docker API, as the configuration asks), else
/// `localhost`.
pub fn qualify_name(docker_hub: bool, name: &str) -> String {
    let qualified = name
        .split_once('/')
        .is_some_and(|(first, _)| is_registry_domain(first));
    if qualified {
        docker_hub_name(name)
    } else if docker_hub {
        if name.contains('/') {
            format!("docker.io/{name}")
        } else {
            format!("docker.io/library/{name}")
        }
    } else {
        format!("localhost/{name}")
    }
}

/// A name of Docker Hub as podman normalises it: `docker.io/foo` is
/// `docker.io/library/foo` (and `index.docker.io` is `docker.io`).
fn docker_hub_name(name: &str) -> String {
    let rest = name
        .strip_prefix("docker.io/")
        .or_else(|| name.strip_prefix("index.docker.io/"));
    match rest {
        Some(r) if !r.contains('/') => format!("docker.io/library/{r}"),
        Some(r) => format!("docker.io/{r}"),
        None => name.to_string(),
    }
}

/// The parts of any string as the grammar of `velarx-ref-core` (rule 3)
/// places them: the digest is after the first `@`, the tag after the first
/// `:` of the last component before it, so the port of a registry
/// (`localhost:5000/alpine`) is never a tag.  Nothing is checked or
/// changed: a string that is not a reference (an upper case name, a name a
/// user is typing) is split the same way, which `velarx_ref_core::parse`,
/// that refuses it, cannot do; for every string it accepts, the parts are
/// the ones of its `Spans` (a test below).  The ref-core is verified and
/// this one is not: it only looks for two bytes.
pub fn split(s: &str) -> Split<'_> {
    let (name, digest) = match s.split_once('@') {
        Some((name, digest)) => (name, Some(digest)),
        None => (s, None),
    };
    let last = name.rfind('/').map_or(0, |i| i + 1);
    match name[last..].find(':') {
        Some(colon) => Split {
            repository: &name[..last + colon],
            tag: Some(&name[last + colon + 1..]),
            digest,
        },
        None => Split {
            repository: name,
            tag: None,
            digest,
        },
    }
}

/// `name` with the tag `tag`, whatever tag it had (`host:5000/a:1` is
/// `host:5000/a:2` for `2`); a name with a digest is as it is.
pub fn retag(name: &str, tag: &str) -> String {
    let parts = split(name);
    match parts.digest {
        Some(_) => name.to_string(),
        None => format!("{}:{tag}", parts.repository),
    }
}

/// An IPv6 host between brackets is written as the address prints, so that
/// an address has one spelling: `[::1]`, not `[0::1]` (which the grammar of
/// `velarx-ref-core` reads as a host as well).  Another host is as it is.
fn host_spelling_ok(host: &[u8]) -> bool {
    let Some(inner) = host.strip_prefix(b"[") else {
        return true;
    };
    let end = inner.iter().position(|b| *b == b']').unwrap_or(inner.len());
    let inner = &inner[..end];
    std::str::from_utf8(inner)
        .ok()
        .and_then(|text| text.parse::<std::net::Ipv6Addr>().ok())
        .is_some_and(|address| address.to_string().as_bytes() == inner)
}

/// Where the parts of the reference `s` are (`velarx_ref_core::parse`), or
/// what is wrong with it in words.
pub fn parse(s: &[u8]) -> Result<velarx_ref_core::Spans, String> {
    let spans = velarx_ref_core::parse(s).map_err(|e| describe(&e, s))?;
    if host_spelling_ok(&s[..spans.host_end]) {
        Ok(spans)
    } else {
        Err(format!("not a host: {}", SPELLING))
    }
}

/// Whether `s` is a host, as `velarx_ref_core::host_ok`, with one spelling
/// of an IPv6 address.
pub fn host_ok(s: &[u8]) -> bool {
    velarx_ref_core::host_ok(s) && host_spelling_ok(s)
}

/// Whether `s` is a host or a host and a path, as
/// `velarx_ref_core::prefix_ok`, with one spelling of an IPv6 address.
pub fn prefix_ok(s: &[u8]) -> bool {
    let host = s.iter().position(|b| *b == b'/').unwrap_or(s.len());
    velarx_ref_core::prefix_ok(s) && host_spelling_ok(&s[..host])
}

/// Why `s` is not a host, in words.
pub fn why_not_a_host(s: &[u8]) -> String {
    match velarx_ref_core::host_error(s) {
        Err(e) => describe(&e, s),
        Ok(()) => SPELLING.to_string(),
    }
}

/// Why `s` is not a host, or a host and a path (what a prefix or a location
/// of registries.conf is), in words.
pub fn why_not_a_prefix(s: &[u8]) -> String {
    match velarx_ref_core::prefix_error(s) {
        Err(e) => describe(&e, s),
        Ok(()) => SPELLING.to_string(),
    }
}

const SPELLING: &str = "an IPv6 address is written as it is printed";

/// What is wrong with `s`, in words, for the message of an error.
fn describe(e: &velarx_ref_core::Error, s: &[u8]) -> String {
    use velarx_ref_core::Error;
    let at = |i: usize| match s.get(i) {
        Some(b) => format!("byte {i} ({:?})", *b as char),
        None => format!("the end of it, after {i} bytes"),
    };
    let capital = |i: usize| s.get(i).is_some_and(|b| b.is_ascii_uppercase());
    match e {
        Error::Empty => "it is empty".to_string(),
        Error::TooLong => "it is too long".to_string(),
        Error::Id => "64 hex digits are an image id, not a name".to_string(),
        Error::Host(i) if capital(*i) => {
            format!("a host is written in lower case, at {}", at(*i))
        }
        Error::Host(i) => format!("not a host, at {}", at(*i)),
        Error::Path(i) if capital(*i) => {
            format!("a repository name is written in lower case, at {}", at(*i))
        }
        Error::Path(i) => format!("not a repository name, at {}", at(*i)),
        Error::Tag(i) => format!("not a tag, at {}", at(*i)),
        Error::Digest(i) => format!("not a digest, at {}", at(*i)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_hub_names_are_normalised() {
        assert_eq!(
            docker_hub_name("docker.io/foo:1"),
            "docker.io/library/foo:1"
        );
        assert_eq!(
            docker_hub_name("index.docker.io/foo"),
            "docker.io/library/foo"
        );
        assert_eq!(docker_hub_name("docker.io/a/foo:1"), "docker.io/a/foo:1");
        assert_eq!(docker_hub_name("quay.io/foo:1"), "quay.io/foo:1");
    }

    #[test]
    fn a_name_is_split_at_the_tag_and_the_digest() {
        let d = format!("sha256:{}", "ab".repeat(32));
        for (name, repository, tag, digest) in [
            ("alpine", "alpine", None, None),
            ("alpine:3", "alpine", Some("3"), None),
            ("host:5000/repo", "host:5000/repo", None, None),
            ("host:5000/repo:tag", "host:5000/repo", Some("tag"), None),
            (
                "localhost:5000/a/b:t",
                "localhost:5000/a/b",
                Some("t"),
                None,
            ),
            ("[::1]:5000/a", "[::1]:5000/a", None, None),
            ("repo@DIGEST", "repo", None, Some("DIGEST")),
            ("repo:tag@DIGEST", "repo", Some("tag"), Some("DIGEST")),
            ("Alpine:Latest", "Alpine", Some("Latest"), None),
            ("a/b:", "a/b", Some(""), None),
            ("", "", None, None),
            (":", "", Some(""), None),
            ("@", "", None, Some("")),
        ] {
            let got = split(name);
            assert_eq!(
                (got.repository, got.tag, got.digest),
                (repository, tag, digest),
                "{name}"
            );
        }
        let name = format!("host:5000/repo:tag@{d}");
        let got = split(&name);
        assert_eq!(
            (got.repository, got.tag, got.digest),
            ("host:5000/repo", Some("tag"), Some(d.as_str()))
        );
    }

    #[test]
    fn a_name_is_given_another_tag() {
        assert_eq!(retag("a", "2"), "a:2");
        assert_eq!(retag("a:1", "2"), "a:2");
        assert_eq!(retag("host:5000/a", "2"), "host:5000/a:2");
        assert_eq!(retag("host:5000/a:1", "2"), "host:5000/a:2");
        assert_eq!(retag("a@sha256:0", "2"), "a@sha256:0");
        assert_eq!(retag("a:1@sha256:0", "2"), "a:1@sha256:0");
    }

    /// Every string the grammar accepts is split where it says.
    #[test]
    fn a_reference_is_split_where_the_grammar_says() {
        let d = format!("sha256:{}", "ab".repeat(32));
        let mut names: Vec<String> = ["a", "a:1", "a/b", "a/b:1", "h.io/a", "h:5/a", "h:5/a:1"]
            .iter()
            .flat_map(|n| [n.to_string(), format!("{n}@{d}")])
            .collect();
        // every short string of an alphabet of the places the parts change
        let mut all = vec![String::new()];
        let mut from = 0;
        for _ in 0..6 {
            let to = all.len();
            for i in from..to {
                for c in ['a', '1', ':', '/', '.', '-'] {
                    all.push(format!("{}{c}", all[i]));
                }
            }
            from = to;
        }
        names.extend(all);
        let mut accepted = 0;
        for name in names {
            let Ok(spans) = velarx_ref_core::parse(name.as_bytes()) else {
                continue;
            };
            accepted += 1;
            let got = split(&name);
            let text = |r: Option<(usize, usize)>| r.map(|(a, b)| &name[a..b]);
            assert_eq!(got.repository, &name[..spans.name_end], "{name}");
            assert_eq!(got.tag, text(spans.tag), "{name}");
            assert_eq!(got.digest, text(spans.digest), "{name}");
        }
        assert!(accepted > 100);
    }

    #[test]
    fn a_first_component_is_a_registry_with_a_dot_a_port_or_localhost() {
        for yes in ["quay.io", "localhost", "localhost:5000", "host:5000", "a.b"] {
            assert!(is_registry_domain(yes), "{yes}");
        }
        for no in ["library", "alpine", "localhost2", "Localhost", "myorg", ""] {
            assert!(!is_registry_domain(no), "{no}");
        }
    }

    #[test]
    fn an_ipv6_host_has_one_spelling() {
        for yes in ["[::1]:5000/a", "[2001:db8::1]/a", "a.io/a"] {
            assert!(parse(yes.as_bytes()).is_ok(), "{yes}");
        }
        for no in [
            "[0::1]:5000/a",
            "[:]/a",
            "[0:0::1]/a",
            "[::01]/a",
            "[::1:]/a",
        ] {
            assert!(parse(no.as_bytes()).is_err(), "{no}");
        }
        assert!(host_ok(b"[::1]") && !host_ok(b"[0::1]"));
        assert!(prefix_ok(b"[::1]:5000/a") && !prefix_ok(b"[0::1]:5000/a"));
    }

    #[test]
    fn why_a_prefix_is_not_one() {
        assert!(why_not_a_prefix(b"Quay.io/a").contains("host is written in lower case, at byte 0"));
        assert!(why_not_a_prefix(b"quay.io/a/B").contains("lower case, at byte 10"));
        assert!(why_not_a_prefix(b"[0::1]").contains("IPv6"));
        let long = [b"a.io/".as_slice(), &[b'a'; 300]].concat();
        assert!(!why_not_a_prefix(&long).contains("too long"));
        assert!(why_not_a_host(b"a/b").contains("not a host, at byte 1"));
    }

    #[test]
    fn what_an_error_says() {
        for (s, said) in [
            (
                "Quay.IO/a",
                "a host is written in lower case, at byte 0 ('Q')",
            ),
            (
                "quay.io/A",
                "a repository name is written in lower case, at byte 8 ('A')",
            ),
            ("", "it is empty"),
        ] {
            assert_eq!(parse(s.as_bytes()).err().as_deref(), Some(said));
        }
    }
}
