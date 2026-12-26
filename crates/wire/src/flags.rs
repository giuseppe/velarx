// SPDX-License-Identifier: Apache-2.0
//! The syntax of podman's options that more than one command line reads
//! (velarx's and velarx-build's): Go's booleans glued to a flag, and the
//! platform of `--platform`, `--os`, `--arch` and `--variant`.

/// podman's flags take a value when it is glued: `--all=true` and
/// `--all=false` (Go's `ParseBool`).  `invalid` is the flag clap found a value
/// for that it does not take: the first `--flag=VALUE` of the command line is
/// the flag alone for a true value, gone for a false one (true when the
/// command line changed and is to be parsed again).
pub fn plain_bool_flag(args: &mut Vec<std::ffi::OsString>, invalid: &str) -> bool {
    let name = invalid.split_whitespace().next().unwrap_or(invalid);
    if !name.starts_with("--") {
        return false;
    }
    let glued = format!("{name}=");
    let options = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let found = args[..options].iter().position(|a| {
        a.to_str().is_some_and(|a| {
            a.strip_prefix(&glued).is_some_and(|v| {
                matches!(
                    v,
                    "1" | "t"
                        | "T"
                        | "TRUE"
                        | "true"
                        | "True"
                        | "0"
                        | "f"
                        | "F"
                        | "FALSE"
                        | "false"
                        | "False"
                )
            })
        })
    });
    let Some(at) = found else {
        return false;
    };
    let on = args[at].to_str().is_some_and(|a| {
        matches!(
            &a[glued.len()..],
            "1" | "t" | "T" | "TRUE" | "true" | "True"
        )
    });
    if on {
        args[at] = name.into();
    } else {
        args.remove(at);
    }
    true
}

/// The value of the flag `invalid` (`--layers[=<LAYERS>]`) that clap did not
/// take, as clap has it when it is another way Go's `ParseBool` writes true
/// or false: whether the command line changed and is to be parsed again.
pub fn go_bool_value(args: &mut [std::ffi::OsString], invalid: &str) -> bool {
    let name = invalid.split(['[', '=', ' ']).next().unwrap_or(invalid);
    let glued = format!("{name}=");
    let options = args.iter().position(|a| a == "--").unwrap_or(args.len());
    for a in args[..options].iter_mut() {
        let word = match a.to_str().and_then(|a| a.strip_prefix(&glued)) {
            Some("1" | "t" | "T" | "TRUE" | "True") => "true",
            Some("0" | "f" | "F" | "FALSE" | "False") => "false",
            _ => continue,
        };
        *a = format!("{glued}{word}").into();
        return true;
    }
    false
}

/// The architecture of the host as Go names it.
pub fn host_go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "powerpc64" => "ppc64le",
        a => a,
    }
}

/// The platform of `--platform`, or of `--os`, `--arch` and `--variant`
/// (podman's), which default to linux and the architecture of this host.
/// As podman's `pull` and `run`: `--platform` with `--os` or `--arch` is an
/// error, a `--variant` is added to a platform that has none.
pub fn platform_of(
    platform: Option<String>,
    os: Option<String>,
    arch: Option<String>,
    variant: Option<String>,
) -> Result<Option<String>, String> {
    if let Some(p) = platform {
        if os.is_some() || arch.is_some() {
            return Err("--platform option can not be specified with --arch or --os".into());
        }
        return Ok(Some(match variant {
            Some(v) if p.split('/').count() == 2 => format!("{p}/{v}"),
            _ => p,
        }));
    }
    if os.is_none() && arch.is_none() && variant.is_none() {
        return Ok(None);
    }
    let host = host_go_arch();
    let mut p = format!(
        "{}/{}",
        os.as_deref().unwrap_or("linux"),
        arch.as_deref().unwrap_or(host)
    );
    if let Some(v) = variant {
        p.push('/');
        p.push_str(&v);
    }
    Ok(Some(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flag_takes_a_glued_boolean() {
        let args = |v: &[&str]| {
            v.iter()
                .map(Into::into)
                .collect::<Vec<std::ffi::OsString>>()
        };
        let mut a = args(&["velarx", "ps", "--all=true", "-q"]);
        assert!(plain_bool_flag(&mut a, "--all"));
        assert_eq!(a, args(&["velarx", "ps", "--all", "-q"]));
        let mut a = args(&["velarx", "ps", "--all=F", "-q"]);
        assert!(plain_bool_flag(&mut a, "--all"));
        assert_eq!(a, args(&["velarx", "ps", "-q"]));
        for other in [
            vec!["velarx", "ps", "--all=maybe"],
            vec!["velarx", "ps", "--", "--all=true"],
            vec!["velarx", "ps", "-q"],
        ] {
            let mut a = args(&other);
            assert!(!plain_bool_flag(&mut a, "--all"));
            assert_eq!(a, args(&other));
        }
        let mut a = args(&["velarx", "build", "--layers=1", "--rm=F"]);
        assert!(go_bool_value(&mut a, "--layers[=<LAYERS>]"));
        assert!(go_bool_value(&mut a, "--rm[=<RM>]"));
        assert_eq!(a, args(&["velarx", "build", "--layers=true", "--rm=false"]));
        assert!(!go_bool_value(&mut a, "--layers[=<LAYERS>]"));
    }

    #[test]
    fn the_platform_of_podmans_options() {
        let of = |p: Option<&str>, o: Option<&str>, a: Option<&str>, v: Option<&str>| {
            let s = |x: Option<&str>| x.map(str::to_string);
            platform_of(s(p), s(o), s(a), s(v))
        };
        assert_eq!(of(None, None, None, None), Ok(None));
        assert_eq!(
            of(Some("linux/s390x"), None, None, None),
            Ok(Some("linux/s390x".into()))
        );
        assert_eq!(
            of(None, None, Some("arm64"), Some("v8")),
            Ok(Some("linux/arm64/v8".into()))
        );
        assert!(of(None, Some("linux"), None, None)
            .unwrap()
            .unwrap()
            .starts_with("linux/"));
        // podman's: --platform with --os or --arch is an error, a variant is
        // added to a platform without one
        let conflict = Err("--platform option can not be specified with --arch or --os".into());
        assert_eq!(of(Some("linux/amd64"), None, Some("arm64"), None), conflict);
        assert_eq!(of(Some("linux/amd64"), Some("linux"), None, None), conflict);
        assert_eq!(
            of(Some("linux/arm64"), None, None, Some("v8")),
            Ok(Some("linux/arm64/v8".into()))
        );
        assert_eq!(
            of(Some("linux/arm/v7"), None, None, Some("v6")),
            Ok(Some("linux/arm/v7".into()))
        );
    }
}
