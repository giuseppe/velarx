// SPDX-License-Identifier: Apache-2.0
//! The platform an image is for (os, architecture, variant): what is asked
//! for (`--platform`, the host's), and whether an image of another one is
//! acceptable to it ([`velarx_platform_core`]).

use velarx_platform_core as plat;

/// The architecture name of the host, as OCI platforms spell it.
pub fn host_arch() -> &'static str {
    oci_arch(std::env::consts::ARCH, cfg!(target_endian = "little"))
}

/// The OCI name of the architecture Rust names `arch` (`powerpc64` is
/// both `ppc64le` and `ppc64`).
pub(crate) fn oci_arch(arch: &str, little_endian: bool) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "powerpc64" if little_endian => "ppc64le",
        "powerpc64" => "ppc64",
        other => other,
    }
}

/// An OS and architecture (and variant) images are built for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    pub os: String,
    pub arch: String,
    pub variant: Option<String>,
}

fn normalize_arch(arch: &str) -> &str {
    match arch {
        "x86_64" | "x86-64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// The variant of an arm CPU, from the text of /proc/cpuinfo as
/// containers/image reads it (`getCPUVariantArm`): the architecture the
/// kernel reports, and for a 7 the model name, to tell the ARMv6 cores the
/// kernel calls 7.
pub(crate) fn cpu_variant(cpuinfo: &str) -> Option<&'static str> {
    let field = |name: &str| {
        cpuinfo.lines().find_map(|l| {
            let (key, value) = l.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
    };
    match field("CPU architecture")?.to_ascii_lowercase().as_str() {
        "8" | "aarch64" => Some("v8"),
        "7m" | "?(12)" | "?(13)" | "?(14)" | "?(15)" | "?(16)" | "?(17)" => Some("v7"),
        "7" => {
            let model = field("model name")?.to_ascii_lowercase();
            Some(if model.starts_with("armv6-compatible") {
                "v6"
            } else {
                "v7"
            })
        }
        "6" | "6tej" => Some("v6"),
        "5" | "5t" | "5te" | "5tej" => Some("v5"),
        "4" | "4t" => Some("v4"),
        "3" => Some("v3"),
        _ => None,
    }
}

impl Platform {
    /// linux on the architecture of this host, with the variant of its
    /// CPU on arm (none when /proc/cpuinfo does not tell).
    pub fn host() -> Self {
        let arch = host_arch();
        let cpu = match arch {
            "arm" | "arm64" => std::fs::read_to_string("/proc/cpuinfo").ok(),
            _ => None,
        };
        Self {
            os: "linux".into(),
            arch: arch.into(),
            variant: cpu.as_deref().and_then(cpu_variant).map(str::to_string),
        }
    }

    /// `os/arch[/variant]`, or an architecture alone for linux.
    pub fn parse(s: &str) -> Result<Self, String> {
        let parts: Vec<&str> = s.split('/').collect();
        let (os, arch, variant) = match parts.as_slice() {
            [arch] => ("linux", *arch, None),
            [os, arch] => (*os, *arch, None),
            [os, arch, variant] => (*os, *arch, Some(*variant)),
            _ => {
                return Err(format!(
                    "invalid platform `{s}`: expected OS/ARCH[/VARIANT]"
                ))
            }
        };
        if [os, arch].iter().any(|p| p.is_empty()) || variant == Some("") {
            return Err(format!(
                "invalid platform `{s}`: expected OS/ARCH[/VARIANT]"
            ));
        }
        Ok(Self {
            os: os.to_string(),
            arch: normalize_arch(arch).to_string(),
            variant: variant.map(str::to_string),
        })
    }

    /// The platform of an image of `os`, `arch` and `variant` is one this
    /// platform accepts (the variants as [`plat::wanted_variant`] lists them).
    pub fn matches(&self, os: &str, arch: &str, variant: Option<&str>) -> bool {
        let wanted = of(&self.os, &self.arch, self.variant.as_deref());
        plat::rank(of(os, arch, variant), wanted).is_some()
    }
}

/// The platform of the core, the architecture under its OCI name.
pub(crate) fn of<'a>(os: &'a str, arch: &'a str, variant: Option<&'a str>) -> plat::Platform<'a> {
    plat::Platform {
        os: os.as_bytes(),
        arch: normalize_arch(arch).as_bytes(),
        variant: variant.unwrap_or("").as_bytes(),
    }
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.os, self.arch)?;
        if let Some(v) = &self.variant {
            write!(f, "/{v}")?;
        }
        Ok(())
    }
}
