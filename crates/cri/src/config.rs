// SPDX-License-Identifier: Apache-2.0
//! `cri.toml`, the configuration of `velarx-cri` (its `[cri]` table): read
//! when it starts and again at `SIGHUP`.  The engine never reads
//! it.

use serde::Deserialize;
use std::path::{Path, PathBuf};
use velarx_proto::request::DeviceMapping;

/// The capabilities a container starts from: CRI-O's `default_capabilities`.
pub const DEFAULT_CAPABILITIES: [&str; 9] = [
    "CHOWN",
    "DAC_OVERRIDE",
    "FSETID",
    "FOWNER",
    "SETGID",
    "SETUID",
    "SETPCAP",
    "NET_BIND_SERVICE",
    "KILL",
];

/// The mounts files read when `default_mounts_file` is not set: the first
/// that is there (velarx's own, where CRI-O reads those of containers-common).
pub const MOUNTS_FILES: [&str; 2] = ["/etc/velarx/mounts.conf", "/usr/share/velarx/mounts.conf"];

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    cri: Section,
}

/// How far containers are checkpointed and restored (CRI-O's
/// `container_level_enabled`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointRestore {
    /// No checkpoint and no restore
    None,
    /// Checkpoints (the kubelet's forensic checkpoints), no restore
    #[default]
    CheckpointOnly,
    /// Both
    CheckpointRestore,
}

/// `[cri]` as written.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Section {
    log_level: String,
    sandbox_image: String,
    pinned_images: Vec<String>,
    default_capabilities: Vec<String>,
    additional_devices: Vec<String>,
    allowed_devices: Vec<String>,
    default_mounts_file: Option<PathBuf>,
    hostnetwork_disable_selinux: bool,
    checkpoint_restore: CheckpointRestore,
}

impl Default for Section {
    fn default() -> Self {
        Self {
            log_level: "warn".into(),
            sandbox_image: String::new(),
            pinned_images: Vec::new(),
            default_capabilities: DEFAULT_CAPABILITIES.map(String::from).to_vec(),
            additional_devices: Vec::new(),
            allowed_devices: vec!["/dev/fuse".into(), "/dev/net/tun".into()],
            default_mounts_file: None,
            hostnetwork_disable_selinux: true,
            checkpoint_restore: CheckpointRestore::default(),
        }
    }
}

/// A bind mount every container gets, a line of the mounts file
/// (`SOURCE:DESTINATION`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultMount {
    pub source: String,
    pub destination: String,
}

/// The settings, read and checked.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The level of the log (`error`, `warn`, `info`, `debug`, `trace`)
    pub log_level: tracing::Level,
    /// The infra image of the sandboxes (containerd's `sandbox_image`);
    /// empty: the engine's `infra_image`
    pub sandbox_image: String,
    /// The patterns of the pinned images (CRI-O's `pinned_images`)
    pub pinned_images: Vec<String>,
    /// The capabilities a container starts from, without `CAP_`
    pub default_capabilities: Vec<String>,
    /// The devices of every container (CRI-O's `additional_devices`)
    pub additional_devices: Vec<DeviceMapping>,
    /// The devices the annotation of a pod may name (CRI-O's
    /// `allowed_devices`)
    pub allowed_devices: Vec<String>,
    /// The file the default mounts were read from, if one was there
    pub mounts_file: Option<PathBuf>,
    /// The bind mounts of every container whose source was there when the
    /// mounts file was read
    pub default_mounts: Vec<DefaultMount>,
    /// A pod on the host network has no SELinux label, nor its containers
    pub hostnetwork_disable_selinux: bool,
    pub checkpoint_restore: CheckpointRestore,
}

impl Default for Settings {
    fn default() -> Self {
        Self::of(Section::default(), &|_| None).expect("the defaults are valid")
    }
}

impl Settings {
    /// The file `path` (none there: the defaults), and the mounts file it
    /// names.
    pub fn load(path: &Path) -> Result<Self, String> {
        let file: File = match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => File::default(),
            Err(e) => return Err(format!("{}: {e}", path.display())),
        };
        Self::of(file.cri, &|p| match std::fs::read_to_string(p) {
            Ok(text) => Some(Ok(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => Some(Err(format!("{}: {e}", p.display()))),
        })
        .map_err(|e| format!("{}: [cri] {e}", path.display()))
    }

    /// The directories `velarx-cri` reads again when it reloads: those of the
    /// configuration file and of the mounts files.
    pub fn read_dirs(config: &Path, mounts_file: Option<&Path>) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = std::iter::once(config)
            .chain(match mounts_file {
                Some(f) => vec![f],
                None => MOUNTS_FILES.iter().map(Path::new).collect(),
            })
            .filter_map(Path::parent)
            .map(Path::to_path_buf)
            .collect();
        dirs.dedup();
        dirs
    }

    fn of(
        s: Section,
        read: &dyn Fn(&Path) -> Option<Result<String, String>>,
    ) -> Result<Self, String> {
        let log_level = s.log_level.parse().map_err(|_| {
            format!(
                "log_level {:?}: error, warn, info, debug or trace",
                s.log_level
            )
        })?;
        let default_capabilities = s
            .default_capabilities
            .iter()
            .map(|c| capability(c))
            .collect::<Result<_, _>>()?;
        let additional_devices = s
            .additional_devices
            .iter()
            .map(|d| device(d).map_err(|e| format!("additional_devices: {e}")))
            .collect::<Result<_, _>>()?;
        for d in &s.allowed_devices {
            if !d.starts_with("/dev/") {
                return Err(format!("allowed_devices: {d:?} is not a path below /dev"));
            }
        }
        let candidates: Vec<PathBuf> = match &s.default_mounts_file {
            Some(f) if !f.is_absolute() => {
                return Err(format!(
                    "default_mounts_file {}: not an absolute path",
                    f.display()
                ))
            }
            Some(f) => vec![f.clone()],
            None => MOUNTS_FILES.iter().map(PathBuf::from).collect(),
        };
        let mut mounts_file = None;
        let mut default_mounts = Vec::new();
        for f in candidates {
            if let Some(text) = read(&f) {
                default_mounts = mounts_of(&text?, &|p| Path::new(p).exists())
                    .map_err(|e| format!("{}: {e}", f.display()))?;
                mounts_file = Some(f);
                break;
            }
        }
        Ok(Self {
            log_level,
            sandbox_image: s.sandbox_image,
            pinned_images: s.pinned_images,
            default_capabilities,
            additional_devices,
            allowed_devices: s.allowed_devices,
            mounts_file,
            default_mounts,
            hostnetwork_disable_selinux: s.hostnetwork_disable_selinux,
            checkpoint_restore: s.checkpoint_restore,
        })
    }
}

/// A capability as the engine names it: upper case, without `CAP_`.
fn capability(name: &str) -> Result<String, String> {
    let upper = name.to_ascii_uppercase();
    let bare = upper.strip_prefix("CAP_").unwrap_or(&upper);
    if bare.is_empty() || !bare.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
        return Err(format!(
            "default_capabilities: {name:?} is not a capability"
        ));
    }
    Ok(bare.to_string())
}

/// A device as CRI-O writes one, `HOST[:CONTAINER[:PERMISSIONS]]`: the paths
/// are below `/dev`, the permissions some of `rwm` (default all of them).
pub fn device(spec: &str) -> Result<DeviceMapping, String> {
    let mut parts = spec.split(':');
    let host = parts.next().unwrap_or_default();
    let (container, permissions) = match (parts.next(), parts.next(), parts.next()) {
        (None, ..) => (host, "rwm"),
        (Some(p), None, _) if !p.starts_with('/') => (host, p),
        (Some(c), None, _) => (c, "rwm"),
        (Some(c), Some(p), None) => (c, p),
        _ => return Err(format!("{spec:?}: HOST[:CONTAINER[:PERMISSIONS]]")),
    };
    for path in [host, container] {
        if !path.starts_with("/dev/") || path.split('/').any(|c| c == "..") {
            return Err(format!("{spec:?}: {path:?} is not a path below /dev"));
        }
    }
    if permissions.is_empty() || !permissions.chars().all(|c| "rwm".contains(c)) {
        return Err(format!(
            "{spec:?}: the permissions {permissions:?} are not some of rwm"
        ));
    }
    Ok(DeviceMapping {
        path_on_host: host.to_string(),
        path_in_container: container.to_string(),
        cgroup_permissions: permissions.to_string(),
        uid: None,
        gid: None,
    })
}

/// The lines `SOURCE:DESTINATION` of a mounts file whose source `exists`
/// (the others are left out, as containers-common does); a line that does
/// not start with `/` is not one.  A path is absolute and has no `..`.
fn mounts_of(text: &str, exists: &dyn Fn(&str) -> bool) -> Result<Vec<DefaultMount>, String> {
    let mut mounts: Vec<DefaultMount> = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| l.starts_with('/')) {
        let (source, destination) = line.split_once(':').unwrap_or((line, line));
        for p in [source, destination] {
            if !p.starts_with('/') || p.split('/').any(|c| c == "..") {
                return Err(format!(
                    "{line:?}: {p:?} is not an absolute path without .."
                ));
            }
        }
        if exists(source) && !mounts.iter().any(|m| m.destination == destination) {
            mounts.push(DefaultMount {
                source: source.to_string(),
                destination: destination.to_string(),
            });
        }
    }
    Ok(mounts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(text: &str) -> Result<Settings, String> {
        let file: File = toml::from_str(text).map_err(|e| e.to_string())?;
        Settings::of(file.cri, &|_| None)
    }

    /// `[cri]` of config.toml.example, uncommented, is the defaults.
    #[test]
    fn the_example_is_the_defaults() {
        let example = include_str!("../../../cri.toml.example");
        let section: String = example
            .lines()
            .skip_while(|l| *l != "[cri]")
            .take_while(|l| !l.is_empty())
            .filter_map(|l| match l.strip_prefix("# ") {
                Some(kv) if kv.contains(" = ") => Some(kv),
                Some(_) => None,
                None => Some(l),
            })
            .map(|l| format!("{l}\n"))
            .collect();
        let s = of(&section).unwrap();
        assert_eq!(format!("{s:?}"), format!("{:?}", Settings::default()));
        assert!(section.contains("checkpoint_restore ="), "{section}");
    }

    #[test]
    fn the_defaults_are_cri_os() {
        let s = of("").unwrap();
        assert_eq!(format!("{s:?}"), format!("{:?}", Settings::default()));
        assert_eq!(s.default_capabilities, DEFAULT_CAPABILITIES);
        assert_eq!(s.allowed_devices, ["/dev/fuse", "/dev/net/tun"]);
        assert!(s.hostnetwork_disable_selinux);
        assert_eq!(s.checkpoint_restore, CheckpointRestore::CheckpointOnly);
        assert_eq!(s.log_level, tracing::Level::WARN);
    }

    #[test]
    fn the_keys_are_read_and_checked() {
        let s = of(r#"[cri]
log_level = "debug"
default_capabilities = ["cap_chown", "KILL"]
additional_devices = ["/dev/fuse", "/dev/sda:/dev/xvda:r", "/dev/kvm:rw"]
hostnetwork_disable_selinux = false
checkpoint_restore = "checkpoint_restore"
"#)
        .unwrap();
        assert_eq!(s.log_level, tracing::Level::DEBUG);
        assert_eq!(s.default_capabilities, ["CHOWN", "KILL"]);
        let d: Vec<_> = s
            .additional_devices
            .iter()
            .map(|d| {
                (
                    d.path_on_host.as_str(),
                    d.path_in_container.as_str(),
                    d.cgroup_permissions.as_str(),
                )
            })
            .collect();
        assert_eq!(
            d,
            [
                ("/dev/fuse", "/dev/fuse", "rwm"),
                ("/dev/sda", "/dev/xvda", "r"),
                ("/dev/kvm", "/dev/kvm", "rw")
            ]
        );
        assert!(!s.hostnetwork_disable_selinux);
        assert_eq!(s.checkpoint_restore, CheckpointRestore::CheckpointRestore);
        for bad in [
            "[cri]
nope = 1",
            "[engine]
socket = \"/e.sock\"",
            "[cri]\nlog_level = \"loud\"",
            "[cri]\ndefault_capabilities = [\"CAP CHOWN\"]",
            "[cri]\nadditional_devices = [\"/etc/passwd\"]",
            "[cri]\nadditional_devices = [\"/dev/../etc/x\"]",
            "[cri]\nadditional_devices = [\"/dev/fuse:/dev/fuse:rwx\"]",
            "[cri]\nallowed_devices = [\"/tmp/x\"]",
            "[cri]\ncheckpoint_restore = \"restore_only\"",
            "[cri]\ndefault_mounts_file = \"mounts.conf\"",
        ] {
            assert!(of(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_mounts_file_gives_the_mounts_whose_source_is_there() {
        let text = "# entitlements\n/usr/share/rhel/secrets:/run/secrets\n/gone:/x\n\n/etc/one\n  /etc/two:/two\n/dup:/run/secrets\n";
        let there = |p: &str| p != "/gone";
        let m = mounts_of(text, &there).unwrap();
        let pairs: Vec<_> = m
            .iter()
            .map(|m| (m.source.as_str(), m.destination.as_str()))
            .collect();
        assert_eq!(
            pairs,
            [
                ("/usr/share/rhel/secrets", "/run/secrets"),
                ("/etc/one", "/etc/one"),
                ("/etc/two", "/two")
            ]
        );
        assert!(mounts_of("/a:b\n", &there).is_err());
        assert!(mounts_of("/a/../b:/b\n", &there).is_err());
    }

    #[test]
    fn the_first_mounts_file_that_is_there_is_read() {
        let section = Section::default();
        let read =
            |p: &Path| (p == Path::new(MOUNTS_FILES[1])).then(|| Ok("/:/host\n".to_string()));
        let s = Settings::of(section, &read).unwrap();
        assert_eq!(s.mounts_file.as_deref(), Some(Path::new(MOUNTS_FILES[1])));
        assert_eq!(s.default_mounts.len(), 1);
        let named = Section {
            default_mounts_file: Some("/etc/velarx/mounts.conf".into()),
            ..Section::default()
        };
        let s = Settings::of(named, &read).unwrap();
        assert!(s.mounts_file.is_none() && s.default_mounts.is_empty());
    }

    #[test]
    fn the_directories_read_again() {
        assert_eq!(
            Settings::read_dirs(Path::new("/etc/velarx/config.toml"), None),
            [PathBuf::from("/etc/velarx"), "/usr/share/velarx".into()]
        );
        assert_eq!(
            Settings::read_dirs(
                Path::new("/etc/velarx/config.toml"),
                Some(Path::new("/etc/velarx/mounts.conf"))
            ),
            [PathBuf::from("/etc/velarx")]
        );
    }
}
