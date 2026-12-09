// SPDX-License-Identifier: Apache-2.0
//! The `[containers]` section: defaults for the life of the containers.

use serde::{Deserialize, Serialize};
use std::path::Path;

/// A size of the log: `--log-opt max-size` and `global-size-max`, the
/// `[containers]` defaults of both and `[server] events_logfile_max_size`.
/// Podman reads them with go-units `FromHumanSize`: a number, decimals
/// allowed, and an optional unit (`k`, `m`, `g`, `t`, `p`, with an optional
/// `i` and `b`) in powers of 1000, so `10m` is 10000000 bytes (the sizes of
/// flags such as `--memory` are in powers of 1024, `velarx_proto::size`).
pub fn log_size(s: &str) -> Option<u64> {
    let n = velarx_limit_core::parse_size_decimal(s.trim().as_bytes()).ok()?;
    u64::try_from(n).ok()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(default)]
pub struct ContainersConfig {
    /// The log driver of containers that do not choose one: `k8s-file`,
    /// `journald`, `none` or `passthrough` (empty: `journald` when the host
    /// runs systemd with a journal the user can read, else `k8s-file`, as
    /// podman's)
    pub log_driver: String,
    /// Rotate the log of a container when it grows past this (0: never)
    pub log_max_size: String,
    /// Log files kept for a container, the current one included
    pub log_max_files: u32,
    /// The most all the log files of a container may take (0: no limit)
    pub log_global_size_max: String,
    /// Compress the rotated log files (gzip; the newest stays plain)
    pub log_compress: bool,
    /// The directories a `--log-opt path` must be in (empty: any); the
    /// monitor opens the file below one without following symbolic links
    pub log_path_allowlist: Vec<std::path::PathBuf>,
    /// After a container exits, how long its monitor waits for the rest of
    /// its output, in milliseconds
    pub output_drain_ms: u64,
    /// How long an attached client may refuse the output of a container
    /// before it is disconnected, in seconds
    pub client_stall_secs: u64,
    /// When the logs of the containers of a pod are followed, the longest a
    /// line is held back to be put in order with the lines of the other
    /// containers, in milliseconds; a line of another container that arrives
    /// later than that comes out of order (after lines with a later time)
    pub log_follow_window_ms: u64,
    /// The image of the infra containers of pods (pulled when it is
    /// missing); none: a local pause image made from the host's catatonit
    pub infra_image: Option<String>,
    /// What the infra container of a configured infra image runs; none:
    /// the image's entrypoint and command
    pub infra_command: Option<Vec<String>>,
    /// The network mode of a container that asks for none (`bridge`,
    /// `host`, `none`, `pasta`, `private`, `ns:PATH`...); empty: the
    /// default one (a bridge for root, pasta rootless)
    pub netns: String,
    /// No /etc/hosts is made for the containers (`--no-hosts`)
    pub no_hosts: bool,
    /// The file the /etc/hosts of the containers starts from (empty: the
    /// host's /etc/hosts; `none`: an empty one)
    pub base_hosts_file: String,
    /// The `--cgroups` mode of a container that asks for none (`run`,
    /// `create`, the infra containers of pods): `enabled`,
    /// `scope`, `unit` (enabled, the containers of the engine service are a
    /// systemd scope of their own, or below the engine's unit), `disabled`,
    /// `no-conmon` or `split`; empty: `enabled`, which is `scope` where the
    /// engine can make one.  The
    /// containers of the CRI and the RUN steps of a build do not take it
    pub cgroups: String,
    /// What the signature policy must say of the image of a container:
    /// `policy` (judged at create only: the signedBy and sigstoreSigned
    /// rules of policy.json must accept a signature stored with the image,
    /// and an image they do not cover runs; `reject` refuses pulls only;
    /// `--security-opt signature=check` judges the whole policy, `reject`
    /// too, at create and at every start)
    /// or `require` (checked at create and at every start: a signedBy or
    /// sigstoreSigned requirement must have accepted a signature for every
    /// name of the image)
    pub image_signature: String,
    /// The keys that detach from a container or an exec session with a
    /// terminal when the command names none ("": none; unset:
    /// ctrl-p,ctrl-q)
    pub detach_keys: Option<String>,
    /// The directories of the OCI hooks (`--hooks-dir` takes their place;
    /// empty: /usr/share/velarx/oci/hooks.d and
    /// /etc/velarx/oci/hooks.d for root, none rootless)
    pub hooks_dir: Vec<String>,
    /// The directories of the CDI spec files, the later ones with priority
    /// (empty: /etc/cdi and /var/run/cdi)
    pub cdi_spec_dirs: Vec<String>,
    /// Give the device nodes a Kubernetes pod asks for (the CRI's
    /// `devices`) the owner of the container's security context (`run_as_user`,
    /// `run_as_group`), so that a user that is not root can open them
    /// (containerd's and CRI-O's `device_ownership_from_security_context`).
    /// Off: the nodes have the owner of the host's node.
    pub device_ownership_from_security_context: bool,
    /// Whether the runtime gives each container a session keyring of its
    /// own (podman's `keyring`); false starts the containers with
    /// `--no-new-keyring`, and they share the session keyring of their
    /// monitor.  A user is capped by the kernel on the keys it owns
    /// (`kernel.keys.maxkeys`, `maxbytes`): about 190 containers rootless
    pub keyring: bool,
    /// The pids limit of a container that asks for none (podman's
    /// `pids_limit`, 2048); 0 or less: no limit.  Not applied to a
    /// container that has no cgroup of its own (`--cgroups=disabled`)
    pub pids_limit: i64,
}

/// The values of `[containers] cgroups` (podman's `--cgroups`, and `scope`:
/// a systemd scope per container of the engine service; `split`, its default,
/// puts them next to the engine in its delegated cgroup).
pub const CGROUPS_MODES: &[&str] = &["enabled", "scope", "disabled", "no-conmon", "split"];

fn default_zero() -> String {
    "0".to_string()
}

/// Whether the host runs systemd and the journal has a directory of a
/// machine that the user can list: what podman's default log driver and
/// events logger look at.
fn journal_readable() -> bool {
    static READABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *READABLE.get_or_init(|| {
        if !Path::new("/run/systemd/system").is_dir() {
            return false;
        }
        ["/run/log/journal", "/var/log/journal"].iter().any(|root| {
            std::fs::read_dir(root).is_ok_and(|dirs| {
                // (a directory itself, not a link to one, as Go's DirEntry)
                dirs.flatten().any(|d| {
                    d.file_type().is_ok_and(|t| t.is_dir()) && std::fs::read_dir(d.path()).is_ok()
                })
            })
        })
    })
}

impl ContainersConfig {
    /// The log driver of a container that did not choose one: `log_driver`,
    /// else `journald` when the journal is readable, else `k8s-file`.
    pub fn effective_log_driver(&self) -> &str {
        match self.log_driver.as_str() {
            "" if journal_readable() => "journald",
            "" => "k8s-file",
            d => d,
        }
    }
}

impl Default for ContainersConfig {
    fn default() -> Self {
        Self {
            log_driver: String::new(),
            log_max_size: default_zero(),
            log_max_files: 1,
            log_global_size_max: default_zero(),
            log_compress: false,
            log_path_allowlist: Vec::new(),
            output_drain_ms: 1000,
            client_stall_secs: 30,
            log_follow_window_ms: 100,
            infra_image: None,
            infra_command: None,
            netns: String::new(),
            no_hosts: false,
            base_hosts_file: String::new(),
            cgroups: String::new(),
            image_signature: "policy".into(),
            detach_keys: None,
            hooks_dir: Vec::new(),
            cdi_spec_dirs: Vec::new(),
            device_ownership_from_security_context: false,
            keyring: true,
            pids_limit: 2048,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_size_is_in_powers_of_1000() {
        assert_eq!(log_size("7.069m"), Some(7_069_000));
        assert_eq!(log_size("10"), Some(10));
        assert_eq!(log_size("10m"), Some(10_000_000));
        assert_eq!(log_size("1 KB"), Some(1000));
        assert_eq!(log_size("2gib"), Some(2_000_000_000));
        assert_eq!(log_size(" 2m "), Some(2_000_000));
        assert_eq!(log_size("0"), Some(0));
        for bad in [
            "",
            "m",
            ".m",
            "1x",
            "-1",
            "1.2.3m",
            "99999999999999999999",
            "18446744073709551615g",
        ] {
            assert_eq!(log_size(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_section_has_defaults() {
        let c: ContainersConfig = toml::from_str("").unwrap();
        assert_eq!(c.log_driver, "");
        assert!(matches!(c.effective_log_driver(), "journald" | "k8s-file"));
        let c: ContainersConfig = toml::from_str("log_driver = \"none\"").unwrap();
        assert_eq!(c.effective_log_driver(), "none");
        let c: ContainersConfig = toml::from_str("").unwrap();
        assert_eq!(c.log_max_files, 1);
        let c: ContainersConfig =
            toml::from_str("log_max_size = \"10m\"\nlog_max_files = 3").unwrap();
        // the default of `--log-opt max-size=10m`, which is decimal
        assert_eq!(log_size(&c.log_max_size), Some(10_000_000));
        assert_eq!(c.log_max_files, 3);
        assert!(!c.log_compress);
        let c: ContainersConfig = toml::from_str("log_compress = true").unwrap();
        assert!(c.log_compress);
    }

    #[test]
    fn the_keyring_is_on_unless_turned_off() {
        let c: ContainersConfig = toml::from_str("").unwrap();
        assert!(c.keyring);
        assert!(ContainersConfig::default().keyring);
        let c: ContainersConfig = toml::from_str("keyring = false").unwrap();
        assert!(!c.keyring);
        assert!(toml::from_str::<ContainersConfig>("keyring = \"no\"").is_err());
        assert!(toml::from_str::<ContainersConfig>("no_new_keyring = true").is_err());
    }

    #[test]
    fn the_pids_limit_is_podmans_unless_set() {
        let c: ContainersConfig = toml::from_str("").unwrap();
        assert_eq!(c.pids_limit, 2048);
        assert_eq!(ContainersConfig::default().pids_limit, 2048);
        let c: ContainersConfig = toml::from_str("pids_limit = 0").unwrap();
        assert_eq!(c.pids_limit, 0);
    }
}
