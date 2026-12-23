// SPDX-License-Identifier: Apache-2.0
//! The `[containers]` section: defaults for the life of the containers.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use velarx_proto::request::Ulimit;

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
    /// The limits of a container for the names it gives none of
    /// (`NAME=SOFT[:HARD]`, as `--ulimit` has them)
    pub default_ulimits: Vec<String>,
    /// The sysctls (`NAME=VALUE`) of a container that does not set them, when
    /// it has the namespace of them for itself
    pub default_sysctls: Vec<String>,
    /// The size of /dev/shm of a container that gives none, as `--shm-size`
    /// has it (empty: 64m)
    pub shm_size: String,
    /// The name servers, the search domains and the options of the
    /// /etc/resolv.conf of a container that gives none, each list for
    /// itself.  A container on a network with a name server of its own keeps
    /// that server
    pub dns_servers: Vec<String>,
    pub dns_searches: Vec<String>,
    pub dns_options: Vec<String>,
    /// Variables of a container (`NAME=VALUE`, or `NAME` for the value the
    /// engine has, or `PREFIX*`), under those of its image and of its request
    pub env: Vec<String>,
    /// The time zone of a container that gives none, as `--tz` has it: a
    /// zone or `local` (empty: that of the image)
    pub tz: String,
    /// The umask of a container that gives none (empty: 0022)
    pub umask: String,
    /// The capabilities of a container before `--cap-add` and `--cap-drop`
    /// (none: podman's default set; an empty list: no capability).  Not of a
    /// privileged container, which has all
    pub default_capabilities: Option<Vec<String>>,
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

    /// `default_ulimits`, read.
    pub fn ulimits(&self) -> Result<Vec<Ulimit>, String> {
        self.default_ulimits
            .iter()
            .map(|u| {
                let limit = Ulimit::parse(u)?;
                velarx_proto::request::rlimit_type(&limit.name)?;
                Ok(limit)
            })
            .collect::<Result<_, String>>()
            .map_err(|e| format!("[containers] default_ulimits: {e}"))
    }

    /// `default_sysctls`, read: the names have dots.
    pub fn sysctls(&self) -> Result<BTreeMap<String, String>, String> {
        let bad = |s: &str, why: &str| format!("[containers] default_sysctls: `{s}` {why}");
        self.default_sysctls
            .iter()
            .map(|s| {
                let (key, value) = s
                    .split_once('=')
                    .ok_or_else(|| bad(s, "is not NAME=VALUE"))?;
                let key = key.trim().replace('/', ".");
                if velarx_proto::request::sysctl_namespace(&key).is_none() {
                    return Err(bad(&key, "is not namespaced"));
                }
                Ok((key, value.trim().to_string()))
            })
            .collect()
    }

    /// `env`, with the values the engine has for the names without one and
    /// for `PREFIX*`; the last of a name counts, as with `--env`.
    pub fn env_vars(&self) -> Result<Vec<String>, String> {
        let mut vars: Vec<String> = Vec::new();
        for e in &self.env {
            if e.is_empty() || e.starts_with('=') {
                return Err(format!(
                    "[containers] env: `{e}` is not NAME=VALUE, NAME or PREFIX*"
                ));
            }
            for var in velarx_proto::request::env_entries(e, std::env::vars_os()) {
                let name = var.split('=').next();
                vars.retain(|v| v.split('=').next() != name);
                vars.push(var);
            }
        }
        Ok(vars)
    }

    /// The proxy variables that `env` gives a value: those of the RUN steps of
    /// a build, which get no other, so that a build does not depend on the
    /// host (buildah's rule).
    pub fn proxy_vars(&self) -> Vec<(String, String)> {
        let mut vars: Vec<(String, String)> = Vec::new();
        for (name, value) in self.env.iter().filter_map(|e| e.split_once('=')) {
            if velarx_proto::request::PROXY_ENV.contains(&name) {
                vars.retain(|(n, _)| n != name);
                vars.push((name.into(), value.into()));
            }
        }
        vars
    }

    /// `shm_size`, read; none when it is not set.
    pub fn shm_bytes(&self) -> Result<Option<u64>, String> {
        let size = self.shm_size.trim();
        if size.is_empty() {
            return Ok(None);
        }
        let bad = |why: &str| format!("[containers] shm_size = {size:?}: {why}");
        match velarx_proto::size::ram_in_bytes(size).map_err(|e| bad(&e))? {
            n if n > 0 => Ok(Some(n as u64)),
            _ => Err(bad("the size of /dev/shm must be positive")),
        }
    }

    /// Refuse the defaults of the containers that cannot be read.
    pub(crate) fn validate_defaults(&self) -> Result<(), String> {
        for cap in self.default_capabilities.iter().flatten() {
            velarx_proto::caps::number(cap)
                .map_err(|e| format!("[containers] default_capabilities: {e}"))?;
        }
        self.ulimits()?;
        self.sysctls()?;
        self.shm_bytes()?;
        self.env_vars()?;
        // (the form alone: a zone that is not on the host fails a create, not
        // the engine, which has containers to stop)
        let tz = &self.tz;
        if !tz.is_empty() && !velarx_proto::request::is_zone_name(tz) {
            return Err(format!("[containers] tz = {tz:?}: not a zone name"));
        }
        for server in &self.dns_servers {
            if !velarx_proto::request::is_dns_server(server) {
                return Err(format!(
                    "[containers] dns_servers: `{server}` is not an IP address"
                ));
            }
        }
        for (key, list) in [
            ("dns_searches", &self.dns_searches),
            ("dns_options", &self.dns_options),
        ] {
            if let Some(word) = list
                .iter()
                .find(|w| w.is_empty() || w.contains(|c: char| c.is_whitespace() || c.is_control()))
            {
                return Err(format!("[containers] {key}: `{word}` is not one word"));
            }
        }
        let umask = &self.umask;
        if !umask.is_empty() && velarx_proto::request::parse_umask(umask).is_none() {
            return Err(format!(
                "[containers] umask = {umask:?}: an octal value up to 0777 is expected"
            ));
        }
        Ok(())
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
            default_ulimits: Vec::new(),
            default_sysctls: Vec::new(),
            shm_size: String::new(),
            dns_servers: Vec::new(),
            dns_searches: Vec::new(),
            dns_options: Vec::new(),
            env: Vec::new(),
            tz: String::new(),
            umask: String::new(),
            default_capabilities: None,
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

    fn conf(text: &str) -> ContainersConfig {
        toml::from_str(text).unwrap()
    }

    /// The error of the defaults of `text`, which names its key.
    fn refused(text: &str) -> String {
        let e = conf(text).validate_defaults().unwrap_err();
        let key = text.split(' ').next().unwrap();
        assert!(e.starts_with(&format!("[containers] {key}")), "{text}: {e}");
        e
    }

    #[test]
    fn no_default_is_set_unless_the_file_has_it() {
        let c = ContainersConfig::default();
        c.validate_defaults().unwrap();
        assert!(c.ulimits().unwrap().is_empty());
        assert!(c.sysctls().unwrap().is_empty());
        assert_eq!(c.shm_bytes().unwrap(), None);
    }

    #[test]
    fn the_default_capabilities_are_unset_or_a_list() {
        assert_eq!(ContainersConfig::default().default_capabilities, None);
        let c = conf("default_capabilities = []");
        assert_eq!(c.default_capabilities, Some(Vec::new()));
        c.validate_defaults().unwrap();
        conf("default_capabilities = [\"CHOWN\", \"cap_net_raw\"]")
            .validate_defaults()
            .unwrap();
    }

    #[test]
    fn the_default_variables_zone_and_umask_are_read() {
        // (a variable every test process has, and one none has)
        let c = conf(
            "env = [\"A=0\", \"A=1=2\", \"B=\", \"PATH\", \"VELARX_NO_SUCH_VARIABLE\"]\numask = \"027\"",
        );
        c.validate_defaults().unwrap();
        let path = format!("PATH={}", std::env::var("PATH").unwrap());
        assert_eq!(c.env_vars().unwrap(), ["A=1=2", "B=", path.as_str()]);
        // (a star stands for the variables of the process, which cargo gives)
        let c = conf("env = [\"CARGO_PKG_*\", \"CARGO_PKG_NAME=mine\", \"VELARX_NO_SUCH_*\"]");
        let vars = c.env_vars().unwrap();
        let version = format!("CARGO_PKG_VERSION={}", env!("CARGO_PKG_VERSION"));
        assert!(vars.contains(&version), "{vars:?}");
        let names = vars.iter().filter(|v| v.starts_with("CARGO_PKG_NAME="));
        assert_eq!(names.collect::<Vec<_>>(), ["CARGO_PKG_NAME=mine"]);
        assert!(!vars.iter().any(|v| v.contains('*')), "{vars:?}");
        let c = conf(
            "env = [\"http_proxy=a\", \"A=1\", \"NO_PROXY=x\", \"http_proxy=b\", \"ftp_proxy\"]",
        );
        let proxy = [("NO_PROXY", "x"), ("http_proxy", "b")];
        assert_eq!(c.proxy_vars(), proxy.map(|(n, v)| (n.into(), v.into())));
        // (whatever zones the host has)
        for tz in ["UTC", "local", "Europe/Rome", "Etc/GMT+1", "No/Such_Zone"] {
            conf(&format!("tz = \"{tz}\"")).validate_defaults().unwrap();
        }
    }

    #[test]
    fn the_default_dns_settings_are_read() {
        conf(
            "dns_servers = [\"192.0.2.1\", \"2001:db8::1\", \"fe80::1%eth0\"]\n\
             dns_searches = [\"a.test\", \".\"]\ndns_options = [\"ndots:3\"]",
        )
        .validate_defaults()
        .unwrap();
    }

    #[test]
    fn the_default_limits_and_sysctls_are_read_as_the_flags() {
        let c = conf(
            "default_ulimits = [\"nofile=1024:2048\", \"core=-1\"]\n\
             default_sysctls = [\"net.ipv4.ping_group_range=0 1000\", \"kernel/msgmax=9000\"]\n\
             shm_size = \"1m\"",
        );
        c.validate_defaults().unwrap();
        let limits: Vec<_> = (c.ulimits().unwrap().into_iter())
            .map(|u| (u.name, u.soft, u.hard))
            .collect();
        assert_eq!(
            limits,
            [
                ("nofile".into(), 1024, 2048),
                ("core".into(), u64::MAX, u64::MAX)
            ]
        );
        let sysctls: Vec<_> = c.sysctls().unwrap().into_iter().collect();
        assert_eq!(
            sysctls,
            [
                ("kernel.msgmax".into(), "9000".into()),
                ("net.ipv4.ping_group_range".into(), "0 1000".into())
            ]
        );
        assert_eq!(c.shm_bytes().unwrap(), Some(1 << 20));
        for bad in [
            "default_ulimits = [\"nofile\"]",
            "default_ulimits = [\"nofile=2:1\"]",
            "default_ulimits = [\"files=1\"]",
            "default_sysctls = [\"net.x\"]",
            "default_sysctls = [\"kernel.hostname=x\"]",
            "default_capabilities = [\"NOPE\"]",
            "default_capabilities = [\"ALL\"]",
            "env = [\"=x\"]",
            "env = [\"\"]",
            "tz = \"../passwd\"",
            "tz = \"/etc/localtime\"",
            "umask = \"999\"",
            "umask = \"01777\"",
            "dns_servers = [\"dns.test\"]",
            "dns_servers = [\"none\"]",
            "dns_servers = [\"fe80::1%\"]",
            "dns_servers = [\"fe80::1%eth 0\"]",
            "dns_servers = [\"fe80::1%eth0\\nnameserver 192.0.2.1\"]",
            "dns_searches = [\"a.test\\nnameserver 192.0.2.1\"]",
            "dns_options = [\"\"]",
            "shm_size = \"big\"",
            "shm_size = \"0\"",
        ] {
            refused(bad);
        }
    }
}
