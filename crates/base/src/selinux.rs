// SPDX-License-Identifier: Apache-2.0
//! The SELinux contexts the host gives to containers, read as podman
//! (go-selinux) reads them: `/usr/share/containers/selinux/contexts`, else
//! `contexts/lxc_contexts` of the policy `/etc/selinux/config` names.  There
//! is no default of our own: what the files do not say is not labelled.

use std::path::{Path, PathBuf};

/// The OCI runtimes that run a container in a VM, as podman's
/// `runtime_supports_kvm` names them.
const KVM_RUNTIMES: [&str; 5] = ["kata", "kata-runtime", "kata-qemu", "kata-fc", "krun"];

/// The contexts file of the containers packages, which comes before the
/// policy's.
const CONTAINERS_CONTEXTS: &str = "usr/share/containers/selinux/contexts";

/// `user:role:type:level`, without the level for a policy that has none
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    pub user: String,
    pub role: String,
    pub typ: String,
    pub level: Option<String>,
}

impl Context {
    fn parse(c: &str) -> Option<Self> {
        // (the level is the rest: it has colons of its own)
        let mut fields = c.splitn(4, ':');
        let (u, r, t) = (fields.next()?, fields.next()?, fields.next()?);
        let level = fields.next();
        (valid_name(u)
            && valid_name(r)
            && valid_name(t)
            && level.is_none_or(|l| velarx_mcs_core::parse(l.as_bytes()).is_some()))
        .then(|| Context {
            user: u.into(),
            role: r.into(),
            typ: t.into(),
            level: level.map(str::to_string),
        })
    }

    /// This context at `level`; one without a level stays so (as
    /// go-selinux, which gives no level to such a policy's containers).
    pub fn at(&self, level: &str) -> String {
        Context {
            level: self.level.as_ref().map(|_| level.to_string()),
            ..self.clone()
        }
        .to_string()
    }

    /// This context with the type `typ`.
    pub fn with_type(&self, typ: &str) -> Self {
        Context {
            typ: typ.into(),
            ..self.clone()
        }
    }
}

impl std::fmt::Display for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.user, self.role, self.typ)?;
        match &self.level {
            Some(level) => write!(f, ":{level}"),
            None => Ok(()),
        }
    }
}

/// A user, role or type: no separator.
pub fn valid_name(v: &str) -> bool {
    !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

/// The value of `key` in a file of `key=value` or `key = "value"` lines,
/// the last one if it is there twice; `#` and `;` start a comment line.
fn config_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with(['#', ';']))
        .filter_map(|l| l.split_once('='))
        .filter(|(k, _)| k.trim_end() == key)
        .map(|(_, v)| v.trim().trim_matches('"'))
        .next_back()
}

/// The contexts for containers; `None` for those the host does not give.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Contexts {
    /// The processes of a container
    pub process: Option<Context>,
    /// The files a container owns
    pub file: Option<Context>,
    /// The files a container only reads
    pub ro_file: Option<Context>,
    /// The processes of a container that runs an init system
    pub init_process: Option<Context>,
    /// The processes of a container that runs in a VM
    pub kvm_process: Option<Context>,
}

impl Contexts {
    /// Read the contexts below `root` (`/` for the host).
    pub fn load(root: &Path) -> Self {
        let read = |p: PathBuf| std::fs::read_to_string(p).ok();
        let text = read(root.join(CONTAINERS_CONTEXTS)).or_else(|| {
            let config = read(root.join("etc/selinux/config")).unwrap_or_default();
            let policy = config_value(&config, "SELINUXTYPE").filter(|p| valid_name(p))?;
            read(root.join(format!("etc/selinux/{policy}/contexts/lxc_contexts")))
        });
        let Some(text) = text else {
            return Self::default();
        };
        let get = |k: &str| config_value(&text, k).and_then(Context::parse);
        Contexts {
            process: get("process"),
            file: get("file"),
            ro_file: get("ro_file"),
            init_process: get("init_process"),
            kvm_process: get("kvm_process"),
        }
    }

    /// The contexts of the host, read once.
    pub fn host() -> &'static Contexts {
        static HOST: std::sync::OnceLock<Contexts> = std::sync::OnceLock::new();
        HOST.get_or_init(|| Contexts::load(Path::new("/")))
    }

    /// Whether the containers of the host have a level: one to draw for
    /// each.
    pub fn has_levels(&self) -> bool {
        self.process.as_ref().is_some_and(|p| p.level.is_some())
    }

    /// The type of the processes where it is not the ordinary one, as
    /// podman chooses it when no type was asked for: that of VMs for a
    /// `runtime` that runs containers in them, else, with `init`, that of
    /// init systems.
    pub fn kind_type(&self, runtime: &str, init: bool) -> Option<&str> {
        let kind = match KVM_RUNTIMES.contains(&runtime) {
            true => &self.kvm_process,
            false if init => &self.init_process,
            false => return None,
        };
        Some(&kind.as_ref().or(self.process.as_ref())?.typ)
    }

    /// The label of the files every container owns (`:z`, a new volume).
    pub fn shared_files_label(&self) -> Option<String> {
        Some(self.file.as_ref()?.at("s0"))
    }

    /// The label of the files of the images, which every container reads
    /// and none writes.
    pub fn image_files_label(&self) -> Option<String> {
        Some(self.ro_file.as_ref().or(self.file.as_ref())?.at("s0"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    const POLICY: &str = "etc/selinux/t/contexts/lxc_contexts";

    #[test]
    fn what_a_context_is() {
        let c = Context::parse("u:r:t:s0:c1,c2").unwrap();
        assert_eq!(
            (c.typ.as_str(), c.level.as_deref()),
            ("t", Some("s0:c1,c2"))
        );
        assert_eq!(c.at("s0"), "u:r:t:s0");
        assert_eq!(c.to_string(), "u:r:t:s0:c1,c2");
        // a policy without levels: none is given
        let c = Context::parse("u:r:t").unwrap();
        assert_eq!(c.level, None);
        assert_eq!(c.at("s0"), "u:r:t");
        for bad in ["u:r:t:s0:c1024", "u:r", "u:r:t:", "u:r:t x:s0", "u:r:t x"] {
            assert_eq!(Context::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_containers_file_comes_before_the_policy_s() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "etc/selinux/config", "# x\nSELINUXTYPE=t\n");
        write(d.path(), POLICY, "process = \"u:r:policy_t:s0\"\n");
        let typ = || Contexts::load(d.path()).process.unwrap().typ;
        assert_eq!(typ(), "policy_t");
        write(
            d.path(),
            CONTAINERS_CONTEXTS,
            "# process = \"u:r:no_t:s0\"\n; process=u:r:no_t:s0\nprocess=u:r:own_t:s0\n",
        );
        assert_eq!(typ(), "own_t");
        // (the one file: nothing is taken from the other)
        write(d.path(), CONTAINERS_CONTEXTS, "");
        assert_eq!(Contexts::load(d.path()), Contexts::default());
    }

    #[test]
    fn what_the_host_does_not_say_is_not_there() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(Contexts::load(d.path()), Contexts::default());
        write(d.path(), "etc/selinux/config", "SELINUXTYPE=t\n");
        assert_eq!(Contexts::load(d.path()), Contexts::default());
        assert_eq!(Contexts::default().kind_type("krun", true), None);
        assert_eq!(Contexts::default().image_files_label(), None);
        write(
            d.path(),
            POLICY,
            "file = \"u:object_r:f_t:s0\"\nprocess = bad\n",
        );
        let c = Contexts::load(d.path());
        assert_eq!(
            (&c.process, &c.ro_file, c.kind_type("crun", true)),
            (&None, &None, None)
        );
        assert_eq!(c.shared_files_label().as_deref(), Some("u:object_r:f_t:s0"));
        assert_eq!(c.image_files_label(), c.shared_files_label());
    }

    #[test]
    fn a_context_of_three_fields_is_read() {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            CONTAINERS_CONTEXTS,
            "process = \"u:r:c_t\"\nfile = \"u:object_r:f_t\"\n",
        );
        let c = Contexts::load(d.path());
        assert!(!c.has_levels());
        assert_eq!(c.shared_files_label().as_deref(), Some("u:object_r:f_t"));
        assert_eq!(c.image_files_label().as_deref(), Some("u:object_r:f_t"));
        assert_eq!(c.kind_type("crun", true), Some("c_t"));
        write(d.path(), CONTAINERS_CONTEXTS, "process = \"u:r:c_t:s0\"\n");
        assert!(Contexts::load(d.path()).has_levels());
    }

    #[test]
    fn the_type_of_vms_and_init_systems_falls_back_to_the_process_type() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), CONTAINERS_CONTEXTS, "process = \"u:r:c_t:s0\"\n");
        let c = Contexts::load(d.path());
        assert_eq!(c.kind_type("crun", true), Some("c_t"));
        assert_eq!(c.kind_type("krun", false), Some("c_t"));
        assert_eq!(c.kind_type("crun", false), None);
        write(
            d.path(),
            CONTAINERS_CONTEXTS,
            "process = \"u:r:c_t:s0\"\ninit_process = \"u:r:i_t:s0\"\nkvm_process = \"u:r:v_t:s0\"\n",
        );
        let c = Contexts::load(d.path());
        assert_eq!(c.kind_type("crun", true), Some("i_t"));
        // (a VM first: its init system is inside it)
        for vm in ["kata", "kata-runtime", "krun"] {
            assert_eq!(c.kind_type(vm, true), Some("v_t"), "{vm}");
        }
        assert_eq!(c.kind_type("runc", false), None);
    }
}
