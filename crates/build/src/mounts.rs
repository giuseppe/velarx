// SPDX-License-Identifier: Apache-2.0
//! The mounts of a RUN step as the request of its container says them
//! (`MountConfig`): binds of what the build made or of the context, tmpfs,
//! and the directories of an image.  The engine checks them as it checks
//! every mount of a request.

use velarx_proto::request::{ImageMountConfig, MountConfig, OverlayMountConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MountType {
    Bind,
    Tmpfs,
    /// A directory of an image (`source` is its id)
    Image,
}

/// `z` (shared) or `Z` (private)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelinuxRelabel {
    Shared,
    Private,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct VolumeMountOptions {
    pub read_only: bool,
    pub selinux_relabel: Option<SelinuxRelabel>,
    /// The word of the propagation (none: `rprivate`)
    pub propagation: Option<String>,
    /// `O`: an overlay with the source as its lower layer, its changes
    /// discarded
    pub overlay: bool,
    /// The options of the mount kept as given (`nosuid`...)
    pub extra: Vec<String>,
    /// Only this path of the source: of an image, or of a bind
    pub subpath: Option<String>,
    /// `bind`, not `rbind`
    pub non_recursive: bool,
    /// The options of a tmpfs (`size=`, `mode=`)
    pub tmpfs: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct MountSpec {
    pub mount_type: MountType,
    pub source: Option<String>,
    pub target: String,
    pub options: VolumeMountOptions,
}

/// Whether a word of the options of a mount is a propagation.
pub(crate) fn is_propagation(word: &str) -> bool {
    velarx_volspec_core::propagation(word.as_bytes()).is_some()
}

impl MountSpec {
    /// The mount of the request.
    pub(crate) fn to_mount_config(&self) -> MountConfig {
        let o = &self.options;
        let mut options = Vec::new();
        let (source, mount_type) = match self.mount_type {
            MountType::Tmpfs => {
                options.push(if o.read_only { "ro" } else { "rw" }.to_string());
                let given = || o.extra.iter().chain(&o.tmpfs);
                // (podman's defaults of a tmpfs)
                for (d, opposite) in [
                    ("nosuid", "suid"),
                    ("nodev", "dev"),
                    ("tmpcopyup", "notmpcopyup"),
                ] {
                    if !given().any(|e| e == d || e == opposite) {
                        options.push(d.to_string());
                    }
                }
                options.extend(given().filter(|e| *e != "notmpcopyup").cloned());
                ("tmpfs".to_string(), "tmpfs")
            }
            MountType::Bind | MountType::Image => {
                options.push(if o.non_recursive { "bind" } else { "rbind" }.to_string());
                options.push(if o.read_only || self.mount_type == MountType::Image {
                    "ro".to_string()
                } else {
                    "rw".to_string()
                });
                options.push(
                    o.propagation
                        .clone()
                        .unwrap_or_else(|| "rprivate".to_string()),
                );
                // (a device node of an image is not to open)
                if self.mount_type == MountType::Image
                    && !o.extra.iter().any(|e| e == "nodev" || e == "dev")
                {
                    options.push("nodev".to_string());
                }
                options.extend(o.extra.iter().cloned());
                let source = match self.mount_type {
                    MountType::Image => String::new(),
                    _ => self.source.clone().unwrap_or_default(),
                };
                (source, "bind")
            }
        };
        let image = (self.mount_type == MountType::Image).then(|| ImageMountConfig {
            image: self.source.clone().unwrap_or_default(),
            subpath: o.subpath.clone(),
            rw: false,
            digest: None,
        });
        MountConfig {
            source,
            target: self.target.clone(),
            mount_type: Some(mount_type.to_string()),
            options,
            image,
            // (of a bind: the engine looks it up beneath the source)
            subpath: (self.mount_type == MountType::Bind)
                .then(|| o.subpath.clone())
                .flatten(),
            relabel: o.selinux_relabel.map(|r| {
                match r {
                    SelinuxRelabel::Shared => "z",
                    SelinuxRelabel::Private => "Z",
                }
                .to_string()
            }),
            overlay: o.overlay.then(OverlayMountConfig::default),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bind_is_rbind_rprivate_and_an_image_read_only_without_devices() {
        let bind = MountSpec {
            mount_type: MountType::Bind,
            source: Some("/s".into()),
            target: "/t".into(),
            options: VolumeMountOptions {
                read_only: true,
                ..Default::default()
            },
        }
        .to_mount_config();
        assert_eq!((bind.source.as_str(), bind.target.as_str()), ("/s", "/t"));
        assert_eq!(bind.options, ["rbind", "ro", "rprivate"]);
        let image = MountSpec {
            mount_type: MountType::Image,
            source: Some("abc".into()),
            target: "/i".into(),
            options: VolumeMountOptions {
                subpath: Some("d".into()),
                ..Default::default()
            },
        }
        .to_mount_config();
        assert_eq!(image.source, "");
        assert_eq!(image.options, ["rbind", "ro", "rprivate", "nodev"]);
        let i = image.image.unwrap();
        assert_eq!((i.image.as_str(), i.subpath.as_deref()), ("abc", Some("d")));
    }

    #[test]
    fn a_tmpfs_has_podman_s_defaults_unless_its_options_say_otherwise() {
        let t = MountSpec {
            mount_type: MountType::Tmpfs,
            source: None,
            target: "/t".into(),
            options: VolumeMountOptions {
                extra: vec!["dev".into(), "exec".into()],
                tmpfs: vec!["size=1m".into()],
                ..Default::default()
            },
        }
        .to_mount_config();
        assert_eq!(t.source, "tmpfs");
        assert_eq!(
            t.options,
            ["rw", "nosuid", "tmpcopyup", "dev", "exec", "size=1m"]
        );
    }
}
