// SPDX-License-Identifier: Apache-2.0
//! The mounts the runtime is given for a `MountSpec`.

use super::{MountSpec, MountType, SelinuxRelabel, VolumeError, VolumeResult};
use crate::container::{ImageMountConfig, MountConfig};
use serde::{Deserialize, Serialize};
use std::path::Path;

impl MountSpec {
    /// The OCI mount and the engine's own options for it.
    pub fn to_mount_config(&self, volumes_dir: &Path) -> VolumeResult<MountConfig> {
        let oci = self.to_oci_mount(volumes_dir)?;
        let named = match (&self.mount_type, &self.source) {
            (MountType::Volume, Some(name)) => Some(name.clone()),
            _ => None,
        };
        let image = (self.mount_type == MountType::Image).then(|| ImageMountConfig {
            image: self.source.clone().unwrap_or_default(),
            subpath: self.options.subpath.clone(),
            rw: self.options.image_rw,
            digest: None,
        });
        let o = &self.options;
        Ok(MountConfig {
            source: if image.is_some() {
                String::new()
            } else {
                oci.source
            },
            target: oci.destination,
            mount_type: Some(oci.mount_type),
            options: oci.options,
            volume: named,
            subpath: if image.is_some() {
                None
            } else {
                o.subpath.clone()
            },
            image,
            chown: o.chown,
            nocopy: o.nocopy,
            relabel: o.selinux_relabel.as_ref().map(|r| {
                match r {
                    SelinuxRelabel::Shared => "z",
                    SelinuxRelabel::Private => "Z",
                }
                .to_string()
            }),
            idmap: o.idmap.clone(),
            uid_mappings: Vec::new(),
            gid_mappings: Vec::new(),
            overlay: o.overlay.then(|| crate::container::OverlayMountConfig {
                upperdir: o.upperdir.clone(),
                workdir: o.workdir.clone(),
                ..Default::default()
            }),
            subpath_root: None,
            subpath_via: None,
            secret_owner: None,
            engine: false,
            artifact_volume: None,
        })
    }

    /// Convert to OCI mount specification
    pub fn to_oci_mount(&self, volumes_dir: &Path) -> VolumeResult<OciMount> {
        let source = match (&self.mount_type, &self.source) {
            (MountType::Bind, Some(src)) => src.clone(),
            (MountType::Volume, Some(name)) => volumes_dir.join(name).to_string_lossy().to_string(),
            (MountType::Volume, None) => String::new(),
            (MountType::Tmpfs, _) => "tmpfs".to_string(),
            (MountType::Ramfs, _) => "ramfs".to_string(),
            (MountType::Device, Some(src)) => src.clone(),
            (MountType::Device, None) => "devpts".to_string(),
            (MountType::Image, Some(src)) => src.clone(),
            _ => return Err(VolumeError::Parse("Invalid mount source".to_string())),
        };

        let mount_type = match self.mount_type {
            MountType::Bind | MountType::Volume => "bind",
            MountType::Tmpfs => "tmpfs",
            MountType::Ramfs => "ramfs",
            MountType::Device => "devpts",
            MountType::Image => "bind",
        };

        let mut options = Vec::new();

        if self.mount_type == MountType::Tmpfs {
            options.push(if self.options.read_only { "ro" } else { "rw" }.to_string());
            let given = || self.options.extra.iter().chain(&self.options.tmpfs);
            // The defaults of podman for a tmpfs: it starts with what the
            // image has there.
            for (d, opposite) in [
                ("nosuid", "suid"),
                ("nodev", "dev"),
                ("tmpcopyup", "notmpcopyup"),
            ] {
                if !given().any(|e| e == d || e == opposite) {
                    options.push(d.to_string());
                }
            }
            // (`notmpcopyup` is no option of the runtime: it only drops
            // that copy)
            options.extend(given().filter(|e| *e != "notmpcopyup").cloned());
            return Ok(OciMount {
                destination: self.target.clone(),
                source,
                mount_type: mount_type.to_string(),
                options,
            });
        }

        // a devpts mount has the options it is given (uid, gid, mode,
        // ptmxmode, newinstance, max), as podman's
        if self.mount_type == MountType::Device {
            options.extend(self.options.tmpfs.iter().cloned());
            options.extend(self.options.extra.iter().cloned());
            return Ok(OciMount {
                destination: self.target.clone(),
                source,
                mount_type: mount_type.to_string(),
                options,
            });
        }

        if self.mount_type == MountType::Ramfs {
            options.push(if self.options.read_only { "ro" } else { "rw" }.to_string());
            options.extend(self.options.extra.iter().cloned());
            return Ok(OciMount {
                destination: self.target.clone(),
                source,
                mount_type: mount_type.to_string(),
                options,
            });
        }

        if matches!(
            self.mount_type,
            MountType::Bind | MountType::Volume | MountType::Image
        ) {
            options.push(
                if self.options.non_recursive {
                    "bind"
                } else {
                    "rbind"
                }
                .to_string(),
            );
        }

        if self.options.read_only || self.mount_type == MountType::Image && !self.options.image_rw {
            options.push("ro".to_string());
        } else {
            options.push("rw".to_string());
        }

        options.push(self.options.propagation.as_str().to_string());
        // A volume is mounted nosuid and nodev unless the options say suid
        // or dev, as podman's (a bind mount keeps what its host file system
        // has)
        if self.mount_type == MountType::Volume {
            for (d, opposite) in [("nosuid", "suid"), ("nodev", "dev")] {
                if !self.options.extra.iter().any(|e| e == d || e == opposite) {
                    options.push(d.to_string());
                }
            }
        }
        // An image mount is nodev unless the options say dev: a device node
        // of an image is not to open (the runtime clears the flags the
        // monitor mounted it with, unless the spec says them)
        if self.mount_type == MountType::Image
            && !self
                .options
                .extra
                .iter()
                .any(|e| e == "nodev" || e == "dev")
        {
            options.push("nodev".to_string());
        }
        options.extend(self.options.extra.iter().cloned());

        Ok(OciMount {
            destination: self.target.clone(),
            source,
            mount_type: mount_type.to_string(),
            options,
        })
    }
}

/// OCI mount specification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciMount {
    pub destination: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(rename = "type")]
    pub mount_type: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub options: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn volume(arg: &str) -> MountSpec {
        MountSpec::parse_volume_arg(arg).unwrap()
    }

    fn mount(arg: &str) -> MountSpec {
        MountSpec::parse_mount_arg(arg).unwrap()
    }

    #[test]
    fn a_volume_is_mounted_nosuid_and_nodev() {
        let opts = |m: MountSpec| m.to_oci_mount(Path::new("/v")).unwrap().options;
        let has = |o: &[String], w: &str| o.iter().any(|x| x == w);
        for m in [
            volume("v:/x"),
            volume("/anon"),
            mount("type=volume,source=v,target=/x"),
        ] {
            let o = opts(m);
            assert!(has(&o, "nosuid") && has(&o, "nodev"), "{o:?}");
        }
        // suid and dev ask for them
        let o = opts(volume("v:/x:suid,dev"));
        assert!(!has(&o, "nosuid") && !has(&o, "nodev"), "{o:?}");
        let o = opts(volume("v:/x:suid"));
        assert!(!has(&o, "nosuid") && has(&o, "nodev"), "{o:?}");
        // a bind mount keeps the flags of its host file system
        let o = opts(volume("/h:/x"));
        assert!(!has(&o, "nosuid") && !has(&o, "nodev"), "{o:?}");
    }

    #[test]
    fn an_image_mount_is_nodev() {
        let opts = |m: MountSpec| m.to_oci_mount(Path::new("/v")).unwrap().options;
        let has = |o: &[String], w: &str| o.iter().any(|x| x == w);
        let o = opts(mount("type=image,source=img,target=/x"));
        assert!(
            has(&o, "nodev") && has(&o, "ro") && !has(&o, "nosuid"),
            "{o:?}"
        );
        let o = opts(mount("type=image,source=img,target=/x,dev"));
        assert!(!has(&o, "nodev"), "{o:?}");
    }

    #[test]
    fn a_devpts_mount_has_the_options_it_is_given() {
        let o = mount("type=devpts,destination=/dev/pts2,mode=620,gid=5,ptmxmode=666,newinstance")
            .to_oci_mount(Path::new("/v"))
            .unwrap();
        assert_eq!(
            (
                o.mount_type.as_str(),
                o.source.as_str(),
                o.destination.as_str()
            ),
            ("devpts", "devpts", "/dev/pts2")
        );
        assert_eq!(
            o.options,
            ["mode=620", "gid=5", "ptmxmode=666", "newinstance"]
        );
        assert!(MountSpec::parse_mount_arg("type=bind,src=/h,dst=/x,gid=5").is_err());
        assert!(MountSpec::parse_mount_arg("type=devpts,dst=/x,bogus=1").is_err());
        for bad in ["ro", "src=x", "readonly", "bind-propagation=shared"] {
            let e = MountSpec::parse_mount_arg(&format!("type=devpts,dst=/x,{bad}")).unwrap_err();
            assert!(e.to_string().contains("for a devpts mount"), "{bad}: {e}");
        }
        assert!(MountSpec::parse_mount_arg("type=devpts").is_err());
    }

    #[test]
    fn test_mount_config() {
        let c = volume("v:/data:ro,U,nocopy,z")
            .to_mount_config(Path::new("/vols"))
            .unwrap();
        assert_eq!((c.target.as_str(), c.source.as_str()), ("/data", "/vols/v"));
        assert_eq!(c.volume.as_deref(), Some("v"));
        assert!(c.chown && c.nocopy);
        assert_eq!(c.relabel.as_deref(), Some("z"));
        assert_eq!(c.options, ["rbind", "ro", "rprivate", "nosuid", "nodev"]);
        let c = volume("/h:/data:idmap")
            .to_mount_config(Path::new("/vols"))
            .unwrap();
        assert_eq!(c.idmap.as_deref(), Some("idmap"));
        assert!(c.volume.is_none());
        let c = mount("type=image,source=alpine,target=/i,subpath=/etc")
            .to_mount_config(Path::new("/vols"))
            .unwrap();
        assert_eq!(c.options, ["rbind", "ro", "rprivate", "nodev"]);
        let i = c.image.unwrap();
        assert_eq!(
            (i.image.as_str(), i.subpath.as_deref(), i.rw),
            ("alpine", Some("/etc"), false)
        );
        assert!(c.subpath.is_none());
        let c = mount("type=volume,source=v,target=/i,subpath=sub")
            .to_mount_config(Path::new("/vols"))
            .unwrap();
        assert_eq!(c.subpath.as_deref(), Some("sub"));
        let c = MountSpec::bind("/h", "/i", &[], Some("sub"))
            .unwrap()
            .to_mount_config(Path::new("/vols"))
            .unwrap();
        assert_eq!(
            (c.source.as_str(), c.subpath.as_deref(), c.volume.as_deref()),
            ("/h", Some("sub"), None)
        );
        // the sub path of a bind mount is checked as that of a volume, and
        // takes no `U` (nothing would give it to the user)
        let bind = |o: &[&str], sub: &str| {
            let o: Vec<String> = o.iter().map(|s| s.to_string()).collect();
            MountSpec::bind("/h", "/i", &o, Some(sub))
        };
        assert!(bind(&[], "../x").is_err());
        assert!(bind(&[], "").is_err());
        assert!(bind(&["U"], "x").is_err());
        let o = volume("/s:/d:ro").to_oci_mount(Path::new("/v")).unwrap();
        assert_eq!(
            (
                o.source.as_str(),
                o.destination.as_str(),
                o.mount_type.as_str()
            ),
            ("/s", "/d", "bind")
        );
    }
}
