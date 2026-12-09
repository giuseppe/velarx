// SPDX-License-Identifier: Apache-2.0
//! The options of a volume created through the local driver.

use super::{VolumeError, VolumeResult};
use std::collections::HashMap;

/// What a volume created through the local driver asks to be mounted.
#[derive(Debug, PartialEq, Eq)]
pub struct VolumeMount {
    pub fstype: String,
    pub device: String,
    pub flags: Vec<String>,
    pub data: String,
}

/// The options of the local driver that podman accepts.
const LOCAL_OPTIONS: &[&str] = &[
    "type", "device", "o", "uid", "gid", "size", "inodes", "noquota", "copy", "nocopy",
];

/// The owner of a local volume: the `uid`/`gid` options, or `uid=`/`gid=`
/// in its `o` option (podman takes both).
pub fn local_volume_owner(options: &HashMap<String, String>, key: &str) -> Option<u32> {
    let get = |k: &str| {
        options
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.as_str())
    };
    get(key).and_then(|v| v.parse().ok()).or_else(|| {
        get("o")?
            .split(',')
            .find_map(|o| o.strip_prefix(key)?.strip_prefix('='))
            .and_then(|v| v.parse().ok())
    })
}

/// Check the options of a local volume and what mounting it takes: `None` for
/// a plain directory.
pub fn local_volume_mount(options: &HashMap<String, String>) -> VolumeResult<Option<VolumeMount>> {
    for k in options.keys() {
        if !LOCAL_OPTIONS.contains(&k.to_lowercase().as_str()) {
            return Err(VolumeError::Parse(format!(
                "invalid mount option {k} for driver 'local'"
            )));
        }
    }
    let get = |k: &str| {
        options
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.as_str())
    };
    for k in ["uid", "gid"] {
        if let Some(v) = get(k) {
            v.parse::<u32>()
                .map_err(|_| VolumeError::Parse(format!("invalid {k} `{v}`")))?;
        }
    }
    // uid= and gid= in `o` are the owner of the volume, not mount options.
    let mount_opts: Vec<&str> = get("o")
        .unwrap_or("")
        .split(',')
        .filter(|o| !o.is_empty())
        .filter(|o| {
            let Some((k, v)) = o.split_once('=') else {
                return true;
            };
            !(matches!(k, "uid" | "gid") && v.parse::<u32>().is_ok())
        })
        .collect();
    for o in get("o").unwrap_or("").split(',') {
        if let Some((k @ ("uid" | "gid"), v)) = o.split_once('=') {
            v.parse::<u32>()
                .map_err(|_| VolumeError::Parse(format!("invalid {k} `{v}`")))?;
        }
    }
    let fstype = get("type").unwrap_or("");
    let device = get("device").unwrap_or("");
    let size = get("size");
    if (size.is_some() || get("inodes").is_some()) && fstype != "tmpfs" {
        return Err(VolumeError::Parse(
            "volume options size and inodes need a tmpfs volume: quotas are not supported".into(),
        ));
    }
    if fstype.is_empty() && device.is_empty() && mount_opts.is_empty() {
        return Ok(None);
    }
    let mut flags = Vec::new();
    let mut data = Vec::new();
    // A mounted file system gets them too (the owner of a tmpfs root).
    for o in get("o").unwrap_or("").split(',').filter(|o| !o.is_empty()) {
        match o {
            "ro" | "rw" | "nosuid" | "suid" | "nodev" | "dev" | "noexec" | "exec" | "noatime"
            | "relatime" | "sync" | "dirsync" | "bind" | "rbind" => flags.push(o.to_string()),
            // Everything else is for the file system.
            _ => data.push(o.to_string()),
        }
    }
    if let Some(s) = size {
        data.push(format!("size={s}"));
    }
    let bind = flags.iter().any(|f| f == "bind" || f == "rbind") || fstype == "bind";
    if fstype.is_empty() && !bind {
        return Err(VolumeError::Parse(
            "a volume with mount options needs a type, or the bind option".into(),
        ));
    }
    if fstype != "tmpfs" && device.is_empty() {
        return Err(VolumeError::Parse(
            "a volume that is not a tmpfs needs a device".into(),
        ));
    }
    if bind && !device.starts_with('/') {
        return Err(VolumeError::Parse(
            "the device of a bind volume is an absolute path".into(),
        ));
    }
    Ok(Some(VolumeMount {
        fstype: if bind {
            "bind".into()
        } else {
            fstype.to_string()
        },
        device: if device.is_empty() {
            "tmpfs".into()
        } else {
            device.to_string()
        },
        flags,
        data: data.join(","),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_local_volume_options() {
        let o = |kv: &[(&str, &str)]| {
            local_volume_mount(
                &kv.iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            )
        };
        assert_eq!(o(&[]).unwrap(), None);
        assert_eq!(o(&[("uid", "1000"), ("gid", "100")]).unwrap(), None);
        let m = o(&[
            ("type", "tmpfs"),
            ("device", "tmpfs"),
            ("o", "nosuid,size=1m,mode=700"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            (m.fstype.as_str(), m.flags.as_slice(), m.data.as_str()),
            ("tmpfs", &["nosuid".to_string()][..], "size=1m,mode=700")
        );
        let m = o(&[("type", "tmpfs"), ("size", "10m")]).unwrap().unwrap();
        assert_eq!((m.device.as_str(), m.data.as_str()), ("tmpfs", "size=10m"));
        let m = o(&[("type", "bind"), ("device", "/srv/x"), ("o", "ro")])
            .unwrap()
            .unwrap();
        assert_eq!((m.fstype.as_str(), m.device.as_str()), ("bind", "/srv/x"));
        let m = o(&[("device", "/srv/x"), ("o", "bind")]).unwrap().unwrap();
        assert_eq!(m.fstype, "bind");
        for bad in [
            vec![("bogus", "1")],
            vec![("uid", "x")],
            vec![("type", "ext4")],
            vec![("type", "ext4"), ("size", "1m"), ("device", "/dev/x")],
            vec![("o", "ro")],
            vec![("type", "bind"), ("device", "rel")],
            vec![("inodes", "10")],
            vec![("o", "uid=x")],
        ] {
            assert!(o(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn test_owner_in_the_o_option_is_not_a_mount() {
        let opts = |v: &[(&str, &str)]| -> HashMap<String, String> {
            v.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        // podman: `--opt o=uid=1000,gid=1000` only sets the owner.
        let m = opts(&[("o", "uid=1000,gid=100"), ("copy", "")]);
        assert!(local_volume_mount(&m).unwrap().is_none());
        assert_eq!(local_volume_owner(&m, "uid"), Some(1000));
        assert_eq!(local_volume_owner(&m, "gid"), Some(100));
        // The plain options win.
        let m = opts(&[("uid", "5"), ("o", "uid=1000")]);
        assert_eq!(local_volume_owner(&m, "uid"), Some(5));
        assert_eq!(local_volume_owner(&m, "gid"), None);
        // With a type they are passed to the file system as well.
        let m = local_volume_mount(&opts(&[("type", "tmpfs"), ("o", "uid=1000,size=1m")]))
            .unwrap()
            .unwrap();
        assert!(
            m.data.contains("uid=1000") && m.data.contains("size=1m"),
            "{m:?}"
        );
    }
}
