// SPDX-License-Identifier: Apache-2.0
//! The block IO classes of the node (CRI-O's `blockio_config_file`, the
//! `io.kubernetes.cri.blockio-class` annotation of containerd and CRI-O): a
//! JSON file names classes, and each class is the weight of the block IO
//! controller of a container and the weights and the limits of its devices,
//! which the engine writes as `io.weight` and `io.max` on cgroup v2.  The
//! file is read before the process confines itself.
//!
//! ```json
//! {"classes": {"slow": {"weight": 100, "devices": [
//!   {"path": "/dev/sda", "weight": 50, "read_bps": 1048576, "write_iops": 100}]}}}
//! ```

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;
use velarx_proto::request::{ResourceLimits, ThrottleDevice, WeightDevice};

/// The annotation, of a container or of its pod, that names the class.
pub const ANNOTATION: &str = "io.kubernetes.cri.blockio-class";

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    classes: BTreeMap<String, Class>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Class {
    /// The weight of the container (1 to 1000)
    weight: Option<u16>,
    #[serde(default)]
    devices: Vec<Device>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    path: String,
    /// The weight on this device (1 to 1000)
    weight: Option<u16>,
    /// Bytes or operations a second; none, no limit
    read_bps: Option<u64>,
    write_bps: Option<u64>,
    read_iops: Option<u64>,
    write_iops: Option<u64>,
}

/// The classes of the node's file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Classes(BTreeMap<String, Class>);

impl Classes {
    /// The classes of the JSON text `text`: a weight is from 1 to 1000, a
    /// device is an absolute path, and a limit is not 0.
    pub fn parse(text: &str) -> Result<Classes, String> {
        let file: File = serde_json::from_str(text).map_err(|e| e.to_string())?;
        for (name, class) in &file.classes {
            let weights = class
                .weight
                .iter()
                .chain(class.devices.iter().flat_map(|d| &d.weight));
            if weights.into_iter().any(|w| !(1..=1000).contains(w)) {
                return Err(format!("class {name:?}: a weight is from 1 to 1000"));
            }
            for d in &class.devices {
                if !d.path.starts_with('/') {
                    return Err(format!(
                        "class {name:?}: the device {:?} is not an absolute path",
                        d.path
                    ));
                }
                let limits = [d.read_bps, d.write_bps, d.read_iops, d.write_iops];
                if limits.contains(&Some(0)) {
                    return Err(format!("class {name:?}: a limit of {} is 0", d.path));
                }
            }
        }
        Ok(Classes(file.classes))
    }

    /// The classes of the file `path`.
    pub fn load(path: &Path) -> Result<Classes, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Classes::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Whether the node has no class.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The limits of the class `name`, added to `limits` of the container
    /// (what the kubelet asked for stays: the class gives the block IO
    /// settings it has none of).
    pub fn apply(&self, name: &str, limits: &mut ResourceLimits) -> Result<(), String> {
        let class = self.0.get(name).ok_or_else(|| {
            let known: Vec<_> = self.0.keys().map(String::as_str).collect();
            format!(
                "the block IO class {name:?} is not one of the node's ({})",
                known.join(", ")
            )
        })?;
        limits.blkio_weight = limits.blkio_weight.or(class.weight);
        for d in &class.devices {
            if let Some(weight) = d.weight {
                limits.blkio_weight_device.push(WeightDevice {
                    path: d.path.clone(),
                    weight,
                    device: None,
                });
            }
            let throttle = |list: &mut Vec<ThrottleDevice>, rate: Option<u64>| {
                list.extend(rate.map(|rate| ThrottleDevice {
                    path: d.path.clone(),
                    rate,
                }));
            };
            throttle(&mut limits.blkio_device_read_bps, d.read_bps);
            throttle(&mut limits.blkio_device_write_bps, d.write_bps);
            throttle(&mut limits.blkio_device_read_iops, d.read_iops);
            throttle(&mut limits.blkio_device_write_iops, d.write_iops);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"{"classes": {"slow": {"weight": 100, "devices": [
        {"path": "/dev/sda", "weight": 50, "read_bps": 1048576, "write_iops": 100}]},
        "plain": {}}}"#;

    #[test]
    fn a_class_is_the_weights_and_limits_of_a_container() {
        let classes = Classes::parse(FILE).unwrap();
        let mut limits = ResourceLimits::default();
        classes.apply("slow", &mut limits).unwrap();
        assert_eq!(limits.blkio_weight, Some(100));
        assert_eq!(limits.blkio_weight_device[0].path, "/dev/sda");
        assert_eq!(limits.blkio_weight_device[0].weight, 50);
        assert_eq!(limits.blkio_device_read_bps[0].rate, 1048576);
        assert!(limits.blkio_device_write_bps.is_empty());
        assert_eq!(limits.blkio_device_write_iops[0].rate, 100);
        // what the container has stays
        let mut own = ResourceLimits {
            blkio_weight: Some(7),
            ..Default::default()
        };
        classes.apply("plain", &mut own).unwrap();
        classes.apply("slow", &mut own).unwrap();
        assert_eq!(own.blkio_weight, Some(7));
    }

    #[test]
    fn a_class_that_is_not_there_names_those_that_are() {
        let e = Classes::parse(FILE)
            .unwrap()
            .apply("fast", &mut ResourceLimits::default());
        let e = e.unwrap_err();
        assert!(e.contains("\"fast\"") && e.contains("plain, slow"), "{e}");
        let e = Classes::default().apply("fast", &mut ResourceLimits::default());
        assert!(e.unwrap_err().contains("is not one of the node's"));
    }

    #[test]
    fn a_file_that_makes_no_sense_is_refused() {
        for (bad, why) in [
            (r#"{"classes": {"a": {"weight": 0}}}"#, "from 1 to 1000"),
            (
                r#"{"classes": {"a": {"devices": [{"path": "sda", "weight": 5}]}}}"#,
                "absolute",
            ),
            (
                r#"{"classes": {"a": {"devices": [{"path": "/dev/sda", "read_bps": 0}]}}}"#,
                "is 0",
            ),
            (r#"{"classes": {"a": {"speed": 1}}}"#, "unknown field"),
            (r#"{"class": {}}"#, "unknown field"),
        ] {
            let e = Classes::parse(bad).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }
}
