// SPDX-License-Identifier: Apache-2.0
//! What a refused update of a running container gives back.  The runtime
//! writes the files of the cgroup one by one and stops at the one the
//! kernel refuses: those before it stay written.  Before an update the
//! files it writes are read; after a refusal each one is written again
//! with what it had, one runtime call each, so that a file that cannot be
//! given back (one whose read-back is not what it takes) is logged and the
//! others are still restored.
//!
//! A file with a line per device (`io.max`, `io.weight`) is not rewritten
//! whole: the lines of the devices the update names are (the line it had,
//! or the default for a device it added), the others are as they were.

use serde_json::Value;
use std::collections::BTreeMap;

/// The line of `io.max` that has no limit.
const NO_THROTTLE: &str = "rbps=max wbps=max riops=max wiops=max";

/// The files to read before the update `patch` (the parts of
/// `linux.resources` it changes) writes them: the `unified` ones, those of
/// its limits, and those with a line per device when it names devices.
pub(super) fn files_to_read(patch: &Value) -> Vec<String> {
    let mut files: Vec<String> = patch["unified"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(file, _)| file.clone())
        .collect();
    files.extend(
        super::lifecycle::files_of_limits(patch)
            .iter()
            .map(|f| f.to_string()),
    );
    if !devices_of(patch).is_empty() {
        files.extend(["io.max", "io.bfq.weight", "io.weight"].map(String::from));
    }
    files.sort();
    files.dedup();
    files
}

/// The numbers of a device as a line of an `io` file writes it,
/// `MAJOR:MINOR` (the kernel reads decimals: `07:00` is `7:0`).
pub(super) fn parse_device(token: &str) -> Option<(u64, u64)> {
    let (major, minor) = token.split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// A device the update writes a line for: in the file (`io.max`,
/// `io.weight` or `io.bfq.weight`), with the fields of the line it sets
/// (`rbps` of a read rate, ...; none for a weight).
struct Named {
    file: &'static str,
    device: (u64, u64),
    fields: Vec<String>,
}

/// The devices the update writes a line for.  A weight of a device the
/// plain way is for either file of weights: the runtime writes the one the
/// cgroup has.
fn devices_of(patch: &Value) -> Vec<Named> {
    let mut named: BTreeMap<(&'static str, (u64, u64)), Vec<String>> = BTreeMap::new();
    for (key, files, field) in [
        ("weightDevice", &["io.bfq.weight", "io.weight"][..], ""),
        ("throttleReadBpsDevice", &["io.max"][..], "rbps"),
        ("throttleWriteBpsDevice", &["io.max"][..], "wbps"),
        ("throttleReadIOPSDevice", &["io.max"][..], "riops"),
        ("throttleWriteIOPSDevice", &["io.max"][..], "wiops"),
    ] {
        for d in patch["blockIO"][key].as_array().into_iter().flatten() {
            if let (Some(major), Some(minor)) = (d["major"].as_u64(), d["minor"].as_u64()) {
                for file in files {
                    let fields = named.entry((*file, (major, minor))).or_default();
                    if !field.is_empty() {
                        fields.push(field.to_string());
                    }
                }
            }
        }
    }
    for (key, value) in patch["unified"].as_object().into_iter().flatten() {
        let file = match key.as_str() {
            "io.max" => "io.max",
            "io.weight" => "io.weight",
            "io.bfq.weight" => "io.bfq.weight",
            _ => continue,
        };
        let mut words = value.as_str().unwrap_or("").split_whitespace();
        if let Some(device) = words.next().and_then(parse_device) {
            let fields = named.entry((file, device)).or_default();
            fields.extend(
                words
                    .filter_map(|w| w.split_once('='))
                    .map(|(k, _)| k.to_string()),
            );
        }
    }
    named
        .into_iter()
        .map(|((file, device), fields)| Named {
            file,
            device,
            fields,
        })
        .collect()
}

/// The `unified` entry `file` an update gives, with `old`, what is stored of
/// it: the fields of a line of `io.max` for the same device that the update
/// does not set stay, those it sets win; any other entry is the update's.
pub(super) fn merge_line(file: &str, old: Option<&str>, new: &str) -> String {
    let Some(old) = old.filter(|_| file == "io.max") else {
        return new.to_string();
    };
    let (mut before, mut now) = (old.split_whitespace(), new.split_whitespace());
    let (Some(old_device), Some(device)) = (before.next(), now.next()) else {
        return new.to_string();
    };
    let Some((major, minor)) =
        parse_device(device).filter(|d| parse_device(old_device) == Some(*d))
    else {
        return new.to_string();
    };
    let given: Vec<&str> = now.collect();
    let key = |w: &str| {
        w.split_once('=')
            .map_or(w.to_string(), |(k, _)| k.to_string())
    };
    let numbers = format!("{major}:{minor}");
    let mut line = vec![numbers.as_str()];
    line.extend(before.filter(|w| !given.iter().any(|g| key(g) == key(w))));
    line.extend(given.iter().copied());
    line.join(" ")
}

/// What stays of the line `held` of the `unified` file `file` of the bundle
/// (or of what is stored of it) when the update sets the limits of a
/// device: a weight is one value, which the update replaces; of an `io.max`
/// line the fields the update sets go, and the others stay while there are
/// any.  `None` is the entry gone.
pub(super) fn without_named(patch: &Value, file: &str, held: &str) -> Option<String> {
    let mut words = held.split_whitespace();
    let first = words.next().unwrap_or("");
    let Some(device) = parse_device(first) else {
        return Some(held.to_string());
    };
    let devices = devices_of(patch);
    let named: Vec<&Named> = devices
        .iter()
        .filter(|n| n.file == file && n.device == device)
        .collect();
    if named.is_empty() {
        return Some(held.to_string());
    }
    if file != "io.max" {
        return None;
    }
    let rest: Vec<&str> = words
        .filter(|w| {
            let key = w.split_once('=').map_or(*w, |(k, _)| k);
            !named.iter().any(|n| n.fields.iter().any(|f| f == key))
        })
        .collect();
    (!rest.is_empty()).then(|| format!("{first} {}", rest.join(" ")))
}

/// The writes that give the cgroup back what `now` (the files read before
/// the update `patch`) had: the file and the value to write.
pub(super) fn steps(patch: &Value, now: &BTreeMap<String, String>) -> Vec<(String, String)> {
    let devices = devices_of(patch);
    let mut out = Vec::new();
    for (file, text) in now {
        if !file.starts_with("io.") {
            // (the partition reads as `root invalid (reason)`: it is written
            // as the word)
            let value = match file.as_str() {
                "cpuset.cpus.partition" => text.split_whitespace().next().unwrap_or(""),
                _ => text.as_str(),
            };
            out.push((file.clone(), value.to_string()));
            continue;
        }
        // (a file of lines: the default weight, and the lines of the devices
        // the update names)
        for line in text.lines() {
            let token = line.split_whitespace().next().unwrap_or("");
            let device = parse_device(token);
            let named = devices
                .iter()
                .any(|n| n.file == file && Some(n.device) == device);
            if named || (file.contains("weight") && token == "default") {
                out.push((file.clone(), line.to_string()));
            }
        }
    }
    // a device the file had no line for: the default gives it up
    for n in &devices {
        let Some(text) = now.get(n.file) else {
            continue;
        };
        let had = text
            .lines()
            .any(|l| l.split_whitespace().next().and_then(parse_device) == Some(n.device));
        if !had {
            let (major, minor) = n.device;
            let line = if n.file == "io.max" {
                format!("{major}:{minor} {NO_THROTTLE}")
            } else {
                format!("{major}:{minor} default")
            };
            out.push((n.file.to_string(), line));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn now(files: &[(&str, &str)]) -> BTreeMap<String, String> {
        files
            .iter()
            .map(|(f, v)| (f.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn the_limits_an_update_sets_are_read_and_given_back_whatever_they_were() {
        let patch = json!({
            "memory": {"limit": 1},
            "cpu": {"quota": 2, "cpus": "0"},
            "unified": {"pids.max": "bogus"},
        });
        assert_eq!(
            files_to_read(&patch),
            ["cpu.max", "cpuset.cpus", "memory.max", "pids.max"]
        );
        // (a file that was empty has the empty value back)
        let before = now(&[
            ("cpu.max", "max 100000"),
            ("cpuset.cpus", ""),
            ("memory.max", "max"),
            ("pids.max", "max"),
        ]);
        assert_eq!(
            steps(&patch, &before),
            [
                ("cpu.max".into(), "max 100000".into()),
                ("cpuset.cpus".into(), "".into()),
                ("memory.max".into(), "max".into()),
                ("pids.max".into(), "max".into()),
            ]
        );
    }

    #[test]
    fn a_read_back_that_is_not_a_value_is_the_word_of_it() {
        let patch = json!({"unified": {"cpuset.cpus.partition": "root"}});
        let before = now(&[("cpuset.cpus.partition", "root invalid (empty cpuset)")]);
        assert_eq!(
            steps(&patch, &before),
            [("cpuset.cpus.partition".into(), "root".into())]
        );
    }

    #[test]
    fn the_lines_of_the_devices_an_update_names_go_back_and_the_others_stay() {
        let patch = json!({"blockIO": {
            "weightDevice": [{"major": 8, "minor": 0, "weight": 50}, {"major": 8, "minor": 16, "weight": 60}],
            "throttleReadBpsDevice": [{"major": 8, "minor": 0, "rate": 1}],
            "weight": 100,
        }});
        let before = now(&[
            ("io.max", "8:32 rbps=5 wbps=max riops=max wiops=max"),
            ("io.weight", "default 100\n8:0 70\n8:48 90"),
        ]);
        let steps = steps(&patch, &before);
        // (8:0 had a weight, 8:16 had none, 8:32 and 8:48 are not the
        // update's, the throttle of 8:0 was none)
        assert_eq!(
            steps,
            [
                ("io.weight".to_string(), "default 100".to_string()),
                ("io.weight".to_string(), "8:0 70".to_string()),
                ("io.max".to_string(), format!("8:0 {NO_THROTTLE}")),
                ("io.weight".to_string(), "8:16 default".to_string()),
            ]
        );
    }

    #[test]
    fn a_device_line_of_the_unified_files_goes_back_as_well() {
        let patch = json!({"unified": {"io.max": "8:0 rbps=1", "io.bfq.weight": "8:0 5"}});
        let before = now(&[("io.max", ""), ("io.bfq.weight", "default 100")]);
        assert_eq!(
            steps(&patch, &before),
            [
                ("io.bfq.weight".to_string(), "default 100".to_string()),
                ("io.bfq.weight".to_string(), "8:0 default".to_string()),
                ("io.max".to_string(), format!("8:0 {NO_THROTTLE}")),
            ]
        );
    }

    #[test]
    fn the_file_of_weights_the_update_wrote_is_the_one_that_is_reset() {
        // (both files of weights, and a line of the other one: it stays)
        let patch = json!({"unified": {"io.weight": "8:0 50"}});
        let before = now(&[
            ("io.bfq.weight", "default 100\n8:0 70"),
            ("io.weight", "default 100"),
        ]);
        assert_eq!(
            steps(&patch, &before),
            [
                ("io.bfq.weight".to_string(), "default 100".to_string()),
                ("io.weight".to_string(), "default 100".to_string()),
                ("io.weight".to_string(), "8:0 default".to_string()),
            ]
        );
        // a weight of a device the plain way is for the file the cgroup has
        let patch = json!({"blockIO": {"weightDevice": [{"major": 8, "minor": 0, "weight": 5}]}});
        let before = now(&[("io.weight", "default 100")]);
        assert_eq!(
            steps(&patch, &before),
            [
                ("io.weight".to_string(), "default 100".to_string()),
                ("io.weight".to_string(), "8:0 default".to_string()),
            ]
        );
    }

    #[test]
    fn an_update_takes_out_of_a_line_of_io_max_the_fields_it_sets() {
        let write =
            json!({"blockIO": {"throttleWriteBpsDevice": [{"major": 7, "minor": 0, "rate": 9}]}});
        // one field of the update, the line keeps the others
        assert_eq!(
            without_named(&write, "io.max", "7:0 rbps=5000000").as_deref(),
            Some("7:0 rbps=5000000")
        );
        assert_eq!(
            without_named(&write, "io.max", "7:0 rbps=5000000 wbps=3").as_deref(),
            Some("7:0 rbps=5000000")
        );
        // several fields of the update; nothing is left: the entry goes
        let both = json!({"blockIO": {
            "throttleWriteBpsDevice": [{"major": 7, "minor": 0, "rate": 9}],
            "throttleReadBpsDevice": [{"major": 7, "minor": 0, "rate": 9}],
        }});
        assert_eq!(
            without_named(&both, "io.max", "7:0 rbps=5 wbps=3 riops=2").as_deref(),
            Some("7:0 riops=2")
        );
        assert_eq!(without_named(&both, "io.max", "7:0 rbps=5 wbps=3"), None);
        // another device, or a file of the other kind, is not touched
        assert_eq!(
            without_named(&both, "io.max", "8:0 rbps=5").as_deref(),
            Some("8:0 rbps=5")
        );
        assert_eq!(
            without_named(&both, "io.weight", "7:0 50").as_deref(),
            Some("7:0 50")
        );
        // a weight is one value
        let weight = json!({"blockIO": {"weightDevice": [{"major": 7, "minor": 0, "weight": 9}]}});
        assert_eq!(without_named(&weight, "io.weight", "7:0 50"), None);
        assert_eq!(without_named(&weight, "io.bfq.weight", "7:0 50"), None);
    }

    #[test]
    fn a_device_is_its_numbers_whatever_the_spelling() {
        let write =
            json!({"blockIO": {"throttleReadBpsDevice": [{"major": 7, "minor": 0, "rate": 9}]}});
        assert_eq!(without_named(&write, "io.max", "07:00 rbps=5"), None);
        assert_eq!(parse_device("07:00"), Some((7, 0)));
        assert_eq!(parse_device("default"), None);
        let patch = json!({"unified": {"io.max": "08:00 rbps=1"}});
        let before = now(&[("io.max", "")]);
        assert_eq!(
            steps(&patch, &before),
            [("io.max".to_string(), format!("8:0 {NO_THROTTLE}"))]
        );
        let before = now(&[("io.max", "8:0 rbps=7 wbps=max riops=max wiops=max")]);
        assert_eq!(
            steps(&patch, &before),
            [(
                "io.max".to_string(),
                "8:0 rbps=7 wbps=max riops=max wiops=max".to_string()
            )]
        );
        let before = now(&[("io.max", "08:00 rbps=7")]);
        assert_eq!(steps(&patch, &before).len(), 1);
    }

    #[test]
    fn a_line_of_a_device_the_update_gives_is_merged_with_the_stored_one() {
        // (the fields it sets win, the others of the stored line stay)
        assert_eq!(
            merge_line("io.max", Some("7:0 rbps=5"), "7:0 wbps=1"),
            "7:0 rbps=5 wbps=1"
        );
        assert_eq!(
            merge_line("io.max", Some("07:00 rbps=5 wbps=2"), "7:0 wbps=1"),
            "7:0 rbps=5 wbps=1"
        );
        // another device, a file of one value, nothing stored: the update's
        assert_eq!(
            merge_line("io.max", Some("8:0 rbps=5"), "7:0 wbps=1"),
            "7:0 wbps=1"
        );
        assert_eq!(merge_line("io.weight", Some("7:0 5"), "7:0 9"), "7:0 9");
        assert_eq!(merge_line("io.max", None, "7:0 wbps=1"), "7:0 wbps=1");
    }
}
