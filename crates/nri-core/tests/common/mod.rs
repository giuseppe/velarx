// SPDX-License-Identifier: Apache-2.0
//! Short ways to write the adjustments of the tests.
#![allow(dead_code, reason = "each test file uses some of the helpers")]

use velarx_nri_core::*;

pub fn kv(k: &str, v: &str) -> KeyValue {
    KeyValue::new(k, v)
}

pub fn set(k: &str, v: &str) -> Edit<KeyValue> {
    Edit::Set(kv(k, v))
}

pub fn gone<V>(k: &str) -> Edit<V> {
    Edit::Remove(k.into())
}

pub fn mount(dest: &str) -> Mount {
    Mount {
        destination: dest.into(),
        kind: "bind".into(),
        source: "/host".into(),
        options: vec!["rbind".into()],
    }
}

pub fn dev(path: &str, kind: &str) -> Device {
    Device {
        path: path.into(),
        kind: kind.into(),
        major: 1,
        minor: 3,
        ..Default::default()
    }
}

pub fn annotation(k: &str, v: &str) -> Adjustment {
    Adjustment {
        annotations: vec![set(k, v)],
        ..Default::default()
    }
}

pub fn merged(answers: &[(&str, Adjustment)]) -> Result<Merged, Conflict> {
    let mut m = Merged::new();
    for (plugin, a) in answers {
        m.merge(plugin, a)?;
    }
    Ok(m)
}

/// The message of the conflict of two answers.
pub fn conflict(answers: &[(&str, Adjustment)]) -> String {
    merged(answers).expect_err("a conflict").to_string()
}

pub fn spec_with_mounts(dests: &[&str]) -> Spec {
    Spec {
        mounts: dests.iter().map(|d| mount(d)).collect(),
        ..Default::default()
    }
}
