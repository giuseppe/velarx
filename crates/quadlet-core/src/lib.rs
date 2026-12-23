// SPDX-License-Identifier: Apache-2.0
//! The translation of Quadlet files (podman-systemd.unit(5)) into systemd
//! services whose commands run velarx.  Text in, text or errors out: the
//! shell (`velarx-quadlet`) finds and reads the files, merges their
//! drop-ins, and writes the services.
//!
//! The files are translated together, as one names another (the network of
//! a container, the containers of a pod).  A file with an error makes no
//! service and stops no other.  The keys, the names of the services and
//! the options of the commands are podman's.  No input makes this code
//! panic: it runs early at boot, in a generator of systemd.

mod convert;
mod keys;
#[cfg(test)]
mod tests;
mod unit;
mod words;

pub use convert::{translate, Options, Outcome, Quadlet, Service};
pub use keys::{Kind, KINDS};
pub use unit::Unit;

use keys::stem;

/// The two parts of the name of a template (`web@.container`) or of an
/// instance of it (`web@blue.container`), none for another file.
pub fn template_parts(name: &str) -> Option<(&str, &str)> {
    stem(name).split_once('@')
}

/// The directories of the drop-ins of the file NAME, the most specific
/// first: `NAME.d`, for an instance that of its template, the dash prefixes
/// of the name (`a-b-.TYPE.d`, `a-.TYPE.d`), and `TYPE.d`.
pub fn dropin_dirs(name: &str) -> Vec<String> {
    let stem = stem(name);
    let extension = &name[stem.len()..];
    let mut dirs = vec![format!("{name}.d")];
    let base = match stem.split_once('@') {
        Some((base, instance)) => {
            if !instance.is_empty() {
                dirs.push(format!("{base}@{extension}.d"));
            }
            base
        }
        None => stem,
    };
    for (dash, _) in base.rmatch_indices('-') {
        let prefix = &base[..=dash];
        if stem.contains('@') {
            dirs.push(format!("{prefix}@{extension}.d"));
        }
        dirs.push(format!("{prefix}{extension}.d"));
    }
    dirs.push(format!("{}.d", extension.trim_start_matches('.')));
    dirs
}
