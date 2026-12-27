// SPDX-License-Identifier: Apache-2.0
//! What a store removes when several engines use it: every call that
//! removes something is about one tenant, and removes only what no tenant
//! retains (`velarx_reconcile_core`).  The driver is given the union of
//! what the tenants declared, as the one engine of a store gives its own.
//!
//! `Put` adds files and takes the shared lock of the tenants, after it wrote
//! what it will link in the journal of its tenant; what removes files takes
//! the exclusive lock, so no put of any tenant is in flight while the union
//! is made and applied.

use super::tenants::key;
use super::Shared;
use crate::{
    Collected, DriverError, DriverErrorKind, DriverResult, Keep, Leftovers, NewLayer, Swept,
};
use std::collections::HashSet;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;
use velarx_db::LayerKey;
use velarx_reconcile_core::{self as core, Key, Tenant};

const LAYER: u8 = b'L';
const IMAGE: u8 = b'I';
const PULL: u8 = b'P';
const FILE: u8 = b'F';

/// A set of the keys of the kind `kind` and the names `names`.
fn keys_of<'a>(kind: u8, names: impl Iterator<Item = &'a str>) -> Result<Vec<Key>, String> {
    let mut keys = names.map(|n| key(kind, n)).collect::<Result<Vec<_>, _>>()?;
    keys.sort_unstable();
    keys.dedup();
    Ok(keys)
}

/// What a collection keeps, as a set of keys.
fn keep_keys(keep: &Keep) -> Result<Vec<Key>, String> {
    let layers: Vec<String> = keep.layers.iter().map(ToString::to_string).collect();
    let layers = keys_of(LAYER, layers.iter().map(String::as_str))?;
    let images = keys_of(IMAGE, keep.images.iter().map(String::as_str))?;
    let pulls = keys_of(PULL, keep.pulls.iter().map(String::as_str))?;
    Ok(core::union(&core::union(&layers, &images), &pulls))
}

/// The collection a set of keys makes: the layers, images and pulls in it.
fn keep_of(keys: &[Key]) -> Keep {
    let mut keep = Keep::default();
    for key in keys {
        let Some((kind, name)) = key.split_first() else {
            continue;
        };
        let name = String::from_utf8_lossy(name);
        match *kind {
            LAYER => keep.layers.extend(LayerKey::parse(&name)),
            IMAGE => keep.images.push(name.into_owned()),
            PULL => keep.pulls.push(name.into_owned()),
            _ => {}
        }
    }
    keep
}

/// The names of the files in a set of keys.
fn files_of(keys: &[Key]) -> HashSet<String> {
    keys.iter()
        .filter_map(|k| k.strip_prefix(&[FILE]))
        .map(|name| String::from_utf8_lossy(name).into_owned())
        .collect()
}

/// The objects of the directory `dir`, laid out as the objects of a store
/// (`xx/yyyy...`): the keys a put names.
fn put_files(dir: BorrowedFd<'_>) -> std::io::Result<Vec<Key>> {
    let put = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let mut keys = Vec::new();
    for shard in std::fs::read_dir(&put)? {
        let shard = shard?;
        for file in std::fs::read_dir(shard.path())? {
            let rel = Path::new(&shard.file_name()).join(file?.file_name());
            // (a name that is none is refused by the driver, which links)
            if let Some(object) = velarx_storage::Object::from_rel(&rel) {
                keys.push(key(FILE, &object.verity).map_err(std::io::Error::other)?);
            }
        }
    }
    Ok(keys)
}

impl Shared {
    fn io(&self, e: std::io::Error) -> DriverError {
        DriverError::io(self.driver.name(), e)
    }

    fn state(&self, e: std::io::Error) -> DriverError {
        DriverError::storage(self.driver.name(), format!("the state of the store: {e}"))
    }

    /// The lock of what adds files, held until the guard is dropped.
    fn lock_adding(&self) -> DriverResult<velarx_sys::flock::Held> {
        self.tenants.shared().map_err(|e| self.state(e))
    }

    /// The lock of a claim and of what removes files.
    fn lock_removing(&self) -> DriverResult<velarx_sys::flock::Held> {
        self.tenants.exclusive().map_err(|e| self.state(e))
    }

    fn bad(&self, why: String) -> DriverError {
        DriverError::storage(self.driver.name(), format!("a bad call: {why}"))
    }

    /// The tenants of the store, and the place of `tenant` among them.
    fn tenants_with(&self, tenant: &str) -> DriverResult<(usize, Vec<Tenant>)> {
        let all = self.tenants.load_all().map_err(|e| self.state(e))?;
        let at = all
            .iter()
            .position(|(name, _)| name == tenant)
            .ok_or_else(|| {
                DriverError::of(
                    self.driver.name(),
                    DriverErrorKind::Unclaimed,
                    format!("the tenant {tenant} is not kept by the store (it was forgotten)"),
                )
            })?;
        Ok((at, all.into_iter().map(|(_, t)| t).collect()))
    }

    /// Take what a pull of `tenant` made: its journal first, then the
    /// files and the layers.  The journal has the files of `dir`, the layers
    /// and every file their images name: the engine's rows name those the
    /// store held already too (it did not fetch them again), which another
    /// engine's collection must not take before this one declares them.
    /// One that such a collection took already, after the engine asked for
    /// it (`HoldsObject`), is `NotFound`: nothing is put, and the engine
    /// fetches it.  (No collection runs between the look and the journal.)
    pub(super) fn put(
        &self,
        tenant: &str,
        dir: BorrowedFd<'_>,
        layers: &[NewLayer],
    ) -> DriverResult<()> {
        let _adding = self.lock_adding()?;
        let mut keys = put_files(dir).map_err(|e| self.io(e))?;
        let given: HashSet<Key> = keys.iter().cloned().collect();
        for l in layers {
            keys.push(key(LAYER, &l.key.to_string()).map_err(|e| self.bad(e))?);
            let index = velarx_fuse::erofs_tree::Index::from_bytes(Box::new(l.image.index.clone()))
                .map_err(|e| self.bad(format!("the index of the layer {}: {e}", l.key)))?;
            for (name, size) in index.files() {
                let file = key(FILE, &name).map_err(|e| self.bad(e))?;
                if !given.contains(&file) && !self.driver.holds_object(&name, size)? {
                    return Err(DriverError::of(
                        self.driver.name(),
                        DriverErrorKind::NotFound,
                        format!("{name}, a file of the layer {}, is not in the store", l.key),
                    ));
                }
                keys.push(file);
            }
        }
        self.tenants
            .journal(tenant, &keys)
            .map_err(|e| self.state(e))?;
        self.driver.put(dir, layers)
    }

    /// Make durable what `tenant` put, and give its generation.
    pub(super) fn sync(&self, tenant: &str) -> DriverResult<u64> {
        self.driver.sync()?;
        self.tenants.sync_journal(tenant).map_err(|e| self.state(e))
    }

    /// `f`, as what adds files to the store: no removal runs meanwhile.
    pub(super) fn adding<T>(&self, f: impl FnOnce() -> DriverResult<T>) -> DriverResult<T> {
        let _adding = self.lock_adding()?;
        f()
    }

    /// The collection of `tenant`: what it keeps is `keep`, and the
    /// driver removes what no tenant keeps.
    pub(super) fn collect(&self, tenant: &str, keep: &Keep) -> DriverResult<Collected> {
        let _removing = self.lock_removing()?;
        let (at, tenants) = self.tenants_with(tenant)?;
        let (declared, kept) =
            core::collection(&tenants, at, keep_keys(keep).map_err(|e| self.bad(e))?);
        let removed = self.driver.collect(&keep_of(&kept))?;
        self.tenants
            .declare(tenant, &declared)
            .map_err(|e| self.state(e))?;
        Ok(removed)
    }

    /// The sweep of `tenant`: the files its rows name are `live`, and the
    /// driver removes the files no tenant names.  A dry run changes
    /// nothing.
    pub(super) fn sweep(
        &self,
        tenant: &str,
        live: &[String],
        dry_run: bool,
    ) -> DriverResult<Swept> {
        let _removing = self.lock_removing()?;
        let (at, tenants) = self.tenants_with(tenant)?;
        let live = keys_of(FILE, live.iter().map(String::as_str)).map_err(|e| self.bad(e))?;
        let (declared, kept) = core::sweeping(&tenants, at, live);
        let swept = self.driver.sweep(&files_of(&kept), dry_run)?;
        if !dry_run {
            self.tenants
                .declare(tenant, &declared)
                .map_err(|e| self.state(e))?;
        }
        Ok(swept)
    }

    /// `tenant` forgot the files `keys`: they are removed when no tenant
    /// names them.
    pub(super) fn remove_files(&self, tenant: &str, keys: &[String]) -> DriverResult<Collected> {
        let _removing = self.lock_removing()?;
        let (at, tenants) = self.tenants_with(tenant)?;
        let asked = keys_of(FILE, keys.iter().map(String::as_str)).map_err(|e| self.bad(e))?;
        let Some((declared, free)) = core::forgetting(&tenants, at, &asked) else {
            return Err(DriverError::storage(
                self.driver.name(),
                "the keys of a tenant are not a sorted set: nothing was removed".to_string(),
            ));
        };
        let removable = files_of(&free);
        let names: Vec<String> = keys
            .iter()
            .filter(|k| removable.contains(*k))
            .cloned()
            .collect();
        let removed = self.driver.remove_files(&names)?;
        self.tenants
            .replace(tenant, &declared)
            .map_err(|e| self.state(e))?;
        Ok(removed)
    }

    /// What the scan of the driver finds for `tenant`: the files that no
    /// tenant names, and the files `recorded` names that are gone.
    pub(super) async fn leftovers(
        &self,
        tenant: &str,
        recorded: HashSet<String>,
        grace: Duration,
        repair: bool,
    ) -> DriverResult<Leftovers> {
        let _removing = if repair {
            Some(self.lock_removing()?)
        } else {
            None
        };
        let (at, mut tenants) = self.tenants_with(tenant)?;
        // (what this engine put and has no row for is its own to find: the
        // grace protects a put in flight, and the lock of a repair ends it)
        tenants.remove(at);
        let mut named = files_of(&core::retained_by_any(&tenants));
        named.extend(recorded.iter().cloned());
        let mut found = self.driver.leftovers(&named, grace, repair).await?;
        // (what another tenant names is not this one's to find gone)
        found.gone.retain(|(key, _)| recorded.contains(key));
        Ok(found)
    }

    /// `tenant` is gone: the store forgets it and removes what no other
    /// tenant keeps, everything with the last.
    pub(super) fn destroy(&self, tenant: &str) -> DriverResult<()> {
        let _removing = self.lock_removing()?;
        let left = self
            .tenants
            .forget_locked(tenant)
            .map_err(|e| self.state(e))?;
        if left == 0 {
            return self.driver.destroy();
        }
        let all = self.tenants.load_all().map_err(|e| self.state(e))?;
        let tenants: Vec<Tenant> = all.into_iter().map(|(_, t)| t).collect();
        let union = core::retained_by_any(&tenants);
        self.driver.collect(&keep_of(&union))?;
        self.driver.sweep(&files_of(&union), false)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_collection_is_the_keys_of_its_layers_images_and_pulls_and_back() {
        let layer: LayerKey =
            LayerKey::Whole(format!("sha256:{}", "ab".repeat(32)).parse().unwrap());
        let keep = Keep {
            layers: vec![layer],
            images: vec!["i1".into(), "i2".into(), "i1".into()],
            pulls: vec!["p".into()],
        };
        let keys = keep_keys(&keep).unwrap();
        assert!(core::is_set(&keys));
        assert_eq!(keys.len(), 4);
        let back = keep_of(&keys);
        assert_eq!(back.layers, keep.layers);
        let mut images = back.images;
        images.sort();
        assert_eq!(images, ["i1", "i2"]);
        assert_eq!(back.pulls, ["p"]);
        // (a file is no part of a collection, and a key that is no layer is none)
        let mut with_file = keys;
        with_file.push(key(FILE, "fsverity-sha256-12:00").unwrap());
        with_file.push(key(LAYER, "not a layer").unwrap());
        assert_eq!(keep_of(&with_file).layers, keep.layers);
        assert_eq!(files_of(&with_file).len(), 1);
    }

    #[test]
    fn the_keys_of_names_are_a_set_whatever_the_order_and_repeats() {
        let names = ["b", "a", "ab", "b", "\u{ff}", "a", "B"];
        let keys = keys_of(FILE, names.into_iter()).unwrap();
        assert!(core::is_set(&keys));
        assert_eq!(keys.len(), 5);
    }

    #[test]
    fn a_name_with_a_line_end_is_no_key_of_a_collection() {
        let keep = Keep {
            images: vec!["a\nb".into()],
            ..Keep::default()
        };
        assert!(keep_keys(&keep).is_err());
        assert!(keys_of(FILE, ["x\0"].into_iter()).is_err());
    }
}
