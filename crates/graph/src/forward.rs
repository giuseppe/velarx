// SPDX-License-Identifier: Apache-2.0
//! The forwarding half of a wrapper driver: [`crate::forward_storage_driver!`]
//! writes the `LayerStore` and `ContainerRoots` methods that call the wrapped
//! driver unchanged, so a wrapper (one that watches `collect`, changes the
//! capabilities, fakes the image volumes) states only the methods it changes.
//! A new trait method is added to its trait and to one arm of the macro, not
//! to every wrapper.

/// The types the signatures of [`crate::forward_storage_driver!`] name.
#[doc(hidden)]
pub mod types {
    pub use crate::*;
    pub use async_trait::async_trait;
    pub use velarx_content::layer::dirtar::Change;
    pub use velarx_content::layer::holes::HoleWrite;
    pub use velarx_content::pull::session::Session;
    pub use velarx_db::{ImageRecord, LayerKey, LayerRecord};
    pub use velarx_fuse::view::ImageTree;
    pub use velarx_storage::{ChunkFile, ObjectOpener, Toc};
    pub use velarx_types::digest::Algorithm;
}

/// `impl LayerStore for T` (or `ContainerRoots`) with the methods named in
/// `forward` calling `self.<field>` (a wrapped `Arc<dyn StorageDriver>`)
/// unchanged; the other methods are the items after them.
///
/// ```ignore
/// forward_storage_driver! {
///     impl LayerStore for Watching {
///         inner: inner;
///         forward: [name graph_name status pull];
///         fn capabilities(&self) -> &Capabilities { &self.caps }
///     }
/// }
/// ```
#[macro_export]
macro_rules! forward_storage_driver {
    (impl $tr:ident for $ty:ty {
        inner: $f:ident;
        forward: [$($m:ident)*];
        $($ov:item)*
    }) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($ov)*], [$($m)*]);
    };

    (@go $tr:ident, $ty:ty, $f:ident, [$($acc:tt)*], []) => {
        #[$crate::forward::types::async_trait]
        impl $crate::$tr for $ty {
            $($acc)*
        }
    };
    (@go $tr:ident, $ty:ty, $f:ident, [$($acc:tt)*], [$m:ident $($rest:ident)*]) => {
        $crate::forward_storage_driver!(@one $tr $f $m; $ty; [$($acc)*]; [$($rest)*]);
    };

    (@one $tr:ident $f:ident name; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn name(&self) -> &str { self.$f.name() }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident graph_name; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn graph_name(&self) -> &str { self.$f.graph_name() }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident capabilities; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn capabilities(&self) -> &$crate::forward::types::Capabilities {
            self.$f.capabilities()
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident graph_data; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn graph_data(&self, w: &$crate::forward::types::Writable) -> Vec<(String, String)> {
            self.$f.graph_data(w)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident status; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn status(&self) -> Vec<(String, String)> { self.$f.status() }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident pull; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* async fn pull(
            &self,
            feed: &::std::sync::Arc<dyn $crate::forward::types::PullFeed>,
            layers: &[$crate::forward::types::FeedLayer],
            settled: $crate::forward::types::Settled,
        ) -> $crate::DriverResult<$crate::forward::types::Pulled> {
            self.$f.pull(feed, layers, settled).await
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident has_layers; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* async fn has_layers(
            &self,
            layers: &[$crate::forward::types::LayerRef],
        ) -> $crate::DriverResult<Vec<bool>> {
            self.$f.has_layers(layers).await
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident repair; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* async fn repair(
            &self,
            layers: &[$crate::forward::types::LayerRef],
        ) -> $crate::DriverResult<
            ::std::collections::HashMap<
                $crate::forward::types::LayerKey,
                $crate::forward::types::LayerArtifact,
            >,
        > {
            self.$f.repair(layers).await
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident remake_staged; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* async fn remake_staged(&self, id: &str) -> $crate::DriverResult<()> {
            self.$f.remake_staged(id).await
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident stage; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn stage(&self) -> $crate::DriverResult<::std::sync::Arc<$crate::forward::types::Session>> {
            self.$f.stage()
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident verify_staged; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn verify_staged(&self, layers: &[$crate::StagedLayer]) -> $crate::DriverResult<$crate::StagedVerified> {
            self.$f.verify_staged(layers)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident commit_staged; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn commit_staged(
            &self,
            layers: &[$crate::StagedLayer],
            verified: $crate::StagedVerified,
            done: &[$crate::LayerDone],
        ) -> $crate::DriverResult<$crate::StagedCommit> {
            self.$f.commit_staged(layers, verified, done)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident open_object; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn open_object(&self, key: &str, size: u64) -> $crate::DriverResult<::std::fs::File> {
            self.$f.open_object(key, size)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident remove_image; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn remove_image(&self, image_id: &str) -> $crate::DriverResult<()> {
            self.$f.remove_image(image_id)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident image_volume_create; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn image_volume_create(
            &self,
            req: &$crate::forward::types::MountRequest<'_>,
        ) -> $crate::DriverResult<$crate::forward::types::Planned> {
            self.$f.image_volume_create(req)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident mounts; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn mounts(
            &self,
            req: &$crate::forward::types::MountsRequest<'_>,
        ) -> $crate::DriverResult<$crate::forward::types::Mounts> {
            self.$f.mounts(req)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident image_view; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn image_view(
            &self,
            image_id: &str,
            layers: &[$crate::forward::types::LayerRecord],
        ) -> $crate::DriverResult<::std::sync::Arc<dyn $crate::forward::types::ImageTree>> {
            self.$f.image_view(image_id, layers)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident leftovers; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* async fn leftovers(
            &self,
            recorded: &::std::collections::HashSet<String>,
            grace: ::std::time::Duration,
            repair: bool,
        ) -> $crate::DriverResult<$crate::Leftovers> {
            self.$f.leftovers(recorded, grace, repair).await
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident open_file; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn open_file(&self, key: &str) -> $crate::DriverResult<$crate::forward::types::ChunkFile> {
            self.$f.open_file(key)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident open_additional; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn open_additional(&self, roots: &[::std::path::PathBuf]) -> $crate::DriverResult<()> {
            self.$f.open_additional(roots)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident holds; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn holds(&self, keys: &[String]) -> Vec<bool> {
            self.$f.holds(keys)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident profile; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn profile(&self, image_id: &str) -> Option<::std::fs::File> {
            self.$f.profile(image_id)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident check_files; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn check_files(
            &self,
            files: &[(String, u64)],
            full: bool,
            deadline: Option<::std::time::Instant>,
        ) -> $crate::FilesChecked {
            self.$f.check_files(files, full, deadline)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident enable_verity; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn enable_verity(
            &self,
            keys: &[String],
        ) -> $crate::DriverResult<Vec<Result<(), $crate::Unenabled>>> {
            self.$f.enable_verity(keys)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident staged_images; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn staged_images(&self, layers: &[$crate::forward::types::LayerKey]) -> Vec<bool> {
            self.$f.staged_images(layers)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident measure_layers; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn measure_layers(&self, layers: &[$crate::forward::types::LayerRecord]) -> Vec<$crate::forward::types::LayerKey> {
            self.$f.measure_layers(layers)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident probe_verity; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn probe_verity(&self, alg: $crate::forward::types::Algorithm, required: bool) -> Result<(), String> {
            self.$f.probe_verity(alg, required)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident mountable; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn mountable(&self, lazy: bool) -> Option<$crate::Mountable> {
            self.$f.mountable(lazy)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident remove_files; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn remove_files(&self, keys: &[String]) -> $crate::Collected {
            self.$f.remove_files(keys)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident sweep; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn sweep(
            &self,
            live: &::std::collections::HashSet<String>,
            dry_run: bool,
        ) -> $crate::DriverResult<$crate::Swept> {
            self.$f.sweep(live, dry_run)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident check; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* async fn check(
            &self,
            image: &$crate::forward::types::ImageRecord,
            layers: &[$crate::forward::types::LayerRecord],
            full: bool,
        ) -> $crate::DriverResult<Vec<$crate::forward::types::Problem>> {
            self.$f.check(image, layers, full).await
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident collect; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn collect(
            &self,
            keep: &$crate::forward::types::Keep,
        ) -> $crate::DriverResult<$crate::forward::types::Collected> {
            self.$f.collect(keep)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident destroy; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn destroy(&self) -> $crate::DriverResult<()> {
            self.$f.destroy()
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident lock_unused_layers; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn lock_unused_layers(
            &self,
            layers: &[$crate::forward::types::LayerKey],
        ) -> $crate::DriverResult<$crate::forward::types::UnusedLayers> {
            self.$f.lock_unused_layers(layers)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident writable_create; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn writable_create(
            &self,
            w: &$crate::forward::types::Writable,
            owner: Option<(u32, u32)>,
            opts: &$crate::forward::types::WritableOptions,
            base: Option<&$crate::forward::types::MountRequest<'_>>,
        ) -> $crate::DriverResult<Option<$crate::forward::types::Planned>> {
            self.$f.writable_create(w, owner, opts, base)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident writable_paths; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn writable_paths(
            &self,
            w: &$crate::forward::types::Writable,
        ) -> $crate::forward::types::WritablePaths {
            self.$f.writable_paths(w)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident writable_root; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn writable_root(
            &self,
            w: &$crate::forward::types::Writable,
        ) -> $crate::DriverResult<::std::os::fd::OwnedFd> {
            self.$f.writable_root(w)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident writable_size; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn writable_size(&self, w: &$crate::forward::types::Writable) -> $crate::DriverResult<u64> {
            self.$f.writable_size(w)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident writable_remove; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn writable_remove(&self, w: &$crate::forward::types::Writable) -> $crate::DriverResult<()> {
            self.$f.writable_remove(w)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident writable_exists; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn writable_exists(&self, w: &$crate::forward::types::Writable) -> $crate::DriverResult<bool> {
            self.$f.writable_exists(w)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident diff; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn diff(
            &self,
            w: &$crate::forward::types::Writable,
            lower: Option<::std::sync::Arc<dyn $crate::forward::types::ImageTree>>,
            opts: &$crate::forward::types::DiffOptions,
            out: &mut dyn $crate::forward::types::HoleWrite,
        ) -> $crate::DriverResult<()> {
            self.$f.diff(w, lower, opts, out)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident changes; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn changes(
            &self,
            w: &$crate::forward::types::Writable,
            lower: Option<::std::sync::Arc<dyn $crate::forward::types::ImageTree>>,
            opts: &$crate::forward::types::DiffOptions,
        ) -> $crate::DriverResult<Vec<(String, $crate::forward::types::Change)>> {
            self.$f.changes(w, lower, opts)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident apply; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn apply(
            &self,
            w: &$crate::forward::types::Writable,
            opts: &$crate::forward::types::DiffOptions,
            tar: &mut dyn ::std::io::Read,
        ) -> $crate::DriverResult<()> {
            self.$f.apply(w, opts, tar)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident stopped_view; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn stopped_view<'a>(
            &self,
            w: &$crate::forward::types::Writable,
            image: $crate::forward::types::TreeSource<'a>,
        ) -> $crate::DriverResult<$crate::forward::types::StoppedView<'a>> {
            self.$f.stopped_view(w, image)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident is_root_of; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn is_root_of(
            &self,
            w: &$crate::forward::types::Writable,
            proc_dir: &::std::path::Path,
        ) -> $crate::DriverResult<bool> {
            self.$f.is_root_of(w, proc_dir)
        }], [$($rest)*]);
    };
    (@one $tr:ident $f:ident usage; $ty:ty; [$($acc:tt)*]; [$($rest:ident)*]) => {
        $crate::forward_storage_driver!(@go $tr, $ty, $f, [$($acc)* fn usage(&self) -> $crate::DriverResult<$crate::forward::types::Usage> {
            self.$f.usage()
        }], [$($rest)*]);
    };
}

#[cfg(test)]
mod tests {
    use super::types::*;
    use std::sync::Arc;

    /// Every method of the trait is forwarded: the macro names them all
    /// (a method the macro lacks is a compile error here), and a method that
    /// is overridden is the override.
    struct Wrap {
        inner: Arc<dyn StorageDriver>,
        caps: Capabilities,
    }

    crate::forward_storage_driver! {
        impl LayerStore for Wrap {
            inner: inner;
            forward: [
                name graph_name status pull has_layers
                repair remake_staged stage verify_staged commit_staged open_object remove_image
                image_view leftovers check collect destroy usage lock_unused_layers open_file open_additional holds profile
                check_files enable_verity staged_images measure_layers probe_verity mountable remove_files sweep
            ];
            fn capabilities(&self) -> &Capabilities {
                &self.caps
            }
        }
    }

    crate::forward_storage_driver! {
        impl ContainerRoots for Wrap {
            inner: inner;
            forward: [
                graph_data image_volume_create mounts writable_create writable_paths
                writable_root writable_size writable_remove writable_exists diff changes
                apply stopped_view is_root_of
            ];
        }
    }

    #[test]
    fn the_macro_covers_the_trait() {
        fn is_driver<T: StorageDriver>() {}
        is_driver::<Wrap>();
    }

    /// Every wrapper names each method of the two traits once: in `forward`
    /// or as a method of its own.  A method with a default body
    /// (`lock_unused_layers`) that a wrapper left out would compile and run the
    /// default, not the wrapped driver's.
    #[test]
    fn every_wrapper_forwards_or_states_every_method() {
        let source = include_str!("lib.rs");
        for (tr, least) in [("LayerStore", 15), ("ContainerRoots", 12)] {
            let trait_text = &source[source.find(&format!("pub trait {tr}")).unwrap()..];
            let trait_text = &trait_text[..trait_text.find("\n}\n").unwrap()];
            let methods: Vec<&str> = trait_text
                .lines()
                .filter_map(|l| {
                    let l = l.strip_prefix("    ")?;
                    let l = l.strip_prefix("async ").unwrap_or(l);
                    let name = l.strip_prefix("fn ")?;
                    Some(&name[..name.find(['(', '<'])?])
                })
                .collect();
            assert!(methods.len() > least, "{methods:?}");
            for (ty, file) in [
                ("VolumeFake", include_str!("conformance/volumes.rs")),
                (
                    "Watching",
                    include_str!("../../core/src/storage_driver/watching.rs"),
                ),
                ("Wrap", include_str!("forward.rs")),
            ] {
                let body = &file[file.find(&format!("impl {tr} for {ty} {{")).unwrap()..];
                let body = &body[..body.find("\n}\n").unwrap_or(body.len())];
                let list = &body[body.find("forward: [").unwrap() + "forward: [".len()..];
                let forwarded: Vec<&str> =
                    list[..list.find(']').unwrap()].split_whitespace().collect();
                for m in &methods {
                    let own =
                        body.contains(&format!("fn {m}(")) || body.contains(&format!("fn {m}<"));
                    assert!(
                        forwarded.contains(m) != own,
                        "{ty}: `{m}` must be forwarded or stated, not both nor neither"
                    );
                }
            }
        }
    }
}
