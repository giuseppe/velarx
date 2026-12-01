// SPDX-License-Identifier: Apache-2.0
//! A driver that wraps another and changes or watches what the tests need: its
//! capabilities are the ones it is given (composefs as a driver whose
//! writable layer is not an overlay's upper, what a copy-based driver says),
//! and every `collect` is recorded.

use super::*;
use std::sync::{Arc, Mutex};
use velarx_graph::forward_storage_driver;

pub(crate) struct Watching {
    inner: Arc<dyn StorageDriver>,
    caps: Capabilities,
    /// What each collection was told to keep, in order.
    pub(crate) collected: Mutex<Vec<Keep>>,
}

impl Watching {
    pub(crate) fn new(inner: Arc<dyn StorageDriver>, caps: Capabilities) -> Self {
        Self {
            inner,
            caps,
            collected: Mutex::new(Vec::new()),
        }
    }
}

forward_storage_driver! {
    impl LayerStore for Watching {
        inner: inner;
        forward: [name graph_name status pull has_layers repair remake_staged stage verify_staged commit_staged open_object remove_image image_view leftovers check usage lock_unused_layers open_file open_additional holds profile check_files enable_verity staged_images measure_layers probe_verity mountable remove_files sweep destroy];
        fn capabilities(&self) -> &Capabilities {
            &self.caps
        }
        fn collect(&self, keep: &Keep) -> DriverResult<Collected> {
            self.collected
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(keep.clone());
            self.inner.collect(keep)
        }
    }
}

forward_storage_driver! {
    impl ContainerRoots for Watching {
        inner: inner;
        forward: [graph_data image_volume_create mounts writable_create writable_paths writable_root writable_size writable_remove writable_exists diff changes apply stopped_view is_root_of];
    }
}
