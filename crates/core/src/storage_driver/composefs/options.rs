// SPDX-License-Identifier: Apache-2.0
//! What the configuration says of the driver: its options and the FUSE server.

use crate::storage_driver::composefs::probe::{availability, native_availability};
use crate::storage_driver::composefs::ComposefsDriver;
use crate::storage_driver::DriverResult;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::info;
use velarx_config::{ComposefsDigests, ComposefsMode};
use velarx_fuse::composefs::{self as cfs};

/// What the configuration says of the driver (`[storage] composefs` and
/// `composefs_digests`, the `options` of its `[[store]]`).
#[derive(Debug, Clone)]
pub struct ComposefsOptions {
    /// Whether the root file systems of containers are composefs images; else
    /// the FUSE server serves them, and why.
    pub enabled: Result<(), String>,
    /// Whether the kernel mounts them (this process is root, and the kernel
    /// mounts an EROFS image from a file: `file_backed_erofs`); else the
    /// FUSE server serves them.
    pub kernel_mount: Result<(), String>,
    /// Whether the mounts of the same image share one superblock
    /// (`shared_superblock`): the kernel mounts get the option
    /// `superblock_share`.
    pub superblock_share: bool,
    /// What the manifests must say of the EROFS images of their layers.
    pub digests: ComposefsDigests,
    /// The regular files of 1 to this many bytes that a layer made here
    /// holds in its EROFS image instead of as objects of the store: 0 none,
    /// -1 every file (the option `inline_threshold`).
    pub inline_threshold: i64,
    /// The FUSE server that serves the layers the kernel does not mount
    /// (the monitor of the container, or
    /// `velarx-monitor --fs-server`).
    pub server: FsServer,
}

/// Where the FUSE server is and what it needs of the host.
#[derive(Debug, Clone)]
pub struct FsServer {
    /// The monitor binary, which is the server with `--fs-server`.
    pub program: PathBuf,
    /// The run root, where the kernel's answers are kept for the boot.
    pub run_root: PathBuf,
    /// The configuration of the engine: how the server fetches the files of an
    /// image that is being pulled (`[pull]`, the fetchers, `fsverity`).
    pub config: Arc<velarx_config::Config>,
}

impl FsServer {
    pub fn new(program: PathBuf, run_root: PathBuf, config: Arc<velarx_config::Config>) -> Self {
        Self {
            program,
            run_root,
            config,
        }
    }
}

impl ComposefsOptions {
    /// Options that use nothing of the host yet (`[storage] composefs` not
    /// read): the FUSE server serves every root file system.
    pub fn new(server: FsServer) -> Self {
        Self {
            enabled: Err("not configured".into()),
            kernel_mount: Err("not configured".into()),
            superblock_share: false,
            digests: ComposefsDigests::default(),
            inline_threshold: 0,
            server,
        }
    }

    /// The options of `[storage] composefs = mode` (auto or off), with
    /// what the host allows; says in the log what the root file systems of
    /// containers will be.  `root` is the directory of the store: whether the
    /// kernel mounts an EROFS image from a file depends on the file system
    /// the images are on (`file_backed_erofs`).
    pub fn for_mode(mode: ComposefsMode, server: FsServer, root: &Path) -> Self {
        let enabled = availability(mode);
        let native = enabled
            .clone()
            .and_then(|()| native_availability(&server.run_root, &cfs::pool_dir(root)));
        let superblock_share = native.clone().unwrap_or_default();
        let kernel_mount = native.map(drop);
        match (&enabled, &kernel_mount) {
            (Ok(()), Ok(())) => {
                info!("composefs: root file systems from the EROFS images of the layers")
            }
            (Ok(()), Err(why)) => {
                info!("composefs: images of the layers served by the FUSE server ({why})")
            }
            (Err(why), _) => {
                info!(
                    "composefs: not used ({why}): root file systems are served by the FUSE server"
                )
            }
        }
        Self {
            enabled,
            kernel_mount,
            superblock_share,
            ..Self::new(server)
        }
    }
}

impl ComposefsDriver {
    pub(super) fn status(&self) -> DriverResult<Vec<(String, String)>> {
        let how = |r: &Result<(), String>| match r {
            Ok(()) => "yes".to_string(),
            Err(why) => format!("no ({why})"),
        };
        Ok(vec![
            ("composefs".into(), how(&self.options.enabled)),
            ("kernel mount".into(), how(&self.options.kernel_mount)),
            (
                "composefs digests".into(),
                format!("{:?}", self.options.digests).to_lowercase(),
            ),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_driver::composefs::tests::util::driver;
    use crate::storage_driver::composefs::ComposefsDriver;
    use velarx_config::ComposefsDigests;
    use velarx_fuse::composefs::{self as cfs};

    /// `[storage] composefs` and `composefs_digests` reach the driver: what
    /// is probed and what it reports.
    #[tokio::test]
    async fn the_options_are_probed_and_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let d = driver(tmp.path()).await;
        assert_eq!(d.options.enabled, Err("not configured".to_string()));
        assert_eq!(d.options.digests, ComposefsDigests::default());
        let server = d.options.server.clone();
        let off = ComposefsDriver {
            options: ComposefsOptions {
                digests: ComposefsDigests::Require,
                ..ComposefsOptions::for_mode(
                    ComposefsMode::Off,
                    server.clone(),
                    cfs::root_of(d.store.root()),
                )
            },
            ..d
        };
        assert_eq!(
            off.options.enabled,
            Err("[storage] composefs is off".to_string())
        );
        assert!(off.options.kernel_mount.is_err());
        let status = off.status().unwrap();
        assert_eq!(
            status[0],
            ("composefs".into(), "no ([storage] composefs is off)".into())
        );
        assert_eq!(status[2], ("composefs digests".into(), "require".into()));
        assert_eq!(
            ComposefsOptions::for_mode(
                ComposefsMode::Auto,
                server.clone(),
                cfs::root_of(off.store.root())
            )
            .enabled,
            Ok(()),
            "auto is available"
        );
    }
}
