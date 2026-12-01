// SPDX-License-Identifier: Apache-2.0
//! The cases of a store of several engines (`velarx_graph::conformance::tenants`)
//! for the composefs driver, served by threads of this process.  No case
//! mounts anything: the driver is made on a scratch directory and the image
//! server it names is never started.

use std::sync::Arc;
use velarx_core::storage_driver::{ComposefsDriver, ComposefsOptions, ImageServer};
use velarx_db::Database;
use velarx_graph::conformance::tenants::Store;
use velarx_storage::{FileStore, VerityMode};

/// A store of `tenants` tenants served from a scratch directory.
fn store(tenants: usize) -> Store {
    let dir = tempfile::tempdir().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let db = rt.block_on(Database::open(dir.path().join("db"))).unwrap();
    let files = Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(dir.path())).unwrap());
    let server = ImageServer::new(
        "/nonexistent/velarx-monitor".into(),
        dir.path().join("run"),
        Arc::new(velarx_config::Config::default()),
    );
    let driver = Arc::new(ComposefsDriver::new(
        db,
        files,
        dir.path().join("staging"),
        VerityMode::Off,
        ComposefsOptions::new(server),
    ));
    let state = dir.path().join("serve");
    Store::in_process(driver, &state, tenants, (dir, rt))
}

macro_rules! cases {
    ($store:expr; $($case:ident,)*) => {
        $(
            #[test]
            fn $case() {
                velarx_graph::conformance::tenants::$case(&$store);
            }
        )*
    };
}

mod one_tenant {
    use super::*;
    velarx_graph::tenant_conformance_suite_with!(cases; store(1));
}
