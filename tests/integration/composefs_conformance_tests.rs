// SPDX-License-Identifier: Apache-2.0
//! The conformance suite (`velarx_graph::conformance`) for the composefs
//! driver.  Its mounts are made by the kernel (as root) or by the image
//! server, the monitor binary cargo built, so each case runs in a child of
//! the test binary in a user and mount namespace of its own, as the tests of
//! the image server do (`image_server_tests`); where the kernel gives the
//! user none the case says so and stops.

use crate::common::built_binary;
use crate::monitor_common::namespace;
use std::path::Path;
use std::sync::Arc;
use velarx_core::storage_driver::{ComposefsDriver, ComposefsOptions, ImageServer};
use velarx_db::Database;
use velarx_fuse::composefs as cfs;
use velarx_graph::conformance::{Factory, Subject};
use velarx_graph::{IdmapWay, Prefs};
use velarx_storage::{FileStore, VerityMode};

/// The tests of the cases of the suite: each in a namespace of its own.
macro_rules! in_namespace {
    ($factory:expr; $($case:ident,)*) => {
        $(
            #[test]
            fn $case() {
                velarx_base::testing::in_child(|| {
                    if !namespace() {
                        return;
                    }
                    let rt = tokio::runtime::Runtime::new().unwrap();
                    rt.block_on(async {
                        let factory: Factory = $factory;
                        velarx_graph::conformance::$case(&factory).await;
                    });
                    std::mem::forget(rt);
                });
            }
        )*
    };
}

fn server(dir: &Path) -> ImageServer {
    ImageServer::new(
        built_binary("velarx-monitor")
            .expect("no velarx-monitor next to the tests: cargo build --bins"),
        dir.join("run"),
        Arc::new(velarx_config::Config::default()),
    )
}

fn factory() -> Factory {
    Box::new(|dir| {
        Box::pin(async move {
            let db = Database::open(dir.join("db")).await.unwrap();
            let store = Arc::new(FileStore::new(velarx_fuse::composefs::pool_dir(&dir)).unwrap());
            let staging = dir.join("staging");
            let make = |options: ComposefsOptions| {
                Arc::new(ComposefsDriver::new(
                    db.clone(),
                    store.clone(),
                    staging.clone(),
                    VerityMode::Off,
                    options,
                ))
            };
            let for_damage = store.clone();
            let for_state = store.clone();
            Subject {
                // the driver not configured: the image server makes every mount
                driver: make(ComposefsOptions::new(server(&dir))),
                // the driver as configured (`[storage] composefs = auto`):
                // the kernel mounts where this process may
                kernel: Some(make(ComposefsOptions::for_mode(
                    velarx_config::ComposefsMode::Auto,
                    server(&dir),
                    cfs::root_of(store.root()),
                ))),
                db,
                store,
                staging,
                dir,
                damage: Box::new(move |key| {
                    std::fs::remove_file(cfs::layer_image_path(for_damage.root(), &key.file_stem()))
                        .is_ok()
                }),
                // the startup profile the image server records for a
                // container of the image
                image_state: Box::new(move |id| {
                    let p = cfs::profile_path(for_state.root(), id);
                    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                    std::fs::write(p, b"[]").is_ok()
                }),
                stack: velarx_core::storage_driver::overlay::mounts,
            }
        })
    })
}

mod suite {
    use super::*;
    velarx_graph::conformance_suite_with!(in_namespace; factory());
}

/// `driver` served as `org.velarx.Storage` by a thread of this process, on
/// one end of a socket pair, as a store started for the engine serves its
/// descriptor 3: the driver the engine holds of it.
fn served(
    driver: Arc<dyn velarx_graph::StorageDriver>,
    state_dir: &Path,
) -> Arc<dyn velarx_graph::StorageDriver> {
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let tenancy = velarx_graph::varlink::Tenancy {
        state_dir: state_dir.to_path_buf(),
        tenants: 1,
    };
    std::thread::spawn(move || velarx_graph::varlink::serve(theirs, driver, &tenancy));
    Arc::new(velarx_graph::varlink::Remote::on(ours, None, "conformance").unwrap())
}

/// The same driver and cases over the wire.
fn over_a_socket() -> Factory {
    Box::new(|dir| {
        Box::pin(async move {
            let s = factory()(dir).await;
            let state = s.dir.join("serve");
            Subject {
                driver: served(s.driver, &state),
                kernel: s.kernel.map(|k| served(k, &state)),
                ..s
            }
        })
    })
}

mod suite_over_a_socket {
    use super::*;
    velarx_graph::conformance_suite_with!(in_namespace; over_a_socket());
}

/// The suite of the volume API on a driver that has volumes of its own (a
/// test-only wrapper): composefs does not, its mounts are made of the
/// layers.  The ids are mapped by the driver or by the monitor.
mod volumes_by_the_driver {
    use super::*;
    velarx_graph::volume_conformance_suite_with!(
        in_namespace;
        velarx_graph::conformance::with_volumes(factory(), Prefs::new(&[IdmapWay::DriverMount]))
    );
}

mod volumes_by_the_monitor {
    use super::*;
    velarx_graph::volume_conformance_suite_with!(
        in_namespace;
        velarx_graph::conformance::with_volumes(
            factory(),
            Prefs::new(&[IdmapWay::MonitorMount, IdmapWay::DriverMount])
        )
    );
}

mod volumes_without_a_way_to_map {
    use super::*;
    velarx_graph::volume_conformance_suite_with!(
        in_namespace;
        velarx_graph::conformance::with_volumes(factory(), Prefs::NONE)
    );
}
