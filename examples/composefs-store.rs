// SPDX-License-Identifier: Apache-2.0
//! velarx's own composefs driver as a store of a process of its own: what a
//! store that serves `org.velarx.Storage` (`interfaces/org.velarx.Storage.varlink`)
//! is, in a few lines of Rust over `velarx_graph::varlink::main`.  The
//! argument is the root of a velarx store (its `db.sqlite` and its files).
//!
//! The engine starts it for each of its processes, with the connection as
//! its descriptor 3; in `config.toml`:
//!
//! ```toml
//! [[store]]
//! name = "mine"
//! kind = "command"
//! command = ["/usr/local/bin/composefs-store", "/srv/velarx"]
//! ```
//!
//! Or as a service: a socket unit (`ListenStream=`, `Accept=no`) starts it
//! with the listening socket as descriptor 3, and the entry is
//! `kind = "socket"` with `socket = "/run/composefs-store.sock"`.
//!
//! Several engines may use one store (up to `TENANTS`): each is a tenant,
//! and a layer or a file is removed only when no tenant keeps it.  What the
//! store knows of them is in `<root>/serve`, and its `Status` lists them.  A
//! tenant whose engine is gone for good keeps its files until it is
//! forgotten: `composefs-store --forget TENANT ROOT` forgets it and removes
//! what no other tenant keeps.

use std::path::PathBuf;
use std::sync::Arc;
use velarx_core::storage_driver::{self, ComposefsOptions, DriverParts, ImageServer, Pool};
use velarx_graph::varlink::Tenancy;
use velarx_graph::StorageDriver;

/// The most engines the store keeps at once.
const TENANTS: usize = 64;

/// The driver of the store at `root`, and where it keeps its tenants.
fn open(root: &std::path::Path) -> std::io::Result<(Arc<dyn StorageDriver>, Tenancy)> {
    let verity = velarx_storage::VerityMode::Off;
    let db = tokio::runtime::Runtime::new()?
        .block_on(velarx_db::Database::open(root.join("db.sqlite")))
        .map_err(std::io::Error::other)?;
    let pool = Pool::open(root, velarx_base::sync::SyncMode::default(), verity)?;
    let server = ImageServer::new(
        velarx_base::spawn::binary(),
        root.join("run"),
        Arc::new(velarx_config::Config::default()),
    );
    let parts = DriverParts {
        db,
        pool,
        staging_dir: root.join("staging"),
        fsverity: verity,
    };
    let tenancy = Tenancy {
        state_dir: root.join("serve"),
        tenants: TENANTS,
    };
    Ok((
        storage_driver::open(parts, &ComposefsOptions::new(server)),
        tenancy,
    ))
}

fn usage() -> ! {
    eprintln!("usage: composefs-store ROOT | composefs-store --forget TENANT ROOT");
    std::process::exit(2);
}

fn main() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [flag, tenant, root] if flag == "--forget" => {
            let tenant = tenant.to_str().unwrap_or_else(|| usage());
            let (driver, tenancy) = open(&PathBuf::from(root))?;
            velarx_graph::varlink::forget(driver, &tenancy, tenant)
        }
        [root] if root != "--forget" => velarx_graph::varlink::main(|| open(&PathBuf::from(root))),
        _ => usage(),
    }
}
