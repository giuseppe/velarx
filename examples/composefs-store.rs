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
//! It keeps what it knows of the engines that use it in `<root>/serve`.

use std::path::PathBuf;
use std::sync::Arc;
use velarx_core::storage_driver::{self, ComposefsOptions, DriverParts, ImageServer, Pool};
use velarx_graph::varlink::Tenancy;

fn main() -> std::io::Result<()> {
    velarx_graph::varlink::main(|| {
        let mut args = std::env::args_os().skip(1);
        let (Some(root), None) = (args.next().map(PathBuf::from), args.next()) else {
            eprintln!("usage: composefs-store <root>");
            std::process::exit(2);
        };
        let verity = velarx_storage::VerityMode::Off;
        let db = tokio::runtime::Runtime::new()?
            .block_on(velarx_db::Database::open(root.join("db.sqlite")))
            .map_err(std::io::Error::other)?;
        let pool = Pool::open(&root, velarx_base::sync::SyncMode::default(), verity)?;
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
            tenants: 1,
        };
        Ok((
            storage_driver::open(parts, &ComposefsOptions::new(server)),
            tenancy,
        ))
    })
}
