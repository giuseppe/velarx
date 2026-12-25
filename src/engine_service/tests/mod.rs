// SPDX-License-Identifier: Apache-2.0
//! The tests of the engine service, by subject; the helpers they share are here.

mod builds;
mod calls;
mod client;
mod convert;
mod holds;
mod interface;
mod leases;
mod pipes;
mod sessions;

use super::*;
use crate::daemon::{build_services, Role};
use std::io::Read;
use std::path::Path;
use velarx_config::Config;
use velarx_db::RecordState;
use velarx_proto::connect::{self, connect_checked};
use velarx_proto::engine::EngineProxy;

/// The text a service sends for `GetInterfaceDescription` (the file,
/// embedded) is what the descriptors of the types and methods say.
#[test]
fn the_description_served_is_what_the_types_say() {
    assert_eq!(velarx_proto::interfaces::engine(), service::description());
}

/// The file is made from the types: when they change it changes.
/// `VELARX_WRITE_INTERFACES=1` writes it.
#[test]
fn the_interface_file_is_current() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("interfaces/org.velarx.Engine.varlink");
    let text = definition();
    if std::env::var_os("VELARX_WRITE_INTERFACES").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    let on_disk = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        on_disk == text,
        "{} is not what the types make; run VELARX_WRITE_INTERFACES=1 cargo test --lib \
         engine_service and commit it",
        path.display()
    );
    for method in ["GetInfo", "Ping", "ContainerList", "ImageList"] {
        assert!(text.contains(&format!("method {method}(")), "{method}");
    }
    assert!(text.contains("error Failed ("), "{text}");
    assert!(!text.contains("error Api"), "{text}");
}

/// The engine with services in a directory of its own.
async fn engine_in(dir: &Path) -> Engine {
    engine_with(dir, |_| {}).await
}

async fn engine_with(dir: &Path, tune: impl FnOnce(&mut Config)) -> Engine {
    let mut config = Config::default();
    tune(&mut config);
    config.server.state_dir = dir.join("run");
    config.server.root_dir = dir.join("root");
    config.server.socket = dir.join("run/velarx.sock");
    config.storage.root = dir.join("storage");
    config.storage.gc_interval_secs = 0;
    // (an import reads its tar through the origin of a path, which is
    // not next to the test executable)
    config.pull.dir_path = velarx_base::testing::built_binary("velarx-dir");
    let state = build_services(Arc::new(config), &dir.join("config.toml"), &Role::Server)
        .await
        .unwrap();
    Engine::new(state, Holds::default())
}

fn serve(socket: &Path, engine: Engine) {
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    tokio::task::spawn_local(activation::serve_varlink(
        listener,
        None,
        |_| true,
        activation::Limits::default(),
        "engine test",
        engine,
    ));
}

/// The engine serving a socket for the blocking client of the command
/// line: `run` gets the path of the socket and runs in a thread of its
/// own (the service is not `Send`).
async fn with_client<T: Send + 'static>(
    dir: &Path,
    run: impl FnOnce(std::path::PathBuf) -> T + Send + 'static,
) -> T {
    let engine = engine_in(dir).await;
    let local = tokio::task::LocalSet::new();
    let socket = dir.join("engine.sock");
    local
        .run_until(async move {
            serve(&socket, engine);
            tokio::task::spawn_blocking(move || run(socket))
                .await
                .unwrap()
        })
        .await
}
