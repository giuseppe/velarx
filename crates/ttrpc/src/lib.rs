// SPDX-License-Identifier: Apache-2.0
//! ttrpc over a multiplexed socket, unary calls only: the transport of NRI
//! (the plugin interface of containerd and CRI-O) on tokio and prost.
//!
//! A plugin and the runtime talk over one socket.  [`Mux`] cuts it into
//! numbered connections; on each, a [`Client`] makes calls and [`serve`]
//! answers them.  NRI uses the connection 1 for the calls the runtime makes
//! to the plugin and 2 for those the plugin makes to the runtime
//! ([`PLUGIN_CONN`], [`RUNTIME_CONN`]).  The heads of the frames and of the
//! messages are `velarx-ttrpc-core`; this crate is the tasks and the queues.
//!
//! ```ignore
//! // the runtime's side of a socket accepted from a plugin
//! // (both open before the socket is read: the plugin calls at once)
//! let (mux, [runtime, plugin]) = Mux::with_conns(socket, [RUNTIME_CONN, PLUGIN_CONN])?;
//! let plugin = Client::new(plugin);            // calls on the plugin
//! tokio::spawn(serve(runtime, handler));       // the plugin's calls
//! let reply: ConfigureResponse =
//!     plugin.call("nri.pkg.api.v1alpha1.Plugin", "Configure", &request, Some(timeout)).await?;
//! ```
//!
//! What is not here, on purpose: streams (a request that opens one is
//! answered `Unimplemented`), metadata, the timeouts of the peer's calls
//! beyond the one a request carries, and any dependency on the NRI protobuf
//! (the messages of NRI are `velarx-nri-proto`; here a payload is a `prost`
//! message or its bytes).

pub mod client;
pub mod fuzzing;
pub mod message;
pub mod mux;
pub mod server;
pub mod status;

pub use client::{CallError, Client};
pub use mux::{Conn, ConnReader, ConnWriter, Incoming, Mux, MuxError, OpenError, SendError};
pub use server::{serve, Answer, BoxFuture, Call, Handler, ServeError};
pub use status::{Code, Status};

/// The connection of the calls the runtime makes to the plugin (the
/// `Plugin` service).
pub const PLUGIN_CONN: u32 = 1;
/// The connection of the calls the plugin makes to the runtime (the
/// `Runtime` service).
pub const RUNTIME_CONN: u32 = 2;
