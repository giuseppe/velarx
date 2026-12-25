// SPDX-License-Identifier: Apache-2.0
//! The mapping of the CRI to the engine, with a mock engine: no daemon, no
//! sleeps.

mod fuzz_corpus;
mod internals;
mod metrics;
mod mock;
mod nri;
mod nri_containers;
mod nri_create;
mod nri_plugin;
mod nri_pods;
mod nri_updates;
mod podcheckpoint;
mod runtime;
mod server;
mod streaming;
