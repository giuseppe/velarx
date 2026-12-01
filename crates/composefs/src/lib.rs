// SPDX-License-Identifier: Apache-2.0
//! The composefs store's own processes: the image server that serves the
//! layers of an image by FUSE (`velarx-monitor --image-server composefs`)
//! and the loader of the files of a lazy pull it asks the engine for.  The
//! engine starts the server through [`imageserver::start`]; the binary of
//! the monitor lists [`imageserver::NAME`] and [`imageserver::main`] in its
//! table of image servers.

pub mod imageserver;
mod lazy;
