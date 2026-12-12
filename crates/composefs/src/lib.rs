// SPDX-License-Identifier: Apache-2.0
//! The composefs store's part of the monitor: the FUSE file system that
//! serves the layers of an image ([`serve`], `velarx_wire::fsserve`) and the
//! loader of the files of a lazy pull it asks the engine for.  The engine
//! mounts the file system and makes the job; the binary of the monitor lists
//! [`serve::NAME`] and [`serve::prepare`] in its table of providers.

mod lazy;
pub mod serve;
