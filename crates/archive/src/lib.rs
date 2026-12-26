// SPDX-License-Identifier: Apache-2.0
//! Archives without the store: a directory as the tar stream of a layer
//! (`dirtar`, with the holes of its files: `holes`), the guard of a stream
//! that should be an archive (`guard`), and the xz and bzip2 archives
//! extracted by the confined system programs (`external`).

pub mod dirtar;
pub mod external;
pub mod guard;
pub mod holes;
