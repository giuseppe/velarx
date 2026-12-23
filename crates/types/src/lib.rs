// SPDX-License-Identifier: Apache-2.0
//! The types the layers of the engine share (see Cargo.toml).

pub mod checked;
pub mod db;
pub mod digest;
pub mod docker;
pub mod error;
pub mod layer;
pub mod oci;
pub mod reference;
pub mod transport;

pub use checked::{Checked, Image, Parsed};
pub use db::{DbError, DbResult};
#[cfg(feature = "sqlite")]
pub use db::{SqlError, SqlResult};
pub use error::{
    not_lazy_text, printable, HttpError, ImageError, ImageResult, NotLazyLayer, TlsError,
};
pub use layer::{chain_ids, LayerKey};
pub use oci::*;
pub use reference::ImageReference;
pub use velarx_inline_core::holds_inline;
