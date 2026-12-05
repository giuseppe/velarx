// SPDX-License-Identifier: Apache-2.0
//! The error type of the signature modules.

use thiserror::Error;

#[derive(Error, Debug)]
pub enum SignatureError {
    #[error("invalid signature format: {0}")]
    InvalidFormat(String),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type SignatureResult<T> = Result<T, SignatureError>;
