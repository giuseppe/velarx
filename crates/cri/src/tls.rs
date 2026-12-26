// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 for the streaming server (CRI-O's `stream_enable_tls`,
//! `stream_tls_cert`, `stream_tls_key`, `stream_tls_ca`): see
//! [`velarx_proto::tls`].

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

/// The acceptor of the streaming connections, read again from its files by
/// [`Tls::reload`]: a connection is accepted with the one of the instant it
/// came.  Clients that send no certificate are refused when a client CA is
/// given.
#[derive(Clone)]
pub struct Tls {
    files: Arc<(PathBuf, PathBuf, Option<PathBuf>)>,
    now: Arc<RwLock<tokio_rustls::TlsAcceptor>>,
}

impl Tls {
    pub fn load(cert: &Path, key: &Path, client_ca: Option<&Path>) -> Result<Self, String> {
        Ok(Self {
            now: Arc::new(RwLock::new(acceptor(cert, key, client_ca)?)),
            files: Arc::new((cert.into(), key.into(), client_ca.map(Path::to_path_buf))),
        })
    }

    /// Read the files again; on an error the acceptor stays the one it was.
    pub fn reload(&self) -> Result<(), String> {
        let (cert, key, ca) = &*self.files;
        let new = acceptor(cert, key, ca.as_deref())?;
        *self.now.write().unwrap_or_else(|e| e.into_inner()) = new;
        Ok(())
    }

    /// The acceptor of a connection that comes now.
    pub fn acceptor(&self) -> tokio_rustls::TlsAcceptor {
        self.now.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The directories of the files, which the process reads again.
    pub fn dirs(&self) -> Vec<PathBuf> {
        let (cert, key, ca) = &*self.files;
        [Some(cert), Some(key), ca.as_ref()]
            .into_iter()
            .flatten()
            .filter_map(|f| f.parent().map(Path::to_path_buf))
            .collect()
    }
}

fn acceptor(
    cert: &Path,
    key: &Path,
    client_ca: Option<&Path>,
) -> Result<tokio_rustls::TlsAcceptor, String> {
    velarx_proto::tls::server_config(cert, key, client_ca).map(tokio_rustls::TlsAcceptor::from)
}
