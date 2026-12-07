// SPDX-License-Identifier: Apache-2.0
//! TLS 1.3 for the streaming server (CRI-O's `stream_enable_tls`,
//! `stream_tls_cert`, `stream_tls_key`, `stream_tls_ca`): see
//! [`velarx_proto::tls`].

use std::path::Path;

/// The acceptor of the streaming connections.  Clients that send no
/// certificate are refused when `client_ca` is given.
pub fn acceptor(
    cert: &Path,
    key: &Path,
    client_ca: Option<&Path>,
) -> Result<tokio_rustls::TlsAcceptor, String> {
    velarx_proto::tls::server_config(cert, key, client_ca).map(tokio_rustls::TlsAcceptor::from)
}
