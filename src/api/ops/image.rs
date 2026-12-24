// SPDX-License-Identifier: Apache-2.0
//! The operations on images.

use super::ByteStream;
use futures::StreamExt;

/// Write `input` to a file of the staging area; with `accept`, only while
/// it is that kind of archive: what is not one ends the stream with an
/// `InvalidData` error at its first block.
pub(crate) async fn spool(
    service: &velarx_core::services::ImageService,
    mut input: ByteStream,
    accept: Option<velarx_content::archive::guard::Accept>,
) -> std::io::Result<std::fs::File> {
    let file = service.spool()?;
    // (the zeros of the tar are holes of the file)
    let mut out = velarx_storage::SparseWriter::new(file.try_clone()?);
    let mut guard = accept.map(velarx_content::archive::guard::Guard::new);
    while let Some(piece) = input.next().await {
        let piece = piece?;
        if let Some(g) = &mut guard {
            g.feed(&piece)?;
        }
        out = tokio::task::spawn_blocking(move || out.write(&piece).map(|()| out))
            .await
            .map_err(std::io::Error::other)??;
    }
    if let Some(g) = &mut guard {
        g.end()?;
    }
    tokio::task::spawn_blocking(move || out.finish())
        .await
        .map_err(std::io::Error::other)??;
    Ok(file)
}

/// The message for what a load got and is no image archive (podman's words).
pub(crate) fn unknown_format_message(e: &std::io::Error) -> String {
    format!("payload does not match any of the supported image formats: (oci-archive, docker-archive): {e}")
}
