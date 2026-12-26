// SPDX-License-Identifier: Apache-2.0
//! The ssh agents of a client, forwarded through its session
//! (`SSH.ForwardAgent`), as a build of velarx asks for them: the broker
//! socket of `velarx_wire::buildopts` (the build writes the index of an
//! agent, 4 bytes big-endian, and is answered one byte, 0 with a connected
//! socket or 1 when there is none).  Each socket handed over is relayed to
//! a forward of the session's agent.

use crate::proto::moby::sshforward::v1::BytesMessage;
use crate::session::Session;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The bytes of one message of a forward, at most.
const CHUNK: usize = 32 * 1024;

/// The broker of the agents `ids` of `session`: the end the build gets,
/// and the task that serves the other until the build closes its end.
pub(crate) fn broker(
    session: Arc<Session>,
    ids: Vec<String>,
) -> std::io::Result<(OwnedFd, tokio::task::JoinHandle<()>)> {
    let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
    ours.set_nonblocking(true)?;
    let ours = tokio::net::UnixStream::from_std(ours)?;
    let task = tokio::spawn(async move {
        if let Err(e) = serve(ours, &session, &ids).await {
            tracing::debug!("the broker of the ssh agents of {}: {e}", session.id);
        }
    });
    Ok((theirs.into(), task))
}

async fn serve(
    mut broker: tokio::net::UnixStream,
    session: &Arc<Session>,
    ids: &[String],
) -> std::io::Result<()> {
    loop {
        let mut index = [0u8; 4];
        match broker.read_exact(&mut index).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        }
        let Some(id) = ids.get(u32::from_be_bytes(index) as usize) else {
            broker.write_all(&[1]).await?;
            continue;
        };
        let (agent, build) = std::os::unix::net::UnixStream::pair()?;
        agent.set_nonblocking(true)?;
        let agent = tokio::net::UnixStream::from_std(agent)?;
        let (session, id) = (session.clone(), id.clone());
        tokio::spawn(async move {
            if let Err(e) = forward(agent, &session, &id).await {
                tracing::debug!("the ssh agent {id} of {}: {e}", session.id);
            }
        });
        broker
            .async_io(tokio::io::Interest::WRITABLE, || {
                velarx_sys::scm::send(broker.as_fd(), &[0], &[build.as_fd()])
            })
            .await?;
    }
}

/// Relay `conn` with a forward of the agent `id` of the session, both
/// ways, until both end.
async fn forward(conn: tokio::net::UnixStream, session: &Session, id: &str) -> Result<(), String> {
    let (mut read, mut write) = conn.into_split();
    let (tx, rx) = tokio::sync::mpsc::channel::<BytesMessage>(16);
    let up = async move {
        let mut buf = vec![0u8; CHUNK];
        loop {
            let n = read.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Ok::<_, String>(());
            }
            if tx
                .send(BytesMessage {
                    data: buf[..n].to_vec(),
                })
                .await
                .is_err()
            {
                return Ok(());
            }
        }
    };
    // (the client answers the call once the agent says something, which
    // is once it was asked: what the build writes goes out meanwhile)
    let down = async move {
        let mut answers = session
            .forward_agent(id, tokio_stream::wrappers::ReceiverStream::new(rx))
            .await
            .map_err(|s| s.message().to_string())?;
        while let Some(m) = answers
            .message()
            .await
            .map_err(|s| s.message().to_string())?
        {
            write.write_all(&m.data).await.map_err(|e| e.to_string())?;
        }
        write.shutdown().await.map_err(|e| e.to_string())
    };
    // (each way ends the other: the build that closes ends the forward,
    // the agent that closes ends the connection)
    let (up, down) = tokio::join!(up, down);
    up.and(down)
}
