// SPDX-License-Identifier: Apache-2.0
//! The attach and exec sessions in progress, and the replies that list them.

use super::*;

/// The names of the sessions in progress, for `SessionCloseStdin` and
/// `SessionDetach`: what each is told goes to its engine end.
#[derive(Default)]
pub struct Sessions {
    pub(super) open:
        std::sync::Mutex<std::collections::HashMap<String, velarx_proto::stream::Controls>>,
}

/// A session in the list of its engine, until it is dropped.
pub(super) struct Listed(pub(super) Arc<Sessions>, pub(super) String);

impl Drop for Listed {
    fn drop(&mut self) {
        self.0.open.locked().remove(&self.1);
    }
}

impl Sessions {
    /// A call of the frontend to the session `name`, answered once the
    /// session dealt with it (one that ended is not an error: there is
    /// nothing left to do).
    pub(super) async fn tell(
        &self,
        name: &str,
        what: velarx_proto::stream::Control,
    ) -> Result<(), EngineError> {
        let controls = self.open.locked().get(name).cloned();
        match controls {
            Some(c) => {
                velarx_proto::stream::call(&c, what).await;
                Ok(())
            }
            None => Err(EngineError::invalid(format!("no session {name}"))),
        }
    }
}

/// The replies of a session.
pub(super) type SessionReplies = std::pin::Pin<
    Box<
        dyn futures::Stream<
                Item = (
                    Result<zlink::Reply<SessionReply>, EngineError>,
                    Vec<OwnedFd>,
                ),
            > + Send,
    >,
>;

/// A call of a session that failed: its one reply.
pub(super) fn session_failed(e: EngineError) -> SessionReplies {
    Box::pin(futures::stream::once(std::future::ready((
        Err(e),
        Vec::new(),
    ))))
}

/// The replies of a `more` call.
pub(super) type Replies<T> =
    std::pin::Pin<Box<dyn futures::Stream<Item = Result<zlink::Reply<T>, EngineError>> + Send>>;

/// The replies of a list: one record each, the last with `continues:
/// false`; an empty list is one reply without a record.  A list is asked for
/// with `more`.
pub(super) fn list_replies<R: Send + 'static, T: Send + 'static>(
    more: bool,
    method: &str,
    listed: Result<Vec<R>, EngineError>,
    wrap: fn(Option<R>) -> T,
) -> Replies<T> {
    use futures::stream;
    if let Err(e) = needs_more(
        more,
        format!("{method} answers one record a reply: call it with more"),
    ) {
        return refused(e);
    }
    match listed {
        Err(e) => refused(e),
        Ok(list) if list.is_empty() => Box::pin(stream::once(std::future::ready(Ok(
            zlink::Reply::new(Some(wrap(None))).set_continues(Some(false)),
        )))),
        Ok(list) => {
            let last = list.len() - 1;
            Box::pin(stream::iter(list.into_iter().enumerate().map(
                move |(i, record)| {
                    Ok(zlink::Reply::new(Some(wrap(Some(record)))).set_continues(Some(i < last)))
                },
            )))
        }
    }
}

/// The replies of a call that failed: the error, once.
pub(super) fn refused<T: Send + 'static>(e: EngineError) -> Replies<T> {
    Box::pin(futures::stream::once(std::future::ready(Err(e))))
}

/// A call that answers a record a reply is refused unless it is made with
/// `more`.
pub(super) fn needs_more(more: bool, message: impl Into<String>) -> Result<(), EngineError> {
    if more {
        return Ok(());
    }
    Err(EngineError::InvalidArgument {
        cause: "expected more".into(),
        message: message.into(),
    })
}
