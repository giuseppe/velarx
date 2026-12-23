// SPDX-License-Identifier: Apache-2.0
//! The pools of the workers that hold credentials, and the answers the others get from them.

use super::exchange::Event;
use super::ports::connect_ports;
use super::{lost, worker_failed, Pool};
use crate::net::proto::{parse, Request};
use std::sync::Arc;
use velarx_registry::target::EndpointSpec;
use velarx_sys::spawner::Spawner;
use velarx_types::ImageResult;
use velarx_xchg_core as xchg;

impl Pool {
    /// A pool whose workers hold no credentials: `endpoints` has the
    /// brokered endpoints without them, `auth` the spec with its
    /// credentials of each brokered endpoint, given to a worker of its own
    /// that answers the `Authorization` the others ask the daemon for
    /// ([`RegistryClient::brokered_specs`]).
    ///
    /// [`RegistryClient::brokered_specs`]: velarx_registry::client::RegistryClient::brokered_specs
    pub fn new_brokered(
        spawner: Arc<Spawner>,
        endpoints: Vec<EndpointSpec>,
        auth: Vec<Option<EndpointSpec>>,
        max_workers: usize,
    ) -> Arc<Self> {
        let auth = auth
            .into_iter()
            .map(|spec| spec.map(|s| Pool::new(spawner.clone(), vec![s], 1)))
            .collect();
        let ports = connect_ports(&endpoints);
        Self::with_ports(spawner, endpoints, max_workers, ports, auth)
    }

    /// The `Authorization` of the endpoint of this pool (a pool of the
    /// worker that has its credentials).
    pub async fn authorize(
        self: &Arc<Self>,
        ask: &velarx_registry::client::AuthAsk,
    ) -> ImageResult<crate::net::proto::AuthReply> {
        let request = Request::Authorize(ask.clone());
        let mut x = self.begin(&request, 0, 0).await?;
        match x.next().await? {
            Event::Reply(body) => {
                let mut reply: crate::net::proto::AuthReply = parse(&body).map_err(lost)?;
                // (the port of its token service was refused)
                if let (true, Some(error)) = (reply.confined, &mut reply.error) {
                    *error = super::exchange::refusal_text(error);
                }
                Ok(reply)
            }
            Event::Data { .. } => Err(worker_failed("data for an authorization")),
        }
    }

    /// The answer to a worker's question about the `Authorization` of a
    /// brokered endpoint.  The worker is not trusted: an endpoint that is
    /// not brokered, and anything but pulling, are refused.
    pub(super) fn answer_auth<'a>(
        self: &'a Arc<Self>,
        body: &'a [u8],
    ) -> futures::future::BoxFuture<'a, crate::net::proto::AuthReply> {
        // boxed and Send by its type: the worker of the credentials is
        // another pool, but the compiler sees a cycle
        Box::pin(async move {
            let refused = |why: &str| crate::net::proto::AuthReply {
                header: None,
                error: Some(why.to_string()),
                ..Default::default()
            };
            let Ok(ask) = parse::<crate::net::proto::AuthRequest>(body) else {
                return refused("invalid authorization request");
            };
            let auth = self.auth.get(ask.endpoint).and_then(Option::as_ref);
            let verdict =
                xchg::auth_verdict(xchg::is_pull(ask.ask.actions.as_bytes()), auth.is_some());
            let auth = match (verdict, auth) {
                (xchg::Auth::Ask, Some(auth)) => auth,
                (xchg::Auth::OnlyPulls, _) => return refused("only pulls are brokered"),
                _ => return refused("not a brokered endpoint"),
            };
            match auth.authorize(&ask.ask).await {
                Ok(mut r) => {
                    // (taken in by the pool of that worker)
                    r.notices = Default::default();
                    r
                }
                Err(e) => refused(&e.to_string()),
            }
        })
    }
}
