// SPDX-License-Identifier: Apache-2.0
//! A signer of a Kubernetes cluster: the requests for certificates of its
//! name (CertificateSigningRequest, `certificates.k8s.io/v1`), each
//! approved and signed, or denied.
//!
//! This is the other end of `kube certificate`.  A request says a key and
//! nothing that is believed; what the signer decides on is what the API
//! server wrote next to it: who made the request, and for the token of a
//! pod the node of that pod.  A request is signed when it was made by the
//! service account the signer is told (the one of the pods that run `kube
//! certificate`, one on each node) with a token that says its node, for the
//! usages of `kube certificate` and no other.  The certificate is for that
//! node: what makes it ([`Sign`]) is given the request and the name of the
//! node, and what it returns is written to the request as it is (the
//! certificate first, then the authorities it is to be checked with).
//! Every other request of the name is denied, so that who made it is told
//! and does not wait.
//!
//! So a certificate with the name of a node is given to whoever holds a
//! token of that service account bound to a pod on that node, and to
//! nobody else.  Who may make a pod with that service account chooses the
//! node: the cluster keeps that to the controller of the DaemonSet.
//!
//! A request another has approved is signed if it is one this signer would
//! approve, and is marked as failed if not: it is never signed for a name
//! nothing tells.
//!
//! Nothing here asks for the state again and again.  The requests of the
//! name are listed once and watched; an API server that fails is asked
//! again after a wait that doubles each time, from the list.  A request
//! that changed under an answer, or is gone, is left: the watch tells it
//! again when there is something to do.

use crate::apply;
use crate::certificate::{said, Again, REQUEST_TIMEOUT, USAGES};
use crate::peers::{
    body, number, Cluster, Watch, LIST_TIMEOUT, MAX_EVENT, WATCH_AT_LEAST, WATCH_GRACE, WATCH_SECS,
    WATCH_SPREAD_SECS,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::time::Duration;

/// Where the API server writes the pod whose token made a request, and
/// the node of that pod (`spec.extra`).
/// The requests of one answer of a list, and the most bytes of it.  Few:
/// whoever may make requests (every node of a cluster may) chooses how
/// large each is, up to what the API server stores, and an answer is held
/// whole.
const PAGE: usize = 10;
const MAX_PAGE: usize = 32 * 1024 * 1024;
const POD: &str = "authentication.kubernetes.io/pod-name";
const NODE: &str = "authentication.kubernetes.io/node-name";

/// Why a request got no certificate from what signs.
#[derive(Debug, PartialEq, Eq)]
pub enum Unsigned {
    /// The request is not one to sign (its key, its proof): it is denied
    Request(String),
    /// The signer cannot sign (its key, its files): the command fails
    Signer(String),
}

/// What makes the certificate of a node: given the PKCS#10 request (PEM)
/// and the name of the node, the certificate and after it the authorities,
/// in PEM.
pub type Sign<'a> = &'a (dyn Fn(&str, &str) -> Result<String, Unsigned> + Sync);

/// What the signer was asked.
pub struct Options {
    /// Its name (`spec.signerName` of the requests it answers)
    pub signer: String,
    /// Who makes the requests it signs: `system:serviceaccount:NAMESPACE:NAME`
    pub account: String,
}

#[derive(Default, Deserialize)]
struct Meta {
    #[serde(default)]
    name: String,
    #[serde(default)]
    uid: String,
    #[serde(default, rename = "resourceVersion")]
    version: String,
    #[serde(default, rename = "continue")]
    more: Option<String>,
}

#[derive(Default, Deserialize)]
struct Spec {
    #[serde(default, rename = "signerName")]
    signer: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    extra: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    usages: Vec<String>,
    /// The PKCS#10 request, PEM in base64
    #[serde(default)]
    request: String,
}

#[derive(Default, Deserialize)]
struct Condition {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    status: String,
}

#[derive(Default, Deserialize)]
struct Status {
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    conditions: Vec<Condition>,
}

/// What the signer reads of a CertificateSigningRequest.
#[derive(Default, Deserialize)]
struct Csr {
    #[serde(default)]
    metadata: Meta,
    #[serde(default)]
    spec: Spec,
    #[serde(default)]
    status: Status,
}

impl Csr {
    fn has(&self, kind: &str) -> bool {
        self.status
            .conditions
            .iter()
            .any(|c| c.kind == kind && c.status != "False")
    }
}

/// What is done with a request.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// It is not of this signer, or it has its answer
    Nothing,
    /// It is not signed, and why
    Refuse(String),
    /// It is signed for the node `node`: the PKCS#10 request, in PEM
    Sign { node: String, request: String },
}

fn verdict(csr: &Csr, opts: &Options) -> Verdict {
    use base64::Engine;
    let answered = csr
        .status
        .certificate
        .as_deref()
        .is_some_and(|c| !c.is_empty())
        || csr.has("Denied")
        || csr.has("Failed");
    if csr.spec.signer != opts.signer || answered {
        return Verdict::Nothing;
    }
    if csr.spec.username != opts.account {
        return Verdict::Refuse(format!(
            "it was made by {}, not by {}",
            said(&csr.spec.username),
            opts.account
        ));
    }
    let one = |key: &str| match csr.spec.extra.get(key).map(Vec::as_slice) {
        Some([value]) if !value.is_empty() => Some(value.clone()),
        _ => None,
    };
    // (a token bound to a node and to no pod says a node too: whoever may
    // make tokens of the service account would choose it)
    let (Some(_), Some(node)) = (one(POD), one(NODE)) else {
        return Verdict::Refuse(
            "the API server does not say the pod and the node of who made it: the token of a \
             pod says them"
                .into(),
        );
    };
    // (the names of the nodes of a cluster are such; the name is written in
    // the certificate, and one that cannot be is the request's fault, not
    // the signer's)
    let named = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.';
    if !node.chars().all(named) {
        return Verdict::Refuse(format!(
            "the node {} of who made it has no name of a node",
            said(&node)
        ));
    }
    let usages: BTreeSet<&str> = csr.spec.usages.iter().map(String::as_str).collect();
    if usages != BTreeSet::from(USAGES) {
        return Verdict::Refuse(format!(
            "its usages are not {}",
            USAGES.map(|u| format!("`{u}`")).join(", ")
        ));
    }
    let request = base64::engine::general_purpose::STANDARD
        .decode(&csr.spec.request)
        .ok()
        .and_then(|pem| String::from_utf8(pem).ok());
    match request {
        Some(request) => Verdict::Sign { node, request },
        None => Verdict::Refuse("its request is not text in base64".into()),
    }
}

/// `object` with the condition `kind` added, for `why`.
fn with_condition(
    mut object: serde_json::Value,
    kind: &str,
    reason: &str,
    why: &str,
) -> serde_json::Value {
    let condition = serde_json::json!({
        "type": kind, "status": "True", "reason": reason, "message": why,
    });
    match object["status"]["conditions"].as_array_mut() {
        Some(conditions) => conditions.push(condition),
        None => object["status"]["conditions"] = serde_json::json!([condition]),
    }
    object
}

/// What a line of the watch says.
enum Event {
    /// A request as it is now, and the version of the watch after it
    Request(serde_json::Value, String),
    /// The request of this uid was removed, and the version of the watch
    /// after it
    Removed(String, String),
    /// The version of the watch, nothing else
    Bookmark(String),
    /// The version the watch was asked from is gone: the requests are
    /// listed again
    Expired,
}

fn event(line: &[u8]) -> Result<Event, String> {
    #[derive(Deserialize)]
    struct Line {
        r#type: String,
        object: serde_json::Value,
    }
    #[derive(Default, Deserialize)]
    struct Head {
        #[serde(default)]
        metadata: Meta,
        #[serde(default)]
        code: u16,
        #[serde(default)]
        message: String,
    }
    let bad = |e: serde_json::Error| format!("an event of the watch: {e}");
    let line: Line = serde_json::from_slice(line).map_err(bad)?;
    let head = Head::deserialize(&line.object).map_err(bad)?;
    match line.r#type.as_str() {
        "ADDED" | "MODIFIED" => Ok(Event::Request(line.object, head.metadata.version)),
        "DELETED" => Ok(Event::Removed(head.metadata.uid, head.metadata.version)),
        "BOOKMARK" => Ok(Event::Bookmark(head.metadata.version)),
        "ERROR" if head.code == 410 => Ok(Event::Expired),
        "ERROR" => Err(format!(
            "the watch of the requests: status {}: {}",
            head.code,
            said(&head.message)
        )),
        other => Err(format!("an event of the watch of type `{other}`")),
    }
}

/// Why the signer does not go on.
enum Failure {
    /// The API server: asked again after a while, from the list
    Api(String),
    /// What signs cannot: the command fails
    Signer(String),
}

/// The requests of the signer, as the API server tells them.
struct Api<'a> {
    client: reqwest::Client,
    cluster: Cluster,
    opts: &'a Options,
    sign: Sign<'a>,
    requests: url::Url,
    watch_secs: u64,
}

impl Api<'_> {
    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        url: &url::Url,
        timeout: Duration,
    ) -> Result<reqwest::Response, String> {
        let mut request = request.timeout(timeout);
        if let Some(token) = self.cluster.token()? {
            request = request.bearer_auth(token);
        }
        request.send().await.map_err(|e| format!("{url}: {e}"))
    }

    async fn get(
        &self,
        query: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<(reqwest::Response, url::Url), String> {
        let mut url = self.requests.clone();
        url.query_pairs_mut()
            .append_pair(
                "fieldSelector",
                &format!("spec.signerName={}", self.opts.signer),
            )
            .extend_pairs(query);
        let res = self
            .send(self.client.get(url.clone()), &url, timeout)
            .await?;
        Ok((res, url))
    }

    /// Write `object` to the part `part` of the request `name` (`approval`,
    /// `status`): the request as it is then; none when it changed
    /// meanwhile or is gone.
    async fn put(
        &self,
        name: &str,
        part: &str,
        object: &serde_json::Value,
    ) -> Result<Option<serde_json::Value>, String> {
        let mut url = self.requests.clone();
        url.path_segments_mut()
            .map_err(|()| {
                format!(
                    "the API server {:?}: not the address of a request",
                    self.cluster.server.url
                )
            })?
            .push(name)
            .push(part);
        let put = self.client.put(url.clone()).json(object);
        let res = self.send(put, &url, REQUEST_TIMEOUT).await?;
        match res.status().as_u16() {
            200 => serde_json::from_slice(&body(res, url.as_str(), MAX_EVENT).await?)
                .map(Some)
                .map_err(|e| format!("{url}: {e}")),
            404 | 409 => Ok(None),
            _ => Err(apply::refusal(res, url.as_str()).await),
        }
    }

    /// Say that the request `csr` is not signed, for `why`: denied, or
    /// failed when another approved it (one that is approved is not
    /// denied).  Whether it was said: not when the request changed
    /// meanwhile.
    async fn refuse(
        &self,
        object: serde_json::Value,
        csr: &Csr,
        why: &str,
    ) -> Result<bool, String> {
        let name = &csr.metadata.name;
        let (part, kind, did) = if csr.has("Approved") {
            ("status", "Failed", "not signed")
        } else {
            ("approval", "Denied", "denied")
        };
        let object = with_condition(object, kind, "NotOfANode", why);
        let said_so = self.put(name, part, &object).await?.is_some();
        if said_so {
            eprintln!("the request {} was {did}: {why}", said(name));
        }
        Ok(said_so)
    }

    /// Answer the request `object`, when it is one to answer.  Whether it
    /// has its answer now, by this signer.
    async fn answer(&self, object: serde_json::Value) -> Result<bool, Failure> {
        use base64::Engine;
        let csr = Csr::deserialize(&object)
            .map_err(|e| Failure::Api(format!("a request of the API server: {e}")))?;
        let name = &csr.metadata.name;
        let (node, request) = match verdict(&csr, self.opts) {
            Verdict::Nothing => return Ok(false),
            Verdict::Refuse(why) => {
                return self.refuse(object, &csr, &why).await.map_err(Failure::Api)
            }
            Verdict::Sign { node, request } => (node, request),
        };
        let certificates = match (self.sign)(&request, &node) {
            Ok(certificates) => certificates,
            Err(Unsigned::Signer(why)) => return Err(Failure::Signer(why)),
            Err(Unsigned::Request(why)) => {
                return self.refuse(object, &csr, &why).await.map_err(Failure::Api)
            }
        };
        let mut object = object;
        if !csr.has("Approved") {
            let why = format!("made by {} on the node {node}", self.opts.account);
            let approved = with_condition(object, "Approved", "OfANode", &why);
            match self.put(name, "approval", &approved).await {
                Ok(Some(now)) => object = now,
                Ok(None) => return Ok(false),
                Err(e) => return Err(Failure::Api(e)),
            }
        }
        object["status"]["certificate"] = base64::engine::general_purpose::STANDARD
            .encode(&certificates)
            .into();
        let signed = self.put(name, "status", &object).await;
        let signed = signed.map_err(Failure::Api)?.is_some();
        if signed {
            eprintln!(
                "the request {} was signed for the node {}",
                said(name),
                said(&node)
            );
        }
        Ok(signed)
    }

    /// Answer the requests there are: the uids of those answered, and the
    /// version to watch from.
    async fn list(&self) -> Result<(BTreeSet<String>, String), Failure> {
        #[derive(Deserialize)]
        struct List {
            #[serde(default)]
            metadata: Meta,
            #[serde(default)]
            items: Vec<serde_json::Value>,
        }
        let mut answered = BTreeSet::new();
        let page = PAGE.to_string();
        let mut more = String::new();
        loop {
            let mut query = vec![("limit", page.as_str())];
            if !more.is_empty() {
                query.push(("continue", &more));
            }
            let (res, url) = self.get(&query, LIST_TIMEOUT).await.map_err(Failure::Api)?;
            if res.status().as_u16() != 200 {
                return Err(Failure::Api(apply::refusal(res, url.as_str()).await));
            }
            let list = body(res, url.as_str(), MAX_PAGE).await;
            let list: List = list
                .and_then(|l| serde_json::from_slice(&l).map_err(|e| format!("{url}: {e}")))
                .map_err(Failure::Api)?;
            for object in list.items {
                self.answer_once(object, &mut answered).await?;
            }
            match list.metadata.more.filter(|m| !m.is_empty()) {
                Some(next) => more = next,
                None => return Ok((answered, list.metadata.version)),
            }
        }
    }

    /// [`Api::answer`], unless this signer answered the request since the
    /// list: the watch tells each of its own writes, with a request that
    /// has no certificate yet after the approval.
    async fn answer_once(
        &self,
        object: serde_json::Value,
        answered: &mut BTreeSet<String>,
    ) -> Result<(), Failure> {
        let uid = object["metadata"]["uid"].as_str().unwrap_or_default();
        if answered.contains(uid) {
            return Ok(());
        }
        let uid = uid.to_string();
        if self.answer(object).await? {
            answered.insert(uid);
        }
        Ok(())
    }

    /// The changes of the requests after `version`; none when that version
    /// is gone.
    async fn watch(&self, version: &str) -> Result<Option<Watch>, String> {
        let secs = self.watch_secs.to_string();
        let (res, url) = self
            .get(
                &[
                    ("watch", "true"),
                    ("allowWatchBookmarks", "true"),
                    ("resourceVersion", version),
                    ("timeoutSeconds", &secs),
                ],
                Duration::from_secs(self.watch_secs) + WATCH_GRACE,
            )
            .await?;
        match res.status().as_u16() {
            200 => Ok(Some(Watch::new(res, url.to_string()))),
            410 => Ok(None),
            _ => Err(apply::refusal(res, url.as_str()).await),
        }
    }

    /// One list of the requests and the watches after it, until the
    /// requests are to be listed again (the version of a watch is gone) or
    /// something fails.  A watch the server did not keep is a failure of
    /// the server, as for `kube peers`.
    async fn follow(&self, again: &mut Again) -> Result<(), Failure> {
        let (mut answered, mut version) = self.list().await?;
        loop {
            let started = tokio::time::Instant::now();
            let mut gone = false;
            match self.watch(&version).await.map_err(Failure::Api)? {
                None => gone = true,
                Some(mut watch) => {
                    while let Some(line) = watch.line().await.map_err(Failure::Api)? {
                        match event(&line).map_err(Failure::Api)? {
                            Event::Request(object, after) => {
                                version = after;
                                self.answer_once(object, &mut answered).await?;
                            }
                            Event::Removed(uid, after) => {
                                version = after;
                                answered.remove(&uid);
                            }
                            Event::Bookmark(after) => version = after,
                            Event::Expired => {
                                gone = true;
                                break;
                            }
                        }
                    }
                }
            }
            let lasted = started.elapsed();
            if lasted >= WATCH_AT_LEAST {
                again.failed = 0;
            } else {
                let why = format!(
                    "the API server {} a watch of {} seconds after {} ms",
                    if gone { "took back" } else { "ended" },
                    self.watch_secs,
                    lasted.as_millis()
                );
                again.pause(&why).await;
            }
            if gone {
                return Ok(());
            }
        }
    }
}

/// Answer the requests of the signer of `opts` in `cluster` with the
/// certificates `sign` makes, until it cannot make one.
pub async fn run(cluster: &Cluster, opts: &Options, sign: Sign<'_>) -> Result<Infallible, String> {
    let who = number(&opts.signer);
    let requests = url::Url::parse(&format!(
        "{}/apis/certificates.k8s.io/v1/certificatesigningrequests",
        cluster.server.url
    ))
    .map_err(|e| format!("the API server {:?}: {e}", cluster.server.url))?;
    let api = Api {
        client: apply::client(cluster.server.insecure, &cluster.server.secrets)?,
        cluster: cluster.clone(),
        opts,
        sign,
        requests,
        watch_secs: WATCH_SECS + who % WATCH_SPREAD_SECS,
    };
    let mut again = Again { who, failed: 0 };
    loop {
        match api.follow(&mut again).await {
            Ok(()) => {}
            Err(Failure::Api(why)) => again.pause(&why).await,
            Err(Failure::Signer(why)) => return Err(why),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> Options {
        Options {
            signer: "example.com/nodes".into(),
            account: "system:serviceaccount:velarx:node".into(),
        }
    }

    /// A request as the API server tells it: made by `username` with a
    /// token of a pod on each of `nodes`.
    fn csr(username: &str, nodes: &[&str], usages: &[&str], status: serde_json::Value) -> Csr {
        Csr::deserialize(serde_json::json!({
            "metadata": {"name": "r", "uid": "u"},
            "spec": {
                "signerName": "example.com/nodes",
                "username": username,
                "extra": {POD: ["pod-1"], NODE: nodes},
                "usages": usages,
                // "request"
                "request": "cmVxdWVzdA==",
            },
            "status": status,
        }))
        .unwrap()
    }

    const ACCOUNT: &str = "system:serviceaccount:velarx:node";

    /// The request of the service account, made on a node for the usages of
    /// `kube certificate`, is signed for that node, approved or not;
    /// nothing else is.
    #[test]
    fn a_request_is_signed_for_the_node_the_api_server_says() {
        let none = || serde_json::json!({});
        let signed = Verdict::Sign {
            node: "node-1".into(),
            request: "request".into(),
        };
        assert_eq!(
            verdict(&csr(ACCOUNT, &["node-1"], &USAGES, none()), &opts()),
            signed
        );
        // (the order of the usages is not the signer's)
        let turned = ["server auth", "client auth", "digital signature"];
        assert_eq!(
            verdict(&csr(ACCOUNT, &["node-1"], &turned, none()), &opts()),
            signed
        );
        let approved = serde_json::json!({"conditions": [{"type": "Approved", "status": "True"}]});
        assert_eq!(
            verdict(&csr(ACCOUNT, &["node-1"], &USAGES, approved), &opts()),
            signed
        );

        let refused = |csr: Csr| match verdict(&csr, &opts()) {
            Verdict::Refuse(why) => why,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            refused(csr(
                "system:serviceaccount:velarx:other",
                &["node-1"],
                &USAGES,
                none()
            )),
            "it was made by system:serviceaccount:velarx:other, not by \
             system:serviceaccount:velarx:node"
        );
        // (a token that is not of a pod, and what no API server writes)
        for nodes in [&[][..], &[""], &["node-1", "node-2"]] {
            assert!(
                refused(csr(ACCOUNT, nodes, &USAGES, none())).starts_with("the API server does"),
                "{nodes:?}"
            );
        }
        for usages in [
            &USAGES[..2],
            &[
                "digital signature",
                "client auth",
                "server auth",
                "cert sign",
            ],
        ] {
            assert!(
                refused(csr(ACCOUNT, &["node-1"], usages, none())).starts_with("its usages"),
                "{usages:?}"
            );
        }
        // (a token bound to a node, which is of no pod)
        let mut of_no_pod = csr(ACCOUNT, &["node-1"], &USAGES, none());
        of_no_pod.spec.extra.remove(POD);
        assert!(refused(of_no_pod).starts_with("the API server does"));
        for name in ["Node-1", "node 1", "n\u{f6}de", "node/1"] {
            assert!(
                refused(csr(ACCOUNT, &[name], &USAGES, none())).ends_with("has no name of a node"),
                "{name}"
            );
        }
        let mut not_text = csr(ACCOUNT, &["node-1"], &USAGES, none());
        not_text.spec.request = "?".into();
        assert_eq!(refused(not_text), "its request is not text in base64");
    }

    /// A request that has its answer, or is another signer's, is left.
    #[test]
    fn a_request_that_is_answered_or_of_another_signer_is_left() {
        for status in [
            serde_json::json!({"certificate": "Yw=="}),
            serde_json::json!({"conditions": [{"type": "Denied", "status": "True"}]}),
            serde_json::json!({"conditions": [{"type": "Failed", "status": "True"}]}),
        ] {
            let left = csr(
                "system:serviceaccount:velarx:other",
                &[],
                &[],
                status.clone(),
            );
            assert_eq!(verdict(&left, &opts()), Verdict::Nothing, "{status}");
        }
        let mut other = csr(ACCOUNT, &["node-1"], &USAGES, serde_json::json!({}));
        other.spec.signer = "example.com/others".into();
        assert_eq!(verdict(&other, &opts()), Verdict::Nothing);
    }

    /// A condition is added to those a request has, which stay.
    #[test]
    fn a_condition_is_added_to_those_of_a_request() {
        let first = with_condition(serde_json::json!({"status": {}}), "Approved", "A", "a");
        let both = with_condition(first, "Failed", "B", "b");
        assert_eq!(
            both,
            serde_json::json!({"status": {"conditions": [
                {"type": "Approved", "status": "True", "reason": "A", "message": "a"},
                {"type": "Failed", "status": "True", "reason": "B", "message": "b"},
            ]}})
        );
        let none = with_condition(serde_json::json!({}), "Denied", "C", "c");
        assert_eq!(none["status"]["conditions"][0]["type"], "Denied");
    }
}
