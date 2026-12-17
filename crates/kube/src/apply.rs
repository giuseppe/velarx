// SPDX-License-Identifier: Apache-2.0
//! `kube apply` (podman's `POST /libpod/kube/apply`): the documents of a
//! YAML body are created in a Kubernetes cluster, through its API server,
//! with the cluster and the credentials of a kubeconfig file of this host
//! (pkg/domain/infra/abi/apply.go).  Services and PersistentVolumeClaims
//! first, then Pods; other kinds are refused.  This process reads the
//! kubeconfig and the files it names ([`prepare`]) before the process
//! confines itself, and makes the requests ([`send`]) after: the one thing
//! it may do on the network is to connect to the port of the API server.

use serde_json::Value;
use std::path::Path;
use std::time::Duration;

/// How long a connection to the API server may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long one request may take, answer included.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// How much of the body of a refusal is kept for the error.
const MAX_ERROR_BODY: usize = 64 * 1024;

/// A document to create: the YAML text as it was given, and the URL of
/// the API server it is posted to.
#[derive(Debug, Clone, PartialEq)]
pub struct Document {
    pub url: String,
    pub body: String,
}

/// What the requests trust and who they are, from the kubeconfig: PEM
/// texts and the bearer token.  Never logged.
#[derive(Default, Clone, PartialEq)]
pub struct Secrets {
    pub ca: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub token: Option<String>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secrets")
            .field("ca", &self.ca.is_some())
            .field("cert", &self.cert.is_some())
            .field("key", &self.key.as_ref().map(|_| "<redacted>"))
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// What `kube apply` sends.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub documents: Vec<Document>,
    /// The port of the API server: the one TCP port the process may
    /// connect to
    pub port: u16,
    /// The server's certificate is not checked
    pub insecure: bool,
    pub secrets: Secrets,
}

#[derive(Debug, Default, Clone)]
pub struct ApplyOptions {
    /// The kubeconfig file
    pub kubeconfig: String,
    /// A CA file, or `insecure` to skip the server's verification
    pub ca_cert_file: String,
    /// default: `default`
    pub namespace: String,
}

/// The cluster and the user of a kubeconfig: those of its
/// `current-context`, as kubectl takes them, and with none its one
/// cluster and its one user.
#[derive(Default, PartialEq)]
pub struct Cluster {
    pub server: String,
    pub ca_file: Option<String>,
    pub ca_data: Option<Vec<u8>>,
    pub cert_file: Option<String>,
    pub key_file: Option<String>,
    pub cert_data: Option<Vec<u8>>,
    pub key_data: Option<Vec<u8>>,
    pub token: Option<String>,
    /// The file of the token, which wins over `token`
    pub token_file: Option<String>,
}

impl std::fmt::Debug for Cluster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cluster")
            .field("server", &self.server)
            .field("ca_file", &self.ca_file)
            .field("ca_data", &self.ca_data.as_ref().map(Vec::len))
            .field("cert_file", &self.cert_file)
            .field("key_file", &self.key_file)
            .field("cert_data", &self.cert_data.as_ref().map(Vec::len))
            .field("key_data", &self.key_data.as_ref().map(|_| "<redacted>"))
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("token_file", &self.token_file)
            .finish()
    }
}

fn s<'a>(v: &'a Value, path: &str) -> Option<&'a str> {
    v.pointer(path)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

fn data(v: &Value, path: &str) -> Result<Option<Vec<u8>>, String> {
    use base64::Engine;
    match s(v, path) {
        None => Ok(None),
        Some(b) => base64::engine::general_purpose::STANDARD
            .decode(b.trim())
            .map(Some)
            .map_err(|e| format!("kubeconfig {path}: {e}")),
    }
}

/// The entry of the list `list` of a kubeconfig that has the name `name`.
fn named<'a>(doc: &'a Value, list: &str, name: &str) -> Result<&'a Value, String> {
    doc.get(list)
        .and_then(Value::as_array)
        .and_then(|entries| entries.iter().find(|e| s(e, "/name") == Some(name)))
        .ok_or_else(|| format!("kubeconfig: {name:?} is not in its {list}"))
}

/// Read a kubeconfig.
pub fn parse_kubeconfig(text: &str) -> Result<Cluster, String> {
    let docs = super::yaml::parse_documents(text).map_err(|e| format!("kubeconfig: {e}"))?;
    let doc = docs.first().ok_or("kubeconfig: empty")?;
    let (cluster, user) = match s(doc, "/current-context") {
        Some(current) => {
            let context = named(doc, "contexts", current)?;
            let cluster = s(context, "/context/cluster")
                .ok_or_else(|| format!("kubeconfig: the context {current:?} has no cluster"))?;
            let user = match s(context, "/context/user") {
                Some(user) => Some(named(doc, "users", user)?),
                None => None,
            };
            (Some(named(doc, "clusters", cluster)?), user)
        }
        None => {
            // (which of them is meant is not said: none is guessed)
            let more = |list: &str| {
                doc.get(list)
                    .and_then(Value::as_array)
                    .is_some_and(|entries| entries.len() > 1)
            };
            if more("clusters") || more("users") {
                return Err(
                    "kubeconfig: no current-context, and more than one cluster or user".into(),
                );
            }
            (doc.pointer("/clusters/0"), doc.pointer("/users/0"))
        }
    };
    let cluster = cluster.unwrap_or(&Value::Null);
    let user = user.unwrap_or(&Value::Null);
    let server = s(cluster, "/cluster/server")
        .ok_or("kubeconfig: no cluster with a server")?
        .trim_end_matches('/')
        .to_string();
    Ok(Cluster {
        server,
        ca_file: s(cluster, "/cluster/certificate-authority").map(str::to_string),
        ca_data: data(cluster, "/cluster/certificate-authority-data")?,
        cert_file: s(user, "/user/client-certificate").map(str::to_string),
        key_file: s(user, "/user/client-key").map(str::to_string),
        cert_data: data(user, "/user/client-certificate-data")?,
        key_data: data(user, "/user/client-key-data")?,
        token: s(user, "/user/token").map(str::to_string),
        token_file: s(user, "/user/tokenFile").map(str::to_string),
    })
}

/// The documents of a multi-document YAML text, as they are (numbers stay
/// numbers for the cluster), with their kinds; services and claims first,
/// as podman sorts them.
pub fn documents(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut docs = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, docs: &mut Vec<String>| {
        if !cur.trim().is_empty() {
            docs.push(std::mem::take(cur));
        }
        cur.clear();
    };
    for line in text.lines() {
        if line.trim_end() == "---" || line.starts_with("--- ") {
            flush(&mut cur, &mut docs);
            continue;
        }
        cur.push_str(line);
        cur.push('\n');
    }
    flush(&mut cur, &mut docs);
    let mut out: Vec<(String, String)> = Vec::new();
    for d in docs {
        let parsed = super::yaml::parse_documents(&d)
            .map_err(|e| format!("unable to read kube YAML: {e}"))?;
        // (only comments: the header of what `generate` writes)
        if parsed.is_empty() {
            continue;
        }
        let kind = parsed
            .first()
            .and_then(|v| s(v, "/kind"))
            .ok_or("unable to read kube YAML: a document without a kind")?
            .to_string();
        if matches!(kind.as_str(), "Pod" | "Deployment" | "DaemonSet" | "Job") {
            out.push((kind, d));
        } else {
            out.insert(0, (kind, d));
        }
    }
    if out.is_empty() {
        return Err("yaml file provided is empty, cannot apply to a cluster".into());
    }
    Ok(out)
}

/// Where a document of `kind` is created in `namespace`.
pub fn endpoint(server: &str, namespace: &str, kind: &str) -> Result<String, String> {
    let what = match kind {
        "Service" => "services",
        "PersistentVolumeClaim" => "persistentvolumeclaims",
        "Pod" => "pods",
        k => return Err(format!("unsupported Kubernetes kind found: {k:?}")),
    };
    Ok(format!("{server}/api/v1/namespaces/{namespace}/{what}"))
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(Path::new(path)).map_err(|e| format!("{path}: {e}"))
}

/// A file that the kubeconfig file `kubeconfig` names: a relative path
/// is from the directory of the kubeconfig, as kubectl reads it.
fn beside(kubeconfig: &str, file: &str) -> Result<Vec<u8>, String> {
    let dir = Path::new(kubeconfig).parent().unwrap_or(Path::new(""));
    let path = dir.join(file);
    std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The directory of the file `kubeconfig`: `.` for a bare name (a path the
/// confinement keeps readable, which an empty one is not).
fn dir_of(kubeconfig: &str) -> &Path {
    match Path::new(kubeconfig).parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

fn text(pem: Vec<u8>) -> String {
    String::from_utf8_lossy(&pem).into_owned()
}

/// The API server of a cluster, and what the requests to it trust and who
/// they are.
#[derive(Debug, Clone, PartialEq)]
pub struct Server {
    /// Its URL, without a `/` at the end
    pub url: String,
    /// Its port: the one TCP port the process may connect to
    pub port: u16,
    /// Its certificate is not checked
    pub insecure: bool,
    pub secrets: Secrets,
}

/// The API server of the kubeconfig file `kubeconfig`, with what the
/// kubeconfig and the files it names say to trust and who to be;
/// `ca_cert_file` is a CA file over the kubeconfig's, or `insecure`.
pub fn server(kubeconfig: &str, ca_cert_file: &str) -> Result<Server, String> {
    Ok(server_and_token_file(kubeconfig, ca_cert_file)?.0)
}

/// [`server`], and the file of the bearer token the kubeconfig names, of
/// one read of it.
pub fn server_and_token_file(
    kubeconfig: &str,
    ca_cert_file: &str,
) -> Result<(Server, Option<std::path::PathBuf>), String> {
    let cluster = parse_kubeconfig(&String::from_utf8_lossy(&read(kubeconfig)?))?;
    let server = url::Url::parse(&cluster.server)
        .map_err(|e| format!("kubeconfig: the server {:?}: {e}", cluster.server))?;
    if !matches!(server.scheme(), "https" | "http") || server.host_str().is_none() {
        return Err(format!(
            "kubeconfig: the server {:?} is not an http(s) URL",
            cluster.server
        ));
    }
    let port = server
        .port_or_known_default()
        .ok_or_else(|| format!("kubeconfig: the server {:?} has no port", cluster.server))?;
    let insecure = ca_cert_file.eq_ignore_ascii_case("insecure");
    let ca = match (insecure, ca_cert_file, &cluster.ca_file, &cluster.ca_data) {
        (true, ..) => None,
        (_, "", Some(f), _) => Some(beside(kubeconfig, f)?),
        (_, "", None, Some(d)) => Some(d.clone()),
        (_, "", None, None) => None,
        (_, f, _, _) => Some(read(f)?),
    };
    let identity = match (
        &cluster.cert_file,
        &cluster.key_file,
        &cluster.cert_data,
        &cluster.key_data,
    ) {
        (Some(c), Some(k), _, _) => Some((beside(kubeconfig, c)?, beside(kubeconfig, k)?)),
        (_, _, Some(c), Some(k)) => Some((c.clone(), k.clone())),
        _ => None,
    };
    let (cert, key) = identity.map_or((None, None), |(c, k)| (Some(text(c)), Some(text(k))));
    let token = match &cluster.token_file {
        Some(f) => Some(text(beside(kubeconfig, f)?).trim().to_string()),
        None => cluster.token,
    };
    let server = Server {
        url: cluster.server,
        port,
        insecure,
        secrets: Secrets {
            ca: ca.map(text),
            cert,
            key,
            token,
        },
    };
    Ok((
        server,
        cluster.token_file.map(|f| dir_of(kubeconfig).join(f)),
    ))
}

/// What `kube apply` sends, read and checked here: the documents of
/// `body` and where each goes, the port of the API server, and what to
/// trust and who to be, from the kubeconfig and the files it names (the
/// requests are made by a process that reads no file).
pub fn prepare(body: &str, opts: &ApplyOptions) -> Result<Request, String> {
    let docs = documents(body)?;
    let namespace = if opts.namespace.is_empty() {
        "default"
    } else {
        &opts.namespace
    };
    let kubeconfig = if opts.kubeconfig.is_empty() {
        std::env::var("KUBECONFIG").unwrap_or_default()
    } else {
        opts.kubeconfig.clone()
    };
    if kubeconfig.is_empty() {
        return Err("no kubeconfig: name one (--kubeconfig, KUBECONFIG)".into());
    }
    let server = server(&kubeconfig, &opts.ca_cert_file)?;
    // every endpoint before the first request: an unknown kind sends nothing
    let documents = docs
        .into_iter()
        .map(|(kind, body)| {
            Ok(Document {
                url: endpoint(&server.url, namespace, &kind)?,
                body,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(Request {
        documents,
        port: server.port,
        insecure: server.insecure,
        secrets: server.secrets,
    })
}

/// The client of the requests to an API server.  No proxy and no redirect:
/// the process connects to the server alone.
pub(crate) fn client(insecure: bool, secrets: &Secrets) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    if insecure {
        builder = builder.danger_accept_invalid_certs(true);
    } else if let Some(pem) = &secrets.ca {
        // (the CA file of a pod's service account holds every authority of
        // the cluster)
        let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
            .map_err(|e| format!("the CA: {e}"))?;
        // (with none the server would be checked against the authorities
        // of the system)
        if certs.is_empty() {
            return Err("the CA: no certificate in it".into());
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    if let (Some(cert), Some(key)) = (&secrets.cert, &secrets.key) {
        let id = reqwest::Identity::from_pkcs8_pem(cert.as_bytes(), key.as_bytes())
            .map_err(|e| format!("the client certificate: {e}"))?;
        builder = builder.identity(id);
    }
    builder.build().map_err(|e| e.to_string())
}

/// The error for a refused request: the status and what the server said,
/// at most `MAX_ERROR_BODY` bytes of it.
pub(crate) async fn refusal(mut res: reqwest::Response, url: &str) -> String {
    let status = res.status().as_u16();
    let mut body = Vec::new();
    while body.len() < MAX_ERROR_BODY {
        match res.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) | Err(_) => break,
        }
    }
    body.truncate(MAX_ERROR_BODY);
    let said = String::from_utf8_lossy(&body);
    let said = said.trim();
    if said.is_empty() {
        format!("{url}: status {status}")
    } else {
        format!("{url}: status {status}: {said}")
    }
}

/// Create the documents, in order, each by a POST of its body to its URL; a
/// server that refuses one ends the call (what was created before stays).
/// No proxy and no redirect: the process connects to the server alone.
pub async fn send(request: &Request) -> Result<(), String> {
    let client = client(request.insecure, &request.secrets)?;
    for doc in &request.documents {
        let mut req = client
            .post(&doc.url)
            .header("Content-Type", "application/yaml")
            .body(doc.body.clone());
        if let Some(t) = &request.secrets.token {
            req = req.bearer_auth(t);
        }
        let res = req.send().await.map_err(|e| format!("{}: {e}", doc.url))?;
        if !matches!(res.status().as_u16(), 200..=202) {
            return Err(refusal(res, &doc.url).await);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kubeconfig_with_no_current_context_gives_its_one_cluster_and_user() {
        let c = parse_kubeconfig(
            "apiVersion: v1\nclusters:\n- cluster:\n    server: https://k:6443/\n    certificate-authority-data: YWJj\n  name: c\nusers:\n- name: u\n  user:\n    token: t0k\n    client-certificate: /c.pem\n    client-key: /k.pem\n",
        )
        .unwrap();
        assert_eq!(c.server, "https://k:6443");
        assert_eq!(c.ca_data.as_deref(), Some(&b"abc"[..]));
        assert_eq!(c.token.as_deref(), Some("t0k"));
        assert_eq!(c.cert_file.as_deref(), Some("/c.pem"));
        assert!(parse_kubeconfig("apiVersion: v1\n").is_err());
    }

    /// Two clusters and two users, and what `rest` adds.
    fn two(rest: &str) -> Result<Cluster, String> {
        parse_kubeconfig(&format!(
            "apiVersion: v1\nclusters:\n- name: one\n  cluster:\n    server: https://one:6443\n    certificate-authority: /one.pem\n- name: two\n  cluster:\n    server: https://two:6443\n    certificate-authority: /two.pem\nusers:\n- name: first\n  user:\n    token: t-first\n- name: second\n  user:\n    token: t-second\n{rest}"
        ))
    }

    #[test]
    fn a_kubeconfig_gives_the_cluster_and_user_of_its_current_context() {
        let contexts = "contexts:\n- name: a\n  context:\n    cluster: one\n    user: first\n- name: b\n  context:\n    cluster: two\n    user: second\n- name: nobody\n  context:\n    cluster: two\n- name: nowhere\n  context:\n    user: first\n- name: lost\n  context:\n    cluster: three\n    user: first\n- name: stranger\n  context:\n    cluster: one\n    user: third\n";
        let of = |current: &str| two(&format!("{contexts}current-context: {current}\n"));
        let c = of("b").unwrap();
        assert_eq!(c.server, "https://two:6443");
        assert_eq!(c.ca_file.as_deref(), Some("/two.pem"));
        assert_eq!(c.token.as_deref(), Some("t-second"));
        // (the first of each is not the answer because it is the first)
        let c = of("a").unwrap();
        assert_eq!(c.server, "https://one:6443");
        assert_eq!(c.token.as_deref(), Some("t-first"));
        // a context with no user: the cluster, and nobody's credentials
        let c = of("nobody").unwrap();
        assert_eq!(c.server, "https://two:6443");
        assert_eq!(c.token, None);
        // no other cluster or user is taken for one that is not there
        for (current, said) in [
            ("gone", "kubeconfig: \"gone\" is not in its contexts"),
            (
                "nowhere",
                "kubeconfig: the context \"nowhere\" has no cluster",
            ),
            ("lost", "kubeconfig: \"three\" is not in its clusters"),
            ("stranger", "kubeconfig: \"third\" is not in its users"),
        ] {
            assert_eq!(of(current).unwrap_err(), said);
        }
    }

    #[test]
    fn a_kubeconfig_with_no_current_context_and_a_choice_is_refused() {
        let said = "kubeconfig: no current-context, and more than one cluster or user";
        let one_cluster =
            "apiVersion: v1\nclusters:\n- name: one\n  cluster:\n    server: https://one:6443\n";
        let two_users = "users:\n- name: first\n  user:\n    token: t-first\n- name: second\n  user:\n    token: t-second\n";
        let contexts = "contexts:\n- name: b\n  context:\n    cluster: two\n    user: second\n";
        // two clusters, two users; the contexts say nothing with no
        // current-context, and an empty one is none
        for rest in ["", contexts, "current-context: \"\"\n"] {
            assert_eq!(two(rest).unwrap_err(), said);
        }
        // one cluster and two users: whose token goes to it is not said
        assert_eq!(
            parse_kubeconfig(&format!("{one_cluster}{two_users}")).unwrap_err(),
            said
        );
        // two clusters and no user
        let two_clusters =
            format!("{one_cluster}- name: two\n  cluster:\n    server: https://two:6443\n");
        assert_eq!(parse_kubeconfig(&two_clusters).unwrap_err(), said);
        // one cluster and nobody is no choice
        let c = parse_kubeconfig(one_cluster).unwrap();
        assert_eq!(c.server, "https://one:6443");
        assert_eq!(c.token, None);
    }

    #[test]
    fn the_files_of_a_kubeconfig_are_beside_it() {
        let dir = tempfile::tempdir().unwrap();
        let far = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("pki")).unwrap();
        std::fs::write(dir.path().join("pki/ca.pem"), "the ca").unwrap();
        std::fs::write(dir.path().join("client.pem"), "the certificate").unwrap();
        std::fs::write(far.path().join("client.key"), "the key").unwrap();
        std::fs::write(dir.path().join("token"), "the token\n").unwrap();
        let kubeconfig = dir.path().join("config");
        let write = |ca: &str| {
            std::fs::write(
                &kubeconfig,
                format!(
                    "apiVersion: v1\nclusters:\n- name: c\n  cluster:\n    server: https://k:6443\n    certificate-authority: {ca}\nusers:\n- name: u\n  user:\n    client-certificate: client.pem\n    client-key: {}\n    token: inline\n    tokenFile: token\n",
                    far.path().join("client.key").display()
                ),
            )
            .unwrap();
        };
        // (the working directory of the tests is not the directory of the
        // kubeconfig)
        write("pki/ca.pem");
        let got = server(kubeconfig.to_str().unwrap(), "").unwrap();
        assert_eq!(got.secrets.ca.as_deref(), Some("the ca"));
        assert_eq!(got.secrets.cert.as_deref(), Some("the certificate"));
        // an absolute path is the file it says
        assert_eq!(got.secrets.key.as_deref(), Some("the key"));
        // the file of the token wins over the token, and is read again
        assert_eq!(got.secrets.token.as_deref(), Some("the token"));
        let peers = crate::peers::Cluster::of_kubeconfig(kubeconfig.to_str().unwrap(), None);
        assert_eq!(peers.unwrap().token_file, Some(dir.path().join("token")));
        // a file that is not there is named by where it was looked for
        write("pki/other.pem");
        let refused = server(kubeconfig.to_str().unwrap(), "").unwrap_err();
        let looked = dir.path().join("pki/other.pem");
        assert!(
            refused.starts_with(&format!("{}: ", looked.display())),
            "{refused}"
        );
    }

    #[test]
    fn the_token_file_of_a_kubeconfig_in_the_working_directory_has_a_directory() {
        assert_eq!(dir_of("config"), Path::new("."));
        assert_eq!(dir_of("kube/config"), Path::new("kube"));
        assert_eq!(dir_of("/config"), Path::new("/"));
        // (what stays readable once confined is its directory)
        let cluster = crate::peers::Cluster {
            server: Server {
                url: "https://k:6443".into(),
                port: 6443,
                insecure: false,
                secrets: Secrets::default(),
            },
            token_file: Some(dir_of("config").join("token")),
            namespace: "default".into(),
        };
        assert_eq!(cluster.service_account(), [Path::new(".")]);
    }

    /// The server and the file of the token are of one read of the
    /// kubeconfig: one that changes between two reads does not send the
    /// token of a context to the server of another.
    #[test]
    fn the_server_and_the_token_file_are_of_one_kubeconfig() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("config");
        rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, rustix::fs::Mode::from(0o600)).unwrap();
        for t in ["a", "b"] {
            std::fs::write(dir.path().join(t), t).unwrap();
        }
        let config = |t: &str| {
            format!("apiVersion: v1\nclusters:\n- name: c\n  cluster:\n    server: https://{t}:6443\nusers:\n- name: u\n  user:\n    tokenFile: {t}\n")
        };
        // (each read of the FIFO, until its reader closes it, gets the next
        // one; a second read is not answered and its writer is left waiting)
        use rustix::fs::inotify;
        let closed = inotify::init(inotify::CreateFlags::CLOEXEC).unwrap();
        inotify::add_watch(&closed, &fifo, inotify::WatchFlags::CLOSE_NOWRITE).unwrap();
        let path = fifo.clone();
        std::thread::spawn(move || {
            for t in ["a", "b"] {
                std::fs::write(&path, config(t)).unwrap();
                rustix::io::read(&closed, &mut [0u8; 256]).unwrap();
            }
        });
        let cluster = crate::peers::Cluster::of_kubeconfig(fifo.to_str().unwrap(), None).unwrap();
        assert_eq!(cluster.server.url, "https://a:6443");
        assert_eq!(cluster.token_file, Some(dir.path().join("a")));
    }

    #[test]
    fn a_ca_with_no_certificate_is_refused() {
        for ca in ["", "not a certificate"] {
            let secrets = Secrets {
                ca: Some(ca.into()),
                ..Default::default()
            };
            let refused = client(false, &secrets).unwrap_err();
            assert!(refused.starts_with("the CA: "), "{refused}");
            // (nobody checks the server: no CA is read)
            assert!(client(true, &secrets).is_ok());
        }
    }

    #[test]
    fn documents_keep_their_text_and_pods_go_last() {
        let d = documents(
            "kind: Pod\nmetadata:\n  name: p\nspec:\n  replicas: 3\n---\nkind: Service\nmetadata:\n  name: s\n",
        )
        .unwrap();
        assert_eq!(d[0].0, "Service");
        assert_eq!(d[1].0, "Pod");
        assert!(d[1].1.contains("replicas: 3"));
        assert!(documents("").is_err());
        // a header of comments is no document
        let d = documents("# Save the output\n# of this file\nkind: Pod\nmetadata:\n  name: p\n")
            .unwrap();
        assert_eq!(d.len(), 1);
        let d = documents("# header\n---\nkind: Pod\n---\n# nothing\n").unwrap();
        assert_eq!(d.len(), 1);
        assert!(documents("metadata: {}\n").is_err());
        assert_eq!(
            endpoint("https://k", "ns", "PersistentVolumeClaim").unwrap(),
            "https://k/api/v1/namespaces/ns/persistentvolumeclaims"
        );
        assert!(endpoint("https://k", "ns", "Deployment").is_err());
    }
}
