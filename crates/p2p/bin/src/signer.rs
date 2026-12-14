// SPDX-License-Identifier: Apache-2.0
//! `ca signer`: the authority as the signer of a Kubernetes cluster.
//!
//! The requests of the cluster, and what is done with each, are
//! `velarx_kube::signer`; a certificate is `velarx_p2p::ca`'s.  This is
//! what puts the two together, and confines the process that holds both
//! the key of the authority and a connection to the API server: it reads
//! the directory of the authority (the key, each time it signs: one that
//! is replaced is the next one's), the service account of its pod and
//! what a request to the API server reads (the libraries, the certificate
//! stores, the files of the resolver), it writes nothing, and its TCP
//! connections are to the port of the API server and to no other
//! (`velarx_proto::confine`, with every right of Landlock a must, as
//! `velarx-kube` does it).  That is a port, on whatever host, and the
//! resolver's UDP is not narrowed: what keeps the process from other
//! hosts is the network it runs in.

use std::path::{Path, PathBuf};
use velarx_kube::peers::Cluster;
use velarx_kube::signer::{Options, Unsigned};
use velarx_p2p::ca;
use velarx_proto::confine::{self, Reach};

/// What `ca signer` was asked.
pub struct Asked<'a> {
    /// The directory of the authority
    pub dir: &'a Path,
    pub kubeconfig: Option<&'a Path>,
    /// The name of the signer
    pub name: &'a str,
    /// `NAMESPACE:NAME` of the service account whose requests are signed
    pub service_account: &'a str,
    pub days: u32,
}

/// The user name the API server gives the service account `account`
/// (`NAMESPACE:NAME`).
fn username(account: &str) -> anyhow::Result<String> {
    match account.split_once(':') {
        Some((namespace, name))
            if !namespace.is_empty() && !name.is_empty() && !name.contains(':') =>
        {
            Ok(format!("system:serviceaccount:{namespace}:{name}"))
        }
        _ => anyhow::bail!("--service-account {account:?}: not NAMESPACE:NAME"),
    }
}

/// What the process may reach once it confined itself.
fn reach(dir: &Path, cluster: &Cluster) -> Reach {
    let mut read = vec![dir.to_path_buf()];
    read.extend(cluster.service_account());
    read.extend(
        velarx_sandbox::READABLE
            .iter()
            .chain(velarx_sandbox::RESOLVER_FILES)
            .map(PathBuf::from),
    );
    for var in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
        read.extend(std::env::var_os(var).map(PathBuf::from));
    }
    Reach {
        read,
        connect_tcp: vec![cluster.server.port],
        strict: true,
        ..Reach::default()
    }
}

/// Sign the requests of the cluster until a signal stops the command, or
/// the authority cannot sign.
pub fn run(asked: &Asked<'_>) -> anyhow::Result<()> {
    let options = Options {
        signer: asked.name.to_string(),
        account: username(asked.service_account)?,
    };
    let cluster = Cluster::of(asked.kubeconfig, None).map_err(|e| anyhow::anyhow!(e))?;
    // (an authority that cannot sign is told before a request is read)
    ca::certificate(asked.dir)
        .map_err(|e| anyhow::anyhow!("the authority of {}: {e}", asked.dir.display()))?;
    let sign = |request: &str, node: &str| {
        match ca::sign_for_cluster(asked.dir, request, node, asked.days) {
            Ok((certificates, peer)) => {
                // (a node is revoked by its peer, and a request is gone
                // from the cluster after a while)
                eprintln!("a certificate of the node {node} is made for the peer {peer}");
                Ok(certificates)
            }
            Err(ca::Unsigned::Request(e)) => Err(Unsigned::Request(e.to_string())),
            Err(ca::Unsigned::Authority(e)) => Err(Unsigned::Signer(format!(
                "the authority of {}: {e}",
                asked.dir.display()
            ))),
        }
    };
    let reach = reach(asked.dir, &cluster);
    // (one thread: the confinement is of the process, entered before any
    // other is made)
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate())?;
        let mut int = signal(SignalKind::interrupt())?;
        // (no /proc once confined)
        velarx_base::ids::settle()?;
        confine::enter(&reach).map_err(|e| anyhow::anyhow!("cannot confine itself: {e}"))?;
        eprintln!(
            "signing the requests for {} that {} makes, for {} days each",
            options.signer, options.account, asked.days
        );
        tokio::select! {
            failed = velarx_kube::signer::run(&cluster, &options, &sign) => match failed {
                Err(e) => Err(anyhow::anyhow!(e)),
            },
            _ = term.recv() => Ok(()),
            _ = int.recv() => Ok(()),
        }
    })
}
