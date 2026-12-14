// SPDX-License-Identifier: Apache-2.0
//! A node, its request and a signer for the tests of `kube certificate`, of
//! the library and of the binary, and what the API server of the test says
//! of a request.

use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::x509::{X509Name, X509NameBuilder, X509ReqBuilder, X509};

pub const REQUESTS: &str = "/apis/certificates.k8s.io/v1/certificatesigningrequests";

fn name(common: &str) -> X509Name {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", common).unwrap();
    name.build()
}

pub fn key() -> PKey<Private> {
    PKey::generate_ed25519().unwrap()
}

/// The PKCS#10 request of `key`, in PEM.
pub fn request(key: &PKey<Private>) -> Vec<u8> {
    let mut request = X509ReqBuilder::new().unwrap();
    request.set_subject_name(&name("a node")).unwrap();
    request.set_pubkey(key).unwrap();
    request.sign(key, MessageDigest::null()).unwrap();
    request.build().to_pem().unwrap()
}

fn seconds_from_now(seconds: i64) -> Asn1Time {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    Asn1Time::from_unix(i64::try_from(now).unwrap() + seconds).unwrap()
}

/// A certificate for the key of `of`, named `common` and signed by
/// `signer`, valid from `from` seconds from now for `life` seconds; in PEM.
pub fn certificate(
    of: &PKey<Private>,
    common: &str,
    signer: &PKey<Private>,
    from: i64,
    life: i64,
) -> Vec<u8> {
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name(common)).unwrap();
    cert.set_issuer_name(&name("the signer")).unwrap();
    cert.set_pubkey(of).unwrap();
    cert.set_not_before(&seconds_from_now(from)).unwrap();
    cert.set_not_after(&seconds_from_now(from + life)).unwrap();
    cert.sign(signer, MessageDigest::null()).unwrap();
    cert.build().to_pem().unwrap()
}

/// A certificate of `of` that is to be replaced four seconds from now (its
/// life is too short for the nodes to spread over it).  Make it when the
/// command is given it: one that is four seconds older is refused.
pub fn soon_replaced(of: &PKey<Private>, common: &str, signer: &PKey<Private>) -> Vec<u8> {
    certificate(of, common, signer, -2, 9)
}

/// The request `name` at `version` with the status `status`, as the API
/// server tells it.
pub fn csr(name: &str, version: u32, status: &str) -> String {
    csr_of(name, &format!("uid-of-{name}"), version, status)
}

/// The same, of the request `uid`: one of a name is not another of that
/// name.
pub fn csr_of(name: &str, uid: &str, version: u32, status: &str) -> String {
    format!(
        r#"{{"metadata":{{"name":"{name}","uid":"{uid}","resourceVersion":"{version}"}},"status":{status}}}"#
    )
}

/// The status of a request that was signed with `certificates` (PEM).
pub fn signed(certificates: &[u8]) -> String {
    use base64::Engine;
    format!(
        r#"{{"conditions":[{{"type":"Approved","status":"True"}}],"certificate":"{}"}}"#,
        base64::engine::general_purpose::STANDARD.encode(certificates)
    )
}

/// The line of a watch about a request.
pub fn changed(kind: &str, csr: &str) -> String {
    format!("{{\"type\":\"{kind}\",\"object\":{csr}}}\n")
}

/// What the watch of the request `name` from `version` is asked by.
pub fn watch_of(name: &str, version: u32) -> String {
    format!(
        "GET {REQUESTS}?fieldSelector=metadata.name%3D{name}&watch=true\
         &allowWatchBookmarks=true&resourceVersion={version}&timeoutSeconds="
    )
}
