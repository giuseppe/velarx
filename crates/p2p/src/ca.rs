// SPDX-License-Identifier: Apache-2.0
//! The operator's tool of the certificate authority of a swarm:
//! `velarx-p2p ca ...`.  It works on files and nothing else (no network, no
//! service): the key of the authority is in a directory the operator keeps
//! where they choose, and no node ever holds it.
//!
//! * `ca init DIR`: the key (`ca.key`, 0600) and the certificate (`ca.crt`);
//!   the certificate goes to the nodes (`ca_path` of its settings).
//! * `ca request`, on a node: its public key and a proof that it holds the
//!   private key (the key itself does not leave the node), in the form of
//!   this tool or as a PKCS#10 request (`--pkcs10`).
//! * `ca sign`: the certificate of a node from its request.
//! * `ca signer`: the same for the nodes of a Kubernetes cluster, whose
//!   requests come through its API server ([`sign_for_cluster`]).  It is
//!   the one command that is given the key and is not the operator's
//!   hand: where it runs, the key is.
//! * `ca revoke`: the revocation list (`revoked` in the directory of the
//!   authority), which holds every peer revoked so far.
//! * `ca show`: what a certificate or a list says.

use crate::authority::{
    peer_of, pem, pem_certificate, pem_certificates, pkcs8_of, raw_key, read_certificate, tlv,
    Admitted, RevocationList, Role,
};
use libp2p::identity::{self, Keypair, PeerId};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PublicKeyData, SanType, SerialNumber, PKCS_ED25519,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateSigningRequestDer, PrivatePkcs8KeyDer};
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const KEY: &str = "ca.key";
const CERT: &str = "ca.crt";
const LISTS: &str = "revoked";
/// A certificate is valid from a little before it is made: the clocks of the
/// nodes differ.
const BACKDATE: i64 = 300;
pub(crate) const REQUEST_HEADER: &str = match std::str::from_utf8(velarx_signed_core::ENROLMENT) {
    Ok(header) => header,
    Err(_) => panic!("the header of a request is text"),
};
/// The label of a PKCS#10 request in PEM.
const PKCS10: &str = "CERTIFICATE REQUEST";

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn at(unix: i64) -> io::Result<time::OffsetDateTime> {
    time::OffsetDateTime::from_unix_timestamp(unix).map_err(other)
}

/// An ed25519 public key as rcgen wants a subject key.
struct Subject([u8; 32]);

impl PublicKeyData for Subject {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &PKCS_ED25519
    }
}

fn signing_key(key: &Keypair) -> io::Result<KeyPair> {
    let pkcs8 = pkcs8_of(key)?;
    KeyPair::from_pkcs8_der_and_sign_algo(&PrivatePkcs8KeyDer::from(pkcs8), &PKCS_ED25519)
        .map_err(other)
}

/// The key of the authority (written by `init`, mode 0600).
fn read_key(path: &Path) -> io::Result<Keypair> {
    Keypair::from_protobuf_encoding(&std::fs::read(path)?).map_err(other)
}

/// The authority of `dir`: its key, and the parameters its certificate has
/// (the same each time: the name of the issuer is made from its key).
fn authority(dir: &Path) -> io::Result<(Keypair, [u8; 32], CertificateParams)> {
    let key = read_key(&dir.join(KEY))?;
    let raw = key
        .clone()
        .try_into_ed25519()
        .map_err(|_| invalid("the key of the authority is not an ed25519 key"))?
        .public()
        .to_bytes();
    Ok((key, raw, ca_params(&raw, 0)?))
}

fn ca_params(raw: &[u8; 32], days: i64) -> io::Result<CertificateParams> {
    let mut params = CertificateParams::default();
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "velarx swarm authority");
    name.push(DnType::OrganizationalUnitName, hex::encode(&raw[..8]));
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = at(now() - BACKDATE)?;
    params.not_after = at(now() + days * 86400)?;
    Ok(params)
}

/// Make the authority in `dir`, valid for `days`.
pub fn init(dir: &Path, days: u32) -> io::Result<String> {
    let path = dir.join(KEY);
    let key = match read_key(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => crate::identity::load_or_create(&path)?,
        other => other?,
    };
    let raw = key
        .clone()
        .try_into_ed25519()
        .map_err(|_| invalid("not an ed25519 key"))?
        .public()
        .to_bytes();
    let params = ca_params(&raw, i64::from(days))?;
    let cert = params.self_signed(&signing_key(&key)?).map_err(other)?;
    let pem = pem_certificate(cert.der());
    std::fs::write(dir.join(CERT), &pem)?;
    Ok(pem)
}

/// The request of a node with the key `identity`: its public key and a
/// signature by it, so that the authority knows the node holds the key.
pub fn request(identity: &Keypair) -> String {
    let public = identity.public().encode_protobuf();
    let proof = identity
        .sign(&velarx_signed_core::enrolment(&public))
        .unwrap_or_default();
    format!(
        "{REQUEST_HEADER}\npeer {}\nkey {}\nproof {}\n",
        identity.public().to_peer_id(),
        hex::encode(&public),
        hex::encode(proof)
    )
}

/// The request of [`request`] as a PKCS#10 certification request (PEM), for
/// what carries a request in that form only (a CertificateSigningRequest of
/// Kubernetes): the key, and the signature by it that proves the node holds
/// it.  Its subject names the peer; the authority reads the key and nothing
/// else of it.
pub fn request_pkcs10(identity: &Keypair) -> io::Result<String> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        identity.public().to_peer_id().to_string(),
    );
    params.distinguished_name = dn;
    let request = params
        .serialize_request(&signing_key(identity)?)
        .map_err(other)?;
    Ok(pem(PKCS10, request.der()))
}

/// The content of the AlgorithmIdentifier of an ed25519 signature: the
/// object identifier 1.3.101.112 and no parameters.
const ED25519_ALGORITHM: [u8; 5] = [0x06, 0x03, 0x2b, 0x65, 0x70];

/// The peer and the raw key of a PKCS#10 request whose signature is good
/// and is said to be an ed25519 signature.
fn read_pkcs10(text: &str) -> io::Result<(PeerId, [u8; 32])> {
    let der = CertificateSigningRequestDer::from_pem_slice(text.as_bytes())
        .map_err(|e| invalid(format!("the request: {e}")))?;
    let parts =
        pkcs10_parts(&der).ok_or_else(|| invalid("the request is not a PKCS#10 request"))?;
    let raw =
        raw_key(parts.key).map_err(|_| invalid("the key of the node is not an ed25519 key"))?;
    if parts.algorithm != ED25519_ALGORITHM {
        return Err(invalid(
            "the signature of the request is not said to be an ed25519 signature",
        ));
    }
    let public = identity::ed25519::PublicKey::try_from_bytes(&raw)
        .map_err(|e| invalid(format!("the key of the request: {e}")))?;
    if !public.verify(parts.signed, parts.signature) {
        return Err(invalid("the proof of the request is wrong"));
    }
    let peer = peer_of(&raw).map_err(other)?;
    Ok((peer, raw))
}

/// The parts of a PKCS#10 request (DER).
struct Pkcs10<'a> {
    /// What the signature is over: the CertificationRequestInfo as it is
    /// written.
    signed: &'a [u8],
    /// The SubjectPublicKeyInfo in it.
    key: &'a [u8],
    /// The algorithm the signature is said to be of (the content of its
    /// AlgorithmIdentifier).  It is not part of what is signed: whoever
    /// carries the request can change it.
    algorithm: &'a [u8],
    signature: &'a [u8],
}

fn pkcs10_parts(der: &[u8]) -> Option<Pkcs10<'_>> {
    let (0x30, request, []) = tlv(der)? else {
        return None;
    };
    let (0x30, info, after) = tlv(request)? else {
        return None;
    };
    let signed = &request[..request.len() - after.len()];
    let (0x30, algorithm, after) = tlv(after)? else {
        return None;
    };
    // (a BIT STRING with no unused bits)
    let (0x03, [0, signature @ ..], []) = tlv(after)? else {
        return None;
    };
    // version, subject, then the key
    let (0x02, _, after) = tlv(info)? else {
        return None;
    };
    let (0x30, _, after) = tlv(after)? else {
        return None;
    };
    let (0x30, _, rest) = tlv(after)? else {
        return None;
    };
    Some(Pkcs10 {
        signed,
        key: &after[..after.len() - rest.len()],
        algorithm,
        signature,
    })
}

/// The peer and the raw key of a request whose proof is good, in the form
/// of [`request`] or of [`request_pkcs10`].
fn read_request(text: &str) -> io::Result<(PeerId, [u8; 32])> {
    if text.contains(&format!("-----BEGIN {PKCS10}-----")) {
        return read_pkcs10(text);
    }
    let mut lines = text.lines();
    if lines.next() != Some(REQUEST_HEADER) {
        return Err(invalid("not a request of this version"));
    }
    let (mut key, mut proof) = (None, None);
    for line in lines {
        match line.split_once(' ') {
            Some(("key", v)) => key = Some(v.trim()),
            Some(("proof", v)) => proof = Some(v.trim()),
            _ => {}
        }
    }
    let key = hex::decode(key.ok_or_else(|| invalid("the request has no key"))?)
        .map_err(|_| invalid("the key of the request"))?;
    let proof = hex::decode(proof.ok_or_else(|| invalid("the request has no proof"))?)
        .map_err(|_| invalid("the proof of the request"))?;
    let public = identity::PublicKey::try_decode_protobuf(&key)
        .map_err(|e| invalid(format!("the key of the request: {e}")))?;
    if !public.verify(&velarx_signed_core::enrolment(&key), &proof) {
        return Err(invalid("the proof of the request is wrong"));
    }
    let raw = public
        .try_into_ed25519()
        .map_err(|_| invalid("the key of the node is not an ed25519 key"))?
        .to_bytes();
    let peer = peer_of(&raw).map_err(other)?;
    Ok((peer, raw))
}

/// The certificate (PEM) of the node of `request`, signed by the authority
/// of `dir`, valid for `days`.
pub fn sign(
    dir: &Path,
    request: &str,
    name: &str,
    zone: Option<&str>,
    role: Role,
    days: u32,
) -> io::Result<(String, Admitted)> {
    let (peer, raw) = read_request(request)?;
    let (key, _, ca) = authority(dir)?;
    let who = Admitted {
        peer_id: peer,
        name: name.to_string(),
        zone: zone.map(str::to_string),
        role,
    };
    Ok((issue(&key, ca, &raw, &who, days)?, who))
}

/// The certificate (PEM) that says `who` of the node whose key is `raw`,
/// signed by the authority of the key `key`, valid for `days`.
fn issue(
    key: &Keypair,
    ca: CertificateParams,
    raw: &[u8; 32],
    who: &Admitted,
    days: u32,
) -> io::Result<String> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, &who.name);
    params.distinguished_name = dn;
    let mut uris = vec![
        format!("velarx:name:{}", who.name),
        format!("velarx:role:{}", who.role),
    ];
    uris.extend(who.zone.as_ref().map(|z| format!("velarx:zone:{z}")));
    params.subject_alt_names = uris
        .into_iter()
        .map(|u| rcgen::string::Ia5String::try_from(u).map(SanType::URI))
        .collect::<Result<_, _>>()
        .map_err(other)?;
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.not_before = at(now() - BACKDATE)?;
    params.not_after = at(now() + i64::from(days) * 86400)?;
    let mut serial = [0u8; 16];
    rustix::rand::getrandom(&mut serial, rustix::rand::GetRandomFlags::empty()).map_err(other)?;
    serial[0] &= 0x7f;
    params.serial_number = Some(SerialNumber::from_slice(&serial));
    let issuer = rcgen::Issuer::new(ca, signing_key(key)?);
    let cert = params.signed_by(&Subject(*raw), &issuer).map_err(other)?;
    Ok(pem_certificate(cert.der()))
}

/// Why the signer of a cluster gave no certificate.
#[derive(Debug)]
pub enum Unsigned {
    /// The request is not one to sign
    Request(io::Error),
    /// The authority cannot sign: its key, its certificate
    Authority(io::Error),
}

/// The certificate of the authority of `dir` (PEM), when its key is there
/// and the certificate is for that key.  The certificates of other
/// authorities may follow it in its file (an authority that is being
/// replaced, or replaces another): they are given with it.
pub fn certificate(dir: &Path) -> io::Result<String> {
    let (_, raw, _) = authority(dir)?;
    certificate_of(dir, &raw)
}

/// The file of the certificate of the authority of `dir`, whose first
/// certificate is for the key `raw` and whose every one is a certificate.
fn certificate_of(dir: &Path, raw: &[u8; 32]) -> io::Result<String> {
    let path = dir.join(CERT);
    let text = std::fs::read_to_string(&path)?;
    let of = pem_certificates(&text)
        .and_then(|certificates| {
            let keys: Result<Vec<_>, _> = certificates.iter().map(read_certificate).collect();
            Ok(keys?[0].0)
        })
        .map_err(|e| invalid(format!("{}: {e}", path.display())))?;
    if of != *raw {
        return Err(invalid(format!(
            "{} is not the certificate of the key of the authority",
            path.display()
        )));
    }
    Ok(text)
}

/// What the signer of a cluster writes for the PKCS#10 request `request`
/// of the node the cluster names `name`: its certificate, valid for
/// `days`, then the file of the certificate of the authority of `dir`
/// (PEM); and the peer the certificate is for.  The node is admitted to
/// pull and to serve, in no zone.  The key is read once, and the
/// certificate that is given with it is for that key: an authority that is
/// replaced meanwhile gives a whole answer of the one or of the other.
pub fn sign_for_cluster(
    dir: &Path,
    request: &str,
    name: &str,
    days: u32,
) -> Result<(String, PeerId), Unsigned> {
    let (peer, raw) = read_pkcs10(request).map_err(Unsigned::Request)?;
    let signed = || {
        let (key, of_key, ca) = authority(dir)?;
        let of_authority = certificate_of(dir, &of_key)?;
        let who = Admitted {
            peer_id: peer,
            name: name.to_string(),
            zone: None,
            role: Role::Both,
        };
        Ok((issue(&key, ca, &raw, &who, days)? + &of_authority, peer))
    };
    signed().map_err(Unsigned::Authority)
}

/// Revoke `peers`: the list of `dir` is made again with them added.
pub fn revoke(dir: &Path, peers: &[PeerId]) -> io::Result<RevocationList> {
    let (key, raw, _) = authority(dir)?;
    let ed = key
        .try_into_ed25519()
        .map_err(|_| invalid("the key of the authority is not an ed25519 key"))?;
    let path = dir.join(LISTS);
    let (mut all, number) = match std::fs::read_to_string(&path) {
        Ok(text) => {
            let (lists, ignored) = RevocationList::parse_all(&text, &[raw]);
            if ignored > 0 {
                return Err(invalid(format!(
                    "{} holds a list that is not valid: it is not changed",
                    path.display()
                )));
            }
            let list = lists.into_iter().max_by_key(|l| l.number);
            (
                list.as_ref().map(|l| l.peers.clone()).unwrap_or_default(),
                list.map_or(0, |l| l.number),
            )
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (Vec::new(), 0),
        Err(e) => return Err(e),
    };
    for peer in peers {
        if !all.contains(peer) {
            all.push(*peer);
        }
    }
    let list = RevocationList::sign(&ed, number + 1, now() as u64, &all);
    velarx_base::atomic_file::write(&path, list.text().as_bytes(), 0o644)?;
    Ok(list)
}

/// What a file says: a certificate, or revocation lists.
pub fn show(path: &Path) -> io::Result<String> {
    let text = std::fs::read_to_string(path)?;
    if text.contains("BEGIN CERTIFICATE") {
        let mut out = String::new();
        for der in pem_certificates(&text).map_err(other)? {
            match read_certificate(&der).map_err(other)? {
                (_, Ok(who)) => out.push_str(&format!(
                    "node {}: peer {}, zone {}, role {}\n",
                    who.name,
                    who.peer_id,
                    who.zone.as_deref().unwrap_or("-"),
                    who.role
                )),
                (raw, Err(_)) => out.push_str(&format!("authority: key {}\n", hex::encode(raw))),
            }
        }
        return Ok(out);
    }
    let mut keys = Vec::new();
    for line in text.lines() {
        if let Some(k) = line.strip_prefix("issuer ") {
            if let Ok(k) = hex::decode(k).map(<[u8; 32]>::try_from) {
                keys.extend(k.ok());
            }
        }
    }
    let (lists, ignored) = RevocationList::parse_all(&text, &keys);
    let mut out = String::new();
    for l in &lists {
        out.push_str(&format!(
            "list {} of the authority {}: {} peer(s) revoked\n",
            l.number,
            hex::encode(&l.issuer[..8]),
            l.peers.len()
        ));
        for p in &l.peers {
            out.push_str(&format!("  {p}\n"));
        }
    }
    if ignored > 0 || lists.is_empty() {
        out.push_str(&format!(
            "{ignored} list(s) with a wrong signature or damaged\n"
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A link planted where the list used to be written first is not
    /// followed.
    #[test]
    fn revoke_does_not_write_through_a_planted_link() {
        let dir = tempfile::tempdir().unwrap();
        init(dir.path(), 30).unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "kept").unwrap();
        std::os::unix::fs::symlink(&victim, dir.path().join(format!(".{LISTS}.new"))).unwrap();
        let peer = Keypair::generate_ed25519().public().to_peer_id();
        let list = revoke(dir.path(), &[peer]).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "kept");
        assert_eq!(
            std::fs::read_to_string(dir.path().join(LISTS)).unwrap(),
            list.text()
        );
    }

    /// The certificate signed from the PKCS#10 request of a node is for
    /// the key of the node, as the one signed from the other form is.
    #[test]
    fn a_pkcs10_request_is_signed_for_the_key_of_the_node() {
        let dir = tempfile::tempdir().unwrap();
        init(dir.path(), 30).unwrap();
        let node = Keypair::generate_ed25519();
        let peer = node.public().to_peer_id();
        let text = request_pkcs10(&node).unwrap();
        assert!(text.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
        let (pem, who) = sign(dir.path(), &text, "node-a", None, Role::Both, 30).unwrap();
        assert_eq!((who.peer_id, who.name.as_str()), (peer, "node-a"));
        let der = pem_certificates(&pem).unwrap().remove(0);
        let (raw, admitted) = read_certificate(&der).unwrap();
        assert_eq!(peer_of(&raw).unwrap(), peer);
        assert_eq!(admitted.unwrap().name, "node-a");
        // (the other form of the same node gives a certificate of the same peer)
        let (_, other) = sign(dir.path(), &request(&node), "node-a", None, Role::Both, 30).unwrap();
        assert_eq!(other.peer_id, peer);
    }

    /// The signer of a cluster gives the certificate of the node, by the
    /// name the cluster has for it, and the certificate of the authority
    /// after it.
    #[test]
    fn the_signer_of_a_cluster_gives_the_certificate_and_the_authority() {
        let dir = tempfile::tempdir().unwrap();
        let of_authority = init(dir.path(), 30).unwrap();
        let node = Keypair::generate_ed25519();
        let text = request_pkcs10(&node).unwrap();
        let (pem, peer) = sign_for_cluster(dir.path(), &text, "node-a", 30).unwrap();
        assert_eq!(peer, node.public().to_peer_id());
        let (first, rest) = pem.split_at(pem.len() - of_authority.len());
        assert_eq!(rest, of_authority);
        let mut certificates = pem_certificates(first).unwrap();
        assert_eq!(certificates.len(), 1);
        let (raw, admitted) = read_certificate(&certificates.remove(0)).unwrap();
        assert_eq!(peer_of(&raw).unwrap(), node.public().to_peer_id());
        let admitted = admitted.unwrap();
        assert_eq!(
            (admitted.name.as_str(), admitted.zone, admitted.role),
            ("node-a", None, Role::Both)
        );
    }

    /// The certificates of other authorities that follow the authority's
    /// own in its file are given with it: that is how an authority is
    /// replaced.  One that comes first is not the certificate of the key.
    #[test]
    fn the_signer_of_a_cluster_gives_the_authorities_that_follow_its_own() {
        let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let own = init(dir.path(), 30).unwrap();
        let another = init(other.path(), 30).unwrap();
        let text = request_pkcs10(&Keypair::generate_ed25519()).unwrap();
        std::fs::write(dir.path().join(CERT), format!("{own}{another}")).unwrap();
        let (pem, _) = sign_for_cluster(dir.path(), &text, "node-a", 30).unwrap();
        assert!(pem.ends_with(&format!("{own}{another}")));
        assert_eq!(pem_certificates(&pem).unwrap().len(), 3);
        std::fs::write(dir.path().join(CERT), format!("{another}{own}")).unwrap();
        let e = sign_for_cluster(dir.path(), &text, "node-a", 30).unwrap_err();
        assert!(matches!(e, Unsigned::Authority(_)), "{e:?}");
        // one that follows and is no certificate makes the file none
        let junk = "-----BEGIN CERTIFICATE-----\nanVuaw==\n-----END CERTIFICATE-----\n";
        std::fs::write(dir.path().join(CERT), format!("{own}{junk}")).unwrap();
        let e = sign_for_cluster(dir.path(), &text, "node-a", 30).unwrap_err();
        assert!(matches!(e, Unsigned::Authority(_)), "{e:?}");
        assert!(certificate(dir.path()).is_err());
    }

    /// A request that is not one to sign is told apart from an authority
    /// that cannot sign: the first is the node's, the second the signer's.
    #[test]
    fn the_signer_of_a_cluster_tells_a_bad_request_from_a_bad_authority() {
        let dir = tempfile::tempdir().unwrap();
        init(dir.path(), 30).unwrap();
        let node = Keypair::generate_ed25519();
        // (the other form of a request is not one a cluster carries)
        for bad in [request(&node), "junk".to_string()] {
            let e = sign_for_cluster(dir.path(), &bad, "node-a", 30).unwrap_err();
            assert!(matches!(e, Unsigned::Request(_)), "{e:?}");
        }
        let text = request_pkcs10(&node).unwrap();

        // the certificate of another authority next to the key
        let other = tempfile::tempdir().unwrap();
        init(other.path(), 30).unwrap();
        let kept = std::fs::read(dir.path().join(CERT)).unwrap();
        std::fs::copy(other.path().join(CERT), dir.path().join(CERT)).unwrap();
        let e = sign_for_cluster(dir.path(), &text, "node-a", 30).unwrap_err();
        let Unsigned::Authority(why) = e else {
            panic!("{e:?}")
        };
        assert!(
            why.to_string()
                .ends_with("is not the certificate of the key of the authority"),
            "{why}"
        );
        assert!(certificate(dir.path()).is_err());

        std::fs::write(dir.path().join(CERT), "junk").unwrap();
        let e = sign_for_cluster(dir.path(), &text, "node-a", 30).unwrap_err();
        assert!(matches!(e, Unsigned::Authority(_)), "{e:?}");

        std::fs::write(dir.path().join(CERT), kept).unwrap();
        sign_for_cluster(dir.path(), &text, "node-a", 30).unwrap();
        std::fs::remove_file(dir.path().join(KEY)).unwrap();
        let e = sign_for_cluster(dir.path(), &text, "node-a", 30).unwrap_err();
        assert!(matches!(e, Unsigned::Authority(_)), "{e:?}");
        assert!(certificate(dir.path()).is_err());
    }

    /// A request another program made (`openssl req -new`, with a subject
    /// and an extension asked for) is signed for its key, and the certificate
    /// has the name the authority gives, not what the request asks for.
    #[test]
    fn a_pkcs10_request_of_another_program_is_signed_for_its_key() {
        const OPENSSL: &str = "-----BEGIN CERTIFICATE REQUEST-----\n\
            MIHNMIGAAgEAMCMxEDAOBgNVBAoMB2V4YW1wbGUxDzANBgNVBAMMBmEgbm9kZTAq\n\
            MAUGAytlcAMhAD7d9qkTTmhBqBBLVGG5VHbT9kmoLEihTPG5Qto/aJHMoCowKAYJ\n\
            KoZIhvcNAQkOMRswGTAXBgNVHREEEDAOggxub2RlLmV4YW1wbGUwBQYDK2VwA0EA\n\
            WnABjFhzM96Dr4zaUkPawIZSYVmEuBH+rInicblSELQlscU+1t6GnpOA8sVrbyiU\n\
            zxOGv6nbCFF/1qtd7RI1Dg==\n\
            -----END CERTIFICATE REQUEST-----\n";
        const KEY: &str = "3eddf6a9134e6841a8104b5461b95476d3f649a82c48a14cf1b942da3f6891cc";
        let dir = tempfile::tempdir().unwrap();
        init(dir.path(), 30).unwrap();
        let (pem, who) = sign(dir.path(), OPENSSL, "node-a", None, Role::Both, 30).unwrap();
        let key: [u8; 32] = hex::decode(KEY).unwrap().try_into().unwrap();
        assert_eq!(who.peer_id, peer_of(&key).unwrap());
        let der = pem_certificates(&pem).unwrap().remove(0);
        let (raw, admitted) = read_certificate(&der).unwrap();
        assert_eq!(raw, key);
        assert_eq!(admitted.unwrap().name, "node-a");
    }

    /// A PKCS#10 request that was changed after it was signed, or that is
    /// for a key of another kind, is refused.
    #[test]
    fn a_pkcs10_request_without_the_proof_or_of_another_key_is_refused() {
        use base64::Engine;
        let dir = tempfile::tempdir().unwrap();
        init(dir.path(), 30).unwrap();
        let refused = |text: &str| {
            sign(dir.path(), text, "node-a", None, Role::Both, 30)
                .unwrap_err()
                .to_string()
        };
        // the key of another node is put in the place of the one that signed
        let node = Keypair::generate_ed25519();
        let text = request_pkcs10(&node).unwrap();
        let der = CertificateSigningRequestDer::from_pem_slice(text.as_bytes()).unwrap();
        let raw = |key: &Keypair| key.public().try_into_ed25519().unwrap().to_bytes();
        let at = der.windows(32).position(|w| w == raw(&node)).unwrap();
        let mut changed = der.to_vec();
        changed[at..at + 32].copy_from_slice(&raw(&Keypair::generate_ed25519()));
        let e = refused(&pem(PKCS10, &changed));
        assert!(e.contains("the proof of the request is wrong"), "{e}");
        // one byte of what is signed is changed (the name in the subject)
        let name = node.public().to_peer_id().to_string();
        let at = der
            .windows(name.len())
            .position(|w| w == name.as_bytes())
            .unwrap();
        let mut changed = der.to_vec();
        changed[at] ^= 1;
        let e = refused(&pem(PKCS10, &changed));
        assert!(e.contains("the proof of the request is wrong"), "{e}");
        // what follows the request is not ignored
        let mut longer = der.to_vec();
        longer.push(0);
        let e = refused(&pem(PKCS10, &longer));
        assert!(e.contains("not a PKCS#10 request"), "{e}");
        // a signature that is not a whole number of bytes
        let mut bits = der.to_vec();
        let at = bits.len() - 65;
        assert_eq!(bits[at], 0);
        bits[at] = 1;
        let e = refused(&pem(PKCS10, &bits));
        assert!(e.contains("not a PKCS#10 request"), "{e}");
        // a good signature that is said to be of another algorithm (the
        // name of the algorithm is not signed), or of none
        let mut named = der.to_vec();
        let at = named.len() - 68;
        assert_eq!(named[at - 4..=at], ED25519_ALGORITHM);
        named[at] = 0x71;
        let e = refused(&pem(PKCS10, &named));
        assert!(e.contains("not said to be an ed25519 signature"), "{e}");
        let mut none = der.to_vec();
        none[at - 4] = 0x05;
        let e = refused(&pem(PKCS10, &none));
        assert!(e.contains("not said to be an ed25519 signature"), "{e}");
        // a request of a key that is not ed25519
        let other = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ecdsa = CertificateParams::default()
            .serialize_request(&other)
            .unwrap();
        let e = refused(&pem(PKCS10, ecdsa.der()));
        assert!(e.contains("not an ed25519 key"), "{e}");
        // what is not a request at all
        let junk = base64::engine::general_purpose::STANDARD.encode(b"junk");
        let e = refused(&format!(
            "-----BEGIN {PKCS10}-----\n{junk}\n-----END {PKCS10}-----\n"
        ));
        assert!(e.contains("not a PKCS#10 request"), "{e}");
    }
}
