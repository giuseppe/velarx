// SPDX-License-Identifier: Apache-2.0
//! The parsers that take untrusted bytes, each behind a function of a byte
//! slice, for the fuzz targets of `fuzz/` (cargo-fuzz) and for the replay of
//! their corpora and the randomized tests of `tests/integration/fuzz_corpus.rs`.
//!
//! A function must never panic, whatever its input: the targets turn a
//! panic into a crash.  What a parser accepts is used a little (iterated,
//! emitted again) so that the code after the parse runs too.

use std::io::{self, BufReader, Cursor, Read};

/// The names of the targets, as `fuzz/fuzz_targets/NAME.rs` and the
/// directories of `fuzz/corpus/` name them.
pub const TARGETS: [&str; 38] = [
    "tar",
    "sparse",
    "tarsplit",
    "multipart",
    "toc",
    "table",
    "manifest",
    "challenge",
    "registries_conf",
    "policy",
    "containerfile",
    "request_line",
    "dns",
    "archive",
    "openpgp",
    "sigstore",
    "fetcher",
    "fetcher_reply",
    "cdi",
    "hooks",
    "api_body",
    "monitor_call",
    "digest",
    "canonical_tar",
    "erofs_layer",
    "erofs_index",
    "storage",
    "network",
    "image_fetch",
    "store",
    "answer",
    "pull_index",
    "notify",
    "ranges",
    "net_text",
    "cni",
    "tenants",
    "nri_links",
];

/// Run the target `name` on `data`; false for a name that is no target.
pub fn run(name: &str, data: &[u8]) -> bool {
    match name {
        "tar" => tar(data),
        "sparse" => sparse(data),
        "tarsplit" => tarsplit(data),
        "multipart" => multipart(data),
        "toc" => toc(data),
        "table" => table(data),
        "manifest" => manifest(data),
        "challenge" => challenge(data),
        "registries_conf" => registries_conf(data),
        "policy" => policy(data),
        "containerfile" => containerfile(data),
        "request_line" => request_line(data),
        "dns" => dns(data),
        "archive" => archive(data),
        "openpgp" => openpgp(data),
        "sigstore" => sigstore(data),
        "fetcher" => fetcher(data),
        "fetcher_reply" => fetcher_reply(data),
        "cdi" => cdi(data),
        "hooks" => hooks(data),
        "api_body" => api_body(data),
        "monitor_call" => monitor_call(data),
        "digest" => digest(data),
        "canonical_tar" => canonical_tar(data),
        "erofs_layer" => erofs_layer(data),
        "erofs_index" => erofs_index(data),
        "storage" => storage(data),
        "network" => network(data),
        "image_fetch" => image_fetch(data),
        "store" => store(data),
        "answer" => answer(data),
        "pull_index" => pull_index(data),
        "notify" => notify(data),
        "ranges" => ranges(data),
        "net_text" => net_text(data),
        "cni" => cni(data),
        "tenants" => tenants(data),
        "nri_links" => nri_links(data),
        _ => return false,
    }
    true
}

/// The text of a digest, as a registry, a manifest, a user or a peer gives it:
/// what parses is the digest it prints back, and the forms the annotations and
/// the TOCs write are read from the same text.
pub fn digest(data: &[u8]) {
    use velarx_types::digest::{parse_composefs_annotation, parse_toc_fsverity, Digest};
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(d) = text.parse::<Digest>() {
        assert_eq!(d.to_string().parse::<Digest>(), Ok(d));
        assert_eq!(text, d.to_string());
        let _ = (d.hex(), d.short(), d.file_name(), d.plain());
    }
    if let Ok(d) = Digest::parse_fsverity(text) {
        assert_eq!(text, d.to_string());
        assert!(d.to_string().parse::<Digest>().is_err());
    }
    let _ = parse_toc_fsverity(text);
    let _ = parse_composefs_annotation(text);
    let _ = velarx_types::ImageReference::parse(text);
}

/// A layer: its entries and their contents, as a pull reads them.
pub fn tar(data: &[u8]) {
    let mut r = velarx_content::pull::tar::TarReader::new(Cursor::new(data));
    let mut buf = [0u8; 4096];
    for _ in 0..10_000 {
        match r.next_entry() {
            Ok(Some(_)) => {
                // the contents of the entry
                while let Ok(n) = r.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    let _ = r.finish();
}

/// A tar whose bytes are checked against the canonical rules, and the table
/// of contents the same bytes make: a table that the rules accept has a tar
/// that the check accepts and the length `stream_size` says.
pub fn canonical_tar(data: &[u8]) {
    use velarx_storage::canonical::{stream_size, validate_entries, validate_tar, write};
    use velarx_storage::{TocEntry, TocEntryType as Kind};
    let _ = validate_tar(data);
    // an entry of 16 bytes: the length of the name, the kind, the mode, the
    // ids, the size, the time and the device, each as the byte says
    let mut entries: Vec<TocEntry> = Vec::new();
    for (i, c) in data.as_chunks::<16>().0.iter().take(8).enumerate() {
        let word = |at: usize| u32::from_le_bytes([c[at], c[at + 1], c[at + 2], c[at + 3]]);
        let kind = [
            Kind::Reg,
            Kind::Dir,
            Kind::Symlink,
            Kind::Char,
            Kind::Block,
            Kind::Fifo,
            Kind::Hardlink,
        ][usize::from(c[1]) % 7];
        let slash = if kind == Kind::Dir { "/" } else { "" };
        let name = format!("./{i}{}{slash}", "a".repeat(usize::from(c[0]) * 2));
        let mut e = TocEntry::new(name, kind);
        (e.mode, e.uid, e.gid) = (word(2), word(6) << (c[10] % 24), word(6) >> (c[10] % 24));
        e.size = u64::from(c[11]) * 3;
        e.mod_time = velarx_storage::rfc3339((i64::from(word(2)) << (c[13] % 32), word(6)));
        (e.dev_major, e.dev_minor) = (Some(u32::from(c[14]) << 14), Some(u32::from(c[15]) << 14));
        match (kind, entries.last()) {
            (Kind::Symlink, _) => e.link_name = Some("b".repeat(usize::from(c[0]) * 2)),
            (Kind::Hardlink, Some(t)) => {
                e.link_name = Some(t.name.clone());
                (e.mode, e.uid, e.gid, e.mod_time) = (t.mode, t.uid, t.gid, t.mod_time.clone());
            }
            _ => {}
        }
        entries.push(e);
    }
    let mut tar = Vec::new();
    let written = write(&entries, &mut tar, |e, out| {
        io::copy(&mut io::repeat(0).take(e.size), out).map(|_| ())
    });
    if validate_entries(&entries).is_ok() {
        written.expect("a table that is accepted has a tar");
        assert_eq!(stream_size(&entries).ok(), Some(tar.len() as u64));
        validate_tar(&tar[..]).expect("the tar of a table that is accepted is canonical");
    }
}

/// A tar a user hands over (a build context, `cp`, a volume), its sparse
/// entries made into files: the name, the size, the map and the data.
pub fn sparse(data: &[u8]) {
    use std::io::Seek;
    let Ok(mut out) = tempfile::tempfile() else {
        return;
    };
    let mut ar = velarx_wire::sparse::archive(Cursor::new(data));
    let Ok(entries) = ar.entries() else {
        return;
    };
    for e in entries.take(1000) {
        let Ok(mut e) = e else {
            return;
        };
        let _ = velarx_wire::sparse::path(&mut e);
        let _ = velarx_wire::sparse::real_size(&mut e);
        if out.set_len(0).and_then(|()| out.rewind()).is_err() {
            return;
        }
        // (a few MiB: what it writes goes to a temporary file)
        let _ = velarx_wire::sparse::copy(&mut e, &mut out, 16 << 20);
    }
}

/// The tar-split of a zstd:chunked layer (JSON lines), read and replayed
/// with zeros for the files.
pub fn tarsplit(data: &[u8]) {
    use velarx_content::pull::tarsplit::{Contents, Entries, Replay};

    struct Zeros;
    impl Contents for Zeros {
        fn open(&mut self, _: &str, size: u64) -> std::io::Result<Box<dyn Read + Send>> {
            Ok(Box::new(std::io::repeat(0).take(size.min(1 << 20))))
        }
    }

    let entries = Entries::new(BufReader::new(Cursor::new(data)));
    for e in entries.take(100_000) {
        if e.is_err() {
            break;
        }
    }
    let mut replay = Replay::new(Entries::new(BufReader::new(Cursor::new(data))), Zeros);
    let _ = std::io::copy(&mut replay.by_ref().take(16 << 20), &mut std::io::sink());
}

/// A multipart/byteranges answer: the first byte is the number of ranges
/// asked, the rest the body, fed in pieces.
pub fn multipart(data: &[u8]) {
    let Some((&n, body)) = data.split_first() else {
        return;
    };
    let ranges: Vec<std::ops::Range<u64>> = (0..u64::from(n % 8) + 1)
        .map(|i| i * 100..i * 100 + 50)
        .collect();
    let mut m = velarx_content::pull::ranges::Multipart::new("BOUNDARY", &ranges);
    let mut out = Vec::new();
    for piece in body.chunks(37) {
        if m.push(bytes::Bytes::copy_from_slice(piece), &mut out)
            .is_err()
        {
            return;
        }
        out.clear();
    }
    let _ = m.is_done();
}

/// The table of contents of a zstd:chunked layer, as its checks see it:
/// the input is the compressed TOC (its digest is the one announced).
pub fn toc(data: &[u8]) {
    let info = velarx_content::pull::chunked::Info {
        toc: (0, data.len() as u64, 0),
        checksum: velarx_types::digest::Digest::of(velarx_types::digest::Algorithm::Sha256, data),
        tarsplit: None,
        table: false,
    };
    let _ = velarx_content::pull::chunked::verify_metadata(
        &info,
        data,
        Vec::new(),
        &velarx_types::digest::Digest::of(velarx_types::digest::Algorithm::Sha256, b""),
        u64::MAX,
    );
    // and as JSON, as the store reads it
    let _ = serde_json::from_slice::<velarx_storage::Toc>(data);
}

/// The binary table of a zstd:chunked layer.  A table that is accepted is
/// the one encoding of the table of contents it decodes to: written again,
/// it is the same bytes (its optional features aside).
pub fn table(data: &[u8]) {
    use velarx_storage::table;
    let Ok(toc) = table::decode(data, u64::MAX) else {
        return;
    };
    let alg = table::head(data).expect("the header of a table").alg;
    let mut again = table::encode(&toc, alg).expect("a decoded table is a table");
    again[16..20].copy_from_slice(&data[16..20]);
    assert!(
        again == data,
        "a table that is not its one encoding is accepted"
    );
    // (its entries are in the form a layer keeps)
    if !toc.is_canonical() {
        let layer = velarx_types::digest::Digest::of(alg, data);
        let kept = velarx_content::pull::lazy::toc_view(toc.clone(), alg, &layer)
            .expect("the entries of a table are those of a layer");
        assert!(
            serde_json::to_value(&kept).ok() == serde_json::to_value(&toc).ok(),
            "a table gives entries that a layer keeps otherwise"
        );
    }
}

/// A manifest or an index, and the choice of a platform.
pub fn manifest(data: &[u8]) {
    let _ = serde_json::from_slice::<velarx_types::OciManifest>(data);
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) {
        if let Some(m) = v["manifests"].as_array() {
            let host = velarx_registry::target::Platform::host();
            let _ = velarx_registry::target::select_platform(m, &host);
        }
    }
    for layer in serde_json::from_slice::<velarx_types::OciManifest>(data)
        .map(|m| m.layers)
        .unwrap_or_default()
    {
        let _ = velarx_content::pull::chunked::parse_info(&layer);
    }
}

/// The WWW-Authenticate header of a registry.
pub fn challenge(data: &[u8]) {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = velarx_registry::target::Challenge::parse(s);
    }
}

/// registries.conf, and the lookups made with it.
pub fn registries_conf(data: &[u8]) {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(c) = velarx_registry::config::RegistriesConfig::parse(s) {
        let _ = c.check();
        let _ = c.find_registry("docker.io/library/alpine:latest");
        let _ = c.is_blocked("example.com");
    }
}

/// policy.json, and the requirements of a few images.
pub fn policy(data: &[u8]) {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(p) = velarx_signature::SignaturePolicy::parse(s) {
        for name in [
            "docker.io/library/alpine:latest",
            "localhost:5000/a/b@sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ] {
            if let Ok(reference) = velarx_signature::reference::DockerRef::parse_normalized(name) {
                let _ = p.requirements_for("docker", &reference);
            }
        }
    }
}

/// A Containerfile.
pub fn containerfile(data: &[u8]) {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = velarx_wire::parse::Containerfile::parse(s);
    }
}

/// The first line of an HTTP request, as the API fixes it for hyper.
pub fn request_line(data: &[u8]) {
    let _ = velarx_proto::request_line::fix_request_line(data);
}

/// A DNS query to the server of the bridge networks.  The name of the
/// network is never forwarded, and each record of a reply is an address of
/// the zone (or the name of a host of it).
pub fn dns(data: &[u8]) {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use velarx_netkernel::dns::{self, Answer, Record};
    let zone = [
        Record {
            names: vec!["web".into(), "www".into()],
            ips: vec![Ipv4Addr::new(10, 88, 0, 2)],
            ips6: vec![Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)],
        },
        Record {
            names: vec!["db".into(), "www".into()],
            ips: vec![Ipv4Addr::new(10, 88, 0, 3)],
            ips6: Vec::new(),
        },
    ];
    // (the first byte is the size of the reply, in 8 bytes; the rest is the query)
    let (size, data) = data
        .split_first()
        .map_or((512, data), |(b, rest)| (usize::from(*b) * 8, rest));
    let answered = dns::answer(&zone, data, size);
    let _ = dns::servfail(data);
    let _ = dns::head(data, 2);
    let Some(q) = dns::question(data) else {
        return;
    };
    let under_the_domain = q
        .name
        .strip_suffix(".dns.podman")
        .is_some_and(|x| !x.is_empty());
    if under_the_domain {
        assert!(!matches!(answered, Answer::Forward), "{:?}", q.name);
    }
    // the records: a pointer to the name, type, class, time, length, data
    let Answer::Reply(r) = answered else {
        return;
    };
    let mut at = q.end;
    while r.len() >= at + 12 && r[7] != 0 {
        let len = usize::from(u16::from_be_bytes([r[at + 10], r[at + 11]]));
        let ty = u16::from_be_bytes([r[at + 2], r[at + 3]]);
        let Some(data) = r.get(at + 12..at + 12 + len) else {
            return;
        };
        match ty {
            dns::TYPE_A => assert!(data == [10, 88, 0, 2] || data == [10, 88, 0, 3]),
            dns::TYPE_AAAA => assert!(data[..2] == [0xfd, 0] && data[15] == 2),
            dns::TYPE_PTR => assert!(matches!(
                data,
                b"\x03web\x00" | b"\x03www\x00" | b"\x02db\x00"
            )),
            _ => panic!("a record of type {ty}"),
        }
        at += 12 + len;
    }
}

/// An image archive (docker save, oci-archive), opened as `load` opens it.
pub fn archive(data: &[u8]) {
    use std::io::{Seek, Write};
    let Ok(mut f) = tempfile::tempfile() else {
        return;
    };
    if f.write_all(data).and_then(|()| f.rewind()).is_err() {
        return;
    }
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    if let Ok(a) =
        velarx_content::archive::Archive::open(f, &std::fs::File::open(dir.path()).unwrap(), |_| {
            1 << 30
        })
    {
        let _ = a.find("manifest.json");
        let _ = a.blob(
            &velarx_types::digest::Digest::of(
                velarx_types::digest::Algorithm::Sha256,
                b"index.json",
            ),
            1 << 20,
        );
    }
}

/// An OpenPGP signature (simple signing) and keyring: the first byte
/// splits the input between them.
pub fn openpgp(data: &[u8]) {
    use velarx_signature::openpgp;
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    let at = (usize::from(n) * rest.len()) / 256;
    let (keyring, message) = rest.split_at(at);
    let keys = openpgp::parse_keyring(keyring).unwrap_or_default();
    let _ = openpgp::verify_message(&keys, message, 1_800_000_000);
    let _ = openpgp::verify_message(&[], data, 1_800_000_000);
}

/// A signature of lookaside storage, its payload, and a Rekor SET.
pub fn sigstore(data: &[u8]) {
    use velarx_signature::sigstore;
    if let Ok(sig) = sigstore::Signature::from_blob(data) {
        let _ = sig.to_blob();
        if let sigstore::Signature::Sigstore(s) = &sig {
            let _ = sigstore::parse_payload(&s.payload, sigstore::SIGSTORE_TYPE);
            if let Some(set) = s.annotations.get(sigstore::SET_ANNOTATION) {
                let _ = sigstore::verify_rekor_set(&[], set.as_bytes(), b"", b"", &s.payload);
            }
        }
    }
    let _ = sigstore::parse_payload(data, sigstore::SIMPLE_SIGNING_TYPE);
    let _ = sigstore::verify_rekor_set(&[], data, b"", b"", b"");
}

/// What a content source says over `org.velarx.Fetcher`: the first byte
/// picks the type of the JSON that follows; a text is checked as the
/// digest or the manifest reference of a request.
pub fn fetcher(data: &[u8]) {
    use velarx_content::fetcher::proto as p;
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    fn again<T: serde::Serialize + serde::de::DeserializeOwned>(rest: &[u8]) {
        if let Ok(v) = serde_json::from_slice::<T>(rest) {
            let _ = serde_json::to_vec(&v);
        }
    }
    match n % 13 {
        0..=8 => {
            again::<p::Tagged>(rest);
            again::<p::Found>(rest);
            again::<p::Downloaded>(rest);
        }
        9 => {
            // the repository of a call about a registry, as the server
            // checks it
            if let Ok(remote) = serde_json::from_slice::<p::Remote>(rest) {
                let _ = velarx_content::serve_registry::checked_remote(&remote);
                let _ = serde_json::to_vec(&remote);
            }
        }
        10 => again::<velarx_content::pusher::push::ProbeReply>(rest),
        11 => again::<velarx_content::pusher::push::PutReply>(rest),
        12 => {
            again::<velarx_content::pusher::push::CommitReply>(rest);
            again::<velarx_proto::info::Info>(rest);
            again::<p::Ack>(rest);
        }
        _ => {
            if let Ok(s) = std::str::from_utf8(rest) {
                let _ = velarx_content::serve_registry::checked_digest(s);
                let _ = velarx_content::serve_registry::checked_reference(s);
                let _ = velarx_content::serve_push::checked_name(s);
                let _ = velarx_content::serve_push::checked_object(
                    &velarx_content::pusher::push::Object {
                        digest: s.to_string(),
                        size: 0,
                        media_type: s.to_string(),
                        role: velarx_content::pusher::push::Role::Unknown,
                        known_at: Some(vec![s.to_string()]),
                    },
                );
                let _ = velarx_content::serve_registry::checked_remote(&p::Remote {
                    repository: s.to_string(),
                    tls_verify: None,
                    access: None,
                });
            }
        }
    }
}

/// A message of a fetcher as the engine's client reads it: split at its
/// NULs, each parsed as a reply of `Fetch`, `GetFile`, `Probe` or `GetInfo`.
pub fn fetcher_reply(data: &[u8]) {
    use velarx_content::fetcher::fetch;
    for message in data.split(|&b| b == 0).take(64) {
        let _ = velarx_wire::varlink::parse_reply::<fetch::FetchReply>(message);
        let _ = velarx_wire::varlink::parse_reply::<fetch::Answer>(message);
        let _ = velarx_wire::varlink::parse_reply::<fetch::ProbeReply>(message);
        let _ = velarx_wire::varlink::parse_reply::<velarx_proto::info::Info>(message);
    }
}

/// What a client sends to a monitor, as the monitor reads it: messages
/// split at their NULs, each parsed as a call of org.velarx.Monitor; and
/// each message as a reply of a monitor, as its clients read them.
pub fn monitor_call(data: &[u8]) {
    use velarx_wire::monitor::iface;
    use velarx_wire::varlink::parse_reply;
    for message in data.split(|&b| b == 0).take(64) {
        if message.len() > iface::MAX_CALL {
            continue;
        }
        if let Ok(call) = iface::parse_request(message) {
            let _ = format!("{:?} {} {}", call.request, call.more, call.oneway);
        }
        let _ = parse_reply::<iface::AttachReply>(message);
        let _ = parse_reply::<iface::ExecReply>(message);
        let _ = parse_reply::<iface::Info>(message);
        if let Ok(r) = parse_reply::<iface::Subscribed>(message) {
            let _ = r.parameters.event.and_then(|e| e.into_event());
        }
    }
}

/// The parameters of the call in `message`.
fn parameters<T: serde::de::DeserializeOwned>(message: &[u8]) -> Option<T> {
    #[derive(serde::Deserialize)]
    struct Call<T> {
        parameters: T,
    }
    serde_json::from_slice::<Call<T>>(message)
        .ok()
        .map(|c| c.parameters)
}

/// What a store of `org.velarx.Storage` is asked and answers, as the server
/// and the blocking client read it: messages split at their NULs, the first
/// byte of each the number of descriptors the message came with.  Each is
/// read as the parameters of the calls, and as the answer of every method;
/// what an answer names (descriptors, layers of a mount) is resolved.
pub fn storage(data: &[u8]) {
    use serde::de::DeserializeOwned;
    use velarx_core::storage_driver::varlink::{
        answer, Ack, Artifacts, Container, Count, Enablings, Files, Flag, Flags, Found, Info, Keys,
        Limit, MaybeFile, MaybePlans, MountAsk, Mounted, Opened, Pairs, Plans, Probed, Problems,
        Range, Unused, Used,
    };
    use velarx_core::storage_driver::{
        Collected, FilesChecked, Keep, LayerRef, Leftovers, Planned, Swept, Unenabled, Usage,
        WritableOptions, WritablePaths,
    };
    use velarx_proto::descriptors::Descriptors;

    fn reply<R: DeserializeOwned>(message: &[u8]) -> Option<R> {
        answer("fuzz", "Method", message).ok()
    }

    for message in data.split(|&b| b == 0).take(64) {
        let Some((&count, message)) = message.split_first() else {
            continue;
        };
        let fds = || {
            (0..count % 8)
                .map(|_| std::os::fd::OwnedFd::from(std::fs::File::open("/dev/null").unwrap()))
                .collect()
        };

        let _ = parameters::<Vec<velarx_core::storage_driver::varlink::NewLayer>>(message);
        let _ = parameters::<Vec<LayerRef>>(message);
        let _ = parameters::<Keep>(message);
        let _ = parameters::<WritableOptions>(message);
        let _ = parameters::<Container>(message);
        let _ = parameters::<MountAsk>(message).map(|ask| ask.with(|request| request.layers.len()));

        let _ = reply::<Info>(message);
        let _ = reply::<Pairs>(message);
        let _ = reply::<Found>(message).map(Leftovers::from);
        let _ = reply::<Enablings>(message).map(|e| {
            e.files
                .into_iter()
                .map(Result::<(), Unenabled>::from)
                .count()
        });
        let _ = reply::<Used>(message).map(Usage::from);
        let _ = reply::<Plans>(message).map(|p| Planned::from(p.planned));
        let _ = reply::<MaybePlans>(message).map(|p| p.planned.map(Planned::from));
        let _ = reply::<Limit>(message);
        let _ = reply::<Probed>(message);
        let _ = reply::<Artifacts>(message);
        let _ = reply::<Problems>(message);
        let _ = reply::<FilesChecked>(message);
        let _ = reply::<Collected>(message);
        let _ = reply::<Swept>(message);
        let _ = reply::<WritablePaths>(message);
        let _ = reply::<Flags>(message);
        let _ = reply::<Keys>(message);
        let _ = reply::<Count>(message);
        let _ = reply::<Flag>(message);
        let _ = reply::<Ack>(message);

        let mut named = Descriptors::new(fds());
        let _ = reply::<Opened>(message).map(|o| named.take("a file", o.file));
        let _ = reply::<Range>(message).map(|r| named.take("a range", r.file));
        let _ = reply::<MaybeFile>(message).map(|m| named.take_opt("a file", m.file));
        let _ = reply::<Files>(message)
            .map(|f| f.files.iter().map(|at| named.take("an image", *at)).count());
        let _ = reply::<Unused>(message)
            .map(|u| u.hold.iter().map(|at| named.take("a lease", *at)).count());
        let _ = named.finish();
        let _ = reply::<Mounted>(message).map(|m| m.root(fds()));
    }
}

/// What a client of `org.velarx.Network` sends to a driver, as the driver
/// reads it, and what the driver answers, as the engine reads it: messages
/// split at their NULs.
pub fn network(data: &[u8]) {
    use velarx_netkernel::driver::Words;
    use velarx_netkernel::remote::*;
    use velarx_wire::varlink::{parse_call, parse_reply};
    for message in data.split(|&b| b == 0).take(64) {
        if parse_call(message).is_ok() {
            let _ = parameters::<AttachCall>(message);
            let _ = parameters::<DetachCall>(message);
            let _ = parameters::<PrepareCall>(message);
        }
        if let Ok(reply) = parse_reply::<Prepared>(message) {
            prepared_is_checked(&reply.parameters);
        }
        let _ = parse_reply::<Empty>(message);
        if let Ok(info) = parse_reply::<velarx_proto::info::Info>(message) {
            let _ = velarx_proto::info::check(INTERFACE, &info.parameters, PROTO);
            let _ = Words::of(&info.parameters.capabilities);
        }
    }
}

/// What the engine takes of the answer of a driver to `Prepare`: when
/// it passes the check, every name is valid and none is the loopback's, a
/// host interface that was there is not given, the container's names are
/// not the engine's own, and no name is given twice.
fn prepared_is_checked(p: &velarx_netkernel::remote::Prepared) {
    use velarx_wire::addr::valid_ifname;
    let own = ["eth0".to_string()];
    let host = ["lo".to_string(), "eth0".to_string(), "wlan0".to_string()];
    if p.check(&own, &host).is_err() {
        return;
    }
    for (i, d) in p.devices.iter().enumerate() {
        assert!(valid_ifname(&d.host) && valid_ifname(&d.container));
        assert!(d.host != "lo" && d.container != "lo");
        assert!(!host.contains(&d.host) && !own.contains(&d.container));
        for other in &p.devices[..i] {
            assert!(other.host != d.host && other.container != d.container);
        }
    }
}

/// What the engine's image server answers to a fetcher, as the fetcher
/// reads it, and what a fetcher may ask it: messages split at their NULs,
/// the first byte of each the number of descriptors of the reply.
pub fn image_fetch(data: &[u8]) {
    use velarx_content::imagefetch::{files, Ack, FetchReply, ProfileReply};
    use velarx_wire::varlink::parse_reply;
    for message in data.split(|&b| b == 0).take(64) {
        let Some((&count, message)) = message.split_first() else {
            continue;
        };
        let _ = std::str::from_utf8(message).map(velarx_core::image_fetch::image_id);
        let _ = parse_reply::<Ack>(message);
        let _ = parse_reply::<ProfileReply>(message);
        let _ = parse_reply::<velarx_proto::info::Info>(message);
        if let Ok(reply) = parse_reply::<FetchReply>(message) {
            let asked: Vec<String> = reply
                .parameters
                .items
                .iter()
                .map(|item| item.digest.clone())
                .collect();
            let fds = (0..count % 8)
                .map(|_| std::os::fd::OwnedFd::from(std::fs::File::open("/dev/null").unwrap()))
                .collect();
            let _ = files(reply.parameters, fds, &asked);
        }
    }
}

/// What the store service of `org.velarx.Store` answers, as its clients read
/// it: messages split at their NULs, each read as the answer of every call of
/// the typed client.
pub fn store(data: &[u8]) {
    use futures::StreamExt;
    use std::io::Write;
    use velarx_core::store_service::{StoreProxy, Want};
    let messages: Vec<&[u8]> = data.split(|&b| b == 0).take(64).collect();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // (what a socket buffer holds of the eight copies of a message)
    for message in messages.into_iter().filter(|m| m.len() <= 4096) {
        let (ours, mut theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        // (the answer to each of the eight calls below)
        for _ in 0..8 {
            theirs.write_all(message).unwrap();
            theirs.write_all(&[0]).unwrap();
        }
        // (a call that wants more than there is gets the end of the stream)
        theirs.shutdown(std::net::Shutdown::Write).unwrap();
        ours.set_nonblocking(true).unwrap();
        runtime.block_on(async {
            let stream = tokio::net::UnixStream::from_std(ours).unwrap();
            let mut conn =
                zlink::Connection::new(zlink::tokio::unix::Stream::try_from(stream).unwrap());
            let _ = conn.get_info().await;
            let _ = match conn.image_list().await {
                Ok(mut listed) => listed.next().await.is_some(),
                Err(_) => false,
            };
            let _ = conn.image_inspect("id").await;
            let _ = conn
                .lookup(vec![Want {
                    digest: "d".into(),
                    size: None,
                }])
                .await;
            let _ = conn.index("layer", 1).await;
            let _ = conn.profile("id", 1).await;
            let _ = conn.signatures("ref", 1).await;
            let _ = match conn.subscribe().await {
                Ok(mut changes) => changes.next().await.is_some(),
                Err(_) => false,
            };
        });
    }
}

/// A CDI spec (JSON or YAML: the first byte picks), validated, found in a
/// spec directory and written into a runtime spec.
pub fn cdi(data: &[u8]) {
    use velarx_runtime::cdi;
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let yaml = n & 1 == 1;
    let Ok(spec) = cdi::parse_spec(text, yaml) else {
        return;
    };
    if spec.validate().is_err() {
        return;
    }
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let name = if yaml { "spec.yaml" } else { "spec.json" };
    if std::fs::write(dir.path().join(name), text).is_err() {
        return;
    }
    let dirs = [dir.path().to_path_buf()];
    let catalog = cdi::scan(&dirs);
    let _ = catalog.error_lines();
    let devices = catalog.device_names();
    if let Ok(edits) = cdi::resolve(&devices, &dirs) {
        let mut runtime = serde_json::json!({"process": {"env": ["A=1"]}, "linux": {}});
        cdi::apply(&mut runtime, &edits, n & 2 == 2);
    }
}

/// An OCI hook file, and the container it is matched with.
pub fn hooks(data: &[u8]) {
    use velarx_core::services::hooks;
    if let Ok(h) = hooks::parse(data) {
        let annotations = std::collections::HashMap::from([("a".to_string(), "b".to_string())]);
        let _ = h.when.matches(&annotations, Some("/bin/sh"), true);
        let _ = h.when.matches(&annotations, None, false);
        let mut spec = serde_json::json!({"annotations": {"a": "b"}, "process": {"args": ["x"]}});
        let all = std::collections::BTreeMap::from([("h".to_string(), h)]);
        let by = hooks::Chooser::of(&spec, true);
        let _ = hooks::inject(&mut spec, &all, &by);
    }
}

/// The bodies of the API frontends' requests to the engine: build
/// parameters, pod specs, and the JSON as Go's decoder reads it.
pub fn api_body(data: &[u8]) {
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    match n % 3 {
        0 => {
            let _ = serde_json::from_slice::<velarx_proto::buildspec::BuildSpec>(rest);
        }
        1 => {
            let _ = velarx_proto::pod::PodSpec::from_document(rest);
        }
        _ => match velarx_proto::godecode::first_value(rest) {
            Ok(_) => {
                let _ = velarx_proto::godecode::from_slice::<
                    std::collections::BTreeMap<String, Vec<String>>,
                >(rest);
            }
            Err(e) => {
                let _ = velarx_proto::godecode::go_error(rest, &e);
            }
        },
    }
}

/// Every node reachable from the root of `tree` (at most 2000), each asked
/// what the FUSE file system asks: the attributes, the target of a link,
/// the file, what an image holds of it, its attributes, its entries and
/// each of them looked up by name.
fn walk_tree(tree: &velarx_fuse::erofs_tree::Layers) {
    use velarx_fuse::Tree;
    let _ = tree.nodes();
    let mut todo = vec![1u64];
    let mut seen = std::collections::HashSet::new();
    while let Some(ino) = todo.pop() {
        if !seen.insert(ino) || seen.len() > 2000 {
            continue;
        }
        let _ = tree.attr(ino);
        let _ = tree.readlink(ino);
        let _ = tree.file(ino);
        let _ = tree.read_held(ino, 0, 8192);
        let _ = tree.read_held(ino, u64::MAX, usize::MAX);
        let _ = tree.xattrs(ino);
        let mut names = Vec::new();
        let _ = tree.readdir(ino, 0, &mut |child, _, name| {
            names.push(String::from_utf8_lossy(name).into_owned());
            todo.push(child);
            names.len() > 64
        });
        let _ = tree.readdir(ino, usize::MAX, &mut |_, _, _| false);
        for n in names {
            let _ = tree.lookup(ino, &n);
        }
    }
}

/// The EROFS image of a layer, as the image server maps it and the engine
/// reads it, twice, as two layers of an image (what an overlay of a user
/// namespace has of a layer above the lowest): served as a tree, with the
/// stubs of every layer or of the lowest only, and read as the view of the
/// image, both walked from the root.
pub fn erofs_layer(data: &[u8]) {
    use velarx_fuse::erofs_tree::{Layer, Layers, Stubs};
    use velarx_fuse::view::{ImageTree, ImageView, VIEW_ROOT};
    let layers = || -> Option<Vec<Layer>> {
        let layer = || Layer::open(Box::new(data.to_vec())).ok();
        Some(vec![layer()?, layer()?])
    };
    for (userxattr, stubs) in [(false, Stubs::Every), (true, Stubs::Lowest)] {
        let Some(layers) = layers() else {
            return;
        };
        walk_tree(&Layers::new(layers, None, userxattr, stubs));
    }
    let Some(layers) = layers() else {
        return;
    };
    let view = ImageView::new(layers);
    let mut todo = vec![VIEW_ROOT];
    let mut n = 0;
    while let Some(id) = todo.pop() {
        n += 1;
        if n > 2000 {
            break;
        }
        if let Some(node) = view.node(id) {
            let _ = view.open_content(&node);
        }
        todo.extend(
            view.children(id)
                .into_iter()
                .flatten()
                .take(64)
                .map(|(_, c)| c),
        );
    }
    let _ = view.resolve_following("usr/bin/sh/../../etc/x");
}

/// The index of the stubs of a layer's files, as the data-only layer of an
/// image reads it: served as the directories of `data/`, each file looked
/// up by its name.
pub fn erofs_index(data: &[u8]) {
    use velarx_fuse::erofs_tree::{Index, Layers, Stubs};
    let Ok(index) = Index::from_bytes(Box::new(data.to_vec())) else {
        return;
    };
    walk_tree(&Layers::new(
        Vec::new(),
        Some(vec![index]),
        false,
        Stubs::Every,
    ));
}

/// What a driver says of a mount and the plan the monitor reads, as the
/// engine and the monitor decide on it: the plan files are JSON (written by
/// the engine, but a bundle is a directory anyone may have changed), the
/// rest is flags, counts and digests.  Whatever the input nothing panics, the
/// places the engine gives never overlap and the monitor finds what follows
/// a mount where its range says.
pub fn answer(data: &[u8]) {
    use velarx_answer_core::{
        check_idmap, check_verity, first_clash, followers, places, width, AskedIds, Idmap, Range,
        Shape, Verity,
    };
    use velarx_fuse::plan::{RootfsPlan, MAX_MOUNT_FDS};

    // the plan files: one JSON object per line
    let mut ranges = Vec::new();
    for line in data.split(|&b| b == b'\n').take(64) {
        let Ok(RootfsPlan::MountFd(m)) = RootfsPlan::from_slice(line) else {
            continue;
        };
        let fits = m.validate().is_ok();
        assert_eq!(
            fits,
            u64::from(m.fd_index) + u64::from(width(m.server, m.lease)) <= u64::from(MAX_MOUNT_FDS)
        );
        let at = followers(m.fd_index, m.server, m.lease, MAX_MOUNT_FDS);
        assert_eq!(at.is_some(), fits);
        ranges.push(Range {
            index: m.fd_index,
            server: m.server,
            lease: m.lease,
        });
    }
    if let Some(c) = first_clash(&ranges) {
        assert!(c.earlier < c.later && c.later < ranges.len());
    }

    // the answers: a byte of flags, and digests split at NULs
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let bit = |n: u8| flags & (1 << n) != 0;
    let pick = |n: u8| match (flags >> n) & 3 {
        0 => Verity::None,
        1 => Verity::Kernel,
        _ => Verity::OnOpen,
    };
    let mut digests: Vec<Vec<u8>> = rest
        .split(|&b| b == 0)
        .take(16)
        .map(<[u8]>::to_vec)
        .collect();
    let measured = digests.split_off(digests.len() / 2);
    // a layer accepts the digests that follow it up to an empty one
    let accepted: Vec<Vec<Vec<u8>>> = digests
        .split(Vec::is_empty)
        .map(<[Vec<u8>]>::to_vec)
        .collect();
    let refused = check_verity(
        bit(2),
        &accepted,
        pick(3),
        &measured,
        (bit(5), bit(6), bit(7)),
    );
    if refused.is_ok() && bit(2) {
        assert_eq!(measured.len(), accepted.len());
        assert!(measured.iter().zip(&accepted).all(|(m, a)| a.contains(m)));
    }
    let idmap = match (flags >> 5) % 3 {
        0 => Idmap::None,
        1 => Idmap::Applied,
        _ => Idmap::Mount,
    };
    let ask = AskedIds {
        mapped: bit(0),
        idmap_mount: bit(1),
        label: bit(2),
    };
    let _ = check_idmap(ask, bit(3), idmap, bit(4));

    // the places of the mounts of an answer
    let shapes: Vec<Shape> = rest
        .iter()
        .take(32)
        .map(|b| Shape {
            server: b & 1 != 0,
            lease: b & 2 != 0,
        })
        .collect();
    let first = u32::from(flags >> 6);
    if let Ok(at) = places(first, &shapes, MAX_MOUNT_FDS) {
        let ranges: Vec<Range> = at
            .iter()
            .zip(&shapes)
            .map(|(&index, s)| Range {
                index,
                server: s.server,
                lease: s.lease,
            })
            .collect();
        assert_eq!(first_clash(&ranges), None);
        assert!(ranges
            .iter()
            .all(|r| followers(r.index, r.server, r.lease, MAX_MOUNT_FDS).is_some()));
    }
}

/// The index of a layer that a peer serves, as a node pulling the layer reads
/// it: the first byte is the cap of the TOC JSON (a power of two), the rest
/// the index.  What `split` accepts is two parts of the index that make it
/// again, and every reader of the index is run on it.
pub fn pull_index(data: &[u8]) {
    use velarx_content::pull::index;
    let Some((&cap, data)) = data.split_first() else {
        return;
    };
    let max_json = 1u64 << (cap % 40);
    if let Ok((toc_z, tarsplit_z)) = index::split(data) {
        assert_eq!(
            index::encode_compressed(toc_z, tarsplit_z).as_deref(),
            Some(data),
            "an index is the framing of its two parts"
        );
    }
    let _ = index::decode(data, max_json);
    let _ = index::is_well_formed(data, max_json);
}

/// The messages a container sends to its `NOTIFY_SOCKET`: what is forwarded
/// to the service manager is lines of the message, allowed ones only, in
/// order, and the same lines are forwarded again as they are.
pub fn notify(data: &[u8]) {
    use velarx_runtime::monitor::notify::filter;
    let Some(out) = filter(data) else {
        return;
    };
    let text = std::str::from_utf8(data).expect("only UTF-8 is forwarded");
    let out = String::from_utf8(out).expect("the output is UTF-8");
    assert!(out.ends_with('\n'));
    let mut lines = text.lines();
    for line in out.lines() {
        assert!(lines.any(|l| l == line), "{line:?} is not a line, in order");
        let (key, value) = line.split_once('=').expect("a name and a value");
        assert!(
            matches!(
                key,
                "READY"
                    | "STOPPING"
                    | "RELOADING"
                    | "WATCHDOG"
                    | "STATUS"
                    | "MONOTONIC_USEC"
                    | "ERRNO"
                    | "BUSERROR"
                    | "WATCHDOG_USEC"
            ),
            "{key} is forwarded"
        );
        assert!(!value.bytes().any(|c| c == 0 || (c < b' ' && c != b'\t')));
    }
    assert_eq!(filter(out.as_bytes()).as_deref(), Some(out.as_bytes()));
}

/// The ranges of a blob a pull asks for and the bytes that come back: the
/// content type of the answer, the members of a range cut out of a stream
/// that is fed in pieces (the same bytes as when it is fed whole), and the
/// merge of ranges under a policy.  The first byte says what the rest is.
pub fn ranges(data: &[u8]) {
    use velarx_content::pull::{merge, ranges as r};
    let Some((&kind, rest)) = data.split_first() else {
        return;
    };
    match kind % 3 {
        0 => {
            let Ok(text) = std::str::from_utf8(rest) else {
                return;
            };
            if let Some(b) = r::boundary_of(text) {
                assert!(!b.is_empty() && b.len() <= 200 && text.contains(&b));
                let want = [0..1];
                let _ = r::Multipart::new(&b, &want).is_done();
            }
            let _ = r::parse_content_range(text);
        }
        1 => {
            // (gap, length) of up to 8 members, 2 bytes each; the bytes after
            // are the stream, cut where the first bytes of it say
            let n = usize::from(rest.first().copied().unwrap_or(0) % 8);
            let body = rest.get(1..).unwrap_or_default();
            let (spec, stream) = body.split_at((2 * n).min(body.len()));
            let members: Vec<(u64, usize)> = spec
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| (u64::from(c[0] % 5), usize::from(c[1] % 6)))
                .collect();
            let mut at = 0usize;
            let mut starts = Vec::new();
            for (gap, len) in &members {
                at += *gap as usize;
                starts.push(at..at + len);
                at += len;
            }
            let run = |cuts: &[usize]| {
                let mut a = r::Assembler::new(vec![members.clone()]);
                let (mut got, mut skipped) = (Vec::new(), 0);
                let mut from = 0;
                for &cut in cuts.iter().chain([&stream.len()]) {
                    let cut = cut.clamp(from, stream.len());
                    let (ready, s) = a
                        .push(0, bytes::Bytes::copy_from_slice(&stream[from..cut]))
                        .expect("a range that was asked");
                    got.extend(ready);
                    skipped += s;
                    from = cut;
                }
                (got, skipped)
            };
            let whole = run(&[]);
            for (i, bytes) in &whole.0 {
                assert_eq!(&stream[starts[*i].clone()], &bytes[..], "member {i}");
            }
            let cuts: Vec<usize> = stream.iter().map(|&b| usize::from(b)).collect();
            let pieces = run(&cuts);
            // a member of no bytes is handed out when bytes follow it: the
            // members are the same, and the bytes skipped are
            assert_eq!(whole.0, pieces.0);
            assert_eq!(whole.1, pieces.1);
        }
        _ => {
            // a policy of 4 numbers of 2 bytes, then ranges: a start and a
            // length of 2 bytes each, the starts in the order given
            let word = |i: usize| {
                let n = |k| u64::from(rest.get(k).copied().unwrap_or(0));
                (n(2 * i) | n(2 * i + 1) << 8) << (n(8) % 49)
            };
            let policy = merge::Policy {
                request_cost: word(0),
                per_request: word(1) as usize % 100,
                parallel: word(2) as usize % 10,
                min_batch: word(3),
            };
            let mut at = 0u64;
            let ranges: Vec<std::ops::Range<u64>> = rest
                .get(9..)
                .unwrap_or_default()
                .as_chunks::<3>()
                .0
                .iter()
                .take(64)
                .map(|c| {
                    let gap = u64::from(c[0]) << (c[2] % 20);
                    let len = u64::from(c[1]) << (c[2] / 16);
                    let start = at.saturating_add(gap);
                    at = start.saturating_add(len);
                    start..at
                })
                .collect();
            let Ok((merged, map)) = merge::merge(&ranges, &policy) else {
                return;
            };
            assert_eq!(map.len(), ranges.len());
            assert!(merged.windows(2).all(|w| w[0].end <= w[1].start));
            for (r, &m) in ranges.iter().zip(&map) {
                assert!(merged[m].start <= r.start && r.end <= merged[m].end);
            }
        }
    }
}

/// The text of the networks, as a user, a request or a stored plan gives it,
/// a line at a time: the published ports of `-p`, routes, subnets, ranges,
/// MAC addresses, the options of a network, the modes of `--network` and the
/// options of pasta.  What parses shows as text that parses as the same
/// value (a port mapping, a route, a subnet and a MAC address cross as their
/// text, and a stored plan is read back from it), and what a subnet holds
/// is what its first and last addresses say.
pub fn net_text(data: &[u8]) {
    use velarx_runtime::network::engine::{ifnames, parse_modes, NetOptions, NetRequest};
    use velarx_wire::addr::{
        format_mac, parse_ip_range, parse_mac, split_subnets, valid_ifname, Mac, PortSpec, Route,
        Subnet, Subnet6,
    };
    use velarx_wire::request::NetworkMode;
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let lines: Vec<&str> = text.lines().take(64).collect();
    let mut options = Vec::new();
    let mut v4: Vec<Subnet> = Vec::new();
    for line in &lines {
        if let Ok(p) = PortSpec::parse(line) {
            assert!(p.range >= 1 && p.container_port >= 1);
            assert!(u32::from(p.container_port) + u32::from(p.range) - 1 <= 65535);
            assert!(p.host_port == 0 || p.last_host_port() <= 65535);
            assert!(p.host_ip.is_none_or(|ip| !ip.is_unspecified()));
            assert_eq!(PortSpec::parse(&p.to_string()), Ok(p.clone()), "{line}");
            let json = serde_json::to_string(&p).expect("a port crosses as text");
            assert_eq!(
                serde_json::from_str::<PortSpec>(&json).ok(),
                Some(p.clone())
            );
            assert_eq!(p.mappings().len(), usize::from(p.range));
        }
        if let Ok(r) = Route::parse(line) {
            assert_eq!(r.gateway.is_ipv4(), r.destination.is_ipv4());
            assert_eq!(Route::parse(&r.to_string()), Ok(r.clone()), "{line}");
        }
        if let Some(s) = Subnet::parse(line) {
            assert!((8..=30).contains(&s.prefix));
            assert_eq!(Subnet::parse(&s.to_string()), Some(s));
            assert!(s.contains(s.addr) && s.contains(std::net::Ipv4Addr::from(s.broadcast())));
            assert!(s.is_host(s.first_host()) && !s.is_host(s.addr));
            assert!(!s.is_host(std::net::Ipv4Addr::from(s.broadcast())));
            v4.push(s);
        }
        if let Some(s) = Subnet6::parse(line) {
            assert!((8..=124).contains(&s.prefix));
            assert_eq!(Subnet6::parse(&s.to_string()), Some(s));
            assert!(s.contains(s.addr) && s.contains(s.last()));
            assert!(s.is_host(s.first_host()) && s.is_host(s.last()) && !s.is_host(s.addr));
        }
        if let Some((a, b)) = parse_ip_range(line) {
            assert!(u32::from(a) <= u32::from(b));
        }
        if let Some(mac) = parse_mac(line) {
            assert!(mac != [0; 6] && mac[0] & 1 == 0);
            assert_eq!(parse_mac(&format_mac(&mac)), Some(mac));
            let json = serde_json::to_string(&Mac(mac)).expect("a MAC crosses as text");
            assert_eq!(serde_json::from_str::<Mac>(&json).ok(), Some(Mac(mac)));
        }
        let _ = valid_ifname(line);
        // (the options of a network: shown as the text they were read from
        // would be, and read again)
        if let Ok(o) = NetOptions::parse("net", line) {
            let mut shown = Vec::new();
            shown.extend(o.ip.map(|ip| format!("ip={ip}")));
            shown.extend(o.ip6.map(|ip| format!("ip6={ip}")));
            shown.extend(o.mac.map(|m| format!("mac={}", format_mac(&m))));
            shown.extend(o.aliases.iter().map(|a| format!("alias={a}")));
            shown.extend(o.ifname.as_ref().map(|n| format!("interface_name={n}")));
            assert_eq!(
                NetOptions::parse("net", &shown.join(",")).ok(),
                Some(o.clone())
            );
            options.push(o);
        }
        // (every text is a mode, and a mode shows as its text)
        let mode = NetworkMode::parse(line);
        assert_eq!(mode.to_string(), *line);
        assert_eq!(NetworkMode::parse(&mode.to_string()), mode);
        let _ = parse_modes(&NetRequest {
            network_mode: mode,
            networks: line.split(' ').map(String::from).collect(),
            ..NetRequest::default()
        });
        let _ = velarx_netkernel::pasta::check_options(
            &line
                .split_whitespace()
                .map(String::from)
                .collect::<Vec<_>>(),
        );
    }
    // subnets of a family, and their gateways, in the positions of the lines
    let half = lines.len() / 2;
    let owned = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let _ = split_subnets(&owned(&lines[..half]), &owned(&lines[half..]));
    // two subnets overlap when their first and last addresses are in each
    // other's range
    for (i, a) in v4.iter().enumerate() {
        for b in &v4[i..] {
            assert_eq!(a.overlaps(b), b.overlaps(a));
            assert_eq!(
                a.overlaps(b),
                a.network() <= b.broadcast() && b.network() <= a.broadcast(),
                "{a} {b}"
            );
        }
    }
    // the interface names: the ones asked for, and `ethN` for the others,
    // all different; two networks cannot ask for one name
    match ifnames(&options) {
        Ok(names) => {
            assert_eq!(names.len(), options.len());
            for (i, n) in names.iter().enumerate() {
                assert!(valid_ifname(n));
                assert!(!names[..i].contains(n), "{names:?}");
                assert!(options[i].ifname.as_ref().is_none_or(|a| a == n));
            }
        }
        Err(_) => {
            let asked: Vec<_> = options.iter().filter_map(|o| o.ifname.as_ref()).collect();
            assert!(asked
                .iter()
                .enumerate()
                .any(|(i, n)| asked[..i].contains(n)));
        }
    }
}

/// What the CNI plugins and the admin's files say, in four parts split at
/// the lines `%%`: a configuration, the result of a plugin, a cache file of
/// the results, and the text of a bandwidth annotation.  A configuration has
/// a name and plugins of types that are file names; the addresses of a
/// result are among the ones it lists, with prefixes up to the bits of the
/// address and gateways of its family; a cache file is read for the
/// attachment it says is its own and for no other; a bandwidth is refused
/// unless it is positive.
pub fn cni(data: &[u8]) {
    use serde_json::{json, Value};
    use velarx_netkernel::cni::{
        cached_result, check_requests, parse, result_addresses, result_ips, result_mac, Attachment,
        CniConfig,
    };
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut parts = text.splitn(4, "\n%%\n");
    let (conf, result, cache, bandwidth) = (
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
        parts.next().unwrap_or(""),
    );
    let network = parse(std::path::Path::new("fuzz.conflist"), conf).ok();
    if let Some(net) = &network {
        assert!(!net.name.is_empty() && !net.plugins.is_empty());
        for p in &net.plugins {
            let ty = p.get("type").and_then(Value::as_str).expect("a type");
            assert!(!ty.is_empty() && !ty.contains(['/', '\0']) && ty != "." && ty != "..");
        }
        assert_eq!(net.text, conf);
    }
    if let Ok(result) = serde_json::from_str::<Value>(result) {
        for ifname in ["eth0", "", "cni0"] {
            let ips = result_ips(&result, ifname);
            for a in result_addresses(&result, ifname) {
                assert!(ips.contains(&a.address));
                assert!(a.prefix <= if a.address.is_ipv4() { 32 } else { 128 });
                assert!(a.gateway.is_none_or(|g| g.is_ipv4() == a.address.is_ipv4()));
            }
            let _ = result_mac(&result, ifname);
        }
    }
    // (a cache file is named by what it says it is for)
    if let Ok(file) = serde_json::from_str::<Value>(cache) {
        let field = |k: &str| file.get(k).and_then(Value::as_str).map(String::from);
        if let (Some(net), Some(id), Some(ifname)) =
            (field("networkName"), field("containerId"), field("ifName"))
        {
            let dir = tempfile::tempdir().expect("a directory");
            let results = dir.path().join("results");
            let name = format!("{net}-{id}-{ifname}");
            if std::fs::create_dir(&results).is_ok()
                && std::fs::write(results.join(&name), cache).is_ok()
            {
                let cfg = CniConfig {
                    cache_dir: dir.path().to_path_buf(),
                    ..CniConfig::default()
                };
                let attachment = |id: &str, ifname: &str| Attachment {
                    container_id: id.into(),
                    ifname: ifname.into(),
                    ..Attachment::default()
                };
                let _ = cached_result(&cfg, &attachment(&id, &ifname));
                // (another attachment with the same file name has no result)
                assert!(cached_result(&cfg, &attachment(&format!("{id}x"), &ifname)).is_none());
                assert!(cached_result(&cfg, &attachment(&id, &format!("x{ifname}"))).is_none());
            }
        }
    }
    // a bandwidth of only digits is refused exactly when it is zero
    if let Ok(net) = parse(
        std::path::Path::new("bw.conflist"),
        r#"{"name":"bw","plugins":[{"type":"bridge","capabilities":{"bandwidth":true}}]}"#,
    ) {
        let mut a = Attachment::default();
        a.annotations
            .insert("kubernetes.io/ingress-bandwidth".into(), json!(bandwidth));
        let verdict = check_requests(&net, &a);
        if (1..=15).contains(&bandwidth.len()) && bandwidth.bytes().all(|c| c.is_ascii_digit()) {
            assert_eq!(
                verdict.is_ok(),
                bandwidth.parse::<u64>().expect("digits") > 0
            );
        }
    }
    if let Some(net) = &network {
        let _ = check_requests(net, &Attachment::default());
    }
}

/// What a store of several engines is told and tells, as the client reads
/// it, and what decides what it removes: messages split at their NULs, each
/// read as the answers of `Claim` and `Sync`, and as the name of a tenant,
/// which names a directory of the store and no other (letters, digits, `-`
/// and `_`, at most 64); and the lines of the input as two sets of keys, on
/// which the union, the difference, the retention of a tenant and the
/// verdict on a store found again are those of plain sets of keys.
pub fn tenants(data: &[u8]) {
    use std::collections::BTreeSet;
    use velarx_core::storage_driver::varlink::{answer, is_tenant_name, Claim, Synced};
    use velarx_reconcile_core as core;

    let mut halves = data.split(|&b| b == 0xff);
    for message in halves
        .next()
        .unwrap_or_default()
        .split(|&b| b == 0)
        .take(64)
    {
        let _ = answer::<Claim>("fuzz", "Claim", message);
        let _ = answer::<Synced>("fuzz", "Sync", message);
        if let Ok(name) = std::str::from_utf8(message) {
            if is_tenant_name(name) {
                let dir = std::path::Path::new("/state/tenants").join(name);
                assert_eq!(dir.parent(), Some(std::path::Path::new("/state/tenants")));
                assert_eq!(dir.file_name().and_then(|n| n.to_str()), Some(name));
            }
        }
    }

    let set = |part: &[u8]| -> Vec<core::Key> {
        let keys: BTreeSet<core::Key> = part
            .split(|&b| b == b'\n')
            .take(64)
            .map(<[u8]>::to_vec)
            .collect();
        keys.into_iter().collect()
    };
    let sets: Vec<Vec<core::Key>> = halves.take(3).map(set).collect();
    let [keep, live, journal] = [0, 1, 2].map(|i| sets.get(i).cloned().unwrap_or_default());
    let model = |sets: &[&Vec<core::Key>]| -> Vec<core::Key> {
        sets.iter()
            .flat_map(|s| s.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    assert_eq!(core::union(&keep, &live), model(&[&keep, &live]));
    let minus: Vec<core::Key> = keep.iter().filter(|k| !live.contains(k)).cloned().collect();
    assert_eq!(core::difference(&keep, &live), minus);
    let tenant = core::Tenant {
        keep: keep.clone(),
        live: live.clone(),
        journal: journal.clone(),
    };
    assert_eq!(core::retained(&tenant), model(&[&keep, &live, &journal]));
    let other = core::Tenant::default();
    let all = [tenant, other];
    for key in keep.iter().chain(&live).chain(&journal) {
        assert!(!core::removable(std::slice::from_ref(key), &all).contains(key));
    }
    let recorded = core::Recorded {
        store: keep.first().cloned().unwrap_or_default(),
        generation: live.len() as u64,
    };
    let found = journal.first().cloned().unwrap_or_default();
    let behind = core::verdict(Some(&recorded), &found, journal.len() as u64);
    assert_eq!(
        behind == core::Verdict::StoreBehind,
        recorded.store == found && (journal.len() as u64) < recorded.generation
    );
}

/// The links of an image that a plugin's path goes through
/// (`ImageTree::first_link` of the view the engine reads images with, and
/// where those links lead, `nri_real_place` of the engine): the input
/// chooses the entries of a small image of up to three layers (directories,
/// files, links to targets of text, hard links to links, whiteouts, in names
/// of a small set) and a path.  What is told is checked against a model of
/// the tree that the layers make, written apart: a link on the path is
/// never missed, the link told is the first one on the way, and every name
/// before it is a directory.
pub fn nri_links(data: &[u8]) {
    use std::collections::BTreeMap;
    use velarx_fuse::view::{ImageTree, ImageView, MAX_LINK_DEPTH};
    use velarx_storage::{TocEntry, TocEntryType};
    const NAMES: [&str; 8] = ["a", "b", "proc", "sys", "..", ".", "", "x"];
    let Some((&count, rest)) = data.split_first() else {
        return;
    };
    let name = |b: u8| NAMES[usize::from(b) % NAMES.len()];
    let (made_by, path_bytes) = rest.split_at(rest.len().min(usize::from(count) * 3));
    let mut layers: Vec<Vec<TocEntry>> = vec![Vec::new()];
    // (the tree the layers make: a path and what it is)
    let mut model: BTreeMap<String, TocEntryType> = BTreeMap::new();
    let drop_under = |model: &mut BTreeMap<String, TocEntryType>, p: &str| {
        model.retain(|k, _| k != p && !k.starts_with(&format!("{p}/")));
    };
    let mut made = std::collections::BTreeSet::new();
    for c in made_by.chunks_exact(3) {
        let (first, second) = (name(c[0]), name(c[1]));
        if [first, second]
            .iter()
            .any(|n| matches!(*n, "." | ".." | ""))
        {
            continue;
        }
        let kind = c[2] % 6;
        // (a new layer, now and then)
        if c[2] / 6 % 4 == 0 && layers.len() < 3 {
            layers.push(Vec::new());
            made.clear();
        }
        let layer = layers.last_mut().unwrap();
        if made.insert(first.to_string()) {
            layer.push(TocEntry::new(first.to_string(), TocEntryType::Dir));
            if model.get(first) != Some(&TocEntryType::Dir) {
                drop_under(&mut model, first);
                model.insert(first.to_string(), TocEntryType::Dir);
            }
        }
        let path = format!("{first}/{second}");
        if !made.insert(path.clone()) {
            continue;
        }
        match kind {
            0 | 1 => {
                let t = if kind == 0 {
                    TocEntryType::Dir
                } else {
                    TocEntryType::Reg
                };
                layer.push(TocEntry::new(path.clone(), t));
                if t != TocEntryType::Dir || model.get(&path) != Some(&TocEntryType::Dir) {
                    drop_under(&mut model, &path);
                    model.insert(path, t);
                }
            }
            2 => {
                let mut e = TocEntry::new(path.clone(), TocEntryType::Symlink);
                e.link_name = Some(format!("/{}", name(c[2] / 6)));
                layer.push(e);
                drop_under(&mut model, &path);
                model.insert(path, TocEntryType::Symlink);
            }
            3 => {
                // (a hard link to what the lower layers or this one have
                // at a path of the same kind of names)
                let target = format!("{}/{}", name(c[2] / 6), second);
                let mut e = TocEntry::new(path.clone(), TocEntryType::Hardlink);
                e.link_name = Some(target.clone());
                if model.get(&target).is_some_and(|t| *t != TocEntryType::Dir)
                    && layer.iter().any(|l| l.name == target)
                {
                    layer.push(e);
                    drop_under(&mut model, &path);
                    let t = model[&target];
                    model.insert(path, t);
                }
            }
            _ => {
                layer.push(TocEntry::new(
                    format!("{first}/.wh.{second}"),
                    TocEntryType::Reg,
                ));
                drop_under(&mut model, &path);
            }
        }
    }
    let layers: Vec<&[TocEntry]> = layers.iter().map(Vec::as_slice).collect();
    let Ok(tree) = ImageView::from_entries(&layers) else {
        return;
    };
    let names: Vec<&str> = path_bytes.iter().take(80).map(|b| name(*b)).collect();
    let path = format!("/{}", names.join("/"));
    let judged = names.iter().any(|n| matches!(*n, "." | ".."))
        || names.iter().filter(|n| !n.is_empty()).count() > MAX_LINK_DEPTH;
    let clean: Vec<&str> = names.iter().copied().filter(|n| !n.is_empty()).collect();
    // (what the model says: the first link on the way)
    let expected = (!judged).then(|| {
        let mut at = String::new();
        for n in &clean {
            if !at.is_empty() {
                at.push('/');
            }
            at.push_str(n);
            match model.get(&at) {
                Some(TocEntryType::Dir) => {}
                Some(TocEntryType::Symlink) => return Some(format!("/{at}")),
                _ => return None,
            }
        }
        None
    });
    match tree.first_link(&path) {
        Err(_) => assert!(judged, "{path}: refused for nothing"),
        Ok(found) => assert_eq!(Some(found), expected, "{path}"),
    }
}
