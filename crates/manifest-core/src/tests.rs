// SPDX-License-Identifier: Apache-2.0
//! The tests of the decisions: each against the same rule written with the
//! methods of `str` and the standard library, on the media types of the
//! tables, on the same with their case changed, cut or extended by a byte,
//! and on the edges of the numbers.

use super::*;

const TYPES: [&str; 17] = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.oci.image.config.v1+json",
    "application/vnd.oci.image.layer.v1.tar",
    "application/vnd.oci.image.layer.v1.tar+gzip",
    "application/vnd.oci.image.layer.v1.tar+zstd",
    "application/vnd.oci.image.layer.nondistributable.v1.tar",
    "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
    "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd",
    "application/vnd.docker.distribution.manifest.v2+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v1+json",
    "application/vnd.docker.container.image.v1+json",
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
    "application/vnd.docker.image.rootfs.diff.tar",
    "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
    "application/vnd.docker.plugin.v1+json",
];

/// The media types of the table, and each of them changed.
fn variants() -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = vec![
        vec![],
        b"text/plain".to_vec(),
        b"application/json".to_vec(),
        b"application/vnd.docker.".to_vec(),
        b"application/vnd.docker".to_vec(),
        "application/vnd.docker.\u{e9}".as_bytes().to_vec(),
    ];
    for t in TYPES {
        let b = t.as_bytes();
        all.push(b.to_vec());
        all.push(b.to_ascii_uppercase());
        all.push(b[..b.len() - 1].to_vec());
        all.push(b[1..].to_vec());
        for tail in [&b" "[..], b"x", b";", b"\0"] {
            all.push([b, tail].concat());
        }
        for at in 0..b.len() {
            let mut c = b.to_vec();
            c[at] ^= 0x20;
            all.push(c);
            let mut c = b.to_vec();
            c[at] = b'#';
            all.push(c);
        }
    }
    all
}

/// The table of the Docker media types, in the words of the rule.
fn docker_expected(media_type: &[u8]) -> Docker {
    let lower = media_type.to_ascii_lowercase();
    match &lower[..] {
        b"application/vnd.docker.distribution.manifest.v2+json" => Docker::Manifest,
        b"application/vnd.docker.distribution.manifest.list.v2+json" => Docker::Index,
        b"application/vnd.docker.container.image.v1+json" => Docker::Config,
        b"application/vnd.docker.image.rootfs.diff.tar.gzip" => Docker::LayerGzip,
        b"application/vnd.docker.image.rootfs.diff.tar" => Docker::LayerPlain,
        l if l.starts_with(b"application/vnd.docker.") => Docker::Unread,
        _ => Docker::NotDocker,
    }
}

#[test]
fn the_docker_table_is_exact() {
    for t in variants() {
        assert_eq!(
            docker_class(&t),
            docker_expected(&t),
            "{:?}",
            String::from_utf8_lossy(&t)
        );
    }
    assert_eq!(
        docker_class(b"APPLICATION/VND.DOCKER.IMAGE.ROOTFS.DIFF.TAR"),
        Docker::LayerPlain
    );
    assert_eq!(
        docker_class(b"application/vnd.docker.distribution.manifest.v1+prettyjws"),
        Docker::Unread
    );
}

#[test]
fn a_layer_is_compressed_as_its_exact_media_type_says() {
    let expected = |t: &[u8]| match t {
        b"application/vnd.oci.image.layer.v1.tar"
        | b"application/vnd.oci.image.layer.nondistributable.v1.tar"
        | b"application/vnd.docker.image.rootfs.diff.tar" => Some(Layer::Plain),
        b"application/vnd.oci.image.layer.v1.tar+gzip"
        | b"application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"
        | b"application/vnd.docker.image.rootfs.diff.tar.gzip" => Some(Layer::Gzip),
        b"application/vnd.oci.image.layer.v1.tar+zstd"
        | b"application/vnd.oci.image.layer.nondistributable.v1.tar+zstd" => Some(Layer::Zstd),
        _ => None,
    };
    for t in variants() {
        assert_eq!(
            layer_kind(&t),
            expected(&t),
            "{:?}",
            String::from_utf8_lossy(&t)
        );
    }
}

#[test]
fn a_document_is_an_index_a_manifest_or_both() {
    let types: [Option<&[u8]>; 5] = [
        None,
        Some(b"application/vnd.oci.image.index.v1+json"),
        Some(b"application/vnd.docker.distribution.manifest.list.v2+json"),
        Some(b"application/vnd.oci.image.manifest.v1+json"),
        Some(b""),
    ];
    for t in types {
        let typed_index = t.is_some_and(|t| {
            t == b"application/vnd.oci.image.index.v1+json"
                || t == b"application/vnd.docker.distribution.manifest.list.v2+json"
        });
        for bits in 0..8u8 {
            let (m, c, l) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
            let want = if !m {
                if typed_index {
                    Document::Both
                } else {
                    Document::ImageManifest
                }
            } else if c || l || (t.is_some() && !typed_index) {
                Document::Both
            } else {
                Document::Index
            };
            assert_eq!(document_kind(t, m, c, l), want, "{t:?} {bits}");
        }
    }
}

#[test]
fn sizes_are_judged_at_their_edges() {
    assert!(fits(0, MAX_MANIFEST) && fits(MAX_MANIFEST, MAX_MANIFEST));
    assert!(!fits(MAX_MANIFEST + 1, MAX_MANIFEST) && !fits(u64::MAX, MAX_MANIFEST));
    assert!(fits(u64::MAX, u64::MAX) && fits(0, 0) && !fits(1, 0));
    for size in [i64::MIN, -1] {
        assert_eq!(descriptor_size(size, MAX_CONFIG), Size::Negative);
        assert_eq!(descriptor_size(size, u64::MAX), Size::Negative);
    }
    for size in [0, 1, MAX_CONFIG as i64] {
        assert_eq!(descriptor_size(size, MAX_CONFIG), Size::Fits);
    }
    assert_eq!(
        descriptor_size(MAX_CONFIG as i64 + 1, MAX_CONFIG),
        Size::TooLarge
    );
    assert_eq!(descriptor_size(i64::MAX, MAX_CONFIG), Size::TooLarge);
    assert_eq!(descriptor_size(i64::MAX, u64::MAX), Size::Fits);
    assert_eq!(descriptor_size(0, 0), Size::Fits);
    assert_eq!(descriptor_size(1, 0), Size::TooLarge);
}

#[test]
fn indexes_go_two_levels_deep() {
    assert!(level_ok(0) && level_ok(1));
    assert!(!level_ok(2) && !level_ok(u64::MAX));
}

#[test]
fn a_blob_is_as_long_as_its_descriptor_says() {
    assert!(
        length_matches(0, 0) && length_matches(7, 7) && length_matches(i64::MAX, i64::MAX as u64)
    );
    assert!(!length_matches(7, 8) && !length_matches(8, 7) && !length_matches(0, 1));
    assert!(
        !length_matches(-1, 0) && !length_matches(-1, u64::MAX) && !length_matches(i64::MIN, 0)
    );
}
