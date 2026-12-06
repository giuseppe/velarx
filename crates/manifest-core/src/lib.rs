// SPDX-License-Identifier: Apache-2.0
//! What an image manifest, an index and their descriptors are checked by,
//! once, on bytes and numbers.  They come from a registry (or a peer, or a
//! file): the JSON is read by serde in the shell, and the decisions that
//! do not need a JSON value are here.
//!
//! The rules, for every input:
//!
//! 1. Every function returns, whatever the bytes and the numbers.
//! 2. A manifest, an index or a configuration is read when its size is at
//!    most [`MAX_MANIFEST`] ([`MAX_CONFIG`]): [`fits`] is `size <= cap`,
//!    and nothing else.
//! 3. The size a descriptor announces ([`descriptor_size`]) is refused when
//!    it is negative, whatever the cap, and else when it is above the cap
//!    (a size of 0 is no fault); the two faults are told apart.
//! 4. The media type of a Docker document ([`docker_class`], given the
//!    media type without its parameters) is read without regard to the case
//!    of ASCII letters.  It is [`Docker::Manifest`], [`Docker::Index`],
//!    [`Docker::Config`], [`Docker::LayerGzip`] or [`Docker::LayerPlain`]
//!    exactly when it is one of the five Docker media types Velarx reads
//!    (the schema 2 manifest and list, the configuration, the gzip and the
//!    uncompressed layer), [`Docker::Unread`] when it begins with
//!    `application/vnd.docker.` and is none of them (schema 1, a foreign
//!    layer, a plug-in), and [`Docker::NotDocker`] otherwise.
//! 5. The compression of a layer ([`layer_kind`]) is read from its media
//!    type exactly, case included: the OCI and the OCI non-distributable
//!    types, and the Docker types Velarx reads.  A type that is none of them
//!    has none, and is not taken for an uncompressed layer.
//! 6. A document ([`document_kind`]) is an index when it lists manifests
//!    and has neither a configuration nor layers and its media type, if
//!    it has one, is an index type (OCI or Docker list); an image manifest
//!    when it lists no manifests and its media type is not an index type;
//!    and else [`Document::Both`], which is refused, since other tools would
//!    read it as the other one.
//! 7. Indexes under indexes go [`MAX_INDEX_LEVELS`] deep ([`level_ok`]):
//!    the one the image names, and the ones it lists.
//! 8. The bytes of a blob are as many as its descriptor says
//!    ([`length_matches`]): the size is not negative and is the length.
//!
//! The code is plain loops over indexes, so that Aeneas can translate it
//! (tools/verify): `while i < n && ok` over a flag, no `loop`, no return or
//! `?`, no closure, no iterator, no method of `str` or `String`.

/// The largest manifest or index read (container-libs has the same limit).
pub const MAX_MANIFEST: u64 = 4 * 1024 * 1024;

/// The largest image configuration read.
pub const MAX_CONFIG: u64 = 4 * 1024 * 1024;

/// How many indexes an image goes through: the one it names and one it
/// lists.
pub const MAX_INDEX_LEVELS: u64 = 2;

const OCI_INDEX: &[u8] = b"application/vnd.oci.image.index.v1+json";
const DOCKER_LIST: &[u8] = b"application/vnd.docker.distribution.manifest.list.v2+json";
const DOCKER_MANIFEST: &[u8] = b"application/vnd.docker.distribution.manifest.v2+json";
const DOCKER_CONFIG: &[u8] = b"application/vnd.docker.container.image.v1+json";
const DOCKER_GZIP: &[u8] = b"application/vnd.docker.image.rootfs.diff.tar.gzip";
const DOCKER_PLAIN: &[u8] = b"application/vnd.docker.image.rootfs.diff.tar";
const DOCKER_PREFIX: &[u8] = b"application/vnd.docker.";
const OCI_PLAIN: &[u8] = b"application/vnd.oci.image.layer.v1.tar";
const OCI_GZIP: &[u8] = b"application/vnd.oci.image.layer.v1.tar+gzip";
const OCI_ZSTD: &[u8] = b"application/vnd.oci.image.layer.v1.tar+zstd";
const OCI_PLAIN_ND: &[u8] = b"application/vnd.oci.image.layer.nondistributable.v1.tar";
const OCI_GZIP_ND: &[u8] = b"application/vnd.oci.image.layer.nondistributable.v1.tar+gzip";
const OCI_ZSTD_ND: &[u8] = b"application/vnd.oci.image.layer.nondistributable.v1.tar+zstd";

/// Whether `a` and `b` are the same bytes.
fn same(a: &[u8], b: &[u8]) -> bool {
    let mut ok = a.len() == b.len();
    let mut i = 0;
    while i < a.len() && ok {
        ok = a[i] == b[i];
        i += 1;
    }
    ok
}

/// The byte with its ASCII capital letter made small.
fn lower(b: u8) -> u8 {
    match b {
        b'A'..=b'Z' => b + 32,
        _ => b,
    }
}

/// Whether the first `lit.len()` bytes of `text` are `lit` (written with
/// no capital letter) when `text` is read without regard to case.
fn starts_with_lower(text: &[u8], lit: &[u8]) -> bool {
    let mut ok = text.len() >= lit.len();
    let mut i = 0;
    while i < lit.len() && ok {
        ok = lower(text[i]) == lit[i];
        i += 1;
    }
    ok
}

/// Whether `text`, read without regard to case, is `lit` (written with no
/// capital letter).
fn same_lower(text: &[u8], lit: &[u8]) -> bool {
    text.len() == lit.len() && starts_with_lower(text, lit)
}

/// What a media type of a Docker document is, for Velarx.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Docker {
    /// Not a Docker media type.
    NotDocker,
    /// The schema 2 manifest.
    Manifest,
    /// The schema 2 manifest list.
    Index,
    /// The image configuration.
    Config,
    /// A layer, gzip compressed.
    LayerGzip,
    /// A layer, uncompressed.
    LayerPlain,
    /// A Docker media type Velarx does not read.
    Unread,
}

/// What `media_type`, without its parameters, is among the Docker media
/// types: see rule 4.
pub fn docker_class(media_type: &[u8]) -> Docker {
    if same_lower(media_type, DOCKER_MANIFEST) {
        Docker::Manifest
    } else if same_lower(media_type, DOCKER_LIST) {
        Docker::Index
    } else if same_lower(media_type, DOCKER_CONFIG) {
        Docker::Config
    } else if same_lower(media_type, DOCKER_GZIP) {
        Docker::LayerGzip
    } else if same_lower(media_type, DOCKER_PLAIN) {
        Docker::LayerPlain
    } else if starts_with_lower(media_type, DOCKER_PREFIX) {
        Docker::Unread
    } else {
        Docker::NotDocker
    }
}

/// How the blob of a layer is compressed.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Layer {
    /// A tar.
    Plain,
    /// A tar, gzip compressed.
    Gzip,
    /// A tar, zstd compressed (or zstd:chunked).
    Zstd,
}

/// How a layer of this media type is compressed; none for a type that is
/// not known (rule 5).
pub fn layer_kind(media_type: &[u8]) -> Option<Layer> {
    if same(media_type, OCI_PLAIN)
        || same(media_type, OCI_PLAIN_ND)
        || same(media_type, DOCKER_PLAIN)
    {
        Some(Layer::Plain)
    } else if same(media_type, OCI_GZIP)
        || same(media_type, OCI_GZIP_ND)
        || same(media_type, DOCKER_GZIP)
    {
        Some(Layer::Gzip)
    } else if same(media_type, OCI_ZSTD) || same(media_type, OCI_ZSTD_ND) {
        Some(Layer::Zstd)
    } else {
        None
    }
}

/// What a JSON document that is a manifest or an index is.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Document {
    /// An image manifest (or something the manifest parser will judge).
    ImageManifest,
    /// An index: it lists manifests.
    Index,
    /// Both by its fields or its media type: refused.
    Both,
}

/// Whether `media_type` is an index type, OCI's or Docker's.
fn is_index_type(media_type: &[u8]) -> bool {
    same(media_type, OCI_INDEX) || same(media_type, DOCKER_LIST)
}

/// What a document is, given its `mediaType` if it has one (and it is a
/// string), whether it has a `manifests`, a `config` and `layers` field:
/// see rule 6.
pub fn document_kind(
    media_type: Option<&[u8]>,
    has_manifests: bool,
    has_config: bool,
    has_layers: bool,
) -> Document {
    let typed_index = match media_type {
        Some(t) => is_index_type(t),
        None => false,
    };
    let typed_other = match media_type {
        Some(t) => !is_index_type(t),
        None => false,
    };
    if !has_manifests {
        if typed_index {
            Document::Both
        } else {
            Document::ImageManifest
        }
    } else if has_config || has_layers || typed_other {
        Document::Both
    } else {
        Document::Index
    }
}

/// Whether a manifest, an index or a configuration of `size` bytes may be
/// read, the most being `cap`.
pub fn fits(size: u64, cap: u64) -> bool {
    size <= cap
}

/// What is wrong with the size of a descriptor.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub enum Size {
    /// Nothing: it is from 0 to the cap.
    Fits,
    /// It is negative.
    Negative,
    /// It is above the cap.
    TooLarge,
}

/// Whether the size `size` a descriptor announces is acceptable, the most
/// being `cap` (rule 3).
pub fn descriptor_size(size: i64, cap: u64) -> Size {
    if size < 0 {
        Size::Negative
    } else if size as u64 > cap {
        Size::TooLarge
    } else {
        Size::Fits
    }
}

/// Whether an index at `level` (0 for the one the image names) may be
/// read.
pub fn level_ok(level: u64) -> bool {
    level < MAX_INDEX_LEVELS
}

/// Whether a blob of `got` bytes is as its descriptor says, `announced`.
pub fn length_matches(announced: i64, got: u64) -> bool {
    announced >= 0 && announced as u64 == got
}

#[cfg(test)]
mod tests;
