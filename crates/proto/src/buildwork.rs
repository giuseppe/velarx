// SPDX-License-Identifier: Apache-2.0
//! What a build (`velarx-build`, a client of the engine) asks of the engine
//! besides what every client asks: the holds of its images, its cache and
//! its commits.  The answers of those methods of `org.velarx.Engine`.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// What `GetNamespaces` answers: each namespace by its name in
/// `/proc/PID/ns` (`user`, `mnt`), as the index of its descriptor in the
/// reply.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "proxy", derive(zlink::introspect::Type))]
pub struct Namespaces {
    pub namespaces: BTreeMap<String, u32>,
}

/// What `ImageHold` answers: the name of the hold the images of a build
/// are pinned in, and the descriptor of the reply that is its directory,
/// locked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "proxy", derive(zlink::introspect::Type))]
pub struct BuildHeld {
    pub name: String,
    pub hold: u32,
}

/// The cause of the refusal of a call that names a hold that is not live
/// (it ended: the build closed it, or was killed): `InvalidState`.
pub const HOLD_ENDED: &str = "hold-ended";

/// What `ImagePin` and `BuildCacheGet` answer: the image, none when there
/// is none (it was removed, the cache has no such step).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "proxy", derive(zlink::introspect::Type))]
pub struct MaybeImage {
    pub id: Option<String>,
}

/// What `ContainerChanges` answers: the directory of the changes (a
/// descriptor of the reply, none: no writable layer) and the id mappings of
/// the user namespace of the container (none: the ids are the host's).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "proxy", derive(zlink::introspect::Type))]
pub struct ChangesOpened {
    pub dir: Option<u32>,
    pub uid_mappings: Vec<crate::pod::IdMapping>,
    pub gid_mappings: Vec<crate::pod::IdMapping>,
}

/// What `CheckDigestAlgorithm` answers: the algorithm of the digests of a
/// new image (`sha256`, `sha512`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "proxy", derive(zlink::introspect::Type))]
pub struct DigestAlgorithm {
    pub algorithm: String,
}

/// What `ImageQualify` answers: the one fully qualified name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "proxy", derive(zlink::introspect::Type))]
pub struct Qualified {
    pub name: String,
}

/// An image as a build reads it: what `ImageDocuments` answers, in its
/// document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageDocuments {
    /// The id of the image in the store
    pub id: String,
    /// Its id as the clients are told it (the digest of its configuration)
    pub client_id: String,
    pub manifest_digest: String,
    pub config_digest: String,
    /// The manifest and the configuration, as they are stored
    pub manifest: String,
    pub config: String,
    pub created_at: String,
}

/// What `UrlFetch` answers: the bytes written and the `Last-Modified` of
/// the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "proxy", derive(zlink::introspect::Type))]
pub struct UrlFetched {
    pub size: u64,
    pub last_modified: Option<String>,
}

/// The `cause` of the error of `UrlFetch` for a body larger than its
/// limit.
pub const TOO_LARGE: &str = "too large";

/// The label of the images a build makes that names the builder: the
/// version of velarx (`--identity-label`).
pub const IDENTITY_LABEL: &str = "io.velarx.version";

/// An edit of the `config` object of an image configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ConfigEdit {
    /// Replace a setting (`Cmd`, `User`...).
    Set(String, Value),
    /// Remove a setting (an ENTRYPOINT resets the CMD of the base image).
    Unset(String),
    /// Add the keys of an object (`Labels`, `ExposedPorts`, `Volumes`).
    Merge(String, Map<String, Value>),
    /// Set environment variables, replacing the ones of the same name.
    Env(Vec<(String, String)>),
    /// Remove environment variables by name.
    UnsetEnv(Vec<String>),
    /// Remove keys of an object (`Labels`).
    Remove(String, Vec<String>),
}

impl ConfigEdit {
    pub fn apply(&self, c: &mut Map<String, Value>) {
        match self {
            Self::Set(k, v) => {
                c.insert(k.clone(), v.clone());
            }
            Self::Unset(k) => {
                c.remove(k);
            }
            Self::Merge(k, values) => {
                let entry = c.entry(k.clone()).or_insert_with(|| json!({}));
                if !entry.is_object() {
                    *entry = json!({});
                }
                if let Some(o) = entry.as_object_mut() {
                    for (key, value) in values {
                        o.insert(key.clone(), value.clone());
                    }
                }
            }
            Self::UnsetEnv(names) => {
                if let Some(env) = c.get_mut("Env").and_then(Value::as_array_mut) {
                    env.retain(|e| {
                        !e.as_str().is_some_and(|e| {
                            names.iter().any(|n| {
                                e.strip_prefix(n.as_str())
                                    .is_some_and(|r| r.starts_with('='))
                            })
                        })
                    });
                }
            }
            Self::Remove(k, keys) => {
                if let Some(o) = c.get_mut(k).and_then(Value::as_object_mut) {
                    for key in keys {
                        o.remove(key);
                    }
                }
            }
            Self::Env(vars) => {
                let entry = c.entry("Env").or_insert_with(|| json!([]));
                if !entry.is_array() {
                    *entry = json!([]);
                }
                let Some(env) = entry.as_array_mut() else {
                    return;
                };
                for (key, value) in vars {
                    let prefix = format!("{key}=");
                    let new = json!(format!("{key}={value}"));
                    match env
                        .iter_mut()
                        .find(|e| e.as_str().is_some_and(|e| e.starts_with(&prefix)))
                    {
                        Some(old) => *old = new,
                        None => env.push(new),
                    }
                }
            }
        }
    }
}

/// When the layer of a directory has an entry for its root.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WalkRoot {
    /// Never: the directory is not a root file system (the files of a
    /// `COPY`, the diff of a container)
    #[default]
    Never,
    /// When its mode, owner or attributes are not those of the root of the
    /// image the layer goes on (for a directory of files, the root compared
    /// and written is that of `Walk::root_of`)
    Changed,
    /// Always, with its mode, owner, time and attributes
    Always,
}

/// The time the files of a layer get.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WalkMtime {
    /// Their own
    #[default]
    Keep,
    /// This one, seconds since the epoch (`build --timestamp`)
    Fixed(i64),
    /// Their own, at most this one (`build --rewrite-timestamp`)
    Clamp(i64),
}

/// How the changes of a commit are read.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Walk {
    /// Paths that are not changes (`/etc/hosts`, the mount points of a
    /// `RUN`): whatever is there is left out, and so are the directories
    /// that have nothing else
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub root: WalkRoot,
    #[serde(default)]
    pub mtime: WalkMtime,
    /// The image whose root a layer of files has with `WalkRoot::Changed`
    /// (the image of the stage; none: a plain root)
    #[serde(default)]
    pub root_of: Option<String>,
}

/// A regular file of the directory of a commit that the build knows of: its
/// path in the directory and the fs-verity digest of its content as the store
/// names a file (empty: not known).  One the store has is not written again.
pub type KnownFile = (String, String);

/// From this size on a file is worth knowing to the commit: a smaller one is
/// checked against the store before it is written anyway.
pub const KNOWN_MIN: u64 = 256 << 10;

/// The most bytes of a [`LayerCommit`].
pub const MAX_LAYER_COMMIT: usize = 4 << 20;

/// What goes in an image a build commits besides its files
/// (`ImageCommitDir`, `ContainerCommitWritable`): JSON in a pipe.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LayerCommit {
    /// The image the layer goes on (none: an image of its own)
    #[serde(default)]
    pub parent: Option<String>,
    /// Edits of the configuration (the instructions of a build)
    #[serde(default)]
    pub edits: Vec<ConfigEdit>,
    /// Dockerfile instructions, applied after the edits
    #[serde(default)]
    pub changes: Vec<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
    /// The `created_by` of the history entry
    pub created_by: String,
    /// `sha256` or `sha512` (none: that of the parent, else SHA-256)
    #[serde(default)]
    pub digest: Option<String>,
    /// The names of the image (`localhost/` when they have no registry)
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub walk: Walk,
    /// The hold of the build (`ImageHold`, live) that pins the image
    /// before it is recorded
    pub hold: String,
    /// The platform of the image (`os/arch[/variant]`; none: that of the
    /// parent, else of the host)
    #[serde(default)]
    pub platform: Option<String>,
    /// The layers of the parent are replaced by one of its merged tree with
    /// the changes applied, and the history is that layer's
    #[serde(default)]
    pub squash_all: bool,
    /// The time of the image (RFC 3339; none: the time of the commit)
    #[serde(default)]
    pub created: Option<String>,
    /// No history: the entries of the parent are dropped too
    #[serde(default)]
    pub omit_history: bool,
    /// The annotations of the manifest
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    /// Fields of the configuration set at its top (`os.version`); null
    /// removes one
    #[serde(default)]
    pub config_root: Vec<(String, Value)>,
    /// Large files of the directory: their digests are trusted, as the
    /// directory itself is.
    #[serde(default)]
    pub known: Vec<KnownFile>,
}
