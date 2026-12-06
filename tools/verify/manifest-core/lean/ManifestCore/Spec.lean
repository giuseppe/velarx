-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: what is proved of crates/manifest-core, the decisions Velarx takes on the
-- manifests, indexes and descriptors a registry sends, in words and in statements, with no proof.
-- This file is what a reviewer reads; Lean checks the rest (the proofs are in the other files of
-- ManifestCore/, and Theorems.lean ties each claim below to its proof).
--
-- Why it is needed: a manifest, an index and the descriptors in them are the answer of a registry
-- (or of a peer, or a file), so they are untrusted, and they say what is fetched, how large it is,
-- and how a layer is unpacked.  The JSON is read by serde, in the shell; what is decided from the
-- fields once they are read is here, once, on bytes and numbers, and each claim below is for EVERY
-- input: the media type of any bytes, any size of any width.  The tests of the crate look at the
-- tables and at the edges of the numbers; a claim is worth what its statement says, so each has a
-- comment of what it claims and what it does NOT.
--
-- Words.  A MEDIA TYPE is a text in bytes (`application/vnd.oci.image.index.v1+json`).  A
-- DESCRIPTOR is the entry of a manifest or an index that names a blob: its media type, digest and
-- SIZE.  An INDEX lists manifests, an IMAGE MANIFEST lists a configuration and layers.  The names
-- below spell the bytes of a text in numbers (`Text "abc"` is [97, 98, 99]) so that a table of
-- media types reads as the table it is.
--
-- Read before this file: the header of crates/manifest-core/src/lib.rs.
--
-- Index.  What each claim is about (each says that the function RETURNS, with no panic and no
-- overflow, for every input, and what its answer is):
--
--   Claimed:
--   The numbers
--     TheLimitsAreFixed             the caps of a manifest and a configuration are 4 MiB, indexes
--                                   go two deep
--     SizesAreJudgedByTheirCap      `fits` answers yes exactly when the size is at most the cap
--     DescriptorSizesAreExact       a size is `Fits` exactly when it is from 0 to the cap,
--                                   `Negative` exactly when below 0, `TooLarge` exactly when above
--                                   the cap
--     IndexesGoTwoLevelsDeep        `level_ok` answers yes exactly for the levels 0 and 1
--     ABlobIsAsLongAsItsDescriptor  `length_matches` answers yes exactly when the size announced is
--                                   not negative and is the length
--   The tables of media types
--     TheDockerTableIsExact         `docker_class`: the five Docker media types Velarx reads, in
--                                   any case, then every other Docker one is `Unread`, the rest are
--                                   `NotDocker`
--     TheLayerTableIsExact          `layer_kind`: the eight media types of layers Velarx reads, by
--                                   exact bytes, are plain, gzip or zstd, nothing else has a kind
--   The kind of a document
--     TheKindOfADocumentIsExact     `document_kind`: an index, an image manifest or both (refused),
--                                   each exactly when the rule says
--
--   Trusted (not checked here): Charon and Aeneas (the versions in ../../pins) and the models
--   Aeneas has of the library; Lean itself.  The crate calls the standard library for the length
--   of a slice only.
--
--   Not claimed:
--   - the reading of the JSON, and that the fields given to these functions are those of the
--     document: the shell takes them from serde;
--   - the removal of the parameters of a media type (`; charset=x`) and of its white space, which
--     `essence` of crates/base does with the standard library: `docker_class` is given what is left;
--   - that the callers ask for every document, descriptor and blob they read (this is a reading of
--     each call, not a claim);
--   - that a digest or a size is right: only that the size is within the cap and as long as the
--     descriptor says; the digest is checked where the bytes are hashed;
--   - which Docker types Velarx reads is a choice of the table, not a claim that it is the right
--     one; the table of the OCI layer types of `layer_kind` has no case folding, as the shell had
--     none.
--
-- Notation (the logic symbols and `f x ⦃ r => P r ⦄` are in tools/verify/README.md), here the rest:
--   - `m.val` is the list of bytes inside a slice `m`; `l.map f` applies `f` to each element;
--     `a <+: b` reads "a is the beginning of b"; `x ∈ l` is "x is in the list l".
--   - `Docker.Manifest`, `Layer.Gzip`, `Size.TooLarge`, ... are the names Rust gives the cases of
--     the enums of the crate.
import Extracted.Funs

open Aeneas Aeneas.Std Result velarx_manifest_core

namespace ManifestCore

/-- The bytes of a slice as numbers. -/
def Bytes (bytes : List Std.U8) : List Nat := bytes.map (fun b => b.val)

/-- The bytes of a text written in letters, as numbers (they are ASCII). -/
def Text (word : String) : List Nat := word.toList.map Char.toNat

/-- The bytes with every ASCII capital letter (65 to 90, `A` to `Z`) made small (32 more). -/
def Lower (bytes : List Nat) : List Nat :=
  bytes.map (fun b => if 65 ≤ b ∧ b ≤ 90 then b + 32 else b)

/-- The table of the Docker media types, read without regard to case: the first five are the
media types Velarx reads (the schema 2 manifest and list, the configuration, the gzip and the
uncompressed layer); any other that begins with `application/vnd.docker.` is one it does not
read (schema 1, a foreign layer, a plug-in); the rest are not Docker's. -/
def DockerOf (media_type : List Std.U8) : Docker :=
  let text := Lower (Bytes media_type)
  if text = Text "application/vnd.docker.distribution.manifest.v2+json" then Docker.Manifest
  else if text = Text "application/vnd.docker.distribution.manifest.list.v2+json" then Docker.Index
  else if text = Text "application/vnd.docker.container.image.v1+json" then Docker.Config
  else if text = Text "application/vnd.docker.image.rootfs.diff.tar.gzip" then Docker.LayerGzip
  else if text = Text "application/vnd.docker.image.rootfs.diff.tar" then Docker.LayerPlain
  else if Text "application/vnd.docker." <+: text then Docker.Unread
  else Docker.NotDocker

/-- The table of the layer media types, by exact bytes (the OCI ones, the OCI non-distributable
ones, and the two Docker ones Velarx reads): how the blob of a layer is compressed. -/
def LayerOf (media_type : List Std.U8) : Option Layer :=
  let text := Bytes media_type
  if text ∈ [Text "application/vnd.oci.image.layer.v1.tar",
             Text "application/vnd.oci.image.layer.nondistributable.v1.tar",
             Text "application/vnd.docker.image.rootfs.diff.tar"] then some Layer.Plain
  else if text ∈ [Text "application/vnd.oci.image.layer.v1.tar+gzip",
                  Text "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
                  Text "application/vnd.docker.image.rootfs.diff.tar.gzip"] then some Layer.Gzip
  else if text ∈ [Text "application/vnd.oci.image.layer.v1.tar+zstd",
                  Text "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd"]
    then some Layer.Zstd
  else none

/-- The document has a `mediaType` that is an index type: the OCI index or the Docker manifest
list. -/
def TypedAsAnIndex (media_type : Option (Slice Std.U8)) : Prop :=
  ∃ t, media_type = some t ∧
    (Bytes t.val = Text "application/vnd.oci.image.index.v1+json" ∨
     Bytes t.val = Text "application/vnd.docker.distribution.manifest.list.v2+json")

/-- The document has a `mediaType` that is not an index type (any other text). -/
def TypedAsAnotherType (media_type : Option (Slice Std.U8)) : Prop :=
  ∃ t, media_type = some t ∧ ¬ TypedAsAnIndex (some t)

/-- **The limits.**  A manifest or an index is read when it is at most 4 194 304 bytes (4 MiB), an
image configuration likewise, and indexes go two deep. -/
def TheLimitsAreFixed : Prop :=
  (MAX_MANIFEST ⦃ r => r.val = 4194304 ⦄) ∧ (MAX_CONFIG ⦃ r => r.val = 4194304 ⦄) ∧
    MAX_INDEX_LEVELS.val = 2

/-- **A size is judged by its cap.**  `fits size cap` returns, and answers yes exactly when `size`
is at most `cap` (so a size equal to the cap fits and the largest `u64` fits no cap but its own).

NOT said: that the size is that of the bytes (the shell passes the length it has). -/
def SizesAreJudgedByTheirCap : Prop :=
  ∀ (size cap : Std.U64), fits size cap ⦃ r => (r = true ↔ size.val ≤ cap.val) ⦄

/-- **The size of a descriptor.**  `descriptor_size size cap` returns and says `Fits` exactly when
the size is from 0 to the cap (0 is no fault), `Negative` exactly when it is below 0 (whatever the
cap), and `TooLarge` exactly when it is not negative and above the cap.  The answers are told
apart: the three cases cover every size and no size is in two.

NOT said: which cap the callers use. -/
def DescriptorSizesAreExact : Prop :=
  ∀ (size : Std.I64) (cap : Std.U64),
    descriptor_size size cap ⦃ r =>
      (r = Size.Fits ↔ 0 ≤ size.val ∧ size.val ≤ (cap.val : Int)) ∧
      (r = Size.Negative ↔ size.val < 0) ∧
      (r = Size.TooLarge ↔ 0 ≤ size.val ∧ (cap.val : Int) < size.val) ⦄

/-- **Indexes go two deep.**  `level_ok level` returns and answers yes exactly for the levels 0
(the index the image names) and 1 (one it lists); an index at level 2 or more is not read. -/
def IndexesGoTwoLevelsDeep : Prop :=
  ∀ (level : Std.U64), level_ok level ⦃ r => (r = true ↔ level.val < 2) ⦄

/-- **A blob is as long as its descriptor says.**  `length_matches announced got` returns and
answers yes exactly when the announced size is not negative and is `got`: a negative size matches
no length, not even 0. -/
def ABlobIsAsLongAsItsDescriptor : Prop :=
  ∀ (announced : Std.I64) (got : Std.U64),
    length_matches announced got ⦃ r =>
      (r = true ↔ 0 ≤ announced.val ∧ announced.val = (got.val : Int)) ⦄

/-- **The table of the Docker media types.**  `docker_class media_type` returns, for any bytes, the
class `DockerOf` says: a Docker media type is read without regard to the case of ASCII letters,
and is `Unread` when it is Docker's and is none of the five Velarx reads.  Nothing else is
`Unread` and nothing that is not Docker's is a Docker class.

NOT said: the removal of parameters (`; charset=x`), which the shell does. -/
def TheDockerTableIsExact : Prop :=
  ∀ (media_type : Slice Std.U8), docker_class media_type ⦃ r => r = DockerOf media_type.val ⦄

/-- **The table of the layer media types.**  `layer_kind media_type` returns, for any bytes, the
kind `LayerOf` says: the eight media types of the table, by exact bytes (no case folding, no
parameters), and no kind for any other bytes: an unknown type is not taken for a plain layer. -/
def TheLayerTableIsExact : Prop :=
  ∀ (media_type : Slice Std.U8), layer_kind media_type ⦃ r => r = LayerOf media_type.val ⦄

/-- **What a document is.**  `document_kind media_type has_manifests has_config has_layers`
returns, for every media type (or none) and every combination of the fields:
- `Index` exactly when it has `manifests`, has neither `config` nor `layers`, and its media type,
  if it has one, is an index type;
- `ImageManifest` exactly when it has no `manifests` and its media type is not an index type;
- `Both` exactly otherwise: a document that is an index by its fields and a manifest by its
  media type or the other way, or that lists manifests and also a configuration or layers.  It is
  refused, since other tools would read it as the one Velarx did not.

NOT said: that `manifests` is a list (the shell checks it once the document is an index). -/
def TheKindOfADocumentIsExact : Prop :=
  ∀ (media_type : Option (Slice Std.U8)) (has_manifests has_config has_layers : Bool),
    document_kind media_type has_manifests has_config has_layers ⦃ r =>
      (r = Document.Index ↔
        has_manifests = true ∧ has_config = false ∧ has_layers = false ∧
        ¬ TypedAsAnotherType media_type) ∧
      (r = Document.ImageManifest ↔
        has_manifests = false ∧ ¬ TypedAsAnIndex media_type) ∧
      (r = Document.Both ↔
        (has_manifests = true ∧
          (has_config = true ∨ has_layers = true ∨ TypedAsAnotherType media_type)) ∨
        (has_manifests = false ∧ TypedAsAnIndex media_type)) ⦄

end ManifestCore
