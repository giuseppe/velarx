-- SPDX-License-Identifier: Apache-2.0
-- What this file shows: that each media type written in the Rust of the crate (a constant of bytes,
-- such as `DOCKER_GZIP`) is the text the tables of Spec.lean name.
-- Why it is needed: the Rust writes the bytes of a text; Spec.lean writes the text in letters, so a
-- reviewer reads the table; these thirteen lemmas are the one place that says they are the same.
-- Read before this file: Spec.lean.
-- Notation: `rfl` closes a goal that is true by computing both sides.
import ManifestCore.Lower

open Aeneas Aeneas.Std Result velarx_manifest_core

namespace ManifestCore

/-- The bytes of `OCI_INDEX` are the letters of `application/vnd.oci.image.index.v1+json`. -/
theorem oci_index_is_text : Bytes OCI_INDEX.val = Text "application/vnd.oci.image.index.v1+json" := by
  unfold OCI_INDEX
  rfl

/-- The bytes of `DOCKER_LIST` are the letters of `application/vnd.docker.distribution.manifest.list.v2+json`. -/
theorem docker_list_is_text : Bytes DOCKER_LIST.val = Text "application/vnd.docker.distribution.manifest.list.v2+json" := by
  unfold DOCKER_LIST
  rfl

/-- The bytes of `DOCKER_MANIFEST` are the letters of `application/vnd.docker.distribution.manifest.v2+json`. -/
theorem docker_manifest_is_text : Bytes DOCKER_MANIFEST.val = Text "application/vnd.docker.distribution.manifest.v2+json" := by
  unfold DOCKER_MANIFEST
  rfl

/-- The bytes of `DOCKER_CONFIG` are the letters of `application/vnd.docker.container.image.v1+json`. -/
theorem docker_config_is_text : Bytes DOCKER_CONFIG.val = Text "application/vnd.docker.container.image.v1+json" := by
  unfold DOCKER_CONFIG
  rfl

/-- The bytes of `DOCKER_GZIP` are the letters of `application/vnd.docker.image.rootfs.diff.tar.gzip`. -/
theorem docker_gzip_is_text : Bytes DOCKER_GZIP.val = Text "application/vnd.docker.image.rootfs.diff.tar.gzip" := by
  unfold DOCKER_GZIP
  rfl

/-- The bytes of `DOCKER_PLAIN` are the letters of `application/vnd.docker.image.rootfs.diff.tar`. -/
theorem docker_plain_is_text : Bytes DOCKER_PLAIN.val = Text "application/vnd.docker.image.rootfs.diff.tar" := by
  unfold DOCKER_PLAIN
  rfl

/-- The bytes of `DOCKER_PREFIX` are the letters of `application/vnd.docker.`. -/
theorem docker_prefix_is_text : Bytes DOCKER_PREFIX.val = Text "application/vnd.docker." := by
  unfold DOCKER_PREFIX
  rfl

/-- The bytes of `OCI_PLAIN` are the letters of `application/vnd.oci.image.layer.v1.tar`. -/
theorem oci_plain_is_text : Bytes OCI_PLAIN.val = Text "application/vnd.oci.image.layer.v1.tar" := by
  unfold OCI_PLAIN
  rfl

/-- The bytes of `OCI_GZIP` are the letters of `application/vnd.oci.image.layer.v1.tar+gzip`. -/
theorem oci_gzip_is_text : Bytes OCI_GZIP.val = Text "application/vnd.oci.image.layer.v1.tar+gzip" := by
  unfold OCI_GZIP
  rfl

/-- The bytes of `OCI_ZSTD` are the letters of `application/vnd.oci.image.layer.v1.tar+zstd`. -/
theorem oci_zstd_is_text : Bytes OCI_ZSTD.val = Text "application/vnd.oci.image.layer.v1.tar+zstd" := by
  unfold OCI_ZSTD
  rfl

/-- The bytes of `OCI_PLAIN_ND` are the letters of `application/vnd.oci.image.layer.nondistributable.v1.tar`. -/
theorem oci_plain_nd_is_text : Bytes OCI_PLAIN_ND.val = Text "application/vnd.oci.image.layer.nondistributable.v1.tar" := by
  unfold OCI_PLAIN_ND
  rfl

/-- The bytes of `OCI_GZIP_ND` are the letters of `application/vnd.oci.image.layer.nondistributable.v1.tar+gzip`. -/
theorem oci_gzip_nd_is_text : Bytes OCI_GZIP_ND.val = Text "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip" := by
  unfold OCI_GZIP_ND
  rfl

/-- The bytes of `OCI_ZSTD_ND` are the letters of `application/vnd.oci.image.layer.nondistributable.v1.tar+zstd`. -/
theorem oci_zstd_nd_is_text : Bytes OCI_ZSTD_ND.val = Text "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd" := by
  unfold OCI_ZSTD_ND
  rfl

end ManifestCore
