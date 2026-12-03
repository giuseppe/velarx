#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Signatures as OCI referrers, made in a registry as cosign makes them with
`--registry-referrers-mode oci-1-1`, for the tests of the referrers of a
signed image.

  referrers_images.py refer REGISTRY REPOSITORY TAG [--tag-schema]
      the signatures of the image REPOSITORY:TAG that the sigstore attachment
      (the manifest tagged `sha256-HEX.sig`) has become one artifact manifest
      each, with the manifest as its subject, and the attachment is deleted.
      With --tag-schema the index tagged `sha256-HEX` lists them too, as the
      distribution spec has a registry without the referrers endpoint do.
      Prints the digest of each artifact manifest.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from registry_client import call, upload_blob  # noqa: E402

OCI = "application/vnd.oci.image.manifest.v1+json"
INDEX = "application/vnd.oci.image.index.v1+json"
SIGNATURE_TYPE = "application/vnd.dev.cosign.artifact.sig.v1+json"
EMPTY = "application/vnd.oci.empty.v1+json"
ACCEPT = f"{OCI}, {INDEX}, application/vnd.docker.distribution.manifest.v2+json"


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def main():
    if len(sys.argv) < 5 or sys.argv[1] != "refer":
        sys.exit(__doc__)
    reg, repo, tag = sys.argv[2:5]
    tag_schema = "--tag-schema" in sys.argv[5:]
    base = f"http://{reg}"
    _, headers, subject_body = call(
        "GET", f"{base}/v2/{repo}/manifests/{tag}", headers={"Accept": ACCEPT}
    )
    subject = {
        "mediaType": headers.get("Content-Type", OCI),
        "digest": sha(subject_body),
        "size": len(subject_body),
    }
    attachment = subject["digest"].replace(":", "-") + ".sig"
    _, _, sig_body = call(
        "GET", f"{base}/v2/{repo}/manifests/{attachment}", headers={"Accept": ACCEPT}
    )
    empty = b"{}"
    upload_blob(base, repo, empty, sha(empty))
    referrers = []
    for layer in json.loads(sig_body)["layers"]:
        artifact = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": OCI,
                "artifactType": SIGNATURE_TYPE,
                "config": {"mediaType": EMPTY, "digest": sha(empty), "size": len(empty)},
                "layers": [layer],
                "subject": subject,
            },
            separators=(",", ":"),
        ).encode()
        digest = sha(artifact)
        call("PUT", f"{base}/v2/{repo}/manifests/{digest}", artifact, {"Content-Type": OCI})
        referrers.append(
            {
                "mediaType": OCI,
                "digest": digest,
                "size": len(artifact),
                "artifactType": SIGNATURE_TYPE,
            }
        )
        print(digest)
    call("DELETE", f"{base}/v2/{repo}/manifests/{sha(sig_body)}")
    if tag_schema:
        index = json.dumps(
            {"schemaVersion": 2, "mediaType": INDEX, "manifests": referrers},
            separators=(",", ":"),
        ).encode()
        call(
            "PUT",
            f"{base}/v2/{repo}/manifests/{subject['digest'].replace(':', '-')}",
            index,
            {"Content-Type": INDEX},
        )


main()
