#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Push an OCI artifact to a plain HTTP registry.

    push-artifact.py HOST:PORT REPOSITORY TAG ARTIFACT_TYPE FILE=TITLE...

Each FILE is a layer whose `org.opencontainers.image.title` is TITLE, which
may be a path (`artifact add` refuses those, a registry does not).  The
configuration is the empty one.  Prints the digest of the manifest.
"""
import hashlib
import json
import sys
import urllib.request


def request(method, url, data=None, content_type=None):
    req = urllib.request.Request(url, data=data, method=method)
    if content_type:
        req.add_header("Content-Type", content_type)
    return urllib.request.urlopen(req)


def push_blob(base, data):
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    location = request("POST", f"{base}/blobs/uploads/").headers["Location"]
    if location.startswith("/"):
        location = base.split("/v2/")[0] + location
    sep = "&" if "?" in location else "?"
    request("PUT", f"{location}{sep}digest={digest}", data, "application/octet-stream")
    return digest


def main(host, repository, tag, artifact_type, *files):
    base = f"http://{host}/v2/{repository}"
    empty = b"{}"
    layers = []
    for spec in files:
        path, title = spec.split("=", 1)
        with open(path, "rb") as f:
            data = f.read()
        layers.append(
            {
                "mediaType": "application/octet-stream",
                "digest": push_blob(base, data),
                "size": len(data),
                "annotations": {"org.opencontainers.image.title": title},
            }
        )
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "artifactType": artifact_type,
            "config": {
                "mediaType": "application/vnd.oci.empty.v1+json",
                "digest": push_blob(base, empty),
                "size": len(empty),
            },
            "layers": layers,
        }
    ).encode()
    request(
        "PUT",
        f"{base}/manifests/{tag}",
        manifest,
        "application/vnd.oci.image.manifest.v1+json",
    )
    print("sha256:" + hashlib.sha256(manifest).hexdigest())


main(*sys.argv[1:])
