#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Images whose layers hold what few writers make, served by a registry of
their own on a port of 127.0.0.1, for tests/e2e/bats/image-edge.bats.

  edge_images.py BASE-REGISTRY DIR

Takes e2e/alpine:gzip of BASE-REGISTRY as the base, makes the images in
memory, prints the port and serves them until it is killed:

  edge/names    names that are not UTF-8
  edge/oldtime  a time before 1970 in base 256 (a GNU tar)
  edge/dotdot   names and hard link targets with `..`
  edge/whiteout `.wh..baz` over `.baz`
  edge/foreign  a foreign layer at a URL of this server, after one that is
                not of http and one that has nothing
  edge/badsum   one whose URL has other bytes
  edge/gone     one whose URL has nothing, which the registry has
  edge/file     one whose URL is not of http, which the registry has
  edge/lost     one whose URL is not of http, which the registry has not
  edge/nourl    one without URLs that no registry has
"""
import gzip
import hashlib
import io
import json
import os
import sys
import tarfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from registry_client import call  # noqa: E402

OCI = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
GZIP = "application/vnd.oci.image.layer.v1.tar+gzip"
FOREIGN = "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"

blobs = {}


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def name(b):
    return b.decode("utf-8", "surrogateescape")


def layer(entries, fmt=tarfile.GNU_FORMAT):
    """(descriptor, diff id) of a gzip layer of (name, type, value, mtime)."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=fmt, errors="surrogateescape") as t:
        for path, kind, value, mtime in entries:
            i = tarfile.TarInfo(path)
            i.type, i.mtime = kind, mtime
            i.mode = 0o755 if kind == tarfile.DIRTYPE else 0o644
            data = None
            if kind == tarfile.REGTYPE:
                i.size = len(value)
                data = io.BytesIO(value)
            elif value:
                i.linkname = value
            t.addfile(i, data)
    tar = out.getvalue()
    z = gzip.compress(tar, mtime=0)
    return {"mediaType": GZIP, "digest": sha(z), "size": len(z)}, sha(tar), z


def D(p):
    return (p, tarfile.DIRTYPE, None, 0)


def F(p, data=b"", mtime=0):
    return (p, tarfile.REGTYPE, data, mtime)


def S(p, to):
    return (p, tarfile.SYMTYPE, to, 0)


def H(p, to):
    return (p, tarfile.LNKTYPE, to, 0)


def base_image(registry):
    url = f"http://{registry}/v2/e2e/alpine"
    _, _, body = call("GET", f"{url}/manifests/gzip", headers={"Accept": OCI})
    manifest = json.loads(body)
    for d in [manifest["config"]] + manifest["layers"]:
        blobs[d["digest"]] = call("GET", f"{url}/blobs/{d['digest']}")[2]
    return manifest


def image(base, layers):
    """A manifest of the base and of `layers` (descriptor, diff id)."""
    config = json.loads(blobs[base["config"]["digest"]])
    config["rootfs"]["diff_ids"] += [diff_id for _, diff_id in layers]
    config["history"] = []
    body = json.dumps(config).encode()
    blobs[sha(body)] = body
    manifest = {
        "schemaVersion": 2,
        "mediaType": OCI,
        "config": {"mediaType": CONFIG, "digest": sha(body), "size": len(body)},
        "layers": base["layers"] + [d for d, _ in layers],
    }
    return json.dumps(manifest).encode()


def images(registry, port):
    base = base_image(registry)
    here = f"http://127.0.0.1:{port}"
    manifests = {}

    def add(repo, *layers):
        for _, _, z in layers:
            blobs[sha(z)] = z
        manifests[repo] = image(base, [(d, diff) for d, diff, _ in layers])

    bad, link = name(b"n/nonutf-\xff\xfe"), name(b"n/l\xfe")
    target = name(b"nonutf-\xff\xfe")
    add(
        "names",
        layer(
            [
                D("n"),
                F(bad, b"ff"),
                S(link, target),
                F(name(b"n/" + b"g" * 150 + b"\xfd"), b"long"),
                S("n/far", name(b"t\xfd" + b"z" * 150)),
                D(name(b"n/d\xe9")),
                F(name(b"n/d\xe9/in"), b"in"),
            ]
        ),
    )
    add("oldtime", layer([D("n"), F("n/old", b"old", mtime=-1000)]))
    add(
        "dotdot",
        layer(
            [
                D("p"),
                D("p/q"),
                F("p/q/../up", b"up"),
                F("../esc", b"esc"),
                F("/../../esc2", b"esc2"),
                F("../victim/dotdot", b"one"),
                F("/../victim/slash-dotdot", b"two"),
                F("..gitme", b"gitme"),
                F("t", b"t"),
                H("h", "../../t"),
                S("out", "../../../../etc"),
                H("hout", "p/../../out"),
            ]
        ),
    )
    add("whiteout", layer([D("w"), F("w/.baz"), F("w/kept")]), layer([D("w"), F("w/.wh..baz")]))

    def foreign(repo, urls, served=None, in_registry=False):
        d, diff, z = layer([F(f"from-{repo}", repo.encode())])
        d = dict(d, mediaType=FOREIGN)
        if urls:
            d["urls"] = urls
        if served is not None:
            blobs["foreign/" + repo] = served(z)
        if in_registry:
            blobs[d["digest"]] = z
        manifests[repo] = image(base, [(d, diff)])

    file = "file:///etc/hostname"
    good = [file, f"{here}/nothing", f"{here}/foreign/foreign"]
    foreign("foreign", good, served=lambda z: z)
    # (the same stream in another blob: the time in the gzip header differs)
    other = lambda z: z[:4] + b"\x01" + z[5:]
    foreign("badsum", [f"{here}/foreign/badsum"], served=other)
    foreign("gone", [f"{here}/nothing/gone"], in_registry=True)
    foreign("file", [file], in_registry=True)
    foreign("lost", [file])
    foreign("nourl", None)
    return manifests


def main(registry, root):
    manifests = {}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            with open(os.path.join(root, "requests.log"), "a") as log:
                log.write(fmt % args + "\n")

        def answer(self):
            path = self.path.split("?")[0]
            body, media = None, "application/octet-stream"
            if path == "/v2/":
                body = b"{}"
            elif path.startswith("/foreign/"):
                body = blobs.get(path[1:])
            elif path.startswith("/v2/edge/"):
                repo, kind, ref = path[len("/v2/edge/") :].split("/", 2)
                if kind == "manifests" and repo in manifests:
                    if ref in ("latest", sha(manifests[repo])):
                        body, media = manifests[repo], OCI
                elif kind == "blobs":
                    body = blobs.get(ref)
            if body is None:
                self.send_error(404)
                return
            total, status = len(body), 200
            wanted = self.headers.get("Range", "")
            if wanted.startswith("bytes="):
                first, last = wanted[6:].split("-")
                first = int(first)
                last = int(last) if last else total - 1
                content_range = f"bytes {first}-{last}/{total}"
                body, status = body[first : last + 1], 206
            self.send_response(status)
            self.send_header("Content-Type", media)
            self.send_header("Content-Length", str(len(body)))
            if status == 206:
                self.send_header("Content-Range", content_range)
            if path.startswith("/v2/edge/") and "/manifests/" in path:
                self.send_header("Docker-Content-Digest", sha(body))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_GET = do_HEAD = answer

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    manifests.update(images(registry, server.server_port))
    print(server.server_port, flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main(*sys.argv[1:3])
