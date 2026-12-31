# SPDX-License-Identifier: Apache-2.0
# Images with what other engines run and the layers of an image allow: a
# layer the image has twice, a root listed by a lower layer only, POSIX ACLs,
# and a `--user` whose group the image does not have.  As root the composefs
# driver mounts the layers with the kernel, rootless the monitor serves them
# by FUSE.  The images are made here and loaded: no registry is needed.
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/image-compat.bats
#   (as root too)

load helpers

setup_file () {
    command -v getfattr > /dev/null || skip "no getfattr"
    command -v crun > /dev/null || skip "crun is missing"
    e2e_setup_file
    BINARIES="sh cat id stat getfattr" e2e_make_rootfs
    echo 'alice:x:1000:1000::/:/bin/sh' > "$WORKDIR/rootfs/etc/passwd"
    echo 'alice:x:1000:' > "$WORKDIR/rootfs/etc/group"
    python3 -I - "$WORKDIR" << 'PY'
import hashlib, io, json, os, struct, sys, tarfile

work = sys.argv[1]

def entry(t, name, mode=0o644, uid=0, gid=0, data=b"", kind=tarfile.REGTYPE, xattrs={}):
    info = tarfile.TarInfo(name)
    info.type, info.mode, info.uid, info.gid, info.size = kind, mode, uid, gid, len(data)
    info.pax_headers = {
        "SCHILY.xattr." + k: v.decode("ascii") for k, v in xattrs.items()
    }
    t.addfile(info, io.BytesIO(data) if data else None)

def layer(fill):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as t:
        fill(t)
    return out.getvalue()

def rooted(info):
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info

def rootfs(t):
    t.add(work + "/rootfs", ".", filter=rooted)

def private_root(t):
    entry(t, "./", 0o700, 3, 4, kind=tarfile.DIRTYPE, xattrs={"user.root": b"kept"})

def acl(*entries):
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)

# user 100 may read, the group and the others may not; the mode of the entry
# is not the one the ACL makes
def secret(t):
    # (the kernel reads no id of the other entries: zeros keep the value text)
    value = acl((1, 6, 0), (2, 4, 100), (4, 0, 0), (16, 4, 0), (32, 0, 0))
    entry(t, "secret", 0o600, data=b"for user 100\n",
          xattrs={"system.posix_acl_access": value})

base = layer(rootfs)
empty = layer(lambda t: None)
one = layer(lambda t: entry(t, "x", data=b"x\n"))
images = {
    "twice": [base, empty, one, empty, base],
    "root": [base, layer(private_root), one],
    "acl": [base, layer(secret)],
}
for name, layers in images.items():
    blobs = {}

    def blob(data, media):
        digest = hashlib.sha256(data).hexdigest()
        blobs[digest] = data
        return {"mediaType": media, "digest": "sha256:" + digest, "size": len(data)}

    def document(value, media):
        return blob(json.dumps(value).encode(), media)

    kind = "application/vnd.oci.image."
    descriptors = [blob(data, kind + "layer.v1.tar") for data in layers]
    config = document(
        {"architecture": {"x86_64": "amd64", "aarch64": "arm64"}[os.uname().machine],
         "os": "linux", "config": {"Env": ["PATH=/bin"]},
         "rootfs": {"type": "layers", "diff_ids": [d["digest"] for d in descriptors]}},
        kind + "config.v1+json")
    manifest = document(
        {"schemaVersion": 2, "mediaType": kind + "manifest.v1+json",
         "config": config, "layers": descriptors},
        kind + "manifest.v1+json")
    manifest["annotations"] = {"org.opencontainers.image.ref.name": "localhost/%s:1" % name}
    with tarfile.open("%s/%s.tar" % (work, name), "w") as out:
        entry(out, "oci-layout", data=b'{"imageLayoutVersion":"1.0.0"}')
        entry(out, "index.json",
              data=json.dumps({"schemaVersion": 2, "manifests": [manifest]}).encode())
        for digest, data in blobs.items():
            entry(out, "blobs/sha256/" + digest, data=data)
PY
    local name
    for name in twice root acl; do
        "$SH" image load --input "$WORKDIR/$name.tar" > /dev/null
    done
}

teardown_file () {
    e2e_teardown_file
}

run_ () {
    "$SH" container run --rm --network none "$@"
}

@test "an image with the same layer twice starts" {
    check "the files of both layers" "x
alice:x:1000:1000::/:/bin/sh" "$(run_ localhost/twice:1 cat /x /etc/passwd)"
}

@test "the root is the one of the highest layer that lists it" {
    check "the root" "700 3:4
kept" "$(run_ localhost/root:1 sh -c 'stat -c "%a %u:%g" /; getfattr --only-values -n user.root /')"
}

@test "an ACL of the image is read and applied" {
    local value=0x0200000001000600ffffffff020004006400000004000000ffffffff10000400ffffffff20000000ffffffff
    local out map
    for map in "" "--userns auto"; do
        # shellcheck disable=SC2086
        out=$(run_ $map localhost/acl:1 sh -c 'stat -c %a /secret; getfattr -n system.posix_acl_access -e hex --absolute-names /secret')
        check "the mode and the ACL $map" "640
# file: /secret
system.posix_acl_access=$value" "$out"
        # shellcheck disable=SC2086
        check "the user of the ACL reads $map" "for user 100" \
            "$(run_ $map --user 100 localhost/acl:1 cat /secret)"
        # shellcheck disable=SC2086
        run run_ $map --user 101 localhost/acl:1 cat /secret
        check_match "another user does not $map" "Permission denied" "$output"
    done
    # a copy of the file for the writable layer keeps it
    out=$(run_ localhost/acl:1 sh -c 'echo more >> /secret; getfattr -n system.posix_acl_access -e hex --absolute-names /secret')
    check "the ACL of the copy" "# file: /secret
system.posix_acl_access=$value" "$out"
}

@test "the member of the group entry added for --user is the user asked for" {
    check "a name" "4321:x:4321:alice" \
        "$(run_ --user alice:4321 localhost/twice:1 sh -c 'while read -r l; do last=$l; done < /etc/group; echo "$last"')"
    check "a uid" "4321:x:4321:1000" \
        "$(run_ --user 1000:4321 localhost/twice:1 sh -c 'while read -r l; do last=$l; done < /etc/group; echo "$last"')"
}
