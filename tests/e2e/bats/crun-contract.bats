# SPDX-License-Identifier: Apache-2.0
# What Velarx leaves to the OCI runtime, pinned with plain crun: the engine
# judges the text of the destination of a mount (as podman does, docs/CRI.md)
# and crun decides where a path that goes through a symbolic link leads:
# openat2(RESOLVE_IN_ROOT) below the root of the container, the missing
# directories made on descriptors, the mount made on the descriptor.  So no
# link of a volume, written before or by another mount, takes a mount out of
# the root of the container, a magic link is refused or leads to the root of
# the container itself, and the
# one thing that stays is a link to /proc or /sys, which leads a mount onto the
# container's own view of them (read-only after the masked and read-only paths
# of the specification).
#
#   bats tests/e2e/bats/crun-contract.bats
#
# No Velarx binary and no root: crun with a rootless specification (user
# namespace) and a static busybox.  Skipped when crun, a static busybox, the
# kernel (5.6, openat2) or a user namespace is missing.

setup_file () {
    command -v crun > /dev/null || skip "crun is not installed"
    command -v python3 > /dev/null || skip "python3 is not installed"
    command -v file > /dev/null || skip "file is not installed"
    local bb
    bb=$(command -v busybox) || skip "busybox is not installed"
    file -L "$bb" | grep -q 'statically linked' || skip "busybox is not static"
    [ "$(printf '%s\n5.6\n' "$(uname -r | cut -d- -f1)" | sort -V | head -n1)" = 5.6 ] || skip "the kernel is older than 5.6 (openat2)"
    unshare -Ur true 2> /dev/null || skip "no user namespace"
    export W
    W=$(mktemp -d /var/tmp/crun-contract.XXXXXX)
    mkdir -p "$W"/{bundle/rootfs/bin,vol,host,state,s1,s2,s3,s4}
    cp "$bb" "$W/bundle/rootfs/bin/busybox"
    local a
    for a in sh ls cat touch; do ln -s busybox "$W/bundle/rootfs/bin/$a"; done
    touch "$W/s1/m1" "$W/s2/m2" "$W/s3/m3" "$W/s4/m4"
    # (the volume: a link into /proc, to the absolute path of a directory of the
    # host, to it relatively with more `..` than there are directories, and a
    # magic link)
    ln -s /proc/sys/kernel "$W/vol/toproc"
    ln -s "$W/host" "$W/vol/escabs"
    ln -s "../../../..$W/host" "$W/vol/escrel"
    ln -s /proc/self/root/etc "$W/vol/magic"
    (cd "$W/bundle" && crun spec --rootless)
    # a container that only prints its mounts: the smoke test of this file
    run run_with
    if [ "$status" -ne 0 ]; then
        rm -rf "$W"
        skip "crun cannot run a rootless container here: $output"
    fi
}

teardown_file () {
    [ -z "${W:-}" ] || rm -rf "$W"
}

# run_with: the extra mounts are SOURCE=DESTINATION words in $MOUNTS; the
# mounts of the specification (the standard ones, the volume at /data, then
# those) and crun; prints what the container prints (the table of
# its mounts, and what it tries on /proc/sys/kernel)
run_with () {
    python3 -I - "$W/bundle/config.json" "$W" "$MOUNTS" << 'EOT'
import json, sys
path, w, extra = sys.argv[1:4]
c = json.load(open(path))
c["process"]["terminal"] = False
c["process"]["args"] = ["sh", "-c", "cat /proc/self/mountinfo; ls /proc/sys/kernel; touch /proc/sys/kernel/x; echo touch=$?"]
c["root"]["readonly"] = False
keep = ("/proc", "/dev", "/dev/pts", "/dev/shm", "/dev/mqueue", "/sys", "/sys/fs/cgroup")
c["mounts"] = [m for m in c["mounts"] if m["destination"] in keep]
c["mounts"].append({"destination": "/data", "type": "bind", "source": w + "/vol", "options": ["rbind"]})
for word in extra.split():
    src, dest = word.split("=")
    c["mounts"].append({"destination": dest, "type": "bind", "source": w + "/" + src, "options": ["rbind"]})
json.dump(c, open(path, "w"))
EOT
    crun --root "$W/state" --cgroup-manager=disabled run -b "$W/bundle" "c$$-$RANDOM" 2>&1
}

@test "a mount through a link to a directory of the host stays in the root of the container" {
    MOUNTS="s1=/data/escabs/y s2=/data/escrel/x"
    run run_with
    [ "$status" -eq 0 ] || { echo "$output"; false; }
    # (the directory of the host stays empty, and so does the volume)
    [ -z "$(ls -A "$W/host")" ]
    [ "$(ls -A "$W/vol" | sort | tr '\n' ' ')" = "escabs escrel magic toproc " ]
    # (the mounts are at the path of the link read from the root of the
    # container, which is a directory of the root's own)
    [[ "$output" == *" $W/host/y "* ]]
    [[ "$output" == *" $W/host/x "* ]]
    [ -d "$W/bundle/rootfs$W/host/y" ]
    [ -d "$W/bundle/rootfs$W/host/x" ]
}

@test "a mount through a magic link never leaves the root of the container" {
    MOUNTS="s1=/data/magic/z"
    run run_with
    # (crun refuses it (`Invalid cross-device link`) when it runs with a user
    # namespace of its own, as a user; as root it lets the link lead to the
    # /etc of the container's own root, where the mount is harmless: either
    # way the mount is not made anywhere else)
    if [ "$status" -ne 0 ]; then
        [[ "$output" == *"Invalid cross-device link"* ]]
    else
        [ -d "$W/bundle/rootfs/etc/z" ]
    fi
    # (nothing was made through the link on the host: not in /etc of the host
    # (where it leads for a process that is not confined), not in the volume,
    # not in the directory of the host; what crun made before it refused is a
    # directory of the root of the container)
    [ ! -e /etc/z ]
    [ -z "$(find "$W/vol" "$W/host" -name z)" ]
    [ -z "$(ls -A "$W/host")" ]
}

@test "a mount through a link to /proc lands on the container's own /proc, read-only" {
    # (the residual that is accepted: the same as podman with crun, and never
    # the host's /proc/sys/kernel)
    MOUNTS="s3=/data/toproc"
    run run_with
    [ "$status" -eq 0 ] || { echo "$output"; false; }
    [[ "$output" == *"/proc/sys/kernel ro,"* ]]
    [[ "$output" == *"m3"* ]]
    [[ "$output" == *"touch=1"* ]]
    [[ "$output" == *"Read-only file system"* ]]
}
