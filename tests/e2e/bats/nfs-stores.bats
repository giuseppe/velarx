# SPDX-License-Identifier: Apache-2.0
# Stores on NFS, on one machine (docs/STORAGE.md "An additional image store
# on NFS"): a store filled on a local file system and copied to NFS is an
# additional store whose images run (an object is opened by the overlay to
# be executed: NFS asks the server for the right to execute it), whose
# images are not counted as reclaimable and are left alone by a prune, and
# whose images enforced digests refuse naming that store.  The store velarx
# writes to works there (files with no name and renames that never replace
# take their other way: docs/STORAGE.md "What a file system needs to hold a
# store or root_dir"), and [server] root_dir works as far as the kernel
# allows: an error is the kernel's, or the start names the feature that is
# missing.  Rootless and root.
#
#   eval "$(sudo tools/test-nfs start)"
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/nfs-stores.bats
#   sudo -E VELARX_BINDIR=target/debug bats tests/e2e/bats/nfs-stores.bats
#   sudo tools/test-nfs stop
#
# VELARX_NFS_DIR is a directory on an NFS mount that the user of the run
# can write to; without it the file is skipped (nothing here asks what the
# file system is: on another one the same must hold).  Two machines (an export
# that a second host mounts) are inline-nfs.bats.

load helpers

IMAGE=$E2E_REGISTRY/alpine:chunked

setup_file () {
    [ -n "${VELARX_NFS_DIR:-}" ] || skip "no NFS directory: VELARX_NFS_DIR is not set (tools/test-nfs)"
    e2e_need_registry
    e2e_setup_file
    NFS=$(mktemp -d "$VELARX_NFS_DIR/nfs-stores.XXXXXX")
    echo "$NFS" > "$WORKDIR/nfs"
    printf '[[registry]]\nlocation = "%s"\ninsecure = true\n' "$E2E_REGISTRY" > "$WORKDIR/registries.conf"
    export VELARX_REGISTRIES_CONF=$WORKDIR/registries.conf
    # the store of the images, filled here, then copied to NFS
    nfs_config fill "root = \"$WORKDIR/fill-store\""
    vx fill image pull -q "$IMAGE" > "$WORKDIR/pull.out" 2>&1 ||
        e2e_die "the pull fails: $(cat "$WORKDIR/pull.out")"
    cp -a "$WORKDIR/fill-store" "$NFS/store" || e2e_die "the store cannot be copied to NFS"
    nfs_config use "root = \"$WORKDIR/use-store\"" "[[store]]
name = \"local\"
kind = \"composefs\"
additional = [\"$NFS/store\"]"
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    local nfs
    nfs=$(cat "$WORKDIR/nfs" 2> /dev/null)
    local n
    for n in use written rootdir; do
        [ ! -e "$WORKDIR/$n.toml" ] || vx $n container rm -a -f -t 0 > /dev/null 2>&1
    done
    if [ "$(id -u)" != 0 ]; then
        # (the files of user namespaces of containers)
        "$BIN/velarx" unshare rm -rf "$WORKDIR/use-store" "$WORKDIR/fill-store" \
            "$WORKDIR/written-root" "$WORKDIR/rootdir-store" 2> /dev/null
        [ -z "$nfs" ] || "$BIN/velarx" --config "$WORKDIR/written.toml" unshare rm -rf "$nfs" 2> /dev/null
    fi
    [ -z "$nfs" ] || rm -rf "$nfs"
    e2e_teardown_file
}

# nfs_config NAME STORAGE_LINES [STORE_LINES]: $WORKDIR/NAME.toml
nfs_config () {
    cat > "$WORKDIR/$1.toml" <<EOT
[engine]
socket = "$WORKDIR/$1.sock"
[server]
socket = "$WORKDIR/$1.sock"
state_dir = "$WORKDIR/$1-state"
root_dir = "$WORKDIR/$1-root"
[storage]
$2
${3:-}
EOT
}
vx () { local n=$1; shift; "$BIN/velarx" --config "$WORKDIR/$n.toml" "$@"; }

# what the files of the store on NFS are: names, sizes, times, modes
nfs_tree () { find "$(cat "$WORKDIR/nfs")/store" -printf '%p %s %T@ %m\n' | sort; }

@test "an image of a store on NFS runs from it" {
    check "the image is listed, read-only" "$IMAGE true" \
        "$(vx use image list --format '{{.Repository}}:{{.Tag}} {{.ReadOnly}}' 2>&1)"
    # (the busybox of the image is an object of the store on NFS)
    run vx use container run --rm --network none "$IMAGE" sh -c 'cat /etc/alpine-release; ls /bin | wc -l'
    check "a container runs the binaries of the image" 0 "$status"
    check_match "and reads its files" '^3\.' "$output"
    vx use system check > "$WORKDIR/check.out" 2>&1
    check "a check passes: $(cat "$WORKDIR/check.out")" 0 $?
}

@test "an image of a store on NFS is not reclaimable, and a prune leaves the store alone" {
    nfs_tree > "$WORKDIR/before"
    check "nothing of the images can be reclaimed" "0B" \
        "$(vx use system df --format '{{.Type}} {{.Reclaimable}}' | sed -n 's/^Images \([^ ]*\).*/\1/p')"
    vx use system prune -a -f > /dev/null 2>&1
    check "the image is still there" 1 "$(vx use image list -q | wc -l)"
    check "the store on NFS is as it was" "" "$(nfs_tree | diff - "$WORKDIR/before")"
}

@test "enforced digests refuse an image of a store on NFS and name that store" {
    run vx use container run --rm --network none --security-opt verity=enforce "$IMAGE" true
    check "the start is refused" 1 "$([ "$status" != 0 ] && echo 1)"
    check_match "the store on NFS is named" "its store, $(cat "$WORKDIR/nfs")/store, needs a file system with fs-verity" "$output"
}

# what of the store on NFS is not a file of the store: a temporary file left
nfs_leftovers () { find "$1" -name '.velarx-tmp-*' -o -name '.velarx-probe-*' 2> /dev/null; }

@test "the store velarx writes to works on NFS: pull, run, rm, prune" {
    local nfs
    nfs=$(cat "$WORKDIR/nfs")
    nfs_config written "root = \"$nfs/written\""
    run vx written image pull -q "$IMAGE"
    check "the pull into the store on NFS: $output" 0 "$status"
    check "the image is there" 1 "$(vx written image list -q | wc -l)"
    run vx written container run --name c1 --network none "$IMAGE" sh -c 'cat /etc/alpine-release; echo ok > /tmp/x; cat /tmp/x'
    check "a container of it runs: $output" 0 "$status"
    check_match "and reads and writes its files" '^3\..*ok$' "$(echo $output)"
    run vx written container rm c1
    check "it is removed: $output" 0 "$status"
    run vx written system check
    check "a check of the store passes: $output" 0 "$status"
    run vx written image prune -a -f
    check "a prune: $output" 0 "$status"
    check "takes the image" 0 "$(vx written image list -q | wc -l)"
    vx written system check > "$WORKDIR/check.out" 2>&1
    check "a check after it passes: $(cat "$WORKDIR/check.out")" 0 $?
    check "no temporary file is left in the store" "" "$(nfs_leftovers "$nfs/written")"
}

@test "root_dir on NFS works as far as the kernel allows" {
    local nfs
    nfs=$(cat "$WORKDIR/nfs")
    nfs_config rootdir "root = \"$WORKDIR/rootdir-store\""
    sed -i "s|^root_dir = .*|root_dir = \"$nfs/rootdir\"|" "$WORKDIR/rootdir.toml"
    run vx rootdir volume create v1
    if [ "$status" != 0 ]; then
        # (refused at the start: the feature that is missing is named)
        check_match "a refusal names root_dir and a feature: $output" \
            "\[server\] root_dir $nfs/rootdir: its file system has no .*, which velarx needs there \(" "$output"
        check "and nothing of it was made" "" "$(ls -A "$nfs/rootdir" 2>/dev/null)"
        return
    fi
    check "a second volume of the name is refused" 1 \
        "$(vx rootdir volume create v1 > /dev/null 2>&1 || echo 1)"
    run vx rootdir volume rm v1
    check "the volume is removed: $output" 0 "$status"
    vx rootdir image pull -q "$IMAGE" > /dev/null 2>&1 || e2e_die "the pull into the local store fails"
    run vx rootdir container run --rm --network none "$IMAGE" true
    if [ "$status" != 0 ]; then
        # (the kernel's refusal of the upper directory, as it is)
        check_match "a container that cannot start says the error of the mount: $output" \
            "fsconfig|mount" "$output"
    fi
    check "no temporary file is left in root_dir" "" "$(nfs_leftovers "$nfs/rootdir")"
}
