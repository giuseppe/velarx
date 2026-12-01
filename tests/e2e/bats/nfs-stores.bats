# SPDX-License-Identifier: Apache-2.0
# Stores on NFS, on one machine (docs/STORAGE.md "An additional image store
# on NFS"): a store filled on a local file system and copied to NFS is an
# additional store whose images run (an object is opened by the overlay to
# be executed: NFS asks the server for the right to execute it), whose
# images are not counted as reclaimable and are left alone by a prune, and
# whose images enforced digests refuse naming that store; the store velarx
# writes to cannot be on NFS (no O_TMPFILE), nor can the containers and the
# volumes ([server] root_dir), and the engine says so at its start, before
# it makes anything there.  Rootless and root.
#
#   eval "$(sudo tools/test-nfs start)"
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/nfs-stores.bats
#   sudo -E VELARX_BINDIR=target/debug bats tests/e2e/bats/nfs-stores.bats
#   sudo tools/test-nfs stop
#
# VELARX_NFS_DIR is a directory on an NFS mount that the user of the run
# can write to; without it the file is skipped.  Two machines (an export
# that a second host mounts) are inline-nfs.bats.

load helpers

IMAGE=$E2E_REGISTRY/alpine:chunked

setup_file () {
    [ -n "${VELARX_NFS_DIR:-}" ] || skip "no NFS directory: VELARX_NFS_DIR is not set (tools/test-nfs)"
    case $(stat -f -c %T "$VELARX_NFS_DIR" 2> /dev/null) in
    nfs*) ;;
    *) skip "VELARX_NFS_DIR ($VELARX_NFS_DIR) is not on NFS" ;;
    esac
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
    vx use container rm -a -f -t 0 > /dev/null 2>&1
    if [ "$(id -u)" != 0 ]; then
        # (the files of user namespaces of containers)
        "$BIN/velarx" unshare rm -rf "$WORKDIR/use-store" "$WORKDIR/fill-store" 2> /dev/null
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

@test "the store velarx writes to cannot be on NFS: it is refused when it is opened" {
    local nfs
    nfs=$(cat "$WORKDIR/nfs")
    nfs_config written "root = \"$nfs/written\""
    run vx written image pull -q "$IMAGE"
    check "the pull is refused" 1 "$([ "$status" != 0 ] && echo 1)"
    check_match "the error names the store and what NFS lacks" \
        "the store $nfs/written cannot be written: .*O_TMPFILE.*\[\[store\]\] additional" "$output"
    check "and nothing of it was made" "" "$(ls -A "$nfs/written" 2>/dev/null)"
}

@test "the containers and the volumes cannot be on NFS: root_dir there is refused at the start" {
    local nfs
    nfs=$(cat "$WORKDIR/nfs")
    nfs_config rootdir "root = \"$WORKDIR/rootdir-store\""
    sed -i "s|^root_dir = .*|root_dir = \"$nfs/rootdir\"|" "$WORKDIR/rootdir.toml"
    run vx rootdir volume create v1
    check "the command is refused" 1 "$([ "$status" != 0 ] && echo 1)"
    check_match "the error names root_dir and why" \
        "\[server\] root_dir $nfs/rootdir cannot hold the containers and the volumes: .*O_TMPFILE" "$output"
    check "and nothing of it was made" "" "$(ls -A "$nfs/rootdir" 2>/dev/null)"
}
