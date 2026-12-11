# SPDX-License-Identifier: Apache-2.0
# ImageMount: a detached mount of a local image for a caller of the engine,
# read only, or writable in a directory of the caller (tests/e2e/image_mount.py
# asks for it, joins the namespaces of the engine, attaches the mount and reads
# and writes in it).
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/image-mount.bats

load helpers

setup_file () {
    command -v python3 > /dev/null || skip "no python3"
    e2e_need_registry "$E2E_REGISTRY"
    e2e_setup_file
    export IMAGE=$E2E_REGISTRY/alpine:chunked
    cat > "$WORKDIR/registries.conf" <<EOT
[[registry]]
location = "$E2E_REGISTRY"
insecure = true
EOT
    export VELARX_REGISTRIES_CONF=$WORKDIR/registries.conf
    e2e_start_daemon
    sc image pull --tls-verify=false "$IMAGE" > /dev/null 2>&1 || { echo "pull failed" >&2; exit 1; }
    mkdir -p "$WORKDIR/at"
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    set +e
    e2e_teardown_file
}

# mount ARGS: image_mount.py of the engine of the file, the image at $WORKDIR/at
mount_image () {
    local ref=$1
    shift
    python3 -I "$E2E_DIR/image_mount.py" "$ESOCK" "$ref" "$WORKDIR/at" "$@" 2>&1
}

@test "an image is mounted read only: its files are listed, a write fails with EROFS" {
    out=$(mount_image "$IMAGE" -- ls / cat /etc/alpine-release write /new x)
    check_match "the root of the image is listed" "bin.* etc" "$(printf '%s\n' "$out" | sed -n 1p)"
    check_match "its files are read" "^[0-9]+\.[0-9]+" "$(printf '%s\n' "$out" | sed -n 2p)"
    check "a write is refused" EROFS "$(printf '%s\n' "$out" | sed -n 3p)"
}

@test "with a directory of the caller the mount is writable, and the changes stay in it" {
    mkdir -p "$WORKDIR/layer"
    out=$(mount_image "$IMAGE" --writable "$WORKDIR/layer" -- write /new hello write /etc/alpine-release changed)
    check "the file is written" "wrote
wrote" "$out"
    check "the changes are in upper" hello "$(cat "$WORKDIR/layer/upper/new")"
    test -d "$WORKDIR/layer/work" || e2e_die "no work directory"
    # a second mount of the same directory shows what the first wrote
    out=$(mount_image "$IMAGE" --writable "$WORKDIR/layer" -- cat /new cat /etc/alpine-release ls /)
    check_match "the file of the first mount is there" "^hello$" "$(printf '%s\n' "$out" | sed -n 1p)"
    check "the changed file is read" changed "$(printf '%s\n' "$out" | sed -n 2p)"
    check_match "the files of the image are there too" "bin.* etc" "$(printf '%s\n' "$out" | sed -n 3p)"
    # the image itself was not changed
    out=$(mount_image "$IMAGE" -- cat /etc/alpine-release)
    check_match "a read-only mount shows the image" "^[0-9]+\.[0-9]+" "$out"
}

@test "a link in the place of upper does not lead out of the directory" {
    mkdir -p "$WORKDIR/linked" "$WORKDIR/outside"
    ln -s "$WORKDIR/outside" "$WORKDIR/linked/upper"
    out=$(mount_image "$IMAGE" --writable "$WORKDIR/linked" -- expect-error)
    check_match "the mount is refused" "upper" "$out"
    check "nothing was made outside" 0 "$(ls -A "$WORKDIR/outside" | wc -l)"
}

@test "an image that is not in the store is not pulled" {
    out=$(mount_image "$E2E_REGISTRY/nosuch:latest" -- expect-error)
    check_match "the error says the image is not there" "not found|no such|NoSuchObject" "$out"
    check "nothing was pulled" "" "$(sc image list --noheading 2>/dev/null | grep -c nosuch | sed 's/^0$//')"
}

@test "a second mount of a directory that another mount uses is undefined, and does not hurt the engine" {
    mkdir -p "$WORKDIR/shared" "$WORKDIR/at2"
    # (the kernel only logs it: what the two mounts show of each other is
    # not promised, and neither mount is refused here)
    out=$(mount_image "$IMAGE" --writable "$WORKDIR/shared" -- write /one 1 \
        shell "python3 -I '$E2E_DIR/image_mount.py' '$ESOCK' '$IMAGE' '$WORKDIR/at2' --writable '$WORKDIR/shared' -- write /two 2 >&2" \
        ls /)
    check_match "both are made" "one" "$out"
    check "the engine answers" 0 "$(sc image list > /dev/null 2>&1; echo $?)"
}

@test "an image that is removed and collected while it is mounted is still read" {
    out=$(mount_image "$IMAGE" -- ls / \
        shell "'$SH' --socket '$ESOCK' image rm -f '$IMAGE' && '$SH' --socket '$ESOCK' system gc" \
        cat /etc/os-release ls /usr/lib cat /etc/passwd)
    check_match "the files are read after the collection" "^NAME=" "$out"
    check_match "and the ones of a directory never read before" "^root:" "$out"
    check "the image is gone" 0 "$(sc image list --noheading 2> /dev/null | grep -c alpine)"
}
