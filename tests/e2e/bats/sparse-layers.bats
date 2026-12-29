# SPDX-License-Identifier: Apache-2.0
# A layer with a big sparse file: commit, a build step, push and the pull of
# what was pushed read only the data of the file (the engine's `rchar` of
# /proc is what it read, the zeros of holes it was handed included), and the
# file is sparse in the store (du against stat).  Rootless and as root.
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/sparse-layers.bats

load helpers

SIZE=$((4 << 30))

setup_file () {
    e2e_need_registry "$E2E_REGISTRY"
    export BINARIES="sh truncate stat head tail"
    e2e_setup_file
    printf '[[registry]]\nlocation = "%s"\ninsecure = true\n' "$E2E_REGISTRY" > "$WORKDIR/registries.conf"
    export VELARX_REGISTRIES_CONF=$WORKDIR/registries.conf
    export REPO=$E2E_REGISTRY/velarx-e2e/sparse-layers-$$
    e2e_start_daemon
    e2e_make_image
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    sc rm -f -a > /dev/null 2>&1
    e2e_teardown_file
}

# read_bytes: what the engine read so far.
read_bytes () {
    awk '$1 == "rchar:" { print $2 }' "/proc/$(cat "$WORKDIR/daemon.pid")/io"
}

# holes_not_read CMD...: CMD, during which the engine read less than a
# quarter of the file.
holes_not_read () {
    local before after
    before=$(read_bytes)
    "$@" || e2e_die "$* failed"
    after=$(read_bytes)
    [ $((after - before)) -lt $((SIZE / 4)) ] ||
        e2e_die "$*: the engine read $((after - before)) bytes"
}

# the_store_is_sparse: every file of the store with the size of the big one
# has as few blocks as its data.
the_store_is_sparse () {
    local f found=0
    while read -r f; do
        found=1
        [ "$(du -k "$f" | cut -f1)" -lt 1024 ] ||
            e2e_die "$f: $(stat -c %s "$f") bytes in $(du -k "$f" | cut -f1) KiB"
    done < <(find "$XDG_DATA_HOME/velarx" -type f -size +1G)
    [ "$found" = 1 ] || e2e_die "no big file in the store"
}

# the_content IMAGE FILE: its size and ends, as a container sees them.
the_content () {
    run sc run --rm --network none "$1" sh -c "stat -c %s $2; head -c 4 $2; echo; tail -c 4 $2"
    check "[ $status = 0 ]"
    check_match "the content of $2" "^$((SIZE + 4))"$'\n'"head"$'\n'"tail\$" "$output"
}

@test "commit of a container with a sparse file reads its data only" {
    sc run --network none --name x "$IMG" sh -c "printf head > /f && truncate -s $SIZE /f && printf tail >> /f"
    holes_not_read sc commit x localhost/committed:1
    the_store_is_sparse
    the_content localhost/committed:1 /f
}

@test "a build step with a sparse file reads its data only" {
    mkdir -p "$WORKDIR/ctx"
    printf 'FROM %s\nRUN printf head > /g && truncate -s %s /g && printf tail >> /g\n' \
        "$IMG" "$SIZE" > "$WORKDIR/ctx/Containerfile"
    holes_not_read sc build --network none -t localhost/built:1 "$WORKDIR/ctx"
    the_content localhost/built:1 /g
}

@test "push reads the data only, and the pull makes a sparse file" {
    holes_not_read sc push --tls-verify=false localhost/committed:1 "$REPO:1"
    sc rm -f -a > /dev/null
    sc rmi -a -f > /dev/null
    check "[ -z \"\$(find '$XDG_DATA_HOME/velarx' -type f -size +1G)\" ]"
    sc pull --tls-verify=false "$REPO:1" > /dev/null
    the_store_is_sparse
    the_content "$REPO:1" /f
}
