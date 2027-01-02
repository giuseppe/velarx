# SPDX-License-Identifier: Apache-2.0
# What `velarx build` remembers of the files of a context between builds:
# a rebuild has the files as they are now, one changed in place with the
# same size and the time of its content set back too, and its images are
# those of a build that remembers nothing.  A large file (above 256 KiB) is
# one the commit of the layer is told of.  No registry: the base is an image
# of host binaries.

load helpers

setup_file () {
    e2e_setup_file
    e2e_start_daemon
    BINARIES="sh cat sha256sum" e2e_make_image
    export CTX=$WORKDIR/ctx
    mkdir -p "$CTX/data/sub"
    printf 'FROM %s\nCOPY data /data\n' "$IMG" > "$CTX/Containerfile"
    head -c 1500000 /dev/urandom > "$CTX/data/big"
    head -c 700000 /dev/urandom > "$CTX/data/sub/other"
    echo one > "$CTX/data/small"
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    e2e_teardown_file
}

# The files whose times are within two seconds of now are not remembered:
# wait until those of the context are older than that.
settle () {
    python3 -I -c '
import os, sys, time
newest = max(max(s.st_mtime, s.st_ctime) for d, _, fs in os.walk(sys.argv[1])
             for s in (os.lstat(os.path.join(d, f)) for f in fs))
time.sleep(max(0, newest + 2.05 - time.time()))' "$CTX"
}

# build NAME [OPTIONS]: build the context as localhost/cc:NAME and print the
# digest of its manifest
build () {
    local name=localhost/cc:$1
    shift
    sc build --timestamp 0 "$@" -t "$name" "$CTX" > "$WORKDIR/build.log" 2>&1 || {
        cat "$WORKDIR/build.log" >&2
        return 1
    }
    sc image inspect --format '{{.Digest}}' "$name"
}

# the image localhost/cc:NAME has the files of the context
has_context () {
    local f
    for f in big sub/other small; do
        check_match "/data/$f" \
            "^$(sha256sum < "$CTX/data/$f" | cut -d' ' -f1) " \
            "$(sc run --rm "localhost/cc:$1" sha256sum "/data/$f")"
    done
}

# what a build that remembers nothing makes of the context
fresh () {
    local kept name=$1
    shift
    kept=$(find "$WORKDIR" -type d -name context-files)
    mv "$kept" "$WORKDIR/kept"
    build "$name" --no-cache "$@"
    rm -rf "$kept"
    mv "$WORKDIR/kept" "$kept"
}

@test "the files of a context are remembered and a rebuild is the same image" {
    settle
    first=$(build a)
    kept=$(find "$WORKDIR" -type d -name context-files)
    [ -n "$kept" ] && [ -n "$(ls "$kept")" ]
    check "the manifest" "$first" "$(build b)"
    check "the manifest" "$first" "$(build c --no-cache)"
    check "the manifest" "$first" "$(fresh d)"
    has_context c
}

@test "a rebuild after one file changed has it, and the large files as they were" {
    echo two > "$CTX/data/small"
    settle
    changed=$(build e)
    has_context e
    check "the manifest" "$changed" "$(fresh f)"
    # the large file changed, and the small one not
    head -c 1500000 /dev/urandom > "$CTX/data/big"
    settle
    changed=$(build g)
    has_context g
    check "the manifest" "$changed" "$(fresh h)"
}

@test "a file changed in place with its size and the time of its content is seen" {
    settle
    before=$(build i)
    touch -r "$CTX/data/big" "$WORKDIR/times"
    printf 'changed' | dd of="$CTX/data/big" bs=1 seek=1000 conv=notrunc status=none
    touch -r "$WORKDIR/times" "$CTX/data/big"
    check size 1500000 "$(stat -c %s "$CTX/data/big")"
    check time "$(stat -c %Y "$WORKDIR/times")" "$(stat -c %Y "$CTX/data/big")"
    # (within the horizon still, then settled)
    after=$(build j)
    [ "$after" != "$before" ]
    has_context j
    settle
    check "the manifest" "$after" "$(build k)"
    check "the manifest" "$after" "$(fresh l)"
}

# the file PATH of the image localhost/cc:NAME is the file SOURCE
has_file () {
    check_match "$2" "^$(sha256sum < "$3" | cut -d' ' -f1) " \
        "$(sc run --rm "localhost/cc:$1" sha256sum "$2")"
}

@test "ADD, several sources and replaced files make the images of a build that remembers nothing" {
    mkdir -p "$CTX/two" "$WORKDIR/ar"
    # (of the sizes of the files they replace)
    head -c 1500000 /dev/urandom > "$CTX/two/big"
    head -c 1500000 /dev/urandom > "$WORKDIR/ar/big"
    tar -C "$WORKDIR/ar" -cf "$CTX/over.tar" big
    cat > "$CTX/Containerfile.multi" <<EOF
FROM $IMG
ADD data/big data/sub/other /added/
COPY <<doc data/big /mixed/
text
doc
COPY data/big two/big data/sub/other /over/
ADD data/big over.tar /unpacked/
EOF
    local f="$CTX/Containerfile.multi"
    settle
    # (the first learns what the second, which runs every step too, is told)
    first=$(build m --no-cache -f "$f")
    check "the manifest" "$first" "$(build n --no-cache -f "$f")"
    check "the manifest" "$first" "$(fresh o -f "$f")"
    has_file n /added/big "$CTX/data/big"
    has_file n /added/other "$CTX/data/sub/other"
    has_file n /mixed/big "$CTX/data/big"
    has_file n /over/big "$CTX/two/big"
    has_file n /over/other "$CTX/data/sub/other"
    has_file n /unpacked/big "$WORKDIR/ar/big"
}

# (the engine's BuildCachePrune, as its BuildPrune, which POST /build/prune
# is, removes them with the cache mounts)
@test "a prune of the build cache removes what is remembered of the contexts" {
    settle
    build p > /dev/null
    kept=$(find "$WORKDIR" -type d -name context-files)
    [ -n "$(ls "$kept")" ]
    sc image prune --build-cache -f > /dev/null
    [ ! -e "$kept" ]
}
