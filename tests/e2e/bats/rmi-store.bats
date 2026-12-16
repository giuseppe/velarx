# SPDX-License-Identifier: Apache-2.0
# End to end tests of what the removal of an image leaves in the store: its
# layer images go with it, and a prune gives back the pages of the rows the
# removal freed.  Run it as an ordinary user for the rootless daemon, or as
# root.

load helpers
load run_lib

setup_file () {
    run_setup_file
}

teardown_file () {
    run_teardown_file
}

# (a test that fails does not leave its pull to the next)
teardown () {
    [ -z "${holder:-}" ] || { kill "$holder"; wait "$holder"; } 2> /dev/null
    holder=
    run_test_teardown
}

# objects: how many files the store holds.
objects () {
    find "$XDG_DATA_HOME/velarx/composefs/objects" -type f 2> /dev/null | wc -l
}

# layer_images: how many images of layers the store holds.
layer_images () {
    find "$XDG_DATA_HOME/velarx" -name 'layer-*.erofs' 2> /dev/null | wc -l
}

# db_bytes: the size of the database with its log.
db_bytes () {
    local total=0 f
    for f in "$XDG_DATA_HOME"/velarx/db.sqlite*; do
        [ -e "$f" ] && total=$((total + $(stat -c %s "$f")))
    done
    echo "$total"
}

@test "the removal of an image leaves its layer images out of the store, a prune shrinks the database" {
    # (an image of many files, pushed and removed: pulled again, its layer
    # is one of the registry's, with an image of its own and many rows)
    local ref=$E2E_REGISTRY/velarx-e2e/rmi-store:many small pulled ctx=$WORKDIR/many
    mkdir -p "$ctx"
    printf 'FROM %s\nRUN mkdir /many && cd /many && seq 20000 | xargs touch\n' "$IMAGE" > "$ctx/Containerfile"
    sh_ build --network none -t localhost/rmi-store:many "$ctx" > "$WORKDIR/many.log" 2>&1 || { cat "$WORKDIR/many.log"; e2e_die "build"; }
    sh_ image push --tls-verify=false --compression-format zstd:chunked localhost/rmi-store:many "$ref" > /dev/null 2>&1 || e2e_die "push"
    sh_ image rm localhost/rmi-store:many > /dev/null 2>&1 || e2e_die "rm of the built image"
    sh_ system prune -f > /dev/null 2>&1
    small=$(layer_images) before=$(db_bytes)
    sh_ image pull --tls-verify=false "$ref" > /dev/null 2>&1
    check "the image is pulled" 0 $?
    check "its layer has an image" 1 "$([ "$(layer_images)" -gt "$small" ] && echo 1)"
    pulled=$(db_bytes)
    sh_ image rm "$ref" > /dev/null 2>&1
    check "the image is removed" 0 $?
    check "rmi leaves no layer image of it in the store" "$small" "$(layer_images)"
    sh_ system prune -f > /dev/null 2>&1
    check "system prune" 0 $?
    # (at least half of what the pull added)
    check "the prune gives back the pages of its rows ($before bytes before the pull, $pulled after, $(db_bytes) now)" 1 \
          "$([ "$(db_bytes)" -lt $(((before + pulled) / 2)) ] && echo 1)"
}

@test "rmi of every image leaves no layer image before any gc, and the store is consistent" {
    local ref
    for ref in "$IMAGE" "$E2E_REGISTRY/e2e/alpine:gzip" "$E2E_REGISTRY/e2e/alpine:pushed"; do
        sh_ image pull --tls-verify=false "$ref" > /dev/null 2>&1
        check "pull of $ref" 0 $?
    done
    check "the pulled layers have images" 1 "$([ "$(layer_images)" -gt 0 ] && echo 1)"
    sh_ image rm -af > /dev/null 2>&1
    check "rmi -af" 0 $?
    check "no layer image is left" 0 "$(layer_images)"
    sh_ system check > /dev/null 2>&1
    check "system check" 0 $?
}

# A pull in progress keeps the files of the store it counts on (it pinned
# them in its hold), and no others: an image removed meanwhile gives its
# other files back at once.  The pull is its hold, as the collection sees
# it: a directory of the staging that a process holds locked shared.
@test "a pull in progress keeps the files it pinned, the others are freed" {
    local store=$XDG_DATA_HOME/velarx ref=$E2E_REGISTRY/e2e/alpine:gzip rel hex alg
    sh_ image rm -af > /dev/null 2>&1
    sh_ system prune -af > /dev/null 2>&1
    none=$(objects)
    sh_ image pull --tls-verify=false "$ref" > /dev/null 2>&1
    check "pull of $ref" 0 $?
    check "the image has files" 1 "$([ "$(objects)" -gt $((none + 1)) ] && echo 1)"
    rel=$(cd "$store/composefs/objects" && find . -type f | head -1)
    hex=$(echo "$rel" | tr -d './')
    alg=sha256
    [ ${#hex} -eq 128 ] && alg=sha512
    mkdir -p "$store/staging/pull-0e2e"
    printf 'file fsverity-%s-12:%s\n' "$alg" "$hex" > "$store/staging/pull-0e2e/pins"
    rm -f "$WORKDIR/held"
    mkfifo "$WORKDIR/held"
    sh -c 'exec 9< "$1" && flock -s 9 && echo > "$2" && exec sleep 600' _ \
        "$store/staging/pull-0e2e" "$WORKDIR/held" 3>&- &
    holder=$!
    read -r _ < "$WORKDIR/held"
    sh_ image rm "$ref" > /dev/null 2>&1
    check "rmi during the pull" 0 $?
    check "rmi frees the files the pull did not pin" $((none + 1)) "$(objects)"
    check "the pinned file stays" 1 "$([ -f "$store/composefs/objects/$rel" ] && echo 1)"
    sh_ system prune -af > /dev/null 2>&1
    check "system prune during the pull keeps it" $((none + 1)) "$(objects)"
    kill "$holder"
    wait "$holder" 2> /dev/null
    holder=
    sh_ system prune -f > /dev/null 2>&1
    check "the pull is over: a prune frees it" "$none" "$(objects)"
}
