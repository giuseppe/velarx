# SPDX-License-Identifier: Apache-2.0
# Layers that few writers make, as podman takes them: names that are not
# UTF-8, a time before 1970 in base 256, names with `..` (confined to the
# root of the image), a whiteout of a dot file, and foreign layers, pulled
# from the URLs of their descriptors.  The images are served by
# edge_images.py over the alpine of $E2E_REGISTRY.  Rootless and as root.
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/image-edge.bats

load helpers

setup_file () {
    command -v python3 > /dev/null || skip "no python3"
    e2e_need_registry "$E2E_REGISTRY"
    e2e_setup_file
    mkfifo "$WORKDIR/port"
    python3 -I "$E2E_DIR/edge_images.py" "$E2E_REGISTRY" "$WORKDIR" > "$WORKDIR/port" 3>&- &
    echo $! > "$WORKDIR/server.pid"
    # (blocks until the server listens; an end of file if it could not)
    read -r port < "$WORKDIR/port" || e2e_fail_with "the server of the images does not start"
    export EDGE=127.0.0.1:$port
    export E2E_PUSHED=$E2E_REGISTRY/velarx-e2e/image-edge-$$
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    "$SH" rm -f -a > /dev/null 2>&1
    kill "$(cat "$WORKDIR/server.pid" 2> /dev/null)" 2> /dev/null
    e2e_teardown_file
}

pull () { "$SH" image pull -q --tls-verify=false "$EDGE/edge/$1"; }

in_image () { "$SH" run --rm --network none "$1" sh -c "$2"; }

# what a container sees of the image of edge/names, names in bytes
NAMES='cd /n || exit 1
b=$(printf "nonutf-\377\376"); l=$(printf "l\376"); d=$(printf "d\351")
cat "$b"; echo
[ "$(readlink "$l")" = "$b" ] && cat "$l"; echo
cat "$(printf "g%.0s" $(seq 150))$(printf "\375")"; echo
readlink far | tr -d z | od -An -tx1 | tr -d " "
cat "$d/in"; echo
ls | grep -c .'
NAMES_SEEN=$'ff\nff\nlong\n74fd0a\nin\n5'

@test "names that are not UTF-8 are kept" {
    pull names
    check "what a container sees" "$NAMES_SEEN" "$(in_image "$EDGE/edge/names" "$NAMES")"
}

@test "names that are not UTF-8 are kept by export, commit, diff and push" {
    pull names
    "$SH" create --name x --network none "$EDGE/edge/names" true
    "$SH" export -o "$WORKDIR/x.tar" x
    check "export" ff "$(python3 -I -c '
import sys, tarfile
t = tarfile.open(sys.argv[1], errors="surrogateescape")
f = t.extractfile(t.getmember(b"n/nonutf-\xff\xfe".decode("utf-8", "surrogateescape"))).read()
print(f.decode())' "$WORKDIR/x.tar")"
    "$SH" rm x
    "$SH" run --name y --network none "$EDGE/edge/names" sh -c 'cp "n/$(printf "nonutf-\377\376")" "n/$(printf "new-\200")"'
    check "diff lists it" 1 "$("$SH" diff y | grep -c '^A /n/new-')"
    "$SH" commit y localhost/names:committed
    check "commit" ff "$(in_image localhost/names:committed 'cat "/n/$(printf "new-\200")"')"
    "$SH" rm y
    for format in gzip zstd:chunked; do
        "$SH" image push -q --tls-verify=false --compression-format "$format" localhost/names:committed "$E2E_PUSHED:names"
        "$SH" image rm -f localhost/names:committed "$EDGE/edge/names" > /dev/null
        "$SH" image pull -q --tls-verify=false "$E2E_PUSHED:names"
        check "pushed with $format and pulled" "${NAMES_SEEN%5}6" "$(in_image "$E2E_PUSHED:names" "$NAMES")"
        "$SH" image tag "$E2E_PUSHED:names" localhost/names:committed
        "$SH" image untag "$E2E_PUSHED:names"
    done
}

@test "a time before 1970 in base 256 is kept" {
    pull oldtime
    check "the time" -1000 "$(in_image "$EDGE/edge/oldtime" 'stat -c %Y /n/old')"
}

@test "names and hard link targets with .. stay in the root of the image" {
    pull dotdot
    check "confined" "up esc esc2 one two gitme t t" "$(in_image "$EDGE/edge/dotdot" \
        'echo $(for f in p/up esc esc2 victim/dotdot victim/slash-dotdot ..gitme h t; do cat "/$f"; echo; done)')"
    check "a link to a link stays one" ../../../../etc "$(in_image "$EDGE/edge/dotdot" 'readlink /hout')"
}

@test "a whiteout of a dot file" {
    pull whiteout
    check "the dot file is gone" kept "$(in_image "$EDGE/edge/whiteout" 'ls -A /w')"
}

@test "a foreign layer is pulled from a URL of its descriptor" {
    pull foreign
    check "its content" foreign "$(in_image "$EDGE/edge/foreign" 'cat /from-foreign')"
}

@test "a foreign layer without a URL of http is asked of the registry" {
    pull file
    check "its content" file "$(in_image "$EDGE/edge/file" 'cat /from-file')"
}

@test "a foreign layer that cannot be had is an error that says why" {
    run pull badsum
    check "other bytes at the URL" 125 "$status"
    check_match "...by their digest" "digest" "$output"
    # (as podman: the registry has the blob, but is not asked for it)
    run pull gone
    check "nothing at the URL" 125 "$status"
    check_match "...saying so" "failed fetching external blob from all urls" "$output"
    for i in lost nourl; do
        run pull "$i"
        check "$i: not in the registry either" 125 "$status"
        check_match "$i: ...saying so" "404" "$output"
    done
    for i in badsum gone lost nourl; do
        run "$SH" image exists "$EDGE/edge/$i"
        check "no image $i" 1 "$status"
    done
}
