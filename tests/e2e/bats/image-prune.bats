# SPDX-License-Identifier: Apache-2.0
# `image prune` and its filters: the dangling images (those with no name, and
# no image built on them) go by default, `dangling=BOOL` chooses them whatever
# `-a` says, `label`, `label!` and `until` narrow the choice, and a filter
# that is not one is refused before anything is removed.  Rootless, no
# registry: the images are imported.
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/image-prune.bats

load helpers

setup_file () {
    e2e_setup_file
    e2e_start_daemon
    export CTX=$WORKDIR/ctx
    mkdir -p "$CTX"
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    e2e_teardown_file
}

# (every test starts with an empty store)
teardown () {
    sc image prune -a -f > /dev/null 2>&1
    return 0
}

# mk [NAME [KEY=VALUE]]: a new image (a file of its own in its layer) named
# NAME, with the label; with no NAME it has none.
mk () {
    local name=${1:-} label=${2:-} d=$WORKDIR/mk.$RANDOM$RANDOM
    mkdir -p "$d"
    echo "$RANDOM$RANDOM$RANDOM" > "$d/f"
    tar -C "$d" -cf "$d.tar" f
    sc image import ${label:+--change "LABEL $label"} -q "$d.tar" ${name:+"$name"} > /dev/null
}

# left: what the store has, sorted: the names, <none>:<none> for an image with
# none
left () {
    sc image list -a --format '{{.Repository}}:{{.Tag}}' 2>&1 | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//'
}

@test "the default prune removes an image with no name and keeps a named one" {
    mk localhost/a:1
    mk
    sc image prune -f > /dev/null
    check "the image with no name is gone" "localhost/a:1" "$(left)"
}

@test "dangling=true takes the images with no name, with and without -a" {
    for all in "" -a; do
        mk localhost/a:1
        mk
        sc image prune -f $all --filter dangling=true > /dev/null
        check "dangling=true ${all:-without -a}" "localhost/a:1" "$(left)"
        sc image prune -a -f > /dev/null
    done
}

@test "dangling=false takes the named images and keeps the others, with and without -a" {
    for all in "" -a; do
        mk localhost/a:1
        mk
        sc image prune -f $all --filter dangling=false > /dev/null
        check "dangling=false ${all:-without -a}" "<none>:<none>" "$(left)"
        sc image prune -a -f > /dev/null
    done
}

@test "the question before a prune says what a dangling filter takes" {
    mk localhost/a:1
    out=$(echo n | sc image prune --filter dangling=false 2>&1)
    check_match "dangling=false" "removes the unused images the dangling filter selects" "$out"
    check "nothing is removed without a yes" "localhost/a:1" "$(left)"
}

@test "-a takes every image no container uses" {
    mk localhost/a:1
    mk
    sc image prune -f -a > /dev/null
    check "nothing is left" "" "$(left)"
}

@test "label and label! choose among the images" {
    mk localhost/a:1 k=v
    mk localhost/b:1 k=w
    mk localhost/c:1
    sc image prune -f -a --filter label=k=v > /dev/null
    check "label=k=v" "localhost/b:1 localhost/c:1" "$(left)"
    sc image prune -f -a --filter label=k > /dev/null
    check "label=k" "localhost/c:1" "$(left)"
    mk localhost/d:1 k=v
    sc image prune -f -a --filter 'label!=k' > /dev/null
    check "label!=k keeps the one that has it" "localhost/d:1" "$(left)"
}

@test "an empty label value is any value" {
    mk localhost/a:1 k=v
    mk localhost/b:1
    sc image prune -f -a --filter 'label!=k=' > /dev/null
    check "label!=k= keeps the one that has k" "localhost/a:1" "$(left)"
    sc image prune -f -a --filter label=k= > /dev/null
    check "label=k= takes it" "" "$(left)"
}

@test "until takes the images made before the time" {
    mk localhost/a:1
    sc image prune -f -a --filter until=1 > /dev/null
    check "until a time long ago" "localhost/a:1" "$(left)"
    sc image prune -f -a --filter "until=$(($(date +%s) + 3600))" > /dev/null
    check "until a time to come" "" "$(left)"
}

@test "an invalid filter is refused and nothing is removed" {
    mk localhost/a:1
    mk
    for f in dangling=x dangling=true,false bogus bogus= label2=x; do
        out=$(sc image prune -f -a --filter "$f" 2>&1)
        check "$f fails" 125 $?
        check_match "$f is named" "invalid filter" "$out"
        check "$f removed nothing" "<none>:<none> localhost/a:1" "$(left)"
    done
    out=$(sc image prune -f -a --filter dangling=true --filter dangling=false 2>&1)
    check "both values fail" 125 $?
    check_match "both values: the reason" "both values" "$out"
    check "both values removed nothing" "<none>:<none> localhost/a:1" "$(left)"
}

# The image of the first RUN step of a build has no name and the image built
# on it: it is not dangling while that image is there, and goes with it.
@test "an image a build is made on is dangling only when its child goes" {
    e2e_make_image
    printf 'FROM %s\nRUN echo a > /a\nRUN echo b > /b\n' "$IMG" > "$CTX/Containerfile"
    sc build -q -t localhost/built:1 "$CTX" > /dev/null
    check "the build" 0 $?
    check "the intermediate image is there" "<none>:<none> localhost/built:1 localhost/e2e-base:1" "$(left)"
    sc image prune -f > /dev/null
    check "the default prune keeps it" "<none>:<none> localhost/built:1 localhost/e2e-base:1" "$(left)"
    sc image prune -f --filter dangling=true > /dev/null
    check "dangling=true keeps it" "<none>:<none> localhost/built:1 localhost/e2e-base:1" "$(left)"
    sc image prune -f --filter dangling=false > /dev/null
    check "dangling=false takes the named ones and then it" "" "$(left)"
}

@test "the default prune takes the intermediate image of a build once its child is removed" {
    e2e_make_image
    printf 'FROM %s\nRUN echo a > /a\nRUN echo b > /b\n' "$IMG" > "$CTX/Containerfile"
    sc build -q -t localhost/built:1 "$CTX" > /dev/null
    sc image rm localhost/built:1 > /dev/null
    sc image prune -f > /dev/null
    check "the intermediate image went" "localhost/e2e-base:1" "$(left)"
}
