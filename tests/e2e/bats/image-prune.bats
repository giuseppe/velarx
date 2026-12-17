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
    for f in dangling=x dangling=true,false bogus bogus= until=x until=-5 \
        until=2024-02-31T00:00:00Z; do
        out=$(sc image prune -f -a --filter "$f" 2>&1)
        check "$f fails" 125 $?
        check_match "$f is named" "invalid filter" "$out"
        check "$f removed nothing" "<none>:<none> localhost/a:1" "$(left)"
    done
    out=$(sc image prune -f -a --filter dangling=true --filter dangling=false 2>&1)
    check "both values fail" 125 $?
    check_match "both values: the reason" "both values" "$out"
    check "both values removed nothing" "<none>:<none> localhost/a:1" "$(left)"
    out=$(sc image prune -f -a --filter until=2020-01-01 --filter until=1s 2>&1)
    check "until twice fails" 125 $?
    check_match "until twice: the reason" "given twice" "$out"
    check "until twice removed nothing" "<none>:<none> localhost/a:1" "$(left)"
}

# a known filter with no value is refused, not dropped (it would select all)
@test "a filter of a prune with no value is refused through the engine" {
    command -v varlinkctl > /dev/null || skip "varlinkctl is missing"
    mk localhost/a:1
    for key in dangling until; do
        out=$(varlinkctl --json=short --more call "unix:$ESOCK" org.velarx.Engine.ImagePrune \
            "{\"all\":true,\"filters\":[{\"key\":\"$key\",\"values\":[]}]}" 2>&1)
        check "$key with no value fails" 1 $?
        check_match "$key with no value: the reason" "no value" "$out"
        check "$key with no value removed nothing" "localhost/a:1" "$(left)"
    done
}

# the times of `until` are those of the other commands (podman's)
@test "until takes a date and seconds with a fraction, as podman does" {
    mk localhost/a:1
    sc image prune -f -a --filter until=2020-01-01 > /dev/null
    check "a date long ago" "localhost/a:1" "$(left)"
    sc image prune -f -a --filter until=1.5 > /dev/null
    check "seconds with a fraction" "localhost/a:1" "$(left)"
    sc image prune -f -a --filter until= > /dev/null
    check "empty: the epoch" "localhost/a:1" "$(left)"
    sc image prune -f -a --filter "until=$(date -d '+1 day' +%F)" > /dev/null
    check "a date to come" "" "$(left)"
}

# `system prune` refuses what its image prune would refuse before it removes
# anything, and takes the same times
@test "system prune takes the times of until and fails before it removes anything" {
    mk
    sc pod create --infra=false --name prunepod > /dev/null
    for u in x -5; do
        out=$(sc system prune -f --filter "until=$u" 2>&1)
        check "until=$u fails" 125 $?
        check "until=$u removed no pod" 0 "$(sc pod exists prunepod; echo $?)"
        check "until=$u removed no image" "<none>:<none>" "$(left)"
    done
    out=$(sc system prune -f --filter until=1.5 --filter until=2.5 2>&1)
    check "until twice fails" 125 $?
    check "until twice removed no pod" 0 "$(sc pod exists prunepod; echo $?)"
    for u in 2020-01-01 1700000000.5 ""; do
        sc system prune -f --filter "until=$u" > /dev/null 2>&1
        check "until=$u is taken" 0 $?
        check "until=$u removed no image: it is newer" "<none>:<none>" "$(left)"
    done
    sc system prune -f --filter "until=$(date -d '+1 day' +%F)" > /dev/null
    check "a date to come takes the pod" 1 "$(sc pod exists prunepod; echo $?)"
    check "and the image" "" "$(left)"
}

# the removals of an image prune and of a system prune are the same events
@test "image prune and system prune emit the events of the images they remove" {
    local id
    for how in "image prune" "system prune"; do
        mk
        id=$(sc image list -q | head -1)
        sc $how -f > /dev/null
        check "$how removed it" "" "$(left)"
        out=$(sc events --stream=false --since 1m --filter type=image --filter event=remove \
            --format '{{.ID}}' 2>&1)
        check_match "$how: the event of the removal" "${id:0:12}" "$out"
        sc image prune -a -f > /dev/null
    done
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

# lists: a manifest list with no name (its name went to another list, which
# has it: `localhost/named:1`).  Sets $unnamed to its ID.
lists () {
    unnamed=$(sc manifest create localhost/gone:1)
    local named
    named=$(sc manifest create localhost/named:1)
    sc image tag "$named" localhost/gone:1 > /dev/null
    sc image tag "$named" localhost/named:2 > /dev/null
}
# has ID...: the lists of these IDs that are there, as `y` or `n`
has () { local i; for i in "$@"; do sc manifest exists "$i" > /dev/null 2>&1 && printf y || printf n; done; }

@test "the default prune takes a manifest list with no name and keeps a named one" {
    lists
    sc image prune -f > /dev/null
    check "the list with no name is gone, the named one stays" "ny" "$(has "$unnamed" localhost/named:1)"
}

@test "dangling=false takes a named manifest list and keeps one with no name" {
    lists
    sc image prune -f --filter dangling=false > /dev/null
    check "the named list is gone, the other stays" "yn" "$(has "$unnamed" localhost/named:1)"
}

@test "dangling=true takes a manifest list with no name, with -a too" {
    for all in "" -a; do
        lists
        sc image prune -f $all --filter dangling=true > /dev/null
        check "dangling=true ${all:-without -a}" "ny" "$(has "$unnamed" localhost/named:1)"
        sc image prune -f -a > /dev/null
    done
}

@test "a manifest list has no labels: label does not take it, label! does" {
    lists
    sc image prune -f -a --filter label=k > /dev/null
    check "label=k takes no list" "yy" "$(has "$unnamed" localhost/named:1)"
    sc image prune -f --filter 'label!=k' > /dev/null
    check "label!=k takes the list with no name" "ny" "$(has "$unnamed" localhost/named:1)"
}

@test "a manifest list that was given a name is kept" {
    lists
    sc image tag "$unnamed" localhost/again:1 > /dev/null
    sc image prune -f > /dev/null
    check "the list is kept" "yy" "$(has "$unnamed" localhost/named:1)"
}
