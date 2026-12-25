# SPDX-License-Identifier: Apache-2.0
# The policy of a lazy pull, `--lazy[=POLICY]`: a bare `--lazy` is
# `progressive` (the files a container reads, and the engine service fetches
# the rest in the background), `on-demand` fetches the files a container
# reads and nothing else (no completion in the background, ever, until a
# command asks for the whole image), `full` is the whole image, as without
# the flag; an unknown policy or option is refused.  The service completes
# in the background here (`[pull] lazy_completers` is not 0) and the window
# of files that follow a missed one is at its default: an on-demand pull
# fetches the files a container reads and no other (no start set, no program
# ahead of the start, no window).
#
#   VELARX_BINDIR=target/debug E2E_IMAGE=image bats tests/e2e/bats/lazy-policy.bats

load helpers


setup_file () {
    command -v curl > /dev/null || skip "no curl"
    command -v flock > /dev/null || skip "no flock"
    command -v sqlite3 > /dev/null || skip "no sqlite3"
    e2e_need_registry "$E2E_REGISTRY"
    e2e_setup_file
    mkdir -p "$XDG_DATA_HOME"
    printf '[[registry]]\nlocation = "%s"\ninsecure = true\n' "$E2E_REGISTRY" > "$WORKDIR/registries.conf"
    export VELARX_REGISTRIES_CONF=$WORKDIR/registries.conf
    cat > "$WORKDIR/sh.toml" <<EOF
[engine]
socket = "$WORKDIR/sh.sock"
[server]
socket = "$WORKDIR/sh.sock"
state_dir = "$WORKDIR/state"
root_dir = "$WORKDIR/root"
[storage]
root = "$WORKDIR/store"
[pull]
EOF
    export IMAGE=${E2E_IMAGE:-$E2E_REGISTRY/alpine:chunked}
    start_daemon

    # Only the layers whose TOCs give the fs-verity digests of their files,
    # which the layer writer gives and containers/storage does not, stay lazy
    # (the others are refused): the image is pushed again by velarx
    # (gzip, and back as zstd:chunked), then the store starts empty.
    if [ -z "${LAZY_IMAGE_SEALED:-}" ]; then
        local sealed=$E2E_REGISTRY/velarx-e2e/lazy-complete-$$
        { sh_ image pull --tls-verify=false "$IMAGE" &&
          sh_ image push --tls-verify=false --compression-format gzip "$IMAGE" "$sealed:gzip" &&
          sh_ image pull --tls-verify=false "$sealed:gzip" &&
          sh_ image push --tls-verify=false --compression-format zstd:chunked "$sealed:gzip" "$sealed:zstd"
        } > "$WORKDIR/seal.log" 2>&1 || { echo "cannot make the image"; cat "$WORKDIR/seal.log"; exit 1; }
        IMAGE=$sealed:zstd
        # (another image of the same layer, with one of its own that has
        # a file of it again)
        printf 'FROM %s\nRUN cp /bin/busybox /busybox-again\n' "$sealed:gzip" > "$WORKDIR/Containerfile"
        { sh_ build -t "$sealed-shared:gzip" -f "$WORKDIR/Containerfile" "$WORKDIR" &&
          sh_ image push --tls-verify=false --compression-format zstd:chunked "$sealed-shared:gzip" "$sealed-shared:zstd"
        } > "$WORKDIR/shared.log" 2>&1 || { echo "cannot make the second image"; cat "$WORKDIR/shared.log"; exit 1; }
        SHARED=$sealed-shared:zstd
        fresh_store
    fi
    echo "IMAGE=$IMAGE" > "$WORKDIR/vars"
    echo "SHARED=${SHARED:-}" >> "$WORKDIR/vars"
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    DAEMON_PID=$(cat "$WORKDIR/daemon.pid" 2> /dev/null)
    local p
    for p in $(cat "$WORKDIR/auth.pids" 2> /dev/null); do kill "$p" 2> /dev/null; done
    . "$E2E_DIR/cleanup.sh"
    e2e_remove_containers "$BIN/velarx" "$WORKDIR/sh.sock"
    stop_daemon
    if [ -z "${E2E_KEEP:-}" ]; then
        findmnt -rn -o TARGET | grep "^$WORKDIR/" | sort -r | while read -r m; do umount -l "$m"; done
    fi
    e2e_teardown_file
}

setup () {
    set +e
    BASE=$WORKDIR/store/staging
    PULLS=$BASE/pulls
    DAEMON_PID=$(cat "$WORKDIR/daemon.pid" 2> /dev/null)
    if [ -f "$WORKDIR/vars" ]; then . "$WORKDIR/vars"; fi
}

start_daemon () {
    # (READY=1 when it serves: no loop of attempts on the socket)
    E2E_SPAWN_LOG=$WORKDIR/sh.log e2e_spawn_ready DAEMON_PID \
        "$BIN/velarx" --config "$WORKDIR/sh.toml" varlink || {
        echo "the daemon does not start"; cat "$WORKDIR/sh.log"; exit 1; }
    echo "$DAEMON_PID" > "$WORKDIR/daemon.pid"
    return 0
}
stop_daemon () {
    kill -INT "$DAEMON_PID" 2> /dev/null
    e2e_wait_exit "$DAEMON_PID" 10
    kill -KILL "$DAEMON_PID" 2> /dev/null || :
    DAEMON_PID=
    rm -f "$WORKDIR/daemon.pid"
}
# a store with nothing in it, the daemon restarted on it
fresh_store () {
    stop_daemon
    e2e_stop_pauses "$WORKDIR/state"
    rm -rf "$WORKDIR/store" "$WORKDIR/root" "$WORKDIR/state"
    start_daemon
}
sh_ () { "$BIN/velarx" --socket "$WORKDIR/sh.sock" "$@"; }

files_in_store () { find "$WORKDIR/store/composefs/objects" -type f 2> /dev/null | wc -l; }
# the objects of the store, by name (their digests): the set of files
objects_in_store () { (cd "$WORKDIR/store/composefs/objects" 2> /dev/null && find . -type f | sort); }
# the files staged in the staging directories of the layers, by name
pool_names () { find "$BASE/layers" -path '*/files/*' -type f -printf '%f\n' 2> /dev/null | sort; }
# the files staged in the staging directories of the layers
files_in_pool () { find "$BASE/layers" -path '*/files/*' -type f 2> /dev/null | wc -l; }
# the layers a lazy pull staged
staged_layers () { find "$BASE/meta" -name layer.json 2> /dev/null | wc -l; }
db () { sqlite3 "file:$WORKDIR/store/db.sqlite?mode=ro" "$1" 2> /dev/null; }
pulls () { sh_ image pulls --format '{{.State}}' 2>&1; }

# whether a process holds the lease of the pull in progress
lease_held () {
    local id
    id=$(sh_ image pulls -q --no-trunc)
    [ -n "$id" ] || { echo no-pull; return; }
    flock -n "$PULLS/$id/lease" true && echo free || echo held
}

# the pull of the policy is a pull in progress, or has completed
waits_for_the_completion () {
    local i
    for i in $(seq 60); do
        [ -z "$(sh_ image pulls -q)" ] && return 0
        sleep 1
    done
    return 1
}

@test "an unknown policy or option is refused and names the policies" {
    local out status
    out=$(sh_ image pull --lazy=bogus --tls-verify=false "$IMAGE" 2>&1) && status=0 || status=$?
    check "the pull is refused" yes "$([ "$status" != 0 ] && echo yes)"
    check_match "it says what the valid policies are" "full, progressive and on-demand" "$out"
    out=$(sh_ image pull --lazy=on-demand:x=1 --tls-verify=false "$IMAGE" 2>&1)
    check_match "an option no policy has is refused" "has no option" "$out"
    out=$(sh_ image pull --lazy=full:a=1,a=2 --tls-verify=false "$IMAGE" 2>&1)
    check_match "a key twice is refused" "given twice" "$out"
    out=$(sh_ container create --lazy=bogus --pull=never "$IMAGE" true 2>&1)
    check_match "so is a run of the policy" "unknown lazy policy" "$out"
    check "nothing was pulled" "" "$(sh_ image pulls -q)"
    check "and nothing is in the store" 0 "$(db 'SELECT count(*) FROM images')"
}

@test "--lazy=full is a pull as without the flag: the image is in the store" {
    local out
    out=$(sh_ image pull --lazy=full --tls-verify=false "$IMAGE" 2>&1)
    check "it pulls" 0 $?
    check "it is no lazy pull" 0 "$(printf '%s\n' "$out" | grep -c 'Pulled (lazy)')"
    check "no pull is in progress" "" "$(sh_ image pulls -q)"
    check "the image is in the store" 1 "$(db 'SELECT count(*) FROM images')"
}

@test "a bare --lazy is progressive: the service fetches the rest in the background" {
    local progressive bare full
    fresh_store
    sh_ image pull --lazy --tls-verify=false "$IMAGE" > /dev/null 2>&1
    check "it is a pull in progress or already complete" 0 $?
    waits_for_the_completion
    check "the pull completes by itself" 0 $?
    check "the image is in the store" 1 "$(db 'SELECT count(*) FROM images')"
    check_match "with its files" "^[1-9][0-9]*$" "$(files_in_store)"
    bare=$(objects_in_store)
    fresh_store
    sh_ image pull --lazy=progressive --tls-verify=false "$IMAGE" > /dev/null 2>&1
    waits_for_the_completion
    check "--lazy=progressive does the same" 1 "$(db 'SELECT count(*) FROM images')"
    progressive=$(objects_in_store)
    fresh_store
    sh_ image pull --lazy=full --tls-verify=false "$IMAGE" > /dev/null 2>&1
    full=$(objects_in_store)
    check_match "the full pull has files" "^[.]/" "$full"
    # every file of the image was requested: the same files as the whole image
    check "a bare --lazy ends with the files of a full pull" "$full" "$bare"
    check "so does --lazy=progressive" "$full" "$progressive"
}

@test "--lazy=on-demand: nothing completes the pull, a container fetches only the files it reads" {
    local out all n0 before added
    fresh_store
    out=$(sh_ image pull --lazy=on-demand --tls-verify=false "$IMAGE" 2>&1)
    check "it pulls" 0 $?
    check_match "it says the files come when read" "never otherwise" "$out"
    check_match "image pulls lists it as on-demand" "^on-demand$" "$(pulls)"
    check "no process completes it: nobody holds its lease" free "$(lease_held)"
    sleep 3
    check "a pull with no container staged no file: no start set, no profile" 0 "$(files_in_pool)"
    # (a container made and not started: the program and its libraries are
    # not fetched ahead of it, as a progressive pull would)
    sh_ container create --lazy=on-demand --network none --name odc "$IMAGE" sleep 600 > /dev/null 2>&1
    check "a container is made on it" 0 $?
    sleep 3
    # (what the engine reads to make it, the user files, is a miss; the
    # program and the libraries are large)
    check "no program was fetched ahead of a container that never ran" 0 \
        "$(find "$BASE/layers" -path '*/files/*' -type f -size +300k | wc -l)"
    sh_ container rm -t 0 -f odc > /dev/null 2>&1
    sh_ container run -d --lazy=on-demand --network none --name od "$IMAGE" sleep 600 > /dev/null 2>&1
    check "a container runs on it" 0 $?
    sleep 3
    n0=$(files_in_pool)
    check_match "its start staged the files it read" "^[1-9][0-9]*$" "$n0"
    before=$(pool_names)
    check_match "it reads a file" "^[0-9]+\.[0-9]+" "$(sh_ container exec od cat /etc/alpine-release 2>&1)"
    sleep 3
    check "only that file was staged: no neighbour, no window" "$((n0 + 1))" "$(files_in_pool)"
    # (the staged files are the ones read: the one more has the bytes read)
    added=$(comm -13 <(printf '%s\n' "$before") <(pool_names))
    check "exactly one file is new" 1 "$(printf '%s\n' "$added" | grep -c .)"
    check "it is the file that was read" "$(sh_ container exec od cat /etc/alpine-release 2>&1)" \
        "$(cat "$(find "$BASE/layers" -path "*/files/*" -name "$added" -type f | head -n 1)")"
    before=$(pool_names)
    sh_ container exec od cat /etc/os-release > /dev/null 2>&1
    sleep 3
    added=$(comm -13 <(printf '%s\n' "$before") <(pool_names))
    check "a second read stages exactly one more file" 1 "$(printf '%s\n' "$added" | grep -c .)"
    check_match "still a pull in progress, on-demand" "^on-demand$" "$(pulls)"
    check "no image is in the store" 0 "$(db 'SELECT count(*) FROM images')"
    check "no file is in the store" 0 "$(files_in_store)"
    all=$(sh_ container exec od sh -c 'find /bin /usr /lib /etc -xdev -type f | wc -l' 2>&1)
    [ "$(files_in_pool)" -lt "$(( all / 4 ))" ] || { echo "pool $(files_in_pool) of $all files"; return 1; }
    check_match "still on-demand after the listing" "^on-demand$" "$(pulls)"
    check "the image is still listed as lazy" true "$(sh_ image list --filter lazy=true --format '{{.Lazy}}')"
    check "system check has nothing to say of it" 0 "$(sh_ system check > /dev/null 2>&1; echo $?)"
}

@test "a pull without --lazy of an on-demand image completes it" {
    sh_ container rm -t 0 -f od > /dev/null 2>&1
    sh_ image pull --tls-verify=false "$IMAGE" > /dev/null 2>&1
    check "the pull" 0 $?
    check "no pull is left" "" "$(sh_ image pulls -q)"
    check "the image is in the store" 1 "$(db 'SELECT count(*) FROM images')"
    check "and is not lazy" "false" "$(sh_ image list --format '{{.Lazy}}')"
}

@test "a pod whose infra image is an on-demand pull completes it" {
    fresh_store
    sh_ image pull --lazy=on-demand --tls-verify=false "$IMAGE" > /dev/null 2>&1
    sh_ pod create --network none --infra-image "$IMAGE" odp > /dev/null 2>&1
    check "the pod" 0 $?
    check "no pull is left" "" "$(sh_ image pulls -q)"
    sh_ pod rm -f odp > /dev/null 2>&1
}

@test "a run with --lazy=full completes an on-demand pull first, rmi cancels one" {
    local out
    fresh_store
    sh_ image pull --lazy=on-demand --tls-verify=false "$IMAGE" > /dev/null 2>&1
    out=$(sh_ container run --rm --lazy=full --pull=never --network none "$IMAGE" cat /etc/alpine-release 2>&1)
    check_match "it runs the complete image" "^[0-9]+\.[0-9]+" "$out"
    check "no pull is left" "" "$(sh_ image pulls -q)"
    check "the image is in the store" 1 "$(db 'SELECT count(*) FROM images')"
    fresh_store
    sh_ image pull --lazy=on-demand --tls-verify=false "$IMAGE" > /dev/null 2>&1
    sh_ image rm "$IMAGE" > /dev/null 2>&1
    check "rmi of an on-demand pull cancels it" 0 $?
    check "no pull is left" "" "$(sh_ image pulls -q)"
    check "nothing is staged" 0 "$(staged_layers)"
}

@test "the policy belongs to the pull: others join it, a full run completes it under the running containers" {
    local n out
    fresh_store
    sh_ image pull --lazy=on-demand --tls-verify=false "$IMAGE" > /dev/null 2>&1
    sh_ container run -d --lazy=progressive --network none --name pa "$IMAGE" sleep 600 > /dev/null 2>&1
    check "a container of another policy runs on the pull" 0 $?
    check_match "it reads a file" "^[0-9]+\.[0-9]+" "$(sh_ container exec pa cat /etc/alpine-release 2>&1)"
    n=$(files_in_pool)
    sh_ container run -d --lazy=on-demand --network none --name pb "$IMAGE" sleep 600 > /dev/null 2>&1
    check "a second container runs on it" 0 $?
    check_match "it reads the same file" "^[0-9]+\.[0-9]+" "$(sh_ container exec pb cat /etc/alpine-release 2>&1)"
    check "the file is fetched once: the staging has the same files" "$n" "$(files_in_pool)"
    sh_ image pull --lazy=progressive --tls-verify=false "$IMAGE" > /dev/null 2>&1
    check "a lazy pull of another policy joins it" 0 $?
    sleep 5
    check_match "the policy is still the first one's" "^on-demand$" "$(pulls)"
    check "no image is in the store" 0 "$(db 'SELECT count(*) FROM images')"
    out=$(sh_ container run --rm --lazy=full --pull=never --network none "$IMAGE" cat /etc/alpine-release 2>&1)
    check_match "a container of the full policy completes the pull and runs" "^[0-9]+\.[0-9]+" "$out"
    check "no pull is left" "" "$(sh_ image pulls -q)"
    check "the image is in the store" 1 "$(db 'SELECT count(*) FROM images')"
    check_match "the containers that ran on the pull go on" "^[0-9]+\.[0-9]+" "$(sh_ container exec pa cat /etc/alpine-release 2>&1)"
    check_match "both" "^[0-9]+\.[0-9]+" "$(sh_ container exec pb cat /etc/os-release /etc/alpine-release 2>&1)"
    sh_ container rm -t 0 -f pa pb > /dev/null 2>&1
}
