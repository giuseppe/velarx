# SPDX-License-Identifier: Apache-2.0
# A store in a process of its own, `[[store]] kind = "command"` (the engine
# starts it, the connection is its descriptor 3) and `kind = "socket"` (a
# service the engine connects to), both the example store of
# examples/composefs-store.rs: an image is pulled to it, a container runs
# on it, a collection and a check go through it, and a reset removes what it
# holds.  The engine refuses at its start a store that speaks another
# version of org.velarx.Storage, and the entries a store of those kinds does
# not take (options, a read-only one).  Rootless or as root, against
# E2E_REGISTRY.
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/store-kinds.bats
#   (cargo build --examples first; IMAGE=... for another image than
#   $E2E_REGISTRY/alpine:chunked)

load helpers

sh_ () { "$BIN/velarx" --socket "$WORKDIR/$KIND.sock" "$@"; }
images () { sh_ image list --format '{{.Repository}}:{{.Tag}}' 2>&1; }
# the files the store made in its root (not the engine's store directory)
objects () { find "$WORKDIR/$KIND-served/composefs" -type f 2> /dev/null | wc -l; }

# config KIND [LINES]: the configuration of the daemon on a store of KIND,
# with LINES more in its [[store]]
config () {
    local reach
    case $1 in
    command) reach="command = [\"$WORKDIR/storebin/composefs-store\", \"$WORKDIR/command-served\"]" ;;
    socket) reach="socket = \"$WORKDIR/store.sock\"" ;;
    esac
    cat > "$WORKDIR/$1.toml" <<EOT
$(e2e_bridge_toml)
[engine]
socket = "$WORKDIR/$1.sock"
[server]
socket = "$WORKDIR/$1.sock"
state_dir = "$WORKDIR/$1-state"
root_dir = "$WORKDIR/$1-root"
[storage]
root = "$WORKDIR/$1-store"
[pull]

[[store]]
name = "mine"
kind = "$1"
$reach
$2
EOT
}

stop_daemon () {
    local pid
    pid=$(cat "$WORKDIR/daemon.pid" 2> /dev/null)
    if test -n "$pid"; then
        kill -INT "$pid" 2> /dev/null
        e2e_wait_exit "$pid" 10
        kill -KILL "$pid" 2> /dev/null || true
        rm -f "$WORKDIR/daemon.pid"
    fi
}

# start_daemon KIND: the only daemon of the file, on a store of KIND
start_daemon () {
    stop_daemon
    KIND=$1
    config "$1"
    E2E_SPAWN_LOG=$WORKDIR/$1.log e2e_spawn_ready DAEMON_PID \
        in_namespaces "$BIN/velarx" --config "$WORKDIR/$1.toml" varlink || { cat "$WORKDIR/$1.log" >&2; exit 1; }
    echo "$DAEMON_PID" > "$WORKDIR/daemon.pid"
}

setup_file () {
    export IMAGE=${IMAGE:-${E2E_IMAGE:-$E2E_REGISTRY/alpine:chunked}}
    command -v curl > /dev/null || skip "no curl"
    curl -sf -m 5 "http://$E2E_REGISTRY/v2/" > /dev/null || skip "no registry at $E2E_REGISTRY"
    command -v systemd-socket-activate > /dev/null || skip "no systemd-socket-activate"
    e2e_setup_file
    [ -x "$BIN/examples/composefs-store" ] || skip "no $BIN/examples/composefs-store (cargo build --example composefs-store)"
    printf '[[registry]]\nlocation = "%s"\ninsecure = true\n' "$E2E_REGISTRY" > "$WORKDIR/registries.conf"
    export VELARX_REGISTRIES_CONF=$WORKDIR/registries.conf
    # (the store finds velarx-monitor, which serves by FUSE, next to itself)
    mkdir "$WORKDIR/storebin"
    cp "$BIN/examples/composefs-store" "$WORKDIR/storebin/"
    ln -s "$BIN/velarx-monitor" "$WORKDIR/storebin/velarx-monitor"
    start_service
}

# in_namespaces CMD...: exec CMD where the processes of a store service of a
# rootless user run: in the namespaces of the user (the store owns files of
# the subordinate ids, the writable layers of the containers, and the
# engines that share it use the layers it mounts), here those of a store of
# their own that no engine resets.  As root, where it is.  (It replaces the
# process: in a background command only.)
in_namespaces () {
    if [ "$(id -u)" = 0 ]; then
        exec "$@"
    fi
    exec "$BIN/velarx" --config "$WORKDIR/namespaces.toml" unshare "$@"
}

# start_service: the store of kind socket, a service that starts at the first
# connection
start_service () {
    rm -f "$WORKDIR/store.sock"
    printf '[storage]\nroot = "%s"\n' "$WORKDIR/namespaces-store" > "$WORKDIR/namespaces.toml"
    ( in_namespaces setsid systemd-socket-activate -l "$WORKDIR/store.sock" \
        "$WORKDIR/storebin/composefs-store" "$WORKDIR/socket-served" > "$WORKDIR/service.log" 2>&1 3>&- &
      echo $! > "$WORKDIR/service.pid" )
    e2e_wait_path "$WORKDIR/store.sock"
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    . "$E2E_DIR/cleanup.sh"
    stop_engine first
    stop_second
    stop_daemon
    pkill -P "$(cat "$WORKDIR/service.pid" 2> /dev/null)" 2> /dev/null
    kill "$(cat "$WORKDIR/service.pid" 2> /dev/null)" 2> /dev/null
    e2e_teardown_file
}

# a store of KIND serves what the engine asks of it, to the end
exercise () {
    start_daemon "$1"
    sh_ image pull --tls-verify=false "$IMAGE" > "$WORKDIR/pull.out" 2>&1 || { cat "$WORKDIR/pull.out" >&2; exit 1; }
    check_match "the image is pulled" "alpine:chunked" "$(images)"
    [ "$(objects)" -gt 0 ] || e2e_die "the store made no file of the pull"
    out=$(sh_ container run --rm --network none "$IMAGE" echo from-the-store 2>&1)
    check "a container runs on it" from-the-store "$out"
    check "the store is clean" 0 "$(sh_ system check > /dev/null 2>&1; echo $?)"
    sh_ image rm "$IMAGE" > /dev/null 2>&1
    check "a collection" 0 "$(sh_ system gc > /dev/null 2>&1; echo $?)"
    check "the image is gone" "" "$(images)"
    check "a pull after the collection" 0 "$(sh_ image pull --tls-verify=false "$IMAGE" > /dev/null 2>&1; echo $?)"
    check "a reset" 0 "$(sh_ system reset --force > /dev/null 2>&1; echo $?)"
    check "no image is left" "" "$(images)"
    check "no file is left in the store" 0 "$(objects)"
    check "the store still serves a pull" 0 "$(sh_ image pull --tls-verify=false "$IMAGE" > /dev/null 2>&1; echo $?)"
}

@test "kind command: pull, run, gc, system check and system reset go through the store" {
    exercise command
}

@test "kind socket: pull, run, gc, system check and system reset go through the store" {
    exercise socket
}

# refused KIND LINES REGEXP: the engine on a store of KIND with LINES more in
# its [[store]] does not start, and says why
refused () {
    config "$1" "$2"
    run "$BIN/velarx" --config "$WORKDIR/$1.toml" image list
    [ "$status" != 0 ] || e2e_die "$1: not refused: $output"
    check_match "$1: why" "$3" "$output"
}

@test "a store that speaks another version of the interface is refused at the start" {
    local python
    python=$(command -v python3)
    # (the store that runs answers what it says of itself, with the next
    # version)
    config command
    sed -i "s|^command = .*|command = [\"$python\", \"-I\", \"$E2E_DIR/future_store.py\", \"$WORKDIR/store.sock\", \"fd3\"]|" "$WORKDIR/command.toml"
    run "$BIN/velarx" --config "$WORKDIR/command.toml" image list
    [ "$status" != 0 ] || e2e_die "command: not refused: $output"
    check_match "command: why" "the store composefs speaks org.velarx.Storage version 3, and this velarx speaks version 2" "$output"
    ( setsid "$python" -I "$E2E_DIR/future_store.py" "$WORKDIR/store.sock" "$WORKDIR/future.sock" > "$WORKDIR/future.log" 2>&1 3>&- &
      echo $! > "$WORKDIR/future.pid" )
    e2e_wait_path "$WORKDIR/future.sock"
    config socket
    sed -i "s|^socket = .*|socket = \"$WORKDIR/future.sock\"|" "$WORKDIR/socket.toml"
    run "$BIN/velarx" --config "$WORKDIR/socket.toml" image list
    kill "$(cat "$WORKDIR/future.pid")"
    [ "$status" != 0 ] || e2e_die "socket: not refused: $output"
    check_match "socket: why" "the store composefs speaks org.velarx.Storage version 3, and this velarx speaks version 2" "$output"
}

# start_engine NAME: a daemon of its own (its database, its engine directory
# and its socket, with the sockets of its helpers next to it) on the socket
# store the others use
start_engine () {
    config socket
    mkdir -p -m 700 "$WORKDIR/$1-run"
    sed -e "s|/socket\([.-]\)|/$1\1|g" -e "s|$WORKDIR/$1.sock|$WORKDIR/$1-run/$1.sock|" \
        "$WORKDIR/socket.toml" > "$WORKDIR/$1.toml"
    E2E_SPAWN_LOG=$WORKDIR/$1.log e2e_spawn_ready ENGINE_PID \
        in_namespaces "$BIN/velarx" --config "$WORKDIR/$1.toml" varlink || { cat "$WORKDIR/$1.log" >&2; exit 1; }
    echo "$ENGINE_PID" > "$WORKDIR/$1.pid"
}

stop_engine () {
    local pid
    pid=$(cat "$WORKDIR/$1.pid" 2> /dev/null)
    if test -n "$pid"; then
        kill -INT "$pid" 2> /dev/null
        e2e_wait_exit "$pid" 10
        kill -KILL "$pid" 2> /dev/null || true
        rm -f "$WORKDIR/$1.pid"
    fi
}

# engine NAME ARGS: the command line of the daemon NAME
engine () { local name=$1; shift; "$BIN/velarx" --socket "$WORKDIR/$name-run/$name.sock" "$@"; }

start_second () { start_engine second; }
stop_second () { stop_engine second; }
sh2 () { engine second "$@"; }

@test "two engines share a store: what one removes is kept for the other" {
    start_engine first
    start_engine second
    engine first image pull --tls-verify=false "$IMAGE" > "$WORKDIR/pull.out" 2>&1 || { cat "$WORKDIR/pull.out" >&2; exit 1; }
    sh2 image pull --tls-verify=false "$IMAGE" > "$WORKDIR/pull2.out" 2>&1 || { cat "$WORKDIR/pull2.out" >&2; exit 1; }
    check_match "both have the image" "alpine:chunked" "$(engine first image list --format '{{.Repository}}:{{.Tag}}')$(sh2 image list --format '{{.Repository}}:{{.Tag}}')"
    # the first engine removes the image and collects
    engine first image rm "$IMAGE" > /dev/null 2>&1
    check "a collection of the first" 0 "$(engine first system gc > /dev/null 2>&1; echo $?)"
    check "the first has no image" "" "$(engine first image list --format '{{.Repository}}:{{.Tag}}')"
    # what the second engine has is still there
    out=$(sh2 container run --rm --network none "$IMAGE" echo from-the-shared-store 2>&1)
    check "a container of the second runs" from-the-shared-store "$out"
    check "the store is clean for the second" 0 "$(sh2 system check > /dev/null 2>&1; echo $?)"
    # the first engine resets its own state: the second still works
    check "a reset of the first" 0 "$(engine first system reset --force > /dev/null 2>&1; echo $?)"
    out=$(sh2 container run --rm --network none "$IMAGE" echo still-there 2>&1)
    check "a container of the second runs after the reset of the first" still-there "$out"
    check "the store is clean for the second after it" 0 "$(sh2 system check > /dev/null 2>&1; echo $?)"
    stop_engine first
    stop_engine second
}

# setting ENGINE NAME: the value of a setting of the database of the daemon ENGINE, or nothing
setting () {
    python3 -I -c 'import sqlite3, sys
r = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True).execute("select value from store_settings where key = ?", (sys.argv[2],)).fetchone()
print(r[0] if r else "")' "$WORKDIR/$1-store/db.sqlite" "$2"
}

@test "the engine records the store and its generation with the rows of a pull" {
    command -v python3 > /dev/null || skip "no python3"
    start_engine recorder
    check "the store is recorded at the start, at the generation it said" "$(cat "$WORKDIR/socket-served/serve/store.id") 0" "$(setting recorder store.remote) $(setting recorder store.generation)"
    engine recorder image pull --tls-verify=false "$IMAGE" > "$WORKDIR/pull.out" 2>&1 || { cat "$WORKDIR/pull.out" >&2; exit 1; }
    local generation
    generation=$(setting recorder store.generation)
    check_match "its generation, after a pull" "^[1-9][0-9]*$" "$generation"
    check "the store counted it for this engine" "$generation" "$(cat "$WORKDIR/socket-served/serve/tenants/$(setting recorder store)/generation")"
    stop_engine recorder
}

@test "a store that went back since its engine wrote to it is said, and the layers it lacks are pulled again" {
    start_daemon socket
    start_second
    sh2 image pull --tls-verify=false "$IMAGE" > "$WORKDIR/pull2.out" 2>&1 || { cat "$WORKDIR/pull2.out" >&2; exit 1; }
    stop_second
    local tenant
    tenant=$(grep '^id = ' "$WORKDIR/second-store/store.toml" | cut -d'"' -f2)
    # the store is restored from a copy made before that pull: its count of
    # the engine's syncs and its files are those of the copy
    rm -f "$WORKDIR/socket-served/serve/tenants/$tenant/generation"
    rm -rf "$WORKDIR/socket-served/composefs/objects"
    start_second
    run grep -c "went back" "$WORKDIR/second.log"
    check "the engine says the store went back" 1 "$output"
    sh2 image pull --tls-verify=false "$IMAGE" > "$WORKDIR/pull2.out" 2>&1 || { cat "$WORKDIR/pull2.out" >&2; exit 1; }
    out=$(sh2 container run --rm --network none "$IMAGE" echo pulled-again 2>&1)
    check "a container runs after the layers were pulled again" pulled-again "$out"
    stop_second
}

@test "another store than the one the engine wrote to is refused until check --repair adopts it" {
    start_daemon socket
    start_second
    stop_second
    # the engine's database lost: it starts with none and finds a store with a marker
    rm -f "$WORKDIR/second-store/db.sqlite"*
    run "$BIN/velarx" --config "$WORKDIR/second.toml" image list
    [ "$status" != 0 ] || e2e_die "the engine started on the store of a lost database: $output"
    check_match "the remedy is said" "velarx system check --repair" "$output"
    run "$BIN/velarx" --config "$WORKDIR/second.toml" system check --repair
    check "the repair adopts the store" 0 "$status"
    run "$BIN/velarx" --config "$WORKDIR/second.toml" image list
    check "the engine starts again" 0 "$status"
}

@test "a store replaced since the engine wrote to it is refused until check --repair adopts it" {
    start_daemon socket
    start_second
    sh2 image pull --tls-verify=false "$IMAGE" > "$WORKDIR/pull2.out" 2>&1 || { cat "$WORKDIR/pull2.out" >&2; exit 1; }
    stop_second
    # a new store: another id, no tenant (its service starts again)
    pkill -f -- "composefs-store $WORKDIR/socket-served" || true
    rm -rf "$WORKDIR/socket-served/serve"
    start_service
    run "$BIN/velarx" --config "$WORKDIR/second.toml" image list
    [ "$status" != 0 ] || e2e_die "the engine started on another store: $output"
    check_match "the stores are named" "the store is not the one this engine wrote to \(its id is [0-9a-f]{32}, this engine recorded [0-9a-f]{32}\)" "$output"
    check_match "the remedy is said" "velarx system check --repair" "$output"
    run "$BIN/velarx" --config "$WORKDIR/second.toml" system check --repair
    check "the repair adopts the store" 0 "$status"
    run "$BIN/velarx" --config "$WORKDIR/second.toml" image list
    check "the engine starts again" 0 "$status"
    check "it records the new store" "$(cat "$WORKDIR/socket-served/serve/store.id")" "$(python3 -I -c 'import sqlite3, sys
print(sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True).execute("select value from store_settings where key = ?", ("store.remote",)).fetchone()[0])' "$WORKDIR/second-store/db.sqlite")"
    # (the daemon of the file wrote to the store before it too: it adopts
    # the new one for the tests after this one)
    stop_daemon
    run "$BIN/velarx" --config "$WORKDIR/socket.toml" system check --repair
    check "the repair of the daemon of the file adopts it" 0 "$status"
}

@test "a tenant whose engine is gone for good is forgotten by the store's own command" {
    start_daemon socket
    start_second
    sh_ image pull --tls-verify=false "$IMAGE" > "$WORKDIR/pull.out" 2>&1 || { cat "$WORKDIR/pull.out" >&2; exit 1; }
    check "two tenants" 2 "$(ls "$WORKDIR/socket-served/serve/tenants" | wc -l)"
    stop_second
    local tenant
    tenant=$(grep '^id = ' "$WORKDIR/second-store/store.toml" | cut -d'"' -f2)
    check_match "the tenant is the id of its marker" "^[0-9a-f]{32}$" "$tenant"
    "$WORKDIR/storebin/composefs-store" --forget "$tenant" "$WORKDIR/socket-served" > "$WORKDIR/forget.out" 2>&1 || { cat "$WORKDIR/forget.out" >&2; exit 1; }
    check "one tenant is left" 1 "$(ls "$WORKDIR/socket-served/serve/tenants" | wc -l)"
    out=$(sh_ container run --rm --network none "$IMAGE" echo first-still-runs 2>&1)
    check "a container of the first runs" first-still-runs "$out"
}

@test "the conformance cases of a store of several engines pass against the example store, of both kinds" {
    [ -x "$BIN/store-conformance" ] || skip "no $BIN/store-conformance (cargo build -p velarx-store-conformance)"
    run env TMPDIR="$WORKDIR" "$BIN/store-conformance" --command "$WORKDIR/storebin/composefs-store" "$WORKDIR/conformance-command"
    [ "$status" = 0 ] || e2e_die "kind command: $output"
    check_match "a case ran" "^ok a_tenant_keeps_what_another_collects$" "$output"
    ( setsid systemd-socket-activate -l "$WORKDIR/conformance.sock" \
        "$WORKDIR/storebin/composefs-store" "$WORKDIR/conformance-socket" > "$WORKDIR/conformance.log" 2>&1 3>&- &
      echo $! > "$WORKDIR/conformance.pid" )
    e2e_wait_path "$WORKDIR/conformance.sock"
    run env TMPDIR="$WORKDIR" "$BIN/store-conformance" --socket "$WORKDIR/conformance.sock"
    pkill -f -- "composefs-store $WORKDIR/conformance-socket" || true
    kill "$(cat "$WORKDIR/conformance.pid")" 2> /dev/null
    [ "$status" = 0 ] || e2e_die "kind socket: $output"
    check_match "a case ran" "^ok generation_grows_with_each_sync_that_put$" "$output"
}

@test "the conformance cases refuse a store of another version, and exit 1" {
    [ -x "$BIN/store-conformance" ] || skip "no $BIN/store-conformance (cargo build -p velarx-store-conformance)"
    local python
    python=$(command -v python3)
    [ -n "$python" ] || skip "no python3"
    run "$BIN/store-conformance" --command "$python" -I "$E2E_DIR/future_store.py" "$WORKDIR/store.sock" fd3
    check "the exit status" 1 "$status"
    check_match "why" "the store composefs speaks org.velarx.Storage version 3, and this velarx speaks version 2" "$output"
}

@test "options are refused where the kind takes none" {
    local kind
    for kind in command socket; do
        refused $kind $'[store.options]\ninline_threshold = 1024' "a store of kind $kind takes no options"
    done
}

@test "a read-only store of those kinds is refused: the engine writes to it" {
    local kind
    for kind in command socket; do
        refused $kind $'mode = "ro"\npath = "/nowhere"' "a store of kind $kind is the one the engine writes to"
    done
}
