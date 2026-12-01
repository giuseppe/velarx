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
# the files the store made in its root
objects () { find "$WORKDIR/$KIND-store/composefs" -type f 2> /dev/null | wc -l; }

# config KIND [LINES]: the configuration of the daemon on a store of KIND,
# with LINES more in its [[store]]
config () {
    local reach
    case $1 in
    command) reach="command = [\"$WORKDIR/storebin/composefs-store\", \"$WORKDIR/command-store\"]" ;;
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
        "$BIN/velarx" --config "$WORKDIR/$1.toml" varlink || { cat "$WORKDIR/$1.log" >&2; return 1; }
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
    # (the store finds the image server next to itself)
    mkdir "$WORKDIR/storebin"
    cp "$BIN/examples/composefs-store" "$WORKDIR/storebin/"
    ln -s "$BIN/velarx-monitor" "$WORKDIR/storebin/velarx-monitor"
    # the store of kind socket: a service that starts at the first connection
    ( setsid systemd-socket-activate -l "$WORKDIR/store.sock" \
        "$WORKDIR/storebin/composefs-store" "$WORKDIR/socket-store" > "$WORKDIR/service.log" 2>&1 3>&- &
      echo $! > "$WORKDIR/service.pid" )
    e2e_wait_path "$WORKDIR/store.sock"
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    . "$E2E_DIR/cleanup.sh"
    stop_daemon
    pkill -P "$(cat "$WORKDIR/service.pid" 2> /dev/null)" 2> /dev/null
    kill "$(cat "$WORKDIR/service.pid" 2> /dev/null)" 2> /dev/null
    e2e_teardown_file
}

# a store of KIND serves what the engine asks of it, to the end
exercise () {
    start_daemon "$1"
    sh_ image pull --tls-verify=false "$IMAGE" > "$WORKDIR/pull.out" 2>&1 || { cat "$WORKDIR/pull.out" >&2; return 1; }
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

@test "a second engine on a store of one tenant is refused, naming its tenant" {
    start_daemon socket
    # (another database, another engine directory, the same store)
    config socket
    sed -e 's|/socket\([.-]\)|/second\1|g' "$WORKDIR/socket.toml" > "$WORKDIR/second.toml"
    run "$BIN/velarx" --config "$WORKDIR/second.toml" image list
    [ "$status" != 0 ] || e2e_die "the second engine is not refused: $output"
    check_match "the store keeps one tenant" "the store keeps 1 tenant and the tenant .* is not it" "$output"
    check "the first engine still works" 0 "$(sh_ system check > /dev/null 2>&1; echo $?)"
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
