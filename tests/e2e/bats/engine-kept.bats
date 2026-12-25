# SPDX-License-Identifier: Apache-2.0
# What the engine service keeps for the next one while it restarts, under
# its unit (the file descriptor store of the service manager) and across a
# reload (the engine hands it on itself):
#
# * the listeners it binds itself, the image fetches of the lazy pulls and
#   the store service: their socket files stay bound, and a client that
#   connects while no engine runs is answered by the next one;
# * the published ports of the sandbox of a pod: never free for another
#   process while the engine restarts, stops or dies.
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/engine-kept.bats
#                                  # user units (rootless), or as root the
#                                  # system units
#
# The units installed are linked, renamed shk-<pid>-engine.*, with the paths
# of $WORKDIR, into the runtime unit directory; they are stopped and unlinked
# at the end.  Skipped without python3 or a service manager, and with
# E2E_NO_UNITS=1.

load helpers

# get_info SOCKET INTERFACE: the reply of GetInfo on a new connection, waited
# for as long as no engine answers (60 s)
get_info () {
    python3 -I - "$1" "$2" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(60)
s.connect(sys.argv[1])
s.sendall(('{"method":"%s.GetInfo"}' % sys.argv[2]).encode() + b"\0")
buf = b""
while not buf.endswith(b"\0"):
    chunk = s.recv(65536)
    if not chunk:
        break
    buf += chunk
reply = buf.rstrip(b"\0").decode()
print("error" if '"error"' in reply or not reply else "answered")
PY
}

# file_of PATH: the device and inode of the socket file
file_of () { stat -c %d.%i "$1" 2> /dev/null; }

# bind_tcp PORT: whether another process may bind the port now
bind_tcp () {
    python3 -I - "$1" <<'PY'
import socket, sys
s = socket.socket()
try:
    s.bind(("0.0.0.0", int(sys.argv[1])))
    print("bound")
except OSError as e:
    print("refused: %s" % e.strerror)
PY
}

setup_file () {
    command -v python3 > /dev/null || skip "no python3"
    e2e_setup_file
    export top_srcdir; top_srcdir=$(cd "$E2E_DIR/../.." && pwd)
    export CONF=$XDG_CONFIG_HOME/velarx/config.toml
    sed -i 's/^\[server\]$/[server]\nstore_service = true/' "$CONF"
    export FETCH=$WORKDIR/services/image-fetch/engine STORE=$WORKDIR/services/store.sock
    export U=shk-$$
    export PORT=$((18300 + $$ % 200))
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    if [ -e "$WORKDIR/units.linked" ]; then
        local SCTL=(systemctl)
        [ "$(id -u)" = 0 ] || SCTL=(env XDG_RUNTIME_DIR="$REAL_RUNTIME_DIR" systemctl --user)
        sc pod rm -f -t 0 kp > /dev/null 2>&1
        sc network rm kpnet > /dev/null 2>&1
        local units="$U-engine.socket $U-engine.service"
        "${SCTL[@]}" stop $units 2> /dev/null
        "${SCTL[@]}" clean --what=fdstore "$U-engine.service" 2> /dev/null
        "${SCTL[@]}" disable --runtime $units > /dev/null 2>&1
        "${SCTL[@]}" reset-failed $units 2> /dev/null
        "${SCTL[@]}" daemon-reload
    fi
    e2e_teardown_file
}

# units: the installed units of the engine linked with the paths of this
# file, the socket listening
units () {
    if [ "$(id -u)" = 0 ]; then
        MODE=system
        SCTL=(systemctl)
    else
        MODE=user
        SCTL=(env XDG_RUNTIME_DIR="$REAL_RUNTIME_DIR" systemctl --user)
        # the engine reaches the user manager through its runtime directory
        ln -sfn "$REAL_RUNTIME_DIR/systemd" "$XDG_RUNTIME_DIR/systemd"
    fi
    export MODE
    [ -e "$WORKDIR/units.linked" ] && return 0
    local P=$WORKDIR/pfx
    e2e_need_man
    make -s -C "$top_srcdir" TARGETDIR="$BIN" install-files PREFIX="$P" || exit 1
    if [ "$MODE" = system ] && command -v selinuxenabled > /dev/null && selinuxenabled; then
        chcon -t bin_t "$P"/bin/* || exit 1
    fi
    mkdir -p "$WORKDIR/units"
    unit () {
        sed -e "s|^ListenStream=.*|ListenStream=$ESOCK|" \
            -e "s|^ExecStart=\(.*velarx\) varlink|ExecStart=\1 --config $CONF varlink|" \
            -e "s|velarx-engine.socket|$U-engine.socket|g" \
            -e "/^\[Service\]/a Environment=HOME=$HOME XDG_RUNTIME_DIR=$XDG_RUNTIME_DIR" \
            -e '/^RuntimeDirectory=/d' -e '/^StateDirectory=/d' -e '/^Restart=/d' \
            "$P/lib/systemd/$MODE/$1"
    }
    unit velarx-engine.socket > "$WORKDIR/units/$U-engine.socket"
    unit velarx-engine.service > "$WORKDIR/units/$U-engine.service"
    touch "$WORKDIR/units.linked"
    "${SCTL[@]}" link --runtime "$WORKDIR"/units/$U-* > /dev/null 2>&1
    "${SCTL[@]}" start "$U-engine.socket"
}

need_units () {
    [ -z "${E2E_NO_UNITS:-}" ] || skip "E2E_NO_UNITS"
    if [ "$(id -u)" = 0 ]; then
        state=$(systemctl is-system-running 2>&1)
    else
        state=$(XDG_RUNTIME_DIR=$REAL_RUNTIME_DIR systemctl --user is-system-running 2>&1)
    fi
    case $state in running | degraded) ;; *) skip "no service manager ($state)" ;; esac
    units
}

active () { "${SCTL[@]}" show -P ActiveState "$1"; }
mainpid () { "${SCTL[@]}" show -P MainPID "$U-engine.service"; }

# engine_up: a call starts the engine; its listeners are bound once it is
# ready
engine_up () {
    sc info > /dev/null || exit 1
    check "the engine runs" active "$(active $U-engine.service)"
}

# engine_down: the engine stopped (or died: kill), the unit inactive
engine_down () {
    local pid; pid=$(mainpid)
    case $1 in
    stop) "${SCTL[@]}" stop "$U-engine.service" ;;
    kill) "${SCTL[@]}" kill -s KILL --kill-whom=main "$U-engine.service" ;;
    esac
    [ "${pid:-0}" -le 0 ] || e2e_wait_exit "$pid" 60
    e2e_wait_unit_state "$U-engine.service" inactive 30 || e2e_wait_unit_state "$U-engine.service" failed 5
}

@test "the listeners the engine binds stay bound across its restarts and answer meanwhile" {
    need_units
    engine_up
    local fetch store
    fetch=$(file_of "$FETCH")
    store=$(file_of "$STORE")
    [ -n "$fetch" ] && [ -n "$store" ]
    check "the engine binds its listeners" 0 $?
    check "the image fetches answer" answered "$(get_info "$FETCH" org.velarx.ImageFetch)"
    check "the store service answers" answered "$(get_info "$STORE" org.velarx.Store)"

    "${SCTL[@]}" reload "$U-engine.service"
    check "a reload: the image fetches answer" answered "$(get_info "$FETCH" org.velarx.ImageFetch)"
    check "...the store service answers" answered "$(get_info "$STORE" org.velarx.Store)"
    check "...on the same socket file" "$fetch $store" "$(file_of "$FETCH") $(file_of "$STORE")"

    local how
    for how in stop kill; do
        engine_down "$how"
        check "$how: the socket files stay" "$fetch $store" "$(file_of "$FETCH") $(file_of "$STORE")"
        # (the calls made while no engine runs wait for the next one)
        get_info "$FETCH" org.velarx.ImageFetch > "$WORKDIR/fetch.out" &
        local f=$!
        get_info "$STORE" org.velarx.Store > "$WORKDIR/store.out" &
        local s=$!
        "${SCTL[@]}" start "$U-engine.service"
        wait $f
        wait $s
        check "$how: a call made meanwhile is answered by the next engine" "answered answered" \
            "$(cat "$WORKDIR/fetch.out") $(cat "$WORKDIR/store.out")"
        check "...on the same socket files" "$fetch $store" "$(file_of "$FETCH") $(file_of "$STORE")"
    done

    "${SCTL[@]}" restart "$U-engine.service"
    check "a restart: the image fetches answer" answered "$(get_info "$FETCH" org.velarx.ImageFetch)"
    check "...on the same socket files" "$fetch $store" "$(file_of "$FETCH") $(file_of "$STORE")"
}

# netns: the network namespaces the engine holds (those of kp)
netns () { find "/proc/$(mainpid)/fd" -lname 'net:*' -printf '%l\n' | sort -u | xargs; }

# port_is_kp MESSAGE: as root, the published port of kp is bound by nobody else
# (rootless, kp publishes none: pasta binds those of a pod)
port_is_kp () {
    [ "$(id -u)" = 0 ] || return 0
    check_match "$1" "^refused" "$(bind_tcp "$PORT")"
}

@test "the published ports of a pod stay reserved, and the pod up, while the engine restarts" {
    need_units
    engine_up
    if [ "$(id -u)" = 0 ]; then
        sc network create kpnet > /dev/null
        check "network create" 0 $?
        held_pod kp '"networks": ["kpnet"]' "\"ports\": [{\"container_port\": 80, \"host_port\": $PORT, \"protocol\": \"tcp\"}]"
    else
        held_pod kp
    fi
    check "pod create ($HELD_ANSWER)" 0 $?
    sc pod start kp > /dev/null
    check "pod start" 0 $?
    port_is_kp "the port is the pod's"
    local ns; ns=$(netns)
    check_match "the engine holds its network namespace" "^net:[^ ]*$" "$ns"

    "${SCTL[@]}" reload "$U-engine.service"
    sc info > /dev/null
    port_is_kp "a reload: the port is the pod's"
    check "...and it runs" Running "$(sc pod inspect --format '{{.State}}' kp)"
    check "...in the same namespaces" "$ns" "$(netns)"

    local how
    for how in stop kill; do
        engine_down "$how"
        port_is_kp "$how: no engine runs, the port is the pod's still"
        engine_up
        port_is_kp "...and the next engine's"
        check "...which holds the pod again" Running "$(sc pod inspect --format '{{.State}}' kp)"
        check "...in the same namespaces" "$ns" "$(netns)"
    done

    sc pod rm -f -t 0 kp > /dev/null
    check "pod rm" 0 $?
    if [ "$(id -u)" = 0 ]; then
        check "a pod removed lets its port go" bound "$(bind_tcp "$PORT")"
        sc network rm kpnet > /dev/null
        check "network rm" 0 $?
    fi
    engine_down stop
    # (the two listeners are what is kept)
    check "...and keeps nothing of it" 2 "$("${SCTL[@]}" show -P NFileDescriptorStore "$U-engine.service")"
}
