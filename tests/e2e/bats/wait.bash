# SPDX-License-Identifier: Apache-2.0
# The waits of the end to end tests, ended by an event and not by a loop of
# sleeps (tests/e2e/wait.py): load it after helpers.
#
#   e2e_wait_path PATH [LIMIT]          until PATH exists
#   e2e_wait_path_of PATH PID [LIMIT]   until PATH exists, failing when PID ends
#   e2e_wait_glob PATTERN [LIMIT]       until a file matches PATTERN
#   e2e_wait_gone PATH [LIMIT]          until PATH does not exist
#   e2e_wait_exit PID [LIMIT]           until the process has ended
#   e2e_wait_group PGID [LIMIT]         until the process group is empty
#   e2e_wait_line FILE REGEX [LIMIT [COUNT]]
#                                       until COUNT (1) lines of FILE match REGEX
#   e2e_wait_content FILE REGEX [LIMIT] until the whole FILE matches REGEX
#   e2e_wait_condition CTR COND [LIMIT] `velarx wait --condition COND CTR`
#   e2e_wait_unit_state UNIT STATE [LIMIT]
#                                       until the ActiveState of the systemd unit is STATE (SCTL is
#                                       the systemctl command of the file)
#   e2e_wait_manager LIMIT CHECK...     until CHECK succeeds, run again at each signal of the
#                                       manager of SCTL (a unit changed, was removed)
#   e2e_wait_listening CTR [PORT]       until the container listens on the port
#   lock_waits FILE                     the waits for the lock of FILE so far
#   wait_lock_waiter FILE BEFORE [LIMIT]
#                                       until a process waits in flock(2) for FILE, once
#                                       more than BEFORE (E2E_TRACE)
#   e2e_hold_lock FILE [posix]          hold the lock of FILE until e2e_release_lock
#   e2e_spawn_ready NAME COMMAND...     COMMAND in the background, as
#                                       a service that says READY=1
#
# LIMIT (seconds, default 30) is an upper bound.  The status is 0 when the
# event came.

E2E_WAIT=${E2E_WAIT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/wait.py}

e2e_wait_path () { python3 -I "$E2E_WAIT" path "$1" "${2:-30}"; }
e2e_wait_path_of () { python3 -I "$E2E_WAIT" path "$1" "${3:-30}" "$2"; }
e2e_wait_glob () { python3 -I "$E2E_WAIT" glob "$1" "${2:-30}"; }
e2e_wait_gone () { python3 -I "$E2E_WAIT" gone "$1" "${2:-30}"; }
e2e_wait_exit () { python3 -I "$E2E_WAIT" exit "$1" "${2:-30}"; }
e2e_wait_group () { python3 -I "$E2E_WAIT" group "$1" "${2:-30}"; }
e2e_wait_line () { python3 -I "$E2E_WAIT" line "$1" "$2" "${3:-30}" "${4:-1}"; }

e2e_wait_content () { python3 -I "$E2E_WAIT" content "$1" "$2" "${3:-30}"; }

# e2e_wait_condition CONTAINER CONDITION [LIMIT]: the wait of the container
# engine itself, which follows the events (no interval).
e2e_wait_condition () {
    timeout "${3:-30}" "$SH" --socket "$ESOCK" container wait --condition "$2" "$1" > /dev/null 2>&1
}

# e2e_wait_log CONTAINER REGEX [LIMIT]: until a line of the log of the
# container matches REGEX: the engine's own follow of the log, no interval.
e2e_wait_log () {
    local f p rc
    f=$(mktemp "${WORKDIR:-/var/tmp}/wait-log.XXXXXX")
    "$SH" --socket "$ESOCK" container logs --follow "$1" > "$f" 2>&1 3>&- &
    p=$!
    e2e_wait_line "$f" "$2" "${3:-30}"
    rc=$?
    kill "$p" 2> /dev/null
    wait "$p" 2> /dev/null
    rm -f "$f"
    return $rc
}

# e2e_wait_no_containers [LIMIT]: until the engine lists no container, each
# remove event of the stream (replayed from an hour back, then followed) being
# a reason to look at the list again: no interval.
e2e_wait_no_containers () {
    local f p n=0 rc=0
    f=$(mktemp "${WORKDIR:-/var/tmp}/wait-rm.XXXXXX")
    "$SH" --socket "$ESOCK" events --since 1h --stream --filter type=container --filter event=remove > "$f" 2>&1 3>&- &
    p=$!
    while [ -n "$("$SH" --socket "$ESOCK" ps -a --format '{{.ID}}' 2>&1)" ]; do
        n=$((n + 1))
        e2e_wait_line "$f" 'container remove' "${1:-30}" "$n" || { rc=1; break; }
    done
    kill "$p" 2> /dev/null
    wait "$p" 2> /dev/null
    rm -f "$f"
    return $rc
}

# e2e_wait_unit_state UNIT STATE [LIMIT]: until the ActiveState of the unit is
# STATE: the signals of the manager SCTL talks to (its environment and
# --user), on a connection of wait.py.
e2e_wait_unit_state () {
    local cmd=() a
    for a in "${SCTL[@]}"; do
        case $a in
        systemctl) cmd+=(python3 -I "$E2E_WAIT" unit) ;;
        *) cmd+=("$a") ;;
        esac
    done
    "${cmd[@]}" "$1" "$2" "${3:-30}"
}

# e2e_wait_manager LIMIT CHECK...: until the command CHECK succeeds: run
# once subscribed to the signals of the manager SCTL talks to, then again at
# each of them, LIMIT seconds at most.
e2e_wait_manager () {
    local limit=$1 cmd=() a line rc=1 pid fd
    shift
    for a in "${SCTL[@]}"; do
        case $a in
        systemctl) cmd+=(python3 -I "$E2E_WAIT" signals) ;;
        *) cmd+=("$a") ;;
        esac
    done
    coproc SIGNALS { exec "${cmd[@]}" "$limit"; }
    # (bash closes the descriptors of a coprocess that ended: what it wrote
    # before is read from a copy)
    pid=$SIGNALS_PID
    exec {fd}<&"${SIGNALS[0]}" || return 1
    if read -r line <&"$fd" && [ "$line" = subscribed ]; then
        while true; do
            if "$@"; then
                rc=0
                break
            fi
            read -r line <&"$fd" || break
        done
    fi
    exec {fd}<&-
    kill "$pid" 2> /dev/null
    wait "$pid" 2> /dev/null
    return $rc
}

# e2e_re TEXT: TEXT as a regular expression that matches it alone
e2e_re () { printf '%s' "$1" | sed 's/[][\.*^$()+?{}|]/\\&/g'; }

# lock_waits FILE: how many times a process of the engine was about to wait
# in flock(2) for the lock of FILE, held by another: the trace points
# `lock wait PATH` (velarx_sys::flock) of a file whose setup_file set
# E2E_TRACE.
lock_waits () {
    grep -cE " lock wait $(e2e_re "$(realpath "$1")")\$" "$VELARX_TRACE_FILE" 2> /dev/null || true
}

# wait_lock_waiter FILE BEFORE [LIMIT]: until what is tested reached the
# lock (a wait more than the BEFORE of lock_waits): its trace point is the
# event.
wait_lock_waiter () {
    e2e_wait_line "$VELARX_TRACE_FILE" " lock wait $(e2e_re "$(realpath "$1")")\$" "${3:-30}" $(( $2 + 1 ))
}

# e2e_hold_lock FILE [posix]: a process takes the lock of FILE (flock, or a
# POSIX record lock) and holds it until e2e_release_lock, never for a time;
# E2E_HOLDER is its pid.  Returns once the lock is held.  A file that uses it
# calls e2e_release_lock in its teardown too.
e2e_hold_lock () {
    local d
    d=$(mktemp -d "$WORKDIR/holder.XXXXXX")
    mkfifo "$d/release"
    exec {E2E_HOLD_FD}<> "$d/release"
    python3 -I -c '
import fcntl, sys
f = open(sys.argv[1], "a+")
(fcntl.lockf if sys.argv[2] == "posix" else fcntl.flock)(f, fcntl.LOCK_EX)
print("locked", flush=True)
sys.stdin.readline()' "$1" "${2:-flock}" < "$d/release" > "$d/out" 2>&1 3>&- {E2E_HOLD_FD}>&- &
    E2E_HOLDER=$!
    e2e_wait_line "$d/out" '^locked$' 30 || { cat "$d/out" >&2; e2e_die "the lock of $1 is not taken"; }
}

# e2e_release_lock: tell the holder to end, and wait for its end (nothing
# when none holds).
e2e_release_lock () {
    [ -n "${E2E_HOLDER:-}" ] || return 0
    echo >&"$E2E_HOLD_FD"
    e2e_wait_exit "$E2E_HOLDER" 10 || kill -KILL "$E2E_HOLDER" 2> /dev/null
    wait "$E2E_HOLDER" 2> /dev/null
    exec {E2E_HOLD_FD}>&-
    E2E_HOLDER=
}

# e2e_spawn_ready PIDVAR COMMAND...: COMMAND runs in the background with
# NOTIFY_SOCKET set (as a service of systemd would have it), its output
# appended to E2E_SPAWN_LOG; returns once it said READY=1 (30 s at most),
# with its pid in PIDVAR; fails as soon as it ends without saying it.
e2e_spawn_ready () {
    local var=$1 sock line rfd
    shift
    sock=$(mktemp -u "${E2E_TMPDIR:-/var/tmp}/e2e-notify.XXXXXX")
    coproc E2E_READY { python3 -I "$E2E_WAIT" ready "$sock" 30; }
    # (a copy of the descriptor: bash closes the coproc's when it ends, and
    # a daemon that is quick makes it end before the read)
    exec {rfd}<&"${E2E_READY[0]}"
    # (bound: the notification cannot be lost)
    read -r -u "$rfd" line
    NOTIFY_SOCKET=$sock "$@" >> "${E2E_SPAWN_LOG:-/dev/null}" 2>&1 3>&- {rfd}>&- &
    printf -v "$var" %s "$!"
    echo "$!" >&"${E2E_READY[1]}"
    read -r -u "$rfd" line
    exec {rfd}<&-
    rm -f "$sock"
    # (bash unsets the pid of a coprocess that it has reaped)
    wait "${E2E_READY_PID:-}" 2> /dev/null || :
    [ "$line" = ready ]
}

# e2e_wait_listening CONTAINER [PORT]: until the container listens on the
# port (80), a TCP server that says nothing when it is ready.  The loop runs
# in the container (up to 30 s): the exec returns when it does.
# Needs sh_ of the file.
e2e_wait_listening () {
    sh_ container exec "$1" timeout "${3:-30}" sh -c "until nc -z 127.0.0.1 ${2:-80}; do :; done" 3>&- ||
        e2e_die "$1 does not listen on ${2:-80}"
}
