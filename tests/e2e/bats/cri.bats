# SPDX-License-Identifier: Apache-2.0
# velarx-cri against crictl in a scratch HOME: the engine of the test (velarx
# varlink) and velarx-cri on its socket (org.velarx.Engine; there is no
# REST API), then a sandbox, a container, its log, exec (sync and WebSocket),
# stats, stop and removal, images.
#
#   VELARX_BINDIR=target/debug IMAGE=localhost:5000/alpine:chunked bats tests/e2e/bats/cri.bats
#
# As root, as the CRI is tested (docs/CRI.md); skipped without root, crictl or velarx-cri.

load helpers

cc () { crictl --timeout 120s -r "unix://$CRISOCK" -i "unix://$CRISOCK" "$@" 2> "$WORKDIR/crictl.err"; }

# need_state NAME: NAME is the value the earlier test left in $WORKDIR/NAME
need_state () {
    printf -v "$1" %s "$(cat "$WORKDIR/$1" 2> /dev/null)"
    if [ -z "${!1}" ]; then
        echo "FAIL no $1 of the earlier tests (one failed or did not run)" >&2
        exit 1
    fi
}

# pods_now: the pods of the frontend (a short timeout: it may be gone)
pods_now () { crictl --timeout 10s -r "unix://$CRISOCK" -i "unix://$CRISOCK" pods -q 2> /dev/null; }

# After a test that failed: the pods it made go, so that the next tests,
# which check that no pod is left, do not fail for it.
setup () {
    set +e
    PODS_BEFORE=" $(pods_now | tr '\n' ' ') "
}
teardown () {
    # (a process of a test that holds a port, whatever its end)
    if [ -n "${BINDER:-}" ]; then
        kill "$BINDER" 2> /dev/null
        wait "$BINDER" 2> /dev/null
        BINDER=
    fi
    [ -n "${BATS_TEST_COMPLETED:-}${BATS_TEST_SKIPPED:-}" ] && return 0
    local p
    for p in $(pods_now); do
        case "$PODS_BEFORE" in
        *" $p "*) ;;
        *) cc stopp "$p" > /dev/null; cc rmp "$p" > /dev/null ;;
        esac
    done
    return 0
}

# gone_with_frontend ENGINE: the engine ENGINE, which was told to end, and
# the frontend on it, the one cri.pid names (a test may have started it
# again), ended: waited for by their pidfds, bounded.  The socket the
# frontend leaves goes then, so that the next one is waited for by its own.
gone_with_frontend () {
    e2e_wait_exit "$1"
    CRI_PID=$(cat "$WORKDIR/cri.pid")
    e2e_wait_exit "$CRI_PID" && rm -f "$CRISOCK"
}

# the frontend, with the options the tests of the file need (its log is appended to)
start_frontend () {
    "$BIN/velarx-cri" --config "$XDG_CONFIG_HOME/velarx/cri.toml" --socket "$CRISOCK" --engine-socket "$ESOCK" --pod-network= \
        --pinned-image "*/${IMAGE##*/}" --rdt-class gold --allowed-annotation io.kubernetes.cri-o.seccompNotifierAction --allowed-annotation seccomp-notifier-action.crio.io --absent-mount-source-to-reject "$WORKDIR/rejected" --blockio-config "$WORKDIR/blockio.json" --metrics-address "127.0.0.1:$METRICS_PORT" --metrics-socket "$WORKDIR/metrics.sock" >> "$WORKDIR/cri.log" 2>&1 3>&- &
    CRI_PID=$!
    echo "$CRI_PID" > "$WORKDIR/cri.pid"
    export CRI_PID
}

setup_file () {
    # (the CRI is run and tested as root, as a kubelet runs it: docs/CRI.md)
    [ "$(id -u)" = 0 ] || skip "the CRI is tested as root"
    command -v crictl > /dev/null || skip "crictl is not installed"
    # (the tests wait for the trace points of the engine)
    export E2E_TRACE=1
    e2e_setup_file
    e2e_need_cri
    export IMAGE=${IMAGE:-$E2E_REGISTRY/alpine:chunked}
    export CRISOCK=$WORKDIR/cri.sock
    mkdir -p "$WORKDIR/logs"
    chmod 700 "$XDG_RUNTIME_DIR"
    mkdir -p "$WORKDIR/cni/bin" "$WORKDIR/cni/conf"
    # (the last table of the file is [containers])
    printf 'device_ownership_from_security_context = true\n' >> "$XDG_CONFIG_HOME/velarx/config.toml"
    cat >> "$XDG_CONFIG_HOME/velarx/config.toml" <<TOML
[runtimes.logged]
path = "$WORKDIR/logged-runtime"
allowed_annotations = ["*.crio.io"]
[runtimes.gated]
path = "$WORKDIR/gated-runtime"
infra_container = false
[pull]
policy_dir = "$WORKDIR/policies"
[network.cni]
conf_dir = "$WORKDIR/cni/conf"
bin_dirs = ["$WORKDIR/cni/bin"$([ -n "${VELARX_CNI_PLUGINS:-}" ] && printf ', "%s"' "$VELARX_CNI_PLUGINS")]
cache_dir = "$WORKDIR/cni/cache"
TOML
    cat > "$XDG_CONFIG_HOME/velarx/cri.toml" <<TOML
[cri]
additional_devices = ["/dev/null:/dev/node-null:rw"]
default_mounts_file = "$WORKDIR/mounts.conf"
TOML
    # the mounts of every container: one whose source is there, one not
    mkdir -p "$WORKDIR/node-secrets"
    echo s3cret > "$WORKDIR/node-secrets/token"
    printf '%s\n' "$WORKDIR/node-secrets:/run/node-secrets" "$WORKDIR/absent:/run/absent" > "$WORKDIR/mounts.conf"
    # a policy for the namespace `locked`: it rejects every image
    mkdir -p "$WORKDIR/policies"
    echo '{"default": [{"type": "reject"}]}' > "$WORKDIR/policies/locked.json"
    # a runtime handler: a script that says what it is asked, then is crun
    CRUN=$(command -v crun)
    printf '#!/bin/sh\necho "$@" >> "%s/runtime.log"\nexec %s "$@"\n' "$WORKDIR" "$CRUN" > "$WORKDIR/logged-runtime"
    # another: its create says it is there (gate.held) and waits for a line of
    # the FIFO gate, when there is one
    cat > "$WORKDIR/gated-runtime" <<SH
#!/bin/sh
case " \$* " in
*" create "*) if [ -p "$WORKDIR/gate" ]; then : > "$WORKDIR/gate.held"; read -r _ < "$WORKDIR/gate"; fi ;;
esac
exec $CRUN "\$@"
SH
    chmod +x "$WORKDIR/logged-runtime" "$WORKDIR/gated-runtime"
    # the registry of the tests speaks plain HTTP (the engine has this environment)
    mkdir -p "$XDG_CONFIG_HOME/velarx"
    # (and REGISTRY_INSECURE, the registries of tests/cri/run-all.sh)
    # shellcheck disable=SC2086
    printf '%s\n' "$E2E_REGISTRY" ${REGISTRY_INSECURE:-} | sort -u | while read -r r; do
        printf '[[registry]]\nlocation = "%s"\ninsecure = true\n' "$r"
    done > "$XDG_CONFIG_HOME/velarx/registries.conf"
    export VELARX_REGISTRIES_CONF=${VELARX_REGISTRIES_CONF:-$XDG_CONFIG_HOME/velarx/registries.conf}
    # a block IO class on the device of the work directory (when it is one)
    BLOCKDEV=$(findmnt -n -o MAJ:MIN -T "$WORKDIR" | tr -d ' ')
    # (the io controller takes whole disks: the disk of a partition)
    [ -e "/sys/dev/block/$BLOCKDEV/partition" ] && BLOCKDEV=$(cat "/sys/dev/block/$BLOCKDEV/../dev")
    export BLOCKDEV
    printf '{"classes": {"slow": {"weight": 100, "devices": [{"path": "/dev/block/%s", "read_bps": 10485760}]}}}\n' "$BLOCKDEV" > "$WORKDIR/blockio.json"
    METRICS_PORT=$(free_port)
    export METRICS_PORT
    # the engine of the test (root does not read $XDG_CONFIG_HOME: told); the
    # frontend talks to its socket and starts nothing
    e2e_start_daemon
    start_frontend
    # (the socket, unless the process ends first)
    e2e_wait_path_of "$CRISOCK" "$CRI_PID" 60 && test -S "$CRISOCK" || { echo "velarx-cri does not start"; tail "$WORKDIR/cri.log"; exit 1; }
}

teardown_file () {
    set +e
    [ -n "${WORKDIR:-}" ] || return 0
    . "$E2E_DIR/cleanup.sh"
    if test -n "${REF_CRI_PID:-}"; then
        kill -INT "$REF_CRI_PID" 2> /dev/null
        e2e_wait_exit "$REF_CRI_PID"
        kill -KILL "$REF_CRI_PID" 2> /dev/null
    fi
    if test -n "${CNI_CRI_PID:-}"; then
        kill -INT "$CNI_CRI_PID" 2> /dev/null
        e2e_wait_exit "$CNI_CRI_PID"
        kill -KILL "$CNI_CRI_PID" 2> /dev/null
    fi
    if test -n "${CRI_PID:-}"; then
        kill -INT "$CRI_PID" 2> /dev/null
        e2e_wait_exit "$CRI_PID"
        kill -KILL "$CRI_PID" 2> /dev/null
    fi
    e2e_remove_containers "$SH" "$ESOCK"
    for p in $(e2e_store_processes "$WORKDIR" | awk '{ print $1 }'); do kill -INT "$p" 2> /dev/null; done
    e2e_detach_mounts "$WORKDIR"
    e2e_teardown_file
}

@test "the credentials of the sandbox image need a sandbox image" {
    run "$BIN/velarx-cri" --socket "$WORKDIR/never.sock" --sandbox-image-auth-file "$WORKDIR/auth.json"
    check "refused" 2 "$status"
    check_match "naming the option it needs" "--sandbox-image" "$output"
}

@test "the version of the runtime" {
    check_match "version" "RuntimeName: +velarx" "$(cc version)"
}

@test "the metrics count the calls by RPC and code" {
    cc version > /dev/null
    check_match "a call of the CRI" 'velarx_cri_calls_total{operation="Version",code="Ok"} [1-9]' \
        "$(curl -s "http://127.0.0.1:$METRICS_PORT/metrics")"
    check "another path is a 404" 404 "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$METRICS_PORT/other")"
    check_match "the series of CRI-O, on the unix socket" 'velarx_cri_operations_total{operation="Version"} [1-9]' \
        "$(curl -s --unix-socket "$WORKDIR/metrics.sock" http://localhost/metrics)"
}

@test "the frontend is confined" {
    # the frontend confined itself: no new privileges, a seccomp filter, no
    # capability; every thread (those of its runtime are made after it)
    check "confined: no new privileges, seccomp filter, no capability" "CapEff: 0000000000000000 NoNewPrivs: 1 Seccomp: 2" \
        "$(for t in /proc/"$CRI_PID"/task/*; do awk '/^(NoNewPrivs|Seccomp|CapEff):/ { printf "%s%s %s", sep, $1, $2; sep = " " } END { print "" }' "$t/status"; done | sort -u)"
}

@test "another user is not served" {
    command -v setpriv > /dev/null || skip "no setpriv"
    # whatever the permissions of the socket say, only root and the user of the
    # process are served (the check needs a user to be)
    # (the engine refuses to start in a directory of another mode: put it
    # back whatever the checks say)
    mode=$(stat -c %a "$WORKDIR")
    chmod 0711 "$WORKDIR"; chmod 0666 "$CRISOCK"
    out=$(setpriv --reuid=65534 --regid=65534 --clear-groups crictl --timeout 10s -r "unix://$CRISOCK" version 2>&1)
    status=$?
    chmod 0600 "$CRISOCK"; chmod "$mode" "$WORKDIR"
    check "another user is not served" 1 $(( status != 0 ? 1 : 0 ))
    check_match "another user: the connection is closed" "EOF|connection|closed|Unavailable|unavailable" "$out"
}

@test "pull and list the image" {
    cc pull "$IMAGE" > /dev/null
    check "pull" 0 $?
    name=${IMAGE##*/}
    check_match "images" "${name%%:*}" "$(cc images)"
    check_match "the image of --pinned-image is pinned" '"pinned":true' "$(cc images -o json | tr -d ' \n')"
}

@test "run a sandbox" {
    cat > "$WORKDIR/pod.json" <<JSON
{"metadata": {"name": "web", "namespace": "default", "uid": "u1", "attempt": 0},
 "hostname": "webhost", "log_directory": "$WORKDIR/logs",
 "labels": {"app": "web"}, "annotations": {"note": "hi"},
 "linux": {"security_context": {"namespace_options": {"network": 0, "pid": 1, "ipc": 0}}}}
JSON
    cat > "$WORKDIR/ctr.json" <<JSON
{"metadata": {"name": "main"}, "image": {"image": "$IMAGE"}, "log_path": "main.log",
 "command": ["sh", "-c", "echo hello; echo oops >&2; sleep 300"],
 "envs": [{"key": "FOO", "value": "bar"}], "labels": {"l": "1"}, "annotations": {"a": "1"}}
JSON
    pod=$(cc runp "$WORKDIR/pod.json")
    check "runp" 0 $?
    check_match "pods" "web +default" "$(cc pods)"
    check "pod state" SANDBOX_READY "$(cc inspectp "$pod" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["state"])')"
    echo "$pod" > "$WORKDIR/pod"
}

@test "create and start a container, its log" {
    need_state pod
    ctr=$(cc create "$pod" "$WORKDIR/ctr.json" "$WORKDIR/pod.json")
    check "create" 0 $?
    cc start "$ctr" > /dev/null
    check "start" 0 $?
    check_match "ps" "Running +main" "$(cc ps)"
    e2e_wait_line "$WORKDIR/logs/main.log" .
    check_match "the log is in the CRI format" ' stdout F hello' "$(cat "$WORKDIR/logs/main.log")"
    check_match "logs" "hello" "$(cc logs "$ctr")"
    echo "$ctr" > "$WORKDIR/ctr"
}

@test "exec in the container, sync, WebSocket and SPDY" {
    need_state ctr
    check "exec sync" "out" "$(cc exec -s "$ctr" sh -c 'echo out')"
    cc exec -s "$ctr" sh -c 'exit 3' > /dev/null
    check "exec sync: the exit code" 1 $?
    check_match "exec sync: the exit code is reported" "exited with 3" "$(cat "$WORKDIR/crictl.err")"
    check "exec over WebSocket" "ws" "$(cc exec --transport websocket "$ctr" echo ws)"
    check "exec over SPDY (the default of crictl)" "sp" "$(cc exec "$ctr" echo sp)"
    check "env" "bar" "$(cc exec -s "$ctr" sh -c 'echo $FOO')"
}

@test "a large input and its output go together, over SPDY and WebSocket" {
    need_state ctr
    # (a counter, so that a stream gone wrong shows where: cmp names the
    # first byte that differs, or the end of the short output)
    seq -f '%010g' 1 999999 > "$WORKDIR/counter.in"
    local transport bad
    for transport in spdy websocket; do
        bad=
        cc exec --transport "$transport" -i "$ctr" cat < "$WORKDIR/counter.in" > "$WORKDIR/counter.out"
        if ! cmp -s "$WORKDIR/counter.in" "$WORKDIR/counter.out"; then
            bad=$(cmp "$WORKDIR/counter.in" "$WORKDIR/counter.out" 2>&1 | head -1 | sed "s|$WORKDIR/||g")
        fi
        check "11 MB through exec -i cat over $transport" "" "$bad"
    done
}

@test "an exec without a terminal is killed when its client goes away, over SPDY and WebSocket" {
    need_state ctr
    sleeping () { cc exec -s "$ctr" sh -c "ps | grep -c '[s]leep $1'; true"; }
    local n transport client pid
    for n in 771 773; do
        transport=spdy
        [ "$n" = 771 ] || transport=websocket
        # (the exec says it runs, then becomes the sleep: the same process)
        crictl -r "unix://$CRISOCK" -i "unix://$CRISOCK" exec --transport "$transport" -i "$ctr" \
            sh -c "echo up; exec sleep $n" < /dev/null > "$WORKDIR/exec-$n.out" 2>&1 3>&- &
        client=$!
        e2e_wait_line "$WORKDIR/exec-$n.out" '^up$' || e2e_die "the exec over $transport does not run"
        pid=$(pgrep -fx "(sh -c echo up; exec )?sleep $n")
        check_match "the process of the exec over $transport" '^[0-9]+$' "$pid"
        kill -KILL "$client"
        wait "$client" 2> /dev/null
        # (its end is the event)
        e2e_wait_exit "$pid" 30
        check "the exec over $transport ends with its client" 0 $?
        check "no sleep $n is left after its client was killed" 0 "$(sleeping "$n")"
    done
}

@test "stats, inspect, imagefsinfo" {
    need_state ctr
    check_match "stats" "main" "$(cc stats)"
    check_match "inspect: labels" '"l": "1"' "$(cc inspect "$ctr")"
    check_match "imagefsinfo" "usedBytes" "$(cc imagefsinfo)"
    check_match "imagefsinfo: the inodes in use" "^[1-9][0-9]*$" \
        "$(cc imagefsinfo | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["status"]["imageFilesystems"][0]["inodesUsed"]["value"])')"
    need_state pod
    check_match "the verbose status of the container: its process and sandbox" "^[1-9][0-9]* $pod$" \
        "$(cc inspect "$ctr" | python3 -I -c 'import json, sys; i = json.load(sys.stdin)["info"]; print(i["pid"], i["sandboxID"])')"
    check_match "the verbose status of the sandbox: its process and its network namespace" "^0 /proc/[0-9]+/fd/[0-9]+ crun$" \
        "$(cc inspectp "$pod" | python3 -I -c 'import json, sys; i = json.load(sys.stdin)["info"]; print(i["pid"], i["netnsPath"], i["runtimeType"])')"
}

@test "stop and remove the container and the sandbox" {
    need_state pod
    need_state ctr
    cc stop "$ctr" > /dev/null
    check "stop" 0 $?
    check_match "an exited container" "Exited +main" "$(cc ps -a)"
    cc rm "$ctr" > /dev/null
    check "rm" 0 $?
    cc stopp "$pod" > /dev/null
    check "stopp" 0 $?
    cc rmp "$pod" > /dev/null
    check "rmp" 0 $?
}

# free_port: a TCP port nothing listens on (the bind is released at once)
free_port () {
    python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}

# tcp_read PORT: what the server on 127.0.0.1:PORT says, first line
tcp_read () {
    python3 -I -c '
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=5)
print(s.makefile().readline().strip())' "$1"
}

# wait_tcp PORT LOG [N]: the first line the server on 127.0.0.1:PORT says,
# once LOG (a CRI log) told N (1) times that `nc -lv` listens: it says so
# after listen(2), the line is the event
wait_tcp () {
    e2e_wait_line "$2" 'listening on ' 20 "${3:-1}" && tcp_read "$1"
}

# wait_forwarding OUT: until `crictl port-forward`, its output in OUT,
# listens on its local port (it says so)
wait_forwarding () {
    e2e_wait_line "$1" '^Forwarding from ' 20 || e2e_die "port-forward does not listen: $(cat "$1")"
}

@test "a pod of two containers: host mounts, DNS, a published port, logs, stats, port-forward" {
    local hp lp
    hp=$(free_port); lp=$(free_port)
    mkdir -p "$WORKDIR/hostdir"
    echo from-host > "$WORKDIR/hostdir/f"
    cat > "$WORKDIR/pod2.json" <<JSON
{"metadata": {"name": "two", "namespace": "default", "uid": "u2", "attempt": 0},
 "hostname": "twohost", "log_directory": "$WORKDIR/logs",
 "dns_config": {"servers": ["10.1.1.1"], "searches": ["x.test"], "options": ["ndots:3"]},
 "port_mappings": [{"protocol": 0, "container_port": 8080, "host_port": $hp, "host_ip": "127.0.0.1"}]}
JSON
    cat > "$WORKDIR/srv.json" <<JSON
{"metadata": {"name": "srv"}, "image": {"image": "$IMAGE"}, "log_path": "srv.log",
 "command": ["sh", "-c", "echo up; while true; do echo served | nc -lv -p 8080; done"],
 "mounts": [{"container_path": "/data", "host_path": "$WORKDIR/hostdir", "selinux_relabel": true}]}
JSON
    cat > "$WORKDIR/side.json" <<JSON
{"metadata": {"name": "side"}, "image": {"image": "$IMAGE"}, "log_path": "side.log",
 "command": ["sh", "-c", "cat /ro/f; sleep 300"],
 "mounts": [{"container_path": "/ro", "host_path": "$WORKDIR/hostdir", "readonly": true, "selinux_relabel": true}]}
JSON
    cc pull "$IMAGE" > /dev/null
    pod=$(cc runp "$WORKDIR/pod2.json")
    check "runp" 0 $?
    srv=$(cc create "$pod" "$WORKDIR/srv.json" "$WORKDIR/pod2.json")
    check "create the first container" 0 $?
    side=$(cc create "$pod" "$WORKDIR/side.json" "$WORKDIR/pod2.json")
    check "create the second container" 0 $?
    cc start "$srv" > /dev/null
    check "start the first container" 0 $?
    cc start "$side" > /dev/null
    check "start the second container" 0 $?

    check "the published port answers" served "$(wait_tcp "$hp" "$WORKDIR/logs/srv.log")"
    check "the sandbox has the hostname" twohost "$(cc exec -s "$srv" hostname)"
    check "the second container shares the hostname" twohost "$(cc exec -s "$side" hostname)"
    check_match "DNS of the sandbox: server" "nameserver 10.1.1.1" "$(cc exec -s "$srv" cat /etc/resolv.conf)"
    check_match "DNS of the sandbox: search" "search x.test" "$(cc exec -s "$side" cat /etc/resolv.conf)"
    check "a writable host mount" from-host "$(cc exec -s "$srv" cat /data/f)"
    cc exec -s "$srv" sh -c 'echo written > /data/w' > /dev/null
    check "the write reached the host" written "$(cat "$WORKDIR/hostdir/w")"
    check "a read-only host mount: read" from-host "$(cc exec -s "$side" cat /ro/f)"
    cc exec -s "$side" sh -c 'echo no > /ro/x' > /dev/null
    check "a read-only host mount: write refused" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "a read-only host mount: why" "Read-only file system" "$(cat "$WORKDIR/crictl.err")"

    e2e_wait_line "$WORKDIR/logs/srv.log" .
    e2e_wait_line "$WORKDIR/logs/side.log" .
    check_match "the log of the first is in the CRI format" ' stdout F up' "$(cat "$WORKDIR/logs/srv.log")"
    check_match "the log of the second" ' stdout F from-host' "$(cat "$WORKDIR/logs/side.log")"
    check_match "the containers are listed with the pod" "srv.*two|side.*two" "$(cc ps --pod "$pod" -o json | python3 -I -c 'import json, sys; print(" ".join(c["metadata"]["name"] + " two" for c in json.load(sys.stdin)["containers"]))')"
    check_match "stats of the containers" "srv" "$(cc stats -a)"
    check_match "stats of the pod" "two" "$(cc statsp)"

    # port-forward to the port of the pod: no host port needed
    cc port-forward "$pod" "$lp:8080" > "$WORKDIR/pf.out" 2>&1 3>&- &
    pf=$!
    wait_forwarding "$WORKDIR/pf.out"
    check "port-forward" served "$(wait_tcp "$lp" "$WORKDIR/logs/srv.log" 2)"
    kill "$pf" 2> /dev/null; wait "$pf" 2> /dev/null

    cc stop "$srv" "$side" > /dev/null
    check "stop both" 0 $?
    cc rm "$srv" "$side" > /dev/null
    check "remove both" 0 $?
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    check "the pod is removed" "" "$(cc pods -q)"
}

@test "a pod on the host network: port-forward reaches the port in the host's namespace" {
    local hn lp
    hn=$(free_port); lp=$(free_port)
    cat > "$WORKDIR/hpod.json" <<JSON
{"metadata": {"name": "hostnet", "namespace": "default", "uid": "u3", "attempt": 0},
 "log_directory": "$WORKDIR/logs",
 "dns_config": {"servers": ["10.1.1.1"], "searches": ["x.test"], "options": ["ndots:3"]},
 "linux": {"security_context": {"namespace_options": {"network": 2}}}}
JSON
    cat > "$WORKDIR/hsrv.json" <<JSON
{"metadata": {"name": "hsrv"}, "image": {"image": "$IMAGE"}, "log_path": "hsrv.log",
 "command": ["sh", "-c", "while true; do echo hostnet | nc -lv -p $hn; done"]}
JSON
    pod=$(cc runp "$WORKDIR/hpod.json")
    check "runp on the host network" 0 $?
    ctr=$(cc create "$pod" "$WORKDIR/hsrv.json" "$WORKDIR/hpod.json")
    cc start "$ctr" > /dev/null
    check "start" 0 $?
    # (the kubelet's ClusterFirstWithHostNet)
    check "the DNS settings of the pod" "search x.test
nameserver 10.1.1.1
options ndots:3" "$(cc exec -s "$ctr" cat /etc/resolv.conf)"
    check "the server is on the host's port" hostnet "$(wait_tcp "$hn" "$WORKDIR/logs/hsrv.log")"
    cc port-forward "$pod" "$lp:$hn" > "$WORKDIR/pf2.out" 2>&1 3>&- &
    pf=$!
    wait_forwarding "$WORKDIR/pf2.out"
    check "port-forward in the host network" hostnet "$(wait_tcp "$lp" "$WORKDIR/logs/hsrv.log" 2)"
    kill "$pf" 2> /dev/null; wait "$pf" 2> /dev/null
    cc stop "$ctr" > /dev/null
    cc rm "$ctr" > /dev/null
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "what the engine cannot do or the request contradicts is refused, not ignored" {
    cat > "$WORKDIR/rpod.json" <<JSON
{"metadata": {"name": "refuse", "namespace": "default", "uid": "u4", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    pod=$(cc runp "$WORKDIR/rpod.json")
    check "runp" 0 $?
    mkdir -p "$WORKDIR/rro"
    local base="\"metadata\": {\"name\": \"r\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"]"
    # a recursive read-only mount that is read-write
    echo "{$base, \"mounts\": [{\"container_path\": \"/m\", \"host_path\": \"$WORKDIR/rro\", \"recursive_read_only\": true}]}" > "$WORKDIR/r1.json"
    cc create "$pod" "$WORKDIR/r1.json" "$WORKDIR/rpod.json" > /dev/null
    check "recursive read-only needs read-only" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "and says so" "readonly must be set" "$(cat "$WORKDIR/crictl.err")"
    # the host network in a pod that has its own
    echo "{$base, \"linux\": {\"security_context\": {\"namespace_options\": {\"network\": 2}}}}" > "$WORKDIR/r2.json"
    cc create "$pod" "$WORKDIR/r2.json" "$WORKDIR/rpod.json" > /dev/null
    check "the host network of a container in a pod with its own" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "and says so" "host's network namespace" "$(cat "$WORKDIR/crictl.err")"
    # an allowed recursive read-only mount is read-only in the container
    echo "{$base, \"mounts\": [{\"container_path\": \"/m\", \"host_path\": \"$WORKDIR/rro\", \"readonly\": true, \"recursive_read_only\": true}]}" > "$WORKDIR/r3.json"
    ctr=$(cc create "$pod" "$WORKDIR/r3.json" "$WORKDIR/rpod.json")
    check "a recursive read-only mount is created" 0 $?
    cc start "$ctr" > /dev/null
    check "and the container starts" 0 $?
    cc exec -s "$ctr" touch /m/x > /dev/null
    check "and it is read-only" 1 $(( $? != 0 ? 1 : 0 ))
    check "the runtime handlers say that they support recursive read-only mounts" true \
        "$(cc info | python3 -I -c 'import json, sys; print(str(all(h["features"]["recursive_read_only_mounts"] for h in json.load(sys.stdin)["runtimeHandlers"])).lower())')"
    cc stop "$ctr" > /dev/null
    cc rm "$ctr" > /dev/null
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "the signature policy of the namespace of the pod judges the pull" {
    for ns in locked default; do
        cat > "$WORKDIR/ns-$ns.json" <<JSON
{"metadata": {"name": "p", "namespace": "$ns", "uid": "u8", "attempt": 0}, "log_directory": "$WORKDIR/logs"}
JSON
    done
    cc pull --pod-config "$WORKDIR/ns-locked.json" "$IMAGE" > /dev/null
    check "a pull for the namespace that has a policy is judged by it" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "which rejects the image" "signature policy.*rejects" "$(cat "$WORKDIR/crictl.err")"
    cc pull --pod-config "$WORKDIR/ns-default.json" "$IMAGE" > /dev/null
    check "a namespace with no policy file has the engine's" 0 $?
    cc pull "$IMAGE" > /dev/null
    check "and a pull for no pod too" 0 $?
}

@test "an absent source of a mount is made as a directory unless it is to be rejected" {
    cat > "$WORKDIR/apod.json" <<JSON
{"metadata": {"name": "absent", "namespace": "default", "uid": "u5", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    pod=$(cc runp "$WORKDIR/apod.json")
    check "runp" 0 $?
    local base="\"metadata\": {\"name\": \"a\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"]"
    echo "{$base, \"mounts\": [{\"container_path\": \"/m\", \"host_path\": \"$WORKDIR/made/sub\"}]}" > "$WORKDIR/a1.json"
    ctr=$(cc create "$pod" "$WORKDIR/a1.json" "$WORKDIR/apod.json")
    check "an absent source is no error" 0 $?
    check "the engine made it a directory" yes "$(test -d "$WORKDIR/made/sub" && echo yes)"
    cc rm "$ctr" > /dev/null
    echo "{$base, \"mounts\": [{\"container_path\": \"/m\", \"host_path\": \"$WORKDIR/rejected\"}]}" > "$WORKDIR/a2.json"
    cc create "$pod" "$WORKDIR/a2.json" "$WORKDIR/apod.json" > /dev/null
    check "an absent source of the list is refused" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "naming the path" "rejected" "$(cat "$WORKDIR/crictl.err")"
    check "and is not made" no "$(test -e "$WORKDIR/rejected" && echo yes || echo no)"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "a block IO class of the node is the weight and the limits of the cgroup of a container" {
    case "$BLOCKDEV" in 0:*) skip "the work directory is not on a block device" ;; esac
    grep -q io /sys/fs/cgroup/cgroup.controllers || skip "no io controller"
    cat > "$WORKDIR/bpod.json" <<JSON
{"metadata": {"name": "blockio", "namespace": "default", "uid": "u6", "attempt": 0},
 "log_directory": "$WORKDIR/logs", "annotations": {"io.kubernetes.cri.blockio-class": "slow"}}
JSON
    cc pull "$IMAGE" > /dev/null
    pod=$(cc runp "$WORKDIR/bpod.json")
    check "runp" 0 $?
    echo "{\"metadata\": {\"name\": \"b\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"]}" > "$WORKDIR/b1.json"
    ctr=$(cc create "$pod" "$WORKDIR/b1.json" "$WORKDIR/bpod.json")
    check "a container of a pod with the class is made" 0 $?
    cc start "$ctr" > /dev/null
    check_match "its io.max has the limit of the class" "$BLOCKDEV rbps=10485760" "$(cc exec -s "$ctr" cat /sys/fs/cgroup/io.max)"
    echo "{\"metadata\": {\"name\": \"c\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"], \"annotations\": {\"io.kubernetes.cri.blockio-class\": \"nosuch\"}}" > "$WORKDIR/b2.json"
    cc create "$pod" "$WORKDIR/b2.json" "$WORKDIR/bpod.json" > /dev/null
    check "a class the node does not have is refused" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "naming it and the classes there are" "nosuch.*slow" "$(cat "$WORKDIR/crictl.err")"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "an RDT class of a pod is a group of resctrl, and a host without resctrl refuses it" {
    [ -d /sys/fs/resctrl/info ] && skip "resctrl is mounted here: the group is the operator's"
    cat > "$WORKDIR/rpod2.json" <<JSON
{"metadata": {"name": "rdt", "namespace": "default", "uid": "u7", "attempt": 0},
 "log_directory": "$WORKDIR/logs", "annotations": {"io.kubernetes.cri.rdt-class": "gold"}}
JSON
    pod=$(cc runp "$WORKDIR/rpod2.json")
    check "runp" 0 $?
    echo "{\"metadata\": {\"name\": \"r\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"]}" > "$WORKDIR/r4.json"
    cc create "$pod" "$WORKDIR/r4.json" "$WORKDIR/rpod2.json" > /dev/null
    check "the class is refused" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "saying what the host lacks" "resctrl file system, which is not mounted" "$(cat "$WORKDIR/crictl.err")"
    sed 's/"gold"/"..\/..\/..\/etc"/' "$WORKDIR/rpod2.json" > "$WORKDIR/rpod3.json"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    pod=$(cc runp "$WORKDIR/rpod3.json")
    cc create "$pod" "$WORKDIR/r4.json" "$WORKDIR/rpod3.json" > /dev/null
    check "a class that is a path is refused" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "as one the node does not allow" "is not one the node allows" "$(cat "$WORKDIR/crictl.err")"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "the seccomp notifier: a call the profile denies stops the container (action stop) and is named, or is only logged" {
    cat > "$WORKDIR/npod.json" <<JSON
{"metadata": {"name": "notifier", "namespace": "default", "uid": "u9", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    cc pull "$IMAGE" > /dev/null
    pod=$(cc runp "$WORKDIR/npod.json")
    check "runp" 0 $?
    # a profile of the test that denies mkdir (the default profile's denials are
    # not calls a shell makes)
    echo '{"defaultAction": "SCMP_ACT_ALLOW", "syscalls": [{"names": ["mkdir", "mkdirat"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}]}' > "$WORKDIR/nomkdir.json"
    # (the denied call is made once the test says go, after the start
    # returned and the fifo is there: the workload says "ready" then, and
    # "after" once the call is done, in its log)
    local cmd='"command": ["sh", "-c", "mkfifo /tmp/go && echo ready; read x < /tmp/go; mkdir /x 2> /tmp/err; echo $? > /tmp/after; echo after; sleep 300"]'
    local sc="\"linux\": {\"security_context\": {\"seccomp\": {\"profile_type\": 2, \"localhost_ref\": \"$WORKDIR/nomkdir.json\"}}}"
    echo "{\"metadata\": {\"name\": \"n1\"}, \"image\": {\"image\": \"$IMAGE\"}, \"log_path\": \"n1.log\", $cmd, $sc, \"annotations\": {\"io.kubernetes.cri-o.seccompNotifierAction\": \"stop\"}}" > "$WORKDIR/n1.json"
    echo "{\"metadata\": {\"name\": \"n2\"}, \"image\": {\"image\": \"$IMAGE\"}, \"log_path\": \"n2.log\", $cmd, $sc, \"annotations\": {\"seccomp-notifier-action.crio.io\": \"\"}}" > "$WORKDIR/n2.json"
    stopper=$(cc create "$pod" "$WORKDIR/n1.json" "$WORKDIR/npod.json")
    check "a container with the notifier is made" 0 $?
    logger=$(cc create "$pod" "$WORKDIR/n2.json" "$WORKDIR/npod.json")
    cc start "$stopper" > /dev/null
    cc start "$logger" > /dev/null
    e2e_wait_line "$WORKDIR/logs/n1.log" ' stdout F ready$' 20
    check "the stopper's fifo is there" 0 $?
    e2e_wait_line "$WORKDIR/logs/n2.log" ' stdout F ready$' 20
    check "the logger's fifo is there" 0 $?
    cc exec -s "$stopper" sh -c 'echo > /tmp/go' > /dev/null
    cc exec -s "$logger" sh -c 'echo > /tmp/go' > /dev/null
    e2e_wait_condition "$stopper" exited 20
    check "action stop: the container is stopped" CONTAINER_EXITED "$(cc inspect "$stopper" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["state"])')"
    check_match "and its status names the call" "called mkdir" "$(cc inspect "$stopper" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["message"])')"
    check "the log only container goes on after its denied call" CONTAINER_RUNNING "$(cc inspect "$logger" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["state"])')"
    e2e_wait_line "$WORKDIR/logs/n2.log" ' stdout F after$' 20
    check "the call failed (the exit status of mkdir) as the profile says" 1 "$(cc exec -s "$logger" cat /tmp/after)"
    check_match "with the error of the rule, EPERM" "Operation not permitted" "$(cc exec -s "$logger" cat /tmp/err)"
    check_match "and the engine logged the call" "seccomp notifier of .*mkdir, which the profile denies, has been called 1 time" "$(cat "$WORKDIR/daemon.log")"
    # (velarx-cri logs what it counted)
    e2e_wait_line "$WORKDIR/cri.log" "the seccomp notifier of the container k8s_n2_notifier_[^ ]* answered mkdir: 1 time" 20
    check_match "the metrics count the call by container and name" \
        'velarx_cri_containers_seccomp_notifier_count_total\{name="k8s_n2_notifier_[^"]*",syscall="mkdir"\} 1' \
        "$(curl -s --unix-socket "$WORKDIR/metrics.sock" http://localhost/metrics)"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    check "the sockets of the notifiers are gone with the containers" 0 "$(ls "$XDG_RUNTIME_DIR"/velarx*/sn-*.sock 2> /dev/null | wc -l)"
}

@test "the seccomp notifier: the monitor answers the container's own calls and its execs after the engine started again" {
    cat > "$WORKDIR/npod2.json" <<JSON
{"metadata": {"name": "notifier2", "namespace": "default", "uid": "u10", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    cc pull "$IMAGE" > /dev/null
    pod=$(cc runp "$WORKDIR/npod2.json")
    echo '{"defaultAction": "SCMP_ACT_ALLOW", "syscalls": [{"names": ["mkdir", "mkdirat"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}]}' > "$WORKDIR/nomkdir2.json"
    local sc="\"linux\": {\"security_context\": {\"seccomp\": {\"profile_type\": 2, \"localhost_ref\": \"$WORKDIR/nomkdir2.json\"}}}"
    echo "{\"metadata\": {\"name\": \"n3\"}, \"image\": {\"image\": \"$IMAGE\"}, \"log_path\": \"n3.log\", \"command\": [\"sh\", \"-c\", \"mkfifo /tmp/go && echo ready; read x < /tmp/go; mkdir /x 2> /tmp/err; echo \$? > /tmp/after; echo after; sleep 300\"], $sc, \"annotations\": {\"io.kubernetes.cri-o.seccompNotifierAction\": \"\"}}" > "$WORKDIR/n3.json"
    ctr=$(cc create "$pod" "$WORKDIR/n3.json" "$WORKDIR/npod2.json")
    cc start "$ctr" > /dev/null
    e2e_wait_line "$WORKDIR/logs/n3.log" ' stdout F ready$' 20
    check "its fifo is there" 0 $?
    check "an exec works" hi "$(cc exec -s "$ctr" echo hi)"
    # the engine ends and starts again (the containers go on)
    local engine; engine=$(cat "$WORKDIR/daemon.pid")
    kill -INT "$engine"
    gone_with_frontend "$engine"
    e2e_start_daemon
    start_frontend
    e2e_wait_path_of "$CRISOCK" "$CRI_PID" 60
    check "the container still runs" CONTAINER_RUNNING "$(cc inspect "$ctr" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["state"])')"
    check "an exec works after the engine started again" hi "$(cc exec -s "$ctr" echo hi)"
    check_match "and a call the profile denies in it is answered with the profile's error" "Operation not permitted" "$(cc exec -s "$ctr" sh -c 'mkdir /x 2>&1; true')"
    # the container's own process makes its denied call only now, after the
    # engine started again: its listener is the monitor's, not the engine's
    cc exec -s "$ctr" sh -c 'echo > /tmp/go' > /dev/null
    e2e_wait_line "$WORKDIR/logs/n3.log" ' stdout F after$' 10
    check "the own call of the container failed" 1 "$(cc exec -s "$ctr" cat /tmp/after)"
    # (ENOSYS would say "Function not implemented": this tells the monitor's answer from the lost listener's)
    check_match "with the error of the rule, EPERM" "Operation not permitted" "$(cc exec -s "$ctr" cat /tmp/err)"
    local sockets sock
    sockets=$(ls "$XDG_RUNTIME_DIR"/velarx*/sn-*.sock 2> /dev/null)
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    # (the monitor removes the socket when the container ends)
    for sock in $sockets; do
        e2e_wait_gone "$sock" 5
    done
    check "the sockets of the notifiers are gone with the containers" 0 "$(ls "$XDG_RUNTIME_DIR"/velarx*/sn-*.sock 2> /dev/null | wc -l)"
}

# scrape: the metrics of the frontend, on its unix socket
scrape () { curl -s --unix-socket "$WORKDIR/metrics.sock" http://localhost/metrics; }

@test "the metrics: pulls, a container killed for lack of memory, a monitor gone while its container runs" {
    cc pull "$IMAGE" > /dev/null
    check "pull" 0 $?
    check_match "a pull is counted" 'velarx_cri_image_pulls_success_total [1-9]' "$(scrape)"
    check_match "with the bytes the store had (the image is there)" 'velarx_cri_image_pulls_skipped_bytes_total [1-9]' "$(scrape)"
    check_match "the histogram of the sizes of the layers" 'velarx_cri_image_pulls_layer_size_bucket\{le="\+Inf"\} [0-9]' "$(scrape)"
    cc pull "$E2E_REGISTRY/velarx-no-such-image:1" > /dev/null
    check_match "a pull that failed, by the code of its error" 'velarx_cri_image_pulls_failure_total\{error="[A-Za-z]+"\} [1-9]' "$(scrape)"
    cat > "$WORKDIR/mpod.json" <<JSON
{"metadata": {"name": "metrics", "namespace": "default", "uid": "u-metrics", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    pod=$(cc runp "$WORKDIR/mpod.json")
    check "runp" 0 $?
    # (tail keeps the line of /dev/zero, which never ends, in memory: the
    # container goes past its limit)
    cat > "$WORKDIR/oom.json" <<JSON
{"metadata": {"name": "oom"}, "image": {"image": "$IMAGE"}, "log_path": "oom.log", "command": ["tail", "/dev/zero"],
 "linux": {"resources": {"memory_limit_in_bytes": 33554432}}}
JSON
    oom=$(cc create "$pod" "$WORKDIR/oom.json" "$WORKDIR/mpod.json")
    cc start "$oom" > /dev/null
    e2e_wait_condition "$oom" exited 60
    check "the kernel killed it" OOMKilled "$(cc inspect "$oom" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["reason"])')"
    e2e_wait_line "$WORKDIR/cri.log" "the kernel killed the container k8s_oom_metrics_[^ ]* for lack of memory" 20
    check_match "the metrics count it" 'velarx_cri_containers_oom_total [1-9]' "$(scrape)"
    check_match "by its name" 'velarx_cri_containers_oom_count_total\{name="k8s_oom_metrics_[^"]*"\} 1' "$(scrape)"
    cat > "$WORKDIR/lost.json" <<JSON
{"metadata": {"name": "lost"}, "image": {"image": "$IMAGE"}, "log_path": "lost.log", "command": ["sleep", "300"]}
JSON
    lost=$(cc create "$pod" "$WORKDIR/lost.json" "$WORKDIR/mpod.json")
    cc start "$lost" > /dev/null
    kill -9 "$(pgrep -f -- "^velarx-monitor: ${lost:0:12} ")"
    e2e_wait_line "$WORKDIR/cri.log" "the monitor of the container k8s_lost_metrics_[^ ]* is gone while it runs" 30
    check_match "a monitor gone while its container runs is counted" 'velarx_cri_containers_stopped_monitor_count\{name="k8s_lost_metrics_[^"]*"\} 1' "$(scrape)"
    check_match "the series of CRI-O are there, under velarx's names" 'velarx_cri_operations_total\{operation="PullImage"\} [1-9]' "$(scrape)"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "a pod that only declares an SCTP container port runs; an SCTP host port is refused" {
    cat > "$WORKDIR/sctp.json" <<JSON
{"metadata": {"name": "sctp", "namespace": "default", "uid": "u-sctp", "attempt": 0},
 "log_directory": "$WORKDIR/logs",
 "port_mappings": [{"protocol": 2, "container_port": 38412}]}
JSON
    pod=$(cc runp "$WORKDIR/sctp.json")
    check "a declared SCTP port gets a sandbox" 0 $?
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    sed -i 's/"container_port": 38412/"container_port": 38412, "host_port": 38412/' "$WORKDIR/sctp.json"
    cc runp "$WORKDIR/sctp.json" > /dev/null
    check "an SCTP host port is refused" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "and says so" "SCTP host ports" "$(cat "$WORKDIR/crictl.err")"
}

@test "started by a socket unit: the frontend serves the socket systemd passed" {
    command -v systemd-socket-activate > /dev/null || skip "no systemd-socket-activate"
    local act=$WORKDIR/act.sock ap child i
    systemd-socket-activate -l "$act" "$BIN/velarx-cri" --config "$XDG_CONFIG_HOME/velarx/cri.toml" --engine-socket "$ESOCK" --pod-network= \
        > "$WORKDIR/act.log" 2>&1 3>&- &
    ap=$!
    e2e_wait_path "$act"
    check_match "the version through the passed socket" "RuntimeName: +velarx" \
        "$(crictl --timeout 30s -r "unix://$act" version 2>&1)"
    child=$(pgrep -P "$ap")
    kill -INT $child "$ap" 2> /dev/null
    wait "$ap" 2> /dev/null
    rm -f "$act"
}

@test "the resources of a sandbox and of a container: limits and unified cgroup settings" {
    cat > "$WORKDIR/lpod.json" <<JSON
{"metadata": {"name": "limits", "namespace": "default", "uid": "u5", "attempt": 0},
 "log_directory": "$WORKDIR/logs",
 "linux": {"resources": {"memory_limit_in_bytes": 134217728, "cpu_quota": 50000, "cpu_period": 100000,
                         "cpu_shares": 512, "oom_score_adj": 500,
                         "unified": {"memory.oom.group": "1", "memory.high": "117440512"}}}}
JSON
    cat > "$WORKDIR/lctr.json" <<JSON
{"metadata": {"name": "limited"}, "image": {"image": "$IMAGE"}, "log_path": "limited.log",
 "command": ["sleep", "300"],
 "linux": {"resources": {"memory_limit_in_bytes": 134217728, "unified": {"memory.high": "100663296", "memory.oom.group": "1"}}}}
JSON
    pod=$(cc runp "$WORKDIR/lpod.json")
    check "a sandbox with the resources the kubelet sends" 0 $?
    ctr=$(cc create "$pod" "$WORKDIR/lctr.json" "$WORKDIR/lpod.json")
    check "a container with unified cgroup settings" 0 $?
    cc start "$ctr" > /dev/null
    check "start" 0 $?
    check "memory.high of the container" 100663296 "$(cc exec -s "$ctr" cat /sys/fs/cgroup/memory.high)"
    check "memory.oom.group of the container (the kubelet's, the sandbox's accepted)" 1 \
        "$(cc exec -s "$ctr" cat /sys/fs/cgroup/memory.oom.group)"
    # the limits of the sandbox are those of the cgroup of the pod, the parent of the cgroups of
    # its containers: <pod> of the engine's tree, or the slice of the pod where its containers are scopes (a sandbox with no
    # cgroup parent of an engine with --cgroups=scope)
    pcg=$(find /sys/fs/cgroup -maxdepth 14 -type d \( -name "$pod" -o -name "*-velarx_pod_$pod.slice" \) \
        2> /dev/null | head -1)
    if [ -z "$pcg" ]; then
        echo "FAIL the cgroup of the pod $pod is not in /sys/fs/cgroup" >&2
        exit 1
    fi
    check "memory.max of the cgroup of the pod" 134217728 "$(cat "$pcg/memory.max")"
    check "cpu.max of the cgroup of the pod" "50000 100000" "$(cat "$pcg/cpu.max")"
    check "memory.high of the cgroup of the pod (the kubelet's, at its creation)" 117440512 "$(cat "$pcg/memory.high")"
    # (the engine writes the weight of the pod: 512 shares are 59 in the quadratic conversion
    # of limit-core's weight_of_shares, crun's convert_shares_to_weight, where 1024 is 100)
    check "cpu.weight of the cgroup of the pod" 59 "$(cat "$pcg/cpu.weight")"
    # (the directory of a member is <id> in the engine's tree, next to the `runtime` of the
    # monitors of the pod, and velarx-<id>.scope in the slice; the pod shares no PID
    # namespace: it has no infra container)
    check "the container, alone, is below the cgroup of the pod" 1 "$(find "$pcg" -mindepth 1 -maxdepth 1 -type d ! -name runtime | grep -c .)"
    # the update of the sandbox replaces the limits of the cgroup of the pod
    varlinkctl call "unix:$ESOCK" org.velarx.Engine.PodUpdate \
        "{\"name\": \"$pod\", \"resources\": {\"memory\": 201326592, \"cpu_quota\": 25000, \"cpu_period\": 100000}}" > /dev/null
    check "update of the pod" 0 $?
    check "memory.max after the update" 201326592 "$(cat "$pcg/memory.max")"
    check "cpu.max after the update" "25000 100000" "$(cat "$pcg/cpu.max")"
    check "cpu.weight after the update (none is the default)" 100 "$(cat "$pcg/cpu.weight")"
    check "memory.high after an update that has none (the default)" max "$(cat "$pcg/memory.high")"
    # the update of the kubelet on cgroup v2 has the memory files of the pod with the limits
    varlinkctl call "unix:$ESOCK" org.velarx.Engine.PodUpdate \
        "{\"name\": \"$pod\", \"resources\": {\"memory\": 268435456, \"cpu_quota\": 25000, \"cpu_period\": 100000,
          \"unified\": {\"memory.high\": \"234881024\", \"memory.low\": \"1048576\"}}}" > /dev/null
    check "update of the pod with its memory files" 0 $?
    check "memory.max after it" 268435456 "$(cat "$pcg/memory.max")"
    check "memory.high after it" 234881024 "$(cat "$pcg/memory.high")"
    check "memory.low after it" 1048576 "$(cat "$pcg/memory.low")"
    varlinkctl call "unix:$ESOCK" org.velarx.Engine.PodUpdate \
        "{\"name\": \"$pod\", \"resources\": {\"unified\": {\"memory.max\": \"1\"}}}" > /dev/null 2>&1
    check "a file of the pod that is not one of the three is refused" 1 $?
    check "memory.max after the refusal" 268435456 "$(cat "$pcg/memory.max")"
    # a limit of the update that the kernel refuses after the first: the pod's cgroup is as it was
    varlinkctl call "unix:$ESOCK" org.velarx.Engine.PodUpdate \
        "{\"name\": \"$pod\", \"resources\": {\"memory\": 536870912, \"cpuset_cpus\": \"1000\"}}" > /dev/null 2>&1
    check "an update of the pod that the kernel refuses in part" 1 $?
    check "memory.max after it" 268435456 "$(cat "$pcg/memory.max")"
    cc update --memory 67108864 "$ctr" > /dev/null
    check "an update of the memory limit" 0 $?
    check "memory.max of the container after it" 67108864 "$(cc exec -s "$ctr" cat /sys/fs/cgroup/memory.max)"
    # the resize of the kubelet on cgroup v2 sends the unified files with the limits; crictl cannot,
    # so the engine's call that the frontend makes of it is made here
    # amend UNIFIED [MEMORY [MORE [BLOCK_IO]]]: the update of the kubelet with these files
    amend () {
        local bio=${4:-'{"weight_devices": [], "read_bps": [], "write_bps": [], "read_iops": [], "write_iops": []}'}
        varlinkctl call "unix:$ESOCK" org.velarx.Engine.ContainerAmend \
            "{\"name\": \"$ctr\", \"spec\": {\"memory\": ${2:-201326592}, \"cpu_quota\": 30000, \"cpu_period\": 100000,
              \"block_io\": $bio,
              \"device_rules\": [], \"env\": [], \"unset_env\": [], \"unified\": $1${3:+, $3}}}" > /dev/null 2>&1
    }
    amend '{"memory.high": "max", "memory.oom.group": "0"}'
    check "a resize with the unified files of the kubelet" 0 $?
    check "memory.max after the resize" 201326592 "$(cc exec -s "$ctr" cat /sys/fs/cgroup/memory.max)"
    check "cpu.max after the resize" "30000 100000" "$(cc exec -s "$ctr" cat /sys/fs/cgroup/cpu.max)"
    check "memory.high after the resize" max "$(cc exec -s "$ctr" cat /sys/fs/cgroup/memory.high)"
    check "memory.oom.group after the resize" 0 "$(cc exec -s "$ctr" cat /sys/fs/cgroup/memory.oom.group)"
    check "the status of the container has the new limits" "201326592 30000" "$(cc inspect -o go-template \
        --template '{{.status.resources.linux.memoryLimitInBytes}} {{.status.resources.linux.cpuQuota}}' "$ctr")"
    # a file that is not of the cgroup of the container is refused, and nothing changes (the first
    # is one the kernel would take: the engine's check refuses it)
    for key in cgroup.max.descendants ../memory.max; do
        amend "{\"memory.high\": \"1M\", \"$key\": \"1\"}"
        check "the file $key is refused" 1 $?
    done
    check "memory.high after the refused resizes" max "$(cc exec -s "$ctr" cat /sys/fs/cgroup/memory.high)"
    check "cgroup.max.descendants after the refused resize" max "$(cc exec -s "$ctr" cat /sys/fs/cgroup/cgroup.max.descendants)"
    # the runtime refuses a value after it wrote the files before it (it writes them in the order of
    # their names): the files go back, one the container had set and one it had not
    amend '{"memory.high": "50331648", "memory.low": "1048576", "pids.max": "bogus"}'
    check "a resize the kernel refuses" 1 $?
    check "memory.high after it" max "$(cc exec -s "$ctr" cat /sys/fs/cgroup/memory.high)"
    check "memory.low after it" 0 "$(cc exec -s "$ctr" cat /sys/fs/cgroup/memory.low)"
    # a limit of a later resize replaces the unified file of it that an earlier one set
    amend '{"memory.max": "150994944"}'
    check "a unified memory.max" 0 $?
    check "memory.max of the unified file" 150994944 "$(cc exec -s "$ctr" cat /sys/fs/cgroup/memory.max)"
    amend '{}' 100663296
    check "a resize of the memory limit" 0 $?
    check "memory.max of the limit, not of the earlier unified file" 100663296 \
        "$(cc exec -s "$ctr" cat /sys/fs/cgroup/memory.max)"
    # the stored settings follow: the earlier unified memory.max is not the container's any more
    check "no unified memory.max is kept" "" "$(varlinkctl call "unix:$ESOCK" org.velarx.Engine.ContainerInspect \
        "{\"name\": \"$ctr\", \"size\": false}" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["container"]["resources"]["unified"].get("memory.max", ""))')"
    # a refused resize gives back the limits it set that the container had none of, and the files it
    # wrote before the one the kernel refused
    check "memory.low before" 0 "$(cc exec -s "$ctr" cat /sys/fs/cgroup/memory.low)"
    amend '{"pids.max": "bogus"}' 100663296 '"memory_reservation": 1048576'
    check "a resize with a reservation the kernel refuses after" 1 $?
    check "memory.low after it (it had none)" 0 "$(cc exec -s "$ctr" cat /sys/fs/cgroup/memory.low)"
    if cc exec -s "$ctr" cat /sys/fs/cgroup/cpuset.cpus > "$WORKDIR/cpus" 2>&1; then
        amend '{"cpuset.cpus": "0", "pids.max": "bogus"}'
        check "a resize with a cpuset the kernel refuses after" 1 $?
        check "cpuset.cpus after it (it was $(cat "$WORKDIR/cpus"))" "$(cat "$WORKDIR/cpus")" "$(cc exec -s "$ctr" cat /sys/fs/cgroup/cpuset.cpus)"
    fi
    # the line of a device of io.max: the one it had, none for a device it added
    blk=$(for d in /sys/block/*; do case "$d" in */loop* | */ram* | */zram* | */dm-*) ;; *) cat "$d/dev"; break ;; esac; done 2> /dev/null)
    # (the first one before the container has stored a line of its own: the resources of the bundle
    # would give the line back otherwise)
    if [ -n "$blk" ]; then
        amend "{\"io.max\": \"$blk rbps=1048576\", \"pids.max\": \"bogus\"}"
        check "a resize of the throttle of a device the kernel refuses after" 1 $?
        check "the line of the device after it (it had none)" 0 "$(cc exec -s "$ctr" cat /sys/fs/cgroup/io.max | grep -c "^$blk")"
        amend "{\"io.max\": \"$blk rbps=2097152\"}"
        check "a throttle of a device" 0 $?
        amend "{\"io.max\": \"$blk rbps=1048576\", \"pids.max\": \"bogus\"}"
        check "a resize of the throttle of a device the kernel refuses after" 1 $?
        check "the line of the device after it (it had one)" 1 "$(cc exec -s "$ctr" cat /sys/fs/cgroup/io.max | grep -c "^$blk rbps=2097152")"
    fi
    # the throttles of a device: a resize that sets one field of the line of a device keeps the others
    # (also at the next start), and the throttle it sets replaces the one an earlier resize stored in
    # unified io.max (the runtime writes unified after it)
    if command -v losetup > /dev/null && truncate -s 8M "$WORKDIR/lo.img" && lo=$(losetup -f --show "$WORKDIR/lo.img"); then
        lodev=$(printf '%d:%d' "0x$(stat -c %t "$lo")" "0x$(stat -c %T "$lo")")
        lonum="\"major\": ${lodev%:*}, \"minor\": ${lodev#*:}"
        bio () { printf '{"weight_devices": [], "read_bps": [%s], "write_bps": [%s], "read_iops": [], "write_iops": []}' "$1" "$2"; }
        io_line () { cc exec -s "$ctr" cat /sys/fs/cgroup/io.max | grep "^$lodev " | cut -d' ' -f2-3; }
        amend "{\"io.max\": \"$lodev rbps=5000000\"}"
        check "a read throttle of a loop device in unified" 0 $?
        check "its line" "rbps=5000000 wbps=max" "$(io_line)"
        amend '{}' 100663296 '' "$(bio '' "{$lonum, \"value\": 2000000}")"
        check "a write throttle of the same device the plain way" 0 $?
        check "the read throttle stays in the cgroup" "rbps=5000000 wbps=2000000" "$(io_line)"
        varlinkctl call "unix:$ESOCK" org.velarx.Engine.ContainerRestart \
            "{\"name\": \"$ctr\", \"timeout\": 1, \"verify_image\": []}" > /dev/null
        check "a restart" 0 $?
        check "the read throttle stays after the restart" "rbps=5000000 wbps=2000000" "$(io_line)"
        amend '{}' 100663296 '' "$(bio "{$lonum, \"value\": 1000000}" '')"
        check "a read throttle of the same device the plain way" 0 $?
        check "its line is the new one" "rbps=1000000 wbps=2000000" "$(io_line)"
        # two resizes in unified for one device: the fields of both are kept, at the next start too
        amend "{\"io.max\": \"$lodev wbps=3000000\"}"
        amend "{\"io.max\": \"$lodev riops=500\"}"
        check "the line with the fields of both resizes" "rbps=1000000 wbps=3000000" "$(io_line)"
        varlinkctl call "unix:$ESOCK" org.velarx.Engine.ContainerRestart \
            "{\"name\": \"$ctr\", \"timeout\": 1, \"verify_image\": []}" > /dev/null
        check "a second restart" 0 $?
        check "the line after it has the fields of both" "rbps=1000000 wbps=3000000 riops=500" \
            "$(cc exec -s "$ctr" cat /sys/fs/cgroup/io.max | grep "^$lodev " | cut -d' ' -f2-4)"
        losetup -d "$lo"
    fi
    cc stop "$ctr" > /dev/null
    cc rm "$ctr" > /dev/null
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    check "the cgroup of the pod is removed with it" 0 "$(test -e "$pcg" && echo 1 || echo 0)"
}

# The kubelet's cgroupfs driver makes a cgroup for each pod, with its limits, and gives its path as
# the cgroup parent: the containers and their monitors are in it, and it stays theirs to remove.
@test "the cgroup parent of the kubelet's cgroupfs driver is the cgroup of the pod" {
    local kcg=/sys/fs/cgroup/velarx-e2e-kubepods/pod-u6
    mkdir -p "$kcg"
    echo "+memory +pids" > /sys/fs/cgroup/velarx-e2e-kubepods/cgroup.subtree_control
    echo 134217728 > "$kcg/memory.max"
    cat > "$WORKDIR/kpod.json" <<JSON
{"metadata": {"name": "kubelet-cgroup", "namespace": "default", "uid": "u6", "attempt": 0},
 "log_directory": "$WORKDIR/logs",
 "linux": {"cgroup_parent": "/velarx-e2e-kubepods/pod-u6",
           "resources": {"memory_limit_in_bytes": 268435456}}}
JSON
    cat > "$WORKDIR/kctr.json" <<JSON
{"metadata": {"name": "k"}, "image": {"image": "$IMAGE"}, "log_path": "k.log", "command": ["sleep", "300"],
 "linux": {"resources": {"memory_limit_in_bytes": 67108864}}}
JSON
    pod=$(cc runp "$WORKDIR/kpod.json")
    check "a sandbox in the kubelet's cgroup of the pod" 0 $?
    ctr=$(cc create "$pod" "$WORKDIR/kctr.json" "$WORKDIR/kpod.json")
    cc start "$ctr" > /dev/null
    check "start" 0 $?
    check "the container is in the cgroup of the pod" 1 "$(test -d "$kcg/velarx-$ctr" && echo 1)"
    check "its processes are in it" 1 "$(grep -c . "$kcg/velarx-$ctr/cgroup.procs")"
    # (the kubelet's cgroup of the pod has no controller enabled for its children)
    check "its limit is on it" 67108864 "$(cat "$kcg/velarx-$ctr/memory.max")"
    check "its monitor is in the pod's runtime" 1 "$(grep -c . "$kcg/runtime/cgroup.procs")"
    check "no cgroup of the pod below the kubelet's" 0 "$(test -d "$kcg/$pod" && echo 1 || echo 0)"
    check "the limits of the cgroup are the kubelet's" 134217728 "$(cat "$kcg/memory.max")"
    # (the cgroup is the original's: a copy has one of its own, with its limits)
    copy=$("$SH" --socket "$ESOCK" pod clone --memory 32m "$pod" kubelet-copy)
    check "a clone of the pod" 0 $?
    check "has a cgroup of its own with its limits" 33554432 "$(cat "$kcg/$copy/memory.max")"
    "$SH" --socket "$ESOCK" pod rm -f "$copy" > /dev/null
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    check "the container's cgroup goes with the pod" 0 "$(test -e "$kcg/velarx-$ctr" && echo 1 || echo 0)"
    check "and the one of the monitors" 0 "$(test -e "$kcg/runtime" && echo 1 || echo 0)"
    check "the kubelet's cgroup stays" 1 "$(test -d "$kcg" && echo 1)"
    find /sys/fs/cgroup/velarx-e2e-kubepods -depth -type d -delete
}

# (hand-written sandboxes: the kubelet gives each pod a cgroup of its own, which it made)
@test "a cgroup parent of two sandboxes, and one that is not there" {
    local top=/sys/fs/cgroup/velarx-e2e-kubepods
    mkdir -p "$top/shared"
    kpod () {
        cat > "$WORKDIR/kpod-$1.json" <<JSON
{"metadata": {"name": "kubelet-$1", "namespace": "default", "uid": "u7-$1", "attempt": 0},
 "log_directory": "$WORKDIR/logs", "linux": {"cgroup_parent": "/velarx-e2e-kubepods/$2"}}
JSON
        cc runp "$WORKDIR/kpod-$1.json"
    }
    kctr () {
        echo "{\"metadata\": {\"name\": \"k\"}, \"image\": {\"image\": \"$IMAGE\"}, \"log_path\": \"k-$2.log\", \"command\": [\"sleep\", \"300\"]}" > "$WORKDIR/kctr-$2.json"
        local ctr
        ctr=$(cc create "$1" "$WORKDIR/kctr-$2.json" "$WORKDIR/kpod-$2.json") && cc start "$ctr" > /dev/null && echo "$ctr"
    }
    one=$(kpod one shared)
    two=$(kpod two shared)
    c1=$(kctr "$one" one)
    c2=$(kctr "$two" two)
    check "the containers of both are in the parent" 2 "$(find "$top/shared" -mindepth 1 -maxdepth 1 -type d -name 'velarx-*' | grep -c .)"
    cc stopp "$one" > /dev/null
    local start=$SECONDS
    cc rmp "$one" > /dev/null
    check "the removal of one does not wait for the containers of the other" 1 "$((SECONDS - start < 8 ? 1 : 0))"
    check "its container's cgroup is gone" 0 "$(test -e "$top/shared/velarx-$c1" && echo 1 || echo 0)"
    check "the container of the other runs" 1 "$(grep -c . "$top/shared/velarx-$c2/cgroup.procs")"
    check "its monitor keeps the cgroup of the monitors" 1 "$(grep -c . "$top/shared/runtime/cgroup.procs")"
    cc stopp "$two" > /dev/null
    cc rmp "$two" > /dev/null
    check "the cgroup of the monitors goes with the last" 0 "$(test -e "$top/shared/runtime" && echo 1 || echo 0)"

    absent=$(kpod absent absent)
    c3=$(kctr "$absent" absent)
    check "a parent that is not there has a cgroup of the pod below it" 1 "$(grep -c . "$top/absent/$absent/$c3/cgroup.procs")"
    cc stopp "$absent" > /dev/null
    cc rmp "$absent" > /dev/null
    check "which goes with the pod" 0 "$(test -e "$top/absent/$absent" && echo 1 || echo 0)"

    mkdir "$top/gone"
    gone=$(kpod gone gone)
    rmdir "$top/gone"
    check "no container starts in a parent that is gone" "" "$(kctr "$gone" gone)"
    check "which is not made again" 0 "$(test -e "$top/gone" && echo 1 || echo 0)"
    cc stopp "$gone" > /dev/null
    cc rmp "$gone" > /dev/null
    find "$top" -depth -type d -delete
}

@test "the stats of a sandbox with an infra container in the kubelet's cgroup of the pod" {
    local kcg=/sys/fs/cgroup/velarx-e2e-kubepods/pod-u8
    mkdir -p "$kcg"
    echo "+memory +pids" > /sys/fs/cgroup/velarx-e2e-kubepods/cgroup.subtree_control
    echo 134217728 > "$kcg/memory.max"
    cat > "$WORKDIR/ipod.json" <<JSON
{"metadata": {"name": "kubelet-infra", "namespace": "default", "uid": "u8", "attempt": 0},
 "log_directory": "$WORKDIR/logs",
 "linux": {"cgroup_parent": "/velarx-e2e-kubepods/pod-u8",
           "security_context": {"namespace_options": {"pid": 0}}}}
JSON
    echo "{\"metadata\": {\"name\": \"k\"}, \"image\": {\"image\": \"$IMAGE\"}, \"log_path\": \"i.log\", \"command\": [\"sleep\", \"300\"]}" > "$WORKDIR/ictr.json"
    pod=$(cc runp "$WORKDIR/ipod.json")
    ctr=$(cc create "$pod" "$WORKDIR/ictr.json" "$WORKDIR/ipod.json")
    cc start "$ctr" > /dev/null
    check "start" 0 $?
    check "the infra container is in the cgroup of the pod too" 2 "$(find "$kcg" -mindepth 1 -maxdepth 1 -type d -name 'velarx-*' | grep -c .)"
    check_match "the available memory of the pod is below the limit of its cgroup" "^[1-9][0-9]*$" \
        "$(cc statsp -o json --id "$pod" | jq_of 'd["stats"][0]["linux"]["memory"]["availableBytes"]["value"]')"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    check "nothing of the engine is left in it" 0 "$(find "$kcg" -mindepth 1 -type d | grep -c .)"
    find /sys/fs/cgroup/velarx-e2e-kubepods -depth -type d -delete
}

@test "the security context and the OOM score of a sandbox are its infra container's" {
    cat > "$WORKDIR/spod.json" <<JSON
{"metadata": {"name": "secure", "namespace": "default", "uid": "u6", "attempt": 0},
 "log_directory": "$WORKDIR/logs",
 "linux": {"resources": {"oom_score_adj": 500},
           "security_context": {"namespace_options": {"pid": 0},
                                "run_as_user": {"value": 1000}, "run_as_group": {"value": 2000},
                                "supplemental_groups": [3, 4], "readonly_rootfs": true,
                                "seccomp": {"profile_type": 1}}}}
JSON
    pod=$(cc runp "$WORKDIR/spod.json")
    check "a sandbox with a security context and an OOM score" 0 $?
    infra=$(cc inspectp "$pod" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["info"]["infra"])')
    check "the user of the infra container" "1000:2000" "$($SH inspect "$infra" --format '{{.Config.User}}')"
    check "its root file system is read-only" true "$($SH inspect "$infra" --format '{{.HostConfig.ReadonlyRootfs}}')"
    check_match "its seccomp profile" "seccomp=unconfined" "$($SH inspect "$infra" --format '{{.HostConfig.SecurityOpt}}')"
    local pid; pid=$($SH inspect "$infra" --format '{{.State.Pid}}')
    check "its OOM score" 500 "$(cat "/proc/$pid/oom_score_adj")"
    # the two supplemental groups are in its process, over its own group
    check "its supplemental groups" yes "$(awk '/^Groups:/ { print (NF - 1 >= 3) ? "yes" : "no" }' "/proc/$pid/status")"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    check "no pods left" "" "$(cc pods -q)"
}

@test "a container of a privileged sandbox keeps a level of its own" {
    command -v selinuxenabled > /dev/null && selinuxenabled || skip "SELinux is not enabled"
    cat > "$WORKDIR/ppod.json" <<JSON
{"metadata": {"name": "priv", "namespace": "default", "uid": "u7", "attempt": 0},
 "log_directory": "$WORKDIR/logs", "linux": {"security_context": {"privileged": true}}}
JSON
    cat > "$WORKDIR/pctr.json" <<JSON
{"metadata": {"name": "member"}, "image": {"image": "$IMAGE"}, "log_path": "member.log",
 "command": ["sleep", "300"], "linux": {"security_context": {}}}
JSON
    pod=$(cc runp "$WORKDIR/ppod.json")
    check "a privileged sandbox" 0 $?
    ctr=$(cc create "$pod" "$WORKDIR/pctr.json" "$WORKDIR/ppod.json")
    check "a container that is not privileged in it" 0 $?
    cc start "$ctr" > /dev/null
    local pid; pid=$($SH inspect "$ctr" --format '{{.State.Pid}}')
    # the infra container is not confined; its members are, with categories
    check_match "the label of the member" ":container_t:s0:c[0-9]+,c[0-9]+$" "$(tr -d '\0' < "/proc/$pid/attr/current")"
    cc stop "$ctr" > /dev/null
    cc rm "$ctr" > /dev/null
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "the files of the images have the type the containers read" {
    command -v selinuxenabled > /dev/null && selinuxenabled || skip "SELinux is not enabled"
    local store=$XDG_DATA_HOME/velarx type d
    # (the type of the policy for what the containers only read)
    local contexts=/usr/share/containers/selinux/contexts
    # (else that of the policy in use, as the engine reads it)
    [ -e "$contexts" ] || contexts=/etc/selinux/$(sed -n 's/^SELINUXTYPE *= *\([^ ]*\).*/\1/p' /etc/selinux/config | tail -n 1)/contexts/lxc_contexts
    type=$(sed -n 's/^ro_file *= *"[^:]*:[^:]*:\([^:"]*\).*/\1/p' "$contexts" | head -n 1)
    [ -n "$type" ] || skip "the host gives no context for what is only read"
    cc pull "$IMAGE" > /dev/null
    check "pull the image" 0 $?
    for d in staging composefs; do
        check "the type of $d" "$type" "$(stat -c %C "$store/$d" | cut -d: -f3)"
    done
    check "the store has the files of the image" yes "$(find "$store/composefs" -type f | head -n 1 | grep -q . && echo yes)"
    check "no file of the images has another type" "" "$(find "$store/composefs" -type f ! -context "*:$type:*" | head -n 1)"
}

@test "a relabeled host mount: a file system below it is relabeled, a bind mount below it is not" {
    command -v selinuxenabled > /dev/null && selinuxenabled || skip "SELinux is not enabled"
    local h=$WORKDIR/rlhost src=$WORKDIR/rlsrc
    mkdir -p "$h/tmpfs" "$h/bound" "$src"
    : > "$h/boundf"
    echo kept > "$src/f"
    # (a directory of the same file system: the device does not tell the mount)
    chcon -t usr_t "$src" "$src/f"
    mount -t tmpfs none "$h/tmpfs"
    mount --bind "$src" "$h/bound"
    mount --bind "$src/f" "$h/boundf"
    cat > "$WORKDIR/rlpod.json" <<JSON
{"metadata": {"name": "rl", "namespace": "default", "uid": "u8", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    cat > "$WORKDIR/rlctr.json" <<JSON
{"metadata": {"name": "rl"}, "image": {"image": "$IMAGE"}, "log_path": "rl.log",
 "command": ["sleep", "300"],
 "mounts": [{"container_path": "/h", "host_path": "$h", "selinux_relabel": true}]}
JSON
    pod=$(cc runp "$WORKDIR/rlpod.json")
    ctr=$(cc create "$pod" "$WORKDIR/rlctr.json" "$WORKDIR/rlpod.json")
    check "create a container with the relabeled mount" 0 $?
    cc start "$ctr" > /dev/null
    check "the tmpfs below the mount is writable" w "$(cc exec -s "$ctr" sh -c 'echo w > /h/tmpfs/w && cat /h/tmpfs/w')"
    check_match "the tmpfs below the mount is relabeled" ':container_file_t:' "$(stat -c %C "$h/tmpfs")"
    check "the directory bound below the mount keeps its label" "usr_t usr_t" \
        "$(stat -c %C "$src" "$src/f" | cut -d: -f3 | xargs)"
    check "a bound file is seen" kept "$(cc exec -s "$ctr" cat /h/bound/f)"
    cc stop "$ctr" > /dev/null
    cc rm "$ctr" > /dev/null
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    umount "$h/boundf" "$h/bound" "$h/tmpfs"
}

@test "a read-only root file system has no writable directory of its own" {
    cc pull "$IMAGE" > /dev/null
    echo '{"metadata": {"name": "ro", "namespace": "default", "uid": "uro", "attempt": 0}}' > "$WORKDIR/ropod.json"
    mkdir -p "$WORKDIR/rotmp"
    cat > "$WORKDIR/roctr.json" <<JSON
{"metadata": {"name": "ro"}, "image": {"image": "$IMAGE"}, "command": ["sleep", "300"],
 "mounts": [{"host_path": "$WORKDIR/rotmp", "container_path": "/var/tmp", "selinux_relabel": true}],
 "linux": {"security_context": {"readonly_rootfs": true}}}
JSON
    pod=$(cc runp "$WORKDIR/ropod.json")
    check "runp" 0 $?
    ctr=$(cc create "$pod" "$WORKDIR/roctr.json" "$WORKDIR/ropod.json")
    cc start "$ctr" > /dev/null
    check "start" 0 $?
    local d
    for d in / /tmp /run; do
        cc exec -s "$ctr" touch "$d/f" > /dev/null
        check_match "$d is read-only" "Read-only file system" "$(cat "$WORKDIR/crictl.err")"
    done
    cc exec -s "$ctr" touch /var/tmp/f > /dev/null
    check "a mount of the pod is writable" 0 $?
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "events: created, started, stopped and deleted, of the sandbox and of its container" {
    cc events -o json > "$WORKDIR/events.json" 2> /dev/null 3>&- &
    ev=$!
    cat > "$WORKDIR/epod.json" <<JSON
{"metadata": {"name": "ev", "namespace": "default", "uid": "u6", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    cat > "$WORKDIR/ectr.json" <<JSON
{"metadata": {"name": "evc"}, "image": {"image": "$IMAGE"}, "log_path": "evc.log", "command": ["sleep", "300"]}
JSON
    pod=$(cc runp "$WORKDIR/epod.json")
    ctr=$(cc create "$pod" "$WORKDIR/ectr.json" "$WORKDIR/epod.json")
    cc start "$ctr" > /dev/null
    cc stop "$ctr" > /dev/null
    cc rm "$ctr" > /dev/null
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    e2e_wait_line "$WORKDIR/events.json" CONTAINER_DELETED_EVENT 30 2
    kill "$ev" 2> /dev/null; wait "$ev" 2> /dev/null
    check "events of the sandbox: created, started, stopped, deleted" \
        "CONTAINER_CREATED_EVENT CONTAINER_STARTED_EVENT CONTAINER_STOPPED_EVENT CONTAINER_DELETED_EVENT" \
        "$(python3 -I -c '
import json, sys
print(" ".join(e["containerEventType"] for e in map(json.loads, open(sys.argv[1]).read().replace("}\n{", "}\0{").split("\0")) if e["containerId"] == sys.argv[2]))' "$WORKDIR/events.json" "$pod")"
    check "events of the container: created, started, stopped, deleted" \
        "CONTAINER_CREATED_EVENT CONTAINER_STARTED_EVENT CONTAINER_STOPPED_EVENT CONTAINER_DELETED_EVENT" \
        "$(python3 -I -c '
import json, sys
print(" ".join(e["containerEventType"] for e in map(json.loads, open(sys.argv[1]).read().replace("}\n{", "}\0{").split("\0")) if e["containerId"] == sys.argv[2]))' "$WORKDIR/events.json" "$ctr")"
}

# jq_of EXPR: EXPR (python, of `d`) of the JSON on stdin
jq_of () { python3 -I -c 'import json, sys; d = json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }

@test "a container: its groups (strict policy), ambient capabilities, user, OCI configuration and stats" {
    cc pull "$IMAGE" > /dev/null
    cat > "$WORKDIR/xpod.json" <<JSON
{"metadata": {"name": "extra", "namespace": "default", "uid": "u9", "attempt": 0},
 "log_directory": "$WORKDIR/logs",
 "linux": {"resources": {"memory_limit_in_bytes": 268435456},
           "security_context": {"namespace_options": {"pid": 1}}}}
JSON
    # uid 2 is daemon, whom the image's /etc/group puts in bin and adm too
    cat > "$WORKDIR/xctr.json" <<JSON
{"metadata": {"name": "strict"}, "image": {"image": "$IMAGE"}, "log_path": "strict.log",
 "command": ["sleep", "300"],
 "linux": {"security_context": {"run_as_user": {"value": 2}, "supplemental_groups": [5000],
                                "supplemental_groups_policy": 1,
                                "capabilities": {"add_ambient_capabilities": ["NET_RAW"]}}}}
JSON
    sed 's/"strict"/"merged"/; s/strict.log/merged.log/; s/"supplemental_groups_policy": 1,//; s/, *"capabilities".*}}}}/}}}/' \
        "$WORKDIR/xctr.json" > "$WORKDIR/mctr.json"
    pod=$(cc runp "$WORKDIR/xpod.json")
    check "runp" 0 $?
    ctr=$(cc create "$pod" "$WORKDIR/xctr.json" "$WORKDIR/xpod.json")
    check "a container of the strict groups policy and an ambient capability" 0 $?
    merged=$(cc create "$pod" "$WORKDIR/mctr.json" "$WORKDIR/xpod.json")
    check "a container of the default policy" 0 $?
    cc start "$ctr" "$merged" > /dev/null
    check "start" 0 $?
    # (the process of each is 1 of its PID namespace)
    groups () { cc exec -s "$1" cat /proc/1/status | awk '/^Groups:/ { $1 = ""; print substr($0, 2) }' | xargs; }
    check "strict: the groups are the user's and the supplemental ones" "2 5000" "$(groups "$ctr")"
    check "merge: the groups of the image's /etc/group too" "1 2 4 5000" \
        "$(groups "$merged" | tr ' ' '\n' | sort -n | xargs)"
    check "the ambient capability (CAP_NET_RAW) of a user that is not root" 0000000000002000 \
        "$(cc exec -s "$ctr" cat /proc/1/status | awk '/^CapAmb:/ { print $2 }')"
    check "ContainerStatus.user: uid, gid and groups of the process" "2 2 [2, 5000]" \
        "$(cc inspect "$ctr" | jq_of '" ".join(str(x) for x in (d["status"]["user"]["linux"]["uid"], d["status"]["user"]["linux"]["gid"], [int(g) for g in d["status"]["user"]["linux"]["supplementalGroups"]]))')"
    check "the verbose status has the OCI configuration" "['sleep', '300']" \
        "$(cc inspect "$ctr" | jq_of 'd["info"]["runtimeSpec"]["process"]["args"]')"
    check_match "the stats of the container: rss" "^[0-9]+$" \
        "$(cc stats -o json --id "$ctr" | jq_of 'd["stats"][0]["memory"]["rssBytes"]["value"]')"
    check_match "the stats of the container: swap" "^[0-9]+$" \
        "$(cc stats -o json --id "$ctr" | jq_of 'd["stats"][0]["swap"]["swapUsageBytes"]["value"]')"
    check_match "the stats of the pod (its cgroup): rss and available memory" "^[0-9]+ [1-9][0-9]*$" \
        "$(cc statsp -o json --id "$pod" | jq_of 'str(d["stats"][0]["linux"]["memory"]["rssBytes"]["value"]) + " " + str(d["stats"][0]["linux"]["memory"]["availableBytes"]["value"])')"
    if [ -e /proc/pressure/io ]; then
        check_match "the pressure of the container" "^[0-9]+$" \
            "$(cc stats -o json --id "$ctr" | jq_of 'd["stats"][0]["memory"]["psi"]["Some"]["Total"]')"
        check_match "the IO of the pod is its pressure" "^[0-9]+$" \
            "$(cc statsp -o json --id "$pod" | jq_of 'd["stats"][0]["linux"]["io"]["psi"]["Full"]["Total"]')"
    fi
    cc stop "$ctr" "$merged" > /dev/null
    cc rm "$ctr" "$merged" > /dev/null
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "the capabilities of a container start from CRI-O's nine" {
    cc pull "$IMAGE" > /dev/null
    echo '{"metadata": {"name": "caps", "namespace": "default", "uid": "ucaps", "attempt": 0}}' > "$WORKDIR/capod.json"
    pod=$(cc runp "$WORKDIR/capod.json")
    check "runp" 0 $?
    local name want sc ctr zero=0000000000000000
    # (the bounding, effective, inheritable and ambient sets of the process)
    while read -r name want sc; do
        cat > "$WORKDIR/cactr.json" <<JSON
{"metadata": {"name": "$name"}, "image": {"image": "$IMAGE"}, "command": ["sleep", "300"], "linux": $sc}
JSON
        ctr=$(cc create "$pod" "$WORKDIR/cactr.json" "$WORKDIR/capod.json" < /dev/null)
        cc start "$ctr" > /dev/null < /dev/null
        check "start $name" 0 $?
        check "the capabilities: $name" "$want" \
            "$(cc exec -s "$ctr" cat /proc/1/status < /dev/null | awk '/^Cap/ { c[$1] = $2 } END { print c["CapBnd:"] "," c["CapEff:"] "," c["CapInh:"] "," c["CapAmb:"] }')"
    done <<EOF
none 00000000000005fb,00000000000005fb,$zero,$zero {}
user 00000000000005fb,$zero,$zero,$zero {"security_context": {"run_as_user": {"value": 1000}}}
named 00000000000025db,00000000000025db,$zero,$zero {"security_context": {"capabilities": {"add_capabilities": ["NET_RAW"], "drop_capabilities": ["KILL"]}}}
dropped 0000000000002000,0000000000002000,$zero,$zero {"security_context": {"capabilities": {"add_capabilities": ["NET_RAW"], "drop_capabilities": ["ALL"]}}}
EOF
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "masked and read-only paths: exactly the lists of the security context, empty ones mean none" {
    cc pull "$IMAGE" > /dev/null
    cat > "$WORKDIR/mpod.json" <<JSON
{"metadata": {"name": "masks", "namespace": "default", "uid": "u10", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    cat > "$WORKDIR/mkept.json" <<JSON
{"metadata": {"name": "kept"}, "image": {"image": "$IMAGE"}, "log_path": "kept.log",
 "command": ["sleep", "300"],
 "linux": {"security_context": {"masked_paths": ["/proc/kcore"], "readonly_paths": ["/proc/sys"]}}}
JSON
    sed 's/"kept"/"open"/; s/kept.log/open.log/; s/"masked_paths": \["\/proc\/kcore"\], "readonly_paths": \["\/proc\/sys"\]/"masked_paths": [], "readonly_paths": []/' \
        "$WORKDIR/mkept.json" > "$WORKDIR/mopen.json"
    pod=$(cc runp "$WORKDIR/mpod.json")
    check "runp" 0 $?
    kept=$(cc create "$pod" "$WORKDIR/mkept.json" "$WORKDIR/mpod.json")
    open=$(cc create "$pod" "$WORKDIR/mopen.json" "$WORKDIR/mpod.json")
    cc start "$kept" "$open" > /dev/null
    check "start" 0 $?
    sys () { cc exec -s "$1" sh -c 'grep -c " /proc/sys ro[ ,]" /proc/self/mountinfo; true'; }
    check "the read-only path of the lists is read-only" 1 "$(sys "$kept")"
    check "empty lists: /proc/sys is not read-only" 0 "$(sys "$open")"
    check "the masked path of the lists is masked" 1 \
        "$(cc exec -s "$kept" sh -c 'grep -c " /proc/kcore " /proc/self/mountinfo; true')"
    check "empty lists: /proc/kcore is not masked" 0 \
        "$(cc exec -s "$open" sh -c 'grep -c " /proc/kcore " /proc/self/mountinfo; true')"
    check "the OCI configuration has no masked path" "[]" \
        "$(cc inspect "$open" | jq_of 'd["info"]["runtimeSpec"]["linux"].get("maskedPaths", [])')"
    cc stop "$kept" "$open" > /dev/null
    cc rm "$kept" "$open" > /dev/null
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "the volumes of an image are directories of the root file system" {
    cc pull "$IMAGE" > /dev/null
    mkdir -p "$WORKDIR/volimg" "$WORKDIR/vmount"
    cat > "$WORKDIR/volimg/Containerfile" <<EOF
FROM $IMAGE
RUN mkdir /vold && echo in-image > /vold/file && chown 5:6 /vold && chmod 750 /vold && ln -s /srv/../vto /vlink
EOF
    $SH --socket "$ESOCK" image build -t localhost/volbase:1 "$WORKDIR/volimg" > "$WORKDIR/volimg.log" 2>&1
    check "build" 0 $?
    # (a build makes the directories of its VOLUMEs, a commit only names them)
    $SH --socket "$ESOCK" container create --name volbase localhost/volbase:1 true > /dev/null
    $SH --socket "$ESOCK" container commit --change 'VOLUME /vold /vnew/sub /vlink/x /vmount /run/x' volbase localhost/volimg:1 > /dev/null 2>&1
    check "commit" 0 $?
    $SH --socket "$ESOCK" container rm volbase > /dev/null
    local before; before=$($SH --socket "$ESOCK" volume ls -q | sort)
    echo of-the-request > "$WORKDIR/vmount/f"
    cat > "$WORKDIR/volpod.json" <<JSON
{"metadata": {"name": "vol", "namespace": "default", "uid": "uvol", "attempt": 0}, "log_directory": "$WORKDIR/logs"}
JSON
    pod=$(cc runp "$WORKDIR/volpod.json")
    check "runp" 0 $?
    local ro ctr
    for ro in false true; do
        cat > "$WORKDIR/volctr.json" <<JSON
{"metadata": {"name": "vol-$ro"}, "image": {"image": "localhost/volimg:1"}, "log_path": "vol-$ro.log",
 "command": ["sleep", "300"], "mounts": [{"host_path": "$WORKDIR/vmount", "container_path": "/vmount", "selinux_relabel": true}],
 "linux": {"security_context": {"run_as_user": {"value": 1000}, "run_as_group": {"value": 1001}, "readonly_rootfs": $ro}}}
JSON
        ctr=$(cc create "$pod" "$WORKDIR/volctr.json" "$WORKDIR/volpod.json")
        check "create (read-only $ro)" 0 $?
        cc start "$ctr" > /dev/null
        check "start (read-only $ro)" 0 $?
        check "a directory of the image is as the image has it (read-only $ro)" "5:6 750" "$(cc exec -s "$ctr" stat -c '%u:%g %a' /vold)"
        check "one it lacks is made, of the user (read-only $ro)" "1000:1001 755" "$(cc exec -s "$ctr" stat -c '%u:%g %a' /vnew/sub)"
        check "a link leads inside the root (read-only $ro)" "1000:1001 755" "$(cc exec -s "$ctr" stat -c '%u:%g %a' /vto/x)"
        check "one below /run is not hidden (read-only $ro)" "1000:1001 755" "$(cc exec -s "$ctr" stat -c '%u:%g %a' /run/x)"
        check "a mount of the request wins (read-only $ro)" of-the-request "$(cc exec -s "$ctr" cat /vmount/f)"
        check "nothing is mounted on the others (read-only $ro)" 1 "$(cc exec -s "$ctr" grep -cE '^[^ ]* /v(old|new|to|link|mount)' /proc/self/mounts)"
        cc exec -s "$ctr" touch /vnew/sub/f > /dev/null
        check "they are read-only as the root is (read-only $ro)" "$ro" "$([ $? = 0 ] && echo false || echo true)"
    done
    check "no volume of the engine was made" "$before" "$($SH --socket "$ESOCK" volume ls -q | sort)"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    # (their layers are those of the image that later tests pull again)
    cc rmi localhost/volimg:1 localhost/volbase:1 > /dev/null
    check "rmi" 0 $?
}

@test "stdin_once: the input of the container is closed when the attach ends" {
    cc pull "$IMAGE" > /dev/null
    cat > "$WORKDIR/opod.json" <<JSON
{"metadata": {"name": "once", "namespace": "default", "uid": "u10", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    for once in true false; do
        cat > "$WORKDIR/octr-$once.json" <<JSON
{"metadata": {"name": "once-$once"}, "image": {"image": "$IMAGE"}, "log_path": "once-$once.log",
 "command": ["sh", "-c", "cat; echo input closed"], "stdin": true, "stdin_once": $once}
JSON
    done
    pod=$(cc runp "$WORKDIR/opod.json")
    check "runp" 0 $?
    for once in true false; do
        c=$(cc create "$pod" "$WORKDIR/octr-$once.json" "$WORKDIR/opod.json")
        cc start "$c" > /dev/null
        echo hello | timeout -s KILL 5 crictl -r "unix://$CRISOCK" -i "unix://$CRISOCK" attach -i "$c" \
            > "$WORKDIR/attach-$once.out" 2>&1
        eval "rc_$once=$?"
        eval "c_$once=$c"
    done
    local st
    # (the wait of the engine: the container ends when its input is closed)
    e2e_wait_condition "$c_true" exited
    st=$(cc inspect "$c_true" | jq_of 'd["status"]["state"]')
    check "with stdin_once the container read the end of its input" CONTAINER_EXITED "$st"
    check_match "and what was sent" "hello" "$(cat "$WORKDIR/logs/once-true.log")"
    check "the attach ended with the container" 0 "$rc_true"
    check_match "and passed what it wrote after the end of its input" "input closed" \
        "$(cat "$WORKDIR/attach-true.out")"
    check "without, its input stays open" CONTAINER_RUNNING "$(cc inspect "$c_false" | jq_of 'd["status"]["state"]')"
    # (as CRI-O's: the attach without a terminal ends with the input of its client)
    check "and the attach ended with the input of its client" 0 "$rc_false"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "an attach with a terminal gives the container the size of the client's, over SPDY and WebSocket" {
    cat > "$WORKDIR/tpod.json" <<JSON
{"metadata": {"name": "term", "namespace": "default", "uid": "u-term", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    pod=$(cc runp "$WORKDIR/tpod.json")
    check "runp" 0 $?
    local transport out rc
    for transport in spdy websocket; do
        # (it writes the size at each change of it, and ends with a ^C)
        cat > "$WORKDIR/tctr.json" <<JSON
{"metadata": {"name": "term-$transport"}, "image": {"image": "$IMAGE"}, "log_path": "term-$transport.log",
 "command": ["sh", "-c", "trap 'echo size \$(stty size).' WINCH; trap 'exit 0' INT; echo ready; while :; do sleep 1000 & wait; done"],
 "tty": true, "stdin": true}
JSON
        ctr=$(cc create "$pod" "$WORKDIR/tctr.json" "$WORKDIR/tpod.json")
        cc start "$ctr" > /dev/null
        check "start" 0 $?
        e2e_wait_line "$WORKDIR/logs/term-$transport.log" ready
        out=$(python3 -I "$E2E_DIR/pty_run.py" --size 30,100 --expect "size 30 100." --resize 41,121 \
            --expect "size 41 121." --input '\x03' -- \
            crictl -r "unix://$CRISOCK" -i "unix://$CRISOCK" attach -it --transport "$transport" "$ctr")
        rc=$?
        check_match "the size at the start and the new one, over $transport" "size 30 100\..*size 41 121\." \
            "$(tr '\r\n' '  ' <<< "$out")"
        check "the attach ended with the container" 0 "$rc"
    done
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "hugepage limits: the zero limits the kubelet sends; a limit needs the hugetlb controller" {
    cc pull "$IMAGE" > /dev/null
    cat > "$WORKDIR/hgpod.json" <<JSON
{"metadata": {"name": "huge", "namespace": "default", "uid": "u11", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    for limit in 0 2097152; do
        cat > "$WORKDIR/hctr-$limit.json" <<JSON
{"metadata": {"name": "huge-$limit"}, "image": {"image": "$IMAGE"}, "log_path": "huge-$limit.log",
 "command": ["sleep", "300"],
 "linux": {"resources": {"hugepage_limits": [{"page_size": "2MB", "limit": $limit}]}}}
JSON
    done
    pod=$(cc runp "$WORKDIR/hgpod.json")
    check "runp" 0 $?
    c=$(cc create "$pod" "$WORKDIR/hctr-0.json" "$WORKDIR/hgpod.json")
    check "a container with the zero limits of the kubelet" 0 $?
    cc start "$c" > /dev/null
    check "start" 0 $?
    # (the controllers of the engine that serves the CRI, which makes the cgroups below its
    # own: a slice of systemd delegates no hugetlb by default, while the in-process engine
    # of a local `info` reports the host's, as podman does)
    if $SH --socket "$ESOCK" info --format '{{.Host.CgroupControllers}}' | grep -qw hugetlb; then
        check "the zero limit is the container's" 0 "$(cc exec -s "$c" cat /sys/fs/cgroup/hugetlb.2MB.max)"
        c2=$(cc create "$pod" "$WORKDIR/hctr-2097152.json" "$WORKDIR/hgpod.json")
        cc start "$c2" > /dev/null
        check "a limit" 2097152 "$(cc exec -s "$c2" cat /sys/fs/cgroup/hugetlb.2MB.max)"
    else
        cc create "$pod" "$WORKDIR/hctr-2097152.json" "$WORKDIR/hgpod.json" > /dev/null
        check "a limit without the hugetlb controller is refused" 1 $(( $? != 0 ? 1 : 0 ))
        check_match "and says so" "hugetlb cgroup controller" "$(cat "$WORKDIR/crictl.err")"
    fi
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "an ID-mapped mount in a pod of its own user namespace, root only" {
    mkdir -p "$WORKDIR/idmapped"
    echo mapped > "$WORKDIR/idmapped/f"
    chown 0:0 "$WORKDIR/idmapped/f"
    cc pull "$IMAGE" > /dev/null
    cat > "$WORKDIR/upod.json" <<JSON
{"metadata": {"name": "userns", "namespace": "default", "uid": "u12", "attempt": 0},
 "log_directory": "$WORKDIR/logs",
 "linux": {"security_context": {"namespace_options": {"userns_options": {"mode": 0,
   "uids": [{"container_id": 0, "host_id": 300000, "length": 65536}],
   "gids": [{"container_id": 0, "host_id": 300000, "length": 65536}]}}}}}
JSON
    cat > "$WORKDIR/uctr.json" <<JSON
{"metadata": {"name": "mapped"}, "image": {"image": "$IMAGE"}, "log_path": "mapped.log",
 "command": ["sleep", "300"],
 "mounts": [{"container_path": "/m", "host_path": "$WORKDIR/idmapped", "selinux_relabel": true,
             "uidMappings": [{"container_id": 0, "host_id": 300000, "length": 65536}],
             "gidMappings": [{"container_id": 0, "host_id": 300000, "length": 65536}]}]}
JSON
    pod=$(cc runp "$WORKDIR/upod.json")
    check "a pod with a user namespace of its own" 0 $?
    c=$(cc create "$pod" "$WORKDIR/uctr.json" "$WORKDIR/upod.json")
    check "a container with an ID-mapped mount" 0 $?
    cc start "$c" > /dev/null
    check "start" 0 $?
    check "a file of root on the host is root's in the container" "0 mapped" \
        "$(cc exec -s "$c" sh -c 'stat -c %u /m/f; cat /m/f' | xargs)"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "a pod on the host network with a user namespace of its own, root only" {
    cc pull "$IMAGE" > /dev/null
    cat > "$WORKDIR/unpod.json" <<JSON
{"metadata": {"name": "usernet", "namespace": "default", "uid": "u12n", "attempt": 0},
 "log_directory": "$WORKDIR/logs",
 "linux": {"security_context": {"namespace_options": {"network": 2, "userns_options": {"mode": 0,
   "uids": [{"container_id": 0, "host_id": 310000, "length": 65536}],
   "gids": [{"container_id": 0, "host_id": 310000, "length": 65536}]}}}}}
JSON
    cat > "$WORKDIR/unctr.json" <<JSON
{"metadata": {"name": "usernet"}, "image": {"image": "$IMAGE"}, "log_path": "usernet.log",
 "command": ["sleep", "300"]}
JSON
    check "the runtime reports the support" true \
        "$(cc info | python3 -I -c 'import json, sys; print(str(json.load(sys.stdin)["features"]["user_namespaces_host_network"]).lower())')"
    pod=$(cc runp "$WORKDIR/unpod.json")
    check "a pod on the host network with a user namespace of its own" 0 $?
    c=$(cc create "$pod" "$WORKDIR/unctr.json" "$WORKDIR/unpod.json")
    cc start "$c" > /dev/null
    check "start" 0 $?
    check "the host's network namespace, root mapped to the pod's range" \
        "$(readlink /proc/self/ns/net) 310000" \
        "$(cc exec -s "$c" sh -c 'readlink /proc/self/ns/net; awk "{print \$2}" /proc/self/uid_map' | xargs)"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "the PID namespace of a container: another container's (TARGET), the host's (NODE); its stop signal" {
    cc pull "$IMAGE" > /dev/null
    cat > "$WORKDIR/ppid.json" <<JSON
{"metadata": {"name": "pids", "namespace": "default", "uid": "u13", "attempt": 0},
 "log_directory": "$WORKDIR/logs", "linux": {"security_context": {"namespace_options": {"pid": 1}}}}
JSON
    # SIGINT (10): the process says it got it and ends well
    cat > "$WORKDIR/pmain.json" <<JSON
{"metadata": {"name": "main"}, "image": {"image": "$IMAGE"}, "log_path": "pmain.log",
 "command": ["sh", "-c", "trap 'echo got-int; exit 0' INT; echo up; while :; do sleep 0.2; done"],
 "stop_signal": 10}
JSON
    pod=$(cc runp "$WORKDIR/ppid.json")
    check "runp" 0 $?
    main=$(cc create "$pod" "$WORKDIR/pmain.json" "$WORKDIR/ppid.json")
    cc start "$main" > /dev/null
    check "start" 0 $?
    cat > "$WORKDIR/ptarget.json" <<JSON
{"metadata": {"name": "debug"}, "image": {"image": "$IMAGE"}, "log_path": "ptarget.log", "command": ["sleep", "300"],
 "linux": {"security_context": {"namespace_options": {"pid": 3, "target_id": "$main"}}}}
JSON
    cat > "$WORKDIR/pnode.json" <<JSON
{"metadata": {"name": "node"}, "image": {"image": "$IMAGE"}, "log_path": "pnode.log", "command": ["sleep", "300"],
 "linux": {"security_context": {"namespace_options": {"pid": 2}}}}
JSON
    target=$(cc create "$pod" "$WORKDIR/ptarget.json" "$WORKDIR/ppid.json")
    check "a container in the PID namespace of another (an ephemeral container's)" 0 $?
    node=$(cc create "$pod" "$WORKDIR/pnode.json" "$WORKDIR/ppid.json")
    check "a container in the PID namespace of the host" 0 $?
    cc start "$target" "$node" > /dev/null
    check "start both" 0 $?
    check_match "TARGET: the processes of the other container are there" "while :" "$(cc exec -s "$target" ps -o args)"
    check "NODE: process 1 is the host's" "$(cat /proc/1/comm)" "$(cc exec -s "$node" cat /proc/1/comm)"
    check "the stop signal is in the status" SIGNAL_SIGINT "$(cc inspect "$main" | jq_of 'd["status"]["stopSignal"]')"
    cc stop -t 20 "$main" > /dev/null
    check "stop" 0 $?
    check "stopped by its signal: it ended well" 0 "$(cc inspect "$main" | jq_of 'd["status"]["exitCode"]')"
    check_match "and said so" "got-int" "$(cat "$WORKDIR/logs/pmain.log")"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "pods on a CNI network: the plugins run for the sandbox, its address is the pod IP, root only" {
    # a plugin that gives the namespace an address, and logs what it is told
    cat > "$WORKDIR/cni/bin/testplugin" <<PLUGIN
#!/bin/sh
echo "\$CNI_COMMAND \$CNI_ARGS" >> "$WORKDIR/cni/log"
cat >> "$WORKDIR/cni/log"
echo >> "$WORKDIR/cni/log"
if [ "\$CNI_COMMAND" = STATUS ]; then
    if [ -e "$WORKDIR/cni/notready" ]; then
        echo '{"cniVersion":"1.1.0","code":50,"msg":"the plugin is not ready","details":"waiting for the datastore"}'
        exit 1
    fi
fi
if [ "\$CNI_COMMAND" = DEL ] && [ -e "$WORKDIR/cni/faildel" ]; then
    echo '{"cniVersion":"1.1.0","code":11,"msg":"DEL fails"}'
    exit 1
fi
if [ "\$CNI_COMMAND" = ADD ]; then
    echo "NETNS_INO \$(stat -L -c %i "\$CNI_NETNS")" >> "$WORKDIR/cni/log"
    nsenter --net="\$CNI_NETNS" ip link add "\$CNI_IFNAME" type dummy || exit 1
    nsenter --net="\$CNI_NETNS" ip addr add 10.99.0.7/24 dev "\$CNI_IFNAME" || exit 1
    nsenter --net="\$CNI_NETNS" ip link set "\$CNI_IFNAME" up || exit 1
    printf '{"cniVersion":"1.0.0","interfaces":[{"name":"%s","sandbox":"%s"}],"ips":[{"address":"10.99.0.7/24","gateway":"10.99.0.1","interface":0}]}' "\$CNI_IFNAME" "\$CNI_NETNS"
fi
PLUGIN
    chmod +x "$WORKDIR/cni/bin/testplugin"
    export CNISOCK=$WORKDIR/cni-cri.sock
    # (with no --pod-network: CNI is the default)
    "$BIN/velarx-cri" --config "$XDG_CONFIG_HOME/velarx/cri.toml" --socket "$CNISOCK" --engine-socket "$ESOCK" \
        > "$WORKDIR/cni-cri.log" 2>&1 3>&- &
    CNI_CRI_PID=$!
    export CNI_CRI_PID
    local i
    e2e_wait_path "$CNISOCK"
    cn () { crictl --timeout 120s -r "unix://$CNISOCK" -i "unix://$CNISOCK" "$@" 2> "$WORKDIR/crictl.err"; }
    ready () { cn info | python3 -I -c 'import json, sys; print([c["status"] for c in json.load(sys.stdin)["status"]["conditions"] if c["type"] == "NetworkReady"][0])'; }
    check "no CNI configuration: the network is not ready" False "$(ready)"
    echo '{"cniVersion":"1.1.0","name":"testnet","plugins":[{"type":"testplugin","capabilities":{"bandwidth":true,"ipRanges":true,"io.kubernetes.cri.pod-annotations":true}}]}' > "$WORKDIR/cni/conf/10-test.conflist"
    check "a configuration: the network is ready" True "$(ready)"
    check_match "the plugin was asked STATUS" "^STATUS " "$(cat "$WORKDIR/cni/log")"
    touch "$WORKDIR/cni/notready"
    check "the plugin says it is not ready: the network is not" False "$(ready)"
    check_match "and why" "the plugin is not ready" "$(cn info | python3 -I -c 'import json, sys; print([c["message"] for c in json.load(sys.stdin)["status"]["conditions"] if c["type"] == "NetworkReady"][0])')"
    rm "$WORKDIR/cni/notready"
    check "ready again" True "$(ready)"
    cn update-runtime-config --pod-cidr 10.99.0.0/24 > /dev/null
    check "the pod CIDR is accepted" 0 $?
    cn update-runtime-config --pod-cidr nonsense > /dev/null 2>&1
    check "a pod CIDR that is no network is refused" 1 $(( $? != 0 ? 1 : 0 ))

    cat > "$WORKDIR/cpod.json" <<JSON
{"metadata": {"name": "cnipod", "namespace": "default", "uid": "u7", "attempt": 0},
 "log_directory": "$WORKDIR/logs",
 "labels": {"io.kubernetes.pod.name": "cnipod", "io.kubernetes.pod.namespace": "default", "io.kubernetes.pod.uid": "u7"},
 "annotations": {"kubernetes.io/egress-bandwidth": "10M", "example.com/note": "hello"},
 "port_mappings": [{"protocol": 0, "container_port": 80, "host_port": 18080}]}
JSON
    cat > "$WORKDIR/cctr.json" <<JSON
{"metadata": {"name": "cnictr"}, "image": {"image": "$IMAGE"}, "log_path": "cnictr.log", "command": ["sleep", "300"]}
JSON
    # a host port that no plugin publishes is refused, not lost
    cn runp "$WORKDIR/cpod.json" > /dev/null
    check "a host port with no plugin that has portMappings is refused" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "and says so" "port 80/tcp on the host.*portMappings" "$(cat "$WORKDIR/crictl.err")"
    check "and no plugin ran for it" 0 "$(grep -c "^ADD " "$WORKDIR/cni/log")"
    echo '{"cniVersion":"1.1.0","name":"testnet","plugins":[{"type":"testplugin","capabilities":{"bandwidth":true,"ipRanges":true,"portMappings":true,"io.kubernetes.cri.pod-annotations":true}}]}' > "$WORKDIR/cni/conf/10-test.conflist"
    pod=$(cn runp "$WORKDIR/cpod.json")
    check "runp on the CNI network" 0 $?
    check_match "the plugin got the host port" '"portMappings":\[\{[^]]*"hostPort":18080' "$(cat "$WORKDIR/cni/log")"
    check "the pod IP is the address of the plugin" 10.99.0.7 \
        "$(cn inspectp "$pod" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["status"]["network"]["ip"])')"
    check_match "the plugin was told the pod" "K8S_POD_NAME=cnipod;.*K8S_POD_NAMESPACE=default|K8S_POD_NAMESPACE=default;K8S_POD_NAME=cnipod" "$(cat "$WORKDIR/cni/log")"
    check_match "the plugin got the bandwidth of the annotation" '"egressRate":10000000' "$(cat "$WORKDIR/cni/log")"
    check_match "the plugin got the pod CIDR" '"ipRanges":\[\[\{"subnet":"10.99.0.0/24"\}\]\]' "$(cat "$WORKDIR/cni/log")"
    check_match "the plugin got the annotations of the pod" '"example.com/note":"hello"' "$(cat "$WORKDIR/cni/log")"
    info=$(cn inspectp "$pod" | python3 -I -c 'import json, sys; i = json.load(sys.stdin)["info"]; print(i["pid"], i["netnsPath"], i["network"], i["runtimeType"])')
    check_match "the verbose status of the sandbox: its process, namespace, network and runtime" "^0 /proc/[0-9]+/fd/[0-9]+ cni:( |$)" "$info"
    check "a frontend with another --pod-network says the network of the pod" cni: \
        "$(cc inspectp "$pod" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["info"]["network"])')"
    ctr=$(cn create "$pod" "$WORKDIR/cctr.json" "$WORKDIR/cpod.json")
    cn start "$ctr" > /dev/null
    check "start" 0 $?
    check_match "the container has the address" "10.99.0.7/24" "$(cn exec -s "$ctr" ip -o addr)"
    check_match "the host name of the pod is on that address" "^10\\.99\\.0\\.7[[:space:]]" "$(cn exec -s "$ctr" cat /etc/hosts)"
    cn stop "$ctr" > /dev/null
    cn rm "$ctr" > /dev/null
    cn stopp "$pod" > /dev/null
    cn rmp "$pod" > /dev/null
    check_match "the plugin was run for DEL" "^DEL " "$(cat "$WORKDIR/cni/log")"
    check "and the cache of the result is empty" "" "$(ls "$WORKDIR/cni/cache/results" 2> /dev/null)"
    # a sandbox whose network is not released is let go of with its pod:
    # nothing keeps its namespace.  (A CNI network publishes the ports of
    # a pod by its plugins: the engine reserves none)
    touch "$WORKDIR/cni/faildel"
    pod=$(cn runp "$WORKDIR/cpod.json")
    check "runp again" 0 $?
    ino=$(grep "^NETNS_INO " "$WORKDIR/cni/log" | tail -1 | cut -d' ' -f2)
    cn stopp "$pod" > /dev/null 2>&1
    check "its stop fails: the sandbox stays for the next" 1 $(( $? != 0 ? 1 : 0 ))
    # (half released: not ready, nothing made in it, not started again)
    check "a sandbox whose stop failed is not ready" SANDBOX_NOTREADY \
        "$(cn inspectp "$pod" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["status"]["state"])')"
    cn create "$pod" "$WORKDIR/cctr.json" "$WORKDIR/cpod.json" > /dev/null 2>&1
    check "no container is made in it" 1 $(( $? != 0 ? 1 : 0 ))
    local adds; adds=$(grep -c "^ADD " "$WORKDIR/cni/log")
    out=$(sc pod restart "$pod" 2>&1)
    check "a restart fails as the stop does" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "and says so" "DEL fails" "$out"
    check "and sets nothing up again" "$adds" "$(grep -c "^ADD " "$WORKDIR/cni/log")"
    check "it is still not ready" SANDBOX_NOTREADY \
        "$(cn inspectp "$pod" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["status"]["state"])')"
    # (a removal of the engine's, as `pod rm -f`: crictl refuses one that runs)
    varlinkctl call "unix:$ESOCK" org.velarx.Engine.PodRemove \
        "{\"name\": \"$pod\", \"force\": true}" > /dev/null
    check "the pod is removed all the same" 0 $?
    check "a sandbox whose DEL failed is let go of with its pod" "" \
        "$(find /proc/[0-9]*/fd -lname "net:\[$ino\]" 2> /dev/null)"
    check "what it took stays to try again" 1 "$(ls "$WORKDIR/cni/cache/results" | wc -l)"
    rm "$WORKDIR/cni/faildel"
    kill -INT "$CNI_CRI_PID" 2> /dev/null
    e2e_wait_exit "$CNI_CRI_PID"
    CNI_CRI_PID=
    # (the engine service sweeps what no pod names as it starts)
    local dels engine; dels=$(grep -c "^DEL " "$WORKDIR/cni/log")
    engine=$(cat "$WORKDIR/daemon.pid")
    kill -INT "$engine"
    gone_with_frontend "$engine"
    e2e_start_daemon
    start_frontend
    e2e_wait_path_of "$CRISOCK" "$CRI_PID" 60
    check "the engine that starts again releases it" $((dels + 1)) "$(grep -c "^DEL " "$WORKDIR/cni/log")"
    check "with its cached result" "" "$(ls "$WORKDIR/cni/cache/results")"
    check "and the files of its sandbox" "" "$(ls -d "$XDG_DATA_HOME/velarx/bundles/$pod" 2> /dev/null)"
}

@test "pods on the reference CNI plugins: the pod CIDR is the range, the bandwidth is applied, root only" {
    [ -x "${VELARX_CNI_PLUGINS:-/nonexistent}/bridge" ] || skip "VELARX_CNI_PLUGINS has no containernetworking plugins"
    command -v tc > /dev/null || skip "no tc"
    # (the engine of this file has the directory of the plugins in its bin_dirs)
    rm -f "$WORKDIR/cni/conf/"*
    local bridge='{"type":"bridge","bridge":"vxcni0","isGateway":true,"ipMasq":false,"capabilities":{"ipRanges":true},"ipam":{"type":"host-local","dataDir":"'$WORKDIR'/cni/ipam"}}'
    echo '{"cniVersion":"1.1.0","name":"refnet","plugins":['"$bridge"',{"type":"bandwidth","capabilities":{"bandwidth":true}}]}' > "$WORKDIR/cni/conf/20-ref.conflist"
    export REFSOCK=$WORKDIR/ref-cri.sock
    "$BIN/velarx-cri" --config "$XDG_CONFIG_HOME/velarx/cri.toml" --socket "$REFSOCK" --engine-socket "$ESOCK" \
        --pod-network cni:refnet > "$WORKDIR/ref-cri.log" 2>&1 3>&- &
    REF_CRI_PID=$!
    export REF_CRI_PID
    local i
    e2e_wait_path "$REFSOCK"
    rf () { crictl --timeout 120s -r "unix://$REFSOCK" -i "unix://$REFSOCK" "$@" 2> "$WORKDIR/crictl.err"; }
    check "the reference plugins say the network is ready (STATUS)" True \
        "$(rf info | python3 -I -c 'import json, sys; print([c["status"] for c in json.load(sys.stdin)["status"]["conditions"] if c["type"] == "NetworkReady"][0])')"
    cat > "$WORKDIR/rpod.json" <<JSON
{"metadata": {"name": "refpod", "namespace": "default", "uid": "u8", "attempt": 0},
 "log_directory": "$WORKDIR/logs",
 "labels": {"io.kubernetes.pod.name": "refpod", "io.kubernetes.pod.namespace": "default", "io.kubernetes.pod.uid": "u8"},
 "annotations": {"kubernetes.io/egress-bandwidth": "10M"}}
JSON
    rf update-runtime-config --pod-cidr 10.88.77.0/24 > /dev/null
    pod=$(rf runp "$WORKDIR/rpod.json")
    [ -n "$pod" ] || { echo "FAIL runp with the pod CIDR of the node: $(grep -v "level=warning" "$WORKDIR/crictl.err")" >&2; exit 1; }
    check_match "the pod IP is in the pod CIDR" "^10\\.88\\.77\\." \
        "$(rf inspectp "$pod" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["status"]["network"]["ip"])')"
    check_match "the bandwidth plugin limited the pod" "tbf|ifb" "$(tc qdisc show; ip -o link)"
    rf stopp "$pod" > /dev/null
    rf rmp "$pod" > /dev/null
    # a bandwidth the plugins of the network cannot apply is refused, not ignored
    echo '{"cniVersion":"1.1.0","name":"refnet","plugins":['"$bridge"']}' > "$WORKDIR/cni/conf/20-ref.conflist"
    out=$(rf runp "$WORKDIR/rpod.json" 2>&1)
    check "a bandwidth no plugin applies: refused" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "and why" "bandwidth. capability" "$(cat "$WORKDIR/crictl.err") $out"
    ip link del vxcni0 2> /dev/null
    kill -INT "$REF_CRI_PID" 2> /dev/null
    e2e_wait_exit "$REF_CRI_PID"
    REF_CRI_PID=
}

@test "a runtime handler of the engine" {
    # a runtime handler of the engine's [runtimes]: the sandbox and its containers use it
    check "the handlers are the default one, its name and the runtimes of the engine" ",crun,gated,logged" \
        "$(cc info | python3 -I -c 'import json, sys; print(",".join(h.get("name", "") for h in json.load(sys.stdin)["runtimeHandlers"]))')"
    pod2=$(cc runp --runtime logged "$WORKDIR/pod.json")
    check "runp with a runtime handler" 0 $?
    infra=$(cc inspectp "$pod2" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["runtimeHandler"])')
    check "the sandbox says its handler" logged "$infra"
    check "the runtime made the infra container" yes "$(grep -q 'create' "$WORKDIR/runtime.log" && echo yes)"
    cc runp --runtime nosuchhandler "$WORKDIR/pod.json" > /dev/null 2>&1
    check "an unknown handler is refused" 1 $(( $? != 0 ? 1 : 0 ))
    cc stopp "$pod2" > /dev/null
    cc rmp "$pod2" > /dev/null
    check "and it is removed" "" "$(cc pods -q)"
    check "no pods left" "" "$(cc pods -q)"
}

@test "the node's devices and mounts, and CRI-O's annotations a runtime handler allows" {
    cc pull "$IMAGE" > /dev/null
    # (a node mount keeps the label of its source, which the node gives it)
    e2e_label_for_containers "$WORKDIR/node-secrets"
    cat > "$WORKDIR/crio-pod.json" <<JSON
{"metadata": {"name": "crio", "namespace": "default", "uid": "ucrio", "attempt": 0},
 "annotations": {"shm-size.crio.io": "70Mi", "umask.crio.io": "0027", "unified-cgroup.crio.io/c": "pids.max=99", "devices.crio.io": "/dev/fuse"}}
JSON
    cat > "$WORKDIR/crio-ctr.json" <<JSON
{"metadata": {"name": "c"}, "image": {"image": "$IMAGE"}, "command": ["sleep", "300"]}
JSON
    pod=$(cc runp --runtime logged "$WORKDIR/crio-pod.json")
    check "runp" 0 $?
    ctr=$(cc create "$pod" "$WORKDIR/crio-ctr.json" "$WORKDIR/crio-pod.json")
    st=$?
    [ "$st" = 0 ] || cat "$WORKDIR/crictl.err" >&2
    check "create" 0 $st
    cc start "$ctr" > /dev/null
    check "start" 0 $?
    check "/dev/shm is the annotation's size" "71680" "$(cc exec -s "$ctr" df -k /dev/shm | awk 'NR == 2 { print $2 }')"
    check "the umask of the processes" "0027" "$(cc exec -s "$ctr" sh -c umask)"
    check "a file of the cgroup" "99" "$(cc exec -s "$ctr" cat /sys/fs/cgroup/pids.max)"
    check "the device of the annotation" yes "$(cc exec -s "$ctr" sh -c 'test -c /dev/fuse && echo yes')"
    check "the device of the node" yes "$(cc exec -s "$ctr" sh -c 'test -c /dev/node-null && echo yes')"
    check "the mount of the node, read only" "s3cret" "$(cc exec -s "$ctr" cat /run/node-secrets/token)"
    cc exec -s "$ctr" touch /run/node-secrets/x > /dev/null 2>&1
    check "read only" 1 $(( $? != 0 ? 1 : 0 ))
    check "the status has the kubelet's mounts only" "" \
        "$(cc inspect "$ctr" | python3 -I -c 'import json, sys; print(" ".join(m["containerPath"] for m in json.load(sys.stdin)["status"]["mounts"]))')"
    check "a source that is not there is no mount" no "$(cc exec -s "$ctr" sh -c 'test -e /run/absent && echo yes || echo no')"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    # the default handler allows none of them: they are ignored
    pod=$(cc runp "$WORKDIR/crio-pod.json")
    check "a handler that does not allow the annotations runs the pod" 0 $?
    ctr=$(cc create "$pod" "$WORKDIR/crio-ctr.json" "$WORKDIR/crio-pod.json")
    cc start "$ctr" > /dev/null
    check "start" 0 $?
    check "the umask is not the annotation's" no "$(cc exec -s "$ctr" sh -c 'test "$(umask)" = 0027 && echo yes || echo no')"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    # a device the node does not allow
    sed 's#"/dev/fuse"#"/dev/sda"#' "$WORKDIR/crio-pod.json" > "$WORKDIR/crio-pod2.json"
    pod=$(cc runp --runtime logged "$WORKDIR/crio-pod2.json")
    cc create "$pod" "$WORKDIR/crio-ctr.json" "$WORKDIR/crio-pod2.json" > /dev/null
    check "a device that is not one of allowed_devices is refused" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "naming it" "/dev/sda is not one of \[cri\] allowed_devices" "$(cat "$WORKDIR/crictl.err")"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "SIGHUP: the frontend reads [cri] again, an error leaves it as it was, the calls go on" {
    local cfg=$XDG_CONFIG_HOME/velarx/cri.toml
    cp "$cfg" "$WORKDIR/config.saved"
    CRI_PID=$(cat "$WORKDIR/cri.pid")
    sandbox () { cc info | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["config"].get("sandboxImage", ""))'; }
    check "no sandbox image of its own" "" "$(sandbox)"
    # (a pod made while the reload comes)
    pod=$(cc runp "$WORKDIR/pod.json")
    printf 'log_level = "info"\nsandbox_image = "registry.k8s.io/pause:3.10.2"\n' >> "$cfg"
    n=$(grep -c "reloaded " "$WORKDIR/cri.log")
    kill -HUP "$CRI_PID"
    e2e_wait_line "$WORKDIR/cri.log" "reloaded " 30 $((n + 1))
    check "reloaded" 0 $?
    check "the sandbox image of the file" "registry.k8s.io/pause:3.10.2" "$(sandbox)"
    check "the pod is there" "$pod" "$(cc pods -q)"
    printf 'no_such_key = 1\n' >> "$cfg"
    kill -HUP "$CRI_PID"
    e2e_wait_line "$WORKDIR/cri.log" "the configuration is not reloaded" 30
    check "a key it does not know is logged" 0 $?
    check "and the settings stay" "registry.k8s.io/pause:3.10.2" "$(sandbox)"
    # (info still: the line of the reload is logged)
    cp "$WORKDIR/config.saved" "$cfg"
    printf 'log_level = "info"\n' >> "$cfg"
    kill -HUP "$CRI_PID"
    e2e_wait_line "$WORKDIR/cri.log" "reloaded " 30 $((n + 2))
    check "back" "" "$(sandbox)"
    cp "$WORKDIR/config.saved" "$cfg"
    kill -HUP "$CRI_PID"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "the retry of a create the kubelet gave up gets its container" {
    local client first
    cat > "$WORKDIR/gpod.json" <<JSON
{"metadata": {"name": "gated", "namespace": "default", "uid": "u-gated", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    cat > "$WORKDIR/gctr.json" <<JSON
{"metadata": {"name": "gc"}, "image": {"image": "$IMAGE"}, "log_path": "gc.log", "command": ["sleep", "300"]}
JSON
    pod=$(cc runp --runtime gated "$WORKDIR/gpod.json")
    check "runp" 0 $?
    mkfifo "$WORKDIR/gate"
    crictl --timeout 120s -r "unix://$CRISOCK" -i "unix://$CRISOCK" create "$pod" \
        "$WORKDIR/gctr.json" "$WORKDIR/gpod.json" > /dev/null 2>&1 3>&- &
    client=$!
    e2e_wait_path "$WORKDIR/gate.held" 30 || e2e_die "the runtime is not asked to make the container"
    kill -KILL "$client"
    wait "$client" 2> /dev/null
    # (the runtime may be done before the retry comes or after: it gets the
    # container either way)
    cc create "$pod" "$WORKDIR/gctr.json" "$WORKDIR/gpod.json" > "$WORKDIR/gate.retry" 3>&- &
    client=$!
    echo go > "$WORKDIR/gate"
    wait "$client"
    check "the retry is answered" 0 $?
    first=$(cat "$WORKDIR/gate.retry")
    check "with the one container there is" "$first" "$(cc ps -aq --no-trunc --pod "$pod")"
    cc start "$first" > /dev/null
    check "which starts" 0 $?
    # (once answered, a create of the same name is a name in use)
    cc create "$pod" "$WORKDIR/gctr.json" "$WORKDIR/gpod.json" > /dev/null
    check "a create after the answer is refused" 1 $(( $? != 0 ? 1 : 0 ))
    rm -f "$WORKDIR/gate" "$WORKDIR/gate.held"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

# A sandbox whose infra container died lost what it held: its members, in
# PID namespaces of their own, run on, and it is not ready, in its status and
# the list, and takes no container.  (A runtime that is not crun, runc or
# youki has an infra container.)
@test "a sandbox whose infra container died is not ready" {
    local pod ctr infra pid
    sed 's/"uid": "u1"/"uid": "udead"/; s/"name": "web"/"name": "dead"/' "$WORKDIR/pod.json" > "$WORKDIR/deadpod.json"
    pod=$(cc runp --runtime logged "$WORKDIR/deadpod.json")
    check "runp with an infra container" 0 $?
    ctr=$(cc create "$pod" "$WORKDIR/ctr.json" "$WORKDIR/deadpod.json")
    cc start "$ctr" > /dev/null
    check "its member starts" 0 $?
    infra=$(cc inspectp "$pod" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["info"]["infra"])')
    pid=$(cc inspectp "$pod" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["info"]["pid"])')
    [ -n "$infra" ] && [ "${pid:-0}" -gt 0 ]
    check "it has an infra container ($infra, $pid)" 0 $?
    kill -KILL "$pid"
    e2e_wait_condition "$infra" exited
    check "the infra container ended" 0 $?
    check "the member runs on" CONTAINER_RUNNING "$(cc inspect "$ctr" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["state"])')"
    check "the sandbox is not ready" SANDBOX_NOTREADY "$(cc inspectp "$pod" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["state"])')"
    check "it reports no address" "" "$(cc inspectp "$pod" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["network"].get("ip", ""))')"
    check "nor among the ready ones" "" "$(cc pods --state ready -q | grep -x "$pod")"
    # (a name of its own: the refusal is of the sandbox, not of a name taken)
    sed 's/"name": "main"/"name": "late"/' "$WORKDIR/ctr.json" > "$WORKDIR/latectr.json"
    out=$(cc create "$pod" "$WORKDIR/latectr.json" "$WORKDIR/deadpod.json" 2>&1)
    check "it takes no container" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "because it is not ready" "sandbox $pod is not ready" "$(cat "$WORKDIR/crictl.err" 2> /dev/null) $out"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

# cmds_pod: a sandbox without an infra container with a published port and one
# running container (its command CMDS_COMMAND, JSON, else a sleep): pod, ctr,
# its name, the former name of the record of its sandbox (rec) and the port
# (hp)
cmds_pod () {
    hp=$(free_port)
    echo "{\"metadata\": {\"name\": \"$1\", \"namespace\": \"default\", \"uid\": \"u-$1\", \"attempt\": 0}, \"log_directory\": \"$WORKDIR/logs\", \"port_mappings\": [{\"protocol\": 0, \"container_port\": 8080, \"host_port\": $hp}]}" > "$WORKDIR/$1.json"
    echo "{\"metadata\": {\"name\": \"k\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": ${CMDS_COMMAND:-[\"sleep\", \"300\"]}, \"log_path\": \"$1.log\"}" > "$WORKDIR/$1-ctr.json"
    cc pull "$IMAGE" > /dev/null
    pod=$(cc runp "$WORKDIR/$1.json")
    check "runp" 0 $?
    ctr=$(cc create "$pod" "$WORKDIR/$1-ctr.json" "$WORKDIR/$1.json")
    cc start "$ctr" > /dev/null
    check "start" 0 $?
    name=$($SH pod ps --filter "id=$pod" --format '{{.Name}}')
    rec=${pod:0:12}-sandbox
}
pod_state () { cc inspectp "$pod" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["status"]["state"])'; }
member_links () { cc exec -s "$ctr" ip -o -4 addr | grep -c " eth0 "; }
cmds_end () { cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null; }

@test "the containers of a sandbox share its /dev/shm, in no mount table, with an infra container and without" {
    local pid pod c1 c2 m out
    cc pull "$IMAGE" > /dev/null
    # (a /dev/shm the engine mounted would be on mon/ID/shm: field 5)
    shm_mounts () { awk '$5 ~ "/mon/[0-9a-f]+/shm$"' "$1" | wc -l; }
    # pid 1: the pod shares no PID namespace, it has no infra container
    for pid in 1 0; do
        echo "{\"metadata\": {\"name\": \"shm$pid\", \"namespace\": \"default\", \"uid\": \"u-shm$pid\", \"attempt\": 0}, \"log_directory\": \"$WORKDIR/logs\", \"linux\": {\"security_context\": {\"namespace_options\": {\"pid\": $pid}}}}" > "$WORKDIR/shm$pid.json"
        for c in a b; do
            echo "{\"metadata\": {\"name\": \"$c\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"], \"log_path\": \"shm$pid-$c.log\"}" > "$WORKDIR/shm$pid-$c.json"
        done
        pod=$(cc runp "$WORKDIR/shm$pid.json")
        check "runp ($pid)" 0 $?
        c1=$(cc create "$pod" "$WORKDIR/shm$pid-a.json" "$WORKDIR/shm$pid.json")
        cc start "$c1" > /dev/null
        cc exec -s "$c1" sh -c 'echo hi > /dev/shm/f'
        c2=$(cc create "$pod" "$WORKDIR/shm$pid-b.json" "$WORKDIR/shm$pid.json")
        cc start "$c2" > /dev/null
        check "the second container has the /dev/shm of the first ($pid)" hi "$(cc exec -s "$c2" cat /dev/shm/f)"
        check "a tmpfs ($pid)" tmpfs "$(cc exec -s "$c2" stat -f -c %T /dev/shm)"
        check "in no mount table of the host ($pid)" 0 "$(shm_mounts /proc/self/mountinfo)"
        for c in "$c1" "$c2"; do
            m=$($SH inspect "$c" --format '{{.State.ConmonPid}}')
            check "nor of a monitor ($pid)" 0 "$(shm_mounts "/proc/$m/mountinfo")"
        done
        if [ "$pid" = 1 ]; then
            # (a command of its own gets it from the monitor of a member)
            out=$($SH run --rm --pod "$($SH pod ps --filter "id=$pod" --format '{{.Name}}')" "$IMAGE" cat /dev/shm/f 2>&1)
            check "a run of a command of its own has it" hi "$out"
        fi
        cc stopp "$pod" > /dev/null
        cc rmp "$pod" > /dev/null
    done
}

@test "a sandbox without infra keeps its /dev/shm past an engine killed and its last member, and gives it to a command of its own" {
    local pod c1 c2 name engine
    cc pull "$IMAGE" > /dev/null
    echo "{\"metadata\": {\"name\": \"shmk\", \"namespace\": \"default\", \"uid\": \"u-shmk\", \"attempt\": 0}, \"log_directory\": \"$WORKDIR/logs\", \"linux\": {\"security_context\": {\"namespace_options\": {\"pid\": 1}}}}" > "$WORKDIR/shmk.json"
    for c in a b; do
        echo "{\"metadata\": {\"name\": \"$c\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"], \"log_path\": \"shmk-$c.log\"}" > "$WORKDIR/shmk-$c.json"
    done
    pod=$(cc runp "$WORKDIR/shmk.json")
    check "runp" 0 $?
    name=$($SH pod ps --filter "id=$pod" --format '{{.Name}}')
    # (only the engine has it: it gives it, no /dev/shm of its own)
    $SH run --rm --pod "$name" "$IMAGE" sh -c 'echo hi > /dev/shm/f'
    check "a command of its own in the empty sandbox" 0 $?
    c1=$(cc create "$pod" "$WORKDIR/shmk-a.json" "$WORKDIR/shmk.json")
    cc start "$c1" > /dev/null
    check "a member has the /dev/shm the command wrote to" hi "$(cc exec -s "$c1" cat /dev/shm/f)"
    engine=$(cat "$WORKDIR/daemon.pid")
    kill -KILL "$engine"
    gone_with_frontend "$engine"
    e2e_start_daemon
    start_frontend
    e2e_wait_path_of "$CRISOCK" "$CRI_PID" 60
    check "it is ready" SANDBOX_READY "$(pod_state)"
    cc stop -t 0 "$c1" > /dev/null
    cc rm "$c1" > /dev/null
    c2=$(cc create "$pod" "$WORKDIR/shmk-b.json" "$WORKDIR/shmk.json")
    cc start "$c2" > /dev/null
    check "a member after the last one has its /dev/shm" hi "$(cc exec -s "$c2" cat /dev/shm/f)"
    cmds_end
}

@test "a sandbox without infra keeps the /dev/shm a container that joins a member's IPC namespace has, past an engine killed" {
    local pod c0 c1 c2 engine
    cc pull "$IMAGE" > /dev/null
    echo "{\"metadata\": {\"name\": \"shmj\", \"namespace\": \"default\", \"uid\": \"u-shmj\", \"attempt\": 0}, \"log_directory\": \"$WORKDIR/logs\", \"linux\": {\"security_context\": {\"namespace_options\": {\"pid\": 1}}}}" > "$WORKDIR/shmj.json"
    for c in a b; do
        echo "{\"metadata\": {\"name\": \"$c\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"], \"log_path\": \"shmj-$c.log\"}" > "$WORKDIR/shmj-$c.json"
    done
    # (a member with a /dev/shm of its own: it keeps the sandbox, and has
    # no /dev/shm of the sandbox to give)
    mkdir -p "$WORKDIR/shmj-own"
    echo "{\"metadata\": {\"name\": \"o\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"], \"log_path\": \"shmj-o.log\", \"mounts\": [{\"container_path\": \"/dev/shm\", \"host_path\": \"$WORKDIR/shmj-own\"}]}" > "$WORKDIR/shmj-o.json"
    pod=$(cc runp "$WORKDIR/shmj.json")
    check "runp" 0 $?
    c0=$(cc create "$pod" "$WORKDIR/shmj-o.json" "$WORKDIR/shmj.json")
    cc start "$c0" > /dev/null
    c1=$(cc create "$pod" "$WORKDIR/shmj-a.json" "$WORKDIR/shmj.json")
    cc start "$c1" > /dev/null
    cc exec -s "$c1" sh -c 'echo hi > /dev/shm/f'
    # (one of its own that joins the IPC namespace of the member: the
    # /dev/shm of the sandbox, through the member)
    $SH run -d --name shmj-ind --ipc "container:$c1" "$IMAGE" sleep 300 > /dev/null
    check "a container in the IPC namespace of a member has its /dev/shm" hi "$($SH exec shmj-ind cat /dev/shm/f)"
    cc stop -t 0 "$c1" > /dev/null
    engine=$(cat "$WORKDIR/daemon.pid")
    kill -KILL "$engine"
    gone_with_frontend "$engine"
    e2e_start_daemon
    start_frontend
    e2e_wait_path_of "$CRISOCK" "$CRI_PID" 60
    check "it is ready" SANDBOX_READY "$(pod_state)"
    c2=$(cc create "$pod" "$WORKDIR/shmj-b.json" "$WORKDIR/shmj.json")
    cc start "$c2" > /dev/null
    check "a member after the engine has the /dev/shm that container has" hi "$(cc exec -s "$c2" cat /dev/shm/f)"
    $SH rm -f -t 0 shmj-ind > /dev/null
    cmds_end
}

@test "a sandbox without infra: a signal its members outlive leaves it, the kill that ends them ends it" {
    local hp pod ctr name rec
    cmds_pod sig
    # (sleep, the first process of its PID namespace, ignores TERM)
    sc pod kill -s TERM "$name" > /dev/null
    check "it is ready" SANDBOX_READY "$(pod_state)"
    check "the member keeps its network" 1 "$(member_links)"
    sc pod kill -s KILL "$name" > /dev/null
    check "a kill no member outlives ends the sandbox" SANDBOX_NOTREADY "$(pod_state)"
    sc pod start "$name" > /dev/null
    check "pod start" 0 $?
    check "which opens it again" SANDBOX_READY "$(pod_state)"
    check "with its network" 1 "$(member_links)"
    cmds_end
}

# A member that handles the signal of a pod kill and ends later: the sandbox
# stays while it runs, and is stopped when it ends (the end is the event).
@test "a sandbox without infra: a kill its member ends after ends it when it does" {
    local hp pod ctr name rec
    CMDS_COMMAND='["sh", "-c", "mkfifo /tmp/go; trap \"echo got-term\" TERM; echo up; until read x < /tmp/go; do :; done; echo bye"]' \
        cmds_pod late
    e2e_wait_line "$WORKDIR/logs/late.log" ' stdout F up$' || e2e_die "the member does not run"
    sc pod kill -s TERM "$name" > /dev/null
    check "pod kill" 0 $?
    check "it is ready while the member runs" SANDBOX_READY "$(pod_state)"
    cc exec -s "$ctr" sh -c 'echo > /tmp/go' > /dev/null
    e2e_wait_line "$VELARX_TRACE_FILE" " sandbox closed after its members $pod\$" 30
    check "the end of the member ends it" 0 $?
    check "it is not ready" SANDBOX_NOTREADY "$(pod_state)"
    cmds_end
}

# A start of the pod after a kill its member outlived keeps the sandbox: it is
# not stopped when the member ends later.
@test "a sandbox without infra: a start after a kill its member outlives keeps it" {
    local hp pod ctr name rec
    CMDS_COMMAND='["sh", "-c", "mkfifo /tmp/go; trap \"echo got-term\" TERM; echo up; until read x < /tmp/go; do :; done; echo bye"]' \
        cmds_pod keep
    e2e_wait_line "$WORKDIR/logs/keep.log" ' stdout F up$' || e2e_die "the member does not run"
    sc pod kill -s TERM "$name" > /dev/null
    check "pod kill" 0 $?
    sc pod start "$name" > /dev/null
    check "pod start" 0 $?
    cc exec -s "$ctr" sh -c 'echo > /tmp/go' > /dev/null
    e2e_wait_line "$VELARX_TRACE_FILE" " sandbox kept after its members $pod\$" 30
    check "the end of the member is seen" 0 $?
    # (the trace comes when the close is called off, the member may run yet)
    e2e_wait_condition "$ctr" exited 30
    check "the member ended" 0 $?
    check "it stays ready" SANDBOX_READY "$(pod_state)"
    cmds_end
}

@test "a sandbox without infra: limits updated between the create and the start of a member are its own" {
    local hp pod ctr name rec second
    cmds_pod upd
    echo "{\"metadata\": {\"name\": \"u2\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"], \"log_path\": \"upd2.log\"}" > "$WORKDIR/upd-ctr2.json"
    # (made in the runtime with the create: its monitor keeps the namespaces)
    second=$(cc create "$pod" "$WORKDIR/upd-ctr2.json" "$WORKDIR/upd.json")
    check "create" 0 $?
    cc update --memory 67108864 "$second" > /dev/null
    check "an update before the start" 0 $?
    cc start "$second" > /dev/null
    check "start" 0 $?
    check "memory.max of the container is the update's" 67108864 "$(cc exec -s "$second" cat /sys/fs/cgroup/memory.max)"
    cmds_end
}

@test "a sandbox without infra: a sysctl of an interface of its network is set once it is attached" {
    local hp pod ctr
    hp=$(free_port)
    echo "{\"metadata\": {\"name\": \"ifsys\", \"namespace\": \"default\", \"uid\": \"u-ifsys\", \"attempt\": 0}, \"log_directory\": \"$WORKDIR/logs\", \"port_mappings\": [{\"protocol\": 0, \"container_port\": 8080, \"host_port\": $hp}], \"linux\": {\"sysctls\": {\"net.ipv4.conf.eth0.rp_filter\": \"2\"}}}" > "$WORKDIR/ifsys.json"
    echo "{\"metadata\": {\"name\": \"k\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"], \"log_path\": \"ifsys.log\"}" > "$WORKDIR/ifsys-ctr.json"
    cc pull "$IMAGE" > /dev/null
    pod=$(cc runp "$WORKDIR/ifsys.json")
    check "runp" 0 $?
    ctr=$(cc create "$pod" "$WORKDIR/ifsys-ctr.json" "$WORKDIR/ifsys.json")
    cc start "$ctr" > /dev/null
    check "start" 0 $?
    check "the interface has it" 2 "$(cc exec -s "$ctr" cat /proc/sys/net/ipv4/conf/eth0/rp_filter)"
    cmds_end
}

@test "a sandbox without infra: a command of its own leaves the network the engine holds" {
    local hp pod ctr name rec ip second
    cmds_pod keep
    echo "{\"metadata\": {\"name\": \"k2\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"true\"], \"log_path\": \"keep2.log\"}" > "$WORKDIR/keep-ctr2.json"
    second=$(cc create "$pod" "$WORKDIR/keep-ctr2.json" "$WORKDIR/keep.json")
    cc start "$second" > /dev/null
    ip=$(cc inspectp "$pod" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["status"]["network"]["ip"])')
    # (one member runs and the other ended: the pod is not whole)
    $SH pod start "$name" > "$WORKDIR/podstart.out" 2>&1
    check "pod start says nothing of a sandbox that is not held again" 0 "$(grep -c 'not held again' "$WORKDIR/podstart.out")"
    check "it is ready" SANDBOX_READY "$(pod_state)"
    check "the member keeps its network" 1 "$(member_links)"
    check "its port is forwarded" yes "$(nft list ruleset | grep -qw "$ip" && echo yes)"
    cmds_end
}

@test "a sandbox without infra: a command of its own leaves the reservation of its host ports to the engine" {
    local hp pod ctr name rec
    cmds_pod rst
    # (the engine reserves them: what a command of its own would reserve
    # ends with it)
    check_match "pod restart" "engine service" "$($SH pod restart "$name" 2>&1)"
    check "it is ready, as it was" SANDBOX_READY "$(pod_state)"
    check "the member keeps its network" 1 "$(member_links)"
    $SH pod stop "$name" > /dev/null
    check "pod stop" 0 $?
    check_match "pod start" "engine service" "$($SH pod start "$name" 2>&1)"
    check "it stays stopped" SANDBOX_NOTREADY "$(pod_state)"
    sc pod start "$name" > /dev/null
    check "the engine service starts it" SANDBOX_READY "$(pod_state)"
    check "the member has its network" 1 "$(member_links)"
    cmds_end
}

@test "a sandbox without infra: a command of its own removes it and its port is free" {
    local hp pod ctr name rec
    cmds_pod rmf
    $SH pod rm -f "$name" > /dev/null
    check "pod rm" 0 $?
    sed 's/"rmf"/"rmf2"/; s/u-rmf/u-rmf2/' "$WORKDIR/rmf.json" > "$WORKDIR/rmf2.json"
    pod=$(cc runp "$WORKDIR/rmf2.json")
    check "a pod publishes the same host port" 0 $?
    check "it is ready" SANDBOX_READY "$(pod_state)"
    cmds_end
}

@test "a sandbox without infra: a command of its own stops one with no port and the engine lets its namespaces go" {
    local pod name engine base
    engine=$(cat "$WORKDIR/daemon.pid")
    nets () { ls -l /proc/"$engine"/fd | grep -c 'net:\[' || true; }
    base=$(nets)
    echo "{\"metadata\": {\"name\": \"noport\", \"namespace\": \"default\", \"uid\": \"u-noport\", \"attempt\": 0}, \"log_directory\": \"$WORKDIR/logs\"}" > "$WORKDIR/noport.json"
    pod=$(cc runp "$WORKDIR/noport.json")
    check "runp" 0 $?
    check "the engine holds its network namespace" 1 $(( $(nets) > base ? 1 : 0 ))
    name=$($SH pod ps --filter "id=$pod" --format '{{.Name}}')
    local released="^$engine [0-9]+ sandbox released\$" before
    before=$(grep -cE "$released" "$VELARX_TRACE_FILE" || true)
    $SH pod stop "$name" > /dev/null
    check "pod stop" 0 $?
    # (the engine's trace point, once it closed what it held)
    e2e_wait_line "$VELARX_TRACE_FILE" "$released" 5 $(( before + 1 ))
    check "the engine lets it go" "$base" "$(nets)"
    cc rmp "$pod" > /dev/null
}

@test "a sandbox without infra: a command of its own stops it and the engine lets its port go" {
    local hp pod ctr name rec
    cmds_pod frp
    local engine released before
    engine=$(cat "$WORKDIR/daemon.pid")
    released="^$engine [0-9]+ sandbox released\$"
    before=$(grep -cE "$released" "$VELARX_TRACE_FILE" || true)
    $SH pod stop "$name" > /dev/null
    check "pod stop" 0 $?
    # (the engine, which reserved the port, lets it go when it sees the
    # stop: its trace point once it closed what it held)
    port_binds () { python3 -I -c 'import socket, sys; socket.socket().bind(("127.0.0.1", int(sys.argv[1])))' "$1"; }
    e2e_wait_line "$VELARX_TRACE_FILE" "$released" 5 $(( before + 1 ))
    check "a process of the host binds the port" "" "$(port_binds "$hp" 2>&1)"
    cmds_end
}

# held_rows POD [PID]: how many descriptors the holders of the namespaces of
# POD are recorded at that are not the namespaces recorded for POD (a process
# that holds them is there, the number is what the descriptor is); "missing"
# when the process PID is recorded at none
held_rows () {
    e2e_ns_record "$XDG_RUNTIME_DIR/velarx" "container/$1" | python3 -I -c '
import os, sys
bad = 0
lines = [l.split() for l in sys.stdin]
ns = {l[1]: int(l[3]) for l in lines if l[0] == "ns"}
rows = [(int(l[1]), l[3], int(l[4])) for l in lines if l[0] == "fd"]
for pid, kind, fd in rows:
    try:
        link = os.readlink("/proc/%d/fd/%d" % (pid, fd))
    except OSError:
        link = ""
    # (a holder that ended has no descriptors: it is no holder)
    if os.path.exists("/proc/%d" % pid):
        bad += link != "%s:[%s]" % (kind, ns.get(kind))
want = int(sys.argv[1])
if want and not any(pid == want for pid, _, _ in rows):
    print("missing")
else:
    print(bad if rows else "none")
' "${2:-0}"
}

@test "a sandbox without infra: the monitor of a run in process is recorded at the descriptors it has" {
    local hp pod ctr name rec nm
    cmds_pod nom
    check "the monitors are recorded at their descriptors" 0 "$(held_rows "$pod")"
    # (its start event, replayed and followed by a command of its own: the
    # stream of the engine service has the events of the service alone)
    $SH events --since 5m --stream --filter type=container --filter event=start > "$WORKDIR/nm.events" 2>&1 3>&- &
    local events=$!
    $SH run --no-monitor --name nm --pod "$name" "$IMAGE" sleep 300 > "$WORKDIR/nm.out" 2>&1 3>&- &
    nm=$!
    e2e_wait_line "$WORKDIR/nm.events" 'container start .*name=nm[,)]' 60
    check "the run in process starts" 0 $?
    kill "$events" 2> /dev/null
    wait "$events" 2> /dev/null
    check "it runs" true "$($SH inspect nm --format '{{.State.Running}}')"
    check "a member that is its own monitor is recorded at the descriptors it has" 0 "$(held_rows "$pod" "$nm")"
    $SH stop -t 0 nm > /dev/null 2>&1
    e2e_wait_exit "$nm"
    cmds_end
}

@test "a sandbox without infra: its namespaces lost while a member runs are not made again" {
    local hp pod ctr name rec
    cmds_pod lost
    e2e_ns_edit "$XDG_RUNTIME_DIR/velarx" "container/$pod"
    sc pod start "$name" > "$WORKDIR/lost.out" 2>&1
    check "pod start is refused" 1 $(( $? != 0 ? 1 : 0 ))
    check "it says why" 1 "$(grep -c "depends on them" "$WORKDIR/lost.out")"
    check "the member keeps its network" 1 "$(member_links)"
    cmds_end
}

@test "a sandbox without infra: a kill ends the members that were made and not started" {
    local hp pod ctr name rec second
    cmds_pod ini
    echo "{\"metadata\": {\"name\": \"k2\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"], \"log_path\": \"ini2.log\"}" > "$WORKDIR/ini-ctr2.json"
    second=$(cc create "$pod" "$WORKDIR/ini-ctr2.json" "$WORKDIR/ini.json")
    $SH pod kill -s KILL "$name" > /dev/null
    check "pod kill" 0 $?
    check "the sandbox is gone" SANDBOX_NOTREADY "$(pod_state)"
    sc pod start "$name" > /dev/null
    check "pod start" 0 $?
    cc start "$second" > /dev/null
    check "start of the member that was made before" 0 $?
    check "it is in the network of the sandbox it starts in" 1 "$(cc exec -s "$second" ip -o -4 addr | grep -c ' eth0 ')"
    cmds_end
}

@test "a sandbox without infra is no container: the pod alone has its network and files" {
    local hp pod ctr name rec
    cmds_pod rec
    check "only the member is a container" 1 "$($SH ps -a -q | wc -l)"
    run $SH inspect "$rec"
    check "the pod has no record of a container" 125 "$status"
    check "the pod has no infra container" "" "$($SH pod inspect "$name" --format '{{.InfraContainerID}}')"
    check "the member keeps its network" 1 "$(member_links)"
    cc stopp "$pod" > /dev/null
    check "stopp" 0 $?
    check "its published port is released with its stop" 0 "$(nft list ruleset | grep -cw "$hp")"
    cc rmp "$pod" > /dev/null
    check "the pod is removed" 1 "$($SH pod exists "$name" > /dev/null 2>&1; echo $?)"
}

@test "a sandbox without infra: a command of its own does not start one no member holds" {
    local hp pod ctr name rec
    cmds_pod own
    sc pod stop -t 0 "$name" > /dev/null
    cc rm "$ctr" > /dev/null
    check_match "pod start" "engine service" "$($SH pod start "$name" 2>&1)"
    check "it stays stopped" SANDBOX_NOTREADY "$(pod_state)"
    sc pod start "$name" > /dev/null
    check "the engine service starts it" SANDBOX_READY "$(pod_state)"
    cmds_end
}

@test "a sandbox without infra and no member is released by the engine that follows a killed one" {
    local hp pod ctr name rec ip
    cmds_pod killed
    cc stop -t 0 "$ctr" > /dev/null
    cc rm "$ctr" > /dev/null
    ip=$(cc inspectp "$pod" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["status"]["network"]["ip"])')
    check "its port is forwarded" yes "$(nft list ruleset | grep -qw "$ip" && echo yes)"
    local engine; engine=$(cat "$WORKDIR/daemon.pid")
    kill -KILL "$engine"
    gone_with_frontend "$engine"
    e2e_start_daemon
    start_frontend
    e2e_wait_path_of "$CRISOCK" "$CRI_PID" 60
    check "nothing keeps it" SANDBOX_NOTREADY "$(pod_state)"
    check "its network is released" 0 "$(nft list ruleset | grep -cw "$ip")"
    sed 's/killed/again/g' "$WORKDIR/killed.json" > "$WORKDIR/again.json"
    local next
    next=$(cc runp "$WORKDIR/again.json")
    check "the port is free for another sandbox" 0 $?
    cmds_end
    pod=$next
    cmds_end
    check "no pods left" "" "$(cc pods -q)"
}

@test "a sandbox without infra whose namespaces cannot be opened again is not ready, though a member runs" {
    local hp pod ctr name rec engine monitor away
    cmds_pod lost
    # (a member that leaves the network namespace of the pod runs on)
    echo "{\"metadata\": {\"name\": \"away\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"unshare\", \"-n\", \"sh\", \"-c\", \"echo away; exec sleep 300\"], \"linux\": {\"security_context\": {\"capabilities\": {\"add_capabilities\": [\"SYS_ADMIN\"]}}}, \"log_path\": \"away.log\"}" > "$WORKDIR/away.json"
    away=$(cc create "$pod" "$WORKDIR/away.json" "$WORKDIR/lost.json")
    cc start "$away" > /dev/null
    check "start" 0 $?
    # (it says so once it left)
    e2e_wait_line "$WORKDIR/logs/away.log" ' stdout F away'
    check "it left the network namespace of the pod" 0 $?
    cc stop -t 0 "$ctr" > /dev/null
    cc rm "$ctr" > /dev/null
    monitor=$(pgrep -f "^velarx-monitor: ${away:0:12} ")
    engine=$(cat "$WORKDIR/daemon.pid")
    # (nothing that keeps the namespace is left)
    kill -KILL "$engine" "$monitor"
    gone_with_frontend "$engine"
    e2e_start_daemon
    start_frontend
    e2e_wait_path_of "$CRISOCK" "$CRI_PID" 60
    check "the member runs on" CONTAINER_RUNNING "$(cc inspect "$away" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["state"])')"
    check "the sandbox is not ready" SANDBOX_NOTREADY "$(pod_state)"
    cmds_end
    check "and is removed with its container" "" "$(cc pods -q)"
}

@test "a sandbox without infra whose published port a process took while the engine was gone is not ready" {
    local hp pod ctr name rec engine ip
    cmds_pod taken
    ip=$(cc inspectp "$pod" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["status"]["network"]["ip"])')
    engine=$(cat "$WORKDIR/daemon.pid")
    kill -KILL "$engine"
    gone_with_frontend "$engine"
    # (the member keeps the namespaces; nothing reserves the port now)
    python3 -I -c '
import socket, sys, time
s = socket.socket()
s.bind(("0.0.0.0", int(sys.argv[1])))
s.listen()
open(sys.argv[2], "w").write("bound")
time.sleep(600)' "$hp" "$WORKDIR/taken.bound" 3>&- &
    BINDER=$!
    e2e_wait_path_of "$WORKDIR/taken.bound" "$BINDER" 30
    e2e_start_daemon
    start_frontend
    e2e_wait_path_of "$CRISOCK" "$CRI_PID" 60
    # (the port stays taken until the engine decided: the inspect of the
    # sandbox waits for its adoption; the checks do not end the test)
    check "the member runs on" CONTAINER_RUNNING "$(cc inspect "$ctr" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["state"])')"
    check "the sandbox, whose port is not its own, is not ready" SANDBOX_NOTREADY "$(pod_state)"
    check "its forwarding rules are released" 0 "$(nft list ruleset | grep -cw "$ip")"
    # (the teardown ends the binder, also after a failure before this)
    cmds_end
}

@test "remove the image" {
    cc rmi "$IMAGE" > /dev/null
    check "rmi" 0 $?
}

@test "--lazy: the image of a pod is a pull in progress that the kubelet sees and a container runs on; an image that cannot be lazy is pulled whole" {
    e2e_need_registry
    # (not IMAGE, which the caller chooses: an image that can be lazy, and
    # one that cannot)
    local lazy=$E2E_REGISTRY/alpine:chunked gzip=$E2E_REGISTRY/e2e/alpine:gzip
    e2e_registry_lacks "$lazy" && skip "no $lazy in the registry (tools/test-registries start makes it)"
    e2e_registry_lacks "$gzip" && skip "no $gzip in the registry (tools/test-registries start makes it)"
    # a second frontend of the same engine, with the option; `on-demand`, so
    # that nothing completes the pull while the test looks at it
    local sock=$WORKDIR/lazy-cri.sock
    "$BIN/velarx-cri" --config "$XDG_CONFIG_HOME/velarx/cri.toml" --socket "$sock" --engine-socket "$ESOCK" --pod-network= --no-nri --lazy=on-demand >> "$WORKDIR/lazy-cri.log" 2>&1 3>&- &
    local frontend=$!
    e2e_wait_path_of "$sock" "$frontend" 60
    lc () { crictl --timeout 120s -r "unix://$sock" -i "unix://$sock" "$@" 2> "$WORKDIR/crictl.err"; }
    local name=${lazy##*/} out id
    out=$(lc pull "$lazy")
    check "pull" 0 $?
    id=${out##* }
    check_match "the image is a pull in progress" "${name%%:*}" "$("$SH" --socket "$ESOCK" image pulls)"
    "$SH" --socket "$ESOCK" image exists "$lazy"
    check "and not an image of the store" 1 $?
    check_match "ListImages has it" "${name%%:*}" "$(lc images)"
    check "ImageStatus finds it by its name, with the id the pull answered" "$id" "$(lc inspecti "$lazy" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["id"])')"
    check "and by that id" "$id" "$(lc inspecti "$id" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["id"])')"
    # a container made as the kubelet makes it, with the answer of the pull
    cat > "$WORKDIR/lazypod.json" <<JSON
{"metadata": {"name": "lazy", "namespace": "default", "uid": "lazy1", "attempt": 0}, "log_directory": "$WORKDIR/logs",
 "linux": {"security_context": {"namespace_options": {"network": 2, "pid": 1, "ipc": 0}}}}
JSON
    echo "{\"metadata\": {\"name\": \"lazy\"}, \"image\": {\"image\": \"$id\"}, \"command\": [\"sleep\", \"300\"], \"linux\": {\"security_context\": {\"namespace_options\": {\"network\": 2, \"pid\": 1, \"ipc\": 0}}}}" > "$WORKDIR/lazyctr.json"
    local pod ctr
    pod=$(lc runp "$WORKDIR/lazypod.json")
    check "runp" 0 $?
    ctr=$(lc create "$pod" "$WORKDIR/lazyctr.json" "$WORKDIR/lazypod.json")
    check "create on the pull in progress" 0 $?
    lc start "$ctr" > /dev/null
    check "start" 0 $?
    check_match "the container reads a file, fetched when it is read" "^[0-9]+\." "$(lc exec -s "$ctr" cat /etc/alpine-release)"
    check "its status names the image" "$id" "$(lc inspect "$ctr" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["imageId"])')"
    check_match "the pull is still in progress" "${name%%:*}" "$("$SH" --socket "$ESOCK" image pulls)"
    # an image with gzip layers has no table of contents: pulled whole
    lc pull "$gzip" > /dev/null
    check "the pull of an image that cannot be lazy" 0 $?
    "$SH" --socket "$ESOCK" image exists "$gzip"
    check "which is an image of the store" 0 $?
    lc stopp "$pod" > /dev/null
    lc rmp "$pod" > /dev/null
    lc rmi "$lazy" > /dev/null
    check "RemoveImage of the pull in progress" 0 $?
    check "no pull is left" "" "$("$SH" --socket "$ESOCK" image pulls -q)"
    lc rmi "$gzip" > /dev/null
    kill "$frontend"
    e2e_wait_exit "$frontend"
}

# push_artifact REPOSITORY TAG TYPE FILE=TITLE...: an artifact into the registry
push_artifact () {
    python3 -I "$E2E_DIR/push-artifact.py" "$E2E_REGISTRY" "$@"
}

# artifact_ctr POD MOUNT [NAME]: a container of IMAGE with the mount MOUNT (JSON
# of a CRI mount), made as the kubelet makes one; prints its id
artifact_ctr () {
    echo "{\"metadata\": {\"name\": \"${3:-art}\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"], \"mounts\": [$2]}" > "$WORKDIR/art.json"
    cc create "$1" "$WORKDIR/art.json" "$WORKDIR/artpod.json"
}

@test "an OCI artifact is pulled, listed, inspected by every name it has, and removed by a name or by its id" {
    e2e_need_registry
    printf 'hello artifact' > "$WORKDIR/artifact.txt"
    ref=$E2E_REGISTRY/e2e-cri/art:single
    twin=$E2E_REGISTRY/e2e-cri/art:twin
    # (the same files and type: the same manifest under two tags)
    for tag in single twin; do
        push_artifact e2e-cri/art $tag application/x-e2e "$WORKDIR/artifact.txt=artifact.txt" > /dev/null
    done
    for r in "$ref" "$twin"; do
        cc pull "$r" > /dev/null || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    done
    listed=$(cc images -o json | python3 -I -c '
import sys, json
print(sum(1 for i in json.load(sys.stdin)["images"] if any("e2e-cri/art:" in t for t in i["repoTags"])))')
    check "one image for the two tags" 1 "$listed"
    check "the filter finds it" 1 "$(cc images -q "$ref" | wc -l)"
    status=$(cc inspecti "$ref")
    field () { printf '%s' "$status" | python3 -I -c "import sys, json; print(json.load(sys.stdin)[\"status\"]$1)"; }
    check "the tags" "['$twin', '$ref']" "$(field '["repoTags"]' | python3 -I -c 'import sys, ast; print(sorted(ast.literal_eval(sys.stdin.read()), reverse=True))')"
    check "one repository digest" 1 "$(field '["repoDigests"]' | python3 -I -c 'import sys, ast; print(len(ast.literal_eval(sys.stdin.read())))')"
    check "not pinned" False "$(field '["pinned"]')"
    check_match "the size is that of its files" "^[1-9][0-9]*$" "$(field '["size"]')"
    id=$(field '["id"]')
    digested=$(field '["repoDigests"][0]')
    for other in "$id" "$(printf %.12s "$id")" "sha256:$id" "$digested" "$twin"; do
        got=$(cc inspecti "$other") || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
        check "inspected by $other" "$id" "$(printf '%s' "$got" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["id"])')"
    done
    # (the command line is podman's: a digest of two names is refused)
    check_match "artifact inspect of a digest of two names is refused" "multiple artifacts found with matching digest" \
        "$($SH artifact inspect "$id" 2>&1)"
    # a name removes that name only
    cc rmi "$twin" > /dev/null || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    check "the other tag stays" "['$ref']" "$(cc inspecti "$ref" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["repoTags"])')"
    check "the removed tag is gone" "" "$(cc images -q "$twin")"
    # the id removes every name that is left (and the files of the store)
    cc pull "$twin" > /dev/null
    cc rmi "$id" > /dev/null || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    check "the artifact is gone" "" "$(cc images -q "$ref")$(cc images -q "$twin")$(cc images -q "$id")"
    $SH artifact inspect "$id" > /dev/null 2>&1
    check "and gone from the artifact store" 1 $(( $? != 0 ? 1 : 0 ))
}

@test "an OCI artifact is an image volume: its files, read-only, a sub path, a file refused" {
    e2e_need_registry
    printf 'hello artifact' > "$WORKDIR/artifact.txt"
    printf 'echo hello artifact\n' > "$WORKDIR/artifact.sh"
    printf 2 > "$WORKDIR/two"
    printf 3 > "$WORKDIR/three"
    printf 4 > "$WORKDIR/four"
    multi=$E2E_REGISTRY/e2e-cri/art:multi
    paths=$E2E_REGISTRY/e2e-cri/art:paths
    # (the same manifest under two tags)
    for tag in multi multi2; do
        push_artifact e2e-cri/art $tag application/x-e2e \
            "$WORKDIR/artifact.txt=artifact.txt" "$WORKDIR/artifact.sh=artifact.sh" > /dev/null
    done
    push_artifact e2e-cri/art paths application/x-e2e \
        "$WORKDIR/two=subpath/2" "$WORKDIR/three=subpath/3" "$WORKDIR/four=other/4" > /dev/null
    cat > "$WORKDIR/artpod.json" <<JSON
{"metadata": {"name": "art", "namespace": "default", "uid": "u-art", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    for ref in "$IMAGE" "$multi" "$E2E_REGISTRY/e2e-cri/art:multi2" "$paths"; do
        cc pull "$ref" > /dev/null || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    done
    pod=$(cc runp "$WORKDIR/artpod.json") || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    # (the kubelet mounts the image reference its pull answered)
    multi_id=$(cc inspecti "$multi" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["id"])')

    # two containers at once, each with its own label, on the same files (the
    # second names the manifest by its other tag)
    mount="\"container_path\": \"/root/artifact\", \"readonly\": true"
    ctr=$(artifact_ctr "$pod" "{$mount, \"image\": {\"image\": \"$multi_id\", \"user_specified_image\": \"$multi\"}}") ||
        { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    ctr2=$(artifact_ctr "$pod" "{$mount, \"image\": {\"image\": \"$E2E_REGISTRY/e2e-cri/art:multi2\"}}" art2) ||
        { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    for c in "$ctr" "$ctr2"; do
        cc start "$c" > /dev/null || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    done
    for c in "$ctr" "$ctr2"; do
        check "a file of the artifact" "hello artifact" "$(cc exec -s "$c" cat /root/artifact/artifact.txt)"
        check "the other file" "hello artifact" "$(cc exec -s "$c" sh /root/artifact/artifact.sh)"
        rc=0
        cc exec -s "$c" sh -c 'echo x > /root/artifact/artifact.txt' > /dev/null 2>&1 || rc=1
        check "the files are read-only" 1 "$rc"
    done
    if [ "$(getenforce 2> /dev/null)" = Enforcing ]; then
        # (the file is the blob of the store, which the two containers share)
        blob=$(find "$WORKDIR" -path '*/artifacts/blobs/sha256/*' -name "$(sha256sum "$WORKDIR/artifact.txt" | cut -d' ' -f1)" | head -1)
        check_match "the shared files have the label no container's category is on" "container_file_t:s0 " \
            "$(ls -Z "$blob")"
    fi
    check "the status of the container says the image mounted, by its id" "$multi_id /root/artifact" \
        "$(cc inspect "$ctr" | python3 -I -c '
import sys, json
for m in json.load(sys.stdin)["status"]["mounts"]:
    print(m.get("image", {}).get("image", ""), m["containerPath"])')"
    cc stop "$ctr" "$ctr2" > /dev/null; cc rm "$ctr" "$ctr2" > /dev/null

    ctr=$(artifact_ctr "$pod" "{\"container_path\": \"/root/artifact\", \"readonly\": true, \"image_sub_path\": \"subpath\", \"image\": {\"image\": \"$paths\"}}") ||
        { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    cc start "$ctr" > /dev/null || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    check "the sub path holds its files by their names" "23" "$(cc exec -s "$ctr" cat /root/artifact/2 /root/artifact/3)"
    check "and no other" "2 3" "$(cc exec -s "$ctr" ls /root/artifact | xargs)"
    cc stop "$ctr" > /dev/null; cc rm "$ctr" > /dev/null

    artifact_ctr "$pod" "{\"container_path\": \"/root/artifact\", \"readonly\": true, \"image_sub_path\": \"nosuch\", \"image\": {\"image\": \"$paths\"}}" > /dev/null 2>&1
    check "a sub path that is not in the artifact is refused" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "and says so" "sub path .{1,3}nosuch.{1,3} does not exist" "$(cat "$WORKDIR/crictl.err")"
    artifact_ctr "$pod" "{\"container_path\": \"/etc/os-release\", \"readonly\": true, \"image\": {\"image\": \"$multi\"}}" > /dev/null 2>&1
    check "an artifact on a file of the image is refused" 1 $(( $? != 0 ? 1 : 0 ))
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    cc rmi "$multi_id" "$paths" > /dev/null
    check "the artifacts are removed" "" "$(cc images -q "$multi"; cc images -q "$paths")"
}

@test "a super privileged container does not relabel the files of an artifact it mounts" {
    command -v selinuxenabled > /dev/null && selinuxenabled || skip "SELinux is not enabled"
    e2e_need_registry
    # (files of its own: a blob another container relabelled keeps the label)
    printf 'not relabelled %s' "$WORKDIR" > "$WORKDIR/spc.txt"
    ref=$E2E_REGISTRY/e2e-cri/art:spc
    push_artifact e2e-cri/art spc application/x-e2e "$WORKDIR/spc.txt=spc.txt" > /dev/null
    cat > "$WORKDIR/artpod.json" <<JSON
{"metadata": {"name": "spc", "namespace": "default", "uid": "u-spc", "attempt": 0},
 "log_directory": "$WORKDIR/logs",
 "linux": {"security_context": {"selinux_options": {"type": "spc_t"}}}}
JSON
    for r in "$IMAGE" "$ref"; do
        cc pull "$r" > /dev/null || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    done
    blob=$(find "$WORKDIR" -path '*/artifacts/blobs/sha256/*' -name "$(sha256sum "$WORKDIR/spc.txt" | cut -d' ' -f1)" | head -1)
    before=$(stat -c %C "$blob")
    mount="{\"container_path\": \"/root/artifact\", \"readonly\": true, \"image\": {\"image\": \"$ref\"}}"
    pod=$(cc runp "$WORKDIR/artpod.json") || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    ctr=$(artifact_ctr "$pod" "$mount") || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    cc start "$ctr" > /dev/null || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    check "the label of the file is as it was" "$before" "$(stat -c %C "$blob")"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null

    # (any other container gives it the shared label)
    echo "{\"metadata\": {\"name\": \"art\", \"namespace\": \"default\", \"uid\": \"u-art2\", \"attempt\": 0}, \"log_directory\": \"$WORKDIR/logs\"}" > "$WORKDIR/artpod.json"
    pod=$(cc runp "$WORKDIR/artpod.json") || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    ctr=$(artifact_ctr "$pod" "$mount") || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    cc start "$ctr" > /dev/null || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    check_match "another container relabels it" ":container_file_t:s0$" "$(stat -c %C "$blob")"
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    cc rmi "$ref" > /dev/null
}

@test "the owner of a device: the security context's with the option, the host's without; outside /dev too, root only" {
    # a node only its owner opens, and not root's
    mknod -m 600 "$WORKDIR/blk0600" c 1 3
    chown 4242:4343 "$WORKDIR/blk0600"
    # (the label of a device, which a container may open)
    chcon --reference=/dev/null "$WORKDIR/blk0600" 2> /dev/null || true
    cat > "$WORKDIR/dpod.json" <<JSON
{"metadata": {"name": "dev", "namespace": "default", "uid": "u-dev", "attempt": 0},
 "log_directory": "$WORKDIR/logs"}
JSON
    cc pull "$IMAGE" > /dev/null
    pod=$(cc runp "$WORKDIR/dpod.json")
    check "runp" 0 $?
    # devctr SECURITY_CONTEXT: a started container with the node at /dev/owned and /blk/out
    devctr () {
        local base="\"metadata\": {\"name\": \"dev\"}, \"image\": {\"image\": \"$IMAGE\"}, \"command\": [\"sleep\", \"300\"], \"annotations\": {\"empty\": \"\"}, \"devices\": [{\"container_path\": \"/dev/owned\", \"host_path\": \"$WORKDIR/blk0600\", \"permissions\": \"rw\"}, {\"container_path\": \"/blk/out\", \"host_path\": \"$WORKDIR/blk0600\", \"permissions\": \"rw\"}]"
        echo "{$base, \"linux\": {\"security_context\": {$1}}}" > "$WORKDIR/d1.json"
        ctr=$(cc create "$pod" "$WORKDIR/d1.json" "$WORKDIR/dpod.json") || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
        cc start "$ctr" > /dev/null || { cat "$WORKDIR/crictl.err" >&2; exit 1; }
    }
    owner () { cc exec -s "$ctr" stat -c %u:%g "$1"; }
    writes () { cc exec -s "$ctr" sh -c "echo x > $1" > /dev/null 2>&1; echo $?; }
    stopctr () { cc stop "$ctr" > /dev/null; cc rm "$ctr" > /dev/null; }

    devctr '"run_as_user": {"value": 1000}, "run_as_group": {"value": 2000}'
    for d in /dev/owned /blk/out; do
        check "$d is the user's and the group's of the security context" "1000:2000" "$(owner $d)"
        check "and the user writes it ($d)" 0 "$(writes $d)"
    done
    check "the node of the host is not changed" "4242:4343" "$(stat -c %u:%g "$WORKDIR/blk0600")"
    stopctr
    devctr '"run_as_user": {"value": 1000}'
    check "a group that is not set is the host node's" "1000:4343" "$(owner /dev/owned)"
    check "also outside /dev" "1000:4343" "$(owner /blk/out)"
    stopctr

    # the engine again, without the option
    local engine; engine=$(cat "$WORKDIR/daemon.pid")
    kill -INT "$engine"
    gone_with_frontend "$engine"
    sed -i '/^device_ownership_from_security_context/d' "$XDG_CONFIG_HOME/velarx/config.toml"
    # (an earlier test opened the directory for another user)
    chmod 700 "$WORKDIR"
    e2e_start_daemon
    "$BIN/velarx-cri" --config "$XDG_CONFIG_HOME/velarx/cri.toml" --socket "$CRISOCK" --engine-socket "$ESOCK" --pod-network= \
        >> "$WORKDIR/cri.log" 2>&1 3>&- &
    CRI_PID=$!
    echo "$CRI_PID" > "$WORKDIR/cri.pid"
    export CRI_PID
    e2e_wait_path_of "$CRISOCK" "$CRI_PID" 60
    # (a sandbox with no container and no infra container does not outlive its engine)
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    pod=$(cc runp "$WORKDIR/dpod.json")
    check "runp after the restart" 0 $?
    devctr '"run_as_user": {"value": 1000}, "run_as_group": {"value": 2000}'
    for d in /dev/owned /blk/out; do
        check "without the option $d keeps the host node's owner" "4242:4343" "$(owner $d)"
        check "and the user cannot write it ($d)" 1 "$(writes $d)"
    done
    stopctr
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
}

@test "the frontend ends when the engine is gone" {
    # it cannot start an engine again (it confined itself), so it ends and the
    # unit that runs it starts it again once the engine socket is back (a
    # frontend that stays answers Unavailable for ever)
    . "$E2E_DIR/cleanup.sh"
    local engine; engine=$(cat "$WORKDIR/daemon.pid")
    kill -INT "$engine" 2> /dev/null
    e2e_wait_exit "$engine"
    cc pods > /dev/null 2>&1
    check "the call fails" 1 $(( $? != 0 ? 1 : 0 ))
    e2e_wait_exit "$(cat "$WORKDIR/cri.pid")"
    check "the frontend ended" 0 $?
    check "it said why" yes "$(grep -q 'engine is gone\|can no longer be reached' "$WORKDIR/cri.log" && echo yes)"
}
