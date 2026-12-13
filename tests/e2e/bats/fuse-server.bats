# SPDX-License-Identifier: Apache-2.0
# The FUSE file systems of the layers of a container's image, where the
# kernel does not mount their EROFS images: the engine makes the mount, the
# monitor of the container serves it.  As a user (rootless: the kernel never
# mounts the images) and as root (`composefs = "off"`: no kernel mount
# either).
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/fuse-server.bats
#   sudo VELARX_BINDIR=target/debug unshare -m --propagation private bats tests/e2e/bats/fuse-server.bats

load helpers

# the log of the monitor of the container `name`
monitor_log () {
    local id
    id=$(sc container inspect "$1" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["id"])')
    find "$WORKDIR" -path "*/${id:0:12}/*" -name monitor.log 2> /dev/null | head -1 | xargs -r cat
}
# how many of the mounts of the monitor log (stdin) the monitor serves
served () {
    grep -c 'FUSE file system of the .*: served by the monitor'
}
monitor_of () {
    sc container inspect --format '{{.State.ConmonPid}}' "$1" 2> /dev/null
}
# the threads of the process $1 that serve FUSE and are not confined
unconfined_fuse_threads () {
    local t bare=
    for t in /proc/"$1"/task/*; do
        case $(cat "$t/comm") in fuse*) ;; *) continue ;; esac
        grep -q '^Seccomp:[[:space:]]*2$' "$t/status" && grep -q '^NoNewPrivs:[[:space:]]*1$' "$t/status" ||
            bare="$bare $(cat "$t/comm")"
    done
    echo "$bare"
}
# the FUSE threads of the process $1
fuse_threads () {
    cat /proc/"$1"/task/*/comm | grep -c '^fuse'
}
# gone PID: ended, or never there
gone () { e2e_wait_exit "$1" 20; test "$(e2e_alive "$1")" = gone; }

setup_file () {
    command -v curl > /dev/null || skip "no curl"
    e2e_need_registry "$E2E_REGISTRY"
    e2e_setup_file
    export IMAGE=$E2E_REGISTRY/alpine:chunked
    cat > "$WORKDIR/registries.conf" <<EOT
[[registry]]
location = "$E2E_REGISTRY"
insecure = true
EOT
    export VELARX_REGISTRIES_CONF=$WORKDIR/registries.conf
    # no kernel mount as root either
    sed -i '1a storage.composefs = "off"' "$XDG_CONFIG_HOME/velarx/config.toml"
    # (a descriptor the caller of the engine left open: no monitor keeps it)
    e2e_start_daemon 8> "$WORKDIR/held-by-the-caller"
    sc image pull --tls-verify=false "$IMAGE" > /dev/null 2>&1 || { echo "pull failed" >&2; exit 1; }
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    set +e
    sc container rm -t 0 -f -a > /dev/null 2>&1
    e2e_teardown_file
}

@test "the layers are served by the monitor of the container, with no other process" {
    sc container run -d --name s1 --network none "$IMAGE" sleep 300 > /dev/null
    log=$(monitor_log s1)
    check_match "the monitor attaches the mount of the driver" "root file system: mount descriptor 0 of the storage driver" "$log"
    check "and serves it" 1 "$(printf '%s\n' "$log" | served)"
    mon=$(monitor_of s1)
    test -n "$mon" && [ "$mon" != 0 ] || e2e_die "no monitor"
    check_match "it has FUSE threads" "^[1-9]" "$(fuse_threads "$mon")"
    check "every thread that serves is confined" "" "$(unconfined_fuse_threads "$mon")"
    check "the container is its one child" "$(sc container inspect --format '{{.State.Pid}}' s1)" \
        "$(ps -o pid= --ppid "$mon" | tr -d ' ')"
    check_match "it kept nothing of the caller's" "^0$" "$(for f in /proc/"$mon"/fd/*; do readlink "$f"; done | grep -c held-by-the-caller)"
    check_match "the files are read" "^[0-9]+\.[0-9]+" "$(sc container exec s1 cat /etc/alpine-release 2>&1)"
    sc container exec s1 sh -c 'echo w > /etc/written && cat /etc/written' > "$WORKDIR/written" 2>&1
    check "the container writes in its upper layer" w "$(cat "$WORKDIR/written")"
    echo "$mon" > "$WORKDIR/server.pid"
}

@test "the monitor ends with the container: nothing serves after it" {
    mon=$(cat "$WORKDIR/server.pid")
    check "the monitor is there while the container is" alive "$(e2e_alive "$mon")"
    sc container rm -t 0 -f s1 > /dev/null
    gone "$mon" || e2e_die "the monitor of a removed container is still there"
}

@test "the container goes on when the engine is killed: its monitor serves" {
    sc container run -d --name s2 --network none "$IMAGE" sleep 300 > /dev/null
    mon=$(monitor_of s2)
    kill -KILL "$(cat "$WORKDIR/daemon.pid")"
    e2e_wait_exit "$(cat "$WORKDIR/daemon.pid")" 10
    check "the monitor is not the engine's" alive "$(e2e_alive "$mon")"
    e2e_start_daemon
    check_match "the container still reads its files" "^[0-9]+\.[0-9]+" "$(sc container exec s2 cat /etc/alpine-release 2>&1)"
    sc container rm -t 0 -f s2 > /dev/null
    gone "$mon" || e2e_die "the monitor of a removed container is still there"
}

@test "stop and start: each monitor serves, none left behind" {
    sc container run -d --name s3 --network none "$IMAGE" sleep 300 > /dev/null
    first=$(monitor_of s3)
    sc container stop -t 0 s3 > /dev/null
    gone "$first" || e2e_die "the monitor of a stopped container is still there"
    sc container start s3 > /dev/null
    second=$(monitor_of s3)
    check "a new monitor" 1 "$([ -n "$second" ] && [ "$second" != "$first" ] && echo 1)"
    check_match "the files are read" "^[0-9]+\.[0-9]+" "$(sc container exec s3 cat /etc/alpine-release 2>&1)"
    sc container rm -t 0 -f s3 > /dev/null
    gone "$second" || e2e_die "the monitor $second is still there"
}

@test "a file of the root held from outside: the container stops and starts, the old monitor ends with the file" {
    sc container run -d --name s6 --network none "$IMAGE" sleep 300 > /dev/null
    first=$(monitor_of s6)
    cpid=$(sc container inspect --format '{{.State.Pid}}' s6)
    exec 9< "/proc/$cpid/root/etc/alpine-release"
    sc container stop -t 0 s6 > /dev/null
    check "it stops" 0 $?
    check "the process still serves the file" alive "$(e2e_alive "$first")"
    check_match "and is no monitor any more" "^velarx-files: " "$(tr '\0' ' ' < /proc/"$first"/cmdline)"
    check_match "which is read" "^[0-9]+\.[0-9]+" "$(cat <&9 2>&1)"
    sc container start s6 > /dev/null
    check "it starts again" 0 $?
    check_match "with a monitor that serves it" "^[0-9]+\.[0-9]+" "$(sc container exec s6 cat /etc/alpine-release 2>&1)"
    exec 9<&-
    gone "$first" || e2e_die "the first monitor is still there"
    second=$(monitor_of s6)
    sc container rm -t 0 -f s6 > /dev/null
    gone "$second" || e2e_die "the monitor $second is still there"
}

@test "run --no-monitor returns at the end of its container, with a file of the root held" {
    # (a command of its own: an engine of the daemon's store, no socket)
    mkfifo "$WORKDIR/nm.in" "$WORKDIR/nm.out"
    # (the container ends when it reads its release)
    timeout 60 "$SH" container run -i --no-monitor --name s7 --network none "$IMAGE" \
        sh -c 'echo up; read -r release' < "$WORKDIR/nm.in" > "$WORKDIR/nm.out" 2> "$WORKDIR/nm.err" 3>&- &
    local run=$! cpid line=
    exec 7> "$WORKDIR/nm.in" 8< "$WORKDIR/nm.out"
    read -r -t 60 line <&8
    check "the container runs" up "$line"
    cpid=$(sc container inspect --format '{{.State.Pid}}' s7)
    exec 9< "/proc/$cpid/root/etc/alpine-release"
    echo release >&7
    wait "$run"
    check "the command returns with the status of the container" 0 "$?"
    check_match "the file is still served" "^[0-9]+\.[0-9]+" "$(cat <&9 2>&1)"
    exec 7>&- 8<&- 9<&-
    sc container rm -t 0 -f s7 > /dev/null
}

@test "a command's container with a scope starts again while a file of its root is held" {
    # (a command of its own, with no engine to hand it to, which asks the
    # user's systemd for a scope: the runtime directory of the user has it)
    [ -S "$REAL_RUNTIME_DIR/bus" ] || skip "no systemd of the user"
    in_scope () { env XDG_RUNTIME_DIR="$REAL_RUNTIME_DIR" "$SH" "$@"; }
    in_scope container run -d --name s8 --network none "$IMAGE" sleep 300 > /dev/null 2> "$WORKDIR/s8.err" ||
        e2e_die "no container: $(cat "$WORKDIR/s8.err")"
    cpid=$(sc container inspect --format '{{.State.Pid}}' s8)
    if ! grep -q 'velarx-[0-9a-f]*\.scope' "/proc/$cpid/cgroup"; then
        sc container rm -t 0 -f s8 > /dev/null
        skip "no systemd scope here"
    fi
    first=$(monitor_of s8)
    exec 9< "/proc/$cpid/root/etc/alpine-release"
    in_scope container stop -t 0 s8 > /dev/null
    in_scope container start s8 > /dev/null 2> "$WORKDIR/s8.err"
    check "it starts again" "0 " "$? $(cat "$WORKDIR/s8.err")"
    check "the files held are served on" alive "$(e2e_alive "$first")"
    exec 9<&-
    in_scope container rm -t 0 -f s8 > /dev/null
    gone "$first" || e2e_die "the process of the files $first is still there"
}

@test "the monitor of a container in a slice gets a scope while the files of its last run are held" {
    [ -S "$REAL_RUNTIME_DIR/bus" ] || skip "no systemd of the user"
    in_scope () { env XDG_RUNTIME_DIR="$REAL_RUNTIME_DIR" "$SH" "$@"; }
    in_scope container run -d --name s9 --network none --cgroup-parent velarxe2e.slice "$IMAGE" sleep 300 \
        > /dev/null 2> "$WORKDIR/s9.err" || skip "no container in a slice here: $(cat "$WORKDIR/s9.err")"
    first=$(monitor_of s9)
    if ! grep -q 'velarx-monitor-[0-9a-f]*\.scope' "/proc/$first/cgroup"; then
        sc container rm -t 0 -f s9 > /dev/null
        skip "no scope of the monitor here"
    fi
    cpid=$(sc container inspect --format '{{.State.Pid}}' s9)
    exec 9< "/proc/$cpid/root/etc/alpine-release"
    in_scope container stop -t 0 s9 > /dev/null
    in_scope container start s9 > /dev/null 2>&1
    check "it starts again" 0 $?
    check_match "with a monitor in a scope of its own" "velarx-monitor-[0-9a-f]*(-[0-9]+)?\.scope" \
        "$(cat "/proc/$(monitor_of s9)/cgroup")"
    exec 9<&-
    in_scope container rm -t 0 -f s9 > /dev/null
    gone "$first" || e2e_die "the process of the files $first is still there"
}

@test "image mounts and a user namespace" {
    sc container run -d --name s4 --userns auto --network none \
        --mount "type=image,source=$IMAGE,destination=/img" "$IMAGE" sleep 300 > /dev/null 2>&1
    check "a container with an image mount runs" 0 $?
    log=$(monitor_log s4)
    check "the monitor serves the root and the image mount" 2 "$(printf '%s\n' "$log" | served)"
    check "the image mount reads the image" "0 0" "$(sc container exec s4 stat -c '%u %g' /img/etc/alpine-release 2>&1)"
    sc container exec s4 sh -c 'echo x > /img/new' > /dev/null 2>&1
    check "an image mount is read-only" 1 "$([ $? != 0 ] && echo 1 || echo 0)"
    mon=$(monitor_of s4)
    sc container rm -t 0 -f s4 > /dev/null
    gone "$mon" || e2e_die "the monitor $mon is still there"
}

@test "owners outside the ids of a rootless engine: the create refuses, no user namespace of its own" {
    [ "$(id -u)" != 0 ] || skip "as root every id is the engine's"
    # (a file owned by an id the user namespace of the engine does not have)
    python3 -I - "$WORKDIR/owners.tar" <<'PY'
import io, sys, tarfile
out = tarfile.open(sys.argv[1], "w")
for name, uid in (("ok", 0), ("far", 4000000)):
    t = tarfile.TarInfo(name)
    t.size, t.uid, t.gid, t.mode = 1, uid, uid, 0o644
    out.addfile(t, io.BytesIO(b"x"))
out.close()
PY
    sc image import "$WORKDIR/owners.tar" e2e-far-owner > /dev/null 2>&1 || skip "no image with such an owner here"
    local out
    out=$(sc container create --name far --network none e2e-far-owner /ok 2>&1)
    check "no container is made" 0 "$(sc container ls -a --format '{{.Names}}' | grep -cx far)"
    check_match "the create says why" "image has files owned by (uid|gid) 4000000, which is not mapped in the user namespace" "$out"
    sc image rm e2e-far-owner > /dev/null 2>&1
}

@test "a monitor killed with its container: the next start serves again" {
    sc container run -d --name s5 --network none "$IMAGE" sleep 300 > /dev/null
    mon=$(monitor_of s5)
    cpid=$(sc container inspect --format '{{.State.Pid}}' s5)
    kill -KILL "$mon" "$cpid" 2> /dev/null
    e2e_wait_exit "$mon" 10
    sc container stop -t 0 s5 > /dev/null 2>&1
    sc container start s5 > /dev/null 2>&1
    check "it starts again" 0 $?
    check_match "and serves its files" "^[0-9]+\.[0-9]+" "$(sc container exec s5 cat /etc/alpine-release 2>&1)"
    sc container rm -t 0 -f s5 > /dev/null
}

# The lock of an image: whoever serves or mounts the EROFS image of a layer
# holds a shared flock of it (a server for as long as it runs; the
# collection asks for it exclusively and keeps what it cannot lock).  `flock
# -n -x` is that question.
layer_image () { ls "$XDG_DATA_HOME"/velarx/composefs/layer-*.erofs | head -1; }
layer_rows () {
    python3 -I -c 'import sqlite3, sys; print(sqlite3.connect(sys.argv[1], timeout=30).execute("SELECT COUNT(*) FROM layers").fetchone()[0])' "$XDG_DATA_HOME/velarx/db.sqlite"
}
image_unused () { flock -n -x "$1" true 2> /dev/null && echo unused || echo in-use; }

@test "an image is in use while a monitor serves it, and not after" {
    img=$(layer_image)
    test -n "$img" || e2e_die "no image of a layer in the store"
    check "no one uses it before" unused "$(image_unused "$img")"
    sc container run -d --name l1 --network none "$IMAGE" sleep 300 > /dev/null
    srv=$(monitor_of l1)
    test -n "$srv" || e2e_die "no monitor"
    check "the monitor holds it" in-use "$(image_unused "$img")"
    sc container rm -t 0 -f l1 > /dev/null
    gone "$srv" || e2e_die "the monitor of a removed container is still there"
    check "no one uses it after" unused "$(image_unused "$img")"
}

@test "kill -9 of the monitor releases the image" {
    img=$(layer_image)
    sc container run -d --name l2 --network none "$IMAGE" sleep 300 > /dev/null
    mon=$(monitor_of l2)
    test -n "$mon" || e2e_die "no monitor"
    check "in use" in-use "$(image_unused "$img")"
    kill -KILL "$mon" "$(sc container inspect --format '{{.State.Pid}}' l2)"
    gone "$mon" || e2e_die "the monitor is still there"
    check "the kernel closed its image" unused "$(image_unused "$img")"
    sc container rm -t 0 -f l2 > /dev/null
}

@test "a layer whose image a server holds is not collected, and is when it is not held" {
    img=$(layer_image)
    sc container run -d --name l3 --network none "$IMAGE" sleep 300 > /dev/null
    srv=$(monitor_of l3)
    test -n "$srv" || e2e_die "no monitor"
    # (what no row says any more: a crash that lost them, or a layer of an
    # image removed while another engine's server still serves it)
    python3 -I - "$XDG_DATA_HOME/velarx/db.sqlite" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=30)
c.execute("DELETE FROM container_layers")
c.execute("DELETE FROM image_layers")
c.commit()
PY
    sc system gc > /dev/null 2>&1
    check "the collection keeps the image" 1 "$(test -f "$img" && echo 1 || echo 0)"
    check "and its row" 1 "$(layer_rows)"
    check_match "the files are still read" "^[0-9]+\.[0-9]+" "$(sc container exec l3 cat /etc/alpine-release 2>&1)"
    sc container rm -t 0 -f l3 > /dev/null
    gone "$srv" || e2e_die "the monitor of a removed container is still there"
    # (the layer goes in the second step of a collection, its image in the
    # first of the next)
    sc system gc > /dev/null 2>&1
    sc system gc > /dev/null 2>&1
    check "once nothing holds it, the collection removes the image" 0 "$(test -f "$img" && echo 1 || echo 0)"
    check "and the row" 0 "$(layer_rows)"
}
