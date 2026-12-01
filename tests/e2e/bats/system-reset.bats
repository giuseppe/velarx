# SPDX-License-Identifier: Apache-2.0
# `system reset`: it asks for a confirmation (`--force` skips it, a command
# that is not on a terminal needs it), refuses while a container runs or
# another process uses the store, and removes the containers, pods,
# networks, volumes, images, secrets and artifacts, what the storage driver
# keeps and the engine's state of the store (the database, the shared
# checkpoints, the work of the builds), which the engine makes again.  The
# configuration is never touched.  A store whose directory is not the root
# is pulled to, collected, checked and reset with its files where they are.
# Rootless; the store is the file's own, under its work directory.
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/system-reset.bats
#   (IMAGE=... for another image than $E2E_REGISTRY/alpine:chunked)

load helpers

sh_ () { "$BIN/velarx" --socket "$ESOCK" "$@"; }
images () { sh_ image list --format '{{.Repository}}:{{.Tag}}' 2>&1; }
objects () { find "$WORKDIR/store/composefs" -type f | wc -l; }
# what the store holds, by name and type (the build directory of the
# engine is named by its pid)
tree () { find "${1:-$WORKDIR/store}" -printf '%P %y\n' | sed 's|^build/p[0-9]*|build/p|' | sort; }
store_id () { sed -n 's/^id = //p' "$WORKDIR/store/store.toml"; }

setup_file () {
    export IMAGE=${IMAGE:-${E2E_IMAGE:-$E2E_REGISTRY/alpine:chunked}}
    command -v curl > /dev/null || skip "no curl"
    curl -sf -m 5 "http://$E2E_REGISTRY/v2/" > /dev/null || skip "no registry at $E2E_REGISTRY"
    e2e_setup_file
    mkdir -p "$XDG_DATA_HOME"
    printf '[[registry]]\nlocation = "%s"\ninsecure = true\n' "$E2E_REGISTRY" > "$WORKDIR/registries.conf"
    export VELARX_REGISTRIES_CONF=$WORKDIR/registries.conf
    cat > "$XDG_CONFIG_HOME/velarx/config.toml" <<EOT
[engine]
socket = "$ESOCK"
[server]
socket = "$SOCK"
state_dir = "$WORKDIR/state"
root_dir = "$WORKDIR/root"
[storage]
root = "$WORKDIR/store"
[pull]
EOT
    e2e_start_daemon
    sh_ system df > /dev/null 2>&1
    tree > "$WORKDIR/new-store"
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    . "$E2E_DIR/cleanup.sh"
    e2e_remove_containers "$BIN/velarx" "$ESOCK"
    if test -z "${E2E_KEEP:-}"; then
        findmnt -rn -o TARGET | grep "^$WORKDIR/" | sort -r | while read -r m; do umount -l "$m"; done
    fi
    e2e_teardown_file
}

teardown () {
    sh_ container rm -f -t 0 running > /dev/null 2>&1
    return 0
}

@test "a reset that is not on a terminal needs --force" {
    sh_ image pull --tls-verify=false "$IMAGE" > /dev/null 2>&1
    out=$(sh_ system reset < /dev/null 2>&1)
    check_match "refused, with the way out" "use --force" "$out"
    check "the image is there" "$IMAGE" "$(images)"
}

@test "a reset is refused while a container runs, and removes nothing" {
    sh_ container run -d --name running --network none "$IMAGE" sleep 300 > /dev/null 2>&1
    sh_ container create --name stopped --network none "$IMAGE" true > /dev/null 2>&1
    out=$(sh_ system reset --force 2>&1)
    check_match "it says which container runs" "container [0-9a-f]+ is running: stop it before the reset" "$out"
    check "the container runs" "running" "$(sh_ container inspect --format '{{.State.Status}}' running 2>&1)"
    check "the stopped one is still there" "stopped" "$(sh_ container list -a --filter name=stopped --format '{{.Names}}' 2>&1)"
    check "the image is there" "$IMAGE" "$(images)"
    sh_ container rm -f -t 0 running stopped > /dev/null 2>&1
}

@test "a reset removes everything, keeps the configuration and a pull works after it" {
    sh_ image pull --tls-verify=false "$IMAGE" > /dev/null 2>&1
    sh_ pod create --name rp > /dev/null 2>&1
    sh_ container create --pod rp --name rc --network none "$IMAGE" true > /dev/null 2>&1
    sh_ container run --name done --network none "$IMAGE" true > /dev/null 2>&1
    sh_ volume create rv > /dev/null 2>&1
    sh_ network create rn > /dev/null 2>&1
    printf s3cr3t | sh_ secret create rs - > /dev/null 2>&1
    echo data > "$WORKDIR/artifact.txt"
    sh_ artifact add localhost/reset/a "$WORKDIR/artifact.txt" > /dev/null 2>&1
    [ "$(objects)" -gt 0 ]
    [ -n "$(ls "$WORKDIR/root/secrets")" ]
    id=$(store_id)
    config=$(cksum < "$XDG_CONFIG_HOME/velarx/config.toml")
    registries=$(cksum < "$WORKDIR/registries.conf")
    out=$(sh_ system reset --force 2>&1)
    check "the reset says nothing" "" "$out"
    check "no image" "" "$(images)"
    check "no container" "" "$(sh_ container list -a --format '{{.Names}}' 2>&1)"
    check "no pod" "" "$(sh_ pod list --format '{{.Name}}' 2>&1)"
    check "no volume" "" "$(sh_ volume list --format '{{.Name}}' 2>&1)"
    check "no network of its own" "0" "$(sh_ network list --format '{{.Name}}' 2>&1 | grep -c '^rn$')"
    check "no secret" "" "$(sh_ secret list --format '{{.Name}}' 2>&1)"
    check "nor its data" "" "$(ls -A "$WORKDIR/root/secrets" 2>&1)"
    check "no artifact" "" "$(sh_ artifact ls --noheading 2>&1)"
    check "the driver kept no file" "0" "$(objects)"
    check "the store is a new one" "" "$(tree | diff "$WORKDIR/new-store" - 2>&1)"
    check "the store has an id of its own" "1" "$([ -n "$(store_id)" ] && [ "$(store_id)" != "$id" ] && echo 1)"
    check "the configuration is as it was" "$config" "$(cksum < "$XDG_CONFIG_HOME/velarx/config.toml")"
    check "so are the registries" "$registries" "$(cksum < "$WORKDIR/registries.conf")"
    sh_ image pull --tls-verify=false "$IMAGE" > /dev/null 2>&1
    check "a pull works" "$IMAGE" "$(images)"
    check "a container runs on it" "ok" "$(sh_ container run --rm --network none "$IMAGE" echo ok 2>&1)"
}

@test "a reset that stopped after the driver's data is run again" {
    sh_ image pull --tls-verify=false "$IMAGE" > /dev/null 2>&1
    sh_ container create --name left --network none "$IMAGE" true > /dev/null 2>&1
    # (what a reset killed between the driver's data and the database
    # leaves: rows that name layers whose files are gone, and no marker)
    pid=$(cat "$WORKDIR/daemon.pid")
    kill -INT "$pid"
    e2e_wait_exit "$pid" 10 || exit 1
    rm -rf "$WORKDIR/store/composefs" "$WORKDIR/store/store.toml"
    e2e_start_daemon
    out=$(sh_ system reset --force 2>&1)
    check "the reset says nothing" "" "$out"
    check "no container" "" "$(sh_ container list -a --format '{{.Names}}' 2>&1)"
    check "the store is a new one" "" "$(tree | diff "$WORKDIR/new-store" - 2>&1)"
    sh_ image pull --tls-verify=false "$IMAGE" > /dev/null 2>&1
    check "a pull works" "$IMAGE" "$(images)"
}

@test "a reset is refused, before it removes anything, while another process uses the store" {
    sh_ image pull --tls-verify=false "$IMAGE" > /dev/null 2>&1
    # a store service of its own, as velarx-p2p starts one, on its own socket
    python3 -I -c 'import os, socket, sys
s = socket.socket(socket.AF_UNIX)
s.bind(sys.argv[1])
s.listen()
os.dup2(s.fileno(), 3)
os.execv(sys.argv[2], sys.argv[2:])' "$WORKDIR/other-store.sock" "$BIN/velarx" store-service \
        --config "$XDG_CONFIG_HOME/velarx/config.toml" --listen-fd 3 --idle-exit 0 \
        > "$WORKDIR/other-store.log" 2>&1 &
    pid=$!
    # (it uses the store once it holds the lock of its users)
    for _ in $(seq 100); do
        grep -q "POSIX *ADVISORY *READ *$pid " /proc/locks && break
        sleep 0.1
    done
    out=$(sh_ system reset --force 2>&1)
    check_match "it names the process" "process $pid uses the store: stop it before the reset" "$out"
    check "the image is there" "$IMAGE" "$(images)"
    kill "$pid"
    wait "$pid"
    out=$(sh_ system reset --force 2>&1)
    check "once it is gone, the reset works" "" "$out"
    check "no image" "" "$(images)"
}

@test "a store whose directory is not the root: pull, gc, check and reset find its files" {
    pid=$(cat "$WORKDIR/daemon.pid")
    kill -INT "$pid"
    e2e_wait_exit "$pid" 10 || exit 1
    # (a root of its own, which no earlier store used)
    sed -i "s|^root = .*|root = \"$WORKDIR/root2\"|" "$XDG_CONFIG_HOME/velarx/config.toml"
    printf '[[store]]\nname = "data"\nkind = "composefs"\npath = "%s"\n' "$WORKDIR/data" \
        >> "$XDG_CONFIG_HOME/velarx/config.toml"
    e2e_start_daemon
    sh_ system df > /dev/null 2>&1
    tree "$WORKDIR/data" > "$WORKDIR/new-data"
    sh_ image pull --tls-verify=false "$IMAGE" > /dev/null 2>&1
    check "the files of the layers are in the store directory" "1" \
        "$([ -n "$(ls "$WORKDIR/data/layers")" ] && echo 1)"
    check "the root has no file of the store" "" \
        "$(ls -d "$WORKDIR"/root2/{composefs,layers,staging,locks,store.toml} 2>&1 | grep -v 'No such file')"
    check "a container runs" "ok" "$(sh_ container run --rm --network none "$IMAGE" echo ok 2>&1)"
    sh_ system gc > /dev/null 2>&1
    check "gc" 0 $?
    out=$(sh_ system check 2>&1); rc=$?
    check "the store passes a check" "0 " "$rc $out"
    check "the image still runs" "ok" "$(sh_ container run --rm --network none "$IMAGE" echo ok 2>&1)"
    out=$(sh_ system reset --force 2>&1)
    check "the reset says nothing" "" "$out"
    # (once the engine that follows serves)
    sh_ system df > /dev/null 2>&1
    check "the store directory is a new one" "" "$(tree "$WORKDIR/data" | diff "$WORKDIR/new-data" - 2>&1)"
    check "no layer in the root either" "" "$(ls -d "$WORKDIR"/root2/layers 2>&1 | grep -v 'No such file')"
    sh_ image pull --tls-verify=false "$IMAGE" > /dev/null 2>&1
    check "a pull works" "$IMAGE" "$(images)"
}
