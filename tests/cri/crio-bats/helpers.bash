# SPDX-License-Identifier: Apache-2.0
# The runtime-neutral shim of the integration tests of CRI-O (test/*.bats of
# cri-o/cri-o, pinned in tests/cri/versions): tests/cri/e2e.sh copies their test
# directory, renames its helpers.bash to crio-helpers.bash and puts this file in
# its place.  Every helper of CRI-O stays as it is (crictl, the pod and network
# checks, the waits); only what starts, stops and configures `crio` is replaced:
# start_crio runs the engine of velarx (`velarx varlink`, a store of the test
# made from a template that holds $IMAGES) and velarx-cri on $CRIO_SOCKET, with
# the CNI configuration CRI-O's tests write.  No binary of CRI-O is used.
#
# A test of tests/cri/crio-bats/skip.txt is skipped with its reason (setup_test),
# a test that sets CRI-O's configuration through the environment or its files
# cannot mean anything to another runtime.
#
# The environment (set by tests/cri/e2e.sh): VELARX_BINDIR (velarx, velarx-cri,
# velarx-monitor), CRIO_TEMPLATE (the store with $IMAGES), CRIO_SKIP_LIST,
# CONTAINER_CNI_PLUGIN_DIR (the CNI plugins), VELARX_REGISTRIES_CONF.

# shellcheck disable=SC1091
. "$(dirname "${BASH_SOURCE[0]}")/crio-helpers.bash"
. "$VELARX_TOP/tests/e2e/bats/wait.bash"

# The images every test finds in its store (CRI-O's list without the
# WebAssembly one, which needs crun built with wasm: not in scope).
# shellcheck disable=SC2034
IMAGES=(
    registry.k8s.io/pause:3.10.2
    quay.io/crio/fedora-crio-ci:latest
)
CONTAINER_CGROUP_MANAGER=${CONTAINER_CGROUP_MANAGER:-systemd}

# (CRI-O's own, called by ours)
eval "crio_$(declare -f setup_test)"

# skip_listed: skip the test when the skip list names it (by file and name, or
# the whole file with `*`)
skip_listed () {
    local file reason
    file=$(basename "$BATS_TEST_FILENAME")
    reason=$(awk -F '\t' -v f="$file" -v t="$BATS_TEST_DESCRIPTION" \
        '$1 == f && ($2 == t || $2 == "*") { print $3; exit }' "$CRIO_SKIP_LIST")
    [ -z "$reason" ] || skip "$reason"
}

setup_test () {
    skip_listed
    if [ "$(basename "$BATS_TEST_FILENAME")" = nri.bats ] && [ ! -x "${NRITEST_BINARY:-}" ]; then
        skip "the NRI test of CRI-O is not built here (tests/cri/nri-test.sh)"
    fi
    crio_setup_test
}

# crio_conf_setting KEY: the value of KEY in [crio.runtime] of the files the test wrote to
# $CRIO_CONFIG_DIR (the later file wins), as JSON; nothing when no file sets it
crio_conf_setting () {
    python3 -I - "$CRIO_CONFIG_DIR" "$1" <<'PY'
import glob, json, sys, tomllib
value = None
for f in sorted(glob.glob(sys.argv[1] + "/*.conf")):
    with open(f, "rb") as fh:
        runtime = tomllib.load(fh).get("crio", {}).get("runtime", {})
    if sys.argv[2] in runtime:
        value = runtime[sys.argv[2]]
if value is not None:
    print(json.dumps(value))
PY
}

# The store of the test: a copy of the template (reflinks where the file system
# has them), as CRI-O copies its storage template, mounted where the template was
# made with its run root ($CRIO_STORE, $CRIO_STATE: the database names them).
setup_images () {
    # (a second start in a test keeps its store, as CRI-O's does)
    [ -d "$TESTDIR/data" ] && return 0
    release_store
    cp -a --reflink=auto "$CRIO_TEMPLATE" "$TESTDIR/data"
    mkdir -p "$TESTDIR/run"
    mount --bind "$TESTDIR/data" "$CRIO_STORE"
    mount --bind "$TESTDIR/run" "$CRIO_STATE"
}

# release_store: what is mounted at and below $CRIO_STORE and $CRIO_STATE
release_store () {
    local m
    # shellcheck disable=SC2013
    for m in $(awk '{ print $2 }' /proc/self/mounts | grep -E "^($CRIO_STORE|$CRIO_STATE)(/|$)" | sort -r); do
        umount -l "$m"
    done
}

setup_crio () {
    setup_images
    CNI_DEFAULT_NETWORK=${CNI_DEFAULT_NETWORK:-crio}
    CNI_TYPE=${CNI_TYPE:-bridge}
    mkdir -p "$TESTDIR/cni-cache" "$TESTDIR/checkpoints"
    cat > "$TESTDIR/velarx.toml" <<TOML
storage.root = "$CRIO_STORE"
[engine]
socket = "$TESTDIR/engine.sock"
[server]
state_dir = "$CRIO_STATE"
root_dir = "$CRIO_STORE"
shutdown_timeout_secs = 5
cgroup_manager = "$CONTAINER_CGROUP_MANAGER"
[containers]
infra_image = "registry.k8s.io/pause:3.10.2"
hooks_dir = ["$HOOKSDIR"]
$(cdi=$(crio_conf_setting cdi_spec_dirs); [ -z "$cdi" ] || printf 'cdi_spec_dirs = %s\n' "$cdi")
[network.cni]
conf_dir = "$CRIO_CNI_CONFIG"
bin_dirs = ["$CRIO_CNI_PLUGIN"]
cache_dir = "$TESTDIR/cni-cache"
TOML
    prepare_network_conf
}

start_crio_no_setup () {
    E2E_SPAWN_LOG=$CRIO_LOG e2e_spawn_ready ENGINE_PID \
        "$VELARX_BINDIR/velarx" --config "$TESTDIR/velarx.toml" varlink 9>&-
    "$VELARX_BINDIR/velarx-cri" --config "$TESTDIR/cri.toml" --socket "$CRIO_SOCKET" --engine-socket "$TESTDIR/engine.sock" \
        --pod-network "cni:$CNI_DEFAULT_NETWORK" --checkpoint-dir "$TESTDIR/checkpoints" \
        --nri --nri-socket "$NRI_SOCKET" \
        >> "$CRIO_LOG" 2>&1 3>&- 9>&- &
    CRIO_PID=$!
    e2e_wait_path_of "$CRIO_SOCKET" "$CRIO_PID" 60
    wait_until_reachable
}

start_crio () {
    setup_crio "$@"
    start_crio_no_setup
    check_images
}

# stop_crio_no_clean [SIGNAL]: the frontend, then the engine (which keeps the
# containers: a restart finds them)
stop_crio_no_clean () {
    local signal=${1:--TERM}
    if [ -n "${CRIO_PID:-}" ]; then
        kill "$signal" "$CRIO_PID" > /dev/null 2>&1 || true
        wait "$CRIO_PID" || true
        unset CRIO_PID
    fi
    if [ -n "${ENGINE_PID:-}" ]; then
        kill -TERM "$ENGINE_PID" > /dev/null 2>&1 || true
        wait "$ENGINE_PID" || true
        unset ENGINE_PID
    fi
}

restart_crio () {
    [ -n "${CRIO_PID:-}" ] || { echo "you must start crio first"; exit 1; }
    stop_crio_no_clean
    start_crio_no_setup
    check_images
}

# the binaries of CRI-O are not there: a test that runs them is CRI-O's own
crio () { skip "runs the crio binary"; }
reload_crio () { skip "reloads the configuration of crio (SIGHUP)"; }

cleanup_test () {
    [ -z "${TESTDIR:-}" ] && return
    if [ -f "$CRIO_LOG" ]; then
        echo "# --- engine and velarx-cri log ---"
        tail -n 200 "$CRIO_LOG"
        echo "# --- --- ---"
    fi
    # (the containers of the engine, the infra ones too: with the systemd
    # cgroup manager their monitors are units of their own, which outlive a
    # removal that failed)
    local ids="" id
    if [ -n "${ENGINE_PID:-}" ]; then
        ids=$("$VELARX_BINDIR/velarx" --config "$TESTDIR/velarx.toml" ps -aq --no-trunc 2> /dev/null)
    fi
    if [ -n "${CRIO_PID:-}" ]; then
        crictl rm -a -f > /dev/null 2>&1 || true
        crictl rmp -a -f > /dev/null 2>&1 || true
    fi
    stop_crio
    for id in $ids; do
        systemctl kill -s KILL "velarx-monitor-$id.scope" "velarx-$id.scope" > /dev/null 2>&1 || true
    done
    # the processes of the test that are left (monitors, containers)
    local p
    # shellcheck disable=SC2009
    for p in $(ps -eo pid,args | grep -E -e "$TESTDIR/|$CRIO_STORE|$CRIO_STATE" | grep -v grep | awk '{ print $1 }'); do
        kill -KILL "$p" 2> /dev/null || true
    done
    release_store
    cleanup_testdir
}
