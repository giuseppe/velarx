#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The end to end tests CRI-O validates itself with, run against velarx-cri
# (make cri-e2e).  As root, as the CRI is tested.  The steps:
#
#   crio-bats  the integration tests of CRI-O (test/*.bats of cri-o/cri-o at the
#              pinned release) through a runtime-neutral shim
#              (tests/cri/crio-bats/helpers.bash): crictl scenarios against
#              velarx-cri and the engine, one engine and store per test, the
#              CNI bridge of CRI-O's tests.  No binary of CRI-O is used.  The
#              tests that configure CRI-O itself, or need what is listed with a
#              reason, are skipped: tests/cri/crio-bats/skip.txt
#   node-e2e   the node conformance suite of Kubernetes (e2e_node.test of the
#              release of the kubelet, as the CRI-O job ci-node-crio-conformance
#              runs it: focus [NodeConformance], skip [Flaky]|[Slow]|[Serial]) on a
#              kubelet that drives velarx-cri (the kubelet's feature gate
#              PodAndContainerStatsFromCRI: cAdvisor knows the containers of
#              containerd and CRI-O only); the API server and etcd are the suite's
#              own.  The specs that cannot pass on this host, and why:
#              tests/cri/node-e2e-skip.txt
#   node-e2e-features  the same on the same kubelet, with the focus of the kubelet
#              paths a runtime is asked for outside conformance, as CRI-O's job
#              ci-node-crio-features runs them (in-place pod resize, image
#              volumes, env files, supplemental groups, proc mount, runtime
#              handlers, ...): tests/cri/node-e2e-features-skip.txt
#   node-e2e-serial  the serial specs of the OOM scores and the swap specs of
#              NodeConformance (NoSwap, the node's own).  The specs that restart the
#              kubelet (pod conditions, huge pages, LimitedSwap) are skipped:
#              tests/cri/node-e2e-serial-skip.txt
#   node-e2e-alpha  the specs of the feature gates that are off by default (CRI-O's job
#              ci-node-crio-alpha-features): the kubelet is started with the gates of the
#              focus (ContainerStopSignals, the pod level resources and their resize,
#              the volume modes of memory backed volumes, KubeletPSI, CRIListStreaming,
#              ...): tests/cri/node-e2e-alpha-skip.txt
#   node-e2e-userns  the user namespace specs of the suite (CRI-O's job
#              ci-node-crio-userns-serial), the kubelet with a subuid range of its
#              own: tests/cri/node-e2e-userns-skip.txt
#
#   tests/cri/e2e.sh [--only STEP] [--bats "FILE..."] [--focus REGEXP] [--bindir DIR]
#
#   --only STEP     run one step (crio-bats, node-e2e, node-e2e-features, ...)
#   --bats FILES    crio-bats: only these files of CRI-O's test directory ("pod ctr")
#   --focus REGEXP  crio-bats: the tests whose name matches (bats --filter);
#                   node-e2e: replaces the focus (a ginkgo regexp)
#   --bindir DIR    velarx, velarx-cri, velarx-monitor, velarx-registry (default $VELARX_BINDIR,
#                   else the debug target directory)
#
# What is downloaded is pinned in tests/cri/versions, its sha256 verified, and kept in
# the cache ($VELARX_TEST_CACHE, default ~/.cache/velarx-tests): the test tree of
# CRI-O, the CNI plugins, the kubelet and the test binaries of Kubernetes.  The
# images of the tests are pulled from their registries (registry.k8s.io, quay.io):
# the host needs the network.  Each step runs in a private mount namespace under a
# scratch directory that is removed at the end, and stops what it started.  The
# results are in $CRI_E2E_LOGS (default $VELARX_TEST_CACHE/cri-e2e-logs):
# results.tsv (suite, test, status, reason) and the TAP, junit and log files.  The
# exit status is not 0 when a test that is not skipped failed.  Running it again
# downloads nothing and gives the same results.
# (the steps are called by name, step_STEP)
# shellcheck disable=SC2329
set -u
set -o pipefail

TOP=$(cd "$(dirname "$0")/../.." && pwd)
CACHE=${VELARX_TEST_CACHE:-${XDG_CACHE_HOME:-${HOME:?}/.cache}/velarx-tests}
LOGDIR=${CRI_E2E_LOGS:-$CACHE/cri-e2e-logs}
BINDIR=${VELARX_BINDIR:-${CARGO_TARGET_DIR:-$TOP/target}/debug}
STEPS="crio-bats node-e2e node-e2e-features node-e2e-serial node-e2e-alpha node-e2e-userns"

pin () { sed -n "s/^$1=//p" "$TOP/tests/cri/versions"; }
die () { echo "e2e.sh: $*" >&2; exit 2; }
sha256_of () { sha256sum "$1" | cut -d' ' -f1; }

# pinned URL SHA256: the path of the file of URL in the cache, by its hash; downloaded
# once (to a temporary name, then renamed)
pinned () {
    local url=$1 sum=$2 f=$CACHE/pinned/$2
    if [ -f "$f" ] && [ "$(sha256_of "$f")" = "$sum" ]; then echo "$f"; return 0; fi
    curl -fsSL --proto =https --proto-redir =https -m 900 -o "$f.tmp" "$url" || { rm -f "$f.tmp"; echo "cannot download $url" >&2; return 1; }
    [ "$(sha256_of "$f.tmp")" = "$sum" ] || { echo "the sha256 of $url is $(sha256_of "$f.tmp"), not the pinned $sum" >&2; rm -f "$f.tmp"; return 1; }
    mv -f "$f.tmp" "$f"
    echo "downloaded $url (sha256 verified)" >&2
    echo "$f"
}

# own_binaries: the binaries the step runs, copied into the scratch directory (a build
# meanwhile does not change them) and, with SELinux, labelled as podman's and conmon's
# are (tests/cri/critest.sh says why: a container opens the pipes of its output again)
own_binaries () {
    local b
    mkdir -p "$RUN/bin"
    for b in velarx velarx-cri velarx-monitor velarx-registry velarx-dir; do
        [ -x "$BINDIR/$b" ] && { cp "$BINDIR/$b" "$RUN/bin/" || return 1; }
    done
    BINDIR=$RUN/bin
    if command -v selinuxenabled > /dev/null && selinuxenabled; then
        chcon -t container_runtime_exec_t "$BINDIR/velarx" "$BINDIR/velarx-cri" &&
            chcon -t conmon_exec_t "$BINDIR/velarx-monitor" &&
            chcon -t bin_t "$BINDIR/velarx-registry" || return 1
        [ ! -e "$BINDIR/velarx-dir" ] || chcon -t bin_t "$BINDIR/velarx-dir"
    fi
}

# ---- crio-bats

# the test tree of CRI-O with the shim in place of its helpers.bash
crio_tree () {
    local v t
    v=$(pin CRIO_VERSION)
    t=$(pinned "https://github.com/cri-o/cri-o/archive/refs/tags/v$v.tar.gz" "$(pin CRIO_SHA256)") || return 1
    mkdir -p "$RUN/crio"
    tar -xzf "$t" -C "$RUN/crio" --strip-components=1 "cri-o-$v/test" "cri-o-$v/go.mod" "cri-o-$v/go.sum" || return 1
    mv "$RUN/crio/test/helpers.bash" "$RUN/crio/test/crio-helpers.bash"
    cp "$TOP/tests/cri/crio-bats/helpers.bash" "$RUN/crio/test/helpers.bash"
}

cni_plugins () {
    local t
    t=$(pinned "https://github.com/containernetworking/plugins/releases/download/v$(pin CNI_PLUGINS_VERSION)/cni-plugins-linux-amd64-v$(pin CNI_PLUGINS_VERSION).tgz" "$(pin CNI_PLUGINS_SHA256)") || return 1
    mkdir -p "$RUN/cni"
    tar -xzf "$t" -C "$RUN/cni"
}

# the store every test copies: the images of CRI-O's tests, pulled once a run.  The
# database of a store names its root and run root: every test has its copy at these
# same paths (bind mounts, the tests run one after the other)
crio_template () {
    local img
    mkdir -p "$RUN/store" "$RUN/state"
    cat > "$RUN/template.toml" <<TOML
storage.root = "$RUN/store"
[engine]
socket = "$RUN/template-engine.sock"
[server]
state_dir = "$RUN/state"
root_dir = "$RUN/store"
TOML
    for img in registry.k8s.io/pause:3.10.2 quay.io/crio/fedora-crio-ci:latest; do
        "$BINDIR/velarx" --config "$RUN/template.toml" pull -q "$img" > /dev/null || { echo "cannot pull $img" >&2; return 1; }
    done
    mv "$RUN/store" "$RUN/template" && mkdir "$RUN/store" && rm -rf "$RUN/state" && mkdir "$RUN/state"
}

# the test binary of nri.bats, compiled from the tree.  A test that needs it is skipped when it cannot
# be built here (no podman, no network), unless CRI_E2E_STRICT=1; a test that does not build is an error
nri_test () {
    "$TOP/tests/cri/nri-test.sh" "$CACHE" "$RUN/crio" "$CACHE/crio-nri-test"
    case $? in
    0) NRITEST_BINARY=$CACHE/crio-nri-test/nri.test ;;
    2) [ "${CRI_E2E_STRICT:-}" != 1 ] || { echo "CRI_E2E_STRICT=1: the NRI test of CRI-O cannot be built" >&2; return 1; } ;;
    *) return 1 ;;
    esac
}

step_crio_bats () {
    own_binaries && crio_tree && cni_plugins && crio_template || return 1
    NRITEST_BINARY=
    case " $BATS_FILES " in
    *" nri "* | *" nri.bats "* | "  ") nri_test || return 1 ;;
    esac
    local files=() f all=() reason skips=$TOP/tests/cri/crio-bats/skip.txt
    if [ -n "$BATS_FILES" ]; then
        for f in $BATS_FILES; do all+=("$RUN/crio/test/${f%.bats}.bats"); done
    else
        all=("$RUN/crio/test"/*.bats)
    fi
    # (a file skipped as a whole is not run: not all of them call setup_test)
    for f in "${all[@]}"; do
        reason=$(awk -F '\t' -v f="${f##*/}" '$1 == f && $2 == "*" { print $3; exit }' "$skips")
        if [ -n "$reason" ]; then
            printf 'crio-bats\t%s\t*\tskip\t%s\n' "${f##*/}" "$reason" >> "$LOGDIR/results.tsv"
        else
            files+=("$f")
        fi
    done
    mkdir -p "$RUN/tmp" "$LOGDIR/crio-bats"
    # (from the test directory, as CRI-O runs them: its helpers load common.sh from there)
    cd "$RUN/crio/test" || return 1
    # the bridge of CRI-O's tests, cni0, is made by the plugin and removed here
    TMPDIR=$RUN/tmp VELARX_TOP=$TOP VELARX_BINDIR=$BINDIR CRIO_TEMPLATE=$RUN/template CRIO_STORE=$RUN/store CRIO_STATE=$RUN/state \
        CRIO_SKIP_LIST=$skips CONTAINER_CNI_PLUGIN_DIR=$RUN/cni \
        CONTAINER_DEFAULT_RUNTIME=crun NRITEST_BINARY=$NRITEST_BINARY \
        bats --tap ${FOCUS:+--filter "$FOCUS"} --report-formatter junit --output "$LOGDIR/crio-bats" \
        "${files[@]}" > "$LOGDIR/crio-bats.tap" 2>&1
    local rc=$?
    ip link show cni0 > /dev/null 2>&1 && ip link del cni0
    # results: suite, file, test, status, reason
    python3 -I - "$LOGDIR/crio-bats/report.xml" >> "$LOGDIR/results.tsv" <<'PY'
import sys, xml.etree.ElementTree as ET
for tc in ET.parse(sys.argv[1]).getroot().iter('testcase'):
    name, file = tc.get('name'), tc.get('classname')
    sk, fl = tc.find('skipped'), tc.find('failure')
    if sk is not None:
        status, reason = 'skip', (sk.get('message') or sk.text or '').strip()
    elif fl is not None:
        status, reason = 'FAIL', ''
    else:
        status, reason = 'pass', ''
    print(f"crio-bats\t{file}\t{name}\t{status}\t{reason}")
PY
    return "$rc"
}

# ---- node-e2e

# The kubelet and e2e_node.test of the release (the suite runs the kubelet found next
# to it), as ci-node-crio-conformance runs them (cgroup root /: the specs look for the
# cgroups of the pods there), with the cgroupfs driver, a bridge of the test and
# velarx-cri.  The cgroup `kubepods` of the host is the test's: none may be there.
NODE_BRIDGE=vxnode0
NODE_CGROUP=kubepods
NODE_SUBNET=10.100.0

node_binaries () {
    local v t k
    v=$(pin KUBELET_VERSION)
    t=$(pinned "https://dl.k8s.io/v$v/kubernetes-test-linux-amd64.tar.gz" "$(pin KUBE_TEST_SHA256)") || return 1
    k=$(pinned "https://dl.k8s.io/release/v$v/bin/linux/amd64/kubelet" "$(pin KUBELET_SHA256)") || return 1
    mkdir -p "$RUN/k8s"
    tar -xzf "$t" -C "$RUN/k8s" --strip-components=3 kubernetes/test/bin/e2e_node.test kubernetes/test/bin/ginkgo || return 1
    install -m 0755 "$k" "$RUN/k8s/kubelet"
}

# node_skip: the --skip regexp of the tags the group leaves out and of its skip file
node_skip () {
    { echo "$NODE_SKIP_TAGS"; grep -v -e '^#' -e '^[[:space:]]*$' "$TOP/tests/cri/$NODE_STEP-skip.txt" | cut -f 1; } | paste -sd '|'
}

node_cleanup () {
    local p
    # (an interrupt does not cut the cleanup short)
    trap '' INT TERM
    # the suite stops its services on an interrupt: a minute for it
    if [ -n "${NODE_E2E_PID:-}" ]; then
        kill -INT "$NODE_E2E_PID" 2> /dev/null
        e2e_wait_exit "$NODE_E2E_PID" 60 2> /dev/null || kill -KILL "$NODE_E2E_PID" 2> /dev/null
        wait "$NODE_E2E_PID" 2> /dev/null
    fi
    # (what the units of the shim printed: the kubelet's log)
    cp "$RUN"/shim/units/*.log "$NODE_LOGS/" 2> /dev/null
    # (the kubelet the suite started, if it is left)
    for p in $(pgrep -f "^$RUN/k8s/kubelet "); do kill -TERM "$p"; done
    if [ -n "${CRI_PID:-}" ] && [ -S "$RUN/cri.sock" ]; then
        crictl -t 60s -r "unix://$RUN/cri.sock" rmp -fa > /dev/null 2>&1
    fi
    # (the scope the engine made for itself, which keeps the monitors of
    # the containers a removal did not end)
    local scope=
    [ -z "${ENGINE_PID:-}" ] || scope=$(sed -n 's|^0::\(/.*/velarx-[0-9]*\.scope\)/engine$|\1|p' "/proc/$ENGINE_PID/cgroup" 2> /dev/null)
    for p in "${CRI_PID:-}" "${ENGINE_PID:-}"; do
        [ -n "$p" ] || continue
        kill -INT "$p" 2> /dev/null
        e2e_wait_exit "$p" 30 2> /dev/null || kill -KILL "$p" 2> /dev/null
        wait "$p" 2> /dev/null
    done
    # shellcheck disable=SC2009
    for p in $(ps -eo pid,args | grep -F "$RUN/" | grep -v grep | awk '{ print $1 }'); do kill -KILL "$p" 2> /dev/null; done
    [ -z "$scope" ] || [ ! -d "/sys/fs/cgroup$scope" ] || echo 1 > "/sys/fs/cgroup$scope/cgroup.kill"
    if [ -d "/sys/fs/cgroup/$NODE_CGROUP" ]; then
        echo 1 > "/sys/fs/cgroup/$NODE_CGROUP/cgroup.kill"
        sleep 1
        find "/sys/fs/cgroup/$NODE_CGROUP" -depth -type d -exec rmdir {} + 2> /dev/null
    fi
    ip link show "$NODE_BRIDGE" > /dev/null 2>&1 && ip link del "$NODE_BRIDGE"
    [ -f "$RUN/sysctls" ] && while IFS= read -r p; do sysctl -q -w "$p"; done < "$RUN/sysctls"
    awk -v r="$RUN" 'index($2, r) == 1 { print $2 }' /proc/self/mounts | sort -r | xargs -r umount -l
    for p in /var/lib/kubelet /var/log/pods /var/log/containers; do mountpoint -q "$p" && umount -l "$p"; done
    for p in ${NODE_MADE:-}; do rmdir "$p"; done
}

node_run () {
    # (the bridge, the cgroup and the subnet of the node steps are the host's: one at a time,
    # whatever the cache of the run)
    # (fd 8 and the lock of the cache, 9, are closed in what the step starts: a process left
    # behind does not keep them)
    exec 8> /run/velarx-cri-e2e-node.lock
    if ! flock -n 8; then echo "another node-e2e step runs on this host" >&2; return 1; fi
    own_binaries && node_binaries && cni_plugins || return 1
    # (a row of a skip file that matches no spec is a row that rotted)
    "$TOP/tests/cri/check-skip-rows.sh" "$RUN/k8s/e2e_node.test" || return 1
    # shellcheck disable=SC1091
    . "$TOP/tests/e2e/bats/wait.bash"
    # (checked before the cleanup is armed: it removes that cgroup)
    [ ! -e "/sys/fs/cgroup/$NODE_CGROUP" ] || { echo "/sys/fs/cgroup/$NODE_CGROUP is there: another kubelet runs" >&2; return 1; }
    NODE_LOGS=$LOGDIR/$NODE_STEP
    trap node_cleanup EXIT
    local t
    for t in vm.overcommit_memory vm.panic_on_oom kernel.panic kernel.panic_on_oops kernel.keys.root_maxkeys kernel.keys.root_maxbytes; do
        echo "$t=$(sysctl -n "$t")"
    done > "$RUN/sysctls"
    # the kubelet's fixed paths are the test's (this mount namespace)
    for t in /var/lib/kubelet /var/log/pods /var/log/containers; do
        [ -d "$t" ] || { mkdir "$t" && NODE_MADE="${NODE_MADE:-} $t"; } || return 1
        mkdir -p "$RUN/fixed$t" && mount --bind "$RUN/fixed$t" "$t" || return 1
    done
    if command -v selinuxenabled > /dev/null && selinuxenabled; then
        # (the labels the policy gives them: a pod reads the logs as container_logreader_t)
        chcon -t container_var_lib_t "$RUN/fixed/var/lib/kubelet" &&
            chcon -t container_log_t "$RUN/fixed/var/log/pods" "$RUN/fixed/var/log/containers" || return 1
    fi
    # the suite starts the kubelet as a systemd unit and restarts it with systemctl (the
    # specs that change its configuration): there is no systemd in this namespace, the
    # shim keeps the units (tests/cri/systemd-shim); the kubelet's own mounts are not
    # made with it (systemd-run --version fails)
    mkdir -p "$RUN/shim/bin" "$RUN/shim/units" || return 1
    for t in systemd-run systemctl journalctl sudo; do ln -s "$TOP/tests/cri/systemd-shim" "$RUN/shim/bin/$t" || return 1; done
    mkdir -p "$RUN/run" "$RUN/data" "$RUN/cni/net.d" "$RUN/cni-cache" "$RUN/work" "$LOGDIR/$NODE_STEP"
    cat > "$RUN/cni/net.d/10-node.conflist" <<JSON
{"cniVersion": "1.0.0", "name": "velarx-node", "plugins": [
  {"type": "bridge", "bridge": "$NODE_BRIDGE", "isGateway": true, "ipMasq": true, "hairpinMode": true,
   "ipam": {"type": "host-local", "dataDir": "$RUN/cni/ipam", "ranges": [[{"subnet": "$NODE_SUBNET.0/24"}]],
            "routes": [{"dst": "0.0.0.0/0"}]}},
  {"type": "portmap", "capabilities": {"portMappings": true}}
]}
JSON
    cat > "$RUN/velarx.toml" <<TOML
storage.root = "$RUN/data"
[engine]
socket = "$RUN/engine.sock"
[server]
state_dir = "$RUN/run"
root_dir = "$RUN/data"
shutdown_timeout_secs = 5
cgroup_manager = "cgroupfs"
[network.cni]
conf_dir = "$RUN/cni/net.d"
bin_dirs = ["$RUN/cni"]
cache_dir = "$RUN/cni-cache"
# (the handler of the RuntimeClass of the specs, as CRI-O's job adds it)
[runtimes]
test-handler = "$(command -v crun)"
TOML
    E2E_SPAWN_LOG=$LOGDIR/$NODE_STEP/engine.log e2e_spawn_ready ENGINE_PID \
        setsid "$BINDIR/velarx" --config "$RUN/velarx.toml" varlink 8>&- 9>&- || { echo "the engine did not start" >&2; return 1; }
    # (what the unit of the engine does, OOMScoreAdjust=-999: a spec checks it)
    echo -999 > "/proc/$ENGINE_PID/oom_score_adj" || return 1
    setsid "$BINDIR/velarx-cri" --config "$RUN/cri.toml" --socket "$RUN/cri.sock" --engine-socket "$RUN/engine.sock" \
        --pod-network cni:velarx-node --sandbox-image registry.k8s.io/pause:3.10.2 \
        --checkpoint-dir /var/lib/kubelet/checkpoints > "$LOGDIR/$NODE_STEP/cri.log" 2>&1 8>&- 9>&- &
    CRI_PID=$!
    e2e_wait_path_of "$RUN/cri.sock" "$CRI_PID" 60 || { echo "velarx-cri did not start" >&2; return 1; }
    cat > "$RUN/work/kubeletconfig.yaml" <<YAML
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
cgroupDriver: cgroupfs
cgroupRoot: /
podCIDR: "$NODE_SUBNET.0/24"
volumeStatsAggPeriod: 10s
fileCheckFrequency: 10s
evictionPressureTransitionPeriod: 30s
evictionHard: {memory.available: 250Mi, nodefs.available: 10%, nodefs.inodesFree: 5%}
evictionMinimumReclaim: {nodefs.available: 5%, nodefs.inodesFree: 5%}
serializeImagePulls: false
failSwapOn: false
YAML
    if [ -n "${NODE_SUBID:-}" ]; then
        # (the kubelet gives the pods ranges of the ids of its user, kubelet, found in
        # the passwd file, and of /etc/subuid and /etc/subgid: a multiple of 65536)
        local f
        # (copies of the files of the host, in this namespace: the entries of a kubelet user the
        # host has are replaced, and the range is above the ones of the users of the host)
        for f in passwd group subuid subgid; do grep -v '^kubelet:' "/etc/$f" > "$RUN/work/$f"; done
        echo "kubelet:x:9999:9999::/:/sbin/nologin" >> "$RUN/work/passwd"
        echo "kubelet:x:9999:" >> "$RUN/work/group"
        for f in subuid subgid; do echo "kubelet:1073741824:7208960" >> "$RUN/work/$f"; done
        for f in passwd group subuid subgid; do mount --bind "$RUN/work/$f" "/etc/$f" || return 1; done
        ! command -v getsubids > /dev/null || getsubids kubelet > "$LOGDIR/$NODE_STEP/getsubids.txt" 2>&1
    fi
    local focus=${FOCUS:-$NODE_FOCUS}
    # (in the background: an interrupt reaches node_cleanup, which stops it)
    cd "$RUN/work" || return 1
    SHIM_DIR=$RUN/shim/units PATH="$RUN/shim/bin:$PATH" "$RUN/k8s/ginkgo" --procs="${NODE_E2E_PROCS:-8}" --timeout=4h --focus="$focus" --skip="$(node_skip)" \
        --junit-report="$LOGDIR/$NODE_STEP/junit.xml" --no-color "$RUN/k8s/e2e_node.test" -- \
        --container-runtime-endpoint="unix://$RUN/cri.sock" --container-runtime-process-name="$BINDIR/velarx" \
        --container-runtime-pid-file= --node-name="$(hostname)" --report-dir="$LOGDIR/$NODE_STEP" \
        --feature-gates=PodAndContainerStatsFromCRI=true${NODE_GATES:+,$NODE_GATES} \
        ${NODE_GATES:+--service-feature-gates=$NODE_GATES} ${NODE_ARGS:-} \
        --kubelet-config-file="$RUN/work/kubeletconfig.yaml" \
        --kubelet-flags="--runtime-cgroups= --kubelet-cgroups= --system-cgroups=" \
        > "$LOGDIR/$NODE_STEP/ginkgo.log" 2>&1 8>&- 9>&- &
    NODE_E2E_PID=$!
    wait "$NODE_E2E_PID"
    local rc=$?
    NODE_E2E_PID=
    python3 -I - "$LOGDIR/$NODE_STEP/junit.xml" "$TOP/tests/cri/$NODE_STEP-skip.txt" "$focus" "$NODE_SKIP_TAGS" "$NODE_STEP" >> "$LOGDIR/results.tsv" <<'PY'
import re, sys, xml.etree.ElementTree as ET
skips = [l.rstrip('\n').split('\t') for l in open(sys.argv[2]) if l.strip() and not l.startswith('#')]
for tc in ET.parse(sys.argv[1]).getroot().iter('testcase'):
    name = tc.get('name')
    if name.startswith('[SynchronizedBeforeSuite]') or name.startswith('[SynchronizedAfterSuite]') or name.startswith('[ReportAfterSuite]'):
        if tc.find('failure') is None and tc.find('error') is None:
            continue
    sk = tc.find('skipped')
    if sk is not None:
        if not re.search(sys.argv[3], name) or re.search(sys.argv[4], name):
            continue
        reason = next((r for p, r in skips if re.search(p, name)), (sk.get('message') or '').strip())
        status = 'skip'
    elif tc.find('failure') is not None or tc.find('error') is not None:
        status, reason = 'FAIL', ''
    else:
        status, reason = 'pass', ''
    print(f"{sys.argv[5]}\te2e_node\t{name}\t{status}\t{reason}")
PY
    return "$rc"
}

# The groups: the focus, the tags left out (not listed in the results), and the
# skip file of the group, tests/cri/STEP-skip.txt (a regexp and the reason of each
# spec of the focus that is not run).
step_node_e2e () {
    NODE_STEP=node-e2e NODE_FOCUS='\[NodeConformance\]' NODE_SKIP_TAGS='\[Flaky\]|\[Slow\]|\[Serial\]' node_run
}

# The features of the kubelet that are not conformance and that a runtime serves
# (not the managers of the CPU, memory and topology, nor the device plugins and the
# eviction of the node, which the runtime does not take part in).
step_node_e2e_features () {
    NODE_STEP=node-e2e-features NODE_SKIP_TAGS='\[Flaky\]|\[Serial\]|\[Disruptive\]' \
        NODE_FOCUS='Pod InPlace Resize|\[Feature:(InPlacePodVerticalScaling|ImageVolume|SupplementalGroupsPolicy|ProcMountType|RuntimeHandler|EnvFiles|CheckpointContainer|HostAccess|ImageID|ResourceMetrics|SCTPConnectivity)\]' node_run
}

# The serial specs of the features that need the kubelet as the group above has it.
step_node_e2e_serial () {
    NODE_STEP=node-e2e-serial NODE_SKIP_TAGS='\[Flaky\]|\[Disruptive\]' \
        NODE_FOCUS='\[Feature:(OOMScoreAdj|PodReadyToStartContainersCondition|HugePages|NodeSwap)\]' node_run
}

# The gates a spec names (FeatureGate:NAME) that are off by default and that the runtime
# takes part in: the specs run with them on, in the kubelet and in the suite's API server
# (--service-feature-gates: without it the API server drops the fields of the gates).  The managers of the CPU, memory and topology,
# and DRA are the kubelet's own; the suite's CRI proxy (failure injection in front of the runtime) is on.
step_node_e2e_alpha () {
    local gates=EmptyDirVolumeMode,InPlacePodVerticalScalingMemoryBackedVolumes,InPlacePodLevelResourcesVerticalScaling,PodLevelResources,PodLevelResourcesFixDefaulting,InPlacePodVerticalScalingInitContainers,ContainerStopSignals,CRIListStreaming,KubeletPSI,ImageVolumeWithDigest
    local on
    # shellcheck disable=SC2086
    on=$(printf '%s=true,' ${gates//,/ })
    NODE_STEP=node-e2e-alpha NODE_GATES=${on%,} NODE_ARGS=--cri-proxy-enabled \
        NODE_SKIP_TAGS='\[Flaky\]|\[Disruptive\]|\[Feature:(CPUManager|MemoryManager|PodLevelResourceManagers|DynamicResourceAllocation|PodResourcesAPI)\]' \
        NODE_FOCUS="FeatureGate:(${gates//,/|})\\]|\\[Feature:CriProxy\\]" node_run
}

step_node_e2e_userns () {
    NODE_STEP=node-e2e-userns NODE_SKIP_TAGS='\[Flaky\]' NODE_FOCUS='\[Feature:UserNamespacesSupport\]' NODE_SUBID=1 node_run
}

# ---- main

if [ "${1:-}" = in-namespace ]; then
    shift
    RUN=$1 STEP=$2 BINDIR=$3 BATS_FILES=$4 FOCUS=$5
    # (an interrupt ends the step through its EXIT trap, which stops what it started)
    trap 'exit 130' INT TERM
    "step_${STEP//-/_}"
    exit $?
fi

SELECTED=" $STEPS "
BATS_FILES=
FOCUS=
while [ $# -gt 0 ]; do
    case $1 in
    -h | --help) sed -n '2,/^set -u/p' "$0" | sed 's/^# \{0,1\}//; /^set -u/d'; exit 0 ;;
    --only) [ $# -ge 2 ] || die "--only needs a step"; SELECTED=" ${2//,/ } "; shift ;;
    --bats) [ $# -ge 2 ] || die "--bats needs files"; BATS_FILES="$BATS_FILES $2"; shift ;;
    --focus) [ $# -ge 2 ] || die "--focus needs a regexp"; FOCUS=$2; shift ;;
    --bindir) [ $# -ge 2 ] || die "--bindir needs a directory"; BINDIR=$2; shift ;;
    *) die "unknown option $1 (--help)" ;;
    esac
    shift
done
for s in $SELECTED; do case " $STEPS " in *" $s "*) ;; *) die "no step $s ($STEPS)" ;; esac; done

[ "$(id -u)" = 0 ] || die "run as root (make cri-e2e uses sudo): the CRI is tested as root"
BINDIR=$(realpath -m "$BINDIR")
for b in velarx velarx-cri velarx-monitor velarx-registry; do
    [ -x "$BINDIR/$b" ] || die "$BINDIR/$b is not built (make build-debug, or --bindir)"
done
for t in bats crictl crun curl jq unshare flock ip iptables python3 tar; do
    command -v "$t" > /dev/null || die "$t is not installed"
done
mkdir -p "$CACHE/pinned" "$LOGDIR" || die "cannot make $CACHE"
exec 9> "$CACHE/cri-e2e.lock" || die "cannot open $CACHE/cri-e2e.lock"
flock -n 9 || die "another e2e.sh runs on $CACHE"

FAILED=0
: > "$LOGDIR/results.tsv"
for s in $STEPS; do
    case "$SELECTED" in *" $s "*) ;; *) continue ;; esac
    RUN=$(mktemp -d "${TMPDIR:-/var/tmp}/velarx-cri-e2e.XXXXXX") || die "cannot make a scratch directory"
    unshare -m --propagation private "$0" in-namespace "$RUN" "$s" "$BINDIR" "$BATS_FILES" "$FOCUS" > "$LOGDIR/$s.log" 2>&1
    rc=$?
    rm -rf --one-file-system "$RUN"
    if [ "$rc" = 0 ]; then echo "$s ok"; else echo "$s FAILED (see $LOGDIR/$s.log)"; FAILED=1; fi
done
echo
awk -F '\t' '{ n[$1" "$4]++ } END { for (k in n) print k, n[k] }' "$LOGDIR/results.tsv" | sort
grep -P '\tFAIL\t' "$LOGDIR/results.tsv" | cut -f 2,3 | sed 's/^/FAIL /'
echo "results: $LOGDIR/results.tsv"
exit "$FAILED"
