# SPDX-License-Identifier: Apache-2.0
# The plugins of NRI against velarx-cri: the sample plugins of containerd/nri
# (tests/cri/nri-plugins.sh builds them, NRI_PLUGINS is their directory) as
# pre-installed plugins and as plugins that connect to the socket, what they
# change in a container, what the engine refuses of it, and what becomes of
# a plugin that dies.
#
#   NRI_PLUGINS=DIR VELARX_BINDIR=target/debug IMAGE=localhost:5000/alpine:chunked bats tests/e2e/bats/cri-nri.bats
#
# As root, as the CRI is tested (docs/CRI.md); skipped without root, crictl,
# velarx-cri or the plugins.

load helpers

cc () { crictl --timeout 120s -r "unix://$CRISOCK" -i "unix://$CRISOCK" "$@" 2> "$WORKDIR/crictl.err"; }

pods_now () { crictl --timeout 10s -r "unix://$CRISOCK" -i "unix://$CRISOCK" pods -q 2> /dev/null; }

setup () {
    set +e
    PODS_BEFORE=" $(pods_now | tr '\n' ' ') "
}
teardown () {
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

# (an adjustment that changes nothing: the fields of ADJUSTMENT-JSON replace its own)
NRI_EMPTY='{"annotations":[],"mounts":[],"env":[],"args":null,"hooks":{"prestart":[],"create_runtime":[],"create_container":[],"start_container":[],"poststart":[],"poststop":[]},"cdi_devices":[],"rlimits":[],"devices":[],"resources":{"memory":{"limit":null,"reservation":null,"swap":null,"kernel":null,"kernel_tcp":null,"swappiness":null,"disable_oom_killer":null,"use_hierarchy":null},"cpu":{"shares":null,"quota":null,"period":null,"realtime_runtime":null,"realtime_period":null,"cpus":"","mems":""},"hugepage_limits":[],"blockio_class":null,"rdt_class":null,"unified":{},"devices":[],"pids":null},"cgroups_path":"","oom_score_adj":null,"io_priority":null,"seccomp_policy":null,"namespaces":[],"sysctl":[],"net_devices":[],"scheduler":null,"rdt":null,"memory_policy":null}'

# nri_dir NAME ADJUSTMENT-JSON: what the engine makes of a container of the directory $WORKDIR/rootfs
# (--rootfs) that a plugin adjusts as ADJUSTMENT-JSON says: the preview, then the create with the
# answer.  The CRI makes no container of a directory, so the engine is called as the CRI does
# (varlink, the request in a pipe); the error of the create is in $WORKDIR/nri-dir.err.
nri_dir () {
    local id req draft
    id=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
    req=$(python3 -I -c 'import json, sys; print(json.dumps({"id": sys.argv[1], "name": sys.argv[2], "image": sys.argv[3], "rootfs": True, "command": ["sleep", "300"]}))' "$id" "$1" "$WORKDIR/rootfs")
    draft=$(varlinkctl --json=short --push-fd=7 call "unix:$ESOCK" org.velarx.Engine.ContainerPreview '{"spec": 0}' 7< <(printf %s "$req") |
        python3 -I -c 'import json, sys; print(json.load(sys.stdin)["draft"])') || return 1
    req=$(python3 -I -c 'import json, sys; r = json.loads(sys.argv[1]); a = json.loads(sys.argv[4]); a.update(json.loads(sys.argv[3])); r["nri"] = {"draft": sys.argv[2], "answers": [{"plugin": "10-p", "adjustment": a}]}; print(json.dumps(r))' "$req" "$draft" "$2" "$NRI_EMPTY")
    varlinkctl --json=short --push-fd=7 call "unix:$ESOCK" org.velarx.Engine.ContainerCreate '{"spec": 0}' 7< <(printf %s "$req") > "$WORKDIR/nri-dir.out" 2> "$WORKDIR/nri-dir.err"
}

# start_cri: velarx-cri with NRI, on the files of this test
start_cri () {
    "$BIN/velarx-cri" --socket "$CRISOCK" --engine-socket "$ESOCK" \
        --nri --nri-socket "$NRISOCK" --nri-plugin-dir "$WORKDIR/nri/plugins" \
        --nri-plugin-config-dir "$WORKDIR/nri/conf.d" > "$WORKDIR/cri.log" 2>&1 3>&- &
    echo $! > "$WORKDIR/cri.pid"
    e2e_wait_path_of "$CRISOCK" "$(cat "$WORKDIR/cri.pid")" 60 && test -S "$CRISOCK" || { echo "velarx-cri does not start"; tail "$WORKDIR/cri.log"; exit 1; }
}

# (the pid is in a file: a test is a process of its own)
stop_cri () {
    local pid
    pid=$(cat "$WORKDIR/cri.pid")
    kill -INT "$pid" 2> /dev/null
    e2e_wait_exit "$pid"
    kill -KILL "$pid" 2> /dev/null
    true
}

# plugins_now: the plugins that are connected, in the order they are called
plugins_now () {
    cc info | python3 -I -c 'import json, sys; print(" ".join(json.load(sys.stdin)["config"]["nriPlugins"]))'
}

# wait_plugin ID: until the plugin `NN-name` is connected (or is gone, with `gone`)
wait_plugin () {
    local i
    # (a poll: the plugin registers when it likes, there is no event to wait for)
    for _ in $(seq 100); do
        case " $(plugins_now) " in
        *" $1 "*) [ "${2:-}" = gone ] || return 0 ;;
        *) [ "${2:-}" = gone ] && return 0 ;;
        esac
        sleep 0.2
    done
    echo "plugin $1 did not ${2:-connect}: $(plugins_now)" >&2
    cat "$WORKDIR"/nri/*.out "$WORKDIR/cri.log" >&2 2> /dev/null
    return 1
}

# external IDX PLUGIN [ARGS...]: a plugin of $NRI_PLUGINS that connects to the NRI
# socket as a process of its own, registered as IDX-PLUGIN (its pid is in
# $WORKDIR/nri/PLUGIN.pid)
external () {
    local idx=$1 plugin=$2
    shift 2
    # (the sample plugins do not agree on the name of the flag)
    local socket=-socket-path
    [ "$plugin" != ulimit-adjuster ] || socket=-socket
    "$NRI_PLUGINS/$plugin" -idx "$idx" "$socket" "$NRISOCK" "$@" > "$WORKDIR/nri/$plugin.out" 2>&1 3>&- &
    echo $! > "$WORKDIR/nri/$plugin.pid"
    wait_plugin "$idx-$plugin"
}

kill_plugin () { # PLUGIN
    kill -KILL "$(cat "$WORKDIR/nri/$1.pid")" 2> /dev/null
    wait "$(cat "$WORKDIR/nri/$1.pid")" 2> /dev/null
    true
}

# pod_json NAME [ANNOTATIONS-JSON]
pod_json () {
    cat > "$WORKDIR/$1.pod.json" <<JSON
{"metadata": {"name": "$1", "namespace": "default", "uid": "u-$1", "attempt": 0},
 "log_directory": "$WORKDIR/logs", "annotations": ${2:-{\}}}
JSON
}

# ctr_json NAME [ANNOTATIONS-JSON [IMAGE]]: a container of the image that sleeps
ctr_json () {
    cat > "$WORKDIR/$1.ctr.json" <<JSON
{"metadata": {"name": "$1"}, "image": {"image": "${3:-$IMAGE}"}, "log_path": "$1.log",
 "annotations": ${2:-{\}}, "command": ["sleep", "300"]}
JSON
}

# run_ctr POD-NAME CTR-NAME [POD-ANNOTATIONS-JSON [CTR-ANNOTATIONS-JSON [IMAGE]]]: pod, container,
# started; $pod and $ctr
run_ctr () {
    pod_json "$1" "${3:-}"
    ctr_json "$2" "${4:-}" "${5:-}"
    pod=$(cc runp "$WORKDIR/$1.pod.json") || { cat "$WORKDIR/crictl.err" >&2; return 1; }
    ctr=$(cc create "$pod" "$WORKDIR/$2.ctr.json" "$WORKDIR/$1.pod.json") || { cat "$WORKDIR/crictl.err" >&2; return 1; }
    cc start "$ctr" > /dev/null || { cat "$WORKDIR/crictl.err" >&2; return 1; }
}

setup_file () {
    [ "$(id -u)" = 0 ] || skip "the CRI is tested as root"
    command -v crictl > /dev/null || skip "crictl is not installed"
    [ -x "${NRI_PLUGINS:-/nonexistent}/logger" ] || skip "the sample plugins of NRI are not built (tests/cri/nri-plugins.sh)"
    e2e_setup_file
    e2e_need_cri
    export IMAGE=${IMAGE:-$E2E_REGISTRY/alpine:chunked}
    export CRISOCK=$WORKDIR/cri.sock NRISOCK=$WORKDIR/nri.sock
    mkdir -p "$WORKDIR/logs" "$WORKDIR/nri/plugins" "$WORKDIR/nri/conf.d"
    chmod 700 "$XDG_RUNTIME_DIR"
    printf '%s\n' "$E2E_REGISTRY" ${REGISTRY_INSECURE:-} | sort -u | while read -r r; do
        printf '[[registry]]\nlocation = "%s"\ninsecure = true\n' "$r"
    done > "$XDG_CONFIG_HOME/velarx/registries.conf"
    export VELARX_REGISTRIES_CONF=${VELARX_REGISTRIES_CONF:-$XDG_CONFIG_HOME/velarx/registries.conf}
    # the logger starts with velarx-cri: it logs what it is told, and adds
    # a variable and an annotation to every container
    cp "$NRI_PLUGINS/logger" "$WORKDIR/nri/plugins/10-logger"
    cat > "$WORKDIR/nri/conf.d/10-logger.conf" <<YAML
logFile: $WORKDIR/logger.log
events: [RunPodSandbox, StopPodSandbox, RemovePodSandbox, CreateContainer, PostCreateContainer, StartContainer, PostStartContainer, UpdateContainer, PostUpdateContainer, StopContainer, RemoveContainer, UpdatePodSandbox, PostUpdatePodSandbox]
addEnv: NRI_LOGGER
addAnnotation: nri.logger
YAML
    e2e_start_daemon
    start_cri
    cc pull "$IMAGE" > /dev/null || { cat "$WORKDIR/crictl.err"; exit 1; }
}

teardown_file () {
    set +e
    [ -n "${WORKDIR:-}" ] || return 0
    . "$E2E_DIR/cleanup.sh"
    for p in "$WORKDIR"/nri/*.pid; do [ -f "$p" ] && kill -KILL "$(cat "$p")" 2> /dev/null; done
    stop_cri
    e2e_remove_containers "$SH" "$ESOCK"
    for p in $(e2e_store_processes "$WORKDIR" | awk '{ print $1 }'); do kill -INT "$p" 2> /dev/null; done
    e2e_detach_mounts "$WORKDIR"
    e2e_teardown_file
}

@test "a pre-installed plugin starts with the frontend, is configured and synchronized" {
    wait_plugin 10-logger
    e2e_wait_line "$WORKDIR/logger.log" "Synchronize"
    # (the file it logs to is the one of its configuration: it got it)
    check_match "the plugin was synchronized" "Synchronize" "$(cat "$WORKDIR/logger.log")"
    # (it runs in a session of its own, with no variable but its three)
    pid=$(pgrep -x 10-logger | head -1)
    check "the plugin has its own session" 1 $(( $(ps -o sid= -p "$pid") == pid ? 1 : 0 ))
    check "its environment" "NRI_PLUGIN_IDX=10 NRI_PLUGIN_NAME=logger NRI_PLUGIN_SOCKET=3" \
        "$(tr '\0' '\n' < /proc/"$pid"/environ | sort | tr '\n' ' ' | sed 's/ $//')"
}

@test "the plugin follows a pod and a container, and changes the container" {
    run_ctr web main
    check "run" 0 $?
    e2e_wait_line "$WORKDIR/logger.log" "PostStartContainer"
    log=$(cat "$WORKDIR/logger.log")
    for event in RunPodSandbox CreateContainer PostCreateContainer StartContainer PostStartContainer; do
        check_match "the plugin was told $event" "$event" "$log"
    done
    check_match "it was told the name the kubelet gave" "web" "$log"
    check_match "the variable it added" "^NRI_LOGGER=logger-pid-[0-9]+$" "$(cc exec -s "$ctr" env)"
    check_match "the annotation it added" '"nri.logger": "logger-pid-[0-9]+"' "$(cc inspect "$ctr")"
    echo "$pod" > "$WORKDIR/pod"
    echo "$ctr" > "$WORKDIR/ctr"
}

@test "stop and remove: the plugin is told, once each" {
    pod=$(cat "$WORKDIR/pod"); ctr=$(cat "$WORKDIR/ctr")
    cc stop "$ctr" > /dev/null
    cc stop "$ctr" > /dev/null
    cc rm "$ctr" > /dev/null
    cc stopp "$pod" > /dev/null
    cc stopp "$pod" > /dev/null
    cc rmp "$pod" > /dev/null
    e2e_wait_line "$WORKDIR/logger.log" "RemovePodSandbox"
    for event in StopContainer RemoveContainer StopPodSandbox RemovePodSandbox; do
        check "$event was told once" 1 "$(grep -c "msg=\"$event: pod:" "$WORKDIR/logger.log")"
    done
}

@test "a plugin that connects adjusts the ulimits of a container from an annotation" {
    external 20 ulimit-adjuster
    check "the plugins in order" "10-logger 20-ulimit-adjuster" "$(plugins_now)"
    run_ctr ul main '{"ulimits.noderesource.dev/container.main": "- type: nofile\n  soft: 1234\n  hard: 4321\n"}'
    check "run" 0 $?
    check "the soft limit of the container" 1234 "$(cc exec -s "$ctr" sh -c 'ulimit -Sn')"
    check "the hard limit of the container" 4321 "$(cc exec -s "$ctr" sh -c 'ulimit -Hn')"
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
}

@test "a plugin injects a device, which the container may use" {
    external 30 device-injector
    run_ctr dev main '{"devices.noderesource.dev/container.main": "- path: /dev/nrinull\n  type: c\n  major: 1\n  minor: 3\n  file_mode: 0666\n"}'
    check "run" 0 $?
    check_match "the device node" "^crw-rw-rw-.* 1, +3 .*/dev/nrinull" "$(cc exec -s "$ctr" ls -l /dev/nrinull)"
    check "it is the null device" "" "$(cc exec -s "$ctr" sh -c 'echo x > /dev/nrinull; cat /dev/nrinull')"
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
    kill_plugin device-injector
    wait_plugin 30-device-injector gone
}

@test "what the engine refuses of a plugin fails the creation with the plugin and the rule" {
    external 41 logger -add-annotation run.oci.keep_original_groups -events CreateContainer
    pod_json refused
    ctr_json main
    pod=$(cc runp "$WORKDIR/refused.pod.json")
    cc create "$pod" "$WORKDIR/main.ctr.json" "$WORKDIR/refused.pod.json" > /dev/null
    check "the creation fails" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "the error names the plugin and the rule" "NRI plugin 41-logger: annotations of run.oci., io.velarx. and org.criu. cannot be adjusted" \
        "$(cat "$WORKDIR/crictl.err")"
    check "no container is left" "" "$(cc ps -a -q --pod "$pod")"
    kill_plugin logger
    wait_plugin 41-logger gone
    # (without the plugin the creation works)
    ctr=$(cc create "$pod" "$WORKDIR/main.ctr.json" "$WORKDIR/refused.pod.json")
    check "the creation without it" 0 $?
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
}

@test "a plugin that dies is dropped and the containers are made without it" {
    external 50 ulimit-adjuster
    kill_plugin ulimit-adjuster
    wait_plugin 50-ulimit-adjuster gone
    run_ctr dead main
    check "run" 0 $?
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
}

@test "a pre-installed plugin is started again with the frontend, and synchronized with what there is" {
    run_ctr again main
    check "run" 0 $?
    old=$(pgrep -x 10-logger | head -1)
    stop_cri
    start_cri
    wait_plugin 10-logger
    new=$(pgrep -x 10-logger | head -1)
    check "a new plugin process" 1 $(( new != old ? 1 : 0 ))
    # (it was synchronized with the pod and container of before)
    e2e_wait_line "$WORKDIR/logger.log" "Synchronize"
    check 'the plugin got the container' 1 "$(grep -c "main" "$WORKDIR/logger.log" | awk '{ print ($1 > 0) }')"
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
}

@test "NRI can be turned off" {
    stop_cri
    "$BIN/velarx-cri" --socket "$CRISOCK" --engine-socket "$ESOCK" --no-nri \
        --nri-socket "$WORKDIR/off.sock" --nri-plugin-dir "$WORKDIR/nri/plugins" > "$WORKDIR/cri.log" 2>&1 3>&- &
    echo $! > "$WORKDIR/cri.pid"
    e2e_wait_path_of "$CRISOCK" "$(cat "$WORKDIR/cri.pid")" 60
    check "no socket" 0 "$(test -e "$WORKDIR/off.sock" && echo 1 || echo 0)"
    # (the plugin of the frontend before ends with its connection)
    for _ in $(seq 50); do pgrep -x 10-logger > /dev/null || break; sleep 0.2; done
    check "no plugin is started" 0 "$(pgrep -xc 10-logger)"
    stop_cri
    # a socket that cannot be bound is an error when NRI is asked for
    "$BIN/velarx-cri" --socket "$CRISOCK" --engine-socket "$ESOCK" --nri --nri-socket /proc/nri/nri.sock \
        > "$WORKDIR/cri.log" 2>&1 3>&- &
    pid=$!
    wait "$pid"
    check "--nri with a socket that cannot be bound does not start" 1 $(( $? != 0 ? 1 : 0 ))
    start_cri
}

# engine_with CONTAINERS-LINES NRI-LINES: the engine and the frontend again, with these lines at the
# end of [containers] and in [nri] of the configuration (the engine reads them when it starts)
engine_with () {
    local cfg=$XDG_CONFIG_HOME/velarx/config.toml pid
    [ -f "$cfg.orig" ] || cp "$cfg" "$cfg.orig"
    { cat "$cfg.orig"; printf '%s\n' "$1" '[nri]' "$2"; } > "$cfg"
    stop_cri
    pid=$(cat "$WORKDIR/daemon.pid")
    kill -INT "$pid" 2> /dev/null
    e2e_wait_exit "$pid" 10 || kill -KILL "$pid" 2> /dev/null
    e2e_start_daemon
    start_cri
}

# hook_file NAME ANNOTATION-KEY-REGEXP VALUE-REGEXP: a hook of hooks.d, chosen by that annotation, that
# makes the file $WORKDIR/NAME.ran when it runs
hook_file () {
    printf '#!/bin/sh\ntouch %s\n' "$WORKDIR/$1.ran" > "$WORKDIR/$1.sh"
    chmod 755 "$WORKDIR/$1.sh"
    mkdir -p "$WORKDIR/hooks.d"
    printf '{"version": "1.0.0", "hook": {"path": "%s"}, "when": {"annotations": {"%s": "%s"}}, "stages": ["prestart"]}\n' \
        "$WORKDIR/$1.sh" "$2" "$3" > "$WORKDIR/hooks.d/$1.json"
    rm -f "$WORKDIR/$1.ran"
}

@test "a hook of hooks.d that an annotation of a plugin chooses runs when hooks are allowed" {
    hook_file chosen '^nri\\.logger$' '^logger-pid-'
    engine_with "hooks_dir = [\"$WORKDIR/hooks.d\"]" "allow_hooks = true"
    wait_plugin 10-logger
    run_ctr hk1 main
    check "run" 0 $?
    check "the hook ran" yes "$([ -e "$WORKDIR/chosen.ran" ] && echo yes)"
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
}

@test "without allow_hooks a plugin does not choose a hook of hooks.d, nor change what the hook that runs reads" {
    hook_file own '^io\\.example/trace$' '^on$'
    engine_with "hooks_dir = [\"$WORKDIR/hooks.d\"]" "allow_hooks = false"
    wait_plugin 10-logger
    rm -f "$WORKDIR/chosen.ran" "$WORKDIR/own.ran"
    # (the hook the annotation of the plugin chooses is not chosen: it does not run, and nothing
    # of what the hooks read is changed for the others)
    run_ctr hk2 main
    check "run" 0 $?
    check "the hook the plugin's annotation chooses did not run" "" "$([ -e "$WORKDIR/chosen.ran" ] && echo yes)"
    check "nor the hook of the container's own annotation, which it does not have" "" "$([ -e "$WORKDIR/own.ran" ] && echo yes)"
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
    # a hook that the container's own annotation chooses reads its environment and annotations,
    # which the plugin (it adds a variable and an annotation) would change: the creation is refused
    pod_json hk3 '{}'
    ctr_json main '{"io.example/trace": "on"}'
    pod=$(cc runp "$WORKDIR/hk3.pod.json")
    cc create "$pod" "$WORKDIR/main.ctr.json" "$WORKDIR/hk3.pod.json" > /dev/null
    check "the creation fails" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "the error says what the plugins changed" "NRI plugins changed the environment, the arguments, the annotations, the mounts or the devices of a container that hooks of hooks.d run for" \
        "$(cat "$WORKDIR/crictl.err")"
    check "the hook did not run" "" "$([ -e "$WORKDIR/own.ran" ] && echo yes)"
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
    # with hooks allowed it runs, with what the plugin set
    engine_with "hooks_dir = [\"$WORKDIR/hooks.d\"]" "allow_hooks = true"
    wait_plugin 10-logger
    run_ctr hk4 main '' '{"io.example/trace": "on"}'
    check "run" 0 $?
    check "the hook ran" yes "$([ -e "$WORKDIR/own.ran" ] && echo yes)"
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
}

@test "without allow_hooks the hooks of a CDI device a plugin names are refused like its own" {
    mkdir -p "$WORKDIR/cdi"
    cat > "$WORKDIR/cdi/fake.yaml" <<YAML
cdiVersion: "0.6.0"
kind: fake.vendor.com/dev
devices:
  - name: d0
    containerEdits:
      env: ["FAKE_DEV=d0"]
      hooks:
        - hookName: poststop
          path: /usr/bin/true
YAML
    chmod 644 "$WORKDIR/cdi/fake.yaml"
    engine_with "cdi_spec_dirs = [\"$WORKDIR/cdi\"]" "allow_hooks = false"
    external 32 device-injector
    pod_json cdi '{"cdi-devices.nri.io/container.main": "- fake.vendor.com/dev=d0\n"}'
    ctr_json main
    pod=$(cc runp "$WORKDIR/cdi.pod.json")
    cc create "$pod" "$WORKDIR/main.ctr.json" "$WORKDIR/cdi.pod.json" > /dev/null
    check "the creation fails" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "the error says a rule is broken" "the adjustment breaks a rule: hooks were added" "$(cat "$WORKDIR/crictl.err")"
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
    # (with hooks allowed the device is made)
    engine_with "cdi_spec_dirs = [\"$WORKDIR/cdi\"]" "allow_hooks = true"
    external 32 device-injector
    run_ctr cdi2 main '{"cdi-devices.nri.io/container.main": "- fake.vendor.com/dev=d0\n"}'
    check "run" 0 $?
    check_match "the variable of the device" "^FAKE_DEV=d0$" "$(cc exec -s "$ctr" env)"
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
    kill_plugin device-injector
    wait_plugin 32-device-injector gone
}

@test "a symbolic link of the image does not take the device of a plugin into /proc" {
    # (an image with /alias -> /proc, which the text of /alias/nrinull does not show)
    e2e_make_rootfs
    ln -s /proc "$WORKDIR/rootfs/alias"
    tar -C "$WORKDIR/rootfs" -cf "$WORKDIR/link.tar" .
    sc image import "$WORKDIR/link.tar" localhost/nri-link:1 > /dev/null
    external 33 device-injector
    local path why
    for path in /proc/nrinull /alias/nrinull; do
        pod_json link "{\"devices.noderesource.dev/container.main\": \"- path: $path\\n  type: c\\n  major: 1\\n  minor: 3\\n\"}"
        ctr_json main '' localhost/nri-link:1
        pod=$(cc runp "$WORKDIR/link.pod.json")
        cc create "$pod" "$WORKDIR/main.ctr.json" "$WORKDIR/link.pod.json" > /dev/null
        check "the creation of $path fails" 1 $(( $? != 0 ? 1 : 0 ))
        # (a path in /proc is refused as it says, one through a link of the image as one with a link in it)
        why="a device cannot be at or under a mount of the image, /proc or /sys \\($path\\)"
        [ "$path" = /alias/nrinull ] && why="a mount or a device cannot be at a path that has a symbolic link of the image in it .*\\($path: /alias is a symbolic link\\)"
        check_match "the error says why the device may not be there" "NRI plugin 33-device-injector: $why" \
            "$(cat "$WORKDIR/crictl.err")"
        cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
    done
    # (a place the link does not lead is fine)
    run_ctr link2 main "{\"devices.noderesource.dev/container.main\": \"- path: /dev/nrinull\\n  type: c\\n  major: 1\\n  minor: 3\\n\"}" '' localhost/nri-link:1
    check "run" 0 $?
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
    kill_plugin device-injector
    wait_plugin 33-device-injector gone
}

@test "a pod whose image has /var/run -> /run keeps the devices of a plugin next to its service account" {
    # (the kubelet mounts the service account at /var/run/secrets/..., and the
    # images of most distributions have /var/run -> /run: the mount is at
    # /run/secrets/..., where the engine finds it by following the link, and
    # the device of a plugin elsewhere is not refused for it)
    e2e_make_rootfs
    mkdir -p "$WORKDIR/rootfs/var" "$WORKDIR/rootfs/run"
    ln -sfn /run "$WORKDIR/rootfs/var/run"
    tar -C "$WORKDIR/rootfs" -cf "$WORKDIR/varrun.tar" .
    sc image import "$WORKDIR/varrun.tar" localhost/nri-varrun:1 > /dev/null
    external 35 device-injector
    mkdir -p "$WORKDIR/sa"
    pod_json varrun "{\"devices.noderesource.dev/container.main\": \"- path: /dev/nrinull\\n  type: c\\n  major: 1\\n  minor: 3\\n\"}"
    cat > "$WORKDIR/main.ctr.json" <<JSON
{"metadata": {"name": "main"}, "image": {"image": "localhost/nri-varrun:1"}, "log_path": "main.log",
 "annotations": {}, "command": ["sleep", "300"],
 "mounts": [{"container_path": "/var/run/secrets/kubernetes.io/serviceaccount", "host_path": "$WORKDIR/sa", "readonly": true}]}
JSON
    pod=$(cc runp "$WORKDIR/varrun.pod.json")
    ctr=$(cc create "$pod" "$WORKDIR/main.ctr.json" "$WORKDIR/varrun.pod.json")
    check "the creation" 0 $?
    cc start "$ctr" > /dev/null
    check "the start" 0 $?
    check_match "the device is there" "^c.* 1, +3 .*/dev/nrinull" "$(cc exec -s "$ctr" ls -l /dev/nrinull)"
    # (a device over the real place of the mount is not accepted)
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
    pod_json varrun2 "{\"devices.noderesource.dev/container.main\": \"- path: /run/secrets/kubernetes.io/serviceaccount/x\\n  type: c\\n  major: 1\\n  minor: 3\\n\"}"
    pod=$(cc runp "$WORKDIR/varrun2.pod.json")
    cc create "$pod" "$WORKDIR/main.ctr.json" "$WORKDIR/varrun2.pod.json" > /dev/null
    check "the creation under the mount fails" 1 $(( $? != 0 ? 1 : 0 ))
    cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
    kill_plugin device-injector
    wait_plugin 35-device-injector gone
}

@test "a symbolic link of a directory root does not take the mount or the device of a plugin into /proc" {
    # (a container of a directory, /alias -> /proc in it, which the text of /alias/nrinull does not show)
    e2e_make_rootfs
    ln -sfn /proc "$WORKDIR/rootfs/alias"
    local path
    for path in /proc/nrinull /alias/nrinull; do
        run nri_dir "dir-dev" "{\"devices\": [{\"Set\": {\"path\": \"$path\", \"kind\": \"c\", \"major\": 1, \"minor\": 3, \"file_mode\": null, \"uid\": null, \"gid\": null}}]}"
        check "the creation of the device $path fails" 1 $(( status != 0 ? 1 : 0 ))
        check_match "the error says why the device may not be there" "(a device cannot be at or under a mount of the image, /proc or /sys \\($path\\)|a symbolic link of the image in it \\(name the real path\\) \\($path: /alias is a symbolic link\\))" \
            "$(cat "$WORKDIR/nri-dir.err" "$WORKDIR/nri-dir.out")"
    done
    run nri_dir "dir-mnt" '{"mounts": [{"Set": {"destination": "/alias/sys", "kind": "bind", "source": "/etc", "options": ["rbind"]}}]}'
    check "the creation of the mount fails" 1 $(( status != 0 ? 1 : 0 ))
    check_match "the error says the path has a link in it" "a symbolic link of the image in it .*\\(/alias/sys: /alias is a symbolic link\\)" "$(cat "$WORKDIR/nri-dir.err" "$WORKDIR/nri-dir.out")"
    # (a place the link does not lead is fine)
    run nri_dir "dir-ok" '{"devices": [{"Set": {"path": "/dev/nrinull", "kind": "c", "major": 1, "minor": 3, "file_mode": null, "uid": null, "gid": null}}]}'
    check "a device elsewhere is made" 0 "$status"
    # (a link that loops is a link in the path: none is followed)
    ln -s loop2 "$WORKDIR/rootfs/loop1"
    ln -s loop1 "$WORKDIR/rootfs/loop2"
    run nri_dir "dir-loop" '{"mounts": [{"Set": {"destination": "/loop1/x", "kind": "bind", "source": "/etc", "options": ["rbind"]}}]}'
    check "a loop of links is refused" 1 $(( status != 0 ? 1 : 0 ))
    check_match "the error names the link" "/loop1 is a symbolic link" "$(cat "$WORKDIR/nri-dir.err" "$WORKDIR/nri-dir.out")"
}

@test "a .. after a link of the image does not take the device of a plugin where none may be" {
    # (/alias is a link to /proc in the image, and the runtime goes through it before the ..:
    # /alias/../nrinull is not /nrinull, so no path with a .. is accepted)
    e2e_make_rootfs
    ln -s /proc "$WORKDIR/rootfs/alias"
    tar -C "$WORKDIR/rootfs" -cf "$WORKDIR/dots.tar" .
    sc image import "$WORKDIR/dots.tar" localhost/nri-dots:1 > /dev/null
    external 34 device-injector
    for path in /alias/../nrinull /dev/./nrinull; do
        pod_json dots "{\"devices.noderesource.dev/container.main\": \"- path: $path\\n  type: c\\n  major: 1\\n  minor: 3\\n\"}"
        ctr_json main '' localhost/nri-dots:1
        pod=$(cc runp "$WORKDIR/dots.pod.json")
        cc create "$pod" "$WORKDIR/main.ctr.json" "$WORKDIR/dots.pod.json" > /dev/null
        check "the creation of $path fails" 1 $(( $? != 0 ? 1 : 0 ))
        check_match "the error says the path is refused" "NRI plugin 34-device-injector: a device needs an absolute path other than / with no NUL byte and no . or .. in it \\($path\\)" \
            "$(cat "$WORKDIR/crictl.err")"
        cc stopp "$pod" > /dev/null; cc rmp "$pod" > /dev/null
    done
    kill_plugin device-injector
    wait_plugin 34-device-injector gone
}
