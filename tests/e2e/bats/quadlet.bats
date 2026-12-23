# SPDX-License-Identifier: Apache-2.0
# Quadlet units with velarx: its generator (velarx-quadlet run as
# velarx-user-generator or velarx-system-generator) writes the units of a
# file of each type, and they run under systemd.  Then the directory it
# reads, which is velarx's own and not podman's, and the commands of
# velarx-quadlet on that directory.  Nothing here needs podman.
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/quadlet.bats               # user units, rootless
#   VELARX_BINDIR=target/debug MODE=system bats tests/e2e/bats/quadlet.bats   # system units, as root
#
# Nothing touches the generators or the unit directories of the host: the
# generator writes in $WORKDIR, the units are linked as runtime units
# (shq-<pid>-*) and unlinked at the end; the store is in $WORKDIR.
#
# This file talks to the user's systemd manager and reloads it (daemon-reload):
# unit.bats times its units' start (TimeoutStartSec) and a daemon-reload of the
# manager in the middle cuts the extension, so the files that reload it
# (this one, units.bats, engine.bats and engine-api.bats) have to end before
# unit.bats starts; do not run them alongside it.

load helpers
source "$BATS_TEST_DIRNAME/../cleanup.sh"

vars () {
    CONF=$WORKDIR/config.toml
    if [ "$MODE" = system ]; then
        SCTL=(systemctl)
        KIND=system
    else
        SCTL=(env XDG_RUNTIME_DIR="$REAL_RUNTIME_DIR" systemctl --user)
        KIND=user
    fi
    GENERATOR=$WORKDIR/velarx-$KIND-generator
    SH=(env HOME="$WORKDIR/home" XDG_RUNTIME_DIR="$WORKDIR/run" "$BIN/velarx" --config "$CONF")
}

setup () { set +e; [ -z "${WORKDIR:-}" ] || vars; }

# after a test that failed: its units stop
teardown () {
    [ -n "${BATS_TEST_COMPLETED:-}${BATS_TEST_SKIPPED:-}" ] && return 0
    local f
    for f in "$WORKDIR"/gen/*.service; do
        [ -e "$f" ] && "${SCTL[@]}" stop "$(basename "$f")" 2> /dev/null
    done
    return 0
}

prop () { "${SCTL[@]}" show -P "$2" "$1"; }

setup_file () {
    export MODE=${MODE:-user}
    export REAL_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
    if [ "$MODE" = system ]; then
        skip_unless_root
    else
        skip_unless_systemd_user
    fi
    export E2E_DIR; E2E_DIR=$(cd "$BATS_TEST_DIRNAME/.." && pwd)
    export top_srcdir; top_srcdir=$(cd "$E2E_DIR/../.." && pwd)
    export BIN; BIN=$(realpath "${BIN:-${VELARX_BINDIR:-target/debug}}")
    export IMAGE=${IMAGE:-$E2E_REGISTRY/alpine:chunked}
    export WORKDIR; WORKDIR=$(realpath "$(mktemp -d "${TMPDIR:-/var/tmp}/velarx-quadlet.XXXXXX")")
    export P=shq-$$
    mkdir -p "$WORKDIR/home" "$WORKDIR/run" "$WORKDIR/quadlet" "$WORKDIR/gen"
    chmod 700 "$WORKDIR/run"
    cat > "$WORKDIR/config.toml" <<TOML
$(e2e_bridge_toml)
[engine]
socket = "$WORKDIR/api.sock"
[server]
socket = "$WORKDIR/api.sock"
state_dir = "$WORKDIR/state"
root_dir = "$WORKDIR/data/root"
[storage]
root = "$WORKDIR/data/storage"
[containers]
log_driver = "k8s-file"
TOML
    if [ "$MODE" = system ]; then
        # System services may only run binaries labelled as such.
        mkdir -p "$WORKDIR/bin"
        local b
        for b in velarx velarx-monitor velarx-registry velarx-kube velarx-quadlet; do cp "$BIN/$b" "$WORKDIR/bin/"; done
        BIN=$WORKDIR/bin
        if command -v selinuxenabled > /dev/null && selinuxenabled; then
            chcon -t bin_t "$BIN"/*
        fi
    else
        # the units reach the user manager (the monitors' scopes) through it
        ln -sfn "$REAL_RUNTIME_DIR/systemd" "$WORKDIR/run/systemd"
    fi
    vars
    ln -s "$BIN/velarx-quadlet" "$GENERATOR"

    "${SH[@]}" image pull --tls-verify=false "$IMAGE" > "$WORKDIR/pull.log" 2>&1 ||
        e2e_pull_failed "$IMAGE" "$WORKDIR/pull.log"

    # The Quadlet files: what a user writes, with the scratch store of the test
    # (GlobalArgs=--config, the environment of the units).
    QENV="Environment=HOME=$WORKDIR/home XDG_RUNTIME_DIR=$WORKDIR/run"
    cat > "$WORKDIR/quadlet/$P-net.network" <<EOT
[Network]
GlobalArgs=--config $CONF
[Service]
$QENV
EOT
    cat > "$WORKDIR/quadlet/$P-vol.volume" <<EOT
[Volume]
GlobalArgs=--config $CONF
[Service]
$QENV
EOT
    cat > "$WORKDIR/quadlet/$P-web.container" <<EOT
[Container]
GlobalArgs=--config $CONF
Image=$IMAGE
PodmanArgs=--tls-verify=false --stop-timeout 1
Network=$P-net.network
Volume=$P-vol.volume:/data
Exec=sh -c 'echo hello-quadlet > /data/f; echo hello-quadlet; exec sleep inf'
[Service]
$QENV
EOT
    cat > "$WORKDIR/quadlet/$P-hc.container" <<EOT
[Container]
GlobalArgs=--config $CONF
Image=$IMAGE
PodmanArgs=--tls-verify=false --stop-timeout 1
Network=none
Notify=healthy
HealthCmd=test -e /tmp/ok
HealthInterval=1s
HealthStartPeriod=1m
Exec=sh -c 'sleep 4; touch /tmp/ok; exec sleep inf'
[Service]
$QENV
EOT
    cat > "$WORKDIR/quadlet/$P-pod.pod" <<EOT
[Pod]
GlobalArgs=--config $CONF
Network=none
[Service]
$QENV
EOT
    cat > "$WORKDIR/quadlet/$P-pc.container" <<EOT
[Container]
GlobalArgs=--config $CONF
Image=$IMAGE
PodmanArgs=--tls-verify=false --stop-timeout 1
Pod=$P-pod.pod
Exec=sleep inf
[Service]
$QENV
EOT

    # .kube: the pod of a YAML, played by `velarx kube play` (velarx-kube) and
    # taken down when the unit stops
    cat > "$WORKDIR/$P-kube.yaml" <<EOT
apiVersion: v1
kind: Pod
metadata:
  name: $P-kpod
spec:
  hostNetwork: false
  containers:
  - name: main
    image: $IMAGE
    command: ["sh", "-c", "trap 'exit 0' TERM; sleep inf & wait"]
EOT
    sed "s/$P-kpod/$P-kpod2/" "$WORKDIR/$P-kube.yaml" > "$WORKDIR/$P-kube2.yaml"
    cat > "$WORKDIR/quadlet/$P-k.kube" <<EOT
[Kube]
GlobalArgs=--config $CONF
Yaml=$WORKDIR/$P-kube.yaml $WORKDIR/$P-kube2.yaml
KubeDownForce=no
Network=none
[Service]
$QENV
EOT

    # .image and .build: an image pulled by its unit, one built on it, and a
    # container of that
    cat > "$WORKDIR/quadlet/$P-img.image" <<EOT
[Image]
GlobalArgs=--config $CONF
Image=$IMAGE
TLSVerify=false
[Service]
$QENV
EOT
    mkdir "$WORKDIR/quadlet/ctx"
    printf 'FROM %s\nRUN echo hello-build > /built\n' "$IMAGE" > "$WORKDIR/quadlet/ctx/Containerfile"
    cat > "$WORKDIR/quadlet/$P-bld.build" <<EOT
[Unit]
Requires=$P-img.image
After=$P-img.image
[Build]
GlobalArgs=--config $CONF
ImageTag=localhost/$P-built
SetWorkingDirectory=ctx
TLSVerify=false
Network=none
[Service]
$QENV
EOT
    cat > "$WORKDIR/quadlet/$P-bc.container" <<EOT
[Container]
GlobalArgs=--config $CONF
Image=$P-bld.build
StopTimeout=1
Network=none
Exec=sleep inf
[Service]
$QENV
EOT

    # words that have a meaning in a command line of systemd, and a path with
    # a space
    mkdir "$WORKDIR/a b"
    cat > "$WORKDIR/quadlet/$P-words.container" <<EOT
[Container]
GlobalArgs=--config $CONF
GlobalArgs=""
Image=$IMAGE
Network=none
PodmanArgs=""
Mount="type=bind,src=$WORKDIR/a b,dst=/m,relabel=shared"
Exec=sh -c 'for a; do echo "[\$a]"; done > /m/out' sh a ";" /bin/touch $WORKDIR/touched "" \\; "b c" 100%% \$\$x "\\\\"
[Service]
Type=oneshot
$QENV
EOT

    # .artifact: an artifact of the registry pulled by its unit, and a
    # container that mounts it
    export ART=${IMAGE%%/*}/velarx-quadlet/$P:v1
    echo "hello-artifact" > "$WORKDIR/art.txt"
    "${SH[@]}" artifact add "$ART" "$WORKDIR/art.txt" > /dev/null 2>&1 || true
    "${SH[@]}" artifact push --tls-verify=false -q "$ART" > /dev/null 2>&1 || true
    "${SH[@]}" artifact rm "$ART" > /dev/null 2>&1 || true
    cat > "$WORKDIR/quadlet/$P-art.artifact" <<EOT
[Artifact]
GlobalArgs=--config $CONF
Artifact=$ART
TLSVerify=false
Retry=1
[Service]
$QENV
EOT
    cat > "$WORKDIR/quadlet/$P-am.container" <<EOT
[Container]
GlobalArgs=--config $CONF
Image=$IMAGE
PodmanArgs=--tls-verify=false --stop-timeout 1
Network=none
Mount=type=artifact,source=$ART,destination=/artifacts
Exec=sh -c 'cat /artifacts; exec sleep inf'
[Unit]
Requires=$P-art-artifact.service
After=$P-art-artifact.service
[Service]
$QENV
EOT
}

teardown_file () {
    set +e
    [ -n "${WORKDIR:-}" ] || return 0
    vars
    local f u
    for f in "$WORKDIR"/gen/*.service; do
        [ -e "$f" ] || continue
        u=$(basename "$f")
        "${SCTL[@]}" stop "$u" 2> /dev/null
        "${SCTL[@]}" reset-failed "$u" 2> /dev/null
    done
    for f in "$WORKDIR"/gen/*.service; do
        [ -e "$f" ] || continue
        "${SCTL[@]}" disable --runtime "$(basename "$f")" > /dev/null 2>&1
    done
    "${SCTL[@]}" daemon-reload
    "${SH[@]}" container rm -t 0 -f -i "systemd-$P-web" "systemd-$P-hc" "systemd-$P-pc" "systemd-$P-am" "systemd-$P-bc" > /dev/null 2>&1
    "${SH[@]}" pod rm -t 0 -f "systemd-$P-pod" "$P-kpod" "$P-kpod2" > /dev/null 2>&1
    [ -n "${E2E_KEEP:-}" ] || e2e_remove_workdir "$WORKDIR" "${SH[@]}"
    e2e_teardown_file
}

@test "the generator writes the units, which run velarx" {
    QUADLET_UNIT_DIRS=$WORKDIR/quadlet "$GENERATOR" -no-kmsg-log "$WORKDIR/gen" 2> "$WORKDIR/gen.log"
    check "the generator ran" 0 $?
    check "without a message" "" "$(cat "$WORKDIR/gen.log")"
    check_match "the units run velarx" "ExecStart=$BIN/velarx --config $CONF run " \
        "$(grep ^ExecStart= "$WORKDIR/gen/$P-web.service")"
    "${SCTL[@]}" link --runtime "$WORKDIR"/gen/*.service > /dev/null 2>&1
    "${SCTL[@]}" daemon-reload
}

@test ".container with its .network and .volume" {
    timeout 120 "${SCTL[@]}" start "$P-web.service"
    check "the container unit starts" 0 $?
    check "it is active" active "$(prop "$P-web.service" ActiveState)"
    check "its main process is the monitor" velarx-monitor \
        "$(cat "/proc/$(prop "$P-web.service" MainPID)/comm" 2> /dev/null)"
    check "the network unit ran" active "$(prop "$P-net-network.service" ActiveState)"
    check_match "the network" "systemd-$P-net" "$("${SH[@]}" network ls 2>&1)"
    check_match "the volume" "systemd-$P-vol" "$("${SH[@]}" volume list 2>&1)"
    check "the container" running \
        "$("${SH[@]}" container list -a --format '{{.Names}} {{.State}}' 2> /dev/null | awk -v n="systemd-$P-web" '$1 == n {print $2}')"
    check_match "its output" "hello-quadlet" "$("${SH[@]}" logs "systemd-$P-web" 2>&1)"
    check "it writes the volume" "hello-quadlet" "$("${SH[@]}" exec "systemd-$P-web" cat /data/f 2>&1)"
    "${SCTL[@]}" stop "$P-web.service"
    check "a stop is a clean end" success "$(prop "$P-web.service" Result)"
    check "the container goes (--rm)" "" \
        "$("${SH[@]}" container list -a --format '{{.Names}}' 2> /dev/null | awk -v n="systemd-$P-web" '$1 == n')"
}

@test "Notify=healthy: active once the health check passes" {
    "${SCTL[@]}" start --no-block "$P-hc.service"
    # (a window: the service stays activating while the health check has not passed)
    sleep 2
    check "healthy: activating until healthy" activating "$(prop "$P-hc.service" ActiveState)"
    e2e_wait_unit_state "$P-hc.service" active 60
    check "healthy: then active" active "$(prop "$P-hc.service" ActiveState)"
    "${SCTL[@]}" stop "$P-hc.service"
}

@test ".pod: its container units start with it" {
    timeout 120 "${SCTL[@]}" start "$P-pod-pod.service"
    check "the pod unit starts" 0 $?
    e2e_wait_unit_state "$P-pc.service" active 60
    check "its container unit too" active "$(prop "$P-pc.service" ActiveState)"
    check_match "the container is in the pod" "systemd-$P-pod" \
        "$("${SH[@]}" container inspect "systemd-$P-pc" 2>&1 | grep -o "systemd-$P-pod" | head -1)"
    "${SCTL[@]}" stop "$P-pod-pod.service"
    e2e_wait_unit_state "$P-pc.service" inactive 30
    check "stopping the pod stops its container" inactive "$(prop "$P-pc.service" ActiveState)"
}

@test ".kube: its unit plays the YAML with velarx-kube and takes it down" {
    check_match "the unit plays the YAML" "ExecStart=$BIN/velarx --config $CONF kube play --replace --service-container=true " \
        "$(grep ^ExecStart= "$WORKDIR/gen/$P-k.service")"
    check_match "and takes it down" "ExecStopPost=$BIN/velarx --config $CONF kube down " \
        "$(grep ^ExecStopPost= "$WORKDIR/gen/$P-k.service")"
    timeout 120 "${SCTL[@]}" start "$P-k.service"
    check "the kube unit starts" 0 $?
    check "it is active" active "$(prop "$P-k.service" ActiveState)"
    check "the pod runs" running \
        "$("${SH[@]}" pod inspect --format '{{.State}}' "$P-kpod" 2> /dev/null | tr 'A-Z' 'a-z')"
    "${SCTL[@]}" stop "$P-k.service"
    check "a stop is a clean end" success "$(prop "$P-k.service" Result)"
    check "the pod is gone" 1 "$("${SH[@]}" pod exists "$P-kpod" > /dev/null 2>&1; echo $?)"
    check "that of the second YAML too" 1 "$("${SH[@]}" pod exists "$P-kpod2" > /dev/null 2>&1; echo $?)"
}

@test ".image and .build: their units run before the container of the image" {
    timeout 180 "${SCTL[@]}" start "$P-bc.service"
    check "the container of the built image starts" 0 $?
    check "the image unit pulled it" active "$(prop "$P-img-image.service" ActiveState)"
    check "the build unit ran" success "$(prop "$P-bld-build.service" Result)"
    check "the container is of the built image" "hello-build" \
        "$("${SH[@]}" exec "systemd-$P-bc" cat /built 2>&1)"
    "${SCTL[@]}" stop "$P-bc.service" "$P-img-image.service"
}

@test "systemd reads the words of the commands and the paths as they are meant" {
    check "the unit has one command" 1 \
        "$("${SCTL[@]}" show -p ExecStart "$P-words.service" | grep -c '^ExecStart=')"
    check_match "it needs the mount of the path" "\"$WORKDIR/a b\"" "$(prop "$P-words.service" RequiresMountsFor)"
    timeout 120 "${SCTL[@]}" start "$P-words.service"
    check "the unit runs" 0 $?
    check "the words of the container" "[a] [;] [/bin/touch] [$WORKDIR/touched] [] [;] [b c] [100%] [\$x] [\\]" \
        "$(tr '\n' ' ' < "$WORKDIR/a b/out" | sed 's/ $//')"
    check "nothing else ran on the host" 0 "$(ls "$WORKDIR/touched" 2> /dev/null | wc -l)"
}

@test ".artifact: its unit pulls the artifact, a container unit mounts it" {
    check_match "the artifact unit runs velarx" "ExecStart=$BIN/velarx --config $CONF artifact pull " \
        "$(grep ^ExecStart= "$WORKDIR/gen/$P-art-artifact.service" 2> /dev/null)"
    timeout 120 "${SCTL[@]}" start "$P-am.service"
    check "the container of the artifact starts" 0 $?
    check "the artifact unit pulled it" active "$(prop "$P-art-artifact.service" ActiveState)"
    check "the artifact is in the store" "${ART%:v1}" "$("${SH[@]}" artifact ls --format '{{.Repository}}' 2>&1)"
    # (the line of its command that read it, in its log file below root_dir)
    id=$("${SH[@]}" container inspect --format '{{.Id}}' "systemd-$P-am" 2> /dev/null)
    check_match "the container of the artifact unit" "^[0-9a-f]{64}$" "$id"
    e2e_wait_line "$WORKDIR/data/root/logs/$id/container.log" ' stdout F hello-artifact$' 30 ||
        e2e_die "no hello-artifact in the log of the container within 30 s"
    check "the container reads the artifact" "hello-artifact" "$("${SH[@]}" logs "systemd-$P-am" 2>&1)"
    "${SCTL[@]}" stop "$P-am.service" "$P-art-artifact.service"
}

@test "velarx's generator reads velarx's directory and ignores podman's" {
    mkdir -p "$WORKDIR/cfg/velarx/systemd" "$WORKDIR/cfg/containers/systemd" "$WORKDIR/gen2"
    cp "$WORKDIR/quadlet/$P-web.container" "$WORKDIR/quadlet/$P-vol.volume" "$WORKDIR/quadlet/$P-net.network" \
        "$WORKDIR/cfg/velarx/systemd/"
    # a file in podman's own directory (the user's, or the system's below):
    # not read
    cp "$WORKDIR/quadlet/$P-hc.container" "$WORKDIR/cfg/containers/systemd/"
    if [ "$KIND" = user ]; then
        XDG_CONFIG_HOME=$WORKDIR/cfg HOME=$WORKDIR/nohome \
            "$GENERATOR" -no-kmsg-log "$WORKDIR/gen2"
    else
        # the system directory is /etc/velarx/systemd: in a mount namespace
        # of its own (a user namespace maps root), an empty /etc with the
        # directories bound over it
        unshare -rm sh -c \
            'mount -t tmpfs none /etc && mkdir -p /etc/velarx/systemd /etc/containers/systemd && mount --bind "$1/cfg/velarx/systemd" /etc/velarx/systemd && mount --bind "$1/cfg/containers/systemd" /etc/containers/systemd && exec "$2" -no-kmsg-log "$3"' \
            sh "$WORKDIR" "$GENERATOR" "$WORKDIR/gen2"
    fi
    check_match "it makes the units of velarx's directory, with velarx" "ExecStart=$BIN/velarx --config $CONF run " \
        "$(grep ^ExecStart= "$WORKDIR/gen2/$P-web.service" 2> /dev/null)"
    check "not those of another directory" 0 "$(ls "$WORKDIR/gen2/$P-hc.service" 2> /dev/null | wc -l)"
}

@test "velarx-quadlet installs, lists, prints and removes the files" {
    # (names of their own: no unit of the tests above is theirs)
    src=$WORKDIR/vq-src dir=$WORKDIR/vq
    mkdir -p "$src"
    cp "$WORKDIR/quadlet/$P-vol.volume" "$src/$P-q.volume"
    cp "$WORKDIR/quadlet/$P-net.network" "$src/$P-q.network"
    VQ=(env XDG_RUNTIME_DIR="$REAL_RUNTIME_DIR" QUADLET_UNIT_DIRS="$dir" "$BIN/velarx-quadlet")
    [ "$KIND" = system ] || VQ+=(--user)
    "${VQ[@]}" install --no-reload "$src/$P-q.volume" "$src/$P-q.network"
    check "install copies the files" "$P-q.network $P-q.volume" "$(ls "$dir" | tr '\n' ' ' | sed 's/ $//')"
    "${VQ[@]}" install --no-reload "$src/$P-q.volume" 2> /dev/null
    check "install keeps a file that exists" 1 $?
    "${VQ[@]}" install --replace --no-reload "$src/$P-q.volume"
    check "install --replace replaces it" 0 $?
    printf '[Container]\n' > "$src/bad.container"
    "${VQ[@]}" install --no-reload "$src/bad.container" 2> /dev/null
    check "install refuses a file the generator rejects" 1 $?
    check "and leaves nothing of it" 0 "$(ls "$dir/bad.container" 2> /dev/null | wc -l)"
    check_match "list shows the units" "\"name\":\"$P-q.volume\".*\"unit\":\"$P-q-volume.service\"" \
        "$("${VQ[@]}" list --format json)"
    check_match "and their states" "$P-q.network +$P-q-network.service +inactive\$" "$("${VQ[@]}" list)"
    mkdir "$dir/$P-q.volume.d"
    printf '[Volume]\nLabel=a=b\n' > "$dir/$P-q.volume.d/10-label.conf"
    check_match "print shows the file and its drop-in" "# $dir/$P-q.volume\$" "$("${VQ[@]}" print "$P-q.volume")"
    check_match "the drop-in too" "# $dir/$P-q.volume.d/10-label.conf\$" "$("${VQ[@]}" print "$P-q.volume")"
    # a subdirectory
    mkdir "$dir/sub"
    cp "$src/$P-q.volume" "$dir/sub/$P-sub.volume"
    check_match "list shows a file of a subdirectory" "sub/$P-sub.volume +$P-sub-volume.service " "$("${VQ[@]}" list)"
    # a template, which has no state, and a file that another one hides
    printf '[Volume]\n' > "$dir/$P-t@.volume"
    printf '[Volume]\n' > "$dir/$P-sub.volume"
    check_match "list shows a template" "$P-t@.volume +$P-t-volume@.service +-\$" "$("${VQ[@]}" list)"
    check_match "and the state of the others" "$P-q.network +$P-q-network.service +inactive\$" "$("${VQ[@]}" list)"
    check_match "and the file that is hidden" "sub/$P-sub.volume +- +hidden by $P-sub.volume\$" "$("${VQ[@]}" list)"
    "${VQ[@]}" rm --no-reload "$P-t@.volume" "$P-sub.volume"
    check "rm removes a template" 0 $?
    "${VQ[@]}" rm --no-reload "$P-q.volume" "$P-q.network" "sub/$P-sub.volume"
    check "rm removes the files and the drop-ins" "sub" "$(ls "$dir")"
    check "the one of the subdirectory too" "" "$(ls "$dir/sub")"
}
