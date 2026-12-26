# SPDX-License-Identifier: Apache-2.0
# CheckpointPod and RestorePod of velarx-cri against an engine of the test: a
# pod of two containers is checkpointed at one instant, removed, and restored
# in a new sandbox, whose containers are created and restore their processes
# when the kubelet starts them.  As root only, as the CRI is tested (docs/CRI.md).
#
#   VELARX_BINDIR=target/debug IMAGE=localhost:5000/alpine:chunked bats tests/e2e/bats/cri-checkpoint.bats
#
# Skipped without root, crictl, curl, python3, criu or velarx-cri.

load helpers

cc () { crictl --timeout 120s -r "unix://$CRISOCK" -i "unix://$CRISOCK" "$@" 2> "$WORKDIR/crictl.err"; }

# grpc ARGS: CheckpointPod or RestorePod (tests/e2e/cri_grpc.py)
grpc () { python3 -I "$E2E_DIR/cri_grpc.py" "$CRISOCK" "$@" 2> "$WORKDIR/grpc.err"; }

need_state () {
    printf -v "$1" %s "$(cat "$WORKDIR/$1" 2> /dev/null)"
    if [ -z "${!1}" ]; then
        echo "FAIL no $1 of the earlier tests (one failed or did not run)" >&2
        exit 1
    fi
}

# plain_tar FILE: "ustar" when the file is a tar (the magic at 257), not zstd or gzip
plain_tar () {
    dd if="$1" bs=1 skip=257 count=5 2> /dev/null
}

# json FILE EXPR: a value of a JSON file (python expression of `d`)
json () { python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$1" "$2"; }

# the counter of the workload "main" of CTR; above N; another value than V
counter () { cc exec -s "$1" cat /tmp/n 2> /dev/null; }

# The counting main container writes each number to its log as well; all of
# them log to logs/main.log, one after the other.  logged [N]: how many
# numbers (above N) are there so far; wait_logged BEFORE K [N]: until K more
# than BEFORE are (each write is the event, not a poll of the container).
above () {
    python3 -I -c '
import sys
n = sys.argv[1]
alt = ["[1-9][0-9]{%d,}" % len(n)]
for i, d in enumerate(n):
    if d != "9":
        alt.append("%s[%s-9][0-9]{%d}" % (n[:i], int(d) + 1, len(n) - i - 1))
print("(" + "|".join(alt) + ")")' "$1"
}
logged_re () {
    if [ -n "$1" ]; then echo " stdout F $(above "$1")\$"; else echo ' stdout F [0-9]+$'; fi
}
logged () { grep -cE "$(logged_re "$1")" "$WORKDIR/logs/main.log" 2> /dev/null; }
wait_logged () { e2e_wait_line "$WORKDIR/logs/main.log" "$(logged_re "$3")" 60 $(( ${1:-0} + $2 )); }


teardown () { e2e_release_lock; }

setup_file () {
    [ "$(id -u)" = 0 ] || skip "the CRI is tested as root"
    for c in crictl curl python3; do command -v $c > /dev/null || skip "$c is not installed"; done
    # (the tests wait for the trace points of the engine)
    export E2E_TRACE=1
    e2e_setup_file
    e2e_need_cri
    command -v criu > /dev/null || skip "no criu"
    export IMAGE=${IMAGE:-$E2E_REGISTRY/alpine:chunked}
    export CRISOCK=$WORKDIR/cri.sock
    mkdir -p "$WORKDIR/logs" "$XDG_CONFIG_HOME/velarx"
    chmod 700 "$XDG_RUNTIME_DIR" "$WORKDIR"
    # (and REGISTRY_INSECURE, the registries of tests/cri/run-all.sh)
    # shellcheck disable=SC2086
    printf '%s\n' "$E2E_REGISTRY" ${REGISTRY_INSECURE:-} | sort -u | while read -r r; do
        printf '[[registry]]\nlocation = "%s"\ninsecure = true\n' "$r"
    done > "$XDG_CONFIG_HOME/velarx/registries.conf"
    export VELARX_REGISTRIES_CONF=$XDG_CONFIG_HOME/velarx/registries.conf
    # (the restores are off by default, as in CRI-O)
    printf '[cri]\ncheckpoint_restore = "checkpoint_restore"\n' > "$XDG_CONFIG_HOME/velarx/cri.toml"
    # the engine of the test (root does not read $XDG_CONFIG_HOME: told), and
    # the frontend on its socket and on the checkpoint directory of the test
    e2e_start_daemon
    export CKDIR=$WORKDIR/checkpoints
    "$BIN/velarx-cri" --config "$XDG_CONFIG_HOME/velarx/cri.toml" --socket "$CRISOCK" --engine-socket "$ESOCK" --pod-network= \
        --checkpoint-dir "$CKDIR" > "$WORKDIR/cri.log" 2>&1 3>&- &
    CRI_PID=$!
    echo "$CRI_PID" > "$WORKDIR/cri.pid"
    # (the socket, unless the process ends first)
    e2e_wait_path_of "$CRISOCK" "$CRI_PID" 60 && test -S "$CRISOCK" && return 0
    echo "velarx-cri does not start"
    tail "$WORKDIR/cri.log"
    exit 1
}

teardown_file () {
    set +e
    [ -n "${WORKDIR:-}" ] || return 0
    . "$E2E_DIR/cleanup.sh"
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

@test "a pod of two containers, one counting" {
    cc pull "$IMAGE" > /dev/null || e2e_die "cannot pull $IMAGE"
    cat > "$WORKDIR/pod.json" <<JSON
{"metadata": {"name": "web", "namespace": "default", "uid": "u1", "attempt": 0},
 "hostname": "webhost", "log_directory": "$WORKDIR/logs",
 "labels": {"app": "web"}, "annotations": {"note": "hi"}}
JSON
    cat > "$WORKDIR/main.json" <<JSON
{"metadata": {"name": "main"}, "image": {"image": "$IMAGE"}, "log_path": "main.log",
 "command": ["sh", "-c", "trap 'exit 0' TERM; i=0; while true; do i=\$((i+1)); echo \$i > /tmp/n; echo \$i; sleep 0.2; done"],
 "labels": {"l": "1"}, "annotations": {"a": "1"}}
JSON
    cat > "$WORKDIR/side.json" <<JSON
{"metadata": {"name": "side"}, "image": {"image": "$IMAGE"}, "log_path": "side.log",
 "command": ["sh", "-c", "trap 'exit 0' TERM; j=1000; while true; do j=\$((j+1)); echo \$j > /tmp/m; sleep 0.2; done"]}
JSON
    pod=$(cc runp "$WORKDIR/pod.json")
    check "runp" 0 $?
    c1=$(cc create "$pod" "$WORKDIR/main.json" "$WORKDIR/pod.json")
    check "create main" 0 $?
    c2=$(cc create "$pod" "$WORKDIR/side.json" "$WORKDIR/pod.json")
    check "create side" 0 $?
    before=$(logged)
    cc start "$c1" > /dev/null
    check "start main" 0 $?
    cc start "$c2" > /dev/null
    check "start side" 0 $?
    echo "$pod" > "$WORKDIR/pod"
    echo "$c1" > "$WORKDIR/c1"
    echo "$c2" > "$WORKDIR/c2"
    wait_logged "${before:-0}" 5
    n=$(cc exec -s "$c1" cat /tmp/n 2> /dev/null)
    test "${n:-0}" -ge 5
    check "main counts" 0 $?
}

@test "CheckpointPod refuses what is not a running pod of the request" {
    need_state pod
    need_state c1
    need_state c2
    mkdir -p "$CKDIR/refusals"
    grpc checkpointp "$pod" "$CKDIR/refusals" > /dev/null
    check "no container" 1 $?
    check_match "is refused" "ERROR 3 " "$(cat "$WORKDIR/grpc.err")"
    grpc checkpointp "$pod" "$CKDIR/refusals" "$c1" "$c1" > /dev/null
    check_match "a container twice" "ERROR 3 .*more than once" "$(cat "$WORKDIR/grpc.err")"
    grpc checkpointp "$pod" "$CKDIR/refusals" nosuchcontainer > /dev/null
    check_match "a container that is not there" "ERROR 5 " "$(cat "$WORKDIR/grpc.err")"
    grpc checkpointp nosuchpod "$CKDIR/refusals" "$c1" > /dev/null
    check_match "a sandbox that is not there" "ERROR 5 " "$(cat "$WORKDIR/grpc.err")"
    grpc checkpointp "$pod" "$WORKDIR" "$c1" > /dev/null
    check_match "a directory that is not one of the checkpoint directory" "ERROR 3 .*checkpoint directory" "$(cat "$WORKDIR/grpc.err")"
    grpc checkpointp "$pod" "$CKDIR/nothere" "$c1" > /dev/null
    check_match "a directory that is not there" "ERROR 5 " "$(cat "$WORKDIR/grpc.err")"
    echo x > "$CKDIR/refusals/taken"
    grpc checkpointp "$pod" "$CKDIR/refusals" "$c1" > /dev/null
    check_match "a directory with something in it" "ERROR 3 .*not empty" "$(cat "$WORKDIR/grpc.err")"
    check "no container was paused: main goes on" 1 "$(wait_logged "$(logged)" 1 && echo 1 || echo 0)"
}

@test "CheckpointPod: the pod is checkpointed at one instant and goes on" {
    need_state pod
    need_state c1
    need_state c2
    mkdir "$CKDIR/pod1"
    grpc checkpointp "$pod" "$CKDIR/pod1" "$c1" "$c2" > /dev/null
    check "checkpointp" 0 $?
    check "the archives and the manifest" "0.tar 1.tar pod.json" "$(ls "$CKDIR/pod1" | tr '\n' ' ' | sed 's/ $//')"
    check "the files are the owner's alone" "600" "$(stat -c %a "$CKDIR/pod1/0.tar")"
    # (a tar as it is, the kubelet's checkpoint spec reads it so: tar itself reads
    # zstd too, so the bytes are looked at)
    check "an archive is a plain tar" "ustar" "$(plain_tar "$CKDIR/pod1/0.tar")"
    cc checkpoint --export="$CKDIR/c1.tar" "$c1" > /dev/null
    check "CheckpointContainer" 0 $?
    check "its archive is a plain tar" "ustar" "$(plain_tar "$CKDIR/c1.tar")"
    check "and has the checkpoint" "config.dump" "$(tar -tf "$CKDIR/c1.tar" | grep -x config.dump)"
    check "the manifest names the pod" "web" "$(json "$CKDIR/pod1/pod.json" 'd["sandbox"]["name"]')"
    check "its annotations" "hi" "$(json "$CKDIR/pod1/pod.json" 'd["sandbox"]["annotations"]["note"]')"
    check "its labels" "web" "$(json "$CKDIR/pod1/pod.json" 'd["labels"]["app"]')"
    check "its hostname" "webhost" "$(json "$CKDIR/pod1/pod.json" 'd["hostname"]')"
    check "its containers" "main side" "$(json "$CKDIR/pod1/pod.json" '" ".join(c["meta"]["name"] for c in d["containers"])')"
    check "the labels of a container" "1" "$(json "$CKDIR/pod1/pod.json" 'd["containers"][0]["labels"]["l"]')"
    check "both run on" 2 "$(cc ps | grep -c Running)"
    a=$(cc exec -s "$c1" cat /tmp/n)
    wait_logged "$(logged)" 2
    b=$(cc exec -s "$c1" cat /tmp/n)
    check "main counts again" 1 "$(test "$b" != "$a" && echo 1 || echo 0)"
    # the directory is not empty any more
    grpc checkpointp "$pod" "$CKDIR/pod1" "$c1" > /dev/null
    check_match "a second checkpoint in it is refused" "ERROR 3 .*not empty" "$(cat "$WORKDIR/grpc.err")"
    echo "$(cc exec -s "$c1" cat /tmp/n)" > "$WORKDIR/at_checkpoint"
}

@test "RestorePod refuses what is not the checkpoint, and makes nothing" {
    before=$(cc pods -q | wc -l)
    grpc restorep "$CKDIR/nothere" "$WORKDIR/pod.json" "$WORKDIR/main.json" "$WORKDIR/side.json" > /dev/null
    check_match "a directory that is not there" "ERROR 5 " "$(cat "$WORKDIR/grpc.err")"
    grpc restorep "$WORKDIR" "$WORKDIR/pod.json" "$WORKDIR/main.json" "$WORKDIR/side.json" > /dev/null
    check_match "a directory that is not the checkpoint directory's" "ERROR 3 .*checkpoint directory" "$(cat "$WORKDIR/grpc.err")"
    grpc restorep "$CKDIR/pod1" "$WORKDIR/pod.json" "$WORKDIR/main.json" > /dev/null
    check_match "a container of the checkpoint without a config" "ERROR 3 .*side" "$(cat "$WORKDIR/grpc.err")"
    sed 's/"main"/"other"/' "$WORKDIR/main.json" > "$WORKDIR/other.json"
    grpc restorep "$CKDIR/pod1" "$WORKDIR/pod.json" "$WORKDIR/other.json" "$WORKDIR/side.json" > /dev/null
    check_match "a container that is not in the checkpoint" "ERROR 3 .*other" "$(cat "$WORKDIR/grpc.err")"
    sed 's/i=0;/i=1;/' "$WORKDIR/main.json" > "$WORKDIR/changed.json"
    grpc restorep "$CKDIR/pod1" "$WORKDIR/pod.json" "$WORKDIR/changed.json" "$WORKDIR/side.json" > /dev/null
    check_match "a command that is not the one that ran" "ERROR 3 .*command" "$(cat "$WORKDIR/grpc.err")"
    check "no sandbox was made" "$before" "$(cc pods -q | wc -l)"
}

@test "RestorePod: a new sandbox, the containers created, then started by the kubelet" {
    need_state pod
    need_state c1
    need_state c2
    need_state at_checkpoint
    cc stopp "$pod" > /dev/null
    check "stopp" 0 $?
    cc rmp "$pod" > /dev/null
    check "rmp" 0 $?
    sed 's/"u1"/"u2"/' "$WORKDIR/pod.json" > "$WORKDIR/pod2.json"
    grpc restorep "$CKDIR/pod1" "$WORKDIR/pod2.json" "$WORKDIR/main.json" "$WORKDIR/side.json" > "$WORKDIR/restored.json"
    check "restorep" 0 $?
    newpod=$(json "$WORKDIR/restored.json" 'd["pod_sandbox_id"]')
    r1=$(json "$WORKDIR/restored.json" 'd["restored_containers"]["main"]')
    r2=$(json "$WORKDIR/restored.json" 'd["restored_containers"]["side"]')
    check "a new sandbox, ready" SANDBOX_READY "$(cc inspectp "$newpod" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["state"])')"
    check "with the labels of the request" "web" "$(cc inspectp "$newpod" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["labels"]["app"])')"
    check "the containers are created" 2 "$(cc ps -a | grep -c Created)"
    check "none runs" 0 "$(cc ps | grep -c Running)"
    check "main is the one of the checkpoint" "1" "$(cc inspect "$r1" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["labels"]["l"])')"
    before=$(logged "$at_checkpoint")
    cc start "$r1" > /dev/null
    check "start main" 0 $?
    cc start "$r2" > /dev/null
    check "start side" 0 $?
    check "both run" 2 "$(cc ps | grep -c Running)"
    check "the start restored main" true "$($SH inspect "$r1" --format '{{.State.Restored}}')"
    check "the start restored side" true "$($SH inspect "$r2" --format '{{.State.Restored}}')"
    # the process goes on from where it was checkpointed (not from 1), in
    # its memory and in the files of its root file system
    at=$at_checkpoint
    wait_logged "${before:-0}" 1 "$at_checkpoint"
    n=$(cc exec -s "$r1" cat /tmp/n 2> /dev/null)
    test "${n:-0}" -gt "$at"
    check "main counts on from the checkpoint ($at, then $n)" 0 $?
    m=$(cc exec -s "$r2" cat /tmp/m)
    test "$m" -gt 1000
    check "side counts on ($m)" 0 $?
    cc stopp "$newpod" > /dev/null
    cc rmp "$newpod" > /dev/null
    check "the restored sandbox is removed" 0 "$(cc pods -q | wc -l)"
}

@test "CreateContainer with the archive of a checkpoint for its image restores the container when it starts" {
    cat > "$WORKDIR/pod3.json" <<JSON
{"metadata": {"name": "solo", "namespace": "default", "uid": "u3", "attempt": 0}, "log_directory": "$WORKDIR/logs"}
JSON
    sed 's/"u3"/"u4"/' "$WORKDIR/pod3.json" > "$WORKDIR/pod4.json"
    pod3=$(cc runp "$WORKDIR/pod3.json")
    check "runp" 0 $?
    ctr=$(cc create "$pod3" "$WORKDIR/main.json" "$WORKDIR/pod3.json")
    before=$(logged)
    cc start "$ctr" > /dev/null
    wait_logged "${before:-0}" 5
    cc checkpoint --export="$CKDIR/main.tar" "$ctr" > /dev/null
    check "the container is checkpointed into the directory of the frontend" 0 $?
    at=$(cc exec -s "$ctr" cat /tmp/n)
    cc stopp "$pod3" > /dev/null
    cc rmp "$pod3" > /dev/null
    pod4=$(cc runp "$WORKDIR/pod4.json")
    # the same config, the archive for its image
    sed "s#\"image\": {\"image\": \"$IMAGE\"}#\"image\": {\"image\": \"$CKDIR/main.tar\"}#" "$WORKDIR/main.json" > "$WORKDIR/main-restore.json"
    r=$(cc create "$pod4" "$WORKDIR/main-restore.json" "$WORKDIR/pod4.json")
    st=$?
    [ "$st" = 0 ] || cat "$WORKDIR/crictl.err" >&2
    check "a container is created from the archive" 0 $st
    check "it is created, not running" 1 "$(cc ps -a | grep -c Created)"
    check "its image is the container's own" "$IMAGE" "$(cc inspect "$r" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["image"]["image"])')"
    before=$(logged "$at")
    cc start "$r" > /dev/null
    check "start" 0 $?
    check "the start restored it" true "$($SH inspect "$r" --format '{{.State.Restored}}')"
    wait_logged "${before:-0}" 1 "$at"
    n=$(cc exec -s "$r" cat /tmp/n)
    test "${n:-0}" -gt "$at"
    check "it counts on from the checkpoint ($at, then $n)" 0 $?
    # a config that is not the one that ran is refused
    sed 's/"sh", "-c"/"sh", "-ce"/' "$WORKDIR/main-restore.json" > "$WORKDIR/main-other.json"
    cc create "$pod4" "$WORKDIR/main-other.json" "$WORKDIR/pod4.json" > /dev/null
    check "a command that is not the one that ran" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "names what differs" "command" "$(cat "$WORKDIR/crictl.err")"
    cc stopp "$pod4" > /dev/null
    cc rmp "$pod4" > /dev/null
}

# checkpoint_image ARCHIVE: the id of an OCI image whose one layer is the
# archive ARCHIVE, with the annotation of CRI-O's checkpoint images, pulled
# from an OCI layout (the image `buildah` makes in the Kubernetes documents)
checkpoint_image () {
    rm -rf "$WORKDIR/ckpt-oci"
    python3 -I - "$1" "$WORKDIR/ckpt-oci" <<'PY'
import hashlib, json, os, platform, sys
src, out = sys.argv[1:]
os.makedirs(out + "/blobs/sha256")
def blob(data, media):
    d = "sha256:" + hashlib.sha256(data).hexdigest()
    with open(out + "/blobs/sha256/" + d[7:], "wb") as f:
        f.write(data)
    return {"mediaType": media, "digest": d, "size": len(data)}
with open(src, "rb") as f:
    layer = blob(f.read(), "application/vnd.oci.image.layer.v1.tar")
arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine(), platform.machine())
config = blob(json.dumps({"architecture": arch, "os": "linux", "config": {},
                          "rootfs": {"type": "layers", "diff_ids": [layer["digest"]]}}).encode(),
              "application/vnd.oci.image.config.v1+json")
manifest = blob(json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                            "config": config, "layers": [layer],
                            "annotations": {"io.kubernetes.cri-o.annotations.checkpoint.name": "main"}}).encode(),
                "application/vnd.oci.image.manifest.v1+json")
manifest["annotations"] = {"org.opencontainers.image.ref.name": "ckpt"}
with open(out + "/index.json", "w") as f:
    json.dump({"schemaVersion": 2, "manifests": [manifest]}, f)
with open(out + "/oci-layout", "w") as f:
    json.dump({"imageLayoutVersion": "1.0.0"}, f)
PY
    $SH image pull "oci:$WORKDIR/ckpt-oci:ckpt" 2>&1
}

@test "CreateContainer with a checkpoint image restores the container its layer is the archive of" {
    cat > "$WORKDIR/pod7.json" <<JSON
{"metadata": {"name": "imaged", "namespace": "default", "uid": "u7", "attempt": 0}, "log_directory": "$WORKDIR/logs"}
JSON
    sed 's/"u7"/"u8"/' "$WORKDIR/pod7.json" > "$WORKDIR/pod8.json"
    pod7=$(cc runp "$WORKDIR/pod7.json")
    check "runp" 0 $?
    ctr=$(cc create "$pod7" "$WORKDIR/main.json" "$WORKDIR/pod7.json")
    before=$(logged)
    cc start "$ctr" > /dev/null
    wait_logged "${before:-0}" 5
    cc checkpoint --export="$CKDIR/imaged.tar" "$ctr" > /dev/null
    check "checkpoint" 0 $?
    at=$(cc exec -s "$ctr" cat /tmp/n)
    cc stopp "$pod7" > /dev/null
    cc rmp "$pod7" > /dev/null
    img=$(checkpoint_image "$CKDIR/imaged.tar")
    check "the checkpoint image is pulled" 0 $?
    rm "$CKDIR/imaged.tar"
    pod8=$(cc runp "$WORKDIR/pod8.json")
    files=$(ls -A "$CKDIR" | wc -l)
    sed "s#\"image\": {\"image\": \"$IMAGE\"}#\"image\": {\"image\": \"$img\"}#" "$WORKDIR/main.json" > "$WORKDIR/main-image.json"
    r=$(cc create "$pod8" "$WORKDIR/main-image.json" "$WORKDIR/pod8.json")
    st=$?
    [ "$st" = 0 ] || cat "$WORKDIR/crictl.err" >&2
    check "a container is created from the checkpoint image" 0 $st
    check "its image is the container's own" "$IMAGE" "$(cc inspect "$r" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["image"]["image"])')"
    check "no file is left in the checkpoint directory" "$files" "$(ls -A "$CKDIR" | wc -l)"
    before=$(logged "$at")
    cc start "$r" > /dev/null
    check "start" 0 $?
    check "the start restored it" true "$($SH inspect "$r" --format '{{.State.Restored}}')"
    wait_logged "${before:-0}" 1 "$at"
    n=$(cc exec -s "$r" cat /tmp/n)
    test "${n:-0}" -gt "$at"
    check "it counts on from the checkpoint ($at, then $n)" 0 $?
    cc stopp "$pod8" > /dev/null
    cc rmp "$pod8" > /dev/null
    $SH rmi "$img" > /dev/null
    check "the container that read the image is gone (its image is removed)" 0 $?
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

# held_start: the engine of the file and a frontend on it again
held_start () {
    e2e_start_daemon
    "$BIN/velarx-cri" --config "$XDG_CONFIG_HOME/velarx/cri.toml" --socket "$CRISOCK" --engine-socket "$ESOCK" --pod-network= \
        --checkpoint-dir "$CKDIR" >> "$WORKDIR/cri.log" 2>&1 3>&- &
    CRI_PID=$!
    echo "$CRI_PID" > "$WORKDIR/cri.pid"
    e2e_wait_path_of "$CRISOCK" "$CRI_PID" 60 && test -S "$CRISOCK"
}

@test "a container created from an archive keeps the namespaces of its sandbox: the engine is killed before its start" {
    local pod5 pod6 ctr r gone at n engine
    CRI_PID=$(cat "$WORKDIR/cri.pid")
    cat > "$WORKDIR/pod5.json" <<JSON
{"metadata": {"name": "held", "namespace": "default", "uid": "u5", "attempt": 0}, "log_directory": "$WORKDIR/logs"}
JSON
    sed 's/"u5"/"u6"/' "$WORKDIR/pod5.json" > "$WORKDIR/pod6.json"
    pod5=$(cc runp "$WORKDIR/pod5.json")
    check "runp" 0 $?
    ctr=$(cc create "$pod5" "$WORKDIR/main.json" "$WORKDIR/pod5.json")
    before=$(logged)
    cc start "$ctr" > /dev/null
    wait_logged "${before:-0}" 5
    cc checkpoint --export="$CKDIR/held.tar" "$ctr" > /dev/null
    check "checkpoint" 0 $?
    at=$(cc exec -s "$ctr" cat /tmp/n)
    echo "$at" > "$WORKDIR/held_at"
    cc stopp "$pod5" > /dev/null
    cc rmp "$pod5" > /dev/null
    pod6=$(cc runp "$WORKDIR/pod6.json")
    sed "s#\"image\": {\"image\": \"$IMAGE\"}#\"image\": {\"image\": \"$CKDIR/held.tar\"}#" "$WORKDIR/main.json" > "$WORKDIR/main-held.json"

    r=$(cc create "$pod6" "$WORKDIR/main-held.json" "$WORKDIR/pod6.json")
    check "create" 0 $?
    engine=$(cat "$WORKDIR/daemon.pid")
    kill -KILL "$engine"
    gone_with_frontend "$engine"
    held_start
    check "the engine and the frontend are back" 0 $?
    check "the sandbox is ready" SANDBOX_READY "$(cc inspectp "$pod6" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["state"])')"
    check "the container is still to be started" 1 "$(cc ps -a | grep -c Created)"
    before=$(logged "$at")
    cc start "$r" > /dev/null
    st=$?
    [ "$st" = 0 ] || cat "$WORKDIR/crictl.err" >&2
    check "start" 0 $st
    check "the start restored it" true "$($SH inspect "$r" --format '{{.State.Restored}}')"
    wait_logged "${before:-0}" 1 "$at"
    n=$(cc exec -s "$r" cat /tmp/n)
    test "${n:-0}" -gt "$at"
    check "it counts on from the checkpoint ($at, then $n)" 0 $?
    check "in the network of the sandbox" 1 "$(cc exec -s "$r" ip -o -4 addr | grep -c ' eth0 ')"
    # (one that is removed without a start leaves no monitor)
    cc stop -t 0 "$r" > /dev/null
    cc rm "$r" > /dev/null
    gone=$(cc create "$pod6" "$WORKDIR/main-held.json" "$WORKDIR/pod6.json")
    check "create another" 0 $?
    check "a monitor keeps the namespaces" 1 "$(pgrep -cf "^velarx-monitor: ${gone:0:12} ")"
    cc rm "$gone" > /dev/null
    check "rm before the start" 0 $?
    check "and ends with its container" 0 "$(pgrep -cf "^velarx-monitor: ${gone:0:12} ")"
    cc stopp "$pod6" > /dev/null
    check "stopp" 0 $?
    cc rmp "$pod6" > /dev/null
    check "no pod is left" "" "$(cc pods -q)"
}

@test "a restore that failed keeps the monitor that holds the namespaces of the sandbox" {
    local pod7 r images engine
    CRI_PID=$(cat "$WORKDIR/cri.pid")
    sed 's/"u5"/"u7"/' "$WORKDIR/pod5.json" > "$WORKDIR/pod7.json"
    pod7=$(cc runp "$WORKDIR/pod7.json")
    check "runp" 0 $?
    r=$(cc create "$pod7" "$WORKDIR/main-held.json" "$WORKDIR/pod7.json")
    check "create" 0 $?
    # (CRIU cannot read what it is to restore)
    images=$(find "$WORKDIR" -type d -path "*$r*/checkpoint" | head -1)
    [ -n "$images" ] && [ -f "$images/core-1.img" ]
    check "the images are there to break" 0 $?
    [ -z "$images" ] || : > "$images/core-1.img"
    cc start "$r" > /dev/null
    check "the start fails" 1 $(( $? != 0 ? 1 : 0 ))
    check "the monitor that holds the namespaces is still there" 1 "$(pgrep -cf "^velarx-monitor: ${r:0:12} ")"
    engine=$(cat "$WORKDIR/daemon.pid")
    kill -KILL "$engine"
    gone_with_frontend "$engine"
    held_start
    check "the engine and the frontend are back" 0 $?
    check "the sandbox is ready" SANDBOX_READY "$(cc inspectp "$pod7" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["state"])')"
    check "a monitor keeps the namespaces still" 1 "$(pgrep -cf "^velarx-monitor: ${r:0:12} ")"
    cc stopp "$pod7" > /dev/null
    check "stopp" 0 $?
    cc rmp "$pod7" > /dev/null
    check "no pod is left" "" "$(cc pods -q)"
}

@test "an engine killed while a restore waits to start its monitor leaves the sandbox ready" {
    local pod8 r mon n engine held_at
    need_state held_at
    CRI_PID=$(cat "$WORKDIR/cri.pid")
    sed 's/"u5"/"u8"/' "$WORKDIR/pod5.json" > "$WORKDIR/pod8.json"
    pod8=$(cc runp "$WORKDIR/pod8.json")
    check "runp" 0 $?
    r=$(cc create "$pod8" "$WORKDIR/main-held.json" "$WORKDIR/pod8.json")
    check "create" 0 $?
    mon=$(find "$WORKDIR" -type d -path "*/mon/${r:0:12}" | head -1)
    test -d "$mon/hold"
    check "the holding monitor has a directory of its own" 0 $?
    # The engine starts the monitor of the restore once the monitor of the
    # last run of the directory is gone: one that is there (this one, with
    # the lock of its identity) keeps the engine before the launch.
    e2e_hold_lock "$mon/monitor.lock" posix
    engine=$(cat "$WORKDIR/daemon.pid")
    local waiting="^$engine [0-9]+ monitor wait $(e2e_re "$(realpath "$mon")")\$" before
    before=$(grep -cE "$waiting" "$VELARX_TRACE_FILE" || true)
    cc start "$r" > /dev/null 2>&1 3>&- &
    # (the engine waits for the end of the process that has the lock of the
    # monitor of the last run, by a descriptor of it: its trace point says
    # it is at the barrier)
    e2e_wait_line "$VELARX_TRACE_FILE" "$waiting" 60 $(( before + 1 ))
    check "the start is waiting for the lock of the monitor that holds" 0 $?
    kill -KILL "$engine"
    e2e_wait_exit "$engine"
    e2e_release_lock
    gone_with_frontend "$engine"
    held_start
    check "the engine and the frontend are back" 0 $?
    check "the sandbox is ready" SANDBOX_READY "$(cc inspectp "$pod8" | python3 -I -c 'import sys, json; print(json.load(sys.stdin)["status"]["state"])')"
    check "the container is still to be started" 1 "$(cc ps -a | grep -c Created)"
    check "the monitor keeps the namespaces" 1 "$(pgrep -cf "^velarx-monitor: ${r:0:12} ")"
    before=$(logged "$held_at")
    cc start "$r" > /dev/null
    check "start" 0 $?
    check "the start restored it" true "$($SH inspect "$r" --format '{{.State.Restored}}')"
    wait_logged "${before:-0}" 1 "$held_at"
    n=$(cc exec -s "$r" cat /tmp/n)
    test "${n:-0}" -gt "$held_at"
    check "it counts on from the checkpoint ($held_at, then $n)" 0 $?
    check "in the network of the sandbox" 1 "$(cc exec -s "$r" ip -o -4 addr | grep -c ' eth0 ')"
    check "only the monitor of the container is left" 1 "$(pgrep -cf "^velarx-monitor: ${r:0:12} ")"
    test ! -e "$mon/hold"
    check "and the directory of the holding monitor" 0 $?
    cc stopp "$pod8" > /dev/null
    check "stopp" 0 $?
    cc rmp "$pod8" > /dev/null
    check "no pod is left" "" "$(cc pods -q)"
}
