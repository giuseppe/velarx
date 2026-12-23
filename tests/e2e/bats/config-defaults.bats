# SPDX-License-Identifier: Apache-2.0
# The defaults of the containers in the configuration (`[containers]
# default_ulimits` and the like, `[engine] stop_timeout`...): what a container
# gets when its command or its API request says nothing, and that an option
# wins.  The rules of each key are unit tests of
# crates/core/src/services/container/defaults.rs.
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/config-defaults.bats   # as a user, or as root

load helpers
load run_lib

setup_file () {
    run_setup_file
}

teardown_file () {
    run_teardown_file
}

run_ () { sh_ container run --rm --network none "$@" 2>&1; }

@test "the limits, the sysctls and the size of /dev/shm" {
    show='ulimit -Sn; ulimit -Hn; ulimit -c; cat /proc/sys/net/ipv4/ip_default_ttl /proc/sys/kernel/msgmax; df -k /dev/shm | tail -n 1 | tr -s " " | cut -d " " -f 2'
    before=$(run_ "$IMAGE" sh -c "$show")
    sh_ container create --name old --network none "$IMAGE" sh -c "$show" > /dev/null
    events_daemon '[containers]
default_ulimits = ["nofile=1000:1100", "core=0"]
default_sysctls = ["net.ipv4.ip_default_ttl=99", "kernel.msgmax=9000"]
shm_size = "1m"'
    check "the defaults" "1000 1100 0 99 9000 1024" "$(run_ "$IMAGE" sh -c "$show" | xargs)"
    check "the options win, each over its own" "900 900 0 98 9000 2048" "$(run_ --ulimit nofile=900 \
        --sysctl net.ipv4.ip_default_ttl=98 --shm-size 2m "$IMAGE" sh -c "$show" | xargs)"
    check "a container made before keeps what it has" "$(xargs <<< "$before")" \
        "$(sh_ container start -a old 2>&1 | xargs)"
    out=$(sh_ container run --rm --network none --ipc host "$IMAGE" cat /proc/sys/kernel/msgmax 2>&1)
    check "a shared namespace is left alone" "$(cat /proc/sys/kernel/msgmax)" "$out"
    sh_ pod create --name defpod > /dev/null
    check "a pod sets them for its members" "99 9000 1024" "$(sh_ container run --rm --pod defpod "$IMAGE" \
        sh -c "$show" 2>&1 | tail -n 3 | xargs)"
    sh_ pod rm -f defpod > /dev/null
    # (a pod whose members share no IPC namespace)
    held_pod noipc '"share_ipc": false' || e2e_die "a pod without a shared IPC namespace: $HELD_ANSWER"
    sh_ pod rm -f noipc > /dev/null
    held_pod noipc2 '"share_ipc": false' '"sysctls": {"kernel.shmmax": "65536"}'
    check_match "the sysctl that is refused is the one asked for" "the sysctl .kernel.shmmax" "$HELD_ANSWER"
    if [ -x "$BIN/velarx-api" ]; then
        curl -s --unix-socket "$SOCK" -H 'Content-Type: application/json' \
            -d "{\"image\": \"$IMAGE\", \"name\": \"rest\", \"netns\": {\"nsmode\": \"none\"}}" \
            http://d/v5.0.0/libpod/containers/create > "$WORKDIR/rest.json"
        check "the REST API: the same defaults, which its inspect shows" "1048576 RLIMIT_NOFILE 1000 1100" \
            "$(curl -s --unix-socket "$SOCK" http://d/v5.0.0/libpod/containers/rest/json | python3 -I -c '
import json, sys
h = json.load(sys.stdin)["HostConfig"]
u = [u for u in h["Ulimits"] if "NOFILE" in u["Name"].upper()][0]
print(h["ShmSize"], "RLIMIT_NOFILE", u["Soft"], u["Hard"])')"
        sh_ container rm -f rest > /dev/null
    fi
    sh_ container rm -f old > /dev/null
    events_daemon ""
}

@test "a default that cannot be read stops the engine, with its key" {
    cp "$CONFIG" "$CONFIG.bad"
    printf '%s\n' '[containers]' 'default_ulimits = ["nofile"]' >> "$CONFIG.bad"
    out=$("$BIN/velarx" --config "$CONFIG.bad" varlink 2>&1)
    check_match "the key is named" '\[containers\] default_ulimits: ' "$out"
}

@test "the capabilities" {
    bounding='grep CapBnd /proc/self/status | cut -f 2'
    all=$(run_ --privileged "$IMAGE" sh -c "$bounding")
    events_daemon '[containers]
default_capabilities = ["CHOWN", "CAP_KILL"]'
    check "the default set" 0000000000000021 "$(run_ "$IMAGE" sh -c "$bounding")"
    check "--cap-add and --cap-drop start from it" 0000000000040001 \
        "$(run_ --cap-add SYS_CHROOT --cap-drop KILL "$IMAGE" sh -c "$bounding")"
    check "--cap-drop all" 0000000000040000 \
        "$(run_ --cap-add SYS_CHROOT --cap-drop all "$IMAGE" sh -c "$bounding")"
    sh_ container create --name kept --network none "$IMAGE" sh -c "$bounding" > /dev/null
    # (the bounding set of the engine: what a privileged container has)
    check_match "a mask" '^[0-9a-f]{16}$' "$all"
    [ "$all" != 0000000000000021 ] || e2e_die "the engine has no more than the default set"
    check "a privileged container has every capability" "$all" \
        "$(run_ --privileged "$IMAGE" sh -c "$bounding")"
    events_daemon ""
    check "a container keeps the set it was made with" 0000000000000021 "$(sh_ container start -a kept 2>&1)"
    sh_ container rm -f kept > /dev/null
}
