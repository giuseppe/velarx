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

@test "the variables, the time zone and the umask" {
    [ -e /usr/share/zoneinfo/Asia/Tokyo ] || skip "no zone files"
    printf 'FROM %s\nENV FROM_IMAGE=image\n' "$IMAGE" > "$WORKDIR/Containerfile.env"
    sh_ image build -t localhost/defenv -f "$WORKDIR/Containerfile.env" "$WORKDIR" > "$WORKDIR/build.log" 2>&1
    events_daemon '[containers]
env = ["FROM_IMAGE=conf", "FROM_FLAG=conf", "FROM_CONF=conf", "http_proxy=http://conf.invalid", "XDG_DATA_H*"]
tz = "Asia/Tokyo"
umask = "0027"'
    show='echo $FROM_IMAGE $FROM_FLAG $FROM_CONF; date +%z; umask'
    check "under the image and the options" "image flag conf +0900 0027" \
        "$(run_ -e FROM_FLAG=flag localhost/defenv sh -c "$show" | xargs)"
    check "--tz and --umask win" "image conf conf +0000 0022" \
        "$(run_ --tz UTC --umask 0022 localhost/defenv sh -c "$show" | xargs)"
    check "--unsetenv-all" "+0900 0027" "$(run_ --unsetenv-all localhost/defenv /bin/sh -c "PATH=/bin; $show" | xargs)"
    check "a name with a star: the variables of the engine" "$XDG_DATA_HOME" \
        "$(run_ localhost/defenv sh -c 'echo $XDG_DATA_HOME')"
    printf 'FROM localhost/defenv\nRUN echo "got: $FROM_IMAGE conf=$FROM_CONF $http_proxy $(date +%%z) $(umask)"\n' \
        > "$WORKDIR/Containerfile.run"
    build_ () {
        sh_ image build --no-cache -t localhost/defrun -f "$WORKDIR/Containerfile.run" "$@" "$WORKDIR" 2>&1 |
            sed -n 's/^got: //p'
    }
    check "a RUN step of a build has the proxy alone" "image conf= http://conf.invalid +0000 0022" \
        "$(build_ --http-proxy=false)"
    check "that of the command wins" "image conf= http://cli.invalid +0000 0022" \
        "$(http_proxy=http://cli.invalid build_)"
    check "and it is not in the image" 0 "$(sh_ image inspect localhost/defrun | grep -c invalid)"
    sh_ image rm -f localhost/defrun > /dev/null
    events_daemon '[containers]
tz = "No/Such_Zone"'
    check_match "a zone that is not there fails the create, not the engine" "invalid timezone .No/Such_Zone" \
        "$(run_ "$IMAGE" true)"
    events_daemon ""
    sh_ image rm -f localhost/defenv > /dev/null
}

@test "a container from a checkpoint has the variables it was made with, not those of today" {
    skip_unless_root
    command -v criu > /dev/null || skip "no criu"
    events_daemon '[containers]
env = ["OLD=made", "BOTH=made"]'
    # (a loop: the sleep that runs may end early in the restored container)
    sh_ container run -d --name ck --network none "$IMAGE" sh -c 'while :; do sleep 1; done' > /dev/null
    sh_ container checkpoint --export "$WORKDIR/ck.tar" ck > /dev/null
    check "checkpoint --export" exited "$(state_of ck)"
    events_daemon '[containers]
env = ["NEW=today", "BOTH=today"]'
    sh_ container restore --import "$WORKDIR/ck.tar" --name cki > /dev/null
    check "restore --import" running "$(state_of cki)"
    show='echo "$OLD $BOTH new=$NEW"'
    check "exec" "made made new=" "$(sh_ container exec cki sh -c "$show" 2>&1)"
    sh_ container restart -t 0 cki > /dev/null
    check "and after a start" "made made new=" "$(sh_ container exec cki sh -c "$show" 2>&1)"
    sh_ container rm -f -t 0 ck cki > /dev/null
    events_daemon ""
}

@test "the DNS settings" {
    events_daemon '[containers]
dns_servers = ["192.0.2.53"]
dns_searches = ["conf.test"]
dns_options = ["ndots:3"]'
    check "in the network of the host" "search conf.test
nameserver 192.0.2.53
options ndots:3" "$(sh_ container run --rm --network host "$IMAGE" cat /etc/resolv.conf 2>&1)"
    check "each option replaces its list" "search conf.test
nameserver 192.0.2.1
options ndots:3" "$(sh_ container run --rm --network host --dns 192.0.2.1 "$IMAGE" cat /etc/resolv.conf 2>&1)"
    check "a container with no network runs, with the file of its image" 0 \
        "$(run_ "$IMAGE" sh -c 'grep -c 192.0.2.53 /etc/resolv.conf 2> /dev/null || :' | grep -v '^0$' | wc -l)"
    sh_ pod create --name dnspod --network host --dns 192.0.2.7 > /dev/null
    check "a pod on that network, and what it leaves out" "search conf.test
nameserver 192.0.2.7
options ndots:3" "$(sh_ container run --rm --pod dnspod "$IMAGE" cat /etc/resolv.conf 2>&1)"
    sh_ pod rm -f -t 0 dnspod > /dev/null
    check_match "--dns is an address, and one line" "invalid DNS server" \
        "$(sh_ container run --rm --network host --dns $'fe80::1%x\nnameserver 192.0.2.9' "$IMAGE" true 2>&1)"
    check_match "that of a pod too" "invalid DNS server" \
        "$(sh_ pod create --name dnsbad --dns 192.0.2.300 2>&1)"
    sh_ container run -d --name donor --network host "$IMAGE" sleep 1000 > /dev/null
    check "one that joins another's network" yes \
        "$(sh_ container run --rm --network container:donor "$IMAGE" echo yes 2>&1)"
    sh_ container rm -f -t 0 donor > /dev/null
    events_daemon ""
}

@test "a container with default DNS settings goes from its checkpoint into a pod" {
    skip_unless_root
    command -v criu > /dev/null || skip "no criu"
    events_daemon '[containers]
dns_servers = ["192.0.2.53"]
dns_searches = ["conf.test"]'
    sh_ pod create --name ckpod --share ipc,uts > /dev/null
    sh_ container run -d --name dk --pod ckpod "$IMAGE" sh -c 'while :; do sleep 1; done' > /dev/null
    sh_ container checkpoint --export "$WORKDIR/dk.tar" dk > /dev/null
    check "checkpoint --export" exited "$(state_of dk)"
    sh_ pod create --name netpod > /dev/null
    sh_ pod start netpod > /dev/null
    sh_ container restore --import "$WORKDIR/dk.tar" --pod netpod --name dki > /dev/null
    check "restore --import --pod" running "$(state_of dki)"
    sh_ pod rm -f -t 0 ckpod netpod > /dev/null
    events_daemon ""
}

# engine_conf LINE...: the lines added to the [engine] table, the engine
# restarted on it
engine_conf () {
    stop_daemon
    [ -e "$CONFIG.orig" ] || cp "$CONFIG" "$CONFIG.orig"
    awk -v lines="$(printf '%s\n' "$@")" '{ print } /^\[engine\]$/ { print lines }' "$CONFIG.orig" > "$CONFIG"
    start_daemon
}

@test "the timeout of a stop, the pull policy and the tries of a pull" {
    engine_conf 'stop_timeout = 3' 'pull_policy = "never"' 'retry = 1' 'retry_delay = "10ms"'
    sh_ container create --name st --network none "$IMAGE" true > /dev/null
    sh_ container create --name st0 --stop-timeout 0 --network none "$IMAGE" true > /dev/null
    check "stop_timeout, and --stop-timeout over it" "3 0" \
        "$(sh_ container inspect --format '{{.Config.StopTimeout}}' st st0 | xargs)"
    sh_ container rm -f st st0 > /dev/null
    missing=$E2E_REGISTRY/no-such-image-of-the-defaults
    check_match "pull_policy = never" "image not known" "$(run_ "$missing" true)"
    check_match "--pull wins" "Trying to pull" "$(run_ --pull missing "$missing" true)"
    # a registry that refuses the connection is tried again
    out=$(sh_ image pull 127.0.0.1:1/x/y 2>&1)
    check_match "retry and retry_delay" 'retrying in 10ms \.\.\. \(1/1\)' "$out"
    out=$(sh_ image pull --retry 2 --retry-delay 20ms 127.0.0.1:1/x/y 2>&1)
    check_match "--retry and --retry-delay win" 'retrying in 20ms \.\.\. \(2/2\)' "$out"
    printf 'FROM 127.0.0.1:1/x/y\n' > "$WORKDIR/Containerfile.retry"
    out=$(sh_ image build --tls-verify=false -f "$WORKDIR/Containerfile.retry" "$WORKDIR" 2>&1)
    check_match "a build too" 'retrying in 10ms \.\.\. \(1/1\)' "$out"
    engine_conf 'pull_policy = "newer"' 'retry = 1'
    out=$(sh_ image build --tls-verify=false -f "$WORKDIR/Containerfile.retry" "$WORKDIR" 2>&1)
    check_match "which waits 2 s unless it is told" 'retrying in 2s \.\.\. \(1/1\)' "$out"
    check "a policy that finds the image" yes "$(run_ "$IMAGE" echo yes)"
    events_daemon ""
}
