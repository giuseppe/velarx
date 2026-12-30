# SPDX-License-Identifier: Apache-2.0
# The options of run, create, exec, update, logs and stats that podman has and
# velarx got for parity: each has its effect in the container (or the
# refusal podman's runtime gives), through a daemon of its own.  Run it as an
# ordinary user for the rootless daemon, or as root (the cgroup tests need it).

load helpers
load run_lib

setup_file () {
    run_setup_file
}

teardown_file () {
    run_teardown_file
}

teardown () {
    # (the mounts and loop devices of a test that failed half way)
    if [ -n "${FS_CLEANUP:-}" ]; then
        eval "$FS_CLEANUP"
    fi
    # (the scheduler a test changed for the whole host, back even when it
    # failed)
    if [ -n "${SCHED_RESTORE:-}" ]; then
        echo "$SCHED_RESTORE" > /sys/block/nullb0/queue/scheduler
    fi
    run_test_teardown
}

# ID of a container
id_of () { sh_ container inspect -f '{{.Id}}' "$1"; }
# a field of the OCI spec of the bundle of a container
spec_of () {
    python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' \
        "$XDG_DATA_HOME/velarx/bundles/$(id_of "$1")/config.json" "$2"
}

@test "-h is the hostname, --help is the help" {
    check "run -h" "myhost" "$(sh_ container run --rm -h myhost "$IMAGE" hostname 2>&1)"
    check "run -hNAME" "glued" "$(sh_ container run --rm -hglued "$IMAGE" hostname 2>&1)"
    out=$(sh_ container run --help 2>&1)
    check "run --help" 0 $?
    check_match "run --help is the help" "^Usage:" "$out"
    check_match "and shows -h" "-h, --hostname" "$out"
    check_match "create --help is the help" "^Usage:" "$(sh_ container create --help 2>&1)"
    sh_ container create --name hn -h created "$IMAGE" hostname > /dev/null
    check "create -h" "created" "$(sh_ container inspect -f '{{.Config.Hostname}}' hn)"
    sh_ container rm hn > /dev/null
    sh_ pod create --name hp -h podhost > /dev/null
    check "pod create -h" "podhost" "$(sh_ container run --rm --pod hp "$IMAGE" hostname 2>&1)"
    check_match "pod create --help" "^Usage:" "$(sh_ pod create --help 2>&1)"
    sh_ pod rm -t 0 -f hp > /dev/null
}

@test "-f is --filter of start, stop, restart, pause, unpause" {
    for n in a1 a2 b1; do
        sh_ container run -d --name "f$n" -l "grp=${n%[0-9]}" --network none "$IMAGE" sleep 300 > /dev/null
    done
    out=$(sh_ container stop -t 0 -f label=grp=a 2>&1)
    check "stop -f prints the two" 2 "$(echo "$out" | wc -l)"
    check "the match stopped" exited "$(state_of fa1)"
    check "the others did not" running "$(state_of fb1)"
    out=$(sh_ container start --all -f label=grp=a 2>&1)
    check "start -f prints the two" 2 "$(echo "$out" | wc -l)"
    check "and started them" running "$(state_of fa1)"
    sh_ container restart -t 0 -f label=grp=b > /dev/null 2>&1
    check "restart -f" 0 $?
    sh_ container pause -f label=grp=a > /dev/null 2>&1
    check "pause -f" paused "$(state_of fa2)"
    check "pause -f leaves the others" running "$(state_of fb1)"
    sh_ container unpause -f label=grp=a > /dev/null 2>&1
    check "unpause -f" running "$(state_of fa2)"
    sh_ container rm -f -t 0 fa1 fa2 fb1 > /dev/null
}

@test "--hosts-file" {
    printf '10.9.8.7 base.test\n' > "$WORKDIR/hosts.base"
    out=$(sh_ container run --rm --hosts-file "$WORKDIR/hosts.base" "$IMAGE" cat /etc/hosts 2>&1)
    check_match "a base file" "^10.9.8.7[[:space:]]+base.test" "$out"
    check_match "the container's own entry is there too" "^127.0.0.1[[:space:]]+localhost" "$out"
    out=$(sh_ container run --rm --hosts-file none "$IMAGE" cat /etc/hosts 2>&1)
    check "none: no base entry" 0 "$(echo "$out" | grep -c base.test)"
    # the hosts file of the image is the base
    printf '10.1.2.3 inimage.test\n' > "$WORKDIR/ctx.hosts"
    mkdir -p "$WORKDIR/hctx"
    cp "$WORKDIR/ctx.hosts" "$WORKDIR/hctx/hosts"
    printf 'FROM %s\nCOPY hosts /etc/hosts\n' "$IMAGE" > "$WORKDIR/hctx/Containerfile"
    sh_ image build -q -t localhost/e2e-hosts:1 "$WORKDIR/hctx" > /dev/null 2>&1
    check "build the image with an /etc/hosts" 0 $?
    out=$(sh_ container run --rm --hosts-file image localhost/e2e-hosts:1 cat /etc/hosts 2>&1)
    check_match "image: the hosts file of the image" "^10.1.2.3[[:space:]]+inimage.test" "$out"
    out=$(sh_ container run --rm localhost/e2e-hosts:1 cat /etc/hosts 2>&1)
    check "the default is not the image's" 0 "$(echo "$out" | grep -c inimage.test)"
    sh_ rmi localhost/e2e-hosts:1 > /dev/null 2>&1
    out=$(cd "$WORKDIR" && sh_ container run --rm --hosts-file hosts.base "$IMAGE" cat /etc/hosts 2>&1)
    check_match "a relative path is the caller's, as podman's" "^10.9.8.7[[:space:]]+base.test" "$out"
    out=$(sh_ container run --rm --hosts-file "$WORKDIR/nosuch" "$IMAGE" true 2>&1)
    check_match "a file that is not there" "not a file" "$out"

}

@test "--hostuser" {
    # a user of the host that the image does not know (root's own entry is
    # the image's)
    sh_ container run --rm "$IMAGE" cat /etc/passwd > "$WORKDIR/image.passwd"
    me=$(awk -F: 'NR == FNR { known[$1] = 1; next } !($1 in known) && $3 > 0 && $3 < 60000 { print $1; exit }' \
        "$WORKDIR/image.passwd" /etc/passwd)
    [ -n "$me" ] || skip "every user of the host is known to the image"
    uid=$(id -u "$me"); gid=$(id -g "$me")
    out=$(sh_ container run --rm --hostuser "$me" "$IMAGE" sh -c "grep '^$me:' /etc/passwd" 2>&1)
    check_match "--hostuser: the entry of the host's user" "^$me:\\*:$uid:$gid:" "$out"
    out=$(sh_ container run --rm --hostuser "$uid" --user "$me" "$IMAGE" id -u 2>&1)
    check "--user is a host user" "$uid" "$out"
    out=$(sh_ container run --rm --hostuser nosuchuser9 "$IMAGE" true 2>&1)
    check "an unknown host user" 126 $?
    check_match "is named" "nosuchuser9" "$out"
}

@test "--chrootdirs" {
    out=$(sh_ container run --rm --chrootdirs /chroot,/other "$IMAGE" sh -c 'cat /chroot/etc/hostname /other/etc/hosts | wc -l; test "$(cat /chroot/etc/hostname)" = "$(hostname)" && echo same; ls /chroot/etc' 2>&1)
    check_match "--chrootdirs: the files are below the directories" "same" "$out"
    check_match "and resolv.conf" "resolv.conf" "$out"
    out=$(sh_ container run --rm --chrootdirs ../x "$IMAGE" true 2>&1)
    check "a relative directory is refused" 125 $?
}

@test "-a attaches some of the streams" {
    out=$(sh_ container run --rm -a stdout "$IMAGE" sh -c 'echo out; echo err >&2' 2> /dev/null)
    check "-a stdout shows the output" "out" "$out"
    out=$(sh_ container run --rm -a stdout "$IMAGE" sh -c 'echo out; echo err >&2' 2>&1 > /dev/null)
    check "-a stdout does not show the errors" "" "$out"
    out=$(sh_ container run --rm -a stderr "$IMAGE" sh -c 'echo out; echo err >&2' 2>&1)
    check "-a stderr shows the errors only" "err" "$out"
    out=$(sh_ container run --rm -a STDOUT -a stderr "$IMAGE" sh -c 'echo out; echo err >&2' 2>&1 | sort)
    check "both" "err
out" "$out"
    sh_ container run --rm -a stdout "$IMAGE" sh -c 'exit 7' > /dev/null 2>&1
    check "the exit status" 7 $?
    out=$(sh_ container run --rm -a bogus "$IMAGE" true 2>&1)
    check "an unknown stream" 125 $?
    check_match "is named as podman does" 'invalid stream "bogus" for --attach - must be one of stdin, stdout, or stderr' "$out"
    out=$(sh_ container create -a stdout "$IMAGE" true 2>&1)
    check "create -a is refused" 125 $?
    check_match "and says what to do" "start --attach" "$out"
}

@test "exec: --preserve-fds, --preserve-fd, --cidfile, --no-session" {
    sh_ container run -d --name px --network none "$IMAGE" sleep 300 > /dev/null
    echo from-three > "$WORKDIR/fd3"
    echo from-five > "$WORKDIR/fd5"
    out=$("$SH" container exec --preserve-fds 1 px sh -c 'cat <&3' 3< "$WORKDIR/fd3" 2>&1)
    check "--preserve-fds 1: the descriptor 3" "from-three" "$out"
    out=$("$SH" container exec --preserve-fds 3 px sh -c 'cat <&3; cat <&5' 3< "$WORKDIR/fd3" 4< /dev/null 5< "$WORKDIR/fd5" 2>&1)
    check "--preserve-fds 3: the numbers are kept" "from-three
from-five" "$out"
    out=$("$SH" container exec --preserve-fd 5 px sh -c 'cat <&5; test -e /proc/self/fd/4 && echo four; test -e /proc/self/fd/3' 5< "$WORKDIR/fd5" 3< "$WORKDIR/fd3" 2>&1)
    check_match "--preserve-fd 5: the descriptor" "^from-five" "$out"
    check "the hole stays closed" 0 "$(echo "$out" | grep -c four)"
    out=$("$SH" container exec --preserve-fd 3,5 px sh -c 'cat <&3; cat <&5' 3< "$WORKDIR/fd3" 5< "$WORKDIR/fd5" 2>&1)
    check "a list" "from-three
from-five" "$out"
    out=$("$SH" container exec px sh -c 'test -e /proc/self/fd/3 && echo open' 3< "$WORKDIR/fd3" 2>&1)
    check "no option: the descriptor does not pass" "" "$out"
    out=$(sh_ container exec --preserve-fds 1 px true 2>&1 3<&-)
    check "a descriptor that is not open" 125 $?
    check_match "is refused as podman does" "file descriptor 3 is not available - the preserve-fds option requires that file descriptors must be passed" "$out"
    out=$("$SH" container exec --preserve-fds 3 px true 2>&1 3< /dev/null 4<&- 5<&-)
    check_match "none of velarx's own descriptors stands in for the caller's" "file descriptor 4 is not available" "$out"
    out=$("$SH" container exec --preserve-fds 1 --preserve-fd 3 px true 2>&1 3< /dev/null)
    check_match "both options" "cannot specify both --preserve-fds and --preserve-fd" "$out"
    out=$("$SH" container exec -d --preserve-fds 1 px true 2>&1 3< /dev/null)
    check "a detached command" 125 $?
    "$SH" container exec --preserve-fds 1 px sh -c 'exit 9' 3< /dev/null
    check "the exit status" 9 $?

    id_of px > "$WORKDIR/px.cid"
    out=$(sh_ container exec --cidfile "$WORKDIR/px.cid" echo by-cidfile 2>&1)
    check "--cidfile names the container, the arguments are the command" "by-cidfile" "$out"
    out=$(sh_ container exec --cidfile "$WORKDIR/nosuch.cid" echo x 2>&1)
    check "a cidfile that is not there" 125 $?
    check_match "says podman's words" "reading CIDFile" "$out"

    out=$(sh_ container exec --no-session px sh -c 'echo out; echo err >&2; exit 4' 2>&1)
    check "--no-session: the exit status" 4 $?
    check "--no-session: the output" "out
err" "$(echo "$out" | sort -r)"
    check "no exec session was kept" "" "$(sh_ container inspect -f '{{.ExecIDs}}' px | tr -d '[]')"
    sh_ container rm -f -t 0 px > /dev/null
}

@test "update: --env, --unsetenv, and the flags that are gone with cgroup v1" {
    sh_ container run -d --name ux -e KEEP=1 -e DROP=2 -e CHANGE=old --network none "$IMAGE" sleep 300 > /dev/null
    out=$(sh_ container update --env CHANGE=new --env ADDED=3 --unsetenv DROP ux 2>&1)
    check "update prints the ID" "$(id_of ux)" "$out"
    env_now=$(sh_ container inspect -f '{{range .Config.Env}}{{.}}
{{end}}' ux)
    check_match "inspect shows the new variable" "^ADDED=3$" "$env_now"
    check_match "and the changed one" "^CHANGE=new$" "$env_now"
    check "and not the unset one" 0 "$(echo "$env_now" | grep -c '^DROP=')"
    check "the running process keeps its environment" "old" "$(sh_ container exec ux sh -c 'echo $CHANGE')"
    sh_ container restart -t 0 ux > /dev/null
    check "the next start has the new environment" "KEEP=1 CHANGE=new ADDED=3 DROP=" \
        "$(sh_ container exec ux sh -c 'echo KEEP=$KEEP CHANGE=$CHANGE ADDED=$ADDED DROP=$DROP')"
    for flag in "--memory-swappiness 30" "--cpu-rt-runtime 1000" "--cpu-rt-period 1000"; do
        # shellcheck disable=SC2086
        out=$(sh_ container update $flag ux 2>&1)
        check "update ${flag%% *} is an unknown flag" 125 $?
        check_match "and says so" "(unknown flag: |unexpected argument ')${flag%% *}" "$out"
    done
    sh_ container rm -f -t 0 ux > /dev/null
}

@test "--memory-swappiness and --cpu-rt-* are gone, --blkio-weight-device, --rdt-class" {
    for flag in --memory-swappiness=30 --memory-swappiness=-1 --cpu-rt-period=10000 --cpu-rt-runtime=1000; do
        out=$(sh_ container run --rm "$flag" "$IMAGE" true 2>&1)
        check "run $flag is an unknown flag" 125 $?
        check_match "and says so" "(unknown flag: |unexpected argument ')${flag%%=*}" "$out"
    done

    out=$(sh_ container run --rm --blkio-weight-device /dev/null:100 "$IMAGE" true 2>&1)
    check "a device that is no block device" 125 $?
    check_match "is named" "/dev/null: not a block device" "$out"
    out=$(sh_ container run --rm --blkio-weight-device /dev/sda "$IMAGE" true 2>&1)
    check_match "no weight" "invalid weight device" "$out"

    if [ -d /sys/fs/resctrl/info ] && mkdir -p /sys/fs/resctrl/gold 2> /dev/null; then
        sh_ container create --name rdt --rdt-class gold "$IMAGE" true > /dev/null
        check "--rdt-class: the class of service is in the spec" "{'closID': 'gold'}" "$(spec_of rdt "d['linux']['intelRdt']")"
        sh_ container rm rdt > /dev/null
        rmdir /sys/fs/resctrl/gold
    else
        out=$(sh_ container create --name rdt --rdt-class gold "$IMAGE" true 2>&1)
        check_match "--rdt-class: a host without resctrl says so" "resctrl file system, which is not mounted" "$out"
    fi
    out=$(sh_ container create --name rdtpath --rdt-class ../../../etc "$IMAGE" true 2>&1)
    check_match "--rdt-class: a path is no class" "not the name of a group" "$out"
    sh_ container create --name rdt "$IMAGE" true > /dev/null
    check "and only there" "None" "$(spec_of rdt "d['linux'].get('intelRdt')")"
    sh_ container rm rdt > /dev/null
}

@test "--seccomp-policy" {
    python3 -I - "$WORKDIR" "$IMAGE" << 'EOT'
import json, os, sys
work, image = sys.argv[1:3]
profile = {"defaultAction": "SCMP_ACT_ALLOW", "syscalls": [
    {"names": ["mkdir", "mkdirat"], "action": "SCMP_ACT_ERRNO", "errnoRet": 1}]}
os.makedirs(work + "/sctx", exist_ok=True)
open(work + "/sctx/Containerfile", "w").write(
    "FROM %s\nLABEL io.containers.seccomp.profile='%s'\n" % (image, json.dumps(profile, separators=(",", ":"))))
EOT
    sh_ image build -q -t localhost/e2e-seccomp:1 "$WORKDIR/sctx" > /dev/null 2>&1
    check "build an image with a seccomp profile" 0 $?
    out=$(sh_ container run --rm --seccomp-policy image localhost/e2e-seccomp:1 mkdir /made 2>&1)
    check "image: the profile of the label forbids mkdir" 1 $?
    check_match "with the profile's errno" "Operation not permitted" "$out"
    sh_ container run --rm --seccomp-policy default localhost/e2e-seccomp:1 mkdir /made > /dev/null 2>&1
    check "default: the label is not used" 0 $?
    sh_ container run --rm localhost/e2e-seccomp:1 mkdir /made > /dev/null 2>&1
    check "and neither without the option" 0 $?
    out=$(sh_ container run --rm --seccomp-policy image "$IMAGE" true 2>&1)
    check "image: an image without the label" 125 $?
    check_match "is refused as podman does" "no seccomp policy defined by image" "$out"
    out=$(sh_ container run --rm --seccomp-policy bogus "$IMAGE" true 2>&1)
    check_match "a policy that does not exist" 'invalid seccomp policy "bogus"' "$out"
    sh_ rmi localhost/e2e-seccomp:1 > /dev/null 2>&1
    # the label is the profile itself: not a file of the engine, not unconfined
    for label in unconfined /etc/passwd; do
        printf 'FROM %s\nLABEL io.containers.seccomp.profile=%s\n' "$IMAGE" "$label" > "$WORKDIR/sctx/Containerfile"
        sh_ image build -q -t localhost/e2e-seccomp:2 "$WORKDIR/sctx" > /dev/null 2>&1
        out=$(sh_ container run --rm --seccomp-policy image localhost/e2e-seccomp:2 true 2>&1)
        check "image: the label $label" 125 $?
        check_match "is not a profile" "not a JSON profile" "$out"
    done
    sh_ rmi localhost/e2e-seccomp:2 > /dev/null 2>&1
}

@test "logs --color, stats --interval --no-reset --no-trunc" {
    sh_ container run -d --name lc1 --network none "$IMAGE" sh -c 'echo one; echo two' > /dev/null
    sh_ container run -d --name lc2 --network none "$IMAGE" sh -c 'echo three' > /dev/null
    sh_ container wait lc1 lc2 > /dev/null
    esc=$(printf '\033')
    out=$(sh_ container logs --color lc1)
    check "one container is in the first color" "${esc}[37mone${esc}[0m
${esc}[37mtwo${esc}[0m" "$out"
    out=$(sh_ container logs --color -n lc1 lc2 | sort)
    check "each container has a color of its own, with its name" "${esc}[31mlc2 three${esc}[0m
${esc}[37mlc1 one${esc}[0m
${esc}[37mlc1 two${esc}[0m" "$out"
    check "without --color there is none" "one
two" "$(sh_ container logs lc1)"
    sh_ container rm -t 0 -f lc1 lc2 > /dev/null

    sh_ container run -d --name st --network none "$IMAGE" sleep 300 > /dev/null
    full=$(id_of st)
    out=$(sh_ container stats --no-stream --no-trunc st 2>&1)
    check_match "--no-trunc: the whole ID" "$full" "$out"
    out=$(sh_ container stats --no-stream st 2>&1)
    check "the ID is cut by default" 0 "$(echo "$out" | grep -c "$full")"
    out=$(timeout 4 "$SH" container stats --interval 1 st 2>&1)
    check_match "streaming: the screen is cleared" "${esc}\\[2J" "$out"
    out=$(timeout 5 "$SH" container stats --interval 1 --no-reset st 2>&1)
    check "--no-reset: it is not" 0 "$(echo "$out" | grep -c "${esc}\\[2J")"
    check_match "and the reports go on" "MEM USAGE / LIMIT" "$out"
    check "every second, not every five: several reports" 1 "$(( $(echo "$out" | grep -c "MEM USAGE / LIMIT") >= 2 ))"
    sh_ container rm -f -t 0 st > /dev/null
}

@test "--format: podman's fields of stats, ps, inspect --size, images, networks, volumes, secrets" {
    sh_ container run -d --name ff --label a=b --expose 9000-9002 --network none "$IMAGE" sleep 300 > /dev/null
    full=$(id_of ff)
    out=$(sh_ stats --no-stream --format '{{.Name}} {{.ContainerID}} {{.CPUPerc}} {{.PIDS}} {{.ContainerStats.Name}}' ff)
    check_match "stats: podman's fields" "^ff $full [0-9.]+% [0-9]+ ff$" "$out"
    out=$(sh_ stats --no-stream --format '{{.MemUsage}}|{{.MemUsageBytes}}|{{.NetIO}}|{{.BlockIO}}|{{.UpTime}}|{{.AVGCPU}}' ff)
    check_match "stats: the sizes, the CPU time and the average" "^[0-9.]+[kMG]?B / [0-9.]+[kMG]?B\|[0-9.]+[KMG]?i?B / [0-9.]+[KMG]?iB\|[^|]+ / [^|]+\|[^|]+ / [^|]+\|[0-9.]+(ns|µs|ms|s)\|[0-9.]+%$" "$out"
    out=$(sh_ stats --no-stream --format json ff)
    check "stats --format json: podman's keys" "avg_cpu block_io cpu_percent cpu_time id mem_percent mem_usage name net_io pids" \
        "$(echo "$out" | python3 -I -c 'import json, sys; print(" ".join(sorted(json.load(sys.stdin)[0])))')"
    check "ps: the labels are a text" 'b a=b "a=b"' "$(sh_ ps --filter name=ff --format '{{.Label "a"}} {{.Labels}} {{json .Labels}}')"
    check "ps: the exposed ports" "9000-9002/tcp map[9000:[tcp] 9001:[tcp] 9002:[tcp]]" \
        "$(sh_ ps --filter name=ff --format '{{.Ports}} {{.ExposedPorts}}')"
    check_match "ps --size: .Size" "^[0-9.]+[kMG]?B \(virtual [0-9.]+[kMG]?B\)$" "$(sh_ ps --size --filter name=ff --format '{{.Size}}')"
    check "inspect: no sizes without --size" "<nil> 0" "$(sh_ container inspect --format '{{.SizeRw}} {{.SizeRootFs}}' ff)"
    out=$(sh_ container inspect --size --format '{{.SizeRw}} {{.SizeRootFs}}' ff)
    check_match "inspect --size: the sizes, the image's in SizeRootFs" "^[0-9]+ [1-9][0-9]+$" "$out"
    check_match "inspect: the command line that made it" "run -d --name ff" "$(sh_ inspect --format '{{.Config.CreateCommand}}' ff)"
    check "inspect: podman's HostConfig keys" "0 0 false []" \
        "$(sh_ inspect --format '{{.HostConfig.CpuPeriod}} {{.HostConfig.MemorySwappiness}} {{.HostConfig.OomKillDisable}} {{.HostConfig.Devices}}' ff)"
    check "images: podman's fields" "false false" "$(sh_ images --format '{{.IsDangling}} {{.IsReadOnly}}' "$IMAGE")"
    check_match "images: .CreatedTime" "^[0-9-]+ [0-9:]+ \+0000 UTC$" "$(sh_ images --format '{{.CreatedTime}}' "$IMAGE")"
    check "image inspect: no check is a nil pointer" "<nil>" "$(sh_ image inspect --format '{{.HealthCheck}}' "$IMAGE")"
    sh_ network create ffn > /dev/null
    check "network ls: podman's fields" "true false []" \
        "$(sh_ network ls --filter name=ffn --format '{{.DNSEnabled}} {{.IPv6Enabled}} {{.Routes}}')"
    check "network inspect: .Network" "ffn" "$(sh_ network inspect --format '{{.Network.Name}}' ffn)"
    sh_ volume create ffv > /dev/null
    check "volume ls: podman's fields" "map[] 0 ffv" \
        "$(sh_ volume ls --filter name=ffv --format '{{.Status}} {{.Timeout}} {{.InspectVolumeData.Name}}')"
    printf x | sh_ secret create ffs - > /dev/null
    out=$(sh_ secret inspect --pretty ffs)
    check_match "secret inspect --pretty" "^ID: +[0-9a-f]+
Name: +ffs
Driver: +file
Created at: +[0-9-]+ [0-9:.]+ [+-][0-9]{4} " "$out"
    check "template functions of Go" "[ ff ] f true 1 2 a+b" \
        "$(sh_ ps --filter name=ff --format '[{{pad .Names 1 1}}] {{slice .Names 0 1}} {{lt 1 2}} {{print 1 2}} {{urlquery "a b"}}')"
    run "$SH" image diff --format yaml "$IMAGE"
    check "image diff --format: json only" "125 Error: only supported value for '--format' is 'json'" "$status $output"
    check_match "image diff --format json" '"added"' "$(sh_ image diff --format json "$IMAGE")"
    sh_ secret rm ffs > /dev/null
    sh_ volume rm ffv > /dev/null
    sh_ network rm ffn > /dev/null
    sh_ container rm -f -t 0 ff > /dev/null
}

@test "options taken for podman's sake: --disable-content-trust, exists --external; --decryption-key is refused" {
    out=$(sh_ container run --rm --disable-content-trust "$IMAGE" echo ok 2>&1)
    check "--disable-content-trust has no effect" "ok" "$out"
    out=$(sh_ container run --rm --decryption-key key.pem "$IMAGE" true 2>&1)
    check "--decryption-key is refused" 125 $?
    check_match "and says why" "velarx pulls no encrypted image" "$out"
    out=$(sh_ container create --init-ctr once "$IMAGE" true 2>&1)
    check "--init-ctr needs a pod" 125 $?
    check_match "and says so" "must specify pod value with init-ctr" "$out"
    sh_ container create --name ex "$IMAGE" true > /dev/null
    sh_ container exists --external ex
    check "exists --external" 0 $?
    sh_ container exists --external nosuch
    check "exists --external of nothing" 1 $?
    sh_ container rm ex > /dev/null
}

@test "root: --blkio-weight-device sets the weight of the device" {
    skip_unless_root
    # (the weights of the devices are the bfq scheduler's: the null_blk test
    # device gets it for the test, and its own back in the teardown)
    dev=/dev/nullb0
    [ -b "$dev" ] || skip "no $dev"
    skip_unless_host_changes "the I/O scheduler of $dev"
    old=$(sed -n 's/.*\[\(.*\)\].*/\1/p' /sys/block/nullb0/queue/scheduler)
    SCHED_RESTORE=${old:-none}
    echo bfq > /sys/block/nullb0/queue/scheduler 2> /dev/null || skip "no bfq scheduler"
    sh_ container run -d --name bw --blkio-weight-device "$dev:300" --network none "$IMAGE" sleep 300 > /dev/null 2>&1
    rc=$?
    cg=$(awk -F: '{ print $3 }' "/proc/$(inspect_of bw pid)/cgroup" 2> /dev/null)
    w=$(cat "/sys/fs/cgroup$cg/io.bfq.weight" 2> /dev/null)
    sh_ container rm -f -t 0 bw > /dev/null 2>&1
    check "run with a weight for $dev" 0 $rc
    mm=$(stat -c '%t %T' "$dev" | awk '{ printf "%d:%d", strtonum("0x" $1), strtonum("0x" $2) }')
    check_match "the cgroup has the weight of the device" "^$mm 300$" "$w"
}

@test "named and anonymous volumes are mounted nosuid and nodev, as podman's" {
    sh_ volume create hv > /dev/null
    opts () { sh_ container run --rm "$@" "$IMAGE" sh -c 'while read -r _ _ _ _ mp o _; do [ "$mp" = /data ] && echo "$o"; done < /proc/self/mountinfo' 2>&1; }
    check_match "-v NAME:/data" "nosuid" "$(opts -v hv:/data)"
    check_match "-v NAME:/data: nodev" "nodev" "$(opts -v hv:/data)"
    check_match "--mount type=volume" "nosuid,nodev|nodev,nosuid|nosuid.*nodev" "$(opts --mount type=volume,source=hv,destination=/data)"
    check_match "anonymous volume" "nosuid.*nodev|nodev.*nosuid" "$(opts -v /data)"
    out=$(opts -v hv:/data:suid,dev)
    check "suid,dev ask for them" 0 "$(echo "$out" | grep -c 'nosuid\|nodev')"
    mkdir -p "$WORKDIR/bindsrc"
    check "a bind mount keeps what its host file system has" 0 "$(opts -v "$WORKDIR/bindsrc:/data" | grep -c nodev)"
    sh_ volume rm hv > /dev/null
}

@test "-v with a nested destination listed after its parent's child: the child is visible, as podman's" {
    mkdir -p "$WORKDIR/nest-top/a" "$WORKDIR/nest-sub"
    echo top > "$WORKDIR/nest-top/in-top"
    echo sub > "$WORKDIR/nest-sub/in-sub"
    chmod -R a+rX "$WORKDIR/nest-top" "$WORKDIR/nest-sub"
    e2e_label_for_containers "$WORKDIR/nest-top"
    e2e_label_for_containers "$WORKDIR/nest-sub"
    ls_ () { sh_ container run --rm "$@" "$IMAGE" sh -c 'ls /data /data/a' 2>&1; }
    # (the child first, the parent after it: the mounts are made shallow
    # first, so the parent does not cover the child)
    out=$(ls_ -v "$WORKDIR/nest-sub:/data/a" -v "$WORKDIR/nest-top:/data")
    check_match "the child is visible" "in-sub" "$out"
    check_match "the parent is visible" "in-top" "$out"
    out=$(ls_ -v "$WORKDIR/nest-top:/data" -v "$WORKDIR/nest-sub:/data/a")
    check_match "the same, parent first" "in-sub" "$out"
    # (and the spec lists the parent first, whatever the order of the options)
    id=$(sh_ container create -v "$WORKDIR/nest-sub:/data/a" -v "$WORKDIR/nest-top:/data" "$IMAGE" true)
    check "the parent is before the child in the spec" ok "$(spec_of "$id" '"ok" if [m["destination"] for m in d["mounts"]].index("/data") < [m["destination"] for m in d["mounts"]].index("/data/a") else "no"')"
    sh_ container rm "$id" > /dev/null
}

@test "rootless --network host: /sys/kernel is masked; --privileged binds no ptmx and no console" {
    skip_if_root
    # (what the runtime masks with is empty or cannot be read: either way nothing is listed)
    check "nothing is listed in /sys/kernel" 0 "$(sh_ container run --rm --network host "$IMAGE" sh -c 'ls -A /sys/kernel 2> /dev/null | wc -l' 2>&1)"
    check "unmask does not put it back" 0 "$(sh_ container run --rm --network host --security-opt unmask=/sys/kernel "$IMAGE" sh -c 'ls -A /sys/kernel 2> /dev/null | wc -l' 2>&1)"
    check "a privileged one has it" "yes" "$(sh_ container run --rm --network host --privileged "$IMAGE" sh -c 'test -n "$(ls -A /sys/kernel)" && echo yes' 2>&1)"
    check "a privileged one gets the host's /sys, writable" "rw" "$(sh_ container run --rm --network host --privileged "$IMAGE" sh -c 'awk "\$5 == \"/sys\" { split(\$6, o, \",\"); print o[1] }" /proc/self/mountinfo' 2>&1)"
    check "the host ptmx is not bound" "pts/ptmx" "$(sh_ container run --rm --privileged "$IMAGE" readlink /dev/ptmx 2>&1)"
    check "no virtual console" 0 "$(sh_ container run --rm --privileged "$IMAGE" sh -c 'ls /dev/tty[0-9]* 2> /dev/null | wc -l' 2>&1)"
}

@test "--security-opt label=nested and --network slirp4netns are refused by name" {
    out=$(sh_ container run --rm --security-opt label=nested "$IMAGE" true 2>&1)
    check "label=nested" 125 $?
    check_match "label=nested says what" "label=nested is not supported" "$out"
    for mode in slirp4netns slirp4netns:allow_host_loopback=true; do
        out=$(sh_ container run --rm --network "$mode" "$IMAGE" true 2>&1)
        check "--network $mode" 125 $?
        check_match "and says to use pasta" "slirp4netns is not supported: use pasta" "$out"
    done
}

@test "--restart is checked, --mount type=devpts works, export prints nothing, top shows the host ids and Go's times" {
    for bad in foo alwasy unless_stopped always:3 on-failure:abc on-failure:-1; do
        sh_ container create --restart "$bad" "$IMAGE" true > /dev/null 2>&1
        check "--restart $bad is refused" 125 $?
    done
    out=$(sh_ container create --name rs --restart on-failure:3 "$IMAGE" true 2>&1)
    check "on-failure:3" 0 $?
    check "recorded" "on-failure 3" "$(sh_ container inspect -f '{{.HostConfig.RestartPolicy.Name}} {{.HostConfig.RestartPolicy.MaximumRetryCount}}' rs)"
    sh_ container rm rs > /dev/null
    check "--restart never is no" "no" "$(sh_ container create --name rn --restart never "$IMAGE" true > /dev/null; sh_ container inspect -f '{{.HostConfig.RestartPolicy.Name}}' rn; sh_ container rm rn > /dev/null)"
    out=$(sh_ container run --rm --mount type=devpts,destination=/dev/pts2,ptmxmode=666 "$IMAGE" sh -c 'grep -c " /dev/pts2 .* - devpts " /proc/self/mountinfo' 2>&1)
    check "a devpts mount" 1 "$out"
    out=$(sh_ container run --rm "$IMAGE" sh -c 'm=$(awk "\$1 <= 5 && 5 < \$1 + \$3 { print \"mapped\" }" /proc/self/gid_map); o=$(grep " /dev/pts .* - devpts " /proc/self/mountinfo); case "$o" in *,gid=*) echo "gid5-$m" ;; *) echo "nogid5-$m" ;; esac' 2>&1)
    case "$out" in
    gid5-mapped | nogid5-) ;;
    *) echo "FAIL /dev/pts has gid=5 where the namespace maps it, and only there: $out" >&2; exit 1 ;;
    esac
    sh_ container run -d --name ex1 "$IMAGE" sleep 300 > /dev/null
    sh_ container export ex1 > "$WORKDIR/ex1.tar" 2> "$WORKDIR/ex1.err"
    check "export: the archive" 0 $?
    check "export: nothing on stderr" "" "$(cat "$WORKDIR/ex1.err")"
    check_match "export: a tar" "bin/" "$(tar tf "$WORKDIR/ex1.tar" | head -50)"
    sh_ container export -o "$WORKDIR/ex2.tar" ex1 2> "$WORKDIR/ex2.err"
    check "export -o: nothing on stderr" "" "$(cat "$WORKDIR/ex2.err")"
    out=$(sh_ container top ex1 user huser group hgroup etime time 2>&1)
    check_match "top: titles" "^USER[[:space:]]+HUSER[[:space:]]+GROUP[[:space:]]+HGROUP[[:space:]]+ELAPSED[[:space:]]+TIME" "$out"
    row=$(echo "$out" | sed -n 2p)
    # (psgo names the host id by the passwd file of the container: the
    # user of a rootless engine has no name there, root has)
    if [ "$(id -u)" = 0 ]; then want=root; else want=$(id -u); fi
    check "top: the host user of root is the user of the engine" "$want" "$(echo "$row" | awk '{print $2}')"
    check_match "top: Go's elapsed time" "[0-9]+(\.[0-9]+)?(ms|s|m[0-9.]+s)" "$(echo "$row" | awk '{print $5}')"
    sh_ container rm -f -t 0 ex1 > /dev/null
}

@test "logs --since and --until take podman's date forms" {
    sh_ container run --name lg "$IMAGE" echo logged > /dev/null
    check "--since a date" "logged" "$(sh_ container logs --since 2020-01-01 lg)"
    check "--since a date and time" "logged" "$(sh_ container logs --since 2020-01-01T10:00:00 lg)"
    check "--since a date with a zone" "logged" "$(sh_ container logs --since 2020-01-01+01:00 lg)"
    check "--until a date in the future" "logged" "$(sh_ container logs --until 2200-01-01 lg)"
    check "--until a date in the past" "" "$(sh_ container logs --until 2020-01-01 lg)"
    sh_ container rm lg > /dev/null
}

@test "--memory alone allows as much swap as memory, the default pids limit is 2048" {
    out=$(sh_ container run --rm --memory 3m "$IMAGE" cat /sys/fs/cgroup/memory.swap.max 2>&1)
    [ "$out" != "max" ] || {
        echo "FAIL --memory alone leaves swap unlimited: $out" >&2
        exit 1
    }
    case "$out" in *"No such file"*) skip "no memory controller for this user" ;; esac
    check "swap = memory (podman's)" 3145728 "$out"
    check "--memory-swap still wins" 6291456 "$(sh_ container run --rm --memory 3m --memory-swap 9m "$IMAGE" cat /sys/fs/cgroup/memory.swap.max 2>&1)"
    out=$(sh_ container run --rm "$IMAGE" cat /sys/fs/cgroup/pids.max 2>&1)
    case "$out" in *"No such file"*) skip "no pids controller for this user" ;; esac
    check "the default pids limit" 2048 "$out"
    check "--pids-limit=-1 is unlimited" max "$(sh_ container run --rm --pids-limit=-1 "$IMAGE" cat /sys/fs/cgroup/pids.max 2>&1)"
    check "--pids-limit=77" 77 "$(sh_ container run --rm --pids-limit=77 "$IMAGE" cat /sys/fs/cgroup/pids.max 2>&1)"
    sh_ container create --name pl "$IMAGE" true > /dev/null
    check "inspect shows the default" 2048 "$(sh_ container inspect -f '{{.HostConfig.PidsLimit}}' pl)"
    sh_ container rm pl > /dev/null
    out=$(sh_ container run --rm --cgroups=disabled "$IMAGE" true 2>&1)
    check "--cgroups=disabled has no default limit to refuse" 0 $?
}

@test "inspect: capabilities, labels, ulimits, annotations and the cgroup manager of what runs" {
    sh_ container create --name ins --rm --init "$IMAGE" sleep 300 > /dev/null
    check_match "EffectiveCaps" "CAP_CHOWN" "$(sh_ container inspect -f '{{.EffectiveCaps}}' ins)"
    check_match "BoundingCaps" "CAP_KILL" "$(sh_ container inspect -f '{{.BoundingCaps}}' ins)"
    caps=$(sh_ container inspect -f '{{json .EffectiveCaps}}' ins)
    check "the capabilities are sorted, as podman's" "$caps" "$(echo "$caps" | python3 -I -c 'import json, sys; print(json.dumps(sorted(json.load(sys.stdin)), separators=(",", ":")))')"
    check_match "Ulimits" "RLIMIT_NOFILE" "$(sh_ container inspect -f '{{json .HostConfig.Ulimits}}' ins)"
    check_match "the annotations podman records" '"io.podman.annotations.autoremove":"TRUE"' \
        "$(sh_ container inspect -f '{{json .Config.Annotations}}' ins)"
    check_match "and init" '"io.podman.annotations.init":"TRUE"' "$(sh_ container inspect -f '{{json .Config.Annotations}}' ins)"
    sh_ container rm -f -t 0 ins > /dev/null
    sh_ container create --name ins2 --cap-drop ALL --security-opt label=disable "$IMAGE" true > /dev/null
    check "no capability: EffectiveCaps" "[]" "$(sh_ container inspect -f '{{.EffectiveCaps}}' ins2)"
    check "SecurityOpt shows the label option (podman's)" "[label=disable]" "$(sh_ container inspect -f '{{.HostConfig.SecurityOpt}}' ins2)"
    check_match "and the annotation" '"io.podman.annotations.label":"disable"' "$(sh_ container inspect -f '{{json .Config.Annotations}}' ins2)"
    sh_ container rm ins2 > /dev/null
    sh_ container run -d --name ins3 "$IMAGE" sleep 300 > /dev/null
    cg=$(cat "/proc/$(inspect_of ins3 pid)/cgroup")
    mgr=$(sh_ container inspect -f '{{.HostConfig.CgroupManager}}' ins3)
    case "$cg" in
    *.scope*) check "in a systemd scope: the cgroup manager" systemd "$mgr" ;;
    *) check "not in a scope: the cgroup manager" cgroupfs "$mgr" ;;
    esac
    if command -v selinuxenabled > /dev/null && selinuxenabled; then
        want=$(sh_ container exec ins3 cat /proc/1/attr/current | tr -d '\0')
        check "ProcessLabel is the label of the process" "$want" "$(sh_ container inspect -f '{{.ProcessLabel}}' ins3)"
        check_match "MountLabel" "container_file_t" "$(sh_ container inspect -f '{{.MountLabel}}' ins3)"
    fi
    sh_ container rm -f -t 0 ins3 > /dev/null
}

@test "--cidfile goes with the container" {
    f=$WORKDIR/cid1
    sh_ container create --name cid --cidfile "$f" "$IMAGE" true > /dev/null
    check "the cidfile has the id" "$(id_of cid)" "$(cat "$f")"
    check_match "the annotation of podman" "io.podman.annotations.cid-file" "$(sh_ container inspect -f '{{json .Config.Annotations}}' cid)"
    check "inspect: ContainerIDFile" "$f" "$(sh_ container inspect -f '{{.HostConfig.ContainerIDFile}}' cid)"
    sh_ container rm cid > /dev/null
    check "rm removes the cidfile" "no" "$([ -e "$f" ] && echo yes || echo no)"
    sh_ container run --rm --cidfile "$f" "$IMAGE" true > /dev/null
    check "--rm removes it too" "no" "$([ -e "$f" ] && echo yes || echo no)"
    sh_ container create --name cid2 --cidfile "$f" "$IMAGE" true > /dev/null
    echo other > "$f"
    sh_ container rm cid2 > /dev/null
    check "rm removes it when it changed, as podman's" "no" "$([ -e "$f" ] && echo yes || echo no)"
    sh_ container create --cidfile "$f" "$WORKDIR/no/such/image" true > /dev/null 2>&1
    check "a failed create writes none" "no" "$([ -e "$f" ] && echo yes || echo no)"
}

@test "--add-host: host-gateway, several names, values are checked, it overrides the generated entries" {
    out=$(sh_ container run --rm --network none --add-host 'a;b:10.0.0.3' --add-host gw:host-gateway \
        --add-host host.containers.internal:10.1.1.1 "$IMAGE" cat /etc/hosts 2>&1)
    check_match "several names on one line" "^10\.0\.0\.3[[:space:]]+a b$" "$out"
    check_match "host-gateway is the address of the host" "^[0-9a-f.:]+[[:space:]]+gw$" "$out"
    check "host-gateway is not written as a word" 0 "$(echo "$out" | grep -c host-gateway)"
    first=$(echo "$out" | awk '$2 == "host.containers.internal" { print $1; exit }')
    check "an entry before the generated one wins" 10.1.1.1 "$first"
    out=$(sh_ container run --rm --network none --hostname hh --add-host hh:10.0.0.9 "$IMAGE" cat /etc/hosts 2>&1)
    check "a name given by --add-host is not on the loopback too" 0 "$(echo "$out" | grep -c '^127\.0\.0\.1.*hh')"
    for bad in bad:notanip baz=10.0.0.2 :1.1.1.1 x:; do
        out=$(sh_ container run --rm --network none --add-host "$bad" "$IMAGE" true 2>&1)
        check "--add-host $bad is refused" 125 $?
    done
    check_match "and says what" "invalid IP address in add-host" \
        "$(sh_ container run --rm --network none --add-host bad:notanip "$IMAGE" true 2>&1)"
}

@test "/etc/hosts: the host's /etc/hosts is the base, a pasta container has its own address and name" {
    hostline=$(grep -v '^[[:space:]]*#' /etc/hosts | grep -v '^[[:space:]]*$' | awk 'NF > 1 && $1 != "::1" { print; exit }')
    first=$(echo "$hostline" | awk '{ print $1 "\t" $2 }')
    out=$(sh_ container run --rm --network none "$IMAGE" cat /etc/hosts 2>&1)
    check "the first host entry is the first line" "$first" "$(echo "$out" | head -1 | awk '{ print $1 "\t" $2 }')"
    sh_ container run --rm --network none --read-only "$IMAGE" sh -c 'echo x >> /etc/hosts' > /dev/null 2>&1
    check "--read-only: /etc/hosts is read-only too (podman's)" 1 $?
    out=$(sh_ container run --rm --network none --name hnn --hostname hh "$IMAGE" cat /etc/hosts 2>&1)
    check_match "no network: the host name and the name on the loopback" "^127\.0\.0\.1[[:space:]]+(localhost )?.*hh hnn$|^127\.0\.0\.1[[:space:]]+hh hnn$" "$out"
    [ "$(id -u)" != 0 ] || return 0
    command -v pasta > /dev/null || return 0
    out=$(sh_ container run --rm --network pasta --name hnp --hostname hp "$IMAGE" cat /etc/hosts 2>&1)
    check_match "pasta: the name on the address of the container, not the loopback" "^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+[[:space:]]+hp hnp$" "$out"
    check "and not on the loopback" 0 "$(echo "$out" | grep -c '^127\.0\.0\.1.*hnp')"
}

@test "--network host: the hostname of the host, host.containers.internal, --dns and --dns-search" {
    check "the host's hostname" "$(cat /proc/sys/kernel/hostname)" "$(sh_ container run --rm --network host "$IMAGE" hostname 2>&1)"
    check "an explicit --hostname wins" "mine" "$(sh_ container run --rm --network host --hostname mine "$IMAGE" hostname 2>&1)"
    check_match "host.containers.internal is in /etc/hosts" "host.containers.internal" \
        "$(sh_ container run --rm --network host "$IMAGE" cat /etc/hosts 2>&1)"
    out=$(sh_ container run --rm --network host --dns 192.0.2.53 --dns-search corp.test --dns-option ndots:2 "$IMAGE" cat /etc/resolv.conf 2>&1)
    check "--dns reaches a host network container" "search corp.test
nameserver 192.0.2.53
options ndots:2" "$out"
    out=$(sh_ container run --rm --network host "$IMAGE" cat /etc/resolv.conf 2>&1)
    check "the host's resolv.conf is rebuilt, its comments are not copied (podman's)" 0 "$(echo "$out" | grep -c '^#')"
    check "with the host's servers" "$(grep -E '^[[:space:]]*nameserver' /etc/resolv.conf | awk '{ print $1, $2 }')" \
        "$(echo "$out" | grep '^nameserver')"
    out=$(sh_ container run --rm --network host --dns 192.0.2.53 "$IMAGE" cat /etc/resolv.conf 2>&1)
    check "the host's options stay" "$(grep -E '^options' /etc/resolv.conf)" "$(echo "$out" | grep -E '^options')"
    check_match "and the server is the given one" "^nameserver 192.0.2.53$" "$out"
}

@test "resolv.conf: --dns-search . is no search, a pasta container keeps the host's servers, search and options" {
    out=$(sh_ container run --rm --dns 192.0.2.53 --dns-search . "$IMAGE" cat /etc/resolv.conf 2>&1)
    check "--dns-search . writes no search line" 0 "$(echo "$out" | grep -c '^search')"
    command -v pasta > /dev/null || return 0
    [ "$(id -u)" != 0 ] || return 0
    out=$(sh_ container run --rm --network pasta "$IMAGE" cat /etc/resolv.conf 2>&1)
    check "pasta: the forwarder is first" "nameserver 169.254.1.1" "$(echo "$out" | grep -m1 '^nameserver')"
    hostsearch=$(sed -n 's/^search//p' /etc/resolv.conf | tail -1 | tr ' ' '\n' | grep -v '^\.\?$' | tr '\n' ' ')
    check "pasta: the host's search domains" "$hostsearch" "$(echo "$out" | sed -n 's/^search//p' | tr ' ' '\n' | grep -v '^\.\?$' | tr '\n' ' ')"
    check_match "pasta: and a server after the forwarder" "^nameserver [0-9a-f.:]+$" "$(echo "$out" | grep '^nameserver' | sed -n 2p)"
}

@test "-v /dev:/dev: the default /dev mounts are not made over it, the container sees the host's /dev/shm" {
    marker="velarx-dev-$$-$RANDOM"
    touch "/dev/shm/$marker"
    out=$(sh_ container run --rm -v /dev:/dev "$IMAGE" ls /dev/shm 2>&1)
    rm -f "/dev/shm/$marker"
    check_match "the file of the host's /dev/shm is there" "$marker" "$out"
}

@test "a bind from inside a volume never comes from outside it, whatever another container puts there" {
    sh_ volume create pinv > /dev/null
    vdir=$(sh_ volume inspect -f '{{.Mountpoint}}' pinv)
    host=$WORKDIR/pin-host
    mkdir -p "$host" "$vdir/sub" "$vdir/../other"
    echo host > "$host/f"
    echo inside > "$vdir/sub/f"
    # (as a container that has the volume would: links to the host)
    ln -s "$host" "$vdir/swapped"
    ln -s sub "$vdir/inlink"
    ln -s .. "$vdir/sub/up"

    out=$(sh_ container run --rm -v "$vdir/sub:/d" "$IMAGE" cat /d/f 2>&1)
    check "a directory of the volume" "inside" "$out"
    out=$(sh_ container run --rm --mount "type=bind,src=$vdir/sub/f,dst=/f" "$IMAGE" cat /f 2>&1)
    check "a file of the volume" "inside" "$out"
    out=$(sh_ container run --rm -v "$vdir/inlink:/d" "$IMAGE" cat /d/f 2>&1)
    check "a link to a place of the volume is followed inside it" "inside" "$out"
    out=$(sh_ container run --rm -v "$vdir/sub/up/sub:/d" "$IMAGE" cat /d/f 2>&1)
    check ".. through a link stays in the volume" "inside" "$out"
    out=$(sh_ container run --rm -v "$vdir/swapped:/d" "$IMAGE" cat /d/f 2>&1)
    check_match "a link to the host is not followed out of the volume" "has no swapped" "$out"
    out=$(sh_ container create -v "$vdir/sub/../../other:/d" "$IMAGE" true 2>&1)
    check_match ".. out of the volume is refused" "leaves the volume" "$out"

    # (a container that swaps a link for a directory while others start:
    # the host is never what is mounted.  No SELinux label: a bypass must
    # not be hidden by a denial.  What the container gets is the volume's
    # file or an error that names the volume, nothing else)
    ( while :; do
          ln -sfn "$host" "$vdir/race.tmp" && mv -T "$vdir/race.tmp" "$vdir/race"
          rm -f "$vdir/race"; mkdir -p "$vdir/race"; echo inside > "$vdir/race/f"
          rm -rf "$vdir/race"
      done ) &
    swapper=$!
    for i in 1 2 3 4 5 6 7 8; do
        out=$(sh_ container run --rm --security-opt label=disable -v "$vdir/race:/d" "$IMAGE" cat /d/f 2>&1)
        case "$out" in
            inside | *"has no"* | *"no such file"* | *"No such file"*) ;;
            *) kill $swapper; echo "FAIL: the container got '$out'" >&2; exit 1 ;;
        esac
    done
    kill $swapper
    wait $swapper 2> /dev/null || true

    # the path may reach the volume with a .. before its data directory
    out=$(sh_ container run --rm -v "$(dirname "$vdir")/../pinv/_data/sub:/d" "$IMAGE" cat /d/f 2>&1)
    check ".. before the data directory" "inside" "$out"
    ln -s "$vdir/sub" "$WORKDIR/pin-alias"
    out=$(sh_ container run --rm -v "$WORKDIR/pin-alias/up/sub:/d" "$IMAGE" cat /d/f 2>&1)
    check "a link of the operator to the volume" "inside" "$out"

    # no-dereference: the link itself, in a volume and out of it
    ln -s sub/f "$vdir/cl"
    ln -s "$host/f" "$WORKDIR/pin-cl"
    out=$(sh_ container run --rm -v "$vdir/cl:/cl:no-dereference" "$IMAGE" readlink /cl 2>&1)
    check "no-dereference of a link inside a volume" "sub/f" "$out"
    out=$(sh_ container run --rm -v "$WORKDIR/pin-cl:/cl:no-dereference" "$IMAGE" readlink /cl 2>&1)
    check "no-dereference of a link outside a volume" "$host/f" "$out"

    # the volume itself, nested volumes and sub paths still work
    sh_ volume create pinw > /dev/null
    out=$(sh_ container run --rm -v pinv:/a -v pinw:/a/w -v "$vdir/sub:/a/sub2" "$IMAGE" sh -c 'echo w > /a/w/x; cat /a/sub2/f /a/sub/f' 2>&1)
    check "nested volumes, a bind of a place of the first" "inside
inside" "$out"
    out=$(sh_ container run --rm --mount "type=volume,src=pinv,dst=/s,subpath=sub" "$IMAGE" cat /s/f 2>&1)
    check "a sub path of a volume" "inside" "$out"
    sh_ volume rm -f pinv pinw > /dev/null 2>&1
}

@test "src-nofollow mounts a link itself and dest-nofollow mounts on a link; neither goes with no-dereference" {
    # (no SELinux label: the host files are read, not relabelled)
    d=$WORKDIR/nofollow
    mkdir -p "$d/foo" "$d/bar"
    ln -s does-not-exist "$d/foo/dst"
    echo test > "$d/bar/data"
    out=$(sh_ container run --rm --security-opt label=disable -v "$d/foo:/foo" -v "$d/bar/data:/foo/dst:dest-nofollow" "$IMAGE" cat /foo/dst 2>&1)
    check "dest-nofollow: the mount is on the link" "test" "$out"
    check "the link of the source directory is as it was" "does-not-exist" "$(readlink "$d/foo/dst")"

    ln -s /no/such/file "$d/link"
    out=$(sh_ container run --rm --security-opt label=disable -v "$d/link:/l:src-nofollow" "$IMAGE" readlink /l 2>&1)
    check "src-nofollow: the link itself" "/no/such/file" "$out"
    out=$(sh_ container run --rm --security-opt label=disable --mount "type=bind,src=$d/link,dst=/l,src-nofollow" "$IMAGE" readlink /l 2>&1)
    check "src-nofollow of --mount" "/no/such/file" "$out"
    sh_ volume create nofollow > /dev/null
    vdir=$(sh_ volume inspect -f '{{.Mountpoint}}' nofollow)
    out=$(sh_ container run --rm --security-opt label=disable -v nofollow:/v "$IMAGE" ln -s sub/f /v/l 2>&1)
    out=$(sh_ container run --rm --security-opt label=disable -v "$vdir/l:/l:src-nofollow" "$IMAGE" readlink /l 2>&1)
    check "src-nofollow of a link inside a volume" "sub/f" "$out"
    sh_ volume rm -f nofollow > /dev/null 2>&1

    for o in src-nofollow dest-nofollow; do
        out=$(sh_ container run --rm --security-opt label=disable -v "$d/link:/l:no-dereference,$o" "$IMAGE" true 2>&1)
        check_match "no-dereference with $o" "cannot be used with .src-nofollow." "$out"
    done
    for o in O,src-nofollow src-nofollow,O; do
        out=$(sh_ container run --rm -v "$d/link:/l:$o" "$IMAGE" true 2>&1)
        check_match "$o" "cannot be used with .O. or a subpath" "$out"
    done
    out=$(sh_ container run --rm --mount "type=volume,src=nofollow3,dst=/l,subpath=a,src-nofollow" "$IMAGE" true 2>&1)
    check_match "a subpath with src-nofollow" "cannot be used with .O. or a subpath" "$out"

    # a relative source that is a link stays the link
    ln -s /no/such/file "$d/rel"
    out=$(cd "$d" && sh_ container run --rm --security-opt label=disable -v ./rel:/l:src-nofollow "$IMAGE" readlink /l 2>&1)
    check "src-nofollow of a relative source" "/no/such/file" "$out"

    # a link into a volume, and one outside, are the link themselves
    sh_ volume create nofollow2 > /dev/null
    vdir=$(sh_ volume inspect -f '{{.Mountpoint}}' nofollow2)
    ln -s "$vdir" "$d/into"
    out=$(sh_ container run --rm --security-opt label=disable -v "$d/into:/l:src-nofollow" "$IMAGE" readlink /l 2>&1)
    check "src-nofollow of a link into a volume" "$vdir" "$out"
    sh_ volume rm -f nofollow2 > /dev/null 2>&1
}

# (a runtime that ignored the options would follow a link whose text a
# container chose)
@test "the link options are refused for a runtime without crun's" {
    ln -s / "$WORKDIR/plain-link"
    printf '#!/bin/sh\n[ "$*" = features ] && echo {}\n' > "$WORKDIR/plain-runtime"
    chmod +x "$WORKDIR/plain-runtime"
    for o in src-nofollow dest-nofollow no-dereference; do
        out=$(sh_ container create --runtime "$WORKDIR/plain-runtime" -v "$WORKDIR/plain-link:/l:$o" "$IMAGE" true 2>&1) && rc=0 || rc=$?
        check "$o is refused" 125 "$rc"
        check_match "and named, with the runtime" "mount option $o needs crun.*plain-runtime" "$out"
    done
}

@test "src-nofollow with :z, :Z and :U changes the link and never what it leads to" {
    d=$WORKDIR/nofollow-z
    mkdir -p "$d"
    echo data > "$d/target"
    ln -s "$d/target" "$d/link"
    before=$(stat -c %C%u:%g "$d/target")
    # (U with z: without a label the container may not read the link)
    for o in z Z z,U; do
        # (U to a user that is not the engine's: following the link would
        # change the owner of the target)
        out=$(sh_ container run --rm --user 1:1 -v "$d/link:/l:src-nofollow,$o" "$IMAGE" readlink /l 2>&1)
        check "the link with $o" "$d/target" "$out"
        check "what the link leads to after $o" "$before" "$(stat -c %C%u:%g "$d/target")"
    done
    check "the link has the owner of the container's user" other "$([ "$(stat -c %u "$d/link")" = "$(id -u)" ] && echo engine || echo other)"
    if [ "$(cat /sys/fs/selinux/enforce 2> /dev/null)" != "" ]; then
        check_match "the link has the label of containers" ":container_file_t:" "$(stat -c %C "$d/link")"
    fi
}

@test "z and U on a link inside a volume change the link of the volume, also at a restart" {
    # (a directory laid out as a volume is looked up in as one, and is not
    # the engine's, which z does not relabel)
    vdir=$WORKDIR/volumes/nfu/_data
    mkdir -p "$vdir"
    echo data > "$vdir/target"
    ln -s target "$vdir/link"
    before=$(stat -c %C%u:%g "$vdir/target")
    out=$(sh_ container run --rm --user 1:1 -v "$vdir/link:/l:src-nofollow,z,U" "$IMAGE" stat -c %u:%g /l 2>&1)
    check "the container sees the owner it was given" "1:1" "$out"
    check "the link of the volume has it" other "$([ "$(stat -c %u "$vdir/link")" = "$(id -u)" ] && echo engine || echo other)"
    check "what the link leads to is as it was" "$before" "$(stat -c %C%u:%g "$vdir/target")"
    if [ "$(cat /sys/fs/selinux/enforce 2> /dev/null)" != "" ]; then
        check_match "the link has the label of containers" ":container_file_t:" "$(stat -c %C "$vdir/link")"
    fi

    # another link in its place, of the engine's user: the restart gives it
    # to the user of the container, and labels it
    rm -f "$vdir/link"
    ln -s target "$vdir/link"
    sh_ container run --name nfu --user 1:1 -v "$vdir/link:/l:src-nofollow,z,U" "$IMAGE" stat -c %u:%g /l > /dev/null
    rm -f "$vdir/link"
    ln -s target "$vdir/link"
    sh_ container start -a nfu > "$WORKDIR/nfu.out" 2>&1
    check "the restart sees the new link" "1:1" "$(cat "$WORKDIR/nfu.out")"
    check "the new link has the owner" other "$([ "$(stat -c %u "$vdir/link")" = "$(id -u)" ] && echo engine || echo other)"
    check "what it leads to is as it was" "$before" "$(stat -c %C%u:%g "$vdir/target")"
    sh_ container rm nfu > /dev/null
}

@test "a source that ends in a slash is refused with src-nofollow and no-dereference" {
    d=$WORKDIR/nofollow-slash
    mkdir -p "$d/dir"
    ln -s dir "$d/link"
    for o in src-nofollow no-dereference; do
        for source in "$d/link/" "$d/link/."; do
            out=$(sh_ container run --rm -v "$source:/l:$o" "$IMAGE" true 2>&1)
            check_match "$o of $source" "names what a link leads to" "$out"
        done
        out=$(cd "$d" && sh_ container run --rm -v "./link/:/l:$o" "$IMAGE" true 2>&1)
        check_match "$o of a relative source" "names what a link leads to" "$out"
    done
    out=$(sh_ container run --rm -v "$d/link:/l:no-dereference,O" "$IMAGE" true 2>&1)
    check_match "no-dereference with O" "cannot be used with .O. or a subpath" "$out"
}

@test "cp of a stopped container does not go through a mounted link to the host" {
    host=$WORKDIR/cp-host
    mkdir -p "$host"
    echo host > "$host/f"
    ln -s "$host" "$WORKDIR/cp-link"
    sh_ volume create cpnf > /dev/null
    vdir=$(sh_ volume inspect -f '{{.Mountpoint}}' cpnf)
    ln -s "$host" "$vdir/l"
    echo new > "$WORKDIR/cp-new"

    # (a plain link inside a volume leads nowhere in the volume: the
    # container does not start, and nothing is copied either)
    for mount in "$WORKDIR/cp-link:/l:src-nofollow" "$WORKDIR/cp-link:/l:no-dereference" \
        "$vdir/l:/l:src-nofollow" "$vdir/l:/l:no-dereference" "$vdir/l:/l"; do
        sh_ container run --name cpnf --security-opt label=disable -v "$mount" "$IMAGE" true > /dev/null 2>&1 ||
            sh_ container inspect cpnf > /dev/null 2>&1 ||
            sh_ container create --name cpnf --security-opt label=disable -v "$mount" "$IMAGE" true > /dev/null
        rm -rf "$WORKDIR/cp-out"
        sh_ cp cpnf:/l/f "$WORKDIR/cp-out" > /dev/null 2>&1 || true
        check "$mount: nothing of the host is copied out" "" "$(cat "$WORKDIR/cp-out" 2> /dev/null)"
        sh_ cp "$WORKDIR/cp-new" cpnf:/l/f > /dev/null 2>&1 || true
        sh_ cp "$WORKDIR/cp-new" cpnf:/l/g > /dev/null 2>&1 || true
        sh_ cp "$WORKDIR/cp-new" cpnf:/l > /dev/null 2>&1 || true
        check "$mount: nothing of the host is written" "f host" "$(ls "$host" | tr '\n' ' ')$(cat "$host/f")"
        sh_ container rm cpnf > /dev/null
    done

    # the link leads where it does in the container
    ln -s /var/inside "$WORKDIR/cp-in"
    for o in src-nofollow no-dereference; do
        sh_ container run --name cpnf --security-opt label=disable -v "$WORKDIR/cp-in:/l:$o" "$IMAGE" \
            sh -c 'mkdir /var/inside; echo inside > /var/inside/f' > /dev/null
        rm -rf "$WORKDIR/cp-out"
        sh_ cp cpnf:/l/f "$WORKDIR/cp-out" > /dev/null
        check "$o: out through the link" "inside" "$(cat "$WORKDIR/cp-out")"
        sh_ cp "$WORKDIR/cp-new" cpnf:/l/g > /dev/null
        sh_ cp cpnf:/var/inside/g "$WORKDIR/cp-out" > /dev/null
        check "$o: in through the link" "new" "$(cat "$WORKDIR/cp-out")"
        sh_ container rm cpnf > /dev/null
    done
    sh_ volume rm -f cpnf > /dev/null 2>&1
}

@test "a bind from inside a volume with :U, :z and :O does not act through a link of the volume" {
    skip_unless_root
    sh_ volume create pinu > /dev/null
    vdir=$(sh_ volume inspect -f '{{.Mountpoint}}' pinu)
    host=$WORKDIR/pinu-host
    mkdir -p "$host" "$vdir/sub"
    echo host > "$host/c"
    echo inside > "$vdir/sub/c"
    chown 0:0 "$host" "$host/c"
    ln -s "$host" "$vdir/u"
    before=$(stat -c %u:%g "$host/c")
    # (the owner is changed through the descriptor looked up in the volume:
    # the link leads nowhere there, and the host's file keeps its owner)
    out=$(sh_ container run --rm --user 1:1 -v "$vdir/u/c:/c:U" "$IMAGE" true 2>&1)
    check "U through a link: refused" 1 "$(test $? -ne 0 && echo 1)"
    check "U through a link: the host's file is the same" "$before" "$(stat -c %u:%g "$host/c")"
    out=$(sh_ container run --rm --user 1:1 -v "$vdir/sub:/c:U" "$IMAGE" stat -c %u /c/c 2>&1)
    check "U inside the volume" 1 "$out"
    check "U inside the volume: not the host's" "$before" "$(stat -c %u:%g "$host/c")"
    # a container made with U changes the owner again at each start
    sh_ container create --name pinu-c --user 1:1 -v "$vdir/sub:/c:U" "$IMAGE" sleep 100 > /dev/null
    rm -rf "$vdir/sub"
    ln -s "$host" "$vdir/sub"
    out=$(sh_ container start pinu-c 2>&1)
    check "the start through a swapped link fails" 1 "$(test $? -ne 0 && echo 1)"
    check "and the host's file is the same" "$before" "$(stat -c %u:%g "$host/c")"
    sh_ container rm -f pinu-c > /dev/null 2>&1
    # an overlay volume: the lower layer is looked up in the volume
    mkdir -p "$vdir/low"
    echo lower > "$vdir/low/f"
    ln -s "$host" "$vdir/lowlink"
    out=$(sh_ container run --rm -v "$vdir/low:/o:O" "$IMAGE" cat /o/f 2>&1)
    check "an overlay volume from inside a volume" "lower" "$out"
    out=$(sh_ container run --rm -v "$vdir/lowlink:/o:O" "$IMAGE" cat /o/c 2>&1)
    check_match "the lower layer is not a link to the host" "has no lowlink|no such file|Error" "$out"
    # the monitor did not set up the mount: the status is not that of a
    # command that was not found
    sh_ container run --rm -v "$vdir/lowlink:/o:O" "$IMAGE" true > /dev/null 2>&1
    rc=$?
    check "a mount the monitor refuses is not a missing command" 1 "$(test $rc -ne 127 && test $rc -ne 0 && echo 1)"
    # an upper and a work directory inside a volume work, and a link in
    # their place is read in the volume
    out=$(sh_ container run --rm -v "$vdir/low:/o:O,upperdir=$vdir/up,workdir=$vdir/wk" "$IMAGE" sh -c 'echo w > /o/new; cat /o/f' 2>&1)
    check "upperdir and workdir inside a volume" "lower" "$out"
    check "the upper layer is in the volume" "w" "$(cat "$vdir/up/new" 2>&1)"
    out=$(sh_ container run --rm -v "$vdir/low:/o:O,upperdir=$vdir/up2/x/..,workdir=$vdir/wk2/../wk3" "$IMAGE" sh -c 'echo w > /o/new; cat /o/f' 2>&1)
    check ".. in the upperdir and the workdir stays in the volume" "lower" "$out"
    ln -s "$host" "$vdir/swap"
    sh_ container run --rm -v "$vdir/low:/o:O,upperdir=$vdir/swap/up,workdir=$vdir/swap/wk" "$IMAGE" sh -c 'echo w > /o/new' > /dev/null 2>&1
    check "an upperdir through a link to the host: nothing in the host's directory" "c" "$(ls "$host")"
    sh_ volume rm -f pinu > /dev/null 2>&1
}

@test "an overlay lower layer reached through a link or .. is looked up in the volume, and a no-dereference mount point left by a start is not followed" {
    sh_ volume create pinq > /dev/null
    vdir=$(sh_ volume inspect -f '{{.Mountpoint}}' pinq)
    mkdir -p "$vdir/low"
    echo lower > "$vdir/low/f"
    ln -s "$vdir" "$WORKDIR/pinq-alias"
    out=$(sh_ container run --rm -v "$WORKDIR/pinq-alias/low:/o:O" "$IMAGE" cat /o/f 2>&1)
    check "a lower layer reached through a link of the operator" "lower" "$out"
    out=$(sh_ container run --rm -v "$(dirname "$vdir")/../$(basename "$(dirname "$vdir")")/_data/low:/o:O" "$IMAGE" cat /o/f 2>&1)
    check "a lower layer reached with .. before the data directory" "lower" "$out"

    # the mount point of a link of the volume is a link of the text that
    # another container chose; at the next start the volume has a file there
    victim=$WORKDIR/pinq-victim
    echo keep > "$victim"
    ln -s "$victim" "$vdir/l"
    sh_ container create --name pinq-c -v "$vdir/l:/x:no-dereference" "$IMAGE" sleep 100 > /dev/null
    sh_ container start pinq-c > /dev/null 2>&1
    check "the link is copied" "$victim" "$(sh_ container exec pinq-c readlink /x 2>&1)"
    sh_ container stop -t 0 pinq-c > /dev/null 2>&1
    rm "$vdir/l" "$victim"
    echo regular > "$vdir/l"
    sh_ container start pinq-c > /dev/null 2>&1
    check "the next start mounts the file" "regular" "$(sh_ container exec pinq-c cat /x 2>&1)"
    check "nothing was made where the old link led" 1 "$(test ! -e "$victim" && echo 1)"
    sh_ container rm -f pinq-c > /dev/null 2>&1
    sh_ volume rm -f pinq > /dev/null 2>&1
}

@test "an rshared bind from inside a volume: the mounts under it are the host's and survive the stop, and a restart looks the place up again" {
    skip_unless_root
    sh_ volume create pinp > /dev/null
    vdir=$(sh_ volume inspect -f '{{.Mountpoint}}' pinp)
    mkdir -p "$vdir/sub"
    mount --bind "$vdir/sub" "$vdir/sub"
    mount --make-rshared "$vdir/sub"
    sh_ container create --name pinp-c --privileged -v "$vdir/sub:/d:rshared" "$IMAGE" sleep 100 > /dev/null
    sh_ container start pinp-c > /dev/null 2>&1
    # a mount of the host under the source is seen in the container, and a
    # mount of the container is the host's
    mkdir "$vdir/sub/op"
    mount -t tmpfs t "$vdir/sub/op"
    check "the host's mount is in the container" 1 "$(sh_ container exec pinp-c grep -c ' /d/op ' /proc/mounts 2>&1)"
    sh_ container exec pinp-c sh -c 'mkdir /d/cm && mount -t tmpfs t /d/cm' > /dev/null 2>&1
    check "the container's mount is the host's" 1 "$(mountpoint -q "$vdir/sub/cm" && echo 1)"
    sh_ container stop -t 0 pinp-c > /dev/null 2>&1
    check "the host's mount stays when the container stops" 1 "$(mountpoint -q "$vdir/sub/op" && echo 1)"
    check "so does the container's" 1 "$(mountpoint -q "$vdir/sub/cm" && echo 1)"
    umount "$vdir/sub/op" "$vdir/sub/cm"
    sh_ container rm -f pinp-c > /dev/null 2>&1

    # a restart policy looks the place up again: a directory replaced while
    # the container runs is what the next run reads
    mkdir -p "$vdir/r"
    echo old > "$vdir/r/f"
    sh_ container run -d --name pinp-r --restart on-failure:2 -v "$vdir/r:/d" "$IMAGE" sh -c 'cat /d/f; sleep 2; exit 1' > /dev/null
    sleep 1
    mv "$vdir/r" "$vdir/r.old"
    mkdir "$vdir/r"
    echo new > "$vdir/r/f"
    for i in $(seq 1 30); do
        sh_ container logs pinp-r 2>&1 | grep -q new && break
        sleep 1
    done
    check_match "a restarted run reads the new directory" "new" "$(sh_ container logs pinp-r 2>&1)"
    sh_ container rm -f pinp-r > /dev/null 2>&1
    umount "$vdir/sub"
    sh_ volume rm -f pinp > /dev/null 2>&1
}

@test "a link at the mount point of a pin names a mount of the host: the restart and the end unmount nothing of it" {
    skip_unless_root
    sh_ volume create pinl > /dev/null
    vdir=$(sh_ volume inspect -f '{{.Mountpoint}}' pinl)
    mkdir -p "$vdir/sub" "$vdir/d"
    # (a shared source puts the monitor in the namespace of the host: what it
    # unmounts propagates)
    mount --bind "$vdir/sub" "$vdir/sub"
    mount --make-rshared "$vdir/sub"
    victim=$WORKDIR/pinl-victim
    mkdir -p "$victim"
    mount -t tmpfs t "$victim"
    # A: the volume has a link to the host's mount; the restart finds the link
    # at the mount point the first start made
    ln -s "$victim" "$vdir/l"
    sh_ container run -d --name pinl-a --restart on-failure:2 -v "$vdir/sub:/d:rshared" -v "$vdir/l:/x:no-dereference" \
        "$IMAGE" sh -c 'sleep 2; exit 1' > /dev/null 2>&1
    for i in $(seq 1 40); do
        sh_ container inspect -f '{{.State.Status}}' pinl-a 2>&1 | grep -q exited && break
        sleep 1
    done
    # (the restarts: each run is two seconds, and the policy waits between)
    sleep 15
    check "A: the host's mount is there after the restarts and the end" 1 "$(mountpoint -q "$victim" && echo 1)"
    sh_ container rm -f pinl-a > /dev/null 2>&1
    # C: the container makes a link of its own directory, and exits.  The
    # restart finds a link where the mount was; crun (as under podman) cannot
    # copy a link over the directory the first run left at the destination, so
    # the restart fails and the monitor ends: what is looked at is that the
    # end of the monitor unmounts nothing through the link that was a mount
    # point (the unit tests have the restart that reaches the link)
    sh_ container run -d --name pinl-c --restart on-failure:2 -v pinl:/vol -v "$vdir/sub:/d:rshared" -v "$vdir/d:/x:no-dereference" \
        "$IMAGE" sh -c "[ -L /vol/d ] || { mv /vol/d /vol/d.old; ln -s $victim /vol/d; }; sleep 1; exit 1" > /dev/null 2>&1
    for i in $(seq 1 40); do
        sh_ container inspect -f '{{.State.Status}}' pinl-c 2>&1 | grep -q exited && break
        sleep 1
    done
    # (the restarts: each run is two seconds, and the policy waits between)
    sleep 15
    check "C: the host's mount is there after the link is made and the end" 1 "$(mountpoint -q "$victim" && echo 1)"
    sh_ container rm -f pinl-c > /dev/null 2>&1
    umount "$victim"
    umount "$vdir/sub"
    sh_ volume rm -f pinl > /dev/null 2>&1
}

@test "a pin leaves nothing in another namespace after the stop, and a pod's two containers share an rshared bind" {
    skip_unless_root
    sh_ volume create pinn > /dev/null
    vdir=$(sh_ volume inspect -f '{{.Mountpoint}}' pinn)
    mkdir -p "$vdir/sub"
    mount --bind "$vdir/sub" "$vdir/sub"
    mount --make-rshared "$vdir/sub"
    # a namespace that follows the host's mounts (a service, another monitor)
    unshare -m --propagation slave sleep 300 &
    holder=$!
    sleep 1
    sh_ container create --name pinn-c -v "$vdir/sub:/d:rshared" "$IMAGE" sleep 100 > /dev/null
    sh_ container start pinn-c > /dev/null 2>&1
    mkdir "$vdir/sub/op"
    mount -t tmpfs t "$vdir/sub/op"
    check "while it runs the container's mount is seen" 1 "$(sh_ container exec pinn-c grep -c ' /d/op ' /proc/mounts 2>&1)"
    sh_ container stop -t 0 pinn-c > /dev/null 2>&1
    check "the host's mount stays" 1 "$(mountpoint -q "$vdir/sub/op" && echo 1)"
    cid=$(id_of pinn-c)
    check "no copy of the pin is left in the other namespace" 0 "$(nsenter -t $holder -m grep -c "/$cid/pin" /proc/self/mountinfo)"
    sh_ container rm -f pinn-c > /dev/null 2>&1
    kill $holder
    umount "$vdir/sub/op"

    # two containers of a pod have the same rshared bind: the stop of one
    # takes nothing from the host or from the other
    sh_ pod create --name pinn-pod > /dev/null
    for n in 1 2; do
        sh_ container create --name pinn-p$n --pod pinn-pod --privileged -v "$vdir/sub:/d:rshared" "$IMAGE" sleep 100 > /dev/null
        sh_ container start pinn-p$n > /dev/null 2>&1
    done
    mount -t tmpfs t "$vdir/sub/op"
    sh_ container stop -t 0 pinn-p1 > /dev/null 2>&1
    check "the host's mount stays when one of the pod stops" 1 "$(mountpoint -q "$vdir/sub/op" && echo 1)"
    check "and the other container sees it" 1 "$(sh_ container exec pinn-p2 grep -c ' /d/op ' /proc/mounts 2>&1)"
    sh_ container exec pinn-p2 sh -c 'mkdir /d/cm && mount -t tmpfs t /d/cm' > /dev/null 2>&1
    check "and its own mounts are the host's" 1 "$(mountpoint -q "$vdir/sub/cm" && echo 1)"
    sh_ pod rm -f pinn-pod > /dev/null 2>&1
    umount "$vdir/sub/op" "$vdir/sub/cm"
    umount "$vdir/sub"
    sh_ volume rm -f pinn > /dev/null 2>&1
}

# host_deep DIR: the mounts two and three levels below DIR, the host's
host_deep () {
    mkdir -p "$1/op"
    mount -t tmpfs t "$1/op"
    mkdir "$1/op/x"
    mount -t tmpfs t "$1/op/x"
    mkdir "$1/op/x/y"
    mount -t tmpfs t "$1/op/x/y"
}
# deep_kept DIR: how many of those mounts are still there
deep_kept () {
    local n=0 d
    for d in op op/x op/x/y; do mountpoint -q "$1/$d" && n=$((n + 1)); done
    echo $n
}

@test "the host's mounts at any depth below an rshared bind survive the stop, a restart, a pod's stop and the cleanup after a monitor that was killed" {
    skip_unless_root
    sh_ volume create pind > /dev/null
    vdir=$(sh_ volume inspect -f '{{.Mountpoint}}' pind)
    mkdir -p "$vdir/sub"
    mount --bind "$vdir/sub" "$vdir/sub"
    mount --make-rshared "$vdir/sub"
    host_deep "$vdir/sub"

    sh_ container create --name pind-s -v "$vdir/sub:/d:rshared" "$IMAGE" sleep 100 > /dev/null
    sh_ container start pind-s > /dev/null 2>&1
    check "stop: the container sees the deepest" 1 "$(sh_ container exec pind-s grep -c ' /d/op/x/y ' /proc/mounts 2>&1)"
    sh_ container stop -t 0 pind-s > /dev/null 2>&1
    check "stop: the host keeps the three mounts" 3 "$(deep_kept "$vdir/sub")"
    sh_ container rm -f pind-s > /dev/null 2>&1

    sh_ container run -d --name pind-r --restart on-failure:2 -v "$vdir/sub:/d:rshared" "$IMAGE" sh -c 'sleep 2; exit 1' > /dev/null 2>&1
    sleep 15
    check "restarts: the host keeps the three mounts" 3 "$(deep_kept "$vdir/sub")"
    sh_ container rm -f pind-r > /dev/null 2>&1

    sh_ pod create --name pind-pod > /dev/null
    for n in 1 2; do
        sh_ container create --name pind-p$n --pod pind-pod -v "$vdir/sub:/d:rshared" "$IMAGE" sleep 100 > /dev/null
        sh_ container start pind-p$n > /dev/null 2>&1
    done
    sh_ container stop -t 0 pind-p1 > /dev/null 2>&1
    check "pod: the host keeps the three mounts" 3 "$(deep_kept "$vdir/sub")"
    check "pod: the other container still sees the deepest" 1 "$(sh_ container exec pind-p2 grep -c ' /d/op/x/y ' /proc/mounts 2>&1)"
    sh_ pod rm -f pind-pod > /dev/null 2>&1

    # the monitor is killed, and the engine cleans up what it left
    sh_ container create --name pind-k -v "$vdir/sub:/d:rshared" "$IMAGE" sleep 100 > /dev/null
    sh_ container start pind-k > /dev/null 2>&1
    init=$(sh_ container inspect -f '{{.State.Pid}}' pind-k)
    monitor=$(ps -o ppid= -p "$init" | tr -d ' ')
    kill -9 "$monitor"
    sleep 1
    sh_ container stop -t 0 pind-k > /dev/null 2>&1
    sh_ container rm -f pind-k > /dev/null 2>&1
    check "killed monitor: the host keeps the three mounts" 3 "$(deep_kept "$vdir/sub")"

    umount "$vdir/sub/op/x/y" "$vdir/sub/op/x" "$vdir/sub/op"
    umount "$vdir/sub"
    sh_ volume rm -f pind > /dev/null 2>&1
}

@test "a host mount on an rshared source itself survives the stop, a restart and the cleanup after a killed monitor" {
    skip_unless_root
    sh_ volume create pins > /dev/null
    vdir=$(sh_ volume inspect -f '{{.Mountpoint}}' pins)
    mkdir -p "$vdir/sub"
    mount --bind "$vdir/sub" "$vdir/sub"
    mount --make-rshared "$vdir/sub"
    host_on () { # a mount of the host on the source, with a file in it
        mount -t tmpfs t "$vdir/sub"
        touch "$vdir/sub/marker"
    }
    host_off () { umount "$vdir/sub"; }

    sh_ container create --name pins-s -v "$vdir/sub:/d:rshared" "$IMAGE" sleep 100 > /dev/null
    sh_ container start pins-s > /dev/null 2>&1
    host_on
    check "the container sees the mount" 1 "$(sh_ container exec pins-s test -e /d/marker && echo 1)"
    sh_ container stop -t 0 pins-s > /dev/null 2>&1
    check "stop: the host's mount is there" 1 "$(test -e "$vdir/sub/marker" && echo 1)"
    sh_ container rm -f pins-s > /dev/null 2>&1
    host_off

    sh_ container run -d --name pins-r --restart on-failure:2 -v "$vdir/sub:/d:rshared" "$IMAGE" sh -c 'sleep 3; exit 1' > /dev/null 2>&1
    sleep 1
    host_on
    sleep 18
    check "restarts: the host's mount is there" 1 "$(test -e "$vdir/sub/marker" && echo 1)"
    sh_ container rm -f pins-r > /dev/null 2>&1
    host_off

    sh_ container create --name pins-k -v "$vdir/sub:/d:rshared" "$IMAGE" sleep 100 > /dev/null
    sh_ container start pins-k > /dev/null 2>&1
    host_on
    init=$(sh_ container inspect -f '{{.State.Pid}}' pins-k)
    monitor=$(ps -o ppid= -p "$init" | tr -d ' ')
    kill -9 "$monitor"
    sleep 1
    sh_ container stop -t 0 pins-k > /dev/null 2>&1
    sh_ container rm -f pins-k > /dev/null 2>&1
    check "killed monitor: the host's mount is there" 1 "$(test -e "$vdir/sub/marker" && echo 1)"
    host_off
    umount "$vdir/sub"
    sh_ volume rm -f pins > /dev/null 2>&1
}

@test "a namespace made while a pin exists keeps copies of it: the host is not touched and the removal of the container ends them" {
    skip_unless_root
    sh_ volume create pinm > /dev/null
    vdir=$(sh_ volume inspect -f '{{.Mountpoint}}' pinm)
    mkdir -p "$vdir/sub"
    mount --bind "$vdir/sub" "$vdir/sub"
    mount --make-rshared "$vdir/sub"
    sh_ container create --name pinm-c -v "$vdir/sub:/d:rshared" "$IMAGE" sleep 100 > /dev/null
    cid=$(id_of pinm-c)
    sh_ container start pinm-c > /dev/null 2>&1
    # a namespace that is made now copies the mounts the container has made
    unshare -m --propagation slave sleep 300 &
    holder=$!
    sleep 1
    mkdir "$vdir/sub/op"
    mount -t tmpfs t "$vdir/sub/op"
    sh_ container stop -t 0 pinm-c > /dev/null 2>&1
    # (what such a namespace holds until the container is removed is a copy of
    # the tree of mounts as it was made: the kernel copies the mounts of a
    # namespace into a new one, and nothing the monitor does reaches them)
    check "the host's mount stays" 1 "$(mountpoint -q "$vdir/sub/op" && echo 1)"
    sh_ container rm -f pinm-c > /dev/null 2>&1
    check "the removal of the container ends the copies" 0 "$(nsenter -t $holder -m grep -c "/$cid/pin" /proc/self/mountinfo)"
    kill $holder
    umount "$vdir/sub/op"
    umount "$vdir/sub"
    sh_ volume rm -f pinm > /dev/null 2>&1
}

@test "starting and stopping a container says nothing but its name" {
    sh_ container create --name quiet-c "$IMAGE" sleep 100 > /dev/null
    out=$(sh_ container start quiet-c 2>&1)
    check "start" "quiet-c" "$out"
    out=$(sh_ container stop -t 0 quiet-c 2>&1)
    check "stop" "quiet-c" "$out"
    out=$(sh_ container rm quiet-c 2>&1)
    check "rm" "quiet-c" "$out"
}

@test "the cleanup of what a killed monitor left says nothing but the name" {
    skip_unless_root
    mkdir -p "$WORKDIR/qsub"
    mount --bind "$WORKDIR/qsub" "$WORKDIR/qsub"
    mount --make-rshared "$WORKDIR/qsub"
    sh_ container create --name quiet-k -v "$WORKDIR/qsub:/d:rshared" "$IMAGE" sleep 100 > /dev/null
    sh_ container start quiet-k > /dev/null 2>&1
    init=$(sh_ container inspect -f '{{.State.Pid}}' quiet-k)
    monitor=$(ps -o ppid= -p "$init" | tr -d ' ')
    cid=$(id_of quiet-k)
    kill -9 "$monitor"
    sleep 1
    # (what the monitor mounted is still there: the cleanup has work to do)
    check "mounts of the container are left" 1 "$(test "$(grep -c "/$cid/" /proc/self/mountinfo)" -gt 0 && echo 1)"
    # (the engine says that the monitor is gone, once, as a warning: that is
    # news; nothing else)
    out=$(sh_ container stop -t 0 quiet-k 2>&1)
    check "stop: the name is the last line" "quiet-k" "$(echo "$out" | tail -1)"
    check "stop: nothing but the warning of the monitor and the name" 0 "$(echo "$out" | grep -v ' WARN .*monitor of container .* is gone' | grep -vc '^quiet-k$')"
    out=$(sh_ container rm quiet-k 2>&1)
    check "rm" "quiet-k" "$out"
    umount "$WORKDIR/qsub"
}

@test "a host mount on the --rootfs directory survives the stop and the cleanup after a killed monitor, whatever the propagation" {
    skip_unless_root
    command -v busybox > /dev/null || skip "no busybox"
    r=$WORKDIR/bbroot1
    rm -rf "$r"
    mkdir -p "$r/bin"
    cp "$(command -v busybox)" "$r/bin/busybox"
    for a in sh sleep true; do ln -s busybox "$r/bin/$a"; done
    e2e_label_for_containers "$r"
    mkdir -p "$WORKDIR/rsub"
    mount --bind "$WORKDIR/rsub" "$WORKDIR/rsub"
    mount --make-rshared "$WORKDIR/rsub"
    mount --bind "$r" "$r"
    mount --make-rshared "$r"
    # a mount of the host below the directory, there before the start
    mkdir -p "$r/mnt"
    mount -t tmpfs t "$r/mnt"
    out=$(sh_ container run --rm --rootfs "$r" /bin/busybox echo up 2>&1)
    check "the rootfs runs" "up" "$out"
    for prop in shared slave private rshared rslave rprivate unbindable; do
        for how in stop kill; do
            n=pinr-$prop-$how
            # (a shared volume puts the monitor in the namespace of the host)
            sh_ container create --name "$n" --rootfs-propagation "$prop" -v "$WORKDIR/rsub:/d:rshared" --rootfs "$r" /bin/sleep 100 > /dev/null
            cid=$(id_of "$n")
            sh_ container start "$n" > /dev/null 2>&1
            check "$prop $how: the container runs" true "$(sh_ container inspect -f '{{.State.Running}}' "$n")"
            # a mount of the host on the directory itself, while it runs
            mount -t tmpfs t "$r"
            touch "$r/marker"
            if [ "$how" = kill ]; then
                init=$(sh_ container inspect -f '{{.State.Pid}}' "$n")
                monitor=$(ps -o ppid= -p "$init" | tr -d ' ')
                kill -9 "$monitor"
                sleep 1
            fi
            sh_ container stop -t 0 "$n" > /dev/null 2>&1
            check "$prop $how: the host's mount on the directory is there" 1 "$(test -e "$r/marker" && echo 1)"
            umount "$r"
            check "$prop $how: and the one below it" 1 "$(mountpoint -q "$r/mnt" && echo 1)"
            sh_ container rm -f "$n" > /dev/null 2>&1
            check "$prop $how: nothing of the container is mounted" 0 "$(grep -c "/$cid/" /proc/self/mountinfo)"
        done
    done
    umount "$r/mnt"
    umount "$r"
    umount "$WORKDIR/rsub"
}

@test "the export of a container made with --rootfs is its directory" {
    command -v busybox > /dev/null || skip "no busybox"
    r=$WORKDIR/bbroot2
    rm -rf "$r"
    mkdir -p "$r/bin"
    cp "$(command -v busybox)" "$r/bin/busybox"
    for a in sh sleep true; do ln -s busybox "$r/bin/$a"; done
    ln "$r/bin/busybox" "$r/bin/hardlinked"
    e2e_label_for_containers "$r"
    sh_ container run -d --name pinx-c --rootfs "$r" /bin/sleep 100 > /dev/null
    sh_ container export -o "$WORKDIR/pinx.tar" pinx-c > /dev/null 2>&1
    check "export" 0 $?
    check_match "the tar has the files of the directory" "bin/busybox" "$(tar tf "$WORKDIR/pinx.tar" 2>&1)"
    check "a hard link is a link in the archive" 1 "$(tar tvf "$WORKDIR/pinx.tar" 2>&1 | grep -c 'link to')"
    sh_ container stop -t 0 pinx-c > /dev/null 2>&1
    sh_ container export -o "$WORKDIR/pinx2.tar" pinx-c > /dev/null 2>&1
    check "export of a container that stopped" 0 $?
    check_match "and has them too" "bin/busybox" "$(tar tf "$WORKDIR/pinx2.tar" 2>&1)"
    sh_ container rm -f pinx-c > /dev/null 2>&1
}

@test "a container made with --rootfs is not committed, as podman's" {
    command -v busybox > /dev/null || skip "no busybox"
    r=$WORKDIR/bbroot3
    rm -rf "$r"
    mkdir -p "$r/bin"
    cp "$(command -v busybox)" "$r/bin/busybox"
    for a in sh sleep true; do ln -s busybox "$r/bin/$a"; done
    e2e_label_for_containers "$r"
    sh_ container create --name pinc-c --rootfs "$r" /bin/true > /dev/null
    out=$(sh_ container commit pinc-c pinc-img 2>&1)
    check "commit is refused" 125 $?
    check_match "in podman's words" "cannot commit a container that uses an exploded rootfs" "$out"
    sh_ container rm -f pinc-c > /dev/null 2>&1
}

@test "container diff of a container made with --rootfs lists nothing, as podman's" {
    command -v busybox > /dev/null || skip "no busybox"
    r=$WORKDIR/bbroot-diff
    rm -rf "$r"
    mkdir -p "$r/bin"
    cp "$(command -v busybox)" "$r/bin/busybox"
    for a in sh sleep touch; do ln -s busybox "$r/bin/$a"; done
    e2e_label_for_containers "$r"
    for m in "" ":O"; do
        sh_ container run -d --name pind-c --rootfs "$r$m" /bin/sleep 100 > /dev/null
        sh_ container exec pind-c /bin/touch /added
        check "a file is made in the container (rootfs$m)" 0 $?
        out=$(sh_ container diff pind-c 2>&1)
        check "diff (rootfs$m)" 0 $?
        check "it lists nothing (rootfs$m)" "" "$out"
        sh_ container rm -f -t 0 pind-c > /dev/null 2>&1
    done
}

@test "the export of an overlay --rootfs says what it cannot do before it starts, and one whose directory is gone says so" {
    command -v busybox > /dev/null || skip "no busybox"
    r=$WORKDIR/bbroot4
    rm -rf "$r"
    mkdir -p "$r/bin"
    cp "$(command -v busybox)" "$r/bin/busybox"
    for a in sh sleep true; do ln -s busybox "$r/bin/$a"; done
    e2e_label_for_containers "$r"
    sh_ container run -d --name pinz-o --rootfs "$r:O" /bin/sleep 100 > /dev/null
    out=$(sh_ container export -o "$WORKDIR/pinz.tar" pinz-o 2>&1)
    check "a running overlay rootfs is refused" 125 $?
    check_match "in words" "overlay of its --rootfs" "$out"
    sh_ container stop -t 0 pinz-o > /dev/null 2>&1
    out=$(sh_ container export -o "$WORKDIR/pinz2.tar" pinz-o 2>&1)
    check "and so is a stopped one" 125 $?
    check_match "in words too" "overlay of its --rootfs" "$out"
    sh_ container rm -f pinz-o > /dev/null 2>&1
    sh_ container create --name pinz-g --rootfs "$r" /bin/true > /dev/null
    mv "$r" "$r.gone"
    out=$(sh_ container export -o "$WORKDIR/pinz3.tar" pinz-g 2>&1)
    check "a directory that is gone" 125 $?
    check_match "says which" "bbroot" "$out"
    # replaced by a link to a directory of the host
    ln -s /etc "$r"
    out=$(sh_ container export -o "$WORKDIR/pinz4.tar" pinz-g 2>&1)
    check "a link in its place is refused" 125 $?
    check_match "as not the directory of the container" "replaced" "$out"
    check "and nothing of /etc was read" 0 "$(tar tf "$WORKDIR/pinz4.tar" 2> /dev/null | grep -c passwd)"
    echo x > "$WORKDIR/pinz-f"
    out=$(sh_ container cp "$WORKDIR/pinz-f" pinz-g:/ 2>&1)
    check "a copy into it is refused" 125 $?
    check "and wrote nothing in /etc" 0 "$(test -e /etc/pinz-f && echo 1 || echo 0)"
    rm -f /etc/pinz-f 2> /dev/null
    out=$(sh_ container start pinz-g 2>&1)
    check "so is the start" 1 "$(test $? -ne 0 && echo 1)"
    rm -f "$r"
    # another directory in its place
    mkdir "$r"
    out=$(sh_ container export -o "$WORKDIR/pinz5.tar" pinz-g 2>&1)
    check "another directory in its place is refused" 125 $?
    check_match "as replaced" "replaced" "$out"
    rmdir "$r"
    sh_ container rm -f pinz-g > /dev/null 2>&1
}

@test "no lock file is left for a container that was removed, whichever process saw it go" {
    skip_unless_root
    mkdir -p "$WORKDIR/lsub"
    mount --bind "$WORKDIR/lsub" "$WORKDIR/lsub"
    mount --make-rshared "$WORKDIR/lsub"
    for i in 1 2 3 4 5 6 7 8; do
        n=lock-$i
        # (an rshared volume: the monitor of the container is in the namespace
        # of the host, and a kill of it leaves the work to the engine)
        sh_ container run -d --rm --name "$n" -v "$WORKDIR/lsub:/d:rshared" "$IMAGE" sleep 100 > /dev/null 2>&1
        init=$(sh_ container inspect -f '{{.State.Pid}}' "$n")
        monitor=$(ps -o ppid= -p "$init" | tr -d ' ')
        kill -9 "$monitor"
        sleep 1
        sh_ container stop -t 0 "$n" > /dev/null 2>&1
        sleep 1
    done
    check "no lock file (start, restart, pause) in the directory of the monitors" 0 "$(find "$XDG_RUNTIME_DIR/velarx/mon" \( -name '*.lock' -o -name '*.restart' -o -name '*.pause' \) 2> /dev/null | wc -l)"
    umount "$WORKDIR/lsub"
}

@test "an export that fails in the middle says why" {
    skip_if_root
    command -v busybox > /dev/null || skip "no busybox"
    r=$WORKDIR/mid-root
    rm -rf "$r"
    mkdir -p "$r/bin" "$r/zz"
    cp "$(command -v busybox)" "$r/bin/busybox"
    for a in sh sleep true; do ln -s busybox "$r/bin/$a"; done
    echo secret > "$r/zz/f"
    e2e_label_for_containers "$r"
    sh_ container create --name pinm-c --rootfs "$r" /bin/true > /dev/null
    # (a tree deeper than the walk goes, after what it wrote)
    ( cd "$r/zz" && for i in $(seq 1 4200); do mkdir d && cd d || exit 1; done )
    out=$(sh_ container export -o "$WORKDIR/mid.tar" pinm-c 2>&1)
    rc=$?
    check "the export fails" 125 $rc
    check_match "with the reason" "deep|depth|too many|nested" "$out"
    check "and not with a cut stream" 0 "$(echo "$out" | grep -c 'stopped before the end')"
    check "no partial file is left" 1 "$(test ! -e "$WORKDIR/mid.tar" && echo 1)"
    sh_ container rm -f pinm-c > /dev/null 2>&1
}

@test "a --rootfs is the same file system: another one in its place is refused, the same one on another loop device is not" {
    skip_unless_root
    command -v busybox > /dev/null && command -v losetup > /dev/null || skip "no busybox or losetup"
    FS_LOOPS=
    FS_CLEANUP='for d in "$WORKDIR"/fs-mnt-* "$WORKDIR"/fs-tmpfs "$WORKDIR"/fs-img-*/m*; do umount "$d" 2> /dev/null; done; for l in $FS_LOOPS; do losetup -d "$l" 2> /dev/null; done'
    for fs in ext4 xfs btrfs; do
        command -v "mkfs.$fs" > /dev/null || continue
        img=$WORKDIR/fs-img-$fs
        m=$WORKDIR/fs-mnt-$fs
        mkdir -p "$img" "$m"
        for n in a b; do
            truncate -s 320M "$img/$n"
            case $fs in
                ext4) mkfs.ext4 -q -F "$img/$n" ;;
                xfs) mkfs.xfs -q -f "$img/$n" ;;
                btrfs) mkfs.btrfs -q -f "$img/$n" ;;
            esac
            mkdir -p "$img/m$n"
            mount -o loop "$img/$n" "$img/m$n"
            mkdir -p "$img/m$n/bin"
            cp "$(command -v busybox)" "$img/m$n/bin/busybox"
            for x in sh sleep true cat; do ln -s busybox "$img/m$n/bin/$x"; done
            echo "image $n" > "$img/m$n/which"
            e2e_label_for_containers "$img/m$n"
            umount "$img/m$n"
        done
        mount -o loop "$img/a" "$m"
        sh_ container create --name "pinf-$fs" --rootfs "$m" /bin/cat /which > /dev/null
        out=$(sh_ container start -a "pinf-$fs" 2>&1)
        check "$fs: the first start" "image a" "$out"
        # another file system of the same kind (the same inode for its root)
        umount "$m"
        mount -o loop "$img/b" "$m"
        out=$(sh_ container start -a "pinf-$fs" 2>&1)
        check "$fs: another file system is refused" 1 "$(test $? -ne 0 && echo 1)"
        check_match "$fs: and says so" "another file system" "$out"
        sh_ container export -o "$WORKDIR/pinf.tar" "pinf-$fs" > /dev/null 2>&1
        check "$fs: so is the export" 125 $?
        # the same image again, on another loop device (another minor)
        umount "$m"
        spare=$(losetup -f --show "$img/b")
        FS_LOOPS="$FS_LOOPS $spare"
        mount -o loop "$img/a" "$m"
        out=$(sh_ container start -a "pinf-$fs" 2>&1)
        check "$fs: the same file system on another loop device is accepted" "image a" "$out"
        losetup -d "$spare"
        sh_ container rm -f "pinf-$fs" > /dev/null 2>&1
        umount "$m"
    done
    # a tmpfs mounted again is another one (it has a new id at each mount)
    t=$WORKDIR/fs-tmpfs
    mkdir -p "$t"
    mount -t tmpfs t "$t"
    mkdir -p "$t/bin"
    cp "$(command -v busybox)" "$t/bin/busybox"
    for x in sh sleep true cat; do ln -s busybox "$t/bin/$x"; done
    echo "tmpfs one" > "$t/which"
    e2e_label_for_containers "$t"
    sh_ container create --name pinf-tmpfs --rootfs "$t" /bin/cat /which > /dev/null
    check "tmpfs: the first start" "tmpfs one" "$(sh_ container start -a pinf-tmpfs 2>&1)"
    umount "$t"
    mount -t tmpfs t "$t"
    mkdir -p "$t/bin"
    cp "$(command -v busybox)" "$t/bin/busybox"
    for x in sh sleep true cat; do ln -s busybox "$t/bin/$x"; done
    echo "tmpfs two" > "$t/which"
    out=$(sh_ container start -a pinf-tmpfs 2>&1)
    check "tmpfs: another one is refused" 1 "$(test $? -ne 0 && echo 1)"
    check_match "tmpfs: and says so" "another file system" "$out"
    sh_ container rm -f pinf-tmpfs > /dev/null 2>&1
    umount "$t"
}

@test "a hostile file name in the error of a copy reaches the terminal as text, both ways" {
    command -v busybox > /dev/null || skip "no busybox"
    r=$WORKDIR/bbroot-cp
    rm -rf "$r" "$WORKDIR/cph" "$WORKDIR/cpsrc"
    mkdir -p "$r/bin" "$r/src"
    cp "$(command -v busybox)" "$r/bin/busybox"
    for a in sh sleep true; do ln -s busybox "$r/bin/$a"; done
    e2e_label_for_containers "$r"
    evil=$(printf 'evil\033]0;PWNED\007\033[31mRED\nError: forged line')
    echo data > "$r/src/$evil"
    sh_ container create --name pincp-c --rootfs "$r" /bin/true > /dev/null
    # container to host: a directory of that name where the file goes
    mkdir -p "$WORKDIR/cph/dest/$evil"
    out=$(sh_ container cp "pincp-c:/src/$evil" "$WORKDIR/cph/dest" 2>&1)
    check "out: it fails" 125 $?
    check "out: no escape reaches the terminal" 0 "$(printf '%s' "$out" | grep -c $'\033')"
    check "out: no line of its own that looks like an answer" 0 "$(printf '%s\n' "$out" | grep -c '^Error: forged')"
    # host to container: a directory of that name in the container
    mkdir -p "$r/in/$evil"
    mkdir -p "$WORKDIR/cpsrc"
    echo x > "$WORKDIR/cpsrc/$evil"
    out=$(sh_ container cp "$WORKDIR/cpsrc/$evil" "pincp-c:/in" 2>&1)
    check "in: it fails" 125 $?
    check "in: no escape reaches the terminal" 0 "$(printf '%s' "$out" | grep -c $'\033')"
    check "in: no line of its own that looks like an answer" 0 "$(printf '%s\n' "$out" | grep -c '^Error: forged')"
    sh_ container rm -f pincp-c > /dev/null 2>&1
}

# xattr_of FILE: the value of its extended attribute user.k
xattr_of () {
    python3 -I -c 'import os, sys; print(os.getxattr(sys.argv[1], "user.k").decode())' "$1" 2>&1
}

# xattrs_in TAR: the entries that carry the attribute user.k, with its value
xattrs_in () {
    python3 -I -c '
import sys, tarfile
for m in tarfile.open(sys.argv[1]):
    if "SCHILY.xattr.user.k" in m.pax_headers:
        print(m.name, m.pax_headers["SCHILY.xattr.user.k"])' "$1" 2>&1
}

@test "cp, export and a volume's export and import keep the extended attributes, as podman's" {
    command -v busybox > /dev/null || skip "no busybox"
    r=$WORKDIR/bbroot-xattr
    rm -rf "$r"
    mkdir -p "$r/bin"
    cp "$(command -v busybox)" "$r/bin/busybox"
    ln -s busybox "$r/bin/sleep"
    echo data > "$WORKDIR/xa"
    python3 -I -c 'import os, sys; os.setxattr(sys.argv[1], "user.k", b"v")' "$WORKDIR/xa" 2> /dev/null ||
        skip "no user xattrs in $WORKDIR"
    e2e_label_for_containers "$r"
    sh_ container run -d --name pinxa-c --rootfs "$r" /bin/sleep 100 > /dev/null
    sh_ container cp "$WORKDIR/xa" pinxa-c:/in
    check "cp into the container" "v" "$(xattr_of "$r/in")"
    sh_ container cp pinxa-c:/in "$WORKDIR/xa.out"
    check "cp out of it" "v" "$(xattr_of "$WORKDIR/xa.out")"
    sh_ container export -o "$WORKDIR/xa.tar" pinxa-c
    check "export" "in v" "$(xattrs_in "$WORKDIR/xa.tar")"
    sh_ container rm -f -t 0 pinxa-c > /dev/null 2>&1
    tar -C "$WORKDIR" --xattrs -cf "$WORKDIR/xa.in.tar" xa
    sh_ volume create pinxa-v > /dev/null
    sh_ volume import pinxa-v "$WORKDIR/xa.in.tar"
    sh_ volume export -o "$WORKDIR/xa.v.tar" pinxa-v
    check "the import and the export of a volume" "xa v" "$(xattrs_in "$WORKDIR/xa.v.tar")"
    sh_ volume rm pinxa-v > /dev/null 2>&1
}

@test "cp out of a container keeps the hard links, of a file its owner may not read too, as podman's" {
    command -v busybox > /dev/null || skip "no busybox"
    r=$WORKDIR/bbroot-links
    rm -rf "$r" "$WORKDIR/links.out"
    mkdir -p "$r/bin" "$r/d"
    cp "$(command -v busybox)" "$r/bin/busybox"
    echo data > "$r/d/a"
    ln "$r/d/a" "$r/d/b"
    e2e_label_for_containers "$r"
    sh_ container create --name pinl-c --rootfs "$r" /bin/busybox true > /dev/null
    chmod 0111 "$r/d/a"
    sh_ container cp pinl-c:/d "$WORKDIR/links.out"
    check "cp" 0 $?
    check "both names are the one file" "$(stat -c %i "$WORKDIR/links.out/a")" "$(stat -c %i "$WORKDIR/links.out/b")"
    check "with its mode" 111 "$(stat -c %a "$WORKDIR/links.out/b")"
    sh_ container rm -f pinl-c > /dev/null 2>&1
}

@test "an entry of an archive for the directory itself is for the one it is copied into, as podman's" {
    command -v busybox > /dev/null || skip "no busybox"
    r=$WORKDIR/bbroot-dot
    rm -rf "$r" "$WORKDIR/dot"
    mkdir -p "$r/bin" "$r/tmp" "$WORKDIR/dot"
    cp "$(command -v busybox)" "$r/bin/busybox"
    ln -s busybox "$r/bin/sleep"
    echo data > "$WORKDIR/dot/f"
    chmod 0750 "$WORKDIR/dot"
    tar -C "$WORKDIR/dot" -cf "$WORKDIR/dot.tar" .
    e2e_label_for_containers "$r"
    for how in stopped running; do
        chmod 1777 "$r/tmp"
        sh_ container run -d --name pindot-c --rootfs "$r" /bin/sleep 100 > /dev/null
        [ "$how" = running ] || sh_ container stop -t 0 pindot-c > /dev/null 2>&1
        sh_ container cp - pindot-c:/tmp < "$WORKDIR/dot.tar"
        check "cp into a $how container" 0 $?
        check "the file is there ($how)" data "$(cat "$r/tmp/f")"
        check "the directory has the mode of the archive ($how)" 750 "$(stat -c %a "$r/tmp")"
        sh_ container rm -f -t 0 pindot-c > /dev/null 2>&1
    done
}

# (a call to the engine names at most 64 containers)
@test "stats of more containers than a call names" {
    local i names=() line
    for i in $(seq -w 1 65); do
        sh_ create --name "many$i" "$IMAGE" true > /dev/null
        names+=("many$i")
    done
    check "a row for each, in the order given" "${names[*]}" "$(sh_ stats --no-stream --format '{{.Name}}' "${names[@]}" | tr '\n' ' ' | sed 's/ $//')"
    out=$(sh_ stats --no-stream "${names[@]}" nosuch 2> "$WORKDIR/stats.err")
    check "a name that is not there fails" 125 $?
    check "before anything is printed" "" "$out"
    check_match "and is named" "nosuch" "$(cat "$WORKDIR/stats.err")"

    # two samples of a stream, which ends when the containers are removed
    exec 4< <(timeout 60 "$SH" stats --interval 1 --no-reset --format '{{.Name}}' "${names[@]}" 2> /dev/null 3>&-)
    for i in $(seq 1 130); do
        read -r -t 30 line <&4 || break
    done
    check "the second sample is whole" many65 "$line"
    sh_ container rm -f -t 0 "${names[@]}" > /dev/null
    cat <&4 > /dev/null
    exec 4<&-
}
