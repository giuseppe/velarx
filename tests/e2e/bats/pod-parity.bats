# SPDX-License-Identifier: Apache-2.0
# The options, fields and commands of `pod` that podman has and velarx got for
# parity: each has its effect on the pods and their containers.  Run it
# as an ordinary user for the rootless daemon, or as root.

load helpers
load run_lib

setup_file () {
    # (the tests wait for the trace points of the engine)
    export E2E_TRACE=1
    run_setup_file
}

teardown_file () {
    run_teardown_file
}

teardown () {
    e2e_release_lock
    # (those that join a container go first: they keep it, and it its pod)
    if [ -z "${BATS_TEST_COMPLETED:-}${BATS_TEST_SKIPPED:-}" ]; then
        sh_ container rm -f -t 0 chain2 kept2 ipckept2 mix2 > /dev/null 2>&1
        sh_ container rm -f -t 0 chain1 kept1 ipckept1 > /dev/null 2>&1
    fi
    sh_ pod rm -t 0 -af > /dev/null 2>&1
    run_test_teardown
}

# pod_state NAME: the state podman's inspect gives
pod_state () { sh_ pod inspect --format '{{.State}}' "$1"; }

# running_pod NAME...: pods with a member that sleeps, started
running_pod () {
    local p
    for p in "$@"; do
        sh_ pod create --network none --name "$p" > /dev/null || e2e_die "pod create $p"
        sh_ container run -d --pod "$p" --name "$p-c" "$IMAGE" sleep 300 > /dev/null || e2e_die "run in $p"
    done
}

@test "the lifecycle commands of pods take --all" {
    running_pod pa pb
    out=$(sh_ pod stop -t 0 --all 2>&1)
    check "stop --all prints the two ids" 2 "$(echo "$out" | wc -l)"
    check "stopped the first" Exited "$(pod_state pa)"
    check "and the second" Exited "$(pod_state pb)"
    sh_ pod start -a > /dev/null 2>&1
    check "start --all" Running "$(pod_state pa)"
    check "starts the second too" Running "$(pod_state pb)"
    sh_ pod pause --all > /dev/null 2>&1
    check "pause --all" Paused "$(pod_state pa)"
    check "pause --all, the second" Paused "$(pod_state pb)"
    sh_ pod unpause -a > /dev/null 2>&1
    check "unpause --all" Running "$(pod_state pb)"
    before=$(sh_ container inspect -f '{{.State.StartedAt}}' pa-c)
    sh_ pod restart --all > /dev/null 2>&1
    check "restart --all" 0 $?
    [ "$before" != "$(sh_ container inspect -f '{{.State.StartedAt}}' pa-c)" ]
    check "restart --all started the containers again" 0 $?
    sh_ pod kill --all > /dev/null 2>&1
    check "kill --all" Exited "$(pod_state pa)"
    check "kill --all, the second" Exited "$(pod_state pb)"
    out=$(sh_ pod rm --all 2>&1)
    check "rm --all prints the two ids" 2 "$(echo "$out" | wc -l)"
    check "rm --all removed them" "" "$(sh_ pod ps -q)"
    sh_ pod start --all > /dev/null 2>&1
    check "--all with no pod is no error" 0 $?
}

@test "--latest acts on the pod made last" {
    running_pod la lb
    sh_ pod stop -t 0 --latest > /dev/null 2>&1
    check "stop --latest stopped the last pod" Exited "$(pod_state lb)"
    check "and not the first" Running "$(pod_state la)"
    sh_ pod start -l > /dev/null 2>&1
    check "start --latest" Running "$(pod_state lb)"
    sh_ pod pause -l > /dev/null 2>&1
    check "pause --latest" Paused "$(pod_state lb)"
    check "pause --latest leaves the first" Running "$(pod_state la)"
    sh_ pod unpause -l > /dev/null 2>&1
    check "unpause --latest" Running "$(pod_state lb)"
    sh_ pod kill -l > /dev/null 2>&1
    check "kill --latest" Exited "$(pod_state lb)"
    sh_ pod restart -l > /dev/null 2>&1
    check "restart --latest" Running "$(pod_state lb)"
    check "inspect --latest" "lb" "$(sh_ pod inspect -l --format '{{.Name}}')"
    check_match "top --latest lists the processes" "sleep 300" "$(sh_ pod top -l 2>&1)"
    sh_ pod rm -t 0 -f -l > /dev/null 2>&1
    check "rm --latest removed the last pod" "la" "$(sh_ pod ps --format '{{.Name}}')"
    out=$(sh_ pod start -a -l 2>&1)
    check "--all and --latest conflict" 125 $?
    check_match "and say so" "--all and --latest cannot be used together" "$out"
    out=$(sh_ pod start -l la 2>&1)
    check "--latest and a name conflict" 125 $?
    sh_ pod rm -t 0 -af > /dev/null 2>&1
    out=$(sh_ pod stop -l 2>&1)
    check "no pod, --latest" 125 $?
    check_match "says no such pod" "no such pod" "$out"
    sh_ pod rm -l > /dev/null 2>&1
    check "rm --latest of no pod is 1" 1 $?
}

@test "--pod-id-file of pod start, stop and rm" {
    running_pod ia ib
    sh_ pod inspect --format '{{.Id}}' ia > "$WORKDIR/ia.id"
    sh_ pod stop -t 0 --pod-id-file "$WORKDIR/ia.id" > /dev/null 2>&1
    check "stop --pod-id-file" Exited "$(pod_state ia)"
    check "and not the other pod" Running "$(pod_state ib)"
    sh_ pod start --pod-id-file "$WORKDIR/ia.id" > /dev/null 2>&1
    check "start --pod-id-file" Running "$(pod_state ia)"
    out=$(sh_ pod start --pod-id-file "$WORKDIR/nosuch" 2>&1)
    check "a missing file" 125 $?
    check_match "is said as podman does" "reading pod ID file: open .*nosuch: no such file or directory" "$out"
    sh_ pod rm -t 0 -f --pod-id-file "$WORKDIR/ia.id" > /dev/null 2>&1
    check "rm --pod-id-file" 0 $?
    check "removed the pod" 1 "$(sh_ pod exists ia; echo $?)"
    check "and the file" 1 "$([ -e "$WORKDIR/ia.id" ]; echo $?)"
    check "the other pod stays" Running "$(pod_state ib)"
    out=$(sh_ pod rm -t 3 ib 2>&1)
    check "--time needs --force" 125 $?
    check_match "and says so" "--force option must be specified to use the --time option" "$out"
    out=$(sh_ pod rm ib 2>&1)
    check "rm of a pod whose member runs, without --force" 125 $?
    check_match "says why, as podman" "cannot remove container [0-9a-f]+ as it is running" "$out"
    check "and leaves the pod" Running "$(pod_state ib)"
    check "and its member" running "$(sh_ container inspect --format '{{.State.Status}}' ib-c)"
    id=$(sh_ pod inspect --format '{{.Id}}' ib)
    check "a prefix of the ID names the pod" ib "$(sh_ pod inspect --format '{{.Name}}' "${id:0:12}")"
    check "pod ps -q has the whole IDs" "$id" "$(sh_ pod ps -q --filter name=ib)"
    check "kill prints the ID, as podman" "$id" "$(sh_ pod kill ib)"
    check "rm -f of a prefix of the ID prints the ID" "$id" "$(sh_ pod rm -t 0 -f "${id:0:12}")"
    check "and removes the pod" 1 "$(sh_ pod exists ib; echo $?)"
}

@test "pod ps: --sort, --ctr-ids, --ctr-names, --ctr-status, --ns, --latest and the container fields" {
    sh_ pod create --network none --name sa > /dev/null
    sh_ pod create --network none --name sb > /dev/null
    sh_ container create --pod sb --name sb1 "$IMAGE" sleep 300 > /dev/null
    sh_ container create --pod sb --name sb2 "$IMAGE" sleep 300 > /dev/null
    check "default: the newest first" "sb sa" "$(sh_ pod ps --format '{{.Name}}' | tr '\n' ' ' | sed 's/ $//')"
    check "--sort created" "sb sa" "$(sh_ pod ps --sort created --format '{{.Name}}' | tr '\n' ' ' | sed 's/ $//')"
    check "--sort name" "sa sb" "$(sh_ pod ps --sort name --format '{{.Name}}' | tr '\n' ' ' | sed 's/ $//')"
    check "--sort number" "sa sb" "$(sh_ pod ps --sort number --format '{{.Name}}' | tr '\n' ' ' | sed 's/ $//')"
    check "--sort id" "$(sh_ pod ps --format '{{.Id}}' | sort | tr '\n' ' ')" "$(sh_ pod ps --sort id --format '{{.Id}}' | tr '\n' ' ')"
    out=$(sh_ pod ps --sort bogus 2>&1)
    check "--sort of nothing" 125 $?
    check_match "says the choices" "invalid option for --sort, options are: created, id, name, number, or status" "$out"
    check "--latest" "sb" "$(sh_ pod ps --latest --format '{{.Name}}')"
    out=$(sh_ pod ps --ctr-names)
    check_match "--ctr-names has the column" "NAMES" "$out"
    sbid=$(sh_ pod inspect --format '{{.Id}}' sb)
    check_match "and the names" "${sbid:0:12}-infra,sb1,sb2" "$out"
    out=$(sh_ pod ps --ctr-ids --ctr-status --no-trunc)
    check_match "--ctr-ids has the column" "IDS" "$out"
    check_match "--ctr-status has the column" "STATUS" "$out"
    check_match "and the states" "created,created,created" "$out"
    infra=$(sh_ pod inspect --format '{{.InfraContainerID}}' sb)
    check_match "--no-trunc gives the whole ids" "$infra," "$(sh_ pod ps --ctr-ids --no-trunc)"
    check_match "--ns has the columns" "CGROUP +NAMESPACES" "$(sh_ pod ps --ns)"
    check "the fields" "sb1,sb2" "$(sh_ pod ps --filter name=sb --format '{{.ContainerNames}}' | sed 's/^[^,]*,//')"
    check "the statuses" "created,created,created" "$(sh_ pod ps --filter name=sb --format '{{.ContainerStatuses}}')"
    check "the ids are short" 12 "$(sh_ pod ps --filter name=sb --format '{{.ContainerIds}}' | cut -d, -f1 | wc -c | awk '{print $1 - 1}')"
    check "the restarts" 0 "$(sh_ pod ps --filter name=sb --format '{{.Restarts}}')"
    out=$(sh_ pod ps -q --format '{{.Name}}' 2>&1)
    check "--quiet and --format conflict" 125 $?
    check_match "and say so" "quiet and format cannot be used together" "$out"
    out=$(sh_ pod ps --filter name 2>&1)
    check "a filter without a value" 125 $?
    check_match "is said" "filter input must be in the form of filter=value: name is invalid" "$out"
}

@test "pod stats: --format, --no-stream, --latest, --all" {
    running_pod sta stb
    out=$(sh_ pod stats --no-stream)
    check_match "the header" "^POD +CID +NAME +CPU % +MEM USAGE/ LIMIT +MEM % +NET IO +BLOCK IO +PIDS" "$out"
    check_match "a row for the member" "sta-c" "$out"
    check_match "and for the other pod" "stb-c" "$out"
    staid=$(sh_ pod inspect --format '{{.Id}}' sta)
    stbid=$(sh_ pod inspect --format '{{.Id}}' stb)
    check_match "and the infra container" "${staid:0:12}-infra" "$out"
    check "--format" "${staid:0:12}-infra sta-c" "$(sh_ pod stats --no-stream --format '{{.Name}}' sta | tr '\n' ' ' | sed 's/ $//')"
    check_match "--format table has a header" "^NAME +CPU %" "$(sh_ pod stats --no-stream --format 'table {{.Name}}\t{{.CPU}}' sta)"
    pod=$(sh_ pod inspect --format '{{.Id}}' sta)
    check "the pod field is the short id" "${pod:0:12}" "$(sh_ pod stats --no-stream --format '{{.Pod}}' sta | sort -u)"
    check "the fields" "yes" "$(sh_ pod stats --no-stream --format '{{.CID}} {{.CPU}} {{.MemUsage}} {{.MemUsageBytes}} {{.Mem}} {{.NetIO}} {{.BlockIO}} {{.PIDS}}' sta | head -1 | grep -q 'no value' && echo no || echo yes)"
    check "json" "2" "$(sh_ pod stats --no-stream --format json sta | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(len(d)); assert d[0]["Pod"] and d[0]["CID"] and d[0]["Name"]')"
    check "--latest" "${stbid:0:12}-infra stb-c" "$(sh_ pod stats --no-stream --latest --format '{{.Name}}' | tr '\n' ' ' | sed 's/ $//')"
    check "--all" "4" "$(sh_ pod stats --no-stream -a --format '{{.Name}}' | wc -l)"
    out=$(sh_ pod stats -a -l 2>&1)
    check "--all and --latest conflict" 125 $?
    check_match "and say so" "--all, --latest and arguments cannot be used together" "$out"
    out=$(sh_ pod stats --no-stream nosuch 2>&1)
    check "a missing pod" 125 $?
    check_match "is said" "unable to get list of pods: no pod with name or ID nosuch found: no such pod" "$out"
    sh_ pod rm -t 0 -af > /dev/null
    out=$(sh_ pod stats --no-stream)
    check_match "no pods: a row of dashes" "^-- +-- +-- " "$out"
}

@test "pod top: the processes of the containers, descriptors" {
    running_pod tpa
    out=$(sh_ pod top tpa)
    check_match "the title row" "^USER +PID +PPID" "$out"
    check_match "the infra process" "pause|catatonit" "$out"
    check_match "and the member's" "sleep 300" "$out"
    out=$(sh_ pod top tpa pid comm)
    check_match "descriptors" "^PID +COMMAND" "$out"
    check_match "of the member" " sleep" "$out"
    out=$(sh_ pod top nosuch 2>&1)
    check "a missing pod" 125 $?
    check_match "is said" "no pod with name or ID nosuch found: no such pod" "$out"
    out=$(sh_ pod top 2>&1)
    check "no pod" 125 $?
    check_match "is said" "you must provide the name or id of a running pod" "$out"
    sh_ pod create --network none --name tpb > /dev/null
    check "a pod that does not run: nothing, as podman" "" "$(sh_ pod top tpb)"
}

@test "pod inspect without --format is podman's document" {
    sh_ pod create --network none --name ipa > /dev/null
    out=$(sh_ pod inspect ipa)
    check "an array" 1 "$(echo "$out" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(len(d))')"
    check "its name" ipa "$(echo "$out" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)[0]["Name"])')"
    out=$(sh_ pod inspect ipa nosuch 2>&1)
    check "a missing pod fails" 125 $?
    check_match "and is said" "Error: no such pod nosuch" "$out"
    out=$(sh_ pod inspect 2>&1)
    check "no pod" 125 $?
    check "and says it as podman" "Error: no names or ids specified" "$out"
    out=$(sh_ pod inspect --latest ipa 2>&1)
    check "--latest and a pod" "Error: --latest and arguments cannot be used together" "$out"
    check "podman's nil lists and no empty labels" "None None None False False" \
        "$(sh_ pod inspect ipa | python3 -I -c 'import json,sys; d=json.load(sys.stdin)[0]; i=d["InfraConfig"]; print(i["DNSServer"], i["DNSSearch"], i["HostAdd"], "Labels" in d, "Namespace" in d)')"
    check "a template sees Go's zero values" "map[] [] []" \
        "$(sh_ pod inspect ipa --format '{{.Labels}} {{.InfraConfig.DNSServer}} {{.InfraConfig.HostAdd}}')"
    sh_ pod create --network none -l c=d -l a=b --name ipb > /dev/null
    check "pod ps: the labels are a text, by key" 'a=b,c=d d' "$(sh_ pod ps --filter name=ipb --format '{{.Labels}} {{.Label "c"}}')"
    out=$(sh_ pod start nosuch 2>&1)
    check "a missing pod: podman's words" "Error: no pod with name or ID nosuch found: no such pod" "$out"
}

@test "pod create --device, --gpus: the infra container and the members have them" {
    # (no CDI device: a host with a spec of nvidia.com/gpu in /etc/cdi has them)
    mkdir -p "$WORKDIR/cdi"
    events_daemon "[containers]
cdi_spec_dirs = [\"$WORKDIR/cdi\"]"
    sh_ pod create --network none --device /dev/null:/dev/podnull --name dev1 > /dev/null
    check "pod create --device" 0 $?
    check "a member has the device" "1, 3" "$(sh_ container run --rm --pod dev1 "$IMAGE" sh -c 'ls -l /dev/podnull' | awk '{print $5 $6}' | sed 's/,/, /')"
    check "inspect has the device" "/dev/podnull" "$(sh_ pod inspect dev1 --format '{{range .Devices}}{{.path}}{{end}}')"
    out=$(sh_ pod create --network none --gpus all gpupod 2>&1)
    check "--gpus asks the CDI devices" 125 $?
    check_match "and says which" "nvidia.com/gpu=all" "$out"
    out=$(sh_ pod create --network none --device /dev/nosuch nodev 2>&1)
    check "a device that is not there" 125 $?
    events_daemon ""
}

@test "pod create --volumes-from, --volume: the members have the volumes" {
    sh_ volume create pvol > /dev/null
    sh_ container run -d --name vsrc --log-driver k8s-file -v pvol:/data "$IMAGE" sh -c 'echo shared > /data/f; echo ready; sleep 300' > /dev/null
    wait_log vsrc ready || e2e_die "vsrc did not write its file"
    sh_ pod create --network none --volumes-from vsrc:ro --name vf > /dev/null
    check "pod create --volumes-from" 0 $?
    check "a member sees the file" "shared" "$(sh_ container run --rm --pod vf "$IMAGE" cat /data/f)"
    sh_ container run --rm --pod vf "$IMAGE" sh -c 'echo x > /data/g' > /dev/null 2>&1
    check "and :ro is there" 1 $?
    check "inspect has the source container" "vsrc:ro" "$(sh_ pod inspect vf --format '{{.VolumesFrom}}' | tr -d '[]')"
    out=$(sh_ pod create --network none --volumes-from nosuchctr x 2>&1)
    check "a missing container" 125 $?
    check_match "is said" "looking up container \"nosuchctr\" for volumes-from" "$out"
    sh_ pod rm -t 0 -f vf > /dev/null
    sh_ container rm -t 0 -f vsrc > /dev/null
    sh_ volume rm pvol > /dev/null
}

@test "pod rm: the anonymous volumes of the members go, the named and the shared ones stay" {
    local before anon shared
    sh_ volume create pnamed > /dev/null
    before=$(sh_ volume ls -q | sort)
    sh_ pod create --network none --name pv > /dev/null
    sh_ container create --pod pv --name pv-a -v /anon -v pnamed:/n "$IMAGE" true > /dev/null
    sh_ container create --pod pv --name pv-b --volumes-from pv-a "$IMAGE" true > /dev/null
    check "an anonymous volume was made" 1 "$(sh_ volume ls -q | sort | comm -13 <(echo "$before") - | wc -l)"
    sh_ pod rm -t 0 -f pv > /dev/null
    check "pod rm" 0 $?
    check "it went with the pod, the named one stays" "$before" "$(sh_ volume ls -q | sort)"
    # one that a container out of the pod uses too
    sh_ pod create --network none --name pv > /dev/null
    sh_ container create --pod pv --name pv-a -v /anon "$IMAGE" true > /dev/null
    sh_ container create --name pv-out --volumes-from pv-a "$IMAGE" true > /dev/null
    shared=$(sh_ volume ls -q | sort)
    sh_ pod rm -t 0 -f pv > /dev/null
    check "pod rm with a shared volume" 0 $?
    check "the volume another container uses stays" "$shared" "$(sh_ volume ls -q | sort)"
    sh_ container rm -v pv-out > /dev/null
    check "and goes with that one" "$before" "$(sh_ volume ls -q | sort)"
    # pod prune removes a pod as pod rm does
    sh_ pod create --network none --name pv > /dev/null
    sh_ container create --pod pv -v /anon "$IMAGE" true > /dev/null
    sh_ pod prune -f > /dev/null
    check "pod prune" "$before" "$(sh_ volume ls -q | sort)"
    sh_ volume rm pnamed > /dev/null
}

@test "pod create --hosts-file, --no-hosts, --no-hostname, --label-file, --pod-id-file" {
    printf '10.9.8.7 base.test\n' > "$WORKDIR/hosts.base"
    sh_ pod create --network none --hosts-file "$WORKDIR/hosts.base" --name hf > /dev/null
    check_match "the base file is in the members' /etc/hosts" "^10.9.8.7[[:space:]]+base.test" \
        "$(sh_ container run --rm --pod hf "$IMAGE" cat /etc/hosts)"
    check "inspect has it" "$WORKDIR/hosts.base" "$(sh_ pod inspect hf --format '{{.InfraConfig.HostsFile}}')"
    sh_ pod create --network none --no-hosts --name nh > /dev/null
    check "--no-hosts: the image's /etc/hosts" 0 "$(sh_ container run --rm --pod nh "$IMAGE" grep -c host.containers.internal /etc/hosts)"
    check "inspect has it" true "$(sh_ pod inspect nh --format '{{.InfraConfig.NoManageHosts}}')"
    check "the others get the pod's names" 1 "$(sh_ container run --rm --pod hf "$IMAGE" grep -c host.containers.internal /etc/hosts)"
    out=$(sh_ pod create --network none --no-hosts --add-host a:1.2.3.4 bad 2>&1)
    check "--no-hosts with --add-host" 125 $?
    check_match "is said" "--no-hosts and --add-host cannot be set together" "$out"
    sh_ pod create --network none --no-hostname --name nhn > /dev/null
    [ "$(sh_ container run --rm --pod hf "$IMAGE" cat /etc/hostname)" = "hf" ]
    check "a pod writes the /etc/hostname of the members" 0 $?
    check "--no-hostname: the /etc/hostname of the image stays" "localhost" "$(sh_ container run --rm --pod nhn "$IMAGE" cat /etc/hostname)"
    check "inspect has it" true "$(sh_ pod inspect nhn --format '{{.InfraConfig.NoManageHostname}}')"
    printf '# a comment\n\nfrom=file\nboth=file\nbare\n' > "$WORKDIR/labels"
    BARE=envvalue sh_ pod create --network none --label-file "$WORKDIR/labels" -l both=cli -l emptyone --name lf --pod-id-file "$WORKDIR/lf.id" > /dev/null
    check "--label-file" "file" "$(sh_ pod inspect lf --format '{{.Labels.from}}')"
    check "--label wins" "cli" "$(sh_ pod inspect lf --format '{{.Labels.both}}')"
    check "a label without a value" "" "$(sh_ pod inspect lf --format '{{.Labels.emptyone}}')"
    check "--pod-id-file" "$(sh_ pod inspect lf --format '{{.Id}}')" "$(cat "$WORKDIR/lf.id")"
    out=$(sh_ pod create --network none --label-file "$WORKDIR/nosuch" x 2>&1)
    check "a missing label file" 125 $?
    check_match "is said" "unable to process labels: open .*nosuch: no such file or directory" "$out"
    out=$(sh_ pod create --network none --pod-id-file /nonexistent/dir/id x 2>&1)
    check "a pod ID file that cannot be written" 125 $?
    check "leaves no pod" 1 "$(sh_ pod exists x; echo $?)"
    echo keep > "$WORKDIR/kept.id"
    out=$(sh_ pod create --network none --name lf --pod-id-file "$WORKDIR/kept.id" 2>&1)
    check "a pod that is not made" 125 $?
    check "says it as podman" 'Error: adding pod to state: name "lf" is in use: pod already exists' "$out"
    check "leaves the file that was there" keep "$(cat "$WORKDIR/kept.id")"
    sh_ pod create --network none --name lf2 --pod-id-file "$WORKDIR/kept.id" > /dev/null
    check "a made pod replaces what the file had" "$(sh_ pod inspect lf2 --format '{{.Id}}')" "$(cat "$WORKDIR/kept.id")"
    sh_ pod create --network none --pod-id-file "$WORKDIR/gone.id" --name lf > /dev/null 2>&1
    check "a file it made goes when the pod is not made" 1 "$([ -e "$WORKDIR/gone.id" ]; echo $?)"
}

@test "pod create --pid host, --uts host, --mac-address, --share-parent, --shm-size-systemd, --subuidname" {
    sh_ pod create --network none --pid host --uts host --name hostns > /dev/null
    check "--pid host: the members are in the PID namespace of the host" "$(readlink /proc/self/ns/pid)" \
        "$(sh_ container run --rm --pod hostns "$IMAGE" readlink /proc/self/ns/pid)"
    check "--uts host: and in the UTS namespace" "$(readlink /proc/self/ns/uts)" \
        "$(sh_ container run --rm --pod hostns "$IMAGE" readlink /proc/self/ns/uts)"
    check "with the name of the host" "$(hostname)" "$(sh_ container run --rm --pod hostns "$IMAGE" hostname)"
    check "inspect says pid host" host "$(sh_ pod inspect hostns --format '{{.InfraConfig.PidNS}}')"
    check "and uts host" host "$(sh_ pod inspect hostns --format '{{.InfraConfig.UtsNS}}')"
    sh_ pod create --network none --pid private --uts private --name privns > /dev/null
    [ "$(readlink /proc/self/ns/uts)" != "$(sh_ container run --rm --pod privns "$IMAGE" readlink /proc/self/ns/uts)" ]
    check "private: a namespace of its own" 0 $?
    out=$(sh_ pod create --network none --pid ns:/proc/1/ns/pid x 2>&1)
    check "--pid ns:" 125 $?
    check_match "is refused with the reason" "the pid namespace mode .ns:/proc/1/ns/pid. is not supported for pods" "$out"
    out=$(sh_ pod create --network none --uts host --hostname h x 2>&1)
    check "--uts host with a hostname" 125 $?
    check_match "is refused, in podman's words" "invalid config provided: cannot set hostname when running in the host UTS namespace: invalid configuration" "$out"
    out=$(sh_ pod create --mac-address zz x 2>&1)
    check "a bad --mac-address" 125 $?
    check_match "is said" "address zz: invalid MAC address" "$out"
    sh_ pod create --mac-address 02:42:ac:11:00:99 --name macpod > /dev/null
    check "--mac-address is in the pod" "02:42:ac:11:00:99" "$(sh_ pod inspect macpod --format '{{.InfraConfig.StaticMAC}}')"
    out=$(sh_ pod create --share-parent=false --share cgroup,net x 2>&1)
    check "--share-parent=false with --share cgroup" 125 $?
    check_match "conflicts as in podman" "cannot define the pod as the cgroup parent at the same time as joining the infra container's cgroupNS" "$out"
    sh_ pod create --network none --shm-size-systemd 20m --name ssd > /dev/null
    check "--shm-size-systemd" 0 $?
    out=$(sh_ pod create --shm-size-systemd lots x 2>&1)
    check "a bad --shm-size-systemd" 125 $?
    if [ "$(id -u)" != 0 ]; then
        out=$(sh_ pod create --subuidname nosuchuser x 2>&1)
        check "--subuidname as a user" 125 $?
        check_match "is for root" "--subuidname and --subgidname are for containers run by root" "$out"
    fi
    out=$(sh_ pod create --userns private --subuidname u x 2>&1)
    check "--userns with --subuidname" 125 $?
    check_match "conflict" "mutually exclusive" "$out"
}

@test "pod clone: the spec of the pod with a name, --destroy, --start" {
    sh_ pod create --network none --name co -l a=b --hostname chost --add-host x:1.2.3.4 > /dev/null
    sh_ pod clone co cc > /dev/null
    check "pod clone" 0 $?
    check "the copy has the settings" "chost map[a:b] [x:1.2.3.4]" \
        "$(sh_ pod inspect cc --format '{{.Hostname}} {{.Labels}} {{.InfraConfig.HostAdd}}')"
    check "the original stays" 0 "$(sh_ pod exists co; echo $?)"
    sh_ pod clone --destroy --start -l c=d -h other co cd > /dev/null
    check "--destroy removes the original" 1 "$(sh_ pod exists co; echo $?)"
    check "--start starts the copy" Running "$(pod_state cd)"
    check "-h and -l change it" "other map[a:b c:d]" "$(sh_ pod inspect cd --format '{{.Hostname}} {{.Labels}}')"
    sh_ container run -d --pod cd --name cdc "$IMAGE" sleep 300 > /dev/null
    sh_ container create --pod cd --name cdd "$IMAGE" sleep 300 > /dev/null
    id=$(sh_ pod clone cd y)
    check "a pod with containers is cloned with them" "cdc-clone cdd-clone" \
        "$(sh_ ps -a --filter pod=y --format '{{.Names}}' | grep -v infra | sort | tr '\n' ' ' | sed 's/ $//')"
    check "the copy is stopped" Created "$(pod_state y)"
    check "the infra container is named after the original's" "$(sh_ ps -a --filter pod=cd --format '{{.Names}}' | grep infra)-clone" \
        "$(sh_ ps -a --filter pod=y --format '{{.Names}}' | grep infra)"
    check "the original is untouched" "cdc cdd" "$(sh_ ps -a --filter pod=cd --format '{{.Names}}' | grep -v infra | sort | tr '\n' ' ' | sed 's/ $//')"
    out=$(sh_ pod clone nosuch z 2>&1)
    check "a missing pod" 125 $?
    sh_ pod create --network none --name cn > /dev/null
    sh_ pod clone cn > /dev/null
    sh_ pod clone cn > /dev/null
    check "the names of copies are podman's" "cn-clone1 cn-clone cn" \
        "$(sh_ pod ps --filter name=cn --format '{{.Name}}' | tr '\n' ' ' | sed 's/ $//')"
    out=$(sh_ pod clone --destroy cn cn-clone 2>&1)
    check "a copy that cannot be made" 125 $?
    check "leaves the pod with --destroy" 0 "$(sh_ pod exists cn; echo $?)"
}

@test "pod clone: the options of pod create change the copy" {
    sh_ pod create --network none --name cl1 --sysctl kernel.msgmax=7777 --security-opt label=disable --volume "$WORKDIR:/vo1:ro" > /dev/null
    sh_ pod clone --pid host --uts host --device /dev/null:/dev/clnull --volume "$WORKDIR:/vo2" --sysctl kernel.msgmnb=9999 \
        --shm-size 33m --restart on-failure:2 --cgroup-parent clgroup.slice --security-opt seccomp=unconfined \
        --memory 200m --cpu-shares 300 cl1 cl2 > /dev/null
    check "pod clone with options" 0 $?
    check "--pid host" host "$(sh_ pod inspect cl2 --format '{{.InfraConfig.PidNS}}')"
    check "--uts host" host "$(sh_ pod inspect cl2 --format '{{.InfraConfig.UtsNS}}')"
    check "the original keeps its namespaces" "private private" "$(sh_ pod inspect cl1 --format '{{.InfraConfig.PidNS}} {{.InfraConfig.UtsNS}}')"
    check "--device" "/dev/clnull" "$(sh_ pod inspect cl2 --format '{{range .Devices}}{{.path}}{{end}}')"
    check "the volumes replace the pod's" "/vo2" \
        "$(sh_ container run --rm --pod cl2 "$IMAGE" sh -c 'echo; ls -d /vo1 /vo2 2> /dev/null | tr "\n" " "' | tail -1 | sed 's/ $//')"
    check "the original keeps its volume" "/vo1" \
        "$(sh_ container run --rm --pod cl1 "$IMAGE" sh -c 'echo; ls -d /vo1 /vo2 2> /dev/null | tr "\n" " "' | tail -1 | sed 's/ $//')"
    check "the sysctls replace the pod's" "8192 9999" \
        "$(sh_ container run --rm --pod cl2 "$IMAGE" sh -c 'echo $(cat /proc/sys/kernel/msgmax) $(cat /proc/sys/kernel/msgmnb)')"
    check "--shm-size" "34603008" "$(sh_ container run --rm --pod cl2 "$IMAGE" stat -f -c '%b*%S' /dev/shm | awk -F'*' '{print $1*$2}')"
    check "--restart" "on-failure:2" "$(sh_ container run -d --pod cl2 --name cl2c "$IMAGE" true >/dev/null; sh_ container inspect cl2c --format '{{.HostConfig.RestartPolicy.Name}}:{{.HostConfig.RestartPolicy.MaximumRetryCount}}')"
    sh_ pod clone --infra-command "/pause 99" --infra-conmon-pidfile "$WORKDIR/cl3.pid" cl1 cl3 > /dev/null
    check "--infra-command" "/pause 99" "$(sh_ ps -a --filter pod=cl3 --format '{{.Command}}')"
    out=$(sh_ pod clone --uidmap 0:1:1 --subuidname u cl1 x 2>&1)
    check "options that conflict" 125 $?
    check_match "are refused" "mutually exclusive" "$out"
    out=$(sh_ pod clone --shm-size lots cl1 x 2>&1)
    check "a bad value" 125 $?
    check "makes no pod" 1 "$(sh_ pod exists x; echo $?)"
}

@test "create --init-ctr: init containers run to their end before the others when the pod starts" {
    sh_ pod create --network none --name ip > /dev/null
    sh_ container create --pod ip --name once1 --init-ctr once "$IMAGE" true > /dev/null
    check "create --init-ctr once" 0 $?
    sh_ container create --pod ip --name always1 --init-ctr always "$IMAGE" sh -c 'echo ran >> /dev/null' > /dev/null
    # the main container needs the file the init container makes in a volume
    sh_ volume create initvol > /dev/null
    sh_ container create --pod ip --name seed --init-ctr once -v initvol:/v "$IMAGE" sh -c 'echo seeded > /v/f' > /dev/null
    sh_ container create --pod ip --name main1 -v initvol:/v "$IMAGE" sh -c 'cat /v/f; sleep 300' > /dev/null
    out=$(sh_ pod start ip 2>&1)
    check "pod start" 0 $?
    check "a once container is removed after it ran" 1 "$(sh_ container exists once1; echo $?)"
    check "the one that seeds the volume too" 1 "$(sh_ container exists seed; echo $?)"
    check "an always container stays, exited" exited "$(state_of always1)"
    check "the main container ran after the init containers" "seeded" "$(sh_ container logs main1 2>&1)"
    check "the pod runs" Running "$(pod_state ip)"
    check "pod ps counts the init container" 3 "$(sh_ pod ps --format '{{.NumberOfContainers}}')"
    started=$(sh_ container inspect -f '{{.State.StartedAt}}' always1)
    sh_ pod stop -t 0 ip > /dev/null
    sh_ pod start ip > /dev/null
    [ "$started" != "$(sh_ container inspect -f '{{.State.StartedAt}}' always1)" ]
    check "an always container runs at each start" 0 $?
    sh_ pod restart ip > /dev/null
    check "pod restart" 0 $?
    sh_ pod pause ip > /dev/null
    check "pause skips the exited init container" Paused "$(pod_state ip)"
    sh_ pod unpause ip > /dev/null
    out=$(sh_ container create --init-ctr once "$IMAGE" true 2>&1)
    check "--init-ctr without a pod" 125 $?
    check_match "is said" "must specify pod value with init-ctr" "$out"
    out=$(sh_ container create --pod ip --init-ctr sometimes "$IMAGE" true 2>&1)
    check "a bad type" 125 $?
    check_match "is said" "init-ctr value must be 'always' or 'once'" "$out"
    sh_ pod rm -t 0 -f ip > /dev/null
    sh_ volume rm initvol > /dev/null
    sh_ pod create --network none --name fp > /dev/null
    sh_ container create --pod fp --name failinit --init-ctr once "$IMAGE" sh -c 'exit 3' > /dev/null
    sh_ container create --pod fp --name failmain "$IMAGE" sleep 300 > /dev/null
    out=$(sh_ pod start fp 2>&1)
    check "a failing init container fails the start" 125 $?
    check_match "and its code is said" "init container .* exited with code 3" "$out"
    check "the other containers did not start" created "$(state_of failmain)"
}

@test "the members of a pod share the /dev/shm of the infra container" {
    sh_ pod create --network none --name shp > /dev/null || e2e_die "pod create"
    sh_ container run --rm --pod shp "$IMAGE" touch /dev/shm/test1 || e2e_die "touch"
    out=$(sh_ container run --rm --pod shp "$IMAGE" ls /dev/shm/test1 2>&1)
    check "a member finds the file another one made" /dev/shm/test1 "$out"
    sh_ container run -d --pod shp --name shp-a "$IMAGE" sleep 300 > /dev/null || e2e_die "run a"
    check "a running member sees it too" /dev/shm/test1 "$(sh_ container exec shp-a ls /dev/shm/test1 2>&1)"
    # the file is the infra's, gone when the pod stops
    sh_ pod stop -t 0 shp > /dev/null 2>&1
    sh_ pod start shp > /dev/null 2>&1
    check "a restarted pod has an empty /dev/shm" "" "$(sh_ container exec shp-a ls /dev/shm 2>&1)"
    # a container of another pod does not
    sh_ pod create --network none --name shq > /dev/null || e2e_die "pod create"
    sh_ container run --rm --pod shq "$IMAGE" sh -c 'ls /dev/shm | wc -l' > "$WORKDIR/shq" 2>&1
    check "another pod has its own" 0 "$(cat "$WORKDIR/shq")"
}

@test "--ipc container:ID of a shareable container shares its /dev/shm" {
    sh_ container run -d --ipc shareable --name shc "$IMAGE" sleep 300 > /dev/null || e2e_die "run"
    sh_ container run --rm --ipc container:shc "$IMAGE" touch /dev/shm/f1 || e2e_die "touch"
    check "the target sees the file" /dev/shm/f1 "$(sh_ container exec shc ls /dev/shm/f1 2>&1)"
    # a private target cannot be joined, as podman says
    sh_ container run -d --ipc private --name shd "$IMAGE" sleep 300 > /dev/null || e2e_die "run d"
    out=$(sh_ container run --rm --ipc container:shd "$IMAGE" touch /dev/shm/f2 2>&1)
    check "a private target cannot be joined" 125 $?
    check_match "in podman's words" "non-shareable IPC" "$out"
    sh_ container rm -t 0 -f shc shd > /dev/null 2>&1
}

@test "the /dev/shm of a pod is in no mount table, and no monitor has another's" {
    local i c pid infra
    for i in 1 2 3 4; do
        sh_ pod create --network none --name sm$i > /dev/null || e2e_die "pod create"
        sh_ container run -d --pod sm$i --name sm$i-c "$IMAGE" sleep 300 > /dev/null || e2e_die "run"
    done
    # (a /dev/shm the engine mounted would be on mon/ID/shm: field 5)
    shm_mounts () { awk '$5 ~ "/mon/[0-9a-f]+/shm$"' "$1" | wc -l; }
    if [ "$(id -u)" = 0 ]; then
        check "the engine's table has none" 0 "$(shm_mounts /proc/self/mountinfo)"
    else
        check "the engine's table has none" 0 "$(sh_ unshare cat /proc/self/mountinfo | shm_mounts /dev/stdin)"
    fi
    for i in 1 2 3 4; do
        infra=$(sh_ pod inspect --format '{{.InfraContainerID}}' sm$i)
        for c in "$infra" sm$i-c; do
            pid=$(sh_ container inspect --format '{{.State.ConmonPid}}' "$c")
            check "the monitor of $c has none" 0 "$(shm_mounts "/proc/$pid/mountinfo")"
        done
    done
    sh_ container exec sm1-c sh -c 'echo hi > /dev/shm/f' || e2e_die "exec"
    check "a member of the pod has it" hi "$(sh_ container run --rm --pod sm1 "$IMAGE" cat /dev/shm/f 2>&1)"
    check "a member of another has its own" "" "$(sh_ container exec sm2-c ls /dev/shm 2>&1)"
    check "it is a tmpfs" tmpfs "$(sh_ container exec sm1-c stat -f -c %T /dev/shm 2>&1)"
    # (the descriptor the runtime binds it by does not reach the container)
    check "the init has no other descriptor" "0 1 2" "$(sh_ container exec sm1-c ls /proc/1/fd | xargs)"
    sh_ pod rm -f -t 0 sm1 sm2 sm3 sm4 > /dev/null 2>&1
}

@test "pod create --blkio-weight: the inspect, the refusals of the device limits" {
    out=$(sh_ pod create --blkio-weight 50 --name bw1 2>&1) || e2e_die "pod create: $out"
    check "the weight is in the inspect" 50 "$(sh_ pod inspect --format '{{.BlkioWeight}}' bw1 2>&1 | head -1)"
    out=$(sh_ pod create --device-read-bps /dev/null:1mb 2>&1)
    check "a device that is no block device is refused" "Error: /dev/null: not a block device" "$out"
    out=$(sh_ pod create --device-write-bps sda:1mb 2>&1)
    check "a path outside /dev" "Error: bad format for device path: sda:1mb" "$out"
    out=$(sh_ pod create --blkio-weight-device /dev/nosuch:50 2>&1)
    check "a device that is not there" "Error: bad --blkio-weight-device: could not parse device /dev/nosuch: no such file or directory" "$out"
    out=$(sh_ pod create --blkio-weight abc 2>&1)
    [[ "$out" == "Error: invalid value for blkio-weight: "* ]]
    check "a weight that is no number" 0 $?
    out=$(sh_ pod create --cgroups disabled --blkio-weight 50 2>&1)
    [[ "$out" == *"without cgroups"* ]]
    check "--cgroups=disabled refuses the limit" 0 $?
}

# A member that its monitor removes (--rm) leaves no cgroup behind: the
# removal of the pod finds the cgroup of the pod empty and does not wait.
# (through the engine service: its monitors are in cgroups of their own)
@test "a member removed by its monitor leaves no cgroup, pod rm does not wait" {
    [ "$(id -u)" = 0 ] || [ -d "$XDG_RUNTIME_DIR/systemd" ] || skip "no cgroups of the engine"
    sc pod create --name rmpod > /dev/null
    check "a member with --rm" ok "$(sc container run --rm --pod rmpod "$IMAGE" echo ok)"
    cg=$(sc pod inspect --format '{{.CgroupPath}}' rmpod)
    check_match "the pod has a cgroup" "^/." "$cg"
    # (the monitor answers `run` before it removes the cgroup of the member:
    # its rmdir is waited for, not counted at once; the `runtime` of the
    # monitors of the pod goes with the pod)
    cgroup_dirs () { find "/sys/fs/cgroup$cg" -mindepth 1 -maxdepth 1 -type d ! -name runtime | wc -l; }
    infra=$(sc pod inspect --format '{{.InfraContainerID}}' rmpod)
    for d in "/sys/fs/cgroup$cg"/*/; do
        case $(basename "$d") in
        "$infra" | runtime) ;;
        *) e2e_wait_gone "${d%/}" 30 || true ;;
        esac
    done
    check "the cgroup of the pod has the infra container's only" 1 "$(cgroup_dirs)"
    local start=$SECONDS
    sc pod rm -t 0 -f rmpod > /dev/null
    check "pod rm -t 0 -f does not wait for the cgroup" yes "$([ $((SECONDS - start)) -lt 5 ] && echo yes)"
    check "the cgroup of the pod is gone" 1 "$(test -e "/sys/fs/cgroup$cg"; echo $?)"
}

@test "the members of a pod resolve each other by name: their names are in the shared /etc/hosts while they run" {
    sh_ pod create --name hp > /dev/null || e2e_die "pod create hp"
    sh_ container run -d --pod hp --name hm1 "$IMAGE" sleep 300 > /dev/null || e2e_die "run hm1"
    sh_ container run -d --pod hp --name hm2 "$IMAGE" sleep 300 > /dev/null || e2e_die "run hm2"
    check "hm2 sees hm1" "127.0.0.1" "$(sh_ container exec hm2 getent hosts hm1 | awk 'NR == 1 {print $1}')"
    check "hm1 sees hm2" "127.0.0.1" "$(sh_ container exec hm1 getent hosts hm2 | awk 'NR == 1 {print $1}')"
    sh_ container stop -t 0 hm2 > /dev/null
    check "a stopped member is not there" "" "$(sh_ container exec hm1 getent hosts hm2)"
    sh_ container start hm2 > /dev/null
    check "it is back when it starts" "127.0.0.1" "$(sh_ container exec hm1 getent hosts hm2 | awk 'NR == 1 {print $1}')"
}

@test "the members of a pod on the host network have its DNS settings" {
    sh_ pod create --name hostdns --network host --dns 10.1.2.3 --dns-search pod.test --dns-option ndots:3 > /dev/null
    held_pod hostdnsheld '"networks": ["host"]' \
        '"dns": {"servers": ["10.1.2.3"], "searches": ["pod.test"], "options": ["ndots:3"]}'
    for p in hostdns hostdnsheld; do
        sc pod start "$p" > /dev/null || e2e_die "pod start $p"
        check "$p: those of the pod" "search pod.test
nameserver 10.1.2.3
options ndots:3" "$(sc container run --rm --pod "$p" "$IMAGE" cat /etc/resolv.conf 2>&1)"
        check "$p: a list of the member replaces the pod's" "search pod.test
nameserver 10.9.9.9
options ndots:3" "$(sc container run --rm --pod "$p" --dns 10.9.9.9 "$IMAGE" cat /etc/resolv.conf 2>&1)"
        sc pod rm -t 0 -f "$p" > /dev/null 2>&1
    done
}

# With `keep-id`: its members run as the user of the host, as those of a
# pod with an infra container.
@test "a member of a pod with held namespaces and keep-id runs as the user of the host" {
    [ "$(id -u)" != 0 ] || skip "keep-id is for rootless containers"
    held_pod keepheld '"userns": "keep-id"'
    check "the pod is made" 0 $?
    sc pod start keepheld > /dev/null
    check "a member runs as the user of the host" "$(id -u)" "$(sc container run --rm --pod keepheld "$IMAGE" id -u)"
    sc pod rm -t 0 -f keepheld > /dev/null 2>&1
}

# The ranges the pod asks for are taken for as long as it is there, as those
# `auto` gives are: no other pod or container of `auto` gets them.
@test "a pod with held namespaces and ranges of its own takes them" {
    [ "$(id -u)" = 0 ] || skip "the ranges are the root's"
    held_pod ranged '"uid_mappings": [{"container_id": 0, "host_id": 3000000, "size": 65536}]' '"gid_mappings": [{"container_id": 0, "host_id": 3000000, "size": 65536}]'
    check "the pod is made" 0 $?
    check "its range is taken" 1 "$(python3 -I -c 'import sqlite3, sys; print(sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True).execute("SELECT count(*) FROM userns_allocations WHERE label = ? AND uid_start = 3000000", ("pod",)).fetchone()[0])' "$XDG_DATA_HOME/velarx/db.sqlite")"
    sc pod start ranged > /dev/null
    check "it starts" 0 $?
    # (a member is in the user namespace of the pod, with its ranges)
    check "a member has the ranges of the pod" "0 3000000 65536" \
        "$(sc container run --rm --pod ranged "$IMAGE" cat /proc/self/uid_map | awk '{print $1, $2, $3}')"
    # (the groups that may ping are the pod's group 0, as a member sees it)
    check "a member reads the groups of ping as its own" "0	0" \
        "$(sc container run --rm --pod ranged "$IMAGE" cat /proc/sys/net/ipv4/ping_group_range)"
    sc pod rm -t 0 -f ranged > /dev/null 2>&1
    check "and given back with it" 0 "$(python3 -I -c 'import sqlite3, sys; print(sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True).execute("SELECT count(*) FROM userns_allocations WHERE uid_start = 3000000").fetchone()[0])' "$XDG_DATA_HOME/velarx/db.sqlite")"
}

# Its members keep the namespaces they join, and those only: a sandbox does
# not make one none of them joins.
@test "a pod with held namespaces that shares its network alone makes no IPC or UTS namespace" {
    held_pod netonly '"share_ipc": false' '"share_uts": false'
    check "the pod is made" 0 $?
    sc pod start netonly > /dev/null
    check "start" 0 $?
    id=$(sc pod inspect netonly --format '{{.Id}}')
    check "it has a network namespace and no more" "net" "$(python3 -I -c 'import sqlite3, sys; print(",".join(sorted(r[0] for r in sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True).execute("SELECT kind FROM namespaces WHERE scope = ?", ("container/" + sys.argv[2],)))))' "$XDG_DATA_HOME/velarx/db.sqlite" "$id")"
    sc pod rm -t 0 -f netonly > /dev/null 2>&1
}

# The sandbox of such a pod has the user, IPC, UTS and network namespaces: a
# container joins those of one pod, and no PID namespace of it.
@test "a container joins the namespaces of one held sandbox, and no PID namespace of it" {
    held_pod donora
    check "the pod is made" 0 $?
    held_pod donorb
    sc pod start donora donorb > /dev/null
    a=$(sc pod inspect donora --format '{{.Id}}')
    b=$(sc pod inspect donorb --format '{{.Id}}')
    out=$(sc container run --rm --pid container:$a "$IMAGE" true 2>&1)
    check "a sandbox has no PID namespace to join" 125 $?
    check_match "the refusal names it" "no pid namespace" "$out"
    out=$(sc container run --rm --ipc container:$a --uts container:$b "$IMAGE" true 2>&1)
    check "the namespaces of two sandboxes" 125 $?
    check_match "the refusal says one pod" "one pod" "$out"
    # (one of them through a container in the other)
    sc container run -d --name viab --network container:$b "$IMAGE" sleep 300 > /dev/null
    out=$(sc container run --rm --ipc container:$a --network container:viab "$IMAGE" true 2>&1)
    check "the namespaces of two sandboxes, one through a container" 125 $?
    check_match "the refusal says one pod" "one pod" "$out"
    out=$(sc container create --ipc container:$a --network container:viab "$IMAGE" true 2>&1)
    check "its create is refused" 125 $?
    check_match "and says one pod" "one pod" "$out"
    sc container rm -f -t 0 viab > /dev/null
    sc container run --rm --ipc container:$a --uts container:$a "$IMAGE" true > /dev/null
    check "the namespaces of one sandbox" 0 $?
    sc pod rm -t 0 -f donora donorb > /dev/null 2>&1
}

# A container of its own that joined the namespaces of a sandbox lives in
# them: the pod is not removed under it.
@test "a pod with held namespaces is not removed while a container of its own joins them" {
    held_pod joined
    check "the pod is made" 0 $?
    sc pod start joined > /dev/null
    a=$(sc pod inspect joined --format '{{.Id}}')
    sc container run -d --name joiner --ipc container:$a "$IMAGE" sleep 300 > /dev/null
    check "a container joins the IPC namespace" 0 $?
    sc container run -d --pod joined --name joinedmember "$IMAGE" sleep 300 > /dev/null
    check "a member runs" 0 $?
    out=$(sc pod rm -t 0 -f joined 2>&1)
    check "the removal is refused" 125 $?
    check_match "and names the container" "joiner|share" "$out"
    check "before it touches a member" true "$(sc container inspect joinedmember --format '{{.State.Running}}')"
    sc container rm -f -t 0 joinedmember joiner > /dev/null
    sc pod rm -t 0 -f joined > /dev/null
    check "it goes once none is left" 0 $?
}

# A container that joins a container in the network of a held sandbox is in
# it too: the sandbox stays while it runs, whatever became of the one between.
@test "a held sandbox stays while a container that joins one of its joiners runs" {
    held_pod chain
    check "the pod is made" 0 $?
    sc pod start chain > /dev/null
    id=$(sc pod inspect chain --format '{{.Id}}')
    sc container run -d --name chain1 --network "container:$id" "$IMAGE" sleep 300 > /dev/null
    check "a container joins the sandbox" 0 $?
    sc container run -d --name chain2 --network container:chain1 "$IMAGE" sleep 300 > /dev/null
    check "another joins that one" 0 $?
    c2=$(sc container inspect chain2 --format '{{.Id}}')
    sc container stop -t 0 chain1 > /dev/null
    out=$(sc pod stop chain 2>&1)
    check_match "the stop leaves the sandbox to the second" "$c2 depends on" "$out"
    check "the second runs on" true "$(sc container inspect chain2 --format '{{.State.Running}}')"
    sc container rm -f -t 0 chain2 > /dev/null
    sc container rm -f -t 0 chain1 > /dev/null
    sc pod stop chain > /dev/null
    check "the sandbox stops once none is left" 0 $?
    out=$(sc pod rm -t 0 -f chain 2>&1)
    check "the pod goes" 0 $? "$out"
}

# A container that joins the sandbox through another keeps its namespaces
# once that one ended: an engine that starts holds them again through it.
@test "a held sandbox kept by a container that joins one of its joiners is held again by the next engine" {
    [ -z "${E2E_NO_DAEMON:-}" ] || skip "an engine service"
    # (its network alone: the namespaces the container keeps are all of it)
    held_pod kept '"share_ipc": false' '"share_uts": false'
    check "the pod is made" 0 $?
    sc pod start kept > /dev/null
    id=$(sc pod inspect kept --format '{{.Id}}')
    sc container run -d --name kept1 --network "container:$id" "$IMAGE" sleep 300 > /dev/null
    sc container run -d --name kept2 --network container:kept1 "$IMAGE" sleep 300 > /dev/null
    check "a container joins one that joins the sandbox" 0 $?
    sc container stop -t 0 kept1 > /dev/null
    stop_daemon
    check "a command of its own finds it up" Running "$(pod_state kept)"
    start_daemon
    e2e_wait_line "$VELARX_TRACE_FILE" " sandbox adopted $id\$" 30
    check "the engine held it again" 0 $?
    check "it runs" Running "$(sc pod inspect kept --format '{{.State}}')"
    sc container rm -f -t 0 kept2 > /dev/null
    sc container rm -f -t 0 kept1 > /dev/null
    sc pod rm -t 0 -f kept > /dev/null 2>&1
}

# The same for one that shares its IPC and UTS namespaces too: a container
# that joins them through a member keeps them all.
@test "a held sandbox whose IPC namespace a joiner of a member keeps is held again by the next engine" {
    [ -z "${E2E_NO_DAEMON:-}" ] || skip "an engine service"
    held_pod ipckept
    check "the pod is made" 0 $?
    sc pod start ipckept > /dev/null
    id=$(sc pod inspect ipckept --format '{{.Id}}')
    sc container run -d --name ipckept1 --network "container:$id" --ipc "container:$id" \
        --uts "container:$id" "$IMAGE" sleep 300 > /dev/null
    sc container run -d --name ipckept2 --network container:ipckept1 --ipc container:ipckept1 \
        --uts container:ipckept1 "$IMAGE" sleep 300 > /dev/null
    check "a container joins the namespaces of a member" 0 $?
    sc container stop -t 0 ipckept1 > /dev/null
    stop_daemon
    check "a command of its own finds it up" Running "$(pod_state ipckept)"
    start_daemon
    e2e_wait_line "$VELARX_TRACE_FILE" " sandbox adopted $id\$" 30
    check "the engine held it again" 0 $?
    check "it runs" Running "$(sc pod inspect ipckept --format '{{.State}}')"
    sc container rm -f -t 0 ipckept2 > /dev/null
    sc container rm -f -t 0 ipckept1 > /dev/null
    sc pod rm -t 0 -f ipckept > /dev/null 2>&1
}

# One that joins the network of the sandbox itself and the other namespaces,
# its user namespace too, through a member: its monitor holds them all.
@test "a held sandbox joined directly and through a member is held again by the next engine" {
    [ -z "${E2E_NO_DAEMON:-}" ] || skip "an engine service"
    [ "$(id -u)" = 0 ] || skip "the ranges are the root's"
    held_pod mixkept '"uid_mappings": [{"container_id": 0, "host_id": 3100000, "size": 65536}]' '"gid_mappings": [{"container_id": 0, "host_id": 3100000, "size": 65536}]'
    check "the pod is made" 0 $?
    sc pod start mixkept > /dev/null
    id=$(sc pod inspect mixkept --format '{{.Id}}')
    sc container run -d --name mix1 --pod mixkept "$IMAGE" sleep 300 > /dev/null
    sc container run -d --name mix2 --network "container:$id" --ipc container:mix1 \
        --uts container:mix1 --userns container:mix1 "$IMAGE" sleep 300 > /dev/null
    check "a container joins the sandbox and the namespaces of a member" 0 $?
    sc container stop -t 0 mix1 > /dev/null
    stop_daemon
    # (its sandbox up and its member stopped: degraded; one whose sandbox is
    # down with no member that runs has exited)
    check "a command of its own finds it up" Degraded "$(pod_state mixkept)"
    start_daemon
    e2e_wait_line "$VELARX_TRACE_FILE" " sandbox adopted $id\$" 30
    check "the engine held it again" 0 $?
    check "it is up" Degraded "$(sc pod inspect mixkept --format '{{.State}}')"
    sc container rm -f -t 0 mix2 > /dev/null
    sc pod rm -t 0 -f mixkept > /dev/null 2>&1
}

# The start of a member and the stop of the sandbox it joins wait for each
# other (the lock of the sandbox, held here from outside): a member never
# runs in namespaces whose network was released.
@test "the start of a member and the stop of a held sandbox are one after the other" {
    held_pod gated
    check "the pod is made" 0 $?
    sc pod start gated > /dev/null
    id=$(sc pod inspect gated --format '{{.Id}}')
    sc container create --pod gated --name gatedm "$IMAGE" sleep 300 > /dev/null
    local lock=$XDG_DATA_HOME/velarx/pods/.$id.sandbox.lock
    e2e_hold_lock "$lock"
    waits=$(lock_waits "$lock")
    sc container start gatedm > /dev/null &
    local starter=$!
    wait_lock_waiter "$lock" "$waits"
    check "the start reaches the lock" 0 $?
    check "the member waits" false "$(sc container inspect gatedm --format '{{.State.Running}}')"
    e2e_release_lock
    wait "$starter"
    check "and runs once the sandbox is free" true "$(sc container inspect gatedm --format '{{.State.Running}}')"
    sc container stop -t 0 gatedm > /dev/null
    e2e_hold_lock "$lock"
    waits=$(lock_waits "$lock")
    sc pod stop -t 0 gated > /dev/null &
    local stopper=$!
    wait_lock_waiter "$lock" "$waits"
    check "the stop reaches the lock" 0 $?
    check "the stop waits" 0 "$([ "$(sc pod inspect gated --format '{{.State}}')" != Exited ]; echo $?)"
    e2e_release_lock
    wait "$stopper"
    check "and stops it once it is free" 0 $?
    sc pod rm -t 0 -f gated > /dev/null 2>&1
}

# An engine that starts while a command of its own keeps a pod with held
# namespaces busy (its init containers may run for long), or the sandbox
# of one (the start of a member that makes its monitor), serves at once,
# and looks at that pod once the command is done.
@test "an engine starts while a pod with held namespaces is busy" {
    [ -z "${E2E_NO_DAEMON:-}" ] || skip "an engine service"
    held_pod busy
    check "the pod is made" 0 $?
    id=$(sc pod inspect busy --format '{{.Id}}')
    local lock
    for lock in op sandbox; do
        stop_daemon
        e2e_hold_lock "$XDG_DATA_HOME/velarx/pods/.$id.$lock.lock"
        local before=$SECONDS
        start_daemon
        check "it serves without waiting for the $lock lock of the pod" 1 $(( SECONDS - before < 15 ))
        check "and answers" busy "$(sc pod ls --format '{{.Name}}')"
        e2e_release_lock
    done
    sc pod rm -t 0 -f busy > /dev/null
    check "the pod is there to remove once it is free" 0 $?
}

# The start lock of a member whose namespaces a monitor of a restore keeps
# (`hold/`), taken by a command of its own, does not keep an engine that
# starts from serving: the monitor is looked at in the background.
@test "an engine starts while the start of a member that keeps a held sandbox is locked" {
    [ -z "${E2E_NO_DAEMON:-}" ] || skip "an engine service"
    held_pod startbusy
    check "the pod is made" 0 $?
    sc pod start startbusy > /dev/null
    sc container run -d --pod startbusy --name startbusym "$IMAGE" sleep 300 > /dev/null
    check "a member runs" 0 $?
    id=$(sc container inspect --format '{{.Id}}' startbusym)
    stop_daemon
    mkdir -p "$XDG_RUNTIME_DIR/velarx/mon/${id:0:12}/hold"
    e2e_hold_lock "$XDG_RUNTIME_DIR/velarx/mon/${id:0:12}.lock"
    local before=$SECONDS
    start_daemon
    check "it serves without waiting for the start lock" 1 $(( SECONDS - before < 15 ))
    check "and answers" startbusy "$(sc pod ls --format '{{.Name}}' | grep startbusy)"
    e2e_release_lock
    sc container rm -f -t 0 startbusym > /dev/null
    sc pod rm -t 0 -f startbusy > /dev/null
}

# The cgroup of a pod whose sandbox the engine holds stays when its last
# member ends: what the pod used is counted on while the sandbox is up.
@test "the cgroup of a held sandbox stays when its last member ends" {
    [ "$(id -u)" = 0 ] || [ -d "$XDG_RUNTIME_DIR/systemd" ] || skip "no cgroups of the engine"
    held_pod cgkept
    check "the pod is made" 0 $?
    sc pod start cgkept > /dev/null
    sc container run -d --pod cgkept --name cgkeptm "$IMAGE" sleep 300 > /dev/null
    cg=$(sc pod inspect --format '{{.CgroupPath}}' cgkept)
    check_match "the pod has a cgroup" "^/." "$cg"
    check "it is there while its member runs" 0 "$(test -d "/sys/fs/cgroup$cg"; echo $?)"
    # (the removal waits for the monitor, whose end removes the cgroups)
    sc container rm -f -t 0 cgkeptm > /dev/null
    check "it stays with the sandbox" 0 "$(test -d "/sys/fs/cgroup$cg"; echo $?)"
    sc pod rm -t 0 -f cgkept > /dev/null
}

# A pod whose published ports the engine that starts has yet to hold again
# (its lock is taken, here from outside) is not up until it did; the others
# are listed meanwhile, and the list does not wait for it.
@test "a list answers while a held pod with published ports waits to be held again" {
    [ -z "${E2E_NO_DAEMON:-}" ] || skip "an engine service"
    [ "$(id -u)" = 0 ] || skip "the engine holds the published ports of a rootful bridge"
    local hp id names
    hp=$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
    sc network create pendbr > /dev/null
    held_pod pending '"networks": ["pendbr"]' "\"ports\": [{\"container_port\": 80, \"host_port\": $hp, \"protocol\": \"tcp\"}]"
    check "the pod is made" 0 $?
    held_pod other
    sc pod start pending other > /dev/null
    check "they start" 0 $?
    # (a member each: the sandbox of one with none ends with the engine)
    sc container run -d --pod pending --name pendingm "$IMAGE" sleep 300 > /dev/null
    sc container run -d --pod other --name otherm "$IMAGE" sleep 300 > /dev/null
    check "their members run" 0 $?
    id=$(sc pod inspect pending --format '{{.Id}}')
    stop_daemon
    e2e_hold_lock "$XDG_DATA_HOME/velarx/pods/.$id.op.lock"
    start_daemon
    names=$(timeout 5 "$SH" --socket "$ESOCK" pod ls --format '{{.Name}}' | sort | tr '\n' ' ')
    check "the list answers at once, with both" "other pending " "$names"
    local status
    status=$(sc pod ls --filter name=pending --format '{{.Status}}')
    [ -n "$status" ] && [ "$status" != Running ]
    check "it is not up until it is held again ($status)" 0 $?
    e2e_release_lock
    check "the pod is there once it is free" pending "$(sc pod inspect pending --format '{{.Name}}')"
    check "and runs, held again" Running "$(sc pod inspect pending --format '{{.State}}')"
    sc pod rm -t 0 -f pending other > /dev/null 2>&1
    sc network rm pendbr > /dev/null 2>&1
}

# A member initialized in the namespaces of a sandbox that was stopped since
# is made again in those of now when it starts: its monitor keeps the old
# ones, whose network was released.  (Here the records of the pod name the
# namespaces of another sandbox, held by its own holders, as a sandbox made
# after the member was initialized; its monitor is not among them.)
@test "a member initialized before its held sandbox stopped runs in the namespaces of now" {
    local id cid monitor now old new
    held_pod reinit
    check "the pod is made" 0 $?
    held_pod reinit2
    sc pod start reinit reinit2 > /dev/null
    sc container create --pod reinit --name reinitm "$IMAGE" sleep 300 > /dev/null
    sc container init reinitm > /dev/null
    check "it is initialized" 0 $?
    old=$(sc container run --rm --pod reinit "$IMAGE" readlink /proc/self/ns/net)
    new=$(sc container run --rm --pod reinit2 "$IMAGE" readlink /proc/self/ns/net)
    [ -n "$old" ] && [ -n "$new" ] && [ "$new" != "$old" ]
    check "two sandboxes ($old, $new)" 0 $?
    id=$(sc pod inspect reinit --format '{{.Id}}')
    cid=$(sc container inspect reinitm --format '{{.Id}}')
    monitor=$(pgrep -f "^velarx-monitor: ${cid:0:12} ")
    python3 -I - "$XDG_DATA_HOME/velarx/db.sqlite" "container/$id" \
        "container/$(sc pod inspect reinit2 --format '{{.Id}}')" << 'EOT'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=30)
for t in ("namespaces", "holders", "holder_fds"):
    c.execute("delete from %s where scope = ?" % t, (sys.argv[2],))
    rows = c.execute("select * from %s where scope = ?" % t, (sys.argv[3],))
    names = [d[0] for d in rows.description]
    for r in rows.fetchall():
        r = [sys.argv[2] if n == "scope" else v for n, v in zip(names, r)]
        c.execute("insert into %s (%s) values (%s)" % (t, ",".join(names), ",".join("?" * len(r))), r)
c.commit()
EOT
    check "it is still initialized" initialized "$(sc container inspect reinitm --format '{{.State.Status}}')"
    sc container start reinitm > /dev/null
    check "start" 0 $?
    check "it runs" true "$(sc container inspect reinitm --format '{{.State.Running}}')"
    now=$(pgrep -f "^velarx-monitor: ${cid:0:12} ")
    [ -n "$now" ] && [ "$now" != "$monitor" ]
    check "under a monitor made again" 0 $?
    check "in the network namespace of the sandbox of now, not of the one before" "$new" \
        "$(sc container exec reinitm readlink /proc/self/ns/net)"
    sc pod rm -t 0 -f reinit reinit2 > /dev/null 2>&1
}

# The create of a container that joins the namespaces of a held sandbox and
# the removal of its pod wait for each other: the removal finds it, or it is
# refused (the lock of the sandbox, held here from outside).
@test "the create of a container that joins a held sandbox waits for its lock" {
    held_pod joinwait
    check "the pod is made" 0 $?
    sc pod start joinwait > /dev/null
    id=$(sc pod inspect joinwait --format '{{.Id}}')
    local lock=$XDG_DATA_HOME/velarx/pods/.$id.sandbox.lock
    e2e_hold_lock "$lock"
    waits=$(lock_waits "$lock")
    sc container create --name joinwaiter --ipc "container:$id" "$IMAGE" true > /dev/null &
    local creator=$!
    wait_lock_waiter "$lock" "$waits"
    check "the create reaches the lock" 0 $?
    check "the create waits" "" "$(sc container inspect joinwaiter > /dev/null 2>&1 && echo made)"
    e2e_release_lock
    wait "$creator"
    check "and is done once it is free" 0 $?
    sc container rm -f joinwaiter > /dev/null
    sc pod rm -t 0 -f joinwait > /dev/null 2>&1
}

# The init of a member and the start of a held sandbox take its lock as
# the start of a member does (held here from outside): an init does not
# open namespaces a stop releases meanwhile, and a member does not find a
# sandbox whose network is not set up yet.
@test "the init of a member waits for the lock of its held sandbox" {
    held_pod initwait
    check "the pod is made" 0 $?
    sc pod start initwait > /dev/null
    id=$(sc pod inspect initwait --format '{{.Id}}')
    sc container create --pod initwait --name initwaitm "$IMAGE" sleep 300 > /dev/null
    local lock=$XDG_DATA_HOME/velarx/pods/.$id.sandbox.lock
    e2e_hold_lock "$lock"
    waits=$(lock_waits "$lock")
    sc container init initwaitm > /dev/null &
    local initer=$!
    wait_lock_waiter "$lock" "$waits"
    check "the init reaches the lock" 0 $?
    check "the init waits" created "$(sc container inspect initwaitm --format '{{.State.Status}}')"
    e2e_release_lock
    wait "$initer"
    check "and is done once it is free" initialized "$(sc container inspect initwaitm --format '{{.State.Status}}')"
    sc pod rm -t 0 -f initwait > /dev/null 2>&1
}

@test "the start of a held sandbox waits for its lock" {
    held_pod openwait
    check "the pod is made" 0 $?
    id=$(sc pod inspect openwait --format '{{.Id}}')
    sc container create --pod openwait --name openwaitm "$IMAGE" sleep 300 > /dev/null
    local lock=$XDG_DATA_HOME/velarx/pods/.$id.sandbox.lock
    e2e_hold_lock "$lock"
    waits=$(lock_waits "$lock")
    sc pod start openwait > /dev/null &
    local starter=$!
    wait_lock_waiter "$lock" "$waits"
    check "the start reaches the lock" 0 $?
    local st
    st=$(sc pod inspect openwait --format '{{.State}}')
    check "the start waits" no "$(case $st in Running|Degraded) echo yes;; *) echo no;; esac)"
    e2e_release_lock
    wait "$starter"
    check "and starts it once it is free" Running "$(sc pod inspect openwait --format '{{.State}}')"
    sc pod rm -t 0 -f openwait > /dev/null 2>&1
}

# A member initialized before its pod was being removed does not start then:
# the removal looked for those that run.
@test "an initialized member does not start in a pod that is being removed" {
    held_pod initgoing
    check "the pod is made" 0 $?
    sc pod start initgoing > /dev/null
    id=$(sc pod inspect initgoing --format '{{.Id}}')
    sc container create --pod initgoing --name initgoingm "$IMAGE" sleep 300 > /dev/null
    sc container init initgoingm > /dev/null
    check "it is initialized" 0 $?
    flag () { python3 -I -c 'import json, sys; f = sys.argv[1]; p = json.load(open(f)); p["removing"] = sys.argv[2] == "true"; json.dump(p, open(f, "w"))' "$XDG_DATA_HOME/velarx/pods/$id.json" "$1"; }
    flag true
    out=$(sc container start initgoingm 2>&1)
    check "the start is refused" 125 $?
    check_match "and says why" "being removed" "$out"
    check "it does not run" false "$(sc container inspect initgoingm --format '{{.State.Running}}')"
    flag false
    sc pod rm -t 0 -f initgoing > /dev/null 2>&1
}

# A member in the network of a held sandbox on a bridge holds the namespace
# of the bridges, as an infra container does: it outlives a killed holder.
@test "a member in the network of a held sandbox on a bridge holds the namespace of the bridges" {
    [ "$(id -u)" != 0 ] || skip "the namespace of the bridges is a rootless engine's"
    sc network create heldbr > /dev/null
    held_pod onbr '"networks": ["heldbr"]'
    check "the pod is made" 0 $?
    sc pod start onbr > /dev/null
    check "it starts" 0 $?
    local id mon
    id=$(sc container run -d --pod onbr "$IMAGE" sleep 300)
    check "a member runs" 0 $?
    mon=$(pgrep -f "^velarx-monitor: ${id:0:12} " | head -1)
    check "its monitor is a holder of the namespace of the bridges" 1 "$(python3 -I -c 'import sqlite3, sys; print(sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True).execute("SELECT count(*) FROM holders WHERE scope = ? AND role = ? AND pid = ?", ("rootless-netns", "monitor", int(sys.argv[2]))).fetchone()[0])' "$XDG_DATA_HOME/velarx/db.sqlite" "${mon:-0}")"
    sc pod rm -t 0 -f onbr > /dev/null 2>&1
    sc network rm heldbr > /dev/null 2>&1
}

# A held sandbox whose namespaces are lost is not made again while a
# container of its own runs in its network: that would release the network
# it is in.
@test "a held sandbox is not made again under a container of its own that runs in it" {
    [ -z "${E2E_NO_DAEMON:-}" ] || skip "an engine service"
    held_pod under
    check "the pod is made" 0 $?
    sc pod start under > /dev/null
    id=$(sc pod inspect under --format '{{.Id}}')
    sc container run -d --name underc --network "container:$id" "$IMAGE" sleep 300 > /dev/null
    check "a container of its own runs in its network" 0 $?
    # (its IPC and UTS namespaces end with the engine)
    stop_daemon
    start_daemon
    out=$(sc pod start under 2>&1)
    check "the start is refused" 1 $(( $? != 0 ? 1 : 0 ))
    check_match "and says why" "depends on them" "$out"
    check "the container runs on" true "$(sc container inspect underc --format '{{.State.Running}}')"
    sc container rm -f -t 0 underc > /dev/null 2>&1
    sc pod rm -t 0 -f under > /dev/null 2>&1
}

# A pod that is being removed has none join its namespaces from then on.
@test "a container is not made to join the namespaces of a pod that is being removed" {
    held_pod going
    check "the pod is made" 0 $?
    sc pod start going > /dev/null
    id=$(sc pod inspect going --format '{{.Id}}')
    flag () { python3 -I -c 'import json, sys; f = sys.argv[1]; p = json.load(open(f)); p["removing"] = sys.argv[2] == "true"; json.dump(p, open(f, "w"))' "$XDG_DATA_HOME/velarx/pods/$id.json" "$1"; }
    flag true
    out=$(sc container create --name late --network container:$id "$IMAGE" true 2>&1)
    check "the create is refused" 125 $?
    check_match "and says why" "being removed" "$out"
    flag false
    sc container create --name late --network container:$id "$IMAGE" true > /dev/null
    check "it is made once the flag is gone" 0 $?
    sc container rm -f -t 0 late > /dev/null 2>&1
    sc pod rm -t 0 -f going > /dev/null 2>&1
}

# A runtime the engine does not have is refused before the pod is made, whatever
# its name ends with.
@test "a pod with held namespaces on a runtime the engine does not have is refused" {
    held_pod norun '"runtime": "/nonexistent/runc"'
    check "the pod is refused" 1 $?
    sc pod exists norun
    check "and not made" 1 $?
}

# A held sandbox makes its network namespace.
@test "a pod with held namespaces joins no network namespace" {
    held_pod joiner '"networks": ["ns:/run/netns/none"]'
    check "a path is refused" 1 $?
    held_pod joiner '"networks": ["container:abc"]'
    check "a container is refused" 1 $?
    check_match "and said" "network namespace" "$HELD_ANSWER"
}

# A container that joins the network of a held pod on the host's network is
# in the host's, as the members are.
@test "a container joins the network of a held pod on the host network" {
    held_pod onhost '"networks": ["host"]'
    check "the pod is made" 0 $?
    sc pod start onhost > /dev/null
    check "it starts" 0 $?
    local id
    id=$(sc pod inspect onhost --format '{{.Id}}')
    check "the container is in the network of the host" "$(readlink /proc/self/ns/net)" \
        "$(sc container run --rm --network "container:$id" "$IMAGE" readlink /proc/self/ns/net)"
    sc pod rm -t 0 -f onhost > /dev/null 2>&1
}

# The network a sandbox is on is in use, as one a container is on.
@test "network ls --filter dangling=true leaves out a network only a held sandbox is on" {
    sc network create heldnet > /dev/null
    held_pod onnet '"networks": ["heldnet"]'
    check "the pod is made" 0 $?
    check "the network is in use" "" "$(sc network ls --filter dangling=true --filter name=heldnet --format '{{.Name}}')"
    sc pod rm -t 0 -f onnet > /dev/null 2>&1
    check "and dangling after the pod went" "heldnet" "$(sc network ls --filter dangling=true --filter name=heldnet --format '{{.Name}}')"
    sc network rm heldnet > /dev/null 2>&1
}

# A prune that listed a pod before it started looks at it again under its
# lock (held here from outside while its infra container starts, which
# takes no lock of the pod): a pod up by then is kept.
@test "pod prune keeps a pod that started while it waited for its lock" {
    local id infra lock waits pruner
    sh_ pod create --network none --name prunelate > /dev/null
    id=$(sh_ pod inspect prunelate --format '{{.Id}}')
    infra=$(sh_ pod inspect prunelate --format '{{.InfraContainerID}}')
    lock=$XDG_DATA_HOME/velarx/pods/.$id.op.lock
    e2e_hold_lock "$lock"
    waits=$(lock_waits "$lock")
    sh_ pod prune -f > "$WORKDIR/pruned" 2>&1 &
    pruner=$!
    wait_lock_waiter "$lock" "$waits"
    check "the prune reaches the lock" 0 $?
    sh_ container start "$infra" > /dev/null
    check "the infra container starts" 0 $?
    e2e_release_lock
    wait "$pruner"
    check "the prune is done" 0 $?
    check "it pruned nothing" "" "$(grep -F "$id" "$WORKDIR/pruned")"
    check "the pod is kept, up" Running "$(sh_ pod inspect prunelate --format '{{.State}}')"
    sh_ pod rm -t 0 -f prunelate > /dev/null 2>&1
}

# the members of a paused pod are resumed for the signal of the stop
@test "pod stop of a paused pod: its members end on the signal, not on the kill" {
    sh_ pod create --network none --name pz > /dev/null
    sh_ container run -d --pod pz --name pz-c --log-driver k8s-file "$IMAGE" sh -c 'trap "exit 7" TERM; echo ready; while :; do sleep 0.1; done' > /dev/null
    wait_log pz-c ready
    sh_ pod pause pz > /dev/null
    check "the pod is paused" Paused "$(pod_state pz)"
    sh_ pod stop -t 30 pz > /dev/null
    check "its member ended on the signal" 7 "$(sh_ container inspect -f '{{.State.ExitCode}}' pz-c)"
    sh_ pod rm -t 0 -f pz > /dev/null 2>&1
}
