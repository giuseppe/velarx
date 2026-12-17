# SPDX-License-Identifier: Apache-2.0
# The filters of `pod ps` and of the containers of pods.  Rootless, no
# registry: the containers are only created, from an imported image.
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/pod-ps-filters.bats

load helpers

setup_file () {
    e2e_setup_file
    e2e_start_daemon
    e2e_make_image
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    e2e_teardown_file
}

teardown () {
    sc pod rm -t 0 -af > /dev/null 2>&1
    return 0
}

# pods: the names of the pods `pod ps` shows with these arguments, sorted
pods () { sc pod ps --format '{{.Name}}' "$@" 2>&1 | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//'; }

@test "several label filters of pod ps select the pods that have all of them" {
    sc pod create --infra=false --label a=1 --name pa > /dev/null
    sc pod create --infra=false --label b=2 --name pb > /dev/null
    sc pod create --infra=false --label a=1 --label b=2 --name pab > /dev/null
    check "label a" "pa pab" "$(pods --filter label=a)"
    check "label a and label b" "pab" "$(pods --filter label=a --filter label=b)"
    check "label a=1 and label b=3" "" "$(pods --filter label=a=1 --filter label=b=3)"
    check "label a= is any value of a" "pa pab" "$(pods --filter label=a=)"
}

# ctrs: the names of the containers `ps -a` shows with these arguments, sorted
ctrs () { sc ps -a --format '{{.Names}}' "$@" 2>&1 | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//'; }

# A value of the pod filter is the name of a pod first, and a prefix of one
# ID only when no pod has the name.
@test "the pod filter of ps takes a pod name before the prefix of an ID" {
    local id
    id=$(sc pod create --infra=false --name first)
    sc pod create --infra=false --name "${id:0:6}" > /dev/null
    sc container create --pod first --name c-first "$IMG" true > /dev/null
    sc container create --pod "${id:0:6}" --name c-named "$IMG" true > /dev/null
    check "the name of a pod" "c-named" "$(ctrs --filter "pod=${id:0:6}")"
    check "the prefix of an ID, no pod has it as a name" "c-first" "$(ctrs --filter "pod=${id:0:10}")"
    check "the name of the other pod" "c-first" "$(ctrs --filter pod=first)"
    check "both" "c-first c-named" "$(ctrs --filter pod=first --filter "pod=${id:0:6}")"
}

@test "the pod filter of ps refuses an empty value" {
    out=$(sc ps -a --filter pod= 2>&1)
    check "an empty value fails" 125 $?
    check_match "the reason" "name or ID cannot be empty" "$out"
}

# The typed call takes the filters by key: one given twice is refused, as the
# first would be the only one read.
@test "a typed ContainerList with the pod filter twice is refused" {
    command -v varlinkctl > /dev/null || skip "varlinkctl is missing"
    sc pod create --infra=false --name web > /dev/null
    sc pod create --infra=false --name other > /dev/null
    sc container create --pod web --name c-web "$IMG" true > /dev/null
    sc container create --pod other --name c-other "$IMG" true > /dev/null
    local call='org.velarx.Engine.ContainerList'
    out=$(varlinkctl --json=short --more call "unix:$ESOCK" $call \
        '{"filters":[{"key":"pod","values":[]},{"key":"pod","values":["web"]}],"all":true,"size":false,"namespace":false,"limit":-1}' 2>&1)
    check "the same key twice fails" 1 $?
    check_match "the key is named" "pod is given twice" "$out"
    out=$(varlinkctl --json=short --more call "unix:$ESOCK" $call \
        '{"filters":[{"key":"pod","values":["web"]}],"all":true,"size":false,"namespace":false,"limit":-1}' 2>&1)
    check "once it is taken" 0 $?
    check_match "it lists the member" "c-web" "$out"
}
