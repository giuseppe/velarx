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
