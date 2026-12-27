# SPDX-License-Identifier: Apache-2.0
# The stress of the store (tests/e2e/db_stress.py, the persistence contract of
# docs/STORAGE.md): rounds of processes that pull, create, remove, rename,
# collect and check, with commands and an engine service killed at random,
# and the invariants of the store after each round; as root, a power loss
# replayed from dm-log-writes logs of the database, the bundles and the
# volumes, each on its own file system.  DB_STRESS_SEED replays a run.
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/db-stress.bats

load helpers

setup_file () {
    # (an SQLite with the WAL-reset bug may corrupt a store under this load:
    # the stress would find the bug of the library, not one of velarx)
    why=$(python3 -I "$BATS_TEST_DIRNAME/../../../tools/check-sqlite" 2>&1) || skip "$why"
    e2e_setup_file
    # (the images of the run are in the plain HTTP registry of the tests)
    cat > "$XDG_CONFIG_HOME/velarx/registries.conf" << EOF
[[registry]]
location = "$E2E_REGISTRY"
insecure = true
EOF
    export VELARX_REGISTRIES_CONF=$XDG_CONFIG_HOME/velarx/registries.conf
}

teardown_file () {
    e2e_teardown_file
}

# stress MODE [ARGS...]: under STRESS_IN, a command that runs it elsewhere.
stress () {
    ${STRESS_IN:-} python3 -I "$E2E_DIR/db_stress.py" "$@" --velarx "$SH" --socket "$ESOCK" \
        --root "$XDG_DATA_HOME/velarx" --state "$XDG_RUNTIME_DIR/velarx" --workdir "$WORKDIR"
}

@test "the store keeps its invariants through rounds of processes that are killed" {
    run stress rounds --rounds "${DB_STRESS_ROUNDS:-3}"
    echo "$output"
    [ "$status" = 0 ] || exit 1
}

@test "a power loss keeps what returned and no claim without its data" {
    [ "$(id -u)" = 0 ] || skip "root: loop devices and dm-log-writes"
    modprobe dm-log-writes 2> /dev/null
    grep -qw log-writes <(dmsetup targets) || skip "no dm-log-writes"
    # (a store of its own: the devices are mounted at its root)
    rm -rf "$XDG_DATA_HOME/velarx"
    # (in a mount namespace of its own: one that another process makes of
    # the host's while the devices are mounted keeps them mounted, and busy,
    # after the unmount: their logs then miss the last writes)
    STRESS_IN="unshare -m --propagation private" run stress powerloss --workers 3 --ops 12
    echo "$output"
    [ "$status" = 0 ] || exit 1
}
