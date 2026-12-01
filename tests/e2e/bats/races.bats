# SPDX-License-Identifier: Apache-2.0
# End to end tests of the races between commands on one container: its
# start, removal and stop, and the engine restarted or stopped under a
# command.  Each test runs commands side by side at the same instant (a
# start barrier, no sleeps) and checks that one outcome of the allowed ones
# happens and that nothing is left behind; races-shared.bats has those on
# what containers share.  Run it as an ordinary user for the rootless
# daemon, or as root.

load helpers
load run_lib
load races

setup_file () {
    run_setup_file
}

teardown_file () {
    run_teardown_file
}

@test "start and rm -f of one container side by side leave nothing behind" {
    local i bad=0 id left
    for i in $(seq "${RACE_ROUNDS:-12}"); do
        id=$(sh_ container create --name rs$i "$IMAGE" sleep 1000)
        parallel_run "$WORKDIR/rs$i" "sh_ container start rs$i" "sh_ container rm -t 0 -f rs$i"
        # one of them removed it: the other started it first, or failed
        sh_ container rm -t 0 -f rs$i > /dev/null 2>&1
        left=$(leftovers_of "$id")
        if [ -n "$left" ]; then
            echo "# round $i: left behind:$left" >&3
            bad=$((bad + 1))
        fi
    done
    check "rounds that left something" 0 "$bad"
}

@test "a stop that comes while the container starts stops what the start made" {
    local i bad=0 seen=0 id ids= lock sp src state left
    sh_ network create racenet > /dev/null
    for i in $(seq "${RACE_ROUNDS:-8}"); do
        id=$(sh_ container create --name rst$i --network racenet "$IMAGE" sleep 1000)
        lock=$XDG_RUNTIME_DIR/velarx/mon/${id:0:12}.lock
        sh_ container start rst$i > "$WORKDIR/rst$i.start" 2>&1 &
        sp=$!
        # (the stop comes once the start holds its lock, while it runs)
        while flock -n "$lock" true 2> /dev/null && kill -0 $sp 2> /dev/null; do :; done
        if kill -0 $sp 2> /dev/null; then
            seen=$((seen + 1))
            if ! sh_ container stop -t 0 rst$i > "$WORKDIR/rst$i.stop" 2>&1; then
                echo "# round $i: stop: $(cat "$WORKDIR/rst$i.stop")" >&3
                bad=$((bad + 1))
            fi
        fi
        wait $sp
        src=$?
        state=$(sh_ container inspect rst$i --format '{{.State.Status}}')
        if [ "$src" != 0 ]; then
            echo "# round $i: start rc=$src: $(cat "$WORKDIR/rst$i.start")" >&3
            bad=$((bad + 1))
        elif [ -e "$WORKDIR/rst$i.stop" ] && [ "$state" != exited ]; then
            echo "# round $i: stopped during the start, now $state" >&3
            bad=$((bad + 1))
        fi
        sh_ container rm -t 0 -f rst$i > /dev/null 2>&1
        ids="$ids $id"
    done
    # (the network's namespace and its pasta stay while the network has
    # containers)
    sh_ network rm racenet > /dev/null 2>&1
    for id in $ids; do
        left=$(leftovers_of "$id")
        if [ -n "$left" ]; then
            echo "# ${id:0:12}: left behind:$left" >&3
            bad=$((bad + 1))
        fi
    done
    echo "# rounds with the stop during the start: $seen" >&3
    check "rounds that went wrong" 0 "$bad"
}

# (the command line on the engine's socket: the calls go through the engine)
ec_ () {
    "$SH" --socket "$ESOCK" "$@" 3>&-
}

@test "a connection made right after a restart of the engine is served by the engine that follows" {
    local i bad=0 out
    for i in $(seq "${RACE_ROUNDS:-10}"); do
        out=$(python3 -I "$E2E_DIR/restart_race.py" "$ESOCK" 2>&1)
        if [ "$out" != ok ]; then
            echo "# round $i: $out" >&3
            bad=$((bad + 1))
        fi
    done
    check "rounds where the connection was cut" 0 "$bad"
}

@test "a stop in progress finishes when the engine is stopped with SIGTERM" {
    mkdir -p "$WORKDIR/st"
    mkfifo "$WORKDIR/st/f"
    ec_ container run -d --name st1 --network none -v "$WORKDIR/st:/st:z" "$IMAGE" \
        sh -c 'trap "echo got > /st/f" TERM; while :; do sleep 1 & wait $!; done' > /dev/null
    ec_ container stop -t 4 st1 > "$WORKDIR/st1.out" 2>&1 &
    local stopper=$!
    # (the stop is under way once the container has its stop signal; it
    # does not end by it)
    read -r < "$WORKDIR/st/f"
    kill -TERM "$DAEMON_PID"
    wait "$stopper"
    local rc=$?
    echo "# stop: rc=$rc $(cat "$WORKDIR/st1.out")" >&3
    check "the stop was answered" 0 "$rc"
    check "the container is stopped" exited "$(sh_ container inspect st1 --format '{{.State.Status}}')"
    sh_ container rm -t 0 -f st1 > /dev/null 2>&1
}

@test "a container started again right after its stop or kill gets its scope without waiting for the old one" {
    local i t0 worst=0 ms
    sh_ container create --name scs --network none "$IMAGE" sleep 1000 > /dev/null
    for i in $(seq "${RACE_ROUNDS:-12}"); do
        sh_ container start scs > /dev/null
        if [ $((i % 2)) = 0 ]; then
            sh_ container stop -t 0 scs > /dev/null
        else
            # (no wait for the end: the start comes while the scope goes)
            sh_ container kill scs > /dev/null
        fi
        t0=$(now_ms)
        sh_ container start scs > /dev/null
        ms=$(( $(now_ms) - t0 ))
        [ "$ms" -gt "$worst" ] && worst=$ms
        echo "# start $i after the stop: $ms ms" >&3
    done
    sh_ container rm -f -t 0 scs > /dev/null
    # (a wait for the old scope that ran to its limit would take 2 s)
    [ "$worst" -lt 1500 ] || e2e_die "a start after a stop took $worst ms"
}
