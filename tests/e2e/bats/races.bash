# SPDX-License-Identifier: Apache-2.0
# The helpers of races.bats and races-shared.bats.

# barrier_run COMMAND...: run the commands given as "N:command" words (N the
# number of the output file) at the same instant: every one waits on a FIFO
# that is released once all have started.
#
# parallel_run OUTPUT_PREFIX CMD1 CMD2...: the commands as shell strings.
parallel_run () {
    local prefix=$1 n=0 cmd fifo=$WORKDIR/barrier.$$
    shift
    rm -f "$fifo"
    mkfifo "$fifo"
    for cmd in "$@"; do
        n=$((n + 1))
        (
            read -r <> "$fifo"
            eval "$cmd" > "$prefix.$n.out" 2>&1
            echo $? > "$prefix.$n.rc"
        ) 3>&- &
    done
    # (the readers block in `read` until a line comes; the FIFO is kept open
    # until all of them have read: a reader that opens it after the others
    # closed it would find the lines gone, and wait for ever)
    exec 7<> "$fifo"
    for cmd in "$@"; do echo go >&7; done
    wait
    exec 7>&-
    rm -f "$fifo"
}

# What a container leaves on disk and in the process table, by its id: the
# directory of its logs, the one of its monitor, its lock.  In a subshell
# without the DEBUG trap of bats, which would run before each command of
# the loop over the processes of the host.
leftovers_of () (
    trap - DEBUG
    local id=$1 p c out=
    [ -e "$XDG_DATA_HOME/velarx/logs/$id" ] && out="$out logs"
    [ -e "$XDG_RUNTIME_DIR/velarx/mon/${id:0:12}" ] && out="$out mon"
    for p in /proc/[0-9]*; do
        # (a builtin: this runs once per process of the host)
        { read -r c < "$p/comm"; } 2> /dev/null || continue
        case "$c" in
        pasta*) ;;
        *) continue ;;
        esac
        tr '\0' ' ' < "$p/cmdline" 2> /dev/null | grep -q -- "$WORKDIR" && out="$out pasta"
    done
    echo "$out"
)
