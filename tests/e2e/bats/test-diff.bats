# SPDX-License-Identifier: Apache-2.0
# make test-diff: the commands tools/tests-for-diff prints for a change are
# run, the root ones only as root.  In a git repository of its own with the
# Makefile and the tools (MAKE and CARGO say what would run); no engine.

load helpers

setup_file () {
    command -v git > /dev/null || skip "no git"
    TOP=$(cd "$BATS_TEST_DIRNAME/../../.." && pwd)
    export REPO; REPO=$(mktemp -d "${E2E_TMPDIR:-/var/tmp}/velarx-e2e-test-diff.XXXXXX")
    mkdir -p "$REPO/tools" "$REPO/tests/e2e/bats" "$REPO/crates/x/src"
    cp "$TOP/Makefile" "$REPO/"
    cp "$TOP/tools/tests-for-diff" "$TOP/tools/run-bats" "$REPO/tools/"
    : > "$REPO/tests/e2e/bats/a.bats"
    : > "$REPO/tests/e2e/bats/run-lifecycle.bats"
    printf '[package]\nname = "velarx-x"\n' > "$REPO/crates/x/Cargo.toml"
    : > "$REPO/crates/x/src/lib.rs"
    git -C "$REPO" init -q
    git -C "$REPO" -c user.name=t -c user.email=t@t add -A
    git -C "$REPO" -c user.name=t -c user.email=t@t commit -q -m base
}

teardown_file () {
    [ -n "${REPO:-}" ] && rm -rf "$REPO"
}

# test_diff: make test-diff on HEAD of the repository, the commands echoed
test_diff () {
    make -s -C "$REPO" test-diff BASE=HEAD MAKE="echo RUN make" CARGO="echo RUN cargo" 2>&1
}

@test "no change runs nothing" {
    check "nothing to run" "no change since HEAD" "$(test_diff)"
}

@test "a bats file and a package changed: their tests run, the root ones only as root" {
    echo '# changed' >> "$REPO/tests/e2e/bats/a.bats"
    echo '# changed' >> "$REPO/tests/e2e/bats/run-lifecycle.bats"
    echo '// changed' >> "$REPO/crates/x/src/lib.rs"
    out=$(test_diff)
    check_match "the package's tests run" "^RUN cargo test -p velarx-x" "$out"
    check_match "the bats files run" '^RUN make e2e T=a run-lifecycle$' "$out"
    if [ "$(id -u)" = 0 ]; then
        check_match "as root, the root ones run" '^RUN make e2e-root T=run-lifecycle$' "$out"
    else
        check_match "the root ones are only named" '^as root: make e2e-root T="run-lifecycle"' "$out"
    fi
    git -C "$REPO" checkout -q -- .
}

@test "a command that fails fails the target" {
    echo '# changed' >> "$REPO/tests/e2e/bats/a.bats"
    make -s -C "$REPO" test-diff BASE=HEAD MAKE=false > /dev/null 2>&1
    check "make test-diff fails" 2 $?
    git -C "$REPO" checkout -q -- .
}
