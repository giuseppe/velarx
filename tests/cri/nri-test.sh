#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The NRI test binary of CRI-O (test/nri of its tree, which test/nri.bats runs), built once:
#
#   tests/cri/nri-test.sh CACHEDIR TREE OUTDIR
#
# TREE holds go.mod, go.sum and test/nri of the pinned CRI-O release (tests/cri/e2e.sh extracts them).
# podman runs the pinned golang image (tests/cri/versions), in the scratch store of
# tests/cri/nri-plugins.sh under CACHEDIR, and compiles the test into OUTDIR/nri.test with
# `go test -c` (the toolchain go.mod asks for is downloaded); the Go modules are kept in CACHEDIR/gomod.  OUTDIR/.built says it is done: a second
# run with the same release and image builds nothing.
# Exit status 2: it cannot be built here (no podman, no network), which skips the tests that need it;
# 1: it does not build, which is an error.
set -u
cache=${1:?usage: nri-test.sh CACHEDIR TREE OUTDIR}
tree=${2:?usage: nri-test.sh CACHEDIR TREE OUTDIR}
out=${3:?usage: nri-test.sh CACHEDIR TREE OUTDIR}
here=$(cd "$(dirname "$0")" && pwd)
pin () { sed -n "s/^$1=//p" "$here/versions"; }
image=$(pin NRI_GOLANG_IMAGE)
stamp="$(pin CRIO_SHA256) $image"
if [ "$(cat "$out/.built" 2> /dev/null)" = "$stamp" ]; then
    exit 0
fi
command -v podman > /dev/null 2>&1 || { echo "podman is needed to build the NRI test of CRI-O" >&2; exit 2; }
mkdir -p "$cache/nri-podman/root" "$cache/nri-podman/run" "$cache/gomod" "$out" || exit 1
rm -f "$out/.built"
podman=(podman --root "$cache/nri-podman/root" --runroot "$cache/nri-podman/run")
# (no image and no network: it cannot be built here)
"${podman[@]}" image exists "$image" || "${podman[@]}" pull -q "$image" > /dev/null || {
    echo "the Go image of the NRI test of CRI-O cannot be pulled" >&2
    exit 2
}
"${podman[@]}" run --rm --network=host \
    -v "$tree:/src:Z" -v "$out:/out:Z" -v "$cache/gomod:/go/pkg/mod:Z" -e GOTOOLCHAIN=auto -e CGO_ENABLED=0 \
    -w /src "$image" sh -c 'go mod download || exit 3; go test -c -o /out/nri.test ./test/nri && chmod 755 /out/nri.test' || {
    rc=$?
    # (3: the modules cannot be downloaded, a skip; the test does not build: an error)
    [ "$rc" = 3 ] && { echo "the Go modules of the NRI test of CRI-O cannot be downloaded" >&2; exit 2; }
    echo "the NRI test of CRI-O does not build (rc $rc)" >&2
    exit 1
}
echo "$stamp" > "$out/.built"
