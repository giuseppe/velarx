#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The sample plugins of NRI (containerd/nri, plugins/), built once:
#
#   tests/cri/nri-plugins.sh CACHEDIR OUTDIR
#
# podman runs the pinned golang image (tests/cri/versions), in a scratch store under CACHEDIR (the
# default store is not touched), clones the pinned tag, checks that it is the pinned commit and builds
# the plugins of the tests into OUTDIR.  NRI_GOLANG_IMAGE names another copy of the image (a mirror,
# the same digest).  OUTDIR/.built says it is done: a second run builds nothing.
# Exit status 2: it cannot be built here (no podman, no network), which skips the tests that use them.
set -u
cache=${1:?usage: nri-plugins.sh CACHEDIR OUTDIR}
out=${2:?usage: nri-plugins.sh CACHEDIR OUTDIR}
here=$(cd "$(dirname "$0")" && pwd)
pin () { sed -n "s/^$1=//p" "$here/versions"; }
version=$(pin NRI_VERSION) commit=$(pin NRI_COMMIT) image=${NRI_GOLANG_IMAGE:-$(pin NRI_GOLANG_IMAGE)}
plugins="logger device-injector hook-injector ulimit-adjuster template differ"
stamp="$version $commit $image"
if [ "$(cat "$out/.built" 2> /dev/null)" = "$stamp" ]; then
    exit 0
fi
command -v podman > /dev/null 2>&1 || { echo "podman is needed to build the plugins of NRI" >&2; exit 2; }
mkdir -p "$cache/nri-podman/root" "$cache/nri-podman/run" "$out" || exit 1
rm -f "$out/.built"
podman --root "$cache/nri-podman/root" --runroot "$cache/nri-podman/run" run --rm --network=host \
    -v "$out:/out:Z" -e NRI_VERSION="$version" -e NRI_COMMIT="$commit" -e PLUGINS="$plugins" "$image" sh -c '
set -eu
git clone --quiet --depth 1 --branch "$NRI_VERSION" https://github.com/containerd/nri /src
[ "$(git -C /src rev-parse HEAD)" = "$NRI_COMMIT" ] || { echo "the tag is not the pinned commit" >&2; exit 3; }
for p in $PLUGINS; do
    (cd "/src/plugins/$p" && CGO_ENABLED=0 go build -o "/out/$p" .)
done
chmod 755 /out/*
' || {
    rc=$?
    echo "the plugins of NRI cannot be built (rc $rc)" >&2
    # (no network: a skip; the commit is not the pin: an error)
    [ "$rc" = 3 ] && exit 1
    exit 2
}
echo "$stamp" > "$out/.built"
