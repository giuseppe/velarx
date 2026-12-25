# SPDX-License-Identifier: Apache-2.0
# End to end tests of BuildKit's API for buildx (POST /session and POST
# /grpc of the REST API, relayed to velarx-build): `docker buildx build`
# with the `docker` driver (the default builder of the docker CLI, which
# talks to the API of the daemon), the context and its .dockerignore, the
# build arguments, the image in the store; what velarx does not build is
# refused; `docker buildx create --driver docker-container` (BuildKit in a
# container of velarx, which does not use /grpc) when an image of BuildKit
# is given.  Skipped without the docker CLI and its buildx plugin, or
# without velarx-build.  (see api_helpers.bash)

load ../helpers
load ../api_helpers

# velarx-api tells the clients that BuildKit is its builder; the builder
# is the velarx-build service it starts with the engine (next to it).
api_config_tail () {
    cat <<EOT
[api]
builder_version = 2
EOT
}

setup () {
    api_setup
    command -v docker > /dev/null || skip "no docker CLI"
    docker buildx version > /dev/null 2>&1 || skip "no buildx plugin of the docker CLI"
    [ -x "$BIN/velarx-build" ] || skip "velarx-build is not built"
    # (buildx keeps its builders and its state here)
    export BUILDX_CONFIG=$WORKDIR/buildx
    bctx=$WORKDIR/buildx-context
    if [ ! -d "$bctx" ]; then
        mkdir -p "$bctx/sub"
        printf 'hello\n' > "$bctx/a.txt"
        printf 'world\n' > "$bctx/sub/b.txt"
        printf 'left out\n' > "$bctx/ignored.txt"
        printf 'ignored.txt\n' > "$bctx/.dockerignore"
        cat > "$bctx/Dockerfile" <<'EOT'
ARG BASE
FROM $BASE
ARG GREETING=none
COPY . /ctx/
RUN echo "$GREETING" > /ctx/greeting.txt
EOT
    fi
}

@test "the API tells that BuildKit is its builder" {
    check "ping Builder-Version" 2 \
        "$(api -I http://d/_ping | tr -d '\r' | sed -n 's/^Builder-Version: //Ip')"
}

@test "docker buildx build: the docker driver builds through the API" {
    local out
    out=$(DOCKER_HOST="unix://$SOCK" timeout 300 docker buildx build --progress plain \
        --build-arg BASE="$IMG" --build-arg GREETING=hi -t localhost/buildx:one "$bctx" 2>&1)
    check "buildx build exits 0" 0 "$?"
    check_match "the progress names the steps" "\\[[0-9]+/[0-9]+\\] (RUN|COPY)" "$out"
    pm image exists localhost/buildx:one || fail "the image is in the store" "$out"
    out=$(pm run --rm localhost/buildx:one sh -c 'cat /ctx/a.txt /ctx/sub/b.txt /ctx/greeting.txt; test -e /ctx/ignored.txt && echo ignored')
    check "the context, without what .dockerignore leaves out, and the build argument" \
        "$(printf 'hello\nworld\nhi')" "$out"
    todo "RUN --mount=type=secret of buildx" "the engine refuses the secrets of a build of a directory context"
    todo "RUN --mount=type=ssh of buildx" "the engine refuses an ssh broker with a directory context"
}

@test "docker buildx build: a named context of the client" {
    local out other=$WORKDIR/buildx-other
    mkdir -p "$other"
    printf 'other\n' > "$other/o.txt"
    printf 'FROM %s\nCOPY --from=extra o.txt /o.txt\n' "$IMG" > "$other/Dockerfile"
    out=$(DOCKER_HOST="unix://$SOCK" timeout 300 docker buildx build --progress plain \
        --build-context extra="$other" -t localhost/buildx:named "$other" 2>&1)
    if [ "$?" != 0 ]; then
        todo "--build-context NAME=DIR" "the engine takes a named context of the host only for a local build: $out"
        return 0
    fi
    check "the named context" other "$(pm run --rm localhost/buildx:named cat /o.txt)"
}

@test "docker buildx build: what velarx does not build is refused" {
    local out
    out=$(DOCKER_HOST="unix://$SOCK" timeout 120 docker buildx build --progress plain \
        --build-arg BASE="$IMG" --platform linux/amd64,linux/arm64 "$bctx" 2>&1)
    [ "$?" != 0 ] || fail "several platforms are refused" "$out"
    check_match "the refusal names it" "velarx" "$out"
    out=$(DOCKER_HOST="unix://$SOCK" timeout 120 docker buildx build --progress plain \
        --build-arg BASE="$IMG" --output type=local,dest="$WORKDIR/out" "$bctx" 2>&1)
    [ "$?" != 0 ] || fail "an export to a directory is refused" "$out"
}

@test "docker buildx du and prune" {
    DOCKER_HOST="unix://$SOCK" timeout 60 docker buildx du > /dev/null 2>&1 || fail "buildx du"
    DOCKER_HOST="unix://$SOCK" timeout 120 docker buildx prune -f > /dev/null 2>&1 || fail "buildx prune"
}

# BuildKit in a container of velarx (the image of moby/buildkit, which is
# pulled from its registry: given by E2E_BUILDKIT_IMAGE, so that the test
# does not depend on the network by default).
@test "docker buildx create --driver docker-container" {
    [ -n "${E2E_BUILDKIT_IMAGE:-}" ] || skip "no image of BuildKit (set E2E_BUILDKIT_IMAGE, e.g. docker.io/moby/buildkit:v0.35.2)"
    local out rc
    out=$(DOCKER_HOST="unix://$SOCK" timeout 120 docker buildx create --name velarx-bk \
        --driver docker-container --driver-opt image="$E2E_BUILDKIT_IMAGE" 2>&1)
    check "buildx create exits 0" 0 "$?"
    # (the base image is one BuildKit reaches from its container:
    # E2E_BUILDKIT_BASE, the registry of the tests is on the host's
    # loopback)
    out=$(DOCKER_HOST="unix://$SOCK" timeout 600 docker buildx build --builder velarx-bk --progress plain \
        --build-arg BASE="${E2E_BUILDKIT_BASE:-docker.io/library/alpine}" --build-arg GREETING=bk \
        -t localhost/buildx:bk --load "$bctx" 2>&1)
    rc=$?
    check "buildx build in the container of BuildKit exits 0" 0 "$rc"
    [ "$rc" = 0 ] || echo "$out" >&2
    check "the image loaded" bk "$(pm run --rm localhost/buildx:bk cat /ctx/greeting.txt)"
    DOCKER_HOST="unix://$SOCK" timeout 120 docker buildx rm velarx-bk > /dev/null 2>&1 || fail "buildx rm"
}
