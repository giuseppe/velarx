# SPDX-License-Identifier: Apache-2.0
# The options of pull, run and build that podman has and velarx got for
# parity: --pull=newer compares digests and tolerates a registry that does
# not answer, --retry tries 3 times by default, the platform arguments of a
# build (TARGETARCH, BUILDPLATFORM...), and build --jobs.  Through a daemon of
# its own.
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/build-parity.bats

load helpers
load run_lib

setup_file () {
    run_setup_file
    export REPO=$E2E_REGISTRY/velarx-e2e/build-parity-$$
}

teardown_file () {
    run_teardown_file
}

teardown () {
    run_test_teardown
}

host_arch () {
    case $(uname -m) in
    x86_64) echo amd64 ;;
    aarch64) echo arm64 ;;
    *) uname -m ;;
    esac
}

@test "build: the platform arguments" {
    local arch ctx=$WORKDIR/pctx
    arch=$(host_arch)
    mkdir -p "$ctx"
    cat > "$ctx/Containerfile" <<EOT
ARG BUILDPLATFORM=not-a-platform
FROM --platform=\$BUILDPLATFORM $IMAGE AS p
ARG TARGETPLATFORM
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT=a-default-does-not-change-it
ARG BUILDOS
ARG BUILDARCH
ARG BUILDVARIANT
ARG BUILDPLATFORM
ARG NOTPREDEFINED
LABEL t="\$TARGETPLATFORM" o="\$TARGETOS" a="\$TARGETARCH" v="[\$TARGETVARIANT]" bo="\$BUILDOS" ba="\$BUILDARCH" bv="[\$BUILDVARIANT]" bp="\$BUILDPLATFORM" n="[\$NOTPREDEFINED]"
FROM p
LABEL i="\$TARGETARCH"
EOT
    sh_ image build -q -t localhost/e2e-pargs:1 "$ctx" > /dev/null
    check "build" 0 $?
    label () { sh_ image inspect -f "{{index .Config.Labels \"$1\"}}" localhost/e2e-pargs:1; }
    check "TARGETPLATFORM" "linux/$arch" "$(label t)"
    check "TARGETOS" linux "$(label o)"
    check "TARGETARCH" "$arch" "$(label a)"
    check "TARGETVARIANT is empty" "[]" "$(label v)"
    check "BUILDOS" linux "$(label bo)"
    check "BUILDARCH" "$arch" "$(label ba)"
    check "BUILDPLATFORM" "linux/$arch" "$(label bp)"
    check "a name that is not predefined is empty" "[]" "$(label n)"
    check "a stage FROM a stage has its arguments" "$arch" "$(label i)"
    sh_ image build -q --build-arg TARGETARCH=riscv64 -t localhost/e2e-pargs:2 "$ctx" > /dev/null
    check "a --build-arg overrides" riscv64 "$(sh_ image inspect -f '{{index .Config.Labels "a"}}' localhost/e2e-pargs:2)"
    sh_ rmi localhost/e2e-pargs:1 localhost/e2e-pargs:2 > /dev/null 2>&1
}

@test "pull --policy=newer: the same image is not pulled again" {
    sh_ image pull -q "$IMAGE" > /dev/null
    id=$(sh_ image inspect -f '{{.Id}}' "$IMAGE")
    out=$(sh_ image pull --policy=newer "$IMAGE" 2>&1)
    check "pull" 0 $?
    check "prints the id and nothing else" "$id" "$out"
    out=$(sh_ container create --pull=newer --name e2e-newer "$IMAGE" true 2>&1)
    check "create --pull=newer" 0 $?
    check "...pulls nothing" 0 "$(echo "$out" | grep -c "Trying to pull")"
    sh_ container rm e2e-newer > /dev/null
}

@test "pull --policy=newer: another image of the registry is pulled" {
    local ctx=$WORKDIR/nctx
    mkdir -p "$ctx"
    sh_ image tag "$IMAGE" "$REPO:n"
    sh_ image push "$REPO:n" > /dev/null 2>&1
    sh_ image rm "$REPO:n" > /dev/null
    sh_ image pull -q "$REPO:n" > /dev/null
    old=$(sh_ image inspect -f '{{.Id}}' "$REPO:n")
    printf 'FROM %s\nLABEL changed=1\n' "$IMAGE" > "$ctx/Containerfile"
    sh_ image build -q -t "$REPO:n2" "$ctx" > /dev/null
    sh_ image push "$REPO:n2" "$REPO:n" > /dev/null 2>&1
    check "push of the other image" 0 $?
    out=$(sh_ image pull --policy=newer "$REPO:n" 2>&1)
    check "pull --policy=newer" 0 $?
    check_match "the other image" "$(sh_ image inspect -f '{{.Id}}' "$REPO:n2")" "$out"
    [ "$old" != "$(sh_ image inspect -f '{{.Id}}' "$REPO:n")" ]
    check "the name is the new image" 0 $?
    sh_ rmi "$REPO:n" "$REPO:n2" > /dev/null 2>&1
}

@test "pull --policy=newer: a registry that does not answer is the local image" {
    sh_ image tag "$IMAGE" localhost:1/e2e/down:1
    out=$(sh_ image pull --policy=newer --tls-verify=false --retry 0 localhost:1/e2e/down:1 2>&1)
    check "pull of an image whose registry is down" 0 $?
    check "...the local id" "$(sh_ image inspect -f '{{.Id}}' "$IMAGE")" "$out"
    out=$(sh_ image pull --policy=always --tls-verify=false --retry 0 localhost:1/e2e/down:1 2>&1)
    check "always fails" 125 $?
    sh_ image rm localhost:1/e2e/down:1 > /dev/null
}

@test "build --pull=newer" {
    local ctx=$WORKDIR/bnctx
    mkdir -p "$ctx"
    sh_ image pull -q "$IMAGE" > /dev/null
    printf 'FROM %s\nLABEL a=1\n' "$IMAGE" > "$ctx/Containerfile"
    out=$(sh_ image build --pull=newer -q -t localhost/e2e-bnewer:1 "$ctx" 2>&1)
    check "build --pull=newer with an image that is current" 0 $?
    check "...pulls nothing" 0 "$(echo "$out" | grep -c "^Pulling")"
    sh_ image tag "$IMAGE" localhost:1/e2e/down:2
    printf 'FROM localhost:1/e2e/down:2\nLABEL a=2\n' > "$ctx/Containerfile"
    sh_ image build --pull=newer --tls-verify=false --retry 0 -q -t localhost/e2e-bnewer:2 "$ctx" > /dev/null 2>&1
    check "a registry that is down: the local base" 0 $?
    sh_ rmi localhost/e2e-bnewer:1 localhost/e2e-bnewer:2 localhost:1/e2e/down:2 > /dev/null 2>&1
}

@test "--retry defaults to 3, only for what may pass" {
    out=$(sh_ image pull --tls-verify=false localhost:1/e2e/nosuch:1 2>&1)
    check "pull" 125 $?
    check_match "the default is 3 tries" "retrying in 1s ... \\(1/3\\)" "$out"
    check_match "the last of them, 1s apart as podman's" "retrying in 1s ... \\(3/3\\)" "$out"
    out=$(sh_ image pull --tls-verify=false --retry 0 localhost:1/e2e/nosuch:1 2>&1)
    check "--retry 0 tries once" 0 "$(echo "$out" | grep -c retrying)"
    out=$(sh_ image pull --tls-verify=false --retry 1 --retry-delay 100ms localhost:1/e2e/nosuch:1 2>&1)
    check_match "--retry-delay" "retrying in 100ms ... \\(1/1\\)" "$out"
}

@test "build --jobs: independent stages run at the same time" {
    local ctx=$WORKDIR/jctx s0 s1 out
    mkdir -p "$ctx"
    cat > "$ctx/Containerfile" <<EOT
FROM $IMAGE AS one
RUN echo one-start && sleep 4 && echo one-end > /one
FROM $IMAGE AS two
RUN echo two-start && sleep 4 && echo two-end > /two
FROM $IMAGE AS three
COPY --from=one /one /one
RUN echo three-start
FROM $IMAGE
COPY --from=three /one /one
COPY --from=two /two /two
RUN cat /one /two > /both
EOT
    s0=$(date +%s)
    sh_ image build -q --no-cache -t localhost/e2e-jobs:1 "$ctx" > /dev/null 2>&1
    check "build with --jobs 1" 0 $?
    s1=$(date +%s)
    seq=$((s1 - s0))
    [ "$seq" -ge 8 ]
    check "the stages one after the other take their sum" 0 $?
    s0=$(date +%s)
    out=$(sh_ image build --jobs 0 --no-cache -t localhost/e2e-jobs:2 "$ctx" 2>&1)
    check "build with --jobs 0" 0 $?
    s1=$(date +%s)
    [ $((s1 - s0)) -lt "$seq" ]
    check "...takes less" 0 $?
    check "the same image content" "one-end two-end" "$(sh_ container run --rm localhost/e2e-jobs:2 cat /both | tr '\n' ' ' | sed 's/ $//')"
    # the log is the one of the stages one after the other
    check "the steps are numbered as they are" "one-start two-start three-start" \
        "$(echo "$out" | grep -E '^(one|two|three)-start$' | tr '\n' ' ' | sed 's/ $//')"
    check_match "the stages are in order" "\\[4/4\\] STEP 1/4: FROM" "$out"
    printf 'FROM %s AS a\nRUN sleep 60 && echo a-ran\nFROM %s AS b\nRUN echo b-fails && false\nFROM %s\nCOPY --from=a /etc/hostname /a\nCOPY --from=b /etc/hostname /b\n' \
        "$IMAGE" "$IMAGE" "$IMAGE" > "$ctx/Containerfile"
    s0=$(date +%s)
    out=$(sh_ image build --jobs 2 --no-cache -t localhost/e2e-jobs:3 "$ctx" 2>&1)
    check "a stage that fails fails the build" 125 $?
    [ $(($(date +%s) - s0)) -lt 30 ]
    check "...and stops the stages that run" 0 $?
    check_match "...says which step" "b-fails" "$out"
    sh_ rmi localhost/e2e-jobs:1 localhost/e2e-jobs:2 > /dev/null 2>&1
}

@test "build -f: a pipe is the Containerfile" {
    local ctx=$WORKDIR/fctx
    mkdir -p "$ctx"
    sh_ image build -q -t localhost/e2e-fpipe:1 -f <(printf 'FROM %s\nLABEL from=pipe\n' "$IMAGE") "$ctx" > /dev/null
    check "build with -f <(...)" 0 $?
    check "the Containerfile of the pipe" pipe "$(sh_ image inspect -f '{{index .Config.Labels "from"}}' localhost/e2e-fpipe:1)"
    printf 'LABEL second=yes\n' > "$ctx/second"
    sh_ image build -q -t localhost/e2e-fpipe:2 -f <(printf 'FROM %s\n' "$IMAGE") -f "$ctx/second" "$ctx" > /dev/null
    check "a pipe among several -f" 0 $?
    check "...is one Containerfile with the others" yes "$(sh_ image inspect -f '{{index .Config.Labels "second"}}' localhost/e2e-fpipe:2)"
    sh_ rmi localhost/e2e-fpipe:1 localhost/e2e-fpipe:2 > /dev/null 2>&1
}

@test "build: --platform and --output may be given again" {
    local ctx=$WORKDIR/mctx
    mkdir -p "$ctx"
    printf 'FROM scratch\nCOPY f /f\n' > "$ctx/Containerfile"
    echo x > "$ctx/f"
    sh_ image build --platform linux/amd64 --platform linux/arm64 --logfile "$ctx/log" --logsplit "$ctx" > /dev/null
    check "build with --platform twice" 0 $?
    for p in amd64 arm64; do
        check_match "a build for $p" "COPY f /f" "$(cat "$ctx/log_linux_$p")"
    done
    sh_ image build -q -o "$WORKDIR/out-dir" -o "type=tar,dest=$WORKDIR/out.tar" "$ctx" > /dev/null
    check "build with -o twice" 0 $?
    check "the directory" x "$(cat "$WORKDIR/out-dir/f")"
    check "the tar" f "$(tar -tf "$WORKDIR/out.tar" | grep -x f)"
    out=$(sh_ image build -q -o - -o type=tar,dest=- "$ctx" 2>&1 > /dev/null)
    check "two tars on the standard output" 125 $?
    check_match "...are refused" "only one --output may be the standard output" "$out"
}

@test "build: --compression-format, --compression-level and --force-compression are checked and change nothing" {
    local ctx=$WORKDIR/cctx
    mkdir -p "$ctx"
    printf 'FROM scratch\nCOPY f /f\n' > "$ctx/Containerfile"
    echo x > "$ctx/f"
    sh_ image build -q --compression-format zstd:chunked --compression-level 3 --force-compression -t localhost/e2e-comp:1 "$ctx" > /dev/null
    check "build with the compression options" 0 $?
    sh_ image build -q --compression-format gzip --force-compression=false -t localhost/e2e-comp:2 "$ctx" > /dev/null
    check "build with gzip" 0 $?
    out=$(sh_ image build -q --compression-format lz4 -t localhost/e2e-comp:3 "$ctx" 2>&1)
    check "an unknown format" 125 $?
    check_match "...is named" "invalid compression .lz4." "$out"
    out=$(sh_ image build -q --compression-level x -t localhost/e2e-comp:3 "$ctx" 2>&1)
    check "a level that is no number" 125 $?
    sh_ rmi localhost/e2e-comp:1 localhost/e2e-comp:2 > /dev/null 2>&1
}

@test "build --iidfile-raw and --metadata-file" {
    local ctx=$WORKDIR/metactx raw=$WORKDIR/iid-raw meta=$WORKDIR/meta.json iid=$WORKDIR/iid
    mkdir -p "$ctx"
    printf 'FROM %s\nLABEL m=1\n' "$IMAGE" > "$ctx/Containerfile"
    out=$(sh_ image build -q --iidfile-raw "$raw" --iidfile "$iid" --metadata-file "$meta" -t localhost/e2e-meta:1 "$ctx" 2> /dev/null)
    check "build" 0 $?
    check "the id is in the files, not on the standard output" "" "$out"
    check_match "the raw id has no algorithm" "^[0-9a-f]{64}$" "$(cat "$raw")"
    check "the id file has it" "sha256:$(cat "$raw")" "$(cat "$iid")"
    check "the id is the image's" "$(sh_ image inspect -f '{{.Id}}' localhost/e2e-meta:1)" "$(cat "$raw")"
    check "the config digest" "sha256:$(cat "$raw")" "$(jq -r '."containerimage.config.digest"' "$meta")"
    digest=$(sh_ image inspect -f '{{.Digest}}' localhost/e2e-meta:1)
    check "the manifest digest" "$digest" "$(jq -r '."containerimage.digest"' "$meta")"
    check "the descriptor digest" "$digest" "$(jq -r '."containerimage.descriptor".digest' "$meta")"
    check "the descriptor media type" "application/vnd.oci.image.manifest.v1+json" "$(jq -r '."containerimage.descriptor".mediaType' "$meta")"
    check_match "the descriptor size" "^[1-9][0-9]*$" "$(jq -r '."containerimage.descriptor".size' "$meta")"
    # with --manifest the image the build added to the list
    sh_ image build -q --manifest localhost/e2e-meta-list --metadata-file "$meta" "$ctx" > /dev/null 2>&1
    check "build --manifest" 0 $?
    check "...the digest of the image" "$digest" "$(jq -r '."containerimage.digest"' "$meta")"
    # several images: one id is written, the metadata is refused
    rm "$raw"
    rc=0
    sh_ image build -q --iidfile-raw "$raw" --platform linux/amd64,linux/arm64 "$ctx" > /dev/null 2>&1 || rc=$?
    check "several platforms with --iidfile-raw" 0 $rc
    check_match "...write an id" "^[0-9a-f]{64}$" "$(cat "$raw")"
    rc=0
    sh_ image build --metadata-file "$WORKDIR/none" --platform linux/amd64,linux/arm64 "$ctx" > /dev/null 2> "$WORKDIR/err" || rc=$?
    check "several platforms with --metadata-file" 125 $rc
    check_match "...say why" "building multiple images, but metadata file .* can only be used to store information about one image" "$(cat "$WORKDIR/err")"
    check "...and write nothing" "no" "$([ -e "$WORKDIR/none" ] && echo yes || echo no)"
    sh_ manifest rm localhost/e2e-meta-list > /dev/null 2>&1
    sh_ rmi localhost/e2e-meta:1 > /dev/null 2>&1
}

@test "buildx build and builder build are build" {
    local ctx=$WORKDIR/bxctx
    mkdir -p "$ctx"
    printf 'FROM scratch\nLABEL via=x\n' > "$ctx/Containerfile"
    for group in buildx builder; do
        sh_ "$group" build -q -t localhost/e2e-bx:$group "$ctx" > /dev/null
        check "$group build" 0 $?
        check "the image of $group build" x "$(sh_ image inspect -f '{{index .Config.Labels "via"}}' localhost/e2e-bx:$group)"
    done
    sh_ rmi localhost/e2e-bx:buildx localhost/e2e-bx:builder > /dev/null 2>&1
}

@test "build: COPY of a URL is refused in buildah's words" {
    local ctx=$WORKDIR/uctx out
    mkdir -p "$ctx"
    printf 'FROM %s\nCOPY http://127.0.0.1:9/x /x\n' "$IMAGE" > "$ctx/Containerfile"
    out=$(sh_ image build -q "$ctx" 2>&1)
    check_match "COPY http://..." "building at STEP .*: source can't be a URL for COPY" "$out"
}

@test "build --help: the default of --pull, as podman says it" {
    check_match "--pull" '^ +When to pull .*[(]default "missing"[)]$' "$(sh_ image build --help 2>&1)"
}

@test "build --save-stages and --stage-labels" {
    local ctx=$WORKDIR/sctx stage_ids
    mkdir -p "$ctx"
    printf 'FROM %s AS first\nLABEL a=1\nFROM first AS second\nLABEL b=2\nFROM second\nLABEL c=3\n' "$IMAGE" > "$ctx/Containerfile"
    rc=0
    out=$(sh_ image build -q --stage-labels -t localhost/e2e-stages:1 "$ctx" 2>&1) || rc=$?
    check "--stage-labels alone" 125 $rc
    check_match "...is refused" "requires --save-stages" "$out"
    local before
    before=$(sh_ image list -a -q | wc -l)
    sh_ image build -q --layers=false -t localhost/e2e-stages:1 "$ctx" > /dev/null
    check "build" 0 $?
    check "no image of a stage stays" $((before + 1)) "$(sh_ image list -a -q | wc -l)"
    sh_ image build -q --layers=false --save-stages --stage-labels -t localhost/e2e-stages:2 "$ctx" > /dev/null
    check "build --save-stages --stage-labels" 0 $?
    check "the built image is the stage 2" 2 "$(sh_ image inspect -f '{{index .Config.Labels "io.buildah.stage.name"}}' localhost/e2e-stages:2)"
    second=$(sh_ image list -a -q --filter label=io.buildah.stage.name=second)
    check "the image of a stage stays" 1 "$(echo "$second" | wc -l)"
    check "...with its labels" "second" "$(sh_ image inspect -f '{{index .Config.Labels "io.buildah.stage.name"}}' "$second")"
    first=$(sh_ image list -a -q --filter label=io.buildah.stage.name=first)
    check "the image of the first stage stays" 1 "$(echo "$first" | wc -l)"
    check "a stage FROM a stage has its image as the base" "$(sh_ image inspect -f '{{.Id}}' "$first")" "$(sh_ image inspect -f '{{index .Config.Labels "io.buildah.stage.base"}}' "$second")"
    check "the first stage has its base" "$IMAGE" "$(sh_ image inspect -f '{{index .Config.Labels "io.buildah.stage.base"}}' "$first")"
    sh_ rmi -f localhost/e2e-stages:1 localhost/e2e-stages:2 "$second" "$first" > /dev/null 2>&1
}

@test "build --source-policy-file: deny and convert the base images" {
    local ctx=$WORKDIR/pctx2 gone=$E2E_REGISTRY/velarx-e2e/not-there:1
    mkdir -p "$ctx"
    printf 'FROM %s AS first\nLABEL policy=yes\n' "$gone" > "$ctx/Containerfile"
    cat > "$WORKDIR/convert.json" <<EOT
{"rules": [
  {"action": "CONVERT", "selector": {"identifier": "docker-image://$gone", "matchType": "EXACT"},
   "updates": {"identifier": "docker-image://$IMAGE"}}
]}
EOT
    sh_ image build -q --source-policy-file "$WORKDIR/convert.json" -t localhost/e2e-policy:1 "$ctx" > /dev/null
    check "a base image converted to another" 0 $?
    check "...is the base" yes "$(sh_ image inspect -f '{{index .Config.Labels "policy"}}' localhost/e2e-policy:1)"
    cat > "$WORKDIR/deny.json" <<EOT
{"rules": [{"action": "DENY", "selector": {"identifier": "docker-image://$E2E_REGISTRY/*"}}]}
EOT
    rc=0
    out=$(sh_ image build -q --source-policy-file "$WORKDIR/deny.json" -t localhost/e2e-policy:2 "$ctx" 2>&1) || rc=$?
    check "a base image denied" 125 $rc
    check_match "...says by which rule" "denied by the source policy: matched rule 0" "$out"
    echo '{"rules": [{"action": "KEEP", "selector": {"identifier": "x"}}]}' > "$WORKDIR/bad.json"
    rc=0
    out=$(sh_ image build -q --source-policy-file "$WORKDIR/bad.json" -t localhost/e2e-policy:3 "$ctx" 2>&1) || rc=$?
    check "a policy that is not understood" 125 $rc
    check_match "...is named" "source policy: " "$out"
    # a short name is decided by the name of the image it stands for
    printf 'FROM e2e-policy:1\n' > "$ctx/Containerfile.short"
    echo '{"rules": [{"action": "DENY", "selector": {"identifier": "docker-image://localhost/*"}}]}' > "$WORKDIR/local.json"
    rc=0
    out=$(sh_ image build -q --source-policy-file "$WORKDIR/local.json" -f "$ctx/Containerfile.short" "$ctx" 2>&1) || rc=$?
    check "a short name of an image built here, denied" 125 $rc
    check_match "...by its name" "base image localhost/e2e-policy:1 is denied" "$out"
    sh_ rmi localhost/e2e-policy:1 > /dev/null 2>&1
}

@test "build --source-policy-file: COPY --from and RUN --mount from take an image" {
    local ctx=$WORKDIR/pctx3 src=localhost/e2e-psrc:1 gone=$E2E_REGISTRY/velarx-e2e/not-there:1 out rc kind base step uses gets
    mkdir -p "$ctx/src"
    echo marker > "$ctx/src/marker"
    printf 'FROM scratch\nCOPY marker /marker\n' > "$ctx/src/Containerfile"
    sh_ image build -q -t "$src" "$ctx/src" > /dev/null
    check "the image to take files from" 0 $?
    # the base is allowed, the images the steps take are the policy's to say
    cat > "$WORKDIR/deny3.json" <<EOT
{"rules": [
  {"action": "ALLOW", "selector": {"identifier": "docker-image://$IMAGE", "matchType": "EXACT"}},
  {"action": "DENY", "selector": {"identifier": "docker-image://localhost/*"}}
]}
EOT
    cat > "$WORKDIR/convert3.json" <<EOT
{"rules": [
  {"action": "CONVERT", "selector": {"identifier": "docker-image://$gone", "matchType": "EXACT"},
   "updates": {"identifier": "docker-image://$src"}}
]}
EOT
    cat > "$WORKDIR/keep3.json" <<EOT
{"rules": [{"action": "ALLOW", "selector": {"identifier": "docker-image://localhost/*"}}]}
EOT
    # the image named in the step, or a named context of the build that is
    # an image
    for kind in copy mount copy-context mount-context; do
        base=scratch step='COPY --from=%s /marker /got'
        case $kind in
        mount*) base=$IMAGE step='RUN --mount=type=bind,from=%s,source=/marker,target=/m cp /m /got' ;;
        esac
        case $kind in
        *-context)
            printf "FROM %s\n$step\n" "$base" img > "$ctx/Containerfile.deny"
            cp "$ctx/Containerfile.deny" "$ctx/Containerfile.convert"
            uses=(--build-context "img=docker-image://$src")
            gets=(--build-context "img=docker-image://$gone")
            ;;
        *)
            printf "FROM %s\n$step\n" "$base" "$src" > "$ctx/Containerfile.deny"
            printf "FROM %s\n$step\n" "$base" "$gone" > "$ctx/Containerfile.convert"
            uses=() gets=()
            ;;
        esac
        rc=0
        out=$(sh_ image build -q --source-policy-file "$WORKDIR/deny3.json" "${uses[@]}" -f "$ctx/Containerfile.deny" "$ctx" 2>&1) || rc=$?
        check "$kind: an image the policy denies" 125 $rc
        check_match "$kind: ...says by which rule" "$src is denied by the source policy: matched rule 1" "$out"
        rc=0
        sh_ image build -q --source-policy-file "$WORKDIR/keep3.json" "${uses[@]}" -f "$ctx/Containerfile.deny" -o "$WORKDIR/kept-$kind" "$ctx" > /dev/null 2>&1 || rc=$?
        check "$kind: an image the policy allows" 0 $rc
        rc=0
        sh_ image build -q --source-policy-file "$WORKDIR/convert3.json" "${gets[@]}" -f "$ctx/Containerfile.convert" -o "$WORKDIR/conv-$kind" "$ctx" > /dev/null 2>&1 || rc=$?
        check "$kind: an image converted to another" 0 $rc
        check "$kind: ...is the one taken" marker "$(cat "$WORKDIR/conv-$kind/got")"
    done
    # FROM a named context that is an image
    printf 'FROM img\n' > "$ctx/Containerfile.from"
    rc=0
    out=$(sh_ image build -q --source-policy-file "$WORKDIR/deny3.json" --build-context "img=docker-image://$src" -f "$ctx/Containerfile.from" "$ctx" 2>&1) || rc=$?
    check "a base named by a context, denied" 125 $rc
    check_match "...by the name of its image" "base image $src is denied by the source policy: matched rule 1" "$out"
    # a stage is not an image of a registry: the policy leaves it alone
    printf 'FROM scratch AS first\nCOPY marker /marker\nFROM scratch\nCOPY --from=first /marker /got\n' > "$ctx/Containerfile.stage"
    cp "$ctx/src/marker" "$ctx/marker"
    echo '{"rules": [{"action": "DENY", "selector": {"identifier": "docker-image://*"}}]}' > "$WORKDIR/denyall3.json"
    sh_ image build -q --source-policy-file "$WORKDIR/denyall3.json" -f "$ctx/Containerfile.stage" -o "$WORKDIR/stage" "$ctx" > /dev/null 2>&1
    check "COPY --from a stage" 0 $?
    sh_ rmi localhost/e2e-psrc:1 > /dev/null 2>&1
}

@test "build --all-platforms: the source policy judges the bases before their lists are read" {
    local ctx=$WORKDIR/actx port
    mkdir -p "$ctx"
    ( setsid python3 -I "$E2E_DIR/registry_log.py" "$E2E_REGISTRY" "$WORKDIR/registry.log" > "$WORKDIR/registry.port" 2> /dev/null 3>&- &
      echo $! > "$WORKDIR/registry.pid" )
    e2e_wait_content "$WORKDIR/registry.port" '[0-9]' 10
    port=$(cat "$WORKDIR/registry.port")
    printf 'FROM 127.0.0.1:%s/alpine:latest\n' "$port" > "$ctx/Containerfile"
    echo '{"rules": [{"action": "DENY", "selector": {"identifier": "docker-image://127.0.0.1:*"}}]}' > "$WORKDIR/deny-all.json"
    rc=0
    out=$(sh_ image build -q --tls-verify=false --all-platforms --source-policy-file "$WORKDIR/deny-all.json" "$ctx" 2>&1) || rc=$?
    check "a base denied, with --all-platforms" 125 $rc
    check_match "...by the policy" "base image 127.0.0.1:$port/alpine:latest is denied by the source policy: matched rule 0" "$out"
    # a base named by a context is judged by the name of its image
    printf 'FROM img\n' > "$ctx/Containerfile.ctx"
    rc=0
    out=$(sh_ image build -q --tls-verify=false --all-platforms --source-policy-file "$WORKDIR/deny-all.json" --build-context "img=docker-image://127.0.0.1:$port/alpine:latest" -f "$ctx/Containerfile.ctx" "$ctx" 2>&1) || rc=$?
    check "a base named by a context, denied" 125 $rc
    check_match "...by the name of its image" "base image 127.0.0.1:$port/alpine:latest is denied" "$out"
    # --from is the base of the first stage, judged in place of the FROM
    printf 'FROM scratch\n' > "$ctx/Containerfile.scratch"
    rc=0
    out=$(sh_ image build -q --tls-verify=false --all-platforms --source-policy-file "$WORKDIR/deny-all.json" --from "127.0.0.1:$port/alpine:latest" -f "$ctx/Containerfile.scratch" "$ctx" 2>&1) || rc=$?
    check "a base given by --from, denied" 125 $rc
    check_match "...by its name" "base image 127.0.0.1:$port/alpine:latest is denied" "$out"
    [ ! -s "$WORKDIR/registry.log" ]
    check "the registry was not asked" 0 $?
    kill "$(cat "$WORKDIR/registry.pid")" 2> /dev/null
}

@test "build: a ! pattern takes back from an ignored directory where it names it, or everywhere with a wildcard" {
    local ctx=$WORKDIR/ictx
    mkdir -p "$ctx/subdir1" "$ctx/subdir2"
    touch "$ctx/subdir1/sub1" "$ctx/subdir1/sub2" "$ctx/subdir2/sub1"
    printf 'FROM scratch\nCOPY ./ /d/\n' > "$ctx/Containerfile"
    printf 'subdir1\nsubdir2\n!subdir1/sub1*\n!*/sub1*\n' > "$ctx/.dockerignore"
    sh_ image build -q -o "$WORKDIR/iout" "$ctx" > /dev/null
    check "build" 0 $?
    check "a wildcard looks everywhere" "d/subdir1/sub1 d/subdir2/sub1" "$(cd "$WORKDIR/iout" && echo $(find d/subdir1 d/subdir2 -type f | sort))"
    printf 'subdir1\nsubdir2\n!subdir1/sub1\n' > "$ctx/.dockerignore"
    sh_ image build -q --no-cache -o "$WORKDIR/iout2" "$ctx" > /dev/null
    check "build" 0 $?
    check "a name looks there only" "d/subdir1/sub1" "$(cd "$WORKDIR/iout2" && echo $(find d -path 'd/subdir*' -type f))"
}

@test "build: a wildcard in any component of a COPY source matches as buildah's" {
    local ctx=$WORKDIR/gctx
    mkdir -p "$ctx/a" "$ctx/b"
    touch "$ctx/a/file" "$ctx/b/other"
    printf 'FROM scratch\nCOPY */file /dir/\n' > "$ctx/Dockerfile"
    sh_ image build -q --no-cache -o "$WORKDIR/gout" "$ctx" > /dev/null
    check "build" 0 $?
    check "the file is copied" dir/file "$(cd "$WORKDIR/gout" && find . -type f -printf '%P\n')"
    printf 'FROM scratch AS s\nCOPY . /src/\nFROM scratch\nCOPY --from=s /src/*/file /dir/\n' > "$ctx/Dockerfile"
    sh_ image build -q --no-cache -o "$WORKDIR/gfrom" "$ctx" > /dev/null
    check "build --from" 0 $?
    check "the file of the stage is copied" dir/file "$(cd "$WORKDIR/gfrom" && find . -type f -printf '%P\n')"
    printf 'FROM scratch\nCOPY */none /dir/\n' > "$ctx/Dockerfile"
    out=$(sh_ image build -q --no-cache "$ctx" 2>&1)
    check "a pattern that matches nothing fails" 125 $?
    check_match "...and says so" "no such file or directory" "$out"
}

@test "build: COPY --from keeps what the files of the image have" {
    local ctx=$WORKDIR/fctx
    mkdir -p "$ctx"
    cat > "$ctx/Containerfile" <<EOT
FROM $IMAGE AS s
RUN mkdir -p /src/a/sub /src/b && echo one > /src/a/sub/f && echo two > /src/b/f && chown -R 7:8 /src/a && chmod 2750 /src/a/sub && chmod 4711 /src/a/sub/f && ln /src/b/f /src/b/g && ln -s a /src/l && mkfifo /src/b/p
FROM $IMAGE
COPY --from=s /src /whole
COPY --from=s /src/*/f /globbed/
COPY --from=s --parents /src/./a/sub/f /parents/
COPY --from=s /src/l/sub/f /linked
EOT
    out=$(sh_ image build -q --no-cache -t localhost/e2e-from:1 "$ctx" 2>&1)
    check "build ($out)" 0 $?
    check "owners and modes" "7:8 2750 7:8 4711" \
        "$(sh_ run --rm localhost/e2e-from:1 sh -c 'echo $(stat -c "%u:%g %a" /whole/a/sub /whole/a/sub/f)')"
    check "a hard link, a link and a fifo" "1 a fifo" \
        "$(sh_ run --rm localhost/e2e-from:1 sh -c 'echo $(stat -c %i /whole/b/f /whole/b/g | sort -u | wc -l) $(readlink /whole/l) $(stat -c %F /whole/b/p)')"
    check "the glob, --parents and the linked path" "two one 7:8 one 4711" \
        "$(sh_ run --rm localhost/e2e-from:1 sh -c 'echo $(cat /globbed/f /parents/a/sub/f) $(stat -c %u:%g /parents/a/sub/f) $(cat /linked) $(stat -c %a /linked)')"
    printf 'FROM %s\nCOPY --from=%s /etc/none /x\n' "$IMAGE" "$IMAGE" > "$ctx/Containerfile"
    out=$(sh_ image build -q --no-cache "$ctx" 2>&1)
    check "a missing source" 125 $?
    check_match "...is named" "/etc/none.*no such file or directory" "$out"
    sh_ rmi localhost/e2e-from:1 > /dev/null 2>&1
}

@test "build: a link into what .dockerignore leaves out leads nowhere" {
    local ctx=$WORKDIR/ictx src
    mkdir -p "$ctx/ign" "$ctx/open"
    echo secret > "$ctx/ign/secret"
    echo ok > "$ctx/open/ok"
    ln -s ign "$ctx/todir"
    ln -s ign/secret "$ctx/tofile"
    echo ign > "$ctx/.dockerignore"
    for src in todir/secret tofile; do
        printf 'FROM %s\nCOPY %s /x\n' "$IMAGE" "$src" > "$ctx/Containerfile"
        # (a context sent as a tar has the ignored files)
        out=$(tar -C "$ctx" -c . | sh_ image build -q --no-cache -t localhost/e2e-ignored:1 - 2>&1)
        check "COPY $src" 125 $?
        check_match "...finds nothing" "no such file or directory" "$out"
    done
    printf 'FROM %s\nCOPY open/ok /x\n' "$IMAGE" > "$ctx/Containerfile"
    tar -C "$ctx" -c . | sh_ image build -q --no-cache -t localhost/e2e-ignored:1 - > /dev/null
    check "a context sent as a tar" 0 $?
    sh_ rmi localhost/e2e-ignored:1 > /dev/null 2>&1
}

@test "build: a ! pattern takes back from an ignored directory that is a COPY source" {
    local ctx=$WORKDIR/nctx how
    mkdir -p "$ctx/d/sub"
    touch "$ctx/d/keep" "$ctx/d/other" "$ctx/d/sub/other"
    printf 'd\n!d/keep\n' > "$ctx/.dockerignore"
    printf 'FROM scratch\nCOPY d /x/\n' > "$ctx/Containerfile"
    for how in dir tar; do
        if [ "$how" = dir ]; then
            sh_ image build -q --no-cache -o "$WORKDIR/n$how" "$ctx" > /dev/null
        else
            tar -C "$ctx" -c . | sh_ image build -q --no-cache -o "$WORKDIR/n$how" - > /dev/null
        fi
        check "build of a $how" 0 $?
        check "...only what is taken back" x/keep "$(cd "$WORKDIR/n$how" && find . -type f -printf '%P\n')"
    done
    printf 'd\n!d/none\n' > "$ctx/.dockerignore"
    out=$(sh_ image build -q --no-cache "$ctx" 2>&1)
    check "with nothing to take back" 125 $?
    check_match "...there is no source" "no such file or directory" "$out"
}

@test "build: RUN --mount shows nothing of what .dockerignore leaves out" {
    local ctx=$WORKDIR/mictx other=$WORKDIR/miother
    mkdir -p "$ctx/d" "$other"
    echo s > "$ctx/secret"
    echo s > "$ctx/d/hidden"
    echo ok > "$ctx/d/ok"
    printf 'secret\nd/hidden\n' > "$ctx/.dockerignore"
    echo s > "$other/private"
    echo ok > "$other/public"
    echo private > "$other/.dockerignore"
    cat > "$ctx/Containerfile" <<EOT
FROM $IMAGE
RUN --mount=type=bind,source=.,target=/m cd /m && find secret d -type f 2>/dev/null >/out; true
RUN --mount=type=bind,source=d,target=/m ls /m >>/out
EOT
    # (a context sent as a tar has the ignored files)
    tar -C "$ctx" -c . | sh_ image build -q -t localhost/e2e-mign:1 - > /dev/null
    check "build of a tar" 0 $?
    check "...sees what is not ignored" "d/ok ok" "$(sh_ run --rm localhost/e2e-mign:1 sh -c 'echo $(cat /out)')"
    echo changed > "$ctx/secret"
    out=$(tar -C "$ctx" -c . | sh_ image build -t localhost/e2e-mign:2 - 2>&1)
    check_match "a change of an ignored file keeps the cache" "Using cache" "$out"
    for src in secret d/hidden; do
        printf 'FROM %s\nRUN --mount=type=bind,source=%s,target=/m cat /m\n' "$IMAGE" "$src" > "$ctx/Containerfile"
        out=$(tar -C "$ctx" -c . | sh_ image build -q --no-cache - 2>&1)
        check "a mount of the ignored $src" 125 $?
        check_match "...finds nothing" "no such file or directory" "$out"
    done
    # (several steps mount one copy of what is filtered; a step sees no
    # write of another to it)
    cat > "$ctx/Containerfile" <<EOT
FROM $IMAGE
RUN --mount=type=bind,target=/m,rw echo x >/m/d/written && cat /m/d/ok >/out
RUN --mount=type=bind,target=/m ls /m/d >>/out
RUN --mount=type=bind,target=/m ls /m/d >>/out && test ! -e /m/secret
EOT
    tar -C "$ctx" -c . | sh_ image build -q --no-cache -t localhost/e2e-mign:4 - > /dev/null
    check "steps that share the filtered context" 0 $?
    check "...see it" "ok ok ok" "$(sh_ run --rm localhost/e2e-mign:4 sh -c 'echo $(cat /out)')"
    cat > "$ctx/Containerfile" <<EOT
FROM $IMAGE
RUN --mount=type=bind,from=other,target=/m ls /m >/out
COPY --from=other . /copied/
EOT
    sh_ image build -q --no-cache --build-context other="$other" -t localhost/e2e-mign:3 "$ctx" > /dev/null
    check "build with a named context" 0 $?
    check "...its own ignore file applies" "public public" "$(sh_ run --rm localhost/e2e-mign:3 sh -c 'echo $(cat /out; ls /copied)')"
    sh_ rmi localhost/e2e-mign:1 localhost/e2e-mign:2 localhost/e2e-mign:3 localhost/e2e-mign:4 > /dev/null 2>&1
    sh_ system prune -f --build > /dev/null 2>&1
}

@test "build: .. in a COPY source stays in the context" {
    local ctx=$WORKDIR/uctx
    mkdir -p "$ctx/a"
    touch "$ctx/top.txt"
    printf 'FROM scratch\nCOPY ../top.txt /plain\nCOPY a/../../*.txt /glob/\n' > "$ctx/Containerfile"
    sh_ image build -q --no-cache -o "$WORKDIR/uout" "$ctx" > /dev/null
    check "build" 0 $?
    check "the files" "glob/top.txt plain" "$(cd "$WORKDIR/uout" && echo $(find . -type f -printf '%P\n' | sort))"
}

@test "build: RUN --mount of a sub path of a directory, read and written, of a file and of a cache" {
    local ctx=$WORKDIR/mctx other=$WORKDIR/mother
    mkdir -p "$ctx/sub/dir" "$other/sub"
    echo one > "$ctx/sub/dir/f"
    echo two > "$other/sub/f"
    ln -s sub/dir "$ctx/link"
    cat > "$ctx/Containerfile" <<EOT
FROM $IMAGE
RUN --mount=type=bind,source=sub/dir,target=/m cat /m/f > /ro
RUN --mount=type=bind,source=link,target=/m cat /m/f > /linked
RUN --mount=type=bind,source=sub,target=/m,rw echo new > /m/dir/f && cat /m/dir/f > /rw
RUN --mount=type=bind,source=sub/dir/f,target=/m cat /m > /file
RUN --mount=type=bind,source=sub/dir/f,target=/m,rw echo new > /m && cat /m > /rwfile
RUN --mount=type=bind,from=other,source=sub,target=/m cat /m/f > /shared
RUN --mount=type=bind,from=other,source=sub/f,target=/m cat /m > /private
RUN --mount=type=cache,id=e2e-sub-$$,source=a/b,target=/m echo cached > /m/f
RUN --mount=type=cache,id=e2e-sub-$$,source=a,target=/m cat /m/b/f > /cache
EOT
    sh_ image build -q --no-cache --build-context other="$other" -t localhost/e2e-submount:1 "$ctx" > /dev/null
    check "build" 0 $?
    check "what the steps saw" "one one new one new two two cached" \
        "$(sh_ run --rm localhost/e2e-submount:1 sh -c 'echo $(cat /ro /linked /rw /file /rwfile /shared /private /cache)')"
    check "the context is as it was" one "$(cat "$ctx/sub/dir/f")"
    sh_ rmi localhost/e2e-submount:1 > /dev/null 2>&1
    sh_ system prune -f --build > /dev/null 2>&1
}

@test "build: the source of a RUN mount is a name, never a pattern" {
    local ctx=$WORKDIR/lctx
    mkdir -p "$ctx"
    echo pattern > "$ctx/f1"
    echo name > "$ctx/f[1]"
    cat > "$ctx/Containerfile" <<EOT
FROM $IMAGE AS s
RUN echo name > '/f[1]' && echo pattern > /f1
FROM $IMAGE
RUN --mount=type=bind,source=f[1],target=/m,rw cat /m > /context
RUN --mount=type=bind,from=s,source=f[1],target=/m cat /m > /stage
EOT
    sh_ image build -q --no-cache -t localhost/e2e-literal:1 "$ctx" > /dev/null
    check "build" 0 $?
    check "what the steps saw" "name name" "$(sh_ run --rm localhost/e2e-literal:1 sh -c 'echo $(cat /context /stage)')"
    sh_ rmi localhost/e2e-literal:1 > /dev/null 2>&1
}

@test "build: a RUN mount of a fifo to write to is refused" {
    local ctx=$WORKDIR/pipectx
    mkdir -p "$ctx"
    mkfifo "$ctx/pipe"
    printf 'FROM %s\nRUN --mount=type=bind,source=pipe,target=/p,rw true\n' "$IMAGE" > "$ctx/Containerfile"
    out=$(timeout 120 "$SH" image build --no-cache "$ctx" 2>&1 3>&-)
    check "build" 125 $?
    check_match "...because of what the source is" "not a regular file" "$out"
}

@test "build: RUN --mount with z or Z, under SELinux" {
    [ "$(getenforce 2> /dev/null)" = Enforcing ] || skip "SELinux is not enforcing"
    local ctx=$WORKDIR/zctx
    mkdir -p "$ctx/sub"
    echo one > "$ctx/sub/f"
    cat > "$ctx/Containerfile" <<EOT
FROM $IMAGE
RUN --mount=type=bind,source=sub,target=/m,z cat /m/f > /dir
RUN --mount=type=bind,source=sub/f,target=/m,Z cat /m > /file
RUN --mount=type=bind,source=sub,target=/m,rw,relabel=private echo two > /m/f && cat /m/f > /rw
RUN --mount=type=bind,from=$IMAGE,source=etc/alpine-release,target=/m,z,rw test -s /m && echo image > /image
RUN --mount=type=cache,id=e2e-z-$$,target=/m,Z echo three > /m/f && cat /m/f > /cache
EOT
    out=$(sh_ image build -q --no-cache -t localhost/e2e-zmount:1 "$ctx" 2>&1)
    check "build ($out)" 0 $?
    check "what the steps saw" "one one two image three" \
        "$(sh_ run --rm localhost/e2e-zmount:1 sh -c 'echo $(cat /dir /file /rw /image /cache)')"
    sh_ rmi localhost/e2e-zmount:1 > /dev/null 2>&1
    sh_ system prune -f --build > /dev/null 2>&1
}

@test "build: a WORKDIR the image lacks is made, owned by the USER" {
    local ctx=$WORKDIR/wctx
    mkdir -p "$ctx"
    printf 'FROM %s\nUSER 1000\nWORKDIR /not/in/the/image\nRUN pwd > where\nUSER 0\nWORKDIR /last\n' "$IMAGE" > "$ctx/Containerfile"
    sh_ image build -q -t localhost/e2e-workdir:1 "$ctx" > /dev/null
    check "build with a WORKDIR the image lacks" 0 $?
    check "the step ran there, as the user" /not/in/the/image "$(sh_ run --rm localhost/e2e-workdir:1 cat /not/in/the/image/where)"
    check "the directories, of the USER of the WORKDIR, 0755" "1000 755 /not
1000 755 /not/in/the/image
0 755 /last" "$(sh_ run --rm localhost/e2e-workdir:1 stat -c '%u %a %n' /not /not/in/the/image /last)"
    sh_ rmi localhost/e2e-workdir:1 > /dev/null 2>&1
}

@test "build --load and --progress are accepted" {
    local ctx=$WORKDIR/ldctx
    mkdir -p "$ctx"
    printf 'FROM scratch\nLABEL via=load\n' > "$ctx/Containerfile"
    sh_ buildx build --load --progress=plain -q -t localhost/e2e-load:1 "$ctx" > /dev/null
    check "buildx build --load --progress" 0 $?
    check "the image is there" load "$(sh_ image inspect -f '{{index .Config.Labels "via"}}' localhost/e2e-load:1)"
    sh_ rmi localhost/e2e-load:1 > /dev/null 2>&1
}

@test "build: COMMIT, the id, the names and the full id end the output, as buildah's" {
    local ctx=$WORKDIR/octx out opt
    mkdir -p "$ctx"
    printf 'FROM %s\nRUN echo hello\n' "$IMAGE" > "$ctx/Containerfile"
    # a last step that commits, a commit of the --label after it, a step
    # of the cache
    for opt in --no-cache --label=a=b --label=a=b; do
        out=$(sh_ image build "$opt" -t e2e-out -t localhost/e2e-out:2 "$ctx" 2>&1)
        check "build $opt" 0 $?
        check "...the end of its output" "COMMIT e2e-out
--> SHORT
Successfully tagged localhost/e2e-out:latest
Successfully tagged localhost/e2e-out:2
ID" "$(printf '%s\n' "$out" | tail -n 5 | sed -E 's/^[0-9a-f]{64}$/ID/; s/^--> [0-9a-f]{12}$/--> SHORT/')"
        check "...one COMMIT" 1 "$(printf '%s\n' "$out" | grep -c '^COMMIT')"
    done
    check_match "...the last one from the cache" "^--> Using cache" "$out"
    sh_ rmi localhost/e2e-out localhost/e2e-out:2 > /dev/null 2>&1
}

@test "build: COPY keeps the hard links of what it copies" {
    local ctx=$WORKDIR/hctx
    mkdir -p "$ctx/sub/subsub"
    printf 'FROM %s\nCOPY . /test\n' "$IMAGE" > "$ctx/Containerfile"
    ln "$ctx/Containerfile" "$ctx/hardlink1"
    ln "$ctx/Containerfile" "$ctx/sub/hardlink2"
    ln "$ctx/Containerfile" "$ctx/sub/subsub/hardlink3"
    sh_ image build -q -t localhost/e2e-hardlinks:1 "$ctx" > /dev/null
    check "build" 0 $?
    check "one inode" 1 "$(sh_ run --rm localhost/e2e-hardlinks:1 stat -c %i /test/Containerfile /test/hardlink1 /test/sub/hardlink2 /test/sub/subsub/hardlink3 | sort -u | wc -l)"
    sh_ rmi localhost/e2e-hardlinks:1 > /dev/null 2>&1
}

@test "build: COPY --from says which devices it passes over" {
    local ctx=$WORKDIR/sctx
    [ "$(id -u)" = 0 ] || skip "a device in an image needs root"
    mkdir -p "$ctx"
    python3 -I - "$ctx/dev.tar" <<'PY'
import sys, tarfile
t = tarfile.open(sys.argv[1], "w")
f = tarfile.TarInfo("in/f")
t.addfile(f)
d = tarfile.TarInfo("in/null")
d.type, d.devmajor, d.devminor = tarfile.CHRTYPE, 1, 3
t.addfile(d)
t.close()
PY
    sh_ import "$ctx/dev.tar" localhost/e2e-dev:1 > /dev/null
    printf 'FROM scratch\nCOPY --from=localhost/e2e-dev:1 /in /x/\n' > "$ctx/Containerfile"
    out=$(sh_ image build --no-cache -o "$WORKDIR/sout" "$ctx" 2>&1)
    check "build" 0 $?
    check_match "the device is named" "WARNING: devices and sockets are not copied, 1 passed over: in/null" "$out"
    check "the rest is copied" x/f "$(cd "$WORKDIR/sout" && find . ! -type d -printf '%P\n')"
    sh_ rmi localhost/e2e-dev:1 > /dev/null 2>&1
}

@test "build: COPY --from and RUN --mount from a stage or an image are keyed on the files" {
    local ctx=$WORKDIR/kctx first
    differ () { [ "$1" != "$2" ] && echo differs || echo same; }
    mkdir -p "$ctx"
    cat > "$ctx/Containerfile" <<EOT
FROM $IMAGE AS gen
WORKDIR /w
COPY . .
RUN mkdir /out && cat stable > /out/r && chmod "\$(cat mode)" /out/r
RUN ln -s r /out/l && ln /out/l /out/l2 && mkfifo /out/p && truncate -s 67108864 /out/s && echo end >> /out/s

FROM $IMAGE
COPY --from=gen /out/r /r
RUN echo expensive-step
RUN --mount=type=bind,from=gen,source=/out,target=/m cat /m/r > /dir
RUN --mount=type=bind,from=gen,source=/out/r,target=/m cat /m > /file
EOT
    echo constant > "$ctx/stable"
    echo 644 > "$ctx/mode"
    build () { sh_ image build -q --layers -t localhost/e2e-fromkey:1 "$ctx" | tail -n 1; }
    seen () { sh_ run --rm localhost/e2e-fromkey:1 sh -c 'echo $(cat /r /dir /file) $(stat -c %a /r)'; }
    echo 1 > "$ctx/noise"
    first=$(build)
    check "build" 0 $?
    echo 2 > "$ctx/noise"
    check "the stage built again with the same files: every step from the cache" "$first" "$(build)"
    echo changed > "$ctx/stable"
    check "a changed file is not from the cache" differs "$(differ "$first" "$(build)")"
    check "...and is copied and mounted" "changed changed changed 644" "$(seen)"
    echo constant > "$ctx/stable"
    check "the first files again" "$first" "$(build)"
    echo 755 > "$ctx/mode"
    check "a changed mode is not from the cache" differs "$(differ "$first" "$(build)")"
    check "...and is copied" "constant constant constant 755" "$(seen)"

    # the files of an image, another one with the same files
    printf 'FROM scratch\nARG N\nCOPY stable /d/r\nLABEL n=$N\n' > "$ctx/Containerfile.src"
    printf 'FROM %s\nCOPY --from=localhost/e2e-fromsrc:1 /d /d\nRUN echo expensive-step\nRUN --mount=type=bind,from=localhost/e2e-fromsrc:1,target=/m cat /m/d/r > /got\n' \
        "$IMAGE" > "$ctx/Containerfile.use"
    src () { sh_ image build -q --build-arg N="$1" -f "$ctx/Containerfile.src" -t localhost/e2e-fromsrc:1 "$ctx"; }
    use () { sh_ image build -q --layers -f "$ctx/Containerfile.use" -t localhost/e2e-fromkey:2 "$ctx" | tail -n 1; }
    local image
    image=$(src 1)
    first=$(use)
    check "build from an image" 0 $?
    check "another image" differs "$(differ "$image" "$(src 2)")"
    check "...with the same files: every step from the cache" "$first" "$(use)"
    echo other > "$ctx/stable"
    src 3 > /dev/null
    check "...with another file" differs "$(differ "$first" "$(use)")"
    # the digests of the files of images are kept beside the build cache
    local kept=$XDG_DATA_HOME/velarx/build-cache/image-digests
    check "digests are kept" yes "$([ -n "$(ls "$kept")" ] && echo yes || echo no)"
    sh_ image prune --build-cache -f > /dev/null
    check "the prune of the build cache removes them" no "$([ -e "$kept" ] && echo yes || echo no)"
    sh_ rmi localhost/e2e-fromkey:1 localhost/e2e-fromkey:2 localhost/e2e-fromsrc:1 > /dev/null 2>&1
}

# A context that is a directory is read where it is: what the build makes of
# it, and keys its steps by, is what it makes of the same files sent as a tar.
@test "build: a directory context gives the image and the cache of its tar" {
    local ctx=$WORKDIR/dctx list out
    mkdir -p "$ctx/d/e" "$ctx/out" "$ctx/kept"
    echo a > "$ctx/d/a"
    ln "$ctx/d/a" "$ctx/d/e/hard"
    ln -s ../a "$ctx/d/e/soft"
    echo run > "$ctx/d/run.sh"
    chmod 4751 "$ctx/d/run.sh"
    chmod 700 "$ctx/d/e"
    mkfifo "$ctx/d/fifo"
    echo gone > "$ctx/out/gone"
    echo kept > "$ctx/kept/kept"
    echo other > "$ctx/kept/other"
    printf 'out\nkept/other\n' > "$ctx/.containerignore"
    printf 'FROM %s\nCOPY . /c\nRUN --mount=type=bind,source=d,target=/m ls -R /m > /mounted\n' "$IMAGE" > "$ctx/Containerfile"
    list='cd /c && find . | sort | xargs stat -c "%n %F %a %u:%g %h" && readlink d/e/soft && cat d/a d/e/hard kept/kept /mounted'
    # (read in place the files of the caller are root's, which a mount of
    # the context shows and its key says.  The tar first: a step that mounts
    # a file changed just before is not recorded)
    tar -C "$ctx" --owner=0 --group=0 -c . | sh_ image build -q -t localhost/e2e-dctx:tar - > /dev/null
    check "build of the tar" 0 $?
    out=$(sh_ image build -t localhost/e2e-dctx:cached "$ctx" 2>&1)
    check "build of the directory" 0 $?
    check "...of which every step is in the cache" 2 "$(grep -c -e '--> Using cache' <<< "$out")"
    sh_ image build -q --no-cache -t localhost/e2e-dctx:dir "$ctx" > /dev/null
    check "what is copied is the same" \
        "$(sh_ run --rm --network none localhost/e2e-dctx:tar sh -c "$list")" \
        "$(sh_ run --rm --network none localhost/e2e-dctx:dir sh -c "$list")"
    sh_ rmi localhost/e2e-dctx:dir localhost/e2e-dctx:tar localhost/e2e-dctx:cached > /dev/null 2>&1
}

@test "build: what a copy of files just written recorded is found by one of files that are not" {
    # (those of a tar are extracted for the build, so just written; the
    # ones beside this file are not)
    local out
    printf 'FROM %s\nCOPY helpers.bash /h\n' "$IMAGE" > "$WORKDIR/Containerfile"
    tar -c -C "$BATS_TEST_DIRNAME" helpers.bash -C "$WORKDIR" Containerfile |
        sh_ image build -q -t localhost/e2e-recorded:tar - > /dev/null
    check "build of the tar" 0 $?
    out=$(sh_ image build -t localhost/e2e-recorded:dir -f "$WORKDIR/Containerfile" "$BATS_TEST_DIRNAME" 2>&1)
    check "build of the directory" 0 $?
    check "...the copy is in the cache" 1 "$(grep -c -e '--> Using cache' <<< "$out")"
    sh_ rmi localhost/e2e-recorded:tar localhost/e2e-recorded:dir > /dev/null 2>&1
}

@test "build: no link of a directory context is followed out of it" {
    local ctx=$WORKDIR/ectx src out
    mkdir -p "$ctx" "$WORKDIR/eoutside"
    echo secret > "$WORKDIR/eoutside/secret"
    ln -s ../eoutside "$ctx/up"
    ln -s "$WORKDIR/eoutside/secret" "$ctx/abs"
    ln -s ../eoutside/secret "$ctx/file"
    for src in up/secret abs file; do
        printf 'FROM %s\nCOPY %s /x\n' "$IMAGE" "$src" > "$ctx/Containerfile"
        out=$(sh_ image build -q --no-cache "$ctx" 2>&1)
        check "COPY $src" 125 $?
        check_match "...finds nothing" "no such file or directory" "$out"
    done
    printf 'FROM %s\nCOPY . /c\nRUN --mount=type=bind,source=.,target=/m cat /m/abs /m/file /m/up/secret > /seen 2>/dev/null; true\n' \
        "$IMAGE" > "$ctx/Containerfile"
    sh_ image build -q --no-cache -t localhost/e2e-ectx:1 "$ctx" > /dev/null
    check "the links are copied as links" "$WORKDIR/eoutside/secret ../eoutside 0" \
        "$(sh_ run --rm --network none localhost/e2e-ectx:1 sh -c 'echo $(readlink /c/abs) $(readlink /c/up) $(wc -c < /seen)')"
    # (an ignore file that is a link out of the context is not read)
    echo abs > "$WORKDIR/eoutside/ignore"
    ln -s ../eoutside/ignore "$ctx/.containerignore"
    printf 'FROM %s\nCOPY . /c\n' "$IMAGE" > "$ctx/Containerfile"
    sh_ image build -q --no-cache -t localhost/e2e-ectx:2 "$ctx" > /dev/null
    sh_ run --rm --network none localhost/e2e-ectx:2 test -L /c/abs
    check "what it names is in the context" 0 $?
    sh_ rmi localhost/e2e-ectx:1 localhost/e2e-ectx:2 > /dev/null 2>&1
}

@test "build: which ignore file applies to a directory context" {
    local ctx=$WORKDIR/gctx out=$WORKDIR/goutside
    mkdir -p "$ctx" "$out/n"
    touch "$ctx/a" "$ctx/b" "$ctx/c" "$out/n/a" "$out/n/b" "$out/n/c"
    echo a > "$ctx/.containerignore"
    printf 'FROM %s\nCOPY . /c\n' "$IMAGE" > "$ctx/Containerfile"
    copied () {
        sh_ image build -q --no-cache -t localhost/e2e-gctx:1 "$@" "$ctx" > /dev/null 2>&1 || { echo failed; return; }
        sh_ run --rm --network none localhost/e2e-gctx:1 sh -c 'cd /c && echo $(ls -d [abc] 2>/dev/null)'
    }
    check "the context's" "b c" "$(copied)"
    echo b > "$out/ignore"
    check "--ignorefile instead" "a c" "$(copied --ignorefile "$out/ignore")"
    cp "$ctx/Containerfile" "$ctx/Other"
    echo c > "$ctx/Other.dockerignore"
    check "that of -f" "a b" "$(copied -f "$ctx/Other")"
    cp "$ctx/Containerfile" "$out/Outside"
    check "a Containerfile outside: the context's" "b c" "$(copied -f "$out/Outside")"
    echo c > "$out/Outside.containerignore"
    check "a Containerfile outside: its own" "a b" "$(copied -f "$out/Outside")"
    check "a Containerfile on the standard input" "b c" "$(copied -f - < "$ctx/Containerfile")"
    printf 'FROM %s\nCOPY --from=n . /c\n' "$IMAGE" > "$out/Named"
    echo c > "$out/n/.dockerignore"
    check "a named context that is a directory has its own" "a b" "$(copied -f "$out/Named" --build-context "n=$out/n")"
    sh_ rmi localhost/e2e-gctx:1 > /dev/null 2>&1
}
