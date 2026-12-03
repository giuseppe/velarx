# SPDX-License-Identifier: Apache-2.0
# Sigstore signatures that are OCI referrers: an image whose only signature is
# an artifact manifest with the image as its subject (as `cosign sign
# --registry-referrers-mode oci-1-1` makes it, made here by
# tests/e2e/referrers_images.py from a signature velarx pushed) is accepted by
# a sigstoreSigned policy when its registry lists the referrers, and when it
# has only the referrers tag schema (an index tagged with the digest), and is
# refused when the key is another or use-sigstore-attachments is not set.
# The registries: the registry of the tests (the distribution registry, which
# has no referrers endpoint) and an in-memory one that serves it
# (tests/e2e/sha512_registry.py, as zot does).
#
#   VELARX_BINDIR=target/debug E2E_REGISTRY=localhost:5000 bats tests/e2e/bats/referrers.bats

load helpers
load verity

REG=$E2E_REGISTRY

refer () { python3 -I "$E2E_DIR/referrers_images.py" refer "$@"; }

setup_file () {
    local tool
    for tool in skopeo curl python3; do
        command -v $tool > /dev/null || skip "no $tool"
    done
    e2e_need_registry "$REG"
    e2e_setup_file
    start_registry zot
    export API=$REGISTRY
    curl -sf -m 5 "http://$API/v2/" > /dev/null || e2e_die "no registry at $API"
    mkdir -p "$XDG_CONFIG_HOME/velarx/registries.d"
    export RUN=r$$-$RANDOM
    export REPO=$REG/velarx-e2e-signed-by-referrer/$RUN APIREPO=$API/e2e/signed-by-referrer
    echo e2e-pass > "$WORKDIR/pass"
    $SH image generate-sigstore-key --output-prefix "$WORKDIR/key" --passphrase-file "$WORKDIR/pass" > /dev/null
    $SH image generate-sigstore-key --output-prefix "$WORKDIR/other" --passphrase-file "$WORKDIR/pass" > /dev/null
    cat > "$XDG_CONFIG_HOME/velarx/registries.d/e2e.yaml" <<YAML
docker:
  $REG:
    use-sigstore-attachments: true
  $API:
    use-sigstore-attachments: true
  $REPO/wref:
    use-sigstore-attachments: true
    sigstore-attachments-write: referrers
  $REPO/wboth:
    use-sigstore-attachments: true
    sigstore-attachments-write: both
  $APIREPO/wref:
    use-sigstore-attachments: true
    sigstore-attachments-write: referrers
  $APIREPO/wboth:
    use-sigstore-attachments: true
    sigstore-attachments-write: both
YAML
    local base
    for base in "$REPO" "$APIREPO"; do
        printf '      "%s/signed": [{"type": "sigstoreSigned", "keyPath": "%s/key.pub"}],\n      "%s/foreign": [{"type": "sigstoreSigned", "keyPath": "%s/key.pub"}],\n      "%s/unsigned": [{"type": "sigstoreSigned", "keyPath": "%s/key.pub"}],\n      "%s/wref": [{"type": "sigstoreSigned", "keyPath": "%s/key.pub"}],\n      "%s/wboth": [{"type": "sigstoreSigned", "keyPath": "%s/key.pub"}],\n' \
            "$base" "$WORKDIR" "$base" "$WORKDIR" "$base" "$WORKDIR" "$base" "$WORKDIR" "$base" "$WORKDIR"
    done > "$WORKDIR/rules"
    {
        echo '{"default": [{"type": "insecureAcceptAnything"}], "transports": {"docker": {'
        sed '$ s/,$//' "$WORKDIR/rules"
        echo '}}}'
    } > "$WORKDIR/policy.json"
    cat >> "$XDG_CONFIG_HOME/velarx/config.toml" <<TOML
[pull]
policy_path = "$WORKDIR/policy.json"
registries_d = "$XDG_CONFIG_HOME/velarx/registries.d"
TOML
    cat > "$WORKDIR/registries.conf" <<CONF
[[registry]]
location = "$REG"
insecure = true

[[registry]]
location = "$API"
insecure = true
CONF
    VELARX_REGISTRIES_CONF=$WORKDIR/registries.conf e2e_start_daemon || exit 1
    e2e_make_image
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    set +e
    local pid
    for pid in $(cat "$WORKDIR/registry.pids" 2> /dev/null); do kill "$pid" 2> /dev/null; done
    e2e_teardown_file
}

# the last lines of the output of a command that shows its progress
last_lines () { printf %s "$1" | tr '\r' '\n' | grep -i 'error\|fail\|refus' | tail -2; }

# push BASE NAME:TAG [OPTIONS]: a different image for each name, pushed to
# BASE/NAME:TAG
push () {
    local base=$1 name=$2; shift 2
    rm -rf "$WORKDIR/img-${name%%:*}"; cp -a "$WORKDIR/rootfs" "$WORKDIR/img-${name%%:*}"
    echo "$name $$" > "$WORKDIR/img-${name%%:*}/etc/content"
    tar -C "$WORKDIR/img-${name%%:*}" -cf "$WORKDIR/img.tar" .
    sc image import "$WORKDIR/img.tar" "localhost/e2e-${name%%:*}:1" > /dev/null || return 1
    sc image tag "localhost/e2e-${name%%:*}:1" "$base/$name" > /dev/null
    sc image push --tls-verify=false --compression-format gzip "$@" "$base/$name" 2>&1
    local status=$?
    sc image rm -f "$base/$name" "localhost/e2e-${name%%:*}:1" > /dev/null 2>&1
    return $status
}
signed_by () { echo --sign-by-sigstore-private-key "$WORKDIR/$1.private" --sign-passphrase-file "$WORKDIR/pass"; }

# the digest of the manifest BASE:TAG, as the registry says it
digest_of () { curl -sfI -H 'Accept: application/vnd.oci.image.manifest.v1+json' "http://${1%%/*}/v2/${1#*/}/manifests/$2" | tr -d '\r' | sed -n 's/^[Dd]ocker-[Cc]ontent-[Dd]igest: //p'; }

# the digests of the tags of a repository, as the registry lists them
tags_of () { curl -sf "http://${1%%/*}/v2/${1#*/}/tags/list" | python3 -I -c 'import json,sys; print(*json.load(sys.stdin)["tags"])'; }

@test "the images are made: signed by the key, by another key, and not signed" {
    local base out status
    for base in "$REPO" "$APIREPO"; do
        out=$(push "$base" signed:v1 $(signed_by key)); status=$?
        check "signed by the key: $(last_lines "$out")" 0 $status
        out=$(push "$base" foreign:v1 $(signed_by other)); status=$?
        check "signed by another key: $(last_lines "$out")" 0 $status
        out=$(push "$base" unsigned:v1); status=$?
        check "not signed: $(last_lines "$out")" 0 $status
        check_match "the signature is a tag" "\.sig" "$(tags_of "$base/signed")"
    done
}

@test "a signature that is only a referrer is accepted by a registry that lists the referrers" {
    local out
    refer "$API" "${APIREPO#*/}/signed" v1 > /dev/null
    check "the signature is made a referrer" 0 $?
    refer "$API" "${APIREPO#*/}/foreign" v1 > /dev/null
    check "the other one too" 0 $?
    out=$(tags_of "$APIREPO/signed")
    ! [[ "$out" == *.sig* ]]
    check "no .sig tag is left" 0 $?
    out=$(curl -sf "http://$API/v2/${APIREPO#*/}/signed/referrers/$(digest_of "$APIREPO/signed" v1)")
    check_match "the registry lists it" '"artifactType": ?"application/vnd.dev.cosign.artifact.sig.v1\+json"' "$out"
    out=$(sc image pull --tls-verify=false "$APIREPO/signed:v1" 2>&1)
    check "the image signed as a referrer is pulled" 0 $?
    ! [[ "$out" == *referrers* ]]
    check "and nothing is said of how" 0 $?
    out=$(sc image pull --tls-verify=false "$APIREPO/foreign:v1" 2>&1)
    check "the image signed by another key is refused" 125 $?
    check_match "it says why" "Source image rejected" "$out"
    out=$(sc image pull --tls-verify=false "$APIREPO/unsigned:v1" 2>&1)
    check "the unsigned image is refused" 125 $?
}

@test "a signature that is only a referrer is accepted by a registry with the tag schema only" {
    local out status
    refer "$REG" "${REPO#*/}/signed" v1 --tag-schema > /dev/null
    check "the signature is made a referrer" 0 $?
    refer "$REG" "${REPO#*/}/foreign" v1 --tag-schema > /dev/null
    check "the other one too" 0 $?
    status=$(curl -s -o /dev/null -w '%{http_code}' "http://$REG/v2/${REPO#*/}/signed/referrers/$(digest_of "$REPO/signed" v1)")
    check "the registry has no referrers endpoint" 404 "$status"
    out=$(tags_of "$REPO/signed")
    ! [[ "$out" == *.sig* ]]
    check "no .sig tag is left" 0 $?
    check_match "the index is tagged with the digest" "sha256-[0-9a-f]{64}" "$out"
    out=$(sc image pull --tls-verify=false "$REPO/signed:v1" 2>&1)
    check "the image signed as a referrer is pulled" 0 $?
    ! [[ "$out" == *referrers* ]]
    check "and nothing is said of how" 0 $?
    out=$(sc image pull --tls-verify=false "$REPO/foreign:v1" 2>&1)
    check "the image signed by another key is refused" 125 $?
    check_match "it says why" "Source image rejected" "$out"
}

@test "sigstore-attachments-write: referrers writes the signature as a referrer, on both kinds of registry" {
    local out status base
    for base in "$REPO" "$APIREPO"; do
        out=$(push "$base" wref:v1 $(signed_by key)); status=$?
        check "signed push to $base: $(last_lines "$out")" 0 $status
        ! [[ "$(tags_of "$base/wref")" == *.sig* ]]
        check "no cosign tag in $base" 0 $?
        out=$(push "$base" wref:v2 $(signed_by other)); status=$?
        check "a push signed by another key: $(last_lines "$out")" 0 $status
    done
    # the registry of the tests has no endpoint: the tag schema index
    out=$(curl -sf "http://$REG/v2/${REPO#*/}/wref/manifests/sha256-$(digest_of "$REPO/wref" v1 | sed 's/^sha256://')")
    check "the index tagged with the digest lists the referrer" 1 "$(printf %s "$out" | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)["manifests"]))')"
    check_match "of the signature type" 'application/vnd.dev.cosign.artifact.sig.v1\+json' "$out"
    # the in-memory one serves the endpoint and says it indexed the manifest
    out=$(curl -sf "http://$API/v2/${APIREPO#*/}/wref/referrers/$(digest_of "$APIREPO/wref" v1)")
    check "the endpoint lists the referrer" 1 "$(printf %s "$out" | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)["manifests"]))')"
    ! [[ "$(tags_of "$APIREPO/wref")" == *sha256-* ]]
    check "and no tag schema index is written" 0 $?
    for base in "$REPO" "$APIREPO"; do
        out=$(sc image pull --tls-verify=false "$base/wref:v1" 2>&1)
        check "the policy of the key accepts the image of $base" 0 $?
        out=$(sc image pull --tls-verify=false "$base/wref:v2" 2>&1)
        check "and refuses the one signed by another key" 125 $?
        check_match "it says why" "Source image rejected" "$out"
    done
}

@test "sigstore-attachments-write: both writes the cosign tag and a referrer" {
    local out status base
    for base in "$REPO" "$APIREPO"; do
        out=$(push "$base" wboth:v1 $(signed_by key)); status=$?
        check "signed push to $base: $(last_lines "$out")" 0 $status
        check_match "the cosign tag" "\.sig" "$(tags_of "$base/wboth")"
        out=$(sc image pull --tls-verify=false "$base/wboth:v1" 2>&1)
        check "the policy accepts it" 0 $?
    done
    out=$(curl -sf "http://$API/v2/${APIREPO#*/}/wboth/referrers/$(digest_of "$APIREPO/wboth" v1)")
    check "and the endpoint lists the referrer" 1 "$(printf %s "$out" | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)["manifests"]))')"
}

@test "the default layout is the cosign tag only" {
    local base out status
    for base in "$REPO" "$APIREPO"; do
        out=$(push "$base" plain:v1 $(signed_by key)); status=$?
        check "signed push to $base: $(last_lines "$out")" 0 $status
        out=$(tags_of "$base/plain")
        check_match "the cosign tag is written" "^sha256-[0-9a-f]{64}\.sig v1$" "$out"
    done
    check "and no referrer is listed" 0 "$(curl -sf "http://$API/v2/${APIREPO#*/}/plain/referrers/$(digest_of "$APIREPO/plain" v1)" | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)["manifests"]))')"
}

@test "with no use-sigstore-attachments for the registry the referrers are not looked for" {
    local host=127.0.0.1:${REG##*:} out
    [ "${REG%%:*}" = localhost ] || skip "the registry is not localhost:PORT"
    cat > "$WORKDIR/noattach.json" <<JSON
{"default": [{"type": "insecureAcceptAnything"}],
 "transports": {"docker": {"$host": [{"type": "sigstoreSigned", "keyPath": "$WORKDIR/key.pub"}]}}}
JSON
    out=$($SH image pull --tls-verify=false --signature-policy "$WORKDIR/noattach.json" "$host/${REPO#*/}/signed:v1" 2>&1)
    check "the image is refused" 125 $?
    check_match "it names the setting" "no signature exists \(registries.d sets no use-sigstore-attachments for $host/" "$out"
}
