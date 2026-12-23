<!-- SPDX-License-Identifier: Apache-2.0 -->
# Signed images with Velarx

Signing the images you publish and requiring signatures on the images you
run.  The examples use a plain HTTP registry on `localhost:5077` and two
rootless users, a publisher and a consumer.

## What a signature gives you, and what not

Velarx signs and verifies with **sigstore keys**, the format of `cosign
generate-key-pair` and `skopeo generate-sigstore-key`: an ECDSA P-256 key
pair, the private key encrypted with a passphrase.

What `push --sign-by-sigstore-private-key` makes is a signature over the
**manifest** of the image (its digest, and the name it is published under).
The manifest names the configuration and every layer by digest, so one
signature covers the whole image: change a layer, the configuration or the
manifest and the digest is another one, which the signature does not name.
The manifest of an image Velarx made also states, for each layer, the
fs-verity digest of the layer's EROFS image (`io.containers.composefs.digest`,
composefs digests), so the signature
covers those digests too, and a node that checks them at the start of a
container ties the files it runs to the signature.  On a file system with
fs-verity a start holds an image to that chain by default when the signature
policy of now accepts the signatures the pull kept (see
[STORAGE.md](STORAGE.md#security-properties-and-limits)); an image whose
signature nothing accepts, or that has none, is held to nothing unless it
was made from a digest.  A signature is a root for the manifest and the
files only: the settings the container took and its spec are checked
against the configuration of the image only where the container was made from
a digest.  Tagging a signed image under a name the policy does not protect
turns the default chain off for it (the policy of now must accept every name
the image has).

What it does not give you, as [THREAT-MODEL.md](THREAT-MODEL.md) says:

* **No keyless signing.** `--sign-by-sigstore` (Fulcio, Rekor) is refused by
  name, as are `--sign-by-sq-fingerprint` and image encryption
  (`--encryption-key`, `--decryption-key`).  A verifier can still check.
  Velarx signs with a sigstore key, or with GPG
  ([below](#gpg-signatures)); the policy can also hold the certificate kinds
  of `sigstoreSigned` (`fulcio`, `rekorPublicKeyPath`, `pki`) when written
  by hand, so an image signed keyless by `cosign` is verified, and this
  document uses keys only.
* **A sha512 image is signed as a referrer only.** A push that signs an
  image whose manifest digest is a sha512 is refused before anything is
  pushed unless registries.d says `sigstore-attachments-write: referrers`
  ([below](#where-the-signature-is-written)): the cosign tag of a signature
  is the text of the digest, and `sha512-` and 128 digits do not fit a tag.
  The signature is the same, over the sha512 digest.  What was checked is
  Velarx's own writing and reading of it, against a registry of the test
  suite that behaves as zot does (it lists referrers and answers
  `OCI-Subject`), and the shape of the manifest against the OCI image and
  distribution specs.  What was not: a real `cosign`, or a real registry.
  podman and skopeo (containers/image) compute the digest of a manifest with
  go-digest's canonical algorithm, sha256 (`manifest.Digest`, which
  `MatchesDigest` compares with), and look for the signatures of that digest
  of the manifest's bytes, not of its sha512 one: they do not find a
  signature made over a sha512 digest.
* **Not "this is the newest".** A signature says that this manifest was
  signed.  Whoever controls the registry (or the node's store) can put back an
  older manifest, correctly signed, under the same name.  Among peers
  ([below](#a-tag-among-peers-with-no-registry)) the newest signature the
  reachable peers have wins, and an old signed image is as good as a new one.
* **No revocation.** A key that leaked stays valid for every image it signed
  until the consumers drop it from their policy (key rotation).
* **No check of the content of a policy-accepted image.** Where the policy
  needs no signature (the default policy accepts everything), nothing is
  verified, and Velarx says nothing about it.

## Generate a key pair

`velarx image generate-sigstore-key` runs in the command, with no engine and
no service, and does what `skopeo generate-sigstore-key` does: it writes
`PREFIX.private` (the encrypted private key, mode 0600) and `PREFIX.pub` (the
public key, mode 0644).  It never overwrites a file, and it prints only the
names it wrote.

The passphrase is read from `--passphrase-file` (its first line, as
`--sign-passphrase-file` reads it), else asked for twice on the terminal
without echo:

```console
$ velarx image generate-sigstore-key --output-prefix acme --passphrase-file passphrase.txt
Key written to "acme.private" and "acme.pub"
```

The files are the ones cosign and skopeo make and read.  The private key is
encrypted (scrypt and the NaCl secretbox): it may be kept in a secret store
as long as the passphrase is kept elsewhere.

## Build and push a signed image

An image to sign: a Containerfile built with `velarx build`.  Any image will
do, one you built, committed, imported or pulled.

```console
$ cat Containerfile
FROM localhost:5077/base/alpine:3
RUN echo "release 1.0" > /etc/acme-release
$ velarx build -t localhost:5077/acme/app:1.0 .
STEP 1/2: FROM localhost:5077/base/alpine:3
Pulling localhost:5077/base/alpine:3
Making the images of the layers (EROFS)
STEP 2/2: RUN echo "release 1.0" > /etc/acme-release
new layer compressing
new layer complete 2.5 KB
Merging the layers (EROFS)
Making the images of the layers (EROFS)
--> a9e08971b3c9
COMMIT localhost:5077/acme/app:1.0
b87c666fe32bf6c22de2a898f16c55ac585eab25e530499381d6e68c9bc0fe11
```

A push that signs needs two things: the key (`--sign-by-sigstore-private-key`
and, unless it is typed at a terminal, `--sign-passphrase-file`), and a place
for the signature.  Velarx stores a sigstore signature as an
**attachment in the registry**: an image `NAME@sha256:D` gets a second image
`NAME:sha256-D.sig` next to it.  The place is switched on in `registries.d`
(`~/.config/velarx/registries.d/*.yaml` rootless, `/etc/velarx/registries.d/`
for the system); without it:

```console
$ velarx image push --sign-by-sigstore-private-key ../keys/acme.private --sign-passphrase-file ../keys/passphrase.txt localhost:5077/acme/app:1.0
Error: registry error: Pushing signatures to a Docker Registry is not supported, and there is no applicable signature storage configured: set use-sigstore-attachments in registries.d
```

With the file (a registry or a repository can be the key of `docker:`), the
signature is made and pushed after the manifest:

```console
$ cat ~/.config/velarx/registries.d/acme.yaml
docker:
  localhost:5077:
    use-sigstore-attachments: true
$ velarx image push --sign-by-sigstore-private-key ../keys/acme.private --sign-passphrase-file ../keys/passphrase.txt localhost:5077/acme/app:1.0
Pushing the manifest
Signing
Pushed: localhost:5077/acme/app:1.0
Digest: sha256:a9e08971b3c958fd3f96f4c40cac431e3d3113a77d191be912c12738fd433a29
Blobs: 2 uploaded, 1 mounted, 0 already there
$ curl -s localhost:5077/v2/acme/app/tags/list
{"name":"acme/app","tags":["1.0","sha256-a9e08971b3c958fd3f96f4c40cac431e3d3113a77d191be912c12738fd433a29.sig"]}
```

The tag list of the repository shows the attachment next to the tag.  The
signature is over the digest the push printed.  A pusher needs the
`use-sigstore-attachments: true` line, and so does every consumer that
checks signatures from that registry (see [the consumer](#the-consumer-require-the-signature)).

### Where the signature is written

`sigstore-attachments-write` of the same registries.d entry says where a
push that signs puts the signature:

```yaml
docker:
  localhost:5077:
    use-sigstore-attachments: true
    sigstore-attachments-write: referrers
```

* `cosign-tag` (the default): the layers of the manifest tagged
  `sha256-D.sig`, as above.
* `referrers`: one artifact manifest for the signature (the empty
  configuration, the signature as its only layer, cosign's artifact type, and
  the signed manifest as its `subject`), which a pull of Velarx finds, and
  nothing under the `.sig` tag.  It has the shape of what `cosign sign
  --registry-referrers-mode oci-1-1` writes; a real cosign was not run
  against it.  A registry that implements the referrers API lists it; one
  that does not (the distribution registry, for one) gets the index tagged
  with the digest, `sha256-D`, which the OCI distribution spec has a client
  keep for it, read, extended and put again.  The index is written unless the
  registry answers the put with an `OCI-Subject` header naming the subject
  (that header alone decides, whether the listing of the registry works or
  not), and what is tagged there and is not an OCI index is never
  overwritten.  Two pushes that sign the same manifest at once may lose one
  entry of that index (it is read and put again with no `If-Match`, as the
  tag schema of the OCI distribution spec has it).  What a push reads to
  extend the index, and the `.sig` manifest of `cosign-tag`, is read from the
  destination registry itself, never through a mirror of it (a stale mirror
  would be merged and put back).  A reader that knows only the `.sig` tag (an
  older podman) does not see such a signature.
* `both`: the cosign tag first, then the referrer.

A signature the registry lists as a referrer already (same payload and
annotations) is not written again.  A registry that refuses a manifest with a
`subject` (an old one answers 400) fails the push naming the setting; the
way out is `cosign-tag`.  The key is the one of the containers/image
proposal (containers/container-libs#1111), so such a file loads; a key that
does not exist is an error, as before.

### Signatures stored as OCI referrers

`cosign sign --registry-referrers-mode oci-1-1` stores a signature as an OCI
1.1 *referrer* of the image, not as the `.sig` tag: an artifact manifest
(artifact type `application/vnd.dev.cosign.artifact.sig.v1+json`) whose
`subject` is the signed manifest and whose layer is the signature.  A pull
finds these signatures wherever `use-sigstore-attachments: true` is set, with
no other setting.  It asks the registry for the referrers of the manifest
(`GET /v2/NAME/referrers/DIGEST?artifactType=...`), or, for a registry that
has no such endpoint (it answers 404, 405 or 501, refuses the credentials
with 401 or 403, or answers 200 with something that is not an OCI index) or
lists no referrer, reads the index tagged with the digest, `sha256-HEX`, which
the OCI distribution spec defines for it (for a sha512 digest the algorithm is
cut to 32 characters and the hex to 64, as the spec says).  With mirrors, each
endpoint is asked in turn and the first that lists some referrer wins: a
pull-through mirror that serves the endpoint but has not copied the referrers
(an empty listing) does not hide those of the registry.  The index tagged with
the digest is read when no endpoint listed any, and also when the endpoint
failed (a proxy's 5xx or 400) or listed more than one frame holds (which is
not cut, since a cut would drop signatures unseen): Velarx writes that index
itself where the registry does not say it listed what was put, and every
signature is verified anyway.  The layers of the signature media type of
those manifests are the signatures; the `.sig` tag is
read after them, and a signature that is in both is judged once.  Nothing is
remembered between pulls: each read of the signatures of a manifest asks the
endpoint again, so a registry that did not serve it once (an error page, an
upgrade) is not skipped later.  The `.sig` tag is not asked for a sha512
manifest: its tag would be longer than the 128 characters of a tag.

Reading the referrers is best effort: a listing that fails, or a manifest or a
layer that is missing or is not what its digest says, is left out (the reason
is a line of `--log-level=debug`) and the pull goes on with the other
signatures; fewer signatures can only make the policy refuse more, never
accept more. What is read is bounded: 32 pages and 1024 descriptors of a
listing, 64 manifests and 512 layers (a registry that ignores the artifact
type asked may list more: what is left out is a line of the debug level, not
an error), what is held of the layers that are kept (their strings and the
framing of them), and the size the signatures of an image may have. The
referrers have a budget of their own (a little less than half of the one the
signature storage and the `.sig` tag share, so that what fills both is still
an answer that fits): a referrer whose layer does not fit what is left of it
is left out (podman skips such a layer too), and the referrers cannot use up
the budget of the `.sig` tag; only the storage and the tag make the size an
error. A descriptor of a listing that is not one (no media type, no digest) is
left out, not the listing. A registry that lets someone attach referrers to an
image can fill what is held with layers of well formed digests and heavy
annotations, which are counted before their blobs are read, and so push later
signatures out: that needs the right to push to the repository, or the control
of a mirror the pull reads, and the effect is that the pull is refused, never
that something is accepted. Only the
signature artifact type is read: an SBOM or an attestation attached to the
image is never fetched.

## GPG signatures

`push --sign-by KEY` and `image sign --sign-by KEY IMAGE...` make GPG
signatures in containers/image's simple signing format, the ones skopeo and
podman make with `--sign-by` and that `signedBy` rules of `policy.json`
verify (the policy and the check of the consumer are those of the sections
below, with `"type": "signedBy", "keyType": "GPGKeys", "keyPath": FILE`; the
key file is the output of `gpg --export`).  They are stored not in the
registry but in the **signature storage** of `registries.d`: files
`REPOSITORY@sha256=HEX/signature-N` below the `lookaside-staging` (else
`lookaside`) directory of the registry's entry, by default
`~/.local/share/containers/sigstore` (`/var/lib/containers/sigstore` for
root), or the directory of `image sign --directory DIR`.  The consumer reads
them from the `lookaside` URL of its own `registries.d`, so that directory
is published by a web server, or copied.

The signing is done by the **`gpg` program of the user**, which Velarx runs
in the command (never in the engine or in `velarx-api`): the secret keys, the
agent and the passphrase prompt are gpg's, and Velarx reads no secret key
itself.  `--sign-passphrase-file FILE` is given to gpg for a key that has a
passphrase (loopback pinentry); the signature is over the manifest digest
and the name (its tag, or `latest`) of the image.  `image sign` signs the
manifest the registry has for the name (`docker://` is accepted), so push
first; with `push --sign-by` it is the manifest just pushed.  GPG verification
is Velarx's own (the packets are parsed in the process, OpenSSL does the
mathematics: no gpg program is needed to verify).  For a manifest list, `image
sign` signs the manifest of this host's platform; `image sign --all` signs every
manifest the registry lists for the name (not the list itself, and whatever a
list of the store is called), and refuses an image that is no list.  `--sign-by` is not
supported with `--all-tags`, for a `dir:` destination or for `manifest push`.

## Publish the public key

Give `acme.pub` to the people and machines that will check the image, by a
channel they trust: your site over TLS, a package, the configuration management
of the nodes.  Whoever can replace the file can replace the policy, so the
channel is the weak point of the scheme.  The private key and the passphrase
do not leave the publisher.

## The consumer: require the signature

The consumer's policy is `~/.config/velarx/policy.json` (rootless) or
`/etc/velarx/policy.json`.  Without one (no file of these names), every image
is accepted and nothing is verified; a path that exists but cannot be read
(the file itself a symlink to nothing, a file of no permission, a directory)
is an error, not "no policy", for the engine and for `image trust`; so is
a `--policypath` or `[pull] policy_path` that is not there, for reading
(`image trust set` creates it).  Here is an image from the same
registry pulled before any policy, and removed again:

```console
$ velarx image pull localhost:5077/acme/imposter:1.0
Trying to pull localhost:5077/acme/imposter:1.0...
Merging the layers (EROFS)
Making the images of the layers (EROFS)
09edfdc0b1f23433f09d735d34d88ff0da298aa92c8d4e9747a284bcc41a53aa
$ velarx image rm localhost:5077/acme/imposter:1.0
Untagged: localhost:5077/acme/imposter:1.0
Deleted: 09edfdc0b1f23433f09d735d34d88ff0da298aa92c8d4e9747a284bcc41a53aa
```

`image trust set` writes the policy and the `registries.d` file that makes
the lookups of signatures happen, and `image trust show` shows the result.
The key file is read at every pull, so keep it where it stays (the path is
put in the policy as an absolute one):

```console
$ velarx image trust show
TRANSPORT   NAME      TYPE     ID   STORE
all         default   accept
$ velarx image trust set -t sigstoreSigned -f keys/acme.pub localhost:5077/acme
$ velarx image trust show
TRANSPORT    NAME                  TYPE             ID                                                   STORE
all          default               accept
repository   localhost:5077/acme   sigstoreSigned   /home/consumer/keys/acme.pub   (attachments)
$ cat .config/velarx/policy.json
{
  "default": [
    {
      "type": "insecureAcceptAnything"
    }
  ],
  "transports": {
    "docker": {
      "localhost:5077/acme": [
        {
          "keyPath": "/home/consumer/keys/acme.pub",
          "type": "sigstoreSigned"
        }
      ]
    }
  }
}
$ cat .config/velarx/registries.d/localhost:5077-acme.yaml
docker:
  localhost:5077/acme:
    use-sigstore-attachments: true
```

Now the three cases: the image signed by the key, an image with no signature
at all, and an image signed by another key (the `imposter`, made with a second
key pair):

```console
$ velarx image pull localhost:5077/acme/app:1.0
Trying to pull localhost:5077/acme/app:1.0...
Merging the layers (EROFS)
Making the images of the layers (EROFS)
b87c666fe32bf6c22de2a898f16c55ac585eab25e530499381d6e68c9bc0fe11
$ velarx image pull localhost:5077/acme/unsigned:1.0
Trying to pull localhost:5077/acme/unsigned:1.0...
Error: registry error: Source image rejected: a signature was required, but no signature exists
$ velarx image pull localhost:5077/acme/imposter:1.0
Trying to pull localhost:5077/acme/imposter:1.0...
Error: registry error: Source image rejected: cryptographic signature verification failed
$ velarx image list
REPOSITORY               TAG         IMAGE ID      CREATED        SIZE
localhost:5077/acme/app  1.0         b87c666fe32b  2 seconds ago  8.71 MB
```

A scope is compared with the full normalized name of the image, so the
official images of Docker Hub are `docker.io/library/NAME` (`image trust set`
refuses a scope that can match no image: one without a registry host, or
with `index.docker.io`).  A reference whose registry has a capital letter
is refused, and the prefixes and the locations of registries.conf are read
with the same grammar as an image reference.  An IPv6 registry is written as
the address prints (`[::1]:5000`), and an IPv4-mapped address is refused in
every spelling: write the IPv4 address.

A refused image is not stored.  The same policy can be written by hand
(`policy.json` is the format of containers-policy.json(5)); `sigstoreSigned`
takes `keyPath`, `keyPaths`, `keyData` and `keyDatas`, and `signedIdentity`
(the default is that the signature names the image's own reference).  The policy
is applied whenever an image is pulled from a registry (`pull`, and `run`,
`create` or `build` fetching one); `--signature-policy FILE` replaces the
policy for the command (not with an engine service, which has its own).  An
image built or committed is not judged then, nor is one of `containers-storage:`:
the next section says how its containers are.

What comes from a path or a daemon is judged at the copy into the store, as
podman does, by the entry of its transport in `transports`:

| Source | Transport | Scopes |
| --- | --- | --- |
| `oci:DIR`, `load` of a layout directory | `oci` | the absolute path |
| `oci-archive:FILE`, `load` of one | `oci-archive` | the absolute path |
| `dir:DIR` | `dir` | the absolute path |
| `docker-archive:FILE`, `load` of one | `docker-archive` | only `""` |
| `docker-daemon:NAME` | `docker-daemon` | the name, with `:latest` added to one with no tag or digest (the daemon is asked for that same name); an id has only `""` |
| `import`, `rootfs:PATH` | `tarball` | only `""` |

`oci:`, `oci-archive:` and `docker-archive:` read the kind of archive their
name says, whatever the transport of the file looks like: an archive of the
other kind is refused, one that has both `index.json` and `manifest.json` is
read as either.  `load` takes the kind from the files.

The most specific scope applies (the longest path that covers the file or
directory, as the kernel names it, not as the command line wrote it), then
the `""` of the transport, then `default`.  A scope of a path is absolute,
has no `.`, `..`, `//` or final `/`, and is not `/`.  Their signatures are not
verified here, so `reject` and a requirement for a signature refuse the
source.  Without a policy file nothing is refused.  A `default` of `reject`
therefore needs entries to load and import:

```json
{"default": [{"type": "reject"}],
 "transports": {"oci-archive": {"": [{"type": "insecureAcceptAnything"}]},
                "tarball": {"": [{"type": "insecureAcceptAnything"}]}}}
```

The create of a container of such an image is still judged as the next
section says.

## Require signatures for every container of a node

By default (`image_signature = "policy"`) the policy is judged when the
container is created, and not again at its starts: the `signedBy` and
`sigstoreSigned` rules for each name of the image must accept a signature
stored with it.  An image whose rules ask for no signature runs, which is
every image outside the scopes you wrote such rules for; a `reject` or
`signedBaseLayer` rule refuses pulls only, and does not stop a container of
an image already in the store (a policy whose default is `reject` would otherwise refuse every image
built or loaded on the node).

`--security-opt signature=check` judges the **whole** policy at the create,
keeps that in the container and judges again at **every start** by the
engine (start, restart, restore, pod start), with the policy of that moment:
a signature rule must be
satisfied by a signature stored with the image, `reject` refuses (also an
image built or loaded here, under a default of `reject`), as does a
`signedBaseLayer` rule (which is not implemented, and refuses a pull as
well), and an image the
policy accepts without a signature (`insecureAcceptAnything`) runs.  A key
dropped from the policy, or a `reject` rule added for the repository, stops
the next start of such a container.  A container made without the option is
judged at its create only.  An image without a name (no tag, asked for by
its id, never pulled) has no scope to judge: under `check` it is refused
("image has no names"), at the create and at every
start (so a container whose image lost its last tag after the create does
not start again); a container made without the option runs it.  Every name
counts: a tag, or a name the image was pulled by, `repository@digest` ones
included, also one whose tag was removed since (the policy has a scope, at
least the default, for each).

Two options require a signature instead, checked when the container is
created and at every start by the engine, with the policy of that moment (a
restart by the monitor's restart policy keeps the mounted file systems and
checks nothing again, for `check` as for `require`):

* `--security-opt signature=require` for one container;
* `[containers] image_signature = "require"` in `config.toml` for the node.

They require that a `signedBy` or `sigstoreSigned` requirement of the policy
accepted a signature for **every name** of the image, the same names `check`
judges: its tags and the names it was pulled by (an image pulled by its
digest only, and run by its id, is judged by `repository@digest`).  An image
with no name (no tag, never pulled, asked for by its id) and an image the policy accepts without a signature
(`insecureAcceptAnything`) are refused; so is an image whose scope has a
`reject` rule, with the message that the policy rejects it, or a
`signedBaseLayer` rule.  A container
can only tighten the node's value:

```console
$ velarx run --rm --security-opt signature=require localhost:5077/acme/app:1.0 cat /etc/acme-release
release 1.0
$ velarx image pull localhost:5077/base/alpine:3
Trying to pull localhost:5077/base/alpine:3...
Making the images of the layers (EROFS)
320994c3b997e2ec6433f717f153e108023c5bec8fefa8d76b83451d16d05ea8
$ velarx run --rm --security-opt signature=require localhost:5077/base/alpine:3 true
Error: image error: registry error: localhost:5077/base/alpine:3: the signature policy (/home/consumer/.config/velarx/policy.json) accepts it without a signature, and --security-opt signature=require
$ velarx run --rm --security-opt signature=bogus localhost:5077/acme/app:1.0 true
Error: invalid --security-opt signature value "bogus", must be "check" or "require"
```

With `image_signature = "require"` in the configuration of the node:

```console
$ cat .config/velarx/config.toml
[containers]
image_signature = "require"
$ velarx run --rm localhost:5077/acme/app:1.0 cat /etc/acme-release
release 1.0
$ velarx run --rm localhost:5077/base/alpine:3 true
Error: image error: registry error: localhost:5077/base/alpine:3: the signature policy (/home/consumer/.config/velarx/policy.json) accepts it without a signature, and [containers] image_signature is "require"
$ velarx run --rm --security-opt signature=check localhost:5077/acme/app:1.0 true
Error: --security-opt signature=check: [containers] image_signature is "require", a container cannot ask for less
```

The images mounted in a container (`--mount type=image`) are judged too.  The
infra image of a pod is judged too, and the pause image Velarx builds
(`localhost/velarx-pause`) has no signature: on a node that requires
signatures, or whose policy asks a signature of that name (a `default` rule
of `sigstoreSigned`, say), set `[containers] infra_image` to a signed
image.  A container made with `--rootfs` has no image and is not checked.
The checkpoint image of `container restore IMAGE` is judged as the image of a
create is, by the policy or, with `image_signature = "require"`, for a
signature.

## A tag among peers, with no registry

A pull by digest takes everything from the peers of a swarm, and so do the
signatures of that digest.  A pull by `NAME:TAG` needs one thing more, what
the tag names, and the registry is not the only one that can say it: a
signature already says it.  Velarx signs the name with its tag, the digest of
the manifest and the time, so a node that holds a signed image can answer
"`acme/app:1` is `sha256:D`, signed by this key", and the node that asks takes
that from the newest such signature that **its own policy** accepts for the
name, and from nothing else.  Nothing is new to publish: the signature is the
one `push --sign-by-sigstore-private-key` made, and the keys are those of
`policy.json`.

On the nodes that hold the image (they pulled it under the policy, which keeps
the signature with it):

```toml
[sources.external.settings]
serve_names = true
```

On the node that pulls, a policy that names the key for the scope, the peers
as the source of the names, and no registry:

```toml
[pull]
sources = ["p2p"]
names = ["p2p"]
```

```console
$ velarx run --lazy localhost:5077/acme/app:1 cat /etc/acme-release
release 1.0
```

The tag is resolved by the newest record whose signature names exactly
`localhost:5077/acme/app:1` (a `matchRepository` rule does not make the
signature of `:1` the record of `:latest`) and is made by a key of the policy
for it.  The pull then goes on by that digest, and everything is checked on the
node as in any pull: the manifest by its digest, the rest by the manifest, and
the signatures again against the manifest.  `names` is a list like `sources`,
in order: `["p2p", "registry"]` asks the peers first and the registry when they
have no record.  The registry answers or fails, so what follows `registry` is
not asked.  It is `["registry"]` by default, and `serve_names` is off by
default.

What it does not give you: an image nobody signed has no name among peers, the
default policy (it accepts everything) names no key, and a name whose policy
asks for no signature is refused (`the signature policy names no key for it, so
no signature says what the tag names`): pull it by digest.  The newest is the
newest of the peers asked: peers that hold only older records make the node
resolve to the older image.  The time is the one in the signed payload, as the
signer wrote it: a signature with none (cosign writes none) is of time 0, one
dated in the future wins over all those made before that date, and two records
of the same time for two digests are an error.  A record names the manifest of
one platform, the one the peer pulled, and carries its `os/arch`: a node takes
the tag from the records of the platform it pulls for (`--platform`, else the
host's), so a publisher that signed two platforms in the same second makes no
error, and a record with no platform is taken for none.  The platform is the
word of the peer, not signed: a peer that lies about it can make a node pull
the image of another platform that the publisher signed for the tag.  A member
that asks a node for a name learns that it has it.

## Troubleshooting

| What you see | Why, and what to do |
| --- | --- |
| `Pushing signatures to a Docker Registry is not supported, and there is no applicable signature storage configured: set use-sigstore-attachments in registries.d` | Add `use-sigstore-attachments: true` for the registry. |
| `...: `registry` is not one of [pull] names, and no source has a signed record of the tag` (or `N records of the tag, none signed by a key the policy accepts`, or `the signature policy names no key for it...`) | A tag pulled with no registry among `[pull] names`: the peers have no record signed by a key your policy names for it (are they `serve_names = true`, and did they pull it under a policy that asks for the signature?), or the policy asks for none. |
| `Source image rejected: a signature was required, but no signature exists` | The image has no signature (or none in the attachment of the registry: a cleaner may have deleted it). |
| `... no signature exists (registries.d sets no use-sigstore-attachments for ..., so sigstore signatures are not looked for)` | This node's registries.d does not look for the attachments of that registry: `image trust set` writes the file, or add `use-sigstore-attachments: true` by hand. |
| `signing an image with a sha512 manifest digest needs `sigstore-attachments-write: referrers` in registries.d ...` | The signature would be the cosign tag, which a sha512 digest cannot make: set `sigstore-attachments-write: referrers` for the registry ([above](#where-the-signature-is-written)). |
| `writing the signature of ... as a referrer (sigstore-attachments-write: ...): ...` | The registry refused the artifact manifest or the tag schema index; an old registry does not take a `subject`: use `cosign-tag`. |
| `Source image rejected: cryptographic signature verification failed` | There are signatures and none is by a key of the policy (an imposter, a rotated key, or a second `-f` that made the policy need both keys). |
| `Source image rejected: signature for identity "..." is not accepted` | The signature names another reference: cosign signs the repository (use `signedIdentity` `matchRepository`), or the image was signed under another tag. |
| `... the signature policy (...) accepts it without a signature, and --security-opt signature=require` (or `[containers] image_signature is "require"`) | The image is not covered by a `sigstoreSigned` or `signedBy` rule; pull it again under a policy that has one, or change the policy. |
| `composefs digest: layer 1 of N (...): its EROFS image has the fs-verity digest ..., the manifest says ... (io.containers.composefs.digest), and [storage] composefs_digests is "require"` (at a start: `... is recorded with the fs-verity digest ..., the manifest says ..., and --security-opt verity=enforce`) | The digests are required and none of the values the manifest states is that of the layer; edited or made by another writer (podman's digests are another format).  Pull it again from its publisher; if it persists the manifest is not the publisher's.  Where nothing requires the digests such a list is accepted. |
| `Error: ...: the signature policy (...) rejects it (scope ...)` | A `reject` rule of the policy applies to the name of the image, at the create or the start of a container made with `--security-opt signature=check` or `require` (or under `image_signature = "require"`). |
| `Error: ...: the signature policy (...) has a signedBaseLayer requirement, which is not implemented (scope ...)` (a pull says `NAME: the signature policy has a signedBaseLayer requirement ...`) | A `signedBaseLayer` rule applies to the name of the image; no image can satisfy it, as in containers/image.  Take the rule out of the policy.  A container made without `signature=check` or `require` is not judged by it. |
| `... states no EROFS digest (io.containers.composefs.digest), and [storage] composefs_digests is "require"` (or `--security-opt verity=enforce`; `states no sha256:<hex> or sha512:<hex> EROFS digest` when the annotation has only values of other writers) | The manifest is another writer's (or older Velarx's) and states none of Velarx's.  A push with a `--compression-format` other than that of its layers (`zstd:chunked` for gzip layers, `gzip` for zstd ones) writes a manifest with the digests; a push in the same compression keeps the manifest as it is.  Or set the digest check to `"check"`. |
| `composefs digest: the digests of the EROFS images are enforced and the image ... has no fs-verity` | The store is on a file system without fs-verity (or the layer image was replaced by a copy); use a store on ext4 with `-O verity`, btrfs or f2fs. |
| `crun: the EROFS image ... cannot be measured (it has no fs-verity) and the digests are enforced` | At the start: the layer image of a container made before was replaced by a file without fs-verity. |
