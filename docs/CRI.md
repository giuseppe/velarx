<!-- SPDX-License-Identifier: Apache-2.0 -->
# The Kubernetes CRI frontend

`velarx-cri` serves the Container Runtime Interface (`runtime.v1`:
`RuntimeService` and `ImageService`) on a unix socket, so that a kubelet or
`crictl` can use velarx as the container runtime of a node.  It is a
separate program (`make build-cri`; `protoc` must be installed) and a client
of the engine's varlink interface `org.velarx.Engine` only: it needs no REST
API and starts no process but the pre-installed NRI plugins (from a helper
forked before the confinement, see below).  What the engine cannot do is an
error that names it (gRPC `Unimplemented`), never worked around.

## Running it

```
velarx-cri                       # root: /run/velarx/cri.sock
velarx-cri --socket /run/velarx/cri.sock --engine-socket /run/velarx/engine/engine.sock
```

The CRI is run, and tested, as root only, as Kubernetes runs it.  Rootless
is not supported.

The engine (`velarx varlink`) must answer on `[engine] socket`
(`/run/velarx/engine/engine.sock`), started by `velarx-engine.socket` or by
hand.  A call that finds no engine is `Unavailable` and ends the frontend,
whose unit starts it again.

```
crictl --runtime-endpoint unix:///run/velarx/cri.sock \
       --image-endpoint   unix:///run/velarx/cri.sock ps
kubelet --container-runtime-endpoint unix:///run/velarx/cri.sock ...
```

The socket is `0600` and only root and the user of `velarx-cri` are served
(`SO_PEERCRED`), whatever the permissions of the socket become.

The cgroup driver is the engine's (`[server] cgroup_manager`, shown by
`crictl runtime-config`; the kubelet's `cgroupDriver` must match).  The cgroup
parent of a sandbox is the cgroup the kubelet made for the pod: the containers
are in it, and its limits stay the kubelet's (the resources of
the sandbox, and those of an update, are not written there).  With the
cgroupfs driver they are `velarx-<id>`, with their monitors in `runtime` next to
them; with the systemd driver, the scopes `velarx-<id>.scope`.  A parent that is
not there, the root of the hierarchy or a cgroup of the engine gets a cgroup of
the pod below it, with those limits.  The runtime handlers are the default one and the runtimes of the engine's
`[runtimes]`, which is what a Kubernetes RuntimeClass names.  They share the
engine's one image store: `PullImage` and `ImageStatus` with a
`runtime_handler` (the kubelet's `RuntimeClassInImageCriApi`) pull into it
and look in it, as CRI-O does for a handler without `runtime_pull_image`; a
handler the engine does not have is refused, naming the ones it has.

On a host with SELinux enforcing, label `velarx`
`container_runtime_exec_t` and `velarx-monitor` `conmon_exec_t`
(`semanage fcontext -a -t conmon_exec_t /usr/bin/velarx-monitor` and
`restorecon`).  Otherwise a container that
opens `/dev/stderr` again (nginx, httpd) is refused and exits at once.
`velarx-cri` keeps the label it has: its unit sets `NoNewPrivileges=yes`,
with which the policy refuses the transition to `container_runtime_t`, so
that the service would stay in the domain of systemd, which may not connect
to the socket of the engine.  The files of the images need no label from the
administrator: at its start the engine gives the directories of the store
where they are made (`staging`, `composefs`) the type the policy has for the
files the containers only read (`ro_file`), and a file keeps the type of the directory it was
made in.  A relabel of the file system by the policy (`restorecon`) takes it
away until the engine starts again.

The labels are the host's, read as podman reads them: from
`/usr/share/containers/selinux/contexts`, else from
`contexts/lxc_contexts` of the policy `/etc/selinux/config` names.  Where
neither gives a context, nothing is labelled and the containers run without
a label of their own.  A context may have no level (`user:role:type`, a
policy without them): no level is then drawn for the containers.

## Under systemd, with a kubelet

`make install` installs `velarx-cri.socket` and `velarx-cri.service` (when
`velarx-cri` was built).  The service requires the engine's socket unit and
ends when the engine can no longer be reached, so the next connection starts
it again.

```
systemctl enable --now velarx-cri.socket
kubelet --container-runtime-endpoint unix:///run/velarx/cri.sock ...
```

The node's settings of the frontend are the `[cri]` table of its own file,
`/etc/velarx/cri.toml` (rootless: `cri.toml` next to the engine's
`config.toml`; `--config FILE` names another).  The engine never reads it.
The keys, their defaults and what they are of CRI-O's are in
`cri.toml.example`.  A file that is not there is the defaults; a key
`velarx-cri` does not know, or a value it cannot take, stops its start.

* Reload: `systemctl reload velarx-cri` (`SIGHUP`) reads `[cri]` again,
  and the certificates of the streaming server (`--stream-tls-*`), as
  CRI-O reloads at `SIGHUP` (pkg/config/reload.go:23-98,
  server/server.go:692-737).  The calls in progress end with the settings
  they started with; a file that cannot be read or checked is logged and
  everything stays as it was.  A reload asks the engine again for its
  runtime handlers and its infra image.  The engine's own settings (the
  signature policy, the registries, the seccomp and AppArmor profiles, the
  CDI directories, the runtime handlers) are reloaded by `systemctl reload
  velarx-engine`, which executes the engine again on the same socket (the
  connections that come meanwhile wait in its backlog); reload both, the
  engine first.  The command line options are
  read at the start only, and so are the directories a reload may read
  (the process confines itself then: those of the configuration file, of
  the mounts file and of the certificates).
* `log_level` (`error`, `warn`, `info`, `debug`, `trace`; `warn`) is the
  level of the log, CRI-O's `log_level`.
* `sandbox_image` (or `--sandbox-image IMAGE`, which takes its place) is
  containerd's `sandbox_image`, CRI-O's `pause_image`: the infra image of
  every sandbox, pulled when missing, kept by the kubelet's image garbage
  collection (give the name fully qualified).  Empty, the infra container
  is the engine's `infra_image`.
* `pinned_images` (or `--pinned-image PATTERN`, repeated, which takes their
  place) is CRI-O's `pinned_images`: an image whose name, digest or id
  matches a pattern (`*`, `?`, `[a-z]`, `[^a-z]`; a name is matched whole, so
  `registry.k8s.io/*` or `*pause*`) is reported as pinned and the kubelet's
  image garbage collection leaves it.
* `default_capabilities` is CRI-O's (pkg/config/config.go:478, the same
  nine by default): the capabilities of a container whose security context
  adds and drops none; it adds to them and drops from them, `ALL` leaves
  them out.  CRI-O's `add_inheritable_capabilities`
  (pkg/config/config.go:482) is not taken: the engine keeps a container's
  inheritable set equal to its ambient one, empty unless asked
  (CVE-2022-27651), and a key that gives every container inheritable
  capabilities again is the hole that fix closed.
* `additional_devices` is CRI-O's (pkg/config/config.go:510): the devices
  of every container, `HOST[:CONTAINER[:PERMISSIONS]]` below `/dev`
  (permissions some of `rwm`, all by default).  A device the request has at
  the same path stays the request's; their owner is that of the security
  context, as for the devices of the request ("Devices and their owner").
* `default_mounts_file` is CRI-O's (pkg/config/config.go:574): the lines
  `SOURCE[:DESTINATION]` of the file are bind mounts of every container,
  read only, when the source is there; without it the first of
  `/etc/velarx/mounts.conf` and `/usr/share/velarx/mounts.conf` that is
  there (CRI-O reads the mounts.conf of containers-common; velarx reads
  no file of podman's).  A destination the container mounts itself stays its own.
  CRI-O copies the sources into the run directory of the container,
  relabels the copy and changes its owner to the container's user
  (containers-common, pkg/subscriptions/subscriptions.go:185-330); here
  they are bind mounts of the host's files, with their own labels and
  owners, so a file the container's user may not read stays unread (with
  SELinux the source needs a type containers read, `usr_t` or
  `container_file_t`), and
  the FIPS mode of that code (`/run/secrets/system-fips`) is not made.
* `hostnetwork_disable_selinux` (`true`) is CRI-O's
  (pkg/config/config.go:704, true by default at 1266): the infra container
  of a pod on the host network and the containers of the pod get
  `label=disable`, whatever SELinux options the kubelet sent.
* `--lazy[=POLICY]` pulls the images of the pods as `velarx image pull
  --lazy[=POLICY]` does (docs/STORAGE.md; `progressive` when no policy is
  given, `on-demand`, or `full`, the default: the whole image, as without
  the option): `PullImage` answers when the metadata of a zstd:chunked image
  is there, and the containers run on the pull in progress, their files
  fetched as they are read.  An image that cannot be lazy (a gzip layer, a
  registry without ranges) is pulled whole.  The sandbox image is always
  pulled whole.  A pull in progress is an image for the kubelet
  (`ListImages`, `ImageStatus`, `RemoveImage`), but for one that failed,
  which the next `PullImage` starts over and `RemoveImage` removes; it does
  not survive a reboot, after which the kubelet pulls it again.  The
  registry must stay reachable while a container runs on a pull that is not
  complete: with `on-demand` that is for as long as the image is used.  The
  credentials of its `imagePullSecrets` stay with the engine service for
  those reads, across a restart of `velarx-engine` too (its file
  descriptor store, docs/STORAGE.md): the kubelet does not pull an image
  that is present again, and would not bring them.
* `--metrics-address ADDRESS` serves `GET /metrics` (Prometheus text format)
  there, and `--metrics-socket PATH` on a unix socket; without either
  nothing listens.  `--metrics-crio-names` gives the series
  CRI-O has under its names too.  The series are in "Metrics" below.
* `--allowed-annotation PATTERN` (repeat for more) is CRI-O's
  `allowed_annotations` for the whole node: the annotations of a pod whose key
  matches (`*`, `?`, `[a-z]`) are added to the annotations of its containers
  (those the kubelet gave a container win), where the OCI runtime reads them
  (crun's wasm and krun annotations, for example); `run.oci.`, `io.velarx.` and
  `org.criu.` never.  The infra container of the pod gets them too (a handler
  that reads its settings from the sandbox's annotations, Kata or gVisor,
  finds them there).  A runtime handler allows more with `allowed_annotations`
  of its `[runtimes.NAME]`.
* `--absent-mount-source-to-reject PATH` (repeat for more) is CRI-O's
  `absent_mount_sources_to_reject`.  A mount whose host path is absent gets
  it made as a directory, as with containerd and CRI-O (the engine does it,
  `create_absent` of the bind mount of its container request; the command
  line and the API still refuse an absent source, as podman does); a path of
  the list is refused instead, naming it.  The paths are compared as
  written.
* The classes of the node's resources.  The annotation
  `io.kubernetes.cri.rdt-class` (of a container or of its pod; the
  container's wins) puts the container in the group of the resctrl file system
  of that name, which the operator makes (the engine's `rdt_class`: the
  engine refuses a name that is not a plain one or not a group of resctrl,
  and the runtime joins the group); a pod names only the groups of
  `--rdt-class`, the node's own, and any other (`../../etc`) is refused
  (`PermissionDenied`).  A host without resctrl (the kernel needs a CPU with
  RDT and `CONFIG_X86_CPU_RESCTRL`, then `mount -t resctrl resctrl
  /sys/fs/resctrl`) refuses the container, saying so.  `io.kubernetes.cri.blockio-class` names
  a class of `--blockio-config FILE` (CRI-O's `blockio_config_file`, but in JSON
  of velarx's, not the YAML of goresctrl: a file for CRI-O is not read;
  `{"classes": {"slow": {"weight": 100, "devices": [{"path": "/dev/sda",
  "weight": 50, "read_bps": 1048576, "write_iops": 100}]}}}`, a limit left out
  is none and one of 0 is refused): the container gets the
  weights (`io.weight`) and the limits (`io.max`) of the class, besides those
  the kubelet gave; without the file, or with another class, it is refused,
  naming the option or the classes there are.  The file is read at the start.  The `blockio_class` and
  `rdt_class` of an NRI adjustment are still refused.
* `ImageFsInfo` splits the image file system and the container file system
  (KEP-4191, the kubelet's eviction of a node with two disks) where the store
  is on another file system than the writable layers: the images are those of
  `[storage] root`, the layers of the containers are below `[server]
  root_dir`, and when their devices differ the answer gives each its own
  directory, bytes and inodes in use (the stats of a container's writable
  layer name the second); on one device both name the store's directory.
* The signature policy per Kubernetes namespace is CRI-O's
  `signature_policy_dir`: `[pull] policy_dir` of the engine's configuration is
  a directory, and `PullImage` for a pod of the namespace NAME (the kubelet
  sends the pod's sandbox config; a pull with none has no namespace) is judged
  by `NAME.json` there when the file exists, else by `[pull] policy_path` or the
  default policy.  Only that pull is judged by it: an image that is in the store
  is used by a container of any namespace, as with CRI-O, so a policy of
  a namespace that rejects an image does not remove it.  A namespace name that
  is not a DNS label is refused, so that a request cannot name another file.
* A container is restored from a checkpoint archive given as the image of
  `CreateContainer` (CRI-O's `CRImportCheckpoint`): an image that is the
  absolute path of an archive of the checkpoint directory (`--checkpoint-dir`;
  the archives `CheckpointContainer` writes, uncompressed tars; no name of an
  image starts with `/`) is read for its `config.dump`, which has the
  container's image, name and what it was asked to run.  The merge rule: the
  container is made from the image of the archive, and the request must name
  the same container and say the same command, arguments, working directory,
  environment and user (the checks `RestorePod` makes; a request that differs
  is refused naming what), because the processes that come back were
  told those; everything else (mounts, resources, the security context, the
  log path, labels and annotations) is the request's.  The container is
  staged: its start restores it, as with `RestorePod`.  An archive that is
  compressed, or from a container that did not come from the CRI, is refused.
  The image may be a checkpoint image too, the Kubernetes way to restore
  ("forensic container checkpointing"): an OCI image whose layer is the
  files of such an archive, with the annotation
  `org.criu.checkpoint.container.name` or
  `io.kubernetes.cri-o.annotations.checkpoint.name` (CRI-O's
  checkIfCheckpointOCIImage, server/container_restore.go:24-56).  It is
  pulled as any image; the frontend has the engine make a container of it
  that never runs, exports its files as an archive into a file without a
  name of the checkpoint directory, removes that container, and restores
  from the archive as above.
* `[cri] checkpoint_restore` is CRI-O's `container_level_enabled`
  (pkg/config/config.go:406-440, CheckpointContainerEnabled and
  RestoreContainerEnabled at 2015-2029): `none` refuses
  `CheckpointContainer` and `CheckpointPod`, `checkpoint_only`, the default
  as in CRI-O (1196), allows them and refuses every restore (an archive as
  the image, `RestorePod`), and `checkpoint_restore` allows both.  A refusal
  is `FailedPrecondition` naming the key.  A checkpoint image is looked for
  only when restores are on, as CRI-O (server/container_create.go:450-470):
  otherwise it is made as any image.
* `--stream-tls-cert FILE`, `--stream-tls-key FILE` and `--stream-tls-ca FILE`
  are CRI-O's `stream_tls_cert`, `stream_tls_key` and `stream_tls_ca`: with a
  certificate and its key (PEM, read at the start) the streaming server speaks
  TLS 1.3 only and its URLs are `https`; with a CA only clients whose
  certificate it signed are served.  A reload reads the files again (a
  connection is accepted with the certificate of the instant it comes, as
  CRI-O's `GetConfigForClient`, server/server.go:595-616); files that cannot
  be read leave the old certificate in use.
* `--nri-tolerate-missing-annotation KEY` is CRI-O's
  `tolerate_missing_plugins_annotation`: a pod that has the annotation KEY
  lists, separated by commas, the required NRI plugins that may be missing when
  its containers are made.  Whoever may set the annotation of a pod (anyone who
  can make pods) can make the node skip a required plugin for it, so a plugin
  that enforces security (an admission of devices, a policy) must not be
  required on a node that sets it; it is off unless the flag is given, and
  `velarx-cri` says so in its log when it starts with it.
* `--rdt-class GROUP` (repeat for more) names the groups of resctrl a pod may
  join with `io.kubernetes.cri.rdt-class`; without it the annotation is
  refused (the engine writes the name in a path below resctrl: only the
  operator's own names).
* `--cni-status-grace-period SECS` (CRI-O's `cni_status_grace_period`) keeps
  `NetworkReady` true for that long after the network was last seen ready, so
  that a plugin that is not ready for a moment does not make the node NotReady;
  0 (the default) is no grace.
* `--sandbox-image-auth-file FILE` (CRI-O's `pause_image_auth_file`): the
  credentials (`containers-auth.json`, Docker `config.json`; read at the
  start) the sandbox image is pulled with when it is missing, before the
  sandbox is made; without it the engine pulls it with its own.
* `--included-pod-metrics GROUP` (repeat for more) limits the metrics of
  `ListPodSandboxMetrics` and `ListMetricDescriptors` to the groups CRI-O's
  `included_pod_metrics` names (`cpu`, `memory`, `network`, `disk`, `diskIO`,
  `process`, `oom`, `hugetlb`, `pressure`, `spec`; the group is the word after
  `container_` of cAdvisor's name); without it all are given.
* `--tracing-endpoint IP:PORT` sends a trace of every call to an OTLP collector
  (plain HTTP, `POST /v1/traces`, JSON): one span per call, a child of the span
  of the `traceparent` header the kubelet sends (KubeletTracing); a call the
  caller says is not sampled leaves none.  Spans go in batches (128, or every
  5 seconds); a collector that cannot be reached loses the batch, the CRI is not
  slowed.  There is no OpenTelemetry library: the JSON is written by hand and
  posted over a plain TCP connection, so the binary grows by about one source
  file and no dependency; a collector by name or over TLS is not supported (the
  address is an IP, the filter of the process lets it connect to that port
  only).
* A container starts from the capabilities of CRI-O's `default_capabilities`:
  `CHOWN`, `DAC_OVERRIDE`, `FSETID`, `FOWNER`, `SETGID`, `SETUID`, `SETPCAP`,
  `NET_BIND_SERVICE` and `KILL`.  The `add_capabilities` and
  `drop_capabilities` of its security context are added to them and dropped
  from them (`ALL` is every capability, or none to start from; dropped, it
  wins over `ALL` added), and a privileged container has them all.  Without
  `SYS_CHROOT` and `SETFCAP`, which `velarx run` gives as podman does, a
  container that calls `chroot` or sets file capabilities has to ask for them.
  There is no option for the list.  On an engine whose own bounding set lacks
  one of the nine, the create of every container fails, naming the one that is
  missing, unless the container is privileged or adds or drops `ALL`.  The
  infra container of a sandbox keeps the defaults of the engine, these nine
  and the two above, where CRI-O gives it the nine: it runs no code of the
  user.
* The `VOLUME`s of an image are directories of the container's root file
  system, as with CRI-O's default (`image_volumes = "mkdir"`): what is written
  there is the container's ephemeral storage and goes with it.  A directory the
  image has keeps its content, owner and mode; one it lacks is made, `0755` and
  of the user of the container.  A mount of the container at that path wins,
  and with a read-only root file system the directories are read-only too.
  `velarx-cri` asks the engine for it (the mode `mkdir` of `--image-volume` of
  `velarx run`); the default of the engine, an anonymous volume each, stays
  that of the command line.
* `/var/lib/kubelet/checkpoints` has to exist for checkpoints.
* The pods are on the CNI network of the node, as with CRI-O
  (`--pod-network cni:`, the default; "CNI" below).  `--pod-network=`, empty,
  puts them on the engine's default network (a bridge network), which needs no
  CNI configuration.
* The root file system of a container with `readonly_rootfs` (the
  `readOnlyRootFilesystem` of a pod) is read-only everywhere, `/tmp`,
  `/var/tmp` and `/run` too, as with CRI-O: a pod that writes there mounts an
  `emptyDir`.  The writable tmpfs that `velarx run --read-only` puts on them,
  as podman does, is not for the CRI.
* Every container has a session keyring of its own unless `[containers]
  keyring = false`; a node with many pods can hit the key quota.
* The defaults of `[containers]` (`default_ulimits`, `default_sysctls`,
  `shm_size`, `env`, `tz`, `umask`, the DNS settings) reach the pods and the
  containers of the CRI too, for what the kubelet does not say: a sysctl or a
  DNS list of the pod, a variable of the container or of its image wins.  The
  CRI has no field for a ulimit, a time zone, a umask or the size of
  `/dev/shm`.
* The kubelet takes the stats of pods and containers from the CRI with its
  feature gate `PodAndContainerStatsFromCRI=true` (`featureGates` of its
  configuration): cAdvisor finds the containers of containerd and CRI-O
  only, so without it `/metrics/cadvisor` has no container metrics and the
  summary API no network stats of the pods.

`tests/cri/kubelet.sh` (`make cri-kubelet`) runs a standalone kubelet
against `velarx-cri`.  `tests/cri/cluster.sh` (the `cluster` step of
`make cri-tests`, the pinned binaries of `tests/cri/versions` are downloaded)
runs a single-node cluster on it, as root: etcd, kube-apiserver,
kube-controller-manager, kube-scheduler and a kubelet that registers its
node, with the reference `bridge` and `host-local` CNI plugins.  It checks
that a Deployment and pods reach Running with addresses of the bridge, the
logs, `kubectl exec` (stdin, exit code), `attach -i` and `port-forward`,
the cgroups and limits of a Guaranteed, a Burstable and a BestEffort pod
(cgroupfs driver), that deleting them leaves no container, sandbox, cgroup,
lease or interface, and that the kubelet's eviction manager evicts a pod
under a memory pressure threshold.

## The end to end tests of CRI-O and Kubernetes: `make cri-e2e`

`tests/cri/e2e.sh` (`make cri-e2e`, as root) runs against `velarx-cri` the
tests CRI-O validates itself with, the pinned releases of
`tests/cri/versions` downloaded once:

* `crio-bats`: the integration tests of CRI-O (`test/*.bats` of
  cri-o/cri-o) through a runtime-neutral shim,
  `tests/cri/crio-bats/helpers.bash`: CRI-O's helpers stay, what starts and
  configures `crio` starts the engine and `velarx-cri` instead, with a store
  and a CNI bridge of the test.  No binary of CRI-O is used.  A test that
  configures CRI-O itself (its configuration, its log, its commands, conmon,
  pinns), or needs what is not in scope, is skipped with its reason in
  `tests/cri/crio-bats/skip.txt`.
  `nri.bats` runs CRI-O's NRI test (`test/nri`, compiled once by
  `tests/cri/nri-test.sh` in the pinned Go image, which needs podman and the
  network: without them its tests are skipped, with `CRI_E2E_STRICT=1` the
  run fails, and a test that does not build fails it always); `hooks.bats`
  and `cdi.bats` get `hooks_dir` and `cdi_spec_dirs` from the files they write
  for CRI-O.
* `node-e2e`: the node conformance suite of Kubernetes, `e2e_node.test` of the
  release of the kubelet, as CRI-O's job `ci-node-crio-conformance` runs it
  (focus `[NodeConformance]`, skip `[Flaky]|[Slow]|[Serial]`): the suite's API
  server and etcd, a kubelet on `velarx-cri` (cgroupfs driver, cgroup root
  `/`, `PodAndContainerStatsFromCRI=true`, a `test-handler` runtime handler as
  CRI-O's job has), a CNI bridge.  The specs skipped, and why:
  `tests/cri/node-e2e-skip.txt`.
* `node-e2e-features`, `node-e2e-serial` and `node-e2e-userns`: the specs of
  the suite outside conformance that a runtime serves, on the same kubelet, as
  CRI-O's jobs `ci-node-crio-features` and `ci-node-crio-userns-serial` run
  them: in-place pod resize, image volumes, supplemental groups, proc mount,
  env files, checkpoints (`features`; the `[Feature:...]` of the focus is in
  `tests/cri/e2e.sh`), the serial specs of the OOM scores and the swap specs of
  NodeConformance (`serial`; swap runs with `NoSwap` and with `LimitedSwap`; the huge page specs, which reserve
  huge pages on the host, are skipped), and the user namespace specs with a `kubelet` user that has a
  subuid range (`userns`).  `node-e2e-alpha` is CRI-O's `-alpha-features` job: the specs
  of the feature gates that are off by default (the pod level resources and their
  resize, `ContainerStopSignals`, `KubeletPSI`, `CRIListStreaming`, `EmptyDirVolumeMode`,
  the resize of memory backed volumes) with the kubelet started with those gates.  The specs
  that restart the kubelet (a configuration the suite changes, `LimitedSwap`, pod conditions)
  work because the suite finds `systemd-run` and `systemctl` of a shim that keeps the
  kubelet as a unit of its own (`tests/cri/systemd-shim`: no systemd runs in the namespace
  of a step).  Each group has its skip file (`tests/cri/node-e2e-features-skip.txt`
  and so on), with the reason of every spec it skips.  `make cri-e2e
  CRI_E2E_ARGS="--only node-e2e-features"` runs one.  Only one node step runs
  on a host at a time (a lock in `/run`).

The images of the tests are pulled from their registries (the host needs the
network); each step runs in a private mount namespace and removes what it made.
`results.tsv` of `$CRI_E2E_LOGS` has a line per test: suite, file, test,
status, reason.

## A single-node cluster: `contrib/velarx-kubeadm`

```
contrib/velarx-kubeadm up --smoke      # as root
contrib/velarx-kubeadm reset
contrib/velarx-kubeadm up --dry-run    # what it would write and run
```

`up` makes this host a one-node Kubernetes cluster whose runtime is
`velarx-cri`, with kubeadm.  It installs and downloads nothing: it needs
root, cgroup v2 with systemd, `kubelet`, `kubeadm`, `crictl` (and `kubectl`)
of one release, velarx with `velarx-cri`, `velarx-monitor` and `crun`, the
units `velarx-cri.socket`, `velarx-engine.socket` and `kubelet.service` with
the `10-kubeadm.conf` drop-in, `iptables` or `nft`, and the CNI plugins
`bridge`, `host-local`, `portmap` and `loopback` in `[network.cni]
bin_dirs`; `check` lists what is missing.  It loads `overlay` and
`br_netfilter`, sets the forwarding and `bridge-nf-call` sysctls
(`--no-host-config` only checks them), starts `velarx-cri` with
`--pod-network cni:velarx` and the pause image of kubeadm in a drop-in,
writes `/etc/cni/net.d/10-velarx.conflist` (`--cni none` leaves the pod
network to you), pulls the images and runs `kubeadm init` (no control-plane
taint), then waits for the node and CoreDNS.  `up` can be repeated; `reset`
undoes what it did (`--purge` also its module and sysctl files) and never
touches the engine's store.

## Sandboxes

A pod whose containers share no PID namespace has no infra (pause) container.
The engine makes the network, IPC, UTS and user namespaces of the sandbox,
and they live as long as a descriptor of them does: the engine holds them, and
so does the monitor of every container of the pod, from its creation
(`CreateContainer` initializes it).  Such a sandbox is Ready until it is
stopped or its namespaces are gone.  The engine service keeps what it holds
of each sandbox (its namespaces, its `/dev/shm` and the socket it is served
on, its published ports) for the next engine: in the file descriptor store
of its service manager (`velarx-pod.ID.N`, one entry a sandbox) and across a
reload, from the start of the sandbox until it is stopped.  So an engine
that restarts, stops, leaves when idle or dies keeps every sandbox up, and
its published ports are never free for another process meanwhile.  An
engine with no store (no unit, or one without `FileDescriptorStoreMax`) keeps
across a stop only the sandboxes that have a container: it closes one with
no container running or created as it ends (it releases its network and
published ports), which is NotReady after it, and the kubelet makes another;
a reboot ends them all.  Its verbose status has no process (`pid` 0).

A pod with a shared PID namespace has an infra container, as does one of a
runtime that is not crun, runc or youki (a virtual machine runtime needs a
container for the sandbox); `infra_container` of `[runtimes.NAME]` says it for
a runtime.  Its sandbox is Ready while that container runs.

## A create slower than the kubelet's deadline

A `CreateContainer` whose caller goes away (the kubelet's
`--runtime-request-timeout`) goes on, and the retry gets its container: at
once when it is made, else when it is.  The retry is a request with the same
sandbox, name, attempt and configuration.  What the kubelet makes anew for each
request does not count: the host file of the termination message
(`io.kubernetes.container.terminationMessagePath`) and the order of the
variables, the devices, the CDI devices, the supplemental groups and the mounts
(but of a mount below the target of another).  Nor do the labels and
annotations of the pod in it, which a CNI plugin may have written to since: a
container gets those its sandbox was made with.  A request of that name and
attempt for anything else is refused (`AlreadyExists`) while the container is
made, and then replaces it.

Until a retry gets it, the container is not listed, has no status, and cannot
be started; of its events only that of its removal is sent.  It is removed when
no retry gets it within two minutes, when the next attempt of the container is
created, and with its sandbox.  The two minutes run once, from when it is made,
or from when the caller goes away if that is later: a retry that goes away too
does not start them again.  The plugins of NRI are told of it once, and that it is removed.  This
is in the memory of `velarx-cri`: after a restart of it such a container is
listed like any other, and its name is in use until the kubelet removes it.

The kubelet's retry is for the same attempt, and gets the container:

* when the container ran before and its last attempt is still there (a
  restart): the kubelet counts from that one;
* in a sandbox with an infra container: the log file is made when the
  container starts;
* in a sandbox with no infra container, for the first attempt, when it comes
  before the log file is made: while the plugins of NRI are asked and the
  engine creates the container.  The container's monitor makes the log file when
  it starts, before it mounts the image and the runtime makes the container.

It is for the next attempt, and gets another container, when the kubelet sees
no container of that name but finds its log file: the first attempt in a
sandbox with no infra container, once the log file is made.  The first container
is removed then.  So a first attempt that is slow in the mount or in the runtime
there, and always slower than the deadline, does not succeed by its retries.

A `RunPodSandbox` whose caller goes away is undone, and a second one of a name
in use is refused, as containerd does.

## CNI

The pods are on the CNI configuration of the engine's `[network.cni]
conf_dir`: the first one by file name (`--pod-network cni:`, the default of
`velarx-cri`), or NAME (`--pod-network cni:NAME`).  The host name of a pod
with no infra container is on its first IPv4 address in its `/etc/hosts` (on
the loopback for a pod with IPv6 addresses only, or with an infra container).
The engine runs the plugins as the CNI specification
says (ADD in order with `prevResult`, DEL in reverse with the cached result
of `[network.cni] cache_dir`); `CNI_ARGS` carries the identity of the pod.
An empty `--pod-network=` leaves CNI out: the pods are on the engine's default
network.  Under systemd: `systemctl edit velarx-cri.service`, `ExecStart=`
emptied and set again with the option.

The runtime says `NetworkReady` false (`NetworkPluginNotReady`) while there is
no CNI configuration, and until the plugins' `STATUS` says they are ready (CNI
1.1; an older configuration is ready when it exists): the kubelet keeps the
node NotReady and starts only the pods on the host's network.  By
the plugins' capabilities, the plugins get `portMappings`, `dns`, the
sandbox annotations, the bandwidth annotations
(`kubernetes.io/ingress-bandwidth`, `egress-bandwidth`) and the pod CIDR of
`UpdateRuntimeConfig` (`ipRanges`).  A bandwidth that no plugin can apply,
or that is not a positive quantity, refuses the sandbox; a pod CIDR is
refused when the pods are on the engine's own networks.

The `hostPort`s of a pod are published by the plugin of the configuration
that has the `portMappings` capability (the reference `portmap` plugin): a
pod with a host port on a configuration that has none is refused, naming the
port and the file, before any plugin runs.  CRI-O publishes them itself when
no plugin does (its `internal/hostport`, unless `disable_hostport_mapping`);
velarx does not: the engine's port publishing belongs to its own bridge
networks (their forward, masquerade and hairpin rules are keyed by the
bridge and its subnet, which a CNI plugin owns here), and a second set of
DNAT rules beside the plugins' would be rules for the same ports in two
places.  Add `{"type": "portmap", "capabilities": {"portMappings": true}}`
to the list of plugins (`contrib/velarx-kubeadm` writes it).

## Images and OCI artifacts

`PullImage` takes a reference whose manifest is an OCI artifact (one
manifest whose configuration is not an image configuration: the empty one, or
a type of its own, as `oras` and `podman artifact` make them) into the
artifact store of the engine (`velarx artifact ls`), where the kubelet does
not say which it wants.  The manifest is asked of the registry once: the pull
of an image goes on with it, that of an artifact fetches the blobs.  Every
other reference is pulled as an image.  A manifest with an image
configuration is an image whatever its `artifactType` says (CRI-O takes it for
an artifact).

An artifact is an image for `ImageStatus`, `ListImages` and `RemoveImage`,
with the hex of its manifest digest as its id.  One manifest kept under
several names (two tags) is one image: its names are its `repoTags`, and a
`repository@digest` is in its `repoDigests` for each repository.  It is found
by any name, by the id, by `sha256:` and the id, by a prefix of the id (3
digits at least), or by `repository@sha256:...` (with or without a tag; one
of its names must be of that repository).  An image of the store is looked
for first, so a prefix of a digest that an image and an artifact both start is
the image's, as in CRI-O.  `RemoveImage` of a name removes that name; of an id
or a digest, every name of the manifest that is still of it (a tag that a
pull moved meanwhile stays) and then its files.  That is the CRI's rule:
`velarx artifact inspect` and `rm` and the podman API refuse a digest of two
names, as podman does ("multiple artifacts found with matching digest").  The
size is that of its files, and it is never pinned.  `PullImage` answers with
the id.

An image volume (KEP-4639) whose image is an artifact is the directory of its
files, read-only, as CRI-O lays it out: each file is named by its
`org.opencontainers.image.title`, else by the `org.cncf.model.filepath` of a
ModelPack layer (a name may be a path, `models/a.bin`), and a layer with
neither is not a file of the volume.  `image_sub_path` is a directory of
those names, cleaned as Go's `filepath.Clean` does (`a/../b` is `b`, empty
components and `.` go) and compared with the names as CRI-O does: only its
files are mounted, named from it.  Only a sub path that is literally empty or
`.` is the whole volume; `./` and `a/..` are `.` once cleaned and name
nothing, as does a sub path that leaves the volume (`..`, `/a`), and a volume
with no files is refused.  A name that leaves the volume, a name that is a
file and a directory (`a` and `a/b`), more than 1024 files, and a volume on a
file of the image are refused too, when the container is created.  An image of
the store of the name of the volume is mounted as an image, so an artifact is
only found when no image has its name (the image mounts of the podman API
(`--mount type=image`) are not touched: they name images, as podman's do).
`ContainerStatus` reports one mount of the image for the volume, by the id of
the artifact.

The files are the blobs of the artifact store, linked into the container's
bundle, so no layer is made and the volume costs no more than its links; a
copy is made only where the bundle is on another file system, any other
failure to link fails the create naming the file and the artifact, and so does
an artifact removed meanwhile. The container keeps its files when the artifact
is removed later (the kubelet removes the images no container uses). An
artifact that is pulled while a name is removed keeps all its blobs: one that
the removal collected is fetched again. With SELinux the links, which are the
blobs themselves, get the shared label (`s0`, no categories), which every
container can read and none can write: never a container's own label, which
would take the files from the containers that use them too. `selinux_relabel`
of the mount is not read for that reason.  A super privileged container (the
type `spc_t`, its own, or its sandbox's when it names none) has the links
left as they are, as it has its relabelled mounts, as with CRI-O.

An index of artifacts, one per platform (as `ghcr.io/cri-o/bundle`), is pulled
as the artifact of the host's platform: that manifest is what is kept, under
the name of the index (tested with a registry of the tests, not with
`ghcr.io`).

Not done: an artifact by digest (`name@sha256:...`, pulled by its tag only),
CRI-O's `pinned_images` for artifacts and the refusal to remove an artifact
in use.

## Devices and their owner

The `devices` of a container (a raw block volume of a `volumeDevices`, the
node of a device plugin) are made in the container with the owner of the
host's node, and a container that does not run as that user cannot open a
node that is `0660 root:disk`.  With
`[containers] device_ownership_from_security_context = true` in the
engine's `config.toml` (off by default, as in CRI-O and containerd, which
call it `device_ownership_from_security_context` too) the nodes belong to the
`run_as_user` and `run_as_group` of the container's security context, as in
CRI-O: an id that is not set or is 0 leaves the owner of the host's node
(runAsUser 1000 alone gives `1000:disk`).  The owner is given to the nodes
of privileged containers too, and the node is made where `devicePath` says,
also outside `/dev` (without an owner asked for, a device outside `/dev` is a
bind mount of the host's node, which is never changed).  The CDI devices keep
the owners their spec gives, and a container with a user namespace of its own
keeps the owner of the host's node: its devices are bind mounts.  The fsGroup
and the supplemental groups do not change an owner.

The CDI devices of a container are those of `cdi_devices` and those named by
its annotations with the prefix `cdi.k8s.io/` (the older way of a device plugin,
as in CRI-O and containerd): the value is a comma separated list of qualified
names (`vendor.com/class=name`), a device named twice is given once, and a name
the engine cannot resolve refuses the container.

The annotations of a container (the kubelet copies those of device plugins
into it) are passed to the engine, but a request that sets one of the
prefixes `run.oci.`, `io.velarx.` or `org.criu.` is refused: they are the
engine's and the OCI runtime's own settings (crun reads its confinement from
them), the ones NRI plugins may not adjust either.  The annotations of a pod
never reach the OCI specification.

CDI spec files (`[containers] cdi_spec_dirs`) in YAML are read as Go's YAML
reads them where the field has a type: `fileMode`, `major`, `minor`, `uid`,
`gid`, `timeout` and `additionalGids` take a whole number written plainly
(`0640`, `0o640` and `0O640` are octal, `0x1a0` is hexadecimal, `08` is 8, a
null is 0), and `enableMonitoring` takes `true`, `True`, `TRUE` (a null is
false) and, quoted or not, in a JSON spec too, `y`, `yes`, `on`, `n`, `no`,
`off` in their usual capitalisations.  Every other value is text as written,
an annotation or a variable named `uid` too, and `Null`, `NULL`, `null` and
`~` are null.  A number in quotes or tagged, a number in a JSON string, a key
that a mapping has twice, and the forms of Go's YAML that Velarx does not
read, `1_000`, `0b101`, a float with a whole value (`1.0`, `1e3`) and a tag
(`!!int 0640`, `!!bool true`), are refused, naming the field
(`devices[0].containerEdits.deviceNodes[1].fileMode`).

A pod with a user namespace of its own (`userns_options`, the kubelet's
`hostUsers: false`) may be on the host's network too, and `crictl info` says
so (`user_namespaces_host_network`): the kernel refuses a sysfs mount in a
user namespace that does not own the network namespace, so `/sys` of such a
pod is a bind of the host's.

The root of a container is an overlay that the engine opens first: its lower
layers, `upperdir` and `workdir` are given by descriptor, so nothing can be
swapped between the check and the mount.  The mount line of `/` inside the
container therefore shows `/proc/self/fd/N` paths (CRI-O and containerd show
real ones), and a command that counts the lines of `mount | grep /proc` finds
that one too.  This is kept on purpose; the spec of the node e2e suite that
counts those lines (`ProcMount will unmask proc mounts if requested`) is
skipped for it in `tests/cri/node-e2e-userns-skip.txt`.

## Metrics

`--metrics-address ADDRESS` serves `GET /metrics` in the text format of
Prometheus (plain HTTP; any other path is a 404), and so does
`--metrics-socket PATH` on a unix socket (CRI-O's `metrics_socket`; it may
be the only one): its mode is the umask's, so the mode of its directory, which
must be there, says who may scrape; a stale socket of an earlier start is
replaced, one a running process serves is an error.  The series:

| series | type | labels | what |
|---|---|---|---|
| `velarx_cri_calls_total` | counter | `operation`, `code` | the calls of the CRI by RPC and gRPC code |
| `velarx_cri_call_duration_seconds` | histogram | `operation` | the time from a call to the start of its answer (for a streaming RPC, until the stream is open) |
| `velarx_cri_operations_total` | counter | `operation` | the calls by RPC |
| `velarx_cri_operations_errors_total` | counter | `operation` | the calls by RPC that ended with an error (a gRPC code that is not `OK`) |
| `velarx_cri_operations_latency_seconds` | gauge | `operation` | the time of the last call of the RPC |
| `velarx_cri_image_pulls_success_total` | counter | | the pulls of `PullImage` that gave an image (one whose lazy pull was made whole is one) |
| `velarx_cri_image_pulls_failure_total` | counter | `error` | the pulls of `PullImage` that failed, by the gRPC code of the error (`NotFound`, `Unauthenticated`, `Unavailable`...) |
| `velarx_cri_image_pulls_bytes_total` | counter | | the bytes the pulls fetched (from the registry and the other sources of the engine; a lazy pull: what it fetched before `PullImage` answered) |
| `velarx_cri_image_pulls_skipped_bytes_total` | counter | | the bytes of the pulls that the store had already (whole layers, and the files of the other layers it has) |
| `velarx_cri_image_layer_reuse_total` | counter | | the layers of the pulls that the store had already |
| `velarx_cri_image_pulls_layer_size` | histogram | | the sizes of the layers the pulls fetched, as their manifest gives them (CRI-O's buckets, 1 kB to 10 GB) |
| `velarx_cri_containers_oom_total` | counter | | the containers of the CRI the kernel killed for lack of memory (their exit, as the events of the engine tell it) |
| `velarx_cri_containers_oom_count_total` | counter | `name` | the same by the name of the container (`k8s_...`); the series goes with the container |
| `velarx_cri_containers_stopped_monitor_count` | counter | `name` | the monitors (`velarx-monitor`) that were gone while their container ran, by the name of the container; the engine follows such a container to its end.  The series goes with the container |
| `velarx_cri_containers_seccomp_notifier_count_total` | counter | `name`, `syscall` | the calls the seccomp notifier (`io.kubernetes.cri-o.seccompNotifierAction`) answered, by the name of the container and the call: the monitor tells the engine the first and then each power of two (1, 2, 4, 8...), so the count is that of the last it told, which is at least half of the calls made.  The series go with the container |
| `velarx_cri_containers_events_dropped_total` | counter | | the events of the engine that a follow of velarx-cri (the kubelet's `GetContainerEvents`, its own) was too slow to read: the engine says how many it missed (of any kind) |

What happens to the containers is counted from the events of the engine,
which velarx-cri follows from its start when the metrics are served (as it
does for NRI); a container is one the CRI made, not its pod's infra
container.  The series but the first two are CRI-O's (`server/metrics/metrics.go`):
`--metrics-crio-names` gives them under CRI-O's names too
(`container_runtime_crio_operations_total` and so on, the same labels), for
the dashboards and alerts made for CRI-O.  Where the labels differ:
`image_pulls_failure_total` has the gRPC code as its `error` (CRI-O guesses a
registry code from the message), and the byte counts of the pulls and
`image_layer_reuse_total` have no label (CRI-O's are by media type, by a size
class or by the name of each layer, which a sum over them gives).

CRI-O's series that are not made: the summary
`operations_latency_seconds_total` (quantiles over the last ten minutes):
`velarx_cri_call_duration_seconds` is the histogram of the same times
(`histogram_quantile` over its buckets); `processes_defunct` (the zombies
of the node: velarx-cri is confined, with no `/proc`, and the monitor of a
container reaps its processes); `resources_stalled_at_stage` (the stages of
CRI-O's cache of the creations it gave up); `default_runtime` (the runtime
handlers are the engine's, `[runtimes]`).  There is no TLS on the endpoint
(CRI-O's `metrics_cert`): a unix socket or a local address.  CRI-O's
`metrics_collectors` (a choice of the series) has no option: all of them are
given.

## What CRI-O has that velarx does not

Each of these is a decision, not an oversight; they are in the table of the
tracker's gap analysis.

* Per runtime handler settings: a table `[runtimes.NAME]` of the engine's
  configuration has `allowed_annotations` (the pod annotations, as patterns,
  that go to the containers and the infra container of a pod of that handler,
  with those of `--allowed-annotation`), `default_annotations`,
  `privileged_without_host_devices` and `default_seccomp_profile`, as CRI-O's
  runtime tables have them; the table of `[server] runtime` is the default
  handler's.  `velarx-cri` reads the `allowed_annotations` of the handlers
  at its first need and again after a reload (`SIGHUP`).  They are the engine's, so they hold for every container made
  with that runtime, not only those of the CRI.  `runtime_type` is not there:
  a handler is an OCI runtime, and a virtual machine one (Kata) is one whose
  binary is the runtime.
* The seccomp notifier, as CRI-O's: the annotation
  `io.kubernetes.cri-o.seccompNotifierAction` (or `seccomp-notifier-action.crio.io`),
  of a container or of its pod (the container's wins), with the value `stop`
  or empty (log only).  As in CRI-O a pod gets it only where the node
  allows the annotation: the `allowed_annotations` of its runtime handler in
  `[runtimes]`, or `--allowed-annotation`, must list it, else the container
  is refused (`PermissionDenied`).  The engine rewrites the container's
  seccomp profile when it starts: what the profile denies with an error (its
  `ERRNO` actions, the default one too) becomes `SCMP_ACT_NOTIFY`, with a
  `listenerPath` of a socket of the engine's state directory that is named for
  this start (`sn-ID-RANDOM.sock`; nothing else is bound).  The container's
  monitor binds that socket before it creates the container, and crun sends
  the descriptor of the listener there when it creates the container and
  again for every `exec` (which loads the profile anew).  A thread of the
  monitor, confined to what it needs (no file, no new socket, no program),
  accepts a client of the engine's user or of root only, takes the
  descriptor within five seconds and only if it is a seccomp listener, and a
  thread of its own answers each call with the error the profile gave it: the
  `errnoRet` of the rule that names it, else the profile's default (`ENOSYS`
  for the default profile of the engine, which is also what a call such as
  `clone3` that the profile does not list needs, so that its callers go back
  to `clone`).  At most 32 listeners (the container's and its `exec`s) are
  answered at a time.  The monitor tells the engine the first call of a name
  and then each power of two of the count, and the engine logs them; with
  `stop` the monitor stops its container at the first call, and the engine
  says in `ContainerStatus.message` `seccomp notifier: the container called
  NAME, which its profile denies, and was stopped`.  The monitor answers and
  stops with no engine at all, and for as long as the container lives: an
  engine that ends and starts again changes nothing for it, the container's
  own calls and those of its `exec`s are answered with the profile's error
  all the time.  What the monitor tells while no engine is connected is
  dropped (so is what does not fit its queue of 64 calls): the log and the
  message of the engine miss those calls, the answers and the stop do not.
  The socket is removed when the container ends; a container that the
  monitor starts again (restart policy) keeps it.  A container with no
  seccomp profile (unconfined, privileged) cannot have the notifier and the
  create is refused.  A kernel without Landlock, which the monitor needs to
  confine the thread, refuses the container.  A container whose monitor is
  gone (the engine follows it by its process alone) has no one to answer: its
  denied calls get `ENOSYS` and its `exec`s fail.  A call is named for x86-64 and
  aarch64 (`syscall N` elsewhere); CRI-O's kill after a delay of a container that went on calling is not done:
  `stop` stops at the first call.
* CRI-O's annotations of a pod (pkg/annotations/v2/annotations.go; the
  names `*.crio.io`, and the older `io.kubernetes.cri-o.*` names, the
  newer winning as CRI-O's GetAnnotationValue, 216-258) are taken where the
  `allowed_annotations` of the node, of the runtime handler or of the
  workload list them; one that is not allowed is ignored, as CRI-O drops
  it (FilterDisallowedAnnotations, server/utils.go:247), and `velarx-cri`
  logs it at the debug level:
  - `shm-size.crio.io` (`io.kubernetes.cri-o.ShmSize`): the size of the
    pod's `/dev/shm`, a quantity (`64Mi`, `1G`, bytes) as CRI-O
    (server/sandbox_run_linux.go:1316).
  - `umask.crio.io` (`io.kubernetes.cri-o.umask`): the umask of the
    processes of the containers, octal (server/container_create.go:1938).
  - `devices.crio.io` (`io.kubernetes.cri-o.Devices`): devices of the
    containers, `HOST[:CONTAINER[:PERMISSIONS]]` separated by commas, each
    one a device of `[cri] allowed_devices`, else the container is refused
    (internal/config/device/device_linux.go:56-96).  CRI-O's default handler
    allows this annotation (pkg/config/config.go:1743); here no annotation
    is allowed unless listed.
  - `unified-cgroup.crio.io/CONTAINER` (`io.kubernetes.cri-o.UnifiedCgroup/CONTAINER`):
    files of the container's cgroup v2, `FILE=VALUE` separated by `;`, the
    value base64 or plain (internal/factory/container/container.go:584).
  - `try-skip-volume-selinux-label.crio.io` (`true` or `false`): taken and
    checked, nothing more: CRI-O skips the relabel of a volume whose top
    already has the label (server/container_create.go:1567), and the
    engine relabels the volumes of a container when it creates it, which
    leaves the same labels, a cost and no difference.
* The CPUs of low latency pods, as CRI-O's high-performance hooks: a pod of
  a runtime handler whose `allowed_annotations` name them (as patterns:
  `"*.crio.io"`) asks with `cpu-load-balancing.crio.io`, `cpu-quota.crio.io`,
  `irq-load-balancing.crio.io` (`disable`, the older `true`; IRQs also
  `housekeeping`) of the pod, or `KEY/CONTAINER` for one container,
  `cpu-c-states.crio.io` (`enable`, `disable`, `max_latency:MICROSECONDS`)
  and `cpu-freq-governor.crio.io` of the pod, and
  `cpu-shared.crio.io/CONTAINER = enable`.  As in CRI-O only a container of a
  guaranteed pod (no `burstable` or `besteffort` in its cgroup parent) with
  whole CPUs (shares a multiple of 1024) and a cpuset is tuned; the others
  are left alone.  The engine, as root, tunes the CPUs after the runtime
  created the container and before it starts: the container's exclusive CPUs
  become an isolated cpuset partition (cgroup v2; the cgroups above it get
  them in `cpuset.cpus.exclusive`), its CFS quota (and its pod's) is `max`,
  they leave `/proc/irq/default_smp_affinity` and join the banned CPUs of
  irqbalance (its file is made when the distribution ships none; its unit
  is restarted), their resume latency and governor
  are set.  With `housekeeping` the thread siblings of the first CPU stay in
  the interrupts, and the container is told them in
  `OPENSHIFT_HOUSEKEEPING_CPUS`.  A container with shared CPUs gets `[cpu]
  shared_cpuset` in its cpuset, `OPENSHIFT_ISOLATED_CPUS` and
  `OPENSHIFT_SHARED_CPUS`, and a threaded cgroup `cgroup-child` with its
  exclusive CPUs alone, which is then the isolated partition: the
  container's own cgroup keeps the shared CPUs, and the workload moves the
  processes (`cgroup.procs`) or threads (`cgroup.threads`) that need the
  exclusive ones into it.  What was changed is kept in a record of the state directory;
  the monitor undoes it when the container ends (the engine, when the
  container has no monitor), and the engine at its start undoes what a
  container that ended while no one could left.  At the first start after a
  boot the banned CPUs of irqbalance are put back from `[cpu]
  irqbalance_config_restore_file`, as in CRI-O.  Differences: no handler is
  special by its name (CRI-O's `high-performance` runtime type): the
  annotations its handler allows are what counts; the interrupts, the
  C-states and the governor are those of the exclusive CPUs only, not of the
  shared ones too; irqbalance is restarted through systemd
  (`irqbalance_service`), its `--oneshot` is not run; cgroup v1 and
  `GOMAXPROCS` are not done.
* `exec_cpu_affinity = "first"` of a `[runtimes.NAME]` table: the execs of
  a container that is tuned (above) run on its first CPU, the first of its
  shared CPUs when it has some.  The engine writes it in the configuration of
  the container as `process.execCPUAffinity.final`, which crun applies to
  every exec once it is in the container's cgroup; CRI-O pins the exec before
  it joins (`initial`).
* `[cpu] infra_ctr_cpuset` (CRI-O's `infra_ctr_cpuset`): the infra
  containers and every monitor run on those CPUs (the monitor is started on
  them; the container's own processes are given their cpuset by the runtime).
* `[workloads.NAME]` (CRI-O's workloads, OpenShift's workload
  partitioning): a pod with the `activation_annotation` gets the resources
  of the workload for its containers (`cpushares`, `cpuset`, `cpuquota`,
  `cpuperiod`, `cpulimit` in millicores), each replaced by the JSON of its pod
  annotation `ANNOTATION_PREFIX/CONTAINER`; `ANNOTATION_PREFIX/POD` is its
  infra container's, whose cpuset is also its monitors'.  The workload's
  `allowed_annotations` are added to its handler's.  Unlike CRI-O, the
  monitors get the cpuset of `POD`, not its shares.

## exec, attach and port-forward

The RPCs answer with a URL of the streaming server of `velarx-cri`
(`--stream-address`, `127.0.0.1:0` by default, its only TCP listener); a URL
is good once and for a minute.  The streams are SPDY/3.1 or WebSocket.  The
size of the client's terminal is that of the command of an `exec`, or of the
container of an `attach`, as it changes.  A
port-forward session idle for `--stream-idle-timeout` seconds (1800; 0:
never) is closed.  With `--stream-tls-cert` and `--stream-tls-key` (PEM files,
read at the start) the server speaks TLS 1.3 and the URLs are `https`, as with
CRI-O's `stream_enable_tls`; `--stream-tls-ca` limits it to the clients whose
certificate one of those authorities signed.  Without them the listener is
plain HTTP, for an address on the loopback, where the kubelet proxies.  Only TCP is forwarded: the engine connects inside the
pod's network namespace and passes the socket, the frontend copies.

## NRI plugins

`velarx-cri` is the runtime side of NRI (the Node Resource Interface of
containerd and CRI-O, version 0.12): plugins of the node follow the pods and
containers of the CRI and may change what a container is made with.  It is
on by default: the socket `/var/run/nri/nri.sock` (mode `0600`: only
the user of `velarx-cri` connects; a directory made for it is `0700`) is
bound when `velarx-cri` starts, a missing plugin directory or configuration
directory is no error, and a socket that cannot be bound is a warning, an
error that ends the process only when `--nri` was given.  `--no-nri` turns it
off: no socket, no plugin is started.  NRI is for the pods of the CRI only:
`velarx run`, `kube play` and the REST API never see it.

| flag | default | |
|---|---|---|
| `--nri` | | NRI is asked for: a socket that cannot be bound ends the process |
| `--no-nri` | | turn NRI off |
| `--nri-socket PATH` | `/var/run/nri/nri.sock` | the socket plugins connect to |
| `--nri-plugin-dir DIR` | `/opt/nri/plugins` | pre-installed plugins (`NN-name`), started with `velarx-cri` |
| `--nri-plugin-config-dir DIR` | `/etc/nri/conf.d` | `NN-name.conf`, else `name.conf`: the text a plugin gets when it is configured |
| `--nri-registration-timeout SECS` | 5 | to register, be configured and synchronize |
| `--nri-request-timeout SECS` | 2 | to answer a call |
| `--nri-no-connections` | | only the pre-installed plugins are served |
| `--nri-required-plugin NN-name` | | repeatable: no container is created while it is not connected |
| `--nri-tolerate-missing-annotation KEY` | | a pod with the annotation KEY, whose value lists plugins (`NN-name`, separated by commas), may have its containers created while those required plugins are not connected (CRI-O's `tolerate_missing_plugins_annotation`) |

A plugin registers with a two digit index and a name of letters, digits and
`_ . + -`; the plugins are called in the order of `index-name`, each one
seeing the container as the plugins before it changed it.  `crictl info`
lists the connected plugins (`config.nriPlugins`).  The sample plugins
of the nri repository work as they are; the WASM plugins and the old JSON
hook protocol (nri 0.1) are not supported.

### What the plugins are told

RunPodSandbox, UpdatePodSandbox and its post event, StopPodSandbox,
RemovePodSandbox, CreateContainer, PostCreateContainer, StartContainer,
PostStartContainer, UpdateContainer and its post event, StopContainer and
RemoveContainer, and `ValidateContainerAdjustment` to the validators; a
plugin that has no call of its own for an event gets `StateChange`.  The
infra container of a pod is not a container of NRI.

* A pod is not listed, has no status and takes no container while the plugins
  are told it runs; if one of them fails the call, the others are told it
  stopped and was removed and the pod is removed, so that the kubelet's retry
  works.
* Every plugin is told once that a pod or a container stopped, whoever stops
  it: the kubelet, the stop of its pod (its containers first) or its own end
  (from the events of the engine).  A container for a pod that was stopped is
  refused with `FailedPrecondition`.
* A container is created in two steps: the engine says what it would make
  (a preview), the plugins answer, and the engine makes it with their answers.
  Nothing exists meanwhile, so the container is not listed, and a failure
  leaves nothing (the plugins are told it was stopped and removed).  What
  the plugins asked of other containers (resources, containers to stop) is
  done once it exists.
* A plugin that connects is synchronized with the pods and containers there
  are, in as many messages as they need, while no call that changes the state
  runs, so that none is lost.

### Failures

* A plugin that answers a call with an error fails the call with its text
  (create, run, update): the others are not told.  Errors at the stop, the
  removal and the events after a change are logged only.
* A plugin that does not answer in time or whose connection ends is dropped
  and the call goes on without it, unless its failure policy says the request
  fails; a plugin that keeps connected stays after a timeout.
* Two plugins that set one field fail the creation (`plugins "a" and "b" both
  tried to set ...`), as does a validator that rejects, and a required plugin
  that is not connected (`FailedPrecondition`).
* A pre-installed plugin that does not start or register is a warning.

### What a plugin may change

Plugins are code of the node, as OCI hooks are, and these rules are not a
sandbox against a malicious one: they keep what `velarx` states of a
container true after any plugin (its namespaces, its mounts of images, `/proc`
and `/sys`, the device cgroup that allows exactly the nodes added, the
seccomp profile), and a plugin that breaks one fails the
creation loudly (`InvalidArgument`: `NRI plugin 10-foo: namespaces cannot be
adjusted`).  At a creation the engine checks the answers itself, whatever
the frontend sends it.  The changes of a running container that a plugin
asks for are checked by `velarx-cri`, and the engine changes only CPU,
memory, pids and cpuset of it.  A plugin may update or evict only the
containers of the CRI, by their whole id: not the infra container of a pod,
not a container of another frontend.

| field | rule |
|---|---|
| annotations | allowed, but `run.oci.`, `io.velarx.` and `org.criu.` (also removing them), and those the engine writes itself (`io.podman.annotations.*`, `org.opencontainers.image.stopSignal`: a plugin that changes or removes one is refused) |
| environment, arguments, I/O priority, scheduler, rlimits, OOM score | allowed |
| CDI devices | allowed; the engine resolves the names with its own trust check, applies them first, and holds what they add (mounts, devices, hooks, an RDT group) to the rules of this table, as what the plugin adds itself |
| RDT groups | allowed; a `closID` is a plain name: not empty, not `.` or `..`, no `/`, no NUL byte, at most 128 bytes, not a file of resctrl (`info`, `tasks`, ...); schemata (also `l3CacheSchema` and `memBwSchema` of a CDI device) are never written to a group that exists (the engine reads the names where `/proc/self/mountinfo` says resctrl is mounted, and refuses schemata for a named group when it cannot read them) or to `/`, even when the pod's own CDI device chose that group; a new group (one resctrl does not have, whether it gets schemata or not) is named for its container (`gold` becomes `gold-<container id>`, judged as a name of resctrl, at most 255 bytes), so two containers created at the same time that ask for `gold` have a group each, and a plugin that asks for `foo-<id of another container>` gets `foo-<id of another container>-<its own id>`, which the other container's removal does not take; a group that exists and gets no schemata is joined as it is; the engine removes the groups named `-<id>` when the container with that id is deleted (the OCI runtime removes only a group it named itself), so the classes of service of the node do not run out |
| paths | of mounts, devices and hooks: absolute, with no NUL byte; those of mounts and devices (and the removal of a mount) have no `.` or `..` component.  That is all the engine checks of a path (clean text, as podman does); where a link of the image or of a volume leads it is the runtime's, see below |
| mounts | `bind` and `tmpfs`; a mount at the destination of another replaces it; a mount the container has is removed only when no mount or device node is under it (a plugin that removes `/dev` would have `/dev/pts` and the nodes made in the `/dev` of the image); a bind (also by its options) of an absolute source; none at, under or over a mount of the image, none under `/proc` or `/sys` unless privileged; the mounts are made shallow first (by the number of components of the clean destination, equal ones in their order, as podman sorts them; the engine sorts the mounts it generates, the plugins' and the CDI ones by this one rule); at most 4096 mounts and devices in one adjustment |
| OCI hooks | allowed when `[nri] allow_hooks` (default true); with it off, a hook of `hooks.d` is chosen by the annotations, the command and the bind mounts the container had before the plugins, so a plugin neither selects a hook nor silences one, and a plugin may not change the environment, the arguments, the annotations, the mounts or the devices of a container that a hook of `hooks.d` runs for |
| devices | block and character nodes with their numbers; the deny-all rule of the device cgroup stays; its rules cannot be changed |
| resources | CPU, memory, pids, hugepages (with the `hugetlb` controller); cgroup v2 files of `cpu`, `cpuset`, `memory`, `io`, `pids`, `hugetlb`; no `blockio_class` or `rdt_class` |
| sysctls, net devices | only those of the container's own namespaces |
| seccomp | refused unless `[nri] allow_seccomp`; and a profile must remain: none that allows or only logs everything, none with a listener |
| namespaces, the cgroups path | refused |

The engine judges the text of a path and nothing else, as podman does: the
destinations are clean (absolute, no NUL byte, no `.` or `..` component, no
empty name once cleaned), none is at or under `/proc` or `/sys` (unless
privileged) or at, under or over a mount of an image, and a destination that is
the destination of another mount replaces it.  It does not read the image, the
`--rootfs` directory or a volume, and it does not model where a symbolic link
leads.  Symbolic links and the races around them are the runtime's, and crun
does what is needed for them: it makes the mounts in the order of the
specification (which is the order of the sort above), resolves the destination
of each at its turn with `openat2(RESOLVE_IN_ROOT)` below the root of the
container, makes the missing directories with `mkdirat` on descriptors, mounts
on the descriptor (`move_mount`, or `/proc/self/fd`), does not follow a magic link out of the root (a rootless crun refuses it,
`Invalid cross-device link`; one run as root lets it lead to the container's
own root) and applies `maskedPaths` and `readonlyPaths`
after the last mount.  So a mount never leaves the root of the container,
whatever links an image, a volume or another mount holds, also those written
later by the container's own mounts.  `tests/e2e/bats/crun-contract.bats` pins
this with plain crun (links to a directory of the host, with `..` and an
absolute target, a magic link, a link to `/proc/sys/kernel`).

Two options of a bind mount (`-v`, `--mount`, the `mountOptions` of CRI)
ask crun not to follow a link: with `src-nofollow` a source that is a symbolic link is what
is mounted, not what it leads to, and it need not lead anywhere; with
`dest-nofollow` the mount is made on the link at the destination (which must
exist, and not be on `/proc`, `/sys` or a `devpts`).  Neither goes with
`no-dereference`, which copies the link of the source.  `src-nofollow` also
does not go with `O` or a subpath, which follow the source.  Both
`src-nofollow` and `no-dereference` refuse a source that ends in `/`, `/.` or
`/..`, which names what the link leads to, and `no-dereference` does not go
with `O` or a subpath either.  With `src-nofollow` (or `no-dereference`), `z`,
`Z` and `U` change the label and the owner of the link, never of what it leads
to.  `velarx cp` of a stopped container follows such a mounted link in the
container, as in a running one, never to the host.  `src-nofollow`,
`dest-nofollow` and `no-dereference` are refused at create for an OCI runtime
other than crun and krun: it would ignore them, and follow a link whose text a
container chose.

What Velarx depends on for that: a kernel of 5.6 or later (`openat2`), the new
mount API, an OCI runtime that behaves as crun does, `maskedPaths` and `readonlyPaths` in the specification, and
the mounts of the specification being in the order of the sort above (the engine
writes them so).  The accepted residual is the one podman has with crun: a link
in an image or in a volume (`/data/l` to `/proc/sys/kernel`) can lead a later
mount onto the container's own view of `/proc` or `/sys` (read-only there only
when the container has `readonlyPaths`), or onto the path of a mount of an image,
of a volume or of the engine (an image link `/opt/drv` to `/models/lib`, with
`/models` a mount of an image, and a bind of a plugin at `/opt/drv`; image mounts
are ordinary bind mounts of the specification); never out of the root of the
container, and never onto the host's.  A volume at `/var/run/secrets/x` in an image whose `/var/run` is a link
to `/run`, another volume under it, and a device and a bind of a plugin
elsewhere are all accepted: nearly every pod of Kubernetes has that shape.

Sources are another matter, and the engine does not leave all of them to the
runtime.  A path inside the data directory of a volume
(`<root>/volumes/NAME/_data/...`, or the directory a volume of the database
has) is a place another container that has the volume can change at any time,
so a link put in the place of a component between the engine's look and the
mount would lead a bind out of the volume.  What the engine does with such a
path goes through the data directory, looked up as the root (`openat2` with
`RESOLVE_IN_ROOT` and `RESOLVE_NO_MAGICLINKS` below it, as podman does for the
sub path of a volume with `pathrs`): a link, absolute or not, and `..` lead
nowhere but inside the volume, and a path that leaves the volume by `..` is
refused when the container is created.  The way to the data directory (a `..`
before it, a link of the operator to it) is resolved as the kernel does: those
directories are the operator's.  Done that way:

- the bind (of the user, of CDI, of a plugin, a hostPath and its sub path):
  looked up when the container starts, and a mount of what was found at
  `bundle/pin/N` is the source `crun` gets (a mount, not
  `/proc/self/fd/N`, as the sub path of a volume has been); with
  `no-dereference` or `src-nofollow` the link itself is what is found and
  mounted at `bundle/pin/N`, so the runtime copies or mounts the link of the
  volume, with its owner and label;
- the lower layer of an overlay volume (`:O`), and its `upperdir` and
  `workdir` when the user put them inside a volume: the same (the directories
  are made and opened below the data directory, in the mount namespace of the
  overlay; a `..` in them is the kernel's (the parent of what the names before it
  lead to, links followed inside the volume) and never goes above the data
  directory; they may be in two volumes or one of them elsewhere, but the kernel
  wants both on one mount, and one file system, and the engine says so when they
  are not);
- `:U` (when the container is created and at every start) and `:z` and `:Z`:
  on a descriptor the engine looks up in the volume for the purpose (the
  mount the monitor makes at the start is a second, separate look; neither
  uses the path as it was typed);
- a hostPath of type `DirectoryOrCreate` or `FileOrCreate` made by `velarx-kube`:
  each component is made below the data directory with `openat2`, and what is
  there must be a directory or a regular file as the type says; a `..` in the
  path is the kernel's, as above, and one that would go above the data directory
  is refused.

The mount points of the pins are in directories of the bundle (`pin`, `subvol`)
that are private mounts of their own, so a namespace that exists when the pin is
mounted (a service, another monitor) gets no copy of it.  A namespace made
while a pin exists is a copy of the mounts of its parent as they are then, the
pin and what is below it included, and keeps them after the stop (a copy in a private
or slave namespace cannot change the host's mounts, and the monitor does not
reach it; one made without changing the propagation is a peer of the host's,
as that namespace's own root is, so a mount made in its copy of a pin reaches
the source); they end when the container is removed.  The monitor never unmounts or changes the propagation of a
mount point that is a link (a `no-dereference` pin is one, with the text the
volume gave it).  At the end of a mount of a pin, whether the container stops, restarts or the
monitor is killed and the engine cleans up what it left, the pin and everything
mounted below it are taken out of their peer groups before they are unmounted:
the mounts the host has below an `rshared` source, at any depth, and a mount it
makes on the source itself (it is stacked on the pin), survive the stop, the
restart and the cleanup.  The bind of a `--rootfs` directory is
private on the host, whatever `--rootfs-propagation` says (made private while
it is detached, so it is never a peer once attached): the runtime does not keep the bind of a
directory as a peer of the host's, and a peer would only have the mounts of the
host stacked on it, taken from the host when the container ends.  A restart
keeps the bind it has.  The directory of a `--rootfs` is the one the container was made with: its
inode is recorded when the container is made (not the device number, which a
loop or device-mapper minor, btrfs, NFS, overlay and FUSE change with the
activation or the mount), and every use (export, copy, start) opens it without
following a link and refuses another one, saying that the container has to be
made again to use it.  The look is made again at every start and at every restart of a restart
policy, so a directory replaced while the container runs is what the next run
sees, as with a bind by path.  The mount at `bundle/pin/N` is a clone of the
source, so it shares the propagation of the source (`rshared` binds see what is
mounted below the source), and it is taken out of its peer group before it is
unmounted: stopping a container never unmounts what the host mounted under the
source.  Where the look in the volume fails (a link that leads nowhere in it, a path
that is not there, a source removed between the create and the start) the start
or the play fails with the engine's own error ("has no ...", status 125) and
not with the runtime's words; a command that is really missing is still 127; at `:U` of a later
start a source that is not there is skipped (the runtime reports it), and one
that leaves the volume is never followed.  The way to a mount point of the
bundle is never followed either: a link the monitor made there for a
`no-dereference` mount, with a text another container chose, is removed
before the next start touches the path, and stale mounts are detached without
following a link.
At a restart of a restart policy the owner of `:U` and the label of `:z`/`:Z` are
not given again (the engine does that when the container starts, and a
restart is the monitor's), and the lower layer of an overlay volume is not
looked up again (its upper layer is kept across restarts): a start of the
container does both.

What counts as a volume: a data directory the engine has in its database
(the volumes of the engine, of the volume path it had before, and for
`velarx-kube` the list of the engine), and any path laid out as one,
`.../volumes/NAME/_data`, anywhere on the host, also the volumes of another
tool or of another user.  That is on purpose and fails closed: a path laid out
so that is looked up as a root, and a link in it that leads out (an `etc` that
is a link to `/etc` in `/var/tmp/x/volumes/x/_data`) is read inside that
directory, where it leads nowhere (the error names the data directory).  What
is not recognised as inside a volume, and stays by path as the host has it:
a path reached through `/proc/PID/root` or through a bind mount of the data
directory made by the operator, a directory of a file system that folds case,
and a `--rootfs` inside a volume.  What stays the host's: a source that is not
inside a volume (the engine judges its text only, and the host is the
operator's).  The engine's own look at a source to tell that it exists (at the
parse of `-v`) reads through links and decides nothing.  The look is at the
start of the container, not at its creation: what the plugins and the hooks
saw is the path they gave.

What this does not cover.  The names are those of the root file system when the
runtime makes the mounts, and the engine does not look at them (another
container that shares a `--rootfs` directory, or the operator, can make or
replace a link at any time).  A hook is a path of the host, which the image does
not hold.

What the rules are not.  They are not a sandbox.  A bind mount may have any path
of the host as its source (an absolute path is all that is asked: a plugin can
bind `/` of the host into the container), a device node any major and minor (the
device cgroup then allows exactly that device), and `allow_hooks`, on by
default, lets a plugin add OCI hooks that run on the host as root.  A plugin
that is malicious, as opposed to buggy, is a plugin that can reach the host
through those, and an operator who does not trust a plugin does not run it (or
turns `allow_hooks` off, and still trusts it with the sources of its binds).
What the engine holds a plugin to is that it does not change the namespaces or
the cgroups path of a container, touch its read-only root, its mounts of images,
`/proc` and `/sys` (unless privileged), the device cgroup beyond the nodes it
adds, the reserved annotations and what `velarx-caps-core` and `velarx-mcs-core`
decide, or take the seccomp profile away, by the text of the paths, and the
answers are held to that by the engine itself, not by the frontend.  It is not
a claim about where a link leads (above), about the sources of binds (those inside a
volume are looked up in it by the engine, above, which is not claimed in Lean; the others
are the host's), the
numbers of devices or hooks, which are the plugin's.  A plugin answer is read with a cap of 65,536 fields
in all: every key of a message counts, at every level (list entries, the parts
of a field that arrives in pieces, groups the decoder skips), and a payload that
is not a message (a string, bytes, a packed list of numbers) counts one field
for each two of its bytes (what a decoder can expand from it, a run of
two-byte entries that is no message to the counter because of the groups after
it included), so a string of a few tens of kilobytes is no problem and a
megabyte of packed flags is refused; a scheduler or a memory policy
has at most 16 flags.  Outside NRI nothing changes:
the hooks of `hooks.d` are chosen by all the annotations of the container, as
before, and the request of a user is not judged by these rules.

With `allow_hooks` off, a hook of `hooks.d` that runs for a container reads
its state and its `config.json`, so what a plugin can change in them is
visible to it, as root on the host.  The engine cannot give a hook the container
as it was before the plugins (the runtime reads the bundle, not the engine),
so it refuses the creation when a plugin (or a CDI device a plugin names)
changed the environment, the arguments, the annotations, the mounts or the
devices of a container for which some hook of `hooks.d` is chosen (an
`always` hook counts; a hook such as the NVIDIA one reads the destinations of
the mounts, and the nodes, to decide what it makes visible).  Where a hook
runs, then, a plugin that adds mounts or devices is refused while `allow_hooks`
is off: an operator who wants both turns `allow_hooks` on.  What stays
steerable, and not refused, is the rest of the adjustment: the resources, the
rlimits, the OOM score, the I/O priority, the scheduler, the sysctls, the net
devices and the RDT group (`closID` and schemata), which a hook may read in
`config.json` and which no rule hides from it: an operator who runs hooks that
decide on those turns `allow_hooks` on and trusts the plugins with them, or
runs no NRI plugin.  The conditions of a hook of
`hooks.d` of version 1 all hold, the command among them (a file that has
`always` and `commands` runs only for those commands).

NRI cannot express the root file system, the user, capabilities, SELinux and
AppArmor labels or the masked paths at all, so no plugin touches them.  A
running container is changed live only in what the engine can change (CPU,
memory, pids, cpuset, the unified files of the controllers `cpu`, `cpuset`,
`memory`, `io` (three files) and `pids`); a plugin that asks more (hugepages,
`hugetlb.*`, `rdma.*`, `misc.*`) gets the update in `failed`.  `config.toml`:

```toml
[nri]
allow_hooks = true     # OCI hooks that a plugin adds
allow_seccomp = false  # a plugin may replace the seccomp profile (never remove it)
reject_runtime_default_seccomp = false  # ... but not that of a container that has the runtime's default
reject_unconfined_seccomp = false       # ... none (unconfined, privileged)
reject_custom_seccomp = false           # ... one of its own
```
The three `reject_*_seccomp` are CRI-O's `reject_*_seccomp_adjustment` of its
default validator: a plugin may adjust the seccomp policy only of the
containers whose profile (the one the request gave, the handler's default
profile counting as a profile of its own) none of those names.

## In-place resize

`UpdateContainerResources` is the kubelet's in-place pod resize.  On cgroup v2
the kubelet sends the `unified` files of the container with every update
(`memory.oom.group`, `memory.high`, `memory.swap.max`); they are written to
the cgroup of the running container with the limits, as the engine's update
does for the OCI `resources.unified` (the libpod REST update takes them too;
`velarx update` has no flag for them).  A file is of the controllers `cpu`,
`cpuset`, `memory`, `io` (`io.max`, `io.weight` and `io.bfq.weight` only) or
`pids` and is named without a `/` or `..`, and a value is one line: anything
else is refused with the name of the key, so `cgroup.*` files are never
written.  The huge pages are not changed in a running container, in
`hugepage_limits` or as `hugetlb.*` files, whoever asks (the kubelet, a
plugin); the `hugepage_limits` the container was created with, which the
kubelet sends with every update, are accepted.
The settings are kept for the next start, and a limit of a later update
(the memory limit, the CPU quota, ...) replaces the file of it that an
earlier update set (a line of a device of `io.weight` or `io.max` stays,
unless the update sets the same limit of that device).  The limits of the
devices an update gives replace those of the same devices in what is kept, and
the other devices stay, as they do in the cgroup (a disk named twice has all
its entries replaced).  A line of `io.max` the update gives for a device is
merged with the stored line of that device: the fields it sets win, the others
stay.  An update the runtime refuses leaves the files it set as they were:
each limit and file it names has the value it read before, and a device line
it added is reset (the other lines of `io.max` and `io.weight` are not
written).  A file whose value the kernel will not take back is logged and the
others are still restored.  Writing back a lower `memory.max` can OOM-kill the
processes that grew meanwhile (inherent).

`UpdatePodSandboxResources` replaces the limits of the cgroup of the pod (when
the kubelet made that cgroup it writes them itself: the update is checked and
recorded, and nothing is written), `memory.max` and the CPU files among them,
and takes the memory files the
kubelet sets for a pod (pod-level resources, memory QoS and the tiered memory
reservation): `memory.high`, `memory.min` and `memory.low`, in bytes or `max`.
The same files are accepted when the pod is made.  A file that an update does
not give has its default back (`max`, 0, 0), as a limit it does not give has
none.  When the kernel refuses one of the limits, those written before it
have their values again (not the block IO files).  `memory.oom.group` is
accepted and not written (the containers have it, the pod's infra container
is one process).  Any other file of a pod, and any `unified` file of the
overhead but `memory.oom.group`, is refused with the name of the key.

The `oom_score_adj` of an update is the one exception to "nothing is ignored"
below: it is not applied.  The score of a running process is not set again
(containerd and CRI-O do the same), so a Burstable container whose memory
request is resized keeps the score it was created with.  It is logged at the
debug level.

## Requests that are refused

Nothing that cannot be given is ignored (but the OOM score of an update, see
"In-place resize"): it is answered with a code and a reason.

* a container's `namespace_options` other than its pod's (the host's network
  or IPC namespace in a pod that has its own, a namespace of the container);
* a `recursive_read_only` mount that is not `readonly` with
  `PROPAGATION_PRIVATE` (the runtime must know `rro`: crun does, with
  `mount_setattr`);
* `PortForward` to a port that is not a TCP port;
* a host port of a pod on a CNI configuration with no plugin that has the
  `portMappings` capability (see "CNI");
* an SCTP port published on the host (`host_port` set; an SCTP container
  port that is only declared is accepted, as the kubelet sends every one);
* `PullImage` and `ImageStatus` for a `runtime_handler` the engine does not
  have;
* a hugepage limit that is not 0 where the engine's cgroups have no
  `hugetlb`, and in a sandbox, one that an update of a running container
  changes, and a `hugetlb.*` file of the `unified` map of an update;
* a `unified` file of a sandbox other than `memory.high`, `memory.min`,
  `memory.low` (and `memory.oom.group`, not written), and any of its overhead
  but `memory.oom.group`;
* an ID-mapped mount with uid mappings and no gid mappings (or the reverse),
  or a mapping of length 0;
* a value of an annotation of CRI-O the node allows that is not one, and
  a device of `devices.crio.io` that is not in `[cri] allowed_devices`;
* a checkpoint, or a restore, that `[cri] checkpoint_restore` does not
  allow.

## Confinement

`velarx-cri` confines itself before it serves: no new privileges, no
capability; Landlock lets it reach only the directory of the engine's socket
(connect) and the checkpoint directory (no removal); seccomp is an allow-list
(no `execve`, no new process, no `mount`, sockets of UNIX, IPv4 and IPv6
only; the NRI socket is bound before, and only read for the configuration
of the plugins from `--nri-plugin-config-dir`, when that directory is there
at start).  It reads, for a reload, the directories of its configuration
file, of the mounts file and of the certificates of the streaming server
that are there at start.  A kernel without Landlock does not run it.

The pre-installed NRI plugins (the executable files `NN-name` of
`--nri-plugin-dir`, `/opt/nri/plugins`) are started by a helper that is
forked before the confinement, only when the directory has plugins.  It
reads the list of the directory once, when it starts: its only command is
"start plugin *i* of that list", so a compromised `velarx-cri` cannot make
it run anything else.  A plugin gets one end of a connected socket as its
descriptor 3 and exactly the variables `NRI_PLUGIN_NAME`, `NRI_PLUGIN_IDX`
and `NRI_PLUGIN_SOCKET=3`, `/dev/null` for its standard streams and a
session of its own.  Files must be regular, executable, owned by root and
not writable by group or others, in a directory that is not either; a file
that is not named `NN-name` is an error when `velarx-cri` starts.  The
helper ends with `velarx-cri`, the plugins end with their connection, and
the next `velarx-cri` starts them again and synchronizes them.
