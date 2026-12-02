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

The cgroup driver is the engine's (`[engine] cgroup_manager`, shown by
`crictl runtime-config`; the kubelet's `cgroupDriver` must match).  The
runtime handlers are the default one and the runtimes of the engine's
`[runtimes]`, which is what a Kubernetes RuntimeClass names.

On a host with SELinux enforcing, label `velarx` (and `velarx-cri`)
`container_runtime_exec_t` and `velarx-monitor` `conmon_exec_t`
(`semanage fcontext -a -t conmon_exec_t /usr/bin/velarx-monitor` and
`restorecon`).  Otherwise a container that
opens `/dev/stderr` again (nginx, httpd) is refused and exits at once.

## Under systemd, with a kubelet

`make install` installs `velarx-cri.socket` and `velarx-cri.service` (when
`velarx-cri` was built).  The service requires the engine's socket unit and
ends when the engine can no longer be reached, so the next connection starts
it again.

```
systemctl enable --now velarx-cri.socket
kubelet --container-runtime-endpoint unix:///run/velarx/cri.sock ...
```

* `--sandbox-image IMAGE` is containerd's `sandbox_image`: the infra image
  of every sandbox, pulled when missing, kept by the kubelet's image
  garbage collection (give the name fully qualified).  Without it the infra
  container is the engine's `infra_image`.
* `/var/lib/kubelet/checkpoints` has to exist for checkpoints.
* The pod network is the engine's default (a bridge network) unless
  `--pod-network cni:` is given (below).
* Every container has a session keyring of its own unless `[containers]
  keyring = false`; a node with many pods can hit the key quota.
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
* `node-e2e`: the node conformance suite of Kubernetes, `e2e_node.test` of the
  release of the kubelet, as CRI-O's job `ci-node-crio-conformance` runs it
  (focus `[NodeConformance]`, skip `[Flaky]|[Slow]|[Serial]`): the suite's API
  server and etcd, a kubelet on `velarx-cri` (cgroupfs driver, cgroup root
  `/`, `PodAndContainerStatsFromCRI=true`, a `test-handler` runtime handler as
  CRI-O's job has), a CNI bridge.  The specs skipped, and why:
  `tests/cri/node-e2e-skip.txt`.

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

## CNI

`velarx-cri --pod-network cni:` (or `cni:NAME`) puts the pods on the CNI
configuration of the engine's `[network.cni] conf_dir` (the first one by
file name, or NAME).  The engine runs the plugins as the CNI specification
says (ADD in order with `prevResult`, DEL in reverse with the cached result
of `[network.cni] cache_dir`); `CNI_ARGS` carries the identity of the pod.
Under systemd: `systemctl edit velarx-cri.service`, `ExecStart=` emptied and
set again with the option.

The runtime says `NetworkReady` false until the plugins' `STATUS` says they
are ready (CNI 1.1; an older configuration is ready when it exists).  By
the plugins' capabilities, the plugins get `portMappings`, `dns`, the
sandbox annotations, the bandwidth annotations
(`kubernetes.io/ingress-bandwidth`, `egress-bandwidth`) and the pod CIDR of
`UpdateRuntimeConfig` (`ipRanges`).  A bandwidth that no plugin can apply,
or that is not a positive quantity, refuses the sandbox; a pod CIDR is
refused when the pods are on the engine's own networks.

## exec, attach and port-forward

The RPCs answer with a URL of the streaming server of `velarx-cri`
(`--stream-address`, `127.0.0.1:0` by default, its only TCP listener); a URL
is good once and for a minute.  The streams are SPDY/3.1 or WebSocket.  A
port-forward session idle for `--stream-idle-timeout` seconds (1800; 0:
never) is closed.  Only TCP is forwarded: the engine connects inside the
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
container true after any plugin, and a plugin that breaks one fails the
creation loudly (`InvalidArgument`: `NRI plugin 10-foo: namespaces cannot be
adjusted`).  At a creation the engine checks the answers itself, whatever
the frontend sends it.  The changes of a running container that a plugin
asks for are checked by `velarx-cri`, and the engine changes only CPU,
memory, pids and cpuset of it.  A plugin may update or evict only the
containers of the CRI, by their whole id: not the infra container of a pod,
not a container of another frontend.

| field | rule |
|---|---|
| annotations | allowed, but `run.oci.`, `io.velarx.` and `org.criu.` (also removing them) |
| environment, arguments, I/O priority, scheduler, rlimits, OOM score | allowed |
| CDI devices | allowed; the engine resolves the names with its own trust check, applies them first, and holds what they add (mounts, devices, hooks, an RDT group) to the rules of this table, as what the plugin adds itself |
| RDT groups | allowed; a `closID` is a plain name: not empty, not `.` or `..`, no `/`, no NUL byte, at most 128 bytes, not a file of resctrl (`info`, `tasks`, ...); schemata (also `l3CacheSchema` and `memBwSchema` of a CDI device) are never written to a group that exists (the engine reads the names where `/proc/self/mountinfo` says resctrl is mounted, and refuses schemata for a named group when it cannot read them) or to `/`, even when the pod's own CDI device chose that group; a new group that gets schemata is named for its container (`gold` becomes `gold-<container id>`, judged as a name of resctrl, at most 255 bytes), so two containers created at the same time that ask for `gold` have a group each; the engine removes the groups named for a container when the container is deleted (the OCI runtime removes only a group it named itself), so the classes of service of the node do not run out |
| paths | of mounts, devices and hooks: absolute, with no NUL byte; those of mounts and devices (and the removal of a mount) have no `.` or `..` component, and are also checked where the symbolic links of the root file system (the image, or the directory of `--rootfs`) lead them |
| mounts | `bind` and `tmpfs`; a mount the container has is removed only when no mount or device node is under it (a plugin that removes `/dev` would have `/dev/pts` and the nodes made in the `/dev` of the image, whose links the rules do not follow); a bind (also by its options) of an absolute source; none at, under or over a mount of the image, none under `/proc` or `/sys` unless privileged; none (and no device node) under another mount that can hold links (a bind mount wherever it is, also one at `/dev`, `/dev/pts`, `/proc`, a volume, whatever is at `/dev/shm`; not a fresh `tmpfs`, `proc`, `sysfs`, `devpts`, `mqueue`; one of the container or of the plugin) or at or under `/dev/fd`, `/dev/stdin`, `/dev/stdout`, `/dev/stderr`, `/dev/ptmx`, `/dev/core`; and no mount or device node of the container itself under a mount that a plugin or a CDI device adds and that can hold links (the runtime makes the shallower mount first); at most 4096 mounts and devices in one adjustment |
| OCI hooks | allowed when `[nri] allow_hooks` (default true); with it off, a hook of `hooks.d` is chosen by the annotations, the command and the bind mounts the container had before the plugins, so a plugin neither selects a hook nor silences one, and a plugin may not change the environment, the arguments, the annotations, the mounts or the devices of a container that a hook of `hooks.d` runs for |
| devices | block and character nodes with their numbers; the deny-all rule of the device cgroup stays; its rules cannot be changed |
| resources | CPU, memory, pids, hugepages (with the `hugetlb` controller); cgroup v2 files of `cpu`, `cpuset`, `memory`, `io`, `pids`, `hugetlb`; no `blockio_class` or `rdt_class` |
| sysctls, net devices | only those of the container's own namespaces |
| seccomp | refused unless `[nri] allow_seccomp`; and a profile must remain: none that allows or only logs everything, none with a listener |
| namespaces, the cgroups path | refused |

The paths of mounts and devices are looked up in the root file system before
they are judged: the runtime follows its symbolic links when it makes a mount
or a node, so a link of an adversarial image (`/data` to `/proc`, or to a mount
of the image) cannot take a mount or a device where the rules say none may be.
For an image the links are followed in the layers, which is what the runtime
finds in the root file system when the container is created.  For a container
made of a directory (`--rootfs`) they are followed in the directory itself,
name by name below a descriptor of it (an absolute target restarts at the
directory, a `..` stays in it, at most 40 links, never out of the directory),
and a name the directory does not hold is kept as written; this is exact for
what the directory holds when the plugins are judged, and no more: another
container that shares the directory (or the operator) can make or replace a
link afterwards, before the runtime makes the mounts, and the engine does not
look again (a container cannot do it to itself: the runtime makes the mounts
of the container before its process runs, and a container of an overlay
(`PATH:O`) starts with an empty upper layer, so the links of the directory
below are what is judged).  The links are followed only where the
root file system shows them as the runtime will: the runtime makes the mounts
of the container (`/proc`, `/sys`, `/dev`, the volumes, the bind mounts, the
mounts of the image, those of the plugins and of CDI devices) over the root
file system, so what the image holds under one is hidden.  A walk follows no
link at or under such a place (a link that leads to it is followed, and the
walk stops there): the rest of the path is text, which the rules judge as it
says.  Without this an image with `x` to `/proc/sys`, and below its `/proc` a
link `sys` to `/ok`, would make a plugin's mount at `/x/kernel` look like one
at `/ok/kernel`, where the runtime goes to the real `/proc/sys/kernel`.  A walk
takes at most 4096 links in all (per pass: one for where the links lead the
mounts of the container, one for the paths), and more is refused.  In a
directory of `--rootfs` a walk that comes to a directory of another mount than
the directory's own is refused (the overlay of `PATH:O` does not show what is
mounted under its lower directory, and a mount of the directory is not what an
image holds), unless that is the place of a mount of the container.  The
contents of volumes and of mounts of the container are not looked into.  A path that has a `.` or a
`..` component is refused rather than judged, because the runtime follows the
links on the way before it applies a `..`; a path the links of the image loop
in, one through a link whose target is not UTF-8, one through a file or directory the
engine cannot read and a directory that cannot be opened are refused too.  The links inside a mount of the
container (a volume, a bind mount of a plugin, the links the runtime makes in
`/dev`) cannot be looked up, so nothing is mounted under such a mount.  A hook
is a path of the host, which the image does not hold.  Outside NRI nothing changes:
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
memory, pids, cpuset); a plugin that asks more (hugepages, unified files)
gets the update in `failed`.  `config.toml`:

```toml
[nri]
allow_hooks = true     # OCI hooks that a plugin adds
allow_seccomp = false  # a plugin may replace the seccomp profile (never remove it)
```

## Requests that are refused

Nothing that cannot be given is ignored: it is answered with a code and a
reason.

* a container's `namespace_options` other than its pod's (the host's network
  or IPC namespace in a pod that has its own, a namespace of the container);
* a `recursive_read_only` mount that is not `readonly` with
  `PROPAGATION_PRIVATE` (the runtime must know `rro`: crun does, with
  `mount_setattr`);
* `PortForward` to a port that is not a TCP port;
* `PullImage` for a `runtime_handler` (there is one image store);
* a hugepage limit that is not 0 where the engine's cgroups have no
  `hugetlb`, and in a sandbox or an update of a running container;
* an ID-mapped mount with uid mappings and no gid mappings (or the reverse),
  or a mapping of length 0.

## Confinement

`velarx-cri` confines itself before it serves: no new privileges, no
capability; Landlock lets it reach only the directory of the engine's socket
(connect) and the checkpoint directory (no removal); seccomp is an allow-list
(no `execve`, no new process, no `mount`, sockets of UNIX, IPv4 and IPv6
only; the NRI socket is bound before, and only read for the configuration
of the plugins from `--nri-plugin-config-dir`, when that directory is there
at start).  A kernel without Landlock does not run it.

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
