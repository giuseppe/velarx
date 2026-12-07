---
# SPDX-License-Identifier: Apache-2.0
name: Bug report
about: Something does not work as it should
title: "[bug] "
labels: ["kind/bug"]
---

**`velarx version` output**

```
(paste here)
```

**`velarx info` output**

```
(paste here)
```

**Environment**

- root or rootless:
- distribution and kernel (`uname -a`; velarx needs Linux 6.12 or later):
- OCI runtime and version (`crun --version`):
- the settings of your `config.toml` (`/etc/velarx/config.toml` as root,
  `~/.config/velarx/config.toml` rootless) that are not the defaults:
- how you use velarx: the podman-compatible command line or API, or as the
  container runtime of Kubernetes (`velarx-cri`):

**Kubernetes** (leave this out if you do not use it)

- Kubernetes version and distribution, and the kubelet's
  `--container-runtime-endpoint`:
- the `velarx-cri` command line or unit, and the output of `crictl version`
  and `crictl info`:
- the pod and container spec (the YAML, or the `crictl` JSON) that shows it,
  with the kubelet and `velarx-cri` logs of the time:
- if it works with CRI-O or containerd, which one and which version:

**Steps to reproduce**

1.
2.

**What happened**

**What you expected**

Before you file: search the open issues and try the latest release, velarx 0.x has no
compatibility between versions.
