// SPDX-License-Identifier: Apache-2.0
//! Where the holder of the rootless network namespace (see
//! `velarx_netkernel::rootless_netns`) goes: in a scope of its own, or in
//! the cgroup of the caller for a container that makes no cgroup.
tokio::task_local! {
    /// The holder that a future of [`in_caller_cgroup`] starts stays in the
    /// cgroup of the caller.
    static IN_CALLER_CGROUP: bool;
}

/// Run `f`, the network setup of a container; when `caller`, a holder it
/// starts stays in the cgroup of the caller (`--cgroups=disabled`: nothing
/// is made in the cgroups and no manager is asked for it).
pub async fn in_caller_cgroup<F: std::future::Future>(caller: bool, f: F) -> F::Output {
    IN_CALLER_CGROUP.scope(caller, f).await
}

/// Where a holder that is started outside [`in_caller_cgroup`] goes (a
/// setup of a container's networks that no start wraps): in the caller's
/// cgroup when the containers make none by default (`[containers] cgroups
/// = "disabled"` of the configuration).
static DEFAULT_IN_CALLER_CGROUP: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Start the holders that are not started for a container in the caller's
/// cgroup (`yes`), or in a scope of their own.
pub fn set_default_in_caller_cgroup(yes: bool) {
    DEFAULT_IN_CALLER_CGROUP.store(yes, std::sync::atomic::Ordering::Relaxed);
}

/// Whether the holder started now gets a scope of its own: not for a
/// container that makes no cgroup ([`in_caller_cgroup`]), nor, outside the
/// start of a container, when containers make none by default.
pub fn wants_own_scope() -> bool {
    !IN_CALLER_CGROUP
        .try_with(|c| *c)
        .unwrap_or_else(|_| DEFAULT_IN_CALLER_CGROUP.load(std::sync::atomic::Ordering::Relaxed))
}
