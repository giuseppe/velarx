// SPDX-License-Identifier: Apache-2.0
//! The containers being made, and those made for a `CreateContainer` that
//! ended before it was answered (the kubelet's deadline): the retry of the
//! same request gets that container, so that a create slower than the
//! deadline succeeds in the end.  One nobody asks for again is removed.  In
//! memory only: after a restart of the frontend such a container is one of
//! the engine like any other.

use super::runtime::Then;
use crate::api::*;
use crate::meta;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tonic::{Response, Status};
use velarx_base::sync::Locked;
use velarx_proto::workload::ContainerRecord;

/// How long a container made for a request that ended waits for the retry,
/// from when it is made or the first request that waited for it then ended
/// (CRI-O keeps one for one to two minutes): the kubelet syncs the pod again
/// some 10 seconds after the error.
const KEPT: Duration = Duration::from_secs(120);

/// The annotation of the kubelet with the path of the termination message in
/// the container.
const TERMINATION_MESSAGE_PATH: &str = "io.kubernetes.container.terminationMessagePath";

/// The sandbox, the name and the attempt of a container.
type Key = (String, String, u32);

/// One create: its task and the requests that wait for it share this.
pub(crate) struct Creation {
    key: Key,
    asked: Asked,
    pub(super) then: Then,
    /// The answer, once there is one; its receivers are the requests that
    /// wait for it
    made: watch::Sender<Option<Result<String, Status>>>,
    fate: watch::Sender<Fate>,
}

#[derive(Clone, Copy, PartialEq)]
enum Fate {
    /// Its container waits for a retry
    Kept,
    /// No retry comes for it: its container goes when no request waits
    Superseded,
    /// Its task removes the container
    Removed,
    /// Its task ended
    Over,
}

/// A request that waits for the answer of a creation, until it is dropped.
pub(crate) struct Waiting {
    creation: Arc<Creation>,
    made: watch::Receiver<Option<Result<String, Status>>>,
}

pub(crate) enum Admitted {
    /// The same request came before: this one waits for its answer
    Again(Waiting),
    /// The container is to be made
    First(Arc<Creation>, Waiting),
}

#[derive(Default)]
struct Table {
    /// The creations whose container no request was told of yet
    creations: HashMap<Key, Arc<Creation>>,
    /// Those whose container is being removed
    removing: Vec<Arc<Creation>>,
}

#[derive(Default)]
pub(crate) struct Creations(Mutex<Table>);

/// What a request asks for, without what the kubelet makes anew each time it
/// asks for the same container: the host file of the termination message has
/// a random name, and what it reads from a Go map or set comes in any order.
/// The labels and annotations of the pod may change too (a CNI plugin writes
/// some once the sandbox runs); a create takes those the sandbox was made
/// with, not the request's.
struct Asked {
    request: CreateContainerRequest,
    mounts: Vec<Mount>,
}

impl Asked {
    fn of(r: &CreateContainerRequest) -> Asked {
        let mut request = r.clone();
        let mut mounts = Vec::new();
        if let Some(c) = &mut request.config {
            // (stable: of two of one name or path, the last still wins)
            c.envs.sort_by(|a, b| a.key.cmp(&b.key));
            c.devices
                .sort_by(|a, b| a.container_path.cmp(&b.container_path));
            c.cdi_devices.sort_by(|a, b| a.name.cmp(&b.name));
            mounts = std::mem::take(&mut c.mounts);
            if let Some(path) = c.annotations.get(TERMINATION_MESSAGE_PATH) {
                for m in mounts.iter_mut().filter(|m| m.container_path == *path) {
                    m.host_path.clear();
                }
            }
            let security = c.linux.as_mut().and_then(|l| l.security_context.as_mut());
            if let Some(s) = security {
                s.supplemental_groups.sort_unstable();
            }
        }
        if let Some(sandbox) = &mut request.sandbox_config {
            sandbox.labels.clear();
            sandbox.annotations.clear();
            let linux = sandbox.linux.as_mut();
            if let Some(s) = linux.and_then(|l| l.security_context.as_mut()) {
                s.supplemental_groups.sort_unstable();
            }
        }
        Asked { request, mounts }
    }

    fn same(&self, other: &Asked) -> bool {
        self.request == other.request && same_mounts(&self.mounts, &other.mounts)
    }
}

/// Whether the mounts are the same: in any order, but for those at or below
/// the target of another, where the later one hides or is on the first.
fn same_mounts(a: &[Mount], b: &[Mount]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut left: Vec<usize> = (0..b.len()).collect();
    let mut places = Vec::with_capacity(a.len());
    for m in a {
        let Some(at) = left.iter().position(|&i| b[i] == *m) else {
            return false;
        };
        places.push(left.remove(at));
    }
    let nested = |x: &Mount, y: &Mount| {
        let (x, y) = (Path::new(&x.container_path), Path::new(&y.container_path));
        x.starts_with(y) || y.starts_with(x)
    };
    (0..a.len()).all(|j| (0..j).all(|i| places[i] < places[j] || !nested(&a[i], &a[j])))
}

impl Table {
    fn has(&self, creation: &Arc<Creation>) -> bool {
        self.creations
            .get(&creation.key)
            .is_some_and(|c| Arc::ptr_eq(c, creation))
    }

    /// The container of `creation` is given to no request any more: its task
    /// removes it.
    fn remove(&mut self, creation: &Arc<Creation>) {
        self.creations.remove(&creation.key);
        self.removing.push(creation.clone());
        creation.fate.send_replace(Fate::Removed);
    }

    /// No retry comes for the creations whose key is `of`: their containers
    /// are removed, or will be when they are made.
    fn supersede(&mut self, of: impl Fn(&Key) -> bool) {
        let old: Vec<_> = self
            .creations
            .values()
            .filter(|c| of(&c.key))
            .cloned()
            .collect();
        for c in old {
            if c.unclaimed() {
                self.remove(&c);
            } else {
                c.fate.send_replace(Fate::Superseded);
            }
        }
    }
}

impl Creation {
    /// Whether the container is made and no request waits for it.
    fn unclaimed(&self) -> bool {
        self.made.receiver_count() == 0 && self.made.borrow().is_some()
    }
}

impl Creations {
    /// The creation that `request`, in the sandbox `pod`, starts or waits
    /// for.  One of the same name and attempt that asks for something else
    /// is refused while the first is made or answered, and then replaces it.
    /// The containers it replaces, those of the attempts before it too, are
    /// gone after [`Creations::replaced`].
    pub(super) fn admit(
        &self,
        pod: &str,
        request: &CreateContainerRequest,
        then: &Then,
    ) -> Result<Admitted, Status> {
        let md = request.config.as_ref().and_then(|c| c.metadata.as_ref());
        let (name, attempt) = md.map_or_else(Default::default, |m| (m.name.clone(), m.attempt));
        let key = (pod.to_string(), name, attempt);
        let asked = Asked::of(request);
        let mut table = self.0.locked();
        if let Some(c) = table.creations.get(&key) {
            if c.then == *then && c.asked.same(&asked) {
                return Ok(Admitted::Again(Waiting::on(c)));
            }
            if !c.unclaimed() {
                return Err(Status::already_exists(format!(
                    "the container {} (attempt {attempt}) is being made for another request",
                    key.1
                )));
            }
        }
        // (the kubelet never goes back to an attempt)
        table.supersede(|k| k.0 == key.0 && k.1 == key.1 && k.2 <= key.2);
        let creation = Arc::new(Creation {
            key: key.clone(),
            asked,
            then: then.clone(),
            made: watch::Sender::new(None),
            fate: watch::Sender::new(Fate::Kept),
        });
        table.creations.insert(key, creation.clone());
        Ok(Admitted::First(creation.clone(), Waiting::on(&creation)))
    }

    /// The sandbox `pod` is about to be removed: the containers that wait
    /// for a retry are removed first.
    pub(super) async fn sandbox_goes(&self, pod: &str) {
        self.0.locked().supersede(|k| k.0 == pod);
        self.removed(|k| k.0 == pod).await;
    }

    /// Wait for the end of the removals that `creation` waits for: of its
    /// container's name, in its sandbox.
    pub(super) async fn replaced(&self, creation: &Creation) {
        let key = &creation.key;
        self.removed(|k| k.0 == key.0 && k.1 == key.1).await;
    }

    /// Wait for the end of the removals in progress whose key is `of`.
    async fn removed(&self, of: impl Fn(&Key) -> bool) {
        let removing: Vec<_> = {
            let table = self.0.locked();
            let of = table.removing.iter().filter(|c| of(&c.key));
            of.cloned().collect()
        };
        for c in removing {
            let _ = c.fate.subscribe().wait_for(|f| *f == Fate::Over).await;
        }
    }

    /// The creation ended: who waits for it is told, and a failure is not
    /// kept.
    pub(super) fn ended(&self, creation: &Arc<Creation>, made: Result<String, Status>) {
        let mut table = self.0.locked();
        if made.is_err() && table.has(creation) {
            table.creations.remove(&creation.key);
        }
        creation.made.send_replace(Some(made));
    }

    /// Wait until a request was told of the container of `creation`
    /// (`false`), or none can be: nobody asked for it for [`KEPT`], or it was
    /// superseded.  It is the caller's to remove then, and not shown
    /// meanwhile.
    pub(super) async fn unclaimed(&self, creation: &Arc<Creation>) -> bool {
        loop {
            creation.made.closed().await;
            let mut fate = creation.fate.subscribe();
            if self.0.locked().has(creation) {
                tokio::select! {
                    () = tokio::time::sleep(KEPT) => {}
                    _ = fate.wait_for(|f| *f != Fate::Kept) => {}
                }
            }
            let mut table = self.0.locked();
            if !table.has(creation) {
                return *creation.fate.borrow() == Fate::Removed;
            }
            if creation.unclaimed() {
                table.remove(creation);
                return true;
            }
        }
    }

    /// The container of `waiting` is gone from the engine: it is given to
    /// no request.
    pub(super) fn lost(&self, waiting: Waiting) {
        let mut table = self.0.locked();
        if table.has(&waiting.creation) {
            table.remove(&waiting.creation);
        }
    }

    /// The answer `waiting` waits for.  Dropped before, it takes nothing.
    pub(super) async fn answer(
        &self,
        mut waiting: Waiting,
    ) -> Result<Response<CreateContainerResponse>, Status> {
        let made = waiting.made.wait_for(Option::is_some).await;
        let made = made.map_or(None, |m| m.clone());
        let container_id = made.unwrap_or_else(|| Err(not_made()))?;
        let mut table = self.0.locked();
        if table.has(&waiting.creation) {
            table.creations.remove(&waiting.creation.key);
        }
        Ok(Response::new(CreateContainerResponse { container_id }))
    }

    /// Whether `c` is made for a request that ended and no other waits for
    /// it, or is being removed: it is not shown.  The kubelet would ask for
    /// the next attempt where it sees this one, and never for this one again.
    pub(super) fn withheld(&self, c: &ContainerRecord) -> bool {
        let table = self.0.locked();
        let is_of = |creation: &Creation| match &*creation.made.borrow() {
            Some(Ok(id)) => *id == c.id,
            // (its id is not known yet; one that ran is another)
            _ => c.started_ns == 0,
        };
        if table.removing.iter().any(|r| is_of(r)) {
            return true;
        }
        if table.creations.is_empty() {
            return false;
        }
        let Ok((m, _)) = meta::decode::<meta::ContainerMeta>(&c.labels) else {
            return false;
        };
        table
            .creations
            .get(&(c.pod_id.clone(), m.name, m.attempt))
            .is_some_and(|creation| creation.made.receiver_count() == 0 && is_of(creation))
    }
}

fn not_made() -> Status {
    Status::internal("velarx: the container was not made")
}

/// The task of a creation, until it ends: whoever waits for it is told then,
/// also when it panics.
pub(super) struct Task {
    pub(super) creations: Arc<Creations>,
    pub(super) creation: Arc<Creation>,
}

impl Drop for Task {
    fn drop(&mut self) {
        let mut table = self.creations.0.locked();
        if table.has(&self.creation) {
            table.creations.remove(&self.creation.key);
        }
        table.removing.retain(|c| !Arc::ptr_eq(c, &self.creation));
        self.creation.made.send_if_modified(|made| {
            let untold = made.is_none();
            made.get_or_insert_with(|| Err(not_made()));
            untold
        });
        self.creation.fate.send_replace(Fate::Over);
    }
}

impl Waiting {
    fn on(creation: &Arc<Creation>) -> Waiting {
        Waiting {
            creation: creation.clone(),
            made: creation.made.subscribe(),
        }
    }

    /// The container, when it is made already.
    pub(super) fn made(&self) -> Option<String> {
        self.made.borrow().as_ref()?.as_ref().ok().cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(log: &str, envs: &[(&str, &str)]) -> CreateContainerRequest {
        CreateContainerRequest {
            pod_sandbox_id: "p".into(),
            config: Some(ContainerConfig {
                envs: envs
                    .iter()
                    .map(|(k, v)| KeyValue {
                        key: (*k).into(),
                        value: v.as_bytes().to_vec(),
                    })
                    .collect(),
                mounts: vec![mount("/dev/termination-log", log), mount("/data", "/a")],
                annotations: [(
                    TERMINATION_MESSAGE_PATH.to_string(),
                    "/dev/termination-log".to_string(),
                )]
                .into(),
                ..Default::default()
            }),
            sandbox_config: None,
        }
    }

    fn mount(target: &str, source: &str) -> Mount {
        Mount {
            container_path: target.into(),
            host_path: source.into(),
            ..Default::default()
        }
    }

    fn same(a: &CreateContainerRequest, b: &CreateContainerRequest) -> bool {
        Asked::of(a).same(&Asked::of(b))
    }

    #[test]
    fn the_same_request_of_the_kubelet_is_the_same() {
        let first = request("/1", &[("A", "1"), ("B", "2")]);
        let mut again = request("/2", &[("B", "2"), ("A", "1")]);
        assert!(same(&first, &again));
        // (another host path of any other mount is another request)
        again.config.as_mut().unwrap().mounts[1].host_path = "/b".into();
        assert!(!same(&first, &again));
        assert!(!same(&first, &request("/1", &[("A", "1"), ("B", "3")])));
        // the last value of a variable is the one that counts
        let twice = request("/1", &[("A", "1"), ("A", "2")]);
        assert!(!same(&twice, &request("/1", &[("A", "2"), ("A", "1")])));
    }

    #[test]
    fn the_labels_and_annotations_of_the_pod_are_no_difference() {
        let of = |log_directory: &str, address: &str| CreateContainerRequest {
            sandbox_config: Some(PodSandboxConfig {
                log_directory: log_directory.into(),
                labels: [("l".to_string(), address.to_string())].into(),
                annotations: [("cni/podIP".to_string(), address.to_string())].into(),
                ..Default::default()
            }),
            ..request("/1", &[])
        };
        assert!(same(&of("/logs", ""), &of("/logs", "10.0.0.2")));
        assert!(!same(&of("/logs", ""), &of("/other", "")));
    }

    /// The devices, their CDI names and their mounts come by resource, and
    /// the groups of the volumes, in the order of a Go map or set.
    #[test]
    fn the_order_of_the_devices_and_the_groups_is_no_difference() {
        let of = |rdma_first: bool| {
            let mut r = request("/1", &[]);
            let c = r.config.as_mut().unwrap();
            let device = |path: &str| Device {
                container_path: path.into(),
                host_path: path.into(),
                permissions: "rw".into(),
            };
            c.devices = vec![device("/dev/gpu0"), device("/dev/rdma0")];
            let cdi = |name: &str| CdiDevice { name: name.into() };
            c.cdi_devices = vec![cdi("v/gpu=0"), cdi("v/rdma=0")];
            c.mounts.push(mount("/usr/lib/gpu", "/gpu"));
            let context = LinuxContainerSecurityContext {
                supplemental_groups: vec![5, 6],
                ..Default::default()
            };
            c.linux = Some(LinuxContainerConfig {
                security_context: Some(context),
                ..Default::default()
            });
            if rdma_first {
                c.devices.reverse();
                c.cdi_devices.reverse();
                c.mounts.reverse();
                let linux = c.linux.as_mut().unwrap();
                let context = linux.security_context.as_mut().unwrap();
                context.supplemental_groups.reverse();
            }
            r
        };
        assert!(same(&of(false), &of(true)));
        let mut fewer = of(true);
        fewer.config.as_mut().unwrap().devices.pop();
        assert!(!same(&of(false), &fewer));
    }

    #[test]
    fn the_order_of_mounts_counts_where_one_is_below_another() {
        let (a, below, other) = (mount("/a", "1"), mount("/a/b/", "2"), mount("/ab", "3"));
        let first = [a.clone(), below.clone(), other.clone()];
        assert!(same_mounts(
            &first,
            &[other.clone(), a.clone(), below.clone()]
        ));
        assert!(!same_mounts(&first, &[other.clone(), below, a.clone()]));
        assert!(!same_mounts(&first, &[a.clone(), a.clone(), other]));
        let over = mount("/a", "4");
        assert!(!same_mounts(&[a.clone(), over.clone()], &[over, a]));
    }
}
