// SPDX-License-Identifier: Apache-2.0
//! `runtime.v1.RuntimeService`.

use super::convert::*;
use super::creation::{Admitted, Creations, Task};
use super::{once, status, Cri, Stream, CRI_API_VERSION, KUBE_RUNTIME_API};
use crate::api::*;
use crate::engine::{found, Engine, EngineError, Followed};
use crate::meta;
use crate::stream::Session;
use std::collections::HashMap;
use tonic::{Request, Response, Status};
use velarx_base::sync::Locked;
use velarx_proto::engine::UpdateSpec;
use velarx_proto::workload::RunState;

/// The hold on the NRI plugins that keeps one from joining halfway through
/// a call, when there are plugins.
async fn hold(
    nri: &Option<std::sync::Arc<crate::nri::Nri>>,
) -> Option<crate::nri::adaptation::Held> {
    match nri {
        Some(n) => Some(n.adaptation.hold().await),
        None => None,
    }
}

/// The containers a `StopPodSandbox` finds running are killed, as
/// containerd does (it stops them with no grace period): the kubelet stops
/// each container with its own grace period first, and a caller with a
/// short deadline (kubeadm reset's `crictl stopp`) gets its answer within it.
const STOP_POD_TIMEOUT: u32 = 0;

/// The annotations, of a container or of its pod, that ask for the seccomp
/// notifier: CRI-O's, and the one its documents of the first versions use.
const NOTIFIER_ANNOTATIONS: [&str; 2] = [
    "io.kubernetes.cri-o.seccompNotifierAction",
    "seccomp-notifier-action.crio.io",
];

/// The notifier annotation `annotations` has, and its value.
fn notifier_in(
    annotations: &std::collections::HashMap<String, String>,
) -> Option<(&'static str, &String)> {
    NOTIFIER_ANNOTATIONS
        .iter()
        .find_map(|k| annotations.get(*k).map(|v| (*k, v)))
}

/// The annotation, of a container or of its pod, that names the RDT class
/// of the container: a group of the resctrl file system.
const RDT_ANNOTATION: &str = "io.kubernetes.cri.rdt-class";

/// How the stats of containers are asked of the engine.
#[derive(Clone, Copy)]
enum Each {
    /// By name: an error of one is the answer (`ContainerStats`)
    Named,
    /// Of what runs, as containerd and CRI-O list them: a container that
    /// ended or went away since the list, or that cannot be sampled, is left
    /// out, not the others with it
    BestEffort,
}

/// The error of a creation with the plugins of NRI: a plugin that is needed
/// and is not there is a precondition, a refusal of the engine is its own.
fn create_status(e: crate::nri::create::CreateError) -> Status {
    use crate::nri::create::CreateError as C;
    match e {
        C::Plugins(crate::nri::Failure::Missing(m)) => {
            Status::failed_precondition(crate::nri::Failure::Missing(m).to_string())
        }
        C::Plugins(f) => Status::internal(f.to_string()),
        C::Engine(e) => status(e),
        C::Meta(e) => e.into(),
    }
}

/// The CRI event an event of the engine is, by the action the engine
/// reports (`died`, for a container that ended); none for the others.
fn event_type(action: &str, pod_event: bool) -> Option<ContainerEventType> {
    Some(match action {
        "create" => ContainerEventType::ContainerCreatedEvent,
        "start" => ContainerEventType::ContainerStartedEvent,
        "died" if !pod_event => ContainerEventType::ContainerStoppedEvent,
        "stop" if pod_event => ContainerEventType::ContainerStoppedEvent,
        "remove" => ContainerEventType::ContainerDeletedEvent,
        _ => return None,
    })
}

/// The event of the CRI that an event of the engine is, `None` when it is
/// not one (or has no kind the CRI knows); `sandboxes` are the pods the CRI
/// made.  An engine that cannot answer is an error: the event is not dropped.
async fn relayed<E: Engine>(
    engine: &E,
    creations: &Creations,
    sandboxes: &mut std::collections::HashSet<String>,
    ev: crate::engine::EngineEvent,
) -> Result<Option<ContainerEventResponse>, Status> {
    let pod_event = ev.object == "pod";
    let Some(kind) = event_type(&ev.action, pod_event) else {
        return Ok(None);
    };
    if pod_event {
        // the sandbox is the pod: its events have its id
        let pod = found(engine.pod_inspect(&ev.container_id).await).map_err(status)?;
        match &pod {
            Some(p) if meta::is_kind(&p.spec.labels, "sandbox") => {
                sandboxes.insert(p.id.clone());
            }
            _ if sandboxes.contains(&ev.container_id) => {}
            _ => return Ok(None),
        }
        if kind == ContainerEventType::ContainerDeletedEvent {
            sandboxes.remove(&ev.container_id);
        }
        return Ok(Some(ContainerEventResponse {
            container_id: ev.container_id,
            container_event_type: kind as i32,
            created_at: ev.time_ns,
            pod_sandbox_status: pod.as_ref().map(sandbox_status_of).transpose()?,
            containers_statuses: Vec::new(),
        }));
    }
    if !meta::is_kind(&ev.attributes, "container") {
        return Ok(None);
    }
    let pod = if ev.pod_id.is_empty() {
        None
    } else {
        found(engine.pod_inspect(&ev.pod_id).await).map_err(status)?
    };
    let container = found(engine.container_inspect(&ev.container_id).await).map_err(status)?;
    if container.as_ref().is_some_and(|c| creations.withheld(c)) {
        return Ok(None);
    }
    let statuses = container
        .iter()
        .map(container_status_of)
        .collect::<Result<_, _>>()?;
    Ok(Some(ContainerEventResponse {
        container_id: ev.container_id,
        container_event_type: kind as i32,
        created_at: ev.time_ns,
        pod_sandbox_status: pod.as_ref().map(sandbox_status_of).transpose()?,
        containers_statuses: statuses,
    }))
}

/// The network and IPC namespaces of a container are those of its pod: it
/// cannot have the host's where the pod has none, nor namespaces of its own.
/// What it asks for must be what the pod has, else the request is refused
/// (not ignored). (Its user namespace is its pod's, whatever the mappings
/// that the kubelet repeats in its options.)
fn check_namespaces_of_member(
    cfg: &ContainerConfig,
    pod: &velarx_proto::workload::PodRecord,
) -> Result<(), Status> {
    let Some(ns) = cfg
        .linux
        .as_ref()
        .and_then(|l| l.security_context.as_ref())
        .and_then(|s| s.namespace_options.as_ref())
    else {
        return Ok(());
    };
    for (kind, mode, host) in [
        ("network", ns.network, pod.host_network),
        ("IPC", ns.ipc, pod.host_ipc),
    ] {
        match NamespaceMode::try_from(mode) {
            Ok(NamespaceMode::Pod) => {}
            Ok(NamespaceMode::Node) if host => {}
            Ok(NamespaceMode::Node) => {
                return Err(Status::invalid_argument(format!(
                    "the container asks for the host's {kind} namespace and its pod has its own"
                )))
            }
            Ok(NamespaceMode::Container) => {
                return Err(Status::unimplemented(format!(
                    "velarx: a container with a {kind} namespace of its own in a pod is not supported by the engine"
                )))
            }
            _ => {
                return Err(Status::invalid_argument(format!(
                    "the {kind} namespace mode {mode} is not one of a container"
                )))
            }
        }
    }
    Ok(())
}

/// The path of the checkpoint archive an image of a container config is, when
/// it is one: no name of an image starts with `/`.
fn archive_of(image: &ImageSpec) -> Option<String> {
    let name = if image.user_specified_image.is_empty() {
        &image.image
    } else {
        &image.user_specified_image
    };
    name.starts_with('/').then(|| name.clone())
}

/// A container config that restores the container `was` checkpointed:
/// what the processes it brings back are told they run with (the image,
/// the command and arguments, the working directory, the environment and
/// the user) is the config's, as it was; the rest (mounts, resources, the
/// security context...) is the request's.
fn check_restored_config(
    name: &str,
    cc: &ContainerConfig,
    was: &meta::ContainerMeta,
) -> Result<(), Status> {
    let image = cc.image.clone().unwrap_or_default();
    let image = if image.user_specified_image.is_empty() {
        image.image
    } else {
        image.user_specified_image
    };
    for (what, ok) in [
        ("image", image == was.image),
        ("command", cc.command == was.command),
        ("args", cc.args == was.args),
        ("working directory", cc.working_dir == was.working_dir),
        ("environment", env_digest(cc) == was.env_digest),
        ("user", user_of(cc)? == was.user),
    ] {
        if !ok {
            return Err(Status::invalid_argument(format!(
                "the {what} of the container {name} is not the one it was checkpointed with"
            )));
        }
    }
    Ok(())
}

/// What a create does with the container it made, in its task.
#[derive(Clone, PartialEq)]
pub(super) enum Then {
    /// Initialize it (in a sandbox with no infra container)
    Init,
    /// Stage the restore of the archive of the directory, file (it is
    /// made at its start)
    Stage(String, String),
    /// Stage the restore of the archive the checkpoint image of this id
    /// holds
    StageImage(String),
}

/// The annotations of an image that say it is a checkpoint image, the
/// container's name: CRI-O's (checkpointctl's) and the one of the
/// Kubernetes documents (`buildah config --annotation`).
const CHECKPOINT_IMAGE_ANNOTATIONS: [&str; 2] = [
    "org.criu.checkpoint.container.name",
    "io.kubernetes.cri-o.annotations.checkpoint.name",
];

/// Where the checkpoint of a restore is.
enum Restore {
    /// The absolute path of an archive
    Archive(String),
    /// The id of a checkpoint image
    Image(String),
}

/// A container as the plugins of NRI see it, in its sandbox.
type Seen = Option<(velarx_nri_proto::PodSandbox, velarx_nri_proto::Container)>;

/// Remove the container `id`, made for a caller that does not get it: the
/// plugins that saw it made are told it goes, as `made` when it went before
/// (with its sandbox or its image) and nobody told them.  One that is not
/// removed is told of by the removal that follows, not twice.
async fn discard<E: Engine>(
    engine: &E,
    nri: &Option<std::sync::Arc<crate::nri::Nri>>,
    id: &str,
    made: Seen,
) {
    let _held = hold(nri).await;
    let known = nri.as_ref().and_then(|n| n.known(id));
    let seen = match nri {
        Some(n) => n.view_container(engine, id).await.or(made),
        None => None,
    };
    let removed = engine.container_remove(id).await;
    match removed {
        // (nothing known: who removed it told them)
        Err(EngineError::NotFound(_)) if known.is_none() => {}
        Ok(()) | Err(EngineError::NotFound(_)) => {
            if let Some(n) = nri {
                n.container_removed(engine, id, known, seen).await;
            }
        }
        Err(r) => tracing::warn!("The container {id} is not removed: {r}"),
    }
}

/// Stop and remove the sandbox `id` that was made for a request that ended
/// before it was told of it, and tell the plugins of NRI as
/// `StopPodSandbox` and `RemovePodSandbox` do.
async fn discard_sandbox<E: Engine>(
    engine: &E,
    nri: &Option<std::sync::Arc<crate::nri::Nri>>,
    id: &str,
) {
    let _held = hold(nri).await;
    match engine.pod_stop(id, STOP_POD_TIMEOUT).await {
        Ok(()) => {
            if let Some(n) = nri {
                n.pod_stopped(engine, id).await;
            }
        }
        Err(e) => tracing::warn!("The sandbox {id} is not stopped: {e}"),
    }
    let seen = match nri {
        Some(n) => n.view_pod(engine, id).await,
        None => None,
    };
    match engine.pod_remove(id).await {
        Ok(()) => {
            if let Some(n) = nri {
                n.pod_removed(id, seen).await;
            }
        }
        Err(e) => tracing::warn!("The sandbox {id} is not removed: {e}"),
    }
}

impl<E: Engine> Cri<E> {
    /// Create the container of `r`; with `initialize`, and in a sandbox with
    /// no infra container, it is made in the OCI runtime too.
    async fn create_in_sandbox(
        &self,
        r: &CreateContainerRequest,
        then: Then,
    ) -> Result<Response<CreateContainerResponse>, Status> {
        let cfg = r
            .config
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("no container config"))?;
        // (an image that is the path of an archive, or a checkpoint image: a
        // checkpoint to restore)
        if let Some(archive) = cfg.image.as_ref().and_then(archive_of) {
            self.may_checkpoint(true)?;
            return Box::pin(self.create_from_archive(r, cfg, Restore::Archive(archive))).await;
        }
        // (looked for only when restores are on, as CRI-O: otherwise it is an
        // image as any other)
        if matches!(then, Then::Init) && self.may_checkpoint(true).is_ok() {
            if let Some(image) = self.checkpoint_image_of(cfg).await? {
                return Box::pin(self.create_from_archive(r, cfg, Restore::Image(image))).await;
            }
        }
        let (pod, sm) = self.sandbox_meta(&r.pod_sandbox_id).await?;
        // (a sandbox that was stopped is never used again)
        if !sandbox_ready(&pod) {
            return Err(Status::failed_precondition(format!(
                "the sandbox {} is not ready",
                pod.id
            )));
        }
        let log_dir = r
            .sandbox_config
            .as_ref()
            .map(|s| s.log_directory.clone())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| sm.log_directory.clone());
        check_namespaces_of_member(cfg, &pod)?;
        let huge = cfg
            .linux
            .as_ref()
            .and_then(|l| l.resources.as_ref())
            .is_some_and(|r| !r.hugepage_limits.is_empty());
        let hugetlb = huge && self.has_controller("hugetlb").await?;
        let settings = self.settings();
        let (mut spec, _) = container_create_of(
            &pod.id,
            cfg,
            &log_dir,
            &sm.name,
            &sm,
            hugetlb,
            &settings.default_capabilities,
        )?;
        // (a restore is of an image that is all there, as before)
        if matches!(then, Then::Init) {
            spec.lazy = self.lazy;
        }
        keep_labels_of_spc(&mut spec, cfg, r.sandbox_config.as_ref());
        // (the annotation of the container, else of its pod)
        let class_of = |key: &str| {
            cfg.annotations
                .get(key)
                .or_else(|| sm.annotations.get(key))
                .filter(|c| !c.is_empty())
        };
        if let Some(class) = class_of(crate::blockio::ANNOTATION) {
            let limits = spec.resources.get_or_insert_with(Default::default);
            self.blockio_classes
                .apply(class, limits)
                .map_err(|why| {
                    if self.blockio_classes.is_empty() {
                        Status::unimplemented(format!(
                            "velarx: the annotation {}: {why} (the node has no block IO classes: --blockio-config)",
                            crate::blockio::ANNOTATION
                        ))
                    } else {
                        Status::invalid_argument(why)
                    }
                })?;
        }
        let allowed = self
            .allowed_annotations_of(&sm.runtime_handler, &sm.annotations)
            .await?;
        let ctr_name = cfg
            .metadata
            .as_ref()
            .map(|m| m.name.as_str())
            .unwrap_or_default();
        self.tune_cpus_of(&mut spec, ctr_name, &pod, &sm, &allowed)
            .await?;
        // (only a class the node names: the name is written in the path of a
        // group of resctrl, so no request makes it)
        spec.rdt_class = class_of(RDT_ANNOTATION).cloned();
        if let Some(class) = &spec.rdt_class {
            if !self.rdt_classes.contains(class) {
                return Err(Status::permission_denied(format!(
                    "velarx: the RDT class {class:?} is not one the node allows (--rdt-class, which names the groups of resctrl pods may join; {})",
                    if self.rdt_classes.is_empty() {
                        "there are none".to_string()
                    } else {
                        self.rdt_classes.join(", ")
                    }
                )));
            }
        }
        // (the notifier: CRI-O's annotation, of the container or its pod;
        // empty is the value that only logs.  As in CRI-O, a pod gets it only
        // when its runtime handler allows the annotation)
        let sm_annotations: std::collections::HashMap<String, String> =
            sm.annotations.clone().into_iter().collect();
        if let Some((key, action)) =
            notifier_in(&cfg.annotations).or_else(|| notifier_in(&sm_annotations))
        {
            if !allowed.iter().any(|p| velarx_wire::parse::fnmatch(p, key)) {
                return Err(Status::permission_denied(format!(
                    "velarx: the annotation {key} is not allowed: the runtime handler's allowed_annotations in [runtimes], or --allowed-annotation, must list it"
                )));
            }
            spec.annotations.insert(
                velarx_proto::request::SECCOMP_NOTIFIER_ACTION.to_string(),
                action.clone(),
            );
        }
        if pod.host_network && settings.hostnetwork_disable_selinux {
            spec.security_opts.retain(|o| !o.starts_with("label="));
            spec.security_opts.push("label=disable".into());
        }
        super::crio::apply(
            &super::crio::PodAnnotations {
                annotations: &sm.annotations,
                allowed: &allowed,
            },
            ctr_name,
            &settings.allowed_devices,
            &mut spec,
        )?;
        // (the node's devices and mounts, after what the request has at the
        // same paths)
        let (uid, gid) = device_owner_of(cfg)?;
        for d in &settings.additional_devices {
            push_device(
                &mut spec.devices,
                velarx_proto::request::DeviceMapping {
                    uid,
                    gid,
                    ..d.clone()
                },
            );
        }
        for m in &mut spec.bind_mounts {
            let source = m.source.trim_end_matches('/');
            m.create_absent = !self
                .absent_mount_sources_to_reject
                .iter()
                .any(|r| r == source);
        }
        // (recorded, so that the status gives the kubelet its own mounts only)
        let mut node_mounts = Vec::new();
        for m in &settings.default_mounts {
            if !spec.bind_mounts.iter().any(|b| b.target == m.destination) {
                spec.bind_mounts
                    .push(velarx_proto::request::BindMountRequest {
                        source: m.source.clone(),
                        target: m.destination.clone(),
                        options: vec!["ro".into()],
                        create_absent: false,
                    });
                node_mounts.push(m.destination.clone());
            }
        }
        if !node_mounts.is_empty() {
            let (mut cm, user): (meta::ContainerMeta, _) =
                meta::decode(&spec.labels).map_err(|e| Status::internal(e.to_string()))?;
            cm.node_mounts = node_mounts;
            spec.labels = meta::encode("container", &cm, &user)
                .map_err(|e| Status::internal(e.to_string()))?;
        }
        for (k, v) in allowed_pod_annotations(&sm.annotations, &allowed) {
            spec.annotations.entry(k).or_insert(v);
        }
        // The container is made and initialized in a task of its own: a
        // kubelet that gives up drops this handler, and a container made so
        // far would be left, in the way of the retry (its name is taken).
        // The retry waits for the task or gets what it made; the task
        // removes a container that no request gets.
        let (creation, waiting) = loop {
            let waiting = match self.creations.admit(&pod.id, r, &then)? {
                Admitted::First(creation, waiting) => break (creation, waiting),
                Admitted::Again(waiting) => waiting,
            };
            // (one made before may be gone since, with its image)
            if let Some(id) = waiting.made() {
                let there = found(self.engine.container_inspect(&id).await);
                if there.map_err(status)?.is_none() {
                    self.creations.lost(waiting);
                    continue;
                }
            }
            return self.creations.answer(waiting).await;
        };
        let task = Task {
            creations: self.creations.clone(),
            creation,
        };
        let engine = self.engine.clone();
        let nri = self.nri.clone();
        let pod_id = pod.id.clone();
        let init = pod.infra_id.is_empty() && matches!(then, Then::Init);
        // (the plugins are not synchronized while they are told of it, but
        // may be while it is made in the runtime)
        tokio::spawn(async move {
            let (creations, creation) = (&task.creations, &task.creation);
            creations.replaced(creation).await;
            let mut seen = None;
            let made = async {
                let mut held = hold(&nri).await;
                let id = match &nri {
                    None => engine.container_create(&spec).await.map_err(status)?,
                    Some(nri) => nri
                        .create(engine.as_ref(), &pod_id, &sm.annotations, &spec)
                        .await
                        .map_err(create_status)?,
                };
                // (with no infra container the monitors of the members keep
                // the namespaces of the sandbox: each has one from its
                // creation)
                if let Some(nri) = &nri {
                    seen = nri.view_container(engine.as_ref(), &id).await;
                    if seen.is_some() {
                        nri.told(&id);
                    }
                }
                if init {
                    drop(held.take());
                    if let Err(e) = engine.container_init(&id).await {
                        discard(engine.as_ref(), &nri, &id, seen.take()).await;
                        return Err(status(e));
                    }
                }
                if let Some(nri) = &nri {
                    let _held = match held.take() {
                        Some(held) => held,
                        None => nri.adaptation.hold().await,
                    };
                    nri.container_created(engine.as_ref(), &id).await;
                }
                let staged = match &creation.then {
                    Then::Init => Ok(()),
                    Then::Stage(dir, archive) => {
                        engine.container_restore_staged(&id, dir, archive).await
                    }
                    Then::StageImage(image) => {
                        engine.container_restore_staged_image(&id, image).await
                    }
                };
                if let Err(e) = staged {
                    discard(engine.as_ref(), &nri, &id, seen.take()).await;
                    return Err(status(e));
                }
                Ok(id)
            }
            .await;
            let id = made.as_ref().ok().cloned();
            creations.ended(creation, made);
            if let Some(id) = id {
                if creations.unclaimed(creation).await {
                    discard(engine.as_ref(), &nri, &id, seen).await;
                }
            }
        });
        self.creations.answer(waiting).await
    }

    /// A container restored from the checkpoint archive `archive`, the
    /// image of the request: the container the archive holds names its
    /// image and what it runs; the request has the same name, command,
    /// arguments, working directory, environment and user (what
    /// [`check_restored_config`] checks, as a restore of a pod does) and
    /// gives the rest.  The container is made as any other, from the image
    /// of the archive, and staged: its start restores it.
    async fn create_from_archive(
        &self,
        r: &CreateContainerRequest,
        cfg: &ContainerConfig,
        restore: Restore,
    ) -> Result<Response<CreateContainerResponse>, Status> {
        let (archive, dump, stage) = match restore {
            Restore::Archive(archive) => {
                // (as a path of the checkpoint directory: no `.`, no `..`, no
                // `/` at the end, one `/` between the parts)
                if archive
                    .split('/')
                    .skip(1)
                    .any(|p| matches!(p, "" | "." | ".."))
                {
                    return Err(Status::invalid_argument(format!(
                        "{archive} is not the path of a file: no ., no .., no // and no / at the end"
                    )));
                }
                let clean: std::path::PathBuf =
                    std::path::Path::new(&archive).components().collect();
                let archive = clean.to_str().unwrap_or(&archive).to_string();
                let dump = self
                    .engine
                    .checkpoint_archive_config(&archive)
                    .await
                    .map_err(status)?;
                let (dir, file) = (
                    clean.parent().and_then(|d| d.to_str()).unwrap_or("/"),
                    clean.file_name().and_then(|f| f.to_str()).unwrap_or(""),
                );
                let dir = if dir.is_empty() { "/" } else { dir };
                let stage = Then::Stage(dir.to_string(), file.to_string());
                (archive, dump, stage)
            }
            Restore::Image(image) => {
                let dump = self
                    .engine
                    .checkpoint_image_config(&image)
                    .await
                    .map_err(status)?;
                (
                    format!("the checkpoint image {image}"),
                    dump,
                    Then::StageImage(image),
                )
            }
        };
        let archive = archive.as_str();
        let dump: serde_json::Value = serde_json::from_slice(&dump).map_err(|e| {
            Status::invalid_argument(format!("{archive} is not a checkpoint of velarx: {e}"))
        })?;
        let labels: std::collections::BTreeMap<String, String> =
            serde_json::from_value(dump["request"]["labels"].clone()).unwrap_or_default();
        let (was, _): (meta::ContainerMeta, _) = meta::decode(&labels).map_err(|_| {
            Status::invalid_argument(format!(
                "{archive} is a checkpoint of a container that did not come from the CRI"
            ))
        })?;
        let mut restoring = cfg.clone();
        restoring.image = Some(ImageSpec {
            image: was.image.clone(),
            ..Default::default()
        });
        let name = restoring
            .metadata
            .as_ref()
            .map(|m| m.name.as_str())
            .unwrap_or("");
        if name != was.name {
            return Err(Status::invalid_argument(format!(
                "the container is {name:?}, the archive's is {:?}",
                was.name
            )));
        }
        check_restored_config(name, &restoring, &was)?;
        // (the archive of the checkpoint of a container made from an
        // archive is not restored again: one level)
        if was.image.starts_with('/') {
            return Err(Status::invalid_argument(format!(
                "{archive} is a checkpoint of a container whose image is an archive too: {}",
                was.image
            )));
        }
        // (a restored container is made at its start)
        let restoring = CreateContainerRequest {
            config: Some(restoring),
            ..r.clone()
        };
        Box::pin(self.create_in_sandbox(&restoring, stage)).await
    }

    /// The id of the image of `cfg` when it is a checkpoint image (it has
    /// one of [`CHECKPOINT_IMAGE_ANNOTATIONS`]).
    async fn checkpoint_image_of(&self, cfg: &ContainerConfig) -> Result<Option<String>, Status> {
        let Some(spec) = cfg.image.as_ref() else {
            return Ok(None);
        };
        let name = if spec.image.is_empty() {
            &spec.image_ref
        } else {
            &spec.image
        };
        if name.is_empty() {
            return Ok(None);
        }
        let image = found(self.engine.image_inspect(name).await).map_err(status)?;
        Ok(image
            .filter(|i| {
                CHECKPOINT_IMAGE_ANNOTATIONS
                    .iter()
                    .any(|a| i.annotations.contains_key(*a))
            })
            .map(|i| i.id))
    }

    /// `[cri] checkpoint_restore` allows a checkpoint, and a restore too
    /// with `restore`.
    fn may_checkpoint(&self, restore: bool) -> Result<(), Status> {
        use crate::config::CheckpointRestore as Level;
        let level = self.settings().checkpoint_restore;
        let (allowed, setting) = match level {
            Level::None => (false, "none"),
            Level::CheckpointOnly => (!restore, "checkpoint_only"),
            Level::CheckpointRestore => (true, "checkpoint_restore"),
        };
        if allowed {
            return Ok(());
        }
        Err(Status::failed_precondition(format!(
            "velarx: {} is off on this node: [cri] checkpoint_restore is {setting:?} (checkpoint_restore allows both)",
            if restore { "the restore of a container" } else { "the checkpoint of a container" }
        )))
    }

    /// The network was ready less than `--cni-status-grace-period` ago: a
    /// plugin that is not ready for a moment (its configuration rewritten,
    /// a restart) does not make the node NotReady.
    fn network_within_grace(&self) -> bool {
        self.network_ready_at
            .locked()
            .is_some_and(|t| t.elapsed() < self.cni_grace)
    }

    /// The id of the sandbox `pod`, which may be the start of it or its name;
    /// `pod` when the engine does not say.
    async fn sandbox_id(&self, pod: &str) -> String {
        let found = self.engine.pod_inspect(pod).await;
        found.map_or_else(|_| pod.to_string(), |p| p.id)
    }

    /// The CPUs of the container of `spec` in the pod `pod`: the resources
    /// of the pod's workload, the tuning its annotations ask for (CRI-O's
    /// high-performance hooks), the CPU of its execs, the CPUs of its
    /// monitor.
    async fn tune_cpus_of(
        &self,
        spec: &mut velarx_proto::request::CreateContainerRequest,
        ctr: &str,
        pod: &velarx_proto::workload::PodRecord,
        sm: &meta::SandboxMeta,
        allowed: &[String],
    ) -> Result<(), Status> {
        use crate::service::cputune;
        let h = self.handlers().await?;
        if let Some(w) = cputune::workload_of(&h.workloads, &sm.annotations) {
            let res = cputune::workload_resources(w, &sm.annotations, ctr)
                .map_err(Status::invalid_argument)?;
            cputune::apply_workload(&res, spec.resources.get_or_insert_with(Default::default));
            let pod_res = cputune::workload_resources(w, &sm.annotations, cputune::POD)
                .map_err(Status::invalid_argument)?;
            spec.monitor_cpuset = Some(pod_res.cpuset).filter(|c| !c.is_empty());
        }
        let exec_first = h
            .by_name
            .get(&sm.runtime_handler)
            .is_some_and(|s| s.exec_cpu_affinity == "first");
        spec.cpu_tuning = cputune::tuning_of(
            &sm.annotations,
            pod.spec.cgroup_parent.as_deref().unwrap_or_default(),
            ctr,
            spec.resources.as_ref(),
            allowed,
            exec_first,
        )
        .map_err(Status::invalid_argument)?;
        Ok(())
    }

    async fn sandbox_meta(
        &self,
        pod: &str,
    ) -> Result<(velarx_proto::workload::PodRecord, meta::SandboxMeta), Status> {
        // (a sandbox the plugins are still told of does not exist yet)
        if self.nri.as_ref().is_some_and(|n| n.is_pending(pod)) {
            return Err(Status::not_found(format!("no such sandbox: {pod}")));
        }
        let p = self.engine.pod_inspect(pod).await.map_err(status)?;
        if !meta::is_kind(&p.spec.labels, "sandbox") {
            return Err(Status::not_found(format!(
                "{pod} is not a sandbox of the CRI"
            )));
        }
        let (sm, _) = meta::decode(&p.spec.labels)?;
        Ok((p, sm))
    }

    async fn cri_container(
        &self,
        id: &str,
    ) -> Result<velarx_proto::workload::ContainerRecord, Status> {
        let c = self.engine.container_inspect(id).await.map_err(status)?;
        if !meta::is_kind(&c.labels, "container") || self.creations.withheld(&c) {
            return Err(Status::not_found(format!(
                "{id} is not a container of the CRI"
            )));
        }
        Ok(c)
    }

    async fn containers(
        &self,
        f: Option<&ContainerFilter>,
    ) -> Result<Vec<velarx_proto::workload::ContainerRecord>, Status> {
        let all = match f {
            Some(f) if !f.pod_sandbox_id.is_empty() => self
                .engine
                .pod_containers(&f.pod_sandbox_id)
                .await
                .map_err(status)?,
            _ => self.engine.container_list().await.map_err(status)?,
        };
        let mut out = Vec::new();
        for c in all
            .into_iter()
            .filter(|c| meta::is_kind(&c.labels, "container") && !self.creations.withheld(c))
        {
            let (_, user): (meta::ContainerMeta, _) = meta::decode(&c.labels)?;
            let keep = f.is_none_or(|f| {
                (f.id.is_empty() || c.id.starts_with(&f.id))
                    && (f.pod_sandbox_id.is_empty() || c.pod_id.starts_with(&f.pod_sandbox_id))
                    && f.state
                        .as_ref()
                        .is_none_or(|s| container_state(&c) as i32 == s.state)
                    && meta::matches_selector(&user, &f.label_selector)
            });
            if keep {
                out.push(c);
            }
        }
        Ok(out)
    }

    async fn sandboxes(
        &self,
        f: Option<&PodSandboxFilter>,
    ) -> Result<Vec<velarx_proto::workload::PodRecord>, Status> {
        let all = self.engine.pod_list().await.map_err(status)?;
        let mut out = Vec::new();
        for p in all
            .into_iter()
            .filter(|p| meta::is_kind(&p.spec.labels, "sandbox"))
            .filter(|p| !self.nri.as_ref().is_some_and(|n| n.is_pending(&p.id)))
        {
            let (_, user): (meta::SandboxMeta, _) = meta::decode(&p.spec.labels)?;
            let keep = f.is_none_or(|f| {
                (f.id.is_empty() || p.id.starts_with(&f.id))
                    && f.state
                        .as_ref()
                        .is_none_or(|s| sandbox_state(sandbox_ready(&p)) as i32 == s.state)
                    && meta::matches_selector(&user, &f.label_selector)
            });
            if keep {
                out.push(p);
            }
        }
        Ok(out)
    }

    /// The stats of the containers of LIST that run.
    async fn stats_of(
        &self,
        list: &[velarx_proto::workload::ContainerRecord],
        each: Each,
    ) -> Result<Vec<ContainerStats>, Status> {
        let running: Vec<String> = list
            .iter()
            .filter(|c| run_state(c) == RunState::Running)
            .map(|c| c.id.clone())
            .collect();
        if running.is_empty() {
            return Ok(Vec::new());
        }
        let named = match each {
            Each::Named => running.as_slice(),
            Each::BestEffort => &[],
        };
        let stats = self.engine.container_stats(named).await.map_err(status)?;
        let mountpoint = self
            .engine
            .store_usage()
            .await
            .map_err(status)?
            .containers_mountpoint;
        Ok(stats_among(list, &stats, &mountpoint)?.0)
    }

    /// The metrics of the pods this frontend made that run.
    async fn pods_metrics(&self) -> Result<Vec<PodSandboxMetrics>, Status> {
        let descriptors = self.engine.metric_descriptors().await.map_err(status)?;
        let ours: std::collections::HashSet<String> = self
            .engine
            .pod_list()
            .await
            .map_err(status)?
            .into_iter()
            .filter(|p| meta::is_kind(&p.spec.labels, "sandbox"))
            .map(|p| p.id)
            .collect();
        Ok(self
            .engine
            .pod_metrics()
            .await
            .map_err(status)?
            .iter()
            .filter(|p| ours.contains(&p.id))
            .map(|p| {
                let mut m = pod_metrics_of(p, &descriptors);
                let keep = |m: &mut Vec<Metric>| {
                    m.retain(|x| metric_included(&x.name, &self.included_pod_metrics));
                };
                keep(&mut m.metrics);
                m.container_metrics
                    .iter_mut()
                    .for_each(|c| keep(&mut c.metrics));
                m
            })
            .collect())
    }

    /// What the stats of the sandboxes of one request are made of: asked of
    /// the engine once, whatever the number of sandboxes.
    async fn fleet(&self) -> Result<Fleet, Status> {
        let containers: Vec<_> = self
            .engine
            .container_list()
            .await
            .map_err(status)?
            .into_iter()
            .filter(|c| meta::is_kind(&c.labels, "container"))
            .collect();
        // (none runs: nothing to sample)
        let (stats, mountpoint) = if containers.iter().any(|c| run_state(c) == RunState::Running) {
            (
                self.engine.container_stats(&[]).await.map_err(status)?,
                self.engine
                    .store_usage()
                    .await
                    .map_err(status)?
                    .containers_mountpoint,
            )
        } else {
            (Vec::new(), String::new())
        };
        Ok(Fleet {
            containers,
            stats,
            mountpoint,
            metrics: self.engine.pod_metrics().await.map_err(status)?,
            descriptors: self.engine.metric_descriptors().await.map_err(status)?,
        })
    }

    /// The stats of the sandboxes `pods`, from one look at the engine.
    async fn pods_stats(
        &self,
        pods: &[velarx_proto::workload::PodRecord],
    ) -> Result<Vec<PodSandboxStats>, Status> {
        if pods.is_empty() {
            return Ok(Vec::new());
        }
        let fleet = self.fleet().await?;
        pods.iter().map(|p| pod_stats(p, &fleet)).collect()
    }
}

/// What [`Cri::fleet`] fetched.
struct Fleet {
    /// The containers of the CRI
    containers: Vec<velarx_proto::workload::ContainerRecord>,
    /// The samples of those that run
    stats: Vec<velarx_proto::workload::StatsRecord>,
    mountpoint: String,
    metrics: Vec<velarx_proto::workload::PodMetrics>,
    descriptors: Vec<velarx_proto::workload::MetricDescriptor>,
}

/// The stats of the containers of LIST that run, from the samples STATS (of
/// more containers, maybe), and how many processes they have in all.
fn stats_among(
    list: &[velarx_proto::workload::ContainerRecord],
    stats: &[velarx_proto::workload::StatsRecord],
    mountpoint: &str,
) -> Result<(Vec<ContainerStats>, u64), Status> {
    let running: std::collections::HashSet<&str> = list
        .iter()
        .filter(|c| run_state(c) == RunState::Running)
        .map(|c| c.id.as_str())
        .collect();
    let stats: Vec<_> = stats
        .iter()
        .filter(|s| running.contains(s.id.as_str()))
        .collect();
    let ts = now_ns();
    let processes = stats.iter().map(|s| s.pids).sum();
    let stats = stats
        .iter()
        .filter_map(|s| {
            list.iter()
                .find(|c| c.id == s.id)
                .map(|c| container_stats_of(c, s, ts, mountpoint))
        })
        .collect::<Result<_, _>>()?;
    Ok((stats, processes))
}

/// The stats of a sandbox: its containers' and its own.
fn pod_stats(
    p: &velarx_proto::workload::PodRecord,
    fleet: &Fleet,
) -> Result<PodSandboxStats, Status> {
    let (sm, user): (meta::SandboxMeta, _) = meta::decode(&p.spec.labels)?;
    let members: Vec<_> = fleet
        .containers
        .iter()
        .filter(|c| c.pod_id == p.id)
        .cloned()
        .collect();
    let (containers, processes) = stats_among(&members, &fleet.stats, &fleet.mountpoint)?;
    let ts = now_ns();
    // the network of the pod is that of its infra container: its interfaces
    // are in the metrics of the pod
    let (all, descriptors) = (&fleet.metrics, &fleet.descriptors);
    let metrics = all.iter().find(|m| m.id == p.id);
    let (network, own) = (
        metrics.and_then(|m| network_usage_of(m, descriptors, ts)),
        metrics.and_then(|m| m.usage.clone()),
    );
    let sum = |pick: &dyn Fn(&ContainerStats) -> Option<u64>| {
        containers.iter().filter_map(pick).sum::<u64>()
    };
    // The cgroup of the pod, when it has one, has the numbers of the pod
    // (its infra container and what the members leave included); else
    // the members' add up.
    let cpu = sum(&|c| {
        c.cpu
            .as_ref()?
            .usage_core_nano_seconds
            .as_ref()
            .map(|v| v.value)
    });
    let cores = sum(&|c| c.cpu.as_ref()?.usage_nano_cores.as_ref().map(|v| v.value));
    let mem = sum(&|c| {
        c.memory
            .as_ref()?
            .working_set_bytes
            .as_ref()
            .map(|v| v.value)
    });
    let rss = sum(&|c| c.memory.as_ref()?.rss_bytes.as_ref().map(|v| v.value));
    let pressure = own.as_ref().map(|u| &u.pressure);
    let memory = match &own {
        Some(u) => MemoryUsage {
            timestamp: ts,
            working_set_bytes: u64v(u.memory_working_set),
            available_bytes: (u.memory_limit > 0)
                .then(|| u64v(u.memory_limit.saturating_sub(u.memory_working_set)))
                .flatten(),
            usage_bytes: u64v(u.memory_usage),
            rss_bytes: u64v(u.memory_rss),
            psi: psi_of(u.pressure.memory.as_ref()),
            ..Default::default()
        },
        None => MemoryUsage {
            timestamp: ts,
            working_set_bytes: u64v(mem),
            usage_bytes: u64v(mem),
            rss_bytes: u64v(rss),
            ..Default::default()
        },
    };
    let cpu = own.as_ref().map_or(cpu, |u| u.cpu_usage_ns);
    Ok(PodSandboxStats {
        attributes: Some(PodSandboxAttributes {
            id: p.id.clone(),
            metadata: Some(PodSandboxMetadata {
                name: sm.name,
                uid: sm.uid,
                namespace: sm.namespace,
                attempt: sm.attempt,
            }),
            labels: user.into_iter().collect(),
            annotations: sm.annotations.into_iter().collect(),
        }),
        linux: Some(LinuxPodSandboxStats {
            cpu: Some(CpuUsage {
                timestamp: ts,
                usage_core_nano_seconds: u64v(cpu),
                usage_nano_cores: u64v(cores),
                psi: psi_of(pressure.and_then(|p| p.cpu.as_ref())),
            }),
            memory: Some(memory),
            network,
            process: Some(ProcessUsage {
                timestamp: ts,
                process_count: u64v(processes),
            }),
            containers,
            io: pressure.and_then(|p| io_usage_of(p, ts)),
        }),
        windows: None,
    })
}

#[tonic::async_trait]
impl<E: Engine> runtime_service_server::RuntimeService for Cri<E> {
    type StreamPodSandboxesStream = Stream<StreamPodSandboxesResponse>;
    type StreamContainersStream = Stream<StreamContainersResponse>;
    type StreamContainerStatsStream = Stream<StreamContainerStatsResponse>;
    type StreamPodSandboxStatsStream = Stream<StreamPodSandboxStatsResponse>;
    type GetContainerEventsStream = Stream<ContainerEventResponse>;
    type StreamPodSandboxMetricsStream = Stream<StreamPodSandboxMetricsResponse>;

    async fn version(
        &self,
        _req: Request<VersionRequest>,
    ) -> Result<Response<VersionResponse>, Status> {
        let v = self.engine.version().await.map_err(status)?;
        Ok(Response::new(VersionResponse {
            version: KUBE_RUNTIME_API.into(),
            runtime_name: v.name,
            runtime_version: v.version,
            runtime_api_version: CRI_API_VERSION.into(),
        }))
    }

    async fn run_pod_sandbox(
        &self,
        req: Request<RunPodSandboxRequest>,
    ) -> Result<Response<RunPodSandboxResponse>, Status> {
        let r = req.get_ref();
        let cfg = r
            .config
            .as_ref()
            .ok_or_else(|| Status::invalid_argument("no sandbox config"))?;
        let (mut spec, sm) = pod_create_of(cfg, &r.runtime_handler)?;
        let settings = self.settings();
        spec.infra_image = settings.sandbox_image.clone();
        let allowed = self
            .allowed_annotations_of(&r.runtime_handler, &sm.annotations)
            .await?;
        spec.infra_annotations = allowed_pod_annotations(&sm.annotations, &allowed);
        spec.shm_size = super::crio::shm_size_of(&super::crio::PodAnnotations {
            annotations: &sm.annotations,
            allowed: &allowed,
        })?;
        // (a pod of a workload: its infra container and the monitors of its
        // containers on the CPUs of the workload's `POD`)
        let handlers = self.handlers().await?;
        if let Some(w) = crate::service::cputune::workload_of(&handlers.workloads, &sm.annotations)
        {
            let res = crate::service::cputune::workload_resources(
                w,
                &sm.annotations,
                crate::service::cputune::POD,
            )
            .map_err(Status::invalid_argument)?;
            let mut limits = velarx_proto::request::ResourceLimits::default();
            crate::service::cputune::apply_workload(&res, &mut limits);
            spec.infra_cpu = crate::engine::InfraCpu {
                cpuset: limits.cpuset_cpus.clone(),
                shares: limits.cpu_shares,
                quota: limits.cpu_quota,
                period: limits.cpu_period,
                monitor_cpuset: limits.cpuset_cpus,
            };
        }
        if spec.net == crate::engine::NsMode::Host && settings.hostnetwork_disable_selinux {
            spec.infra
                .security_opts
                .retain(|o| !o.starts_with("label="));
            spec.infra.security_opts.push("label=disable".into());
        }
        if spec.net != crate::engine::NsMode::Host {
            spec.network = self.pod_network.clone();
            if spec.network.starts_with("cni:") {
                spec.cni_annotations = cfg.annotations.clone().into_iter().collect();
                spec.cni_ip_ranges = self.pod_cidr();
            }
        }
        if !r.runtime_handler.is_empty() {
            // the handlers are the runtimes of the engine: its default one by
            // name or the others it is configured with
            let v = self.engine.version().await.map_err(status)?;
            if r.runtime_handler == v.oci_runtime {
                spec.runtime.clear();
            } else if !v.oci_runtimes.contains(&r.runtime_handler) {
                return Err(Status::invalid_argument(format!(
                    "unknown runtime handler {:?}: the engine has {}",
                    r.runtime_handler,
                    std::iter::once(&v.oci_runtime)
                        .chain(&v.oci_runtimes)
                        .map(|n| n.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
        }
        // The sandbox is made and started, or removed, in a task of its own:
        // a kubelet that gives up (its deadline, a reset stream) drops this
        // handler, and the pod made so far would be left created, in the way
        // of the retry.  The plugins of NRI are told while it is not shown.
        let engine = self.engine.clone();
        let nri = self.nri.clone();
        let image = settings.sandbox_image.clone();
        let access = self
            .sandbox_image_access
            .clone()
            .filter(|_| !image.is_empty());
        spec.infra_image_no_pull = access.is_some();
        // (the handler says it has the id: until then a sandbox made is the
        // task's to remove; one whose handler ended is not made after a
        // pull)
        let (answer, asked) = tokio::sync::oneshot::channel();
        let (taken, took) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let ended = &answer;
            let made = async {
                let mut held = hold(&nri).await;
                let id = match engine.pod_create(&spec).await {
                    // (with --sandbox-image-auth-file the engine does not pull a
                    // missing infra image: it is pulled with those credentials,
                    // unless another call pulled it meanwhile, and the sandbox
                    // made again.  One that needs none never pulls it, nor does
                    // any other failure, of the store too.  Nothing was made:
                    // the plugins may be synchronized while it is pulled)
                    Err(e) => match access {
                        Some(access)
                            if e.to_string()
                                .contains(&velarx_proto::pod::infra_image_missing(&image)) =>
                        {
                            drop(held.take());
                            if engine.image_inspect(&image).await.is_err() {
                                engine
                                    .image_pull(&image, None, Some(&access), Default::default())
                                    .await
                                    .map_err(status)?;
                            }
                            held = hold(&nri).await;
                            if ended.is_closed() {
                                return Err(Status::cancelled(
                                    "the request ended while the sandbox image was pulled",
                                ));
                            }
                            engine.pod_create(&spec).await.map_err(status)?
                        }
                        _ => return Err(status(e)),
                    },
                    Ok(id) => id,
                };
                // (held until the plugins were told)
                let _held = held;
                let _pending = nri.as_ref().map(|n| n.begin(&id));
                if let Err(e) = engine.pod_start(&id).await {
                    if let Err(re) = engine.pod_remove(&id).await {
                        tracing::warn!("Cannot remove the sandbox {id} that did not start: {re}");
                    }
                    return Err(status(e));
                }
                if let Some(n) = &nri {
                    if let Err(failure) = n.pod_runs(engine.as_ref(), &id).await {
                        if let Err(re) = engine.pod_remove(&id).await {
                            tracing::warn!(
                                "Cannot remove the sandbox {id} the plugins refused: {re}"
                            );
                        }
                        return Err(Status::internal(failure.to_string()));
                    }
                }
                Ok(id)
            }
            .await;
            let id = made.as_ref().ok().cloned();
            let handed = answer.send(made).is_ok() && took.await.is_ok();
            if let Some(id) = id.filter(|_| !handed) {
                discard_sandbox(engine.as_ref(), &nri, &id).await;
            }
        });
        let id = asked
            .await
            .map_err(|e| Status::internal(format!("the sandbox was not made: {e}")))??;
        let _ = taken.send(());
        Ok(Response::new(RunPodSandboxResponse { pod_sandbox_id: id }))
    }

    async fn stop_pod_sandbox(
        &self,
        req: Request<StopPodSandboxRequest>,
    ) -> Result<Response<StopPodSandboxResponse>, Status> {
        let id = &self.sandbox_id(&req.get_ref().pod_sandbox_id).await;
        let _held = hold(&self.nri).await;
        match self.engine.pod_stop(id, STOP_POD_TIMEOUT).await {
            Ok(()) => {
                if let Some(n) = &self.nri {
                    n.pod_stopped(self.engine.as_ref(), id).await;
                }
                Ok(Response::new(StopPodSandboxResponse {}))
            }
            Err(EngineError::NotFound(_)) => Ok(Response::new(StopPodSandboxResponse {})),
            Err(e) => Err(status(e)),
        }
    }

    async fn remove_pod_sandbox(
        &self,
        req: Request<RemovePodSandboxRequest>,
    ) -> Result<Response<RemovePodSandboxResponse>, Status> {
        let id = &self.sandbox_id(&req.get_ref().pod_sandbox_id).await;
        // (before the hold, which their removal takes)
        self.creations.sandbox_goes(id).await;
        let _held = hold(&self.nri).await;
        let pod = match &self.nri {
            Some(n) => n.view_pod(self.engine.as_ref(), id).await,
            None => None,
        };
        match self.engine.pod_remove(id).await {
            Ok(()) => {
                if let Some(n) = &self.nri {
                    n.pod_removed(id, pod).await;
                }
                Ok(Response::new(RemovePodSandboxResponse {}))
            }
            Err(EngineError::NotFound(_)) => Ok(Response::new(RemovePodSandboxResponse {})),
            Err(e) => Err(status(e)),
        }
    }

    async fn pod_sandbox_status(
        &self,
        req: Request<PodSandboxStatusRequest>,
    ) -> Result<Response<PodSandboxStatusResponse>, Status> {
        let (p, sm) = self.sandbox_meta(&req.get_ref().pod_sandbox_id).await?;
        let mut info = HashMap::new();
        if req.get_ref().verbose {
            // (the pod's own: --pod-network may have been another then)
            let network = p.spec.networks.first().map_or("default", String::as_str);
            info.insert(
                "info".to_string(),
                serde_json::json!({
                    "infra": p.infra_id,
                    "members": p.members.iter().map(|m| &m.id).collect::<Vec<_>>(),
                    "hostname": p.spec.hostname.clone().unwrap_or_default(),
                    "pid": p.infra_pid,
                    "runtimeHandler": sm.runtime_handler,
                    "runtimeType": p.oci_runtime,
                    "netnsPath": p.netns_path,
                    "ips": p.ips,
                    "network": if p.host_network { "host" } else { network },
                    "logDirectory": sm.log_directory,
                })
                .to_string(),
            );
        }
        let containers_statuses = self
            .containers(Some(&ContainerFilter {
                pod_sandbox_id: p.id.clone(),
                ..Default::default()
            }))
            .await?
            .iter()
            .map(container_status_of)
            .collect::<Result<_, _>>()?;
        Ok(Response::new(PodSandboxStatusResponse {
            status: Some(sandbox_status_of(&p)?),
            info,
            containers_statuses,
            timestamp: now_ns(),
        }))
    }

    async fn list_pod_sandbox(
        &self,
        req: Request<ListPodSandboxRequest>,
    ) -> Result<Response<ListPodSandboxResponse>, Status> {
        let items = self
            .sandboxes(req.get_ref().filter.as_ref())
            .await?
            .iter()
            .map(sandbox_of)
            .collect::<Result<_, _>>()?;
        Ok(Response::new(ListPodSandboxResponse { items }))
    }

    async fn stream_pod_sandboxes(
        &self,
        req: Request<StreamPodSandboxesRequest>,
    ) -> Result<Response<Self::StreamPodSandboxesStream>, Status> {
        let pod_sandboxes = self
            .sandboxes(req.get_ref().filter.as_ref())
            .await?
            .iter()
            .map(sandbox_of)
            .collect::<Result<_, _>>()?;
        Ok(Response::new(once(StreamPodSandboxesResponse {
            pod_sandboxes,
        })))
    }

    async fn create_container(
        &self,
        req: Request<CreateContainerRequest>,
    ) -> Result<Response<CreateContainerResponse>, Status> {
        self.create_in_sandbox(req.get_ref(), Then::Init).await
    }

    async fn start_container(
        &self,
        req: Request<StartContainerRequest>,
    ) -> Result<Response<StartContainerResponse>, Status> {
        let id = &req.get_ref().container_id;
        // A container of the CRI runs once: the kubelet makes a new one, and
        // containerd and CRI-O refuse to start one that ran (the engine
        // would run it again).
        if container_state(&self.cri_container(id).await?) == ContainerState::ContainerExited {
            return Err(Status::failed_precondition(format!(
                "container {id} has run: a container of the CRI is started once"
            )));
        }
        let _held = hold(&self.nri).await;
        if let Some(n) = &self.nri {
            n.container_starting(self.engine.as_ref(), id).await;
        }
        self.engine.container_start(id).await.map_err(status)?;
        if let Some(n) = &self.nri {
            n.container_started(self.engine.as_ref(), id).await;
        }
        Ok(Response::new(StartContainerResponse {}))
    }

    async fn stop_container(
        &self,
        req: Request<StopContainerRequest>,
    ) -> Result<Response<StopContainerResponse>, Status> {
        let r = req.get_ref();
        let _held = hold(&self.nri).await;
        match self
            .engine
            .container_stop(
                &r.container_id,
                u32::try_from(r.timeout.max(0)).unwrap_or(u32::MAX),
            )
            .await
        {
            Ok(()) => {
                if let Some(n) = &self.nri {
                    n.container_stopped(self.engine.as_ref(), &r.container_id)
                        .await;
                }
                Ok(Response::new(StopContainerResponse {}))
            }
            Err(EngineError::NotFound(_)) => Ok(Response::new(StopContainerResponse {})),
            Err(e) => Err(status(e)),
        }
    }

    async fn remove_container(
        &self,
        req: Request<RemoveContainerRequest>,
    ) -> Result<Response<RemoveContainerResponse>, Status> {
        let id = &req.get_ref().container_id;
        let _held = hold(&self.nri).await;
        let known = self.nri.as_ref().and_then(|n| n.known(id));
        let seen = match &self.nri {
            Some(n) => n.view_container(self.engine.as_ref(), id).await,
            None => None,
        };
        match self.engine.container_remove(id).await {
            Ok(()) => {
                if let Some(n) = &self.nri {
                    n.container_removed(self.engine.as_ref(), id, known, seen)
                        .await;
                }
                Ok(Response::new(RemoveContainerResponse {}))
            }
            Err(EngineError::NotFound(_)) => Ok(Response::new(RemoveContainerResponse {})),
            Err(e) => Err(status(e)),
        }
    }

    async fn list_containers(
        &self,
        req: Request<ListContainersRequest>,
    ) -> Result<Response<ListContainersResponse>, Status> {
        let containers = self
            .containers(req.get_ref().filter.as_ref())
            .await?
            .iter()
            .map(container_of)
            .collect::<Result<_, _>>()?;
        Ok(Response::new(ListContainersResponse { containers }))
    }

    async fn stream_containers(
        &self,
        req: Request<StreamContainersRequest>,
    ) -> Result<Response<Self::StreamContainersStream>, Status> {
        let containers = self
            .containers(req.get_ref().filter.as_ref())
            .await?
            .iter()
            .map(container_of)
            .collect::<Result<_, _>>()?;
        Ok(Response::new(once(StreamContainersResponse { containers })))
    }

    async fn container_status(
        &self,
        req: Request<ContainerStatusRequest>,
    ) -> Result<Response<ContainerStatusResponse>, Status> {
        let c = self.cri_container(&req.get_ref().container_id).await?;
        let mut cs = container_status_of(&c)?;
        cs.user = container_user_of(c.process.resolved_user.as_ref());
        // (an image removed since keeps the names of the record; the image
        // is the one of the manifest the container was made on: another may
        // have its id, the same configuration)
        let made_on = if c.image_digest.is_empty() {
            &c.image_id
        } else {
            &c.image_digest
        };
        if let Ok(Some(image)) = self.find_image(made_on).await {
            name_the_image(&mut cs, &c, &image);
        }
        let mut info = HashMap::new();
        if req.get_ref().verbose {
            // (a container that is not created yet has no configuration)
            let spec = match self.engine.container_runtime_spec(&c.id).await {
                Ok(spec) => Some(spec),
                Err(EngineError::Precondition(_)) => None,
                Err(e) => return Err(status(e)),
            };
            info.insert(
                "info".to_string(),
                serde_json::json!({
                    "sandboxID": c.pod_id,
                    "pid": c.pid,
                    "runtimeType": c.oci_runtime,
                    "privileged": c.privileged,
                    "image": c.image,
                    "imageID": c.image_id,
                    "name": c.name,
                    "runtimeSpec": spec,
                })
                .to_string(),
            );
        }
        Ok(Response::new(ContainerStatusResponse {
            status: Some(cs),
            info,
        }))
    }

    async fn update_container_resources(
        &self,
        req: Request<UpdateContainerResourcesRequest>,
    ) -> Result<Response<UpdateContainerResourcesResponse>, Status> {
        let r = req.get_ref();
        if r.windows.is_some() {
            return Err(Status::invalid_argument("windows resources on linux"));
        }
        let lin = r.linux.clone().unwrap_or_default();
        let resources = resources_of(&lin)?;
        // (the kubelet sends the hugepage limits the container has with every
        // update: only a change is refused)
        if !resources.hugepage_limits.is_empty() {
            let bytes = velarx_wire::options::parse_size;
            let have = self.cri_container(&r.container_id).await?.resources;
            let changed = resources.hugepage_limits.iter().any(|h| {
                let size = bytes(&h.page_size);
                let of = have
                    .hugepage_limits
                    .iter()
                    .find(|w| bytes(&w.page_size) == size);
                h.limit != of.map_or(0, |w| w.limit)
            });
            if changed {
                return Err(Status::unimplemented(
                    "velarx: hugepage limits cannot be changed in a running container",
                ));
            }
        }
        // (the kubelet sends the score of the container's QoS class with every
        // update, and another one when the memory request is resized: as
        // containerd and CRI-O do, the score of the running processes is not
        // set again)
        if resources.oom_score_adj != 0 {
            tracing::debug!(
                container = %r.container_id,
                oom_score_adj = resources.oom_score_adj,
                "the oom_score_adj of a running container is not changed"
            );
        }
        // (what the kubelet leaves at zero is not changed)
        let asked_of_plugins = crate::nri::view::resources(&resources);
        let spec = UpdateSpec {
            memory: (resources.memory_limit > 0).then_some(resources.memory_limit),
            memory_swap: (resources.memory_swap > 0).then_some(resources.memory_swap),
            cpu_quota: (resources.cpu_quota != 0).then_some(resources.cpu_quota),
            cpu_period: u64::try_from(resources.cpu_period).ok().filter(|p| *p > 0),
            cpu_shares: u64::try_from(resources.cpu_shares).ok().filter(|s| *s > 0),
            cpuset_cpus: Some(resources.cpuset_cpus).filter(|c| !c.is_empty()),
            cpuset_mems: Some(resources.cpuset_mems).filter(|m| !m.is_empty()),
            unified: resources.unified.into_iter().collect(),
            ..Default::default()
        };
        let _held = hold(&self.nri).await;
        // the plugins may fail the update, and ask for more
        let asked = match &self.nri {
            Some(n) => n
                .container_updating(self.engine.as_ref(), &r.container_id, &asked_of_plugins)
                .await
                .map_err(|f| Status::internal(f.to_string()))?,
            None => None,
        };
        self.engine
            .container_amend(&r.container_id, spec)
            .await
            .map_err(status)?;
        if let Some(n) = &self.nri {
            n.container_updated(self.engine.as_ref(), &r.container_id, asked)
                .await;
        }
        Ok(Response::new(UpdateContainerResourcesResponse {}))
    }

    async fn reopen_container_log(
        &self,
        req: Request<ReopenContainerLogRequest>,
    ) -> Result<Response<ReopenContainerLogResponse>, Status> {
        self.engine
            .container_reopen_log(&req.get_ref().container_id)
            .await
            .map_err(status)?;
        Ok(Response::new(ReopenContainerLogResponse {}))
    }

    async fn exec_sync(
        &self,
        req: Request<ExecSyncRequest>,
    ) -> Result<Response<ExecSyncResponse>, Status> {
        let r = req.get_ref();
        if r.cmd.is_empty() {
            return Err(Status::invalid_argument("no command"));
        }
        let out = self
            .engine
            .exec_sync(
                &r.container_id,
                &r.cmd,
                u64::try_from(r.timeout.max(0)).unwrap_or(0),
            )
            .await
            .map_err(status)?;
        Ok(Response::new(ExecSyncResponse {
            stdout: out.stdout,
            stderr: out.stderr,
            exit_code: out.exit_code,
        }))
    }

    async fn exec(&self, req: Request<ExecRequest>) -> Result<Response<ExecResponse>, Status> {
        let r = req.get_ref();
        if r.cmd.is_empty() {
            return Err(Status::invalid_argument("no command"));
        }
        if !r.stdin && !r.stdout && !r.stderr {
            return Err(Status::invalid_argument(
                "one of stdin, stdout, stderr is needed",
            ));
        }
        self.cri_container(&r.container_id).await?;
        let token = self.streams.add(Session::Exec {
            container: r.container_id.clone(),
            spec: crate::engine::ExecSpec {
                cmd: r.cmd.clone(),
                tty: r.tty,
                stdin: r.stdin,
                stdout: r.stdout,
                stderr: r.stderr && !r.tty,
            },
        });
        Ok(Response::new(ExecResponse {
            url: self.stream_url("exec", &token),
        }))
    }

    async fn attach(
        &self,
        req: Request<AttachRequest>,
    ) -> Result<Response<AttachResponse>, Status> {
        let r = req.get_ref();
        let c = self.cri_container(&r.container_id).await?;
        if r.stdin && !c.stdin {
            return Err(Status::failed_precondition(
                "the container was created without stdin",
            ));
        }
        let (cm, _): (meta::ContainerMeta, _) = meta::decode(&c.labels)?;
        let token = self.streams.add(Session::Attach {
            container: r.container_id.clone(),
            stdin: r.stdin,
            stdin_once: r.stdin && cm.stdin_once,
            tty: r.tty || c.tty,
            stdout: r.stdout,
            stderr: r.stderr,
        });
        Ok(Response::new(AttachResponse {
            url: self.stream_url("attach", &token),
        }))
    }

    async fn port_forward(
        &self,
        req: Request<PortForwardRequest>,
    ) -> Result<Response<PortForwardResponse>, Status> {
        let r = req.get_ref();
        self.sandbox_meta(&r.pod_sandbox_id).await?;
        // (a port is two channels of one byte on the WebSocket, and a
        // connection each: bounded as the SPDY forwards are)
        if r.port.len() > crate::stream::MAX_FORWARDS {
            return Err(Status::invalid_argument(format!(
                "{} ports: at most {} are forwarded at once",
                r.port.len(),
                crate::stream::MAX_FORWARDS
            )));
        }
        let token = self.streams.add(Session::PortForward {
            pod: r.pod_sandbox_id.clone(),
            ports: r
                .port
                .iter()
                .map(|p| {
                    u16::try_from(*p).ok().filter(|p| *p != 0).ok_or_else(|| {
                        Status::invalid_argument(format!("port {p} is not a TCP port"))
                    })
                })
                .collect::<Result<_, _>>()?,
        });
        Ok(Response::new(PortForwardResponse {
            url: self.stream_url("portforward", &token),
        }))
    }

    async fn container_stats(
        &self,
        req: Request<ContainerStatsRequest>,
    ) -> Result<Response<ContainerStatsResponse>, Status> {
        let c = self.cri_container(&req.get_ref().container_id).await?;
        let stats = self.stats_of(&[c], Each::Named).await?.into_iter().next();
        stats
            .map(|s| Response::new(ContainerStatsResponse { stats: Some(s) }))
            .ok_or_else(|| Status::failed_precondition("the container does not run: no stats"))
    }

    async fn list_container_stats(
        &self,
        req: Request<ListContainerStatsRequest>,
    ) -> Result<Response<ListContainerStatsResponse>, Status> {
        let f = req.get_ref().filter.clone().unwrap_or_default();
        let filter = ContainerFilter {
            id: f.id,
            pod_sandbox_id: f.pod_sandbox_id,
            label_selector: f.label_selector,
            state: None,
        };
        let list = self.containers(Some(&filter)).await?;
        Ok(Response::new(ListContainerStatsResponse {
            stats: self.stats_of(&list, Each::BestEffort).await?,
        }))
    }

    async fn stream_container_stats(
        &self,
        req: Request<StreamContainerStatsRequest>,
    ) -> Result<Response<Self::StreamContainerStatsStream>, Status> {
        let f = req.get_ref().filter.clone().unwrap_or_default();
        let filter = ContainerFilter {
            id: f.id,
            pod_sandbox_id: f.pod_sandbox_id,
            label_selector: f.label_selector,
            state: None,
        };
        let list = self.containers(Some(&filter)).await?;
        Ok(Response::new(once(StreamContainerStatsResponse {
            container_stats: self.stats_of(&list, Each::BestEffort).await?,
        })))
    }

    async fn pod_sandbox_stats(
        &self,
        req: Request<PodSandboxStatsRequest>,
    ) -> Result<Response<PodSandboxStatsResponse>, Status> {
        let (p, _) = self.sandbox_meta(&req.get_ref().pod_sandbox_id).await?;
        Ok(Response::new(PodSandboxStatsResponse {
            stats: self.pods_stats(&[p]).await?.pop(),
        }))
    }

    async fn list_pod_sandbox_stats(
        &self,
        req: Request<ListPodSandboxStatsRequest>,
    ) -> Result<Response<ListPodSandboxStatsResponse>, Status> {
        let f = req.get_ref().filter.clone().unwrap_or_default();
        let filter = PodSandboxFilter {
            id: f.id,
            state: None,
            label_selector: f.label_selector,
        };
        let pods = self.sandboxes(Some(&filter)).await?;
        let stats = self.pods_stats(&pods).await?;
        Ok(Response::new(ListPodSandboxStatsResponse { stats }))
    }

    async fn stream_pod_sandbox_stats(
        &self,
        req: Request<StreamPodSandboxStatsRequest>,
    ) -> Result<Response<Self::StreamPodSandboxStatsStream>, Status> {
        let f = req.get_ref().filter.clone().unwrap_or_default();
        let filter = PodSandboxFilter {
            id: f.id,
            state: None,
            label_selector: f.label_selector,
        };
        let pods = self.sandboxes(Some(&filter)).await?;
        let stats = self.pods_stats(&pods).await?;
        Ok(Response::new(once(StreamPodSandboxStatsResponse {
            pod_sandbox_stats: stats,
        })))
    }

    async fn update_runtime_config(
        &self,
        req: Request<UpdateRuntimeConfigRequest>,
    ) -> Result<Response<UpdateRuntimeConfigResponse>, Status> {
        let cidr = req
            .get_ref()
            .runtime_config
            .as_ref()
            .and_then(|c| c.network_config.as_ref())
            .map(|n| n.pod_cidr.trim())
            .unwrap_or_default();
        let ranges = pod_cidr_ranges(cidr)?;
        // The subnets only mean something to the plugins of a CNI network
        // (their `ipRanges` capability): the engine's own networks have
        // subnets of their own, and a pod CIDR they do not use is refused.
        if !ranges.is_empty() && !self.pod_network.starts_with("cni:") {
            return Err(Status::failed_precondition(format!(
                "velarx: the pod CIDR {cidr} cannot be used: the pods are on the engine's network, which has subnets of its own (start velarx-cri with --pod-network cni: to give the CNI plugins the range)"
            )));
        }
        *self.pod_cidr.locked() = ranges;
        Ok(Response::new(UpdateRuntimeConfigResponse {}))
    }

    async fn status(
        &self,
        req: Request<StatusRequest>,
    ) -> Result<Response<StatusResponse>, Status> {
        let v = self.engine.version().await;
        let cond = |t: &str, ok: bool, reason: &str, msg: String| RuntimeCondition {
            r#type: t.into(),
            status: ok,
            reason: if ok { String::new() } else { reason.into() },
            message: if ok { String::new() } else { msg },
        };
        let err = v.as_ref().err().map(|e| e.to_string()).unwrap_or_default();
        let ok = v.is_ok();
        let network = self.network_ready().await;
        if network.is_ok() {
            *self.network_ready_at.locked() = Some(std::time::Instant::now());
        }
        let mut info = HashMap::new();
        if req.get_ref().verbose {
            if let Ok(v) = &v {
                let mut config = serde_json::json!({
                    "engine": v.version,
                    "api": v.api_version,
                    "ociRuntime": v.oci_runtime,
                    "ociRuntimes": v.oci_runtimes,
                    "cgroupManager": v.cgroup_manager,
                    "podNetwork": self.pod_network,
                    "podCIDR": self.pod_cidr(),
                });
                // (none without --sandbox-image: the engine's infra image is
                // not known here, and an empty name is not one)
                let sandbox_image = &self.settings().sandbox_image;
                if !sandbox_image.is_empty() {
                    config["sandboxImage"] = sandbox_image.clone().into();
                }
                // the plugins of NRI that are connected, in the order they are
                // called
                if let Some(nri) = &self.nri {
                    config["nriPlugins"] = nri
                        .adaptation
                        .plugins()
                        .iter()
                        .map(|p| p.id())
                        .collect::<Vec<_>>()
                        .into();
                }
                info.insert("config".to_string(), config.to_string());
            }
        }
        // the default runtime (its name too) and the others of the engine
        let runtimes: Vec<String> = v
            .as_ref()
            .map(|v| {
                std::iter::once(v.oci_runtime.clone())
                    .chain(v.oci_runtimes.iter().cloned())
                    .filter(|n| !n.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        // the features of each runtime (the unnamed handler is the default
        // runtime); an engine that says nothing of one has none of them
        let handler = |name: &str| {
            let of = if name.is_empty() {
                v.as_ref().map(|v| v.oci_runtime.as_str()).unwrap_or("")
            } else {
                name
            };
            let support = v
                .as_ref()
                .ok()
                .and_then(|v| v.handler_support.iter().find(|h| h.name == of));
            RuntimeHandler {
                name: name.into(),
                features: Some(RuntimeHandlerFeatures {
                    recursive_read_only_mounts: support
                        .is_some_and(|h| h.recursive_read_only_mounts),
                    user_namespaces: support.is_some_and(|h| h.user_namespaces),
                }),
            }
        };
        Ok(Response::new(StatusResponse {
            status: Some(RuntimeStatus {
                conditions: vec![
                    cond("RuntimeReady", ok, "EngineUnavailable", err.clone()),
                    match &network {
                        Err(why) if ok && !self.network_within_grace() => {
                            cond("NetworkReady", false, "NetworkPluginNotReady", why.clone())
                        }
                        _ => cond("NetworkReady", ok, "EngineUnavailable", err),
                    },
                ],
            }),
            info,
            runtime_handlers: std::iter::once(String::new())
                .chain(runtimes)
                .map(|n| handler(&n))
                .collect(),
            features: Some(RuntimeFeatures {
                supplemental_groups_policy: true,
                user_namespaces_host_network: true,
                mount_options: true,
            }),
        }))
    }

    async fn checkpoint_container(
        &self,
        req: Request<CheckpointContainerRequest>,
    ) -> Result<Response<CheckpointContainerResponse>, Status> {
        self.may_checkpoint(false)?;
        let r = req.get_ref();
        if r.location.is_empty() {
            return Err(Status::invalid_argument("no location"));
        }
        self.engine
            .container_checkpoint(&r.container_id, &r.location)
            .await
            .map_err(status)?;
        Ok(Response::new(CheckpointContainerResponse {}))
    }

    async fn checkpoint_pod(
        &self,
        req: Request<CheckpointPodRequest>,
    ) -> Result<Response<CheckpointPodResponse>, Status> {
        self.may_checkpoint(false)?;
        let r = req.get_ref();
        if let Some(key) = r.options.keys().min() {
            return Err(Status::invalid_argument(format!(
                "velarx has no checkpoint option {key:?}"
            )));
        }
        if r.output_path.is_empty() {
            return Err(Status::invalid_argument("no output path"));
        }
        if r.container_ids.is_empty() {
            return Err(Status::invalid_argument("no container to checkpoint"));
        }
        let (pod, sm) = self.sandbox_meta(&r.pod_sandbox_id).await?;
        if !sandbox_ready(&pod) {
            return Err(Status::failed_precondition(format!(
                "the sandbox {} is not ready",
                pod.id
            )));
        }
        let mut members = Vec::new();
        for id in &r.container_ids {
            let c = self.cri_container(id).await?;
            if c.pod_id != pod.id {
                return Err(Status::invalid_argument(format!(
                    "the container {} is not in the sandbox {}",
                    c.id, pod.id
                )));
            }
            if run_state(&c) != RunState::Running {
                return Err(Status::failed_precondition(format!(
                    "the container {} is not running",
                    c.id
                )));
            }
            if members
                .iter()
                .any(|m: &velarx_proto::workload::ContainerRecord| m.id == c.id)
            {
                return Err(Status::invalid_argument(format!(
                    "the container {} is more than once in the request",
                    c.id
                )));
            }
            members.push(c);
        }
        let (_, labels): (meta::SandboxMeta, _) = meta::decode(&pod.spec.labels)?;
        let manifest = meta::PodCheckpoint {
            version: meta::POD_CHECKPOINT_VERSION,
            checkpointed_at: now_ns(),
            sandbox: sm,
            labels,
            hostname: pod.spec.hostname.clone().unwrap_or_default(),
            host_network: pod.host_network,
            host_ipc: pod.host_ipc,
            host_pid: pod.host_pid,
            shared_pid: pod.spec.share_pid,
            ips: pod.ips.clone(),
            containers: members
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    let (cm, labels): (meta::ContainerMeta, _) = meta::decode(&c.labels)?;
                    Ok::<_, meta::MetaError>(meta::CheckpointedContainer {
                        meta: cm,
                        labels,
                        image_id: c.image_id.clone(),
                        archive: format!("{i}.tar"),
                    })
                })
                .collect::<Result<_, _>>()?,
        };
        let manifest = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| Status::internal(format!("the manifest: {e}")))?;
        let ids: Vec<String> = members.into_iter().map(|c| c.id).collect();
        // The containers are paused while this runs, and resumed when it
        // ends: a task of its own, so that a caller whose deadline passed
        // does not leave the pod frozen.
        let engine = self.engine.clone();
        let output = r.output_path.clone();
        tokio::spawn(async move { engine.pod_checkpoint(&ids, &output, &manifest).await })
            .await
            .map_err(|e| Status::internal(format!("the checkpoint: {e}")))?
            .map_err(status)?;
        Ok(Response::new(CheckpointPodResponse {}))
    }

    async fn restore_pod(
        &self,
        req: Request<RestorePodRequest>,
    ) -> Result<Response<RestorePodResponse>, Status> {
        self.may_checkpoint(true)?;
        let r = req.into_inner();
        if let Some(key) = r.options.keys().min() {
            return Err(Status::invalid_argument(format!(
                "velarx has no restore option {key:?}"
            )));
        }
        let config = r
            .config
            .ok_or_else(|| Status::invalid_argument("no sandbox config"))?;
        if r.container_configs.is_empty() {
            return Err(Status::invalid_argument("no container configs"));
        }
        let manifest = self
            .engine
            .pod_checkpoint_manifest(&r.checkpoint_path)
            .await
            .map_err(status)?;
        let saved: meta::PodCheckpoint = serde_json::from_slice(&manifest).map_err(|e| {
            Status::invalid_argument(format!(
                "{} is not a pod checkpoint of velarx: {e}",
                r.checkpoint_path
            ))
        })?;
        if saved.version != meta::POD_CHECKPOINT_VERSION {
            return Err(Status::invalid_argument(format!(
                "{} is a pod checkpoint of version {}, velarx restores version {}",
                r.checkpoint_path,
                saved.version,
                meta::POD_CHECKPOINT_VERSION
            )));
        }
        if saved.sandbox.runtime_handler != r.runtime_handler {
            return Err(Status::invalid_argument(format!(
                "the pod was checkpointed with the runtime handler {:?}, not {:?}",
                saved.sandbox.runtime_handler, r.runtime_handler
            )));
        }
        // each container of the request is one of the checkpoint, by name,
        // and is what was running
        let mut plan = Vec::new();
        for cc in &r.container_configs {
            let name = cc.metadata.as_ref().map(|m| m.name.as_str()).unwrap_or("");
            if name.is_empty() {
                return Err(Status::invalid_argument("a container config has no name"));
            }
            if plan.iter().any(|(n, _, _): &(&str, _, _)| *n == name) {
                return Err(Status::invalid_argument(format!(
                    "the container {name} is more than once in the request"
                )));
            }
            let Some(was) = saved.containers.iter().find(|c| c.meta.name == name) else {
                return Err(Status::invalid_argument(format!(
                    "the checkpoint has no container {name}"
                )));
            };
            check_restored_config(name, cc, &was.meta)?;
            plan.push((name, cc, was));
        }
        if let Some(missing) = saved
            .containers
            .iter()
            .find(|c| !plan.iter().any(|(n, _, _)| *n == c.meta.name))
        {
            return Err(Status::invalid_argument(format!(
                "the request has no config for the container {} of the checkpoint",
                missing.meta.name
            )));
        }
        let pod = self
            .run_pod_sandbox(Request::new(RunPodSandboxRequest {
                config: Some(config.clone()),
                runtime_handler: r.runtime_handler.clone(),
            }))
            .await?
            .into_inner()
            .pod_sandbox_id;
        let restored = async {
            let mut restored = Vec::new();
            for (name, cc, was) in plan {
                let request = CreateContainerRequest {
                    pod_sandbox_id: pod.clone(),
                    config: Some(cc.clone()),
                    sandbox_config: Some(config.clone()),
                };
                // (a restored container is made at its start)
                let stage = Then::Stage(r.checkpoint_path.clone(), was.archive.clone());
                let id = self
                    .create_in_sandbox(&request, stage)
                    .await?
                    .into_inner()
                    .container_id;
                restored.push(RestoredContainer {
                    name: name.to_string(),
                    container_id: id,
                });
            }
            Ok::<_, Status>(restored)
        }
        .await;
        match restored {
            Ok(restored_containers) => Ok(Response::new(RestorePodResponse {
                pod_sandbox_id: pod,
                restored_containers,
            })),
            Err(e) => {
                if let Err(gone) = self.engine.pod_remove(&pod).await {
                    tracing::warn!("cannot remove the sandbox {pod} of a failed restore: {gone}");
                }
                Err(e)
            }
        }
    }

    async fn get_container_events(
        &self,
        _req: Request<GetEventsRequest>,
    ) -> Result<Response<Self::GetContainerEventsStream>, Status> {
        let mut rx = self.engine.events().await.map_err(status)?;
        // the sandboxes of the CRI: those there are, and the ones created
        // from now on (an event of the removal comes when the pod is gone)
        let mut sandboxes: std::collections::HashSet<String> = self
            .sandboxes(None)
            .await?
            .into_iter()
            .map(|p| p.id)
            .collect();
        let engine = self.engine.clone();
        let creations = self.creations.clone();
        let metrics = self.metrics.clone();
        let (tx, out) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            // (a kubelet that went away ends the relay at once, and with it
            // the events of the engine)
            loop {
                let ev = tokio::select! {
                    ev = rx.recv() => ev,
                    () = tx.closed() => return,
                };
                let ev = match ev {
                    Some(Followed::Event(ev)) => ev,
                    Some(Followed::Missed(n)) => {
                        tracing::warn!(
                            "the events of the engine relayed to the kubelet missed {n}"
                        );
                        if let Some(m) = &metrics {
                            m.events_missed(n);
                        }
                        continue;
                    }
                    None => return,
                };
                let msg = match relayed(engine.as_ref(), &creations, &mut sandboxes, ev).await {
                    Ok(Some(msg)) => msg,
                    Ok(None) => continue,
                    Err(e) => {
                        // the kubelet asks for the events again
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                };
                if tx.send(Ok(msg)).await.is_err() {
                    return;
                }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(out),
        )))
    }

    async fn list_metric_descriptors(
        &self,
        _req: Request<ListMetricDescriptorsRequest>,
    ) -> Result<Response<ListMetricDescriptorsResponse>, Status> {
        let descriptors = self.engine.metric_descriptors().await.map_err(status)?;
        Ok(Response::new(ListMetricDescriptorsResponse {
            descriptors: descriptors
                .iter()
                .filter(|d| metric_included(&d.name, &self.included_pod_metrics))
                .map(metric_descriptor_of)
                .collect(),
        }))
    }

    async fn list_pod_sandbox_metrics(
        &self,
        _req: Request<ListPodSandboxMetricsRequest>,
    ) -> Result<Response<ListPodSandboxMetricsResponse>, Status> {
        Ok(Response::new(ListPodSandboxMetricsResponse {
            pod_metrics: self.pods_metrics().await?,
        }))
    }

    async fn stream_pod_sandbox_metrics(
        &self,
        _req: Request<StreamPodSandboxMetricsRequest>,
    ) -> Result<Response<Self::StreamPodSandboxMetricsStream>, Status> {
        Ok(Response::new(once(StreamPodSandboxMetricsResponse {
            pod_sandbox_metrics: self.pods_metrics().await?,
        })))
    }

    async fn runtime_config(
        &self,
        _req: Request<RuntimeConfigRequest>,
    ) -> Result<Response<RuntimeConfigResponse>, Status> {
        let v = self.engine.version().await.map_err(status)?;
        let driver = if v.cgroup_manager == velarx_proto::system::CgroupManager::Systemd {
            CgroupDriver::Systemd
        } else {
            CgroupDriver::Cgroupfs
        };
        Ok(Response::new(RuntimeConfigResponse {
            linux: Some(LinuxRuntimeConfiguration {
                cgroup_driver: driver as i32,
            }),
        }))
    }

    async fn update_pod_sandbox_resources(
        &self,
        req: Request<UpdatePodSandboxResourcesRequest>,
    ) -> Result<Response<UpdatePodSandboxResourcesResponse>, Status> {
        let r = req.get_ref();
        let (p, _) = self.sandbox_meta(&r.pod_sandbox_id).await?;
        let Some(lin) = r.resources.as_ref() else {
            return Ok(Response::new(UpdatePodSandboxResourcesResponse {}));
        };
        let resources = sandbox_resources_of(lin, "a pod")?;
        let overhead = match &r.overhead {
            Some(o) => overhead_resources_of(o)?,
            None => Default::default(),
        };
        let _held = hold(&self.nri).await;
        // the plugins may fail the update: the limits are not changed then
        let seen = match &self.nri {
            Some(n) => n
                .pod_updating(
                    self.engine.as_ref(),
                    &p.id,
                    &crate::nri::view::resources(&overhead),
                    &crate::nri::view::resources(&resources),
                )
                .await
                .map_err(|f| Status::internal(f.to_string()))?,
            None => None,
        };
        // the limits of the cgroup of the pod are replaced; the OOM score of
        // the sandbox is not applied (docs/CRI.md)
        self.engine
            .pod_update(&p.id, &sandbox_limits(&resources, &overhead))
            .await
            .map_err(status)?;
        if let Some(n) = &self.nri {
            n.pod_updated(seen).await;
        }
        Ok(Response::new(UpdatePodSandboxResourcesResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_container_that_ended_is_the_action_the_engine_reports() {
        assert_eq!(
            event_type("died", false),
            Some(ContainerEventType::ContainerStoppedEvent)
        );
        // (Docker's word is not the engine's)
        assert_eq!(event_type("die", false), None);
        assert_eq!(event_type("died", true), None);
        assert_eq!(
            event_type("stop", true),
            Some(ContainerEventType::ContainerStoppedEvent)
        );
        assert_eq!(event_type("stop", false), None);
    }
}
