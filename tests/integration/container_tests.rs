// SPDX-License-Identifier: Apache-2.0
//! Integration tests for container operations

#[tokio::test]
async fn test_create_container_request_defaults() {
    use velarx_wire::request::CreateContainerRequest;

    let req = CreateContainerRequest::default();

    assert!(req.id.is_none());
    assert!(req.name.is_none());
    assert!(req.command.is_empty());
    assert!(req.entrypoint.is_empty());
    assert!(req.env.is_empty());
    assert!(!req.tty);
    assert!(!req.privileged);
    assert!(!req.read_only_rootfs);
    assert_eq!(req.userns_mode, velarx_wire::request::UsernsChoice::Host);
}

#[tokio::test]
async fn test_resource_limits_serialization() {
    use velarx_wire::request::ResourceLimits;

    let limits = ResourceLimits {
        memory: Some(1024 * 1024 * 512), // 512 MB
        memory_swap: Some(1024 * 1024 * 1024),
        cpu_shares: Some(1024),
        cpu_quota: Some(50000),
        cpu_period: Some(100000),
        cpuset_cpus: Some("0-3".to_string()),
        cpuset_mems: Some("0".to_string()),
        ..Default::default()
    };

    let json = serde_json::to_string(&limits).unwrap();
    let parsed: ResourceLimits = serde_json::from_str(&json).unwrap();

    assert_eq!(parsed.memory, limits.memory);
    assert_eq!(parsed.cpu_shares, limits.cpu_shares);
    assert_eq!(parsed.cpuset_cpus, limits.cpuset_cpus);
}

#[test]
fn test_container_error_display() {
    use velarx_core::services::ContainerError;

    let err = ContainerError::NotFound("test-container".to_string());
    assert!(err.to_string().contains("test-container"));

    let err = ContainerError::AlreadyExists("existing".to_string());
    assert!(err.to_string().contains("existing"));

    let err = ContainerError::NotRunning("stopped".to_string());
    assert!(err.to_string().contains("stopped"));
}

#[test]
fn test_port_mapping_serialization() {
    use velarx_wire::request::PortMapping;

    let port = PortMapping {
        container_port: 8080,
        host_port: Some(80),
        host_ip: "0.0.0.0".to_string(),
        protocol: "tcp".to_string(),
    };

    let json = serde_json::to_string(&port).unwrap();
    let parsed: PortMapping = serde_json::from_str(&json).unwrap();

    assert_eq!(parsed.container_port, 8080);
    assert_eq!(parsed.host_port, Some(80));
    assert_eq!(parsed.protocol, "tcp");
}

#[test]
fn test_health_check_serialization() {
    use velarx_proto::health::Healthcheck;

    let health = Healthcheck {
        test: vec![
            "CMD".to_string(),
            "curl".to_string(),
            "localhost".to_string(),
        ],
        interval_ns: 30_000_000_000, // 30s in ns
        timeout_ns: 10_000_000_000,
        start_period_ns: 0,
        retries: 3,
        start_interval_ns: 0,
        ..Default::default()
    };

    let json = serde_json::to_string(&health).unwrap();
    let parsed: Healthcheck = serde_json::from_str(&json).unwrap();

    assert_eq!(parsed.test.len(), 3);
    assert_eq!(parsed.retries, 3);
}

#[test]
fn test_restart_policy_serialization() {
    use velarx_wire::request::RestartPolicy;

    let policy = RestartPolicy {
        name: "on-failure".to_string(),
        maximum_retry_count: 5,
    };

    let json = serde_json::to_string(&policy).unwrap();
    let parsed: RestartPolicy = serde_json::from_str(&json).unwrap();

    assert_eq!(parsed.name, "on-failure");
    assert_eq!(parsed.maximum_retry_count, 5);
}

mod resource_conversion_tests {
    use velarx_wire::request::{ResourceLimits, ThrottleDevice};

    /// Test that ThrottleDevice can be serialized and deserialized
    #[test]
    fn test_throttle_device_serialization() {
        let device = ThrottleDevice {
            path: "/dev/sda".to_string(),
            rate: 1048576, // 1 MB/s
        };

        let json = serde_json::to_string(&device).unwrap();
        let parsed: ThrottleDevice = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed.path, "/dev/sda");
        assert_eq!(parsed.rate, 1048576);
    }

    /// Test ResourceLimits with blkio device limits
    #[test]
    fn test_resource_limits_with_blkio_devices() {
        let limits = ResourceLimits {
            memory: Some(1024 * 1024 * 512),
            blkio_device_read_bps: vec![ThrottleDevice {
                path: "/dev/sda".to_string(),
                rate: 1048576,
            }],
            blkio_device_write_bps: vec![ThrottleDevice {
                path: "/dev/sda".to_string(),
                rate: 2097152,
            }],
            blkio_device_read_iops: vec![ThrottleDevice {
                path: "/dev/sda".to_string(),
                rate: 1000,
            }],
            blkio_device_write_iops: vec![ThrottleDevice {
                path: "/dev/sda".to_string(),
                rate: 2000,
            }],
            ..Default::default()
        };

        let json = serde_json::to_string(&limits).unwrap();
        let parsed: ResourceLimits = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed.blkio_device_read_bps.len(), 1);
        assert_eq!(parsed.blkio_device_read_bps[0].path, "/dev/sda");
        assert_eq!(parsed.blkio_device_read_bps[0].rate, 1048576);

        assert_eq!(parsed.blkio_device_write_bps.len(), 1);
        assert_eq!(parsed.blkio_device_write_bps[0].rate, 2097152);

        assert_eq!(parsed.blkio_device_read_iops.len(), 1);
        assert_eq!(parsed.blkio_device_read_iops[0].rate, 1000);

        assert_eq!(parsed.blkio_device_write_iops.len(), 1);
        assert_eq!(parsed.blkio_device_write_iops[0].rate, 2000);
    }
}

/// A container service over the database of `e` whose OCI runtime is a
/// program that notes each call in the file `asked` and fails; the image
/// `img` is in the database.  The records `record` makes use that runtime.
struct WithRuntime {
    containers: std::sync::Arc<velarx_core::services::ContainerService>,
    network: std::sync::Arc<velarx_runtime::network::engine::ContainerNetworks>,
    volumes: std::sync::Arc<velarx_core::services::VolumeService>,
    asked: std::path::PathBuf,
    runtime: std::path::PathBuf,
}

impl WithRuntime {
    async fn new(e: &super::common::Env, tmp: &std::path::Path) -> Self {
        Self::with(e, tmp, Default::default()).await
    }

    /// The same, for an engine that holds the lock of the store (`store_lock`)
    /// while it makes a container, as the daemon and the commands do.
    async fn with_store_lock(e: &super::common::Env, tmp: &std::path::Path) -> Self {
        let supervision = velarx_core::services::Supervision {
            store_lock: Some(tmp.join("storage.lock")),
            ..Default::default()
        };
        Self::with(e, tmp, supervision).await
    }

    async fn with(
        e: &super::common::Env,
        tmp: &std::path::Path,
        supervision: velarx_core::services::Supervision,
    ) -> Self {
        Self::with_drivers(e, tmp, supervision, Default::default()).await
    }

    /// The same, with the drivers on sockets of `remote` (name, socket).
    async fn with_drivers(
        e: &super::common::Env,
        tmp: &std::path::Path,
        supervision: velarx_core::services::Supervision,
        remote: std::collections::BTreeMap<String, std::path::PathBuf>,
    ) -> Self {
        use std::sync::Arc;
        use velarx_core::services::{ContainerParts, ContainerService, VolumeService};
        use velarx_db::ImageRecord;

        let asked = tmp.join("asked");
        let runtime = tmp.join("runtime");
        velarx_base::testing::write_script(
            &runtime,
            &format!("echo \"$*\" >> {}\nexit 1", asked.display()),
        );
        let digest = |n: u8| -> velarx_types::digest::Digest {
            format!("sha256:{}", format!("{n:02x}").repeat(32))
                .parse()
                .unwrap()
        };
        e.db.insert_image(&ImageRecord {
            id: "img".into(),
            manifest_digest: digest(1),
            config_digest: digest(2),
            created_at: "2024-01-01T00:00:00Z".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        let volumes = Arc::new(VolumeService::new(e.db.clone(), tmp.join("volumes")).unwrap());
        let userns = Arc::new(velarx_runtime::userns::UserNamespaceManager::new(
            e.db.clone(),
            &Default::default(),
        ));
        let net = Arc::new(
            velarx_runtime::network::engine::ContainerNetworks::new(
                e.db.clone(),
                velarx_runtime::network::engine::EngineOptions {
                    state_dir: tmp.join("state"),
                    bridge: Default::default(),
                    table: "velarx".into(),
                    helper_exe: "velarx".into(),
                    cni: Default::default(),
                    remote: remote.into_iter().collect(),
                },
            )
            .unwrap(),
        );
        let containers = Arc::new(
            ContainerService::new(ContainerParts {
                db: e.db.clone(),
                image_service: Arc::new((*e.service).clone()),
                userns_manager: userns,
                root_dir: tmp.join("root"),
                state_dir: tmp.join("state"),
                cgroup_manager: None,
                network: net.clone(),
                volume_service: volumes.clone(),
            })
            .unwrap()
            .with_supervision(supervision),
        );
        Self {
            containers,
            network: net,
            volumes,
            asked,
            runtime,
        }
    }

    fn record(&self, id: &str, state: velarx_db::RecordState) -> velarx_db::ContainerRecord {
        use velarx_runtime::container::ContainerConfig;
        velarx_db::ContainerRecord {
            id: id.into(),
            name: Some(id.into()),
            image_id: "img".into(),
            config: serde_json::to_string(&ContainerConfig {
                id: id.into(),
                image: "img".into(),
                runtime: Some(self.runtime.clone()),
                ..Default::default()
            })
            .unwrap(),
            state,
            pid: None,
            created_at: "2024-01-01T00:00:00Z".into(),
            started_at: None,
            finished_at: None,
            exit_code: None,
        }
    }

    /// How many times the runtime was asked for a state.
    fn states_asked(&self) -> usize {
        std::fs::read_to_string(&self.asked)
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains(" state "))
            .count()
    }
}

/// Listing and inspecting containers asks the OCI runtime only for a
/// container the record says is alive: a created one is not in the runtime,
/// and a stopped one has nothing to tell.  The runtime here is a program
/// that notes it was run; the running container is the control that shows the
/// test sees an ask.
#[tokio::test]
async fn test_the_runtime_is_asked_only_for_a_container_that_can_be_in_it() {
    use velarx_db::RecordState;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let (containers, asked) = (&with.containers, &with.asked);
    let record = |id: &str, state: RecordState| with.record(id, state);
    for (id, state) in [
        ("created", RecordState::Created),
        ("stopped", RecordState::Stopped),
        ("exited", RecordState::Exited),
        ("initialized", RecordState::Initialized),
    ] {
        e.db.insert_container(&record(id, state)).await.unwrap();
    }

    let listed = containers.list(true).await.unwrap();
    assert_eq!(listed.len(), 4);
    for id in ["created", "stopped", "exited", "initialized"] {
        let found = containers.inspect(id).await.unwrap();
        assert_eq!(
            found.state,
            listed.iter().find(|c| c.id == id).unwrap().state
        );
    }
    assert!(
        !asked.exists(),
        "the runtime was asked for containers it cannot have"
    );

    e.db.insert_container(&record("running", RecordState::Running))
        .await
        .unwrap();
    containers.inspect("running").await.unwrap();
    assert!(
        asked.exists(),
        "the runtime is asked for a running container"
    );
}

/// A listing asks the runtime once for each container that runs, and a
/// listing that also needs the state of each (the one a stats sample
/// starts from) has it from that ask, not from another.
#[tokio::test]
async fn test_a_listing_asks_the_runtime_once_for_each_running_container() {
    use velarx_db::RecordState;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    for n in 0..12 {
        e.db.insert_container(&with.record(&format!("running{n}"), RecordState::Running))
            .await
            .unwrap();
    }
    e.db.insert_container(&with.record("exited", RecordState::Exited))
        .await
        .unwrap();
    let listed = with.containers.list_observed(true).await.unwrap();
    assert_eq!(listed.len(), 13);
    assert_eq!(with.states_asked(), 12);
    let running = with.containers.list_observed(false).await.unwrap();
    assert_eq!(running.len(), 12);
    assert_eq!(with.states_asked(), 24);
}

/// A lock released by its holder is free at once, also while a child that
/// was forked while it was held has not exec'd (the child has a copy of the
/// descriptor, and a flock only closed would go with the last copy): the
/// holder unlocks it.
#[tokio::test]
async fn a_pod_lock_is_free_while_a_child_forked_while_it_was_held_has_not_exec_d() {
    use velarx_core::services::{CreateContainerRequest, PodService, PodSpec};

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let pods = PodService::new(with.containers.clone(), tmp.path().join("pods-root"));
    let id = pods
        .create(PodSpec {
            name: "p".into(),
            no_infra: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let joining = pods
        .prepare_member(&mut CreateContainerRequest {
            pod: Some("p".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .unwrap();

    // a child forked now stops before its exec until told to go on
    let (ready_r, ready_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    let (go_r, go_w) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    let mut cmd = std::process::Command::new("true");
    velarx_sys::spawn::pre_exec(&mut cmd, move |_| {
        let mut byte = [0u8];
        rustix::io::write(&ready_w, &[1])?;
        rustix::io::read(&go_r, &mut byte)?;
        Ok(())
    });
    let spawning = std::thread::spawn(move || cmd.status());
    let mut byte = [0u8];
    rustix::io::read(&ready_r, &mut byte).unwrap();
    drop(joining);

    // released by its holder, though the child still has its copy
    let f = std::fs::File::open(tmp.path().join(format!("pods-root/pods/.{id}.op.lock"))).unwrap();
    let free = rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive);
    rustix::io::write(&go_w, &[1]).unwrap();
    assert!(spawning.join().unwrap().unwrap().success());
    free.expect("the copy of the child held the lock");
}

/// A container made for a pod holds the pod's operation lock (the one a
/// removal of the pod holds all through) from its preparation to its
/// join: a removal comes before it (the pod is gone, the create refused)
/// or after it (the container goes with the pod), never in the middle.
#[tokio::test]
async fn test_a_container_made_for_a_pod_holds_the_operation_lock_of_the_pod() {
    use velarx_core::services::{CreateContainerRequest, PodError, PodService, PodSpec};

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let pods = PodService::new(with.containers.clone(), tmp.path().join("pods-root"));
    let id = pods
        .create(PodSpec {
            name: "p".into(),
            no_infra: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let request = || CreateContainerRequest {
        pod: Some("p".into()),
        ..Default::default()
    };

    // while it joins, no other operation on the pod runs (the lock is
    // asked for without waiting: a held one says so)
    let joining = pods.prepare_member(&mut request()).await.unwrap().unwrap();
    assert_eq!(joining.id(), id);
    let lock = tmp.path().join(format!("pods-root/pods/.{id}.op.lock"));
    let try_lock = || {
        let f = std::fs::File::open(&lock).unwrap();
        rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive).map(|_| f)
    };
    assert_eq!(try_lock().unwrap_err(), rustix::io::Errno::WOULDBLOCK);
    pods.add_container(joining.id(), "c1").await.unwrap();
    drop(joining);
    // (released)
    drop(try_lock().unwrap());

    // a removal (which holds the lock all through) asked for while a
    // container joins waits for it: the member is there to go with the pod
    let joining = pods.prepare_member(&mut request()).await.unwrap().unwrap();
    let (removed, joined) = tokio::join!(
        async {
            let _op = pods.lock_operation(&id).await.unwrap();
            let members = pods.get(&id).await.unwrap().container_ids;
            pods.remove(&id, true).await.unwrap();
            members
        },
        async {
            let joined = pods.add_container(joining.id(), "c2").await;
            drop(joining);
            joined
        }
    );
    joined.unwrap();
    assert_eq!(removed, ["c1", "c2"]);

    // a removal that came first leaves nothing to join
    let id = pods
        .create(PodSpec {
            name: "p".into(),
            no_infra: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let op = pods.lock_operation(&id).await.unwrap();
    let mut asked = request();
    let (joined, ()) = tokio::join!(pods.prepare_member(&mut asked), async {
        pods.remove(&id, true).await.unwrap();
        drop(op);
    });
    let err = joined.unwrap_err();
    assert!(matches!(err, PodError::NotFound(_)), "{err:?}");
}

/// The listing of the running containers (the paused ones too) is made of
/// the rows of those that can be alive: a stopped container is not read.
#[tokio::test]
async fn test_the_alive_listing_has_the_running_and_the_paused() {
    use velarx_db::RecordState;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    for (id, state) in [
        ("running", RecordState::Running),
        ("paused", RecordState::Paused),
        ("exited", RecordState::Exited),
        ("created", RecordState::Created),
    ] {
        e.db.insert_container(&with.record(id, state))
            .await
            .unwrap();
    }
    let mut alive: Vec<_> = with
        .containers
        .list_alive_observed()
        .await
        .unwrap()
        .into_iter()
        .map(|(c, _)| c.id)
        .collect();
    alive.sort();
    assert_eq!(alive, ["paused", "running"]);
    // (the runtime is asked for those two only)
    assert_eq!(with.states_asked(), 2);
}

/// A request to create a container on the root file system `rootfs` that
/// mounts `mount`, as the podman API makes it: the volume is resolved
/// before the request.
fn create_on_volume(
    rootfs: &std::path::Path,
    mount: velarx_core::services::MountConfig,
) -> velarx_wire::request::CreateContainerRequest {
    velarx_wire::request::CreateContainerRequest {
        image: rootfs.display().to_string(),
        rootfs: true,
        mounts: vec![mount],
        ..Default::default()
    }
}

/// The volume `v` made, and the mount of it at `/x` that a request carries.
async fn volume_mount(with: &WithRuntime) -> velarx_core::services::MountConfig {
    volume_mount_as(with, "v:/x").await
}

/// The volume `v` made, and the mount `arg` of it that a request carries.
async fn volume_mount_as(with: &WithRuntime, arg: &str) -> velarx_core::services::MountConfig {
    use velarx_core::services::{MountSpec, VolumeDriver, VolumeState};
    with.volumes
        .create(
            "v",
            VolumeDriver::Local,
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    // (a volume that is used already: the create does not give it an owner,
    // which a test that is not root of its user namespace could not do)
    with.volumes
        .set_state("v", &VolumeState::default())
        .await
        .unwrap();
    with.volumes
        .resolve_mount(MountSpec::parse_volume_arg(arg).unwrap())
        .await
        .unwrap()
}

/// A create holds the lock of the volumes, shared, until its row is
/// stored: it waits for the holder of the lock, exclusive, and a rename
/// that comes after it is refused.
#[tokio::test]
async fn test_a_create_holds_its_volumes_and_a_rename_is_refused() {
    use velarx_core::services::VolumeError;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    let mount = volume_mount(&with).await;
    let lock = with.volumes.lock_path().to_path_buf();
    let held = velarx_storage::StorageLock::exclusive(&lock).await.unwrap();
    let creating = {
        let containers = with.containers.clone();
        let req = create_on_volume(&rootfs, mount);
        tokio::spawn(async move { containers.create(req).await })
    };
    // (asleep in the lock, and so not ended while it is held)
    super::common::wait_for_lock_waiter(&lock).await;
    assert!(!creating.is_finished());
    assert!(with.containers.list(true).await.unwrap().is_empty());
    drop(held);
    creating.await.unwrap().unwrap();
    let err = with.volumes.rename("v", "w").await.unwrap_err();
    assert!(matches!(err, VolumeError::InUse(_)), "{err:?}");
}

/// A create syncs the file system of the bundle before its row and then the
/// log of the store when its container stays, so that the row and the files
/// it names survive a crash of the machine and the row never reaches the
/// disk before them, and not when the container is thrown away (`--rm`, a
/// build step).
#[tokio::test]
async fn test_a_create_syncs_its_bundle_and_the_log_only_for_a_container_that_stays() {
    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    // (the directory of the volumes is a link: its target is synced)
    let volumes = tmp.path().join("real-volumes");
    std::fs::create_dir(&volumes).unwrap();
    std::os::unix::fs::symlink(&volumes, tmp.path().join("volumes")).unwrap();
    let volumes = volumes.canonicalize().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    let syncs = || velarx_db::testing::LOG_SYNCS.with(|s| s.take());
    let id = |n: u8| format!("{n:02x}").repeat(32);
    // (the step of a build that runs: its hold lives)
    let _hold = velarx_content::pull::holds::Hold::create(&e.staging, "build-1").unwrap();
    let throw_aways: [fn(&mut velarx_wire::request::CreateContainerRequest); 3] = [
        |r| r.auto_remove = true,
        |r| r.volatile = true,
        |r| r.build_hold = Some("build-1".into()),
    ];
    for (n, throw_away) in throw_aways.into_iter().enumerate() {
        let mut req = create_with_id(&rootfs, &id(n as u8 + 1));
        throw_away(&mut req);
        with.containers.create(req).await.unwrap();
        assert_eq!(syncs(), [], "throw-away {n}");
    }
    let plain = with
        .containers
        .create(create_with_id(&rootfs, &id(8)))
        .await
        .unwrap();
    let bundle = with.containers.bundle_dir(&plain);
    assert_eq!(
        syncs(),
        [(vec![bundle, volumes.clone()], None), (vec![], None)]
    );
    // (a writable layer over the directory, a sub path of a volume)
    let mut req = create_with_id(&rootfs, &id(9));
    req.image.push_str(":O");
    let mut mount = volume_mount(&with).await;
    syncs();
    let data = with.volumes.get("v").await.unwrap().mountpoint;
    std::fs::create_dir(data.join("sub")).unwrap();
    mount.subpath = Some("sub".into());
    req.mounts = vec![mount];
    let id = with.containers.create(req).await.unwrap();
    // (the directories of its files and of its volumes' data, each file
    // system synced once; a store in memory has no log)
    let w = with.containers.writable_paths(&id).unwrap();
    let mut files = vec![
        with.containers.bundle_dir(&id),
        with.containers.secrets_dir_of(&id),
        volumes,
        w.upper,
    ];
    files.extend(w.work);
    files.extend([data.clone(), data.join("sub")]);
    // (those not there are not opened: a container with no secrets)
    files.retain(|f| f.exists());
    assert_eq!(syncs(), [(files, None), (vec![], None)]);
}

/// A create that asks for no runtime records the default one: a later command,
/// whose default can be another, uses it (`runtimes.bats` changes it).
#[tokio::test]
async fn test_a_create_records_the_default_runtime() {
    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    let id = with
        .containers
        .create(create_with_id(&rootfs, &"0a".repeat(32)))
        .await
        .unwrap();
    let record = e.db.get_container(&id).await.unwrap();
    let config: velarx_runtime::container::ContainerConfig =
        serde_json::from_str(&record.config).unwrap();
    assert_eq!(
        config.runtime.as_deref(),
        Some(with.containers.runtime().runtime_path())
    );
}

/// A create records the users of its secrets with its row, in one step: a
/// `secret rm` of another secret (which drops the users of no container)
/// keeps them, a create that fails (its name or its id in use) records
/// none, and one of a secret removed since is refused.
#[tokio::test]
async fn test_a_create_records_the_users_of_its_secrets_with_its_row() {
    use velarx_core::services::{CreateSecretOptions, SecretError, SecretStore};
    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    let secrets = SecretStore::new(e.db.clone(), tmp.path().join("secrets"))
        .await
        .unwrap();
    let mut ids = Vec::new();
    for name in ["used", "other", "free"] {
        let opts = CreateSecretOptions::default();
        ids.push(secrets.create(name, opts, b"x").await.unwrap());
    }
    let create = |n: u8, name: &str, secret: &str| {
        let mut req = create_with_id(&rootfs, &format!("{n:02x}").repeat(32));
        req.name = Some(name.into());
        req.secret_ids = vec![secret.into()];
        with.containers.create(req)
    };
    create(1, "c", &ids[0]).await.unwrap();
    secrets.remove("other").await.unwrap();
    let refused = secrets.remove("used").await;
    assert!(
        matches!(refused, Err(SecretError::InUse { .. })),
        "{refused:?}"
    );
    create(2, "c", &ids[2]).await.unwrap_err();
    create(1, "d", &ids[2]).await.unwrap_err();
    secrets.remove("free").await.unwrap();
    // (removed since the request resolved it)
    let err = create(3, "e", &ids[2]).await.unwrap_err();
    assert!(err.to_string().contains("no such secret"), "{err}");
}

/// What a create does with the id and the name it is asked for follows the
/// program of the claim of `velarx-lock-core` (the one the Lean proofs are
/// about): the record of its steps is replayed through `step`.  (The refusal
/// of the row by the unique indexes, with the removal of the bundle, needs
/// two creates at the same time: not made here.)
#[tokio::test]
async fn test_the_steps_of_a_create_are_those_of_the_claim_program() {
    use velarx_lock_core::claim::Pc;
    use velarx_lock_core::trace::{replay, start_record, take_record, Claim};

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    const ID1: &str = "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1";
    const ID2: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
    let named = |id: &str, name: &str| velarx_wire::request::CreateContainerRequest {
        name: Some(name.into()),
        ..create_with_id(&rootfs, id)
    };
    let end = |record: Vec<_>| replay::<Claim>(Pc::Start, &record).unwrap().pc;

    start_record();
    with.containers.create(named(ID1, "one")).await.unwrap();
    assert_eq!(end(take_record()), Pc::Committed);

    // (the bundle of the id is there, made by a create at the same time: this
    // one is refused and removes nothing of it)
    std::fs::create_dir_all(with.containers.bundle_dir(ID2)).unwrap();
    std::fs::write(with.containers.bundle_dir(ID2).join("theirs"), "x").unwrap();
    start_record();
    with.containers.create(named(ID2, "two")).await.unwrap_err();
    assert_eq!(end(take_record()), Pc::Refused);
    assert!(with.containers.bundle_dir(ID2).join("theirs").exists());
}

/// What a create does with its image follows the program of the store lock
/// of `velarx-lock-core`: the store held shared, a look at the image
/// (`create_verdict`), and for an image that is not there a refusal with the
/// store let go and nothing made.  An image that is there is looked at and
/// the bundle made, as the program says; the container is not completed
/// here (it needs the layers of a real image), so the steps after the
/// bundle are not replayed.  A container of a directory looks at no image.
#[tokio::test]
async fn test_a_create_without_its_image_follows_the_store_program() {
    use velarx_lock_core::store::{Op, Pc};
    use velarx_lock_core::trace::{replay, start_record, take_record, Entry, Line, Store};

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::with_store_lock(&e, tmp.path()).await;
    start_record();
    let err = with
        .containers
        .create(velarx_wire::request::CreateContainerRequest {
            id: Some(NRI_ID.into()),
            image: "nothing".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    let record = take_record();
    assert!(
        matches!(err, velarx_core::services::ContainerError::ImageNotFound(_)),
        "{err:?}"
    );
    assert_eq!(
        replay::<Store>(Pc::CreateStart, &record).unwrap().pc,
        Pc::Done,
        "{record:?}"
    );
    assert!(!with.containers.bundle_dir(NRI_ID).exists());
    let manifest = r#"{"schemaVersion":2,"config":{"mediaType":"x","digest":"sha256:0404040404040404040404040404040404040404040404040404040404040404","size":0},"layers":[]}"#;
    let manifest_digest = velarx_types::digest::Digest::of(
        velarx_types::digest::Algorithm::Sha256,
        manifest.as_bytes(),
    );
    let id = manifest_digest.to_string().replace("sha256:", "");
    e.db.insert_image(&velarx_db::ImageRecord {
        id: id.clone(),
        manifest_digest,
        config_digest: "sha256:0404040404040404040404040404040404040404040404040404040404040404"
            .parse()
            .unwrap(),
        manifest: manifest.into(),
        config: r#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]},"config":{"Cmd":["/bin/true"]}}"#.into(),
        created_at: "2024-01-01T00:00:00Z".into(),
..Default::default()})
    .await
    .unwrap();
    start_record();
    let made = with
        .containers
        .create(velarx_wire::request::CreateContainerRequest {
            id: Some(NRI_ID.into()),
            image: id.clone(),
            ..Default::default()
        })
        .await;
    let record = take_record();
    // (this image has no layer: the create fails once its bundle is made
    // and removes it, which the store program has no step for)
    assert!(made.is_err());
    let bundled = record
        .iter()
        .position(|e| *e == Entry::Store(Line::Did(Op::MakeDir)))
        .unwrap();
    assert_eq!(
        replay::<Store>(Pc::CreateStart, &record[..=bundled])
            .unwrap()
            .pc,
        Pc::CreateBundled,
        "{record:?}"
    );
}

/// What a create does with the volumes it names follows the program of a
/// create of `velarx-lock-core` that the Lean proofs are about (the store
/// shared, the volumes shared from the volume to the row of the container):
/// the record of its steps is replayed through `step`, for a volume that is
/// there, one the create makes, and a directory with no row.
///
/// Where the shell differs on purpose, the replay maps it to the program:
///
/// - `create_with`, which makes a volume of a create, takes the volumes lock
///   shared again while the create holds it: the nested hold is one step of
///   no program (a shared lock is given while an exclusive one waits, so it
///   waits for no one) and is left out of the record, the lock and the
///   release of it;
/// The shell looks at the row and the directory of a name (`look`) and
/// decides with `ensure`, as the program does: a volume that is whole is
/// used, one that is not there is made, and half of one (a directory no
/// row names, a row with no directory) is refused at once, the locks let go
/// and no row of a container written.  The record is replayed as it is.
#[tokio::test]
async fn test_the_steps_of_a_create_on_volumes_are_those_of_the_program() {
    use velarx_lock_core::trace::{replay, start_record, take_record, Entry, Line, Volume};
    use velarx_lock_core::volume::{Lock, Op, Pc};
    use velarx_lock_core::Mode;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::with_store_lock(&e, tmp.path()).await;
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    let did = |op| Entry::Volume(Line::Did(op));
    let (lock, unlock) = (
        did(Op::Lock(Lock::Volumes, Mode::Shared)),
        did(Op::Unlock(Lock::Volumes)),
    );
    // the record of the program, without the nested hold of `create_with`
    let program_of = |mut record: Vec<Entry>| {
        let locks: Vec<_> = (0..record.len()).filter(|i| record[*i] == lock).collect();
        if let [_, inner] = locks[..] {
            let release = record.iter().position(|e| *e == unlock).unwrap();
            record.remove(release);
            record.remove(inner);
        }
        record
    };
    let end = |record: Vec<Entry>| {
        let record = program_of(record);
        replay::<Volume>(Pc::CreateStart, &record)
            .map(|r| r.pc)
            .map_err(|e| format!("{e:?}: {record:?}"))
    };

    // a volume that is there (the API resolved it before the create)
    let mount = volume_mount(&with).await;
    start_record();
    with.containers
        .create(create_on_volume(&rootfs, mount))
        .await
        .unwrap();
    let record = take_record();
    assert_eq!(end(record.clone()), Ok(Pc::Done));
    assert!(record.contains(&did(Op::InsertUser)));

    // a volume the create makes (given to the user the container runs as,
    // which a test that is not root can do for its own)
    let own = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(tmp.path()).unwrap());
    let group = std::os::unix::fs::MetadataExt::gid(&std::fs::metadata(tmp.path()).unwrap());
    start_record();
    let req = velarx_wire::request::CreateContainerRequest {
        volumes: vec!["fresh:/x".into()],
        user: format!("{own}:{group}"),
        ..create_with_id(&rootfs, NRI_ID)
    };
    with.containers.create(req).await.unwrap();
    let record = take_record();
    assert_eq!(end(record.clone()), Ok(Pc::Done));
    assert!(record.contains(&did(Op::MakeDir)) && record.contains(&did(Op::StoreRow)));
    assert!(record.contains(&did(Op::InsertUser)));

    // a directory no row names: the create is refused, with nothing written
    std::fs::create_dir(tmp.path().join("volumes/orphan")).unwrap();
    start_record();
    let req = velarx_wire::request::CreateContainerRequest {
        volumes: vec!["orphan:/x".into()],
        ..create_with_id(&rootfs, &NRI_ID.replace('a', "b"))
    };
    with.containers.create(req).await.unwrap_err();
    let record = take_record();
    assert_eq!(end(record.clone()), Ok(Pc::Done));
    assert!(!record.contains(&did(Op::InsertUser)));

    // a row no directory has (what a remover that died leaves): refused as
    // well, as `ensure` says, and the row stays for the check
    with.volumes
        .create(
            "stale",
            velarx_core::services::VolumeDriver::Local,
            Default::default(),
            Default::default(),
        )
        .await
        .unwrap();
    std::fs::remove_dir_all(tmp.path().join("volumes/stale")).unwrap();
    start_record();
    let req = velarx_wire::request::CreateContainerRequest {
        volumes: vec!["stale:/x".into()],
        ..create_with_id(&rootfs, &NRI_ID.replace('a', "c"))
    };
    with.containers.create(req).await.unwrap_err();
    let record = take_record();
    assert_eq!(end(record.clone()), Ok(Pc::Done));
    assert!(!record.contains(&did(Op::InsertUser)));
    assert!(with.volumes.get("stale").await.is_ok());
}

/// A request resolves its volumes before the create locks them, as the
/// podman API does: a volume renamed in between is not found, and no
/// container names it (an overlay volume as well, which is mounted from
/// its directory and not looked up again by name).
#[tokio::test]
async fn test_a_volume_renamed_after_the_request_is_not_found() {
    use velarx_core::services::{ContainerError, VolumeError};

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    for arg in ["v:/x", "v:/x:O"] {
        let mount = volume_mount_as(&with, arg).await;
        with.volumes.rename("v", "w").await.unwrap();
        let err = with
            .containers
            .create(create_on_volume(&rootfs, mount))
            .await
            .unwrap_err();
        assert!(
            matches!(err, ContainerError::Volume(VolumeError::NotFound(_))),
            "{arg}: {err:?}"
        );
        assert!(with.containers.list(true).await.unwrap().is_empty());
        with.volumes.remove("w", true).await.unwrap();
    }
}

/// The start of a container whose monitor waits to start it (it was
/// initialized: the fixture monitor stands for what `init` made) is the
/// step `Start` of the program of the start lock, taken with the lock held,
/// after what the start saw (the row, whether the start fails), and the lock
/// is let go.  The starter is replayed from its monitor: a start that makes
/// the monitor itself needs the network, the cgroups and a runtime of the
/// host (the bats tests), and an initialized container does not make one, so
/// `MakeMonitor` and the first look at the row, which the program has for a
/// container still `created`, are not in this record.
#[tokio::test]
async fn test_the_start_of_a_waiting_monitor_is_the_start_step_of_the_program() {
    use velarx_db::RecordState;
    use velarx_lock_core::start::{Op, Pc};
    use velarx_lock_core::trace::{replay, start_record, take_record, Entry, Line, Start};

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let mut fx = super::monitor_common::Fixture::new("sleep 60");
    let id = fx.config.id.clone();
    fx.run_dir = tmp.path().join("state/mon").join(&id);
    std::fs::create_dir_all(&fx.run_dir).unwrap();
    let _monitor = fx.start_monitor();
    let mut row = with.record(&id, RecordState::Initialized);
    row.pid = Some(1);
    e.db.insert_container(&row).await.unwrap();
    start_record();
    with.containers.start(&id).await.unwrap();
    let record = take_record();
    assert_eq!(
        e.db.get_container(&id).await.unwrap().state,
        RecordState::Running
    );
    assert_eq!(
        record.first(),
        Some(&Entry::Start(Line::Did(Op::Lock))),
        "{record:?}"
    );
    let seen = record
        .iter()
        .position(|e| matches!(e, Entry::Start(Line::Saw(s)) if s.fails.is_some()))
        .unwrap();
    assert_eq!(
        replay::<Start>(Pc::StarterMade, &record[seen..])
            .unwrap()
            .pc,
        Pc::Done,
        "{record:?}"
    );
}

/// A request for a container of the directory `rootfs`, with the id `id`
/// (a preview is for the id the container is created with: its cgroup path
/// has it).
fn create_with_id(
    rootfs: &std::path::Path,
    id: &str,
) -> velarx_wire::request::CreateContainerRequest {
    velarx_wire::request::CreateContainerRequest {
        id: Some(id.into()),
        image: rootfs.display().to_string(),
        rootfs: true,
        ..Default::default()
    }
}

const NRI_ID: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

fn nri_env(draft: &str, plugin: &str, name: &str, value: &str) -> velarx_proto::nri::NriAdjust {
    use velarx_nri_core::{Adjustment, Edit, KeyValue};
    velarx_proto::nri::NriAdjust {
        draft: draft.into(),
        answers: vec![velarx_proto::nri::NriAnswer {
            plugin: plugin.into(),
            adjustment: Adjustment {
                env: vec![Edit::Set(KeyValue::new(name, value))],
                ..Adjustment::default()
            },
        }],
    }
}

/// A preview makes nothing: no container, no bundle, no volume; and what it
/// shows is what a create of the same request makes, which is told by its
/// draft.
#[tokio::test]
async fn test_a_preview_keeps_nothing_and_shows_what_the_create_makes() {
    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();

    let bundle = with.containers.bundle_dir(NRI_ID);
    let seen = with
        .containers
        .preview(create_with_id(&rootfs, NRI_ID))
        .await
        .unwrap();
    assert!(!bundle.exists(), "the preview left its bundle");
    assert!(with.containers.list(true).await.unwrap().is_empty());
    assert!(seen.spec["process"]["args"].is_array());

    // the same again: the same draft
    let again = with
        .containers
        .preview(create_with_id(&rootfs, NRI_ID))
        .await
        .unwrap();
    assert_eq!(again.draft, seen.draft);

    let id = with
        .containers
        .create(create_with_id(&rootfs, NRI_ID))
        .await
        .unwrap();
    assert_eq!(id, NRI_ID);
    let made: serde_json::Value =
        serde_json::from_slice(&std::fs::read(bundle.join("config.json")).unwrap()).unwrap();
    assert_eq!(
        velarx_core::services::draft_of(&made, &seen.image_id),
        seen.draft
    );
    assert_eq!(
        made["linux"]["cgroupsPath"],
        seen.spec["linux"]["cgroupsPath"]
    );
}

/// The answers of the plugins are applied to the configuration, and a create
/// that is refused leaves nothing.
#[tokio::test]
async fn test_a_create_applies_the_answers_of_the_plugins_and_a_refused_one_leaves_nothing() {
    use velarx_core::services::ContainerError;
    use velarx_nri_core::{Adjustment, Edit, Namespace};

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    let bundle = with.containers.bundle_dir(NRI_ID);

    let seen = with
        .containers
        .preview(create_with_id(&rootfs, NRI_ID))
        .await
        .unwrap();

    // a draft that is not the one the plugins saw
    let mut req = create_with_id(&rootfs, NRI_ID);
    req.nri = Some(nri_env("not-the-draft", "10-a", "X", "1"));
    let err = with.containers.create(req).await.unwrap_err();
    assert!(matches!(err, ContainerError::NriDraftChanged(_)), "{err}");
    assert_eq!(err.cause(), Some(velarx_proto::nri::DRAFT_CHANGED));

    // what the policy refuses
    let mut req = create_with_id(&rootfs, NRI_ID);
    let mut nri = nri_env(&seen.draft, "10-a", "X", "1");
    nri.answers[0].adjustment = Adjustment {
        namespaces: vec![Edit::Set(Namespace {
            kind: "network".into(),
            path: "/proc/1/ns/net".into(),
        })],
        ..Adjustment::default()
    };
    req.nri = Some(nri);
    let err = with.containers.create(req).await.unwrap_err();
    assert!(matches!(err, ContainerError::InvalidArgument(_)), "{err}");
    assert!(err.to_string().contains("10-a"), "{err}");

    // nothing was made by either
    assert!(!bundle.exists());
    assert!(with.containers.list(true).await.unwrap().is_empty());

    // the answers, applied before the engine's own work and kept in the
    // configuration of the container, not in its saved request
    let mut req = create_with_id(&rootfs, NRI_ID);
    req.nri = Some(nri_env(&seen.draft, "10-a", "FROM_NRI", "yes"));
    with.containers.create(req).await.unwrap();
    let made: serde_json::Value =
        serde_json::from_slice(&std::fs::read(bundle.join("config.json")).unwrap()).unwrap();
    assert!(made["process"]["env"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("FROM_NRI=yes")));
}

/// The service that starts and finds a container made and not started
/// yet (its starter holds the lock of its start) leaves it alone: it waits
/// for the starter, then looks at what it did.
#[tokio::test]
async fn test_the_service_does_not_take_a_container_a_starter_is_starting() {
    use velarx_db::RecordState;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let mut fx = super::monitor_common::Fixture::new("sleep 60");
    let id = fx.config.id.clone();
    fx.run_dir = tmp.path().join("state/mon").join(&id);
    std::fs::create_dir_all(&fx.run_dir).unwrap();
    let _monitor = fx.start_monitor();
    e.db.insert_container(&with.record(&id, RecordState::Created))
        .await
        .unwrap();

    // The starter: it has the lock and the monitor, not yet the start.
    let starter = with.containers.change_lock(&id).await.unwrap();
    let service = with.containers.clone();
    let adopting = tokio::spawn(async move { service.adopt_containers().await });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        !adopting.is_finished(),
        "the service did not wait for the starter"
    );
    assert!(
        velarx_wire::monitor::client::status(&fx.run_dir).is_ok(),
        "the service ended the monitor of a container in the start"
    );

    // The starter is done.
    e.db.set_container_state(&id, RecordState::Running, Some(1), None, None, None)
        .await
        .unwrap();
    drop(starter);
    let _ = adopting.await.unwrap();
    assert!(velarx_wire::monitor::client::status(&fx.run_dir).is_ok());
    assert_eq!(
        e.db.get_container(&id).await.unwrap().state,
        RecordState::Running
    );
}

/// What a starter did to the row of its container while the service waited
/// for the lock of the start.
enum Meanwhile {
    Nothing,
    Started,
    Removed,
}

/// What happens to a container whose monitor waits to start it, between the
/// moment the service that starts holds the lock of its start and reads its
/// row: the record of the steps of the service is replayed through the
/// program of the start lock of `velarx-lock-core` (the adopter, from its
/// first step to its end).  The starter is not replayed: a start needs a
/// monitor, a runtime and a network (the bats tests).
async fn adoption_record(
    meanwhile: Meanwhile,
) -> (
    Vec<velarx_lock_core::trace::Entry>,
    Option<velarx_db::RecordState>,
    bool,
) {
    use velarx_db::RecordState;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let mut fx = super::monitor_common::Fixture::new("sleep 60");
    let id = fx.config.id.clone();
    fx.run_dir = tmp.path().join("state/mon").join(&id);
    std::fs::create_dir_all(&fx.run_dir).unwrap();
    let _monitor = fx.start_monitor();
    e.db.insert_container(&with.record(&id, RecordState::Created))
        .await
        .unwrap();

    // (the lock of the start is held by a starter until the row is as the
    // test wants it: the service waits for it)
    let starter = with.containers.change_lock(&id).await.unwrap();
    velarx_lock_core::trace::start_record();
    let service = with.containers.clone();
    let adopting = tokio::spawn(async move { service.adopt_containers().await });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    match meanwhile {
        Meanwhile::Nothing => {}
        Meanwhile::Started => {
            e.db.set_container_state(&id, RecordState::Running, Some(1), None, None, None)
                .await
                .unwrap()
        }
        Meanwhile::Removed => e.db.delete_container(&id).await.unwrap(),
    }
    drop(starter);
    adopting.await.unwrap().unwrap();
    let record = velarx_lock_core::trace::take_record();
    let state = e.db.get_container(&id).await.ok().map(|c| c.state);
    let lives = velarx_wire::monitor::client::status(&fx.run_dir).is_ok();
    (record, state, lives)
}

/// The service that starts, finding a container made and not started,
/// takes the start lock, reads the row, and ends the monitor only when the
/// row still says `created`: its steps are those of the adopter.
#[tokio::test]
async fn test_the_steps_of_an_adoption_are_those_of_the_start_lock_program() {
    use velarx_db::RecordState;
    use velarx_lock_core::start::{Op, Pc};
    use velarx_lock_core::trace::{replay, Entry, Line, Start};

    // (the row is still `created`: the starter went away; the monitor ends)
    let (record, state, lives) = adoption_record(Meanwhile::Nothing).await;
    assert_eq!(state, Some(RecordState::Stopped));
    assert!(!lives);
    assert_eq!(
        replay::<Start>(Pc::AdopterStart, &record).unwrap().pc,
        Pc::Done,
        "{record:?}"
    );
    assert!(record.contains(&Entry::Start(Line::Did(Op::EndMonitor))));

    // (the starter did start it: the monitor is left alone; or the container
    // was removed meanwhile: nothing is left to look after)
    for (meanwhile, state) in [
        (Meanwhile::Started, Some(RecordState::Running)),
        (Meanwhile::Removed, None),
    ] {
        let (record, now, lives) = adoption_record(meanwhile).await;
        assert_eq!(now, state);
        assert!(lives);
        assert_eq!(
            replay::<Start>(Pc::AdopterStart, &record).unwrap().pc,
            Pc::Done,
            "{record:?}"
        );
        assert!(!record.contains(&Entry::Start(Line::Did(Op::EndMonitor))));
    }
}

/// A create that finds its id taken (the bundle of the other create with
/// that id is there) is refused, and what it does to undo itself does not
/// reach the files of the other.
#[tokio::test]
async fn test_a_create_that_loses_the_id_leaves_the_files_of_the_winner() {
    use velarx_core::services::ContainerError;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    let bundle = with.containers.bundle_dir(NRI_ID);
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("config.json"), "the winner's").unwrap();

    let err = with
        .containers
        .create(create_with_id(&rootfs, NRI_ID))
        .await
        .unwrap_err();
    assert!(matches!(err, ContainerError::AlreadyExists(_)), "{err}");
    assert_eq!(
        std::fs::read_to_string(bundle.join("config.json")).unwrap(),
        "the winner's"
    );
}

/// A create that loses the id to another create of that id, which made the
/// anonymous volume of the id and records its row while the loser undoes
/// itself, does not take the volume from the winner: the volume the loser
/// found and took for its own is used by a container by then.
#[tokio::test]
async fn test_a_create_that_loses_the_id_leaves_the_volume_of_the_winner() {
    use velarx_core::services::{ContainerError, MountSpec};
    use velarx_db::RecordState;
    use velarx_runtime::container::ContainerConfig;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    // The winner: its bundle and its anonymous volume are made, its row
    // is not stored yet, and it holds the volumes lock until it is.
    std::fs::create_dir_all(with.containers.bundle_dir(NRI_ID)).unwrap();
    let (mount, _) = with
        .volumes
        .resolve_mount_new(MountSpec::parse_volume_arg("/data").unwrap(), Some(NRI_ID))
        .await
        .unwrap();
    let volume = mount.volume.clone().unwrap();
    let lock = with.volumes.lock_path().to_path_buf();
    let winner = velarx_storage::StorageLock::shared(&lock).await.unwrap();

    let losing = {
        let containers = with.containers.clone();
        let req = velarx_wire::request::CreateContainerRequest {
            volumes: vec!["/data".into()],
            ..create_with_id(&rootfs, NRI_ID)
        };
        tokio::spawn(async move { containers.create(req).await })
    };
    // (the loser undoes itself: it waits for the volumes lock)
    super::common::wait_for_lock_waiter(&lock).await;
    let mut record = with.record(NRI_ID, RecordState::Created);
    let mut config: ContainerConfig = serde_json::from_str(&record.config).unwrap();
    config.mounts.push(mount);
    record.config = serde_json::to_string(&config).unwrap();
    e.db.insert_container(&record).await.unwrap();
    drop(winner);

    let err = losing.await.unwrap().unwrap_err();
    assert!(matches!(err, ContainerError::AlreadyExists(_)), "{err}");
    with.volumes.get(&volume).await.unwrap();
}

/// A container whose starter failed and removed it while the service
/// waited for the lock of its start is nothing left to look after.
#[tokio::test]
async fn test_the_service_leaves_a_container_its_starter_removed() {
    use velarx_db::RecordState;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let mut fx = super::monitor_common::Fixture::new("sleep 60");
    let id = fx.config.id.clone();
    fx.run_dir = tmp.path().join("state/mon").join(&id);
    std::fs::create_dir_all(&fx.run_dir).unwrap();
    let _monitor = fx.start_monitor();
    e.db.insert_container(&with.record(&id, RecordState::Created))
        .await
        .unwrap();

    let starter = with.containers.change_lock(&id).await.unwrap();
    let service = with.containers.clone();
    let adopting = tokio::spawn(async move { service.adopt_containers().await });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    e.db.delete_container(&id).await.unwrap();
    drop(starter);
    adopting.await.unwrap().unwrap();
}

/// A service that ends while it looks after the containers (the store is
/// closed under it) stops without a fault: it did not look at an empty
/// store, and there is nothing to tell.
#[tokio::test]
async fn test_the_adoption_ends_quietly_when_the_store_is_closed() {
    // (a store in a file: it is the one that the close replaces by an
    // empty database)
    let tmp = tempfile::tempdir().unwrap();
    let db = velarx_db::Database::open(tmp.path().join("db.sqlite"))
        .await
        .unwrap();
    let e = super::common::env_on(
        db,
        Default::default(),
        Default::default(),
        Default::default(),
        None,
    )
    .await;
    let with = WithRuntime::new(&e, tmp.path()).await;
    e.db.close().await.unwrap();
    with.containers.adopt_containers().await.unwrap();
}

/// A rename to the name of another container is refused with podman's
/// words, not those of the index of SQLite.
#[tokio::test]
async fn test_a_rename_to_a_taken_name_is_refused() {
    use velarx_core::services::ContainerError;
    use velarx_db::RecordState;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    for id in ["a", "b"] {
        e.db.insert_container(&with.record(id, RecordState::Created))
            .await
            .unwrap();
    }
    let err = with.containers.rename("a", "b").await.unwrap_err();
    assert!(matches!(err, ContainerError::AlreadyExists(_)), "{err}");
    assert!(err.to_string().contains("name \"b\" is in use"), "{err}");
    assert_eq!(
        e.db.get_container("a").await.unwrap().name.as_deref(),
        Some("a")
    );
}

/// A pod `name` whose id is `id` with a held sandbox, running, written as its
/// start writes it, with the members `members`.
fn held_pod(root: &std::path::Path, id: &str, members: &[&str]) {
    use velarx_runtime::pods::store::{Pod, PodState, PodStore};
    let pod = Pod {
        id: id.into(),
        name: format!("held-{}", &id[..4]),
        state: PodState::Running,
        infra_container_id: None,
        sandbox: Some(Box::default()),
        container_ids: members.iter().map(|m| m.to_string()).collect(),
        spec: Default::default(),
        created_at: "2024-01-01T00:00:00Z".into(),
        started_at: None,
        exit_code: None,
        removing: false,
        closing: false,
        paused: false,
        close_on_exit: false,
    };
    PodStore {
        dir: root.join("pods"),
    }
    .add(&pod)
    .unwrap();
}

/// The record of the container `id` of `with`, in the state `state`, that
/// joins the IPC namespace of the pod `pod`.
fn joining(
    with: &WithRuntime,
    id: &str,
    state: velarx_db::RecordState,
    pod: &str,
) -> velarx_db::ContainerRecord {
    use velarx_runtime::container::ContainerConfig;
    let mut rec = with.record(id, state);
    let mut config: ContainerConfig = serde_json::from_str(&rec.config).unwrap();
    config.options.ipc_ns = format!("container:{pod}");
    rec.config = serde_json::to_string(&config).unwrap();
    rec
}

/// Make the record of the container `id` one that cannot be read.
async fn spoil_record(db: &velarx_db::Database, id: &'static str) {
    db.call(move |c| {
        c.execute("UPDATE containers SET state = x'00' WHERE id = ?1", [id])?;
        Ok(())
    })
    .await
    .unwrap();
    assert!(!matches!(
        db.get_container(id).await,
        Ok(_) | Err(velarx_types::DbError::NotFound(_))
    ));
}

/// What depends on a held sandbox keeps it: a stop of the pod does not take
/// it from under a member that was initialized (its monitor holds the
/// namespaces and starts it in them, as an init that ends after the stop of
/// the members passed it leaves it), nor from under a container whose
/// record cannot be read; and the removal of the pod stops before it gives
/// back what the sandbox took when one of its members could not be removed.
#[tokio::test]
async fn a_held_sandbox_stays_while_a_container_depends_on_it() {
    use velarx_core::services::PodService;
    use velarx_db::RecordState;
    use velarx_runtime::pods::store::PodState;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let root = tmp.path().join("root");
    let pods = PodService::new(with.containers.clone(), root.clone());
    let pod = "5a".repeat(32);
    held_pod(&root, &pod, &["member"]);
    e.db.insert_container_needing(
        &joining(&with, "member", RecordState::Initialized, &pod),
        vec![pod.to_string()],
    )
    .await
    .unwrap();
    let err = pods.close_sandbox(&pod).await.unwrap_err().to_string();
    assert!(err.contains("member"), "{err}");
    assert_eq!(pods.get(&pod).await.unwrap().state, PodState::Running);

    // (a container of its own that joins it, whose record is not read)
    e.db.delete_container("member").await.unwrap();
    e.db.insert_container_needing(
        &joining(&with, "joiner", RecordState::Exited, &pod),
        vec![pod.to_string()],
    )
    .await
    .unwrap();
    spoil_record(&e.db, "joiner").await;
    let err = pods.close_sandbox(&pod).await.unwrap_err().to_string();
    assert!(err.contains("joiner"), "{err}");
    assert_eq!(pods.get(&pod).await.unwrap().state, PodState::Running);

    // a member that the removal could not remove
    let other = "5c".repeat(32);
    held_pod(&root, &other, &["stuck"]);
    e.db.insert_container_needing(
        &joining(&with, "stuck", RecordState::Exited, &other),
        vec![other.to_string()],
    )
    .await
    .unwrap();
    spoil_record(&e.db, "stuck").await;
    let err = pods.remove(&other, true).await.unwrap_err().to_string();
    assert!(err.contains("stuck"), "{err}");
    assert!(pods.get(&other).await.is_ok(), "the pod is not removed");
}

/// A held sandbox whose stop did not end (its network may be released in
/// part, its descriptors are kept to try again) is not made again, so a
/// restart of its pod starts no member in it, and no container joins it,
/// until a stop ends it.
#[tokio::test]
async fn a_held_sandbox_whose_stop_did_not_end_is_neither_made_again_nor_joined() {
    use velarx_core::services::PodService;
    use velarx_db::RecordState;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let root = tmp.path().join("root");
    let pods = PodService::new(with.containers.clone(), root.clone());
    let pod = "5e".repeat(32);
    held_pod(&root, &pod, &["halfway"]);
    velarx_runtime::pods::store::PodStore {
        dir: root.join("pods"),
    }
    .modify(&pod, |p| p.closing = true)
    .unwrap();
    e.db.insert_container_needing(
        &joining(&with, "halfway", RecordState::Created, &pod),
        vec![pod.to_string()],
    )
    .await
    .unwrap();
    let err = pods.open_sandbox(&pod).await.unwrap_err().to_string();
    assert!(err.contains("not stopped whole"), "{err}");
    let err = with
        .containers
        .init("halfway")
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("not stopped whole"), "{err}");
}

/// An engine that starts serves while the lock of a held sandbox is taken
/// (a start, an init or a restore of a container in it holds it for as long
/// as it makes its monitor): the adoption of that sandbox goes on in the
/// background.
#[tokio::test]
async fn the_adoption_of_a_held_sandbox_does_not_wait_for_its_lock() {
    use velarx_core::services::PodService;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let root = tmp.path().join("root");
    let pods = std::sync::Arc::new(PodService::new(with.containers.clone(), root.clone()));
    let pod = "5b".repeat(32);
    held_pod(&root, &pod, &[]);
    let store = velarx_runtime::pods::store::PodStore {
        dir: root.join("pods"),
    };
    let gate = store.lock_file(&pod, "sandbox.lock").unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), pods.adopt_sandboxes())
        .await
        .expect("the adoption waits for the lock of the sandbox");
    // (one without published ports, which no other process can have taken,
    // is up while its namespaces are: a list or an inspect does not wait
    // for its adoption)
    assert!(!pods.sandbox_adopting(&pod));
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        pods.sandbox_adopted([pod.as_str()]),
    )
    .await
    .expect("known at once")
    .unwrap();
    drop(gate);
}

/// A held sandbox whose stop the end of the engine cut short, its
/// namespaces still held (by a restore's monitor, here this process), is
/// stopped by the engine that starts: not held again as one that runs.
#[tokio::test]
async fn the_stop_of_a_held_sandbox_cut_short_ends_at_adoption() {
    use std::os::fd::{AsFd, AsRawFd};
    use velarx_core::services::PodService;
    use velarx_nsid::Kind;
    use velarx_runtime::pods::store::{PodState, PodStore};

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let root = tmp.path().join("root");
    let pods = std::sync::Arc::new(PodService::new(with.containers.clone(), root.clone()));
    let pod = "5f".repeat(32);
    held_pod(&root, &pod, &[]);
    let ipc = velarx_nsid::open_file("/proc/self/ns/ipc").unwrap();
    let records = with.network.records();
    let ns = velarx_nsid::id_of(ipc.as_fd()).unwrap();
    records.record_pod(&pod, &[(Kind::Ipc, ns)]).unwrap();
    let held = [(Kind::Ipc, ipc.as_raw_fd())];
    let me = std::process::id() as i32;
    records.add_pod_holder(&pod, me, &held, "monitor").unwrap();
    PodStore {
        dir: root.join("pods"),
    }
    .modify(&pod, |p| p.closing = true)
    .unwrap();
    pods.adopt_sandboxes().await;
    pods.sandbox_adopted([pod.as_str()]).await.unwrap();
    let after = pods.get(&pod).await.unwrap();
    assert!(!after.closing, "its stop ended");
    assert_eq!(after.state, PodState::Stopped);
}

/// The network namespace of a held sandbox that only the engine service
/// keeps (no member's monitor) is found by a command of its own process too:
/// through the descriptor of that engine (here: this process, as another).
#[tokio::test]
async fn the_netns_of_a_sandbox_only_the_engine_keeps_is_found_by_a_command() {
    use std::os::fd::{AsFd, AsRawFd};
    use velarx_nsid::Kind;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let pod = "60".repeat(32);
    let net = velarx_nsid::open_file("/proc/self/ns/net").unwrap();
    let records = with.network.records();
    let id = velarx_nsid::id_of(net.as_fd()).unwrap();
    records
        .record_pod(&pod, &[(Kind::Net, id.clone())])
        .unwrap();
    let me = std::process::id() as i32;
    records
        .add_pod_holder(&pod, me, &[(Kind::Net, net.as_raw_fd())], "engine")
        .unwrap();
    let path = with
        .containers
        .sandbox_netns_path(&pod)
        .expect("the path of the engine's descriptor");
    let at = velarx_nsid::open_file(path.to_str().unwrap()).unwrap();
    assert_eq!(velarx_nsid::id_of(at.as_fd()).unwrap(), id);
}

/// The namespaces a start left that was not recorded (the engine ended in
/// it: the pod is not running) may be half set up: the engine that starts
/// closes them, it does not hold them as those of a pod that runs.
#[tokio::test]
async fn the_namespaces_of_a_start_that_was_not_recorded_are_closed() {
    use std::os::fd::{AsFd, AsRawFd};
    use velarx_core::services::PodService;
    use velarx_nsid::Kind;
    use velarx_runtime::pods::store::{PodState, PodStore};

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let root = tmp.path().join("root");
    let pods = std::sync::Arc::new(PodService::new(with.containers.clone(), root.clone()));
    let pod = "61".repeat(32);
    held_pod(&root, &pod, &[]);
    PodStore {
        dir: root.join("pods"),
    }
    .modify(&pod, |p| p.state = PodState::Created)
    .unwrap();
    let ipc = velarx_nsid::open_file("/proc/self/ns/ipc").unwrap();
    let records = with.network.records();
    let ns = velarx_nsid::id_of(ipc.as_fd()).unwrap();
    records.record_pod(&pod, &[(Kind::Ipc, ns)]).unwrap();
    let me = std::process::id() as i32;
    records
        .add_pod_holder(&pod, me, &[(Kind::Ipc, ipc.as_raw_fd())], "monitor")
        .unwrap();
    pods.adopt_sandboxes().await;
    pods.sandbox_adopted([pod.as_str()]).await.unwrap();
    assert!(!records.pod_recorded(&pod), "its namespaces are closed");
    assert_eq!(pods.get(&pod).await.unwrap().state, PodState::Created);
}

/// A member does not join the namespaces a start of its pod left that was
/// not recorded (the engine ended in it: they may be half set up), even
/// while they open (here: those of this process, held as a member's monitor
/// holds them).
#[tokio::test]
async fn a_member_does_not_join_the_namespaces_of_a_start_that_was_not_recorded() {
    use std::os::fd::{AsFd, AsRawFd};
    use velarx_db::RecordState;
    use velarx_nsid::Kind;
    use velarx_runtime::pods::store::{PodState, PodStore};

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let root = tmp.path().join("root");
    let pod = "62".repeat(32);
    held_pod(&root, &pod, &["early"]);
    PodStore {
        dir: root.join("pods"),
    }
    .modify(&pod, |p| p.state = PodState::Created)
    .unwrap();
    let ipc = velarx_nsid::open_file("/proc/self/ns/ipc").unwrap();
    let records = with.network.records();
    let ns = velarx_nsid::id_of(ipc.as_fd()).unwrap();
    records.record_pod(&pod, &[(Kind::Ipc, ns)]).unwrap();
    let me = std::process::id() as i32;
    records
        .add_pod_holder(&pod, me, &[(Kind::Ipc, ipc.as_raw_fd())], "monitor")
        .unwrap();
    assert!(
        with.containers.sandbox(&pod).is_some(),
        "its namespaces open"
    );
    e.db.insert_container_needing(
        &joining(&with, "early", RecordState::Created, &pod),
        vec![pod.to_string()],
    )
    .await
    .unwrap();
    // (its bundle, as its create left it)
    let bundle = root.join("bundles").join("early");
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("config.json"), "{}").unwrap();
    let err = with.containers.init("early").await.unwrap_err();
    assert!(
        matches!(err, velarx_core::services::ContainerError::NotRunning(_)),
        "{err:?}"
    );
}

/// A container named as the id of a pod is not that pod: one made to share
/// the IPC namespace of the pod shares that of its sandbox, not that of the
/// container of the name.
#[tokio::test]
async fn a_container_named_as_a_pod_is_not_the_pod_it_shares_with() {
    use velarx_db::RecordState;
    use velarx_runtime::pods::store::PodStore;
    use velarx_wire::request::NsMode;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let root = tmp.path().join("root");
    let pod = "63".repeat(32);
    held_pod(&root, &pod, &[]);
    PodStore {
        dir: root.join("pods"),
    }
    .modify(&pod, |p| {
        let mut config = velarx_runtime::container::ContainerConfig {
            id: p.id.clone(),
            ..Default::default()
        };
        config.options.shm_shareable = true;
        p.sandbox = Some(Box::new(config));
    })
    .unwrap();
    let mut named = with.record("other", RecordState::Created);
    named.name = Some(pod.clone());
    e.db.insert_container(&named).await.unwrap();
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    let id = with
        .containers
        .create(velarx_wire::request::CreateContainerRequest {
            image: rootfs.display().to_string(),
            rootfs: true,
            ipc_mode: NsMode::Container(pod.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
    let config: velarx_runtime::container::ContainerConfig =
        serde_json::from_str(&e.db.get_container_by_id(&id).await.unwrap().config).unwrap();
    assert_eq!(config.options.ipc_ns, format!("container:{pod}"));
}

/// A held sandbox is there for a dial into it only while its pod runs: one
/// that was stopped, or whose stop did not end, may still have descriptors
/// of its namespaces that open (here: those of this process, held as a
/// member's monitor holds them).
#[tokio::test]
async fn a_held_sandbox_is_ready_only_while_its_pod_runs() {
    use std::os::fd::{AsFd, AsRawFd};
    use velarx_core::services::PodService;
    use velarx_nsid::Kind;
    use velarx_runtime::pods::store::{PodState, PodStore};

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let root = tmp.path().join("root");
    let pods = PodService::new(with.containers.clone(), root.clone());
    let pod = "5d".repeat(32);
    held_pod(&root, &pod, &[]);
    let ipc = velarx_nsid::open_file("/proc/self/ns/ipc").unwrap();
    let records = with.network.records();
    let ns = velarx_nsid::id_of(ipc.as_fd()).unwrap();
    records.record_pod(&pod, &[(Kind::Ipc, ns)]).unwrap();
    let held = [(Kind::Ipc, ipc.as_raw_fd())];
    let me = std::process::id() as i32;
    records.add_pod_holder(&pod, me, &held, "monitor").unwrap();
    assert!(
        with.containers.sandbox(&pod).is_some(),
        "its namespaces open"
    );
    assert!(pods.ready_sandbox(&pods.get(&pod).await.unwrap()).is_some());

    let store = PodStore {
        dir: root.join("pods"),
    };
    store.modify(&pod, |p| p.closing = true).unwrap();
    assert!(pods.ready_sandbox(&pods.get(&pod).await.unwrap()).is_none());
    store
        .modify(&pod, |p| {
            p.closing = false;
            p.state = PodState::Stopped;
        })
        .unwrap();
    assert!(
        with.containers.sandbox(&pod).is_some(),
        "its namespaces open"
    );
    assert!(pods.ready_sandbox(&pods.get(&pod).await.unwrap()).is_none());
}

/// What the sandbox of a pod took before its pod was written (the engine
/// ended in between) is given back by the sweep of what no record names;
/// what that of a pod that is there took stays.
#[tokio::test]
async fn what_a_sandbox_took_before_its_pod_was_written_is_given_back() {
    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let (lost, kept) = ("6b".repeat(32), "6c".repeat(32));
    held_pod(&tmp.path().join("root"), &kept, &[]);
    for pod in [&lost, &kept] {
        e.db.net_add_sandbox(pod).await.unwrap();
    }
    with.containers.sweep_unowned().await.unwrap();
    assert_eq!(e.db.sandbox_reservations().await.unwrap(), [kept]);
}

/// Wait (10 s at most) until a thread is about to wait for the lock of
/// the file `TOLD` was made for ([`velarx_sys::flock::on_wait`], made before
/// what waits starts: none is missed).
async fn until_lock_waited(told: std::sync::mpsc::Receiver<()>) {
    let waited = tokio::task::spawn_blocking(move || {
        told.recv_timeout(std::time::Duration::from_secs(10))
            .is_ok()
    })
    .await
    .unwrap();
    assert!(waited, "nothing waits for the lock");
}

/// `restore IMAGE` judges the image as a create does where the node requires
/// signatures, before anything of the image is used.
#[tokio::test]
async fn a_checkpoint_image_is_restored_only_with_the_signature_the_node_requires() {
    use velarx_core::services::CommitOptions;
    // (of another runtime: what an image that is not refused fails with)
    let annotation = |name: &str| format!("io.podman.annotations.checkpoint.{name}");
    let options = CommitOptions {
        names: vec!["localhost/checkpoint:1".into()],
        annotations: [("name", "c"), ("runtime.name", "other")]
            .map(|(k, v)| (annotation(k), v.to_string()))
            .into(),
        ..CommitOptions::default()
    };
    for (signature, said) in [
        ("policy", "requires runtime: \"other\""),
        ("require", "[containers] image_signature is \"require\""),
    ] {
        let e = super::common::env().await;
        let tmp = tempfile::tempdir().unwrap();
        let made = tmp.path().join("made");
        std::fs::create_dir(&made).unwrap();
        std::fs::write(made.join("checkpoint.tar"), b"x").unwrap();
        e.service
            .commit_dir(None, Some(&made), &options)
            .await
            .unwrap();
        let config = velarx_config::ContainersConfig {
            image_signature: signature.into(),
            ..Default::default()
        };
        let with = WithRuntime::new(&e, tmp.path()).await;
        let containers = std::sync::Arc::into_inner(with.containers).unwrap();
        let error = containers
            .with_containers_config(config)
            .checkpoint_image("localhost/checkpoint:1")
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains(said), "{signature}: {error}");
    }
}

/// The staging of a checkpoint in a container (root: CRIU's) takes the
/// lock of its start before it changes its files and holds it until the
/// staging is recorded: a start meanwhile finds it staged whole or not at
/// all, and one that came first leaves a container the staging refuses.
#[tokio::test]
async fn the_staging_of_a_checkpoint_holds_the_start_lock_of_the_container() {
    use velarx_db::RecordState;
    if velarx_base::ids::host_uid().unwrap() != 0 {
        eprintln!("skipped: the staging of a checkpoint is root's");
        return;
    }
    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let made = tmp.path().join("archive");
    std::fs::create_dir_all(made.join("checkpoint")).unwrap();
    std::fs::write(made.join("checkpoint/core.img"), b"x").unwrap();
    let dump = serde_json::json!({
        "version": 1,
        "request": velarx_wire::request::CreateContainerRequest::default(),
    });
    std::fs::write(made.join("config.dump"), dump.to_string()).unwrap();
    let archive = tmp.path().join("archive.tar");
    let tarred = std::process::Command::new("tar")
        .arg("-cf")
        .arg(&archive)
        .arg("-C")
        .arg(&made)
        .args(["config.dump", "checkpoint"])
        .status()
        .unwrap();
    assert!(tarred.success());
    let open = || std::fs::File::open(&archive).unwrap();
    // (whether the start restores, whether the images are there)
    let staged_dir = |id: &str| {
        let r = with.containers.checkpoint_record(id);
        let images = with.containers.checkpoint_dir(id).join("core.img");
        (r.restore_on_start, images.exists())
    };

    // (what a create made of them: their bundles)
    for id in ["staged", "started"] {
        std::fs::create_dir_all(with.containers.bundle_dir(id)).unwrap();
    }
    e.db.insert_container(&with.record("staged", RecordState::Created))
        .await
        .unwrap();
    let start = with.containers.change_lock("staged").await.unwrap();
    let told = velarx_sys::flock::on_wait(&tmp.path().join("state/mon/staged.lock"));
    let staging = tokio::spawn({
        let svc = with.containers.clone();
        let file = open();
        async move { svc.stage_restore("staged", file, false).await }
    });
    until_lock_waited(told).await;
    assert!(!staging.is_finished());
    assert_eq!(staged_dir("staged"), (false, false), "nothing is changed");
    drop(start);
    staging.await.unwrap().unwrap();
    assert_eq!(staged_dir("staged"), (true, true));

    // a staging that fails once it changed the files of the container (here
    // the diff of its root file system, which has no upper directory): a
    // start restores, with no images, and never runs the command on them
    std::fs::write(made.join("rootfs-diff.tar"), b"not a tar").unwrap();
    let tarred = std::process::Command::new("tar")
        .arg("-cf")
        .arg(&archive)
        .arg("-C")
        .arg(&made)
        .args(["config.dump", "checkpoint", "rootfs-diff.tar"])
        .status()
        .unwrap();
    assert!(tarred.success());
    assert!(with
        .containers
        .stage_restore("staged", open(), false)
        .await
        .is_err());
    assert_eq!(staged_dir("staged"), (true, false));
    std::fs::remove_file(made.join("rootfs-diff.tar")).unwrap();
    let tarred = std::process::Command::new("tar")
        .arg("-cf")
        .arg(&archive)
        .arg("-C")
        .arg(&made)
        .args(["config.dump", "checkpoint"])
        .status()
        .unwrap();
    assert!(tarred.success());

    // a staging that fails before it changes any file (no directory for
    // its images) keeps what a staging before asked: a start restores
    let images = with.containers.checkpoint_dir("staged");
    std::fs::write(&images, b"").unwrap();
    assert!(with
        .containers
        .stage_restore("staged", open(), false)
        .await
        .is_err());
    assert_eq!(staged_dir("staged"), (true, false));
    let _ = std::fs::remove_file(&images);

    // a start that came first: the staging finds it started
    e.db.insert_container(&with.record("started", RecordState::Created))
        .await
        .unwrap();
    let start = with.containers.change_lock("started").await.unwrap();
    let told = velarx_sys::flock::on_wait(&tmp.path().join("state/mon/started.lock"));
    let staging = tokio::spawn({
        let svc = with.containers.clone();
        let file = open();
        async move { svc.stage_restore("started", file, false).await }
    });
    until_lock_waited(told).await;
    e.db.set_container_state("started", RecordState::Running, Some(1), None, None, None)
        .await
        .unwrap();
    drop(start);
    assert!(staging.await.unwrap().is_err());
    assert_eq!(staged_dir("started"), (false, false));
}

/// A monitor that keeps the namespaces for a container that was never
/// started is ended when the engine starts, unless a restore is staged in
/// the container: an engine that ended while it staged one left it.
#[tokio::test]
async fn a_holder_left_by_a_staging_that_did_not_end_is_ended() {
    use velarx_db::RecordState;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let hold = |id: &str| with.containers.mon_dir(id).join("hold");
    for id in ["unstaged", "halfway", "staged"] {
        e.db.insert_container(&with.record(id, RecordState::Created))
            .await
            .unwrap();
        std::fs::create_dir_all(hold(id)).unwrap();
    }
    // (one whose staging ended has its images; one that ended half way has
    // only the flag)
    let bundle = with.containers.bundle_dir("staged");
    std::fs::create_dir_all(&bundle).unwrap();
    let record = serde_json::json!({
        "checkpointed": true,
        "restore_on_start": true,
        "path": bundle.join("checkpoint"),
    });
    std::fs::write(bundle.join("checkpoint.json"), record.to_string()).unwrap();
    let halfway = with.containers.bundle_dir("halfway");
    std::fs::create_dir_all(&halfway).unwrap();
    std::fs::write(
        halfway.join("checkpoint.json"),
        r#"{"restore_on_start": true}"#,
    )
    .unwrap();
    // (one whose start lock a command holds keeps the start of the engine
    // waiting a moment at most, and is ended once the lock is free)
    e.db.insert_container(&with.record("busy", RecordState::Created))
        .await
        .unwrap();
    std::fs::create_dir_all(hold("busy")).unwrap();
    let busy = with.containers.change_lock("busy").await.unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        with.containers.adopt_containers(),
    )
    .await
    .expect("the start of the engine waits for the lock of busy")
    .unwrap();
    assert!(!hold("unstaged").exists(), "its staging did not end");
    assert!(!hold("halfway").exists(), "its staging ended half way");
    assert!(halfway.join("checkpoint.json").exists(), "its record stays");
    assert!(hold("staged").exists(), "its start restores in it");
    assert!(hold("busy").exists(), "its lock is held");
    drop(busy);
    // (off the async workers: the task that ends it runs meanwhile)
    let path = hold("busy");
    let gone = tokio::task::spawn_blocking(move || {
        velarx_sys::watch::wait_removed(&path, std::time::Duration::from_secs(10))
    })
    .await
    .unwrap()
    .unwrap();
    assert!(gone, "busy is not ended");
}
/// A create --replace that is refused before it makes anything leaves the
/// container it would replace: an id of another form, an image that is not
/// there, a root directory that is not there, an id another container has,
/// the namespaces of two pods.
#[tokio::test]
async fn a_replace_that_is_refused_leaves_the_container() {
    use velarx_core::services::ContainerError;
    use velarx_db::RecordState;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let mut old = with.record("old", RecordState::Created);
    old.name = Some("keep".into());
    e.db.insert_container(&old).await.unwrap();
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir_all(&rootfs).unwrap();
    let replace = |req: velarx_wire::request::CreateContainerRequest| {
        with.containers
            .create(velarx_wire::request::CreateContainerRequest {
                name: Some("keep".into()),
                replace: true,
                ..req
            })
    };
    let bad_id = replace(velarx_wire::request::CreateContainerRequest {
        id: Some("not-an-id".into()),
        image: rootfs.display().to_string(),
        rootfs: true,
        ..Default::default()
    })
    .await;
    assert!(
        matches!(bad_id, Err(ContainerError::InvalidArgument(_))),
        "{bad_id:?}"
    );
    assert_eq!(e.db.get_container("keep").await.unwrap().id, "old");
    let no_image = replace(velarx_wire::request::CreateContainerRequest {
        image: "localhost/none:latest".into(),
        ..Default::default()
    })
    .await;
    assert!(
        matches!(no_image, Err(ContainerError::ImageNotFound(_))),
        "{no_image:?}"
    );
    assert_eq!(e.db.get_container("keep").await.unwrap().id, "old");
    let no_rootfs = replace(velarx_wire::request::CreateContainerRequest {
        image: tmp.path().join("none").display().to_string(),
        rootfs: true,
        ..Default::default()
    })
    .await;
    assert!(
        matches!(no_rootfs, Err(ContainerError::InvalidArgument(_))),
        "{no_rootfs:?}"
    );
    assert_eq!(e.db.get_container("keep").await.unwrap().id, "old");
    let other = with.record(&"a".repeat(64), RecordState::Created);
    e.db.insert_container(&other).await.unwrap();
    let id_taken = replace(velarx_wire::request::CreateContainerRequest {
        id: Some(other.id.clone()),
        image: rootfs.display().to_string(),
        rootfs: true,
        ..Default::default()
    })
    .await;
    assert!(
        matches!(id_taken, Err(ContainerError::AlreadyExists(_))),
        "{id_taken:?}"
    );
    assert_eq!(e.db.get_container("keep").await.unwrap().id, "old");
    let (a, b) = ("6a".repeat(32), "6b".repeat(32));
    held_pod(&tmp.path().join("root"), &a, &[]);
    held_pod(&tmp.path().join("root"), &b, &[]);
    let two_pods = replace(velarx_wire::request::CreateContainerRequest {
        image: rootfs.display().to_string(),
        rootfs: true,
        ipc_mode: velarx_wire::request::NsMode::Container(a),
        uts_mode: velarx_wire::request::NsMode::Container(b),
        ..Default::default()
    })
    .await;
    assert!(
        matches!(two_pods, Err(ContainerError::InvalidArgument(_))),
        "{two_pods:?}"
    );
    assert_eq!(e.db.get_container("keep").await.unwrap().id, "old");
}

/// A driver on a socket that records the containers it is asked to detach.
struct Detaches(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl velarx_netkernel::driver::NetDriver for Detaches {
    fn words(&self) -> velarx_netkernel::error::NetworkResult<velarx_netkernel::driver::Words> {
        Ok(Default::default())
    }

    fn attach(
        &self,
        _netns: &std::path::Path,
        _a: &velarx_netkernel::driver::Attachment,
    ) -> velarx_netkernel::error::NetworkResult<()> {
        Ok(())
    }

    fn begin_detach(
        &self,
        _netns: Option<&std::path::Path>,
        a: &velarx_netkernel::driver::Attachment,
        _fate: velarx_netkernel::bridge::NetnsFate,
    ) -> velarx_netkernel::error::NetworkResult<velarx_netkernel::driver::Rest> {
        self.0.lock().unwrap().push(a.container.clone());
        Ok(Box::new(|| Ok(())))
    }
}

/// The removal of a sandbox releases its network only when its setup
/// began (and was not released since): the driver of its network is not
/// asked to detach what it never prepared, and is for one it did.
#[tokio::test]
async fn the_removal_of_a_sandbox_detaches_only_a_network_set_up() {
    use velarx_runtime::network::engine::NetRequest;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("fake.sock");
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    velarx_netkernel::remote::testing::serve(
        &socket,
        Box::new(Detaches(std::sync::Arc::clone(&seen))),
    )
    .unwrap();
    let with = WithRuntime::with_drivers(
        &e,
        tmp.path(),
        Default::default(),
        [("fake".to_string(), socket)].into(),
    )
    .await;
    e.db.insert_network(&velarx_db::NetworkRecord {
        id: "f1".repeat(32),
        name: "fnet".into(),
        driver: "fake".into(),
        subnet: None,
        gateway: None,
        options: None,
        created_at: "now".into(),
        subnet6: None,
        gateway6: None,
    })
    .await
    .unwrap();
    // (the network of a sandbox as the create of its pod plans it)
    let sandbox = |pod: String| {
        let net = with.network.clone();
        let db = e.db.clone();
        async move {
            db.net_add_sandbox(&pod).await.unwrap();
            let planned = net
                .plan(&NetRequest {
                    name: "p".into(),
                    networks: vec!["fnet".into()],
                    ..Default::default()
                })
                .await
                .unwrap();
            net.commit(&pod, &planned).await.unwrap();
        }
    };
    let never = "4a".repeat(32);
    sandbox(never.clone()).await;
    with.containers.sandbox_remove(&never).await;
    assert!(
        seen.lock().unwrap().is_empty(),
        "detached: {:?}",
        seen.lock().unwrap()
    );
    assert!(
        !e.db.net_is_owner(&never).await.unwrap(),
        "its network is forgotten"
    );
    // (one whose setup began: its mark)
    let began = "4b".repeat(32);
    sandbox(began.clone()).await;
    let bundle = with.containers.bundle_dir(&began);
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("network-setup"), "").unwrap();
    // (what a reboot, or the cleanup of a container whose id begins as the
    // pod's, leaves of the directory of its monitor)
    let mon = with.containers.mon_dir(&began);
    let _ = std::fs::remove_dir_all(&mon);
    with.containers.sandbox_remove(&began).await;
    assert_eq!(
        *seen.lock().unwrap(),
        std::slice::from_ref(&began),
        "the one set up is detached"
    );
    assert!(!bundle.exists(), "its mark goes with it");
}

/// The adoption of a held sandbox, here one whose stop did not end, which
/// it ends: its records (a database that another process may be writing
/// to, which a call waits for) are read and written off the async thread.
#[tokio::test(flavor = "current_thread")]
async fn the_adoption_of_a_sandbox_calls_its_records_off_the_async_thread() {
    use std::os::fd::{AsFd, AsRawFd};
    use velarx_core::services::PodService;
    use velarx_nsid::Kind;
    use velarx_runtime::pods::store::PodStore;

    let e = super::common::env().await;
    let tmp = tempfile::tempdir().unwrap();
    let with = WithRuntime::new(&e, tmp.path()).await;
    let root = tmp.path().join("root");
    let pods = std::sync::Arc::new(PodService::new(with.containers.clone(), root.clone()));
    let pod = "5f".repeat(32);
    held_pod(&root, &pod, &[]);
    let ipc = velarx_nsid::open_file("/proc/self/ns/ipc").unwrap();
    let records = with.network.records();
    let ns = velarx_nsid::id_of(ipc.as_fd()).unwrap();
    records.record_pod(&pod, &[(Kind::Ipc, ns)]).unwrap();
    let held = [(Kind::Ipc, ipc.as_raw_fd())];
    records
        .add_pod_holder(&pod, std::process::id() as i32, &held, "monitor")
        .unwrap();
    PodStore {
        dir: root.join("pods"),
    }
    .modify(&pod, |p| p.closing = true)
    .unwrap();
    let run = tmp.path().join("state");
    velarx_netkernel::netns::testing::watch(&run);
    // (no published ports: its adoption is waited for by its end)
    for going in pods.adopt_sandboxes().await {
        going.await.unwrap();
    }
    let after = pods.get(&pod).await.unwrap();
    assert!(!after.closing, "the stop that did not end is ended");
    let threads = velarx_netkernel::netns::testing::threads(&run);
    assert!(!records.pod_recorded(&pod), "its records are forgotten");
    assert!(!threads.is_empty(), "no call of the records");
    let me = std::thread::current().id();
    assert!(
        threads.iter().all(|t| *t != me),
        "{} of {} calls on the async thread",
        threads.iter().filter(|t| **t == me).count(),
        threads.len()
    );
}
