// SPDX-License-Identifier: Apache-2.0
//! The adaptation of NRI against plugins on our own transport: registration,
//! subscription, order, the failures of a plugin and the state it is
//! synchronized with.

use std::sync::Arc;
use std::time::Duration;

use super::nri_plugin::{connect, MockPlugin, TestHost};
use velarx_cri::nri::adaptation::{Failure, RegisterError};
use velarx_cri::nri::{Adaptation, Config, Notice};
use velarx_nri_proto as p;
use velarx_nri_proto::Event;
use velarx_ttrpc::Code;

fn config() -> Config {
    Config {
        plugin_config_dir: "/nonexistent".into(),
        ..Config::default()
    }
}

fn setup(cfg: Config) -> (Arc<TestHost>, Adaptation) {
    let host = Arc::new(TestHost::default());
    let a = Adaptation::new(cfg, host.clone());
    (host, a)
}

fn pod(id: &str) -> p::PodSandbox {
    p::PodSandbox {
        id: id.into(),
        name: format!("name-{id}"),
        ..Default::default()
    }
}

fn container(id: &str, pod: &str) -> p::Container {
    p::Container {
        id: id.into(),
        pod_sandbox_id: pod.into(),
        name: format!("name-{id}"),
        ..Default::default()
    }
}

fn ids(a: &Adaptation) -> Vec<String> {
    a.plugins().iter().map(|p| p.id()).collect()
}

#[tokio::test]
async fn a_plugin_registers_is_configured_and_synchronized() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("10-logger.conf"), "verbose = true\n").unwrap();
    std::fs::write(dir.path().join("logger.conf"), "ignored\n").unwrap();
    let (host, a) = setup(Config {
        plugin_config_dir: dir.path().into(),
        registration_timeout: Duration::from_secs(7),
        request_timeout: Duration::from_secs(3),
        ..Config::default()
    });
    *host.snapshot.lock().unwrap() = velarx_cri::nri::Snapshot {
        pods: vec![pod("p1")],
        containers: vec![container("c1", "p1"), container("c2", "p1")],
    };
    let mock = Arc::new(MockPlugin::new(&[Event::RunPodSandbox]));
    let (plugin, conn) = connect(&a, &mock, "10", "logger").await;
    let plugin = plugin.unwrap();
    assert!(conn.registered.is_ok());
    assert_eq!(plugin.id(), "10-logger");
    assert_eq!(ids(&a), ["10-logger"]);
    assert_eq!(*mock.config.lock().unwrap(), "verbose = true\n");
    let configure = &mock.requests::<p::ConfigureRequest>("Configure")[0];
    assert_eq!(configure.runtime_name, "velarx");
    assert_eq!(configure.registration_timeout, 7000);
    assert_eq!(configure.request_timeout, 3000);
    assert_eq!(mock.methods(), ["Configure", "Synchronize"]);
    let sync = &mock.requests::<p::SynchronizeRequest>("Synchronize")[0];
    assert_eq!(sync.pods.len(), 1);
    assert_eq!(sync.containers.len(), 2);
    assert!(!sync.more);
}

#[tokio::test]
async fn the_configuration_falls_back_to_the_name_alone() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("logger.conf"), "by name\n").unwrap();
    let (_, a) = setup(Config {
        plugin_config_dir: dir.path().into(),
        ..Config::default()
    });
    let mock = Arc::new(MockPlugin::new(&[]));
    connect(&a, &mock, "10", "logger").await.0.unwrap();
    assert_eq!(*mock.config.lock().unwrap(), "by name\n");
    let other = Arc::new(MockPlugin::new(&[]));
    connect(&a, &other, "11", "other").await.0.unwrap();
    assert_eq!(*other.config.lock().unwrap(), "");
}

#[tokio::test]
async fn an_index_and_a_name_are_checked() {
    let (_, a) = setup(config());
    for (idx, name) in [
        ("1", "x"),
        ("100", "x"),
        ("ab", "x"),
        ("1a", "x"),
        ("10", ""),
        ("10", "a b"),
        ("10", "a/b"),
        ("10", "é"),
    ] {
        let mock = Arc::new(MockPlugin::new(&[]));
        let (plugin, conn) = connect(&a, &mock, idx, name).await;
        assert!(plugin.is_err(), "{idx}-{name} registered");
        assert!(
            matches!(&conn.registered, Err(velarx_ttrpc::CallError::Status(s)) if s.code == Code::InvalidArgument),
            "{idx}-{name}: {:?}",
            conn.registered
        );
        assert!(mock.methods().is_empty());
    }
    assert!(ids(&a).is_empty());
    let mock = Arc::new(MockPlugin::new(&[]));
    connect(&a, &mock, "99", "A_b.c+d-e").await.0.unwrap();
}

#[tokio::test]
async fn a_plugin_that_registers_twice_is_refused_and_a_name_is_taken_once() {
    let (_, a) = setup(config());
    let mock = Arc::new(MockPlugin::new(&[]));
    let (plugin, conn) = connect(&a, &mock, "10", "a").await;
    plugin.unwrap();
    let again = conn
        .runtime
        .call::<_, p::Empty>(
            velarx_nri_proto::services::RUNTIME,
            "RegisterPlugin",
            &p::RegisterPluginRequest {
                plugin_name: "b".into(),
                plugin_idx: "11".into(),
                nri_version: String::new(),
            },
            None,
        )
        .await;
    assert!(
        matches!(again, Err(velarx_ttrpc::CallError::Status(s)) if s.code == Code::AlreadyExists)
    );
    let second = Arc::new(MockPlugin::new(&[]));
    let (plugin, _) = connect(&a, &second, "10", "a").await;
    assert!(matches!(plugin, Err(RegisterError::Duplicate(id)) if id == "10-a"));
    assert!(second.methods().is_empty());
    assert_eq!(ids(&a), ["10-a"]);
}

#[tokio::test(start_paused = true)]
async fn a_plugin_that_does_not_register_in_time_is_not_served() {
    let (_, a) = setup(Config {
        registration_timeout: Duration::from_secs(1),
        ..config()
    });
    let (ours, _silent) = tokio::io::duplex(1 << 16);
    let r = a.connect(ours, None).await;
    assert!(matches!(r, Err(RegisterError::Timeout(_))), "{:?}", r.err());
}

#[tokio::test]
async fn a_pre_installed_plugin_registers_as_its_file_says() {
    use velarx_cri::nri::Named;
    let (_, a) = setup(config());
    let mock = Arc::new(MockPlugin::new(&[]));
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let mux = velarx_ttrpc::Mux::new(theirs);
    tokio::spawn(velarx_ttrpc::serve(
        mux.open(velarx_ttrpc::PLUGIN_CONN).unwrap(),
        Arc::new(super::nri_plugin::served(&mock)),
    ));
    let runtime = velarx_ttrpc::Client::new(mux.open(velarx_ttrpc::RUNTIME_CONN).unwrap());
    let named = Named {
        index: "10".into(),
        name: "logger".into(),
    };
    let register = |name: &'static str| async {
        runtime
            .call::<_, p::Empty>(
                velarx_nri_proto::services::RUNTIME,
                "RegisterPlugin",
                &p::RegisterPluginRequest {
                    plugin_name: name.into(),
                    plugin_idx: "10".into(),
                    nri_version: String::new(),
                },
                None,
            )
            .await
    };
    // (a registration that is not the file's ends the connection at once)
    let connecting = a.connect(ours, Some(named.clone()));
    let (plugin, wrong) = tokio::join!(connecting, register("other"));
    assert!(
        matches!(wrong, Err(velarx_ttrpc::CallError::Status(s)) if s.code == Code::InvalidArgument)
    );
    assert!(matches!(plugin, Err(RegisterError::Invalid(_))));
    // the right one is served
    let (ours, theirs) = tokio::io::duplex(1 << 20);
    let mux = velarx_ttrpc::Mux::new(theirs);
    tokio::spawn(velarx_ttrpc::serve(
        mux.open(velarx_ttrpc::PLUGIN_CONN).unwrap(),
        Arc::new(super::nri_plugin::served(&mock)),
    ));
    let runtime = velarx_ttrpc::Client::new(mux.open(velarx_ttrpc::RUNTIME_CONN).unwrap());
    let right = async {
        runtime
            .call::<_, p::Empty>(
                velarx_nri_proto::services::RUNTIME,
                "RegisterPlugin",
                &p::RegisterPluginRequest {
                    plugin_name: "logger".into(),
                    plugin_idx: "10".into(),
                    nri_version: String::new(),
                },
                None,
            )
            .await
    };
    let (plugin, right) = tokio::join!(a.connect(ours, Some(named)), right);
    assert!(right.is_ok());
    assert_eq!(plugin.unwrap().id(), "10-logger");
}

#[tokio::test]
async fn an_event_mask_with_a_bit_that_is_no_event_is_refused() {
    let (_, a) = setup(config());
    let mut mock = MockPlugin::new(&[]);
    mock.events = 1 << 20;
    let (plugin, _) = connect(&a, &Arc::new(mock), "10", "bad").await;
    assert!(matches!(plugin, Err(RegisterError::Configure(_))));
    assert!(ids(&a).is_empty());
}

#[tokio::test]
async fn plugins_get_the_events_they_subscribed_to_in_the_order_of_their_index() {
    let (_, a) = setup(config());
    let late = Arc::new(MockPlugin::new(&[
        Event::RunPodSandbox,
        Event::StopPodSandbox,
    ]));
    let early = Arc::new(MockPlugin::new(&[Event::RunPodSandbox]));
    let all = Arc::new(MockPlugin::new(&[]));
    // (registered out of order)
    connect(&a, &late, "20", "late").await.0.unwrap();
    connect(&a, &early, "05", "early").await.0.unwrap();
    connect(&a, &all, "10", "all").await.0.unwrap();
    assert_eq!(ids(&a), ["05-early", "10-all", "20-late"]);

    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    for (m, name) in [(&late, "late"), (&early, "early"), (&all, "all")] {
        let order = order.clone();
        m.on("RunPodSandbox", move |_| {
            order.lock().unwrap().push(name);
            Ok(Vec::new())
        });
    }
    a.notify(Notice::pod(Event::RunPodSandbox, pod("p1")), true)
        .await
        .unwrap();
    assert_eq!(*order.lock().unwrap(), ["early", "all", "late"]);
    a.notify(Notice::pod(Event::StopPodSandbox, pod("p1")), true)
        .await
        .unwrap();
    // (early did not subscribe to the stop)
    assert!(!early.methods().contains(&"StopPodSandbox".to_string()));
    assert!(all.methods().contains(&"StopPodSandbox".to_string()));
    assert!(late.methods().contains(&"StopPodSandbox".to_string()));
    let sent = &late.requests::<p::StopPodSandboxRequest>("StopPodSandbox")[0];
    assert_eq!(sent.pod.as_ref().unwrap().id, "p1");
}

#[tokio::test]
async fn an_error_of_a_plugin_fails_the_call_and_the_others_are_not_told() {
    let (_, a) = setup(config());
    let first = Arc::new(MockPlugin::new(&[]));
    let second = Arc::new(MockPlugin::new(&[]));
    connect(&a, &first, "10", "first").await.0.unwrap();
    connect(&a, &second, "20", "second").await.0.unwrap();
    first.fail("RunPodSandbox", Code::Internal, "induced failure");
    let e = a
        .notify(Notice::pod(Event::RunPodSandbox, pod("p1")), true)
        .await
        .unwrap_err();
    assert_eq!(
        e,
        Failure::Rejected {
            plugin: "10-first".into(),
            call: "RunPodSandbox".into(),
            message: "induced failure".into()
        }
    );
    assert!(e.to_string().contains("induced failure"));
    assert!(!second.methods().contains(&"RunPodSandbox".to_string()));
    // an error does not drop the plugin
    assert_eq!(ids(&a), ["10-first", "20-second"]);
}

#[tokio::test]
async fn an_event_that_only_logs_goes_to_every_plugin() {
    let (_, a) = setup(config());
    let first = Arc::new(MockPlugin::new(&[]));
    let second = Arc::new(MockPlugin::new(&[]));
    connect(&a, &first, "10", "first").await.0.unwrap();
    connect(&a, &second, "20", "second").await.0.unwrap();
    first.fail("RemovePodSandbox", Code::Internal, "x");
    a.notify(Notice::pod(Event::RemovePodSandbox, pod("p1")), false)
        .await
        .unwrap();
    assert!(second.methods().contains(&"RemovePodSandbox".to_string()));
}

#[tokio::test]
async fn a_call_a_plugin_does_not_implement_is_a_state_change() {
    let (_, a) = setup(config());
    let m = Arc::new(MockPlugin::new(&[]));
    connect(&a, &m, "10", "old").await.0.unwrap();
    m.fail("StartContainer", Code::Unimplemented, "no");
    a.notify(
        Notice::container(Event::StartContainer, pod("p1"), container("c1", "p1")),
        true,
    )
    .await
    .unwrap();
    let changes = m.requests::<p::StateChangeEvent>("StateChange");
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].event, Event::StartContainer as i32);
    assert_eq!(changes[0].container.as_ref().unwrap().id, "c1");
    assert_eq!(changes[0].pod.as_ref().unwrap().id, "p1");
}

#[tokio::test(start_paused = true)]
async fn a_plugin_that_times_out_is_dropped_and_the_call_goes_on() {
    let (_, a) = setup(Config {
        request_timeout: Duration::from_millis(100),
        ..config()
    });
    let slow = Arc::new(MockPlugin::new(&[]));
    let fast = Arc::new(MockPlugin::new(&[]));
    connect(&a, &slow, "10", "slow").await.0.unwrap();
    connect(&a, &fast, "20", "fast").await.0.unwrap();
    slow.delay("RunPodSandbox", Duration::from_secs(10));
    a.notify(Notice::pod(Event::RunPodSandbox, pod("p1")), true)
        .await
        .unwrap();
    assert_eq!(ids(&a), ["20-fast"]);
    assert!(fast.methods().contains(&"RunPodSandbox".to_string()));
}

#[tokio::test(start_paused = true)]
async fn a_plugin_that_fails_the_request_when_it_times_out_does() {
    let (_, a) = setup(Config {
        request_timeout: Duration::from_millis(100),
        ..config()
    });
    let mut strict = MockPlugin::new(&[]);
    strict.fail_request = true;
    let strict = Arc::new(strict);
    let after = Arc::new(MockPlugin::new(&[]));
    connect(&a, &strict, "10", "strict").await.0.unwrap();
    connect(&a, &after, "20", "after").await.0.unwrap();
    strict.delay("RunPodSandbox", Duration::from_secs(10));
    let e = a
        .notify(Notice::pod(Event::RunPodSandbox, pod("p1")), true)
        .await
        .unwrap_err();
    assert!(
        matches!(&e, Failure::Lost { plugin, .. } if plugin == "10-strict"),
        "{e}"
    );
    // (a timeout drops it, as without the policy)
    assert_eq!(ids(&a), ["20-after"]);
    assert!(!after.methods().contains(&"RunPodSandbox".to_string()));
}

#[tokio::test(start_paused = true)]
async fn a_plugin_that_keeps_connected_stays_after_a_timeout() {
    let (_, a) = setup(Config {
        request_timeout: Duration::from_millis(100),
        ..config()
    });
    let mut m = MockPlugin::new(&[]);
    m.keep_connected = true;
    let m = Arc::new(m);
    connect(&a, &m, "10", "patient").await.0.unwrap();
    m.delay("RunPodSandbox", Duration::from_secs(10));
    a.notify(Notice::pod(Event::RunPodSandbox, pod("p1")), true)
        .await
        .unwrap();
    assert_eq!(ids(&a), ["10-patient"]);
    // and is called again
    m.delay("RunPodSandbox", Duration::ZERO);
    a.notify(Notice::pod(Event::RunPodSandbox, pod("p2")), true)
        .await
        .unwrap();
    assert_eq!(
        m.requests::<p::RunPodSandboxRequest>("RunPodSandbox").len(),
        2
    );
}

#[tokio::test]
async fn a_plugin_whose_connection_ends_is_gone() {
    let (_, a) = setup(config());
    let m = Arc::new(MockPlugin::new(&[]));
    let (plugin, conn) = connect(&a, &m, "10", "idle").await;
    plugin.unwrap();
    assert_eq!(ids(&a), ["10-idle"]);
    conn.close();
    for _ in 0..100 {
        if ids(&a).is_empty() {
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(ids(&a).is_empty());
    // (the call goes on without it, and a plugin of the same name may
    // connect again)
    a.notify(Notice::pod(Event::RunPodSandbox, pod("p1")), true)
        .await
        .unwrap();
    let again = Arc::new(MockPlugin::new(&[]));
    connect(&a, &again, "10", "idle").await.0.unwrap();
}

#[tokio::test]
async fn the_state_is_cut_in_halves_when_it_does_not_fit_a_message() {
    let (host, a) = setup(config());
    // 5 containers of a megabyte: over the 4 MiB of a message together
    let big = "x".repeat(1 << 20);
    *host.snapshot.lock().unwrap() = velarx_cri::nri::Snapshot {
        pods: vec![pod("p1"), pod("p2")],
        containers: (0..5)
            .map(|i| p::Container {
                args: vec![big.clone()],
                ..container(&format!("c{i}"), "p1")
            })
            .collect(),
    };
    let m = Arc::new(MockPlugin::new(&[]));
    connect(&a, &m, "10", "big").await.0.unwrap();
    let syncs = m.requests::<p::SynchronizeRequest>("Synchronize");
    assert!(syncs.len() > 1, "{} message", syncs.len());
    // all of the state, once, and `more` on every message but the last
    let pods: usize = syncs.iter().map(|s| s.pods.len()).sum();
    let ctrs: Vec<&str> = syncs
        .iter()
        .flat_map(|s| s.containers.iter().map(|c| c.id.as_str()))
        .collect();
    assert_eq!(pods, 2);
    assert_eq!(ctrs, ["c0", "c1", "c2", "c3", "c4"]);
    assert!(syncs[..syncs.len() - 1].iter().all(|s| s.more));
    assert!(!syncs.last().unwrap().more);
}

#[tokio::test]
async fn a_plugin_that_refuses_a_large_message_gets_it_in_halves() {
    let (host, a) = setup(config());
    *host.snapshot.lock().unwrap() = velarx_cri::nri::Snapshot {
        pods: vec![],
        containers: (0..8).map(|i| container(&format!("c{i}"), "p")).collect(),
    };
    let m = Arc::new(MockPlugin::new(&[]));
    // (the peer says what Go's ttrpc says of a message that is too large,
    // for the whole and for the halves of more than two containers)
    m.on("Synchronize", |bytes| {
        use prost::Message;
        let r = p::SynchronizeRequest::decode(bytes).unwrap();
        if r.containers.len() > 2 {
            return Err(velarx_ttrpc::Status::new(
                Code::ResourceExhausted,
                "message length exceed maximum message size",
            ));
        }
        Ok(p::SynchronizeResponse {
            update: vec![],
            more: r.more,
        }
        .encode_to_vec())
    });
    connect(&a, &m, "10", "small").await.0.unwrap();
    let syncs = m.requests::<p::SynchronizeRequest>("Synchronize");
    let seen: Vec<usize> = syncs.iter().map(|s| s.containers.len()).collect();
    // the whole (refused), then halves of 4 (refused), then pieces of 2
    assert_eq!(seen, [8, 4, 2, 2, 2, 2]);
    assert!(!syncs.last().unwrap().more);
    assert_eq!(seen.iter().skip(2).sum::<usize>(), 8);
}

#[tokio::test]
async fn a_message_that_cannot_be_cut_further_fails_the_registration() {
    let (host, a) = setup(config());
    *host.snapshot.lock().unwrap() = velarx_cri::nri::Snapshot {
        pods: vec![],
        containers: vec![container("c0", "p"), container("c1", "p")],
    };
    let m = Arc::new(MockPlugin::new(&[]));
    m.fail("Synchronize", Code::ResourceExhausted, "too large");
    let (plugin, _) = connect(&a, &m, "10", "tiny").await;
    assert!(matches!(plugin, Err(RegisterError::Synchronize(_))));
    assert!(ids(&a).is_empty());
}

#[tokio::test]
async fn a_chunk_that_is_not_answered_with_more_fails_the_registration() {
    let (host, a) = setup(config());
    let big = "x".repeat(1 << 20);
    *host.snapshot.lock().unwrap() = velarx_cri::nri::Snapshot {
        pods: vec![],
        containers: (0..5)
            .map(|i| p::Container {
                args: vec![big.clone()],
                ..container(&format!("c{i}"), "p")
            })
            .collect(),
    };
    let m = Arc::new(MockPlugin::new(&[]));
    m.on("Synchronize", |_| {
        use prost::Message;
        Ok(p::SynchronizeResponse::default().encode_to_vec())
    });
    let (plugin, _) = connect(&a, &m, "10", "no-more").await;
    assert!(matches!(plugin, Err(RegisterError::Synchronize(_))));
}

/// Synchronize is part of the registration: it has its timeout, not that of
/// a request.
#[tokio::test(start_paused = true)]
async fn synchronize_has_the_registration_timeout() {
    let (_, a) = setup(Config {
        registration_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(2),
        ..config()
    });
    let m = Arc::new(MockPlugin::new(&[]));
    m.delay("Synchronize", Duration::from_secs(4));
    connect(&a, &m, "10", "slow-sync").await.0.unwrap();
    let late = Arc::new(MockPlugin::new(&[]));
    late.delay("Synchronize", Duration::from_secs(6));
    let (plugin, _) = connect(&a, &late, "11", "too-slow").await;
    assert!(matches!(plugin, Err(RegisterError::Synchronize(_))));
}

/// The registration timeout is one for the configuration and the
/// synchronization together: the gate the synchronization holds is not
/// held for longer.
#[tokio::test(start_paused = true)]
async fn the_registration_timeout_is_for_the_whole_registration() {
    let (_, a) = setup(Config {
        registration_timeout: Duration::from_secs(5),
        ..config()
    });
    let m = Arc::new(MockPlugin::new(&[]));
    m.delay("Configure", Duration::from_secs(3));
    m.delay("Synchronize", Duration::from_secs(3));
    let (plugin, _) = connect(&a, &m, "10", "slow").await;
    assert!(plugin.is_err());
    assert!(ids(&a).is_empty());
}

/// A plugin whose connection ends before it registers is told so at
/// once, not after the registration timeout.
#[tokio::test(start_paused = true)]
async fn a_plugin_that_goes_before_it_registers_is_not_waited_for() {
    let (_, a) = setup(Config {
        registration_timeout: Duration::from_secs(3600),
        ..config()
    });
    let (ours, theirs) = tokio::io::duplex(1 << 16);
    drop(theirs);
    let r = a.connect(ours, None).await;
    assert!(matches!(r, Err(RegisterError::Closed(_))), "{:?}", r.err());
}

#[tokio::test(start_paused = true)]
async fn a_plugin_is_synchronized_when_no_call_that_changes_the_state_is_under_way() {
    let (_, a) = setup(config());
    let held = a.hold().await;
    let m = Arc::new(MockPlugin::new(&[]));
    let mut connecting = Box::pin(connect(&a, &m, "10", "waits"));
    // (it is configured, and then waits for the gate)
    let r = tokio::time::timeout(Duration::from_secs(1), &mut connecting).await;
    assert!(r.is_err());
    assert_eq!(m.methods(), ["Configure"]);
    assert!(ids(&a).is_empty());
    drop(held);
    let (plugin, _) = connecting.await;
    plugin.unwrap();
    assert_eq!(m.methods(), ["Configure", "Synchronize"]);
}

#[tokio::test(start_paused = true)]
async fn a_call_that_changes_the_state_waits_for_a_plugin_that_synchronizes() {
    let (host, a) = setup(config());
    *host.slow.lock().unwrap() = Some(Duration::from_secs(2));
    let m = Arc::new(MockPlugin::new(&[]));
    let a2 = a.clone();
    let connecting = tokio::spawn({
        let m = m.clone();
        async move { connect(&a2, &m, "10", "late").await.0.map(|_| ()) }
    });
    // (the plugin is at the gate, taking the state)
    tokio::time::sleep(Duration::from_millis(500)).await;
    let start = tokio::time::Instant::now();
    let held = a.hold().await;
    assert!(
        start.elapsed() >= Duration::from_millis(1400),
        "{:?}",
        start.elapsed()
    );
    // (and it is one of the plugins when the call may go on)
    assert_eq!(ids(&a), ["10-late"]);
    drop(held);
    connecting.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_required_plugin_is_missing_until_it_connects() {
    let (_, a) = setup(Config {
        required_plugins: vec!["10-needed".into(), "20-other".into()],
        tolerate_missing_annotation: "tolerate.example.com/plugins".into(),
        ..config()
    });
    let none = std::collections::BTreeMap::new();
    // (the annotation of a pod names the plugins that may be missing)
    let tolerate = |v: &str| [("tolerate.example.com/plugins".to_string(), v.to_string())].into();
    assert_eq!(
        a.missing(&tolerate("20-other")).as_deref(),
        Some("10-needed")
    );
    assert_eq!(a.missing(&tolerate("10-needed, 20-other")), None);
    assert_eq!(
        a.missing(&[("other/annotation".to_string(), "10-needed".to_string())].into())
            .as_deref(),
        Some("10-needed")
    );
    assert_eq!(a.missing(&none).as_deref(), Some("10-needed"));
    let m = Arc::new(MockPlugin::new(&[]));
    connect(&a, &m, "10", "needed").await.0.unwrap();
    assert_eq!(a.missing(&none).as_deref(), Some("20-other"));
    let o = Arc::new(MockPlugin::new(&[]));
    let (_, conn) = connect(&a, &o, "20", "other").await;
    assert_eq!(a.missing(&none), None);
    conn.close();
    for _ in 0..100 {
        if a.missing(&none).is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(a.missing(&none).as_deref(), Some("20-other"));
}

fn validate_request() -> p::ValidateContainerAdjustmentRequest {
    p::ValidateContainerAdjustmentRequest {
        pod: Some(pod("p1")),
        container: Some(container("c1", "p1")),
        ..Default::default()
    }
}

#[tokio::test]
async fn a_validator_that_rejects_fails_the_creation_with_its_reason() {
    let (_, a) = setup(config());
    let ok = Arc::new(MockPlugin::new(&[Event::ValidateContainerAdjustment]));
    let no = Arc::new(MockPlugin::new(&[Event::ValidateContainerAdjustment]));
    let silent = Arc::new(MockPlugin::new(&[Event::CreateContainer]));
    connect(&a, &ok, "10", "ok").await.0.unwrap();
    connect(&a, &no, "20", "deny").await.0.unwrap();
    connect(&a, &silent, "30", "silent").await.0.unwrap();
    a.validate(&validate_request()).await.unwrap();
    no.on("ValidateContainerAdjustment", |_| {
        use prost::Message;
        Ok(p::ValidateContainerAdjustmentResponse {
            reject: true,
            reason: "no hooks here".into(),
        }
        .encode_to_vec())
    });
    let e = a.validate(&validate_request()).await.unwrap_err();
    assert_eq!(
        e,
        Failure::Rejected {
            plugin: "20-deny".into(),
            call: "ValidateContainerAdjustment".into(),
            message: "no hooks here".into()
        }
    );
    // (the plugin that did not subscribe is not asked)
    assert!(silent
        .methods()
        .iter()
        .all(|m| m != "ValidateContainerAdjustment"));
    // (a reject with no reason still says what it is)
    no.on("ValidateContainerAdjustment", |_| {
        use prost::Message;
        Ok(p::ValidateContainerAdjustmentResponse {
            reject: true,
            reason: String::new(),
        }
        .encode_to_vec())
    });
    assert!(a
        .validate(&validate_request())
        .await
        .unwrap_err()
        .to_string()
        .contains("rejected"));
}

#[tokio::test]
async fn validators_are_asked_at_the_same_time() {
    let (_, a) = setup(config());
    let slow = Arc::new(MockPlugin::new(&[Event::ValidateContainerAdjustment]));
    let other = Arc::new(MockPlugin::new(&[Event::ValidateContainerAdjustment]));
    connect(&a, &slow, "10", "slow").await.0.unwrap();
    connect(&a, &other, "20", "other").await.0.unwrap();
    // (the second one answers while the first has not: its request was
    // made without waiting for the first answer)
    let seen_other = Arc::new(tokio::sync::Notify::new());
    let n = seen_other.clone();
    other.on("ValidateContainerAdjustment", move |_| {
        use prost::Message;
        n.notify_one();
        Ok(p::ValidateContainerAdjustmentResponse::default().encode_to_vec())
    });
    let n = seen_other.clone();
    let waiter = tokio::spawn(async move { n.notified().await });
    slow.delay("ValidateContainerAdjustment", Duration::from_millis(50));
    a.validate(&validate_request()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn what_a_plugin_asks_of_other_containers_is_given_to_the_host() {
    use velarx_nri_core::Update;
    let (host, a) = setup(config());
    let m = Arc::new(MockPlugin::new(&[]));
    let (plugin, conn) = connect(&a, &m, "10", "mover").await;
    plugin.unwrap();
    *host.failed.lock().unwrap() = vec![Update {
        container: "c2".into(),
        ..Default::default()
    }];
    let answer: p::UpdateContainersResponse = conn
        .runtime
        .call(
            velarx_nri_proto::services::RUNTIME,
            "UpdateContainers",
            &p::UpdateContainersRequest {
                update: vec![
                    p::ContainerUpdate {
                        container_id: "c1".into(),
                        linux: Some(p::LinuxContainerUpdate {
                            resources: Some(p::LinuxResources {
                                cpu: Some(p::LinuxCpu {
                                    cpus: "0-1".into(),
                                    ..Default::default()
                                }),
                                ..Default::default()
                            }),
                        }),
                        ignore_failure: false,
                    },
                    p::ContainerUpdate {
                        container_id: "c2".into(),
                        ..Default::default()
                    },
                ],
                evict: vec![p::ContainerEviction {
                    container_id: "c3".into(),
                    reason: "because".into(),
                }],
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(answer.failed.len(), 1);
    assert_eq!(answer.failed[0].container_id, "c2");
    let asked = host.asked.lock().unwrap();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0, "10-mover");
    assert_eq!(asked[0].1.len(), 2);
    assert_eq!(asked[0].1[0].container, "c1");
    assert_eq!(asked[0].1[0].resources.cpu.cpus, "0-1");
    assert_eq!(asked[0].2[0].reason, "because");
}

#[tokio::test]
async fn updates_that_conflict_are_not_given_to_the_host() {
    let (host, a) = setup(config());
    let m = Arc::new(MockPlugin::new(&[]));
    let (plugin, conn) = connect(&a, &m, "10", "twice").await;
    plugin.unwrap();
    let cpus = |c: &str| p::ContainerUpdate {
        container_id: "c1".into(),
        linux: Some(p::LinuxContainerUpdate {
            resources: Some(p::LinuxResources {
                cpu: Some(p::LinuxCpu {
                    cpus: c.into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        }),
        ignore_failure: false,
    };
    let answer: p::UpdateContainersResponse = conn
        .runtime
        .call(
            velarx_nri_proto::services::RUNTIME,
            "UpdateContainers",
            &p::UpdateContainersRequest {
                update: vec![cpus("0"), cpus("1")],
                evict: vec![],
            },
            None,
        )
        .await
        .unwrap();
    // (one plugin sets one field once: all of the update is refused)
    assert_eq!(answer.failed.len(), 2);
    assert!(host.asked.lock().unwrap().is_empty());
}
