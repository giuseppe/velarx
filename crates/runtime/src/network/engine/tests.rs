// SPDX-License-Identifier: Apache-2.0

use super::connect::free_remote_ifname;
use super::plan::*;
use super::query::*;
use super::setup::*;
use super::*;
use velarx_db::network_ext::AttachmentRow;
use velarx_db::NetworkRecord;

#[test]
fn a_connect_request_is_parsed_where_the_words_are() {
    let aliases = ["a".to_string()];
    let ask = |ip, ip6, mac| ConnectRequest::parse(("c", "n"), ip, ip6, mac, &aliases);
    let r = ask(
        Some("10.89.0.5"),
        Some("fd00::5"),
        Some("02:42:0a:58:07:05"),
    )
    .unwrap();
    assert_eq!(r.ip, Some(Ipv4Addr::new(10, 89, 0, 5)));
    assert_eq!(r.ip6, Some("fd00::5".parse().unwrap()));
    assert_eq!(r.mac, Some([2, 0x42, 10, 0x58, 7, 5]));
    let r = ask(Some(""), None, Some("")).unwrap();
    assert!(r.ip.is_none() && r.ip6.is_none() && r.mac.is_none());
    let why = |e: Result<ConnectRequest, NetworkError>| e.err().unwrap().to_string();
    assert!(why(ask(Some("nope"), None, None)).contains("invalid IPv4 address `nope`"));
    assert!(why(ask(None, Some("1.2.3.4"), None)).contains("invalid IPv6 address"));
    assert!(why(ask(None, None, Some("x"))).contains("invalid MAC address"));
}

#[test]
fn an_attachment_with_a_namespace_is_not_stale() {
    let dir = tempfile::tempdir().unwrap();
    let records = Records::new(&dir.path().join("db.sqlite"));
    let mine = velarx_nsid::own(velarx_nsid::Kind::Net).unwrap();
    records.record("starting", &mine).unwrap();
    records.record("removed", &mine).unwrap();
    records.record("stopped", &mine).unwrap();
    records.release_failed("stopped").unwrap();
    records.record("pod", &mine).unwrap();
    records.release_failed("pod").unwrap();
    let running: std::collections::HashSet<String> = ["up".to_string()].into();
    let containers = ["up", "starting", "stopped"].map(String::from).into();
    let sandboxes = ["pod".to_string()].into();
    let live = |id| cni_attachment_live(&running, &containers, &sandboxes, &records, id);
    assert!(live("up"));
    // (made, its record not running yet: another process's GC leaves it)
    assert!(live("starting"));
    assert!(!live("gone"));
    // (removed after a release that failed kept its namespace's record)
    assert!(!live("removed"));
    // (stopped, its release failed: the GC tries again; until it is set up
    // again)
    assert!(!live("stopped"));
    // (a sandbox's: the start of the engine tries again itself)
    assert!(live("pod"));
    records.record("stopped", &mine).unwrap();
    assert!(live("stopped"));
    records.forget("starting").unwrap();
    assert!(!live("starting"));
}

/// A container disconnected from its only network has none left: it
/// starts with the loopback only, as podman's.
#[tokio::test]
async fn a_container_disconnected_from_its_last_network_has_no_network() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open_in_memory().await.unwrap();
    db.conn()
        .call(|c| {
            c.execute_batch(
                "INSERT INTO images (id, manifest_digest, config_digest, manifest, config, created_at) VALUES ('i','m','c','{}','{}','now');
                 INSERT INTO containers (id, image_id, config, created_at) VALUES ('c1','i','{}','now');",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let record = NetworkRecord {
        id: "n1".repeat(32),
        name: "n1".into(),
        driver: "bridge".into(),
        subnet: Some("10.213.60.0/24".into()),
        gateway: None,
        options: None,
        created_at: "now".into(),
        subnet6: None,
        gateway6: None,
    };
    db.insert_network(&record).await.unwrap();
    let nets = ContainerNetworks::new(
        db.clone(),
        EngineOptions {
            state_dir: dir.path().to_path_buf(),
            db_path: dir.path().join("db.sqlite"),
            bridge: BridgeConfig::default(),
            table: "t".into(),
            helper_exe: "velarx".into(),
            cni: velarx_config::CniConfig::default(),
            remote: Default::default(),
        },
    )
    .unwrap();
    let def = nets.lookup("n1").await.unwrap();
    let spec = NetSpec {
        mode: Some(NetworkDriver::Bridge),
        ..Default::default()
    };
    db.net_set_container_spec("c1", &serde_json::to_string(&spec).unwrap())
        .await
        .unwrap();
    db.net_attach("c1", &def.id, 0, &["c1".into()], choice(&def, None, None))
        .await
        .unwrap();
    nets.disconnect("c1", "n1", false, "c1").await.unwrap();
    assert!(db
        .net_attachments_of_container("c1")
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        nets.spec("c1").await.unwrap().unwrap().mode,
        Some(NetworkDriver::None)
    );
}

/// A port the pick of another container has recorded is picked again:
/// two creates at once never publish the same host port.
#[tokio::test]
async fn a_host_port_of_another_container_is_picked_again() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open_in_memory().await.unwrap();
    db.conn()
        .call(|c| {
            c.execute_batch(
                "INSERT INTO images (id, manifest_digest, config_digest, manifest, config, created_at) VALUES ('i','m','c','{}','{}','now');
                 INSERT INTO containers (id, image_id, config, created_at) VALUES ('c1','i','{}','now'), ('c2','i','{}','now');",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let nets = ContainerNetworks::new(
        db.clone(),
        EngineOptions {
            state_dir: dir.path().to_path_buf(),
            db_path: dir.path().join("db.sqlite"),
            bridge: BridgeConfig::default(),
            table: "t".into(),
            helper_exe: "velarx".into(),
            cni: velarx_config::CniConfig::default(),
            remote: Default::default(),
        },
    )
    .unwrap();
    let mut first = addr::PortSpec::single("", None, 80, "tcp").unwrap();
    addr::resolve_free_ports(std::slice::from_mut(&mut first)).unwrap();
    let spec = |p: &addr::PortSpec| NetSpec {
        ports: vec![p.to_string()],
        ..Default::default()
    };
    let mut one = spec(&first);
    nets.reserve_host_ports("c1", &mut one, &[0]).await.unwrap();
    assert_eq!(one.ports, [first.to_string()], "the port picked is kept");
    // the same pick for another container
    let mut two = spec(&first);
    nets.reserve_host_ports("c2", &mut two, &[0]).await.unwrap();
    assert_ne!(two.ports, one.ports);
    let again = two.port_specs().unwrap();
    assert_ne!(again[0].host_port, first.host_port);
    assert_eq!(again[0].container_port, 80);
    // a removed container gives its port back
    db.delete_container("c1").await.unwrap();
    let mut three = spec(&first);
    nets.reserve_host_ports("c2", &mut three, &[0])
        .await
        .unwrap();
    assert_eq!(three.ports, [first.to_string()]);
}

/// A rootless engine without pasta in its `$PATH`: nothing in the
/// default is a fallback.  The default network, `pasta` and a pod's
/// `pasta` fail with the typed error; `none` and `host` plan as asked.
#[tokio::test]
async fn rootless_without_pasta_fails_and_does_not_fall_back() {
    let dir = tempfile::tempdir().unwrap();
    let empty = tempfile::tempdir().unwrap();
    velarx_netkernel::pasta::testing::search_in(&[empty.path()]);
    let db = Database::open_in_memory().await.unwrap();
    let mut nets = ContainerNetworks::new(
        db,
        EngineOptions {
            state_dir: dir.path().to_path_buf(),
            db_path: dir.path().join("db.sqlite"),
            bridge: BridgeConfig::default(),
            table: "t".into(),
            helper_exe: "velarx".into(),
            cni: velarx_config::CniConfig::default(),
            remote: Default::default(),
        },
    )
    .unwrap();
    nets.rootless = true;
    for (mode, networks) in [
        ("", &[][..]),
        ("default", &[]),
        ("pasta", &[]),
        ("pasta:--ipv4-only", &[]),
        ("", &["pasta"]),
    ] {
        let e = nets.plan(&req(mode, networks)).await.unwrap_err();
        assert!(
            matches!(e, NetworkError::NoPasta { .. }),
            "{mode:?} {networks:?}: {e}"
        );
    }
    for mode in ["none", "host"] {
        let planned = nets.plan(&req(mode, &[])).await.unwrap();
        assert_eq!(
            planned.spec.mode,
            if mode == "none" {
                Some(NetworkDriver::None)
            } else {
                Some(NetworkDriver::Host)
            }
        );
    }
    // (with pasta, the default is pasta)
    velarx_netkernel::pasta::testing::fake_version(empty.path(), "pasta 2026_10_02.cba3570");
    let planned = nets.plan(&req("", &[])).await.unwrap();
    assert_eq!(planned.spec.mode, Some(NetworkDriver::Pasta));
}

fn req(mode: &str, nets: &[&str]) -> NetRequest {
    NetRequest {
        network_mode: NetworkMode::parse(mode),
        networks: nets.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    }
}

/// Nothing asked for and `default` are the default network (pasta
/// rootless); `bridge` is asked for.
#[test]
fn only_the_default_network_is_implicit() {
    for (mode, implicit) in [
        ("", true),
        ("default", true),
        ("private", true),
        ("bridge", false),
    ] {
        let (m, _, _, i) = parse_modes(&req(mode, &[])).unwrap();
        assert_eq!(m, Some(NetworkDriver::Bridge), "{mode:?}");
        assert_eq!(i, implicit, "{mode:?}");
    }
}

#[test]
fn pod_cidrs() {
    for ok in ["10.244.1.0/24", "fd00:1::/64", "0.0.0.0/0", "::/0"] {
        assert!(is_cidr(ok), "{ok}");
    }
    for bad in [
        "10.0.0.0",
        "10.0.0.0/33",
        "fd00::/129",
        "x/8",
        "10.0.0.0/",
        "/8",
        "",
    ] {
        assert!(!is_cidr(bad), "{bad}");
    }
}

#[test]
fn the_default_network_is_podmans_on_a_bridge_of_its_own() {
    let cfg: BridgeConfig = toml::from_str("").unwrap();
    let b = NetworkDef::builtin(&cfg).unwrap();
    assert_eq!(b.name, "podman");
    // podman's: sha256("podman").
    assert_eq!(
        b.id,
        "2f259bab93aaaaa2542ba43ef33eb990d0999ee1b9924b557b7be53c0b7a1bb9"
    );
    assert_eq!(b.bridge, "velarx0");
    assert_ne!(b.bridge, "podman0");
}

#[test]
fn modes() {
    let m = |mode: &str, nets: &[&str]| {
        parse_modes(&req(mode, nets))
            .map(|r| (r.0, r.1.into_iter().map(|b| b.0).collect::<Vec<_>>(), r.3))
    };
    assert_eq!(
        m("", &[]).unwrap(),
        (Some(NetworkDriver::Bridge), vec![String::new()], true)
    );
    assert_eq!(
        m("bridge", &[]).unwrap(),
        (Some(NetworkDriver::Bridge), vec![String::new()], false)
    );
    assert_eq!(
        m("", &["a", "b"]).unwrap(),
        (
            Some(NetworkDriver::Bridge),
            vec!["a".into(), "b".into()],
            false
        )
    );
    assert_eq!(
        m("a,b", &[]).unwrap().1,
        vec!["a".to_string(), "b".to_string()]
    );
    assert_eq!(
        m("", &["a,b", "c"]).unwrap().1,
        vec!["a".to_string(), "b".into(), "c".into()]
    );
    assert_eq!(m("host", &[]).unwrap().0, Some(NetworkDriver::Host));
    assert_eq!(m("none", &[]).unwrap().0, Some(NetworkDriver::None));
    for slirp in ["slirp4netns", "slirp4netns:allow_host_loopback=true"] {
        let err = m(slirp, &[]).unwrap_err().to_string();
        assert!(err.contains("slirp4netns is not supported"), "{err}");
    }
    assert_eq!(m("container:abc", &[]).unwrap().0, None);
    assert_eq!(
        m("cni:", &[]).unwrap(),
        (Some(NetworkDriver::Cni), vec![String::new()], false)
    );
    assert_eq!(m("", &["cni:k8s"]).unwrap().1, vec!["k8s".to_string()]);
    assert!(m("cni:a b", &[]).is_err());
    assert!(m("", &["cni:a", "host"]).is_err());
    // (no mode `provider:`: a network `provider`, whose option `x` is none)
    assert!(m("provider:x", &[]).is_err());
    assert!(m("host", &["host", "a"]).is_err());
    assert!(m("a;b", &[]).is_err());
    // (`pod` names a network, `bridge:` takes options; the words of the
    // default network, trimmed, in a list too)
    assert_eq!(m("pod", &[]).unwrap().1, vec!["pod".to_string()]);
    assert!(m("bridge:x", &[]).is_err());
    assert_eq!(
        m("", &["default", " private"]).unwrap(),
        (
            Some(NetworkDriver::Bridge),
            vec![String::new(), String::new()],
            true
        )
    );
    assert_eq!(m(" host", &[]).unwrap().0, Some(NetworkDriver::Host));
    let (mode, _, opts, _) = parse_modes(&req("pasta:--ipv4-only,-a,10.0.2.0", &[])).unwrap();
    assert_eq!(mode, Some(NetworkDriver::Pasta));
    assert_eq!(opts, vec!["--ipv4-only", "-a", "10.0.2.0"]);
}

#[test]
fn the_options_of_a_network() {
    let (_, nets, _, _) = parse_modes(&req(
        "",
        &[
            "n1:ip=10.90.1.60,mac=02:42:ac:11:00:98,interface_name=foo0",
            "n2:ip6=fd00::5,alias=a,alias=b",
            "n3",
            "bridge:alias=c",
        ],
    ))
    .unwrap();
    let names: Vec<&str> = nets.iter().map(|n| n.0.as_str()).collect();
    assert_eq!(names, ["n1", "n2", "n3", ""]);
    assert_eq!(
        nets[0].1,
        NetOptions {
            ip: Some(Ipv4Addr::new(10, 90, 1, 60)),
            mac: Some([2, 0x42, 0xac, 0x11, 0, 0x98]),
            ifname: Some("foo0".into()),
            ..Default::default()
        }
    );
    assert_eq!(nets[1].1.ip6, Some("fd00::5".parse().unwrap()));
    assert_eq!(nets[1].1.aliases, ["a", "b"]);
    assert_eq!(nets[2].1, NetOptions::default());
    assert_eq!(nets[3].1.aliases, ["c"]);
    for bad in [
        "n:ip=nope",
        "n:ip6=10.0.0.1",
        "n:mac=zz",
        "n:interface_name=a/b",
        "n:interface_name=0123456789abcdef",
        "n:ip=10.0.0.1,ip=10.0.0.2",
        "n:colour=red",
        "n:ip",
        "n:alias=",
        "n:interface_name=",
        ":ip=10.0.0.1",
    ] {
        assert!(parse_modes(&req("", &[bad])).is_err(), "{bad}");
    }
    // (pasta has no options of a network)
    assert!(parse_modes(&req("", &["pasta", "n:ip=10.0.0.1"])).is_err());
}

#[test]
fn the_interface_names_of_the_networks() {
    let names = |a: &[&str]| {
        let o: Vec<NetOptions> = a
            .iter()
            .map(|n| match *n {
                "" => NetOptions::default(),
                n => NetOptions::parse("n", &format!("interface_name={n}")).unwrap(),
            })
            .collect();
        ifnames(&o)
    };
    assert_eq!(names(&["", ""]).unwrap(), ["eth0", "eth1"]);
    assert_eq!(names(&["foo0", ""]).unwrap(), ["foo0", "eth0"]);
    // (a network without one gets the first `ethN` no other has)
    assert_eq!(names(&["", "eth0", ""]).unwrap(), ["eth1", "eth0", "eth2"]);
    assert!(names(&["foo0", "foo0"]).is_err());
    assert_eq!(free_ifname(["eth0", "foo0", "eth2"].into_iter()), "eth1");
}

#[test]
fn a_cni_result_is_the_interface_of_the_container() {
    let r = serde_json::json!({
        "interfaces": [{"name": "cni0"}, {"name": "eth0", "mac": "aa:bb:cc:dd:ee:ff", "sandbox": "/run/netns/x"}],
        "ips": [
            {"address": "10.1.2.3/24", "gateway": "10.1.2.1", "interface": 1},
            {"address": "fd00::3/64", "gateway": "fd00::1", "interface": 1}
        ]
    });
    let i = cni_interface("k8s", &r).unwrap();
    assert_eq!(
        (i.network.as_str(), i.ifname.as_str(), i.mac.as_str()),
        ("k8s", "eth0", "aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(
        (i.ip, i.prefix, i.gateway),
        (
            Some("10.1.2.3".parse().unwrap()),
            24,
            "10.1.2.1".parse().unwrap()
        )
    );
    assert_eq!(
        (i.ip6, i.prefix6, i.gateway6),
        (
            Some("fd00::3".parse().unwrap()),
            64,
            Some("fd00::1".parse().unwrap())
        )
    );
    assert!(cni_interface("k8s", &serde_json::json!({})).is_none());
}

#[test]
fn records() {
    let rec = |opts: &str| NetworkRecord {
        id: "0123abcd-456".into(),
        name: "n".into(),
        driver: "bridge".into(),
        subnet: Some("10.90.0.0/24".into()),
        gateway: None,
        options: Some(opts.into()),
        created_at: String::new(),
        subnet6: None,
        gateway6: None,
    };
    let n = NetworkDef::from_record(&rec("{}")).unwrap().unwrap();
    assert_eq!(n.bridge, "br-0123abcd");
    assert_eq!(n.gateway, Ipv4Addr::new(10, 90, 0, 1));
    assert!(n.dns && !n.internal && n.mtu == 0);
    assert!(n.routes.is_empty());
    let n = NetworkDef::from_record(&rec(
        r#"{"routes":"10.0.0.0/24,10.90.0.5;10.1.0.0/16,10.90.0.6,100"}"#,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        n.routes.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["10.0.0.0/24,10.90.0.5", "10.1.0.0/16,10.90.0.6,100"]
    );
    let n = NetworkDef::from_record(&rec(
        r#"{"internal":"true","disable_dns":"true","mtu":"1400","dns":"10.0.0.53","ip_range":"10.90.0.100-10.90.0.110","interface_name":"shx0"}"#,
    ))
    .unwrap()
    .unwrap();
    assert!(n.internal && !n.dns);
    assert_eq!((n.mtu, n.bridge.as_str()), (1400, "shx0"));
    assert_eq!(n.dns_servers, vec!["10.0.0.53".parse::<IpAddr>().unwrap()]);
    let c = choice(&n, None, None);
    assert_eq!(
        (c.first, c.last),
        (Ipv4Addr::new(10, 90, 0, 100), Ipv4Addr::new(10, 90, 0, 110))
    );
    // (a range wider than the subnet gives the hosts of the subnet only, a
    // range outside it none)
    let wide = NetworkDef::from_record(&rec(r#"{"ip_range":"10.90.0.0-10.90.0.255"}"#))
        .unwrap()
        .unwrap();
    let c = choice(&wide, None, None);
    assert_eq!(
        (c.first, c.last),
        (Ipv4Addr::new(10, 90, 0, 1), Ipv4Addr::new(10, 90, 0, 254))
    );
    let apart = NetworkDef::from_record(&rec(r#"{"ip_range":"10.91.0.1-10.91.0.9"}"#))
        .unwrap()
        .unwrap();
    let c = choice(&apart, None, None);
    assert!(u32::from(c.first) > u32::from(c.last));
    assert!(NetworkDef::from_record(&rec(r#"{"mtu":"9x"}"#)).is_err());
    let mut other = rec("{}");
    other.driver = "overlay".into();
    assert!(NetworkDef::from_record(&other).unwrap().is_none());
}

/// A driver that records what it is asked.
struct Recorder(std::sync::Arc<std::sync::Mutex<Vec<String>>>, bool);

impl NetDriver for Recorder {
    fn words(&self) -> NetworkResult<Words> {
        Ok(Words {
            live: self.1,
            ..Words::default()
        })
    }

    fn attach(&self, _netns: &std::path::Path, a: &Attachment) -> NetworkResult<()> {
        let mut seen = self.0.lock().unwrap();
        seen.push(format!(
            "attach {} {} {}",
            a.container, a.name, a.default_route
        ));
        if let Some(ip) = a.ip {
            seen.push(format!("address {ip}"));
        }
        if !a.ifname.is_empty() {
            seen.push(format!("ifname {}", a.ifname));
        }
        Ok(())
    }

    fn begin_detach(
        &self,
        _netns: Option<&std::path::Path>,
        a: &Attachment,
        _fate: NetnsFate,
    ) -> NetworkResult<velarx_netkernel::driver::Rest> {
        self.0
            .lock()
            .unwrap()
            .push(format!("detach {}", a.container));
        Ok(Box::new(|| Ok(())))
    }
}

/// The engine with a network `fnet` of a driver on a socket (in DIR) that
/// records what it is asked and whose `Prepare` answers PREPARED, and the
/// container `c1`, with what the driver was asked.
async fn engine_with_a_driver(
    dir: &std::path::Path,
    prepared: velarx_netkernel::remote::Prepared,
) -> (
    ContainerNetworks,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    engine_with_a_driver_of(dir, prepared, false).await
}

/// [`engine_with_a_driver`] whose driver has the word `live` when LIVE.
async fn engine_with_a_driver_of(
    dir: &std::path::Path,
    prepared: velarx_netkernel::remote::Prepared,
    live: bool,
) -> (
    ContainerNetworks,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    let db = Database::open_in_memory().await.unwrap();
    db.conn()
        .call(|c| {
            c.execute_batch(
                "INSERT INTO images (id, manifest_digest, config_digest, manifest, config, created_at) VALUES ('i','m','c','{}','{}','now');
                 INSERT INTO containers (id, image_id, config, created_at) VALUES ('c1','i','{}','now');",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    db.insert_network(&NetworkRecord {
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
    let socket = dir.join("fake.sock");
    let seen = std::sync::Arc::default();
    velarx_netkernel::remote::testing::serve_preparing(
        &socket,
        Box::new(Recorder(std::sync::Arc::clone(&seen), live)),
        prepared,
    )
    .unwrap();
    let nets = ContainerNetworks::new(
        db.clone(),
        EngineOptions {
            state_dir: dir.to_path_buf(),
            db_path: dir.join("db.sqlite"),
            bridge: BridgeConfig::default(),
            table: "t".into(),
            helper_exe: "velarx".into(),
            cni: velarx_config::CniConfig::default(),
            remote: [("fake".to_string(), socket)].into(),
        },
    )
    .unwrap();
    (nets, seen)
}

/// A network of a driver that is a process of its own: a container that
/// names it has it in its plan (and no network of the engine's), and is
/// prepared, attached and detached through the socket of the driver,
/// which refuses `network connect` without the word `live`.
#[tokio::test]
async fn a_network_of_a_driver_on_a_socket_is_the_drivers() {
    let dir = tempfile::tempdir().unwrap();
    let (nets, seen) = engine_with_a_driver(dir.path(), Default::default()).await;
    let planned = nets
        .plan(&NetRequest {
            name: "web".into(),
            networks: vec!["fnet".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(planned.spec.mode, None);
    assert_eq!(
        planned.spec.remote,
        [RemoteNet {
            network: "fnet".into(),
            driver: "fake".into(),
            options: RemoteOptions {
                aliases: vec!["web".into()],
                ..Default::default()
            },
        }]
    );
    let prepared = nets
        .prepare_remote("c1", &planned.spec, planned.own_ifnames())
        .await
        .unwrap();
    assert!(prepared.devices.is_empty() && prepared.dns.is_none());
    nets.commit("c1", &planned).await.unwrap();
    nets.attach_remote("c1", format!("/proc/{}/ns/net", std::process::id()).into())
        .await
        .unwrap();
    let err = nets
        .connect(
            "fnet",
            &ConnectRequest::parse(("c1", "web"), None, None, None, &[]).unwrap(),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("prepares the interface of a container when the container is created"),
        "{err}"
    );
    nets.release_remote("c1", &planned.spec).await;
    assert_eq!(*seen.lock().unwrap(), ["attach c1 web true", "detach c1"]);
}

/// A container on several networks of drivers that are processes of their
/// own: each attachment has the names of the container and the requests
/// made for that network alone, the first is the way out of the container
/// and the only one that publishes the ports (and a driver without the
/// word `ports` is refused them).
#[tokio::test]
async fn every_attachment_of_a_driver_on_a_socket_has_its_names_and_requests() {
    let dir = tempfile::tempdir().unwrap();
    let (nets, _seen) = engine_with_a_driver(dir.path(), Default::default()).await;
    nets.db
        .insert_network(&NetworkRecord {
            id: "f2".repeat(32),
            name: "fnet2".into(),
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
    let planned = nets
        .plan(&NetRequest {
            name: "web".into(),
            aliases: vec!["www".into()],
            networks: vec![
                "fnet:ip=10.9.0.5,alias=db,interface_name=net9,mac=02:00:00:00:00:01".into(),
                "fnet2".into(),
            ],
            ..Default::default()
        })
        .await
        .unwrap();
    let all = nets.remote("c1", &planned.spec).unwrap();
    let [(_, first), (_, second)] = &all[..] else {
        panic!("{all:?}")
    };
    assert_eq!(first.aliases, ["web", "www", "db"]);
    assert_eq!(first.ip, Some("10.9.0.5".parse().unwrap()));
    assert_eq!(first.ifname, "net9");
    assert_eq!(first.mac.unwrap().to_string(), "02:00:00:00:00:01");
    assert!(first.default_route);
    assert_eq!(second.aliases, ["web", "www"]);
    assert!(second.ip.is_none() && second.ifname.is_empty() && second.mac.is_none());
    assert!(!second.default_route);
    let err = nets
        .plan(&NetRequest {
            name: "web".into(),
            networks: vec!["fnet".into(), "fnet2".into()],
            ports: vec![addr::PortSpec::single("", None, 80, "tcp").unwrap()],
            ..Default::default()
        })
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("ports cannot be published on the network `fnet`"),
        "{err}"
    );
}

/// A network of a driver on a socket that has a subnet has its addresses
/// from the engine, as a bridge network: each container gets another, the
/// one it asks for is refused when it is taken or outside the subnet, the
/// attachment carries it, the interface lists it, and `connect` and
/// `disconnect` of a driver with the word `live` give it and take it back.
#[tokio::test]
async fn a_network_of_a_driver_with_a_subnet_has_addresses_of_the_engine() {
    let dir = tempfile::tempdir().unwrap();
    let (nets, _seen) = engine_with_a_driver_of(dir.path(), Default::default(), true).await;
    nets.db
        .insert_network(&NetworkRecord {
            id: "f3".repeat(32),
            name: "snet".into(),
            driver: "fake".into(),
            subnet: Some("10.77.0.0/29".into()),
            gateway: Some("10.77.0.1".into()),
            options: None,
            created_at: "now".into(),
            subnet6: None,
            gateway6: None,
        })
        .await
        .unwrap();
    nets.db
        .conn()
        .call(|c| {
            c.execute_batch(
                "INSERT INTO containers (id, image_id, config, created_at) VALUES ('c2','i','{}','now'), ('c3','i','{}','now');",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let plan = |name: &str, network: &str| {
        let req = NetRequest {
            name: name.into(),
            networks: vec![network.into()],
            ..Default::default()
        };
        let nets = &nets;
        async move { nets.plan(&req).await }
    };
    let first = plan("web", "snet").await.unwrap();
    assert!(!first.etc.ipv6);
    let ips = nets.commit("c1", &first).await.unwrap();
    assert_eq!(ips, ["10.77.0.2".parse::<IpAddr>().unwrap()]);
    let stored = nets.spec("c1").await.unwrap().unwrap();
    assert_eq!(
        stored.remote[0].options.ip,
        Some("10.77.0.2".parse().unwrap())
    );
    assert_eq!(stored.remote[0].options.aliases, ["web"]);
    let at = nets.remote("c1", &stored).unwrap().pop().unwrap().1;
    assert_eq!(at.ip, Some("10.77.0.2".parse().unwrap()));
    let rows = nets.db.net_attachments_of_container("c1").await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].remote.as_deref(), Some("fake"));
    let ifaces = nets.interfaces("c1").await.unwrap();
    assert_eq!(
        (ifaces[0].network.as_str(), ifaces[0].ip, ifaces[0].prefix),
        ("snet", Some("10.77.0.2".parse().unwrap()), 29)
    );
    assert_eq!(ifaces[0].gateway, "10.77.0.1".parse::<Ipv4Addr>().unwrap());
    assert_eq!(nets.members(&"f3".repeat(32)).await.unwrap().len(), 1);

    // another container: the next address; asking for a taken one, the
    // gateway or one outside the subnet is refused
    let second = plan("db", "snet").await.unwrap();
    assert_eq!(
        nets.commit("c2", &second).await.unwrap(),
        ["10.77.0.3".parse::<IpAddr>().unwrap()]
    );
    let taken = plan("x", "snet:ip=10.77.0.2").await.unwrap();
    let e = nets.commit("c3", &taken).await.unwrap_err().to_string();
    assert!(e.contains("already used"), "{e}");
    for ip in ["10.77.0.1", "10.99.0.2"] {
        let e = plan("x", &format!("snet:ip={ip}")).await.unwrap_err();
        assert!(
            e.to_string().contains("static ip") || e.to_string().contains("not usable"),
            "{e}"
        );
    }
    let e = plan("x", "snet:ip6=fd00::2").await.unwrap_err();
    assert!(e.to_string().contains("no IPv6 subnet"), "{e}");
    let wanted = plan("x", "snet:ip=10.77.0.6").await.unwrap();
    assert_eq!(
        nets.commit("c3", &wanted).await.unwrap(),
        ["10.77.0.6".parse::<IpAddr>().unwrap()]
    );
    nets.db.net_detach("c3", &"f3".repeat(32)).await.unwrap();

    // connect and disconnect of a driver with the word live
    let spec = NetSpec {
        name: "late".into(),
        ..NetSpec::default()
    };
    nets.store_spec("c3", &spec).await.unwrap();
    let aliases = ["l".to_string()];
    let request = ConnectRequest::parse(("c3", "late"), None, None, None, &aliases).unwrap();
    nets.connect("snet", &request).await.unwrap();
    let rows = nets.db.net_attachments_of_container("c3").await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].aliases, ["late", "l"]);
    assert_eq!(rows[0].ip, Some("10.77.0.4".parse().unwrap()));
    let stored = nets.spec("c3").await.unwrap().unwrap();
    assert_eq!(stored.remote[0].options.ip, rows[0].ip);
    nets.disconnect("c3", "snet", false, "late").await.unwrap();
    assert!(nets
        .db
        .net_attachments_of_container("c3")
        .await
        .unwrap()
        .is_empty());
    assert!(nets.spec("c3").await.unwrap().unwrap().remote.is_empty());
}

/// A network of a driver on a socket with an IPv4 and an IPv6 subnet has
/// both addresses from the engine: the plan and the attachment carry them,
/// the interface lists the IPv6 one, a taken, foreign or gateway IPv6
/// address is refused, and `connect` gives one too.
#[tokio::test]
async fn a_dual_stack_network_of_a_driver_has_both_addresses_of_the_engine() {
    let dir = tempfile::tempdir().unwrap();
    let (nets, _seen) = engine_with_a_driver_of(dir.path(), Default::default(), true).await;
    let nid = "f4".repeat(32);
    nets.db
        .insert_network(&NetworkRecord {
            id: nid.clone(),
            name: "dnet".into(),
            driver: "fake".into(),
            subnet: Some("10.78.0.0/29".into()),
            gateway: Some("10.78.0.1".into()),
            options: None,
            created_at: "now".into(),
            subnet6: Some("fd00:78::/124".into()),
            gateway6: Some("fd00:78::1".into()),
        })
        .await
        .unwrap();
    nets.db
        .conn()
        .call(|c| {
            c.execute_batch(
                "INSERT INTO containers (id, image_id, config, created_at) VALUES ('c2','i','{}','now'), ('c3','i','{}','now'), ('c4','i','{}','now');",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let plan = |name: &str, network: &str| {
        let req = NetRequest {
            name: name.into(),
            networks: vec![network.into()],
            ..Default::default()
        };
        let nets = &nets;
        async move { nets.plan(&req).await }
    };
    let first = plan("web", "dnet").await.unwrap();
    // (a container on this network alone has the IPv6 name servers of the
    // host too)
    assert!(first.etc.ipv6);
    let ips = nets.commit("c1", &first).await.unwrap();
    assert_eq!(
        ips,
        [
            "10.78.0.2".parse::<IpAddr>().unwrap(),
            "fd00:78::2".parse::<IpAddr>().unwrap()
        ]
    );
    let stored = nets.spec("c1").await.unwrap().unwrap();
    assert_eq!(
        stored.remote[0].options.ip6,
        Some("fd00:78::2".parse().unwrap())
    );
    let at = nets.remote("c1", &stored).unwrap().pop().unwrap().1;
    assert_eq!(at.ip6, Some("fd00:78::2".parse().unwrap()));
    let ifaces = nets.interfaces("c1").await.unwrap();
    assert_eq!(
        (ifaces[0].ip6, ifaces[0].prefix6, ifaces[0].gateway6),
        (
            Some("fd00:78::2".parse().unwrap()),
            124,
            Some("fd00:78::1".parse().unwrap())
        )
    );
    // another container: the next address of each family
    let second = plan("db", "dnet").await.unwrap();
    assert_eq!(
        nets.commit("c2", &second).await.unwrap(),
        [
            "10.78.0.3".parse::<IpAddr>().unwrap(),
            "fd00:78::3".parse::<IpAddr>().unwrap()
        ]
    );
    let taken = plan("x", "dnet:ip6=fd00:78::2").await.unwrap();
    let e = nets.commit("c3", &taken).await.unwrap_err().to_string();
    assert!(e.contains("already used"), "{e}");
    for ip in ["fd00:78::1", "fd00:99::2"] {
        let e = plan("x", &format!("dnet:ip6={ip}")).await.unwrap_err();
        assert!(
            e.to_string().contains("static ip") || e.to_string().contains("not usable"),
            "{e}"
        );
    }
    let wanted = plan("x", "dnet:ip6=fd00:78::6").await.unwrap();
    assert_eq!(
        nets.commit("c3", &wanted).await.unwrap()[1],
        "fd00:78::6".parse::<IpAddr>().unwrap()
    );
    nets.db.net_detach("c3", &nid).await.unwrap();

    // connect, with an address asked and with none
    nets.store_spec("c3", &NetSpec::default()).await.unwrap();
    let request =
        ConnectRequest::parse(("c3", "late"), None, Some("fd00:78::5"), None, &[]).unwrap();
    nets.connect("dnet", &request).await.unwrap();
    let rows = nets.db.net_attachments_of_container("c3").await.unwrap();
    assert_eq!(rows[0].ip6, Some("fd00:78::5".parse().unwrap()));
    assert_eq!(
        nets.spec("c3").await.unwrap().unwrap().remote[0]
            .options
            .ip6,
        rows[0].ip6
    );
    let bad = ConnectRequest::parse(("c4", "db"), None, Some("fd00:78::1"), None, &[]).unwrap();
    assert!(nets.connect("dnet", &bad).await.is_err());
}

/// The interface the engine names for a network of a driver on a socket
/// that a container joins while it runs: the first `ethN` that is none of
/// the names of its own networks, those it gave to the drivers' and those
/// the namespace has.
#[test]
fn a_live_attachment_is_named_by_the_engine_with_a_free_name() {
    let mut spec = NetSpec::default();
    let rows = |idx: &[u32]| -> Vec<AttachmentRow> {
        idx.iter()
            .map(|i| AttachmentRow {
                owner: "c".into(),
                network_id: format!("n{i}"),
                idx: *i,
                ip: None,
                aliases: Vec::new(),
                ip6: None,
                remote: None,
            })
            .collect()
    };
    assert_eq!(free_remote_ifname(&spec, &rows(&[]), &[]), "eth0");
    assert_eq!(free_remote_ifname(&spec, &rows(&[0, 1]), &[]), "eth2");
    // (a name the namespace has that the engine did not give)
    assert_eq!(
        free_remote_ifname(&spec, &rows(&[0]), &["eth1".to_string(), "lo".to_string()]),
        "eth2"
    );
    spec.ifnames.insert("n0".into(), "uplink".into());
    assert_eq!(free_remote_ifname(&spec, &rows(&[0]), &[]), "eth0");
    spec.remote.push(RemoteNet {
        network: "r".into(),
        driver: "fake".into(),
        options: RemoteOptions {
            ifname: Some("eth0".into()),
            ..Default::default()
        },
    });
    assert_eq!(free_remote_ifname(&spec, &rows(&[0]), &[]), "eth1");
}

/// What a driver that is a process of its own answers to `Prepare` goes
/// into the spec of the container only when its names can: the main
/// interface of the host, the name of an interface of the engine's own
/// network and a name that is not one are refused, and the driver is
/// detached.
#[tokio::test]
async fn the_interfaces_a_driver_gives_are_checked() {
    use velarx_netkernel::remote::{Device, Prepared};
    let device = |host: &str, container: &str| Device {
        host: host.into(),
        container: container.into(),
    };
    let prepared = |d: Device| Prepared {
        devices: vec![d],
        dns: None,
    };
    // the main interface of the host (the loopback is one of every host)
    let dir = tempfile::tempdir().unwrap();
    let (nets, seen) = engine_with_a_driver(dir.path(), prepared(device("lo", "eth1"))).await;
    let planned = nets
        .plan(&NetRequest {
            name: "web".into(),
            networks: vec!["fnet".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let err = nets
        .prepare_remote("c1", &planned.spec, planned.own_ifnames())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("lo") && err.contains("fake"), "{err}");
    // (what it made is undone)
    assert_eq!(*seen.lock().unwrap(), ["detach c1"]);

    // a name the engine's own network of the container has, and invalid ones
    for (host, container, own) in [
        ("velarx-t-nodev", "eth0", vec!["eth0".to_string()]),
        ("velarx-t-nodev", "a/b", vec![]),
        ("velarx-t-nodev", "", vec![]),
        ("a b", "eth1", vec![]),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (nets, seen) =
            engine_with_a_driver(dir.path(), prepared(device(host, container))).await;
        let planned = nets
            .plan(&NetRequest {
                name: "web".into(),
                networks: vec!["fnet".into()],
                ..Default::default()
            })
            .await
            .unwrap();
        let err = nets
            .prepare_remote("c1", &planned.spec, own)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("fake"), "{err}");
        assert_eq!(*seen.lock().unwrap(), ["detach c1"], "{host} {container}");
    }

    // new names are the driver's to give
    let dir = tempfile::tempdir().unwrap();
    let (nets, seen) =
        engine_with_a_driver(dir.path(), prepared(device("velarx-t-nodev", "eth1"))).await;
    let planned = nets
        .plan(&NetRequest {
            name: "web".into(),
            networks: vec!["fnet".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let got = nets
        .prepare_remote("c1", &planned.spec, planned.own_ifnames())
        .await
        .unwrap();
    assert_eq!(got.devices, [device("velarx-t-nodev", "eth1")]);
    assert!(seen.lock().unwrap().is_empty());
}

/// `Prepare` of a container's networks that are processes of their own:
/// when the second driver fails, the first one is detached again (a
/// container that is not made leaves nothing), and the error is the
/// failure's.
#[tokio::test]
async fn a_failed_prepare_detaches_the_drivers_before_it() {
    let dir = tempfile::tempdir().unwrap();
    let db = Database::open_in_memory().await.unwrap();
    db.conn()
        .call(|c| {
            c.execute_batch(
                "INSERT INTO images (id, manifest_digest, config_digest, manifest, config, created_at) VALUES ('i','m','c','{}','{}','now');
                 INSERT INTO containers (id, image_id, config, created_at) VALUES ('c1','i','{}','now');",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    for (n, driver) in [("fnet", "fake"), ("bnet", "dead")] {
        db.insert_network(&NetworkRecord {
            id: n.repeat(16),
            name: n.into(),
            driver: driver.into(),
            subnet: None,
            gateway: None,
            options: None,
            created_at: "now".into(),
            subnet6: None,
            gateway6: None,
        })
        .await
        .unwrap();
    }
    let (live, dead) = (dir.path().join("fake.sock"), dir.path().join("dead.sock"));
    let seen = std::sync::Arc::default();
    velarx_netkernel::remote::testing::serve(
        &live,
        Box::new(Recorder(std::sync::Arc::clone(&seen), false)),
    )
    .unwrap();
    // (a driver process that is gone: it takes the connection and drops it)
    let listener = std::os::unix::net::UnixListener::bind(&dead).unwrap();
    std::thread::spawn(move || for _ in listener.incoming() {});
    let nets = ContainerNetworks::new(
        db.clone(),
        EngineOptions {
            state_dir: dir.path().to_path_buf(),
            db_path: dir.path().join("db.sqlite"),
            bridge: BridgeConfig::default(),
            table: "t".into(),
            helper_exe: "velarx".into(),
            cni: velarx_config::CniConfig::default(),
            remote: [("fake".to_string(), live), ("dead".to_string(), dead)].into(),
        },
    )
    .unwrap();
    let planned = nets
        .plan(&NetRequest {
            name: "web".into(),
            networks: vec!["fnet".into(), "bnet".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    let drivers: Vec<_> = planned
        .spec
        .remote
        .iter()
        .map(|r| r.driver.as_str())
        .collect();
    assert_eq!(drivers, ["fake", "dead"]);
    nets.prepare_remote("c1", &planned.spec, planned.own_ifnames())
        .await
        .unwrap_err();
    assert_eq!(*seen.lock().unwrap(), ["detach c1"]);
}

/// An in-memory database with the image `i`, and the networks of an engine
/// on it.
async fn engine_on(dir: &std::path::Path) -> (Database, ContainerNetworks) {
    let db = Database::open_in_memory().await.unwrap();
    db.conn()
        .call(|c| {
            c.execute_batch(
                "INSERT INTO images (id, manifest_digest, config_digest, manifest, config, created_at) VALUES ('i','m','c','{}','{}','now');",
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let nets = ContainerNetworks::new(
        db.clone(),
        EngineOptions {
            state_dir: dir.to_path_buf(),
            db_path: dir.join("db.sqlite"),
            bridge: BridgeConfig::default(),
            table: "t".into(),
            helper_exe: "velarx".into(),
            cni: velarx_config::CniConfig::default(),
            remote: Default::default(),
        },
    )
    .unwrap();
    (db, nets)
}

/// The names the engine's own networks give the interfaces of a container
/// are those of its attachments: one renamed is that name alone, not also
/// the `eth<idx>` it would have had.
#[tokio::test]
async fn the_own_interface_names_are_those_of_the_attachments() {
    let dir = tempfile::tempdir().unwrap();
    let (db, nets) = engine_on(dir.path()).await;
    db.net_add_sandbox("p").await.unwrap();
    let mut spec = NetSpec {
        mode: Some(NetworkDriver::Bridge),
        ..Default::default()
    };
    for (i, name) in ["n1", "n2"].into_iter().enumerate() {
        db.insert_network(&NetworkRecord {
            id: name.repeat(32),
            name: name.into(),
            driver: "bridge".into(),
            subnet: Some(format!("10.213.6{i}.0/24")),
            gateway: None,
            options: None,
            created_at: "now".into(),
            subnet6: None,
            gateway6: None,
        })
        .await
        .unwrap();
        let def = nets.lookup(name).await.unwrap();
        db.net_attach("p", &def.id, i as u32, &[], choice(&def, None, None))
            .await
            .unwrap();
        if name == "n1" {
            spec.ifnames.insert(def.id.clone(), "lan".into());
        }
    }
    assert_eq!(nets.own_ifnames("p", &spec).await.unwrap(), ["lan", "eth1"]);
}

/// The network namespace a container on the host's network has is that of
/// its process, the namespace it was made in, not that of the engine that
/// asks.
#[tokio::test]
async fn the_host_network_of_a_container_is_that_of_its_process() {
    use crate::container::ContainerConfig;
    use velarx_wire::request::NetworkMode;
    let dir = tempfile::tempdir().unwrap();
    let (db, nets) = engine_on(dir.path()).await;
    // (its process, in a network namespace of its own: it says so once it
    // is there, or ends, which closes its output)
    let mut init = std::process::Command::new("unshare")
        .args(["-rn", "sh", "-c", "echo in && exec sleep 60"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = String::new();
    let read = std::io::BufRead::read_line(
        &mut std::io::BufReader::new(init.stdout.take().unwrap()),
        &mut said,
    );
    if !matches!(read, Ok(n) if n > 0) {
        // (no user and network namespaces for this user here)
        let ended = init.wait();
        eprintln!("skipped: unshare -rn is not available: {read:?} {ended:?}");
        return;
    }
    let pid = init.id() as i32;
    db.insert_container(&velarx_db::ContainerRecord {
        id: "c1".into(),
        image_id: "i".into(),
        config: serde_json::to_string(&ContainerConfig {
            network_mode: NetworkMode::Host,
            ..Default::default()
        })
        .unwrap(),
        state: velarx_db::RecordState::Running,
        pid: Some(pid),
        created_at: "now".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    let theirs = velarx_nsid::open_file(&format!("/proc/{pid}/ns/net"))
        .and_then(|f| velarx_nsid::id_of(std::os::fd::AsFd::as_fd(&f)))
        .unwrap();
    let found = nets.live_netns("c1").await.unwrap();
    assert!(found.id().unwrap().is_same(&theirs));
    init.kill().unwrap();
    init.wait().unwrap();
}

/// A container named as the id of a pod is not that pod: a member that
/// joins the sandbox of the pod joins the namespace recorded for it (here
/// this process's), not that of the container of the name (a process in a
/// namespace of its own).
#[tokio::test]
async fn a_container_named_as_a_pod_is_not_its_sandbox() {
    use crate::container::ContainerConfig;
    use std::os::fd::{AsFd, AsRawFd};
    use velarx_wire::request::NetworkMode;
    let dir = tempfile::tempdir().unwrap();
    let (db, nets) = engine_on(dir.path()).await;
    let mut init = std::process::Command::new("unshare")
        .args(["-rn", "sh", "-c", "echo in && exec sleep 60"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = String::new();
    let read = std::io::BufRead::read_line(
        &mut std::io::BufReader::new(init.stdout.take().unwrap()),
        &mut said,
    );
    if !matches!(read, Ok(n) if n > 0) {
        let ended = init.wait();
        eprintln!("skipped: unshare -rn is not available: {read:?} {ended:?}");
        return;
    }
    let pod = "7a".repeat(32);
    db.insert_container(&velarx_db::ContainerRecord {
        id: "c1".into(),
        name: Some(pod.clone()),
        image_id: "i".into(),
        config: serde_json::to_string(&ContainerConfig {
            network_mode: NetworkMode::Host,
            ..Default::default()
        })
        .unwrap(),
        state: velarx_db::RecordState::Running,
        pid: Some(init.id() as i32),
        created_at: "now".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    db.net_add_sandbox(&pod).await.unwrap();
    let mine = velarx_nsid::open_file("/proc/self/ns/net").unwrap();
    let ours = velarx_nsid::id_of(mine.as_fd()).unwrap();
    let records = nets.records();
    records
        .record_pod(&pod, &[(velarx_nsid::Kind::Net, ours.clone())])
        .unwrap();
    records
        .add_pod_holder(
            &pod,
            std::process::id() as i32,
            &[(velarx_nsid::Kind::Net, mine.as_raw_fd())],
            "monitor",
        )
        .unwrap();
    let found = nets.live_netns(&pod).await.unwrap();
    assert!(found.id().unwrap().is_same(&ours), "the pod's");
    let joined = nets
        .shared_netns(&NetworkMode::Container(pod.clone()))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(joined, Shared::Held(ns) if ns.id().unwrap().is_same(&ours)));
    init.kill().unwrap();
    init.wait().unwrap();
}

/// A driver that says in which namespace it is asked to detach.
struct WhereDetached(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl NetDriver for WhereDetached {
    fn words(&self) -> NetworkResult<Words> {
        Ok(Words::default())
    }

    fn attach(&self, _netns: &std::path::Path, _a: &Attachment) -> NetworkResult<()> {
        Ok(())
    }

    fn begin_detach(
        &self,
        netns: Option<&std::path::Path>,
        a: &Attachment,
        _fate: NetnsFate,
    ) -> NetworkResult<velarx_netkernel::driver::Rest> {
        let at = netns.map(|n| n.display().to_string());
        let mut seen = self.0.lock().unwrap();
        seen.push(format!("detach {} in {at:?}", a.container));
        Ok(Box::new(|| Ok(())))
    }
}

/// A stopped pod has no records of its namespaces: the release of its
/// network at its removal is not done in the namespace of a running
/// container named as the id of the pod.
#[tokio::test]
async fn the_release_of_a_stopped_pod_is_not_in_a_container_named_as_it() {
    use crate::container::ContainerConfig;
    use velarx_wire::request::NetworkMode;
    let dir = tempfile::tempdir().unwrap();
    let (nets, _) = engine_with_a_driver(dir.path(), Default::default()).await;
    let pod = "7b".repeat(32);
    nets.db.net_add_sandbox(&pod).await.unwrap();
    let planned = nets
        .plan(&NetRequest {
            name: "pod".into(),
            networks: vec!["fnet".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    nets.commit(&pod, &planned).await.unwrap();
    let mut init = std::process::Command::new("unshare")
        .args(["-rn", "sh", "-c", "echo in && exec sleep 60"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = String::new();
    let read = std::io::BufRead::read_line(
        &mut std::io::BufReader::new(init.stdout.take().unwrap()),
        &mut said,
    );
    if !matches!(read, Ok(n) if n > 0) {
        let ended = init.wait();
        eprintln!("skipped: unshare -rn is not available: {read:?} {ended:?}");
        return;
    }
    nets.db
        .insert_container(&velarx_db::ContainerRecord {
            id: "c9".into(),
            name: Some(pod.clone()),
            image_id: "i".into(),
            config: serde_json::to_string(&ContainerConfig {
                network_mode: NetworkMode::Host,
                ..Default::default()
            })
            .unwrap(),
            state: velarx_db::RecordState::Running,
            pid: Some(init.id() as i32),
            created_at: "now".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    std::fs::remove_file(dir.path().join("fake.sock")).unwrap();
    velarx_netkernel::remote::testing::serve_preparing(
        &dir.path().join("fake.sock"),
        Box::new(WhereDetached(std::sync::Arc::clone(&seen))),
        Default::default(),
    )
    .unwrap();
    let found = nets.live_netns(&pod).await.map(|n| n.path());
    let _ = nets.teardown(&pod).await;
    init.kill().unwrap();
    init.wait().unwrap();
    assert_eq!(
        found, None,
        "the namespace of the container named as the pod"
    );
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter().all(|s| s.ends_with(" in None")),
        "detached in a namespace: {seen:?}"
    );
}

/// The engine of [`engine_with_a_driver`] with `c1` on the network `fnet`
/// of the driver, as a forced removal of the network finds it, the driver
/// having been asked nothing yet.
async fn on_a_driver_network(
    dir: &std::path::Path,
) -> (
    ContainerNetworks,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    NetworkRecord,
) {
    let (nets, seen) = engine_with_a_driver(dir, Default::default()).await;
    let planned = nets
        .plan(&NetRequest {
            name: "web".into(),
            networks: vec!["fnet".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    nets.prepare_remote("c1", &planned.spec, planned.own_ifnames())
        .await
        .unwrap();
    nets.commit("c1", &planned).await.unwrap();
    let id = "f1".repeat(32);
    let row = id.clone();
    nets.db
        .conn()
        .call(move |c| {
            c.execute(
                "INSERT INTO network_attachments (owner, network_id, idx, ip, remote) VALUES ('c1', ?1, 0, '10.99.0.2', 'fake')",
                [row],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let n = nets.db.get_network(&id).await.unwrap();
    seen.lock().unwrap().clear();
    (nets, seen, n)
}

/// A forced removal of a network of a driver tells the driver about an
/// owner whose namespace is gone too, and drops it from its setup.
#[tokio::test]
async fn a_forced_removal_tells_the_driver_without_a_namespace() {
    let dir = tempfile::tempdir().unwrap();
    let (nets, seen, n) = on_a_driver_network(dir.path()).await;
    assert!(nets.live_netns("c1").await.is_none());
    nets.remote_network_removed(&n).await.unwrap();
    assert_eq!(*seen.lock().unwrap(), ["detach c1"], "the driver is told");
    assert!(nets.spec("c1").await.unwrap().unwrap().remote.is_empty());
}

/// What the driver could not detach stays in the setup: the release of
/// the owner asks it again.
#[tokio::test]
async fn a_forced_removal_keeps_what_the_driver_did_not_detach() {
    let dir = tempfile::tempdir().unwrap();
    let (nets, _, n) = on_a_driver_network(dir.path()).await;
    std::fs::remove_file(dir.path().join("fake.sock")).unwrap();
    nets.remote_network_removed(&n).await.unwrap();
    let spec = nets.spec("c1").await.unwrap().unwrap();
    assert_eq!(spec.remote.len(), 1, "kept for the retry: {spec:?}");
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    velarx_netkernel::remote::testing::serve_preparing(
        &dir.path().join("fake.sock"),
        Box::new(Recorder(std::sync::Arc::clone(&seen), false)),
        Default::default(),
    )
    .unwrap();
    let _ = nets.teardown("c1").await;
    assert_eq!(*seen.lock().unwrap(), ["detach c1"], "the retry detaches");
}
