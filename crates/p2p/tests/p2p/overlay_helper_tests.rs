// SPDX-License-Identifier: Apache-2.0
//! The privileged helper of the P2P overlay, for real: as root, in a
//! network namespace of its own (`unshare -n`), the helper being this test
//! binary again.  It makes the veth of a container, hands a packet socket
//! over, routes in the container's namespace only when its eth0 is that
//! veth, refuses what is not its job, and is confined.

use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::process::{Child, Command, Stdio};
use velarx_base::sync::Locked;
use velarx_p2p::overlay_helper::{self, Client, DnsRouting, Reply, Request};

const CHILD: &str = "VELARX_OVERLAY_HELPER_CHILD";
const ID: &str = "0123abcdef0123abcdef";

fn overlay() -> ipnet::Ipv4Net {
    "10.213.0.0/16".parse().unwrap()
}

/// The network namespace of the tests, which they change as a whole (the
/// links of the container `ID`): one test at a time.
static NAMESPACE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Root, in a network namespace that is not the one of PID 1: the
/// namespace for the test, held until its end.
fn usable() -> Option<std::sync::MutexGuard<'static, ()>> {
    if !rustix::process::geteuid().is_root() {
        eprintln!("skipped: not root");
        return None;
    }
    let ino = |p: &str| std::fs::metadata(p).map(|m| m.ino()).ok();
    if ino("/proc/self/ns/net") == ino("/proc/1/ns/net") {
        eprintln!("skipped: run in a network namespace of its own (unshare -n)");
        return None;
    }
    Some(NAMESPACE.locked())
}

fn sh(cmd: &str) -> String {
    let o = Command::new("sh").arg("-c").arg(cmd).output().unwrap();
    String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
}

fn helper() -> (Client, Child) {
    let (mine, theirs) = overlay_helper::socketpair().unwrap();
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "overlay_helper_tests::helper_child",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, overlay_helper::args(&overlay()).join(" "))
        .stdin(Stdio::from(theirs))
        .spawn()
        .unwrap();
    (Client::new(mine), child)
}

/// The helper: confine and serve (run by `helper`).
#[test]
fn helper_child() {
    let Some(args) = std::env::var_os(CHILD) else {
        return;
    };
    let args: Vec<String> = args
        .to_string_lossy()
        .split(' ')
        .map(String::from)
        .collect();
    // The test harness has threads: the confinement applies to this one,
    // which serves.
    overlay_helper::main(&args).unwrap();
}

/// The network namespace of the process PID, as the engine passes it.
fn netns(pid: u32) -> std::fs::File {
    std::fs::File::open(format!("/proc/{pid}/ns/net")).unwrap()
}

/// A process in a network namespace of its own: the container.
/// A process in a network namespace of its own, returned once it is in it
/// (it says so).
fn container() -> Child {
    let mut c = Command::new("unshare")
        .args(["-n", "sh", "-c", "echo in; exec sleep 60"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(c.stdout.as_mut().unwrap()),
        &mut line,
    )
    .unwrap();
    assert_eq!(line, "in\n", "the namespace of the container");
    c
}

#[test]
fn the_helper_makes_the_overlay_of_a_container() {
    let Some(_namespace) = usable() else {
        return;
    };
    let _ = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status();
    let (client, mut child) = helper();

    let refused = |r: Request| client.call(&r).unwrap_err().to_string();
    let refused_in = |r: Request, pid: u32| {
        client
            .call_with(&r, Some(netns(pid).as_fd()))
            .unwrap_err()
            .to_string()
    };
    // Nothing before the node's subnet, a subnet in the overlay, once.
    assert!(refused(Request::Forwarding).contains("no Init"));
    let outside = Request::Init {
        node_subnet: "10.214.90.0/24".into(),
        dns_table: DnsRouting::DEFAULT.table,
        dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
    };
    assert!(refused(outside).contains("not one of the overlay"));
    let init = Request::Init {
        node_subnet: "10.213.90.0/24".into(),
        dns_table: DnsRouting::DEFAULT.table,
        dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
    };
    assert_eq!(client.call(&init).unwrap().0, Reply::Ok);
    assert!(refused(init).contains("already"));

    // Not its job.
    let bad_ip = Request::Prepare {
        id: ID.into(),
        ip: "10.213.91.2".parse().unwrap(),
    };
    assert!(refused(bad_ip).contains("not one of a container"));
    let bad_id = Request::Prepare {
        id: "../../x".into(),
        ip: "10.213.90.2".parse().unwrap(),
    };
    assert!(refused(bad_id).contains("invalid container id"));

    assert_eq!(client.call(&Request::Forwarding).unwrap().0, Reply::Ok);
    assert_eq!(sh("cat /proc/sys/net/ipv4/ip_forward").trim(), "1");

    let (reply, fd) = client
        .call(&Request::Prepare {
            id: ID.into(),
            ip: "10.213.90.2".parse().unwrap(),
        })
        .unwrap();
    let Reply::Prepared {
        veth_host,
        veth_container,
        ..
    } = reply
    else {
        panic!("{reply:?}");
    };
    let packets = fd.expect("a packet socket");
    assert_eq!(veth_host, "veth0123abcd");
    // The DNS of the node's address is routed to the host (it is no
    // address of the host); the DNS sockets are made on it for the
    // container that has a veth, bound to that veth.
    assert!(!sh("ip -o addr").contains("10.213.90.1/"));
    assert_eq!(dns_rules("10.213.90.1"), 2, "{}", sh("ip rule"));
    let dns = |id: &str, tcp| client.call(&Request::Dns { id: id.into(), tcp });
    assert!(dns("1111abcdef", true)
        .unwrap_err()
        .to_string()
        .contains("no veth"));
    let (reply, udp) = dns(ID, false).unwrap();
    assert_eq!(reply, Reply::Ok);
    let udp = std::net::UdpSocket::from(udp.expect("a UDP socket"));
    assert_eq!(udp.local_addr().unwrap().to_string(), "10.213.90.1:53");
    let (_, tcp) = dns(ID, true).unwrap();
    let tcp = std::net::TcpListener::from(tcp.expect("a listening TCP socket"));
    assert_eq!(tcp.local_addr().unwrap().to_string(), "10.213.90.1:53");
    // (only the veth's own traffic: the host has no way to the address,
    // which is none of its own)
    assert_eq!(
        std::net::TcpStream::connect("10.213.90.1:53")
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NetworkUnreachable
    );
    drop((udp, tcp));
    assert!(sh(&format!("ip -o addr show {veth_container}")).contains("10.213.90.2/32"));
    assert!(sh("ip route").contains(&format!("10.213.90.2 dev {veth_host}")));

    // The runtime moves the container's side into its namespace as eth0.
    let mut c = container();
    let pid = c.id();
    sh(&format!(
        "ip link set {veth_container} netns {pid} name eth0"
    ));
    // Not the host's namespace, not a process whose eth0 is not the veth.
    let me = Request::Started {
        id: ID.into(),
        default_route: true,
        ifname: None,
        name: None,
    };
    let e = refused_in(me.clone(), std::process::id());
    assert!(e.contains("host's"), "{e}");
    // A descriptor that is not a network namespace, or none.
    let file = std::fs::File::open("/dev/null").unwrap();
    let e = client
        .call_with(&me, Some(file.as_fd()))
        .unwrap_err()
        .to_string();
    assert!(e.contains("network namespace"), "{e}");
    assert!(refused(me).contains("not passed"));
    let mut other = container();
    sh(&format!(
        "ip link add shov0 type veth peer name eth0 netns {}",
        other.id()
    ));
    let wrong = Request::Started {
        id: ID.into(),
        default_route: true,
        ifname: None,
        name: None,
    };
    assert!(refused_in(wrong, other.id()).contains("is not the veth"));
    let _ = other.kill();
    let _ = other.wait();
    sh("ip link del shov0");

    let started = Request::Started {
        id: ID.into(),
        default_route: true,
        ifname: None,
        name: None,
    };
    // the answer carries the address of the container's eth0
    let Reply::Started { mac } = client
        .call_with(&started, Some(netns(pid).as_fd()))
        .unwrap()
        .0
    else {
        panic!("Started is answered with the address of eth0");
    };
    let eth0 = sh(&format!(
        "nsenter --net=/proc/{pid}/ns/net ip -o link show eth0"
    ));
    let mac_text = mac.map(|b| format!("{b:02x}")).join(":");
    assert!(
        eth0.contains(&format!("link/ether {mac_text} ")),
        "{mac_text} {eth0}"
    );
    let inside = sh(&format!("nsenter --net=/proc/{pid}/ns/net ip route"));
    assert!(
        inside.contains("default via 10.213.90.1 dev eth0 onlink"),
        "{inside}"
    );

    // The service reads the container's frames on the socket: the ARP
    // request of a ping to the gateway.
    rustix::net::sockopt::set_socket_timeout(
        &packets,
        rustix::net::sockopt::Timeout::Recv,
        Some(std::time::Duration::from_secs(3)),
    )
    .unwrap();
    let ping = Command::new("nsenter")
        .args([
            &format!("--net=/proc/{pid}/ns/net"),
            "ping",
            "-c",
            "1",
            "-W",
            "1",
            "10.213.90.1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut got_arp = false;
    let mut buf = [0u8; 2048];
    for _ in 0..20 {
        let n = rustix::net::recv(&packets, &mut buf, rustix::net::RecvFlags::empty())
            .map_or(0, |(n, _)| n);
        if n < 14 {
            break;
        }
        if buf[12..14] == [0x08, 0x06] {
            got_arp = true;
            break;
        }
    }
    let mut ping = ping;
    let _ = ping.wait();
    assert!(got_arp, "no ARP frame on the packet socket");

    // The thread of the helper that serves keeps its four capabilities
    // (CAP_NET_BIND_SERVICE, CAP_NET_ADMIN, CAP_NET_RAW, CAP_SYS_ADMIN) and has
    // no new privileges, under seccomp.
    let confined = std::fs::read_dir(format!("/proc/{}/task", child.id()))
        .unwrap()
        .flatten()
        .filter_map(|t| std::fs::read_to_string(t.path().join("status")).ok())
        .any(|st| {
            st.lines().any(|l| l == "NoNewPrivs:\t1")
                && st.lines().any(|l| l == "CapEff:\t0000000000203400")
                && st.lines().any(|l| l == "Seccomp:\t2")
        });
    assert!(confined, "no confined thread in the helper");

    assert_eq!(
        client.call(&Request::Cleanup { id: ID.into() }).unwrap().0,
        Reply::Ok
    );
    assert!(!sh("ip -o link").contains(&veth_host));
    let _ = c.kill();
    let _ = c.wait();
    // the helper ends with the service: the routing of the DNS goes
    drop(client);
    let _ = child.wait();
    assert_eq!(dns_rules("10.213.90.1"), 0, "{}", sh("ip rule"));
    assert!(sh("ip route show table all").find("10.213.90.1").is_none());
}

/// A container that exists already (`network connect`): its veth is made
/// by `Prepare` and still on the host when `Started` comes, so the helper
/// moves it into the namespace, names it as asked (the first free `ethN`
/// without a name: `eth0` is the container's own), gives it its address and
/// routes it.  A name the namespace has is refused.
#[test]
fn the_helper_attaches_a_container_that_exists() {
    let Some(_namespace) = usable() else {
        return;
    };
    let _ = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status();
    let (client, mut child) = helper();
    let init = Request::Init {
        node_subnet: "10.213.96.0/24".into(),
        dns_table: DnsRouting::DEFAULT.table,
        dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
    };
    assert_eq!(client.call(&init).unwrap().0, Reply::Ok);
    let prepare = |id: &str, ip: &str| {
        client
            .call(&Request::Prepare {
                id: id.into(),
                ip: ip.parse().unwrap(),
            })
            .unwrap()
            .0
    };
    let mut c = container();
    let pid = c.id();
    // (the container has an `eth0` of its own)
    sh(&format!(
        "nsenter --net=/proc/{pid}/ns/net sh -c 'ip link add eth0 type dummy; ip link set eth0 up'"
    ));
    let started = |id: &str, ifname: Option<&str>| {
        client.call_with(
            &Request::Started {
                id: id.into(),
                default_route: false,
                ifname: ifname.map(String::from),
                name: None,
            },
            Some(netns(pid).as_fd()),
        )
    };
    assert!(matches!(prepare(ID, "10.213.96.2"), Reply::Prepared { .. }));
    // (a name the container has: refused, the veth stays where it went)
    let e = started(ID, Some("eth0")).unwrap_err().to_string();
    assert!(e.contains("rename the link"), "{e}");
    sh(&format!(
        "nsenter --net=/proc/{pid}/ns/net ip link del veth0123abcdc"
    ));

    assert!(matches!(prepare(ID, "10.213.96.2"), Reply::Prepared { .. }));
    let Reply::Started { mac } = started(ID, None).unwrap().0 else {
        panic!("Started answers the address of the interface");
    };
    let inside = |cmd: &str| sh(&format!("nsenter --net=/proc/{pid}/ns/net {cmd}"));
    let link = inside("ip -o link show eth1");
    let mac_text = mac.map(|b| format!("{b:02x}")).join(":");
    assert!(link.contains(&format!("link/ether {mac_text} ")), "{link}");
    assert!(link.contains("UP"), "{link}");
    assert!(inside("ip -o addr show eth1").contains("10.213.96.2/32"));
    assert!(
        inside("ip route").contains("10.213.0.0/16 via 10.213.96.1 dev eth1 onlink"),
        "{}",
        inside("ip route")
    );
    assert!(!sh("ip -o link").contains("veth0123abcdc"));

    // a second one, named
    let second = "0124abcdef0123abcdef";
    assert!(matches!(
        prepare(second, "10.213.96.3"),
        Reply::Prepared { .. }
    ));
    assert!(started(second, Some("overlay1")).is_ok());
    assert!(inside("ip -o addr show overlay1").contains("10.213.96.3/32"));

    for id in [ID, second] {
        assert_eq!(
            client.call(&Request::Cleanup { id: id.into() }).unwrap().0,
            Reply::Ok
        );
    }
    assert!(!inside("ip -o link").contains("eth1"));
    assert!(!inside("ip -o link").contains("overlay1"));
    let _ = c.kill();
    let _ = c.wait();
    drop(client);
    let _ = child.wait();
}

/// The rules that route the DNS of the node's address NODE_IP to the host.
fn dns_rules(node_ip: &str) -> usize {
    sh("ip rule")
        .lines()
        .filter(|l| l.contains(&format!("to {node_ip} ")) && l.contains("dport 53"))
        .count()
}

/// A helper that was killed leaves the routing of the DNS (nothing of it
/// can run): the next one removes it, and makes it once.
#[test]
fn a_killed_helpers_routing_is_removed_by_the_next() {
    let Some(_namespace) = usable() else {
        return;
    };
    let init = Request::Init {
        node_subnet: "10.213.94.0/24".into(),
        dns_table: DnsRouting::DEFAULT.table,
        dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
    };
    let (client, mut child) = helper();
    assert_eq!(client.call(&init).unwrap().0, Reply::Ok);
    assert_eq!(dns_rules("10.213.94.1"), 2);
    child.kill().unwrap();
    let _ = child.wait();
    assert_eq!(dns_rules("10.213.94.1"), 2, "left by the killed helper");
    assert!(!sh("ip -o addr").contains("10.213.94.1/"));
    let (client, mut child) = helper();
    assert_eq!(client.call(&init).unwrap().0, Reply::Ok);
    assert_eq!(dns_rules("10.213.94.1"), 2, "{}", sh("ip rule"));
    let routes = sh("ip route show table all");
    assert_eq!(routes.matches("local 10.213.94.1 ").count(), 1, "{routes}");
    drop(client);
    let _ = child.wait();
    assert_eq!(dns_rules("10.213.94.1"), 0, "{}", sh("ip rule"));
    assert!(sh("ip route show table all").find("10.213.94.1").is_none());
}

/// A second Prepare of an id whose Cleanup never came replaces the veth
/// left over (it was refused: "the container has its veth already"): one
/// pair, the new address and route, the old ones gone with it.
#[test]
fn a_prepare_replaces_the_veth_left_over() {
    let Some(_namespace) = usable() else {
        return;
    };
    let init = Request::Init {
        node_subnet: "10.213.95.0/24".into(),
        dns_table: DnsRouting::DEFAULT.table,
        dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
    };
    let (client, mut child) = helper();
    assert_eq!(client.call(&init).unwrap().0, Reply::Ok);
    let prepare = |ip: &str| {
        client
            .call(&Request::Prepare {
                id: ID.into(),
                ip: ip.parse().unwrap(),
            })
            .unwrap()
    };
    let (first, _packets) = prepare("10.213.95.2");
    assert!(matches!(first, Reply::Prepared { .. }), "{first:?}");
    let (second, packets) = prepare("10.213.95.3");
    let Reply::Prepared {
        veth_host,
        veth_container,
        ..
    } = second
    else {
        panic!("{second:?}");
    };
    assert!(packets.is_some(), "a packet socket");
    let links = sh("ip -o link");
    assert_eq!(
        links.matches(&format!("{veth_host}@")).count(),
        1,
        "{links}"
    );
    let addrs = sh(&format!("ip -o addr show {veth_container}"));
    assert!(addrs.contains("10.213.95.3/32"), "{addrs}");
    assert!(!addrs.contains("10.213.95.2/"), "{addrs}");
    let routes = sh("ip route");
    assert!(
        routes.contains(&format!("10.213.95.3 dev {veth_host}")),
        "{routes}"
    );
    assert!(!routes.contains("10.213.95.2 "), "{routes}");
    assert_eq!(
        client.call(&Request::Cleanup { id: ID.into() }).unwrap().0,
        Reply::Ok
    );
    assert!(!sh("ip -o link").contains(&veth_host));
    drop(client);
    let _ = child.wait();
}

/// A route to the address that another link has is a conflict the helper
/// cannot judge: the container is not made with that address, no veth
/// stays, and the answer says so (the service tries another address).
#[test]
fn a_route_of_another_link_refuses_the_address() {
    let Some(_namespace) = usable() else {
        return;
    };
    let init = Request::Init {
        node_subnet: "10.213.97.0/24".into(),
        dns_table: DnsRouting::DEFAULT.table,
        dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
    };
    let (client, mut child) = helper();
    assert_eq!(client.call(&init).unwrap().0, Reply::Ok);
    sh("ip link add shdummy0 type dummy; ip link set shdummy0 up; ip route add 10.213.97.2/32 dev shdummy0");
    let prepare = |ip: &str| {
        client.call(&Request::Prepare {
            id: ID.into(),
            ip: ip.parse().unwrap(),
        })
    };
    let (reply, packets) = prepare("10.213.97.2").unwrap();
    let links = sh("ip -o link");
    let routes = sh("ip route");
    assert_eq!(
        reply,
        Reply::AddressInUse {
            ip: "10.213.97.2".parse().unwrap()
        }
    );
    assert!(packets.is_none());
    assert!(!links.contains("veth"), "{links}");
    assert!(routes.contains("10.213.97.2 dev shdummy0"), "{routes}");
    // the next address is made
    assert!(matches!(
        prepare("10.213.97.3").unwrap().0,
        Reply::Prepared { .. }
    ));
    assert_eq!(
        client.call(&Request::Cleanup { id: ID.into() }).unwrap().0,
        Reply::Ok
    );
    sh("ip link del shdummy0");
    drop(client);
    let _ = child.wait();
}

/// The packet socket of a veth ends with it: when the container ends, the
/// kernel deletes the pair, and a read that was waiting fails with
/// `ENETDOWN` (the reader of the service then releases the container).
#[test]
fn a_packet_socket_ends_with_its_link() {
    let Some(_namespace) = usable() else {
        return;
    };
    let init = Request::Init {
        node_subnet: "10.213.98.0/24".into(),
        dns_table: DnsRouting::DEFAULT.table,
        dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
    };
    let (client, mut child) = helper();
    assert_eq!(client.call(&init).unwrap().0, Reply::Ok);
    let (reply, packets) = client
        .call(&Request::Prepare {
            id: ID.into(),
            ip: "10.213.98.2".parse().unwrap(),
        })
        .unwrap();
    let Reply::Prepared {
        veth_host,
        veth_container,
        ..
    } = reply
    else {
        panic!("{reply:?}");
    };
    let mut c = container();
    sh(&format!(
        "ip link set {veth_container} netns {} name eth0",
        c.id()
    ));
    let packets = packets.expect("a packet socket");
    let (waiting, read) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        waiting.send(()).unwrap();
        loop {
            // (frames of the veth itself, IPv6 and the like, may come first)
            match rustix::net::recv(&packets, &mut buf, rustix::net::RecvFlags::empty()) {
                Ok(_) => {}
                Err(e) => return e,
            }
        }
    });
    read.recv().unwrap();
    c.kill().unwrap();
    c.wait().unwrap();
    let error = reader.join().unwrap();
    assert_eq!(error, rustix::io::Errno::NETDOWN, "{error}");
    // the pair went with the namespace: the host's end is gone too, and
    // the helper's Cleanup of it is no error
    assert!(
        !sh("ip -o link").contains(&veth_host),
        "{}",
        sh("ip -o link")
    );
    assert_eq!(
        client.call(&Request::Cleanup { id: ID.into() }).unwrap().0,
        Reply::Ok
    );
    drop(client);
    let _ = child.wait();
}

fn init(subnet: &str) -> Request {
    Request::Init {
        node_subnet: subnet.into(),
        dns_table: DnsRouting::DEFAULT.table,
        dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
    }
}

/// Wait until NODE routes a subnet to PEER and, with NAME, knows that name
/// (as a record of PEER): the changes of what it knows are the events
/// waited for, the state is looked at before each wait.  The limit is only
/// an upper bound.
async fn knows(node: &velarx_p2p::P2PNode, peer: &velarx_p2p::P2PNode, name: Option<&str>) {
    let gossip = node.overlay();
    let mut changes = gossip.changes();
    let peer = peer.peer_id();
    let ready = async {
        loop {
            let routed = gossip.has_route(&peer).await;
            let named = match name {
                Some(name) => gossip.resolve_dns(name).await.is_some(),
                None => true,
            };
            if routed && named {
                return;
            }
            changes.changed().await.unwrap();
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), ready)
        .await
        .expect("the routes and names of the peer are never known");
}

/// A helper that is killed without a word, as when the service is: what it
/// made stays, its routing too.
fn killed(client: Client, mut child: Child) {
    child.kill().unwrap();
    let _ = child.wait();
    drop(client);
}

/// `Prepare` of ID at IP, its container's end moved into the namespace of
/// the process PID as `eth0`, and `Started` with NAME: the address of the
/// container's `eth0`, and the name of the host's end.
fn attached(
    client: &Client,
    id: &str,
    ip: &str,
    pid: u32,
    name: Option<&str>,
) -> ([u8; 6], String) {
    let (reply, _packets) = client
        .call(&Request::Prepare {
            id: id.into(),
            ip: ip.parse().unwrap(),
        })
        .unwrap();
    let Reply::Prepared {
        veth_host,
        veth_container,
        ..
    } = reply
    else {
        panic!("{reply:?}");
    };
    sh(&format!(
        "ip link set {veth_container} netns {pid} name eth0"
    ));
    let started = Request::Started {
        id: id.into(),
        default_route: true,
        ifname: None,
        name: name.map(String::from),
    };
    let Reply::Started { mac } = client
        .call_with(&started, Some(netns(pid).as_fd()))
        .unwrap()
        .0
    else {
        panic!("Started is answered with the address of eth0");
    };
    (mac, veth_host)
}

/// An adopted veth: its id, address, MAC and name.
type Adoption = (String, std::net::Ipv4Addr, Option<[u8; 6]>, Option<String>);

/// The leftovers a helper answers `Adopt` with, until it says `Ok`.
fn adopted(client: &Client) -> Vec<Adoption> {
    let mut out = Vec::new();
    loop {
        let (reply, fd) = client.call(&Request::Adopt).unwrap();
        match reply {
            Reply::Ok => return out,
            Reply::Adopted {
                id, ip, mac, name, ..
            } => {
                assert!(fd.is_some(), "a packet socket comes with {id}");
                out.push((id, ip, mac, name));
            }
            other => panic!("{other:?}"),
        }
    }
}

/// A helper that starts after one that was killed finds the veth of a
/// container that runs, with its address, its MAC and its name: nobody else
/// is given that address or name, the route still names that veth, and its
/// `Cleanup` frees the address.
#[test]
fn a_restarted_helper_keeps_the_address_of_a_running_container() {
    let Some(_namespace) = usable() else {
        return;
    };
    let (client, child) = helper();
    assert_eq!(client.call(&init("10.213.99.0/24")).unwrap().0, Reply::Ok);
    let mut c = container();
    let (mac, veth_host) = attached(&client, ID, "10.213.99.2", c.id(), Some("web"));
    killed(client, child);

    let (client, child) = helper();
    assert_eq!(client.call(&init("10.213.99.0/24")).unwrap().0, Reply::Ok);
    let found = adopted(&client);
    assert_eq!(
        found,
        [(
            ID.to_string(),
            "10.213.99.2".parse().unwrap(),
            Some(mac),
            Some("web".to_string())
        )]
    );
    let eth0 = sh(&format!(
        "nsenter --net=/proc/{}/ns/net ip -o link show eth0",
        c.id()
    ));
    let mac_text = mac.map(|b| format!("{b:02x}")).join(":");
    assert!(eth0.contains(&mac_text), "{mac_text} {eth0}");
    let other = "ffff0000ffff0000";
    let prepare = |id: &str, ip: &str| {
        client.call(&Request::Prepare {
            id: id.into(),
            ip: ip.parse().unwrap(),
        })
    };
    let e = prepare(other, "10.213.99.2").unwrap_err().to_string();
    assert!(e.contains("another container"), "{e}");
    let routes = sh("ip route");
    assert!(
        routes.contains(&format!("10.213.99.2 dev {veth_host}")),
        "{routes}"
    );
    prepare(other, "10.213.99.3").unwrap();
    assert_eq!(
        client.call(&Request::Cleanup { id: ID.into() }).unwrap().0,
        Reply::Ok
    );
    assert!(!sh("ip -o link").contains(&format!("{veth_host}@")));
    // (its address is the helper's to give again; the other id takes it)
    assert!(prepare(other, "10.213.99.2").is_ok());
    let _ = c.kill();
    let _ = c.wait();
    assert_eq!(
        client
            .call(&Request::Cleanup { id: other.into() })
            .unwrap()
            .0,
        Reply::Ok
    );
    killed(client, child);
}

/// A pair whose other end is still on the host has no container: it is
/// deleted at `Init`, and nothing is adopted.
#[test]
fn a_restarted_helper_removes_a_pair_no_container_has() {
    let Some(_namespace) = usable() else {
        return;
    };
    let (client, child) = helper();
    assert_eq!(client.call(&init("10.213.100.0/24")).unwrap().0, Reply::Ok);
    let (reply, _) = client
        .call(&Request::Prepare {
            id: ID.into(),
            ip: "10.213.100.2".parse().unwrap(),
        })
        .unwrap();
    let Reply::Prepared { veth_host, .. } = reply else {
        panic!("{reply:?}");
    };
    assert!(sh("ip -o link").contains(&format!("{veth_host}@")));
    killed(client, child);
    let (client, child) = helper();
    assert_eq!(client.call(&init("10.213.100.0/24")).unwrap().0, Reply::Ok);
    assert!(
        !sh("ip -o link").contains(&format!("{veth_host}@")),
        "{}",
        sh("ip -o link")
    );
    assert!(adopted(&client).is_empty());
    killed(client, child);
}

/// What the helper does not know it made is left alone: a like name with no
/// mark, a mark of another subnet, a mark under another name, a link that is
/// no veth.
#[test]
fn a_restarted_helper_leaves_the_veths_of_others() {
    let Some(_namespace) = usable() else {
        return;
    };
    sh("ip link add vethaaaaaaaa type veth peer name vethaaaaaaaac");
    sh("ip link add vethbbbbbbbb type veth peer name vethbbbbbbbbc");
    sh("ip link set vethbbbbbbbb alias 'velarx-overlay bbbbbbbb 10.213.77.2 - -'");
    sh("ip link add vethcccccccc type veth peer name vethcccccccdc");
    sh("ip link set vethcccccccc alias 'velarx-overlay dddddddd 10.213.101.2 - -'");
    sh("ip link add vethdddddddd type dummy");
    sh("ip link set vethdddddddd alias 'velarx-overlay dddddddd 10.213.101.3 - -'");
    let (client, child) = helper();
    assert_eq!(client.call(&init("10.213.101.0/24")).unwrap().0, Reply::Ok);
    assert!(adopted(&client).is_empty());
    let links = sh("ip -o link");
    for name in [
        "vethaaaaaaaa",
        "vethbbbbbbbb",
        "vethcccccccc",
        "vethdddddddd",
    ] {
        assert!(links.contains(name), "{name} {links}");
    }
    killed(client, child);
    for name in [
        "vethaaaaaaaa",
        "vethbbbbbbbb",
        "vethcccccccc",
        "vethdddddddd",
    ] {
        sh(&format!("ip link del {name}"));
    }
}

/// A leftover whose container ended after `Init` is dropped, and the others
/// are still adopted.
#[test]
fn one_leftover_that_is_gone_does_not_stop_the_others() {
    let Some(_namespace) = usable() else {
        return;
    };
    let ids = ["11111111aa", "22222222aa", "33333333aa"];
    let (client, child) = helper();
    assert_eq!(client.call(&init("10.213.102.0/24")).unwrap().0, Reply::Ok);
    let mut containers: Vec<Child> = (0..3).map(|_| container()).collect();
    for (i, id) in ids.iter().enumerate() {
        attached(
            &client,
            id,
            &format!("10.213.102.{}", i + 2),
            containers[i].id(),
            None,
        );
    }
    killed(client, child);
    let (client, child) = helper();
    assert_eq!(client.call(&init("10.213.102.0/24")).unwrap().0, Reply::Ok);
    sh("ip link del veth22222222");
    let found: Vec<String> = adopted(&client).into_iter().map(|a| a.0).collect();
    assert_eq!(found, [ids[0], ids[2]]);
    for c in &mut containers {
        let _ = c.kill();
        let _ = c.wait();
    }
    killed(client, child);
}

/// The alias of the link VETH, as `ip` says it.
fn alias_of(veth: &str) -> String {
    sh(&format!("ip -d link show {veth}"))
        .split("alias ")
        .nth(1)
        .map(|rest| rest.lines().next().unwrap_or("").trim().to_string())
        .unwrap_or_default()
}

/// The longest alias the kernel takes, 255 bytes (an id of 128 digits and a
/// name that fills the rest), is written by `Started`.
#[test]
fn the_longest_alias_is_written() {
    let Some(_namespace) = usable() else {
        return;
    };
    let id = "a".repeat(128);
    let (client, child) = helper();
    assert_eq!(client.call(&init("10.213.105.0/24")).unwrap().0, Reply::Ok);
    let mut c = container();
    // (15 + id + 1 + ip of 12 + 1 + mac of 17 + 1, and the name)
    let name = format!("{}.{}", "n".repeat(63), "m".repeat(16));
    let (mac, veth_host) = attached(&client, &id, "10.213.105.2", c.id(), Some(&name));
    let mac_text = mac.map(|b| format!("{b:02x}")).join(":");
    let alias = alias_of(&veth_host);
    assert_eq!(alias.len(), 255, "{alias}");
    assert_eq!(
        alias,
        format!("velarx-overlay {id} 10.213.105.2 {mac_text} {name}")
    );
    let _ = c.kill();
    let _ = c.wait();
    killed(client, child);
}

/// A name is checked before anything is done, and the mark of the veth is
/// what the last successful `Started` wrote.
#[test]
fn a_name_is_checked_before_it_is_written() {
    let Some(_namespace) = usable() else {
        return;
    };
    let (client, child) = helper();
    assert_eq!(client.call(&init("10.213.103.0/24")).unwrap().0, Reply::Ok);
    let (reply, _packets) = client
        .call(&Request::Prepare {
            id: ID.into(),
            ip: "10.213.103.2".parse().unwrap(),
        })
        .unwrap();
    let Reply::Prepared {
        veth_host,
        veth_container,
        ..
    } = reply
    else {
        panic!("{reply:?}");
    };
    let alias = alias_of;
    assert_eq!(
        alias(&veth_host),
        format!("velarx-overlay {ID} 10.213.103.2 - -")
    );
    let mut c = container();
    sh(&format!(
        "ip link set {veth_container} netns {} name eth0",
        c.id()
    ));
    for bad in ["a b", "a\nb", &"a".repeat(64), ""] {
        let started = Request::Started {
            id: ID.into(),
            default_route: true,
            ifname: None,
            name: Some(bad.into()),
        };
        let e = client
            .call_with(&started, Some(netns(c.id()).as_fd()))
            .unwrap_err()
            .to_string();
        assert!(e.contains("invalid name"), "{bad:?}: {e}");
        assert_eq!(
            alias(&veth_host),
            format!("velarx-overlay {ID} 10.213.103.2 - -")
        );
    }
    let started = Request::Started {
        id: ID.into(),
        default_route: true,
        ifname: None,
        name: Some("web".into()),
    };
    let Reply::Started { mac } = client
        .call_with(&started, Some(netns(c.id()).as_fd()))
        .unwrap()
        .0
    else {
        panic!("Started");
    };
    let mac_text = mac.map(|b| format!("{b:02x}")).join(":");
    assert_eq!(
        alias(&veth_host),
        format!("velarx-overlay {ID} 10.213.103.2 {mac_text} web")
    );
    let _ = c.kill();
    let _ = c.wait();
    killed(client, child);
}

/// Two ids that share their first 8 characters have the same veth names, and
/// two containers may not have one address: the second Prepare is refused
/// even when the first one's veth is gone (it vanished with its namespace
/// and no Cleanup came), else a Cleanup of the first would delete the
/// second's veth.  Once the first is cleaned up, the second is made.
#[test]
fn a_prepare_never_shares_the_names_or_the_address_of_another_container() {
    let Some(_namespace) = usable() else {
        return;
    };
    let init = Request::Init {
        node_subnet: "10.213.96.0/24".into(),
        dns_table: DnsRouting::DEFAULT.table,
        dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
    };
    let (client, mut child) = helper();
    assert_eq!(client.call(&init).unwrap().0, Reply::Ok);
    let other = "0123abcd9999999999";
    let third = "ffff0000ffff0000";
    let prepare = |id: &str, ip: &str| {
        client.call(&Request::Prepare {
            id: id.into(),
            ip: ip.parse().unwrap(),
        })
    };
    let (first, _packets) = prepare(ID, "10.213.96.2").unwrap();
    let Reply::Prepared { veth_host, .. } = first else {
        panic!("{first:?}");
    };
    // its veth is gone, its entry is not
    sh(&format!("ip link del {veth_host}"));
    let e = prepare(other, "10.213.96.3").unwrap_err().to_string();
    assert!(e.contains("another container"), "{e}");
    assert!(!sh("ip -o link").contains(&veth_host));
    // one address for one container
    let e = prepare(third, "10.213.96.2").unwrap_err().to_string();
    assert!(e.contains("another container"), "{e}");
    assert_eq!(
        client.call(&Request::Cleanup { id: ID.into() }).unwrap().0,
        Reply::Ok
    );
    // the first is gone: the others are made, and the cleanup of one leaves
    // the other's veth
    assert!(prepare(other, "10.213.96.3").is_ok());
    assert_eq!(
        client.call(&Request::Cleanup { id: ID.into() }).unwrap().0,
        Reply::Ok
    );
    assert!(
        sh("ip -o link").contains(&veth_host),
        "{}",
        sh("ip -o link")
    );
    assert!(prepare(third, "10.213.96.4").is_ok());
    for id in [other, third] {
        let cleanup = client.call(&Request::Cleanup { id: id.into() });
        assert_eq!(cleanup.unwrap().0, Reply::Ok);
    }
    assert!(!sh("ip -o link").contains("veth"), "{}", sh("ip -o link"));
    drop(client);
    let _ = child.wait();
}

/// The table and the priority of the DNS routing are the ones asked for
/// (the host may use the defaults), and the helper refuses the kernel's.
#[test]
fn the_dns_is_routed_by_the_table_and_the_priority_asked_for() {
    let Some(_namespace) = usable() else {
        return;
    };
    let (client, child) = helper();
    let mut child = child;
    let init = |table, rule_priority| Request::Init {
        node_subnet: "10.213.95.0/24".into(),
        dns_table: table,
        dns_rule_priority: rule_priority,
    };
    let e = client.call(&init(254, 700)).unwrap_err().to_string();
    assert!(e.contains("kernel's"), "{e}");
    let e = client.call(&init(7777, 32766)).unwrap_err().to_string();
    assert!(e.contains("priority"), "{e}");
    assert_eq!(dns_rules("10.213.95.1"), 0);
    assert_eq!(client.call(&init(7777, 700)).unwrap().0, Reply::Ok);
    let rules = sh("ip rule");
    let ours: Vec<&str> = rules
        .lines()
        .filter(|l| l.contains("to 10.213.95.1 ") && l.contains("dport 53"))
        .collect();
    assert_eq!(ours.len(), 2, "{rules}");
    assert!(
        ours.iter()
            .all(|l| l.starts_with("700:") && l.contains("lookup 7777")),
        "{rules}"
    );
    assert!(sh("ip route show table 7777").contains("local 10.213.95.1"));
    drop(client);
    let _ = child.wait();
    assert_eq!(dns_rules("10.213.95.1"), 0, "{}", sh("ip rule"));
}

/// The unprivileged side: the overlay manager of the service, on the
/// helper's packet sockets (it opens none, makes no link, writes no
/// sysctl), answers the ARP request of a container for its gateway with
/// the host side's address.
#[test]
fn the_service_relays_on_the_helpers_sockets() {
    let Some(_namespace) = usable() else {
        return;
    };
    let _ = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status();
    let (client, mut child) = helper();
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("swarm.key");
    velarx_p2p::control::generate_swarm_key(&key).unwrap();
    std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut c = container();
    let pid = c.id();
    let neigh = rt.block_on(async {
        let node = std::sync::Arc::new(
            velarx_p2p::P2PNode::with_config(velarx_p2p::P2PConfig {
                role: velarx_p2p::Role::Overlay,
                dial: velarx_p2p::dial_filter::Rules::on_one_host(),
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                enable_mdns: false,
                private_key_path: Some(key),
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let subnet: ipnet::Ipv4Net = "10.213.91.0/24".parse().unwrap();
        let init = Request::Init {
            node_subnet: subnet.to_string(),
            dns_table: DnsRouting::DEFAULT.table,
            dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
        };
        assert_eq!(client.call(&init).unwrap().0, Reply::Ok);
        let mut m = velarx_p2p::tun_overlay::TunOverlayManager::new(
            node.peer_id(),
            "10.213.0.0/16".parse().unwrap(),
            subnet,
            node,
            std::sync::Arc::new(client),
            Vec::new(),
        );
        m.start().await.unwrap();
        let (o, dev) = m.prepare_container(ID).await.unwrap();
        sh(&format!(
            "ip link set {} netns {pid} name {}",
            dev.host_if_name, dev.container_if_name
        ));
        m.container_started(ID, netns(pid).into(), true, None, None)
            .await
            .unwrap();
        let ns = format!("--net=/proc/{pid}/ns/net");
        let _ = Command::new("nsenter")
            .args([ns.as_str(), "ping", "-c", "1", "-W", "1", "10.213.91.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let neigh = sh(&format!("nsenter {ns} ip neigh show 10.213.91.1"));
        m.cleanup_container(ID).await.unwrap();
        (neigh, o.host_mac)
    });
    let mac = neigh
        .1
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    assert!(neigh.0.contains(&format!("lladdr {mac}")), "{}", neigh.0);
    let _ = c.kill();
    let _ = c.wait();
    let _ = child.kill();
    let _ = child.wait();
}

/// The service attaches a container that exists: a leftover entry of its
/// id (a detach that never came, its veth gone) is replaced and does not
/// block the attach, and an attach that fails (a descriptor that is no
/// namespace) leaves nothing: no entry, no veth.
#[test]
fn the_service_attaches_over_a_leftover_and_undoes_a_failure() {
    let Some(_namespace) = usable() else {
        return;
    };
    let _ = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status();
    let (client, mut child) = helper();
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("swarm.key");
    velarx_p2p::control::generate_swarm_key(&key).unwrap();
    std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut c = container();
    let pid = c.id();
    sh(&format!(
        "nsenter --net=/proc/{pid}/ns/net sh -c 'ip link add eth0 type dummy; ip link set eth0 up'"
    ));
    rt.block_on(async {
        let node = std::sync::Arc::new(
            velarx_p2p::P2PNode::with_config(velarx_p2p::P2PConfig {
                role: velarx_p2p::Role::Overlay,
                dial: velarx_p2p::dial_filter::Rules::on_one_host(),
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                enable_mdns: false,
                private_key_path: Some(key),
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let subnet: ipnet::Ipv4Net = "10.213.97.0/24".parse().unwrap();
        let init = Request::Init {
            node_subnet: subnet.to_string(),
            dns_table: DnsRouting::DEFAULT.table,
            dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
        };
        assert_eq!(client.call(&init).unwrap().0, Reply::Ok);
        let mut m = velarx_p2p::tun_overlay::TunOverlayManager::new(
            node.peer_id(),
            "10.213.0.0/16".parse().unwrap(),
            subnet,
            node,
            std::sync::Arc::new(client),
            Vec::new(),
        );
        m.start().await.unwrap();

        // a leftover: prepared, its veth gone
        let (o, _) = m.prepare_container(ID).await.unwrap();
        sh(&format!("ip link del {}", o.veth_host));
        m.attach_container(ID, "web", netns(pid).into(), false, None)
            .await
            .unwrap();
        let link = sh(&format!(
            "nsenter --net=/proc/{pid}/ns/net ip -o addr show eth1"
        ));
        assert!(link.contains("10.213.97."), "{link}");
        m.cleanup_container(ID).await.unwrap();

        // a failure after the entry was made: nothing is left
        let not_a_netns = std::fs::File::open("/dev/null").unwrap();
        let e = m
            .attach_container(ID, "web", not_a_netns.into(), false, None)
            .await
            .unwrap_err();
        assert!(!e.to_string().is_empty());
        assert!(m.get_container(ID).await.is_none());
        assert!(
            !sh("ip -o link").contains("veth0123abcd"),
            "{}",
            sh("ip -o link")
        );
    });
    let _ = c.kill();
    let _ = c.wait();
    let _ = child.kill();
    let _ = child.wait();
}

/// Two containers of the node reach each other through the service: the
/// ARP of each for the gateway is answered, and the packets of one go to
/// the MAC address of the other's `eth0` that the helper told, both ways.
/// A third one that sends with the address of the first is not heard (the
/// kernel forwards between the containers of a node: its filter of the
/// source addresses of each veth is strict).
#[test]
fn the_containers_of_a_node_reach_each_other() {
    let Some(_namespace) = usable() else {
        return;
    };
    let _ = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status();
    let (client, mut child) = helper();
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("swarm.key");
    velarx_p2p::control::generate_swarm_key(&key).unwrap();
    std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut c1, mut c2, mut c3) = (container(), container(), container());
    let (pid1, pid2, pid3) = (c1.id(), c2.id(), c3.id());
    let (ids, pinged) = rt.block_on(async {
        let node = std::sync::Arc::new(
            velarx_p2p::P2PNode::with_config(velarx_p2p::P2PConfig {
                role: velarx_p2p::Role::Overlay,
                dial: velarx_p2p::dial_filter::Rules::on_one_host(),
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                enable_mdns: false,
                private_key_path: Some(key),
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        let subnet: ipnet::Ipv4Net = "10.213.92.0/24".parse().unwrap();
        let init = Request::Init {
            node_subnet: subnet.to_string(),
            dns_table: DnsRouting::DEFAULT.table,
            dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
        };
        assert_eq!(client.call(&init).unwrap().0, Reply::Ok);
        let mut m = velarx_p2p::tun_overlay::TunOverlayManager::new(
            node.peer_id(),
            "10.213.0.0/16".parse().unwrap(),
            subnet,
            node,
            std::sync::Arc::new(client),
            Vec::new(),
        );
        m.start().await.unwrap();
        let ids = [
            "1111abcdef0123abcdef",
            "2222abcdef0123abcdef",
            "3333abcdef0123abcdef",
        ];
        let mut ips = Vec::new();
        for (id, pid) in ids.iter().zip([pid1, pid2, pid3]) {
            let (o, dev) = m.prepare_container(id).await.unwrap();
            // (the runtime moves a net device with its addresses, as the
            // OCI runtime spec asks; `ip link` leaves them behind)
            sh(&format!(
                "ip link set {} netns {pid} name {} && \
                 nsenter --net=/proc/{pid}/ns/net ip addr add {}/32 dev {}",
                dev.host_if_name, dev.container_if_name, o.overlay_ip, dev.container_if_name
            ));
            m.container_started(id, netns(pid).into(), true, None, None)
                .await
                .unwrap();
            ips.push(o.overlay_ip);
        }
        let ping = |pid: u32, ip: std::net::Ipv4Addr| {
            Command::new("nsenter")
                .args([
                    format!("--net=/proc/{pid}/ns/net").as_str(),
                    "ping",
                    "-c",
                    "2",
                    "-W",
                    "2",
                    &ip.to_string(),
                ])
                .output()
                .unwrap()
        };
        let (ip1, ip2) = (ips[0], ips[1]);
        let pinged = (
            tokio::task::spawn_blocking(move || ping(pid1, ip2))
                .await
                .unwrap(),
            tokio::task::spawn_blocking(move || ping(pid2, ip1))
                .await
                .unwrap(),
        );
        // the kernel delivers the packets, the service does not do it again
        let (dups, tcp, udp, own, spoofed) = tokio::task::spawn_blocking(move || {
            (
                ping_duplicates(pid1, ip2),
                tcp_transfer(pid1, pid2, ip2, 4 << 20),
                udp_datagrams(pid2, pid1, ip1, None),
                udp_datagrams(pid3, pid2, ip2, None),
                udp_datagrams(pid3, pid2, ip2, Some(ip1)),
            )
        })
        .await
        .unwrap();
        assert!(own >= 5, "UDP of a third container, as itself: {own}");
        assert_eq!(spoofed, 0, "UDP with the address of another container");
        assert_eq!(dups, (true, 0), "the packets came twice");
        assert_eq!(tcp, 4 << 20, "TCP between the containers of a node");
        assert!(udp >= 5, "UDP between the containers of a node: {udp}");
        for id in ids {
            m.cleanup_container(id).await.unwrap();
        }
        (ids, pinged)
    });
    for (id, out) in ids.iter().zip([pinged.0, pinged.1]) {
        assert!(
            out.status.success(),
            "{id}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    for c in [&mut c1, &mut c2, &mut c3] {
        let _ = c.kill();
        let _ = c.wait();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// A TCP server in the namespace of PID (it prints the bytes it got) and
/// the transfer of `bytes` from the namespace of FROM to it: the bytes the
/// server read.  What the container stack does with a packet whose
/// checksum is wrong is to drop it: the transfer would not come.
fn tcp_transfer(from: u32, server: u32, ip: std::net::Ipv4Addr, bytes: usize) -> usize {
    const SERVER: &str = "import socket\ns=socket.socket()\ns.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\ns.bind(('0.0.0.0',5001))\ns.listen(1)\ns.settimeout(15)\nc,_=s.accept()\nc.settimeout(15)\nn=0\nwhile True:\n d=c.recv(65536)\n if not d: break\n n+=len(d)\nprint(n)\n";
    const CLIENT: &str = "import socket,sys,time\nend=time.time()+10\nwhile True:\n try:\n  c=socket.create_connection((sys.argv[1],5001),timeout=3)\n  break\n except OSError:\n  if time.time()>end: raise\n  time.sleep(0.3)\nc.sendall(b'x'*int(sys.argv[2]))\nc.close()\n";
    let nsenter = |pid: u32| format!("--net=/proc/{pid}/ns/net");
    let server = Command::new("nsenter")
        .args([nsenter(server).as_str(), "python3", "-c", SERVER])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let client = Command::new("nsenter")
        .args([
            nsenter(from).as_str(),
            "python3",
            "-c",
            CLIENT,
            &ip.to_string(),
            &bytes.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        client.status.success(),
        "tcp client: {}",
        String::from_utf8_lossy(&client.stderr)
    );
    let out = server.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or(0)
}

/// UDP datagrams from the namespace of FROM to a server in that of SERVER:
/// how many of ten arrived (each is of 1000 bytes: the checksum of each is
/// the stack's to verify).
/// With `spoof`, from that address (added to the interface of FROM).
fn udp_datagrams(
    from: u32,
    server: u32,
    ip: std::net::Ipv4Addr,
    spoof: Option<std::net::Ipv4Addr>,
) -> usize {
    const SERVER: &str = "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('0.0.0.0',5002))\ns.settimeout(6)\nn=0\ntry:\n while n<10:\n  d,_=s.recvfrom(2000)\n  n+=len(d)==1000\nexcept socket.timeout: pass\nprint(n)\n";
    const CLIENT: &str = "import socket,sys,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\nif len(sys.argv)>2: s.bind((sys.argv[2],0))\nfor _ in range(10):\n s.sendto(b'u'*1000,(sys.argv[1],5002))\n time.sleep(0.2)\n";
    let nsenter = |pid: u32| format!("--net=/proc/{pid}/ns/net");
    let server = Command::new("nsenter")
        .args([nsenter(server).as_str(), "python3", "-c", SERVER])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    let mut args = vec![ip.to_string()];
    if let Some(spoof) = spoof {
        let added = Command::new("nsenter")
            .args([nsenter(from).as_str(), "ip", "addr", "add"])
            .arg(format!("{spoof}/32"))
            .args(["dev", "eth0"])
            .status()
            .unwrap();
        assert!(added.success(), "the address is added to the sender");
        args.push(spoof.to_string());
    }
    let client = Command::new("nsenter")
        .args([nsenter(from).as_str(), "python3", "-c", CLIENT])
        .args(&args)
        .output()
        .unwrap();
    assert!(client.status.success(), "udp client");
    let out = server.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or(0)
}

/// A ping of IP from the namespace of PID: the replies, and how many of
/// them were duplicates (what two data planes make of one packet).
fn ping_duplicates(pid: u32, ip: std::net::Ipv4Addr) -> (bool, usize) {
    let out = Command::new("nsenter")
        .args([
            format!("--net=/proc/{pid}/ns/net").as_str(),
            "ping",
            "-c",
            "3",
            "-W",
            "2",
            &ip.to_string(),
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    (out.status.success(), text.matches("(DUP!)").count())
}

/// The helper of a node whose host network is the namespace of PID.
fn helper_in(pid: u32) -> (Client, Child) {
    let (mine, theirs) = overlay_helper::socketpair().unwrap();
    let child = Command::new("nsenter")
        .arg(format!("--net=/proc/{pid}/ns/net"))
        .arg(std::env::current_exe().unwrap())
        .args([
            "overlay_helper_tests::helper_child",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, overlay_helper::args(&overlay()).join(" "))
        .stdin(Stdio::from(theirs))
        .spawn()
        .unwrap();
    (Client::new(mine), child)
}

/// Containers of two nodes, each node with a network namespace of its own
/// for its host side (the helpers' packet sockets are theirs, the services
/// are in this one), reach each other over the tunnel: pings come once,
/// TCP brings 4 MiB and UDP its datagrams (a frame read from a veth has the
/// checksum its sender left to the device), and a packet for a container of
/// the other node is not also sent out of the host by the kernel.
#[test]
fn the_containers_of_two_nodes_exchange_tcp_and_udp() {
    use velarx_p2p::tun_overlay::TunOverlayManager;
    let Some(_namespace) = usable() else {
        return;
    };
    let _ = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status();
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("swarm.key");
    velarx_p2p::control::generate_swarm_key(&key).unwrap();
    std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    // the host of node B, and the containers of both
    let mut host_b = container();
    let _ = Command::new("nsenter")
        .args([
            format!("--net=/proc/{}/ns/net", host_b.id()).as_str(),
            "ip",
            "link",
            "set",
            "lo",
            "up",
        ])
        .status();
    let host_b_pid = host_b.id();
    let (client_a, mut child_a) = helper();
    let (client_b, mut child_b) = helper_in(host_b_pid);
    let (mut ca, mut cb) = (container(), container());
    let (pid_a, pid_b) = (ca.id(), cb.id());
    let result = rt.block_on(async {
        use super::support::{address, connected_within};
        let node = |key: &std::path::Path| {
            let key = key.to_path_buf();
            async move {
                std::sync::Arc::new(
                    velarx_p2p::P2PNode::with_config(velarx_p2p::P2PConfig {
                        role: velarx_p2p::Role::Overlay,
                        dial: velarx_p2p::dial_filter::Rules::on_one_host(),
                        listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                        enable_mdns: false,
                        private_key_path: Some(key),
                        ..Default::default()
                    })
                    .await
                    .unwrap(),
                )
            }
        };
        let (node_a, node_b) = (node(&key).await, node(&key).await);
        // (a node may only claim a subnet that its peer id gives)
        let base: ipnet::Ipv4Net = "10.213.0.0/16".parse().unwrap();
        let subnet_a = velarx_p2p::overlay_router::subnet_for(base, &node_a.peer_id(), 0);
        let mut subnet_b = velarx_p2p::overlay_router::subnet_for(base, &node_b.peer_id(), 0);
        if subnet_b == subnet_a {
            subnet_b = velarx_p2p::overlay_router::subnet_for(base, &node_b.peer_id(), 1);
        }
        let mut managers = Vec::new();
        let mut ips = Vec::new();
        for (node, client, subnet, id, pid, host) in [
            (
                &node_a,
                client_a,
                subnet_a,
                "1111abcdef0123abcdef",
                pid_a,
                String::new(),
            ),
            (
                &node_b,
                client_b,
                subnet_b,
                "2222abcdef0123abcdef",
                pid_b,
                format!("nsenter --net=/proc/{host_b_pid}/ns/net"),
            ),
        ] {
            let init = Request::Init {
                node_subnet: subnet.to_string(),
                dns_table: DnsRouting::DEFAULT.table,
                dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
            };
            assert_eq!(client.call(&init).unwrap().0, Reply::Ok);
            let mut m = TunOverlayManager::new(
                node.peer_id(),
                base,
                subnet,
                node.clone(),
                std::sync::Arc::new(client),
                Vec::new(),
            );
            m.start().await.unwrap();
            let (o, dev) = m.prepare_container(id).await.unwrap();
            // (the veth is in the namespace of the host of its node)
            sh(&format!(
                "{host} ip link set {} netns {pid} name {} && \
                 nsenter --net=/proc/{pid}/ns/net ip addr add {}/32 dev {}",
                dev.host_if_name, dev.container_if_name, o.overlay_ip, dev.container_if_name
            ));
            m.container_started(id, netns(pid).into(), true, None, None)
                .await
                .unwrap();
            ips.push(o.overlay_ip);
            managers.push(m);
        }
        node_a.dial(address(&node_b).await).await.unwrap();
        for (a, b) in [(&node_a, &node_b), (&node_b, &node_a)] {
            assert!(connected_within(a, b, std::time::Duration::from_secs(10)).await);
        }
        for (node, m) in [&node_a, &node_b].into_iter().zip(&managers) {
            node.announce_tun_overlay(m.node_subnet()).await.unwrap();
        }
        let (ip_a, ip_b) = (ips[0], ips[1]);
        // (the first packets wait for the routes: until both nodes have
        // the other's)
        knows(&node_a, &node_b, None).await;
        knows(&node_b, &node_a, None).await;
        let pinged = tokio::task::spawn_blocking(move || ping_duplicates(pid_a, ip_b))
            .await
            .unwrap();
        let (tcp, udp, back) = tokio::task::spawn_blocking(move || {
            (
                tcp_transfer(pid_a, pid_b, ip_b, 4 << 20),
                udp_datagrams(pid_b, pid_a, ip_a, None),
                tcp_transfer(pid_b, pid_a, ip_a, 1 << 20),
            )
        })
        .await
        .unwrap();
        // what the host of A sends out of its own network: nothing for the
        // overlay (the kernel has no route for it but the blackhole)
        let route = sh("ip route show");
        for (m, id) in managers
            .iter()
            .zip(["1111abcdef0123abcdef", "2222abcdef0123abcdef"])
        {
            m.cleanup_container(id).await.unwrap();
        }
        (pinged, tcp, udp, back, route)
    });
    for c in [&mut ca, &mut cb, &mut host_b] {
        let _ = c.kill();
        let _ = c.wait();
    }
    for c in [&mut child_a, &mut child_b] {
        let _ = c.kill();
        let _ = c.wait();
    }
    let (pinged, tcp, udp, back, route) = result;
    assert_eq!(pinged, (true, 0), "ping over the tunnel");
    assert_eq!(tcp, 4 << 20, "TCP from A to B");
    assert_eq!(back, 1 << 20, "TCP from B to A");
    assert!(udp >= 5, "UDP from B to A: {udp}");
    assert!(route.contains("blackhole 10.213.0.0/16"), "{route}");
}

/// A container of a node that runs through the restart of its overlay
/// service (a new helper, a new node with the same identity) is served again:
/// it keeps its address, its name answers to a container and to the other
/// node, and TCP goes both ways.  The two lives of the service have runtimes
/// of their own.
#[test]
fn a_container_is_served_again_after_a_restart() {
    use super::support::{address, connected_within};
    use velarx_p2p::tun_overlay::TunOverlayManager;
    let Some(_namespace) = usable() else {
        return;
    };
    let _ = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status();
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("swarm.key");
    velarx_p2p::control::generate_swarm_key(&key).unwrap();
    std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let runtime = || {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let node = |key: std::path::PathBuf, identity: libp2p::identity::Keypair| async move {
        std::sync::Arc::new(
            velarx_p2p::P2PNode::with_config(velarx_p2p::P2PConfig {
                role: velarx_p2p::Role::Overlay,
                dial: velarx_p2p::dial_filter::Rules::on_one_host(),
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                enable_mdns: false,
                private_key_path: Some(key),
                identity: Some(identity),
                ..Default::default()
            })
            .await
            .unwrap(),
        )
    };
    let base: ipnet::Ipv4Net = "10.213.0.0/16".parse().unwrap();
    let (identity_a, identity_b) = (
        libp2p::identity::Keypair::generate_ed25519(),
        libp2p::identity::Keypair::generate_ed25519(),
    );
    let (peer_a, peer_b) = (
        identity_a.public().to_peer_id(),
        identity_b.public().to_peer_id(),
    );
    let subnet_a = velarx_p2p::overlay_router::subnet_for(base, &peer_a, 0);
    let mut subnet_b = velarx_p2p::overlay_router::subnet_for(base, &peer_b, 0);
    if subnet_b == subnet_a {
        subnet_b = velarx_p2p::overlay_router::subnet_for(base, &peer_b, 1);
    }
    let init = |subnet: ipnet::Ipv4Net| Request::Init {
        node_subnet: subnet.to_string(),
        dns_table: DnsRouting::DEFAULT.table,
        dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
    };
    let (id_a, id_b) = ("4444abcdef0123abcdef", "5555abcdef0123abcdef");
    let mut host_b = container();
    let host_b_pid = host_b.id();
    let _ = Command::new("nsenter")
        .args([
            format!("--net=/proc/{host_b_pid}/ns/net").as_str(),
            "ip",
            "link",
            "set",
            "lo",
            "up",
        ])
        .status();
    let (mut ca, mut cb) = (container(), container());
    let (pid_a, pid_b) = (ca.id(), cb.id());
    let place = |host: &str,
                 o: &velarx_p2p::tun_overlay::ContainerOverlay,
                 dev: &velarx_p2p::tun_overlay::NetDeviceConfig,
                 pid: u32| {
        sh(&format!(
            "{host} ip link set {} netns {pid} name {} && \
             nsenter --net=/proc/{pid}/ns/net ip addr add {}/32 dev {}",
            dev.host_if_name, dev.container_if_name, o.overlay_ip, dev.container_if_name
        ));
    };

    // node B, for both lives of A
    let rt_b = runtime();
    let (client_b, mut child_b) = helper_in(host_b_pid);
    let (node_b, manager_b, ip_b) = rt_b.block_on(async {
        let node_b = node(key.clone(), identity_b).await;
        assert_eq!(client_b.call(&init(subnet_b)).unwrap().0, Reply::Ok);
        let mut m = TunOverlayManager::new(
            peer_b,
            base,
            subnet_b,
            node_b.clone(),
            std::sync::Arc::new(client_b),
            Vec::new(),
        );
        m.start().await.unwrap();
        let (o, dev) = m.prepare_container(id_b).await.unwrap();
        place(
            &format!("nsenter --net=/proc/{host_b_pid}/ns/net"),
            &o,
            &dev,
            pid_b,
        );
        m.container_started(id_b, netns(pid_b).into(), true, None, None)
            .await
            .unwrap();
        (node_b, m, o.overlay_ip)
    });

    // the first life of A: the container is made and started with its name
    let rt_a1 = runtime();
    let (client_a1, child_a1) = helper();
    let ip_a = rt_a1.block_on(async {
        let node_a = node(key.clone(), identity_a.clone()).await;
        assert_eq!(client_a1.call(&init(subnet_a)).unwrap().0, Reply::Ok);
        let mut m = TunOverlayManager::new(
            peer_a,
            base,
            subnet_a,
            node_a,
            std::sync::Arc::new(client_a1),
            Vec::new(),
        );
        m.start().await.unwrap();
        let (o, dev) = m.prepare_container(id_a).await.unwrap();
        place("", &o, &dev, pid_a);
        m.container_started(id_a, netns(pid_a).into(), true, None, Some("web".into()))
            .await
            .unwrap();
        o.overlay_ip
    });
    // the service is killed with its helper, with no word (the runtime
    // is dropped: its tasks and its sockets are gone when it returns)
    drop(rt_a1);
    let mut child_a1 = child_a1;
    let _ = child_a1.kill();
    let _ = child_a1.wait();

    // the second life
    let rt_a2 = runtime();
    let (client_a2, mut child_a2) = helper();
    let result = rt_a2.block_on(async {
        let node_a = node(key.clone(), identity_a).await;
        assert_eq!(client_a2.call(&init(subnet_a)).unwrap().0, Reply::Ok);
        let mut m = TunOverlayManager::new(
            peer_a,
            base,
            subnet_a,
            node_a.clone(),
            std::sync::Arc::new(client_a2),
            Vec::new(),
        );
        m.adopt().await.unwrap();
        m.start().await.unwrap();
        let adopted = m.get_container(id_a).await.map(|o| o.overlay_ip);
        node_a.dial(address(&node_b).await).await.unwrap();
        for (a, b) in [(&node_a, &node_b), (&node_b, &node_a)] {
            assert!(connected_within(a, b, std::time::Duration::from_secs(10)).await);
        }
        node_a.announce_tun_overlay(m.node_subnet()).await.unwrap();
        node_b
            .announce_tun_overlay(manager_b.node_subnet())
            .await
            .unwrap();
        // (once: what the other node has by then is what was announced)
        m.announce_names().await;
        knows(&node_a, &node_b, None).await;
        knows(&node_b, &node_a, Some("web")).await;
        let seen_by_b = node_b.overlay().resolve_dns("web").await;
        let pinged = tokio::task::spawn_blocking(move || ping_duplicates(pid_a, ip_b))
            .await
            .unwrap();
        let (a_to_b, b_to_a) = tokio::task::spawn_blocking(move || {
            (
                tcp_transfer(pid_a, pid_b, ip_b, 1 << 20),
                tcp_transfer(pid_b, pid_a, ip_a, 1 << 20),
            )
        })
        .await
        .unwrap();
        let server = m.node_ip();
        let answer = tokio::task::spawn_blocking(move || {
            in_netns(netns(pid_a), move || {
                use std::io::{Read, Write};
                let q = dns_query(7, "web.velarx");
                let mut s = std::net::TcpStream::connect((server, 53))?;
                s.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
                s.write_all(&(q.len() as u16).to_be_bytes())?;
                s.write_all(&q)?;
                let mut len = [0u8; 2];
                s.read_exact(&mut len)?;
                let mut a = vec![0u8; usize::from(u16::from_be_bytes(len))];
                s.read_exact(&mut a)?;
                Ok(a)
            })
        })
        .await
        .unwrap();
        m.cleanup_container(id_a).await.unwrap();
        (adopted, seen_by_b, pinged, a_to_b, b_to_a, answer)
    });
    for c in [&mut ca, &mut cb, &mut host_b] {
        let _ = c.kill();
        let _ = c.wait();
    }
    for c in [&mut child_a2, &mut child_b] {
        let _ = c.kill();
        let _ = c.wait();
    }
    drop((manager_b, rt_b));
    let (adopted, seen_by_b, pinged, a_to_b, b_to_a, answer) = result;
    assert_eq!(adopted, Some(ip_a), "the container keeps its address");
    assert_eq!(
        seen_by_b.map(|r| r.ipv4),
        Some(ip_a),
        "the other node knows its name"
    );
    assert_eq!(pinged, (true, 0));
    assert_eq!(a_to_b, 1 << 20, "TCP from the container");
    assert_eq!(b_to_a, 1 << 20, "TCP to the container");
    let answer = answer.expect("the name is answered in the container");
    assert_eq!(answer[answer.len() - 4..], ip_a.octets());
}

/// A DNS query for NAME (type A, no EDNS).
fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

/// The name server of the host for the test: an answer of 3000 bytes to any
/// query, over UDP and over TCP, once each (the thread ends after).
fn big_upstream() -> std::net::SocketAddr {
    use std::io::{Read, Write};
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = tcp.local_addr().unwrap();
    let udp = std::net::UdpSocket::bind(addr).unwrap();
    let answer = |query: &[u8]| {
        let mut a = query.to_vec();
        a[2] |= 0x80;
        a.resize(3000, 0xab);
        a
    };
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let (n, client) = udp.recv_from(&mut buf).unwrap();
        udp.send_to(&answer(&buf[..n]), client).unwrap();
    });
    std::thread::spawn(move || {
        let (mut s, _) = tcp.accept().unwrap();
        let mut len = [0u8; 2];
        s.read_exact(&mut len).unwrap();
        let mut q = vec![0u8; usize::from(u16::from_be_bytes(len))];
        s.read_exact(&mut q).unwrap();
        let a = answer(&q);
        s.write_all(&(a.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&a).unwrap();
    });
    addr
}

/// A container resolves names through the overlay's DNS, over UDP and over
/// TCP (a client of its own in the container's namespace, no tool): a
/// container's name over TCP, two queries on one connection, and a name of
/// the host's name server whose answer is too large for UDP: the UDP answer
/// is cut and truncated, and the retry over TCP gets it whole.
#[test]
fn a_container_resolves_over_udp_and_tcp() {
    use std::io::{Read, Write};
    let Some(_namespace) = usable() else {
        return;
    };
    let _ = Command::new("ip")
        .args(["link", "set", "lo", "up"])
        .status();
    let (client, mut child) = helper();
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("swarm.key");
    velarx_p2p::control::generate_swarm_key(&key).unwrap();
    std::fs::set_permissions(&key, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut c = container();
    let pid = c.id();
    let upstream = big_upstream();
    let id = "3333abcdef0123abcdef";
    rt.block_on(async {
        let node = std::sync::Arc::new(
            velarx_p2p::P2PNode::with_config(velarx_p2p::P2PConfig {
                role: velarx_p2p::Role::Overlay,
                dial: velarx_p2p::dial_filter::Rules::on_one_host(),
                listen_addrs: vec!["/ip4/127.0.0.1/tcp/0".into()],
                enable_mdns: false,
                private_key_path: Some(key),
                ..Default::default()
            })
            .await
            .unwrap(),
        );
        node.overlay()
            .add_dns_record(velarx_p2p::DnsRecord {
                name: "web".into(),
                ipv4: "10.213.93.77".parse().unwrap(),
                container_id: "other".into(),
            })
            .await;
        let subnet: ipnet::Ipv4Net = "10.213.93.0/24".parse().unwrap();
        let init = Request::Init {
            node_subnet: subnet.to_string(),
            dns_table: DnsRouting::DEFAULT.table,
            dns_rule_priority: DnsRouting::DEFAULT.rule_priority,
        };
        assert_eq!(client.call(&init).unwrap().0, Reply::Ok);
        let mut m = velarx_p2p::tun_overlay::TunOverlayManager::new(
            node.peer_id(),
            "10.213.0.0/16".parse().unwrap(),
            subnet,
            node,
            std::sync::Arc::new(client),
            vec![upstream],
        );
        m.start().await.unwrap();
        let (o, dev) = m.prepare_container(id).await.unwrap();
        sh(&format!(
            "ip link set {} netns {pid} name {} && \
             nsenter --net=/proc/{pid}/ns/net ip addr add {}/32 dev {}",
            dev.host_if_name, dev.container_if_name, o.overlay_ip, dev.container_if_name
        ));
        m.container_started(id, netns(pid).into(), true, None, None)
            .await
            .unwrap();
        let server = m.node_ip();
        // A service of the host on the wildcard address, TCP and UDP: the
        // node's address must not reach it from a container (only its DNS)
        let host_tcp = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        host_tcp.set_nonblocking(true).unwrap();
        let host_port = host_tcp.local_addr().unwrap().port();
        let host_udp = std::net::UdpSocket::bind(("0.0.0.0", host_port)).unwrap();
        host_udp.set_nonblocking(true).unwrap();
        let asked = tokio::task::spawn_blocking(move || {
            // (the sockets are made in the container's namespace; the
            // timeouts are only upper bounds)
            in_netns(netns(pid), move || {
                let limit = Some(std::time::Duration::from_secs(10));
                let tcp_ask = |s: &mut std::net::TcpStream, q: &[u8]| {
                    s.write_all(&(q.len() as u16).to_be_bytes())?;
                    s.write_all(q)?;
                    let mut len = [0u8; 2];
                    s.read_exact(&mut len)?;
                    let mut a = vec![0u8; usize::from(u16::from_be_bytes(len))];
                    s.read_exact(&mut a)?;
                    Ok::<_, std::io::Error>(a)
                };
                // a container's name, twice on one connection
                let mut s = std::net::TcpStream::connect((server, 53))?;
                s.set_read_timeout(limit)?;
                let first = tcp_ask(&mut s, &dns_query(1, "web.velarx"))?;
                let second = tcp_ask(&mut s, &dns_query(2, "web.velarx"))?;
                // a name of the name server: UDP cut and truncated ...
                let udp = std::net::UdpSocket::bind("0.0.0.0:0")?;
                udp.set_read_timeout(limit)?;
                let q = dns_query(3, "big.example");
                udp.send_to(&q, (server, 53))?;
                let mut buf = vec![0u8; 4096];
                let n = udp.recv(&mut buf)?;
                let cut = buf[..n].to_vec();
                // ... and whole over TCP
                let mut t = std::net::TcpStream::connect((server, 53))?;
                t.set_read_timeout(limit)?;
                let whole = tcp_ask(&mut t, &q)?;
                // the host's service: not reached (the datagram goes first,
                // on the path of the connection; the timeout is an upper
                // bound: the host has no route to the node's address and
                // says so)
                udp.send_to(b"to the host", (server, host_port))?;
                let to_host = std::net::TcpStream::connect_timeout(
                    &(server, host_port).into(),
                    std::time::Duration::from_secs(5),
                );
                assert!(to_host.is_err(), "a host service reached: {to_host:?}");
                Ok((first, second, cut, whole))
            })
        })
        .await
        .unwrap()
        .unwrap();
        let (first, second, cut, whole) = asked;
        assert!(
            host_tcp.accept().is_err(),
            "no connection from the container"
        );
        let mut buf = [0u8; 64];
        assert!(
            host_udp.recv_from(&mut buf).is_err(),
            "no datagram from the container"
        );
        for (a, id) in [(&first, 1u16), (&second, 2)] {
            assert_eq!(a[..2], id.to_be_bytes());
            assert_eq!(a[6..8], [0, 1], "one answer");
            assert_eq!(a[a.len() - 4..], [10, 213, 93, 77]);
        }
        assert_eq!(cut[..2], 3u16.to_be_bytes());
        assert_ne!(cut[2] & 0x02, 0, "truncated");
        assert!(cut.len() < 100, "cut to the question");
        assert_eq!(whole.len(), 3000);
        assert_eq!(whole[..2], 3u16.to_be_bytes());
        assert_eq!(whole[2] & 0x02, 0, "not truncated");
        m.cleanup_container(id).await.unwrap();
    });
    let _ = c.kill();
    let _ = c.wait();
    let _ = child.kill();
    let _ = child.wait();
}

/// F in a thread in the network namespace NETNS.
fn in_netns<T: Send + 'static>(
    netns: std::fs::File,
    f: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    velarx_netkernel::bridge::in_netns(netns.as_fd(), f)
}
