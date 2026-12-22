// SPDX-License-Identifier: Apache-2.0
//! The parsers of what a peer sends, each behind a function of a byte slice,
//! for the fuzz targets of `fuzz/` and the replay of their corpora
//! (`crates/p2p/tests/p2p/fuzz_corpus_tests.rs`).  Like `velarx::fuzzing`: a function
//! never panics, and never allocates for what the input only claims.

use crate::{GossipDiscovery, GossipMessage};

/// The names of the targets, as `fuzz/fuzz_targets/NAME.rs` and the
/// directories of `fuzz/corpus/` name them.
pub const TARGETS: [&str; 7] = [
    "p2p_gossip",
    "p2p_revocations",
    "p2p_tunnel",
    "p2p_overlay",
    "p2p_dial",
    "p2p_dns",
    "p2p_stream",
];

/// Run the target `name` on `data`; false for a name that is no target.
pub fn run(name: &str, data: &[u8]) -> bool {
    match name {
        "p2p_gossip" => gossip(data),
        "p2p_revocations" => revocations(data),
        "p2p_tunnel" => tunnel(data),
        "p2p_overlay" => overlay(data),
        "p2p_dial" => dial(data),
        "p2p_dns" => dns(data),
        "p2p_stream" => stream_header(data),
        _ => return false,
    }
    true
}

/// A gossip message of a peer, handled as it would be.  A broadcast is not
/// handled by the gossip but by the hub of broadcasts, so it goes there too:
/// as it is, and signed again by a key of the target with what the message
/// says (the signature of a fuzz input never holds), dated now, so that what
/// follows a good signature is read too.  What is signed and has a topic and a
/// payload within the limits is taken once, and the second time it is a
/// duplicate.
pub fn gossip(data: &[u8]) {
    if let Ok(msg) = serde_json::from_slice::<GossipMessage>(data) {
        if let GossipMessage::Broadcast(envelope) = &msg {
            broadcast(envelope);
        }
        let gossip = GossipDiscovery::announcing();
        futures::executor::block_on(gossip.handle_gossip_message(libp2p::PeerId::random(), msg));
    }
}

fn broadcast(envelope: &crate::broadcast::Envelope) {
    use crate::broadcast::{is_topic, Dropped, Envelope, Hub, Limits};
    use libp2p::identity::Keypair;
    let key = Keypair::ed25519_from_bytes([9u8; 32]).expect("a key");
    let limits = Limits::default();
    let hub = Hub::new(limits.clone(), key.clone(), None);
    let _ = hub.receive(envelope);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let again = Envelope::seal(
        &key,
        None,
        envelope.topic.clone(),
        now,
        envelope.nonce,
        envelope.payload.clone(),
    );
    let fits = is_topic(&envelope.topic) && envelope.payload.len() <= limits.max_size;
    let first = hub.receive(&again);
    if fits {
        assert_eq!(first, Ok(()));
        assert_eq!(hub.receive(&again), Err(Dropped::Duplicate));
    }
}

/// The lists of revocations that peers hand each other: a text is read as
/// it is, and again with the signature of the authority put under its body
/// (so that what follows a good signature is read too).  A list that is
/// read is its own text: reading that gives the same list.
pub fn revocations(data: &[u8]) {
    use crate::authority::RevocationList;
    use libp2p::identity::ed25519::{Keypair, SecretKey};
    let ca = Keypair::from(SecretKey::try_from_bytes([7u8; 32]).expect("a key"));
    let authorities = [ca.public().to_bytes()];
    let text = String::from_utf8_lossy(data);
    let body = text.rsplit_once("\nsignature ").map_or(&*text, |(b, _)| b);
    let body = format!("{body}\n");
    let resigned = format!(
        "{body}signature {}\n",
        hex::encode(ca.sign(body.as_bytes()))
    );
    for text in [&*text, &resigned] {
        if let Ok(list) = RevocationList::parse(text, &authorities) {
            assert_eq!(
                RevocationList::parse(list.text(), &authorities).as_ref(),
                Ok(&list)
            );
            // what `head` says of a text is what the signature covers: the
            // shell asks `head` before it checks, and adopts what `parse` read
            assert_eq!(RevocationList::head(text), Some((list.issuer, list.number)));
        }
        let (lists, _) = RevocationList::parse_all(text, &authorities);
        for list in lists {
            assert!(authorities.contains(&list.issuer));
        }
    }
    // the lists a peer hands over come as the texts of a part, each with its
    // length (the bytes as they are)
    for text in crate::authority::list_texts(data) {
        let (lists, _) = RevocationList::parse_all(text, &authorities);
        for list in lists {
            assert!(authorities.contains(&list.issuer));
        }
    }
}

/// What a peer sends on the tunnel stream: the framing of a packet.  A
/// packet that is read is no larger than the most a packet may be, and the
/// frame of what was read is the bytes it was read from.
pub fn tunnel(data: &[u8]) {
    use crate::tun_tunnel::{TunPacketCodec, MAX_PACKET_SIZE, TUN_PROTOCOL};
    use libp2p::request_response::Codec;
    let mut codec = TunPacketCodec;
    let read = futures::executor::block_on(
        codec.read_request(&TUN_PROTOCOL, &mut futures::io::Cursor::new(data)),
    );
    if let Ok(packet) = read {
        assert!(packet.data.len() <= MAX_PACKET_SIZE);
        let mut framed = Vec::new();
        futures::executor::block_on(codec.write_request(
            &TUN_PROTOCOL,
            &mut futures::io::Cursor::new(&mut framed),
            packet,
        ))
        .expect("a frame is written");
        assert_eq!(framed[..], data[..framed.len()]);
    }
}

/// The overlay: the first byte says how many of the next bytes are changes
/// of the claims (three bytes each: what, which peer, which subnet), the
/// rest is a frame of a container, a packet of a peer and an ARP request,
/// all the same bytes.  The routes follow the changes, and what the checks of
/// the packets let through is what they say.
pub fn overlay(data: &[u8]) {
    use velarx_overlay_route_core as core;
    use velarx_overlay_route_core::Claim;
    let Some((&count, rest)) = data.split_first() else {
        return;
    };
    let (changes, packet) = rest.split_at((count as usize * 3).min(rest.len()));
    let mut claims = vec![Claim {
        peer: 0,
        subnet: 0x0ac8_0100,
    }];
    for change in changes.as_chunks::<3>().0 {
        let peer = u64::from(change[1] % 8);
        let subnet = 0x0ac8_0000 | (u32::from(change[2] % 4) << 8);
        if change[0] % 2 == 0 {
            core::claim(&mut claims, 0, peer, subnet);
        } else {
            core::remove(&mut claims, 0, peer);
        }
        // the claims that have a route: one subnet, one claimant, not the node
        let routed = core::routes(&claims, 0);
        for p in 0..8u64 {
            assert!(claims.iter().filter(|c| c.peer == p).count() <= 1);
            let route = routed.iter().find(|c| c.peer == p);
            let claimed = claims.iter().find(|c| c.peer == p);
            let alone = claimed.is_some_and(|c| {
                p != 0 && claims.iter().all(|o| o.subnet != c.subnet || o.peer == p)
            });
            assert_eq!(route.is_some(), alone);
        }
    }
    let own = 0x0ac8_0105;
    if let Some(dest) = core::outbound(packet, own, 0x0ac8_0101) {
        assert!(packet.len() >= 34);
        assert_eq!(packet[26..30], own.to_be_bytes());
        assert_eq!(packet[30..34], dest.to_be_bytes());
    }
    let peer = u64::from(packet.first().copied().unwrap_or(0) % 8);
    if let Some(dest) = core::inbound(&claims, 0, peer, packet) {
        assert!(packet.len() >= 20 && packet[0] >> 4 == 4);
        assert_eq!(packet[16..20], dest.to_be_bytes());
        let src = u32::from_be_bytes([packet[12], packet[13], packet[14], packet[15]]);
        assert_eq!(core::holder(&claims, 0, core::subnet_of(src)), Some(peer));
    }
    // the bytes as the records of a name: a record answers only if it
    // says so, and the owner's does while the owner has one
    let records: Vec<core::NameClaim> = packet
        .iter()
        .map(|b| core::NameClaim {
            owners: b & 1 == 1,
            answers: b & 2 == 2,
        })
        .collect();
    if let Some(i) = core::settle(&records) {
        assert!(records[i].answers);
        assert!(records[i].owners || !records.iter().any(|r| r.owners));
    }
    let mac = [2, 0, 0, 0, 0, 1];
    if let Some(reply) = core::arp_reply(packet, 0x0ac8_0101, mac) {
        assert_eq!(packet[38..42], 0x0ac8_0101u32.to_be_bytes());
        assert_eq!(reply[..6], packet[22..28]);
        assert_eq!(reply[6..12], mac);
    }
}

/// The addresses a peer gives to dial: the bytes are an address of a peer
/// (a multiaddress), and, for the first sixteen of them, an IP address.  The
/// filter judges both without a panic, and the IPv6 forms that carry an IPv4
/// address (mapped, NAT64, 6to4) are judged as the IPv4 address they carry.
pub fn dial(data: &[u8]) {
    use crate::dial_filter::{DialFilter, Rules};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let filter = DialFilter::with_own(
        Rules::default(),
        &[],
        Default::default(),
        Box::new(Vec::new),
    );
    if let Ok(addr) = libp2p::Multiaddr::try_from(data.to_vec()) {
        let _ = filter.check(&addr);
    }
    let mut octets = [0u8; 16];
    let n = data.len().min(16);
    octets[..n].copy_from_slice(&data[..n]);
    let _ = filter.judge(IpAddr::V6(Ipv6Addr::from(octets)));
    let v4 = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
    let alike = filter.judge(IpAddr::V4(v4));
    let [a, b, c, d] = v4.octets();
    let mapped = Ipv6Addr::new(
        0,
        0,
        0,
        0,
        0,
        0xffff,
        u16::from_be_bytes([a, b]),
        u16::from_be_bytes([c, d]),
    );
    let nat64 = Ipv6Addr::new(
        0x64,
        0xff9b,
        0,
        0,
        0,
        0,
        u16::from_be_bytes([a, b]),
        u16::from_be_bytes([c, d]),
    );
    let to4 = Ipv6Addr::new(
        0x2002,
        u16::from_be_bytes([a, b]),
        u16::from_be_bytes([c, d]),
        0,
        0,
        0,
        0,
        1,
    );
    for form in [mapped, nat64, to4] {
        assert_eq!(filter.judge(IpAddr::V6(form)), alike, "{form}");
    }
}

/// The bytes of the name server of the overlay: the first byte says how
/// long the query is, the rest is what an upstream server answers.  The
/// query is clamped as it is when forwarded: the size it takes is between
/// 512 and what the veth carries, nothing before the end of its question
/// changes, and clamping again changes nothing.  The answer is taken for
/// the query's only when it has the ID, the response bit and the question
/// of the query.
pub fn dns(data: &[u8]) {
    use velarx_netkernel::dns::{self, answers, clamp_edns};
    let Some((&n, rest)) = data.split_first() else {
        return;
    };
    let (query, response) = rest.split_at(usize::from(n).min(rest.len()));
    if let Some(q) = dns::question(query) {
        let mut clamped = query.to_vec();
        let takes = clamp_edns(&mut clamped, q.end, 1472);
        assert!((512..=1472).contains(&takes));
        assert_eq!(clamped.len(), query.len());
        assert_eq!(clamped[..q.end], query[..q.end]);
        let mut again = clamped.clone();
        assert_eq!(clamp_edns(&mut again, q.end, 1472), takes);
        assert_eq!(again, clamped);
        // the query with the response bit is the answer to itself
        let mut echo = query.to_vec();
        echo[2] |= 0x80;
        assert!(answers(&echo, query));
        if answers(response, query) {
            assert_eq!(response[..2], query[..2]);
            assert_eq!(response[12..q.end], query[12..q.end]);
        }
    }
    if answers(response, query) {
        assert!(response.len() >= 12 && query.len() >= 12);
        assert_eq!(response[..2], query[..2]);
        assert!(response[2] & 0x80 != 0);
    }
}

/// The header a peer opens a stream with: the version, the service and the
/// proof that its key signed the open.  The bytes are read as they are, and
/// again with the proof signed by a key of the target over the service the
/// bytes name (the signature of a fuzz input never holds): a service that is
/// a name is then read with the peer of that key, and one that is not is
/// refused.
pub fn stream_header(data: &[u8]) {
    use crate::stream::{put_proof, read_header, VERSION};
    use libp2p::identity::Keypair;
    let exporter = [3u8; 32];
    let read =
        |bytes: &[u8]| futures::executor::block_on(read_header(&mut &bytes[..], || Ok(exporter)));
    let _ = read(data);
    let Some(&n) = data.get(1) else {
        return;
    };
    let Some(service) = data.get(2..2 + usize::from(n)) else {
        return;
    };
    let key = Keypair::ed25519_from_bytes([5u8; 32]).expect("a key");
    let mut bytes = vec![VERSION, n];
    bytes.extend_from_slice(service);
    put_proof(
        &mut bytes,
        &key,
        &velarx_signed_core::stream_open(&exporter, service),
    );
    match std::str::from_utf8(service) {
        Ok(name) if crate::broadcast::is_topic(name) => {
            let proved = read(&bytes).expect("a good header is read");
            assert_eq!(proved.peer, key.public().to_peer_id());
            assert_eq!(proved.service, name);
        }
        _ => assert!(read(&bytes).is_err()),
    }
}
