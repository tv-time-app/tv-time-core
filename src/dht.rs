//! Read-only BEP 5 peer discovery. A lookup owns all of its UDP sockets and
//! discards its shortlist on exit. There is no listener or peer announcement.
use crate::Hash;
use bendy::decoding::Decoder;
use futures::{StreamExt, future::join_all, stream::FuturesUnordered};
use std::{
    collections::{BTreeSet, HashSet},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::{UdpSocket, lookup_host},
    time::{Instant, timeout, timeout_at},
};

const ROUTERS: [&str; 3] = [
    "dht.libtorrent.org:25401",
    "dht.transmissionbt.com:6881",
    "router.bt.ouinet.work:6881",
];
const PARALLEL: usize = 4;
const MAX_QUERIES: usize = 48;
const MAX_PEERS: usize = 64;
const MAX_PACKET: usize = 2048;
const K: usize = 8;
type Transaction = [u8; 8];

/// Apply the same network boundary to bootstrap results, referrals and peers.
/// Accept ordinary public unicast only. In particular, IPv4 embedded in IPv6
/// must never provide a second path to a loopback, LAN or link-local address.
pub fn public_peer(addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr {
        SocketAddr::V4(v4) => {
            let ip = v4.ip();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !matches!(
                    ip.octets(),
                    [0 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [168, 63, 129, 16] // Azure host services
                    | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [198, 18..=19, ..]
                )
        }
        SocketAddr::V6(v6) => {
            let [prefix, subnet, ..] = v6.ip().segments();
            v6.scope_id() == 0
                && (0x2000..0x4000).contains(&prefix)
                && !matches!(
                    (prefix, subnet),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
                )
        }
    }
}

/// Only call for public torrents. The info hash is visible to each queried node.
pub async fn lookup(hash: Hash) -> Vec<SocketAddr> {
    let resolved = join_all(ROUTERS.map(|router| async move {
        let mut endpoints = [None, None];
        if let Ok(Ok(addrs)) = timeout(Duration::from_millis(1500), lookup_host(router)).await {
            for addr in addrs.filter(|a| public_peer(*a)) {
                endpoints[usize::from(addr.is_ipv6())].get_or_insert(addr);
            }
        }
        endpoints
    }))
    .await;
    walk(hash, resolved.into_iter().flatten().flatten(), query).await
}

fn distance(id: Hash, hash: Hash) -> Hash {
    std::array::from_fn(|i| id[i] ^ hash[i])
}

struct Reply {
    id: Hash,
    nodes: Vec<(Hash, SocketAddr)>,
    peers: Vec<SocketAddr>,
}

/// Query the nearest candidates first. Stop when none improve on the eight
/// closest responding nodes. Timeouts preserve peers found so far.
async fn walk<F: Future<Output = Option<Reply>>>(
    hash: Hash,
    seeds: impl IntoIterator<Item = SocketAddr>,
    ask: impl Fn(SocketAddr, Hash, Hash) -> F,
) -> Vec<SocketAddr> {
    let deadline = Instant::now() + Duration::from_secs(6);
    let our_id = rand::random();
    let mut todo: BTreeSet<_> = seeds.into_iter().map(|addr| ([0; 20], addr)).collect();
    let mut visited = HashSet::new();
    let mut closest = BTreeSet::new();
    let mut peers = BTreeSet::new();
    let mut pending = FuturesUnordered::new();
    loop {
        while pending.len() < PARALLEL && visited.len() < MAX_QUERIES {
            let Some((dist, addr)) = todo.pop_first() else {
                break;
            };
            if closest.len() == K && closest.last().is_some_and(|last| dist >= *last) {
                break;
            }
            // At most one datagram per IP. Do not send DHT traffic to system ports.
            if !public_peer(addr) || addr.port() < 1024 || !visited.insert(addr.ip()) {
                continue;
            }
            pending.push(timeout(Duration::from_secs(1), ask(addr, our_id, hash)));
        }
        let Ok(Some(result)) = timeout_at(deadline, pending.next()).await else {
            break;
        };
        let Ok(Some(reply)) = result else { continue };
        closest.insert(distance(reply.id, hash));
        if closest.len() > K {
            closest.pop_last();
        }
        for peer in reply.peers.into_iter().filter(|p| public_peer(*p)) {
            peers.insert(peer);
            if peers.len() == MAX_PEERS {
                return peers.into_iter().collect();
            }
        }
        for (id, addr) in reply.nodes {
            if id != our_id && public_peer(addr) && !visited.contains(&addr.ip()) {
                todo.insert((distance(id, hash), addr));
            }
        }
    }
    peers.into_iter().collect()
}

async fn query(addr: SocketAddr, id: Hash, hash: Hash) -> Option<Reply> {
    let bind = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await.ok()?;
    // Connected UDP also checks the source address and port of every response.
    socket.connect(addr).await.ok()?;
    let tx: Transaction = rand::random();
    let request = [
        b"d1:ad2:id20:".as_slice(),
        &id,
        b"9:info_hash20:",
        &hash,
        b"e1:q9:get_peers2:roi1e1:t8:",
        &tx,
        b"1:y1:qe",
    ]
    .concat();
    socket.send(&request).await.ok()?;
    // Leave an extra byte so oversized datagrams cannot be mistaken for
    // a valid packet when the OS truncates them at the receive buffer.
    let mut buf = [0; MAX_PACKET + 1];
    for _ in 0..3 {
        let len = socket.recv(&mut buf).await.ok()?;
        if len <= MAX_PACKET
            && let Some(reply) = parse(&buf[..len], tx)
        {
            return Some(reply);
        }
    }
    None
}

fn compact(bytes: &[u8]) -> Option<SocketAddr> {
    let (ip, port) = bytes.split_last_chunk::<2>()?;
    let ip = match ip.len() {
        4 => Ipv4Addr::from(<[u8; 4]>::try_from(ip).ok()?).into(),
        16 => Ipv6Addr::from(<[u8; 16]>::try_from(ip).ok()?).into(),
        _ => return None,
    };
    Some(SocketAddr::new(ip, u16::from_be_bytes(*port)))
}

fn parse(packet: &[u8], tx: Transaction) -> Option<Reply> {
    let mut decoder = Decoder::new(packet).with_max_depth(5);
    let mut root = decoder.next_object().ok()??.try_into_dictionary().ok()?;
    let (mut transaction, mut kind, mut id) = (None, None, None);
    let (mut nodes, mut peers) = (Vec::new(), Vec::new());
    while let Some((key, value)) = root.next_pair().ok()? {
        match key {
            b"t" => transaction = Some(value.try_into_bytes().ok()?),
            b"y" => kind = Some(value.try_into_bytes().ok()?),
            b"r" => {
                let mut result = value.try_into_dictionary().ok()?;
                while let Some((key, value)) = result.next_pair().ok()? {
                    match key {
                        b"id" => id = Some(value.try_into_bytes().ok()?.try_into().ok()?),
                        b"nodes" | b"nodes6" => {
                            let width = if key == b"nodes" { 26 } else { 38 };
                            let entries = value.try_into_bytes().ok()?.chunks_exact(width);
                            if !entries.remainder().is_empty() {
                                return None;
                            }
                            for entry in entries.take(K) {
                                nodes.push((entry[..20].try_into().ok()?, compact(&entry[20..])?));
                            }
                        }
                        b"values" => {
                            let mut list = value.try_into_list().ok()?;
                            while let Some(value) = list.next_object().ok()? {
                                if let Some(addr) = compact(value.try_into_bytes().ok()?) {
                                    peers.push(addr);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    drop(root);
    if transaction? != tx || kind? != b"r" || decoder.next_object().ok()?.is_some() {
        return None;
    }
    Some(Reply {
        id: id?,
        nodes,
        peers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn excludes_private_and_special_networks() {
        for input in [
            "0.1.2.3:443",
            "8.8.8.8:0",
            "10.0.0.1:6881",
            "127.0.0.1:6881",
            "100.64.1.2:6881",
            "168.63.129.16:80",
            "169.254.169.254:80",
            "172.31.0.1:80",
            "192.0.0.8:80",
            "192.0.2.1:80",
            "192.168.0.1:80",
            "192.88.99.1:80",
            "198.19.0.1:80",
            "224.0.0.1:80",
            "255.255.255.255:80",
            "[::]:6881",
            "[::1]:6881",
            "[fe80::1]:6881",
            "[fd11::1]:6881",
            "[::ffff:10.10.1.2]:6881",
            "[64:ff9b::7f00:1]:6881",
            "[2001::1]:6881",
            "[2002:7f00:1::]:6881",
            "[2001:db8::2]:6881",
            "[3fff:abc::1]:6881",
            "[ff02::2]:6881",
            "[2606:4700:4700::1111%5]:6881",
        ] {
            assert!(!public_peer(input.parse().unwrap()), "{input}");
        }
        for input in ["1.1.1.1:6881", "[2606:4700:4700::1111]:6881"] {
            assert!(public_peer(input.parse().unwrap()), "{input}");
        }
    }

    fn response(tx: Transaction, body: &[u8]) -> Vec<u8> {
        [
            b"d1:rd2:id20:".as_slice(),
            &[0xab; 20],
            body,
            b"e1:t8:",
            &tx,
            b"1:y1:re",
        ]
        .concat()
    }

    #[test]
    fn only_well_formed_replies_match_the_request() {
        let tx = *b"12345678";
        let msg = response(tx, b"6:valuesl6:\x09\x09\x09\x09\x1a\xe1e");
        let reply = parse(&msg, tx).unwrap();
        assert_eq!(reply.peers, ["9.9.9.9:6881".parse::<SocketAddr>().unwrap()]);
        assert!(parse(&msg, [0; 8]).is_none());
        for i in 0..msg.len() {
            assert!(parse(&msg[..i], tx).is_none(), "Accepted {i} bytes");
        }
        for body in [
            b"5:nodes1:x".as_slice(),
            b"6:nodes637:short",
            b"6:valuesl99999999999999999999999:xe",
            b"8:extendedllllllleeeeeee",
        ] {
            assert!(parse(&response(tx, body), tx).is_none());
        }
        let mut wrong_kind = msg.clone();
        let i = wrong_kind.len() - 2;
        wrong_kind[i] = b'q';
        assert!(parse(&wrong_kind, tx).is_none());
        assert!(parse(&[msg.as_slice(), b"de"].concat(), tx).is_none());
    }

    #[test]
    fn ipv6_referrals_use_their_full_address_and_network_order_port() {
        let tx = *b"abcdefgh";
        let mut body = b"6:nodes638:".to_vec();
        body.extend_from_slice(&[77; 20]);
        body.extend_from_slice(&"2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap().octets());
        body.extend_from_slice(&12345u16.to_be_bytes());
        let reply = parse(&response(tx, &body), tx).unwrap();
        assert_eq!(
            reply.nodes,
            [([77; 20], "[2606:4700:4700::1111]:12345".parse().unwrap())]
        );
        assert!(reply.peers.is_empty());
        for invalid in [0, 1, 2, 4, 5, 7, 16, 17, 19] {
            assert!(compact(&[0; 19][..invalid]).is_none());
        }
    }

    #[tokio::test]
    async fn iterative_udp_lookup_is_read_only_and_filters_referrals_and_peers() {
        // Route both simulated public nodes to local sockets. No DNS, public
        // traffic or exceptions to the public-address filter are needed.
        let first: SocketAddr = "1.1.1.1:6881".parse().unwrap();
        let next: SocketAddr = "8.8.8.8:6881".parse().unwrap();
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let hash = [0xcd; 20];
        let lookup = walk(
            hash,
            [first, "127.0.0.1:6881".parse().unwrap()],
            |addr, id, hash| {
                let local = match addr {
                    addr if addr == first => a.local_addr().unwrap(),
                    addr if addr == next => b.local_addr().unwrap(),
                    other => panic!("Untrusted referral {other}"),
                };
                query(local, id, hash)
            },
        );
        let fixture = async {
            let mut client_id = None;
            for server in [&a, &b] {
                let mut buf = [0; 256];
                let (len, client) = server.recv_from(&mut buf).await.unwrap();
                let mut request = Decoder::new(&buf[..len]);
                let mut root = request
                    .next_object()
                    .unwrap()
                    .unwrap()
                    .try_into_dictionary()
                    .unwrap();
                let mut tx: Option<Transaction> = None;
                let mut fields = Vec::new();
                while let Some((key, value)) = root.next_pair().unwrap() {
                    fields.push(key);
                    match key {
                        b"a" => {
                            let mut args = value.try_into_dictionary().unwrap();
                            let (k, v) = args.next_pair().unwrap().unwrap();
                            assert_eq!(k, b"id");
                            let id: Hash = v.try_into_bytes().unwrap().try_into().unwrap();
                            assert_eq!(*client_id.get_or_insert(id), id);
                            let (k, v) = args.next_pair().unwrap().unwrap();
                            assert_eq!(k, b"info_hash");
                            assert_eq!(v.try_into_bytes().unwrap(), hash);
                            assert!(args.next_pair().unwrap().is_none());
                        }
                        b"q" => assert_eq!(value.try_into_bytes().unwrap(), b"get_peers"),
                        b"ro" => assert_eq!(value.try_into_integer().unwrap(), "1"),
                        b"t" => tx = Some(value.try_into_bytes().unwrap().try_into().unwrap()),
                        b"y" => assert_eq!(value.try_into_bytes().unwrap(), b"q"),
                        _ => panic!("Unexpected DHT query field"),
                    }
                }
                assert_eq!(fields, [b"a".as_slice(), b"q", b"ro", b"t", b"y"]);
                let mut bad = tx.unwrap();
                bad[0] ^= 1;
                server
                    .send_to(
                        &response(bad, b"6:valuesl6:\x09\x09\x09\x09\x1a\xe1e"),
                        client,
                    )
                    .await
                    .unwrap();
                let mut body = Vec::new();
                if server.local_addr().unwrap() == a.local_addr().unwrap() {
                    body.extend_from_slice(b"5:nodes104:");
                    for ip in [1, 8, 8, 127] {
                        body.extend_from_slice(&[ip; 20]);
                        body.extend_from_slice(&[ip; 4]);
                        body.extend_from_slice(&6881u16.to_be_bytes());
                    }
                } else {
                    body.extend_from_slice(b"6:valuesl");
                    for ip in [9, 9, 10, 127] {
                        body.extend_from_slice(b"6:");
                        body.extend_from_slice(&[ip; 4]);
                        body.extend_from_slice(&6881u16.to_be_bytes());
                    }
                    body.extend_from_slice(b"18:");
                    body.extend_from_slice(
                        &"2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap().octets(),
                    );
                    body.extend_from_slice(&6881u16.to_be_bytes());
                    body.push(b'e');
                }
                server
                    .send_to(&response(tx.unwrap(), &body), client)
                    .await
                    .unwrap();
            }
        };
        let (peers, ()) = timeout(Duration::from_secs(3), async {
            tokio::join!(lookup, fixture)
        })
        .await
        .unwrap();
        assert_eq!(
            peers,
            [
                "9.9.9.9:6881".parse::<SocketAddr>().unwrap(),
                "[2606:4700:4700::1111]:6881".parse().unwrap(),
            ]
        );
    }

    #[tokio::test]
    async fn nearest_nodes_first_and_no_more_than_one_query_per_ip() {
        let seed = SocketAddr::from(([1, 1, 1, 1], 6881));
        let near = SocketAddr::from(([7, 7, 7, 7], 6881));
        let far = SocketAddr::from(([5, 5, 5, 5], 6881));
        let seen = std::cell::RefCell::new(Vec::new());
        let peers = walk([255; 20], [seed], |addr, _, _| {
            seen.borrow_mut().push(addr);
            std::future::ready((addr == seed).then(|| Reply {
                id: [0; 20],
                nodes: vec![
                    ([1; 20], far),
                    ([254; 20], near),
                    ([200; 20], SocketAddr::new(near.ip(), 8000)),
                    ([201; 20], SocketAddr::from(([4, 4, 4, 4], 53))),
                ],
                peers: vec![],
            }))
        })
        .await;
        assert!(peers.is_empty());
        assert_eq!(seen.into_inner(), [seed, near, far]);
    }

    #[tokio::test]
    async fn referral_chains_and_large_peer_sets_are_bounded() {
        let addr = |i: u8| SocketAddr::from(([1, 1, 1, i], 6881));
        let count = Cell::new(0);
        let peers = walk([0; 20], [addr(1)], |_, _, _| {
            let i = count.get() + 1;
            count.set(i);
            std::future::ready(Some(Reply {
                id: [255 - i; 20],
                nodes: vec![([254 - i; 20], addr(i + 1))],
                peers: vec![addr(i)],
            }))
        })
        .await;
        assert_eq!(peers.len(), MAX_QUERIES);
        assert_eq!(usize::from(count.get()), MAX_QUERIES);
        let peers = walk([0; 20], [addr(1)], |_, _, _| async {
            Some(Reply {
                id: [0; 20],
                nodes: vec![],
                peers: (1..=255).map(addr).collect(),
            })
        })
        .await;
        assert_eq!(peers.len(), MAX_PEERS);
    }
}
