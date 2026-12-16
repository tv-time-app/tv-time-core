//! One-shot BitTorrent v1 tracker discovery (BEPs 3, 7, 15, 23 and 41).
//! A tracker may be embedded in an untrusted magnet. Pin validated DNS results,
//! reject redirects and avoid returning URLs, passkeys or peer input in errors.
use crate::{Hash, Result, dht::public_peer};
use bendy::{
    decoding::{Decoder, FromBencode},
    value::Value,
};
use futures::{StreamExt, stream};
use std::{
    collections::HashSet,
    fmt::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::{UdpSocket, lookup_host},
    time::{Instant, timeout, timeout_at},
};
use url::Url;

const MAX_TRACKERS: usize = 32;
const PARALLEL: usize = 8;
const MAX_PEERS: usize = 256;
const MAX_BODY: usize = 128 * 1024;
const PER_TRACKER: Duration = Duration::from_secs(4);
const TOTAL: Duration = Duration::from_secs(7);
const GRACE: Duration = Duration::from_millis(500);
const INVALID: &str = "Invalid tracker response.";
const IO_ERROR: &str = "Tracker unavailable.";

#[derive(Clone, Copy)]
struct Request {
    hash: Hash,
    id: Hash,
    port: u16,
    left: u64,
    uploaded: u64,
    key: u32,
}

/// Discover a bounded set of peers. A successful tracker can legitimately
/// return no peers. Errors mean no tracker completed a valid exchange.
pub async fn announce(
    trackers: &[String],
    hash: Hash,
    id: Hash,
    port: u16,
    left: u64,
    uploaded: u64,
) -> Result<Vec<SocketAddr>> {
    if port == 0 {
        return Err("Invalid announce port.".into());
    }
    let request = Request {
        hash,
        id,
        port,
        left,
        uploaded,
        key: rand::random(),
    };
    let mut seen = HashSet::new();
    let urls: Vec<_> = trackers
        .iter()
        .filter(|s| s.len() <= 2048)
        .filter_map(|s| Url::parse(s).ok())
        .filter(|url| {
            matches!(url.scheme(), "http" | "https" | "udp")
                && url.has_host()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
                && seen.insert(url.clone())
        })
        .take(MAX_TRACKERS)
        .collect();
    if urls.is_empty() {
        return Err("No usable trackers.".into());
    }

    let mut queries = stream::iter(urls)
        .map(|url| timeout(PER_TRACKER, query(url, request)))
        .buffer_unordered(PARALLEL);
    let mut deadline = Instant::now() + TOTAL;
    let mut peers = Vec::new();
    let mut distinct = HashSet::new();
    let mut success = false;
    while let Ok(Some(result)) = timeout_at(deadline, queries.next()).await {
        if let Ok(Ok(found)) = result {
            success = true;
            if peers.is_empty() && !found.is_empty() {
                deadline = deadline.min(Instant::now() + GRACE);
            }
            for addr in found {
                if distinct.insert(addr) {
                    peers.push(addr)
                }
                if peers.len() == MAX_PEERS {
                    return Ok(peers);
                }
            }
        }
    }
    if success {
        Ok(peers)
    } else {
        Err("No tracker returned a valid response.".into())
    }
}

// Share the DHT boundary. Only an explicitly named loopback tracker in a test build may
// return loopback endpoints. DNS aliases do not inherit this exception.
fn allowed(addr: SocketAddr, local: bool) -> bool {
    public_peer(addr) || (local && addr.port() != 0 && addr.ip().to_canonical().is_loopback())
}

async fn query(url: Url, request: Request) -> Result<Vec<SocketAddr>> {
    let host = url.host_str().ok_or(IO_ERROR)?.trim_matches(['[', ']']);
    let port = url
        .port_or_known_default()
        .filter(|p| *p != 0)
        .ok_or(IO_ERROR)?;
    let named_local = host.eq_ignore_ascii_case("localhost");
    let literal = host.parse::<IpAddr>().ok();
    let local = cfg!(any(test, feature = "loopback-tests"))
        && (named_local || literal.is_some_and(|ip| ip.to_canonical().is_loopback()));
    let addresses = if named_local {
        vec![
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        ]
    } else if let Some(ip) = literal {
        vec![SocketAddr::new(ip, port)]
    } else {
        lookup_host((host, port))
            .await
            .map_err(|_| IO_ERROR)?
            .take(16)
            .collect()
    };
    let addresses: Vec<_> = addresses
        .into_iter()
        .filter(|a| allowed(*a, local))
        .collect();
    if addresses.is_empty() {
        return Err(IO_ERROR.into());
    }
    let mut peers = if url.scheme() == "udp" {
        // Try a single address of each family. A blackholed IPv6 route should
        // not block a working IPv4 tracker, or vice versa.
        let v4 = addresses.iter().find(|a| a.is_ipv4()).copied();
        let v6 = addresses.iter().find(|a| a.is_ipv6()).copied();
        let mut first = stream::iter(v4.into_iter().chain(v6))
            .map(|addr| udp(addr, &url, request))
            .buffer_unordered(2);
        loop {
            match first.next().await {
                Some(Ok(peers)) => break peers,
                Some(Err(_)) => continue,
                None => return Err(IO_ERROR.into()),
            }
        }
    } else {
        http(url, &addresses, request).await?
    };
    let mut seen = HashSet::new();
    peers.retain(|a| {
        allowed(*a, local) && !(a.ip().is_loopback() && a.port() == request.port) && seen.insert(*a)
    });
    peers.truncate(MAX_PEERS);
    Ok(peers)
}

fn encode(raw: &Hash) -> String {
    let mut s = String::with_capacity(raw.len() * 3);
    for byte in raw {
        write!(&mut s, "%{byte:02X}").expect("formatting a byte to a String");
    }
    s
}

async fn http(mut url: Url, addresses: &[SocketAddr], request: Request) -> Result<Vec<SocketAddr>> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .resolve_to_addrs(url.host_str().ok_or(IO_ERROR)?, addresses)
        .user_agent(concat!("TVTime/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| IO_ERROR)?;
    let existing = url
        .query()
        .filter(|q| !q.is_empty())
        .map_or_else(String::new, |q| format!("{q}&"));
    let event = if request.left == 0 {
        "completed"
    } else {
        "started"
    };
    url.set_query(Some(&format!(
        "{existing}info_hash={}&peer_id={}&port={}&downloaded=0&left={}&uploaded={}&compact=1&numwant=80&key={:08x}&event={event}",
        encode(&request.hash),encode(&request.id),request.port,request.left,request.uploaded,request.key
    )));
    let mut res = client.get(url).send().await.map_err(|_| IO_ERROR)?;
    if !res.status().is_success() || res.content_length().is_some_and(|v| v > MAX_BODY as u64) {
        return Err(IO_ERROR.into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|_| IO_ERROR)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(INVALID.into());
        }
        body.extend_from_slice(&chunk);
    }
    decode(&body, request.id)
}

fn decode(bytes: &[u8], id: Hash) -> Result<Vec<SocketAddr>> {
    let mut decoder = Decoder::new(bytes).with_max_depth(6);
    let root = decoder.next_object().map_err(|_| INVALID)?.ok_or(INVALID)?;
    let Value::Dict(response) = Value::decode_bencode_object(root).map_err(|_| INVALID)? else {
        return Err(INVALID.into());
    };
    if decoder.next_object().map_err(|_| INVALID)?.is_some()
        || response.contains_key(b"failure reason".as_slice())
    {
        return Err(INVALID.into());
    }
    let mut result = Vec::new();
    let mut found = false;
    for (name, v6) in [(b"peers".as_slice(), false), (b"peers6".as_slice(), true)] {
        let Some(value) = response.get(name) else {
            continue;
        };
        found = true;
        match value {
            Value::Bytes(raw) => result.extend(compact(raw, v6)?),
            Value::List(items) => {
                for row in items {
                    let Value::Dict(peer) = row else { continue };
                    if matches!(peer.get(b"peer id".as_slice()),Some(Value::Bytes(other)) if other.as_ref()==id)
                    {
                        continue;
                    }
                    let (Some(Value::Bytes(host)), Some(Value::Integer(port))) =
                        (peer.get(b"ip".as_slice()), peer.get(b"port".as_slice()))
                    else {
                        continue;
                    };
                    let Some(ip) = std::str::from_utf8(host)
                        .ok()
                        .and_then(|s| s.parse::<IpAddr>().ok())
                    else {
                        continue;
                    };
                    if let Ok(port) = u16::try_from(*port) {
                        result.push(SocketAddr::new(ip.to_canonical(), port))
                    }
                }
            }
            _ => return Err(INVALID.into()),
        }
    }
    if !found {
        return Err(INVALID.into());
    }
    Ok(result)
}

fn compact(raw: &[u8], v6: bool) -> Result<Vec<SocketAddr>> {
    let len = if v6 { 18 } else { 6 };
    let chunks = raw.chunks_exact(len);
    if !chunks.remainder().is_empty() {
        return Err(INVALID.into());
    }
    chunks
        .map(|a| {
            let ip = if v6 {
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&a[..16]).map_err(|_| INVALID)?,
                ))
                .to_canonical()
            } else {
                IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3]))
            };
            Ok(SocketAddr::new(
                ip,
                u16::from_be_bytes([a[len - 2], a[len - 1]]),
            ))
        })
        .collect()
}

async fn udp(addr: SocketAddr, url: &Url, req: Request) -> Result<Vec<SocketAddr>> {
    let bind = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind).await.map_err(|_| IO_ERROR)?;
    socket.connect(addr).await.map_err(|_| IO_ERROR)?;
    let mut buf = vec![0u8; 65536];
    let mut connect = 0x41727101980_u64.to_be_bytes().to_vec();
    connect.extend_from_slice(&0_u32.to_be_bytes());
    connect.extend_from_slice(&rand::random::<u32>().to_be_bytes());
    let conn = exchange(&socket, &connect, &mut buf).await?;
    let mut announce = conn.get(..8).ok_or(INVALID)?.to_vec();
    announce.extend_from_slice(&1_u32.to_be_bytes());
    announce.extend_from_slice(&rand::random::<u32>().to_be_bytes());
    announce.extend_from_slice(&req.hash);
    announce.extend_from_slice(&req.id);
    announce.extend_from_slice(&0_u64.to_be_bytes()); // downloaded this session
    announce.extend_from_slice(&req.left.to_be_bytes());
    announce.extend_from_slice(&req.uploaded.to_be_bytes());
    announce.extend_from_slice(&(if req.left == 0 { 1_u32 } else { 2_u32 }).to_be_bytes());
    announce.extend_from_slice(&0_u32.to_be_bytes()); // use datagram source IP
    announce.extend_from_slice(&req.key.to_be_bytes());
    announce.extend_from_slice(&80_i32.to_be_bytes());
    announce.extend_from_slice(&req.port.to_be_bytes());
    // BEP 41 carries tracker-specific paths and authentication query strings.
    let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
    if !matches!(path, "" | "/" | "/announce") {
        for part in path.as_bytes().chunks(255) {
            announce.extend_from_slice(&[2, part.len() as u8]);
            announce.extend_from_slice(part);
        }
    }
    let response = exchange(&socket, &announce, &mut buf).await?;
    compact(response.get(12..).ok_or(INVALID)?, addr.is_ipv6())
}

// A connected socket limits replies to the requested source. Match each
// transaction too, ignoring stale datagrams within the outer query deadline.
async fn exchange<'a>(socket: &UdpSocket, request: &[u8], buf: &'a mut [u8]) -> Result<&'a [u8]> {
    socket.send(request).await.map_err(|_| IO_ERROR)?;
    loop {
        let n = socket.recv(buf).await.map_err(|_| IO_ERROR)?;
        if n < 8 || buf[4..8] != request[12..16] {
            continue;
        }
        if buf[..4] != request[8..12] {
            return Err(INVALID.into());
        }
        return Ok(&buf[8..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    const PORT: u16 = 51000;
    const HASH: Hash = [0xff; 20];
    const ID: Hash = [0; 20];

    async fn http_mock(status: &str, payload: &[u8]) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut reply = format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        reply.extend_from_slice(payload);
        let worker = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = vec![];
            while !data.ends_with(b"\r\n\r\n") && data.len() < 8192 {
                data.push(stream.read_u8().await.unwrap());
            }
            let _ = stream.write_all(&reply).await;
            String::from_utf8(data).unwrap()
        });
        (format!("http://{addr}/announce?pass=abc%2B"), worker)
    }

    #[tokio::test]
    async fn compact_http_preserves_binary_query_filters_and_merges() {
        let mut body = b"d8:intervali3600e5:peers24:".to_vec();
        for address in [
            [127, 0, 0, 1, 26, 225],
            [10, 0, 0, 1, 26, 225],
            [127, 0, 0, 1, 0, 0],
            [127, 0, 0, 1, 26, 225],
        ] {
            body.extend_from_slice(&address);
        }
        body.extend_from_slice(b"6:peers618:");
        body.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        body.extend_from_slice(&6882u16.to_be_bytes());
        body.push(b'e');
        let (url, worker) = http_mock("200 OK", &body).await;
        let (bad, failure) = http_mock("200 OK", b"d14:failure reason7:privatee").await;
        let peers = announce(&[url.clone(), url, bad], HASH, ID, PORT, 123, 456)
            .await
            .unwrap();
        assert_eq!(
            peers,
            vec![
                "127.0.0.1:6881".parse::<SocketAddr>().unwrap(),
                "[::1]:6882".parse().unwrap()
            ]
        );
        let req = worker.await.unwrap();
        failure.await.unwrap();
        assert!(req.starts_with("GET /announce?pass=abc%2B&info_hash="));
        assert!(req.contains(&format!(
            "info_hash={}&peer_id={}",
            "%FF".repeat(20),
            "%00".repeat(20)
        )));
        for field in [
            "port=51000",
            "left=123",
            "uploaded=456",
            "compact=1",
            "event=started",
        ] {
            assert!(req.contains(field));
        }
    }

    #[tokio::test]
    async fn noncompact_and_empty_announces() {
        let body=b"d5:peersld2:ip9:127.0.0.17:peer id20:123456789012345678904:porti6881eed2:ip3:::14:porti6882eeee";
        let (url, worker) = http_mock("200 OK", body).await;
        let peers = announce(&[url], HASH, *b"12345678901234567890", PORT, 0, 77)
            .await
            .unwrap();
        assert_eq!(peers, vec!["[::1]:6882".parse::<SocketAddr>().unwrap()]);
        assert!(worker.await.unwrap().contains("event=completed"));
        let (url, _) = http_mock("200 OK", b"d5:peers0:e").await;
        assert!(
            announce(&[url], HASH, ID, PORT, 1, 0)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn udp_handshake_validates_transactions_and_event() {
        for (left, event) in [(0_u64, 1_u32), (99, 2)] {
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let url = format!("udp://{}/announce?token=test", server.local_addr().unwrap());
            let worker = tokio::spawn(async move {
                let mut buf = [0; 512];
                let (size, peer) = server.recv_from(&mut buf).await.unwrap();
                assert_eq!(size, 16);
                assert_eq!(buf[..8], 0x41727101980_u64.to_be_bytes());
                assert_eq!(buf[8..12], [0; 4]);
                let mut reply = buf[8..16].to_vec();
                reply.extend_from_slice(&[13; 8]);
                reply[7] ^= 1;
                server.send_to(&reply, peer).await.unwrap();
                reply[7] ^= 1;
                server.send_to(&reply, peer).await.unwrap();
                let (size, again) = server.recv_from(&mut buf).await.unwrap();
                assert_eq!(again, peer);
                assert_eq!(buf[..8], [13; 8]);
                assert_eq!(buf[8..12], 1_u32.to_be_bytes());
                assert_eq!(buf[16..36], HASH);
                assert_eq!(buf[36..56], ID);
                assert_eq!(buf[56..64], [0; 8]);
                assert_eq!(buf[64..72], left.to_be_bytes());
                assert_eq!(buf[72..80], 777_u64.to_be_bytes());
                assert_eq!(buf[80..84], event.to_be_bytes());
                assert_eq!(buf[96..98], PORT.to_be_bytes());
                assert_eq!(buf[98], 2);
                assert_eq!(usize::from(buf[99]), size - 100);
                assert_eq!(&buf[100..size], b"/announce?token=test");
                let mut reply = buf[8..16].to_vec();
                reply.extend_from_slice(&[0; 12]);
                reply.extend_from_slice(&[127, 0, 0, 1, 26, 225]);
                server.send_to(&reply, peer).await.unwrap();
            });
            let peers = announce(&[url], HASH, ID, PORT, left, 777).await.unwrap();
            assert_eq!(peers, vec!["127.0.0.1:6881".parse::<SocketAddr>().unwrap()]);
            worker.await.unwrap();
        }
    }

    #[tokio::test]
    async fn slow_tracker_does_not_block_a_good_response() {
        let blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let slow = format!("udp://{}/announce", blackhole.local_addr().unwrap());
        let (url, _) = http_mock("200 OK", b"d5:peers6:\x7f\x00\x00\x01\x1a\xe1e").await;
        let peers = timeout(
            Duration::from_secs(2),
            announce(&[slow, url], HASH, ID, PORT, 100, 0),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(peers.len(), 1);
    }
    #[tokio::test]
    async fn invalid_and_oversized_http_responses_are_rejected_without_leaking_tokens() {
        for (status, body) in [
            ("200 OK", vec![b'a'; MAX_BODY + 1]),
            ("302 Found", b"d5:peers0:e".to_vec()),
            ("403 Forbidden", vec![]),
            ("200 OK", b"d14:failure reason3:bade".to_vec()),
        ] {
            let (url, _) = http_mock(status, &body).await;
            let e = announce(&[url], HASH, ID, PORT, 99, 0).await.unwrap_err();
            assert!(!e.contains("pass") && !e.contains("abc"));
        }
    }

    #[tokio::test]
    async fn https_tracker_requires_tls_without_falling_back_to_plaintext() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/announce", listener.local_addr().unwrap());
        let tracker = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0; 3];
            stream.read_exact(&mut header).await.unwrap();
            // TLS handshake record, not a cleartext GET.
            assert_eq!(header[..2], [22, 3]);
        });
        assert!(announce(&[url], HASH, ID, PORT, 1, 0).await.is_err());
        timeout(Duration::from_secs(2), tracker)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn reject_unsafe_targets_before_connecting() {
        let trackers = [
            "http://10.0.0.1/announce",
            "udp://[fe80::1]:6969",
            "http://169.254.169.254",
            "file:///tmp",
            "https://user:pass@localhost/announce",
        ]
        .map(str::to_owned);
        assert!(announce(&trackers, HASH, ID, PORT, 1, 0).await.is_err());
        assert!(announce(&[], HASH, ID, PORT, 1, 0).await.is_err());
    }

    #[test]
    fn reject_malformed_and_private_addresses() {
        let peer = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 6881);
        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(!allowed(peer(ip), false));
            assert!(allowed(peer(ip), true));
        }
        for ip in [
            "0.0.0.0",
            "::",
            "255.255.255.255",
            "10.4.3.2",
            "192.168.0.1",
            "172.24.0.1",
            "::ffff:192.168.1.1",
            "100.64.0.1",
            "169.254.1.1",
            "fe80::1",
            "fc00::1",
            "224.0.0.9",
            "ff02::1",
        ] {
            assert!(!allowed(peer(ip), true));
        }
        assert!(allowed(peer("8.8.8.8"), false));
        assert!(allowed(peer("2606:4700:4700::1111"), false));
        for bad in [
            b"de".as_slice(),
            b"d5:peers0:ee",
            b"d5:peers4:abcde",
            b"d5:peersldeeeeeeee",
            b"d6:peers61:ae",
        ] {
            assert!(decode(bad, ID).is_err());
        }
    }
}
