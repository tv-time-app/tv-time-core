//! Outgoing BEP 29 transport. One connected UDP socket per peer keeps connection
//! IDs, sequence space and retransmission state isolated. The peer owns the
//! driver, so cancellation also closes the UDP socket.
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    net::UdpSocket,
    task::JoinHandle,
    time::{Instant, sleep_until, timeout_at},
};

const DATA: u8 = 0;
const FIN: u8 = 1;
const STATE: u8 = 2;
const RESET: u8 = 3;
const SYN: u8 = 4;
const MSS: usize = 1180;
const BACKLOG: usize = 256 * 1024;
const SLOTS: u16 = 128;
const IDLE: Duration = Duration::from_secs(90);

struct Packet<'a> {
    kind: u8,
    id: u16,
    timestamp: u32,
    delay: u32,
    window: u32,
    seq: u16,
    ack: u16,
    sack: &'a [u8],
    bytes: &'a [u8],
}
impl<'a> Packet<'a> {
    fn parse(buf: &'a [u8]) -> Option<Self> {
        let header = buf.get(..20)?;
        let kind = header[0] >> 4;
        if header[0] & 15 != 1 || kind > SYN {
            return None;
        }
        let mut bytes = &buf[20..];
        let mut ext = header[1];
        let mut sack: &[u8] = &[];
        while ext != 0 {
            let [next, len, rest @ ..] = bytes else {
                return None;
            };
            let len = *len as usize;
            let body = rest.get(..len)?;
            if ext == 1 {
                if len == 0 || !len.is_multiple_of(4) || !sack.is_empty() {
                    return None;
                }
                sack = body;
            }
            ext = *next;
            bytes = &rest[len..];
        }
        if (kind == DATA && bytes.is_empty()) || (!matches!(kind, DATA | FIN) && !bytes.is_empty())
        {
            return None;
        }
        Some(Self {
            kind,
            id: u16::from_be_bytes(header[2..4].try_into().ok()?),
            timestamp: u32::from_be_bytes(header[4..8].try_into().ok()?),
            delay: u32::from_be_bytes(header[8..12].try_into().ok()?),
            window: u32::from_be_bytes(header[12..16].try_into().ok()?),
            seq: u16::from_be_bytes(header[16..18].try_into().ok()?),
            ack: u16::from_be_bytes(header[18..20].try_into().ok()?),
            sack,
            bytes,
        })
    }
    fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(20 + self.bytes.len() + self.sack.len() + 2);
        buf.push((self.kind << 4) | 1);
        buf.push(u8::from(!self.sack.is_empty()));
        buf.extend(self.id.to_be_bytes());
        buf.extend(self.timestamp.to_be_bytes());
        buf.extend(self.delay.to_be_bytes());
        buf.extend(self.window.to_be_bytes());
        buf.extend(self.seq.to_be_bytes());
        buf.extend(self.ack.to_be_bytes());
        if !self.sack.is_empty() {
            buf.extend([0, self.sack.len() as u8]);
            buf.extend(self.sack);
        }
        buf.extend(self.bytes);
        buf
    }
    fn acknowledges(&self, seq: u16) -> bool {
        let offset = seq.wrapping_sub(self.ack);
        if offset == 0 || offset > 32768 {
            return true;
        }
        let Some(bit) = offset.checked_sub(2) else {
            return false;
        };
        self.sack
            .get(usize::from(bit / 8))
            .is_some_and(|b| b & (1 << (bit % 8)) != 0)
    }
}

struct Sent {
    seq: u16,
    data: Vec<u8>,
    at: Instant,
    retries: u8,
}
struct Flow {
    cwnd: usize,
    remote: u32,
    rtt: Option<f64>,
    variance: f64,
    minima: VecDeque<(Instant, u32)>,
    ack: u16,
    dupes: u8,
}
impl Flow {
    fn new(remote: u32) -> Self {
        Self {
            cwnd: 2 * MSS,
            remote,
            rtt: None,
            variance: 0.,
            minima: VecDeque::new(),
            ack: 1,
            dupes: 0,
        }
    }
    fn rto(&self) -> Duration {
        Duration::from_secs_f64(
            self.rtt
                .map_or(1., |n| (n + 4. * self.variance).clamp(0.5, 6.)),
        )
    }
    fn sample(&mut self, rtt: f64) {
        if let Some(last) = self.rtt {
            self.variance += (f64::abs(last - rtt) - self.variance) * 0.25;
            self.rtt = Some(last + (rtt - last) * 0.125)
        } else {
            self.rtt = Some(rtt);
            self.variance = rtt / 2.
        }
    }
    fn update(&mut self, p: &Packet<'_>, next: u16, inflight: &mut VecDeque<Sent>) {
        // Do not let an acknowledgment retire data we haven't sent yet.
        if p.ack.wrapping_sub(self.ack) > next.wrapping_sub(1).wrapping_sub(self.ack) {
            return;
        }
        self.remote = p.window;
        if p.ack != self.ack {
            self.ack = p.ack;
            self.dupes = 0;
        } else if p.kind == STATE && !inflight.is_empty() {
            self.dupes = self.dupes.saturating_add(1)
        }
        let mut bytes = 0;
        inflight.retain(|sent| {
            if !p.acknowledges(sent.seq) {
                return true;
            }
            if sent.retries == 0 {
                self.sample(sent.at.elapsed().as_secs_f64());
            }
            bytes += sent.data.len();
            false
        });
        if bytes == 0 {
            return;
        }
        // Track the minimum one-way delay in one-second buckets. Values wrap
        // with the u32 microsecond clock and may include a large clock offset.
        let now = Instant::now();
        self.minima
            .retain(|(t, _)| now.duration_since(*t).as_secs() < 120);
        if let Some((stamp, d)) = self.minima.back_mut()
            && now.duration_since(*stamp).as_secs() == 0
        {
            if (p.delay.wrapping_sub(*d) as i32) < 0 {
                *d = p.delay;
            }
        } else {
            self.minima.push_back((now, p.delay));
        }
        let delay = self
            .minima
            .iter()
            .map(|(_, d)| p.delay.wrapping_sub(*d) as i32)
            .max()
            .unwrap_or(0);
        let factor = (1. - f64::from(delay) / 100_000.).clamp(-1., 1.);
        let gain = factor * MSS as f64 * bytes.min(self.cwnd) as f64 / self.cwnd as f64;
        self.cwnd = (self.cwnd as f64 + gain).clamp(150., (MSS * 32) as f64) as usize;
        if p.sack.iter().map(|x| x.count_ones()).sum::<u32>() >= 3
            && inflight.front().is_some_and(|first| first.retries == 0)
        {
            self.dupes = 3;
        }
    }
}

struct Connection {
    socket: UdpSocket,
    epoch: Instant,
    recv_id: u16,
    next: u16,
    ack: u16,
    delay: u32,
    buffered: HashMap<u16, (Vec<u8>, bool)>,
    held: usize,
    active: bool,
}
impl Connection {
    fn stamp(&self) -> u32 {
        self.epoch.elapsed().as_micros() as u32
    }
    fn frame(&self, kind: u8, seq: u16, bytes: &[u8]) -> Vec<u8> {
        let mut mask = [0_u8; 16];
        for seq in self.buffered.keys() {
            let bit = seq.wrapping_sub(self.ack).wrapping_sub(2) as usize;
            if bit < 128 {
                mask[bit / 8] |= 1 << (bit % 8);
            }
        }
        Packet {
            kind,
            id: if kind == SYN {
                self.recv_id
            } else {
                self.recv_id.wrapping_add(1)
            },
            timestamp: self.stamp(),
            delay: self.delay,
            window: (BACKLOG - self.held) as u32,
            seq,
            ack: self.ack,
            sack: if self.buffered.is_empty() { &[] } else { &mask },
            bytes,
        }
        .encode()
    }
    async fn send(&self, kind: u8, seq: u16, bytes: &[u8]) -> io::Result<()> {
        self.socket.send(&self.frame(kind, seq, bytes)).await?;
        Ok(())
    }
    async fn open(&mut self) -> io::Result<Flow> {
        let mut buf = [0u8; 2048];
        for wait in [1, 2, 4] {
            self.send(SYN, 1, &[]).await?;
            let deadline = Instant::now() + Duration::from_secs(wait);
            while let Ok(ret) = timeout_at(deadline, self.socket.recv(&mut buf)).await {
                let Some(p) = Packet::parse(&buf[..ret?]) else {
                    continue;
                };
                if p.id != self.recv_id || p.ack != 1 {
                    continue;
                }
                if p.kind == RESET {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                if p.kind == STATE {
                    self.delay = self.stamp().wrapping_sub(p.timestamp);
                    // A STATE does not consume a data sequence number.
                    self.ack = p.seq.wrapping_sub(1);
                    self.active = true;
                    return Ok(Flow::new(p.window));
                }
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }
    async fn deliver(&mut self, p: Packet<'_>, pipe: &mut DuplexStream) -> io::Result<bool> {
        let distance = p.seq.wrapping_sub(self.ack);
        let mut fin = false;
        if distance == 1 {
            pipe.write_all(p.bytes).await?;
            self.ack = p.seq;
            fin = p.kind == FIN;
            while !fin {
                let n = self.ack.wrapping_add(1);
                let Some((data, end)) = self.buffered.remove(&n) else {
                    break;
                };
                self.held -= data.len();
                pipe.write_all(&data).await?;
                self.ack = n;
                fin = end;
            }
        } else if (2..=SLOTS).contains(&distance)
            && self.held + p.bytes.len() <= BACKLOG
            && !self.buffered.contains_key(&p.seq)
        {
            self.held += p.bytes.len();
            self.buffered
                .insert(p.seq, (p.bytes.to_vec(), p.kind == FIN));
        }
        self.send(STATE, self.next, &[]).await?;
        Ok(fin)
    }
    async fn drive(mut self, mut pipe: DuplexStream, mut flow: Flow) -> io::Result<()> {
        let mut out = VecDeque::<Sent>::new();
        let mut data = vec![0; MSS];
        let mut buf = vec![0; 65536];
        let mut idle = Instant::now() + IDLE;
        loop {
            let max = flow.cwnd.min(flow.remote as usize);
            let available = max
                .saturating_sub(out.iter().map(|s| s.data.len()).sum::<usize>())
                .min(MSS);
            let mut deadline = idle;
            if let Some(front) = out.front() {
                let timer = front.at + flow.rto() * (1u32 << front.retries);
                deadline = deadline.min(if flow.dupes >= 3 {
                    Instant::now()
                } else {
                    timer
                });
            }
            tokio::select! {
                _ = sleep_until(deadline) => {
                    if Instant::now() >= idle {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    let Some(first) = out.front_mut() else { continue };
                    if first.retries >= 4 {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    flow.cwnd = if flow.dupes >= 3 { (flow.cwnd / 2).max(150) } else { 150 };
                    flow.dupes = 0;
                    self.send(DATA, first.seq, &first.data).await?;
                    first.at = Instant::now();
                    first.retries += 1;
                }
                n = pipe.read(&mut data[..available]), if available > 0 && out.len() < 64 => {
                    let n = n?;
                    if n == 0 { return Ok(()) }
                    self.send(DATA, self.next, &data[..n]).await?;
                    out.push_back(Sent {
                        seq: self.next,
                        data: data[..n].to_vec(),
                        at: Instant::now(),
                        retries: 0,
                    });
                    self.next = self.next.wrapping_add(1);
                }
                n = self.socket.recv(&mut buf) => {
                    let Some(p) = Packet::parse(&buf[..n?]) else { continue };
                    if p.id != self.recv_id || p.kind == SYN { continue }
                    if p.kind == RESET {
                        self.active = false;
                        return Err(io::ErrorKind::ConnectionReset.into());
                    }
                    self.delay = self.stamp().wrapping_sub(p.timestamp);
                    idle = Instant::now() + IDLE;
                    flow.update(&p, self.next, &mut out);
                    if matches!(p.kind, DATA | FIN)
                        && timeout_at(idle, self.deliver(p, &mut pipe)).await?? {
                        return Ok(());
                    }
                }
            }
        }
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        if self.active {
            let _ = self.socket.try_send(&self.frame(FIN, self.next, &[]));
        }
    }
}
pub(crate) struct Stream {
    pipe: DuplexStream,
    task: JoinHandle<io::Result<()>>,
}
impl Stream {
    pub(crate) async fn connect(addr: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(if addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })
        .await?;
        socket.connect(addr).await?;
        let mut connection = Connection {
            socket,
            epoch: Instant::now(),
            recv_id: rand::random(),
            next: 2,
            ack: 0,
            delay: 0,
            buffered: HashMap::new(),
            held: 0,
            active: false,
        };
        let flow = connection.open().await?;
        let (pipe, endpoint) = tokio::io::duplex(BACKLOG);
        let task = tokio::spawn(connection.drive(endpoint, flow));
        Ok(Self { pipe, task })
    }
}
impl Drop for Stream {
    fn drop(&mut self) {
        self.task.abort()
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_read(cx, dst)
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.pipe).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;
    fn packet(kind: u8, id: u16, seq: u16, ack: u16, bytes: &[u8]) -> Vec<u8> {
        Packet {
            kind,
            id,
            seq,
            ack,
            window: 65535,
            timestamp: 99,
            delay: 20,
            sack: &[],
            bytes,
        }
        .encode()
    }
    #[test]
    fn malformed_extensions_and_wrong_versions() {
        let data = packet(DATA, 5, 100, 1, b"x");
        for n in 0..data.len() {
            assert!(Packet::parse(&data[..n]).is_none());
        }
        let mut bad = data.clone();
        bad[0] = 2;
        assert!(Packet::parse(&bad).is_none());
        bad = data;
        bad[1] = 1;
        bad.extend([3, 0, 0, 0]);
        assert!(Packet::parse(&bad).is_none());
    }
    #[test]
    fn sack_cumulative_wrap_and_forged_ack() {
        let mut out = VecDeque::from_iter([65535, 0, 1, 2].map(|seq| Sent {
            seq,
            data: vec![1],
            at: Instant::now(),
            retries: 0,
        }));
        let mut flow = Flow::new(65535);
        flow.ack = 65534;
        let regular = packet(STATE, 99, 75, 100, &[]);
        let mut p = Packet::parse(&regular).unwrap();
        flow.update(&p, 3, &mut out);
        assert_eq!(out.len(), 4);
        p.ack = 65535;
        p.sack = &[1, 0, 0, 0];
        flow.update(&p, 3, &mut out);
        assert_eq!(out.iter().map(|s| s.seq).collect::<Vec<_>>(), [0, 2]);
        assert!(flow.rto() >= Duration::from_millis(500));
    }
    async fn recv(s: &UdpSocket) -> Vec<u8> {
        let mut buf = vec![0; 2048];
        let n = timeout(Duration::from_secs(3), s.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        buf.truncate(n);
        buf
    }
    async fn server(s: &UdpSocket) -> u16 {
        let mut syn = [0; 64];
        let (n, addr) = timeout(Duration::from_secs(3), s.recv_from(&mut syn))
            .await
            .unwrap()
            .unwrap();
        let start = Packet::parse(&syn[..n]).unwrap();
        assert_eq!((start.kind, start.seq), (SYN, 1));
        s.connect(addr).await.unwrap();
        s.send(&packet(STATE, start.id, 65535, 1, &[]))
            .await
            .unwrap();
        start.id
    }
    #[tokio::test]
    async fn reorder_and_retransmit_lost_data_before_fin() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let remote = tokio::spawn(async move {
            let id = server(&socket).await;
            let first = recv(&socket).await;
            let original = Packet::parse(&first).unwrap();
            assert_eq!(
                (original.id, original.seq, original.ack),
                (id.wrapping_add(1), 2, 65534)
            );
            assert_eq!(original.bytes, b"hello");
            // Drop first packet; repeat must preserve payload and sequence.
            let retry = recv(&socket).await;
            let retransmitted = Packet::parse(&retry).unwrap();
            assert_eq!(retransmitted.seq, original.seq);
            assert_eq!(retransmitted.bytes, original.bytes);
            socket
                .send(&packet(RESET, id.wrapping_add(1), 0, 2, &[]))
                .await
                .unwrap();
            for _ in 0..2 {
                socket
                    .send(&packet(DATA, id, 0, 2, b"world"))
                    .await
                    .unwrap();
                let bytes = recv(&socket).await;
                let ack = Packet::parse(&bytes).unwrap();
                assert_eq!(ack.ack, 65534);
                assert_eq!(ack.sack[0], 1);
            }
            socket.send(&packet(FIN, id, 1, 2, &[])).await.unwrap();
            socket
                .send(&packet(DATA, id, 65535, 2, b"hello "))
                .await
                .unwrap();
            let _ = recv(&socket).await;
            let ack = recv(&socket).await;
            assert_eq!(Packet::parse(&ack).unwrap().ack, 1);
        });
        let mut stream = Stream::connect(addr).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut bytes = vec![];
        timeout(Duration::from_secs(4), stream.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        remote.await.unwrap();
        assert_eq!(bytes, b"hello world")
    }
    #[tokio::test]
    async fn valid_reset_ends_read() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let remote = tokio::spawn(async move {
            let id = server(&socket).await;
            let _ = recv(&socket).await;
            socket.send(&packet(RESET, id, 0, 2, &[])).await.unwrap();
        });
        let mut stream = Stream::connect(addr).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        let result = timeout(Duration::from_secs(2), stream.read_u8())
            .await
            .unwrap();
        assert!(result.is_err());
        remote.await.unwrap();
    }

    #[tokio::test]
    async fn dropped_stream_closes_driver_and_emits_fin() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let remote = tokio::spawn(async move {
            let id = server(&socket).await;
            let bytes = recv(&socket).await;
            let fin = Packet::parse(&bytes).unwrap();
            assert_eq!((fin.kind, fin.id), (FIN, id.wrapping_add(1)));
        });
        let stream = Stream::connect(addr).await.unwrap();
        let abort_handle = stream.task.abort_handle();
        drop(stream);
        remote.await.unwrap();
        timeout(Duration::from_secs(1), async {
            while !abort_handle.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}
