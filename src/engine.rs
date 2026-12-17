//! A worker owns a peer connection until a piece is committed. Network work
//! stays in this future, so dropping it closes sockets and cancels discovery.
use crate::{
    Hash, Job, Meta, Options, Progress, Result, Source, dht, discovery, meta, storage, wire,
};
use futures::{
    StreamExt,
    stream::{self, FuturesUnordered},
};
use std::{collections::VecDeque, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::watch,
    time::{Instant, timeout},
};

fn peer_id() -> Hash {
    let mut id = rand::random::<Hash>();
    id[..8].copy_from_slice(b"-TT0100-");
    id
}
async fn discover(
    hash: Hash,
    id: Hash,
    trackers: &[String],
    private: bool,
    left: u64,
    port: u16,
) -> Vec<SocketAddr> {
    let tracker = discovery::announce(trackers, hash, id, port, left, 0);
    let public = async {
        if private {
            Vec::new()
        } else {
            dht::lookup(hash).await
        }
    };
    tokio::pin!(tracker, public);
    tokio::select! {
        result=&mut tracker=>{
            let v=result.unwrap_or_default();
            if v.is_empty(){public.await}else{v}
        }
        v=&mut public=>if v.is_empty(){tracker.await.unwrap_or_default()}else{v}
    }
}
// Give TCP a short head start. Never wait for a full TCP timeout
// before attempting UDP, and cancel the losing connection on success.
async fn dial(addr: SocketAddr, hash: Hash, id: Hash) -> Result<wire::Peer> {
    let tcp = wire::Peer::connect(addr, hash, id);
    let udp = async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        wire::Peer::connect_utp(addr, hash, id).await
    };
    tokio::pin!(tcp, udp);
    tokio::select! {
        state=&mut tcp=>match state{Ok(peer)=>Ok(peer),Err(_)=>udp.await},
        state=&mut udp=>match state{Ok(peer)=>Ok(peer),Err(_)=>tcp.await}
    }
}

async fn peer_meta(addr: SocketAddr, magnet: &crate::Magnet, id: Hash) -> Result<Meta> {
    let mut peer = dial(addr, magnet.hash, id).await?;
    let info = peer.metadata().await?;
    if let Some(full) = magnet.v2 {
        use sha2::{Digest, Sha256};
        if Sha256::digest(&info)[..] != full {
            return Err("Mismatched v2 magnet digest".into());
        }
        if full[..20] == magnet.hash {
            let mut layers = std::collections::BTreeMap::new();
            for (root, base, count) in crate::v2::required_layers(&info, full)? {
                layers.insert(root, peer.piece_layer(root, base, count).await?);
            }
            return crate::v2::from_layers(&info, full, magnet.trackers.clone(), layers);
        }
    }
    meta::from_info(&info, magnet.hash, magnet.trackers.clone())
}

/// Resolve raw metainfo or fetch it over the peer extension protocol.
/// A private source never falls back to public DHT discovery.
pub async fn resolve(source: Source) -> Result<(Meta, Vec<SocketAddr>)> {
    let private = matches!(source, Source::PrivateMagnet(_) | Source::PrivateTorrent(_));
    let uri = match source {
        Source::Torrent(raw) | Source::PrivateTorrent(raw) => {
            let mut m = meta::parse(&raw)?;
            m.private |= private;
            return Ok((m, vec![]));
        }
        Source::Magnet(uri) | Source::PrivateMagnet(uri) => uri,
    };
    let m = meta::magnet(&uri)?;
    let id = peer_id();
    let mut peers: Vec<_> = m
        .peers
        .iter()
        .copied()
        .filter(|a| dht::public_peer(*a))
        .collect();
    if peers.is_empty() {
        peers = discover(m.hash, id, &m.trackers, private, 1, 6881).await;
    }
    let mut requests = stream::iter(peers.iter().copied().take(40))
        .map(|addr| peer_meta(addr, &m, id))
        .buffer_unordered(6);
    while let Some(result) = requests.next().await {
        if let Ok(mut parsed) = result {
            parsed.private |= private;
            drop(requests);
            return Ok((parsed, peers));
        }
    }
    Err("No reachable peer supplied valid metadata. Try another source.".into())
}

// Connecting to a dead peer must never reserve the first video piece.
// Only assign work after the handshake and initial availability exchange.
async fn connect(addr: SocketAddr, hash: Hash, id: Hash) -> (SocketAddr, Result<wire::Peer>) {
    let result = async {
        let mut peer = dial(addr, hash, id).await?;
        peer.unchoked().await?;
        Ok(peer)
    }
    .await;
    (addr, result)
}

async fn fetch(
    mut peer: wire::Peer,
    addr: SocketAddr,
    job: Arc<Job>,
    index: u32,
    cap: u64,
) -> (u32, SocketAddr, Result<wire::Peer>) {
    let result = async {
        let m = &job.meta;
        let bytes = peer.piece(index, m.wire_piece_len(index), cap).await?;
        let guard = crate::queue::writer_guard();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            storage::write_piece(&job.root, &job.meta, index, &bytes, &job.selected)
        })
        .await
        .map_err(|_| "Storage task interrupted")??;
        Ok(peer)
    }
    .await;
    (index, addr, result)
}
pub async fn run(job: Job, options: Options, progress: watch::Sender<Progress>) -> Result<()> {
    if job.meta.piece_length == 0
        || job.total == 0
        || job.meta.pieces.len() as u64 != job.meta.total.div_ceil(job.meta.piece_length as u64)
    {
        return Err("Invalid download layout".into());
    }
    let id = peer_id();
    let job = Arc::new(job);
    let m = &job.meta;
    let check = job.clone();
    let signal = progress.clone();
    let (mut missing, mut done) = tokio::task::spawn_blocking(move || {
        let mut missing = VecDeque::new();
        let mut done = 0;
        for i in 0..check.meta.pieces.len() as u32 {
            if signal.is_closed() {
                break;
            }
            let count = storage::wanted(&check.meta, i, &check.selected);
            if count == 0 {
                continue;
            }
            if storage::verified(&check.root, &check.meta, i, &check.selected) {
                done += count
            } else {
                missing.push_back(i)
            }
        }
        // MP4/MOV indexes may live at the end of a file. Fetch both
        // boundaries of the primary video before the remaining pieces.
        if let Some((_, file)) = check
            .meta
            .files
            .iter()
            .enumerate()
            .filter(|(i, f)| {
                f.length > 0 && (check.selected.is_empty() || check.selected.contains(i))
            })
            .max_by_key(|(_, f)| f.length)
        {
            let size = check.meta.piece_length as u64;
            let first = (file.offset / size) as u32;
            let last = ((file.offset + file.length - 1) / size) as u32;
            missing
                .make_contiguous()
                .sort_unstable_by_key(|i| match *i {
                    x if x == first => (0, x),
                    x if x == last => (1, x),
                    x if (first..=last).contains(&x) => (2, x),
                    x => (3, x),
                });
        }
        (missing, done)
    })
    .await
    .map_err(|_| "Verification interrupted")?;
    progress.send_modify(|s| s.done = done);
    let mut addresses = VecDeque::from(job.peers.clone());
    let mut connecting = FuturesUnordered::new();
    let mut ready: VecDeque<(SocketAddr, wire::Peer)> = VecDeque::new();
    let mut pending = FuturesUnordered::new();
    let mut rounds = 0;
    let mut last_error =
        String::from("No peers available. Resume to retry or choose another source.");
    let mut meter = (Instant::now(), done, 0);
    let parallel = if options.download_bps > 0 {
        1
    } else {
        (64 * 1024 * 1024 / m.piece_length).clamp(1, 8) as usize
    };
    while !missing.is_empty() || !pending.is_empty() {
        if ready.is_empty() && pending.is_empty() && connecting.is_empty() && addresses.is_empty() {
            if rounds >= 3 {
                return Err(last_error);
            }
            if rounds > 0 {
                tokio::time::sleep(Duration::from_secs(2)).await
            }
            let peers = discover(
                m.hash,
                id,
                &m.trackers,
                m.private,
                m.payload_total().saturating_sub(done),
                6881,
            )
            .await;
            addresses.extend(peers.into_iter().take(64));
            rounds += 1;
        }
        while pending.len() < parallel && !ready.is_empty() && !missing.is_empty() {
            let (addr, peer) = ready.pop_front().unwrap();
            let Some(pos) = missing
                .iter()
                .position(|i| peer.has_piece(*i) != Some(false))
            else {
                continue;
            };
            let i = missing.remove(pos).unwrap();
            pending.push(fetch(peer, addr, job.clone(), i, options.download_bps));
        }
        while !missing.is_empty() && connecting.len() + pending.len() < parallel {
            let Some(addr) = addresses.pop_front() else {
                break;
            };
            connecting.push(connect(addr, m.hash, id));
        }
        let (index, addr, result) = tokio::select! {
            Some((addr, result)) = connecting.next(), if !missing.is_empty() => {
                match result {
                    Ok(peer) => ready.push_back((addr, peer)),
                    Err(e) => last_error = e,
                }
                continue;
            }
            Some(piece) = pending.next() => piece,
            else => continue,
        };
        match result {
            Ok(peer) => {
                done += storage::wanted(m, index, &job.selected);
                rounds = 0;
                let elapsed = meter.0.elapsed().as_secs_f64();
                if elapsed >= 0.35 {
                    meter = (
                        Instant::now(),
                        done,
                        ((done - meter.1) as f64 / elapsed) as u64,
                    )
                }
                progress.send_modify(|s| {
                    s.done = done;
                    s.speed = meter.2
                });
                ready.push_front((addr, peer));
            }
            Err(e) => {
                last_error = e;
                // A gap in the playback window takes priority over later data.
                missing.push_front(index);
            }
        }
    }
    if done != job.total {
        return Err("Incomplete file selection".into());
    }
    progress.send_modify(|s| {
        s.speed = 0;
        s.verified = true
    });
    if options.seed && done == m.payload_total() {
        let local = m.private
            && m.trackers.iter().all(|t| {
                url::Url::parse(t).ok().is_some_and(|u| {
                    matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
                })
            });
        let listener = TcpListener::bind(if local { "127.0.0.1:0" } else { "0.0.0.0:0" })
            .await
            .map_err(|_| "Unable to open seeding port")?;
        let port = listener
            .local_addr()
            .map_err(|_| "No local address")?
            .port();
        let meta = Arc::new(m.clone());
        let mut interval = tokio::time::interval(Duration::from_secs(1800));
        loop {
            tokio::select! {
                _=interval.tick()=>{
                    let uploaded=progress.borrow().uploaded;
                    let _=discovery::announce(&m.trackers,m.hash,id,port,0,uploaded).await;
                }
                accepted=listener.accept()=>{
                    let (stream,_)=accepted.map_err(|_|"Seed listener closed")?;
                    if let Ok(Ok(bytes))=timeout(Duration::from_secs(900),wire::seed(stream,meta.clone(),job.root.clone(),id,options.upload_bps)).await{
                        progress.send_modify(|s|s.uploaded+=bytes);
                    }
                }
            }
        }
    }
    Ok(())
}
