//! BitTorrent framing over TCP or uTP (BEP 3 and 29), extension negotiation (BEP 10), and
//! exchange of raw info dictionaries (BEP 9). A connection has one reader.
//! Drop the connection if an exchange times out or is cancelled mid-frame.

use crate::{Hash, Meta, Result};
use bendy::decoding::Decoder;
use sha1::{Digest, Sha1};
use std::{io, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep_until, timeout, timeout_at},
};

const BLOCK: usize = 16 * 1024;
const MAX_INFO: usize = 8 * 1024 * 1024;
const MAX_PIECE: usize = 32 * 1024 * 1024;
const MAX_FRAME: usize = 256 * 1024;
const WINDOW: usize = 8;
const CONNECT: Duration = Duration::from_secs(10);
const STALL: Duration = Duration::from_secs(30);
const UT_METADATA: u8 = 1;
const PREFIX: &[u8; 20] = b"\x13BitTorrent protocol";
const BAD_EXT: &str = "Malformed BitTorrent extension message";

fn handshake(hash: Hash, id: Hash) -> [u8; 68] {
    let mut msg = [0; 68];
    msg[..20].copy_from_slice(PREFIX);
    msg[25] = 0x10;
    msg[28..48].copy_from_slice(&hash);
    msg[48..].copy_from_slice(&id);
    msg
}

trait Transport: AsyncRead + AsyncWrite + Send + Sync + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Sync + Unpin> Transport for T {}

async fn identify(stream: &mut impl Transport, hash: Hash, id: Hash) -> Result<bool> {
    let mut msg = [0; 68];
    timeout(CONNECT, stream.read_exact(&mut msg))
        .await
        .map_err(|_| "Peer handshake timed out")?
        .map_err(|e| format!("Peer handshake failed ({e})"))?;
    if &msg[..20] != PREFIX || msg[28..48] != hash || msg[48..] == id {
        return Err("Wrong torrent, protocol or self connection".into());
    }
    Ok(msg[25] & 0x10 != 0)
}

async fn write(stream: &mut impl Transport, data: &[u8]) -> Result<()> {
    timeout(STALL, stream.write_all(data))
        .await
        .map_err(|_| "Peer write timed out")?
        .map_err(|e| format!("Peer write failed ({e})"))
}

async fn send(stream: &mut impl Transport, header: &[u8], data: &[u8]) -> Result<()> {
    let len = header.len() + data.len();
    if len > MAX_FRAME {
        return Err("Peer message too large".into());
    }
    let mut frame = Vec::with_capacity(len + 4);
    frame.extend_from_slice(&(len as u32).to_be_bytes());
    frame.extend_from_slice(header);
    frame.extend_from_slice(data);
    write(stream, &frame).await
}

// Read the full frame under one deadline. A keepalive has an empty payload,
// while EOF is distinct and ends a seeding session normally.
async fn receive(stream: &mut impl Transport, deadline: Instant) -> Result<Option<Vec<u8>>> {
    if Instant::now() >= deadline {
        return Err("Peer stalled".into());
    }
    timeout_at(deadline, async {
        let len = match stream.read_u32().await {
            Ok(value) => value as usize,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(format!("Could not read peer message ({e})")),
        };
        if len > MAX_FRAME {
            return Err("Peer message too large".into());
        }
        let mut buf = vec![0; len];
        stream
            .read_exact(&mut buf)
            .await
            .map_err(|_| "Incomplete peer message")?;
        Ok(Some(buf))
    })
    .await
    .map_err(|_| "Peer stalled")?
}

async fn advertise(stream: &mut impl Transport, size: Option<usize>) -> Result<()> {
    let mut header = format!("d1:md11:ut_metadatai{UT_METADATA}ee");
    if let Some(n) = size {
        header.push_str(&format!("13:metadata_sizei{n}e"));
    }
    header.push('e');
    send(stream, &[20, 0], header.as_bytes()).await
}

#[derive(Default)]
struct Extension {
    // This ID is for outgoing messages. Incoming messages use UT_METADATA.
    id: Option<u8>,
    size: Option<usize>,
    window: Option<usize>,
    kind: Option<usize>,
    piece: Option<usize>,
    total: Option<usize>,
}

fn extension(bytes: &[u8]) -> Result<(Extension, &[u8])> {
    let mut decoder = Decoder::new(bytes).with_max_depth(12);
    let mut dict = decoder
        .next_object()
        .map_err(|_| BAD_EXT)?
        .ok_or(BAD_EXT)?
        .try_into_dictionary()
        .map_err(|_| BAD_EXT)?;
    let mut ext = Extension::default();
    while let Some((key, value)) = dict.next_pair().map_err(|_| BAD_EXT)? {
        let field = match key {
            b"m" => {
                let mut map = value.try_into_dictionary().map_err(|_| BAD_EXT)?;
                while let Some((name, id)) = map.next_pair().map_err(|_| BAD_EXT)? {
                    if name == b"ut_metadata" {
                        ext.id = Some(
                            id.try_into_integer()
                                .map_err(|_| BAD_EXT)?
                                .parse()
                                .map_err(|_| BAD_EXT)?,
                        );
                    }
                }
                continue;
            }
            b"metadata_size" => &mut ext.size,
            b"reqq" => &mut ext.window,
            b"msg_type" => &mut ext.kind,
            b"piece" => &mut ext.piece,
            b"total_size" => &mut ext.total,
            _ => continue,
        };
        *field = Some(
            value
                .try_into_integer()
                .map_err(|_| BAD_EXT)?
                .parse()
                .map_err(|_| BAD_EXT)?,
        );
    }
    let n = dict.into_raw().map_err(|_| BAD_EXT)?.len();
    Ok((ext, &bytes[n..]))
}

fn block_header(kind: u8, index: u32, offset: usize, size: usize) -> [u8; 13] {
    let mut header = [kind; 13];
    header[1..5].copy_from_slice(&index.to_be_bytes());
    header[5..9].copy_from_slice(&(offset as u32).to_be_bytes());
    header[9..].copy_from_slice(&(size as u32).to_be_bytes());
    header
}

async fn pace(start: Instant, bytes: u64, limit: u64) {
    if limit != 0 {
        sleep_until(start + Duration::from_secs_f64(bytes as f64 / limit as f64)).await;
    }
}

pub struct Peer {
    stream: Box<dyn Transport>,
    hash: Hash,
    extensions: bool,
    remote: Extension,
    choked: bool,
    interested: bool,
    bits: Vec<u8>,
    full_bitfield: bool,
    all: bool,
}

impl Peer {
    pub async fn connect(addr: SocketAddr, hash: Hash, id: Hash) -> Result<Self> {
        let stream = timeout(CONNECT, TcpStream::connect(addr))
            .await
            .map_err(|_| "Peer connection timed out")?
            .map_err(|e| format!("Peer connection failed ({e})"))?;
        let _ = stream.set_nodelay(true);
        Self::negotiate(Box::new(stream), hash, id).await
    }

    /// Initiate an outgoing BEP 29 connection to a UDP-capable peer.
    pub async fn connect_utp(addr: SocketAddr, hash: Hash, id: Hash) -> Result<Self> {
        let stream = timeout(CONNECT, crate::utp::Stream::connect(addr))
            .await
            .map_err(|_| "uTP connection timed out")?
            .map_err(|e| format!("uTP connection failed ({e})"))?;
        Self::negotiate(Box::new(stream), hash, id).await
    }

    async fn negotiate(mut stream: Box<dyn Transport>, hash: Hash, id: Hash) -> Result<Self> {
        write(&mut stream, &handshake(hash, id)).await?;
        let extensions = identify(&mut stream, hash, id).await?;
        if extensions {
            advertise(&mut stream, None).await?;
        }
        Ok(Self {
            stream,
            hash,
            extensions,
            remote: Extension::default(),
            choked: true,
            interested: false,
            bits: Vec::new(),
            full_bitfield: false,
            all: false,
        })
    }

    pub fn has_piece(&self, index: u32) -> Option<bool> {
        if self.all
            || self
                .bits
                .get(index as usize / 8)
                .is_some_and(|b| b & (0x80 >> (index % 8)) != 0)
        {
            Some(true)
        } else {
            self.full_bitfield.then_some(false)
        }
    }

    // Preserve bitfield, choke and extension state across both kinds of
    // exchange. Keepalives and unrelated messages never reset the deadline.
    async fn next(&mut self, deadline: Instant) -> Result<Vec<u8>> {
        let msg = receive(&mut self.stream, deadline)
            .await?
            .ok_or("Peer disconnected")?;
        match msg.as_slice() {
            [0] => self.choked = true,
            [1] => self.choked = false,
            [4, a, b, c, d] => {
                let i = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
                if i / 8 >= MAX_FRAME {
                    return Err("Peer piece index too large".into());
                }
                if i / 8 >= self.bits.len() {
                    self.bits.resize(i / 8 + 1, 0);
                }
                self.bits[i / 8] |= 0x80 >> (i % 8);
            }
            [5, bits @ ..] => {
                if bits.is_empty() || self.full_bitfield {
                    return Err("Invalid peer bitfield".into());
                }
                self.bits = bits.to_vec();
                self.full_bitfield = true;
            }
            [14] | [15] => {
                self.all = msg[0] == 14;
                self.full_bitfield = true;
                self.bits.clear();
            }
            [20, 0, raw @ ..] if self.extensions => {
                let (ext, tail) = extension(raw)?;
                if !tail.is_empty() {
                    return Err(BAD_EXT.into());
                }
                self.remote.id = ext.id.or(self.remote.id);
                self.remote.window = ext.window.or(self.remote.window);
                self.remote.size = ext.size.or(self.remote.size);
            }
            [20, UT_METADATA, raw @ ..] if self.extensions => {
                // A downloader has no verified metadata to offer its peer.
                let (ext, _) = extension(raw)?;
                if ext.kind == Some(0) {
                    let index = ext.piece.ok_or(BAD_EXT)?;
                    if let Some(id) = self.remote.id.filter(|id| *id > 0) {
                        let reject = format!("d8:msg_typei2e5:piecei{index}ee");
                        send(&mut self.stream, &[20, id], reject.as_bytes()).await?;
                    }
                    return Ok(Vec::new());
                }
            }
            [0 | 1 | 4, ..] => return Err("Malformed peer control message".into()),
            _ => {}
        }
        Ok(msg)
    }

    /// Return the verified bencoded info dictionary, excluding the .torrent envelope.
    pub async fn metadata(&mut self) -> Result<Vec<u8>> {
        if !self.extensions {
            return Err("Peer does not support extensions".into());
        }
        let deadline = Instant::now() + CONNECT;
        while self.remote.id.is_none() || self.remote.size.is_none() {
            if self.next(deadline).await?.starts_with(&[20, 0]) {
                break;
            }
        }
        let size = self
            .remote
            .size
            .filter(|n| (1..=MAX_INFO).contains(n))
            .ok_or("Invalid peer metadata size")?;
        let mut buffer = vec![0; size];
        let count = size.div_ceil(BLOCK);
        let mut received = vec![false; count];
        let mut completed = 0;
        let mut sent = 0;
        let mut deadline = Instant::now() + STALL;
        while completed < count {
            // BEP 10 allows subsequent handshakes to remap or disable an ID.
            let id = self
                .remote
                .id
                .filter(|v| *v != 0)
                .ok_or("Peer has no metadata extension")?;
            if self.remote.size != Some(size) {
                return Err("Peer changed metadata size".into());
            }
            while sent < count && sent - completed < self.window() {
                let req = format!("d8:msg_typei0e5:piecei{sent}ee");
                send(&mut self.stream, &[20, id], req.as_bytes()).await?;
                sent += 1;
            }
            let msg = self.next(deadline).await?;
            let [20, UT_METADATA, raw @ ..] = msg.as_slice() else {
                continue;
            };
            let (header, payload) = extension(raw)?;
            match header.kind {
                Some(1) => {}
                Some(2) => return Err("Peer declined metadata request".into()),
                _ => continue,
            }
            let i = header.piece.ok_or(BAD_EXT)?;
            if i >= sent || received[i] || header.total != Some(size) {
                return Err(BAD_EXT.into());
            }
            let start = i * BLOCK;
            let end = (start + BLOCK).min(size);
            if payload.len() != end - start {
                return Err("Invalid metadata block size".into());
            }
            buffer[start..end].copy_from_slice(payload);
            received[i] = true;
            completed += 1;
            deadline = Instant::now() + STALL;
        }
        if Hash::from(Sha1::digest(&buffer)) != self.hash
            && sha2::Sha256::digest(&buffer)[..20] != self.hash
        {
            return Err("Metadata info hash mismatch".into());
        }
        Ok(buffer)
    }

    /// Fetch the complete piece layer in aligned power-of-two batches.
    /// The caller must verify the assembled layer against the full root
    /// before accepting any hashes. No branch proofs are needed here.
    pub async fn piece_layer(
        &mut self,
        root: [u8; 32],
        base: u32,
        count: u32,
    ) -> Result<Vec<[u8; 32]>> {
        if base > 11 || !(2..=MAX_INFO as u32 / 32).contains(&count) {
            return Err("Invalid requested piece layer".into());
        }
        let mut layer = Vec::with_capacity(count as usize);
        for index in (0..count).step_by(512) {
            let n = (count - index).min(512);
            let length = n.max(2).next_power_of_two();
            let mut req = root.to_vec();
            for field in [base, index, length, 0] {
                req.extend(field.to_be_bytes());
            }
            send(&mut self.stream, &[21], &req).await?;
            let deadline = Instant::now() + STALL;
            loop {
                let msg = self.next(deadline).await?;
                if !matches!(msg.first(), Some(22 | 23)) {
                    continue;
                }
                if msg.get(1..49) != Some(&req) {
                    return Err("Unsolicited piece layer response".into());
                }
                if msg[0] == 23 {
                    return Err("Peer declined piece layer request".into());
                }
                if msg.len() != 49 + 32 * length as usize {
                    return Err("Invalid piece layer response".into());
                }
                layer.extend_from_slice(&msg[49..].as_chunks::<32>().0[..n as usize]);
                break;
            }
        }
        Ok(layer)
    }

    fn window(&self) -> usize {
        self.remote.window.unwrap_or(WINDOW).clamp(1, WINDOW)
    }

    /// Start the download side and collect advertised availability. Some
    /// peers omit a bitfield, in which case unchoking is sufficient to try.
    pub async fn ready(&mut self) -> Result<()> {
        if !self.interested {
            send(&mut self.stream, &[2], &[]).await?;
            self.interested = true;
        }
        let deadline = Instant::now() + STALL;
        while self.choked && !self.full_bitfield {
            self.next(deadline).await?;
        }
        Ok(())
    }

    /// A bitfield can arrive well before the peer unchokes us. Do not let
    /// such a peer hold the beginning of the playback queue while it waits.
    pub(crate) async fn unchoked(&mut self) -> Result<()> {
        self.ready().await?;
        let deadline = Instant::now() + STALL;
        while self.choked {
            self.next(deadline).await?;
        }
        Ok(())
    }

    /// Assemble blocks by offset. The engine verifies the returned piece against
    /// the torrent's expected SHA-1 before committing it to disk.
    pub async fn piece(&mut self, index: u32, len: u32, limit: u64) -> Result<Vec<u8>> {
        let size = len as usize;
        if !(1..=MAX_PIECE).contains(&size) {
            return Err("Invalid torrent piece size".into());
        }
        self.ready().await?;
        if self.has_piece(index) == Some(false) {
            return Err("Peer lacks this piece".into());
        }
        self.unchoked().await?;
        // Keep at most a second of traffic in flight under a low rate cap.
        let window = if limit == 0 {
            WINDOW
        } else {
            limit.div_ceil(BLOCK as u64).min(WINDOW as u64) as usize
        };
        let start = Instant::now();
        let mut result = vec![0; size];
        let mut sent = 0;
        let mut pending = Vec::with_capacity(WINDOW);
        let mut done = 0;
        let mut deadline = Instant::now() + STALL;
        while done < size {
            while sent < size && pending.len() < self.window().min(window) {
                let n = BLOCK.min(size - sent);
                send(&mut self.stream, &block_header(6, index, sent, n), &[]).await?;
                pending.push(sent);
                sent += n;
            }
            let msg = self.next(deadline).await?;
            match msg.first() {
                Some(0 | 16) => return Err("Peer stopped sending this piece".into()),
                Some(7) => {}
                _ => continue,
            }
            if msg.len() < 9 || msg[1..5] != index.to_be_bytes() {
                return Err("Wrong peer piece".into());
            }
            let offset = u32::from_be_bytes(msg[5..9].try_into().unwrap()) as usize;
            let slot = pending
                .iter()
                .position(|n| *n == offset)
                .ok_or("Unexpected peer block")?;
            pending.swap_remove(slot);
            let end = (offset + BLOCK).min(size);
            if msg.len() - 9 != end - offset {
                return Err("Invalid peer block size".into());
            }
            result[offset..end].copy_from_slice(&msg[9..]);
            done += end - offset;
            pace(start, done as u64, limit).await;
            deadline = Instant::now() + STALL;
        }
        Ok(result)
    }
}

/// Serve an already verified full torrent. Recheck the piece read from disk
/// before transmitting any of it, then retain that immutable snapshot for
/// subsequent block requests. Upload accounting excludes protocol overhead.
pub async fn seed(
    mut stream: TcpStream,
    meta: Arc<Meta>,
    root: PathBuf,
    id: Hash,
    limit: u64,
) -> Result<u64> {
    let _ = stream.set_nodelay(true);
    let extensions = identify(&mut stream, meta.hash, id).await?;
    let count = meta.pieces.len();
    if count == 0
        || count.div_ceil(8) >= MAX_FRAME
        || !(1..=MAX_PIECE).contains(&(meta.piece_length as usize))
    {
        return Err("Invalid seeding layout".into());
    }
    write(&mut stream, &handshake(meta.hash, id)).await?;
    let mut bits = vec![0xff; count.div_ceil(8)];
    if !count.is_multiple_of(8) {
        bits[count / 8] <<= 8 - (count % 8);
    }
    send(&mut stream, &[5], &bits).await?;
    let info = &meta.info;
    let offer_info = extensions
        && (1..=MAX_INFO).contains(&info.len())
        && (Hash::from(Sha1::digest(info)) == meta.hash
            || sha2::Sha256::digest(info)[..20] == meta.hash);
    if offer_info {
        advertise(&mut stream, Some(info.len())).await?;
    }
    let mut metadata_id = 0;
    let mut budget = info.len().div_ceil(BLOCK) * 2;
    let mut hash_budget = count.saturating_mul(2).max(512);
    let mut interested = false;
    let mut cached = None;
    let mut data = Vec::new();
    let mut uploaded = 0u64;
    let mut deadline = Instant::now() + STALL;
    loop {
        let msg = match receive(&mut stream, deadline).await {
            Ok(Some(msg)) => msg,
            Ok(None) => break,
            Err(_) if Instant::now() >= deadline => break,
            Err(e) => return Err(e),
        };
        match msg.as_slice() {
            [20, 0, raw @ ..] if offer_info => {
                let (ext, tail) = extension(raw)?;
                if !tail.is_empty() {
                    return Err(BAD_EXT.into());
                }
                metadata_id = ext.id.unwrap_or(metadata_id);
            }
            [20, UT_METADATA, raw @ ..] if offer_info && metadata_id != 0 => {
                let (req, tail) = extension(raw)?;
                if req.kind != Some(0) {
                    continue;
                }
                if !tail.is_empty() {
                    return Err(BAD_EXT.into());
                }
                let i = req.piece.ok_or(BAD_EXT)?;
                if i >= info.len().div_ceil(BLOCK) || budget == 0 {
                    let reject = format!("d8:msg_typei2e5:piecei{i}ee");
                    send(&mut stream, &[20, metadata_id], reject.as_bytes()).await?;
                    continue;
                }
                budget -= 1;
                let start = i * BLOCK;
                let mut header = vec![20, metadata_id];
                header.extend_from_slice(
                    format!("d8:msg_typei1e5:piecei{i}e10:total_sizei{}ee", info.len()).as_bytes(),
                );
                send(
                    &mut stream,
                    &header,
                    &info[start..(start + BLOCK).min(info.len())],
                )
                .await?;
                deadline = Instant::now() + STALL;
            }
            [21, raw @ ..] if raw.len() == 48 => {
                let root = raw[..32].try_into().unwrap();
                let mut fields = raw[32..]
                    .chunks_exact(4)
                    .map(|n| u32::from_be_bytes(n.try_into().unwrap()));
                let [base, index, length, proof] = std::array::from_fn(|_| fields.next().unwrap());
                if hash_budget == 0 {
                    return Err("Exceeded hash request budget".into());
                }
                if (2..=512).contains(&length)
                    && length.is_power_of_two()
                    && index.is_multiple_of(length)
                    && proof <= 32
                    && base <= 11
                    && let Ok(response) =
                        crate::v2::layer_response(&meta, root, base, index, length, proof)
                {
                    hash_budget = hash_budget.saturating_sub(length as usize);
                    let mut header = vec![22];
                    header.extend(raw);
                    send(&mut stream, &header, &response).await?;
                } else {
                    hash_budget -= 1;
                    send(&mut stream, &[23], raw).await?;
                }
            }
            [2] if !interested => {
                interested = true;
                send(&mut stream, &[1], &[]).await?;
            }
            [3] => return Ok(uploaded),
            [6, ..] => {
                if !interested || msg.len() != 13 {
                    return Err("Invalid peer request".into());
                }
                let index = u32::from_be_bytes(msg[1..5].try_into().unwrap());
                let offset = u32::from_be_bytes(msg[5..9].try_into().unwrap()) as usize;
                let n = u32::from_be_bytes(msg[9..13].try_into().unwrap()) as usize;
                if index as usize >= count {
                    return Err("Unknown piece".into());
                }
                let end = offset.checked_add(n).ok_or("Block exceeds piece")?;
                let size = meta.wire_piece_len(index) as usize;
                if !(1..=BLOCK).contains(&n) || end > size {
                    return Err("Block exceeds piece".into());
                }
                let start = Instant::now();
                if cached != Some(index) {
                    let meta = Arc::clone(&meta);
                    let root = root.clone();
                    // Storage checks the length and hashes of the exact data returned.
                    data = tokio::task::spawn_blocking(move || {
                        crate::storage::read_piece(&root, &meta, index)
                    })
                    .await
                    .map_err(|_| "Could not load verified piece")??;
                    cached = Some(index);
                }
                pace(start, n as u64, limit).await;
                let header = block_header(7, index, offset, n);
                let bytes = data.get(offset..end).ok_or("Incomplete piece")?;
                send(&mut stream, &header[..9], bytes).await?;
                uploaded = uploaded.saturating_add(n as u64);
                deadline = Instant::now() + STALL;
            }
            _ => {}
        }
    }
    Ok(uploaded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn listener() -> TcpListener {
        TcpListener::bind("127.0.0.1:0").await.unwrap()
    }

    async fn read(stream: &mut TcpStream) -> Vec<u8> {
        receive(stream, Instant::now() + Duration::from_secs(2))
            .await
            .unwrap()
            .unwrap()
    }

    async fn scripted(server: TcpListener, hash: Hash) -> TcpStream {
        let (mut stream, _) = server.accept().await.unwrap();
        assert!(identify(&mut stream, hash, [2; 20]).await.unwrap());
        write(&mut stream, &handshake(hash, [2; 20])).await.unwrap();
        let hello = read(&mut stream).await;
        assert_eq!(&hello[..2], &[20, 0]);
        assert_eq!(extension(&hello[2..]).unwrap().0.id, Some(UT_METADATA));
        stream
    }

    async fn pair(data: &[u8], modified: bool) -> (Peer, tokio::task::JoinHandle<Result<u64>>) {
        let dir = tempfile::tempdir().unwrap();
        let piece = 2 * BLOCK;
        let mut info = format!(
            "d6:lengthi{}e4:name4:file12:piece lengthi{piece}e6:pieces{}:",
            data.len(),
            20 * data.len().div_ceil(piece)
        )
        .into_bytes();
        for chunk in data.chunks(piece) {
            info.extend_from_slice(&Sha1::digest(chunk));
        }
        info.push(b'e');
        let hash = Sha1::digest(&info).into();
        let meta = Arc::new(crate::meta::from_info(&info, hash, vec![]).unwrap());
        let path = dir.path().join("file");
        std::fs::write(&path, data).unwrap();
        let server = listener().await;
        let addr = server.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (stream, _) = server.accept().await.unwrap();
            let root = dir.path().to_path_buf();
            if modified {
                std::fs::write(&path, vec![0; meta.total as usize]).unwrap();
            }
            seed(stream, meta, root, [2; 20], 0).await
        });
        (Peer::connect(addr, hash, [1; 20]).await.unwrap(), task)
    }

    #[tokio::test]
    async fn verified_seed_to_magnet_to_pieces_and_upload_count() {
        let data = vec![0x52; 2 * BLOCK + 19];
        let (mut peer, task) = pair(&data, false).await;
        let meta =
            crate::meta::from_info(&peer.metadata().await.unwrap(), peer.hash, vec![]).unwrap();
        assert_eq!(meta.total, data.len() as u64);
        assert_eq!(peer.has_piece(0), Some(true));
        assert_eq!(peer.has_piece(1), Some(true));
        assert_eq!(peer.has_piece(2), Some(false));
        assert!(peer.piece(2, 4, 0).await.is_err());
        assert_eq!(
            peer.piece(0, meta.piece_length, 0).await.unwrap(),
            data[..2 * BLOCK]
        );
        let start = Instant::now();
        assert_eq!(peer.piece(1, 19, 380).await.unwrap(), data[2 * BLOCK..]);
        assert!(start.elapsed() >= Duration::from_millis(50));
        drop(peer);
        assert_eq!(task.await.unwrap().unwrap(), data.len() as u64);
    }

    #[tokio::test]
    async fn changed_file_never_seeds_a_block() {
        let (mut peer, task) = pair(b"verified", true).await;
        assert!(peer.piece(0, 8, 0).await.is_err());
        assert!(task.await.unwrap().unwrap_err().contains("SHA-1"));
    }

    #[tokio::test]
    async fn pipeline_accepts_out_of_order_blocks_and_keeps_availability() {
        let server = listener().await;
        let addr = server.local_addr().unwrap();
        let hash = [9; 20];
        let data: Vec<_> = (0..2 * BLOCK + 51).map(|i| (i % 251) as u8).collect();
        let original = data.clone();
        let task = tokio::spawn(async move {
            let mut s = scripted(server, hash).await;
            assert_eq!(read(&mut s).await, [2]);
            send(&mut s, &[5, 0x20], &[]).await.unwrap();
            send(&mut s, &[1], &[]).await.unwrap();
            for start in [0, BLOCK, 2 * BLOCK] {
                let expected = block_header(6, 2, start, BLOCK.min(data.len() - start));
                assert_eq!(read(&mut s).await, expected);
            }
            send(&mut s, &[], &[]).await.unwrap();
            send(&mut s, &[4, 0, 0, 0, 3], &[]).await.unwrap();
            for start in [2 * BLOCK, 0, BLOCK] {
                let end = (start + BLOCK).min(data.len());
                send(
                    &mut s,
                    &block_header(7, 2, start, 0)[..9],
                    &data[start..end],
                )
                .await
                .unwrap();
            }
        });
        let mut peer = Peer::connect(addr, hash, [1; 20]).await.unwrap();
        peer.ready().await.unwrap();
        assert_eq!(peer.has_piece(2), Some(true));
        assert_eq!(peer.has_piece(1), Some(false));
        assert!(peer.piece(1, BLOCK as u32, 0).await.is_err());
        assert_eq!(
            peer.piece(2, original.len() as u32, 0).await.unwrap(),
            original
        );
        assert_eq!(peer.has_piece(2), Some(true));
        assert_eq!(peer.has_piece(3), Some(true));
        assert_eq!(peer.has_piece(4), Some(false));
        task.await.unwrap();
    }

    #[tokio::test]
    async fn metadata_uses_peer_specific_ids_and_checks_hash() {
        for corrupt in [false, true] {
            let server = listener().await;
            let addr = server.local_addr().unwrap();
            let mut data = vec![b'e'; BLOCK + 9];
            let hash = Sha1::digest(&data).into();
            let task = tokio::spawn(async move {
                let mut s = scripted(server, hash).await;
                if corrupt {
                    data[0] ^= 1;
                }
                let ad = format!("d1:md11:ut_metadatai42ee13:metadata_sizei{}ee", data.len());
                send(&mut s, &[20, 0], ad.as_bytes()).await.unwrap();
                for i in [0, 1] {
                    let req = read(&mut s).await;
                    assert_eq!(req[..2], [20, 42]);
                    assert_eq!(extension(&req[2..]).unwrap().0.piece, Some(i));
                }
                for i in [1, 0] {
                    let mut header = vec![20, UT_METADATA];
                    header.extend_from_slice(
                        format!("d8:msg_typei1e5:piecei{i}e10:total_sizei{}ee", data.len())
                            .as_bytes(),
                    );
                    send(
                        &mut s,
                        &header,
                        &data[i * BLOCK..((i + 1) * BLOCK).min(data.len())],
                    )
                    .await
                    .unwrap();
                }
            });
            let mut peer = Peer::connect(addr, hash, [1; 20]).await.unwrap();
            let result = peer.metadata().await;
            if corrupt {
                assert!(result.unwrap_err().contains("hash"));
            } else {
                assert_eq!(result.unwrap(), vec![b'e'; BLOCK + 9]);
            }
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn metadata_rejects_invalid_sizes_and_honors_an_explicit_decline() {
        for size in [0, MAX_INFO + 1, 1] {
            let server = listener().await;
            let addr = server.local_addr().unwrap();
            let hash = [9; 20];
            let task = tokio::spawn(async move {
                let mut s = scripted(server, hash).await;
                advertise(&mut s, Some(size)).await.unwrap();
                if size == 1 {
                    let request = read(&mut s).await;
                    assert_eq!(extension(&request[2..]).unwrap().0.kind, Some(0));
                    send(&mut s, &[20, UT_METADATA], b"d8:msg_typei2e5:piecei0ee")
                        .await
                        .unwrap();
                }
            });
            let mut p = Peer::connect(addr, hash, [1; 20]).await.unwrap();
            let error = p.metadata().await.unwrap_err();
            assert!(
                error.contains(if size == 1 { "declined" } else { "size" }),
                "{error}"
            );
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn rejects_wrong_handshake_and_oversized_or_stalled_frames() {
        for (hash, id) in [([8; 20], [2; 20]), ([9; 20], [1; 20])] {
            let server = listener().await;
            let addr = server.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (mut s, _) = server.accept().await.unwrap();
                write(&mut s, &handshake(hash, id)).await.unwrap();
            });
            assert!(Peer::connect(addr, [9; 20], [1; 20]).await.is_err());
            task.await.unwrap();
        }
        let server = listener().await;
        let mut client = TcpStream::connect(server.local_addr().unwrap())
            .await
            .unwrap();
        let (mut s, _) = server.accept().await.unwrap();
        s.write_u32(u32::MAX).await.unwrap();
        assert!(
            receive(&mut client, Instant::now() + CONNECT)
                .await
                .unwrap_err()
                .contains("large")
        );
        s.write_u32(5).await.unwrap();
        assert!(
            receive(&mut client, Instant::now() + Duration::from_millis(10))
                .await
                .unwrap_err()
                .contains("stalled")
        );
    }

    #[tokio::test]
    async fn plain_v1_peer_without_extensions_or_bitfield() {
        let server = listener().await;
        let addr = server.local_addr().unwrap();
        let hash = [9; 20];
        let task = tokio::spawn(async move {
            let (mut s, _) = server.accept().await.unwrap();
            identify(&mut s, hash, [2; 20]).await.unwrap();
            let mut hello = handshake(hash, [2; 20]);
            hello[25] = 0;
            write(&mut s, &hello).await.unwrap();
            assert_eq!(read(&mut s).await, [2]);
            send(&mut s, &[1], &[]).await.unwrap();
            assert_eq!(read(&mut s).await, block_header(6, 0, 0, 3));
            send(&mut s, &block_header(7, 0, 0, 0)[..9], b"abc")
                .await
                .unwrap();
        });
        let mut p = Peer::connect(addr, hash, [1; 20]).await.unwrap();
        assert!(p.metadata().await.is_err());
        p.ready().await.unwrap();
        assert_eq!(p.has_piece(0), None);
        assert_eq!(p.piece(0, 3, 0).await.unwrap(), b"abc");
        task.await.unwrap();
    }

    #[tokio::test]
    async fn seed_refuses_requests_beyond_piece_boundaries() {
        for (offset, len) in [(0, 0), (0, BLOCK + 1), (BLOCK, 1), (u32::MAX as usize, 1)] {
            let (mut p, task) = pair(&vec![7; BLOCK], false).await;
            p.ready().await.unwrap();
            while p.choked {
                p.next(Instant::now() + CONNECT).await.unwrap();
            }
            send(&mut p.stream, &block_header(6, 0, offset, len), &[])
                .await
                .unwrap();
            assert!(task.await.unwrap().unwrap_err().contains("Block exceeds"));
            assert!(
                receive(&mut p.stream, Instant::now() + CONNECT)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn unsolicited_offsets_and_short_blocks_are_rejected() {
        for (offset, len) in [(1, 3), (0, 2)] {
            let server = listener().await;
            let addr = server.local_addr().unwrap();
            let hash = [9; 20];
            let task = tokio::spawn(async move {
                let mut s = scripted(server, hash).await;
                assert_eq!(read(&mut s).await, [2]);
                send(&mut s, &[1], &[]).await.unwrap();
                assert_eq!(read(&mut s).await, block_header(6, 0, 0, 3));
                send(&mut s, &block_header(7, 0, offset, 0)[..9], &b"abc"[..len])
                    .await
                    .unwrap();
            });
            let mut p = Peer::connect(addr, hash, [1; 20]).await.unwrap();
            assert!(p.piece(0, 3, 0).await.unwrap_err().contains("block"));
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn v2_layer_batches_are_aligned_and_padding_is_discarded() {
        let server = listener().await;
        let addr = server.local_addr().unwrap();
        let hash = [9; 20];
        let task = tokio::spawn(async move {
            let mut stream = scripted(server, hash).await;
            for (index, len) in [(0u32, 512u32), (512, 4)] {
                let mut req = read(&mut stream).await;
                assert_eq!(req.len(), 49);
                assert_eq!(req[0], 21);
                assert_eq!(req[1..33], [42; 32]);
                assert_eq!(req[33..37], 2u32.to_be_bytes());
                assert_eq!(req[37..41], index.to_be_bytes());
                assert_eq!(req[41..45], len.to_be_bytes());
                assert_eq!(req[45..], [0; 4]);
                req[0] = 22;
                let bytes = (index..index + len)
                    .flat_map(|n| [n as u8; 32])
                    .collect::<Vec<_>>();
                send(&mut stream, &req, &bytes).await.unwrap();
            }
        });
        let mut peer = Peer::connect(addr, hash, [1; 20]).await.unwrap();
        let layers = peer.piece_layer([42; 32], 2, 515).await.unwrap();
        assert_eq!(layers.len(), 515);
        assert_eq!(layers[511], [255; 32]);
        assert_eq!(layers[514], [2; 32]);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn v2_layer_refuses_bad_sizes_and_mismatched_or_rejected_requests() {
        for (tag, alter, size) in [(22, true, 64), (22, false, 32), (23, false, 0)] {
            let server = listener().await;
            let addr = server.local_addr().unwrap();
            let hash = [9; 20];
            let task = tokio::spawn(async move {
                let mut stream = scripted(server, hash).await;
                let mut req = read(&mut stream).await;
                assert_eq!(req[0], 21);
                req[0] = tag;
                if alter {
                    req[1] ^= 1;
                }
                send(&mut stream, &req, &vec![0; size]).await.unwrap();
            });
            let mut peer = Peer::connect(addr, hash, [1; 20]).await.unwrap();
            assert!(peer.piece_layer([42; 32], 2, u32::MAX).await.is_err());
            assert!(peer.piece_layer([42; 32], 32, 2).await.is_err());
            assert!(peer.piece_layer([42; 32], 2, 2).await.is_err());
            task.await.unwrap();
        }
    }
}
