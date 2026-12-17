#![cfg(feature = "loopback-tests")]
//! Local-only engine round trip. No public trackers, DHT, or external payloads.
use data_encoding::HEXLOWER;
use sha1::{Digest, Sha1};
use std::{fs, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::mpsc,
    time::{sleep, timeout},
};
use tv_time_engine::{
    Hash, Meta, Options, Source, State, meta, queue::Queue, resolve, storage, wire,
};

const PIECE: usize = 32 * 1024;
const START: usize = PIECE + 3;
const END: usize = START + 2 * PIECE + 11;

// The selected file straddles two shared pieces and one whole piece. The
// pieces at either end of the stream contain only excluded files.
fn fixture(root: &Path) -> (Meta, Vec<u8>) {
    let data: Vec<u8> = (0..END + PIECE + 19)
        .map(|i| ((i * 41 + i / 17) % 251) as u8)
        .collect();
    let mut info = String::from("d5:filesl");
    let files = [
        ("before", &data[..START]),
        ("chosen", &data[START..END]),
        ("after", &data[END..]),
    ];
    for (name, bytes) in files {
        info.push_str(&format!(
            "d6:lengthi{}e4:pathl{}:{name}ee",
            bytes.len(),
            name.len()
        ));
    }
    info.push_str(&format!(
        "e4:name3:set12:piece lengthi{PIECE}e6:pieces{}:",
        20 * data.len().div_ceil(PIECE)
    ));
    let mut raw = info.into_bytes();
    for chunk in data.chunks(PIECE) {
        raw.extend_from_slice(&Sha1::digest(chunk));
    }
    raw.push(b'e');
    let m = meta::from_info(&raw, Sha1::digest(&raw).into(), vec![]).unwrap();
    fs::create_dir_all(root.join("set")).unwrap();
    for (name, bytes) in files {
        fs::write(root.join("set").join(name), bytes).unwrap();
    }
    (m, data)
}

// A minimal compact-response HTTP tracker. The test also observes the port
// advertised when the queue begins seeding a fully verified download.
async fn tracker(
    listener: TcpListener,
    seed: SocketAddr,
    hash: Hash,
    ports: mpsc::UnboundedSender<u16>,
) {
    let encoded = hash.iter().map(|b| format!("%{b:02X}")).collect::<String>();
    loop {
        let (socket, addr) = listener.accept().await.unwrap();
        assert!(addr.ip().is_loopback());
        let mut input = BufReader::new(socket);
        let mut header = String::new();
        input.read_line(&mut header).await.unwrap();
        assert!(header.starts_with("GET /announce?"));
        assert!(header.contains(&format!("info_hash={encoded}")));
        let query = header
            .split_ascii_whitespace()
            .nth(1)
            .unwrap()
            .split_once('?')
            .unwrap()
            .1;
        let fields = url::form_urlencoded::parse(query.as_bytes())
            .collect::<std::collections::HashMap<_, _>>();
        if fields["left"] == "0" {
            ports.send(fields["port"].parse().unwrap()).unwrap();
        }
        let mut lines = String::new();
        while !lines.ends_with("\r\n\r\n") {
            assert!(input.read_line(&mut lines).await.unwrap() > 0);
            assert!(lines.len() < 8192);
        }
        let mut body = Vec::from(&b"d8:intervali1800e5:peers6:"[..]);
        body.extend_from_slice(&[127, 0, 0, 1]);
        body.extend_from_slice(&seed.port().to_be_bytes());
        body.push(b'e');
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        input.get_mut().write_all(header.as_bytes()).await.unwrap();
        input.get_mut().write_all(&body).await.unwrap();
    }
}

async fn wait(queue: &mut Queue, want: State) {
    loop {
        queue.tick().unwrap();
        let (job, p) = &queue.jobs()[0];
        assert!(!matches!(job.state, State::Failed(_)), "{:?}", job.state);
        if job.state == want {
            assert!(p.verified);
            assert_eq!(p.done, job.total);
            return;
        }
        sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn private_magnet_to_selected_files_repair_and_seed() {
    timeout(Duration::from_secs(30), round_trip())
        .await
        .expect("Local tracker or peer stalled");
}

async fn round_trip() {
    let temp = tempfile::tempdir().unwrap();
    let seed_root = temp.path().join("seed");
    let (original, data) = fixture(&seed_root);
    let hash = original.hash;
    let original = Arc::new(original);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let seed_addr = listener.local_addr().unwrap();
    let (served, mut transfers) = mpsc::unbounded_channel();
    let seeder = tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            assert!(peer.ip().is_loopback());
            let bytes = wire::seed(stream, original.clone(), seed_root.clone(), [19; 20], 0)
                .await
                .unwrap();
            served.send(bytes).unwrap();
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/announce", listener.local_addr().unwrap());
    let (tx, mut ports) = mpsc::unbounded_channel();
    let announces = tokio::spawn(tracker(listener, seed_addr, hash, tx));
    let magnet = format!("magnet:?xt=urn:btih:{}&tr={url}", HEXLOWER.encode(&hash));
    let (metadata, peers) = resolve(Source::PrivateMagnet(magnet)).await.unwrap();
    assert!(metadata.private);
    assert_eq!(metadata.hash, hash);
    assert_eq!(metadata.trackers, [url]);
    assert_eq!(peers, [seed_addr]);
    assert_eq!(transfers.recv().await, Some(0), "metadata exchange");

    // A silent first peer must not reserve the first playable piece.
    // Keep the listener open but never answer its handshake.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = temp.path().join("download");
    let db = temp.path().join("jobs.sqlite");
    let mut queue = Queue::open(&db).unwrap();
    let id = queue
        .add(
            "Selection".into(),
            dir.clone(),
            metadata.clone(),
            vec![silent.local_addr().unwrap(), seed_addr],
            vec![1],
            "fixture".into(),
        )
        .unwrap();
    timeout(Duration::from_secs(4), wait(&mut queue, State::Completed))
        .await
        .expect("silent peer blocked the first playable piece");
    drop(silent);
    let root = queue.jobs()[0].0.root.clone();
    let output = root.join("set/chosen");
    assert_eq!(fs::read(&output).unwrap(), data[START..END]);
    assert!(!root.join("set/before").exists() && !root.join("set/after").exists());
    assert_eq!(queue.jobs()[0].0.total, (END - START) as u64);
    assert_eq!(transfers.recv().await, Some((3 * PIECE) as u64));
    drop(queue);

    // Damage only the first shared piece. A reopened queue should re-fetch
    // that piece alone, including its omitted prefix from the upstream seed.
    let mut broken = data[START..END].to_vec();
    broken[0] ^= 0x42;
    fs::write(&output, broken).unwrap();
    assert!(!storage::verified(&root, &metadata, 1, &[1]));
    let mut queue = Queue::open(&db).unwrap();
    queue.reverify(id).unwrap();
    wait(&mut queue, State::Completed).await;
    assert_eq!(transfers.recv().await, Some(PIECE as u64));
    assert_eq!(fs::read(&output).unwrap(), data[START..END]);
    assert!(storage::verified(&root, &metadata, 1, &[1]));
    queue.remove(id).unwrap();
    assert!(output.exists());

    // Re-add as a complete download. The old boundary cache cannot take
    // the place of actual files before we announce a complete seed.
    queue
        .configure(Options {
            seed: true,
            ..Default::default()
        })
        .unwrap();
    let id = queue
        .add(
            "Full".into(),
            dir,
            metadata,
            peers,
            vec![],
            "fixture".into(),
        )
        .unwrap();
    wait(&mut queue, State::Seeding).await;
    assert_eq!(fs::read(root.join("set/before")).unwrap(), data[..START]);
    assert_eq!(fs::read(root.join("set/after")).unwrap(), data[END..]);
    let port = ports.recv().await.unwrap();
    let mut peer = wire::Peer::connect(([127, 0, 0, 1], port).into(), hash, [29; 20])
        .await
        .unwrap();
    let received = peer.piece(1, PIECE as u32, 0).await.unwrap();
    assert_eq!(received, data[PIECE..2 * PIECE]);
    drop(peer);
    loop {
        queue.tick().unwrap();
        if queue.jobs()[0].1.uploaded >= PIECE as u64 {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(queue.jobs()[0].1.uploaded, PIECE as u64);
    queue.pause(id).unwrap();
    drop(queue);
    let saved = Queue::open(&db).unwrap();
    assert_eq!(saved.jobs()[0].0.state, State::Paused);
    assert_eq!(saved.jobs()[0].1.uploaded, PIECE as u64);
    seeder.abort();
    announces.abort();
}
