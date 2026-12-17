//! Loopback v2 metadata, piece-layer and payload transfers.
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use tv_time_engine::{Meta, meta, storage, v2, wire};

async fn exchange(m: &Meta, addr: SocketAddr, dir: &Path) {
    let mut peer = wire::Peer::connect(addr, m.hash, rand::random())
        .await
        .unwrap();
    let info = peer.metadata().await.unwrap();
    let full = m.v2.as_ref().unwrap().info_hash;
    let mut layers = v2::Layers::new();
    for (root, base, count) in v2::required_layers(&info, full).unwrap() {
        layers.insert(root, peer.piece_layer(root, base, count).await.unwrap());
    }
    let received = v2::from_layers(&info, full, vec![], layers).unwrap();
    assert_eq!(received.info, m.info);
    let output = tempfile::tempdir().unwrap();
    for i in 0..m.pieces.len() as u32 {
        let bytes = peer.piece(i, m.wire_piece_len(i), 0).await.unwrap();
        storage::write_piece(output.path(), &received, i, &bytes, &[]).unwrap();
        assert!(storage::verified(output.path(), &received, i, &[]));
    }
    for f in &m.files {
        assert_eq!(
            fs::read(output.path().join(&f.path)).unwrap(),
            fs::read(dir.join(&f.path)).unwrap()
        );
    }
}

#[tokio::test]
#[ignore = "Set TV_TIME_V2_PEER to a local directory with port, pure.torrent, hybrid.torrent and matching files"]
async fn independent_v2() {
    let dir = PathBuf::from(std::env::var_os("TV_TIME_V2_PEER").unwrap());
    let port = fs::read_to_string(dir.join("port"))
        .unwrap()
        .trim()
        .parse::<u16>()
        .unwrap();
    for name in ["hybrid", "pure"] {
        let m = meta::parse(&fs::read(dir.join(format!("{name}.torrent"))).unwrap()).unwrap();
        assert_eq!(m.v2.as_ref().unwrap().hybrid, name == "hybrid");
        for i in 0..m.pieces.len() as u32 {
            assert!(storage::verified(&dir, &m, i, &[]), "piece {i}");
        }
        if name == "pure" {
            exchange(&m, ([127, 0, 0, 1], port).into(), &dir).await
        }
    }
}

#[tokio::test]
async fn verified_v2_peer_fetches_metadata_then_layer_then_short_piece() {
    let dir = tempfile::tempdir().unwrap();
    let data = vec![3u8; 49173];
    fs::write(dir.path().join("one"), &data).unwrap();
    let hashes: Vec<u8> = data.chunks(16384).flat_map(Sha256::digest).collect();
    let root =
        Sha256::digest([Sha256::digest(&hashes[..64]), Sha256::digest(&hashes[64..])].concat());
    let raw = [
        b"d4:infod9:file treed3:oned0:d6:lengthi49173e11:pieces root32:".as_slice(),
        root.as_ref(),
        b"eee12:meta versioni2e4:name3:one12:piece lengthi16384ee12:piece layersd32:",
        root.as_ref(),
        b"128:",
        &hashes,
        b"ee",
    ]
    .concat();
    let m = Arc::new(meta::parse(&raw).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let clone = m.clone();
    let path = dir.path().to_owned();
    let seed = tokio::spawn(async move {
        let stream = listener.accept().await.unwrap().0;
        wire::seed(stream, clone, path, [7; 20], 0).await.unwrap()
    });
    exchange(&m, addr, dir.path()).await;
    assert_eq!(seed.await.unwrap(), data.len() as u64);
}
