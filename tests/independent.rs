//! Optional local-only interoperability test against a separately running
//! independent client. No client library is linked into this test.
use std::{fs, path::PathBuf};
use tv_time_engine::{Job, Options, State, meta, run, wire};

#[tokio::test]
#[ignore = "Requires a local seed and TV_TIME_PEER_FIXTURE directory"]
async fn independent_peer() {
    let dir = PathBuf::from(std::env::var_os("TV_TIME_PEER_FIXTURE").unwrap());
    let port = fs::read_to_string(dir.join("port"))
        .unwrap()
        .trim()
        .parse::<u16>()
        .unwrap();
    let addr = ([127, 0, 0, 1], port).into();
    let mut meta = meta::parse(&fs::read(dir.join("fixture.torrent")).unwrap()).unwrap();
    assert!(meta.trackers.is_empty());
    meta.private = true; // Disable public discovery even if the test peer fails.
    let mut peer = wire::Peer::connect(addr, meta.hash, rand::random())
        .await
        .unwrap();
    let info = peer.metadata().await.unwrap();
    assert_eq!(info, meta.info);
    drop(peer);
    let target = tempfile::tempdir().unwrap();
    let job = Job {
        id: 1,
        title: "Fixture".into(),
        root: target.path().into(),
        total: meta.total,
        meta,
        selected: vec![],
        priority: 0,
        done: 0,
        state: State::Queued,
        tag: String::new(),
        peers: vec![addr],
    };
    let (tx, rx) = tokio::sync::watch::channel(Default::default());
    tokio::time::timeout(
        std::time::Duration::from_secs(45),
        run(job, Options::default(), tx),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(rx.borrow().verified);
    assert_eq!(
        fs::read(dir.join("sample.bin")).unwrap(),
        fs::read(target.path().join("sample.bin")).unwrap()
    );
}
