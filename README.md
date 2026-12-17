# TV Time Core

An MIT-licensed Rust BitTorrent engine for [TV Time](https://github.com/tv-time-app/tv-time). The Cargo package is `tv-time-engine`. The app already has a separate library data model named `tv-time-core`. This repository owns the transfer protocol and queue. It has no runtime dependency on a torrent client or third-party torrent engine.

## How a download works

1. The app ranks results and asks `resolve` for the file list. [Metadata](src/meta.rs) validates bencode limits, ordered paths, file lengths and piece hashes. Magnet inputs can use hexadecimal or base32 BTIH and SHA-256 BTMH. [The v2 verifier](src/v2.rs) authenticates the file tree, piece layers and Merkle roots. Hybrid downloads check padding and both available digest sets. The exact raw info dictionary is hashed before it is accepted.
2. [Tracker discovery](src/discovery.rs) handles HTTP, HTTPS and UDP announces, compact and dictionary responses, bounded parallelism, timeouts and address filtering. [Read-only DHT](src/dht.rs) walks public referrals using get_peers. Pass PrivateMagnet or PrivateTorrent for private feeds so discovery stays tracker-only from the start. A normal magnet may already have used DHT before its private flag becomes known.
3. [Peer connections](src/wire.rs) try TCP with a staggered [outbound uTP](src/utp.rs) fallback. They negotiate handshakes, extension IDs, metadata pieces, bitfields, interested and choke state. Requests use 16 KiB blocks and a bounded pipeline. Out-of-order responses are matched to outstanding requests.
4. [The scheduler](src/engine.rs) rechecks selected files on disk, queues missing pieces and distributes work across up to eight peers. Failed pieces return to the queue. Discovery retries are bounded. A configured download rate uses one worker to avoid multiplying the cap.
5. [Storage](src/storage.rs) verifies the applicable SHA-1 or SHA-256 hashes before writing, rejects links and unsafe path components and splits pieces across files. Only bytes needed to recheck shared boundaries are cached under `.tv-time-parts`. Progress counts selected bytes. Integrity checks do not authenticate a publisher.
6. [The SQLite queue](src/queue.rs) stores selection, destination, priorities, limits and state per profile. Call tick from a Tokio runtime regularly. One active download runs at a time, with priority preemption. Paused jobs stay paused. Removing a job keeps the files. Queue data can contain private tracker URLs. Keep it local and out of backups intended for sharing.
7. Optional seeding verifies blocks from complete torrents before upload. A listener handles one connection per seeding torrent at a time. Upload limits apply per torrent. Port forwarding is not automatic. A tracker must learn the listener port for other peers to find it.
8. TV Time owns ranking, UI, playback handoff, episode reconciliation and notifications. Minimize to keep the process running. Quitting stops transfers until the next launch.

## Tests

Run `cargo test --locked --features loopback-tests` and `cargo clippy --locked --all-targets --all-features -- -D warnings`. The feature permits a literal localhost test tracker. Leave it off in production. [The swarm test](tests/swarm.rs) uses synthetic bytes to resolve a magnet, select files, verify boundaries, reopen the database, repair corruption and seed to another peer.

[Independent interoperability test](tests/independent.rs) runs with `TV_TIME_PEER_FIXTURE=/path/to/fixture cargo test --locked --test independent -- --ignored`. Supply a locally running loopback seed with metadata exchange enabled, its decimal TCP port in `port`, a trackerless v1 `fixture.torrent` and its payload as `sample.bin` in that directory. This test disables discovery. No external client is needed for regular tests.

## Scope and references

The engine supports v1, v2 and hybrid metadata, outbound TCP and uTP, TCP seeding and priority for the primary video's first and last pieces. The desktop app exposes verified ranges over an ephemeral loopback URL. With v1-only magnet identities for hybrid torrents, verification can be limited to v1. The v2 seeder handles piece layers rather than arbitrary block proofs. Inbound uTP, peer exchange, encryption, web seeds, automatic NAT mapping, full DHT routing and tracker ratio accounting are outside this release. Private peers may decline magnet metadata exchange. Prefer a direct enclosure in that case.

The [v2 integration test](tests/v2_swarm.rs) exercises the peer metadata, layer and content paths. The protocol references include [BEP 29](https://www.bittorrent.org/beps/bep_0029.html) and [BEP 52](https://www.bittorrent.org/beps/bep_0052.html).

The design uses the public [BitTorrent specification](https://www.bittorrent.org/beps/bep_0003.html), [DHT](https://www.bittorrent.org/beps/bep_0005.html), [metadata exchange](https://www.bittorrent.org/beps/bep_0009.html), [extensions](https://www.bittorrent.org/beps/bep_0010.html) and [UDP trackers](https://www.bittorrent.org/beps/bep_0015.html). [rqbit](https://github.com/ikatson/rqbit) served as a feature reference. Dependencies retain their own licenses.
