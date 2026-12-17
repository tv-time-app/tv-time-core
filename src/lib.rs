use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf};
pub type Result<T> = std::result::Result<T, String>;
pub type Hash = [u8; 20];
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct File {
    pub path: PathBuf,
    pub length: u64,
    pub offset: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    #[serde(default)]
    pub v2: Option<v2::Layout>,
    pub hash: Hash,
    pub name: String,
    pub files: Vec<File>,
    pub piece_length: u32,
    pub pieces: Vec<Hash>,
    pub total: u64,
    pub trackers: Vec<String>,
    pub private: bool,
    pub info: Vec<u8>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Magnet {
    #[serde(default)]
    pub v2: Option<[u8; 32]>,
    pub hash: Hash,
    pub trackers: Vec<String>,
    pub peers: Vec<SocketAddr>,
}
pub mod dht;
pub mod discovery;
pub mod engine;
pub mod meta;
pub mod queue;
pub mod storage;
pub mod utp;
pub mod v2;
pub mod wire;
pub use engine::*;
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Options {
    pub download_bps: u64,
    pub upload_bps: u64,
    pub seed: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Source {
    Torrent(Vec<u8>),
    Magnet(String),
    PrivateMagnet(String),
    PrivateTorrent(Vec<u8>),
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum State {
    Queued,
    Checking,
    Downloading,
    Paused,
    Completed,
    Seeding,
    Failed(String),
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub id: i64,
    pub title: String,
    pub root: PathBuf,
    pub meta: Meta,
    pub selected: Vec<usize>,
    pub priority: i32,
    pub done: u64,
    pub total: u64,
    pub state: State,
    pub tag: String,
    pub peers: Vec<SocketAddr>,
}
#[derive(Debug, Clone, Default)]
pub struct Progress {
    pub done: u64,
    pub speed: u64,
    pub uploaded: u64,
    pub verified: bool,
}
