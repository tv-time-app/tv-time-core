//! BitTorrent v1, v2 and hybrid metadata. Parse on borrowed slices and hash the exact encoded
//! info dictionary, including fields outside the subset used by the engine.
use crate::{File, Hash, Magnet, Meta, Result, v2};
use bendy::decoding::{Decoder, Error, Object};
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use sha1::{Digest, Sha1};
use std::{net::SocketAddr, path::PathBuf};
use url::Url;

pub(crate) const MAX_INFO: usize = 8 * 1024 * 1024;
const MAX_TORRENT: usize = MAX_INFO + 8 * 1024 * 1024;
pub(crate) const MAX_FILES: usize = 10_000;
const MAX_TOKENS: usize = 512_000;
pub(crate) const MAX_PATH: usize = 1024;
pub(crate) const MAX_PIECE: u32 = 32 * 1024 * 1024;
const MAX_TRACKERS: usize = 64;
const MAX_PEERS: usize = 64;
const MAX_MAGNET: usize = 64 * 1024;

pub(crate) fn invalid(_: Error) -> String {
    "Malformed or noncanonical torrent metadata.".into()
}

pub(crate) fn decoder(input: &[u8]) -> Decoder<'_> {
    Decoder::new(input).with_max_depth(32)
}

// Bound tiny nested values and extension fields as well as byte counts.
// Token iteration does not allocate a tree for attacker-controlled input.
pub(crate) fn validate(input: &[u8]) -> Result<()> {
    for (n, token) in decoder(input).tokens().enumerate() {
        if n >= MAX_TOKENS {
            return Err("Too many torrent metadata entries.".into());
        }
        token.map_err(invalid)?;
    }
    Ok(())
}

fn finish(dec: &mut Decoder<'_>) -> Result<()> {
    if dec.next_object().map_err(invalid)?.is_some() {
        return Err("Extra data after the bencode dictionary.".into());
    }
    Ok(())
}

pub(crate) fn number(value: Object<'_, '_>) -> Result<u64> {
    value
        .try_into_integer()
        .map_err(invalid)?
        .parse()
        .map_err(|_| "Invalid or oversized torrent integer.".into())
}

// File paths are portable relative paths, regardless of the OS doing the
// parsing. Reject Windows alternate streams, device names and separator aliases.
pub(crate) fn component(raw: &[u8]) -> Result<&str> {
    if raw.is_empty() || raw.len() > 255 {
        return Err("Empty or oversized torrent filename.".into());
    }
    let name = std::str::from_utf8(raw).map_err(|_| "Expected a UTF-8 torrent filename.")?;
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    if name.eq_ignore_ascii_case(".tv-time-parts")
        || name.ends_with(['.', ' '])
        || name.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        || name.chars().any(char::is_control)
        || matches!(
            stem.as_str(),
            "CON" | "PRN" | "NUL" | "AUX" | "CONIN$" | "CONOUT$"
        )
        || ["LPT", "COM"].iter().any(|s| {
            stem.strip_prefix(s).is_some_and(|v| {
                matches!(
                    v,
                    "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        })
    {
        return Err("Unsafe torrent filename.".into());
    }
    Ok(name)
}

fn relative_path(value: Object<'_, '_>) -> Result<PathBuf> {
    let mut parts = value.try_into_list().map_err(invalid)?;
    let mut path = PathBuf::new();
    let mut count = 0;
    while let Some(part) = parts.next_object().map_err(invalid)? {
        path.push(component(part.try_into_bytes().map_err(invalid)?)?);
        count += 1;
        if count > 64 || path.as_os_str().len() > MAX_PATH {
            return Err("Torrent path exceeds the size limit.".into());
        }
    }
    if count == 0 {
        return Err("Missing torrent path component.".into());
    }
    Ok(path)
}

fn attributes(value: Object<'_, '_>) -> Result<()> {
    if value.try_into_bytes().map_err(invalid)?.contains(&b'l') {
        return Err("Torrent symlinks are unsupported.".into());
    }
    Ok(())
}

fn file_list(value: Object<'_, '_>, padding: &mut Vec<usize>) -> Result<Vec<File>> {
    let mut files = Vec::new();
    let mut list = value.try_into_list().map_err(invalid)?;
    let mut offset = 0u64;
    while let Some(entry) = list.next_object().map_err(invalid)? {
        if files.len() == MAX_FILES {
            return Err("Too many files in this torrent.".into());
        }
        let mut fields = entry.try_into_dictionary().map_err(invalid)?;
        let (mut length, mut path, mut utf8) = (None, None, None);
        while let Some((key, value)) = fields.next_pair().map_err(invalid)? {
            match key {
                b"length" => length = Some(number(value)?),
                b"path" => path = Some(relative_path(value)?),
                b"path.utf-8" => utf8 = Some(relative_path(value)?),
                b"attr" => {
                    let raw = value.try_into_bytes().map_err(invalid)?;
                    if raw.contains(&b'l') {
                        return Err("Torrent symlinks are unsupported.".into());
                    }
                    if raw.contains(&b'p') {
                        padding.push(files.len());
                    }
                }
                b"symlink path" => return Err("Torrent symlinks are unsupported.".into()),
                _ => {}
            }
        }
        let length = length.ok_or("Missing torrent file length.")?;
        let path = path.ok_or("Missing torrent file path.")?;
        files.push(File {
            path: utf8.unwrap_or(path),
            length,
            offset,
        });
        offset = offset.checked_add(length).ok_or("Torrent size overflow.")?;
    }
    if files.is_empty() {
        return Err("Empty torrent file list.".into());
    }
    Ok(files)
}
pub(crate) fn paths_unique(files: &[File]) -> Result<()> {
    // Sort a separate set of paths to retain wire order and catch both
    // duplicate names and file/directory conflicts on case-insensitive disks.
    let mut keys: Vec<_> = files
        .iter()
        .map(|f| PathBuf::from(f.path.to_string_lossy().to_lowercase()))
        .collect();
    keys.sort_unstable();
    if keys.windows(2).any(|pair| pair[1].starts_with(&pair[0])) {
        return Err("Conflicting torrent paths.".into());
    }
    Ok(())
}

pub(crate) fn tracker(trackers: &mut Vec<String>, raw: &str) {
    if trackers.len() >= MAX_TRACKERS || raw.len() > 2048 || raw.chars().any(char::is_control) {
        return;
    }
    let Ok(url) = Url::parse(raw) else { return };
    if !matches!(url.scheme(), "udp" | "http" | "https")
        || !url.has_host()
        || url.port_or_known_default().is_none_or(|p| p == 0)
        || url.password().is_some()
        || !url.username().is_empty()
        || url.fragment().is_some()
    {
        return;
    }
    if !trackers.iter().any(|t| t == url.as_str()) {
        trackers.push(url.into());
    }
}

fn read_trackers(trackers: &mut Vec<String>, value: Object<'_, '_>, depth: usize) -> Result<()> {
    match value {
        Object::Bytes(raw) => {
            if let Ok(s) = std::str::from_utf8(raw) {
                tracker(trackers, s);
            }
        }
        Object::List(mut list) if depth < 2 => {
            while let Some(item) = list.next_object().map_err(invalid)? {
                read_trackers(trackers, item, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Decode a .torrent file, ignoring unsupported tracker schemes and extensions.
pub fn parse(bytes: &[u8]) -> Result<Meta> {
    if bytes.len() > MAX_TORRENT {
        return Err("Torrent metadata is too large.".into());
    }
    validate(bytes)?;
    let mut dec = decoder(bytes);
    let mut trackers = Vec::new();
    let mut info = None;
    let mut layers = None;
    {
        let mut fields = dec
            .next_object()
            .map_err(invalid)?
            .ok_or("Empty torrent.")?
            .try_into_dictionary()
            .map_err(invalid)?;
        while let Some((key, value)) = fields.next_pair().map_err(invalid)? {
            match key {
                b"announce" | b"announce-list" => read_trackers(&mut trackers, value, 0)?,
                b"piece layers" => layers = Some(v2::layers(value)?),
                b"info" => {
                    info = Some(
                        value
                            .try_into_dictionary()
                            .map_err(invalid)?
                            .into_raw()
                            .map_err(invalid)?,
                    )
                }
                _ => {}
            }
        }
    }
    finish(&mut dec)?;
    decode_info(
        info.ok_or("Missing torrent info dictionary.")?,
        None,
        trackers,
        layers,
    )
}

/// Verify a peer-supplied metadata block against its magnet before using it.
pub fn from_info(info: &[u8], expected: Hash, trackers: Vec<String>) -> Result<Meta> {
    let mut checked = Vec::new();
    for item in trackers.iter().take(MAX_TRACKERS) {
        tracker(&mut checked, item);
    }
    decode_info(info, Some(expected), checked, None)
}

pub(crate) fn decode_info(
    info: &[u8],
    expected: Option<Hash>,
    trackers: Vec<String>,
    layers: Option<v2::Layers>,
) -> Result<Meta> {
    if info.len() > MAX_INFO {
        return Err("Torrent info dictionary is too large.".into());
    }
    let hash: Hash = Sha1::digest(info).into();
    if expected.is_some_and(|v| v != hash) {
        return Err("Torrent metadata does not match the magnet hash.".into());
    }
    if expected.is_some() {
        validate(info)?;
    }
    let mut dec = decoder(info);
    let (mut name, mut utf8, mut length, mut files) = (None, None, None, None);
    let (mut version, mut tree, mut padding) = (None, None, vec![]);
    let (mut size, mut hashes, mut private) = (None, None, false);
    {
        let mut fields = dec
            .next_object()
            .map_err(invalid)?
            .ok_or("Empty torrent info.")?
            .try_into_dictionary()
            .map_err(invalid)?;
        while let Some((key, value)) = fields.next_pair().map_err(invalid)? {
            match key {
                b"length" => length = Some(number(value)?),
                b"files" => files = Some(file_list(value, &mut padding)?),
                b"file tree" => {
                    tree = Some(
                        value
                            .try_into_dictionary()
                            .map_err(invalid)?
                            .into_raw()
                            .map_err(invalid)?,
                    )
                }
                b"meta version" => version = Some(number(value)?),
                b"name" => name = Some(component(value.try_into_bytes().map_err(invalid)?)?),
                b"name.utf-8" => utf8 = Some(component(value.try_into_bytes().map_err(invalid)?)?),
                b"attr" => attributes(value)?,
                b"symlink path" => return Err("Torrent symlinks are unsupported.".into()),
                b"piece length" => size = Some(number(value)?),
                b"pieces" => hashes = Some(value.try_into_bytes().map_err(invalid)?),
                b"private" => {
                    private = match number(value)? {
                        0 => false,
                        1 => true,
                        _ => return Err("Invalid torrent privacy flag.".into()),
                    }
                }
                _ => {}
            }
        }
    }
    finish(&mut dec)?;
    let name = utf8.unwrap_or(name.ok_or("Missing torrent name.")?);
    let piece_length = size
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| (1..=MAX_PIECE).contains(n))
        .ok_or("Invalid torrent piece size.")?;
    if let Some(v) = version
        && v != 2
    {
        return Err("Unsupported torrent metadata version.".into());
    }
    if let Some(layers) = layers {
        if version == Some(2) {
            let pending = v2::Tree::new(tree.ok_or("Missing file tree.")?, name, piece_length)?;
            if length.is_none() && files.is_none() && hashes.is_none() {
                return pending.build(info, trackers, private, layers, None);
            }
            // Validate the complete v1 layout before matching it against v2.
            let v1 = legacy(
                Legacy {
                    hash,
                    name,
                    info,
                    trackers: vec![],
                    private,
                    piece_length,
                },
                length,
                files,
                hashes,
                &padding,
            )?;
            return pending.build(info, trackers, private, layers, Some((v1, padding)));
        }
        if !layers.is_empty() {
            return Err("Unexpected piece layers.".into());
        }
    } else if version.is_some() && expected.is_none() {
        return Err("Missing v2 piece layers.".into());
    }
    // BEP 9 sends only info and cannot supply piece layers. A v1 magnet
    // authenticates the v1 swarm of a hybrid via the exact SHA-1 digest.
    legacy(
        Legacy {
            hash,
            name,
            info,
            trackers,
            private,
            piece_length,
        },
        length,
        files,
        hashes,
        &[],
    )
}

struct Legacy<'a> {
    hash: Hash,
    name: &'a str,
    info: &'a [u8],
    trackers: Vec<String>,
    private: bool,
    piece_length: u32,
}
fn legacy(
    fields: Legacy<'_>,
    length: Option<u64>,
    files: Option<Vec<File>>,
    hashes: Option<&[u8]>,
    padding: &[usize],
) -> Result<Meta> {
    let Legacy {
        hash,
        name,
        info,
        trackers,
        private,
        piece_length,
    } = fields;
    let files = match (length, files) {
        (Some(length), None) => vec![File {
            path: name.into(),
            length,
            offset: 0,
        }],
        (None, Some(mut files)) => {
            for f in &mut files {
                f.path = PathBuf::from(name).join(&f.path);
                if f.path.as_os_str().len() > MAX_PATH {
                    return Err("Torrent path exceeds the size limit.".into());
                }
            }
            files
        }
        _ => return Err("Expected either a single length or a file list.".into()),
    };
    if padding.is_empty() {
        paths_unique(&files)?;
    }
    let total = files
        .last()
        .map(|f| f.offset + f.length)
        .filter(|&v| v > 0)
        .ok_or("No torrent content.")?;
    let hashes = hashes.ok_or("Missing BitTorrent v1 piece hashes.")?;
    if !hashes.len().is_multiple_of(20)
        || (hashes.len() / 20) as u64 != total.div_ceil(u64::from(piece_length))
    {
        return Err("Torrent piece count does not match its content size.".into());
    }
    let pieces = hashes.as_chunks::<20>().0.to_vec();
    Ok(Meta {
        v2: None,
        hash,
        name: name.into(),
        files,
        piece_length,
        pieces,
        total,
        trackers,
        private,
        info: info.to_vec(),
    })
}

fn btih(value: &str) -> Result<Hash> {
    let result = match value.len() {
        40 => HEXLOWER.decode(value.to_ascii_lowercase().as_bytes()),
        32 => BASE32_NOPAD.decode(value.to_ascii_uppercase().as_bytes()),
        _ => return Err("Invalid magnet hash length.".into()),
    };
    result
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "Invalid magnet hash.".into())
}

/// Parse a v1, v2 or hybrid magnet. Only exact-topic hashes select content, never its name.
pub fn magnet(uri: &str) -> Result<Magnet> {
    if uri.len() > MAX_MAGNET || uri.chars().any(char::is_control) {
        return Err("Invalid magnet link.".into());
    }
    let url = Url::parse(uri.trim()).map_err(|_| "Malformed magnet link.")?;
    if url.scheme() != "magnet" || url.has_host() || !url.path().is_empty() {
        return Err("Expected a magnet link.".into());
    }
    let mut hash = None;
    let mut v2 = None;
    let mut trackers = Vec::new();
    let mut peers = Vec::new();
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "xt" if value
                .get(..9)
                .is_some_and(|v| v.eq_ignore_ascii_case("urn:btih:")) =>
            {
                let id = btih(&value[9..])?;
                if hash.is_some_and(|old| old != id) {
                    return Err("Conflicting magnet hashes.".into());
                }
                hash = Some(id);
            }
            "xt" if value
                .get(..9)
                .is_some_and(|h| h.eq_ignore_ascii_case("urn:btmh:")) =>
            {
                let encoded = value[9..]
                    .strip_prefix("1220")
                    .ok_or("Expected a SHA-256 multihash.")?;
                let full: [u8; 32] = HEXLOWER
                    .decode(encoded.to_ascii_lowercase().as_bytes())
                    .ok()
                    .and_then(|v| v.try_into().ok())
                    .ok_or("Invalid SHA-256 magnet hash.")?;
                if v2.is_some_and(|v| v != full) {
                    return Err("Conflicting v2 magnet hashes.".into());
                }
                v2 = Some(full);
            }
            "tr" => tracker(&mut trackers, &value),
            "x.pe" if peers.len() < MAX_PEERS => {
                if let Ok(peer) = value.parse::<SocketAddr>()
                    && peer.port() != 0
                    && !peer.ip().to_canonical().is_unspecified()
                    && !peer.ip().to_canonical().is_multicast()
                    && !peers.contains(&peer)
                {
                    peers.push(peer);
                }
            }
            _ => {}
        }
    }
    Ok(Magnet {
        v2,
        hash: hash
            .or_else(|| v2.map(|h| h[..20].try_into().unwrap()))
            .ok_or("Missing BitTorrent magnet hash.")?,
        trackers,
        peers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(layout: &str, name: &str, piece: u32, hashes: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "d{layout}4:name{}:{name}12:piece lengthi{piece}e6:pieces{}:",
            name.len(),
            hashes.len()
        )
        .into_bytes();
        out.extend_from_slice(hashes);
        out.push(b'e');
        out
    }

    fn envelope(raw: &[u8]) -> Vec<u8> {
        [b"d4:info".as_slice(), raw, b"e"].concat()
    }

    #[test]
    fn raw_info_hash_matches_magnet_and_preserves_unknown_fields() {
        let mut raw = info("6:lengthi5e", "hello.txt", 4, &[0x80; 40]);
        raw.pop();
        raw.extend_from_slice(b"7:privatei1e1:x3:abce");
        let announce = "https://tracker.example/announce";
        let second = "udp://example.test:6969/announce";
        let a = format!("{}:{announce}", announce.len());
        let b = format!("{}:{second}", second.len());
        let head = format!("d8:announce{a}13:announce-listll{a}el{b}ee4:info");
        let meta = parse(&[head.as_bytes(), &raw, b"e"].concat()).unwrap();
        let expected: Hash = Sha1::digest(&raw).into();
        assert_eq!(meta.hash, expected);
        assert_eq!(meta.info, raw);
        assert_eq!(meta.files[0].path, PathBuf::from("hello.txt"));
        assert_eq!(meta.files[0].offset, 0);
        assert!(meta.private);
        assert_eq!(meta.trackers, [announce, second]);
        assert_eq!(meta.pieces, vec![[0x80; 20]; 2]);
        assert_eq!(meta.piece_length, 4);
        assert_eq!(
            from_info(&raw, expected, meta.trackers.clone())
                .unwrap()
                .trackers,
            meta.trackers
        );
        assert!(from_info(&raw, [0; 20], vec![]).is_err());
    }

    #[test]
    fn multi_file_offsets_in_wire_order_include_zero_length_files() {
        let layout = "5:filesld6:lengthi3e4:pathl1:zeed6:lengthi0e4:pathl1:a1:beed6:lengthi4e4:pathl1:a1:ceee";
        let meta = parse(&envelope(&info(layout, "folder", 5, &[1; 40]))).unwrap();
        assert_eq!(meta.total, 7);
        assert_eq!(meta.files.len(), 3);
        assert_eq!(meta.files[0].path, PathBuf::from("folder/z"));
        assert_eq!(meta.files[1].length, 0);
        assert_eq!(meta.files[1].offset, 3);
        assert_eq!(meta.files[2].offset, 3);
        assert_eq!(meta.files[2].path, PathBuf::from("folder/a/c"));
    }

    #[test]
    fn rejects_unsafe_names_and_conflicting_paths() {
        for bad in [
            "",
            "..",
            ".",
            "AUX",
            "COM0.txt",
            ".TV-Time-PARTS",
            "x/../y",
            "x\\y",
            "/root",
            "C:drive",
            "CON.exe",
            "nul.txt",
            "lpt1.",
            "COM2.txt",
            "abc\0def",
            "file:stream",
            "a ",
            "abc.",
            "file*",
        ] {
            let raw = info("6:lengthi1e", bad, 1, &[0; 20]);
            assert!(parse(&envelope(&raw)).is_err(), "{bad:?}");
            let layout = format!("5:filesld6:lengthi1e4:pathl{}:{bad}eee", bad.len());
            assert!(parse(&envelope(&info(&layout, "dir", 1, &[0; 20]))).is_err());
        }
        for layout in [
            "5:filesld6:lengthi1e4:pathl1:aeed6:lengthi1e4:pathl1:Aeee",
            "5:filesld6:lengthi1e4:pathl1:a1:beed6:lengthi1e4:pathl1:aeee",
            "5:filesld6:lengthi2e4:pathleee",
            "5:filesld4:attr1:l6:lengthi2e4:pathl1:beee",
            "5:filesld6:lengthi2e4:pathl1:be10:path.utf-8l2:..eee",
            "5:filesld6:lengthi2e4:pathl1:be12:symlink pathl1:ceee",
        ] {
            assert!(
                parse(&envelope(&info(layout, "dir", 2, &[2; 20]))).is_err(),
                "{layout}"
            );
        }
    }

    #[test]
    fn enforces_piece_layout_and_integer_limits() {
        for layout in [
            "",
            "6:lengthi0e",
            "6:lengthi-1e",
            "6:lengthi18446744073709551616e",
            "5:filesld6:lengthi1e4:pathl1:aeee6:lengthi1e",
            "5:filesld6:lengthi18446744073709551615e4:pathl1:aeed6:lengthi2e4:pathl1:beee",
            "6:lengthi1e6:lengthi1e",
            "6:lengthi01e",
        ] {
            assert!(parse(&envelope(&info(layout, "x", 1, &[1; 20]))).is_err());
        }
        for (size, count) in [
            (0, 20),
            (MAX_PIECE + 1, 20),
            (2, 0),
            (1, 19),
            (2, 21),
            (4, 40),
            (1, 20),
        ] {
            assert!(parse(&envelope(&info("6:lengthi2e", "x", size, &vec![0; count]))).is_err());
        }
        let mut not_private = info("6:lengthi1e", "x", 1, &[1; 20]);
        not_private.pop();
        not_private.extend_from_slice(b"7:privatei2ee");
        assert!(parse(&envelope(&not_private)).is_err());
    }

    #[test]
    fn truncated_trailing_or_deep_bencode_is_rejected() {
        let raw = info("6:lengthi1e", "x", 1, &[0; 20]);
        let valid = envelope(&raw);
        for n in 0..valid.len() {
            assert!(parse(&valid[..n]).is_err(), "truncated at {n}")
        }
        for suffix in [b"e".as_slice(), b"de", b"i1e", b"junk"] {
            let extra = [valid.as_slice(), suffix].concat();
            assert!(parse(&extra).is_err());
            let extra = [raw.as_slice(), suffix].concat();
            assert!(from_info(&extra, Sha1::digest(&extra).into(), vec![]).is_err());
        }
        let deep = [
            b"d4:info".as_slice(),
            &raw,
            b"1:x",
            &[b'l'; 64],
            &[b'e'; 65],
        ]
        .concat();
        assert!(parse(&deep).is_err());
        assert!(parse(&vec![0; MAX_TORRENT + 1]).is_err());
        assert!(from_info(&vec![0; MAX_INFO + 1], [0; 20], vec![]).is_err());
    }

    #[test]
    fn magnets_support_both_hash_encodings_and_bep9_peers() {
        let hash = [0xab; 20];
        let hex = HEXLOWER.encode(&hash).to_ascii_uppercase();
        let base32 = BASE32_NOPAD.encode(&hash).to_ascii_lowercase();
        let uri = format!(
            "magnet:?dn=test&xt=urn%3Abtih%3A{hex}&xt=urn:btih:{base32}&tr=https%3A%2F%2Ft.example%2Fa%3Fx%3D1%26y%3D2&tr=file:///ignored&x.pe=127.0.0.1:42&x.pe=%5B%3A%3A1%5D%3A53&x.pe=127.0.0.1:42&x.pe=0.0.0.0:8080"
        );
        let m = magnet(&uri).unwrap();
        assert_eq!(m.hash, hash);
        assert_eq!(m.trackers, ["https://t.example/a?x=1&y=2"]);
        assert_eq!(
            m.peers,
            [
                "127.0.0.1:42".parse::<SocketAddr>().unwrap(),
                "[::1]:53".parse().unwrap()
            ]
        );
        assert!(magnet(&format!("{uri}&xt=urn:btih:{}", "00".repeat(20))).is_err());
        for invalid in [
            "magnet:?xt=urn:btih:zzz",
            "magnet:?xt=urn:btmh:fake",
            "https://example/?xt=urn:btih:abc",
            "magnet:",
            "magnet:?xt=urn:btih:################################",
        ] {
            assert!(magnet(invalid).is_err());
        }
    }

    #[test]
    fn bounds_file_counts_and_unrecognized_extensions() {
        use std::fmt::Write;
        let mut layout = "5:filesl".to_string();
        for i in 0..=MAX_FILES {
            write!(layout, "d6:lengthi1e4:pathl5:{i:05}ee").unwrap();
        }
        layout.push('e');
        let raw = info(&layout, "many", 32_768, &[0; 20]);
        assert!(
            parse(&envelope(&raw))
                .unwrap_err()
                .contains("Too many files")
        );

        let raw = info("6:lengthi1e", "one", 1, &[0; 20]);
        let dense = [
            b"d4:info".as_slice(),
            &raw,
            b"1:xl",
            &b"0:".repeat(MAX_TOKENS),
            b"ee",
        ]
        .concat();
        assert!(
            parse(&dense)
                .unwrap_err()
                .contains("Too many torrent metadata")
        );
    }

    #[test]
    fn many_tracker_and_peer_hints_are_bounded() {
        use std::fmt::Write;
        let mut uri = format!("magnet:?xt=urn:btih:{}", "01".repeat(20));
        for n in 1..=200 {
            write!(uri, "&tr=udp://tracker.example:{n}&x.pe=127.0.0.1:{n}").unwrap();
        }
        let m = magnet(&uri).unwrap();
        assert_eq!(m.trackers.len(), MAX_TRACKERS);
        assert_eq!(m.peers.len(), MAX_PEERS);
        uri.push_str(&"x".repeat(MAX_MAGNET));
        assert!(magnet(&uri).is_err());
    }
}
