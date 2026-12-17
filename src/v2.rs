//! BEP 52 file trees and Merkle proofs. A wire piece never crosses a
//! file boundary in v2. Hybrid torrents may carry explicit zero padding.
use crate::{
    File, Meta, Result,
    meta::{self, MAX_FILES, MAX_INFO, MAX_PATH, MAX_PIECE, component, decoder, invalid, number},
};
use bendy::decoding::Object;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const BLOCK: u32 = 16384;
const MAX_HASHES: usize = 262144;
pub type Root = [u8; 32];
pub type Layers = BTreeMap<Root, Vec<Root>>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Layout {
    pub info_hash: Root,
    pub hybrid: bool,
    roots: Vec<Option<Root>>,
    hashes: Vec<Root>,
}

impl Meta {
    /// User-visible byte count. Logical offsets include inter-file alignment.
    pub fn payload_total(&self) -> u64 {
        if self.v2.is_none() {
            return self.total;
        }
        self.files
            .iter()
            .fold(0u64, |n, f| n.saturating_add(f.length))
    }
    fn piece_file(&self, index: u32) -> Option<&File> {
        let start = u64::from(index) * u64::from(self.piece_length);
        let n = self
            .files
            .partition_point(|f| f.offset.saturating_add(f.length) <= start);
        self.files
            .get(n)
            .filter(|f| f.offset <= start && f.length > 0)
    }
    pub(crate) fn payload_piece_len(&self, index: u32) -> u32 {
        let Some(f) = self.piece_file(index) else {
            return 0;
        };
        let start = u64::from(index) * u64::from(self.piece_length);
        u64::from(self.piece_length).min(f.length.saturating_sub(start - f.offset)) as u32
    }
    pub fn wire_piece_len(&self, index: u32) -> u32 {
        if self
            .v2
            .as_ref()
            .is_some_and(|m| !m.hybrid || m.info_hash[..20] == self.hash)
        {
            return self.payload_piece_len(index);
        }
        let size = u64::from(self.piece_length);
        self.total.saturating_sub(u64::from(index) * size).min(size) as u32
    }
}

fn pair(a: Root, b: Root) -> Root {
    Sha256::new()
        .chain_update(a)
        .chain_update(b)
        .finalize()
        .into()
}

fn zero(base: u32) -> Root {
    (0..base).fold([0u8; 32], |x, _| pair(x, x))
}

fn reduce(mut level: Vec<Root>, width: usize, pad: Root) -> Root {
    level.resize(width, pad);
    while level.len() > 1 {
        for n in 0..level.len() / 2 {
            level[n] = pair(level[2 * n], level[2 * n + 1])
        }
        level.truncate(level.len() / 2)
    }
    level[0]
}

impl Layout {
    pub(crate) fn verify(&self, m: &Meta, i: u32, bytes: &[u8]) -> bool {
        let Some(file) = m.piece_file(i) else {
            return false;
        };
        let n = m.payload_piece_len(i) as usize;
        if n == 0
            || bytes.len() != m.wire_piece_len(i) as usize
            || bytes.len() < n
            || bytes[n..].iter().any(|&v| v != 0)
        {
            return false;
        }
        let leaves: Vec<Root> = bytes[..n]
            .chunks(BLOCK as usize)
            .map(|b| Sha256::digest(b).into())
            .collect();
        let width = if file.length <= u64::from(m.piece_length) {
            leaves.len().next_power_of_two()
        } else {
            (m.piece_length / BLOCK) as usize
        };
        width >= leaves.len()
            && width.is_power_of_two()
            && self.hashes.get(i as usize) == Some(&reduce(leaves, width, [0; 32]))
    }
}

pub(crate) fn layers(value: Object<'_, '_>) -> Result<Layers> {
    let mut map = Layers::new();
    let mut dict = value.try_into_dictionary().map_err(invalid)?;
    while let Some((key, value)) = dict.next_pair().map_err(invalid)? {
        let root = key.try_into().map_err(|_| "Invalid piece layer key.")?;
        let (hashes, tail) = value.try_into_bytes().map_err(invalid)?.as_chunks::<32>();
        if !tail.is_empty() || hashes.len() < 2 || map.len() >= MAX_FILES {
            return Err("Malformed v2 piece layer.".into());
        }
        map.insert(root, hashes.to_vec());
    }
    Ok(map)
}

fn walk(value: Object<'_, '_>, path: &Path, entries: &mut Vec<(File, Option<Root>)>) -> Result<()> {
    let mut branches = value.try_into_dictionary().map_err(invalid)?;
    let before = entries.len();
    let mut leaf = false;
    while let Some((key, child)) = branches.next_pair().map_err(invalid)? {
        if leaf || entries.len() >= MAX_FILES {
            return Err("Conflicting or oversized v2 file tree.".into());
        }
        if !key.is_empty() {
            let next = path.join(component(key)?);
            if next.as_os_str().len() > MAX_PATH {
                return Err("Oversized v2 path.".into());
            }
            walk(child, &next, entries)?;
            continue;
        }
        if path.as_os_str().is_empty() || entries.len() != before {
            return Err("Invalid v2 leaf.".into());
        }
        leaf = true;
        let (mut length, mut root) = (None, None);
        let mut properties = child.try_into_dictionary().map_err(invalid)?;
        while let Some((name, value)) = properties.next_pair().map_err(invalid)? {
            match name {
                b"length" => length = Some(number(value)?),
                b"pieces root" => {
                    root = Some(
                        value
                            .try_into_bytes()
                            .map_err(invalid)?
                            .try_into()
                            .map_err(|_| "Invalid v2 pieces root.")?,
                    )
                }
                b"symlink path" => return Err("Torrent symlinks are unsupported.".into()),
                b"attr"
                    if value
                        .try_into_bytes()
                        .map_err(invalid)?
                        .iter()
                        .any(|b| matches!(*b, b'p' | b'l')) =>
                {
                    return Err("Invalid v2 file attribute.".into());
                }
                _ => {}
            }
        }
        let length = length.ok_or("Missing v2 file length.")?;
        if (length > 0) != root.is_some() {
            return Err("Wrong v2 pieces root for file length.".into());
        }
        entries.push((
            File {
                path: path.to_owned(),
                length,
                offset: 0,
            },
            root,
        ));
    }
    if entries.len() == before {
        return Err("Empty v2 branch.".into());
    }
    Ok(())
}

pub(crate) struct Tree {
    name: String,
    piece_length: u32,
    files: Vec<File>,
    roots: Vec<Option<Root>>,
    total: u64,
}
impl Tree {
    pub(crate) fn new(raw: &[u8], name: &str, piece_length: u32) -> Result<Self> {
        if !(BLOCK..=MAX_PIECE).contains(&piece_length) || !piece_length.is_power_of_two() {
            return Err("Invalid v2 piece length.".into());
        }
        let mut entries = Vec::new();
        let mut dec = decoder(raw);
        walk(
            dec.next_object()
                .map_err(invalid)?
                .ok_or("Missing file tree.")?,
            Path::new(""),
            &mut entries,
        )?;
        let (mut files, roots): (Vec<_>, Vec<_>) = entries.into_iter().unzip();
        let multiple = files.len() > 1 || files[0].path != Path::new(name);
        let size = u64::from(piece_length);
        let mut total = 0u64;
        for f in &mut files {
            if multiple {
                f.path = Path::new(name).join(&f.path);
                if f.path.as_os_str().len() > MAX_PATH {
                    return Err("Oversized torrent path.".into());
                }
            }
            f.offset = total.next_multiple_of(size);
            if f.length > 0 {
                total = f
                    .offset
                    .checked_add(f.length)
                    .ok_or("Torrent size overflow.")?;
                if total.div_ceil(size) > MAX_HASHES as u64 {
                    return Err("Too many v2 pieces.".into());
                }
            }
        }
        if total == 0 {
            return Err("No v2 content.".into());
        }
        meta::paths_unique(&files)?;
        Ok(Self {
            name: name.into(),
            piece_length,
            files,
            roots,
            total,
        })
    }

    pub(crate) fn build(
        mut self,
        info: &[u8],
        trackers: Vec<String>,
        private: bool,
        layers: Layers,
        legacy: Option<(Meta, Vec<usize>)>,
    ) -> Result<Meta> {
        let size = u64::from(self.piece_length);
        let base = (self.piece_length / BLOCK).ilog2();
        let mut used = BTreeSet::new();
        let mut hashes = Vec::new();
        for (f, &root) in self.files.iter().zip(&self.roots) {
            let Some(root) = root else { continue };
            let count = f.length.div_ceil(size) as usize;
            if count == 1 {
                hashes.push(root);
                continue;
            }
            let level = layers.get(&root).ok_or("Missing v2 piece layer.")?;
            if level.len() != count
                || reduce(level.clone(), count.next_power_of_two(), zero(base)) != root
            {
                return Err("Invalid Merkle proof for v2 piece layer.".into());
            }
            hashes.extend_from_slice(level);
            used.insert(root);
        }
        if used.len() != layers.len() {
            return Err("Unreferenced v2 piece layer.".into());
        }
        let info_hash: Root = Sha256::digest(info).into();
        let hybrid = legacy.is_some();
        let (hash, pieces) = if let Some((v1, padding)) = legacy {
            let mut files = self.files.iter();
            for (i, f) in v1.files.iter().enumerate() {
                if padding.binary_search(&i).is_ok() {
                    if f.offset.is_multiple_of(size) || f.length != size - f.offset % size {
                        return Err("Invalid hybrid padding.".into());
                    }
                } else {
                    let v = files.next().ok_or("Missing hybrid file.")?;
                    if f.path != v.path
                        || f.length != v.length
                        || (v.length > 0 && f.offset != v.offset)
                    {
                        return Err("Incompatible hybrid file layout.".into());
                    }
                }
            }
            if files.next().is_some() || v1.pieces.len() != hashes.len() {
                return Err("Hybrid file count mismatch.".into());
            }
            self.total = v1.total;
            (v1.hash, v1.pieces)
        } else {
            // Preserve the common piece index space for the v1 scheduler.
            // Only the full SHA-256 digests are used for pure-v2 validation.
            (
                info_hash[..20].try_into().unwrap(),
                vec![[0; 20]; hashes.len()],
            )
        };
        Ok(Meta {
            hash,
            pieces,
            files: self.files,
            total: self.total,
            piece_length: self.piece_length,
            name: self.name,
            trackers,
            private,
            info: info.into(),
            v2: Some(Layout {
                info_hash,
                hybrid,
                roots: self.roots,
                hashes,
            }),
        })
    }
}

fn authenticate(info: &[u8], expected: Root) -> Result<()> {
    if info.len() > MAX_INFO || Sha256::digest(info)[..] != expected {
        return Err("Wrong v2 info hash or metadata size.".into());
    }
    meta::validate(info)
}

/// Each tuple is a file root, its piece-layer depth and its real hash count.
pub fn required_layers(info: &[u8], expected: Root) -> Result<Vec<(Root, u32, u32)>> {
    authenticate(info, expected)?;
    let mut dec = decoder(info);
    let mut d = dec
        .next_object()
        .map_err(invalid)?
        .ok_or("Missing info.")?
        .try_into_dictionary()
        .map_err(invalid)?;
    let (mut raw, mut size, mut name, mut version) = (None, None, None, None);
    while let Some((k, v)) = d.next_pair().map_err(invalid)? {
        match k {
            b"meta version" => version = Some(number(v)?),
            b"file tree" => {
                raw = Some(
                    v.try_into_dictionary()
                        .map_err(invalid)?
                        .into_raw()
                        .map_err(invalid)?,
                )
            }
            b"name" => name = Some(component(v.try_into_bytes().map_err(invalid)?)?),
            b"piece length" => {
                size = Some(u32::try_from(number(v)?).map_err(|_| "Invalid piece size.")?)
            }
            _ => {}
        }
    }
    if version != Some(2) {
        return Err("Expected v2 metadata.".into());
    }
    let size = size.ok_or("Missing piece size.")?;
    let tree = Tree::new(
        raw.ok_or("Missing file tree.")?,
        name.ok_or("Missing name.")?,
        size,
    )?;
    let mut need = BTreeSet::new();
    for (f, r) in tree.files.iter().zip(tree.roots) {
        if let Some(root) = r
            && f.length > u64::from(size)
        {
            need.insert((
                root,
                (size / BLOCK).ilog2(),
                f.length.div_ceil(size.into()) as u32,
            ));
        }
    }
    Ok(need.into_iter().collect())
}

pub fn from_info(info: &[u8], expected: Root, trackers: Vec<String>) -> Result<Meta> {
    from_layers(info, expected, trackers, Layers::new())
}

pub fn from_layers(
    info: &[u8],
    expected: Root,
    trackers: Vec<String>,
    layers: Layers,
) -> Result<Meta> {
    authenticate(info, expected)?;
    let mut checked = Vec::new();
    for url in trackers.iter().take(64) {
        meta::tracker(&mut checked, url)
    }
    let mut m = meta::decode_info(info, None, checked, Some(layers))?;
    if m.v2.is_none() {
        return Err("Expected v2 metadata.".into());
    }
    // A BTMH-only magnet identifies the v2 swarm even if the peer returns
    // info that could also be downloaded from v1 peers.
    m.hash.copy_from_slice(&expected[..20]);
    Ok(m)
}

/// Serve the piece layer, optionally including the requested Merkle siblings.
pub fn layer_response(
    m: &Meta,
    root: Root,
    base: u32,
    index: u32,
    length: u32,
    proof_layers: u32,
) -> Result<Vec<u8>> {
    let layout = m.v2.as_ref().ok_or("Not a v2 torrent.")?;
    if m.piece_length < BLOCK
        || base != (m.piece_length / BLOCK).ilog2()
        || !(2..=512).contains(&length)
        || !length.is_power_of_two()
        || !index.is_multiple_of(length)
    {
        return Err("Invalid v2 hash range.".into());
    }
    let i = layout
        .roots
        .iter()
        .position(|r| *r == Some(root))
        .ok_or("Unknown file root.")?;
    let file = m.files.get(i).ok_or("Unknown file.")?;
    let size = u64::from(m.piece_length);
    let start = (file.offset / size) as usize;
    let count = file.length.div_ceil(size) as usize;
    let width = count.next_power_of_two();
    let (mut at, n) = (index as usize, length as usize);
    if at >= count || at + n > width || proof_layers >= width.ilog2() {
        return Err("Out of bounds hash request.".into());
    }
    let data = layout
        .hashes
        .get(start..start + count)
        .ok_or("Missing piece layer.")?;
    let pad = zero(base);
    let mut out = data[at..count.min(at + n)].as_flattened().to_vec();
    while out.len() < n * 32 {
        out.extend_from_slice(&pad);
    }
    // Most peers want the entire layer in small batches, with no proof.
    // Avoid allocating or rehashing the whole file on every such request.
    if proof_layers < length.ilog2() {
        return Ok(out);
    }
    let mut level = data.to_vec();
    level.resize(width, pad);
    for depth in 1..=proof_layers {
        for j in 0..level.len() / 2 {
            level[j] = pair(level[2 * j], level[2 * j + 1])
        }
        level.truncate(level.len() / 2);
        at /= 2;
        if depth >= length.ilog2() {
            out.extend_from_slice(&level[at ^ 1]);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage;
    use data_encoding::HEXLOWER;
    use sha1::Sha1;

    fn one(name: &str, span: u32, bytes: &[u8]) -> Vec<u8> {
        let mut info = format!(
            "d9:file treed{}:{name}d0:d6:lengthi{}e11:pieces root32:",
            name.len(),
            bytes.len()
        )
        .into_bytes();
        info.extend(Sha256::digest(bytes));
        info.extend(format!("eee12:meta versioni2e4:name1:x12:piece lengthi{span}ee").bytes());
        info
    }
    fn torrent(info: &[u8]) -> Vec<u8> {
        [b"d4:info".as_slice(), info, b"12:piece layersdee"].concat()
    }
    #[test]
    fn pure_single_file_magnet_uses_all_32_bytes() {
        let info = one("x", 131072, b"short");
        let m = meta::parse(&torrent(&info)).unwrap();
        let full: Root = Sha256::digest(&info).into();
        assert_eq!(m.v2.as_ref().unwrap().info_hash, full);
        assert_eq!(m.files[0].path, Path::new("x"));
        assert_eq!(m.hash, full[..20]);
        let uri = format!("magnet:?xt=urn:btmh:1220{}", HEXLOWER.encode(&full));
        let link = meta::magnet(&uri).unwrap();
        assert_eq!(link.v2, Some(full));
        assert_eq!(link.hash, m.hash);
        let mut other = full;
        other[31] ^= 1;
        assert!(from_info(&info, other, vec![]).is_err());
        assert!(from_info(&info, full, vec![]).is_ok());
        assert!(
            meta::magnet(&format!(
                "{uri}&xt=urn:btmh:1220{}",
                HEXLOWER.encode(&other)
            ))
            .is_err()
        );
        let both = meta::magnet(&format!("{uri}&xt=urn:btih:{}", "ff".repeat(20))).unwrap();
        assert_eq!(both.v2, Some(full));
        assert_eq!(both.hash, [255; 20]);
        let dir = tempfile::tempdir().unwrap();
        storage::write_piece(dir.path(), &m, 0, b"short", &[]).unwrap();
        assert!(storage::write_piece(dir.path(), &m, 0, b"false", &[]).is_err());
        assert_eq!(storage::read_piece(dir.path(), &m, 0).unwrap(), b"short");
    }
    #[test]
    fn v2_rejects_wrong_version_layers_size_and_unsafe_components() {
        for name in [".", "..", "abc/xyz", "CON", ".TV-TIME-PARTS", "name:tag"] {
            assert!(meta::parse(&torrent(&one(name, BLOCK, b"x"))).is_err());
        }
        for span in [0, 8192, 16385, MAX_PIECE + 1] {
            assert!(meta::parse(&torrent(&one("x", span, b"x"))).is_err());
        }
        let info = one("x", BLOCK, b"x");
        let missing = [b"d4:info".as_slice(), &info, b"e"].concat();
        assert!(meta::parse(&missing).is_err());
        let mut v = info;
        let pos = v.windows(9).position(|x| x == b"versioni2").unwrap();
        v[pos + 8] = b'3';
        assert!(meta::parse(&torrent(&v)).is_err());
    }

    fn two_files(hybrid: bool) -> Vec<u8> {
        let mut info = b"d9:file treed1:ad0:d6:lengthi3e11:pieces root32:".to_vec();
        info.extend(Sha256::digest(b"one"));
        info.extend(b"ee1:bd0:d6:lengthi3e11:pieces root32:");
        info.extend(Sha256::digest(b"two"));
        info.extend(b"eee");
        if hybrid {
            info.extend(b"5:filesld6:lengthi3e4:pathl1:aeed4:attr1:p6:lengthi16381e4:pathl4:.pad5:16381eed6:lengthi3e4:pathl1:beee");
        }
        info.extend(b"12:meta versioni2e4:name1:x12:piece lengthi16384e");
        if hybrid {
            info.extend(b"6:pieces40:");
            let mut first = b"one".to_vec();
            first.resize(BLOCK as usize, 0);
            info.extend(Sha1::digest(first));
            info.extend(Sha1::digest(b"two"));
        }
        info.push(b'e');
        info
    }
    #[test]
    fn padding_never_counts_as_selected_data_or_appears_on_disk() {
        for hybrid in [false, true] {
            let info = two_files(hybrid);
            let m = meta::parse(&torrent(&info)).unwrap();
            assert_eq!(m.files.len(), 2);
            assert_eq!(m.files[1].offset, u64::from(BLOCK));
            assert_eq!(m.total, u64::from(BLOCK) + 3);
            assert_eq!(m.payload_total(), 6);
            assert_eq!(m.wire_piece_len(0), if hybrid { BLOCK } else { 3 });
            assert_eq!(m.wire_piece_len(1), 3);
            assert_eq!(storage::wanted(&m, 0, &[]), 3);
            assert_eq!(storage::wanted(&m, 0, &[1]), 0);
            let dir = tempfile::tempdir().unwrap();
            let mut piece = b"one".to_vec();
            piece.resize(m.wire_piece_len(0) as usize, 0);
            storage::write_piece(dir.path(), &m, 0, &piece, &[0]).unwrap();
            assert_eq!(
                storage::read_selected_piece(dir.path(), &m, 0, &[0]).unwrap(),
                piece
            );
            assert!(!dir.path().join("x/.pad").exists());
            assert_eq!(std::fs::read(dir.path().join("x/a")).unwrap(), b"one");
            assert!(!dir.path().join("x/b").exists());
            storage::write_piece(dir.path(), &m, 1, b"two", &[1]).unwrap();
            assert!(storage::verified(dir.path(), &m, 1, &[]));
            if hybrid {
                piece[3] = 1;
                assert!(storage::write_piece(dir.path(), &m, 0, &piece, &[]).is_err());
            }
        }
    }
    #[test]
    fn btmh_only_hybrid_peer_sends_short_pieces_without_zero_gaps() {
        let info = two_files(true);
        let full: Root = Sha256::digest(&info).into();
        let m = from_info(&info, full, vec![]).unwrap();
        assert_eq!(m.hash, full[..20]);
        assert_eq!(m.wire_piece_len(0), 3);
        let dir = tempfile::tempdir().unwrap();
        storage::write_piece(dir.path(), &m, 0, b"one", &[]).unwrap();
        assert_eq!(storage::read_piece(dir.path(), &m, 0).unwrap(), b"one");
        let mut wrong = m.clone();
        wrong.pieces[0][0] ^= 1;
        assert!(!storage::verified(dir.path(), &wrong, 0, &[]));
    }
    #[test]
    fn hybrid_requires_both_digests_and_the_same_files() {
        let good = two_files(true);
        let mut altered = good.clone();
        let pos = altered.windows(7).position(|x| x == b"pathl1:").unwrap();
        altered[pos + 7] = b'z';
        assert!(meta::parse(&torrent(&altered)).is_err());
        let mut padded = b"one".to_vec();
        padded.resize(BLOCK as usize, 0);
        for hash in [
            Sha1::digest(&padded).to_vec(),
            Sha256::digest(b"one").to_vec(),
        ] {
            let mut raw = good.clone();
            let i = raw.windows(hash.len()).position(|x| x == hash).unwrap();
            raw[i] ^= 1;
            let m = meta::parse(&torrent(&raw)).unwrap();
            let dir = tempfile::tempdir().unwrap();
            assert!(storage::write_piece(dir.path(), &m, 0, &padded, &[]).is_err());
        }
    }
    #[test]
    fn padded_multi_piece_tree_commits_the_short_last_block() {
        let leaves = [
            Sha256::digest([0; BLOCK as usize]).into(),
            Sha256::digest([1; BLOCK as usize]).into(),
        ];
        let first = pair(leaves[0], leaves[1]);
        let last = pair(Sha256::digest([2]).into(), [0; 32]);
        let root = pair(pair(first, first), pair(last, pair([0; 32], [0; 32])));
        let mut info = b"d9:file treed1:xd0:d6:lengthi65537e11:pieces root32:".to_vec();
        info.extend(root);
        info.extend(b"eee12:meta versioni2e4:name1:x12:piece lengthi32768ee");
        let hash = Sha256::digest(&info).into();
        assert_eq!(required_layers(&info, hash).unwrap(), vec![(root, 1, 3)]);
        assert!(from_info(&info, hash, vec![]).is_err());
        let mut layers = BTreeMap::from([(root, vec![first, first, last])]);
        let m = from_layers(&info, hash, vec![], layers.clone()).unwrap();
        let out = layer_response(&m, root, 1, 2, 2, 1).unwrap();
        assert_eq!(
            out,
            [last, pair([0; 32], [0; 32]), pair(first, first)].concat()
        );
        assert!(layer_response(&m, root, 1, 1, 2, 0).is_err());
        assert!(layer_response(&m, root, 0, 2, 2, 1).is_err());
        layers.get_mut(&root).unwrap()[0][0] ^= 1;
        assert!(from_layers(&info, hash, vec![], layers).is_err());
        let dir = tempfile::tempdir().unwrap();
        storage::write_piece(dir.path(), &m, 2, &[2], &[]).unwrap();
        assert!(storage::write_piece(dir.path(), &m, 2, &[1], &[]).is_err());
    }
}
