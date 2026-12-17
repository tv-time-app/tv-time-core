//! V1 torrent pieces form a single byte stream, even for multi-file torrents.
//! Payloads and the boundary cache are accessed through no-follow handles.
use crate::{Meta, Result};
use cap_fs_ext::{DirExt, FollowSymlinks, MetadataExt, OpenOptionsFollowExt};
use cap_std::{
    ambient_authority,
    fs::{Dir, File, OpenOptions},
};
use sha1::{Digest, Sha1};
use std::{
    ffi::OsStr,
    io::{self, ErrorKind, Read, Seek, SeekFrom, Write},
    ops::Range,
    path::{Component, Path},
};

const PARTS: &str = ".tv-time-parts";
const MAX_PIECE: u32 = 32 * 1024 * 1024;
const MAX_FILES: usize = 10_000;

fn invalid(reason: &str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, reason.to_owned())
}

fn bounds(meta: &Meta, index: u32) -> io::Result<Range<u64>> {
    let size = u64::from(meta.piece_length);
    let start = u64::from(index) * size;
    if size == 0
        || meta.files.is_empty()
        || meta.files.len() > MAX_FILES
        || meta.piece_length > MAX_PIECE
        || start >= meta.total
        || meta.pieces.len() as u64 != meta.total.div_ceil(size)
    {
        return Err(invalid("Invalid piece index, length or piece count"));
    }
    Ok(start..meta.total.min(start + size))
}

struct Span {
    file: usize,
    at: u64,
    bytes: Range<usize>,
}

fn spans(meta: &Meta, index: u32) -> io::Result<Vec<Span>> {
    let range = bounds(meta, index)?;
    let mut pos = range.start;
    let mut result = Vec::new();
    let first = meta
        .files
        .partition_point(|f| f.offset.saturating_add(f.length) <= pos);
    if meta.v2.is_some() {
        let bytes = meta.payload_piece_len(index) as usize;
        if bytes == 0 || bytes as u64 > range.end - range.start {
            return Err(invalid("Invalid v2 piece boundary"));
        }
        return Ok(vec![Span {
            file: first,
            at: pos - meta.files[first].offset,
            bytes: 0..bytes,
        }]);
    }
    for (i, f) in meta.files.iter().enumerate().skip(first) {
        if pos == range.end {
            break;
        }
        let end = f
            .offset
            .checked_add(f.length)
            .ok_or_else(|| invalid("Invalid file length"))?;
        if end > meta.total || f.offset > pos || (i > first && f.offset != pos) {
            return Err(invalid("Inconsistent file offsets"));
        }
        if f.length == 0 {
            continue;
        }
        let upto = end.min(range.end);
        if upto <= pos {
            return Err(invalid("Invalid piece file layout"));
        }
        result.push(Span {
            file: i,
            at: pos - f.offset,
            bytes: (pos - range.start) as usize..(upto - range.start) as usize,
        });
        pos = upto;
    }
    if pos != range.end {
        return Err(invalid("Incomplete piece file layout"));
    }
    Ok(result)
}

/// Count only bytes belonging to the selected files, never boundary overhead.
pub fn wanted(meta: &Meta, index: u32, selected: &[usize]) -> u64 {
    if selected.is_empty() && meta.v2.is_none() {
        return bounds(meta, index).map_or(0, |b| b.end - b.start);
    }
    spans(meta, index).map_or(0, |parts| {
        parts
            .iter()
            .filter(|s| selected.is_empty() || selected.contains(&s.file))
            .map(|s| s.bytes.len() as u64)
            .sum()
    })
}

fn safe_path(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    if text.is_empty() || text.len() > 4096 || !path.is_relative() {
        return false;
    }
    let mut count = 0;
    for part in text.split(['/', '\\']) {
        count += 1;
        if count > 128
            || part.is_empty()
            || part.ends_with(['.', ' '])
            || part.contains([':', '*', '?', '"', '<', '>', '|'])
            || part.chars().any(char::is_control)
            || part.eq_ignore_ascii_case(PARTS)
        {
            return false;
        }
        let stem = part
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_uppercase();
        if matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || ["COM", "LPT"].into_iter().any(|prefix| {
            stem.strip_prefix(prefix).is_some_and(|n| {
                matches!(
                    n,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        }) {
            return false;
        }
    }
    cfg!(windows) || !text.contains('\\')
}

// Open every component relative to the already pinned parent. This is also
// used for the selected download root, which might not have been created yet.
fn subdir(dir: &Dir, name: &OsStr, create: bool) -> io::Result<Dir> {
    match dir.open_dir_nofollow(name) {
        Err(e) if create && e.kind() == ErrorKind::NotFound => {
            match dir.create_dir(name) {
                Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
                _ => {}
            }
            dir.open_dir_nofollow(name)
        }
        other => other,
    }
}
fn root_dir(root: &Path, create: bool) -> io::Result<Dir> {
    if root.as_os_str().is_empty() || root.components().any(|c| c == Component::ParentDir) {
        return Err(invalid("Invalid torrent root"));
    }
    // macOS exposes the system temp directories via these two fixed aliases.
    #[cfg(target_os = "macos")]
    let expanded = if let Ok(p) = root.strip_prefix("/var") {
        Path::new("/private/var").join(p)
    } else if let Ok(p) = root.strip_prefix("/tmp") {
        Path::new("/private/tmp").join(p)
    } else {
        root.to_owned()
    };
    #[cfg(target_os = "macos")]
    let root = expanded.as_path();
    let base = if root.is_absolute() {
        root.ancestors().last().unwrap()
    } else {
        Path::new(".")
    };
    let mut dir = Dir::open_ambient_dir(base, ambient_authority())?;
    for part in root.components() {
        if let Component::Normal(name) = part {
            dir = subdir(&dir, name, create)?;
        }
    }
    Ok(dir)
}

fn open_file(dir: &Dir, path: &Path, write: bool) -> io::Result<File> {
    let mut parent = dir.try_clone()?;
    for part in path
        .parent()
        .ok_or_else(|| invalid("Missing parent"))?
        .components()
    {
        let Component::Normal(name) = part else {
            return Err(invalid("Unsafe directory"));
        };
        parent = subdir(&parent, name, write)?;
    }
    let name = path
        .file_name()
        .ok_or_else(|| invalid("Missing file name"))?;
    match parent.symlink_metadata(name) {
        Ok(m) if !m.is_file() => return Err(invalid("Expected a regular file")),
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut opts = OpenOptions::new();
    opts.read(!write)
        .write(write)
        .create(write)
        .follow(FollowSymlinks::No);
    let file = parent.open_with(name, &opts)?;
    let m = file.metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(invalid("Unsafe or multiply linked file"));
    }
    Ok(file)
}

fn validate(meta: &Meta, parts: &[Span], selected: &[usize]) -> io::Result<()> {
    if selected.iter().any(|&i| i >= meta.files.len())
        || !selected.is_empty() && !parts.iter().any(|s| selected.contains(&s.file))
    {
        return Err(invalid("Piece outside selected files"));
    }
    for part in parts {
        if !safe_path(&meta.files[part.file].path) {
            return Err(invalid("Unsafe torrent file path"));
        }
    }
    Ok(())
}

fn check(meta: &Meta, index: u32, data: &[u8]) -> io::Result<()> {
    let b = bounds(meta, index)?;
    if let Some(layout) = &meta.v2 {
        if !layout.verify(meta, index, data) {
            return Err(invalid("Invalid SHA-256 piece or padding"));
        }
        if !layout.hybrid {
            return Ok(());
        }
        // A v2 peer sends only file bytes. Reconstruct the zero alignment
        // gap when checking the same piece against the hybrid v1 digest.
        if layout.info_hash[..20] == meta.hash {
            let mut left = (b.end - b.start)
                .checked_sub(data.len() as u64)
                .ok_or_else(|| invalid("Piece exceeds hybrid layout"))?;
            let mut digest = Sha1::new().chain_update(data);
            while left > 0 {
                let n = left.min(4096);
                digest.update(&[0; 4096][..n as usize]);
                left -= n;
            }
            return if digest.finalize()[..] == meta.pieces[index as usize] {
                Ok(())
            } else {
                Err(invalid("Invalid hybrid SHA-1"))
            };
        }
    }
    if data.len() as u64 != b.end - b.start || Sha1::digest(data)[..] != meta.pieces[index as usize]
    {
        return Err(invalid("Invalid piece length or SHA-1"));
    }
    Ok(())
}

pub fn write_piece(
    root: &Path,
    meta: &Meta,
    index: u32,
    data: &[u8],
    selected: &[usize],
) -> Result<()> {
    let save = || -> io::Result<()> {
        check(meta, index, data)?;
        let spans = spans(meta, index)?;
        validate(meta, &spans, selected)?;
        let dir = root_dir(root, true)?;
        // One marker per intersecting file, followed by just the omitted
        // ranges. No selected bytes are duplicated in the cache.
        let skipped: Vec<u8> = spans
            .iter()
            .map(|s| u8::from(!selected.is_empty() && !selected.contains(&s.file)))
            .collect();
        let key = Path::new(PARTS).join(index.to_string());
        if skipped.contains(&1) {
            let mut cache = open_file(&dir, &key, true)?;
            cache.set_len(0)?;
            cache.write_all(&skipped)?;
            for (span, &flag) in spans.iter().zip(&skipped) {
                if flag != 0 {
                    cache.write_all(&data[span.bytes.clone()])?;
                }
            }
        } else {
            match open_file(&dir, &key, false) {
                Ok(file) => {
                    drop(file);
                    subdir(&dir, OsStr::new(PARTS), false)?.remove_file(index.to_string())?;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        for (span, flag) in spans.iter().zip(skipped) {
            if flag != 0 {
                continue;
            }
            let item = &meta.files[span.file];
            let mut file = open_file(&dir, &item.path, true)?;
            if file.metadata()?.len() > item.length {
                return Err(invalid("Output exceeds expected file length"));
            }
            file.seek(SeekFrom::Start(span.at))?;
            file.write_all(&data[span.bytes.clone()])?;
        }
        Ok(())
    };
    save().map_err(|e| e.to_string())
}

fn read(root: &Path, meta: &Meta, index: u32, selection: Option<&[usize]>) -> io::Result<Vec<u8>> {
    let parts = spans(meta, index)?;
    validate(meta, &parts, selection.unwrap_or_default())?;
    let dir = root_dir(root, false)?;
    let mut skipped = vec![0; parts.len()];
    let mut cache = match open_file(&dir, &Path::new(PARTS).join(index.to_string()), false) {
        Ok(mut file) => {
            file.read_exact(&mut skipped)?;
            if skipped.iter().any(|&n| n > 1) {
                return Err(invalid("Invalid boundary markers"));
            }
            let length = skipped.len() as u64
                + parts
                    .iter()
                    .zip(&skipped)
                    .filter(|(_, flag)| **flag == 1)
                    .map(|(s, _)| s.bytes.len() as u64)
                    .sum::<u64>();
            if file.metadata()?.len() != length {
                return Err(invalid("Invalid boundary length"));
            }
            Some(file)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let mut data = vec![0; meta.wire_piece_len(index) as usize];
    for (part, flag) in parts.iter().zip(skipped) {
        let out = &mut data[part.bytes.clone()];
        if flag == 1
            && let Some(ref mut file) = cache
        {
            // A previously excluded file may now be selected. Recheck its
            // actual bytes; cached data alone must not claim it is complete.
            if selection.is_some_and(|sel| sel.is_empty() || sel.contains(&part.file)) {
                file.seek(SeekFrom::Current(out.len() as i64))?;
            } else {
                file.read_exact(out)?;
                continue;
            }
        }
        let item = &meta.files[part.file];
        let mut file = open_file(&dir, &item.path, false)?;
        if file.metadata()?.len() > item.length {
            return Err(invalid("Unexpected file length"));
        }
        file.seek(SeekFrom::Start(part.at))?;
        file.read_exact(out)?;
    }
    check(meta, index, &data)?;
    Ok(data)
}

pub fn read_piece(root: &Path, meta: &Meta, index: u32) -> Result<Vec<u8>> {
    read(root, meta, index, None).map_err(|e| e.to_string())
}

/// Read a verified piece for playback. A selected range must exist on disk,
/// even if an earlier selection cached the same bytes as boundary padding.
pub fn read_selected_piece(
    root: &Path,
    meta: &Meta,
    index: u32,
    selected: &[usize],
) -> Result<Vec<u8>> {
    read(root, meta, index, Some(selected)).map_err(|e| e.to_string())
}

pub fn verified(root: &Path, meta: &Meta, index: u32, selected: &[usize]) -> bool {
    read(root, meta, index, Some(selected)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture() -> Meta {
        let files = [("folder/a", 2), ("folder/b", 5), ("c", 1), ("d", 3)];
        let mut offset = 0;
        let files = files
            .into_iter()
            .map(|(path, length)| {
                let file = crate::File {
                    path: path.into(),
                    length,
                    offset,
                };
                offset += length;
                file
            })
            .collect();
        Meta {
            v2: None,
            name: "test".into(),
            hash: [0; 20],
            info: vec![],
            files,
            piece_length: 4,
            total: offset,
            trackers: vec![],
            private: true,
            pieces: b"abcdefghijk"
                .chunks(4)
                .map(|s| Sha1::digest(s).into())
                .collect(),
        }
    }

    #[test]
    fn writes_out_of_order_and_rejects_corruption() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &tmp.path().join("payload");
        let m = fixture();
        for (i, data) in [(1, &b"efgh"[..]), (2, b"ijk"), (0, b"abcd")] {
            assert_eq!(wanted(&m, i, &[]), data.len() as u64);
            write_piece(root, &m, i, data, &[]).unwrap();
            assert!(verified(root, &m, i, &[]));
            assert_eq!(read_piece(root, &m, i).unwrap(), data);
        }
        assert!(!root.join(PARTS).exists());
        assert_eq!(fs::read(root.join("folder/b")).unwrap(), b"cdefg");
        fs::write(root.join("folder/b"), b"xdefg").unwrap();
        assert!(!verified(root, &m, 0, &[]));
        assert!(read_piece(root, &m, 0).is_err());
        assert!(verified(root, &m, 1, &[]));
    }

    #[test]
    fn only_omitted_boundary_bytes_are_cached() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let m = fixture();
        fs::create_dir(root.join("folder")).unwrap();
        fs::write(root.join("folder/a"), b"do not change").unwrap();
        let choose = [1, 1];
        assert_eq!(wanted(&m, 0, &choose), 2);
        assert_eq!(wanted(&m, 1, &choose), 3);
        assert_eq!(wanted(&m, 2, &choose), 0);
        for (i, data) in [(0, b"abcd"), (1, b"efgh")] {
            write_piece(root, &m, i, data, &choose).unwrap();
            assert!(verified(root, &m, i, &choose));
            assert!(!verified(root, &m, i, &[]));
            assert_eq!(read_piece(root, &m, i).unwrap(), data);
        }
        assert!(write_piece(root, &m, 2, b"ijk", &choose).is_err());
        assert_eq!(fs::read(root.join("folder/a")).unwrap(), b"do not change");
        assert_eq!(fs::read(root.join("folder/b")).unwrap(), b"cdefg");
        assert!(!root.join("c").exists());
        assert!(!root.join("d").exists());
        let part = root.join(PARTS).join("1");
        assert_eq!(fs::read(&part).unwrap(), b"\0\x01h");
        fs::write(&part, b"\0\x01x").unwrap();
        assert!(!verified(root, &m, 1, &choose));
        write_piece(root, &m, 1, b"efgh", &[]).unwrap();
        assert!(!part.exists());
        assert!(verified(root, &m, 1, &[]));
    }

    #[test]
    fn interleaved_files_and_changing_selection_do_not_mask_corruption() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let mut m = fixture();
        let data = b"abcdefghijk";
        m.piece_length = 16;
        m.pieces = vec![Sha1::digest(data).into()];
        write_piece(root, &m, 0, data, &[3, 1]).unwrap();
        assert_eq!(wanted(&m, 0, &[3, 1]), 8);
        assert!(verified(root, &m, 0, &[3, 1]));
        assert!(!verified(root, &m, 0, &[2]));
        assert_eq!(read_piece(root, &m, 0).unwrap(), data);
        assert_eq!(
            fs::read(root.join(PARTS).join("0")).unwrap(),
            b"\x01\0\x01\0abh"
        );
        assert!(!root.join("folder/a").exists());
        assert!(!root.join("c").exists());
        fs::write(root.join("c"), b"X").unwrap();
        assert!(!verified(root, &m, 0, &[2, 3]));
        assert!(verified(root, &m, 0, &[1, 3]));
        fs::write(root.join("c"), b"h").unwrap();
        assert!(verified(root, &m, 0, &[2, 3]));
    }

    #[test]
    fn hash_and_metadata_checked_before_output() {
        let tmp = tempfile::tempdir().unwrap();
        let root = &tmp.path().join("new");
        let mut m = fixture();
        assert!(write_piece(root, &m, 0, b"abce", &[]).is_err());
        assert!(write_piece(root, &m, 2, b"ijkl", &[]).is_err());
        assert!(write_piece(root, &m, u32::MAX, b"", &[]).is_err());
        assert!(write_piece(root, &m, 0, b"abcd", &[8]).is_err());
        for bad in [
            "../escape",
            "/outside",
            "./bad",
            "folder/../x",
            "C:\\escape",
            "x:stream",
            "NUL.txt",
            ".TV-TIME-parts/0",
        ] {
            m.files[1].path = bad.into();
            assert!(write_piece(root, &m, 0, b"abcd", &[]).is_err());
        }
        m.files[1].path = "b".into();
        m.files[1].offset = 3;
        assert!(write_piece(root, &m, 0, b"abcd", &[]).is_err());
        m.piece_length = u32::MAX;
        assert_eq!(wanted(&m, 0, &[]), 0);
        assert!(read_piece(root, &m, 0).is_err());
        assert!(!root.exists());
    }

    #[cfg(unix)]
    #[test]
    fn links_cannot_escape_the_torrent_directory() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let target = outside.join("a");
        fs::write(&target, b"zz").unwrap();
        let m = fixture();
        let write = || write_piece(&root, &m, 0, b"abcd", &[]);
        symlink(&outside, &root).unwrap();
        assert!(write().is_err());
        fs::remove_file(&root).unwrap();
        fs::create_dir(&root).unwrap();
        symlink(&outside, root.join("folder")).unwrap();
        assert!(write().is_err());
        fs::remove_file(root.join("folder")).unwrap();
        fs::create_dir(root.join("folder")).unwrap();
        let leaf = root.join("folder/a");
        symlink(&target, &leaf).unwrap();
        assert!(write().is_err());
        assert!(read_piece(&root, &m, 0).is_err());
        fs::remove_file(&leaf).unwrap();
        fs::hard_link(&target, &leaf).unwrap();
        assert!(write().is_err());
        symlink(&outside, root.join(PARTS)).unwrap();
        assert!(write_piece(&root, &m, 0, b"abcd", &[1]).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"zz");
        assert!(!outside.join("0").exists());
    }
}
