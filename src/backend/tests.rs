// SPDX-License-Identifier: GPL-3.0-or-later
//
// LiBak, a simple encrypted backup tool.
// Copyright (C) 2026 Raj Singh
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

//! Round trip tests for backup, restore and the manifest store.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    str::FromStr,
    sync::{Mutex, PoisonError},
};

use rand::random;

use std::{collections::HashSet, ffi::OsStr};

use super::{
    backup, full_backup, full_restore, read_manifests, restore,
    types::{Manifest, SymlinkType, id_to_name},
    write_manifests,
};
#[test]
fn round_trip() {
    let fake_root_dir = tempfile::tempdir().unwrap();
    let fake_target_dir = tempfile::tempdir().unwrap();
    let mut fake_root_file = File::create(
        fake_root_dir
            .path()
            .join(PathBuf::from_str("rickroll").unwrap()),
    )
    .unwrap();
    fake_root_file.write_all(b"never gonna rickroll you up, never gonna let you down never gonna eat you alive also I love gd cologne").unwrap();
    fs::create_dir(
        fake_root_dir
            .path()
            .join(PathBuf::from_str("deeper_dir").unwrap()),
    )
    .unwrap();
    let mut deeper_file = File::create(
        fake_root_dir
            .path()
            .join(PathBuf::from_str("deeper_dir/deeper_file").unwrap()),
    )
    .unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            fake_root_dir
                .path()
                .join(PathBuf::from_str("deeper_dir/deeper_file").unwrap()),
            fake_root_dir
                .path()
                .join(PathBuf::from_str("deeper_dir/deeper_symlink").unwrap()),
        )
        .unwrap();
    }
    let _excluded_file = File::create(
        fake_root_dir
            .path()
            .join(PathBuf::from_str("deeper_dir/excluded_file").unwrap()),
    )
    .unwrap();
    deeper_file
        .write_all(b"infamous bermuda triangle method(elite ball knowledge needed)")
        .unwrap();
    let fake_store = tempfile::tempdir().unwrap();
    let key = crate::Key(random());
    let manifests = backup(
        fake_root_dir.path(),
        &key,
        &[&fake_root_dir
            .path()
            .join(PathBuf::from_str("deeper_dir/excluded_file").unwrap())],
        fake_store.path(),
        &std::sync::Mutex::new(0.0),
    )
    .unwrap();
    restore(
        &manifests,
        fake_store.path(),
        fake_target_dir.path(),
        &key,
        &std::sync::Mutex::new(0.0),
    )
    .unwrap();
    assert!(
        fs::exists(
            fake_target_dir
                .path()
                .join(PathBuf::from_str("rickroll").unwrap())
        )
        .unwrap(),
    );
    let mut data = Vec::new();
    File::open(
        fake_target_dir
            .path()
            .join(PathBuf::from_str("rickroll").unwrap()),
    )
    .unwrap()
    .read_to_end(&mut data)
    .unwrap();
    assert_eq!(data.as_slice(), b"never gonna rickroll you up, never gonna let you down never gonna eat you alive also I love gd cologne");
    assert!(
        fs::exists(
            fake_target_dir
                .path()
                .join(PathBuf::from_str("deeper_dir").unwrap())
        )
        .unwrap(),
    );
    assert!(
        fs::exists(
            fake_target_dir
                .path()
                .join(PathBuf::from_str("deeper_dir/deeper_file").unwrap())
        )
        .unwrap(),
    );
    assert!(
        fs::exists(
            fake_target_dir
                .path()
                .join(PathBuf::from_str("deeper_dir/deeper_symlink").unwrap())
        )
        .unwrap(),
    );
    assert!(
        !fs::exists(
            fake_target_dir
                .path()
                .join(PathBuf::from_str("deeper_dir/excluded_file").unwrap())
        )
        .unwrap(),
    );
    data = vec![];
    File::open(
        fake_target_dir
            .path()
            .join(PathBuf::from_str("deeper_dir/deeper_file").unwrap()),
    )
    .unwrap()
    .read_to_end(&mut data)
    .unwrap();
    assert_eq!(
        data.as_slice(),
        b"infamous bermuda triangle method(elite ball knowledge needed)"
    );
    #[cfg(unix)]
    {
        assert_eq!(
            fs::canonicalize(
                fake_target_dir
                    .path()
                    .join(PathBuf::from_str("deeper_dir/deeper_symlink").unwrap())
            )
            .unwrap(),
            fake_root_dir
                .path()
                .join(PathBuf::from_str("deeper_dir/deeper_file").unwrap()),
        );
    };
}

/// Tests that change `XDG_DATA_HOME` hold this, because the environment is shared by
/// every test thread.
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn same_manifest(a: &Manifest, b: &Manifest) -> bool {
    match (a, b) {
        (
            Manifest::File {
                path: p1,
                chunks: c1,
            },
            Manifest::File {
                path: p2,
                chunks: c2,
            },
        ) => p1 == p2 && c1 == c2,
        (
            Manifest::Directory {
                path: p1,
                content: c1,
            },
            Manifest::Directory {
                path: p2,
                content: c2,
            },
        ) => p1 == p2 && c1 == c2,
        (
            Manifest::Symlink {
                path: p1,
                target: t1,
                ..
            },
            Manifest::Symlink {
                path: p2,
                target: t2,
                ..
            },
        ) => p1 == p2 && t1 == t2,
        _ => false,
    }
}

/// Linux only: `dirs` honours `XDG_DATA_HOME` there, so the test can point the
/// manifest store at a temp dir instead of the real data directory.
#[cfg(target_os = "linux")]
#[test]
fn manifest_round_trip() {
    let _env = ENV_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let data_home = tempfile::tempdir().unwrap();
    // SAFETY: ENV_LOCK keeps the other environment-touching test out.
    unsafe { std::env::set_var("XDG_DATA_HOME", data_home.path()) };

    let key = crate::Key(random());
    let backup_id: crate::BackupId = random();
    let manifests = vec![
        Manifest::Directory {
            path: PathBuf::new(),
            content: HashSet::from([PathBuf::from("a"), PathBuf::from("top")]),
        },
        Manifest::File {
            path: PathBuf::from("top"),
            chunks: vec![random(), random()],
        },
        Manifest::Directory {
            path: PathBuf::from("a"),
            content: HashSet::from([PathBuf::from("f"), PathBuf::from("l")]),
        },
        Manifest::File {
            path: PathBuf::from("a/f"),
            chunks: vec![random()],
        },
        Manifest::Symlink {
            path: PathBuf::from("a/l"),
            target: PathBuf::from("f"),
            symlink_type: SymlinkType::File,
        },
    ];

    write_manifests(&manifests, backup_id, &key).unwrap();
    let hex_id = id_to_name(&backup_id);
    let read = read_manifests(OsStr::new(&hex_id), &key).unwrap();
    assert_eq!(read.len(), manifests.len());
    for (written, read) in manifests.iter().zip(&read) {
        assert!(same_manifest(written, read));
    }

    // Wrong key must not decrypt.
    assert!(read_manifests(OsStr::new(&hex_id), &crate::Key(random())).is_err());

    // The index is authenticated: rewriting it must be detected.
    let dir = data_home.path().join("libak/manifests").join(&hex_id);
    let victim = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
    let mut bytes = fs::read(&victim).unwrap();
    bytes[0] ^= 0xff;
    fs::write(&victim, bytes).unwrap();
    assert!(read_manifests(OsStr::new(&hex_id), &key).is_err());
}

/// What one thing in a folder is. File contents are hashed so a failure doesn't
/// print megabytes.
#[derive(Debug, PartialEq)]
enum Entry {
    Dir,
    File([u8; 32]),
    Link(PathBuf),
}

/// Everything under `root`, keyed by path relative to it. Symlinks are not followed.
fn snapshot(root: &Path) -> BTreeMap<PathBuf, Entry> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Entry>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path.strip_prefix(root).unwrap().to_owned();
            let kind = fs::symlink_metadata(&path).unwrap().file_type();
            if kind.is_symlink() {
                out.insert(rel, Entry::Link(fs::read_link(&path).unwrap()));
            } else if kind.is_dir() {
                out.insert(rel, Entry::Dir);
                walk(root, &path, out);
            } else {
                let hash = blake3::hash(&fs::read(&path).unwrap());
                out.insert(rel, Entry::File(hash.into()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// The real thing, the way the GUI calls it: `full_backup` and `full_restore` with the
/// store redirected into a temp dir. Linux only, because that's where `dirs` follows
/// `XDG_DATA_HOME`.
#[cfg(target_os = "linux")]
#[test]
fn full_round_trip() {
    let _env = ENV_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let data_home = tempfile::tempdir().unwrap();
    // SAFETY: ENV_LOCK keeps the other environment-touching test out.
    unsafe { std::env::set_var("XDG_DATA_HOME", data_home.path()) };

    let source = tempfile::tempdir().unwrap();
    let src = source.path();
    fs::create_dir_all(src.join("docs/deep/deeper")).unwrap();
    fs::create_dir(src.join("empty_dir")).unwrap();
    fs::create_dir_all(src.join("cache/inner")).unwrap();
    fs::write(src.join("hello.txt"), b"hello there").unwrap();
    fs::write(src.join("empty_file"), b"").unwrap();
    fs::write(src.join("docs/notes.txt"), b"general kenobi").unwrap();
    fs::write(
        src.join("docs/deep/deeper/bottom.txt"),
        b"you reached the bottom",
    )
    .unwrap();
    // Several chunks (512 KiB minimum), and a copy that should dedup against it.
    let big: Vec<u8> = (0..3 * 1024 * 1024).map(|_| random::<u8>()).collect();
    fs::write(src.join("big.bin"), &big).unwrap();
    fs::write(src.join("docs/big_copy.bin"), &big).unwrap();
    // To be excluded: one by relative path, one by absolute path, and a whole folder.
    fs::write(src.join("skip_me.txt"), b"secret").unwrap();
    fs::write(src.join("docs/draft.txt"), b"also secret").unwrap();
    fs::write(src.join("cache/inner/junk"), b"junk").unwrap();
    // Symlinks: relative to a file, relative to a folder, absolute, and a dangling one.
    std::os::unix::fs::symlink("hello.txt", src.join("link_to_file")).unwrap();
    std::os::unix::fs::symlink("deep/deeper", src.join("docs/link_to_dir")).unwrap();
    std::os::unix::fs::symlink(src.join("hello.txt"), src.join("absolute_link")).unwrap();
    std::os::unix::fs::symlink("does_not_exist", src.join("dangling_link")).unwrap();

    let excluded_rel = PathBuf::from("skip_me.txt");
    let excluded_abs = src.join("docs/draft.txt");
    let excluded_dir = PathBuf::from("cache");
    let backup_id = full_backup(
        "correct horse battery staple",
        src,
        "test backup",
        &[&excluded_rel, &excluded_abs, &excluded_dir],
        &std::sync::Mutex::new(0.0),
    )
    .unwrap();

    let target = tempfile::tempdir().unwrap();
    let hex_id = id_to_name(&backup_id);
    full_restore(
        "correct horse battery staple",
        OsStr::new(&hex_id),
        target.path(),
        &std::sync::Mutex::new(0.0),
    )
    .unwrap();
    let dst = target.path();

    // 1. Excluded things are not there.
    assert!(!fs::exists(dst.join("skip_me.txt")).unwrap());
    assert!(!fs::exists(dst.join("docs/draft.txt")).unwrap());
    assert!(!fs::exists(dst.join("cache")).unwrap());

    // 2 to 5. Directories, file paths, file contents and symlink targets all match
    // the source, once the excluded things are taken out of it.
    let mut expected = snapshot(src);
    expected.retain(|path, _| {
        path != &excluded_rel && path != Path::new("docs/draft.txt") && !path.starts_with("cache")
    });
    let restored = snapshot(dst);
    assert_eq!(restored, expected);

    // The comparison above is only worth something if it saw what we think it saw.
    assert_eq!(restored[Path::new("docs/deep")], Entry::Dir);
    assert_eq!(restored[Path::new("empty_dir")], Entry::Dir);
    assert_eq!(
        restored[Path::new("link_to_file")],
        Entry::Link(PathBuf::from("hello.txt"))
    );
    assert_eq!(
        restored[Path::new("absolute_link")],
        Entry::Link(src.join("hello.txt"))
    );
    assert_eq!(fs::read(dst.join("big.bin")).unwrap(), big);
}
