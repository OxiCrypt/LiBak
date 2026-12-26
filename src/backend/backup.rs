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

//! Making a backup: scan the folder, store the new chunks, write the manifests,
//! `meta` and `test`.

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use rand::random;

use super::{
    chunking::process_file,
    scan::scan,
    types::{Manifest, ScanResult, id_to_name, name_to_id},
};
use crate::{
    BackupId, BackupMetadata,
    Error::{self, InvariantsFailed},
    Key,
    backend::{
        common::{chunk_path, libak_path, meta_path},
        lock::lock_shared,
        manifest_store::{dir_checkup, write_manifests},
        pass_to_key,
        salt::get_or_create_salt,
    },
};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
/// Adds `path`'s name to its parent folder's manifest. The parent always comes first
/// in scan order, so if it isn't in `folder_indexes` something is very wrong.
fn parent_helper(
    path: &Path,
    folder_indexes: &mut HashMap<PathBuf, usize>,
    manifests: &mut [Manifest],
) -> Result<(), Error> {
    let dir = path.parent();
    if let Some(dir) = dir {
        match &mut manifests[*folder_indexes
            .get(&dir.to_path_buf())
            .ok_or(Error::InvariantsFailed)?]
        {
            Manifest::Directory {
                path: dir_path,
                content,
            } => {
                content.insert(
                    path.strip_prefix(dir_path)
                        .map_err(|_| Error::InvariantsFailed)?
                        .to_owned(),
                );
            }
            Manifest::File { path: _, chunks: _ }
            | Manifest::Symlink {
                path: _,
                target: _,
                symlink_type: _,
            } => return Err(Error::InvariantsFailed),
        }
    }
    Ok(())
}
/// Scans `root`, writes every new chunk into `store_dir` and returns the manifests in
/// scan order. Doesn't write the manifests themselves, `full_backup` does that.
pub(super) fn backup(
    root: &Path,
    key: &Key,
    exclude: &[&Path],
    store_dir: &Path,
    progress: &Mutex<f64>,
) -> Result<Vec<Manifest>, Error> {
    let files = scan(root, root, exclude)?;
    let mut manifests = Vec::new();
    let mut store_hashes = HashSet::new();
    let store_dir_contents = store_dir.read_dir()?;
    for i in store_dir_contents {
        match name_to_id(&i?.file_name()) {
            None => {}
            Some(h) => _ = store_hashes.insert(h),
        }
    }
    let mut folder_indexes = HashMap::new();
    let num_files = files.len();
    for (i, file) in files.into_iter().enumerate() {
        match file {
            ScanResult::File(path) => {
                let file = File::open(root.join(&path))?;
                let processed_file = process_file(&file, key, &store_hashes)?;
                for i in &processed_file.chunks {
                    let chunk_final_dst = store_dir.join(id_to_name(&i.id));
                    let mut chunk_file = File::create(chunk_final_dst.with_added_extension("tmp"))?;
                    chunk_file.write_all(&i.nonce)?;
                    chunk_file.write_all(i.data.as_slice())?;
                    chunk_file.sync_all()?;
                    _ = store_hashes.insert(i.id);
                    drop(chunk_file);
                    fs::rename(chunk_final_dst.with_added_extension("tmp"), chunk_final_dst)?;
                }
                parent_helper(&path, &mut folder_indexes, &mut manifests)?;
                manifests.push(Manifest::File {
                    path,
                    chunks: processed_file.manifest.clone(),
                });
            }
            ScanResult::Folder(path) => {
                manifests.push(Manifest::Directory {
                    path: path.clone(),
                    content: HashSet::new(),
                });
                parent_helper(&path, &mut folder_indexes, &mut manifests)?;
                folder_indexes.insert(path, manifests.len() - 1);
            }
            ScanResult::Symlink(path, target, symlink_type) => {
                manifests.push(Manifest::Symlink {
                    path: path.clone(),
                    target,
                    symlink_type,
                });
                parent_helper(&path, &mut folder_indexes, &mut manifests)?;
            }
        }
        // unreasonable impossible amount of entries in one dir for this to matter
        #[allow(clippy::cast_precision_loss)]
        let temp_progress = i as f64 / num_files as f64;
        *progress.lock()? = temp_progress;
    }
    Ok(manifests)
}
/// A whole backup: key from the password, chunks, manifests, `meta` and `test`.
/// The store folder itself is always excluded.
pub(crate) fn full_backup(
    passwd: &str,
    root: &Path,
    name: &str,
    exclude: &[&Path],
    progress: &Mutex<f64>,
) -> Result<BackupId, Error> {
    let _lock = lock_shared()?;
    dir_checkup()?;
    *progress.lock()? = 0.0;
    let mut new_exclude = Vec::new();
    new_exclude.extend_from_slice(exclude);
    let libak_path_copy = libak_path()?;
    new_exclude.push(&libak_path_copy);
    let key = pass_to_key(passwd, &get_or_create_salt()?)?;
    let manifests = backup(root, &key, &new_exclude, &chunk_path()?, progress)?;
    *progress.lock()? = 2.0;
    let backup_id = random();
    write_manifests(&manifests, backup_id, &key)?;
    fs::create_dir(meta_path()?.join(id_to_name(&backup_id)))?;
    let meta_final_dst = meta_path()?.join(id_to_name(&backup_id)).join("meta");
    let mut meta_tmp_file = File::create(meta_final_dst.with_added_extension("tmp"))?;
    let metadata = BackupMetadata {
        version: crate::VERSION,
        time: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| /* 1970 was a while back */ InvariantsFailed)?,
        name: name.to_string(),
        trusted: crate::Trusted::Verifiable,
    };
    let size = postcard::serialize_with_flavor::<BackupMetadata, postcard::ser_flavors::Size, usize>(
        &metadata,
        postcard::ser_flavors::Size::default(),
    )?;
    let mut data = Vec::with_capacity(size);
    data.extend(std::iter::repeat_n(0, size));
    postcard::to_slice(&metadata, data.as_mut_slice())?;
    meta_tmp_file.write_all(&data)?;
    meta_tmp_file.write_all(blake3::keyed_hash(&key.0, &data).as_slice())?;
    meta_tmp_file.sync_all()?;
    drop(meta_tmp_file);
    let test_final_dst = meta_path()?.join(id_to_name(&backup_id)).join("test");
    let mut passwd_check_file_tmp = File::create(test_final_dst.with_added_extension("tmp"))?;
    let nonce_internal: [u8; 24] = random();
    let cipher = XChaCha20Poly1305::new(&chacha20poly1305::Key::from(key.0));
    let mut test = Vec::from(super::PASS_TEST_CONTENTS);
    cipher.encrypt_in_place(&XNonce::from(nonce_internal), &[], &mut test)?;
    passwd_check_file_tmp.write_all(&nonce_internal)?;
    passwd_check_file_tmp.write_all(&test)?;
    passwd_check_file_tmp.sync_all()?;
    drop(passwd_check_file_tmp);
    // avoid testless meta
    fs::rename(test_final_dst.with_added_extension("tmp"), test_final_dst)?;
    fs::rename(meta_final_dst.with_added_extension("tmp"), meta_final_dst)?;
    Ok(backup_id)
}
