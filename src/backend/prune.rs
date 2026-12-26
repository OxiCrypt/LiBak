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

//! Deleting old backups and the chunks only they used.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, DirEntry, remove_dir_all};
use std::io::Read;
use std::sync::Mutex;
use std::time::UNIX_EPOCH;
use std::{fs::File, fs::read_dir, time};

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::Error::{self, CryptoError, InvariantsFailed, TooShort};
use crate::Trusted;
use crate::backend::common::{chunk_path, manifest_path, meta_path};
use crate::backend::compat;
use crate::backend::lock::lock_chunks;
use crate::backend::manifest_store::read_manifests;
use crate::backend::salt::read_salt;
use crate::backend::types::{Manifest, id_to_name, name_to_id};
struct BackupFolderWithKey {
    backup: OsString,
    key: usize,
}
/// Deletes every backup made before `since` that opens with `pass`, and every chunk
/// that only those backups used. Backups with a different password are left alone.
/// Does nothing if there's no salt, and returns `InvalidPasswordPrune` if no backup
/// opens with any of the passwords in `passwords` and it is not going to prune orphans.
/// Reports how far along it is through `progress`.
/// Uses multiple passwords for the sake of being able to prune orphans after a crashed backup.
/// If insecure metadata is found, it is not pruned for safety and triggers the safety, returning Error.
pub fn prune_backups_since(
    since: time::SystemTime,
    passwords: &[&str],
    progress: &Mutex<f64>,
    trust_legacy: bool,
) -> Result<u64, Error> {
    let _lock = lock_chunks()?;
    *progress.lock()? = 0.0;
    let mut keys = Zeroizing::new(Vec::with_capacity(passwords.len()));
    for pass in passwords {
        keys.push(crate::backend::pass_to_key(
            pass,
            &match read_salt()? {
                Some(o) => o,
                None => return Ok(0),
            },
        )?);
    }
    let mut backup_ids_to_prune = Vec::new();
    let mut backup_ids_live = Vec::new();
    let meta_dir_entries: Vec<DirEntry> = read_dir(meta_path()?)?.collect::<Result<_, _>>()?;
    let dir_entries_cnt = meta_dir_entries.len();
    let mut safe_delete = true;
    let mut safety_tripped = false;
    for (i, metadata_folder) in meta_dir_entries.iter().enumerate() {
        let Ok(mut meta_file) = File::open(metadata_folder.path().join("meta")) else {
            safe_delete = false;
            continue;
        };
        let Ok(mut pass_test_file) = File::open(metadata_folder.path().join("test")) else {
            safe_delete = false;
            continue;
        };
        let mut pass_test_vec = Vec::new();
        let mut nonce_internal = [0u8; 24];
        let Ok(()) = pass_test_file.read_exact(&mut nonce_internal) else {
            safe_delete = false;
            continue;
        };
        pass_test_file.read_to_end(&mut pass_test_vec)?;
        let mut has_succeeded = false;
        for (j, key) in keys.iter().enumerate() {
            let cipher = XChaCha20Poly1305::new(&chacha20poly1305::Key::from(key.0));
            if cipher
                .decrypt_in_place(&XNonce::from(nonce_internal), &[], &mut pass_test_vec)
                .is_err()
            {
                continue;
            }
            has_succeeded = true;
            let mut metadata = Vec::new();
            meta_file.read_to_end(&mut metadata)?;
            let metadata = match compat::read_metadata_verify(&metadata, key) {
                Ok(m) => m,
                Err(e) => match e {
                    CryptoError | TooShort => continue,
                    _ => return Err(e),
                },
            };
            let mut is_trusted = true;
            if !trust_legacy {
                match metadata.trusted {
                    Trusted::Verifiable => {}
                    Trusted::NoHash => {
                        safety_tripped = true;
                        is_trusted = false;
                    }
                }
            }
            if !is_trusted || (UNIX_EPOCH + metadata.time).duration_since(since).is_ok() {
                backup_ids_live.push(BackupFolderWithKey {
                    backup: metadata_folder
                        .path()
                        .file_name()
                        .ok_or(InvariantsFailed)?
                        .to_os_string(),
                    key: j,
                });
            } else {
                backup_ids_to_prune.push(BackupFolderWithKey {
                    backup: metadata_folder
                        .path()
                        .file_name()
                        .ok_or(InvariantsFailed)?
                        .to_os_string(),
                    key: j,
                });
                fs::remove_dir_all(metadata_folder.path())?;
            }
            break;
        }
        if !has_succeeded {
            safe_delete = false;
        }
        // unreasonable impossible amount of entries in one dir for this to matter
        #[allow(clippy::cast_precision_loss)]
        let progress_temp = (i as f64 / dir_entries_cnt as f64) / 2.0;
        *progress.lock()? = progress_temp;
    }
    if backup_ids_to_prune.is_empty() && !safe_delete {
        if backup_ids_live.is_empty() {
            return Err(Error::InvalidPasswordPrune);
        }
        return Ok(0);
    }
    *progress.lock()? = 0.5;
    let mut chunks_to_keep = HashSet::new();
    let mut chunks_to_remove = HashSet::new();
    for i in 0..2 {
        for (j, backup_dir) in if i == 0 {
            &backup_ids_to_prune
        } else {
            &backup_ids_live
        }
        .iter()
        .enumerate()
        {
            for manifest in read_manifests(&backup_dir.backup, &keys[backup_dir.key])? {
                match manifest {
                    Manifest::Directory {
                        path: _,
                        content: _,
                    }
                    | Manifest::Symlink {
                        path: _,
                        target: _,
                        symlink_type: _,
                    } => {}
                    Manifest::File { path: _, chunks } => {
                        for id in chunks {
                            if i == 0 {
                                chunks_to_remove.insert(id);
                            } else {
                                chunks_to_keep.insert(id);
                                chunks_to_remove.remove(&id);
                            }
                        }
                    }
                }
            }
            #[allow(clippy::cast_precision_loss)]
            let progress_temp = ((j as f64
                / (if i == 0 {
                    backup_ids_to_prune.len()
                } else {
                    backup_ids_live.len()
                } as f64))
                / 4.0
                + 0.5)
                + if i == 0 { 0.0 } else { 0.25 };
            *progress.lock()? = progress_temp;
            if i == 0 {
                remove_dir_all(manifest_path()?.join(&backup_dir.backup))?;
            }
        }
    }
    *progress.lock()? = 2.0;
    if safe_delete {
        for chunk in read_dir(chunk_path()?)? {
            let chunk = chunk?;
            if !chunks_to_keep.contains(&if let Some(o) =
                name_to_id(chunk.path().file_name().ok_or(InvariantsFailed)?)
            {
                o
            } else {
                fs::remove_file(chunk.path())?;
                continue;
            }) {
                fs::remove_file(chunk.path())?;
            }
        }
    } else {
        for chunk in chunks_to_remove {
            fs::remove_file(chunk_path()?.join(id_to_name(&chunk)))?;
        }
    }
    if safety_tripped {
        return Err(Error::PartialFailure(
            backup_ids_to_prune.len() as u64,
            Box::new(Error::InsecureMetadata),
        ));
    }
    Ok(backup_ids_to_prune.len() as u64)
}
