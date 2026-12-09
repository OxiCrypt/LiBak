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

use std::collections::HashSet;
use std::fs::{self, remove_dir_all};
use std::io::Read;
use std::time::UNIX_EPOCH;
use std::{fs::File, fs::read_dir, time};

use chacha20poly1305::{AeadInOut, KeyInit, XNonce};

use crate::Error::InvariantsFailed;
use crate::backend::salt::read_salt;
use crate::backend::types::{Manifest, id_to_name, name_to_id};
use crate::{BackupMetadata, Error};

pub fn prune_backups_since(since: time::SystemTime, pass: &str) -> Result<(), Error> {
    let key = crate::backend::pass_to_key(
        pass,
        &match read_salt()? {
            Some(o) => o,
            None => return Ok(()),
        },
    )?;
    let libak_path = dirs::data_local_dir()
        .ok_or(Error::NoDataDir)?
        .join("libak");
    let mut backup_ids_to_prune = Vec::new();
    let mut backup_ids_live = Vec::new();
    for metadata_folder in read_dir(libak_path.join("meta"))? {
        let metadata_folder = metadata_folder?;
        let mut meta_file = File::open(metadata_folder.path().join("meta"))?;
        let mut metadata = Vec::new();
        meta_file.read_to_end(&mut metadata)?;
        let metadata = postcard::from_bytes::<BackupMetadata>(&metadata)?;
        if (UNIX_EPOCH + metadata.time).duration_since(since).is_ok() {
            backup_ids_live.push(
                metadata_folder
                    .path()
                    .file_name()
                    .ok_or(InvariantsFailed)?
                    .to_os_string(),
            );
        } else {
            backup_ids_to_prune.push(
                metadata_folder
                    .path()
                    .file_name()
                    .ok_or(InvariantsFailed)?
                    .to_os_string(),
            );
            fs::remove_dir_all(metadata_folder.path())?;
        }
    }
    let mut chunks_to_remove = HashSet::new();
    for backup_dir in backup_ids_to_prune {
        let backup = libak_path.join("manifests").join(&backup_dir);
        for manifest_file in read_dir(backup)? {
            let manifest_file = manifest_file?;
            let manifest_id = blake3::keyed_hash(
                &key.0,
                manifest_file
                    .path()
                    .file_name()
                    .ok_or(Error::InvariantsFailed)?
                    .to_os_string()
                    .as_encoded_bytes(),
            );
            let mut manifest_vec = Vec::new();
            let mut manifest_file = File::open(manifest_file.path())?;
            let cipher =
                chacha20poly1305::XChaCha20Poly1305::new(&chacha20poly1305::Key::from(key.0));
            let mut aad = Vec::new();
            aad.extend_from_slice(manifest_id.as_bytes());
            aad.extend_from_slice(&name_to_id(&backup_dir).ok_or(Error::InvariantsFailed)?);
            let mut index_bytes = [0u8; 8];
            manifest_file.read_exact(&mut index_bytes)?;
            aad.extend_from_slice(&index_bytes);
            manifest_file.read_to_end(&mut manifest_vec)?;
            let nonce: [u8; 24] = manifest_vec[0..24]
                .try_into()
                .map_err(|_| Error::InvariantsFailed)?;
            manifest_vec.drain(0..24);
            cipher.decrypt_in_place(&XNonce::from(nonce), &aad, &mut manifest_vec)?;
            let manifest = postcard::from_bytes::<Manifest>(&manifest_vec)?;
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
                        chunks_to_remove.insert(id);
                    }
                }
            }
        }
        remove_dir_all(libak_path.join("manifests").join(&backup_dir))?;
    }
    for backup_dir in backup_ids_live {
        let backup = libak_path.join("manifests").join(&backup_dir);
        for manifest_file in read_dir(backup)? {
            let manifest_file = manifest_file?;
            let manifest_id = blake3::keyed_hash(
                &key.0,
                manifest_file
                    .path()
                    .file_name()
                    .ok_or(Error::InvariantsFailed)?
                    .to_os_string()
                    .as_encoded_bytes(),
            );
            let mut manifest_vec = Vec::new();
            let mut manifest_file = File::open(manifest_file.path())?;
            let cipher =
                chacha20poly1305::XChaCha20Poly1305::new(&chacha20poly1305::Key::from(key.0));
            let mut aad = Vec::new();
            aad.extend_from_slice(manifest_id.as_bytes());
            aad.extend_from_slice(&name_to_id(&backup_dir).ok_or(Error::InvariantsFailed)?);
            let mut index_bytes = [0u8; 8];
            manifest_file.read_exact(&mut index_bytes)?;
            aad.extend_from_slice(&index_bytes);
            manifest_file.read_to_end(&mut manifest_vec)?;
            let nonce: [u8; 24] = manifest_vec[0..24]
                .try_into()
                .map_err(|_| Error::InvariantsFailed)?;
            manifest_vec.drain(0..24);
            cipher.decrypt_in_place(&XNonce::from(nonce), &aad, &mut manifest_vec)?;
            let manifest = postcard::from_bytes::<Manifest>(&manifest_vec)?;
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
                        chunks_to_remove.remove(&id);
                    }
                }
            }
        }
    }
    for chunk in chunks_to_remove {
        fs::remove_file(libak_path.join("chunks").join(id_to_name(&chunk)))?;
    }
    Ok(())
}
