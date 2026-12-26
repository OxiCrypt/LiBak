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

//! Writing and reading the encrypted manifests, and making the store folders.

use super::types::{Manifest, id_to_name};
use crate::{
    BackupId, Error, Key,
    backend::{
        common::{chunk_path, manifest_path, meta_path},
        types::name_to_id,
    },
};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::AeadInOut};
use rand::random;
use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{Read, Write},
};
use zeroize::Zeroizing;
/// Encrypts and writes every manifest into `manifests/<backup id>/`. Each file is
/// `[index u64 LE][24 byte nonce][ciphertext]`, named by the keyed hash of the path,
/// with `name hash + backup id + index` as associated data.
pub(super) fn write_manifests(
    manifests: &[Manifest],
    backup_id: BackupId,
    key: &Key,
) -> Result<(), Error> {
    dir_checkup()?;
    let bak_id_hex = id_to_name(&backup_id);
    let manifest_dir = manifest_path()?.join(bak_id_hex);
    fs::create_dir(&manifest_dir)?;
    for (i, manifest) in manifests.iter().enumerate() {
        let id = *blake3::keyed_hash(
            &key.0,
            match manifest {
                Manifest::Directory { path, content: _ }
                | Manifest::File { path, chunks: _ }
                | Manifest::Symlink {
                    path,
                    target: _,
                    symlink_type: _,
                } => path.as_os_str().as_encoded_bytes(),
            },
        )
        .as_bytes();
        let size = postcard::serialize_with_flavor::<Manifest, postcard::ser_flavors::Size, usize>(
            manifest,
            postcard::ser_flavors::Size::default(),
        )? + 16;
        let mut aad = Vec::new();
        aad.extend_from_slice(&id);
        aad.extend_from_slice(&backup_id);
        aad.extend_from_slice(&(i as u64).to_le_bytes());
        let mut serialized_manifest = Zeroizing::new(Vec::with_capacity(size));
        let nonce_internal: [u8; 24] = random();
        serialized_manifest.extend(std::iter::repeat_n(0, size - 16));
        postcard::to_slice(manifest, &mut serialized_manifest)?;
        let cipher = XChaCha20Poly1305::new(&chacha20poly1305::Key::from(key.0));
        cipher.encrypt_in_place(
            &XNonce::from(nonce_internal),
            &aad,
            &mut *serialized_manifest,
        )?;
        let manifile_final_dst = manifest_dir.join(id_to_name(&id));
        let mut manifile_tmp = File::create(manifile_final_dst.with_added_extension("tmp"))?;
        manifile_tmp.write_all(&(i as u64).to_le_bytes())?;
        manifile_tmp.write_all(&nonce_internal)?;
        manifile_tmp.write_all(&serialized_manifest)?;
        manifile_tmp.sync_all()?;
        drop(manifile_tmp);
        fs::rename(
            manifile_final_dst.with_added_extension("tmp"),
            manifile_final_dst,
        )?;
    }
    Ok(())
}
/// Decrypts every manifest of a backup and puts them back in scan order. Any file
/// that was changed, renamed, moved from another backup or reordered fails here.
pub(super) fn read_manifests(backup_id: &OsStr, key: &Key) -> Result<Vec<Manifest>, Error> {
    let manifest_dir = manifest_path()?.join(backup_id);
    let mut manifests_indexed = Vec::new();
    for manifest in fs::read_dir(manifest_dir)? {
        let manifest = manifest?;
        let mut manifile = File::open(manifest.path())?;
        let mut index_bytes = [0u8; 8];
        manifile.read_exact(&mut index_bytes)?;
        let index = u64::from_le_bytes(index_bytes);
        let mut aad = Vec::new();
        aad.extend_from_slice(
            &name_to_id(manifest.path().file_name().ok_or(Error::InvariantsFailed)?)
                .ok_or(Error::InvalidHash)?,
        );
        aad.extend_from_slice(&name_to_id(backup_id).ok_or(Error::InvalidHash)?);
        aad.extend_from_slice(&index_bytes);
        let mut nonce_internal = [0u8; 24];
        manifile.read_exact(&mut nonce_internal)?;
        #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
        let mut data_vec = Zeroizing::new(Vec::with_capacity(manifile.metadata()?.len() as usize));
        manifile.read_to_end(&mut data_vec)?;
        let cipher = XChaCha20Poly1305::new(&chacha20poly1305::Key::from(key.0));
        cipher.decrypt_in_place(&XNonce::from(nonce_internal), &aad, &mut *data_vec)?;
        manifests_indexed.push((index, postcard::from_bytes(&data_vec)?));
    }
    manifests_indexed.sort_by_key(|v| v.0);
    let mut manifests = Vec::with_capacity(manifests_indexed.len());
    for v in manifests_indexed {
        manifests.push(v.1);
    }
    Ok(manifests)
}
/// Makes `manifests/`, `chunks/` and `meta/` if they don't exist yet.
pub(super) fn dir_checkup() -> Result<(), Error> {
    for path in [manifest_path()?, chunk_path()?, meta_path()?] {
        if !fs::exists(&path)? {
            fs::create_dir_all(&path)?;
        }
    }
    Ok(())
}
