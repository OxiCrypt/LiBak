use std::{
    ffi::OsStr,
    fs::File,
    io::{Read, Write},
    path::Path,
};

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};

use crate::{
    BackupMetadata,
    Error::{self, InvariantsFailed, NoDataDir},
    backend::{
        manifest_store::{dir_checkup, read_manifests},
        passwd::pass_to_key,
        types::{
            Manifest::{self, Directory},
            id_to_name,
        },
    },
};

pub fn export_backup(backup_id: &OsStr, passwd: &str, target: &Path) -> Result<(), Error> {
    dir_checkup()?;
    if target.exists() {
        return Err(Error::TargetExists);
    }
    let libak_path = &dirs::data_local_dir()
        .ok_or(Error::NoDataDir)?
        .join("libak");
    let meta_dir = &dirs::data_local_dir()
        .ok_or(Error::NoDataDir)?
        .join("libak/meta")
        .join(backup_id);
    let mut meta_file = File::open(meta_dir.join("meta"))?;
    let mut metadata_vec = Vec::new();
    meta_file.read_to_end(&mut metadata_vec)?;
    let metadata = postcard::from_bytes::<BackupMetadata>(&metadata_vec)?;
    let (key, _) = pass_to_key(passwd, Some(metadata.salt))?;
    let mut pass_test_file = File::open(meta_dir.join("test"))?;
    let mut pass_test_vec = Vec::new();
    let mut nonce_internal = [0u8; 24];
    pass_test_file.read_exact(&mut nonce_internal)?;
    pass_test_file.read_to_end(&mut pass_test_vec)?;
    let cipher = XChaCha20Poly1305::new(&chacha20poly1305::Key::from(key.0));
    cipher
        .decrypt_in_place(&XNonce::from(nonce_internal), &[], &mut pass_test_vec)
        .map_err(|_| Error::InvalidPassword)?;
    let target_vec = Vec::new();
    let mut archive = tar::Builder::new(target_vec);
    let manifests = read_manifests(backup_id, &key)?;
    for manifest in manifests {
        match manifest {
            Manifest::Symlink {
                symlink_type: _,
                path,
                target: _,
            }
            | Directory { path, content: _ } => {
                let path = libak_path
                    .join("manifests")
                    .join(backup_id)
                    .join(id_to_name(
                        blake3::keyed_hash(&key.0, path.as_os_str().as_encoded_bytes()).as_bytes(),
                    ));
                archive.append_file(
                    path.strip_prefix(libak_path)
                        .map_err(|_| InvariantsFailed)?,
                    &mut File::open(&path)?,
                )?;
            }
            Manifest::File { path, chunks } => {
                for chunk in chunks {
                    let chunk_path = libak_path.join("chunks").join(id_to_name(&chunk));
                    archive.append_file(
                        chunk_path
                            .strip_prefix(libak_path)
                            .map_err(|_| InvariantsFailed)?,
                        &mut File::open(&chunk_path)?,
                    )?;
                }
                let path = libak_path
                    .join("manifests")
                    .join(backup_id)
                    .join(id_to_name(
                        blake3::keyed_hash(&key.0, path.as_os_str().as_encoded_bytes()).as_bytes(),
                    ));
                archive.append_file(
                    path.strip_prefix(libak_path)
                        .map_err(|_| InvariantsFailed)?,
                    &mut File::open(&path)?,
                )?;
            }
        }
    }
    let meta_dir = &dirs::data_local_dir()
        .ok_or(Error::NoDataDir)?
        .join("libak/meta")
        .join(backup_id);
    archive.append_file(
        meta_dir
            .join("meta")
            .strip_prefix(libak_path)
            .map_err(|_| InvariantsFailed)?,
        &mut File::open(meta_dir.join("meta"))?,
    )?;
    archive.append_file(
        meta_dir
            .join("test")
            .strip_prefix(libak_path)
            .map_err(|_| InvariantsFailed)?,
        &mut File::open(meta_dir.join("test"))?,
    )?;
    let mut target_file = File::create(target)?;
    Ok(target_file.write_all(&archive.into_inner()?)?)
}
pub fn import_backup(tar_path: &Path) -> Result<(), Error> {
    let file = File::open(tar_path)?;
    tar::Archive::new(file).unpack(dirs::data_local_dir().ok_or(NoDataDir)?.join("libak"))?;
    Ok(())
}
