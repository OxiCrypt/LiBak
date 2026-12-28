//! Exporting one backup to a `.tar` and importing one back.

use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions, read_dir},
    io::Read,
    path::Path,
    sync::Mutex,
};

use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use tar::Entry;

use crate::{
    Error::{self, InvariantsFailed},
    backend::{
        common::{chunk_path, libak_path, manifest_path, meta_path},
        lock::lock_shared,
        manifest_store::{dir_checkup, read_manifests},
        passwd::pass_to_key,
        salt::{parse_salt, read_salt, salt_path},
        types::{
            Manifest::{self, Directory},
            id_to_name,
        },
    },
};

/// Checks the password, then writes one backup (its manifests, every chunk it uses,
/// `meta`, `test` and the salt) to a `.tar`. Won't overwrite `target`. The whole tar
/// is built in memory first.
pub fn export_backup(
    backup_id: &OsStr,
    passwd: &str,
    target: &Path,
    progress: &Mutex<f64>,
) -> Result<(), Error> {
    dir_checkup()?;
    if target.exists() {
        return Err(Error::TargetExists);
    }
    let meta_backup_dir = meta_path()?.join(backup_id);
    let key = pass_to_key(passwd, &read_salt()?.ok_or(Error::NoSalt)?)?;
    let mut pass_test_file = File::open(meta_backup_dir.join("test"))?;
    let mut pass_test_vec = Vec::new();
    let mut nonce_internal = [0u8; 24];
    pass_test_file.read_exact(&mut nonce_internal)?;
    pass_test_file.read_to_end(&mut pass_test_vec)?;
    let cipher = XChaCha20Poly1305::new(&chacha20poly1305::Key::from(key.0));
    cipher
        .decrypt_in_place(&XNonce::from(nonce_internal), &[], &mut pass_test_vec)
        .map_err(|_| Error::InvalidPassword)?;
    let target_file = File::create(target.with_added_extension("tmp"))?;
    let mut archive = tar::Builder::new(target_file);
    let manifests = read_manifests(backup_id, &key)?;
    let num_manifests = manifests.len();
    for (i, manifest) in manifests.iter().enumerate() {
        match manifest {
            Manifest::Symlink {
                symlink_type: _,
                path,
                target: _,
            }
            | Directory { path, content: _ } => {
                let path = manifest_path()?.join(backup_id).join(id_to_name(
                    blake3::keyed_hash(&key.0, path.as_os_str().as_encoded_bytes()).as_bytes(),
                ));
                archive.append_file(
                    path.strip_prefix(libak_path()?)
                        .map_err(|_| InvariantsFailed)?,
                    &mut File::open(&path)?,
                )?;
            }
            Manifest::File { path, chunks } => {
                for chunk in chunks {
                    let chunk_file = chunk_path()?.join(id_to_name(chunk));
                    archive.append_file(
                        chunk_file
                            .strip_prefix(libak_path()?)
                            .map_err(|_| InvariantsFailed)?,
                        &mut File::open(&chunk_file)?,
                    )?;
                }
                let path = manifest_path()?.join(backup_id).join(id_to_name(
                    blake3::keyed_hash(&key.0, path.as_os_str().as_encoded_bytes()).as_bytes(),
                ));
                archive.append_file(
                    path.strip_prefix(libak_path()?)
                        .map_err(|_| InvariantsFailed)?,
                    &mut File::open(&path)?,
                )?;
            }
        }
        // Far too many entries would need to be present.
        #[allow(clippy::cast_precision_loss)]
        let temp_progress = i as f64 / num_manifests as f64;
        *progress.lock()? = temp_progress;
    }
    archive.append_file(
        meta_backup_dir
            .join("meta")
            .strip_prefix(libak_path()?)
            .map_err(|_| InvariantsFailed)?,
        &mut File::open(meta_backup_dir.join("meta"))?,
    )?;
    archive.append_file(
        meta_backup_dir
            .join("test")
            .strip_prefix(libak_path()?)
            .map_err(|_| InvariantsFailed)?,
        &mut File::open(meta_backup_dir.join("test"))?,
    )?;
    archive.append_file("salt", &mut File::open(salt_path()?)?)?;
    archive.into_inner()?.sync_all()?;
    fs::rename(target.with_added_extension("tmp"), target)?;
    Ok(())
}
/// Unpacks an export into the store. The tar's salt has to match this machine's, or
/// this machine has to have none yet. No password needed, it's all still encrypted.
pub fn import_backup(tar_path: &Path, progress: &Mutex<f64>) -> Result<(), Error> {
    let _lock = lock_shared()?;
    let mut archive_salt = None;
    let mut tarchive = tar::Archive::new(File::open(tar_path)?);
    let entries: Vec<Result<Entry<File>, std::io::Error>> = tarchive.entries()?.collect();
    let num_entries = entries.len();
    for (i, entry) in entries.into_iter().enumerate() {
        let mut entry = entry?;
        if entry.path()? == Path::new("salt") {
            if archive_salt.is_some() {
                return Err(Error::InvalidFile);
            }
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            archive_salt = Some(parse_salt(&bytes)?);
        }
        // Far too many entries would need to be present.
        #[allow(clippy::cast_precision_loss)]
        let temp_progress = i as f64 / num_entries as f64;
        *progress.lock()? = temp_progress;
    }
    let archive_salt = archive_salt.ok_or(Error::InvalidFile)?;
    if read_salt()?.is_some_and(|ours| ours != archive_salt) {
        return Err(Error::SaltMismatch);
    }
    let file = File::open(tar_path)?;
    let libak_tmp_path = libak_path()?.with_added_extension("tmp");
    if libak_tmp_path.exists() {
        fs::remove_dir_all(&libak_tmp_path)?;
    }
    tar::Archive::new(file).unpack(&libak_tmp_path)?;
    sync_dir(&libak_tmp_path)?;
    fs::rename(libak_tmp_path.join("salt"), libak_path()?.join("salt"))?;
    if libak_tmp_path.join("chunks").exists() {
        for entry in read_dir(libak_tmp_path.join("chunks"))? {
            let path = entry?.path();
            fs::rename(
                &path,
                chunk_path()?.join(path.file_name().ok_or(Error::InvariantsFailed)?),
            )?;
        }
    }
    if libak_tmp_path.join("manifests").exists() {
        for entry in read_dir(libak_tmp_path.join("manifests"))? {
            let path = entry?.path();
            let target_path =
                manifest_path()?.join(path.file_name().ok_or(Error::InvariantsFailed)?);
            if target_path.exists() {
                continue;
            }
            fs::rename(&path, &target_path)?;
        }
    }
    if libak_tmp_path.join("meta").exists() {
        for entry in read_dir(libak_tmp_path.join("meta"))? {
            let path = entry?.path();
            let target_path = meta_path()?.join(path.file_name().ok_or(Error::InvariantsFailed)?);
            if target_path.exists() {
                continue;
            }
            fs::rename(&path, &target_path)?;
        }
    }
    fs::remove_dir_all(&libak_tmp_path)?;
    Ok(())
}
fn sync_dir(dir: &Path) -> Result<(), Error> {
    for entry in read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            sync_dir(&entry.path())?;
        } else if entry.file_type()?.is_file() {
            OpenOptions::new()
                .write(true)
                .open(entry.path())?
                .sync_all()?;
        } else {
            // Tampering
            return Err(Error::CryptoError);
        }
    }
    Ok(())
}
