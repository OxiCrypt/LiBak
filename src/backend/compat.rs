use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};

use crate::{
    BackupMetadata, BackupMetadataZero,
    Error::{self, CryptoError},
    Key, VERSION,
    backend::{common::meta_path, manifest_store::dir_checkup, pass_to_key, salt},
};
use std::{
    fs::{self, File},
    io::{Read, Write},
};

pub fn read_metadata_verify(bytes: &[u8], key: &Key) -> Result<BackupMetadata, Error> {
    let version = postcard::from_bytes::<u64>(bytes)?;
    if version == 0 {
        Ok(BackupMetadata::from(postcard::from_bytes::<
            BackupMetadataZero,
        >(bytes)?))
    } else if version == 1 {
        let (mut meta, hash) = postcard::take_from_bytes::<BackupMetadata>(bytes)?;
        meta.trusted = crate::Trusted::Verifiable;
        if bytes.len() < 32 {
            return Err(Error::TooShort);
        }
        if blake3::keyed_hash(&key.0, &bytes[0..bytes.len() - 32]).as_slice() == hash {
            Ok(meta)
        } else {
            Err(CryptoError)
        }
    } else {
        Err(Error::InvalidVersion)
    }
}
pub fn read_metadata_unverified(bytes: &[u8]) -> Result<BackupMetadata, Error> {
    let version = postcard::from_bytes::<u64>(bytes)?;
    if version == 0 {
        Ok(BackupMetadata::from(postcard::from_bytes::<
            BackupMetadataZero,
        >(bytes)?))
    } else if version == 1 {
        let mut meta = postcard::from_bytes::<BackupMetadata>(bytes)?;
        meta.trusted = crate::Trusted::Verifiable;
        Ok(meta)
    } else {
        Err(Error::InvalidVersion)
    }
}
pub fn upgrade_all_with_pass(password: &str) -> Result<u64, Error> {
    dir_checkup()?;
    let key = pass_to_key(
        password,
        &match salt::read_salt()? {
            Some(salt) => salt,
            None => return Ok(0),
        },
    )?;
    let mut backups_upgraded = 0;
    for backup in fs::read_dir(meta_path()?)? {
        let backup = backup?;
        let Ok(mut pass_test_file) = File::open(backup.path().join("test")) else {
            continue;
        };
        let mut pass_test_vec = Vec::new();
        let mut nonce_internal = [0u8; 24];
        let Ok(()) = pass_test_file.read_exact(&mut nonce_internal) else {
            continue;
        };
        pass_test_file.read_to_end(&mut pass_test_vec)?;
        let cipher = XChaCha20Poly1305::new(&chacha20poly1305::Key::from(key.0));
        if cipher
            .decrypt_in_place(&XNonce::from(nonce_internal), &[], &mut pass_test_vec)
            .is_ok()
        {
            let Ok(mut meta_file) = File::open(backup.path().join("meta")) else {
                continue;
            };
            let mut metadata_bytes = Vec::new();
            meta_file.read_to_end(&mut metadata_bytes)?;
            if let Ok(ver) = postcard::from_bytes::<u64>(&metadata_bytes)
                && ver < VERSION
            {
                if ver == 0 {
                    let mut metadata = BackupMetadata::from(
                        match postcard::from_bytes::<BackupMetadataZero>(&metadata_bytes) {
                            Ok(meta) => meta,
                            Err(_) => continue,
                        },
                    );
                    metadata.trusted = crate::Trusted::Verifiable;
                    metadata.version = VERSION;
                    // Needed in case of extra data or a mismatched version indicator
                    let size = postcard::serialize_with_flavor::<
                        BackupMetadata,
                        postcard::ser_flavors::Size,
                        usize,
                    >(
                        &metadata, postcard::ser_flavors::Size::default()
                    )?;
                    let mut data = Vec::with_capacity(size);
                    data.extend(std::iter::repeat_n(0, size));
                    postcard::to_slice(&metadata, data.as_mut_slice())?;
                    let mut temp_meta_file = File::create(backup.path().join("meta.tmp"))?;
                    temp_meta_file.write_all(&data)?;
                    temp_meta_file.write_all(blake3::keyed_hash(&key.0, &data).as_slice())?;
                    temp_meta_file.sync_all()?;
                    fs::rename(backup.path().join("meta.tmp"), backup.path().join("meta"))?;
                    backups_upgraded += 1;
                } else {
                    return Err(Error::InvalidVersion);
                }
            }
        }
    }
    Ok(backups_upgraded)
}
