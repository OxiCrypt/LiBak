use std::{
    fs::{self, File},
    path::PathBuf,
};

use crate::{
    Error,
    backend::{common::libak_path, manifest_store::dir_checkup},
};

static LOCK_SUFFIX: &str = "libak_chunk.lock";
fn lock_file_path() -> Result<PathBuf, Error> {
    Ok(libak_path()?.join(LOCK_SUFFIX))
}
pub fn lock_shared() -> Result<File, Error> {
    dir_checkup()?;
    if !lock_file_path()?.exists() {
        fs::File::create(lock_file_path()?)?;
    }
    let lock = File::open(lock_file_path()?)?;
    lock.try_lock_shared()?;
    Ok(lock)
}
pub fn lock_chunks() -> Result<File, Error> {
    dir_checkup()?;
    if !lock_file_path()?.exists() {
        fs::File::create(lock_file_path()?)?;
    }
    let lock = File::open(lock_file_path()?)?;
    lock.try_lock()?;
    Ok(lock)
}
