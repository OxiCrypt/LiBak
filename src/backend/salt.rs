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

//! The one salt per machine.

use super::common::libak_path;
use crate::Error;
use rand::random;
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

pub(super) type Salt = [u8; 16];

/// Where the one salt for the whole store lives.
pub(super) fn salt_path() -> Result<PathBuf, Error> {
    Ok(libak_path()?.join("salt"))
}

/// Parses the raw bytes of a salt file. Anything that isn't exactly one salt is rejected.
pub(super) fn parse_salt(bytes: &[u8]) -> Result<Salt, Error> {
    bytes.try_into().map_err(|_| Error::InvalidFile)
}

/// The store's salt, or `None` if this machine has never made (or been given) one.
pub(super) fn read_salt() -> Result<Option<Salt>, Error> {
    let path = salt_path()?;
    if !fs::exists(&path)? {
        return Ok(None);
    }
    Ok(Some(parse_salt(&fs::read(path)?)?))
}

/// Whether this machine already has a salt, i.e. it is not a first launch.
pub(crate) fn has_salt() -> bool {
    matches!(read_salt(), Ok(Some(_)))
}

/// The store's salt, creating it on first use.
pub(super) fn get_or_create_salt() -> Result<Salt, Error> {
    if let Some(salt) = read_salt()? {
        return Ok(salt);
    }
    let path = salt_path()?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let salt: Salt = random();
    let mut salt_file = File::create(path.with_added_extension("tmp"))?;
    salt_file.write_all(&salt)?;
    salt_file.sync_all()?;
    drop(salt_file);
    fs::rename(path.with_added_extension("tmp"), path)?;
    Ok(salt)
}

/// Writes this store's salt to `target`, so another machine can import it.
pub(crate) fn export_salt(target: &Path) -> Result<(), Error> {
    if target.exists() {
        return Err(Error::TargetExists);
    }
    let salt = read_salt()?.ok_or(Error::NoSalt)?;
    fs::write(target, salt)?;
    Ok(())
}

/// Adopts the salt in `file`. An existing, different salt is never replaced: backups
/// made under it could not be opened any more.
pub(crate) fn import_salt(file: &Path) -> Result<(), Error> {
    let new = parse_salt(&fs::read(file)?)?;
    match read_salt()? {
        Some(current) if current != new => Err(Error::SaltMismatch),
        Some(_) => Ok(()),
        None => {
            let path = salt_path()?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut salt_file = File::create(path.with_added_extension("tmp"))?;
            salt_file.write_all(&new)?;
            salt_file.sync_all()?;
            drop(salt_file);
            fs::rename(path.with_added_extension("tmp"), path)?;
            Ok(())
        }
    }
}
