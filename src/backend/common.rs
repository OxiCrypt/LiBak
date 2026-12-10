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

//! Every path into the store. Ask here instead of building paths yourself.

use std::path::PathBuf;

use crate::Error;

/// The store, `libak/` in the local data directory.
pub fn libak_path() -> Result<PathBuf, Error> {
    Ok(dirs::data_local_dir()
        .ok_or(Error::NoDataDir)?
        .join("libak"))
}

/// `meta/`, one folder per backup with its `meta` and `test`.
pub fn meta_path() -> Result<PathBuf, Error> {
    Ok(libak_path()?.join("meta"))
}
/// `manifests/`, one folder per backup with one file per manifest.
pub fn manifest_path() -> Result<PathBuf, Error> {
    Ok(libak_path()?.join("manifests"))
}
/// `chunks/`, every chunk from every backup.
pub fn chunk_path() -> Result<PathBuf, Error> {
    Ok(libak_path()?.join("chunks"))
}
