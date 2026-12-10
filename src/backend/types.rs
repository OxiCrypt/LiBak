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

//! Types and id helpers shared across the backend.

use serde::{Deserialize, Serialize};
use std::{collections::HashSet, ffi::OsStr, path::PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
/// A chunk id or a manifest name hash. Always a keyed blake3 hash, 32 bytes.
pub(super) type Id = [u8; 32];
/// Hex, which is what chunk and manifest files are named.
pub(super) fn id_to_name(id: &Id) -> String {
    hex::encode(id)
}
/// Hex file name back to an id. `None` if it isn't exactly 32 bytes of hex.
pub(super) fn name_to_id(name: &OsStr) -> Option<Id> {
    let id = hex::decode(name.as_encoded_bytes()).ok();
    if let Some(e) = id
        && e.len() == 32
    {
        return e.as_slice().try_into().ok();
    }
    None
}
/// A new chunk ready to be written: its nonce, its id, and the compressed and
/// encrypted data.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct ProcessedChunk {
    pub(super) nonce: [u8; 24],
    pub(super) id: Id,
    pub(super) data: Zeroizing<Vec<u8>>,
}
/// What chunking a file gives back. `chunks` is only the NEW chunks to write,
/// `manifest` is every chunk id in the file, in order.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct ProcessedFile {
    pub(super) chunks: Vec<ProcessedChunk>,
    pub(super) manifest: Vec<Id>,
}
/// One thing `scan` found. Paths are relative to the folder being backed up.
pub(super) enum ScanResult {
    File(PathBuf),
    Folder(PathBuf),
    /// THE FIRST ONE IS THE SYMLINK'S PATH AND SECOND IS TARGET
    Symlink(PathBuf, PathBuf, SymlinkType),
}
/// One file, folder or symlink in a backup. Each one gets serialized, encrypted and
/// saved as its own file in `manifests/<backup id>/`.
#[derive(Clone, Deserialize, Serialize)]
pub(super) enum Manifest {
    /// The chunk ids that make up the file, in order.
    File {
        path: PathBuf,
        chunks: Vec<Id>,
    },
    /// `content` is the names of everything directly inside. Restore checks the
    /// folder against it to catch stuff being added or removed.
    Directory {
        path: PathBuf,
        content: HashSet<PathBuf>,
    },
    /// Saved as a link, never followed.
    Symlink {
        path: PathBuf,
        target: PathBuf,
        symlink_type: SymlinkType,
    },
}
// thanks, Windows
/// Windows needs to know if a symlink points at a file or a folder to recreate it.
#[derive(Clone, Deserialize, Serialize)]
pub(super) enum SymlinkType {
    Folder,
    File,
}
