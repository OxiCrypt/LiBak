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

//! Everything that touches the store. The GUI only gets what's re-exported here.

mod backup;
mod backup_management;
mod chunking;
mod common;
mod compat;
mod list;
mod lock;
mod manifest_store;
mod passwd;
mod prune;
mod restore;
mod salt;
mod scan;
mod types;
#[cfg(test)]
use backup::backup;
pub(crate) use backup::full_backup;
pub(crate) use backup_management::{export_backup, import_backup};
pub(crate) use compat::upgrade_all_with_pass;
pub(crate) use list::{BackupSummary, list_backups};
#[cfg(test)]
use manifest_store::read_manifests;
#[cfg(test)]
use manifest_store::write_manifests;
pub use passwd::pass_to_key;
pub(crate) use prune::prune_backups_since;
pub(crate) use restore::full_restore;
#[cfg(test)]
use restore::restore;
pub(crate) use salt::{export_salt, has_salt, import_salt};
#[cfg(test)]
mod tests;
/// Encrypted into each backup's `test` file. If it decrypts, the password is right.
static PASS_TEST_CONTENTS: &[u8; 58] =
    b"this is an important file, designed for testing passwords.";
