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

//! My encrypted backup tool. How it all works is in `docs/ARCHITECTURE.md`.
#![warn(clippy::pedantic)]
// The stupidest clippy lint, mixed in with some of the best.
#![allow(clippy::too_many_lines)]
/// Written into every `meta`. Used now for metadata auth.
const VERSION: u64 = 1;
use std::{
    fs::TryLockError::{self, WouldBlock},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};
slint::include_modules!();
mod backend;
mod gui;
mod theme;
/// The key that comes out of the password. Zeroized when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Key([u8; 32]);
/// Is this Metadata trusted or not?
#[derive(Serialize, Deserialize)]
pub enum Trusted {
    Verifiable,
    NoHash,
}
/// What's in a backup's `meta` file. NOT encrypted, because the list has to show up
/// before you type a password.
#[derive(Serialize, Deserialize)]
pub struct BackupMetadata {
    version: u64,
    name: String,
    time: Duration,
    trusted: Trusted,
}
impl From<BackupMetadataZero> for BackupMetadata {
    fn from(value: BackupMetadataZero) -> Self {
        Self {
            version: value.version,
            name: value.name,
            time: value.time,
            trusted: Trusted::NoHash,
        }
    }
}
#[derive(Serialize, Deserialize)]
pub struct BackupMetadataZero {
    version: u64,
    name: String,
    time: Duration,
}
impl Key {
    fn create_from_slice(slice: &[u8; 32]) -> Self {
        Self(*slice)
    }
}
/// 32 random bytes. The hex of it is the backup's folder name in `meta/` and `manifests/`.
pub type BackupId = [u8; 32];
#[cfg_attr(test, derive(Debug))]
pub enum Error {
    /// Random Error in IO
    Io(std::io::Error),
    /// The file or folder simply does not exist.
    NonExistent,
    /// Error in `FastCDC`'s `StreamCDC`
    ContentDefinedChunking(fastcdc::v2020::Error),
    /// Opaque Cryptographic or Otherwise Error
    CryptoError,
    /// Mysterious String Conversion Error
    MysteriousStringConversionError,
    /// why is there something in the store that has an invalid hash
    InvalidHash,
    /// Path has Non-UTF8 chars
    InvalidPath,
    /// What how did you get this why are you reading this anyway this is impossible(should be)
    InvariantsFailed,
    /// Why do you not have a local data directory
    NoDataDir,
    /// Postcard serialization error
    Postcard(postcard::Error),
    /// The password test file didn't decrypt
    InvalidPassword,
    /// The password test file didn't decrypt in Prune specifically, this is because prune is a soft fail and should be differentiated.
    InvalidPasswordPrune,
    /// avoids hard failing with scary tampering warnings on some data
    TargetNotEmpty,
    /// Not to be confused with `TargetNotEmpty`, this signifies the target for an export of a backup already exists
    TargetExists,
    /// This machine has no salt and is useless
    // Consider reacting an acid and a base to introduce salt
    NoSalt,
    /// The salt in a file or export differs from this machine's salt
    // Consider using standard common acid and base, like NaOH and HCl instead of exotic ones
    SaltMismatch,
    /// A file that should be a salt, or an export, isn't one
    InvalidFile,
    /// Argon2 Error
    // PHOSPHOROUS theen Sulfur Chlorine and Argon POTASSIUM calcium so y'all grow strong SCANDIUM Titanium Vanadium and Chromium and Manganeeeeeeeeese
    // This is the periodic table noble gases stable Halogens and Alkali react aggressively each period will see new outer shells while electrons are added moving to the right
    Argon2(argon2::Error),
    // Where did it all go? Your dreams? What happened to being an astronaut or YouTuber? Why are you here, lurking in the repository of a young'un
    // The years pass in days, and the days pass in weeks.
    // Eventually, it will all slip away.
    // Is that okay?
    // I don't know.
    // but I'm leaning yes
    // Please play outer wilds.
    /// A time that makes no sense, like a backup from the future
    TimeIsBroken,
    /// Poison has occured, and the Mutex is no longer safe.
    Poison,
    /// A lock has already been claimed and it is not safe to continue.
    Locked,
    /// This is an old, unauthenticated, unverifiable piece of metadata
    InsecureMetadata,
    /// This Metadata has an invalid Version
    InvalidVersion,
    /// The Metadata is too short
    TooShort,
    /// Prune needs this for reporting partial failures.
    PartialFailure(u64, Box<Error>),
}
impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}
impl From<argon2::Error> for Error {
    fn from(value: argon2::Error) -> Self {
        Self::Argon2(value)
    }
}
impl From<postcard::Error> for Error {
    fn from(value: postcard::Error) -> Self {
        Self::Postcard(value)
    }
}
impl From<fastcdc::v2020::Error> for Error {
    fn from(value: fastcdc::v2020::Error) -> Self {
        Self::ContentDefinedChunking(value)
    }
}
impl From<chacha20poly1305::Error> for Error {
    fn from(_: chacha20poly1305::Error) -> Self {
        Self::CryptoError
    }
}
impl<T> From<std::sync::PoisonError<T>> for Error {
    fn from(_: std::sync::PoisonError<T>) -> Self {
        Self::Poison
    }
}
impl From<TryLockError> for Error {
    fn from(value: TryLockError) -> Self {
        match value {
            std::fs::TryLockError::Error(e) => e.into(),
            WouldBlock => Error::Locked,
        }
    }
}
fn main() -> Result<(), slint::PlatformError> {
    gui::run()
}
