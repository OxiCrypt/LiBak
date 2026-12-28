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

//! Hooks the Slint window up to the backend. Every action runs on a worker thread
//! and reports back on the UI thread.

use crate::{
    AppWindow, BackupItem, Error,
    backend::{
        BackupSummary, export_backup, export_salt, full_backup, full_restore, has_salt,
        import_backup, import_salt, list_backups, prune_backups_since, upgrade_all_with_pass,
    },
};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::{
    cell::RefCell,
    ffi::{OsStr, OsString},
    path::{Component, Path, PathBuf},
    rc::Rc,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, SystemTime},
};
use zeroize::Zeroizing;

/// Turns what the user typed into a path, expanding a leading `~` (the shell does that
/// normally, a text field doesn't).
fn expand_path(typed: &str) -> PathBuf {
    let typed = typed.trim();
    if typed == "~" {
        return dirs::home_dir().unwrap_or_else(|| PathBuf::from(typed));
    }
    if let Some(rest) = typed.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(typed)
}

/// Resolves the typed exclusions against the backup root. Relative entries count as
/// relative to the root. The scanner matches exact paths, so anything that isn't
/// inside the root (or contains `..`) could never match and is reported instead of
/// being silently ignored.
fn resolve_exclusions(root: &Path, typed: &[String]) -> Result<Vec<PathBuf>, String> {
    let mut resolved = Vec::new();
    for entry in typed {
        let expanded = expand_path(entry);
        if expanded.components().any(|c| c == Component::ParentDir) {
            return Err(format!(
                "\"{entry}\" contains \"..\", please type the full path."
            ));
        }
        let full = if expanded.is_absolute() {
            expanded
        } else {
            root.join(expanded)
        };
        if full == root || !full.starts_with(root) {
            return Err(format!(
                "\"{entry}\" is not inside the folder being backed up."
            ));
        }
        resolved.push(full);
    }
    Ok(resolved)
}

/// How much a prune got done before it stopped.
fn deleted_so_far(deleted: u64) -> String {
    match deleted {
        0 => "No backups were deleted.".into(),
        1 => "Deleted 1 old backup.".into(),
        n => format!("Deleted {n} old backups."),
    }
}

/// Turns an error into something a non-technical person can act on.
fn describe(e: &Error) -> String {
    match e {
        Error::InvalidPassword => "Wrong password.".into(),
        Error::InvalidPasswordPrune => {
            "No backups open with that password, so nothing was deleted.".into()
        }
        Error::CryptoError => {
            "This backup is damaged or has been tampered with, and can't be trusted.".into()
        }
        Error::TargetExists => "That file already exists. Pick a new file name.".into(),
        Error::TargetNotEmpty => "The restore folder must be empty.".into(),
        Error::NonExistent => "That file or folder doesn't exist.".into(),
        Error::NoDataDir => "Couldn't find a place to store backups on this system.".into(),
        Error::NoSalt => "This machine has no salt yet. Make a backup first, or import the salt from your other machine.".into(),
        Error::SaltMismatch => "This salt doesn't match the one already used on this machine, and the two can't be mixed.".into(),
        Error::InvalidFile => "That isn't a valid LiBak file.".into(),
        Error::TimeIsBroken => {
            "Your computer's clock looks wrong (a backup is dated in the future).".into()
        }
        Error::Io(io) => format!("File error: {io}"),
        Error::Argon2(_) => "Couldn't derive a key from the password.".into(),
        Error::Locked => "Another instance of LiBak or another program is using the internal store and the operation cannot proceed. Try again later.".into(),
        Error::InsecureMetadata => {
            "Some backups are from an older version of LiBak, so their dates can't be verified.".into()
        }
        Error::InvalidVersion => {
            "A backup was made by a newer version of LiBak than this one. Update LiBak to use it.".into()
        }
        Error::TooShort => {
            "A backup's information file is cut short, probably by an interrupted backup or damaged disk. It can't be read.".into()
        }
        Error::InvalidPath => {
            "A file or folder has a name that isn't valid text, so LiBak can't back it up. Rename it and try again.".into()
        }
        Error::PartialFailure(done, cause) => {
            format!("{} Then it stopped: {}", deleted_so_far(*done), describe(cause))
        }
        Error::Postcard(_)
        | Error::ContentDefinedChunking(_)
        | Error::MysteriousStringConversionError
        | Error::InvalidHash
        | Error::Poison
        | Error::InvariantsFailed => "Something went wrong internally.".into(),
    }
}

/// `YYYY-MM-DD HH:MM` in UTC from a Unix timestamp, no date crate needed
/// (Howard Hinnant's civil-from-days).
fn format_time(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}

/// First 8 characters of the backup id, enough to tell backups apart in the list.
fn short_id(id: &OsStr) -> String {
    id.to_string_lossy().chars().take(8).collect()
}

/// Turns the backend's list into the rows the Slint list shows.
fn to_items(backups: &[BackupSummary]) -> Vec<BackupItem> {
    backups
        .iter()
        .map(|b| BackupItem {
            name: b.metadata.name.as_str().into(),
            time: format_time(b.metadata.time.as_secs()).into(),
            id: short_id(&b.id).into(),
        })
        .collect()
}

/// Shows `text` in the bar at the bottom, red if it's an error. Empty hides it.
fn show_message(ui: &AppWindow, text: impl Into<SharedString>, is_error: bool) {
    ui.set_message(text.into());
    ui.set_message_is_error(is_error);
}

thread_local! {
    /// Backup directory names parallel to the rows shown in the UI, so a click on row N
    /// maps to the right directory. Only ever touched on the UI thread.
    static IDS: RefCell<Vec<OsString>> = const { RefCell::new(Vec::new()) };
}

thread_local! {
    /// Copies the running action's progress into the window a few times a second.
    static PROGRESS_TIMER: slint::Timer = slint::Timer::default();
}

thread_local! {
    /// A prune that stopped because some backups' dates can't be verified, waiting for
    /// the user to say whether to go ahead. Only ever touched on the UI thread.
    static PENDING_PRUNE: RefCell<Option<(Zeroizing<String>, SystemTime)>> =
        const { RefCell::new(None) };
}

/// Runs a prune on a worker thread. If it refuses because of unverifiable metadata and
/// `trust_legacy` is off, it keeps the password and asks the user instead of failing.
fn run_prune(ui: &AppWindow, cutoff: SystemTime, password: Zeroizing<String>, trust_legacy: bool) {
    ui.set_busy(true);
    show_message(ui, "", false);
    let weak = ui.as_weak();
    let progress = track_progress(ui);
    thread::spawn(move || {
        let result = prune_backups_since(cutoff, &[password.as_str()], &progress, trust_legacy);
        _ = weak.upgrade_in_event_loop(move |ui| {
            ui.set_busy(false);
            stop_progress(&ui);
            match result {
                Ok(deleted) => {
                    refresh(&ui);
                    let message = match deleted {
                        0 => "No backups were old enough to delete.".into(),
                        1 => "Deleted 1 old backup.".into(),
                        n => format!("Deleted {n} old backups."),
                    };
                    show_message(&ui, message, false);
                }
                Err(Error::PartialFailure(deleted, cause))
                    if !trust_legacy && matches!(*cause, Error::InsecureMetadata) =>
                {
                    // Everything with a verifiable date was already pruned, so the list changed.
                    refresh(&ui);
                    show_message(&ui, deleted_so_far(deleted), false);
                    PENDING_PRUNE.with(|p| *p.borrow_mut() = Some((password, cutoff)));
                    ui.set_legacy_prompt(true);
                }
                Err(e) => show_message(&ui, describe(&e), true),
            }
        });
    });
}

/// Starts showing progress. Hand the returned value to the backend, and call
/// `stop_progress` when it's done.
fn track_progress(ui: &AppWindow) -> Arc<Mutex<f64>> {
    let progress = Arc::new(Mutex::new(0.0));
    ui.set_progress(0.0);
    let weak = ui.as_weak();
    let shared = progress.clone();
    PROGRESS_TIMER.with(|timer| {
        timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(100),
            move || {
                if let Some(ui) = weak.upgrade()
                    && let Ok(value) = shared.lock().map(|p| *p)
                {
                    #[allow(clippy::cast_possible_truncation)]
                    ui.set_progress(value as f32);
                }
            },
        );
    });
    progress
}

/// Stops the timer and goes back to the plain busy bar for the next action.
fn stop_progress(ui: &AppWindow) {
    PROGRESS_TIMER.with(slint::Timer::stop);
    ui.set_progress(-1.0);
}

/// Reloads the backup list and `IDS`, and clears the selection.
fn refresh(ui: &AppWindow) {
    match list_backups() {
        Ok(list) => {
            ui.set_backups(ModelRc::new(VecModel::from(to_items(&list))));
            IDS.with_borrow_mut(|ids| *ids = list.into_iter().map(|b| b.id).collect());
            ui.set_selected(-1);
        }
        Err(e) => show_message(ui, describe(&e), true),
    }
}

/// Builds the window, hooks up every callback and runs until it's closed.
pub fn run() -> Result<(), slint::PlatformError> {
    let ui = AppWindow::new()?;
    if let Some(problem) = crate::theme::apply(&ui) {
        show_message(&ui, problem, true);
    }
    refresh(&ui);
    ui.on_refresh_backups({
        let weak = ui.as_weak();
        move || {
            if let Some(ui) = weak.upgrade() {
                refresh(&ui);
            }
        }
    });

    ui.set_can_browse(cfg!(feature = "file-picker"));
    ui.set_show_salt_warning(!has_salt());
    // Async on purpose: macOS only allows native dialogs on the main thread, and the
    // async API hands the dialog to it while the UI keeps running. A cancelled or
    // unavailable dialog (e.g. no portal on Linux) just does nothing; typing a path
    // always works.
    #[cfg(feature = "file-picker")]
    ui.on_browse({
        let weak = ui.as_weak();
        move |which| {
            let Some(ui) = weak.upgrade() else { return };
            let which = which.to_string();
            let start = expand_path(
                match which.as_str() {
                    "target" => ui.get_target_path(),
                    "export" => ui.get_export_path(),
                    "import" => ui.get_import_path(),
                    "salt-export" => ui.get_salt_export_path(),
                    "salt-import" => ui.get_salt_import_path(),
                    _ => ui.get_source_path(),
                }
                .as_str(),
            );
            let weak = weak.clone();
            _ = slint::spawn_local(async move {
                let mut dialog = rfd::AsyncFileDialog::new();
                if start.is_dir() {
                    dialog = dialog.set_directory(&start);
                } else if let Some(parent) = start.parent().filter(|p| p.is_dir()) {
                    dialog = dialog.set_directory(parent);
                }
                let picked = match which.as_str() {
                    "export" => dialog.set_file_name("backup.tar").save_file().await,
                    "import" | "salt-import" => dialog.pick_file().await,
                    "salt-export" => dialog.set_file_name("libak-salt").save_file().await,
                    _ => dialog.pick_folder().await,
                };
                let Some(picked) = picked else {
                    return;
                };
                let path = picked.path().to_string_lossy().into_owned();
                let Some(ui) = weak.upgrade() else { return };
                match which.as_str() {
                    "source" => ui.set_source_path(path.into()),
                    "target" => ui.set_target_path(path.into()),
                    "export" => ui.set_export_path(path.into()),
                    "import" => ui.set_import_path(path.into()),
                    "salt-export" => ui.set_salt_export_path(path.into()),
                    "salt-import" => ui.set_salt_import_path(path.into()),
                    _ => ui.invoke_add_exclusion(path.into()),
                }
            });
        }
    });

    let exclusions: Rc<VecModel<SharedString>> = Rc::new(VecModel::default());
    ui.set_exclusions(ModelRc::from(exclusions.clone()));
    ui.on_add_exclusion({
        let exclusions = exclusions.clone();
        move |typed| {
            let typed = typed.trim();
            if !typed.is_empty() && !exclusions.iter().any(|e| e == typed) {
                exclusions.push(typed.into());
            }
        }
    });
    ui.on_remove_exclusion({
        let exclusions = exclusions.clone();
        move |i| {
            if let Ok(i) = usize::try_from(i)
                && i < exclusions.row_count()
            {
                exclusions.remove(i);
            }
        }
    });

    ui.on_start_backup({
        let weak = ui.as_weak();
        let exclusions = exclusions.clone();
        move |source, name, password| {
            let Some(ui) = weak.upgrade() else { return };
            let password = Zeroizing::new(password.to_string());
            let source = expand_path(source.as_str());
            if !source.is_dir() {
                show_message(&ui, "That folder doesn't exist.", true);
                return;
            }
            let typed: Vec<String> = exclusions.iter().map(|e| e.to_string()).collect();
            let excluded = match resolve_exclusions(&source, &typed) {
                Ok(e) => e,
                Err(msg) => {
                    show_message(&ui, msg, true);
                    return;
                }
            };
            let name = name.to_string();
            ui.set_busy(true);
            show_message(&ui, "", false);
            let weak = weak.clone();
            let progress = track_progress(&ui);
            thread::spawn(move || {
                let excluded_refs: Vec<&Path> = excluded.iter().map(PathBuf::as_path).collect();
                let result = full_backup(&password, &source, &name, &excluded_refs, &progress);
                drop(password);
                _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_busy(false);
                    stop_progress(&ui);
                    match result {
                        Ok(_) => {
                            refresh(&ui);
                            show_message(&ui, "Backup finished.", false);
                        }
                        Err(e) => show_message(&ui, describe(&e), true),
                    }
                });
            });
        }
    });

    ui.on_start_restore({
        let weak = ui.as_weak();
        move |index, target, password| {
            let Some(ui) = weak.upgrade() else { return };
            let password = Zeroizing::new(password.to_string());
            let Some(id) = usize::try_from(index)
                .ok()
                .and_then(|i| IDS.with_borrow(|ids| ids.get(i).cloned()))
            else {
                show_message(&ui, "Pick a backup first.", true);
                return;
            };
            let target = expand_path(target.as_str());
            ui.set_busy(true);
            show_message(&ui, "", false);
            let weak = weak.clone();
            let progress = track_progress(&ui);
            thread::spawn(move || {
                let result = full_restore(&password, &id, &target, &progress);
                drop(password);
                _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_busy(false);
                    stop_progress(&ui);
                    match result {
                        Ok(()) => show_message(&ui, "Restore finished.", false),
                        Err(e) => show_message(&ui, describe(&e), true),
                    }
                });
            });
        }
    });

    ui.on_start_export({
        let weak = ui.as_weak();
        move |index, target, password| {
            let Some(ui) = weak.upgrade() else { return };
            let password = Zeroizing::new(password.to_string());
            let Some(id) = usize::try_from(index)
                .ok()
                .and_then(|i| IDS.with_borrow(|ids| ids.get(i).cloned()))
            else {
                show_message(&ui, "Pick a backup first.", true);
                return;
            };
            let target = expand_path(target.as_str());
            ui.set_busy(true);
            show_message(&ui, "", false);
            let weak = weak.clone();
            let progress = track_progress(&ui);
            thread::spawn(move || {
                let result = export_backup(&id, &password, &target, &progress);
                drop(password);
                _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_busy(false);
                    stop_progress(&ui);
                    match result {
                        Ok(()) => show_message(&ui, "Export finished.", false),
                        Err(e) => show_message(&ui, describe(&e), true),
                    }
                });
            });
        }
    });

    ui.on_start_import({
        let weak = ui.as_weak();
        move |path| {
            let Some(ui) = weak.upgrade() else { return };
            let path = expand_path(path.as_str());
            if !path.is_file() {
                show_message(&ui, "That file doesn't exist.", true);
                return;
            }
            ui.set_busy(true);
            show_message(&ui, "", false);
            let weak = weak.clone();
            let progress = track_progress(&ui);
            thread::spawn(move || {
                let result = import_backup(&path, &progress);
                _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_busy(false);
                    stop_progress(&ui);
                    match result {
                        Ok(()) => {
                            refresh(&ui);
                            show_message(&ui, "Import finished.", false);
                        }
                        Err(e) => show_message(&ui, describe(&e), true),
                    }
                });
            });
        }
    });

    ui.on_start_export_salt({
        let weak = ui.as_weak();
        move |path| {
            let Some(ui) = weak.upgrade() else { return };
            let path = expand_path(path.as_str());
            ui.set_busy(true);
            show_message(&ui, "", false);
            let weak = weak.clone();
            thread::spawn(move || {
                let result = export_salt(&path);
                _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_busy(false);
                    match result {
                        Ok(()) => show_message(&ui, "Salt exported.", false),
                        Err(e) => show_message(&ui, describe(&e), true),
                    }
                });
            });
        }
    });

    ui.on_start_import_salt({
        let weak = ui.as_weak();
        move |path| {
            let Some(ui) = weak.upgrade() else { return };
            let path = expand_path(path.as_str());
            if !path.is_file() {
                show_message(&ui, "That file doesn't exist.", true);
                return;
            }
            ui.set_busy(true);
            show_message(&ui, "", false);
            let weak = weak.clone();
            thread::spawn(move || {
                let result = import_salt(&path);
                _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_busy(false);
                    match result {
                        Ok(()) => show_message(&ui, "Salt imported.", false),
                        Err(e) => show_message(&ui, describe(&e), true),
                    }
                });
            });
        }
    });

    ui.on_start_upgrade({
        let weak = ui.as_weak();
        move |password| {
            let Some(ui) = weak.upgrade() else { return };
            let password = Zeroizing::new(password.to_string());
            ui.set_busy(true);
            show_message(&ui, "", false);
            let weak = weak.clone();
            thread::spawn(move || {
                let result = upgrade_all_with_pass(password.as_str());
                drop(password);
                _ = weak.upgrade_in_event_loop(move |ui| {
                    ui.set_busy(false);
                    match result {
                        Ok(upgraded) => {
                            refresh(&ui);
                            let message = match upgraded {
                                0 => "Nothing to upgrade. Either every backup that opens with that password is already upgraded, or the password didn't open any.".into(),
                                1 => "Upgraded 1 backup.".into(),
                                n => format!("Upgraded {n} backups."),
                            };
                            show_message(&ui, message, false);
                        }
                        Err(e) => show_message(&ui, describe(&e), true),
                    }
                });
            });
        }
    });

    ui.on_start_prune({
        let weak = ui.as_weak();
        move |days, password| {
            let Some(ui) = weak.upgrade() else { return };
            let password = Zeroizing::new(password.to_string());
            let cutoff = days
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|d| *d >= 1)
                .and_then(|d| d.checked_mul(86_400))
                .and_then(|secs| SystemTime::now().checked_sub(Duration::from_secs(secs)));
            let Some(cutoff) = cutoff else {
                show_message(&ui, "Enter a whole number of days, 1 or more.", true);
                return;
            };
            run_prune(&ui, cutoff, password, false);
        }
    });

    ui.on_confirm_legacy_prune({
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            ui.set_legacy_prompt(false);
            if let Some((password, cutoff)) = PENDING_PRUNE.with(|p| p.borrow_mut().take()) {
                run_prune(&ui, cutoff, password, true);
            }
        }
    });

    ui.on_cancel_legacy_prune({
        let weak = ui.as_weak();
        move || {
            let Some(ui) = weak.upgrade() else { return };
            ui.set_legacy_prompt(false);
            PENDING_PRUNE.with(|p| p.borrow_mut().take());
        }
    });

    ui.run()
}
