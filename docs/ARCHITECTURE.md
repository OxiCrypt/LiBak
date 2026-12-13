# LiBak architecture

This is what the code actually does, written from reading the source. PLAN.md was written by AI and does not match the code, so ignore it.

## What LiBak is and where everything lives

This is my desktop backup tool, LiBak. You pick a folder to back up and a password. It splits every file into chunks based on content, compresses the chunks, and encrypts them. They get stored in a folder on your own machine, not some SaaS Slop $20/month cloud drive. You can export a backup to a .tar at any time if you want a copy somewhere else.

Everything lives in `libak/` inside your local data directory (on Linux that's `~/.local/share/libak`), which holds the backups with their metadata and contents. It does not write straight to a .tar on purpose. If it did, a backup that only changed a little would still be one big file, and one bit of disk corruption could ruin the whole thing. Keeping it as chunks also gives us deduplication, because the same data always gets the same chunk, no matter which file or backup it came from.

### Store structure

All the paths come from `src/backend/common.rs`. Every other file asks it for a path instead of building its own, so if the layout ever changes it's just one file to edit.

```
libak/
  salt                    16 random bytes, one per machine
  meta/<backup id>/
    meta                  name and time of the backup (NOT encrypted)
    test                  small encrypted file, used to check the password
  manifests/<backup id>/
    <hash>                one encrypted file per file, folder or symlink in the backup
  chunks/
    <hash>                one encrypted chunk of file data, shared by every backup that uses it
```

The backup id is 32 random bytes written as hex. A chunk's name is a keyed hash of its contents, which is where the deduplication comes from.

### Source layout

One binary. `src/main.rs` has the shared types (`Key`, `BackupMetadata`, `BackupId`) and the `Error` enum, then hands off to the GUI.

| File | What it does |
|---|---|
| `src/gui.rs` | Hooks the Slint window up to the backend. Every button runs the backend on a worker thread so the window doesn't freeze. |
| `ui/app.slint` | The window: Back up, Restore, Export / Import, Salt and Prune pages. |
| `src/theme.rs` | Reads `theme.conf` so you can recolor the window. |
| `src/backend/mod.rs` | Decides what the rest of the program can call. Also holds the test string for the password check. |
| `src/backend/common.rs` | The paths into the store. |
| `src/backend/types.rs` | `Manifest`, `ScanResult`, `SymlinkType`, and the chunk id helpers. |
| `src/backend/scan.rs` | Walks the folder being backed up and applies the exclusions. |
| `src/backend/chunking.rs` | Splits a file with FastCDC, then hashes, compresses and encrypts each chunk. |
| `src/backend/backup.rs` | Runs a whole backup: scan, write chunks, write manifests, write `meta` and `test`. |
| `src/backend/manifest_store.rs` | Encrypts and writes manifests, reads and decrypts them back, makes sure the store folders exist. |
| `src/backend/restore.rs` | Checks the password, reads the manifests, rebuilds the folder. |
| `src/backend/backup_management.rs` | Export a backup to a .tar, and import one. |
| `src/backend/prune.rs` | Deletes old backups and any chunks nothing else uses. |
| `src/backend/list.rs` | Lists the backups for the GUI. |
| `src/backend/salt.rs` | Creates, reads, exports and imports the salt. |
| `src/backend/passwd.rs` | Turns the password and the salt into the key with Argon2. |
| `src/backend/tests.rs` | The round trip tests. |

Same as the README says, Claude did the UI and some bugfixing, and I wrote the rest of the code.

## Crypto

There is ONE key and it comes from your password. `pass_to_key` in `src/backend/passwd.rs` runs Argon2id over the password and the machine's salt with 256 MiB of memory, 2 iterations and 1 lane, and gets 32 bytes out. That key does everything: it encrypts with XChaCha20Poly1305, and it's the key for the keyed blake3 hashes that name chunks and manifests. It's wrapped in `Key`, which zeroizes itself when dropped.

The salt is 16 random bytes made the first time you back up, and it's the same for every backup on the machine. Without it your password can't make the key, which is why you have to move the salt over before importing backups from another machine (see Salt below).

Every encryption gets a fresh random 24 byte nonce. XChaCha's nonce is big enough that random ones won't collide, so there's no counter to keep track of or screw up.

Each chunk is hashed BEFORE it gets compressed and encrypted. If the hash came after, the random nonce would make the same data look different every time and dedup would be dead. The hash is keyed so someone who only has your store can't check whether you backed up a file they already have.

Because the key comes from the password, two backups with different passwords get different keys, so they don't share chunks at all. Dedup only works between backups with the same password.

Plaintext is kept in `Zeroizing` buffers wherever it's handled (chunk data, compressed chunks, serialized manifests, the password in the GUI). The one thing I can't zeroize is Slint's own text field, so the GUI copies the password out and clears the field right away.

## File formats

None of these have their own type, they're just bytes written in a certain order, so here's the order.

**Chunk** (`chunks/<hash>`)
```
[24 byte nonce][ciphertext]
```
The ciphertext is the zstd compressed chunk (level 3), encrypted with the chunk id as associated data. The file name is the hex of the chunk id, which is the keyed hash of the uncompressed chunk. Putting the id in the associated data means you can't rename one chunk to another and have it decrypt.

**Manifest** (`manifests/<backup id>/<hash>`)
```
[8 byte index, little endian][24 byte nonce][ciphertext]
```
The ciphertext is a postcard serialized `Manifest` (a file with its list of chunk ids, a folder with the names inside it, or a symlink with its target). The file name is the hex of a keyed hash of the item's path. The associated data is `name hash (32) + backup id (32) + index (8)`, so a manifest can't be moved to another backup, renamed, or reordered without the decrypt failing. The index is the order things were scanned in, which matters because folders have to exist before the stuff inside them gets restored.

**Password test** (`meta/<backup id>/test`)
```
[24 byte nonce][ciphertext]
```
A fixed sentence from `src/backend/mod.rs` encrypted with no associated data. If it decrypts, the password is right. This is checked first so a wrong password says "Wrong password" instead of looking like tampering.

**Metadata** (`meta/<backup id>/meta`)

A postcard serialized `BackupMetadata`: a version number, the name you gave the backup, and when it was made (seconds since 1970). This is NOT encrypted or authenticated, because the list of backups has to show up before you type a password.

**Salt** (`salt`)

16 raw bytes, nothing else.

**Export** (`.tar`)

The store paths of one backup, so `manifests/<backup id>/...`, `chunks/...`, `meta/<backup id>/meta` and `meta/<backup id>/test`, plus the `salt` at the top. Importing it is basically unpacking it over the store.

## What happens when you...

### Back up (`full_backup` in `backup.rs`)

1. Make sure the store folders exist, make or load the salt, and turn the password into the key.
2. `scan` walks the folder. It skips anything you excluded (exact paths only, absolute or relative to the folder), always skips the store itself, and skips anything that isn't a file, folder or symlink. Symlinks are saved as links, not followed.
3. It reads the names in `chunks/` so it knows what's already stored.
4. For each file, `process_file` (`chunking.rs`) splits it with FastCDC (512 KiB min, 2 MiB average, 8 MiB max), hashes each chunk, and only compresses and encrypts the ones that aren't stored yet. Each new chunk is written to `<hash>.tmp`, synced, then renamed, so a crash never leaves half a chunk under a real name.
5. Every file, folder and symlink becomes a `Manifest`. Each folder's manifest gets the names of the stuff inside it (`parent_helper`), which is used to catch tampering on restore.
6. A random backup id is made, the manifests are written with `write_manifests`, then `meta` and `test`.

### Restore (`full_restore` in `restore.rs`)

1. The target folder has to exist and be empty, so restoring can never overwrite anything.
2. The password is checked against `test`.
3. `read_manifests` decrypts every manifest and puts them back in scan order.
4. Folders get created, files get rebuilt chunk by chunk (decrypt, decompress, write), and symlinks get recreated. On Windows, if you don't have permission to make symlinks, they're skipped.
5. At the end every restored folder is compared to its manifest. If something is missing, extra, or the root folder isn't there, it's treated as tampering and you get the "damaged or tampered with" error.

### Export and import (`backup_management.rs`)

Export checks the password, then puts the backup's manifests, every chunk it uses, its `meta`, its `test` and the salt into a `.tar`. It refuses to overwrite a file that already exists.

Import looks for exactly one `salt` in the tar. If this machine already has a salt and it's different, it stops with a salt mismatch, because the backups couldn't be opened anyway. Otherwise it unpacks the whole thing into the store, which also gives this machine the salt if it didn't have one. Import doesn't ask for the password, it's only copying encrypted files.

### Prune (`prune_backups_since` in `prune.rs`)

You give it a cutoff time and a password. Every backup made before the cutoff that opens with that password gets pruned, and it tells you how many that was. Backups with a different password are left completely alone, and their chunks are safe too, since a different password means a different key so they never shared any.

1. Try the password on every backup's `test`. If it doesn't decrypt, skip that backup.
2. Read the `meta` of the ones that did. Old backups go in the prune list and their `meta` folder is deleted right away, new ones go in the keep list.
3. If nothing is old enough it stops here. If the password didn't open anything at all you get `InvalidPasswordPrune`, so a typo says so instead of pretending it worked.
4. Decrypt every manifest of the pruned backups, collect every chunk id they use, then delete their manifests.
5. Decrypt every manifest of the kept backups and take their chunk ids OUT of that set, since those chunks are still needed.
6. Whatever is left in the set is only used by pruned backups, so those chunk files get deleted.

If the machine has no salt there's nothing to prune and it just returns.

### Salt (`salt.rs`)

The salt is made on the first backup. Export writes it to a file (won't overwrite). Import only works if this machine has no salt yet or already has the exact same one. It never replaces a different salt, because every backup made with the old one would become unreadable.

### List (`list.rs`)

Reads every `meta` and shows the backups newest first. Any backup whose `meta` can't be read is skipped instead of breaking the whole list.

## The GUI

`ui/app.slint` is the window, `src/gui.rs` is the glue. The Slint file declares callbacks like `start-backup` or `start-prune`, and `gui.rs` hooks a Rust function to each one with `ui.on_...`.

Every action works the same way. The handler checks the input on the UI thread, sets `busy` so the buttons disable and the bar at the bottom shows up, then starts a worker thread that calls the backend. When it's done, the result is sent back with `upgrade_in_event_loop`, because Slint stuff can only be touched from the UI thread. Then the backup list refreshes if needed and a message shows at the bottom.

Backup, restore and prune take a `&Mutex<f64>` and write how far along they are into it. It goes from 0 to 1, and 2.0 is a magic number that means "Finalizing...", for the stuff at the end that doesn't count itself (writing manifests, checking folders after a restore, deleting chunks). Backup and restore count items, not bytes, so one giant file will sit at the same percent for a while. On the GUI side `track_progress` makes the mutex and starts a timer that copies it into the window every 100 ms, and `stop_progress` kills the timer and sets it back to -1. Anything below 0 means the action doesn't report progress (export, import, salt), so you just get the bar sliding back and forth.

Errors are turned into normal sentences by `describe()` in `gui.rs`, so every `Error` variant needs a line there or it won't compile.

The backup list in the window only shows the name, time and a short id. The real folder names are kept in `IDS` in `gui.rs` in the same order, so clicking row 3 picks the 3rd entry.

Prune takes a number of days, turns it into a cutoff (now minus that many days), and needs two clicks because deleting can't be undone. Zero days isn't allowed, so a typo can't wipe everything.

`theme.rs` reads `theme.conf` from your config directory (on Linux `~/.config/libak/theme.conf`) and recolors the window. How to write one is at the top of `theme.rs`.

## Known problems

Stuff that is the way it is right now, on purpose or not:

- `meta` isn't authenticated. Someone with write access to the store can rename a backup or change its time, and changing the time can make prune delete it.
- The version number in `meta` is written (it's 0) but nothing reads it yet.
- Changing the Argon2 settings breaks every backup made with the old ones, since the key comes out different. There's nothing to migrate old backups yet.
- Prune isn't crash safe. If it dies halfway you can end up with leftover chunks or manifests with no `meta`. Crash safety is for nerds.
- Export builds the whole `.tar` in memory before writing it, so exporting a huge backup needs that much RAM.
- On Windows, symlinks are skipped on restore if you don't have permission to make them.

## Tests and CI

`src/backend/tests.rs` has three:

- `round_trip` backs up a temp folder (with a nested folder, a symlink and an excluded file) and restores it.
- `manifest_round_trip` writes and reads manifests, checks that the wrong key fails, and checks that flipping the index byte gets caught.
- `full_round_trip` is the real thing, it calls `full_backup` and `full_restore` the same way the GUI does and checks that what comes out matches what went in, minus the exclusions.

The last two are Linux only, because they point the store at a temp folder with `XDG_DATA_HOME`. They share a lock so they don't change it under each other.

CI (`.github/workflows/ci.yml`) runs `cargo test` and `cargo clippy -- -D warnings` inside `nix develop`, with clippy pedantic turned on in `main.rs`. `build.yml` builds the Windows and macOS release binaries when a `v*` tag is pushed. To build locally, use `nix develop` first, otherwise fontconfig is missing and the build fails.
