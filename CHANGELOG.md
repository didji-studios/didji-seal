# Changes

Each Didji release names the version of DidjiSeal it was built with. A version changes the formats
only by raising a format number (SPEC.md, section 8); everything an earlier version wrote still opens.

## 1.1.0, 28 December 2026

What Didji 1.0 is built with. Every seal, key wrap and backup version 1.0.0 opened still opens, and its
test vectors are unchanged. No seal format is raised; the backup's format goes from 6 to 9.

**New kinds of record**, each sealed exactly as every other record is (SPEC.md, section 2):

- **Lists**: 31 a list, 32 one thing on a list, 33 one thing done, 34 what has been bought before, 39 a
  file's details on a thing on a list (its parent the thing) and 40 the file's bytes, written once.
- **Shared lists**: 36 one thing on a shared list, 37 one thing done on one, and 41 and 42 a file's details
  and bytes. Each is under the list's own key; 36 and 37 are bound to the list as their parent.
- **Medicines**: 38 something that happened with a person's medicines. For medicines shared with someone,
  43 a shared medicine (or the person's day, or who is told) and 44 something that happened with them, each
  under the share's own key and bound to the share as its parent. 45 is one device's own note of which
  people's shared medicines it has shown, never in iCloud or a backup.
- **Sharing**: 35 a shared space's owner's card, under the space's key.

**New in the code:**

- **`MedicineWindowSeal`** seals one phone's reminders for the days ahead, AES-256-GCM under a key of that
  phone's own with its own authenticated data, as the emergency copy is sealed. No backup carries it.
- **`MedicineSignal`** makes a token, HMAC-SHA256 under a key of the share's own, over the share, the time
  of day, the day and what happened. It names nobody, and lets a helper's locked phone tell that a time it
  was to check on was answered.

**Backups:**

- **Format 7** adds the list records (`lists`, `listEntries`, `listDone`, `listKnowledge`), **format 8** the
  medicine history (`medicineEvents`), and **format 9** the files on lists (`listFiles`). Everything in them
  is named in the backup's sealed list of contents, as every record is.
- `DidjiBackupReader` and `didji-open` read format 9 and everything before it. Version 1.0.0 says a backup
  in format 7 or later was made by a newer Didji, and opens none of it.

**`didji-open`:**

- **One damaged thing no longer stops the rest.** A record, photograph or album the backup carries as the
  vault held it (under another vault's key, damaged, or naming no key) is left out and named, one line each,
  with why; everything else is written. Version 1.0.0 refused the whole backup. A photograph any part of
  which is carried that way is left out whole, never written short.
- **Names no longer stop it.** A document or photograph called what the tool calls its own files
  (`details.json`, `thumbnail.jpg`) is written beside them with a number (`thumbnail 2.jpg`), a second thing
  of one id beside the first (`<id> 2`), and a name too long for the disk under a plain one. A file that
  still cannot be written is named and passed over, and the run ends with exit status 1 once everything else
  is written.
- **Large backups need little memory.** Each thing is written as it is opened, a photograph or video a piece
  at a time: about 10 MB for a 300 MB backup, where it was about 600 MB, besides the file's own pages. A
  backup that will not open still writes nothing.
- **Some secrets are left out of what it writes**: the Didji passcode's salt and derived bytes, and the key
  and signal key of a shared list or shared medicines. The summary says so in one line. Nothing written needs
  them, and in the clear they would help somebody past the passcode or into the share.
- Files on lists go to `list-files/<thing>/<file>/`, and the medicine history to `medicine-history`.

**`DidjiBackupReader`:**

- `open(_:code:each:)` hands over each `OpenedPart` as it is opened and returns a `BackupSummary`.
- `OpenedBackup.leftOut` lists each `LeftOutRecord`: its kind, its id, and whether it is under another vault's
  key or the vault's own. `underAnotherKey` is now `leftOut.count`, which also counts what names the vault's
  own key or none.

**SPEC.md** describes all of this, with a vector for the medicine signal (`medicineSignal` in `vectors.json`).
It also now says that passkeys are P-256 keys, that a backup's `forKit` is there only where the device making
it knew the kit of that day, and what `firstKitRetired` means.

## 1.0.0, 25 November 2026

The first published version: the code that locks Didji, moved out of the app unchanged and held to
test vectors made from the app before the move.

- **Seals**: record seals in format 1 (sealed with the key itself) and format 2 (a key of its own),
  each tied to its record; the deterministic seal used inside backups.
- **Key wraps**, the **recovery code**, the **Didji passcode**'s derivation, the **password check**'s
  range lookup, **password fingerprints** and the **emergency copy**'s seal.
- **DidjiBackupReader** and **`didji-open`**: open a Didji backup with its recovery kit, without the
  app, refusing a file that is altered, cut short, from a later Didji, or for another kit.
- **The form from before binding is refused.** Records sealed before 16 September 2026 carried no
  marker and no tie; only the makers' own vaults ever held any, all were resealed, and this version
  opens none.
- **Test vectors**, including sixteen cases every reader must refuse (`mustFail` in `vectors.json`).
