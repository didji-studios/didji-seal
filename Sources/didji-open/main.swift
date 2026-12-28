//
//  didji-open: open a Didji backup with your recovery kit, without the app.
//
//      didji-open <backup file> <new folder>
//
//  It asks for the recovery kit's code (typed, or pasted; it is not shown),
//  checks the backup is whole, and writes everything in it into the new
//  folder: each record as the JSON Didji sealed, each document, file on the
//  Whiteboard and photograph as its own file. What the backup keeps under a
//  key that is not its own is left out and named. The Didji passcode's salt
//  and derived bytes, and a shared list's or shared medicines' keys, are
//  left out of the records written, and the summary says so: nothing written
//  needs them, and in the clear they would help somebody past the passcode
//  or into the share. It only reads the backup. It reaches no network: it links
//  Foundation and CryptoKit and nothing else (`otool -L` shows it).
//
//  The code is asked for rather than taken as an argument, so it never lands
//  in your shell's history. Piped in, it is read from standard input.
//

import DidjiBackupReader
import DidjiSeal
import Foundation

func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data("didji-open: \(message)\n".utf8))
    exit(1)
}

let arguments = CommandLine.arguments
guard arguments.count == 3 else {
    fail("usage: didji-open <backup file> <new folder>")
}
let source = URL(fileURLWithPath: arguments[1])
let destination = URL(fileURLWithPath: arguments[2])
guard !FileManager.default.fileExists(atPath: destination.path) else {
    fail("\(destination.path) already exists. Name a new folder, so nothing is written over.")
}
let file: Data
do { file = try Data(contentsOf: source, options: .mappedIfSafe) } catch { fail("cannot read \(source.path)") }

let code: String
if isatty(STDIN_FILENO) != 0 {
    guard let typed = getpass("Recovery kit code: ") else { fail("no code given") }
    code = String(cString: typed)
} else {
    code = readLine() ?? ""
}

// MARK: - Writing it out

let manager = FileManager.default
@MainActor func folder(_ parts: String...) -> URL {
    let url = parts.reduce(destination) { $0.appendingPathComponent($1, isDirectory: true) }
    try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}
/// The names written in each folder, as a Mac's disk compares them: by
/// default it does not tell "Details.JSON" from "details.json".
var taken: [String: Set<String>] = [:]
/// What could not be written at all, by the path it was to have.
var unwritten: [String] = []
func onDisk(_ name: String) -> String { name.precomposedStringWithCanonicalMapping.lowercased() }
/// `name`, or it with a number before its extension ("details 2.json"),
/// whichever nothing in `folder` is called yet. So a document or photograph
/// called what the tool calls its own files beside it, or two records of one
/// id, are each written, never one in place of another.
@MainActor func free(_ name: String, in folder: URL) -> String {
    let used = taken[folder.path, default: []]
    let ext = (name as NSString).pathExtension
    let stem = (name as NSString).deletingPathExtension
    var candidate = name
    var number = 2
    while used.contains(onDisk(candidate))
            || FileManager.default.fileExists(atPath: folder.appendingPathComponent(candidate).path) {
        candidate = ext.isEmpty ? "\(stem) \(number)" : "\(stem) \(number).\(ext)"
        number += 1
    }
    return candidate
}
/// Said and counted: a file that could not be written.
@MainActor func notWritten(_ path: String) {
    FileHandle.standardError.write(Data("didji-open: could not write \(path)\n".utf8))
    unwritten.append(path)
}
/// Writes into `folder` under the first of `names` the disk will take, never
/// over anything, and gives where. One that cannot be written under any is
/// said and counted, and the rest go on: one file never stops everything
/// after it.
@MainActor func place(_ data: Data, as names: [String], in folder: URL) -> URL? {
    for name in names {
        let url = folder.appendingPathComponent(free(name, in: folder))
        guard (try? data.write(to: url, options: .withoutOverwriting)) != nil else { continue }
        taken[folder.path, default: []].insert(onDisk(url.lastPathComponent))
        return url
    }
    notWritten(folder.appendingPathComponent(names.first ?? "").path)
    return nil
}
@discardableResult
@MainActor func write(_ data: Data, as names: String..., in folder: URL) -> Bool {
    place(data, as: names, in: folder) != nil
}
/// The folders made this run for one thing each, as the disk compares them.
var ownFolders: Set<String> = []
/// A folder of one thing's own (a document, a file on the Whiteboard, a
/// photograph): `<id>`, or `<id> 2` for a second thing of one id, which a
/// vault can hold and its backup then carries, so two never share one.
@MainActor func ownFolder(_ parts: String...) -> URL {
    let parent = parts.dropLast().reduce(destination) { $0.appendingPathComponent($1, isDirectory: true) }
    let first = parts.last ?? "thing"
    var name = first
    var number = 2
    while ownFolders.contains(onDisk(parent.appendingPathComponent(name).path)) {
        name = "\(first) \(number)"
        number += 1
    }
    ownFolders.insert(onDisk(parent.appendingPathComponent(name).path))
    let url = parent.appendingPathComponent(name, isDirectory: true)
    try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}
/// The tool's own name for a person's file, keeping its extension where that
/// is a short one, for a name the disk will not take (longer than it allows).
func plain(_ otherwise: String, keeping name: String?) -> String {
    let ext = ((name ?? "") as NSString).pathExtension
    let keep = !ext.isEmpty && ext.count <= 10 && ext.allSatisfy { $0.isLetter || $0.isNumber }
    return keep ? "\(otherwise).\(ext)" : otherwise
}
/// JSON as people can read it; anything else as it came.
func readable(_ data: Data) -> Data {
    guard let object = try? JSONSerialization.jsonObject(with: data),
          let pretty = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])
    else { return data }
    return pretty
}
/// A file name from the backup, kept to one name inside its own folder.
func safeName(_ name: String?, otherwise: String) -> String {
    let last = (name ?? "").split(separator: "/").last.map(String.init) ?? ""
    let cleaned = last.replacingOccurrences(of: ":", with: "-")
    return cleaned.isEmpty || cleaned == "." || cleaned == ".." ? otherwise : cleaned
}
/// Whether this run took the passcode's check, or a share's keys, out of a
/// record it wrote: said once in the summary.
var passcodeWithheld = false
var shareKeysWithheld = false
/// A settings or list record's JSON without what would let somebody past the
/// Didji passcode (its salt and derived bytes) or into a shared list or
/// shared medicines (the share's key and signal key). Everything else in it,
/// names this tool does not know included, as it came.
@MainActor func withoutSecrets(_ data: Data, kind: SealedRecordKind) -> Data {
    guard kind == .preferences || kind == .list,
          var object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return data }
    var changed = false
    if kind == .preferences, var passcode = object["passcode"] as? [String: Any],
       var verifier = passcode["verifier"] as? [String: Any],
       verifier["salt"] != nil || verifier["derived"] != nil {
        verifier["salt"] = nil
        verifier["derived"] = nil
        passcode["verifier"] = verifier
        object["passcode"] = passcode
        passcodeWithheld = true
        changed = true
    }
    if kind == .list, var sharing = object["sharing"] as? [String: Any],
       sharing["key"] != nil || sharing["signalKey"] != nil {
        sharing["key"] = nil
        sharing["signalKey"] = nil
        object["sharing"] = sharing
        shareKeysWithheld = true
        changed = true
    }
    guard changed else { return data }
    // Never the record as it came once something was taken out of it.
    return (try? JSONSerialization.data(withJSONObject: object)) ?? Data("{}".utf8)
}
func string(_ json: Data, _ key: String) -> String? {
    (try? JSONSerialization.jsonObject(with: json) as? [String: Any])?[key] as? String
}

let names: [SealedRecordKind: String] = [
    .item: "records", .category: "categories", .subject: "people-and-places", .template: "templates",
    .preferences: "settings", .thing: "things", .passkey: "passkeys", .itemVersion: "history",
    .list: "lists", .listEntry: "list-things", .listDone: "list-things-done", .listKnowledge: "bought-before",
    .medicineEvent: "medicine-history",
]
var counts: [String: Int] = [:]
var details: [UUID: Data] = [:]
/// Whether this run has made the new folder, which it does with the first
/// thing it writes.
var made = false
/// The photograph or video being written, a piece at a time.
var original: (handle: FileHandle, url: URL)?

/// Writes each thing as the reader hands it over, then lets it go, so no
/// more than one piece of a photograph or video is held at once.
@MainActor func write(_ part: OpenedPart) {
    if !made {
        made = (try? manager.createDirectory(at: destination, withIntermediateDirectories: false)) != nil
    }
    switch part {
    case .record(let record):
        switch record.kind {
        case .attachmentMetadata, .listFileMetadata:
            details[record.id] = record.plaintext
        case .attachmentData:
            let meta = details.removeValue(forKey: record.id) ?? Data()
            let here = ownFolder("documents", record.id.uuidString)
            let name = string(meta, "filename")
            write(readable(meta), as: "details.json", in: here)
            if write(record.plaintext, as: safeName(name, otherwise: "document"), plain("document", keeping: name), in: here) {
                counts["documents", default: 0] += 1
            }
        case .listFileData:
            // Under the thing it is on, by the id its list-things or
            // list-things-done file has (format 9).
            let meta = details.removeValue(forKey: record.id) ?? Data()
            let here = ownFolder("list-files", record.parentID?.uuidString ?? "on-nothing", record.id.uuidString)
            let name = string(meta, "filename")
            write(readable(meta), as: "details.json", in: here)
            if write(record.plaintext, as: safeName(name, otherwise: "file"), plain("file", keeping: name), in: here) {
                counts["list files", default: 0] += 1
            }
        default:
            let name = names[record.kind] ?? "other"
            if write(readable(withoutSecrets(record.plaintext, kind: record.kind)), as: "\(record.id.uuidString).json",
                     in: folder(name)) {
                counts[name, default: 0] += 1
            }
        }
    case .album(let album):
        if write(readable(album.plaintext), as: "\(album.id.uuidString).json", in: folder("albums")) {
            counts["albums", default: 0] += 1
        }
    case .photo(let media):
        let here = ownFolder("photos", media.id.uuidString)
        let name = string(media.metadata, "filename")
        write(readable(media.metadata), as: "details.json", in: here)
        write(media.thumbnail, as: "thumbnail.jpg", in: here)
        // Made empty, never over anything, then filled a piece at a time.
        if let url = place(Data(), as: [safeName(name, otherwise: "original"), plain("original", keeping: name)], in: here) {
            if let handle = try? FileHandle(forWritingTo: url) {
                original = (handle, url)
            } else {
                try? manager.removeItem(at: url)
                notWritten(url.path)
            }
        }
    case .piece(let piece):
        guard let open = original else { return }
        do { try open.handle.write(contentsOf: piece) } catch {
            // Never left written short: taken away, and said.
            try? open.handle.close()
            try? manager.removeItem(at: open.url)
            notWritten(open.url.path)
            original = nil
        }
    case .photoEnds:
        guard let open = original else { return }
        original = nil
        if (try? open.handle.close()) != nil {
            counts["photos and videos", default: 0] += 1
        } else {
            try? manager.removeItem(at: open.url)
            notWritten(open.url.path)
        }
    }
}

let backup: BackupSummary
do {
    backup = try BackupReader.open(file, code: code) { part in write(part) }
} catch {
    // The reader opens everything once before it hands anything over, so a
    // refused file writes nothing. Should anything have been written all the
    // same, it is taken away, so the words below are true and no part of a
    // vault is left unlocked on the disk.
    if made { try? manager.removeItem(at: destination) }
    fail((error as? BackupReaderError)?.description ?? "\(error)")
}
if !made { try? manager.createDirectory(at: destination, withIntermediateDirectories: false) }

var summary = """
Opened a Didji backup, format \(backup.formatVersion), with recovery kit \(backup.kitID ?? "(the vault key)").
\(backup.structureVerified ? "Checked whole: every record its sealed list names is here, unchanged." : "Made before backups listed their contents, so it could not be checked whole.")

"""
for (name, count) in counts.sorted(by: { $0.key < $1.key }) { summary += "  \(count) \(name)\n" }
if !backup.leftOut.isEmpty {
    // Each named, so nothing is left out unseen: the backup keeps each as the
    // vault held it, under a key that is not the backup's own.
    let nouns: [SealedRecordKind: String] = [
        .item: "record", .category: "category", .subject: "person or place", .template: "template",
        .preferences: "settings", .thing: "thing", .passkey: "passkey", .itemVersion: "earlier version of a record",
        .list: "list", .listEntry: "thing on a list", .listDone: "thing done", .listKnowledge: "bought before",
        .medicineEvent: "medicine history", .attachmentData: "document", .listFileData: "file on the Whiteboard",
        .mediaFolder: "album", .mediaMetadata: "photo or video",
    ]
    summary += "\nLeft out, \(backup.leftOut.count) that this backup's key cannot open. The backup holds them as the vault did:\n"
    for left in backup.leftOut {
        let why = switch left.reason {
        case .anotherVaultsKey: "locked with another vault's key"
        case .vaultsOwnKey: "locked with the vault's own key, as it was damaged or from before records had a Key ID"
        }
        summary += "  \(nouns[left.kind] ?? "record") \(left.id.uuidString): \(why)\n"
    }
}
var withheld: [String] = []
if passcodeWithheld { withheld.append("the Didji passcode's salt and derived bytes") }
if shareKeysWithheld { withheld.append("the keys of shared lists and shared medicines") }
if !withheld.isEmpty {
    summary += "\nNot written, on purpose: \(withheld.joined(separator: ", and ")). Nothing written needs them.\n"
}
if backup.photosMissing {
    summary += "\nThis file is the backup without Private Photos; they were in a separate part that is not here.\n"
}
if !unwritten.isEmpty {
    summary += "\nNot written, \(unwritten.count) the disk would not take (each named above).\n"
}
let held = backup.leftOut.isEmpty && unwritten.isEmpty && withheld.isEmpty
    ? "everything in the backup" : "everything else in the backup"
summary += "\nWritten to \(destination.path). It holds \(held), unlocked: keep it as safe as the kit.\n"
print(summary, terminator: "")
// Everything else was written; a file the disk would not take still ends
// the run as a failure, so a script that runs the tool sees it.
if !unwritten.isEmpty { exit(1) }
