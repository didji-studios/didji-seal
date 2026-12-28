//
//  BackupReader.swift
//  DidjiBackupReader
//
//  Reads a Didji backup (`.didjibackup`, or the older `.json`) with a recovery
//  kit's code, checks it is whole, and hands back everything in it, opened,
//  but for what the app carried under a key that is not the backup's, which
//  it names (SPEC.md, section 5). It can hand each thing over as it opens it.
//  It is a second reader of the format, written from SPEC.md and the app's own
//  code, and held by its tests to a real backup the app made: the app does
//  not use it. It only reads: nothing here writes, and nothing here reaches
//  the network.
//

import CryptoKit
import DidjiSeal
import Foundation

public enum BackupReaderError: Error, Equatable, CustomStringConvertible {
    case notABackup
    case containerVersion(UInt8)
    case truncated
    case newerFormat(Int)
    case notACode
    case mistypedCode
    case wrongKit
    case firstKitReplaced
    case altered(String)

    public var description: String {
        switch self {
        case .notABackup: "This is not a Didji backup."
        case .containerVersion(let v): "This backup's container is version \(v), which this tool does not know. A newer didji-open will read it."
        case .truncated: "This backup ends part of the way through. It may not have finished copying."
        case .newerFormat(let v): "This backup is format \(v), made by a newer Didji. A newer didji-open will read it."
        case .notACode: "That is not a recovery kit code: it should be nine groups of eight letters and digits."
        case .mistypedCode: "That code has a character wrong. Check it against the kit, group by group."
        case .wrongKit: "That code does not open this backup. It may be another vault's kit, or a kit made after this backup."
        case .firstKitReplaced: "This backup was made after that kit was replaced. Use the kit that was current when the backup was made."
        case .altered(let what): "This backup has been changed since it was made (\(what)), so nothing in it was opened."
        }
    }
}

/// One record, opened.
public struct OpenedRecord: Sendable {
    public let kind: SealedRecordKind
    public let id: UUID
    public let parentID: UUID?
    /// What was sealed: JSON for every kind but a document's or a Whiteboard
    /// file's bytes, a thumbnail and a photograph's or video's pieces.
    public let plaintext: Data
}

/// A photograph or video, its pieces put back together.
public struct OpenedMedia: Sendable {
    public let id: UUID
    public let albumID: UUID?
    public let metadata: Data
    public let thumbnail: Data
    public let original: Data
}

public struct OpenedBackup: Sendable {
    public let formatVersion: Int
    public let backupID: UUID
    public let vaultKeyID: String
    public let kitID: String?
    /// Every record in the file, in the file's order. A document is two:
    /// its details, then its bytes.
    public let records: [OpenedRecord]
    public let albums: [OpenedRecord]
    public let media: [OpenedMedia]
    /// Whether the file's sealed list of contents was there and matched.
    /// False only for a backup from before such lists existed.
    public let structureVerified: Bool
    /// How many records are locked under a key that is not this backup's,
    /// and so left unopened: `leftOut.count`.
    public var underAnotherKey: Int { leftOut.count }
    /// The file is the backup's first part alone, and its list says photos
    /// followed: Private Photos are not in this file.
    public let photosMissing: Bool
    /// What the app's export carried as it stood in the vault, which this
    /// backup's key cannot open: left out, each named once, and everything
    /// else opened (since 13 December 2026; before, one such photograph or
    /// album refused the whole file).
    public let leftOut: [LeftOutRecord]
}

/// What `BackupReader.open(_:code:each:)` says of a backup once it has
/// handed over everything in it: `OpenedBackup` without the things themselves.
public struct BackupSummary: Sendable {
    public let formatVersion: Int
    public let backupID: UUID
    public let vaultKeyID: String
    public let kitID: String?
    /// Whether the file's sealed list of contents was there and matched.
    /// False only for a backup from before such lists existed.
    public let structureVerified: Bool
    /// The file is the backup's first part alone, and its list says photos
    /// followed: Private Photos are not in this file.
    public let photosMissing: Bool
    /// What was left out, as `OpenedBackup.leftOut`.
    public let leftOut: [LeftOutRecord]
}

/// One thing opened, handed over as it is opened, in the file's order: every
/// record (a document as its details, then its bytes), then the albums and
/// photographs as the container holds them. A photograph or video is its
/// details and thumbnail, then each of its pieces in turn, then its end, so
/// the whole of it is never in memory at once.
public enum OpenedPart: Sendable {
    case record(OpenedRecord)
    case album(OpenedRecord)
    /// A photograph or video begins: `original` is empty here; its pieces follow.
    case photo(OpenedMedia)
    case piece(Data)
    case photoEnds
}

/// One thing the export carried as the vault held it, under a key that is not
/// the backup's own, so it was left out. The sealed list names it with that
/// key's ID, so the file is whole all the same. A document or a file on the
/// Whiteboard is named once, by its bytes' kind; a photograph or video once,
/// by its details' kind (`mediaMetadata`), whichever of its parts was carried.
public struct LeftOutRecord: Sendable, Equatable {
    public enum Reason: Sendable, Equatable {
        /// It names a key that is neither this backup's nor its vault's: a
        /// vault part of the way through changing its key keeps them so, or
        /// one holding another vault's records.
        case anotherVaultsKey
        /// It names the vault's own key, or none: it would not open in the
        /// vault when the backup was made (damaged, say), or it is from
        /// before records named their key. Either way the export could not
        /// move it to the backup's key and kept it as it was.
        case vaultsOwnKey
    }
    public let kind: SealedRecordKind
    public let id: UUID
    public let reason: Reason

    public init(kind: SealedRecordKind, id: UUID, reason: Reason) {
        self.kind = kind
        self.id = id
        self.reason = reason
    }
}

public enum BackupReader {
    /// The highest backup format this reader knows.
    public static let knownFormat = 9
    static let containerMagic = Data("DIDJIBK".utf8)
    static let containerVersion: UInt8 = 1

    /// Opens everything in the backup and returns it at once. For a large
    /// backup, `open(_:code:each:)` hands each thing over as it is opened.
    public static func open(_ file: Data, code: String) throws -> OpenedBackup {
        let prepared = try prepare(file, code: code)
        var records: [OpenedRecord] = []
        var albums: [OpenedRecord] = []
        var media: [OpenedMedia] = []
        var pieces: [Data] = []
        let summary = try walk(prepared) { part in
            switch part {
            case .record(let r): records.append(r)
            case .album(let a): albums.append(a)
            case .photo(let m): media.append(m)
            case .piece(let p): pieces.append(p)
            case .photoEnds:
                guard let m = media.popLast() else { return }
                media.append(OpenedMedia(id: m.id, albumID: m.albumID, metadata: m.metadata, thumbnail: m.thumbnail,
                                         original: pieces.reduce(Data(), +)))
                pieces = []
            }
        }
        return OpenedBackup(formatVersion: summary.formatVersion, backupID: summary.backupID,
                            vaultKeyID: summary.vaultKeyID, kitID: summary.kitID, records: records, albums: albums,
                            media: media, structureVerified: summary.structureVerified,
                            photosMissing: summary.photosMissing, leftOut: summary.leftOut)
    }

    /// Opens the backup and hands each thing to `each` as it is opened, so
    /// that a writer can write it and let it go: a backup of many gigabytes
    /// of photographs needs memory for one piece at a time, besides the
    /// backup's JSON. Nothing is handed over until every record and every
    /// piece has been opened once and let go, so a file that will not open is
    /// refused, as by `open(_:code:)`, before anything reaches `each`.
    public static func open(_ file: Data, code: String,
                            each: (OpenedPart) throws -> Void) throws -> BackupSummary {
        let prepared = try prepare(file, code: code)
        _ = try walk(prepared) { _ in }
        return try walk(prepared, each)
    }

    /// The file read and checked whole, its key found: everything but the
    /// opening of what is in it.
    struct Prepared {
        let archive: Archive
        let frames: [Frame]?
        let key: SymmetricKey
        let structureVerified: Bool
        let mediaFollowed: Bool?
    }

    static func prepare(_ file: Data, code: String) throws -> Prepared {
        let reading = RecoveryCode.read(code)
        switch reading {
        case .notACode: throw BackupReaderError.notACode
        case .mistyped: throw BackupReaderError.mistypedCode
        case .key, .kit: break
        }
        let (json, frames) = try split(file)
        let archive: Archive
        do { archive = try JSONDecoder().decode(Archive.self, from: json) } catch { throw BackupReaderError.notABackup }
        guard archive.formatVersion <= knownFormat else { throw BackupReaderError.newerFormat(archive.formatVersion) }
        let key = try backupKey(archive, reading)
        let crypto = VaultCrypto(key: key)

        // The sealed lists first, so nothing is opened from a file that was changed.
        var structureVerified = false
        var mediaFollowed: Bool?
        if let sealed = archive.manifest {
            let manifest = try openManifest(sealed, crypto: crypto, archive: archive, revision: 1)
            guard manifest.formatVersion == archive.formatVersion else { throw BackupReaderError.altered("its format") }
            try compare(manifest.entries, archive.entries)
            mediaFollowed = manifest.mediaFollowed
            structureVerified = true
        } else if archive.keys != nil {
            throw BackupReaderError.altered("its list of contents is missing")
        }
        if let frames {
            guard let first = frames.first, first.kind == 2 else { throw BackupReaderError.altered("no list of its photos") }
            let manifest = try openManifest(first.body, crypto: crypto, archive: archive, revision: 2)
            try compare(manifest.entries, try frames.dropFirst().flatMap(mediaEntries))
        }
        return Prepared(archive: archive, frames: frames, key: key, structureVerified: structureVerified,
                        mediaFollowed: mediaFollowed)
    }

    /// Opens each thing in turn and hands it over; the same every time for
    /// the same file, so a first walk that hands over nothing proves the
    /// second will open.
    static func walk(_ prepared: Prepared, _ deliver: (OpenedPart) throws -> Void) throws -> BackupSummary {
        let archive = prepared.archive
        let frames = prepared.frames
        let key = prepared.key
        let crypto = VaultCrypto(key: key)
        var leftOut: [LeftOutRecord] = []
        // The vault's own Key ID; before format 6 the backup's key is the
        // vault's.
        let vaultKeyID = archive.keys?.dataKeyID ?? key.fingerprint
        /// Whether a blob is one the export carried as it stood, and so is
        /// left out (and named). Anything naming the backup's own key must
        /// open, or the file was changed. Since format 6 a blob naming no key
        /// is the vault's, carried as it was (`BackupSealer.moves`); before,
        /// the backup's key was the vault's and such a blob opens with it.
        func isCarried(_ keyID: String) -> Bool {
            !(keyID == key.fingerprint || (keyID.isEmpty && archive.keys == nil))
        }
        func carried(_ kind: SealedRecordKind, _ id: UUID, _ keyID: String) -> Bool {
            guard isCarried(keyID) else { return false }
            leftOut.append(LeftOutRecord(kind: kind, id: id,
                                         reason: keyID.isEmpty || keyID == vaultKeyID ? .vaultsOwnKey : .anotherVaultsKey))
            return true
        }
        func take(_ kind: SealedRecordKind, _ blob: Blob, parent: UUID? = nil, context given: SealContext? = nil) throws {
            guard !carried(kind, blob.id, blob.keyFingerprint) else { return }
            let context = given
                ?? SealContext(kind, id: blob.id, parent: parent, revision: UInt32(truncatingIfNeeded: blob.revision))
            let plain = try opened(crypto, blob.sealed, blob.keyFingerprint, context)
            try deliver(.record(OpenedRecord(kind: kind, id: blob.id, parentID: parent, plaintext: plain)))
        }
        for r in archive.categories { try take(.category, r.blob) }
        for r in archive.subjects { try take(.subject, r.blob) }
        for r in archive.templates { try take(.template, r.blob) }
        if let r = archive.preferences { try take(.preferences, r.blob) }
        for r in archive.things { try take(.thing, r.blob) }
        for r in archive.lists { try take(.list, r.blob) }
        for r in archive.listEntries { try take(.listEntry, r.blob) }
        for r in archive.listDone { try take(.listDone, r.blob) }
        for r in archive.listKnowledge { try take(.listKnowledge, r.blob) }
        for r in archive.medicineEvents { try take(.medicineEvent, r.blob) }
        // Since format 9: a Whiteboard file's details are sealed to its
        // thing; its bytes to the file alone, written once (revision 0).
        // A file's two halves share one Key ID, so one is named.
        for f in archive.listFiles where !carried(.listFileData, f.id, f.keyFingerprint ?? "") {
            try take(.listFileMetadata, f.metadataBlob, parent: f.thingID)
            try take(.listFileData, f.dataBlob, parent: f.thingID,
                     context: SealContext(.listFileData, id: f.id, revision: 0))
        }
        for item in archive.items {
            try take(.item, item.blob)
            for a in item.attachments ?? [] where !carried(.attachmentData, a.id, a.keyFingerprint ?? "") {
                try take(.attachmentMetadata, a.metadataBlob, parent: item.id)
                try take(.attachmentData, a.dataBlob, parent: item.id)
            }
            for p in item.passkeys ?? [] { try take(.passkey, p.blob, parent: item.id) }
            for v in item.versions ?? [] { try take(.itemVersion, v.blob, parent: item.id) }
        }

        if let frames {
            // Whether each photograph is left out is settled before any of it
            // is opened: its details or any one of its pieces carried as the
            // vault held it (a damaged piece is carried alone, the rest moved)
            // leaves it out whole, so nothing is ever written short.
            var carriedPhotos: [UUID: String] = [:]
            for frame in frames.dropFirst() {
                let id: UUID, keyID: String
                switch frame.kind {
                case 4:
                    let m = try header(MediaHeader.self, frame)
                    (id, keyID) = (m.id, m.keyFingerprint)
                case 5:
                    let c = try header(ChunkHeader.self, frame)
                    (id, keyID) = (c.mediaID, c.keyFingerprint)
                default:
                    continue
                }
                if carriedPhotos[id] == nil, isCarried(keyID) { carriedPhotos[id] = keyID }
            }
            var leavingOut: UUID?
            // The photograph whose pieces are being handed over: its id, how
            // many pieces its details say, and how many have come.
            var current: (id: UUID, count: Int, pieces: Int)?
            func finish() throws {
                guard current != nil else { return }
                current = nil
                try deliver(.photoEnds)
            }
            for frame in frames.dropFirst() {
                switch frame.kind {
                case 3:
                    let album = try header(AlbumHeader.self, frame)
                    guard !carried(.mediaFolder, album.id, album.keyFingerprint) else { continue }
                    let context = SealContext(.mediaFolder, id: album.id, revision: UInt32(truncatingIfNeeded: album.revision))
                    try deliver(.album(OpenedRecord(kind: .mediaFolder, id: album.id, parentID: nil,
                                                    plaintext: try opened(crypto, frame.body, album.keyFingerprint, context))))
                case 4:
                    try finish()
                    leavingOut = nil
                    let m = try header(MediaHeader.self, frame)
                    if let keyID = carriedPhotos[m.id], carried(.mediaMetadata, m.id, keyID) {
                        leavingOut = m.id
                        continue
                    }
                    let revision = UInt32(truncatingIfNeeded: m.revision)
                    let metadata = try opened(crypto, m.sealedMetadata, m.keyFingerprint,
                                              SealContext(.mediaMetadata, id: m.id, revision: revision))
                    let thumbnail = try opened(crypto, frame.body, m.keyFingerprint,
                                               SealContext(.mediaThumbnail, id: m.id, revision: revision))
                    let count = (try? JSONSerialization.jsonObject(with: metadata) as? [String: Any])?["chunkCount"] as? Int ?? 1
                    current = (m.id, count, 0)
                    try deliver(.photo(OpenedMedia(id: m.id, albumID: m.folderID, metadata: metadata,
                                                   thumbnail: thumbnail, original: Data())))
                case 5:
                    let chunk = try header(ChunkHeader.self, frame)
                    if let photo = leavingOut, chunk.mediaID == photo { continue }
                    guard let c = current, chunk.mediaID == c.id, chunk.index == c.pieces,
                          chunk.index < c.count else { throw BackupReaderError.altered("a photograph's pieces are out of place") }
                    let context = SealContext.chunk(id: chunk.id, ofMedia: chunk.mediaID, index: UInt32(chunk.index),
                                                    count: UInt32(c.count))
                    let piece = try opened(crypto, frame.body, chunk.keyFingerprint, context)
                    current?.pieces += 1
                    try deliver(.piece(piece))
                default:
                    throw BackupReaderError.altered("a part this tool does not know")
                }
            }
            try finish()
        }
        return BackupSummary(formatVersion: archive.formatVersion, backupID: archive.backupID,
                             vaultKeyID: archive.keys?.dataKeyID ?? archive.keyFingerprint, kitID: archive.keys?.kitID,
                             structureVerified: prepared.structureVerified,
                             photosMissing: frames == nil && prepared.mediaFollowed == true, leftOut: leftOut)
    }

    // MARK: - The key

    /// The backup's own key (format 6), from the kit current when it was made;
    /// or, for a backup from before backups had keys of their own, the vault
    /// key itself, from a first kit.
    static func backupKey(_ archive: Archive, _ reading: RecoveryCode.Reading) throws -> SymmetricKey {
        guard let keys = archive.keys else {
            guard case .key(let key) = reading, key.fingerprint == archive.keyFingerprint else {
                throw BackupReaderError.wrongKit
            }
            return key
        }
        switch reading {
        case .kit(let kit):
            guard kit.kitID == keys.kitID, let forKit = keys.forKit,
                  let key = try? KeyWrap.open(forKit, under: kit, purpose: .backupKeyForKit,
                                              kitID: keys.backupKeyID, dataKeyID: kit.kitID),
                  key.fingerprint == keys.backupKeyID else { throw BackupReaderError.wrongKit }
            return key
        case .key(let dataKey):
            guard dataKey.fingerprint == keys.dataKeyID else { throw BackupReaderError.wrongKit }
            if keys.retired { throw BackupReaderError.firstKitReplaced }
            guard let key = try? KeyWrap.open(keys.forVault, under: dataKey, purpose: .backupKeyForVault,
                                              kitID: keys.backupKeyID, dataKeyID: dataKey.fingerprint),
                  key.fingerprint == keys.backupKeyID else { throw BackupReaderError.wrongKit }
            return key
        case .mistyped, .notACode:
            throw BackupReaderError.notACode
        }
    }

    static func opened(_ crypto: VaultCrypto, _ sealed: Data, _ fingerprint: String, _ context: SealContext) throws -> Data {
        do {
            return try crypto.open(raw: sealed, recordFingerprint: fingerprint, context: context)
        } catch VaultCryptoError.newerFormat {
            throw BackupReaderError.newerFormat(knownFormat + 1)
        } catch {
            throw BackupReaderError.altered("a record will not open")
        }
    }

    // MARK: - The file

    struct Frame { let kind: UInt8; let header: Data; let body: Data }

    /// The JSON, and the frames after it for a container (nil for a JSON backup).
    static func split(_ file: Data) throws -> (json: Data, frames: [Frame]?) {
        if file.first == UInt8(ascii: "{") { return (file, nil) }
        guard file.count >= 8, file.prefix(7) == containerMagic else { throw BackupReaderError.notABackup }
        let version = file[file.startIndex + 7]
        guard version == containerVersion else { throw BackupReaderError.containerVersion(version) }
        var offset = file.startIndex + 8
        func take(_ n: Int) throws -> Data {
            guard n >= 0, file.endIndex - offset >= n else { throw BackupReaderError.truncated }
            defer { offset += n }
            return file[offset..<(offset + n)]
        }
        func integer<T: FixedWidthInteger>(_: T.Type) throws -> T {
            try take(MemoryLayout<T>.size).withUnsafeBytes { $0.loadUnaligned(as: T.self) }.littleEndian
        }
        var frames: [Frame] = []
        while offset < file.endIndex {
            guard let kind = try take(1).first else { throw BackupReaderError.truncated }
            let headerLength = try integer(UInt32.self)
            let header = try take(Int(headerLength))
            let bodyLength = try integer(UInt64.self)
            guard bodyLength <= UInt64(Int.max) else { throw BackupReaderError.truncated }
            let body = try take(Int(bodyLength))
            // Views into the file, never copies: a mapped backup of many
            // gigabytes stays on the disk until each piece is read.
            frames.append(Frame(kind: kind, header: header, body: body))
        }
        guard let first = frames.first, first.kind == 1 else { throw BackupReaderError.notABackup }
        return (first.body, Array(frames.dropFirst()))
    }

    static func header<T: Decodable>(_ type: T.Type, _ frame: Frame) throws -> T {
        do { return try JSONDecoder().decode(type, from: frame.header) } catch {
            throw BackupReaderError.altered("a part's details will not read")
        }
    }

    // MARK: - The sealed lists

    struct Manifest: Decodable {
        let formatVersion: Int
        let entries: [Entry]
        let mediaFollowed: Bool?
    }

    /// One blob as a list names it. Dates are compared as the text the file
    /// holds, which is how both the list and the file write them.
    struct Entry: Decodable, Hashable {
        let kind: UInt8
        let id: UUID
        let parentID: UUID?
        let index: Int?
        let revision: Int
        let createdAt: String
        let updatedAt: String
        let keyFingerprint: String
        let digest: Data
    }

    static func openManifest(_ sealed: Data, crypto: VaultCrypto, archive: Archive, revision: UInt32) throws -> Manifest {
        let context = SealContext(.backupManifest, id: archive.backupID, revision: revision)
        guard let plain = try? crypto.open(raw: sealed, recordFingerprint: archive.keyFingerprint, context: context),
              let manifest = try? JSONDecoder().decode(Manifest.self, from: plain)
        else { throw BackupReaderError.altered("its list of contents will not open") }
        return manifest
    }

    /// The same blobs, as many times each: nothing added, taken away or changed.
    static func compare(_ listed: [Entry], _ found: [Entry]) throws {
        var waiting: [Entry: Int] = [:]
        for entry in listed { waiting[entry, default: 0] += 1 }
        for entry in found {
            guard let n = waiting[entry], n > 0 else { throw BackupReaderError.altered("a record that is not on its list") }
            waiting[entry] = n - 1
        }
        guard waiting.values.allSatisfy({ $0 == 0 }) else { throw BackupReaderError.altered("a record on its list is missing") }
    }

    static func entry(_ kind: SealedRecordKind, _ blob: Blob, parent: UUID? = nil, index: Int? = nil,
                      updatedAt: String? = nil) -> Entry {
        Entry(kind: kind.rawValue, id: blob.id, parentID: parent, index: index, revision: blob.revision,
              createdAt: blob.createdAt, updatedAt: updatedAt ?? blob.updatedAt, keyFingerprint: blob.keyFingerprint,
              digest: Data(SHA256.hash(data: blob.sealed)))
    }

    static func mediaEntries(_ frame: Frame) throws -> [Entry] {
        switch frame.kind {
        case 3:
            let a = try header(AlbumHeader.self, frame)
            return [Entry(kind: SealedRecordKind.mediaFolder.rawValue, id: a.id, parentID: nil, index: nil,
                          revision: a.revision, createdAt: a.createdAt, updatedAt: a.updatedAt,
                          keyFingerprint: a.keyFingerprint, digest: Data(SHA256.hash(data: frame.body)))]
        case 4:
            let m = try header(MediaHeader.self, frame)
            return [(SealedRecordKind.mediaMetadata, m.sealedMetadata), (.mediaThumbnail, frame.body)].map {
                Entry(kind: $0.0.rawValue, id: m.id, parentID: m.folderID, index: nil, revision: m.revision,
                      createdAt: m.createdAt, updatedAt: m.updatedAt, keyFingerprint: m.keyFingerprint,
                      digest: Data(SHA256.hash(data: $0.1)))
            }
        case 5:
            let c = try header(ChunkHeader.self, frame)
            return [Entry(kind: SealedRecordKind.mediaChunk.rawValue, id: c.id, parentID: c.mediaID, index: c.index,
                          revision: 0, createdAt: c.createdAt, updatedAt: c.createdAt,
                          keyFingerprint: c.keyFingerprint, digest: Data(SHA256.hash(data: frame.body)))]
        default:
            throw BackupReaderError.altered("a part this tool does not know")
        }
    }
}

// MARK: - The backup's JSON, as much of it as reading needs

struct Blob {
    let id: UUID
    let revision: Int
    let createdAt: String
    let updatedAt: String
    let keyFingerprint: String
    let sealed: Data
}

struct Archive: Decodable {
    struct Keys: Decodable {
        let backupKeyID: String
        let dataKeyID: String
        let forVault: Data
        let kitID: String?
        let forKit: Data?
        let firstKitRetired: Bool?
        var retired: Bool { firstKitRetired ?? false }
    }
    struct Record: Decodable {
        let id: UUID
        let createdAt: String?
        let updatedAt: String?
        let keyFingerprint: String?
        let revision: Int?
        let sealedPayload: Data?
        var blob: Blob {
            Blob(id: id, revision: revision ?? 0, createdAt: createdAt ?? "", updatedAt: updatedAt ?? "",
                 keyFingerprint: keyFingerprint ?? "", sealed: sealedPayload ?? Data())
        }
    }
    struct Attachment: Decodable {
        let id: UUID
        let createdAt: String?
        let keyFingerprint: String?
        let revision: Int?
        let sealedMetadata: Data?
        let sealedData: Data?
        var metadataBlob: Blob {
            Blob(id: id, revision: revision ?? 0, createdAt: createdAt ?? "", updatedAt: createdAt ?? "",
                 keyFingerprint: keyFingerprint ?? "", sealed: sealedMetadata ?? Data())
        }
        var dataBlob: Blob {
            Blob(id: id, revision: revision ?? 0, createdAt: createdAt ?? "", updatedAt: createdAt ?? "",
                 keyFingerprint: keyFingerprint ?? "", sealed: sealedData ?? Data())
        }
    }
    /// A file on a thing on the Whiteboard (format 9).
    struct ListFile: Decodable {
        let id: UUID
        let thingID: UUID?
        let createdAt: String?
        let updatedAt: String?
        let keyFingerprint: String?
        let revision: Int?
        let sealedMetadata: Data?
        let sealedData: Data?
        var metadataBlob: Blob {
            Blob(id: id, revision: revision ?? 0, createdAt: createdAt ?? "", updatedAt: updatedAt ?? "",
                 keyFingerprint: keyFingerprint ?? "", sealed: sealedMetadata ?? Data())
        }
        var dataBlob: Blob {
            Blob(id: id, revision: revision ?? 0, createdAt: createdAt ?? "", updatedAt: updatedAt ?? "",
                 keyFingerprint: keyFingerprint ?? "", sealed: sealedData ?? Data())
        }
    }
    struct Item: Decodable {
        let id: UUID
        let createdAt: String?
        let updatedAt: String?
        let keyFingerprint: String?
        let revision: Int?
        let sealedPayload: Data?
        let attachments: [Attachment]?
        let passkeys: [Record]?
        let versions: [Record]?
        var blob: Blob {
            Blob(id: id, revision: revision ?? 0, createdAt: createdAt ?? "", updatedAt: updatedAt ?? "",
                 keyFingerprint: keyFingerprint ?? "", sealed: sealedPayload ?? Data())
        }
    }

    let formatVersion: Int
    let keyFingerprint: String
    let backupID: UUID
    let manifest: Data?
    let keys: Keys?
    let categories: [Record]
    let subjects: [Record]
    let templates: [Record]
    let preferences: Record?
    let things: [Record]
    /// Since format 7: lists, the things on them, the things done, and
    /// what was bought before.
    let lists: [Record]
    let listEntries: [Record]
    let listDone: [Record]
    let listKnowledge: [Record]
    /// Since format 8: what happened with people's medicines.
    let medicineEvents: [Record]
    /// Since format 9: the files on things on the Whiteboard, and on what
    /// is done there, each naming its thing.
    let listFiles: [ListFile]
    let items: [Item]

    enum CodingKeys: String, CodingKey {
        case formatVersion, keyFingerprint, backupID, manifest, keys
        case categories, subjects, templates, preferences, things, items
        case lists, listEntries, listDone, listKnowledge
        case medicineEvents
        case listFiles
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        formatVersion = try c.decodeIfPresent(Int.self, forKey: .formatVersion) ?? 1
        keyFingerprint = try c.decodeIfPresent(String.self, forKey: .keyFingerprint) ?? ""
        // A backup always names itself; one that does not cannot have a list.
        backupID = try c.decodeIfPresent(UUID.self, forKey: .backupID) ?? UUID()
        manifest = try c.decodeIfPresent(Data.self, forKey: .manifest)
        keys = try c.decodeIfPresent(Keys.self, forKey: .keys)
        categories = try c.decodeIfPresent([Record].self, forKey: .categories) ?? []
        subjects = try c.decodeIfPresent([Record].self, forKey: .subjects) ?? []
        templates = try c.decodeIfPresent([Record].self, forKey: .templates) ?? []
        preferences = try c.decodeIfPresent(Record.self, forKey: .preferences)
        things = try c.decodeIfPresent([Record].self, forKey: .things) ?? []
        lists = try c.decodeIfPresent([Record].self, forKey: .lists) ?? []
        listEntries = try c.decodeIfPresent([Record].self, forKey: .listEntries) ?? []
        listDone = try c.decodeIfPresent([Record].self, forKey: .listDone) ?? []
        listKnowledge = try c.decodeIfPresent([Record].self, forKey: .listKnowledge) ?? []
        medicineEvents = try c.decodeIfPresent([Record].self, forKey: .medicineEvents) ?? []
        listFiles = try c.decodeIfPresent([ListFile].self, forKey: .listFiles) ?? []
        items = try c.decodeIfPresent([Item].self, forKey: .items) ?? []
    }

    /// Every blob in the JSON, in the order the app's list names them.
    var entries: [BackupReader.Entry] {
        var out: [BackupReader.Entry] = []
        categories.forEach { out.append(BackupReader.entry(.category, $0.blob)) }
        subjects.forEach { out.append(BackupReader.entry(.subject, $0.blob)) }
        templates.forEach { out.append(BackupReader.entry(.template, $0.blob)) }
        if let preferences { out.append(BackupReader.entry(.preferences, preferences.blob)) }
        things.forEach { out.append(BackupReader.entry(.thing, $0.blob)) }
        lists.forEach { out.append(BackupReader.entry(.list, $0.blob)) }
        listEntries.forEach { out.append(BackupReader.entry(.listEntry, $0.blob)) }
        listDone.forEach { out.append(BackupReader.entry(.listDone, $0.blob)) }
        listKnowledge.forEach { out.append(BackupReader.entry(.listKnowledge, $0.blob)) }
        medicineEvents.forEach { out.append(BackupReader.entry(.medicineEvent, $0.blob)) }
        for f in listFiles {
            out.append(BackupReader.entry(.listFileMetadata, f.metadataBlob, parent: f.thingID))
            out.append(BackupReader.entry(.listFileData, f.dataBlob, parent: f.thingID))
        }
        for item in items {
            out.append(BackupReader.entry(.item, item.blob))
            for a in item.attachments ?? [] {
                out.append(BackupReader.entry(.attachmentMetadata, a.metadataBlob, parent: item.id))
                out.append(BackupReader.entry(.attachmentData, a.dataBlob, parent: item.id))
            }
            for p in item.passkeys ?? [] { out.append(BackupReader.entry(.passkey, p.blob, parent: item.id)) }
            for v in item.versions ?? [] { out.append(BackupReader.entry(.itemVersion, v.blob, parent: item.id)) }
        }
        return out
    }
}

struct AlbumHeader: Decodable {
    let id: UUID
    let createdAt: String
    let updatedAt: String
    let keyFingerprint: String
    let revision: Int
}

struct MediaHeader: Decodable {
    let id: UUID
    let folderID: UUID?
    let createdAt: String
    let updatedAt: String
    let keyFingerprint: String
    let revision: Int
    let sealedMetadata: Data
}

struct ChunkHeader: Decodable {
    let id: UUID
    let mediaID: UUID
    let index: Int
    let createdAt: String
    let keyFingerprint: String
}
