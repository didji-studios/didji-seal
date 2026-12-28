//
//  BackupMaker.swift
//  DidjiSeal
//
//  Makes a small container backup (format 9) the way the app's export makes
//  one, for the cases no fixture holds: a photograph, album or record the
//  export carried as it stood in the vault, under another vault's key, under
//  the vault's own key because it would not open, or naming no key at all
//  (`BackupSealer` in the app, `carriesWhatWillNotOpen`). Everything else is
//  sealed under the backup's own key, and both sealed lists name every blob,
//  so the reader's checks pass exactly as they do for a file the app made.
//

import CryptoKit
import Foundation
@testable import DidjiSeal

struct BackupMaker {
    /// The key a blob is sealed under, and the Key ID written beside it.
    enum Under {
        /// The backup's own key: everything the export moved.
        case backup
        /// The vault's own key, carried because it would not open.
        case vault
        /// Another vault's key, carried as it stood.
        case another
        /// The vault's own key with no Key ID beside it, as a record from
        /// before records named their key is carried.
        case noKeyID
    }

    let vaultKey = SymmetricKey(size: .bits256)
    let kitKey = SymmetricKey(size: .bits256)
    let backupKey = SymmetricKey(size: .bits256)
    let anotherKey = SymmetricKey(size: .bits256)
    let backupID = UUID()
    static let date = "2026-12-13T10:00:00Z"

    private var items: [[String: Any]] = []
    private var entries: [[String: Any]] = []
    private var frames: [(kind: UInt8, header: Data, body: Data)] = []
    private var mediaEntries: [[String: Any]] = []
    private var preferences: [String: Any]?
    private var lists: [[String: Any]] = []

    /// The code printed on the kit current that day.
    var kitCode: String { kitKey.kitCode }
    /// The vault key's own code, as a vault's first kit prints it.
    var vaultCode: String { vaultKey.recoveryCode }

    private func seal(_ plain: Data, _ context: SealContext, _ under: Under, damaged: Bool) throws -> (Data, String) {
        var sealed: Data
        let keyID: String
        switch under {
        case .backup:
            sealed = try VaultCrypto(key: backupKey).sealDeterministic(raw: plain, context: context)
            keyID = backupKey.fingerprint
        case .vault:
            sealed = try VaultCrypto(key: vaultKey).seal(raw: plain, context: context)
            keyID = vaultKey.fingerprint
        case .another:
            sealed = try VaultCrypto(key: anotherKey).seal(raw: plain, context: context)
            keyID = anotherKey.fingerprint
        case .noKeyID:
            sealed = try VaultCrypto(key: vaultKey).seal(raw: plain, context: context)
            keyID = ""
        }
        if damaged { sealed[sealed.endIndex - 1] ^= 0x01 }
        return (sealed, keyID)
    }

    private static func entry(_ kind: SealedRecordKind, id: UUID, parent: UUID? = nil, index: Int? = nil,
                              revision: Int, keyID: String, sealed: Data) -> [String: Any] {
        var e: [String: Any] = ["kind": Int(kind.rawValue), "id": id.uuidString, "revision": revision,
                                "createdAt": date, "updatedAt": date, "keyFingerprint": keyID,
                                "digest": Data(SHA256.hash(data: sealed)).base64EncodedString()]
        if let parent { e["parentID"] = parent.uuidString }
        if let index { e["index"] = index }
        return e
    }

    private static func json(_ object: Any) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    /// A record (a login, say) with its title, and the documents on it, each
    /// a file name and its bytes, and its id where one is given.
    @discardableResult
    mutating func item(_ title: String, id: UUID = UUID(), under: Under = .backup, damaged: Bool = false,
                       documents: [(name: String, bytes: Data)] = [], documentIDs: [UUID] = []) throws -> UUID {
        let plain = try Self.json(["title": title])
        let (sealed, keyID) = try seal(plain, SealContext(.item, id: id, revision: 1), under, damaged: damaged)
        entries.append(Self.entry(.item, id: id, revision: 1, keyID: keyID, sealed: sealed))
        var attachments: [[String: Any]] = []
        for (index, document) in documents.enumerated() {
            let documentID = index < documentIDs.count ? documentIDs[index] : UUID()
            let (metadata, documentKeyID) = try seal(try Self.json(["filename": document.name]),
                                                     SealContext(.attachmentMetadata, id: documentID, parent: id, revision: 1),
                                                     under, damaged: false)
            let (bytes, _) = try seal(document.bytes, SealContext(.attachmentData, id: documentID, parent: id, revision: 1),
                                      under, damaged: false)
            attachments.append(["id": documentID.uuidString, "createdAt": Self.date, "revision": 1,
                                "keyFingerprint": documentKeyID, "sealedMetadata": metadata.base64EncodedString(),
                                "sealedData": bytes.base64EncodedString()])
            entries.append(Self.entry(.attachmentMetadata, id: documentID, parent: id, revision: 1,
                                      keyID: documentKeyID, sealed: metadata))
            entries.append(Self.entry(.attachmentData, id: documentID, parent: id, revision: 1,
                                      keyID: documentKeyID, sealed: bytes))
        }
        items.append(["id": id.uuidString, "revision": 1, "createdAt": Self.date, "updatedAt": Self.date,
                      "keyFingerprint": keyID, "sealedPayload": sealed.base64EncodedString(),
                      "attachments": attachments, "passkeys": [], "versions": []])
        return id
    }

    /// A record of one of the JSON's own lists (the settings, or a list),
    /// holding `plain` as its sealed JSON, under the backup's key.
    private mutating func record(_ kind: SealedRecordKind, _ plain: [String: Any], id: UUID) throws -> [String: Any] {
        let (sealed, keyID) = try seal(try Self.json(plain), SealContext(kind, id: id, revision: 1), .backup, damaged: false)
        entries.append(Self.entry(kind, id: id, revision: 1, keyID: keyID, sealed: sealed))
        return ["id": id.uuidString, "revision": 1, "createdAt": Self.date, "updatedAt": Self.date,
                "keyFingerprint": keyID, "sealedPayload": sealed.base64EncodedString()]
    }

    /// The settings record, holding `plain`.
    @discardableResult
    mutating func settings(_ plain: [String: Any], id: UUID = UUID()) throws -> UUID {
        preferences = try record(.preferences, plain, id: id)
        return id
    }

    /// A list record (a list, or a person's medicines), holding `plain`.
    @discardableResult
    mutating func list(_ plain: [String: Any], id: UUID = UUID()) throws -> UUID {
        lists.append(try record(.list, plain, id: id))
        return id
    }

    /// An album.
    @discardableResult
    mutating func album(_ name: String, id: UUID = UUID(), under: Under = .backup, damaged: Bool = false) throws -> UUID {
        let (sealed, keyID) = try seal(try Self.json(["name": name]), SealContext(.mediaFolder, id: id, revision: 1),
                                       under, damaged: damaged)
        let header = try Self.json(["id": id.uuidString, "createdAt": Self.date, "updatedAt": Self.date,
                                    "keyFingerprint": keyID, "revision": 1])
        frames.append((3, header, sealed))
        mediaEntries.append(Self.entry(.mediaFolder, id: id, revision: 1, keyID: keyID, sealed: sealed))
        return id
    }

    /// A photograph or video of as many pieces as given, its details, its
    /// thumbnail and every piece under one key; `damagedPiece` spoils that one
    /// piece's seal, under `damagedUnder` where given. The export moves a
    /// photograph whose details open and carries the one piece that will not
    /// open as it stood, naming the vault's key (`BackupSealer.chunk`).
    @discardableResult
    mutating func photo(_ filename: String, pieces: [Data], id: UUID = UUID(), album: UUID? = nil,
                        under: Under = .backup, damagedPiece: Int? = nil, damagedUnder: Under? = nil) throws -> UUID {
        let metadata = try Self.json(["filename": filename, "chunkCount": pieces.count])
        let (sealedMetadata, keyID) = try seal(metadata, SealContext(.mediaMetadata, id: id, revision: 1), under, damaged: false)
        let (thumbnail, _) = try seal(Data("thumbnail of \(filename)".utf8),
                                      SealContext(.mediaThumbnail, id: id, revision: 1), under, damaged: false)
        var header: [String: Any] = ["id": id.uuidString, "createdAt": Self.date, "updatedAt": Self.date,
                                     "keyFingerprint": keyID, "revision": 1,
                                     "sealedMetadata": sealedMetadata.base64EncodedString()]
        if let album { header["folderID"] = album.uuidString }
        frames.append((4, try Self.json(header), thumbnail))
        for kind in [(SealedRecordKind.mediaMetadata, sealedMetadata), (.mediaThumbnail, thumbnail)] {
            mediaEntries.append(Self.entry(kind.0, id: id, parent: album, revision: 1, keyID: keyID, sealed: kind.1))
        }
        for (index, piece) in pieces.enumerated() {
            let chunkID = UUID()
            let context = SealContext.chunk(id: chunkID, ofMedia: id, index: UInt32(index), count: UInt32(pieces.count))
            let damaged = index == damagedPiece
            let (sealed, pieceKeyID) = try seal(piece, context, damaged ? damagedUnder ?? under : under, damaged: damaged)
            let chunkHeader = try Self.json(["id": chunkID.uuidString, "mediaID": id.uuidString, "index": index,
                                             "createdAt": Self.date, "keyFingerprint": pieceKeyID])
            frames.append((5, chunkHeader, sealed))
            mediaEntries.append(Self.entry(.mediaChunk, id: chunkID, parent: id, index: index, revision: 0,
                                           keyID: pieceKeyID, sealed: sealed))
        }
        return id
    }

    /// The whole file: the JSON with its keys and sealed list, then the
    /// sealed list of the media, then every album, photograph and piece.
    func file() throws -> Data {
        let backup = VaultCrypto(key: backupKey)
        let manifest = try backup.sealDeterministic(
            raw: try Self.json(["formatVersion": 9, "entries": entries, "mediaFollowed": true]),
            context: SealContext(.backupManifest, id: backupID, revision: 1))
        let mediaManifest = try backup.sealDeterministic(
            raw: try Self.json(["formatVersion": 9, "entries": mediaEntries]),
            context: SealContext(.backupManifest, id: backupID, revision: 2))
        let backupKeyID = backupKey.fingerprint
        let keys: [String: Any] = [
            "backupKeyID": backupKeyID, "dataKeyID": vaultKey.fingerprint, "firstKitRetired": false,
            "forVault": try KeyWrap.seal(backupKey, under: vaultKey, purpose: .backupKeyForVault,
                                         kitID: backupKeyID, dataKeyID: vaultKey.fingerprint).base64EncodedString(),
            "kitID": kitKey.kitID,
            "forKit": try KeyWrap.seal(backupKey, under: kitKey, purpose: .backupKeyForKit,
                                       kitID: backupKeyID, dataKeyID: kitKey.kitID).base64EncodedString(),
        ]
        var archive: [String: Any] = [
            "formatVersion": 9, "createdAt": Self.date, "backupID": backupID.uuidString,
            "keyFingerprint": backupKeyID, "keys": keys, "manifest": manifest.base64EncodedString(),
            "categories": [], "subjects": [], "templates": [], "things": [], "lists": lists, "listEntries": [],
            "listDone": [], "listKnowledge": [], "medicineEvents": [], "listFiles": [], "items": items,
        ]
        if let preferences { archive["preferences"] = preferences }
        var out = Data("DIDJIBK".utf8)
        out.append(1)
        func frame(_ kind: UInt8, _ header: Data, _ body: Data) {
            out.append(kind)
            out.append(contentsOf: withUnsafeBytes(of: UInt32(header.count).littleEndian) { Array($0) })
            out.append(header)
            out.append(contentsOf: withUnsafeBytes(of: UInt64(body.count).littleEndian) { Array($0) })
            out.append(body)
        }
        frame(1, Data(), try Self.json(archive))
        frame(2, Data(), mediaManifest)
        for f in frames { frame(f.kind, f.header, f.body) }
        return out
    }
}
