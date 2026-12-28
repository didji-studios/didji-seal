//
//  BackupReaderStreamingTests.swift
//  DidjiSeal
//
//  didji-open is the way out of Didji, and Private Photos can be gigabytes.
//  Until 13 December 2026 the reader copied every sealed frame out of the
//  file and returned everything opened at once, so a 300 MB backup needed
//  about a gigabyte. Now a frame is a view into the
//  file, and the reader hands over each thing as it is opened, a photograph
//  piece by piece, once every one of them has been checked to open.
//

import Foundation
import Testing
@testable import DidjiBackupReader
@testable import DidjiSeal

@Suite("The backup reader hands each thing over as it opens it")
struct BackupReaderStreamingTests {
    static let pieces = (0..<5).map { Data("piece \($0) ".utf8) }

    /// A frame's body is the file's own bytes, not a copy of them: a copy
    /// starts again at index 0.
    @Test func aFramesBodyIsAViewIntoTheFile() throws {
        var maker = BackupMaker()
        try maker.photo("beach.jpg", pieces: Self.pieces)
        let file = try maker.file()
        let frames = try #require(try BackupReader.split(file).frames)
        #expect(!frames.isEmpty)
        for frame in frames { #expect(frame.body.startIndex > file.startIndex) }
    }

    /// Records, albums, and each photograph as its details and thumbnail,
    /// then its pieces one by one in order, then its end.
    @Test func eachThingIsHandedOverInTurnAndAPhotographPieceByPiece() throws {
        var maker = BackupMaker()
        let login = try maker.item("Harbour Bank")
        let album = try maker.album("Holidays")
        let photo = try maker.photo("beach.jpg", pieces: Self.pieces, album: album)
        let theirs = try maker.photo("theirs.jpg", pieces: Self.pieces, under: .another)
        var parts: [String] = []
        var pieces: [Data] = []
        let summary = try BackupReader.open(try maker.file(), code: maker.kitCode) { part in
            switch part {
            case .record(let r): parts.append("record \(r.id)")
            case .album(let a): parts.append("album \(a.id)")
            case .photo(let p): parts.append("photo \(p.id) in \(p.albumID?.uuidString ?? "none")")
            case .piece(let piece): pieces.append(piece); parts.append("piece")
            case .photoEnds: parts.append("end")
            }
        }
        #expect(parts == ["record \(login)", "album \(album)", "photo \(photo) in \(album)"]
                + Array(repeating: "piece", count: Self.pieces.count) + ["end"])
        #expect(pieces == Self.pieces)
        #expect(summary.leftOut == [LeftOutRecord(kind: .mediaMetadata, id: theirs, reason: .anotherVaultsKey)])
        #expect(summary.structureVerified && summary.formatVersion == 9 && summary.kitID == maker.kitKey.kitID)
    }

    /// Refused means nothing handed over: the last piece of the last
    /// photograph will not open under the backup's own key, and nothing
    /// before it reaches the writer either.
    @Test func aFileThatWillNotOpenHandsOverNothing() throws {
        var maker = BackupMaker()
        try maker.item("Harbour Bank")
        try maker.photo("beach.jpg", pieces: Self.pieces)
        try maker.photo("changed.jpg", pieces: Self.pieces, damagedPiece: Self.pieces.count - 1)
        var handedOver = 0
        #expect(throws: BackupReaderError.altered("a record will not open")) {
            try BackupReader.open(try maker.file(), code: maker.kitCode) { _ in handedOver += 1 }
        }
        #expect(handedOver == 0)
    }

    /// The form that returns everything at once still gives the same.
    @Test func everythingAtOnceIsTheSame() throws {
        var maker = BackupMaker()
        let photo = try maker.photo("beach.jpg", pieces: Self.pieces)
        let backup = try BackupReader.open(try maker.file(), code: maker.kitCode)
        #expect(backup.media.map(\.id) == [photo])
        #expect(backup.media.first?.original == Self.pieces.reduce(Data(), +))
    }
}
