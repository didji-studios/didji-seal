//
//  BackupReaderLeftOutTests.swift
//  DidjiSeal
//
//  The app's export carries what will not move to the backup's own key as
//  it stood in the vault: a photograph, album, piece or record under another
//  vault's key, one naming the vault's own key that will not open, and one
//  naming no key. Its sealed list names each with its own Key ID, so the file
//  is whole. The reader opens everything else and names what it left out;
//  until 13 December 2026 one such photograph made it refuse the whole file as
//  "changed since it was made".
//

import Foundation
import Testing
@testable import DidjiBackupReader
@testable import DidjiSeal

@Suite("The backup reader opens what it can and names what it left out")
struct BackupReaderLeftOutTests {
    static let beach = [Data("first piece".utf8), Data("second piece".utf8), Data("third piece".utf8)]

    /// A vault of one login, one album and one photograph, as every case
    /// below begins.
    static func vault() throws -> (maker: BackupMaker, login: UUID, album: UUID, photo: UUID) {
        var maker = BackupMaker()
        let login = try maker.item("Harbour Bank")
        let album = try maker.album("Holidays")
        let photo = try maker.photo("beach.jpg", pieces: beach, album: album)
        return (maker, login, album, photo)
    }

    @Test func theWholeVaultOpensAndNothingIsLeftOut() throws {
        let v = try Self.vault()
        let backup = try BackupReader.open(try v.maker.file(), code: v.maker.kitCode)
        #expect(backup.structureVerified && backup.leftOut.isEmpty && backup.underAnotherKey == 0)
        #expect(backup.records.map(\.id) == [v.login])
        #expect(backup.albums.map(\.id) == [v.album])
        #expect(backup.media.map(\.id) == [v.photo])
        #expect(backup.media.first?.original == Self.beach.reduce(Data(), +))
    }

    @Test func aPhotographUnderAnotherVaultsKeyIsLeftOutAndTheRestOpens() throws {
        var v = try Self.vault()
        let other = try v.maker.photo("other.jpg", pieces: Self.beach, under: .another)
        let after = try v.maker.photo("after.jpg", pieces: [Data("after".utf8)])
        let backup = try BackupReader.open(try v.maker.file(), code: v.maker.kitCode)
        #expect(backup.media.map(\.id) == [v.photo, after])
        #expect(backup.leftOut == [LeftOutRecord(kind: .mediaMetadata, id: other, reason: .anotherVaultsKey)])
        #expect(backup.underAnotherKey == 1)
    }

    @Test func anAlbumUnderAnotherVaultsKeyIsLeftOut() throws {
        var v = try Self.vault()
        let other = try v.maker.album("Theirs", under: .another)
        let backup = try BackupReader.open(try v.maker.file(), code: v.maker.kitCode)
        #expect(backup.albums.map(\.id) == [v.album])
        #expect(backup.leftOut == [LeftOutRecord(kind: .mediaFolder, id: other, reason: .anotherVaultsKey)])
    }

    /// Damaged in the vault: it names the vault's own key, never the
    /// backup's, and is not said to be another vault's.
    @Test func aDamagedAlbumIsLeftOutAsTheVaultHeldIt() throws {
        var v = try Self.vault()
        let damaged = try v.maker.album("Damaged", under: .vault, damaged: true)
        let backup = try BackupReader.open(try v.maker.file(), code: v.maker.kitCode)
        #expect(backup.albums.map(\.id) == [v.album])
        #expect(backup.leftOut == [LeftOutRecord(kind: .mediaFolder, id: damaged, reason: .vaultsOwnKey)])
    }

    /// One damaged piece, carried as the vault held it while the rest of the
    /// photograph moved: the photograph is left out whole, never written
    /// short, and the photographs after it still open.
    @Test(arguments: [0, 1, 2])
    func aPhotographWithOneDamagedPieceIsLeftOutWhole(piece: Int) throws {
        var v = try Self.vault()
        let spoilt = try v.maker.photo("spoilt.mov", pieces: Self.beach, damagedPiece: piece, damagedUnder: .vault)
        let after = try v.maker.photo("after.jpg", pieces: [Data("after".utf8)])
        let backup = try BackupReader.open(try v.maker.file(), code: v.maker.kitCode)
        #expect(backup.media.map(\.id) == [v.photo, after])
        #expect(backup.leftOut == [LeftOutRecord(kind: .mediaMetadata, id: spoilt, reason: .vaultsOwnKey)])
    }

    /// A photograph that would not open at all is carried whole, every piece
    /// naming the vault's key.
    @Test func aPhotographCarriedWholeIsLeftOutWithAllItsPieces() throws {
        var v = try Self.vault()
        let spoilt = try v.maker.photo("spoilt.mov", pieces: Self.beach, under: .vault, damagedPiece: 0)
        let backup = try BackupReader.open(try v.maker.file(), code: v.maker.kitCode)
        #expect(backup.media.map(\.id) == [v.photo])
        #expect(backup.leftOut == [LeftOutRecord(kind: .mediaMetadata, id: spoilt, reason: .vaultsOwnKey)])
    }

    /// The export carries a record that names no key as it stood, under the
    /// vault's own key: the backup's key cannot open it.
    @Test func aRecordThatNamesNoKeyIsLeftOutNotRefusedWhole() throws {
        var v = try Self.vault()
        let old = try v.maker.item("From before Key IDs", under: .noKeyID)
        let backup = try BackupReader.open(try v.maker.file(), code: v.maker.kitCode)
        #expect(backup.records.map(\.id) == [v.login])
        #expect(backup.media.map(\.id) == [v.photo])
        #expect(backup.leftOut == [LeftOutRecord(kind: .item, id: old, reason: .vaultsOwnKey)])
    }

    /// A damaged record naming the vault's key was counted as "locked with
    /// another vault key" before; it is named for what it is.
    @Test func aDamagedRecordIsNotCalledAnotherVaults() throws {
        var v = try Self.vault()
        let damaged = try v.maker.item("Damaged", under: .vault, damaged: true)
        let theirs = try v.maker.item("Theirs", under: .another)
        let backup = try BackupReader.open(try v.maker.file(), code: v.maker.vaultCode)
        #expect(backup.records.map(\.id) == [v.login])
        #expect(backup.leftOut == [LeftOutRecord(kind: .item, id: damaged, reason: .vaultsOwnKey),
                                   LeftOutRecord(kind: .item, id: theirs, reason: .anotherVaultsKey)])
    }

    /// What names the backup's own key and will not open is still a file
    /// that was changed: refused whole, as before.
    @Test func aRecordUnderTheBackupsKeyThatWillNotOpenStillRefusesTheFile() throws {
        var v = try Self.vault()
        try v.maker.photo("changed.jpg", pieces: Self.beach, under: .backup, damagedPiece: 2)
        #expect(throws: BackupReaderError.altered("a record will not open")) {
            try BackupReader.open(try v.maker.file(), code: v.maker.kitCode)
        }
    }
}
