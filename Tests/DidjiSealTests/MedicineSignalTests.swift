//
//  MedicineSignalTests.swift
//  DidjiSeal
//
//  The shared medicines' signal: a token that names nobody, the same on
//  every phone holding the share's signal key, and different for anything
//  else (SPEC.md, section 7).
//

import CryptoKit
import Foundation
import Testing
@testable import DidjiSeal

@Suite("A medicine signal names nothing and answers one time alone")
struct MedicineSignalTests {
    let key = Data(repeating: 7, count: 32)
    let share = UUID(uuidString: "11111111-2222-3333-4444-555555555555")!
    let time = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!

    @Test func theSameOnEveryPhoneAndHMACUnderneath() throws {
        let token = try #require(MedicineSignal.token(key: key, share: share, time: time, day: 20261211, what: .answered))
        #expect(token == MedicineSignal.token(key: key, share: share, time: time, day: 20261211, what: .answered))
        #expect(token.count == 32)
        // What it is, worked out by hand: the context, then each part with a
        // nought between.
        var message = Data("didji-medicine-signal-1".utf8)
        message.append(Data("11111111-2222-3333-4444-555555555555".utf8)); message.append(0)
        message.append(Data("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".utf8)); message.append(0)
        message.append(Data("20261211".utf8)); message.append(0)
        message.append(Data("answered".utf8))
        let mac = HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key))
        #expect(token == Data(mac).prefix(16).map { String(format: "%02x", $0) }.joined())
    }

    @Test func anythingElseGivesAnotherToken() throws {
        let one = try #require(MedicineSignal.token(key: key, share: share, time: time, day: 20261211, what: .answered))
        let others = [
            MedicineSignal.token(key: Data(repeating: 8, count: 32), share: share, time: time, day: 20261211, what: .answered),
            MedicineSignal.token(key: key, share: UUID(), time: time, day: 20261211, what: .answered),
            MedicineSignal.token(key: key, share: share, time: UUID(), day: 20261211, what: .answered),
            MedicineSignal.token(key: key, share: share, time: time, day: 20261212, what: .answered),
            MedicineSignal.token(key: key, share: share, time: time, day: 20261211, what: .snoozed),
            MedicineSignal.token(key: key, share: share, time: time, day: 20261211, what: .nudged),
        ]
        #expect(!others.contains(one))
        #expect(Set(others.compactMap { $0 }).count == others.count)
    }

    @Test func aKeyOfTheWrongSizeMakesNone() {
        #expect(MedicineSignal.token(key: Data(repeating: 1, count: 16), share: share, time: time, day: 1, what: .answered) == nil)
        #expect(MedicineSignal.newKey().count == 32)
        #expect(MedicineSignal.newKey() != MedicineSignal.newKey())
    }
}

/// The signal's vector in vectors.json, worked out from SPEC.md's words alone
/// with another HMAC (Python's), so a reader can check a token of their own
/// against it.
@Suite("The medicine signal's published vector")
struct MedicineSignalVectorTests {
    struct Vector: Decodable {
        struct Signal: Decodable {
            let key, share, time: String
            let day: Int
            let tokens: [String: String]
        }
        let medicineSignal: Signal
    }

    @Test func everyTokenIsAsPublished() throws {
        let url = try #require(Bundle.module.url(forResource: "vectors", withExtension: "json"))
        let signal = try JSONDecoder().decode(Vector.self, from: Data(contentsOf: url)).medicineSignal
        let share = try #require(UUID(uuidString: signal.share))
        let time = try #require(UUID(uuidString: signal.time))
        #expect(Set(signal.tokens.keys) == Set(MedicineSignal.What.allCases.map(\.rawValue)))
        for what in MedicineSignal.What.allCases {
            #expect(MedicineSignal.token(key: hex(signal.key), share: share, time: time, day: signal.day, what: what)
                    == signal.tokens[what.rawValue])
        }
    }
}
