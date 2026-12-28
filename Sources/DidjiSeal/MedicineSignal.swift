//
//  MedicineSignal.swift
//  Part of DidjiSeal: the code that locks what people keep in Didji.
//  This is the code the app ships. References to docs/ are to Didji's own
//  design notes; what matters from them is in SPEC.md beside this package.
//
//  The signal a person's shared medicines leave beside a tick (docs/
//  medicine-reminders-brief.md, sections 2.3 and 15.1): a token that names
//  nobody and nothing, so a carer's phone can learn, while Didji is locked,
//  that the time it was going to check on has been answered.
//
//  The token is HMAC-SHA256, under a key made for that one share and handed
//  to its members with the share's own key, over the share, the time of day,
//  the day and what happened. Anyone reading the zone, iCloud included, sees
//  only a token and a moment. Only a phone holding the key can work out which
//  token would answer a check it has planned, and compare.
//

import CryptoKit
import Foundation

public enum MedicineSignal {

    /// What happened, as the token says it.
    public enum What: String, Sendable, CaseIterable {
        /// The time was ticked: taken, skipped or marked taken by a carer.
        case answered
        /// "Remind me in 30 minutes": the check moves by the same.
        case snoozed
        /// A carer's "Remind them".
        case nudged
    }

    /// Authenticated in front of every token, so nothing else made under the
    /// same key could be passed off as one.
    public static let context = Data("didji-medicine-signal-1".utf8)

    /// How long a key is, in bytes.
    public static let keySize = 32

    /// A new signal key, from the system's random source.
    public static func newKey() -> Data {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }

    /// The token for one time on one day: lower-case hex, 32 characters (the
    /// first half of the MAC, which is plenty to tell tokens apart and says
    /// nothing more). Nil for a key that is not 32 bytes.
    ///
    /// - Parameters:
    ///   - share: the share's id, so two shares' tokens never meet.
    ///   - time: the time of day's id, as the person's day names it.
    ///   - day: the day as one number, year, month and day (20261211).
    public static func token(key: Data, share: UUID, time: UUID, day: Int, what: What) -> String? {
        guard key.count == keySize else { return nil }
        var message = context
        message.append(Data(share.uuidString.lowercased().utf8))
        message.append(0)
        message.append(Data(time.uuidString.lowercased().utf8))
        message.append(0)
        message.append(Data(String(day).utf8))
        message.append(0)
        message.append(Data(what.rawValue.utf8))
        let mac = HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key))
        return Data(mac).prefix(16).map { String(format: "%02x", $0) }.joined()
    }
}
