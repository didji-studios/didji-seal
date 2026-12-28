//
//  MedicineWindowSeal.swift
//  Part of DidjiSeal: the code that locks what people keep in Didji.
//  This is the code the app ships. References to docs/ are to Didji's own
//  design notes; what matters from them is in SPEC.md beside this package.
//
//  The medicine reminders' prepared window: the next fourteen days of one
//  phone's medicine reminders, already worded, in one file under a key made
//  on that phone and never synchronised, readable once the phone has been
//  unlocked after a restart, so the reminders can be topped up while Didji
//  is locked. With "Show record names" on, its words name the person.
//

import CryptoKit
import Foundation

public enum MedicineWindowSeal {
    /// Authenticated with every window, so nothing else sealed under the same
    /// key could be passed off as one.
    public static let context = Data("didji-medicine-window-1".utf8)

    /// AES-256-GCM with a fresh random nonce. Nil only if CryptoKit hands back no
    /// combined form, which it does for its standard nonce size.
    public static func seal(_ plain: Data, using key: SymmetricKey) throws -> Data? {
        try AES.GCM.seal(plain, using: key, authenticating: context).combined
    }

    public static func open(_ sealed: Data, using key: SymmetricKey) -> Data? {
        guard let box = try? AES.GCM.SealedBox(combined: sealed) else { return nil }
        return try? AES.GCM.open(box, using: key, authenticating: context)
    }
}
