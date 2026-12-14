// Core.swift — protocol logic with no UI or system dependencies, so it can be unit-tested.
//
// Wire protocol: one JSON object per line over TCP, one request -> one reply, then close.
//
//   pair  {op, name, authKey, deviceKey, proof[, recoveryKey, proofR]} -> {ok, macId, macName, proof[, restore]}
//   restore {op, keyId, name, authKey, deviceKey, recoveryKey, sig} -> {ok, keyId}
//   hello {op, keyId}                                  -> {ok, locked, nonce, macId, macName[, issue]}
//   act   {op, keyId, action, nonce, sig}              -> {ok, result|error, locked}
//   status  {op, keyId}                                -> {ok, locked, profile[, issue]}   (no nonce; safe to poll)
//   profile {op, keyId, nonce, ephKey, sig}            -> {ok, hash, macKey, data}
//
// "profile" returns the Mac's wallpaper, account picture and names so the phone can show them. It is
// the only personal data on the wire, so it is encrypted: the phone sends a one-time ECDH key signed
// by its deviceKey, the Mac answers with its own one-time key, and the payload is AES-GCM sealed
// under the shared secret.
//
// The phone holds two P-256 keys in the Android Keystore:
//   authKey   — usable only after a fingerprint match; signs "unlock"
//   deviceKey — no fingerprint needed; signs "lock"
// Every action signs  "zapkey-v1|<action>|<macId>|<nonce>"  with a single-use nonce from this Mac.
//
// A phone may also hand over a third key at pairing, the recoveryKey. Its private half is what the
// phone's encrypted backup holds. "restore" lets whoever holds it swap the phone's entry for new
// keys made on a replacement phone: the old phone stops working at that moment, and the recovery
// key itself is replaced, so a backup works once. The unlock keys themselves are never backed up.

import Foundation
import CryptoKit

struct PairedDevice: Codable, Equatable {
    var id: String          // 16 hex chars: SHA-256(authKey || deviceKey), first 8 bytes
    var name: String
    var authKey: String     // base64 X.509 SubjectPublicKeyInfo (DER)
    var deviceKey: String   // base64 X.509 SubjectPublicKeyInfo (DER)
    var addedAt: Date
    /// Set only if the owner agreed, at pairing, that this phone may be moved to a new phone from
    /// its backup. Checks the signature on a "restore" request.
    var recoveryKey: String? = nil
    var restoredAt: Date? = nil
}

struct Config: Codable {
    var macId: String
    var port: UInt16
    var devices: [PairedDevice]
}

/// Keeps a fingerprint of the saved phone list somewhere other programs running as the same user
/// can't quietly rewrite (the Keychain in the app, memory in tests). Without it, anything able to
/// edit the settings file could add a phone of its own.
protocol TrustSeal {
    func read() -> Data?
    func write(_ digest: Data) -> Bool
}

final class ConfigStore {
    static let defaultPort: UInt16 = 47600
    let url: URL
    private(set) var config: Config
    private let seal: TrustSeal?
    /// Phones found on disk that the seal doesn't vouch for: the file was changed outside ZapKey, or
    /// it was written by a version that had no seal. They can do nothing until the owner keeps them.
    private(set) var unverified: [PairedDevice] = []
    /// True while the latest change is not safely on disk (it would be undone by a restart).
    private(set) var unsaved = false
    /// How the file is written; replaced in tests to imitate a full or read-only disk.
    var writer: (Data, URL) throws -> Void = { try $0.write(to: $1, options: .atomic) }

    init(directory: URL, seal: TrustSeal? = nil) {
        try? FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        url = directory.appendingPathComponent("config.json")
        self.seal = seal
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        if let data = try? Data(contentsOf: url), let c = try? decoder.decode(Config.self, from: data) {
            config = c
            if let seal, !c.devices.isEmpty, seal.read() != ConfigStore.digest(data) {
                unverified = c.devices
                config.devices = []
            }
        } else {
            config = Config(macId: UUID().uuidString, port: ConfigStore.defaultPort, devices: [])
            unsaved = !persist(config)
        }
    }

    static func digest(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }

    /// For removals and settings: takes effect at once. False if it could not be saved, in which
    /// case a restart would bring the old state back.
    @discardableResult
    func update(_ change: (inout Config) -> Void) -> Bool {
        change(&config)
        unsaved = !persist(config)
        return !unsaved
    }

    /// For additions: nothing changes unless it is safely on disk.
    func commit(_ change: (inout Config) -> Void) -> Bool {
        var next = config
        change(&next)
        guard persist(next) else { return false }
        config = next
        unsaved = false
        return true
    }

    /// Tries again to save a change that failed earlier.
    @discardableResult
    func retrySave() -> Bool {
        unsaved = !persist(config)
        return !unsaved
    }

    /// The owner's decision about phones the seal didn't vouch for. Dropping them always works in
    /// memory; keeping them needs a successful save.
    func resolveUnverified(keep: Bool) -> Bool {
        let pending = unverified
        unverified = []
        guard keep else { return update { _ in } }
        return commit { $0.devices = pending }
    }

    private func persist(_ config: Config) -> Bool {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(config) else { return false }
        do { try writer(data, url) } catch { return false }
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        // Read back: "saved" must mean the bytes on disk are the ones just written.
        guard (try? Data(contentsOf: url)) == data else { return false }
        if let seal, !seal.write(ConfigStore.digest(data)) { return false }
        return true
    }
}

enum Crypto {
    static func isValidPublicKey(_ b64: String) -> Bool {
        guard let der = Data(base64Encoded: b64) else { return false }
        return (try? P256.Signing.PublicKey(derRepresentation: der)) != nil
    }

    /// Verifies an ASN.1/DER ECDSA-SHA256 signature (what Android's "SHA256withECDSA" produces).
    static func verify(publicKeyB64: String, message: String, signatureB64: String) -> Bool {
        guard let keyDER = Data(base64Encoded: publicKeyB64),
              let sigDER = Data(base64Encoded: signatureB64),
              let key = try? P256.Signing.PublicKey(derRepresentation: keyDER),
              let sig = try? P256.Signing.ECDSASignature(derRepresentation: sigDER) else { return false }
        return key.isValidSignature(sig, for: Data(message.utf8))
    }

    static func deviceId(authKeyB64: String, deviceKeyB64: String) -> String? {
        guard let a = Data(base64Encoded: authKeyB64), let d = Data(base64Encoded: deviceKeyB64) else { return nil }
        return SHA256.hash(data: a + d).prefix(8).map { String(format: "%02X", $0) }.joined()
    }

    /// "A1B2C3D4E5F60718" -> "A1B2-C3D4-E5F6-0718"
    static func fingerprint(_ id: String) -> String {
        stride(from: 0, to: id.count, by: 4).map { i -> String in
            let s = id.index(id.startIndex, offsetBy: i)
            let e = id.index(s, offsetBy: min(4, id.count - i))
            return String(id[s..<e])
        }.joined(separator: "-")
    }

    static func hmac(code: String, message: String) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: SymmetricKey(data: Data(code.utf8))))
    }

    static func hmacValid(code: String, message: String, macB64: String) -> Bool {
        guard let mac = Data(base64Encoded: macB64) else { return false }
        return HMAC<SHA256>.isValidAuthenticationCode(
            mac, authenticating: Data(message.utf8), using: SymmetricKey(data: Data(code.utf8)))
    }

    static func randomBase64(_ count: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: count)
        var rng = SystemRandomNumberGenerator()
        for i in bytes.indices { bytes[i] = UInt8.random(in: 0...255, using: &rng) }
        return Data(bytes).base64EncodedString()
    }

    static func actMessage(action: String, macId: String, nonce: String) -> String {
        "zapkey-v1|\(action)|\(macId)|\(nonce)"
    }

    static func profileMessage(macId: String, nonce: String, ephKey: String) -> String {
        actMessage(action: "profile", macId: macId, nonce: nonce) + "|" + ephKey
    }

    /// Encrypts `plaintext` to a one-time P-256 key from the phone (ECDH -> HKDF-SHA256 -> AES-256-GCM).
    /// Returns this side's one-time public key and the sealed box (12-byte nonce || ciphertext || tag).
    static func seal(_ plaintext: Data, toKeyB64 peerB64: String, salt: String) -> (macKey: String, data: String)? {
        guard let der = Data(base64Encoded: peerB64),
              let peer = try? P256.KeyAgreement.PublicKey(derRepresentation: der) else { return nil }
        let mine = P256.KeyAgreement.PrivateKey()
        guard let secret = try? mine.sharedSecretFromKeyAgreement(with: peer) else { return nil }
        let key = secret.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: Data(salt.utf8), sharedInfo: Data("zapkey-profile-v1".utf8), outputByteCount: 32)
        guard let combined = try? AES.GCM.seal(plaintext, using: key).combined else { return nil }
        return (mine.publicKey.derRepresentation.base64EncodedString(), combined.base64EncodedString())
    }

    static func pairMessage(authKey: String, deviceKey: String) -> String {
        "zapkey-pair-v1|\(authKey)|\(deviceKey)"
    }

    /// Covers the recovery key too, so nobody between the phone and the Mac can swap in their own.
    static func pairRecoveryMessage(authKey: String, deviceKey: String, recoveryKey: String) -> String {
        "zapkey-pair-v2|\(authKey)|\(deviceKey)|\(recoveryKey)"
    }

    /// What the old recovery key signs to hand a phone's place over to new keys.
    static func restoreMessage(macId: String, oldId: String, authKey: String, deviceKey: String, recoveryKey: String) -> String {
        "zapkey-restore-v1|\(macId)|\(oldId)|\(authKey)|\(deviceKey)|\(recoveryKey)"
    }

    /// A phone's name as it will be shown and logged: one line, no control characters, 40 at most.
    static func cleanName(_ raw: String) -> String {
        let unwanted = CharacterSet.controlCharacters.union(.newlines)
        let cleaned = String(raw.unicodeScalars.filter { !unwanted.contains($0) })
            .trimmingCharacters(in: .whitespaces)
        return cleaned.isEmpty ? "Android phone" : String(cleaned.prefix(40))
    }

    static func pairOkMessage(macId: String, deviceId: String) -> String {
        "zapkey-pair-ok-v1|\(macId)|\(deviceId)"
    }
}

/// The order in which the login password is typed, kept apart from the keyboard so it can be tested.
enum PasswordTyping {
    static let chunkLength = 16

    /// Splits the password into pieces for one keyboard event each, never through the middle of a character.
    static func chunks(_ password: String) -> [[UInt16]] {
        let units = Array(password.utf16)
        var out: [[UInt16]] = []
        var index = 0
        while index < units.count {
            var end = min(index + chunkLength, units.count)
            // Don't split a surrogate pair across two events.
            if end < units.count, UTF16.isLeadSurrogate(units[end - 1]) { end -= 1 }
            out.append(Array(units[index..<end]))
            index = end
        }
        return out
    }

    /// Types piece by piece, then Return. `stillSafe` is asked before every piece and again before
    /// Return; the moment it says no (the screen is no longer the lock screen) nothing more is sent.
    /// Returns false if it stopped early.
    static func run(_ password: String, stillSafe: () -> Bool, send: ([UInt16]) -> Void,
                    sendReturn: () -> Void, pause: (_ microseconds: UInt32) -> Void) -> Bool {
        for chunk in chunks(password) {
            guard stillSafe() else { return false }
            send(chunk)
            pause(15_000)
        }
        pause(60_000)
        guard stillSafe() else { return false }
        sendReturn()
        return true
    }
}

/// Everything the engine needs from the surrounding app. All calls happen on the main queue.
protocol EngineHost: AnyObject {
    var isLocked: Bool { get }
    /// True while the Mac is asleep (it can still answer for a few seconds at a time) or its
    /// screens are off. The phone offers "Wake Mac" then.
    var isAsleep: Bool { get }
    /// nil when the Mac is able to unlock itself; otherwise "no_password" / "no_accessibility".
    var readinessIssue: String? { get }
    /// Wallpaper, account picture and names as JSON, plus a short hash that changes when they do.
    var profile: (hash: String, payload: Data)? { get }
    /// `stillWanted` is asked again right before and during typing; once it says no (a later lock
    /// request, the phone was removed, the password was forgotten) nothing more may be typed.
    func performUnlock(stillWanted: @escaping () -> Bool, completion: @escaping (_ ok: Bool, _ result: String) -> Void)
    /// Reports true only once the screen is seen to be locked.
    func performLock(completion: @escaping (_ locked: Bool) -> Void)
    /// Brings a Mac that a network wake signal has only half-woken fully awake, displays included.
    func performWake()
    /// `offersRestore`: the phone asks to be restorable from its backup. The answer says whether to
    /// pair at all and, separately, whether to allow that.
    /// `replacing` names the phone already paired, which will stop working if this one is allowed.
    func confirmPairing(name: String, fingerprint: String, offersRestore: Bool, replacing: [String],
                        completion: @escaping (_ allowed: Bool, _ allowRestore: Bool) -> Void)
    /// A paired phone's place was taken over by a new phone using the old one's backup.
    func phoneRestored(name: String, fingerprint: String)
    func pairingEnded(device: PairedDevice?, reason: String)
    func log(_ message: String)
}

final class Engine {
    typealias Reply = ([String: Any]) -> Void

    /// Long enough to touch the sensor, short enough that a held-back request soon goes stale.
    static let nonceLifetime: TimeInterval = 30
    static let pairingLifetime: TimeInterval = 180
    /// One Mac, one phone. Pairing another replaces it, after the owner has been told and confirmed.
    static let maxDevices = 1
    /// One phone can't use up the whole challenge table.
    static let maxNoncesPerDevice = 8

    private struct PairingSession {
        var code: String
        var expires: Date
        var attemptsLeft = 5
        var confirming = false
    }

    let store: ConfigStore
    let macName: String
    weak var host: EngineHost?

    private var nonces: [String: (device: String, expires: TimeInterval)] = [:]
    /// Seconds on a clock that can't be set back and keeps counting while the Mac sleeps.
    /// The wall clock, used for the pairing time limit; replaced in tests.
    var now: () -> Date = { Date() }
    var uptime: () -> TimeInterval = { TimeInterval(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW)) / 1_000_000_000 }
    private var pairing: PairingSession?
    private var unlocking = false
    /// Goes up whenever a pending unlock must not go ahead any more.
    private var unlockEpoch = 0
    /// When each paired phone was last in contact (since launch), for the menu and the log.
    private(set) var lastSeen: [String: Date] = [:]
    private var currentPeer = ""

    init(store: ConfigStore, macName: String, host: EngineHost) {
        self.store = store
        self.macName = macName
        self.host = host
    }

    // MARK: Pairing window control

    var isPairing: Bool { (pairing?.expires ?? .distantPast) > now() }

    func beginPairing() -> String {
        var rng = SystemRandomNumberGenerator()
        let code = String(format: "%06d", Int.random(in: 0..<1_000_000, using: &rng))
        pairing = PairingSession(code: code, expires: now().addingTimeInterval(Engine.pairingLifetime))
        return code
    }

    func cancelPairing() { pairing = nil }

    /// Takes effect at once. Returns false if the removal could not be saved: the phone stays
    /// blocked while ZapKey runs, but a restart would bring it back.
    @discardableResult
    func removeDevice(id: String) -> Bool {
        let saved = store.update { $0.devices.removeAll { $0.id == id } }
        lastSeen[id] = nil
        nonces = nonces.filter { $0.value.device != id }
        return saved
    }

    /// Stops an unlock that was accepted but has not finished typing. Called when a lock request
    /// arrives, when another user takes over the screen and when the saved password is forgotten.
    func cancelPendingUnlock() { unlockEpoch += 1 }

    /// Cancels every outstanding challenge. Called whenever the screen locks, so a request signed
    /// before the lock can't be used after it.
    func clearChallenges() { nonces.removeAll() }

    // MARK: Requests

    /// `peer` is the address the request came from; it is only used in the log.
    func handle(_ req: [String: Any], from peer: String = "", reply: @escaping Reply) {
        currentPeer = peer
        // A change that isn't safely saved (a removed phone that a restart would bring back) stops
        // everything until it is.
        if store.unsaved, !store.retrySave() { reply(fail("unavailable")); return }
        switch req["op"] as? String {
        case "hello": hello(req, reply)
        case "act": act(req, reply)
        case "status": status(req, reply)
        case "profile": profile(req, reply)
        case "pair": pair(req, reply)
        case "restore": restore(req, reply)
        default: reply(fail("bad_request"))
        }
    }

    private func fail(_ error: String) -> [String: Any] { ["ok": false, "error": error] }

    private func device(_ req: [String: Any]) -> PairedDevice? {
        guard let id = req["keyId"] as? String,
              let found = store.config.devices.first(where: { $0.id == id }) else { return nil }
        // Log when a phone turns up after a gap, so "the phone can't find the Mac" can be told
        // apart from "the phone never asked".
        let now = Date()
        if now.timeIntervalSince(lastSeen[id] ?? .distantPast) > 120 {
            host?.log("\(found.name) is in contact" + (currentPeer.isEmpty ? "" : " from \(currentPeer)")
                      + (host?.isAsleep == true ? " (Mac asleep)" : ""))
        }
        lastSeen[id] = now
        return found
    }

    private func hello(_ req: [String: Any], _ reply: Reply) {
        guard let host, let dev = device(req) else { reply(fail("not_paired")); return }
        let now = uptime()
        nonces = nonces.filter { $0.value.expires > now }
        let mine = nonces.filter { $0.value.device == dev.id }
        if mine.count >= Engine.maxNoncesPerDevice, let oldest = mine.min(by: { $0.value.expires < $1.value.expires }) {
            nonces.removeValue(forKey: oldest.key)
        }
        if nonces.count >= 64, let oldest = nonces.min(by: { $0.value.expires < $1.value.expires }) {
            nonces.removeValue(forKey: oldest.key)
        }
        let nonce = Crypto.randomBase64(32)
        nonces[nonce] = (dev.id, now + Engine.nonceLifetime)
        var out: [String: Any] = [
            "ok": true, "locked": host.isLocked, "nonce": nonce,
            "macId": store.config.macId, "macName": macName,
        ]
        if host.isAsleep { out["asleep"] = true }
        if let issue = host.readinessIssue { out["issue"] = issue }
        reply(out)
    }

    private func status(_ req: [String: Any], _ reply: Reply) {
        guard let host, device(req) != nil else { reply(fail("not_paired")); return }
        var out: [String: Any] = ["ok": true, "locked": host.isLocked, "profile": host.profile?.hash ?? ""]
        if host.isAsleep { out["asleep"] = true }
        if let issue = host.readinessIssue { out["issue"] = issue }
        reply(out)
    }

    private func profile(_ req: [String: Any], _ reply: Reply) {
        guard let host, let dev = device(req) else { reply(fail("not_paired")); return }
        guard let nonce = req["nonce"] as? String, let ephKey = req["ephKey"] as? String,
              let sig = req["sig"] as? String else { reply(fail("bad_request")); return }
        guard let entry = nonces.removeValue(forKey: nonce), entry.device == dev.id, entry.expires > uptime() else {
            reply(fail("expired")); return
        }
        let message = Crypto.profileMessage(macId: store.config.macId, nonce: nonce, ephKey: ephKey)
        guard Crypto.verify(publicKeyB64: dev.deviceKey, message: message, signatureB64: sig) else {
            reply(fail("bad_signature")); return
        }
        guard let profile = host.profile else { reply(fail("unavailable")); return }
        guard let sealed = Crypto.seal(profile.payload, toKeyB64: ephKey, salt: nonce) else {
            reply(fail("bad_request")); return
        }
        reply(["ok": true, "hash": profile.hash, "macKey": sealed.macKey, "data": sealed.data])
    }

    private func act(_ req: [String: Any], _ reply: @escaping Reply) {
        guard let host, let dev = device(req) else { reply(fail("not_paired")); return }
        guard let action = req["action"] as? String, ["unlock", "lock", "wake"].contains(action),
              let nonce = req["nonce"] as? String, let sig = req["sig"] as? String else {
            reply(fail("bad_request")); return
        }
        // Single use: the nonce is consumed whether or not the signature turns out to be valid.
        guard let entry = nonces.removeValue(forKey: nonce), entry.device == dev.id, entry.expires > uptime() else {
            reply(fail("expired")); return
        }
        let message = Crypto.actMessage(action: action, macId: store.config.macId, nonce: nonce)
        let key = action == "unlock" ? dev.authKey : dev.deviceKey
        guard Crypto.verify(publicKeyB64: key, message: message, signatureB64: sig) else {
            host.log("Rejected \(action) from \(dev.name): bad signature")
            reply(fail("bad_signature")); return
        }
        // One approval, one action: any other challenge this phone still holds is cancelled.
        nonces = nonces.filter { $0.value.device != dev.id }

        if action == "wake" {
            host.performWake()
            host.log("Wake requested by \(dev.name)")
            reply(["ok": true, "result": "awake", "locked": host.isLocked])
            return
        }

        if action == "lock" {
            // The later decision wins: an unlock that is still waiting to type is called off.
            cancelPendingUnlock()
            clearChallenges()
            host.performLock { [weak self] locked in
                self?.clearChallenges()
                host.log("Lock requested by \(dev.name): \(locked ? "ok" : "failed, the screen did not lock")")
                reply(locked ? ["ok": true, "result": "locked", "locked": true]
                             : ["ok": false, "error": "lock_failed", "locked": host.isLocked])
            }
            return
        }

        guard host.isLocked else {
            reply(["ok": true, "result": "already_unlocked", "locked": false]); return
        }
        if let issue = host.readinessIssue { reply(fail(issue)); return }
        guard !unlocking else { reply(fail("busy")); return }
        unlocking = true
        unlockEpoch += 1
        let epoch = unlockEpoch
        let deviceId = dev.id
        let stillWanted: () -> Bool = { [weak self, weak host] in
            guard let self, let host else { return false }
            return self.unlockEpoch == epoch && host.readinessIssue == nil
                && self.store.config.devices.contains { $0.id == deviceId }
        }
        host.performUnlock(stillWanted: stillWanted) { [weak self] ok, result in
            self?.unlocking = false
            host.log("Unlock requested by \(dev.name): \(result)")
            if ok {
                reply(["ok": true, "result": result, "locked": false])
            } else {
                reply(["ok": false, "error": result, "locked": true])
            }
        }
    }

    private func pair(_ req: [String: Any], _ reply: @escaping Reply) {
        guard let host, var session = pairing, session.expires > now() else { reply(fail("not_pairing")); return }
        guard !session.confirming else { reply(fail("busy")); return }
        guard let rawName = req["name"] as? String,
              let authKey = req["authKey"] as? String, let deviceKey = req["deviceKey"] as? String,
              let proof = req["proof"] as? String,
              Crypto.isValidPublicKey(authKey), Crypto.isValidPublicKey(deviceKey), authKey != deviceKey,
              let id = Crypto.deviceId(authKeyB64: authKey, deviceKeyB64: deviceKey) else {
            reply(fail("bad_request")); return
        }
        // Optional third key for backup restore. If it is sent it must be sound and covered by its
        // own proof; a request that gets this wrong is refused, not paired without it.
        var recoveryKey: String?
        if let offered = req["recoveryKey"] as? String {
            guard Crypto.isValidPublicKey(offered), offered != authKey, offered != deviceKey,
                  req["proofR"] is String else { reply(fail("bad_request")); return }
            recoveryKey = offered
        }
        let message = Crypto.pairMessage(authKey: authKey, deviceKey: deviceKey)
        var proofsValid = Crypto.hmacValid(code: session.code, message: message, macB64: proof)
        if let recoveryKey, proofsValid {
            proofsValid = Crypto.hmacValid(
                code: session.code,
                message: Crypto.pairRecoveryMessage(authKey: authKey, deviceKey: deviceKey, recoveryKey: recoveryKey),
                macB64: req["proofR"] as? String ?? "")
        }
        guard proofsValid else {
            host.log("Pairing attempt with a wrong code" + (currentPeer.isEmpty ? "" : " from \(currentPeer)"))
            session.attemptsLeft -= 1
            if session.attemptsLeft <= 0 {
                pairing = nil
                host.pairingEnded(device: nil, reason: "Too many wrong codes. Start pairing again.")
            } else {
                pairing = session
            }
            reply(fail("bad_code")); return
        }

        // Only one phone is paired at a time. A new one takes the place of the one already there, but
        // never silently: the owner is shown which phone will stop working before allowing it.
        let replaced = store.config.devices.filter { $0.id != id }

        let name = Crypto.cleanName(rawName)
        let code = session.code
        session.confirming = true
        pairing = session

        host.confirmPairing(name: name, fingerprint: Crypto.fingerprint(id), offersRestore: recoveryKey != nil,
                            replacing: replaced.map(\.name)) { [weak self] allowed, allowRestore in
            // Still the same pairing attempt, and still inside its time limit when the answer came.
            guard let self, let current = self.pairing, current.code == code else {
                reply(["ok": false, "error": "not_pairing"]); return
            }
            self.pairing = nil
            guard current.expires > self.now() else {
                reply(self.fail("not_pairing"))
                host.pairingEnded(device: nil, reason: "The code expired before the request was allowed. Start pairing again.")
                return
            }
            guard allowed else {
                reply(self.fail("denied"))
                host.pairingEnded(device: nil, reason: "Pairing was declined.")
                return
            }
            let restorable = allowRestore && recoveryKey != nil
            let device = PairedDevice(id: id, name: name, authKey: authKey, deviceKey: deviceKey, addedAt: Date(),
                                      recoveryKey: restorable ? recoveryKey : nil)
            let before = self.store.config.devices.filter { $0.id != id }
            let saved = self.store.commit { cfg in cfg.devices = [device] }
            guard saved else {
                host.log("Pairing with \(name) could not be saved")
                reply(self.fail("unavailable"))
                host.pairingEnded(device: nil, reason: "Couldn't save the pairing on this Mac. Nothing was changed.")
                return
            }
            let macId = self.store.config.macId
            // The phone that was paired until now is out: its challenges go, and an unlock it had
            // waiting to type notices by itself that its phone is no longer in the list.
            for old in before {
                self.nonces = self.nonces.filter { $0.value.device != old.id }
                self.lastSeen[old.id] = nil
                host.log("\(old.name) (\(Crypto.fingerprint(old.id))) is no longer paired: replaced by \(name)")
            }
            host.log("Paired with \(name) (\(Crypto.fingerprint(id)))" + (restorable ? ", restorable from its backup" : ""))
            reply([
                "ok": true, "macId": macId, "macName": self.macName, "restore": restorable,
                "proof": Crypto.hmac(code: code, message: Crypto.pairOkMessage(macId: macId, deviceId: id)).base64EncodedString(),
            ])
            host.pairingEnded(device: device, reason: "Paired with \(name).")
        }
    }

    /// A replacement phone takes over a paired phone's place, proving with the old phone's recovery
    /// key (from its backup) that it may. The old keys stop working here and now, and the recovery
    /// key is replaced too, so the same backup can't be used a second time.
    private func restore(_ req: [String: Any], _ reply: Reply) {
        guard let host, let oldId = req["keyId"] as? String,
              let old = store.config.devices.first(where: { $0.id == oldId }) else { reply(fail("not_paired")); return }
        guard let stored = old.recoveryKey else {
            host.log("Refused a backup restore for \(old.name): it was not allowed when that phone was paired")
            reply(fail("no_restore")); return
        }
        guard let authKey = req["authKey"] as? String, let deviceKey = req["deviceKey"] as? String,
              let recoveryKey = req["recoveryKey"] as? String, let sig = req["sig"] as? String,
              Crypto.isValidPublicKey(authKey), Crypto.isValidPublicKey(deviceKey), Crypto.isValidPublicKey(recoveryKey),
              Set([authKey, deviceKey, recoveryKey]).count == 3,
              let newId = Crypto.deviceId(authKeyB64: authKey, deviceKeyB64: deviceKey), newId != oldId,
              !store.config.devices.contains(where: { $0.id == newId }) else {
            reply(fail("bad_request")); return
        }
        let message = Crypto.restoreMessage(macId: store.config.macId, oldId: oldId, authKey: authKey,
                                            deviceKey: deviceKey, recoveryKey: recoveryKey)
        guard Crypto.verify(publicKeyB64: stored, message: message, signatureB64: sig) else {
            host.log("Rejected a backup restore for \(old.name): bad signature" + (currentPeer.isEmpty ? "" : " from \(currentPeer)"))
            reply(fail("bad_signature")); return
        }
        let name = (req["name"] as? String).map(Crypto.cleanName) ?? old.name
        let replacement = PairedDevice(id: newId, name: name, authKey: authKey, deviceKey: deviceKey,
                                       addedAt: old.addedAt, recoveryKey: recoveryKey, restoredAt: now())
        let saved = store.commit { cfg in
            cfg.devices = cfg.devices.map { $0.id == oldId ? replacement : $0 }
        }
        guard saved else {
            host.log("A backup restore for \(old.name) could not be saved")
            reply(fail("unavailable")); return
        }
        // Whatever the old phone had in flight is void: its challenges, and an unlock waiting to type
        // (that one notices by itself, because its phone is no longer in the list).
        nonces = nonces.filter { $0.value.device != oldId }
        lastSeen[oldId] = nil
        host.log("\(old.name) was moved to a new phone from its backup: now \(name) (\(Crypto.fingerprint(newId)))"
                 + (currentPeer.isEmpty ? "" : ", from \(currentPeer)"))
        reply(["ok": true, "keyId": newId, "macName": macName])
        host.phoneRestored(name: name, fingerprint: Crypto.fingerprint(newId))
    }
}
