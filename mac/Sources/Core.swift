// Core.swift — protocol logic with no UI or system dependencies, so it can be unit-tested.
//
// Wire protocol: one JSON object per line over TCP, one request -> one reply, then close.
//
//   pair  {op, name, authKey, deviceKey, proof}        -> {ok, macId, macName, proof}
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

import Foundation
import CryptoKit

struct PairedDevice: Codable, Equatable {
    var id: String          // 16 hex chars: SHA-256(authKey || deviceKey), first 8 bytes
    var name: String
    var authKey: String     // base64 X.509 SubjectPublicKeyInfo (DER)
    var deviceKey: String   // base64 X.509 SubjectPublicKeyInfo (DER)
    var addedAt: Date
}

struct Config: Codable {
    var macId: String
    var port: UInt16
    var devices: [PairedDevice]
}

final class ConfigStore {
    static let defaultPort: UInt16 = 47600
    let url: URL
    private(set) var config: Config

    init(directory: URL) {
        try? FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        url = directory.appendingPathComponent("config.json")
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        if let data = try? Data(contentsOf: url), let c = try? decoder.decode(Config.self, from: data) {
            config = c
        } else {
            config = Config(macId: UUID().uuidString, port: ConfigStore.defaultPort, devices: [])
            save()
        }
    }

    func update(_ change: (inout Config) -> Void) {
        change(&config)
        save()
    }

    private func save() {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(config) else { return }
        try? data.write(to: url, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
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

    static func pairOkMessage(macId: String, deviceId: String) -> String {
        "zapkey-pair-ok-v1|\(macId)|\(deviceId)"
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
    func performUnlock(completion: @escaping (_ ok: Bool, _ result: String) -> Void)
    func performLock() -> Bool
    /// Brings a Mac that a network wake signal has only half-woken fully awake, displays included.
    func performWake()
    func confirmPairing(name: String, fingerprint: String, completion: @escaping (Bool) -> Void)
    func pairingEnded(device: PairedDevice?, reason: String)
    func log(_ message: String)
}

final class Engine {
    typealias Reply = ([String: Any]) -> Void

    static let nonceLifetime: TimeInterval = 120
    static let pairingLifetime: TimeInterval = 180
    static let maxDevices = 5

    private struct PairingSession {
        var code: String
        var expires: Date
        var attemptsLeft = 5
        var confirming = false
    }

    let store: ConfigStore
    let macName: String
    weak var host: EngineHost?

    private var nonces: [String: (device: String, expires: Date)] = [:]
    private var pairing: PairingSession?
    private var unlocking = false
    /// When each paired phone was last in contact (since launch), for the menu and the log.
    private(set) var lastSeen: [String: Date] = [:]
    private var currentPeer = ""

    init(store: ConfigStore, macName: String, host: EngineHost) {
        self.store = store
        self.macName = macName
        self.host = host
    }

    // MARK: Pairing window control

    var isPairing: Bool { (pairing?.expires ?? .distantPast) > Date() }

    func beginPairing() -> String {
        var rng = SystemRandomNumberGenerator()
        let code = String(format: "%06d", Int.random(in: 0..<1_000_000, using: &rng))
        pairing = PairingSession(code: code, expires: Date().addingTimeInterval(Engine.pairingLifetime))
        return code
    }

    func cancelPairing() { pairing = nil }

    func removeDevice(id: String) {
        store.update { $0.devices.removeAll { $0.id == id } }
        lastSeen[id] = nil
        nonces = nonces.filter { $0.value.device != id }
    }

    // MARK: Requests

    /// `peer` is the address the request came from; it is only used in the log.
    func handle(_ req: [String: Any], from peer: String = "", reply: @escaping Reply) {
        currentPeer = peer
        switch req["op"] as? String {
        case "hello": hello(req, reply)
        case "act": act(req, reply)
        case "status": status(req, reply)
        case "profile": profile(req, reply)
        case "pair": pair(req, reply)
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
        let now = Date()
        nonces = nonces.filter { $0.value.expires > now }
        if nonces.count >= 64, let oldest = nonces.min(by: { $0.value.expires < $1.value.expires }) {
            nonces.removeValue(forKey: oldest.key)
        }
        let nonce = Crypto.randomBase64(32)
        nonces[nonce] = (dev.id, now.addingTimeInterval(Engine.nonceLifetime))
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
        guard let entry = nonces.removeValue(forKey: nonce), entry.device == dev.id, entry.expires > Date() else {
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
        guard let entry = nonces.removeValue(forKey: nonce), entry.device == dev.id, entry.expires > Date() else {
            reply(fail("expired")); return
        }
        let message = Crypto.actMessage(action: action, macId: store.config.macId, nonce: nonce)
        let key = action == "unlock" ? dev.authKey : dev.deviceKey
        guard Crypto.verify(publicKeyB64: key, message: message, signatureB64: sig) else {
            host.log("Rejected \(action) from \(dev.name): bad signature")
            reply(fail("bad_signature")); return
        }

        if action == "wake" {
            host.performWake()
            host.log("Wake requested by \(dev.name)")
            reply(["ok": true, "result": "awake", "locked": host.isLocked])
            return
        }

        if action == "lock" {
            let ok = host.performLock()
            host.log("Lock requested by \(dev.name): \(ok ? "ok" : "failed")")
            reply(ok ? ["ok": true, "result": "locked", "locked": true] : fail("lock_failed"))
            return
        }

        guard host.isLocked else {
            reply(["ok": true, "result": "already_unlocked", "locked": false]); return
        }
        if let issue = host.readinessIssue { reply(fail(issue)); return }
        guard !unlocking else { reply(fail("busy")); return }
        unlocking = true
        host.performUnlock { [weak self] ok, result in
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
        guard let host, var session = pairing, session.expires > Date() else { reply(fail("not_pairing")); return }
        guard !session.confirming else { reply(fail("busy")); return }
        guard let rawName = req["name"] as? String,
              let authKey = req["authKey"] as? String, let deviceKey = req["deviceKey"] as? String,
              let proof = req["proof"] as? String,
              Crypto.isValidPublicKey(authKey), Crypto.isValidPublicKey(deviceKey), authKey != deviceKey,
              let id = Crypto.deviceId(authKeyB64: authKey, deviceKeyB64: deviceKey) else {
            reply(fail("bad_request")); return
        }
        let message = Crypto.pairMessage(authKey: authKey, deviceKey: deviceKey)
        guard Crypto.hmacValid(code: session.code, message: message, macB64: proof) else {
            session.attemptsLeft -= 1
            if session.attemptsLeft <= 0 {
                pairing = nil
                host.pairingEnded(device: nil, reason: "Too many wrong codes. Start pairing again.")
            } else {
                pairing = session
            }
            reply(fail("bad_code")); return
        }

        let cleaned = String(rawName.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) })
            .trimmingCharacters(in: .whitespaces)
        let name = cleaned.isEmpty ? "Android phone" : String(cleaned.prefix(40))
        let code = session.code
        session.confirming = true
        pairing = session

        host.confirmPairing(name: name, fingerprint: Crypto.fingerprint(id)) { [weak self] allowed in
            guard let self, self.pairing?.code == code else { reply(self?.fail("not_pairing") ?? [:]); return }
            self.pairing = nil
            guard allowed else {
                reply(self.fail("denied"))
                host.pairingEnded(device: nil, reason: "Pairing was declined.")
                return
            }
            let device = PairedDevice(id: id, name: name, authKey: authKey, deviceKey: deviceKey, addedAt: Date())
            self.store.update { cfg in
                cfg.devices.removeAll { $0.id == id }
                cfg.devices.append(device)
                if cfg.devices.count > Engine.maxDevices { cfg.devices.removeFirst(cfg.devices.count - Engine.maxDevices) }
            }
            let macId = self.store.config.macId
            host.log("Paired with \(name) (\(Crypto.fingerprint(id)))")
            reply([
                "ok": true, "macId": macId, "macName": self.macName,
                "proof": Crypto.hmac(code: code, message: Crypto.pairOkMessage(macId: macId, deviceId: id)).base64EncodedString(),
            ])
            host.pairingEnded(device: device, reason: "Paired with \(name).")
        }
    }
}
