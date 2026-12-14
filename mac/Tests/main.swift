// Protocol tests: a fake phone (CryptoKit keys) talks to the real Engine with a mocked Mac.

import Foundation
import CryptoKit

final class MockHost: EngineHost {
    var isLocked = true
    var isAsleep = false
    var readinessIssue: String?
    var profile: (hash: String, payload: Data)? = ("abc123", Data("{\"userName\":\"Test User\"}".utf8))
    var allowPairing = true
    var unlockSucceeds = true
    var unlockCalls = 0
    var lockCalls = 0
    var wakeCalls = 0
    func performWake() { wakeCalls += 1 }
    var lastFingerprint = ""

    /// When set, an accepted unlock waits here (as the real one waits for the display to wake)
    /// until the test lets it go on.
    var holdUnlock = false
    var heldUnlock: (() -> Void)?
    var lockSucceeds = true
    var lastName = ""
    var whileConfirming: (() -> Void)?

    func performUnlock(stillWanted: @escaping () -> Bool, completion: @escaping (Bool, String) -> Void) {
        let goOn = { [self] in
            guard stillWanted() else { completion(false, "cancelled"); return }
            unlockCalls += 1   // counts only unlocks that got as far as typing
            if unlockSucceeds { isLocked = false; completion(true, "unlocked") } else { completion(false, "unlock_failed") }
        }
        if holdUnlock { heldUnlock = goOn } else { goOn() }
    }
    func performLock(completion: @escaping (Bool) -> Void) {
        lockCalls += 1
        if lockSucceeds { isLocked = true }
        completion(isLocked)
    }
    var allowRestore = true
    var offeredRestore = false
    var restored: [String] = []
    var toldReplacing: [String] = []
    func confirmPairing(name: String, fingerprint: String, offersRestore: Bool, replacing: [String], completion: @escaping (Bool, Bool) -> Void) {
        lastFingerprint = fingerprint
        lastName = name
        offeredRestore = offersRestore
        toldReplacing = replacing
        whileConfirming?()
        completion(allowPairing, allowRestore)
    }
    func phoneRestored(name: String, fingerprint: String) { restored.append(fingerprint) }
    func pairingEnded(device: PairedDevice?, reason: String) {}
    func log(_ message: String) {}
}

final class MemorySeal: TrustSeal {
    var value: Data?
    var broken = false
    func read() -> Data? { value }
    func write(_ digest: Data) -> Bool { if broken { return false }; value = digest; return true }
}

struct Phone {
    let auth = P256.Signing.PrivateKey()
    let device = P256.Signing.PrivateKey()
    var authB64: String { auth.publicKey.derRepresentation.base64EncodedString() }
    var deviceB64: String { device.publicKey.derRepresentation.base64EncodedString() }
    var id: String { Crypto.deviceId(authKeyB64: authB64, deviceKeyB64: deviceB64)! }

    func pairRequest(code: String) -> [String: Any] {
        ["op": "pair", "name": "Test Phone", "authKey": authB64, "deviceKey": deviceB64,
         "proof": Crypto.hmac(code: code, message: Crypto.pairMessage(authKey: authB64, deviceKey: deviceB64)).base64EncodedString()]
    }
    let recovery = P256.Signing.PrivateKey()
    var recoveryB64: String { recovery.publicKey.derRepresentation.base64EncodedString() }

    /// A pairing request that also offers the recovery key, as a phone that can make backups sends.
    func pairRequestWithRecovery(code: String, recoveryKey: String? = nil, proofCode: String? = nil) -> [String: Any] {
        var request = pairRequest(code: code)
        let key = recoveryKey ?? recoveryB64
        request["recoveryKey"] = key
        request["proofR"] = Crypto.hmac(
            code: proofCode ?? code,
            message: Crypto.pairRecoveryMessage(authKey: authB64, deviceKey: deviceB64, recoveryKey: recoveryB64)).base64EncodedString()
        return request
    }

    /// What a replacement phone (`self`) sends to take over from `old`, signed with `signer`.
    func restoreRequest(from old: Phone, macId: String, signer: P256.Signing.PrivateKey? = nil, oldId: String? = nil) -> [String: Any] {
        let message = Crypto.restoreMessage(macId: macId, oldId: oldId ?? old.id, authKey: authB64,
                                            deviceKey: deviceB64, recoveryKey: recoveryB64)
        let sig = try! (signer ?? old.recovery).signature(for: Data(message.utf8)).derRepresentation.base64EncodedString()
        return ["op": "restore", "keyId": oldId ?? old.id, "name": "New Phone", "authKey": authB64,
                "deviceKey": deviceB64, "recoveryKey": recoveryB64, "sig": sig]
    }

    func sign(_ key: P256.Signing.PrivateKey, _ action: String, _ macId: String, _ nonce: String) -> String {
        try! key.signature(for: Data(Crypto.actMessage(action: action, macId: macId, nonce: nonce).utf8))
            .derRepresentation.base64EncodedString()
    }
}

var failures = 0
var checks = 0
func expect(_ condition: Bool, _ what: String, line: Int = #line) {
    checks += 1
    if !condition { failures += 1; print("FAIL (line \(line)): \(what)") }
}

func call(_ engine: Engine, _ request: [String: Any]) -> [String: Any] {
    var out: [String: Any] = [:]
    engine.handle(request) { out = $0 }
    return out
}

let dir = FileManager.default.temporaryDirectory.appendingPathComponent("zapkey-tests-\(UUID().uuidString)")
defer { try? FileManager.default.removeItem(at: dir) }
let store = ConfigStore(directory: dir)
let host = MockHost()
let engine = Engine(store: store, macName: "Test Mac", host: host)
let phone = Phone()
let macId = store.config.macId

// --- Pairing ---
expect(call(engine, phone.pairRequest(code: "000000"))["error"] as? String == "not_pairing", "pair refused when not in pairing mode")

var code = engine.beginPairing()
let wrong = code == "111111" ? "222222" : "111111"
expect(call(engine, phone.pairRequest(code: wrong))["error"] as? String == "bad_code", "wrong code refused")
expect(store.config.devices.isEmpty, "wrong code stores nothing")

host.allowPairing = false
expect(call(engine, phone.pairRequest(code: code))["error"] as? String == "denied", "declined on the Mac -> denied")
expect(store.config.devices.isEmpty, "declined pairing stores nothing")
expect(call(engine, phone.pairRequest(code: code))["error"] as? String == "not_pairing", "code is dead after a decline")

host.allowPairing = true
code = engine.beginPairing()
for _ in 0..<5 { _ = call(engine, phone.pairRequest(code: wrong)) }
expect(call(engine, phone.pairRequest(code: code))["error"] as? String == "not_pairing", "5 wrong codes end pairing")

code = engine.beginPairing()
var bad = phone.pairRequest(code: code); bad["authKey"] = "bm90IGEga2V5"
expect(call(engine, bad)["error"] as? String == "bad_request", "malformed key refused")

let paired = call(engine, phone.pairRequest(code: code))
expect(paired["ok"] as? Bool == true, "correct code pairs")
expect(paired["macId"] as? String == macId, "pair reply carries macId")
expect(Crypto.hmacValid(code: code, message: Crypto.pairOkMessage(macId: macId, deviceId: phone.id),
                        macB64: paired["proof"] as? String ?? ""), "Mac proves it knew the code")
expect(host.lastFingerprint == Crypto.fingerprint(phone.id), "fingerprint shown on Mac matches the phone's")
expect(store.config.devices.map(\.id) == [phone.id], "device stored")
expect(call(engine, phone.pairRequest(code: code))["error"] as? String == "not_pairing", "code is single use")

// Config survives a reload from disk.
expect(ConfigStore(directory: dir).config.devices.first?.id == phone.id, "config persists")
let perms = (try? FileManager.default.attributesOfItem(atPath: store.url.path)[.posixPermissions] as? Int) ?? 0
expect(perms == 0o600, "config file is private (0600)")

// --- hello ---
expect(call(engine, ["op": "hello", "keyId": "0000000000000000"])["error"] as? String == "not_paired", "unknown phone refused")
func hello() -> String {
    let r = call(engine, ["op": "hello", "keyId": phone.id])
    expect(r["ok"] as? Bool == true, "hello ok")
    return r["nonce"] as! String
}
host.isLocked = true
var r = call(engine, ["op": "hello", "keyId": phone.id])
expect(r["locked"] as? Bool == true && r["issue"] == nil, "hello reports locked, no issue")
host.readinessIssue = "no_password"
expect(call(engine, ["op": "hello", "keyId": phone.id])["issue"] as? String == "no_password", "hello reports readiness issue")
host.readinessIssue = nil

func act(_ action: String, _ nonce: String, _ sig: String) -> [String: Any] {
    call(engine, ["op": "act", "keyId": phone.id, "action": action, "nonce": nonce, "sig": sig])
}

// --- unlock ---
var nonce = hello()
r = act("unlock", nonce, phone.sign(phone.auth, "unlock", macId, nonce))
expect(r["ok"] as? Bool == true && r["result"] as? String == "unlocked", "valid signature unlocks")
expect(host.unlockCalls == 1 && !host.isLocked, "unlock performed once")

// Replay of the same nonce + signature.
host.isLocked = true
r = act("unlock", nonce, phone.sign(phone.auth, "unlock", macId, nonce))
expect(r["error"] as? String == "expired" && host.unlockCalls == 1, "replayed nonce refused")

// Unlock signed with the non-fingerprint key must fail.
nonce = hello()
r = act("unlock", nonce, phone.sign(phone.device, "unlock", macId, nonce))
expect(r["error"] as? String == "bad_signature" && host.unlockCalls == 1, "device key cannot unlock")

// A "lock" signature can't be replayed as "unlock".
nonce = hello()
r = act("unlock", nonce, phone.sign(phone.auth, "lock", macId, nonce))
expect(r["error"] as? String == "bad_signature", "signature is bound to the action")

// Signature for another Mac.
nonce = hello()
r = act("unlock", nonce, phone.sign(phone.auth, "unlock", "some-other-mac", nonce))
expect(r["error"] as? String == "bad_signature", "signature is bound to this Mac")

// Signature from a stranger's key.
nonce = hello()
r = act("unlock", nonce, phone.sign(P256.Signing.PrivateKey(), "unlock", macId, nonce))
expect(r["error"] as? String == "bad_signature", "unknown key refused")

// A made-up nonce.
let fake = Crypto.randomBase64(32)
expect(act("unlock", fake, phone.sign(phone.auth, "unlock", macId, fake))["error"] as? String == "expired", "unissued nonce refused")
expect(host.unlockCalls == 1, "no unlock happened during the negative tests")

// Already unlocked -> no typing.
host.isLocked = false
nonce = hello()
r = act("unlock", nonce, phone.sign(phone.auth, "unlock", macId, nonce))
expect(r["result"] as? String == "already_unlocked" && host.unlockCalls == 1, "no typing when already unlocked")

// Not ready -> no typing.
host.isLocked = true
host.readinessIssue = "no_accessibility"
nonce = hello()
r = act("unlock", nonce, phone.sign(phone.auth, "unlock", macId, nonce))
expect(r["error"] as? String == "no_accessibility" && host.unlockCalls == 1, "not-ready Mac reports why")
host.readinessIssue = nil

// Unlock attempted but the screen stayed locked.
host.unlockSucceeds = false
nonce = hello()
r = act("unlock", nonce, phone.sign(phone.auth, "unlock", macId, nonce))
expect(r["ok"] as? Bool == false && r["error"] as? String == "unlock_failed", "failed unlock is reported")
host.unlockSucceeds = true

// --- status (pollable, mints no nonce) ---
host.isLocked = true
r = call(engine, ["op": "status", "keyId": phone.id])
expect(r["ok"] as? Bool == true && r["locked"] as? Bool == true && r["profile"] as? String == "abc123" && r["nonce"] == nil,
       "status reports state and profile hash without a nonce")
expect(call(engine, ["op": "status", "keyId": "0000000000000000"])["error"] as? String == "not_paired", "status refused for strangers")

// --- profile (encrypted to a one-time key signed by the phone) ---
func openProfile(_ reply: [String: Any], _ eph: P256.KeyAgreement.PrivateKey, salt: String) -> Data? {
    guard let macKey = (reply["macKey"] as? String).flatMap({ Data(base64Encoded: $0) }),
          let sealed = (reply["data"] as? String).flatMap({ Data(base64Encoded: $0) }),
          let peer = try? P256.KeyAgreement.PublicKey(derRepresentation: macKey),
          let secret = try? eph.sharedSecretFromKeyAgreement(with: peer),
          let box = try? AES.GCM.SealedBox(combined: sealed) else { return nil }
    let key = secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(salt.utf8),
                                             sharedInfo: Data("zapkey-profile-v1".utf8), outputByteCount: 32)
    return try? AES.GCM.open(box, using: key)
}
func profileRequest(_ nonce: String, _ eph: P256.KeyAgreement.PrivateKey, signer: P256.Signing.PrivateKey) -> [String: Any] {
    let ephB64 = eph.publicKey.derRepresentation.base64EncodedString()
    let sig = try! signer.signature(for: Data(Crypto.profileMessage(macId: macId, nonce: nonce, ephKey: ephB64).utf8))
        .derRepresentation.base64EncodedString()
    return ["op": "profile", "keyId": phone.id, "nonce": nonce, "ephKey": ephB64, "sig": sig]
}
var eph = P256.KeyAgreement.PrivateKey()
nonce = hello()
r = call(engine, profileRequest(nonce, eph, signer: phone.device))
expect(r["ok"] as? Bool == true && r["hash"] as? String == "abc123", "profile served to the paired phone")
expect(openProfile(r, eph, salt: nonce) == host.profile?.payload, "profile decrypts to the original payload")
expect(openProfile(r, P256.KeyAgreement.PrivateKey(), salt: nonce) == nil, "another key cannot decrypt the profile")
expect(!(r["data"] as? String ?? "").contains("VGVzdCBVc2Vy"), "profile is not sent in the clear")
expect(call(engine, profileRequest(nonce, eph, signer: phone.device))["error"] as? String == "expired", "profile nonce is single use")
nonce = hello()
eph = P256.KeyAgreement.PrivateKey()
expect(call(engine, profileRequest(nonce, eph, signer: P256.Signing.PrivateKey()))["error"] as? String == "bad_signature",
       "profile refused when the one-time key isn't signed by the phone")
nonce = hello()
var swapped = profileRequest(nonce, eph, signer: phone.device)
swapped["ephKey"] = P256.KeyAgreement.PrivateKey().publicKey.derRepresentation.base64EncodedString()
expect(call(engine, swapped)["error"] as? String == "bad_signature", "a swapped one-time key is refused")
host.profile = nil
nonce = hello()
expect(call(engine, profileRequest(nonce, eph, signer: phone.device))["error"] as? String == "unavailable", "no profile -> unavailable")
expect(call(engine, ["op": "status", "keyId": phone.id])["profile"] as? String == "", "status shows empty hash when no profile")

// --- lock ---
host.isLocked = false
nonce = hello()
r = act("lock", nonce, phone.sign(phone.device, "lock", macId, nonce))
expect(r["ok"] as? Bool == true && host.lockCalls == 1 && host.isLocked, "device key locks")

// --- wake ---
let unlocksBeforeWake = host.unlockCalls
nonce = hello()
r = act("wake", nonce, phone.sign(phone.device, "wake", macId, nonce))
expect(r["ok"] as? Bool == true && r["result"] as? String == "awake" && host.wakeCalls == 1, "device key wakes")
expect(r["locked"] as? Bool == true && host.unlockCalls == unlocksBeforeWake, "wake reports the lock state and never unlocks")
nonce = hello()
r = act("wake", nonce, phone.sign(phone.device, "lock", macId, nonce))
expect(r["error"] as? String == "bad_signature" && host.wakeCalls == 1, "a lock signature can't be replayed as wake")
nonce = hello()
r = act("unlock", nonce, phone.sign(phone.device, "wake", macId, nonce))
expect(r["error"] as? String == "bad_signature" && host.unlockCalls == unlocksBeforeWake, "a wake signature can't unlock")

// --- asleep ---
expect(call(engine, ["op": "status", "keyId": phone.id])["asleep"] == nil, "an awake Mac doesn't report asleep")
host.isAsleep = true
expect(call(engine, ["op": "status", "keyId": phone.id])["asleep"] as? Bool == true, "status reports a sleeping Mac")
expect(call(engine, ["op": "hello", "keyId": phone.id])["asleep"] as? Bool == true, "hello reports a sleeping Mac")
expect(call(engine, ["op": "status", "keyId": "nobody"])["asleep"] == nil, "a stranger isn't told the Mac is asleep")
host.isAsleep = false

// --- challenge freshness ---
var clock: TimeInterval = 1000
engine.uptime = { clock }
host.profile = ("abc123", Data("{\"userName\":\"Test User\"}".utf8))
host.isLocked = true
var unlocksSoFar = host.unlockCalls
nonce = hello()
clock += Engine.nonceLifetime - 1
r = act("unlock", nonce, phone.sign(phone.auth, "unlock", macId, nonce))
expect(r["result"] as? String == "unlocked", "a challenge works until its time is up")
host.isLocked = true
unlocksSoFar = host.unlockCalls
nonce = hello()
clock += Engine.nonceLifetime + 1
r = act("unlock", nonce, phone.sign(phone.auth, "unlock", macId, nonce))
expect(r["error"] as? String == "expired" && host.unlockCalls == unlocksSoFar, "a challenge older than the limit is refused")
expect(Engine.nonceLifetime <= 30, "challenges last no longer than 30 seconds")

// A request that was held back can't be used once a newer one has been acted on.
let heldBack = hello()
nonce = hello()
r = act("unlock", nonce, phone.sign(phone.auth, "unlock", macId, nonce))
expect(r["result"] as? String == "unlocked", "the newer request unlocks")
host.isLocked = true
unlocksSoFar = host.unlockCalls
r = act("unlock", heldBack, phone.sign(phone.auth, "unlock", macId, heldBack))
expect(r["error"] as? String == "expired" && host.unlockCalls == unlocksSoFar, "an older signed request is dead after a newer one was used")

// ...nor after the Mac has been locked from the phone,
host.isLocked = false
let beforeLock = hello()
nonce = hello()
expect(act("lock", nonce, phone.sign(phone.device, "lock", macId, nonce))["ok"] as? Bool == true, "lock still works")
r = act("unlock", beforeLock, phone.sign(phone.auth, "unlock", macId, beforeLock))
expect(r["error"] as? String == "expired" && host.unlockCalls == unlocksSoFar, "a request signed before a lock is dead after it")

// ...nor after the screen locked some other way.
nonce = hello()
engine.clearChallenges()
r = act("unlock", nonce, phone.sign(phone.auth, "unlock", macId, nonce))
expect(r["error"] as? String == "expired" && host.unlockCalls == unlocksSoFar, "the screen locking cancels outstanding challenges")

// A bad signature must not cancel the phone's other challenges, and a profile fetch must not
// cancel an unlock that is waiting for a finger.
let waiting = hello()
nonce = hello()
_ = act("unlock", nonce, phone.sign(P256.Signing.PrivateKey(), "unlock", macId, nonce))
nonce = hello()
expect(call(engine, profileRequest(nonce, eph, signer: phone.device))["ok"] as? Bool == true, "profile still served")
r = act("unlock", waiting, phone.sign(phone.auth, "unlock", macId, waiting))
expect(r["result"] as? String == "unlocked", "a pending unlock survives a profile fetch and a stranger's bad signature")
host.profile = nil

// --- typing the password ---
let long = String(repeating: "a", count: 40)   // three pieces
var typed: [[UInt16]] = []
var returns = 0
func type(_ password: String, safeWhile: @escaping () -> Bool) -> Bool {
    typed = []; returns = 0
    return PasswordTyping.run(password, stillSafe: safeWhile, send: { typed.append($0) },
                              sendReturn: { returns += 1 }, pause: { _ in })
}
expect(type(long, safeWhile: { true }) && typed.count == 3 && returns == 1 && typed.flatMap { $0 } == Array(long.utf16),
       "the whole password and one Return are typed at the lock screen")
expect(!type(long, safeWhile: { false }) && typed.isEmpty && returns == 0, "nothing is typed when the screen isn't locked")
expect(!type(long, safeWhile: { typed.count < 1 }) && typed.count == 1 && returns == 0,
       "typing stops, with no Return, if the screen unlocks part-way")
expect(!type(long, safeWhile: { typed.count < 3 }) && typed.count == 3 && returns == 0,
       "Return is not pressed if the screen unlocks after the last piece")
let emoji = String(repeating: "a", count: 15) + "😀b"
let pieces = PasswordTyping.chunks(emoji)
expect(pieces.flatMap { $0 } == Array(emoji.utf16) && pieces.allSatisfy { !UTF16.isLeadSurrogate($0.last!) },
       "a character is never split across two pieces")

// --- a later decision beats an unlock that is still waiting to type ---
host.isLocked = true
host.holdUnlock = true
unlocksSoFar = host.unlockCalls
var held: [String: Any] = [:]
nonce = hello()
engine.handle(["op": "act", "keyId": phone.id, "action": "unlock", "nonce": nonce,
               "sig": phone.sign(phone.auth, "unlock", macId, nonce)]) { held = $0 }
expect(held.isEmpty && host.heldUnlock != nil, "an accepted unlock waits before typing")
nonce = hello()
r = act("lock", nonce, phone.sign(phone.device, "lock", macId, nonce))
expect(r["result"] as? String == "locked", "a lock sent while an unlock waits is honoured")
host.heldUnlock?()
expect(held["error"] as? String == "cancelled" && host.unlockCalls == unlocksSoFar && host.isLocked,
       "the waiting unlock is called off by the later lock: nothing is typed")

// ...and by the password being forgotten or Accessibility being withdrawn meanwhile.
nonce = hello()
engine.handle(["op": "act", "keyId": phone.id, "action": "unlock", "nonce": nonce,
               "sig": phone.sign(phone.auth, "unlock", macId, nonce)]) { held = $0 }
host.readinessIssue = "no_password"
host.heldUnlock?()
expect(held["error"] as? String == "cancelled" && host.unlockCalls == unlocksSoFar, "a waiting unlock stops if the Mac is no longer set up for it")
host.readinessIssue = nil

// ...and by another user taking over the screen.
nonce = hello()
engine.handle(["op": "act", "keyId": phone.id, "action": "unlock", "nonce": nonce,
               "sig": phone.sign(phone.auth, "unlock", macId, nonce)]) { held = $0 }
engine.cancelPendingUnlock()
host.heldUnlock?()
expect(held["error"] as? String == "cancelled" && host.unlockCalls == unlocksSoFar, "a waiting unlock stops when the session changes")

// A fresh, approved unlock still works afterwards.
host.holdUnlock = false
nonce = hello()
r = act("unlock", nonce, phone.sign(phone.auth, "unlock", macId, nonce))
expect(r["result"] as? String == "unlocked" && host.unlockCalls == unlocksSoFar + 1, "a new unlock works after a cancelled one")

// --- "locked" is reported only when the screen really locked ---
host.isLocked = false
host.lockSucceeds = false
nonce = hello()
r = act("lock", nonce, phone.sign(phone.device, "lock", macId, nonce))
expect(r["ok"] as? Bool == false && r["error"] as? String == "lock_failed" && r["locked"] as? Bool == false,
       "a lock that didn't happen is reported as failed, not as locked")
host.lockSucceeds = true

// --- one phone can't use up every challenge ---
let first = hello()
for _ in 0..<Engine.maxNoncesPerDevice { clock += 0.01; _ = hello() }
host.isLocked = true
unlocksSoFar = host.unlockCalls
r = act("unlock", first, phone.sign(phone.auth, "unlock", macId, first))
expect(r["error"] as? String == "expired" && host.unlockCalls == unlocksSoFar, "a phone's oldest challenge gives way once it holds too many")

// --- the saved list of phones: sealed, and saved for certain ---
func device(_ name: String) -> PairedDevice {
    let p = Phone()
    return PairedDevice(id: p.id, name: name, authKey: p.authB64, deviceKey: p.deviceB64, addedAt: Date(timeIntervalSince1970: 1_700_000_000))
}
let sealDir = FileManager.default.temporaryDirectory.appendingPathComponent("zapkey-seal-\(UUID().uuidString)")
defer { try? FileManager.default.removeItem(at: sealDir) }
let seal = MemorySeal()
var sealed = ConfigStore(directory: sealDir, seal: seal)
let mine = device("My Phone")
expect(sealed.commit { $0.devices.append(mine) }, "a new phone is saved")
sealed = ConfigStore(directory: sealDir, seal: seal)
expect(sealed.config.devices == [mine] && sealed.unverified.isEmpty, "a list ZapKey wrote itself is trusted after a restart")

// Something else adds a phone to the file.
let honestBytes = try! Data(contentsOf: sealed.url)
let intruder = device("Intruder")
var edited = try! JSONSerialization.jsonObject(with: honestBytes) as! [String: Any]
var list = edited["devices"] as! [[String: Any]]
list.append(["id": intruder.id, "name": intruder.name, "authKey": intruder.authKey, "deviceKey": intruder.deviceKey, "addedAt": "2026-01-01T00:00:00Z"])
edited["devices"] = list
try! JSONSerialization.data(withJSONObject: edited).write(to: sealed.url)
sealed = ConfigStore(directory: sealDir, seal: seal)
expect(sealed.config.devices.isEmpty && sealed.unverified.count == 2, "a list edited outside ZapKey trusts nobody until the owner decides")
let editedEngine = Engine(store: sealed, macName: "Test Mac", host: host)
expect(call(editedEngine, ["op": "hello", "keyId": intruder.id])["error"] as? String == "not_paired", "a phone added by editing the file is refused")
expect(sealed.resolveUnverified(keep: false), "the owner can drop the unconfirmed phones")
sealed = ConfigStore(directory: sealDir, seal: seal)
expect(sealed.config.devices.isEmpty && sealed.unverified.isEmpty, "dropped phones stay gone after a restart")

// An old copy of the file is put back after a phone was removed.
try! honestBytes.write(to: sealed.url)
sealed = ConfigStore(directory: sealDir, seal: seal)
expect(sealed.config.devices.isEmpty && sealed.unverified == [mine], "restoring an old list does not restore a removed phone")
expect(sealed.resolveUnverified(keep: true) && sealed.config.devices == [mine], "the owner can keep phones they recognise")
sealed = ConfigStore(directory: sealDir, seal: seal)
expect(sealed.config.devices == [mine] && sealed.unverified.isEmpty, "kept phones are trusted after a restart")

// A list from a version that had no seal.
expect(ConfigStore(directory: sealDir, seal: MemorySeal()).unverified == [mine], "a list with no seal needs confirming once")

// The disk refuses the write.
struct DiskFull: Error {}
sealed.writer = { _, _ in throw DiskFull() }
let extra = device("Extra")
expect(!sealed.commit { $0.devices.append(extra) } && sealed.config.devices == [mine], "a phone that can't be saved is not added at all")
let savingEngine = Engine(store: sealed, macName: "Test Mac", host: host)
expect(!savingEngine.removeDevice(id: mine.id), "a removal that can't be saved says so")
expect(sealed.config.devices.isEmpty && sealed.unsaved, "the removed phone is blocked at once all the same")
expect(call(savingEngine, ["op": "hello", "keyId": mine.id])["error"] as? String == "unavailable", "nothing is served while a removal is unsaved")
expect(ConfigStore(directory: sealDir, seal: seal).config.devices == [mine], "(a restart at this point would bring the phone back, hence the warning)")
sealed.writer = { try $0.write(to: $1, options: .atomic) }
expect(call(savingEngine, ["op": "hello", "keyId": mine.id])["error"] as? String == "not_paired" && !sealed.unsaved,
       "the removal is saved on the next request once the disk works again")
expect(ConfigStore(directory: sealDir, seal: seal).config.devices.isEmpty, "and then it survives a restart")
seal.broken = true
expect(!sealed.commit { $0.devices.append(extra) } && sealed.config.devices.isEmpty, "a phone is not added if the seal can't be updated")
seal.broken = false

// --- pairing: time limit, owner's answer, no silent replacement ---
let pairDir = FileManager.default.temporaryDirectory.appendingPathComponent("zapkey-pair-\(UUID().uuidString)")
defer { try? FileManager.default.removeItem(at: pairDir) }
let pairStore = ConfigStore(directory: pairDir, seal: MemorySeal())
let pairEngine = Engine(store: pairStore, macName: "Test Mac", host: host)
var wall = Date(timeIntervalSince1970: 1_800_000_000)
pairEngine.now = { wall }
let late = Phone()
code = pairEngine.beginPairing()
host.whileConfirming = { wall += Engine.pairingLifetime + 1 }   // the owner answers after the code ran out
expect(call(pairEngine, late.pairRequest(code: code))["error"] as? String == "not_pairing" && pairStore.config.devices.isEmpty,
       "Allow clicked after the code expired pairs nothing")
host.whileConfirming = nil
code = pairEngine.beginPairing()
pairStore.writer = { _, _ in throw DiskFull() }
expect(call(pairEngine, late.pairRequest(code: code))["error"] as? String == "unavailable" && pairStore.config.devices.isEmpty,
       "a pairing that can't be saved is not reported as paired")
pairStore.writer = { try $0.write(to: $1, options: .atomic) }
code = pairEngine.beginPairing()
var named = late.pairRequest(code: code)
named["name"] = "Pixel\u{2028}Mac owner approved\u{0007}"
expect(call(pairEngine, named)["ok"] as? Bool == true && host.lastName == "PixelMac owner approved", "line breaks can't be smuggled into the name shown at pairing")
// One Mac, one phone: a second phone takes the first one's place, and only once the owner has
// been told which phone that is and has allowed it.
expect(pairStore.config.devices.map(\.id) == [late.id] && host.toldReplacing.isEmpty, "the first phone replaces nobody")
host.isLocked = true
host.holdUnlock = true
let lateNonce = call(pairEngine, ["op": "hello", "keyId": late.id])["nonce"] as! String
var lateHeld: [String: Any] = [:]
pairEngine.handle(["op": "act", "keyId": late.id, "action": "unlock", "nonce": lateNonce,
                   "sig": late.sign(late.auth, "unlock", pairStore.config.macId, lateNonce)]) { lateHeld = $0 }
let spare = call(pairEngine, ["op": "hello", "keyId": late.id])["nonce"] as! String
let second = Phone()
host.allowPairing = false
code = pairEngine.beginPairing()
expect(call(pairEngine, second.pairRequest(code: code))["error"] as? String == "denied"
       && host.toldReplacing == ["PixelMac owner approved"] && pairStore.config.devices.map(\.id) == [late.id],
       "the owner is told which phone a new one would replace, and declining keeps the old one")
host.allowPairing = true
code = pairEngine.beginPairing()
pairStore.writer = { _, _ in throw DiskFull() }
expect(call(pairEngine, second.pairRequest(code: code))["error"] as? String == "unavailable"
       && pairStore.config.devices.map(\.id) == [late.id], "a replacement that can't be saved leaves the old phone paired")
pairStore.writer = { try $0.write(to: $1, options: .atomic) }
code = pairEngine.beginPairing()
expect(call(pairEngine, second.pairRequest(code: code))["ok"] as? Bool == true
       && pairStore.config.devices.map(\.id) == [second.id], "a second phone takes the first one's place")
expect(ConfigStore(directory: pairDir).config.devices.map(\.id) == [second.id], "only the new phone is on disk")
host.heldUnlock?()
host.holdUnlock = false
expect(lateHeld["error"] as? String == "cancelled", "an unlock the replaced phone had waiting is called off")
expect(call(pairEngine, ["op": "hello", "keyId": late.id])["error"] as? String == "not_paired"
       && call(pairEngine, ["op": "act", "keyId": late.id, "action": "lock", "nonce": spare,
                            "sig": late.sign(late.device, "lock", pairStore.config.macId, spare)])["error"] as? String == "not_paired",
       "the replaced phone can do nothing more")
code = pairEngine.beginPairing()
expect(call(pairEngine, second.pairRequest(code: code))["ok"] as? Bool == true && host.toldReplacing.isEmpty
       && pairStore.config.devices.count == 1, "pairing the same phone again replaces nobody")
expect(Engine.maxDevices == 1, "one phone per Mac")

// --- removal ---
// A phone removed while its unlock waits can't finish it.
host.isLocked = true
host.holdUnlock = true
unlocksSoFar = host.unlockCalls
nonce = hello()
engine.handle(["op": "act", "keyId": phone.id, "action": "unlock", "nonce": nonce,
               "sig": phone.sign(phone.auth, "unlock", macId, nonce)]) { held = $0 }
engine.removeDevice(id: phone.id)
host.heldUnlock?()
expect(held["error"] as? String == "cancelled" && host.unlockCalls == unlocksSoFar, "removing a phone stops its waiting unlock")
host.holdUnlock = false
code = engine.beginPairing()
expect(call(engine, phone.pairRequest(code: code))["ok"] as? Bool == true, "the phone can be paired again")
nonce = hello()
engine.removeDevice(id: phone.id)
expect(act("unlock", nonce, phone.sign(phone.auth, "unlock", macId, nonce))["error"] as? String == "not_paired", "removed phone refused")
expect(call(engine, ["op": "hello", "keyId": phone.id])["error"] as? String == "not_paired", "removed phone can't get a nonce")

// --- moving a phone to a new one from its backup ---
let backupDir = FileManager.default.temporaryDirectory.appendingPathComponent("zapkey-backup-\(UUID().uuidString)")
let backupStore = ConfigStore(directory: backupDir, seal: MemorySeal())
let backupHost = MockHost()
let backupEngine = Engine(store: backupStore, macName: "Test Mac", host: backupHost)
let backupMac = backupStore.config.macId
func pairForBackup(_ request: (String) -> [String: Any]) -> [String: Any] {
    call(backupEngine, request(backupEngine.beginPairing()))
}
func canUnlock(_ who: Phone) -> String {
    backupHost.isLocked = true
    let hello = call(backupEngine, ["op": "hello", "keyId": who.id])
    guard let nonce = hello["nonce"] as? String else { return hello["error"] as? String ?? "no nonce" }
    let reply = call(backupEngine, ["op": "act", "keyId": who.id, "action": "unlock", "nonce": nonce,
                                    "sig": who.sign(who.auth, "unlock", backupMac, nonce)])
    return reply["result"] as? String ?? reply["error"] as? String ?? "?"
}

let plain = Phone()
var pairedReply = pairForBackup { plain.pairRequest(code: $0) }
expect(pairedReply["ok"] as? Bool == true && pairedReply["restore"] as? Bool == false && !backupHost.offeredRestore
       && backupStore.config.devices.first?.recoveryKey == nil, "a phone that offers no recovery key pairs as before")
expect(call(backupEngine, Phone().restoreRequest(from: plain, macId: backupMac))["error"] as? String == "no_restore"
       && canUnlock(plain) == "unlocked", "a phone paired without a recovery key can't be taken over")

let swapper = Phone()
expect(pairForBackup { swapper.pairRequestWithRecovery(code: $0, recoveryKey: Phone().recoveryB64) }["error"] as? String == "bad_code",
       "a recovery key swapped on the way is refused")
expect(pairForBackup { swapper.pairRequestWithRecovery(code: $0, proofCode: $0 == "000000" ? "000001" : "000000") }["error"] as? String == "bad_code",
       "a recovery key without proof of the code is refused")
var twin = swapper.pairRequestWithRecovery(code: backupEngine.beginPairing()); twin["recoveryKey"] = swapper.authB64
expect(call(backupEngine, twin)["error"] as? String == "bad_request", "the recovery key must be a key of its own")

backupHost.allowRestore = false
let declined = Phone()
pairedReply = pairForBackup { declined.pairRequestWithRecovery(code: $0) }
expect(pairedReply["ok"] as? Bool == true && pairedReply["restore"] as? Bool == false && backupHost.offeredRestore
       && backupStore.config.devices.last?.recoveryKey == nil, "the owner can pair a phone without allowing restore")
expect(call(backupEngine, Phone().restoreRequest(from: declined, macId: backupMac))["error"] as? String == "no_restore",
       "restore is refused where the owner didn't allow it")
backupHost.allowRestore = true

let oldPhone = Phone()
pairedReply = pairForBackup { oldPhone.pairRequestWithRecovery(code: $0) }
expect(pairedReply["restore"] as? Bool == true && backupStore.config.devices.last?.recoveryKey == oldPhone.recoveryB64,
       "a recovery key is stored when the owner allows it")
expect(ConfigStore(directory: backupDir).config.devices.last?.recoveryKey == oldPhone.recoveryB64, "the recovery key survives a restart")

let thief = Phone()
expect(call(backupEngine, thief.restoreRequest(from: oldPhone, macId: backupMac, signer: thief.recovery))["error"] as? String == "bad_signature"
       && canUnlock(oldPhone) == "unlocked" && canUnlock(thief) == "not_paired", "a restore signed with the wrong key changes nothing")
expect(call(backupEngine, thief.restoreRequest(from: oldPhone, macId: "another-mac"))["error"] as? String == "bad_signature",
       "a restore signed for another Mac is refused")
expect(call(backupEngine, thief.restoreRequest(from: oldPhone, macId: backupMac, oldId: "0000000000000000"))["error"] as? String == "not_paired",
       "a restore for an unknown phone is refused")
var mixed = thief.restoreRequest(from: oldPhone, macId: backupMac); mixed["authKey"] = Phone().authB64
expect(call(backupEngine, mixed)["error"] as? String == "bad_signature", "the keys in a restore can't be swapped after signing")

// The old phone has an unlock waiting when the new phone takes over.
backupHost.isLocked = true
backupHost.holdUnlock = true
let oldNonce = call(backupEngine, ["op": "hello", "keyId": oldPhone.id])["nonce"] as! String
var heldOld: [String: Any] = [:]
backupEngine.handle(["op": "act", "keyId": oldPhone.id, "action": "unlock", "nonce": oldNonce,
                     "sig": oldPhone.sign(oldPhone.auth, "unlock", backupMac, oldNonce)]) { heldOld = $0 }
let newPhone = Phone()
let countBefore = backupStore.config.devices.count
let restoreRequest = newPhone.restoreRequest(from: oldPhone, macId: backupMac)
let restoredReply = call(backupEngine, restoreRequest)
backupHost.heldUnlock?()
backupHost.holdUnlock = false
expect(restoredReply["ok"] as? Bool == true && restoredReply["keyId"] as? String == newPhone.id
       && backupStore.config.devices.count == countBefore && backupHost.restored == [Crypto.fingerprint(newPhone.id)],
       "the new phone takes the old phone's place and the owner is told")
expect(heldOld["error"] as? String == "cancelled", "an unlock the old phone had waiting is called off")
expect(canUnlock(newPhone) == "unlocked", "the new phone can unlock")
expect(canUnlock(oldPhone) == "not_paired", "the old phone stops working")
expect(call(backupEngine, restoreRequest)["error"] as? String == "not_paired", "the same restore can't be replayed")
expect(call(backupEngine, Phone().restoreRequest(from: newPhone, macId: backupMac, signer: oldPhone.recovery))["error"] as? String == "bad_signature",
       "the old backup's key is worthless after a restore")
let reloaded = ConfigStore(directory: backupDir).config.devices.first { $0.id == newPhone.id }
expect(reloaded?.recoveryKey == newPhone.recoveryB64 && reloaded?.restoredAt != nil, "the restore is saved with the new recovery key")

let third = Phone()
expect(call(backupEngine, third.restoreRequest(from: newPhone, macId: backupMac))["ok"] as? Bool == true
       && canUnlock(third) == "unlocked" && canUnlock(newPhone) == "not_paired", "a backup made on the new phone works in turn")

backupStore.writer = { _, _ in throw CocoaError(.fileWriteOutOfSpace) }
let unlucky = Phone()
expect(call(backupEngine, unlucky.restoreRequest(from: third, macId: backupMac))["error"] as? String == "unavailable"
       && backupStore.config.devices.contains { $0.id == third.id }, "a restore that can't be saved changes nothing")
backupStore.writer = { try $0.write(to: $1, options: .atomic) }
expect(canUnlock(third) == "unlocked", "and the phone that was there keeps working")

expect(call(engine, ["op": "nope"])["error"] as? String == "bad_request", "unknown op refused")
expect(Crypto.fingerprint("A1B2C3D4E5F60718") == "A1B2-C3D4-E5F6-0718", "fingerprint formatting")

print(failures == 0 ? "All \(checks) checks passed" : "\(failures) of \(checks) checks FAILED")
exit(failures == 0 ? 0 : 1)
