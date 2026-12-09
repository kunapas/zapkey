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

    func performUnlock(completion: @escaping (Bool, String) -> Void) {
        unlockCalls += 1
        if unlockSucceeds { isLocked = false; completion(true, "unlocked") } else { completion(false, "unlock_failed") }
    }
    func performLock() -> Bool { lockCalls += 1; isLocked = true; return true }
    func confirmPairing(name: String, fingerprint: String, completion: @escaping (Bool) -> Void) {
        lastFingerprint = fingerprint
        completion(allowPairing)
    }
    func pairingEnded(device: PairedDevice?, reason: String) {}
    func log(_ message: String) {}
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

// --- removal ---
nonce = hello()
engine.removeDevice(id: phone.id)
expect(act("unlock", nonce, phone.sign(phone.auth, "unlock", macId, nonce))["error"] as? String == "not_paired", "removed phone refused")
expect(call(engine, ["op": "hello", "keyId": phone.id])["error"] as? String == "not_paired", "removed phone can't get a nonce")

expect(call(engine, ["op": "nope"])["error"] as? String == "bad_request", "unknown op refused")
expect(Crypto.fingerprint("A1B2C3D4E5F60718") == "A1B2-C3D4-E5F6-0718", "fingerprint formatting")

print(failures == 0 ? "All \(checks) checks passed" : "\(failures) of \(checks) checks FAILED")
exit(failures == 0 ? 0 : 1)
