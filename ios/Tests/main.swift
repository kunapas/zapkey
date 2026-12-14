// End-to-end test of the iOS app's core (Protocol, MacConnection, KeyStore, MacSession) against the
// Mac app's real protocol engine and TCP server, over real sockets, in one process on macOS.
//
//   ios/test.sh
//
// The Mac itself is mocked (nothing is locked or unlocked) and keys are kept in memory.

import CryptoKit
import Foundation

final class MemoryStorage: KeyBlobStorage {
    var items: [String: Data] = [:]
    func load(_ name: String) -> Data? { items[name] }
    func save(_ data: Data, as name: String) -> Bool { items[name] = data; return true }
    func delete(_ name: String) { items[name] = nil }
}

final class MockMac: EngineHost {
    var isLocked = true
    var isAsleep = false
    var readinessIssue: String?
    var profile: (hash: String, payload: Data)? = {
        let fields: [String: Any] = [
            "userName": "Test User", "macName": "Test Mac", "serial": "••••ABC123", "chip": "Apple M5 Pro",
            "memory": "48 GB", "wallpaper": Data([0xFF, 0xD8, 1, 2, 3]).base64EncodedString(),
        ]
        return ("cafe0123cafe0123", try! JSONSerialization.data(withJSONObject: fields))
    }()
    var allowPairing = true
    var shownFingerprint = ""
    var unlocks = 0, locks = 0, wakes = 0
    func performWake() { wakes += 1 }

    func performUnlock(stillWanted: @escaping () -> Bool, completion: @escaping (Bool, String) -> Void) {
        guard stillWanted() else { completion(false, "cancelled"); return }
        unlocks += 1; isLocked = false; completion(true, "unlocked")
    }
    func performLock(completion: @escaping (Bool) -> Void) { locks += 1; isLocked = true; completion(true) }
    func confirmPairing(name: String, fingerprint: String, offersRestore: Bool, replacing: [String], completion: @escaping (Bool, Bool) -> Void) {
        shownFingerprint = fingerprint
        completion(allowPairing, false)
    }
    func phoneRestored(name: String, fingerprint: String) {}
    func pairingEnded(device: PairedDevice?, reason: String) {}
    func log(_ message: String) {}
}

var failures = 0, checks = 0
@MainActor func expect(_ condition: Bool, _ what: String, line: Int = #line) {
    checks += 1
    if !condition { failures += 1; print("FAIL (line \(line)): \(what)") }
}

let port: UInt16 = 47633
let directory = FileManager.default.temporaryDirectory.appendingPathComponent("zapkey-ios-tests-\(UUID().uuidString)")
let store = ConfigStore(directory: directory)
let mac = MockMac()
let engine = Engine(store: store, macName: "Test Mac", host: mac)
let server = try Server(port: port, serviceName: "ZapKey iOS Test") { request, _, reply in engine.handle(request, reply: reply) }
let endpoint = MacEndpoint.host(name: "127.0.0.1", port: port)

// Software keys held in memory; the biometric step is a no-op here.
KeyStore.storage = MemoryStorage()
KeyStore.useSecureEnclave = false
KeyStore.softwareAuthorize = { _ in }

@MainActor func runTests() async {
    // --- pairing ---
    do {
        _ = try await MacSession.pair(endpoint: endpoint, code: "000000", deviceName: "Test iPhone") { _ in }
        expect(false, "pairing must fail when the Mac isn't in pairing mode")
    } catch let failure as PairingFailure {
        expect(failure.message.contains("pairing mode"), "not-pairing is explained")
    } catch { expect(false, "unexpected error") }

    var code = engine.beginPairing()
    do {
        _ = try await MacSession.pair(endpoint: endpoint, code: code == "111111" ? "222222" : "111111", deviceName: "Test iPhone") { _ in }
        expect(false, "wrong code must fail")
    } catch let failure as PairingFailure {
        expect(failure.message.contains("doesn't match"), "wrong code is explained")
    } catch { expect(false, "unexpected error") }
    expect(store.config.devices.isEmpty && KeyStore.storage.load("auth") == nil, "failed pairing leaves nothing behind")

    code = engine.beginPairing()
    final class Box: @unchecked Sendable { var value = "" }
    let shown = Box()
    var pairing: Pairing?
    do {
        pairing = try await MacSession.pair(endpoint: endpoint, code: code, deviceName: "Test iPhone") { shown.value = $0 }
    } catch { expect(false, "pairing with the right code failed: \(error)") }
    guard let pairing else { return }
    expect(store.config.devices.first?.id == pairing.keyId, "the Mac stored this device")
    expect(store.config.devices.first?.name == "Test iPhone", "device name arrives")
    expect(!shown.value.isEmpty && shown.value == mac.shownFingerprint, "both sides show the same fingerprint")
    expect(pairing.macId == store.config.macId && pairing.macName == "Test Mac", "pairing records the Mac")

    let session = MacSession(pairing: pairing)

    // --- status ---
    var reply = (try? await session.status()) ?? [:]
    expect(reply["ok"] as? Bool == true && reply["locked"] as? Bool == true, "status: reachable and locked")
    expect(reply["profile"] as? String == "cafe0123cafe0123", "status carries the profile hash")

    // --- unlock ---
    var hello = (try? await session.hello()) ?? [:]
    var nonce = hello["nonce"] as? String ?? ""
    var signature = (try? await KeyStore.signUnlock(Proto.actMessage(action: "unlock", macId: pairing.macId, nonce: nonce), reason: "test")) ?? Data()
    reply = (try? await session.act("unlock", nonce: nonce, signature: signature)) ?? [:]
    expect(reply["result"] as? String == "unlocked" && mac.unlocks == 1, "unlock signature accepted by the Mac")
    reply = (try? await session.act("unlock", nonce: nonce, signature: signature)) ?? [:]
    expect(reply["error"] as? String == "expired", "replay refused")

    mac.isLocked = true
    hello = (try? await session.hello()) ?? [:]
    nonce = hello["nonce"] as? String ?? ""
    signature = (try? KeyStore.signDevice(Proto.actMessage(action: "unlock", macId: pairing.macId, nonce: nonce))) ?? Data()
    reply = (try? await session.act("unlock", nonce: nonce, signature: signature)) ?? [:]
    expect(reply["error"] as? String == "bad_signature" && mac.unlocks == 1, "the no-prompt key cannot unlock")

    // --- lock ---
    mac.isLocked = false
    hello = (try? await session.hello()) ?? [:]
    nonce = hello["nonce"] as? String ?? ""
    signature = (try? KeyStore.signDevice(Proto.actMessage(action: "lock", macId: pairing.macId, nonce: nonce))) ?? Data()
    reply = (try? await session.act("lock", nonce: nonce, signature: signature)) ?? [:]
    expect(reply["result"] as? String == "locked" && mac.locks == 1, "lock signature accepted by the Mac")

    // --- wake ---
    hello = (try? await session.hello()) ?? [:]
    nonce = hello["nonce"] as? String ?? ""
    signature = (try? KeyStore.signDevice(Proto.actMessage(action: "wake", macId: pairing.macId, nonce: nonce))) ?? Data()
    reply = (try? await session.act("wake", nonce: nonce, signature: signature)) ?? [:]
    expect(reply["result"] as? String == "awake" && mac.wakes == 1 && mac.unlocks == 1, "wake request accepted, nothing unlocked")
    let magic = Waker.packet(for: "02:1a:2b:3c:4d:5e")
    expect(magic?.count == 102 && magic?.prefix(6) == Data(repeating: 0xFF, count: 6)
           && magic?.suffix(6) == Data([0x02, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]), "wake signal has the standard layout")
    expect(Waker.packet(for: "not-an-address") == nil && Waker.packet(for: "02:1a:2b:3c:4d") == nil, "bad hardware addresses are refused")
    expect(MacClient.lastAddress?.isEmpty == false, "the Mac's last address is remembered for the wake signal")

    // --- profile ---
    let profile = try? await session.fetchProfile()
    expect(profile?.userName == "Test User" && profile?.macName == "Test Mac", "profile decrypts: names")
    expect(profile?.serial == "••••ABC123" && profile?.chip == "Apple M5 Pro" && profile?.memory == "48 GB", "profile decrypts: serial, chip, memory")
    expect(profile?.wallpaper == Data([0xFF, 0xD8, 1, 2, 3]) && profile?.avatar == nil, "profile decrypts: images")
    expect(profile?.hash == "cafe0123cafe0123", "profile hash matches status")

    // --- cancelled biometric prompt -> nothing is sent ---
    KeyStore.softwareAuthorize = { _ in throw KeyError.cancelled }
    do {
        _ = try await KeyStore.signUnlock(Data("x".utf8), reason: "test")
        expect(false, "a cancelled prompt must not produce a signature")
    } catch KeyError.cancelled { expect(true, "cancel surfaces as cancelled") } catch { expect(false, "wrong error for cancel") }
    KeyStore.softwareAuthorize = { _ in }

    // --- removed on the Mac ---
    engine.removeDevice(id: pairing.keyId)
    reply = (try? await session.status()) ?? [:]
    expect(reply["error"] as? String == "not_paired", "a removed device is told so")

    // --- unreachable Mac fails fast instead of hanging ---
    let started = Date()
    let dead = MacSession(pairing: Pairing(keyId: pairing.keyId, macId: "x", macName: "x", endpoint: .host(name: "127.0.0.1", port: 9)))
    do { _ = try await dead.status(); expect(false, "status to a dead port must fail") } catch { expect(error is MacError, "dead port -> MacError") }
    expect(Date().timeIntervalSince(started) < 4, "unreachable is reported within the timeout")

    // --- unpaired keys are gone after delete ---
    KeyStore.delete()
    do { _ = try KeyStore.signDevice(Data("x".utf8)); expect(false, "deleted key must not sign") } catch { expect(true, "deleted key cannot sign") }

    // --- Secure Enclave key formats (the path real iPhones use), when this Mac allows it ---
    if SecureEnclave.isAvailable {
        do {
            var cfError: Unmanaged<CFError>?
            let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage], &cfError)!
            let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
            let restored = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: key.dataRepresentation)
            let sig = try restored.signature(for: Data("hello".utf8)).derRepresentation.base64EncodedString()
            expect(Crypto.verify(publicKeyB64: key.publicKey.derRepresentation.base64EncodedString(), message: "hello", signatureB64: sig),
                   "Secure Enclave signature verifies with the Mac's verifier")
            print("Secure Enclave: key created, restored from its handle, signature verified by the Mac code")
        } catch {
            print("Secure Enclave check skipped (not usable from a command-line tool here): \(error)")
        }
    } else {
        print("Secure Enclave check skipped (not available)")
    }
}

server.start(onReady: {
    Task { @MainActor in
        await runTests()
        try? FileManager.default.removeItem(at: directory)
        print(failures == 0 ? "All \(checks) iOS-core checks passed" : "\(failures) of \(checks) checks FAILED")
        exit(failures == 0 ? 0 : 1)
    }
}, onFailure: { message in
    print("Test server failed to start: \(message)")
    exit(2)
})
RunLoop.main.run()
