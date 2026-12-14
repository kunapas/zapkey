// MacSession.swift — the conversations this phone has with the Mac. No UI in here.

import CryptoKit
import Foundation

struct Pairing: Codable, Equatable {
    var keyId: String
    var macId: String
    var macName: String
    var endpoint: MacEndpoint
}

/// What the Mac tells a paired phone about itself, so the app can look like it.
struct MacProfile {
    var hash = ""
    var userName = ""
    var macName = ""
    /// Already masked by the Mac: only the last 6 characters are real.
    var serial = ""
    var chip = ""
    var memory = ""
    /// The Mac's hardware addresses, for the wake signal sent when it is asleep.
    var wake: [String] = []
    var wallpaper: Data?
    var avatar: Data?
}

struct PairingFailure: Error {
    let message: String
}

struct MacSession {
    let pairing: Pairing

    private func call(_ request: [String: Any], timeout: TimeInterval) async throws -> [String: Any] {
        var request = request
        request["keyId"] = pairing.keyId
        return try await MacClient.send(request, to: pairing.endpoint, timeout: timeout)
    }

    /// Cheap "are you there, are you locked" check, used for polling.
    func status() async throws -> [String: Any] {
        try await call(["op": "status"], timeout: 3)
    }

    /// Same, plus a single-use challenge (`nonce`) for the next signed request.
    func hello() async throws -> [String: Any] {
        try await call(["op": "hello"], timeout: 6)
    }

    func act(_ action: String, nonce: String, signature: Data) async throws -> [String: Any] {
        try await call(["op": "act", "action": action, "nonce": nonce, "sig": signature.base64EncodedString()],
                       timeout: 20)
    }

    /// Fetches and decrypts the Mac's profile. Nil if the Mac refuses.
    func fetchProfile() async throws -> MacProfile? {
        let hello = try await hello()
        // Only for the Mac this device was paired with, signed with the identity stored then.
        let macId = pairing.macId
        guard hello["ok"] as? Bool == true, let nonce = hello["nonce"] as? String,
              hello["macId"] as? String == macId else { return nil }
        let oneTime = P256.KeyAgreement.PrivateKey()
        let oneTimeB64 = oneTime.publicKey.derRepresentation.base64EncodedString()
        let signature = try KeyStore.signDevice(Proto.profileMessage(macId: macId, nonce: nonce, oneTimeKey: oneTimeB64))
        let reply = try await call(
            ["op": "profile", "nonce": nonce, "ephKey": oneTimeB64, "sig": signature.base64EncodedString()], timeout: 15)
        guard reply["ok"] as? Bool == true, let sealed = reply["data"] as? String,
              let macKey = reply["macKey"] as? String else { return nil }
        let plain = try Proto.openProfile(sealed: sealed, macKey: macKey, ours: oneTime, salt: nonce)
        guard let fields = (try? JSONSerialization.jsonObject(with: plain)) as? [String: Any] else {
            throw MacError.badReply
        }
        func text(_ key: String) -> String { fields[key] as? String ?? "" }
        func image(_ key: String) -> Data? { (fields[key] as? String).flatMap { Data(base64Encoded: $0) } }
        return MacProfile(
            hash: reply["hash"] as? String ?? "", userName: text("userName"), macName: text("macName"),
            serial: text("serial"), chip: text("chip"), memory: text("memory"),
            wake: fields["wake"] as? [String] ?? [],
            wallpaper: image("wallpaper"), avatar: image("avatar"))
    }

    /// Creates this phone's keys and registers them with the Mac. `onFingerprint` is called with the
    /// key fingerprint to show while the Mac waits for its owner to click Allow.
    static func pair(endpoint: MacEndpoint, code: String, deviceName: String,
                     onFingerprint: @escaping @Sendable (String) -> Void) async throws -> Pairing {
        let keys: (auth: Data, device: Data)
        do { keys = try KeyStore.generate() } catch {
            throw PairingFailure(message: "Couldn't create keys on this device.")
        }
        let authKey = keys.auth.base64EncodedString(), deviceKey = keys.device.base64EncodedString()
        let keyId = Proto.keyId(authKey: keys.auth, deviceKey: keys.device)
        onFingerprint(Proto.fingerprint(keyId))

        let reply: [String: Any]
        do {
            // Long timeout: the Mac holds the connection while its owner confirms.
            reply = try await MacClient.send(
                ["op": "pair", "name": deviceName, "authKey": authKey, "deviceKey": deviceKey,
                 "proof": Proto.pairProof(code: code, authKey: authKey, deviceKey: deviceKey)],
                to: endpoint, timeout: 120)
        } catch {
            KeyStore.delete()
            throw PairingFailure(message: "Couldn't connect to the Mac. Check that both are on the same Wi-Fi and ZapKey is running on the Mac.")
        }
        guard reply["ok"] as? Bool == true else {
            KeyStore.delete()
            switch reply["error"] as? String {
            case "bad_code": throw PairingFailure(message: "That code doesn't match the one on your Mac.")
            case "not_pairing": throw PairingFailure(message: "The Mac isn't in pairing mode. On the Mac: ZapKey menu > Pair a Phone…")
            case "denied": throw PairingFailure(message: "Pairing was declined on the Mac.")
            case "busy": throw PairingFailure(message: "The Mac is busy with another pairing request.")
            default: throw PairingFailure(message: "The Mac refused: \(reply["error"] as? String ?? "unknown")")
            }
        }
        guard let macId = reply["macId"] as? String,
              Proto.pairOkValid(code: code, macId: macId, keyId: keyId, proof: reply["proof"] as? String ?? "") else {
            KeyStore.delete()
            throw PairingFailure(message: "The reply didn't come from the Mac showing that code. Nothing was saved.")
        }
        return Pairing(keyId: keyId, macId: macId, macName: reply["macName"] as? String ?? "Mac", endpoint: endpoint)
    }
}
