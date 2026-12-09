// Protocol.swift — message formats shared with the Mac app (see mac/Sources/Core.swift).

import CryptoKit
import Foundation

enum Proto {
    static let serviceType = "_zapkey._tcp"
    static let defaultPort: UInt16 = 47600

    /// 16 hex characters identifying this phone's key pair: SHA-256(authKey || deviceKey), first 8 bytes.
    static func keyId(authKey: Data, deviceKey: Data) -> String {
        SHA256.hash(data: authKey + deviceKey).prefix(8).map { String(format: "%02X", $0) }.joined()
    }

    /// "A1B2C3D4E5F60718" -> "A1B2-C3D4-E5F6-0718"
    static func fingerprint(_ keyId: String) -> String {
        stride(from: 0, to: keyId.count, by: 4).map { offset -> String in
            let start = keyId.index(keyId.startIndex, offsetBy: offset)
            let end = keyId.index(start, offsetBy: min(4, keyId.count - offset))
            return String(keyId[start..<end])
        }.joined(separator: "-")
    }

    static func actMessage(action: String, macId: String, nonce: String) -> Data {
        Data("zapkey-v1|\(action)|\(macId)|\(nonce)".utf8)
    }

    static func profileMessage(macId: String, nonce: String, oneTimeKey: String) -> Data {
        Data("zapkey-v1|profile|\(macId)|\(nonce)|\(oneTimeKey)".utf8)
    }

    static func pairProof(code: String, authKey: String, deviceKey: String) -> String {
        hmac(code: code, message: "zapkey-pair-v1|\(authKey)|\(deviceKey)").base64EncodedString()
    }

    /// Checks the Mac's proof that it knew the pairing code.
    static func pairOkValid(code: String, macId: String, keyId: String, proof: String) -> Bool {
        guard let mac = Data(base64Encoded: proof) else { return false }
        return HMAC<SHA256>.isValidAuthenticationCode(
            mac, authenticating: Data("zapkey-pair-ok-v1|\(macId)|\(keyId)".utf8),
            using: SymmetricKey(data: Data(code.utf8)))
    }

    private static func hmac(code: String, message: String) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: SymmetricKey(data: Data(code.utf8))))
    }

    /// Opens the Mac's encrypted profile: ECDH with our one-time key, HKDF-SHA256 (salt = the nonce),
    /// then AES-256-GCM. The sealed data is 12-byte nonce || ciphertext || tag.
    static func openProfile(sealed: String, macKey: String, ours: P256.KeyAgreement.PrivateKey, salt: String) throws -> Data {
        guard let sealedData = Data(base64Encoded: sealed), let macKeyData = Data(base64Encoded: macKey) else {
            throw MacError.badReply
        }
        let peer = try P256.KeyAgreement.PublicKey(derRepresentation: macKeyData)
        let secret = try ours.sharedSecretFromKeyAgreement(with: peer)
        let key = secret.hkdfDerivedSymmetricKey(
            using: SHA256.self, salt: Data(salt.utf8), sharedInfo: Data("zapkey-profile-v1".utf8), outputByteCount: 32)
        return try AES.GCM.open(AES.GCM.SealedBox(combined: sealedData), using: key)
    }
}
