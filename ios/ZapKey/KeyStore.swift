// KeyStore.swift — the phone's two P-256 keys.
//
//   auth   — lives in the Secure Enclave and signs only after Face ID / Touch ID succeeds.
//            Adding or removing a face or fingerprint invalidates it. Used to unlock the Mac.
//   device — lives in the Secure Enclave and signs without a prompt. Used to lock the Mac.
//
// Neither private key can leave the Secure Enclave; what is stored in the Keychain is an opaque
// handle that only this device's Secure Enclave can use.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Where the key handles are kept. The app uses the Keychain; tests use memory.
protocol KeyBlobStorage {
    func load(_ name: String) -> Data?
    func save(_ data: Data, as name: String) -> Bool
    func delete(_ name: String)
}

struct KeychainStorage: KeyBlobStorage {
    private func query(_ name: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "com.zapkey.ios.keys",
         kSecAttrAccount as String: name]
    }

    func load(_ name: String) -> Data? {
        var q = query(name)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }

    func save(_ data: Data, as name: String) -> Bool {
        SecItemDelete(query(name) as CFDictionary)
        var q = query(name)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        return SecItemAdd(q as CFDictionary, nil) == errSecSuccess
    }

    func delete(_ name: String) {
        SecItemDelete(query(name) as CFDictionary)
    }
}

enum KeyError: Error {
    /// No usable key: never paired, or the key was invalidated because biometrics changed.
    case missing
    /// The person cancelled the Face ID / Touch ID prompt.
    case cancelled
    /// Face ID / Touch ID isn't set up on this device.
    case biometryUnavailable
    case failed(String)
}

enum KeyStore {
    static var storage: KeyBlobStorage = KeychainStorage()

    /// The Simulator has no Secure Enclave, so there the keys are ordinary software keys and the
    /// biometric check is a separate step. Real iPhones always take the Secure Enclave path.
    static var useSecureEnclave = SecureEnclave.isAvailable

    /// Software-key mode only: confirms the person with Face ID / Touch ID before an unlock signature.
    static var softwareAuthorize: (_ reason: String) async throws -> Void = { reason in
        let context = LAContext()
        do {
            try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        } catch let error as LAError where error.code == .userCancel || error.code == .appCancel || error.code == .systemCancel {
            throw KeyError.cancelled
        } catch {
            throw KeyError.failed(error.localizedDescription)
        }
    }

    static var biometryAvailable: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    /// "Face ID", "Touch ID" or "Optic ID", whichever this device has.
    static var biometryName: String {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch context.biometryType {
        case .touchID: return "Touch ID"
        case .opticID: return "Optic ID"
        default: return "Face ID"
        }
    }

    private static let authName = "auth"
    private static let deviceName = "device"

    /// Creates a fresh pair of keys and returns their public halves (X.509 DER).
    static func generate() throws -> (auth: Data, device: Data) {
        delete()
        let auth: Data, device: Data, authBlob: Data, deviceBlob: Data
        if useSecureEnclave {
            let authKey = try SecureEnclave.P256.Signing.PrivateKey(
                accessControl: try accessControl([.privateKeyUsage, .biometryCurrentSet]))
            let deviceKey = try SecureEnclave.P256.Signing.PrivateKey(
                accessControl: try accessControl([.privateKeyUsage]))
            (auth, authBlob) = (authKey.publicKey.derRepresentation, authKey.dataRepresentation)
            (device, deviceBlob) = (deviceKey.publicKey.derRepresentation, deviceKey.dataRepresentation)
        } else {
            let authKey = P256.Signing.PrivateKey(), deviceKey = P256.Signing.PrivateKey()
            (auth, authBlob) = (authKey.publicKey.derRepresentation, authKey.rawRepresentation)
            (device, deviceBlob) = (deviceKey.publicKey.derRepresentation, deviceKey.rawRepresentation)
        }
        guard storage.save(authBlob, as: authName), storage.save(deviceBlob, as: deviceName) else {
            delete()
            throw KeyError.failed("Couldn't save the keys.")
        }
        return (auth, device)
    }

    static func delete() {
        storage.delete(authName)
        storage.delete(deviceName)
    }

    private static func accessControl(_ flags: SecAccessControlCreateFlags) throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error) else {
            throw KeyError.failed("Couldn't set up key protection.")
        }
        return control
    }

    /// Signs with the device key (no prompt). Returns an ASN.1 DER signature.
    static func signDevice(_ message: Data) throws -> Data {
        guard let blob = storage.load(deviceName) else { throw KeyError.missing }
        do {
            if useSecureEnclave {
                return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
                    .signature(for: message).derRepresentation
            }
            return try P256.Signing.PrivateKey(rawRepresentation: blob).signature(for: message).derRepresentation
        } catch {
            throw KeyError.missing
        }
    }

    /// Shows Face ID / Touch ID and, if it succeeds, signs with the auth key.
    static func signUnlock(_ message: Data, reason: String) async throws -> Data {
        guard let blob = storage.load(authName) else { throw KeyError.missing }
        guard biometryAvailable || !useSecureEnclave else { throw KeyError.biometryUnavailable }

        if !useSecureEnclave {
            try await softwareAuthorize(reason)
            guard let key = try? P256.Signing.PrivateKey(rawRepresentation: blob) else { throw KeyError.missing }
            return try key.signature(for: message).derRepresentation
        }

        // The Secure Enclave shows the biometric prompt itself and blocks until it is answered,
        // so do this off the main thread.
        return try await Task.detached(priority: .userInitiated) {
            let context = LAContext()
            context.localizedReason = reason
            do {
                let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context)
                return try key.signature(for: message).derRepresentation
            } catch let error as LAError where error.code == .userCancel || error.code == .appCancel || error.code == .systemCancel {
                throw KeyError.cancelled
            } catch let error as LAError {
                throw KeyError.failed(error.localizedDescription)
            } catch {
                // Typically: biometrics were changed, so the Secure Enclave refuses the key for good.
                throw KeyError.missing
            }
        }.value
    }
}
