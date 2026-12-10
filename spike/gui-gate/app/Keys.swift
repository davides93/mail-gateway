import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Due chiavi nel Secure Enclave: `approval` chiede il Touch ID a ogni firma; `channel` è silenziosa
/// e serve solo a elencare e rifiutare (il servizio non risponde a chi non la possiede).
enum KeyRole: String { case approval, channel }

struct KeyFailure: LocalizedError {
    let text: String
    var errorDescription: String? { text }
}

func accessControl(_ role: KeyRole) throws -> SecAccessControl {
    var error: Unmanaged<CFError>?
    // .biometryCurrentSet: niente password; aggiungere o togliere un'impronta invalida la chiave.
    let flags: SecAccessControlCreateFlags = role == .approval
        ? [.privateKeyUsage, .biometryCurrentSet] : [.privateKeyUsage]
    guard let control = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error) else {
        throw error!.takeRetainedValue() as Error
    }
    return control
}

protocol KeyStore: Sendable {
    var kind: String { get }
    /// DER SubjectPublicKeyInfo; crea la chiave se non esiste.
    func publicDER(_ role: KeyRole) throws -> Data
    func sign(_ role: KeyRole, _ message: Data, context: LAContext) throws -> Data
    func deleteAll() throws
}

#if DEMO
/// Demo: chiavi effimere, il riferimento resta solo in memoria. Nessun entitlement necessario.
final class DemoKeys: KeyStore, @unchecked Sendable {
    let kind = "DEMO: chiavi effimere, spariscono alla chiusura"
    private var blobs: [KeyRole: Data] = [:]

    private func blob(_ role: KeyRole) throws -> Data {
        if let blob = blobs[role] { return blob }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl(role))
        blobs[role] = key.dataRepresentation
        return key.dataRepresentation
    }

    func publicDER(_ role: KeyRole) throws -> Data {
        try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob(role)).publicKey.derRepresentation
    }

    func sign(_ role: KeyRole, _ message: Data, context: LAContext) throws -> Data {
        try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob(role), authenticationContext: context)
            .signature(for: message).derRepresentation
    }

    func deleteAll() { blobs = [:] }
}
#else
/// Prodotto: chiavi permanenti nel portachiavi data-protection, in un access group che solo un'app
/// con quell'entitlement (e il suo provisioning profile) può leggere. Nessun file, nessun ripiego.
final class KeychainKeys: KeyStore {
    let kind = "chiavi permanenti nel portachiavi riservato all'app"

    private func group() throws -> String {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "MailGWAccessGroup") as? String else {
            throw KeyFailure(text: "App costruita senza provisioning profile: la chiave riservata non è disponibile.")
        }
        return group
    }

    private func query(_ role: KeyRole) throws -> [CFString: Any] {
        [kSecClass: kSecClassKey,
         kSecAttrKeyClass: kSecAttrKeyClassPrivate,
         kSecAttrApplicationTag: Data("it.mailgw.spike.\(role.rawValue)".utf8),
         kSecAttrAccessGroup: try group(),
         kSecUseDataProtectionKeychain: true]
    }

    private func find(_ role: KeyRole, context: LAContext?) throws -> SecKey? {
        var query = try query(role)
        query[kSecReturnRef] = true
        if let context { query[kSecUseAuthenticationContext] = context }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let result else { throw KeyFailure(text: "portachiavi: errore \(status)") }
        return (result as! SecKey)
    }

    private func create(_ role: KeyRole) throws -> SecKey {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits: 256,
            kSecAttrTokenID: kSecAttrTokenIDSecureEnclave,
            kSecUseDataProtectionKeychain: true,
            kSecPrivateKeyAttrs: [
                kSecAttrIsPermanent: true,
                kSecAttrApplicationTag: Data("it.mailgw.spike.\(role.rawValue)".utf8),
                kSecAttrAccessGroup: try group(),
                kSecAttrAccessControl: try accessControl(role),
            ] as [CFString: Any],
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        return key
    }

    func publicDER(_ role: KeyRole) throws -> Data {
        let key = try find(role, context: nil) ?? create(role)
        var error: Unmanaged<CFError>?
        guard let publicKey = SecKeyCopyPublicKey(key),
              let raw = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw KeyFailure(text: "chiave pubblica non leggibile")
        }
        return try P256.Signing.PublicKey(x963Representation: raw).derRepresentation
    }

    func sign(_ role: KeyRole, _ message: Data, context: LAContext) throws -> Data {
        guard let key = try find(role, context: context) else { throw KeyFailure(text: "chiave assente") }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            key, .ecdsaSignatureMessageX962SHA256, message as CFData, &error) else {
            throw error!.takeRetainedValue() as Error
        }
        return signature as Data
    }

    func deleteAll() throws {
        for role in [KeyRole.approval, .channel] {
            let status = SecItemDelete(try query(role) as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw KeyFailure(text: "portachiavi: errore \(status)")
            }
        }
    }
}
#endif
