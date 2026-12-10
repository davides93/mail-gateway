import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Messaggio firmato: deve coincidere byte per byte con `signed_message` di gate.py.
/// L'app firma l'hash dei byte che MOSTRA, non un blob preparato da altri.
func approvalMessage(op: String, details: String, nonce: String, expires: Int) -> Data {
    let hash = SHA256.hash(data: Data(details.utf8)).map { String(format: "%02x", $0) }.joined()
    return Data("mailgw-approval-v1\n\(op)\n\(hash)\n\(nonce)\n\(expires)\n".utf8)
}

func accessControl(userPresence: Bool) throws -> SecAccessControl {
    var error: Unmanaged<CFError>?
    let flags: SecAccessControlCreateFlags = userPresence ? [.privateKeyUsage, .userPresence] : [.privateKeyUsage]
    guard let control = SecAccessControlCreateWithFlags(
        nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error) else {
        throw error!.takeRetainedValue() as Error
    }
    return control
}

/// `blob` è il riferimento opaco alla chiave nel Secure Enclave, usabile solo su questo Mac.
/// Un LAContext nuovo a ogni firma: nessuna autorizzazione riutilizzata.
func sign(_ message: Data, blob: Data, context: LAContext) throws -> Data {
    let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context)
    return try key.signature(for: message).derRepresentation
}
