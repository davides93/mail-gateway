import CryptoKit
import Foundation

private func hex(_ data: some Sequence<UInt8>) -> String { data.map { String(format: "%02x", $0) }.joined() }

/// Messaggio firmato: deve coincidere byte per byte con `signed_message` di gate.py.
/// L'app firma l'hash dei byte che MOSTRA, non un blob preparato da altri.
func approvalMessage(requester: String, op: String, details: String, nonce: String, expires: Int) -> Data {
    let digest = hex(SHA256.hash(data: Data(details.utf8)))
    return Data("mailgw-approval-v2\n\(requester)\n\(op)\n\(digest)\n\(nonce)\n\(expires)\n".utf8)
}

/// Deve coincidere con `app_message` di gate.py (elenco e rifiuto).
func appMessage(action: String, nonce: String, ts: Int, salt: String) -> Data {
    Data("mailgw-app-v1\n\(action)\n\(nonce)\n\(ts)\n\(salt)\n".utf8)
}

/// Impronta mostrata nella finestra e richiesta da register-key.
func fingerprint(approval: Data, channel: Data) -> String { hex(SHA256.hash(data: approval + channel)) }
