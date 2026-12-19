import CryptoKit
import Foundation

private func hex(_ data: some Sequence<UInt8>) -> String { data.map { String(format: "%02x", $0) }.joined() }

/// I tre messaggi firmati: devono coincidere byte per byte con gate.py (CONTRACT.md §9-10).
/// L'app firma l'hash dei byte che MOSTRA o che invia, non un blob preparato da altri.
func approvalMessage(requester: String, op: String, details: String, nonce: String, expires: Int) -> Data {
    Data(
        "mailgw-approval-v2\n\(requester)\n\(op)\n\(hex(SHA256.hash(data: Data(details.utf8))))\n\(nonce)\n\(expires)\n"
            .utf8)
}

func channelMessage(op: String, args: Data, ts: Int, salt: String) -> Data {
    Data("mailgw-app-v1\n\(op)\n\(hex(SHA256.hash(data: args)))\n\(ts)\n\(salt)\n".utf8)
}

func adminMessage(op: String, args: Data, challenge: String) -> Data {
    Data("mailgw-admin-v1\n\(op)\n\(hex(SHA256.hash(data: args)))\n\(challenge)\n".utf8)
}

/// Impronta mostrata nella finestra e richiesta da register-key.
func fingerprint(approval: Data, channel: Data) -> String { hex(SHA256.hash(data: approval + channel)) }

func randomSalt() -> String {
    var generator = SystemRandomNumberGenerator()
    return hex((0..<16).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
}
