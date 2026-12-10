// Strumento SOLO per i test (non entra nell'app). Non mostra mai finestre di autenticazione.
import CryptoKit
import Foundation
import LocalAuthentication

func out(_ object: [String: Any]) {
    print(String(data: try! JSONSerialization.data(withJSONObject: object), encoding: .utf8)!)
}

func silent() -> LAContext {
    let context = LAContext()
    context.interactionNotAllowed = true
    return context
}

@main
enum SigTool {
    static func main() throws {
        let args = CommandLine.arguments
        switch args[1] {
        case "message":  // op details nonce expires
            out(["message": approvalMessage(op: args[2], details: args[3], nonce: args[4],
                                            expires: Int(args[5])!).base64EncodedString()])
        case "software", "enclave-nopresence", "enclave-presence":  // base64 del messaggio
            let message = Data(base64Encoded: args[2])!
            if args[1] == "software" {
                let key = P256.Signing.PrivateKey()
                out(["pem": key.publicKey.pemRepresentation,
                     "signature": try key.signature(for: message).derRepresentation.base64EncodedString()])
                return
            }
            let key = try SecureEnclave.P256.Signing.PrivateKey(
                accessControl: accessControl(userPresence: args[1] == "enclave-presence"))
            do {
                let signature = try sign(message, blob: key.dataRepresentation, context: silent())
                out(["pem": key.publicKey.pemRepresentation, "signature": signature.base64EncodedString()])
            } catch {
                let e = error as NSError
                out(["pem": key.publicKey.pemRepresentation, "error": "\(e.domain) \(e.code)"])
            }
        default:
            exit(2)
        }
    }
}
