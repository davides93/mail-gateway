// Strumento SOLO per i test (non entra nell'app). Non mostra mai finestre di autenticazione.
import CryptoKit
import Foundation
import LocalAuthentication

func out(_ object: [String: Any]) {
    print(String(data: try! JSONSerialization.data(withJSONObject: object), encoding: .utf8)!)
}

@main
enum SigTool {
    static func main() throws {
        let args = Array(CommandLine.arguments.dropFirst())
        switch args[0] {
        case "message":  // requester op details nonce expires
            out(["message": approvalMessage(requester: args[1], op: args[2], details: args[3], nonce: args[4],
                                            expires: Int(args[5])!).base64EncodedString(),
                 "app": appMessage(action: "list", nonce: "-", ts: 5, salt: args[4]).base64EncodedString()])
        case "screen":  // op requester details
            do {
                let shown = try screen(op: args[1], requester: args[2], details: args[3])
                out(["screen": try JSONSerialization.jsonObject(with: JSONEncoder().encode(shown))])
            } catch {
                out(["refused": error.localizedDescription])
            }
        case "visible":
            out(["visible": visible(args[1]), "multiline": visible(args[1], multiline: true)])
        case "peer":  // socket uid
            do {
                out(["result": try call(Server(socket: args[1], uid: uid_t(args[2])!), ["op": "ping"])])
            } catch {
                out(["error": error.localizedDescription])
            }
        case "software", "enclave-nopresence", "enclave-biometry":  // base64 del messaggio
            let message = Data(base64Encoded: args[1])!
            if args[0] == "software" {
                let key = P256.Signing.PrivateKey()
                out(["pem": key.publicKey.pemRepresentation,
                     "signature": try key.signature(for: message).derRepresentation.base64EncodedString()])
                return
            }
            let key = try SecureEnclave.P256.Signing.PrivateKey(
                accessControl: accessControl(args[0] == "enclave-biometry" ? .approval : .channel))
            let context = LAContext()
            context.interactionNotAllowed = true
            do {
                let signature = try SecureEnclave.P256.Signing.PrivateKey(
                    dataRepresentation: key.dataRepresentation, authenticationContext: context)
                    .signature(for: message).derRepresentation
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
