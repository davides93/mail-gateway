// Solo per i test: il codice dell'app (messaggi firmati, schermata, client) contro il servizio di
// prova, con chiavi software da file. Non entra nell'app: build-app.sh compila solo Sources/.
import CryptoKit
import Foundation

private func key(_ path: String) throws -> P256.Signing.PrivateKey {
    try P256.Signing.PrivateKey(pemRepresentation: String(contentsOfFile: path, encoding: .utf8))
}

private func json(_ screen: Screen) throws -> Any {
    try JSONSerialization.jsonObject(with: JSONEncoder().encode(screen))
}

@main
enum AppTool {
    /// apptool SOCKET UID CHIAVE_APPROVAZIONE CHIAVE_CANALE COMANDO [ARGOMENTI]
    static func main() {
        var output: [String: Any]
        do { output = try run(Array(CommandLine.arguments.dropFirst())) }
        catch { output = ["error": error.localizedDescription] }
        print(String(decoding: try! JSONSerialization.data(withJSONObject: output), as: UTF8.self))
    }

    private static func run(_ argv: [String]) throws -> [String: Any] {
        if argv[0] == "login-url" { return ["ok": loginURL(argv[1]) != nil] }
        if argv[0] == "error-desc" {
            let code = argv.count > 1 ? argv[1] : nil
            let msg = argv.count > 2 ? argv[2] : nil
            let err = ServiceError(code: code, message: msg)
            return ["code": err.code ?? "", "description": err.localizedDescription]
        }
        if argv[0] == "a11y-tool-label" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            return ["label": toolPickerAccessibilityLabel(payload["label"] as? String ?? "")]
        }
        if argv[0] == "a11y-disconnect-label" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            return ["label": disconnectButtonAccessibilityLabel(
                accountName: payload["name"] as? String,
                address: payload["address"] as? String)]
        }
        if argv[0] == "a11y-account-result" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            return ["announcement": accountResultAnnouncement(payload["results"] as? [String])]
        }
        if argv[0] == "a11y-announce" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            let items = payload["items"] as? [String] ?? []
            let sanitized = payload["sanitized"] as? Bool ?? false
            let posted: [String] = MainActor.assumeIsolated {
                var captured: [String] = []
                let announcer = VoiceOverAnnouncer { text, _ in
                    captured.append(text)
                }
                for item in items {
                    announcer.announce(item, sanitized: sanitized)
                }
                return captured
            }
            return ["announced": posted]
        }
        let approval = try key(argv[2]), channel = try key(argv[3])
        let api = Api(server: Server(socket: argv[0], uid: uid_t(argv[1])!),
                      channelSign: { try channel.signature(for: $0).derRepresentation },
                      approvalSign: { message, _ in try approval.signature(for: message).derRepresentation })
        let rest = Array(argv.dropFirst(5))
        func state() throws -> ServiceState { try ServiceState(api.channel("app_status")) }
        func item(_ nonce: String) throws -> PendingItem {
            guard let found = try state().pending.first(where: { $0.nonce == nonce }) else {
                throw ServiceError(message: "non in attesa")
            }
            return found
        }
        switch argv[4] {
        case "state":
            let now = try state()
            return ["modes": now.modes, "approved": now.approved.map(\.nonce),
                    "expired": now.expired.map { [$0.nonce, $0.approved ? "approvata" : "in attesa"] },
                    "pending": try now.pending.map { item -> [String: Any] in
                        ["nonce": item.nonce, "problem": item.problem ?? "",
                         "screen": try item.screen.map(json) ?? NSNull()]
                    }]
        case "approve": try api.approve(item(rest[0]))
        case "deny": try api.channel("app_deny", ["nonce": rest[0]])
        case "mode": try api.admin("app_set_mode", ["tool": rest[0], "mode": rest[1]], reason: "prova")
        case "admin":
            let args = try JSONSerialization.jsonObject(with: Data(rest[1].utf8)) as! [String: Any]
            return try api.admin(rest[0], args, reason: "prova")
        case "channel": return try api.channel(rest[0])
        default: throw ServiceError(message: "comando sconosciuto")
        }
        return [:]
    }
}
