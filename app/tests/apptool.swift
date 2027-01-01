// Solo per i test: il codice dell'app (messaggi firmati, schermata, client) contro il servizio di
// prova, con chiavi software da file. Non entra nell'app: build-app.sh compila solo Sources/.
import AppKit
import CryptoKit
import Foundation
@preconcurrency import LocalAuthentication

private final class MockKeyStore: KeyStore {
    let kind = "mock"
    let failPublicDER: Bool
    let failDelete: Bool

    init(failPublicDER: Bool = false, failDelete: Bool = false) {
        self.failPublicDER = failPublicDER
        self.failDelete = failDelete
    }

    func publicDER(_ role: KeyRole) throws -> Data {
        if failPublicDER { throw KeyFailure(text: "chiave bloccata") }
        return Data([0x01, 0x02, 0x03])
    }

    func sign(_ role: KeyRole, _ message: Data, context: LAContext) throws -> Data {
        Data()
    }

    func deleteAll() throws {
        if failDelete { throw KeyFailure(text: "eliminazione fallita") }
    }
}

private func priorityName(_ priority: NSAccessibilityPriorityLevel) -> String {
    switch priority {
    case .high: return "high"
    case .medium: return "medium"
    case .low: return "low"
    @unknown default: return "raw(\(priority.rawValue))"
    }
}

private func key(_ path: String) throws -> P256.Signing.PrivateKey {
    try P256.Signing.PrivateKey(pemRepresentation: String(contentsOfFile: path, encoding: .utf8))
}

private func json(_ screen: Screen) throws -> Any {
    try JSONSerialization.jsonObject(with: JSONEncoder().encode(screen))
}

@main
enum AppTool {
    /// apptool SOCKET UID CHIAVE_APPROVAZIONE CHIAVE_CANALE COMANDO [ARGOMENTI]
    static func main() async {
        var output: [String: Any]
        do { output = try await run(Array(CommandLine.arguments.dropFirst())) } catch {
            output = ["error": error.localizedDescription]
        }
        print(String(decoding: try! JSONSerialization.data(withJSONObject: output), as: UTF8.self))
    }

    private static func run(_ argv: [String]) async throws -> [String: Any] {
        if argv[0] == "login-url" { return ["ok": loginURL(argv[1]) != nil] }
        if argv[0] == "mail-screen" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            let op = payload["op"] as? String ?? ""
            let requester = payload["requester"] as? String ?? "bot-a"
            let details: String
            if let raw = payload["details"] as? String {
                details = raw
            } else {
                let data = try JSONSerialization.data(withJSONObject: payload["details"] ?? [:])
                details = String(decoding: data, as: UTF8.self)
            }
            let screen = try mailScreen(op: op, requester: requester, details: details)
            return ["screen": try json(screen)]
        }
        if argv[0] == "error-desc" {
            let code = argv.count > 1 ? argv[1] : nil
            let msg = argv.count > 2 ? argv[2] : nil
            let err = ServiceError(code: code, message: msg)
            return ["code": err.code ?? "", "description": err.localizedDescription]
        }
        if argv[0] == "poll-unchanged" {
            let poisoned: [[String: Any]] = [
                [
                    "nonce": "n", "op": "INVALID", "requester": "BAD!", "details": "not-json", "expires": 1,
                ]
            ]
            let r1 = try PollResult(["version": 7, "unchanged": true, "pending": poisoned])
            let r2 = try PollResult(["version": 7, "pending": poisoned], since: 7)
            let r3 = try PollResult(["version": 8, "pending": [], "modes": ["create_draft": "ask"]], since: 7)
            guard case .unchanged(let v1) = r1, case .unchanged(let v2) = r2, case .state(let s3) = r3 else {
                throw ServiceError(message: "poll-result-mismatch")
            }
            return ["unchanged_flag": v1, "same_version": v2, "bumped_version": s3.version]
        }
        if argv[0] == "rows" {
            let accounts = AccountList([
                "accounts": [
                    [
                        "name": "pec\u{200D}1", "type": "pec", "address": "a@b.test",
                        "status": "ready", "managed": true,
                    ]
                ]
            ])
            let history = HistoryPage([
                "entries": [
                    [
                        "id": 42, "ts": 1_700_000_000, "requester": "bot\u{200D}a",
                        "tool": "create_draft", "account": "pec\u{200D}1", "outcome": "ok",
                    ]
                ]
            ])
            guard let acc = accounts.accounts.first, let row = history.rows.first else {
                throw ServiceError(message: "rows-empty")
            }
            return [
                "account_id": acc.id, "account_display": acc.displayName, "account_summary": acc.summary,
                "history_id": row.id, "history_summary": row.summary,
            ]
        }
        if argv[0] == "a11y-tool-label" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            return ["label": toolPickerAccessibilityLabel(payload["label"] as? String ?? "")]
        }
        if argv[0] == "a11y-reconnect-label" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            return [
                "label": reconnectButtonAccessibilityLabel(
                    accountName: payload["name"] as? String,
                    address: payload["address"] as? String)
            ]
        }
        if argv[0] == "a11y-scroll-label" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            return ["label": scrollContainerAccessibilityLabel(payload["label"] as? String ?? "")]
        }
        if argv[0] == "a11y-disconnect-label" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            return [
                "label": disconnectButtonAccessibilityLabel(
                    accountName: payload["name"] as? String,
                    address: payload["address"] as? String)
            ]
        }
        if argv[0] == "a11y-account-result" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            return ["announcement": accountResultAnnouncement(payload["results"] as? [String])]
        }
        if argv[0] == "a11y-metadata-value" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            let values = payload["values"] as? [String] ?? []
            let sanitized = payload["sanitized"] as? Bool ?? false
            return ["text": metadataFieldRowValueText(values, sanitized: sanitized)]
        }
        if argv[0] == "a11y-announce" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            let items = payload["items"] as? [String] ?? []
            let sanitized = payload["sanitized"] as? Bool ?? false
            let resetBeforeEach = payload["reset_before_each"] as? Bool ?? false
            let posted: [String] = await MainActor.run {
                var captured: [String] = []
                let announcer = VoiceOverAnnouncer { text, _ in
                    captured.append(text)
                }
                for item in items {
                    if resetBeforeEach {
                        announcer.reset()
                    }
                    announcer.announce(item, sanitized: sanitized)
                }
                return captured
            }
            return ["announced": posted]
        }
        if argv[0] == "oauth-expired-notices" {
            // Stati del servizio in sequenza, come li riceve l'app: l'avviso dopo ciascuno.
            let replies = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [[String: Any]]
            var previous: ServiceState?
            var notice = ""
            var notices: [String] = []
            for reply in replies {
                let fresh = try ServiceState(reply)
                notice = oauthExpiredNotice(previous: previous, fresh: fresh, current: notice)
                previous = fresh
                notices.append(notice)
            }
            return ["notices": notices]
        }
        if argv[0] == "a11y-oauth-warning" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            let remaining = payload["remaining"] as? Int ?? 45
            guard let flow = OAuthFlowStatus(payload) else {
                throw ServiceError(code: "invalid-oauth-flow")
            }
            let text = oauthExpiryWarningAnnouncement(flow: flow, remainingSeconds: remaining)
            let posted: [String] = await MainActor.run {
                var captured: [String] = []
                let announcer = VoiceOverAnnouncer { announcement, _ in
                    captured.append(announcement)
                }
                announcer.announce(text, priority: .high, sanitized: true)
                announcer.announce(text, priority: .high, sanitized: true)
                return captured
            }
            return [
                "flow_id": flow.flowID,
                "provider": flow.provider,
                "name": flow.name,
                "address": flow.address,
                "countdown": oauthCountdownText(remainingSeconds: remaining),
                "announcement": text,
                "announced": posted,
            ]
        }
        if argv[0] == "a11y-announce-force" {
            let (results, events) = await runAnnouncerForceTest()
            return ["results": results, "events": events]
        }
        if argv[0] == "a11y-model" {
            let events = try await runModelA11y(argv[1])
            return ["events": events]
        }
        if argv[0] == "a11y-labeled-input" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            let label = payload["label"] as? String ?? ""
            let isRequired = payload["is_required"] as? Bool ?? false
            let hint = payload["hint"] as? String
            let error = payload["error"] as? String
            return [
                "display_label": labeledInputDisplayLabel(label, isRequired: isRequired),
                "a11y_label": labeledInputAccessibilityLabel(label, isRequired: isRequired),
                "a11y_hint": labeledInputAccessibilityHint(hint: hint, error: error),
                "error_message": labeledInputErrorMessage(error) ?? NSNull(),
            ]
        }
        if argv[0] == "validate-provider" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            let res = validateProviderForm(
                clientID: payload["client_id"] as? String ?? "",
                clientSecret: payload["client_secret"] as? String ?? "",
                needsSecret: payload["needs_secret"] as? Bool ?? false,
                configured: payload["configured"] as? Bool ?? false,
                replace: payload["replace"] as? Bool ?? false
            )
            return [
                "valid": res.isValid,
                "field_errors": res.fieldErrors,
                "first_invalid": res.firstInvalidField ?? NSNull(),
                "announcement": formValidationAnnouncement(form: .provider, fieldErrors: res.fieldErrors),
            ]
        }
        if argv[0] == "validate-oauth" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            let res = validateOAuthForm(
                provider: payload["provider"] as? String ?? "google",
                name: payload["name"] as? String ?? "",
                address: payload["address"] as? String ?? "",
                msTenantMode: payload["ms_tenant_mode"] as? String ?? "consumers",
                msCustomTenant: payload["ms_custom_tenant"] as? String ?? ""
            )
            return [
                "valid": res.isValid,
                "field_errors": res.fieldErrors,
                "first_invalid": res.firstInvalidField ?? NSNull(),
                "announcement": formValidationAnnouncement(form: .oauth, fieldErrors: res.fieldErrors),
            ]
        }
        if argv[0] == "validate-pec" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            let res = validatePECForm(
                name: payload["name"] as? String ?? "",
                address: payload["address"] as? String ?? "",
                host: payload["host"] as? String ?? "",
                folder: payload["folder"] as? String ?? "",
                password: payload["password"] as? String ?? ""
            )
            return [
                "valid": res.isValid,
                "field_errors": res.fieldErrors,
                "first_invalid": res.firstInvalidField ?? NSNull(),
                "announcement": formValidationAnnouncement(form: .pec, fieldErrors: res.fieldErrors),
            ]
        }
        if argv[0] == "account-outcome" {
            let payload = try JSONSerialization.jsonObject(with: Data(argv[1].utf8)) as! [String: Any]
            let outcome = AccountOutcome(payload)
            return [
                "ok": outcome.ok,
                "messages": outcome.messages,
                "field_errors": outcome.fieldErrors,
                "auth_url": outcome.authURL ?? NSNull(),
            ]
        }
        let approval = try key(argv[2]), channel = try key(argv[3])
        let api = Api(
            server: Server(socket: argv[0], uid: uid_t(argv[1])!),
            channelSign: { try channel.signature(for: $0).derRepresentation },
            approvalSign: { message, _ in try approval.signature(for: message).derRepresentation })
        let rest = Array(argv.dropFirst(5))
        func state() async throws -> ServiceState {
            let reply = try await api.channel("app_status")
            return try ServiceState(reply)
        }
        func item(_ nonce: String) async throws -> PendingItem {
            guard let found = try await state().pending.first(where: { $0.nonce == nonce }) else {
                throw ServiceError(message: "non in attesa")
            }
            return found
        }
        switch argv[4] {
        case "state":
            let now = try await state()
            return [
                "version": now.version, "modes": now.modes, "approved": now.approved.map(\.nonce),
                "expired": now.expired.map { [$0.nonce, $0.approved ? "approvata" : "in attesa"] },
                "oauth_flows": now.oauthFlows.map { flow -> [String: Any] in
                    [
                        "flow_id": flow.flowID, "provider": flow.provider, "name": flow.name,
                        "address": flow.address, "expires_epoch": flow.expiresEpoch,
                        "extensions_remaining": flow.extensionsRemaining,
                    ]
                },
                "pending": try now.pending.map { item -> [String: Any] in
                    [
                        "nonce": item.nonce, "expires": item.expires, "extensions_left": item.extensionsLeft,
                        "problem": item.problem ?? "",
                        "screen": try item.screen.map(json) ?? NSNull(),
                    ]
                },
            ]
        case "poll":
            let since = Int(rest[0])!
            let reply = try await api.channel("app_events", ["since": since], seconds: 45)
            let polled = try PollResult(reply, since: since)
            switch polled {
            case .unchanged(let version):
                return ["unchanged": true, "version": version]
            case .state(let fresh):
                return ["unchanged": false, "version": fresh.version, "pending_count": fresh.pending.count]
            }
        case "approve":
            let target = try await item(rest[0])
            try await api.approve(target)
        case "deny": try await api.channel("app_deny", ["nonce": rest[0]])
        case "extend": return try await api.channel("app_extend", ["nonce": rest[0]])
        case "mode": try await api.admin("app_set_mode", ["tool": rest[0], "mode": rest[1]], reason: "prova")
        case "mode-outcome":
            let reply = try await api.admin("app_set_mode", ["tool": rest[0], "mode": rest[1]], reason: "prova")
            let applied = (reply["modes"] as? [String: Any])?[rest[0]] as? String
            let outcome = modeOutcome(rest[0], chosen: rest[1], applied: applied)
            return ["text": outcome.text, "warning": outcome.severity == .warning]
        case "oauth-extend": return try await api.channel("app_oauth_extend", ["flow_id": rest[0]])
        case "admin":
            let args = try JSONSerialization.jsonObject(with: Data(rest[1].utf8)) as! [String: Any]
            return try await api.admin(rest[0], args, reason: "prova")
        case "channel": return try await api.channel(rest[0])
        default: throw ServiceError(message: "comando sconosciuto")
        }
        return [:]
    }

    @MainActor
    private static func runAnnouncerForceTest() -> ([Bool], [[String: String]]) {
        var events: [[String: String]] = []
        let announcer = VoiceOverAnnouncer { text, priority in
            events.append(["text": text, "priority": priorityName(priority)])
        }
        let r1 = announcer.announce("Copiato.", priority: .medium)
        let r2 = announcer.announce("Copiato.", priority: .medium)
        let r3 = announcer.announce("Copiato.", priority: .medium, force: true)
        let r4 = announcer.announce("   ", priority: .high, force: true)
        let r5 = announcer.announce("Copiato.", priority: .low)
        return ([r1, r2, r3, r4, r5], events)
    }

    @MainActor
    private static func runModelA11y(_ scenario: String) async throws -> [[String: String]] {
        var events: [[String: String]] = []
        let announcer = VoiceOverAnnouncer { text, priority in
            events.append(["text": text, "priority": priorityName(priority)])
        }

        func makeState(
            version: Int,
            pending: [[String: Any]] = [],
            expired: [[String: Any]] = [],
            accountResult: [String] = []
        ) throws -> ServiceState {
            var reply: [String: Any] = [
                "version": version,
                "pending": pending,
                "expired": expired,
                "modes": ["create_draft": "ask"],
            ]
            if !accountResult.isEmpty {
                reply["last_account_result"] = ["messages": accountResult]
            }
            return try ServiceState(reply)
        }

        let validDetails = "{\"context\":{},\"params\":{}}"

        switch scenario {
        case "pending_single_readable":
            let model = Model(autoStart: false, keys: MockKeyStore(), announcer: announcer)
            let state = try makeState(
                version: 1,
                pending: [
                    [
                        "nonce": "n1", "op": "list_accounts", "requester": "bot-a",
                        "details": validDetails, "expires": 1_800_000_000,
                    ]
                ])
            model.apply(state)
            return events

        case "pending_single_unreadable":
            let model = Model(autoStart: false, keys: MockKeyStore(), announcer: announcer)
            let state = try makeState(
                version: 1,
                pending: [
                    [
                        "nonce": "n-bad", "op": "create_draft", "requester": "bot\u{202E}bad",
                        "details": "not-json", "expires": 1_800_000_000,
                    ]
                ])
            model.apply(state)
            return events

        case "pending_burst_and_clear":
            let model = Model(autoStart: false, keys: MockKeyStore(), announcer: announcer)
            let p1: [String: Any] = [
                "nonce": "n1", "op": "list_accounts", "requester": "bot-a",
                "details": validDetails, "expires": 1_800_000_000,
            ]
            let p2: [String: Any] = [
                "nonce": "n2", "op": "list_accounts", "requester": "bot-b",
                "details": validDetails, "expires": 1_800_000_000,
            ]
            model.apply(try makeState(version: 1, pending: [p1, p2]))
            model.apply(try makeState(version: 2, pending: [p1, p2]))
            model.apply(try makeState(version: 3, pending: []))
            model.apply(try makeState(version: 4, pending: []))
            return events

        case "expired":
            let model = Model(autoStart: false, keys: MockKeyStore(), announcer: announcer)
            let expApproved: [String: Any] = [
                "nonce": "e1", "op": "create_draft", "requester": "bot-a",
                "expires": 1_800_000_000, "approved": true,
            ]
            let expUnanswered: [String: Any] = [
                "nonce": "e2", "op": "read_message", "requester": "bot-b",
                "expires": 1_800_000_001, "approved": false,
            ]
            let expBurst1: [String: Any] = [
                "nonce": "e3", "op": "list_accounts", "requester": "bot-c",
                "expires": 1_800_000_002, "approved": false,
            ]
            let expBurst2: [String: Any] = [
                "nonce": "e4", "op": "list_folders", "requester": "bot-d",
                "expires": 1_800_000_003, "approved": false,
            ]
            model.apply(try makeState(version: 1, expired: [expApproved]))
            model.apply(try makeState(version: 2, expired: [expApproved, expUnanswered]))
            model.apply(try makeState(version: 3, expired: [expApproved, expUnanswered, expBurst1, expBurst2]))
            return events

        case "connection_polling":
            let model = Model(autoStart: false, keys: MockKeyStore(), announcer: announcer)
            model.registerCommand = "sudo register-key.sh a b"
            let unregistered = ServiceError(code: "APPROVAL_UNAVAILABLE")
            let unavailable = ServiceError(code: "SERVICE_UNAVAILABLE")
            model.handleListenError(unregistered)
            model.handleListenError(unregistered)
            model.copyRegisterCommand()
            model.handleListenError(unregistered)
            model.handleListenError(unavailable)
            model.handleListenError(unavailable)
            model.apply(try makeState(version: 1))
            return events

        case "copy_register_command":
            let model = Model(autoStart: false, keys: MockKeyStore(), announcer: announcer)
            model.registerCommand = "sudo register-key.sh a b"
            model.copyRegisterCommand()
            model.copyRegisterCommand()
            return events

        case "startup_errors":
            let modelKeyFail = Model(autoStart: false, keys: MockKeyStore(failPublicDER: true), announcer: announcer)
            modelKeyFail.start()
            let modelNoService = Model(
                autoStart: false,
                keys: MockKeyStore(failPublicDER: false),
                announcer: announcer,
                serverProvider: { nil }
            )
            modelNoService.start()
            return events

        case "action_failure_and_delete":
            let dummyApi = Api(
                server: Server(socket: "/nonexistent.sock", uid: 0),
                channelSign: { _ in Data() },
                approvalSign: { _, _ in Data() }
            )
            let model = Model(autoStart: false, keys: MockKeyStore(), announcer: announcer, api: dummyApi)
            await model.performRun({ (_: Api) async throws -> Void in
                throw ServiceError(message: "permesso negato")
            })
            model.deleteKeys()
            return events

        case "account_result":
            let model = Model(autoStart: false, keys: MockKeyStore(), announcer: announcer)
            model.apply(try makeState(version: 1, accountResult: ["Casella collegata."]))
            model.apply(try makeState(version: 2, accountResult: ["Casella collegata."]))
            model.apply(try makeState(version: 3, accountResult: ["Esito\u{202E}ok"]))
            return events

        default:
            throw ServiceError(message: "scenario sconosciuto")
        }
    }
}
