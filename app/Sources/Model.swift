@preconcurrency import LocalAuthentication
import Observation
import SwiftUI

/// Il servizio installato. Nessun argomento o variabile d'ambiente può indicarne un altro.
func installedServer() -> Server? {
    guard let service = getpwnam("_mailgw") else { return nil }
    return Server(socket: "/var/db/mailgw-run/mailgw.sock", uid: service.pointee.pw_uid)
}

let toolNames = [
    ("list_accounts", "Elenco caselle"), ("list_folders", "Elenco cartelle"),
    ("search_messages", "Cerca messaggi"), ("read_message", "Leggi messaggio"),
    ("read_messages", "Leggi più messaggi"),
    ("list_attachments", "Elenco allegati"), ("save_attachment", "Salva allegato"),
    ("create_draft", "Crea bozza"),
]
let modeNames = [("off", "Spento"), ("free", "Libero"), ("ask", "Chiedi")]
/// L'operazione `fetch_attachment` è lo strumento `save_attachment`.
func toolName(_ id: String) -> String {
    toolNames.first { $0.0 == (id == "fetch_attachment" ? "save_attachment" : id) }?.1 ?? visible(id)
}

private func quoted(_ text: String) -> String { "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'" }

enum AppTab: Hashable {
    case requests, tools, accounts, history, key
}

enum ConnectionProblem: Equatable {
    case unregisteredKey
    case serviceUnavailable
}

/// Avviso «accesso scaduto» dopo un nuovo stato del servizio; "" = nessun avviso.
func oauthExpiredNotice(previous: ServiceState?, fresh: ServiceState, current: String) -> String {
    let freshFlowIDs = Set(fresh.oauthFlows.map(\.flowID))
    let disappeared = (previous?.oauthFlows ?? []).filter { !freshFlowIDs.contains($0.flowID) }
    if !disappeared.isEmpty {
        // Un flusso sparisce anche al ritorno dal browser: la scadenza la dichiara il servizio.
        let expired = disappeared.filter { fresh.expiredOAuthFlows.contains($0.flowID) }
        guard !expired.isEmpty else { return "" }
        let names = expired.map { $0.name.isEmpty ? $0.address : $0.name }.joined(separator: ", ")
        return "L'accesso OAuth per \(names) è scaduto prima del completamento nel browser. "
            + "Riavvia il collegamento dalla scheda Caselle."
    }
    return fresh.oauthFlows.isEmpty ? current : ""
}

@MainActor
@Observable
final class Model {
    var status = "Avvio…"
    var activeTab: AppTab = .requests
    var connectionProblem: ConnectionProblem?
    var state: ServiceState?
    var selected: String?
    var message = ""            // esito dell'ultima azione
    var busy = false
    var accounts: [AccountItem] = []
    var providers: [(name: String, configured: Bool, needsSecret: Bool)] = []
    var pecHosts: [String] = []
    var draftFolders: [String] = []
    var history: [HistoryRow] = []
    var fingerprintText = ""
    var registerCommand = ""
    var oauthNow = Date()
    var expiredOAuthMessage = ""
    var oauthFlows: [OAuthFlowStatus] { state?.oauthFlows ?? [] }
    @ObservationIgnored private var historyEnd: Int?
    private let keys: KeyStore = KeychainKeys()
    @ObservationIgnored private var api: Api?
    @ObservationIgnored private var listenTask: Task<Void, Never>?
    @ObservationIgnored private var accountsTask: Task<Void, Never>?
    @ObservationIgnored private var accountsGeneration = 0
    @ObservationIgnored private var historyTask: Task<Void, Never>?
    @ObservationIgnored private var historyGeneration = 0
    @ObservationIgnored private var oauthTimerTask: Task<Void, Never>?
    @ObservationIgnored private var warnedOAuthCycles: Set<String> = []

    func start() async {
        guard listenTask == nil else { return }
        if api == nil {
            do {
                let approval = try keys.publicDER(.approval), channel = try keys.publicDER(.channel)
                fingerprintText = fingerprint(approval: approval, channel: channel)
                registerCommand = "/usr/bin/sudo " + quoted("/Library/Application Support/mailgw/app/register-key.sh")
                    + " \(approval.base64EncodedString()) \(channel.base64EncodedString())"
            } catch {
                status = "Chiavi non disponibili: \(error.localizedDescription)"
                return
            }
            guard let server = installedServer() else { status = "Servizio non installato su questo Mac."; return }
            let keys = keys
            api = Api(
                server: server,
                channelSign: { try keys.sign(.channel, $0, context: LAContext()) },
                approvalSign: { message, reason in
                    let context = LAContext()  // nuovo a ogni firma: un Touch ID, una firma
                    context.localizedReason = reason
                    context.localizedFallbackTitle = ""
                    return try keys.sign(.approval, message, context: context)
                },
                channelSignAsync: { try await keys.signAsync(.channel, $0, context: LAContext()) },
                approvalSignAsync: { message, reason in
                    let context = LAContext()  // nuovo a ogni firma: un Touch ID, una firma
                    context.localizedReason = reason
                    context.localizedFallbackTitle = ""
                    return try await keys.signAsync(.approval, message, context: context)
                })
        }
        guard let api else { return }
        listenTask = Task { [weak self] in
            await self?.listen(api)
            self?.listenTask = nil
        }
    }

    func stop() {
        listenTask?.cancel()
        listenTask = nil
        accountsTask?.cancel()
        accountsTask = nil
        historyTask?.cancel()
        historyTask = nil
        oauthTimerTask?.cancel()
        oauthTimerTask = nil
    }

    /// Attesa lunga: il servizio risponde appena qualcosa cambia.
    private func listen(_ api: Api) async {
        var version: Int?
        while !Task.isCancelled {
            do {
                let polled: PollResult
                if let since = version {
                    let reply = try await api.channelAsync("app_events", ["since": since], seconds: 45)
                    polled = try PollResult(reply, since: since)
                } else {
                    let reply = try await api.channelAsync("app_status")
                    polled = .state(try ServiceState(reply))
                }
                if Task.isCancelled { return }
                switch polled {
                case .unchanged(let polledVersion):
                    version = polledVersion
                case .state(let fresh):
                    version = fresh.version
                    if fresh.version != state?.version {
                        apply(fresh)
                    }
                }
            } catch is CancellationError {
                return
            } catch {
                if Task.isCancelled { return }
                version = nil
                if state != nil { state = nil }
                let nextProblem: ConnectionProblem?
                let nextStatus: String
                switch (error as? ServiceError)?.errorCode {
                case "APPROVAL_UNAVAILABLE":
                    nextProblem = .unregisteredKey
                    nextStatus = "Chiave dell'app non ancora registrata nel servizio."
                case "SERVICE_UNAVAILABLE":
                    nextProblem = .serviceUnavailable
                    nextStatus = "Servizio _mailgw non raggiungibile."
                default:
                    nextProblem = nil
                    nextStatus = "Servizio: \(error.localizedDescription)"
                }
                if connectionProblem != nextProblem { connectionProblem = nextProblem }
                if status != nextStatus { status = nextStatus }
                do {
                    try await Task.sleep(for: .seconds(3))
                } catch {
                    return
                }
            }
        }
    }

    private func apply(_ fresh: ServiceState) {
        if connectionProblem != nil { connectionProblem = nil }
        let previousNonces = Set(state?.pending.map(\.nonce) ?? [])
        let previousState = state
        let arrived = fresh.pending.contains { !previousNonces.contains($0.nonce) }
        state = fresh
        // La richiesta mostrata resta ferma finché è in attesa: nessuno scambio sotto il dito.
        let nextSelected = fresh.pending.contains(where: { $0.nonce == selected }) ? selected : fresh.pending.first?.nonce
        if selected != nextSelected { selected = nextSelected }
        let nextStatus = fresh.pending.isEmpty ? "Nessuna richiesta in attesa." : "Richieste in attesa: \(fresh.pending.count)."
        if status != nextStatus { status = nextStatus }
        let nextBadge = fresh.pending.isEmpty ? nil : "\(fresh.pending.count)"
        if NSApplication.shared.dockTile.badgeLabel != nextBadge {
            NSApplication.shared.dockTile.badgeLabel = nextBadge
        }
        if arrived { NSApplication.shared.requestUserAttention(.informationalRequest) }
        expiredOAuthMessage = oauthExpiredNotice(previous: previousState, fresh: fresh, current: expiredOAuthMessage)
        syncOAuthTimer()
    }

    private func syncOAuthTimer() {
        if oauthFlows.isEmpty {
            oauthTimerTask?.cancel()
            oauthTimerTask = nil
            warnedOAuthCycles.removeAll()
            return
        }
        oauthNow = Date()
        checkOAuthWarnings()
        guard oauthTimerTask == nil else { return }
        oauthTimerTask = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .seconds(1))
                } catch {
                    return
                }
                guard let self, !self.oauthFlows.isEmpty else { return }
                self.oauthNow = Date()
                self.checkOAuthWarnings()
            }
        }
    }

    private func checkOAuthWarnings() {
        for flow in oauthFlows {
            let remaining = oauthRemainingSeconds(expiresEpoch: flow.expiresEpoch, now: oauthNow)
            if (1...oauthWarningThresholdSeconds).contains(remaining) {
                let cycleKey = "\(flow.flowID):\(flow.expiresEpoch)"
                if warnedOAuthCycles.insert(cycleKey).inserted {
                    NSApplication.shared.requestUserAttention(.informationalRequest)
                }
            }
        }
    }

    /// Esegue fuori dal thread principale (Touch ID e rete bloccano) e riporta l'esito.
    private func run<T: Sendable>(_ work: @escaping @Sendable (Api) async throws -> T,
                                  then: @escaping @MainActor (T) -> Void = { (_: T) in }) {
        guard let api, !busy else { return }
        busy = true
        message = ""
        Task {
            defer { busy = false }
            do {
                let value = try await work(api)
                then(value)
            } catch is CancellationError {
                return
            } catch {
                message = "Non fatto: \(error.localizedDescription)"
            }
        }
    }

    func approve(_ item: PendingItem) {
        run({ try await $0.approveAsync(item) }) { self.message = "Approvata. Si esegue quando il bot ripete la richiesta." }
    }

    func deny(_ item: PendingItem) {
        run({ api -> Void in try await api.channelAsync("app_deny", ["nonce": item.nonce]) }) { self.message = "Rifiutata." }
    }

    func extend(_ item: PendingItem) {
        run({ api -> Void in try await api.channelAsync("app_extend", ["nonce": item.nonce]) }) {
            self.message = "Scadenza estesa di 5 minuti."
        }
    }

    func setMode(_ tool: String, _ mode: String) {
        let label = modeNames.first { $0.0 == mode }?.1 ?? mode
        run({ api -> Void in
            try await api.adminAsync("app_set_mode", ["tool": tool, "mode": mode],
                                     reason: "impostare «\(toolName(tool))» su \(label)")
        })
    }

    func loadAccounts() {
        guard let api else { return }
        accountsTask?.cancel()
        accountsGeneration += 1
        let generation = accountsGeneration
        accountsTask = Task {
            do {
                let list = AccountList(try await api.channelAsync("app_accounts"))
                guard !Task.isCancelled, generation == accountsGeneration else { return }
                accounts = list.accounts
                providers = list.providers.map { ($0.name, $0.configured, $0.needsSecret) }
                pecHosts = list.hosts
                draftFolders = list.folders
            } catch is CancellationError {
                return
            } catch {
                guard !Task.isCancelled, generation == accountsGeneration else { return }
                message = "Caselle non leggibili: \(error.localizedDescription)"
            }
        }
    }

    private func accountAction(_ op: String, _ args: [String: String], reason: String) {
        run({ api -> AccountOutcome in AccountOutcome(try await api.adminAsync(op, args, reason: reason)) }) { outcome in
            self.message = outcome.messages.map { visible($0) }.joined(separator: " ")
            if let address = outcome.authURL {
                if let url = loginURL(address) { NSWorkspace.shared.open(url) }
                else { self.message = "Indirizzo di login inatteso: non lo apro." }
            }
            self.loadAccounts()
        }
    }

    func saveProvider(_ provider: String, clientID: String, secret: String, replace: Bool) {
        var args = ["provider": provider, "client_id": clientID]
        if !secret.isEmpty { args["client_secret"] = secret }
        if replace { args["replace"] = "yes" }
        accountAction("app_provider_save", args, reason: "salvare la configurazione dell'app \(provider)")
    }

    func connect(_ provider: String, name: String, address: String, tenant: String? = nil) {
        expiredOAuthMessage = ""
        var args = ["provider": provider, "name": name, "address": address]
        let cleanTenant = tenant?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        var reason = "collegare la casella «\(shortened(name, 20))» (\(shortened(address, 60)))"
        if provider == "microsoft", !cleanTenant.isEmpty {
            args["tenant"] = cleanTenant
            reason += " [tenant: \(shortened(cleanTenant, 64))]"
        }
        accountAction("app_oauth_start", args, reason: reason)
    }

    func extendOAuth(_ flowID: String) {
        guard let api, !busy else { return }
        busy = true
        message = ""
        expiredOAuthMessage = ""
        Task {
            defer { busy = false }
            do {
                _ = try await api.channelAsync("app_oauth_extend", ["flow_id": flowID])
                message = "Accesso OAuth esteso di 5 minuti."
            } catch is CancellationError {
                return
            } catch let error as ServiceError where error.errorCode == "UNKNOWN_REQUEST" {
                message = "Accesso OAuth già completato o scaduto: se necessario, riavvia il collegamento."
            } catch {
                message = "Non fatto: \(error.localizedDescription)"
            }
        }
    }

    func addPEC(name: String, address: String, host: String, folder: String, password: String) {
        accountAction("app_pec_add", ["name": name, "address": address, "host": host,
                                      "drafts_folder": folder, "password": password],
                      reason: "aggiungere la PEC «\(shortened(name, 20))» (\(shortened(address, 60))) "
                          + "su \(shortened(host, 40))")
    }

    func remove(_ name: String) {
        accountAction("app_account_remove", ["name": name], reason: "scollegare la casella «\(shortened(name, 20))»")
    }

    func loadHistory(more: Bool = false) {
        guard let api else { return }
        historyTask?.cancel()
        historyGeneration += 1
        let generation = historyGeneration
        let before = more ? historyEnd : nil
        historyTask = Task {
            do {
                let args: [String: Any] = before.map { ["before_id": $0, "limit": 100] } ?? ["limit": 100]
                let page = HistoryPage(try await api.channelAsync("app_history", args))
                guard !Task.isCancelled, generation == historyGeneration else { return }
                history = more ? history + page.rows : page.rows
                historyEnd = page.last ?? (more ? historyEnd : nil)
            } catch is CancellationError {
                return
            } catch {
                guard !Task.isCancelled, generation == historyGeneration else { return }
                message = "Cronologia non leggibile: \(error.localizedDescription)"
            }
        }
    }

    func copyRegisterCommand() {
        guard !registerCommand.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(registerCommand, forType: .string)
        message = "Comando copiato negli appunti. Incollalo in Terminale per registrare la chiave."
    }

    func testKey() {
        run({ api -> Void in _ = try await api.approvalSignAsync(Data("prova".utf8), "provare la chiave di approvazione") }) {
            self.message = "La chiave firma con il Touch ID."
        }
    }

    func deleteKeys() {
        do {
            try keys.deleteAll()
            fingerprintText = ""
            registerCommand = ""
            message = "Chiavi eliminate. Chiudi l'app."
        } catch {
            message = error.localizedDescription
        }
    }
}

// Le risposte del servizio ridotte a valori che possono passare tra thread.

private let outcomeNames = [
    "ok": "eseguita", "APPROVAL_PENDING": "in attesa di approvazione", "APPROVAL_DENIED": "rifiutata",
    "APPROVAL_EXPIRED": "scaduta senza risposta", "APPROVAL_UNUSED": "approvata ma mai eseguita",
    "MODE_OFF": "impostato su Spento", "MODE_FREE": "impostato su Libero", "MODE_ASK": "impostato su Chiedi",
    "PROVIDER_SAVED": "app del fornitore salvata", "ACCOUNT_SAVED": "casella collegata",
    "ACCOUNT_REMOVED": "casella scollegata",
]

struct AccountItem: Identifiable, Sendable {
    let id: String
    let name: String?
    let displayName: String
    let type: String?
    let address: String?
    let tenant: String?
    let status: String?
    let managed: Bool
    let summary: String
    let reconnectAccessibilityLabel: String
    let disconnectAccessibilityLabel: String
}

struct AccountList: Sendable {
    let accounts: [AccountItem]
    let providers: [(name: String, configured: Bool, needsSecret: Bool)]
    let hosts: [String], folders: [String]

    init(_ reply: [String: Any]) {
        accounts = (reply["accounts"] as? [[String: Any]] ?? []).enumerated().map { index, item in
            let name = item["name"] as? String
            let type = item["type"] as? String
            let address = item["address"] as? String
            let tenant = item["tenant"] as? String
            let status = item["status"] as? String
            let managed = item["managed"] as? Bool == true
            let fields: [String?] = [name, type, address]
                + (type == "outlook" && !(tenant ?? "").isEmpty ? [tenant] : [])
                + [status]
            let summary = fields.map { visible($0 ?? "—") }.joined(separator: " · ")
            let displayName = visible(name ?? "")
            let reconnectLabel = "Ricollega \(displayName) con Touch ID"
            let disconnectLabel = disconnectButtonAccessibilityLabel(accountName: name, address: address)
            return AccountItem(
                id: name ?? "#\(index)",
                name: name,
                displayName: displayName,
                type: type,
                address: address,
                tenant: tenant,
                status: status,
                managed: managed,
                summary: summary,
                reconnectAccessibilityLabel: reconnectLabel,
                disconnectAccessibilityLabel: disconnectLabel
            )
        }
        providers = (reply["providers"] as? [[String: Any]] ?? []).compactMap { item in
            guard let name = item["provider"] as? String else { return nil }
            return (name, item["configured"] as? Bool ?? false, item["needs_secret"] as? Bool ?? false)
        }
        let pec = reply["pec"] as? [String: Any]
        hosts = pec?["hosts"] as? [String] ?? []
        folders = pec?["drafts_folders"] as? [String] ?? []
    }
}

private struct AccountOutcome: Sendable {
    let messages: [String], authURL: String?

    init(_ reply: [String: Any]) {
        messages = reply["messages"] as? [String] ?? []
        authURL = reply["auth_url"] as? String
    }
}

struct HistoryRow: Identifiable, Sendable {
    let id: Int
    let summary: String
}

struct HistoryPage: Sendable {
    let rows: [HistoryRow], last: Int?

    init(_ reply: [String: Any]) {
        let entries = reply["entries"] as? [[String: Any]] ?? []
        let format = DateFormatter()
        format.dateStyle = .short
        format.timeStyle = .medium
        rows = entries.enumerated().map { index, entry in
            let id = entry["id"] as? Int ?? -(index + 1)
            let when = format.string(from: Date(timeIntervalSince1970: TimeInterval(entry["ts"] as? Int ?? 0)))
            let requester = visible(entry["requester"] as? String ?? "")
            let toolID = entry["tool"] as? String ?? ""
            let tool = toolID == "account" ? "Caselle" : toolName(toolID)
            let account = visible(entry["account"] as? String ?? "")
            let outcome = entry["outcome"] as? String ?? ""
            let outcomeLabel = outcomeNames[outcome] ?? visible(outcome)
            return HistoryRow(id: id, summary: [when, requester, tool, account, outcomeLabel].joined(separator: " · "))
        }
        last = entries.last?["id"] as? Int
    }
}
