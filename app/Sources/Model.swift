import AppKit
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
    @ObservationIgnored private var historyEnd: Int?
    @ObservationIgnored private let keys: KeyStore
    @ObservationIgnored private let announcer: VoiceOverAnnouncer
    @ObservationIgnored private let serverProvider: () -> Server?
    @ObservationIgnored private var api: Api?
    @ObservationIgnored private var listenTask: Task<Void, Never>?
    @ObservationIgnored private var accountsTask: Task<Void, Never>?
    @ObservationIgnored private var accountsGeneration = 0
    @ObservationIgnored private var historyTask: Task<Void, Never>?
    @ObservationIgnored private var historyGeneration = 0
    @ObservationIgnored private var hadListenError = false
    @ObservationIgnored private var knownPendingNonces: Set<String> = []
    @ObservationIgnored private var knownExpiredNonces: Set<String> = []
    @ObservationIgnored private var lastAnnouncedAccountResult: [String] = []

    init(
        keys: KeyStore = KeychainKeys(),
        announcer: VoiceOverAnnouncer = .shared,
        serverProvider: @escaping () -> Server? = installedServer,
        api: Api? = nil
    ) {
        self.keys = keys
        self.announcer = announcer
        self.serverProvider = serverProvider
        self.api = api
    }

    private func setMessage(
        _ text: String,
        priority: NSAccessibilityPriorityLevel,
        sanitized: Bool = false,
        force: Bool = false
    ) {
        message = text
        if !text.isEmpty {
            announcer.announce(text, priority: priority, sanitized: sanitized, force: force)
        }
    }

    func start() async {
        guard listenTask == nil else { return }
        if api == nil {
            do {
                let approval = try keys.publicDER(.approval), channel = try keys.publicDER(.channel)
                fingerprintText = fingerprint(approval: approval, channel: channel)
                registerCommand = "/usr/bin/sudo " + quoted("/Library/Application Support/mailgw/app/register-key.sh")
                    + " \(approval.base64EncodedString()) \(channel.base64EncodedString())"
            } catch {
                let text = "Chiavi non disponibili: \(error.localizedDescription)"
                status = text
                announcer.announce(text, priority: .high)
                return
            }
            guard let server = serverProvider() else {
                let text = "Servizio non installato su questo Mac."
                status = text
                announcer.announce(text, priority: .high, sanitized: true)
                return
            }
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
                handleListenError(error)
                do {
                    try await Task.sleep(for: .seconds(3))
                } catch {
                    return
                }
            }
        }
    }

    func handleListenError(_ error: Error) {
        let wasConnected = state != nil
        let previousProblem = connectionProblem
        let previousStatus = status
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
        hadListenError = true

        if let nextProblem {
            if previousProblem != nextProblem {
                announcer.announce(nextStatus, priority: .medium, sanitized: true)
            }
        } else if wasConnected || previousProblem != nil || previousStatus != nextStatus {
            announcer.announce(nextStatus, priority: .high)
        }
    }

    func apply(_ fresh: ServiceState) {
        let wasDisconnected = connectionProblem != nil || hadListenError
        let hadPending = !knownPendingNonces.isEmpty
        let newPending = fresh.pending.filter { !knownPendingNonces.contains($0.nonce) }
        let newExpired = fresh.expired.filter { !knownExpiredNonces.contains($0.nonce) }
        let accountResultChanged = fresh.accountResult != lastAnnouncedAccountResult

        if connectionProblem != nil { connectionProblem = nil }
        hadListenError = false
        state = fresh
        knownPendingNonces = Set(fresh.pending.map(\.nonce))
        knownExpiredNonces.formUnion(fresh.expired.map(\.nonce))
        lastAnnouncedAccountResult = fresh.accountResult

        // La richiesta mostrata resta ferma finché è in attesa: nessuno scambio sotto il dito.
        let nextSelected = fresh.pending.contains(where: { $0.nonce == selected }) ? selected : fresh.pending.first?.nonce
        if selected != nextSelected { selected = nextSelected }
        let nextStatus = fresh.pending.isEmpty ? "Nessuna richiesta in attesa." : "Richieste in attesa: \(fresh.pending.count)."
        if status != nextStatus { status = nextStatus }
        let nextBadge = fresh.pending.isEmpty ? nil : "\(fresh.pending.count)"
        if let app = NSApp {
            if app.dockTile.badgeLabel != nextBadge {
                app.dockTile.badgeLabel = nextBadge
            }
            if !newPending.isEmpty {
                app.requestUserAttention(.informationalRequest)
            }
        }

        if wasDisconnected {
            announcer.announce("Connesso al servizio _mailgw.", priority: .medium, sanitized: true)
        }

        if !newPending.isEmpty {
            let announcement: String
            if newPending.count == 1, let item = newPending.first {
                let requester = visible(item.requester)
                if item.screen == nil {
                    let problem = visible(item.problem ?? "Richiesta non leggibile")
                    announcement = "Richiesta non leggibile da \(requester): \(problem)"
                } else {
                    announcement = "Nuova richiesta in attesa: \(toolName(item.op)) da \(requester)."
                }
            } else {
                let unreadableCount = newPending.filter { $0.screen == nil }.count
                if unreadableCount == 0 {
                    announcement = "Nuove richieste in attesa: \(newPending.count)."
                } else if unreadableCount == newPending.count {
                    announcement = "Nuove richieste non leggibili in attesa: \(newPending.count)."
                } else {
                    announcement = "Nuove richieste in attesa: \(newPending.count) (\(unreadableCount) non leggibili)."
                }
            }
            announcer.announce(announcement, priority: .high, sanitized: true)
        } else if hadPending && fresh.pending.isEmpty {
            announcer.announce("Nessuna richiesta in attesa.", priority: .low, sanitized: true)
        }

        let newExpiredApproved = newExpired.filter(\.approved)
        if !newExpiredApproved.isEmpty {
            let announcement: String
            if newExpiredApproved.count == 1, let item = newExpiredApproved.first {
                announcement = "Richiesta scaduta senza essere eseguita (era approvata): \(toolName(item.op)) da \(visible(item.requester))."
            } else {
                announcement = "\(newExpiredApproved.count) richieste approvate scadute senza essere eseguite."
            }
            announcer.announce(announcement, priority: .high, sanitized: true)
        }

        let newExpiredUnanswered = newExpired.filter { !$0.approved }
        if !newExpiredUnanswered.isEmpty {
            let announcement: String
            if newExpiredUnanswered.count == 1, let item = newExpiredUnanswered.first {
                announcement = "Richiesta scaduta senza risposta: \(toolName(item.op)) da \(visible(item.requester))."
            } else {
                announcement = "\(newExpiredUnanswered.count) richieste scadute senza risposta."
            }
            announcer.announce(announcement, priority: .medium, sanitized: true)
        }

        if accountResultChanged {
            let text = accountResultAnnouncement(fresh.accountResult, sanitized: true)
            if !text.isEmpty {
                announcer.announce(text, priority: .medium, sanitized: true)
            }
        }
    }

    /// Esegue fuori dal thread principale (Touch ID e rete bloccano) e riporta l'esito.
    private func run<T: Sendable>(_ work: @escaping @Sendable (Api) async throws -> T,
                                  then: @escaping @MainActor (T) -> Void = { (_: T) in }) {
        guard api != nil, !busy else { return }
        busy = true
        message = ""
        announcer.reset()
        Task {
            await finishRun(work, then: then)
        }
    }

    func performRun<T: Sendable>(_ work: @escaping @Sendable (Api) async throws -> T,
                                 then: @escaping @MainActor (T) -> Void = { (_: T) in }) async {
        guard api != nil, !busy else { return }
        busy = true
        message = ""
        announcer.reset()
        await finishRun(work, then: then)
    }

    private func finishRun<T: Sendable>(_ work: @escaping @Sendable (Api) async throws -> T,
                                        then: @escaping @MainActor (T) -> Void) async {
        defer { busy = false }
        guard let api else { return }
        do {
            let value = try await work(api)
            then(value)
        } catch is CancellationError {
            return
        } catch {
            setMessage("Non fatto: \(error.localizedDescription)", priority: .high)
        }
    }

    func approve(_ item: PendingItem) {
        run({ try await $0.approveAsync(item) }) {
            self.setMessage("Approvata. Si esegue quando il bot ripete la richiesta.", priority: .medium, sanitized: true)
        }
    }

    func deny(_ item: PendingItem) {
        run({ api -> Void in try await api.channelAsync("app_deny", ["nonce": item.nonce]) }) {
            self.setMessage("Rifiutata.", priority: .medium, sanitized: true)
        }
    }

    func extend(_ item: PendingItem) {
        run({ api -> Void in try await api.channelAsync("app_extend", ["nonce": item.nonce]) }) {
            self.setMessage("Scadenza estesa di 5 minuti.", priority: .medium, sanitized: true)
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
                setMessage("Caselle non leggibili: \(error.localizedDescription)", priority: .high)
            }
        }
    }

    private func accountAction(_ op: String, _ args: [String: String], reason: String) {
        run({ api -> AccountOutcome in AccountOutcome(try await api.adminAsync(op, args, reason: reason)) }) { outcome in
            let text = outcome.messages.map { visible($0) }.joined(separator: " ")
            if let address = outcome.authURL {
                if let url = loginURL(address) {
                    NSWorkspace.shared.open(url)
                    self.setMessage(text, priority: .medium, sanitized: true)
                } else {
                    self.setMessage("Indirizzo di login inatteso: non lo apro.", priority: .high, sanitized: true)
                }
            } else {
                self.setMessage(text, priority: .medium, sanitized: true)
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
        var args = ["provider": provider, "name": name, "address": address]
        let cleanTenant = tenant?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        var reason = "collegare la casella «\(shortened(name, 20))» (\(shortened(address, 60)))"
        if provider == "microsoft", !cleanTenant.isEmpty {
            args["tenant"] = cleanTenant
            reason += " [tenant: \(shortened(cleanTenant, 64))]"
        }
        accountAction("app_oauth_start", args, reason: reason)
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
                setMessage("Cronologia non leggibile: \(error.localizedDescription)", priority: .high)
            }
        }
    }

    func copyRegisterCommand() {
        guard !registerCommand.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(registerCommand, forType: .string)
        setMessage(
            "Comando copiato negli appunti. Incollalo in Terminale per registrare la chiave.",
            priority: .medium,
            sanitized: true,
            force: true
        )
    }

    func testKey() {
        run({ api -> Void in _ = try await api.approvalSignAsync(Data("prova".utf8), "provare la chiave di approvazione") }) {
            self.setMessage("La chiave firma con il Touch ID.", priority: .medium, sanitized: true)
        }
    }

    func deleteKeys() {
        do {
            try keys.deleteAll()
            fingerprintText = ""
            registerCommand = ""
            setMessage("Chiavi eliminate. Chiudi l'app.", priority: .medium, sanitized: true)
        } catch {
            setMessage(error.localizedDescription, priority: .high)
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
