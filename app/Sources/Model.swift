@preconcurrency import LocalAuthentication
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
final class Model: ObservableObject {
    @Published var status = "Avvio…"
    @Published var activeTab: AppTab = .requests
    @Published var connectionProblem: ConnectionProblem?
    @Published var startupFailed = false
    @Published var state: ServiceState?
    @Published var selected: String?
    @Published var message = ""            // esito dell'ultima azione
    @Published var busy = false
    @Published var busyLabel = ""
    @Published var isLoadingAccounts = false
    @Published var isLoadingHistory = false
    @Published var hasMoreHistory = false
    @Published var accounts: [[String: String]] = []
    @Published var providers: [(name: String, configured: Bool, needsSecret: Bool)] = []
    @Published var pecHosts: [String] = []
    @Published var draftFolders: [String] = []
    @Published var history: [[String: String]] = []
    @Published var fingerprintText = ""
    @Published var registerCommand = ""
    private var historyEnd: Int?
    private let keys: KeyStore = KeychainKeys()
    private var api: Api?
    private var listenTask: Task<Void, Never>?
    private var accountsTask: Task<Void, Never>?
    private var accountsGeneration = 0
    private var historyTask: Task<Void, Never>?
    private var historyGeneration = 0

    var activeOperation: String? {
        if busy { return busyLabel.isEmpty ? "Operazione in corso…" : busyLabel }
        if isLoadingAccounts { return "Caricamento caselle…" }
        if isLoadingHistory { return "Caricamento cronologia…" }
        return nil
    }

    init(autoStart: Bool = true) {
        if autoStart { start() }
    }

    func start() {
        listenTask?.cancel()
        listenTask = nil
        startupFailed = false
        connectionProblem = nil
        status = "Avvio…"
        if api == nil {
            do {
                let approval = try keys.publicDER(.approval), channel = try keys.publicDER(.channel)
                fingerprintText = fingerprint(approval: approval, channel: channel)
                registerCommand = "/usr/bin/sudo " + quoted("/Library/Application Support/mailgw/app/register-key.sh")
                    + " \(approval.base64EncodedString()) \(channel.base64EncodedString())"
            } catch {
                status = "Chiavi non disponibili: \(error.localizedDescription)"
                startupFailed = true
                return
            }
            guard let server = installedServer() else {
                status = "Servizio non installato su questo Mac."
                startupFailed = true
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
            if !Task.isCancelled { self?.listenTask = nil }
        }
    }

    func stop() {
        listenTask?.cancel()
        listenTask = nil
        accountsTask?.cancel()
        accountsTask = nil
        isLoadingAccounts = false
        historyTask?.cancel()
        historyTask = nil
        isLoadingHistory = false
    }

    /// Attesa lunga: il servizio risponde appena qualcosa cambia.
    private func listen(_ api: Api) async {
        var version: Int?
        while !Task.isCancelled {
            do {
                let reply: [String: Any]
                if let since = version {
                    reply = try await api.channelAsync("app_events", ["since": since], seconds: 45)
                } else {
                    reply = try await api.channelAsync("app_status")
                }
                let fresh = try ServiceState(reply)
                if Task.isCancelled { return }
                version = fresh.version
                apply(fresh)
            } catch is CancellationError {
                return
            } catch {
                if Task.isCancelled { return }
                version = nil
                state = nil
                switch (error as? ServiceError)?.errorCode {
                case "APPROVAL_UNAVAILABLE":
                    connectionProblem = .unregisteredKey
                    status = "Chiave dell'app non ancora registrata nel servizio."
                case "SERVICE_UNAVAILABLE":
                    connectionProblem = .serviceUnavailable
                    status = "Servizio _mailgw non raggiungibile."
                default:
                    connectionProblem = nil
                    status = "Servizio: \(error.localizedDescription)"
                }
                do {
                    try await Task.sleep(for: .seconds(3))
                } catch {
                    return
                }
            }
        }
    }

    private func apply(_ fresh: ServiceState) {
        connectionProblem = nil
        let arrived = fresh.pending.contains { item in !(state?.pending.contains { $0.nonce == item.nonce } ?? false) }
        state = fresh
        // La richiesta mostrata resta ferma finché è in attesa: nessuno scambio sotto il dito.
        if !fresh.pending.contains(where: { $0.nonce == selected }) { selected = fresh.pending.first?.nonce }
        status = fresh.pending.isEmpty ? "Nessuna richiesta in attesa." : "Richieste in attesa: \(fresh.pending.count)."
        NSApplication.shared.dockTile.badgeLabel = fresh.pending.isEmpty ? nil : "\(fresh.pending.count)"
        if arrived { NSApplication.shared.requestUserAttention(.informationalRequest) }
    }

    /// Esegue fuori dal thread principale (Touch ID e rete bloccano) e riporta l'esito.
    private func run<T: Sendable>(label: String,
                                  _ work: @escaping @Sendable (Api) async throws -> T,
                                  then: @escaping @MainActor (T) -> Void = { (_: T) in }) {
        guard let api, !busy else { return }
        busy = true
        busyLabel = label
        message = ""
        Task {
            defer {
                busy = false
                busyLabel = ""
            }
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
        run(label: "Approvazione in corso…", { try await $0.approveAsync(item) }) {
            self.message = "Approvata. Si esegue quando il bot ripete la richiesta."
        }
    }

    func deny(_ item: PendingItem) {
        run(label: "Rifiuto in corso…", { api -> Void in try await api.channelAsync("app_deny", ["nonce": item.nonce]) }) {
            self.message = "Rifiutata."
        }
    }

    func setMode(_ tool: String, _ mode: String) {
        let label = modeNames.first { $0.0 == mode }?.1 ?? mode
        run(label: "Aggiornamento modalità…", { api -> Void in
            try await api.adminAsync("app_set_mode", ["tool": tool, "mode": mode],
                                     reason: "impostare «\(toolName(tool))» su \(label)")
        })
    }

    func loadAccounts() {
        guard let api else { return }
        accountsTask?.cancel()
        accountsGeneration += 1
        let generation = accountsGeneration
        isLoadingAccounts = true
        accountsTask = Task {
            defer {
                if generation == accountsGeneration { isLoadingAccounts = false }
            }
            do {
                let list = AccountList(try await api.channelAsync("app_accounts"))
                guard !Task.isCancelled, generation == accountsGeneration, self.api != nil else { return }
                accounts = list.accounts
                providers = list.providers.map { ($0.name, $0.configured, $0.needsSecret) }
                pecHosts = list.hosts
                draftFolders = list.folders
            } catch is CancellationError {
                return
            } catch {
                guard !Task.isCancelled, generation == accountsGeneration, self.api != nil else { return }
                message = "Caselle non leggibili: \(error.localizedDescription)"
            }
        }
    }

    private func accountAction(_ op: String, _ args: [String: String], reason: String, label: String) {
        run(label: label, { api -> AccountOutcome in AccountOutcome(try await api.adminAsync(op, args, reason: reason)) }) { outcome in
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
        accountAction("app_provider_save", args, reason: "salvare la configurazione dell'app \(provider)",
                      label: "Salvataggio fornitore…")
    }

    func connect(_ provider: String, name: String, address: String, tenant: String? = nil) {
        var args = ["provider": provider, "name": name, "address": address]
        let cleanTenant = tenant?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        var reason = "collegare la casella «\(shortened(name, 20))» (\(shortened(address, 60)))"
        if provider == "microsoft", !cleanTenant.isEmpty {
            args["tenant"] = cleanTenant
            reason += " [tenant: \(shortened(cleanTenant, 64))]"
        }
        accountAction("app_oauth_start", args, reason: reason, label: "Avvio collegamento…")
    }

    func addPEC(name: String, address: String, host: String, folder: String, password: String) {
        accountAction("app_pec_add", ["name": name, "address": address, "host": host,
                                      "drafts_folder": folder, "password": password],
                      reason: "aggiungere la PEC «\(shortened(name, 20))» (\(shortened(address, 60))) "
                          + "su \(shortened(host, 40))",
                      label: "Salvataggio PEC…")
    }

    func remove(_ name: String) {
        accountAction("app_account_remove", ["name": name], reason: "scollegare la casella «\(shortened(name, 20))»",
                      label: "Scollegamento casella…")
    }

    func loadHistory(more: Bool = false) {
        guard let api, !isLoadingHistory else { return }
        if more && (!hasMoreHistory || historyEnd == nil) { return }
        historyTask?.cancel()
        historyGeneration += 1
        let generation = historyGeneration
        let before = more ? historyEnd : nil
        isLoadingHistory = true
        historyTask = Task {
            defer {
                if generation == historyGeneration { isLoadingHistory = false }
            }
            do {
                let args: [String: Any] = before.map { ["before_id": $0, "limit": 100] } ?? ["limit": 100]
                let page = HistoryPage(try await api.channelAsync("app_history", args))
                guard !Task.isCancelled, generation == historyGeneration, self.api != nil else { return }
                var seen = more ? Set(history.compactMap { $0["id"].flatMap(Int.init) }) : Set<Int>()
                let unique = page.rows.filter { row in
                    guard let id = row["id"].flatMap(Int.init) else { return true }
                    return seen.insert(id).inserted
                }
                history = more ? history + unique : unique
                historyEnd = page.last ?? (more ? historyEnd : nil)
                hasMoreHistory = page.rows.count >= 100
            } catch is CancellationError {
                return
            } catch {
                guard !Task.isCancelled, generation == historyGeneration, self.api != nil else { return }
                message = "Cronologia non leggibile: \(error.localizedDescription)"
            }
        }
    }

    func copyRegisterCommand() {
        guard !registerCommand.isEmpty else { return }
        NSPasteboard.general.clearContents()
        if NSPasteboard.general.setString(registerCommand, forType: .string) {
            message = "Comando copiato negli appunti. Incollalo in Terminale per registrare la chiave."
        } else {
            message = "Impossibile copiare il comando negli appunti."
        }
    }

    func renewSignature() {
        let renew = URL(filePath: "/Library/Application Support/mailgw-app/Rinnova.command", directoryHint: .notDirectory)
        if NSWorkspace.shared.open(renew) {
            NSApplication.shared.terminate(nil)
        } else {
            message = "Impossibile aprire Rinnova.command: verifica che il file esista in "
                + "/Library/Application Support/mailgw-app/."
        }
    }

    func testKey() {
        run(label: "Verifica chiave…",
            { api -> Void in _ = try await api.approvalSignAsync(Data("prova".utf8), "provare la chiave di approvazione") }) {
            self.message = "La chiave firma con il Touch ID."
        }
    }

    func deleteKeys() {
        do {
            try keys.deleteAll()
            stop()
            api = nil
            state = nil
            selected = nil
            connectionProblem = nil
            startupFailed = false
            hasMoreHistory = false
            historyEnd = nil
            NSApplication.shared.dockTile.badgeLabel = nil
            fingerprintText = ""
            registerCommand = ""
            status = "Chiavi eliminate."
            message = "Chiavi eliminate. Chiudi l'app."
        } catch {
            message = error.localizedDescription
        }
    }
}

// Le risposte del servizio ridotte a valori che possono passare tra thread.

private struct AccountList: Sendable {
    let accounts: [[String: String]]
    let providers: [(name: String, configured: Bool, needsSecret: Bool)]
    let hosts: [String], folders: [String]

    init(_ reply: [String: Any]) {
        accounts = (reply["accounts"] as? [[String: Any]] ?? []).map { item in
            var row = item.compactMapValues { $0 as? String }
            row["managed"] = item["managed"] as? Bool == true ? "yes" : "no"
            return row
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

private struct HistoryPage: Sendable {
    let rows: [[String: String]], last: Int?

    init(_ reply: [String: Any]) {
        let entries = reply["entries"] as? [[String: Any]] ?? []
        let format = DateFormatter()
        format.dateStyle = .short
        format.timeStyle = .medium
        rows = entries.map { entry in
            var row = entry.compactMapValues { $0 as? String }
            row["id"] = "\(entry["id"] as? Int ?? 0)"
            row["when"] = format.string(from: Date(timeIntervalSince1970: TimeInterval(entry["ts"] as? Int ?? 0)))
            return row
        }
        last = entries.last?["id"] as? Int
    }
}
