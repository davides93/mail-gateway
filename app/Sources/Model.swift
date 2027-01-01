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
    ("read_messages", "Leggi più messaggi"), ("read_thread", "Leggi conversazione"),
    ("list_attachments", "Elenco allegati"), ("read_attachment_text", "Leggi allegato testo"),
    ("save_attachment", "Salva allegato"),
    ("create_draft", "Crea bozza"),
]
let modeNames = [("off", "Spento"), ("free", "Libero"), ("ask", "Chiedi")]
/// L'operazione `fetch_attachment` è lo strumento `save_attachment`.
func toolName(_ id: String) -> String {
    toolNames.first { $0.0 == (id == "fetch_attachment" ? "save_attachment" : id) }?.1 ?? visible(id)
}

/// Il servizio può applicare un modo più chiuso di quello scelto: si annuncia quello che vale davvero.
func modeOutcome(_ tool: String, chosen: String, applied: String?) -> (text: String, severity: FeedbackSeverity) {
    func label(_ mode: String) -> String { modeNames.first { $0.0 == mode }?.1 ?? visible(mode) }
    let text = "«\(toolName(tool))» impostato su \(label(chosen))"
    guard let applied, applied != chosen else { return (text + ".", .success) }
    return (text + ", ma vale \(label(applied)): segue il più chiuso fra gli strumenti di lettura.", .warning)
}

private func quoted(_ text: String) -> String { "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'" }

enum AppTab: Hashable {
    case requests, tools, accounts, history, key
}

enum FeedbackSeverity: Equatable {
    case success, warning, error
}

struct FeedbackBanner: Equatable {
    let severity: FeedbackSeverity
    let text: String
    let tab: AppTab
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

struct AccountValidationFailure: Equatable, Sendable {
    let id: Int
    let form: AccountFormID
    let fieldErrors: [String: String]
}

@MainActor
@Observable
final class Model {
    static let historyPageSize = 100
    static let renewScriptPath = "/Library/Application Support/mailgw-app/Rinnova.command"

    var status = "Avvio…"
    var activeTab: AppTab = .requests
    var connectionProblem: ConnectionProblem?
    var startupFailed = false
    var state: ServiceState?
    var selected: String?
    var banner: FeedbackBanner?  // esito dell'ultima azione, legato alla scheda
    var busy = false
    var busyLabel = ""
    var isLoadingAccounts = false
    var isLoadingHistory = false
    var hasMoreHistory = false
    var accounts: [AccountItem] = []
    var accountsError: String?
    var accountsLoaded = false
    var providers: [(name: String, configured: Bool, needsSecret: Bool)] = []
    var pecHosts: [String] = []
    var draftFolders: [String] = []
    var fieldErrors: [AccountFormID: [String: String]] = [:]
    var validationFailureEvent: AccountValidationFailure?
    var history: [HistoryRow] = []
    var historyError: String?
    var historyLoaded = false
    var fingerprintText = ""
    var registerCommand = ""
    var oauthNow = Date()
    var expiredOAuthMessage = ""
    var oauthFlows: [OAuthFlowStatus] { state?.oauthFlows ?? [] }
    @ObservationIgnored private var validationFailureCounter = 0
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
    @ObservationIgnored private var oauthTimerTask: Task<Void, Never>?
    @ObservationIgnored private var warnedOAuthCycles: Set<String> = []

    var activeOperation: String? {
        if busy { return busyLabel.isEmpty ? "Operazione in corso…" : busyLabel }
        if isLoadingAccounts { return "Caricamento caselle…" }
        if isLoadingHistory { return "Caricamento cronologia…" }
        return nil
    }

    init(
        autoStart: Bool = true,
        keys: KeyStore = KeychainKeys(),
        announcer: VoiceOverAnnouncer? = nil,
        serverProvider: @escaping () -> Server? = installedServer,
        api: Api? = nil
    ) {
        self.keys = keys
        self.announcer = announcer ?? .shared
        self.serverProvider = serverProvider
        self.api = api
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
                registerCommand =
                    "/usr/bin/sudo " + quoted("/Library/Application Support/mailgw/app/register-key.sh")
                    + " \(approval.base64EncodedString()) \(channel.base64EncodedString())"
            } catch {
                let text = "Chiavi non disponibili: \(error.localizedDescription)"
                status = text
                startupFailed = true
                announcer.announce(text, priority: .high)
                return
            }
            guard let server = serverProvider() else {
                let text = "Servizio non installato su questo Mac."
                status = text
                startupFailed = true
                announcer.announce(text, priority: .high, sanitized: true)
                return
            }
            let keys = keys
            api = Api(
                server: server,
                channelSign: { try await keys.signAsync(.channel, $0, context: LAContext()) },
                approvalSign: { message, reason in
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
                    let reply = try await api.channel("app_events", ["since": since], seconds: 45)
                    polled = try PollResult(reply, since: since)
                } else {
                    let reply = try await api.channel("app_status")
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

    /// Senza servizio non restano caricamenti in corso né esiti di elenchi ormai vecchi.
    private func resetRemoteViews() {
        accountsTask?.cancel()
        accountsTask = nil
        historyTask?.cancel()
        historyTask = nil
        if isLoadingAccounts { isLoadingAccounts = false }
        if isLoadingHistory { isLoadingHistory = false }
        if accountsError != nil { accountsError = nil }
        if accountsLoaded { accountsLoaded = false }
        if hasMoreHistory { hasMoreHistory = false }
        if historyError != nil { historyError = nil }
        if historyLoaded { historyLoaded = false }
        oauthTimerTask?.cancel()
        oauthTimerTask = nil
    }

    func handleListenError(_ error: Error) {
        let wasConnected = state != nil
        let previousProblem = connectionProblem
        let previousStatus = status
        if state != nil { state = nil }
        resetRemoteViews()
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
        let previousState = state
        state = fresh
        knownPendingNonces = Set(fresh.pending.map(\.nonce))
        knownExpiredNonces.formUnion(fresh.expired.map(\.nonce))
        lastAnnouncedAccountResult = fresh.accountResult

        // La richiesta mostrata resta ferma finché è in attesa: nessuno scambio sotto il dito.
        let nextSelected =
            fresh.pending.contains(where: { $0.nonce == selected }) ? selected : fresh.pending.first?.nonce
        if selected != nextSelected { selected = nextSelected }
        let nextStatus =
            fresh.pending.isEmpty ? "Nessuna richiesta in attesa." : "Richieste in attesa: \(fresh.pending.count)."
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
                announcement =
                    "Richiesta scaduta senza essere eseguita (era approvata): \(toolName(item.op)) da \(visible(item.requester))."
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

        expiredOAuthMessage = oauthExpiredNotice(previous: previousState, fresh: fresh, current: expiredOAuthMessage)
        syncOAuthTimer()
    }

    func dismissBanner() {
        banner = nil
    }

    private func showBanner(_ text: String, severity: FeedbackSeverity, tab: AppTab, force: Bool = false) {
        guard !text.isEmpty else {
            banner = nil
            return
        }
        banner = FeedbackBanner(severity: severity, text: text, tab: tab)
        announcer.announce(text, priority: severity == .error ? .high : .medium, force: force)
    }

    /// Esegue fuori dal thread principale (Touch ID e rete bloccano) e riporta l'esito.
    private func run<T: Sendable>(
        tab: AppTab, label: String,
        _ work: @escaping @Sendable (Api) async throws -> T,
        then: @escaping @MainActor (T) -> Void = { (_: T) in }
    ) {
        guard api != nil, !busy else { return }
        beginRun(label: label)
        Task { await finishRun(tab: tab, work, then: then) }
    }

    func performRun<T: Sendable>(
        tab: AppTab = .requests, label: String = "",
        _ work: @escaping @Sendable (Api) async throws -> T,
        then: @escaping @MainActor (T) -> Void = { (_: T) in }
    ) async {
        guard api != nil, !busy else { return }
        beginRun(label: label)
        await finishRun(tab: tab, work, then: then)
    }

    private func beginRun(label: String) {
        busy = true
        busyLabel = label
        banner = nil
        announcer.reset()
    }

    private func finishRun<T: Sendable>(
        tab: AppTab, _ work: @escaping @Sendable (Api) async throws -> T,
        then: @escaping @MainActor (T) -> Void
    ) async {
        defer {
            busy = false
            busyLabel = ""
        }
        guard let api else { return }
        do {
            let value = try await work(api)
            then(value)
        } catch is CancellationError {
            return
        } catch {
            showBanner("Non fatto: \(error.localizedDescription)", severity: .error, tab: tab)
        }
    }

    func approve(_ item: PendingItem) {
        run(tab: .requests, label: "Approvazione in corso…", { try await $0.approve(item) }) {
            self.showBanner(
                "Approvata. Si esegue quando il bot ripete la richiesta.", severity: .success, tab: .requests)
        }
    }

    func deny(_ item: PendingItem) {
        run(
            tab: .requests, label: "Rifiuto in corso…",
            { api -> Void in try await api.channel("app_deny", ["nonce": item.nonce]) }
        ) {
            self.showBanner("Rifiutata.", severity: .success, tab: .requests)
        }
    }

    func extend(_ item: PendingItem) {
        run(
            tab: .requests, label: "Estensione scadenza…",
            { api -> Void in try await api.channel("app_extend", ["nonce": item.nonce]) }
        ) {
            self.showBanner("Scadenza estesa di 5 minuti.", severity: .success, tab: .requests)
        }
    }

    func setMode(_ tool: String, _ mode: String) {
        let label = modeNames.first { $0.0 == mode }?.1 ?? mode
        run(
            tab: .tools, label: "Aggiornamento modalità…",
            { api -> String? in
                let reply = try await api.admin(
                    "app_set_mode", ["tool": tool, "mode": mode],
                    reason: "impostare «\(toolName(tool))» su \(label)")
                return (reply["modes"] as? [String: Any])?[tool] as? String
            }
        ) { applied in
            let outcome = modeOutcome(tool, chosen: mode, applied: applied)
            self.showBanner(outcome.text, severity: outcome.severity, tab: .tools)
        }
    }

    func loadAccounts() {
        guard let api, state != nil else { return }
        accountsTask?.cancel()
        accountsGeneration += 1
        let generation = accountsGeneration
        isLoadingAccounts = true
        accountsTask = Task {
            defer {
                if generation == accountsGeneration { isLoadingAccounts = false }
            }
            do {
                let list = AccountList(try await api.channel("app_accounts"))
                guard !Task.isCancelled, generation == accountsGeneration, self.api != nil, state != nil else { return }
                accounts = list.accounts
                providers = list.providers.map { ($0.name, $0.configured, $0.needsSecret) }
                pecHosts = list.hosts
                draftFolders = list.folders
                accountsError = nil
                accountsLoaded = true
            } catch is CancellationError {
                return
            } catch {
                guard !Task.isCancelled, generation == accountsGeneration, self.api != nil, state != nil else { return }
                let text = "Caselle non leggibili: \(error.localizedDescription)"
                accountsError = text
                showBanner(text, severity: .error, tab: .accounts)
            }
        }
    }

    func fieldError(_ form: AccountFormID, field: String) -> String? {
        fieldErrors[form]?[field]
    }

    func setFieldErrors(_ form: AccountFormID, errors: [String: String]) {
        if errors.isEmpty {
            fieldErrors.removeValue(forKey: form)
        } else {
            fieldErrors[form] = errors
        }
    }

    func clearFieldError(_ form: AccountFormID, field: String) {
        guard var current = fieldErrors[form] else { return }
        current.removeValue(forKey: field)
        if current.isEmpty {
            fieldErrors.removeValue(forKey: form)
        } else {
            fieldErrors[form] = current
        }
    }

    func clearFormErrors(_ form: AccountFormID) {
        fieldErrors.removeValue(forKey: form)
    }

    private func accountAction(
        _ op: String, _ args: [String: String], reason: String, label: String,
        form: AccountFormID? = nil, onSuccess: @escaping @MainActor () -> Void = {}
    ) {
        if let form {
            clearFormErrors(form)
        }
        run(
            tab: .accounts, label: label,
            { api -> AccountOutcome in AccountOutcome(try await api.admin(op, args, reason: reason)) }
        ) { outcome in
            let text = outcome.messages.map { visible($0) }.joined(separator: " ")
            let severity: FeedbackSeverity =
                !outcome.ok
                ? .error
                : (text.contains("il servizio non ha risposto") ? .warning : .success)
            if let form {
                if outcome.ok {
                    self.clearFormErrors(form)
                } else {
                    self.setFieldErrors(form, errors: outcome.fieldErrors)
                    if !outcome.fieldErrors.isEmpty {
                        self.validationFailureCounter += 1
                        self.validationFailureEvent = AccountValidationFailure(
                            id: self.validationFailureCounter,
                            form: form,
                            fieldErrors: outcome.fieldErrors
                        )
                    }
                }
            }
            if outcome.ok {
                onSuccess()
            }
            if let address = outcome.authURL {
                if let url = loginURL(address) {
                    NSWorkspace.shared.open(url)
                    if !text.isEmpty { self.showBanner(text, severity: severity, tab: .accounts) }
                } else {
                    self.showBanner("Indirizzo di login inatteso: non lo apro.", severity: .error, tab: .accounts)
                }
            } else if !text.isEmpty {
                self.showBanner(text, severity: severity, tab: .accounts)
            }
            self.loadAccounts()
        }
    }

    func saveProvider(
        _ provider: String, clientID: String, secret: String, replace: Bool,
        onSuccess: @escaping @MainActor () -> Void = {}
    ) {
        var args = ["provider": provider, "client_id": clientID]
        if !secret.isEmpty { args["client_secret"] = secret }
        if replace { args["replace"] = "yes" }
        accountAction(
            "app_provider_save", args, reason: "salvare la configurazione dell'app \(provider)",
            label: "Salvataggio fornitore…", form: .provider, onSuccess: onSuccess)
    }

    func connect(
        _ provider: String, name: String, address: String, tenant: String? = nil,
        form: AccountFormID? = .oauth, onSuccess: @escaping @MainActor () -> Void = {}
    ) {
        expiredOAuthMessage = ""
        var args = ["provider": provider, "name": name, "address": address]
        let cleanTenant = tenant?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        var reason = "collegare la casella «\(shortened(name, 20))» (\(shortened(address, 60)))"
        if provider == "microsoft", !cleanTenant.isEmpty {
            args["tenant"] = cleanTenant
            reason += " [tenant: \(shortened(cleanTenant, 64))]"
        }
        accountAction(
            "app_oauth_start", args, reason: reason, label: "Avvio collegamento…",
            form: form, onSuccess: onSuccess)
    }

    func extendOAuth(_ flowID: String) {
        guard api != nil, !busy else { return }
        expiredOAuthMessage = ""
        run(
            tab: .accounts, label: "Estensione accesso…",
            { api -> Bool in
                do {
                    _ = try await api.channel("app_oauth_extend", ["flow_id": flowID])
                    return true
                } catch let error as ServiceError where error.errorCode == "UNKNOWN_REQUEST" {
                    return false
                }
            }
        ) { extended in
            if extended {
                self.showBanner("Accesso OAuth esteso di 5 minuti.", severity: .success, tab: .accounts)
            } else {
                self.showBanner(
                    "Accesso OAuth già completato o scaduto: se necessario, riavvia il collegamento.",
                    severity: .warning, tab: .accounts)
            }
        }
    }

    func addPEC(
        name: String, address: String, host: String, folder: String, password: String,
        onSuccess: @escaping @MainActor () -> Void = {}
    ) {
        accountAction(
            "app_pec_add",
            [
                "name": name, "address": address, "host": host,
                "drafts_folder": folder, "password": password,
            ],
            reason: "aggiungere la PEC «\(shortened(name, 20))» (\(shortened(address, 60))) "
                + "su \(shortened(host, 40))",
            label: "Salvataggio PEC…", form: .pec, onSuccess: onSuccess)
    }

    func updatePECPassword(name: String, address: String, host: String, folder: String, password: String) {
        accountAction(
            "app_pec_add",
            [
                "name": name, "address": address, "host": host,
                "drafts_folder": folder, "password": password,
            ],
            reason: "aggiornare la password PEC di «\(shortened(name, 20))» (\(shortened(address, 60))) "
                + "su \(shortened(host, 40))",
            label: "Aggiornamento password PEC…")
    }

    func remove(_ name: String) {
        accountAction(
            "app_account_remove", ["name": name], reason: "scollegare la casella «\(shortened(name, 20))»",
            label: "Scollegamento casella…")
    }

    func loadHistory(more: Bool = false) {
        guard let api, state != nil else {
            hasMoreHistory = false
            return
        }
        if isLoadingHistory { return }
        if more && (!hasMoreHistory || historyEnd == nil) { return }
        historyTask?.cancel()
        historyGeneration += 1
        let generation = historyGeneration
        let before = more ? historyEnd : nil
        let pageSize = Self.historyPageSize
        isLoadingHistory = true
        historyTask = Task {
            defer {
                if generation == historyGeneration { isLoadingHistory = false }
            }
            do {
                let args: [String: Any] = before.map { ["before_id": $0, "limit": pageSize] } ?? ["limit": pageSize]
                let page = HistoryPage(try await api.channel("app_history", args))
                guard !Task.isCancelled, generation == historyGeneration, self.api != nil else { return }
                guard state != nil else {
                    hasMoreHistory = false
                    return
                }
                var seen = more ? Set(history.map(\.id).filter { $0 >= 0 }) : Set<Int>()
                let unique = page.rows.filter { row in
                    guard row.id >= 0 else { return true }
                    return seen.insert(row.id).inserted
                }
                history = more ? history + unique : unique
                historyEnd = page.last ?? (more ? historyEnd : nil)
                hasMoreHistory = page.rows.count >= pageSize && historyEnd != nil
                historyError = nil
                historyLoaded = true
            } catch is CancellationError {
                return
            } catch {
                guard !Task.isCancelled, generation == historyGeneration, self.api != nil else { return }
                guard state != nil else {
                    hasMoreHistory = false
                    return
                }
                let text = "Cronologia non leggibile: \(error.localizedDescription)"
                historyError = text
                showBanner(text, severity: .error, tab: .history)
            }
        }
    }

    func copyRegisterCommand() {
        guard !registerCommand.isEmpty else { return }
        NSPasteboard.general.clearContents()
        if NSPasteboard.general.setString(registerCommand, forType: .string) {
            showBanner(
                "Comando copiato negli appunti. Incollalo in Terminale per registrare la chiave.",
                severity: .success, tab: activeTab, force: true)
        } else {
            showBanner("Impossibile copiare il comando negli appunti.", severity: .error, tab: activeTab)
        }
    }

    var canRenewSignature: Bool {
        FileManager.default.fileExists(atPath: Self.renewScriptPath)
    }

    func renewSignature() {
        guard canRenewSignature else {
            showBanner(
                "Rinnovo automatico non disponibile: \(Self.renewScriptPath) non trovato.",
                severity: .error, tab: .key)
            return
        }
        let renew = URL(filePath: Self.renewScriptPath, directoryHint: .notDirectory)
        if NSWorkspace.shared.open(renew) {
            NSApplication.shared.terminate(nil)
        } else {
            showBanner(
                "Impossibile aprire \(Self.renewScriptPath). Aprilo manualmente in Terminale per rinnovare la firma.",
                severity: .error, tab: .key)
        }
    }

    func testKey() {
        run(
            tab: .key, label: "Verifica chiave…",
            { api -> Void in _ = try await api.approvalSign(Data("prova".utf8), "provare la chiave di approvazione") }
        ) {
            self.showBanner("La chiave firma con il Touch ID.", severity: .success, tab: .key)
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
            resetRemoteViews()
            historyEnd = nil
            NSApp?.dockTile.badgeLabel = nil
            fingerprintText = ""
            registerCommand = ""
            status = "Chiavi eliminate."
            showBanner("Chiavi eliminate. Chiudi l'app.", severity: .warning, tab: .key)
        } catch {
            showBanner(error.localizedDescription, severity: .error, tab: .key)
        }
    }
}

// Le risposte del servizio ridotte a valori che possono passare tra thread.

private let outcomeNames = [
    "ok": "eseguita",
    "APPROVAL_PENDING": "in attesa di approvazione",
    "APPROVAL_DENIED": "rifiutata",
    "APPROVAL_EXPIRED": "scaduta senza risposta",
    "APPROVAL_UNUSED": "approvata ma mai eseguita",
    "MODE_OFF": "impostato su Spento",
    "MODE_FREE": "impostato su Libero",
    "MODE_ASK": "impostato su Chiedi",
    "PROVIDER_SAVED": "app del fornitore salvata",
    "ACCOUNT_SAVED": "casella collegata",
    "ACCOUNT_REMOVED": "casella scollegata",
    "INVALID_ARGUMENT": "argomento non valido",
    "UNKNOWN_ACCOUNT": "account non configurato",
    "NOT_FOUND": "messaggio o allegato non trovato",
    "CURSOR_EXPIRED": "cursore scaduto",
    "LIMIT_EXCEEDED": "dimensione o lunghezza oltre il limite",
    "RATE_LIMITED": "troppe richieste",
    "AUTH_REQUIRED": "account da ricollegare",
    "PROVIDER_UNAVAILABLE": "provider non raggiungibile",
    "ATTACHMENTS_DISABLED": "cartella allegati non disponibile",
    "FILE_EXISTS": "file già presente",
    "DRAFT_STATE_UNKNOWN": "bozza forse creata: controllare le Bozze",
    "SERVICE_UNAVAILABLE": "servizio non disponibile",
    "UNSUPPORTED_VERSION": "versione non supportata",
    "TOOL_DISABLED": "strumento disattivato",
    "APPROVAL_UNAVAILABLE": "app non registrata",
    "CONTENT_CHANGED": "contenuto cambiato dopo l'approvazione",
    "UNAUTHORIZED": "app non autenticata",
    "BAD_SIGNATURE": "firma non valida",
    "UNKNOWN_REQUEST": "richiesta inesistente o scaduta",
    "ALREADY_DECIDED": "richiesta già decisa",
    "TOOL_LOCKED": "strumento bloccato dalla configurazione di sistema",
    "INTERNAL": "errore interno",
]

struct AccountItem: Identifiable, Sendable {
    let id: String
    let name: String?
    let displayName: String
    let type: String?
    let address: String?
    let tenant: String?
    let host: String?
    let draftsFolder: String?
    let displayHost: String
    let displayDraftsFolder: String
    let status: String?
    let displayStatus: String
    let managed: Bool
    let summary: String
    let detailsSummary: String
    let reconnectAccessibilityLabel: String
    let updatePECAccessibilityLabel: String
    let cancelPECAccessibilityLabel: String
    let savePECAccessibilityLabel: String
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
            let host = item["host"] as? String
            let draftsFolder = item["drafts_folder"] as? String
            let status = item["status"] as? String
            let managed = item["managed"] as? Bool == true
            var parts = [
                visible(name ?? "—"),
                accountTypeLabel(type),
                visible(address ?? "—"),
            ]
            if type == "outlook", let tenant, !tenant.isEmpty {
                parts.append(visible(tenant))
            }
            let detailsSummary = parts.joined(separator: " · ")
            let displayStatus = accountStatusLabel(status)
            let summary = (parts + [displayStatus]).joined(separator: " · ")
            let displayName = visible(name ?? "")
            let displayHost = visible(host ?? "")
            let displayDraftsFolder = visible(draftsFolder ?? "")
            let reconnectLabel = reconnectButtonAccessibilityLabel(accountName: name, address: address)
            let updatePECLabel = "Aggiorna password \(displayName)"
            let cancelPECLabel = "Annulla aggiornamento password \(displayName)"
            let savePECLabel = "Salva password \(displayName) con Touch ID"
            let disconnectLabel = disconnectButtonAccessibilityLabel(accountName: name, address: address)
            return AccountItem(
                id: name ?? "#\(index)",
                name: name,
                displayName: displayName,
                type: type,
                address: address,
                tenant: tenant,
                host: host,
                draftsFolder: draftsFolder,
                displayHost: displayHost,
                displayDraftsFolder: displayDraftsFolder,
                status: status,
                displayStatus: displayStatus,
                managed: managed,
                summary: summary,
                detailsSummary: detailsSummary,
                reconnectAccessibilityLabel: reconnectLabel,
                updatePECAccessibilityLabel: updatePECLabel,
                cancelPECAccessibilityLabel: cancelPECLabel,
                savePECAccessibilityLabel: savePECLabel,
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

struct AccountOutcome: Sendable {
    let ok: Bool
    let messages: [String]
    let fieldErrors: [String: String]
    let authURL: String?

    init(_ reply: [String: Any]) {
        ok = reply["ok"] as? Bool ?? false
        messages = reply["messages"] as? [String] ?? []
        let rawErrors = reply["field_errors"] as? [String: String] ?? [:]
        var cleaned: [String: String] = [:]
        for (key, value) in rawErrors {
            let text = visible(value).trimmingCharacters(in: .whitespacesAndNewlines)
            if !text.isEmpty {
                cleaned[key] = text
            }
        }
        fieldErrors = cleaned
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
